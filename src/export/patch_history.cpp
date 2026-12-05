// Patch history operations shared by the GUI and the command table (patch_history.h).
#include "export/patch_history.h"
#include "db/patch_vcs.h"
#include "export/patch.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {
struct PhByte {             // one written byte of the output file; the highest `seq` at an rva wins
    Rva rva;
    u32 seq;
    u8 val;
};
}  // namespace

static void set_err(char* err, u32 cap, const char* msg) {
    if (err && cap) snprintf(err, cap, "%s", msg);
}

bool patch_original_bytes(const Database* db, const Image* img, Rva rva, u8* out, u32 len) {
    if (!db || !img || !out || !img->mem) return false;
    if (rva > img->mem_size || len > img->mem_size - rva) return false;
    memcpy(out, img->mem + rva, len);
    if (db->tables[UT_PATCH].count) {
        for (u32 i = 0; i < len; ++i) {
            u8 b;
            if (db_patch_original(db, rva + i, &b)) out[i] = b;
        }
    }
    // Every change stores the input bytes it replaced (captured through this function), so they win over a byte
    // patch's "old" byte, which may be a change's byte. Disabled changes count too: the image may not have caught up
    // with a toggle yet (GUI: until the next session_sync_image). The earliest change wins.
    const PatchVcs& v = db->vcs;
    const u64 lo = rva, hi = (u64)rva + len;
    for (u32 i = v.changes.count; i-- > 0;) {
        const PatchChange& ch = v.changes.data[i];
        if (!ch.orig_bytes_len) continue;
        const u8* ob = vcs_bytes(&v, ch.orig_bytes_off, ch.orig_bytes_len);
        if (!ob) continue;
        const u64 a = ch.rva > lo ? ch.rva : lo;
        const u64 b = (u64)ch.rva + ch.orig_bytes_len < hi ? (u64)ch.rva + ch.orig_bytes_len : hi;
        for (u64 x = a; x < b; ++x) out[x - lo] = ob[x - ch.rva];
    }
    return true;
}

GrowCursor patch_grow_cursor(const Program* prog, const Database* db, Rva* suggested, u32* align) {
    const Rva s = grow_section_rva(&prog->img, prog->file.data, prog->file.size);
    const u32 a = grow_align(&prog->img, prog->file.data, prog->file.size);
    if (suggested) *suggested = s;
    if (align) *align = a;
    return vcs_grow_cursor(&db->vcs, s, a);
}

static int cmp_phbyte(const void* pa, const void* pb) {
    const PhByte* a = (const PhByte*)pa;
    const PhByte* b = (const PhByte*)pb;
    if (a->rva != b->rva) return a->rva < b->rva ? -1 : 1;
    return a->seq < b->seq ? -1 : a->seq > b->seq;
}

// The in-place bytes of the output: byte patches, then the enabled changes in history order on top.
static bool collect_bytes(const Database* db, const Image* img, Vec<PhByte>* out, u32* changes, char* err, u32 err_cap) {
    const Vec<UserRec>& pt = db->tables[UT_PATCH];
    const PatchVcs& v = db->vcs;
    u64 total = pt.count;
    *changes = 0;
    for (u32 i = 0; i < v.changes.count; ++i) {
        const PatchChange& ch = v.changes.data[i];
        if (!ch.enabled) continue;
        ++*changes;
        if (!ch.new_bytes_len) continue;
        if (!vcs_bytes(&v, ch.new_bytes_off, ch.new_bytes_len)) {
            if (err && err_cap) snprintf(err, err_cap, "patch #%u has corrupt replacement bytes", ch.id);
            return false;
        }
        if (ch.rva >= img->mem_size || ch.new_bytes_len > img->mem_size - ch.rva) {
            if (err && err_cap)
                snprintf(err, err_cap, "patch #%u at 0x%llX (+%u) is outside the image", ch.id,
                         (unsigned long long)(img->base + ch.rva), ch.new_bytes_len);
            return false;
        }
        total += ch.new_bytes_len;
    }
    if (total > 0x7FFFFFFFull / sizeof(PhByte) || (total && !vec_reserve(out, (u32)total))) {
        set_err(err, err_cap, "out of memory");
        return false;
    }
    u32 seq = 0;
    for (u32 i = 0; i < pt.count; ++i)
        if (pt.data[i].rva < img->mem_size) out->data[out->count++] = PhByte{ pt.data[i].rva, seq++, (u8)pt.data[i].v0 };
    for (u32 i = 0; i < v.changes.count; ++i) {
        const PatchChange& ch = v.changes.data[i];
        if (!ch.enabled || !ch.new_bytes_len) continue;
        const u8* nb = vcs_bytes(&v, ch.new_bytes_off, ch.new_bytes_len);
        for (u32 k = 0; k < ch.new_bytes_len; ++k) out->data[out->count++] = PhByte{ ch.rva + k, seq++, nb[k] };
    }
    if (out->count > 1) qsort(out->data, out->count, sizeof(PhByte), cmp_phbyte);
    return true;
}

// Contiguous runs of the last byte written at each rva; the "old" side is the original input.
static bool build_patchset(const Database* db, const Image* img, const Vec<PhByte>& bytes, PatchSet* ps) {
    for (u32 i = 0; i < bytes.count;) {
        u32 n = 0;
        u32 j = i;
        const Rva start = bytes.data[i].rva;
        while (j < bytes.count && bytes.data[j].rva == start + n) {
            while (j + 1 < bytes.count && bytes.data[j + 1].rva == bytes.data[j].rva) ++j;     // last write wins
            ++n;
            ++j;
        }
        Patch* p = vec_push(&ps->patches);
        if (!p || !vec_reserve(&ps->bytes, ps->bytes.count + 2 * n)) return false;
        *p = { start, n, ps->bytes.count };
        u8* old_side = ps->bytes.data + ps->bytes.count;
        u8* new_side = old_side + n;
        if (!patch_original_bytes(db, img, start, old_side, n)) memset(old_side, 0, n);
        u32 k = 0;
        for (u32 x = i; x < j; ++x)
            if (x + 1 == j || bytes.data[x + 1].rva != bytes.data[x].rva) new_side[k++] = bytes.data[x].val;
        ps->bytes.count += 2 * n;
        i = j;
    }
    return true;
}

bool patch_export_binary(const Database* db, const Program* prog, const wchar_t* path, PatchedExportStats* stats,
                         char* err, u32 err_cap, char* warn, u32 warn_cap) {
    if (err && err_cap) err[0] = 0;
    if (warn && warn_cap) warn[0] = 0;
    if (stats) *stats = {};
    if (!db || !prog || !path || !path[0]) {
        set_err(err, err_cap, "no file loaded");
        return false;
    }
    const Image* img = &prog->img;
    Vec<PhByte> bytes = {};
    PatchSet ps = {};
    Rva grow_rva = RVA_NONE;
    Vec<u8> grow_sec = {};
    Vec<GrowSpan> grow_rw = {};
    Vec<GrowReloc> relocs = {};
    u32 changes = 0;
    bool ok = collect_bytes(db, img, &bytes, &changes, err, err_cap);
    if (ok && !build_patchset(db, img, bytes, &ps)) {
        set_err(err, err_cap, "out of memory");
        ok = false;
    }
    // The grown area and relocations only (no PatchSet): the in-place bytes came from collect_bytes.
    if (ok && db->vcs.changes.count)
        ok = vcs_build_effective(&db->vcs, img, nullptr, &grow_rva, &grow_sec, &grow_rw, &relocs, err, err_cap);
    if (ok)
        ok = grow_write_file(&ps, img, prog->file.data, prog->file.size, grow_rva, grow_sec.data, grow_sec.count,
                             grow_rw.data, grow_rw.count, relocs.data, relocs.count, path, err, err_cap, warn, warn_cap);
    if (ok && stats) {
        for (u32 i = 0; i < ps.patches.count; ++i) stats->bytes += ps.patches.data[i].len;
        stats->runs = ps.patches.count;
        stats->changes = changes;
        stats->grow_bytes = grow_sec.count;
        stats->relocs = relocs.count;
    }
    vec_free(&bytes);
    patch_free(&ps);
    vec_free(&grow_sec);
    vec_free(&grow_rw);
    vec_free(&relocs);
    return ok;
}

bool recompile_supported(const Program* prog, const Analysis* a, u32 func_idx) {
    if (!prog || !a || func_idx >= a->func_count) return false;
    const Image* img = &prog->img;
    if (!isa_is_x86(img->isa)) return false;
    if (img->arch != ARCH_X64 && img->arch != ARCH_X86) return false;
    if (!grow_supported(img->format, img->arch)) return false;
    return !an_is_vm_code(a, a->funcs[func_idx].start);
}

namespace {
struct CommitBufs {         // scratch of recompile_commit, freed by the caller
    Vec<u8> orig;
    Vec<u8> alloc;
    Vec<PatchRelocRec> relocs;
};
}  // namespace

static u32 commit_change(Database* db, const Program* prog, const RecompileResult* res, const char* func_name,
                         const char* src_orig, const char* src_new, CommitBufs* b, char* err, u32 err_cap) {
    const Rva func_rva = res->func_rva;
    const u32 patch_len = res->grew ? res->tramp_bytes.count : res->code_bytes.count;
    if (patch_len > 0) {
        if (!vec_reserve(&b->orig, patch_len)) {
            set_err(err, err_cap, "Out of memory reading original function bytes.");
            return 0;
        }
        b->orig.count = patch_len;
        if (!patch_original_bytes(db, &prog->img, func_rva, b->orig.data, patch_len)) {
            if (err && err_cap)
                snprintf(err, err_cap, "Failed to read original bytes at 0x%llX.",
                         (unsigned long long)(prog->img.base + func_rva));
            return 0;
        }
    }

    // The grown-area allocation: code (if it moved) then writable data on its own pages, as the linker placed them.
    Rva alloc_rva = RVA_NONE;
    u32 rw_off = 0;
    if (res->grew || res->data_bytes.count) {
        Rva suggested = RVA_NONE;
        u32 align = 0;
        patch_grow_cursor(prog, db, &suggested, &align);
        Rva rx_rva = RVA_NONE, rw_rva = RVA_NONE;
        const u32 rx_len = res->grew ? res->code_bytes.count : 0u;
        const bool placed = vcs_alloc(&db->vcs, suggested, align, rx_len, res->data_bytes.count, &rx_rva, &rw_rva) &&
                            (!rx_len || rx_rva == res->alloc_rva) &&
                            (!res->data_bytes.count || rw_rva == res->data_rva);
        alloc_rva = rx_len ? rx_rva : rw_rva;
        rw_off = res->data_bytes.count ? rw_rva - alloc_rva : 0u;
        const u32 alloc_len = rw_off + (res->data_bytes.count ? res->data_bytes.count : rx_len);
        if (!placed || !vec_reserve(&b->alloc, alloc_len)) {
            set_err(err, err_cap, "Failed to allocate space in the patch area.");
            return 0;
        }
        memset(b->alloc.data, 0, alloc_len);
        b->alloc.count = alloc_len;
        if (rx_len) memcpy(b->alloc.data, res->code_bytes.data, rx_len);
        if (res->data_bytes.count) memcpy(b->alloc.data + rw_off, res->data_bytes.data, res->data_bytes.count);
    }

    if (res->base_relocs.count > 0) {
        if (!vec_reserve(&b->relocs, res->base_relocs.count)) {
            set_err(err, err_cap, "Out of memory copying relocation records.");
            return 0;
        }
        for (u32 i = 0; i < res->base_relocs.count; ++i) {
            PatchRelocRec rr = {};
            rr.rva = res->base_relocs.data[i].rva;
            rr.width = res->base_relocs.data[i].width;
            b->relocs.data[b->relocs.count++] = rr;
        }
    }

    char title[320];
    snprintf(title, sizeof(title), "Recompile %s", func_name ? func_name : "");

    PatchChangeInput in = {};
    in.kind = PCHG_CRECOMPILE;
    in.rva = func_rva;
    in.alloc_rva = alloc_rva;
    in.grew = res->grew;
    in.has_rw = res->data_bytes.count > 0;
    in.rw_off = rw_off;
    in.title = title;
    in.orig_bytes = b->orig.count ? b->orig.data : nullptr;
    in.orig_bytes_len = patch_len;
    in.new_bytes = res->grew ? res->tramp_bytes.data : res->code_bytes.data;
    in.new_bytes_len = patch_len;
    in.alloc_bytes = b->alloc.count ? b->alloc.data : nullptr;
    in.alloc_bytes_len = b->alloc.count;
    in.src_orig = src_orig ? src_orig : "";
    in.src_new = src_new;
    in.relocs = b->relocs.count ? b->relocs.data : nullptr;
    in.reloc_count = b->relocs.count;

    const u32 id = vcs_add_change(&db->vcs, &in, /*replace_same_func=*/true);
    if (!id) {
        set_err(err, err_cap, "Failed to record change in patch history (out of memory).");
        return 0;
    }
    db->dirty = true;
    ++db->version;
    return id;
}

u32 recompile_commit(Database* db, const Program* prog, const RecompileResult* res, const char* func_name,
                     const char* src_orig, const char* src_new, char* err, u32 err_cap) {
    if (err && err_cap) err[0] = 0;
    if (!db || !prog || !res || !res->ok) {
        set_err(err, err_cap, "nothing to commit (the compile failed)");
        return 0;
    }
    CommitBufs b = {};
    const u32 id = commit_change(db, prog, res, func_name, src_orig, src_new, &b, err, err_cap);
    vec_free(&b.orig);
    vec_free(&b.alloc);
    vec_free(&b.relocs);
    return id;
}
