// Edits of the image itself kept in the database: memory map edits (UT_MEMMAP, replayed in order), byte patches
// (UT_PATCH), and structured patch VCS edits (Database.vcs, including the grown `.pgpatch` / `.pgdata` area). Front ends call
// db_apply_image_edits right after opening the program and before the analysis.
#include "db/db.h"
#include "core/file.h"
#include "export/grow.h"
#include "fmt/memmap.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

bool db_add_memmap_edit(Database* db, const char* spec, u8 src) {
    if (!spec || !spec[0] || strlen(spec) > 1000) return false;
    for (const u8* p = (const u8*)spec; *p; ++p)
        if (*p < 0x20) return false;
    const Vec<UserRec>& t = db->tables[UT_MEMMAP];
    const Rva seq = t.count ? t.data[t.count - 1].rva + 1 : 0;
    return db_set_record(db, UT_MEMMAP, seq, 0, spec, src);
}

namespace {
struct Args {
    char buf[1024];
    char* v[8];
    u32 n;
    const char* rest;           // everything after the 4th word (file paths may hold spaces)
};
}  // namespace

static void split_args(const char* spec, Args* a) {
    strncpy_s(a->buf, spec, _TRUNCATE);
    a->n = 0;
    a->rest = "";
    char* p = a->buf;
    while (*p && a->n < 8) {
        while (*p == ' ') ++p;
        if (!*p) break;
        if (a->n == 4) { a->rest = spec + (p - a->buf); }
        a->v[a->n++] = p;
        while (*p && *p != ' ') ++p;
        if (*p) *p++ = 0;
    }
}

static u64 hex(const char* s) { return s ? _strtoui64(s, nullptr, 16) : 0; }

// Reject UNC (\\server\share, //server/share) and Windows device / extended (\??\, \\?\, \\.\) paths.
static bool is_unsafe_path(const char* p) {
    if (!p || !p[0]) return true;
    if ((p[0] == '\\' || p[0] == '/') && (p[1] == '\\' || p[1] == '/')) return true;
    if ((p[0] == '\\' || p[0] == '/') && p[1] == '?' && p[2] == '?' && (p[3] == '\\' || p[3] == '/')) return true;
    return false;
}

bool db_apply_memmap_edit(Image* img, Arena* arena, const char* spec, char* err, u32 err_cap) {
    Args a;
    split_args(spec, &a);
    if (!a.n) { snprintf(err, err_cap, "empty memory map edit"); return false; }
    const char* op = a.v[0];
    auto arg = [&](u32 i) { return i < a.n ? a.v[i] : nullptr; };
    if (!strcmp(op, "add") && a.n >= 5)
        return memmap_add_block(img, arena, hex(arg(1)), (u32)hex(arg(2)), nullptr, 0, (u32)hex(arg(3)), arg(4), err, err_cap);
    if (!strcmp(op, "file") && a.n >= 5) {
        if (is_unsafe_path(a.rest)) {
            snprintf(err, err_cap, "unsafe file path in memory map edit");
            return false;
        }
        wchar_t path[1024];
        if (!wide_from_utf8(path, 1024, a.rest)) {
            snprintf(err, err_cap, "invalid file path in memory map edit");
            return false;
        }
        return memmap_add_file(img, arena, hex(arg(1)), path, 0, 0, (u32)hex(arg(2)), arg(3), err, err_cap);
    }
    if (!strcmp(op, "split") && a.n >= 2) return memmap_split(img, arena, hex(arg(1)), a.n >= 3 && strcmp(arg(2), "-") ? arg(2) : nullptr, err, err_cap);
    if (!strcmp(op, "rebase") && a.n >= 2) return memmap_rebase(img, hex(arg(1)), err, err_cap);
    if (!strcmp(op, "flags") && a.n >= 3) return memmap_set_flags(img, (u32)hex(arg(1)), (u32)hex(arg(2)));
    if (!strcmp(op, "rename") && a.n >= 3) return memmap_rename(img, (u32)hex(arg(1)), arg(2));
    if (!strcmp(op, "remove") && a.n >= 2) return memmap_remove(img, (u32)hex(arg(1)));
    snprintf(err, err_cap, "unknown memory map edit '%s'", spec);
    return false;
}

u32 db_apply_image_edits(const Database* db, Program* p, char* warn, u32 warn_cap) {
    u32 failed = 0;
    if (warn_cap) warn[0] = 0;
    const Vec<UserRec>& mm = db->tables[UT_MEMMAP];
    for (u32 i = 0; i < mm.count; ++i) {
        char err[200];
        if (!db_apply_memmap_edit(&p->img, &p->arena, db_str(db, mm.data[i].v0), err, sizeof(err))) {
            if (!failed && warn_cap) snprintf(warn, warn_cap, "memory map edit %u: %s", i, err);
            ++failed;
        }
    }
    const Vec<UserRec>& pt = db->tables[UT_PATCH];
    for (u32 i = 0; i < pt.count; ++i)
        if (pt.data[i].rva < p->img.mem_size) p->img.mem[pt.data[i].rva] = (u8)pt.data[i].v0;
    if (db->vcs.changes.count > 0) {
        PatchSet ps = {};
        Rva grow_rva = RVA_NONE;
        Vec<u8> grow_sec = {};
        Vec<GrowSpan> grow_rw = {};
        Vec<GrowReloc> relocs = {};
        char err[200] = {};
        if (!vcs_build_effective(&db->vcs, &p->img, &ps, &grow_rva, &grow_sec, &grow_rw, &relocs, err, sizeof(err))) {
            if (!failed && warn && warn_cap) snprintf(warn, warn_cap, "patch history: %s", err);
            ++failed;
        } else {
            if (grow_sec.count > 0 && grow_rva != RVA_NONE) {
                if (!grow_apply_to_image(&p->img, &p->arena, grow_rva, grow_sec.data, grow_sec.count, grow_rw.data, grow_rw.count,
                                         err, sizeof(err))) {
                    if (!failed && warn && warn_cap) snprintf(warn, warn_cap, "patch section: %s", err);
                    ++failed;
                }
            }
            for (u32 i = 0; i < ps.patches.count; ++i) {
                const Patch& patch = ps.patches.data[i];
                if (patch.rva < p->img.mem_size && patch.len <= p->img.mem_size - patch.rva)
                    memcpy(p->img.mem + patch.rva, patch_new(&ps, patch), patch.len);
            }
        }
        patch_free(&ps);
        vec_free(&grow_sec);
        vec_free(&grow_rw);
        vec_free(&relocs);
    }
    return failed;
}
