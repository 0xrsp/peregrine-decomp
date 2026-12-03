// Patch model, quick patches and patched-file export.
#include "export/patch.h"
#include "arch/zyd.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void patch_free(PatchSet* ps) {
    vec_free(&ps->patches);
    vec_free(&ps->bytes);
    ps->dead = 0;
}

u32 patch_find(const PatchSet* ps, Rva rva) {
    u32 lo = 0, hi = ps->patches.count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        const Patch& p = ps->patches.data[mid];
        if (rva < p.rva) hi = mid;
        else if (rva - p.rva >= p.len) lo = mid + 1;
        else return mid;
    }
    return 0xFFFFFFFFu;
}

// First patch whose end (exclusive) is >= rva, i.e. that overlaps or touches [rva, ...).
static u32 first_touching(const PatchSet* ps, Rva rva) {
    u32 lo = 0, hi = ps->patches.count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        const Patch& p = ps->patches.data[mid];
        if ((u64)p.rva + p.len < rva) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}

static void compact(PatchSet* ps) {
    if (ps->dead < 4096 || ps->dead * 2 < ps->bytes.count) return;
    Vec<u8> fresh = {};
    if (!vec_reserve(&fresh, ps->bytes.count - ps->dead)) return;
    for (u32 i = 0; i < ps->patches.count; ++i) {
        Patch& p = ps->patches.data[i];
        memcpy(fresh.data + fresh.count, ps->bytes.data + p.off, (size_t)p.len * 2);
        p.off = fresh.count;
        fresh.count += p.len * 2;
    }
    vec_free(&ps->bytes);
    ps->bytes = fresh;
    ps->dead = 0;
}

static bool insert_patch(PatchSet* ps, u32 at, Rva rva, const u8* old_bytes, const u8* new_bytes, u32 len) {
    if ((u64)ps->bytes.count + (u64)len * 2 > 0xFFFFFFFFull || ps->patches.count == 0xFFFFFFFFu) return false;
    if (!vec_reserve(&ps->bytes, ps->bytes.count + len * 2) || !vec_reserve(&ps->patches, ps->patches.count + 1)) return false;
    const u32 off = ps->bytes.count;
    memcpy(ps->bytes.data + off, old_bytes, len);
    memcpy(ps->bytes.data + off + len, new_bytes, len);
    ps->bytes.count += len * 2;
    memmove(ps->patches.data + at + 1, ps->patches.data + at, (size_t)(ps->patches.count - at) * sizeof(Patch));
    ps->patches.data[at] = { rva, len, off };
    ++ps->patches.count;
    return true;
}

static void remove_patches(PatchSet* ps, u32 first, u32 last) {
    for (u32 i = first; i < last; ++i) ps->dead += ps->patches.data[i].len * 2;
    memmove(ps->patches.data + first, ps->patches.data + last, (size_t)(ps->patches.count - last) * sizeof(Patch));
    ps->patches.count -= last - first;
}

bool patch_write(PatchSet* ps, const Image* img, Rva rva, const u8* data, u32 len, char* err, u32 err_cap) {
    if (!len) return true;
    if (rva >= img->mem_size || len > img->mem_size - rva) {
        snprintf(err, err_cap, "patch at 0x%llX (+%u) is outside the image", (unsigned long long)(img->base + rva), len);
        return false;
    }
    u32 lo = rva, hi = rva + len;
    const u32 first = first_touching(ps, rva);
    u32 last = first;
    while (last < ps->patches.count && ps->patches.data[last].rva <= hi) {
        const Patch& p = ps->patches.data[last];
        if (p.rva < lo) lo = p.rva;
        if (p.rva + p.len > hi) hi = p.rva + p.len;
        ++last;
    }
    u8* merged = (u8*)malloc(hi - lo);
    if (!merged) { snprintf(err, err_cap, "out of memory"); return false; }
    memcpy(merged, img->mem + lo, hi - lo);
    for (u32 i = first; i < last; ++i) {
        const Patch& p = ps->patches.data[i];
        memcpy(merged + (p.rva - lo), patch_new(ps, p), p.len);
    }
    memcpy(merged + (rva - lo), data, len);
    // Trim bytes equal to the original at both ends.
    u32 b = lo, e = hi;
    while (b < e && merged[b - lo] == img->mem[b]) ++b;
    while (e > b && merged[e - 1 - lo] == img->mem[e - 1]) --e;
    remove_patches(ps, first, last);
    bool ok = true;
    if (b < e) ok = insert_patch(ps, first, b, img->mem + b, merged + (b - lo), e - b);
    free(merged);
    if (!ok) { snprintf(err, err_cap, "out of memory"); return false; }
    compact(ps);
    return true;
}

void patch_revert(PatchSet* ps, const Image* img, Rva rva, u32 len) {
    (void)img;
    if (!len) return;
    const u64 end = (u64)rva + len;
    u32 i = first_touching(ps, rva);
    while (i < ps->patches.count && ps->patches.data[i].rva < end) {
        const Patch p = ps->patches.data[i];
        const u64 pend = (u64)p.rva + p.len;
        if (pend <= rva) { ++i; continue; }
        // Keep the parts of p outside [rva, end).
        const u32 left = p.rva < rva ? rva - p.rva : 0;
        const u32 right = pend > end ? (u32)(pend - end) : 0;
        u8* tmp = (u8*)malloc((size_t)(left + right) * 2 + 1);
        if (!tmp) return;
        memcpy(tmp, patch_old(ps, p), left);
        memcpy(tmp + left, patch_new(ps, p), left);
        memcpy(tmp + left * 2, patch_old(ps, p) + p.len - right, right);
        memcpy(tmp + left * 2 + right, patch_new(ps, p) + p.len - right, right);
        remove_patches(ps, i, i + 1);
        u32 at = i;
        if (left && insert_patch(ps, at, p.rva, tmp, tmp + left, left)) ++at;
        if (right && insert_patch(ps, at, (Rva)end, tmp + left * 2, tmp + left * 2 + right, right)) ++at;
        free(tmp);
        i = at;
    }
    compact(ps);
}

bool patch_read(const PatchSet* ps, const Image* img, Rva rva, u8* out, u32 len) {
    bool inside = true;
    for (u32 k = 0; k < len; ++k) {
        const u64 r = (u64)rva + k;
        if (r >= img->mem_size) { out[k] = 0; inside = false; }
        else out[k] = img->mem[r];
    }
    for (u32 i = first_touching(ps, rva); i < ps->patches.count; ++i) {
        const Patch& p = ps->patches.data[i];
        if ((u64)p.rva >= (u64)rva + len) break;
        const u64 b = p.rva > rva ? p.rva : rva;
        const u64 e = (u64)p.rva + p.len < (u64)rva + len ? (u64)p.rva + p.len : (u64)rva + len;
        if (b < e) memcpy(out + (b - rva), patch_new(ps, p) + (b - p.rva), (size_t)(e - b));
    }
    return inside;
}

// ---- quick patches ----

void nop_fill(u8* out, u32 len) {
    if (len) ZydisEncoderNopFill(out, len);
}

static bool is_legacy_prefix(u8 b) {
    return b == 0x26 || b == 0x2E || b == 0x36 || b == 0x3E || b == 0x64 || b == 0x65 || b == 0x66 || b == 0x67 ||
           b == 0xF0 || b == 0xF2 || b == 0xF3;
}

u32 quick_patch_bytes(const PatchSet* ps, const Image* img, Rva rva, u8 kind, u8* out, char* err, u32 err_cap) {
    u8 code[15];
    patch_read(ps, img, rva, code, sizeof(code));
    const u32 avail = rva < img->mem_size ? (img->mem_size - rva < 15 ? img->mem_size - rva : 15) : 0;
    ZydisDecoder dec;
    zyd_decoder(&dec, img->arch);
    ZydisDecodedInstruction in;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
    if (!avail || !ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, code, avail, &in, ops))) {
        snprintf(err, err_cap, "no instruction at 0x%llX", (unsigned long long)(img->base + rva));
        return 0;
    }
    const u32 len = in.length;
    if (kind == QP_NOP) {
        nop_fill(out, len);
        return len;
    }
    if (in.meta.category != ZYDIS_CATEGORY_COND_BR) {
        snprintf(err, err_cap, "%s at 0x%llX is not a conditional branch", ZydisMnemonicGetString(in.mnemonic),
                 (unsigned long long)(img->base + rva));
        return 0;
    }
    if (kind == QP_NEVER) {
        nop_fill(out, len);
        return len;
    }
    u32 op = 0;
    while (op < len && is_legacy_prefix(code[op])) ++op;
    if (img->arch == ARCH_X64 && op < len && (code[op] & 0xF0) == 0x40) ++op;
    const bool short_jcc = op < len && code[op] >= 0x70 && code[op] <= 0x7F;
    const bool near_jcc = op + 1 < len && code[op] == 0x0F && code[op + 1] >= 0x80 && code[op + 1] <= 0x8F;
    if (kind == QP_INVERT) {
        if (!short_jcc && !near_jcc) {
            snprintf(err, err_cap, "%s has no inverse", ZydisMnemonicGetString(in.mnemonic));
            return 0;
        }
        memcpy(out, code, len);
        out[short_jcc ? op : op + 1] ^= 1;
        return len;
    }
    // QP_ALWAYS: jmp to the same target, padded with NOPs.
    ZyanU64 target = 0;
    const u64 va = img->base + rva;
    if (!ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&in, &ops[0], va, &target))) {
        snprintf(err, err_cap, "can't compute the branch target");
        return 0;
    }
    const i64 rel8 = (i64)(target - (va + 2));
    const i64 rel32 = (i64)(target - (va + 5));
    if (rel8 >= -128 && rel8 <= 127) {
        out[0] = 0xEB;
        out[1] = (u8)(i8)rel8;
        nop_fill(out + 2, len - 2);
    } else if (len >= 5 && rel32 >= INT32_MIN && rel32 <= INT32_MAX) {
        out[0] = 0xE9;
        const i32 r = (i32)rel32;
        memcpy(out + 1, &r, 4);
        nop_fill(out + 5, len - 5);
    } else {
        snprintf(err, err_cap, "target out of range for a %u-byte jump", len);
        return 0;
    }
    return len;
}

bool quick_patch(PatchSet* ps, const Image* img, Rva rva, u8 kind, char* err, u32 err_cap) {
    u8 out[15];
    const u32 n = quick_patch_bytes(ps, img, rva, kind, out, err, err_cap);
    return n && patch_write(ps, img, rva, out, n, err, err_cap);
}

bool patch_nop_range(PatchSet* ps, const Image* img, Rva rva, u32 len, char* err, u32 err_cap) {
    u8* buf = (u8*)malloc(len ? len : 1);
    if (!buf) { snprintf(err, err_cap, "out of memory"); return false; }
    nop_fill(buf, len);
    const bool ok = patch_write(ps, img, rva, buf, len, err, err_cap);
    free(buf);
    return ok;
}

// ---- export ----

// File-backed run starting at rva: returns its length (0 = no backing) and the file offset.
static u32 file_run(const Image* img, Rva rva, u64* off) {
    // Later segments win where they overlap, like the loader.
    for (u32 i = img->seg_count; i-- > 0;) {
        const Segment& s = img->segs[i];
        if (rva >= s.rva && rva - s.rva < s.vsize) {
            const u32 d = rva - s.rva;
            if (d >= s.file_size) return 0;
            *off = (u64)s.file_off + d;
            return s.file_size - d;
        }
    }
    if (img->format == FMT_PE) {            // headers are mapped 1:1 below the first section
        Rva first = img->mem_size;
        for (u32 i = 0; i < img->seg_count; ++i)
            if (img->segs[i].rva < first) first = img->segs[i].rva;
        if (rva < first) {
            *off = rva;
            return first - rva;
        }
    }
    return 0;
}

bool patch_file_offset(const Image* img, Rva rva, u64* off) {
    u64 o = 0;
    if (!file_run(img, rva, &o)) return false;
    if (o >= img->file_size) return false;
    *off = o;
    return true;
}

static u32 rd32(const u8* p) { u32 v; memcpy(&v, p, 4); return v; }
static u16 rd16(const u8* p) { u16 v; memcpy(&v, p, 2); return v; }

bool pe_checksum_offset(const u8* file, u64 size, u64* off) {
    if (size < 0x40 || file[0] != 'M' || file[1] != 'Z') return false;
    const u64 pe = rd32(file + 0x3C);
    if (pe + 24 + 68 > size || memcmp(file + pe, "PE\0\0", 4)) return false;
    const u16 magic = rd16(file + pe + 24);
    if (magic != 0x10B && magic != 0x20B) return false;
    *off = pe + 24 + 64;
    return true;
}

// Size of the security (Authenticode) data directory, 0 if none.
static u32 pe_security_size(const u8* file, u64 size) {
    u64 ck;
    if (!pe_checksum_offset(file, size, &ck)) return 0;
    const u64 opt = ck - 64;
    const bool pe64 = rd16(file + opt) == 0x20B;
    const u64 nrva_off = opt + (pe64 ? 108 : 92);
    const u64 dirs = opt + (pe64 ? 112 : 96);
    if (nrva_off + 4 > size || rd32(file + nrva_off) < 5 || dirs + 5 * 8 > size) return 0;
    return rd32(file + dirs + 4 * 8 + 4);
}

u32 pe_checksum(const u8* file, u64 size, u64 checksum_off) {
    u64 sum = 0;
    for (u64 i = 0; i < size; i += 2) {
        if (i == checksum_off || i == checksum_off + 2) continue;
        u32 w = file[i];
        if (i + 1 < size) w |= (u32)file[i + 1] << 8;
        sum += w;
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    sum = (sum & 0xFFFF) + (sum >> 16);
    return (u32)(sum + size);
}

static void add_warn(char* warn, u32 cap, const char* text) {
    if (!warn || !cap) return;
    const size_t n = strlen(warn);
    snprintf(warn + n, cap - n, "%s%s", n ? "; " : "", text);
}

bool patch_apply(const PatchSet* ps, const Image* img, const u8* file, u64 size, u8* out, char* err, u32 err_cap,
                 char* warn, u32 warn_cap) {
    if (warn && warn_cap) warn[0] = 0;
    memcpy(out, file, size);
    for (u32 i = 0; i < ps->patches.count; ++i) {
        const Patch& p = ps->patches.data[i];
        const u8* src = patch_new(ps, p);
        u32 done = 0;
        while (done < p.len) {
            const Rva rva = p.rva + done;
            u64 off = 0;
            u32 run = file_run(img, rva, &off);
            if (!run || off >= size) {
                snprintf(err, err_cap, "0x%llX has no bytes in the file (zero-filled / uninitialized memory)",
                         (unsigned long long)(img->base + rva));
                return false;
            }
            if (run > p.len - done) run = p.len - done;
            if (run > size - off) run = (u32)(size - off);
            memcpy(out + off, src + done, run);
            done += run;
        }
    }
    if (img->format == FMT_PE) {
        u64 ck;
        if (pe_checksum_offset(out, size, &ck)) {
            const u32 sum = pe_checksum(out, size, ck);
            memcpy(out + ck, &sum, 4);
        }
        if (ps->patches.count && pe_security_size(out, size)) add_warn(warn, warn_cap, "Authenticode signature is now invalid");
    } else if (img->format == FMT_MACHO && ps->patches.count) {
        add_warn(warn, warn_cap, "Mach-O code signature (if any) is now invalid");
    }
    return true;
}

bool patch_write_file(const PatchSet* ps, const Image* img, const u8* file, u64 size, const wchar_t* path,
                      char* err, u32 err_cap, char* warn, u32 warn_cap) {
    if (size > 0xFFFFFFFFull) { snprintf(err, err_cap, "file too large"); return false; }
    u8* out = (u8*)VirtualAlloc(nullptr, size ? size : 1, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!out) { snprintf(err, err_cap, "out of memory"); return false; }
    bool ok = patch_apply(ps, img, file, size, out, err, err_cap, warn, warn_cap);
    if (ok) {
        wchar_t tmp[1100];
        if (wcslen(path) > 1024) { snprintf(err, err_cap, "path too long"); ok = false; }
        else {
            swprintf(tmp, ARRAY_COUNT(tmp), L"%s.tmp", path);
            HANDLE h = CreateFileW(tmp, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
            DWORD written = 0;
            ok = h != INVALID_HANDLE_VALUE && WriteFile(h, out, (DWORD)size, &written, nullptr) && written == size;
            if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
            if (ok) ok = MoveFileExW(tmp, path, MOVEFILE_REPLACE_EXISTING) != 0;
            if (!ok) {
                snprintf(err, err_cap, "can't write the file (error %lu)", GetLastError());
                DeleteFileW(tmp);
            }
        }
    }
    VirtualFree(out, 0, MEM_RELEASE);
    return ok;
}
