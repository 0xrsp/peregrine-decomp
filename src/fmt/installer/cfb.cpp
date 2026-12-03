// Compound File Binary reader (MS-CFB), see cfb.h.
#include "fmt/installer/cfb.h"
#include "fmt/ct.h"
#include "core/arena.h"
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

namespace {

constexpr u32 FREESECT = 0xFFFFFFFFu;
constexpr u32 MAXREGSECT = 0xFFFFFFFAu;
constexpr u32 MAX_ENTRIES = 1u << 20;           // 128 MiB of directory
constexpr u32 MINI_SHIFT = 6;                   // 64-byte mini sectors (MS-CFB requires 6)

u16 rd16(const u8* p) { return (u16)(p[0] | p[1] << 8); }
u32 rd32(const u8* p) { return (u32)p[0] | (u32)p[1] << 8 | (u32)p[2] << 16 | (u32)p[3] << 24; }

void warn(CfbFile* f, const char* fmt, ...) {
    const size_t used = strlen(f->warnings);
    if (used + 8 >= sizeof(f->warnings) || strstr(f->warnings, fmt)) return;
    if (used) { f->warnings[used] = ';'; f->warnings[used + 1] = ' '; f->warnings[used + 2] = 0; }
    const size_t at = strlen(f->warnings);
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(f->warnings + at, sizeof(f->warnings) - at, fmt, ap);
    va_end(ap);
}

// File bytes of sector `s` (clipped to the file end); null when it starts past the end.
const u8* sector_ptr(const CfbFile* f, u32 s, u32* avail) {
    const u64 off = ((u64)s + 1) << f->sector_shift;
    if (s >= f->sector_count || off >= f->size) return nullptr;
    const u64 left = f->size - off;
    *avail = left < f->sector_size ? (u32)left : f->sector_size;
    return f->data + off;
}

u32 fat_next(const CfbFile* f, u32 s) { return s < f->fat_count ? f->fat[s] : FREESECT; }
u32 minifat_next(const CfbFile* f, u32 s) { return s < f->minifat_count ? f->minifat[s] : FREESECT; }

// Cumulative cap on non-contiguous / mini-stream copies per compound file (prevents cyclic / aliased FAT amplification).
u64 copy_limit(const CfbFile* f) {
    const u64 cap = f->size <= CT_BUDGET_DEFAULT / 8 ? f->size * 8 : CT_BUDGET_DEFAULT;
    return cap < 16 * MiB ? 16 * MiB : cap;
}

// Bytes of a regular-sector chain (at most `want`). Contiguous chains point into the file.
bool read_chain(const CfbFile* f, u32 start, u64 want, Arena* arena, const u8** out, u64* got, bool* truncated) {
    *out = nullptr;
    *got = 0;
    *truncated = false;
    if (!want) return true;
    // Contiguous run?
    u64 run = 0;
    u32 s = start, steps = 0;
    bool contiguous = true;
    while (run < want) {
        if (s > MAXREGSECT || s >= f->sector_count) { contiguous = false; break; }
        u32 avail = 0;
        if (!sector_ptr(f, s, &avail)) { contiguous = false; break; }
        run += avail;
        if (run >= want) break;
        if (avail < f->sector_size) { contiguous = false; break; }
        const u32 next = fat_next(f, s);
        if (next != s + 1 || ++steps > f->sector_count) { contiguous = false; break; }
        s = next;
    }
    if (contiguous && start < f->sector_count) {
        *out = f->data + (((u64)start + 1) << f->sector_shift);
        *got = want;
        return true;
    }
    const u64 cap_bytes = (u64)f->sector_count << f->sector_shift;
    const u64 target = want < cap_bytes ? want : cap_bytes;
    const u64 file_cap = copy_limit(f);
    const u64 file_left = f->copy_used < file_cap ? file_cap - f->copy_used : 0;
    const u64 budget_left = ct_budget_cap(target);
    u64 lim = target;
    if (lim > file_left) lim = file_left;
    if (lim > budget_left) lim = budget_left;
    const u64 probe_lim = lim < target ? lim + 1 : target;
    u64 actual = 0;
    s = start;
    for (u32 n = 0; actual < probe_lim; ++n) {
        u32 avail = 0;
        if (s > MAXREGSECT || !sector_ptr(f, s, &avail) || n > f->sector_count) break;
        const u64 take = probe_lim - actual < avail ? probe_lim - actual : avail;
        actual += take;
        if (avail < f->sector_size) break;
        s = fat_next(f, s);
    }
    if (actual > lim) {
        f->copy_used += lim;
        ct_budget_charge(actual, f->size);
        return false;
    }
    if (!actual) {
        static const u8 empty[1] = { 0 };
        *out = empty;
        *got = 0;
        *truncated = true;
        return true;
    }
    f->copy_used += actual;
    if (!ct_budget_charge(actual, f->size)) return false;
    u8* buf = (u8*)arena_push(arena, actual, 8);
    if (!buf) return false;
    u64 pos = 0;
    s = start;
    for (u32 n = 0; pos < actual; ++n) {
        u32 avail = 0;
        const u8* p = s <= MAXREGSECT ? sector_ptr(f, s, &avail) : nullptr;
        if (!p || n > f->sector_count) break;
        const u64 take = actual - pos < avail ? actual - pos : avail;
        memcpy(buf + pos, p, (size_t)take);
        pos += take;
        if (avail < f->sector_size) break;
        s = fat_next(f, s);
    }
    *out = buf;
    *got = pos;
    *truncated = pos < want;
    return true;
}

// Bytes of a mini-sector chain (copied: mini sectors are 64 bytes).
bool read_mini_chain(const CfbFile* f, u32 start, u64 want, Arena* arena, const u8** out, u64* got, bool* truncated) {
    *out = nullptr;
    *got = 0;
    *truncated = false;
    if (!want) return true;
    const u64 mini_count = f->ministream_size >> MINI_SHIFT;
    const u64 cap_bytes = mini_count << MINI_SHIFT;
    const u64 target = want < cap_bytes ? want : cap_bytes;
    const u64 file_cap = copy_limit(f);
    const u64 file_left = f->copy_used < file_cap ? file_cap - f->copy_used : 0;
    const u64 budget_left = ct_budget_cap(target);
    u64 lim = target;
    if (lim > file_left) lim = file_left;
    if (lim > budget_left) lim = budget_left;
    const u64 probe_lim = lim < target ? lim + 1 : target;
    u64 actual = 0;
    u32 s = start;
    for (u64 n = 0; actual < probe_lim && s < mini_count && n <= mini_count; ++n) {
        const u64 take = probe_lim - actual < 64 ? probe_lim - actual : 64;
        actual += take;
        s = minifat_next(f, s);
    }
    if (actual > lim) {
        f->copy_used += lim;
        ct_budget_charge(actual, f->size);
        return false;
    }
    if (!actual) {
        static const u8 empty[1] = { 0 };
        *out = empty;
        *got = 0;
        *truncated = true;
        return true;
    }
    f->copy_used += actual;
    if (!ct_budget_charge(actual, f->size)) return false;
    u8* buf = (u8*)arena_push(arena, actual, 8);
    if (!buf) return false;
    u64 pos = 0;
    s = start;
    for (u64 n = 0; pos < actual && s < mini_count && n <= mini_count; ++n) {
        const u64 take = actual - pos < 64 ? actual - pos : 64;
        memcpy(buf + pos, f->ministream + ((u64)s << MINI_SHIFT), (size_t)take);
        pos += take;
        s = minifat_next(f, s);
    }
    *out = buf;
    *got = pos;
    *truncated = pos < want;
    return true;
}

bool load_fat(CfbFile* f, const u8* hdr, Arena* arena) {
    const u32 per = f->sector_size / 4;
    u32 nfat = rd32(hdr + 0x2C);
    // Never more FAT sectors than the file could need (each covers `per` sectors).
    const u32 max_fat = f->sector_count / per + 2;
    if (nfat > max_fat) {
        warn(f, "FAT sector count %u too large", nfat);
        nfat = max_fat;
    }
    u32* list = arena_push_array<u32>(arena, (u64)nfat + 1);
    if (!list) return false;
    u32 have = 0;
    for (u32 i = 0; i < 109 && have < nfat; ++i) list[have++] = rd32(hdr + 0x4C + i * 4);
    u32 dif = rd32(hdr + 0x44);
    u32 steps = 0;
    while (have < nfat && dif <= MAXREGSECT) {
        u32 avail = 0;
        const u8* p = sector_ptr(f, dif, &avail);
        if (!p || avail < f->sector_size || ++steps > f->sector_count) {
            warn(f, "DIFAT chain broken");
            break;
        }
        for (u32 i = 0; i + 1 < per && have < nfat; ++i) list[have++] = rd32(p + i * 4);
        dif = rd32(p + (per - 1) * 4);
    }
    if (have < nfat) warn(f, "DIFAT lists %u of %u FAT sectors", have, nfat);
    u32* fat = arena_push_array<u32>(arena, (u64)have * per + 1);
    if (!fat) return false;
    for (u32 i = 0; i < have; ++i) {
        u32 avail = 0;
        const u8* p = list[i] <= MAXREGSECT ? sector_ptr(f, list[i], &avail) : nullptr;
        if (!p || avail < f->sector_size) {
            for (u32 k = 0; k < per; ++k) fat[i * per + k] = FREESECT;
            warn(f, "FAT sector out of range");
            continue;
        }
        for (u32 k = 0; k < per; ++k) fat[i * per + k] = rd32(p + k * 4);
    }
    f->fat = fat;
    f->fat_count = have * per;
    return true;
}

void decode_entry(const u8* p, CfbEntry* e, u16 major) {
    *e = {};
    u32 bytes = rd16(p + 0x40);
    if (bytes > 64) bytes = 64;
    u32 len = bytes >= 2 ? bytes / 2 - 1 : 0;
    for (u32 i = 0; i < 32; ++i) e->name[i] = rd16(p + i * 2);
    for (u32 i = 0; i < len; ++i)
        if (!e->name[i]) { len = i; break; }
    e->name_len = (u8)len;
    e->type = p[0x42];
    e->left = rd32(p + 0x44);
    e->right = rd32(p + 0x48);
    e->child = rd32(p + 0x4C);
    memcpy(e->clsid, p + 0x50, 16);
    e->start = rd32(p + 0x74);
    e->size = (u64)rd32(p + 0x78) | (major >= 4 ? (u64)rd32(p + 0x7C) << 32 : 0);
    e->parent = CFB_NONE;
}

// Every storage's children (in-order through the red-black tree with an explicit stack); storages are queued and
// expanded after their siblings. A visited mark per entry stops cycles and shared subtrees.
bool walk_tree(CfbFile* f, Arena* arena) {
    const u32 n = f->entry_count;
    f->order = arena_push_array<u32>(arena, (u64)n + 1);
    u32* stack = arena_push_array<u32>(arena, (u64)n + 1);
    u32* queue = arena_push_array<u32>(arena, (u64)n + 1);
    if (!f->order || !stack || !queue) return false;
    f->entries[0].reachable = 1;
    f->entries[0].depth = 0;
    u32 qh = 0, qt = 0;
    queue[qt++] = 0;
    bool bad = false;
    while (qh < qt) {
        const u32 storage = queue[qh++];
        const CfbEntry& st = f->entries[storage];
        if (st.depth >= CFB_MAX_DEPTH) { warn(f, "storages nested deeper than %u", CFB_MAX_DEPTH); continue; }
        u32 sp = 0;
        u32 cur = st.child;
        for (;;) {
            while (cur < n && !f->entries[cur].reachable && sp < n) {
                f->entries[cur].reachable = 2;          // on the stack
                stack[sp++] = cur;
                cur = f->entries[cur].left;
            }
            if (cur != CFB_NONE && (cur >= n || f->entries[cur].reachable)) bad = true;
            if (!sp) break;
            const u32 e = stack[--sp];
            CfbEntry& ce = f->entries[e];
            ce.reachable = 1;
            ce.parent = storage;
            ce.depth = (u8)(st.depth + 1);
            if (ce.type == CFB_STREAM || ce.type == CFB_STORAGE) {
                f->order[f->order_count++] = e;
                if (ce.type == CFB_STORAGE && qt < n) queue[qt++] = e;
            }
            cur = ce.right;
        }
    }
    if (bad) warn(f, "directory tree has bad or repeated links");
    return true;
}

}  // namespace

bool cfb_detect(const u8* d, u64 n) {
    static const u8 sig[8] = { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 };
    if (n < 512 || memcmp(d, sig, 8)) return false;
    const u16 major = rd16(d + 0x1A), shift = rd16(d + 0x1E);
    return rd16(d + 0x1C) == 0xFFFE && ((major == 3 && shift == 9) || (major == 4 && shift == 12));
}

bool cfb_open(const u8* d, u64 n, Arena* arena, CfbFile* out, char* err, u32 err_cap) {
    *out = {};
    CfbFile* f = out;
    if (!cfb_detect(d, n)) {
        snprintf(err, err_cap, "not a compound file");
        return false;
    }
    f->data = d;
    f->size = n;
    f->major = rd16(d + 0x1A);
    f->sector_shift = rd16(d + 0x1E);
    f->sector_size = 1u << f->sector_shift;
    if (rd16(d + 0x20) != MINI_SHIFT) warn(f, "mini sector shift %u (expected 6)", rd16(d + 0x20));
    f->mini_cutoff = rd32(d + 0x38);
    if (f->mini_cutoff != 4096) {
        warn(f, "mini stream cutoff %u (expected 4096)", f->mini_cutoff);
        if (f->mini_cutoff > (1u << 20)) f->mini_cutoff = 4096;
    }
    const u64 body = n > f->sector_size ? n - f->sector_size : 0;
    const u64 count = (body + f->sector_size - 1) >> f->sector_shift;
    f->sector_count = count > MAXREGSECT ? MAXREGSECT : (u32)count;
    if (!load_fat(f, d, arena)) { snprintf(err, err_cap, "out of memory"); return false; }

    // Directory: a regular chain; its length is unknown up front (v3 has no count), so follow it.
    const u32 dir_start = rd32(d + 0x30);
    u32 dir_sectors = 0;
    for (u32 s = dir_start; s <= MAXREGSECT && s < f->sector_count && dir_sectors <= f->sector_count; s = fat_next(f, s))
        ++dir_sectors;
    if (dir_sectors > f->sector_count) warn(f, "directory chain has a cycle");
    u64 dir_bytes = (u64)dir_sectors << f->sector_shift;
    if (dir_bytes / 128 > MAX_ENTRIES) dir_bytes = (u64)MAX_ENTRIES * 128;
    const u8* dir = nullptr;
    u64 dir_got = 0;
    bool trunc = false;
    if (!read_chain(f, dir_start, dir_bytes, arena, &dir, &dir_got, &trunc)) { snprintf(err, err_cap, "out of memory"); return false; }
    f->entry_count = (u32)(dir_got / 128);
    if (!f->entry_count) {
        snprintf(err, err_cap, "compound file has no directory");
        return false;
    }
    f->entries = arena_push_array<CfbEntry>(arena, f->entry_count);
    if (!f->entries) { snprintf(err, err_cap, "out of memory"); return false; }
    for (u32 i = 0; i < f->entry_count; ++i) decode_entry(dir + (u64)i * 128, &f->entries[i], f->major);
    if (f->entries[0].type != CFB_ROOT) warn(f, "first directory entry is not the root");

    // Mini FAT (regular chain) and mini stream (the root entry's regular chain).
    const u32 mf_start = rd32(d + 0x3C);
    if (mf_start <= MAXREGSECT) {
        const u64 want = (u64)rd32(d + 0x40) << f->sector_shift;
        const u8* p = nullptr;
        u64 got = 0;
        if (!read_chain(f, mf_start, want, arena, &p, &got, &trunc)) { snprintf(err, err_cap, "out of memory"); return false; }
        if (trunc) warn(f, "mini FAT truncated");
        u32* mf = arena_push_array<u32>(arena, got / 4 + 1);
        if (!mf) { snprintf(err, err_cap, "out of memory"); return false; }
        for (u64 i = 0; i < got / 4; ++i) mf[i] = rd32(p + i * 4);
        f->minifat = mf;
        f->minifat_count = (u32)(got / 4);
    }
    const CfbEntry& root = f->entries[0];
    if (root.size && root.start <= MAXREGSECT) {
        const u64 cap = (u64)f->sector_count << f->sector_shift;
        if (!read_chain(f, root.start, root.size < cap ? root.size : cap, arena, &f->ministream, &f->ministream_size, &trunc)) {
            snprintf(err, err_cap, "out of memory");
            return false;
        }
        if (trunc || root.size > cap) warn(f, "mini stream truncated");
    }
    if (!walk_tree(f, arena)) { snprintf(err, err_cap, "out of memory"); return false; }
    return true;
}

bool cfb_stream(const CfbFile* f, u32 index, Arena* arena, u64 cap, const u8** out, u64* out_size, bool* truncated) {
    *out = nullptr;
    *out_size = 0;
    bool trunc = false;
    if (truncated) *truncated = false;
    if (index >= f->entry_count || f->entries[index].type != CFB_STREAM) return false;
    const CfbEntry& e = f->entries[index];
    const u64 want = e.size < cap ? e.size : cap;
    bool ok;
    if (e.size < f->mini_cutoff)
        ok = read_mini_chain(f, e.start, want, arena, out, out_size, &trunc);
    else
        ok = read_chain(f, e.start, want, arena, out, out_size, &trunc);
    if (truncated) *truncated = trunc;
    return ok;
}

u32 cfb_find_child(const CfbFile* f, u32 parent, const u16* name, u32 len) {
    for (u32 i = 0; i < f->order_count; ++i) {
        const CfbEntry& e = f->entries[f->order[i]];
        if (e.parent == parent && e.name_len == len && !memcmp(e.name, name, len * 2)) return f->order[i];
    }
    return CFB_NONE;
}

u32 cfb_name_utf8(const CfbEntry* e, char* out, u32 cap) {
    u32 o = 0;
    if (!cap) return 0;
    for (u32 i = 0; i < e->name_len; ++i) {
        u32 c = e->name[i];
        if (c >= 0xD800 && c < 0xDC00 && i + 1 < e->name_len && e->name[i + 1] >= 0xDC00 && e->name[i + 1] < 0xE000) {
            c = 0x10000 + ((c - 0xD800) << 10) + (e->name[i + 1] - 0xDC00);
            ++i;
        } else if (c >= 0xD800 && c < 0xE000) {
            c = 0xFFFD;
        }
        u8 b[4];
        u32 k;
        if (c < 0x80) { b[0] = (u8)c; k = 1; }
        else if (c < 0x800) { b[0] = (u8)(0xC0 | c >> 6); b[1] = (u8)(0x80 | (c & 0x3F)); k = 2; }
        else if (c < 0x10000) { b[0] = (u8)(0xE0 | c >> 12); b[1] = (u8)(0x80 | ((c >> 6) & 0x3F)); b[2] = (u8)(0x80 | (c & 0x3F)); k = 3; }
        else { b[0] = (u8)(0xF0 | c >> 18); b[1] = (u8)(0x80 | ((c >> 12) & 0x3F)); b[2] = (u8)(0x80 | ((c >> 6) & 0x3F)); b[3] = (u8)(0x80 | (c & 0x3F)); k = 4; }
        if (o + k >= cap) break;
        memcpy(out + o, b, k);
        o += k;
    }
    out[o] = 0;
    return o;
}
