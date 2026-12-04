// dyld shared cache images (DESIGN.md §6.10): single-file and split caches (.01 / .02 ... sub-caches matched by UUID,
// local symbols from .symbols). An image is extracted into a thin Mach-O in the arena: its segments (with the
// cache's slide info applied to the data pointers) and the linkedit ranges its load commands use, with every file
// offset rewritten, so the normal loader reads it like any dylib. After loading, pointers / stubs that lead into
// other images are named from those images' export tries.
#include "fmt/macho_internal.h"
#include <stdio.h>
#include <stdlib.h>

static constexpr u32 MAX_FILES = 64, MAX_MAPS = 512, MAX_SEGS = 64, MAX_PIECES = 32;
static constexpr u64 MAX_THIN = 1ull << 31;        // one extracted image: segments + the linkedit ranges it uses
static constexpr u32 MAX_IMAGES = 1u << 16;
static constexpr u32 MAX_SLIDE_EXTRAS = 256;       // max extra chains per page in slide info v2
static constexpr u32 MAX_SLIDE_CHAINS = 1u << 20;  // max slide_chain invocations per apply_slide
static constexpr u64 MAX_SLIDE_STEPS = 1ull << 23; // max chain steps per apply_slide

struct CacheFile {
    const u8* d; u64 size;
};

struct CacheMap {
    u64 addr, size, off;            // off: in files[file]
    u64 slide_off, slide_size;      // slide info in files[file], 0 = none
    u32 file;
};

namespace {
struct ImageExports {               // export trie of another image, decoded on first use
    u64 lo, hi;                     // __TEXT range
    const u8* trie; u32 trie_size;
    bool decoded;
    u32 first, count;               // into DyldCache.exp
};
struct ExpEntry {
    u64 addr;
    const char* name;               // raw, arena
};
}  // namespace

struct DyldCache {
    CacheFile files[MAX_FILES]; u32 nfiles;        // [0] = main
    CacheMap maps[MAX_MAPS]; u32 nmaps;
    i32 symbols;                                   // the .symbols file, -1 = none
    bool split;
    u64 base;                                      // first mapping address of the main file
    u64 image_addr, image_file_off;                // the extracted image (file offset in the main file, ~0 if none)
    bool is64;
    u32 missing, lost;                             // segments / linkedit ranges not found in the cache files
    Vec<u64> sites;                                // slid pointer locations (VA) inside the extracted segments
    DyldCacheImage* images; u32 nimages;
    ImageExports* ie;                              // per image, null until the first cross-image lookup
    Vec<ExpEntry> exp;
};

static u32 h32(const CacheFile& f, u64 o) { return o <= f.size && f.size - o >= 4 ? rd32(f.d + o) : 0; }
static u64 h64(const CacheFile& f, u64 o) { return o <= f.size && f.size - o >= 8 ? rd64(f.d + o) : 0; }
static bool is_cache(const u8* d, u64 size) { return size >= 0x20 && !memcmp(d, "dyld_v1", 7); }

static void add_maps(DyldCache* c, u32 fi) {
    const CacheFile& f = c->files[fi];
    const u32 moff = h32(f, 0x10), mn = h32(f, 0x14);
    if (mn > 64 || (u64)moff + (u64)mn * 32 > f.size) return;
    u32 soff = 0, sn = 0;                          // dyld_cache_mapping_and_slide_info (newer headers)
    if (moff >= 0x140) {
        soff = h32(f, 0x138);
        sn = h32(f, 0x13C);
        if (sn != mn || (u64)soff + (u64)sn * 56 > f.size) sn = 0;
    }
    for (u32 i = 0; i < mn && c->nmaps < MAX_MAPS; ++i) {
        const u8* m = f.d + moff + (u64)i * 32;
        CacheMap cm = { rd64(m), rd64(m + 8), rd64(m + 16), 0, 0, fi };
        if (cm.off > f.size) continue;
        if (cm.addr + cm.size < cm.addr || cm.off + cm.size < cm.off) continue;
        if (cm.size > f.size - cm.off) cm.size = f.size - cm.off;
        if (sn) {
            const u8* s = f.d + soff + (u64)i * 56;
            cm.slide_off = rd64(s + 24);
            cm.slide_size = rd64(s + 32);
        } else if (i == 1) {                       // old header: one slide info for the data mapping
            cm.slide_off = h64(f, 0x38);
            cm.slide_size = h64(f, 0x40);
        }
        if (cm.slide_off > f.size || cm.slide_size > f.size - cm.slide_off) cm.slide_off = cm.slide_size = 0;
        if (fi == 0 && i == 0) c->base = cm.addr;
        c->maps[c->nmaps++] = cm;
    }
}

// Bytes [va, va + len) when one mapping holds them all, else null.
static const u8* cache_ptr(const DyldCache* c, u64 va, u64 len) {
    for (u32 i = 0; i < c->nmaps; ++i) {
        const CacheMap& m = c->maps[i];
        if (va >= m.addr && va - m.addr < m.size && len <= m.size - (va - m.addr)) return c->files[m.file].d + m.off + (va - m.addr);
    }
    return nullptr;
}

u32 macho_list_cache_images(const u8* data, u64 size, DyldCacheImage* out, u32 cap) {
    if (!is_cache(data, size)) return 0;
    const CacheFile f = { data, size };
    const u32 map_off = h32(f, 0x10), map_n = h32(f, 0x14);
    u32 img_off = h32(f, 0x18), img_n = h32(f, 0x1C);
    if (map_off >= 0x1C8 && img_n == 0) { img_off = h32(f, 0x1C0); img_n = h32(f, 0x1C4); }
    if (map_n > 64 || img_n > MAX_IMAGES || (u64)map_off + (u64)map_n * 32 > size || (u64)img_off + (u64)img_n * 32 > size) return 0;
    u32 count = 0;
    for (u32 i = 0; i < img_n; ++i) {
        const u8* e = data + img_off + (u64)i * 32;
        const u64 addr = rd64(e);
        const u32 path_off = rd32(e + 24);
        if (path_off >= size || !memchr(data + path_off, 0, size - path_off)) continue;
        u64 foff = ~0ull;
        for (u32 m = 0; m < map_n; ++m) {
            const u8* mp = data + map_off + (u64)m * 32;
            const u64 maddr = rd64(mp), msize = rd64(mp + 8), mfile = rd64(mp + 16);
            if (maddr + msize < maddr || mfile + msize < mfile) continue;
            if (addr >= maddr && addr - maddr < msize && mfile < size && addr - maddr < size - mfile) { foff = mfile + (addr - maddr); break; }
        }
        if (count < cap) out[count] = { addr, foff, (const char*)data + path_off };
        ++count;
    }
    return count;
}

// Sub-cache array: v1 entries { uuid[16], vm offset } with names ".1", ".2" ...; v2 (mappingOffset past
// cacheSubType) add a 32-byte file suffix. The .symbols file exists when symbolFileUUID is set.
static u32 subcache_array(const CacheFile& f, u64* off, u32* esz) {
    const u32 moff = h32(f, 0x10);
    if (moff < 0x190) return 0;
    *off = h32(f, 0x188);
    const u32 n = h32(f, 0x18C);
    *esz = moff > 0x1C8 ? 56 : 24;
    return n <= MAX_FILES - 2 && *off + (u64)n * *esz <= f.size ? n : 0;
}

static bool has_symbols_file(const CacheFile& f) {
    static const u8 zero[16] = {};
    return h32(f, 0x10) >= 0x1A0 && f.size >= 0x1A0 && memcmp(f.d + 0x190, zero, 16) != 0;
}

static bool valid_subcache_suffix(const char* s) {
    if (!s || s[0] != '.' || !s[1]) return false;
    for (const char* p = s; *p; ++p) {
        if (*p == '/' || *p == '\\' || *p == ':') return false;
        if (p[0] == '.' && p[1] == '.') return false;
    }
    return true;
}

u32 macho_cache_subfile_suffixes(const u8* data, u64 size, char (*out)[32], u32 cap) {
    if (!is_cache(data, size)) return 0;
    const CacheFile f = { data, size };
    u64 off;
    u32 esz;
    const u32 n = subcache_array(f, &off, &esz);
    u32 count = 0;
    auto push_suffix = [&](const char* s) {
        if (count >= cap || !valid_subcache_suffix(s)) return;
        for (u32 j = 0; j < count; ++j)
            if (!strcmp(out[j], s)) return;
        snprintf(out[count++], 32, "%s", s);
    };
    for (u32 i = 0; i < n && count < cap; ++i) {
        char tmp[32];
        if (esz == 56) {
            memcpy(tmp, data + off + (u64)i * esz + 24, 32);
            tmp[31] = 0;
        } else {
            snprintf(tmp, 32, ".%u", i + 1);
        }
        push_suffix(tmp);
    }
    if (has_symbols_file(f)) push_suffix(".symbols");
    return count;
}

// ---- opening ----

static bool open_cache(DyldCache* c, const u8* data, u64 size, const LoadOptions* opts) {
    c->symbols = -1;
    c->files[c->nfiles++] = { data, size };
    add_maps(c, 0);
    u64 sub_off;
    u32 esz;
    const u32 nsub = subcache_array(c->files[0], &sub_off, &esz);
    c->split = nsub != 0;
    for (u32 i = 0; opts && i < opts->subfile_count && c->nfiles < MAX_FILES; ++i) {
        const u8* d = opts->subfiles[i];
        const u64 n = opts->subfile_sizes[i];
        if (!d || !is_cache(d, n) || n < 0x68) continue;
        if (has_symbols_file(c->files[0]) && !memcmp(d + 0x58, data + 0x190, 16)) {   // its UUID = symbolFileUUID
            c->symbols = (i32)c->nfiles;
            c->files[c->nfiles++] = { d, n };
            continue;
        }
        for (u32 k = 0; k < nsub; ++k) {
            if (memcmp(d + 0x58, data + sub_off + (u64)k * esz, 16)) continue;
            c->files[c->nfiles] = { d, n };
            add_maps(c, c->nfiles++);
            break;
        }
    }
    return c->nmaps != 0;
}

// ---- slide info (v2: x86-64 / i386 caches) ----

static u32 ctz64(u64 v) {
    u32 n = 0;
    while (n < 64 && !(v & 1)) { v >>= 1; ++n; }
    return n;
}

// Rebased pointers of the chain starting at `start` (in 4-byte units) of page `page` of mapping `m`, written into
// `dst` (the copy of [va, va + len)) and recorded as pointer sites.
static void slide_chain(DyldCache* c, const CacheMap& m, u64 page, u32 page_size, u32 start, u64 delta_mask, u64 value_add,
                        u64 va, u64 len, u8* dst, u64* steps) {
    const CacheFile& f = c->files[m.file];
    const u32 psz = c->is64 ? 8 : 4;
    const u32 shift = ctz64(delta_mask) - 2;
    u64 off = (u64)start * 4;
    for (u32 guard = 0; guard <= page_size / 4 && off + psz <= page_size && *steps < MAX_SLIDE_STEPS; ++guard, ++*steps) {
        const u64 in_map = page * page_size + off;
        if (in_map + psz > m.size || m.off + in_map + psz > f.size) return;
        const u64 raw = c->is64 ? rd64(f.d + m.off + in_map) : rd32(f.d + m.off + in_map);
        const u64 delta = (raw & delta_mask) >> shift;
        u64 value = raw & ~delta_mask;
        if (value) value += value_add;
        const u64 loc = m.addr + in_map;
        if (loc >= va && loc - va + psz <= len) {
            if (c->is64) memcpy(dst + (loc - va), &value, 8);
            else { const u32 v = (u32)value; memcpy(dst + (loc - va), &v, 4); }
            if (value) vec_push(&c->sites, loc);
        }
        if (!delta) return;
        off += delta;
    }
}

// Slide info v3 (arm64e): auth_value_add + 32-bit offset (auth) or 43-bit target + high8 (plain), 11-bit delta*8.
static void slide_chain_v3(DyldCache* c, const CacheMap& m, u64 page, u32 page_size, u16 start, u64 auth_value_add,
                           u64 va, u64 len, u8* dst, u64* steps) {
    const CacheFile& f = c->files[m.file];
    u64 off = start;
    for (u32 guard = 0; guard <= page_size / 8 && off + 8 <= page_size && *steps < MAX_SLIDE_STEPS; ++guard, ++*steps) {
        const u64 in_map = page * page_size + off;
        if (in_map + 8 > m.size || m.off + in_map + 8 > f.size) return;
        const u64 raw = rd64(f.d + m.off + in_map);
        const bool auth = (raw >> 63) != 0;
        const u64 delta = ((raw >> 51) & 0x7FFu) * 8;
        const u64 value = auth ? (auth_value_add + (raw & 0xFFFFFFFFull))
                               : ((((raw >> 43) & 0xFFull) << 56) | (raw & 0x7FFFFFFFFFFull));
        const u64 loc = m.addr + in_map;
        if (loc >= va && loc - va + 8 <= len) {
            memcpy(dst + (loc - va), &value, 8);
            if (value) vec_push(&c->sites, loc);
        }
        if (!delta) return;
        off += delta;
    }
}

// Slide info v5 (macOS 14+ / iOS 17+ arm64e): value_add + 34-bit runtimeOffset (+ high8 when !auth), 11-bit next*8.
static void slide_chain_v5(DyldCache* c, const CacheMap& m, u64 page, u32 page_size, u16 start, u64 value_add,
                           u64 va, u64 len, u8* dst, u64* steps) {
    const CacheFile& f = c->files[m.file];
    u64 off = start;
    for (u32 guard = 0; guard <= page_size / 8 && off + 8 <= page_size && *steps < MAX_SLIDE_STEPS; ++guard, ++*steps) {
        const u64 in_map = page * page_size + off;
        if (in_map + 8 > m.size || m.off + in_map + 8 > f.size) return;
        const u64 raw = rd64(f.d + m.off + in_map);
        const bool auth = (raw >> 63) != 0;
        const u64 delta = ((raw >> 52) & 0x7FFu) * 8;
        const u64 runtime_off = raw & 0x3FFFFFFFFull;
        const u64 high8 = auth ? 0 : ((raw >> 34) & 0xFFull);
        const u64 value = (high8 << 56) | (value_add + runtime_off);
        const u64 loc = m.addr + in_map;
        if (loc >= va && loc - va + 8 <= len) {
            memcpy(dst + (loc - va), &value, 8);
            if (value) vec_push(&c->sites, loc);
        }
        if (!delta) return;
        off += delta;
    }
}

static void apply_slide(DyldCache* c, u64 va, u64 len, u8* dst) {
    if (!len || len > ~0ull - va) return;
    u32 chains = 0;
    u64 steps = 0;
    for (u32 mi = 0; mi < c->nmaps && chains < MAX_SLIDE_CHAINS && steps < MAX_SLIDE_STEPS; ++mi) {
        const CacheMap& m = c->maps[mi];
        if (!m.slide_size || !m.size || m.size > ~0ull - m.addr || va >= m.addr + m.size || va + len <= m.addr) continue;
        const u8* si = c->files[m.file].d + m.slide_off;
        const u64 ss = m.slide_size;
        if (ss < 4) continue;
        const u32 ver = rd32(si);
        const u64 lo = (va > m.addr ? va : m.addr) - m.addr;
        const u64 hi = (va + len < m.addr + m.size ? va + len : m.addr + m.size) - m.addr;
        if (ver == 1) {                                         // v1 (older macOS x86 / x86_64): 4 KiB page bitmap
            if (ss < 24) continue;
            const u32 toc_off = rd32(si + 4), toc_n = rd32(si + 8);
            const u32 ent_off = rd32(si + 12), ent_n = rd32(si + 16), ent_sz = rd32(si + 20);
            if (ent_sz == 0 || ent_sz > 128 || (u64)toc_off + (u64)toc_n * 2 > ss ||
                (u64)ent_off + (u64)ent_n * ent_sz > ss)
                continue;
            const u32 ps = 4096;
            for (u64 page = lo / ps; page * ps < hi && page < toc_n; ++page) {
                const u16 idx = rd16(si + toc_off + page * 2);
                if (idx >= ent_n) continue;
                const u8* bm = si + ent_off + (u64)idx * ent_sz;
                for (u32 b = 0; b < ent_sz; ++b) {
                    if (!bm[b]) continue;
                    for (u32 bit = 0; bit < 8; ++bit) {
                        if (!(bm[b] & (1u << bit))) continue;
                        const u64 loc = m.addr + page * ps + (u64)(b * 8 + bit) * 4;
                        if (loc >= va && loc - va + (c->is64 ? 8 : 4) <= len) vec_push(&c->sites, loc);
                    }
                }
            }
            continue;
        }
        if (ver == 3 || ver == 5) {                             // v3 / v5 (arm64e)
            if (ss < 24 || !c->is64) continue;
            const u32 page_size = rd32(si + 4), starts_n = rd32(si + 8);
            const u64 value_add = rd64(si + 16);
            if (page_size < 0x1000 || page_size > 0x10000 || (page_size & (page_size - 1)) ||
                24 + (u64)starts_n * 2 > ss)
                continue;
            for (u64 page = lo / page_size; page * page_size < hi && page < starts_n && chains < MAX_SLIDE_CHAINS && steps < MAX_SLIDE_STEPS; ++page) {
                const u16 st = rd16(si + 24 + page * 2);
                if (st == 0xFFFF) continue;                     // DYLD_CACHE_SLIDE_V3/V5_PAGE_ATTR_NO_REBASE
                ++chains;
                if (ver == 3) slide_chain_v3(c, m, page, page_size, st, value_add, va, len, dst, &steps);
                else slide_chain_v5(c, m, page, page_size, st, value_add, va, len, dst, &steps);
            }
            continue;
        }
        if (ss < 40 || ver != 2) continue;
        const u32 page_size = rd32(si + 4), starts_off = rd32(si + 8), starts_n = rd32(si + 12);
        const u32 extras_off = rd32(si + 16), extras_n = rd32(si + 20);
        const u64 delta_mask = rd64(si + 24), value_add = rd64(si + 32);
        if (page_size < 0x1000 || page_size > 0x10000 || (page_size & (page_size - 1)) || ctz64(delta_mask) < 2 ||
            ctz64(delta_mask) >= 64 || (u64)starts_off + (u64)starts_n * 2 > ss || (u64)extras_off + (u64)extras_n * 2 > ss)
            continue;
        for (u64 page = lo / page_size; page * page_size < hi && page < starts_n && chains < MAX_SLIDE_CHAINS && steps < MAX_SLIDE_STEPS; ++page) {
            const u16 st = rd16(si + starts_off + page * 2);
            if (st == 0x4000) continue;                              // DYLD_CACHE_SLIDE_PAGE_ATTR_NO_REBASE
            if (!(st & 0x8000)) {
                ++chains;
                slide_chain(c, m, page, page_size, st, delta_mask, value_add, va, len, dst, &steps);
                continue;
            }
            for (u32 j = st & 0x3FFF, ex = 0; j < extras_n && ex < MAX_SLIDE_EXTRAS && chains < MAX_SLIDE_CHAINS && steps < MAX_SLIDE_STEPS; ++j, ++ex) {
                const u16 e = rd16(si + extras_off + (u64)j * 2);
                ++chains;
                slide_chain(c, m, page, page_size, e & 0x3FFF, delta_mask, value_add, va, len, dst, &steps);
                if (e & 0x8000) break;                               // ATTR_END
            }
        }
    }
}

// ---- extraction ----

namespace {
struct ExSeg {
    u64 vmaddr, vmsize, fileoff, filesize, new_off;
    u32 cmd;                       // offset of the command inside the load commands
    bool linkedit;
};
struct Piece {
    u32 off_field;                 // position of the u32 offset field inside the load commands
    u64 size;
    const u8* src;
    u64 new_off;
};
}  // namespace

static bool pick_image(DyldCache* c, const LoadOptions* opts, const char** path, char* err, u32 err_cap) {
    const u32 n = macho_list_cache_images(c->files[0].d, c->files[0].size, nullptr, 0);
    if (!n) { snprintf(err, err_cap, "bad dyld shared cache header (or a sub-cache file: open the main file)"); return false; }
    c->images = (DyldCacheImage*)malloc((size_t)n * sizeof(DyldCacheImage));
    if (!c->images) { snprintf(err, err_cap, "out of memory"); return false; }
    c->nimages = macho_list_cache_images(c->files[0].d, c->files[0].size, c->images, n);
    if (!opts || !opts->member || !opts->member[0]) {
        snprintf(err, err_cap, "dyld shared cache with %u images: choose one by path (--member)", c->nimages);
        return false;
    }
    i32 pick = -1;
    for (u32 i = 0; i < c->nimages && pick < 0; ++i)                 // full path, else the leaf name
        if (!strcmp(c->images[i].path, opts->member)) pick = (i32)i;
    for (u32 i = 0; i < c->nimages && pick < 0; ++i) {
        const char* leaf = strrchr(c->images[i].path, '/');
        if (leaf && !strcmp(leaf + 1, opts->member)) pick = (i32)i;
    }
    if (pick < 0) { snprintf(err, err_cap, "no image %s in the dyld shared cache", opts->member); return false; }
    c->image_addr = c->images[pick].address;
    c->image_file_off = c->images[pick].file_offset;
    *path = c->images[pick].path;
    return true;
}

// Linkedit ranges named by a load command: (offset field, byte count) pairs; other offsets are cleared.
static void collect_pieces(u8* cmd, u32 cmdid, u32 cs, bool is64, Piece* pieces, u32* np) {
    auto add = [&](u32 field, u64 size) {
        if (*np < MAX_PIECES) pieces[(*np)++] = { field, size, nullptr, 0 };
    };
    auto zero = [&](u32 at) { if (at + 8 <= cs) memset(cmd + at, 0, 8); };
    switch (cmdid) {
        case 0x2:                                  // LC_SYMTAB
            if (cs < 24) break;
            add(8, (u64)rd32(cmd + 12) * (is64 ? 16 : 12));
            add(16, rd32(cmd + 20));
            break;
        case 0xB:                                  // LC_DYSYMTAB
            if (cs < 80) break;
            zero(32); zero(40); zero(48);          // toc, module table, external refs
            add(56, (u64)rd32(cmd + 60) * 4);
            add(64, (u64)rd32(cmd + 68) * 8);
            add(72, (u64)rd32(cmd + 76) * 8);
            break;
        case 0x22: case 0x80000022u:               // LC_DYLD_INFO(_ONLY)
            if (cs < 48) break;
            for (u32 k = 0; k < 5; ++k) add(8 + k * 8, rd32(cmd + 12 + k * 8));
            break;
        case 0x26: case 0x29: case 0x80000033u: case 0x80000034u:      // starts, data in code, exports, chained
            if (cs < 16) break;
            add(8, rd32(cmd + 12));
            break;
        case 0x1D: case 0x1E: case 0x2B: case 0x2E: case 0x80000035u:  // signature, split info, ...: not needed
            if (cs < 16) break;
            zero(8);
            break;
        default: break;
    }
}

DyldCache* macho_cache_extract(const u8* data, u64 size, const LoadOptions* opts, Arena* arena, const u8** thin,
                               u64* thin_size, u64* hdr_off, const char** path, char* err, u32 err_cap) {
    const char* arch = (const char*)data + 7;
    while (arch < (const char*)data + 16 && *arch == ' ') ++arch;
    const bool is_x64 = !strncmp(arch, "x86_64", 6);
    const bool is_x86 = !strncmp(arch, "i386", 4);
    const bool is_arm64 = !strncmp(arch, "arm64", 5) && strncmp(arch, "arm64_32", 8) != 0;
    const bool is_arm32 = !is_arm64 && !strncmp(arch, "arm", 3) && strncmp(arch, "arm64_32", 8) != 0;
    if (!is_x64 && !is_x86 && !is_arm64 && !is_arm32) {
        snprintf(err, err_cap, "dyld shared cache for %.9s is not supported", arch);
        return nullptr;
    }
    DyldCache* c = (DyldCache*)calloc(1, sizeof(DyldCache));
    if (!c) { snprintf(err, err_cap, "out of memory"); return nullptr; }
    c->is64 = is_x64 || is_arm64;
    if (!open_cache(c, data, size, opts)) {
        snprintf(err, err_cap, "dyld shared cache without mappings");
        macho_cache_free(c);
        return nullptr;
    }
    if (!pick_image(c, opts, path, err, err_cap)) { macho_cache_free(c); return nullptr; }
    const u64 a = c->image_addr;
    const u8* h = cache_ptr(c, a, 32);
    const u32 hsz = c->is64 ? 32 : 28;
    if (!h || rd32(h) != (c->is64 ? 0xFEEDFACFu : 0xFEEDFACEu)) {
        snprintf(err, err_cap, "image %s not in the cache files%s", *path, c->split ? " (a sub-cache is missing)" : "");
        macho_cache_free(c);
        return nullptr;
    }
    const u32 sizeofcmds = rd32(h + 20), ncmds = rd32(h + 16);
    const u8* cmds = cache_ptr(c, a, (u64)hsz + sizeofcmds);
    if (!cmds || sizeofcmds > (1u << 24)) { snprintf(err, err_cap, "bad load commands of %s", *path); macho_cache_free(c); return nullptr; }
    cmds += hsz;

    // Segments and linkedit pieces (commands are read from the cache, patched later in the copy).
    ExSeg segs[MAX_SEGS];
    Piece pieces[MAX_PIECES];
    u32 ns = 0, np = 0;
    i32 text = -1, le = -1;
    u8* scratch = (u8*)malloc(sizeofcmds ? sizeofcmds : 1);           // commands with cleared fields (for sizes)
    if (!scratch) { snprintf(err, err_cap, "out of memory"); macho_cache_free(c); return nullptr; }
    memcpy(scratch, cmds, sizeofcmds);
    u32 off = 0;
    for (u32 i = 0; i < ncmds && off + 8 <= sizeofcmds; ++i) {
        const u32 cmd = rd32(cmds + off), cs = rd32(cmds + off + 4);
        if (cs < 8 || cs > sizeofcmds - off) break;
        const bool seg64 = cmd == 0x19, seg32 = cmd == 0x1;
        if ((seg64 && cs >= 72) || (seg32 && cs >= 56)) {
            if (ns < MAX_SEGS) {
                const u8* p = cmds + off;
                ExSeg s = {};
                if (seg64) { s.vmaddr = rd64(p + 24); s.vmsize = rd64(p + 32); s.fileoff = rd64(p + 40); s.filesize = rd64(p + 48); }
                else { s.vmaddr = rd32(p + 24); s.vmsize = rd32(p + 28); s.fileoff = rd32(p + 32); s.filesize = rd32(p + 36); }
                s.cmd = off;
                s.linkedit = !strncmp((const char*)p + 8, "__LINKEDIT", 16);
                if (s.linkedit) le = (i32)ns;
                if (a >= s.vmaddr && a - s.vmaddr < s.filesize && a - s.vmaddr < s.vmsize && !s.linkedit) text = (i32)ns;
                segs[ns++] = s;
            }
        } else if (cs >= 16) {
            const u32 before = np;
            collect_pieces(scratch + off, cmd, cs, c->is64, pieces, &np);
            for (u32 k = before; k < np; ++k) pieces[k].off_field += off;     // relative to the commands
        }
        off += cs;
    }
    if (text < 0) {
        snprintf(err, err_cap, "%s has no segment holding its header", *path);
        free(scratch);
        macho_cache_free(c);
        return nullptr;
    }
    // Linkedit offsets are relative to __LINKEDIT's file offset: map them through its vmaddr.
    u64 total = 0;
    bool overflow = false;
    for (u32 i = 0; i < ns; ++i) {
        if (segs[i].linkedit) continue;
        if (segs[i].filesize > MAX_THIN) { overflow = true; break; }
        const u64 aligned = (segs[i].filesize + 15) & ~15ull;
        if (aligned < segs[i].filesize || aligned > MAX_THIN - total) { overflow = true; break; }
        total += aligned;
    }
    u32 lost = 0;
    for (u32 k = 0; k < np && !overflow; ++k) {
        Piece& pc = pieces[k];
        if (pc.off_field > sizeofcmds || sizeofcmds - pc.off_field < 4) { pc.size = 0; continue; }
        const u32 fo = rd32(scratch + pc.off_field);
        if (!pc.size || (le >= 0 && fo < segs[le].fileoff)) { pc.size = 0; continue; }
        if (le >= 0) {
            const u64 delta = fo - segs[le].fileoff;
            if (delta <= ~0ull - segs[le].vmaddr) pc.src = cache_ptr(c, segs[le].vmaddr + delta, pc.size);
        } else if (fo <= c->files[0].size && pc.size <= c->files[0].size - fo) {
            pc.src = c->files[0].d + fo;   // no __LINKEDIT: main-file offsets
        }
        if (!pc.src) { ++lost; pc.size = 0; continue; }
        if (pc.size > MAX_THIN) { overflow = true; break; }
        const u64 aligned = (pc.size + 7) & ~7ull;
        if (aligned < pc.size || aligned > MAX_THIN - total) { overflow = true; break; }
        total += aligned;
    }
    if (overflow || total > MAX_THIN) { snprintf(err, err_cap, "%s is too large to extract", *path); free(scratch); macho_cache_free(c); return nullptr; }
    u8* out = (u8*)arena_push(arena, total + 16, 16);
    if (!out) { snprintf(err, err_cap, "out of memory"); free(scratch); macho_cache_free(c); return nullptr; }

    // Segments, then the linkedit pieces; slide info rebases the copied data pointers.
    u64 cur = 0;
    u32 missing = 0;
    for (u32 i = 0; i < ns; ++i) {
        ExSeg& s = segs[i];
        if (s.linkedit || !s.filesize) continue;
        if (cur > total || s.filesize > total - cur) {
            snprintf(err, err_cap, "%s is too large to extract", *path);
            free(scratch); macho_cache_free(c); return nullptr;
        }
        s.new_off = cur;
        if (const u8* src = cache_ptr(c, s.vmaddr, s.filesize)) {
            memcpy(out + cur, src, s.filesize);
            apply_slide(c, s.vmaddr, s.filesize, out + cur);
        } else {
            ++missing;
        }
        cur += (s.filesize + 15) & ~15ull;
    }
    const u64 le_start = cur;
    for (u32 k = 0; k < np; ++k) {
        Piece& pc = pieces[k];
        if (!pc.size) continue;
        if (cur > total || pc.size > total - cur) {
            snprintf(err, err_cap, "%s is too large to extract", *path);
            free(scratch); macho_cache_free(c); return nullptr;
        }
        pc.new_off = cur;
        memcpy(out + cur, pc.src, pc.size);
        cur += (pc.size + 7) & ~7ull;
    }
    // Rewrite the copied load commands (inside the copied __TEXT, at the header).
    *hdr_off = segs[text].new_off + (a - segs[text].vmaddr);
    if (*hdr_off > total || (u64)hsz + sizeofcmds > total - *hdr_off) { snprintf(err, err_cap, "bad header of %s", *path); free(scratch); macho_cache_free(c); return nullptr; }
    u8* oc = out + *hdr_off + hsz;
    for (u32 k = 0; k < np; ++k) {             // pieces: new offset (or 0 / 0 when unavailable); cleared fields too
        const u32 at = pieces[k].off_field;
        if (at > sizeofcmds || sizeofcmds - at < 8) continue;
        const u32 v = pieces[k].size ? (u32)pieces[k].new_off : 0;
        memcpy(oc + at, &v, 4);
        if (!pieces[k].size) memset(oc + at + 4, 0, 4);
    }
    for (u32 i = 0; i + 8 <= sizeofcmds; ) {   // cleared fields of collect_pieces (toc, signature, ...)
        const u32 cs = rd32(scratch + i + 4);
        if (cs < 8 || cs > sizeofcmds - i) break;
        const u32 cmd = rd32(scratch + i);
        if (cmd != 0x1 && cmd != 0x19 && cmd != 0x2 && cmd != 0x22 && cmd != 0x80000022u && cmd != 0x26 && cmd != 0x29 &&
            cmd != 0x80000033u && cmd != 0x80000034u && cmd != 0xB)
            memcpy(oc + i, scratch + i, cs);
        else if (cmd == 0xB && cs >= 56)
            memcpy(oc + i + 32, scratch + i + 32, 24);
        i += cs;
    }
    for (u32 i = 0; i < ns; ++i) {             // segments and their sections
        const ExSeg& s = segs[i];
        if (s.cmd > sizeofcmds || sizeofcmds - s.cmd < 56) continue;
        u8* p = oc + s.cmd;
        const bool is64 = rd32(p) == 0x19;
        const u32 hs = is64 ? 72 : 56, ss = is64 ? 80 : 68;
        if (sizeofcmds - s.cmd < hs) continue;
        const u64 fo = s.linkedit ? le_start : s.new_off, fs = s.linkedit ? cur - le_start : s.filesize;
        if (is64) { memcpy(p + 40, &fo, 8); memcpy(p + 48, &fs, 8); }
        else { const u32 f32 = (u32)fo, s32 = (u32)fs; memcpy(p + 32, &f32, 4); memcpy(p + 36, &s32, 4); }
        const u32 nsect = rd32(p + hs - 8);
        u32 cs = rd32(p + 4);
        if (cs > sizeofcmds - s.cmd) cs = sizeofcmds - s.cmd;
        for (u32 k = 0; k < nsect && hs + (u64)(k + 1) * ss <= cs; ++k) {
            u8* sc = p + hs + k * ss;
            const u64 addr = is64 ? rd64(sc + 32) : rd32(sc + 32);
            const u32 at = is64 ? 48 : 40;
            const u32 type = rd32(sc + at + 16) & 0xFF;
            u32 v = 0;
            if (type != S_ZEROFILL && type != S_GB_ZEROFILL && type != S_THREAD_LOCAL_ZEROFILL && addr >= s.vmaddr)
                v = (u32)(fo + (addr - s.vmaddr));
            memcpy(sc + at, &v, 4);
            memset(sc + at + 8, 0, 8);         // reloff / nreloc: none in a cache
        }
    }
    free(scratch);
    *thin = out;
    *thin_size = total;
    c->missing = missing;
    c->lost = lost;
    return c;
}

// ---- after loading: pointer sites, local symbols, cross-image names ----

static void local_symbols(MachoLoader* L, DyldCache* c) {
    const bool own = c->symbols < 0;                    // single-file caches keep them in the main file
    const CacheFile& f = c->files[own ? 0 : c->symbols];
    const u64 lso = h64(f, 0x48), lss = h64(f, 0x50);
    if (!lso || lso > f.size || lss > f.size - lso || lss < 24) return;
    const u8* info = f.d + lso;
    const u32 nl_off = rd32(info), nl_n = rd32(info + 4), str_off = rd32(info + 8), str_size = rd32(info + 12);
    const u32 ent_off = rd32(info + 16), ent_n = rd32(info + 20);
    const bool wide = c->split || c->symbols >= 0;
    const u32 esz = wide ? 16 : 12, nlsz = L->is64 ? 16 : 12;
    if ((u64)nl_off + (u64)nl_n * nlsz > lss || (u64)str_off + str_size > lss || (u64)ent_off + (u64)ent_n * esz > lss) return;
    const u64 key = wide ? c->image_addr - c->base : c->image_file_off;
    for (u32 i = 0; i < ent_n; ++i) {
        const u8* e = info + ent_off + (u64)i * esz;
        const u64 dylib = wide ? rd64(e) : rd32(e);
        if (dylib != key) continue;
        const u32 first = rd32(e + esz - 8), n = rd32(e + esz - 4);
        if (first > nl_n || n > nl_n - first) return;
        for (u32 k = 0; k < n; ++k) {
            const u8* s = info + nl_off + (u64)(first + k) * nlsz;
            const u32 strx = rd32(s);
            const u8 type = s[4];
            const u64 value = L->is64 ? rd64(s + 8) : rd32(s + 8);
            if ((type & N_STAB) || (type & N_TYPE) != N_SECT || strx >= str_size) continue;
            const char* name = (const char*)info + str_off + strx;
            if (!memchr(name, 0, str_size - strx)) continue;
            const Rva r = va_rva(L, value);
            if (r != RVA_NONE) add_sym(L, r, name, image_is_exec(L->img, r) ? ISYM_FUNC : ISYM_DATA, 0, true);
        }
        return;
    }
}

static void collect_image_exports(void* ctx, const char* name, u64 flags, u64 v, const char*) {
    void** a = (void**)ctx;
    DyldCache* c = (DyldCache*)a[0];
    const ImageExports* ie = (const ImageExports*)a[1];
    Arena* arena = (Arena*)a[2];
    if (flags & 0x08 || (flags & 3) == 2) return;      // re-exports, absolute symbols
    const char* n = arena_strdup(arena, name, strlen(name));
    if (n) vec_push(&c->exp, ExpEntry{ ie->lo + v, n });    // trie addresses are offsets from the mach header
}

// Image ranges + trie locations (all images, once), then the export list of the image holding `va`.
static const char* name_target(DyldCache* c, Arena* arena, u64 va, const char** dll) {
    if (!c->ie) {
        c->ie = (ImageExports*)calloc(c->nimages ? c->nimages : 1, sizeof(ImageExports));
        if (!c->ie) return nullptr;
        for (u32 i = 0; i < c->nimages; ++i) {
            ImageExports* ie = &c->ie[i];
            const u64 a = c->images[i].address;
            const u8* h = cache_ptr(c, a, 32);
            if (!h) continue;
            const u32 hsz = rd32(h) == 0xFEEDFACFu ? 32 : 28, sizeofcmds = rd32(h + 20), ncmds = rd32(h + 16);
            const u8* cm = cache_ptr(c, a, (u64)hsz + sizeofcmds);
            if (!cm) continue;
            cm += hsz;
            u64 le_vm = 0, le_fo = 0, trie_off = 0, trie_size = 0;
            bool has_le = false;
            u32 off = 0;
            for (u32 k = 0; k < ncmds && off + 8 <= sizeofcmds; ++k) {
                const u32 cmd = rd32(cm + off), cs = rd32(cm + off + 4);
                if (cs < 8 || cs > sizeofcmds - off) break;
                const u8* p = cm + off;
                if (cmd == 0x19 && cs >= 72) {
                    const u64 vm = rd64(p + 24), vs = rd64(p + 32);
                    if (!strncmp((const char*)p + 8, "__TEXT", 16)) { ie->lo = a; ie->hi = vm + vs; }
                    if (!strncmp((const char*)p + 8, "__LINKEDIT", 16)) { le_vm = vm; le_fo = rd64(p + 40); has_le = true; }
                } else if (cmd == 0x1 && cs >= 56) {
                    const u64 vm = rd32(p + 24), vs = rd32(p + 28);
                    if (!strncmp((const char*)p + 8, "__TEXT", 16)) { ie->lo = a; ie->hi = vm + vs; }
                    if (!strncmp((const char*)p + 8, "__LINKEDIT", 16)) { le_vm = vm; le_fo = rd32(p + 32); has_le = true; }
                } else if ((cmd == 0x22 || cmd == 0x80000022u) && cs >= 48) {
                    trie_off = rd32(p + 40); trie_size = rd32(p + 44);
                } else if (cmd == 0x80000033u && cs >= 16) {
                    trie_off = rd32(p + 8); trie_size = rd32(p + 12);
                }
                off += cs;
            }
            if (has_le && trie_size && trie_off >= le_fo && trie_size < (1u << 30)) {
                ie->trie = cache_ptr(c, le_vm + (trie_off - le_fo), trie_size);
                ie->trie_size = ie->trie ? (u32)trie_size : 0;
            }
        }
    }
    for (u32 i = 0; i < c->nimages; ++i) {
        ImageExports* ie = &c->ie[i];
        if (va < ie->lo || va >= ie->hi || ie->lo == c->image_addr) continue;
        if (!ie->decoded) {
            ie->decoded = true;
            ie->first = c->exp.count;
            void* ctx[3] = { c, ie, arena };
            if (ie->trie) macho_trie_walk(ie->trie, ie->trie_size, collect_image_exports, ctx);
            ie->count = c->exp.count - ie->first;
        }
        for (u32 k = 0; k < ie->count; ++k)
            if (c->exp.data[ie->first + k].addr == va) {
                const char* leaf = strrchr(c->images[i].path, '/');
                *dll = leaf ? leaf + 1 : c->images[i].path;
                return c->exp.data[ie->first + k].name;
            }
        return nullptr;
    }
    return nullptr;
}

static int cmp_rva(const void* x, const void* y) {
    const Rva a = *(const Rva*)x, b = *(const Rva*)y;
    return a < b ? -1 : a > b;
}

static bool in_sorted(const Rva* v, u32 n, Rva x) {
    u32 lo = 0, hi = n;
    while (lo < hi) { const u32 mid = (lo + hi) / 2; if (v[mid] < x) lo = mid + 1; else hi = mid; }
    return lo < n && v[lo] == x;
}

void macho_cache_resolve(MachoLoader* L, DyldCache* c) {
    Image* img = L->img;
    if (c->missing || c->lost)
        mwarn(img, "%u segments / %u linkedit ranges not in the cache files%s", c->missing, c->lost,
              c->split ? " (missing sub-caches?)" : "");
    for (u32 i = 0; i < c->sites.count; ++i) {           // slid pointers are the cache's rebases
        const Rva r = va_rva(L, c->sites.data[i]);
        if (r != RVA_NONE && in_mem(img, r, L->ptr)) vec_push(&L->relocs, r);
    }
    local_symbols(L, c);
    // Pointer slots that hold an address in another image (the cache is prebound): imports named from that
    // image's exports when the symbol tables don't name them.
    const u32 n0 = L->imports.count;
    Rva* named = (Rva*)malloc((size_t)(n0 + 1) * sizeof(Rva));
    if (!named) return;
    for (u32 i = 0; i < n0; ++i) named[i] = L->imports.data[i].iat;
    qsort(named, n0, sizeof(Rva), cmp_rva);
    const MachoInfo* mi = L->mi;
    for (u32 si = 0; si < mi->sect_count; ++si) {
        const MachoSection* s = &mi->sects[si];
        const u32 t = s->flags & S_TYPE_MASK;
        if (s->rva == RVA_NONE || (t != S_NON_LAZY_SYMBOL_POINTERS && t != S_LAZY_SYMBOL_POINTERS && t != S_LAZY_DYLIB_SYMBOL_POINTERS))
            continue;
        for (u64 k = 0; k + L->ptr <= s->size; k += L->ptr) {
            const Rva slot = s->rva + (Rva)k;
            if (in_sorted(named, n0, slot)) continue;
            const u64 v = mem_ptr(L, slot);
            if (!v || va_rva(L, v) != RVA_NONE) continue;
            const char* dll = nullptr;
            if (const char* nm = name_target(c, L->arena, v, &dll)) add_import(L, slot, nm, dll);
        }
    }
    free(named);
    // Stubs (jmp [rip + slot]) without a name take their slot's import name.
    const u32 ni = L->imports.count;
    if (!ni || !L->is64) return;
    Rva* stubs_named = (Rva*)malloc((size_t)(L->syms.count + 1) * sizeof(Rva));
    if (!stubs_named) return;
    u32 nn = 0;
    for (u32 i = 0; i < L->syms.count; ++i)
        if (L->syms.data[i].s.kind == ISYM_FUNC) stubs_named[nn++] = L->syms.data[i].s.rva;
    qsort(stubs_named, nn, sizeof(Rva), cmp_rva);
    for (u32 si = 0; si < mi->sect_count; ++si) {
        const MachoSection* s = &mi->sects[si];
        if (s->rva == RVA_NONE || (s->flags & S_TYPE_MASK) != S_SYMBOL_STUBS || s->reserved2 < 6) continue;
        for (u64 k = 0; k + s->reserved2 <= s->size; k += s->reserved2) {
            const Rva at = s->rva + (Rva)k;
            if (in_sorted(stubs_named, nn, at)) continue;
            Rva slot = RVA_NONE;
            if (img->arch == ARCH_ARM64) {
                if (s->reserved2 < 12 || !in_mem(img, at, 12)) continue;
                const u32 w0 = rd32(img->mem + at), w1 = rd32(img->mem + at + 4), w2 = rd32(img->mem + at + 8);
                if ((w0 & 0x9F00001Fu) != 0x90000010u || (w1 & 0xFFC003FFu) != 0xF9400210u ||
                    (w2 != 0xD61F0200u && w2 != 0xD61F0A1Fu && w2 != 0xD61F0E1Fu))
                    continue;
                const u32 imm21 = ((w0 >> 29) & 3u) | (((w0 >> 5) & 0x7FFFFu) << 2);
                const i64 sext = (i64)((i32)(imm21 << 11) >> 11);
                const u64 page = ((img->base + at) & ~0xFFFull) + (u64)(sext << 12);
                slot = va_rva(L, page + (((u64)(w1 >> 10) & 0xFFFu) << 3));
            } else {
                if (!in_mem(img, at, 6) || img->mem[at] != 0xFF || img->mem[at + 1] != 0x25) continue;
                slot = at + 6 + (Rva)(i32)rd32(img->mem + at + 2);
            }
            if (slot == RVA_NONE) continue;
            for (u32 i = 0; i < ni; ++i)
                if (L->imports.data[i].iat == slot && L->imports.data[i].name) {
                    add_sym(L, at, L->imports.data[i].name, ISYM_FUNC, 0, false);
                    break;
                }
        }
    }
    free(stubs_named);
}

void macho_cache_free(DyldCache* c) {
    if (!c) return;
    vec_free(&c->sites);
    vec_free(&c->exp);
    free(c->images);
    free(c->ie);
    free(c);
}
