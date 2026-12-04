// Raw / firmware loader (DESIGN.md §6.10): flat binaries, Intel HEX, S-records, boot sectors, option ROMs, BIOS / flash
// images and container members. Every offset comes from untrusted input; sparse formats keep their mapped span under
// MAX_SPAN, malformed records become warnings.
#include "fmt/raw.h"
#include "fmt/container.h"
#include "fmt/ldutil.h"
#include "fmt/uefi.h"
#include "core/arena.h"
#include "core/decompress.h"
#include "core/vec.h"
#include <windows.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static constexpr u64 MAX_SPAN = 512 * MiB;          // sparse formats: largest address span mapped
static constexpr u64 MAX_FLAT = 0xFFFFF000ull;      // flat images must fit the u32 Rva space
static constexpr u32 MAX_DEPTH = 4;                 // nested containers (zip in zip ...)

// img_warn: fmt/ldutil.cpp (shared by all loaders)

static u64 page_align(u64 v) { return (v + 0xFFF) & ~0xFFFull; }

const char* raw_kind_name(u8 kind) {
    static const char* const names[RAW_KIND_COUNT] = { "flat binary", "Intel HEX", "S-record", "boot sector",
                                                       "option ROM", "BIOS / flash image", "zip", "UEFI firmware" };
    return kind < RAW_KIND_COUNT ? names[kind] : "?";
}

// ---- text record formats ----

static int hexv(u8 c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

// Decodes the hex pairs of one line into bytes. False on a non-hex character or an odd digit count.
static bool hex_bytes(const u8* p, u64 n, u8* out, u32 cap, u32* count) {
    if (n & 1 || n / 2 > cap) return false;
    for (u64 i = 0; i < n; i += 2) {
        const int hi = hexv(p[i]), lo = hexv(p[i + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i / 2] = (u8)(hi << 4 | lo);
    }
    *count = (u32)(n / 2);
    return true;
}

// Next line [*start, *end) without the line break; false at the end of the input.
static bool next_line(const u8* t, u64 n, u64* pos, u64* start, u64* end) {
    while (*pos < n && (t[*pos] == '\r' || t[*pos] == '\n' || t[*pos] == ' ' || t[*pos] == '\t')) ++*pos;
    if (*pos >= n) return false;
    *start = *pos;
    while (*pos < n && t[*pos] != '\r' && t[*pos] != '\n') ++*pos;
    *end = *pos;
    while (*end > *start && (t[*end - 1] == ' ' || t[*end - 1] == '\t')) --*end;
    return true;
}

static bool first_record(const u8* t, u64 n, u8 lead, u8* rec, u32* len) {
    u64 pos = 0, s = 0, e = 0;
    if (!next_line(t, n < 4096 ? n : 4096, &pos, &s, &e) || t[s] != lead) return false;
    if (lead == ':') return e - s >= 11 && hex_bytes(t + s + 1, e - s - 1, rec, 260, len) && *len == (u32)rec[0] + 5u;
    return e - s >= 4 && t[s + 1] >= '0' && t[s + 1] <= '9' && hex_bytes(t + s + 2, e - s - 2, rec, 260, len) &&
           *len == (u32)rec[0] + 1u;
}

namespace {
struct Chunk {
    u64 addr;
    u64 off;            // into the byte pool
    u32 size;
};

struct Span {
    u64 start, end;
};
}  // namespace

static int cmp_span(const void* a, const void* b) {
    const Span* x = (const Span*)a;
    const Span* y = (const Span*)b;
    return x->start < y->start ? -1 : x->start > y->start;
}

// Merges data records into contiguous blocks in the arena. Records are copied in file order, so where two overlap
// the later one wins.
static bool build_blocks(const Vec<Chunk>* chunks, const Vec<u8>* pool, Arena* arena, RawBlocks* out, char* err,
                         u32 err_cap) {
    Vec<Span> spans = {};
    bool ok = vec_reserve(&spans, chunks->count ? chunks->count : 1);
    for (u32 i = 0; ok && i < chunks->count; ++i)
        vec_push(&spans, Span{ chunks->data[i].addr, chunks->data[i].addr + chunks->data[i].size });
    if (ok) qsort(spans.data, spans.count, sizeof(Span), cmp_span);
    u32 nblocks = 0;
    for (u32 i = 0; ok && i < spans.count; ++i) {           // merge in place: spans[0 .. nblocks) are the blocks
        Span* last = nblocks ? &spans.data[nblocks - 1] : nullptr;
        if (last && spans.data[i].start <= last->end && spans.data[i].end - last->start <= MAX_SPAN) {
            if (spans.data[i].end > last->end) last->end = spans.data[i].end;
        } else {
            spans.data[nblocks++] = spans.data[i];
        }
    }
    if (ok) {
        out->blocks = arena_push_array<RawBlock>(arena, nblocks ? nblocks : 1);
        ok = out->blocks != nullptr;
    }
    for (u32 i = 0; ok && i < nblocks; ++i) {
        const u64 n = spans.data[i].end - spans.data[i].start;
        u8* mem = (u8*)arena_push(arena, n ? n : 1, 16);
        if (!mem) { ok = false; break; }
        out->blocks[i] = RawBlock{ spans.data[i].start, (u32)n, mem };
    }
    for (u32 i = 0; ok && i < chunks->count; ++i) {
        const Chunk& c = chunks->data[i];
        u32 lo = 0, hi = nblocks;                            // last block starting at or before c.addr
        while (lo < hi) {
            const u32 mid = (lo + hi) / 2;
            if (out->blocks[mid].addr <= c.addr) lo = mid + 1;
            else hi = mid;
        }
        if (!lo) continue;
        RawBlock& b = out->blocks[lo - 1];
        if (c.addr >= b.addr + b.size) continue;
        const u64 room = b.addr + b.size - c.addr;
        memcpy((u8*)b.data + (c.addr - b.addr), pool->data + c.off, c.size < room ? c.size : room);
    }
    out->count = ok ? nblocks : 0;
    if (!ok) snprintf(err, err_cap, "out of memory");
    vec_free(&spans);
    return ok;
}

bool ihex_parse(const u8* t, u64 n, Arena* arena, RawBlocks* out, char* err, u32 err_cap) {
    *out = {};
    u8 rec[260];
    u32 len = 0;
    if (!first_record(t, n, ':', rec, &len)) {
        snprintf(err, err_cap, "not an Intel HEX file");
        return false;
    }
    Vec<Chunk> chunks = {};
    Vec<u8> pool = {};
    u64 pos = 0, s = 0, e = 0;
    u64 upper = 0;              // extended linear (type 04: << 16) or segment (type 02: << 4) base
    bool ok = true;
    while (ok && next_line(t, n, &pos, &s, &e)) {
        if (t[s] != ':' || !hex_bytes(t + s + 1, e - s - 1, rec, sizeof(rec), &len) || len < 5 || len != (u32)rec[0] + 5u) {
            ++out->bad_lines;
            continue;
        }
        u8 sum = 0;
        for (u32 k = 0; k < len; ++k) sum = (u8)(sum + rec[k]);
        if (sum) ++out->bad_checksums;
        const u32 count = rec[0];
        const u32 off = (u32)rec[1] << 8 | rec[2];
        const u8* d = rec + 4;
        switch (rec[3]) {
            case 0x00: {
                if (!count) break;
                const u64 at = pool.count;
                if (!vec_reserve(&pool, pool.count + count)) { ok = false; break; }
                memcpy(pool.data + at, d, count);
                pool.count += count;
                ok = vec_push(&chunks, Chunk{ upper + off, at, count });
                break;
            }
            case 0x01: pos = n; break;                                          // end of file
            case 0x02: if (count == 2) upper = (u64)((u32)d[0] << 8 | d[1]) << 4; else ++out->bad_lines; break;
            case 0x04: if (count == 2) upper = (u64)((u32)d[0] << 8 | d[1]) << 16; else ++out->bad_lines; break;
            case 0x03:                                                          // CS:IP
                if (count == 4) {
                    out->has_entry = true;
                    out->entry = ((u64)((u32)d[0] << 8 | d[1]) << 4) + ((u32)d[2] << 8 | d[3]);
                }
                break;
            case 0x05:                                                          // EIP
                if (count == 4) {
                    out->has_entry = true;
                    out->entry = (u32)d[0] << 24 | (u32)d[1] << 16 | (u32)d[2] << 8 | d[3];
                }
                break;
            default: ++out->bad_lines; break;
        }
    }
    if (ok) ok = build_blocks(&chunks, &pool, arena, out, err, err_cap);
    else snprintf(err, err_cap, "out of memory");
    vec_free(&chunks);
    vec_free(&pool);
    if (ok && !out->count) { snprintf(err, err_cap, "Intel HEX file without data records"); ok = false; }
    return ok;
}

bool srec_parse(const u8* t, u64 n, Arena* arena, RawBlocks* out, char* err, u32 err_cap) {
    *out = {};
    u8 rec[260];
    u32 len = 0;
    if (!first_record(t, n, 'S', rec, &len)) {
        snprintf(err, err_cap, "not an S-record file");
        return false;
    }
    Vec<Chunk> chunks = {};
    Vec<u8> pool = {};
    u64 pos = 0, s = 0, e = 0;
    bool ok = true;
    while (ok && next_line(t, n, &pos, &s, &e)) {
        if (e - s < 4 || t[s] != 'S' || t[s + 1] < '0' || t[s + 1] > '9' ||
            !hex_bytes(t + s + 2, e - s - 2, rec, sizeof(rec), &len) || len < 2 || len != (u32)rec[0] + 1u) {
            ++out->bad_lines;
            continue;
        }
        u8 sum = 0;
        for (u32 k = 0; k < len; ++k) sum = (u8)(sum + rec[k]);
        if (sum != 0xFF) ++out->bad_checksums;
        const u8 type = (u8)(t[s + 1] - '0');
        static const u8 ADDR_LEN[10] = { 2, 2, 3, 4, 0, 2, 3, 4, 3, 2 };
        const u32 alen = ADDR_LEN[type];
        if (type == 4 || len < 1 + alen + 1) { ++out->bad_lines; continue; }
        u64 addr = 0;
        for (u32 k = 0; k < alen; ++k) addr = addr << 8 | rec[1 + k];
        const u8* d = rec + 1 + alen;
        const u32 count = len - 1 - alen - 1;
        if (type >= 1 && type <= 3) {
            if (!count) continue;
            const u64 at = pool.count;
            if (!vec_reserve(&pool, pool.count + count)) { ok = false; break; }
            memcpy(pool.data + at, d, count);
            pool.count += count;
            ok = vec_push(&chunks, Chunk{ addr, at, count });
        } else if (type >= 7) {
            out->has_entry = true;
            out->entry = addr;
        }
    }
    if (ok) ok = build_blocks(&chunks, &pool, arena, out, err, err_cap);
    else snprintf(err, err_cap, "out of memory");
    vec_free(&chunks);
    vec_free(&pool);
    if (ok && !out->count) { snprintf(err, err_cap, "S-record file without data records"); ok = false; }
    return ok;
}

// ---- detection ----

static bool is_option_rom(const u8* d, u64 size) {
    return size >= 0x20 && d[0] == 0x55 && d[1] == 0xAA && d[2] != 0 && (u64)d[2] * 512 <= size;
}

static bool reset_jump(const u8* p) {
    return p[0] == 0xEA || p[0] == 0xE9 || p[0] == 0xEB || (p[0] == 0x90 && (p[1] == 0xE9 || p[1] == 0xEB)) ||
           (p[0] == 0x90 && p[1] == 0x90 && p[2] == 0xE9) || (p[0] == 0x0F && p[1] == 0x09 && p[2] == 0xE9);
}

RawKind raw_detect(const u8* d, u64 size) {
    if (size >= 22 && d[0] == 'P' && d[1] == 'K' && ((d[2] == 3 && d[3] == 4) || (d[2] == 5 && d[3] == 6))) return RAW_ZIP;
    if (uefi_is_volume(d, size) || uefi_is_capsule(d, size)) return RAW_UEFI;
    u8 rec[260];
    u32 len = 0;
    if (size >= 11 && first_record(d, size, ':', rec, &len)) return RAW_IHEX;
    if (size >= 10 && first_record(d, size, 'S', rec, &len)) return RAW_SREC;
    if (is_option_rom(d, size)) return RAW_OPTION_ROM;
    const bool pow2 = size && (size & (size - 1)) == 0;
    if (pow2 && size >= 64 * KiB && size <= 64 * MiB && reset_jump(d + size - 16)) return RAW_BIOS;
    if (size >= 512 && size <= 64 * MiB && d[510] == 0x55 && d[511] == 0xAA) return RAW_MBR;
    return RAW_FLAT;
}

bool raw_default_layout(RawKind kind, const u8* d, u64 size, RawLayout* out) {
    *out = {};
    out->arch = ARCH_X86_16;
    switch (kind) {
        case RAW_MBR:
            out->base = 0x7C00;
            out->entry = 0x7C00;
            out->map_size = 512;
            return true;
        case RAW_OPTION_ROM:
            out->base = 0xC0000;
            out->entry = 0xC0003;
            out->map_size = (u32)d[2] * 512;
            return true;
        case RAW_BIOS:
            // Up to 1 MiB: the legacy alias below 1 MiB (F000:E05B style far jumps land inside); larger flash parts
            // sit below 4 GiB with the reset vector at 0xFFFFFFF0.
            out->map_size = (u32)size;
            if (size <= 1 * MiB) {
                out->base = 0x100000 - size;
                out->entry = 0xFFFF0;
            } else {
                out->base = 0x100000000ull - size;
                out->entry = 0xFFFFFFF0ull;
            }
            return true;
        default:
            return false;
    }
}

// ---- loading ----

static bool alloc_mem(Image* img, u64 span, char* err, u32 err_cap) {
    const u64 size = page_align(span ? span : 1);
    if (size > MAX_FLAT) {
        snprintf(err, err_cap, "image span 0x%llX is too large", (unsigned long long)size);
        return false;
    }
    img->mem_size = (u32)size;
    img->mem = (u8*)VirtualAlloc(nullptr, img->mem_size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!img->mem) {
        snprintf(err, err_cap, "out of memory for a 0x%X byte image", img->mem_size);
        return false;
    }
    return true;
}

static void set_entry(Image* img, u64 va) {
    const Rva r = image_rva(img, va);
    if (r != RVA_NONE && image_segment_at(img, r)) img->entry = r;
    else img_warn(img, "entry 0x%llX is outside the image", (unsigned long long)va);
}

static Arch pick_arch(Image* img, const LoadOptions* opts, Arch fallback, bool warn_default) {
    if (opts->arch != ARCH_NONE) return opts->arch;
    if (warn_default) img_warn(img, "no architecture given, assuming %s", arch_name(fallback));
    return fallback;
}

static void set_raw_arch(Image* img, Arch arch) {
    img->arch = arch;
    img->isa = isa_of_arch(arch);
    if (arch == ARCH_ARM64) img->abi = ABI_AAPCS64;
    else if (arch == ARCH_ARM32) img->abi = ABI_AAPCS32;
}

static bool load_flat(Image* img, Arena* arena, const u8* data, u64 map, u64 base, const char* name, char* err, u32 err_cap) {
    if (map > MAX_FLAT) {
        snprintf(err, err_cap, "raw image of %llu bytes doesn't fit the 4 GiB address model", (unsigned long long)map);
        return false;
    }
    if (base + page_align(map) < base) {
        snprintf(err, err_cap, "base 0x%llX + size wraps the address space", (unsigned long long)base);
        return false;
    }
    if (!alloc_mem(img, map, err, err_cap)) return false;
    memcpy(img->mem, data, map);
    img->base = base;
    img->segs = arena_push_array<Segment>(arena, 1);
    if (!img->segs) { snprintf(err, err_cap, "out of memory"); return false; }
    Segment* s = &img->segs[0];
    s->rva = 0;
    s->vsize = (u32)map;
    s->file_off = 0;
    s->file_size = (u32)map;
    s->flags = SEG_READ | SEG_WRITE | SEG_EXEC | SEG_CODE;
    strncpy_s(s->name, name, _TRUNCATE);
    img->seg_count = 1;
    return true;
}

static bool load_blocks(Image* img, Arena* arena, const RawBlocks* rb, const char* prefix, const LoadOptions* opts,
                        char* err, u32 err_cap) {
    const u64 limit = ld_span_limit(img->file_size);
    const u64 max_span = limit < MAX_SPAN ? limit : MAX_SPAN;
    const u64 base = rb->blocks[0].addr;
    u32 keep = 0;
    u64 end = base;
    while (keep < rb->count) {
        const RawBlock& b = rb->blocks[keep];
        if (b.addr < base || b.size > ~0ull - b.addr) break;
        const u64 off = b.addr - base;
        if (off > max_span || b.size > max_span - off) break;
        if (b.addr + b.size > end) end = b.addr + b.size;
        ++keep;
    }
    if (!keep) {
        snprintf(err, err_cap, "%s image exceeds mapped span limit", prefix);
        return false;
    }
    if (keep < rb->count)
        img_warn(img, "%u blocks above 0x%llX dropped (mapped span limited to %llu MiB)", rb->count - keep,
                 (unsigned long long)(base + max_span), (unsigned long long)(max_span / MiB));
    if (opts->has_base) img_warn(img, "%s addresses are absolute: --base ignored", prefix);
    if (!alloc_mem(img, end - base, err, err_cap)) return false;
    img->base = base;
    img->segs = arena_push_array<Segment>(arena, keep);
    if (!img->segs) { snprintf(err, err_cap, "out of memory"); return false; }
    for (u32 i = 0; i < keep; ++i) {
        const RawBlock& b = rb->blocks[i];
        Segment* s = &img->segs[img->seg_count++];
        s->rva = (Rva)(b.addr - base);
        s->vsize = b.size;
        s->file_off = 0;                    // parsed from text: no 1:1 file bytes
        s->file_size = b.size;              // all initialized
        s->flags = SEG_READ | SEG_WRITE | SEG_EXEC | SEG_CODE;
        snprintf(s->name, sizeof(s->name), "%s%u", prefix, i);
        memcpy(img->mem + s->rva, b.data, b.size);
    }
    if (rb->bad_checksums) img_warn(img, "%u records with bad checksums", rb->bad_checksums);
    if (rb->bad_lines) img_warn(img, "%u malformed lines skipped", rb->bad_lines);
    return true;
}

static thread_local u32 t_depth;

static bool load_member(Image* img, Arena* arena, const u8* data, u64 size, const LoadOptions* opts, char* err, u32 err_cap) {
    if (t_depth >= MAX_DEPTH) {
        snprintf(err, err_cap, "containers nested too deeply");
        return false;
    }
    ContainerList list;
    if (!container_list(data, size, arena, &list, err, err_cap)) return false;
    const u32 idx = opts->member ? container_find(&list, opts->member) : container_default_member(&list);
    if (idx == CE_NONE) {
        if (opts->member) snprintf(err, err_cap, "%s has no member '%s' (%u entries)", container_kind_name(list.kind), opts->member, list.count);
        else snprintf(err, err_cap, "%s with %u entries and no loadable member", container_kind_name(list.kind), list.count);
        return false;
    }
    const u8* m = nullptr;
    u64 msize = 0;
    if (!container_extract(&list, idx, arena, DEC_DEFAULT_CAP, &m, &msize, err, err_cap)) return false;
    LoadOptions sub = *opts;
    sub.member = nullptr;
    sub.format = image_detect(m, msize) == FMT_UNKNOWN ? FMT_RAW : FMT_UNKNOWN;     // unknown bytes: flat binary
    ++t_depth;
    const bool ok = image_load(img, arena, m, msize, &sub, err, err_cap);
    --t_depth;
    if (ok && !opts->member)
        img_warn(img, "%s: opened member '%s' of %u entries (choose one with --member)", container_kind_name(list.kind),
                 list.entries[idx].path, list.count);
    return ok;
}

bool raw_load(Image* img, Arena* arena, const u8* data, u64 size, const LoadOptions* opts, char* err, u32 err_cap) {
    LoadOptions none = {};
    if (!opts) opts = &none;
    const bool te = size >= 2 && data[0] == 'V' && data[1] == 'Z';
    if (opts->format == FMT_TE || (opts->format == FMT_UNKNOWN && te)) return te_load(img, arena, data, size, opts, err, err_cap);
    RawKind kind = raw_detect(data, size);
    if (opts->member || kind == RAW_ZIP || kind == RAW_UEFI ||
        (kind == RAW_OPTION_ROM && optrom_first_image_is_efi(data, size))) {
        if (container_detect(data, size) != CT_NONE) return load_member(img, arena, data, size, opts, err, err_cap);
        if (opts->member) {
            snprintf(err, err_cap, "--member given, but the file is not a container");
            return false;
        }
        kind = RAW_FLAT;
    }
    *img = {};
    img->file = data;
    img->file_size = size;
    img->entry = RVA_NONE;
    img->format = FMT_RAW;
    img->abi = ABI_NONE;
    if (!size) {
        snprintf(err, err_cap, "empty file");
        return false;
    }

    if (kind == RAW_IHEX || kind == RAW_SREC) {
        RawBlocks rb;
        const bool parsed = kind == RAW_IHEX ? ihex_parse(data, size, arena, &rb, err, err_cap)
                                             : srec_parse(data, size, arena, &rb, err, err_cap);
        if (!parsed) return false;
        set_raw_arch(img, pick_arch(img, opts, ARCH_X86, true));
        if (!load_blocks(img, arena, &rb, kind == RAW_IHEX ? "hex" : "srec", opts, err, err_cap)) { image_free(img); return false; }
        if (opts->has_entry) set_entry(img, opts->entry);
        else if (rb.has_entry) set_entry(img, rb.entry);
        else img->entry = 0;
        return true;
    }

    RawLayout lay;
    if (raw_default_layout(kind, data, size, &lay)) {
        set_raw_arch(img, pick_arch(img, opts, lay.arch, false));
        const u64 base = opts->has_base ? opts->base : lay.base;
        const u64 entry = opts->has_entry ? opts->entry : lay.entry - lay.base + base;
        const char* name = kind == RAW_MBR ? "boot" : kind == RAW_OPTION_ROM ? "rom" : "flash";
        if (!load_flat(img, arena, data, lay.map_size, base, name, err, err_cap)) { image_free(img); return false; }
        if (size > lay.map_size)
            img_warn(img, "%s: %llu more bytes after the first 0x%X not mapped", raw_kind_name(kind),
                     (unsigned long long)(size - lay.map_size), lay.map_size);
        if (kind == RAW_OPTION_ROM) {
            u8 sum = 0;
            for (u32 i = 0; i < lay.map_size; ++i) sum = (u8)(sum + data[i]);
            if (sum) img_warn(img, "option ROM checksum is off by 0x%02X", sum);
        }
        set_entry(img, entry);
        return true;
    }

    set_raw_arch(img, pick_arch(img, opts, ARCH_X86, true));
    const u64 base = opts->has_base ? opts->base : 0;
    if (!load_flat(img, arena, data, size, base, "raw", err, err_cap)) { image_free(img); return false; }
    set_entry(img, opts->has_entry ? opts->entry : base);
    return true;
}

// ---- base-address detection ----

static bool printable(u8 c) { return (c >= 0x20 && c < 0x7F) || c == '\t' || c == '\n' || c == '\r'; }

// Typical function starts per mode (frame setup, hot-patch pad, register saves / stack allocation).
static bool prologue(const u8* p, u64 avail, Arch arch, bool aligned4) {
    if (avail < 4) return false;
    if (arch == ARCH_ARM64) {
        u32 w;
        memcpy(&w, p, 4);
        if ((w & 0xFFE07FFFu) == 0xA9A07BFDu) return true;                          // stp x29, x30, [sp, #-imm]!
        if ((w & 0xFF8003FFu) == 0xD10003FFu) {                                     // sub sp, sp, #imm (16B aligned)
            const u32 imm12 = (w >> 10) & 0xFFFu;
            if (imm12 && ((w & 0x00400000u) || (imm12 & 0xFu) == 0)) return true;
        }
        if (w == 0xD503233Fu || w == 0xD503237Fu ||                                 // paciasp / pacibsp
            w == 0xD503245Fu || w == 0xD50324DFu) return true;                      // bti c / bti jc
        return false;
    }
    if (arch == ARCH_ARM32) {
        if (aligned4) {
            u32 w;
            memcpy(&w, p, 4);
            if ((w & 0xFFFFC000u) == 0xE92D4000u || w == 0xE52DE004u) return true;  // ARM: push {..., lr} / str lr, [sp, #-4]!
        }
        u16 h0, h1;
        memcpy(&h0, p, 2);
        memcpy(&h1, p + 2, 2);
        if ((h0 & 0xFF00u) == 0xB500u) return true;                                 // Thumb-16: push {..., lr}
        if (h0 == 0xE92Du && (h1 & 0xE000u) == 0x4000u) return true;                // Thumb-32: push.w {..., lr}
        return false;
    }
    if (p[0] == 0x55 && ((p[1] == 0x89 && p[2] == 0xE5) || (p[1] == 0x8B && p[2] == 0xEC))) return true;
    if (arch == ARCH_X64) {
        if (p[0] == 0x55 && p[1] == 0x48 && p[2] == 0x89 && p[3] == 0xE5) return true;
        if (p[0] == 0x48 && p[1] == 0x83 && p[2] == 0xEC) return true;                          // sub rsp, imm8
        if (p[0] == 0x48 && p[1] == 0x89 && (p[2] & 0xC7) == 0x44 && p[3] == 0x24) return true; // mov [rsp+x], r
        if (p[0] == 0x40 && p[1] >= 0x53 && p[1] <= 0x57) return true;                         // push rbx..rdi (REX)
    } else {
        if (p[0] == 0x8B && p[1] == 0xFF && p[2] == 0x55) return true;                          // mov edi, edi
    }
    return false;
}

namespace {
struct VoteMap {                    // open addressing: candidate base -> votes
    u64* keys;
    u32* votes;
    u32 mask, used;
};
}  // namespace

static void vote(VoteMap* m, u64 key) {
    u32 h = (u32)((key * 0x9E3779B97F4A7C15ull) >> 40) & m->mask;
    for (;;) {
        if (m->votes[h] && m->keys[h] == key) { m->votes[h]++; return; }
        if (!m->votes[h]) {
            if (m->used * 4 >= (m->mask + 1) * 3) return;       // full: ignore new candidates
            m->keys[h] = key;
            m->votes[h] = 1;
            m->used++;
            return;
        }
        h = (h + 1) & m->mask;
    }
}

static int cmp_u64(const void* a, const void* b) {
    const u64 x = *(const u64*)a, y = *(const u64*)b;
    return x < y ? -1 : x > y;
}

static bool sorted_has(const u64* v, u32 n, u64 x) {
    u32 lo = 0, hi = n;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (v[mid] < x) lo = mid + 1;
        else hi = mid;
    }
    return lo < n && v[lo] == x;
}

static int cmp_cand(const void* a, const void* b) {
    const BaseCandidate* x = (const BaseCandidate*)a;
    const BaseCandidate* y = (const BaseCandidate*)b;
    if (x->score != y->score) return x->score > y->score ? -1 : 1;
    return x->base < y->base ? -1 : x->base > y->base;
}

u32 raw_guess_base(const u8* data, u64 size, Arch arch, BaseCandidate* out, u32 max_out) {
    if (!size || !max_out || size > MAX_FLAT) return 0;
    const u32 ptr = arch_is_64(arch) ? 8 : arch == ARCH_X86_16 ? 2 : 4;
    const u64 align = arch == ARCH_X86_16 ? 16 : 4096;
    const u64 addr_max = arch_is_64(arch) ? (1ull << 48) : arch == ARCH_X86_16 ? 0x110000 : (1ull << 32);
    const u64 min_ptr = arch == ARCH_X86_16 ? 0 : 0x10000;

    // Targets: string starts (>= 4 printable bytes then NUL, after a non-printable byte) and prologues, bucketed by
    // their offset modulo the alignment so each pointer only meets targets it could be aligned with.
    Vec<u64> strs = {}, code = {};
    for (u64 i = 0; i < size && strs.count < (1u << 20);) {
        if (!printable(data[i]) || (i && printable(data[i - 1]))) { ++i; continue; }
        u64 j = i;
        while (j < size && printable(data[j])) ++j;
        if (j - i >= 4 && j < size && data[j] == 0) vec_push(&strs, i);
        i = j + 1;
    }
    const u64 step = arch == ARCH_ARM64 ? 4 : arch == ARCH_ARM32 ? 2 : 1;
    for (u64 i = 0; i + 4 <= size && code.count < (1u << 20); i += step)
        if (prologue(data + i, size - i, arch, (i & 3) == 0)) vec_push(&code, i);
    const u32 nbuckets = (u32)align;
    u32* bucket_start = (u32*)calloc(nbuckets + 1, sizeof(u32));
    u64* targets = (u64*)malloc(((size_t)strs.count + code.count + 1) * sizeof(u64));
    VoteMap vm = {};
    vm.mask = (1u << 20) - 1;
    vm.keys = (u64*)malloc((size_t)(vm.mask + 1) * sizeof(u64));
    vm.votes = (u32*)calloc((size_t)vm.mask + 1, sizeof(u32));
    u32 n_out = 0;
    if (bucket_start && targets && vm.keys && vm.votes) {
        for (u32 i = 0; i < strs.count; ++i) bucket_start[(strs.data[i] & (align - 1)) + 1]++;
        for (u32 i = 0; i < code.count; ++i) bucket_start[(code.data[i] & (align - 1)) + 1]++;
        for (u32 b = 0; b < nbuckets; ++b) bucket_start[b + 1] += bucket_start[b];
        u32* fill = (u32*)malloc((size_t)nbuckets * sizeof(u32));
        if (fill) {
            memcpy(fill, bucket_start, (size_t)nbuckets * sizeof(u32));
            for (u32 i = 0; i < strs.count; ++i) targets[fill[strs.data[i] & (align - 1)]++] = strs.data[i];
            for (u32 i = 0; i < code.count; ++i) targets[fill[code.data[i] & (align - 1)]++] = code.data[i];
            free(fill);
            // Vote: every aligned pointer-sized value against the targets in its bucket (capped per bucket).
            u64 votes_cast = 0;
            auto cast_votes = [&](u64 v) {
                const u32 b = (u32)(v & (align - 1));
                u32 lo = bucket_start[b], hi = bucket_start[b + 1];
                if (hi - lo > 64) hi = lo + 64;
                for (u32 k = lo; k < hi; ++k) {
                    if (targets[k] > v) continue;
                    const u64 base = v - targets[k];
                    if (base + size > addr_max) continue;
                    vote(&vm, base);
                    ++votes_cast;
                }
            };
            for (u64 off = 0; off + ptr <= size && votes_cast < (1ull << 26); off += ptr) {
                u64 v = 0;
                memcpy(&v, data + off, ptr);
                if (v < min_ptr || v >= addr_max) continue;
                cast_votes(v);
                if (arch == ARCH_ARM32 && (v & 1)) cast_votes(v & ~1ull);
            }
        }
        // Rescore the most voted candidates exactly: distinct pointers hitting string starts / prologues.
        BaseCandidate top[64];
        u32 ntop = 0;
        for (u32 h = 0; h <= vm.mask; ++h) {
            if (!vm.votes[h]) continue;
            BaseCandidate c = { vm.keys[h], vm.votes[h], 0, 0 };
            if (ntop < 64) top[ntop++] = c;
            else {
                u32 worst = 0;
                for (u32 k = 1; k < 64; ++k) if (top[k].score < top[worst].score) worst = k;
                if (top[worst].score < c.score) top[worst] = c;
            }
        }
        qsort(strs.data, strs.count, sizeof(u64), cmp_u64);
        qsort(code.data, code.count, sizeof(u64), cmp_u64);
        Vec<u64> seen = {};
        for (u32 c = 0; c < ntop; ++c) {
            seen.count = 0;
            const u64 base = top[c].base;
            for (u64 off = 0; off + ptr <= size; off += ptr) {
                u64 v = 0;
                memcpy(&v, data + off, ptr);
                if (v < base || v - base >= size) continue;
                vec_push(&seen, v - base);
            }
            qsort(seen.data, seen.count, sizeof(u64), cmp_u64);
            vec_unique(&seen);
            u32 sh = 0, ch = 0;
            for (u32 k = 0; k < seen.count; ++k) {
                const u64 r = seen.data[k];
                if (sorted_has(strs.data, strs.count, r)) ++sh;
                else if (sorted_has(code.data, code.count, r) ||
                         (arch == ARCH_ARM32 && (r & 1) && sorted_has(code.data, code.count, r & ~1ull)))
                    ++ch;
            }
            top[c].string_hits = sh;
            top[c].code_hits = ch;
            top[c].score = sh + 2 * ch;
        }
        vec_free(&seen);
        qsort(top, ntop, sizeof(BaseCandidate), cmp_cand);
        for (u32 c = 0; c < ntop && n_out < max_out; ++c)
            if (top[c].score) out[n_out++] = top[c];
    }
    free(bucket_start);
    free(targets);
    free(vm.keys);
    free(vm.votes);
    vec_free(&strs);
    vec_free(&code);
    return n_out;
}
