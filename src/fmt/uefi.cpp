// UEFI firmware volume / FFS / section / capsule parser (PI spec volume 3). Builds a flat pre-order node tree;
// compressed (EFI / Tiano / LZMA / LZMA+x86 BCJ) and GUID-defined sections are decoded into the arena and parsed
// recursively. Every size field is untrusted: nodes are clipped to their parent, depth and node counts are bounded,
// and the total decompressed size is limited by the caller's budget.
#include "fmt/uefi.h"
#include "fmt/ct.h"
#include "core/arena.h"
#include "core/brotli.h"
#include "core/decompress.h"
#include "core/vec.h"
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

static constexpr u32 NONE32 = 0xFFFFFFFFu;
static constexpr u32 MAX_DEPTH = 16;
static constexpr u32 MAX_NODES = 1u << 20;

static UefiGuid mkguid(u32 d1, u16 d2, u16 d3, u8 a, u8 b, u8 c, u8 d, u8 e, u8 f, u8 g, u8 h) {
    UefiGuid r;
    memcpy(r.b, &d1, 4);
    memcpy(r.b + 4, &d2, 2);
    memcpy(r.b + 6, &d3, 2);
    const u8 tail[8] = { a, b, c, d, e, f, g, h };
    memcpy(r.b + 8, tail, 8);
    return r;
}

static const UefiGuid FFS1 = mkguid(0x7A9354D9, 0x0468, 0x444A, 0x81, 0xCE, 0x0B, 0xF6, 0x17, 0xD8, 0x90, 0xDF);
static const UefiGuid FFS2 = mkguid(0x8C8CE578, 0x8A3D, 0x4F1C, 0x99, 0x35, 0x89, 0x61, 0x85, 0xC3, 0x2D, 0xD3);
static const UefiGuid FFS3 = mkguid(0x5473C07A, 0x3DCB, 0x4DCA, 0xBD, 0x6F, 0x1E, 0x96, 0x89, 0xE7, 0x34, 0x9A);
static const UefiGuid LZMA_GUID = mkguid(0xEE4E5898, 0x3914, 0x4259, 0x9D, 0x6E, 0xDC, 0x7B, 0xD7, 0x94, 0x03, 0xCF);
static const UefiGuid LZMA_F86_GUID = mkguid(0xD42AE6BD, 0x1352, 0x4BFB, 0x90, 0x9A, 0xCA, 0x72, 0xA6, 0xEA, 0xE8, 0x89);
static const UefiGuid TIANO_GUID = mkguid(0xA31280AD, 0x481E, 0x41B6, 0x95, 0xE8, 0x12, 0x7F, 0x4C, 0x98, 0x47, 0x79);
static const UefiGuid BROTLI_GUID = mkguid(0x3D532050, 0x5CDA, 0x4FD0, 0x87, 0x9E, 0x0F, 0x7F, 0x63, 0x0D, 0x5A, 0xFB);
static const UefiGuid CRC32_GUID = mkguid(0xFC1BCDB0, 0x7D31, 0x49AA, 0x93, 0x6A, 0xA4, 0x60, 0x0D, 0x9D, 0xD0, 0x83);
static const UefiGuid CAPSULE_GUIDS[] = {
    mkguid(0x3B6686BD, 0x0D76, 0x4030, 0xB7, 0x0E, 0xB5, 0x51, 0x9E, 0x2F, 0xC5, 0xA0),    // EFI_CAPSULE_GUID
    mkguid(0x6DCBD5ED, 0xE82D, 0x4C44, 0xBD, 0xA1, 0x71, 0x94, 0x19, 0x9A, 0xD9, 0x2A),    // EFI_FMP_CAPSULE_GUID
    mkguid(0x539182B9, 0xABB5, 0x4391, 0xB6, 0x9A, 0xE3, 0xA9, 0x43, 0xF7, 0x2F, 0xCC),    // Intel capsule
    mkguid(0x4A3CA68B, 0x7723, 0x48FB, 0x80, 0x3D, 0x57, 0x8C, 0xC1, 0xFE, 0xC4, 0x4D),    // AMI Aptio signed
    mkguid(0x14EEBB90, 0x890A, 0x43DB, 0xAE, 0xD1, 0x5D, 0x3C, 0x45, 0x88, 0xA4, 0x18),    // AMI Aptio
};

static bool guid_eq(const u8* p, const UefiGuid& g) { return !memcmp(p, g.b, 16); }
static u16 rd16(const u8* p) { u16 v; memcpy(&v, p, 2); return v; }
static u32 rd24(const u8* p) { return (u32)p[0] | (u32)p[1] << 8 | (u32)p[2] << 16; }
static u32 rd32(const u8* p) { u32 v; memcpy(&v, p, 4); return v; }
static u64 rd64(const u8* p) { u64 v; memcpy(&v, p, 8); return v; }
static u64 align_up(u64 v, u64 a) { return (v + a - 1) & ~(a - 1); }

const char* uefi_file_type_name(u8 t) {
    static const char* const names[] = { "all", "raw", "freeform", "SEC core", "PEI core", "DXE core", "PEIM", "driver",
                                         "combined PEIM / driver", "application", "MM", "volume image",
                                         "combined MM / DXE", "MM core", "MM standalone", "MM core standalone" };
    if (t < ARRAY_COUNT(names)) return names[t];
    if (t == 0xF0) return "pad";
    if (t >= 0xC0 && t <= 0xDF) return "OEM";
    if (t >= 0xE0 && t <= 0xEF) return "debug";
    return "unknown";
}

const char* uefi_section_type_name(u8 t) {
    switch (t) {
        case 0x01: return "compression";
        case 0x02: return "guid-defined";
        case 0x03: return "disposable";
        case 0x10: return "pe32";
        case 0x11: return "pic";
        case 0x12: return "te";
        case 0x13: return "dxe-depex";
        case 0x14: return "version";
        case 0x15: return "ui";
        case 0x16: return "compat16";
        case 0x17: return "volume-image";
        case 0x18: return "freeform-subtype";
        case 0x19: return "raw";
        case 0x1B: return "pei-depex";
        case 0x1C: return "mm-depex";
        default: return "unknown";
    }
}

// ---- parser ----

namespace {
struct Parser {
    Arena* arena;
    Vec<UefiNode> nodes;
    u64 budget;                     // decompressed bytes still allowed
    char* warn;
    u32 warn_cap;
    bool oom;
};
}  // namespace

static void pwarn(Parser* P, const char* fmt, ...) {
    const size_t len = strlen(P->warn);
    if (len + 4 >= P->warn_cap) return;
    char* p = P->warn + len;
    size_t cap = P->warn_cap - len;
    if (len) { memcpy(p, "; ", 2); p += 2; cap -= 2; }
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(p, cap, fmt, ap);
    va_end(ap);
}

static u32 add_node(Parser* P, u32 parent, u8 kind, u8 type, u8 depth, const u8* data, u64 size, u64 offset) {
    if (P->nodes.count >= MAX_NODES) {
        if (!P->oom) pwarn(P, "more than %u nodes: rest skipped", MAX_NODES);
        P->oom = true;
        return NONE32;
    }
    UefiNode* n = vec_push(&P->nodes);
    if (!n) { P->oom = true; return NONE32; }
    n->parent = parent;
    n->file = parent != NONE32 ? P->nodes.data[parent].file : NONE32;
    n->kind = kind;
    n->type = type;
    n->depth = depth;
    n->data = data;
    n->size = size;
    n->offset = offset;
    return P->nodes.count - 1;
}

static UefiNode* node(Parser* P, u32 i) { return &P->nodes.data[i]; }

// UTF-16LE (unaligned, untrusted, maybe unterminated) -> UTF-8 in the arena.
static const char* utf16_to_utf8(Arena* arena, const u8* p, u64 bytes) {
    char tmp[512];
    u32 n = 0;
    for (u64 i = 0; i + 1 < bytes && n + 4 < sizeof(tmp); i += 2) {
        u32 c = rd16(p + i);
        if (!c) break;
        if (c >= 0xD800 && c < 0xDC00 && i + 3 < bytes) {
            const u32 lo = rd16(p + i + 2);
            if (lo >= 0xDC00 && lo < 0xE000) {
                c = 0x10000 + ((c - 0xD800) << 10) + (lo - 0xDC00);
                i += 2;
            }
        }
        if (c < 0x20) c = '?';
        if (c < 0x80) tmp[n++] = (char)c;
        else if (c < 0x800) { tmp[n++] = (char)(0xC0 | c >> 6); tmp[n++] = (char)(0x80 | (c & 0x3F)); }
        else if (c < 0x10000) {
            tmp[n++] = (char)(0xE0 | c >> 12);
            tmp[n++] = (char)(0x80 | ((c >> 6) & 0x3F));
            tmp[n++] = (char)(0x80 | (c & 0x3F));
        } else {
            tmp[n++] = (char)(0xF0 | c >> 18);
            tmp[n++] = (char)(0x80 | ((c >> 12) & 0x3F));
            tmp[n++] = (char)(0x80 | ((c >> 6) & 0x3F));
            tmp[n++] = (char)(0x80 | (c & 0x3F));
        }
    }
    return arena_strdup(arena, tmp, n);
}

// x86 BCJ filter (decode direction) for LZMA F86 sections: call / jmp rel32 operands were made absolute by the
// compressor. Same algorithm as the LZMA SDK's Bra86.c (public domain), state starting at 0, ip 0.
static void bcj_x86_decode(u8* data, u64 size) {
    if (size < 5) return;
    const auto ms_byte = [](u8 b) { return ((b + 1) & 0xFE) == 0; };
    u32 mask = 0;
    u64 pos = 0;
    const u64 limit = size - 4;
    const u32 ip = 5;
    for (;;) {
        u64 p = pos;
        while (p < limit && (data[p] & 0xFE) != 0xE8) ++p;
        const u64 d = p - pos;
        pos = p;
        if (p >= limit) return;
        if (d > 2) {
            mask = 0;
        } else {
            mask >>= (u32)d;
            if (mask != 0 && (mask > 4 || mask == 3 || ms_byte(data[p + (mask >> 1) + 1]))) {
                mask = (mask >> 1) | 4;
                ++pos;
                continue;
            }
        }
        if (ms_byte(data[p + 4])) {
            u32 v = (u32)data[p + 4] << 24 | (u32)data[p + 3] << 16 | (u32)data[p + 2] << 8 | data[p + 1];
            const u32 cur = ip + (u32)pos;
            pos += 5;
            v -= cur;
            if (mask != 0) {
                const u32 sh = (mask & 6) << 2;
                if (ms_byte((u8)(v >> sh))) {
                    v ^= ((u32)0x100 << sh) - 1;
                    v -= cur;
                }
                mask = 0;
            }
            data[p + 1] = (u8)v;
            data[p + 2] = (u8)(v >> 8);
            data[p + 3] = (u8)(v >> 16);
            data[p + 4] = (u8)(0 - ((v >> 24) & 1));
        } else {
            mask = (mask >> 1) | 4;
            ++pos;
        }
    }
}

// Decoded bytes move into the arena; the budget bounds the total over the whole tree.
static const u8* keep(Parser* P, DecBuf* b, u64* size) {
    u8* p = (u8*)arena_push(P->arena, b->size ? b->size : 1, 16);
    if (p) memcpy(p, b->data, b->size);
    else P->oom = true;
    *size = b->size;
    dec_free(b);
    return p;
}

static bool charge_budget(Parser* P, u64 bytes, u64 packed) {
    if (P->budget >= bytes) P->budget -= bytes;
    else P->budget = 0;
    if (!ct_budget_charge(bytes, packed)) {
        P->budget = 0;
        pwarn(P, "decompression budget exhausted");
        return false;
    }
    return true;
}

enum Codec { CODEC_EFI_OR_TIANO, CODEC_TIANO_OR_EFI, CODEC_LZMA, CODEC_LZMA_F86, CODEC_BROTLI };

static const u8* decode(Parser* P, Codec codec, const u8* src, u64 n, u64 expect, u64* out_size) {
    if (!P->budget || !ct_budget_cap(P->budget)) {
        P->budget = 0;
        pwarn(P, "decompression budget exhausted");
        return nullptr;
    }
    DecBuf b = {};
    u8 st = DEC_BAD;
    if (codec == CODEC_LZMA || codec == CODEC_LZMA_F86) {
        const u64 cap = ct_budget_cap(P->budget);
        st = lzma_alone_decode(src, n, cap, &b);
        const u64 charged = b.size ? b.size : b.cap;
        if (!charge_budget(P, charged, n)) {
            dec_free(&b);
            return nullptr;
        }
        if (st == DEC_OK && codec == CODEC_LZMA_F86) bcj_x86_decode(b.data, b.size);
    } else if (codec == CODEC_BROTLI) {
        // EDK2 Brotli sections prepend a 16-byte header (u64 UncompressedSize, u64 ScratchSize).
        const u64 cap = ct_budget_cap(P->budget);
        if (n > 16) {
            const u64 hdr_unpacked = rd64(src);
            st = brotli_decode(src + 16, n - 16, cap, &b, nullptr);
            if (!charge_budget(P, b.size ? b.size : b.cap, n - 16)) { dec_free(&b); return nullptr; }
            if (st == DEC_OK && hdr_unpacked && b.size != hdr_unpacked) st = DEC_BAD;
        }
        if (st != DEC_OK) {
            dec_free(&b);
            const u64 cap2 = ct_budget_cap(P->budget);
            st = cap2 ? brotli_decode(src, n, cap2, &b, nullptr) : DEC_LIMIT;
            if (!charge_budget(P, b.size ? b.size : b.cap, n)) { dec_free(&b); return nullptr; }
        }
    } else {
        // EFI 1.1 and Tiano share the format; which one a "standard compression" section uses isn't recorded, so
        // try the likely one first and accept the result whose size matches.
        const bool tiano_first = codec == CODEC_TIANO_OR_EFI;
        for (u32 attempt = 0; attempt < 2; ++attempt) {
            const u64 cap = ct_budget_cap(P->budget);
            if (!cap) {
                P->budget = 0;
                pwarn(P, "decompression budget exhausted");
                st = DEC_LIMIT;
                break;
            }
            dec_free(&b);
            st = efi_decompress(src, n, attempt == 0 ? tiano_first : !tiano_first, cap, &b);
            const u64 charged = b.size ? b.size : b.cap;
            if (!charge_budget(P, charged, n)) {
                st = DEC_LIMIT;
                break;
            }
            if (st == DEC_OK && (expect == ~0ull || expect == 0 || b.size == expect)) break;
            if (st == DEC_OK) st = DEC_BAD;
        }
    }
    if (st != DEC_OK) {
        dec_free(&b);
        return nullptr;
    }
    return keep(P, &b, out_size);
}

static void parse_sections(Parser* P, const u8* d, u64 n, u32 parent, u8 depth);
static u64 parse_volume(Parser* P, const u8* d, u64 n, u64 offset, u32 parent, u8 depth);
static void scan(Parser* P, const u8* d, u64 n, u32 parent, u8 depth);

static void set_body(Parser* P, u32 id, const u8* body, u64 size) {
    node(P, id)->body = body;
    node(P, id)->body_size = size;
}

static void parse_sections(Parser* P, const u8* d, u64 n, u32 parent, u8 depth) {
    if (depth >= MAX_DEPTH) { pwarn(P, "sections nested too deeply"); return; }
    u64 pos = 0;
    while (pos + 4 <= n && !P->oom) {
        const u8* s = d + pos;
        u64 size = rd24(s);
        const u8 type = s[3];
        u32 hdr = 4;
        bool large = false;
        if (size == 0 && type == 0) break;                              // zero padding
        if (size == 0xFFFFFF && type == 0xFF) break;                    // erased flash
        if (size == 0xFFFFFF) {
            if (pos + 8 > n) break;
            size = rd32(s + 4);
            hdr = 8;
            large = true;
        }
        if (size < hdr) { pwarn(P, "section of %llu bytes at 0x%llX", (unsigned long long)size, (unsigned long long)pos); break; }
        u16 flags = large ? UF_LARGE : 0;
        if (size > n - pos) { size = n - pos; flags |= UF_TRUNCATED; }
        const u32 id = add_node(P, parent, UN_SECTION, type, depth, s, size, pos);
        if (id == NONE32) return;
        node(P, id)->flags = flags;
        const u8* body = s + hdr;
        u64 body_size = size - hdr;
        set_body(P, id, body, body_size);
        switch (type) {
            case 0x01: {                                                // compression
                if (body_size < 5) { node(P, id)->flags |= UF_TRUNCATED; break; }
                const u32 unpacked = rd32(body);
                const u8 ctype = body[4];
                set_body(P, id, body + 5, body_size - 5);
                if (ctype == 0) {
                    parse_sections(P, body + 5, body_size - 5, id, (u8)(depth + 1));
                } else if (ctype == 1) {
                    u64 out = 0;
                    const u8* dec = decode(P, CODEC_EFI_OR_TIANO, body + 5, body_size - 5, unpacked, &out);
                    if (!dec) { node(P, id)->flags |= UF_DECODE_FAILED; break; }
                    set_body(P, id, dec, out);
                    node(P, id)->flags |= UF_DECODED;
                    parse_sections(P, dec, out, id, (u8)(depth + 1));
                } else {
                    node(P, id)->flags |= UF_UNSUPPORTED;
                }
                break;
            }
            case 0x02: {                                                // GUID-defined
                if (body_size < 20) { node(P, id)->flags |= UF_TRUNCATED; break; }
                memcpy(node(P, id)->guid.b, body, 16);
                const u16 data_off = rd16(body + 16);
                const u16 attrs = rd16(body + 18);
                if (data_off < hdr + 20 || data_off > size) { node(P, id)->flags |= UF_TRUNCATED; break; }
                const u8* gd = s + data_off;
                const u64 gn = size - data_off;
                set_body(P, id, gd, gn);
                const UefiGuid& g = node(P, id)->guid;
                Codec codec = CODEC_LZMA;
                bool known = true;
                if (guid_eq(g.b, LZMA_GUID)) codec = CODEC_LZMA;
                else if (guid_eq(g.b, LZMA_F86_GUID)) codec = CODEC_LZMA_F86;
                else if (guid_eq(g.b, TIANO_GUID)) codec = CODEC_TIANO_OR_EFI;
                else if (guid_eq(g.b, BROTLI_GUID)) codec = CODEC_BROTLI;
                else known = false;
                if (known) {
                    u64 out = 0;
                    const u8* dec = decode(P, codec, gd, gn, ~0ull, &out);
                    if (!dec) { node(P, id)->flags |= UF_DECODE_FAILED; break; }
                    set_body(P, id, dec, out);
                    node(P, id)->flags |= UF_DECODED;
                    parse_sections(P, dec, out, id, (u8)(depth + 1));
                } else if (guid_eq(g.b, CRC32_GUID)) {
                    if (data_off >= hdr + 24 && crc32_ieee(0, gd, gn) != rd32(body + 20)) node(P, id)->flags |= UF_BAD_DATA_CHECKSUM;
                    parse_sections(P, gd, gn, id, (u8)(depth + 1));
                } else if (attrs & 1) {                                 // processing required: can't look inside
                    node(P, id)->flags |= UF_UNSUPPORTED;
                } else {
                    parse_sections(P, gd, gn, id, (u8)(depth + 1));
                }
                break;
            }
            case 0x03:                                                  // disposable: encapsulates sections
                parse_sections(P, body, body_size, id, (u8)(depth + 1));
                break;
            case 0x17:                                                  // firmware volume image
                scan(P, body, body_size, id, (u8)(depth + 1));
                break;
            case 0x15: {                                                // user interface name
                const u32 f = node(P, id)->file;
                const char* name = utf16_to_utf8(P->arena, body, body_size);
                node(P, id)->name = name;
                if (f != NONE32 && !node(P, f)->name) node(P, f)->name = name;
                break;
            }
            case 0x14:                                                  // version: build number + UTF-16 string
                if (body_size > 2) node(P, id)->name = utf16_to_utf8(P->arena, body + 2, body_size - 2);
                break;
            case 0x18:                                                  // freeform subtype GUID
                if (body_size >= 16) memcpy(node(P, id)->guid.b, body, 16);
                break;
            default:
                break;
        }
        pos = align_up(pos + size, 4);
    }
}

static void parse_files(Parser* P, const u8* fv, u64 fv_len, u64 start, bool polarity, bool ffs3, u32 parent, u8 depth) {
    const u8 erase = polarity ? 0xFF : 0x00;
    u64 pos = align_up(start, 8);
    u32 deleted = 0;
    while (pos + 24 <= fv_len && !P->oom) {
        const u8* f = fv + pos;
        bool empty = true;
        for (u32 k = 0; k < 24 && empty; ++k) empty = f[k] == erase;
        if (empty) break;                                               // free space up to the end
        const u8 type = f[18];
        const u8 attrs = f[19];
        u64 size = rd24(f + 20);
        u32 hdr = 24;
        u16 flags = 0;
        if ((attrs & 0x01) && ffs3) {                                   // FFS_ATTRIB_LARGE_FILE
            if (pos + 32 > fv_len) break;
            size = rd64(f + 24);
            hdr = 32;
            flags |= UF_LARGE;
        }
        if (size < hdr) {
            pwarn(P, "file at 0x%llX has a bad size", (unsigned long long)pos);
            break;
        }
        if (size > fv_len - pos) { size = fv_len - pos; flags |= UF_TRUNCATED; }
        const u8 state = polarity ? (u8)~f[23] : f[23];
        if ((state & 0x10) || (state & 0x20) || !(state & 0x02)) {      // deleted / header invalid / not constructed
            ++deleted;
            pos = align_up(pos + size, 8);
            continue;
        }
        u8 sum = 0;
        for (u32 k = 0; k < hdr; ++k) sum = (u8)(sum + (k == 17 || k == 23 ? 0 : f[k]));
        if (sum) flags |= UF_BAD_HEADER_CHECKSUM;
        const u32 id = add_node(P, parent, UN_FILE, type, depth, f, size, pos);
        if (id == NONE32) return;
        UefiNode* n = node(P, id);
        n->flags = flags;
        n->file = id;
        memcpy(n->guid.b, f, 16);
        n->body = f + hdr;
        n->body_size = size - hdr;
        if (attrs & 0x40) {                                             // FFS_ATTRIB_CHECKSUM: data sums to 0 with byte 17
            u8 ds = f[17];
            for (u64 k = hdr; k < size; ++k) ds = (u8)(ds + f[k]);
            if (ds) n->flags |= UF_BAD_DATA_CHECKSUM;
        }
        if (type == 0x01) {                                             // raw file: may contain nested firmware volumes
            scan(P, f + hdr, size - hdr, id, (u8)(depth + 1));
        } else if (type != 0xF0 && type < 0xC0) {                       // pad / OEM / debug files have no sections
            parse_sections(P, f + hdr, size - hdr, id, (u8)(depth + 1));
        }
        pos = align_up(pos + size, 8);
    }
    if (deleted) pwarn(P, "%u deleted / invalid files skipped", deleted);
}

bool uefi_is_volume(const u8* d, u64 n) {
    if (n < 0x48 || memcmp(d + 40, "_FVH", 4)) return false;
    const u64 len = rd64(d + 32);
    const u16 hlen = rd16(d + 0x30);
    return hlen >= 0x48 && !(hlen & 1) && len >= hlen && hlen <= n;
}

static u64 parse_volume(Parser* P, const u8* d, u64 n, u64 offset, u32 parent, u8 depth) {
    if (!uefi_is_volume(d, n)) return 0;
    u64 len = rd64(d + 32);
    u16 flags = 0;
    if (len > n) { len = n; flags |= UF_TRUNCATED; }
    const u16 hlen = rd16(d + 0x30);
    u16 sum = 0;
    for (u32 k = 0; k + 1 < hlen; k += 2) sum = (u16)(sum + rd16(d + k));
    if (sum) flags |= UF_BAD_HEADER_CHECKSUM;
    const u32 id = add_node(P, parent, UN_VOLUME, 0, depth, d, len, offset);
    if (id == NONE32) return len;
    UefiNode* v = node(P, id);
    v->flags = flags;
    memcpy(v->guid.b, d + 16, 16);
    v->body = d + hlen;
    v->body_size = len - hlen;
    const u32 attrs = rd32(d + 0x2C);
    const u16 ext_off = rd16(d + 0x34);
    const u8 rev = d[0x37];
    u64 start = hlen;
    if (ext_off >= hlen && rev >= 2 && (u64)ext_off + 20 <= len) {
        const u32 ext_size = rd32(d + ext_off + 16);
        UefiGuid name;
        memcpy(name.b, d + ext_off, 16);
        char text[37];
        uefi_guid_format(&name, text);
        node(P, id)->name = arena_strdup(P->arena, text, 36);
        if (ext_size >= 20 && ext_off + (u64)ext_size <= len && ext_off + (u64)ext_size > start)
            start = ext_off + (u64)ext_size;
    }
    const UefiGuid& fs = node(P, id)->guid;
    const bool ffs3 = guid_eq(fs.b, FFS3);
    if (ffs3 || guid_eq(fs.b, FFS2) || guid_eq(fs.b, FFS1))
        parse_files(P, d, len, start, (attrs & 0x800) != 0, ffs3, id, (u8)(depth + 1));
    return len;
}

bool uefi_is_capsule(const u8* d, u64 n) {
    if (n < 28) return false;
    bool known = false;
    for (const UefiGuid& g : CAPSULE_GUIDS) known |= guid_eq(d, g);
    if (!known) return false;
    const u32 hsize = rd32(d + 16), isize = rd32(d + 24);
    return hsize >= 28 && hsize <= n && isize >= hsize;
}

// Finds volumes (8-byte aligned "_FVH" headers) anywhere in a region.
static void scan(Parser* P, const u8* d, u64 n, u32 parent, u8 depth) {
    if (depth >= MAX_DEPTH) { pwarn(P, "volumes nested too deeply"); return; }
    u64 pos = 0;
    while (pos + 0x48 <= n && !P->oom) {
        if (d[pos + 40] == '_' && uefi_is_volume(d + pos, n - pos)) {
            const u32 before = P->nodes.count;
            const u64 len = parse_volume(P, d + pos, n - pos, pos, parent, depth);
            // If a false-positive "_FVH" had a bad checksum and yielded no files, keep scanning instead of skipping to EOF.
            const bool suspect = P->nodes.count == before + 1 && (P->nodes.data[before].flags & UF_BAD_HEADER_CHECKSUM);
            pos += (!suspect && len > 8) ? align_up(len, 8) : 8;
        } else {
            pos += 8;
        }
    }
}

static const char* module_name(Parser* P, const UefiNode* file) {
    if (file->name) return file->name;
    if (const char* n = uefi_guid_name(&file->guid)) return n;
    char text[37];
    uefi_guid_format(&file->guid, text);
    return arena_strdup(P->arena, text, 36);
}

bool uefi_parse(const u8* data, u64 size, Arena* arena, UefiTree* out, u64 cap) {
    *out = {};
    Parser P = {};
    P.arena = arena;
    P.budget = ct_budget_cap(cap);
    P.warn = out->warnings;
    P.warn_cap = sizeof(out->warnings);
    if (uefi_is_capsule(data, size)) {
        const u32 hsize = rd32(data + 16);
        u64 isize = rd32(data + 24);
        u16 flags = 0;
        if (isize > size) { isize = size; flags |= UF_TRUNCATED; }
        const u32 id = add_node(&P, NONE32, UN_CAPSULE, 0, 0, data, isize, 0);
        if (id != NONE32) {
            node(&P, id)->flags = flags;
            memcpy(node(&P, id)->guid.b, data, 16);
            set_body(&P, id, data + hsize, isize - hsize);
            scan(&P, data + hsize, isize - hsize, id, 1);
        }
    } else {
        scan(&P, data, size, NONE32, 0);
    }
    // Modules: PE32 / PIC / TE sections, named after their file.
    Vec<UefiModule> mods = {};
    for (u32 i = 0; i < P.nodes.count; ++i) {
        const UefiNode* n = &P.nodes.data[i];
        if (n->kind != UN_SECTION || (n->type != 0x10 && n->type != 0x11 && n->type != 0x12) || n->file == NONE32) continue;
        const UefiNode* f = &P.nodes.data[n->file];
        UefiModule* m = vec_push(&mods);
        if (!m) break;
        m->node = i;
        m->file = n->file;
        m->guid = f->guid;
        m->file_type = f->type;
        m->format = n->type == 0x12 ? FMT_TE : FMT_PE;
        m->data = n->body;
        m->size = n->body_size;
        m->name = module_name(&P, f);
    }
    out->nodes = arena_push_array<UefiNode>(arena, P.nodes.count ? P.nodes.count : 1);
    out->modules = arena_push_array<UefiModule>(arena, mods.count ? mods.count : 1);
    if (out->nodes && out->modules) {
        memcpy(out->nodes, P.nodes.data, (size_t)P.nodes.count * sizeof(UefiNode));
        memcpy(out->modules, mods.data, (size_t)mods.count * sizeof(UefiModule));
        out->count = P.nodes.count;
        out->module_count = mods.count;
    }
    vec_free(&P.nodes);
    vec_free(&mods);
    return out->count != 0;
}

u32 uefi_list_modules(const u8* data, u64 size, Arena* arena, UefiModule** out) {
    UefiTree t;
    *out = nullptr;
    if (!uefi_parse(data, size, arena, &t)) return 0;
    *out = t.modules;
    return t.module_count;
}
