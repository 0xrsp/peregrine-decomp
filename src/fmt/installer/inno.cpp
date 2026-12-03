// Inno Setup installers (fmt/installer/inno.h, docs/MANAGED.md §3.10): SetupLdr offset table, setup-0 blocks, records
// through the per-version layouts, setup-1 chunks, setup.e32, [Code] procedure names, and the CT_INNO container row.
// Written from the published Inno Setup structure declarations; every offset / size is bounds-checked.
#include "fmt/installer/inno.h"
#include "fmt/ct.h"
#include "core/arena.h"
#include "core/bcrypt_util.h"
#include "core/bzip2.h"
#include "core/decompress.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

const u8 LDR_ID[12] = { 'r', 'D', 'l', 'P', 't', 'S', 0xCD, 0xE6, 0xD7, 0x7B, 0x0B, 0x2A };
constexpr u32 MAX_RECORDS = 1u << 20;
constexpr u64 MAX_BLOCK = 512 * MiB;

u16 rd16(const u8* p) { u16 v; memcpy(&v, p, 2); return v; }
u32 rd32(const u8* p) { u32 v; memcpy(&v, p, 4); return v; }
u64 rd64(const u8* p) { u64 v; memcpy(&v, p, 8); return v; }

void warn(InnoScript* s, const char* msg) {
    const u64 n = strlen(s->warnings);
    if (n + strlen(msg) + 3 >= sizeof(s->warnings)) return;
    snprintf(s->warnings + n, sizeof(s->warnings) - n, "%s%s", n ? "; " : "", msg);
}

u32 set_bytes(u32 members) {
    const u32 b = (members + 7) / 8;
    return b == 3 ? 4 : b ? b : 1;
}

u32 field_size(const InnoField& f) {
    switch (f.kind) {
    case IF_U8: return 1;
    case IF_U16: return 2;
    case IF_U32: return 4;
    case IF_U64: return 8;
    case IF_VER: return 10;
    case IF_SET: return set_bytes(f.arg);
    case IF_BYTES: return f.arg;
    default: break;
    }
    return 0;
}

bool in_build(const InnoField& f, bool unicode) {
    return f.build == IFB_ALL || (f.build == IFB_UNICODE) == unicode;
}

// UTF-16LE -> UTF-8 into the arena.
const char* utf16_to_utf8(Arena* a, const u8* p, u64 bytes) {
    const u64 units = bytes / 2;
    char* o = (char*)arena_push(a, units * 3 + 1, 1);
    if (!o) return "";
    u64 n = 0;
    for (u64 i = 0; i < units; ++i) {
        u32 c = rd16(p + i * 2);
        if (c >= 0xD800 && c < 0xDC00 && i + 1 < units) {
            const u32 lo = rd16(p + i * 2 + 2);
            if (lo >= 0xDC00 && lo < 0xE000) { c = 0x10000 + ((c - 0xD800) << 10) + (lo - 0xDC00); ++i; }
        }
        if (c < 0x80) o[n++] = (char)c;
        else if (c < 0x800) { o[n++] = (char)(0xC0 | (c >> 6)); o[n++] = (char)(0x80 | (c & 0x3F)); }
        else if (c < 0x10000) {
            o[n++] = (char)(0xE0 | (c >> 12)); o[n++] = (char)(0x80 | ((c >> 6) & 0x3F)); o[n++] = (char)(0x80 | (c & 0x3F));
        } else {
            // 4 bytes: reserve was 3 per unit, a surrogate pair is 2 units = 6 bytes
            o[n++] = (char)(0xF0 | (c >> 18)); o[n++] = (char)(0x80 | ((c >> 12) & 0x3F));
            o[n++] = (char)(0x80 | ((c >> 6) & 0x3F)); o[n++] = (char)(0x80 | (c & 0x3F));
        }
    }
    o[n] = 0;
    return o;
}

// Latin-1 -> UTF-8 (ANSI builds: the code page is not known, keep it readable).
const char* latin1_to_utf8(Arena* a, const u8* p, u64 n) {
    char* o = (char*)arena_push(a, n * 2 + 1, 1);
    if (!o) return "";
    u64 k = 0;
    for (u64 i = 0; i < n; ++i) {
        const u8 c = p[i];
        if (!c) break;
        if (c < 0x80) o[k++] = (char)c;
        else { o[k++] = (char)(0xC0 | (c >> 6)); o[k++] = (char)(0x80 | (c & 0x3F)); }
    }
    o[k] = 0;
    return o;
}

struct Rd {
    const u8* p;
    u64 n, pos;
    bool bad;
};

const u8* take(Rd* r, u64 k) {
    if (r->bad || k > r->n - r->pos) { r->bad = true; return nullptr; }
    const u8* q = r->p + r->pos;
    r->pos += k;
    return q;
}

bool read_record(Rd* r, const InnoLayout* l, bool unicode, Arena* a, InnoRec* out) {
    out->v = arena_push_array<InnoVal>(a, l->count ? l->count : 1);
    if (!out->v) return false;
    for (u32 i = 0; i < l->count && !r->bad; ++i) {
        const InnoField& f = l->fields[i];
        if (!in_build(f, unicode)) continue;
        InnoVal& v = out->v[i];
        if (f.kind == IF_STR || f.kind == IF_ANSI) {
            const u8* lp = take(r, 4);
            if (!lp) break;
            const u32 len = rd32(lp);
            const u8* s = take(r, len);
            if (!s) break;
            v.num = len;
            if (f.kind == IF_ANSI) {
                char* c = (char*)arena_push(a, (u64)len + 1, 1);
                if (c) { memcpy(c, s, len); c[len] = 0; }
                v.str = c;
            } else {
                v.str = unicode ? utf16_to_utf8(a, s, len) : latin1_to_utf8(a, s, len);
            }
            continue;
        }
        const u32 sz = field_size(f);
        const u8* q = take(r, sz);
        if (!q) break;
        switch (f.kind) {
        case IF_U8: v.num = q[0]; break;
        case IF_U16: v.num = rd16(q); break;
        case IF_U32: v.num = rd32(q); break;
        case IF_U64: v.num = rd64(q); break;
        case IF_VER: v.num = rd32(q + 4); break;        // NT version (the one that matters today)
        case IF_SET: {
            u64 bits = 0;
            for (u32 k = 0; k < sz && k < 8; ++k) bits |= (u64)q[k] << (8 * k);
            // ANSI builds carry one extra member at ansi_insert: drop it so bits follow the Unicode names.
            if (!unicode && f.ansi_insert != 0xFF) {
                const u64 low = bits & ((1ull << f.ansi_insert) - 1);
                bits = low | ((bits >> (f.ansi_insert + 1)) << f.ansi_insert);
            }
            v.num = bits;
            break;
        }
        case IF_BYTES:
            v.str = (const char*)q;
            v.num = sz;
            break;
        default: break;
        }
    }
    return !r->bad;
}

// Compressed block (4.0.9+): HdrCRC u32, StoredSize u32, Compressed u8; then StoredSize bytes of 4 KiB chunks, each
// preceded by its CRC-32; compressed blocks are LZMA (5 property bytes + data) since 4.1.6.
bool read_block(const u8* d, u64 n, u64 off, u64 want_cap, Arena* a, const u8** out, u64* out_n, u64* next, char* err,
                u32 err_cap) {
    if (off > n || n - off < 9) { snprintf(err, err_cap, "compressed block at 0x%llX truncated", (unsigned long long)off); return false; }
    const u8* h = d + off;
    // Header: CRC-32 of {StoredSize u32, Compressed u8}; newer versions (6.5+) have a 64-bit StoredSize. The CRC tells.
    u64 stored;
    bool compressed;
    u64 hl;
    if (crc32_ieee(0, h + 4, 5) == rd32(h)) {
        stored = rd32(h + 4);
        compressed = h[8] != 0;
        hl = 9;
    } else if (n - off >= 13 && crc32_ieee(0, h + 4, 9) == rd32(h)) {
        stored = rd64(h + 4);
        compressed = h[12] != 0;
        hl = 13;
    } else {
        snprintf(err, err_cap, "block header CRC mismatch at 0x%llX", (unsigned long long)off);
        return false;
    }
    if (stored > n - off - hl) { snprintf(err, err_cap, "block at 0x%llX exceeds the file", (unsigned long long)off); return false; }
    off += hl - 9;          // the chunk loop below starts at off + 9
    u8* raw = (u8*)arena_push(a, stored ? stored : 1, 1);
    if (!raw) { snprintf(err, err_cap, "out of memory"); return false; }
    u64 rn = 0;
    bool crc_ok = true;
    for (u64 p = off + 9, end = off + 9 + stored; p < end;) {
        if (end - p < 5) { crc_ok = false; break; }
        const u64 k = end - p - 4 < 4096 ? end - p - 4 : 4096;
        if (crc32_ieee(0, d + p + 4, k) != rd32(d + p)) crc_ok = false;
        memcpy(raw + rn, d + p + 4, k);
        rn += k;
        p += 4 + k;
    }
    *next = off + 9 + stored;
    if (!crc_ok) { snprintf(err, err_cap, "block chunk CRC mismatch at 0x%llX", (unsigned long long)off); return false; }
    if (!compressed) { *out = raw; *out_n = rn; return true; }
    DecBuf b = {};          // stays empty when the block is too short to decode (was read uninitialized)
    const u64 cap = ct_budget_cap(want_cap);
    const bool looks_zlib = rn >= 2 && (raw[0] & 0x0F) == 8 && (raw[0] >> 4) <= 7 &&
                            ((((u32)raw[0] << 8) | raw[1]) % 31) == 0;
    u8 st = DEC_BAD;
    if (looks_zlib) {
        st = zlib_decode(raw, rn, cap, &b);          // Inno < 4.1.6
        if (st != DEC_OK && st != DEC_NOMEM && rn >= 5) {
            dec_free(&b);
            st = lzma_raw_decode(raw, raw + 5, rn - 5, ~0ull, cap, &b);
        }
    } else {
        st = rn >= 5 ? lzma_raw_decode(raw, raw + 5, rn - 5, ~0ull, cap, &b) : (u8)DEC_BAD;
        if ((st == DEC_BAD || st == DEC_NOMEM) && !b.size) {
            dec_free(&b);
            st = zlib_decode(raw, rn, cap, &b);
        }
    }
    if (!ct_budget_charge(b.size, rn) || (st == DEC_NOMEM) || !b.size) {
        dec_free(&b);
        snprintf(err, err_cap, "block at 0x%llX: %s", (unsigned long long)off, dec_status_name(st));
        return false;
    }
    u8* o = (u8*)arena_push(a, b.size, 1);
    if (!o) { dec_free(&b); snprintf(err, err_cap, "out of memory"); return false; }
    memcpy(o, b.data, b.size);
    *out = o;
    *out_n = b.size;
    dec_free(&b);
    return true;
}

bool find_table(const u8* d, u64 n, InnoScript* s) {
    for (u64 i = 0; i + 44 <= n; ++i) {
        if (d[i] != 'r' || memcmp(d + i, LDR_ID, 12)) continue;
        const u8* t = d + i + 12;
        const u32 ver = rd32(t);
        if (ver == 1) {     // 32-bit offsets: Version, TotalSize, OffsetEXE, UncompressedSizeEXE, CRCEXE, Offset0, Offset1, TableCRC
            if (crc32_ieee(0, d + i, 12 + 28) != rd32(t + 28)) continue;
            s->off_exe = rd32(t + 8);
            s->size_exe = rd32(t + 12);
            s->crc_exe = rd32(t + 16);
            s->off0 = rd32(t + 20);
            s->off1 = rd32(t + 24);
        } else if (ver == 2) {   // 64-bit offsets (Inno 6.5+)
            if (i + 12 + 52 > n || crc32_ieee(0, d + i, 12 + 48) != rd32(t + 48)) continue;
            s->off_exe = rd64(t + 12);
            s->size_exe = rd32(t + 20);
            s->crc_exe = rd32(t + 24);
            s->off0 = rd64(t + 28);
            s->off1 = rd64(t + 36);
        } else {
            continue;
        }
        s->table_off = i;
        return true;
    }
    return false;
}

u32 parse_id_version(const char* id, bool* unicode) {
    const char* p = strchr(id, '(');
    u32 a = 0, b = 0, c = 0;
    if (!p || sscanf(p + 1, "%u.%u.%u", &a, &b, &c) < 2) return 0;
    if (a > 255 || b > 255 || c > 255) return 0;
    // 6.x is Unicode only; the " (u)" suffix was dropped at some point after 6.0.
    *unicode = strstr(id, "(u)") || strstr(id, "(U)") || a >= 6;
    return INNO_VER(a, b, c);
}

// Undoes the "call instruction optimization" (5.2.0+): in each block (64 KiB for setup-1 files, the whole buffer for
// setup.e32), E8 / E9 rel32 operands whose high byte is 00 / FF were turned into 24-bit absolute addresses; the high
// byte is flipped when bit 23 of the result is set.
void untransform_calls(u8* p, u64 n, u64 block) {
    for (u64 base = 0; base < n; base += block) {
        const u64 len = n - base < block ? n - base : block;
        if (len < 5) break;
        u8* b = p + base;
        u64 i = 0;
        while (i < len - 4) {
            if (b[i] != 0xE8 && b[i] != 0xE9) { ++i; continue; }
            ++i;
            if (b[i + 3] == 0x00 || b[i + 3] == 0xFF) {
                const u32 addr = (u32)((base + i + 4) & 0xFFFFFF);
                const u32 v = (u32)b[i] | ((u32)b[i + 1] << 8) | ((u32)b[i + 2] << 16);
                const u32 r = (v - addr) & 0xFFFFFF;
                b[i] = (u8)r;
                b[i + 1] = (u8)(r >> 8);
                b[i + 2] = (u8)(r >> 16);
                if (r & 0x800000) b[i + 3] = (u8)~b[i + 3];
            }
            i += 4;
        }
    }
}

u8 try_chunk_codec(u8 method, const u8* src, u64 n, u64 cap, DecBuf* b) {
    *b = {};
    switch (method) {
    case 1: return zlib_decode(src, n, cap, b);
    case 2: return bzip2_decode(src, n, cap, b);
    case 3: return n >= 5 ? lzma_raw_decode(src, src + 5, n - 5, ~0ull, cap, b) : (u8)DEC_BAD;
    case 4: return n >= 1 ? lzma2_decode(src[0], src + 1, n - 1, cap, b) : (u8)DEC_BAD;
    default: return DEC_BAD;
    }
}

bool decode_chunk(const InnoScript* s, const u8* src, u64 n, u64 cap, DecBuf* b) {
    *b = {};
    u8 st = DEC_BAD;
    if (s->compress >= 1 && s->compress <= 4) {
        st = try_chunk_codec(s->compress, src, n, cap, b);
    } else if (s->compress == 0 && n >= 2) {
        // Unknown setup-data version (header not parsed): auto-detect codec from chunk header bytes.
        u8 order[4] = { 4, 3, 1, 2 };
        if ((src[0] & 0x0F) == 8 && (src[0] >> 4) <= 7 && ((((u32)src[0] << 8) | src[1]) % 31) == 0) {
            order[0] = 1; order[1] = 4; order[2] = 3; order[3] = 2;
        } else if (n >= 4 && src[0] == 'B' && src[1] == 'Z' && src[2] == 'h' && src[3] >= '1' && src[3] <= '9') {
            order[0] = 2; order[1] = 4; order[2] = 3; order[3] = 1;
        } else if (n >= 5 && src[0] == 0x5D && src[1] == 0 && src[2] == 0) {
            order[0] = 3; order[1] = 4; order[2] = 1; order[3] = 2;
        }
        for (u32 k = 0; k < 4; ++k) {
            dec_free(b);
            st = try_chunk_codec(order[k], src, n, cap, b);
            if (st == DEC_OK || (st == DEC_LIMIT && b->size > 0)) break;
            if (st == DEC_NOMEM) break;
        }
    }
    if (!ct_budget_charge(b->size, n)) return false;
    return st != DEC_NOMEM && b->size > 0;
}

const char* str_field(const InnoScript* s, const InnoLayout* l, const InnoRec& r, const char* name) {
    return inno_str(s, l, r, name);
}

bool parse_lists(InnoScript* s, Arena* a) {
    const InnoVersionLayouts* L = s->layouts;
    Rd r = { s->block0, s->block0_size, 0, false };
    if (!read_record(&r, L->header, s->unicode, a, &s->header)) { warn(s, "TSetupHeader truncated"); return false; }
    static const char* counts[IL_COUNT] = { "NumLanguageEntries", "NumCustomMessageEntries", "NumPermissionEntries",
                                            "NumTypeEntries", "NumComponentEntries", "NumTaskEntries", "NumDirEntries",
                                            "NumISSigKeyEntries", "NumFileEntries", "NumIconEntries", "NumIniEntries",
                                            "NumRegistryEntries", "NumInstallDeleteEntries", "NumUninstallDeleteEntries",
                                            "NumRunEntries", "NumUninstallRunEntries", "NumFileLocationEntries" };
    for (u32 li = 0; li < IL_LOCATION; ++li) {
        if (!L->lists[li]) continue;            // list not in this version
        u64 c = inno_num(s, L->header, s->header, counts[li]);
        if (c > MAX_RECORDS || c * 4 > r.n - r.pos) { warn(s, "entry count out of range"); return false; }
        s->lists[li] = arena_push_array<InnoRec>(a, c ? c : 1);
        if (!s->lists[li]) return false;
        for (u64 k = 0; k < c; ++k) {
            if (!read_record(&r, L->lists[li], s->unicode, a, &s->lists[li][k])) {
                char m[96];
                snprintf(m, sizeof(m), "%s entry %llu truncated", inno_list_name((u8)li), (unsigned long long)k);
                warn(s, m);
                s->list_count[li] = (u32)k;
                return false;
            }
        }
        s->list_count[li] = (u32)c;
    }
    s->entries_end = r.pos;
    s->compress = (u8)inno_num(s, L->header, s->header, "CompressMethod");
    const u64 opts = inno_num(s, L->header, s->header, "Options");
    s->password |= L->opt_password >= 0 && (opts >> L->opt_password) & 1;
    s->encrypted |= L->opt_encryption >= 0 && (opts >> L->opt_encryption) & 1;
    return true;
}

void parse_locations(InnoScript* s, const u8* b1, u64 n1, Arena* a) {
    const InnoVersionLayouts* V = s->layouts ? s->layouts : inno_layouts_nearest(s->version);
    const InnoLayout* L = V->lists[IL_LOCATION];
    u64 rec = 0;
    for (u32 i = 0; i < L->count; ++i) rec += field_size(L->fields[i]);
    u64 count = s->layouts ? inno_num(s, s->layouts->header, s->header, "NumFileLocationEntries") : (rec ? n1 / rec : 0);
    if (count > MAX_RECORDS || count * rec > n1) { warn(s, "file location count out of range"); count = rec ? n1 / rec : 0; }
    s->lists[IL_LOCATION] = arena_push_array<InnoRec>(a, count ? count : 1);
    s->locs = arena_push_array<InnoLocation>(a, count ? count : 1);
    if (!s->lists[IL_LOCATION] || !s->locs) return;
    Rd r = { b1, n1, 0, false };
    u32 k = 0;
    for (; k < count; ++k) {
        InnoRec& rr = s->lists[IL_LOCATION][k];
        if (!read_record(&r, L, s->unicode, a, &rr)) break;
        InnoLocation& lo = s->locs[k];
        lo.first_slice = (u32)inno_num(s, L, rr, "FirstSlice");
        lo.last_slice = (u32)inno_num(s, L, rr, "LastSlice");
        lo.start = inno_num(s, L, rr, "StartOffset");
        lo.suboffset = inno_num(s, L, rr, "ChunkSuboffset");
        lo.size = inno_num(s, L, rr, "OriginalSize");
        lo.packed = inno_num(s, L, rr, "ChunkCompressedSize");
        const u64 fl = inno_num(s, L, rr, "Flags");
        lo.flags = (((fl >> V->loc_call) & 1) ? ILF_CALL_OPT : 0) | (((fl >> V->loc_encrypted) & 1) ? ILF_ENCRYPTED : 0) |
                   (((fl >> V->loc_compressed) & 1) ? ILF_COMPRESSED : 0);
        lo.filetime = inno_num(s, L, rr, "SourceTimeStamp");
        u32 hi = inno_field_index(L, "SHA256Sum", s->unicode);
        lo.hash_len = 32;
        if (hi == 0xFFFFFFFFu) { hi = inno_field_index(L, "SHA1Sum", s->unicode); lo.hash_len = 20; }
        if (hi != 0xFFFFFFFFu && rr.v[hi].str) memcpy(lo.hash, rr.v[hi].str, lo.hash_len);
        else lo.hash_len = 0;
    }
    s->loc_count = k;
    s->list_count[IL_LOCATION] = k;
}

u32 fnv1a_ci(const char* s) {
    u32 h = 2166136261u;
    for (const u8* p = (const u8*)s; *p; ++p) {
        u8 c = *p;
        if (c >= 'A' && c <= 'Z') c = (u8)(c + ('a' - 'A'));
        h = (h ^ c) * 16777619u;
    }
    return h;
}

struct PathSlot {
    const char* key;
    u32 count;
};

PathSlot* path_slot(PathSlot* ht, u32 mask, const char* key) {
    u32 h = fnv1a_ci(key) & mask;
    for (u32 probe = 0; probe <= mask; ++probe, h = (h + 1) & mask)
        if (!ht[h].key || !_stricmp(ht[h].key, key)) return &ht[h];
    return nullptr;
}

void collect_files(InnoScript* s, Arena* a) {
    const u32 nf = s->list_count[IL_FILE];
    s->files = arena_push_array<InnoFile>(a, (u64)nf + s->loc_count + 1);
    if (!s->files) return;
    u32 n = 0;
    if (s->off_exe && s->size_exe) s->files[n++] = { "setup.e32", 0xFFFFFFFFu, 0xFFFFFFFFu };
    if (s->layouts) {
        const InnoLayout* L = s->layouts->lists[IL_FILE];
        u32 ht_cap = 16;
        const u64 need_cap = ((u64)nf + 1) * 4;
        while (ht_cap < need_cap && ht_cap < (1u << 23)) ht_cap <<= 1;
        PathSlot* ht = arena_push_array<PathSlot>(a, ht_cap);
        if (!ht) { s->file_count = n; return; }
        const u32 ht_mask = ht_cap - 1;
        if (n) {
            PathSlot* sl = path_slot(ht, ht_mask, s->files[0].path);
            if (sl) { sl->key = s->files[0].path; sl->count = 1; }
        }
        for (u32 i = 0; i < nf; ++i) {
            const InnoRec& r = s->lists[IL_FILE][i];
            const u32 loc = (u32)inno_num(s, L, r, "LocationEntry");
            if (loc >= s->loc_count) continue;          // external file / uninstaller placeholder
            const char* dest = str_field(s, L, r, "DestName");
            if (!dest[0]) dest = str_field(s, L, r, "SourceFilename");
            // Same destination twice (different languages / components): suffix the later ones.
            char path[1024];
            snprintf(path, sizeof(path), "%s", dest);
            PathSlot* sl = path_slot(ht, ht_mask, path);
            if (sl && sl->key) {
                const u64 plen = strlen(path);
                const u64 base_len = plen < sizeof(path) - 16 ? plen : sizeof(path) - 16;
                u32 suffix = ++sl->count;
                for (;;) {
                    snprintf(path + base_len, sizeof(path) - base_len, "~%u", suffix);
                    PathSlot* su = path_slot(ht, ht_mask, path);
                    if (!su || !su->key) break;
                    suffix = ++sl->count;
                }
                char* dup = arena_strdup(a, path, strlen(path));
                if (!dup) break;
                PathSlot* su = path_slot(ht, ht_mask, dup);
                if (su && !su->key) { su->key = dup; su->count = 1; }
                s->files[n++] = { dup, i, loc };
            } else {
                char* dup = arena_strdup(a, path, strlen(path));
                if (!dup) break;
                if (sl) { sl->key = dup; sl->count = 1; }
                s->files[n++] = { dup, i, loc };
            }
        }
    } else {
        // Unknown version: one member per file location.
        for (u32 k = 0; k < s->loc_count; ++k) {
            char path[32];
            snprintf(path, sizeof(path), "location_%04u.bin", k);
            char* dup = arena_strdup(a, path, strlen(path));
            if (!dup) break;
            s->files[n++] = { dup, 0xFFFFFFFFu, k };
        }
    }
    s->file_count = n;
}

}  // namespace

// ---- public ----

const char* inno_str(const InnoScript* s, const InnoLayout* l, const InnoRec& r, const char* name) {
    const u32 i = inno_field_index(l, name, s->unicode);
    if (i == 0xFFFFFFFFu || !r.v || (l->fields[i].kind != IF_STR && l->fields[i].kind != IF_ANSI)) return "";
    return r.v[i].str ? r.v[i].str : "";
}

u64 inno_num(const InnoScript* s, const InnoLayout* l, const InnoRec& r, const char* name) {
    const u32 i = inno_field_index(l, name, s->unicode);
    return i == 0xFFFFFFFFu || !r.v ? 0 : r.v[i].num;
}

const char* inno_flags_text(const InnoScript* s, const InnoLayout* l, const InnoRec& r, const char* name, char* out, u32 cap) {
    out[0] = 0;
    const u32 i = inno_field_index(l, name, s->unicode);
    if (i == 0xFFFFFFFFu || !r.v || l->fields[i].kind != IF_SET) return out;
    const u64 bits = r.v[i].num;
    const char* const* names = l->fields[i].flags;
    u32 n = 0, count = 0;
    while (names && names[count]) ++count;
    for (u32 b = 0; b < 64 && n + 1 < cap; ++b) {
        if (!((bits >> b) & 1)) continue;
        if (b < count) n += (u32)snprintf(out + n, cap - n, "%s%s", n ? " " : "", names[b]);
        else n += (u32)snprintf(out + n, cap - n, "%sbit%u", n ? " " : "", b);
        if (n >= cap) { out[cap - 1] = 0; break; }
    }
    return out;
}

const InnoScript* inno_of_list(const ContainerList* l) {
    return l && l->kind == CT_INNO ? (const InnoScript*)l->user : nullptr;
}

bool inno_parse(const u8* d, u64 n, Arena* a, InnoScript* s, char* err, u32 err_cap) {
    memset(s, 0, sizeof(*s));
    s->file = d;
    s->file_size = n;
    if (!find_table(d, n, s)) { snprintf(err, err_cap, "no Inno Setup loader table"); return false; }
    if (s->off0 >= n || n - s->off0 < 64 + 9) { snprintf(err, err_cap, "setup-0 offset outside the file"); return false; }
    memcpy(s->id, d + s->off0, 64);
    s->id[64] = 0;
    if (strncmp(s->id, "Inno Setup", 10)) { snprintf(err, err_cap, "setup-0 has no Inno Setup id"); return false; }
    s->version = parse_id_version(s->id, &s->unicode);
    s->layouts = inno_layouts_for(s->version);
    const u32 v = s->version;
    snprintf(s->version_text, sizeof(s->version_text), "%u.%u.%u%s", v >> 16, (v >> 8) & 0xFF, v & 0xFF,
             s->unicode ? " (Unicode)" : "");
    // 6.4+: CRC-32 + TSetupEncryptionHeader (EncryptionUse u8, KDF salt 16, iterations u32, base nonce 24,
    // password test u32) before the first block.
    u64 first = s->off0 + 64;
    const bool enc_header = s->layouts ? s->layouts->enc_header : s->version >= INNO_VER(6, 4, 0);
    if (enc_header) {
        if (n - first < 4 + 49 || crc32_ieee(0, d + first + 4, 49) != rd32(d + first)) {
            snprintf(err, err_cap, "encryption header CRC mismatch");
            return false;
        }
        s->encrypted = d[first + 4] != 0;
        s->password = s->encrypted;
        first += 4 + 49;
    }
    u64 next;
    if (!read_block(d, n, first, MAX_BLOCK, a, &s->block0, &s->block0_size, &next, err, err_cap)) return false;
    bool lists_ok = false;
    if (s->layouts) lists_ok = parse_lists(s, a);
    else warn(s, "unknown setup data version: file locations only");
    if (s->layouts && !lists_ok) {
        // Records did not parse with this version's layout: keep the locations only.
        s->layouts = nullptr;
        for (u32 i = 0; i < IL_COUNT; ++i) s->list_count[i] = 0;
        warn(s, "record layout mismatch: file locations only");
    }
    const u8* b1;
    u64 n1;
    char e2[128];
    if (read_block(d, n, next, MAX_BLOCK, a, &b1, &n1, &next, e2, sizeof(e2))) parse_locations(s, b1, n1, a);
    else warn(s, e2);
    if (s->layouts) {
        const InnoLayout* H = s->layouts->header;
        const u32 ci = inno_field_index(H, "CompiledCodeText", s->unicode);
        if (ci != 0xFFFFFFFFu && s->header.v[ci].num) {
            s->code = (const u8*)s->header.v[ci].str;
            s->code_size = s->header.v[ci].num;
            s->proc_count = inno_ifps_procs(s->code, s->code_size, a, &s->procs);
        }
    }
    collect_files(s, a);
    if (s->encrypted) warn(s, "files are encrypted (password needed): listed only");
    return true;
}

bool inno_file_bytes(const InnoScript* s, u32 i, Arena* a, u64 cap, const u8** out, u64* out_size, char* err, u32 err_cap) {
    *out = nullptr;
    *out_size = 0;
    if (i >= s->file_count) { snprintf(err, err_cap, "no such member"); return false; }
    const InnoFile& f = s->files[i];
    if (f.location == 0xFFFFFFFFu) {        // setup.e32
        const u8* b;
        u64 bn, next;
        const u64 exe_cap = (s->size_exe && s->size_exe < MAX_BLOCK) ? s->size_exe : MAX_BLOCK;
        if (!read_block(s->file, s->file_size, s->off_exe, exe_cap, a, &b, &bn, &next, err, err_cap))
            return false;
        u8* o = (u8*)b;
        // CRCEXE covers the original program: check it with the call filter undone, else as stored.
        const u32 raw_crc = crc32_ieee(0, o, bn);
        if (raw_crc != s->crc_exe) {
            untransform_calls(o, bn, ~0ull);    // setup.e32: one buffer
            if (crc32_ieee(0, o, bn) != s->crc_exe) {
                snprintf(err, err_cap, "setup.e32 CRC mismatch");
                return false;
            }
        }
        *out = o;
        *out_size = bn < cap ? bn : cap;
        return true;
    }
    const InnoLocation& lo = s->locs[f.location];
    if (lo.flags & ILF_ENCRYPTED) { snprintf(err, err_cap, "encrypted (password needed)"); return false; }
    if (s->off1 > s->file_size || lo.start > s->file_size - s->off1) {
        snprintf(err, err_cap, (lo.first_slice || lo.last_slice) ? "multi-disk slice not embedded"
                                                                 : "chunk offset outside the file");
        return false;
    }
    const u64 at = s->off1 + lo.start;
    if (s->file_size - at < 4 || memcmp(s->file + at, "zlb\x1a", 4)) {
        snprintf(err, err_cap, (lo.first_slice || lo.last_slice) ? "multi-disk slice not embedded"
                                                                 : "chunk at 0x%llX: no zlb signature",
                 (unsigned long long)at);
        return false;
    }
    if (lo.first_slice != lo.last_slice) {
        snprintf(err, err_cap, "multi-disk spanning chunk not supported");
        return false;
    }
    const u64 avail = s->file_size - at - 4;
    const u64 packed = lo.packed < avail ? lo.packed : avail;
    const u8* src = s->file + at + 4;
    const u64 want = lo.size < cap ? lo.size : cap;
    if (lo.suboffset > ~0ull - want) { snprintf(err, err_cap, "bad chunk offset"); return false; }
    const u8* data;
    u64 dn;
    if (lo.flags & ILF_COMPRESSED) {
        // Solid chunks hold many files: decode the whole chunk (up to its last file) once and keep it in a one-entry
        // per-thread cache keyed by the compressed bytes (pointer, size, CRC), so extracting every file stays linear.
        struct ChunkCache {
            const u8* src = nullptr;
            u64 packed = 0;
            u32 crc = 0;
            u8 method = 0;
            DecBuf buf = {};
            ~ChunkCache() { dec_free(&buf); }
        };
        static thread_local ChunkCache t_cache;
        u64 need = lo.suboffset + want;
        if (cap > 64 * KiB) {
            const u64 preload_cap = need > 256 * MiB ? need : 256 * MiB;
            for (u32 k = 0; k < s->loc_count; ++k)
                if (s->locs[k].start == lo.start && s->locs[k].suboffset <= (1ull << 40) && s->locs[k].size <= (1ull << 40)) {
                    const u64 end_k = s->locs[k].suboffset + s->locs[k].size;
                    if (end_k > need && end_k <= preload_cap) need = end_k;
                }
        }
        const u64 probe = packed < 65536 ? packed : 65536;     // head + tail identify the bytes cheaply
        const u32 crc = crc32_ieee(crc32_ieee(0, src, probe), src + packed - probe, probe);
        ChunkCache& c = t_cache;
        if (!(c.src == src && c.packed == packed && c.crc == crc && c.method == s->compress && c.buf.size >= lo.suboffset + want)) {
            dec_free(&c.buf);
            c.src = nullptr; c.packed = 0; c.crc = 0; c.method = 0;
            if (!decode_chunk(s, src, packed, ct_budget_cap(need), &c.buf)) {
                dec_free(&c.buf);
                snprintf(err, err_cap, "chunk at 0x%llX could not be decompressed", (unsigned long long)at);
                return false;
            }
            c.src = src;
            c.packed = packed;
            c.crc = crc;
            c.method = s->compress;
        }
        data = c.buf.data;
        dn = c.buf.size;
    } else {
        data = src;
        dn = packed;
    }
    if (lo.suboffset > dn) { snprintf(err, err_cap, "file outside its chunk"); return false; }
    const u64 k = dn - lo.suboffset < want ? dn - lo.suboffset : want;
    u8* o = (u8*)arena_push(a, k ? k : 1, 16);
    if (!o) { snprintf(err, err_cap, "out of memory"); return false; }
    memcpy(o, data + lo.suboffset, k);
    if (lo.flags & ILF_CALL_OPT) untransform_calls(o, k, 0x10000);   // per 64 KiB: verified with calls straddling the boundaries
    *out = o;
    *out_size = k;
    return true;
}

// ---- container row ----

namespace {

u8 classify_ext(const char* path) {
    const char* dot = strrchr(path, '.');
    if (!dot) return 0;
    static const char* img[] = { ".exe", ".dll", ".sys", ".ocx", ".cpl", ".scr", ".drv", ".efi", ".e32", ".com" };
    for (const char* e : img)
        if (!_stricmp(dot, e)) return CE_IMAGE;
    static const char* vm[] = { ".class", ".dex", ".wasm", ".pyc" };
    for (const char* e : vm)
        if (!_stricmp(dot, e)) return CE_VM;
    static const char* ct[] = { ".zip", ".jar", ".apk", ".msi", ".cab" };
    for (const char* e : ct)
        if (!_stricmp(dot, e)) return CE_CONTAINER;
    return 0;
}

bool in_probe(CtProbeIn* in, CtSpan* out) {
    const u8* r;
    u64 rn;
    // 5.1.5+: the loader table is RCDATA #11111. Older loaders: "Inno" at file offset 0x30 (+ table offset); their
    // tables and records are not supported: listed as an empty container with a warning.
    const bool table = ct_find_resource(in, 10, nullptr, 11111, nullptr, &r, &rn) && rn >= 44 && !memcmp(r, LDR_ID, 12);
    const bool old = !table && in->size > 0x40 && !memcmp(in->file + 0x30, "Inno", 4);
    if (!table && !old) return false;
    out->data = in->file;               // offsets in the table are file offsets
    out->size = in->size;
    return true;
}

bool old_loader(const u8* d, u64 n) { return n > 0x40 && !memcmp(d + 0x30, "Inno", 4); }

bool in_list(const u8* d, u64 n, Arena* a, ContainerList* out, char* err, u32 err_cap) {
    *out = {};
    out->src = d;
    out->src_size = n;
    InnoScript* s = arena_push_array<InnoScript>(a, 1);
    if (!s) { snprintf(err, err_cap, "out of memory"); return false; }
    if (!inno_parse(d, n, a, s, err, err_cap)) {
        if (!old_loader(d, n)) return false;
        snprintf(out->version, sizeof(out->version), "old loader (< 5.1.5)");
        snprintf(out->warnings, sizeof(out->warnings), "Inno Setup loader without the RCDATA 11111 table: not supported");
        return true;
    }
    out->user = s;
    snprintf(out->version, sizeof(out->version), "%s", s->version_text);
    snprintf(out->warnings, sizeof(out->warnings), "%s", s->warnings);
    out->entries = arena_push_array<ContainerEntry>(a, s->file_count ? s->file_count : 1);
    if (!out->entries) return false;
    for (u32 i = 0; i < s->file_count; ++i) {
        const InnoFile& f = s->files[i];
        ContainerEntry* e = &out->entries[out->count++];
        char* p = arena_strdup(a, f.path, strlen(f.path));
        for (char* q = p; q && *q; ++q)
            if (*q == '\\') *q = '/';      // flat list, depth 0: a depth tree would make container_find descend
        e->path = p;
        e->parent = CE_NONE;
        e->method = s->compress;
        if (f.location == 0xFFFFFFFFu) {
            e->size = s->size_exe;
            e->offset = s->off_exe;
            e->flags = CE_IMAGE;
            continue;
        }
        const InnoLocation& lo = s->locs[f.location];
        e->size = lo.size;
        e->packed = lo.packed;
        e->offset = (s->off1 <= n && lo.start <= n - s->off1) ? s->off1 + lo.start : n;
        e->flags = classify_ext(f.path);
        if (lo.flags & ILF_ENCRYPTED) e->flags = CE_ENCRYPTED;
        if (((lo.flags & ILF_COMPRESSED) && s->compress > 4) || lo.first_slice != lo.last_slice)
            e->flags |= CE_UNSUPPORTED;
    }
    return true;
}

bool in_extract(const ContainerList* l, u32 i, Arena* a, u64 cap, const u8** out, u64* out_size, char* err, u32 err_cap) {
    const InnoScript* s = inno_of_list(l);
    if (!s) { snprintf(err, err_cap, "not an Inno Setup list"); return false; }
    return inno_file_bytes(s, i, a, cap, out, out_size, err, err_cap);
}

const CtFormatDesc s_inno = { CT_INNO, "Inno Setup", CTW_RESOURCE, false, nullptr, in_probe, in_list, in_extract };
CT_REGISTER(s_inno);

}  // namespace
