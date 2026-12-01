// PDB open / close, the info and DBI streams, publics + globals, address conversion and lookups. Module symbols are
// in pdb_syms.cpp, line info in pdb_lines.cpp, types in pdb_types.cpp, the RSDS search in pdb_find.cpp.
#include "dbg/pdb/pdb_internal.h"
#include "core/sort.h"
#include "core/timer.h"
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>

static constexpr u64 PDB_ARENA_RESERVE = 64 * GiB;     // address space only
static constexpr u32 PDB_STREAM_INFO = 1, PDB_STREAM_TPI = 2, PDB_STREAM_DBI = 3, PDB_STREAM_IPI = 4;
static constexpr u32 PDB_FEATURE_VC140 = 20140508;
static constexpr u32 DBG_OMAP_FROM_SRC = 4, DBG_SECTION_HDR = 5, DBG_SECTION_HDR_ORIG = 10;

// ---- reader helpers -------------------------------------------------------------------------------------------

const char* rd_str(Rd* r, Arena* arena) {
    if (!r->ok || r->p >= r->end) return "";
    const u8* z = (const u8*)memchr(r->p, 0, (size_t)(r->end - r->p));
    if (z) {
        const char* s = (const char*)r->p;
        r->p = z + 1;
        return s;
    }
    const char* s = arena_strdup(arena, (const char*)r->p, (u64)(r->end - r->p));
    r->p = r->end;
    return s ? s : "";
}

bool rd_numeric(Rd* r, u64* value) {
    *value = 0;
    const u16 leaf = rd_u16(r);
    if (!r->ok) return false;
    if (leaf < 0x8000) { *value = leaf; return true; }
    switch (leaf) {
        case 0x8000: *value = (u64)(i64)(i8)rd_u8(r); break;            // LF_CHAR
        case 0x8001: *value = (u64)(i64)(i16)rd_u16(r); break;          // LF_SHORT
        case 0x8002: *value = rd_u16(r); break;                          // LF_USHORT
        case 0x8003: *value = (u64)(i64)(i32)rd_u32(r); break;          // LF_LONG
        case 0x8004: *value = rd_u32(r); break;                          // LF_ULONG
        case 0x8005: rd_skip(r, 4); break;                               // LF_REAL32
        case 0x8006: rd_skip(r, 8); break;                               // LF_REAL64
        case 0x8007: rd_skip(r, 10); break;                              // LF_REAL80
        case 0x8008: rd_skip(r, 16); break;                              // LF_REAL128
        case 0x8009: *value = rd_u64(r); break;                          // LF_QUADWORD
        case 0x800A: *value = rd_u64(r); break;                          // LF_UQUADWORD
        case 0x800B: rd_skip(r, 6); break;                               // LF_REAL48
        case 0x800C: rd_skip(r, 8); break;                               // LF_COMPLEX32
        case 0x800D: rd_skip(r, 16); break;                              // LF_COMPLEX64
        case 0x800E: rd_skip(r, 20); break;                              // LF_COMPLEX80
        case 0x800F: rd_skip(r, 32); break;                              // LF_COMPLEX128
        case 0x8010: rd_skip(r, rd_u16(r)); break;                       // LF_VARSTRING
        case 0x8017: *value = rd_u64(r); rd_skip(r, 8); break;           // LF_OCTWORD (low half)
        case 0x8018: *value = rd_u64(r); rd_skip(r, 8); break;           // LF_UOCTWORD
        case 0x8019: rd_skip(r, 16); break;                              // LF_DECIMAL
        case 0x801A: rd_skip(r, 8); break;                               // LF_DATE
        case 0x801C: rd_skip(r, 2); break;                               // LF_REAL16
        default: r->ok = false; r->p = r->end; return false;
    }
    return r->ok;
}

void pdb_warn(Pdb* pdb, const char* fmt, ...) {
    char msg[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    const size_t len = strlen(pdb->warnings);
    if (strstr(pdb->warnings, msg)) return;       // one note per kind of problem is enough
    if (len + strlen(msg) + 3 >= sizeof(pdb->warnings)) return;
    snprintf(pdb->warnings + len, sizeof(pdb->warnings) - len, "%s%s", len ? "; " : "", msg);
}

bool u32map_put(U32Map* m, u32 key, u32 val) {
    if ((m->count + 1) * 2 > m->cap) {
        const u32 ncap = m->cap ? m->cap * 2 : 256;
        u32* nk = (u32*)malloc((size_t)ncap * 4);
        u32* nv = (u32*)malloc((size_t)ncap * 4);
        if (!nk || !nv) { free(nk); free(nv); return false; }
        memset(nk, 0xFF, (size_t)ncap * 4);
        for (u32 i = 0; i < m->cap; ++i) {
            if (m->keys[i] == 0xFFFFFFFFu) continue;
            u32 h = hash_u32(m->keys[i]) & (ncap - 1);
            while (nk[h] != 0xFFFFFFFFu) h = (h + 1) & (ncap - 1);
            nk[h] = m->keys[i];
            nv[h] = m->vals[i];
        }
        free(m->keys);
        free(m->vals);
        m->keys = nk;
        m->vals = nv;
        m->cap = ncap;
    }
    u32 h = hash_u32(key) & (m->cap - 1);
    while (m->keys[h] != 0xFFFFFFFFu && m->keys[h] != key) h = (h + 1) & (m->cap - 1);
    if (m->keys[h] != key) ++m->count;
    m->keys[h] = key;
    m->vals[h] = val;
    return true;
}

u32 u32map_get(const U32Map* m, u32 key) {
    if (!m->cap) return PDB_NONE;
    u32 h = hash_u32(key) & (m->cap - 1);
    while (m->keys[h] != 0xFFFFFFFFu) {
        if (m->keys[h] == key) return m->vals[h];
        h = (h + 1) & (m->cap - 1);
    }
    return PDB_NONE;
}

void u32map_free(U32Map* m) {
    free(m->keys);
    free(m->vals);
    *m = {};
}

// ---- address conversion ---------------------------------------------------------------------------------------

Rva pdb_rva(const Pdb* pdb, u32 section, u32 offset) {
    if (section == 0 || section > pdb->section_count) return RVA_NONE;
    const u64 rva = (u64)pdb->sections[section - 1].rva + offset;
    if (rva >= RVA_NONE) return RVA_NONE;
    if (!pdb->omap_count) return (Rva)rva;
    u32 lo = 0, hi = pdb->omap_count;           // last entry with from <= rva
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (pdb->omap[mid].from <= rva) lo = mid + 1;
        else hi = mid;
    }
    if (lo == 0) return RVA_NONE;
    const PdbOmap& o = pdb->omap[lo - 1];
    if (!o.to) return RVA_NONE;
    const u64 out = (u64)o.to + (rva - o.from);
    return out < RVA_NONE ? (Rva)out : RVA_NONE;
}

const char* pdb_name_string(const Pdb* pdb, u32 offset) {
    if (!pdb->names || offset >= pdb->names_size) return "";
    const char* s = pdb->names + offset;
    return memchr(s, 0, pdb->names_size - offset) ? s : "";
}

// ---- PDB info stream ------------------------------------------------------------------------------------------

static bool parse_info(Pdb* pdb, char* err, u32 err_cap) {
    u32 size;
    const u8* d = msf_stream(&pdb->msf, PDB_STREAM_INFO, &pdb->arena, &size);
    Rd r = rd_make(d, size);
    pdb->version = rd_u32(&r);
    pdb->signature = rd_u32(&r);
    pdb->age = rd_u32(&r);
    if (rd_has(&r, 16)) { memcpy(pdb->guid, r.p, 16); r.p += 16; }
    if (!r.ok) { snprintf(err, err_cap, "PDB info stream missing or truncated"); return false; }

    // Named stream map: string buffer, then a hash table (size, capacity, present / deleted bit vectors, pairs).
    const u32 str_size = rd_u32(&r);
    const u8* strs = r.p;
    rd_skip(&r, str_size);
    rd_u32(&r);                                             // entry count
    const u32 cap = rd_u32(&r);
    const u32 present_words = rd_u32(&r);
    const u8* present = r.p;
    rd_skip(&r, (u64)present_words * 4);
    const u32 deleted_words = rd_u32(&r);
    rd_skip(&r, (u64)deleted_words * 4);
    Vec<PdbNamedStream> named = {};
    for (u32 i = 0; r.ok && i < cap && i / 32 < present_words; ++i) {
        u32 word;
        memcpy(&word, present + (i / 32) * 4, 4);
        if (!(word >> (i % 32) & 1)) continue;
        const u32 key = rd_u32(&r), val = rd_u32(&r);
        if (!r.ok) break;
        if (key < str_size && memchr(strs + key, 0, str_size - key))
            vec_push(&named, PdbNamedStream{ (const char*)strs + key, val });
    }
    pdb_finish(&pdb->arena, &named, &pdb->named, &pdb->named_count);
    if (!r.ok) pdb_warn(pdb, "named stream map truncated");
    while (r.ok && rd_left(&r) >= 4)
        if (rd_u32(&r) == PDB_FEATURE_VC140) pdb->has_ipi = true;
    return true;
}

static u32 named_stream(const Pdb* pdb, const char* name) {
    for (u32 i = 0; i < pdb->named_count; ++i)
        if (!strcmp(pdb->named[i].name, name)) return pdb->named[i].stream;
    return PDB_NONE;
}

// /names: signature, hash version, string bytes, then the hash buckets (not needed: lookups are by offset).
static void parse_names(Pdb* pdb) {
    const u32 s = named_stream(pdb, "/names");
    if (s == PDB_NONE) return;
    u32 size;
    const u8* d = msf_stream(&pdb->msf, s, &pdb->arena, &size);
    Rd r = rd_make(d, size);
    const u32 sig = rd_u32(&r);
    rd_u32(&r);
    const u32 bytes = rd_u32(&r);
    if (!r.ok || sig != 0xEFFEEFFEu || bytes > rd_left(&r)) { pdb_warn(pdb, "bad /names stream"); return; }
    pdb->names = (const char*)r.p;
    pdb->names_size = bytes;
}

// ---- DBI ------------------------------------------------------------------------------------------------------

struct DbiHeader {
    i32 version_signature;
    u32 version_header;
    u32 age;
    u16 global_stream, build_number, public_stream, pdb_dll_version, sym_record_stream, pdb_dll_rbld;
    i32 mod_info_size, section_contrib_size, section_map_size, source_info_size, type_server_map_size;
    u32 mfc_type_server_index;
    i32 optional_dbg_header_size, ec_substream_size;
    u16 flags, machine;
    u32 padding;
};
static_assert(sizeof(DbiHeader) == 64, "DBI header layout");

struct Substream { const u8* p; u32 size; };

static void parse_sections(Pdb* pdb, u32 stream) {
    u32 size;
    const u8* d = msf_stream(&pdb->msf, stream, &pdb->arena, &size);
    const u32 n = size / 40;
    if (!d || !n) return;
    pdb->sections = arena_push_array<PdbSection>(&pdb->arena, n);
    if (!pdb->sections) return;
    for (u32 i = 0; i < n; ++i) {
        const u8* h = d + i * 40;
        PdbSection* s = &pdb->sections[i];
        memcpy(s->name, h, 8);
        memcpy(&s->vsize, h + 8, 4);
        memcpy(&s->rva, h + 12, 4);
        memcpy(&s->characteristics, h + 36, 4);
    }
    pdb->section_count = n;
}

static void parse_omap(Pdb* pdb, u32 stream) {
    u32 size;
    const u8* d = msf_stream(&pdb->msf, stream, &pdb->arena, &size);
    const u32 n = size / 8;
    if (!d || !n) return;
    pdb->omap = arena_push_array<PdbOmap>(&pdb->arena, n);
    if (!pdb->omap) return;
    memcpy(pdb->omap, d, (size_t)n * 8);
    bool sorted = true;
    for (u32 i = 1; i < n; ++i) sorted &= pdb->omap[i - 1].from <= pdb->omap[i].from;
    if (!sorted) {
        PdbOmap* tmp = (PdbOmap*)malloc((size_t)n * sizeof(PdbOmap));
        if (tmp) radix_sort(pdb->omap, tmp, n, [](const PdbOmap& o) { return o.from; });
        free(tmp);
    }
    pdb->omap_count = n;
}

static void parse_optional_dbg(Pdb* pdb, Substream s) {
    for (u32 i = 0; i < ARRAY_COUNT(pdb->dbg_streams); ++i) pdb->dbg_streams[i] = 0xFFFF;
    const u32 n = s.size / 2;
    for (u32 i = 0; i < n && i < ARRAY_COUNT(pdb->dbg_streams); ++i) memcpy(&pdb->dbg_streams[i], s.p + i * 2, 2);
    const u16 omap = pdb->dbg_streams[DBG_OMAP_FROM_SRC], orig = pdb->dbg_streams[DBG_SECTION_HDR_ORIG];
    if (omap != 0xFFFF && orig != 0xFFFF && msf_stream_size(&pdb->msf, omap) && msf_stream_size(&pdb->msf, orig)) {
        parse_sections(pdb, orig);           // symbols use the pre-reordering layout; OMAP maps it to the image
        parse_omap(pdb, omap);
    } else if (pdb->dbg_streams[DBG_SECTION_HDR] != 0xFFFF) {
        parse_sections(pdb, pdb->dbg_streams[DBG_SECTION_HDR]);
    }
    if (!pdb->section_count) pdb_warn(pdb, "no section headers: addresses unknown");
}

static void parse_modules(Pdb* pdb, Substream s) {
    Vec<PdbModule> mods = {};
    Rd r = rd_make(s.p, s.size);
    while (r.ok && rd_left(&r) >= 64) {
        PdbModule* m = vec_push(&mods);
        if (!m) break;
        rd_u32(&r);                                   // unused
        const u16 sec = rd_u16(&r);
        rd_u16(&r);
        const u32 off = rd_u32(&r);
        const u32 size = rd_u32(&r);
        rd_skip(&r, 4 + 2 + 2 + 4 + 4);               // characteristics, module index, pad, CRCs
        m->flags = rd_u16(&r);
        m->sym_stream = rd_u16(&r);
        m->sym_bytes = rd_u32(&r);
        m->c11_bytes = rd_u32(&r);
        m->c13_bytes = rd_u32(&r);
        rd_skip(&r, 2 + 2 + 4 + 4 + 4);               // source file count, pad, unused, name indices
        m->name = rd_str(&r, &pdb->arena);
        m->obj_name = rd_str(&r, &pdb->arena);
        const u64 pos = (u64)(r.p - s.p);
        rd_skip(&r, ((pos + 3) & ~3ull) - pos);
        m->rva = size ? pdb_rva(pdb, sec, off) : RVA_NONE;
        m->size = size;
    }
    if (!r.ok) pdb_warn(pdb, "DBI module list truncated");
    pdb_finish(&pdb->arena, &mods, &pdb->modules, &pdb->module_count);
}

static void parse_contribs(Pdb* pdb, Substream s) {
    Rd r = rd_make(s.p, s.size);
    const u32 ver = rd_u32(&r);
    u32 entry = 0;
    if (ver == 0xEFFE0000u + 19970605u) entry = 28;
    else if (ver == 0xEFFE0000u + 20140516u) entry = 32;
    if (!entry) { if (s.size) pdb_warn(pdb, "unknown section contribution version"); return; }
    const u32 n = (u32)(rd_left(&r) / entry);
    Vec<PdbContrib> v = {};
    for (u32 i = 0; i < n; ++i) {
        Rd e = rd_make(r.p + (u64)i * entry, entry);
        const u16 sec = rd_u16(&e);
        rd_u16(&e);
        const u32 off = rd_u32(&e);
        const u32 size = rd_u32(&e);
        const u32 ch = rd_u32(&e);
        const u16 mod = rd_u16(&e);
        const Rva rva = pdb_rva(pdb, sec, off);
        if (rva == RVA_NONE) continue;
        vec_push(&v, PdbContrib{ rva, size, ch, mod, sec });
    }
    if (v.count > 1) {
        PdbContrib* tmp = (PdbContrib*)malloc((size_t)v.count * sizeof(PdbContrib));
        if (tmp) radix_sort(v.data, tmp, v.count, [](const PdbContrib& c) { return c.rva; });
        free(tmp);
    }
    pdb_finish(&pdb->arena, &v, &pdb->contribs, &pdb->contrib_count);
}

static void parse_secmap(Pdb* pdb, Substream s) {
    Rd r = rd_make(s.p, s.size);
    const u16 count = rd_u16(&r);
    rd_u16(&r);
    const u32 n = (u32)(rd_left(&r) / 20) < count ? (u32)(rd_left(&r) / 20) : count;
    if (!r.ok || !n) return;
    pdb->secmap = arena_push_array<PdbSecMap>(&pdb->arena, n);
    if (!pdb->secmap) return;
    for (u32 i = 0; i < n; ++i) {
        PdbSecMap* e = &pdb->secmap[i];
        e->flags = rd_u16(&r); e->ovl = rd_u16(&r); e->group = rd_u16(&r); e->frame = rd_u16(&r);
        e->sec_name = rd_u16(&r); e->class_name = rd_u16(&r);
        e->offset = rd_u32(&r); e->length = rd_u32(&r);
    }
    pdb->secmap_count = n;
}

// File info: module count, (ignored) file count, per module first index + count, name offsets, names.
static void parse_source_info(Pdb* pdb, Substream s) {
    Rd r = rd_make(s.p, s.size);
    const u16 nmods = rd_u16(&r);
    rd_u16(&r);
    const u8* indices = r.p;
    rd_skip(&r, (u64)nmods * 2);
    const u8* counts = r.p;
    rd_skip(&r, (u64)nmods * 2);
    if (!r.ok) return;
    u64 total = 0;
    for (u32 i = 0; i < nmods; ++i) { u16 c; memcpy(&c, counts + i * 2, 2); total += c; }
    const u8* offsets = r.p;
    if (!rd_has(&r, total * 4)) { pdb_warn(pdb, "DBI file info truncated"); return; }
    r.p += total * 4;
    const u8* names = r.p;
    const u64 names_size = rd_left(&r);
    pdb->src_files = arena_push_array<const char*>(&pdb->arena, total + 1);
    if (!pdb->src_files) return;
    for (u64 i = 0; i < total; ++i) {
        u32 off;
        memcpy(&off, offsets + i * 4, 4);
        const char* name = "";
        if (off < names_size && memchr(names + off, 0, names_size - off)) name = (const char*)names + off;
        pdb->src_files[i] = name;
    }
    pdb->src_file_count = (u32)total;
    u64 first = 0;
    for (u32 i = 0; i < nmods; ++i) {
        u16 c;
        memcpy(&c, counts + i * 2, 2);
        if (i < pdb->module_count) {
            pdb->modules[i].first_src = (u32)first;
            pdb->modules[i].src_count = c;
        }
        first += c;
    }
    (void)indices;
}

static bool parse_dbi(Pdb* pdb, DbiHeader* h, char* err, u32 err_cap) {
    u32 size;
    const u8* d = msf_stream(&pdb->msf, PDB_STREAM_DBI, &pdb->arena, &size);
    if (!d || size < sizeof(DbiHeader)) {          // compiler (type server) PDBs have only types
        pdb_warn(pdb, "no DBI stream");
        h->global_stream = h->public_stream = h->sym_record_stream = 0xFFFF;
        return true;
    }
    memcpy(h, d, sizeof(*h));
    if (h->version_signature != -1) {
        pdb_warn(pdb, "unsupported DBI stream version");
        h->global_stream = h->public_stream = h->sym_record_stream = 0xFFFF;
        return true;
    }
    pdb->dbi_age = h->age;
    pdb->machine = h->machine;
    pdb->dbi_flags = h->flags;
    // Substreams follow the header in this order; sizes are clipped to what is really there.
    const i32 sizes[] = { h->mod_info_size, h->section_contrib_size, h->section_map_size, h->source_info_size,
                          h->type_server_map_size, h->ec_substream_size, h->optional_dbg_header_size };
    Substream sub[7] = {};
    u64 pos = sizeof(DbiHeader);
    for (u32 i = 0; i < 7; ++i) {
        u64 n = sizes[i] > 0 ? (u64)sizes[i] : 0;
        if (pos + n > size) { pdb_warn(pdb, "DBI substream %u truncated", i); n = size - pos; }
        sub[i] = { d + pos, (u32)n };
        pos += n;
    }
    parse_optional_dbg(pdb, sub[6]);
    parse_modules(pdb, sub[0]);
    parse_contribs(pdb, sub[1]);
    parse_secmap(pdb, sub[2]);
    parse_source_info(pdb, sub[3]);
    return true;
}

// ---- publics / globals ----------------------------------------------------------------------------------------

// GSI hash: header, then (offset + 1, refcount) records into the symbol record stream.
static void gsi_records(Pdb* pdb, const u8* p, u32 size, Vec<u32>* out) {
    Rd r = rd_make(p, size);
    const u32 sig = rd_u32(&r), ver = rd_u32(&r), hr_size = rd_u32(&r);
    rd_u32(&r);
    if (!r.ok || sig != 0xFFFFFFFFu || ver != 0xEFFE0000u + 19990810u) {
        if (size) pdb_warn(pdb, "unknown GSI hash format");
        return;
    }
    const u32 n = (u32)((hr_size < rd_left(&r) ? hr_size : rd_left(&r)) / 8);
    for (u32 i = 0; i < n; ++i) {
        const i32 off = rd_i32(&r);
        rd_u32(&r);
        if (off > 0) vec_push(out, (u32)(off - 1));
    }
}

// Record at `off` in the symbol record stream: kind + a reader over its body.
static bool sym_record(const u8* recs, u32 size, u32 off, u16* kind, Rd* body) {
    if (off > size || size - off < 4) return false;
    u16 len;
    memcpy(&len, recs + off, 2);
    memcpy(kind, recs + off + 2, 2);
    if (len < 2 || (u64)off + 2 + len > size) return false;
    *body = rd_make(recs + off + 4, len - 2u);
    return true;
}

static void parse_publics_globals(PdbBuild* b, const DbiHeader* h) {
    Pdb* pdb = b->pdb;
    u32 rec_size;
    const u8* recs = msf_stream(&pdb->msf, h->sym_record_stream, &pdb->arena, &rec_size);
    if (!recs) return;
    Vec<u32> offs = {};
    u32 size;
    const u8* pub = msf_stream(&pdb->msf, h->public_stream, &pdb->arena, &size);
    if (pub && size >= 28) {
        u32 hash_size;
        memcpy(&hash_size, pub, 4);
        gsi_records(pdb, pub + 28, hash_size < size - 28 ? hash_size : size - 28, &offs);
    }
    Vec<PdbPublic> pubs = {};
    for (u32 i = 0; i < offs.count; ++i) {
        u16 kind;
        Rd r;
        if (!sym_record(recs, rec_size, offs.data[i], &kind, &r) || kind != S_PUB32) continue;
        const u32 flags = rd_u32(&r), off = rd_u32(&r);
        const u16 sec = rd_u16(&r);
        const char* name = rd_str(&r, &pdb->arena);
        const Rva rva = pdb_rva(pdb, sec, off);
        if (r.ok) vec_push(&pubs, PdbPublic{ rva, flags, name });     // absolute (section 0) ones: RVA_NONE, sorted last
    }
    if (pubs.count > 1) {
        PdbPublic* tmp = (PdbPublic*)malloc((size_t)pubs.count * sizeof(PdbPublic));
        if (tmp) radix_sort(pubs.data, tmp, pubs.count, [](const PdbPublic& p) { return p.rva; });
        free(tmp);
    }
    pdb_finish(&pdb->arena, &pubs, &pdb->publics, &pdb->public_count);

    offs.count = 0;
    const u8* glob = msf_stream(&pdb->msf, h->global_stream, &pdb->arena, &size);
    if (glob) gsi_records(pdb, glob, size, &offs);
    for (u32 i = 0; i < offs.count; ++i) {
        u16 kind;
        Rd r;
        if (!sym_record(recs, rec_size, offs.data[i], &kind, &r)) continue;
        if (kind == S_PROCREF || kind == S_LPROCREF || kind == S_DATAREF) { ++pdb->stats.procrefs; continue; }
        pdb_parse_global_record(b, kind, &r, PDB_NONE);
    }
    vec_free(&offs);
}

// ---- open / close ---------------------------------------------------------------------------------------------

static void free_build(PdbBuild* b) {
    vec_free(&b->procs); vec_free(&b->locals); vec_free(&b->ranges); vec_free(&b->gaps); vec_free(&b->blocks);
    vec_free(&b->inlines); vec_free(&b->thunks); vec_free(&b->labels); vec_free(&b->data); vec_free(&b->udts);
    vec_free(&b->consts); vec_free(&b->files); vec_free(&b->chks); vec_free(&b->inlinees); vec_free(&b->lines);
    u32map_free(&b->file_by_name);
}

static void parse_modules_symbols(PdbBuild* b) {
    Pdb* pdb = b->pdb;
    for (u32 m = 0; m < pdb->module_count; ++m) {
        PdbModule* mod = &pdb->modules[m];
        mod->first_proc = b->procs.count;
        mod->first_data = b->data.count;
        mod->first_thunk = b->thunks.count;
        mod->first_udt = b->udts.count;
        mod->first_const = b->consts.count;
        mod->first_chk = b->chks.count;
        mod->first_inlinee = b->inlinees.count;
        if (mod->sym_stream != 0xFFFF) {
            u32 size;
            const u8* d = msf_stream(&pdb->msf, mod->sym_stream, &pdb->arena, &size);
            if (d) {
                u32 sig = 0;
                if (size >= 4) memcpy(&sig, d, 4);
                const u64 sym_end = mod->sym_bytes < size ? mod->sym_bytes : size;
                if (sig == 4 && sym_end > 4) pdb_parse_module_symbols(b, m, d + 4, (u32)(sym_end - 4));
                else if (sym_end > 4) pdb_warn(pdb, "module symbols with signature %u skipped", sig);
                const u64 c13 = (u64)mod->sym_bytes + mod->c11_bytes;
                if (mod->c13_bytes && c13 < size)
                    pdb_parse_module_lines(b, m, d + c13, (u32)(size - c13 < mod->c13_bytes ? size - c13 : mod->c13_bytes));
            }
        }
        mod->proc_count = b->procs.count - mod->first_proc;
        mod->data_count = b->data.count - mod->first_data;
        mod->thunk_count = b->thunks.count - mod->first_thunk;
        mod->udt_count = b->udts.count - mod->first_udt;
        mod->const_count = b->consts.count - mod->first_const;
        mod->chk_count = b->chks.count - mod->first_chk;
        mod->inlinee_count = b->inlinees.count - mod->first_inlinee;
    }
}

struct RvaIdx { Rva rva; u32 idx; };

static void finish_tables(PdbBuild* b) {
    Pdb* pdb = b->pdb;
    Arena* a = &pdb->arena;
    if (b->lines.count > 1) {
        PdbLine* tmp = (PdbLine*)malloc((size_t)b->lines.count * sizeof(PdbLine));
        if (tmp) radix_sort(b->lines.data, tmp, b->lines.count, [](const PdbLine& l) { return l.rva; });
        free(tmp);
    }
    pdb_finish(a, &b->procs, &pdb->procs, &pdb->proc_count);
    pdb_finish(a, &b->locals, &pdb->locals, &pdb->local_count);
    pdb_finish(a, &b->ranges, &pdb->ranges, &pdb->range_count);
    pdb_finish(a, &b->gaps, &pdb->gaps, &pdb->gap_count);
    pdb_finish(a, &b->blocks, &pdb->blocks, &pdb->block_count);
    pdb_finish(a, &b->inlines, &pdb->inlines, &pdb->inline_count);
    pdb_finish(a, &b->thunks, &pdb->thunks, &pdb->thunk_count);
    pdb_finish(a, &b->labels, &pdb->labels, &pdb->label_count);
    pdb_finish(a, &b->data, &pdb->data, &pdb->data_count);
    pdb_finish(a, &b->udts, &pdb->udts, &pdb->udt_count);
    pdb_finish(a, &b->consts, &pdb->consts, &pdb->const_count);
    pdb_finish(a, &b->files, &pdb->files, &pdb->file_count);
    pdb_finish(a, &b->chks, &pdb->chks, &pdb->chk_count);
    pdb_finish(a, &b->inlinees, &pdb->inlinees, &pdb->inlinee_count);
    pdb_finish(a, &b->lines, &pdb->lines, &pdb->line_count);

    // Procedures by address (ids keep module order).
    const u32 n = pdb->proc_count;
    pdb->procs_by_rva = arena_push_array<u32>(a, n + 1);
    RvaIdx* keys = (RvaIdx*)malloc((size_t)(n + 1) * sizeof(RvaIdx) * 2);
    if (pdb->procs_by_rva && keys) {
        for (u32 i = 0; i < n; ++i) keys[i] = { pdb->procs[i].rva, i };
        radix_sort(keys, keys + n, n, [](const RvaIdx& k) { return k.rva; });
        for (u32 i = 0; i < n; ++i) pdb->procs_by_rva[i] = keys[i].idx;
    }
    free(keys);
}

static bool open_common(Pdb* pdb, u32 flags, char* err, u32 err_cap) {
    const f64 t0 = timer_now();
    if (!msf_open(&pdb->msf, pdb->file.data, pdb->file.size, &pdb->arena, err, err_cap)) return false;
    if (pdb->msf.stream_count <= PDB_STREAM_TPI) { snprintf(err, err_cap, "PDB has too few streams"); return false; }
    if (!parse_info(pdb, err, err_cap)) return false;
    const f64 t1 = timer_now();
    DbiHeader h;
    if (!parse_dbi(pdb, &h, err, err_cap)) return false;
    parse_names(pdb);
    const f64 t2 = timer_now();

    PdbBuild b = {};
    b.pdb = pdb;
    if (flags & PDB_LOAD_MODULES) parse_modules_symbols(&b);
    const f64 t3 = timer_now();
    parse_publics_globals(&b, &h);
    finish_tables(&b);
    free_build(&b);
    const f64 t4 = timer_now();
    if (flags & PDB_LOAD_TYPES) {
        if (!pdb_parse_types(pdb, &pdb->tpi, PDB_STREAM_TPI, false)) pdb_warn(pdb, "TPI stream missing or unreadable");
        if (pdb->msf.stream_count > PDB_STREAM_IPI && msf_stream_size(&pdb->msf, PDB_STREAM_IPI))
            pdb_parse_types(pdb, &pdb->ipi, PDB_STREAM_IPI, true);
    }
    const f64 t5 = timer_now();
    pdb->stats.ms_msf = (t1 - t0) * 1000.0;
    pdb->stats.ms_dbi = (t2 - t1) * 1000.0;
    pdb->stats.ms_modules = (t3 - t2) * 1000.0;
    pdb->stats.ms_publics = (t4 - t3) * 1000.0;
    pdb->stats.ms_types = (t5 - t4) * 1000.0;
    pdb->stats.ms_total = (t5 - t0) * 1000.0;
    return true;
}

bool pdb_open(Pdb* pdb, const wchar_t* path, u32 flags, char* err, u32 err_cap) {
    *pdb = {};
    if (!arena_init(&pdb->arena, PDB_ARENA_RESERVE)) { snprintf(err, err_cap, "out of address space"); return false; }
    utf8_from_wide(pdb->path, sizeof(pdb->path), path);
    if (!file_map(&pdb->file, path)) {
        snprintf(err, err_cap, "can't open the PDB");
        pdb_close(pdb);
        return false;
    }
    if (!open_common(pdb, flags, err, err_cap)) { pdb_close(pdb); return false; }
    return true;
}

bool pdb_open_buffer(Pdb* pdb, const u8* data, u64 size, u32 flags, char* err, u32 err_cap) {
    *pdb = {};
    if (!arena_init(&pdb->arena, PDB_ARENA_RESERVE)) { snprintf(err, err_cap, "out of address space"); return false; }
    pdb->file.data = data;
    pdb->file.size = size;
    if (!open_common(pdb, flags, err, err_cap)) {
        pdb->file = {};
        pdb_close(pdb);
        return false;
    }
    return true;
}

void pdb_close(Pdb* pdb) {
    if (pdb->file.file) file_unmap(&pdb->file);
    arena_free(&pdb->arena);
    *pdb = {};
}

bool pdb_read_identity(const wchar_t* path, u8 guid[16], u32* age, u32* dbi_age) {
    MappedFile f = {};
    if (!file_map(&f, path)) return false;
    Arena a;
    bool ok = false;
    if (arena_init(&a, 1 * GiB)) {
        Msf m;
        char err[128];
        if (msf_open(&m, f.data, f.size, &a, err, sizeof(err))) {
            u32 size;
            const u8* d = msf_stream(&m, PDB_STREAM_INFO, &a, &size);
            if (d && size >= 28) {
                memcpy(age, d + 8, 4);
                memcpy(guid, d + 12, 16);
                *dbi_age = 0;
                const u8* dbi = msf_stream(&m, PDB_STREAM_DBI, &a, &size);
                if (dbi && size >= 12) memcpy(dbi_age, dbi + 8, 4);
                ok = true;
            }
        }
        arena_free(&a);
    }
    file_unmap(&f);
    return ok;
}

// ---- lookups --------------------------------------------------------------------------------------------------

u32 pdb_proc_at(const Pdb* pdb, Rva rva) {
    u32 lo = 0, hi = pdb->proc_count;           // first proc starting after rva
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (pdb->procs[pdb->procs_by_rva[mid]].rva <= rva) lo = mid + 1;
        else hi = mid;
    }
    // Walk back over a few procedures: nested / overlapping records are rare but exist.
    for (u32 k = 0; k < 4 && lo > 0; ++k, --lo) {
        const PdbProc& p = pdb->procs[pdb->procs_by_rva[lo - 1]];
        if (rva == p.rva || rva - p.rva < p.size) return pdb->procs_by_rva[lo - 1];
    }
    return PDB_NONE;
}

u32 pdb_public_at(const Pdb* pdb, Rva rva) {
    u32 lo = 0, hi = pdb->public_count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (pdb->publics[mid].rva < rva) lo = mid + 1;
        else hi = mid;
    }
    return lo < pdb->public_count && pdb->publics[lo].rva == rva ? lo : PDB_NONE;
}

u32 pdb_module_at(const Pdb* pdb, Rva rva) {
    u32 lo = 0, hi = pdb->contrib_count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (pdb->contribs[mid].rva <= rva) lo = mid + 1;
        else hi = mid;
    }
    if (lo == 0) return PDB_NONE;
    const PdbContrib& c = pdb->contribs[lo - 1];
    return rva - c.rva < c.size ? c.module : PDB_NONE;
}
