// PDB info stream (GUID, age, named streams, features), /names, DBI (modules, section contributions, section map,
// file info, optional debug headers: section headers + OMAP), section:offset -> RVA, publics + globals.
#include "dbg/pdb/pdb_internal.h"
#include "core/sort.h"
#include <stdio.h>
#include <stdlib.h>

static constexpr u32 PDB_FEATURE_VC140 = 20140508;
static constexpr u32 DBG_OMAP_FROM_SRC = 4, DBG_SECTION_HDR = 5, DBG_SECTION_HDR_ORIG = 10;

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

bool pdb_parse_info(Pdb* pdb, char* err, u32 err_cap) {
    u32 size;
    const u8* d = msf_stream(&pdb->msf, PDB_STREAM_INFO, &pdb->arena, &size);
    Rd r = rd_make(d, size);
    pdb->version = rd_u32(&r);
    pdb->signature = rd_u32(&r);
    pdb->age = rd_u32(&r);
    if (pdb->version >= 20000404u && rd_has(&r, 16)) { memcpy(pdb->guid, r.p, 16); r.p += 16; }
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
    while (r.ok && rd_left(&r) >= 4) {
        const u32 feat = rd_u32(&r);
        if (feat == PDB_FEATURE_VC140) pdb->has_ipi = true;
        else if (feat == 0x494E494Du) pdb_warn(pdb, "/DEBUG:FASTLINK (minimal) PDB: symbols live in the .obj files");
    }
    return true;
}

static u32 named_stream(const Pdb* pdb, const char* name) {
    for (u32 i = 0; i < pdb->named_count; ++i)
        if (!strcmp(pdb->named[i].name, name)) return pdb->named[i].stream;
    return PDB_NONE;
}

// /names: signature, hash version, string bytes, then the hash buckets (not needed: lookups are by offset).
void pdb_parse_names(Pdb* pdb) {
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

namespace {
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
}
static_assert(sizeof(DbiHeader) == 64, "DBI header layout");

namespace {
struct Substream { const u8* p; u32 size; };
}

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

bool pdb_parse_dbi(Pdb* pdb, PdbDbiStreams* out) {
    DbiHeader hdr = {};
    DbiHeader* h = &hdr;
    out->global = out->publics = out->symrecs = 0xFFFF;
    u32 size;
    const u8* d = msf_stream(&pdb->msf, PDB_STREAM_DBI, &pdb->arena, &size);
    if (!d || size < sizeof(DbiHeader)) {          // compiler (type server) PDBs have only types
        pdb_warn(pdb, "no DBI stream");
        return true;
    }
    memcpy(h, d, sizeof(*h));
    if (h->version_signature != -1) {
        pdb_warn(pdb, "unsupported DBI stream version");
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
    out->global = h->global_stream;
    out->publics = h->public_stream;
    out->symrecs = h->sym_record_stream;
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
        const u32 off = rd_u32(&r);
        rd_u32(&r);
        if (off > 0) vec_push(out, off - 1);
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

void pdb_parse_publics_globals(PdbBuild* b, const PdbDbiStreams* h) {
    Pdb* pdb = b->pdb;
    u32 rec_size;
    const u8* recs = msf_stream(&pdb->msf, h->symrecs, &pdb->arena, &rec_size);
    if (!recs) return;
    Vec<u32> offs = {};
    u32 size;
    const u8* pub = msf_stream(&pdb->msf, h->publics, &pdb->arena, &size);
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
    const u8* glob = msf_stream(&pdb->msf, h->global, &pdb->arena, &size);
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
