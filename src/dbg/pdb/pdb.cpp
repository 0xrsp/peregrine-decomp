// PDB open / close, reader helpers and lookups. Info / DBI / publics / globals are in pdb_dbi.cpp, module symbols in
// pdb_syms.cpp, line info in pdb_lines.cpp, types in pdb_types.cpp, the RSDS search in pdb_find.cpp.
#include "dbg/pdb/pdb_internal.h"
#include "core/sort.h"
#include "core/timer.h"
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>

static constexpr u64 PDB_ARENA_RESERVE = 64 * GiB;     // address space only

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

// ---- open / close ---------------------------------------------------------------------------------------------

static void free_build(PdbBuild* b) {
    vec_free(&b->procs); vec_free(&b->locals); vec_free(&b->ranges); vec_free(&b->gaps); vec_free(&b->blocks);
    vec_free(&b->inlines); vec_free(&b->thunks); vec_free(&b->labels); vec_free(&b->data); vec_free(&b->udts);
    vec_free(&b->consts); vec_free(&b->files); vec_free(&b->chks); vec_free(&b->inlinees); vec_free(&b->lines);
    u32map_free(&b->file_by_name);
}

static void parse_modules_symbols(PdbBuild* b) {
    Pdb* pdb = b->pdb;
    u8 seen[8192] = {};                                 // bitset over all u16 sym_stream indices (0..65534)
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
            const u32 st = mod->sym_stream;
            if (seen[st >> 3] & (1u << (st & 7))) {
                pdb_warn(pdb, "duplicate module symbol stream skipped");
            } else {
                seen[st >> 3] |= (u8)(1u << (st & 7));
                u32 size;
                const u8* d = msf_stream(&pdb->msf, st, &pdb->arena, &size);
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

namespace {
struct RvaIdx { Rva rva; u32 idx; };
}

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
    if (!pdb_parse_info(pdb, err, err_cap)) return false;
    const f64 t1 = timer_now();
    PdbDbiStreams h;
    pdb_parse_dbi(pdb, &h);
    pdb_parse_names(pdb);
    const f64 t2 = timer_now();

    PdbBuild b = {};
    b.pdb = pdb;
    if (flags & PDB_LOAD_MODULES) parse_modules_symbols(&b);
    const f64 t3 = timer_now();
    pdb_parse_publics_globals(&b, &h);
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
    if (!pdb->procs_by_rva) return PDB_NONE;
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
