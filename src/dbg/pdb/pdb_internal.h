#pragma once
// Shared by the dbg/pdb/*.cpp files only: a bounds-checked byte reader and the growable tables used while loading.
#include "dbg/pdb/pdb.h"
#include "core/vec.h"
#include <string.h>

// Bounds-checked little-endian reader. A read past `end` sets ok = false, yields 0 and parks the cursor at `end`,
// so parsers can read a whole record and check `ok` once.
struct Rd {
    const u8* p;
    const u8* end;
    bool ok;
};

inline Rd rd_make(const u8* p, u64 n) { return Rd{ p, p ? p + n : p, p != nullptr }; }
inline u64 rd_left(const Rd* r) { return (u64)(r->end - r->p); }
inline bool rd_has(Rd* r, u64 n) {
    if (rd_left(r) >= n) return true;
    r->ok = false;
    r->p = r->end;
    return false;
}
inline void rd_skip(Rd* r, u64 n) { if (rd_has(r, n)) r->p += n; }
inline u8 rd_u8(Rd* r) { return rd_has(r, 1) ? *r->p++ : 0; }
inline u16 rd_u16(Rd* r) {
    u16 v = 0;
    if (rd_has(r, 2)) { memcpy(&v, r->p, 2); r->p += 2; }
    return v;
}
inline u32 rd_u32(Rd* r) {
    u32 v = 0;
    if (rd_has(r, 4)) { memcpy(&v, r->p, 4); r->p += 4; }
    return v;
}
inline u64 rd_u64(Rd* r) {
    u64 v = 0;
    if (rd_has(r, 8)) { memcpy(&v, r->p, 8); r->p += 8; }
    return v;
}
inline i32 rd_i32(Rd* r) { return (i32)rd_u32(r); }

// NUL-terminated string. Without a terminator inside the bounds, the rest is copied into `arena` with one.
const char* rd_str(Rd* r, Arena* arena);
// CodeView numeric leaf (value < 0x8000 inline, else LF_CHAR .. LF_UQUADWORD; reals are skipped as 0). The value is
// the bit pattern, signed kinds sign-extended. False (and r->ok = false) for kinds it can't size.
bool rd_numeric(Rd* r, u64* value);

void pdb_warn(Pdb* pdb, const char* fmt, ...);

// u32 -> u32 open-addressing hash map (keys != 0xFFFFFFFF), used for /names offsets -> file ids.
struct U32Map {
    u32* keys;
    u32* vals;
    u32 cap;          // power of two
    u32 count;
};
bool u32map_put(U32Map* m, u32 key, u32 val);       // inserts or overwrites
u32 u32map_get(const U32Map* m, u32 key);            // PDB_NONE when missing
void u32map_free(U32Map* m);

inline u32 hash_u32(u32 x) {
    x ^= x >> 16; x *= 0x7FEB352Du; x ^= x >> 15; x *= 0x846CA68Bu; x ^= x >> 16;
    return x;
}

// Tables under construction (load only).
struct PdbBuild {
    Pdb* pdb;
    Vec<PdbProc> procs;
    Vec<PdbLocal> locals;
    Vec<PdbDefRange> ranges;
    Vec<PdbGap> gaps;
    Vec<PdbBlock> blocks;
    Vec<PdbInline> inlines;
    Vec<PdbThunk> thunks;
    Vec<PdbLabel> labels;
    Vec<PdbData> data;
    Vec<PdbUdt> udts;
    Vec<PdbConst> consts;
    Vec<PdbFile> files;
    Vec<PdbChk> chks;
    Vec<PdbInlinee> inlinees;
    Vec<PdbLine> lines;
    U32Map file_by_name;      // /names offset -> PdbFile id
};

template <class T> inline bool pdb_finish(Arena* a, Vec<T>* v, T** out, u32* count) {
    *out = nullptr;
    *count = 0;
    if (v->count) {
        *out = arena_push_array<T>(a, v->count);
        if (!*out) { vec_free(v); return false; }
        memcpy(*out, v->data, (size_t)v->count * sizeof(T));
        *count = v->count;
    }
    vec_free(v);
    return true;
}

constexpr u32 PDB_STREAM_INFO = 1, PDB_STREAM_TPI = 2, PDB_STREAM_DBI = 3, PDB_STREAM_IPI = 4;

struct PdbDbiStreams { u16 global, publics, symrecs; };     // from the DBI header (0xFFFF = none)

// Fixed streams (pdb_dbi.cpp).
bool pdb_parse_info(Pdb* pdb, char* err, u32 err_cap);
void pdb_parse_names(Pdb* pdb);
bool pdb_parse_dbi(Pdb* pdb, PdbDbiStreams* out);           // a missing DBI only warns (type-server PDBs)
void pdb_parse_publics_globals(PdbBuild* b, const PdbDbiStreams* s);

// Per-module parsers (pdb_syms.cpp, pdb_lines.cpp) and the type streams (pdb_types.cpp).
void pdb_parse_module_symbols(PdbBuild* b, u32 module, const u8* data, u32 size);
void pdb_parse_module_lines(PdbBuild* b, u32 module, const u8* data, u32 size);
bool pdb_parse_types(Pdb* pdb, PdbTypeTable* t, u32 stream, bool ipi);
// One symbol record of the globals / module streams that isn't procedure-scoped (data, UDT, constant).
// Returns true when the record kind was handled.
bool pdb_parse_global_record(PdbBuild* b, u16 kind, Rd* r, u32 module);
