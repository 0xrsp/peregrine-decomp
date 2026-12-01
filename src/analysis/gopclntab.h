#pragma once
// Go runtime symbol tables (DESIGN.md §1.1 Languages): pclntab (Go 1.2, 1.16, 1.18, 1.20+ layouts) -> function
// names, entries, file:line; moduledata discovery; type names from typelinks. Works on ELF / PE / Mach-O Go
// binaries, stripped or not: the table is located by section name or by scanning for its header magic.
#include "core/arena.h"

enum GoPclnVersion : u8 { GOPCLN_NONE, GOPCLN_12, GOPCLN_116, GOPCLN_118, GOPCLN_120 };

struct GoFunc {
    u64 entry, end;             // [entry, end): next function's entry (or the table's end pc)
    u32 name;                   // string pool offset
    u32 file, line;             // file (pool offset) and line at the entry
    u32 start_line;             // Go 1.20+: line of the func keyword, else 0
    u32 pcsp, pcfile, pcln;     // pc-value table offsets (internal, for gopcln_line_at)
    u32 cu;                     // CU offset into cutab (1.16+)
    i32 args;
    u8 func_id, flag;
};

struct GoPcln {
    Arena arena;
    u8 version;                 // GoPclnVersion
    u8 ptr_size, quantum;
    u64 va;                     // address of the table when known (0 = unknown)
    u64 text_start;             // base of 1.18+ entry offsets
    u64 end_pc;
    GoFunc* funcs; u32 func_count;      // sorted by entry
    u32* type_names; u32 type_count;    // from go_type_names (pool offsets)
    char* strs; u32 strs_size;          // pool, offset 0 = ""
    const u8* data; u64 size;           // the table bytes (input; kept for line lookups)
    u64 funcname_off, cu_off, filetab_off, pctab_off, functab_off;
    f64 parse_ms;
    char warnings[256];
};

// Offset of the first plausible pclntab header in data[start..), or ~0ull.
u64 gopcln_find(const u8* data, u64 size, u64 start = 0);
// Parses a table that starts at data[0]. `va` = its address (0 if unknown); `text_start` = .text address, used
// for 1.18+ tables whose textStart field is 0 (position-independent files) and for sanity checks.
bool gopcln_parse(GoPcln* g, const u8* data, u64 size, u64 va, u64 text_start);
// Locates the table in an ELF / PE / Mach-O file (.gopclntab / __gopclntab, else a scan of the data sections).
bool gopcln_open_file(GoPcln* g, const u8* file, u64 size);
void gopcln_free(GoPcln* g);

inline const char* gopcln_str(const GoPcln* g, u32 off) { return off < g->strs_size ? g->strs + off : ""; }
const GoFunc* gopcln_func_at(const GoPcln* g, u64 pc);
// File and line of any pc (decodes the function's pc-value tables). False outside the table.
bool gopcln_line_at(const GoPcln* g, u64 pc, const char** file, u32* line);

struct GoModuledata {
    u64 va;                     // where it was found
    u64 minpc, maxpc, text, etext;
    u64 types, etypes;          // 1.16+ only (0 otherwise)
    u64 typelinks, ntypelinks;  // []int32 of type offsets from `types`
};

// Finds runtime.firstmoduledata: a pointer to the pclntab (1.16+: pcHeader; older: pclntable slice) in the data
// sections, validated against the table. Needs g->va.
bool go_find_moduledata(const GoPcln* g, const u8* file, u64 size, GoModuledata* out);
// Reads the names of all types listed by typelinks into g->type_names. Returns the count.
u32 go_type_names(GoPcln* g, const GoModuledata* md, const u8* file, u64 size);
