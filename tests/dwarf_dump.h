#pragma once
// Parsers for llvm-dwarfdump / llvm-nm text dumps: the ground truth for the DWARF, CFI and Go tests.
#include "core/types.h"

struct DumpDie {
    u64 off;                    // section offset (types: in .debug_types)
    u64 low, high;
    u32 parent;                 // index of the parent DIE, ~0 at unit level
    bool in_types, has_low, has_high;
    char tag[40];
    char name[128];             // DW_AT_name, or the name shown for DW_AT_abstract_origin / DW_AT_specification
    char linkage[128];          // own DW_AT_linkage_name
};

struct DumpRow { u64 addr; u32 line, col; bool end_seq; };
struct DumpFde { u64 lo, hi; bool eh; };
struct DumpCfa { u64 addr; char reg[8]; i64 off; bool eh; };    // "0x201520: CFA=RSP+8"
struct DumpSym { u64 addr; char type; char name[128]; };

struct Dump {
    DumpDie* dies; u32 die_count;
    DumpRow* rows; u32 row_count;
    DumpFde* fdes; u32 fde_count;
    DumpCfa* cfas; u32 cfa_count;
    DumpSym* syms; u32 sym_count;
};

bool dump_info(Dump* d, const char* path);     // --debug-info / --debug-types
bool dump_lines(Dump* d, const char* path);    // --debug-line
bool dump_frames(Dump* d, const char* path);   // --eh-frame (also prints .debug_frame)
bool dump_nm(Dump* d, const char* path);       // llvm-nm
void dump_free(Dump* d);
const DumpSym* dump_sym(const Dump* d, const char* name);
u8* slurp(const char* path, u64* size);        // whole file (malloc), null if missing
