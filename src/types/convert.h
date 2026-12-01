#pragma once
// Debug info -> types: PDB TPI records and DWARF type DIEs converted into a TypeTable (structs / classes / unions /
// enums / typedefs / pointers / arrays / function types incl. member functions with `this`, bitfields, base classes
// and vtable pointers as members). Records are laid out by the table's ABI rules first; when the result differs
// from the offsets / size the compiler recorded (C++ classes, unknown packing), the record keeps the recorded layout
// (TF_EXPLICIT) and the difference is counted in the stats.
#include "types/types.h"

struct Pdb;
struct Dwarf;

struct DebugTyped {
    Rva rva;
    u32 type;               // table type id (function type for procedures)
};

struct TypeConvStats {
    u32 records;            // struct / union definitions converted
    u32 explicit_layouts;   // of those: kept the recorded layout (ABI rules gave other offsets / size)
    u32 enums, typedefs, funcs, data, consts;
};

struct DebugTypes {
    Vec<DebugTyped> funcs;  // procedures / subprograms with an address: their function type, sorted by rva
    Vec<DebugTyped> data;   // global variables with an address: their type, sorted by rva
    TypeConvStats stats;
};

// Converts every user-defined type, typedef (S_UDT), constant, procedure and global of a PDB into `t` (whose ABI
// should match the image: Win32 / Win64). Procedures and globals also become declarations (DECL_FUNC / DECL_VAR).
bool types_from_pdb(TypeTable* t, const Pdb* pdb, DebugTypes* out);
// Same for DWARF. Addresses are VAs: `image_base` / `image_size` turn them into RVAs (out-of-image ones are dropped).
bool types_from_dwarf(TypeTable* t, const Dwarf* d, u64 image_base, u32 image_size, DebugTypes* out);
void debug_types_free(DebugTypes* dt);
void debug_typed_sort(Vec<DebugTyped>* v);              // by rva, one entry per rva
// Entry of a sorted DebugTyped list at exactly rva, or null.
const DebugTyped* debug_typed_at(const Vec<DebugTyped>* v, Rva rva);
