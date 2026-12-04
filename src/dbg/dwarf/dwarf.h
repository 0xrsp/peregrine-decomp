#pragma once
// DWARF 2-5 reader (DESIGN.md §6.11). Input: raw section byte ranges (elf_sections.h), so ELF, Mach-O dSYM, PE
// (MinGW) and split .dwo files all go through the same code. Output: flat, POD tables in one arena, linked by
// u32 ids (DW_NONE = none), names as offsets into one string pool (0 = ""). Nothing points into the input.
//
// Records are meant to be converted later into the project type system (types/) and program tables:
//   DwCu      compile / type / skeleton units             DwFunc   subprograms + inlined instances
//   DwVar     globals, statics, params, locals            DwLoc    location (or one location-list entry)
//   DwBlock   lexical blocks                              DwType   every type DIE kind (+ side tables below)
//   DwMember  struct / class / union members + bases      DwEnumerator, type_params (u32 type ids), DwDim
//   DwFile    line-table files (full paths)               DwLine   address -> file:line rows, sorted
//
// Coverage: 32- and 64-bit DWARF; unit types compile / partial / type / skeleton / split (v5) and .debug_types
// (v4); all forms incl. strx* / addrx* / implicit_const / data16 / ref_sig8 / loclistx / rnglistx; ranges /
// rnglists, loc / loclists; v2-v5 line programs incl. v5 entry formats. DIEs are walked once, references
// (types, abstract origins, specifications, signatures) are resolved after the walk.
#include "dbg/dwarf/elf_sections.h"
#include "core/arena.h"
#include "fmt/image.h"

struct Program;
struct DebugVar;

constexpr u32 DW_NONE = 0xFFFFFFFFu;
constexpr u64 DW_KEY_TYPES = 1ull << 63;    // DIE keys: offset in .debug_info, or this bit | offset in .debug_types

struct DwRange { u64 lo, hi; };              // [lo, hi)

enum DwCuFlags : u8 { DWCU_SPLIT_DONE = 1 /* skeleton whose .dwo was merged */ };

struct DwCu {
    u64 offset;                 // unit header (DIE key space)
    u64 die;                    // root DIE key
    u64 low_pc;                 // base address for ranges / location lists
    u64 dwo_id;                 // skeleton / split units (v5 header or DW_AT_GNU_dwo_id)
    u64 type_sig;               // type units
    u64 addr_base;              // DW_AT_addr_base (skeleton: used by the .dwo)
    u32 name, comp_dir, producer, dwo_name;
    u32 first_range, range_count;
    u32 first_file, file_count; // this unit's line-table files
    u32 first_func, func_count;
    u16 version, language;      // DW_LANG_*
    u8 unit_type;               // DW_UT_* (v2-4 compile units: 1, .debug_types units: 2)
    u8 addr_size, offset_size;
    u8 flags;
};

enum DwFuncFlags : u32 {
    DWF_EXTERNAL = 1u << 0,
    DWF_NORETURN = 1u << 1,
    DWF_DECLARATION = 1u << 2,  // declaration only (e.g. a member function inside its class)
    DWF_INLINED = 1u << 3,      // DW_TAG_inlined_subroutine instance (parent = caller)
    DWF_INLINE = 1u << 4,       // DW_AT_inline: abstract instance root of an inline function
    DWF_ARTIFICIAL = 1u << 5,
    DWF_PROTOTYPED = 1u << 6,
    DWF_MAIN = 1u << 7,
    DWF_HAS_PC = 1u << 8,       // low / high (or ranges) known
    DWF_VARARGS = 1u << 9,
    DWF_VIRTUAL = 1u << 10,
    DWF_ENTRY_POINT = 1u << 11, // DW_TAG_entry_point
};

struct DwFunc {
    u64 low, high;              // extent; with ranges: min lo / max hi (exact pieces in first_range..)
    u64 die;
    u32 name, linkage;          // own or inherited from abstract origin / specification
    u32 cu;
    u32 type;                   // return type (DW_NONE = void)
    u32 decl_file, decl_line;   // decl_file: file id (DW_NONE)
    u32 call_file, call_line;   // inlined instances: call site
    u32 parent;                 // enclosing function (inlined / nested), DW_NONE at top level
    u32 origin;                 // function of DW_AT_abstract_origin / DW_AT_specification, DW_NONE
    u32 scope_type;             // struct / class type for member functions, DW_NONE
    u32 first_range, range_count;
    u32 first_var, var_count;   // DIE order; includes the vars of nested inlined instances (see DwVar.func)
    u32 frame_base, frame_base_count;   // locs of DW_AT_frame_base (count 0 = none)
    u32 flags;                  // DwFuncFlags
};

enum DwVarKind : u8 { DWV_GLOBAL, DWV_STATIC, DWV_PARAM, DWV_LOCAL };    // STATIC = function-scope static
enum DwVarFlags : u8 { DWVF_EXTERNAL = 1, DWVF_ARTIFICIAL = 2, DWVF_DECLARATION = 4, DWVF_CONST_VALUE = 8 };

struct DwVar {
    u64 die;
    i64 const_value;            // DWVF_CONST_VALUE
    u32 name, type, cu;
    u32 func;                   // owning function (DW_NONE for globals)
    u32 block;                  // innermost lexical block, DW_NONE
    u32 decl_file, decl_line;
    u32 first_loc, loc_count;   // 0 entries = no location (optimized out)
    u32 origin;                 // var of DW_AT_abstract_origin / DW_AT_specification
    u8 kind, flags;
};

enum DwLocKind : u8 {
    DWL_NONE,                   // empty expression: optimized out in this range
    DWL_ADDR,                   // in memory at `value` (DW_OP_addr / addrx)
    DWL_REG,                    // in register `reg` (DWARF register number)
    DWL_BREG,                   // in memory at reg + value
    DWL_FBREG,                  // in memory at frame base + value
    DWL_CFA,                    // the CFA itself (frame bases)
    DWL_TLS,                    // thread-local, offset `value`
    DWL_IMPLICIT,               // no storage, constant `value` (DW_OP_const* / lit* + stack_value)
    DWL_WASM_LOCAL,             // DW_OP_WASM_location: reg = kind (0 local, 1/3 global, 2 stack), value = index, offset = plus_uconst
    DWL_EXPR,                   // anything else: raw expression in expr_sec at expr_off / expr_len
};

struct DwLoc {
    u64 lo, hi;                 // pc range this entry applies to; [0, ~0) = everywhere
    i64 value;
    i64 offset;                 // DWL_WASM_LOCAL: trailing DW_OP_plus_uconst offset (0 if none)
    u32 expr_off, expr_len;     // raw expression bytes (always set)
    u16 reg;                    // DWARF register (up to 287+ for ARM32 D0..D31, or wasm kind 0..3)
    u8 kind, expr_sec;          // DwLocKind, DwSec of the expression bytes
    u8 pieces;                  // DW_OP_piece count (> 0 means kind describes only the first piece)
};

struct DwBlock {
    u64 low, high;
    u32 func, parent;           // parent lexical block, DW_NONE
    u32 first_range, range_count;
};

enum DwTypeKind : u8 {
    DWT_BASE, DWT_POINTER, DWT_REFERENCE, DWT_RVALUE_REF, DWT_CONST, DWT_VOLATILE, DWT_RESTRICT, DWT_ATOMIC,
    DWT_TYPEDEF, DWT_STRUCT, DWT_CLASS, DWT_UNION, DWT_ENUM, DWT_ARRAY, DWT_FUNCTION, DWT_PTR_TO_MEMBER,
    DWT_UNSPECIFIED,            // DW_TAG_unspecified_type (void, decltype(nullptr))
    DWT_SUBRANGE,               // free-standing subrange type
    DWT_COUNT
};

enum DwTypeFlags : u16 {
    DWTF_DECLARATION = 1,       // incomplete (forward declared)
    DWTF_VARARGS = 2,           // function type with "..."
    DWTF_PROTOTYPED = 4,
    DWTF_ENUM_CLASS = 8,
    DWTF_SIZE_KNOWN = 16,
};

struct DwType {
    u64 die;
    u64 size;                   // bytes (arrays: computed from the dims when not given)
    u32 name;
    u32 target;                 // pointee / aliased / element / return / underlying type, DW_NONE = void;
                                // declarations (DWTF_DECLARATION) with DW_AT_signature: the definition
    u32 first, count;           // STRUCT/CLASS/UNION: members, ENUM: enumerators, FUNCTION: type_params,
                                // ARRAY: dims
    u32 containing;             // PTR_TO_MEMBER: the class type
    u32 cu, decl_file, decl_line;
    u16 flags;                  // DwTypeFlags
    u8 kind;                    // DwTypeKind
    u8 encoding;                // DW_ATE_* (base types, enums with DW_AT_encoding)
};

enum DwMemberFlags : u8 { DWM_BASE = 1 /* DW_TAG_inheritance */, DWM_STATIC = 2, DWM_VIRTUAL_BASE = 4,
                          DWM_ARTIFICIAL = 8 };

struct DwMember {
    u64 bit_offset;             // from the start of the containing type, in bits
    u32 owner;                  // containing type id
    u32 name, type;
    u32 bit_size;               // > 0: bitfield width
    u8 flags, access;           // DwMemberFlags, DW_ACCESS_* (0 = default)
};

struct DwEnumerator { i64 value; u32 owner, name; };
struct DwDim { i64 lower; u64 count; u32 owner, index_type; };       // count ~0: unknown / flexible

struct DwFile {
    u32 path;                   // joined with the directory and the unit's comp_dir when relative
    u32 cu;
};

enum DwLineFlags : u8 { DWLN_STMT = 1, DWLN_END_SEQ = 2, DWLN_BASIC_BLOCK = 4, DWLN_PROLOGUE_END = 8,
                        DWLN_EPILOGUE_BEGIN = 16 };

struct DwLine {
    u64 addr;
    u32 file;                   // file id (DW_NONE if the index was out of range)
    u32 line;
    u16 column;
    u8 flags;                   // DwLineFlags
    u8 discriminator;           // low 8 bits
};

struct DwGlobal {
    u64 addr;                   // DWL_ADDR address (linear offset on Wasm, VA elsewhere)
    u32 var;                    // index into Dwarf::vars
    u32 name;                   // string pool offset
    u32 type;                   // index into Dwarf::types, DW_NONE
};

struct DwarfStats {
    u32 units, dies, bad_units;
    f64 parse_ms;
};

struct Dwarf {
    Arena arena;
    const DwarfSections* secs;  // input; needed afterwards only to decode raw expressions (DwLoc.expr_*)
    char* strs; u32 strs_size;  // string pool, offset 0 = ""
    DwCu* cus; u32 cu_count;
    DwFunc* funcs; u32 func_count;
    DwVar* vars; u32 var_count;
    DwLoc* locs; u32 loc_count;
    DwBlock* blocks; u32 block_count;
    DwRange* ranges; u32 range_count;
    DwType* types; u32 type_count;
    DwMember* members; u32 member_count;
    DwEnumerator* enumerators; u32 enumerator_count;
    u32* type_params; u32 type_param_count;
    DwDim* dims; u32 dim_count;
    DwFile* files; u32 file_count;
    DwLine* lines; u32 line_count;          // sequences sorted by start address, rows in program order
    u32* funcs_by_addr; u32 funcs_by_addr_count;    // top-level funcs with pc, sorted by low
    DwGlobal* globals; u32 global_count;            // file-scope / static DW_TAG_variable with DWL_ADDR, sorted by addr
    DwarfStats stats;
    char warnings[512];
};

// Parses everything; false only when there is no .debug_info / .debug_line at all or memory runs out. Malformed
// units are skipped with a warning. Free with dwarf_free.
// Split DWARF: pass the sections of the .dwo files (`dwo` set; names from DwCu.dwo_name + comp_dir, so a
// caller opens once, loads the named files and opens again). Each split unit is matched to its skeleton by
// dwo_id and uses the skeleton's addresses (.debug_addr), base address and line table. .dwp packages: not yet.
bool dwarf_open(Dwarf* d, const DwarfSections* secs, const DwarfSections* const* dwos = nullptr, u32 dwo_count = 0);
void dwarf_free(Dwarf* d);

inline const char* dwarf_str(const Dwarf* d, u32 off) { return off < d->strs_size ? d->strs + off : ""; }

// Line row covering addr (greatest row address <= addr inside a sequence), false if none.
bool dwarf_line_at(const Dwarf* d, u64 addr, DwLine* out);
// Innermost-but-not-inlined function containing addr (top-level subprogram), DW_NONE if none.
u32 dwarf_func_at(const Dwarf* d, u64 addr);
// Function / type / var id of a DIE key, DW_NONE if the DIE did not produce one.
u32 dwarf_func_by_die(const Dwarf* d, u64 die);
u32 dwarf_type_by_die(const Dwarf* d, u64 die);
// A struct / class / union / enum declaration completed through a type signature -> its definition; else `t`.
u32 dwarf_type_complete(const Dwarf* d, u32 t);

const char* dwarf_type_kind_name(u8 kind);
// Formats a type as C-like text ("const char *", "struct node", "int [3][4]") into buf; returns buf.
const char* dwarf_type_name(const Dwarf* d, u32 type, char* buf, u32 cap);
// Maps a DWARF register number to the shared PIR AbiReg numbering (arch/abi.h), or AR_NONE (0xFF).
u8 dwarf_reg_abi(Arch arch, u16 dw_reg);
// DWARF debug-info variables (parameters first, in declaration order) of `func`.
u32 dwarf_debug_vars(const Program* p, Rva func, DebugVar* out, u32 cap);
