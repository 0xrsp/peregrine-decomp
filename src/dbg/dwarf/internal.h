#pragma once
// Shared state of the DWARF builder (dwarf_info.cpp, dwarf_line.cpp, dwarf_loc.cpp). Not a public header.
#include "dbg/dwarf/dwarf.h"
#include "dbg/dwarf/cursor.h"
#include "core/vec.h"

// Attribute value classes after reading a form.
enum AttrCls : u8 {
    AC_NONE, AC_CONST, AC_SCONST, AC_ADDR, AC_ADDRX, AC_REF, AC_SIG, AC_STR_INLINE, AC_STRP, AC_LINE_STRP, AC_STRX,
    AC_SECOFF, AC_BLOCK, AC_EXPRLOC, AC_FLAG, AC_LOCLISTX, AC_RNGLISTX, AC_DATA16, AC_UNSUPPORTED,
};

struct Attr {
    const u8* ptr;              // blocks / exprloc / inline strings / data16
    u64 u;                      // constants, offsets, indexes, addresses, DIE keys, signatures
    u64 len;
    u16 at, form;
    u8 cls;
};

struct AttrSpec { i64 implicit; u16 at, form; };
struct Abbrev { u32 code; u16 tag; u8 children; u16 spec_count; u32 first_spec; };
struct AbbrevSet { const DwarfSections* secs; u64 offset; u32 first, count; bool dense; };

// One unit being walked.
struct Unit {
    const DwarfSections* secs;          // where its DIEs / strings / lists live
    const DwarfSections* addr_secs;     // .debug_addr source (the skeleton's file for split units)
    const u8* base;                     // section data (DWS_INFO or DWS_TYPES)
    u64 sec_size;
    u64 key_base;                       // added to section offsets to form DIE keys
    u64 off, end;                       // unit header offset, end offset (section offsets)
    u64 abbrev_off;
    u64 str_offsets_base, addr_base, rnglists_base, loclists_base, ranges_base;
    u64 low_pc;
    u64 type_sig, type_off, dwo_id;
    u32 cu;                             // DwCu id
    u32 first_file, file_count;
    u32 abbrevs;                        // AbbrevSet index
    u16 version;
    u8 sec;                             // DWS_INFO / DWS_TYPES
    u8 unit_type, addr_size, offset_size;
    bool split;                         // unit from a .dwo
    bool files_zero_based;              // v5 line tables: file 0 is the primary file
    bool has_str_base, has_addr_base, has_rng_base, has_loc_base;
};

enum FixKind : u8 {
    FIX_TYPE_TARGET, FIX_TYPE_CONTAINING, FIX_MEMBER_TYPE, FIX_PARAM_TYPE, FIX_DIM_INDEX,
    FIX_FUNC_TYPE, FIX_FUNC_ORIGIN, FIX_VAR_TYPE, FIX_VAR_ORIGIN,
};

struct Fixup {
    u64 key;                            // DIE key, or a type signature when `sig`
    u32 rec;
    u8 kind;
    bool sig;
};

struct KeyId { u64 key; u32 id; };
struct SigKey { u64 sig; u64 key; };
struct OldBitOff { u32 member; u32 byte_size; u64 bit_offset; };     // DWARF 2/3 DW_AT_bit_offset fix-up
struct LineCache { u64 offset; u32 first_file, file_count; const DwarfSections* secs; bool zero_based; };
struct Seq { u64 start; u32 first, count; };

struct StrMap { u64* keys; u32* vals; u32 cap, count; };

struct DwBuild {
    Dwarf* d;
    Vec<char> strs;
    StrMap strmap;
    Vec<DwCu> cus;
    Vec<DwFunc> funcs;
    Vec<DwVar> vars;
    Vec<DwLoc> locs;
    Vec<DwBlock> blocks;
    Vec<DwRange> ranges;
    Vec<DwType> types;
    Vec<DwMember> members;
    Vec<DwEnumerator> enums;
    Vec<u32> params;
    Vec<u32> param_owner;
    Vec<DwDim> dims;
    Vec<DwFile> files;
    Vec<DwLine> lines;
    Vec<Seq> seqs;
    Vec<KeyId> type_keys, func_keys, var_keys, member_keys;
    Vec<Fixup> fixups;
    Vec<SigKey> sigs;
    Vec<OldBitOff> old_bitoffs;
    Vec<LineCache> line_cache;
    Vec<Abbrev> abbrevs;
    Vec<AttrSpec> specs;
    Vec<AbbrevSet> abbrev_sets;
    const DwarfSections* main_secs;
    u64 dies;
    u32 dwo_index;
    bool oom;
};

void dw_warn(Dwarf* d, const char* fmt, ...);
// Builder hash map: keys are (kind << 56 | (dwo_index & 0x3FFF) << 42 | (section offset & 0x3FFFFFFFFFF)).
constexpr u64 DW_MAP_ABBREV = 0xFEull << 56, DW_MAP_LINE = 0xFDull << 56;
inline u64 dw_map_key(u64 kind_bits, u32 dwo, u64 off) {
    return kind_bits | ((u64)(dwo & 0x3FFFu) << 42) | (off & 0x3FFFFFFFFFFull);
}
bool dw_map_get(DwBuild* b, u64 key, u32* val);
void dw_map_put(DwBuild* b, u64 key, u32 val);
u32 dw_intern(DwBuild* b, const char* s, u32 len);                       // copies into the pool
u32 dw_intern_sec(DwBuild* b, u8 sec, const DwarfSections* secs, u64 off);   // NUL-terminated string in a section

// Reads one address from .debug_addr (index relative to the unit's addr_base). False if out of range.
bool dw_addrx(const Unit* u, u64 index, u64* out);
// Resolves a string attribute to a pool offset (0 when absent / unreadable).
u32 dw_attr_str(DwBuild* b, const Unit* u, const Attr* a);

// dwarf_loc.cpp: ranges, location lists, expressions.
bool dw_read_ranges(DwBuild* b, const Unit* u, const Attr* a, u32* first, u32* count, u64* lo, u64* hi);
void dw_read_location(DwBuild* b, const Unit* u, const Attr* a, u32* first, u32* count);
void dw_decode_expr(const Unit* u, const u8* p, u64 len, DwLoc* out);

// dwarf_line.cpp: parses the line program at `offset` once (cached), sets the unit's file range.
void dw_line_table(DwBuild* b, Unit* u, u64 offset, u32 comp_dir);   // comp_dir: pool offset
void dw_lines_finish(DwBuild* b);
