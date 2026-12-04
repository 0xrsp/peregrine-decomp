#pragma once
// PDB reader (DESIGN.md §6.11): MSF container, PDB info stream, DBI (modules, section contributions, section map,
// optional debug headers incl. section headers + OMAP), publics + globals, per-module CodeView symbols (procedures,
// frames, locals with def-ranges, blocks, inline sites, thunks, labels, data, UDTs, constants), C13 line info and the
// TPI / IPI type records. Everything is parsed eagerly into flat tables (ids = indices) living in the Pdb's arena.
//
// Strings (`const char*`) point into stream bytes or the arena and stay valid until pdb_close. Addresses are RVAs of
// the image the PDB belongs to (section:offset converted through the PDB's own section headers and, for reordered
// system binaries, the OMAP table); RVA_NONE when a record's address can't be converted.
#include "core/arena.h"
#include "core/file.h"
#include "dbg/pdb/msf.h"
#include "fmt/image.h"

constexpr u32 PDB_NONE = 0xFFFFFFFFu;

// ---- CodeView constants used in the tables ------------------------------------------------------------------

enum PdbSymKind : u16 {            // CodeView symbol record kinds (S_*), the ones the reader understands
    S_END = 0x0006, S_FRAMEPROC = 0x1012, S_OBJNAME = 0x1101, S_THUNK32 = 0x1102, S_BLOCK32 = 0x1103,
    S_WITH32 = 0x1104, S_LABEL32 = 0x1105, S_REGISTER = 0x1106, S_CONSTANT = 0x1107, S_UDT = 0x1108,
    S_BPREL32 = 0x110B, S_LDATA32 = 0x110C, S_GDATA32 = 0x110D, S_PUB32 = 0x110E, S_LPROC32 = 0x110F,
    S_GPROC32 = 0x1110, S_REGREL32 = 0x1111, S_LTHREAD32 = 0x1112, S_GTHREAD32 = 0x1113, S_COMPILE2 = 0x1116,
    S_UNAMESPACE = 0x1124, S_PROCREF = 0x1125, S_DATAREF = 0x1126, S_LPROCREF = 0x1127, S_GMANPROC = 0x112A,
    S_LMANPROC = 0x112B, S_TRAMPOLINE = 0x112C, S_SEPCODE = 0x1132, S_SECTION = 0x1136, S_COFFGROUP = 0x1137,
    S_EXPORT = 0x1138, S_COMPILE3 = 0x113C, S_LOCAL = 0x113E, S_DEFRANGE = 0x113F, S_DEFRANGE_SUBFIELD = 0x1140,
    S_DEFRANGE_REGISTER = 0x1141, S_DEFRANGE_FRAMEPOINTER_REL = 0x1142, S_DEFRANGE_SUBFIELD_REGISTER = 0x1143,
    S_DEFRANGE_FRAMEPOINTER_REL_FULL_SCOPE = 0x1144, S_DEFRANGE_REGISTER_REL = 0x1145, S_LPROC32_ID = 0x1146,
    S_GPROC32_ID = 0x1147, S_INLINESITE = 0x114D, S_INLINESITE_END = 0x114E, S_PROC_ID_END = 0x114F,
    S_FILESTATIC = 0x1153, S_LPROC32_DPC = 0x1155, S_LPROC32_DPC_ID = 0x1156, S_INLINESITE2 = 0x115D,
    S_REGREL32_INDIR = 0x1171, S_DEFRANGE_REGISTER_REL_INDIR = 0x1177, S_DEFRANGE_CONSTVAL_ON_ENTRY = 0x117F,
    S_DEFRANGE_GLOBALSYM_ON_ENTRY = 0x1180,
};

enum PdbProcFlags : u8 {           // CV_PROCFLAGS (PdbProc.flags)
    PROC_NOFPO = 0x01, PROC_INTERRUPT = 0x02, PROC_FAR_RET = 0x04, PROC_NEVER_RETURNS = 0x08,
    PROC_NOT_REACHED = 0x10, PROC_CUSTOM_CALL = 0x20, PROC_NO_INLINE = 0x40, PROC_OPT_DEBUG = 0x80,
};

enum PdbPublicFlags : u32 { PUB_CODE = 1, PUB_FUNCTION = 2, PUB_MANAGED = 4, PUB_MSIL = 8 };

enum PdbLocalFlags : u16 {         // CV_LVARFLAGS (S_LOCAL)
    LOCAL_PARAM = 0x01, LOCAL_ADDR_TAKEN = 0x02, LOCAL_COMPILER_GEN = 0x04, LOCAL_AGGREGATE = 0x08,
    LOCAL_AGGREGATED = 0x10, LOCAL_ALIASED = 0x20, LOCAL_ALIAS = 0x40, LOCAL_RETVAL = 0x80,
    LOCAL_OPTIMIZED_OUT = 0x100, LOCAL_ENREG_GLOBAL = 0x200, LOCAL_ENREG_STATIC = 0x400,
};

enum PdbLocalKind : u8 {
    PLOC_REGREL,                   // S_REGREL32: [reg + offset] for the whole procedure
    PLOC_BPREL,                    // S_BPREL32: [frame pointer + offset]
    PLOC_REGISTER,                 // S_REGISTER: lives in `reg`
    PLOC_LOCAL,                    // S_LOCAL: location given by its def-ranges
    PLOC_FILESTATIC,               // S_FILESTATIC: file-scope static used by the procedure (def-ranges as S_LOCAL)
    PLOC_REGREL_INDIR,             // S_REGREL32_INDIR: [[reg + offset] + indir_offset]
};

// ---- tables ------------------------------------------------------------------------------------------------

struct PdbSection {                // from the section header stream (DBI optional debug header)
    Rva rva; u32 vsize;
    u32 characteristics;           // IMAGE_SCN_*
    char name[9];
};

struct PdbContrib {                // DBI section contribution: which module's object produced [rva, rva+size)
    Rva rva; u32 size;
    u32 characteristics;
    u16 module;
    u16 section;                   // 1-based
};

struct PdbSecMap {                 // DBI section map entry (raw)
    u16 flags, ovl, group, frame, sec_name, class_name;
    u32 offset, length;
};

struct PdbModule {
    const char* name;              // module name (object path, "* Linker *", import library member)
    const char* obj_name;          // object or library file
    u16 sym_stream;                // 0xFFFF: no symbols
    u16 flags;
    u32 sym_bytes, c11_bytes, c13_bytes;
    Rva rva; u32 size;             // first section contribution from the module header (RVA_NONE if none)
    u32 first_src, src_count;      // Pdb.src_files (DBI file info substream)
    u32 first_proc, proc_count;    // slices of the per-module tables (records are appended in module order)
    u32 first_data, data_count;
    u32 first_thunk, thunk_count;
    u32 first_udt, udt_count;
    u32 first_const, const_count;
    u32 first_chk, chk_count;      // Pdb.chks: this module's file checksum offsets -> global file ids
    u32 first_inlinee, inlinee_count;  // Pdb.inlinees (DEBUG_S_INLINEELINES)
    const char* compiler;          // S_COMPILE3 / S_COMPILE2 version string, or null
    u16 cpu;                       // CV_CPU_TYPE from S_COMPILE*
    u8 language;                   // CV_CFL_LANG from S_COMPILE*
};

struct PdbPublic {                 // S_PUB32 from the publics stream, sorted by rva
    Rva rva;
    u32 flags;                     // PdbPublicFlags
    const char* name;              // decorated
};

struct PdbProc {                   // S_GPROC32 / S_LPROC32 (+ _ID, _DPC) in a module stream
    Rva rva; u32 size;
    const char* name;              // undecorated (qualified for C++: "Class::method")
    u32 type;                      // TPI function type (S_*PROC32) or IPI LF_FUNC_ID / LF_MFUNC_ID (S_*PROC32_ID)
    u32 module;
    u16 kind;                      // PdbSymKind
    u8 flags;                      // PdbProcFlags
    u8 global;                     // S_GPROC32*: external linkage
    u32 debug_start, debug_end;    // offsets of the prologue end / epilogue start (from rva)
    // S_FRAMEPROC (all 0 without one)
    u32 frame_size, frame_pad, frame_pad_offset, frame_saved_regs;
    u32 frame_flags;               // FRAMEPROCSYM flags: bits 14-15 local base pointer, 16-17 param base pointer
                                   // (0 none, 1 SP, 2 FP, 3 x64 R13 / x86 EBX)
    u32 first_local, local_count;  // Pdb.locals (params first, in record order)
    u32 first_block, block_count;  // Pdb.blocks
    u32 first_inline, inline_count;    // Pdb.inlines
    u32 first_label, label_count;  // Pdb.labels
};

struct PdbLocal {
    const char* name;
    u32 type;                      // TPI type index
    u32 proc;                      // owning procedure
    u32 block;                     // innermost S_BLOCK32, PDB_NONE = procedure scope
    u32 inline_site;               // innermost inline site, PDB_NONE = not inside an inlined call
    i32 offset;                    // REGREL / BPREL / REGREL_INDIR
    i32 indir_offset;              // REGREL_INDIR: offset added after loading the pointer
    u16 reg;                       // CV register id (REGREL / REGISTER)
    u16 flags;                     // PdbLocalFlags (S_LOCAL; REGREL / BPREL: 0)
    u8 kind;                       // PdbLocalKind
    u32 first_range, range_count;  // Pdb.ranges (PLOC_LOCAL)
};

struct PdbDefRange {               // S_DEFRANGE_*: where an S_LOCAL lives over a code range
    u16 kind;                      // PdbSymKind (S_DEFRANGE_REGISTER, _FRAMEPOINTER_REL, ...)
    u16 reg;                       // REGISTER / SUBFIELD_REGISTER: the register; REGISTER_REL: the base register
    i32 offset;                    // FRAMEPOINTER_REL(_FULL_SCOPE) / REGISTER_REL: offset from the frame / base register
    u16 parent_offset;             // SUBFIELD_REGISTER / REGISTER_REL: offset of this piece inside the variable
    i32 indir_offset;              // REGISTER_REL_INDIR: offset added after loading [reg + offset]
    u16 attr;                      // REGISTER: 1 = may have no name; REGISTER_REL: bit 0 = spilled UDT member
    Rva rva; u32 size;             // live range; FULL_SCOPE: rva = RVA_NONE, size = 0
    u32 first_gap, gap_count;      // Pdb.gaps: holes inside [rva, rva + size)
};

struct PdbGap { u16 offset, size; };   // relative to PdbDefRange.rva

struct PdbBlock {                  // S_BLOCK32 lexical scope
    Rva rva; u32 size;
    const char* name;
    u32 proc;
    u32 parent;                    // enclosing block, PDB_NONE = procedure
};

struct PdbInline {                 // S_INLINESITE: a call inlined into `proc`
    u32 proc;
    u32 parent;                    // enclosing inline site, PDB_NONE = directly in the procedure
    u32 inlinee;                   // IPI id (LF_FUNC_ID / LF_MFUNC_ID) of the inlined function
    u32 module;
    const u8* annotations;         // binary annotations (decoded by pdb_inline_lines)
    u32 annotation_bytes;
};

struct PdbThunk {                  // S_THUNK32 (incremental-link / adjustor thunks)
    Rva rva; u32 size;
    const char* name;
    u32 module;
    u8 ord;                        // THUNK_ORDINAL: 0 notype, 1 adjustor, 2 vcall, 3 pcode, 4 load, 5 trampoline
};

struct PdbLabel { Rva rva; const char* name; u32 proc; u8 flags; };     // S_LABEL32 inside a procedure

struct PdbData {                   // S_GDATA32 / S_LDATA32 / S_GTHREAD32 / S_LTHREAD32
    Rva rva;                       // thread-local: offset in the TLS block, not an RVA (rva = section-relative)
    u32 type;
    const char* name;
    u32 module;                    // PDB_NONE = from the globals stream
    u16 kind;
};

struct PdbUdt { const char* name; u32 type; u32 module; };       // S_UDT (typedef / tag name)
struct PdbConst { const char* name; u32 type; u64 value; u32 module; };   // S_CONSTANT (value: the bit pattern)

struct PdbFile {                   // source file (C13 file checksums, unique by /names offset)
    const char* name;
    u8 checksum_kind;              // 0 none, 1 MD5, 2 SHA1, 3 SHA256
    u8 checksum_bytes;
    u8 checksum[32];
};

struct PdbChk { u32 offset; u32 file; };                 // module checksum offset -> PdbFile id (sorted by offset)
struct PdbInlinee { u32 inlinee; u32 file; u32 line; };  // DEBUG_S_INLINEELINES: where an inlinee's source starts

struct PdbLine {                   // C13 line entry, sorted by rva
    Rva rva; u32 size;             // code bytes up to the next entry of the same block
    u32 line;                      // bits 0-23 start line, bit 31 statement; 0xFEEFEE always / 0xF00F00 never step into
    u32 file;                      // PdbFile id
};

struct PdbNamedStream { const char* name; u32 stream; };
struct PdbOmap { u32 from, to; };

// ---- types (TPI / IPI) ---------------------------------------------------------------------------------------

enum PdbLeaf : u16 {
    LF_VTSHAPE = 0x000A, LF_LABEL = 0x000E, LF_ENDPRECOMP = 0x0014,
    LF_MODIFIER = 0x1001, LF_POINTER = 0x1002, LF_PROCEDURE = 0x1008, LF_MFUNCTION = 0x1009,
    LF_ARGLIST = 0x1201, LF_FIELDLIST = 0x1203, LF_BITFIELD = 0x1205, LF_METHODLIST = 0x1206,
    LF_BCLASS = 0x1400, LF_VBCLASS = 0x1401, LF_IVBCLASS = 0x1402, LF_INDEX = 0x1404, LF_VFUNCTAB = 0x1409,
    LF_ENUMERATE = 0x1502, LF_ARRAY = 0x1503, LF_CLASS = 0x1504, LF_STRUCTURE = 0x1505, LF_UNION = 0x1506,
    LF_ENUM = 0x1507, LF_PRECOMP = 0x1509, LF_FRIENDFCN = 0x150C, LF_MEMBER = 0x150D, LF_STMEMBER = 0x150E,
    LF_METHOD = 0x150F, LF_NESTTYPE = 0x1510, LF_ONEMETHOD = 0x1511, LF_NESTTYPEEX = 0x1512,
    LF_TYPESERVER2 = 0x1515, LF_INTERFACE = 0x1519, LF_BINTERFACE = 0x151A, LF_VFTABLE = 0x151D,
    LF_FUNC_ID = 0x1601, LF_MFUNC_ID = 0x1602, LF_BUILDINFO = 0x1603, LF_SUBSTR_LIST = 0x1604,
    LF_STRING_ID = 0x1605, LF_UDT_SRC_LINE = 0x1606, LF_UDT_MOD_SRC_LINE = 0x1607,
};

enum PdbTypeProps : u16 {          // CV_prop_t (PdbType.props of UDTs / enums)
    PROP_PACKED = 0x1, PROP_CTOR = 0x2, PROP_OVLOPS = 0x4, PROP_NESTED = 0x8, PROP_CNESTED = 0x10,
    PROP_OPASSIGN = 0x20, PROP_OPCAST = 0x40, PROP_FWDREF = 0x80, PROP_SCOPED = 0x100,
    PROP_HAS_UNIQUE_NAME = 0x200, PROP_SEALED = 0x400, PROP_INTRINSIC = 0x2000,
};

// One record per type index. Field meaning per leaf (unused fields are 0; type indices < 0x1000 are simple types):
//   LF_MODIFIER   ref = modified type; props = CV_modifier_t (1 const, 2 volatile, 4 unaligned)
//   LF_POINTER    ref = pointee; attr = CV_ptrattr (bits 0-4 kind: 0x0A near32 / 0x0C 64-bit, 5-7 mode: 0 pointer,
//                 1 lvalue ref, 2 member data, 3 member function, 4 rvalue ref, bit 10 const, 9 volatile,
//                 13-18 size); size = pointer bytes; ref2 = class of a member pointer
//   LF_PROCEDURE  ref = return type; ref3 = LF_ARGLIST; count = parameter count; attr = call conv | funcattr << 8
//   LF_MFUNCTION  as LF_PROCEDURE + ref2 = class type, this_type, this_adjust
//   LF_ARGLIST / LF_SUBSTR_LIST / LF_BUILDINFO   refs[first .. first+count) in the table's `refs`
//   LF_ARRAY      ref = element type; ref2 = index type; size = total bytes; name
//   LF_CLASS / LF_STRUCTURE / LF_INTERFACE / LF_UNION   ref = LF_FIELDLIST (0 for forward refs); ref2 = derivation
//                 list; ref3 = LF_VTSHAPE; count = member count; size; name / unique_name; props = PdbTypeProps;
//                 def = the full definition for forward references (else the type itself)
//   LF_ENUM       ref = LF_FIELDLIST; ref2 = underlying type; count; name / unique_name; props; def
//   LF_FIELDLIST  members[first .. first+count) (an LF_INDEX member continues in another field list)
//   LF_METHODLIST members[first .. first+count) (leaf LF_ONEMETHOD-shaped entries)
//   LF_BITFIELD   ref = base type; attr = bit position | bit length << 8
//   LF_VTSHAPE    count = slots; first = offset of the 4-bit descriptors in the record (re-decode on demand)
//   LF_VFTABLE    ref = complete class; ref2 = overridden vftable; size = vfptr offset; name = first name
//   LF_LABEL      attr = mode
//   LF_FUNC_ID    ref = function type (TPI); ref2 = scope (IPI string id or 0); name
//   LF_MFUNC_ID   ref = function type (TPI); ref2 = parent class (TPI); name
//   LF_STRING_ID  ref = substring list (IPI) or 0; name = the string
//   LF_UDT_SRC_LINE      ref = UDT (TPI); ref2 = source file (IPI LF_STRING_ID); attr = line
//   LF_UDT_MOD_SRC_LINE  ref = UDT (TPI); ref2 = source file (/names offset); attr = line; count = module
struct PdbType {
    u16 leaf;                      // PdbLeaf; 0 = unknown / malformed record
    u16 props;
    u32 attr;
    u32 ref, ref2, ref3;
    u32 count;
    u32 first;
    u32 def;
    u32 this_type;
    i32 this_adjust;
    u64 size;
    const char* name;
    const char* unique_name;
};

enum PdbMemberAttr : u16 {         // CV_fldattr_t (PdbMember.attr)
    MATTR_ACCESS = 0x3,            // 1 private, 2 protected, 3 public
    MATTR_MPROP = 0x1C,            // >> 2: 0 vanilla, 1 virtual, 2 static, 3 friend, 4 intro virtual, 5 pure virtual,
                                   // 6 pure intro virtual
    MATTR_PSEUDO = 0x20, MATTR_NOINHERIT = 0x40, MATTR_NOCONSTRUCT = 0x80, MATTR_COMPGENX = 0x100,
    MATTR_SEALED = 0x200,
};

// Field-list entry. Field meaning per leaf:
//   LF_MEMBER     type; value = byte offset; name          LF_STMEMBER  type; name
//   LF_ENUMERATE  value = enumerator (bit pattern, sign-extended from its numeric leaf); name
//   LF_BCLASS     type = base class; value = offset        LF_VBCLASS / LF_IVBCLASS  type = base; type2 = vbptr
//                 type; value = vbptr offset; value2 = vbtable index
//   LF_VFUNCTAB   type = vfptr type                        LF_NESTTYPE  type; name
//   LF_ONEMETHOD  type = LF_MFUNCTION; value = vtable offset (introducing virtuals); name
//   LF_METHOD     type = LF_METHODLIST; value = overload count; name
//   LF_INDEX      type = continuation LF_FIELDLIST
struct PdbMember {
    u16 leaf;
    u16 attr;                      // PdbMemberAttr
    u32 type, type2;
    u64 value, value2;
    const char* name;
};

struct PdbTypeTable {
    u32 begin, end;                // type indices [begin, end)
    PdbType* types;                // types[ti - begin]
    PdbMember* members; u32 member_count;
    u32* refs; u32 ref_count;
    const u8* data; u32 data_size; // raw records
    u32* offsets;                  // offset of each record in `data` (re-decoding, dumps)
    u16 hash_stream, hash_aux_stream;
};

// ---- the PDB -----------------------------------------------------------------------------------------------

enum PdbLoadFlags : u32 { PDB_LOAD_MODULES = 1, PDB_LOAD_TYPES = 2, PDB_LOAD_ALL = 3 };

struct PdbStats {
    f64 ms_msf, ms_dbi, ms_publics, ms_modules, ms_types, ms_total;
    u32 symbol_records;            // module symbol records walked
    u32 unknown_symbols;           // records of kinds the reader skips
    u32 unknown_leaves;            // type records the reader doesn't decode
    u32 procrefs;                  // S_PROCREF / S_LPROCREF in the globals stream
};

struct Pdb {
    Arena arena;
    MappedFile file;               // when opened from a path
    Msf msf;
    char path[1024];

    // PDB info stream
    u32 version, signature, age;
    u8 guid[16];
    PdbNamedStream* named; u32 named_count;
    bool has_ipi;
    // DBI
    u32 dbi_age;
    u16 machine;                   // IMAGE_FILE_MACHINE_*
    u16 dbi_flags;
    PdbModule* modules; u32 module_count;
    PdbContrib* contribs; u32 contrib_count;      // sorted by rva
    PdbSecMap* secmap; u32 secmap_count;
    PdbSection* sections; u32 section_count;      // the image's section headers (original ones when OMAP is used)
    PdbOmap* omap; u32 omap_count;                // OMAP from source (pre-reordering) to image RVAs, sorted
    const char** src_files; u32 src_file_count;   // DBI file info substream, per module slices
    u16 dbg_streams[11];           // optional debug header stream indices (0xFFFF = none)
    // /names string table
    const char* names; u32 names_size;
    // publics / globals
    PdbPublic* publics; u32 public_count;          // sorted by rva (absolute section-0 publics last, rva = RVA_NONE)
    PdbData* data; u32 data_count;                 // module data first (module order), then globals-stream data
    PdbUdt* udts; u32 udt_count;
    PdbConst* consts; u32 const_count;
    // module symbols
    PdbProc* procs; u32 proc_count;                // module order; see procs_by_rva
    u32* procs_by_rva;
    PdbLocal* locals; u32 local_count;
    PdbDefRange* ranges; u32 range_count;
    PdbGap* gaps; u32 gap_count;
    PdbBlock* blocks; u32 block_count;
    PdbInline* inlines; u32 inline_count;
    PdbThunk* thunks; u32 thunk_count;
    PdbLabel* labels; u32 label_count;
    // lines
    PdbFile* files; u32 file_count;
    PdbChk* chks; u32 chk_count;
    PdbInlinee* inlinees; u32 inlinee_count;
    PdbLine* lines; u32 line_count;                // sorted by rva
    // types
    PdbTypeTable tpi, ipi;

    PdbStats stats;
    char warnings[512];            // non-fatal problems ("; "-separated)
};

// Opens a PDB file / an in-memory PDB (`data` must outlive the Pdb). `flags` = PdbLoadFlags. False with a message
// when the file is not a usable PDB; malformed parts inside a valid container only add warnings.
bool pdb_open(Pdb* pdb, const wchar_t* path, u32 flags, char* err, u32 err_cap);
bool pdb_open_buffer(Pdb* pdb, const u8* data, u64 size, u32 flags, char* err, u32 err_cap);
void pdb_close(Pdb* pdb);

// Reads only the identity (info stream GUID + age, DBI age) of a PDB file: cheap check before a full open.
bool pdb_read_identity(const wchar_t* path, u8 guid[16], u32* age, u32* dbi_age);

// ---- lookups -----------------------------------------------------------------------------------------------

Rva pdb_rva(const Pdb* pdb, u32 section, u32 offset);          // section is 1-based; RVA_NONE if unknown
const char* pdb_name_string(const Pdb* pdb, u32 offset);        // /names string at offset, or ""
u32 pdb_proc_at(const Pdb* pdb, Rva rva);                      // procedure containing rva, or PDB_NONE
u32 pdb_public_at(const Pdb* pdb, Rva rva);                    // public exactly at rva, or PDB_NONE
u32 pdb_module_at(const Pdb* pdb, Rva rva);                    // module whose contribution covers rva, or PDB_NONE

struct PdbLineInfo {
    Rva rva;                       // start of the line's code range
    u32 size;
    u32 line;                      // source line number
    u32 file;                      // PdbFile id
    const char* file_name;
};
bool pdb_line_at(const Pdb* pdb, Rva rva, PdbLineInfo* out);   // source line covering rva

// Locals of a procedure: pdb->locals[*first .. *first + count) (parameters come first).
inline u32 pdb_proc_locals(const Pdb* pdb, u32 proc, u32* first) {
    *first = pdb->procs[proc].first_local;
    return pdb->procs[proc].local_count;
}

// Source lines of an inline site, decoded from its binary annotations: fills up to `cap` entries, returns the total.
u32 pdb_inline_lines(const Pdb* pdb, u32 site, PdbLineInfo* out, u32 cap);

// ---- frames and registers (pdb_regs.cpp, pdb_program.cpp) ---------------------------------------------------

Arch pdb_machine_arch(u16 machine);            // IMAGE_FILE_MACHINE_* -> Arch
const char* pdb_reg_name(Arch arch, u16 cv_reg);  // arch-aware: "x0"/"w0"/"r0"/"rcx"/"xmm1"/"vframe"; null when unknown
const char* pdb_reg_name(u16 cv_reg);          // x86/x64 default wrapper
u8 pdb_reg_abi(Arch arch, u16 cv_reg);         // arch-aware AbiReg (arch/abi.h) of the full register, 0xFF if none
u8 pdb_reg_abi(u16 cv_reg);                    // x86/x64 default wrapper
// Frame offset (DESIGN.md §6.6: from the stack pointer at entry, 0 = return-address slot) of [cv_reg + off] in
// procedure `proc`. Known for x64 RSP (after the prologue: S_FRAMEPROC frame + saved-register bytes), x86 EBP
// (standard frame) and x86 VFRAME (= the entry stack pointer); false otherwise (x64 RBP / R13 frames, x86 ESP).
bool pdb_frame_offset(const Pdb* pdb, u32 proc, u16 cv_reg, i32 off, i32* out);
// Same for S_DEFRANGE_FRAMEPOINTER_REL*, relative to the procedure's local (or, `param`, parameter) frame pointer
// from S_FRAMEPROC.
bool pdb_fp_frame_offset(const Pdb* pdb, u32 proc, bool param, i32 off, i32* out);
// Register that holds the procedure's local / parameter frame pointer (CV id: RSP / RBP / R13 or VFRAME / EBP / EBX),
// 0 when none.
u16 pdb_frame_reg(const Pdb* pdb, u32 proc, bool param);

// ---- types -------------------------------------------------------------------------------------------------

inline const PdbType* pdb_type(const PdbTypeTable* t, u32 ti) {
    return ti >= t->begin && ti < t->end && t->types ? &t->types[ti - t->begin] : nullptr;
}
u32 pdb_type_resolve(const Pdb* pdb, u32 ti);                   // forward reference -> definition (else ti)
u64 pdb_type_size(const Pdb* pdb, u32 ti);                      // bytes (simple types too), 0 if unknown
// C-like spelling of a TPI type ("int", "char const*", "struct Foo", "int[4]", "int (*)(int, char*)"); returns the
// length written (always NUL-terminated).
u32 pdb_type_name(const Pdb* pdb, u32 ti, char* buf, u32 cap);
const char* pdb_simple_type_name(u32 ti);                       // base name of a simple type (< 0x1000), or null
u32 pdb_simple_type_size(u32 ti, bool x64);

// Walks a field list including LF_INDEX continuations.
struct PdbMemberIter {
    const PdbTypeTable* t;
    u32 cur, end;
    u32 list;                      // field list being walked (continuations must have lower indices: no cycles)
};
void pdb_members_begin(PdbMemberIter* it, const PdbTypeTable* t, u32 fieldlist);
const PdbMember* pdb_members_next(PdbMemberIter* it);            // null at the end

// ---- finding the PDB of an image ---------------------------------------------------------------------------

struct DebugInfo;
// Looks for the PDB matching an image's RSDS record: next to the image, at the embedded path, then in the local
// directories of _NT_SYMBOL_PATH / _NT_ALT_SYMBOL_PATH (plain directories and symbol-store caches
// `<dir>/<name>/<GUID><AGE>/<name>`; srv* URLs are skipped, no downloads). Candidates must match GUID + age.
// Writes the path (UTF-16) and returns true when one matches. `image_path` is UTF-8 (may be null).
bool pdb_find(const DebugInfo* dbg, const char* image_path, wchar_t* out, u32 out_cap);
// Same search with an explicit symbol path string instead of the environment (tests).
bool pdb_find_in(const DebugInfo* dbg, const char* image_path, const char* symbol_path, wchar_t* out, u32 out_cap);
// "<GUID><AGE>" directory name of a symbol store ("3844DBB920174967BE7AA4A2C20430FA2").
void pdb_guid_age_string(const u8 guid[16], u32 age, char* out, u32 cap);
