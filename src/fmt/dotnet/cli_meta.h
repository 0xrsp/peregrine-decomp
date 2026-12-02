#pragma once
// ECMA-335 metadata reader (docs/MANAGED.md §3.2, partition II §24): metadata root, streams (#~ / #-, #Strings, #US,
// #Blob, #GUID, #Pdb), every table of the type system and of portable PDBs with heap-size flags and coded-index
// widths from the row counts, Ptr-table indirection of uncompressed (#-) metadata. Nothing is copied: cells are read
// from the row bytes on demand. Every offset / size comes from the file and is bounds-checked; malformed tables are
// dropped with a warning instead of failing the whole parse.
#include "core/types.h"

struct Image;

enum CliTable : u8 {
    CLT_MODULE = 0x00, CLT_TYPEREF = 0x01, CLT_TYPEDEF = 0x02, CLT_FIELDPTR = 0x03, CLT_FIELD = 0x04,
    CLT_METHODPTR = 0x05, CLT_METHODDEF = 0x06, CLT_PARAMPTR = 0x07, CLT_PARAM = 0x08, CLT_INTERFACEIMPL = 0x09,
    CLT_MEMBERREF = 0x0A, CLT_CONSTANT = 0x0B, CLT_CUSTOMATTRIBUTE = 0x0C, CLT_FIELDMARSHAL = 0x0D,
    CLT_DECLSECURITY = 0x0E, CLT_CLASSLAYOUT = 0x0F, CLT_FIELDLAYOUT = 0x10, CLT_STANDALONESIG = 0x11,
    CLT_EVENTMAP = 0x12, CLT_EVENTPTR = 0x13, CLT_EVENT = 0x14, CLT_PROPERTYMAP = 0x15, CLT_PROPERTYPTR = 0x16,
    CLT_PROPERTY = 0x17, CLT_METHODSEMANTICS = 0x18, CLT_METHODIMPL = 0x19, CLT_MODULEREF = 0x1A, CLT_TYPESPEC = 0x1B,
    CLT_IMPLMAP = 0x1C, CLT_FIELDRVA = 0x1D, CLT_ENCLOG = 0x1E, CLT_ENCMAP = 0x1F, CLT_ASSEMBLY = 0x20,
    CLT_ASSEMBLYPROCESSOR = 0x21, CLT_ASSEMBLYOS = 0x22, CLT_ASSEMBLYREF = 0x23, CLT_ASSEMBLYREFPROCESSOR = 0x24,
    CLT_ASSEMBLYREFOS = 0x25, CLT_FILE = 0x26, CLT_EXPORTEDTYPE = 0x27, CLT_MANIFESTRESOURCE = 0x28,
    CLT_NESTEDCLASS = 0x29, CLT_GENERICPARAM = 0x2A, CLT_METHODSPEC = 0x2B, CLT_GENERICPARAMCONSTRAINT = 0x2C,
    // portable PDB
    CLT_DOCUMENT = 0x30, CLT_METHODDEBUGINFO = 0x31, CLT_LOCALSCOPE = 0x32, CLT_LOCALVARIABLE = 0x33,
    CLT_LOCALCONSTANT = 0x34, CLT_IMPORTSCOPE = 0x35, CLT_STATEMACHINEMETHOD = 0x36, CLT_CUSTOMDEBUGINFO = 0x37,
    CLT_COUNT = 64
};

enum CliColKind : u8 { CK_U8, CK_U16, CK_U32, CK_STR, CK_GUID, CK_BLOB, CK_TAB /* arg = table */, CK_CODED /* arg = CliCoded */ };

enum CliCoded : u8 {
    CLC_TYPEDEFORREF, CLC_HASCONSTANT, CLC_HASCUSTOMATTRIBUTE, CLC_HASFIELDMARSHAL, CLC_HASDECLSECURITY, CLC_MEMBERREFPARENT,
    CLC_HASSEMANTICS, CLC_METHODDEFORREF, CLC_MEMBERFORWARDED, CLC_IMPLEMENTATION, CLC_CUSTOMATTRIBUTETYPE,
    CLC_RESOLUTIONSCOPE, CLC_TYPEORMETHODDEF, CLC_HASCUSTOMDEBUGINFO, CLC_COUNT
};

constexpr u32 CLI_MAX_COLS = 9;

struct CliColDesc {
    const char* name;
    u8 kind;                    // CliColKind
    u8 arg;                     // CK_TAB: table, CK_CODED: CliCoded
};

struct CliTableDesc {
    const char* name;           // "TypeDef"; null for unused table numbers
    u8 col_count;
    CliColDesc cols[CLI_MAX_COLS];
};
const CliTableDesc* cli_table_desc(u8 table);      // null for unknown / unused table numbers
const char* cli_table_name(u8 table);              // "TypeDef", or "Table0x3F"

struct CliHeap {
    const u8* p;
    u32 size;
};

struct CliTableInfo {
    u32 rows;
    u32 row_size;
    const u8* data;             // first row (null when rows = 0)
    u32 offset;                 // of the first row from the metadata root
    u8 col_off[CLI_MAX_COLS];
    u8 col_size[CLI_MAX_COLS];  // 1, 2 or 4
};

struct CliMeta {
    const u8* root; u32 root_size;      // metadata root ("BSJB")
    char version[64];                   // "v4.0.30319"
    u16 major, minor;
    CliHeap strings, us, blob, guid, tables, pdb;
    bool uncompressed;                  // #- tables (Ptr tables may exist)
    bool jtd;                           // #JTD: every index is 4 bytes (EnC minimal deltas)
    u8 heap_sizes;
    u8 tables_major, tables_minor;
    u64 valid, sorted;
    u32 ext_rows[CLT_COUNT];            // portable PDB: type-system row counts from #Pdb (index widths)
    CliTableInfo t[CLT_COUNT];
    // #Pdb stream (portable PDB)
    bool has_pdb_stream;
    u8 pdb_id[20];
    u32 pdb_entry;                      // entry point MethodDef token, 0
    char warnings[256];                 // "; "-separated
};

// Parses a metadata root (n bytes at p). False when it isn't one (bad signature / truncated header / no tables).
// A portable PDB's #Pdb stream supplies the type-system row counts its index widths depend on.
bool cli_meta_parse(const u8* p, u32 n, CliMeta* m, char* err, u32 err_cap);

inline u32 cli_rows(const CliMeta* m, u8 table) { return table < CLT_COUNT ? m->t[table].rows : 0; }
// Raw cell value (row 1-based); 0 when out of range.
u32 cli_cell(const CliMeta* m, u8 table, u32 row, u8 col);
// Coded index -> token (table << 24 | rid), 0 for a null reference or an invalid / unused tag.
u32 cli_coded_token(u8 coded, u32 value);
u32 cli_coded_value(u8 coded, u32 token);           // token -> coded value (for searches), 0xFFFFFFFF if impossible
inline u8 cli_tok_table(u32 tok) { return (u8)(tok >> 24); }
inline u32 cli_tok_rid(u32 tok) { return tok & 0xFFFFFF; }
inline u32 cli_tok(u8 table, u32 rid) { return (u32)table << 24 | rid; }
// True when the token's row exists.
bool cli_tok_valid(const CliMeta* m, u32 tok);

// #Strings: NUL-terminated UTF-8 inside the heap, "" when out of range / unterminated.
const char* cli_string(const CliMeta* m, u32 idx);
// #Blob: bytes of the blob at idx (false when out of range / malformed length).
bool cli_blob(const CliMeta* m, u32 idx, const u8** p, u32* n);
// #US: UTF-16 code units of the user string at idx (n = code units; the trailing flag byte is excluded).
bool cli_us(const CliMeta* m, u32 idx, const u8** p, u32* units);
// #GUID entry (1-based), null when out of range.
const u8* cli_guid(const CliMeta* m, u32 idx);

// ECMA-335 compressed unsigned / signed integers (II.23.2). False (and *p unchanged) when malformed / truncated.
bool cli_uncompress(const u8** p, const u8* end, u32* out);
bool cli_uncompress_signed(const u8** p, const u8* end, i32* out);

// Lists of a parent row (TypeDef.FieldList / MethodList, MethodDef.ParamList, EventMap.EventList,
// PropertyMap.PropertyList, LocalScope.VariableList / ConstantList): [first, end) in the list's index space.
void cli_list(const CliMeta* m, u8 parent, u32 row, u8 col, u8 target, u32* first, u32* end);
// Row of the target table for a list index: through the Ptr table when the metadata has one.
u32 cli_list_row(const CliMeta* m, u8 target, u32 idx);

// TypeDef row owning a MethodDef / Field / Param-less token (through the parents' lists), 0 if none.
u32 cli_owner_type(const CliMeta* m, u32 tok);

// Binary search in a table sorted by a column (key = raw cell value, row 1-based): first row with that key, 0 if none.
// Works on unsorted tables too by falling back to a linear scan when the table is not flagged sorted.
u32 cli_find_first(const CliMeta* m, u8 table, u8 col, u32 key);

// CLR (COR20) header of a PE image: metadata root and the other directories, by RVA.
struct CliHeader {
    u32 cb;
    u16 major, minor;
    Rva md_rva; u32 md_size;
    u32 flags;
    u32 entry_token;            // MethodDef / File token, or native entry RVA (COMIMAGE_FLAGS_NATIVE_ENTRYPOINT)
    Rva res_rva; u32 res_size;
    Rva sn_rva; u32 sn_size;
    Rva vtfix_rva; u32 vtfix_size;
    Rva native_rva; u32 native_size;    // ManagedNativeHeader (ReadyToRun)
    Rva clr_rva;                // of this header
};
// PE data directory `index` of a loaded image (false when absent / out of range).
bool cli_pe_dir(const Image* img, u32 index, Rva* rva, u32* size);
bool cli_header(const Image* img, CliHeader* h);
