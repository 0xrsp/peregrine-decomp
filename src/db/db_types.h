#pragma once
// Types of a program's database (DESIGN.md §6.12, M6). The Database owns one type table per program:
//   1. debug info of the bound program (PDB, else DWARF) converted once (types/convert.h): auto types,
//   2. the user's type definitions (UT_TYPE records, parsed in order, later ones replace earlier ones),
//   3. types copied in from the bundled libraries when a name is used (prototypes, `apply_type DWORD ...`).
// The user's part is stored as text records, so every edit is an ordinary undoable op; the table is rebuilt from
// (1) + the records when they change. Type ids are only valid until the next type edit (db->types_version).
// The built table and the debug-info maps are also saved in the .pgdb, so reopening needs no conversion.
// Bundled libraries by format: PE -> Win32 + UCRT (x86 / x64), UEFI images -> UEFI, ELF / Mach-O -> POSIX.
// Same threading rule as the Database: the owner serializes access.
#include "db/db.h"
#include "types/convert.h"

TypeTable* db_types(Database* db);                  // the effective table (built on demand; never null)
void db_types_warm(Database* db);                   // pre-resolve lazy caches so concurrent readers stay read-only
TypeLibSet* db_typelibs(Database* db);              // bundled libraries for the program's ABI
const char* db_types_messages(Database* db);        // parse messages of the last rebuild ("" when all parsed)
// Debug-info conversion stats of the bound program (zero when none or restored from the .pgdb).
const TypeConvStats* db_types_debug_stats(Database* db);

// ---- edits (each one undo step) ----

// Adds C type definitions (structs, typedefs, enums, prototypes, a whole header's text). Rejected with the parser's
// messages when they don't parse. `filename` (may be null) resolves the text's relative #includes.
bool db_define_type(Database* db, const char* text, const char* filename, u8 src, char* err, u32 err_cap);
// Applies a type to the data at rva ("struct _IMAGE_DOS_HEADER", "DWORD[4]", "GUID"); also defines the bytes as
// data. Empty text removes the applied type.
bool db_apply_type(Database* db, Rva rva, const char* type_text, u8 src, char* err, u32 err_cap);
// Checks a prototype for db_set_proto: a declaration ("int __fastcall f(char *s)"), a function type or a typedef of
// one. False with a message otherwise.
bool db_check_proto(Database* db, const char* text, char* err, u32 err_cap);
// Chooses the enum (or a single constant) an instruction operand is shown with; empty name removes the choice.
bool db_set_equate(Database* db, Rva insn, u8 operand, const char* name, u8 src);

// ---- lookups ----

// A type by name ("DWORD", "struct _PEB", "enum color"): the table, then the libraries (copied in). 0 if unknown.
u32 db_find_type(Database* db, const char* name);
// A type name with declarators ("char *[4]", "PIMAGE_NT_HEADERS") using the libraries for unknown names.
u32 db_parse_type(Database* db, const char* text, char* err, u32 err_cap);
// Applied data type covering rva: the user's (UT_DATATYPE), else the debug info's global variable type. 0 if none;
// `start` (may be null) receives the item's first byte.
u32 db_type_at(Database* db, Rva rva, Rva* start);
// The debug info's typed globals (sorted by rva) that db_type_at falls back to; null / 0 when none.
const DebugTyped* db_debug_globals(Database* db, u32* count);
// Prototype (TK_FUNC type id) of a function start or an import slot: the user's (UT_PROTO), the debug info's, then
// by name (user name / symbol) from the table's declarations and the bundled libraries. 0 if unknown.
u32 db_proto_of(Database* db, Rva rva);
// Prototype by symbol name ("CreateFileW", "_printf@4", "__imp_send"). 0 if unknown.
u32 db_proto_by_name(Database* db, const char* name);
// For the decompiler: the prototype at rva as a flat description (types.h ProtoInfo). False when unknown.
bool db_proto_info(Database* db, Rva rva, ProtoInfo* out);
// decomp.h DecompProtoFn backed by the database (db_decomp.cpp): set DecompOptions.proto = db_decomp_proto and
// DecompOptions.user = the Database*. Looks up `target` (function / import slot), then `name`.
struct DecompProto;
bool db_decomp_proto(void* db, Rva target, const char* name, DecompProto* out);
// decomp.h DecompFieldFn backed by the database's type table (user = the Database*): `p->path` for a typed pointer.
// DecompTableFn (user = the Database*): from the other programs of the project.
bool db_decomp_table(void* db, Rva target, u32 off, char* name, u32 cap);
bool db_decomp_field(void* db, const char* ptr_type, u32 off, u32 size, char* path, u32 cap,
                     char* ftype = nullptr, u32 ftype_cap = 0);
// decomp.h DecompGlobalTypeFn backed by the database's type table (user = the Database*).
bool db_decomp_data_type(void* db, Rva rva, char* type_buf, u32 cap);
// A copy of the table's string at pool offset `off` that stays valid while the table grows (library types copied in)
// and after rebuilds, until db_types_free. Null for 0 / out of range.
const char* db_types_stable_str(Database* db, u32 off);
// The program the types were built for (null before db_bind).
const Program* db_types_program(Database* db);
// Constant naming for the decompiler / listing, shaped as a callback (decomp.h has no hook yet; proposed:
//   typedef const char* (*DecompConstFn)(void* user, Rva insn, u8 operand, u64 value, u8 width, char* buf, u32 cap);
// in DecompOptions, called for each immediate operand of an instruction at `insn`). Returns the name of the user's
// enum / constant choice for that operand (db_equate_for) or null to print the number.
const char* db_decomp_const_name(void* db, Rva insn, u8 operand, u64 value, u8 width, char* buf, u32 cap);
// decomp.h DecompInlineFn backed by the database's UT_INLINE records (db = the Database*).
u8 db_decomp_inline(void* db, Rva at, bool func);

// ---- equates ----

// Name for an operand value when the user chose an enum / constant for (insn, operand): the enumerator, an
// "A | B" combination of flag enumerators, or the constant. Null when there is no choice or nothing matches.
const char* db_equate_for(Database* db, Rva insn, u8 operand, u64 value, u8 width, char* buf, u32 cap);

struct DbEquate {
    const char* name;
    const char* group;      // enum name, or "#define"
    const char* lib;        // library name, or "program"
    u64 value;
    u8 size;
};
// Every known constant with this value at `width` bytes (program table first, then the libraries). Writes up to
// `max`, returns the total.
u32 db_equates(Database* db, u64 value, u8 width, DbEquate* out, u32 max);

// ---- data typing for the listing ----

struct DataLine {
    Rva rva;
    u32 size;               // bytes (bitfields: their storage unit)
    u16 depth;              // 0 = the item itself
    u8 kind;                // TypeKind of the field's resolved type
    u8 bit_offset, bit_width;
    char name[96];          // member name, "[i]" for array elements, "" for the item
    char type[128];         // C type text
    char value[128];        // rendered value: number, 'c', "string", 1.5, enumerator, pointer (+ name); "" for aggregates
};
// Lines of the typed data item covering rva (fields in order, nested ones after their parent). `a` (may be null)
// names pointer targets. Returns the total count (up to `max` written), 0 when no type is applied there.
u32 db_data_lines(Database* db, const Analysis* a, Rva rva, DataLine* out, u32 max);

// ---- .pgdb (pgdb.cpp) ----

// The table was restored from the .pgdb (its stamp matched) and not rebuilt since (tests, diagnostics).
bool db_types_from_cache(Database* db);

// The built table and the debug-info maps; false when nothing was built.
bool db_types_save_blobs(Database* db, Vec<u8>* archive, const DebugTyped** funcs, u32* func_count,
                         const DebugTyped** data, u32* data_count);
// Restores them (validated; ignored when malformed). Call before db_bind (which keeps them for the same ABI).
void db_types_load_blobs(Database* db, const u8* archive, u64 size, const DebugTyped* funcs, u64 func_count,
                         const DebugTyped* data, u64 data_count);
