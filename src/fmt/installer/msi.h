#pragma once
// Windows Installer databases (MSI / MSM / MSP; docs/MANAGED.md §3.11) on top of the compound file reader (cfb.h):
// stream-name decoding, the string pool (_StringPool / _StringData, long-string flag), _Tables / _Columns and every
// table read generically (column-major storage, i2 / i4 with the 0x8000 / 0x80000000 bias, string references of 2 or 3
// bytes, binary columns naming a stream "<Table>.<key>..."), the summary information property set, and the
// CustomAction type bits. Transforms (MST) use a row-delta storage: their tables are listed, rows are not decoded.
#include "fmt/installer/cfb.h"

struct ContainerList;

enum MsiKind : u8 { MSIK_UNKNOWN, MSIK_PACKAGE, MSIK_MERGE_MODULE, MSIK_PATCH, MSIK_TRANSFORM };
const char* msi_kind_name(u8 kind);       // "MSI package", "merge module", "patch", "transform", "compound file"

enum MsiColKind : u8 { MSIC_I2, MSIC_I4, MSIC_STRING, MSIC_BINARY };

// _Columns type bits (MSI column definition).
constexpr u16 MSICOL_SIZE = 0x00FF, MSICOL_VALID = 0x0100, MSICOL_LOCALIZABLE = 0x0200, MSICOL_STRING = 0x0800,
              MSICOL_SHORT = 0x0400, MSICOL_NULLABLE = 0x1000, MSICOL_KEY = 0x2000, MSICOL_TEMPORARY = 0x4000;

struct MsiColumn {
    const char* name;
    u16 type;                   // raw _Columns.Type
    u8 kind;                    // MsiColKind
    u8 width;                   // bytes per cell in storage
    u32 prefix;                 // bytes of the columns before this one in one row
};

struct MsiTable {
    const char* name;
    MsiColumn* cols; u32 col_count;
    u32 key_count;              // leading primary-key columns
    u32 rows;
    u32 row_size;
    const u8* data; u64 data_size;   // the table stream ("!<name>"), null when the table is empty
    u32 stream;                 // CFB entry of the table stream, CFB_NONE
    u32* key_rows;              // rows sorted by the first column's string id (string-keyed tables), for msi_find_row
};

struct MsiDb {
    CfbFile cfb;
    u8 kind;                    // MsiKind
    u32 codepage;
    u8 ref_size;                // 2, or 3 with the long-string flag
    const char** strings; u32* string_lens; u32 string_count;   // [id] UTF-8, [0] = null
    MsiTable* tables; u32 table_count;
    const char** names;         // per CFB entry: decoded name (UTF-8; tables without the '!' marker)
    u8* is_table;               // per CFB entry: the 0x4840 table marker was present
    u32* str_hash; u32 str_hash_mask;   // string -> id (open addressing, 0 = empty)
    u32* streams_sorted; u32 stream_count;  // root streams (not tables) sorted by decoded name
    char warnings[256];
};

bool msi_detect(const u8* d, u64 n);
// MsiKind of a storage / root CLSID ({000C1084-...} package, 1086 patch, 1082 transform), MSIK_UNKNOWN otherwise.
u8 msi_kind_of_clsid(const u8* clsid);
// The database behind a CT_CFB container list (msi_ct.cpp), null for other lists.
const MsiDb* msi_db_of(const ContainerList* list);                // a compound file whose root CLSID is a Windows Installer one
// Opens the compound file and the database (string pool, tables). A compound file that is not a database opens with
// no tables (kind MSIK_UNKNOWN). Memory from `arena`.
bool msi_open(const u8* d, u64 n, Arena* arena, MsiDb* db, char* err, u32 err_cap);

// Stream / storage names: characters U+3800..U+47FF hold two of [0-9A-Za-z._], U+4800..U+483F one, U+4840 marks a
// table. Other characters are kept (UTF-8). Returns the length.
u32 msi_decode_name(const u16* raw, u32 len, char* out, u32 cap, bool* is_table);

const MsiTable* msi_table(const MsiDb* db, const char* name);
i32 msi_col(const MsiTable* t, const char* name);    // column index, -1
// Cell values. False / null for a null cell or an index out of range.
bool msi_int(const MsiDb* db, const MsiTable* t, u32 row, u32 col, i32* v);
const char* msi_str(const MsiDb* db, const MsiTable* t, u32 row, u32 col);
// Cell as text: ints in decimal, strings as stored, binary as "<stream N bytes>" / "<no stream>"; "" for null.
const char* msi_cell_text(const MsiDb* db, const MsiTable* t, u32 row, u32 col, char* buf, u32 cap);
// The stream of a binary cell (CFB entry, CFB_NONE): "<Table>.<key1>.<key2>".
u32 msi_cell_stream(const MsiDb* db, const MsiTable* t, u32 row);
// Root-level stream by decoded name (tables excluded), CFB_NONE.
u32 msi_find_stream(const MsiDb* db, const char* name);
// Row of a table whose first (key) column equals `key` (string keys), 0xFFFFFFFF if none.
u32 msi_find_row(const MsiDb* db, const MsiTable* t, const char* key);
// Column type as the Windows Installer API shows it: "s72", "I2", "l255", "v0".
const char* msi_type_text(u16 type, char* buf, u32 cap);

// ---- install paths (msi_paths.cpp) ----

// Long name of a "short|long" pair (File.FileName, one side of Directory.DefaultDir).
const char* msi_long_name(const char* s, char* buf, u32 cap);
// Install path of a Directory key: system folders and roots stay properties ("[ProgramFiles64Folder]\App\bin").
const char* msi_dir_path(const MsiDb* db, const char* dir, char* buf, u32 cap);
// Install path of a File row (directory of its component + long file name).
const char* msi_file_path(const MsiDb* db, u32 file_row, char* buf, u32 cap);
// "HKLM\Software\X" root names for Registry.Root (-1 = per-user / per-machine "HKMU").
const char* msi_reg_root(i32 root);

// ---- summary information ("\005SummaryInformation", MS-OLEPS) ----

struct MsiSummaryProp {
    u32 pid;
    u16 vt;                     // VT_I2 2, VT_I4 3, VT_LPSTR 30, VT_FILETIME 64
    i64 num;                    // ints; FILETIME as 100 ns ticks
    const char* str;            // VT_LPSTR (UTF-8), else null
};
struct MsiSummary {
    MsiSummaryProp props[32];
    u32 count;
};
bool msi_summary(const MsiDb* db, Arena* arena, MsiSummary* out);
const char* msi_summary_name(u32 pid);              // "Title", "Template", "RevisionNumber" ...
// A property as text ("2026-12-01 16:42:46 UTC" for FILETIMEs).
const char* msi_summary_text(const MsiSummaryProp* p, char* buf, u32 cap);
const MsiSummaryProp* msi_summary_get(const MsiSummary* s, u32 pid);

// ---- custom actions ----

// CustomAction.Type bits (msidbCustomActionType*).
enum MsiCaBits : u32 {
    MSICA_DLL = 1, MSICA_EXE = 2, MSICA_TEXT = 3, MSICA_JSCRIPT = 5, MSICA_VBSCRIPT = 6, MSICA_INSTALL = 7,
    MSICA_SOURCE_FILE = 0x10, MSICA_DIRECTORY = 0x20, MSICA_PROPERTY = 0x30,
    MSICA_CONTINUE = 0x40, MSICA_ASYNC = 0x80,
    MSICA_FIRST_SEQUENCE = 0x100, MSICA_ONCE_PER_PROCESS = 0x200, MSICA_CLIENT_REPEAT = 0x300,
    MSICA_IN_SCRIPT = 0x400, MSICA_ROLLBACK = 0x100, MSICA_COMMIT = 0x200,
    MSICA_NO_IMPERSONATE = 0x800, MSICA_64BIT_SCRIPT = 0x1000, MSICA_HIDE_TARGET = 0x2000, MSICA_TS_AWARE = 0x4000,
    MSICA_PATCH_UNINSTALL = 0x8000,
};

struct MsiCaInfo {
    const char* what;           // "DLL", "EXE", "JScript", "VBScript", "set property", "set directory", "error", "nested install"
    const char* source;         // what the Source column names: "Binary", "File", "Directory", "Property", "-" ...
    const char* target;         // what the Target column holds: "entry point", "command line", "script text" ...
    bool script;                // JScript / VBScript
    bool code;                  // runs code (DLL / EXE / script / nested install)
    bool deferred, rollback, commit, system;    // system = deferred + no-impersonate (runs as LocalSystem)
    bool async, ignore_return;
};
// Decodes the type bits. `flags` gets the flag words ("deferred, no-impersonate (SYSTEM), async no-wait").
void msi_ca_decode(u32 type, MsiCaInfo* out, char* flags, u32 cap);
