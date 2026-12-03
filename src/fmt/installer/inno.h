#pragma once
// Inno Setup installers (docs/MANAGED.md §3.10): SetupLdr offset table (RCDATA 11111 / scan), setup-0 (version
// string, CRC-checked compressed blocks with TSetupHeader + entry lists, then the file locations), setup-1 chunks
// ("zlb\x1A" + zlib / bzip2 / LZMA / LZMA2, encrypted chunks flagged), the embedded setup program (setup.e32).
// Records are read through table-driven per-version layouts (inno_layout.cpp): Delphi strings (length-prefixed,
// UTF-16 in Unicode builds), sets as bitmasks, packed fixed fields. Unknown versions keep the file-location list only.
// inno.cpp parses and registers CT_INNO; inno_mf.cpp builds the manifest and the metadata tables.
#include "fmt/container.h"

struct Arena;

enum InnoFieldKind : u8 {
    IF_STR,             // String (UTF-16 in Unicode builds, ANSI otherwise): u32 byte length + bytes
    IF_ANSI,            // AnsiString: u32 length + bytes (kept raw: may be binary, e.g. CompiledCodeText)
    IF_U8, IF_U16, IF_U32, IF_U64,
    IF_VER,             // TSetupVersionData: WinVersion u32, NTVersion u32, NTServicePack u16 (10 bytes)
    IF_SET,             // Delphi set: arg = member count (bytes = ceil(n / 8), 3 rounded to 4)
    IF_BYTES,           // arg = byte count (digests, salts, FILETIME kept as bytes)
};

enum InnoBuild : u8 { IFB_ALL, IFB_ANSI, IFB_UNICODE };

struct InnoField {
    const char* name;
    u8 kind;            // InnoFieldKind
    u8 arg;
    u8 build;           // InnoBuild: field present only in that build
    const char* const* flags;   // IF_SET member names (Unicode build order), or null
    u8 ansi_insert;     // IF_SET: index of an ANSI-only member inserted before it in ANSI builds (0xFF none)
};

struct InnoLayout {
    const char* name;
    const InnoField* fields; u32 count;
};

// Entry lists in stream order (after TSetupHeader in the first block; locations are the second block).
enum InnoList : u8 {
    IL_LANGUAGE, IL_CUSTOMMSG, IL_PERMISSION, IL_TYPE, IL_COMPONENT, IL_TASK, IL_DIR, IL_ISSIGKEY, IL_FILE, IL_ICON,
    IL_INI, IL_REGISTRY, IL_INSTALLDELETE, IL_UNINSTALLDELETE, IL_RUN, IL_UNINSTALLRUN, IL_LOCATION,
    IL_COUNT
};

struct InnoVersionLayouts {
    u32 min, max;       // INNO_VER(a, b, c) range [min, max)
    const char* label;
    const InnoLayout* header;
    const InnoLayout* lists[IL_COUNT];  // null: the list does not exist in this version
    i8 opt_password, opt_encryption;    // header Options bit of shPassword / shEncryptionUsed (-1: none)
    u8 loc_call, loc_encrypted, loc_compressed;     // TSetupFileLocationEntry.Flags bits
    bool enc_header;    // 6.4+: CRC + TSetupEncryptionHeader between the setup-0 id and the first block
};

#define INNO_VER(a, b, c) (((u32)(a) << 16) | ((u32)(b) << 8) | (u32)(c))

// Layout set for a setup-data version (null = unknown).
const InnoVersionLayouts* inno_layouts_for(u32 version);
// The closest known layout set (highest min <= version, else the oldest): file locations of unknown versions.
const InnoVersionLayouts* inno_layouts_nearest(u32 version);
u32 inno_layouts_count();
const InnoVersionLayouts* inno_layouts_at(u32 i);
// Index of a field by name in a layout for the given build (0xFFFFFFFF if absent).
u32 inno_field_index(const InnoLayout* l, const char* name, bool unicode);
const char* inno_list_name(u8 list);

// One record: one value per layout field (fields absent in this build stay zero / null).
struct InnoVal {
    u64 num;
    const char* str;    // IF_STR: UTF-8; IF_ANSI / IF_BYTES: raw bytes (num = length)
};
struct InnoRec {
    InnoVal* v;
};

struct InnoFile {
    const char* path;   // DestName as stored ("{app}\app.exe")
    u32 entry;          // file entry index, or 0xFFFFFFFF for setup.e32
    u32 location;       // location entry index
};

struct InnoLocation {
    u32 first_slice, last_slice;
    u64 start;          // StartOffset (relative to setup-1)
    u64 suboffset, size, packed;
    u32 flags;          // InnoLocFlags (normalized from the version's flag set)
    u8 hash[32];        // SHA-1 (up to 6.3.x) or SHA-256 (6.4+)
    u8 hash_len;        // 20 / 32
    u64 filetime;
};
enum InnoLocFlags : u32 { ILF_CALL_OPT = 1, ILF_ENCRYPTED = 2, ILF_COMPRESSED = 4 };

struct InnoScript {
    const u8* file; u64 file_size;
    u64 table_off;                  // SetupLdr offset table
    u64 off_exe, size_exe; u32 crc_exe;
    u64 off0, off1;                 // setup-0 / setup-1 (file offsets)
    char id[65];                    // "Inno Setup Setup Data (6.0.0) (u)"
    u32 version;                    // INNO_VER from the id
    bool unicode;
    const InnoVersionLayouts* layouts;  // null: unknown version (locations only)
    const u8* block0; u64 block0_size;  // decoded header + entries
    u64 entries_end;                    // offset in block0 after the last entry list
    InnoRec header;
    InnoRec* lists[IL_COUNT];
    u32 list_count[IL_COUNT];
    InnoLocation* locs; u32 loc_count;
    u8 compress;                    // TSetupCompressMethod: 0 stored, 1 zip, 2 bzip, 3 lzma, 4 lzma2
    bool encrypted, password;
    InnoFile* files; u32 file_count;
    // [Code]: IFPS bytecode in CompiledCodeText
    const u8* code; u64 code_size;
    const char** procs; u32 proc_count;
    char version_text[48];
    char warnings[256];
};

// Parses an installer (`d` = the whole setup.exe). False (err) when no SetupLdr table / setup-0 could be read.
bool inno_parse(const u8* d, u64 n, Arena* arena, InnoScript* out, char* err, u32 err_cap);
// Bytes of member i (files[i]): the chunk decoded, the call-instruction filter undone, SHA-1 checked.
bool inno_file_bytes(const InnoScript* s, u32 i, Arena* arena, u64 cap, const u8** out, u64* out_size, char* err,
                     u32 err_cap);
// Field of a record by name ("" / 0 when absent).
const char* inno_str(const InnoScript* s, const InnoLayout* l, const InnoRec& r, const char* name);
u64 inno_num(const InnoScript* s, const InnoLayout* l, const InnoRec& r, const char* name);
// Set field as text ("postinstall, nowait, skipifsilent" from member names); returns out.
const char* inno_flags_text(const InnoScript* s, const InnoLayout* l, const InnoRec& r, const char* name, char* out, u32 cap);
const InnoScript* inno_of_list(const ContainerList* l);
// Reads an IFPS (Pascal Script) header + types + procs: exported / internal procedure names. Returns the count.
u32 inno_ifps_procs(const u8* p, u64 n, Arena* arena, const char*** out);
