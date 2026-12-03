#pragma once
// NSIS installers (docs/MANAGED.md §3.9): the firstheader in the overlay, the compressed header block (zlib / bzip2 /
// LZMA, solid or one stream per block), the command table decoded through a canonical opcode set after scoring the
// candidate opcode tables (NSIS 2 / 3, log builds, Park's Unicode fork), strings with variable / shell-folder /
// language codes expanded, files named by their ExtractFile output paths. nsis.cpp parses and registers the container
// (CT_NSIS); nsis_mf.cpp builds the manifest and the metadata tables from the parsed NsisScript.
#include "fmt/container.h"

struct Arena;
struct DecBuf;

// Canonical opcodes: one row per EW_* command of any variant (NsisVariant maps the raw numbers onto these).
enum NsisOp : u8 {
    NSO_INVALID, NSO_RET, NSO_NOP, NSO_ABORT, NSO_QUIT, NSO_CALL, NSO_UPDATETEXT, NSO_SLEEP, NSO_BRINGTOFRONT,
    NSO_CHDETAILSVIEW, NSO_SETFILEATTRIBUTES, NSO_CREATEDIR, NSO_IFFILEEXISTS, NSO_SETFLAG, NSO_IFFLAG, NSO_GETFLAG,
    NSO_RENAME, NSO_GETFULLPATHNAME, NSO_SEARCHPATH, NSO_GETTEMPFILENAME, NSO_EXTRACTFILE, NSO_DELETEFILE,
    NSO_MESSAGEBOX, NSO_RMDIR, NSO_STRLEN, NSO_ASSIGNVAR, NSO_STRCMP, NSO_READENVSTR, NSO_INTCMP, NSO_INTOP, NSO_INTFMT,
    NSO_PUSHPOP, NSO_FINDWINDOW, NSO_SENDMESSAGE, NSO_ISWINDOW, NSO_GETDLGITEM, NSO_SETCTLCOLORS, NSO_LOADANDSETIMAGE,
    NSO_CREATEFONT, NSO_SHOWWINDOW, NSO_SHELLEXEC, NSO_EXECUTE, NSO_GETFILETIME, NSO_GETDLLVERSION, NSO_REGISTERDLL,
    NSO_CREATESHORTCUT, NSO_COPYFILES, NSO_REBOOT, NSO_WRITEINI, NSO_READINISTR, NSO_DELREG, NSO_WRITEREG,
    NSO_READREGSTR, NSO_REGENUM, NSO_FCLOSE, NSO_FOPEN, NSO_FPUTS, NSO_FGETS, NSO_FPUTWS, NSO_FGETWS, NSO_FSEEK,
    NSO_FINDCLOSE, NSO_FINDNEXT, NSO_FINDFIRST, NSO_WRITEUNINSTALLER, NSO_LOG, NSO_SECTIONSET, NSO_INSTTYPESET,
    NSO_GETOSINFO, NSO_RESERVED, NSO_LOCKWINDOW,
    NSO_COUNT
};

// Opcode numbering variants (scored per installer, the best plausibility wins).
enum NsisVariant : u8 {
    NSV_NSIS,           // NSIS 2.x / 3.x release builds
    NSV_LOG,            // NSIS_CONFIG_LOG builds: EW_LOG after EW_WRITEUNINSTALLER
    NSV_PARK,           // Jim Park's Unicode NSIS 2 fork: EW_FPUTWS / EW_FGETWS after EW_FGETS
    NSV_PARK_LOG,
    NSV_COUNT
};

// String encodings (special codes for variables, shell folders, language strings, skip).
enum NsisStrStyle : u8 {
    NSS_ANSI2,          // NSIS 2 ANSI: 252 skip, 253 var, 254 shell, 255 lang + 2 coded bytes
    NSS_ANSI3,          // NSIS 3 ANSI: 1 lang, 2 shell, 3 var, 4 skip + 2 coded bytes
    NSS_UNICODE3,       // NSIS 3 Unicode (UTF-16LE): 1..4 + one coded code unit
    NSS_PARK,           // Park's Unicode: 0xE000 skip, 0xE001 var, 0xE002 shell, 0xE003 lang
};

enum NsisMethod : u8 { NSM_STORED, NSM_DEFLATE, NSM_BZIP2, NSM_LZMA };

struct NsisEntry {
    u32 raw;            // opcode as stored
    u8 op;              // NsisOp (NSO_INVALID when out of range for the variant)
    i32 p[6];
};

// A member: one ExtractFile target (deduplicated by path + data offset) or the reconstructed uninstaller.
struct NsisFile {
    const char* path;   // expanded output path ("$INSTDIR\app.exe"), backslashes as written
    u32 entry;          // command index (ExtractFile / WriteUninstaller)
    u32 data_off;       // offset in the data block
    u32 section;        // section index the command is in, or 0xFFFFFFFF (functions)
    bool uninstaller;
    bool plugin;        // extracted to $PLUGINSDIR
};

struct NsisScript {
    // payload
    const u8* file; u64 file_size;      // the whole buffer handed to the container (stub + firstheader + data)
    u64 fh_off;                         // firstheader offset (= stub size)
    u32 fh_flags;                       // FH_FLAGS_* (1 = uninstaller)
    u32 hdr_len;                        // decompressed header size (firstheader)
    u64 body_len;                       // length_of_all_following_data (clipped to the file)
    u8 method;                          // NsisMethod
    bool solid;
    bool lzma_filter;                   // LZMA stream prefixed by 1-byte filter flag (0 = raw, 1 = x86 BCJ)
    u32 codepage;                       // ANSI Windows codepage from first language table (0 / 1252 fallback)
    // decoded header
    const u8* hdr; u32 hdr_size;
    u32 hdr_flags;
    u32 block_off[8], block_num[8];     // pages, sections, entries, strings, langtables, ctlcolors, bgfont, data
    bool unicode;
    u8 str_style;                       // NsisStrStyle
    u8 variant;                         // NsisVariant
    i32 variant_score[NSV_COUNT];
    bool std_layout;                    // header fields after the blocks match the default build
    i32 reg_root, reg_key, reg_value;   // InstallDirRegKey
    i32 install_dir, install_dir_append;
    i32 install_types[33];
    i32 callbacks[10];                  // .onInit ... .onRebootFailed (command index + 1 style addresses)
    u32 langtable_size, lang_count;
    u32 section_size, page_size;
    // commands
    NsisEntry* entries; u32 entry_count;
    u32* entry_section;                 // section of each command, 0xFFFFFFFF outside sections
    // members
    NsisFile* files; u32 file_count;
    // data block
    u64 data_base;                      // non-solid: payload offset of the data block (file offset); solid: offset in `solid_buf`
    const u8* solid_buf; u64 solid_size;// solid: the decoded stream (null when too large: decoded per extract)
    // the uninstaller's own script (parsed from the reconstructed uninstaller), or null
    NsisScript* uninst;
    char version[48];
    char warnings[256];
};

constexpr u32 NSIS_NONE = 0xFFFFFFFFu;

// Offset of the firstheader in `d` (512-byte aligned scan, at most `max_scan` bytes from `from`), or ~0ull.
u64 nsis_find_firstheader(const u8* d, u64 n, u64 from);
// Parses an installer: `d` holds the stub and the firstheader at fh_off (stub may be empty: fh_off = 0). Memory from
// `arena`; decompression is charged to the current budget. False when no header could be decoded (err says why).
bool nsis_parse(const u8* d, u64 n, u64 fh_off, Arena* arena, NsisScript* out, char* err, u32 err_cap);

// Expanded string (UTF-8) of a string pointer (negative = language string). Returns out.
const char* nsis_string(const NsisScript* s, i32 ptr, char* out, u32 cap);
// Display name of variable `index` ($0, $R1, $INSTDIR, $_32_).
const char* nsis_var_name(u32 index, char* out, u32 cap);
const char* nsis_op_name(u8 op);
const char* nsis_root_key_name(i32 root);
// One command as text ("File $INSTDIR\app.exe [data 0x0]"). Returns out.
const char* nsis_format_entry(const NsisScript* s, u32 index, char* out, u32 cap);
// Bytes of the data block entry at `off` (decompressed, at most cap). Memory from `arena`.
bool nsis_read_data(const NsisScript* s, u32 off, Arena* arena, u64 cap, const u8** out, u64* out_size, char* err,
                    u32 err_cap);
// Bytes of member `i` (files[i]): data entry, or the uninstaller rebuilt from the stub + icon patches + its body.
bool nsis_file_bytes(const NsisScript* s, u32 i, Arena* arena, u64 cap, const u8** out, u64* out_size, char* err,
                     u32 err_cap);
// The NsisScript behind a CT_NSIS container list (its `user`), or null.
const NsisScript* nsis_of_list(const ContainerList* l);
