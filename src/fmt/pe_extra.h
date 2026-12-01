#pragma once
// PE extras for the Info / triage view (DESIGN.md §6.10, M4): resource tree + decoders (version info, manifest, string
// tables, icons / group icons, dialogs), Rich header (comp ids + tool names), overlay, Authenticode certificate table
// (signer / issuer common names from the PKCS#7 blob) and the CLR header (managed / mixed-mode detection).
// Everything is parsed on demand from a loaded PE Image; all strings are UTF-8 in the arena.
#include "fmt/image.h"

enum PeResType : u16 {
    PRES_CURSOR = 1, PRES_BITMAP = 2, PRES_ICON = 3, PRES_MENU = 4, PRES_DIALOG = 5, PRES_STRING = 6,
    PRES_FONTDIR = 7, PRES_FONT = 8, PRES_ACCELERATOR = 9, PRES_RCDATA = 10, PRES_MESSAGETABLE = 11,
    PRES_GROUP_CURSOR = 12, PRES_GROUP_ICON = 14, PRES_VERSION = 16, PRES_DLGINCLUDE = 17, PRES_PLUGPLAY = 19,
    PRES_VXD = 20, PRES_ANICURSOR = 21, PRES_ANIICON = 22, PRES_HTML = 23, PRES_MANIFEST = 24,
};
const char* pe_res_type_name(u32 type_id);      // "ICON", "VERSION", ... or null for unknown ids

struct PeResource {                 // one leaf of the type / name / language tree
    u32 type_id; const char* type_name;     // type_name set for named types (then type_id = 0)
    u32 name_id; const char* name;          // name set for named resources
    u16 lang;
    Rva rva; u32 size;                      // data inside the image (size clipped to the image)
    u32 codepage;
};

struct PeVersionString { const char* table; const char* key; const char* value; };   // table = "040904B0"

struct PeVersionInfo {
    bool present;
    u32 file_ms, file_ls, product_ms, product_ls;   // VS_FIXEDFILEINFO versions (major << 16 | minor ...)
    u32 file_flags, file_os, file_type, file_subtype;
    PeVersionString* strings; u32 string_count;
    u32 translations[8]; u32 translation_count;     // VarFileInfo\Translation: lang | codepage << 16
};

struct PeStringEntry { u32 id; u16 lang; const char* text; };

struct PeIconEntry { u8 width, height, colors; u16 planes, bpp; u32 bytes; u16 icon_id; };
struct PeIconGroup { u32 id; const char* name; u16 lang; u32 first, count; };      // entries [first, first + count)

struct PeDlgControl { u32 id; const char* cls; const char* text; u32 style; i16 x, y, cx, cy; };
struct PeDialog {
    u32 id; const char* name; u16 lang;
    bool extended;                  // DLGTEMPLATEEX
    u32 style;
    i16 x, y, cx, cy;
    const char* title;
    const char* font; u16 font_size;
    u32 first, count;               // controls [first, first + count)
};

struct PeRichEntry {
    u16 prod_id, build;
    u32 count;
    const char* tool;               // decoded product ("Utc1900_CPP", "Linker1400", ...) or null
};

struct PeCert {
    u64 offset; u32 length;         // WIN_CERTIFICATE in the file
    u16 revision, type;             // type 2 = PKCS#7 signed data (Authenticode)
    char signer[128];               // signer certificate subject CN ("" if not found)
    char issuer[128];               // its issuer CN
};

struct PeExtra {
    bool rich_present, rich_checksum_ok;
    u32 rich_offset, rich_key;
    PeRichEntry* rich; u32 rich_count;

    u64 overlay_offset, overlay_size;       // bytes after the last section's raw data (0 / 0: none)
    bool overlay_is_certs;                  // the overlay is exactly the certificate table

    u64 cert_offset; u32 cert_size;         // security directory (file offset)
    PeCert* certs; u32 cert_count;

    bool clr;                               // .NET CLR header present
    bool clr_il_only, clr_mixed, clr_32bit_required, clr_strong_named;
    u16 clr_major, clr_minor;
    u32 clr_flags;
    char clr_version[32];                   // metadata root version string ("v4.0.30319")

    PeResource* res; u32 res_count;
    PeVersionInfo version;
    const char* manifest;                   // first RT_MANIFEST as UTF-8 text (BOM stripped), or null
    PeStringEntry* strings; u32 string_count;
    PeIconGroup* icon_groups; u32 icon_group_count;
    PeIconEntry* icons; u32 icon_count;
    PeDialog* dialogs; u32 dialog_count;
    PeDlgControl* controls; u32 control_count;

    char warnings[256];
};

// Parses everything above; false only if the image isn't a PE (other formats have no PE extras).
bool pe_extra_parse(const Image* img, Arena* arena, PeExtra* out);
// A .ico file for one icon group (GRPICONDIR + RT_ICON images), bytes in the arena.
bool pe_icon_file(const Image* img, const PeExtra* x, u32 group, Arena* arena, const u8** data, u64* size);
// Tool name of a Rich header product id (Visual Studio comp id tables), or null.
const char* rich_product_name(u16 prod_id);
