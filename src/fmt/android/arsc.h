#pragma once
// Android compiled resources (resources.arsc, docs/MANAGED.md §3.3): packages, types, configurations and entries
// (simple values and bags), so `@0x7f0c0000` references in binary XML and the manifest resolve to names
// (`@string/app_name`) and values ("Peregrine Fixture"). Same chunk format and tolerance rules as fmt/android/axml.h.
#include "fmt/android/axml.h"

struct ArscPackage {
    u32 id;                     // 0x7f for the app
    u32 type_id_offset;         // ResTable_package::typeIdOffset (0 when hsize < 288)
    char name[128];             // UTF-8
    AxmlPool types, keys;       // type names ("string") / entry names ("app_name")
};

struct ArscEntry {
    u32 id;                     // 0xPPTTEEEE
    u32 config;                 // ArscTable.configs index
    u32 key;                    // key string index (package key pool)
    u32 pkg;                    // ArscTable.pkgs index
    u16 flags;                  // ResTable_entry flags (1 complex, 2 public, 4 weak, 8 compact)
    AxmlValue value;            // simple entries
    u32 parent;                 // bags: parent resource id (0 none)
    u32 first_map, map_count;   // bags: ArscTable.maps range
};

struct ArscMap {
    u32 name;                   // attribute / key resource id (arrays: 0x02000000 + index; plurals: 0x01000004 + n)
    AxmlValue value;
};

struct ArscConfig {
    char name[96];              // qualifier text ("", "land", "fr", "land-v24")
};

struct ArscTable {
    AxmlPool strings;           // global value string pool
    ArscPackage* pkgs; u32 pkg_count;
    ArscEntry* entries; u32 entry_count;    // sorted by id, then config index
    ArscMap* maps; u32 map_count;
    ArscConfig* configs; u32 config_count;
    char warnings[256];
};

bool arsc_detect(const u8* d, u64 n);
// Parses a resource table. False when nothing usable was found.
bool arsc_parse(const u8* d, u64 n, Arena* arena, ArscTable* out);
// First entry of a resource id (default configuration first when present), AXML_NONE when absent.
u32 arsc_find(const ArscTable* t, u32 id);
// "type/name" of a resource id (with "pkg:" for packages other than the first), 0 when unknown.
u32 arsc_name(const ArscTable* t, u32 id, char* buf, u32 cap);
// Type name of an entry ("string", "dimen").
u32 arsc_type_name(const ArscTable* t, const ArscEntry* e, char* buf, u32 cap);
// Value text: strings from the global pool (quoted when `quote`), references named ("@string/app_name") when known.
u32 arsc_value_text(const ArscTable* t, const AxmlValue& v, bool quote, char* buf, u32 cap);
// Follows references (depth-capped) to a simple value in the default configuration; text unquoted. 0 when none.
u32 arsc_resolve_text(const ArscTable* t, u32 id, char* buf, u32 cap);
// ResTable_config bytes -> qualifier text ("land-v24"); `size` = bytes available.
u32 arsc_config_text(const u8* cfg, u32 size, char* buf, u32 cap);
