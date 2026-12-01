#pragma once
// Symbol-map import (DESIGN.md §6.14): MSVC / lld-link `.map` files, `nm` output (`addr T name`) and plain
// `address name` lists → a flat (va, name) array the database applies as user names (M3).
#include "core/vec.h"
#include "fmt/image.h"

enum SymMapFormat : u8 { SMF_AUTO, SMF_MSVC_MAP, SMF_NM, SMF_LIST };

struct SymMapEntry {
    u64 va;
    u32 name;           // offset into SymMap.names (NUL-terminated)
    u8 kind;            // 'f' function / 'd' data / 0 unknown (nm type letters fold to these)
    u8 global;          // public / exported (MSVC "Publics", nm upper-case type), else static / local
};

struct SymMap {
    Vec<SymMapEntry> entries;   // in file order
    Vec<char> names;
    u64 map_base;               // "Preferred load address" of an MSVC map, 0 if none
    u8 format;                  // detected SymMapFormat
    u32 skipped;                // lines that looked like symbols but had no usable address
};

const char* symmap_format_name(u8 format);
// Parses the text (format = SMF_AUTO detects it). Unparsable lines are skipped. False only when nothing usable was
// found.
bool symmap_parse(SymMap* m, const char* text, u64 len, u8 format, char* err, u32 err_cap);
void symmap_free(SymMap* m);
inline const char* symmap_name(const SymMap* m, u32 i) { return m->names.data + m->entries.data[i].name; }
// Moves every VA by (base - map_base) when an MSVC map's preferred base differs from the loaded image's.
void symmap_rebase(SymMap* m, u64 base);
// RVA of entry i inside `img`, RVA_NONE if outside.
inline Rva symmap_rva(const SymMap* m, u32 i, const Image* img) { return image_rva(img, m->entries.data[i].va); }
