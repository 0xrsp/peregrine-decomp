#pragma once
// Every name you can jump to, in one flat table, for "Go to" completion (and later name search in the CLI /
// MCP). Built once per analysis generation; matching is a linear scan over a lowercase copy of the names,
// ranked with one radix sort.
#include "analysis/analysis.h"
#include "core/vec.h"

enum NameKind : u8 {        // also the tie-break order: earlier kinds rank first
    NAME_ENTRY, NAME_EXPORT, NAME_FUNC /* named: thunks */, NAME_IMPORT, NAME_SEGMENT, NAME_SUB /* sub_<va> */,
    NAME_STRING, NAME_USER /* database user name */, NAME_KIND_COUNT
};

struct NameEntry {
    Rva rva;
    u32 text;               // offset into NameIndex.pool (original case)
    u32 lower;              // offset into NameIndex.pool (lowercase copy)
    u16 len;
    u8 kind;                // NameKind
};

struct NameIndex {
    Vec<NameEntry> entries;
    Vec<char> pool;
    Vec<u64> scratch;       // ranking keys of the last match
};

void names_build(NameIndex* x, const Analysis* a);
void names_free(NameIndex* x);
void names_add(NameIndex* x, Rva rva, u8 kind, const char* text);     // extra names (user names from the database)
inline const char* names_text(const NameIndex* x, u32 entry) { return x->pool.data + x->entries.data[entry].text; }
const char* name_kind_label(u8 kind);

// Case-insensitive match of `query` (a leading "0x" is ignored). Writes up to `max` entry indices to `out`, best
// first: exact name, then prefix, then a match at a word start (after _ ! : @ ? . or a camelCase hump), then any
// substring; ties by kind, shorter name, address. Returns the total number of matches.
u32 names_match(NameIndex* x, const char* query, u32* out, u32 max);
