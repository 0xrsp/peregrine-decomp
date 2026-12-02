#pragma once
// Test helpers for the installer readers (tests/test_msi*.cpp, tests/test_cab*.cpp): a compound-file writer and an MSI
// database writer (synthetic inputs for 512 / 4096-byte sectors, DIFAT, long strings, broken chains), file reading,
// SHA-256 hex, and the ground-truth dumps of tools/managed_fixtures_b (msi_dump.ps1 *.tables.txt, *.cab.txt).
#include "core/types.h"

// ---- compound file writer ----

struct TmCfbNode {
    const char* name;           // ASCII name (ignored when wname is set)
    const u16* wname; u32 wlen; // raw UTF-16 name (MSI-encoded names)
    u8 type;                    // CFB_STREAM / CFB_STORAGE
    i32 parent;                 // index into the node array, -1 = root
    const u8* data; u32 size;
};
struct TmCfbOpts {
    u32 shift;                  // 9 (v3) or 12 (v4)
    bool reverse_chains;        // big streams' sectors linked back to front (non-contiguous chains)
    bool left_chain;            // siblings linked through `left` instead of `right`
    const u8* root_clsid;       // 16 bytes or null
};
// Builds the file (malloc'd; free()). Node i becomes directory entry i + 1.
u8* tm_cfb_build(const TmCfbNode* nodes, u32 n, const TmCfbOpts& o, u64* out_size);

// ---- MSI database writer ----

// MSI stream-name packing (U+3800..U+4840); returns the UTF-16 length.
u32 tm_msi_encode(const char* name, bool table, u16* out, u32 cap);

struct TmMsiCol { const char* name; u16 type; };         // raw _Columns type (0x1D48 = S72 key ...)
struct TmMsiTable {
    const char* name;
    const TmMsiCol* cols; u32 col_count;
    const char* const* cells;   // rows * cols cells as text ("" = null; ints in decimal)
    u32 rows;
};
struct TmMsiStream { const char* name; const u8* data; u32 size; };
// A package database (root CLSID {000C1084-...}) with these tables and extra root streams.
u8* tm_msi_build(const TmMsiTable* tables, u32 nt, const TmMsiStream* streams, u32 ns, bool long_refs, u32 shift,
                 u64* out_size);

// ---- files / truth ----

u8* tm_read_file(const char* path, u64* size);
void tm_sha256_hex(const u8* d, u64 n, char out[65]);

// A dump file split into lines (in place).
struct TmLines {
    char* text;
    char** lines; u32 count;
};
bool tm_lines_load(const char* path, TmLines* out);
void tm_lines_free(TmLines* l);
// Lines of a "[name]..." section after its header line (up to the next '[' line). Returns the first index, count in *n.
u32 tm_lines_section(const TmLines* l, const char* header_prefix, u32* n);
