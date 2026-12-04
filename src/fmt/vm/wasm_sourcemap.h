#pragma once
// WebAssembly Source Map v3 parser (VLQ mappings: Wasm file-offset columns -> source file:line).
#include "core/arena.h"
#include "core/types.h"

struct WasmSrcMapEntry {
    Rva rva;            // Wasm file offset (column in Wasm source map)
    u32 file_idx;       // index into WasmSourceMap::sources
    u32 line;           // 1-based source line number
};

struct WasmSourceMap {
    const char** sources;
    u32 source_count;
    WasmSrcMapEntry* entries;       // sorted by rva
    u32 entry_count;
};

// Safely resolves a relative path against `base_path`'s directory, rejecting URLs, absolute paths, and `..` traversal.
bool wasm_resolve_rel_path(const char* base_path, const char* rel, char* out, u32 cap);

// Parses a Source Map v3 JSON buffer into `out` (allocating strings and tables in `arena`).
bool wasm_sourcemap_parse(const u8* json, u64 size, WasmSourceMap* out, Arena* arena);

// Loads a sourceMappingURL (skips http:// / https://; supports data:application/json;base64,... and relative local
// files next to `wasm_path`) and parses it into `out`.
bool wasm_sourcemap_load(const char* wasm_path, const char* url, WasmSourceMap* out, Arena* arena);

// Looks up the source file and 1-based line covering `rva` (greatest entry with entry.rva <= rva).
bool wasm_sourcemap_line_at(const WasmSourceMap* sm, Rva rva, const char** file, u32* line);
