#pragma once
// Shared helpers for the script-runtime wrappers (docs/MANAGED.md §3.12–3.14, notes in docs/notes/mg-jsmisc.md):
// Node SEA, pkg, nexe, Bun, Deno, Electron asar (node_*.cpp, asar.cpp), Perl PAR::Packer (par.cpp) and Ruby OCRA /
// OCRAN (ocra.cpp). Each format is one file with a CT_REGISTER row (+ a manifest provider); this header holds the entry
// list builder, member classification, the PE runtime version lookup and the package.json manifest section they share.
#include "fmt/ct.h"
#include "fmt/mf.h"
#include "core/vec.h"
#include <string.h>

struct Arena;
struct JsonDoc;

// Growable entry list; node_list_finish copies it into the arena as the ContainerList's entries.
struct NodeListBuf {
    Vec<ContainerEntry> e;
    Arena* arena;
    bool oom;
};
constexpr u32 NODE_MAX_ENTRIES = 1u << 20;

void node_list_init(NodeListBuf* b, Arena* arena);
// Appends an entry (path copied into the arena, '\' turned into '/', leading "./" and '/' dropped, depth from the
// number of '/'). Returns the entry index or CE_NONE (too many entries / out of memory).
u32 node_add(NodeListBuf* b, const char* path, u32 path_len, u64 size, u64 packed, u64 offset, u8 flags, const u8* data,
             const char* label);
// Moves the entries into out->entries / count (frees the buffer). False when out of memory.
bool node_list_finish(NodeListBuf* b, ContainerList* out);
void node_list_free(NodeListBuf* b);

// CE_IMAGE / CE_VM / CE_CONTAINER from a member's first bytes (0 = plain data / text).
u8 node_classify(const u8* p, u64 n);

// "22.23.1" from a PE program's version resource (ProductVersion, else FileVersion, else the fixed version); false for
// non-PE images or when there is none. Parses the resources on first use (in->pe).
bool node_pe_version(CtProbeIn* in, char* out, u32 cap);

// First occurrence of `needle` in [p, p + n), or null.
const u8* node_memmem(const u8* p, u64 n, const char* needle, u32 len);
// node_memmem for a marker stored with every byte + 1, so the marker text never appears in our own binary (otherwise
// Peregrine would detect itself as a perl2exe / Tebako program). At most 63 bytes.
const u8* node_memmem_masked(const u8* p, u64 n, const char* masked);
// Last occurrence of `needle` in [p, p + n), or null.
const u8* node_memrmem(const u8* p, u64 n, const char* needle, u32 len);

inline u64 node_rd64(const u8* p) { u64 v; memcpy(&v, p, 8); return v; }
inline u32 node_rd32(const u8* p) { u32 v; memcpy(&v, p, 4); return v; }
inline u32 node_rd32be(const u8* p) { return (u32)p[0] << 24 | (u32)p[1] << 16 | (u32)p[2] << 8 | p[3]; }

// Index of the entry whose path is `name` or ends in "/name" with the fewest '/' outside node_modules (CE_NONE if none).
u32 node_find_shallow(const ContainerList* l, const char* name);
// Bytes of one member (container_extract with a cap); false when it can't be read.
bool node_member_bytes(const ContainerList* l, u32 index, Arena* arena, u64 cap, const u8** out, u64* out_size);
// package.json of the list (shallowest one): name, version, description, main, bin, dependencies under a
// "package.json" section of `parent`. False when there is none or it does not parse.
bool node_manifest_package_json(const ContainerList* l, MfDoc* doc, u32 parent, Arena* arena);
// String member of a JSON object (empty string when missing).
const char* node_json_str(const JsonDoc* d, u32 obj, const char* key);
