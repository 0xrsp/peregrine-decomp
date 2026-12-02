#pragma once
// Manifests, metadata tables and resources (docs/MANAGED.md §2.6): three provider kinds, each added from the format's
// own file with a registration macro. The `manifest`, `metadata` and `resources` command rows (api/cmds_managed.cpp)
// are generic over them: CLI text, JSON and MCP output are generated, never written per format.
//
//   MF_MANIFEST_REGISTER(row)   builds part of one MfDoc (section -> key -> value / list) for an opened program
//   MF_TABLES_REGISTER(row)     raw tables with static column descriptors (.NET metadata, MSI tables, dex sections,
//                               wasm sections, constant pool, Inno entries, NSIS commands ...)
//   MF_RES_REGISTER(row)        embedded resources (.NET manifest resources, arsc, jar resources, PE resources)
//
// Providers see an MfSource: the loaded image (+ module tables in img->vm) and the program's containers (payloads of a
// native program, or the container a bundle came from). They parse on demand into src->arena.
#include "fmt/container.h"
#include "core/vec.h"

struct Arena;

struct MfSource {
    const Image* img;
    const ContainerList* payloads; u32 payload_count;   // Program.payloads
    const char* path;           // file path (UTF-8), for messages
    Arena* arena;               // scratch for the request (freed after the command)
};

// ---- manifest document ----

enum MfNodeKind : u8 { MFN_SECTION, MFN_VALUE, MFN_LIST };
constexpr u32 MF_ROOT = 0;

struct MfNode {
    const char* key;            // section name / key; list items: null
    const char* value;          // MFN_VALUE / list items; else null
    u32 parent, first_child, last_child, next;   // MF_NONE-terminated sibling chain
    u8 kind;                    // MfNodeKind
};
constexpr u32 MF_NONE = 0xFFFFFFFFu;

struct MfDoc {
    Arena* arena;               // strings
    Vec<MfNode> nodes;          // nodes[0] = the root section
};

void mf_init(MfDoc* d, Arena* arena);
void mf_free(MfDoc* d);
// Children of `parent` (a section or the root). Returns the node id (MF_NONE when out of memory).
u32 mf_section(MfDoc* d, u32 parent, const char* name);
u32 mf_list(MfDoc* d, u32 parent, const char* key);
u32 mf_kv(MfDoc* d, u32 parent, const char* key, const char* value);
u32 mf_kvf(MfDoc* d, u32 parent, const char* key, const char* fmt, ...);
u32 mf_item(MfDoc* d, u32 list, const char* value);         // list item
u32 mf_itemf(MfDoc* d, u32 list, const char* fmt, ...);
// Existing child of `parent` with this key (sections: reuse one another provider created), MF_NONE if none.
u32 mf_find(const MfDoc* d, u32 parent, const char* key);
// Section `name` under parent, created when missing.
u32 mf_section_get(MfDoc* d, u32 parent, const char* name);

struct MfManifestProvider {
    const char* name;           // "Java MANIFEST.MF", "AndroidManifest.xml"
    u8 order;                   // smaller first (0 = image basics, 100 = formats, 200 = containers)
    // Adds sections for what it recognizes; false when nothing applied.
    bool (*build)(const MfSource* src, MfDoc* doc);
};

// ---- metadata tables ----

enum MfColType : u8 {
    MFC_U64,                    // decimal
    MFC_I64,
    MFC_HEX,                    // 0x...
    MFC_RVA,                    // an image address: shown as VA, RVA_NONE as "-"
    MFC_STR,
};

struct MfColumn {
    const char* name;
    u8 type;                    // MfColType
    i8 width;                   // text width hint (negative = left-aligned), 0 = auto
};

struct MfCell {
    u64 num;                    // numeric columns
    const char* str;            // MFC_STR (may point into the buffer handed to `cell`); null = ""
};

struct MfTableDesc {
    const char* name;           // "TypeDef", "constant_pool", "File" (matched case-insensitively by --table)
    const char* help;           // one line
    const MfColumn* cols; u32 col_count;
    u32 (*rows)(const MfSource* src, void* state);
    // Fills one cell; `buf` (cap bytes) may hold the string. False = empty cell.
    bool (*cell)(const MfSource* src, void* state, u32 row, u32 col, MfCell* out, char* buf, u32 cap);
};
#define MF_COLS(c) c, (u32)ARRAY_COUNT(c)

// A table whose schema comes from the file (MSI: _Tables / _Columns): its own state for `rows` / `cell`.
struct MfDynTable {
    MfTableDesc desc;           // name / cols in src->arena
    void* state;
};

struct MfTableProvider {
    const char* name;           // ".NET metadata", "MSI"
    bool (*applies)(const MfSource* src);
    void* (*open)(const MfSource* src);         // parsed state in src->arena (null allowed when not needed)
    const MfTableDesc* tables; u32 table_count;
    // Optional: tables known only after `open` (listed after the static ones). Returns the count, `*out` in src->arena.
    u32 (*dyn_tables)(const MfSource* src, void* state, const MfDynTable** out);
};

// ---- resources ----

struct MfResource {
    const char* name;           // "MyApp.Properties.Resources.resources", "res/layout/main.xml", "ICON/1/1033"
    const char* type;           // provider's kind ("manifest resource", "RCDATA", "arsc string")
    const u8* data; u64 size;   // bytes when available (null: listed only)
    Rva rva;                    // inside the image, RVA_NONE
    const char* note;           // short value / description, or null
};

struct MfResList {
    Vec<MfResource> items;
    Arena* arena;
};
bool mf_res_add(MfResList* l, const MfResource& r);

struct MfResProvider {
    const char* name;           // "PE resources", ".NET manifest resources"
    bool (*applies)(const MfSource* src);
    bool (*list)(const MfSource* src, MfResList* out);
};

// ---- registration ----

struct MfReg {
    const void* desc;
    u8 kind;                    // 0 manifest, 1 tables, 2 resources
    MfReg* next;
};
void mf_register(MfReg* r);
struct MfAutoReg {
    MfAutoReg(MfReg* r) { mf_register(r); }
};
#define MF_MANIFEST_REGISTER(desc)                                   \
    static MfReg desc##_mf_reg = { &desc, 0, nullptr };              \
    static MfAutoReg desc##_mf_auto(&desc##_mf_reg)
#define MF_TABLES_REGISTER(desc)                                     \
    static MfReg desc##_mf_reg = { &desc, 1, nullptr };              \
    static MfAutoReg desc##_mf_auto(&desc##_mf_reg)
#define MF_RES_REGISTER(desc)                                        \
    static MfReg desc##_mf_reg = { &desc, 2, nullptr };              \
    static MfAutoReg desc##_mf_auto(&desc##_mf_reg)

u32 mf_manifest_count();
const MfManifestProvider* mf_manifest_at(u32 i);           // sorted by order, then name
u32 mf_tables_count();
const MfTableProvider* mf_tables_at(u32 i);                // sorted by name
u32 mf_res_count();
const MfResProvider* mf_res_at(u32 i);                     // sorted by name

// Runs every manifest provider into `doc`. Returns how many contributed.
u32 mf_build_manifest(const MfSource* src, MfDoc* doc);
// Text of a cell: numbers formatted by column type (VA = img->base + rva). Returns buf.
const char* mf_cell_text(const MfSource* src, const MfColumn* col, const MfCell* c, char* buf, u32 cap);
