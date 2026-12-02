#pragma once
// Android binary resources (docs/MANAGED.md §3.3): the chunk format shared by binary XML (AndroidManifest.xml,
// res/**/*.xml) and resources.arsc — string pools (UTF-8 / UTF-16, both length encodings, style spans), typed values
// (Res_value) — and the binary XML reader: a flat node / attribute list, text XML output and attribute lookup by name
// or framework resource id.
//
// Malware ships binary XML that Android accepts but strict parsers reject (wrong chunk sizes, junk between chunks,
// odd attribute sizes, string offsets out of range, empty or bogus attribute names). The reader follows what the
// platform needs: every size is clipped to its parent, unknown chunks are skipped, a broken chunk ends the walk with a
// warning instead of failing, and attribute names fall back to the framework attribute table through the resource
// map (Android itself matches android: attributes by resource id).
#include "core/types.h"

struct Arena;

constexpr u32 AXML_NONE = 0xFFFFFFFFu;
constexpr u32 AXML_MAX_DEPTH = 256;         // element nesting kept (deeper elements are flattened)
constexpr const char* AXML_ANDROID_NS = "http://schemas.android.com/apk/res/android";

enum AxmlChunk : u16 {
    AXC_NULL = 0x0000, AXC_STRING_POOL = 0x0001, AXC_TABLE = 0x0002, AXC_XML = 0x0003,
    AXC_XML_START_NS = 0x0100, AXC_XML_END_NS = 0x0101, AXC_XML_START_ELEMENT = 0x0102, AXC_XML_END_ELEMENT = 0x0103,
    AXC_XML_CDATA = 0x0104, AXC_XML_RESOURCE_MAP = 0x0180,
    AXC_TABLE_PACKAGE = 0x0200, AXC_TABLE_TYPE = 0x0201, AXC_TABLE_TYPE_SPEC = 0x0202, AXC_TABLE_LIBRARY = 0x0203,
    AXC_TABLE_OVERLAYABLE = 0x0204, AXC_TABLE_OVERLAYABLE_POLICY = 0x0205, AXC_TABLE_STAGED_ALIAS = 0x0206,
};

enum AxmlValueType : u8 {
    AXV_NULL = 0x00, AXV_REFERENCE = 0x01, AXV_ATTRIBUTE = 0x02, AXV_STRING = 0x03, AXV_FLOAT = 0x04,
    AXV_DIMENSION = 0x05, AXV_FRACTION = 0x06, AXV_DYNAMIC_REFERENCE = 0x07, AXV_DYNAMIC_ATTRIBUTE = 0x08,
    AXV_INT_DEC = 0x10, AXV_INT_HEX = 0x11, AXV_INT_BOOLEAN = 0x12, AXV_COLOR_ARGB8 = 0x1C, AXV_COLOR_RGB8 = 0x1D,
    AXV_COLOR_ARGB4 = 0x1E, AXV_COLOR_RGB4 = 0x1F,
};

// ---- string pool ----

struct AxmlPool {
    const u8* chunk;            // the pool chunk (bounded by size)
    u32 size;
    u32 count;                  // strings
    u32 style_count;
    bool utf8;
    u32 offsets_at, styles_at;  // offsets of the index arrays inside the chunk
    u32 strings_at, style_data_at;
};
// Parses a string pool chunk (chunk = its header). False when it is not one; sizes are clipped.
bool axml_pool_init(const u8* chunk, u32 avail, AxmlPool* out);
// String `idx` as UTF-8 (UTF-16 converted; truncated). Returns the length; 0 + "" when idx is out of range.
u32 axml_pool_str(const AxmlPool* p, u32 idx, char* buf, u32 cap);
// Style spans of string `idx`: "b:0,3 i:9,14" (tag names from the pool). Returns the length (0 = none).
u32 axml_pool_style(const AxmlPool* p, u32 idx, char* buf, u32 cap);

// ---- typed values ----

struct AxmlValue {
    u8 type;                    // AxmlValueType
    u32 data;
};
// Value text in aapt2's style: 7, 0x00000002, true, #ff336699, 16.000000dp, 0.250000%, @0x7f0c0000, ?0x01010000,
// "text" (strings from `pool`, quoted when `quote`). Returns the length.
u32 axml_value_text(const AxmlValue& v, const AxmlPool* pool, bool quote, char* buf, u32 cap);
// Complex (dimension / fraction) value as a float.
float axml_complex_value(u32 data);

// ---- binary XML ----

enum AxmlNodeKind : u8 { AXN_ELEMENT, AXN_TEXT };

struct AxmlNode {
    u8 kind;                    // AxmlNodeKind
    u32 line;
    u32 ns, name;               // pool indices (AXML_NONE: none); AXN_TEXT: name = the text
    u32 parent;                 // node index, AXML_NONE for top-level nodes
    u32 first_child, next;      // tree links (AXML_NONE-terminated)
    u32 first_attr, attr_count;
    u32 depth;
    u32 ns_first, ns_count;     // namespace declarations opened right before this element (AxmlDoc.nss)
};

struct AxmlAttr {
    u32 ns, name;               // pool indices
    u32 res_id;                 // framework / app attribute id from the resource map (0 = none)
    u32 raw;                    // raw string value (pool index, AXML_NONE)
    AxmlValue value;
};

struct AxmlNs {
    u32 prefix, uri;            // pool indices
    u32 line;
};

struct AxmlDoc {
    AxmlPool pool;
    const u32* res_map; u32 res_count;      // resource ids of the first pool strings (unaligned-safe copy in the arena)
    AxmlNode* nodes; u32 node_count;
    AxmlAttr* attrs; u32 attr_count;
    AxmlNs* nss; u32 ns_count;
    char warnings[256];
};

// Parses binary XML. False only when nothing usable was found (no XML chunk / no string pool / no element).
bool axml_parse(const u8* d, u64 n, Arena* arena, AxmlDoc* out);
bool axml_detect(const u8* d, u64 n);       // 03 00 08 00 header (or a string pool first, as some packers write)

// Attribute name as UTF-8: the framework name for android: ids (android_attrs.inc) when the pool name is empty or
// differs, else the pool string. Returns the length.
u32 axml_attr_name(const AxmlDoc* d, const AxmlAttr* a, char* buf, u32 cap);
// Is the attribute in the android namespace (by URI or, without one, by a 0x0101xxxx resource id)?
bool axml_attr_is_android(const AxmlDoc* d, const AxmlAttr* a);
// Element name, namespace URI (or "").
u32 axml_node_name(const AxmlDoc* d, u32 node, char* buf, u32 cap);
// The attribute of `node` named `name` (android: attributes first by framework id, then by pool name), or null.
const AxmlAttr* axml_find_attr(const AxmlDoc* d, u32 node, const char* name);
// Value of an attribute as text (strings unquoted, raw string preferred); `resolve` (optional) names references.
typedef u32 (*AxmlResolveFn)(void* user, u32 res_id, char* buf, u32 cap);
u32 axml_attr_text(const AxmlDoc* d, const AxmlAttr* a, char* buf, u32 cap, AxmlResolveFn resolve = nullptr, void* user = nullptr);
// Name of a framework attribute id (0x0101xxxx), or null.
const char* axml_android_attr(u32 res_id);

// Text XML of the whole document (UTF-8, indented by 2). The buffer is malloc'd (free() it); *len gets its length.
char* axml_to_xml(const AxmlDoc* d, u64* len, AxmlResolveFn resolve = nullptr, void* user = nullptr);
// aapt2 `dump xmltree`-style text (N: / E: / A: / T: lines), malloc'd. Used by the tests and the `xml --tree` view.
char* axml_to_tree(const AxmlDoc* d, u64* len);
