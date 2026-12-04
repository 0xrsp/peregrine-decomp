#pragma once
// .NET NativeAOT runtime metadata (docs/MANAGED.md §3.6): the ReadyToRun module header and
// its sections, rehydration of the dehydrated data (MethodTables, frozen objects) into the image, MethodTables,
// frozen string literals, type names from the reflection metadata and method names from the stack-trace map.
// Layouts are pinned per .NET major version (8 / 9 / 10) through the module header's major version.
#include "core/types.h"

struct Arena;
struct Image;
struct TypeTable;
struct DebugTypes;

// ReadyToRunSectionType ids of NativeAOT modules (stable across versions; 300 + n are ReflectionMapBlob n).
enum NaoSectionId : i32 {
    NAO_SEC_GC_STATICS = 201,
    NAO_SEC_THREAD_STATICS = 202,
    NAO_SEC_TYPE_MANAGER = 204,
    NAO_SEC_EAGER_CCTOR = 205,
    NAO_SEC_FROZEN = 206,               // frozen objects (string literals, preinitialized arrays)
    NAO_SEC_DEHYDRATED = 207,           // command stream that rebuilds MethodTables etc. at startup
    NAO_SEC_THREAD_STATIC_OFFSETS = 208,
    NAO_SEC_IMPORT_TABLES = 212,
    NAO_SEC_MODULE_INITIALIZERS = 213,
    NAO_SEC_BLOB_BASE = 300,            // 300 + NaoBlob
};

enum NaoBlob : i32 {                    // ReflectionMapBlob
    NAO_BLOB_TYPE_MAP = 1,              // MethodTable -> TypeDefinition handle (hashtable)
    NAO_BLOB_INVOKE_MAP = 6,            // reflection-enabled methods -> entrypoint / handle
    NAO_BLOB_VIRTUAL_INVOKE_MAP = 7,    // reflection-enabled virtual methods -> vtable slot
    NAO_BLOB_COMMON_FIXUPS = 8,         // external references (32-bit relative pointers) used by TYPE_MAP
    NAO_BLOB_METADATA = 13,             // native-format reflection metadata
    NAO_BLOB_TYPE_TEMPLATE_MAP = 21,    // generic type template -> NativeLayoutInfo offset
    NAO_BLOB_STACKTRACE_METADATA = 26,  // stack-trace metadata of old builds (unused since .NET 8: shares 13)
    NAO_BLOB_STACKTRACE_MAP = 27,       // method entry -> owning type / name / signature
    NAO_BLOB_NATIVE_LAYOUT_INFO = 30,   // native layout signatures
    NAO_BLOB_NATIVE_REFERENCES = 31,    // relative pointers referenced by GenericsHashtable
    NAO_BLOB_GENERICS_HASHTABLE = 32,   // generic instantiation MethodTables (hashtable)
};
inline i32 nao_blob_section(i32 blob) { return (i32)NAO_SEC_BLOB_BASE + blob; }

struct NaoSection {
    i32 id;
    u32 flags;                          // 1 = HasEndPointer
    Rva start;
    u32 size;                           // 0 when the section has no end pointer
};

enum NaoMtFlags : u32 {                 // MethodTable::Flags (the parts used here)
    NAO_MT_KIND_MASK = 0x00030000,      // 0 canonical, 1 function pointer, 2 parameterized (arrays...), 3 generic def
    NAO_MT_HAS_COMPONENT_SIZE = 0x80000000,
    NAO_MT_IS_GENERIC = 0x02000000,
    NAO_MT_ELEMENT_TYPE_MASK = 0x7C000000,
};

struct NaoMethodTable {
    Rva rva;
    u32 flags;                          // MethodTable::Flags (low 16 bits = component size when HAS_COMPONENT_SIZE)
    u32 base_size;
    Rva related;                        // base type (canonical) / element type (parameterized), RVA_NONE if none
    u16 slots, ifaces;                  // vtable slots follow the 24-byte (x64) header, then interface pointers
    const char* name;                   // from the reflection metadata, null when trimmed / unknown
};

struct NaoString {                      // frozen System.String literal
    Rva obj;                            // object reference (points at its MethodTable pointer)
    Rva chars;                          // first UTF-16 character
    u32 len;                            // characters
};

struct NaoMethod {                      // stack-trace or InvokeMap metadata entry
    Rva rva;
    const char* name;                   // "Namespace.Type::Method"
};

struct NaoVSlot {                       // virtual slot name recovered from VirtualInvokeMap (blob 7)
    Rva mt;
    u16 slot;
    u16 _pad;
    const char* name;                   // short method name ("Foo")
};

struct NaoInfo {
    u8 dotnet;                          // .NET major version (7, 8, 9, 10), 0 = unknown module-header version
    char version[48];                   // exact runtime version when the image carries it ("10.0.15"), else ""
    u16 rtr_major, rtr_minor;           // module header version
    u16 dbg_major, dbg_minor;           // DotNetRuntimeDebugHeader contract version (0 = no header export)
    Rva debug_header;                   // RVA_NONE without the export
    Rva rtr;                            // module header
    NaoSection* secs; u32 sec_count;
    Rva hydrated; u32 hydrated_size;    // rehydrated MethodTable region (bss in the file, filled by nao_open)
    bool hydrated_written;              // the region was zero and now holds the rebuilt data
    Rva* ptr_sites; u32 ptr_site_count; // pointer fields written by rehydration (sorted): relocation-like sites
    NaoMethodTable* mts; u32 mt_count;  // sorted by rva
    u32 named_types;
    u32 generic_named_types;            // generic instantiations named recursively
    NaoString* strs; u32 str_count;     // sorted by obj
    u32 frozen_objects;
    NaoMethod* methods; u32 method_count;               // sorted by rva (StackTraceMap entries)
    NaoMethod* invoke_methods; u32 invoke_method_count; // sorted by rva (InvokeMap / VirtualInvokeMap entries)
    NaoVSlot* vslots; u32 vslot_count;                  // sorted by (mt, slot)
    u32 metadata_size;
    Rva string_mt;                      // System.String MethodTable, RVA_NONE when not found
    char warnings[256];
};

// Recognizes a NativeAOT image (PE with the ReadyToRun module header; the debug-header export is optional) and
// parses it. Rehydrates the dehydrated data into img->mem when that region is still zero-filled (it is bss in the
// file, so this is what the runtime does at startup), then reads MethodTables, frozen strings and names. Arrays
// and names live in `arena`. False when the image isn't NativeAOT.
bool nao_open(NaoInfo* n, Arena* arena, Image* img);
const NaoSection* nao_section(const NaoInfo* n, i32 id);
const NaoMethodTable* nao_mt_at(const NaoInfo* n, Rva rva);
const char* nao_vslot_name(const NaoInfo* n, Rva mt, u16 slot);
const char* nao_section_name(i32 id);      // "FrozenObjectRegion", "Blob:TypeMap", ... or null
// Converts NativeAOT MethodTables into `<Type>_vtable` and `<Type>` structs (`__mt`) in `t`.
bool nao_types_build(TypeTable* t, const NaoInfo* n, const Image* img, DebugTypes* out);

// ---- low-level decoders (exposed for tests) ----

// Native-format compressed unsigned / signed integers (1-5 bytes, low bits = length). Bytes used, 0 if truncated.
u32 nao_read_unsigned(const u8* p, const u8* end, u32* out);
u32 nao_read_signed(const u8* p, const u8* end, i32* out);
// Runs the dehydrated-data command stream src[0..len) (len includes the leading 32-bit relative pointer to the
// destination; the fixup table of 32-bit relative pointers follows the stream) against an image laid out at
// `mem` (mem_size bytes, preferred base `base`, pointers `ptr_size` bytes). Writes only when `write`; reports the
// destination range and calls `site` for every pointer-sized field it fills. False on a malformed stream.
bool nao_rehydrate(u8* mem, u32 mem_size, u64 base, u32 ptr_size, Rva src, u32 len, bool write, Rva* dest_out,
                   u32* dest_size, void (*site)(void* user, Rva rva), void* user);
