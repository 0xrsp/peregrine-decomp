#pragma once
// Unity IL2CPP (docs/MANAGED.md §3.5, M18): global-metadata.dat reader (metadata versions 24.0 - 39, table-driven
// record layouts), g_CodeRegistration / g_MetadataRegistration located in the native image, and what they give the
// existing x86 pipeline: method bodies named `Namespace.Class$$Method`, metadata-usage globals (`StringLiteral_N`,
// `Class_TypeInfo`, `Method$...`), field offsets and prototypes for the type table (il2_types.cpp).
// Written from the format description (Unity's libil2cpp headers per version); every offset / count read from the
// metadata file or the image is bounds-checked, malformed input leaves the native analysis as it was plus a warning.
#include "core/types.h"
#include "zc/arena.h"
#include "zc/file.h"
#include "zc/vec.h"

struct Image;
struct Program;
struct TypeTable;
struct DebugTypes;

constexpr u32 IL2_SANITY = 0xFAB11BAFu;
constexpr i32 IL2_NO_OFFSET = (i32)0x80000000;    // il2_field_offset: unknown

// ---- metadata file (il2_meta.cpp) ----

// Sections of the metadata header (offset / size pairs); which ones exist depends on the version.
enum Il2Sec : u8 {
    IL2S_STRLIT, IL2S_STRLIT_DATA, IL2S_STRING, IL2S_EVENTS, IL2S_PROPERTIES, IL2S_METHODS, IL2S_PARAM_DEFVALS,
    IL2S_FIELD_DEFVALS, IL2S_DEFVAL_DATA, IL2S_FIELD_MARSHAL, IL2S_PARAMS, IL2S_FIELDS, IL2S_GENERIC_PARAMS,
    IL2S_GENERIC_CONSTRAINTS, IL2S_GENERIC_CONTAINERS, IL2S_NESTED, IL2S_INTERFACES, IL2S_VTABLE, IL2S_IFACE_OFFSETS,
    IL2S_TYPEDEFS, IL2S_RGCTX, IL2S_IMAGES, IL2S_ASSEMBLIES, IL2S_USAGE_LISTS, IL2S_USAGE_PAIRS, IL2S_FIELD_REFS,
    IL2S_REF_ASSEMBLIES, IL2S_ATTR_INFO, IL2S_ATTR_TYPES, IL2S_ATTR_DATA, IL2S_ATTR_RANGES, IL2S_UVC_TYPES,
    IL2S_UVC_RANGES, IL2S_WINRT_NAMES, IL2S_WINRT_STRINGS, IL2S_EXPORTED, IL2S_COUNT
};

struct Il2TypeDef {
    u32 name, ns;                   // identifier string offsets
    i32 byval_type;                 // Il2CppType index (binary types[] table)
    i32 declaring, parent, element; // Il2CppType indices (-1 = none)
    i32 generic_container;
    u32 flags;                      // TypeAttributes
    i32 field_start, method_start, nested_start;
    u16 field_count, method_count, nested_count, vtable_count;
    u32 bitfield;                   // bit 0 valuetype, bit 1 enum
    u32 token;
    u32 image;                      // computed: owning image
    u32 outer;                      // computed: declaring typedef (from the nested-type lists), ~0u = none
};

struct Il2Method {
    u32 name;
    i32 declaring;                  // typedef index
    i32 ret_type;                   // Il2CppType index
    i32 param_start;
    i32 generic_container;
    i32 method_index;               // <= 24.1: index into CodeRegistration.methodPointers, else -1
    u32 token;
    u16 flags, iflags, slot, param_count;
};

struct Il2Param { u32 name; u32 token; i32 type; };
struct Il2Field { u32 name; i32 type; u32 token; };
struct Il2ImageDef { u32 name; i32 assembly; i32 type_start; u32 type_count; i32 entry_point; u32 token; };
struct Il2StrLit { u32 len; i32 data; };
struct Il2FieldRef { i32 type; i32 field; };
struct Il2UsagePair { u32 dest, src; };
struct Il2UsageList { u32 start, count; };
struct Il2GenericParam { i32 owner; u32 name; i16 cstart, ccount; u16 num, flags; };
struct Il2FieldDefVal { i32 field; i32 type; i32 data; };

struct Il2Meta {
    const u8* data; u64 size;
    u32 raw_version;                // as stored (16..24, 27, 29, 31, 35, 38, 39, 104+)
    u16 ver;                        // layout chosen by validation, version * 10 (160..230, 240..244, 270..390, 1040+)
    u8 isz[4];                      // 38+: byte widths of TypeIndex, TypeDefinitionIndex, GenericContainerIndex,
                                    // ParameterIndex fields (4 before 38)
    u32 sec_off[IL2S_COUNT], sec_size[IL2S_COUNT];  // 0 / 0 when absent in this version
    Il2TypeDef* types; u32 type_count;
    Il2Method* methods; u32 method_count;
    Il2Param* params; u32 param_count;
    Il2Field* fields; u32 field_count;
    Il2ImageDef* images; u32 image_count;
    Il2StrLit* strlits; u32 strlit_count;
    Il2FieldRef* field_refs; u32 field_ref_count;
    Il2UsagePair* usage_pairs; u32 usage_pair_count;    // <= 24.5
    Il2UsageList* usage_lists; u32 usage_list_count;
    Il2GenericParam* gparams; u32 gparam_count;
    Il2FieldDefVal* field_defvals; u32 field_defval_count;
    i32* nested; u32 nested_count;                      // typedef indices
    char warnings[256];
};

// Parses a metadata file held in memory (data must outlive `m`; tables go into `arena`). Auto-probes light
// obfuscation (single/4-byte XOR, shifted header <= 256 B) validated by full layout check. False with an
// actionable error (entropy/magic) for strong encryption, unsupported version, or mismatched layout.
bool il2_meta_parse(Il2Meta* m, Arena* arena, const u8* data, u64 size, char* err, u32 err_cap);
// Identifier (UTF-8, NUL-terminated inside the string section) or "" when out of range.
const char* il2_meta_str(const Il2Meta* m, u32 off);
// String literal text (not NUL-terminated): pointer + length, false when out of range.
bool il2_meta_literal(const Il2Meta* m, u32 index, const char** text, u32* len);
// Decodes an integer field default value (enum constants; handles v29+ Unity compressed int32/uint32 encoding).
bool il2_field_defval_int(const Il2Meta* m, u32 field_index, u8 elem_type, i64* out);
// Version text: "24.2", "29", "104", ... (layout version; binary-side refinement in Il2Info.ver).
const char* il2_ver_text(u16 ver, char* buf, u32 cap);

// ---- image side (il2_bin.cpp) ----

enum Il2UsageKind : u8 { IL2U_INVALID, IL2U_TYPEINFO, IL2U_TYPE, IL2U_METHODDEF, IL2U_FIELDINFO, IL2U_STRING,
                         IL2U_METHODREF, IL2U_FIELDRVA };

struct Il2Usage {                   // a metadata-usage global: a slot the runtime fills on first use
    Rva slot;
    u8 kind;                        // Il2UsageKind
    u32 index;                      // into the kind's table (types / methods / field refs / literals / method specs)
};

struct Il2GenericFn {               // generic method instantiation with its own body
    Rva rva;
    u32 method;                     // generic method definition
    u32 class_inst, method_inst;    // generic-inst indices (~0u = none)
};

// Il2CppType as read from the image (the binary's types[] table).
struct Il2Ty {
    u64 data;                       // typedef index (CLASS / VALUETYPE), element Il2CppType* (PTR / SZARRAY), ...
    u32 attrs;                      // field / parameter attributes
    u8 type;                        // Il2CppTypeEnum
    bool byref;
};

enum Il2TypeEnum : u8 {
    IL2T_END = 0, IL2T_VOID = 1, IL2T_BOOLEAN, IL2T_CHAR, IL2T_I1, IL2T_U1, IL2T_I2, IL2T_U2, IL2T_I4, IL2T_U4, IL2T_I8,
    IL2T_U8, IL2T_R4, IL2T_R8, IL2T_STRING, IL2T_PTR, IL2T_BYREF, IL2T_VALUETYPE, IL2T_CLASS, IL2T_VAR, IL2T_ARRAY,
    IL2T_GENERICINST, IL2T_TYPEDBYREF, IL2T_I = 0x18, IL2T_U = 0x19, IL2T_FNPTR = 0x1B, IL2T_OBJECT = 0x1C,
    IL2T_SZARRAY = 0x1D, IL2T_MVAR = 0x1E,
};

struct Il2Info {
    Arena arena;
    Il2Meta meta;
    const Image* img;               // the program's image (not owned)
    MappedFile map;                 // the metadata file when it was opened by path (else meta.data is the caller's)
    char path[1024];                // metadata file (UTF-8), "" for a buffer
    char unity_version[32];         // from <Game>_Data/globalgamemanagers / UnityPlayer.dll, "" = unknown
    u16 ver;                        // refined version * 10 (binary side: 24.2 vs 24.5, 27.0 vs 27.2, 29 vs 29.1)
    u16 code_reg_layout;            // CodeRegistration layout used (311 = 31 with the 29.1 unresolved-call fields)
    u64 code_reg, meta_reg;         // VAs of g_CodeRegistration / g_MetadataRegistration (0 = not found)
    u64 code_modules;               // VA of the codeGenModules array (24.2+)
    // MetadataRegistration tables (VAs, counts)
    u64 types_va; u32 bin_type_count;
    u64 field_offsets_va, type_sizes_va;
    u64 generic_insts_va; u32 generic_inst_count;
    u64 generic_methods_va; u32 generic_method_count;    // Il2CppGenericMethodFunctionsDefinitions
    u64 method_specs_va; u32 method_spec_count;
    u64 generic_ptrs_va; u32 generic_ptr_count;          // CodeRegistration.genericMethodPointers
    u32 gm_entry_size;              // 12 or 16 (adjustor thunk index from 24.5 / 27.1)
    Rva* type_rva;                  // bin_type_count: RVA of each Il2CppType (RVA_NONE when bad)
    Rva* method_rva;                // meta.method_count: body RVA or RVA_NONE
    Il2Usage* usages; u32 usage_count;
    Il2GenericFn* generic_fns; u32 generic_fn_count;
    u32 named_methods;              // methods with a body
    f64 parse_ms, locate_ms;
    char warnings[512];
};

// Locates the registrations in `img` and fills the image-side tables of `info` (meta already parsed). False when
// neither registration is found (warning set); partial results (e.g. names without field offsets) still return true.
bool il2_locate(Il2Info* info, const Image* img);
// Bounded Zydis walk from il2cpp_init / .CRT$XCU / .init_array to locate g_CodeRegistration / g_MetadataRegistration
// even without parsed metadata (partial analysis on encrypted metadata, or fallback when data scan misses).
bool il2_locate_from_init(const Image* img, u64* code_reg_out, u64* meta_reg_out);
// Enumerant name of enum typedef `td` matching integer `value`, or null if none.
const char* il2_enum_const_name(const Il2Info* info, u32 td, i64 value);
bool il2_read_type(const Il2Info* info, u32 type_index, Il2Ty* out);
bool il2_read_type_at(const Il2Info* info, u64 va, Il2Ty* out);
// typedef index of a CLASS / VALUETYPE / GENERICINST type, ~0u otherwise.
u32 il2_type_typedef(const Il2Info* info, const Il2Ty* t);
// Field offset of field `i` (0-based inside the type) of typedef `td`; IL2_NO_OFFSET when unknown.
i32 il2_field_offset(const Il2Info* info, u32 td, u32 i);
// Il2CppTypeDefinitionSizes of a typedef: instance size (0 = unknown).
u32 il2_instance_size(const Il2Info* info, u32 td);
bool il2_generic_inst(const Il2Info* info, u32 inst, u64* argv_va, u32* argc);

// ---- names (il2_names.cpp) ----

// Full C# name of a typedef ("UnityEngine.Transform", nested "Game.Player.Stats").
const char* il2_type_name(const Il2Info* info, u32 td, char* buf, u32 cap);
// Display text of an Il2CppType ("int", "string", "Game.Player", "List`1<int>", "float[]").
const char* il2_ty_text(const Il2Info* info, const Il2Ty* t, char* buf, u32 cap, u32 depth = 0);
// Symbol for a method body: "Namespace.Class$$Method".
const char* il2_method_name(const Il2Info* info, u32 method, char* buf, u32 cap);
// Symbol for a generic method body: "Namespace.List`1<int>$$Add" ("Type<args>$$Method<args>").
const char* il2_generic_name(const Il2Info* info, const Il2GenericFn* g, char* buf, u32 cap);
// Name of a usage global ("StringLiteral_12", "Game.Player_TypeInfo", "Method$Game.Player.Create()", ...).
const char* il2_usage_name(const Il2Info* info, const Il2Usage* u, char* buf, u32 cap);
// C identifier of a typedef's full name (`.` / `<` / `` ` `` ... -> `_`); not unique (il2_types.cpp adds suffixes).
const char* il2_c_name(const Il2Info* info, u32 td, char* buf, u32 cap);

// ---- program integration (il2_program.cpp) ----

// Finds the metadata next to the binary (<dir>/<Game>_Data/il2cpp_data/Metadata/global-metadata.dat, also
// <dir>/global-metadata.dat and <dir>/Data/Managed/Metadata/global-metadata.dat) or uses `metadata_path`, parses it,
// locates the registrations and adds SYM_DEBUG names + seeds to the program. Only for PE / ELF x86 / x64 images
// that look like IL2CPP (exports / strings) unless a path is given. Writes a warning into the image warnings when a
// metadata file exists but can't be used.
void program_attach_il2cpp(Program* p, const char* metadata_path);
void program_detach_il2cpp(Program* p);
// Same from a metadata buffer (tests, fuzzing); `data` must outlive the program.
bool program_attach_il2cpp_buffer(Program* p, const u8* data, u64 size, char* err, u32 err_cap);

// ---- types (il2_types.cpp) ----

// Converts the IL2CPP classes into `t`: per class `X_Fields` / `X_StaticFields` (offsets from the image),
// `X_o` (object: klass, monitor, fields), `X_c` (Il2CppClass header + static_fields), method prototypes
// (`ret f(X_o* __this, args..., const MethodInfo* method)`) in out->funcs and usage-global types in out->data.
bool il2_types_build(TypeTable* t, const Il2Info* info, DebugTypes* out);
// Hash of the inputs of il2_types_build (metadata file + registrations), for the type-table cache key.
u64 il2_types_key(const Il2Info* info);
