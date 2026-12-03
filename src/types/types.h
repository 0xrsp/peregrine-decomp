#pragma once
// Type system (DESIGN.md §6.12): one flat table of types plus member / parameter / constant / declaration side
// tables, names in an interned string pool, u32 ids that stay stable (index 0 of every table is "none").
// Structural types (pointer, array, qualified, function) are hash-consed; struct / union / enum / typedef are keyed
// by name. Sizes, alignments and member offsets are computed for the table's ABI (types/layout.cpp).
// Independent of the analysis: the database, listing and decompiler refer to types by id.
#include "core/types.h"
#include "core/vec.h"
#include "fmt/image.h"      // Abi

enum TypeKind : u8 {
    TK_NONE,
    TK_VOID,
    TK_BOOL,
    TK_CHAR,                // char, signed / unsigned char, wchar_t, char8/16/32_t (TF_SIGNED)
    TK_INT,                 // short .. __int128 (TF_SIGNED)
    TK_FLOAT,               // float, double, long double, __float128
    TK_POINTER,             // base = pointee
    TK_ARRAY,               // base = element, count = length (0: unsized / flexible, TF_UNSIZED for `[]`)
    TK_STRUCT,              // first / count = members; extra = #pragma pack (log2 + 1, 0 = none);
    TK_UNION,               //   base = explicit alignment in bytes (__declspec(align) / aligned), 0 = none
    TK_ENUM,                // base = underlying integer type, first / count = constants
    TK_FUNC,                // base = return type, first / count = params, extra = CallConv
    TK_TYPEDEF,             // name, base = target, count = explicit alignment (0 = none)
    TK_QUAL,                // base = qualified type, extra = Qual bits
    TK_KIND_COUNT
};

enum TypeFlags : u8 {
    TF_SIGNED = 1,          // TK_INT / TK_CHAR
    TF_VARARGS = 2,         // TK_FUNC: trailing `...`
    TF_FORWARD = 4,         // struct / union / enum declared but not defined (incomplete)
    TF_NORETURN = 8,        // TK_FUNC
    TF_PACKED = 16,         // struct / union: __attribute__((packed))
    TF_REQALIGN = 32,       // struct / union: has a required (explicit) alignment itself or in a member
    TF_UNSIZED = 64,        // TK_ARRAY written `[]`; TK_ENUM with a fixed underlying type (`enum E : T`)
    TF_DELETED = 128,       // tombstone: the id stays allocated
};
constexpr u8 TF_FIXED = TF_UNSIZED;
constexpr u8 TF_PTR32 = TF_UNSIZED;     // TK_POINTER: `__ptr32` (4 bytes on every ABI)
constexpr u8 TF_PTR64 = TF_REQALIGN;    // TK_POINTER: `__ptr64` (8 bytes on every ABI)
constexpr u8 TF_EXPLICIT = TF_NORETURN; // struct / union: member offsets and size given (debug info), not computed

enum Qual : u8 { Q_CONST = 1, Q_VOLATILE = 2, Q_RESTRICT = 4, Q_UNALIGNED = 8 };

enum CallConv : u8 {
    CC_DEFAULT, CC_CDECL, CC_STDCALL, CC_FASTCALL, CC_THISCALL, CC_VECTORCALL, CC_WIN64 /* ms_abi, EFIAPI */,
    CC_SYSV /* sysv_abi */, CC_COUNT
};

// Builtin types: the same ids in every table (created by types_init in this order).
enum BuiltinType : u32 {
    T_NONE, T_VOID, T_BOOL, T_CHAR, T_SCHAR, T_UCHAR, T_SHORT, T_USHORT, T_INT, T_UINT, T_LONG, T_ULONG,
    T_LLONG, T_ULLONG, T_INT128, T_UINT128, T_WCHAR, T_CHAR8, T_CHAR16, T_CHAR32,
    T_FLOAT, T_DOUBLE, T_LDOUBLE, T_FLOAT128, T_FLOAT16, T_BF16, T_BUILTIN_COUNT
};

struct Type {               // 24 B
    u8 kind;                // TypeKind
    u8 flags;               // TypeFlags
    u8 extra;               // per kind, see TypeKind
    u8 align_log2;          // computed alignment (1 << align_log2) for the table's ABI
    u32 size;               // computed size in bytes (0: void, function, incomplete)
    u32 name;               // pool offset (tag, typedef name, builtin name), 0 = anonymous / structural
    u32 base;
    u32 first;
    u32 count;
};

enum MemberFlags : u8 { MF_BITFIELD = 1 /* also for `:0` */, MF_ANON = 2 /* anonymous struct / union member */ };

struct Member {             // 16 B
    u32 name;               // 0 for anonymous members / unnamed bitfields
    u32 type;
    u32 offset;             // byte offset (bitfields: start of the storage unit / byte holding bit 0)
    u8 bit_offset;          // bitfields: first bit, counted from `offset`
    u8 bit_width;
    u8 flags;               // MemberFlags
    u8 align;               // explicit member alignment (log2 + 1), 0 = none
};

struct Param {
    u32 name;
    u32 type;
};

enum ConstFlags : u8 { CF_SIGNED = 1, CF_MACRO = 2 /* from #define */, CF_HEX = 4 /* written in hex */ };

// Named integer constant: enumerators (owner = enum type id, a contiguous slice per enum) and #define
// constants (owner 0). Used for enums and for equates on operands. Use the accessors for owner / size / flags.
struct Const {              // 16 B
    u64 value;              // as written, sign-extended to 64 bits when CF_SIGNED
    u32 name;
    u32 info;               // owner (bits 0-23), log2(size) (bits 24-25), ConstFlags (bits 26-31)
};
constexpr u32 CONST_MAX_OWNER = 0xFFFFFF;
inline u32 const_owner(const Const& c) { return c.info & CONST_MAX_OWNER; }
inline u8 const_size(const Const& c) { return (u8)(1u << ((c.info >> 24) & 3)); }     // bytes: 1 / 2 / 4 / 8
inline u8 const_flags(const Const& c) { return (u8)(c.info >> 26); }
inline u32 const_info(u32 owner, u32 size, u32 flags) {
    const u32 lg = size >= 8 ? 3 : size >= 4 ? 2 : size >= 2 ? 1 : 0;
    return (owner & CONST_MAX_OWNER) | lg << 24 | (flags & 0x3F) << 26;
}

enum DeclKind : u8 { DECL_NONE, DECL_FUNC, DECL_VAR };
enum DeclFlags : u8 { DF_INLINE = 1, DF_IMPORT = 2 /* __declspec(dllimport) */ };

// A named function (prototype) or global variable declaration.
struct Decl {
    u32 name;
    u32 type;
    u8 kind;                // DeclKind
    u8 flags;               // DeclFlags
    u16 reserved;
};

// Open-addressing hash index: slot = entity + 1, 0 = empty; the hash is recomputed from the entity (its name), so
// a slot is 4 bytes. The name indices are persisted in archives as they are.
struct HIdx {
    u32* slots;
    u32 cap;                // power of two (0 = empty index)
    u32 count;
    bool borrowed;          // slots point into a mapped archive
};

struct TypeTable {
    Abi abi;
    bool mapped;            // tables point into `map` (read-only until made writable on the first edit)
    Vec<Type> types;
    Vec<Member> members;
    Vec<Param> params;
    Vec<Const> consts;
    Vec<Decl> decls;
    Vec<char> pool;         // NUL-terminated UTF-8 strings, offset 0 = ""
    HIdx strs;              // interned strings (pool offsets); not stored in archives, rebuilt on load
    HIdx tags;              // struct / union / enum tag name -> type id
    HIdx names;             // typedef name -> type id
    HIdx decl_names;        // name -> decl index
    HIdx const_names;       // name -> const index (first definition wins)
    HIdx shapes;            // structural types (hash-consing), rebuilt when a mapped table becomes writable
    Vec<u32> by_value;      // const indices sorted by low 32 bits of the value (built lazily)
    bool by_value_dirty;
    void* map;              // MappedFile* of a loaded archive
    char name[64];          // library name ("win32-x64", ...) or ""
};

// ---- table (types/table.cpp) ----

void types_init(TypeTable* t, Abi abi);
void types_free(TypeTable* t);
bool types_make_writable(TypeTable* t);     // copies a mapped table into owned memory (no-op otherwise)

inline u32 types_count(const TypeTable* t) { return t->types.count; }
inline const Type* type_get(const TypeTable* t, u32 id) {
    return id && id < t->types.count ? &t->types.data[id] : &t->types.data[0];
}
inline const char* types_str(const TypeTable* t, u32 off) { return off < t->pool.count ? t->pool.data + off : ""; }
inline const char* type_name(const TypeTable* t, u32 id) { return types_str(t, type_get(t, id)->name); }
inline const Member* type_members(const TypeTable* t, const Type* ty) { return t->members.data + ty->first; }
inline const Param* type_params(const TypeTable* t, const Type* ty) { return t->params.data + ty->first; }
inline const Const* type_consts(const TypeTable* t, const Type* ty) { return t->consts.data + ty->first; }

u32 types_intern(TypeTable* t, const char* s, u32 len);         // pool offset (0 for "")
u32 types_find_str(const TypeTable* t, const char* s, u32 len); // pool offset of an interned string, or 0

// Structural constructors (hash-consed: the same inputs give the same id). Return 0 on bad input.
u32 types_pointer(TypeTable* t, u32 base, u8 flags = 0);         // flags: TF_PTR32 / TF_PTR64
u32 types_array(TypeTable* t, u32 elem, u32 count, bool unsized = false);
u32 types_qual(TypeTable* t, u32 base, u8 quals);               // merges with existing qualifiers; 0 quals = base
u32 types_func(TypeTable* t, u32 ret, const Param* params, u32 count, u8 cc, u8 flags);
u32 types_func_with_cc(TypeTable* t, u32 func, u8 cc);

// Named types. A tag is created as a forward declaration on first use and completed by define.
u32 types_tag(TypeTable* t, u8 kind, const char* name);         // find or create (kind: TK_STRUCT/UNION/ENUM)
u32 types_new_record(TypeTable* t, u8 kind, u32 name);          // always new (anonymous when name == 0)
// Sets the members (Member.offset is computed) and lays the record out. `pack` in bytes (0 = default),
// `align` = explicit alignment in bytes (0 = none). Replaces an earlier definition.
bool types_define_record(TypeTable* t, u32 id, const Member* m, u32 count, u32 pack, u32 align, u8 flags);
// Sets the enumerators (Const.owner / size / flags are filled in). `underlying` 0 = chosen by the ABI.
bool types_define_enum(TypeTable* t, u32 id, const Const* c, u32 count, u32 underlying);
// Same with the member offsets (Member.offset / bit_offset) and the size / alignment taken as given: debug info whose
// layout the ABI rules don't reproduce (C++ classes with bases, unknown #pragma pack). Never re-laid out.
bool types_define_record_explicit(TypeTable* t, u32 id, const Member* m, u32 count, u32 size, u32 align);
// Creates or finds a typedef. An existing typedef of the same name keeps its target unless `replace`.
u32 types_typedef(TypeTable* t, const char* name, u32 base, u32 align = 0, bool replace = false);
u32 types_add_decl(TypeTable* t, const char* name, u32 type, u8 kind, u8 flags, bool replace = false);
// Adds a named constant (#define / equate); keeps the first of a name. Returns the const index (0 on failure).
u32 types_add_const(TypeTable* t, const char* name, u64 value, u8 size, u8 flags);

// Lookups (0 when missing).
u32 types_find_tag(const TypeTable* t, const char* name);
u32 types_find_typedef(const TypeTable* t, const char* name);
// "FOO", "struct FOO", "union FOO", "enum FOO": typedef names first, then tags.
u32 types_find(const TypeTable* t, const char* name);
u32 types_find_decl(const TypeTable* t, const char* name);
u32 types_find_const(const TypeTable* t, const char* name);
// Prototype for an imported / exported symbol name: exact, then without decorations (`__imp_`, leading `_`,
// stdcall `@N`, ELF `@VERSION`). Returns a decl index of kind DECL_FUNC, or 0.
u32 types_find_proto(const TypeTable* t, const char* symbol);
// Constants whose value matches `value` truncated to `size` bytes (1 / 2 / 4 / 8). Enumerators and #defines;
// writes up to `max` const indices, returns the total number of matches. The first call after constants changed
// builds the sorted order (the only lookup that writes): call it once before sharing a table between threads
// (typelibs_open does).
u32 types_consts_by_value(TypeTable* t, u64 value, u8 size, u32* out, u32 max);

u32 types_resolve(const TypeTable* t, u32 id);                  // strips typedefs and qualifiers
u32 type_size(const TypeTable* t, u32 id);
u32 type_align(const TypeTable* t, u32 id);
bool type_is_integer(const TypeTable* t, u32 id);               // int, char, bool, enum (after resolve)
bool type_is_signed(const TypeTable* t, u32 id);
u8 types_effective_cc(const TypeTable* t, u32 func);            // CC_DEFAULT / ignored keywords mapped per ABI
u32 types_pointer_size(Abi abi);

// ---- layout (types/layout.cpp) ----

void types_builtin_layout(Abi abi, u32 builtin, u32* size, u32* align);
bool types_layout_record(TypeTable* t, u32 id);                 // recomputes one struct / union
void types_relayout(TypeTable* t, Abi abi);                     // all sizes / offsets for `abi`

// ---- C parser + preprocessor (types/parse.cpp, types/pp.cpp) ----

enum ParseFlags : u32 {
    PARSE_PREPROCESSED = 1,     // input is `clang -E -dD` output: #define lines are recorded, code isn't expanded
    PARSE_REPLACE = 2,          // redefinitions replace existing types (user edits) instead of keeping the first
    PARSE_NO_PREDEFINES = 4,    // no ABI macros (_WIN32, __x86_64__, ...)
    PARSE_NO_EQUATES = 8,       // don't turn #define constants into consts
    PARSE_NO_INCLUDES = 16,     // reject #include and make __has_include return false without touching the filesystem
};

struct ParseOptions {
    const char* const* include_dirs; u32 include_dir_count;
    const char* const* defines; u32 define_count;       // "NAME" or "NAME=VALUE"
    u32 flags;                  // ParseFlags
    const char* filename;       // shown in messages, relative includes start from its directory
    // Libraries consulted for names the table doesn't know (typedefs, tags, constants): what's used is copied in.
    const TypeTable* const* libs; u32 lib_count;
};

struct ParseResult {
    u32 decls, typedefs, records, enums, consts;        // added / defined by this parse
    u32 errors, warnings;
    char messages[4096];        // first messages, "file:line: text\n"
};

// Parses declarations from a header / source text into `t`. Errors skip to the next declaration.
bool types_parse(TypeTable* t, const char* text, u32 len, const ParseOptions* opts, ParseResult* res);
bool types_parse_file(TypeTable* t, const char* path, const ParseOptions* opts, ParseResult* res);
// A type name ("struct _FOO *", "int (*)[3]", "DWORD"). Returns the type id or 0 (message in err).
// opts (may be null): libraries for names the table lacks, include dirs.
u32 types_parse_type(TypeTable* t, const char* text, char* err, u32 err_cap, const ParseOptions* opts = nullptr);
// One declaration ("int __stdcall f(int a)", "struct X { int a; } x"): adds it and returns the declared type id
// (0 on error); `name` receives the declarator name ("" when there is none).
u32 types_parse_decl(TypeTable* t, const char* text, char* name, u32 name_cap, char* err, u32 err_cap,
                     const ParseOptions* opts = nullptr);

// ---- printing (types/print.cpp) ----

// Appends C text to `out` (not NUL-terminated; use types_print for a C string).
void types_print_decl(const TypeTable* t, u32 type, const char* name, Vec<char>* out);   // "int (*name)[3]"
void types_print_def(const TypeTable* t, u32 type, Vec<char>* out);    // "struct X { ... };" / "typedef ..."
// Type as C text in a fixed buffer ("const char *", or a declaration when name != null). Returns the length.
u32 types_print(const TypeTable* t, u32 type, const char* name, char* out, u32 cap);
// Whole table as a header that types_parse reads back: forward declarations, definitions in dependency order,
// constants as #defines, function / variable declarations.
void types_export_header(const TypeTable* t, Vec<char>* out);

// ---- archives (.pgtypes, types/archive.cpp) ----

bool types_save(const TypeTable* t, const char* path, char* err, u32 err_cap);
bool types_load(TypeTable* t, const char* path, char* err, u32 err_cap);        // maps the file, no parsing
bool types_load_buffer(TypeTable* t, const u8* data, u64 size, char* err, u32 err_cap);   // copies
// Serializes into `out` (the file image).
bool types_serialize(const TypeTable* t, Vec<u8>* out);

// Copies `src_id` and everything it references from `src` into `dst` (named types matched by name, structural
// types re-created). `memo` maps src ids to dst ids (src->types.count entries, zeroed before the first call; may
// be null for a one-off copy). Returns the dst id.
u32 types_copy(TypeTable* dst, const TypeTable* src, u32 src_id, u32* memo);
// Merges all of `src` (types, decls, consts) into `dst`; existing names in dst win. Relayouts for dst's ABI.
bool types_merge(TypeTable* dst, const TypeTable* src);

// ---- bundled type libraries (types/typelib.cpp) ----

struct TypeLibSet {
    TypeTable libs[8];
    u32 count;
};

// Directory holding the bundled *.pgtypes (next to the exe in typelibs/, or data/typelibs in the source tree).
bool typelib_dir(char* out, u32 cap);
// Loads the bundled libraries for an ABI (Windows: win32 + ucrt, SysV: posix, UEFI: uefi). Returns the count.
u32 typelibs_open(TypeLibSet* s, Abi abi);
void typelibs_close(TypeLibSet* s);
// Prototype of an import / symbol across the set: returns the decl index and its library (or 0).
u32 typelibs_find_proto(const TypeLibSet* s, const char* symbol, const TypeTable** lib);

// ---- prototypes for the decompiler (types/proto.cpp) ----

// How a value travels in registers / memory: enough for the calling-convention code to place arguments and the
// return value. Map this onto the decompiler's own prototype record (one switch).
enum ValueClass : u8 {
    VC_VOID, VC_INT /* integer, enum, bool, char */, VC_PTR, VC_FLOAT /* float / double / long double */,
    VC_STRUCT /* struct / union / array by value */,
};

struct ProtoValue {
    u32 type;               // table type id
    u32 name;               // pool offset (parameters), 0 = unnamed
    u32 size;               // bytes
    u8 vclass;              // ValueClass
    u8 is_signed;
};

constexpr u32 PROTO_MAX_PARAMS = 32;

struct ProtoInfo {
    u8 cc;                  // effective CallConv for the table's ABI (CC_WIN64 / CC_SYSV / CC_CDECL / CC_STDCALL ...)
    bool varargs, noreturn;
    ProtoValue ret;         // VC_VOID for void
    u32 param_count;        // all parameters; params[] holds the first PROTO_MAX_PARAMS
    ProtoValue params[PROTO_MAX_PARAMS];
};

ProtoValue types_value_info(const TypeTable* t, u32 type);
// Fills `out` from a function type (or a typedef / pointer / qualifier around one). False if it isn't a function.
bool types_proto_info(const TypeTable* t, u32 func_type, ProtoInfo* out);

// ---- applying types to data (types/apply.cpp) ----

// One line of a typed data item, in display order (pre-order: a struct line, then its fields).
struct DataField {
    u32 offset;             // from the start of the item
    u32 size;
    u32 type;
    u32 name;               // member name (pool offset); 0 for the root, array elements, anonymous members
    u32 index;              // array element index, or ~0u
    u16 depth;              // 0 = the item itself
    u8 bit_offset, bit_width;   // bit_width 0: not a bitfield
    u8 kind;                // TypeKind of the resolved field type
    u8 expanded;            // children follow (struct / union, array of records / arrays)
    u16 reserved;
};

// Flattens a data item of `type` into fields (arrays of scalars stay one line; arrays of records are expanded
// up to `max_elems` elements). Writes up to `max`, returns the total count.
u32 types_data_layout(const TypeTable* t, u32 type, DataField* out, u32 max, u32 max_elems = 64);
// Innermost field containing [offset, offset + size) inside `type`: writes its access path ("Hdr.Revision",
// "a[3].x", "" for the item itself) and returns its type (0 if offset is outside). `*field_off` = the field's
// start offset relative to the item.
u32 types_field_at(const TypeTable* t, u32 type, u32 offset, u32 size, char* path, u32 path_cap, u32* field_off);
