#pragma once
// Module tables of managed / bytecode code (docs/MANAGED.md §2.5): one shape for every format, flat tables of ids,
// filled by the format loader (Image.vm). Names are u32 ids into the module string pool, stored as written in the
// file ("Ljava/lang/String;", "System.Collections.Generic.List`1"); vm_*_display gives the display form.
//
// A loader only fills the module (vm_add_* / vm_intern) — vm_module_finish (called by the generic loaders in
// vm_format.cpp) freezes the tables into the arena and maps them onto the rest of the tool:
//   methods  -> ImgSym (Symbol, raw + display name) and, in analysis, Func with exact extents (code, code_size)
//   refs     -> Imports, each with a 4-byte slot in an ".extern" segment appended to the image (calls / field
//               accesses to them become xrefs to the slot, like an IAT)
//   types    -> the `classes` row
//   strings  -> the Strings table, with xrefs from the instructions whose VmInsn.ref points at them
//   entry    -> Image.entry
#include "fmt/image.h"

constexpr u32 VM_NONE = 0xFFFFFFFFu;

// Name styles for the default display forms (a loader may also set VmModule.display).
enum VmNameStyle : u8 {
    VNS_PLAIN,              // names as they are: "Type.method" (wasm, Python)
    VNS_JAVA,               // internal names / descriptors -> dotted: java/lang/String -> java.lang.String
    VNS_DOTNET,             // "Ns.Type::Method"
};

struct VmType {
    u32 name, ns;               // string ids (ns = 0: none / part of the name)
    u32 flags;                  // format's access flags as written
    u32 base;                   // string id of the base type's name as written (0 = none)
    u32 first_field, field_count;
    u32 first_method, method_count;
    u32 outer;                  // enclosing VmType id, VM_NONE
    u32 member;                 // bundle member (segment index) the type came from, VM_NONE for flat files
};

struct VmMethod {
    u32 type;                   // VmType id, VM_NONE for free functions (wasm, Python code objects)
    u32 name;
    u32 sig;                    // descriptor / signature blob id as written (string id), 0 = none
    u32 flags;
    Rva code;                   // first byte of the bytecode, RVA_NONE when there is none (abstract / native / import)
    u32 code_size;
    u16 max_stack;
    u16 locals;
    u32 first_eh;               // VmEh range
    u16 eh_count;
    u8 isa;                     // Isa of the code (normally VmModule.isa)
    u8 parent_valid;            // `parent` is set
    u32 parent;                 // enclosing method (nested Python code objects, lambdas), when parent_valid
};

struct VmField {
    u32 type;                   // VmType id
    u32 name;
    u32 sig;
    u32 flags;
    Rva data;                   // initial value (static / RVA field) inside the image, RVA_NONE
};

enum VmRefKind : u8 { VREF_TYPE, VREF_METHOD, VREF_FIELD, VREF_FUNC /* wasm func */, VREF_GLOBAL, VREF_TABLE,
                       VREF_MEMORY, VREF_TAG, VREF_OTHER };

struct VmRef {                  // imported / external type, method or field
    u32 scope;                  // string id: assembly / module / package ("System.Runtime", "env"), 0 = none
    u32 owner;                  // string id of the owning type as written, 0 = none
    u32 name;
    u32 sig;
    u8 kind;                    // VmRefKind
    Rva slot;                   // set by vm_module_finish: its 4-byte slot in the .extern segment
};

enum VmStrEnc : u8 { VSE_UTF8, VSE_UTF16, VSE_MUTF8 };

struct VmString {               // literal pool entry (#US, CONSTANT_String, dex string_ids, Python consts)
    Rva rva;                    // first byte of the characters (not the length prefix)
    u32 len;                    // bytes (UTF-16: code units)
    u8 enc;                     // VmStrEnc
};

struct VmRes {                  // embedded resource
    u32 name;
    Rva rva;
    u32 size;
    u8 kind;                    // format specific
};

enum VmEhKind : u8 { VEH_CATCH, VEH_FINALLY, VEH_FAULT, VEH_FILTER };

struct VmEh {                   // exception clause of a method
    Rva try_start, try_end;     // [try_start, try_end)
    Rva handler;
    Rva filter;                 // VEH_FILTER: filter code, else RVA_NONE
    u32 catch_type;             // string id of the caught type (0 = any)
    u8 kind;                    // VmEhKind
};

struct VmModuleBuild;

struct VmModule {
    u8 isa;                     // default Isa of the methods
    u8 style;                   // VmNameStyle
    u8 format;                  // Format of the module
    bool frozen;                // vm_module_finish ran: tables are arena arrays, no more vm_add_*
    u32 version;                // format version (class major, dex version, Python magic-derived 0x030C, ...)
    u32 entry_method;           // VmMethod id of the entry point, VM_NONE
    const char* producer;       // toolchain / runtime note for info ("javac 17", "rustc"), or null

    VmType* types; u32 type_count;
    VmMethod* methods; u32 method_count;
    VmField* fields; u32 field_count;
    VmRef* refs; u32 ref_count;
    VmString* strings; u32 string_count;
    VmRes* res; u32 res_count;
    VmEh* ehs; u32 eh_count;

    const char* pool; u32 pool_size;        // string pool (offset 0 = "")
    u32* by_code; u32 by_code_count;        // method ids with code, sorted by code rva (vm_method_at)
    Rva extern_rva; u32 extern_size;        // the .extern segment (import slots)

    // Optional display override: writes the display form of a method (what = 0), type (1) or ref (2) into buf.
    // Null = the default for `style`. Must not allocate.
    u32 (*display)(const VmModule* m, u8 what, u32 id, char* buf, u32 cap);
    void* user;                 // loader data (arena), e.g. parsed header for manifest / metadata providers
    // Optional loader hooks: `prefinish` runs at the start of vm_module_finish, while rows can still be added (cross-
    // member resolution in bundles: dex method / field / type ids -> definitions in other members or refs); `release`
    // frees loader state that is not in the arena (vm_module_discard and the end of vm_module_finish).
    bool (*prefinish)(VmModule* m, Image* img, Arena* arena);
    void (*release)(VmModule* m);

    VmModuleBuild* b;           // growable tables while loading (null once frozen)
};

// Creates an empty module in the arena (tables grow on the heap until vm_module_finish).
VmModule* vm_module_new(Arena* arena, u8 isa, u8 style, u8 format);
void vm_module_discard(VmModule* m);        // frees the build tables (failed loads); the module stays empty

// String pool: interned, so equal names share an id. len = 0xFFFFFFFF: NUL-terminated. Returns 0 for "" / OOM.
u32 vm_intern(VmModule* m, const char* s, u32 len = 0xFFFFFFFFu);
// Modified UTF-8 bytes (JVM / dex) converted to UTF-8 and interned.
u32 vm_intern_mutf8(VmModule* m, const u8* s, u32 len);
const char* vm_str(const VmModule* m, u32 id);  // never null ("" for 0 / out of range); valid until the next intern while loading

// Appending rows: return the new id (VM_NONE when out of memory / frozen / over the table cap). Ids of types,
// methods, fields, refs, resources and EH clauses are stable; literals are re-sorted by rva in vm_module_finish
// (refer to a literal by its rva, never by its VmString id).
u32 vm_add_type(VmModule* m, const VmType& t);
u32 vm_add_method(VmModule* m, const VmMethod& x);
u32 vm_add_field(VmModule* m, const VmField& f);
u32 vm_add_ref(VmModule* m, const VmRef& r);
u32 vm_add_string(VmModule* m, const VmString& s);
u32 vm_add_res(VmModule* m, const VmRes& r);
u32 vm_add_eh(VmModule* m, const VmEh& e);
// Zeroed rows with the "none" values set (code = RVA_NONE, type = VM_NONE ...), to fill in before vm_add_*.
VmMethod vm_method_init();
VmType vm_type_init();
VmField vm_field_init();

// ---- lookups (after vm_module_finish) ----

u32 vm_method_at(const VmModule* m, Rva rva);      // method whose code covers rva, VM_NONE
u32 vm_method_starting(const VmModule* m, Rva rva); // method whose code starts at rva, VM_NONE
u32 vm_string_at(const VmModule* m, Rva rva);      // literal starting at rva (binary search; strings sorted by rva), VM_NONE

// Display forms (default per style, or VmModule.display): "java.lang.String.valueOf", "Ns.Type::Method", "env.memcpy".
u32 vm_method_display(const VmModule* m, u32 method, char* buf, u32 cap);
u32 vm_type_display(const VmModule* m, u32 type, char* buf, u32 cap);
u32 vm_ref_display(const VmModule* m, u32 ref, char* buf, u32 cap);
// A type name as written ("Ljava/lang/String;", "java/lang/String", "Ns.Type") in the module's style.
u32 vm_name_display(const VmModule* m, const char* written, char* buf, u32 cap);
// Raw (unique) method name: "<type as written>.<name><sig>" — what Symbol.name holds.
u32 vm_method_raw(const VmModule* m, u32 method, char* buf, u32 cap);

const char* vm_ref_kind_name(u8 kind);

// Freezes the tables into `arena` and maps them onto the image (see the top of this file): grows img->mem by the
// .extern segment, appends segments / imports / symbols, sets img->vm, img->entry (when entry_method is set) and the
// IsaRanges of methods whose ISA differs from img->isa. Called once by the generic loaders.
bool vm_module_finish(VmModule* m, Image* img, Arena* arena, char* err, u32 err_cap);
