#pragma once
// Android dex files (docs/MANAGED.md §3.3): reader for versions 035 - 041 (041: several logical dex files in one
// container), mapped onto the module tables (fmt/vm/module.h) and the Dalvik ISA row (dex_isa.cpp).
//
// Layout: a standalone .dex is a flat image (Rva = file offset); the dex members of an apk (classes.dex,
// classes2.dex ...) form one bundle image, so references between them resolve to code. Every dex index space is per
// logical file: the loader keeps one DexFile per logical file with maps from its type / method / field indices to
// module ids (defined anywhere in the bundle) or VmRefs (imports: framework / library classes), built once all
// members are loaded (VmModule.prefinish).
//
// Everything reads the image bytes through bounds-checked offsets (DexFile.base + offset < base + size); no pointers
// into img->mem are kept (the image memory moves when segments are appended).
#include "fmt/vm/module.h"

struct Arena;
struct VmReader;

constexpr u32 DEX_NONE = 0xFFFFFFFFu;
constexpr u32 DEX_REF = 0x80000000u;        // in DexFile maps: the low bits are a VmRef id (else a type / method / field id)
constexpr u32 DEX_MAX_DEPTH = 16;           // encoded value / annotation nesting cap

enum DexMapType : u16 {
    DEX_TYPE_HEADER = 0x0000, DEX_TYPE_STRING_ID = 0x0001, DEX_TYPE_TYPE_ID = 0x0002, DEX_TYPE_PROTO_ID = 0x0003,
    DEX_TYPE_FIELD_ID = 0x0004, DEX_TYPE_METHOD_ID = 0x0005, DEX_TYPE_CLASS_DEF = 0x0006, DEX_TYPE_CALL_SITE_ID = 0x0007,
    DEX_TYPE_METHOD_HANDLE = 0x0008, DEX_TYPE_MAP_LIST = 0x1000, DEX_TYPE_TYPE_LIST = 0x1001,
    DEX_TYPE_ANNOTATION_SET_REF_LIST = 0x1002, DEX_TYPE_ANNOTATION_SET = 0x1003, DEX_TYPE_CLASS_DATA = 0x2000,
    DEX_TYPE_CODE = 0x2001, DEX_TYPE_STRING_DATA = 0x2002, DEX_TYPE_DEBUG_INFO = 0x2003, DEX_TYPE_ANNOTATION = 0x2004,
    DEX_TYPE_ENCODED_ARRAY = 0x2005, DEX_TYPE_ANNOTATIONS_DIRECTORY = 0x2006, DEX_TYPE_HIDDENAPI_CLASS_DATA = 0xF000,
};
const char* dex_map_type_name(u16 type);

struct DexHeader {
    u32 version;                // 35 .. 41
    u32 checksum;
    u8 signature[20];
    u32 file_size, header_size, endian_tag;
    u32 link_size, link_off, map_off;
    u32 string_ids_size, string_ids_off;
    u32 type_ids_size, type_ids_off;
    u32 proto_ids_size, proto_ids_off;
    u32 field_ids_size, field_ids_off;
    u32 method_ids_size, method_ids_off;
    u32 class_defs_size, class_defs_off;
    u32 data_size, data_off;
    u32 container_size, header_offset;      // 041 only (else container_size = file_size, header_offset = 0)
};

// One logical dex file of the image.
struct DexFile {
    Rva base;                   // Rva of the container's first byte: every offset in the file is relative to it
    u32 size;                   // container bytes available in the image
    u32 member;                 // bundle member (segment index); 0 for a flat file
    u32 index;                  // position in DexModule.files
    DexHeader h;
    u32 call_site_count, call_site_off;     // from the map list (039+)
    u32 method_handle_count, method_handle_off;
    u32 hiddenapi_off, hiddenapi_size;      // hiddenapi_class_data_item (0 = none)
    u32 first_type;             // VmType id of class_defs[0] (its class defs are consecutive types); VM_NONE if none
    u32 class_count;            // class defs loaded (prefix of class_defs)
    u32* type_map;              // type_idx -> VmType id | DEX_REF + ref id | DEX_NONE (primitive / array / unknown)
    u32* method_map;            // method_idx -> VmMethod id | DEX_REF + ref id | DEX_NONE
    u32* field_map;             // field_idx -> VmField id | DEX_REF + ref id | DEX_NONE
};

// Per VmMethod id (parallel to the module's methods).
struct DexMethodInfo {
    u32 file;                   // DexFile index
    u32 method_idx;             // in that file's method_ids
    u32 class_def;              // class_def index
    u32 access;                 // access flags as written (ACC_*, also on VmMethod.flags)
    u32 code_off;               // code_item offset (0 = none)
    u32 debug_off;              // debug_info_item offset (0 = none)
    u16 registers, ins, outs, tries;
    u32 hiddenapi;              // hidden-api flags (uleb as written), DEX_NONE when absent
};

struct DexFieldInfo {
    u32 file, field_idx, class_def, access;
    u32 hiddenapi;
};

struct DexModule {
    u32 magic;                  // DEX_MODULE_MAGIC (VmModule.user is shared by every row of a bundle)
    DexFile* files; u32 file_count, file_cap;
    DexMethodInfo* methods; u32 method_count, method_cap;      // indexed by VmMethod id
    DexFieldInfo* fields; u32 field_count, field_cap;          // indexed by VmField id
    char producer[160];         // "D8 9.4.14 (debug, min-api 21)" from the ~~D8 / ~~R8 / ~~L8 marker strings
    bool resolved;              // maps built
    void* build;                // loader hash maps while loading (freed by the prefinish step)
};
constexpr u32 DEX_MODULE_MAGIC = 0x4D584544u;      // "DEXM"

// The dex state of a module (null when the module isn't a dex / apk module).
const DexModule* dex_module(const VmModule* m);
// The logical file holding rva (by method first, then by address), or null.
const DexFile* dex_file_at(const DexModule* dm, const VmModule* m, u32 method, Rva rva);

// ---- detection / headers ----

bool dex_detect(const u8* d, u64 n);        // "dex\n0NN\0" with NN in 35..41 (prefix check)
// Parses the header at `off` of a container of `size` bytes (offsets checked against the container). False if malformed.
bool dex_read_header(const u8* d, u32 size, u32 off, DexHeader* h, char* err, u32 err_cap);

// ---- id accessors (mem = img->mem; all bounds-checked; failures give "" / false / DEX_NONE) ----

// String data of string_idx: MUTF-8 bytes (not NUL-terminated in the count), their Rva and UTF-16 length.
bool dex_string(const u8* mem, const DexFile* f, u32 idx, const u8** bytes, u32* len, Rva* rva, u32* utf16_len);
// String as UTF-8 into buf (MUTF-8 converted; truncated). Returns the length.
u32 dex_string_text(const u8* mem, const DexFile* f, u32 idx, char* buf, u32 cap);
u32 dex_type_text(const u8* mem, const DexFile* f, u32 type_idx, char* buf, u32 cap);         // descriptor
u32 dex_type_string(const u8* mem, const DexFile* f, u32 type_idx);                           // its string_idx
// Proto as a descriptor "(ILjava/lang/String;)V".
u32 dex_proto_text(const u8* mem, const DexFile* f, u32 proto_idx, char* buf, u32 cap);
// Proto parameter & return type_ids (returns parameter count, capped at cap; *ret_type = return type_idx or DEX_NONE).
u32 dex_proto_types(const u8* mem, const DexFile* f, u32 proto_idx, u32* param_types, u32 cap, u32* ret_type);
struct DexMethodId { u32 class_idx, proto_idx, name_idx; };
struct DexFieldId { u32 class_idx, type_idx, name_idx; };
bool dex_method_id(const u8* mem, const DexFile* f, u32 idx, DexMethodId* out);
bool dex_field_id(const u8* mem, const DexFile* f, u32 idx, DexFieldId* out);
// "Lcom/a/B;->name(I)V" / "Lcom/a/B;->name:I" (smali), or dexdump's "Lcom/a/B;.name:(I)V" / "Lcom/a/B;.name:I".
u32 dex_method_text(const u8* mem, const DexFile* f, u32 idx, bool dexdump, char* buf, u32 cap);
u32 dex_field_text(const u8* mem, const DexFile* f, u32 idx, bool dexdump, char* buf, u32 cap);
// Method handle "invoke-static@Lcom/a/B;->m()V" and call site "call_site_0 (bootstrap, name, type, args...)".
u32 dex_method_handle_text(const u8* mem, const DexFile* f, u32 idx, char* buf, u32 cap);
u32 dex_call_site_text(const u8* mem, const DexFile* f, u32 idx, char* buf, u32 cap);

// Structured method_handle / call_site decoding (invoke-custom).
bool dex_method_handle_info(const u8* mem, const DexFile* f, u32 idx, u16* kind, u32* target);

struct DexCallSiteArg {
    u8 type;                    // encoded_value type (0x15 proto, 0x16 method_handle, 0x17 string, 0x18 type, 0x04 int...)
    u32 value;                  // index or 32-bit integer value
};
struct DexCallSite {
    u32 bsm_handle;             // method_handle_idx (DEX_NONE if invalid)
    u16 bsm_kind;               // method_handle type (0..8)
    u32 bsm_method;             // method_idx of bootstrap method (DEX_NONE if field/invalid)
    u32 name_idx;               // string_idx
    u32 proto_idx;              // proto_idx of call site
    DexCallSiteArg args[16];
    u32 arg_count;
};
bool dex_call_site_parse(const u8* mem, const DexFile* f, u32 idx, DexCallSite* out);

// Structured annotation decoders (no 512-byte text truncation):
// Decodes Lkotlin/Metadata; (d1/d2) on class_def into `out` (allocated from `arena`).
struct KotlinMeta;
bool dex_kotlin_meta(const u8* mem, const DexFile* f, u32 class_def, Arena* arena, KotlinMeta* out);
// Concatenates Ldalvik/annotation/Signature; value string array for target_kind (0 class, 1 field, 2 method).
bool dex_member_signature(const u8* mem, const DexFile* f, u32 class_def, u8 target_kind, u32 target_idx, char* buf, u32 cap);

// ---- encoded values / annotations ----

// One encoded_value at r (advances it) as text: 1, "str", Lcom/a/B;, {a, b}, @Lx/Y;(k=v) ... depth-capped.
bool dex_encoded_value_text(const u8* mem, const DexFile* f, VmReader* r, char* buf, u32 cap, u32 depth = 0);
// Skips one encoded_value.
bool dex_encoded_value_skip(VmReader* r, u32 depth = 0);

// Annotation callback: target kind (0 class, 1 field, 2 method, 3 parameter), target index (field / method idx,
// parameter number in `param`), visibility (0 build, 1 runtime, 2 system), type descriptor and "k=v, ..." text.
struct DexAnnotation {
    u8 target_kind;
    u32 target;                 // field_idx / method_idx (class: class_def index)
    u32 param;                  // parameter annotations: parameter number
    u8 visibility;
    u32 type_idx;
    char text[512];             // elements: "name=value, ..."
};
// Every annotation of a class def (class, fields, methods, parameters; `class_only`: the class's own). Returns how
// many were reported (capped).
u32 dex_class_annotations(const u8* mem, const DexFile* f, u32 class_def, void (*fn)(void* user, const DexAnnotation* a),
                          void* user, bool class_only = false);

// ---- code: tries, debug info ----

struct DexTry {
    u32 start, count;           // code units
    u32 handler_off;            // offset of the encoded_catch_handler in the handler list
};
struct DexCatch {
    u32 type_idx;               // DEX_NONE = catch-all
    u32 addr;                   // handler, code units
};
// Handlers of one try (catch-all last). Returns the count (may exceed cap: only cap written).
u32 dex_try_handlers(const u8* mem, const DexFile* f, u32 code_off, const DexTry* t, DexCatch* out, u32 cap);
// Tries of a code item (count may exceed cap).
u32 dex_tries(const u8* mem, const DexFile* f, u32 code_off, DexTry* out, u32 cap);

struct DexPosition { u32 addr, line; };
constexpr u32 DEX_LOCAL_THIS = 0xFFFFFFFEu;     // DexLocal.name_idx of the implicit "this" parameter
struct DexLocal {
    u32 reg;
    u32 start, end;             // code units [start, end)
    u32 name_idx, type_idx, sig_idx;    // DEX_NONE when absent
};
// Runs the debug_info state machine of a method: positions (address, line) and local variable ranges (the
// parameters' "this" / names first, like dexdump). Counts may exceed the caps. False when malformed.
bool dex_debug_info(const u8* mem, const DexFile* f, const DexModule* dm, u32 method, DexPosition* pos, u32 pos_cap,
                    u32* pos_count, DexLocal* locals, u32 loc_cap, u32* loc_count);

// Access flags as words ("PUBLIC STATIC FINAL"); `kind` 0 class, 1 field, 2 method.
u32 dex_access_text(u32 flags, u8 kind, char* buf, u32 cap);
const char* dex_hiddenapi_name(u32 flags);  // "whitelist", "greylist-max-o" ... (low 3 bits), null if unknown

// ---- Dalvik instructions (dex_isa.cpp) ----

enum DexFmt : u8 {
    DF_10x, DF_12x, DF_11n, DF_11x, DF_10t, DF_20t, DF_22x, DF_21t, DF_21s, DF_21h, DF_21c, DF_23x, DF_22b, DF_22t,
    DF_22s, DF_22c, DF_30t, DF_32x, DF_31i, DF_31t, DF_31c, DF_35c, DF_3rc, DF_45cc, DF_4rcc, DF_51l,
    DF_PAYLOAD, DF_BAD,
};
enum DexIdx : u8 { DI_NONE, DI_STRING, DI_TYPE, DI_FIELD, DI_METHOD, DI_PROTO, DI_CALL_SITE, DI_METHOD_HANDLE };
enum DexPseudo : u16 { DEX_OP_PACKED_PAYLOAD = 0x100, DEX_OP_SPARSE_PAYLOAD = 0x101, DEX_OP_ARRAY_PAYLOAD = 0x102 };

struct DexInsn {
    u16 op;                     // opcode 0x00 .. 0xFF, or DexPseudo for payloads
    u8 fmt;                     // DexFmt
    u8 idx_kind;                // DexIdx of `index`
    u32 units;                  // length in 16-bit code units
    u32 nregs;                  // registers in regs[] (35c / 45cc: list; 3rc: first + count in range)
    u32 regs[5];
    bool range;                 // 3rc / 4rcc: regs[0] = first, nregs = count
    u32 range_first, range_count;
    u32 index;                  // string / type / field / method / call site / method handle index
    u32 index2;                 // 45cc / 4rcc: proto index
    i64 lit;                    // literal (sign-extended as the format says; 21h / 51l: the full value)
    i32 branch;                 // branch / payload offset in code units (relative to the instruction)
    u32 payload_size;           // payload: entries (switch) / elements (array)
    u32 payload_width;          // fill-array-data element width
};

// Decodes the instruction at p (avail bytes). False when truncated / unused opcode.
bool dex_insn_parse(const u8* p, u32 avail, DexInsn* out);
const char* dex_op_name(u16 op);            // "invoke-virtual", "packed-switch-payload"; null for unused opcodes
u8 dex_op_format(u16 op);                   // DexFmt
// dexdump-style text of an instruction (tests compare it with `dexdump -d`): "invoke-direct {v0}, La;.<init>:()V // method@0003".
// `unit` = the instruction's code-unit offset in its method.
u32 dex_insn_dexdump(const u8* mem, const DexFile* f, const DexInsn* in, u32 unit, char* buf, u32 cap);
