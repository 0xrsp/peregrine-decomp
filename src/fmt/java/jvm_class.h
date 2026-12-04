#pragma once
// Java class-file reader (JVMS chapter 4; docs/MANAGED.md §3.4): parses a class file in place into offset tables
// (constant pool, fields, methods, every attribute incl. those nested in Code / Record components) without copying
// the bytes. Offsets are relative to the class start, so the same parse works on container bytes and on the class's
// bytes inside an Image (whose memory may move): every accessor takes the bytes `d` again.
//
// Untrusted input: every offset / count is checked against the class size; a malformed attribute is skipped with a
// warning count, a malformed constant pool or member table fails the parse.
#include "core/types.h"

struct Arena;

enum JvmCpTag : u8 {
    JCP_NONE = 0, JCP_UTF8 = 1, JCP_INTEGER = 3, JCP_FLOAT = 4, JCP_LONG = 5, JCP_DOUBLE = 6, JCP_CLASS = 7,
    JCP_STRING = 8, JCP_FIELDREF = 9, JCP_METHODREF = 10, JCP_IMETHODREF = 11, JCP_NAME_AND_TYPE = 12,
    JCP_METHOD_HANDLE = 15, JCP_METHOD_TYPE = 16, JCP_DYNAMIC = 17, JCP_INVOKE_DYNAMIC = 18, JCP_MODULE = 19,
    JCP_PACKAGE = 20,
};

enum JvmAccess : u16 {
    JACC_PUBLIC = 0x0001, JACC_PRIVATE = 0x0002, JACC_PROTECTED = 0x0004, JACC_STATIC = 0x0008, JACC_FINAL = 0x0010,
    JACC_SUPER = 0x0020, JACC_SYNCHRONIZED = 0x0020, JACC_VOLATILE = 0x0040, JACC_BRIDGE = 0x0040,
    JACC_TRANSIENT = 0x0080, JACC_VARARGS = 0x0080, JACC_NATIVE = 0x0100, JACC_INTERFACE = 0x0200,
    JACC_ABSTRACT = 0x0400, JACC_STRICT = 0x0800, JACC_SYNTHETIC = 0x1000, JACC_ANNOTATION = 0x2000,
    JACC_ENUM = 0x4000, JACC_MODULE = 0x8000,
};

// Attributes the reader knows by name (JvmAttr.kind); everything else is JATTR_OTHER.
enum JvmAttrKind : u8 {
    JATTR_OTHER, JATTR_CODE, JATTR_CONSTANT_VALUE, JATTR_STACK_MAP_TABLE, JATTR_EXCEPTIONS, JATTR_INNER_CLASSES,
    JATTR_ENCLOSING_METHOD, JATTR_SYNTHETIC, JATTR_SIGNATURE, JATTR_SOURCE_FILE, JATTR_SOURCE_DEBUG_EXTENSION,
    JATTR_LINE_NUMBER_TABLE, JATTR_LOCAL_VARIABLE_TABLE, JATTR_LOCAL_VARIABLE_TYPE_TABLE, JATTR_DEPRECATED,
    JATTR_RT_VISIBLE_ANNOTATIONS, JATTR_RT_INVISIBLE_ANNOTATIONS, JATTR_RT_VISIBLE_PARAM_ANNOTATIONS,
    JATTR_RT_INVISIBLE_PARAM_ANNOTATIONS, JATTR_RT_VISIBLE_TYPE_ANNOTATIONS, JATTR_RT_INVISIBLE_TYPE_ANNOTATIONS,
    JATTR_ANNOTATION_DEFAULT, JATTR_BOOTSTRAP_METHODS, JATTR_METHOD_PARAMETERS, JATTR_MODULE, JATTR_MODULE_PACKAGES,
    JATTR_MODULE_MAIN_CLASS, JATTR_NEST_HOST, JATTR_NEST_MEMBERS, JATTR_RECORD, JATTR_PERMITTED_SUBCLASSES,
    JATTR_COUNT
};
const char* jvm_attr_kind_name(u8 kind);

// Who an attribute belongs to.
enum JvmAttrOwner : u8 { JAO_CLASS, JAO_FIELD, JAO_METHOD, JAO_CODE /* inside a method's Code */, JAO_RECORD /* a record component */ };

struct JvmAttr {
    u32 off;                    // first byte of the attribute's info (after name index + length), class-relative
    u32 len;
    u16 name;                   // constant-pool index of the name
    u16 owner_index;            // field / method / record component index (JAO_CLASS: 0)
    u8 owner;                   // JvmAttrOwner
    u8 kind;                    // JvmAttrKind
};

struct JvmMember {              // field_info / method_info
    u32 off;                    // class-relative offset of the record
    u16 flags, name, desc;      // access flags, Utf8 indices
    u32 attr_first; u16 attr_count;      // JvmClassFile.attrs range (the member's own attributes)
    // Methods with a Code attribute:
    u32 code_off, code_len;     // bytecode (class-relative); code_len = 0: none
    u16 max_stack, max_locals;
    u32 exc_off; u16 exc_count; // exception table: exc_count entries of 8 bytes at exc_off
    u32 code_attr_first; u16 code_attr_count;   // attributes of the Code attribute
};

struct JvmCpEntry {
    u32 off;                    // offset of the tag byte (class-relative); 0 for index 0 and the 2nd slot of long / double
    u8 tag;                     // JvmCpTag (JCP_NONE for unusable slots)
};

struct JvmClassFile {
    u32 size;                   // bytes of the class file (may be less than the buffer when trailing junk)
    u16 minor, major;
    u16 access, this_class, super_class;
    u16 cp_count;               // constant_pool_count (valid indices 1 .. cp_count-1)
    JvmCpEntry* cp;
    u16 iface_count; u32 iface_off;      // u2 Class indices
    u16 field_count; JvmMember* fields;
    u16 method_count; JvmMember* methods;
    JvmAttr* attrs; u32 attr_count;      // every attribute, flattened
    u32 class_attr_first; u16 class_attr_count;
    u32 warnings;               // malformed attributes skipped
};

// Parses the class file d[0 .. n). Arrays from `arena`. False (err set) when the header, constant pool or member
// tables are malformed.
bool jvm_class_parse(const u8* d, u32 n, Arena* arena, JvmClassFile* out, char* err, u32 err_cap);

// Strict prefix check used by format detection: magic, plausible version (45 .. 90; minor 0 / 0xFFFF from 56 on)
// and every constant-pool tag that fits in the first n bytes. Accepts a prefix of a class file.
bool jvm_class_detect(const u8* d, u64 n);

// ---- constant pool ----

inline u16 jvm_be16(const u8* p) { return (u16)(p[0] << 8 | p[1]); }
inline u32 jvm_be32(const u8* p) { return (u32)p[0] << 24 | (u32)p[1] << 16 | (u32)p[2] << 8 | p[3]; }

u8 jvm_cp_tag(const JvmClassFile* c, u32 idx);              // JCP_NONE when out of range
// Utf8 entry bytes (modified UTF-8, not terminated); null if idx is not a Utf8.
const u8* jvm_cp_utf8(const JvmClassFile* c, const u8* d, u32 idx, u32* len);
// Utf8 converted to a C string in buf (MUTF-8 -> UTF-8); "" when not a Utf8. Returns buf.
const char* jvm_cp_str(const JvmClassFile* c, const u8* d, u32 idx, char* buf, u32 cap);
// The Utf8 index a Class / String / MethodType / Module / Package entry names (0 if not one of those).
u16 jvm_cp_name_index(const JvmClassFile* c, const u8* d, u32 idx);
// u2 operands of an entry: Fieldref / Methodref / IMethodref (class, nat), NameAndType (name, desc),
// Dynamic / InvokeDynamic (bsm index, nat), MethodHandle (kind, ref). False when idx has another tag.
bool jvm_cp_pair(const JvmClassFile* c, const u8* d, u32 idx, u16* a, u16* b);
u32 jvm_cp_u32(const JvmClassFile* c, const u8* d, u32 idx);       // Integer / Float bits
u64 jvm_cp_u64(const JvmClassFile* c, const u8* d, u32 idx);       // Long / Double bits
const char* jvm_cp_tag_name(u8 tag);                                // "Utf8", "Methodref" ...
const char* jvm_ref_kind_name(u8 kind);                             // MethodHandle kinds: "REF_invokeStatic" ...

// Member reference (Fieldref / Methodref / IMethodref / InvokeDynamic / Dynamic) -> Utf8 indices of class name
// (0 for the dynamic kinds), name and descriptor.
bool jvm_cp_member(const JvmClassFile* c, const u8* d, u32 idx, u16* cls_name, u16* name, u16* desc);

// javap-like text of a constant-pool entry (strings quoted and escaped, members "Owner.name:desc").
u32 jvm_cp_text(const JvmClassFile* c, const u8* d, u32 idx, char* buf, u32 cap);
// Escapes MUTF-8 bytes as a Java string literal body (no quotes), truncated with "..." beyond `max` input bytes.
u32 jvm_escape(const u8* s, u32 n, char* out, u32 cap, u32 max = 200);
// Float / double constants in their shortest round-trip form ("1.5", "NaN", "Infinity").
void jvm_float_text(u32 bits, char* buf, u32 cap);
void jvm_double_text(u64 bits, char* buf, u32 cap);

// ---- attributes ----

// The first attribute of `kind` in [first, first + count), or null.
const JvmAttr* jvm_attr_find(const JvmClassFile* c, u32 first, u32 count, u8 kind);
inline const JvmAttr* jvm_class_attr(const JvmClassFile* c, u8 kind) {
    return jvm_attr_find(c, c->class_attr_first, c->class_attr_count, kind);
}
// Bootstrap method `i` of the BootstrapMethods attribute: MethodHandle index, argument count and the offset of the
// u2 argument indices. False when absent / out of range.
bool jvm_bootstrap(const JvmClassFile* c, const u8* d, u32 i, u16* handle, u16* nargs, u32* args_off);
// Java SE release of a class version ("1.1" .. "25"), or null for unknown majors.
const char* jvm_release_name(u16 major);
// Access flags as text ("public static final"); kind 0 class, 1 field, 2 method, 3 inner class.
u32 jvm_flags_text(u16 flags, u8 kind, char* buf, u32 cap);

// One annotation (RuntimeVisibleAnnotations element etc.) at class-relative offset *pos, rendered like
// `@java.lang.Deprecated(since="9")`; advances *pos. `limit` = end of the attribute. False when malformed.
bool jvm_annotation_text(const JvmClassFile* c, const u8* d, u32* pos, u32 limit, char* buf, u32 cap);

// ---- StackMapTable (JVMS §4.7.4) ----

enum JvmVerifyTag : u8 {
    JVT_TOP = 0, JVT_INTEGER = 1, JVT_FLOAT = 2, JVT_DOUBLE = 3, JVT_LONG = 4,
    JVT_NULL = 5, JVT_UNINIT_THIS = 6, JVT_OBJECT = 7, JVT_UNINIT = 8,
};

struct JvmVerifyType {
    u8 tag;                     // JvmVerifyTag (0..8)
    u16 data;                   // JVT_OBJECT: constant-pool Class index; JVT_UNINIT: bytecode offset of `new`
};

struct JvmStackMapFrame {
    u32 pc;                     // method-relative bytecode offset
    u32 local_first;            // index into JvmStackMap.types
    u16 local_count;
    u32 stack_first;            // index into JvmStackMap.types
    u16 stack_count;
};

struct JvmStackMap {
    JvmStackMapFrame* frames;
    u32 frame_count;
    JvmVerifyType* types;
    u32 type_count;
};

// Decodes a method's StackMapTable attribute into `out` (allocated from `arena`).
// Returns false when absent or malformed.
bool jvm_stack_map_parse(const JvmClassFile* c, const u8* d, u32 method_index, Arena* arena, JvmStackMap* out);

// Decodes @kotlin.Metadata (d1/d2) from the class's RuntimeVisibleAnnotations into `out` (allocated from `arena`).
struct KotlinMeta;
bool jvm_kotlin_meta(const JvmClassFile* c, const u8* d, Arena* arena, KotlinMeta* out);
