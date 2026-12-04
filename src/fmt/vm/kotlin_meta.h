#pragma once
// Kotlin @kotlin.Metadata (d1/d2) decoder shared by JVM class files and Android DEX files.
// Decodes Kotlin's 7-bit-packed BitEncoding on d1[], resolves JvmProtoBuf.StringTableTypes against d2[],
// and walks the protobuf Class / Package / Function / Property / Constructor / Type messages.
#include "core/types.h"

struct Arena;

enum KotlinKind : u8 {
    KT_UNKNOWN = 0,
    KT_CLASS = 1,
    KT_FILE_FACADE = 2,
    KT_SYNTHETIC_CLASS = 3,
    KT_MULTI_FILE_FACADE = 4,
    KT_MULTI_FILE_PART = 5,
};

struct KotlinParam {
    const char* name;           // parameter name (null if absent)
    const char* type;           // formatted type with nullability/generics (e.g. "List<String>?", "int")
    bool nullable;
};

struct KotlinFunc {
    const char* name;           // Kotlin function name ("<init>" for constructors)
    const char* jvm_name;       // JVM method name from method_signature (null -> same as name)
    const char* jvm_desc;       // JVM descriptor from method_signature (null if absent)
    const char* ret_type;       // formatted return type with nullability/generics (null if absent/void)
    bool ret_nullable;
    bool is_ctor;
    KotlinParam* params;
    u32 param_count;
};

struct KotlinProp {
    const char* name;           // Kotlin property name
    const char* type;           // formatted property type with nullability/generics (null if absent)
    bool nullable;
    const char* field_name;     // JVM backing field name (null if absent)
    const char* getter_name;    // JVM getter name (e.g. "getFoo"), null if absent
    const char* getter_desc;
    const char* setter_name;    // JVM setter name (e.g. "setFoo"), null if absent
    const char* setter_desc;
    const char* setter_param;   // setter parameter name (null -> "value")
};

struct KotlinMeta {
    u8 kind;                    // KotlinKind
    i32 mv[3];                  // metadata version
    u8 mv_count;
    const char* fq_name;        // class fq_name (for KT_CLASS), null otherwise
    KotlinFunc* funcs;
    u32 func_count;
    KotlinProp* props;
    u32 prop_count;
    const char** enum_entries;
    u32 enum_count;
};

// Raw annotation payload extracted from @kotlin.Metadata (JVM RuntimeVisibleAnnotations or DEX annotations).
struct KotlinRaw {
    u8 kind;
    i32 mv[3];
    u8 mv_count;
    const u8* const* d1;        // MUTF-8 byte pointers for each d1[] element
    const u32* d1_len;          // MUTF-8 byte lengths
    u32 d1_count;
    const char* const* d2;      // UTF-8 NUL-terminated strings for d2[]
    u32 d2_count;
};

// Decodes BitEncoding on raw->d1[] and walks the embedded protobuf Class / Package / Synthetic Function message.
// All output arrays and strings are allocated from `arena`. Returns false if malformed or empty.
bool kotlin_meta_decode(const KotlinRaw* raw, Arena* arena, KotlinMeta* out);

// Finds the KotlinFunc matching a JVM/DEX method name & descriptor (or null if none).
const KotlinFunc* kotlin_meta_find_func(const KotlinMeta* km, const char* jvm_name, const char* jvm_desc);

// Finds the KotlinProp whose getter or setter matches a JVM/DEX method name & descriptor (or null).
// `*is_setter` is set to true for setter match, false for getter match.
const KotlinProp* kotlin_meta_find_accessor(const KotlinMeta* km, const char* jvm_name, const char* jvm_desc, bool* is_setter);
