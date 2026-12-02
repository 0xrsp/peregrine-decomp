#pragma once
// JVM module state (VmModule.user of class-file / jar modules): every loaded class keeps its parsed class file
// (fmt/java/jvm_class.h) and, once the whole bundle is loaded, the resolution of its constant pool against the
// module (in-module type / method / field, or an import ref). The decoder (jvm_isa.cpp), the metadata / manifest
// providers (jvm_meta.cpp) and the tests read it; jvm_load.cpp fills it.
#include "fmt/java/jvm_class.h"
#include "fmt/vm/module.h"

enum JvmResKind : u8 { JR_NONE, JR_TYPE, JR_METHOD, JR_FIELD, JR_REF };

struct JvmRes {
    u32 id;                     // VmType / VmMethod / VmField / VmRef id
    u8 kind;                    // JvmResKind
};

struct JvmClassInfo {
    JvmClassFile cf;
    Rva base;                   // first byte of the class file in the image
    u32 type;                   // VmType id, VM_NONE for module-info
    u32 first_field, first_method;      // module ids of field / method 0 of this class
    u32 member;                 // bundle member (segment index); 0 for a flat file
    const char* path;           // bundle member path, null for a flat file
    u16 overlay;                // multi-release overlay META-INF/versions/N: N, else 0
    JvmRes* res;                // per constant-pool index (cp_count entries), null when unresolved
};

constexpr u32 JVM_STATE_MAGIC = 0x534D564Au;    // "JVMS"

struct JvmModState {
    u32 magic;                  // JVM_STATE_MAGIC
    JvmClassInfo* classes; u32 class_count, class_cap;
    u32* class_of_type;         // VmType id -> classes index (type_count entries once resolved)
    u32 type_count;
    u32 module_info;            // classes index of module-info, VM_NONE
    u16 min_major, max_major;
    u32 main_class;             // string id of the manifest main class as written (Start-Class / Main-Class), 0 = none
};

// The state of a JVM module (null for other modules).
const JvmModState* jvm_state(const VmModule* m);
// Class of a type / method (null when unknown).
const JvmClassInfo* jvm_class_of_type(const VmModule* m, u32 type);
const JvmClassInfo* jvm_class_of_method(const VmModule* m, u32 method);
// The class info whose bytes contain rva (bundle member / flat file), null if none.
const JvmClassInfo* jvm_class_at(const VmModule* m, Rva rva);
// Index of the member inside its class: method id - first_method (0xFFFF when not a member).
inline u32 jvm_method_index(const JvmClassInfo* ci, u32 method) { return method - ci->first_method; }

// Parameter list of a method descriptor as display text ("int, java.lang.String[]"); false if malformed.
bool jvm_params_text(const char* desc, char* out, u32 cap);
