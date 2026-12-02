#pragma once
// GraalVM native-image runtime metadata (docs/notes/mg-aot-graal.md, MANAGED.md §3.7): the image heap
// (.svm_heap, PE ".svm_hea"), its object layout (header / hub encoding, reference compression, String fields),
// hubs (DynamicHub = java.lang.Class objects) with their class names, and java.lang.String literals (Latin-1 /
// UTF-16 coder). The layout is not read from version tables: it is derived from the heap itself, anchored on the
// literal "java.lang.String" (its byte[], its String object, the String hub whose name field points at it, the
// Class hub that is its own hub), and verified with the String hash codes stored in the heap.
#include "core/types.h"

struct Arena;
struct Image;

struct GvmHub {                         // java.lang.Class / DynamicHub object
    Rva rva;
    const char* name;                   // "java.lang.String", "GvmHello$Circle", "[B"
};

struct GvmString {                      // java.lang.String object in the image heap
    Rva obj;                            // the String object (what code references)
    Rva data;                           // first byte of its byte[] contents
    u32 len;                            // characters
    u8 utf16;                           // coder: 0 = Latin-1 (1 byte per char), 1 = UTF-16LE
};

struct GvmInfo {
    char java_version[32];              // "21.0.2" (java.version of the build JDK), "" when not found
    char vm_version[96];                // "21.0.2+13-jvmci-23.1-b30" (java.vm.version), ""
    char graal_version[64];             // "GraalVM CE 21.0.2+13.1" (java.vm.name-style product string), ""
    bool is_dll;
    bool isolate_exports;               // graal_create_isolate / IsolateEnterStub entry points
    Rva heap; u32 heap_size;            // image heap section
    i64 heap_base;                      // RVA of the heap base the compressed references are relative to
    u8 hub_shift;                       // header >> hub_shift << 3 = hub offset from the heap base (3 or 5)
    u8 ref_shift;                       // reference << ref_shift = offset from the heap base (0 or 3)
    u8 header_size;                     // object header bytes (8 with an identity-hash field, else 4)
    u8 array_length_off;                // array length field (the elements follow it)
    u8 str_value_off, str_hash_off, str_coder_off;
    u8 hub_name_off;                    // DynamicHub.name
    u32 class_hub, string_hub, bytes_hub;   // encoded header values
    GvmHub* hubs; u32 hub_count;        // sorted by rva
    GvmString* strs; u32 str_count;     // sorted by obj
    u32 bad_hash;                       // String objects whose stored hash didn't match their contents
    char warnings[256];
};

// Recognizes a native-image (image heap section, isolate exports or com.oracle.svm markers) and walks its heap.
// False when the image isn't a native-image. A native-image whose heap layout can't be derived still returns true
// (detection, versions) with a warning and no hubs / strings.
bool gvm_open(GvmInfo* g, Arena* arena, const Image* img);
const GvmHub* gvm_hub_at(const GvmInfo* g, Rva rva);
const GvmString* gvm_string_at(const GvmInfo* g, Rva obj);
// Java String.hashCode of Latin-1 / UTF-16LE contents (exposed for tests).
i32 gvm_java_hash(const u8* data, u32 len, bool utf16);
