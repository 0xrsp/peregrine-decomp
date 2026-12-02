#pragma once
// Jar helpers (docs/MANAGED.md §3.4 T1 / T2): META-INF/MANIFEST.MF parsing (JAR File Specification: "Name: Value"
// lines, 72-byte continuation lines starting with one space, sections separated by blank lines) and member lookup in a
// zip ContainerList.
#include "fmt/container.h"

struct Arena;

struct JvmMfAttr {
    const char* key;
    const char* value;          // continuation lines joined
    u32 section;                // 0 = main section, 1.. = per-entry sections in order
};

struct JvmManifest {
    JvmMfAttr* attrs; u32 count;
    u32 sections;               // per-entry sections ("Name:" blocks)
};

// Parses MANIFEST.MF bytes (CR / LF / CRLF line ends; at most 4096 attributes). Strings in `arena`.
bool jvm_manifest_parse(const u8* d, u64 n, Arena* arena, JvmManifest* out);
// Main-section value of `key` (case-insensitive, as the spec says), or null.
const char* jvm_manifest_get(const JvmManifest* m, const char* key);

// Entry index of an exact path in a container list, CE_NONE if missing.
u32 jvm_zip_find(const ContainerList* l, const char* path);
// Bytes of a member (decompressed, at most `cap`), null when missing / undecodable.
const u8* jvm_zip_read(const ContainerList* l, const char* path, Arena* arena, u64 cap, u64* size);
// A zip that holds Java code: jar / war / ear / Spring Boot subkinds.
bool jvm_is_jar_list(const ContainerList* l);
// Multi-release overlay of a member path: N for "META-INF/versions/N/...", else 0.
u16 jvm_overlay_of(const char* path);
