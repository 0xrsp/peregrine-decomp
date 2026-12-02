// Jar helpers (jvm_jar.h): MANIFEST.MF parsing and member lookup.
#include "fmt/java/jvm_jar.h"
#include "core/arena.h"
#include "core/vec.h"
#include <string.h>

bool jvm_manifest_parse(const u8* d, u64 n, Arena* arena, JvmManifest* out) {
    *out = {};
    if (!d) return false;
    if (n >= 3 && d[0] == 0xEF && d[1] == 0xBB && d[2] == 0xBF) { d += 3; n -= 3; }     // tolerate a BOM
    constexpr u32 MAX_ATTRS = 4096;
    constexpr u64 MAX_VALUE = 64 * 1024;
    Vec<JvmMfAttr> v = {};
    Vec<char> val = {};
    u32 section = 0;
    bool in_value = false;          // the last attribute can still take continuation lines
    const char* key = nullptr;
    auto flush = [&]() {
        if (!in_value) return;
        in_value = false;
        if (v.count >= MAX_ATTRS) return;
        const char* s = arena_strdup(arena, val.count ? val.data : "", val.count);
        if (s) vec_push(&v, JvmMfAttr{ key, s, section });
    };
    u64 i = 0;
    while (i < n) {
        u64 e = i;
        while (e < n && d[e] != '\n' && d[e] != '\r') ++e;
        const u8* line = d + i;
        const u64 len = e - i;
        i = e;
        if (i < n && d[i] == '\r') ++i;                 // CR, LF or CRLF
        if (i < n && d[i] == '\n') ++i;
        if (!len) {                                     // blank line: section break
            flush();
            if (v.count && v.data[v.count - 1].section == section) ++section;
            continue;
        }
        if (line[0] == ' ') {                           // continuation
            if (in_value && val.count + len <= MAX_VALUE)
                for (u64 k = 1; k < len; ++k) vec_push(&val, (char)line[k]);
            continue;
        }
        flush();
        u64 colon = 0;
        while (colon < len && line[colon] != ':') ++colon;
        if (colon == len || !colon) continue;           // malformed line: ignored
        key = arena_strdup(arena, (const char*)line, colon);
        val.count = 0;
        u64 vs = colon + 1;
        if (vs < len && line[vs] == ' ') ++vs;
        for (u64 k = vs; k < len && val.count < MAX_VALUE; ++k) vec_push(&val, (char)line[k]);
        in_value = key != nullptr;
    }
    flush();
    vec_free(&val);
    out->attrs = arena_push_array<JvmMfAttr>(arena, v.count ? v.count : 1);
    if (!out->attrs) { vec_free(&v); return false; }
    if (v.count) memcpy(out->attrs, v.data, (size_t)v.count * sizeof(JvmMfAttr));
    out->count = v.count;
    u32 secs = 0;
    for (u32 k = 0; k < v.count; ++k) if (v.data[k].section > secs) secs = v.data[k].section;
    out->sections = secs;
    vec_free(&v);
    return true;
}

const char* jvm_manifest_get(const JvmManifest* m, const char* key) {
    for (u32 i = 0; i < m->count; ++i)
        if (m->attrs[i].section == 0 && !_stricmp(m->attrs[i].key, key)) return m->attrs[i].value;
    return nullptr;
}

u32 jvm_zip_find(const ContainerList* l, const char* path) {
    for (u32 i = 0; i < l->count; ++i)
        if (l->entries[i].path && !strcmp(l->entries[i].path, path)) return i;
    return CE_NONE;
}

const u8* jvm_zip_read(const ContainerList* l, const char* path, Arena* arena, u64 cap, u64* size) {
    *size = 0;
    const u32 i = jvm_zip_find(l, path);
    if (i == CE_NONE) return nullptr;
    const u8* d = nullptr;
    char err[160];
    if (!container_extract(l, i, arena, cap, &d, size, err, sizeof(err))) return nullptr;
    return d;
}

bool jvm_is_jar_list(const ContainerList* l) {
    return l->kind == CT_ZIP && (l->subkind == CTS_JAR || l->subkind == CTS_WAR || l->subkind == CTS_EAR ||
                                 l->subkind == CTS_SPRING_BOOT);
}

u16 jvm_overlay_of(const char* path) {
    static const char prefix[] = "META-INF/versions/";
    if (strncmp(path, prefix, sizeof(prefix) - 1)) return 0;
    u32 v = 0;
    const char* p = path + sizeof(prefix) - 1;
    for (; *p >= '0' && *p <= '9' && v < 10000; ++p) v = v * 10 + (u32)(*p - '0');
    return *p == '/' && v ? (u16)v : 0;
}
