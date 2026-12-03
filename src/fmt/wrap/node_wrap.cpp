// Shared helpers of the script-runtime wrappers (fmt/wrap/node_wrap.h).
#include "fmt/wrap/node_wrap.h"
#include "fmt/pe_extra.h"
#include "fmt/vm/vm_format.h"
#include "core/arena.h"
#include "core/json.h"
#include "search/search.h"
#include <stdio.h>
#include <stdlib.h>

void node_list_init(NodeListBuf* b, Arena* arena) {
    *b = {};
    b->arena = arena;
}

void node_list_free(NodeListBuf* b) { vec_free(&b->e); }

u32 node_add(NodeListBuf* b, const char* path, u32 path_len, u64 size, u64 packed, u64 offset, u8 flags, const u8* data,
             const char* label) {
    if (b->oom || b->e.count >= NODE_MAX_ENTRIES) return CE_NONE;
    // Normalise: '\' -> '/', no leading "./" or '/', no trailing '/'.
    while (path_len && (path[0] == '/' || path[0] == '\\')) { ++path; --path_len; }
    while (path_len >= 2 && path[0] == '.' && (path[1] == '/' || path[1] == '\\')) {
        path += 2;
        path_len -= 2;
        while (path_len && (path[0] == '/' || path[0] == '\\')) { ++path; --path_len; }
    }
    while (path_len && (path[path_len - 1] == '/' || path[path_len - 1] == '\\')) --path_len;
    char* p = arena_strdup(b->arena, path, path_len);
    ContainerEntry* e = vec_push(&b->e);
    if (!p || !e) { b->oom = true; return CE_NONE; }
    u8 depth = 0;
    for (u32 i = 0; i < path_len; ++i) {
        if (p[i] == '\\') p[i] = '/';
        if (p[i] == '/' && depth < 255) ++depth;
    }
    *e = {};
    e->path = p;
    e->label = label;
    e->size = size;
    e->packed = packed;
    e->offset = offset;
    e->parent = CE_NONE;
    e->flags = flags;
    e->depth = depth;
    e->data = data;
    return b->e.count - 1;
}

bool node_list_finish(NodeListBuf* b, ContainerList* out) {
    const u32 n = b->e.count;
    ContainerEntry* e = arena_push_array<ContainerEntry>(b->arena, n ? n : 1);
    if (!e || b->oom) { node_list_free(b); return false; }
    if (n) memcpy(e, b->e.data, n * sizeof(ContainerEntry));
    out->entries = e;
    out->count = n;
    node_list_free(b);
    return true;
}

u8 node_classify(const u8* p, u64 n) {
    if (!p || !n) return 0;
    if (vm_format_detect(p, n)) return CE_VM;
    if (container_detect(p, n) != CT_NONE) return CE_CONTAINER;
    if (image_detect(p, n) != FMT_UNKNOWN) return CE_IMAGE;
    return 0;
}

static bool vs_value(const PeVersionInfo* v, const char* key, char* out, u32 cap) {
    for (u32 i = 0; i < v->string_count; ++i) {
        const PeVersionString& s = v->strings[i];
        if (!s.key || !s.value || _stricmp(s.key, key) || !s.value[0]) continue;
        snprintf(out, cap, "%s", s.value);
        return true;
    }
    return false;
}

bool node_pe_version(CtProbeIn* in, char* out, u32 cap) {
    if (!cap) return false;
    out[0] = 0;
    if (!in->img || in->img->format != FMT_PE) return false;
    if (!in->pe) {
        PeExtra* x = arena_push_array<PeExtra>(in->arena, 1);
        if (!x || !pe_extra_parse(in->img, in->arena, x)) return false;
        in->pe = x;
    }
    const PeVersionInfo* v = &in->pe->version;
    if (!v->present) return false;
    if (vs_value(v, "ProductVersion", out, cap) || vs_value(v, "FileVersion", out, cap)) {
        // "v22.23.1" -> "22.23.1"; cut at the first space ("1.4.5 (abcdef)").
        if (out[0] == 'v' || out[0] == 'V') memmove(out, out + 1, strlen(out));
        for (char* c = out; *c; ++c)
            if (*c == ' ') { *c = 0; break; }
        return out[0] != 0;
    }
    snprintf(out, cap, "%u.%u.%u", v->product_ms >> 16, v->product_ms & 0xFFFF, v->product_ls >> 16);
    return v->product_ms || v->product_ls;
}

const u8* node_memmem(const u8* p, u64 n, const char* needle, u32 len) {
    if (!len || n < len) return nullptr;
    if (n >= 4096 && len >= 2 && len <= PATTERN_MAX) {
        BytePattern pat = {};
        pat.len = len;
        memcpy(pat.value, needle, len);
        memset(pat.mask, 0xFF, len);
        u64 off;
        return pattern_scan(&pat, p, n, 0, &off, 1) ? p + off : nullptr;
    }
    const u8 first = (u8)needle[0];
    const u8* end = p + n - len + 1;
    for (const u8* q = p; q < end;) {
        q = (const u8*)memchr(q, first, (size_t)(end - q));
        if (!q) return nullptr;
        if (!memcmp(q, needle, len)) return q;
        ++q;
    }
    return nullptr;
}

const u8* node_memmem_masked(const u8* p, u64 n, const char* masked) {
    char m[64];
    u32 len = 0;
    while (masked[len] && len < sizeof(m) - 1) {
        m[len] = (char)(masked[len] - 1);
        ++len;
    }
    m[len] = 0;
    return node_memmem(p, n, m, len);
}

const u8* node_memrmem(const u8* p, u64 n, const char* needle, u32 len) {
    if (!len || n < len) return nullptr;
    for (u64 i = n - len + 1; i-- > 0;)
        if (p[i] == (u8)needle[0] && !memcmp(p + i, needle, len)) return p + i;
    return nullptr;
}

u32 node_find_shallow(const ContainerList* l, const char* name) {
    const size_t nl = strlen(name);
    u32 best = CE_NONE, best_depth = 0xFFFFFFFF;
    for (u32 i = 0; i < l->count; ++i) {
        const ContainerEntry& e = l->entries[i];
        if (!e.path || e.flags & CE_DIR) continue;
        const size_t pl = strlen(e.path);
        if (pl < nl || strcmp(e.path + pl - nl, name)) continue;
        if (pl > nl && e.path[pl - nl - 1] != '/') continue;
        if (strstr(e.path, "node_modules/")) continue;
        if (e.depth < best_depth) { best = i; best_depth = e.depth; }
    }
    return best;
}

bool node_member_bytes(const ContainerList* l, u32 index, Arena* arena, u64 cap, const u8** out, u64* out_size) {
    char err[160];
    return container_extract(l, index, arena, cap, out, out_size, err, sizeof(err)) && *out;
}

const char* node_json_str(const JsonDoc* d, u32 obj, const char* key) {
    const u32 n = json_get(d, obj, key);
    return n != JSON_NONE && json_kind(d, n) == JSON_STRING ? json_str(d, n) : "";
}

bool node_manifest_package_json(const ContainerList* l, MfDoc* doc, u32 parent, Arena* arena) {
    const u32 i = node_find_shallow(l, "package.json");
    if (i == CE_NONE) return false;
    const u8* p;
    u64 n;
    if (!node_member_bytes(l, i, arena, 4 * MiB, &p, &n)) return false;
    JsonDoc j = {};
    if (!json_parse(&j, (const char*)p, (u32)n) || json_kind(&j, 0) != JSON_OBJECT) {
        json_free(&j);
        return false;
    }
    const u32 s = mf_section(doc, parent, "package.json");
    mf_kv(doc, s, "path", l->entries[i].path);
    static const char* const keys[] = { "name", "version", "description", "main", "type", "license" };
    for (const char* k : keys) {
        const char* v = node_json_str(&j, 0, k);
        if (v[0]) mf_kv(doc, s, k, v);
    }
    const u32 bin = json_get(&j, 0, "bin");
    if (json_kind(&j, bin) == JSON_STRING) mf_kv(doc, s, "bin", json_str(&j, bin));
    static const char* const dep_keys[] = { "dependencies", "optionalDependencies", "peerDependencies" };
    for (const char* k : dep_keys) {
        const u32 deps = json_get(&j, 0, k);
        if (json_kind(&j, deps) != JSON_OBJECT || !json_node(&j, deps)->count) continue;
        const u32 list = mf_list(doc, s, k);
        u32 shown = 0;
        for (u32 c = json_node(&j, deps)->first; c != JSON_NONE && shown < 4096; c = json_node(&j, c)->next, ++shown)
            mf_itemf(doc, list, "%s %s", json_key(&j, c), json_str(&j, c));
    }
    json_free(&j);
    return true;
}
