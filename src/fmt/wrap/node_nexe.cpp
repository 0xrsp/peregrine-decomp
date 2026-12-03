// nexe (docs/MANAGED.md §3.12): a Node binary + bundled code + resources + 32-byte trailer at the end of the file:
//   "<nexe~~sentinel>" (16), f64 LE code size, f64 LE resource size
// The code is the bootstrap + application bundle (JS). Resources: nexe 5 stores a zip (paths "snapshot/..."); nexe 2–4
// concatenate the files and index them in the code as process.__nexe = {"resources": {"./path": [offset, length]}}.
// Unrecognized resource blobs are listed raw ("payload found, layout unknown").
#include "fmt/wrap/node_wrap.h"
#include "core/arena.h"
#include "core/json.h"
#include <stdio.h>

namespace {

const char SENTINEL[] = "<nexe~~sentinel>";

struct NexeInfo {               // ContainerList.user
    u64 code_size, res_size;
    const char* layout;         // "zip resources", "indexed resources", "raw resources"
    ContainerList* zip;         // nexe 5: the resources zip (entries [zip_first, ...) delegate to it)
    u32 zip_first;
};

bool f64_size(const u8* p, u64* out) {
    f64 v;
    memcpy(&v, p, 8);
    if (!(v >= 0) || v > 9.0e15 || v != (f64)(u64)v) return false;
    *out = (u64)v;
    return true;
}

bool trailer(const u8* d, u64 n, u64* code, u64* res) {
    if (n < 32 || memcmp(d + n - 32, SENTINEL, 16)) return false;
    if (!f64_size(d + n - 16, code) || !f64_size(d + n - 8, res)) return false;
    return *code <= n - 32 && *res <= n - 32 - *code;
}

bool nexe_probe(CtProbeIn* in, CtSpan* out) {
    u64 code, res;
    u64 end = in->size;
    if (!trailer(in->file, end, &code, &res)) {
        end = ct_pe_signed_end(in->file, in->size);
        if (end >= in->size || !trailer(in->file, end, &code, &res)) return false;
    }
    const u64 start = end - 32 - code - res;
    out->data = in->file + start;
    out->size = end - start;
    char v[32];
    if (node_pe_version(in, v, sizeof(v))) snprintf(out->version, sizeof(out->version), "Node %s", v);
    return true;
}

const u8* find_nexe_obj(const u8* buf, u64 len) {
    static const char key[] = "process.__nexe";
    const u32 klen = sizeof(key) - 1;
    const u8* end = buf + len;
    for (u64 off = 0; off + klen < len;) {
        const u8* h = node_memmem(buf + off, len - off, key, klen);
        if (!h) return nullptr;
        const u8* p = h + klen;
        while (p < end && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) ++p;
        if (p < end && *p == '=') {
            ++p;
            while (p < end && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) ++p;
            if (p < end && *p == '{') return p;
        }
        off = (u64)(h - buf) + klen;
    }
    return nullptr;
}

// nexe 2–4: {"resources": {...}} after "process.__nexe = " (or minified "process.__nexe=") in the code.
bool indexed_resources(const u8* code, u64 code_n, const u8* res, u64 res_n, u64 res_off, NodeListBuf* l) {
    const u64 win = code_n < 4 * MiB ? code_n : 4 * MiB;
    const u8* p = find_nexe_obj(code, win);
    if (!p && code_n > win) p = find_nexe_obj(code + code_n - win, win);
    if (!p) return false;
    // The object ends at the matching brace (strings may contain braces: track quotes).
    const u8* end = code + code_n;
    u32 depth = 0;
    bool in_str = false;
    const u8* q = p;
    for (; q < end; ++q) {
        const u8 c = *q;
        if (in_str) {
            if (c == '\\') ++q;
            else if (c == '"') in_str = false;
            continue;
        }
        if (c == '"') in_str = true;
        else if (c == '{') ++depth;
        else if (c == '}' && depth && !--depth) { ++q; break; }
        if (!depth) return false;
    }
    if (depth || q > end) return false;
    JsonDoc j = {};
    bool ok = json_parse(&j, (const char*)p, (u32)(q - p)) && json_kind(&j, 0) == JSON_OBJECT;
    const u32 r = ok ? json_get(&j, 0, "resources") : JSON_NONE;
    ok = ok && json_kind(&j, r) == JSON_OBJECT && json_node(&j, r)->count;
    if (ok) {
        for (u32 c = json_node(&j, r)->first; c != JSON_NONE; c = json_node(&j, c)->next) {
            u64 off = 0, len = 0;
            const u32 a = json_kind(&j, c) == JSON_ARRAY ? json_node(&j, c)->first : JSON_NONE;
            if (a == JSON_NONE || !json_u64(&j, a, &off) || !json_u64(&j, json_node(&j, a)->next, &len) || off > res_n ||
                len > res_n - off)
                continue;
            const char* name = json_key(&j, c);
            node_add(l, name, (u32)strlen(name), len, len, res_off + off, node_classify(res + off, len), res + off, "resource");
        }
    }
    json_free(&j);
    return ok;
}

bool nexe_list(const u8* d, u64 n, Arena* arena, ContainerList* out, char* err, u32 err_cap) {
    *out = {};
    out->src = d;
    out->src_size = n;
    u64 code, res;
    if (!trailer(d, n, &code, &res) || code + res + 32 != n) { snprintf(err, err_cap, "nexe: bad trailer"); return false; }
    NexeInfo* info = arena_push_array<NexeInfo>(arena, 1);
    if (!info) { snprintf(err, err_cap, "out of memory"); return false; }
    info->code_size = code;
    info->res_size = res;
    NodeListBuf l;
    node_list_init(&l, arena);
    node_add(&l, "code.js", 7, code, code, 0, 0, d, "nexe bootstrap + application bundle");
    const u8* r = d + code;
    if (res >= 22 && r[0] == 'P' && r[1] == 'K' && ((r[2] == 3 && r[3] == 4) || (r[2] == 5 && r[3] == 6))) {
        ContainerList* z = arena_push_array<ContainerList>(arena, 1);
        char zerr[128];
        if (z && zip_list(r, res, arena, z, zerr, sizeof(zerr))) {
            info->zip = z;
            info->zip_first = l.e.count;
            info->layout = "zip resources";
            for (u32 i = 0; i < z->count; ++i) {
                const ContainerEntry& e = z->entries[i];
                const u32 k = node_add(&l, e.path, (u32)strlen(e.path), e.size, e.packed, code + e.offset, e.flags, nullptr, e.label);
                if (k != CE_NONE) l.e.data[k].method = e.method;
            }
        }
    }
    if (!info->layout && res && indexed_resources(d, code, r, res, code, &l)) info->layout = "indexed resources";
    if (!info->layout && res) {
        info->layout = "raw resources";
        node_add(&l, "resources.bin", 13, res, res, code, node_classify(r, res), r, "nexe resources (layout unknown)");
        snprintf(out->warnings, sizeof(out->warnings), "nexe: resources found, layout unknown");
    }
    if (!info->layout) info->layout = "no resources";
    if (!node_list_finish(&l, out)) { snprintf(err, err_cap, "out of memory"); return false; }
    out->entries[0].data = d;
    out->user = info;
    return true;
}

bool nexe_extract(const ContainerList* list, u32 index, Arena* arena, u64 cap, const u8** out, u64* out_size, char* err,
                  u32 err_cap) {
    *out = nullptr;
    *out_size = 0;
    if (index >= list->count) { snprintf(err, err_cap, "no such entry"); return false; }
    const NexeInfo* info = (const NexeInfo*)list->user;
    const ContainerEntry& e = list->entries[index];
    if (info && info->zip && index >= info->zip_first && index - info->zip_first < info->zip->count)
        return zip_extract(info->zip, index - info->zip_first, arena, cap, out, out_size, err, err_cap);
    if (!e.data) { snprintf(err, err_cap, "%s has no data", e.path); return false; }
    *out = e.data;
    *out_size = e.size < cap ? e.size : cap;
    return true;
}

bool nexe_manifest(const MfSource* src, MfDoc* doc) {
    bool any = false;
    for (u32 i = 0; i < src->payload_count; ++i) {
        const ContainerList& l = src->payloads[i];
        if (l.kind != CT_NEXE || !l.user) continue;
        const NexeInfo* info = (const NexeInfo*)l.user;
        const u32 s = mf_section_get(doc, MF_ROOT, "nexe");
        mf_kv(doc, s, "runtime", "Node.js");
        if (l.version[0]) mf_kv(doc, s, "version", l.version);
        mf_kv(doc, s, "entry script", "code.js (bootstrap + bundle)");
        mf_kvf(doc, s, "code", "%llu bytes", (unsigned long long)info->code_size);
        mf_kvf(doc, s, "resources", "%llu bytes, %s", (unsigned long long)info->res_size, info->layout);
        const u32 files = mf_list(doc, s, "file list");
        for (u32 k = 1; k < l.count && k < 4096; ++k)
            if (!(l.entries[k].flags & CE_DIR)) mf_item(doc, files, l.entries[k].path);
        node_manifest_package_json(&l, doc, s, src->arena);
        any = true;
    }
    return any;
}

const CtFormatDesc s_ct_nexe = { CT_NEXE, "nexe", CTW_TRAILER, false, nullptr, nexe_probe, nexe_list, nexe_extract };
const MfManifestProvider s_mf_nexe = { "nexe", 150, nexe_manifest };

}   // namespace

CT_REGISTER(s_ct_nexe);
MF_MANIFEST_REGISTER(s_mf_nexe);
