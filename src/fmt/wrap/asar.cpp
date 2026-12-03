// Electron app.asar (docs/MANAGED.md §3.12): a Chromium Pickle header followed by the file bytes.
//   u32 4 (pickle payload size), u32 header_size  — a pickle holding one u32
//   header pickle: u32 payload size, u32 JSON length, JSON (UTF-8), padding to 4
//   file data at 8 + header_size; JSON: {"files": {name: {"files": {...}} | {"size", "offset" (decimal string),
//   "unpacked", "executable", "integrity"} | {"link": target}}}
// Files marked "unpacked" live next to the archive in <name>.asar.unpacked/ and are listed without data.
#include "fmt/wrap/node_wrap.h"
#include "core/arena.h"
#include "core/json.h"
#include <stdio.h>
#include <stdlib.h>

namespace {

constexpr u32 ASAR_MAX_DEPTH = 64;

struct AsarHeader { u64 data_off; u32 json_off, json_len; };

bool asar_header(const u8* d, u64 n, AsarHeader* h) {
    if (n < 18 || node_rd32(d) != 4) return false;
    const u32 hs = node_rd32(d + 4);
    if (hs < 10 || hs > n - 8) return false;
    const u32 payload = node_rd32(d + 8), jl = node_rd32(d + 12);
    if (payload < 4 || payload > hs - 4 || !jl || jl > payload - 4 || jl > hs - 8) return false;
    if (d[16] != '{') return false;
    h->data_off = 8ull + hs;
    h->json_off = 16;
    h->json_len = jl;
    return true;
}

bool asar_detect(const u8* d, u64 n) {
    AsarHeader h;
    if (!asar_header(d, n, &h)) return false;
    // Fast path: {"files": as the first key, allowing whitespace; fallback: "files" anywhere in first 4 KiB.
    u32 i = 17;
    while (i < 16 + h.json_len && (d[i] == ' ' || d[i] == '\n' || d[i] == '\r' || d[i] == '\t')) ++i;
    if (16 + h.json_len - i >= 8 && !memcmp(d + i, "\"files\"", 7)) return true;
    const u32 scan = h.json_len < 4096 ? h.json_len : 4096;
    return node_memmem(d + 16, scan, "\"files\"", 7) != nullptr;
}

struct AsarWalk {
    const JsonDoc* j;
    const u8* d; u64 n;
    u64 data_off;
    NodeListBuf* out;
    char path[4096];
    u32 unpacked, links, bad;
};

void walk(AsarWalk* w, u32 files, u32 plen, u32 depth) {
    if (depth > ASAR_MAX_DEPTH || json_kind(w->j, files) != JSON_OBJECT) return;
    for (u32 c = json_node(w->j, files)->first; c != JSON_NONE; c = json_node(w->j, c)->next) {
        const char* name = json_key(w->j, c);
        const u32 nl = (u32)strlen(name);
        if (!nl || plen + nl + 2 >= sizeof(w->path) || json_kind(w->j, c) != JSON_OBJECT) { ++w->bad; continue; }
        u32 len = plen;
        if (len) w->path[len++] = '/';
        memcpy(w->path + len, name, nl);
        len += nl;
        w->path[len] = 0;
        const u32 sub = json_get(w->j, c, "files");
        if (sub != JSON_NONE) {
            node_add(w->out, w->path, len, 0, 0, 0, CE_DIR, nullptr, nullptr);
            walk(w, sub, len, depth + 1);
            continue;
        }
        const u32 link = json_get(w->j, c, "link");
        if (link != JSON_NONE) {
            const char* t = json_str(w->j, link);
            const u32 tl = (u32)strlen(t);
            char* label = (char*)arena_push(w->out->arena, tl + 4, 1);
            if (label) snprintf(label, tl + 4, "-> %s", t);
            node_add(w->out, w->path, len, 0, 0, 0, CE_UNSUPPORTED, nullptr, label);
            ++w->links;
            continue;
        }
        u64 size = 0, off = 0;
        json_u64(w->j, json_get(w->j, c, "size"), &size);
        bool unpacked = false;
        json_bool(w->j, json_get(w->j, c, "unpacked"), &unpacked);
        if (unpacked) {
            node_add(w->out, w->path, len, size, 0, 0, CE_UNSUPPORTED, nullptr, "stored outside: <archive>.asar.unpacked/");
            ++w->unpacked;
            continue;
        }
        const u32 off_node = json_get(w->j, c, "offset");
        const bool has_off = json_u64(w->j, off_node, &off);
        if ((!has_off && !(size == 0 && off_node == JSON_NONE)) || off > w->n - w->data_off ||
            size > w->n - w->data_off - off) {
            node_add(w->out, w->path, len, size, 0, 0, CE_UNSUPPORTED, nullptr, "data outside the archive");
            ++w->bad;
            continue;
        }
        const u8* p = w->d + w->data_off + off;
        bool exec = false;
        json_bool(w->j, json_get(w->j, c, "executable"), &exec);
        node_add(w->out, w->path, len, size, size, w->data_off + off, node_classify(p, size), p, exec ? "executable" : nullptr);
    }
}

bool asar_list(const u8* d, u64 n, Arena* arena, ContainerList* out, char* err, u32 err_cap) {
    *out = {};
    out->src = d;
    out->src_size = n;
    AsarHeader h;
    if (!asar_header(d, n, &h)) { snprintf(err, err_cap, "asar: bad pickle header"); return false; }
    JsonDoc j = {};
    if (!json_parse(&j, (const char*)d + h.json_off, h.json_len) || json_kind(&j, 0) != JSON_OBJECT) {
        snprintf(err, err_cap, "asar: header JSON: %s", j.err[0] ? j.err : "not an object");
        json_free(&j);
        return false;
    }
    NodeListBuf l;
    node_list_init(&l, arena);
    AsarWalk w = {};
    w.j = &j;
    w.d = d;
    w.n = n;
    w.data_off = h.data_off;
    w.out = &l;
    walk(&w, json_get(&j, 0, "files"), 0, 0);
    json_free(&j);
    if (!node_list_finish(&l, out)) { snprintf(err, err_cap, "out of memory"); return false; }
    if (w.unpacked || w.links || w.bad)
        snprintf(out->warnings, sizeof(out->warnings), "%u file%s in .asar.unpacked, %u link%s, %u bad entr%s", w.unpacked,
                 w.unpacked == 1 ? "" : "s", w.links, w.links == 1 ? "" : "s", w.bad, w.bad == 1 ? "y" : "ies");
    return true;
}

bool asar_extract(const ContainerList* list, u32 index, Arena*, u64 cap, const u8** out, u64* out_size, char* err,
                  u32 err_cap) {
    *out = nullptr;
    *out_size = 0;
    if (index >= list->count) { snprintf(err, err_cap, "no such entry"); return false; }
    const ContainerEntry& e = list->entries[index];
    if (!e.data) {
        snprintf(err, err_cap, "%s: %s", e.path, e.label ? e.label : "no data in the archive");
        return false;
    }
    *out = e.data;
    *out_size = e.size < cap ? e.size : cap;
    return true;
}

const CtFormatDesc s_ct_asar = { CT_ASAR, "asar", CTW_FILE, false, asar_detect, nullptr, asar_list, asar_extract };

}   // namespace

CT_REGISTER(s_ct_asar);
