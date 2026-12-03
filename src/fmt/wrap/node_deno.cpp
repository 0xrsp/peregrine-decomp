// Deno `deno compile` executables (docs/MANAGED.md §3.12). Layout by version:
//   Deno 2.x: a PE resource RCDATA "D3N0L4ND" (libsui; ELF section / Mach-O "__d3n0l4nd" elsewhere) holding
//     "d3n0l4nd", u64 metadata length + metadata JSON (entrypoint_key, argv, permissions, v8_flags, ...),
//     u64 npm snapshot length + snapshot, remote-module / redirect tables (version dependent),
//     u64 VFS length + VFS JSON, u64 file data length + file data, [source maps ...], "d3n0l4nd".
//     VFS JSON: [{"Dir": {"n": name, "e": [...]}}, {"File": {"n": name, "o": [off, len] (source), "m": [off, len]
//     (transpiled), "s": [off, len] (source map), ...}}, {"Symlink": {"n", "p"}}] — or the 2.0 spelling
//     {"name", "entries": [...]} / {"File": {"name", "offset", "len"}}. Offsets are relative to the file data.
//     The VFS section is found by its length chain: u64 L, JSON, u64 F, F bytes, rest ending in the magic.
//   Deno 1.x: appended eszip + metadata with the trailer "d3n0l4nd" + u64 BE eszip pos + u64 BE metadata pos:
//     listed raw ("payload found, layout unknown"), the eszip format is not decoded.
#include "fmt/wrap/node_wrap.h"
#include "fmt/elf.h"
#include "core/arena.h"
#include "core/json.h"
#include <stdio.h>

namespace {

const char MAGIC[] = "d3n0l4nd";
constexpr u32 DENO_MAX_DEPTH = 48;

struct DenoInfo {               // ContainerList.user
    bool legacy;                // 1.x trailer layout (not decoded)
    u64 meta_off, meta_len;     // metadata JSON (offsets in the span)
    u64 npm_len;
    u64 vfs_off, vfs_len, data_off, data_len;
    u32 files, dirs, links;
};

u64 be64(const u8* p) {
    u64 v = 0;
    for (u32 i = 0; i < 8; ++i) v = v << 8 | p[i];
    return v;
}

bool is_new_layout(const u8* d, u64 n) {
    if (n < 40 || memcmp(d, MAGIC, 8) || memcmp(d + n - 8, MAGIC, 8)) return false;
    const u64 ml = node_rd64(d + 8);
    return ml <= n - 24 && d[16] == '{';
}

bool deno_elf_note(CtProbeIn* in, const u8** data, u64* size) {
    const Image* img = in->img;
    if (!img || !img->elf) return false;
    for (u32 i = 0; i < img->elf->section_count; ++i) {
        const ElfSection& s = img->elf->sections[i];
        if (s.type != 7 /* SHT_NOTE */ || s.offset >= in->size || s.size > in->size - s.offset) continue;
        const u8* p = in->file + s.offset;
        u64 q = 0;
        while (s.size - q >= 12) {
            const u32 namesz = node_rd32(p + q), descsz = node_rd32(p + q + 4);
            const u64 name_off = q + 12, desc_off = name_off + ((namesz + 3ull) & ~3ull);
            if (desc_off > s.size || descsz > s.size - desc_off) break;
            if (namesz >= 8 && (!memcmp(p + name_off, "d3n0l4nd", 8) || !memcmp(p + name_off, "D3N0L4ND", 8))) {
                *data = p + desc_off;
                *size = descsz;
                return true;
            }
            q = desc_off + ((descsz + 3ull) & ~3ull);
        }
    }
    return false;
}

bool deno_probe_legacy(const u8* f, u64 s, CtSpan* out) {
    if (s < 24 || memcmp(f + s - 24, MAGIC, 8)) return false;
    const u64 eszip = be64(f + s - 16), meta = be64(f + s - 8);
    if (eszip >= s - 24 || meta >= s - 24 || meta < eszip) return false;
    out->data = f + eszip;
    out->size = s - eszip;
    snprintf(out->version, sizeof(out->version), "1.x (eszip)");
    return true;
}

bool deno_probe(CtProbeIn* in, CtSpan* out) {
    const u8* d;
    u64 n;
    const bool found = ct_find_resource(in, 10 /* RT_RCDATA */, nullptr, 0, "D3N0L4ND", &d, &n) ||
                       ct_find_section(in, "d3n0l4nd", &d, &n) || ct_find_section(in, "__SUI,__d3n0l4nd", &d, &n) ||
                       ct_find_section(in, "__d3n0l4nd", &d, &n) || deno_elf_note(in, &d, &n);
    if (found && is_new_layout(d, n)) {
        out->data = d;
        out->size = n;
        snprintf(out->version, sizeof(out->version), "2.x");
        return true;
    }
    // Deno 1.x trailer at the end of the file (or before Authenticode cert table).
    if (deno_probe_legacy(in->file, in->size, out)) return true;
    const u64 se = ct_pe_signed_end(in->file, in->size);
    return se < in->size && deno_probe_legacy(in->file, se, out);
}

struct DenoWalk {
    const JsonDoc* j;
    const u8* d;
    u64 data_off, data_len;
    NodeListBuf* out;
    DenoInfo* info;
    char path[4096];
};

bool span_of(const JsonDoc* j, u32 node, u64 data_len, u64* off, u64* len) {
    if (json_kind(j, node) != JSON_ARRAY || json_node(j, node)->count < 2) return false;
    const u32 a = json_node(j, node)->first;
    return json_u64(j, a, off) && json_u64(j, json_node(j, a)->next, len) && *off <= data_len && *len <= data_len - *off;
}

void add_file(DenoWalk* w, u32 plen, u64 off, u64 len, const char* suffix, const char* label) {
    char p[4200];
    const int pl = snprintf(p, sizeof(p), "%.*s%s", (int)plen, w->path, suffix);
    if (pl <= 0 || (u32)pl >= sizeof(p)) return;
    const u8* b = w->d + w->data_off + off;
    node_add(w->out, p, (u32)pl, len, len, w->data_off + off, suffix[0] ? 0 : node_classify(b, len), b, label);
}

void walk(DenoWalk* w, u32 entries, u32 plen, u32 depth) {
    const JsonDoc* j = w->j;
    if (depth > DENO_MAX_DEPTH || json_kind(j, entries) != JSON_ARRAY) return;
    for (u32 c = json_node(j, entries)->first; c != JSON_NONE; c = json_node(j, c)->next) {
        if (json_kind(j, c) != JSON_OBJECT || !json_node(j, c)->count) continue;
        const u32 inner = json_node(j, c)->first;           // {"Dir": {...}} / {"File": {...}} / {"Symlink": {...}}
        const char* kind = json_key(j, inner);
        const char* name = node_json_str(j, inner, "n");
        if (!name[0]) name = node_json_str(j, inner, "name");
        const u32 nl = (u32)strlen(name);
        if (!nl || plen + nl + 2 >= sizeof(w->path)) continue;
        u32 len = plen;
        if (len) w->path[len++] = '/';
        memcpy(w->path + len, name, nl);
        len += nl;
        w->path[len] = 0;
        if (!strcmp(kind, "Dir")) {
            node_add(w->out, w->path, len, 0, 0, 0, CE_DIR, nullptr, nullptr);
            ++w->info->dirs;
            u32 sub = json_get(j, inner, "e");
            if (sub == JSON_NONE) sub = json_get(j, inner, "entries");
            walk(w, sub, len, depth + 1);
        } else if (!strcmp(kind, "File")) {
            u64 off = 0, sz = 0;
            ++w->info->files;
            bool any_span = false;
            if (span_of(j, json_get(j, inner, "o"), w->data_len, &off, &sz)) {
                add_file(w, len, off, sz, "", nullptr);
                any_span = true;
            }
            if (span_of(j, json_get(j, inner, "m"), w->data_len, &off, &sz)) {
                add_file(w, len, off, sz, any_span ? ".transpiled.js" : "", "transpiled module");
                any_span = true;
            }
            if (span_of(j, json_get(j, inner, "s"), w->data_len, &off, &sz)) {
                add_file(w, len, off, sz, ".map", "source map");
                any_span = true;
            }
            if (!any_span && json_u64(j, json_get(j, inner, "offset"), &off) && json_u64(j, json_get(j, inner, "len"), &sz) &&
                off <= w->data_len && sz <= w->data_len - off) {
                add_file(w, len, off, sz, "", nullptr);
                any_span = true;
            }
            if (!any_span) {
                node_add(w->out, w->path, len, 0, 0, 0, CE_UNSUPPORTED, nullptr, "data outside the file section");
            }
        } else if (!strcmp(kind, "Symlink")) {
            ++w->info->links;
            node_add(w->out, w->path, len, 0, 0, 0, CE_UNSUPPORTED, nullptr, "symlink");
        }
    }
}

bool is_deno_vfs(const JsonDoc* j) {
    if (json_kind(j, 0) == JSON_ARRAY) {
        const u32 c = json_node(j, 0)->first;
        if (c == JSON_NONE) return true;
        if (json_kind(j, c) != JSON_OBJECT || !json_node(j, c)->count) return false;
        const char* k = json_key(j, json_node(j, c)->first);
        return !strcmp(k, "Dir") || !strcmp(k, "File") || !strcmp(k, "Symlink");
    }
    if (json_kind(j, 0) == JSON_OBJECT) {
        return json_kind(j, json_get(j, 0, "entries")) == JSON_ARRAY ||
               json_kind(j, json_get(j, 0, "e")) == JSON_ARRAY;
    }
    return false;
}

bool deno_list(const u8* d, u64 n, Arena* arena, ContainerList* out, char* err, u32 err_cap) {
    *out = {};
    out->src = d;
    out->src_size = n;
    DenoInfo* info = arena_push_array<DenoInfo>(arena, 1);
    if (!info) { snprintf(err, err_cap, "out of memory"); return false; }
    NodeListBuf l;
    node_list_init(&l, arena);
    out->user = info;
    if (!is_new_layout(d, n)) {
        // 1.x (or an unknown layout): the raw payload.
        info->legacy = true;
        node_add(&l, "payload.eszip", 13, n, n, 0, 0, d, "Deno eszip payload (layout unknown, not decoded)");
        snprintf(out->warnings, sizeof(out->warnings), "Deno: payload found, layout unknown");
        if (!node_list_finish(&l, out)) { snprintf(err, err_cap, "out of memory"); return false; }
        return true;
    }
    info->meta_off = 16;
    info->meta_len = node_rd64(d + 8);
    u64 p = 16 + info->meta_len;
    if (n - 8 - p >= 8) {
        const u64 npm = node_rd64(d + p);
        if (npm <= n - 8 - p - 8) {
            info->npm_len = npm;
            p += 8 + npm;
        }
    }
    // The VFS section: u64 L + '[' / '{' ... + u64 F with F bytes reaching the end or more sections;
    // validate that the parsed JSON actually matches a Deno VFS structure.
    bool found = false;
    JsonDoc j = {};
    u32 attempts = 0;
    for (u64 q = p; !found && q + 16 <= n - 8 && attempts < 128; ++q) {
        const u8 c = d[q + 8];
        if (c != '[' && c != '{') continue;
        const u64 vl = node_rd64(d + q);
        if (vl < 2 || vl > n - 8 - q - 16) continue;
        const u8 last = d[q + 8 + vl - 1];
        if ((c == '[' && last != ']') || (c == '{' && last != '}')) continue;
        const u64 fpos = q + 8 + vl;
        const u64 fl = node_rd64(d + fpos);
        if (fl > n - 8 - fpos - 8) continue;
        ++attempts;
        if (vl > 0xFFFFFFFFull || !json_parse(&j, (const char*)d + q + 8, (u32)vl) || !is_deno_vfs(&j)) {
            json_free(&j);
            j = {};
            continue;
        }
        info->vfs_off = q + 8;
        info->vfs_len = vl;
        info->data_off = fpos + 8;
        info->data_len = fl;
        found = true;
    }
    if (!found) {
        json_free(&j);
        node_add(&l, "payload.bin", 11, n, n, 0, 0, d, "Deno payload (layout unknown)");
        snprintf(out->warnings, sizeof(out->warnings), "Deno: payload found, file system layout unknown");
        if (!node_list_finish(&l, out)) { snprintf(err, err_cap, "out of memory"); return false; }
        return true;
    }
    DenoWalk w = {};
    w.j = &j;
    w.d = d;
    w.data_off = info->data_off;
    w.data_len = info->data_len;
    w.out = &l;
    w.info = info;
    if (json_kind(&j, 0) == JSON_ARRAY) {
        walk(&w, 0, 0, 0);
    } else {
        // 2.0: {"name": root, "entries": [...]}: the root directory's name is not part of the paths.
        u32 e = json_get(&j, 0, "entries");
        if (e == JSON_NONE) e = json_get(&j, 0, "e");
        walk(&w, e, 0, 0);
    }
    json_free(&j);
    if (!node_list_finish(&l, out)) { snprintf(err, err_cap, "out of memory"); return false; }
    return true;
}

bool deno_manifest(const MfSource* src, MfDoc* doc) {
    bool any = false;
    for (u32 i = 0; i < src->payload_count; ++i) {
        const ContainerList& l = src->payloads[i];
        if (l.kind != CT_DENO || !l.user) continue;
        const DenoInfo* info = (const DenoInfo*)l.user;
        const u32 s = mf_section_get(doc, MF_ROOT, "Deno");
        mf_kv(doc, s, "runtime", "Deno");
        if (l.version[0]) mf_kv(doc, s, "layout", l.version);
        if (info->legacy) {
            mf_kv(doc, s, "payload", "eszip, not decoded");
            any = true;
            continue;
        }
        JsonDoc j = {};
        if (info->meta_len <= 0xFFFFFFFFull && info->meta_off + info->meta_len <= l.src_size &&
            json_parse(&j, (const char*)l.src + info->meta_off, (u32)info->meta_len) && json_kind(&j, 0) == JSON_OBJECT) {
            const char* e = node_json_str(&j, 0, "entrypoint_key");
            if (e[0]) mf_kv(doc, s, "entry script", e);
            const char* app = node_json_str(&j, 0, "app_name");
            if (app[0]) mf_kv(doc, s, "app name", app);
            static const char* const lists[] = { "argv", "v8_flags", "preload_modules", "require_modules" };
            for (const char* k : lists) {
                const u32 a = json_get(&j, 0, k);
                if (json_kind(&j, a) != JSON_ARRAY || !json_node(&j, a)->count) continue;
                const u32 li = mf_list(doc, s, k);
                for (u32 c = json_node(&j, a)->first; c != JSON_NONE; c = json_node(&j, c)->next) mf_item(doc, li, json_str(&j, c));
            }
            const u32 perm = json_get(&j, 0, "permissions");
            if (json_kind(&j, perm) == JSON_OBJECT) {
                const u32 li = mf_list(doc, s, "permissions");
                for (u32 c = json_node(&j, perm)->first; c != JSON_NONE; c = json_node(&j, c)->next) {
                    const u8 k = json_kind(&j, c);
                    if (k == JSON_NULL || k == JSON_FALSE) continue;
                    if (k == JSON_ARRAY) {
                        char buf[512] = {};
                        u32 o = 0;
                        for (u32 x = json_node(&j, c)->first; x != JSON_NONE && o + 2 < sizeof(buf); x = json_node(&j, x)->next) {
                            const int k = snprintf(buf + o, sizeof(buf) - o, "%s%s", o ? ", " : "", json_str(&j, x));
                            if (k > 0) o = (u32)k < sizeof(buf) - o ? o + (u32)k : (u32)sizeof(buf) - 1;
                        }
                        mf_itemf(doc, li, "%s: [%s]", json_key(&j, c), buf);
                    } else {
                        mf_itemf(doc, li, "%s: %s", json_key(&j, c), k == JSON_TRUE ? "true" : json_str(&j, c));
                    }
                }
            }
        }
        json_free(&j);
        if (info->npm_len) mf_kvf(doc, s, "npm snapshot", "%llu bytes", (unsigned long long)info->npm_len);
        mf_kvf(doc, s, "files", "%u (%u directories, %u symlinks)", info->files, info->dirs, info->links);
        const u32 files = mf_list(doc, s, "file list");
        for (u32 k = 0; k < l.count && k < 4096; ++k)
            if (!(l.entries[k].flags & CE_DIR)) mf_item(doc, files, l.entries[k].path);
        node_manifest_package_json(&l, doc, s, src->arena);
        any = true;
    }
    return any;
}

const CtFormatDesc s_ct_deno = { CT_DENO, "Deno", CTW_RESOURCE | CTW_SECTION | CTW_TRAILER, false, nullptr, deno_probe,
                                 deno_list, nullptr };
const MfManifestProvider s_mf_deno = { "Deno", 150, deno_manifest };

}   // namespace

CT_REGISTER(s_ct_deno);
MF_MANIFEST_REGISTER(s_mf_deno);
