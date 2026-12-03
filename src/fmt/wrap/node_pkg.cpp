// pkg (vercel/pkg, @yao-pkg/pkg; docs/MANAGED.md §3.12): a patched Node binary + payload + prelude appended to it.
//   [node binary][payload: stored chunks][prelude: bootstrap JS ending in the virtual file system arguments]
// The binary's '// PAYLOAD_POSITION //', '// PAYLOAD_SIZE //', '// PRELUDE_POSITION //', '// PRELUDE_SIZE //'
// placeholders are overwritten with the numbers (in node's JS source or, with yao-pkg 6, in the V8 snapshot copy of
// those strings), so they are not a reliable anchor; the layout is: payload = overlay start .. prelude start, prelude =
// the rest of the file. The prelude starts with "(function(process, require, console, EXECPATH_FD, PAYLOAD_POSITION,
// PAYLOAD_SIZE) {" (yao-pkg) or "return (function (REQUIRE_COMMON" (vercel pkg) and ends with
//   \n<VFS JSON>\n,\n<entrypoint JSON string>\n,\n<SYMLINKS JSON>\n,\n<DICT JSON>\n,\n<DOCOMPRESS 0|1|2>\n);
// (older pkg: fewer arguments after the VFS). VFS: { path: { "0": [off, len] bytecode, "1": content, "2": directory
// links (JSON array), "3": stat (JSON) } } with offsets relative to the payload; with DICT, paths are '/'-joined ids of
// the dictionary { name: id }. Chunks are compressed with DOCOMPRESS (1 gzip, 2 Brotli), stat / links too.
#include "fmt/wrap/node_wrap.h"
#include "core/arena.h"
#include "core/brotli.h"
#include "core/json.h"
#include <stdio.h>
#include <stdlib.h>

namespace {

const char PRELUDE_A[] = "(function(process, require, console, EXECPATH_FD, PAYLOAD_POSITION, PAYLOAD_SIZE)";
const char PRELUDE_B[] = "return (function (REQUIRE_COMMON";
constexpr u64 PKG_PRELUDE_WINDOW = 64 * MiB;     // the prelude is searched in the last 64 MiB of the payload span
constexpr u32 PKG_MAX_PATH = 4096;
enum : u8 { PKG_NONE = 0, PKG_GZIP = 1, PKG_BROTLI = 2 };

struct PkgInfo {                // ContainerList.user
    u64 prelude_off, prelude_size, payload_off, payload_size;
    u8 compress;
    u32 fields;                 // arguments after the prelude function (5 = VFS, entry, symlinks, dict, compress)
    const char* entry;          // entrypoint (display path)
    u32 symlinks, files, dirs;
};

// Trimmed end of the prelude: the position just past "\n)" (ends with ");" or ");\n})").
bool prelude_tail(const u8* d, u64 n, u64* close) {
    const u64 lo = n > 64 ? n - 64 : 0;
    const u8* p = node_memrmem(d + lo, n - lo, "\n);", 3);
    if (!p) return false;
    *close = (u64)(p - d);
    return true;
}

bool find_prelude(const u8* d, u64 n, u64* start) {
    const u64 lo = n > PKG_PRELUDE_WINDOW ? n - PKG_PRELUDE_WINDOW : 0;
    const u8* p = node_memrmem(d + lo, n - lo, PRELUDE_A, sizeof(PRELUDE_A) - 1);
    if (!p) p = node_memrmem(d + lo, n - lo, PRELUDE_B, sizeof(PRELUDE_B) - 1);
    if (!p) return false;
    *start = (u64)(p - d);
    return true;
}

bool pkg_probe_span(const u8* ov, u64 n) {
    if (n < 256) return false;
    u64 e = n;
    while (e && (ov[e - 1] == '\n' || ov[e - 1] == '\r' || ov[e - 1] == ' ' || ov[e - 1] == 0)) --e;
    if (e < 2 || !((ov[e - 2] == ')' && ov[e - 1] == ';') || (ov[e - 2] == '}' && ov[e - 1] == ')'))) return false;
    u64 close, start;
    return prelude_tail(ov, n, &close) && find_prelude(ov, n, &start) && start < close;
}

bool pkg_probe(CtProbeIn* in, CtSpan* out) {
    const u8* ov;
    u64 n;
    if (!ct_overlay(in, &ov, &n) || n < 256) return false;
    if (!pkg_probe_span(ov, n)) {
        const u64 se = ct_pe_signed_end(in->file, in->size);
        if (se >= in->size || se <= in->overlay_off) return false;
        n = se - in->overlay_off;
        if (!pkg_probe_span(ov, n)) return false;
    }
    out->data = ov;
    out->size = n;
    char v[32];
    if (node_pe_version(in, v, sizeof(v))) snprintf(out->version, sizeof(out->version), "Node %s", v);
    return true;
}

struct PkgDict { const char* id; const char* name; };

int dict_cmp(const void* a, const void* b) { return strcmp(((const PkgDict*)a)->id, ((const PkgDict*)b)->id); }

struct PkgCtx {
    const u8* d; u64 n;         // the whole span
    u64 payload_size;
    u8 compress;
    PkgDict* dict; u32 dict_count;
    Arena* arena;
};

// Display path of a VFS key: dictionary ids resolved, '\' -> '/', drive letter and leading '/' dropped.
bool decode_key(const PkgCtx* c, const char* key, char* out, u32 cap) {
    u32 o = 0;
    out[0] = 0;
    if (c->dict_count) {
        const char* p = key;
        while (*p) {
            while (*p == '/' || *p == '\\') ++p;
            if (!*p) break;
            const char* q = p;
            while (*q && *q != '/' && *q != '\\') ++q;
            char id[32];
            const u32 il = (u32)(q - p);
            if (!il || il >= sizeof(id)) return false;
            memcpy(id, p, il);
            id[il] = 0;
            PkgDict k = { id, nullptr };
            const PkgDict* hit = (const PkgDict*)bsearch(&k, c->dict, c->dict_count, sizeof(PkgDict), dict_cmp);
            const char* name = hit ? hit->name : id;
            const u32 nl = (u32)strlen(name);
            if (o + nl + 2 >= cap) return false;
            if (o) out[o++] = '/';
            memcpy(out + o, name, nl);
            o += nl;
            out[o] = 0;
            p = *q ? q + 1 : q;
        }
    } else {
        const u32 kl = (u32)strlen(key);
        if (kl + 1 >= cap) return false;
        memcpy(out, key, kl + 1);
        o = kl;
    }
    for (u32 i = 0; i < o; ++i)
        if (out[i] == '\\') out[i] = '/';
    // Drop "C:" and leading '/'.
    u32 s = 0;
    if (o >= 2 && ((out[0] | 0x20) >= 'a' && (out[0] | 0x20) <= 'z') && out[1] == ':') s = 2;
    while (s < o && out[s] == '/') ++s;
    memmove(out, out + s, o - s + 1);
    return out[0] != 0;
}

u8 pkg_decode(u8 compress, const u8* p, u64 n, u64 cap, DecBuf* out) {
    switch (compress) {
        case PKG_GZIP: return gzip_decode(p, n, cap, out);
        case PKG_BROTLI: return brotli_decode(p, n, cap, out, nullptr);
        default: return DEC_BAD;
    }
}

bool chunk(const JsonDoc* j, u32 obj, const char* key, u64 payload, u64* off, u64* len) {
    const u32 a = json_get(j, obj, key);
    if (json_kind(j, a) != JSON_ARRAY || json_node(j, a)->count < 2) return false;
    const u32 x = json_node(j, a)->first;
    const u32 y = json_node(j, x)->next;
    if (!json_u64(j, x, off) || !json_u64(j, y, len)) return false;
    return *off <= payload && *len <= payload - *off;
}

// Size from the stat chunk ({"size": N, ...}), decompressed when needed (small).
bool stat_size(const PkgCtx* c, u64 off, u64 len, u64* size) {
    const u8* p = c->d + off;
    u64 n = len;
    DecBuf b = {};
    if (c->compress) {
        if (len > 64 * KiB) return false;
        const u64 lim = ct_budget_cap(64 * KiB);
        if (!lim) return false;
        const u8 st = pkg_decode(c->compress, p, len, lim, &b);
        const bool charged = ct_budget_charge(b.size, len);
        if (st != DEC_OK || !charged) { dec_free(&b); return false; }
        p = b.data;
        n = b.size;
    }
    JsonDoc j = {};
    bool ok = n <= 64 * KiB && json_parse(&j, (const char*)p, (u32)n) && json_u64(&j, json_get(&j, 0, "size"), size);
    json_free(&j);
    dec_free(&b);
    return ok;
}

// Member flags from the first bytes (decoded when compressed).
u8 peek_flags(const PkgCtx* c, u64 off, u64 len) {
    if (!c->compress) return node_classify(c->d + off, len);
    const u64 lim = ct_budget_cap(256);
    if (!lim) return 0;
    DecBuf b = {};
    const u8 st = pkg_decode(c->compress, c->d + off, len, lim, &b);
    const bool charged = ct_budget_charge(b.size, len);
    const u8 f = charged && (st == DEC_OK || st == DEC_LIMIT) ? node_classify(b.data, b.size) : 0;
    dec_free(&b);
    return f;
}

// Splits the prelude's trailing arguments. Fills `vfs` .. and returns the number of arguments found (0 = none valid).
u32 split_args(const u8* d, u64 start, u64 close, u64 beg[6], u64 end[6]) {
    u64 seps[4];
    u32 ns = 0;
    u64 cur = close;
    while (ns < 4 && cur > start) {
        const u8* p = node_memrmem(d + start, cur - start, "\n,\n", 3);
        if (!p) break;
        seps[ns++] = (u64)(p - d);
        cur = (u64)(p - d);
    }
    // Try the most arguments first: the VFS is the line just before separator k-1 (counting from the end).
    for (u32 k = ns; k >= 1; --k) {
        const u64 vend = seps[k - 1];
        u64 vbeg = vend;
        while (vbeg > start && d[vbeg - 1] != '\n') --vbeg;
        if (vbeg >= vend || d[vbeg] != '{' || d[vend - 1] != '}') continue;
        beg[0] = vbeg;
        end[0] = vend;
        for (u32 i = 1; i <= k; ++i) {
            beg[i] = seps[k - i] + 3;
            end[i] = i < k ? seps[k - i - 1] : close;
        }
        return k + 1;
    }
    return 0;
}

bool pkg_list(const u8* d, u64 n, Arena* arena, ContainerList* out, char* err, u32 err_cap) {
    *out = {};
    out->src = d;
    out->src_size = n;
    u64 close, start;
    if (!prelude_tail(d, n, &close) || !find_prelude(d, n, &start) || start >= close) {
        snprintf(err, err_cap, "pkg: prelude not found");
        return false;
    }
    PkgInfo* info = arena_push_array<PkgInfo>(arena, 1);
    if (!info) { snprintf(err, err_cap, "out of memory"); return false; }
    info->prelude_off = start;
    info->prelude_size = n - start;
    info->payload_size = start;
    u64 beg[6] = {}, end[6] = {};
    const u32 args = split_args(d, start, close, beg, end);
    NodeListBuf l;
    node_list_init(&l, arena);
    if (!args) {
        // Payload found, layout unknown: raw payload + prelude.
        node_add(&l, "payload.bin", 11, start, start, 0, 0, d, "pkg payload (layout unknown)");
        node_add(&l, "prelude.js", 10, n - start, n - start, start, 0, d + start, "pkg prelude");
        snprintf(out->warnings, sizeof(out->warnings), "pkg: payload found, layout unknown");
        if (!node_list_finish(&l, out)) { snprintf(err, err_cap, "out of memory"); return false; }
        out->user = info;
        return true;
    }
    info->fields = args;
    PkgCtx c = {};
    c.d = d;
    c.n = n;
    c.payload_size = start;
    c.arena = arena;
    // DOCOMPRESS and DICT (5 arguments), else uncompressed without a dictionary.
    JsonDoc dict = {};
    if (args >= 5) {
        u64 v = 0;
        char num[16] = {};
        const u64 nl = end[4] - beg[4];
        if (nl < sizeof(num)) {
            memcpy(num, d + beg[4], nl);
            v = strtoull(num, nullptr, 10);
        }
        c.compress = v <= 2 ? (u8)v : 0xFF;
    }
    if (args >= 4 && json_parse(&dict, (const char*)d + beg[3], (u32)(end[3] - beg[3])) && json_kind(&dict, 0) == JSON_OBJECT &&
        json_node(&dict, 0)->count) {
        const u32 cnt = json_node(&dict, 0)->count;
        c.dict = arena_push_array<PkgDict>(arena, cnt);
        for (u32 k = json_node(&dict, 0)->first; c.dict && k != JSON_NONE && c.dict_count < cnt; k = json_node(&dict, k)->next)
            c.dict[c.dict_count++] = { json_str(&dict, k), json_key(&dict, k) };
        if (c.dict) qsort(c.dict, c.dict_count, sizeof(PkgDict), dict_cmp);
    }
    info->compress = c.compress;
    if (args >= 3) {
        JsonDoc sl = {};
        if (json_parse(&sl, (const char*)d + beg[2], (u32)(end[2] - beg[2])) && json_kind(&sl, 0) == JSON_OBJECT)
            info->symlinks = json_node(&sl, 0)->count;
        json_free(&sl);
    }
    char path[PKG_MAX_PATH];
    if (args >= 2) {
        JsonDoc ej = {};
        if (json_parse(&ej, (const char*)d + beg[1], (u32)(end[1] - beg[1])) && json_kind(&ej, 0) == JSON_STRING &&
            decode_key(&c, json_str(&ej, 0), path, sizeof(path)))
            info->entry = arena_strdup(arena, path, strlen(path));
        json_free(&ej);
    }
    JsonDoc vfs = {};
    if (c.compress == 0xFF || !json_parse(&vfs, (const char*)d + beg[0], (u32)(end[0] - beg[0])) ||
        json_kind(&vfs, 0) != JSON_OBJECT) {
        snprintf(err, err_cap, "pkg: virtual file system: %s", c.compress == 0xFF ? "unknown compression" : vfs.err);
        json_free(&vfs);
        json_free(&dict);
        node_list_free(&l);
        return false;
    }
    // The payload ends where the prelude starts: its start is the prelude minus the furthest chunk end (the
    // overlay start computed from the section table can be off by the alignment padding pkg does not reproduce).
    u64 max_end = 0;
    u64 probe_off = 0, probe_len = 0;
    bool probe_stat = false;
    static const char* const stores[] = { "0", "1", "2", "3" };
    for (u32 k = json_node(&vfs, 0)->first; k != JSON_NONE; k = json_node(&vfs, k)->next)
        for (const char* st : stores) {
            u64 off, len;
            if (json_kind(&vfs, k) == JSON_OBJECT && chunk(&vfs, k, st, start, &off, &len)) {
                if (off + len > max_end) max_end = off + len;
                if (!probe_len && len && (!strcmp(st, "3") || c.compress == PKG_GZIP)) {
                    probe_off = off; probe_len = len; probe_stat = !strcmp(st, "3");
                }
            }
        }
    u64 base = start - max_end;
    // If pkg inserted a few bytes of padding between payload and prelude, scan backward up to 64 bytes for valid chunk magic.
    auto base_ok = [&](u64 cand) -> bool {
        if (!probe_len || cand + probe_off + probe_len > start) return true;
        const u8* p = d + cand + probe_off;
        if (c.compress == PKG_GZIP) return probe_len >= 2 && p[0] == 0x1F && p[1] == 0x8B;
        if (!c.compress && probe_stat) return probe_len >= 2 && p[0] == '{' && p[probe_len - 1] == '}';
        return true;
    };
    if (probe_len && !base_ok(base)) {
        for (u64 delta = 1; delta <= 64 && delta <= base; ++delta)
            if (base_ok(base - delta)) { base -= delta; break; }
    }
    info->payload_off = base;
    info->payload_size = max_end;
    c.d = d + base;
    c.payload_size = max_end;
    u32 bad = 0;
    bool budget_hit = false;
    for (u32 k = json_node(&vfs, 0)->first; k != JSON_NONE; k = json_node(&vfs, k)->next) {
        if (l.e.count >= NODE_MAX_ENTRIES) break;
        if (const CtBudget* bg = ct_budget_current(); bg && bg->exceeded) { budget_hit = true; break; }
        if (json_kind(&vfs, k) != JSON_OBJECT || !decode_key(&c, json_key(&vfs, k), path, sizeof(path))) { ++bad; continue; }
        const u32 pl = (u32)strlen(path);
        u64 off, len, soff, slen, size = 0;
        const bool has_stat = chunk(&vfs, k, "3", max_end, &soff, &slen);
        const bool has_content = chunk(&vfs, k, "1", max_end, &off, &len);
        if (has_content) {
            if (!c.compress) size = len;
            else if (!has_stat || !stat_size(&c, soff, slen, &size)) size = 0;
            const u8 flags = (ct_budget_current() && ct_budget_current()->exceeded) ? 0 : peek_flags(&c, off, len);
            node_add(&l, path, pl, size, len, base + off, flags, nullptr, nullptr);
            ++info->files;
        }
        if (chunk(&vfs, k, "0", max_end, &off, &len)) {
            char bc[PKG_MAX_PATH + 16];
            snprintf(bc, sizeof(bc), "%s.v8cache", path);
            node_add(&l, bc, (u32)strlen(bc), c.compress ? 0 : len, len, base + off, 0, nullptr,
                     "V8 bytecode (compiled, not decoded)");
            if (!has_content) ++info->files;
        }
        u64 loff, llen;
        if (chunk(&vfs, k, "2", max_end, &loff, &llen)) {
            node_add(&l, path, pl, 0, 0, 0, CE_DIR, nullptr, nullptr);
            ++info->dirs;
        }
    }
    json_free(&vfs);
    json_free(&dict);
    if (!node_list_finish(&l, out)) { snprintf(err, err_cap, "out of memory"); return false; }
    // Store the compression in each entry's method so extract needs only the list.
    for (u32 i = 0; i < out->count; ++i) out->entries[i].method = c.compress;
    out->user = info;
    if (budget_hit) snprintf(out->warnings, sizeof(out->warnings), "pkg: decompression budget exceeded");
    else if (bad) snprintf(out->warnings, sizeof(out->warnings), "pkg: %u virtual file system entries skipped", bad);
    return true;
}

bool pkg_extract(const ContainerList* list, u32 index, Arena* arena, u64 cap, const u8** out, u64* out_size, char* err,
                 u32 err_cap) {
    *out = nullptr;
    *out_size = 0;
    if (index >= list->count) { snprintf(err, err_cap, "no such entry"); return false; }
    const ContainerEntry& e = list->entries[index];
    if (e.flags & CE_DIR) { snprintf(err, err_cap, "%s is a directory", e.path); return false; }
    if (e.data) {
        *out = e.data;
        *out_size = e.size < cap ? e.size : cap;
        return true;
    }
    if (e.offset > list->src_size || e.packed > list->src_size - e.offset) {
        snprintf(err, err_cap, "%s: data outside the payload", e.path);
        return false;
    }
    const u8* p = list->src + e.offset;
    if (e.method == PKG_NONE) {
        *out = p;
        *out_size = e.packed < cap ? e.packed : cap;
        return true;
    }
    DecBuf b = {};
    const u8 st = pkg_decode((u8)e.method, p, e.packed, ct_budget_cap(cap), &b);
    if (!ct_budget_charge(b.size, e.packed)) {
        dec_free(&b);
        snprintf(err, err_cap, "%s: decompression budget exceeded", e.path);
        return false;
    }
    if (st != DEC_OK && st != DEC_LIMIT) {
        ct_budget_charge(b.size, e.packed);
        dec_free(&b);
        snprintf(err, err_cap, "%s: %s", e.path, dec_status_name(st));
        return false;
    }
    u8* o = (u8*)arena_push(arena, b.size ? b.size : 1, 16);
    if (!o) { ct_budget_charge(b.size, e.packed); dec_free(&b); snprintf(err, err_cap, "out of memory"); return false; }
    if (b.size) memcpy(o, b.data, b.size);
    *out = o;
    *out_size = b.size;
    dec_free(&b);
    return true;
}

bool pkg_manifest(const MfSource* src, MfDoc* doc) {
    bool any = false;
    for (u32 i = 0; i < src->payload_count; ++i) {
        const ContainerList& l = src->payloads[i];
        if (l.kind != CT_PKG || !l.user) continue;
        const PkgInfo* info = (const PkgInfo*)l.user;
        const u32 s = mf_section_get(doc, MF_ROOT, "pkg");
        mf_kv(doc, s, "runtime", "Node.js");
        if (info->entry) mf_kv(doc, s, "entry script", info->entry);
        static const char* const comp[] = { "none", "gzip", "Brotli" };
        mf_kv(doc, s, "compression", info->compress <= 2 ? comp[info->compress] : "?");
        mf_kvf(doc, s, "payload", "%llu bytes at +0x%llX", (unsigned long long)info->payload_size,
               (unsigned long long)info->payload_off);
        mf_kvf(doc, s, "prelude", "%llu bytes at +0x%llX", (unsigned long long)info->prelude_size,
               (unsigned long long)info->prelude_off);
        mf_kvf(doc, s, "files", "%u (%u directories, %u symlinks)", info->files, info->dirs, info->symlinks);
        bool bytecode = false;
        for (u32 k = 0; k < l.count && !bytecode; ++k) bytecode = l.entries[k].label && strstr(l.entries[k].label, "V8");
        if (bytecode) mf_kv(doc, s, "V8 bytecode", "compiled, not decoded");
        const u32 files = mf_list(doc, s, "file list");
        for (u32 k = 0; k < l.count && k < 4096; ++k)
            if (!(l.entries[k].flags & CE_DIR)) mf_item(doc, files, l.entries[k].path);
        node_manifest_package_json(&l, doc, s, src->arena);
        any = true;
    }
    return any;
}

const CtFormatDesc s_ct_pkg = { CT_PKG, "pkg", CTW_OVERLAY | CTW_TRAILER, false, nullptr, pkg_probe, pkg_list, pkg_extract };
const MfManifestProvider s_mf_pkg = { "pkg", 150, pkg_manifest };

}   // namespace

CT_REGISTER(s_ct_pkg);
MF_MANIFEST_REGISTER(s_mf_pkg);
