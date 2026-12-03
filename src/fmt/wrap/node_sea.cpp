// Node.js single executable applications (docs/MANAGED.md §3.12): the SEA blob that `node --experimental-sea-config`
// writes and postject injects as the NODE_SEA_BLOB resource (PE RCDATA), an ELF note named NODE_SEA_BLOB, or the
// Mach-O section NODE_SEA,__NODE_SEA_BLOB. A standalone .blob file opens as a whole-file container too.
//
// Blob (node src/node_sea.cc SeaSerializer, little endian, string_view = u64 length + bytes):
//   u32 magic 0x0143DA20, u32 flags, [u8 exec-argv extension: newer Node, 22.20+ / 24],
//   code_path, main script (or V8 startup snapshot with kUseSnapshot), [code cache: kUseCodeCache],
//   [u64 asset count + (key, value) pairs: kIncludeAssets], [u64 count + exec argv strings: kIncludeExecArgv].
// The two header variants are told apart by validating the code path (printable, bounded) — see mg-jsmisc.md.
#include "fmt/wrap/node_wrap.h"
#include "fmt/elf.h"
#include "core/arena.h"
#include <stdio.h>

namespace {

constexpr u32 SEA_MAGIC = 0x0143DA20;
enum : u32 { SEA_NO_WARNING = 1, SEA_SNAPSHOT = 2, SEA_CODE_CACHE = 4, SEA_ASSETS = 8, SEA_EXEC_ARGV = 16 };
constexpr u64 SEA_MAX_ITEMS = 1u << 16;

struct SeaView { u64 off, len; };

struct SeaBlob {
    u32 flags;
    bool has_ext;               // the exec-argv-extension byte is present
    u8 ext;
    SeaView code_path, main, code_cache;
    u64 asset_count;            // pairs at asset_off
    u64 asset_off;
    u64 argv_count, argv_off;
};

struct SeaInfo {                // ContainerList.user (manifest)
    u32 flags;
    i32 ext;                    // -1 = absent
    const char* code_path;
    const char** argv; u32 argc;
};

bool sea_str(const u8* d, u64 n, u64* p, SeaView* v) {
    if (*p > n || n - *p < 8) return false;
    const u64 len = node_rd64(d + *p);
    if (len > n - *p - 8) return false;
    v->off = *p + 8;
    v->len = len;
    *p += 8 + len;
    return true;
}

bool printable_path(const u8* p, u64 n) {
    if (!n || n > 4096) return false;
    for (u64 i = 0; i < n; ++i)
        if (p[i] < 0x20 || p[i] == 0x7F) return false;
    return true;
}

// The rest of the blob after the code path at `p`.
bool sea_parse_rest(const u8* d, u64 n, u64 p, SeaBlob* b) {
    if (!sea_str(d, n, &p, &b->main)) return false;
    if (b->flags & SEA_CODE_CACHE && !sea_str(d, n, &p, &b->code_cache)) return false;
    if (b->flags & SEA_ASSETS) {
        if (n - p < 8) return false;
        b->asset_count = node_rd64(d + p);
        p += 8;
        if (b->asset_count > SEA_MAX_ITEMS) return false;
        b->asset_off = p;
        for (u64 i = 0; i < b->asset_count; ++i) {
            SeaView k, v;
            if (!sea_str(d, n, &p, &k) || !sea_str(d, n, &p, &v)) return false;
        }
    }
    if (b->flags & SEA_EXEC_ARGV) {
        if (n - p < 8) return false;
        const u64 c = node_rd64(d + p);
        if (c > SEA_MAX_ITEMS) return false;
        u64 q = p + 8;
        for (u64 i = 0; i < c; ++i) {
            SeaView v;
            if (!sea_str(d, n, &q, &v)) return false;
        }
        b->argv_count = c;
        b->argv_off = p + 8;
        p = q;
    }
    while (p < n && d[p] == 0) ++p;
    return p == n;
}

bool sea_parse(const u8* d, u64 n, SeaBlob* b) {
    *b = {};
    if (n < 24 || node_rd32(d) != SEA_MAGIC) return false;
    b->flags = node_rd32(d + 4);
    if (b->flags & ~0xFFu) return false;
    // Variant A: code path right after the flags. Variant B: one exec-argv-extension byte first.
    for (int variant = 0; variant < 2; ++variant) {
        u64 p = 8;
        SeaBlob t = *b;
        if (variant == 1) {
            if (d[8] > 3) return false;
            t.has_ext = true;
            t.ext = d[8];
            p = 9;
        }
        if (!sea_str(d, n, &p, &t.code_path) || !printable_path(d + t.code_path.off, t.code_path.len)) continue;
        if (!sea_parse_rest(d, n, p, &t)) continue;
        *b = t;
        return true;
    }
    return false;
}

bool sea_detect(const u8* d, u64 n) {
    SeaBlob b;
    return sea_parse(d, n, &b);
}

const char* base_name(const char* p) {
    const char* b = p;
    for (const char* c = p; *c; ++c)
        if (*c == '/' || *c == '\\') b = c + 1;
    return *b ? b : "main.js";
}

bool sea_list(const u8* d, u64 n, Arena* arena, ContainerList* out, char* err, u32 err_cap) {
    *out = {};
    out->src = d;
    out->src_size = n;
    SeaBlob b;
    if (!sea_parse(d, n, &b)) { snprintf(err, err_cap, "Node SEA: not a SEA blob"); return false; }
    SeaInfo* info = arena_push_array<SeaInfo>(arena, 1);
    if (!info) { snprintf(err, err_cap, "out of memory"); return false; }
    info->flags = b.flags;
    info->ext = b.has_ext ? b.ext : -1;
    info->code_path = arena_strdup(arena, (const char*)d + b.code_path.off, b.code_path.len);
    const char* main = base_name(info->code_path ? info->code_path : "");
    NodeListBuf l;
    node_list_init(&l, arena);
    char name[300];
    if (b.flags & SEA_SNAPSHOT) {
        snprintf(name, sizeof(name), "%s.snapshot", main);
        node_add(&l, name, (u32)strlen(name), b.main.len, b.main.len, b.main.off, 0, d + b.main.off,
                 "V8 startup snapshot (compiled, not decoded)");
    } else {
        node_add(&l, main, (u32)strlen(main), b.main.len, b.main.len, b.main.off, node_classify(d + b.main.off, b.main.len),
                 d + b.main.off, "main script");
    }
    if (b.flags & SEA_CODE_CACHE) {
        snprintf(name, sizeof(name), "%s.codecache", main);
        node_add(&l, name, (u32)strlen(name), b.code_cache.len, b.code_cache.len, b.code_cache.off, 0, d + b.code_cache.off,
                 "V8 code cache (compiled, not decoded)");
    }
    u64 p = b.asset_off;
    for (u64 i = 0; i < b.asset_count; ++i) {
        SeaView k, v;
        if (!sea_str(d, n, &p, &k) || !sea_str(d, n, &p, &v)) break;
        const u64 kl = k.len < 1024 ? k.len : 1024;
        snprintf(name, sizeof(name), "assets/%.*s", (int)(kl < 280 ? kl : 280), (const char*)d + k.off);
        node_add(&l, name, (u32)strlen(name), v.len, v.len, v.off, node_classify(d + v.off, v.len), d + v.off, "asset");
    }
    if (b.argv_count) {
        info->argv = arena_push_array<const char*>(arena, b.argv_count);
        u64 q = b.argv_off;
        for (u64 i = 0; info->argv && i < b.argv_count; ++i) {
            SeaView v;
            if (!sea_str(d, n, &q, &v)) break;
            info->argv[info->argc++] = arena_strdup(arena, (const char*)d + v.off, v.len < 4096 ? v.len : 4096);
        }
    }
    if (!node_list_finish(&l, out)) { snprintf(err, err_cap, "out of memory"); return false; }
    out->user = info;
    return true;
}

// ELF: postject adds an SHT_NOTE section whose note is named NODE_SEA_BLOB (desc = the blob).
bool sea_elf_note(CtProbeIn* in, const u8** data, u64* size) {
    const Image* img = in->img;
    if (!img || !img->elf) return false;
    for (u32 i = 0; i < img->elf->section_count; ++i) {
        const ElfSection& s = img->elf->sections[i];
        if (s.type != 7 /* SHT_NOTE */ || s.offset >= in->size || s.size > in->size - s.offset) continue;
        const u8* p = in->file + s.offset;
        u64 q = 0;
        while (q <= s.size && s.size - q >= 12) {
            const u32 namesz = node_rd32(p + q), descsz = node_rd32(p + q + 4);
            const u64 name_off = q + 12, desc_off = name_off + ((namesz + 3ull) & ~3ull);
            if (desc_off > s.size || descsz > s.size - desc_off) break;
            if (namesz >= 13 && !memcmp(p + name_off, "NODE_SEA_BLOB", 13)) {
                *data = p + desc_off;
                *size = descsz;
                return true;
            }
            const u64 pad = (descsz + 3ull) & ~3ull;
            if (pad > s.size - desc_off) break;
            q = desc_off + pad;
        }
    }
    return false;
}

bool sea_probe(CtProbeIn* in, CtSpan* out) {
    const u8* d = nullptr;
    u64 n = 0;
    bool found = false;
    if (in->img && in->img->format == FMT_PE) found = ct_find_resource(in, 10 /* RT_RCDATA */, nullptr, 0, "NODE_SEA_BLOB", &d, &n);
    else if (in->img && in->img->elf) found = sea_elf_note(in, &d, &n);
    else if (in->img && in->img->macho) found = ct_find_section(in, "NODE_SEA,__NODE_SEA_BLOB", &d, &n);
    if (!found || !sea_detect(d, n)) return false;
    out->data = d;
    out->size = n;
    char v[32];
    if (node_pe_version(in, v, sizeof(v))) snprintf(out->version, sizeof(out->version), "Node %s", v);
    return true;
}

const char* flag_names(u32 f, char* buf, u32 cap) {
    buf[0] = 0;
    static const char* const names[] = { "disableExperimentalSEAWarning", "useSnapshot", "useCodeCache", "assets",
                                         "execArgv" };
    for (u32 i = 0; i < ARRAY_COUNT(names); ++i)
        if (f & (1u << i)) snprintf(buf + strlen(buf), cap - strlen(buf), "%s%s", buf[0] ? ", " : "", names[i]);
    if (!buf[0]) snprintf(buf, cap, "none");
    return buf;
}

bool sea_manifest(const MfSource* src, MfDoc* doc) {
    bool any = false;
    for (u32 i = 0; i < src->payload_count; ++i) {
        const ContainerList& l = src->payloads[i];
        if (l.kind != CT_NODE_SEA || !l.user) continue;
        const SeaInfo* info = (const SeaInfo*)l.user;
        const u32 s = mf_section_get(doc, MF_ROOT, "Node SEA");
        char buf[160];
        mf_kv(doc, s, "runtime", "Node.js");
        if (l.version[0]) mf_kv(doc, s, "version", l.version);
        mf_kv(doc, s, "main", info->flags & SEA_SNAPSHOT ? "V8 startup snapshot" : "script");
        if (l.count && !(info->flags & SEA_SNAPSHOT)) mf_kv(doc, s, "entry script", l.entries[0].path);
        if (info->code_path) mf_kv(doc, s, "code path", info->code_path);
        mf_kvf(doc, s, "flags", "0x%X (%s)", info->flags, flag_names(info->flags, buf, sizeof(buf)));
        if (info->flags & (SEA_SNAPSHOT | SEA_CODE_CACHE)) mf_kv(doc, s, "V8 data", "compiled, not decoded");
        if (info->ext >= 0) {
            static const char* const ext[] = { "none", "env", "cli", "?" };
            mf_kv(doc, s, "execArgvExtension", ext[info->ext < 3 ? info->ext : 3]);
        }
        if (info->argc) {
            const u32 a = mf_list(doc, s, "execArgv");
            for (u32 k = 0; k < info->argc; ++k) mf_item(doc, a, info->argv[k] ? info->argv[k] : "");
        }
        const u32 files = mf_list(doc, s, "files");
        for (u32 k = 0; k < l.count; ++k) mf_itemf(doc, files, "%s (%llu bytes)", l.entries[k].path, (unsigned long long)l.entries[k].size);
        node_manifest_package_json(&l, doc, s, src->arena);
        any = true;
    }
    return any;
}

const CtFormatDesc s_ct_sea = { CT_NODE_SEA, "Node SEA", CTW_FILE | CTW_RESOURCE | CTW_SECTION, false, sea_detect, sea_probe,
                                sea_list, nullptr };
const MfManifestProvider s_mf_sea = { "Node SEA", 150, sea_manifest };

}   // namespace

CT_REGISTER(s_ct_sea);
MF_MANIFEST_REGISTER(s_mf_sea);
