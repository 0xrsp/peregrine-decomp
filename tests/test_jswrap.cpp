// JS / Perl / Ruby wrappers (src/fmt/wrap/: Node SEA, pkg, nexe, Bun, Deno, asar, PAR, OCRA; docs/MANAGED.md §3.12–3.14).
// Committed fixtures (asar, SEA blobs) + synthetic payloads built here (on the basic_x64_o2.exe stub) + mutation fuzz
// targets. The real packer outputs live in the corpus: tests/test_jswrap_corpus.cpp.
#include "test.h"
#include "test_jswrap.h"
#include "managed_fixtures_b.h"
#include "fmt/ct.h"
#include "fmt/mf.h"
#include "core/arena.h"
#include "core/bcrypt_util.h"
#include "core/decompress.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

// ---- shared helpers (test_jswrap.h) ----

u8* jw_read_file(const char* path, u64* size) {
    *size = 0;
    FILE* f = fopen(path, "rb");
    if (!f) return nullptr;
    _fseeki64(f, 0, SEEK_END);
    const u64 n = (u64)_ftelli64(f);
    _fseeki64(f, 0, SEEK_SET);
    u8* d = (u8*)malloc(n + 1);                         // + NUL: truth files are parsed as text
    if (d && fread(d, 1, n, f) != n) { free(d); d = nullptr; }
    if (d) d[n] = 0;
    fclose(f);
    if (d) *size = n;
    return d;
}

void jw_sha256_hex(const u8* p, u64 n, char out[65]) {
    u8 h[32] = {};
    bcr_hash(BCR_SHA256, p, n, h);
    for (u32 i = 0; i < 32; ++i) snprintf(out + i * 2, 3, "%02x", h[i]);
}

u32 jw_find(const ContainerList* l, const char* path) {
    for (u32 i = 0; i < l->count; ++i)
        if (l->entries[i].path && !strcmp(l->entries[i].path, path)) return i;
    return CE_NONE;
}

bool jw_member(const ContainerList* l, const char* path, Arena* a, const u8** out, u64* size) {
    const u32 i = jw_find(l, path);
    char err[200];
    return i != CE_NONE && container_extract(l, i, a, 1ull << 32, out, size, err, sizeof(err));
}

u32 jw_check_tree(const ContainerList* l, const char* truth, const char* prefix, Arena* a, const char* const* only, u32 only_count) {
    u64 n;
    char* t = (char*)jw_read_file(truth, &n);
    CHECKF(t != nullptr, "truth %s", truth);
    if (!t) return 0;
    u32 matched = 0;
    char* save = nullptr;
    for (char* line = strtok_s(t, "\r\n", &save); line; line = strtok_s(nullptr, "\r\n", &save)) {
        if (line[0] == '#') continue;
        char path[512];
        unsigned long long size;
        char sha[80];
        if (sscanf(line, "%511[^\t]\t%llu\t%79s", path, &size, sha) != 3) continue;
        if (only) {
            bool want = false;
            for (u32 k = 0; k < only_count && !want; ++k) want = !strcmp(only[k], path);
            if (!want) continue;
        }
        char full[600];
        snprintf(full, sizeof(full), "%s%s", prefix, path);
        const u8* p;
        u64 sz;
        const bool ok = jw_member(l, full, a, &p, &sz);
        CHECKF(ok, "member %s missing", full);
        if (!ok) continue;
        char hex[65];
        jw_sha256_hex(p, sz, hex);
        CHECKF(sz == size && !strcmp(hex, sha), "%s: %llu bytes %s, want %llu %s", full, (unsigned long long)sz, hex, size, sha);
        ++matched;
    }
    free(t);
    return matched;
}

const char* jw_manifest_value(const MfDoc* d, const char* section, const char* key) {
    const u32 s = mf_find(d, MF_ROOT, section);
    if (s == MF_NONE) return nullptr;
    const u32 k = mf_find(d, s, key);
    return k == MF_NONE ? nullptr : d->nodes.data[k].value;
}

// ---- synthetic payload builders ----

namespace {

struct Buf {
    u8* p; u64 n, cap;
};
void put(Buf* b, const void* d, u64 n) {
    if (b->n + n > b->cap) {
        b->cap = (b->n + n) * 2 + 64;
        b->p = (u8*)realloc(b->p, b->cap);
    }
    memcpy(b->p + b->n, d, n);
    b->n += n;
}
void put_s(Buf* b, const char* s) { put(b, s, strlen(s)); }
void put32(Buf* b, u32 v) { put(b, &v, 4); }
void put64(Buf* b, u64 v) { put(b, &v, 8); }
void put32be(Buf* b, u32 v) {
    const u8 x[4] = { (u8)(v >> 24), (u8)(v >> 16), (u8)(v >> 8), (u8)v };
    put(b, x, 4);
}
void put_sv(Buf* b, const char* s) { put64(b, strlen(s)); put_s(b, s); }

// The PE stub every synthetic wrapper is appended to.
u8* stub(u64* n) {
    char fx[512];
    return jw_read_file(fixture_path("basic_x64_o2.exe", fx, sizeof(fx)), n);
}

Buf with_stub() {
    Buf b = {};
    u64 n;
    u8* s = stub(&n);
    if (s) put(&b, s, n);
    free(s);
    return b;
}

const char JS_MAIN[] = "console.log('hello from main');\n";
const char JS_LIB[] = "module.exports = 42;\n";
const char PKG_JSON[] = "{\"name\":\"demo\",\"version\":\"1.2.3\",\"main\":\"index.js\",\"dependencies\":{\"left-pad\":\"1.3.0\"}}";

// SEA blob: variant with / without the exec-argv-extension byte, assets, exec argv.
u8* build_sea(bool ext_byte, bool snapshot, u64* size) {
    Buf b = {};
    put32(&b, 0x0143DA20);
    put32(&b, 1 | 8 | 16 | (snapshot ? 2 : 0));
    if (ext_byte) { const u8 e = 2; put(&b, &e, 1); }
    put_sv(&b, "/home/u/app/main.js");
    put_sv(&b, JS_MAIN);
    put64(&b, 2);
    put_sv(&b, "a.txt"); put_sv(&b, "alpha");
    put_sv(&b, "dir/b.json"); put_sv(&b, PKG_JSON);
    put64(&b, 2);
    put_sv(&b, "--max-old-space-size=64"); put_sv(&b, "--no-warnings");
    *size = b.n;
    return b.p;
}

// pkg: payload (uncompressed) + yao-pkg style prelude, no dictionary.
u8* build_pkg(u64* size, u64* payload_at) {
    Buf b = with_stub();
    *payload_at = b.n;
    const u64 a = 0, al = strlen(JS_MAIN), c = al, cl = strlen(PKG_JSON);
    put_s(&b, JS_MAIN);
    put_s(&b, PKG_JSON);
    char pre[1024];
    snprintf(pre, sizeof(pre),
             "(function(process, require, console, EXECPATH_FD, PAYLOAD_POSITION, PAYLOAD_SIZE) { return (function () {\n"
             "})(),\n{\"C:\\\\snapshot\\\\app\\\\index.js\":{\"1\":[%llu,%llu]},\"C:\\\\snapshot\\\\app\\\\package.json\":{\"1\":[%llu,%llu]},"
             "\"C:\\\\snapshot\\\\app\":{\"2\":[0,0]}}\n,\n\"C:\\\\snapshot\\\\app\\\\index.js\"\n,\n{}\n,\n{}\n,\n0\n);\n})",
             (unsigned long long)a, (unsigned long long)al, (unsigned long long)c, (unsigned long long)cl);
    put_s(&b, pre);
    *size = b.n;
    return b.p;
}

// nexe 2–4 style: code with process.__nexe resources index + raw resources + trailer.
u8* build_nexe(u64* size) {
    Buf b = with_stub();
    char code[512];
    snprintf(code, sizeof(code),
             "!(function () {process.__nexe = {\"resources\":{\"./index.js\":[0,%u],\"./package.json\":[%u,%u]}};\n})();\n",
             (u32)strlen(JS_MAIN), (u32)strlen(JS_MAIN), (u32)strlen(PKG_JSON));
    put_s(&b, code);
    put_s(&b, JS_MAIN);
    put_s(&b, PKG_JSON);
    put_s(&b, "<nexe~~sentinel>");
    const f64 cs = (f64)strlen(code), rs = (f64)(strlen(JS_MAIN) + strlen(PKG_JSON));
    put(&b, &cs, 8);
    put(&b, &rs, 8);
    *size = b.n;
    return b.p;
}

// Bun graph (52-byte module records, 32-byte offsets) with the trailer; `prefix_size` = section form (u64 size first).
u8* build_bun(bool prefix_size, u64* size) {
    Buf g = {};
    const char* names[] = { "B:/~BUN/root/app.exe", "B:/~BUN/root/lib/x.js" };
    const char* bodies[] = { JS_MAIN, JS_LIB };
    u32 noff[2], boff[2];
    for (u32 i = 0; i < 2; ++i) {
        boff[i] = (u32)g.n; put_s(&g, bodies[i]); put(&g, "", 1);
        noff[i] = (u32)g.n; put_s(&g, names[i]); put(&g, "", 1);
    }
    const u32 bc_off = (u32)g.n;
    put_s(&g, "JSCBYTECODE");
    const u32 mods = (u32)g.n;
    for (u32 i = 0; i < 2; ++i) {
        put32(&g, noff[i]); put32(&g, (u32)strlen(names[i]));
        put32(&g, boff[i]); put32(&g, (u32)strlen(bodies[i]));
        put32(&g, 0); put32(&g, 0);
        put32(&g, i == 1 ? bc_off : 0); put32(&g, i == 1 ? 11 : 0);
        put32(&g, 0); put32(&g, 0); put32(&g, 0); put32(&g, 0);
        const u8 fl[4] = { 1, 1, 1, 0 };
        put(&g, fl, 4);
    }
    const u64 byte_count = g.n;
    put64(&g, byte_count);
    put32(&g, mods); put32(&g, 2 * 52);
    put32(&g, 0);
    put32(&g, (u32)byte_count); put32(&g, 0);
    put32(&g, 0);
    put_s(&g, "\n---- Bun! ----\n");
    if (!prefix_size) { *size = g.n; return g.p; }
    Buf s = {};
    put64(&s, g.n);
    put(&s, g.p, g.n);
    free(g.p);
    *size = s.n;
    return s.p;
}

// Deno 2.x resource data.
u8* build_deno(u64* size) {
    Buf b = {};
    put_s(&b, "d3n0l4nd");
    const char meta[] = "{\"argv\":[\"x\"],\"entrypoint_key\":\"main.ts\",\"permissions\":{\"allow_read\":[],\"allow_env\":null}}";
    put64(&b, strlen(meta)); put_s(&b, meta);
    put64(&b, 0);                       // npm snapshot
    put32(&b, 0); put32(&b, 0); put32(&b, 0);   // remote tables
    char vfs[512];
    const u32 ml = (u32)strlen(JS_MAIN), ll = (u32)strlen(JS_LIB);
    snprintf(vfs, sizeof(vfs),
             "[{\"Dir\":{\"n\":\"lib\",\"e\":[{\"File\":{\"n\":\"x.js\",\"o\":[0,%u]}}]}},{\"File\":{\"n\":\"main.ts\",\"o\":[%u,%u],\"m\":[%u,%u]}}]",
             ll, ll, ml, ll, ml);
    put64(&b, strlen(vfs)); put_s(&b, vfs);
    put64(&b, ll + ml); put_s(&b, JS_LIB); put_s(&b, JS_MAIN);
    put_s(&b, "d3n0l4nd");
    *size = b.n;
    return b.p;
}

// PAR: FILE records + a zip with absolute offsets + cache id + trailer.
u8* build_par(u64* size) {
    Buf b = with_stub();
    const u64 files = b.n;
    const char* fname = "deadbeef/Foo/Bar.pm";
    const char fbody[] = "package Foo::Bar; 1;\n";
    put_s(&b, "FILE"); put32be(&b, (u32)strlen(fname)); put_s(&b, fname);
    put32be(&b, (u32)strlen(fbody)); put_s(&b, fbody);
    const char main_pl[] = "my $member = eval { $zip->memberNamed('script/app.pl') };\n";
    const char meta[] = "generated_by: 'PAR::Packer version 1.064'\npar:\n  clean: 0\n  version: 1.021\n";
    const char app[] = "print \"hi\\n\";\n";
    const char mod[] = "package Demo; 1;\n";
    const TestZipEntry e[] = { { "META.yml", (const u8*)meta, strlen(meta) },
                               { "script/main.pl", (const u8*)main_pl, strlen(main_pl) },
                               { "script/app.pl", (const u8*)app, strlen(app) },
                               { "lib/Demo.pm", (const u8*)mod, strlen(mod) } };
    u64 zs;
    u8* z = test_zip_build(e, 4, &zs);
    // Make the zip's offsets absolute (pp fixes them up to the file start): shift every local header offset and the
    // central directory offset by where the zip lands.
    const u64 at = b.n;
    for (u64 p = 0; p + 22 <= zs; ++p) {
        if (p + 46 <= zs && !memcmp(z + p, "PK\x01\x02", 4)) { u32 o; memcpy(&o, z + p + 42, 4); o += (u32)at; memcpy(z + p + 42, &o, 4); }
        if (!memcmp(z + p, "PK\x05\x06", 4) && p + 22 <= zs) { u32 o; memcpy(&o, z + p + 16, 4); o += (u32)at; memcpy(z + p + 16, &o, 4); }
    }
    put(&b, z, zs);
    free(z);
    put_s(&b, "0123456789abcdef0123456789abcdef01234567");
    put(&b, "\0CACHE", 6);
    put32be(&b, (u32)(b.n - files));
    put_s(&b, "\nPAR.pm\n");
    *size = b.n;
    return b.p;
}

// OCRAN (u8 flags, u8 ops, u32 lengths) or classic OCRA (u32 ops, u16 lengths).
void ocra_str(Buf* b, bool ocran, const char* s) {
    const u32 n = (u32)strlen(s) + 1;
    if (ocran) put32(b, n);
    else { const u16 w = (u16)n; put(b, &w, 2); }
    put(b, s, n);
}
u8* build_ocra(bool ocran, u64* size) {
    Buf b = with_stub();
    const u64 ops = b.n;
    const u8 flags = 0x04;
    if (ocran) put(&b, &flags, 1);
    auto op = [&](u32 o) { if (ocran) { const u8 x = (u8)o; put(&b, &x, 1); } else put32(&b, o); };
    if (!ocran) { op(8); put32(&b, 1); }
    op(1); ocra_str(&b, ocran, "src");
    op(2); ocra_str(&b, ocran, "src\\hello.rb"); put32(&b, (u32)strlen(JS_LIB)); put_s(&b, JS_LIB);
    op(2); ocra_str(&b, ocran, "lib\\ruby\\gems\\3.3.0\\specifications\\rake-13.0.gemspec"); put32(&b, 3); put_s(&b, "x=1");
    op(2); ocra_str(&b, ocran, "lib\\ruby\\3.3.0\\set.rb"); put32(&b, 3); put_s(&b, "s=1");
    if (ocran) {
        op(3); ocra_str(&b, true, "GEM_HOME"); ocra_str(&b, true, "|/gems");
        op(4);
        const char argv[] = "bin\\ruby.exe\0src\\hello.rb\0";
        put32(&b, sizeof(argv));
        put(&b, argv, sizeof(argv));
    } else {
        op(5); ocra_str(&b, false, "GEM_HOME"); ocra_str(&b, false, "|/gems");
        op(3); ocra_str(&b, false, "bin\\ruby.exe"); ocra_str(&b, false, "\"bin\\ruby.exe\" \"src\\hello.rb\"");
        op(0);
    }
    put32(&b, (u32)ops);
    const u8 sig[4] = { 0x41, 0xB6, 0xBA, 0x4E };
    put(&b, sig, 4);
    *size = b.n;
    return b.p;
}

ContainerList list_of(const u8* d, u64 n, Arena* a, u8 kind) {
    ContainerList lists[8];
    const u32 c = ct_lists_of(d, n, a, lists, 8);
    for (u32 i = 0; i < c; ++i)
        if (lists[i].kind == kind) return lists[i];
    ContainerList none = {};
    return none;
}

bool member_is(const ContainerList* l, const char* path, Arena* a, const char* want) {
    const u8* p;
    u64 n;
    return jw_member(l, path, a, &p, &n) && n == strlen(want) && !memcmp(p, want, n);
}

// Manifest of a program opened from bytes; calls fn with the doc.
template <class F> void with_manifest(const u8* d, u64 n, F fn) {
    Program p;
    char err[256];
    LoadOptions o = {};
    o.no_debug_info = true;
    o.no_pdb = true;
    if (!program_open_buffer(&p, d, n, "jswrap", err, sizeof(err), &o)) { CHECKF(false, "%s", err); return; }
    Arena a;
    if (arena_init(&a, 1 * GiB)) {
        MfSource src = { &p.img, p.payloads, p.payload_count, "jswrap", &a };
        MfDoc doc;
        mf_init(&doc, &a);
        mf_build_manifest(&src, &doc);
        fn(&doc);
        mf_free(&doc);
        arena_free(&a);
    }
    program_close(&p);
}

}   // namespace

TEST(test_jswrap_asar, "jswrap: Electron asar") {
    Arena a;
    if (!arena_init(&a, 1 * GiB)) return;
    char fx[512], tr[512];
    u64 n;
    u8* d = jw_read_file(mfb_fixture_path("asar/app.asar", fx, sizeof(fx)), &n);
    CHECK(d != nullptr);
    if (d) {
        CHECK(container_detect(d, n) == CT_ASAR);
        ContainerList l = list_of(d, n, &a, CT_ASAR);
        CHECK(l.kind == CT_ASAR && l.count == 7);
        CHECK(jw_find(&l, "lib") != CE_NONE && l.entries[jw_find(&l, "lib")].flags & CE_DIR);
        CHECK(jw_check_tree(&l, mfb_truth_path("asar/node_app.tree.txt", tr, sizeof(tr)), "", &a, nullptr, 0) == 5);
        // Truncated / corrupt headers are not asar.
        CHECK(container_detect(d, 40) == CT_NONE || !list_of(d, 40, &a, CT_ASAR).count);
        free(d);
    }
    d = jw_read_file(mfb_fixture_path("asar/app_unpacked.asar", fx, sizeof(fx)), &n);
    CHECK(d != nullptr);
    if (d) {
        ContainerList l = list_of(d, n, &a, CT_ASAR);
        const u32 k = jw_find(&l, "assets/data.txt");
        CHECK(k != CE_NONE && !l.entries[k].data && l.entries[k].size == 48 && l.entries[k].label && strstr(l.entries[k].label, "unpacked"));
        const u8* p;
        u64 sz;
        char err[200];
        CHECK(!container_extract(&l, k, &a, 1 << 20, &p, &sz, err, sizeof(err)) && strstr(err, "asar.unpacked"));
        const char* const packed[] = { "index.js", "lib/util.js", "package.json" };
        CHECK(jw_check_tree(&l, mfb_truth_path("asar/node_app.tree.txt", tr, sizeof(tr)), "", &a, packed, 3) == 3);
        CHECK(strstr(l.warnings, "1 file in .asar.unpacked") != nullptr);
        free(d);
    }
    arena_free(&a);
}

TEST(test_jswrap_sea, "jswrap: Node SEA blobs") {
    Arena a;
    if (!arena_init(&a, 1 * GiB)) return;
    char fx[512], tr[512];
    u64 n, bn;
    u8* d = jw_read_file(mfb_fixture_path("node_sea/sea.blob", fx, sizeof(fx)), &n);
    u8* bundle = jw_read_file(mfb_truth_path("node_sea/bundle.js", tr, sizeof(tr)), &bn);
    CHECK(d && bundle);
    if (d && bundle) {
        CHECK(container_detect(d, n) == CT_NODE_SEA);
        ContainerList l = list_of(d, n, &a, CT_NODE_SEA);
        CHECK(l.count == 2);
        const u8* p;
        u64 sz;
        CHECK(jw_member(&l, "bundle.js", &a, &p, &sz) && sz == bn && !memcmp(p, bundle, bn));
        const char* const only[] = { "assets/data.txt" };
        CHECK(jw_check_tree(&l, mfb_truth_path("node_sea/node_app.tree.txt", tr, sizeof(tr)), "", &a, only, 1) == 1);
    }
    free(d);
    d = jw_read_file(mfb_fixture_path("node_sea/sea_codecache.blob", fx, sizeof(fx)), &n);
    if (d && bundle) {
        ContainerList l = list_of(d, n, &a, CT_NODE_SEA);
        CHECK(l.count == 3);
        const u32 k = jw_find(&l, "bundle.js.codecache");
        CHECK(k != CE_NONE && l.entries[k].label && strstr(l.entries[k].label, "compiled, not decoded"));
        const u8* p;
        u64 sz;
        CHECK(jw_member(&l, "bundle.js", &a, &p, &sz) && sz == bn && !memcmp(p, bundle, bn));
        CHECK(jw_member(&l, "bundle.js.codecache", &a, &p, &sz) && sz == 1560 && p[0] == 0x28 && p[3] == 0xC0);
    }
    free(d);
    free(bundle);
    // Synthetic: both header variants, snapshot, assets, exec argv.
    for (int v = 0; v < 4; ++v) {
        u8* s = build_sea(v & 1, v & 2, &n);
        ContainerList l = list_of(s, n, &a, CT_NODE_SEA);
        CHECKF(l.count == 3, "variant %d: %u members", v, l.count);
        CHECK(member_is(&l, v & 2 ? "main.js.snapshot" : "main.js", &a, JS_MAIN));
        CHECK(member_is(&l, "assets/a.txt", &a, "alpha") && member_is(&l, "assets/dir/b.json", &a, PKG_JSON));
        // Truncations never crash and are rejected.
        for (u64 cut = 0; cut < n; cut += 7) CHECK(!container_detect(s, cut) || cut >= n - 64);
        free(s);
    }
    arena_free(&a);
}

TEST(test_jswrap_overlays, "jswrap: synthetic pkg / nexe / Bun / PAR / OCRA payloads") {
    Arena a;
    if (!arena_init(&a, 2 * GiB)) return;
    u64 n, at;
    u8* d = build_pkg(&n, &at);
    if (n < 4096) { CHECKF(false, "basic_x64_o2.exe fixture missing"); free(d); arena_free(&a); return; }
    {
        ContainerList l = list_of(d, n, &a, CT_PKG);
        CHECKF(l.kind == CT_PKG && l.count == 3, "pkg: %u members", l.count);
        CHECK(member_is(&l, "snapshot/app/index.js", &a, JS_MAIN) && member_is(&l, "snapshot/app/package.json", &a, PKG_JSON));
        CHECK(jw_find(&l, "snapshot/app") != CE_NONE);
        with_manifest(d, n, [](const MfDoc* doc) {
            const char* e = jw_manifest_value(doc, "pkg", "entry script");
            CHECKF(e && !strcmp(e, "snapshot/app/index.js"), "%s", e ? e : "(none)");
            const u32 s = mf_find(doc, MF_ROOT, "pkg");
            const u32 pj = s == MF_NONE ? MF_NONE : mf_find(doc, s, "package.json");
            CHECK(pj != MF_NONE && mf_find(doc, pj, "version") != MF_NONE &&
                  !strcmp(doc->nodes.data[mf_find(doc, pj, "version")].value, "1.2.3"));
        });
    }
    free(d);
    d = build_nexe(&n);
    {
        ContainerList l = list_of(d, n, &a, CT_NEXE);
        CHECKF(l.count == 3, "nexe: %u members", l.count);
        CHECK(member_is(&l, "index.js", &a, JS_MAIN) && member_is(&l, "package.json", &a, PKG_JSON));
        with_manifest(d, n, [](const MfDoc* doc) {
            const char* r = jw_manifest_value(doc, "nexe", "resources");
            CHECK(r && strstr(r, "indexed resources"));
        });
    }
    free(d);
    // Bun appended to the stub (trailer form).
    {
        u64 gn;
        u8* g = build_bun(false, &gn);
        Buf b = with_stub();
        put(&b, g, gn);
        free(g);
        ContainerList l = list_of(b.p, b.n, &a, CT_BUN);
        CHECKF(l.count == 3, "bun: %u members", l.count);
        CHECK(member_is(&l, "app.exe", &a, JS_MAIN) && member_is(&l, "lib/x.js", &a, JS_LIB) &&
              member_is(&l, "lib/x.js.jsc", &a, "JSCBYTECODE"));
        with_manifest(b.p, b.n, [](const MfDoc* doc) {
            const char* e = jw_manifest_value(doc, "Bun", "entry script");
            CHECK(e && !strcmp(e, "app.exe"));
        });
        free(b.p);
    }
    d = build_par(&n);
    {
        ContainerList l = list_of(d, n, &a, CT_PAR);
        CHECKF(l.count == 5, "PAR: %u members", l.count);
        CHECK(member_is(&l, "FILE/Foo/Bar.pm", &a, "package Foo::Bar; 1;\n") && member_is(&l, "lib/Demo.pm", &a, "package Demo; 1;\n"));
        with_manifest(d, n, [](const MfDoc* doc) {
            const char* m = jw_manifest_value(doc, "Perl", "main script");
            CHECKF(m && !strcmp(m, "script/app.pl"), "%s", m ? m : "(none)");
            const char* v = jw_manifest_value(doc, "Perl", "PAR version");
            CHECK(v && !strcmp(v, "1.021"));
        });
    }
    free(d);
    for (int ocran = 0; ocran < 2; ++ocran) {
        d = build_ocra(ocran, &n);
        ContainerList l = list_of(d, n, &a, CT_OCRA);
        CHECKF(l.count == 4, "OCRA %d: %u members", ocran, l.count);
        CHECK(member_is(&l, "src/hello.rb", &a, JS_LIB));
        CHECK(strstr(l.version, ocran ? "OCRAN" : "OCRA") && strstr(l.version, "Ruby 3.3.0"));
        with_manifest(d, n, [](const MfDoc* doc) {
            const char* s = jw_manifest_value(doc, "Ruby", "script entry");
            CHECKF(s && !strcmp(s, "src\\hello.rb"), "%s", s ? s : "(none)");
            const u32 r = mf_find(doc, MF_ROOT, "Ruby");
            const u32 g = r == MF_NONE ? MF_NONE : mf_find(doc, r, "gems");
            CHECK(g != MF_NONE && doc->nodes.data[g].first_child != MF_NONE &&
                  !strcmp(doc->nodes.data[doc->nodes.data[g].first_child].value, "rake-13.0"));
        });
        free(d);
    }
    // The plain stub has none of these payloads.
    d = stub(&n);
    ContainerList lists[8];
    const u32 c = ct_lists_of(d, n, &a, lists, 8);
    for (u32 i = 0; i < c; ++i)
        CHECK(lists[i].kind != CT_PKG && lists[i].kind != CT_NEXE && lists[i].kind != CT_BUN && lists[i].kind != CT_PAR &&
              lists[i].kind != CT_OCRA);
    free(d);
    arena_free(&a);
}

TEST(test_jswrap_lists, "jswrap: Bun section / Deno resource lists") {
    Arena a;
    if (!arena_init(&a, 1 * GiB)) return;
    char err[200];
    u64 n;
    u8* s = build_bun(true, &n);
    {
        ContainerList l = {};
        const CtFormatDesc* f = ct_format_of(CT_BUN);
        CHECK(f && f->list(s + 8, n - 8, &a, &l, err, sizeof(err)) && l.count == 3);
        l.kind = CT_BUN;
        CHECK(member_is(&l, "lib/x.js", &a, JS_LIB));
        // Every truncation fails cleanly.
        for (u64 cut = 8; cut < n - 8; ++cut) {
            ContainerList t = {};
            CHECK(!f->list(s + 8, cut, &a, &t, err, sizeof(err)) || t.count <= 3);
        }
    }
    free(s);
    s = build_deno(&n);
    {
        ContainerList l = {};
        const CtFormatDesc* f = ct_format_of(CT_DENO);
        CHECK(f && f->list(s, n, &a, &l, err, sizeof(err)));
        l.kind = CT_DENO;
        CHECKF(l.count == 4, "deno: %u", l.count);
        CHECK(member_is(&l, "lib/x.js", &a, JS_LIB) && member_is(&l, "main.ts", &a, JS_MAIN) &&
              member_is(&l, "main.ts.transpiled.js", &a, JS_MAIN));
        for (u64 cut = 0; cut < n; cut += 3) {
            ContainerList t = {};
            f->list(s, cut, &a, &t, err, sizeof(err));
        }
    }
    free(s);
    arena_free(&a);
}

// ---- fuzz targets ----

static void run_wrap(const u8* d, u64 n) {
    Arena a;
    if (!arena_init(&a, 4 * GiB)) return;
    ContainerList lists[8];
    const u32 nl = ct_lists_of(d, n, &a, lists, 8);
    for (u32 i = 0; i < nl; ++i)
        for (u32 k = 0; k < lists[i].count && k < 64; ++k) {
            const u8* out;
            u64 sz;
            char err[128];
            container_extract(&lists[i], k, &a, 1 << 20, &out, &sz, err, sizeof(err));
        }
    arena_free(&a);
    Program p;
    char err[256];
    LoadOptions o = {};
    o.no_debug_info = true;
    o.no_pdb = true;
    if (program_open_buffer(&p, d, n, "fuzz", err, sizeof(err), &o)) {
        Arena s;
        if (arena_init(&s, 1 * GiB)) {
            MfSource src = { &p.img, p.payloads, p.payload_count, "fuzz", &s };
            MfDoc doc;
            mf_init(&doc, &s);
            mf_build_manifest(&src, &doc);
            mf_free(&doc);
            arena_free(&s);
        }
        program_close(&p);
    }
}

static void run_list_only(u8 kind, const u8* d, u64 n) {
    Arena a;
    if (!arena_init(&a, 4 * GiB)) return;
    const CtFormatDesc* f = ct_format_of(kind);
    ContainerList l = {};
    char err[128];
    if (f && f->list(d, n, &a, &l, err, sizeof(err))) {
        l.kind = kind;
        for (u32 k = 0; k < l.count && k < 64; ++k) {
            const u8* out;
            u64 sz;
            container_extract(&l, k, &a, 1 << 20, &out, &sz, err, sizeof(err));
        }
    }
    arena_free(&a);
}

static u8* seed_sea(u64* n) { return build_sea(true, false, n); }
static u8* seed_pkg(u64* n) { u64 at; return build_pkg(n, &at); }
static u8* seed_nexe(u64* n) { return build_nexe(n); }
static u8* seed_par(u64* n) { return build_par(n); }
static u8* seed_ocra(u64* n) { return build_ocra(false, n); }
static u8* seed_ocran(u64* n) { return build_ocra(true, n); }
static u8* seed_bun(u64* n) { return build_bun(false, n); }
static u8* seed_deno(u64* n) { return build_deno(n); }
static u8* seed_asar(u64* n) {
    char fx[512];
    return jw_read_file(mfb_fixture_path("asar/app.asar", fx, sizeof(fx)), n);
}
static void run_bun(const u8* d, u64 n) { run_list_only(CT_BUN, d, n); }
static void run_deno(const u8* d, u64 n) { run_list_only(CT_DENO, d, n); }

// Longer mutation run over these targets only: set PEREGRINE_JSWRAP_FUZZ=<iterations per target> (the global
// `--fuzz N` runs every target in the project). Byte flips, overwrites with boundary values, truncation.
TEST(test_jswrap_fuzz_stress, "jswrap: fuzz stress (PEREGRINE_JSWRAP_FUZZ)") {
    char v[32];
    if (!GetEnvironmentVariableA("PEREGRINE_JSWRAP_FUZZ", v, sizeof(v))) return;
    const u32 iters = (u32)strtoul(v, nullptr, 10);
    struct T { u8* (*seed)(u64*); void (*run)(const u8*, u64); const char* name; };
    const T targets[] = { { seed_sea, run_wrap, "sea" }, { seed_asar, run_wrap, "asar" }, { seed_pkg, run_wrap, "pkg" },
                          { seed_nexe, run_wrap, "nexe" }, { seed_par, run_wrap, "par" }, { seed_ocra, run_wrap, "ocra" },
                          { seed_ocran, run_wrap, "ocran" }, { seed_bun, run_bun, "bun" }, { seed_deno, run_deno, "deno" } };
    u64 x = 0x9E3779B97F4A7C15ull;
    auto rnd = [&]() { x ^= x << 13; x ^= x >> 7; x ^= x << 17; return x; };
    for (const T& t : targets) {
        u64 n;
        u8* s = t.seed(&n);
        if (!s) continue;
        u8* m = (u8*)malloc(n);
        // Mutate the payload end (the stub is untouched x86 code): the last 4 KiB or the whole seed.
        const u64 lo = n > 4096 ? n - 4096 : 0;
        for (u32 i = 0; i < iters; ++i) {
            memcpy(m, s, n);
            const u32 k = 1 + (u32)(rnd() % 8);
            for (u32 j = 0; j < k; ++j) {
                const u64 at = lo + rnd() % (n - lo);
                static const u8 vals[] = { 0, 1, 0x7F, 0x80, 0xFF, '"', '{', '[', ',', '\n' };
                m[at] = rnd() & 1 ? (u8)rnd() : vals[rnd() % sizeof(vals)];
            }
            const u64 len = rnd() % 5 == 0 ? lo + rnd() % (n - lo + 1) : n;
            t.run(m, len);
        }
        printf("  %s: %u mutations\n", t.name, iters);
        free(m);
        free(s);
    }
}

FUZZ_TARGET(s_fuzz_jw_sea,"Node SEA blob", seed_sea, run_wrap);
FUZZ_TARGET(s_fuzz_jw_asar, "Electron asar", seed_asar, run_wrap);
FUZZ_TARGET(s_fuzz_jw_pkg, "pkg payload + prelude", seed_pkg, run_wrap);
FUZZ_TARGET(s_fuzz_jw_nexe, "nexe trailer", seed_nexe, run_wrap);
FUZZ_TARGET(s_fuzz_jw_par, "PAR::Packer trailer", seed_par, run_wrap);
FUZZ_TARGET(s_fuzz_jw_ocra, "OCRA op stream", seed_ocra, run_wrap);
FUZZ_TARGET(s_fuzz_jw_ocran, "OCRAN op stream", seed_ocran, run_wrap);
FUZZ_TARGET(s_fuzz_jw_bun, "Bun module graph", seed_bun, run_bun);
FUZZ_TARGET(s_fuzz_jw_deno, "Deno resource", seed_deno, run_deno);
