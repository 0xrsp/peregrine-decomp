// JS / Perl / Ruby wrappers on the real packer outputs (mg-fix-b's corpus: %PEREGRINE_CORPUS%/<kind>/): members vs the
// input trees the fixtures were built from, member counts vs the packers' own listings, manifest keys. Skips with a
// note when the corpus is absent.
#include "test.h"
#include "test_jswrap.h"
#include "managed_fixtures_b.h"
#include "fmt/ct.h"
#include "core/arena.h"
#include "core/timer.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

struct Opened {
    u8* data; u64 size;
    ContainerList l;
    double ms;
};

bool open_kind(const char* rel, u8 kind, Arena* a, Opened* o) {
    *o = {};
    char buf[512];
    if (!corpus_path(rel, buf, sizeof(buf))) {
        printf("  [skip] corpus %s not found (set PEREGRINE_CORPUS)\n", rel);
        return false;
    }
    o->data = jw_read_file(buf, &o->size);
    CHECKF(o->data != nullptr, "read %s", rel);
    if (!o->data) return false;
    const double t0 = timer_now();
    ContainerList lists[8];
    const u32 n = ct_lists_of(o->data, o->size, a, lists, 8);
    o->ms = (timer_now() - t0) * 1000.0;
    for (u32 i = 0; i < n; ++i)
        if (lists[i].kind == kind) { o->l = lists[i]; break; }
    CHECKF(o->l.kind == kind, "%s: no %s payload (%u lists)", rel, container_kind_name(kind), n);
    if (g_verbose) printf("  %s: %u members, %.1f ms\n", rel, o->l.count, o->ms);
    return o->l.kind == kind;
}

const char* truth(const char* rel, char* buf, u32 cap) { return mfb_truth_path(rel, buf, cap); }

const char* const APP_FILES[] = { "assets/data.txt", "index.js", "lib/util.js", "package.json" };

}   // namespace

TEST(test_jswrap_corpus_node, "jswrap: corpus Node SEA / pkg / nexe / Bun / Deno") {
    Arena a;
    if (!arena_init(&a, 8 * GiB)) return;
    char tr[512];
    Opened o;
    static const char* const seas[] = { "node_sea/sea.exe", "node_sea/sea_codecache.exe" };
    for (const char* rel : seas) {
        if (!open_kind(rel, CT_NODE_SEA, &a, &o)) { free(o.data); continue; }
        CHECK(strstr(o.l.version, "Node 22.") != nullptr);
        u64 bn;
        u8* bundle = jw_read_file(truth("node_sea/bundle.js", tr, sizeof(tr)), &bn);
        const u8* p;
        u64 sz;
        CHECK(bundle && jw_member(&o.l, "bundle.js", &a, &p, &sz) && sz == bn && !memcmp(p, bundle, bn));
        free(bundle);
        const char* const only[] = { "assets/data.txt" };
        CHECK(jw_check_tree(&o.l, truth("node_sea/node_app.tree.txt", tr, sizeof(tr)), "", &a, only, 1) == 1);
        CHECK(!strstr(rel, "codecache") || jw_find(&o.l, "bundle.js.codecache") != CE_NONE);
        free(o.data);
    }
    static const char* const pkgs[] = { "pkg/pkg_source_gzip.exe", "pkg/pkg_source_brotli.exe", "pkg/pkg_bytecode.exe" };
    for (const char* rel : pkgs) {
        if (!open_kind(rel, CT_PKG, &a, &o)) { free(o.data); continue; }
        CHECK(jw_check_tree(&o.l, truth("pkg/node_app.tree.txt", tr, sizeof(tr)), "snapshot/app/", &a, APP_FILES, 4) == 4);
        if (strstr(rel, "bytecode")) {
            const u32 k = jw_find(&o.l, "snapshot/app/index.js.v8cache");
            CHECK(k != CE_NONE && o.l.entries[k].size == 1864 && strstr(o.l.entries[k].label, "compiled, not decoded"));
        } else {
            CHECK(o.l.count == 8);
        }
        free(o.data);
    }
    if (open_kind("nexe/nexe.exe", CT_NEXE, &a, &o)) {
        CHECK(strstr(o.l.version, "Node 14.15.3") != nullptr);
        const char* const files[] = { "assets/data.txt", "index.js", "lib/util.js" };
        CHECK(jw_check_tree(&o.l, truth("nexe/node_app.tree.txt", tr, sizeof(tr)), "snapshot/", &a, files, 3) == 3);
        const u32 k = jw_find(&o.l, "code.js");
        CHECK(k != CE_NONE && o.l.entries[k].size == 478350);
    }
    free(o.data);
    if (open_kind("bun/bun_compile.exe", CT_BUN, &a, &o)) {
        // Bun bundles the JS into one module; the asset stays a file (hashed name).
        CHECK(o.l.count == 3 && strstr(o.l.version, "1.4.5"));
        const u8* p;
        u64 sz;
        CHECK(jw_member(&o.l, "bun_compile.exe", &a, &p, &sz) && sz == 1214);
        bool asset = false;
        for (u32 i = 0; i < o.l.count; ++i)
            if (!strncmp(o.l.entries[i].path, "data-", 5) && o.l.entries[i].size == 48) asset = true;
        CHECK(asset);
    }
    free(o.data);
    if (open_kind("deno/deno_compile.exe", CT_DENO, &a, &o)) {
        const char* const files[] = { "assets/data.txt", "lib/util_esm.js" };
        CHECK(jw_check_tree(&o.l, truth("deno/node_app.tree.txt", tr, sizeof(tr)), "app/", &a, files, 2) == 2);
        u64 tn;
        u8* ts = jw_read_file(truth("deno/deno_main.ts", tr, sizeof(tr)), &tn);
        const u8* p;
        u64 sz;
        CHECK(ts && jw_member(&o.l, "deno_main.ts", &a, &p, &sz) && sz == tn && !memcmp(p, ts, tn));
        free(ts);
        CHECK(jw_find(&o.l, "deno_main.ts.transpiled.js") != CE_NONE && jw_find(&o.l, "deno_main.ts.map") != CE_NONE);
    }
    free(o.data);
    arena_free(&a);
}

TEST(test_jswrap_corpus_perl_ruby, "jswrap: corpus PAR / OCRAN") {
    Arena a;
    if (!arena_init(&a, 8 * GiB)) return;
    char tr[512];
    Opened o;
    if (open_kind("par/par_app.exe", CT_PAR, &a, &o)) {
        CHECK(strstr(o.l.version, "Perl 5.42") != nullptr);
        // 484 zip members (par_app.zip.txt) + the FILE records.
        u32 zip = 0, files = 0;
        for (u32 i = 0; i < o.l.count; ++i) (strncmp(o.l.entries[i].path, "FILE/", 5) ? zip : files)++;
        CHECKF(zip == 484 && files == 104, "zip %u, FILE %u", zip, files);
        // The input tree: data.txt and lib/PgDemo.pm at the zip root, the script under script/.
        static const char* const root[] = { "data.txt", "lib/PgDemo.pm" };
        static const char* const script[] = { "hello.pl" };
        CHECK(jw_check_tree(&o.l, truth("par/perl_src.tree.txt", tr, sizeof(tr)), "", &a, root, 2) == 2);
        CHECK(jw_check_tree(&o.l, truth("par/perl_src.tree.txt", tr, sizeof(tr)), "script/", &a, script, 1) == 1);
        const u32 k = jw_find(&o.l, "FILE/auto/Cwd/Cwd.xs.dll");
        CHECK(k != CE_NONE && o.l.entries[k].flags & CE_IMAGE);
    }
    free(o.data);
    static const char* const ocrans[] = { "ocran/ocran_nolzma.exe", "ocran/ocran_lzma.exe" };
    for (const char* rel : ocrans) {
        if (!open_kind(rel, CT_OCRA, &a, &o)) { free(o.data); continue; }
        CHECK(strstr(o.l.version, "OCRAN (Ruby 4.0.0)") != nullptr);
        CHECKF(o.l.count == 211, "%s: %u members", rel, o.l.count);
        CHECK(jw_check_tree(&o.l, truth("ocran/ruby_src.tree.txt", tr, sizeof(tr)), "src/", &a, nullptr, 0) == 3);
        const u32 k = jw_find(&o.l, "bin/ruby.exe");
        CHECK(k != CE_NONE && o.l.entries[k].flags & CE_IMAGE);
        free(o.data);
    }
    arena_free(&a);
}
