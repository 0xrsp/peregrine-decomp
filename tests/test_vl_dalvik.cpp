// Dalvik decompilation (docs/MANAGED.md §2.8 / §3.3 T4, notes docs/notes/mg-t4.md): the Dalvik front end
// (ir/vl_dalvik.cpp) on the committed d8 fixtures (api 21 / 26 / 28 release / 36, multidex), content checks, and a
// mutation-fuzz target that decompiles every method of a mutated dex.
#include "test_vl.h"
#include "managed_fixtures.h"
#include "decomp/decomp.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

struct Expect {
    const char* func;
    const char* want[8];
};

const Expect EXPECT[] = {
    { "com.peregrine.apk.MainActivity.onCreate",
      { "super.onCreate(", "this.setContentView(0x7F090000);", "(TextView)this.findViewById(", "new StringBuilder().append(",
        "Log.i(\"peregrine\", ", "new MainActivity$0().run();" } },
    { "com.peregrine.apk.Payloads.sparse", { "switch (a1)", "case 0x11170:", "case 10:", "return 4;" } },
    { "com.peregrine.apk.Payloads.packed", { "switch (a1 - 1)", "return 500;", "return 0;" } },
    { "com.peregrine.fx.Flow.resources",
      { "new ByteArrayInputStream(a1)", "try {", "} catch (Throwable ", ".addSuppressed(", ".close();", "throw " } },
    { "com.peregrine.fx.Flow.sync", { "__monitor_enter(a1);", "a1.add(\"synced\");", "__monitor_exit(" } },
    { "com.peregrine.fx.Flow.arrays", { "new int[2]", "Array.newInstance(", "instanceof int[][]", "grid[i][j] = i ^ j;" } },
    { "com.peregrine.fx.Flow.tryFinally", { "try {", "100 / a1", "catch (RuntimeException ", "Flow.sharedCounter" } },
};

bool has(const char* t, const char* s) { return t && strstr(t, s) != nullptr; }

}  // namespace

TEST(test_vl_dalvik_all, "Dalvik decompile: every method of the dex fixtures") {
    const char* files[] = { "android/dex/fx-api21.dex", "android/dex/fx-api26.dex", "android/dex/fx-api28-release.dex",
                            "android/dex/fx-api36.dex", "android/dex/multidex-classes.dex", "android/dex/multidex-classes2.dex" };
    for (const char* rel : files) {
        char path[512];
        VlLoaded l;
        if (!vl_load(&l, mgfx_path(rel, path, sizeof(path)), rel)) { vl_unload(&l); continue; }
        Decompiler d;
        u32 funcs = 0, ok = 0;
        if (decomp_init(&d, &l.a, nullptr)) {
            DecompOut out = {};
            for (u32 f = 0; f < l.a.func_count; ++f) {
                if (l.a.funcs[f].isa != ISA_DALVIK) continue;
                ++funcs;
                if (decomp_function(&d, f, DF_IL_LIFTED | DF_IL_SSA, &out)) ++ok;
                else CHECKF(false, "%s: function %u failed: %s", rel, f, out.warn);
            }
            decomp_out_free(&out);
            decomp_free(&d);
        }
        CHECKF(funcs >= 40 && ok == funcs, "%s: %u of %u methods", rel, ok, funcs);
        if (g_verbose) printf("  %s: %u / %u\n", rel, ok, funcs);
        vl_unload(&l);
    }
}

TEST(test_vl_dalvik_content, "Dalvik decompile: managed syntax, switches, try / catch, monitors") {
    char path[512];
    mgfx_path("android/dex/fx-api26.dex", path, sizeof(path));
    for (const Expect& e : EXPECT) {
        char line[300];
        snprintf(line, sizeof(line), "decompile %s", e.func);
        bool ok;
        char* t = vl_cmd(path, line, &ok);
        CHECKF(ok && t, "%s: decompile failed: %s", e.func, t ? t : "");
        for (const char* w : e.want)
            if (w) CHECKF(has(t, w), "%s: missing `%s` in:\n%s", e.func, w, t ? t : "");
        free(t);
    }
}

namespace {

u8* dex_seed(u64* size) {
    char path[512];
    return mgfx_read(mgfx_path("android/dex/fx-api26.dex", path, sizeof(path)), size);
}

void dex_dc_run(const u8* data, u64 size) {
    Program p;
    char err[256];
    if (!program_open_buffer(&p, data, size, "fuzz.dex", err, sizeof(err))) return;
    Analysis a;
    if (analysis_run(&p, &a, nullptr)) {
        Decompiler d;
        if (decomp_init(&d, &a, nullptr)) {
            DecompOut out = {};
            for (u32 f = 0, n = 0; f < a.func_count && n < 80; ++f)
                if (a.funcs[f].isa == ISA_DALVIK) { decomp_function(&d, f, DF_IL_LIFTED, &out); ++n; }
            decomp_out_free(&out);
            decomp_free(&d);
        }
        analysis_free(&a);
    }
    program_close(&p);
}

}  // namespace

FUZZ_TARGET(s_fuzz_vl_dalvik, "Dalvik decompile", dex_seed, dex_dc_run);
