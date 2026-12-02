// Bytecode decompilation over large real-world modules from the local corpus (%PEREGRINE_CORPUS%; skipped with a
// note when absent): System.Private.CoreLib (CIL), a d8 dex of build-tools' own classes, rt.jar (JVM). Every function
// of a sample (every n-th method) must decompile or fail with a reason; failure count, timings and the slowest
// function are printed for docs/notes/mg-t4.md.
#include "test_vl.h"
#include "core/timer.h"
#include "decomp/decomp.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

struct CorpusCase {
    const char* rel;
    u8 isa;
    u32 stride;                     // decompile every stride-th function of that ISA
};

const CorpusCase CASES[] = {
    { "perf/System.Private.CoreLib.dll", ISA_CIL, 7 },
    { "android/d8-dex/classes.dex", ISA_DALVIK, 5 },
    { "perf/rt.jar", ISA_JVM, 23 },
};

}  // namespace

TEST(test_vl_corpus, "bytecode decompile: corpus modules (sampled)") {
    for (const CorpusCase& c : CASES) {
        char path[512];
        if (!corpus_path(c.rel, path, sizeof(path))) {
            printf("  note: %s not in the corpus (PEREGRINE_CORPUS), skipped\n", c.rel);
            continue;
        }
        VlLoaded l;
        if (!vl_load(&l, path, c.rel)) { vl_unload(&l); continue; }
        Decompiler d;
        u32 n = 0, ok = 0, seen = 0;
        f64 total = 0, worst = 0;
        u32 worst_f = NONE;
        char first_fail[256] = {};
        if (decomp_init(&d, &l.a, nullptr)) {
            DecompOut out = {};
            for (u32 f = 0; f < l.a.func_count; ++f) {
                if (l.a.funcs[f].isa != c.isa || seen++ % c.stride) continue;
                ++n;
                const f64 t0 = timer_now();
                const bool r = decomp_function(&d, f, 0, &out);
                const f64 dt = timer_now() - t0;
                total += dt;
                if (dt > worst) { worst = dt; worst_f = f; }
                if (r) ++ok;
                else {
                    CHECKF(out.warn[0] != 0, "%s: function %u failed without a reason", c.rel, f);
                    if (!first_fail[0]) snprintf(first_fail, sizeof(first_fail), "%s: %s", l.a.funcs[f].name ? l.a.funcs[f].name : "?", out.warn);
                }
            }
            decomp_out_free(&out);
            decomp_free(&d);
        }
        printf("  %s: %u / %u sampled functions decompiled, %.0f ms total, slowest %.1f ms (%s)%s%s\n", c.rel, ok, n,
               total * 1000.0, worst * 1000.0, worst_f != NONE && l.a.funcs[worst_f].name ? l.a.funcs[worst_f].name : "-",
               first_fail[0] ? "; first failure: " : "", first_fail);
        CHECKF(n == 0 || ok * 100 >= n * 98, "%s: only %u of %u decompiled", c.rel, ok, n);
        vl_unload(&l);
    }
}
