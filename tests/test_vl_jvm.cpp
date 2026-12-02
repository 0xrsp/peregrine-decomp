// JVM decompilation (docs/MANAGED.md §2.8 / §3.4 T4, notes docs/notes/mg-t4.md): the JVM front end (ir/vl_jvm.cpp)
// on the committed class files (JDK 8 / 17 / 21 / 25) and jars, content checks, and a mutation-fuzz target.
#include "test_vl.h"
#include "managed_fixtures.h"
#include "decomp/decomp.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

bool has(const char* t, const char* s) { return t && strstr(t, s) != nullptr; }

struct Expect {
    const char* rel;
    const char* func;
    const char* want[8];
};

const Expect EXPECT[] = {
    { "java/classes/jdk17/com/peregrine/fx/Flow.class", "com.peregrine.fx.Flow.resources(byte[])",
      { "int com.peregrine.fx.Flow.resources(signed char[] a1)", "new ByteArrayInputStream(a1)", "try {", "} catch (Throwable ",
        ".addSuppressed(", ".close();", "throw " } },
    { "java/classes/jdk17/com/peregrine/fx/Flow.class", "com.peregrine.fx.Flow.tryFinally(int)",
      { "100 / a1", "catch (ArithmeticException | IllegalStateException)", "Flow.sharedCounter", "return " } },
    { "java/classes/jdk17/com/peregrine/fx/Flow.class", "com.peregrine.fx.Flow.arrays(int)",
      { "new Object[a1]", "new __int64[3]", "instanceof int[][]", "grid[i][j] = i ^ j;", ".Length" } },
    { "java/classes/jdk17/com/peregrine/fx/Strings.class", "com.peregrine.fx.Strings.concat(java.lang.String, int, double, char, boolean, java.lang.Object)",
      { "String com.peregrine.fx.Strings.concat(String a1, int a2, double a3, wchar_t a4, bool a5, Object a6)", "__concat(" } },
    { "java/classes/jdk17/com/peregrine/fx/Lambdas.class", "com.peregrine.fx.Lambdas.run(java.lang.String[])",
      { "__lambda(", "Comparator.comparing(", "Arrays.asList(", "Collectors.joining(\"-\")", "new Lambdas()" } },
};

}  // namespace

TEST(test_vl_jvm_all, "JVM decompile: every method of the class fixtures") {
    const char* dirs[] = { "java/classes/jdk8/com/peregrine/fx", "java/classes/jdk17/com/peregrine/fx",
                           "java/classes/jdk21/com/peregrine/fx21", "java/classes/jdk25/com/peregrine/fx25" };
    const char* names[] = { "Flow.class", "Generics.class", "Inner.class", "Lambdas.class", "Main.class", "Strings.class",
                            "Switches.class", "Modern21.class", "Modern25.class", "Modern25$Point.class" };
    u32 total = 0, total_ok = 0;
    for (const char* dir : dirs)
        for (const char* name : names) {
            char rel[256], path[512];
            snprintf(rel, sizeof(rel), "%s/%s", dir, name);
            mgfx_path(rel, path, sizeof(path));
            u64 size;
            u8* probe = mgfx_read(path, &size);
            if (!probe) continue;                       // not every class exists in every set
            free(probe);
            VlLoaded l;
            if (!vl_load(&l, path, rel)) { vl_unload(&l); continue; }
            Decompiler d;
            if (decomp_init(&d, &l.a, nullptr)) {
                DecompOut out = {};
                for (u32 f = 0; f < l.a.func_count; ++f) {
                    if (l.a.funcs[f].isa != ISA_JVM) continue;
                    ++total;
                    if (decomp_function(&d, f, DF_IL_LIFTED | DF_IL_SSA, &out)) ++total_ok;
                    else CHECKF(false, "%s: function %u failed: %s", rel, f, out.warn);
                }
                decomp_out_free(&out);
                decomp_free(&d);
            }
            vl_unload(&l);
        }
    CHECKF(total >= 60 && total_ok == total, "JVM: %u of %u methods", total_ok, total);
    if (g_verbose) printf("  JVM: %u / %u methods\n", total_ok, total);
    // a jar bundle (all classes in one program)
    char path[512];
    VlLoaded l;
    if (vl_load(&l, mgfx_path("java/jars/app.jar", path, sizeof(path)), "app.jar")) {
        Decompiler d;
        u32 n = 0, ok = 0;
        if (decomp_init(&d, &l.a, nullptr)) {
            DecompOut out = {};
            for (u32 f = 0; f < l.a.func_count; ++f) {
                if (l.a.funcs[f].isa != ISA_JVM) continue;
                ++n;
                ok += decomp_function(&d, f, 0, &out);
            }
            decomp_out_free(&out);
            decomp_free(&d);
        }
        CHECKF(n >= 20 && ok == n, "app.jar: %u of %u", ok, n);
    }
    vl_unload(&l);
}

TEST(test_vl_jvm_content, "JVM decompile: managed syntax, try / catch, arrays, invokedynamic") {
    for (const Expect& e : EXPECT) {
        char path[512], line[300];
        mgfx_path(e.rel, path, sizeof(path));
        snprintf(line, sizeof(line), "decompile \"%s\"", e.func);
        bool ok;
        char* t = vl_cmd(path, line, &ok);
        CHECKF(ok && t, "%s: decompile failed: %s", e.func, t ? t : "");
        for (const char* w : e.want)
            if (w) CHECKF(has(t, w), "%s: missing `%s` in:\n%s", e.func, w, t ? t : "");
        free(t);
    }
}

namespace {

u8* jvm_seed(u64* size) {
    char path[512];
    return mgfx_read(mgfx_path("java/classes/jdk17/com/peregrine/fx/Flow.class", path, sizeof(path)), size);
}

void jvm_dc_run(const u8* data, u64 size) {
    Program p;
    char err[256];
    if (!program_open_buffer(&p, data, size, "fuzz.class", err, sizeof(err))) return;
    Analysis a;
    if (analysis_run(&p, &a, nullptr)) {
        Decompiler d;
        if (decomp_init(&d, &a, nullptr)) {
            DecompOut out = {};
            for (u32 f = 0; f < a.func_count; ++f)
                if (a.funcs[f].isa == ISA_JVM) decomp_function(&d, f, DF_IL_LIFTED, &out);
            decomp_out_free(&out);
            decomp_free(&d);
        }
        analysis_free(&a);
    }
    program_close(&p);
}

}  // namespace

FUZZ_TARGET(s_fuzz_vl_jvm, "JVM decompile", jvm_seed, jvm_dc_run);
