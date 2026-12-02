// .NET CIL decompilation (docs/MANAGED.md §2.8 / §3.2 T4, notes docs/notes/mg-t4.md): the CIL front end
// (ir/vl_cil.cpp) + object-model PIR ops + the emitter's managed syntax and try / catch / finally regions, on the C#
// and ilasm fixtures built by the build; a mutation-fuzz target decompiles every method of a mutated assembly.
#include "test_vl.h"
#include "managed_fixtures.h"
#include "decomp/decomp.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

// Decompiles `func` (by name) of the file through the CLI path (prototype / type database as the CLI has them).
char* cil_dc(const char* file, const char* func, bool* ok) {
    char path[512], line[600];
    snprintf(line, sizeof(line), "decompile \"%s\"", func);
    return vl_cmd(fixture_path(file, path, sizeof(path)), line, ok);
}

bool has(const char* t, const char* s) { return t && strstr(t, s) != nullptr; }

struct Expect {
    const char* file;
    const char* func;
    const char* want[8];
};

const Expect EXPECT[] = {
    { "dotnet_cs_basic.exe", "Peregrine.Fixture.Program::Exceptions",
      { "try {", "} catch (DivideByZeroException v", "throw new InvalidOperationException(\"wrapped\", v", "} finally {", "++;",
        "} catch (InvalidOperationException) {", "} catch {", "__monitor_enter(" } },
    { "dotnet_cs_basic.exe", "Peregrine.Fixture.Program::Main",
      { "new Circle(2.0)", ".Changed += ", ".Radius = 3.0;", "Console.WriteLine(", "args.Length", ".MoveNext()", ".Dispose();",
        "int Peregrine.Fixture.Program::Main(string[] args)" } },
    { "dotnet_cs_basic.exe", "Peregrine.Fixture.Program::Switch",
      { "string Peregrine.Fixture.Program::Switch(string key)", "new Dictionary<string, int>(7)", ".Add(\"seven\", 6);",
        ".TryGetValue(key, &", "case 6: return \"7\";", "if (key != null)", "return \"?\";" } },
    { "dotnet_cs_basic.exe", "Peregrine.Fixture.Shape::Describe",
      { "string.Concat(", "this._name", ".ToString(\"F2\")", "this.Area" } },
    { "dotnet_cs_basic.exe", "Peregrine.Fixture.Circle::get_Area", { "double ", "3.1415926535897931 * ", "this._r" } },
    { "dotnet_cs_basic.exe", "Peregrine.Fixture.Shape::OnChanged", { "EventHandler v", " != null", ".Invoke(this, EventArgs.Empty);" } },
    { "dotnet_cs_basic.exe", "Peregrine.Fixture.Shape::op_Addition", { "new Circle(Math.Sqrt(", "a.Area", "b.Area" } },
    { "dotnet_cs_basic.exe", "Peregrine.Fixture.Shape::Finalize", { "try {", "} finally {", "this.Finalize();" } },
    { "dotnet_cs_basic.exe", "Peregrine.Fixture.Shape::.ctor", { "this._name = name;", "Interlocked.Increment(&Shape.s_created);" } },
    { "dotnet_il_opcodes.dll", "Ops::Handlers",
      { "catch when (ex as ArgumentException != null)", "} fault {", "} finally {", "*= 2;", "throw new Exception();", "throw;" } },
    { "dotnet_il_opcodes.dll", "Ops::Objects", { "new int[8]", "new Gen<string>().Value = null;", "Ops.s_field = 0;", "throw o;" } },
};

struct Counts {
    u32 funcs, ok;
};

Counts all_funcs(const Analysis* a, const char* label) {
    Counts c = {};
    Decompiler d;
    if (!decomp_init(&d, a, nullptr)) { CHECK(false); return c; }
    DecompOut out = {};
    Vec<char> text = {};
    for (u32 f = 0; f < a->func_count; ++f) {
        if (a->funcs[f].isa != ISA_CIL) continue;
        ++c.funcs;
        if (decomp_function(&d, f, DF_IL_LIFTED | DF_IL_SSA | DF_IL_FINAL, &out)) {
            ++c.ok;
            decomp_join(&out, &text);
            CHECKF(text.count > 0, "%s: empty output for %u", label, f);
        } else {
            CHECKF(false, "%s: function %u failed: %s", label, f, out.warn);
        }
    }
    vec_free(&text);
    decomp_out_free(&out);
    decomp_free(&d);
    return c;
}

}  // namespace

TEST(test_vl_cil_all, "CIL decompile: every method of the .NET fixtures") {
    const char* files[] = { "dotnet_cs_basic.exe", "dotnet_cs_basic_debug.exe", "dotnet_il_opcodes.dll", "dotnet_il_opcodes64.dll" };
    for (const char* file : files) {
        char path[512];
        VlLoaded l;
        if (!vl_load(&l, fixture_path(file, path, sizeof(path)), file)) { vl_unload(&l); continue; }
        const Counts c = all_funcs(&l.a, file);
        CHECKF(c.funcs >= 10 && c.ok == c.funcs, "%s: %u of %u methods", file, c.ok, c.funcs);
        if (g_verbose) printf("  %s: %u / %u\n", file, c.ok, c.funcs);
        vl_unload(&l);
    }
}

TEST(test_vl_cil_content, "CIL decompile: managed syntax, object model, try / catch / finally") {
    for (const Expect& e : EXPECT) {
        bool ok;
        char* t = cil_dc(e.file, e.func, &ok);
        CHECKF(ok && t, "%s: decompile failed: %s", e.func, t ? t : "");
        for (const char* w : e.want)
            if (w) CHECKF(has(t, w), "%s: missing `%s` in:\n%s", e.func, w, t ? t : "");
        free(t);
    }
    // IL text of the object-model ops
    bool ok;
    char path[512];
    char* t = vl_cmd(fixture_path("dotnet_cs_basic.exe", path, sizeof(path)), "decompile Peregrine.Fixture.Shape::OnChanged --il ssa", &ok);
    CHECKF(ok && has(t, "mcall.") && has(t, "fload"), "IL text: %s", t ? t : "");
    free(t);
}

namespace {

u8* cil_seed(u64* size) {
    char path[512];
    return mgfx_read(fixture_path("dotnet_il_opcodes.dll", path, sizeof(path)), size);
}

void cil_dc_run(const u8* data, u64 size) {
    Program p;
    char err[256];
    if (!program_open_buffer(&p, data, size, "fuzz.dll", err, sizeof(err))) return;
    Analysis a;
    if (analysis_run(&p, &a, nullptr)) {
        Decompiler d;
        if (decomp_init(&d, &a, nullptr)) {
            DecompOut out = {};
            for (u32 f = 0; f < a.func_count; ++f)
                if (a.funcs[f].isa == ISA_CIL) decomp_function(&d, f, DF_IL_LIFTED, &out);
            decomp_out_free(&out);
            decomp_free(&d);
        }
        analysis_free(&a);
    }
    program_close(&p);
}

}  // namespace

FUZZ_TARGET(s_fuzz_vl_cil, "CIL decompile", cil_seed, cil_dc_run);
