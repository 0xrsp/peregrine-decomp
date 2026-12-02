// Reversing the compiled fixtures: functions of our own fixture programs, found by name (metadata, PDB) or by the
// string literal they use, decompile / disassemble to text with the calls, literals and constants of their source
// (tools/aot/nao/Program.cs, tools/aot/graal/GvmHello.java, tests/fixtures/managed/dotnet/src/sdk/hello/Program.cs,
// tools/managed_fixtures_b/py/app, tools/managed_fixtures_b/java/pg/Hello.java). The expectations are written by hand
// from those sources; they name what any correct decompilation must show (a constant, a callee, a literal), not the
// exact text. Native code with runtime metadata (NativeAOT, GraalVM native-image, ReadyToRun) and bytecode members
// nested in wrappers (`--member a!b`: PyInstaller PYZ, py2exe, cx_Freeze, a jar in an exe, .NET single-file bundles).
#include "test.h"
#include "managed_fixtures.h"
#include "managed_fixtures_b.h"
#include "api/api.h"
#include <stdio.h>
#include <string.h>

namespace {

struct RvCase {
    const char* target;             // name / VA for the command, or "string:<text>": the function using that literal
    const char* cmd;                // "decompile" (default) or "disasm --func"
    const char* want[8];            // substrings of the output
};

bool rv_open(CmdCtx* ctx, const char* path, const char* member) {
    ctx_init(ctx, SRC_CLI);
    ctx->deterministic = true;
    ctx->load.member = member;
    char err[512];
    const bool ok = ctx_open(ctx, path, nullptr, false, err, sizeof(err));
    CHECKF(ok, "open %s%s%s: %s", path, member ? " --member " : "", member ? member : "", err);
    if (ok) ctx->db_path[0] = 0;
    return ok;
}

// Function (as "0x<va>") whose code references the string literal `text`.
bool rv_func_using(CmdCtx* ctx, const char* text, char* out, u32 cap) {
    const Analysis* a = ctx->an;
    char buf[512];
    for (u32 i = 0; i < a->string_count; ++i) {
        an_string_text(a, i, buf, sizeof(buf));
        if (strcmp(buf, text)) continue;
        u32 first;
        const u32 n = an_xrefs_to(a, a->strings[i].rva, &first);
        for (u32 k = 0; k < n; ++k) {
            const u32 f = an_func_containing(a, a->xrefs[first + k].from);
            if (f == NONE) continue;
            snprintf(out, cap, "0x%llX", (unsigned long long)(ctx->prog->img.base + a->funcs[f].start));
            return true;
        }
    }
    return false;
}

void rv_check(CmdCtx* ctx, const char* label, const RvCase* cases, u32 count) {
    for (u32 c = 0; c < count; ++c) {
        const RvCase& k = cases[c];
        char target[600], line[800];
        if (!strncmp(k.target, "string:", 7)) {
            if (!rv_func_using(ctx, k.target + 7, target, sizeof(target))) {
                CHECKF(false, "%s: no function uses the literal \"%s\"", label, k.target + 7);
                continue;
            }
        } else {
            snprintf(target, sizeof(target), "%s", k.target);
        }
        const char* cmd = k.cmd ? k.cmd : "decompile";
        if (!strncmp(cmd, "disasm", 6)) snprintf(line, sizeof(line), "disasm %s %s", target, cmd + 7);
        else snprintf(line, sizeof(line), "%s %s", cmd, target);
        CmdOut o;
        out_init(&o, false, 0);
        const bool ok = cmd_run_line(ctx, line, &o);
        vec_push(&o.buf, '\0');
        const char* text = ok && o.buf.data ? o.buf.data : "";
        bool all = ok;
        for (const char* w : k.want) {
            if (!w) break;
            const bool has = strstr(text, w) != nullptr;
            CHECKF(has, "%s: `%s` (%s) lacks \"%s\"%s", label, line, k.target, w, ok ? "" : o.err);
            all &= has;
        }
        if (!all) printf("  `%s` output:\n%.3000s\n", line, text);
        out_free(&o);
    }
}

void rv_fixture(const char* rel, const char* member, const RvCase* cases, u32 count) {
    char path[1100], label[300];
    if (!mfb_fixture_path(rel, path, sizeof(path))) return;
    snprintf(label, sizeof(label), "%s%s%s", rel, member ? "!" : "", member ? member : "");
    CmdCtx ctx;
    if (rv_open(&ctx, path, member)) rv_check(&ctx, label, cases, count);
    ctx_free(&ctx);
}

}  // namespace

// tools/aot/nao/Program.cs, .NET 8 / 9 / 10 NativeAOT, with and without stack-trace metadata. Main is not in the
// stack-trace map (reflection-visible methods are named through the reflection metadata instead): found by the
// literal it passes to Checksum.
TEST(test_reverse_nativeaot, "reverse: NativeAOT fixtures decompile to their source") {
    static const RvCase main_case[] = {
        { "string:peregrine-nativeaot-literal", nullptr,
          { "RhpNewFast(&PeregrineFixture.Circle::MethodTable)", "RhpNewFast(&PeregrineFixture.Rect::MethodTable)",
            "0x4000000000000000", "0x4008000000000000", "0x4010000000000000",      // 2.0, 3.0, 4.0
            "&aHelloFromNativeAOT", "(&aPeregrineNativeaotLitera)", "> 3" } },
    };
    static const RvCase named[] = {
        { "PeregrineFixture.Program::Checksum", nullptr, { "17", "* 31", "+ 12" } },      // h = h * 31 + c; chars at +12
        { "PeregrineFixture.Program::Fail", nullptr,
          { "RhpNewFast(&System.InvalidOperationException::MethodTable)", "System.InvalidOperationException::.ctor",
            "&aPeregrineFixtureFailure", "System.String::Concat", "RhpThrowEx" } },
        // 3.14159 * r * r (printed with 17 digits: 3.1415899999999999)
        { "PeregrineFixture.Circle::Area", nullptr, { "3.14158999", "double PeregrineFixture.Circle::Area" } },
        { "PeregrineFixture.Rect::Area", nullptr, { "double PeregrineFixture.Rect::Area", " * " } },
        { "PeregrineFixture.Rect::get_Name", nullptr, { "return &aRectangle;" } },
        { "PeregrineFixture.Shape::ToString", nullptr, { "&aWithArea", "System.String::Concat" } },
    };
    static const char* const versions[] = { "net8", "net9", "net10" };
    for (u32 i = 0; i < 6; ++i) {
        const bool st = (i & 1) == 0;
        {
            char rel[64];
            snprintf(rel, sizeof(rel), "aot/nao_%s_%s.exe", versions[i / 2], st ? "st" : "nost");
            char path[1100];
            if (!mfb_fixture_path(rel, path, sizeof(path))) continue;
            CmdCtx ctx;
            if (rv_open(&ctx, path, nullptr)) {
                rv_check(&ctx, rel, main_case, 1);
                if (st) rv_check(&ctx, rel, named, sizeof(named) / sizeof(named[0]));
            }
            ctx_free(&ctx);
        }
    }
}

// The decompile commands' interprocedural type cache belongs to one analysis: a program opened after another one
// (whose analysis lands at the same address with the same function count) decompiles as in a fresh process.
TEST(test_reverse_type_cache, "reverse: decompile type cache does not outlive its program") {
    char path[1100];
    if (!mfb_fixture_path("aot/nao_net10_st.exe", path, sizeof(path))) return;
    Vec<char> first[2] = {};
    for (u32 round = 0; round < 2; ++round) {
        CmdCtx ctx;
        if (rv_open(&ctx, path, nullptr)) {
            char target[64], line[128];
            if (rv_func_using(&ctx, "peregrine-nativeaot-literal", target, sizeof(target))) {
                // Main first, then its callees (they teach the cache their types).
                const char* const seq[] = { target, "PeregrineFixture.Program::Checksum", "PeregrineFixture.Circle::Area" };
                for (u32 k = 0; k < 3; ++k) {
                    snprintf(line, sizeof(line), "decompile %s", seq[k]);
                    CmdOut o;
                    out_init(&o, false, 0);
                    cmd_run_line(&ctx, line, &o);
                    vec_push(&o.buf, '\0');
                    for (u32 c = 0; !k && c < o.buf.count; ++c) vec_push(&first[round], o.buf.data[c]);
                    out_free(&o);
                }
            }
        }
        ctx_free(&ctx);
    }
    CHECKF(first[0].count > 100 && first[0].count == first[1].count && !memcmp(first[0].data, first[1].data, first[0].count),
           "Main decompiled differently after reopening:\n%s\n---\n%s", first[0].data ? first[0].data : "",
           first[1].data ? first[1].data : "");
    vec_free(&first[0]);
    vec_free(&first[1]);
}

// tools/aot/graal/GvmHello.java: 25 with -g (names from the PDB), 21 without (found by its literal).
TEST(test_reverse_graalvm, "reverse: GraalVM native-image fixtures decompile to their source") {
    char pdb[1100];
    mfb_fixture_find("graal/gvm25_g.pdb", pdb, sizeof(pdb));       // next to the inflated image
    static const RvCase g25[] = {
        // checksum("peregrine-graal-literal") is specialized: the loop unrolled over the 23 characters.
        { "GvmHello::checksum", nullptr, { "java_lang_String::charAt", "527", "* 31" } },
        { "GvmHello::main", nullptr,
          { "java_io_PrintStream::writeln", "GvmHello::checksum", "0x4000000000000000", "0x4008000000000000",
            "0x4010000000000000", "java_lang_Throwable::fillInStackTrace" } },
    };
    rv_fixture("graal/gvm25_g.exe", nullptr, g25, 2);
    static const RvCase g21[] = {
        { "string:Hello from GraalVM native-image", nullptr, { "0x4000000000000000", "0x4008000000000000", "0x4010000000000000" } },
    };
    rv_fixture("graal/gvm21_plain.exe", nullptr, g21, 1);
}

// tests/fixtures/managed/dotnet/src/sdk/hello: the crossgen2 x64 bodies of a ReadyToRun image (named from the
// metadata) and the IL of the same assembly inside the self-contained single-file bundles.
TEST(test_reverse_r2r_bundle, "reverse: ReadyToRun bodies and .NET bundle members decompile to their source") {
    char path[1100];
    CmdCtx ctx;
    if (rv_open(&ctx, mgfx_path("dotnet/sdk/r2r/hello.dll", path, sizeof(path)), nullptr)) {
        // The x64 body (pdata) of each method, not the IL body that carries the same name.
        const Analysis* a = ctx.an;
        char buf[512];
        RvCase cases[4] = {};
        char at[4][32] = {};
        static const char* const names[] = { "Peregrine.Hello.Program::Sum", "Peregrine.Hello.Program::Divide",
                                             "Peregrine.Hello.Greeter::Greet", "Peregrine.Hello.Program::Main" };
        for (u32 f = 0; f < a->func_count; ++f)
            for (u32 k = 0; k < 4; ++k)
                if ((a->funcs[f].flags & FN_PDATA) && !strcmp(an_func_name(a, f, buf, sizeof(buf)), names[k]))
                    snprintf(at[k], sizeof(at[k]), "0x%llX", (unsigned long long)(ctx.prog->img.base + a->funcs[f].start));
        CHECKF(at[0][0] && at[1][0] && at[2][0] && at[3][0], "r2r: native bodies of Sum / Divide / Greet / Main");
        cases[0] = { at[0], nullptr, { "__int64 Peregrine.Hello.Program::Sum(int n)", "< n", " * " } };
        cases[1] = { at[1], nullptr, { "int Peregrine.Hello.Program::Divide(int a, int b)", "return a / b;" } };
        // Calls through the import cells, named from their fixup signatures (cli_r2r.cpp).
        cases[2] = { at[2], nullptr, { "System.String::Concat)(", "this_ + 8" } };
        cases[3] = { at[3], nullptr,
                     { "(System.Collections.Generic.List`1<Peregrine.Hello.Person>::Add)(", "(Peregrine.Hello.Person::$NewObject)()",
                       "= 36;", "(Peregrine.Hello.Program::Sum)(", "(System.Console::WriteLine)(", "*(__int64 *)aPeregrineHelloFixture",
                       "Peregrine.Hello.Native::GetTickCount::$PInvokeTarget", "10 / " } };
        if (at[0][0] && at[1][0] && at[2][0] && at[3][0]) rv_check(&ctx, "r2r/hello.dll", cases, 4);
    }
    ctx_free(&ctx);
    static const RvCase il[] = {
        { "Peregrine.Hello.Program::Sum", nullptr, { "__int64 Peregrine.Hello.Program::Sum(int n)", "< n", " * " } },
        { "Peregrine.Hello.Greeter::Greet", nullptr, { "string.Concat(this._prefix, \", \", name, \"!\")" } },
        { "Peregrine.Hello.Program::Divide", nullptr, { "return a / b;" } },
    };
    rv_fixture("dotnet/sdk/sf-sc/hello.exe", "hello.dll", il, 3);
    rv_fixture("dotnet/sdk/sf-sc-compressed/hello.exe", "hello.dll", il, 3);
}

// tools/managed_fixtures_b/py/app (pgdemo/util.py, hello_app.py) and java/pg/Hello.java inside the wrappers.
TEST(test_reverse_wrapped_bytecode, "reverse: bytecode members nested in wrappers") {
    static const RvCase util[] = {
        // checksum(data): zlib.crc32(data) & 0xFFFFFFFF
        { "checksum", "disasm --func", { "(NULL + zlib)", "(crc32)", "LOAD_CONST 1 (4294967295)", "BINARY_OP 1 (&)" } },
        { "load_data", "disasm --func", { "('data.txt')", "('pgdemo')", "+ exists)", "+ dirname)", "(__file__)" } },
    };
    rv_fixture("pyinstaller/pyi6_onedir/pyi6_onedir.exe", "PYZ.pyz!pgdemo.util", util, 2);
    rv_fixture("pyinstaller/pyi6_onefile.exe", "PYZ.pyz!pgdemo.util", util, 2);
    // PyInstaller 5.13 / Python 3.10, AES-encrypted PYZ (the key from the archive's crypto-key module).
    static const RvCase util310[] = {
        { "checksum", "disasm --func", { "LOAD_GLOBAL 0 (zlib)", "LOAD_METHOD 1 (crc32)", "LOAD_CONST 1 (4294967295)", "BINARY_AND" } },
    };
    rv_fixture("pyinstaller/pyi513_onefile_key.exe", "PYZ-00.pyz!pgdemo.util", util310, 1);
    rv_fixture("pyoxidizer/pyox_app.exe", "pgdemo/util.pyc", util310, 1);       // PyOxidizer 0.24 / Python 3.10
    static const RvCase greet310[] = {
        { "greet", "disasm --func", { "('hello, %s (pgdemo %s)')", "(VERSION)", "BINARY_MODULO" } },
    };
    rv_fixture("pyinstaller/pyi513_onefile_key.exe", "PYZ-00.pyz!pgdemo", greet310, 1);
    static const RvCase app[] = {
        { "main", "disasm --func", { "(NULL + load_data)", "('peregrine')", "(NULL + checksum)", "(NULL + json)", "(dumps)",
                                     "(('indent',))" } },
    };
    rv_fixture("py2exe/py2exe_appended/py2exe_app.exe", "hello_app.pyc", app, 1);
    rv_fixture("pyinstaller/pyi6_onefile.exe", "hello_app", app, 1);
    rv_fixture("cx_freeze/cxfreeze_app/lib/library.zip", "__main__cxfreeze_app.pyc", app, 1);
    static const RvCase java[] = {
        // h = 0x811c9dc5; h ^= s.charAt(i); h *= 16777619 (FNV-1a)
        { "pg.Hello.checksum(java.lang.String)", nullptr, { "0x811C9DC5", "0x1000193", ".charAt(", ".length()" } },
        { "pg.Hello.main(java.lang.String[])", nullptr, { "\"/pg/data.txt\"", "Integer.toHexString(" } },
    };
    rv_fixture("jar_exe/launch4j_style_shifted.exe", "app.jar!pg/Hello.class", java, 2);
    rv_fixture("jar_exe/launch4j_style_absolute.exe", "app.jar!pg/Hello.class", java, 2);
}
