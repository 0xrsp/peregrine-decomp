// .NET semantic fixtures (tests/fixtures/managed/sem/dotnet, tools/managed_fixtures/gen_sem_dotnet.ps1): every case of
// every build runs through the decompiler and the evaluator (tests/vl_eval.h) against the truth the real runtime wrote
// (fx = .NET Framework 4 x64, core = .NET 10 x64). Builds: in-box csc / vbc / ilasm, SDK Roslyn csc / vbc and fsc,
// optimized and debug codegen; plus the ReadyToRun image of one of them (x64 bodies named after their methods).
#include "vl_eval.h"
#include "managed_fixtures.h"
#include <stdio.h>
#include <string.h>

namespace {

struct SemBuild {
    const char* module;
    const char* truth;
};

const SemBuild SEM_BUILDS[] = {
    { "sem5_csc.dll", "sem5.fx" },        { "sem5_csc_d.dll", "sem5.fx" },     { "sem5_rs.dll", "sem5.core" },
    { "sem5_rs_d.dll", "sem5.core" },     { "sem13_rs.dll", "sem13.core" },    { "sem13_rs_d.dll", "sem13.core" },
    { "sem_vb_vbc.dll", "sem_vb.fx" },    { "sem_vb_rs.dll", "sem_vb.core" },  { "sem_vb_rs_d.dll", "sem_vb.core" },
    { "sem_fs.dll", "sem_fs.core" },      { "sem_fs_d.dll", "sem_fs.core" },   { "sem_il.dll", "sem_il.fx" },
};

void run_build(const SemBuild& b) {
    char mod[512], truth[512], rel[128];
    snprintf(rel, sizeof(rel), "sem/dotnet/%s", b.module);
    mgfx_path(rel, mod, sizeof(mod));
    snprintf(rel, sizeof(rel), "sem/dotnet/%s.truth.txt", b.truth);
    mgfx_path(rel, truth, sizeof(truth));
    const VeStats s = ve_run_truth(b.module, mod, truth);
    CHECKF(s.cases > 0 && s.pass == s.cases, "%s: %u / %u cases pass (%u wrong, %u unsupported, %u functions)", b.module, s.pass,
           s.cases, s.wrong, s.unsupported, s.funcs);
}

}  // namespace

TEST(test_sem_cil_cs5, "CIL semantics: C# 5 (in-box csc, Roslyn; optimized and debug) against the runtimes") {
    for (const SemBuild& b : SEM_BUILDS)
        if (!strncmp(b.module, "sem5_", 5)) run_build(b);
}

TEST(test_sem_cil_other, "CIL semantics: C# 13, VB, F#, ilasm against the runtimes") {
    for (const SemBuild& b : SEM_BUILDS)
        if (strncmp(b.module, "sem5_", 5)) run_build(b);
}

TEST(test_sem_cil_r2r, "CIL semantics: ReadyToRun image, x64 method bodies named") {
    char mod[512];
    VlLoaded l;
    if (!vl_load(&l, mgfx_path("sem/dotnet/sem5_r2r.dll", mod, sizeof(mod)), "sem5_r2r.dll")) { vl_unload(&l); return; }
    u32 native = 0, named = 0, cil = 0;
    for (u32 f = 0; f < l.a.func_count; ++f) {
        if (l.a.funcs[f].isa == ISA_CIL) { ++cil; continue; }
        if (!(l.a.funcs[f].flags & FN_PDATA)) continue;
        ++native;
        char buf[256];
        if (!strncmp(an_func_name(&l.a, f, buf, sizeof(buf)), "Peregrine.Sem.", 14)) ++named;
    }
    CHECKF(cil >= 250 && native >= 250 && named + 10 >= native, "r2r: %u CIL methods, %u x64 bodies, %u named", cil, native, named);
    vl_unload(&l);
}
