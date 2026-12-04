// ARM64 & ARM32 / Thumb-2 / Interworking / PE+PDB / Mach-O decompilation verification tests (Wave 4C / Phase B.4):
//   - Every function of every ARM fixture decompiles with zero crashes and non-empty C output
//   - Semantic C verification for arithmetic, loops, dense switches (jump tables / TBB / LDR), structs,
//     scalar floating-point, recursion, indirect dispatch, globals, strings, and cross-mode BLX interworking
//   - DWARF parameter / local variable name recovery on ARM64 (`arm64_dwarf.elf`)
#include "test.h"
#include "decomp/decomp.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>

namespace {

struct ArmDcFx {
    const char* file;
    Program p;
    Analysis a;
    Decompiler d;
    bool ok;
};

int arm_dc_crash_filter(EXCEPTION_POINTERS*) { return EXCEPTION_EXECUTE_HANDLER; }

// SEH wrapper (no C++ objects with destructors in this frame).
bool arm_dc_run(Decompiler* d, u32 func, u32 flags, DecompOut* out, bool* crashed) {
    *crashed = false;
    __try {
        return decomp_function(d, func, flags, out);
    } __except (arm_dc_crash_filter(GetExceptionInformation())) {
        *crashed = true;
        return false;
    }
}

bool arm_dc_open(ArmDcFx* fx, const char* rel, bool load_debug = false) {
    memset(fx, 0, sizeof(*fx));
    fx->file = rel;
    char path[1024];
    wchar_t wpath[1024];
    wide_from_utf8(wpath, 1024, fixture_path(rel, path, sizeof(path)));
    LoadOptions o = {};
    o.no_debug_info = !load_debug;
    char err[256] = "";
    if (!program_open(&fx->p, wpath, err, sizeof(err), &o)) {
        CHECKF(false, "%s: program_open failed: %s", rel, err);
        return false;
    }
    if (!analysis_run(&fx->p, &fx->a, nullptr)) {
        CHECKF(false, "%s: analysis_run failed", rel);
        program_close(&fx->p);
        return false;
    }
    if (!decomp_init(&fx->d, &fx->a, nullptr)) {
        CHECKF(false, "%s: decomp_init failed", rel);
        analysis_free(&fx->a);
        program_close(&fx->p);
        return false;
    }
    fx->ok = true;
    return true;
}

void arm_dc_close(ArmDcFx* fx) {
    if (!fx->ok) return;
    decomp_free(&fx->d);
    analysis_free(&fx->a);
    program_close(&fx->p);
    memset(fx, 0, sizeof(*fx));
}

u32 arm_dc_find_func(const ArmDcFx* fx, const char* name) {
    if (const Symbol* s = program_symbol_named(&fx->p, name)) {
        const u32 fi = an_func_at(&fx->a, s->rva);
        if (fi != NONE) return fi;
    }
    char alt[256];
    snprintf(alt, sizeof(alt), "_%s", name);
    if (const Symbol* s = program_symbol_named(&fx->p, alt)) {
        const u32 fi = an_func_at(&fx->a, s->rva);
        if (fi != NONE) return fi;
    }
    for (u32 i = 0; i < fx->a.func_count; ++i) {
        const char* fn = fx->a.funcs[i].name;
        if (fn && (!strcmp(fn, name) || !strcmp(fn, alt))) return i;
    }
    return NONE;
}

bool arm_dc_func(ArmDcFx* fx, const char* name, DecompOut* out, Vec<char>* text) {
    const u32 fi = arm_dc_find_func(fx, name);
    CHECKF(fi != NONE, "%s: function '%s' not found", fx->file, name);
    if (fi == NONE) return false;
    bool crashed = false;
    const bool ok = arm_dc_run(&fx->d, fi, DF_IL_LIFTED | DF_IL_SSA | DF_IL_FINAL, out, &crashed);
    CHECKF(ok && !crashed, "%s: '%s' failed to decompile (crashed=%d)", fx->file, name, (int)crashed);
    if (!ok || crashed) return false;
    decomp_join(out, text);
    CHECKF(text->count > 0, "%s: '%s' produced empty C", fx->file, name);
    if (g_verbose) printf("---- %s : %s\n%s", fx->file, name, text->count ? text->data : "");
    return text->count > 0;
}

bool dc_has(const Vec<char>& t, const char* sub) {
    return t.count && sub && strstr(t.data, sub) != nullptr;
}

bool dc_has_loop(const Vec<char>& t) {
    return dc_has(t, "for (") || dc_has(t, "while (") || dc_has(t, "do {");
}

void decompile_all_funcs(ArmDcFx* fx) {
    CHECKF(fx->a.func_count > 0, "%s: 0 functions discovered", fx->file);
    DecompOut out = {};
    Vec<char> text = {};
    u32 ok_count = 0, crash_count = 0, empty_count = 0;
    for (u32 i = 0; i < fx->a.func_count; ++i) {
        bool crashed = false;
        const bool ok = arm_dc_run(&fx->d, i, 0, &out, &crashed);
        if (crashed) { ++crash_count; continue; }
        if (!ok) continue;
        decomp_join(&out, &text);
        if (text.count == 0) ++empty_count;
        else ++ok_count;
    }
    CHECKF(crash_count == 0, "%s: %u/%u functions crashed during decompilation", fx->file, crash_count, fx->a.func_count);
    CHECKF(empty_count == 0, "%s: %u/%u functions produced empty C", fx->file, empty_count, fx->a.func_count);
    CHECKF(ok_count == fx->a.func_count, "%s: only %u/%u functions decompiled cleanly", fx->file, ok_count, fx->a.func_count);
    vec_free(&text);
    decomp_out_free(&out);
}

// Verifies the core `arm_basic.c` function suite on any ARM64 / ARM32 / Thumb-2 / PE / Mach-O fixture.
void check_arm_basic_suite(ArmDcFx* fx, bool full_checks) {
    DecompOut out = {};
    Vec<char> t = {};

    if (arm_dc_func(fx, "arm_leaf_add", &out, &t)) {
        CHECKF(dc_has(t, "+"), "%s arm_leaf_add: missing '+'\n%s", fx->file, t.data);
        CHECKF(dc_has(t, "g_arm_counter"), "%s arm_leaf_add: missing g_arm_counter\n%s", fx->file, t.data);
        CHECKF(dc_has(t, "return"), "%s arm_leaf_add: missing return\n%s", fx->file, t.data);
    }

    if (arm_dc_func(fx, "arm_loop_sum", &out, &t)) {
        CHECKF(dc_has_loop(t), "%s arm_loop_sum: missing loop\n%s", fx->file, t.data);
    }

    if (arm_dc_func(fx, "arm_switch_dense", &out, &t)) {
        CHECKF(dc_has(t, "switch ("), "%s arm_switch_dense: missing 'switch ('\n%s", fx->file, t.data);
        CHECKF(dc_has(t, "case "), "%s arm_switch_dense: missing 'case '\n%s", fx->file, t.data);
    }

    if (arm_dc_func(fx, "arm_fp_mix", &out, &t)) {
        CHECKF(dc_has(t, "double") || dc_has(t, "float"), "%s arm_fp_mix: missing FP type\n%s", fx->file, t.data);
        CHECKF((dc_has(t, "*") || dc_has(t, "fma(")) && (dc_has(t, "+") || dc_has(t, "-")),
               "%s arm_fp_mix: missing FP arithmetic\n%s", fx->file, t.data);
    }

    if (full_checks) {
        if (arm_dc_func(fx, "arm_arith", &out, &t)) {
            CHECKF(dc_has(t, "^"), "%s arm_arith: missing '^'\n%s", fx->file, t.data);
            CHECKF(dc_has(t, "*") || dc_has(t, "<<"), "%s arm_arith: missing '*' / '<<'\n%s", fx->file, t.data);
            CHECKF(dc_has(t, "return"), "%s arm_arith: missing return\n%s", fx->file, t.data);
        }

        if (arm_dc_func(fx, "arm_strlen", &out, &t)) {
            CHECKF(dc_has_loop(t), "%s arm_strlen: missing loop\n%s", fx->file, t.data);
        }

        if (arm_dc_func(fx, "arm_recursive", &out, &t)) {
            CHECKF(dc_has(t, "arm_recursive("), "%s arm_recursive: missing recursive call\n%s", fx->file, t.data);
        }

        if (arm_dc_func(fx, "arm_struct_eval", &out, &t)) {
            CHECKF(dc_has(t, "double") || dc_has(t, "float"), "%s arm_struct_eval: missing FP type\n%s", fx->file, t.data);
            CHECKF(dc_has(t, "*") && dc_has(t, "+"), "%s arm_struct_eval: missing arithmetic\n%s", fx->file, t.data);
        }

        if (arm_dc_func(fx, "arm_indirect_dispatch", &out, &t)) {
            CHECKF(dc_has(t, "g_arm_ops"), "%s arm_indirect_dispatch: missing g_arm_ops\n%s", fx->file, t.data);
        }

        if (arm_dc_func(fx, "arm_frame_heavy", &out, &t)) {
            CHECKF(dc_has(t, "arm_loop_sum("), "%s arm_frame_heavy: missing arm_loop_sum(\n%s", fx->file, t.data);
            CHECKF(dc_has(t, "arm_switch_dense("), "%s arm_frame_heavy: missing arm_switch_dense(\n%s", fx->file, t.data);
            CHECKF(dc_has(t, "arm_fp_mix("), "%s arm_frame_heavy: missing arm_fp_mix(\n%s", fx->file, t.data);
            CHECKF(dc_has(t, "peregrine arm fixture"), "%s arm_frame_heavy: missing banner string\n%s", fx->file, t.data);
        }
    }

    vec_free(&t);
    decomp_out_free(&out);
}

}  // namespace

// ---- 1. ARM64 ELF decompilation (static, PIE, DWARF, dynamic) ------------------------------------------

TEST(test_arm64_elf_decomp, "ARM64 ELF decompilation (static, PIE, DWARF, dyn)") {
    // Static ARM64 ELF: decompile every function + full semantic verification.
    {
        ArmDcFx fx;
        if (arm_dc_open(&fx, "arm/arm64_static.elf", false)) {
            decompile_all_funcs(&fx);
            check_arm_basic_suite(&fx, true);
            arm_dc_close(&fx);
        }
    }

    // PIE ARM64 ELF: decompile every function + full semantic verification.
    {
        ArmDcFx fx;
        if (arm_dc_open(&fx, "arm/arm64_pie.elf", false)) {
            decompile_all_funcs(&fx);
            check_arm_basic_suite(&fx, true);
            arm_dc_close(&fx);
        }
    }

    // DWARF ARM64 ELF: decompile every function + verify DWARF parameter/local names recovered in C.
    {
        ArmDcFx fx;
        if (arm_dc_open(&fx, "arm/arm64_dwarf.elf", true)) {
            decompile_all_funcs(&fx);
            DecompOut out = {};
            Vec<char> t = {};
            if (arm_dc_func(&fx, "arm_leaf_add", &out, &t)) {
                CHECKF(dc_has(t, " a") || dc_has(t, "(a"), "arm64_dwarf arm_leaf_add: missing DWARF param 'a'\n%s", t.data);
                CHECKF(dc_has(t, " b"), "arm64_dwarf arm_leaf_add: missing DWARF param 'b'\n%s", t.data);
            }
            if (arm_dc_func(&fx, "arm_loop_sum", &out, &t)) {
                CHECKF(dc_has(t, "arr") || dc_has(t, " n") || dc_has(t, "acc"),
                       "arm64_dwarf arm_loop_sum: missing DWARF variable names\n%s", t.data);
            }
            if (arm_dc_func(&fx, "arm_struct_eval", &out, &t)) {
                CHECKF(dc_has(t, " p") || dc_has(t, "*p"),
                       "arm64_dwarf arm_struct_eval: missing DWARF param 'p'\n%s", t.data);
            }
            vec_free(&t);
            decomp_out_free(&out);
            arm_dc_close(&fx);
        }
    }

    // Dynamic ARM64 ELF (PLT/GOT): decompile every function cleanly.
    {
        ArmDcFx fx;
        if (arm_dc_open(&fx, "arm/arm64_dyn.elf", false)) {
            decompile_all_funcs(&fx);
            arm_dc_close(&fx);
        }
    }
}

// ---- 2. ARM64 PE + PDB and ARM64 Mach-O decompilation --------------------------------------------------

TEST(test_arm64_pe_macho_decomp, "ARM64 PE+PDB and ARM64 Mach-O decompilation") {
    // ARM64 PE + PDB
    {
        ArmDcFx fx;
        if (arm_dc_open(&fx, "arm/arm64_pe.exe", true)) {
            decompile_all_funcs(&fx);
            check_arm_basic_suite(&fx, false);
            arm_dc_close(&fx);
        }
    }

    // ARM64 Mach-O
    {
        ArmDcFx fx;
        if (arm_dc_open(&fx, "arm/arm64_macho", false)) {
            decompile_all_funcs(&fx);
            check_arm_basic_suite(&fx, false);
            arm_dc_close(&fx);
        }
    }
}

// ---- 3. ARM32, Thumb-2, Interworking ELF, and ARMNT PE + PDB decompilation -----------------------------

TEST(test_arm32_thumb_decomp, "ARM32, Thumb-2, Interworking ELF, and ARMNT PE decompilation") {
    // Pure ARM32 ELF (`-marm`)
    {
        ArmDcFx fx;
        if (arm_dc_open(&fx, "arm/arm32_arm.elf", false)) {
            decompile_all_funcs(&fx);
            check_arm_basic_suite(&fx, true);
            arm_dc_close(&fx);
        }
    }

    // Pure Thumb-2 ELF (`-mthumb`, TBB switches, IT blocks)
    {
        ArmDcFx fx;
        if (arm_dc_open(&fx, "arm/arm32_thumb.elf", false)) {
            decompile_all_funcs(&fx);
            check_arm_basic_suite(&fx, true);
            arm_dc_close(&fx);
        }
    }

    // Mixed ARM32 + Thumb-2 interworking ELF (`BLX` cross-mode calls)
    {
        ArmDcFx fx;
        if (arm_dc_open(&fx, "arm/arm32_interwork.elf", false)) {
            decompile_all_funcs(&fx);
            DecompOut out = {};
            Vec<char> t = {};
            if (arm_dc_func(&fx, "iw_thumb_leaf", &out, &t)) {
                CHECKF(dc_has(t, "g_iw_val") && dc_has(t, "+"),
                       "arm32_interwork iw_thumb_leaf: missing g_iw_val / '+'\n%s", t.data);
            }
            if (arm_dc_func(&fx, "iw_thumb_switch", &out, &t)) {
                CHECKF(dc_has(t, "switch (") && dc_has(t, "case "),
                       "arm32_interwork iw_thumb_switch: missing switch/case\n%s", t.data);
            }
            if (arm_dc_func(&fx, "iw_arm_helper", &out, &t)) {
                CHECKF(dc_has(t, "iw_thumb_leaf("),
                       "arm32_interwork iw_arm_helper: missing BLX call to iw_thumb_leaf\n%s", t.data);
                CHECKF(dc_has(t, "iw_thumb_switch("),
                       "arm32_interwork iw_arm_helper: missing BLX call to iw_thumb_switch\n%s", t.data);
            }
            if (arm_dc_func(&fx, "iw_thumb_caller", &out, &t)) {
                CHECKF(dc_has(t, "iw_arm_helper("),
                       "arm32_interwork iw_thumb_caller: missing BLX call to iw_arm_helper\n%s", t.data);
                CHECKF(dc_has(t, "0x12345678") || dc_has(t, "305419896"),
                       "arm32_interwork iw_thumb_caller: missing 0x12345678 constant\n%s", t.data);
            }
            vec_free(&t);
            decomp_out_free(&out);
            arm_dc_close(&fx);
        }
    }

    // Windows ARMNT PE + PDB (`thumbv7a-pc-windows-msvc`)
    {
        ArmDcFx fx;
        if (arm_dc_open(&fx, "arm/armnt_pe.exe", true)) {
            decompile_all_funcs(&fx);
            check_arm_basic_suite(&fx, false);
            arm_dc_close(&fx);
        }
    }
}
