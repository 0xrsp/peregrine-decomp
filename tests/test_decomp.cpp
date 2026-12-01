// Decompiler checks: semantic expectations on tests/fixtures/decomp.c, every function of every fixture (and of the
// System32 / SysWOW64 ntdll + kernel32 when present) decompiles without a crash, timings per function.
#include "test.h"
#include "decomp/decomp.h"
#include "core/timer.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {
struct DcFile {
    Program p;
    Analysis a;
    MapFile map;
    bool ok, has_map;
};
}  // namespace

static bool dc_open(DcFile* d, const char* path, const char* map_path) {
    memset(d, 0, sizeof(*d));
    wchar_t w[1024];
    MultiByteToWideChar(CP_UTF8, 0, path, -1, w, 1024);
    char err[256];
    if (!program_open(&d->p, w, err, sizeof(err))) return false;
    if (!analysis_run(&d->p, &d->a, nullptr)) { program_close(&d->p); return false; }
    d->has_map = map_path && map_load(&d->map, map_path);
    d->ok = true;
    return true;
}

static void dc_close(DcFile* d) {
    if (!d->ok) return;
    if (d->has_map) map_free(&d->map);
    analysis_free(&d->a);
    program_close(&d->p);
}

static int crash_filter(EXCEPTION_POINTERS*) { return EXCEPTION_EXECUTE_HANDLER; }

// SEH wrapper (no C++ objects with destructors in this frame).
static bool dc_run(Decompiler* d, u32 func, u32 flags, DecompOut* out, bool* crashed) {
    *crashed = false;
    __try {
        return decomp_function(d, func, flags, out);
    } __except (crash_filter(GetExceptionInformation())) {
        *crashed = true;
        return false;
    }
}

// C text of the function named `name` (map lookup), or false.
static bool dc_text(DcFile* f, Decompiler* d, const char* name, DecompOut* out, Vec<char>* text) {
    const Rva rva = map_find(&f->map, name);
    const u32 fi = rva == RVA_NONE ? NONE : an_func_at(&f->a, rva);
    CHECKF(fi != NONE, "%s: %s not found", f->p.path, name);
    if (fi == NONE) return false;
    bool crashed;
    const bool ok = dc_run(d, fi, DF_IL_LIFTED | DF_IL_SSA | DF_IL_FINAL, out, &crashed);
    CHECKF(ok && !crashed, "%s: %s failed to decompile", f->p.path, name);
    if (!ok) return false;
    decomp_join(out, text);
    if (g_verbose) printf("---- %s\n%s", name, text->data);
    return true;
}

static bool has(const Vec<char>& t, const char* s) { return t.count && strstr(t.data, s) != nullptr; }

// Number of arguments in the first call `callee(...)` in the text (top-level commas + 1), -1 if not found.
static int call_args(const Vec<char>& t, const char* callee) {
    char pat[96];
    snprintf(pat, sizeof(pat), "%s(", callee);
    const char* p = t.count ? strstr(t.data, pat) : nullptr;
    if (!p) return -1;
    p += strlen(pat);
    int depth = 0, n = 0;
    bool any = false;
    for (; *p; ++p) {
        if (*p == '(') ++depth;
        else if (*p == ')') { if (!depth) break; --depth; }
        else if (*p == ',' && !depth) ++n;
        else if (*p != ' ') any = true;
    }
    return any ? n + 1 : 0;
}

static const char* const STACK_ARTIFACTS[] = { "rsp", "esp", "in_rbp", "in_ebp", "&stk", "__undefined" };

TEST(test_decomp_semantics, "decomp semantics") {
    static const char* const files[] = { "decomp_x64_o2", "decomp_x64_od", "decomp_x86_o2", "decomp_x86_od" };
    for (const char* base : files) {
        char exe[512], map[512], tmp[256];
        snprintf(tmp, sizeof(tmp), "%s.exe", base);
        fixture_path(tmp, exe, sizeof(exe));
        snprintf(tmp, sizeof(tmp), "%s.map", base);
        fixture_path(tmp, map, sizeof(map));
        DcFile f;
        if (!dc_open(&f, exe, map) || !f.has_map) {
            CHECKF(false, "cannot open %s", exe);
            dc_close(&f);
            continue;
        }
        const bool o2 = strstr(base, "o2") != nullptr;
        Decompiler d;
        CHECK(decomp_init(&d, &f.a, nullptr));
        DecompOut out = {};
        Vec<char> t = {};

        if (dc_text(&f, &d, "dc_div7", &out, &t)) {
            CHECKF(has(t, "/ 7"), "%s dc_div7: no '/ 7'", base);
            CHECKF(!has(t, "0x92492493") && !has(t, "2454267027"), "%s dc_div7: magic constant left", base);
            CHECKF(out.nparams == 3, "%s dc_div7: %u params", base, out.nparams);
            CHECKF(out.ret == RET_INT, "%s dc_div7: return kind %u", base, out.ret);
            for (u32 i = 0; i < 3; ++i) CHECKF(out.il[i].count > 0, "%s dc_div7: IL level %u empty", base, i);
        }
        if (dc_text(&f, &d, "dc_udiv10", &out, &t)) CHECKF(has(t, "/ 10") && has(t, "unsigned"), "%s dc_udiv10", base);
        if (dc_text(&f, &d, "dc_mod5", &out, &t)) CHECKF(has(t, "% 5"), "%s dc_mod5: no '%% 5'", base);
        if (dc_text(&f, &d, "dc_sdiv8", &out, &t)) CHECKF(has(t, "/ 8") || has(t, ">> 3"), "%s dc_sdiv8", base);
        if (dc_text(&f, &d, "dc_args5", &out, &t)) CHECKF(out.nparams == 5, "%s dc_args5: %u params", base, out.nparams);
        if (dc_text(&f, &d, "dc_args6", &out, &t)) CHECKF(out.nparams == 6, "%s dc_args6: %u params", base, out.nparams);
        if (dc_text(&f, &d, "dc_call5", &out, &t)) {
            const Rva callee = map_find(&f.map, "dc_args5");
            char nb[64];
            const u32 fi = an_func_at(&f.a, callee);
            const char* name = fi != NONE ? an_func_name(&f.a, fi, nb, sizeof(nb)) : "?";
            CHECKF(call_args(t, name) == 5, "%s dc_call5: %d args to %s", base, call_args(t, name), name);
            CHECKF(out.nparams == 1, "%s dc_call5: %u params", base, out.nparams);
        }
        if (dc_text(&f, &d, "dc_max", &out, &t) && o2) CHECKF(has(t, "max(") || has(t, "?"), "%s dc_max", base);
        if (dc_text(&f, &d, "dc_abs", &out, &t) && o2) CHECKF(has(t, "abs("), "%s dc_abs", base);
        if (dc_text(&f, &d, "dc_fma", &out, &t)) {
            CHECKF(has(t, "1.5") && has(t, "double"), "%s dc_fma: float constant / type", base);
            CHECKF(out.ret == RET_FLOAT || out.ret == RET_X87, "%s dc_fma: return kind %u", base, out.ret);
            CHECKF(out.nparams == 2, "%s dc_fma: %u params", base, out.nparams);
        }
        if (dc_text(&f, &d, "dc_sum", &out, &t)) {
            CHECKF(out.nparams == 2, "%s dc_sum: %u params", base, out.nparams);
            CHECKF(has(t, "do {") || has(t, "for (;;)") || has(t, "while ("), "%s dc_sum: no loop", base);
        }
        // struct recovery from [base + const] accesses
        if (dc_text(&f, &d, "dc_struct", &out, &t)) {
            CHECKF(has(t, "->field_0") && has(t, "->field_8") && has(t, "struct struct_1 *"), "%s dc_struct: no struct accesses", base);
            CHECKF(out.structs.count && strstr(out.structs.data, "struct struct_1 {"), "%s dc_struct: no struct proposal", base);
        }
        // structured shapes (M8): loops with break, switch bodies, no leftover case gotos
        if (dc_text(&f, &d, "dc_find", &out, &t)) {
            CHECKF(has(t, "break;") && (has(t, "while (") || has(t, "do {") || has(t, "for (;;)")), "%s dc_find: loop / break", base);
        }
        if (dc_text(&f, &d, "dc_while", &out, &t)) CHECKF(has(t, "while (") || has(t, "for (;;)"), "%s dc_while: no loop", base);
        // mixed && / || chains merge into one condition (clang /Od keeps the branches)
        if (dc_text(&f, &d, "dc_andor", &out, &t) && !o2)
            CHECKF(has(t, " && ") && has(t, " || ") && has(t, "else") && !has(t, "goto"), "%s dc_andor: not merged", base);
        if (dc_text(&f, &d, "dc_switch", &out, &t) && o2)
            CHECKF(has(t, "case 3:\n") && !has(t, "case 3: goto"), "%s dc_switch: case bodies not inline", base);
        if (dc_text(&f, &d, "dc_branch", &out, &t) && o2) CHECKF(has(t, "else") && !has(t, "goto"), "%s dc_branch: not structured", base);
        if (dc_text(&f, &d, "dc_buffer", &out, &t)) {
            CHECKF(!has(t, "__debugbreak") && !has(t, "__report"), "%s dc_buffer: cookie check left", base);
            CHECKF(has(t, "\"value %d\""), "%s dc_buffer: string literal", base);
        }
        if (dc_text(&f, &d, "dc_bigframe", &out, &t)) CHECKF(out.nparams == 1, "%s dc_bigframe: %u params", base, out.nparams);
        if (dc_text(&f, &d, "dc_rotl", &out, &t) && o2) CHECKF(has(t, "_rotl"), "%s dc_rotl", base);
        if (dc_text(&f, &d, "dc_switch", &out, &t) && o2) {
            // value-set analysis: 9 cases from the table behind `jmp` (x64: not resolved by the analysis itself)
            CHECKF(out.indirect.count == 1 && out.indirect.data[0].count == 9 && !out.indirect.data[0].is_call,
                   "%s dc_switch: %u indirect results", base, out.indirect.count);
            CHECKF(has(t, "switch ("), "%s dc_switch: no switch", base);
            for (u32 i = 0; i < out.indirect.count; ++i)
                for (u32 k = 0; k < out.indirect.data[i].count; ++k) {
                    const Rva to = out.targets.data[out.indirect.data[i].first + k];
                    CHECKF(an_func_containing(&f.a, to) == NONE || an_func_containing(&f.a, to) == an_func_containing(&f.a, map_find(&f.map, "dc_switch")),
                           "%s dc_switch: case target %X outside the function", base, to);
                }
        }
        // no stack pointer artifacts in any of the purpose-written functions
        static const char* const names[] = { "dc_div7", "dc_udiv10", "dc_mod5", "dc_sdiv8", "dc_urem16", "dc_args5", "dc_args6",
                                             "dc_call5", "dc_max", "dc_abs", "dc_fma", "dc_fdiv", "dc_ftoi", "dc_sum", "dc_buffer",
                                             "dc_bigframe", "dc_rotl", "dc_branch", "main" };
        for (const char* n : names) {
            if (!dc_text(&f, &d, n, &out, &t)) continue;
            for (const char* bad : STACK_ARTIFACTS) CHECKF(!has(t, bad), "%s %s: stack artifact '%s'", base, n, bad);
            CHECKF(!out.warn[0], "%s %s: warning %s", base, n, out.warn);
        }
        vec_free(&t);
        decomp_out_free(&out);
        decomp_free(&d);
        dc_close(&f);
    }
}

// C++ virtual calls through the vftable, C++ try / SEH __try regions from the EH metadata.
TEST(test_decomp_cpp_eh, "decomp c++ / eh") {
    struct Case { const char* file; const char* func; const char* want; };
    static const Case cases[] = {
        { "cpp_x64_o2", "?fx_total@@", "->__vftable[1](" },
        { "cpp_x64_o2", "?fx_catches@@", "try {" },
        { "cpp_x64_o2", "?fx_catches@@", "} catch (std::exception) {" },
        { "cpp_x64_o2", "?fx_catches@@", "(inlined;" },         // the catch funclet's body
        { "cpp_x64_o2", "?fx_catches@@", "puts(" },
        { "tls_seh_x64_o2", "fx_seh", "__try {" },
        { "tls_seh_x64_o2", "fx_seh", "} __except (" },
    };
    for (const Case& c : cases) {
        char exe[512], map[512], tmp[256];
        snprintf(tmp, sizeof(tmp), "%s.exe", c.file);
        fixture_path(tmp, exe, sizeof(exe));
        snprintf(tmp, sizeof(tmp), "%s.map", c.file);
        fixture_path(tmp, map, sizeof(map));
        DcFile f;
        if (!dc_open(&f, exe, map) || !f.has_map) { CHECKF(false, "cannot open %s", exe); dc_close(&f); continue; }
        Decompiler d;
        CHECK(decomp_init(&d, &f.a, nullptr));
        DecompOut out = {};
        Vec<char> t = {};
        if (dc_text(&f, &d, c.func, &out, &t)) CHECKF(has(t, c.want), "%s %s: no '%s'", c.file, c.func, c.want);
        vec_free(&t);
        decomp_out_free(&out);
        decomp_free(&d);
        dc_close(&f);
    }
}

// Interprocedural types: only strlen has a prototype; dc_len2 (which calls dc_len) gets `const char *` / `size_t`
// through the shared type cache.
namespace {
struct IptEnv {
    MapFile* map;
};
}  // namespace

static bool ipt_proto(void* user, Rva target, const char*, DecompProto* out) {
    const IptEnv* e = (const IptEnv*)user;
    const char* n = map_name_at(e->map, target);
    if (!n || (strcmp(n, "strlen") && strcmp(n, "_strlen"))) return false;
    out->nargs = 1;
    out->ret = RET_INT;
    snprintf(out->arg_type[0], sizeof(out->arg_type[0]), "const char *");
    snprintf(out->ret_type, sizeof(out->ret_type), "size_t");
    return true;
}

TEST(test_decomp_ipt, "decomp interprocedural types") {
    static const char* const files[] = { "decomp_x64_o2", "decomp_x86_o2" };
    for (const char* base : files) {
        char exe[512], map[512], tmp[256];
        snprintf(tmp, sizeof(tmp), "%s.exe", base);
        fixture_path(tmp, exe, sizeof(exe));
        snprintf(tmp, sizeof(tmp), "%s.map", base);
        fixture_path(tmp, map, sizeof(map));
        DcFile f;
        if (!dc_open(&f, exe, map) || !f.has_map) { CHECKF(false, "cannot open %s", exe); dc_close(&f); continue; }
        IptEnv env = { &f.map };
        DecompOptions opt = {};
        opt.proto = ipt_proto;
        opt.user = &env;
        opt.types = decomp_types_new(&f.a);
        Decompiler d;
        CHECK(decomp_init(&d, &f.a, &opt));
        DecompOut out = {};
        Vec<char> t = {};
        if (dc_text(&f, &d, "dc_len2", &out, &t))
            CHECKF(has(t, "const char *") && has(t, "size_t"), "%s dc_len2: types not propagated", base);
        vec_free(&t);
        decomp_out_free(&out);
        decomp_free(&d);
        decomp_types_free(opt.types);
        dc_close(&f);
    }
}

TEST(test_decomp_tokens, "decomp tokens") {
    char exe[512], map[512];
    fixture_path("decomp_x64_o2.exe", exe, sizeof(exe));
    fixture_path("decomp_x64_o2.map", map, sizeof(map));
    DcFile f;
    if (!dc_open(&f, exe, map) || !f.has_map) { CHECK(false); dc_close(&f); return; }
    Decompiler d;
    CHECK(decomp_init(&d, &f.a, nullptr));
    DecompOut out = {};
    Vec<char> t = {};
    if (dc_text(&f, &d, "dc_call5", &out, &t)) {
        const Rva callee = map_find(&f.map, "dc_args5");
        bool func_ref = false, param = false;
        for (u32 i = 0; i < out.toks.count; ++i) {
            const DcTok& k = out.toks.data[i];
            func_ref |= k.kind == DTK_FUNC && k.ref == callee;
            param |= k.kind == DTK_PARAM;
        }
        CHECK(func_ref);
        CHECK(param);
    }
    // the ABI table
    const CallConvDesc* w = abi_cc(ACC_WIN64);
    CHECK(w->int_arg_count == 4 && w->int_args[0] == AR_CX && w->stack_arg_offset == 0x28 && w->positional);
    const CallConvDesc* s = abi_cc(ACC_SYSV64);
    CHECK(s->int_arg_count == 6 && s->int_args[0] == AR_DI && !s->positional);
    CHECK(abi_cc(ACC_STDCALL)->callee_pops && !abi_cc(ACC_CDECL)->callee_pops && abi_cc(ACC_THISCALL)->int_args[0] == AR_CX);
    CHECK(abi_default_cc(ABI_SYSV32, ARCH_X86) == ACC_SYSV32 && abi_default_cc(ABI_NONE, ARCH_X64) == ACC_WIN64);
    vec_free(&t);
    decomp_out_free(&out);
    decomp_free(&d);
    dc_close(&f);
}

// Decompiles every function of a file; returns the number of failures. Prints average / worst timings.
static u32 decomp_all(const char* path, const char* label) {
    DcFile f;
    if (!dc_open(&f, path, nullptr)) return 0;
    Decompiler d;
    decomp_init(&d, &f.a, nullptr);
    DecompOut out = {};
    u32 failed = 0, big = 0;
    f64 total = 0, worst = 0, big_total = 0;
    u32 worst_insns = 0, insns = 0;
    for (u32 fi = 0; fi < f.a.func_count; ++fi) {
        bool crashed;
        const f64 t0 = timer_now();
        const bool ok = dc_run(&d, fi, 0, &out, &crashed);
        const f64 ms = (timer_now() - t0) * 1000.0;
        total += ms;
        insns += f.a.funcs[fi].insn_count;
        if (ms > worst) { worst = ms; worst_insns = f.a.funcs[fi].insn_count; }
        if (f.a.funcs[fi].insn_count >= 1000) { ++big; big_total += ms; }
        if (!ok || crashed || !out.toks.count) {
            ++failed;
            char nb[64];
            printf("  %s: %s failed%s\n", label, an_func_name(&f.a, fi, nb, sizeof(nb)), crashed ? " (crash)" : "");
        }
    }
    printf("  %-18s %5u funcs %8.1f ms  avg %.3f ms  %.2f us/insn  worst %.1f ms (%u insns)", label, f.a.func_count, total,
           f.a.func_count ? total / f.a.func_count : 0.0, insns ? total * 1000.0 / insns : 0.0, worst, worst_insns);
    if (big) printf("  >=1000 insns: %u, avg %.1f ms", big, big_total / big);
    printf("\n");
    decomp_out_free(&out);
    decomp_free(&d);
    dc_close(&f);
    return failed;
}

TEST(test_decomp_all_fixtures, "decomp all fixtures") {
    static const char* const files[] = { "basic_x64_o2.exe", "basic_x64_od.exe", "basic_x86_o2.exe", "basic_x86_od.exe",
                                         "tls_seh_x64_o2.exe", "tls_seh_x86_o2.exe", "cpp_x64_o2.exe", "cpp_x64_od.exe",
                                         "cpp_x86_o2.exe", "dll_x64_o2.dll", "dll_x86_o2.dll", "decomp_x64_o2.exe",
                                         "decomp_x64_od.exe", "decomp_x86_o2.exe", "decomp_x86_od.exe" };
    for (const char* file : files) {
        char path[512];
        fixture_path(file, path, sizeof(path));
        const u32 failed = decomp_all(path, file);
        CHECKF(!failed, "%s: %u functions failed", file, failed);
    }
}

TEST(test_decomp_system, "decomp system dlls") {
    static const char* const files[] = { "C:\\Windows\\System32\\ntdll.dll", "C:\\Windows\\System32\\kernel32.dll",
                                         "C:\\Windows\\SysWOW64\\ntdll.dll", "C:\\Windows\\SysWOW64\\kernel32.dll" };
    static const char* const labels[] = { "ntdll x64", "kernel32 x64", "ntdll x86", "kernel32 x86" };
    for (u32 i = 0; i < ARRAY_COUNT(files); ++i) {
        if (GetFileAttributesA(files[i]) == INVALID_FILE_ATTRIBUTES) continue;
        const u32 failed = decomp_all(files[i], labels[i]);
        CHECKF(!failed, "%s: %u functions failed", labels[i], failed);
    }
}
