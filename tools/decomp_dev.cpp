// pg-decomp: decompiler developer tool.
//   pg-decomp <file> <va|name> [--il lifted|ssa|final|all] [--no-c] [--stats] [--repeat N]
//     --repeat N: decompile N times (warm caches after the first; --stats shows every run), for profiling
//   pg-decomp <file> --all [--filter S] [--slow N] [--print]   decompile every function, report timings / crashes
//   options for both: --decls top|scope, --inline none|auto|small, --fold <list>, --no-fold
#include "decomp/decomp.h"
#include "core/timer.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void print_text(const Vec<char>& v) {
    if (v.count) fwrite(v.data, 1, v.count, stdout);
}

static int crash_filter(EXCEPTION_POINTERS* e) {
    const u64 at = (u64)e->ExceptionRecord->ExceptionAddress - (u64)GetModuleHandleW(nullptr);
    fprintf(stderr, "exception %08lX at pg-decomp.exe+0x%llX\n", e->ExceptionRecord->ExceptionCode, (unsigned long long)at);
    return EXCEPTION_EXECUTE_HANDLER;
}

static bool run_one(Decompiler* d, u32 func, u32 flags, DecompOut* out) {
    __try {
        return decomp_function(d, func, flags, out);
    } __except (crash_filter(GetExceptionInformation())) {
        return false;
    }
}

int main(int argc, char** argv) {
    SetConsoleOutputCP(CP_UTF8);
    if (argc < 3) {
        fprintf(stderr, "usage: pg-decomp <file> <va|name> [--il lifted|ssa|final|all] [--no-c] [--stats]\n"
                        "       pg-decomp <file> --all [--filter S] [--slow N]\n");
        return 2;
    }
    x86_init();
    wchar_t wpath[1024];
    MultiByteToWideChar(CP_UTF8, 0, argv[1], -1, wpath, 1024);
    Program p;
    char err[256];
    if (!program_open(&p, wpath, err, sizeof(err))) { fprintf(stderr, "%s\n", err); return 1; }
    Analysis a;
    if (!analysis_run(&p, &a, nullptr)) { fprintf(stderr, "analysis failed\n"); return 1; }
    DecompOptions opt = {};
    for (int i = 2; i + 1 < argc; ++i) {
        bool ok = true;
        if (!strcmp(argv[i], "--decls")) ok = decomp_parse_decls(argv[++i], &opt.decls);
        else if (!strcmp(argv[i], "--inline")) ok = decomp_parse_inline(argv[++i], &opt.inline_mode);
        else if (!strcmp(argv[i], "--fold")) {
            u32 on;
            ok = decomp_parse_fold(argv[++i], &on);
            opt.fold_off = DFO_ALL & ~on;
        }
        if (!ok) { fprintf(stderr, "bad option value %s\n", argv[i]); return 2; }
    }
    for (int i = 2; i < argc; ++i)
        if (!strcmp(argv[i], "--no-fold")) opt.fold_off = DFO_ALL;
    Decompiler d;
    if (!decomp_init(&d, &a, &opt)) { fprintf(stderr, "decompiler init failed\n"); return 1; }
    DecompOut out = {};
    u32 flags = 0;
    bool all = false, stats = false;
    const char* filter = nullptr;
    f64 slow_ms = 50.0;
    u32 repeat = 1;
    for (int i = 2; i < argc; ++i) {
        if (!strcmp(argv[i], "--all")) all = true;
        else if (!strcmp(argv[i], "--repeat") && i + 1 < argc) repeat = (u32)atoi(argv[++i]);
        else if (!strcmp(argv[i], "--stats")) stats = true;
        else if (!strcmp(argv[i], "--no-c")) flags |= DF_NO_C;
        else if (!strcmp(argv[i], "--filter") && i + 1 < argc) filter = argv[++i];
        else if (!strcmp(argv[i], "--slow") && i + 1 < argc) slow_ms = atof(argv[++i]);
        else if (!strcmp(argv[i], "--il") && i + 1 < argc) {
            const char* l = argv[++i];
            if (!strcmp(l, "lifted")) flags |= DF_IL_LIFTED;
            else if (!strcmp(l, "ssa")) flags |= DF_IL_SSA;
            else if (!strcmp(l, "final")) flags |= DF_IL_FINAL;
            else flags |= DF_IL_LIFTED | DF_IL_SSA | DF_IL_FINAL;
        }
    }
    if (all) {
        setvbuf(stdout, nullptr, _IONBF, 0);
        bool trace = false, print = false;
        for (int i = 2; i < argc; ++i) {
            trace |= !strcmp(argv[i], "--trace");
            print |= !strcmp(argv[i], "--print");
        }
        u32 n = 0, failed = 0, warned = 0, insns = 0, big = 0;
        f64 total = 0, worst = 0, big_ms = 0;
        u32 worst_f = NONE;
        char nb[128];
        for (u32 fi = 0; fi < a.func_count; ++fi) {
            const char* name = an_func_name(&a, fi, nb, sizeof(nb));
            if (filter && !strstr(name, filter)) continue;
            if (trace) printf("%s (%u insns)\n", name, a.funcs[fi].insn_count);
            const f64 t = timer_now();
            const bool ok = run_one(&d, fi, flags | DF_NO_C * 0, &out);
            const f64 ms = (timer_now() - t) * 1000.0;
            ++n;
            insns += a.funcs[fi].insn_count;
            total += ms;
            if (!ok) { ++failed; printf("FAILED %s\n", name); continue; }
            if (print) {
                Vec<char> text = {};
                decomp_join(&out, &text);
                printf("//// %s\n", name);
                print_text(text);
                vec_free(&text);
            }
            if (out.warn[0]) ++warned;
            if (ms > worst) { worst = ms; worst_f = fi; }
            if (a.funcs[fi].insn_count >= 1000) { ++big; big_ms += ms; }
            if (ms > slow_ms) printf("slow: %s %.2f ms (%u insns)\n", name, ms, a.funcs[fi].insn_count);
        }
        printf("%u functions, %u failed, %u with warnings, %.1f ms total, %.3f ms avg, %.2f us/insn\n", n, failed, warned,
               total, n ? total / n : 0.0, insns ? total * 1000.0 / insns : 0.0);
        if (worst_f != NONE) printf("slowest: %s %.2f ms (%u insns)\n", an_func_name(&a, worst_f, nb, sizeof(nb)), worst, a.funcs[worst_f].insn_count);
        if (big) printf(">= 1000 insns: %u functions, %.1f ms avg\n", big, big_ms / big);
        return failed ? 1 : 0;
    }
    const Rva rva = an_resolve(&a, argv[2]);
    const u32 fi = rva == RVA_NONE ? NONE : an_func_containing(&a, rva);
    if (fi == NONE) { fprintf(stderr, "no function at %s\n", argv[2]); return 1; }
    for (u32 r = 1; r < repeat; ++r) {
        if (!run_one(&d, fi, flags, &out)) { fprintf(stderr, "decompilation failed\n"); return 1; }
        if (stats)
            printf("// run %u: lift %.2f ssa %.2f opt %.2f emit %.2f total %.2f ms\n", r, out.stats.ms_lift, out.stats.ms_ssa,
                   out.stats.ms_opt, out.stats.ms_emit, out.stats.ms_total);
    }
    if (!run_one(&d, fi, flags, &out)) { fprintf(stderr, "decompilation failed\n"); return 1; }
    static const char* const lv[3] = { "lifted", "ssa", "final" };
    for (u32 i = 0; i < 3; ++i)
        if (out.il[i].count) {
            printf("---- IL %s ----\n", lv[i]);
            print_text(out.il[i]);
        }
    if (!(flags & DF_NO_C)) {
        Vec<char> text = {};
        decomp_join(&out, &text);
        print_text(text);
        vec_free(&text);
    }
    if (out.warn[0]) printf("// warnings: %s\n", out.warn);
    if (stats)
        printf("// %u insns, %u blocks, %u ops, %u values, %u vars, relifts %u: lift %.2f ssa %.2f opt %.2f emit %.2f total %.2f ms\n",
               out.stats.insns, out.stats.blocks, out.stats.ops, out.stats.values, out.stats.vars, out.stats.relifts,
               out.stats.ms_lift, out.stats.ms_ssa, out.stats.ms_opt, out.stats.ms_emit, out.stats.ms_total);
    for (u32 i = 0; i < out.indirect.count; ++i) {
        const DecompIndirect& r = out.indirect.data[i];
        printf("// indirect %s at %llX:", r.is_call ? "call" : "jump", (unsigned long long)(p.img.base + r.site));
        for (u32 k = 0; k < r.count; ++k) printf(" %llX", (unsigned long long)(p.img.base + out.targets.data[r.first + k]));
        printf("\n");
    }
    decomp_out_free(&out);
    decomp_free(&d);
    analysis_free(&a);
    program_close(&p);
    return 0;
}
