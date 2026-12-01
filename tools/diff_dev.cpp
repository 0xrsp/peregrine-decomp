// pg-diff: development tool for the diff area (until `diff` lands in the command table).
//   pg-diff a.exe b.exe                  summary, timings, changed / unmatched functions
//   pg-diff a.exe b.exe --func <va|name> side-by-side instruction diff of a function of A and its match
//   pg-diff a.exe b.exe --all            also list every match
//   --no-names: match without export / symbol names (the export truth line then measures accuracy); --quiet: no lists
#include "diff/diff.h"
#include "core/file.h"
#include "core/timer.h"
#include <stdio.h>
#include <string.h>

static bool open_analyse(Program* p, Analysis* a, const char* path) {
    wchar_t w[1024];
    char err[256];
    wide_from_utf8(w, 1024, path);
    if (!program_open(p, w, err, sizeof(err))) { fprintf(stderr, "%s: %s\n", path, err); return false; }
    if (!analysis_run(p, a, nullptr)) { fprintf(stderr, "%s: analysis failed\n", path); return false; }
    return true;
}

static void print_func_diff(const DiffResult* r, u32 fa) {
    const u32 fb = diff_partner_of_a(r, fa);
    char na[256], nb[256];
    printf("%s", an_func_name(r->a, fa, na, sizeof(na)));
    if (fb == NONE) { printf(": unmatched\n"); return; }
    const DiffMatch& m = r->matches.data[r->a_to_b[fa]];
    printf(" -> %s  round %s  score %.3f  %s\n", an_func_name(r->b, fb, nb, sizeof(nb)), match_round_name(m.round), m.score,
           m.identical ? "identical" : "changed");
    FuncDiff d;
    if (!func_diff(&d, r->a, fa, r->b, fb)) return;
    u32 last_block = NONE;
    for (u32 i = 0; i < d.lines.count; ++i) {
        const LineDiff& l = d.lines.data[i];
        if (l.block_match != last_block) {
            const BlockMatch& bm = d.blocks.data[l.block_match];
            printf("  -- block %s / %s  %.2f\n", bm.a == NONE ? "-" : "A", bm.b == NONE ? "-" : "B", bm.score);
            last_block = l.block_match;
        }
        char ta[160] = "", tb[160] = "";
        if (l.a != RVA_NONE) an_format_insn(r->a, l.a, ta, sizeof(ta));
        if (l.b != RVA_NONE) an_format_insn(r->b, l.b, tb, sizeof(tb));
        const char mark = l.kind == LINE_SAME ? ' ' : l.kind == LINE_CHANGED ? '~' : l.kind == LINE_REMOVED ? '-' : '+';
        printf("  %c %08X %-48s | %08X %s\n", mark, l.a == RVA_NONE ? 0 : l.a, ta, l.b == RVA_NONE ? 0 : l.b, tb);
    }
    printf("  same %u changed %u removed %u added %u\n", d.same, d.changed, d.removed, d.added);
    func_diff_free(&d);
}

// Exported functions present in both by name are the ground truth for real binaries (run with --no-names).
static void export_truth(const DiffResult* r) {
    const Image* ia = &r->a->prog->img;
    const Image* ib = &r->b->prog->img;
    u32 truth = 0, correct = 0, wrong = 0, unmatched = 0;
    for (u32 i = 0; i < ia->export_count; ++i) {
        const Export& ea = ia->exports[i];
        if (!ea.name || ea.rva == RVA_NONE) continue;
        const u32 fa = an_func_at(r->a, ea.rva);
        if (fa == NONE) continue;
        u32 fb = NONE;
        for (u32 k = 0; k < ib->export_count && fb == NONE; ++k)
            if (ib->exports[k].name && ib->exports[k].rva != RVA_NONE && !strcmp(ib->exports[k].name, ea.name))
                fb = an_func_at(r->b, ib->exports[k].rva);
        if (fb == NONE) continue;
        ++truth;
        const u32 p = diff_partner_of_a(r, fa);
        if (p == fb) ++correct;
        else if (p == NONE) { if (unmatched++ < 8) printf("  unmatched export %s (%u insns)\n", ea.name, r->a->funcs[fa].insn_count); }
        else if (wrong++ < 8) {
            char nb[256];
            const DiffMatch& m = r->matches.data[r->a_to_b[fa]];
            printf("  wrong export %s -> %s (%s %.2f, %u insns)\n", ea.name, an_func_name(r->b, p, nb, sizeof(nb)),
                   match_round_name(m.round), m.score, r->a->funcs[fa].insn_count);
        }
    }
    printf("export truth: %u exported functions in both, correct %u (%.1f%%), wrong %u, unmatched %u\n", truth, correct,
           truth ? 100.0 * correct / truth : 0.0, wrong, unmatched);
}

int main(int argc, char** argv) {
    if (argc < 3) { fprintf(stderr, "usage: pg-diff a.exe b.exe [--func va|name] [--all]\n"); return 2; }
    x86_init();
    static Program pa, pb;
    static Analysis aa, ab;
    const f64 t0 = timer_now();
    if (!open_analyse(&pa, &aa, argv[1]) || !open_analyse(&pb, &ab, argv[2])) return 1;
    const f64 t1 = timer_now();
    DiffOptions opt = {};
    for (int i = 3; i < argc; ++i) opt.ignore_names |= !strcmp(argv[i], "--no-names");
    DiffResult r;
    if (!diff_run(&r, &aa, &ab, &opt)) { fprintf(stderr, "diff failed\n"); return 1; }
    printf("A %u functions, B %u functions; load + analysis %.1f ms, features %.1f ms, matching %.1f ms\n", aa.func_count,
           ab.func_count, (t1 - t0) * 1000.0, r.ms_features, r.ms_match);
    printf("matched %u (changed %u), unmatched A %u, unmatched B %u\nrounds:", r.matches.count, r.changed, r.unmatched_a.count,
           r.unmatched_b.count);
    for (u32 i = 0; i < MR_COUNT; ++i) if (r.per_round[i]) printf(" %s %u", match_round_name((u8)i), r.per_round[i]);
    printf("\n");
    export_truth(&r);
    bool all = false, quiet = false;
    const char* func = nullptr;
    for (int i = 3; i < argc; ++i) {
        if (!strcmp(argv[i], "--all")) all = true;
        else if (!strcmp(argv[i], "--quiet")) quiet = true;
        else if (!strcmp(argv[i], "--func") && i + 1 < argc) func = argv[++i];
    }
    char na[256], nb[256];
    if (func) {
        const Rva rva = an_resolve(&aa, func);
        const u32 fa = rva == RVA_NONE ? NONE : an_func_containing(&aa, rva);
        if (fa == NONE) fprintf(stderr, "%s: no function\n", func);
        else print_func_diff(&r, fa);
    } else if (!quiet) {
        for (u32 i = 0; i < r.matches.count; ++i) {
            const DiffMatch& m = r.matches.data[i];
            if (m.identical && !all) continue;
            printf("  %s %-40s %-40s %-12s %.3f\n", m.identical ? "=" : "~", an_func_name(&aa, m.a, na, sizeof(na)),
                   an_func_name(&ab, m.b, nb, sizeof(nb)), match_round_name(m.round), m.score);
        }
        for (u32 i = 0; i < r.unmatched_a.count; ++i) printf("  - %s\n", an_func_name(&aa, r.unmatched_a.data[i], na, sizeof(na)));
        for (u32 i = 0; i < r.unmatched_b.count; ++i) printf("  + %s\n", an_func_name(&ab, r.unmatched_b.data[i], nb, sizeof(nb)));
    }
    diff_free(&r);
    return 0;
}
