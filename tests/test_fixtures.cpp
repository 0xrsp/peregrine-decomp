// Fixture checks: function-start accuracy against the linker map (recall / precision), plus specific facts per
// fixture (noreturn, TLS callback, delay imports, strings, exports, functions reached only through data).
#include "test.h"
#include "analysis/names.h"
#include "core/sort.h"
#include "core/vec.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {
struct Fx {
    const char* name;
    Program p;
    Analysis a;
    MapFile map;
    ProcFile procs;
    bool x64, od;
};
}  // namespace

typedef void (*FxCheck)(Fx* fx);

namespace {
struct FixtureDesc {
    const char* file;           // in PG_FIXTURE_DIR; the map is <name>.map
    f32 min_recall;             // fraction of map functions the analysis finds
    f32 min_precision;          // fraction of analysis functions the map confirms
    FxCheck check;
};
}  // namespace

static Rva need_func(Fx* fx, const char* name) {
    const Rva rva = map_find(&fx->map, name);
    CHECKF(rva != RVA_NONE, "%s: %s not in the map", fx->name, name);
    if (rva == RVA_NONE) return RVA_NONE;
    CHECKF(an_func_at(&fx->a, rva) != NONE, "%s: %s (%llX) is not a function", fx->name, name,
           (unsigned long long)program_va(&fx->p, rva));
    return rva;
}

static u32 func_flags(Fx* fx, Rva rva) {
    const u32 f = rva == RVA_NONE ? NONE : an_func_at(&fx->a, rva);
    return f == NONE ? 0 : fx->a.funcs[f].flags;
}

// String literal with this text, or NONE.
static u32 find_string(Fx* fx, const char* text) {
    char buf[512];
    for (u32 i = 0; i < fx->a.string_count; ++i) {
        an_string_text(&fx->a, i, buf, sizeof(buf));
        if (!strcmp(buf, text)) return i;
    }
    return NONE;
}

// Some xref to `to` comes from inside function `func_rva`.
static bool referenced_from(Fx* fx, Rva to, Rva func_rva) {
    u32 first;
    const u32 n = an_xrefs_to(&fx->a, to, &first);
    for (u32 i = 0; i < n; ++i) {
        const u32 f = an_func_containing(&fx->a, fx->a.xrefs[first + i].from);
        if (f != NONE && fx->a.funcs[f].start == func_rva) return true;
    }
    return false;
}

static void check_basic(Fx* fx) {
    // fx_fatal ends in the static CRT's exit, which can't be proven noreturn without library signatures (it shares
    // common_exit with _cexit). fx_die calls ExitProcess; fx_die_twice only reaches fx_die.
    const Rva fatal = need_func(fx, "fx_fatal");
    const Rva die = need_func(fx, "fx_die");
    CHECKF(func_flags(fx, die) & FN_NORETURN, "%s: fx_die should be noreturn", fx->name);
    const Rva die_twice = need_func(fx, "fx_die_twice");
    CHECKF(func_flags(fx, die_twice) & FN_NORETURN, "%s: fx_die_twice should be noreturn", fx->name);
    const Rva check = need_func(fx, "fx_check");
    CHECKF(!(func_flags(fx, check) & FN_NORETURN), "%s: fx_check returns", fx->name);
    if (check != RVA_NONE && fatal != RVA_NONE) CHECKF(referenced_from(fx, fatal, check), "%s: fx_check -> fx_fatal call", fx->name);
    const char* names[] = { "fx_recursive", "fx_switch_dense", "fx_switch_sparse", "fx_apply", "fx_tail", "fx_strings",
                            "fx_loop", "main" };
    for (const char* n : names) need_func(fx, n);
    if (fx->od) need_func(fx, "fx_static_helper");      // inlined at /O2
    // Leaf functions only reachable through a pointer table (relocated data pointers; x86 /O2 has no prologue: the
    // targets must decode cleanly and not look like EH scope records).
    need_func(fx, "fx_op_add");
    need_func(fx, "fx_op_mul");
    need_func(fx, "fx_op_neg");
    const u32 s = find_string(fx, "peregrine fixture string");
    CHECKF(s != NONE, "%s: ASCII string missing", fx->name);
    const Rva strings_fn = map_find(&fx->map, "fx_strings");
    if (s != NONE && strings_fn != RVA_NONE)
        CHECKF(referenced_from(fx, fx->a.strings[s].rva, strings_fn), "%s: string not referenced from fx_strings", fx->name);
    const u32 w = find_string(fx, "peregrine wide string");
    CHECKF(w != NONE && fx->a.strings[w].enc == STR_UTF16, "%s: UTF-16 string missing", fx->name);
}

static void check_tls_seh(Fx* fx) {
    const Rva tls = need_func(fx, "fx_tls_callback");
    CHECKF(func_flags(fx, tls) & FN_TLS, "%s: fx_tls_callback should come from the TLS directory", fx->name);
    need_func(fx, "fx_seh");
    need_func(fx, "fx_delay");
    bool delayed = false;
    for (u32 i = 0; i < fx->p.img.import_count; ++i) {
        const Import& im = fx->p.img.imports[i];
        if (im.delayed && im.name && !strcmp(im.name, "MessageBeep")) delayed = true;
    }
    CHECKF(delayed, "%s: delay import MessageBeep missing", fx->name);
    CHECKF(fx->p.img.debug.present, "%s: CodeView RSDS record missing", fx->name);
    CHECKF(fx->p.img.tls_count == 1, "%s: %u TLS callbacks", fx->name, fx->p.img.tls_count);
}

static void check_cpp(Fx* fx) {
    const char* names[] = { "area@FxCircle", "area@FxRect", "name@FxCircle", "?fx_make@@", "?fx_total@@", "?fx_throws@@",
                            "?fx_catches@@", "main" };
    for (const char* n : names) need_func(fx, n);
    CHECKF(find_string(fx, "fx runtime error") != NONE, "%s: exception message string missing", fx->name);
}

static void check_dll(Fx* fx) {
    CHECK(fx->p.img.is_dll);
    const Rva add = need_func(fx, "fx_exported_add");
    CHECKF(func_flags(fx, add) & FN_EXPORT, "%s: fx_exported_add should be an export", fx->name);
    need_func(fx, "fx_exported_mul");
    need_func(fx, "DllMain");
    bool ordinal = false;
    for (u32 i = 0; i < fx->p.img.export_count; ++i) {
        const Export& e = fx->p.img.exports[i];
        if (e.ordinal == 7 && !e.name && e.rva == map_find(&fx->map, "fx_by_ordinal")) ordinal = true;
    }
    CHECKF(ordinal, "%s: ordinal-only export #7 missing", fx->name);

    // Go-to completion ranking (analysis/names.h).
    NameIndex idx = {};
    names_build(&idx, &fx->a);
    u32 top[8];
    u32 n = names_match(&idx, "fx_exported", top, 8);
    CHECKF(n == 2 && !strcmp(names_text(&idx, top[0]), "fx_exported_add") && !strcmp(names_text(&idx, top[1]), "fx_exported_mul"),
           "%s: names 'fx_exported' -> %u matches", fx->name, n);
    n = names_match(&idx, "FX_EXPORTED_MUL", top, 8);
    CHECKF(n >= 1 && !strcmp(names_text(&idx, top[0]), "fx_exported_mul"), "%s: exact name should rank first", fx->name);
    n = names_match(&idx, "mul", top, 8);
    bool word = false;
    for (u32 i = 0; i < n && i < 8; ++i) word |= !strcmp(names_text(&idx, top[i]), "fx_exported_mul");
    CHECKF(word, "%s: word-start match 'mul' missing", fx->name);
    CHECK(names_match(&idx, "", top, 8) == 0);
    char sub[32];
    const Rva main_fn = map_find(&fx->map, "DllMain");
    const u32 main_fi = an_func_at(&fx->a, main_fn);
    CHECKF(main_fi != NONE && fx->a.funcs[main_fi].name && !strcmp(fx->a.funcs[main_fi].name, "DllMain"),
           "%s: DllMain should be auto-named", fx->name);
    Rva unnamed_fn = RVA_NONE;
    for (u32 i = 0; i < fx->a.func_count; ++i) {
        const Func& fn = fx->a.funcs[i];
        if (!fn.name && !program_symbol_at(&fx->p, fn.start)) { unnamed_fn = fn.start; break; }
    }
    CHECKF(unnamed_fn != RVA_NONE, "%s: expected at least one unnamed function", fx->name);
    if (unnamed_fn != RVA_NONE) {
        snprintf(sub, sizeof(sub), "0x%llX", (unsigned long long)program_va(&fx->p, unnamed_fn));
        n = names_match(&idx, sub, top, 8);
        CHECKF(n >= 1 && idx.entries.data[top[0]].rva == unnamed_fn, "%s: address text should find sub_<va>", fx->name);
    }
    names_free(&idx);
}

// Thresholds are regression guards at the measured level (docs/DESIGN.md section 14). x64 misses: a few tiny CRT
// functions nothing references that gap analysis can't prove (unaligned lambda invokers). x86 misses: x87 math
// helpers reached through data tables, unpadded CRT functions without a prologue; x86 extras: local calls into
// blocks of MSVC asm helpers.
static const FixtureDesc s_fixtures[] = {
    { "basic_x64_o2.exe", 0.99f, 0.995f, check_basic },
    { "basic_x64_od.exe", 0.99f, 0.995f, check_basic },
    { "basic_x86_o2.exe", 0.94f, 0.99f, check_basic },
    { "basic_x86_od.exe", 0.94f, 0.99f, check_basic },
    { "tls_seh_x64_o2.exe", 0.99f, 0.99f, check_tls_seh },
    { "tls_seh_x86_o2.exe", 0.92f, 0.99f, check_tls_seh },
    { "cpp_x64_o2.exe", 0.99f, 0.995f, check_cpp },
    { "cpp_x64_od.exe", 0.99f, 0.995f, check_cpp },
    { "cpp_x86_o2.exe", 0.95f, 0.99f, check_cpp },
    { "dll_x64_o2.dll", 0.985f, 0.995f, check_dll },
    { "dll_x86_o2.dll", 0.93f, 0.985f, check_dll },
};

static void sort_unique(Vec<Rva>* v) {
    Rva* tmp = (Rva*)malloc((size_t)(v->count + 1) * sizeof(Rva));
    radix_sort_u32(v->data, tmp, v->count);
    free(tmp);
    vec_unique(v);
}

static bool contains(const Vec<Rva>& v, Rva rva) {
    u32 lo = 0, hi = v.count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (v.data[mid] < rva) lo = mid + 1;
        else hi = mid;
    }
    return lo < v.count && v.data[lo] == rva;
}

// Function starts vs the PDB's procedure records (the truth). Analysis functions at map-only symbols (asm entry
// points without debug info) are "unknown": neither confirmed nor counted against precision.
static void accuracy(Fx* fx, const FixtureDesc* d) {
    Vec<Rva> truth = {}, map_only = {};
    for (u32 i = 0; i < fx->procs.count; ++i)
        if (image_is_exec(&fx->p.img, fx->procs.procs[i].rva)) vec_push(&truth, fx->procs.procs[i].rva);
    sort_unique(&truth);
    for (u32 i = 0; i < fx->map.count; ++i) {
        const Rva r = fx->map.syms[i].rva;
        if (image_is_exec(&fx->p.img, r) && !contains(truth, r)) vec_push(&map_only, r);
    }
    sort_unique(&map_only);

    const Analysis* a = &fx->a;
    u32 matched = 0, unknown = 0, ti = 0, fi = 0;
    Vec<Rva> missed = {}, extra = {};
    while (ti < truth.count || fi < a->func_count) {
        const Rva t = ti < truth.count ? truth.data[ti] : RVA_NONE;
        const Rva f = fi < a->func_count ? a->funcs[fi].start : RVA_NONE;
        if (t == f) { ++matched; ++ti; ++fi; }
        else if (t < f) { vec_push(&missed, t); ++ti; }
        else {
            if (contains(map_only, f)) ++unknown;
            else vec_push(&extra, f);
            ++fi;
        }
    }
    u32 nr_truth = 0, nr_found = 0, nr_false = 0;     // noreturn agreement with the PDB flags
    for (u32 f = 0; f < a->func_count; ++f) {
        const Proc* pr = procs_at(&fx->procs, a->funcs[f].start);
        const bool ours = (a->funcs[f].flags & FN_NORETURN) != 0;
        if (pr && pr->noreturn) { ++nr_truth; nr_found += ours; }
        if (pr && !pr->noreturn && ours) ++nr_false;
    }
    const u32 judged = a->func_count - unknown;
    const f32 recall = truth.count ? (f32)matched / truth.count : 1.0f;
    const f32 precision = judged ? (f32)matched / judged : 1.0f;
    printf("  %-20s pdb %4u  found %4u  matched %4u  unknown %3u  recall %5.1f%%  precision %5.1f%%  noreturn %u/%u (+%u)  %.1f ms\n",
           fx->name, truth.count, a->func_count, matched, unknown, recall * 100.0f, precision * 100.0f, nr_found, nr_truth,
           nr_false, a->stats.ms_total);
    const u32 show = g_verbose ? 0xFFFFFFFFu : 3;
    char flags[16];
    for (u32 i = 0; i < missed.count && i < show; ++i) {
        const Proc* pr = procs_at(&fx->procs, missed.data[i]);
        printf("      missed %016llX %s (%u bytes)\n", (unsigned long long)program_va(&fx->p, missed.data[i]),
               pr ? fx->procs.names + pr->name : "", pr ? pr->size : 0);
    }
    for (u32 i = 0; i < extra.count && i < show; ++i) {
        const u32 f = an_func_at(a, extra.data[i]);
        // Which real procedure covers this address?
        const char* owner = "?";
        for (u32 k = 0; k < fx->procs.count; ++k) {
            const Proc& pr = fx->procs.procs[k];
            if (extra.data[i] > pr.rva && extra.data[i] < pr.rva + pr.size) { owner = fx->procs.names + pr.name; break; }
        }
        printf("      extra  %016llX [%s] inside %s\n", (unsigned long long)program_va(&fx->p, extra.data[i]),
               func_flag_letters(a->funcs[f].flags, flags, sizeof(flags)), owner);
    }
    CHECKF(recall >= d->min_recall, "%s: recall %.3f < %.3f", fx->name, recall, d->min_recall);
    CHECKF(precision >= d->min_precision, "%s: precision %.3f < %.3f", fx->name, precision, d->min_precision);
    vec_free(&truth);
    vec_free(&map_only);
    vec_free(&missed);
    vec_free(&extra);
}

void test_fixtures() {
    for (u32 i = 0; i < ARRAY_COUNT(s_fixtures); ++i) {
        const FixtureDesc* d = &s_fixtures[i];
        char path[1024], map_path[1024];
        snprintf(path, sizeof(path), "%s/%s", PG_FIXTURE_DIR, d->file);
        snprintf(map_path, sizeof(map_path), "%s", path);
        char* dot = strrchr(map_path, '.');
        if (dot) strcpy(dot, ".map");
        Fx fx = {};
        fx.name = d->file;
        fx.x64 = strstr(d->file, "x64") != nullptr;
        fx.od = strstr(d->file, "_od") != nullptr;
        wchar_t wpath[1024];
        wide_from_utf8(wpath, 1024, path);
        char err[256];
        LoadOptions opts = {};
        opts.no_debug_info = true;          // the analysis on its own; with PDB seeds: tests/test_pdb.cpp
        if (!program_open(&fx.p, wpath, err, sizeof(err), &opts)) {
            CHECKF(false, "%s: %s", d->file, err);
            continue;
        }
        CHECKF(map_load(&fx.map, map_path), "%s: map file missing", d->file);
        char syms_path[1024];
        snprintf(syms_path, sizeof(syms_path), "%s", map_path);
        strcpy(strrchr(syms_path, '.'), ".syms.txt");
        CHECKF(procs_load(&fx.procs, syms_path, &fx.p.img), "%s: PDB symbol dump missing", d->file);
        CHECKF(fx.map.base == fx.p.img.base, "%s: map base differs", d->file);
        if (analysis_run(&fx.p, &fx.a, nullptr)) {
            accuracy(&fx, d);
            d->check(&fx);
        } else {
            CHECKF(false, "%s: analysis failed", d->file);
        }
        analysis_free(&fx.a);
        map_free(&fx.map);
        procs_free(&fx.procs);
        program_close(&fx.p);
    }
}
