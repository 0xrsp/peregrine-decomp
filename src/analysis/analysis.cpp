// Analysis driver (rounds until the noreturn set is stable, then xrefs and strings), finalization into the
// generation arena, and the read-only queries / naming used by CLI and GUI.
#include "analysis/internal.h"
#include "analysis/aot.h"
#include "analysis/crypto.h"
#include "analysis/dynimport.h"
#include "analysis/objc.h"
#include "arch/arch.h"
#include "core/sort.h"
#include "core/jobs.h"
#include "core/profile.h"
#include "core/timer.h"
#include "fmt/vm/isa.h"
#include <stdio.h>
#include <stdlib.h>

static constexpr u64 ARENA_RESERVE = 64 * GiB;     // address space only
static constexpr u32 MAX_ROUNDS = 4;

bool cancelled(const Builder* b) {
    return b->progress && b->progress->cancel.load(std::memory_order_relaxed);
}

bool is_noreturn_target(const Builder* b, Rva rva) {
    u32 lo = 0, hi = b->noret.count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (b->noret.data[mid] < rva) lo = mid + 1;
        else hi = mid;
    }
    return lo < b->noret.count && b->noret.data[lo] == rva;
}

bool is_user_deleted(const Builder* b, Rva rva) {
    const AnalysisOptions* o = b->opts;
    u32 lo = 0, hi = o->deleted_count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (o->deleted[mid] < rva) lo = mid + 1;
        else hi = mid;
    }
    return lo < o->deleted_count && o->deleted[lo] == rva;
}

const char* analysis_pass_name(u32 pass) {
    static const char* const names[PASS_COUNT] = { "prepare", "worklist", "switches", "meta seeds", "data ptrs", "gaps", "cfg",
                                                   "noreturn", "signatures", "xrefs", "strings", "eh tables", "frames", "finish",
                                                   "objc", "crypto", "syscalls", "dynimports" };
    return pass < PASS_COUNT ? names[pass] : "?";
}

void pass_time(Builder* b, u32 pass, f64 t0) {
    b->a->stats.ms_pass[pass] += (timer_now() - t0) * 1000.0;
}

const char* analysis_phase_name(u32 phase) {
    static const char* const names[AP_COUNT] = { "idle", "discovering code", "building functions", "cross references",
                                                 "strings", "late passes", "done" };
    return phase < AP_COUNT ? names[phase] : "?";
}

static void set_phase(Builder* b, u32 phase) {
    if (b->progress) b->progress->phase.store(phase, std::memory_order_relaxed);
}

// Final tables: allocated in the generation arena one by one, copied together on jobs (MiB pieces).
namespace {
struct CopyPlan {
    Arena* arena;
    struct Item { void* dst; const void* src; u64 size; } items[48];
    u32 count;
    std::atomic<u32> next;
};
}  // namespace

static constexpr u64 COPY_PIECE = 1 * MiB;

template <class T> static T* copy_raw(CopyPlan* plan, const T* src, u32 count) {
    T* p = arena_push_array<T>(plan->arena, count ? count : 1);
    if (!p || !count) return p;
    const u64 size = (u64)count * sizeof(T);
    if (plan->count < ARRAY_COUNT(plan->items)) plan->items[plan->count++] = { p, src, size };
    else memcpy(p, src, size);
    return p;
}

template <class T> static T* copy_out(CopyPlan* plan, const Vec<T>& v) {
    return copy_raw(plan, v.data, v.count);
}

static void copy_pieces(void* arg) {
    CopyPlan* plan = (CopyPlan*)arg;
    for (;;) {
        u64 k = plan->next.fetch_add(1, std::memory_order_relaxed);
        u32 i = 0;
        for (; i < plan->count; ++i) {
            const u64 pieces = (plan->items[i].size + COPY_PIECE - 1) / COPY_PIECE;
            if (k < pieces) break;
            k -= pieces;
        }
        if (i == plan->count) return;
        const CopyPlan::Item& it = plan->items[i];
        const u64 at = k * COPY_PIECE;
        memcpy((u8*)it.dst + at, (const u8*)it.src + at, it.size - at < COPY_PIECE ? it.size - at : COPY_PIECE);
    }
}

static void run_copies(CopyPlan* plan) {
    u64 total = 0;
    for (u32 i = 0; i < plan->count; ++i) total += plan->items[i].size;
    const u32 threads = total < 4 * COPY_PIECE ? 1 : job_threads(8);
    Job jobs[8] = {};
    plan->next.store(0, std::memory_order_relaxed);
    for (u32 t = 1; t < threads; ++t) job_start(&jobs[t], copy_pieces, plan);
    copy_pieces(plan);
    for (u32 t = 1; t < threads; ++t) job_wait(&jobs[t]);
}

static void free_builder(Builder* b) {
    vec_free(&b->seeds);
    vec_free(&b->code_seeds);
    vec_free(&b->noret);
    vec_free(&b->work);
    vec_free(&b->call_work);
    vec_free(&b->work_cs);
    vec_free(&b->work_isa);
    vec_free(&b->seg_runs);
    vec_free(&b->isa_runs);
    vec_free(&b->insns);
    vec_free(&b->insns_spare);
    for (u32 i = 0; i < ARRAY_COUNT(b->slice_insns); ++i) {
        vec_free(&b->slice_insns[i]);
        vec_free(&b->slice_tmp[i]);
    }
    vec_free(&b->blocks_spare);
    vec_free(&b->edges_spare);
    for (u32 i = 0; i < ARRAY_COUNT(b->block_parts); ++i) vec_free(&b->block_parts[i]);
    for (u32 i = 0; i < ARRAY_COUNT(b->edge_parts); ++i) vec_free(&b->edge_parts[i]);
    arena_free(&b->scratch);
    vec_free(&b->blocks);
    vec_free(&b->edges);
    vec_free(&b->funcs);
    vec_free(&b->xrefs);
    vec_free(&b->vsa_xrefs);
    vec_free(&b->xrefs_from);
    vec_free(&b->strings);
    vec_free(&b->cases);
    vec_free(&b->sig_hits);
    vec_free(&b->sig_tries);
    vec_free(&b->overlaps);
    hm_free(&b->overlap_seen);
    free(b->dc_index);
    for (u32 i = 0; i < ARRAY_COUNT(b->dc_parts); ++i) vec_free(&b->dc_parts[i]);
    depth_free(&b->d);
}

// Does any decoded instruction target an address whose noreturn status differs between the sorted sets x and y?
// Discovery consults the set only at call / jmp [slot] targets (and noreturn inference at tail jumps through slots),
// so when none does, a round with y would replay this round decision for decision: same tables, same next set.
static bool noreturn_change_reached(const Builder* b, const Vec<Rva>& x, const Vec<Rva>& y) {
    Vec<Rva> delta = {};
    u32 i = 0, j = 0;
    while (i < x.count || j < y.count) {
        if (j == y.count || (i < x.count && x.data[i] < y.data[j])) vec_push(&delta, x.data[i++]);
        else if (i == x.count || y.data[j] < x.data[i]) vec_push(&delta, y.data[j++]);
        else { ++i; ++j; }
    }
    bool hit = false;
    for (u32 k = 0; k < b->insns.count && !hit && delta.count; ++k) {
        const Rva t = b->insns.data[k].target;
        if (t == RVA_NONE) continue;
        u32 lo = 0, hi = delta.count;
        while (lo < hi) {
            const u32 mid = (lo + hi) / 2;
            if (delta.data[mid] < t) lo = mid + 1;
            else hi = mid;
        }
        hit = lo < delta.count && delta.data[lo] == t;
    }
    vec_free(&delta);
    return hit;
}

static bool same(const Vec<Rva>& x, const Vec<Rva>& y) {
    return x.count == y.count && (!x.count || !memcmp(x.data, y.data, (size_t)x.count * sizeof(Rva)));
}

// Copies a string into `dst` when it lives inside `src` (so a preview Analysis owns all of its strings and never
// dangles if the worker's in-progress Analysis is cancelled or freed). Strings in Program / SigSet stay shared.
static bool clone_str_into(const Arena* src, Arena* dst, const char** slot) {
    const char* s = *slot;
    if (!s || !src->base) return true;
    const uintptr_t p = (uintptr_t)s, lo = (uintptr_t)src->base;
    if (p < lo || p >= lo + src->used) return true;
    const char* copy = arena_strdup(dst, s, strlen(s));
    if (!copy) return false;
    *slot = copy;
    return true;
}

static bool clone_rtti_and_labels(const Arena* src, Analysis* pv) {
    for (u32 i = 0; i < pv->rtti.class_count; ++i)
        if (!clone_str_into(src, &pv->arena, &pv->rtti.classes[i].name) ||
            !clone_str_into(src, &pv->arena, &pv->rtti.classes[i].display))
            return false;
    for (u32 i = 0; i < pv->rtti.vtable_count; ++i)
        if (!clone_str_into(src, &pv->arena, &pv->rtti.vtables[i].name) ||
            !clone_str_into(src, &pv->arena, &pv->rtti.vtables[i].display))
            return false;
    for (u32 i = 0; i < pv->label_count; ++i)
        if (!clone_str_into(src, &pv->arena, &pv->labels[i].name)) return false;
    return true;
}

// Self-contained preview after round 1 (instructions, CFG, functions, switches, RTTI, signatures; no xrefs / strings /
// frames / EH / late passes yet). Never mutates `b`.
static bool snapshot_round(const Builder* b, Analysis* pv) {
    *pv = {};
    pv->prog = b->prog;
    if (!arena_init(&pv->arena, ARENA_RESERVE)) return false;
    CopyPlan plan = { &pv->arena, {}, 0, {} };
    const u32 mem = b->img->mem_size ? b->img->mem_size : 1;
    pv->bytes = copy_raw(&plan, b->bytes, mem);
    pv->insns = copy_out(&plan, b->insns);
    pv->blocks = copy_out(&plan, b->blocks);
    pv->edges = copy_out(&plan, b->edges);
    pv->funcs = copy_out(&plan, b->funcs);
    pv->xrefs = arena_push_array<Xref>(&pv->arena, 1);
    pv->xrefs_by_from = arena_push_array<u32>(&pv->arena, 1);
    pv->strings = arena_push_array<StrLit>(&pv->arena, 1);
    pv->sig_hits = copy_out(&plan, b->sig_hits);
    pv->sig_hit_count = b->sig_hits.count;
    pv->seg_runs = copy_out(&plan, b->seg_runs);
    pv->seg_run_count = pv->seg_runs ? b->seg_runs.count : 0;
    pv->isa_runs = b->isa_runs.count ? copy_out(&plan, b->isa_runs) : nullptr;
    pv->isa_run_count = pv->isa_runs ? b->isa_runs.count : 0;
    pv->overlaps = b->overlaps.count ? copy_out(&plan, b->overlaps) : nullptr;
    pv->overlap_count = pv->overlaps ? b->overlaps.count : 0;
    const DepthState& d = b->d;
    pv->switches = copy_out(&plan, d.switches);
    pv->switch_count = d.switches.count;
    pv->eh = { arena_push_array<EhFunc>(&pv->arena, 1), 0, arena_push_array<EhScope>(&pv->arena, 1), 0,
               arena_push_array<EhTry>(&pv->arena, 1), 0, arena_push_array<EhCatch>(&pv->arena, 1), 0,
               arena_push_array<EhUnwind>(&pv->arena, 1), 0, arena_push_array<EhIpState>(&pv->arena, 1), 0,
               arena_push_array<EhFunclet>(&pv->arena, 1), 0, arena_push_array<EhCallSite>(&pv->arena, 1), 0 };
    pv->rtti = { copy_out(&plan, d.classes), d.classes.count, copy_out(&plan, d.bases), d.bases.count,
                 copy_out(&plan, d.vtables), d.vtables.count };
    pv->labels = copy_out(&plan, d.labels);
    pv->label_count = d.labels.count;
    bool ok = pv->bytes && pv->insns && pv->blocks && pv->edges && pv->funcs && pv->xrefs && pv->xrefs_by_from &&
              pv->strings && pv->sig_hits && pv->seg_runs && (!b->isa_runs.count || pv->isa_runs) && (!b->overlaps.count || pv->overlaps) && pv->switches &&
              pv->eh.funcs && pv->eh.scopes && pv->eh.tries && pv->eh.catches && pv->eh.unwinds && pv->eh.ips &&
              pv->eh.funclets && pv->eh.sites && pv->rtti.classes && pv->rtti.bases && pv->rtti.vtables && pv->labels;
    if (!ok) { analysis_free(pv); return false; }
    run_copies(&plan);
    pv->insn_count = b->insns.count;
    pv->block_count = b->blocks.count;
    pv->edge_count = b->edges.count;
    pv->func_count = b->funcs.count;
    if (pv->switch_count > 1) {
        SwitchTable* tmp = (SwitchTable*)malloc((size_t)pv->switch_count * sizeof(SwitchTable));
        if (!tmp) { analysis_free(pv); return false; }
        radix_sort(pv->switches, tmp, pv->switch_count, [](const SwitchTable& t) { return t.jmp; });
        free(tmp);
    }
    if (pv->overlap_count > 1) {
        OverlapInsn* tmp = (OverlapInsn*)malloc((size_t)pv->overlap_count * sizeof(OverlapInsn));
        if (!tmp) { analysis_free(pv); return false; }
        radix_sort(pv->overlaps, tmp, pv->overlap_count, [](const OverlapInsn& x) { return x.rva; });
        free(tmp);
    }
    if (pv->label_count > 1) {
        MetaLabel* tmp = (MetaLabel*)malloc((size_t)pv->label_count * sizeof(MetaLabel));
        if (!tmp) { analysis_free(pv); return false; }
        radix_sort(pv->labels, tmp, pv->label_count, [](const MetaLabel& l) { return l.rva; });
        free(tmp);
        u32 n = 0;
        for (u32 i = 0; i < pv->label_count; ++i)
            if (!n || pv->labels[n - 1].rva != pv->labels[i].rva) pv->labels[n++] = pv->labels[i];
        pv->label_count = n;
    }
    if (!clone_rtti_and_labels(&b->a->arena, pv)) { analysis_free(pv); return false; }
    name_functions_tables(pv->prog, &pv->arena, pv->funcs, pv->func_count, pv->blocks, pv->insns, pv->sig_hits,
                          pv->sig_hit_count);
    pv->stats = b->a->stats;
    pv->stats.sig_sets = b->sig_count;
    pv->stats.sig_matches = b->sig_hits.count;
    pv->stats.noreturn_funcs = 0;
    for (u32 f = 0; f < pv->func_count; ++f) pv->stats.noreturn_funcs += (pv->funcs[f].flags & FN_NORETURN) != 0;
    pv->stats.indirect_jumps = b->indirect_jumps;
    pv->stats.switches = b->switches;
    pv->stats.computed_jumps = b->d.computed_jumps;
    pv->stats.bad_paths = b->bad_paths;
    return true;
}

// Self-contained preview of `src` right after PASS_FINISH (all core tables complete; late passes objc / crypto /
// syscalls / vm / dynimports still to run on `src`).
static bool snapshot_analysis(const Analysis* src, Analysis* pv) {
    *pv = {};
    pv->prog = src->prog;
    if (!arena_init(&pv->arena, ARENA_RESERVE)) return false;
    CopyPlan plan = { &pv->arena, {}, 0, {} };
    const u32 mem = src->prog->img.mem_size ? src->prog->img.mem_size : 1;
    pv->bytes = copy_raw(&plan, src->bytes, mem);
    pv->insns = copy_raw(&plan, src->insns, src->insn_count);
    pv->blocks = copy_raw(&plan, src->blocks, src->block_count);
    pv->edges = copy_raw(&plan, src->edges, src->edge_count);
    pv->funcs = copy_raw(&plan, src->funcs, src->func_count);
    pv->xrefs = copy_raw(&plan, src->xrefs, src->xref_count);
    pv->xrefs_by_from = copy_raw(&plan, src->xrefs_by_from, src->xref_count);
    pv->strings = copy_raw(&plan, src->strings, src->string_count);
    pv->sig_hits = copy_raw(&plan, src->sig_hits, src->sig_hit_count);
    pv->seg_runs = copy_raw(&plan, src->seg_runs, src->seg_run_count);
    pv->isa_runs = src->isa_run_count ? copy_raw(&plan, src->isa_runs, src->isa_run_count) : nullptr;
    pv->overlaps = src->overlap_count ? copy_raw(&plan, src->overlaps, src->overlap_count) : nullptr;
    pv->switches = copy_raw(&plan, src->switches, src->switch_count);
    pv->eh = { copy_raw(&plan, src->eh.funcs, src->eh.func_count), src->eh.func_count,
               copy_raw(&plan, src->eh.scopes, src->eh.scope_count), src->eh.scope_count,
               copy_raw(&plan, src->eh.tries, src->eh.try_count), src->eh.try_count,
               copy_raw(&plan, src->eh.catches, src->eh.catch_count), src->eh.catch_count,
               copy_raw(&plan, src->eh.unwinds, src->eh.unwind_count), src->eh.unwind_count,
               copy_raw(&plan, src->eh.ips, src->eh.ip_count), src->eh.ip_count,
               copy_raw(&plan, src->eh.funclets, src->eh.funclet_count), src->eh.funclet_count,
               copy_raw(&plan, src->eh.sites, src->eh.site_count), src->eh.site_count };
    pv->rtti = { copy_raw(&plan, src->rtti.classes, src->rtti.class_count), src->rtti.class_count,
                 copy_raw(&plan, src->rtti.bases, src->rtti.base_count), src->rtti.base_count,
                 copy_raw(&plan, src->rtti.vtables, src->rtti.vtable_count), src->rtti.vtable_count };
    pv->frames = { src->frames.frames ? copy_raw(&plan, src->frames.frames, src->func_count) : nullptr,
                   src->frames.slots ? copy_raw(&plan, src->frames.slots, src->frames.slot_count) : nullptr,
                   src->frames.slot_count };
    pv->labels = copy_raw(&plan, src->labels, src->label_count);
    bool ok = pv->bytes && pv->insns && pv->blocks && pv->edges && pv->funcs && pv->xrefs && pv->xrefs_by_from &&
              pv->strings && pv->sig_hits && pv->seg_runs && (!src->isa_run_count || pv->isa_runs) && (!src->overlap_count || pv->overlaps) && pv->switches &&
              pv->eh.funcs && pv->eh.scopes && pv->eh.tries && pv->eh.catches && pv->eh.unwinds && pv->eh.ips &&
              pv->eh.funclets && pv->eh.sites && pv->rtti.classes && pv->rtti.bases && pv->rtti.vtables &&
              (!src->frames.frames || pv->frames.frames) && (!src->frames.slots || pv->frames.slots) && pv->labels;
    if (!ok) { analysis_free(pv); return false; }
    run_copies(&plan);
    pv->insn_count = src->insn_count;
    pv->block_count = src->block_count;
    pv->edge_count = src->edge_count;
    pv->func_count = src->func_count;
    pv->xref_count = src->xref_count;
    pv->string_count = src->string_count;
    pv->sig_hit_count = src->sig_hit_count;
    pv->seg_run_count = src->seg_run_count;
    pv->isa_run_count = src->isa_run_count;
    pv->overlap_count = src->overlap_count;
    pv->switch_count = src->switch_count;
    pv->label_count = src->label_count;
    pv->stats = src->stats;
    for (u32 i = 0; i < pv->func_count; ++i)
        if (!clone_str_into(&src->arena, &pv->arena, &pv->funcs[i].name)) { analysis_free(pv); return false; }
    if (!clone_rtti_and_labels(&src->arena, pv)) { analysis_free(pv); return false; }
    return true;
}

bool analysis_run(const Program* p, Analysis* a, AnalysisProgress* progress, const AnalysisOptions* opts) {
    static const AnalysisOptions no_opts = {};
    *a = {};
    a->prog = p;
    const f64 t0 = timer_now();
    if (!arena_init(&a->arena, ARENA_RESERVE)) return false;
    a->bytes = arena_push_array<u8>(&a->arena, p->img.mem_size ? p->img.mem_size : 1);
    if (!a->bytes) { analysis_free(a); return false; }
    if (!isa_is_native(p->img.isa)) {        // bytecode only (class / dex / wasm / pyc / bundles): no native pipeline
        if (progress) progress->phase.store(AP_CFG, std::memory_order_relaxed);
        bool vm_ok = vm_empty_tables(a) && crypto_scan(a, nullptr) && vm_analyze(a, opts);
        if (!vm_ok) { analysis_free(a); return false; }
        a->stats.rounds = 1;
        a->stats.ms_total = (timer_now() - t0) * 1000.0;
        if (progress) progress->phase.store(AP_DONE, std::memory_order_relaxed);
        return true;
    }

    Builder b = {};
    b.prog = p;
    b.img = &p->img;
    b.a = a;
    b.progress = progress;
    b.opts = opts ? opts : &no_opts;
    b.bytes = a->bytes;
    // Independent of discovery: the crypto table scan of the image bytes runs on a job meanwhile.
    CryptoDataScan crypto_data = { &p->img, {}, false };
    Job crypto_job;
    {
        ProfScope ps("an:prepare");
        job_start(&crypto_job, [](void* s) { crypto_scan_data((CryptoDataScan*)s); }, &crypto_data);
        collect_fixed_seeds(&b);
        predecode(&b);
        prepare_signatures(&b);
        collect_noreturn(&b, &b.noret);         // no functions yet: the noreturn imports
        if (!rtti_scan(&b)) {
            job_wait(&crypto_job);
            vec_free(&crypto_data.hits);
            free_builder(&b);
            analysis_free(a);
            return false;
        }
        pass_time(&b, PASS_PREPARE, t0);
    }

    // Discovery depends on which calls return, and that is only known once functions exist: repeat until the
    // set of noreturn targets stops changing (usually 2-3 rounds).
    bool ok = true;
    f64 preview_s = 0.0;
    Vec<Rva> next = {};
    for (u32 round = 0; ok && round < MAX_ROUNDS; ++round) {
        if (progress) progress->round.store(round + 1, std::memory_order_relaxed);
        set_phase(&b, AP_DISCOVER);
        const f64 t1 = timer_now();
        {
            ProfScope ps("an:discover");
            ok = discover(&b);
        }
        const f64 t2 = timer_now();
        set_phase(&b, AP_CFG);
        {
            ProfScope ps("an:cfg");
            ok = ok && build_cfg(&b);
        }
        a->stats.ms_discover += (t2 - t1) * 1000.0;
        a->stats.ms_cfg += (timer_now() - t2) * 1000.0;
        a->stats.rounds = round + 1;
        if (!ok) break;
        // VSA feedback: resolve indirect jumps / calls missed by pattern switch matching (bounded to 2 rounds).
        for (u32 vr = 0; ok && vr < 2 && !cancelled(&b); ++vr) {
            ProfScope ps("an:vsa");
            if (!resolve_vsa(&b)) break;
            set_phase(&b, AP_DISCOVER);
            const f64 tv1 = timer_now();
            ok = run_worklist(&b);
            if (ok) {
                for (u32 si = 0; si < 16 && ok; ++si) {
                    const f64 ts = timer_now();
                    const u32 sn = resolve_switches(&b);
                    pass_time(&b, PASS_SWITCHES, ts);
                    if (!sn) break;
                    ok = run_worklist(&b);
                }
            }
            const f64 tv2 = timer_now();
            set_phase(&b, AP_CFG);
            ok = ok && build_cfg(&b);
            a->stats.ms_discover += (tv2 - tv1) * 1000.0;
            a->stats.ms_cfg += (timer_now() - tv2) * 1000.0;
        }
        if (!ok) break;
        const f64 t5 = timer_now();
        {
            ProfScope ps("an:sigs");
            match_signatures(&b);               // names + noreturn of library functions feed the next round
        }
        a->stats.ms_sigs += (timer_now() - t5) * 1000.0;
        pass_time(&b, PASS_SIGS, t5);
        collect_noreturn(&b, &next);
        const bool done_rounds = same(next, b.noret);
        bool replay = false;
        if (!done_rounds) {
            // The confirmation round would reproduce this one exactly: adopt its result without running it (it still
            // counts as a round, as it would have run).
            replay = !noreturn_change_reached(&b, b.noret, next);
            Vec<Rva> t = b.noret; b.noret = next; next = t;
            if (replay && round + 1 < MAX_ROUNDS) a->stats.rounds = round + 2;
        }
        if (round == 0 && b.progress && b.progress->on_preview && !cancelled(&b) &&
            timer_now() - t0 - preview_s >= b.progress->preview_after_s) {
            const f64 tpv = timer_now();
            Analysis pv = {};
            if (snapshot_round(&b, &pv)) b.progress->on_preview(b.progress->preview_user, &pv, APV_ROUND1);
            preview_s += timer_now() - tpv;
            if (cancelled(&b)) { ok = false; break; }
        }
        if (done_rounds || replay) break;
    }
    vec_free(&next);
    // Stack frames only read the finished functions / blocks / instructions: they run on a job next to names,
    // xrefs, strings and the EH tables (which write other fields / tables and alone use the generation arena).
    Job frames_job = {};
    bool frames_ok = true;
    struct FramesArg { Builder* b; bool* ok; } frames_arg = { &b, &frames_ok };
    if (ok) job_start(&frames_job, [](void* p) {
            FramesArg* fa = (FramesArg*)p;
            const f64 t = timer_now();
            *fa->ok = build_frames(fa->b);
            fa->b->a->stats.ms_pass[PASS_FRAMES] = (timer_now() - t) * 1000.0;
        }, &frames_arg);
    if (ok) {
        name_functions(&b);
        rtti_name_functions(&b);
        set_phase(&b, AP_XREFS);
        const f64 t3 = timer_now();
        {
            ProfScope ps("an:xrefs");
            ok = build_xrefs(&b);
        }
        const f64 t4 = timer_now();
        set_phase(&b, AP_STRINGS);
        {
            ProfScope ps("an:strings");
            ok = ok && find_strings(&b);
            ok = ok && aot_add_strings(&b);     // runtime string literals with exact lengths (aot.h)
            if (ok) aot_add_labels(&b);
        }
        a->stats.ms_xrefs = (t4 - t3) * 1000.0;
        a->stats.ms_strings = (timer_now() - t4) * 1000.0;
        a->stats.ms_pass[PASS_XREFS] = a->stats.ms_xrefs;
        a->stats.ms_pass[PASS_STRINGS] = a->stats.ms_strings;
    }
    if (ok) {
        ProfScope ps("an:eh");
        const f64 t5 = timer_now();
        ok = eh_build(&b);
        pass_time(&b, PASS_EH_TABLES, t5);
        rtti_scan_no_rtti(&b);
        sort_labels(&b);
        Vec<SwitchTable>* sw = &b.d.switches;
        if (sw->count > 1) {
            SwitchTable* tmp = (SwitchTable*)malloc((size_t)sw->count * sizeof(SwitchTable));
            if (tmp) radix_sort(sw->data, tmp, sw->count, [](const SwitchTable& t) { return t.jmp; });
            free(tmp);
        }
        a->stats.ms_depth = (timer_now() - t5) * 1000.0;
    }
    {
        ProfScope ps("an:frames_wait");
        job_wait(&frames_job);
    }
    ok = ok && frames_ok;
    a->stats.ms_depth += a->stats.ms_pass[PASS_FRAMES];
    const f64 t7 = timer_now();
    CopyPlan plan = { &a->arena, {}, 0, {} };
    if (ok) {
        ProfScope ps("an:finish");
        a->insns = copy_out(&plan, b.insns);
        a->blocks = copy_out(&plan, b.blocks);
        a->edges = copy_out(&plan, b.edges);
        a->funcs = copy_out(&plan, b.funcs);
        a->xrefs = copy_out(&plan, b.xrefs);
        a->xrefs_by_from = copy_out(&plan, b.xrefs_from);
        a->strings = copy_out(&plan, b.strings);
        a->sig_hits = copy_out(&plan, b.sig_hits);
        a->sig_hit_count = b.sig_hits.count;
        a->stats.sig_sets = b.sig_count;
        a->stats.sig_matches = b.sig_hits.count;
        a->seg_runs = copy_out(&plan, b.seg_runs);
        a->seg_run_count = a->seg_runs ? b.seg_runs.count : 0;
        a->isa_runs = b.isa_runs.count ? copy_out(&plan, b.isa_runs) : nullptr;
        a->isa_run_count = a->isa_runs ? b.isa_runs.count : 0;
        ok = a->insns && a->blocks && a->edges && a->funcs && a->xrefs && a->xrefs_by_from && a->strings &&
             (!b.isa_runs.count || a->isa_runs);
        const DepthState& d = b.d;
        a->switches = copy_out(&plan, d.switches);
        a->switch_count = d.switches.count;
        a->eh = { copy_out(&plan, d.eh_funcs), d.eh_funcs.count, copy_out(&plan, d.eh_scopes), d.eh_scopes.count,
                  copy_out(&plan, d.eh_tries), d.eh_tries.count, copy_out(&plan, d.eh_catches), d.eh_catches.count,
                  copy_out(&plan, d.eh_unwinds), d.eh_unwinds.count, copy_out(&plan, d.eh_ips), d.eh_ips.count,
                  copy_out(&plan, d.eh_funclets), d.eh_funclets.count, copy_out(&plan, d.eh_sites_it),
                  d.eh_sites_it.count };
        a->rtti = { copy_out(&plan, d.classes), d.classes.count, copy_out(&plan, d.bases), d.bases.count,
                    copy_out(&plan, d.vtables), d.vtables.count };
        a->frames = { copy_out(&plan, d.frames), copy_out(&plan, d.slots), d.slots.count };
        if (b.overlaps.count > 1) {
            OverlapInsn* tmp = (OverlapInsn*)malloc((size_t)b.overlaps.count * sizeof(OverlapInsn));
            if (tmp) radix_sort(b.overlaps.data, tmp, b.overlaps.count, [](const OverlapInsn& x) { return x.rva; });
            free(tmp);
        }
        a->overlaps = b.overlaps.count ? copy_out(&plan, b.overlaps) : nullptr;
        a->overlap_count = a->overlaps ? b.overlaps.count : 0;
        a->labels = copy_out(&plan, d.labels);
        a->label_count = d.labels.count;
        run_copies(&plan);
        ok = ok && a->switches && a->eh.funcs && a->eh.scopes && a->eh.tries && a->eh.catches && a->eh.unwinds && a->eh.ips &&
             a->eh.funclets && a->eh.sites && a->rtti.classes && a->rtti.bases && a->rtti.vtables && a->frames.frames && a->frames.slots &&
             a->labels;
        a->insn_count = b.insns.count;
        a->block_count = b.blocks.count;
        a->edge_count = b.edges.count;
        a->func_count = b.funcs.count;
        a->xref_count = b.xrefs.count;
        a->string_count = b.strings.count;
        for (u32 f = 0; f < a->func_count; ++f) a->stats.noreturn_funcs += (a->funcs[f].flags & FN_NORETURN) != 0;
        a->stats.indirect_jumps = b.indirect_jumps;
        a->stats.switches = b.switches;
        a->stats.computed_jumps = b.d.computed_jumps;
        a->stats.bad_paths = b.bad_paths;
        an_build_lookup(a);
    }
    // The builder's tables are freed meanwhile: nothing below uses them.
    Job free_job;
    job_start(&free_job, [](void* p) { free_builder((Builder*)p); }, &b);
    a->stats.ms_pass[PASS_FINISH] = (timer_now() - t7) * 1000.0;
    if (ok && b.progress && b.progress->on_preview && !cancelled(&b) &&
        timer_now() - t0 - preview_s >= b.progress->preview_after_s) {
        const f64 tpv = timer_now();
        Analysis pv = {};
        if (snapshot_analysis(a, &pv)) b.progress->on_preview(b.progress->preview_user, &pv, APV_CORE);
        preview_s += timer_now() - tpv;
        if (cancelled(&b)) ok = false;
    }
    set_phase(&b, AP_LATE);
    {
        ProfScope ps("an:late");
        f64 tp = timer_now();
        ok = ok && objc_resolve_sends(a);       // Mach-O with ObjC metadata only
        a->stats.ms_pass[PASS_OBJC] = (timer_now() - tp) * 1000.0;
        job_wait(&crypto_job);
        if (ok && !p->img.vm) {
            // Crypto constants in code and system calls only read the finished tables: they run on jobs next to the dynamic
            // imports and store their results afterwards (bytecode images change the tables in vm_analyze: in order there).
            struct CodeArg { const Analysis* a; CryptoDataScan* s; } code_arg = { a, &crypto_data };
            SyscallScan sys = { a, {}, false };
            Job code_job, sys_job;
            job_start(&code_job, [](void* p) {
                    const f64 t = timer_now();
                    CodeArg* c = (CodeArg*)p;
                    crypto_scan_code(c->a, c->s);
                    ((Analysis*)c->a)->stats.ms_pass[PASS_CRYPTO] = (timer_now() - t) * 1000.0;
                }, &code_arg);
            job_start(&sys_job, [](void* p) {
                    const f64 t = timer_now();
                    SyscallScan* s = (SyscallScan*)p;
                    syscall_collect(s);
                    ((Analysis*)s->a)->stats.ms_pass[PASS_SYSCALLS] = (timer_now() - t) * 1000.0;
                }, &sys);
            ok = vm_analyze(a, opts);
            tp = timer_now();
            ok = ok && dynimport_scan(a);
            a->stats.ms_pass[PASS_DYNIMPORTS] = (timer_now() - tp) * 1000.0;
            job_wait(&code_job);
            job_wait(&sys_job);
            ok = crypto_scan(a, &crypto_data) && ok;
            ok = syscall_commit(a, &sys) && ok;
        } else {
            tp = timer_now();
            ok = ok && crypto_scan(a, &crypto_data);    // crypto tables and constants: labels like crc32_table
            a->stats.ms_pass[PASS_CRYPTO] = (timer_now() - tp) * 1000.0;
            tp = timer_now();
            ok = ok && syscall_scan(a);             // system call numbers / names (lowlevel.h)
            a->stats.ms_pass[PASS_SYSCALLS] = (timer_now() - tp) * 1000.0;
            ok = ok && vm_analyze(a, opts);         // bytecode methods of mixed images (.NET IL next to x86), Func.isa
            tp = timer_now();
            ok = ok && dynimport_scan(a);           // GetProcAddress / dlsym / API hashes (dynimport.h); keeps func ids: after vm
            a->stats.ms_pass[PASS_DYNIMPORTS] = (timer_now() - tp) * 1000.0;
        }
        vec_free(&crypto_data.hits);
        job_wait(&free_job);
        if (ok) name_entry_main(a);
    }
    if (!ok) {
        analysis_free(a);
        return false;
    }
    a->stats.ms_total = (timer_now() - t0 - preview_s) * 1000.0;
    set_phase(&b, AP_DONE);
    return true;
}

void analysis_free(Analysis* a) {
    arena_free(&a->arena);
    *a = {};
}

// ---- queries ---------------------------------------------------------------------------------------

struct AnDynSlot {
    Rva slot;
    u32 idx;
};

struct AnLookup {
    const Rva* fn_starts;       // compact func_count start RVAs (4B vs 40B Func)
    const u32* fn_page;         // fn_page_count + 1 entries (256B pages: rva >> 8)
    u32 fn_page_count;
    const u32* insn_page;       // insn_page_count + 1 entries (1024B pages: rva >> 10)
    u32 insn_page_count;
    const AnDynSlot* dyn_slots; // open-addressed hash table for an_dynimport_slot (slot == RVA_NONE: empty)
    u32 dyn_slot_mask;          // table size - 1 (0 when empty)
};

void an_build_dynimport_lookup(Analysis* a) {
    if (!a->dynimport_count) return;
    AnLookup* L = a->lookup;
    if (!L) {
        L = arena_push_array<AnLookup>(&a->arena, 1);
        if (!L) return;
        a->lookup = L;
    }
    u32 valid = 0;
    for (u32 i = 0; i < a->dynimport_count; ++i) {
        const DynImport& d = a->dynimports[i];
        if (d.slot != RVA_NONE && (d.name || (d.flags & DIF_ORDINAL) || d.kind == DI_MODULE)) ++valid;
    }
    if (!valid) { L->dyn_slots = nullptr; L->dyn_slot_mask = 0; return; }
    u32 cap = 16;
    while (cap < valid * 2) cap <<= 1;
    AnDynSlot* tbl = arena_push_array_raw<AnDynSlot>(&a->arena, cap);
    if (!tbl) return;
    for (u32 i = 0; i < cap; ++i) tbl[i].slot = RVA_NONE;
    const u32 mask = cap - 1;
    for (u32 i = 0; i < a->dynimport_count; ++i) {
        const DynImport& d = a->dynimports[i];
        if (d.slot == RVA_NONE || (!d.name && !(d.flags & DIF_ORDINAL) && d.kind != DI_MODULE)) continue;
        u32 s = (d.slot * 2654435761u) & mask;
        while (tbl[s].slot != RVA_NONE && tbl[s].slot != d.slot) s = (s + 1) & mask;
        if (tbl[s].slot == RVA_NONE) tbl[s] = { d.slot, i };     // first match wins (matches linear scan)
    }
    L->dyn_slots = tbl;
    L->dyn_slot_mask = mask;
}

const DynImport* an_lookup_dynimport_slot(const Analysis* a, Rva slot) {
    const AnLookup* L = a->lookup;
    if (!L || !L->dyn_slots) return nullptr;
    const u32 mask = L->dyn_slot_mask;
    const AnDynSlot* tbl = L->dyn_slots;
    u32 s = (slot * 2654435761u) & mask;
    for (;;) {
        const Rva k = tbl[s].slot;
        if (k == slot) return &a->dynimports[tbl[s].idx];
        if (k == RVA_NONE) return nullptr;
        s = (s + 1) & mask;
    }
}

void an_build_lookup(Analysis* a) {
    a->lookup = nullptr;
    if (!a->func_count && !a->insn_count && !a->dynimport_count) return;
    AnLookup* L = arena_push_array<AnLookup>(&a->arena, 1);
    if (!L) return;
    const u32 nf = a->func_count;
    if (nf) {
        const u32 max_pg = (a->funcs[nf - 1].start >> 8) + 1;
        if (max_pg <= (1u << 20)) {
            Rva* starts = arena_push_array<Rva>(&a->arena, nf);
            u32* fpage = arena_push_array<u32>(&a->arena, max_pg + 1);
            if (starts && fpage) {
                u32 p = 0;
                const Func* F = a->funcs;
                for (u32 i = 0; i < nf; ++i) {
                    const Rva s = F[i].start;
                    starts[i] = s;
                    const u32 pg = s >> 8;
                    while (p <= pg) fpage[p++] = i;
                }
                while (p <= max_pg) fpage[p++] = nf;
                L->fn_starts = starts;
                L->fn_page = fpage;
                L->fn_page_count = max_pg;
            }
        }
    }
    const u32 ni = a->insn_count;
    if (ni) {
        const u32 max_pg = (a->insns[ni - 1].rva >> 10) + 1;
        if (max_pg <= (1u << 20)) {
            u32* ipage = arena_push_array<u32>(&a->arena, max_pg + 1);
            if (ipage) {
                const Insn* ins = a->insns;
                u32 cur = 0;
                for (u32 pg = 0; pg < max_pg; ++pg) {
                    const Rva target = pg << 10;
                    if (cur < ni && ins[cur].rva < target) {
                        u32 lo = cur;
                        u32 hi = cur + 1024 < ni ? cur + 1024 : ni;
                        if (ins[hi - 1].rva < target) hi = ni;
                        while (lo < hi) {
                            const u32 mid = (lo + hi) >> 1;
                            if (ins[mid].rva < target) lo = mid + 1;
                            else hi = mid;
                        }
                        cur = lo;
                    }
                    ipage[pg] = cur;
                }
                ipage[max_pg] = ni;
                L->insn_page = ipage;
                L->insn_page_count = max_pg;
            }
        }
    }
    a->lookup = L;
    if (a->dynimport_count) an_build_dynimport_lookup(a);
}

u32 an_insn_lower_bound(const Analysis* a, Rva rva) {
    u32 lo = 0, hi = a->insn_count;
    if (const AnLookup* L = a->lookup; L && L->insn_page) {
        const u32 pg = rva >> 10;
        if (pg >= L->insn_page_count) return hi;
        lo = L->insn_page[pg];
        hi = L->insn_page[pg + 1];
    }
    const Insn* ins = a->insns;
    while (lo < hi) {
        const u32 mid = (lo + hi) >> 1;
        if (ins[mid].rva < rva) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}

const SigHit* an_sig_at(const Analysis* a, Rva rva) {
    u32 lo = 0, hi = a->sig_hit_count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (a->sig_hits[mid].rva < rva) lo = mid + 1;
        else hi = mid;
    }
    return lo < a->sig_hit_count && a->sig_hits[lo].rva == rva ? &a->sig_hits[lo] : nullptr;
}

u32 an_insn_at(const Analysis* a, Rva rva) {
    const u32 i = an_insn_lower_bound(a, rva);
    return i < a->insn_count && a->insns[i].rva == rva ? i : NONE;
}

u32 an_insn_containing(const Analysis* a, Rva rva) {
    const u32 mem = a->prog->img.mem_size;
    if (rva >= mem || !(a->bytes[rva] & (BF_CODE | BF_CODE_TAIL))) return NONE;
    for (u32 back = 0; back < 15 && back <= rva; ++back)
        if (a->bytes[rva - back] & BF_CODE) return an_insn_at(a, rva - back);
    return NONE;
}

u32 an_func_at(const Analysis* a, Rva rva) {
    if (a->bytes && rva < a->prog->img.mem_size && !(a->bytes[rva] & BF_FUNC_START)) return NONE;
    if (const AnLookup* L = a->lookup; L && L->fn_page) {
        const u32 pg = rva >> 8;
        if (pg >= L->fn_page_count) return NONE;
        u32 lo = L->fn_page[pg];
        const u32 hi = L->fn_page[pg + 1];
        const Rva* s = L->fn_starts;
        while (lo < hi) {
            const Rva v = s[lo];
            if (v >= rva) return v == rva ? lo : NONE;
            ++lo;
        }
        return NONE;
    }
    u32 lo = 0, hi = a->func_count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (a->funcs[mid].start < rva) lo = mid + 1;
        else hi = mid;
    }
    return lo < a->func_count && a->funcs[lo].start == rva ? lo : NONE;
}

u32 an_func_containing(const Analysis* a, Rva rva) {
    const u32 i = an_insn_containing(a, rva);
    return i == NONE ? NONE : a->blocks[a->insns[i].block].func;
}

u32 seg_runs_cs(const SegRun* runs, u32 n, Rva rva) {
    u32 lo = 0, hi = n;                 // last run starting at or before rva
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (runs[mid].start <= rva) lo = mid + 1;
        else hi = mid;
    }
    return lo && rva < runs[lo - 1].end ? runs[lo - 1].cs_base : NO_CS;
}

u64 an_cs_base(const Analysis* a, Rva rva) {
    const u32 cs = seg_runs_cs(a->seg_runs, a->seg_run_count, rva);
    return cs == NO_CS ? X86_CS_UNKNOWN : cs;
}

u8 an_isa_at(const Analysis* a, Rva rva) {
    if (a && a->isa_run_count) {
        u32 lo = 0, hi = a->isa_run_count;
        while (lo < hi) {
            const u32 mid = (lo + hi) / 2;
            if (a->isa_runs[mid].rva <= rva) lo = mid + 1;
            else hi = mid;
        }
        if (lo) {
            const IsaRange& r = a->isa_runs[lo - 1];
            if (rva - r.rva < r.size) return r.isa;
        }
    }
    return a && a->prog ? image_isa_at(&a->prog->img, rva) : ISA_X64;
}

u32 an_string_at(const Analysis* a, Rva rva) {
    u32 lo = 0, hi = a->string_count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (a->strings[mid].rva < rva) lo = mid + 1;
        else hi = mid;
    }
    return lo < a->string_count && a->strings[lo].rva == rva ? lo : NONE;
}

u32 an_xrefs_to(const Analysis* a, Rva rva, u32* first) {
    u32 lo = 0, hi = a->xref_count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (a->xrefs[mid].to < rva) lo = mid + 1;
        else hi = mid;
    }
    u32 n = 0;
    while (lo + n < a->xref_count && a->xrefs[lo + n].to == rva) ++n;
    *first = lo;
    return n;
}

u32 an_xrefs_from(const Analysis* a, Rva rva, u32* first) {
    u32 lo = 0, hi = a->xref_count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (a->xrefs[a->xrefs_by_from[mid]].from < rva) lo = mid + 1;
        else hi = mid;
    }
    u32 n = 0;
    while (lo + n < a->xref_count && a->xrefs[a->xrefs_by_from[lo + n]].from == rva) ++n;
    *first = lo;
    return n;
}

const char* xref_kind_name(u8 kind) {
    static const char* const names[] = { "call", "jump", "read", "write", "offset", "data" };
    return kind < ARRAY_COUNT(names) ? names[kind] : "?";
}

// ---- names -----------------------------------------------------------------------------------------

static u64 va_of(const Analysis* a, Rva rva) { return a->prog->img.base + rva; }

// snprintf(buf, cap, "<prefix>%llX", va) without printf: the listing and the formatter name every label this way.
static const char* hex_name(char* buf, u32 cap, const char* prefix, u64 va) {
    const u32 plen = (u32)strlen(prefix);
    if (cap < plen + 17) {
        snprintf(buf, cap, "%s%llX", prefix, (unsigned long long)va);
        return buf;
    }
    memcpy(buf, prefix, plen);
    u32 digits = 1;
    while (digits < 16 && va >> (digits * 4)) ++digits;
    for (u32 i = plen + digits; i-- > plen; va >>= 4) buf[i] = "0123456789ABCDEF"[va & 15];
    buf[plen + digits] = 0;
    return buf;
}

const char* an_func_name(const Analysis* a, u32 func, char* buf, u32 cap) {
    const Func& f = a->funcs[func];
    if (f.name) return f.name;
    if (const Symbol* s = program_symbol_at(a->prog, f.start)) return s->display;
    return hex_name(buf, cap, "sub_", va_of(a, f.start));
}

static u32 string_char(const Analysis* a, const StrLit& s, u32 i) {
    const u8* p = a->prog->img.mem + s.rva;
    return s.enc == STR_UTF16 ? p[i * 2] : p[i];
}

// IDA-style string label: "a" + the words capitalized ("Can't open %s" -> aCantOpenS).
static const char* string_name(const Analysis* a, const StrLit& s, char* buf, u32 cap) {
    u32 n = 0;
    if (cap < 8) return nullptr;
    buf[n++] = 'a';
    bool word_start = true;
    for (u32 i = 0; i < s.len && n + 1 < cap && n < 25; ++i) {
        const u32 c = string_char(a, s, i);
        const bool alnum = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
        if (!alnum) { word_start = true; continue; }
        buf[n++] = (char)(word_start && c >= 'a' && c <= 'z' ? c - 32 : c);
        word_start = false;
    }
    if (n == 1) snprintf(buf, cap, "str_%llX", (unsigned long long)va_of(a, s.rva));
    else buf[n] = 0;
    return buf;
}

const char* an_name_at(const Analysis* a, Rva rva, char* buf, u32 cap) {
    if (rva >= a->prog->img.mem_size) return nullptr;
    const u8 flags = a->bytes[rva];
    if (flags & BF_FUNC_START) {
        const u32 f = an_func_at(a, rva);
        if (f != NONE) return an_func_name(a, f, buf, cap);
    }
    if (const Symbol* s = program_symbol_at(a->prog, rva)) return s->display;
    if (a->crypto_count)
        if (const char* c = an_crypto_label(a, rva)) return c;
    if (a->label_count)
        if (const char* label = an_label_at(a, rva)) return label;
    if ((flags & BF_XREF_TO) && a->dynimport_count)
        if (const DynImport* d = an_dynimport_slot(a, rva)) {     // pointer global filled by GetProcAddress & co.
            if (d->kind == DI_MODULE) {
                const char* lib = d->lib ? d->lib : "lib";
                const char* leaf = lib;
                for (const char* p = lib; *p; ++p)
                    if (*p == '\\' || *p == '/') leaf = p + 1;
                const char* dot = strrchr(leaf, '.');
                snprintf(buf, cap, "hmod_%.*s", dot ? (int)(dot - leaf) : (int)strlen(leaf), leaf);
            } else if (d->name) {
                snprintf(buf, cap, "dyn_%s", d->name);
            } else if (d->flags & DIF_ORDINAL) {
                snprintf(buf, cap, "dyn_ord_%u", (unsigned)d->ordinal);
            } else {
                const char* lib = d->lib ? d->lib : "lib";
                const char* leaf = lib;
                for (const char* p = lib; *p; ++p)
                    if (*p == '\\' || *p == '/') leaf = p + 1;
                const char* dot = strrchr(leaf, '.');
                snprintf(buf, cap, "hmod_%.*s", dot ? (int)(dot - leaf) : (int)strlen(leaf), leaf);
            }
            return buf;
        }
    if ((flags & BF_CODE) && (flags & BF_BLOCK_START)) return hex_name(buf, cap, "loc_", va_of(a, rva));
    if (flags & BF_STRING) {
        const u32 s = an_string_at(a, rva);
        if (s != NONE) return string_name(a, a->strings[s], buf, cap);
    }
    if (flags & BF_XREF_TO) return hex_name(buf, cap, "data_", va_of(a, rva));
    return nullptr;
}

u32 an_string_text(const Analysis* a, u32 str, char* buf, u32 cap) {
    const StrLit& s = a->strings[str];
    u32 n = 0;
    if (cap < 8) { if (cap) buf[0] = 0; return 0; }
    for (u32 i = 0; i < s.len; ++i) {
        const u32 c = string_char(a, s, i);
        const char* esc = c == '\n' ? "\\n" : c == '\r' ? "\\r" : c == '\t' ? "\\t" : c == '"' ? "\\\"" : c == '\\' ? "\\\\" : nullptr;
        const u32 need = esc ? 2 : 1;
        if (n + need + 4 >= cap) { memcpy(buf + n, "...", 3); n += 3; break; }
        if (esc) { buf[n++] = esc[0]; buf[n++] = esc[1]; }
        else buf[n++] = (char)c;
    }
    buf[n] = 0;
    return n;
}

// Formatter callback. The name has to outlive the call only until Zydis copies it, but one instruction can
// print two addresses, so names rotate through a few per-thread buffers.
static const char* an_symbolize(void* user, u64 va) {
    const Analysis* a = (const Analysis*)user;
    thread_local char bufs[4][256];
    thread_local u32 next;
    const Rva rva = image_rva(&a->prog->img, va);
    if (rva == RVA_NONE) return nullptr;
    char* buf = bufs[next++ & 3];
    return an_name_at(a, rva, buf, sizeof(bufs[0]));
}

u32 an_format_insn(const Analysis* a, Rva rva, char* buf, u32 cap) {
    const Image* img = &a->prog->img;
    if (rva >= img->mem_size) { snprintf(buf, cap, "??"); return 0; }
    if (an_is_vm_code(a, rva)) {            // bytecode: the ISA table (fmt/vm/isa.h)
        IsaCtx c;
        const u8 isa = isa_ctx_at(img, rva, &c);
        return isa_format_text(&c, isa, rva, buf, cap, an_symbolize, (void*)a);
    }
    const u32 left = img->mem_size - rva;
    const u8 isa = an_isa_at(a, rva);
    if (isa_is_arm(isa))
        return arch_format(isa, img->mem + rva, left < 4 ? left : 4, img->base + rva, buf, cap, an_symbolize, (void*)a);
    return x86_format_cs(img->arch, img->mem + rva, left < 15 ? left : 15, img->base + rva, an_cs_base(a, rva), buf, cap,
                         an_symbolize, (void*)a);
}

Rva an_resolve(const Analysis* a, const char* text) {
    while (*text == ' ') ++text;
    const char* hex = text;
    if (!strncmp(text, "sub_", 4) || !strncmp(text, "loc_", 4)) hex = text + 4;
    else if (!strncmp(text, "data_", 5)) hex = text + 5;
    char* end = nullptr;
    const u64 va = _strtoui64(hex, &end, 16);
    if (end && end != hex && (!*end || *end == ' ')) return image_rva(&a->prog->img, va);
    if (const Symbol* s = program_symbol_named(a->prog, text)) return s->rva;
    for (u32 f = 0; f < a->func_count; ++f)
        if (a->funcs[f].name && !strcmp(a->funcs[f].name, text)) return a->funcs[f].start;
    for (u32 c = 0; c < a->crypto_count; ++c)
        if (a->crypto[c].kind == CRYPTO_DATA && !strcmp(a->crypto[c].name, text)) return a->crypto[c].rva;
    return RVA_NONE;
}

const char* func_flag_letters(u32 flags, char* buf, u32 cap) {
    static const struct { u32 flag; char c; } letters[] = {
        { FN_ENTRY, 'E' }, { FN_EXPORT, 'X' }, { FN_PDATA, 'P' }, { FN_CALL, 'C' }, { FN_TLS, 'T' }, { FN_GUARD, 'G' },
        { FN_SEH, 'S' }, { FN_DATA_PTR, 'D' }, { FN_JUMP, 'B' }, { FN_SYMBOL, 'Y' }, { FN_PDB, 'R' }, { FN_USER, 'U' }, { FN_DEBUG, 'W' }, { FN_SIG, 'L' },
        { FN_GAP, 'A' }, { FN_VTABLE, 'V' }, { FN_EH, 'H' }, { FN_ORPHAN, 'O' }, { FN_NORETURN, 'N' }, { FN_THUNK, 'J' },
    };
    u32 n = 0;
    for (u32 i = 0; i < ARRAY_COUNT(letters) && n + 1 < cap; ++i)
        if (flags & letters[i].flag) buf[n++] = letters[i].c;
    if (cap) buf[n] = 0;
    return buf;
}
