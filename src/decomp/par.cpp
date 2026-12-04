// Parallel whole-program decompilation (decomp.h, trace.h): worker threads record traces of the functions ahead of
// the main thread, each with its own root decompiler, summary table and a view of the main thread's type cache; the
// main thread replays them in function order and is the only one that writes the shared state and the output.
#include "decomp/trace.h"
#include "core/jobs.h"
#include "core/profile.h"
#include "core/timer.h"
#include "ir/x86_code.h"
#include <windows.h>
#include <stdlib.h>
#include <string.h>

namespace {
constexpr u32 PAR_MIN_FUNCS = 64;           // fewer: not worth the threads
constexpr u32 PAR_SLOTS_PER_WORKER = 12;    // functions in flight ahead of the main thread, per worker
constexpr u32 PAR_MAX_REDO = 2;             // a function is speculated again at most this often (fast PIR-reuse redo)
constexpr u32 PAR_REDO_FROM = 2;            // ... when the main thread is still this far away
constexpr u64 PAR_WORKER_CODE = 16ull << 20;    // loaded code kept per worker (the main thread keeps the default)

enum : u8 { SLOT_FREE, SLOT_BUSY, SLOT_DONE, SLOT_TAKEN };

struct ParWorker {
    DecompPar* p;
    Job job;
    Decompiler d;
    DecompTypeCache* view;
    DcSumSpec spec;
    u32* seen;                              // DcTrace.seen
    u32 gen;
    DecompOut out;
    DcTrace spare;                          // a function speculated again goes here first
    Arena memos;                            // the memos it publishes
    bool init;
};
}  // namespace

struct DecompPar {
    Decompiler* main;
    const Analysis* an;
    u32 count;
    SRWLOCK lock;
    CONDITION_VARIABLE more;                // workers: the window moved, or stop
    CONDITION_VARIABLE done;                // main thread: a trace is finished
    u32 next;                               // next function to speculate
    u32 head;                               // next function the main thread takes
    u32 window;
    DcTrace* slot;                          // function i in slot i % window
    u8* state;
    u8* redoing;                            // per slot: a worker speculates it again (into its spare trace)
    u32* callee_q;                          // bounded pre-speculation queue of hot uncached direct callees
    u32 cq_head, cq_tail, cq_cap, cq_scan;
    bool stop;
    bool main_waiting;
    u32 workers_waiting;
    DWORD main_thread;
    ParWorker* w;
    u32 nw;
    DcSumSpec spec;                         // the main thread's (shared results, memos)
    DcTrace none;                           // the main thread's trace when there is no speculated one (memos only)
    Arena arena;                            // the main thread's shared summary results
    DecompTypeCache* guess;                 // inlining bodies the workers made
    DecompParStats st;
    f64 ms_adopt, ms_ref;
    u64 redos;
};

// Speculates function `i` into `t` (`since`: the main thread's head when it starts; `redone`: times before;
// `prev`: immutable prior trace of `i` on a redo whose saved PIR may be reused).
static void run(ParWorker* w, u32 i, DcTrace* t, u32 since, u32 redone, const DcTrace* prev = nullptr) {
    dc_trace_clear(t);
    t->redone = redone;
    t->since = since + 1;
    t->func = i;
    t->seen = w->seen;
    t->gen = &w->gen;
    w->d.tr = t;
    w->d.tr_mode = DTM_RECORD;
    w->d.tr_kind = DRK_TOP;
    w->d.tr_redo_pir = prev;
    const bool ok = decomp_function(&w->d, i, 0, &w->out);
    w->d.tr_redo_pir = nullptr;
    if (!ok || t->bad) t->bad = true;
    else decomp_join(&w->out, &t->text);
    u32 nr;
    const DcTypeRead* r = decomp_types_view_reads(w->view, &nr);
    t->reads.count = 0;
    if (!vec_reserve(&t->reads, nr)) t->bad = true;
    else if (nr) memcpy(t->reads.data, r, nr * sizeof(DcTypeRead));
    t->reads.count = t->bad ? 0 : nr;
    w->d.tr = nullptr;
    decomp_types_view_reset(w->view);       // its bodies belong to the trace now
}

// Scans upcoming functions [lo, hi) for uncached small direct callees not yet claimed or memoized.
static u32 scan_upcoming_callees(const DecompPar* p, u32 lo, u32 hi, u32* out, u32 cap) {
    const Analysis* a = p->an;
    u32 nout = 0;
    for (u32 f = lo; f < hi && nout < cap; ++f) {
        const Func& fn = a->funcs[f];
        for (u32 b = 0; b < fn.block_count && nout < cap; ++b) {
            const Block& blk = a->blocks[fn.first_block + b];
            for (u32 i = 0; i < blk.insn_count && nout < cap; ++i) {
                const Insn& in = a->insns[blk.first_insn + i];
                if (in.target == RVA_NONE ||
                    (in.flow != FLOW_CALL && in.flow != FLOW_CALL_NORET && in.flow != FLOW_JMP && in.flow != FLOW_JCC))
                    continue;
                const u32 g = an_func_at(a, in.target);
                if (g == NONE || g == f || g >= p->count) continue;
                if (!isa_is_native(a->funcs[g].isa) || a->funcs[g].insn_count > IPT_MAX_INSNS) continue;
                if (decomp_types_is_done(p->main->opt.types, g)) continue;
                if (dc_observe(&p->spec.memo[(size_t)g * 2])) continue;
                if (p->spec.infer_claim[(size_t)g * 2].load(std::memory_order_relaxed)) continue;
                bool dup = false;
                for (u32 k = 0; k < nout; ++k)
                    if (out[k] == g) { dup = true; break; }
                if (!dup) out[nout++] = g;
            }
        }
    }
    return nout;
}

// Pre-speculates one direct callee at nest 1 (DRK_INFER) into `w->spare`, publishing its memo (and PIR snapshot).
static void pre_spec_callee(ParWorker* w, u32 callee) {
    dc_trace_clear(&w->spare);
    w->spare.func = callee;
    w->spare.seen = w->seen;
    w->spare.gen = &w->gen;
    Decompiler nd;
    if (decomp_init_nested(&nd, &w->d, &w->d.opt)) {
        nd.tr = &w->spare;
        nd.tr_mode = DTM_RECORD;
        nd.tr_kind = DRK_INFER;
        decomp_function(&nd, callee, DF_TYPES_ONLY, nd.tmp_out);
        decomp_free(&nd);
    }
    decomp_types_view_reset(w->view);
}

static void worker_main(void* arg) {
    ParWorker* w = (ParWorker*)arg;
    DecompPar* p = w->p;
    if (GetCurrentThreadId() == p->main_thread) return;     // no thread: the main thread does everything itself
    AcquireSRWLockExclusive(&p->lock);
    for (;;) {
        // Populate the bounded callee pre-speculation queue from upcoming window functions when ahead of main.
        if (!p->stop && p->next < p->count && p->next >= p->head + p->nw &&
            (p->cq_tail - p->cq_head) < p->cq_cap / 2) {
            if (p->cq_scan < p->next) p->cq_scan = p->next;
            if (p->cq_scan < p->count && p->cq_scan < p->head + p->window) {
                const u32 scan_lo = p->cq_scan;
                u32 scan_hi = p->head + p->window;
                if (scan_hi > p->count) scan_hi = p->count;
                if (scan_hi > scan_lo + 8) scan_hi = scan_lo + 8;
                p->cq_scan = scan_hi;
                ReleaseSRWLockExclusive(&p->lock);
                u32 cands[64];
                const u32 nc = scan_upcoming_callees(p, scan_lo, scan_hi, cands, 64);
                AcquireSRWLockExclusive(&p->lock);
                if (!p->stop && nc) {
                    u32 pushed = 0;
                    for (u32 k = 0; k < nc && (p->cq_tail - p->cq_head) < p->cq_cap; ++k) {
                        p->callee_q[p->cq_tail++ % p->cq_cap] = cands[k];
                        ++pushed;
                    }
                    if (pushed && p->workers_waiting) WakeAllConditionVariable(&p->more);
                }
            }
        }
        // a finished guess the main thread's later writes made out of date (nearest first), else a hot callee, else next
        u32 i = NONE;
        u32 pre_callee = NONE;
        bool redo = false;
        while (!p->stop && i == NONE && pre_callee == NONE) {
            if (p->next >= p->head + p->nw * 2 || p->next >= p->count) {
                for (u32 j = p->head + PAR_REDO_FROM; j < p->next && j < p->head + PAR_REDO_FROM + p->nw && i == NONE; ++j) {
                    const u32 s = j % p->window;
                    const DcTrace& t = p->slot[s];
                    if (p->state[s] == SLOT_DONE && !p->redoing[s] && !t.bad && t.redone < PAR_MAX_REDO &&
                        decomp_types_view_stale(p->main->opt.types, t.reads.data, t.reads.count, t.since))
                        i = j;
                }
            }
            redo = i != NONE;
            if (i == NONE && p->next < p->count && p->next >= p->head + p->nw) {
                while (p->cq_head != p->cq_tail) {
                    const u32 g = p->callee_q[p->cq_head++ % p->cq_cap];
                    if (p->spec.infer_claim[(size_t)g * 2].exchange(1, std::memory_order_acq_rel) == 0 &&
                        !dc_observe(&p->spec.memo[(size_t)g * 2]) && !decomp_types_is_done(p->main->opt.types, g)) {
                        pre_callee = g;
                        break;
                    }
                }
            }
            if (i == NONE && pre_callee == NONE && p->next < p->count && p->next < p->head + p->window && !p->redoing[p->next % p->window])
                i = p->next++;
            if (i == NONE && pre_callee == NONE && p->next >= p->count) break;
            if (i == NONE && pre_callee == NONE) {
                ++p->workers_waiting;
                SleepConditionVariableSRW(&p->more, &p->lock, INFINITE, 0);
                --p->workers_waiting;
            }
        }
        if (pre_callee != NONE) {
            ReleaseSRWLockExclusive(&p->lock);
            pre_spec_callee(w, pre_callee);
            AcquireSRWLockExclusive(&p->lock);
            continue;
        }
        if (i == NONE) break;
        const u32 s = i % p->window;
        const u32 since = p->head;
        if (redo) {
            // into the worker's spare trace: the main thread may take the old one meanwhile instead of waiting.
            // Because p->redoing[s] prevents slot s from being reused by a later p->next, p->slot[s].pir stays immutable.
            p->redoing[s] = 1;
            ++p->redos;
            const u32 redone = p->slot[s].redone + 1;
            const DcTrace* prev = &p->slot[s];
            ReleaseSRWLockExclusive(&p->lock);
            run(w, i, &w->spare, since, redone, prev);
            AcquireSRWLockExclusive(&p->lock);
            p->redoing[s] = 0;
            if (p->state[s] == SLOT_DONE && p->slot[s].func == i) {
                const DcTrace old = p->slot[s];
                p->slot[s] = w->spare;
                w->spare = old;
            }
            if (p->workers_waiting) WakeConditionVariable(&p->more);
            continue;
        }
        p->state[s] = SLOT_BUSY;
        ReleaseSRWLockExclusive(&p->lock);
        run(w, i, &p->slot[s], since, 0);
        AcquireSRWLockExclusive(&p->lock);
        p->state[s] = SLOT_DONE;
        if (p->main_waiting && i == p->head) WakeConditionVariable(&p->done);
    }
    ReleaseSRWLockExclusive(&p->lock);
    // its own resources go here, in parallel with the others (nothing else refers to them)
    decomp_free(&w->d);
    w->init = false;
    decomp_out_free(&w->out);
}

DecompPar* decomp_par_start(Decompiler* d, u32 threads) {
    const Analysis* a = d->an;
    if (threads < 2 || d->root || !d->opt.types || !d->sums || a->prog->img.vm || a->func_count < PAR_MIN_FUNCS) return nullptr;
    for (u32 i = 0; i < a->func_count; ++i)
        if (!isa_is_native(a->funcs[i].isa)) return nullptr;
    if (code_cookie_candidates(a) > 1) return nullptr;      // which one counts would depend on the order
    DecompPar* p = (DecompPar*)calloc(1, sizeof(DecompPar));
    if (!p) return nullptr;
    p->main = d;
    p->an = a;
    p->count = a->func_count;
    p->nw = threads - 1;
    p->window = p->nw * PAR_SLOTS_PER_WORKER;
    p->main_thread = GetCurrentThreadId();
    InitializeSRWLock(&p->lock);
    InitializeConditionVariable(&p->more);
    InitializeConditionVariable(&p->done);
    p->slot = (DcTrace*)calloc(p->window, sizeof(DcTrace));
    p->state = (u8*)calloc(p->window, 1);
    p->redoing = (u8*)calloc(p->window, 1);
    p->cq_cap = p->window * 8;
    p->callee_q = (u32*)calloc(p->cq_cap, sizeof(u32));
    p->w = (ParWorker*)calloc(p->nw, sizeof(ParWorker));
    p->spec.count = a->func_count;
    p->spec.shared = (DcSumShared**)calloc(a->func_count, sizeof(DcSumShared*));
    p->spec.memo = (DcTrace**)calloc((size_t)a->func_count * 2, sizeof(DcTrace*));
    p->spec.infer_claim = (std::atomic<u8>*)calloc((size_t)a->func_count * 2, sizeof(std::atomic<u8>));
    dc_trace_clear(&p->none);
    p->spec.arena = arena_init(&p->arena, 64 * GiB) ? &p->arena : nullptr;
    p->guess = decomp_types_new(a);
    bool ok = p->slot && p->state && p->redoing && p->callee_q && p->w && p->spec.shared && p->spec.memo &&
              p->spec.infer_claim && p->guess;
    // bodies made with other options go now: nobody frees a body a worker may read from here on
    if (ok) dc_types_body_purge(d->opt.types, decomp_options_key(&d->opt));
    ok = ok && decomp_types_track(d->opt.types, 0);
    for (u32 k = 0; k < p->nw && ok; ++k) {
        ParWorker* w = &p->w[k];
        w->p = p;
        w->view = decomp_types_view_new(d->opt.types, p->guess);
        w->seen = (u32*)calloc(a->func_count, sizeof(u32));
        if (!arena_init(&w->memos, 64 * GiB)) { ok = false; break; }
        DecompOptions opt = d->opt;
        opt.types = w->view;
        opt.threads = 1;
        ok = w->view && w->seen && decomp_init(&w->d, a, &opt);
        w->init = ok;
        if (!ok) break;
        w->spec = p->spec;                  // the same shared results and memos, plus the main thread's table
        w->spec.base = d->sums;
        w->spec.arena = &w->memos;
        w->d.spec = &w->spec;
        w->d.code_budget = PAR_WORKER_CODE;
    }
    if (!ok) {
        decomp_par_stop(p, nullptr);
        return nullptr;
    }
    // first uses of the callbacks that set things up lazily (workspace links behind the name callback)
    char buf[256];
    decomp_name(d, 0, false, buf, sizeof(buf));        // (the image header: no user name there)
    d->spec = &p->spec;
    for (u32 k = 0; k < p->nw; ++k) job_start(&p->w[k].job, worker_main, &p->w[k]);
    return p;
}

// The trace of function `i` once it is finished, or null (the main thread decompiles it alone).
static DcTrace* take(DecompPar* p, u32 i) {
    if (i != p->head || i >= p->count) return nullptr;
    AcquireSRWLockExclusive(&p->lock);
    if (p->next <= i) p->next = i + 1;      // not started yet: no worker gets it any more
    DcTrace* t = nullptr;
    const u32 s = i % p->window;
    if (p->state[s] != SLOT_FREE) {
        if (p->state[s] != SLOT_DONE) {
            p->main_waiting = true;
            while (p->state[s] != SLOT_DONE) SleepConditionVariableSRW(&p->done, &p->lock, INFINITE, 0);
            p->main_waiting = false;
        }
        p->state[s] = SLOT_TAKEN;
        t = &p->slot[s];
    }
    ReleaseSRWLockExclusive(&p->lock);
    return t;
}

static void release(DecompPar* p, u32 i) {
    if (i != p->head) return;
    AcquireSRWLockExclusive(&p->lock);
    p->state[i % p->window] = SLOT_FREE;
    p->head = i + 1;
    if (p->workers_waiting) WakeConditionVariable(&p->more);
    ReleaseSRWLockExclusive(&p->lock);
}

bool decomp_par_text(DecompPar* p, u32 func, DecompOut* out, Vec<char>* text) {
    Decompiler* d = p->main;
    decomp_types_track(d->opt.types, func + 1);
    const f64 t0 = timer_now();
    DcTrace* t = take(p, func);
    const f64 t1 = timer_now();
    d->tr = t && !t->bad ? t : &p->none;
    d->tr_mode = DTM_REPLAY;
    d->tr_kind = DRK_TOP;
    d->tr_adopted = 0;
    const bool ok = decomp_function(d, func, 0, out);
    ++p->st.funcs;
    if (ok && d->tr != &p->none && d->tr_adopted) {
        const Vec<char> v = *text;          // the worker's text; the slot keeps the buffer
        *text = t->text;
        t->text = v;
        ++p->st.adopted;
    } else {
        if (ok) decomp_join(out, text);
        if (d->tr != &p->none) ++p->st.refed;
        else ++p->st.live;
    }
    if (d->tr != &p->none) p->st.nested += t->replayed - (d->tr_adopted ? 1 : 0);
    p->st.memos += d->tr->memo_taken;
    p->none.memo_taken = 0;
    d->tr = nullptr;
    d->tr_mode = DTM_OFF;
    release(p, func);
    p->st.ms_wait += (t1 - t0) * 1000.0;
    const f64 work_ms = (timer_now() - t1) * 1000.0;
    p->st.ms_work += work_ms;
    if (d->tr_adopted) p->ms_adopt += work_ms;
    else p->ms_ref += work_ms;
    return ok;
}

void decomp_par_stop(DecompPar* p, DecompParStats* stats) {
    if (!p) return;
    AcquireSRWLockExclusive(&p->lock);
    p->stop = true;
    WakeAllConditionVariable(&p->more);
    ReleaseSRWLockExclusive(&p->lock);
    for (u32 k = 0; p->w && k < p->nw; ++k)         // all of them first: one may replay another's memo
        if (p->w[k].job.fn) job_wait(&p->w[k].job);
    for (u32 k = 0; p->w && k < p->nw; ++k) {
        ParWorker* w = &p->w[k];
        if (w->init) decomp_free(&w->d);
        decomp_types_free(w->view);
        decomp_out_free(&w->out);
        dc_trace_free(&w->spare);
        free(w->seen);
        arena_free(&w->memos);
    }
    for (u32 s = 0; p->slot && s < p->window; ++s) dc_trace_free(&p->slot[s]);
    decomp_types_free(p->guess);
    if (p->main->spec == &p->spec) p->main->spec = nullptr;
    dc_sum_shared_free(&p->spec);
    dc_memo_free_all(&p->spec);
    free(p->spec.infer_claim);
    p->spec.infer_claim = nullptr;
    dc_trace_free(&p->none);
    arena_free(&p->arena);
    prof_count("par:funcs", p->st.funcs);
    prof_count("par:adopted", p->st.adopted);
    prof_count("par:refed", p->st.refed);
    prof_count("par:live", p->st.live);
    prof_count("par:nested", p->st.nested);
    prof_count("par:memos", p->st.memos);
    prof_count("par:ms_wait_x10", (u64)(p->st.ms_wait * 10.0 + 0.5));
    prof_count("par:ms_work_x10", (u64)(p->st.ms_work * 10.0 + 0.5));
    prof_count("par:ms_adopt_x10", (u64)(p->ms_adopt * 10.0 + 0.5));
    prof_count("par:ms_ref_x10", (u64)(p->ms_ref * 10.0 + 0.5));
    prof_count("par:redos", p->redos);
    if (stats) *stats = p->st;
    free(p->w);
    free(p->callee_q);
    free(p->slot);
    free(p->state);
    free(p->redoing);
    free(p);
}

// ---- single-function speculative multi-threaded callee type decompilation ----

struct DcCalleeSpec {
    DcSumSpec spec;
    DcTrace none;
    DecompTypeCache* guess;
    Arena* worker_arenas;
    u32 nw;
};

namespace {
constexpr u32 CALLEE_SPEC_MAX_CANDS = 128;
constexpr u32 CALLEE_SPEC_MAX_WORKERS = 16;
}  // namespace

DcCalleeSpec* decomp_speculate_callees(Decompiler* d, u32 func) {
    const Analysis* a = d->an;
    if (!d->opt.types || !d->sums || d->opt.threads < 2 || d->root || d->tr || d->spec || a->prog->img.vm)
        return nullptr;
    if (func >= a->func_count || !isa_is_native(a->funcs[func].isa)) return nullptr;
    if (code_cookie_candidates(a) > 1) return nullptr;

    // Collect uncached direct callees (<= IPT_MAX_INSNS) and up to IPT_MAX_CALLERS direct callers.
    u32 cands[CALLEE_SPEC_MAX_CANDS];
    u32 ncands = 0;
    auto add_cand = [&](u32 g) {
        if (ncands >= CALLEE_SPEC_MAX_CANDS || g >= a->func_count || g == func) return;
        if (!isa_is_native(a->funcs[g].isa) || a->funcs[g].insn_count > IPT_MAX_INSNS) return;
        if (decomp_types_is_done(d->opt.types, g)) return;
        for (u32 k = 0; k < ncands; ++k)
            if (cands[k] == g) return;
        cands[ncands++] = g;
    };
    const Func& fn = a->funcs[func];
    for (u32 b = 0; b < fn.block_count && ncands < CALLEE_SPEC_MAX_CANDS; ++b) {
        const Block& blk = a->blocks[fn.first_block + b];
        for (u32 i = 0; i < blk.insn_count && ncands < CALLEE_SPEC_MAX_CANDS; ++i) {
            const Insn& in = a->insns[blk.first_insn + i];
            if (in.target == RVA_NONE ||
                (in.flow != FLOW_CALL && in.flow != FLOW_CALL_NORET && in.flow != FLOW_JMP && in.flow != FLOW_JCC))
                continue;
            const u32 g = an_func_at(a, in.target);
            if (g != NONE) add_cand(g);
        }
    }
    u32 first;
    const u32 nx = an_xrefs_to(a, fn.start, &first);
    u32 ncallers = 0;
    for (u32 i = 0; i < nx && ncallers < IPT_MAX_CALLERS; ++i) {
        const Xref& x = a->xrefs[first + i];
        if (x.kind != XREF_CALL) continue;
        const u32 caller = an_func_containing(a, x.from);
        if (caller == NONE || caller == func) continue;
        ++ncallers;
        add_cand(caller);
    }
    if (ncands < 2) return nullptr;

    u32 nw = d->opt.threads - 1;
    if (nw > ncands) nw = ncands;
    if (nw > CALLEE_SPEC_MAX_WORKERS) nw = CALLEE_SPEC_MAX_WORKERS;

    DcCalleeSpec* cs = (DcCalleeSpec*)calloc(1, sizeof(DcCalleeSpec));
    if (!cs) return nullptr;
    cs->nw = nw;
    cs->spec.count = a->func_count;
    cs->spec.shared = (DcSumShared**)calloc(a->func_count, sizeof(DcSumShared*));
    cs->spec.memo = (DcTrace**)calloc((size_t)a->func_count * 2, sizeof(DcTrace*));
    cs->spec.infer_claim = (std::atomic<u8>*)calloc((size_t)a->func_count * 2, sizeof(std::atomic<u8>));
    cs->guess = decomp_types_new(a);
    cs->worker_arenas = (Arena*)calloc(nw, sizeof(Arena));
    if (!cs->spec.shared || !cs->spec.memo || !cs->spec.infer_claim || !cs->guess || !cs->worker_arenas) {
        decomp_speculate_callees_end(d, cs);
        return nullptr;
    }

    if (!decomp_types_is_shared(d->opt.types)) dc_types_body_purge(d->opt.types, decomp_options_key(&d->opt));
    char buf[256];
    decomp_name(d, 0, false, buf, sizeof(buf));

    std::atomic<u32> next_cand{ 0 };
    job_for(nw, 1, nw, [&](u32 lo, u32 hi) {
        for (u32 wi = lo; wi < hi; ++wi) {
            Arena* ar = &cs->worker_arenas[wi];
            if (!ar->base && !arena_init(ar, 1 * GiB)) continue;
            DecompTypeCache* view = decomp_types_view_new(d->opt.types, cs->guess);
            u32* seen = (u32*)calloc(a->func_count, sizeof(u32));
            if (!view || !seen) {
                decomp_types_free(view);
                free(seen);
                continue;
            }
            DecompOptions opt = d->opt;
            opt.types = view;
            opt.threads = 1;
            Decompiler wd;
            if (!decomp_init(&wd, a, &opt)) {
                decomp_types_free(view);
                free(seen);
                continue;
            }
            DcSumSpec wspec = cs->spec;
            wspec.base = d->sums;
            wspec.arena = ar;
            wd.spec = &wspec;
            wd.cookie_check = d->cookie_check;
            wd.code_budget = PAR_WORKER_CODE;
            DcTrace tr = {};
            u32 gen = 0;
            for (;;) {
                const u32 ci = next_cand.fetch_add(1, std::memory_order_relaxed);
                if (ci >= ncands) break;
                const u32 target = cands[ci];
                if (cs->spec.infer_claim[(size_t)target * 2].exchange(1, std::memory_order_acq_rel) != 0) continue;
                if (dc_observe(&cs->spec.memo[(size_t)target * 2])) continue;
                dc_trace_clear(&tr);
                tr.func = target;
                tr.seen = seen;
                tr.gen = &gen;
                Decompiler nd;
                if (decomp_init_nested(&nd, &wd, &wd.opt)) {
                    nd.tr = &tr;
                    nd.tr_mode = DTM_RECORD;
                    nd.tr_kind = DRK_INFER;
                    decomp_function(&nd, target, DF_TYPES_ONLY, nd.tmp_out);
                    decomp_free(&nd);
                }
                decomp_types_view_reset(view);
            }
            dc_trace_free(&tr);
            decomp_free(&wd);
            decomp_types_free(view);
            free(seen);
        }
    });

    dc_trace_clear(&cs->none);
    d->spec = &cs->spec;
    d->tr = &cs->none;
    d->tr_mode = DTM_REPLAY;
    d->tr_kind = DRK_TOP;
    d->tr_node = d->tr_feed = d->tr_stop = d->tr_hint = NONE;
    d->tr_src = nullptr;
    d->tr_live = nullptr;
    d->tr_adopted = 0;
    return cs;
}

void decomp_speculate_callees_end(Decompiler* d, DcCalleeSpec* cs) {
    if (!cs) return;
    if (d->spec == &cs->spec) d->spec = nullptr;
    if (d->tr == &cs->none) {
        d->tr = nullptr;
        d->tr_mode = DTM_OFF;
        d->tr_node = d->tr_feed = d->tr_stop = d->tr_hint = NONE;
        d->tr_src = nullptr;
        d->tr_live = nullptr;
    }
    dc_trace_free(&cs->none);
    decomp_types_free(cs->guess);
    dc_sum_shared_free(&cs->spec);
    dc_memo_free_all(&cs->spec);
    free(cs->spec.infer_claim);
    cs->spec.infer_claim = nullptr;
    if (cs->worker_arenas) {
        for (u32 i = 0; i < cs->nw; ++i) arena_free(&cs->worker_arenas[i]);
        free(cs->worker_arenas);
    }
    free(cs);
}
