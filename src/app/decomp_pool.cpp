#include "app/decomp_pool.h"
#include "app/find.h"
#include "app/ui.h"
#include "core/crash.h"
#include "core/ram_budget.h"
#include "core/timer.h"
#include <windows.h>
#include <intrin.h>
#include <atomic>
#include <malloc.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

constexpr u32 POOL_MAX_THREADS = 16;            // max worker threads in max-speed mode
constexpr u32 POOL_MAX_BG_THREADS = 8;          // max worker threads in background mode
constexpr u32 POOL_BATCH_MAX = 8;               // max functions claimed per cached sweep batch
constexpr u32 POOL_BATCH_INSNS = 512;           // instruction budget per cached sweep batch (keeps hot latency low)
constexpr u32 POOL_STREAM_BATCH_MAX = 32;       // max functions claimed per streaming batch (cuts lock contention)
constexpr u32 POOL_STREAM_BATCH_INSNS = 2048;   // instruction budget per streaming batch (preempted via s_hot_epoch)
constexpr u64 STREAM_CODE_BUDGET = 8 * MiB;     // compact per-worker x86 code cache budget while streaming
constexpr u32 POOL_IL_MAX = 8;                  // functions keeping full IL text at once
constexpr u32 WORKER_IDLE_MS = 5000;            // idle workers release Decompiler after 5 s
constexpr u64 HEAPMIN_THRESHOLD = 32 * MiB;     // call _heapmin() after freeing this much pool memory
constexpr f64 HEAPMIN_MIN_INTERVAL_S = 1.0;     // minimum interval between periodic _heapmin() calls
constexpr f64 BUDGET_CHECK_INTERVAL_S = 0.25;   // periodic budget refresh interval during streaming
constexpr f64 PRESSURE_EVICT_S = 0.25;          // minimum interval between OS-pressure text evictions
constexpr u32 STREAM_TEXT_CAP = 32 * MiB;       // cap on buffered streamed hit line text before draining

// Background pacing only on 1-2 logical CPU machines (on 4+ CPUs, <= half the CPUs at LOWEST priority need no sleep).
constexpr f64 BG_BURST_S = 0.025;
constexpr f64 BG_SLEEP_RATIO = 1.0;
constexpr f64 BG_SLEEP_MAX_S = 0.100;

constexpr u32 HOT_CAP[DCPRIO_COUNT] = { 32, 128, 384, 256 };
constexpr u32 HOT_MAX = 800;
constexpr u32 FRAME_HINT_CAP = 512;

// Thread-safe shared IPT / inline / callee-summary caches per (analysis, key, opts) generation.
struct DcPoolShared {
    DecompTypeCache* types;
    DecompSumCache* sums;
    std::atomic<u32> refs;
};

// Heap-allocated interactive DecompOut plus its LRU/IL metadata (only present for hot/visible functions).
struct DcPoolOut {
    DecompOut out;
    u64 bytes;
    u64 stamp;                                  // LRU timestamp
    u64 il_stamp;
    u32 key;                                    // decomp_ui_key `out` was built with
    u32 il_key;                                 // decomp_ui_key `il` was built with
    u8 has_il;
};

struct DcPoolFunc {
    // Full interactive DecompOut for C listing, Decompiler panel, hover preview (null for >99% of functions).
    // Compact rendered C text for Ctrl+F search lives in DcPoolStore::text (128 KiB columnar Zstd chunks).
    DcPoolOut* out;
    u8 state;                                   // DcPoolState (for compact C text cache)
    u8 refreshing;                              // already DPS_DONE, currently being refreshed for `out` or `il`
};
static_assert(sizeof(DcPoolFunc) == 16, "DcPoolFunc must stay 16 bytes");

struct StreamMatch {
    u32 line;
    Rva rva;
    u32 off;                                    // offset in worker's `stream_buf`
    u32 len;
};

struct DcPoolWorker {
    u32 id;
    HANDLE thread;
    Decompiler dc;
    DcPoolShared* shared;                       // retained ref matching `dc`
    const Analysis* an;                         // `dc` was built for this analysis; null = holds nothing
    u32 key;
    u32 opts;
    u32 trim_gen;                               // last s_trim_gen observed by this worker
    bool ok;
    bool prio_bg;                               // current OS thread priority is LOWEST (background) vs BELOW_NORMAL
    f64 last_work;                              // timer_now() when this worker last finished a batch
    f64 bg_work_acc;                            // 1-2 CPU fallback: accumulated bg burst time (seconds)
    f64 bg_resume_at;                           // 1-2 CPU fallback: next time bg work may resume
};

struct DcPoolBatch {
    DcPoolStore* st;
    const Analysis* an;
    Database* db;
    DcPoolShared* shared;                       // retained for the duration of the batch if fresh
    u32 key;
    u32 opts;
    u32 count;
    u32 funcs[POOL_STREAM_BATCH_MAX];
    bool is_hot;
    bool need_il;
    bool is_refresh;
    bool is_bg;                                 // background sweep batch
    bool is_stream;                             // over RAM/text budget: scan against `stream_q` without caching
    bool has_db_text;                           // UT_NAME or UT_COMMENT non-empty when claimed
    bool want_clone;                            // snapshot of whether to clone DecompOut
    u32 stream_gen;                             // st->stream_gen when claimed
    u32 timing_gen;                             // st->timing_gen when claimed
    FindQuery stream_q;                         // snapshot of active query for unlocked worker scanning
};

struct DcPoolDone {
    u32 func;
    bool processed;
    bool ok;
    u32 entry_off;                              // offset into worker's `batch_entries`
    u32 entry_size;
    u32 line_count, ref_count, text_len;
    u32 sig;
    u32 render_db_ver;
    u32 smatch_first;                           // [smatch_first, smatch_first + smatch_count) in worker's `smatches`
    u32 smatch_count;
    DcPoolOut* cloned;
};

struct DcPoolTrash {
    Vec<DcPoolOut*> outs;
    Vec<void*> raw_bufs;
};

bool same_find_query(const FindQuery& a, const FindQuery& b) {
    return a.match_case == b.match_case && a.byte_count == b.byte_count && !strcmp(a.pat[0], b.pat[0]);
}

void scan_rendered_lines(const FindQuery& q, Rva fstart, const Vec<DcPoolLine>& lines, const Vec<char>& text,
                         Vec<u32>* line_hits, Vec<StreamMatch>* out, Vec<char>* out_text) {
    const u32 nlines = lines.count ? lines.count - 1 : 0;
    if (!nlines) return;
    if (!vec_reserve(line_hits, nlines)) return;
    const u32 nh = find_in_lines(&q, text.data, text.count, lines.data, sizeof(DcPoolLine), nlines, line_hits->data, nlines);
    for (u32 k = 0; k < nh; ++k) {
        const u32 li = line_hits->data[k];
        const u32 a = lines.data[li].off, b = lines.data[li + 1].off;
        const u32 len = b - a;
        const u32 toff = out_text->count;
        if (len) {
            if (!vec_reserve(out_text, toff + len)) continue;
            memcpy(out_text->data + toff, text.data + a, len);
            out_text->count = toff + len;
        }
        vec_push(out, StreamMatch{ li, lines.data[li].lo != RVA_NONE ? lines.data[li].lo : fstart, toff, len });
    }
}

}  // namespace

struct DcPoolStore {
    const Analysis* an;
    Session* ses;
    DcPoolShared* shared;                       // shared IPT + summary caches for current (key, opts)
    u32 key;                                    // decomp_ui_key it was built with
    u32 opts;                                   // decomp_ui_opts()
    u32 db_version;
    u32 sync;                                   // next function to check for user name / comment changes
    DcPoolFunc* funcs;
    DcTextStore text;                           // chunked Zstd compact C text for Ctrl+F search
    u32 count, done, failed, todo, running;
    u32 pick;                                   // background / Ctrl+F sweep cursor
    u64 active_stamp;                           // LRU timestamp for inactive-tab eviction
    bool is_preview;                            // session_is_preview(ses)
    bool analyzing;                             // session_busy(ses) || is_preview: defer full-binary sweeps
    Vec<u32> order;                             // finished / updated cached functions for find.cpp scan_thread

    // Streaming search state when RAM/text budget is full and Ctrl+F C-mode has an active query.
    u32* stream_mark;                           // [count]: == stream_gen when uncached func was streamed
    u32 stream_gen;
    u32 stream_pick;
    u32 stream_done;                            // uncached functions streamed cleanly for `stream_gen`
    u32 stream_running;                         // workers currently streaming for `stream_gen`
    bool stream_latched;                        // latched into streaming mode until headroom recovers or budget changes
    bool stream_exhausted;                      // all uncached functions already claimed/streamed for `stream_gen`
    bool stream_q_valid;
    FindQuery stream_q;
    Vec<DcPoolStreamHit> stream_hits;
    Vec<char> stream_text;
    u32 stream_more;

    // Prioritized hot list committed at the end of each UI frame (ordered by DcPoolPrio, deduplicated).
    u32 hot[HOT_MAX];
    u32 hot_count;
    u32* hot_mark;                              // per function: == hot_gen when currently in `hot`
    u8* hot_prio;                               // per function: DcPoolPrio recorded when hot_mark[f] == hot_gen
    u32 hot_gen;
    u32 il_func;                                // function requested by the IL panel (NONE = none)

    // Change notification stream for clisting_view.
    u32 out_gen;
    Vec<u32> out_events;

    // Per-store byte / IL accounting (so detach updates globals in O(1)).
    u64 out_bytes;
    u32 il_count;

    // Wall-clock (union of active worker intervals) and worker CPU time for the current (key, opts) generation.
    u32 timing_gen;
    u32 timing_workers;
    f64 wall_active_since;
    f64 wall_sec;
    f64 worker_sec;
    f64 cpu_fallback_sec;
    u64 cpu_cycles;
};

static CONDITION_VARIABLE s_cv = CONDITION_VARIABLE_INIT;
static bool s_started, s_quit;
static DcPoolWorker s_workers[POOL_MAX_THREADS];
static u32 s_worker_count;
static u32 s_cpu_count = 1;
static u32 s_bg_max = 1;                        // max background workers for this CPU count (<= POOL_MAX_BG_THREADS)
static u32 s_bg_workers = 1;                    // active workers in background mode (capped by s_worker_limit)
static bool s_bg_throttle;                      // true only on <= 2 logical CPUs
static bool s_bg_paused;                        // true while non-C listing search is actively scanning
static u32 s_active_workers;
static DcPoolStore s_stores[MAX_DOCS];
static DcPoolStore* s_active;                   // active tab's store
static u32 s_waiters;                           // background threads waiting in decomp_pool_wait_unused
static std::atomic<bool> s_stop_batch;          // true during shutdown: abort sweep batches early
static std::atomic<u32> s_hot_epoch;            // bumped when hot work arrives, key resets, or a store detaches
static u64 s_text_bytes;
static u64 s_text_raw_bytes;
static u64 s_out_bytes;
static u64 s_lru_clock;
static u32 s_il_count;
static bool s_find_open;
static const Analysis* s_find_an;
static bool s_find_has_q;
static FindQuery s_find_q;
static bool s_max_speed;
static DcTextCache s_text_cache;                // exclusive/UI-thread LRU decompression cache
static Vec<u8> s_comp_scratch;                  // reusable wire buffer for synchronous chunk compression
static DcTextCompScratch s_comp_state;          // reusable Zstd compression scratch for synchronous seals

// Dynamic RAM budget state (updated via ram_budget_compute).
static u64 s_text_budget;
static u64 s_out_budget;
static u64 s_worker_code_budget = 16 * MiB;
static u32 s_worker_limit = 1;
static u64 s_proc_bytes;
static u64 s_target_bytes;
static u64 s_sweep_stop_bytes;
static u32 s_unloaded_total;
static u64 s_freed_since_heapmin;
static std::atomic<bool> s_heapmin_pending;
static std::atomic<bool> s_heapmin_force;
static std::atomic<u64> s_last_heapmin_ms;
static f64 s_last_budget_check;
static u64 s_out_pinned_floor;                  // s_out_bytes when evict_outs found 0 evictable entries (0 = unknown)
static bool s_budget_evict_pending;
static bool s_budget_evict_force;
static f64 s_last_pressure_evict;
static u32 s_trim_gen;

// Per-frame hint staging buffers (UI thread only).
static Session* s_frame_ses;
static Rva s_frame_cursor;
static u32 s_frame_hints[DCPRIO_COUNT][FRAME_HINT_CAP];
static u32 s_frame_hint_count[DCPRIO_COUNT];
static u32 s_frame_il_func = NONE;

// TSC rate calibration for converting QueryThreadCycleTime deltas (which count at the TSC rate) to seconds.
static u64 s_cal_ticks;
static u64 s_cal_tsc;
static f64 s_sec_per_cycle;

static void calibrate_tsc_begin() {
    if (s_cal_ticks) return;
    s_cal_ticks = timer_ticks();
    s_cal_tsc = __rdtsc();
}

static f64 tsc_sec_per_cycle() {
    if (s_sec_per_cycle > 0.0) return s_sec_per_cycle;
    if (!s_cal_ticks) return 0.0;
    const u64 dt_ticks = timer_ticks() - s_cal_ticks;
    const u64 dt_tsc = __rdtsc() - s_cal_tsc;
    if (!dt_ticks || !dt_tsc) return 0.0;
    const f64 dt_sec = (f64)dt_ticks * timer_tick_seconds();
    const f64 rate = dt_sec / (f64)dt_tsc;
    if (dt_sec >= 0.05) s_sec_per_cycle = rate;
    return rate;
}

static void ensure_workers(u32 want);

// ---- shared cache refcounting ----------------------------------------------------------------------------------

static DcPoolShared* shared_new(const Analysis* an) {
    DcPoolShared* sh = (DcPoolShared*)calloc(1, sizeof(DcPoolShared));
    if (!sh) return nullptr;
    sh->types = decomp_types_new_shared(an);
    sh->sums = decomp_sums_new(an);
    sh->refs.store(1, std::memory_order_relaxed);
    if (!sh->types || !sh->sums) {
        decomp_types_free(sh->types);
        decomp_sums_free(sh->sums);
        free(sh);
        return nullptr;
    }
    return sh;
}

static DcPoolShared* shared_retain(DcPoolShared* sh) {
    if (sh) sh->refs.fetch_add(1, std::memory_order_relaxed);
    return sh;
}

static void shared_release(DcPoolShared* sh) {
    if (!sh) return;
    if (sh->refs.fetch_sub(1, std::memory_order_acq_rel) == 1) {
        decomp_types_free(sh->types);
        decomp_sums_free(sh->sums);
        free(sh);
    }
}

static void trash_push_out(DcPoolTrash* tr, DcPoolOut* o) {
    if (!o) return;
    if (tr && vec_push(&tr->outs, o)) return;
    decomp_out_free(&o->out);
    free(o);
}

static void trash_push_raw(DcPoolTrash* tr, void* p) {
    if (!p) return;
    if (tr && vec_push(&tr->raw_bufs, p)) return;
    free(p);
}

static void trash_free(DcPoolTrash* tr) {
    for (u32 i = 0; i < tr->outs.count; ++i) {
        decomp_out_free(&tr->outs.data[i]->out);
        free(tr->outs.data[i]);
    }
    tr->outs.count = 0;
    for (u32 i = 0; i < tr->raw_bufs.count; ++i) free(tr->raw_bufs.data[i]);
    tr->raw_bufs.count = 0;
}

static void run_pending_heapmin(bool streaming_busy = false) {
    const bool force = s_heapmin_force.load(std::memory_order_acquire);
    if (!force && (streaming_busy || !s_heapmin_pending.load(std::memory_order_acquire))) return;
    if (!force) {
        const u64 now_ms = (u64)(timer_now() * 1000.0);
        u64 prev_ms = s_last_heapmin_ms.load(std::memory_order_relaxed);
        if (prev_ms && now_ms > prev_ms && now_ms - prev_ms < (u64)(HEAPMIN_MIN_INTERVAL_S * 1000.0)) return;
        if (!s_last_heapmin_ms.compare_exchange_strong(prev_ms, now_ms, std::memory_order_relaxed)) return;
    }
    const bool did_force = s_heapmin_force.exchange(false, std::memory_order_acq_rel);
    const bool did_pend = s_heapmin_pending.exchange(false, std::memory_order_acq_rel);
    if (did_force || did_pend) {
        s_last_heapmin_ms.store((u64)(timer_now() * 1000.0), std::memory_order_relaxed);
        _heapmin();
    }
}

// ---- compact C text accounting & streaming helpers -------------------------------------------------------------

static void account_text_delta(const DcPoolStore* st, u64 prev_stored, u64 prev_raw) {
    if (prev_stored > st->text.stored_bytes) s_freed_since_heapmin += prev_stored - st->text.stored_bytes;
    s_text_bytes = s_text_bytes - prev_stored + st->text.stored_bytes;
    s_text_raw_bytes = s_text_raw_bytes - prev_raw + st->text.raw_bytes;
}

static void seal_store_open_buf(DcPoolStore* st) {
    if (!st || !st->text.open_buf.count) return;
    const u64 ps = st->text.stored_bytes, pr = st->text.raw_bytes;
    dc_text_seal(&st->text, &s_comp_scratch, &s_comp_state);
    account_text_delta(st, ps, pr);
}

static bool is_streaming_store(const DcPoolStore* st) {
    return st && !st->analyzing && s_find_open && s_find_an == st->an && s_find_has_q;
}

static void store_reset_stream(DcPoolStore* st) {
    if (!st) return;
    if (++st->stream_gen == 0) {
        if (st->stream_mark) memset(st->stream_mark, 0, st->count * sizeof(u32));
        st->stream_gen = 1;
    }
    st->stream_pick = st->pick;
    st->stream_done = 0;
    st->stream_running = 0;
    st->stream_exhausted = false;
    st->stream_hits.count = 0;
    st->stream_text.count = 0;
    st->stream_more = 0;
    s_hot_epoch.fetch_add(1, std::memory_order_release);        // abort any in-flight stream batch for the old query
}

static void append_stream_matches(DcPoolStore* st, u32 func, const char* text_base, const StreamMatch* matches, u32 count) {
    for (u32 i = 0; i < count; ++i) {
        const StreamMatch& m = matches[i];
        if (st->stream_hits.count >= FIND_HITS_MAX || st->stream_text.count + m.len > STREAM_TEXT_CAP) {
            ++st->stream_more;
            continue;
        }
        const u32 toff = st->stream_text.count;
        if (m.len) {
            if (!vec_reserve(&st->stream_text, toff + m.len)) { ++st->stream_more; continue; }
            memcpy(st->stream_text.data + toff, text_base + m.off, m.len);
            st->stream_text.count = toff + m.len;
        }
        if (!vec_push(&st->stream_hits, DcPoolStreamHit{ func, m.line, m.rva, toff, m.len })) {
            st->stream_text.count = toff;
            ++st->stream_more;
        }
    }
}

// ---- compact DecompOut cloning & LRU eviction ------------------------------------------------------------------

template <class T> static bool vec_clone_exact(Vec<T>* dst, const Vec<T>& src) {
    dst->data = nullptr;
    dst->count = dst->cap = 0;
    if (!src.count) return true;
    dst->data = (T*)malloc((size_t)src.count * sizeof(T));
    if (!dst->data) return false;
    memcpy(dst->data, src.data, (size_t)src.count * sizeof(T));
    dst->count = dst->cap = src.count;
    return true;
}

static u64 out_byte_size(const DecompOut* o) {
    if (!o) return 0;
    return sizeof(DcPoolOut) + (u64)o->lines.cap * sizeof(DecompLine) + (u64)o->toks.cap * sizeof(DcTok) + o->pool.cap +
           (u64)o->var_keys.cap * sizeof(u32) + o->il[0].cap + o->il[1].cap + o->il[2].cap;
}

static DcPoolOut* out_clone_compact(const DecompOut* src, bool with_il) {
    DcPoolOut* wrap = (DcPoolOut*)calloc(1, sizeof(DcPoolOut));
    if (!wrap) return nullptr;
    DecompOut* dst = &wrap->out;
    bool ok = vec_clone_exact(&dst->lines, src->lines) && vec_clone_exact(&dst->toks, src->toks) &&
              vec_clone_exact(&dst->pool, src->pool) && vec_clone_exact(&dst->var_keys, src->var_keys);
    if (ok && with_il)
        for (u32 i = 0; i < 3 && ok; ++i) ok = vec_clone_exact(&dst->il[i], src->il[i]);
    if (!ok) {
        decomp_out_free(dst);
        free(wrap);
        return nullptr;
    }
    dst->stats = src->stats;
    dst->nparams = src->nparams;
    dst->ret = src->ret;
    memcpy(dst->warn, src->warn, sizeof(dst->warn));
    wrap->bytes = out_byte_size(dst);
    return wrap;
}

static void drop_il_only(DcPoolStore* st, DcPoolFunc* fn) {
    if (!fn->out || !fn->out->has_il) return;
    DcPoolOut* o = fn->out;
    const u64 il_b = (u64)o->out.il[0].cap + o->out.il[1].cap + o->out.il[2].cap;
    for (u32 i = 0; i < 3; ++i) vec_free(&o->out.il[i]);
    o->bytes -= il_b;
    st->out_bytes -= il_b;
    s_out_bytes -= il_b;
    s_freed_since_heapmin += il_b;
    o->has_il = 0;
    o->il_key = 0;
    if (st->il_count) --st->il_count;
    if (s_il_count) --s_il_count;
}

static void drop_out(DcPoolStore* st, u32 f, bool record_event, DcPoolTrash* tr = nullptr) {
    DcPoolFunc& fn = st->funcs[f];
    DcPoolOut* old = fn.out;
    if (!old) return;
    if (old->has_il) {
        if (st->il_count) --st->il_count;
        if (s_il_count) --s_il_count;
    }
    st->out_bytes -= old->bytes;
    s_out_bytes -= old->bytes;
    s_freed_since_heapmin += old->bytes;
    fn.out = nullptr;
    trash_push_out(tr, old);
    if (record_event) {
        if (st->out_events.count > st->count * 2 + 1024) {
            st->out_events.count = 0;
            ++st->out_gen;
        } else {
            vec_push(&st->out_events, f);
        }
    }
}

static void push_out_event(DcPoolStore* st, u32 f) {
    if (st->out_events.count > st->count * 2 + 1024) {
        st->out_events.count = 0;
        ++st->out_gen;
    } else {
        vec_push(&st->out_events, f);
    }
}

// Active tab only: functions in immediate/visible/near-listing view or IL panel are hard-pinned.
static bool is_near_pinned(const DcPoolStore* st, u32 f) {
    if (st != s_active) return false;
    if (st->il_func == f) return true;
    return st->hot_mark && st->hot_prio && st->hot_gen != 0 &&
           st->hot_mark[f] == st->hot_gen && st->hot_prio[f] <= DCPRIO_NEAR;
}

// Active tab only: also pins clickable function references visible on screen when not under tight RAM pressure.
static bool is_soft_pinned(const DcPoolStore* st, u32 f) {
    if (st != s_active) return false;
    if (st->il_func == f) return true;
    return st->hot_mark && st->hot_prio && st->hot_gen != 0 &&
           st->hot_mark[f] == st->hot_gen && st->hot_prio[f] < DCPRIO_COUNT;
}

static void evict_old_il(const DcPoolStore* keep_st, u32 keep_f) {
    while (s_il_count > POOL_IL_MAX) {
        DcPoolStore* best_st = nullptr;
        u32 best_f = NONE;
        u64 best_stamp = ~0ull;
        for (DcPoolStore& st : s_stores) {
            if (!st.an || !st.funcs) continue;
            for (u32 f = 0; f < st.count; ++f) {
                const DcPoolOut* o = st.funcs[f].out;
                if (!o || !o->has_il) continue;
                if (&st == keep_st && f == keep_f) continue;
                if (o->il_stamp < best_stamp) {
                    best_stamp = o->il_stamp;
                    best_st = &st;
                    best_f = f;
                }
            }
        }
        if (!best_st) break;
        drop_il_only(best_st, &best_st->funcs[best_f]);
    }
}

// Frees inactive-tab and oldest unpinned DecompOut entries until `s_out_bytes <= target_out`.
static void evict_outs(u64 target_out, bool tight, DcPoolTrash* tr = nullptr) {
    if (s_out_bytes <= target_out) return;
    const u64 cushion = target_out / 16 < 16 * MiB ? target_out / 16 : 16 * MiB;
    const u64 goal = target_out > cushion ? target_out - cushion : 0;

    // Pass 0: evict DecompOut from inactive stores first.
    for (DcPoolStore& st : s_stores) {
        if (!st.an || !st.funcs || &st == s_active || s_out_bytes <= goal) continue;
        for (u32 f = 0; f < st.count && s_out_bytes > goal; ++f) {
            if (st.funcs[f].out) drop_out(&st, f, true, tr);
        }
    }

    // Pass 1..5: evict oldest unpinned DecompOut entries using quartile passes.
    for (u32 pass = 0; pass < 5 && s_out_bytes > goal; ++pass) {
        u64 min_s = ~0ull, max_s = 0;
        u32 evictable = 0;
        for (DcPoolStore& st : s_stores) {
            if (!st.an || !st.funcs) continue;
            for (u32 f = 0; f < st.count; ++f) {
                const DcPoolOut* o = st.funcs[f].out;
                if (!o) continue;
                if (tight ? is_near_pinned(&st, f) : is_soft_pinned(&st, f)) continue;
                const u64 s = o->stamp;
                if (s < min_s) min_s = s;
                if (s > max_s) max_s = s;
                ++evictable;
            }
        }
        if (!evictable) {
            if (tight) s_out_pinned_floor = s_out_bytes;
            break;
        }
        const u64 cutoff = (goal == 0 || pass == 4) ? max_s : min_s + (max_s - min_s) / 4;
        for (DcPoolStore& st : s_stores) {
            if (!st.an || !st.funcs || s_out_bytes <= goal) continue;
            for (u32 f = 0; f < st.count && s_out_bytes > goal; ++f) {
                const DcPoolOut* o = st.funcs[f].out;
                if (!o) continue;
                if (tight ? is_near_pinned(&st, f) : is_soft_pinned(&st, f)) continue;
                if (o->stamp <= cutoff) drop_out(&st, f, true, tr);
            }
        }
    }
}

static bool has_evictable_inactive(const DcPoolStore* keep) {
    for (const DcPoolStore& st : s_stores) {
        if (!st.an || &st == keep || &st == s_active || (s_find_open && st.an == s_find_an)) continue;
        if (st.text.stored_bytes > 0) return true;
    }
    return false;
}

static u32 evict_store_text(DcPoolStore* victim, u64* freed_out, DcPoolTrash* tr = nullptr) {
    if (!victim || !victim->funcs || !victim->text.stored_bytes) return 0;
    const u64 ps = victim->text.stored_bytes, pr = victim->text.raw_bytes;
    u64 out_freed = 0;
    u32 unloaded = 0;
    for (u32 f = 0; f < victim->count; ++f) {
        DcPoolFunc& fn = victim->funcs[f];
        if (fn.out && fn.state != DPS_RUNNING && !fn.refreshing) {
            out_freed += fn.out->bytes;
            drop_out(victim, f, true, tr);
        }
        if (fn.state == DPS_DONE) {
            fn.state = DPS_TODO;
            --victim->done;
            ++victim->todo;
            ++unloaded;
        }
    }
    dc_text_store_clear(&victim->text, &s_text_cache);
    account_text_delta(victim, ps, pr);
    victim->order.count = 0;
    victim->pick = 0;
    s_unloaded_total += unloaded;
    if (freed_out) *freed_out += ps + out_freed;
    return unloaded;
}

// Unloads inactive tabs' compact C text (LRU) and, if still needed, oldest non-near-pinned compressed chunks on
// the active tab until `s_text_bytes <= target_text && freed >= min_free_bytes`.
static u32 evict_texts(u64 target_text, u64 min_free_bytes, DcPoolTrash* tr = nullptr) {
    u64 freed = 0;
    u32 unloaded_count = 0;
    auto done_evicting = [&]() -> bool {
        return s_text_bytes <= target_text && freed >= min_free_bytes;
    };
    if (done_evicting()) return 0;

    // Pass 0a: evict least-recently-active inactive tabs (skipping Ctrl+F target while Ctrl+F is open).
    while (!done_evicting()) {
        DcPoolStore* victim = nullptr;
        for (DcPoolStore& st : s_stores) {
            if (!st.an || !st.funcs || &st == s_active || !st.text.stored_bytes) continue;
            if (s_find_open && st.an == s_find_an) continue;
            if (!victim || st.active_stamp < victim->active_stamp) victim = &st;
        }
        if (!victim) break;
        unloaded_count += evict_store_text(victim, &freed, tr);
    }

    // Pass 0b: inactive Ctrl+F tab if still needed.
    if (!done_evicting() && s_find_open) {
        for (DcPoolStore& st : s_stores) {
            if (!st.an || !st.funcs || &st == s_active || st.an != s_find_an || !st.text.stored_bytes) continue;
            unloaded_count += evict_store_text(&st, &freed, tr);
        }
    }

    // Pass 1: evict oldest non-near-pinned chunks on the active tab.
    if (!done_evicting() && s_active && s_active->an && s_active->funcs && s_active->text.stored_bytes) {
        DcPoolStore& st = *s_active;
        seal_store_open_buf(&st);
        const u32 nc = st.text.chunks.count;
        if (nc && !done_evicting()) {
            u8* pinned = (u8*)calloc(nc, 1);
            u8* drop_ch = (u8*)calloc(nc, 1);
            if (pinned && drop_ch) {
                for (u32 i = 0; i < st.hot_count; ++i) {
                    const u32 f = st.hot[i];
                    if (f < st.count && is_near_pinned(&st, f)) {
                        const u32 cid = st.text.slots[f].chunk_id;
                        if (cid < nc) pinned[cid] = 1;
                    }
                }
                if (st.il_func < st.count) {
                    const u32 cid = st.text.slots[st.il_func].chunk_id;
                    if (cid < nc) pinned[cid] = 1;
                }
                const bool evict_all = target_text == 0 && min_free_bytes == ~0ull;
                u64 planned_bytes = 0;
                u64 rem_text = s_text_bytes;
                for (u32 pass = 0; pass < 5 && (rem_text > target_text || freed + planned_bytes < min_free_bytes); ++pass) {
                    u64 min_s = ~0ull, max_s = 0;
                    u32 evictable = 0;
                    for (u32 c = 0; c < nc; ++c) {
                        const DcTextChunk& ch = st.text.chunks.data[c];
                        if (!ch.data || pinned[c] || drop_ch[c]) continue;
                        if (ch.stamp < min_s) min_s = ch.stamp;
                        if (ch.stamp > max_s) max_s = ch.stamp;
                        ++evictable;
                    }
                    if (!evictable) break;
                    const u64 cutoff = (evict_all || pass == 4) ? max_s : min_s + (max_s - min_s) / 4;
                    for (u32 c = 0; c < nc && (rem_text > target_text || freed + planned_bytes < min_free_bytes); ++c) {
                        const DcTextChunk& ch = st.text.chunks.data[c];
                        if (!ch.data || pinned[c] || drop_ch[c]) continue;
                        if (ch.stamp <= cutoff) {
                            drop_ch[c] = 1;
                            planned_bytes += ch.stored_size;
                            rem_text = rem_text > ch.stored_size ? rem_text - ch.stored_size : 0;
                        }
                    }
                }
                if (planned_bytes) {
                    const u64 ps = st.text.stored_bytes, pr = st.text.raw_bytes;
                    for (u32 f = 0; f < st.count; ++f) {
                        const u32 cid = st.text.slots[f].chunk_id;
                        if (cid >= nc || !drop_ch[cid]) continue;
                        DcPoolFunc& fn = st.funcs[f];
                        if (fn.state == DPS_RUNNING || fn.refreshing) continue;
                        if (fn.out) {
                            freed += fn.out->bytes;
                            drop_out(&st, f, true, tr);
                        }
                        dc_text_drop(&st.text, f, &s_text_cache);
                        if (fn.state == DPS_DONE) {
                            fn.state = DPS_TODO;
                            --st.done;
                            ++st.todo;
                        }
                        ++s_unloaded_total;
                        ++unloaded_count;
                    }
                    if (ps > st.text.stored_bytes) freed += ps - st.text.stored_bytes;
                    account_text_delta(&st, ps, pr);
                    if (unloaded_count) st.stream_exhausted = false;
                }
            }
            free(pinned);
            free(drop_ch);
        }
    }
    return unloaded_count;
}

static void maybe_heapmin() {
    if (s_freed_since_heapmin >= HEAPMIN_THRESHOLD) {
        s_freed_since_heapmin = 0;
        s_heapmin_pending.store(true, std::memory_order_release);
    }
}

static bool is_tight_pressure() {
    return s_out_budget == 0 || (s_target_bytes != 0 && s_proc_bytes >= s_target_bytes) || ram_budget_sys_low_ram();
}

static RamBudgets refresh_budgets(bool force_sample) {
    const RamBudgets b = ram_budget_compute(s_text_bytes, s_out_bytes, force_sample);
    s_text_budget = b.text_budget;
    s_out_budget = b.out_budget;
    s_worker_code_budget = b.worker_code_budget;
    s_proc_bytes = b.proc_bytes;
    s_target_bytes = b.target_bytes;
    s_sweep_stop_bytes = b.sweep_stop_bytes;

    // Clear streaming latch only once generous RAM/text headroom returns (prevents 200 ms flip-flopping).
    if (s_active && s_active->stream_latched && !b.sys_low_ram &&
        s_text_bytes + 16 * MiB < b.text_budget && (!b.target_bytes || b.proc_bytes + 64 * MiB < b.sweep_stop_bytes)) {
        s_active->stream_latched = false;
    }

    u32 cap = s_find_open ? b.search_threads : b.decomp_workers;
    const bool under_sweep = !b.target_bytes || (s_text_bytes < b.text_budget && b.proc_bytes < b.sweep_stop_bytes);
    const bool active_stream = s_active && is_streaming_store(s_active) && s_active->todo > 0 &&
                               (s_active->stream_latched || (!under_sweep && !has_evictable_inactive(s_active)));
    if (active_stream) {
        // Streaming discards rendered C text and DecompOut, keeping only a compact code cache per worker.
        // Scale stably from configured limit & CPU count (not live proc_bytes jitter) so workers don't thrash.
        const u64 stream_cb = b.sys_low_ram ? 4 * MiB : STREAM_CODE_BUDGET;
        if (s_worker_code_budget > stream_cb) s_worker_code_budget = stream_cb;
        u32 stream_cap = b.sys_low_ram ? 2u : (b.limit_gb <= 1 ? 4u : b.limit_gb <= 2 ? 8u : POOL_MAX_THREADS);
        if (stream_cap > s_cpu_count) stream_cap = s_cpu_count;
        if (stream_cap > cap) cap = stream_cap;
    }
    if (cap < 1) cap = 1;
    if (cap > POOL_MAX_THREADS) cap = POOL_MAX_THREADS;
    s_worker_limit = cap;
    s_bg_workers = s_bg_max < cap ? s_bg_max : cap;
    return b;
}

static bool can_sweep() {
    if (!s_target_bytes) return true;
    return s_text_bytes < s_text_budget && s_proc_bytes < s_sweep_stop_bytes;
}

// Attempts to reclaim space for `keep` by compressing its open staging buffer and evicting LRU inactive tabs.
static bool ensure_text_budget(DcPoolStore* keep, DcPoolTrash* tr = nullptr) {
    if (can_sweep()) return true;
    if (keep && keep->text.open_buf.count) seal_store_open_buf(keep);
    if (can_sweep()) return true;
    bool evicted = false;
    while (!can_sweep()) {
        DcPoolStore* victim = nullptr;
        for (DcPoolStore& st : s_stores) {
            if (!st.an || !st.funcs || &st == keep || &st == s_active || !st.text.stored_bytes) continue;
            if (s_find_open && st.an == s_find_an) continue;
            if (!victim || st.active_stamp < victim->active_stamp) victim = &st;
        }
        if (!victim) break;
        u64 f = 0;
        evict_store_text(victim, &f, tr);
        evicted = true;
    }
    if (evicted) {
        maybe_heapmin();
        refresh_budgets(true);
    }
    return can_sweep();
}

static bool can_cache_more(const DcPoolStore* st) {
    return can_sweep() || has_evictable_inactive(st);
}

static void enforce_budget(bool force_sample, DcPoolTrash* tr = nullptr) {
    const u32 prev_limit = s_worker_limit;
    const RamBudgets b = refresh_budgets(force_sample);
    if (s_started && !s_quit && s_worker_limit > s_worker_count) ensure_workers(s_worker_limit);
    if (s_worker_limit != prev_limit) WakeAllConditionVariable(&s_cv);

    const bool tight = b.proc_bytes >= b.target_bytes || b.sys_low_ram;
    const u64 out_before = s_out_bytes;
    if (s_out_bytes > b.out_budget && (!tight || s_out_bytes > s_out_pinned_floor)) evict_outs(b.out_budget, tight, tr);
    const u64 out_freed = out_before > s_out_bytes ? out_before - s_out_bytes : 0;

    bool unloaded_any = false;
    if (ram_budget_unload_distant() || b.sys_low_ram) {
        const bool streaming_active = s_active && is_streaming_store(s_active) && s_active->stream_latched;
        const bool over_text = s_text_bytes > b.text_budget &&
                               (!streaming_active || b.sys_low_ram || s_text_bytes > b.text_budget + 8 * MiB);
        const f64 now = timer_now();
        const bool over_proc = b.proc_bytes > b.target_bytes &&
                               (!streaming_active || b.sys_low_ram || has_evictable_inactive(s_active)) &&
                               (force_sample || now - s_last_pressure_evict >= PRESSURE_EVICT_S);
        if (over_text || over_proc) {
            u64 excess = 0;
            if (over_proc) {
                excess = b.proc_bytes - b.target_bytes;
                if (b.target_bytes > b.sweep_stop_bytes)
                    excess += (b.target_bytes - b.sweep_stop_bytes) / 2;
                excess = excess > out_freed ? excess - out_freed : 0;
                s_last_pressure_evict = now;
            }
            u64 want_text = s_text_bytes > excess ? s_text_bytes - excess : 0;
            if (want_text > b.text_budget) want_text = b.text_budget;
            if (want_text < s_text_bytes || excess > 0)
                unloaded_any = evict_texts(want_text, excess, tr) > 0;
        }
    }

    maybe_heapmin();
    if (unloaded_any) refresh_budgets(true);
}

static void ensure_started();

// Non-blocking UI-thread budget update: refreshes derived limits immediately and delegates eviction + _heapmin()
// to a pool worker so lowering the RAM slider or hitting system RAM pressure never stalls the GUI.
static void request_budget_enforce(bool force_sample) {
    const u32 prev_limit = s_worker_limit;
    const RamBudgets b = refresh_budgets(force_sample);
    if (s_started && !s_quit && s_worker_limit > s_worker_count) ensure_workers(s_worker_limit);
    const bool tight = b.proc_bytes >= b.target_bytes || b.sys_low_ram;
    const bool over_out = s_out_bytes > b.out_budget && (force_sample || !tight || s_out_bytes > s_out_pinned_floor);
    const bool unload = ram_budget_unload_distant() || b.sys_low_ram;
    const bool streaming_active = s_active && is_streaming_store(s_active) && s_active->stream_latched;
    const bool over_text = unload && s_text_bytes > b.text_budget &&
                           (!streaming_active || b.sys_low_ram || s_text_bytes > b.text_budget + 8 * MiB);
    const bool over_proc = unload && b.proc_bytes > b.target_bytes &&
                           (!streaming_active || b.sys_low_ram || has_evictable_inactive(s_active)) &&
                           (force_sample || timer_now() - s_last_pressure_evict >= PRESSURE_EVICT_S);
    if (over_out || over_text || over_proc) {
        s_budget_evict_pending = true;
        if (force_sample) s_budget_evict_force = true;
        if (!s_started && (s_out_bytes || s_text_bytes)) ensure_started();
    }
    if (s_worker_limit != prev_limit || s_budget_evict_pending || s_heapmin_pending.load(std::memory_order_relaxed))
        WakeAllConditionVariable(&s_cv);
}

// ---- store management ------------------------------------------------------------------------------------------

static void store_free(DcPoolStore* st) {
    const u64 ps = st->text.stored_bytes, pr = st->text.raw_bytes;
    dc_text_store_free(&st->text, &s_text_cache);
    account_text_delta(st, ps, pr);
    if (st->funcs) {
        for (u32 i = 0; i < st->count; ++i) drop_out(st, i, false);
        free(st->funcs);
    }
    shared_release(st->shared);
    free(st->hot_mark);
    free(st->hot_prio);
    free(st->stream_mark);
    vec_free(&st->order);
    vec_free(&st->stream_hits);
    vec_free(&st->stream_text);
    vec_free(&st->out_events);
    *st = {};
}

static DcPoolStore* store_find(const Analysis* an) {
    if (!an) return nullptr;
    for (DcPoolStore& st : s_stores)
        if (st.an == an) return &st;
    return nullptr;
}

static DcPoolStore* store_get_or_create(Session* s) {
    if (!s || !s->an || !s->an->func_count) return nullptr;
    DcPoolStore* empty = nullptr;
    for (DcPoolStore& st : s_stores) {
        if (st.an == s->an) return &st;
        if (!st.an && !empty) empty = &st;
    }
    if (!empty) return nullptr;
    const u32 n = s->an->func_count;
    empty->funcs = (DcPoolFunc*)calloc(n, sizeof(DcPoolFunc));
    empty->hot_mark = (u32*)calloc(n, sizeof(u32));
    empty->hot_prio = (u8*)calloc(n, sizeof(u8));
    empty->stream_mark = nullptr;               // allocated lazily only if streaming search past RAM budget starts
    empty->shared = shared_new(s->an);
    if (!empty->funcs || !empty->hot_mark || !empty->hot_prio || !empty->shared ||
        !dc_text_store_init(&empty->text, n)) {
        dc_text_store_free(&empty->text, &s_text_cache);
        free(empty->funcs);
        free(empty->hot_mark);
        free(empty->hot_prio);
        shared_release(empty->shared);
        *empty = {};
        return nullptr;
    }
    empty->an = s->an;
    empty->ses = s;
    empty->count = empty->todo = n;
    empty->sync = n;
    empty->key = decomp_ui_key(s);
    empty->opts = decomp_ui_opts();
    empty->db_version = s->db.version;
    empty->is_preview = session_is_preview(s);
    empty->analyzing = session_busy(s) || empty->is_preview;
    empty->il_func = NONE;
    empty->out_gen = 1;
    empty->timing_gen = 1;
    empty->active_stamp = ++s_lru_clock;
    return empty;
}

static void store_key_reset(DcPoolStore* st, u32 key, u32 opts) {
    st->key = key;
    st->opts = opts;
    shared_release(st->shared);
    st->shared = shared_new(st->an);
    s_hot_epoch.fetch_add(1, std::memory_order_release);
    ++st->out_gen;
    st->out_events.count = 0;
    ++st->timing_gen;
    st->timing_workers = 0;
    st->wall_active_since = 0.0;
    st->wall_sec = 0.0;
    st->worker_sec = 0.0;
    st->cpu_fallback_sec = 0.0;
    st->cpu_cycles = 0;
    for (u32 f = 0; f < st->count; ++f) {
        DcPoolFunc& fn = st->funcs[f];
        if (fn.state == DPS_DONE) {
            fn.state = DPS_TODO;
            --st->done;
            ++st->todo;
        } else if (fn.state == DPS_FAILED) {
            fn.state = DPS_TODO;
            --st->failed;
            ++st->todo;
        }
    }
    if (st->stream_done || st->stream_running || st->stream_q_valid) store_reset_stream(st);
}

static void store_requeue_one(DcPoolStore* st, u32 f) {
    DcPoolFunc& fn = st->funcs[f];
    if (fn.state == DPS_DONE) --st->done;
    else if (fn.state == DPS_FAILED) --st->failed;
    else return;
    fn.state = DPS_TODO;
    ++st->todo;
}

// ---- worker pool & two-speed scheduler -------------------------------------------------------------------------

static void worker_release(DcPoolWorker* w) {       // called WITHOUT the database lock
    if (w->ok) decomp_free(&w->dc);
    shared_release(w->shared);
    w->shared = nullptr;
    w->ok = false;
    decomp_ui_release_scratch();
}

static bool has_worker_scratch(const DecompOut& s, const Vec<DcPoolLine>& lines, const Vec<Rva>& refs,
                               const Vec<char>& text, const Vec<u8>& entries, const Vec<char>& stext) {
    return s.lines.data || s.toks.data || s.pool.data || s.var_keys.data ||
           s.il[0].data || s.il[1].data || s.il[2].data || s.indirect.data || s.targets.data || s.structs.data ||
           lines.data || refs.data || text.data || entries.data || stext.data;
}

static void free_worker_scratch(DecompOut* scratch, Vec<DcPoolLine>* lines, Vec<Rva>* refs, Vec<char>* text,
                                Vec<u8>* entries, Vec<u32>* line_hits, Vec<StreamMatch>* smatches, Vec<char>* stext) {
    decomp_out_free(scratch);
    vec_free(lines);
    vec_free(refs);
    vec_free(text);
    vec_free(entries);
    vec_free(line_hits);
    vec_free(smatches);
    vec_free(stext);
}

static void shrink_worker_scratch(DecompOut* scratch, Vec<DcPoolLine>* lines, Vec<Rva>* refs, Vec<char>* text,
                                  Vec<u8>* entries, Vec<u32>* line_hits, Vec<StreamMatch>* smatches, Vec<char>* stext) {
    if (scratch->toks.cap > 4096 || scratch->pool.cap > 65536 || scratch->lines.cap > 1024 ||
        scratch->il[0].cap > 65536 || scratch->il[1].cap > 65536 || scratch->il[2].cap > 65536)
        decomp_out_free(scratch);
    if (lines->cap > 1024) vec_free(lines);
    if (refs->cap > 1024) vec_free(refs);
    if (text->cap > 65536) vec_free(text);
    if (entries->cap > 131072) vec_free(entries);
    if (line_hits->cap > 1024) vec_free(line_hits);
    if (smatches->cap > 1024) vec_free(smatches);
    if (stext->cap > 65536) vec_free(stext);
}

static bool hot_func_pending(const DcPoolStore* st, u32 f) {
    const DcPoolFunc& fn = st->funcs[f];
    if (fn.state == DPS_RUNNING || fn.state == DPS_FAILED || fn.refreshing) return false;
    if (is_tight_pressure() && st->hot_mark && st->hot_prio && st->hot_mark[f] == st->hot_gen &&
        st->hot_prio[f] >= DCPRIO_CLICKABLE && st->il_func != f)
        return false;
    return !fn.out || fn.out->key != st->key;
}

static bool il_func_pending(const DcPoolStore* st) {
    const u32 f = st->il_func;
    if (f == NONE || f >= st->count) return false;
    const DcPoolFunc& fn = st->funcs[f];
    if (fn.state == DPS_RUNNING || fn.state == DPS_FAILED || fn.refreshing) return false;
    return !fn.out || fn.out->key != st->key || !fn.out->has_il || fn.out->il_key != st->key;
}

static u32 count_hot_pending(const DcPoolStore* st) {
    if (!st || !st->funcs) return 0;
    const bool tight = is_tight_pressure();
    u32 n = il_func_pending(st) ? 1u : 0u;
    for (u32 i = 0; i < st->hot_count; ++i) {
        const u32 f = st->hot[i];
        if (f >= st->count) continue;
        if (tight && st->hot_mark && st->hot_prio && st->hot_mark[f] == st->hot_gen &&
            st->hot_prio[f] >= DCPRIO_CLICKABLE && st->il_func != f)
            continue;
        const DcPoolFunc& fn = st->funcs[f];
        if (fn.state == DPS_FAILED) continue;
        if (fn.state == DPS_RUNNING || fn.refreshing || !fn.out || fn.out->key != st->key) ++n;
    }
    return n;
}

static u32 pick_sweep(DcPoolStore* st) {
    if (!st->todo || !ensure_text_budget(st)) return NONE;
    for (u32 n = 0; n < st->count; ++n) {
        const u32 f = st->pick;
        st->pick = f + 1 < st->count ? f + 1 : 0;
        if (st->funcs[f].state == DPS_TODO) return f;
    }
    return NONE;
}

static u32 pick_stream(DcPoolStore* st) {
    if (!st->todo || !st->stream_gen || st->stream_exhausted) return NONE;
    if (!st->stream_mark) {
        st->stream_mark = (u32*)calloc(st->count, sizeof(u32));
        if (!st->stream_mark) return NONE;
    }
    for (u32 n = 0; n < st->count; ++n) {
        const u32 f = st->stream_pick;
        st->stream_pick = f + 1 < st->count ? f + 1 : 0;
        if (st->funcs[f].state == DPS_TODO && st->stream_mark[f] != st->stream_gen) return f;
    }
    st->stream_exhausted = true;
    return NONE;
}

// Picks the next job (or sweep / stream batch) for worker `w` under the database lock.
static bool pick_batch(DcPoolWorker* w, DcPoolBatch* out, u32* wait_ms) {
    *wait_ms = w->an ? WORKER_IDLE_MS : INFINITE;
    DcPoolStore* st = s_active;
    if (!st || !st->an || !st->funcs || !st->shared) return false;

    const Database* db = &st->ses->db;
    const bool has_db_text = db->tables[UT_NAME].count != 0 || db->tables[UT_COMMENT].count != 0;

    auto claim_one = [&](u32 f, bool is_hot, bool need_il, bool is_bg) -> bool {
        DcPoolFunc& fn = st->funcs[f];
        const bool is_refresh = fn.state == DPS_DONE;
        if (is_refresh) {
            fn.refreshing = 1;
        } else {
            fn.state = DPS_RUNNING;
            --st->todo;
            ++st->running;
        }
        *out = DcPoolBatch{};
        out->st = st;
        out->an = st->an;
        out->db = &st->ses->db;
        out->shared = st->shared;
        out->key = st->key;
        out->opts = st->opts;
        out->count = 1;
        out->funcs[0] = f;
        out->is_hot = is_hot;
        out->need_il = need_il;
        out->is_refresh = is_refresh;
        out->is_bg = is_bg;
        out->has_db_text = has_db_text;
        out->want_clone = is_hot || need_il || (s_out_bytes < s_out_budget && (!s_target_bytes || s_proc_bytes < s_target_bytes));
        return true;
    };

    auto claim_sweep = [&](bool is_bg) -> bool {
        const u32 first = pick_sweep(st);
        if (first == NONE) return false;
        *out = DcPoolBatch{};
        out->st = st;
        out->an = st->an;
        out->db = &st->ses->db;
        out->shared = st->shared;
        out->key = st->key;
        out->opts = st->opts;
        out->is_bg = is_bg;
        out->has_db_text = has_db_text;
        out->want_clone = s_out_bytes < s_out_budget && (!s_target_bytes || s_proc_bytes < s_target_bytes);
        u32 insns = 0;
        u32 f = first;
        for (;;) {
            DcPoolFunc& fn = st->funcs[f];
            fn.state = DPS_RUNNING;
            --st->todo;
            ++st->running;
            out->funcs[out->count++] = f;
            insns += st->an->funcs[f].insn_count;
            if (out->count >= POOL_BATCH_MAX || insns >= POOL_BATCH_INSNS) break;
            f = pick_sweep(st);
            if (f == NONE) break;
        }
        return true;
    };

    auto claim_stream = [&]() -> bool {
        const u32 first = pick_stream(st);
        if (first == NONE) return false;
        *out = DcPoolBatch{};
        out->st = st;
        out->an = st->an;
        out->db = &st->ses->db;
        out->shared = st->shared;
        out->key = st->key;
        out->opts = st->opts;
        out->is_stream = true;
        out->has_db_text = has_db_text;
        out->stream_gen = st->stream_gen;
        out->stream_q = s_find_q;
        u32 insns = 0;
        u32 f = first;
        for (;;) {
            DcPoolFunc& fn = st->funcs[f];
            fn.state = DPS_RUNNING;
            --st->todo;
            ++st->running;
            ++st->stream_running;
            out->funcs[out->count++] = f;
            insns += st->an->funcs[f].insn_count;
            if (out->count >= POOL_STREAM_BATCH_MAX || insns >= POOL_STREAM_BATCH_INSNS) break;
            f = pick_stream(st);
            if (f == NONE) break;
        }
        return true;
    };

    // 1. IL panel request (priority 0, max speed, any worker).
    if (il_func_pending(st)) return claim_one(st->il_func, true, true, false);

    // 2. Hot functions: immediate, visible, ±3 scroll screens, clickable on screen (max speed, any worker).
    for (u32 i = 0; i < st->hot_count; ++i) {
        const u32 f = st->hot[i];
        if (f < st->count && hot_func_pending(st, f)) return claim_one(f, true, f == st->il_func, false);
    }

    // 3. Ctrl+F C-mode open: sweep all functions at max speed across all workers (streaming past RAM/text cap),
    //    only once analysis is complete (during previews / re-analysis, only hot on-screen functions decompile).
    if (!st->analyzing && s_find_open && s_find_an == st->an) {
        if (!st->stream_latched && claim_sweep(false)) return true;
        if (s_find_has_q) {
            if (!st->stream_latched) {
                st->stream_latched = true;
                const u32 prev_limit = s_worker_limit;
                refresh_budgets(false);
                if (s_worker_limit > s_worker_count) ensure_workers(s_worker_limit);
                if (s_worker_limit != prev_limit) WakeAllConditionVariable(&s_cv);
            }
            return claim_stream();
        }
        return false;
    }

    // 4. Background sweep: up to half the logical CPUs (max 8, capped by RAM budget) at LOWEST priority, final analysis only.
    if (!s_bg_paused && w->id < s_bg_workers && !st->analyzing && st->todo && can_cache_more(st)) {
        if (s_bg_throttle) {
            const f64 now = timer_now();
            if (now < w->bg_resume_at) {
                const f64 rem_ms = (w->bg_resume_at - now) * 1000.0;
                *wait_ms = rem_ms < 1.0 ? 1u : (u32)rem_ms + 1u;
                return false;
            }
        }
        return claim_sweep(true);
    }
    return false;
}

static void publish_one(const DcPoolBatch& batch, DcPoolDone* r, const Vec<u8>& entries,
                        const Vec<StreamMatch>& smatches, const Vec<char>& stext, DcPoolTrash* tr) {
    DcPoolStore* st = batch.st;
    if (st->an != batch.an || !st->funcs) {
        trash_push_out(tr, r->cloned);
        return;
    }
    DcPoolFunc& fn = st->funcs[r->func];
    const bool stale = st->key != batch.key;
    if (batch.is_refresh) {
        fn.refreshing = 0;
        if (!r->processed || stale || !r->ok || !r->cloned) {
            trash_push_out(tr, r->cloned);
            return;
        }
        if (batch.is_hot || batch.need_il) {
            const u64 target = s_out_budget > r->cloned->bytes ? s_out_budget - r->cloned->bytes : 0;
            evict_outs(target, s_target_bytes != 0 && s_proc_bytes >= s_target_bytes, tr);
        }
        if (fn.out) drop_out(st, r->func, false, tr);
        DcPoolOut* co = r->cloned;
        co->stamp = ++s_lru_clock;
        co->key = batch.key;
        fn.out = co;
        st->out_bytes += co->bytes;
        s_out_bytes += co->bytes;
        if (batch.need_il) {
            co->has_il = 1;
            co->il_key = batch.key;
            co->il_stamp = s_lru_clock;
            ++st->il_count;
            ++s_il_count;
            evict_old_il(st, r->func);
        }
        push_out_event(st, r->func);
        return;
    }

    --st->running;
    if (batch.is_stream && batch.stream_gen == st->stream_gen && st->stream_running) --st->stream_running;

    if (!r->processed || stale) {
        fn.state = DPS_TODO;
        ++st->todo;
        if (batch.is_stream && batch.stream_gen == st->stream_gen) st->stream_exhausted = false;
        trash_push_out(tr, r->cloned);
        return;
    }

    // Streaming-only job (past RAM/text budget): emit matches, discard full text, leave uncached.
    if (batch.is_stream) {
        trash_push_out(tr, r->cloned);
        if (!r->ok) {
            fn.state = DPS_FAILED;
            ++st->failed;
            return;
        }
        if (batch.stream_gen == st->stream_gen) {
            if (r->smatch_count) {
                append_stream_matches(st, r->func, stext.data, smatches.data + r->smatch_first, r->smatch_count);
            }
            if (st->stream_mark && st->stream_mark[r->func] != st->stream_gen) {
                st->stream_mark[r->func] = st->stream_gen;
                ++st->stream_done;
            }
        }
        fn.state = DPS_TODO;
        ++st->todo;
        return;
    }

    // Full DecompOut for C listing / Decompiler / IL panel.
    if (r->ok && r->cloned) {
        const bool under_cap = s_out_bytes + r->cloned->bytes <= s_out_budget &&
                               (!s_target_bytes || s_proc_bytes < s_target_bytes);
        const bool keep = batch.is_hot || batch.need_il || under_cap;
        if (keep) {
            if (batch.is_hot || batch.need_il) {
                const u64 target = s_out_budget > r->cloned->bytes ? s_out_budget - r->cloned->bytes : 0;
                evict_outs(target, s_target_bytes != 0 && s_proc_bytes >= s_target_bytes, tr);
            }
            if (fn.out) drop_out(st, r->func, false, tr);
            DcPoolOut* co = r->cloned;
            co->stamp = ++s_lru_clock;
            co->key = batch.key;
            fn.out = co;
            st->out_bytes += co->bytes;
            s_out_bytes += co->bytes;
            if (batch.need_il) {
                co->has_il = 1;
                co->il_key = batch.key;
                co->il_stamp = s_lru_clock;
                ++st->il_count;
                ++s_il_count;
                evict_old_il(st, r->func);
            }
            push_out_event(st, r->func);
        } else {
            trash_push_out(tr, r->cloned);
        }
    } else {
        trash_push_out(tr, r->cloned);
        if (!r->ok && fn.out) drop_out(st, r->func, true, tr);
    }

    // Compact C text for Ctrl+F search (128 KiB columnar Zstd chunks; sealing deferred off-lock by worker).
    const Database* db = &st->ses->db;
    if (r->ok && r->entry_size) {
        const bool db_clean = (!batch.has_db_text && !db->tables[UT_NAME].count && !db->tables[UT_COMMENT].count) ||
                              (batch.has_db_text && r->render_db_ver == db->version);
        const u32 sig = db_clean ? r->sig : 0u;
        if (ensure_text_budget(st, tr)) {
            const u64 ps = st->text.stored_bytes, pr = st->text.raw_bytes;
            const bool installed = dc_text_install_entry(&st->text, r->func, entries.data + r->entry_off, r->entry_size,
                                                         sig, &s_text_cache, &s_comp_scratch, ++s_lru_clock, true,
                                                         &s_comp_state);
            account_text_delta(st, ps, pr);
            if (!db_clean) st->sync = 0;
            if (installed) {
                if (st->stream_mark && st->stream_mark[r->func] == st->stream_gen && st->stream_gen != 0) {
                    st->stream_mark[r->func] = 0;
                    if (st->stream_done) --st->stream_done;
                }
                fn.state = DPS_DONE;
                ++st->done;
                vec_push(&st->order, r->func);
                return;
            }
        } else {
            // Hot function finished while RAM/text budget is full: keep DecompOut, leave compact C text uncached.
            fn.state = DPS_TODO;
            ++st->todo;
            return;
        }
    }

    const u64 ps = st->text.stored_bytes, pr = st->text.raw_bytes;
    dc_text_drop(&st->text, r->func, &s_text_cache);
    account_text_delta(st, ps, pr);
    if (st->stream_mark && st->stream_mark[r->func] == st->stream_gen && st->stream_gen != 0) {
        st->stream_mark[r->func] = 0;
        if (st->stream_done) --st->stream_done;
    }
    fn.state = DPS_FAILED;
    ++st->failed;
    vec_push(&st->order, r->func);
}

static DWORD WINAPI pool_worker_main(void* param) {
    DcPoolWorker* w = (DcPoolWorker*)param;
#ifdef PG_CRASH_REPORT
    wchar_t tname[32];
    _snwprintf_s(tname, ARRAY_COUNT(tname), _TRUNCATE, L"decomp-worker-%u", w->id);
    crash_thread_init(tname);
#endif
    DecompOut scratch = {};
    Vec<DcPoolLine> lines = {};
    Vec<Rva> refs = {};
    Vec<char> text = {};
    Vec<u8> batch_entries = {};
    Vec<u32> line_hits = {};
    Vec<StreamMatch> smatches = {};
    Vec<char> stext = {};
    Vec<u8> comp_buf = {};
    DcTextCompScratch comp_scratch = {};
    dc_text_comp_scratch_init(&comp_scratch);
    DcPoolDone done[POOL_STREAM_BATCH_MAX];
    DcPoolTrash trash = {};

    ui_db_lock_bg();
    for (;;) {
        const bool over_cap = w->id >= s_worker_limit;
        const bool must_drop = w->an && (s_quit || over_cap || !s_active || s_active->an != w->an || !store_find(w->an));
        if (must_drop || (over_cap && has_worker_scratch(scratch, lines, refs, text, batch_entries, stext))) {
            ui_db_unlock_bg();
            trash_free(&trash);
            worker_release(w);
            if (over_cap || s_quit)
                free_worker_scratch(&scratch, &lines, &refs, &text, &batch_entries, &line_hits, &smatches, &stext);
            else
                shrink_worker_scratch(&scratch, &lines, &refs, &text, &batch_entries, &line_hits, &smatches, &stext);
            ui_db_lock_bg();
            w->an = nullptr;
            WakeAllConditionVariable(&s_cv);
            continue;
        }
        if (s_quit) break;
        if (over_cap) {
            ui_db_wait(&s_cv, INFINITE);
            continue;
        }
        if (s_budget_evict_pending) {
            const bool force = s_budget_evict_force;
            s_budget_evict_pending = false;
            s_budget_evict_force = false;
            enforce_budget(force, &trash);
            ui_db_unlock_bg();
            trash_free(&trash);
            run_pending_heapmin();
            ui_db_lock_bg();
            continue;
        }

        DcPoolBatch batch = {};
        u32 wait_ms = INFINITE;
        if (!pick_batch(w, &batch, &wait_ms)) {
            if (trash.outs.count || s_heapmin_pending.load(std::memory_order_relaxed)) {
                ui_db_unlock_bg();
                trash_free(&trash);
                run_pending_heapmin();
                ui_db_lock_bg();
                continue;
            }
            const bool pressure = s_target_bytes != 0 && s_proc_bytes >= s_target_bytes;
            const bool trim_req = w->trim_gen != s_trim_gen;
            if (trim_req) w->trim_gen = s_trim_gen;
            const bool idle_drop = w->an && (trim_req ||
                                             (wait_ms == WORKER_IDLE_MS &&
                                              (pressure || timer_now() - w->last_work >= (f64)WORKER_IDLE_MS * 0.001)));
            if (idle_drop) {
                ui_db_unlock_bg();
                worker_release(w);
                if (pressure || trim_req)
                    free_worker_scratch(&scratch, &lines, &refs, &text, &batch_entries, &line_hits, &smatches, &stext);
                else
                    shrink_worker_scratch(&scratch, &lines, &refs, &text, &batch_entries, &line_hits, &smatches, &stext);
                ui_db_lock_bg();
                w->an = nullptr;
                WakeAllConditionVariable(&s_cv);
                continue;
            }
            if ((pressure || trim_req) && has_worker_scratch(scratch, lines, refs, text, batch_entries, stext)) {
                ui_db_unlock_bg();
                free_worker_scratch(&scratch, &lines, &refs, &text, &batch_entries, &line_hits, &smatches, &stext);
                ui_db_lock_bg();
                continue;
            }
            ui_db_wait(&s_cv, wait_ms);
            continue;
        }

        const u64 code_budget = s_worker_code_budget;
        const bool shrunk = w->ok && w->dc.code_budget > code_budget;
        const bool fresh = w->an != batch.an || w->key != batch.key || w->opts != batch.opts || w->shared != batch.shared || shrunk;
        DcPoolShared* next_shared = fresh ? shared_retain(batch.shared) : nullptr;
        w->an = batch.an;                         // decomp_pool_wait_unused waits for this to become null
        w->key = batch.key;
        w->opts = batch.opts;
        ++s_active_workers;
        batch.timing_gen = batch.st->timing_gen;
        if (batch.st->timing_workers++ == 0) batch.st->wall_active_since = timer_now();
        ui_db_unlock_bg();

        trash_free(&trash);
        run_pending_heapmin(batch.is_stream);
        if (batch.is_bg != w->prio_bg) {
            SetThreadPriority(GetCurrentThread(), batch.is_bg ? THREAD_PRIORITY_LOWEST : THREAD_PRIORITY_BELOW_NORMAL);
            w->prio_bg = batch.is_bg;
        }

        if (fresh) {
            worker_release(w);
            w->shared = next_shared;
        }
        const HANDLE cur_thread = GetCurrentThread();
        u64 cyc0 = 0, cyc1 = 0;
        bool got_cycles = QueryThreadCycleTime(cur_thread, &cyc0) != 0;
        const f64 t0 = timer_now();
        if (fresh) {
            w->ok = w->shared &&
                    decomp_ui_init(&w->dc, batch.an, batch.db, w->shared->types, w->shared->sums, batch.key, batch.opts);
            if (w->ok) w->dc.code_budget = code_budget;
        } else if (w->ok && w->dc.code_budget != code_budget) {
            w->dc.code_budget = code_budget;
        }

        const u32 flags = batch.need_il ? (u32)(DF_IL_LIFTED | DF_IL_SSA | DF_IL_FINAL) : 0u;
        const u32 start_epoch = s_hot_epoch.load(std::memory_order_relaxed);
        batch_entries.count = 0;
        smatches.count = 0;
        stext.count = 0;
        for (u32 i = 0; i < batch.count; ++i) {
            DcPoolDone& r = done[i];
            r = {};
            r.func = batch.funcs[i];
            if (i > 0 && (s_stop_batch.load(std::memory_order_relaxed) ||
                          (!batch.is_hot && s_hot_epoch.load(std::memory_order_relaxed) != start_epoch)))
                continue;
            r.processed = true;
            decomp_ui_reset_scratch();
            r.ok = w->ok && decomp_function(&w->dc, r.func, flags, &scratch);
            if (r.ok && !batch.is_refresh) {
                const Rva start = batch.an->funcs[r.func].start;
                if (batch.has_db_text) {
                    ui_db_lock_shared();
                    r.render_db_ver = batch.db->version;
                    dc_text_render(&scratch, batch.db, start, &lines, &refs, &text);
                    r.sig = lines.count ? dc_text_sig(batch.db, refs.data, refs.count, lines.data, lines.count - 1) : 0u;
                    ui_db_unlock_shared();
                } else {
                    dc_text_render(&scratch, nullptr, start, &lines, &refs, &text);
                    r.sig = 2166136261u;
                }
                if (batch.is_stream) {
                    r.smatch_first = smatches.count;
                    scan_rendered_lines(batch.stream_q, start, lines, text, &line_hits, &smatches, &stext);
                    r.smatch_count = smatches.count - r.smatch_first;
                } else if (lines.count) {
                    r.entry_size = dc_text_pack_entry(r.func, lines, refs, text, &batch_entries, &r.entry_off);
                    r.line_count = lines.count - 1;
                    r.ref_count = refs.count;
                    r.text_len = text.count;
                }
            }
            if (r.ok && !batch.is_stream && batch.want_clone)
                r.cloned = out_clone_compact(&scratch, batch.need_il);
        }
        const f64 now = timer_now();
        const f64 dt = now - t0;
        if (got_cycles) got_cycles = QueryThreadCycleTime(cur_thread, &cyc1) != 0;

        ui_db_lock_bg();
        --s_active_workers;
        w->last_work = now;
        const bool live_st = batch.st->an == batch.an && batch.st->funcs != nullptr;
        const u32 order_before = live_st ? batch.st->order.count : 0;
        const u32 sh_before = live_st ? batch.st->stream_hits.count : 0;
        const u32 sm_before = live_st ? batch.st->stream_more : 0;
        for (u32 i = 0; i < batch.count; ++i) publish_one(batch, &done[i], batch_entries, smatches, stext, &trash);
        // Detach full (or final) staging buffer under lock (~5 us), then Zstd-compress off-lock in parallel.
        if (!batch.is_stream) {
            DcTextPendingChunk pending = {};
            if (DcPoolStore* pst = store_find(batch.an)) {
                if (pst->text.open_buf.count >= DC_TEXT_CHUNK_RAW ||
                    (!pst->todo && !pst->running && pst->text.open_buf.count)) {
                    const u64 ps = pst->text.stored_bytes, pr = pst->text.raw_bytes;
                    dc_text_detach_open(&pst->text, &pending);
                    account_text_delta(pst, ps, pr);
                }
            }
            if (pending.raw_copy) {
                ui_db_unlock_bg();
                const bool comp_ok = dc_text_compress_raw(pending.raw_copy, pending.raw_size, &comp_buf, &comp_scratch);
                free(pending.raw_copy);
                pending.raw_copy = nullptr;
                ui_db_lock_bg();
                if (comp_ok) {
                    if (DcPoolStore* pst = store_find(batch.an)) {
                        const u64 ps = pst->text.stored_bytes, pr = pst->text.raw_bytes;
                        void* old_buf = nullptr;
                        if (dc_text_commit_compressed(&pst->text, pending, comp_buf.data, comp_buf.count, &s_text_cache, &old_buf)) {
                            account_text_delta(pst, ps, pr);
                            trash_push_raw(&trash, old_buf);
                        }
                    }
                }
            }
        }

        if (!batch.is_stream || now - s_last_budget_check >= BUDGET_CHECK_INTERVAL_S) {
            s_last_budget_check = now;
            enforce_budget(false, &trash);
        }
        bool became_idle = false;
        if (batch.st->an == batch.an && batch.st->timing_gen == batch.timing_gen) {
            batch.st->worker_sec += dt;
            if (got_cycles) batch.st->cpu_cycles += cyc1 >= cyc0 ? cyc1 - cyc0 : 0;
            else batch.st->cpu_fallback_sec += dt;
            if (batch.st->timing_workers && --batch.st->timing_workers == 0) {
                const f64 span = timer_now() - batch.st->wall_active_since;
                if (span > 0.0) batch.st->wall_sec += span;
                became_idle = batch.st == s_active && (!batch.st->todo || !can_cache_more(batch.st));
            }
        }

        if (batch.is_bg && s_bg_throttle) {
            w->bg_work_acc += dt;
            if (w->bg_work_acc >= BG_BURST_S) {
                f64 slp = w->bg_work_acc * BG_SLEEP_RATIO;
                if (slp > BG_SLEEP_MAX_S) slp = BG_SLEEP_MAX_S;
                w->bg_resume_at = now + slp;
                w->bg_work_acc = 0.0;
            }
        } else {
            w->bg_work_acc = 0.0;
            w->bg_resume_at = 0.0;
        }

        const bool produced_find = live_st && s_find_open && s_find_an == batch.an &&
                                   (batch.st->order.count != order_before || batch.st->stream_hits.count != sh_before ||
                                    batch.st->stream_more != sm_before ||
                                    (batch.is_stream && batch.st->stream_exhausted && !batch.st->stream_running));
        if (s_waiters || produced_find) WakeAllConditionVariable(&s_cv);
        if (batch.is_hot || batch.need_il || became_idle) session_notify();
        if (ui_db_wanted()) {
            ui_db_unlock_bg();
            trash_free(&trash);
            run_pending_heapmin(batch.is_stream);
            Sleep(0);
            ui_db_lock_bg();
        }
    }
    ui_db_unlock_bg();
    trash_free(&trash);
    vec_free(&trash.outs);
    vec_free(&trash.raw_bufs);
    vec_free(&comp_buf);
    dc_text_comp_scratch_free(&comp_scratch);
    run_pending_heapmin();

    free_worker_scratch(&scratch, &lines, &refs, &text, &batch_entries, &line_hits, &smatches, &stext);
    decomp_ui_thread_end();
    return 0;
}

static void ensure_workers(u32 want) {
    if (s_quit) return;
    if (want > POOL_MAX_THREADS) want = POOL_MAX_THREADS;
    while (s_worker_count < want) {
        const u32 i = s_worker_count;
        s_workers[i] = {};
        s_workers[i].id = i;
        s_workers[i].trim_gen = s_trim_gen;
        s_workers[i].thread = CreateThread(nullptr, 0, pool_worker_main, &s_workers[i], 0, nullptr);
        if (!s_workers[i].thread) break;
        SetThreadPriority(s_workers[i].thread, THREAD_PRIORITY_BELOW_NORMAL);
        ++s_worker_count;
    }
}

static void ensure_started() {
    if (s_started) return;
    s_started = true;
    s_quit = false;
    calibrate_tsc_begin();
    s_stop_batch.store(false, std::memory_order_relaxed);
    decomp_ui_hook();
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    const u32 cpus = si.dwNumberOfProcessors ? si.dwNumberOfProcessors : 1;
    s_cpu_count = cpus;
    u32 bg = cpus <= 2 ? 1 : cpus / 2;
    if (bg > POOL_MAX_BG_THREADS) bg = POOL_MAX_BG_THREADS;
    s_bg_max = bg;
    s_bg_throttle = cpus <= 2;
    refresh_budgets(true);
    ensure_workers(s_worker_limit);
}

// ---- UI thread API ---------------------------------------------------------------------------------------------

void decomp_pool_frame_begin(Session* active, Rva cursor) {
    calibrate_tsc_begin();
    s_frame_ses = active;
    s_frame_cursor = cursor;
    for (u32 p = 0; p < DCPRIO_COUNT; ++p) s_frame_hint_count[p] = 0;
    s_frame_il_func = NONE;
}

void decomp_pool_hint(const Session* s, u32 func, u8 prio) {
    if (!s || s != s_frame_ses || !s->an || func >= s->an->func_count || prio >= DCPRIO_COUNT) return;
    u32& n = s_frame_hint_count[prio];
    if (n < HOT_CAP[prio] && n < FRAME_HINT_CAP) s_frame_hints[prio][n++] = func;
}

void decomp_pool_hint_rva(const Session* s, Rva rva, u8 prio) {
    if (!s || s != s_frame_ses || !s->an || rva == RVA_NONE || prio >= DCPRIO_COUNT) return;
    const u32 f = an_func_containing(s->an, rva);
    if (f != NONE) decomp_pool_hint(s, f, prio);
}

void decomp_pool_request_il(const Session* s, u32 func) {
    if (!s || s != s_frame_ses || !s->an || func >= s->an->func_count) return;
    s_frame_il_func = func;
    decomp_pool_hint(s, func, DCPRIO_IMMEDIATE);
}

void decomp_pool_frame_end() {
    Session* s = s_frame_ses;
    if (!s || !s->an || !s->an->func_count) {
        if (s_active) {
            s_active = nullptr;
            s_max_speed = false;
            WakeAllConditionVariable(&s_cv);
        }
        return;
    }
    ensure_started();
    DcPoolStore* st = store_get_or_create(s);
    if (!st) return;

    const bool switched = s_active != st;
    const bool was_analyzing = st->analyzing;
    st->is_preview = session_is_preview(s);
    st->analyzing = session_busy(s) || st->is_preview;
    if (switched) {
        const u32 cf = s_frame_cursor != RVA_NONE ? an_func_containing(s->an, s_frame_cursor) : NONE;
        if (cf != NONE) st->pick = cf;
        st->active_stamp = ++s_lru_clock;
        s_out_pinned_floor = 0;
    }
    static Rva s_prev_cursor = RVA_NONE;
    if (s_frame_cursor != s_prev_cursor) {
        s_prev_cursor = s_frame_cursor;
        s_out_pinned_floor = 0;
    }
    s_active = st;

    if (!was_analyzing && st->analyzing) s_hot_epoch.fetch_add(1, std::memory_order_release);
    bool wake = switched || (was_analyzing && !st->analyzing);

    // Check if decompile key / options / db changed.
    const u32 key = decomp_ui_key(s);
    const u32 opts = decomp_ui_opts();
    if (st->key != key || st->opts != opts) {
        store_key_reset(st, key, opts);
        wake = true;
    }
    if (st->db_version != s->db.version) {
        st->db_version = s->db.version;
        st->sync = 0;
        if (st->stream_done || st->stream_running) store_reset_stream(st);
        wake = true;
    }

    // Always include cursor's function at immediate priority.
    if (s_frame_cursor != RVA_NONE) decomp_pool_hint_rva(s, s_frame_cursor, DCPRIO_IMMEDIATE);

    // Deduplicate staged hints in priority order into st->hot[].
    if (++st->hot_gen == 0) {
        memset(st->hot_mark, 0, st->count * sizeof(u32));
        st->hot_gen = 1;
    }
    const u32 g = st->hot_gen;
    u32 nhot = 0;
    for (u32 p = 0; p < DCPRIO_COUNT; ++p) {
        for (u32 i = 0; i < s_frame_hint_count[p] && nhot < HOT_MAX; ++i) {
            const u32 f = s_frame_hints[p][i];
            if (f < st->count && st->hot_mark[f] != g) {
                st->hot_mark[f] = g;
                st->hot_prio[f] = (u8)p;
                st->hot[nhot++] = f;
            }
        }
    }
    st->hot_count = nhot;
    st->il_func = s_frame_il_func;

    request_budget_enforce(false);

    const u32 hp = count_hot_pending(st);
    const bool prev_max = s_max_speed;
    s_max_speed = hp > 0 || (!st->analyzing && s_find_open && s_find_an == st->an);
    if (hp > 0 && !prev_max) s_hot_epoch.fetch_add(1, std::memory_order_release);
    if (hp > 0 || (s_max_speed && !prev_max)) wake = true;
    if (!s_bg_paused && !st->analyzing && st->todo && can_cache_more(st) && s_active_workers < s_bg_workers) wake = true;
    if (wake) WakeAllConditionVariable(&s_cv);
}

void decomp_pool_set_paused(bool paused) {
    if (s_bg_paused == paused) return;
    s_bg_paused = paused;
    if (paused) s_hot_epoch.fetch_add(1, std::memory_order_release);     // abort in-flight background sweep batches
    else if (s_started) WakeAllConditionVariable(&s_cv);
}

void decomp_pool_set_find(Session* s, bool open, Rva near_rva) {
    const bool prev = s_find_open;
    const Analysis* prev_an = s_find_an;
    const bool allow = open && s && s->an && !session_busy(s) && !session_is_preview(s);
    s_find_open = allow;
    s_find_an = allow ? s->an : nullptr;
    if (!s_find_open) s_find_has_q = false;
    if (s_find_open) {
        ensure_started();
        if (DcPoolStore* st = store_get_or_create(s)) {
            if (!prev || prev_an != s->an) {
                const u32 f = near_rva != RVA_NONE ? an_func_containing(s->an, near_rva) : NONE;
                if (f != NONE) st->pick = f;
                st->active_stamp = ++s_lru_clock;
            }
            const u32 key = decomp_ui_key(s);
            const u32 opts = decomp_ui_opts();
            if (st->key != key || st->opts != opts) store_key_reset(st, key, opts);
            if (st->db_version != s->db.version) {
                st->db_version = s->db.version;
                st->sync = 0;
                if (st->stream_done || st->stream_running) store_reset_stream(st);
            }
            s_active = st;
            s_max_speed = true;
        }
    }
    if (s_find_open != prev || s_find_an != prev_an) {
        if (s_started) request_budget_enforce(false);
        WakeAllConditionVariable(&s_cv);
    }
}

void decomp_pool_set_find_query(Session* s, const FindQuery* q) {
    if (!q || !s || !s->an || session_busy(s) || session_is_preview(s)) {
        s_find_has_q = false;
        return;
    }
    const bool prev_has = s_find_has_q;
    const bool q_changed = !prev_has || !same_find_query(s_find_q, *q);
    s_find_has_q = true;
    s_find_q = *q;
    if (DcPoolStore* st = store_get_or_create(s)) {
        if (!st->stream_q_valid || !same_find_query(st->stream_q, *q)) {
            store_reset_stream(st);
            st->stream_q = *q;
            st->stream_q_valid = true;
            if (s_started) request_budget_enforce(false);
            WakeAllConditionVariable(&s_cv);
        } else if (q_changed) {
            if (s_started) request_budget_enforce(false);
            WakeAllConditionVariable(&s_cv);
        }
    }
}

const DecompOut* decomp_pool_get_out(const Session* s, u32 func, u32* out_key, bool* has_il, u32* il_key) {
    if (!s || !s->an) return nullptr;
    DcPoolStore* st = store_find(s->an);
    if (!st || func >= st->count) return nullptr;
    DcPoolOut* o = st->funcs[func].out;
    if (!o) return nullptr;
    o->stamp = ++s_lru_clock;
    dc_text_touch(&st->text, func, o->stamp);
    if (o->has_il) o->il_stamp = o->stamp;
    if (out_key) *out_key = o->key;
    if (has_il) *has_il = o->has_il != 0;
    if (il_key) *il_key = o->il_key;
    return &o->out;
}

const DecompOut* decomp_pool_peek_out(const Session* s, u32 func, u32* out_key) {
    if (!s || !s->an) return nullptr;
    const DcPoolStore* st = store_find(s->an);
    if (!st || func >= st->count) return nullptr;
    const DcPoolOut* o = st->funcs[func].out;
    if (!o) return nullptr;
    if (out_key) *out_key = o->key;
    return &o->out;
}

u8 decomp_pool_func_state(const Session* s, u32 func) {
    if (!s || !s->an) return DPS_TODO;
    const DcPoolStore* st = store_find(s->an);
    if (!st || func >= st->count) return DPS_TODO;
    return st->funcs[func].state;
}

u32 decomp_pool_out_gen(const Session* s) {
    if (!s || !s->an) return 0;
    const DcPoolStore* st = store_find(s->an);
    return st ? st->out_gen : 0;
}

const u32* decomp_pool_out_events(const Session* s, u32* count) {
    *count = 0;
    if (!s || !s->an) return nullptr;
    const DcPoolStore* st = store_find(s->an);
    if (!st) return nullptr;
    *count = st->out_events.count;
    return st->out_events.data;
}

// ---- find.cpp compact C text interface -------------------------------------------------------------------------

DcPoolStore* decomp_pool_store(Session* s) {
    if (!s || !s->an) return nullptr;
    ensure_started();
    return store_get_or_create(s);
}

DcPoolStore* decomp_pool_store_of(const Analysis* an) { return store_find(an); }
u32 decomp_pool_store_count(const DcPoolStore* st) { return st ? st->count : 0; }

const u32* decomp_pool_store_order(const DcPoolStore* st, u32* count) {
    *count = st ? st->order.count : 0;
    return st ? st->order.data : nullptr;
}

void decomp_pool_store_reset_order(DcPoolStore* st) {
    if (!st) return;
    st->order.count = 0;
    for (u32 f = 0; f < st->count; ++f)
        if (dc_text_has(&st->text, f)) vec_push(&st->order, f);
}

void decomp_pool_store_clear_order(DcPoolStore* st) {
    if (st) st->order.count = 0;
}

const DcTextStore* decomp_pool_store_text_store(const DcPoolStore* st) {
    return st ? &st->text : nullptr;
}

bool decomp_pool_store_sync_pending(const DcPoolStore* st) { return st && st->sync < st->count; }

static Vec<DcPoolLine> s_sync_lines;
static Vec<Rva> s_sync_refs;
static Vec<char> s_sync_text;

bool decomp_pool_store_sync(DcPoolStore* st, f64 until) {
    if (!st || !st->funcs) return false;
    const Database* db = &st->ses->db;
    while (st->sync < st->count && timer_now() < until) {
        for (u32 k = 0; k < 64 && st->sync < st->count; ++k, ++st->sync) {
            const u32 f = st->sync;
            DcPoolFunc& t = st->funcs[f];
            if (t.state != DPS_DONE || !dc_text_has(&st->text, f)) continue;
            const DcPoolLine* ln = nullptr;
            const Rva* rf = nullptr;
            const char* tx = nullptr;
            u32 nlines = 0, nrefs = 0;
            if (!dc_text_get(&st->text, f, &s_text_cache, &ln, &nlines, &tx, &rf, &nrefs)) continue;
            const u32 sig = dc_text_sig(db, rf, nrefs, ln, nlines);
            if (sig == st->text.slots[f].sig) continue;
            if (t.out && t.out->key == st->key) {
                // Fast path: re-render compact C text from the cached DecompOut without re-decompiling.
                dc_text_render(&t.out->out, db, st->an->funcs[f].start, &s_sync_lines, &s_sync_refs, &s_sync_text);
                const u64 ps = st->text.stored_bytes, pr = st->text.raw_bytes;
                dc_text_install(&st->text, f, s_sync_lines, s_sync_refs, s_sync_text, sig, &s_text_cache, &s_comp_scratch,
                                ++s_lru_clock, &s_comp_state);
                account_text_delta(st, ps, pr);
                vec_push(&st->order, f);
            } else {
                const u64 ps = st->text.stored_bytes, pr = st->text.raw_bytes;
                dc_text_drop(&st->text, f, &s_text_cache);
                account_text_delta(st, ps, pr);
                store_requeue_one(st, f);
            }
        }
        if (st->todo) WakeAllConditionVariable(&s_cv);
    }
    return st->sync < st->count;
}

bool decomp_pool_store_chunk_may_match(const DcPoolStore* st, u32 func, const FindQuery* q, u64 qhash,
                                       DcTextCache* cache) {
    if (!st || !st->funcs || func >= st->count) return false;
    return dc_text_chunk_may_match(&st->text, func, cache ? cache : &s_text_cache, q, qhash);
}

bool decomp_pool_store_text(const DcPoolStore* st, u32 func, const DcPoolLine** lines, u32* line_count,
                            const char** text, DcTextCache* cache) {
    if (!st || !st->funcs || func >= st->count) return false;
    return dc_text_get(&st->text, func, cache ? cache : &s_text_cache, lines, line_count, text);
}

bool decomp_pool_store_has_stream_hits(const DcPoolStore* st) {
    return st && (st->stream_hits.count > 0 || st->stream_more > 0);
}

void decomp_pool_store_take_stream_hits(DcPoolStore* st, Vec<DcPoolStreamHit>* hits, Vec<char>* text, u32* more) {
    hits->count = 0;
    text->count = 0;
    *more = 0;
    if (!st) return;
    if (st->stream_hits.count && vec_reserve(hits, st->stream_hits.count)) {
        memcpy(hits->data, st->stream_hits.data, (size_t)st->stream_hits.count * sizeof(DcPoolStreamHit));
        hits->count = st->stream_hits.count;
    }
    if (st->stream_text.count && vec_reserve(text, st->stream_text.count)) {
        memcpy(text->data, st->stream_text.data, st->stream_text.count);
        text->count = st->stream_text.count;
    }
    *more = st->stream_more;
    st->stream_hits.count = 0;
    st->stream_text.count = 0;
    st->stream_more = 0;
}

// ---- status / lifecycle ----------------------------------------------------------------------------------------

DcPoolStatus decomp_pool_status(const Session* s) {
    if (!s_target_bytes) refresh_budgets(false);
    DcPoolStatus r = {};
    r.text_bytes = s_text_bytes;
    r.text_raw_bytes = s_text_raw_bytes;
    r.out_bytes = s_out_bytes;
    r.text_budget = s_text_budget;
    r.out_budget = s_out_budget;
    r.active_workers = s_active_workers;
    r.worker_limit = s_worker_limit;
    r.unloaded = s_unloaded_total;
    if (!s || !s->an) return r;
    const DcPoolStore* st = store_find(s->an);
    if (!st) {
        r.total = s->an->func_count;
        r.preview = session_is_preview(s);
        return r;
    }
    r.done = st->done;
    r.streamed = is_streaming_store(st) ? st->stream_done : 0;
    r.failed = st->failed;
    r.total = st->count;
    r.hot_pending = count_hot_pending(st);
    r.max_speed = s_max_speed && st == s_active;
    r.full = (st->stream_latched || !can_cache_more(st)) && st->todo > 0;
    r.streaming = is_streaming_store(st) && r.full && (st->done + st->stream_done + st->failed < st->count || st->stream_running > 0);
    r.preview = st->is_preview;
    f64 wall = st->wall_sec;
    if (st->timing_workers > 0) {
        const f64 cur = timer_now() - st->wall_active_since;
        if (cur > 0.0) wall += cur;
    }
    r.wall_sec = wall;
    const f64 rate = tsc_sec_per_cycle();
    if (st->cpu_cycles && rate > 0.0) r.cpu_sec = (f64)st->cpu_cycles * rate + st->cpu_fallback_sec;
    else r.cpu_sec = st->worker_sec;
    return r;
}

bool decomp_pool_busy() {
    if (!s_active || !s_active->an) return false;
    if (s_active_workers > 0 || s_active->running > 0) return true;
    if (count_hot_pending(s_active) > 0) return true;
    if (s_active->analyzing) return false;
    if (s_find_open && s_find_an == s_active->an) {
        if (!s_active->stream_latched && s_active->todo > 0 && can_cache_more(s_active)) return true;
        if (s_find_has_q && s_active->done + s_active->stream_done + s_active->failed < s_active->count) return true;
    }
    return !s_bg_paused && s_active->todo > 0 && can_cache_more(s_active);
}

bool decomp_pool_c_busy(const Analysis* an) {
    const DcPoolStore* st = store_find(an);
    if (!st || st->analyzing) return false;
    if (st->sync < st->count || st->running > 0 || decomp_pool_store_has_stream_hits(st)) return true;
    if (is_streaming_store(st)) return st->done + st->stream_done + st->failed < st->count;
    return st->done + st->failed < st->count && can_cache_more(st);
}

void decomp_pool_wait_cv(u32 ms) { ui_db_wait(&s_cv, ms); }
void decomp_pool_wake() { WakeAllConditionVariable(&s_cv); }

void decomp_pool_on_budget_changed() {
    for (DcPoolStore& st : s_stores) st.stream_latched = false;
    request_budget_enforce(true);
    if (s_target_bytes && s_proc_bytes >= s_target_bytes) ++s_trim_gen;
    WakeAllConditionVariable(&s_cv);
}

u32 decomp_pool_trim_distant() {
    evict_outs(0, true);
    const u32 unloaded = evict_texts(0, ~0ull);
    s_freed_since_heapmin = 0;
    s_heapmin_pending.store(true, std::memory_order_release);
    s_heapmin_force.store(true, std::memory_order_release);
    ++s_trim_gen;
    refresh_budgets(true);
    if (!s_started && unloaded) ensure_started();
    WakeAllConditionVariable(&s_cv);
    return unloaded;
}

DcPoolStore* decomp_pool_detach(const Analysis* a) {
    if (!a || !s_started) return nullptr;
    const bool held = ui_db_held();
    if (!held) ui_db_lock();
    if (s_active && s_active->an == a) {
        s_active = nullptr;
        s_max_speed = false;
    }
    if (s_find_an == a) {
        s_find_an = nullptr;
        s_find_open = false;
        s_find_has_q = false;
    }
    DcPoolStore* detached = nullptr;
    for (DcPoolStore& st : s_stores) {
        if (st.an != a) continue;
        s_text_bytes -= st.text.stored_bytes;
        s_text_raw_bytes -= st.text.raw_bytes;
        s_out_bytes -= st.out_bytes;
        s_il_count -= st.il_count;
        dc_text_cache_invalidate_store(&s_text_cache, &st.text);
        detached = (DcPoolStore*)malloc(sizeof(DcPoolStore));
        if (detached) {
            *detached = st;
            st = {};
        } else {
            s_text_bytes += st.text.stored_bytes;
            s_text_raw_bytes += st.text.raw_bytes;
            s_out_bytes += st.out_bytes;
            s_il_count += st.il_count;
            store_free(&st);
        }
        break;
    }
    s_hot_epoch.fetch_add(1, std::memory_order_release);    // abort in-flight sweep batches on `a` early
    WakeAllConditionVariable(&s_cv);
    if (!held) ui_db_unlock();
    return detached;
}

void decomp_pool_wait_unused(const Analysis* a) {
    if (!a) return;
    ui_db_lock_bg();
    if (s_started) {
        ++s_waiters;
        for (;;) {
            bool used = false;
            for (u32 i = 0; i < s_worker_count; ++i) used |= s_workers[i].an == a;
            if (!used) break;
            WakeAllConditionVariable(&s_cv);
            ui_db_wait(&s_cv, 50);
        }
        --s_waiters;
    }
    ui_db_unlock_bg();
}

void decomp_pool_free_detached(DcPoolStore* st) {
    if (!st) return;
    dc_text_store_free(&st->text, nullptr);
    if (st->funcs) {
        for (u32 i = 0; i < st->count; ++i) {
            if (st->funcs[i].out) {
                decomp_out_free(&st->funcs[i].out->out);
                free(st->funcs[i].out);
            }
        }
        free(st->funcs);
    }
    shared_release(st->shared);
    free(st->hot_mark);
    free(st->hot_prio);
    free(st->stream_mark);
    vec_free(&st->order);
    vec_free(&st->stream_hits);
    vec_free(&st->stream_text);
    vec_free(&st->out_events);
    free(st);
}

void decomp_pool_before_free(const Analysis* a) {
    if (!a || !s_started) return;
    DcPoolStore* st = decomp_pool_detach(a);
    const bool held = ui_db_held();
    if (held) ui_db_unlock();
    decomp_pool_wait_unused(a);
    decomp_pool_free_detached(st);
    if (held) ui_db_lock();
}

void decomp_pool_shutdown() {
    if (!s_started) return;
    const bool held = ui_db_held();
    if (!held) ui_db_lock();
    s_quit = true;
    s_stop_batch.store(true, std::memory_order_release);
    s_active = nullptr;
    s_find_open = false;
    s_find_an = nullptr;
    s_find_has_q = false;
    WakeAllConditionVariable(&s_cv);
    ui_db_unlock();
    for (u32 i = 0; i < s_worker_count; ++i) {
        WaitForSingleObject(s_workers[i].thread, INFINITE);
        CloseHandle(s_workers[i].thread);
        s_workers[i] = {};
    }
    s_worker_count = 0;
    s_bg_workers = 0;
    s_active_workers = 0;
    for (DcPoolStore& st : s_stores) store_free(&st);
    dc_text_cache_free(&s_text_cache);
    dc_text_comp_scratch_free(&s_comp_state);
    vec_free(&s_comp_scratch);
    vec_free(&s_sync_lines);
    vec_free(&s_sync_refs);
    vec_free(&s_sync_text);
    s_text_bytes = s_text_raw_bytes = s_out_bytes = 0;
    s_il_count = 0;
    s_unloaded_total = 0;
    s_freed_since_heapmin = 0;
    s_heapmin_pending.store(false, std::memory_order_relaxed);
    s_heapmin_force.store(false, std::memory_order_relaxed);
    s_last_heapmin_ms.store(0, std::memory_order_relaxed);
    s_last_budget_check = 0.0;
    s_out_pinned_floor = 0;
    s_bg_paused = false;
    s_budget_evict_pending = false;
    s_budget_evict_force = false;
    s_started = false;
    if (held) ui_db_lock();
}

const char* decomp_pool_state() {
    static char buf[320];
    const DcPoolStatus st = decomp_pool_status(ui_ses());
    snprintf(buf, sizeof(buf),
             "pool: done=%u/%u streamed=%u failed=%u hot=%u workers=%u/%u max=%d full=%d stream=%d text=%llu/%llu raw=%llu out=%llu/%llu unloaded=%u wall_ms=%.1f cpu_ms=%.1f",
             st.done, st.total, st.streamed, st.failed, st.hot_pending, st.active_workers, st.worker_limit, (int)st.max_speed,
             (int)st.full, (int)st.streaming, (unsigned long long)st.text_bytes, (unsigned long long)st.text_budget,
             (unsigned long long)st.text_raw_bytes, (unsigned long long)st.out_bytes, (unsigned long long)st.out_budget,
             st.unloaded, st.wall_sec * 1000.0, st.cpu_sec * 1000.0);
    return buf;
}
