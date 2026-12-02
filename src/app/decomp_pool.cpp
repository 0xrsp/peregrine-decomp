#include "app/decomp_pool.h"
#include "app/find.h"
#include "app/ui.h"
#include "core/timer.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

constexpr u32 POOL_MAX_THREADS = 8;             // max worker threads in max-speed mode
constexpr u64 POOL_TEXT_MAX = 1 * GiB;          // compressed compact C text kept over all open files
constexpr u64 POOL_OUT_MAX = 256 * MiB;         // full DecompOut kept over all open files (LRU)
constexpr u64 POOL_WORKER_CODE = 16 * MiB;      // per-worker loaded x86 code cache budget
constexpr u32 POOL_IL_MAX = 8;                  // functions keeping full IL text at once
constexpr u32 WORKER_IDLE_MS = 5000;            // idle workers release Decompiler + TypeCache after 5 s
constexpr u32 STREAM_TEXT_CAP = 32 * MiB;       // cap on buffered streamed hit line text before draining

// Reduced-speed background pacing (worker 0 only, when no hot work and Ctrl+F is closed): ~25% of 1 core.
constexpr f64 BG_BURST_S = 0.015;               // work burst before sleeping (15 ms)
constexpr f64 BG_SLEEP_RATIO = 3.0;             // sleep = work * ratio (25% duty cycle)
constexpr f64 BG_SLEEP_MAX_S = 0.250;           // cap sleep after a slow function (250 ms)

constexpr u32 HOT_CAP[DCPRIO_COUNT] = { 32, 64, 192, 256 };
constexpr u32 HOT_MAX = 544;

struct DcPoolFunc {
    // Full interactive DecompOut for C listing, Decompiler panel, hover preview.
    // Compact rendered C text for Ctrl+F search lives in DcPoolStore::text (chunked LZ4).
    DecompOut* out;
    u64 out_bytes;
    u64 out_stamp;                              // LRU timestamp
    u32 out_key;                                // decomp_ui_key `out` was built with
    u32 il_key;                                 // decomp_ui_key `il` was built with
    u64 il_stamp;
    u8 has_il;
    u8 state;                                   // DcPoolState (for compact C text cache)
    u8 refreshing;                              // already DPS_DONE, currently being refreshed for `out` or `il`
};

struct StreamMatch {
    u32 line;
    Rva rva;
    u32 off;
    u32 len;
};

struct DcPoolWorker {
    u32 id;
    HANDLE thread;
    Decompiler dc;
    DecompTypeCache* types;
    const Analysis* an;                         // `dc` / `types` were built for this analysis; null = holds nothing
    u32 key;
    u32 opts;
    bool ok;
    f64 last_work;                              // timer_now() when this worker last finished a job
    f64 bg_work_acc;                            // worker 0: accumulated bg burst time (seconds)
    f64 bg_resume_at;                           // worker 0: next time bg work may resume
};

struct DcPoolJob {
    DcPoolStore* st;
    const Analysis* an;
    Database* db;
    u32 func;
    u32 key;
    u32 opts;
    bool is_hot;
    bool need_il;
    bool is_refresh;
    bool is_bg;                                 // reduced-speed background sweep job
    bool is_stream;                             // over text cache budget: scan against `stream_q` without caching
    u32 stream_gen;                             // st->stream_gen when picked
    FindQuery stream_q;                         // snapshot of active query for unlocked worker scanning
};

bool same_find_query(const FindQuery& a, const FindQuery& b) {
    return a.match_case == b.match_case && a.byte_count == b.byte_count && !strcmp(a.pat[0], b.pat[0]);
}

void scan_rendered_lines(const FindQuery& q, Rva fstart, const Vec<DcPoolLine>& lines, const Vec<char>& text,
                         Vec<StreamMatch>* out) {
    out->count = 0;
    const u32 nlines = lines.count ? lines.count - 1 : 0;
    for (u32 i = 0; i < nlines; ++i) {
        const u32 a = lines.data[i].off, b = lines.data[i + 1].off;
        if (find_in_line(&q, text.data + a, b - a)) {
            vec_push(out, StreamMatch{ i, lines.data[i].lo != RVA_NONE ? lines.data[i].lo : fstart, a, b - a });
        }
    }
}

}  // namespace

struct DcPoolStore {
    const Analysis* an;
    Session* ses;
    u32 key;                                    // decomp_ui_key it was built with
    u32 opts;                                   // decomp_ui_opts()
    u32 db_version;
    u32 sync;                                   // next function to check for user name / comment changes
    DcPoolFunc* funcs;
    DcTextStore text;                           // chunked LZ4 compact C text for Ctrl+F search
    u32 count, done, failed, todo, running;
    u32 pick;                                   // background / Ctrl+F sweep cursor
    u64 active_stamp;                           // LRU timestamp for inactive-tab text eviction
    bool is_preview;                            // session_is_preview(ses)
    Vec<u32> order;                             // finished / updated cached functions for find.cpp scan_thread

    // Streaming search state when text budget is full and Ctrl+F C-mode has an active query.
    u32* stream_mark;                           // [count]: == stream_gen when uncached func was streamed
    u32 stream_gen;
    u32 stream_pick;
    u32 stream_done;                            // uncached functions streamed cleanly for `stream_gen`
    u32 stream_running;                         // workers currently streaming for `stream_gen`
    bool stream_q_valid;
    FindQuery stream_q;
    Vec<DcPoolStreamHit> stream_hits;
    Vec<char> stream_text;
    u32 stream_more;

    // Prioritized hot list committed at the end of each UI frame (ordered by DcPoolPrio, deduplicated).
    u32 hot[HOT_MAX];
    u32 hot_count;
    u32* hot_mark;                              // per function: == hot_gen when currently in `hot`
    u32 hot_gen;
    u32 il_func;                                // function requested by the IL panel (NONE = none)

    // Change notification stream for clisting_view.
    u32 out_gen;
    Vec<u32> out_events;
};

static CONDITION_VARIABLE s_cv = CONDITION_VARIABLE_INIT;
static bool s_started, s_quit;
static DcPoolWorker s_workers[POOL_MAX_THREADS];
static u32 s_worker_count;
static u32 s_active_workers;
static DcPoolStore s_stores[MAX_DOCS];
static DcPoolStore* s_active;                   // active tab's store
static const Analysis* s_drop;                  // analysis about to be freed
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
static DcTextCache s_text_cache;
static Vec<u8> s_comp_scratch;

// Per-frame hint staging buffers (UI thread only).
static Session* s_frame_ses;
static Rva s_frame_cursor;
static u32 s_frame_hints[DCPRIO_COUNT][256];
static u32 s_frame_hint_count[DCPRIO_COUNT];
static u32 s_frame_il_func = NONE;

// ---- compact C text budget & inactive-tab eviction -------------------------------------------------------------

static void account_text_delta(const DcPoolStore* st, u64 prev_stored, u64 prev_raw) {
    s_text_bytes = s_text_bytes - prev_stored + st->text.stored_bytes;
    s_text_raw_bytes = s_text_raw_bytes - prev_raw + st->text.raw_bytes;
}

static void seal_store_open_buf(DcPoolStore* st) {
    if (!st || !st->text.open_buf.count) return;
    const u64 ps = st->text.stored_bytes, pr = st->text.raw_bytes;
    dc_text_seal(&st->text, &s_comp_scratch);
    account_text_delta(st, ps, pr);
}

static bool has_evictable_inactive(const DcPoolStore* keep) {
    for (const DcPoolStore& st : s_stores) {
        if (!st.an || &st == keep || &st == s_active || st.an == s_find_an) continue;
        if (st.text.stored_bytes > 0) return true;
    }
    return false;
}

static void evict_store_text(DcPoolStore* victim) {
    if (!victim || !victim->funcs || !victim->text.stored_bytes) return;
    const u64 ps = victim->text.stored_bytes, pr = victim->text.raw_bytes;
    dc_text_store_clear(&victim->text, &s_text_cache);
    account_text_delta(victim, ps, pr);
    for (u32 f = 0; f < victim->count; ++f) {
        DcPoolFunc& fn = victim->funcs[f];
        if (fn.state == DPS_DONE) {
            fn.state = DPS_TODO;
            --victim->done;
            ++victim->todo;
        }
    }
    victim->order.count = 0;
    victim->pick = 0;
}

// Ensures `s_text_bytes < POOL_TEXT_MAX` if possible by compressing the open staging buffer and evicting
// least-recently-used inactive tabs' compact C text (never evicting `keep`, `s_active`, or `s_find_an`).
static bool ensure_text_budget(DcPoolStore* keep) {
    if (s_text_bytes < POOL_TEXT_MAX) return true;
    if (keep) seal_store_open_buf(keep);
    if (s_text_bytes < POOL_TEXT_MAX) return true;

    while (s_text_bytes >= POOL_TEXT_MAX) {
        DcPoolStore* victim = nullptr;
        for (DcPoolStore& st : s_stores) {
            if (!st.an || &st == keep || &st == s_active || st.an == s_find_an) continue;
            if (!st.text.stored_bytes) continue;
            if (!victim || st.active_stamp < victim->active_stamp) victim = &st;
        }
        if (!victim) break;
        evict_store_text(victim);
    }
    return s_text_bytes < POOL_TEXT_MAX;
}

static bool can_cache_more(const DcPoolStore* st) {
    return s_text_bytes < POOL_TEXT_MAX || has_evictable_inactive(st);
}

static bool is_streaming_store(const DcPoolStore* st) {
    return st && s_find_open && s_find_an == st->an && s_find_has_q;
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
    st->stream_hits.count = 0;
    st->stream_text.count = 0;
    st->stream_more = 0;
}

static void append_stream_matches(DcPoolStore* st, u32 func, const Vec<char>& text, const Vec<StreamMatch>& matches) {
    for (u32 i = 0; i < matches.count; ++i) {
        const StreamMatch& m = matches.data[i];
        if (st->stream_hits.count >= FIND_HITS_MAX || st->stream_text.count + m.len > STREAM_TEXT_CAP) {
            ++st->stream_more;
            continue;
        }
        const u32 toff = st->stream_text.count;
        if (m.len) {
            if (!vec_reserve(&st->stream_text, toff + m.len)) { ++st->stream_more; continue; }
            memcpy(st->stream_text.data + toff, text.data + m.off, m.len);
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
    return sizeof(DecompOut) + (u64)o->lines.cap * sizeof(DecompLine) + (u64)o->toks.cap * sizeof(DcTok) + o->pool.cap +
           (u64)o->var_keys.cap * sizeof(u32) + o->il[0].cap + o->il[1].cap + o->il[2].cap;
}

static DecompOut* out_clone_compact(const DecompOut* src, bool with_il, u64* bytes_out) {
    DecompOut* dst = (DecompOut*)calloc(1, sizeof(DecompOut));
    if (!dst) return nullptr;
    bool ok = vec_clone_exact(&dst->lines, src->lines) && vec_clone_exact(&dst->toks, src->toks) &&
              vec_clone_exact(&dst->pool, src->pool) && vec_clone_exact(&dst->var_keys, src->var_keys);
    if (ok && with_il)
        for (u32 i = 0; i < 3 && ok; ++i) ok = vec_clone_exact(&dst->il[i], src->il[i]);
    if (!ok) {
        decomp_out_free(dst);
        free(dst);
        return nullptr;
    }
    dst->stats = src->stats;
    dst->nparams = src->nparams;
    dst->ret = src->ret;
    memcpy(dst->warn, src->warn, sizeof(dst->warn));
    *bytes_out = out_byte_size(dst);
    return dst;
}

static void drop_il_only(DcPoolFunc* fn) {
    if (!fn->has_il) return;
    if (fn->out) {
        const u64 il_b = (u64)fn->out->il[0].cap + fn->out->il[1].cap + fn->out->il[2].cap;
        for (u32 i = 0; i < 3; ++i) vec_free(&fn->out->il[i]);
        fn->out_bytes -= il_b;
        s_out_bytes -= il_b;
    }
    fn->has_il = 0;
    fn->il_key = 0;
    if (s_il_count) --s_il_count;
}

static void drop_out(DcPoolStore* st, u32 f, bool record_event) {
    DcPoolFunc& fn = st->funcs[f];
    if (!fn.out) return;
    if (fn.has_il && s_il_count) --s_il_count;
    s_out_bytes -= fn.out_bytes;
    decomp_out_free(fn.out);
    free(fn.out);
    fn.out = nullptr;
    fn.out_bytes = 0;
    fn.has_il = 0;
    fn.il_key = 0;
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

static bool is_pinned(const DcPoolStore* st, u32 f) {
    return (st->hot_mark && st->hot_mark[f] == st->hot_gen && st->hot_gen != 0) || st->il_func == f;
}

static void evict_old_il(const DcPoolStore* keep_st, u32 keep_f) {
    while (s_il_count > POOL_IL_MAX) {
        DcPoolStore* best_st = nullptr;
        u32 best_f = NONE;
        u64 best_stamp = ~0ull;
        for (DcPoolStore& st : s_stores) {
            if (!st.an || !st.funcs) continue;
            for (u32 f = 0; f < st.count; ++f) {
                if (!st.funcs[f].has_il) continue;
                if (&st == keep_st && f == keep_f) continue;
                if (st.funcs[f].il_stamp < best_stamp) {
                    best_stamp = st.funcs[f].il_stamp;
                    best_st = &st;
                    best_f = f;
                }
            }
        }
        if (!best_st) break;
        drop_il_only(&best_st->funcs[best_f]);
    }
}

// Frees oldest unpinned DecompOut entries until `s_out_bytes + need <= POOL_OUT_MAX`.
static void evict_outs(u64 need) {
    if (s_out_bytes + need <= POOL_OUT_MAX) return;
    const u64 target = POOL_OUT_MAX > 16 * MiB + need ? POOL_OUT_MAX - 16 * MiB - need : 0;
    for (u32 pass = 0; pass < 4 && s_out_bytes > target; ++pass) {
        u64 min_s = ~0ull, max_s = 0;
        u32 evictable = 0;
        for (DcPoolStore& st : s_stores) {
            if (!st.an || !st.funcs) continue;
            for (u32 f = 0; f < st.count; ++f) {
                if (!st.funcs[f].out || is_pinned(&st, f)) continue;
                const u64 s = st.funcs[f].out_stamp;
                if (s < min_s) min_s = s;
                if (s > max_s) max_s = s;
                ++evictable;
            }
        }
        if (!evictable) break;
        const u64 cutoff = min_s + (max_s - min_s) / 4;
        for (DcPoolStore& st : s_stores) {
            if (!st.an || !st.funcs || s_out_bytes <= target) continue;
            for (u32 f = 0; f < st.count && s_out_bytes > target; ++f) {
                if (!st.funcs[f].out || is_pinned(&st, f)) continue;
                if (st.funcs[f].out_stamp <= cutoff) drop_out(&st, f, true);
            }
        }
    }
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
    free(st->hot_mark);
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
    empty->stream_mark = (u32*)calloc(n, sizeof(u32));
    if (!empty->funcs || !empty->hot_mark || !empty->stream_mark || !dc_text_store_init(&empty->text, n)) {
        dc_text_store_free(&empty->text, &s_text_cache);
        free(empty->funcs);
        free(empty->hot_mark);
        free(empty->stream_mark);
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
    empty->il_func = NONE;
    empty->out_gen = 1;
    empty->active_stamp = ++s_lru_clock;
    return empty;
}

static void store_key_reset(DcPoolStore* st, u32 key, u32 opts) {
    st->key = key;
    st->opts = opts;
    ++st->out_gen;
    st->out_events.count = 0;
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
        // DPS_RUNNING stays DPS_RUNNING; when the worker returns with an old key, it puts it back into DPS_TODO.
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
    if (w->types) decomp_types_free(w->types);
    w->types = nullptr;
    w->ok = false;
}

static bool hot_func_pending(const DcPoolStore* st, u32 f) {
    const DcPoolFunc& fn = st->funcs[f];
    if (fn.state == DPS_RUNNING || fn.state == DPS_FAILED || fn.refreshing) return false;
    return !fn.out || fn.out_key != st->key;
}

static bool il_func_pending(const DcPoolStore* st) {
    const u32 f = st->il_func;
    if (f == NONE || f >= st->count) return false;
    const DcPoolFunc& fn = st->funcs[f];
    if (fn.state == DPS_RUNNING || fn.state == DPS_FAILED || fn.refreshing) return false;
    return !fn.out || fn.out_key != st->key || !fn.has_il || fn.il_key != st->key;
}

static u32 count_hot_pending(const DcPoolStore* st) {
    if (!st || !st->funcs) return 0;
    u32 n = il_func_pending(st) ? 1u : 0u;
    for (u32 i = 0; i < st->hot_count; ++i) {
        const u32 f = st->hot[i];
        if (f >= st->count) continue;
        const DcPoolFunc& fn = st->funcs[f];
        if (fn.state == DPS_FAILED) continue;
        if (fn.state == DPS_RUNNING || fn.refreshing || !fn.out || fn.out_key != st->key) ++n;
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
    if (!st->todo || !st->stream_mark || !st->stream_gen) return NONE;
    for (u32 n = 0; n < st->count; ++n) {
        const u32 f = st->stream_pick;
        st->stream_pick = f + 1 < st->count ? f + 1 : 0;
        if (st->funcs[f].state == DPS_TODO && st->stream_mark[f] != st->stream_gen) return f;
    }
    return NONE;
}

// Picks the next job for worker `w` under the database lock. Sets `*wait_ms` when no job is ready now.
static bool pick_job(DcPoolWorker* w, DcPoolJob* out, u32* wait_ms) {
    *wait_ms = w->an ? WORKER_IDLE_MS : INFINITE;
    DcPoolStore* st = s_active;
    if (!st || !st->an || st->an == s_drop || !st->funcs) return false;

    auto claim = [&](u32 f, bool is_hot, bool need_il, bool is_bg, bool is_stream) -> bool {
        DcPoolFunc& fn = st->funcs[f];
        const bool is_refresh = !is_stream && fn.state == DPS_DONE;
        if (is_refresh) {
            fn.refreshing = 1;
        } else {
            fn.state = DPS_RUNNING;
            --st->todo;
            ++st->running;
            if (is_stream) ++st->stream_running;
        }
        *out = DcPoolJob{ st, st->an, &st->ses->db, f, st->key, st->opts, is_hot, need_il, is_refresh, is_bg, is_stream,
                          is_stream ? st->stream_gen : 0u, is_stream ? s_find_q : FindQuery{} };
        return true;
    };

    // 1. IL panel request (priority 0, max speed, any worker).
    if (il_func_pending(st)) return claim(st->il_func, true, true, false, false);

    // 2. Hot functions: immediate, visible, ±3 scroll screens, clickable on screen (max speed, any worker).
    for (u32 i = 0; i < st->hot_count; ++i) {
        const u32 f = st->hot[i];
        if (f < st->count && hot_func_pending(st, f)) return claim(f, true, f == st->il_func, false, false);
    }

    // 3. Ctrl+F open: sweep all functions at max speed across all workers (streaming past text cache cap).
    if (s_find_open && s_find_an == st->an) {
        const u32 f = pick_sweep(st);
        if (f != NONE) return claim(f, false, false, false, false);
        if (s_find_has_q) {
            const u32 sf = pick_stream(st);
            if (sf != NONE) return claim(sf, false, false, false, true);
        }
        return false;
    }

    // 4. Reduced-speed background sweep: worker 0 only, final analysis only, duty-cycled.
    if (w->id == 0 && !st->is_preview && st->todo && can_cache_more(st)) {
        const f64 now = timer_now();
        if (now < w->bg_resume_at) {
            const f64 rem_ms = (w->bg_resume_at - now) * 1000.0;
            *wait_ms = rem_ms < 1.0 ? 1u : (u32)rem_ms + 1u;
            return false;
        }
        const u32 f = pick_sweep(st);
        if (f != NONE) return claim(f, false, false, true, false);
    }
    return false;
}

static void publish_job(const DcPoolJob& job, const DecompOut* scratch, bool ok, DecompOut* cloned, u64 cloned_bytes,
                        Vec<DcPoolLine>* lines, Vec<Rva>* refs, Vec<char>* text, Vec<StreamMatch>* smatches) {
    DcPoolStore* st = job.st;
    if (st->an != job.an || !st->funcs) {
        if (cloned) { decomp_out_free(cloned); free(cloned); }
        return;
    }
    DcPoolFunc& fn = st->funcs[job.func];
    const bool stale = st->key != job.key;
    if (job.is_refresh) {
        fn.refreshing = 0;
        if (stale || !ok || !cloned) {
            if (cloned) { decomp_out_free(cloned); free(cloned); }
            return;
        }
        if (job.is_hot || job.need_il) evict_outs(cloned_bytes);
        if (fn.out) drop_out(st, job.func, false);
        fn.out = cloned;
        fn.out_bytes = cloned_bytes;
        fn.out_stamp = ++s_lru_clock;
        fn.out_key = job.key;
        s_out_bytes += cloned_bytes;
        if (job.need_il) {
            fn.has_il = 1;
            fn.il_key = job.key;
            fn.il_stamp = s_lru_clock;
            ++s_il_count;
            evict_old_il(st, job.func);
        }
        push_out_event(st, job.func);
        return;
    }

    --st->running;
    if (job.is_stream && job.stream_gen == st->stream_gen && st->stream_running) --st->stream_running;

    if (stale) {
        fn.state = DPS_TODO;
        ++st->todo;
        if (cloned) { decomp_out_free(cloned); free(cloned); }
        return;
    }

    const Database* db = &st->ses->db;

    // Streaming-only job (past text cache budget): emit matches, discard full text, leave uncached.
    if (job.is_stream) {
        if (cloned) { decomp_out_free(cloned); free(cloned); }
        if (!ok || !lines->count) {
            fn.state = DPS_FAILED;
            ++st->failed;
            return;
        }
        if (job.stream_gen == st->stream_gen) {
            const u32 sig = dc_text_sig(db, refs->data, refs->count, lines->data, lines->count - 1);
            if (sig != 2166136261u) {
                dc_text_render(scratch, db, st->an->funcs[job.func].start, lines, refs, text);
                scan_rendered_lines(job.stream_q, st->an->funcs[job.func].start, *lines, *text, smatches);
            }
            if (smatches->count) append_stream_matches(st, job.func, *text, *smatches);
            if (st->stream_mark && st->stream_mark[job.func] != st->stream_gen) {
                st->stream_mark[job.func] = st->stream_gen;
                ++st->stream_done;
            }
        }
        fn.state = DPS_TODO;
        ++st->todo;
        return;
    }

    // Full DecompOut for C listing / Decompiler / IL panel.
    if (ok && cloned) {
        const bool keep = job.is_hot || job.need_il || s_out_bytes + cloned_bytes <= POOL_OUT_MAX;
        if (keep) {
            if (job.is_hot || job.need_il) evict_outs(cloned_bytes);
            if (fn.out) drop_out(st, job.func, false);
            fn.out = cloned;
            fn.out_bytes = cloned_bytes;
            fn.out_stamp = ++s_lru_clock;
            fn.out_key = job.key;
            s_out_bytes += cloned_bytes;
            if (job.need_il) {
                fn.has_il = 1;
                fn.il_key = job.key;
                fn.il_stamp = s_lru_clock;
                ++s_il_count;
                evict_old_il(st, job.func);
            }
            push_out_event(st, job.func);
        } else {
            decomp_out_free(cloned);
            free(cloned);
        }
    } else {
        if (cloned) { decomp_out_free(cloned); free(cloned); }
        if (!ok && fn.out) drop_out(st, job.func, true);
    }

    // Compact C text for Ctrl+F search (chunked LZ4, bounded by POOL_TEXT_MAX).
    if (ok && lines->count) {
        const u32 sig = dc_text_sig(db, refs->data, refs->count, lines->data, lines->count - 1);
        if (sig != 2166136261u) dc_text_render(scratch, db, st->an->funcs[job.func].start, lines, refs, text);

        if (ensure_text_budget(st)) {
            const u64 ps = st->text.stored_bytes, pr = st->text.raw_bytes;
            const bool installed = dc_text_install(&st->text, job.func, *lines, *refs, *text, sig, &s_text_cache, &s_comp_scratch);
            account_text_delta(st, ps, pr);
            if (installed) {
                if (st->stream_mark && st->stream_mark[job.func] == st->stream_gen && st->stream_gen != 0) {
                    st->stream_mark[job.func] = 0;
                    if (st->stream_done) --st->stream_done;
                }
                fn.state = DPS_DONE;
                ++st->done;
                vec_push(&st->order, job.func);
                if (!st->todo && !st->running && st->text.open_buf.count) seal_store_open_buf(st);
                return;
            }
        } else {
            // Hot function finished while text cache is full: keep DecompOut, skip caching compact text,
            // and scan it immediately if a streaming Ctrl+F query is active so it isn't decompiled twice.
            if (is_streaming_store(st) && st->stream_mark && st->stream_gen != 0 && st->stream_mark[job.func] != st->stream_gen) {
                scan_rendered_lines(s_find_q, st->an->funcs[job.func].start, *lines, *text, smatches);
                if (smatches->count) append_stream_matches(st, job.func, *text, *smatches);
                st->stream_mark[job.func] = st->stream_gen;
                ++st->stream_done;
            }
            fn.state = DPS_TODO;
            ++st->todo;
            return;
        }
    }

    // Decompilation or compact-text allocation failed.
    const u64 ps = st->text.stored_bytes, pr = st->text.raw_bytes;
    dc_text_drop(&st->text, job.func, &s_text_cache);
    account_text_delta(st, ps, pr);
    if (st->stream_mark && st->stream_mark[job.func] == st->stream_gen && st->stream_gen != 0) {
        st->stream_mark[job.func] = 0;
        if (st->stream_done) --st->stream_done;
    }
    fn.state = DPS_FAILED;
    ++st->failed;
    vec_push(&st->order, job.func);
}

static DWORD WINAPI pool_worker_main(void* param) {
    DcPoolWorker* w = (DcPoolWorker*)param;
    DecompOut scratch = {};
    Vec<DcPoolLine> lines = {};
    Vec<Rva> refs = {};
    Vec<char> text = {};
    Vec<StreamMatch> smatches = {};

    ui_db_lock_bg();
    for (;;) {
        const bool must_drop = w->an && (s_quit || w->an == s_drop || !s_active || s_active->an != w->an);
        if (must_drop) {
            ui_db_unlock_bg();
            worker_release(w);
            ui_db_lock_bg();
            w->an = nullptr;
            WakeAllConditionVariable(&s_cv);
            continue;
        }
        if (s_quit) break;

        DcPoolJob job = {};
        u32 wait_ms = INFINITE;
        if (!pick_job(w, &job, &wait_ms)) {
            if (w->an && wait_ms == WORKER_IDLE_MS && timer_now() - w->last_work >= (f64)WORKER_IDLE_MS * 0.001) {
                ui_db_unlock_bg();
                worker_release(w);
                ui_db_lock_bg();
                w->an = nullptr;
                WakeAllConditionVariable(&s_cv);
                continue;
            }
            ui_db_wait(&s_cv, wait_ms);
            continue;
        }

        const bool fresh = w->an != job.an || w->key != job.key || w->opts != job.opts;
        w->an = job.an;                         // decomp_pool_before_free waits for this to become null
        w->key = job.key;
        w->opts = job.opts;
        ++s_active_workers;
        const bool want_clone = !job.is_stream && (job.is_hot || job.need_il || s_out_bytes < POOL_OUT_MAX);
        ui_db_unlock_bg();

        const f64 t0 = timer_now();
        if (fresh) {
            worker_release(w);
            w->types = decomp_types_new(job.an);
            w->ok = decomp_ui_init(&w->dc, job.an, job.db, w->types, job.key, job.opts);
            if (w->ok) w->dc.code_budget = POOL_WORKER_CODE;
        }
        decomp_ui_reset_scratch();
        const u32 flags = job.need_il ? (u32)(DF_IL_LIFTED | DF_IL_SSA | DF_IL_FINAL) : 0u;
        const bool ok = w->ok && decomp_function(&w->dc, job.func, flags, &scratch);
        smatches.count = 0;
        if (ok && !job.is_refresh) {
            const Rva fstart = job.an->funcs[job.func].start;
            dc_text_render(&scratch, nullptr, fstart, &lines, &refs, &text);
            if (job.is_stream) scan_rendered_lines(job.stream_q, fstart, lines, text, &smatches);
        }
        u64 cloned_bytes = 0;
        DecompOut* cloned = ok && want_clone ? out_clone_compact(&scratch, job.need_il, &cloned_bytes) : nullptr;
        const f64 now = timer_now();
        const f64 dt = now - t0;

        ui_db_lock_bg();
        --s_active_workers;
        w->last_work = now;
        publish_job(job, &scratch, ok, cloned, cloned_bytes, &lines, &refs, &text, &smatches);

        if (job.is_bg) {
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

        WakeAllConditionVariable(&s_cv);
        const bool notify_ui = job.is_hot || job.need_il;
        if (notify_ui) session_notify();
    }
    ui_db_unlock_bg();

    decomp_out_free(&scratch);
    vec_free(&lines);
    vec_free(&refs);
    vec_free(&text);
    vec_free(&smatches);
    decomp_ui_thread_end();
    return 0;
}

static void ensure_started() {
    if (s_started) return;
    s_started = true;
    s_quit = false;
    decomp_ui_hook();
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    const u32 cpus = si.dwNumberOfProcessors ? si.dwNumberOfProcessors : 1;
    u32 n = cpus <= 2 ? 1 : cpus <= 4 ? cpus - 1 : cpus / 2;
    if (n > POOL_MAX_THREADS) n = POOL_MAX_THREADS;
    for (u32 i = 0; i < n; ++i) {
        s_workers[i] = {};
        s_workers[i].id = i;
        s_workers[i].thread = CreateThread(nullptr, 0, pool_worker_main, &s_workers[i], 0, nullptr);
        if (!s_workers[i].thread) break;
        SetThreadPriority(s_workers[i].thread, THREAD_PRIORITY_BELOW_NORMAL);
        ++s_worker_count;
    }
}

// ---- UI thread API ---------------------------------------------------------------------------------------------

void decomp_pool_frame_begin(Session* active, Rva cursor) {
    s_frame_ses = active;
    s_frame_cursor = cursor;
    for (u32 p = 0; p < DCPRIO_COUNT; ++p) s_frame_hint_count[p] = 0;
    s_frame_il_func = NONE;
}

void decomp_pool_hint(const Session* s, u32 func, u8 prio) {
    if (!s || s != s_frame_ses || !s->an || func >= s->an->func_count || prio >= DCPRIO_COUNT) return;
    u32& n = s_frame_hint_count[prio];
    if (n < HOT_CAP[prio]) s_frame_hints[prio][n++] = func;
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
    const bool was_preview = st->is_preview;
    st->is_preview = session_is_preview(s);
    if (switched) {
        const u32 cf = s_frame_cursor != RVA_NONE ? an_func_containing(s->an, s_frame_cursor) : NONE;
        if (cf != NONE) st->pick = cf;
        st->active_stamp = ++s_lru_clock;
    }
    s_active = st;

    bool wake = switched || (was_preview && !st->is_preview);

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
                st->hot[nhot++] = f;
            }
        }
    }
    st->hot_count = nhot;
    st->il_func = s_frame_il_func;

    const u32 hp = count_hot_pending(st);
    const bool prev_max = s_max_speed;
    s_max_speed = hp > 0 || (s_find_open && s_find_an == st->an);
    if (hp > 0 || (s_max_speed && !prev_max)) wake = true;
    if (!st->is_preview && st->todo && can_cache_more(st) && s_active_workers == 0) wake = true;
    if (wake) WakeAllConditionVariable(&s_cv);
}

void decomp_pool_set_find(Session* s, bool open, Rva near_rva) {
    const bool prev = s_find_open;
    const Analysis* prev_an = s_find_an;
    s_find_open = open && s && s->an;
    s_find_an = s_find_open ? s->an : nullptr;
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
    if (s_find_open != prev || s_find_an != prev_an) WakeAllConditionVariable(&s_cv);
}

void decomp_pool_set_find_query(Session* s, const FindQuery* q) {
    if (!q || !s || !s->an) {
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
            WakeAllConditionVariable(&s_cv);
        } else if (q_changed) {
            WakeAllConditionVariable(&s_cv);
        }
    }
}

const DecompOut* decomp_pool_get_out(const Session* s, u32 func, u32* out_key, bool* has_il, u32* il_key) {
    if (!s || !s->an) return nullptr;
    DcPoolStore* st = store_find(s->an);
    if (!st || func >= st->count) return nullptr;
    DcPoolFunc& fn = st->funcs[func];
    if (!fn.out) return nullptr;
    fn.out_stamp = ++s_lru_clock;
    if (fn.has_il) fn.il_stamp = fn.out_stamp;
    if (out_key) *out_key = fn.out_key;
    if (has_il) *has_il = fn.has_il != 0;
    if (il_key) *il_key = fn.il_key;
    return fn.out;
}

const DecompOut* decomp_pool_peek_out(const Session* s, u32 func, u32* out_key) {
    if (!s || !s->an) return nullptr;
    const DcPoolStore* st = store_find(s->an);
    if (!st || func >= st->count) return nullptr;
    const DcPoolFunc& fn = st->funcs[func];
    if (!fn.out) return nullptr;
    if (out_key) *out_key = fn.out_key;
    return fn.out;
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
            if (t.out && t.out_key == st->key) {
                // Fast path: re-render compact C text from the cached DecompOut without re-decompiling.
                dc_text_render(t.out, db, st->an->funcs[f].start, &s_sync_lines, &s_sync_refs, &s_sync_text);
                const u64 ps = st->text.stored_bytes, pr = st->text.raw_bytes;
                dc_text_install(&st->text, f, s_sync_lines, s_sync_refs, s_sync_text, sig, &s_text_cache, &s_comp_scratch);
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

bool decomp_pool_store_text(const DcPoolStore* st, u32 func, const DcPoolLine** lines, u32* line_count,
                            const char** text) {
    if (!st || !st->funcs || func >= st->count) return false;
    return dc_text_get(&st->text, func, &s_text_cache, lines, line_count, text);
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
    DcPoolStatus r = {};
    r.text_bytes = s_text_bytes;
    r.text_raw_bytes = s_text_raw_bytes;
    r.out_bytes = s_out_bytes;
    r.active_workers = s_active_workers;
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
    r.full = !can_cache_more(st) && st->todo > 0;
    r.streaming = is_streaming_store(st) && r.full && (st->done + st->stream_done + st->failed < st->count || st->stream_running > 0);
    r.preview = st->is_preview;
    return r;
}

bool decomp_pool_busy() {
    if (!s_active || !s_active->an || s_active->an == s_drop) return false;
    if (s_active_workers > 0 || s_active->running > 0) return true;
    if (count_hot_pending(s_active) > 0) return true;
    if (s_find_open && s_find_an == s_active->an) {
        if (s_active->todo > 0 && can_cache_more(s_active)) return true;
        if (s_find_has_q && s_active->done + s_active->stream_done + s_active->failed < s_active->count) return true;
    }
    return !s_active->is_preview && s_active->todo > 0 && can_cache_more(s_active);
}

bool decomp_pool_c_busy(const Analysis* an) {
    const DcPoolStore* st = store_find(an);
    if (!st) return false;
    if (st->sync < st->count || st->running > 0 || decomp_pool_store_has_stream_hits(st)) return true;
    if (is_streaming_store(st)) return st->done + st->stream_done + st->failed < st->count;
    return st->done + st->failed < st->count && can_cache_more(st);
}

void decomp_pool_wait_cv(u32 ms) { ui_db_wait(&s_cv, ms); }
void decomp_pool_wake() { WakeAllConditionVariable(&s_cv); }

void decomp_pool_before_free(const Analysis* a) {
    if (!s_started) return;
    const bool held = ui_db_held();
    if (!held) ui_db_lock();
    s_drop = a;
    if (s_active && s_active->an == a) s_active = nullptr;
    if (s_find_an == a) { s_find_an = nullptr; s_find_open = false; s_find_has_q = false; }
    WakeAllConditionVariable(&s_cv);
    for (;;) {
        bool used = false;
        for (u32 i = 0; i < s_worker_count; ++i) used |= s_workers[i].an == a;
        if (!used) break;
        ui_db_wait(&s_cv, 50);
    }
    for (DcPoolStore& st : s_stores)
        if (st.an == a) store_free(&st);
    s_drop = nullptr;
    if (!held) ui_db_unlock();
}

void decomp_pool_shutdown() {
    if (!s_started) return;
    const bool held = ui_db_held();
    if (!held) ui_db_lock();
    s_quit = true;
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
    s_active_workers = 0;
    for (DcPoolStore& st : s_stores) store_free(&st);
    dc_text_cache_free(&s_text_cache);
    vec_free(&s_comp_scratch);
    vec_free(&s_sync_lines);
    vec_free(&s_sync_refs);
    vec_free(&s_sync_text);
    s_text_bytes = s_text_raw_bytes = s_out_bytes = 0;
    s_il_count = 0;
    s_started = false;
    if (held) ui_db_lock();
}

const char* decomp_pool_state() {
    static char buf[256];
    const DcPoolStatus st = decomp_pool_status(ui_ses());
    snprintf(buf, sizeof(buf), "pool: done=%u/%u streamed=%u failed=%u hot=%u workers=%u/%u max=%d full=%d stream=%d text=%llu raw=%llu out=%llu",
             st.done, st.total, st.streamed, st.failed, st.hot_pending, st.active_workers, s_worker_count, (int)st.max_speed,
             (int)st.full, (int)st.streaming, (unsigned long long)st.text_bytes, (unsigned long long)st.text_raw_bytes,
             (unsigned long long)st.out_bytes);
    return buf;
}
