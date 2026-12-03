#include "app/find.h"
#include "app/decomp_pool.h"
#include "app/ui.h"
#include "core/jobs.h"
#include "core/ram_budget.h"
#include "core/timer.h"
#include "db/db_types.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

constexpr f64 SLICE = 0.0015;               // seconds the scan thread holds the database lock
constexpr u32 STR_TEXT = 16384;             // a string item's full text (its line shows the first 300 characters)
constexpr u32 MAX_SEARCH_WORKERS = 16;
constexpr u32 LISTING_BATCH_PER_THREAD = 512;
constexpr u32 C_BATCH_PER_THREAD = 64;

struct Scan {
    bool active;
    Session* ses;
    const Analysis* an;
    FindQuery q;
    bool c;
    // Listing: the layout the lines were counted with.
    const ListingIndex* lix;
    const void* chunks;
    u32 line_count, db_version;
    u32 pos;                                // next line, or next entry of `from` / DcPoolStore.order
    bool refine;                            // only filter the previous query's hits (`from`)
    bool quiet;                             // a rescan after an edit: the old hits stay until it is done
    bool done;
    u32 more, next_more;
    Vec<FindHit> hits, next, from;
};

struct FindWorkerScratch {
    LsLineText line_buf;
    char str_buf[STR_TEXT];
};

struct ListingJobArg {
    const Scan* scan;
    const ListingIndex* base_ix;
    ListingCacheEntry* cache;
    u32* stamp;
    FindWorkerScratch* scratch;
    Vec<FindHit>* out;
    u32 lo;
    u32 hi;
};

struct CJobArg {
    const Scan* scan;
    const DcPoolStore* st;
    const u32* order;
    u32 batch_start;
    u32 lo;
    u32 hi;
    u32* slot_counts;
    Vec<FindHit>* out;
};

}  // namespace

static bool s_started, s_quit, s_open;
static HANDLE s_scan_thread;
static Session* s_find_ses;                 // session the find bar was last updated for
static const Analysis* s_c_an;              // analysis being C-searched (null when C mode is off or bar closed)
static Scan s_scan;
static ListingCacheEntry* s_par_caches[MAX_SEARCH_WORKERS];     // per-worker generated listing lines ([0] = scan thread)
static u32 s_par_stamps[MAX_SEARCH_WORKERS];
static FindWorkerScratch* s_par_scratch[MAX_SEARCH_WORKERS];
static Vec<FindHit> s_par_hits[MAX_SEARCH_WORKERS];
static const Database* s_warmed_db;
static u32 s_warmed_ver;

static bool ensure_par_worker(u32 idx) {
    if (idx >= MAX_SEARCH_WORKERS) return false;
    if (!s_par_caches[idx]) {
        ListingCacheEntry* c = (ListingCacheEntry*)malloc(LISTING_CACHE * sizeof(ListingCacheEntry));
        if (!c) return false;
        for (u32 i = 0; i < LISTING_CACHE; ++i) { c[i].chunk = NONE; c[i].stamp = 0; }
        s_par_caches[idx] = c;
        s_par_stamps[idx] = 0;
    }
    if (!s_par_scratch[idx]) {
        s_par_scratch[idx] = (FindWorkerScratch*)malloc(sizeof(FindWorkerScratch));
        if (!s_par_scratch[idx]) return false;
    }
    return true;
}

// Pre-populates lazy DbTypes caches before concurrent listing workers read from `db`.
static void warm_db_for_parallel(Database* db) {
    if (!db) return;
    if (s_warmed_db == db && s_warmed_ver == db->version) return;
    db_types(db);
    const Vec<UserRec>& dt = db->tables[UT_DATATYPE];
    for (u32 i = 0; i < dt.count; ++i) db_type_at(db, dt.data[i].rva, nullptr);
    const Vec<UserRec>& eq = db->tables[UT_EQUATE];
    for (u32 i = 0; i < eq.count; ++i) {
        const char* name = db_str(db, eq.data[i].v0);
        if (!name[0]) continue;
        char full[300];
        snprintf(full, sizeof(full), "enum %s", name);
        if (!db_find_type(db, full)) db_find_type(db, name);
    }
    s_warmed_db = db;
    s_warmed_ver = db->version;
}

// ---- hits -----------------------------------------------------------------------------------------------------

static bool hit_before(const FindHit& a, const FindHit& b) { return a.func != b.func ? a.func < b.func : a.line < b.line; }

static u32 lower_bound(const Vec<FindHit>& v, const FindHit& key) {
    u32 lo = 0, hi = v.count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (hit_before(v.data[mid], key)) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}

static void add_hit(const FindHit& h) {
    Scan& j = s_scan;
    Vec<FindHit>* v = j.quiet ? &j.next : &j.hits;
    if (v->count < FIND_HITS_MAX) vec_push(v, h);
    else ++(j.quiet ? j.next_more : j.more);
}

// ---- scanning ---------------------------------------------------------------------------------------------------

static bool listing_current(const Scan& j) {
    const ListingIndex* ix = j.ses->lix;
    return ix && ix == j.lix && ix->chunks == j.chunks && ix->line_count == j.line_count && ix->db_version == j.db_version &&
           j.ses->db.version == j.db_version;
}

// A whole string item: its line only shows the start. Escapes as the line has them.
static bool long_string_matches(const Scan& j, Rva r, FindWorkerScratch* scratch) {
    const u32 s = an_string_at(j.an, r);
    if (s == NONE || j.an->strings[s].len < 280) return false;
    const u32 n = an_string_text(j.an, s, scratch->str_buf, STR_TEXT);
    for (u32 at = 0; at < n; at += 3500)    // the matcher looks at 4096 characters
        if (find_in_line(&j.q, scratch->str_buf + at, n - at)) return true;
    return false;
}

static bool line_matches(const Scan& j, ListingIndex* ix, const LsLine& ln, FindWorkerScratch* scratch) {
    if (ln.kind == LK_BLANK || ln.kind == LK_RULE) return false;
    ListingFormat fmt = {};
    fmt.show_bytes = true;
    listing_format(ix, &ln, &fmt, &scratch->line_buf);
    if (find_in_line(&j.q, scratch->line_buf.text, scratch->line_buf.len)) return true;
    if (ln.kind == LK_STRING && long_string_matches(j, ln.rva, scratch)) return true;
    const Image* img = &j.an->prog->img;
    return j.q.byte_count && lk_is_item(ln.kind) && ln.kind != LK_UNINIT && find_in_bytes(&j.q, img->mem, (u32)img->mem_size, ln.rva, ln.size);
}

static void listing_scan_worker(void* p) {
    ListingJobArg* a = (ListingJobArg*)p;
    const Scan& j = *a->scan;
    ListingIndex ix = *a->base_ix;
    ix.cache = a->cache;
    ix.stamp = *a->stamp;
    for (u32 pos = a->lo; pos < a->hi; ++pos) {
        if (j.refine) {
            const FindHit h = j.from.data[pos];
            if (line_matches(j, &ix, h.ln, a->scratch)) vec_push(a->out, h);
            continue;
        }
        const LsLine* l = listing_line(&ix, pos);
        if (!l) break;
        const LsLine ln = *l;
        if (line_matches(j, &ix, ln, a->scratch)) vec_push(a->out, FindHit{ NONE, pos, ln.rva, ln });
    }
    *a->stamp = ix.stamp;
}

static void scan_listing(f64 until) {
    Scan& j = s_scan;
    if (!listing_current(j)) return;        // the UI thread restarts it with the new layout
    const u32 total = j.refine ? j.from.count : j.line_count;
    const u32 remaining = j.pos < total ? total - j.pos : 0;
    const u32 threads = ram_budget_search_threads();
    u32 nw = threads > 1 && remaining >= 256 ? (threads < MAX_SEARCH_WORKERS ? threads : MAX_SEARCH_WORKERS) : 1;
    if (nw > 1) {
        u32 ready = 0;
        while (ready < nw && ensure_par_worker(ready)) ++ready;
        nw = ready;
    }
    if (nw > 1) {
        warm_db_for_parallel((Database*)j.ses->lix->db);
        u32 batch = nw * LISTING_BATCH_PER_THREAD;
        if (batch > remaining) batch = remaining;
        const u32 base_pos = j.pos;
        ListingJobArg args[MAX_SEARCH_WORKERS];
        Job jobs[MAX_SEARCH_WORKERS];
        for (u32 w = 0; w < nw; ++w) {
            const u32 lo = base_pos + (u32)((u64)batch * w / nw);
            const u32 hi = base_pos + (u32)((u64)batch * (w + 1) / nw);
            s_par_hits[w].count = 0;
            args[w] = { &j, j.ses->lix, s_par_caches[w], &s_par_stamps[w], s_par_scratch[w], &s_par_hits[w], lo, hi };
        }
        for (u32 w = 1; w < nw; ++w) job_start(&jobs[w], listing_scan_worker, &args[w]);
        listing_scan_worker(&args[0]);
        for (u32 w = 1; w < nw; ++w) job_wait(&jobs[w]);
        for (u32 w = 0; w < nw; ++w) {
            const Vec<FindHit>& vh = s_par_hits[w];
            for (u32 k = 0; k < vh.count; ++k) add_hit(vh.data[k]);
        }
        j.pos = base_pos + batch;
    } else {
        ListingIndex ix = *j.ses->lix;      // the same lines through this thread's own cache
        ix.cache = s_par_caches[0];
        ix.stamp = s_par_stamps[0];
        FindWorkerScratch* scratch = s_par_scratch[0];
        for (u32 n = 0; j.pos < total; ++n) {
            if ((n & 31) == 31 && timer_now() > until) break;
            if (j.refine) {
                const FindHit h = j.from.data[j.pos++];
                if (line_matches(j, &ix, h.ln, scratch)) add_hit(h);
                continue;
            }
            const LsLine* l = listing_line(&ix, j.pos);
            if (!l) { j.pos = total; break; }
            const LsLine ln = *l;
            if (line_matches(j, &ix, ln, scratch)) add_hit(FindHit{ NONE, j.pos, ln.rva, ln });
            ++j.pos;
        }
        s_par_stamps[0] = ix.stamp;
    }
    if (j.pos < total) return;
    j.done = true;
    vec_free(&j.from);
    if (!j.quiet) return;
    vec_free(&j.hits);
    j.hits = j.next;
    j.more = j.next_more;
    j.next = {};
    j.next_more = 0;
    j.quiet = false;
}

// The hits of one function replace the ones it had (it may have been decompiled again).
static void replace_func_hits(u32 f, const FindHit* data, u32 count) {
    Scan& j = s_scan;
    const u32 a = lower_bound(j.hits, FindHit{ f, 0, 0, {} });
    u32 b = a;
    while (b < j.hits.count && j.hits.data[b].func == f) ++b;
    u32 n = count;
    const u32 rest = j.hits.count - (b - a);
    if (rest + n > FIND_HITS_MAX) {
        j.more += rest + n - FIND_HITS_MAX;
        n = FIND_HITS_MAX - rest;
    }
    if (!vec_reserve(&j.hits, rest + n)) return;
    memmove(j.hits.data + a + n, j.hits.data + b, (size_t)(j.hits.count - b) * sizeof(FindHit));
    if (n) memcpy(j.hits.data + a, data, n * sizeof(FindHit));
    j.hits.count = rest + n;
}

static void scan_func(const DcPoolStore* st, u32 f, Vec<FindHit>* found) {
    const Scan& j = s_scan;
    found->count = 0;
    const DcPoolLine* ln = nullptr;
    const char* text = nullptr;
    u32 line_count = 0;
    if (decomp_pool_store_text(st, f, &ln, &line_count, &text, nullptr)) {
        const Rva start = j.an->funcs[f].start;
        for (u32 i = 0; i < line_count; ++i)
            if (find_in_line(&j.q, text + ln[i].off, ln[i + 1].off - ln[i].off))
                vec_push(found, FindHit{ f, i, ln[i].lo != RVA_NONE ? ln[i].lo : start, {} });
    }
    replace_func_hits(f, found->data, found->count);
}

static void c_scan_worker(void* p) {
    CJobArg* a = (CJobArg*)p;
    const Scan& j = *a->scan;
    for (u32 k = a->lo; k < a->hi; ++k) {
        const u32 f = a->order[k];
        const u32 before = a->out->count;
        const DcPoolLine* ln = nullptr;
        const char* text = nullptr;
        u32 line_count = 0;
        if (decomp_pool_store_text(a->st, f, &ln, &line_count, &text, nullptr)) {
            const Rva start = j.an->funcs[f].start;
            for (u32 i = 0; i < line_count; ++i)
                if (find_in_line(&j.q, text + ln[i].off, ln[i + 1].off - ln[i].off))
                    vec_push(a->out, FindHit{ f, i, ln[i].lo != RVA_NONE ? ln[i].lo : start, {} });
        }
        a->slot_counts[k - a->batch_start] = a->out->count - before;
    }
}

static void scan_c(DcPoolStore* st, f64 until, Vec<FindHit>* found) {
    Scan& j = s_scan;
    if (decomp_pool_store_sync(st, until)) return;
    if (!j.active) { j.done = true; return; }
    u32 norder = 0;
    const u32* order = decomp_pool_store_order(st, &norder);
    const u32 remaining = j.pos < norder ? norder - j.pos : 0;
    const u32 threads = ram_budget_search_threads();
    if (threads > 1 && remaining >= 32) {
        const u32 nw = threads < MAX_SEARCH_WORKERS ? threads : MAX_SEARCH_WORKERS;
        u32 batch = nw * C_BATCH_PER_THREAD;
        if (batch > remaining) batch = remaining;
        const u32 base_pos = j.pos;
        u32 slot_counts[MAX_SEARCH_WORKERS * C_BATCH_PER_THREAD];
        CJobArg args[MAX_SEARCH_WORKERS];
        Job jobs[MAX_SEARCH_WORKERS];
        for (u32 w = 0; w < nw; ++w) {
            const u32 lo = base_pos + (u32)((u64)batch * w / nw);
            const u32 hi = base_pos + (u32)((u64)batch * (w + 1) / nw);
            s_par_hits[w].count = 0;
            args[w] = { &j, st, order, base_pos, lo, hi, slot_counts, &s_par_hits[w] };
        }
        for (u32 w = 1; w < nw; ++w) job_start(&jobs[w], c_scan_worker, &args[w]);
        c_scan_worker(&args[0]);
        for (u32 w = 1; w < nw; ++w) job_wait(&jobs[w]);
        for (u32 w = 0; w < nw; ++w) {
            u32 off = 0;
            const FindHit* base = s_par_hits[w].data;
            for (u32 k = args[w].lo; k < args[w].hi; ++k) {
                const u32 cnt = slot_counts[k - base_pos];
                replace_func_hits(order[k], cnt ? base + off : nullptr, cnt);
                off += cnt;
            }
        }
        j.pos = base_pos + batch;
    } else {
        while (j.pos < norder && timer_now() < until) scan_func(st, order[j.pos++], found);
    }
    j.done = j.pos >= norder && !decomp_pool_store_sync_pending(st);
}

static DWORD WINAPI scan_thread(void*) {
    Vec<FindHit> found = {};
    ui_db_lock_bg();
    while (!s_quit) {
        Scan& j = s_scan;
        DcPoolStore* st = s_c_an ? decomp_pool_store_of(s_c_an) : nullptr;
        const bool sync = st && decomp_pool_store_sync_pending(st);
        u32 norder = 0;
        if (st && j.c) decomp_pool_store_order(st, &norder);
        const bool more_c = j.active && j.c && st && s_c_an == j.an && j.pos < norder;
        const bool work = s_open && (sync || more_c || (j.active && !j.done && (j.c ? st != nullptr && s_c_an == j.an : listing_current(j))));
        if (!work) { decomp_pool_wait_cv(100); continue; }        // 100 ms: the listing catches up on the UI thread
        const f64 until = timer_now() + SLICE;
        if (j.c || !j.active) scan_c(st, until, &found);
        else scan_listing(until);
        ui_db_unlock_bg();
        Sleep(0);
        ui_db_lock_bg();
    }
    ui_db_unlock_bg();
    vec_free(&found);
    return 0;
}

// ---- UI thread ----------------------------------------------------------------------------------------------------

static void start() {
    if (s_started) return;
    if (!ensure_par_worker(0)) {
        free(s_par_caches[0]);
        s_par_caches[0] = nullptr;
        free(s_par_scratch[0]);
        s_par_scratch[0] = nullptr;
        return;
    }
    s_started = true;
    s_quit = false;
    s_scan_thread = CreateThread(nullptr, 0, scan_thread, nullptr, 0, nullptr);
    decomp_ui_hook();
}

static void scan_clear() {
    vec_free(&s_scan.hits);
    vec_free(&s_scan.next);
    vec_free(&s_scan.from);
    s_scan = {};
}

static void cache_reset() {
    for (u32 w = 0; w < MAX_SEARCH_WORKERS; ++w) {
        if (!s_par_caches[w]) continue;
        for (u32 i = 0; i < LISTING_CACHE; ++i) { s_par_caches[w][i].chunk = NONE; s_par_caches[w][i].stamp = 0; }
        s_par_stamps[w] = 0;
    }
}

// Every hit of `q` is a hit of the finished search: typing on only filters.
static bool refines(const Scan& j, const FindQuery& q) {
    return j.active && j.done && !j.quiet && !j.more && q.match_case == j.q.match_case && !q.len[1] && !q.byte_count && q.len[0] >= j.q.len[0] &&
           strstr(q.pat[0], j.q.pat[0]);
}

static bool same_query(const FindQuery& a, const FindQuery& b) {
    return a.match_case == b.match_case && a.byte_count == b.byte_count && !strcmp(a.pat[0], b.pat[0]);
}

void find_update(Session* s, const char* query, bool match_case, bool c, Rva near_rva) {
    start();
    if (!s_started) return;
    Scan& j = s_scan;
    const bool opened = !s_open;
    s_open = true;
    s_find_ses = s;
    if (!s || !s->an || !s->lix) {
        if (j.active) scan_clear();
        s_c_an = nullptr;
        decomp_pool_set_find(nullptr, false, RVA_NONE);
        return;
    }
    // While Ctrl+F is open, the decompile pool runs all functions of `s` at max speed.
    decomp_pool_set_find(s, true, near_rva);
    bool wake = opened;
    DcPoolStore* st = c ? decomp_pool_store(s) : nullptr;
    const Analysis* next_c_an = st ? s->an : nullptr;
    if (next_c_an != s_c_an) {
        s_c_an = next_c_an;
        wake = true;
    }
    FindQuery q;
    const bool any = find_compile(&q, query, match_case);
    const bool same = j.active == any && j.ses == s && j.an == s->an && j.c == c && (!any || same_query(q, j.q));
    if (!same) {
        const bool refine = any && !c && !j.c && j.ses == s && j.an == s->an && listing_current(j) && refines(j, q);
        Vec<FindHit> from = {};
        if (refine) { from = j.hits; j.hits = {}; }
        scan_clear();
        j.active = any;
        j.ses = s;
        j.an = s->an;
        j.q = q;
        j.c = c;
        j.refine = refine;
        j.from = from;
        if (st) decomp_pool_store_reset_order(st);      // scan every already-decompiled function once
    }
    if (any && !c && s->lix->db_version == s->db.version && (!same || !listing_current(j))) {
        if (same) {                         // the listing changed: again, keeping the old hits meanwhile
            j.quiet = j.quiet || j.done || j.hits.count != 0;
            j.next.count = 0;
            j.next_more = 0;
            j.refine = false;
            vec_free(&j.from);
        }
        j.lix = s->lix;
        j.chunks = s->lix->chunks;
        j.line_count = s->lix->line_count;
        j.db_version = s->db.version;
        j.pos = 0;
        j.done = false;
        cache_reset();
        wake = true;
    }
    if (wake || !same) decomp_pool_wake();
}

void find_stop() {
    s_open = false;
    s_c_an = nullptr;
    decomp_pool_set_find(nullptr, false, RVA_NONE);
    decomp_pool_wake();
}

bool find_busy() {
    if (!s_open) return false;
    const Scan& j = s_scan;
    if (j.active) {
        if (!j.done) return true;
        if (j.c && s_c_an == j.an) {
            if (const DcPoolStore* st = decomp_pool_store_of(j.an)) {
                u32 norder = 0;
                decomp_pool_store_order(st, &norder);
                if (j.pos < norder) return true;
            }
        }
    }
    return s_c_an && decomp_pool_c_busy(s_c_an);
}

FindStatus find_status() {
    const Scan& j = s_scan;
    FindStatus r = {};
    r.hits = j.hits.count;
    r.more = j.more;
    r.done = !find_busy();
    r.total = j.refine ? j.from.count : j.line_count;
    r.pos = j.pos < r.total ? j.pos : r.total;
    if (s_c_an && s_find_ses && s_find_ses->an == s_c_an) {
        const DcPoolStatus ds = decomp_pool_status(s_find_ses);
        r.c_done = ds.done;
        r.c_failed = ds.failed;
        r.c_total = ds.total;
        r.c_bytes = ds.text_bytes;
        r.c_full = ds.full;
    }
    return r;
}

const FindHit* find_hits(u32* count) {
    *count = s_scan.hits.count;
    return s_scan.hits.data;
}

u32 find_hit_lower_bound(const FindHit& key) { return lower_bound(s_scan.hits, key); }
const FindQuery* find_query() { return s_open && s_scan.active ? &s_scan.q : nullptr; }

const char* find_c_line(const FindHit& h, u32* len, const u8** kinds) {
    *len = 0;
    if (kinds) *kinds = nullptr;
    if (!s_c_an || s_c_an != s_scan.an) return "";
    const DcPoolStore* st = decomp_pool_store_of(s_c_an);
    const DcPoolLine* ln = nullptr;
    const char* text = nullptr;
    const u8* k = nullptr;
    u32 line_count = 0;
    if (!decomp_pool_store_text(st, h.func, &ln, &line_count, &text, &k) || h.line >= line_count) return "";
    *len = ln[h.line + 1].off - ln[h.line].off;
    if (kinds) *kinds = k + ln[h.line].off;
    return text + ln[h.line].off;
}

void find_before_free(const Analysis* a) {
    if (!s_started) return;
    const bool held = ui_db_held();
    if (!held) ui_db_lock();
    if (s_scan.an == a) scan_clear();
    if (s_c_an == a) s_c_an = nullptr;
    if (s_find_ses && s_find_ses->an == a) s_find_ses = nullptr;
    s_warmed_db = nullptr;
    s_warmed_ver = 0;
    decomp_pool_wake();
    if (!held) ui_db_unlock();
}

void find_shutdown() {
    if (!s_started) return;
    const bool held = ui_db_held();
    if (!held) ui_db_lock();
    s_quit = true;
    s_open = false;
    s_c_an = nullptr;
    s_find_ses = nullptr;
    decomp_pool_set_find(nullptr, false, RVA_NONE);
    decomp_pool_wake();
    ui_db_unlock();
    WaitForSingleObject(s_scan_thread, INFINITE);
    CloseHandle(s_scan_thread);
    scan_clear();
    for (u32 w = 0; w < MAX_SEARCH_WORKERS; ++w) {
        free(s_par_caches[w]);
        s_par_caches[w] = nullptr;
        s_par_stamps[w] = 0;
        free(s_par_scratch[w]);
        s_par_scratch[w] = nullptr;
        vec_free(&s_par_hits[w]);
    }
    s_warmed_db = nullptr;
    s_warmed_ver = 0;
    s_started = false;
    if (held) ui_db_lock();
}
