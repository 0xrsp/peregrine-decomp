#include "app/find.h"
#include "app/decomp_pool.h"
#include "app/ui.h"
#include "core/timer.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

constexpr f64 SLICE = 0.0015;               // seconds the scan thread holds the database lock
constexpr u32 STR_TEXT = 16384;             // a string item's full text (its line shows the first 300 characters)
constexpr u32 STREAM_LINE_BUF_CAP = 32 * MiB;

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
    Vec<char> stream_text;                  // retained line text for streamed hits past POOL_TEXT_MAX
};

}  // namespace

static bool s_started, s_quit, s_open;
static HANDLE s_scan_thread;
static Session* s_find_ses;                 // session the find bar was last updated for
static const Analysis* s_c_an;              // analysis being C-searched (null when C mode is off or bar closed)
static Scan s_scan;
static ListingCacheEntry* s_cache;          // the scan thread's own generated lines
static Vec<u8> s_line_kinds;                // on-the-fly DcTokKind scratch for displayed C lines (UI thread)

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

static void replace_func_hits(u32 f, const Vec<FindHit>& found) {
    Scan& j = s_scan;
    const u32 a = lower_bound(j.hits, FindHit{ f, 0, 0, {}, NONE, 0 });
    u32 b = a;
    while (b < j.hits.count && j.hits.data[b].func == f) ++b;
    u32 n = found.count;
    const u32 rest = j.hits.count - (b - a);
    if (rest + n > FIND_HITS_MAX) {
        j.more += rest + n - FIND_HITS_MAX;
        n = FIND_HITS_MAX - rest;
    }
    if (!vec_reserve(&j.hits, rest + n)) return;
    memmove(j.hits.data + a + n, j.hits.data + b, (size_t)(j.hits.count - b) * sizeof(FindHit));
    if (n) memcpy(j.hits.data + a, found.data, n * sizeof(FindHit));
    j.hits.count = rest + n;
}

// ---- scanning ---------------------------------------------------------------------------------------------------

static bool listing_current(const Scan& j) {
    const ListingIndex* ix = j.ses->lix;
    return ix && ix == j.lix && ix->chunks == j.chunks && ix->line_count == j.line_count && ix->db_version == j.db_version &&
           j.ses->db.version == j.db_version;
}

// A whole string item: its line only shows the start. Escapes as the line has them.
static bool long_string_matches(const Scan& j, Rva r) {
    const u32 s = an_string_at(j.an, r);
    if (s == NONE || j.an->strings[s].len < 280) return false;
    static char text[STR_TEXT];             // (the lock is held)
    const u32 n = an_string_text(j.an, s, text, sizeof(text));
    for (u32 at = 0; at < n; at += 3500)    // the matcher looks at 4096 characters
        if (find_in_line(&j.q, text + at, n - at)) return true;
    return false;
}

static bool line_matches(ListingIndex* ix, const LsLine& ln) {
    const Scan& j = s_scan;
    if (ln.kind == LK_BLANK || ln.kind == LK_RULE) return false;
    static LsLineText t;                    // (the lock is held)
    ListingFormat fmt = {};
    fmt.show_bytes = true;
    listing_format(ix, &ln, &fmt, &t);
    if (find_in_line(&j.q, t.text, t.len)) return true;
    if (ln.kind == LK_STRING && long_string_matches(j, ln.rva)) return true;
    const Image* img = &j.an->prog->img;
    return j.q.byte_count && lk_is_item(ln.kind) && ln.kind != LK_UNINIT && find_in_bytes(&j.q, img->mem, (u32)img->mem_size, ln.rva, ln.size);
}

static void scan_listing(f64 until) {
    Scan& j = s_scan;
    if (!listing_current(j)) return;        // the UI thread restarts it with the new layout
    ListingIndex ix = *j.ses->lix;          // the same lines through this thread's own cache
    ix.cache = s_cache;
    const u32 total = j.refine ? j.from.count : j.line_count;
    for (u32 n = 0; j.pos < total; ++n) {
        if ((n & 31) == 31 && timer_now() > until) break;
        if (j.refine) {
            const FindHit h = j.from.data[j.pos++];
            if (line_matches(&ix, h.ln)) add_hit(h);
            continue;
        }
        const LsLine* l = listing_line(&ix, j.pos);
        if (!l) { j.pos = total; break; }
        const LsLine ln = *l;
        if (line_matches(&ix, ln)) add_hit(FindHit{ NONE, j.pos, ln.rva, ln, NONE, 0 });
        ++j.pos;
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

// The hits of one cached function replace the ones it had (it may have been decompiled again).
static void scan_func(const DcPoolStore* st, u32 f, Vec<FindHit>* found) {
    Scan& j = s_scan;
    found->count = 0;
    const DcPoolLine* ln = nullptr;
    const char* text = nullptr;
    u32 line_count = 0;
    if (decomp_pool_store_text(st, f, &ln, &line_count, &text)) {
        const Rva start = j.an->funcs[f].start;
        for (u32 i = 0; i < line_count; ++i)
            if (find_in_line(&j.q, text + ln[i].off, ln[i + 1].off - ln[i].off))
                vec_push(found, FindHit{ f, i, ln[i].lo != RVA_NONE ? ln[i].lo : start, {}, NONE, 0 });
    }
    replace_func_hits(f, *found);
}

static void drain_stream_hits(DcPoolStore* st, Vec<FindHit>* found, Vec<DcPoolStreamHit>* sh, Vec<char>* stext) {
    Scan& j = s_scan;
    u32 smore = 0;
    decomp_pool_store_take_stream_hits(st, sh, stext, &smore);
    j.more += smore;
    u32 i = 0;
    while (i < sh->count) {
        const u32 f = sh->data[i].func;
        u32 k = i + 1;
        while (k < sh->count && sh->data[k].func == f) ++k;
        found->count = 0;
        for (u32 m = i; m < k; ++m) {
            const DcPoolStreamHit& h = sh->data[m];
            u32 toff = NONE;
            if (h.text_len && h.text_off + h.text_len <= stext->count && j.stream_text.count + h.text_len <= STREAM_LINE_BUF_CAP) {
                const u32 dst_off = j.stream_text.count;
                if (vec_reserve(&j.stream_text, dst_off + h.text_len)) {
                    memcpy(j.stream_text.data + dst_off, stext->data + h.text_off, h.text_len);
                    j.stream_text.count = dst_off + h.text_len;
                    toff = dst_off;
                }
            }
            vec_push(found, FindHit{ f, h.line, h.rva, {}, toff, toff != NONE ? h.text_len : 0u });
        }
        replace_func_hits(f, *found);
        i = k;
    }
}

static void scan_c(DcPoolStore* st, f64 until, Vec<FindHit>* found, Vec<DcPoolStreamHit>* sh, Vec<char>* stext) {
    Scan& j = s_scan;
    if (decomp_pool_store_sync(st, until)) return;
    if (!j.active) { j.done = true; return; }
    if (decomp_pool_store_has_stream_hits(st)) drain_stream_hits(st, found, sh, stext);
    u32 norder = 0;
    const u32* order = decomp_pool_store_order(st, &norder);
    while (j.pos < norder && timer_now() < until) scan_func(st, order[j.pos++], found);
    j.done = j.pos >= norder && !decomp_pool_store_has_stream_hits(st) && !decomp_pool_store_sync_pending(st);
}

static DWORD WINAPI scan_thread(void*) {
    Vec<FindHit> found = {};
    Vec<DcPoolStreamHit> sh = {};
    Vec<char> stext = {};
    ui_db_lock_bg();
    while (!s_quit) {
        Scan& j = s_scan;
        DcPoolStore* st = s_c_an ? decomp_pool_store_of(s_c_an) : nullptr;
        const bool sync = st && decomp_pool_store_sync_pending(st);
        u32 norder = 0;
        if (st && j.c) decomp_pool_store_order(st, &norder);
        const bool more_c = j.active && j.c && st && s_c_an == j.an &&
                            (j.pos < norder || decomp_pool_store_has_stream_hits(st));
        const bool work = s_open && (sync || more_c || (j.active && !j.done && (j.c ? st != nullptr && s_c_an == j.an : listing_current(j))));
        if (!work) { decomp_pool_wait_cv(100); continue; }        // 100 ms: the listing catches up on the UI thread
        const f64 until = timer_now() + SLICE;
        if (j.c || !j.active) scan_c(st, until, &found, &sh, &stext);
        else scan_listing(until);
        ui_db_unlock_bg();
        Sleep(0);
        ui_db_lock_bg();
    }
    ui_db_unlock_bg();
    vec_free(&found);
    vec_free(&sh);
    vec_free(&stext);
    return 0;
}

// ---- UI thread ----------------------------------------------------------------------------------------------------

static void start() {
    if (s_started) return;
    s_cache = (ListingCacheEntry*)malloc(LISTING_CACHE * sizeof(ListingCacheEntry));
    if (!s_cache) return;
    s_started = true;
    s_quit = false;
    s_scan_thread = CreateThread(nullptr, 0, scan_thread, nullptr, 0, nullptr);
    decomp_ui_hook();
}

static void scan_clear() {
    vec_free(&s_scan.hits);
    vec_free(&s_scan.next);
    vec_free(&s_scan.from);
    vec_free(&s_scan.stream_text);
    s_scan = {};
}

static void cache_reset() {
    for (u32 i = 0; i < LISTING_CACHE; ++i) { s_cache[i].chunk = NONE; s_cache[i].stamp = 0; }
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
    decomp_pool_set_find_query(s, c && any ? &q : nullptr);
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
                if (j.pos < norder || decomp_pool_store_has_stream_hits(st)) return true;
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
        r.c_done = ds.done + ds.streamed;
        r.c_failed = ds.failed;
        r.c_total = ds.total;
        r.c_bytes = ds.text_bytes;
        r.c_full = ds.full;
        r.c_streaming = ds.streaming;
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
    const char* line_ptr = nullptr;
    u32 line_len = 0;
    if (const DcPoolStore* st = decomp_pool_store_of(s_c_an)) {
        const DcPoolLine* ln = nullptr;
        const char* text = nullptr;
        u32 line_count = 0;
        if (decomp_pool_store_text(st, h.func, &ln, &line_count, &text) && h.line < line_count) {
            line_ptr = text + ln[h.line].off;
            line_len = ln[h.line + 1].off - ln[h.line].off;
        }
    }
    if (!line_ptr && h.text_off != NONE && h.text_off + h.text_len <= s_scan.stream_text.count) {
        line_ptr = s_scan.stream_text.data + h.text_off;
        line_len = h.text_len;
    }
    if (!line_ptr) return "";
    *len = line_len;
    if (kinds && line_len) {
        if (vec_reserve(&s_line_kinds, line_len)) {
            s_line_kinds.count = line_len;
            find_c_color_line(line_ptr, line_len, s_line_kinds.data);
            *kinds = s_line_kinds.data;
        }
    }
    return line_ptr;
}

void find_before_free(const Analysis* a) {
    if (!s_started) return;
    const bool held = ui_db_held();
    if (!held) ui_db_lock();
    if (s_scan.an == a) scan_clear();
    if (s_c_an == a) s_c_an = nullptr;
    if (s_find_ses && s_find_ses->an == a) s_find_ses = nullptr;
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
    vec_free(&s_line_kinds);
    free(s_cache);
    s_cache = nullptr;
    s_started = false;
    if (held) ui_db_lock();
}
