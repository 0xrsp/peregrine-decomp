#include "app/find.h"
#include "app/ui.h"
#include "core/timer.h"
#include "decomp/decomp.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

constexpr f64 SLICE = 0.0015;               // seconds the scan thread holds the database lock
constexpr u32 C_THREADS = 6;                // at most, and half the processors
constexpr u64 C_TEXT_MAX = 1 * GiB;         // C text kept over all files
constexpr u32 STR_TEXT = 16384;             // a string item's full text (its line shows the first 300 characters)

enum CState : u8 { CS_TODO, CS_RUNNING, CS_DONE, CS_FAILED };

struct CLine {
    u32 off;                                // in the text; the line ends where the next one starts
    Rva lo;                                 // first instruction of the statement, RVA_NONE
};

struct CText {                              // one function: lines[line_count + 1], refs[ref_count], text, a token kind
                                            // (DcTokKind) per text byte, in one block
    u8* block;
    u32 size;
    u32 line_count, ref_count;
    u32 sig;                                // user names and comments its text was made with
    u8 state;                               // CState
};

struct CStore {                             // the C text of one analysis
    const Analysis* an;
    Session* ses;
    u32 key;                                // decomp_ui_key it was made with
    u32 db_version;
    u32 sync;                               // next function to check after a database edit (count = all checked)
    CText* funcs;
    u32 count, done, failed, todo;
    u32 pick;                               // where the next function to decompile is looked for
    Vec<u32> order;                         // finished functions, in that order (the scan's feed)
};

struct CWorker {
    HANDLE thread;
    Decompiler dc;
    DecompTypeCache* types;
    const Analysis* an;                     // `dc` / `types` were made for it; null = holds nothing
    u32 key;
    bool ok;
};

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
    u32 pos;                                // next line, or next entry of `from` / CStore.order
    bool refine;                            // only filter the previous query's hits (`from`)
    bool quiet;                             // a rescan after an edit: the old hits stay until it is done
    bool done;
    u32 more, next_more;
    Vec<FindHit> hits, next, from;
};

}  // namespace

static CONDITION_VARIABLE s_cv;             // with the database lock: work arrived, or a thread let go of something
static bool s_started, s_quit, s_open;
static HANDLE s_scan_thread;
static CWorker s_cw[C_THREADS];
static u32 s_cw_count;
static CStore s_stores[MAX_DOCS];
static CStore* s_c;                         // the store being filled, null = none
static u32 s_c_opts;
static const Analysis* s_drop;              // about to be freed: the pool lets go of it
static Scan s_scan;
static ListingCacheEntry* s_cache;          // the scan thread's own generated lines
static u64 s_c_bytes;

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

// ---- C text ---------------------------------------------------------------------------------------------------

static CLine* c_lines(const CText& t) { return (CLine*)t.block; }
static Rva* c_refs(const CText& t) { return (Rva*)(t.block + (u64)(t.line_count + 1) * sizeof(CLine)); }
static const char* c_text(const CText& t) { return (const char*)(c_refs(t) + t.ref_count); }
static const u8* c_kinds(const CText& t) { return (const u8*)c_text(t) + c_lines(t)[t.line_count].off; }

static void c_drop(CText* t) {
    s_c_bytes -= t->size;
    free(t->block);
    *t = {};
}

static u32 hash_str(u32 h, const char* s) {
    for (; *s; ++s) h = (h ^ (u8)*s) * 16777619u;
    return (h ^ 0xFF) * 16777619u;
}

// The database's part of a function's C text that the decompile key doesn't cover: user names of the addresses it
// mentions and the comments on its lines.
static u32 c_sig(const Database* db, const Rva* refs, u32 nrefs, const CLine* lines, u32 nlines) {
    u32 h = 2166136261u;
    if (db->tables[UT_NAME].count)
        for (u32 i = 0; i < nrefs; ++i)
            if (const char* n = db_user_name(db, refs[i])) h = hash_str(h ^ refs[i], n);
    if (db->tables[UT_COMMENT].count)
        for (u32 i = 0; i < nlines; ++i)
            if (lines[i].lo != RVA_NONE)
                if (const char* c = db_comment_at(db, lines[i].lo, CMT_DECOMP)) h = hash_str(h ^ lines[i].lo, c);
    return h;
}

static bool names_address(const DcTok& t) { return decomp_ui_token_names_address(t); }

// The text as the C listing shows it: user names, and each comment at the end of the first line with its address.
// `db` null: as decompiled.
static void c_render(const DecompOut* o, const Database* db, Rva start, Vec<CLine>* lines, Vec<Rva>* refs, Vec<char>* text,
                     Vec<u8>* kinds) {
    lines->count = refs->count = text->count = kinds->count = 0;
    auto put = [&](const char* s, u8 kind) {
        for (; *s; ++s) {
            vec_push(text, *s);
            vec_push(kinds, kind);
        }
    };
    for (u32 i = 0; i < o->lines.count; ++i) {
        const DecompLine& ln = o->lines.data[i];
        vec_push(lines, CLine{ text->count, ln.lo });
        for (u32 k = ln.first_tok; k < ln.first_tok + ln.tok_count && k < o->toks.count; ++k) {
            const DcTok& t = o->toks.data[k];
            if (t.kind == DTK_NEWLINE) break;
            const char* s = decomp_tok_text(o, &t);
            if (names_address(t)) {
                vec_push(refs, (Rva)t.ref);
                if (const char* n = db ? db_user_name(db, t.ref) : nullptr) s = n;
            }
            put(s, t.kind);
        }
        const char* c = db && ln.lo != RVA_NONE && ln.lo != start ? db_comment_at(db, ln.lo, CMT_DECOMP) : nullptr;
        for (u32 k = i > 256 ? i - 256 : 0; c && k < i; ++k)
            if (o->lines.data[k].lo == ln.lo) c = nullptr;
        if (!c) continue;
        put("  // ", DTK_COMMENT);
        put(c, DTK_COMMENT);
    }
    vec_push(lines, CLine{ text->count, RVA_NONE });
}

// Publishes a finished function. The lock is held.
static void c_publish(CStore* st, u32 f, const DecompOut* o, bool ok, Vec<CLine>* lines, Vec<Rva>* refs, Vec<char>* text,
                      Vec<u8>* kinds) {
    CText& t = st->funcs[f];
    const Database* db = &st->ses->db;
    t.state = CS_TODO;
    if (t.block) c_drop(&t);
    t.state = CS_FAILED;
    if (ok && lines->count) {
        u32 sig = c_sig(db, refs->data, refs->count, lines->data, lines->count - 1);
        if (sig != 2166136261u) c_render(o, db, st->an->funcs[f].start, lines, refs, text, kinds);
        const u64 size = (u64)lines->count * sizeof(CLine) + (u64)refs->count * sizeof(Rva) + text->count * 2ull;
        u8* b = size < 0x7FFFFFFF ? (u8*)malloc((size_t)size) : nullptr;
        if (b) {
            t.block = b;
            t.size = (u32)size;
            t.line_count = lines->count - 1;
            t.ref_count = refs->count;
            t.sig = sig;
            t.state = CS_DONE;
            memcpy(b, lines->data, lines->count * sizeof(CLine));
            if (refs->count) memcpy(c_refs(t), refs->data, refs->count * sizeof(Rva));
            if (text->count) memcpy((char*)c_text(t), text->data, text->count);
            if (kinds->count) memcpy((u8*)c_kinds(t), kinds->data, kinds->count);
            s_c_bytes += size;
        }
    }
    if (t.state == CS_DONE) ++st->done;
    else ++st->failed;
    vec_push(&st->order, f);
}

static void c_again(CStore* st, u32 f) {
    CText& t = st->funcs[f];
    if (t.state == CS_DONE) --st->done;
    else if (t.state == CS_FAILED) --st->failed;
    else return;
    t.state = CS_TODO;                      // its old text stays searchable until the new one is there
    ++st->todo;
}

// Next function to decompile: from `pick` on, wrapping.
static u32 c_pick(CStore* st) {
    if (!st->todo || s_c_bytes >= C_TEXT_MAX) return NONE;
    for (u32 n = 0; n < st->count; ++n) {
        const u32 f = st->pick;
        st->pick = f + 1 < st->count ? f + 1 : 0;
        if (st->funcs[f].state == CS_TODO) return f;
    }
    return NONE;
}

static void cw_release(CWorker* w) {        // without the lock
    if (w->ok) decomp_free(&w->dc);
    if (w->types) decomp_types_free(w->types);
    w->types = nullptr;
    w->ok = false;
}

static DWORD WINAPI c_thread(void* param) {
    CWorker* w = (CWorker*)param;
    DecompOut out = {};
    Vec<CLine> lines = {};
    Vec<Rva> refs = {};
    Vec<char> text = {};
    Vec<u8> kinds = {};
    ui_db_lock_bg();
    for (;;) {
        // Let go of an analysis that goes away, is finished or isn't searched any more (a Decompiler's caches are big).
        if (w->an && (s_quit || w->an == s_drop || !s_c || s_c->an != w->an || !s_c->todo)) {
            ui_db_unlock_bg();
            cw_release(w);
            ui_db_lock_bg();
            w->an = nullptr;
            WakeAllConditionVariable(&s_cv);
            continue;
        }
        if (s_quit) break;
        CStore* st = s_c;
        const u32 f = st && st->an != s_drop ? c_pick(st) : NONE;
        if (f == NONE) { ui_db_wait(&s_cv, INFINITE); continue; }
        st->funcs[f].state = CS_RUNNING;
        --st->todo;
        const Analysis* an = st->an;
        Database* db = &st->ses->db;
        const u32 key = st->key, opts = s_c_opts;
        const bool fresh = w->an != an || w->key != key;
        w->an = an;                         // find_before_free waits for this to be null
        w->key = key;
        ui_db_unlock_bg();
        if (fresh) {
            cw_release(w);
            w->types = decomp_types_new(an);
            w->ok = decomp_ui_init(&w->dc, an, db, w->types, key, opts);
        }
        const bool ok = w->ok && decomp_function(&w->dc, f, 0, &out);
        if (ok) c_render(&out, nullptr, an->funcs[f].start, &lines, &refs, &text, &kinds);
        ui_db_lock_bg();
        if (st->an == an && st->funcs) {    // (a store goes only once every thread let go of its analysis)
            if (st->key == key) {
                c_publish(st, f, &out, ok, &lines, &refs, &text, &kinds);
            } else {                        // type edits meanwhile: once more
                st->funcs[f].state = CS_TODO;
                ++st->todo;
            }
        }
        if (s_scan.c && s_scan.done) s_scan.done = false;
        WakeAllConditionVariable(&s_cv);
    }
    ui_db_unlock_bg();
    decomp_out_free(&out);
    vec_free(&lines);
    vec_free(&refs);
    vec_free(&text);
    vec_free(&kinds);
    decomp_ui_thread_end();
    return 0;
}

static void store_free(CStore* st) {
    for (u32 i = 0; st->funcs && i < st->count; ++i)
        if (st->funcs[i].block) c_drop(&st->funcs[i]);
    free(st->funcs);
    vec_free(&st->order);
    *st = {};
}

static CStore* store_for(Session* s) {
    CStore* empty = nullptr;
    for (CStore& st : s_stores) {
        if (st.an == s->an) return &st;
        if (!st.an && !empty) empty = &st;
    }
    if (!empty || !s->an->func_count) return nullptr;
    empty->funcs = (CText*)calloc(s->an->func_count, sizeof(CText));
    if (!empty->funcs) return nullptr;
    empty->an = s->an;
    empty->ses = s;
    empty->count = empty->todo = s->an->func_count;
    empty->sync = empty->count;
    empty->key = decomp_ui_key(s);
    empty->db_version = s->db.version;
    return empty;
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
        if (line_matches(&ix, ln)) add_hit(FindHit{ NONE, j.pos, ln.rva, ln });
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

// The hits of one function replace the ones it had (it may have been decompiled again).
static void scan_func(const CStore* st, u32 f, Vec<FindHit>* found) {
    Scan& j = s_scan;
    const CText& t = st->funcs[f];
    const u32 a = lower_bound(j.hits, FindHit{ f, 0, 0, {} });
    u32 b = a;
    while (b < j.hits.count && j.hits.data[b].func == f) ++b;
    found->count = 0;
    if (t.block) {
        const CLine* ln = c_lines(t);
        const char* text = c_text(t);
        const Rva start = st->an->funcs[f].start;
        for (u32 i = 0; i < t.line_count; ++i)
            if (find_in_line(&j.q, text + ln[i].off, ln[i + 1].off - ln[i].off))
                vec_push(found, FindHit{ f, i, ln[i].lo != RVA_NONE ? ln[i].lo : start, {} });
    }
    u32 n = found->count;
    const u32 rest = j.hits.count - (b - a);
    if (rest + n > FIND_HITS_MAX) {
        j.more += rest + n - FIND_HITS_MAX;
        n = FIND_HITS_MAX - rest;
    }
    if (!vec_reserve(&j.hits, rest + n)) return;
    memmove(j.hits.data + a + n, j.hits.data + b, (size_t)(j.hits.count - b) * sizeof(FindHit));
    if (n) memcpy(j.hits.data + a, found->data, n * sizeof(FindHit));
    j.hits.count = rest + n;
}

static void scan_c(CStore* st, f64 until, Vec<FindHit>* found) {
    Scan& j = s_scan;
    // After a database edit: functions whose names or comments changed are decompiled again.
    while (st->sync < st->count && timer_now() < until) {
        for (u32 k = 0; k < 64 && st->sync < st->count; ++k, ++st->sync) {
            const CText& t = st->funcs[st->sync];
            if (t.state == CS_DONE && c_sig(&st->ses->db, c_refs(t), t.ref_count, c_lines(t), t.line_count) != t.sig) c_again(st, st->sync);
        }
        if (st->todo) WakeAllConditionVariable(&s_cv);
    }
    if (!j.active) { j.done = true; return; }
    while (j.pos < st->order.count && timer_now() < until) scan_func(st, st->order.data[j.pos++], found);
    j.done = j.pos >= st->order.count && st->sync >= st->count;
}

static DWORD WINAPI scan_thread(void*) {
    Vec<FindHit> found = {};
    ui_db_lock_bg();
    while (!s_quit) {
        Scan& j = s_scan;
        const bool sync = s_c && s_c->sync < s_c->count;
        const bool work = s_open && (sync || (j.active && !j.done && (j.c ? s_c != nullptr && s_c->an == j.an : listing_current(j))));
        if (!work) { ui_db_wait(&s_cv, 100); continue; }        // 100 ms: the listing catches up on the UI thread
        const f64 until = timer_now() + SLICE;
        if (j.c || !j.active) scan_c(s_c, until, &found);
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
    s_cache = (ListingCacheEntry*)malloc(LISTING_CACHE * sizeof(ListingCacheEntry));
    if (!s_cache) return;
    s_started = true;
    s_scan_thread = CreateThread(nullptr, 0, scan_thread, nullptr, 0, nullptr);
    decomp_ui_hook();
}

static void start_pool() {
    if (s_cw_count) return;
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    u32 n = si.dwNumberOfProcessors / 2;
    n = n < 1 ? 1 : n > C_THREADS ? C_THREADS : n;
    for (u32 i = 0; i < n; ++i) {
        s_cw[i].thread = CreateThread(nullptr, 0, c_thread, &s_cw[i], 0, nullptr);
        if (!s_cw[i].thread) break;
        SetThreadPriority(s_cw[i].thread, THREAD_PRIORITY_BELOW_NORMAL);
        ++s_cw_count;
    }
}

static void scan_clear() {
    vec_free(&s_scan.hits);
    vec_free(&s_scan.next);
    vec_free(&s_scan.from);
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
    if (!s || !s->an || !s->lix) {
        if (j.active) scan_clear();
        s_c = nullptr;
        return;
    }
    bool wake = opened;
    // C text: decompile on while the bar is open with C on.
    CStore* st = c ? store_for(s) : nullptr;
    if (st != s_c || (st && opened)) {
        if (st) {
            start_pool();
            const u32 f = an_func_containing(s->an, near_rva);      // results near the cursor first
            if (f != NONE) st->pick = f;
        }
        s_c = st;
        wake = true;
    }
    if (st) {
        const u32 key = decomp_ui_key(s);
        s_c_opts = decomp_ui_opts();
        if (st->key != key) {               // type edits, output options: everything again
            st->key = key;
            for (u32 f = 0; f < st->count; ++f) c_again(st, f);
            wake = true;
        }
        if (st->db_version != s->db.version) {
            st->db_version = s->db.version;
            st->sync = 0;
            wake = true;
        }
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
        if (st) {                           // every finished function once
            st->order.count = 0;
            for (u32 f = 0; f < st->count; ++f)
                if (st->funcs[f].block) vec_push(&st->order, f);
        }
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
    if (wake || !same) WakeAllConditionVariable(&s_cv);
}

void find_stop() {
    s_open = false;
    s_c = nullptr;
    if (s_cw_count) WakeAllConditionVariable(&s_cv);        // the pool frees its decompilers
}

bool find_busy() {
    if (!s_open) return false;
    const Scan& j = s_scan;
    if (j.active && !j.done) return true;
    return s_c && (s_c->sync < s_c->count || (s_c->done + s_c->failed < s_c->count && s_c_bytes < C_TEXT_MAX));
}

FindStatus find_status() {
    const Scan& j = s_scan;
    FindStatus r = {};
    r.hits = j.hits.count;
    r.more = j.more;
    r.done = !find_busy();
    r.total = j.refine ? j.from.count : j.line_count;
    r.pos = j.pos < r.total ? j.pos : r.total;
    if (s_c) {
        r.c_done = s_c->done;
        r.c_failed = s_c->failed;
        r.c_total = s_c->count;
        r.c_full = s_c_bytes >= C_TEXT_MAX && s_c->todo;
    }
    r.c_bytes = s_c_bytes;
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
    if (!s_c || s_c->an != s_scan.an || h.func >= s_c->count) return "";
    const CText& t = s_c->funcs[h.func];
    if (!t.block || h.line >= t.line_count) return "";
    const CLine* ln = c_lines(t);
    *len = ln[h.line + 1].off - ln[h.line].off;
    if (kinds) *kinds = c_kinds(t) + ln[h.line].off;
    return c_text(t) + ln[h.line].off;
}

void find_before_free(const Analysis* a) {
    if (!s_started) return;
    const bool held = ui_db_held();
    if (!held) ui_db_lock();
    s_drop = a;
    if (s_scan.an == a) scan_clear();
    if (s_c && s_c->an == a) s_c = nullptr;
    WakeAllConditionVariable(&s_cv);
    for (;;) {                              // a running decompile finishes first
        bool used = false;
        for (u32 i = 0; i < s_cw_count; ++i) used |= s_cw[i].an == a;
        if (!used) break;
        ui_db_wait(&s_cv, 50);
    }
    for (CStore& st : s_stores)
        if (st.an == a) store_free(&st);
    s_drop = nullptr;
    if (!held) ui_db_unlock();
}

void find_shutdown() {
    if (!s_started) return;
    const bool held = ui_db_held();
    if (!held) ui_db_lock();
    s_quit = true;
    s_open = false;
    s_c = nullptr;
    WakeAllConditionVariable(&s_cv);
    ui_db_unlock();
    WaitForSingleObject(s_scan_thread, INFINITE);
    CloseHandle(s_scan_thread);
    for (u32 i = 0; i < s_cw_count; ++i) {
        WaitForSingleObject(s_cw[i].thread, INFINITE);
        CloseHandle(s_cw[i].thread);
    }
    scan_clear();
    for (CStore& st : s_stores) store_free(&st);
    free(s_cache);
    s_cache = nullptr;
    s_cw_count = 0;
    s_started = false;
    if (held) ui_db_lock();
}
