#include "app/find.h"
#include "app/decomp_pool.h"
#include "app/ui.h"
#include "core/crash.h"
#include "core/jobs.h"
#include "core/ram_budget.h"
#include "core/sort.h"
#include "core/timer.h"
#include "core/zstd_block.h"
#include "db/db_types.h"
#include "search/search.h"
#include <windows.h>
#include <atomic>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

constexpr f64 SLICE = 0.025;                    // target seconds per parallel wave (stops immediately on ui_db_wanted)
constexpr u32 STR_TEXT = 16384;                 // a string item's full text (its line shows the first 300 characters)
constexpr u32 SCAN_MAX_THREADS = 16;            // max parallel workers per scan wave
constexpr u64 BLOOM_BUDGET = 64 * MiB;          // cap for per-chunk trigram Bloom index
constexpr u32 BLOOM_BLOCK_BYTES = FIND_BLOOM_WORDS * sizeof(u64);
constexpr u32 BLOOM_MAX_BLOCKS = (u32)(BLOOM_BUDGET / BLOOM_BLOCK_BYTES);
constexpr u32 C_WAVE_FUNCS = 4096;              // max incremental functions per C scan wave
constexpr u32 STREAM_LINE_BUF_CAP = 32 * MiB;   // retained line text cap for streamed hits past RAM/text budget

// Per-chunk trigram Bloom index for the active listing layout; built lazily during the first scan.
struct BloomIndex {
    const Analysis* an;
    const ListingIndex* lix;
    const void* chunks;
    u32 chunk_count;
    u32 db_version;
    u32 chunks_per_block;
    u32 block_count;
    u64* bits;                                  // block_count * FIND_BLOOM_WORDS u64s
    u8* ready;                                  // block_count bytes: 0 = not built, 1 = built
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
    u32 chunk_count, line_count, db_version;
    u32 block_pos;                              // listing full scan: next Bloom block
    u32 c_chunk_pos;                            // C chunk scan: next chunk (last index == DC_TEXT_CHUNK_OPEN)
    u32 c_chunk_total;                          // C chunk scan: total chunks + 1 (open_buf)
    u32 c_init_funcs;                           // cached C functions present when Phase A started
    u32 pos;                                    // listing line progress, or next entry of `from` / DcPoolStore.order
    bool refine;                                // only filter the previous query's hits (`from`)
    bool quiet;                                 // a rescan after an edit: the old hits stay until it is done
    bool done;
    u32 more, next_more;
    Vec<FindHit> hits, next, from;
    Vec<char> stream_text;                      // retained line text for streamed hits past RAM/text budget
};

struct WorkerBuf {
    Vec<FindHit> hits;
    Vec<u32> line_hits;
    Vec<u8> raw_buf;                            // thread-private Zstd decompression buffer for chunk-direct C scan
    Vec<DcTextScanHit> chunk_hits;              // per-chunk C matches before RVA resolution
    char* str_buf;                              // STR_TEXT scratch for long strings
    ZstdBlockD* zd;                             // reusable Zstd DCtx for chunk-direct C scan
    DcTextCache text_cache;                     // thread-private LRU decompression cache for incremental C waves
    u32 more;
};

struct WaveScratch {
    WorkerBuf workers[SCAN_MAX_THREADS];
    Vec<FindHit> hits, sort_tmp, merged;
    Vec<u32> funcs, funcs_tmp;
    Vec<u8> byte_chunks;                        // 1 per chunk that contains a raw byte match
    Vec<DcPoolStreamHit> stream_hits;
    Vec<char> stream_text;
    u32 byte_gen;
    bool has_byte_chunks;
    u32 wave_more;
};

}  // namespace

static bool s_started, s_quit, s_open;
static HANDLE s_scan_thread;
static Session* s_find_ses;                     // session the find bar was last updated for
static const Analysis* s_c_an;                  // analysis being C-searched (null when C mode is off or bar closed)
static u32 s_scan_gen;                          // bumped whenever a scan starts, changes, stops, or clears
static Scan s_scan;
static BloomIndex s_bloom;
static Vec<u8> s_line_kinds;                    // on-the-fly DcTokKind scratch for displayed C lines (UI thread)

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

static u64 hit_sort_key(const FindHit& h) { return ((u64)h.func << 32) | h.line; }

static void sort_hits(Vec<FindHit>* v, Vec<FindHit>* tmp) {
    if (v->count < 2) return;
    if (!vec_reserve(tmp, v->count)) return;
    radix_sort(v->data, tmp->data, v->count, hit_sort_key);
}

static u32 search_worker_count(u32 units) {
    const u32 cap = ram_budget_sys_low_ram() ? 4u : SCAN_MAX_THREADS;
    u32 nw = job_threads_raw(cap);
    if (nw > units) nw = units;
    return nw ? nw : 1u;
}

static void collect_worker_hits(WaveScratch* sc, u32 nw, u32 hit_cap) {
    u32 total = 0;
    u32 more = 0;
    for (u32 t = 0; t < nw; ++t) {
        total += sc->workers[t].hits.count;
        more += sc->workers[t].more;
    }
    sc->hits.count = 0;
    if (total && vec_reserve(&sc->hits, total)) {
        for (u32 t = 0; t < nw; ++t) {
            const Vec<FindHit>& wh = sc->workers[t].hits;
            if (!wh.count) continue;
            memcpy(sc->hits.data + sc->hits.count, wh.data, (size_t)wh.count * sizeof(FindHit));
            sc->hits.count += wh.count;
        }
        sort_hits(&sc->hits, &sc->sort_tmp);
        if (sc->hits.count > hit_cap) {
            more += sc->hits.count - hit_cap;
            sc->hits.count = hit_cap;
        }
    } else if (total) {
        more += total;
    }
    sc->wave_more = more;
}

static void wave_scratch_free(WaveScratch* sc) {
    for (u32 t = 0; t < SCAN_MAX_THREADS; ++t) {
        vec_free(&sc->workers[t].hits);
        vec_free(&sc->workers[t].line_hits);
        vec_free(&sc->workers[t].raw_buf);
        vec_free(&sc->workers[t].chunk_hits);
        free(sc->workers[t].str_buf);
        sc->workers[t].str_buf = nullptr;
        zstd_block_d_free(sc->workers[t].zd);
        sc->workers[t].zd = nullptr;
        dc_text_cache_free(&sc->workers[t].text_cache);
    }
    vec_free(&sc->hits);
    vec_free(&sc->sort_tmp);
    vec_free(&sc->merged);
    vec_free(&sc->funcs);
    vec_free(&sc->funcs_tmp);
    vec_free(&sc->byte_chunks);
    vec_free(&sc->stream_hits);
    vec_free(&sc->stream_text);
    *sc = {};
}

// ---- bloom index ----------------------------------------------------------------------------------------------

static void bloom_free(BloomIndex* b) {
    free(b->bits);
    free(b->ready);
    *b = {};
}

static void bloom_ensure(BloomIndex* b, const Analysis* an, const ListingIndex* lix, u32 db_version) {
    if (b->an == an && b->lix == lix && b->chunks == lix->chunks && b->chunk_count == lix->chunk_count &&
        b->db_version == db_version)
        return;
    bloom_free(b);
    b->an = an;
    b->lix = lix;
    b->chunks = lix->chunks;
    b->chunk_count = lix->chunk_count;
    b->db_version = db_version;
    if (!lix->chunk_count) return;
    u32 cpb = (lix->chunk_count + BLOOM_MAX_BLOCKS - 1) / BLOOM_MAX_BLOCKS;
    if (!cpb) cpb = 1;
    const u32 nb = (lix->chunk_count + cpb - 1) / cpb;
    b->chunks_per_block = cpb;
    b->block_count = nb;
    b->bits = (u64*)calloc((size_t)nb * FIND_BLOOM_WORDS, sizeof(u64));
    b->ready = (u8*)calloc(nb, 1);
    if (!b->bits || !b->ready) {
        free(b->bits);
        free(b->ready);
        b->bits = nullptr;
        b->ready = nullptr;
    }
}

// ---- scanning helpers (read-only under shared DB lock) --------------------------------------------------------

static bool listing_current(const Scan& j) {
    const ListingIndex* ix = j.ses->lix;
    return ix && ix == j.lix && ix->chunks == j.chunks && ix->chunk_count == j.chunk_count &&
           ix->line_count == j.line_count && ix->db_version == j.db_version && j.ses->db.version == j.db_version;
}

static bool long_string_check(const Analysis* an, const FindQuery* q, Rva r, u64* bloom_bits, char* str_buf) {
    if (!str_buf) return false;
    const u32 s = an_string_at(an, r);
    if (s == NONE || an->strings[s].len < 280) return false;
    const u32 n = an_string_text(an, s, str_buf, STR_TEXT);
    bool hit = false;
    for (u32 at = 0; at < n; at += 3500) {
        if (bloom_bits) find_bloom_add_line(bloom_bits, str_buf + at, n - at);
        if (!hit && find_in_line(q, str_buf + at, n - at)) hit = true;
        if (hit && !bloom_bits) return true;
    }
    return hit;
}

static bool match_line(ListingIndex* ix, const FindQuery* q, const LsLine& ln, bool check_bytes, u64* bloom_bits,
                       LsLineText* t, char* str_buf) {
    if (ln.kind == LK_BLANK || ln.kind == LK_RULE) return false;
    ListingFormat fmt = {};
    fmt.show_bytes = true;
    fmt.search_text = true;
    listing_format(ix, &ln, &fmt, t);
    if (bloom_bits) find_bloom_add_line(bloom_bits, t->text, t->len);
    bool hit = find_in_line(q, t->text, t->len);
    if (ln.kind == LK_STRING && (bloom_bits || !hit)) {
        if (long_string_check(ix->an, q, ln.rva, bloom_bits, str_buf)) hit = true;
    }
    if (!hit && check_bytes && lk_is_item(ln.kind) && ln.kind != LK_UNINIT) {
        const Image* img = &ix->an->prog->img;
        hit = find_in_bytes(q, img->mem, (u32)img->mem_size, ln.rva, ln.size);
    }
    return hit;
}

// Pre-marks which listing chunks hold at least one raw byte-pattern match using AVX2 pattern_scan.
static void build_byte_chunks(const ListingIndex* lix, const FindQuery* q, WaveScratch* sc, u32 gen) {
    if (!q->byte_count) { sc->has_byte_chunks = false; return; }
    if (sc->has_byte_chunks && sc->byte_gen == gen && sc->byte_chunks.count == lix->chunk_count) return;
    sc->byte_gen = gen;
    sc->has_byte_chunks = false;
    if (!lix->chunk_count || !vec_reserve(&sc->byte_chunks, lix->chunk_count)) return;
    sc->byte_chunks.count = lix->chunk_count;
    memset(sc->byte_chunks.data, 0, lix->chunk_count);

    BytePattern bp = {};
    bp.len = q->byte_count < PATTERN_MAX ? q->byte_count : PATTERN_MAX;
    for (u32 i = 0; i < bp.len; ++i) {
        bp.mask[i] = q->mask[i];
        bp.value[i] = q->bytes[i] & q->mask[i];
    }
    const Image* img = &lix->an->prog->img;
    const ListingChunk* chunks = lix->chunks;
    const u32 nc = lix->chunk_count;
    u64 offs[64];
    for (u32 ri = 0; ri < lix->range_count; ++ri) {
        const ListingRange& rg = lix->ranges[ri];
        if (rg.init_end <= rg.start || rg.start >= img->mem_size) continue;
        const u32 init_end = rg.init_end < img->mem_size ? rg.init_end : img->mem_size;
        const u64 scan_end = (u64)init_end + bp.len - 1 < img->mem_size ? (u64)init_end + bp.len - 1 : img->mem_size;
        if (scan_end <= rg.start || scan_end - rg.start < bp.len) continue;
        const u8* base = img->mem + rg.start;
        const u64 size = scan_end - rg.start;
        u64 at = 0;
        while (at < (u64)(init_end - rg.start)) {
            const u32 n = pattern_scan(&bp, base, size, at, offs, ARRAY_COUNT(offs));
            if (!n) break;
            u64 next_at = offs[n - 1] + 1;
            for (u32 k = 0; k < n; ++k) {
                const Rva rva = rg.start + (Rva)offs[k];
                if (rva >= init_end) { next_at = init_end - rg.start; break; }
                u32 lo = 0, hi = nc;
                while (hi - lo > 1) {
                    const u32 mid = (lo + hi) / 2;
                    if (chunks[mid].start <= rva) lo = mid;
                    else hi = mid;
                }
                sc->byte_chunks.data[lo] = 1;
                // Jump past the rest of this already-marked chunk so dense hits (e.g. "00 00") stay O(chunks).
                if (lo + 1 < nc && chunks[lo + 1].range == ri && chunks[lo + 1].start > rg.start) {
                    const u64 skip = chunks[lo + 1].start - rg.start;
                    if (skip > next_at) { next_at = skip; break; }
                } else {
                    next_at = init_end - rg.start;
                    break;
                }
            }
            at = next_at;
        }
    }
    sc->has_byte_chunks = true;
}

// ---- parallel wave: listing full scan -------------------------------------------------------------------------

namespace {
struct ListingWave {
    const ListingIndex* lix;
    const FindQuery* q;
    BloomIndex* bloom;
    const u8* byte_chunks;
    u32 start_block;
    u32 block_count;
    u32 step;
    u32 hit_cap;
    f64 deadline;
    std::atomic<u32>* next;
    WorkerBuf* buf;
};
}  // namespace

static void listing_wave_worker(void* arg) {
    ListingWave* w = (ListingWave*)arg;
    WorkerBuf* wb = w->buf;
    wb->hits.count = 0;
    wb->more = 0;
    if (!wb->str_buf) wb->str_buf = (char*)malloc(STR_TEXT);
    ListingIndex local = *w->lix;
    local.cache = nullptr;
    local.stamp = 0;
    LsLine lines[LISTING_CHUNK_MAX];
    LsLineText t;
    const BloomIndex* bm = w->bloom;
    const u32 cpb = bm->chunks_per_block ? bm->chunks_per_block : 1;
    const u32 nc = local.chunk_count;
    const FindQuery* q = w->q;

    for (;;) {
        if (ui_db_wanted() || timer_now() > w->deadline) break;
        const u32 lo = w->next->fetch_add(w->step, std::memory_order_relaxed);
        if (lo >= w->block_count) break;
        const u32 hi = w->block_count - lo < w->step ? w->block_count : lo + w->step;
        for (u32 off = lo; off < hi; ++off) {
            const u32 b = w->start_block + off;
            const u32 c_lo = b * cpb;
            const u32 c_hi = c_lo + cpb < nc ? c_lo + cpb : nc;
            const bool have_bloom = bm->bits && bm->ready && bm->ready[b];
            const bool build_bloom = bm->bits && bm->ready && !bm->ready[b];
            if (have_bloom && q->bloom_count && !find_bloom_may_match(q, bm->bits + (size_t)b * FIND_BLOOM_WORDS)) {
                bool any_byte = false;
                if (q->byte_count) {
                    if (!w->byte_chunks) any_byte = true;
                    else for (u32 c = c_lo; c < c_hi; ++c) if (w->byte_chunks[c]) { any_byte = true; break; }
                }
                if (!any_byte) continue;
            }
            u64* bbits = build_bloom ? bm->bits + (size_t)b * FIND_BLOOM_WORDS : nullptr;
            for (u32 c = c_lo; c < c_hi; ++c) {
                const u32 n = listing_chunk_fill(&local, c, lines);
                const u32 first_line = local.chunks[c].first_line;
                const bool check_bytes = q->byte_count && (!w->byte_chunks || w->byte_chunks[c]);
                for (u32 i = 0; i < n; ++i) {
                    const LsLine& ln = lines[i];
                    if (match_line(&local, q, ln, check_bytes, bbits, &t, wb->str_buf)) {
                        if (wb->hits.count < w->hit_cap) vec_push(&wb->hits, FindHit{ NONE, first_line + i, ln.rva, ln, NONE, 0 });
                        else ++wb->more;
                    }
                }
            }
            if (build_bloom) bm->ready[b] = 1;
        }
    }
}

static u32 run_wave_listing(const ListingIndex* lix, const FindQuery* q, BloomIndex* bloom, WaveScratch* sc,
                            u32 start_block, u32 hit_cap, u32 gen) {
    if (start_block >= bloom->block_count) return 0;
    build_byte_chunks(lix, q, sc, gen);
    const u32 rem = bloom->block_count - start_block;
    const bool warm = bloom->ready && bloom->ready[start_block] && q->bloom_count > 0;
    const u32 batch = rem < (warm ? 65536u : 4096u) ? rem : (warm ? 65536u : 4096u);
    const u32 step = warm ? 32u : 1u;
    const u32 units = (batch + step - 1) / step;
    const u32 nw = search_worker_count(units);

    std::atomic<u32> next{ 0 };
    const f64 deadline = timer_now() + SLICE;
    ListingWave waves[SCAN_MAX_THREADS];
    Job jobs[SCAN_MAX_THREADS];
    const u8* bchunks = sc->has_byte_chunks ? sc->byte_chunks.data : nullptr;
    for (u32 t = 0; t < nw; ++t)
        waves[t] = { lix, q, bloom, bchunks, start_block, batch, step, hit_cap, deadline, &next, &sc->workers[t] };
    for (u32 t = 1; t < nw; ++t) job_start_raw(&jobs[t], listing_wave_worker, &waves[t]);
    listing_wave_worker(&waves[0]);
    for (u32 t = 1; t < nw; ++t) job_wait(&jobs[t]);

    collect_worker_hits(sc, nw, hit_cap);
    const u32 done = next.load(std::memory_order_relaxed);
    return done < batch ? done : batch;
}

// ---- parallel wave: listing refine ----------------------------------------------------------------------------

namespace {
struct RefineWave {
    const ListingIndex* lix;
    const FindQuery* q;
    const FindHit* from;
    u32 start;
    u32 count;
    u32 hit_cap;
    f64 deadline;
    std::atomic<u32>* next;
    WorkerBuf* buf;
};
}  // namespace

static void refine_wave_worker(void* arg) {
    RefineWave* w = (RefineWave*)arg;
    WorkerBuf* wb = w->buf;
    wb->hits.count = 0;
    wb->more = 0;
    if (!wb->str_buf) wb->str_buf = (char*)malloc(STR_TEXT);
    ListingIndex local = *w->lix;
    local.cache = nullptr;
    local.stamp = 0;
    LsLineText t;
    constexpr u32 STEP = 64;
    for (;;) {
        if (ui_db_wanted() || timer_now() > w->deadline) break;
        const u32 lo = w->next->fetch_add(STEP, std::memory_order_relaxed);
        if (lo >= w->count) break;
        const u32 hi = w->count - lo < STEP ? w->count : lo + STEP;
        for (u32 i = lo; i < hi; ++i) {
            const FindHit& h = w->from[w->start + i];
            if (match_line(&local, w->q, h.ln, w->q->byte_count != 0, nullptr, &t, wb->str_buf)) {
                if (wb->hits.count < w->hit_cap) vec_push(&wb->hits, h);
                else ++wb->more;
            }
        }
    }
}

static u32 run_wave_refine(const ListingIndex* lix, const FindQuery* q, const FindHit* from, u32 from_count,
                           u32 start, WaveScratch* sc, u32 hit_cap) {
    if (start >= from_count) return 0;
    const u32 rem = from_count - start;
    const u32 batch = rem < 16384u ? rem : 16384u;
    const u32 units = (batch + 63u) / 64u;
    const u32 nw = search_worker_count(units);

    std::atomic<u32> next{ 0 };
    const f64 deadline = timer_now() + SLICE;
    RefineWave waves[SCAN_MAX_THREADS];
    Job jobs[SCAN_MAX_THREADS];
    for (u32 t = 0; t < nw; ++t)
        waves[t] = { lix, q, from, start, batch, hit_cap, deadline, &next, &sc->workers[t] };
    for (u32 t = 1; t < nw; ++t) job_start_raw(&jobs[t], refine_wave_worker, &waves[t]);
    refine_wave_worker(&waves[0]);
    for (u32 t = 1; t < nw; ++t) job_wait(&jobs[t]);

    collect_worker_hits(sc, nw, hit_cap);
    const u32 done = next.load(std::memory_order_relaxed);
    return done < batch ? done : batch;
}

// ---- parallel wave: C code chunk-direct scan (cached store) ---------------------------------------------------

namespace {
struct CChunkWave {
    const DcTextStore* ts;
    const Analysis* an;
    const FindQuery* q;
    u32 start_chunk;
    u32 chunk_count;                            // sealed chunks in `ts` (index == chunk_count scans open_buf)
    u32 batch;
    u32 step;
    f64 deadline;
    std::atomic<u32>* next;
    WorkerBuf* buf;
};
}  // namespace

static void c_chunk_wave_worker(void* arg) {
    CChunkWave* w = (CChunkWave*)arg;
    WorkerBuf* wb = w->buf;
    wb->hits.count = 0;
    wb->more = 0;
    if (!wb->zd) wb->zd = zstd_block_d_new();
    for (;;) {
        if (ui_db_wanted() || timer_now() > w->deadline) break;
        const u32 lo = w->next->fetch_add(w->step, std::memory_order_relaxed);
        if (lo >= w->batch) break;
        const u32 hi = w->batch - lo < w->step ? w->batch : lo + w->step;
        for (u32 off = lo; off < hi; ++off) {
            const u32 idx = w->start_chunk + off;
            const u32 cid = idx < w->chunk_count ? idx : DC_TEXT_CHUNK_OPEN;
            wb->chunk_hits.count = 0;
            const u32 room = wb->hits.count < FIND_HITS_MAX ? FIND_HITS_MAX - wb->hits.count : 0;
            dc_text_scan_chunk(w->ts, cid, w->q, &wb->raw_buf, &wb->line_hits, &wb->chunk_hits, room, &wb->more, wb->zd);
            for (u32 k = 0; k < wb->chunk_hits.count; ++k) {
                const DcTextScanHit& h = wb->chunk_hits.data[k];
                const Rva rva = h.lo != RVA_NONE ? h.lo : w->an->funcs[h.func].start;
                vec_push(&wb->hits, FindHit{ h.func, h.line, rva, {}, NONE, 0 });
            }
        }
    }
}

static u32 run_wave_c_chunks(const DcPoolStore* st, const Analysis* an, const FindQuery* q, u32 start_chunk,
                             u32 total_units, WaveScratch* sc) {
    const DcTextStore* ts = decomp_pool_store_text_store(st);
    if (!ts || start_chunk >= total_units) return 0;
    const u32 rem = total_units - start_chunk;
    const u32 batch = rem < 4096u ? rem : 4096u;
    const u32 step = batch >= 64 ? 4u : 1u;
    const u32 units = (batch + step - 1) / step;
    const u32 nw = search_worker_count(units);

    std::atomic<u32> next{ 0 };
    const f64 deadline = timer_now() + SLICE;
    const u32 sealed_count = total_units > 0 ? total_units - 1 : 0;
    CChunkWave waves[SCAN_MAX_THREADS];
    Job jobs[SCAN_MAX_THREADS];
    for (u32 t = 0; t < nw; ++t)
        waves[t] = { ts, an, q, start_chunk, sealed_count, batch, step, deadline, &next, &sc->workers[t] };
    for (u32 t = 1; t < nw; ++t) job_start_raw(&jobs[t], c_chunk_wave_worker, &waves[t]);
    c_chunk_wave_worker(&waves[0]);
    for (u32 t = 1; t < nw; ++t) job_wait(&jobs[t]);

    collect_worker_hits(sc, nw, FIND_HITS_MAX);
    const u32 done = next.load(std::memory_order_relaxed);
    return done < batch ? done : batch;
}

// ---- parallel wave: C code incremental scan (newly decompiled / synced functions) -----------------------------

namespace {
struct CWave {
    const DcPoolStore* st;
    const Analysis* an;
    const FindQuery* q;
    u64 qhash;
    const u32* funcs;
    u32 count;
    u32 step;
    std::atomic<u32>* next;
    WorkerBuf* buf;
};
}  // namespace

static u64 find_query_hash(const FindQuery* q) {
    u64 h = 14695981039346656037ull ^ (q->match_case ? 1ull : 0ull);
    for (u32 k = 0; k < 2; ++k) {
        h = (h ^ q->len[k]) * 1099511628211ull;
        for (u32 i = 0; i < q->len[k]; ++i) h = (h ^ (u8)q->pat[k][i]) * 1099511628211ull;
    }
    return h ? h : 1ull;
}

static void c_wave_worker(void* arg) {
    CWave* w = (CWave*)arg;
    WorkerBuf* wb = w->buf;
    wb->hits.count = 0;
    wb->more = 0;
    for (;;) {
        const u32 lo = w->next->fetch_add(w->step, std::memory_order_relaxed);
        if (lo >= w->count) break;
        const u32 hi = w->count - lo < w->step ? w->count : lo + w->step;
        for (u32 idx = lo; idx < hi; ++idx) {
            const u32 f = w->funcs[idx];
            if (!decomp_pool_store_chunk_may_match(w->st, f, w->q, w->qhash, &wb->text_cache)) continue;
            const DcPoolLine* ln = nullptr;
            const char* text = nullptr;
            u32 line_count = 0;
            if (!decomp_pool_store_text(w->st, f, &ln, &line_count, &text, &wb->text_cache) || !line_count) continue;
            if (!vec_reserve(&wb->line_hits, line_count)) continue;
            const u32 text_len = ln[line_count].off;
            const u32 nh = find_in_lines(w->q, text, text_len, ln, sizeof(DcPoolLine), line_count, wb->line_hits.data, line_count);
            if (!nh) continue;
            const Rva start = w->an->funcs[f].start;
            for (u32 k = 0; k < nh; ++k) {
                const u32 li = wb->line_hits.data[k];
                if (wb->hits.count < FIND_HITS_MAX)
                    vec_push(&wb->hits, FindHit{ f, li, ln[li].lo != RVA_NONE ? ln[li].lo : start, {}, NONE, 0 });
                else
                    ++wb->more;
            }
        }
    }
}

static u32 run_wave_c(const DcPoolStore* st, const Analysis* an, const FindQuery* q, u32 start_pos, WaveScratch* sc) {
    u32 norder = 0;
    const u32* order = decomp_pool_store_order(st, &norder);
    if (start_pos >= norder) return 0;
    const u32 rem = norder - start_pos;
    const u32 batch = rem < C_WAVE_FUNCS ? rem : C_WAVE_FUNCS;

    // Deduplicate and sort function ids for this wave (also prepares O(N) merge on commit).
    sc->funcs.count = 0;
    if (!vec_reserve(&sc->funcs, batch) || !vec_reserve(&sc->funcs_tmp, batch)) return 0;
    memcpy(sc->funcs.data, order + start_pos, (size_t)batch * sizeof(u32));
    sc->funcs.count = batch;
    radix_sort_u32(sc->funcs.data, sc->funcs_tmp.data, sc->funcs.count);
    u32 uniq = 0;
    for (u32 i = 0; i < sc->funcs.count; ++i)
        if (!uniq || sc->funcs.data[i] != sc->funcs.data[uniq - 1]) sc->funcs.data[uniq++] = sc->funcs.data[i];
    sc->funcs.count = uniq;

    // Larger steps keep whole 128 KiB compressed chunks on one worker, avoiding redundant chunk decompressions.
    const u32 step = uniq >= 512 ? 64u : uniq >= 128 ? 16u : uniq >= 64 ? 8u : 1u;
    const u32 units = (uniq + step - 1) / step;
    const u32 nw = search_worker_count(units);

    const u64 qhash = find_query_hash(q);
    std::atomic<u32> next{ 0 };
    CWave waves[SCAN_MAX_THREADS];
    Job jobs[SCAN_MAX_THREADS];
    for (u32 t = 0; t < nw; ++t) waves[t] = { st, an, q, qhash, sc->funcs.data, uniq, step, &next, &sc->workers[t] };
    for (u32 t = 1; t < nw; ++t) job_start_raw(&jobs[t], c_wave_worker, &waves[t]);
    c_wave_worker(&waves[0]);
    for (u32 t = 1; t < nw; ++t) job_wait(&jobs[t]);

    collect_worker_hits(sc, nw, FIND_HITS_MAX);
    return batch;
}

// ---- commits (under exclusive DB lock) ------------------------------------------------------------------------

static void append_listing_hits(Scan& j, const WaveScratch& sc) {
    Vec<FindHit>* v = j.quiet ? &j.next : &j.hits;
    u32* more = j.quiet ? &j.next_more : &j.more;
    *more += sc.wave_more;
    const u32 room = v->count < FIND_HITS_MAX ? FIND_HITS_MAX - v->count : 0;
    const u32 take = sc.hits.count < room ? sc.hits.count : room;
    if (take && vec_reserve(v, v->count + take)) {
        memcpy(v->data + v->count, sc.hits.data, (size_t)take * sizeof(FindHit));
        v->count += take;
    }
    if (sc.hits.count > take) *more += sc.hits.count - take;
}

static void finish_listing_scan(Scan& j) {
    j.done = true;
    decomp_pool_set_paused(false);
    vec_free(&j.from);
    if (!j.quiet) return;
    vec_free(&j.hits);
    j.hits = j.next;
    j.more = j.next_more;
    j.next = {};
    j.next_more = 0;
    j.quiet = false;
}

static void commit_wave_listing(u32 advanced, const WaveScratch& sc) {
    Scan& j = s_scan;
    append_listing_hits(j, sc);
    j.block_pos += advanced;
    const u32 cpb = s_bloom.chunks_per_block ? s_bloom.chunks_per_block : 1;
    const u32 next_chunk = j.block_pos * cpb;
    if (j.block_pos >= s_bloom.block_count || next_chunk >= j.chunk_count) {
        j.pos = j.line_count;
        finish_listing_scan(j);
    } else {
        j.pos = j.lix->chunks[next_chunk].first_line;
    }
}

static void commit_wave_refine(u32 advanced, const WaveScratch& sc) {
    Scan& j = s_scan;
    append_listing_hits(j, sc);
    j.pos += advanced;
    if (j.pos >= j.from.count) finish_listing_scan(j);
}

// Linear O(old + new) merge into `j.hits`: drops old hits for functions in sorted `replace_funcs` (may be null/empty),
// merges sorted `sc->hits`, and deduplicates identical (func, line) hits. O(1) swap when `j.hits` is empty.
static void merge_c_hits(Scan& j, WaveScratch* sc, const u32* replace_funcs, u32 replace_count) {
    const u32 old_n = j.hits.count;
    const u32 new_n = sc->hits.count;
    if (!old_n) {
        if (!new_n) return;
        const Vec<FindHit> swap = j.hits;
        j.hits = sc->hits;
        sc->hits = swap;
        return;
    }
    if (!new_n && !replace_count) return;
    const u32 cap = old_n + new_n < FIND_HITS_MAX ? old_n + new_n : FIND_HITS_MAX;
    sc->merged.count = 0;
    if (!vec_reserve(&sc->merged, cap)) return;
    u32 oi = 0, ni = 0, fi = 0;
    const FindHit* old_d = j.hits.data;
    const FindHit* new_d = sc->hits.data;
    auto skip_replaced = [&]() {
        if (!replace_count) return;
        while (oi < old_n) {
            const u32 f = old_d[oi].func;
            while (fi < replace_count && replace_funcs[fi] < f) ++fi;
            if (fi < replace_count && replace_funcs[fi] == f) ++oi;
            else break;
        }
    };
    skip_replaced();
    while (oi < old_n || ni < new_n) {
        FindHit h;
        if (oi < old_n && ni < new_n && old_d[oi].func == new_d[ni].func && old_d[oi].line == new_d[ni].line) {
            h = new_d[ni++];
            ++oi;
            skip_replaced();
        } else if (oi >= old_n || (ni < new_n && hit_before(new_d[ni], old_d[oi]))) {
            h = new_d[ni++];
        } else {
            h = old_d[oi++];
            skip_replaced();
        }
        if (sc->merged.count < FIND_HITS_MAX) sc->merged.data[sc->merged.count++] = h;
        else ++j.more;
    }
    const Vec<FindHit> swap = j.hits;
    j.hits = sc->merged;
    sc->merged = swap;
}

static void drain_stream_hits(DcPoolStore* st, WaveScratch* sc) {
    Scan& j = s_scan;
    u32 smore = 0;
    decomp_pool_store_take_stream_hits(st, &sc->stream_hits, &sc->stream_text, &smore);
    j.more += smore;
    const u32 nh = sc->stream_hits.count;
    if (!nh) return;
    sc->hits.count = 0;
    sc->funcs.count = 0;
    if (!vec_reserve(&sc->hits, nh) || !vec_reserve(&sc->funcs, nh) || !vec_reserve(&sc->funcs_tmp, nh)) return;
    for (u32 m = 0; m < nh; ++m) {
        const DcPoolStreamHit& h = sc->stream_hits.data[m];
        u32 toff = NONE;
        if (h.text_len && h.text_off + h.text_len <= sc->stream_text.count &&
            j.stream_text.count + h.text_len <= STREAM_LINE_BUF_CAP) {
            const u32 dst_off = j.stream_text.count;
            if (vec_reserve(&j.stream_text, dst_off + h.text_len)) {
                memcpy(j.stream_text.data + dst_off, sc->stream_text.data + h.text_off, h.text_len);
                j.stream_text.count = dst_off + h.text_len;
                toff = dst_off;
            }
        }
        sc->hits.data[sc->hits.count++] = FindHit{ h.func, h.line, h.rva, {}, toff, toff != NONE ? h.text_len : 0u };
        sc->funcs.data[sc->funcs.count++] = h.func;
    }
    sort_hits(&sc->hits, &sc->sort_tmp);
    radix_sort_u32(sc->funcs.data, sc->funcs_tmp.data, sc->funcs.count);
    u32 uniq = 0;
    for (u32 i = 0; i < sc->funcs.count; ++i)
        if (!uniq || sc->funcs.data[i] != sc->funcs.data[uniq - 1]) sc->funcs.data[uniq++] = sc->funcs.data[i];
    sc->funcs.count = uniq;
    merge_c_hits(j, sc, sc->funcs.data, sc->funcs.count);
}

static void commit_wave_c_chunks(const DcPoolStore* st, u32 advanced, WaveScratch* sc) {
    Scan& j = s_scan;
    j.c_chunk_pos += advanced;
    j.more += sc->wave_more;
    merge_c_hits(j, sc, nullptr, 0);
    u32 norder = 0;
    decomp_pool_store_order(st, &norder);
    j.done = j.c_chunk_pos >= j.c_chunk_total && j.pos >= norder && !decomp_pool_store_has_stream_hits(st) &&
             !decomp_pool_store_sync_pending(st);
}

static void commit_wave_c(const DcPoolStore* st, u32 advanced, WaveScratch* sc) {
    Scan& j = s_scan;
    j.pos += advanced;
    j.more += sc->wave_more;
    if (sc->funcs.count) merge_c_hits(j, sc, sc->funcs.data, sc->funcs.count);
    u32 norder = 0;
    decomp_pool_store_order(st, &norder);
    j.done = j.c_chunk_pos >= j.c_chunk_total && j.pos >= norder && !decomp_pool_store_has_stream_hits(st) &&
             !decomp_pool_store_sync_pending(st);
}

// ---- coordinator thread ---------------------------------------------------------------------------------------

static DWORD WINAPI scan_thread(void*) {
#ifdef PG_CRASH_REPORT
    crash_thread_init(L"find-scanner");
#endif
    WaveScratch sc = {};
    ui_db_lock_bg();
    while (!s_quit) {
        Scan& j = s_scan;
        DcPoolStore* st = s_c_an ? decomp_pool_store_of(s_c_an) : nullptr;
        const bool sync = st && decomp_pool_store_sync_pending(st);
        u32 norder = 0;
        if (st && j.c) decomp_pool_store_order(st, &norder);
        const bool more_stream = j.active && j.c && st && s_c_an == j.an && decomp_pool_store_has_stream_hits(st);
        const bool more_c_chunks = j.active && j.c && st && s_c_an == j.an && j.c_chunk_pos < j.c_chunk_total;
        const bool more_c = j.active && j.c && st && s_c_an == j.an && (more_c_chunks || j.pos < norder || more_stream);
        const bool work = s_open && (sync || more_c || (j.active && !j.done && (j.c ? st != nullptr && s_c_an == j.an : listing_current(j))));
        if (!work) { decomp_pool_wait_cv(100); continue; }        // 100 ms: the listing catches up on the UI thread

        if (sync) {
            if (decomp_pool_store_sync(st, timer_now() + SLICE)) {
                ui_db_unlock_bg();
                Sleep(0);
                ui_db_lock_bg();
                continue;
            }
            if (!j.active) { j.done = true; continue; }
            if (j.c) decomp_pool_store_order(st, &norder);
        }

        bool is_c_chunks = false;
        if (j.c) {
            if (!j.active || !st || s_c_an != j.an) continue;
            if (decomp_pool_store_has_stream_hits(st)) drain_stream_hits(st, &sc);
            if (j.c_chunk_pos < j.c_chunk_total) {
                is_c_chunks = true;
            } else if (j.pos >= norder) {
                j.done = !decomp_pool_store_has_stream_hits(st) && !decomp_pool_store_sync_pending(st);
                continue;
            }
        } else {
            if (!j.active || j.done || !listing_current(j)) continue;
            if (!j.refine) {
                bloom_ensure(&s_bloom, j.an, j.ses->lix, j.db_version);
                if (!s_bloom.block_count) { j.pos = j.line_count; finish_listing_scan(j); continue; }
            }
        }

        // Snapshot wave inputs under exclusive lock, then run parallel workers under a single shared reader lock.
        const u32 gen = s_scan_gen;
        const bool is_c = j.c;
        const bool is_refine = !is_c && j.refine;
        const FindQuery q = j.q;
        const Analysis* an = j.an;
        const ListingIndex lix_copy = !is_c ? *j.ses->lix : ListingIndex{};
        const u32 start_pos = is_c ? (is_c_chunks ? j.c_chunk_pos : j.pos) : is_refine ? j.pos : j.block_pos;
        const u32 c_chunk_total = j.c_chunk_total;
        const Vec<FindHit>* target = j.quiet ? &j.next : &j.hits;
        const u32 hit_cap = is_c ? FIND_HITS_MAX : (target->count < FIND_HITS_MAX ? FIND_HITS_MAX - target->count : 0);

        ui_db_unlock_bg();
        ui_db_lock_shared();

        bool valid = !s_quit && s_open && s_scan_gen == gen && s_scan.active;
        if (valid && !is_c) valid = listing_current(s_scan);
        if (valid && is_c) valid = s_c_an == an && decomp_pool_store_of(an) == st;

        u32 advanced = 0;
        sc.hits.count = 0;
        sc.funcs.count = 0;
        sc.wave_more = 0;
        if (valid) {
            if (is_c_chunks) advanced = run_wave_c_chunks(st, an, &q, start_pos, c_chunk_total, &sc);
            else if (is_c) advanced = run_wave_c(st, an, &q, start_pos, &sc);
            else if (is_refine) advanced = run_wave_refine(&lix_copy, &q, s_scan.from.data, s_scan.from.count, start_pos, &sc, hit_cap);
            else advanced = run_wave_listing(&lix_copy, &q, &s_bloom, &sc, start_pos, hit_cap, gen);
        }

        ui_db_unlock_shared();
        ui_db_lock_bg();

        if (!s_quit && valid && s_scan_gen == gen && s_scan.active && (is_c ? s_c_an == an : listing_current(s_scan))) {
            if (is_c_chunks) commit_wave_c_chunks(st, advanced, &sc);
            else if (is_c) commit_wave_c(st, advanced, &sc);
            else if (is_refine) commit_wave_refine(advanced, sc);
            else commit_wave_listing(advanced, sc);
        }
        if (ui_db_wanted()) {
            ui_db_unlock_bg();
            Sleep(0);
            ui_db_lock_bg();
        }
    }
    ui_db_unlock_bg();
    wave_scratch_free(&sc);
    return 0;
}

// ---- UI thread ----------------------------------------------------------------------------------------------------

static void start() {
    if (s_started) return;
    s_started = true;
    s_quit = false;
    s_scan_thread = CreateThread(nullptr, 0, scan_thread, nullptr, 0, nullptr);
    decomp_ui_hook();
}

static void scan_clear() {
    ++s_scan_gen;
    decomp_pool_set_paused(false);
    vec_free(&s_scan.hits);
    vec_free(&s_scan.next);
    vec_free(&s_scan.from);
    vec_free(&s_scan.stream_text);
    s_scan = {};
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
    if (!s || !s->an || !s->lix || session_is_preview(s)) {
        if (j.active) scan_clear();
        s_c_an = nullptr;
        decomp_pool_set_find(nullptr, false, RVA_NONE);
        decomp_pool_set_paused(false);
        return;
    }
    // Only engage max-speed decompile sweep while Ctrl+F is in C mode (never steal CPU/locks from disassembly search).
    decomp_pool_set_find(s, c, near_rva);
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
        if (st && any) {
            // Phase A scans all cached Zstd chunks directly (with per-chunk Bloom); Phase B (`order`) catches new funcs.
            decomp_pool_store_clear_order(st);
            const DcTextStore* ts = decomp_pool_store_text_store(st);
            j.c_chunk_pos = 0;
            j.c_chunk_total = ts ? ts->chunks.count + 1u : 0u;
            j.c_init_funcs = decomp_pool_status(s).done;
        }
    }
    if (any && !c && s->lix->db_version == s->db.version && (!same || !listing_current(j))) {
        db_types_warm(&s->db);
        if (same) {                         // the listing changed: again, keeping the old hits meanwhile
            ++s_scan_gen;
            j.quiet = j.quiet || j.done || j.hits.count != 0;
            j.next.count = 0;
            j.next_more = 0;
            j.refine = false;
            vec_free(&j.from);
        }
        j.lix = s->lix;
        j.chunks = s->lix->chunks;
        j.chunk_count = s->lix->chunk_count;
        j.line_count = s->lix->line_count;
        j.db_version = s->db.version;
        j.block_pos = 0;
        j.pos = 0;
        j.done = false;
        wake = true;
    }
    // Pause background decompilation while an active non-C listing search is running so it gets full CPU & zero lock stalls.
    decomp_pool_set_paused(any && !c && !j.done);
    if (wake || !same) decomp_pool_wake();
}

void find_stop() {
    s_open = false;
    s_c_an = nullptr;
    ++s_scan_gen;
    decomp_pool_set_find(nullptr, false, RVA_NONE);
    decomp_pool_set_paused(false);
    decomp_pool_wake();
}

bool find_busy() {
    if (!s_open) return false;
    const Scan& j = s_scan;
    if (j.active) {
        if (!j.done) return true;
        if (j.c && s_c_an == j.an) {
            if (j.c_chunk_pos < j.c_chunk_total) return true;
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
        if (j.active && j.c && j.an == s_c_an && ds.total) {
            const u32 c_done = ds.done + ds.streamed + ds.failed;
            u64 rem = c_done < ds.total ? ds.total - c_done : 0u;
            bool pending = !j.done || ds.streaming;
            if (j.c_chunk_pos < j.c_chunk_total) {
                pending = true;
                if (j.c_init_funcs)
                    rem += ((u64)(j.c_chunk_total - j.c_chunk_pos) * j.c_init_funcs + j.c_chunk_total - 1u) / j.c_chunk_total;
            }
            if (const DcPoolStore* st = decomp_pool_store_of(j.an)) {
                u32 norder = 0;
                decomp_pool_store_order(st, &norder);
                if (j.pos < norder) {
                    pending = true;
                    rem += norder - j.pos;
                }
                if (decomp_pool_store_has_stream_hits(st) || decomp_pool_store_sync_pending(st)) pending = true;
            }
            u32 searched = rem < ds.total ? (u32)(ds.total - rem) : 0u;
            if (pending && searched >= ds.total) searched = ds.total - 1u;
            r.total = ds.total;
            r.pos = searched;
        }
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
    if (!s_started || !a) return;
    const bool held = ui_db_held();
    if (!held) ui_db_lock();
    if (s_scan.an == a) scan_clear();
    if (s_bloom.an == a) bloom_free(&s_bloom);
    if (s_c_an == a) s_c_an = nullptr;
    if (s_find_ses && s_find_ses->an == a) s_find_ses = nullptr;
    decomp_pool_wake();
    if (!held) ui_db_unlock();
}

void find_before_close_session(const Session* s) {
    if (!s_started || !s) return;
    const bool held = ui_db_held();
    if (!held) ui_db_lock();
    if (s_scan.ses == s) scan_clear();
    if (s_find_ses == s) {
        s_find_ses = nullptr;
        s_c_an = nullptr;
        decomp_pool_set_find(nullptr, false, RVA_NONE);
    }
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
    ++s_scan_gen;
    decomp_pool_set_find(nullptr, false, RVA_NONE);
    decomp_pool_wake();
    ui_db_unlock();
    WaitForSingleObject(s_scan_thread, INFINITE);
    CloseHandle(s_scan_thread);
    scan_clear();
    vec_free(&s_line_kinds);
    bloom_free(&s_bloom);
    s_started = false;
    if (held) ui_db_lock();
}
