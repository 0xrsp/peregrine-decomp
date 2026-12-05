// search_decomp: substring / regex search over the decompiled C of every function (what the GUI's Ctrl+F does in C
// mode, for the CLI and MCP agents). Functions are decompiled as `decompile` does by default (api_decomp_init: the
// same prototypes, names, variable names and interprocedural type cache). A page covers consecutive functions and
// stops at the hit limit, the output cap or the time budget; the cursor is the index of the next function (with
// `function`: the index of the next hit in it).
#include "api/m11.h"
#include "decomp/decomp.h"
#include "search/search.h"
#include "zc/jobs.h"
#include "zc/timer.h"
#include <stdlib.h>

namespace {
constexpr u32 SD_TEXT_CAP = 200;            // bytes of a hit line shown (a window around the match when longer)
constexpr u32 SD_TEXT_LEAD = 60;            // ... of it before the match
constexpr u32 SD_DEFAULT_MS = 20000;
constexpr u32 SD_MAX_MS = 600000;

enum SdStop : u8 { SD_DONE, SD_LIMIT, SD_OUTPUT, SD_TIME };

struct SdQuery {
    char pat[1024];                         // lowercased when icase
    u32 len;
    bool icase;
    bool regex;
    Regex re;
    RegexScratch rs;
};

struct SdHit {
    u32 line;                               // 1-based line of the function's C
    Rva rva;                                // lowest instruction the line came from, RVA_NONE when none
    u32 text;                               // clipped, trimmed line text in SdState.pool
};

struct SdFunc {
    u32 func;
    u32 first_hit, hit_count;               // SdState.hits
    u32 total;                              // matching lines in the function (more than shown: the rest left out)
    bool need_va;                           // text taken from a parallel worker (no line map): addresses found later
};

struct SdState {
    Vec<SdHit> hits;
    Vec<SdFunc> funcs;
    Vec<char> pool;
};
}  // namespace

static char sd_lower(char c) { return c >= 'A' && c <= 'Z' ? (char)(c + 32) : c; }

// First match in s[0, n): its offset, or NONE.
static u32 sd_find(SdQuery* q, const char* s, u32 n) {
    if (q->regex) {
        u64 b, e;
        return regex_search(&q->re, &q->rs, (const u8*)s, n, 0, &b, &e) ? (u32)b : NONE;
    }
    if (q->len > n) return NONE;
    for (u32 i = 0; i + q->len <= n; ++i) {
        u32 k = 0;
        if (q->icase) while (k < q->len && sd_lower(s[i + k]) == q->pat[k]) ++k;
        else while (k < q->len && s[i + k] == q->pat[k]) ++k;
        if (k == q->len) return i;
    }
    return NONE;
}

// Matches one line; writes its trimmed text into `buf` (SD_TEXT_CAP + 8 bytes), cut to a window around the match
// (never inside a UTF-8 sequence, "..." where cut). False when the line doesn't match.
static bool sd_line(SdQuery* q, const char* s, u32 n, char* buf) {
    if (n && s[n - 1] == '\r') --n;
    const u32 at = sd_find(q, s, n);
    if (at == NONE) return false;
    u32 b = 0, e = n;
    while (b < at && (s[b] == ' ' || s[b] == '\t')) ++b;
    while (e > b && (s[e - 1] == ' ' || s[e - 1] == '\t')) --e;
    const bool cut_front = e - b > SD_TEXT_CAP && at > b + SD_TEXT_LEAD;
    if (cut_front) {
        b = at - SD_TEXT_LEAD;
        while (b < at && ((u8)s[b] & 0xC0) == 0x80) ++b;
    }
    const bool cut_back = e - b > SD_TEXT_CAP;
    if (cut_back) {
        e = b + SD_TEXT_CAP;
        while (e > b && ((u8)s[e] & 0xC0) == 0x80) --e;
    }
    u32 k = 0;
    if (cut_front) { memcpy(buf, "...", 3); k = 3; }
    memcpy(buf + k, s + b, e - b);
    k += e - b;
    if (cut_back) { memcpy(buf + k, "...", 3); k += 3; }
    buf[k] = 0;
    return true;
}

// Matching lines of one function's C (`text`, its line map in `out` when there is one): records hits
// [skip, skip + keep) of them and returns how many lines match.
static u32 sd_scan(SdQuery* q, const DecompOut* out, const char* text, u32 len, u32 skip, u32 keep, SdState* st) {
    char buf[SD_TEXT_CAP + 8];
    u32 matches = 0;
    for (u32 pos = 0, line = 0; pos < len; ++line) {
        const char* nl = (const char*)memchr(text + pos, '\n', len - pos);
        const u32 end = nl ? (u32)(nl - text) : len;
        if (sd_line(q, text + pos, end - pos, buf)) {
            if (matches >= skip && matches - skip < keep) {
                SdHit* h = vec_push(&st->hits);
                const u32 off = st->pool.count;
                if (h) {
                    h->line = line + 1;
                    h->rva = line < out->lines.count ? out->lines.data[line].lo : RVA_NONE;
                    h->text = vec_append(&st->pool, buf, (u32)strlen(buf) + 1) ? off : NONE;
                }
            }
            ++matches;
        }
        pos = end + 1;
    }
    return matches;
}

// Addresses of the hits of a function whose text came without a line map: decompiled again on the main decompiler
// (after the parallel run), each hit takes the line with the same number and text, else the first with the same text.
static void sd_fill_vas(SdQuery* q, Decompiler* d, SdFunc* sf, SdState* st, DecompOut* out, Vec<char>* text) {
    decomp_out_reset(out);
    if (!decomp_function(d, sf->func, 0, out)) return;
    decomp_join(out, text);
    Vec<u32> starts = {};
    for (u32 pos = 0; pos < text->count;) {
        if (!vec_push(&starts, pos)) break;
        const char* nl = (const char*)memchr(text->data + pos, '\n', text->count - pos);
        pos = nl ? (u32)(nl - text->data) + 1 : text->count;
    }
    auto line_is = [&](u32 i, const char* want) {
        if (i >= starts.count || i >= out->lines.count || out->lines.data[i].lo == RVA_NONE) return false;
        const u32 b = starts.data[i];
        u32 e = i + 1 < starts.count ? starts.data[i + 1] : text->count;
        if (e > b && text->data[e - 1] == '\n') --e;
        char buf[SD_TEXT_CAP + 8];
        return sd_line(q, text->data + b, e - b, buf) && !strcmp(buf, want);
    };
    for (u32 k = 0; k < sf->hit_count; ++k) {
        SdHit* h = &st->hits.data[sf->first_hit + k];
        if (h->text == NONE) continue;
        const char* want = st->pool.data + h->text;
        if (line_is(h->line - 1, want)) {
            h->rva = out->lines.data[h->line - 1].lo;
            continue;
        }
        for (u32 i = 0; i < starts.count; ++i)
            if (line_is(i, want)) {
                h->rva = out->lines.data[i].lo;
                break;
            }
    }
    vec_free(&starts);
}

static void sd_print(CmdCtx* ctx, const SdState* st, bool one, CmdOut* o) {
    const Analysis* a = ctx->an;
    char nb[256];
    out_list_begin(o, "functions");
    for (u32 i = 0; i < st->funcs.count; ++i) {
        const SdFunc& sf = st->funcs.data[i];
        const u64 va = ctx_va(ctx, a->funcs[sf.func].start);
        out_obj_begin(o, nullptr);
        out_hex(o, "address", va);
        out_text(o, "  ");
        out_str(o, "name", db_func_name(ctx->db, a, sf.func, nb, sizeof(nb)));
        out_text(o, "  (");
        out_u64(o, "matches", sf.total);
        out_text(o, sf.total == 1 ? " match)\n" : " matches)\n");
        out_list_begin(o, "hits");
        for (u32 k = 0; k < sf.hit_count; ++k) {
            const SdHit& h = st->hits.data[sf.first_hit + k];
            out_obj_begin(o, nullptr);
            out_text(o, "  ");
            out_u64(o, "line", h.line, 5);
            out_text(o, "  ");
            if (h.rva != RVA_NONE) out_hex(o, "address", ctx_va(ctx, h.rva));
            else out_text(o, "%16s", "");
            out_text(o, "  ");
            out_str(o, "text", h.text != NONE ? st->pool.data + h.text : "");
            out_text(o, "\n");
            out_obj_end(o);
        }
        out_list_end(o);
        if (!one && sf.total > sf.hit_count) {
            out_json_u64(o, "more", sf.total - sf.hit_count);
            out_text(o, "  ... %u more here: --function 0x%llX --cursor %u\n", sf.total - sf.hit_count,
                     (unsigned long long)va, sf.hit_count);
        }
        out_obj_end(o);
    }
    out_list_end(o);
}

static const ArgDesc s_search_decomp_args[] = {
    { "pattern", ARG_STRING, ARGF_REQUIRED | ARGF_POSITIONAL | ARGF_REST,
      "Text to find in the decompiled C (substring, ASCII case-insensitive unless --case), or a regular expression "
      "with --regex (per line: classes, . * + ? {m,n} | (...) ^ $ \\d \\w \\s \\b)" },
    { "regex", ARG_BOOL, 0, "The pattern is a regular expression" },
    { "case", ARG_BOOL, 0, "Case-sensitive" },
    { "function", ARG_ADDR, 0, "Search only this function (address or name); the cursor then counts its hits" },
    { "filter", ARG_STRING, 0, "Only functions whose name contains this (case-insensitive)" },
    { "time_ms", ARG_U32, 0, "Time budget in milliseconds (default 20000): the page stops after the function that "
                             "passes it, with next_cursor" },
    { "cursor", ARG_U32, 0, "Index of the first function to search (next_cursor of the previous call)" },
    { "limit", ARG_U32, 0, "Maximum number of matching lines to return" },
};

static bool cmd_search_decomp(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    const Analysis* a = ctx->an;
    SdQuery* q = (SdQuery*)calloc(1, sizeof(SdQuery));
    if (!q) return out_error(o, "out of memory");
    char pbuf[1024], err[256];
    const char* pat = arg_text(args, "pattern", pbuf, sizeof(pbuf));
    q->icase = !arg_bool(args, "case");
    q->regex = arg_bool(args, "regex");
    q->len = pat ? (u32)strlen(pat) : 0;
    if (!q->len || q->len >= sizeof(q->pat)) {
        const bool empty = !q->len;
        free(q);
        return out_error(o, empty ? "empty pattern" : "pattern too long");
    }
    for (u32 i = 0; i <= q->len; ++i) q->pat[i] = q->icase && !q->regex ? sd_lower(pat[i]) : pat[i];
    if (q->regex && !regex_compile(&q->re, pat, q->icase ? RE_ICASE : 0, err, sizeof(err))) {
        regex_free(&q->re);
        free(q);
        return out_error(o, "%s", err);
    }

    u32 one = NONE;
    if (arg_has(args, "function")) {
        Rva rva;
        bool ok = arg_addr(ctx, args, "function", &rva, o);
        if (ok) {
            one = an_func_at(a, rva);
            if (one == NONE) one = an_func_containing(a, rva);
            if (one == NONE) ok = out_error(o, "no function at %016llX", (unsigned long long)ctx_va(ctx, rva));
        }
        if (!ok) {
            regex_free(&q->re);
            free(q);
            return false;
        }
    }
    const char* filter = one == NONE ? arg_str(args, "filter") : nullptr;
    if (filter && !filter[0]) filter = nullptr;
    const u32 cursor = arg_u32(args, "cursor", 0);
    const u32 limit = arg_u32(args, "limit", ctx->default_limit);
    u32 ms = arg_u32(args, "time_ms", SD_DEFAULT_MS);
    if (!ms || ms > SD_MAX_MS) ms = ms ? SD_MAX_MS : SD_DEFAULT_MS;
    const u32 lo = one != NONE ? one : cursor, hi = one != NONE ? one + 1 : a->func_count;
    const u32 skip = one != NONE ? cursor : 0;

    Decompiler* d = (Decompiler*)calloc(1, sizeof(Decompiler));
    if (!d || !api_decomp_init(ctx, d)) {       // same prototypes, names and types as `decompile`
        free(d);
        regex_free(&q->re);
        free(q);
        return out_error(o, "decompiler init failed (out of memory)");
    }
    // Every function from the first, in order: worker threads decompile ahead (the same text as alone, decomp.h).
    DecompPar* par = one == NONE && !filter && lo == 0 ? decomp_par_start(d, job_threads(64)) : nullptr;

    SdState st = {};
    DecompOut dout = {};
    Vec<char> text = {};
    const f64 deadline = timer_now() + ms / 1000.0;
    u32 searched = 0, failed = 0, shown = 0, next = NONE, one_total = 0;
    u64 est = 0;                                // output size estimate (hits are printed after the run)
    u8 stop = SD_DONE;
    char nb[256];
    for (u32 f = lo; f < hi; ++f) {
        if (filter && !text_matches(db_func_name(ctx->db, a, f, nb, sizeof(nb)), filter)) continue;
        if (limit && shown >= limit) stop = SD_LIMIT;
        else if (o->cap && est >= o->cap) stop = SD_OUTPUT;
        else if (searched && timer_now() >= deadline) stop = SD_TIME;
        if (stop) {
            next = f;
            break;
        }
        decomp_out_reset(&dout);
        text.count = 0;
        const bool ok = par ? decomp_par_text(par, f, &dout, &text) : decomp_function(d, f, 0, &dout);
        ++searched;
        if (!ok) {                              // refused (bytecode front ends) or out of memory: skipped
            ++failed;
            continue;
        }
        if (!par) decomp_join(&dout, &text);
        const u32 hit_mark = st.hits.count, pool_mark = st.pool.count;
        const u32 room = limit ? limit - shown : 0xFFFFFFFFu;
        const u32 n = sd_scan(q, &dout, text.data ? text.data : "", text.count, skip, room, &st);
        const u32 kept = st.hits.count - hit_mark;
        if (one == NONE && limit && shown && n > room) {    // doesn't fit any more: the next page starts with it
            st.hits.count = hit_mark;
            st.pool.count = pool_mark;
            --searched;
            stop = SD_LIMIT;
            next = f;
            break;
        }
        if (one != NONE) {
            one_total = n;
            if (n > skip + kept) {              // the limit cut it: the cursor counts hits
                next = skip + kept;
                stop = SD_LIMIT;
            }
        }
        if (!kept) continue;
        SdFunc* sf = vec_push(&st.funcs);
        if (!sf) break;
        *sf = { f, hit_mark, kept, n, par && dout.lines.count == 0 };
        shown += kept;
        est += 64 + (st.pool.count - pool_mark) + 32ull * kept;
    }
    decomp_par_stop(par, nullptr);
    for (u32 i = 0; i < st.funcs.count; ++i)
        if (st.funcs.data[i].need_va && st.funcs.data[i].hit_count) sd_fill_vas(q, d, &st.funcs.data[i], &st, &dout, &text);
    decomp_out_free(&dout);
    vec_free(&text);
    decomp_free(d);
    free(d);
    regex_free(&q->re);
    regex_scratch_free(&q->rs);
    free(q);

    sd_print(ctx, &st, one != NONE, o);
    static const char* const STOPS[] = { "done", "limit", "output", "time" };
    static const char* const STOP_TEXT[] = { "", "hit limit", "output size cap", "time budget" };
    out_json_u64(o, "shown", shown);
    out_json_u64(o, "functions_with_matches", st.funcs.count);
    out_json_u64(o, "searched", searched);
    out_json_u64(o, "first_function", lo);
    out_json_u64(o, "total_functions", a->func_count);
    if (failed) out_json_u64(o, "not_decompiled", failed);
    out_json_str(o, "stopped", STOPS[stop]);
    if (one != NONE) {
        out_json_u64(o, "total", one_total);
        out_text(o, "%u of %u matching lines (from #%u)", shown, one_total, skip);
        if (failed) out_text(o, "; not decompiled");
        out_text(o, "\n");
    } else {
        out_text(o, "%u matching lines in %u functions; searched %u of %u functions (from #%u%s%s%s)", shown,
                 st.funcs.count, searched, a->func_count, lo, filter ? ", names containing '" : "", filter ? filter : "",
                 filter ? "'" : "");
        if (failed) out_text(o, ", %u not decompiled", failed);
        out_text(o, "\n");
    }
    if (next != NONE) {
        out_json_u64(o, "next_cursor", next);
        out_text(o, "(stopped at the %s: more with --cursor %u)\n", STOP_TEXT[stop], next);
    }
    vec_free(&st.hits);
    vec_free(&st.funcs);
    vec_free(&st.pool);
    return true;
}

static const CmdDesc s_search_decomp = { "search_decomp", "search-decomp",
                                         "Find text or a regex in the decompiled C of every function (or one): matching "
                                         "lines with their function, line number and address, paged by function",
                                         CG_CODE, CMD_ARGS(s_search_decomp_args), CMD_SLOW | CMD_PAGED, cmd_search_decomp };
CMD_REGISTER(s_search_decomp);
