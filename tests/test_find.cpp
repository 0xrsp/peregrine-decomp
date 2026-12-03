// The listing's find bar: the matcher (app/find_text.h) on its own, contiguous block scan, Bloom filter,
// search_text equivalence and parallel scanning over fixtures.
#include "test.h"
#include "app/find_text.h"
#include "app/listing.h"
#include "core/file.h"
#include "core/jobs.h"
#include "core/sort.h"
#include "core/timer.h"
#include "core/vec.h"
#include <atomic>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

bool hit(const char* query, const char* line, bool match_case = false) {
    FindQuery q;
    return find_compile(&q, query, match_case) && find_in_line(&q, line, (u32)strlen(line));
}

}  // namespace

TEST(test_find_match, "find: matching") {
    const char* insn = "0000000140001000  48 8B 4C 24 48           mov     rcx, [rsp+0x48]  ; arg_10";
    CHECK(hit("mov rcx, [rsp+0x48]", insn));            // padding between mnemonic and operands
    CHECK(hit("mov rcx,[rsp + 0x48]", insn));           // spaces around punctuation don't count
    CHECK(hit("MOV RCX", insn) && !hit("MOV RCX", insn, true) && hit("mov rcx", insn, true));
    CHECK(!hit("movrcx", insn));                        // but the space between words does
    CHECK(hit("8B 4C 24", insn) && hit("48 mov", insn) && hit("arg_10", insn));
    CHECK(hit("140001000", insn) && hit("0x140001000", insn) && hit("0x0000000140001000", insn));
    CHECK(!hit("0x140001001", insn));
    CHECK(!hit("", insn) && !hit("   ", insn));
    CHECK(hit("failed, code", "db \"Failed,  code %d\", 0"));

    FindQuery q;
    FindSpan sp[8];
    CHECK(find_compile(&q, "mov rcx", false));
    const u32 n = find_spans(&q, insn, (u32)strlen(insn), sp, 8);
    CHECK(n == 1 && !strncmp(insn + sp[0].start, "mov     rcx", sp[0].len) && sp[0].len == 11);
    CHECK(find_compile(&q, "aa", false) && find_spans(&q, "aaaaa", 5, sp, 8) == 2);

    const u8 mem[] = { 0x48, 0x8B, 0xC4, 0x90, 0x48, 0x8B, 0x05 };
    CHECK(find_compile(&q, "48 8B ?? 90", false) && q.byte_count == 4 && find_in_bytes(&q, mem, 7, 0, 1) && !find_in_bytes(&q, mem, 7, 1, 6));
    CHECK(find_compile(&q, "488b05", false) && q.byte_count == 3 && find_in_bytes(&q, mem, 7, 2, 5) && !find_in_bytes(&q, mem, 7, 0, 4));
    CHECK(find_compile(&q, "90 48", false) && find_in_bytes(&q, mem, 7, 3, 1));            // across items
    CHECK(!find_in_bytes(&q, mem, 7, 6, 100) && !find_in_bytes(&q, mem, 7, 100, 1) && !find_in_bytes(&q, mem, 1, 0, 1));
    CHECK(find_compile(&q, "90", false) && !q.byte_count);
    CHECK(find_compile(&q, "add", false) && !q.byte_count);
    CHECK(find_compile(&q, "?? ??", false) && !q.byte_count);

    char big[6000];
    memset(big, 'a', sizeof(big));
    CHECK(find_compile(&q, "ab", false) && !find_in_line(&q, big, sizeof(big)));
    big[sizeof(big) - 1] = 0;
    CHECK(find_compile(&q, big, false) && q.len[0] == FIND_QUERY_MAX - 1);
}

// Every non-blank line of a listing finds itself, and the formatting cost per line (what a search is made of).
TEST(test_find_listing, "find: every listing line finds itself") {
    const char* files[] = { "cpp_x64_o2.exe", "dll_x86_o2.dll" };
    for (const char* name : files) {
        char path8[512], err[256];
        wchar_t path[512];
        wide_from_utf8(path, 512, fixture_path(name, path8, sizeof(path8)));
        Program p;
        if (!program_open(&p, path, err, sizeof(err))) { CHECKF(false, "%s: %s", name, err); continue; }
        Analysis* a = (Analysis*)calloc(1, sizeof(Analysis));
        ListingIndex* ix = (ListingIndex*)calloc(1, sizeof(ListingIndex));
        LsLineText* t = (LsLineText*)malloc(sizeof(LsLineText));
        CHECK(analysis_run(&p, a, nullptr) && listing_build(ix, a, nullptr));
        ListingFormat fmt = {};
        fmt.show_bytes = true;
        u32 missed = 0, lines = 0;
        for (u32 i = 0; i < ix->line_count; ++i) {
            const LsLine ln = *listing_line(ix, i);
            if (ln.kind == LK_BLANK || ln.kind == LK_RULE) continue;
            listing_format(ix, &ln, &fmt, t);
            char text[FIND_QUERY_MAX];
            snprintf(text, sizeof(text), "%.*s", (int)t->len, t->text);
            ++lines;
            missed += !hit(text, t->text) || !hit(text, t->text, true);
        }
        CHECKF(lines > 1000 && !missed, "%s: %u of %u lines don't find themselves", name, missed, lines);
        // Verify search_text produces identical canonical text (both case-insensitive and case-sensitive).
        ListingFormat fmt_fast = {};
        fmt_fast.show_bytes = true;
        fmt_fast.search_text = true;
        LsLineText* tf = (LsLineText*)malloc(sizeof(LsLineText));
        u32 diff_canon = 0;
        for (u32 i = 0; i < ix->line_count; ++i) {
            const LsLine ln = *listing_line(ix, i);
            if (ln.kind == LK_BLANK || ln.kind == LK_RULE) continue;
            listing_format(ix, &ln, &fmt, t);
            listing_format(ix, &ln, &fmt_fast, tf);
            char c0[LINE_TEXT_MAX], c1[LINE_TEXT_MAX];
            const u32 n0 = find_canon(t->text, t->len, false, c0, nullptr);
            const u32 n1 = find_canon(tf->text, tf->len, false, c1, nullptr);
            if (n0 != n1 || memcmp(c0, c1, n0)) ++diff_canon;
            const u32 m0 = find_canon(t->text, t->len, true, c0, nullptr);
            const u32 m1 = find_canon(tf->text, tf->len, true, c1, nullptr);
            if (m0 != m1 || memcmp(c0, c1, m0)) ++diff_canon;
        }
        CHECKF(!diff_canon, "%s: %u lines had different canonical text under search_text", name, diff_canon);
        free(tf);
        if (g_verbose) {
            FindQuery q;
            find_compile(&q, "nothing like this", false);
            const f64 t0 = timer_now();
            for (u32 i = 0; i < ix->line_count; ++i) listing_format(ix, listing_line(ix, i), &fmt, t);
            const f64 t1 = timer_now();
            u32 n = 0;
            for (u32 i = 0; i < ix->line_count; ++i) {
                listing_format(ix, listing_line(ix, i), &fmt_fast, t);
                n += find_in_line(&q, t->text, t->len);
            }
            const f64 t2 = timer_now();
            printf("  %s: %u lines, full format %.0f ns, search_text+match %.0f ns per line (%u)\n", name, ix->line_count,
                   (t1 - t0) * 1e9 / ix->line_count, (t2 - t1) * 1e9 / ix->line_count, n);
        }
        listing_free(ix);
        analysis_free(a);
        program_close(&p);
        free(t);
        free(ix);
        free(a);
    }
}

TEST(test_find_lines_block, "find: contiguous C block scan") {
    const char* src[] = {
        "",
        "int foo(int a, int b) {",
        "    if (a == 0x140001000) return bar(b);",
        "",
        "    // cross-line test: end_ab",
        "cd_start = a + b;",
        "    return CreateFileW(L\"hello\", 0);",
        "}",
    };
    Vec<char> text = {};
    Vec<u32> offs = {};
    for (const char* s : src) {
        vec_push(&offs, text.count);
        for (const char* p = s; *p; ++p) vec_push(&text, *p);
    }
    vec_push(&offs, text.count);
    const u32 nlines = (u32)ARRAY_COUNT(src);

    const char* queries[] = { "foo", "FOO", "0x140001000", "140001000", "a + b", "a+b", "abcd", "ab cd", "CreateFileW", "==", ";", "return" };
    for (const char* qs : queries) {
        for (int mc = 0; mc < 2; ++mc) {
            FindQuery q;
            CHECK(find_compile(&q, qs, mc != 0));
            u32 got[32], exp[32];
            const u32 ng = find_in_lines(&q, text.data, text.count, offs.data, sizeof(u32), nlines, got, 32);
            u32 ne = 0;
            for (u32 i = 0; i < nlines; ++i)
                if (find_in_line(&q, text.data + offs.data[i], offs.data[i + 1] - offs.data[i])) exp[ne++] = i;
            CHECKF(ng == ne && (!ng || !memcmp(got, exp, ng * sizeof(u32))), "block scan mismatch for '%s' (case=%d): got %u exp %u",
                   qs, mc, ng, ne);
        }
    }
    vec_free(&text);
    vec_free(&offs);
}

TEST(test_find_bloom_parallel, "find: bloom filter and parallel listing scan") {
    char path8[512], err[256];
    wchar_t path[512];
    wide_from_utf8(path, 512, fixture_path("cpp_x64_o2.exe", path8, sizeof(path8)));
    Program p;
    CHECK(program_open(&p, path, err, sizeof(err)));
    Analysis* a = (Analysis*)calloc(1, sizeof(Analysis));
    ListingIndex* ix = (ListingIndex*)calloc(1, sizeof(ListingIndex));
    CHECK(analysis_run(&p, a, nullptr) && listing_build(ix, a, nullptr));

    const u32 nc = ix->chunk_count;
    u64* bloom = (u64*)calloc((size_t)nc * FIND_BLOOM_WORDS, sizeof(u64));
    CHECK(bloom != nullptr);

    // Parallel cold pass: build per-chunk Bloom filters across worker threads.
    const f64 t_cold0 = timer_now();
    job_for(nc, 1, 16, [&](u32 lo, u32 hi) {
        ListingIndex local = *ix;
        local.cache = nullptr;
        LsLine lines[LISTING_CHUNK_MAX];
        LsLineText lt;
        ListingFormat fmt = { true, false, true };
        for (u32 c = lo; c < hi; ++c) {
            u64* bits = bloom + (size_t)c * FIND_BLOOM_WORDS;
            const u32 n = listing_chunk_fill(&local, c, lines);
            for (u32 i = 0; i < n; ++i) {
                if (lines[i].kind == LK_BLANK || lines[i].kind == LK_RULE) continue;
                listing_format(&local, &lines[i], &fmt, &lt);
                find_bloom_add_line(bits, lt.text, lt.len);
            }
        }
    });
    const f64 t_cold1 = timer_now();

    struct Case { const char* q; bool mc; };
    const Case cases[] = {
        { "nothing like this", false },
        { "mov rcx", false },
        { "MOV RCX", true },
        { "sub_", false },
        { "0x140001", false },
        { "48 8B", false },
        { "dup(0x00)", false },
        { "; xref", false },
        { ", [", false },
        { "call", false },
    };

    ListingFormat fmt_ref = { true, false, false };
    ListingFormat fmt_fast = { true, false, true };
    LsLineText* lt_ref = (LsLineText*)malloc(sizeof(LsLineText));

    for (const Case& tc : cases) {
        FindQuery q;
        CHECK(find_compile(&q, tc.q, tc.mc));
        // Reference single-threaded full scan.
        Vec<u32> ref_hits = {};
        for (u32 i = 0; i < ix->line_count; ++i) {
            const LsLine ln = *listing_line(ix, i);
            if (ln.kind == LK_BLANK || ln.kind == LK_RULE) continue;
            listing_format(ix, &ln, &fmt_ref, lt_ref);
            bool hit = find_in_line(&q, lt_ref->text, lt_ref->len);
            if (!hit && q.byte_count && lk_is_item(ln.kind) && ln.kind != LK_UNINIT)
                hit = find_in_bytes(&q, p.img.mem, (u32)p.img.mem_size, ln.rva, ln.size);
            if (hit) vec_push(&ref_hits, i);
        }

        // Parallel warm scan using the per-chunk Bloom filter.
        std::atomic<u32> skipped{ 0 };
        constexpr u32 NW = 16;
        Vec<u32> par_buckets[NW] = {};
        std::atomic<u32> next{ 0 };
        const u32 nw = job_threads(NW);
        struct Arg {
            const ListingIndex* ix;
            const FindQuery* q;
            const u64* bloom;
            const u8* mem;
            u32 mem_size;
            u32 nc;
            std::atomic<u32>* next;
            std::atomic<u32>* skipped;
            Vec<u32>* out;
            ListingFormat fmt;
        };
        Arg args[NW];
        Job jobs[NW];
        auto worker = [](void* pv) {
            Arg* w = (Arg*)pv;
            ListingIndex local = *w->ix;
            local.cache = nullptr;
            LsLine lines[LISTING_CHUNK_MAX];
            LsLineText lt;
            for (u32 c; (c = w->next->fetch_add(1, std::memory_order_relaxed)) < w->nc;) {
                if (w->q->bloom_count && !w->q->byte_count && !find_bloom_may_match(w->q, w->bloom + (size_t)c * FIND_BLOOM_WORDS)) {
                    w->skipped->fetch_add(1, std::memory_order_relaxed);
                    continue;
                }
                const u32 n = listing_chunk_fill(&local, c, lines);
                const u32 base = local.chunks[c].first_line;
                for (u32 i = 0; i < n; ++i) {
                    const LsLine& ln = lines[i];
                    if (ln.kind == LK_BLANK || ln.kind == LK_RULE) continue;
                    listing_format(&local, &ln, &w->fmt, &lt);
                    bool hit = find_in_line(w->q, lt.text, lt.len);
                    if (!hit && w->q->byte_count && lk_is_item(ln.kind) && ln.kind != LK_UNINIT)
                        hit = find_in_bytes(w->q, w->mem, w->mem_size, ln.rva, ln.size);
                    if (hit) vec_push(w->out, base + i);
                }
            }
        };
        const f64 t0 = timer_now();
        for (u32 t = 0; t < nw; ++t) args[t] = { ix, &q, bloom, p.img.mem, (u32)p.img.mem_size, nc, &next, &skipped, &par_buckets[t], fmt_fast };
        for (u32 t = 1; t < nw; ++t) job_start(&jobs[t], worker, &args[t]);
        worker(&args[0]);
        for (u32 t = 1; t < nw; ++t) job_wait(&jobs[t]);
        Vec<u32> par_hits = {}, tmp = {};
        for (u32 t = 0; t < nw; ++t) {
            for (u32 k = 0; k < par_buckets[t].count; ++k) vec_push(&par_hits, par_buckets[t].data[k]);
            vec_free(&par_buckets[t]);
        }
        if (par_hits.count > 1 && vec_reserve(&tmp, par_hits.count)) radix_sort_u32(par_hits.data, tmp.data, par_hits.count);
        const f64 t1 = timer_now();

        CHECKF(par_hits.count == ref_hits.count && (!par_hits.count || !memcmp(par_hits.data, ref_hits.data, par_hits.count * sizeof(u32))),
               "parallel+bloom mismatch for '%s' (case=%d): got %u exp %u", tc.q, (int)tc.mc, par_hits.count, ref_hits.count);
        if (g_verbose)
            printf("  '%s' (case=%d): %u hits, skipped %u/%u chunks, warm parallel %.2f ms\n",
                   tc.q, (int)tc.mc, par_hits.count, skipped.load(), nc, (t1 - t0) * 1e3);
        vec_free(&ref_hits);
        vec_free(&par_hits);
        vec_free(&tmp);
    }
    if (g_verbose)
        printf("  cold parallel bloom build (%u lines, %u chunks): %.2f ms\n", ix->line_count, nc, (t_cold1 - t_cold0) * 1e3);

    free(lt_ref);
    free(bloom);
    listing_free(ix);
    analysis_free(a);
    program_close(&p);
    free(ix);
    free(a);
}
