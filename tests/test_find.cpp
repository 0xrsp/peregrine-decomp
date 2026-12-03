// The listing's find bar: the matcher (app/find_text.h) on its own, contiguous block scan, Bloom filter,
// search_text equivalence and parallel scanning over fixtures.
#include "test.h"
#include "app/decomp_text.h"
#include "app/find_text.h"
#include "app/listing.h"
#include "core/file.h"
#include "core/jobs.h"
#include "core/sort.h"
#include "core/timer.h"
#include "core/vec.h"
#include "core/zstd_block.h"
#include "db/db.h"
#include "decomp/decomp.h"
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

TEST(test_find_c_color, "find: on-the-fly C line syntax coloring") {
    const char* line = "    if (sub_140001000(a1, g_state, 0x1A2B, \"hi \\\"x\\\"\") != (DWORD)v1) goto L_100;  // note";
    const u32 len = (u32)strlen(line);
    u8 kinds[256] = {};
    find_c_color_line(line, len, kinds);

    auto at = [&](const char* sub) -> u8 {
        const char* p = strstr(line, sub);
        return p ? kinds[p - line] : 0xFF;
    };
    CHECK(kinds[0] == DTK_SPACE);
    CHECK(at("if") == DTK_KEYWORD);
    CHECK(at("sub_140001000") == DTK_FUNC);
    CHECK(at("a1") == DTK_PARAM);
    CHECK(at("g_state") == DTK_GLOBAL);
    CHECK(at("0x1A2B") == DTK_NUMBER);
    CHECK(at("\"hi") == DTK_STRING);
    CHECK(at("DWORD") == DTK_TYPE);
    CHECK(at("v1") == DTK_VAR);
    CHECK(at("goto") == DTK_KEYWORD);
    CHECK(at("L_100") == DTK_LABEL);
    CHECK(at("// note") == DTK_COMMENT);
    CHECK(kinds[len - 1] == DTK_COMMENT);

    const char* line2 = "struct MyNode *p = CreateFileW(L\"abc\", 42ULL);";
    const u32 len2 = (u32)strlen(line2);
    find_c_color_line(line2, len2, kinds);
    CHECK(kinds[0] == DTK_KEYWORD);
    CHECK(kinds[strstr(line2, "MyNode") - line2] == DTK_TYPE);
    CHECK(kinds[strstr(line2, "CreateFileW") - line2] == DTK_FUNC);
    CHECK(kinds[strstr(line2, "L\"abc\"") - line2] == DTK_STRING);
    CHECK(kinds[strstr(line2, "42ULL") - line2] == DTK_NUMBER);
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

TEST(test_decomp_text_store, "decomp_text: chunked Zstd, eviction, and streaming search parity") {
    char path8[512], err[256];
    wchar_t path[512];
    wide_from_utf8(path, 512, fixture_path("cpp_x64_o2.exe", path8, sizeof(path8)));
    Program p;
    CHECK(program_open(&p, path, err, sizeof(err)));
    Analysis* a = (Analysis*)calloc(1, sizeof(Analysis));
    CHECK(analysis_run(&p, a, nullptr));
    CHECK(a->func_count > 50);

    Database db = {};
    CHECK(db_init(&db));

    Decompiler dc = {};
    DecompOptions opt = {};
    CHECK(decomp_init(&dc, a, &opt));

    DcTextStore store = {}, tab2 = {};
    DcTextCache cache = {};
    Vec<u8> comp_scratch = {};
    DcTextCompScratch comp_state = {};
    dc_text_comp_scratch_init(&comp_state);
    CHECK(dc_text_store_init(&store, a->func_count));
    CHECK(dc_text_store_init(&tab2, a->func_count));

    // Render all functions, store in `store`, and also compare against streaming under a tight 4 KiB budget.
    constexpr u64 TINY_BUDGET = 4 * KiB;
    DcTextStore tiny = {};
    CHECK(dc_text_store_init(&tiny, a->func_count));

    FindQuery q = {};
    CHECK(find_compile(&q, "return", false));

    struct RefHit { u32 func, line; Rva rva; u32 off, len; };
    Vec<RefHit> full_hits = {}, stream_hits = {};
    Vec<char> full_text = {}, stream_text = {};

    DecompOut out = {};
    Vec<DcPoolLine> lines = {};
    Vec<Rva> refs = {};
    Vec<char> text = {};

    u32 ok_count = 0, cached_tiny = 0, streamed_tiny = 0;
    u64 old_uncompressed_bytes = 0;
    u32 first_with_ref = NONE;
    Rva first_ref_rva = RVA_NONE;

    for (u32 f = 0; f < a->func_count; ++f) {
        if (!decomp_function(&dc, f, 0, &out)) continue;
        const Rva fstart = a->funcs[f].start;
        dc_text_render(&out, &db, fstart, &lines, &refs, &text);
        if (!lines.count) continue;
        ++ok_count;

        // Baseline: old layout stored lines + refs + text * 2 (text + 1-byte-per-char kinds).
        old_uncompressed_bytes += (u64)lines.count * sizeof(DcPoolLine) + (u64)refs.count * sizeof(Rva) + (u64)text.count * 2ull;

        const u32 sig = dc_text_sig(&db, refs.data, refs.count, lines.data, lines.count - 1);
        CHECK(dc_text_install(&store, f, lines, refs, text, sig, &cache, &comp_scratch, 0, &comp_state));

        if (first_with_ref == NONE && refs.count > 0) {
            first_with_ref = f;
            first_ref_rva = refs.data[0];
        }

        // Verify immediate retrieval matches rendered output byte-for-byte.
        const DcPoolLine* gln = nullptr;
        const Rva* grf = nullptr;
        const char* gtx = nullptr;
        u32 glc = 0, grc = 0;
        CHECK(dc_text_get(&store, f, &cache, &gln, &glc, &gtx, &grf, &grc));
        CHECK(glc == lines.count - 1 && grc == refs.count);
        CHECK(memcmp(gln, lines.data, (size_t)lines.count * sizeof(DcPoolLine)) == 0);
        if (grc) CHECK(memcmp(grf, refs.data, (size_t)grc * sizeof(Rva)) == 0);
        if (text.count) CHECK(memcmp(gtx, text.data, text.count) == 0);

        // Tiny-budget store + streaming fallback.
        if (tiny.stored_bytes >= TINY_BUDGET && tiny.open_buf.count) dc_text_seal(&tiny, &comp_scratch);
        if (tiny.stored_bytes < TINY_BUDGET) {
            CHECK(dc_text_install(&tiny, f, lines, refs, text, sig, &cache, &comp_scratch));
            ++cached_tiny;
        } else {
            ++streamed_tiny;
            const u32 nl = lines.count - 1;
            for (u32 i = 0; i < nl; ++i) {
                const u32 a0 = lines.data[i].off, b0 = lines.data[i + 1].off;
                if (find_in_line(&q, text.data + a0, b0 - a0)) {
                    const u32 toff = stream_text.count;
                    if (b0 > a0 && vec_reserve(&stream_text, toff + (b0 - a0))) {
                        memcpy(stream_text.data + toff, text.data + a0, b0 - a0);
                        stream_text.count = toff + (b0 - a0);
                    }
                    vec_push(&stream_hits, RefHit{ f, i, lines.data[i].lo != RVA_NONE ? lines.data[i].lo : fstart, toff, b0 - a0 });
                }
            }
        }
    }

    // Seal trailing open staging buffer so everything is Zstd-compressed.
    dc_text_seal(&store, &comp_scratch, &comp_state);
    const u64 sealed_raw = store.raw_bytes, sealed_stored = store.stored_bytes;
    CHECK(ok_count > 50);
    CHECK(store.chunks.count >= 1);
    CHECK(sealed_stored > 0 && sealed_raw > sealed_stored);
    const f64 ratio = (f64)sealed_raw / (f64)sealed_stored;
    const f64 vs_old = (f64)old_uncompressed_bytes / (f64)sealed_stored;
    CHECKF(ratio > 2.0, "expected >2x Zstd ratio on fixture C chunks, got %.2fx (%llu -> %llu)", ratio,
           (unsigned long long)sealed_raw, (unsigned long long)sealed_stored);
    CHECKF(vs_old > 3.5, "expected >3.5x reduction vs old text+kinds, got %.2fx (%llu -> %llu)", vs_old,
           (unsigned long long)old_uncompressed_bytes, (unsigned long long)sealed_stored);

    // Scan `store` (all cached) vs `tiny` (cached subset + streamed remainder) and verify 100% parity!
    CHECK(cached_tiny > 0 && streamed_tiny > 0);
    Vec<RefHit> tiny_all = {};
    Vec<char> tiny_all_text = {};
    for (u32 f = 0; f < a->func_count; ++f) {
        const DcPoolLine* gln = nullptr;
        const char* gtx = nullptr;
        u32 glc = 0;
        const Rva fstart = a->funcs[f].start;
        if (dc_text_get(&store, f, &cache, &gln, &glc, &gtx)) {
            for (u32 i = 0; i < glc; ++i) {
                const u32 a0 = gln[i].off, b0 = gln[i + 1].off;
                if (find_in_line(&q, gtx + a0, b0 - a0)) {
                    const u32 toff = full_text.count;
                    if (b0 > a0 && vec_reserve(&full_text, toff + (b0 - a0))) {
                        memcpy(full_text.data + toff, gtx + a0, b0 - a0);
                        full_text.count = toff + (b0 - a0);
                    }
                    vec_push(&full_hits, RefHit{ f, i, gln[i].lo != RVA_NONE ? gln[i].lo : fstart, toff, b0 - a0 });
                }
            }
        }
        if (dc_text_get(&tiny, f, &cache, &gln, &glc, &gtx)) {
            for (u32 i = 0; i < glc; ++i) {
                const u32 a0 = gln[i].off, b0 = gln[i + 1].off;
                if (find_in_line(&q, gtx + a0, b0 - a0)) {
                    const u32 toff = tiny_all_text.count;
                    if (b0 > a0 && vec_reserve(&tiny_all_text, toff + (b0 - a0))) {
                        memcpy(tiny_all_text.data + toff, gtx + a0, b0 - a0);
                        tiny_all_text.count = toff + (b0 - a0);
                    }
                    vec_push(&tiny_all, RefHit{ f, i, gln[i].lo != RVA_NONE ? gln[i].lo : fstart, toff, b0 - a0 });
                }
            }
        }
    }
    // Append streamed hits (which are strictly after cached functions in function order).
    for (u32 i = 0; i < stream_hits.count; ++i) {
        const RefHit& h = stream_hits.data[i];
        const u32 toff = tiny_all_text.count;
        if (h.len && vec_reserve(&tiny_all_text, toff + h.len)) {
            memcpy(tiny_all_text.data + toff, stream_text.data + h.off, h.len);
            tiny_all_text.count = toff + h.len;
        }
        vec_push(&tiny_all, RefHit{ h.func, h.line, h.rva, toff, h.len });
    }

    CHECKF(full_hits.count > 20 && full_hits.count == tiny_all.count, "hits mismatch: full=%u tiny+stream=%u",
           full_hits.count, tiny_all.count);
    for (u32 i = 0; i < full_hits.count && i < tiny_all.count; ++i) {
        const RefHit& x = full_hits.data[i];
        const RefHit& y = tiny_all.data[i];
        CHECK(x.func == y.func && x.line == y.line && x.rva == y.rva && x.len == y.len);
        if (x.len && x.len == y.len)
            CHECK(memcmp(full_text.data + x.off, tiny_all_text.data + y.off, x.len) == 0);
    }

    // Verify dc_text_scan_chunk (per-chunk Bloom + Zstd Stream A + lazy-line-decode) matches dc_text_get 100% across
    // sealed chunks AND open_buf (`tiny` still has an unsealed open_buf).
    {
        const char* cqs[] = { "return", "RETURN", "if (", "0x1400", "nothing_like_this_xyz", ";", "a1", "sub_" };
        Vec<u8> raw_buf = {};
        Vec<u32> line_hits = {};
        Vec<DcTextScanHit> chunk_hits = {}, ref_chunk = {};
        ZstdBlockD* zd = zstd_block_d_new();
        for (const char* qs : cqs) {
            for (int mc = 0; mc < 2; ++mc) {
                FindQuery cq = {};
                CHECK(find_compile(&cq, qs, mc != 0));
                chunk_hits.count = 0;
                ref_chunk.count = 0;
                u32 more = 0;
                ZstdBlockD* use_zd = mc == 0 ? zd : nullptr;
                for (u32 cid = 0; cid < store.chunks.count; ++cid)
                    dc_text_scan_chunk(&store, cid, &cq, &raw_buf, &line_hits, &chunk_hits, 100000, &more, use_zd);
                dc_text_scan_chunk(&store, DC_TEXT_CHUNK_OPEN, &cq, &raw_buf, &line_hits, &chunk_hits, 100000, &more, use_zd);
                for (u32 f = 0; f < a->func_count; ++f) {
                    const DcPoolLine* gln = nullptr;
                    const char* gtx = nullptr;
                    u32 glc = 0;
                    if (!dc_text_get(&store, f, &cache, &gln, &glc, &gtx)) continue;
                    for (u32 i = 0; i < glc; ++i) {
                        const u32 a0 = gln[i].off, b0 = gln[i + 1].off;
                        if (find_in_line(&cq, gtx + a0, b0 - a0))
                            vec_push(&ref_chunk, DcTextScanHit{ f, i, gln[i].lo });
                    }
                }
                CHECKF(chunk_hits.count == ref_chunk.count && more == 0,
                       "dc_text_scan_chunk count mismatch for '%s' (case=%d): got %u exp %u",
                       qs, mc, chunk_hits.count, ref_chunk.count);
                for (u32 i = 0; i < chunk_hits.count && i < ref_chunk.count; ++i) {
                    CHECK(chunk_hits.data[i].func == ref_chunk.data[i].func &&
                          chunk_hits.data[i].line == ref_chunk.data[i].line &&
                          chunk_hits.data[i].lo == ref_chunk.data[i].lo);
                }
            }
        }
        zstd_block_d_free(zd);
        vec_free(&raw_buf);
        vec_free(&line_hits);
        vec_free(&chunk_hits);
        vec_free(&ref_chunk);
    }

    // DB rename invalidates signature & overwrite updates text cleanly.
    if (first_with_ref != NONE) {
        CHECK(db_set_name(&db, first_ref_rva, "my_renamed_sym", SRC_GUI));
        const DcPoolLine* gln = nullptr;
        const Rva* grf = nullptr;
        const char* gtx = nullptr;
        u32 glc = 0, grc = 0;
        CHECK(dc_text_get(&store, first_with_ref, &cache, &gln, &glc, &gtx, &grf, &grc));
        const u32 new_sig = dc_text_sig(&db, grf, grc, gln, glc);
        CHECK(new_sig != store.slots[first_with_ref].sig);
        CHECK(decomp_function(&dc, first_with_ref, 0, &out));
        dc_text_render(&out, &db, a->funcs[first_with_ref].start, &lines, &refs, &text);
        CHECK(dc_text_install(&store, first_with_ref, lines, refs, text, new_sig, &cache, &comp_scratch));
        CHECK(dc_text_get(&store, first_with_ref, &cache, &gln, &glc, &gtx));
        // Confirm renamed symbol appears in stored text.
        bool found_rename = false;
        for (u32 i = 0; i < glc; ++i) {
            const u32 a0 = gln[i].off, b0 = gln[i + 1].off;
            FindQuery rq = {};
            find_compile(&rq, "my_renamed_sym", true);
            if (find_in_line(&rq, gtx + a0, b0 - a0)) { found_rename = true; break; }
        }
        CHECK(found_rename);
    }

    // Whole-chunk SIMD anchor pre-screen parity: matching query finds all hits, absent query skips every compressed chunk.
    dc_text_seal(&store, &comp_scratch);
    {
        DcTextCache scan_cache = {};
        FindQuery miss_q = {};
        CHECK(find_compile(&miss_q, "zzzz_never_present_token_999", false));
        u32 hit_via_prescreen = 0, skipped_miss = 0, checked_miss = 0;
        for (u32 f = 0; f < a->func_count; ++f) {
            if (!dc_text_has(&store, f)) continue;
            ++checked_miss;
            if (!dc_text_chunk_may_match(&store, f, &scan_cache, &miss_q, 0x1111ull)) ++skipped_miss;
        }
        CHECK(skipped_miss == checked_miss);
        for (u32 f = 0; f < a->func_count; ++f) {
            if (!dc_text_has(&store, f)) continue;
            if (dc_text_chunk_may_match(&store, f, &scan_cache, &q, 0x2222ull)) {
                const DcPoolLine* gln = nullptr;
                const char* gtx = nullptr;
                u32 glc = 0;
                if (dc_text_get(&store, f, &scan_cache, &gln, &glc, &gtx)) {
                    for (u32 i = 0; i < glc; ++i)
                        if (find_in_line(&q, gtx + gln[i].off, gln[i + 1].off - gln[i].off)) ++hit_via_prescreen;
                }
            }
        }
        CHECK(hit_via_prescreen == full_hits.count);
        dc_text_cache_free(&scan_cache);
    }

    // Off-lock chunk compression workflow (detach -> compress_raw -> commit_compressed).
    {
        DcTextStore async_st = {};
        CHECK(dc_text_store_init(&async_st, a->func_count));
        u32 inserted = 0;
        for (u32 f = 0; f < a->func_count && inserted < 60; ++f) {
            const DcPoolLine* gln = nullptr;
            const Rva* grf = nullptr;
            const char* gtx = nullptr;
            u32 glc = 0, grc = 0;
            if (!dc_text_get(&store, f, &cache, &gln, &glc, &gtx, &grf, &grc)) continue;
            lines.count = refs.count = text.count = 0;
            vec_reserve(&lines, glc + 1);
            memcpy(lines.data, gln, (size_t)(glc + 1) * sizeof(DcPoolLine));
            lines.count = glc + 1;
            if (grc) { vec_reserve(&refs, grc); memcpy(refs.data, grf, (size_t)grc * sizeof(Rva)); refs.count = grc; }
            const u32 tl = gln[glc].off;
            if (tl) { vec_reserve(&text, tl); memcpy(text.data, gtx, tl); text.count = tl; }
            Vec<u8> packed = {};
            u32 poff = 0;
            const u32 psz = dc_text_pack_entry(f, lines, refs, text, &packed, &poff);
            CHECK(psz > 0);
            CHECK(dc_text_install_entry(&async_st, f, packed.data + poff, psz, 123u, &cache, nullptr, 1, true));
            vec_free(&packed);
            ++inserted;
        }
        DcTextPendingChunk pending = {};
        CHECK(dc_text_detach_open(&async_st, &pending));
        CHECK(pending.raw_copy != nullptr && pending.raw_size > 0);
        // Must already be readable before off-lock compression completes!
        u32 readable_before = 0;
        for (u32 f = 0; f < a->func_count; ++f) {
            const DcPoolLine* gln = nullptr; const char* gtx = nullptr; u32 glc = 0;
            if (dc_text_get(&async_st, f, &cache, &gln, &glc, &gtx)) ++readable_before;
        }
        CHECK(readable_before == inserted);
        Vec<u8> cbuf = {};
        CHECK(dc_text_compress_raw(pending.raw_copy, pending.raw_size, &cbuf));
        free(pending.raw_copy);
        void* old_buf = nullptr;
        CHECK(dc_text_commit_compressed(&async_st, pending, cbuf.data, cbuf.count, &cache, &old_buf));
        CHECK(old_buf != nullptr);
        free(old_buf);
        vec_free(&cbuf);
        // Still matches store byte-for-byte after compression commit!
        u32 readable_after = 0;
        for (u32 f = 0; f < a->func_count; ++f) {
            const DcPoolLine *aln = nullptr, *bln = nullptr;
            const char *atx = nullptr, *btx = nullptr;
            u32 alc = 0, blc = 0;
            if (!dc_text_get(&async_st, f, &cache, &aln, &alc, &atx)) continue;
            CHECK(dc_text_get(&store, f, &cache, &bln, &blc, &btx));
            CHECK(alc == blc);
            CHECK(memcmp(aln, bln, (size_t)(alc + 1) * sizeof(DcPoolLine)) == 0);
            if (aln[alc].off) CHECK(memcmp(atx, btx, aln[alc].off) == 0);
            ++readable_after;
        }
        CHECK(readable_after == inserted);
        dc_text_store_free(&async_st, &cache);
    }

    // Drop every function one-by-one: stored_bytes & raw_bytes must reclaim back to exact 0.
    for (u32 f = 0; f < a->func_count; ++f) dc_text_drop(&store, f, &cache);
    CHECK(store.stored_bytes == 0 && store.raw_bytes == 0);

    // Inactive-tab eviction via dc_text_store_clear.
    CHECK(tiny.stored_bytes > 0);
    dc_text_store_clear(&tiny, &cache);
    CHECK(tiny.stored_bytes == 0 && tiny.raw_bytes == 0);
    for (u32 f = 0; f < a->func_count; ++f) CHECK(!dc_text_has(&tiny, f));

    if (g_verbose) {
        printf("  cpp_x64_o2: %u funcs, old=%llu B, raw=%llu B, zstd=%llu B (%.2fx, %.2fx vs old), tiny cached=%u streamed=%u, hits=%u\n",
               ok_count, (unsigned long long)old_uncompressed_bytes, (unsigned long long)sealed_raw,
               (unsigned long long)sealed_stored, ratio, vs_old, cached_tiny, streamed_tiny, full_hits.count);
    }

    vec_free(&full_hits);
    vec_free(&full_text);
    vec_free(&stream_hits);
    vec_free(&stream_text);
    vec_free(&tiny_all);
    vec_free(&tiny_all_text);
    vec_free(&lines);
    vec_free(&refs);
    vec_free(&text);
    vec_free(&comp_scratch);
    dc_text_comp_scratch_free(&comp_state);
    decomp_out_free(&out);
    dc_text_store_free(&store, &cache);
    dc_text_store_free(&tab2, &cache);
    dc_text_store_free(&tiny, &cache);
    dc_text_cache_free(&cache);
    decomp_free(&dc);
    db_free(&db);
    analysis_free(a);
    program_close(&p);
    free(a);
}
