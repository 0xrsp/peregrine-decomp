// The listing's find bar: the matcher (app/find_text.h) on its own and over every formatted line of fixtures.
#include "test.h"
#include "app/find_text.h"
#include "app/listing.h"
#include "core/file.h"
#include "core/timer.h"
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
        if (g_verbose) {
            FindQuery q;
            find_compile(&q, "nothing like this", false);
            const f64 t0 = timer_now();
            for (u32 i = 0; i < ix->line_count; ++i) listing_format(ix, listing_line(ix, i), &fmt, t);
            const f64 t1 = timer_now();
            u32 n = 0;
            for (u32 i = 0; i < ix->line_count; ++i) {
                listing_format(ix, listing_line(ix, i), &fmt, t);
                n += find_in_line(&q, t->text, t->len);
            }
            const f64 t2 = timer_now();
            printf("  %s: %u lines, format %.0f ns, format + match %.0f ns per line (%u)\n", name, ix->line_count,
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
