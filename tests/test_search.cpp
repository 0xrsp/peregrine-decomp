// Search: byte patterns (AVX2 vs scalar), text, regex, strings, scalars, instruction patterns, names, paging.
#include "core/timer.h"
#include "search/search.h"
#include "test.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {
struct SearchFx {
    Program p;
    Analysis a;
    bool ok;
};
}  // namespace

static bool search_fx_open(SearchFx* fx, const char* file) {
    *fx = {};
    char path[1024], err[256];
    wchar_t wpath[1024];
    wide_from_utf8(wpath, 1024, fixture_path(file, path, sizeof(path)));
    if (!program_open(&fx->p, wpath, err, sizeof(err))) {
        CHECKF(false, "%s: %s", file, err);
        return false;
    }
    if (!analysis_run(&fx->p, &fx->a, nullptr)) {
        CHECKF(false, "%s: analysis failed", file);
        program_close(&fx->p);
        return false;
    }
    fx->ok = true;
    return true;
}

static void search_fx_close(SearchFx* fx) {
    if (!fx->ok) return;
    analysis_free(&fx->a);
    program_close(&fx->p);
}

TEST(test_search_pattern_compile, "search: pattern compile") {
    BytePattern p;
    char err[128];
    CHECK(pattern_compile(&p, "48 8B ?? 05", err, sizeof(err)));
    CHECK(p.len == 4 && p.value[0] == 0x48 && p.mask[0] == 0xFF && p.mask[2] == 0 && p.value[3] == 5);
    CHECK(pattern_compile(&p, "488B05", err, sizeof(err)) && p.len == 3 && p.value[2] == 5);
    CHECK(pattern_compile(&p, "4? ?8 ? E8", err, sizeof(err)));
    CHECK(p.len == 4 && p.mask[0] == 0xF0 && p.value[0] == 0x40 && p.mask[1] == 0x0F && p.value[1] == 8 && p.mask[2] == 0);
    CHECK(pattern_compile(&p, "40&F0 b0100x1xx", err, sizeof(err)));
    CHECK(p.len == 2 && p.mask[0] == 0xF0 && p.value[0] == 0x40 && p.mask[1] == 0xF4 && p.value[1] == 0x44);
    CHECK(pattern_compile(&p, "\"ab\\x00\" CC", err, sizeof(err)) && p.len == 4 && p.value[1] == 'b' && p.value[2] == 0);
    CHECK(!pattern_compile(&p, "?? ??", err, sizeof(err)));
    CHECK(!pattern_compile(&p, "4", err, sizeof(err)));
    CHECK(!pattern_compile(&p, "zz", err, sizeof(err)));
    CHECK(!pattern_compile(&p, "", err, sizeof(err)));
}

TEST(test_search_scan_simd, "search: AVX2 scanner = scalar") {
    // Random buffer with a small alphabet so patterns match often; random patterns taken from the buffer.
    const u32 size = 1 << 16;
    u8* buf = (u8*)malloc(size);
    u64 seed = 12345;
    auto rnd = [&]() { seed = seed * 6364136223846793005ull + 1442695040888963407ull; return (u32)(seed >> 33); };
    for (u32 i = 0; i < size; ++i) buf[i] = (u8)(rnd() % 4 * 0x41);
    u64* a = (u64*)malloc(size * sizeof(u64));
    u64* b = (u64*)malloc(size * sizeof(u64));
    u32 mismatches = 0, total = 0;
    for (u32 iter = 0; iter < 200; ++iter) {
        BytePattern p = {};
        p.len = 1 + rnd() % 40;
        const u32 at = rnd() % (size - p.len);
        for (u32 j = 0; j < p.len; ++j) {
            const u32 r = rnd() % 8;
            p.mask[j] = r == 0 ? 0 : r == 1 ? 0xF0 : 0xFF;
            p.value[j] = buf[at + j] & p.mask[j];
        }
        p.mask[0] = 0xFF;
        p.value[0] = buf[at];
        const u64 start = rnd() % 64;
        const u64 sz = size - (rnd() % 64);          // odd sizes exercise the scalar tail
        const u32 n1 = pattern_scan(&p, buf, sz, start, a, size);
        const u32 n2 = pattern_scan_scalar(&p, buf, sz, start, b, size);
        if (n1 != n2 || memcmp(a, b, n1 * sizeof(u64))) ++mismatches;
        total += n1;
    }
    CHECKF(mismatches == 0, "%u of 200 random patterns differ between AVX2 and scalar", mismatches);
    CHECK(total > 200);
    // Tail handling: a match ending exactly at the buffer end; caps.
    BytePattern p;
    char err[64];
    pattern_compile(&p, "41 41", err, sizeof(err));
    u8 small[40];
    memset(small, 0, sizeof(small));
    small[38] = small[39] = 0x41;
    CHECK(pattern_scan(&p, small, sizeof(small), 0, a, 10) == 1 && a[0] == 38);
    memset(small, 0x41, sizeof(small));
    CHECK(pattern_scan(&p, small, sizeof(small), 0, a, 5) == 5 && a[4] == 4);
    CHECK(pattern_scan(&p, small, sizeof(small), 0, a, 100) == 39);
    free(buf); free(a); free(b);
}

static u32 count_all(SearchResult* r) { return r->hits.count; }

TEST(test_search_fixture_bytes_text, "search: bytes + text on fixture") {
    SearchFx fx;
    if (!search_fx_open(&fx, "basic_x64_o2.exe")) return;
    const Image* img = &fx.p.img;
    // The first 6 bytes at the entry point must be found at the entry point.
    char pat[64] = {};
    for (u32 i = 0; i < 6; ++i) snprintf(pat + i * 3, 4, "%02X ", img->mem[img->entry + i]);
    BytePattern bp;
    char err[128];
    CHECK(pattern_compile(&bp, pat, err, sizeof(err)));
    SearchOpts o;
    SearchResult r = {};
    CHECK(search_bytes(&fx.p, &bp, &o, &r));
    bool found = false;
    for (u32 i = 0; i < r.hits.count; ++i) found |= r.hits.data[i].rva == img->entry;
    CHECKF(found, "entry bytes not found (%u hits)", r.hits.count);

    // Text: ASCII / UTF-16 / both, case-insensitive.
    CHECK(search_text(&fx.p, "peregrine fixture string", TEXT_ASCII, 0, &o, &r, err, sizeof(err)) && r.hits.count == 1);
    CHECK(r.hits.count && r.hits.data[0].kind == HIT_ASCII && r.hits.data[0].len == 24);
    CHECK(search_text(&fx.p, "PEREGRINE FIXTURE", TEXT_ASCII, 0, &o, &r, err, sizeof(err)) && r.hits.count == 0);
    CHECK(search_text(&fx.p, "PEREGRINE FIXTURE", TEXT_ASCII, TEXT_ICASE, &o, &r, err, sizeof(err)) && r.hits.count == 1);
    CHECK(search_text(&fx.p, "peregrine wide", TEXT_UTF16, 0, &o, &r, err, sizeof(err)) && r.hits.count == 1);
    CHECK(r.hits.count && r.hits.data[0].kind == HIT_UTF16 && r.hits.data[0].len == 28);
    CHECK(search_text(&fx.p, "Peregrine", TEXT_BOTH, TEXT_ICASE, &o, &r, err, sizeof(err)) && r.hits.count >= 2);
    bool asc = false, wide = false;
    for (u32 i = 0; i < r.hits.count; ++i) {
        asc |= r.hits.data[i].kind == HIT_ASCII;
        wide |= r.hits.data[i].kind == HIT_UTF16;
        if (i) CHECK(r.hits.data[i - 1].rva <= r.hits.data[i].rva);
    }
    CHECK(asc && wide);

    // Scope: the string is in data, not code.
    o.scope = SCOPE_CODE;
    CHECK(search_text(&fx.p, "peregrine fixture string", TEXT_ASCII, 0, &o, &r, err, sizeof(err)) && r.hits.count == 0);
    o.scope = SCOPE_ALL;

    // Paging: a byte pattern with many hits, read 7 at a time, equals one big search.
    CHECK(pattern_compile(&bp, "CC CC", err, sizeof(err)));
    o.max_hits = 1000000;
    SearchResult all = {};
    search_bytes(&fx.p, &bp, &o, &all);
    CHECK(all.next == NONE && all.hits.count > 20);
    SearchOpts po;
    po.max_hits = 7;
    u32 got = 0, pages = 0;
    bool same = true;
    for (;;) {
        search_bytes(&fx.p, &bp, &po, &r);
        for (u32 i = 0; i < r.hits.count; ++i) same &= got + i < all.hits.count && all.hits.data[got + i].rva == r.hits.data[i].rva;
        got += r.hits.count;
        ++pages;
        if (r.next == NONE || pages > 100000) break;
        po.cursor = r.next;
    }
    CHECK(same && got == count_all(&all));
    search_result_free(&all);
    search_result_free(&r);
    search_fx_close(&fx);
}

namespace {
struct ReCase {
    const char* re;
    const char* text;
    int b, e;               // expected match, -1 = none
    u8 flags;
};
}  // namespace

TEST(test_search_regex, "search: regex engine") {
    static const ReCase cases[] = {
        { "abc", "xxabcxx", 2, 5 },
        { "a.c", "a\nc abc", 4, 7 },
        { "colou?r", "my color", 3, 8 },
        { "colou?r", "my colour", 3, 9 },
        { "ab*", "xabbbbc", 1, 6 },
        { "ab*?", "xabbbbc", 1, 2 },
        { "ab+", "xa ab", 3, 5 },
        { "a{3}", "aa aaaa", 3, 6 },
        { "a{2,3}", "aaaaa", 0, 3 },
        { "a{2,}", "a aaaaa", 2, 7 },
        { "(ab|cd)+e", "xxabcdabe", 2, 9 },
        { "x(?:y|z)*", "xyzzyq", 0, 5 },
        { "^abc", "abcabc", 0, 3 },
        { "^bc", "abc", -1, -1 },
        { "bc$", "abcbc", 3, 5 },
        { "[a-c]+", "zzbcaz", 2, 5 },
        { "[^a-c ]+", "abc def", 4, 7 },
        { "\\d+", "abc 12345 x", 4, 9 },
        { "\\w+@\\w+\\.com", "mail: a_b@host.com.", 6, 18 },
        { "\\bcat\\b", "concat cat", 7, 10 },
        { "\\x41\\x42", "zzAB", 2, 4 },
        { "HELLO", "say hello", 4, 9, RE_ICASE },
        { "[h-k]ELLO", "say hello", 4, 9, RE_ICASE },
        { "a|b|c", "zzzc", 3, 4 },
        { "(a|ab)(c|bcd)", "abcd", 0, 4 },
        { "a*", "bbb", 0, 0 },
        { "(a*)*b", "aaab", 0, 4 },
        { "\\.dll$", "kernel32.dll", 8, 12 },
        { "[\\]x]+", "a]x]b", 1, 4 },
        { "q", "", -1, -1 },
    };
    char err[128];
    RegexScratch s = {};
    for (u32 i = 0; i < ARRAY_COUNT(cases); ++i) {
        const ReCase& c = cases[i];
        Regex re;
        if (!regex_compile(&re, c.re, c.flags, err, sizeof(err))) {
            CHECKF(false, "/%s/ failed to compile: %s", c.re, err);
            continue;
        }
        u64 b = 0, e = 0;
        const bool m = regex_search(&re, &s, (const u8*)c.text, strlen(c.text), 0, &b, &e);
        if (c.b < 0) CHECKF(!m, "/%s/ on \"%s\" should not match (got %llu..%llu)", c.re, c.text, b, e);
        else CHECKF(m && (int)b == c.b && (int)e == c.e, "/%s/ on \"%s\": got %d %llu..%llu, want %d..%d", c.re, c.text, m, b, e, c.b, c.e);
        regex_free(&re);
    }
    static const char* const bad[] = { "(ab", "ab)", "[ab", "*a", "a{3,1}", "a{2000}", "\\", "\\q", "(?=a)", "^*" };
    for (u32 i = 0; i < ARRAY_COUNT(bad); ++i) {
        Regex re;
        CHECKF(!regex_compile(&re, bad[i], 0, err, sizeof(err)), "/%s/ should not compile", bad[i]);
    }
    // Pathological pattern stays linear: (a?){30}a{30} on 30 a's.
    Regex re;
    CHECK(regex_compile(&re, "(a?){30}a{30}", 0, err, sizeof(err)));
    char aa[31];
    memset(aa, 'a', 30);
    aa[30] = 0;
    CHECK(regex_find(&re, &s, aa, 30));
    regex_free(&re);
    regex_scratch_free(&s);
}

TEST(test_search_fixture_regex_strings, "search: regex + strings on fixture") {
    SearchFx fx;
    if (!search_fx_open(&fx, "basic_x64_o2.exe")) return;
    char err[128];
    Regex re;
    CHECK(regex_compile(&re, "peregrine (fixture|test) str[a-z]+", 0, err, sizeof(err)));
    SearchOpts o;
    SearchResult r = {};
    CHECK(search_regex(&fx.p, &re, &o, &r));
    CHECK(r.hits.count == 1 && r.hits.data[0].len == 24 && r.hits.data[0].kind == HIT_REGEX);
    regex_free(&re);

    CHECK(search_strings(&fx.a, "WIDE STRING", STRM_SUBSTR, TEXT_ICASE, &o, &r, err, sizeof(err)));
    CHECK(r.hits.count == 1 && r.hits.count && fx.a.strings[r.hits.data[0].aux].enc == STR_UTF16);
    CHECK(search_strings(&fx.a, "^peregrine .* string$", STRM_REGEX, 0, &o, &r, err, sizeof(err)));
    CHECK(r.hits.count == 2);
    CHECK(!search_strings(&fx.a, "(", STRM_REGEX, 0, &o, &r, err, sizeof(err)));
    search_result_free(&r);
    search_fx_close(&fx);
}

TEST(test_search_insn_pattern_unit, "search: instruction pattern matching") {
    InsnPattern p;
    char err[128];
    struct Case { const char* pat; const char* text; bool want; };
    static const Case cases[] = {
        { "mov ?, [rip+?]", "mov rax, qword ptr [rip+0x1234]", true },
        { "mov ?, [rip+?]", "mov rax, qword ptr [rbx+0x10]", false },
        { "mov ?, ?", "mov eax, dword ptr [rbx+rcx*4+0x10]", true },
        { "mov ?, dword ptr ?", "mov eax, dword ptr [rbx]", true },
        { "mov ?, qword ptr ?", "mov eax, dword ptr [rbx]", false },
        { "call *", "call 0x140001000", true },
        { "call *", "call qword ptr [rip+0x10]", true },
        { "call *", "jmp rax", false },
        { "j*", "jnz 0x140001000", false },
        { "j* *", "jnz 0x140001000", true },
        { "cmov? *", "cmovz eax, ecx", true },
        { "lea ?, [rsp+*]", "lea rcx, [rsp+0x20]", true },
        { "LEA RCX, *", "lea rcx, [rsp+0x20]", true },
        { "xor ?, ?", "xor eax, eax", true },
        { "mov ?, fs:?", "mov eax, dword ptr fs:[0x30]", true },
        { "mov ?, ?", "mov eax, dword ptr fs:[0x30]", true },
        { "[rax+rcx*?]", "[rax+rcx*8]", true },
        { "ret", "ret", true },
        { "ret", "ret 0x8", false },
        { "ret *", "ret 0x8", true },
    };
    for (u32 i = 0; i < ARRAY_COUNT(cases); ++i) {
        const Case& c = cases[i];
        CHECK(insn_pattern_compile(&p, c.pat, err, sizeof(err)));
        CHECKF(insn_pattern_match(&p, 0, c.text) == c.want, "'%s' vs '%s' should be %d", c.pat, c.text, c.want);
    }
    CHECK(insn_pattern_compile(&p, "push rbp; mov rbp, rsp", err, sizeof(err)) && p.seq_len == 2);
    CHECK(insn_pattern_match(&p, 1, "mov rbp, rsp") && !insn_pattern_match(&p, 0, "mov rbp, rsp"));
    CHECK(!insn_pattern_compile(&p, " ; ", err, sizeof(err)));
}

TEST(test_search_fixture_insns, "search: scalars + insn patterns + names on fixture") {
    SearchFx fx;
    if (!search_fx_open(&fx, "basic_x64_o2.exe")) return;
    const Analysis* a = &fx.a;
    char err[128], text[256];
    SearchOpts o;
    o.max_hits = 1000000;
    SearchResult r = {};

    // "call *" finds exactly the call instructions.
    u32 calls = 0;
    for (u32 i = 0; i < a->insn_count; ++i) {
        const u8 f = a->insns[i].flow;
        calls += f == FLOW_CALL || f == FLOW_CALL_IND || f == FLOW_CALL_NORET;
    }
    InsnPattern ip;
    CHECK(insn_pattern_compile(&ip, "call *", err, sizeof(err)));
    CHECK(search_insn_pattern(a, &ip, &o, &r));
    CHECKF(r.hits.count == calls, "call * found %u, analysis has %u calls", r.hits.count, calls);
    CHECK(insn_pattern_compile(&ip, "mov ?, [rip+?]", err, sizeof(err)));
    CHECK(search_insn_pattern(a, &ip, &o, &r) && r.hits.count > 10);
    const u32 any_size = r.hits.count;
    CHECK(insn_pattern_compile(&ip, "mov ?, qword ptr [rip+?]", err, sizeof(err)));
    CHECK(search_insn_pattern(a, &ip, &o, &r) && r.hits.count > 5 && r.hits.count < any_size);
    if (g_verbose && r.hits.count) {
        an_format_insn(a, r.hits.data[0].rva, text, sizeof(text));
        printf("  first qword rip load: %s\n", text);
    }
    CHECK(insn_pattern_compile(&ip, "sub rsp, ?; *", err, sizeof(err)));
    CHECK(search_insn_pattern(a, &ip, &o, &r) && r.hits.count > 10);
    for (u32 i = 0; i < r.hits.count && i < 50; ++i) CHECK(r.hits.data[i].len > 4);

    // Scalar: take an instruction with a hex immediate ("..., 0x1234") and search for its value.
    u32 checked = 0;
    for (u32 i = 0; i < a->insn_count && checked < 20; ++i) {
        an_format_insn(a, a->insns[i].rva, text, sizeof(text));
        if (strncmp(text, "cmp ", 4) && strncmp(text, "mov ", 4)) continue;
        const char* comma = strstr(text, ", 0x");
        if (!comma || strchr(comma, '[')) continue;
        const u64 v = strtoull(comma + 2, nullptr, 16);
        ScalarQuery q;
        q.lo = q.hi = v;
        q.what = SCALAR_IMM;
        SearchOpts so;
        so.from = a->insns[i].rva;
        so.to = a->insns[i].rva + 1;
        CHECK(search_scalar(a, &q, &so, &r));
        CHECKF(r.hits.count == 1, "scalar 0x%llx in '%s' not found", v, text);
        ++checked;
    }
    CHECK(checked > 3);
    // Range query over the whole program: -1 as a signed value (or eax, -1 / mov ecx, 0xFFFFFFFF ...).
    ScalarQuery q;
    q.lo = 0; q.hi = 0x10;
    CHECK(search_scalar(a, &q, &o, &r) && r.hits.count > 100);
    for (u32 i = 1; i < r.hits.count; ++i) CHECK(r.hits.data[i - 1].rva < r.hits.data[i].rva);
    // Addresses: the target of the first direct call.
    for (u32 i = 0; i < a->insn_count; ++i) {
        if (a->insns[i].flow != FLOW_CALL || a->insns[i].target == RVA_NONE) continue;
        q.lo = q.hi = fx.p.img.base + a->insns[i].target;
        q.what = SCALAR_ADDR;
        CHECK(search_scalar(a, &q, &o, &r) && r.hits.count >= 1);
        bool has = false;
        for (u32 k = 0; k < r.hits.count; ++k) has |= r.hits.data[k].rva == a->insns[i].rva;
        CHECK(has);
        break;
    }

    // Names: ranked, an import name exactly first.
    NameIndex x = {};
    names_build(&x, a);
    SearchOpts no;
    no.max_hits = 5;
    const char* imp = nullptr;
    for (u32 i = 0; i < fx.p.img.import_count && !imp; ++i) imp = fx.p.img.imports[i].name;
    CHECK(imp != nullptr);
    if (!imp) imp = "?";
    CHECK(search_names(&x, imp, &no, &r) && r.hits.count >= 1);
    CHECKF(r.hits.count && !strcmp(names_text(&x, r.hits.data[0].aux), imp), "name search for %s", imp);
    no.max_hits = 2;
    CHECK(search_names(&x, "_", &no, &r) && r.hits.count == 2 && r.next == 2);
    no.cursor = r.next;
    CHECK(search_names(&x, "_", &no, &r) && r.hits.count == 2 && r.next == 4);
    names_free(&x);
    search_result_free(&r);
    search_fx_close(&fx);
}

TEST(test_search_bench_ntdll, "search: ntdll benchmark") {
    Program p = {};
    char err[256];
    if (!program_open(&p, L"C:\\Windows\\System32\\ntdll.dll", err, sizeof(err))) {
        printf("  (ntdll.dll not available, skipped)\n");
        return;
    }
    BytePattern bp;
    CHECK(pattern_compile(&bp, "4C 8B D1 B8 ?? ?? 00 00 F6 04 25", err, sizeof(err)));   // syscall stubs
    SearchOpts o;
    o.max_hits = 100000;
    SearchResult r = {};
    f64 best[2] = { 1e9, 1e9 };
    u32 counts[2] = {};
    for (u32 mode = 0; mode < 2; ++mode) {
        search_force_scalar(mode == 1);
        for (u32 rep = 0; rep < 5; ++rep) {
            const f64 t0 = timer_now();
            search_bytes(&p, &bp, &o, &r);
            const f64 ms = (timer_now() - t0) * 1000.0;
            if (ms < best[mode]) best[mode] = ms;
        }
        counts[mode] = r.hits.count;
    }
    search_force_scalar(false);
    CHECK(counts[0] == counts[1] && counts[0] > 100);
    // Text (case-insensitive: partial masks on the anchors) and a rare pattern.
    f64 t0 = timer_now();
    search_text(&p, "ntdll", TEXT_BOTH, TEXT_ICASE, &o, &r, err, sizeof(err));
    const f64 text_ms = (timer_now() - t0) * 1000.0;
    printf("  ntdll %.1f MB: syscall stubs %u hits, %s %.2f ms, scalar %.2f ms; text 'ntdll' (both, icase) %u hits %.2f ms\n",
           p.img.mem_size / 1048576.0, counts[0], search_have_avx2() ? "AVX2" : "(no AVX2)", best[0], best[1], r.hits.count, text_ms);
    // Regex over the image bytes, then the instruction searches (need an analysis).
    Regex re;
    CHECK(regex_compile(&re, "Rtl[A-Z][a-z]+Heap", 0, err, sizeof(err)));
    t0 = timer_now();
    search_regex(&p, &re, &o, &r);
    const f64 re_ms = (timer_now() - t0) * 1000.0;
    const u32 re_hits = r.hits.count;
    regex_free(&re);
    Analysis a = {};
    if (analysis_run(&p, &a, nullptr)) {
        InsnPattern ip;
        CHECK(insn_pattern_compile(&ip, "mov ?, qword ptr [rip+?]", err, sizeof(err)));
        t0 = timer_now();
        search_insn_pattern(&a, &ip, &o, &r);
        const f64 ip_ms = (timer_now() - t0) * 1000.0;
        const u32 ip_hits = r.hits.count;
        ScalarQuery q;
        q.lo = q.hi = 0xC0000005;
        t0 = timer_now();
        search_scalar(&a, &q, &o, &r);
        const f64 sc_ms = (timer_now() - t0) * 1000.0;
        printf("  ntdll: regex %u hits %.1f ms; insn pattern %u hits %.0f ms; scalar 0xC0000005 %u hits %.0f ms\n", re_hits, re_ms,
               ip_hits, ip_ms, r.hits.count, sc_ms);
        CHECK(ip_hits > 100 && r.hits.count > 10);
        analysis_free(&a);
    }
    search_result_free(&r);
    program_close(&p);
}
