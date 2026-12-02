// peregrine-tests: unit checks, fixture accuracy against the linker maps, and loader / analysis fuzzing.
//   peregrine-tests                 run all tests (with a short fuzz pass)
//   peregrine-tests -v              also list every missed / extra function
//   peregrine-tests --fuzz N [S]    only fuzz: N mutations per fixture, seed S
//   peregrine-tests --emu-diff N [S] only the emulator differential test: N random states per form, seed S
//   peregrine-tests --emu-fuzz N [S] generated operand / prefix / addressing forms vs the host (N forms, seed S)
//   peregrine-tests --emu-coverage [dir]  mnemonics the system DLLs use that the emulator lacks
//   peregrine-tests <substr>...     only run tests whose name contains one of the substrings
#include "test.h"
#include "emu_diff.h"
#include "core/arena.h"
#include "core/sort.h"
#include "core/vec.h"
#include <windows.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

u32 g_checks, g_failures;
bool g_verbose;

void check_failed(const char* file, int line, const char* fmt, ...) {
    ++g_failures;
    const char* slash = strrchr(file, '\\');
    printf("  FAIL %s:%d: ", slash ? slash + 1 : file, line);
    va_list ap;
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    printf("\n");
}

static void test_radix_sort() {
    u32 a[1000], tmp[1000];
    u32 x = 12345;
    for (u32 i = 0; i < 1000; ++i) { x ^= x << 13; x ^= x >> 17; x ^= x << 5; a[i] = x; }
    radix_sort_u32(a, tmp, 1000);
    bool sorted = true;
    for (u32 i = 1; i < 1000; ++i) sorted &= a[i - 1] <= a[i];
    CHECK(sorted);

    struct Pair { u64 key; u32 order; };
    Pair p[300], pt[300];
    for (u32 i = 0; i < 300; ++i) p[i] = { (u64)(i % 7) << 40, i };
    radix_sort(p, pt, 300, [](const Pair& q) { return q.key; });
    bool stable = true;
    for (u32 i = 1; i < 300; ++i) stable &= p[i - 1].key < p[i].key || (p[i - 1].key == p[i].key && p[i - 1].order < p[i].order);
    CHECK(stable);
}

static void test_arena_vec() {
    Arena a;
    CHECK(arena_init(&a, 1 * GiB));
    u8* p = (u8*)arena_push(&a, 100, 64);
    CHECK(p && ((uintptr_t)p & 63) == 0);
    memset(p, 0xAB, 100);
    arena_reset(&a);
    u8* q = (u8*)arena_push(&a, 100, 64);
    CHECK(q == p && q[0] == 0 && q[99] == 0);       // reused memory comes back zeroed
    CHECK(arena_push(&a, 2 * GiB) == nullptr);
    arena_free(&a);

    Vec<u32> v = {};
    for (u32 i = 0; i < 1000; ++i) vec_push(&v, 999 - i / 2);
    u32* tmp = (u32*)malloc(1000 * sizeof(u32));
    radix_sort_u32(v.data, tmp, v.count);
    free(tmp);
    vec_unique(&v);
    CHECK(v.count == 500 && v.data[0] == 500 && v.data[499] == 999);
    vec_free(&v);
}

static void test_loader_rejects() {
    Program p;
    char err[256];
    const u8 junk[64] = { 'M', 'Z' };
    CHECK(!program_open_buffer(&p, junk, sizeof(junk), "junk", err, sizeof(err)));
    CHECK(!program_open_buffer(&p, junk, 0, "empty", err, sizeof(err)));
}

static TestReg* s_reg_first;
static TestReg* s_reg_last;

void test_register(TestReg* r) {
    if (s_reg_last) s_reg_last->next = r;
    else s_reg_first = r;
    s_reg_last = r;
}

const char* fixture_path(const char* file, char* buf, u32 cap) {
    snprintf(buf, cap, "%s/%s", PG_FIXTURE_DIR, file);
    return buf;
}

static const TestDesc s_tests[] = {
    { "radix sort", test_radix_sort },
    { "arena + vec", test_arena_vec },
    { "loader rejects junk", test_loader_rejects },
    { "fixtures", test_fixtures },
    { "fuzz (quick)", test_fuzz_quick },
};

int main(int argc, char** argv) {
    SetConsoleOutputCP(CP_UTF8);
    x86_init();
    for (int i = 1; i < argc; ++i) {
        if (!strcmp(argv[i], "-v")) g_verbose = true;
        if (!strcmp(argv[i], "--emu-diff") && i + 1 < argc) {      // differential emulator test, N per form
            const u32 n = (u32)strtoul(argv[i + 1], nullptr, 10);
            const u64 seed = i + 2 < argc ? strtoull(argv[i + 2], nullptr, 10) : GetTickCount64();
            return run_emu_diff(n, seed) ? 1 : 0;
        }
        if (!strcmp(argv[i], "--emu-fuzz") && i + 1 < argc) {      // generated forms (tests/test_emu_verify.cpp)
            const u32 n = (u32)strtoul(argv[i + 1], nullptr, 10);
            const u64 seed = i + 2 < argc ? strtoull(argv[i + 2], nullptr, 10) : GetTickCount64();
            return run_emu_fuzz(n, seed) ? 1 : 0;
        }
        if (!strcmp(argv[i], "--emu-coverage")) return run_emu_coverage(i + 1 < argc ? argv[i + 1] : nullptr) ? 1 : 0;
        if (!strcmp(argv[i], "--fuzz") && i + 1 < argc) {
            const u32 n = (u32)strtoul(argv[i + 1], nullptr, 10);
            const u64 seed = i + 2 < argc ? strtoull(argv[i + 2], nullptr, 10) : GetTickCount64();
            const u32 crashes = run_fuzz(n, seed);
            return crashes ? 1 : 0;
        }
    }
    const char* filters[32];
    u32 filter_count = 0;
    for (int i = 1; i < argc; ++i)
        if (argv[i][0] != '-' && filter_count < ARRAY_COUNT(filters)) filters[filter_count++] = argv[i];
    auto selected = [&](const char* name) {
        if (!filter_count) return true;
        for (u32 f = 0; f < filter_count; ++f)
            if (strstr(name, filters[f])) return true;
        return false;
    };
    auto run = [&](const char* name, void (*fn)()) {
        if (!selected(name)) return;
        const u32 before = g_failures;
        printf("[%s]\n", name);
        fn();
        if (g_failures == before) printf("  ok\n");
    };
    for (u32 i = 0; i < ARRAY_COUNT(s_tests); ++i) run(s_tests[i].name, s_tests[i].fn);
    for (TestReg* r = s_reg_first; r; r = r->next) run(r->name, r->fn);
    printf("\n%u checks, %u failed\n", g_checks, g_failures);
    return g_failures ? 1 : 0;
}
