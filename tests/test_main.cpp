// peregrine-tests: unit checks, fixture accuracy against the linker maps, and loader / analysis fuzzing.
//   peregrine-tests                 run all tests (with a short fuzz pass)
//   peregrine-tests -j N            N test processes at a time (default: half the processors, at most 8); -j 1 runs
//                                   everything in this process, as do -v without -j, one selected test and a debugger
//   peregrine-tests -v              also list every missed / extra function
//   peregrine-tests --fuzz N [S] [--only a,-b] [--hang-ms T] [--alloc-mib M] [--mem-mib L] [--keep-current]
//                                   only fuzz: N mutations per fixture / target, seed S (docs/DESIGN.md §11)
//   peregrine-tests --fuzz-list     fuzz target names
//   peregrine-tests --fuzz-replay <target> <file>   one saved input through a target's body
//   peregrine-tests --corpus [dir] [--only S] [--tsv file] [--mem-mib L]
//                                   load + analyse every file of %PEREGRINE_CORPUS% (or dir), one line per file
//   peregrine-tests --fuzz N [S]    only fuzz: N mutations per fixture, seed S
//   peregrine-tests --emu-diff N [S] [F] only the emulator differential test: N random states per form, seed S, forms
//                                    whose text or registering file contains F
//   peregrine-tests --emu-fuzz N [S] generated operand / prefix / addressing forms vs the host (N forms, seed S)
//   peregrine-tests --emu-coverage [dir]  mnemonics the system DLLs use that the emulator lacks
//   peregrine-tests --emu-lockstep <exe|fixture> [args...] [--count N] [--ms N] [--from initbp|entry|<hexva>] [--free]
//                   [--host-cpuid] [--reports N]   a real process stepped natively and in the emulator side by side
//   peregrine-tests <substr>...     only run tests whose name contains one of the substrings
#include "test.h"
#include "emu_diff.h"
#include "emu_lockstep.h"
#include "zc/arena.h"
#include "core/pg_runtime.h"
#include "zc/sort.h"
#include "zc/vec.h"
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

const char* corpus_path(const char* rel, char* buf, u32 cap) {
    char root[1024];
    const DWORD n = GetEnvironmentVariableA("PEREGRINE_CORPUS", root, sizeof(root));
    if (!n || n >= sizeof(root)) return nullptr;
    snprintf(buf, cap, "%s/%s", root, rel);
    return GetFileAttributesA(buf) != INVALID_FILE_ATTRIBUTES ? buf : nullptr;
}

f64 thread_cpu_ms() {
    FILETIME created, exited, kernel, user;
    if (!GetThreadTimes(GetCurrentThread(), &created, &exited, &kernel, &user)) return 0.0;
    const u64 k = ((u64)kernel.dwHighDateTime << 32) | kernel.dwLowDateTime;
    const u64 u = ((u64)user.dwHighDateTime << 32) | user.dwLowDateTime;
    return (f64)(k + u) / 10000.0;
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
    for (int i = 1; i < argc; ++i) {
        if (!strcmp(argv[i], "--crash-self-test") && i + 2 < argc)
            return run_crash_self_test(argv[i + 1], argv[i + 2]);
    }
#ifdef PG_CRASH_REPORT
    pg_crash_init("peregrine-tests", false, nullptr, L"test-main");
#endif
    x86_init();
    for (int i = 1; i < argc; ++i) {
        if (!strcmp(argv[i], "-v")) g_verbose = true;
        if (!strcmp(argv[i], "--fuzz-replay") && i + 2 < argc) {
            g_hd_fuzz.stats = true;
            return (int)fuzz_replay(argv[i + 1], argv[i + 2]);
        }
        if (!strcmp(argv[i], "--fuzz-list")) {
            fuzz_list();
            return 0;
        }
        if (!strcmp(argv[i], "--emu-diff") && i + 1 < argc) {      // differential emulator test, N per form
            const u32 n = (u32)strtoul(argv[i + 1], nullptr, 10);
            u64 seed = GetTickCount64();
            const char* filter = nullptr;
            for (int j = i + 2; j < argc; ++j) {                   // [seed] [filter]: a number is the seed
                if (argv[j][0] >= '0' && argv[j][0] <= '9') seed = strtoull(argv[j], nullptr, 10);
                else if (argv[j][0] != '-') filter = argv[j];
            }
            return run_emu_diff(n, seed, filter) ? 1 : 0;
        }
        if (!strcmp(argv[i], "--emu-fuzz") && i + 1 < argc) {      // generated forms (tests/test_emu_verify.cpp)
            const u32 n = (u32)strtoul(argv[i + 1], nullptr, 10);
            const u64 seed = i + 2 < argc ? strtoull(argv[i + 2], nullptr, 10) : GetTickCount64();
            return run_emu_fuzz(n, seed) ? 1 : 0;
        }
        if (!strcmp(argv[i], "--emu-lockstep")) return run_emu_lockstep(argc - i - 1, argv + i + 1);
        if (!strcmp(argv[i], "--emu-coverage")) return run_emu_coverage(i + 1 < argc ? argv[i + 1] : nullptr) ? 1 : 0;
        if (!strcmp(argv[i], "--fuzz") && i + 1 < argc) {
            const u32 n = (u32)strtoul(argv[i + 1], nullptr, 10);
            u64 seed = GetTickCount64();
            int k = i + 2;
            if (k < argc && argv[k][0] >= '0' && argv[k][0] <= '9') seed = strtoull(argv[k++], nullptr, 10);
            g_hd_fuzz.stats = true;
            g_hd_fuzz.hang_ms = 30000;
            g_hd_fuzz.alloc_mib = 1024;
            u32 mem_mib = 6144;
            for (; k < argc; ++k) {
                if (!strcmp(argv[k], "--only") && k + 1 < argc) {
                    // Comma-separated substrings; the argv string is ours to split.
                    for (char* s = argv[++k]; s && *s && g_hd_fuzz.only_count < ARRAY_COUNT(g_hd_fuzz.only);) {
                        g_hd_fuzz.only[g_hd_fuzz.only_count++] = s;
                        char* c = strchr(s, ',');
                        if (c) *c++ = 0;
                        s = c;
                    }
                } else if (!strcmp(argv[k], "--hang-ms") && k + 1 < argc) {
                    g_hd_fuzz.hang_ms = (u32)strtoul(argv[++k], nullptr, 10);
                } else if (!strcmp(argv[k], "--alloc-mib") && k + 1 < argc) {
                    g_hd_fuzz.alloc_mib = (u32)strtoul(argv[++k], nullptr, 10);
                } else if (!strcmp(argv[k], "--keep-current")) {
                    g_hd_fuzz.keep_current = true;
                } else if (!strcmp(argv[k], "--mem-mib") && k + 1 < argc) {
                    mem_mib = (u32)strtoul(argv[++k], nullptr, 10);
                }
            }
            if (mem_mib && !hd_limit_memory((u64)mem_mib * MiB)) printf("fuzz: can't set the %u MiB commit limit\n", mem_mib);
            const u32 crashes = run_fuzz(n, seed);
            return crashes ? 1 : 0;
        }
        if (!strcmp(argv[i], "--corpus")) {
            const char* dir = nullptr;
            const char* only = nullptr;
            const char* tsv = nullptr;
            u32 mem_mib = 12288;
            for (int k = i + 1; k < argc; ++k) {
                if (!strcmp(argv[k], "--only") && k + 1 < argc) only = argv[++k];
                else if (!strcmp(argv[k], "--tsv") && k + 1 < argc) tsv = argv[++k];
                else if (!strcmp(argv[k], "--hang-ms") && k + 1 < argc) g_hd_fuzz.hang_ms = (u32)strtoul(argv[++k], nullptr, 10);
                else if (!strcmp(argv[k], "--mem-mib") && k + 1 < argc) mem_mib = (u32)strtoul(argv[++k], nullptr, 10);
                else if (argv[k][0] != '-') dir = argv[k];
            }
            if (mem_mib && !hd_limit_memory((u64)mem_mib * MiB)) printf("corpus: can't set the %u MiB commit limit\n", mem_mib);
            return run_corpus(dir, only, tsv) ? 1 : 0;
        }
    }
    const char* filters[32];
    u32 filter_count = 0;
    u32 jobs = g_verbose || IsDebuggerPresent() ? 1 : par_default_jobs();      // -v prints timings: keep them undisturbed
    u32 only = ~0u;                                                            // --run-test: child of a parallel run
    for (int i = 1; i < argc; ++i) {
        if (!strcmp(argv[i], "--run-test") && i + 1 < argc) {
            only = (u32)strtoul(argv[++i], nullptr, 10);
        } else if (!strncmp(argv[i], "-j", 2)) {
            const char* n = argv[i][2] ? argv[i] + 2 : i + 1 < argc ? argv[++i] : "";
            jobs = (u32)strtoul(n, nullptr, 10);
            if (!jobs || jobs > 64) {
                printf("-j needs a number from 1 to 64\n");
                return 2;
            }
        } else if (argv[i][0] != '-' && filter_count < ARRAY_COUNT(filters)) {
            filters[filter_count++] = argv[i];
        }
    }
    auto selected = [&](const char* name) {
        if (!filter_count) return true;
        for (u32 f = 0; f < filter_count; ++f)
            if (strstr(name, filters[f])) return true;
        return false;
    };
    auto run = [&](const TestDesc& t) {
        const u32 before = g_failures;
        printf("[%s]\n", t.name);
        t.fn();
        if (g_failures == before) printf("  ok\n");
    };
    Vec<TestDesc> all = {};
    for (u32 i = 0; i < ARRAY_COUNT(s_tests); ++i) vec_push(&all, s_tests[i]);
    for (TestReg* r = s_reg_first; r; r = r->next) vec_push(&all, TestDesc{ r->name, r->fn });
    if (only != ~0u) {
        if (only >= all.count) return 2;
        setvbuf(stdout, nullptr, _IONBF, 0);        // a crash must not lose the output before it
        run(all.data[only]);
        par_child_result();
        return g_failures ? 1 : 0;
    }
    Vec<u32> picked = {};
    Vec<const char*> names = {};
    for (u32 i = 0; i < all.count; ++i) {
        if (!selected(all.data[i].name)) continue;
        vec_push(&picked, i);
        vec_push(&names, all.data[i].name);
    }
    if (jobs > 1 && picked.count > 1) {
        par_run(names.data, picked.data, picked.count, jobs);
    } else {
        for (u32 i = 0; i < picked.count; ++i) run(all.data[picked.data[i]]);
    }
    printf("\n%u checks, %u failed\n", g_checks, g_failures);
    return g_failures ? 1 : 0;
}
