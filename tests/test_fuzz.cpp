// Mutation fuzzing: flip bytes / overwrite header fields / truncate the fixtures, then load + analyse. Every
// input byte is untrusted (CLAUDE.md), so this must never crash or hang. Crashes are caught with SEH, reported
// with the seed and saved next to the fixtures for reproduction.
#include "test.h"
#include "fmt/mf.h"
#include <windows.h>
#include <psapi.h>
#include <malloc.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char* const FUZZ_FILES[] = { "basic_x64_o2.exe", "basic_x86_o2.exe", "cpp_x64_o2.exe", "tls_seh_x86_o2.exe",
                                          "dll_x64_o2.dll" };

static u64 next_rand(u64* s) {      // xorshift64*
    *s ^= *s >> 12;
    *s ^= *s << 25;
    *s ^= *s >> 27;
    return *s * 0x2545F4914F6CDD1Dull;
}

static u8* read_file(const char* path, u64* size) {
    FILE* f = fopen(path, "rb");
    if (!f) return nullptr;
    _fseeki64(f, 0, SEEK_END);
    *size = (u64)_ftelli64(f);
    _fseeki64(f, 0, SEEK_SET);
    u8* d = (u8*)malloc(*size ? *size : 1);
    if (d && fread(d, 1, *size, f) != *size) { free(d); d = nullptr; }
    fclose(f);
    return d;
}

// ---- watchdog (hangs, commit peaks) ----

HdFuzzOptions g_hd_fuzz = { {}, 0, 120000, 4096, false };      // quick pass: only gross hangs / allocations

u64 hd_commit_now() {
    PROCESS_MEMORY_COUNTERS_EX pm = {};
    pm.cb = sizeof(pm);
    return K32GetProcessMemoryInfo(GetCurrentProcess(), (PROCESS_MEMORY_COUNTERS*)&pm, sizeof(pm)) ? pm.PrivateUsage : 0;
}

namespace {

struct HdWatch {
    volatile LONG active;
    volatile LONG64 start;          // GetTickCount64 at hd_watch_begin
    volatile LONG64 peak;           // highest commit seen during the input
    u64 base;                       // commit at hd_watch_begin
    char what[96];
    u32 iteration;
    const u8* data;
    u64 size;
};
HdWatch s_watch;
HANDLE s_watch_thread;

void sanitize_name(const char* in, char* out, u32 cap) {
    u32 o = 0;
    for (; *in && o + 1 < cap; ++in) {
        const char c = *in;
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-';
        out[o++] = ok ? c : '_';
    }
    out[o] = 0;
}

void save_input(const char* kind, const u8* d, u64 n, char* path, u32 cap) {
    char name[96];
    sanitize_name(s_watch.what, name, sizeof(name));
    snprintf(path, cap, "%s/fuzz_%s_%s_%u.bin", PG_FIXTURE_DIR, kind, name, s_watch.iteration);
    if (!d) { snprintf(path, cap, "(no input saved: %s)", s_watch.what); return; }
    if (FILE* f = fopen(path, "wb")) { fwrite(d, 1, (size_t)n, f); fclose(f); }
}

DWORD WINAPI watch_main(void*) {
    for (;;) {
        Sleep(5);
        if (!s_watch.active) continue;
        const u64 c = hd_commit_now();
        if ((LONG64)c > s_watch.peak) s_watch.peak = (LONG64)c;
        if (g_hd_fuzz.hang_ms && GetTickCount64() - (u64)s_watch.start > g_hd_fuzz.hang_ms && s_watch.active) {
            char path[1200];
            save_input("hang", s_watch.data, s_watch.size, path, sizeof(path));
            printf("  HANG %s iteration %u (> %u ms), saved %s\n", s_watch.what, s_watch.iteration, g_hd_fuzz.hang_ms, path);
            fflush(stdout);
            TerminateProcess(GetCurrentProcess(), 3);
        }
    }
}

}  // namespace

bool hd_limit_memory(u64 bytes) {
    // A job object caps this process's commit: on a shared machine a bomb that slips through fails its allocations
    // (reported as a crash / ALLOC) instead of paging everything else out.
    HANDLE job = CreateJobObjectW(nullptr, nullptr);
    if (!job) return false;
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION li = {};
    li.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_PROCESS_MEMORY;
    li.ProcessMemoryLimit = (SIZE_T)bytes;
    return SetInformationJobObject(job, JobObjectExtendedLimitInformation, &li, sizeof(li)) &&
           AssignProcessToJobObject(job, GetCurrentProcess());
}

void hd_watch_begin(const char* what, u32 iteration, const u8* data, u64 size) {
    if (!s_watch_thread) s_watch_thread = CreateThread(nullptr, 64 * 1024, watch_main, nullptr, 0, nullptr);
    strncpy_s(s_watch.what, what, _TRUNCATE);
    s_watch.iteration = iteration;
    s_watch.data = data;
    s_watch.size = size;
    s_watch.base = hd_commit_now();
    s_watch.peak = (LONG64)s_watch.base;
    s_watch.start = (LONG64)GetTickCount64();
    InterlockedExchange(&s_watch.active, 1);
}

u64 hd_watch_end() {
    InterlockedExchange(&s_watch.active, 0);
    const u64 c = hd_commit_now();
    const u64 peak = (u64)s_watch.peak > c ? (u64)s_watch.peak : c;
    return peak > s_watch.base ? peak - s_watch.base : 0;
}

// --only items: substrings (case-insensitive); an item starting with '-' excludes. Only exclusions: everything else.
static bool hd_selected(const char* name) {
    if (!g_hd_fuzz.only_count) return true;
    bool any_include = false, included = false;
    for (u32 i = 0; i < g_hd_fuzz.only_count; ++i) {
        const char* f = g_hd_fuzz.only[i];
        const bool exclude = f[0] == '-';
        if (exclude) ++f;
        else any_include = true;
        const u64 fl = strlen(f);
        bool hit = false;
        for (const char* p = name; *p && !hit; ++p) hit = !_strnicmp(p, f, fl);
        if (hit && exclude) return false;
        included |= hit;
    }
    return included || !any_include;
}

// Header-heavy mutations: most structure lives in the first pages, so bias writes there.
static u64 mutate(u8* d, u64 size, u64* rng) {
    const u32 mode = (u32)(next_rand(rng) % 4);
    if (mode == 0) {                                    // a few random bytes anywhere
        const u32 n = 1 + (u32)(next_rand(rng) % 16);
        for (u32 i = 0; i < n; ++i) d[next_rand(rng) % size] = (u8)next_rand(rng);
    } else if (mode == 1) {                             // random u32s in the headers / first page
        const u32 n = 1 + (u32)(next_rand(rng) % 4);
        const u64 lim = size < 4096 ? size : 4096;
        for (u32 i = 0; i + 4 <= lim && i < n; ++i) {
            const u32 v = (u32)next_rand(rng);
            memcpy(d + (next_rand(rng) % (lim - 3)), &v, 4);
        }
    } else if (mode == 2) {                             // interesting values in the headers
        static const u32 vals[] = { 0, 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 0xFFFF, 0x1000, 0x10000000 };
        const u64 lim = size < 1024 ? size : 1024;
        const u32 v = vals[next_rand(rng) % ARRAY_COUNT(vals)];
        if (lim >= 4) memcpy(d + (next_rand(rng) % (lim - 3)), &v, 4);
    } else {                                            // truncate
        return 1 + next_rand(rng) % size;
    }
    return size;
}

// The default body of a fuzz target: load, analyse, format, and run every manifest / metadata / resource provider.
void fuzz_default_run(const u8* d, u64 size) {
    Program p;
    char err[256];
    if (!program_open_buffer(&p, d, size, "fuzz", err, sizeof(err))) return;
    Analysis a;
    if (analysis_run(&p, &a, nullptr)) {
        char buf[256];
        for (u32 i = 0; i < a.insn_count; i += (a.insn_count > 4000 ? 97 : 1)) an_format_insn(&a, a.insns[i].rva, buf, sizeof(buf));
        for (u32 i = 0; i < a.string_count; i += 13) an_string_text(&a, i, buf, sizeof(buf));
        analysis_free(&a);
    }
    Arena scratch;
    if (arena_init(&scratch, 4 * GiB)) {
        MfSource src = { &p.img, p.payloads, p.payload_count, "fuzz", &scratch };
        MfDoc doc;
        mf_init(&doc, &scratch);
        mf_build_manifest(&src, &doc);
        mf_free(&doc);
        for (u32 t = 0; t < mf_tables_count(); ++t) {
            const MfTableProvider* tp = mf_tables_at(t);
            if (tp->applies && !tp->applies(&src)) continue;
            void* st = tp->open ? tp->open(&src) : nullptr;
            const MfDynTable* dyn = nullptr;
            const u32 ndyn = tp->dyn_tables ? tp->dyn_tables(&src, st, &dyn) : 0;
            for (u32 k = 0; k < tp->table_count + ndyn; ++k) {
                const MfTableDesc& td = k < tp->table_count ? tp->tables[k] : dyn[k - tp->table_count].desc;
                void* ts = k < tp->table_count ? st : dyn[k - tp->table_count].state;
                const u32 rows = td.rows(&src, ts);
                for (u32 r = 0; r < rows && r < 2000; ++r)
                    for (u32 c = 0; c < td.col_count; ++c) {
                        MfCell cell = {};
                        char cb[256];
                        td.cell(&src, ts, r, c, &cell, cb, sizeof(cb));
                    }
            }
        }
        MfResList rl = {};
        rl.arena = &scratch;
        for (u32 t = 0; t < mf_res_count(); ++t) {
            const MfResProvider* rp = mf_res_at(t);
            if (!rp->applies || rp->applies(&src)) rp->list(&src, &rl);
        }
        vec_free(&rl.items);
        arena_free(&scratch);
    }
    program_close(&p);
}

// Last exception caught by run_one: code and exe-relative address (symbolize with llvm-symbolizer, see the notes).
static u32 s_exc_code;
static u64 s_exc_rva;
static u64 s_exc_stack[8];          // callers (exe-relative, 0 = outside the exe)
static int exc_filter(EXCEPTION_POINTERS* e) {
    const u64 base = (u64)GetModuleHandleW(nullptr);
    s_exc_code = e->ExceptionRecord->ExceptionCode;
    s_exc_rva = (u64)e->ExceptionRecord->ExceptionAddress - base;
    CONTEXT ctx = *e->ContextRecord;
    memset(s_exc_stack, 0, sizeof(s_exc_stack));
    for (u32 i = 0; i < 8 && ctx.Rip && s_exc_code != EXCEPTION_STACK_OVERFLOW; ++i) {
        DWORD64 image = 0;
        PRUNTIME_FUNCTION fn = RtlLookupFunctionEntry(ctx.Rip, &image, nullptr);
        if (!fn) { ctx.Rip = *(const DWORD64*)ctx.Rsp; ctx.Rsp += 8; }
        else {
            void* hd = nullptr;
            DWORD64 est = 0;
            RtlVirtualUnwind(UNW_FLAG_NHANDLER, image, ctx.Rip, fn, &ctx, &hd, &est, nullptr);
        }
        s_exc_stack[i] = ctx.Rip >= base ? ctx.Rip - base : 0;
    }
    return EXCEPTION_EXECUTE_HANDLER;
}

// Separate function: __try can't share a frame with C++ objects that need unwinding.
static bool run_one(const u8* d, u64 size, u32* funcs, void (*fn)(const u8*, u64) = nullptr) {
    __try {
        if (fn) {
            fn(d, size);
            return true;
        }
        Program p;
        char err[256];
        if (program_open_buffer(&p, d, size, "fuzz", err, sizeof(err))) {
            Analysis a;
            if (analysis_run(&p, &a, nullptr)) {
                *funcs += a.func_count;
                char buf[256];
                for (u32 i = 0; i < a.insn_count; i += 97) an_format_insn(&a, a.insns[i].rva, buf, sizeof(buf));
                for (u32 i = 0; i < a.string_count; i += 13) an_string_text(&a, i, buf, sizeof(buf));
                analysis_free(&a);
            }
            program_close(&p);
        }
        return true;
    } __except (exc_filter(GetExceptionInformation())) {
        if (GetExceptionCode() == EXCEPTION_STACK_OVERFLOW) _resetstkoflw();
        return false;
    }
}

// One mutated input under the watchdog: false on a crash or an allocation peak over the limit (both saved).
struct HdTargetStats {
    f64 ms;
    f64 slowest_ms;
    u32 slowest_it;
    u64 peak;
    u32 peak_it;
};
static bool run_watched(const char* what, u32 it, const u8* d, u64 len, u32* funcs, void (*fn)(const u8*, u64),
                        HdTargetStats* st, const char* crash_path) {
    LARGE_INTEGER f, t0, t1;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&t0);
    if (g_hd_fuzz.keep_current) {
        // Failures SEH can't catch (/GS cookie, __fastfail) end the process: the input is on disk beforehand.
        char path[1200];
        snprintf(path, sizeof(path), "%s/fuzz_current.bin", PG_FIXTURE_DIR);
        if (FILE* o = fopen(path, "wb")) { fwrite(d, 1, (size_t)len, o); fclose(o); }
    }
    hd_watch_begin(what, it, d, len);
    const bool ok = run_one(d, len, funcs, fn);
    const u64 peak = hd_watch_end();
    QueryPerformanceCounter(&t1);
    const f64 ms = (f64)(t1.QuadPart - t0.QuadPart) * 1000.0 / (f64)f.QuadPart;
    st->ms += ms;
    if (ms > st->slowest_ms) {
        st->slowest_ms = ms;
        st->slowest_it = it;
        if (ms > 250 && g_hd_fuzz.stats) {      // time amplification: keep the slowest input of each target
            char path[1200];
            const u32 keep = s_watch.iteration;
            s_watch.iteration = 0;
            save_input("slow", d, len, path, sizeof(path));
            s_watch.iteration = keep;
        }
    }
    if (peak > st->peak) { st->peak = peak; st->peak_it = it; }
    if (!ok) {
        if (FILE* o = fopen(crash_path, "wb")) { fwrite(d, 1, (size_t)len, o); fclose(o); }
        return false;
    }
    if (g_hd_fuzz.alloc_mib && peak > (u64)g_hd_fuzz.alloc_mib * MiB) {
        char path[1200];
        save_input("alloc", d, len, path, sizeof(path));
        printf("  ALLOC %s iteration %u: commit peak +%llu MiB, saved %s\n", what, it, (unsigned long long)(peak / MiB), path);
        return false;
    }
    return true;
}

static void print_stats(const char* what, u32 iterations, const HdTargetStats* st) {
    if (!g_hd_fuzz.stats) return;
    printf("  %-48s %6u inputs %9.0f ms, slowest %7.1f ms (#%u), commit peak +%llu MiB (#%u)\n", what, iterations, st->ms,
           st->slowest_ms, st->slowest_it, (unsigned long long)(st->peak / MiB), st->peak_it);
    fflush(stdout);
}

static FuzzTarget* s_fuzz_first;
static FuzzTarget* s_fuzz_last;
void fuzz_register(FuzzTarget* t) {
    if (s_fuzz_last) s_fuzz_last->next = t;
    else s_fuzz_first = t;
    s_fuzz_last = t;
}
FuzzTarget* fuzz_targets() { return s_fuzz_first; }

// Registered targets (format parsers): mutated copies of each seed.
static u32 run_targets(u32 iterations, u64 seed) {
    u32 crashes = 0, dummy = 0;
    u32 ti = 0;
    for (FuzzTarget* t = s_fuzz_first; t; t = t->next, ++ti) {
        if (!hd_selected(t->name) || (t->long_only && !g_hd_fuzz.stats)) continue;
        u64 size = 0;
        u8* orig = t->seed ? t->seed(&size) : nullptr;
        if (!orig || !size) { printf("  fuzz target %s: no seed\n", t->name); free(orig); continue; }
        u8* buf = (u8*)malloc(size);
        u64 rng = seed * 0x9E3779B97F4A7C15ull + 1000 + ti;
        HdTargetStats st = {};
        for (u32 it = 0; it < iterations && buf; ++it) {
            memcpy(buf, orig, size);
            const u64 rng_before = rng;
            const u64 len = mutate(buf, size, &rng);
            char out[1100];
            snprintf(out, sizeof(out), "%s/fuzz_crash_target_%u_%u.bin", PG_FIXTURE_DIR, ti, it);
            if (!run_watched(t->name, it, buf, len, &dummy, t->run ? t->run : fuzz_default_run, &st, out)) {
                ++crashes;
                printf("  FAIL target %s iteration %u (rng state %llu), input in %s or fuzz_alloc_*\n", t->name, it,
                       (unsigned long long)rng_before, out);
                fflush(stdout);
            }
        }
        print_stats(t->name, iterations, &st);
        free(buf);
        free(orig);
    }
    return crashes;
}

u32 run_fuzz(u32 iterations, u64 seed) {
    u32 crashes = 0, funcs = 0;
    printf("fuzz: %u iterations per file, seed %llu\n", iterations, (unsigned long long)seed);
    for (u32 fi = 0; fi < ARRAY_COUNT(FUZZ_FILES); ++fi) {
        if (!hd_selected(FUZZ_FILES[fi])) continue;
        char path[1024];
        snprintf(path, sizeof(path), "%s/%s", PG_FIXTURE_DIR, FUZZ_FILES[fi]);
        u64 size = 0;
        u8* orig = read_file(path, &size);
        if (!orig) { printf("  can't read %s\n", path); ++crashes; continue; }
        u8* buf = (u8*)malloc(size);
        u64 rng = seed * 0x9E3779B97F4A7C15ull + fi + 1;
        HdTargetStats st = {};
        for (u32 it = 0; it < iterations; ++it) {
            memcpy(buf, orig, size);
            const u64 rng_before = rng;
            const u64 len = mutate(buf, size, &rng);
            char out[1100];
            snprintf(out, sizeof(out), "%s/fuzz_crash_%s_%u.bin", PG_FIXTURE_DIR, FUZZ_FILES[fi], it);
            if (!run_watched(FUZZ_FILES[fi], it, buf, len, &funcs, nullptr, &st, out)) {
                ++crashes;
                printf("  FAIL %s iteration %u (rng state %llu), input in %s or fuzz_alloc_*\n", FUZZ_FILES[fi], it,
                       (unsigned long long)rng_before, out);
                fflush(stdout);
            }
        }
        print_stats(FUZZ_FILES[fi], iterations, &st);
        free(buf);
        free(orig);
    }
    crashes += run_targets(iterations, seed);
    printf("fuzz: %u crashes (%u functions analysed in total)\n", crashes, funcs);
    return crashes;
}

u32 fuzz_replay(const char* target, const char* file) {
    u64 size = 0;
    u8* d = read_file(file, &size);
    if (!d) { printf("can't read %s\n", file); return 1; }
    void (*fn)(const u8*, u64) = nullptr;
    const char* name = "loader + analysis (fixture files)";
    g_hd_fuzz.only[0] = target;
    g_hd_fuzz.only_count = 1;
    for (FuzzTarget* t = s_fuzz_first; t && !fn; t = t->next)
        if (hd_selected(t->name)) { fn = t->run ? t->run : fuzz_default_run; name = t->name; }
    u32 funcs = 0;
    HdTargetStats st = {};
    char crash[1100];
    snprintf(crash, sizeof(crash), "%s/fuzz_replay_crash.bin", PG_FIXTURE_DIR);
    const bool ok = run_watched(name, 0, d, size, &funcs, fn, &st, crash);
    if (!ok) {
        printf("exception %08X at exe+0x%llX, called from", s_exc_code, (unsigned long long)s_exc_rva);
        for (u64 r : s_exc_stack) if (r) printf(" 0x%llX", (unsigned long long)r);
        printf("\n");
    }
    printf("replay %s on %s: %s, %.1f ms, commit peak +%llu MiB\n", name, file, ok ? "ok" : "FAILED", st.ms,
           (unsigned long long)(st.peak / MiB));
    free(d);
    return ok ? 0 : 1;
}

void fuzz_list() {
    for (FuzzTarget* t = s_fuzz_first; t; t = t->next) printf("%s\n", t->name);
}

void test_fuzz_quick() {
    const u32 crashes = run_fuzz(60, 20261201);
    CHECKF(crashes == 0, "%u fuzz crashes", crashes);
}
