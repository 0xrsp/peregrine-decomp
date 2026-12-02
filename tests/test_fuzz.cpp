// Mutation fuzzing: flip bytes / overwrite header fields / truncate the fixtures, then load + analyse. Every
// input byte is untrusted (CLAUDE.md), so this must never crash or hang. Crashes are caught with SEH, reported
// with the seed and saved next to the fixtures for reproduction.
#include "test.h"
#include "fmt/mf.h"
#include <windows.h>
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
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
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
        u64 size = 0;
        u8* orig = t->seed ? t->seed(&size) : nullptr;
        if (!orig || !size) { printf("  fuzz target %s: no seed\n", t->name); free(orig); continue; }
        u8* buf = (u8*)malloc(size);
        u64 rng = seed * 0x9E3779B97F4A7C15ull + 1000 + ti;
        for (u32 it = 0; it < iterations && buf; ++it) {
            memcpy(buf, orig, size);
            const u64 rng_before = rng;
            const u64 len = mutate(buf, size, &rng);
            if (!run_one(buf, len, &dummy, t->run ? t->run : fuzz_default_run)) {
                ++crashes;
                char out[1100];
                snprintf(out, sizeof(out), "%s/fuzz_crash_target_%u_%u.bin", PG_FIXTURE_DIR, ti, it);
                if (FILE* f = fopen(out, "wb")) { fwrite(buf, 1, len, f); fclose(f); }
                printf("  CRASH target %s iteration %u (rng state %llu), saved %s\n", t->name, it, (unsigned long long)rng_before, out);
            }
        }
        free(buf);
        free(orig);
    }
    return crashes;
}

u32 run_fuzz(u32 iterations, u64 seed) {
    u32 crashes = 0, funcs = 0;
    printf("fuzz: %u iterations per file, seed %llu\n", iterations, (unsigned long long)seed);
    for (u32 fi = 0; fi < ARRAY_COUNT(FUZZ_FILES); ++fi) {
        char path[1024];
        snprintf(path, sizeof(path), "%s/%s", PG_FIXTURE_DIR, FUZZ_FILES[fi]);
        u64 size = 0;
        u8* orig = read_file(path, &size);
        if (!orig) { printf("  can't read %s\n", path); ++crashes; continue; }
        u8* buf = (u8*)malloc(size);
        u64 rng = seed * 0x9E3779B97F4A7C15ull + fi + 1;
        for (u32 it = 0; it < iterations; ++it) {
            memcpy(buf, orig, size);
            const u64 rng_before = rng;
            const u64 len = mutate(buf, size, &rng);
            if (!run_one(buf, len, &funcs)) {
                ++crashes;
                char out[1100];
                snprintf(out, sizeof(out), "%s/fuzz_crash_%s_%u.bin", PG_FIXTURE_DIR, FUZZ_FILES[fi], it);
                if (FILE* f = fopen(out, "wb")) { fwrite(buf, 1, len, f); fclose(f); }
                printf("  CRASH %s iteration %u (rng state %llu), saved %s\n", FUZZ_FILES[fi], it,
                       (unsigned long long)rng_before, out);
            }
        }
        free(buf);
        free(orig);
    }
    crashes += run_targets(iterations, seed);
    printf("fuzz: %u crashes (%u functions analysed in total)\n", crashes, funcs);
    return crashes;
}

void test_fuzz_quick() {
    const u32 crashes = run_fuzz(60, 20261201);
    CHECKF(crashes == 0, "%u fuzz crashes", crashes);
}
