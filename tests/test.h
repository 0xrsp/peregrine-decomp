#pragma once
// Minimal test harness: a static table of test functions and CHECK macros that count and report failures.
#include "analysis/analysis.h"

struct TestDesc {
    const char* name;
    void (*fn)();
};

extern u32 g_checks, g_failures;
extern bool g_verbose;

void check_failed(const char* file, int line, const char* fmt, ...);

#define CHECK(cond)                                                     \
    do {                                                                \
        ++g_checks;                                                     \
        if (!(cond)) check_failed(__FILE__, __LINE__, "%s", #cond);     \
    } while (0)

#define CHECKF(cond, ...)                                               \
    do {                                                                \
        ++g_checks;                                                     \
        if (!(cond)) check_failed(__FILE__, __LINE__, __VA_ARGS__);     \
    } while (0)

// Self-registering tests: `TEST(test_pdb_publics, "pdb publics") { CHECK(...); }` anywhere in tests/*.cpp. They run
// after the built-in table, in registration order (per file, in declaration order). New test files need no other edit.
struct TestReg {
    const char* name;
    void (*fn)();
    TestReg* next;
};
void test_register(TestReg* r);
struct TestAutoReg {
    TestAutoReg(TestReg* r) { test_register(r); }
};
#define TEST(fn_name, label)                                            \
    static void fn_name();                                              \
    static TestReg fn_name##_reg = { label, fn_name, nullptr };         \
    static TestAutoReg fn_name##_auto(&fn_name##_reg);                  \
    static void fn_name()

// Fixture directory (built by CMake) and a helper to build paths inside it.
const char* fixture_path(const char* file, char* buf, u32 cap);
// Large generated fixtures live in the uncommitted corpus (%PEREGRINE_CORPUS%, e.g. K:\...\.corpus): the path of
// `rel` inside it, or null when the variable isn't set or the file is missing (tests then skip with a printed note).
const char* corpus_path(const char* rel, char* buf, u32 cap);
// CPU time of the calling thread (user + kernel, ms; clock-tick resolution, ~16 ms). For time budgets on bounded
// work: unlike timer_now() it doesn't grow while the tests running beside it take the processor.
f64 thread_cpu_ms();

// Mutation-fuzz targets (one per parser, docs/MANAGED.md §5): `seed` returns a malloc'd valid input; `run` parses a
// mutated copy (null = the default: program_open_buffer + analysis + formatting every instruction + manifest /
// metadata / resources). `peregrine-tests --fuzz N` and the quick fuzz pass run every registered target.
//     static u8* my_seed(u64* size) { ... }
//     FUZZ_TARGET(fuzz_dex, "dex", my_seed, nullptr);
struct FuzzTarget {
    const char* name;
    u8* (*seed)(u64* size);
    void (*run)(const u8* data, u64 size);
    FuzzTarget* next;
    bool long_only;         // large seeds: only in `--fuzz N` runs, not in the quick pass (FUZZ_TARGET_LONG)
};
void fuzz_register(FuzzTarget* t);
FuzzTarget* fuzz_targets();
struct FuzzAutoReg {
    FuzzAutoReg(FuzzTarget* t) { fuzz_register(t); }
};
#define FUZZ_TARGET(var, label, seed_fn, run_fn)                       \
    static FuzzTarget var = { label, seed_fn, run_fn, nullptr };       \
    static FuzzAutoReg var##_auto(&var)
#define FUZZ_TARGET_LONG(var, label, seed_fn, run_fn)                  \
    static FuzzTarget var = { label, seed_fn, run_fn, nullptr, true }; \
    static FuzzAutoReg var##_auto(&var)
// The default fuzz body (also usable from a custom `run`): open + analyse + format + providers. Never crashes.
void fuzz_default_run(const u8* data, u64 size);

// Stored (uncompressed) zip built in memory (tests/test_util_zip.cpp); free() the result.
struct TestZipEntry {
    const char* name;
    const u8* data;
    u64 size;
};
u8* test_zip_build(const TestZipEntry* entries, u32 count, u64* size);

// Tests defined in the other files.
void test_fixtures();
void test_fuzz_quick();
// Mutation fuzzing of the loader + analysis over the fixtures. Returns the number of crashes (+ hangs, which end the
// process, + inputs over the allocation limit).
u32 run_fuzz(u32 iterations, u64 seed);
// Options of long fuzz runs (test_main.cpp: `--fuzz N [seed] [--only a,b] [--hang-ms T] [--alloc-mib M]`).
struct HdFuzzOptions {
    const char* only[32];   // run only the fixtures / targets whose name contains one of these (case-insensitive)
    u32 only_count;
    u32 hang_ms;            // one input running longer: saved as fuzz_hang_*.bin, the process exits with code 3
    u32 alloc_mib;          // commit growth during one input above this: saved as fuzz_alloc_*.bin, counted as a failure
    bool stats;             // per-target time / slowest input / peak commit
    bool keep_current;      // --keep-current: each input written to fuzz_current.bin before it runs
};
extern HdFuzzOptions g_hd_fuzz;
// Watchdog around one input (fuzz and corpus runs; a thread started on first use): when it runs longer than
// g_hd_fuzz.hang_ms (0 = no limit), `data` (may be null) is saved as fuzz_hang_<what>_<iteration>.bin in the fixture
// directory and the process exits with code 3. hd_watch_end returns the peak commit growth (bytes) seen meanwhile.
void hd_watch_begin(const char* what, u32 iteration, const u8* data, u64 size);
u64 hd_watch_end();
u64 hd_commit_now();        // process private commit (bytes)
bool hd_limit_memory(u64 bytes);    // caps this process's commit (job object); long fuzz / corpus runs
// Sampling profiler of the calling thread when %HD_PROFILE% names an output file (tests/test_hd_prof.cpp).
void hd_prof_start();
void hd_prof_stop();
// Parallel runs (tests/test_parallel.cpp): the tests `index[i]` (named names[i]) in one process each, `jobs` at a time;
// adds to g_checks / g_failures. A child ends its output with par_child_result().
void par_run(const char* const* names, const u32* index, u32 count, u32 jobs);
void par_child_result();
u32 par_default_jobs();
// Fuzz target names, one per line.
void fuzz_list();
// Runs the first target whose name contains `target` (no match: the default body) once on a saved input.
u32 fuzz_replay(const char* target, const char* file);
// `--corpus [dir]`: loads + analyses every file below %PEREGRINE_CORPUS% (or `dir`) and prints one line per file
// (tests/test_hd_corpus.cpp). Returns the number of crashes / hangs.
u32 run_corpus(const char* dir, const char* only, const char* tsv_out);
// Child entry point for tests/test_crash.cpp (`--crash-self-test <kind> <dir>`).
int run_crash_self_test(const char* kind, const char* dir);

// ---- lld /MAP files (tests/mapfile.cpp) ----

struct MapSym {
    Rva rva;
    u32 name;               // offset into MapFile.names
};

struct MapFile {
    MapSym* syms;
    u32 count;
    char* names;
    u64 base;
};

bool map_load(MapFile* m, const char* path);
void map_free(MapFile* m);
// Finds a symbol: C names match with or without the leading '_' and an @N stdcall suffix; a `want` containing '@'
// (a C++ decorated fragment) matches as a substring. RVA_NONE if missing.
Rva map_find(const MapFile* m, const char* want);
const char* map_name_at(const MapFile* m, Rva rva);     // first symbol at rva, or null

// ---- PDB procedures via llvm-pdbutil (tests/pdbsyms.cpp) ----

struct Proc {
    Rva rva;
    u32 size;
    u32 name;               // offset into ProcFile.names (undecorated)
    bool noreturn;
};

struct ProcFile {
    Proc* procs;
    u32 count;
    char* names;
};

bool procs_load(ProcFile* pf, const char* path, const Image* img);
void procs_free(ProcFile* pf);
const Proc* procs_at(const ProcFile* pf, Rva rva);
