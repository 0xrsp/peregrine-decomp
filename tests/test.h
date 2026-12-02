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
};
void fuzz_register(FuzzTarget* t);
FuzzTarget* fuzz_targets();
struct FuzzAutoReg {
    FuzzAutoReg(FuzzTarget* t) { fuzz_register(t); }
};
#define FUZZ_TARGET(var, label, seed_fn, run_fn)                       \
    static FuzzTarget var = { label, seed_fn, run_fn, nullptr };       \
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
// Mutation fuzzing of the loader + analysis over the fixtures. Returns the number of crashes.
u32 run_fuzz(u32 iterations, u64 seed);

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
