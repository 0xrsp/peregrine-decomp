// Parallel whole-program decompilation (decomp/par.cpp): the text of every function is the one a single decompiler
// gives decompiling them in order, with any number of worker threads (fixtures and, when present, System32 DLLs).
#include "test.h"
#include "decomp/decomp.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>

namespace {
struct ParFile {
    Program p;
    Analysis a;
    bool ok;
};
}  // namespace

static bool par_open(ParFile* f, const char* path) {
    memset(f, 0, sizeof(*f));
    wchar_t w[1024];
    MultiByteToWideChar(CP_UTF8, 0, path, -1, w, 1024);
    char err[256];
    if (!program_open(&f->p, w, err, sizeof(err))) return false;
    if (!analysis_run(&f->p, &f->a, nullptr)) { program_close(&f->p); return false; }
    f->ok = true;
    return true;
}

// All functions in order into `all` (each text followed by a NUL); `threads` 0 = sequential. False when the parallel
// decompile wasn't possible.
static bool par_all(const Analysis* a, u32 threads, Vec<char>* all) {
    DecompOptions opt = {};
    opt.types = decomp_types_new(a);
    Decompiler d;
    if (!opt.types || !decomp_init(&d, a, &opt)) { decomp_types_free(opt.types); return false; }
    DecompPar* par = threads ? decomp_par_start(&d, threads) : nullptr;
    DecompOut out = {};
    Vec<char> text = {};
    all->count = 0;
    for (u32 i = 0; (par || !threads) && i < a->func_count; ++i) {
        decomp_out_reset(&out);
        text.count = 0;
        const bool ok = par ? decomp_par_text(par, i, &out, &text) : decomp_function(&d, i, 0, &out);
        if (ok && !par) decomp_join(&out, &text);
        const char* s = ok && text.data ? text.data : "(failed)";
        const u32 n = (u32)strlen(s) + 1;
        if (vec_reserve(all, all->count + n)) {
            memcpy(all->data + all->count, s, n);
            all->count += n;
        }
    }
    const bool ran = par || !threads;
    decomp_par_stop(par, nullptr);
    vec_free(&text);
    decomp_out_free(&out);
    decomp_free(&d);
    decomp_types_free(opt.types);
    return ran;
}

static void par_check(const char* path, const char* label) {
    ParFile f;
    if (!par_open(&f, path)) { CHECKF(false, "cannot open %s", label); return; }
    Vec<char> seq = {}, par = {};
    par_all(&f.a, 0, &seq);
    static const u32 threads[] = { 2, 3, 8, 16 };
    for (u32 n : threads) {
        if (!par_all(&f.a, n, &par)) {
            printf("  (%s: no parallel decompile with %u threads)\n", label, n);
            continue;
        }
        const bool same = par.count == seq.count && !memcmp(par.data, seq.data, seq.count);
        CHECKF(same, "%s: %u threads: text differs from the sequential decompile", label, n);
    }
    vec_free(&seq);
    vec_free(&par);
    analysis_free(&f.a);
    program_close(&f.p);
}

TEST(test_decomp_par, "decomp parallel = sequential") {
    static const char* const files[] = { "cpp_x64_o2.exe", "decomp_x64_o2.exe", "cpp_x86_o2.exe", "basic_x64_o2.exe" };
    for (const char* file : files) {
        char path[512];
        fixture_path(file, path, sizeof(path));
        par_check(path, file);
    }
    static const char* const sys[] = { "C:\\Windows\\System32\\kernel32.dll", "C:\\Windows\\SysWOW64\\kernel32.dll" };
    for (const char* s : sys)
        if (GetFileAttributesA(s) != INVALID_FILE_ATTRIBUTES) par_check(s, s);
}
