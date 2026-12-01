// Stack pointer tracking and register inputs (tests/fixtures/stackreg.c): alloca / _malloca keep the stack pointer
// (no `in_rsp`, the allocation shows as `_alloca(size)`, stack arguments below it reach the call), stack realignment
// and __chkstk frames, callee-saved xmm spills, a function returning its argument, a tail-jump wrapper.
#include "test.h"
#include "decomp/decomp.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>

namespace {
struct SrFile {
    Program p;
    Analysis a;
    MapFile map;
    bool ok, has_map;
};

struct SrCase {
    const char* file;
    const char* func;
    const char* want;               // substring of the C text, or null
    const char* reject;             // must not occur, or null
};

bool sr_open(SrFile* d, const char* path, const char* map_path) {
    memset(d, 0, sizeof(*d));
    wchar_t w[1024];
    MultiByteToWideChar(CP_UTF8, 0, path, -1, w, 1024);
    char err[256];
    if (!program_open(&d->p, w, err, sizeof(err))) return false;
    if (!analysis_run(&d->p, &d->a, nullptr)) { program_close(&d->p); return false; }
    d->has_map = map_path && map_load(&d->map, map_path);
    d->ok = true;
    return true;
}

void sr_close(SrFile* d) {
    if (!d->ok) return;
    if (d->has_map) map_free(&d->map);
    analysis_free(&d->a);
    program_close(&d->p);
}

bool sr_has(const Vec<char>& t, const char* s) { return t.count && strstr(t.data, s) != nullptr; }

// C text of the function named `name` (map lookup).
bool sr_text(SrFile* f, Decompiler* d, const char* name, DecompOut* out, Vec<char>* text) {
    const Rva rva = map_find(&f->map, name);
    const u32 fi = rva == RVA_NONE ? NONE : an_func_at(&f->a, rva);
    CHECKF(fi != NONE, "%s: %s not found", f->p.path, name);
    if (fi == NONE || !decomp_function(d, fi, 0, out)) return false;
    decomp_join(out, text);
    if (g_verbose) printf("---- %s\n%s", name, text->data);
    return true;
}

const SrCase s_cases[] = {
    { "stackreg_x64_o2", "sr_alloca", "_alloca(", "in_" },
    { "stackreg_x64_o2", "sr_alloca", ", a + 3)", nullptr },           // stack arguments stored below the alloca
    { "stackreg_x86_o2", "sr_alloca", "_alloca(", "in_" },
    { "stackreg_x64_o2", "sr_malloca", "_alloca(", "in_" },
    { "stackreg_x64_o2", "sr_malloca", ", 1, 2, 3)", nullptr },
    { "stackreg_x64_o2", "sr_malloca", "_malloc_base(", nullptr },
    { "stackreg_x86_o2", "sr_malloca", "_alloca(", "in_" },
    { "stackreg_x64_o2", "sr_aligned", ", 2, 3, 4)", "in_" },
    { "stackreg_x86_o2", "sr_aligned", ", 2, 3, 4)", "in_" },
    { "stackreg_x64_o2", "sr_bigframe", ", 3, 4)", "in_" },
    { "stackreg_x86_o2", "sr_bigframe", ", 3, 4)", "in_" },
    { "stackreg_x64_o2", "sr_xmm", "sr_fill(", "in_" },               // xmm6 / xmm7 saves are not reads
    { "stackreg_x64_o2", "sr_init", "return n;", "void sr_init" },     // `mov rax, rcx`: returns its argument
    { "stackreg_x86_o2", "sr_init", "return n;", "void sr_init" },
    { "stackreg_x64_o2", "sr_wrap", "c, d)", "in_" },                  // jmp: r9 is the 4th argument, not a stack slot
    { "stackreg_x86_o2", "sr_wrap", "int c, int d)", "in_" },
};
}  // namespace

TEST(test_decomp_stackreg, "decomp stack pointer / register inputs") {
    const char* open_file = nullptr;
    SrFile f = {};
    Decompiler d = {};
    bool have = false;
    for (const SrCase& c : s_cases) {
        if (!open_file || strcmp(open_file, c.file)) {
            if (have) { decomp_free(&d); sr_close(&f); have = false; }
            open_file = c.file;
            char exe[512], map[512], tmp[256];
            snprintf(tmp, sizeof(tmp), "%s.exe", c.file);
            fixture_path(tmp, exe, sizeof(exe));
            snprintf(tmp, sizeof(tmp), "%s.map", c.file);
            fixture_path(tmp, map, sizeof(map));
            if (!sr_open(&f, exe, map) || !f.has_map) { CHECKF(false, "cannot open %s", exe); sr_close(&f); continue; }
            CHECK(decomp_init(&d, &f.a, nullptr));
            have = true;
        }
        if (!have) continue;
        DecompOut out = {};
        Vec<char> t = {};
        if (sr_text(&f, &d, c.func, &out, &t)) {
            if (c.want) CHECKF(sr_has(t, c.want), "%s %s: no '%s'", c.file, c.func, c.want);
            if (c.reject) CHECKF(!sr_has(t, c.reject), "%s %s: has '%s'", c.file, c.func, c.reject);
        } else {
            CHECKF(false, "%s %s: failed to decompile", c.file, c.func);
        }
        vec_free(&t);
        decomp_out_free(&out);
    }
    if (have) { decomp_free(&d); sr_close(&f); }
}
