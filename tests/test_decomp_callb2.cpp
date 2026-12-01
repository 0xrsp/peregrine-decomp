// Decompiler call boundaries, round two (tests/fixtures/callb2.c): summaries through long jmp wrapper chains and tail
// jumps passing stack arguments on, conditional tail calls, byte arguments, registers a callee never writes kept across
// its calls, indirect calls without the rotate count / key / target register as arguments, x86 locals stored above
// pushed arguments, the address of a named parameter (no va_start), ldmxcsr kept. Decompiled without prototypes.
#include "test.h"
#include "decomp/decomp.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>

namespace {
struct Cb2File {
    Program p;
    Analysis a;
    MapFile map;
    bool ok, has_map;
};

struct Cb2Case {
    const char* file;
    const char* func;
    const char* want[3];    // substrings that must appear
    const char* reject[3];  // substrings that must not
    const char* callee;     // a call and its argument count (null = none checked)
    int nargs;
};

bool cb2_open(Cb2File* f, const char* base) {
    memset(f, 0, sizeof(*f));
    char exe[512], map[512], tmp[256];
    snprintf(tmp, sizeof(tmp), "%s.exe", base);
    fixture_path(tmp, exe, sizeof(exe));
    snprintf(tmp, sizeof(tmp), "%s.map", base);
    fixture_path(tmp, map, sizeof(map));
    wchar_t w[1024];
    MultiByteToWideChar(CP_UTF8, 0, exe, -1, w, 1024);
    char err[256];
    if (!program_open(&f->p, w, err, sizeof(err))) return false;
    if (!analysis_run(&f->p, &f->a, nullptr)) { program_close(&f->p); return false; }
    f->has_map = map_load(&f->map, map);
    f->ok = true;
    return f->has_map;
}

void cb2_close(Cb2File* f) {
    if (!f->ok) return;
    if (f->has_map) map_free(&f->map);
    analysis_free(&f->a);
    program_close(&f->p);
}

bool cb2_func_text(Decompiler* d, u32 fi, DecompOut* out, Vec<char>* text) {
    decomp_out_reset(out);
    if (!decomp_function(d, fi, 0, out)) return false;
    text->count = 0;
    decomp_join(out, text);
    return true;
}

// C text of the function named `name`.
bool cb2_text(Cb2File* f, Decompiler* d, const char* name, DecompOut* out, Vec<char>* text) {
    const Rva rva = map_find(&f->map, name);
    const u32 fi = rva == RVA_NONE ? NONE : an_func_at(&f->a, rva);
    CHECKF(fi != NONE, "%s: %s not found", f->p.path, name);
    if (fi == NONE) return false;
    const bool ok = cb2_func_text(d, fi, out, text);
    CHECKF(ok, "%s: %s failed to decompile", f->p.path, name);
    if (ok && g_verbose) printf("---- %s\n%s", name, text->data);
    return ok;
}

bool cb2_has(const Vec<char>& t, const char* s) { return t.count && strstr(t.data, s) != nullptr; }

// Arguments of the first call `callee(...)` (top-level commas + 1), -1 if there is none.
int cb2_args(const Vec<char>& t, const char* callee) {
    char pat[96];
    snprintf(pat, sizeof(pat), "%s(", callee);
    const char* p = t.count ? strstr(t.data, pat) : nullptr;
    if (!p) return -1;
    int depth = 0, n = 0;
    bool any = false;
    for (p += strlen(pat); *p; ++p) {
        if (*p == '(') ++depth;
        else if (*p == ')') { if (!depth) break; --depth; }
        else if (*p == ',' && !depth) ++n;
        else if (*p != ' ') any = true;
    }
    return any ? n + 1 : 0;
}
}  // namespace

TEST(test_decomp_callb2, "decomp call boundaries 2") {
    static const Cb2Case cases[] = {
        // six jmp wrappers: the outermost passes its argument
        { "callb2_x64_o2", "cb2_chain", { "(p);" }, {}, "cb2_w2", 1 },
        { "callb2_x86_o2", "cb2_chain", { "(p);" }, {}, "cb2_w2", 1 },
        // a tail jump passing the 5th / 6th arguments on in place
        { "callb2_x64_o2", "cb2_six_call", { "cb2_six(x, " }, {}, "cb2_six", 6 },
        // onexit walk: the rotate count and key are no arguments of the decoded pointer
        { "callb2_x64_o2", "cb2_onexit_walk", { "63))();" }, { "(v1, ", "(v2, " } },
        // `call r8`: the target is no third argument, r9 set before the branch no fourth
        { "callb2_x64_o2", "cb2_call_r8", { "(*a1)(1, a1);" } },
        // rcx kept across a callee that never writes it
        { "callb2_x64_o2", "cb2_keep_user", { "= cb2_keeps(a1, 5);", "*a1 = " }, { "in_rcx" } },
        // a conditional tail call reads r8: three arguments
        { "callb2_x64_o2", "cb2_putc_user", {}, {}, "cb2_putc", 3 },
        // r8b written before a callee reading a byte: no third parameter
        { "callb2_x64_o2", "cb2_byte_pass", { "(char)a1)" }, { "a3" } },
        // &d of a named parameter is no va_start: the forwarder keeps four arguments
        { "callb2_x64_o2", "main", {}, {}, "cb2_addr_param", 4 },
        { "callb2_x64_o2", "cb2_addr_fwd", { " a4)" } },
        // ldmxcsr is an effect
        { "callb2_x64_o2", "cb2_setcsr", { "_mm_setcsr(v);" } },
        { "callb2_x86_o2", "cb2_setcsr", { "_mm_setcsr(v);" } },
        // x86 LTCG: edx kept across a callee that never writes it, not the call's high half
        { "callb2_x86_o2", "cb2_use_edx", { "cb2_keep_edx(a1) + a2" }, { ">> 32" } },
        // x86: a local stored above the pushed arguments is no third / fourth argument
        { "callb_x86_o2", "callb_spill", {}, {}, "(g_fn2)", 2 },
    };
    const char* open_name = nullptr;
    Cb2File f = {};
    bool opened = false;
    Decompiler d = {};
    DecompOut out = {};
    Vec<char> t = {};
    for (const Cb2Case& c : cases) {
        if (!open_name || strcmp(open_name, c.file) != 0) {
            if (opened) { decomp_free(&d); cb2_close(&f); }
            open_name = c.file;
            opened = cb2_open(&f, c.file);
            CHECKF(opened, "cannot open %s", c.file);
            if (!opened) { cb2_close(&f); continue; }
            CHECK(decomp_init(&d, &f.a, nullptr));
        }
        if (!opened || !cb2_text(&f, &d, c.func, &out, &t)) continue;
        for (const char* w : c.want)
            if (w) CHECKF(cb2_has(t, w), "%s %s: no '%s'", c.file, c.func, w);
        for (const char* r : c.reject)
            if (r) CHECKF(!cb2_has(t, r), "%s %s: has '%s'", c.file, c.func, r);
        if (c.callee) {
            const int n = cb2_args(t, c.callee);
            CHECKF(n == c.nargs, "%s %s: %s with %d arguments, want %d", c.file, c.func, c.callee, n, c.nargs);
        }
    }
    if (opened) { decomp_free(&d); cb2_close(&f); }
    vec_free(&t);
    decomp_out_free(&out);
}

// Summaries do not depend on the order functions are decompiled in (the jmp wrapper chain was summarized without its
// deeper levels when a caller came first): every function's text is the same decompiled forwards and backwards.
TEST(test_decomp_callb2_order, "decomp summaries independent of order") {
    static const char* const files[] = { "callb2_x64_o2", "callb2_x86_o2", "callb_x64_o2", "callb_x86_o2" };
    for (const char* base : files) {
        Cb2File f;
        if (!cb2_open(&f, base)) { CHECKF(false, "cannot open %s", base); cb2_close(&f); continue; }
        const u32 n = f.a.func_count;
        Vec<char>* fwd = (Vec<char>*)calloc(n ? n : 1, sizeof(Vec<char>));
        Decompiler d;
        DecompOut out = {};
        CHECK(decomp_init(&d, &f.a, nullptr));
        for (u32 fi = 0; fi < n; ++fi) cb2_func_text(&d, fi, &out, &fwd[fi]);
        decomp_free(&d);
        CHECK(decomp_init(&d, &f.a, nullptr));
        Vec<char> t = {};
        u32 differ = 0;
        for (u32 k = n; k-- > 0;) {
            if (!cb2_func_text(&d, k, &out, &t)) continue;
            if (t.count != fwd[k].count || memcmp(t.data, fwd[k].data, t.count) != 0) {
                ++differ;
                if (g_verbose) printf("  %s: function %u differs\n---- forwards\n%s---- backwards\n%s", base, k, fwd[k].data, t.data);
            }
        }
        CHECKF(!differ, "%s: %u functions decompile differently in reverse order", base, differ);
        for (u32 fi = 0; fi < n; ++fi) vec_free(&fwd[fi]);
        free(fwd);
        vec_free(&t);
        decomp_out_free(&out);
        decomp_free(&d);
        cb2_close(&f);
    }
}
