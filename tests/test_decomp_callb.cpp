// Decompiler call boundaries (tests/fixtures/callb.c, cfg.c): every call output belongs to its call (no orphan
// `__callout`), prologue register saves and locals in the outgoing area are no stack arguments, variadic callees take
// the arguments set up for them or asked for by their format string. Decompiled without prototypes (like
// export-pseudo-c), so the argument lists come from the call sites alone.
#include "test.h"
#include "decomp/decomp.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>

namespace {
struct CbFile {
    Program p;
    Analysis a;
    MapFile map;
    bool ok, has_map;
};

struct CbCase {
    const char* file;
    const char* func;
    const char* want[3];    // substrings that must appear
    const char* reject[3];  // substrings that must not
    const char* callee;     // a call and its argument count (null = none checked)
    int nargs;
};
}  // namespace

static bool cb_open(CbFile* f, const char* base) {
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

static void cb_close(CbFile* f) {
    if (!f->ok) return;
    if (f->has_map) map_free(&f->map);
    analysis_free(&f->a);
    program_close(&f->p);
}

// C text of the function named `name`.
static bool cb_text(CbFile* f, Decompiler* d, const char* name, DecompOut* out, Vec<char>* text) {
    const Rva rva = map_find(&f->map, name);
    const u32 fi = rva == RVA_NONE ? NONE : an_func_at(&f->a, rva);
    CHECKF(fi != NONE, "%s: %s not found", f->p.path, name);
    if (fi == NONE) return false;
    decomp_out_reset(out);
    const bool ok = decomp_function(d, fi, 0, out);
    CHECKF(ok, "%s: %s failed to decompile", f->p.path, name);
    if (!ok) return false;
    text->count = 0;
    decomp_join(out, text);
    if (g_verbose) printf("---- %s\n%s", name, text->data);
    return true;
}

static bool cb_has(const Vec<char>& t, const char* s) { return t.count && strstr(t.data, s) != nullptr; }

// Arguments of the first call `callee(...)` (top-level commas + 1), -1 if there is none.
static int cb_args(const Vec<char>& t, const char* callee) {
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

TEST(test_decomp_callb, "decomp call boundaries") {
    static const CbCase cases[] = {
        // one call, its result returned whole and tested at 32 bits
        { "callb_x64_o2", "callb_two_widths", { "= callb_get64(i);", "return v1;" }, { "__callout" } },
        // xmm0 / eax of either earlier call is no argument of the next one
        { "callb_x64_o2", "callb_phi_out", { "IsDebuggerPresent()" }, { "__callout" } },
        { "callb_x86_o2", "callb_phi_out", { "IsDebuggerPresent()" }, { "__callout" } },
        // push rsi; sub rsp, 20h: the saved rsi is where a 5th argument would be
        { "callb_x64_o2", "callb_saved", { "int callb_saved(int x)", "(g_fn0)() + x" }, { "in_rsi" } },
        { "callb_x86_o2", "callb_saved", { "(g_fn0)() + x" }, { "in_esi" } },
        { "callb_x64_o2", "callb_free", { "HeapFree(g_heap, 0, p)" }, { "in_rsi" } },
        // a local in the outgoing area: its address is the 4th argument, it is no 5th
        { "callb_x64_o2", "callb_protect", { "VirtualProtect(p, n, 64, &" }, {}, "VirtualProtect", 4 },
        // a local stored to the outgoing area while r9 is not set up: no stack argument
        { "callb_x64_o2", "callb_spill", { "(g_fn2)((__int64)x, 5)" }, {}, "(g_fn2)", 2 },
        // variadic callee with two named arguments: the untouched r9 is no argument
        { "callb_x64_o2", "callb_use_fmt", { "callb_fmt(buf, \"%d:\", a) + b" }, { "int b, int c", "in_r9" }, "callb_fmt", 3 },
        { "callb_x86_o2", "callb_use_fmt", { "callb_fmt(buf, \"%d:\", a) + b" }, {}, "callb_fmt", 3 },
        // the format string asks for the two arguments passed through in place, not a third
        { "callb_x64_o2", "callb_log2", { "printf(\"%d %d\\n\", " }, {}, "printf", 3 },
        // cfg.c (/guard:cf): printf's untouched r8 / r9 and the saved rsi are no arguments
        { "cfg_x64_o2", "cfg_call3", { "int cfg_call3(int x)", "printf(\"%d\\n\", x);" }, { "in_rsi", "a2" }, "printf", 2 },
        { "cfg_x64_o2", "main", { "(g_getter)();" }, { "in_rsi" } },
    };
    const char* open_name = nullptr;
    CbFile f = {};
    bool opened = false;
    Decompiler d = {};
    DecompOut out = {};
    Vec<char> t = {};
    for (const CbCase& c : cases) {
        if (!open_name || strcmp(open_name, c.file) != 0) {
            if (opened) { decomp_free(&d); cb_close(&f); }
            open_name = c.file;
            opened = cb_open(&f, c.file);
            CHECKF(opened, "cannot open %s", c.file);
            if (!opened) { cb_close(&f); continue; }
            CHECK(decomp_init(&d, &f.a, nullptr));
        }
        if (!opened || !cb_text(&f, &d, c.func, &out, &t)) continue;
        for (const char* w : c.want)
            if (w) CHECKF(cb_has(t, w), "%s %s: no '%s'", c.file, c.func, w);
        for (const char* r : c.reject)
            if (r) CHECKF(!cb_has(t, r), "%s %s: has '%s'", c.file, c.func, r);
        if (c.callee) {
            const int n = cb_args(t, c.callee);
            CHECKF(n == c.nargs, "%s %s: %s with %d arguments, want %d", c.file, c.func, c.callee, n, c.nargs);
        }
    }
    if (opened) { decomp_free(&d); cb_close(&f); }
    vec_free(&t);
    decomp_out_free(&out);
}

// No orphan call outputs anywhere in the fixtures.
TEST(test_decomp_callb_all, "decomp call outputs (all functions)") {
    static const char* const files[] = { "callb_x64_o2", "callb_x86_o2", "cfg_x64_o2", "cfg_x86_o2", "decomp_x64_o2",
                                         "decomp_x86_o2" };
    for (const char* base : files) {
        CbFile f;
        if (!cb_open(&f, base)) { CHECKF(false, "cannot open %s", base); cb_close(&f); continue; }
        Decompiler d;
        CHECK(decomp_init(&d, &f.a, nullptr));
        DecompOut out = {};
        Vec<char> t = {};
        u32 orphans = 0;
        for (u32 fi = 0; fi < f.a.func_count; ++fi) {
            decomp_out_reset(&out);
            if (!decomp_function(&d, fi, 0, &out)) continue;
            t.count = 0;
            decomp_join(&out, &t);
            if (cb_has(t, "__callout")) {
                ++orphans;
                if (g_verbose) printf("  %s: __callout in function %u\n", base, fi);
            }
        }
        CHECKF(!orphans, "%s: %u functions with __callout", base, orphans);
        vec_free(&t);
        decomp_out_free(&out);
        decomp_free(&d);
        cb_close(&f);
    }
}
