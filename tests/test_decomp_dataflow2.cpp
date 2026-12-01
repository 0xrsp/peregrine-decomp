// Data-flow leftovers (tests/fixtures/dataflow2.c): noreturn from caller evidence, stack argument widths, wide stack
// stores, sbb / mxcsr idioms, void and float return kinds, stack buffer end addresses, sub-register liveness.
#include "test.h"
#include "decomp/decomp.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>

namespace {
struct Df2File {
    Program p;
    Analysis a;
    MapFile map;
    bool ok, has_map;
};

bool df2_open(Df2File* d, const char* base) {
    memset(d, 0, sizeof(*d));
    char exe[512], map[512], tmp[256];
    snprintf(tmp, sizeof(tmp), "%s.exe", base);
    fixture_path(tmp, exe, sizeof(exe));
    snprintf(tmp, sizeof(tmp), "%s.map", base);
    fixture_path(tmp, map, sizeof(map));
    wchar_t w[1024];
    MultiByteToWideChar(CP_UTF8, 0, exe, -1, w, 1024);
    char err[256];
    if (!program_open(&d->p, w, err, sizeof(err))) return false;
    if (!analysis_run(&d->p, &d->a, nullptr)) { program_close(&d->p); return false; }
    d->has_map = map_load(&d->map, map);
    d->ok = true;
    return true;
}

void df2_close(Df2File* d) {
    if (!d->ok) return;
    if (d->has_map) map_free(&d->map);
    analysis_free(&d->a);
    program_close(&d->p);
}

u32 df2_func(Df2File* f, const char* name) {
    const Rva rva = map_find(&f->map, name);
    return rva == RVA_NONE ? NONE : an_func_at(&f->a, rva);
}

// C text of the function named `name`, or false.
bool df2_text(Df2File* f, Decompiler* d, const char* name, DecompOut* out, Vec<char>* text) {
    const u32 fi = df2_func(f, name);
    CHECKF(fi != NONE, "%s: %s not found", f->p.path, name);
    if (fi == NONE) return false;
    const bool ok = decomp_function(d, fi, 0, out);
    CHECKF(ok, "%s: %s failed to decompile", f->p.path, name);
    if (!ok) return false;
    text->count = 0;
    decomp_join(out, text);
    if (g_verbose) printf("---- %s\n%s", name, text->data);
    return true;
}

bool df2_has(const Vec<char>& t, const char* s) { return t.count && strstr(t.data, s) != nullptr; }

// No merge into an old value, no uninitialized register input.
bool df2_clean(const Vec<char>& t) { return !df2_has(t, "__insert(") && !df2_has(t, " in_"); }
}  // namespace

TEST(test_decomp_dataflow2, "decomp data-flow leftovers (noreturn evidence, widths, return kinds)") {
    static const char* const files[] = { "dataflow2_x64_o2", "dataflow2_x86_o2" };
    for (const char* base : files) {
        Df2File f;
        if (!df2_open(&f, base) || !f.has_map) {
            CHECKF(false, "cannot open %s", base);
            df2_close(&f);
            continue;
        }
        const bool x64 = strstr(base, "x64") != nullptr;
        // caller evidence: every call to df_fail is followed by int3 padding, though its own code can return
        const u32 ff = df2_func(&f, "df_fail");
        CHECKF(ff != NONE && (f.a.funcs[ff].flags & FN_NORETURN), "%s df_fail: not noreturn", base);
        if (x64) {
            // a call followed by code it returns to outweighs one followed by int3
            const u32 fc = df2_func(&f, "df_check");
            CHECKF(fc != NONE && !(f.a.funcs[fc].flags & FN_NORETURN), "%s df_check: noreturn", base);
        }
        Decompiler d;
        CHECK(decomp_init(&d, &f.a, nullptr));
        DecompOut out = {};
        Vec<char> t = {};

        if (df2_text(&f, &d, "df_nr_caller", &out, &t)) {
            CHECKF(df2_has(t, "df_fail(7); // does not return"), "%s df_nr_caller: df_fail not a path end", base);
            CHECKF(df2_clean(t) && !df2_has(t, "__debugbreak"), "%s df_nr_caller: fall-through after df_fail", base);
        }
        // sbb eax, eax: -CF, never two reads of an undefined eax
        if (df2_text(&f, &d, "df_sbb", &out, &t)) {
            CHECKF(df2_clean(t) && df2_has(t, "-(a1 == 0) & 2"), "%s df_sbb: not -(a1 == 0) & 2", base);
        }
        // stmxcsr has no input; ldmxcsr is kept
        if (df2_text(&f, &d, "df_mxcsr", &out, &t)) {
            CHECKF(df2_has(t, "_mm_getcsr()"), "%s df_mxcsr: stmxcsr with an argument", base);
            CHECKF(df2_has(t, "_mm_setcsr("), "%s df_mxcsr: ldmxcsr dropped", base);
        }
        // rax at the returns: its entry value or values used for something else: void
        if (df2_text(&f, &d, "df_mark", &out, &t)) {
            CHECKF(out.ret == RET_VOID || out.ret == RET_UNKNOWN, "%s df_mark: returns a value", base);
            CHECKF(df2_clean(t), "%s df_mark: register input", base);
        }
        if (x64) {
            if (df2_text(&f, &d, "df_stack_join", &out, &t)) {
                CHECKF(df2_clean(t) && !df2_has(t, "_2"), "%s df_stack_join: stack slot merge", base);
                CHECKF(df2_has(t, "= 33;") && df2_has(t, "= 34;"), "%s df_stack_join: int stack arguments", base);
            }
            // a 16-byte zeroing store over two 8-byte locals: two variables, no merges
            if (df2_text(&f, &d, "df_wide_zero", &out, &t)) CHECKF(df2_clean(t), "%s df_wide_zero: 16-byte merge", base);
            // the end of a buffer next to the rdi save slot: no rdi read, no save variable
            if (df2_text(&f, &d, "df_buf_end", &out, &t)) {
                CHECKF(df2_clean(t) && !df2_has(t, "var_8"), "%s df_buf_end: save slot as a variable", base);
                CHECKF(df2_has(t, "&var_48[64]"), "%s df_buf_end: end address", base);
            }
            // rax = rsp as a frame base: the result is the double in xmm0
            if (df2_text(&f, &d, "df_float_frame", &out, &t)) {
                CHECKF(out.ret == RET_FLOAT && df2_has(t, "double df_float_frame"), "%s df_float_frame: not a double", base);
                CHECKF(!df2_has(t, "arg_0"), "%s df_float_frame: returns the frame address", base);
            }
            // r9b written then tested in another block: one argument only
            if (df2_text(&f, &d, "df_low_caller", &out, &t)) {
                CHECKF(df2_has(t, "df_low_callee(a1);"), "%s df_low_caller: extra arguments", base);
            }
        }
        vec_free(&t);
        decomp_out_free(&out);
        decomp_free(&d);
        df2_close(&f);
    }
}
