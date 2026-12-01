// Partial register writes (tests/fixtures/partreg.c): byte writes into wider registers and stack slots decompile to
// byte / int values, never to merges into uninitialized registers (`__insert(in_rbx, x, 0)`).
#include "test.h"
#include "decomp/decomp.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>

namespace {
struct PrFile {
    Program p;
    Analysis a;
    MapFile map;
    bool ok, has_map;
};
}  // namespace

static bool pr_open(PrFile* d, const char* base) {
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

static void pr_close(PrFile* d) {
    if (!d->ok) return;
    if (d->has_map) map_free(&d->map);
    analysis_free(&d->a);
    program_close(&d->p);
}

// C text of the function named `name` (map lookup), or false.
static bool pr_text(PrFile* f, Decompiler* d, const char* name, DecompOut* out, Vec<char>* text) {
    const Rva rva = map_find(&f->map, name);
    const u32 fi = rva == RVA_NONE ? NONE : an_func_at(&f->a, rva);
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

static bool pr_has(const Vec<char>& t, const char* s) { return t.count && strstr(t.data, s) != nullptr; }

// No merge into an old register value and no read of an uninitialized register.
static bool pr_clean(const Vec<char>& t) { return !pr_has(t, "__insert(") && !pr_has(t, "in_r") && !pr_has(t, "in_e"); }

// The declaration line of the function (the first line holding `name(`).
static bool pr_signature_has(const Vec<char>& t, const char* name, const char* what) {
    char pat[96];
    snprintf(pat, sizeof(pat), "%s(", name);
    const char* p = t.count ? strstr(t.data, pat) : nullptr;
    if (!p) return false;
    const char* line = p;
    while (line > t.data && line[-1] != '\n') --line;
    const char* q = strstr(line, what);
    return q && q < p;
}

TEST(test_decomp_partreg, "decomp partial register writes") {
    static const char* const files[] = { "partreg_x64_o2", "partreg_x86_o2" };
    for (const char* base : files) {
        PrFile f;
        if (!pr_open(&f, base) || !f.has_map) {
            CHECKF(false, "cannot open %s", base);
            pr_close(&f);
            continue;
        }
        const bool x64 = strstr(base, "x64") != nullptr;
        Decompiler d;
        CHECK(decomp_init(&d, &f.a, nullptr));
        DecompOut out = {};
        Vec<char> t = {};

        // bl written on two paths, read as a byte: no merge with the caller's rbx
        if (pr_text(&f, &d, "pr_byte_merge", &out, &t)) CHECKF(pr_clean(t), "%s pr_byte_merge: register merge left", base);
        // `mov al, 1` / `xor al, al` + a tail call: returns a byte
        if (pr_text(&f, &d, "pr_bool_ret", &out, &t)) {
            CHECKF(pr_clean(t), "%s pr_bool_ret: register merge left", base);
            CHECKF(out.ret == RET_INT && (pr_signature_has(t, "pr_bool_ret", "char") || pr_signature_has(t, "pr_bool_ret", "__int8")),
                   "%s pr_bool_ret: not a byte return", base);
            CHECKF(pr_has(t, "return 1;") && pr_has(t, "return 0;"), "%s pr_bool_ret: constant returns", base);
        }
        // bt rdx, rax: only the low bits of rax are the bit offset
        if (pr_text(&f, &d, "pr_bt", &out, &t)) CHECKF(pr_clean(t), "%s pr_bt: register merge left", base);
        if (x64) {
            // `mov dl, 1` for a callee that reads dl, then reuses edx: a byte argument
            if (pr_text(&f, &d, "pr_arg_caller", &out, &t)) {
                CHECKF(!pr_has(t, "__insert("), "%s pr_arg_caller: register merge left", base);
                CHECKF(pr_has(t, ", 1)"), "%s pr_arg_caller: byte argument 1 not passed", base);
            }
            // `mov dword ptr [rsp+0x20], 0x104` into a slot that held a pointer: an int argument
            if (pr_text(&f, &d, "pr_stack_caller", &out, &t)) {
                CHECKF(!pr_has(t, "__insert("), "%s pr_stack_caller: stack slot merge left", base);
                CHECKF(pr_has(t, "260)") || pr_has(t, "0x104)"), "%s pr_stack_caller: int stack argument", base);
            }
        }
        vec_free(&t);
        decomp_out_free(&out);
        decomp_free(&d);
        pr_close(&f);
    }
}
