// Decompiler checks: semantic expectations on tests/fixtures/decomp.c, every function of every fixture (and of the
// System32 / SysWOW64 ntdll + kernel32 when present) decompiles without a crash, timings per function.
#include "test.h"
#include "decomp/decomp.h"
#include "core/timer.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {
struct DcFile {
    Program p;
    Analysis a;
    MapFile map;
    bool ok, has_map;
};
}  // namespace

static bool dc_open(DcFile* d, const char* path, const char* map_path) {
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

static void dc_close(DcFile* d) {
    if (!d->ok) return;
    if (d->has_map) map_free(&d->map);
    analysis_free(&d->a);
    program_close(&d->p);
}

static int crash_filter(EXCEPTION_POINTERS*) { return EXCEPTION_EXECUTE_HANDLER; }

// SEH wrapper (no C++ objects with destructors in this frame).
static bool dc_run(Decompiler* d, u32 func, u32 flags, DecompOut* out, bool* crashed) {
    *crashed = false;
    __try {
        return decomp_function(d, func, flags, out);
    } __except (crash_filter(GetExceptionInformation())) {
        *crashed = true;
        return false;
    }
}

// C text of the function named `name` (map lookup), or false.
static bool dc_text(DcFile* f, Decompiler* d, const char* name, DecompOut* out, Vec<char>* text) {
    const Rva rva = map_find(&f->map, name);
    const u32 fi = rva == RVA_NONE ? NONE : an_func_at(&f->a, rva);
    CHECKF(fi != NONE, "%s: %s not found", f->p.path, name);
    if (fi == NONE) return false;
    bool crashed;
    const bool ok = dc_run(d, fi, DF_IL_LIFTED | DF_IL_SSA | DF_IL_FINAL, out, &crashed);
    CHECKF(ok && !crashed, "%s: %s failed to decompile", f->p.path, name);
    if (!ok) return false;
    decomp_join(out, text);
    if (g_verbose) printf("---- %s\n%s", name, text->data);
    return true;
}

static bool has(const Vec<char>& t, const char* s) { return t.count && strstr(t.data, s) != nullptr; }

static u32 count(const Vec<char>& t, const char* s) {
    u32 n = 0;
    for (const char* p = t.count ? t.data : nullptr; p && (p = strstr(p, s)); p += strlen(s)) ++n;
    return n;
}

// Number of arguments in the first call `callee(...)` in the text (top-level commas + 1), -1 if not found.
static int call_args(const Vec<char>& t, const char* callee) {
    char pat[96];
    snprintf(pat, sizeof(pat), "%s(", callee);
    const char* p = t.count ? strstr(t.data, pat) : nullptr;
    if (!p) return -1;
    p += strlen(pat);
    int depth = 0, n = 0;
    bool any = false;
    for (; *p; ++p) {
        if (*p == '(') ++depth;
        else if (*p == ')') { if (!depth) break; --depth; }
        else if (*p == ',' && !depth) ++n;
        else if (*p != ' ') any = true;
    }
    return any ? n + 1 : 0;
}

static const char* const STACK_ARTIFACTS[] = { "rsp", "esp", "in_rbp", "in_ebp", "&stk", "__undefined" };

TEST(test_decomp_semantics, "decomp semantics") {
    static const char* const files[] = { "decomp_x64_o2", "decomp_x64_od", "decomp_x86_o2", "decomp_x86_od" };
    for (const char* base : files) {
        char exe[512], map[512], tmp[256];
        snprintf(tmp, sizeof(tmp), "%s.exe", base);
        fixture_path(tmp, exe, sizeof(exe));
        snprintf(tmp, sizeof(tmp), "%s.map", base);
        fixture_path(tmp, map, sizeof(map));
        DcFile f;
        if (!dc_open(&f, exe, map) || !f.has_map) {
            CHECKF(false, "cannot open %s", exe);
            dc_close(&f);
            continue;
        }
        const bool o2 = strstr(base, "o2") != nullptr;
        Decompiler d;
        CHECK(decomp_init(&d, &f.a, nullptr));
        DecompOut out = {};
        Vec<char> t = {};

        if (dc_text(&f, &d, "dc_div7", &out, &t)) {
            CHECKF(has(t, "/ 7"), "%s dc_div7: no '/ 7'", base);
            CHECKF(!has(t, "0x92492493") && !has(t, "2454267027"), "%s dc_div7: magic constant left", base);
            CHECKF(out.nparams == 3, "%s dc_div7: %u params", base, out.nparams);
            CHECKF(out.ret == RET_INT, "%s dc_div7: return kind %u", base, out.ret);
            for (u32 i = 0; i < 3; ++i) CHECKF(out.il[i].count > 0, "%s dc_div7: IL level %u empty", base, i);
        }
        if (dc_text(&f, &d, "dc_udiv10", &out, &t)) CHECKF(has(t, "/ 10") && has(t, "unsigned"), "%s dc_udiv10", base);
        if (dc_text(&f, &d, "dc_mod5", &out, &t)) CHECKF(has(t, "% 5"), "%s dc_mod5: no '%% 5'", base);
        if (dc_text(&f, &d, "dc_sdiv8", &out, &t)) CHECKF(has(t, "/ 8") || has(t, ">> 3"), "%s dc_sdiv8", base);
        if (dc_text(&f, &d, "dc_args5", &out, &t)) CHECKF(out.nparams == 5, "%s dc_args5: %u params", base, out.nparams);
        if (dc_text(&f, &d, "dc_args6", &out, &t)) CHECKF(out.nparams == 6, "%s dc_args6: %u params", base, out.nparams);
        if (dc_text(&f, &d, "dc_call5", &out, &t)) {
            const Rva callee = map_find(&f.map, "dc_args5");
            char nb[64];
            const u32 fi = an_func_at(&f.a, callee);
            const char* name = fi != NONE ? an_func_name(&f.a, fi, nb, sizeof(nb)) : "?";
            CHECKF(call_args(t, name) == 5, "%s dc_call5: %d args to %s", base, call_args(t, name), name);
            CHECKF(out.nparams == 1, "%s dc_call5: %u params", base, out.nparams);
        }
        if (dc_text(&f, &d, "dc_max", &out, &t) && o2) CHECKF(has(t, "max(") || has(t, "?"), "%s dc_max", base);
        if (dc_text(&f, &d, "dc_abs", &out, &t) && o2) CHECKF(has(t, "abs("), "%s dc_abs", base);
        if (dc_text(&f, &d, "dc_fma", &out, &t)) {
            CHECKF(has(t, "1.5") && has(t, "double"), "%s dc_fma: float constant / type", base);
            CHECKF(out.ret == RET_FLOAT || out.ret == RET_X87, "%s dc_fma: return kind %u", base, out.ret);
            CHECKF(out.nparams == 2, "%s dc_fma: %u params", base, out.nparams);
        }
        if (dc_text(&f, &d, "dc_sum", &out, &t)) {
            CHECKF(out.nparams == 2, "%s dc_sum: %u params", base, out.nparams);
            CHECKF(has(t, "do {") || has(t, "for (") || has(t, "while ("), "%s dc_sum: no loop", base);
            // /Od: the counted loop is a for with its counter declared in it, the sum a compound assignment
            if (!o2) CHECKF(has(t, "for (int ") && has(t, "++)") && has(t, " += p["), "%s dc_sum: no for (int i = 0; ...; i++)", base);
        }
        // struct recovery from [base + const] accesses
        if (dc_text(&f, &d, "dc_struct", &out, &t)) {
            CHECKF(has(t, "->field_0") && has(t, "->field_8") && has(t, "struct struct_1 *"), "%s dc_struct: no struct accesses", base);
            CHECKF(out.structs.count && strstr(out.structs.data, "struct struct_1 {"), "%s dc_struct: no struct proposal", base);
        }
        // structured shapes (M8): loops with break, switch bodies, no leftover case gotos
        if (dc_text(&f, &d, "dc_find", &out, &t)) {
            CHECKF(has(t, "break;") && (has(t, "while (") || has(t, "do {") || has(t, "for (")), "%s dc_find: loop / break", base);
            CHECKF(has(t, "p[") && !has(t, "goto"), "%s dc_find: no p[i] / a goto left", base);      // indexing, the return moved
        }
        if (dc_text(&f, &d, "dc_while", &out, &t)) {
            CHECKF(has(t, "while (") || has(t, "for (;;)"), "%s dc_while: no loop", base);
            CHECKF(has(t, "','"), "%s dc_while: no character literal", base);
        }
        // mixed && / || chains merge into one condition (clang /Od keeps the branches); the if / else of two values
        // becomes a ternary
        if (dc_text(&f, &d, "dc_andor", &out, &t) && !o2)
            CHECKF(has(t, " && ") && has(t, " || ") && (has(t, "else") || has(t, " ? ")) && !has(t, "goto"), "%s dc_andor: not merged", base);
        if (dc_text(&f, &d, "dc_switch", &out, &t) && o2)
            CHECKF(has(t, "case 3:\n") && !has(t, "case 3: goto"), "%s dc_switch: case bodies not inline", base);
        if (dc_text(&f, &d, "dc_branch", &out, &t) && o2) CHECKF(has(t, "else") && !has(t, "goto"), "%s dc_branch: not structured", base);
        if (dc_text(&f, &d, "dc_buffer", &out, &t)) {
            CHECKF(!has(t, "__debugbreak") && !has(t, "__report"), "%s dc_buffer: cookie check left", base);
            CHECKF(has(t, "\"value %d\""), "%s dc_buffer: string literal", base);
        }
        if (dc_text(&f, &d, "dc_bigframe", &out, &t)) CHECKF(out.nparams == 1, "%s dc_bigframe: %u params", base, out.nparams);
        if (dc_text(&f, &d, "dc_rotl", &out, &t) && o2) CHECKF(has(t, "_rotl"), "%s dc_rotl", base);
        if (dc_text(&f, &d, "dc_switch", &out, &t) && o2) {
            // value-set analysis: 9 cases from the table behind `jmp` (x64: not resolved by the analysis itself)
            CHECKF(out.indirect.count == 1 && out.indirect.data[0].count == 9 && !out.indirect.data[0].is_call,
                   "%s dc_switch: %u indirect results", base, out.indirect.count);
            CHECKF(has(t, "switch ("), "%s dc_switch: no switch", base);
            for (u32 i = 0; i < out.indirect.count; ++i)
                for (u32 k = 0; k < out.indirect.data[i].count; ++k) {
                    const Rva to = out.targets.data[out.indirect.data[i].first + k];
                    CHECKF(an_func_containing(&f.a, to) == NONE || an_func_containing(&f.a, to) == an_func_containing(&f.a, map_find(&f.map, "dc_switch")),
                           "%s dc_switch: case target %X outside the function", base, to);
                }
        }
        // no stack pointer artifacts in any of the purpose-written functions
        static const char* const names[] = { "dc_div7", "dc_udiv10", "dc_mod5", "dc_sdiv8", "dc_urem16", "dc_args5", "dc_args6",
                                             "dc_call5", "dc_max", "dc_abs", "dc_fma", "dc_fdiv", "dc_ftoi", "dc_sum", "dc_buffer",
                                             "dc_bigframe", "dc_rotl", "dc_branch", "main" };
        for (const char* n : names) {
            if (!dc_text(&f, &d, n, &out, &t)) continue;
            for (const char* bad : STACK_ARTIFACTS) CHECKF(!has(t, bad), "%s %s: stack artifact '%s'", base, n, bad);
            CHECKF(!out.warn[0], "%s %s: warning %s", base, n, out.warn);
        }
        vec_free(&t);
        decomp_out_free(&out);
        decomp_free(&d);
        dc_close(&f);
    }
}

// ---- output passes and inlining (DESIGN.md §6.6 "Output passes") ----

namespace {
struct InlEnv {
    Rva site;                       // the call the user chose to inline (inline this call)
    Rva func;                       // the function the user chose to always inline
};
}  // namespace

static u8 test_inline_choice(void* user, Rva at, bool func) {
    const InlEnv* e = (const InlEnv*)user;
    return (!func && at == e->site) || (func && at == e->func) ? 1 : 0;
}

// The call site of the first call to `callee` in the output (the name token's site), else RVA_NONE.
static Rva call_site_of(const DecompOut& o, const char* callee) {
    for (u32 i = 0; i < o.toks.count; ++i) {
        const DcTok& k = o.toks.data[i];
        if (k.kind == DTK_FUNC && k.site != RVA_NONE && !strcmp(decomp_tok_text(&o, &k), callee)) return k.site;
    }
    return RVA_NONE;
}

// Each declared local (a line `T name;` / `T name[N];`) occurs again in the output: no unused variables.
static bool decls_used(const DecompOut& o) {
    for (u32 l = 0; l < o.lines.count; ++l) {
        const DecompLine& ln = o.lines.data[l];
        u32 a = ln.first_tok, e = ln.first_tok + ln.tok_count;
        while (a < e && o.toks.data[a].kind == DTK_SPACE) ++a;
        if (a == e || o.toks.data[a].kind != DTK_TYPE) continue;
        u32 var = NONE;
        bool assign = false;
        for (u32 k = a; k < e; ++k) {
            const DcTok& t = o.toks.data[k];
            if (t.kind == DTK_VAR && var == NONE) var = t.ref;
            if (t.kind == DTK_PUNCT && strchr(decomp_tok_text(&o, &t), '=')) assign = true;
        }
        if (var == NONE || assign) continue;
        u32 uses = 0;
        for (u32 k = 0; k < o.toks.count; ++k) uses += o.toks.data[k].kind == DTK_VAR && o.toks.data[k].ref == var;
        if (uses < 2) return false;
    }
    return true;
}

TEST(test_decomp_passes, "decomp output passes / inlining") {
    static const char* const files[] = { "decomp_x64_o2", "decomp_x64_od", "decomp_x86_o2", "decomp_x86_od" };
    for (const char* base : files) {
        char exe[512], map[512], tmp[256];
        snprintf(tmp, sizeof(tmp), "%s.exe", base);
        fixture_path(tmp, exe, sizeof(exe));
        snprintf(tmp, sizeof(tmp), "%s.map", base);
        fixture_path(tmp, map, sizeof(map));
        DcFile f;
        if (!dc_open(&f, exe, map) || !f.has_map) { CHECKF(false, "cannot open %s", exe); dc_close(&f); continue; }
        const bool o2 = strstr(base, "o2") != nullptr, x64 = strstr(base, "x64") != nullptr;
        DecompOut out = {};
        Vec<char> t = {};
        // defaults: declarations where used, every pass on, thunks / wrappers / getters inlined
        Decompiler d;
        CHECK(decomp_init(&d, &f.a, nullptr));
        if (dc_text(&f, &d, "dc_struct", &out, &t))
            CHECKF(has(t, "int v1 = ") || has(t, "int64 v1 = "), "%s dc_struct: v1 not declared at its definition", base);
        if (dc_text(&f, &d, "dc_elseif", &out, &t)) {
            CHECKF(!o2 ? has(t, "} else if (") : !has(t, "goto"), "%s dc_elseif: no else-if chain / gotos left", base);
            CHECKF(has(t, "g_dc_counter++") || has(t, "g_dc_counter += 1") || !o2, "%s dc_elseif: no compound increment", base);
        }
        if (dc_text(&f, &d, "dc_guard", &out, &t))
            CHECKF(!has(t, "goto") && !has(t, "} else {") && has(t, "if (p == 0) return"), "%s dc_guard: guard clauses", base);
        if (dc_text(&f, &d, "dc_chars", &out, &t)) CHECKF(has(t, "'-'") && has(t, "'#'"), "%s dc_chars: character literals", base);
        if (dc_text(&f, &d, "dc_fill", &out, &t)) CHECKF(has(t, "p["), "%s dc_fill: no p[i]", base);
        if (dc_text(&f, &d, "dc_compound", &out, &t) && !o2) CHECKF(has(t, "++)") && has(t, "for (unsigned int "), "%s dc_compound: for loop", base);
        if (dc_text(&f, &d, "dc_for", &out, &t) && !o2) CHECKF(has(t, " += 3)"), "%s dc_for: for loop with step 3", base);
        if (dc_text(&f, &d, "dc_ternary", &out, &t) && !o2) CHECKF(has(t, " ? ") || has(t, "else"), "%s dc_ternary", base);
        Rva small_site = RVA_NONE;
        if (dc_text(&f, &d, "dc_use_inline", &out, &t)) {
            CHECKF(has(t, "// inlined from dc_get_counter()") && has(t, "g_dc_counter"), "%s dc_use_inline: getter not inlined", base);
            if (o2 && x64) {        // (x86: the tail jump passes stack arguments the summary doesn't see)
                CHECKF(has(t, "// inlined from dc_wrap()") && has(t, "dc_div7("), "%s dc_use_inline: wrapper not inlined", base);
                CHECKF(has(t, "puts(\"inline me\")"), "%s dc_use_inline: void wrapper not inlined", base);
            }
            CHECKF(!has(t, "inlined from dc_small()"), "%s dc_use_inline: small callee inlined by default", base);
            small_site = call_site_of(out, "dc_small");
            CHECKF(small_site != RVA_NONE, "%s dc_use_inline: no call site on the dc_small token", base);
        }
        // the purpose-written functions: no unused declarations
        static const char* const names[] = { "dc_sum", "dc_find", "dc_while", "dc_switch", "dc_branch", "dc_struct", "dc_guard",
                                             "dc_elseif", "dc_use_inline", "dc_for", "dc_compound", "main" };
        for (const char* n : names)
            if (dc_text(&f, &d, n, &out, &t)) CHECKF(decls_used(out), "%s %s: an unused declaration", base, n);
        decomp_free(&d);

        // the old style: all declarations at the top, no passes, no inlining
        DecompOptions opt = {};
        opt.decls = DDECL_TOP;
        opt.fold_off = DFO_ALL;
        opt.inline_mode = DINL_NONE;
        CHECK(decomp_init(&d, &f.a, &opt));
        if (dc_text(&f, &d, "dc_struct", &out, &t)) CHECKF(has(t, " v1;\n") && !has(t, "int v1 = ") && !has(t, "int64 v1 = ") && has(t, "\n    v1 = "),
                                                               "%s dc_struct: --decls top", base);
        if (dc_text(&f, &d, "dc_use_inline", &out, &t)) CHECKF(!has(t, "inlined from"), "%s dc_use_inline: inlined with --inline none", base);
        decomp_free(&d);

        // small callees inlined: the body with the argument bound, the line map pointing into the callee
        opt = {};
        opt.inline_mode = DINL_SMALL;
        CHECK(decomp_init(&d, &f.a, &opt));
        if (dc_text(&f, &d, "dc_use_inline", &out, &t)) {
            CHECKF(has(t, "// inlined from dc_small()") && has(t, "dc_mod5("), "%s dc_use_inline: dc_small not inlined (small)", base);
            const Rva s0 = map_find(&f.map, "dc_small");
            const u32 sf = an_func_at(&f.a, s0);
            bool callee_line = false;
            for (u32 i = 0; i < out.lines.count && sf != NONE; ++i)
                callee_line |= out.lines.data[i].lo != RVA_NONE && an_func_containing(&f.a, out.lines.data[i].lo) == sf;
            CHECKF(callee_line, "%s dc_use_inline: no line maps into dc_small", base);
            CHECKF(out.stats.inlined >= 2, "%s dc_use_inline: %u calls inlined", base, out.stats.inlined);
            bool marker = false;
            for (u32 i = 0; i < out.toks.count; ++i) marker |= out.toks.data[i].kind == DTK_COMMENT && out.toks.data[i].site == small_site;
            CHECKF(marker, "%s dc_use_inline: the marker has no call site", base);
        }
        decomp_free(&d);

        // inline this call (a user record): the same body at the default tier
        InlEnv env = { small_site, RVA_NONE };
        opt = {};
        opt.inline_choice = test_inline_choice;
        opt.user = &env;
        CHECK(decomp_init(&d, &f.a, &opt));
        if (dc_text(&f, &d, "dc_use_inline", &out, &t)) CHECKF(has(t, "// inlined from dc_small()"), "%s dc_use_inline: inline this call", base);
        decomp_free(&d);
        // always inline this function, and never inline: dc_mod5 everywhere / dc_get_counter kept as a call
        env.site = RVA_NONE;
        env.func = map_find(&f.map, "dc_mod5");
        CHECK(decomp_init(&d, &f.a, &opt));
        if (dc_text(&f, &d, "dc_for", &out, &t))
            CHECKF(count(t, "// inlined from dc_mod5()") >= 1 && count(t, "dc_mod5(") == count(t, "// inlined from dc_mod5()"),
                   "%s dc_for: always inline dc_mod5", base);
        decomp_free(&d);
        vec_free(&t);
        decomp_out_free(&out);
        dc_close(&f);
    }
}

// Every function of a few fixtures with the other option sets (crash coverage of the inlining / declaration paths).
TEST(test_decomp_options_all, "decomp all fixtures (options)") {
    static const char* const files[] = { "basic_x64_o2.exe", "basic_x86_od.exe", "cpp_x64_o2.exe", "decomp_x64_o2.exe", "decomp_x86_od.exe" };
    for (const char* file : files) {
        char path[512];
        fixture_path(file, path, sizeof(path));
        DcFile f;
        if (!dc_open(&f, path, nullptr)) { CHECKF(false, "cannot open %s", file); continue; }
        for (u32 variant = 0; variant < 2; ++variant) {
            DecompOptions opt = {};
            if (variant == 0) opt.inline_mode = DINL_SMALL;
            else { opt.decls = DDECL_TOP; opt.fold_off = DFO_ALL; opt.inline_mode = DINL_NONE; }
            Decompiler d;
            CHECK(decomp_init(&d, &f.a, &opt));
            DecompOut out = {};
            u32 failed = 0;
            for (u32 fi = 0; fi < f.a.func_count; ++fi) {
                bool crashed;
                const bool ok = dc_run(&d, fi, 0, &out, &crashed);
                if (!ok || crashed || !out.toks.count) ++failed;
            }
            CHECKF(!failed, "%s (options %u): %u functions failed", file, variant, failed);
            decomp_out_free(&out);
            decomp_free(&d);
        }
        dc_close(&f);
    }
}

// C++ virtual calls through the vftable, C++ try / SEH __try regions from the EH metadata.
TEST(test_decomp_cpp_eh, "decomp c++ / eh") {
    struct Case { const char* file; const char* func; const char* want; };
    static const Case cases[] = {
        { "cpp_x64_o2", "?fx_total@@", "->__vftable[1](" },
        { "cpp_x64_o2", "?fx_catches@@", "try {" },
        { "cpp_x64_o2", "?fx_catches@@", "} catch (std::exception) {" },
        { "cpp_x64_o2", "?fx_catches@@", "(inlined;" },         // the catch funclet's body
        { "cpp_x64_o2", "?fx_catches@@", "puts(" },
        { "tls_seh_x64_o2", "fx_seh", "__try {" },
        { "tls_seh_x64_o2", "fx_seh", "} __except (" },
    };
    for (const Case& c : cases) {
        char exe[512], map[512], tmp[256];
        snprintf(tmp, sizeof(tmp), "%s.exe", c.file);
        fixture_path(tmp, exe, sizeof(exe));
        snprintf(tmp, sizeof(tmp), "%s.map", c.file);
        fixture_path(tmp, map, sizeof(map));
        DcFile f;
        if (!dc_open(&f, exe, map) || !f.has_map) { CHECKF(false, "cannot open %s", exe); dc_close(&f); continue; }
        Decompiler d;
        CHECK(decomp_init(&d, &f.a, nullptr));
        DecompOut out = {};
        Vec<char> t = {};
        if (dc_text(&f, &d, c.func, &out, &t)) CHECKF(has(t, c.want), "%s %s: no '%s'", c.file, c.func, c.want);
        vec_free(&t);
        decomp_out_free(&out);
        decomp_free(&d);
        dc_close(&f);
    }
}

// Control Flow Guard (tests/fixtures/cfg.c): the guarded indirect call is a call of the target (no guard stub), its
// zeroed arguments are 0 although the registers are undefined after the call before, and an address getter returns
// the whole address.
TEST(test_decomp_cfg, "decomp cfg / zeroing / address getters") {
    struct Case { const char* file; const char* func; const char* want; const char* reject; };
    static const Case cases[] = {
        { "cfg_x64_o2", "cfg_call3", "(g_cb)(0, 2, 0);", "guard" },
        { "cfg_x86_o2", "cfg_call3", "(g_cb)(0, 2, 0);", "guard" },
        { "cfg_x64_o2", "cfg_get_counter", "return &g_counter;", "0x" },
        { "cfg_x86_o2", "cfg_get_counter", "return &g_counter;", "0x" },
        { "cfg_x64_o2", "main", "*v1 += argc;", "guard" },
        // a compare with __security_cookie that is no /GS check (CRT pointer encoding) stays a compare
        { "cfg_x64_o2", "cfg_count_encoded_null", "] == ", "__undefined" },
        { "cfg_x86_o2", "cfg_count_encoded_null", "] == ", "__undefined" },
    };
    for (const Case& c : cases) {
        char exe[512], map[512], tmp[256];
        snprintf(tmp, sizeof(tmp), "%s.exe", c.file);
        fixture_path(tmp, exe, sizeof(exe));
        snprintf(tmp, sizeof(tmp), "%s.map", c.file);
        fixture_path(tmp, map, sizeof(map));
        DcFile f;
        if (!dc_open(&f, exe, map) || !f.has_map) { CHECKF(false, "cannot open %s", exe); dc_close(&f); continue; }
        CHECKF(f.p.img.guard_dispatch_slot || f.p.img.guard_check_slot, "%s: no CFG pointer slots", c.file);
        Decompiler d;
        CHECK(decomp_init(&d, &f.a, nullptr));
        DecompOut out = {};
        Vec<char> t = {};
        if (dc_text(&f, &d, c.func, &out, &t)) {
            CHECKF(has(t, c.want), "%s %s: no '%s'", c.file, c.func, c.want);
            CHECKF(!has(t, c.reject), "%s %s: has '%s'", c.file, c.func, c.reject);
        }
        vec_free(&t);
        decomp_out_free(&out);
        decomp_free(&d);
        dc_close(&f);
    }
}

// Interprocedural types: only strlen has a prototype; dc_len2 (which calls dc_len) gets `const char *` / `size_t`
// through the shared type cache.
namespace {
struct IptEnv {
    MapFile* map;
};
}  // namespace

static bool ipt_proto(void* user, Rva target, const char*, DecompProto* out) {
    const IptEnv* e = (const IptEnv*)user;
    const char* n = map_name_at(e->map, target);
    if (!n || (strcmp(n, "strlen") && strcmp(n, "_strlen"))) return false;
    out->nargs = 1;
    out->ret = RET_INT;
    snprintf(out->arg_type[0], sizeof(out->arg_type[0]), "const char *");
    snprintf(out->ret_type, sizeof(out->ret_type), "size_t");
    return true;
}

// Role names (DFO_NAMES): dc_flags' flag word is fl<n> with its masks in hex, the counter beside it stays v<n>; off,
// the old names and decimal constants.
TEST(test_decomp_roles, "decomp role names") {
    static const char* const files[] = { "decomp_x64_o2", "decomp_x86_o2", "decomp_x64_od", "decomp_x86_od" };
    for (const char* base : files) {
        char exe[512], map[512], tmp[256];
        snprintf(tmp, sizeof(tmp), "%s.exe", base);
        fixture_path(tmp, exe, sizeof(exe));
        snprintf(tmp, sizeof(tmp), "%s.map", base);
        fixture_path(tmp, map, sizeof(map));
        DcFile f;
        if (!dc_open(&f, exe, map) || !f.has_map) { CHECKF(false, "cannot open %s", exe); dc_close(&f); continue; }
        const bool o2 = strstr(base, "o2") != nullptr;
        DecompOut out = {};
        Vec<char> t = {};
        Decompiler d;
        CHECK(decomp_init(&d, &f.a, nullptr));
        if (dc_text(&f, &d, "dc_flags", &out, &t)) {
            CHECKF(has(t, "0x200") && has(t, "& ~0x10") && !has(t, "| 512"), "%s dc_flags: masks not in hex", base);
            if (o2) CHECKF(has(t, "fl1") && has(t, "v3") && !has(t, "fl1 = (v"), "%s dc_flags: no fl1 / counter named fl", base);
        }
        decomp_free(&d);
        DecompOptions opt = {};
        opt.fold_off = DFO_NAMES;
        CHECK(decomp_init(&d, &f.a, &opt));
        if (dc_text(&f, &d, "dc_flags", &out, &t)) CHECKF(!has(t, "fl1") && !has(t, "0x200"), "%s dc_flags: names pass off", base);
        decomp_free(&d);
        vec_free(&t);
        decomp_out_free(&out);
        dc_close(&f);
    }
}

TEST(test_decomp_ipt, "decomp interprocedural types") {
    static const char* const files[] = { "decomp_x64_o2", "decomp_x86_o2" };
    for (const char* base : files) {
        char exe[512], map[512], tmp[256];
        snprintf(tmp, sizeof(tmp), "%s.exe", base);
        fixture_path(tmp, exe, sizeof(exe));
        snprintf(tmp, sizeof(tmp), "%s.map", base);
        fixture_path(tmp, map, sizeof(map));
        DcFile f;
        if (!dc_open(&f, exe, map) || !f.has_map) { CHECKF(false, "cannot open %s", exe); dc_close(&f); continue; }
        IptEnv env = { &f.map };
        DecompOptions opt = {};
        opt.proto = ipt_proto;
        opt.user = &env;
        opt.types = decomp_types_new(&f.a);
        Decompiler d;
        CHECK(decomp_init(&d, &f.a, &opt));
        DecompOut out = {};
        Vec<char> t = {};
        if (dc_text(&f, &d, "dc_len2", &out, &t))
            CHECKF(has(t, "const char *") && has(t, "size_t"), "%s dc_len2: types not propagated", base);
        vec_free(&t);
        decomp_out_free(&out);
        decomp_free(&d);
        decomp_types_free(opt.types);
        dc_close(&f);
    }
}

TEST(test_decomp_tokens, "decomp tokens") {
    char exe[512], map[512];
    fixture_path("decomp_x64_o2.exe", exe, sizeof(exe));
    fixture_path("decomp_x64_o2.map", map, sizeof(map));
    DcFile f;
    if (!dc_open(&f, exe, map) || !f.has_map) { CHECK(false); dc_close(&f); return; }
    Decompiler d;
    CHECK(decomp_init(&d, &f.a, nullptr));
    DecompOut out = {};
    Vec<char> t = {};
    if (dc_text(&f, &d, "dc_call5", &out, &t)) {
        const Rva callee = map_find(&f.map, "dc_args5");
        bool func_ref = false, param = false;
        for (u32 i = 0; i < out.toks.count; ++i) {
            const DcTok& k = out.toks.data[i];
            func_ref |= k.kind == DTK_FUNC && k.ref == callee;
            param |= k.kind == DTK_PARAM;
        }
        CHECK(func_ref);
        CHECK(param);
    }
    // the ABI table
    const CallConvDesc* w = abi_cc(ACC_WIN64);
    CHECK(w->int_arg_count == 4 && w->int_args[0] == AR_CX && w->stack_arg_offset == 0x28 && w->positional);
    const CallConvDesc* s = abi_cc(ACC_SYSV64);
    CHECK(s->int_arg_count == 6 && s->int_args[0] == AR_DI && !s->positional);
    CHECK(abi_cc(ACC_STDCALL)->callee_pops && !abi_cc(ACC_CDECL)->callee_pops && abi_cc(ACC_THISCALL)->int_args[0] == AR_CX);
    CHECK(abi_default_cc(ABI_SYSV32, ARCH_X86) == ACC_SYSV32 && abi_default_cc(ABI_NONE, ARCH_X64) == ACC_WIN64);
    vec_free(&t);
    decomp_out_free(&out);
    decomp_free(&d);
    dc_close(&f);
}

// Decompiles every function of a file; returns the number of failures. Prints average / worst timings.
static u32 decomp_all(const char* path, const char* label) {
    DcFile f;
    if (!dc_open(&f, path, nullptr)) return 0;
    Decompiler d;
    decomp_init(&d, &f.a, nullptr);
    DecompOut out = {};
    u32 failed = 0, big = 0;
    f64 total = 0, worst = 0, big_total = 0;
    u32 worst_insns = 0, insns = 0;
    for (u32 fi = 0; fi < f.a.func_count; ++fi) {
        bool crashed;
        const f64 t0 = timer_now();
        const bool ok = dc_run(&d, fi, 0, &out, &crashed);
        const f64 ms = (timer_now() - t0) * 1000.0;
        total += ms;
        insns += f.a.funcs[fi].insn_count;
        if (ms > worst) { worst = ms; worst_insns = f.a.funcs[fi].insn_count; }
        if (f.a.funcs[fi].insn_count >= 1000) { ++big; big_total += ms; }
        if (!ok || crashed || !out.toks.count) {
            ++failed;
            char nb[64];
            printf("  %s: %s failed%s\n", label, an_func_name(&f.a, fi, nb, sizeof(nb)), crashed ? " (crash)" : "");
        }
    }
    printf("  %-18s %5u funcs %8.1f ms  avg %.3f ms  %.2f us/insn  worst %.1f ms (%u insns)", label, f.a.func_count, total,
           f.a.func_count ? total / f.a.func_count : 0.0, insns ? total * 1000.0 / insns : 0.0, worst, worst_insns);
    if (big) printf("  >=1000 insns: %u, avg %.1f ms", big, big_total / big);
    printf("\n");
    decomp_out_free(&out);
    decomp_free(&d);
    dc_close(&f);
    return failed;
}

TEST(test_decomp_all_fixtures, "decomp all fixtures") {
    static const char* const files[] = { "basic_x64_o2.exe", "basic_x64_od.exe", "basic_x86_o2.exe", "basic_x86_od.exe",
                                         "tls_seh_x64_o2.exe", "tls_seh_x86_o2.exe", "cpp_x64_o2.exe", "cpp_x64_od.exe",
                                         "cpp_x86_o2.exe", "dll_x64_o2.dll", "dll_x86_o2.dll", "decomp_x64_o2.exe",
                                         "decomp_x64_od.exe", "decomp_x86_o2.exe", "decomp_x86_od.exe", "cfg_x64_o2.exe",
                                         "cfg_x86_o2.exe" };
    for (const char* file : files) {
        char path[512];
        fixture_path(file, path, sizeof(path));
        const u32 failed = decomp_all(path, file);
        CHECKF(!failed, "%s: %u functions failed", file, failed);
    }
}

TEST(test_decomp_line_for_rva, "decomp line for rva (xref offset / folded ops)") {
    char path[512];
    fixture_path("basic_x64_o2.exe", path, sizeof(path));
    DcFile f;
    CHECK(dc_open(&f, path, nullptr));
    Decompiler d;
    decomp_init(&d, &f.a, nullptr);
    DecompOut out = {};
    u32 offset_xrefs = 0, folded_misses_fixed = 0, token_matched = 0;
    for (u32 fi = 0; fi < f.a.func_count; ++fi) {
        const Func& fn = f.a.funcs[fi];
        // Collect XREF_OFFSET instructions strictly inside this function.
        Rva sites[32], targets[32];
        u32 nsites = 0;
        for (u32 bi = 0; bi < fn.block_count && nsites < 32; ++bi) {
            const Block& b = f.a.blocks[fn.first_block + bi];
            for (u32 k = 0; k < b.insn_count && nsites < 32; ++k) {
                const Rva rva = f.a.insns[b.first_insn + k].rva;
                if (rva == fn.start) continue;
                u32 first = 0;
                const u32 nx = an_xrefs_from(&f.a, rva, &first);
                for (u32 j = 0; j < nx; ++j) {
                    const Xref& x = f.a.xrefs[f.a.xrefs_by_from[first + j]];
                    if (x.kind == XREF_OFFSET && x.to != RVA_NONE) {
                        sites[nsites] = rva;
                        targets[nsites] = x.to;
                        ++nsites;
                        break;
                    }
                }
            }
        }
        if (!nsites) continue;
        if (!decomp_function(&d, fi, 0, &out) || !out.lines.count) continue;
        bool has_body_addr = false;
        for (u32 i = 0; i < out.lines.count; ++i) has_body_addr |= out.lines.data[i].lo != RVA_NONE;
        if (!has_body_addr) continue;

        for (u32 s = 0; s < nsites; ++s) {
            ++offset_xrefs;
            const Rva rva = sites[s], to = targets[s];
            // Check whether pure [lo, hi) containment missed this folded `lea`.
            bool exact_hit = false;
            for (u32 i = 0; i < out.lines.count; ++i) {
                const DecompLine& ln = out.lines.data[i];
                if (ln.lo != RVA_NONE && rva >= ln.lo && rva < ln.hi) { exact_hit = true; break; }
            }
            // Check whether `to` appears on any body line in the decompiled function.
            bool target_in_c = false;
            for (u32 i = 1; i < out.lines.count && !target_in_c; ++i) {
                const DecompLine& ln = out.lines.data[i];
                for (u32 k = ln.first_tok; k < ln.first_tok + ln.tok_count && k < out.toks.count; ++k) {
                    const DcTok& tk = out.toks.data[k];
                    if ((tk.kind == DTK_GLOBAL || tk.kind == DTK_STRING || tk.kind == DTK_FUNC || tk.kind == DTK_LABEL) && tk.ref == to) {
                        target_in_c = true;
                        break;
                    }
                }
            }
            const u32 got = decomp_line_for_rva(&f.a, fi, &out, rva);
            CHECKF(got != NONE && got < out.lines.count, "func %u rva %X returned NONE", fi, rva);
            CHECKF(got > 0, "func %u rva %X fell back to signature line 0", fi, rva);
            if (!exact_hit) ++folded_misses_fixed;
            if (target_in_c) {
                bool got_has_target = false;
                const DecompLine& ln = out.lines.data[got];
                for (u32 k = ln.first_tok; k < ln.first_tok + ln.tok_count && k < out.toks.count; ++k) {
                    const DcTok& tk = out.toks.data[k];
                    if ((tk.kind == DTK_GLOBAL || tk.kind == DTK_STRING || tk.kind == DTK_FUNC || tk.kind == DTK_LABEL) && tk.ref == to) {
                        got_has_target = true;
                        break;
                    }
                }
                CHECKF(got_has_target, "func %u rva %X -> line %u missing target %X", fi, rva, got, to);
                ++token_matched;
            }
        }
    }
    CHECKF(offset_xrefs >= 10, "expected >=10 XREF_OFFSET sites in basic_x64_o2, got %u", offset_xrefs);
    CHECKF(folded_misses_fixed >= 5, "expected folded lea misses fixed, got %u", folded_misses_fixed);
    CHECKF(token_matched >= 5, "expected token-matched xref lines, got %u", token_matched);
    decomp_out_free(&out);
    decomp_free(&d);
    dc_close(&f);
}

TEST(test_decomp_struct_dedup, "decomp struct proposal deduplication") {
    // Win64 function where a1 (rcx) and a2 (rdx) share an identical struct layout ({0: i64, 0x34: i32, 0x58: i64})
    // while a3 (r8) uses a distinct layout ({0: i32, 0x10: i64}): must emit struct_1 + struct_2, never struct_3.
    static const u8 code[] = {
        0x48, 0x8B, 0x01,             // mov rax, [rcx]
        0x4C, 0x63, 0x49, 0x34,       // movsxd r9, dword ptr [rcx+0x34]
        0x4C, 0x01, 0xC8,             // add rax, r9
        0x48, 0x03, 0x41, 0x58,       // add rax, [rcx+0x58]
        0x48, 0x03, 0x02,             // add rax, [rdx]
        0x4C, 0x63, 0x4A, 0x34,       // movsxd r9, dword ptr [rdx+0x34]
        0x4C, 0x01, 0xC8,             // add rax, r9
        0x48, 0x03, 0x42, 0x58,       // add rax, [rdx+0x58]
        0x4D, 0x63, 0x08,             // movsxd r9, dword ptr [r8]
        0x4C, 0x01, 0xC8,             // add rax, r9
        0x49, 0x03, 0x40, 0x10,       // add rax, [r8+0x10]
        0xC3,                         // ret
    };
    LoadOptions lo = {};
    lo.format = FMT_RAW;
    lo.arch = ARCH_X64;
    lo.has_base = true;
    lo.base = 0x140001000ull;
    lo.has_entry = true;
    lo.entry = 0x140001000ull;
    Program p = {};
    char err[128] = "";
    CHECK(program_open_buffer(&p, code, sizeof(code), "sdedup.bin", err, sizeof(err), &lo));
    Analysis a = {};
    CHECK(analysis_run(&p, &a, nullptr));
    CHECK(a.func_count == 1);
    Decompiler d;
    decomp_init(&d, &a, nullptr);
    DecompOut out = {};
    Vec<char> txt = {};
    CHECK(decomp_function(&d, 0, 0, &out));
    decomp_join(&out, &txt);
    CHECKF(txt.data && strstr(txt.data, "struct struct_1 {"), "missing struct_1:\n%s", txt.data ? txt.data : "");
    CHECKF(txt.data && strstr(txt.data, "struct struct_2 {"), "missing struct_2:\n%s", txt.data ? txt.data : "");
    CHECKF(txt.data && !strstr(txt.data, "struct_3"), "duplicate struct_3 emitted:\n%s", txt.data ? txt.data : "");
    CHECKF(txt.data && strstr(txt.data, "struct struct_1 * a1, struct struct_1 * a2, struct struct_2 * a3"),
           "expected a1/a2 to share struct_1 and a3 to use struct_2:\n%s", txt.data ? txt.data : "");
    vec_free(&txt);
    decomp_out_free(&out);
    decomp_free(&d);
    analysis_free(&a);
    program_close(&p);
}

TEST(test_decomp_system, "decomp system dlls") {
    static const char* const files[] = { "C:\\Windows\\System32\\ntdll.dll", "C:\\Windows\\System32\\kernel32.dll",
                                         "C:\\Windows\\SysWOW64\\ntdll.dll", "C:\\Windows\\SysWOW64\\kernel32.dll" };
    static const char* const labels[] = { "ntdll x64", "kernel32 x64", "ntdll x86", "kernel32 x86" };
    for (u32 i = 0; i < ARRAY_COUNT(files); ++i) {
        if (GetFileAttributesA(files[i]) == INVALID_FILE_ATTRIBUTES) continue;
        const u32 failed = decomp_all(files[i], labels[i]);
        CHECKF(!failed, "%s: %u functions failed", labels[i], failed);
    }
}
