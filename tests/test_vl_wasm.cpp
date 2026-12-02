// WebAssembly decompilation (docs/MANAGED.md §2.8 / §3.1 T4, notes docs/notes/mg-t4.md): every function of the wasm
// fixtures goes through the wasm front end (ir/vl_wasm.cpp) and the shared pipeline; content checks on the C fixture
// (wasm_basic.c built at -O0 / -O1 -g / -O2 / wasm64), the .wat fixtures, and a mutation-fuzz target that decompiles
// every function of a mutated module.
#include "test_vl.h"
#include "managed_fixtures.h"
#include "decomp/decomp.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

struct DcRun {
    Decompiler d;
    DecompOut out;
    Vec<char> text;
    bool ok;
};

// Decompiles function `name` (or address when name is null) into r->text.
bool dc(const Analysis* a, u32 f, DcRun* r) {
    r->ok = f != NONE && decomp_function(&r->d, f, DF_IL_LIFTED | DF_IL_SSA, &r->out);
    if (r->ok) decomp_join(&r->out, &r->text);
    else r->text.count = 0;
    if (!vec_reserve(&r->text, r->text.count + 1)) return false;
    r->text.data[r->text.count] = 0;
    return r->ok;
}

bool has(const DcRun& r, const char* s) { return r.text.data && strstr(r.text.data, s) != nullptr; }

struct Counts {
    u32 funcs, ok, unsupported;
};

// Every bytecode function: decompiles, or fails with a front-end reason (never crashes).
Counts all_funcs(const char* label, const Analysis* a) {
    Counts c = {};
    DcRun r = {};
    if (!decomp_init(&r.d, a, nullptr)) { CHECK(false); return c; }
    for (u32 f = 0; f < a->func_count; ++f) {
        if (isa_is_x86(a->funcs[f].isa)) continue;
        ++c.funcs;
        if (dc(a, f, &r)) {
            ++c.ok;
            CHECKF(r.text.count > 0, "%s: empty output for function %u", label, f);
        } else {
            CHECKF(r.out.warn[0] != 0, "%s: function %u failed without a reason", label, f);
            c.unsupported += strstr(r.out.warn, "unsupported") != nullptr;
        }
    }
    decomp_out_free(&r.out);
    vec_free(&r.text);
    decomp_free(&r.d);
    return c;
}

struct Fx {
    bool built;
    const char* rel;
    u32 min_ok;                     // functions that must decompile
};

const Fx FIXTURES[] = {
    { true, "wasm_basic_o0.wasm", 13 },  { true, "wasm_basic_o2.wasm", 9 },  { true, "wasm_basic_g.wasm", 12 },
    { true, "wasm_basic64_o2.wasm", 9 }, { true, "wasm_basic_stripped.wasm", 9 }, { true, "wasm_tail_mv_o2.wasm", 6 },
    { true, "wasm_atomics_o2.wasm", 4 }, { true, "wasm_simd_o2.wasm", 4 },
    { false, "wasm/wat/mvp.wasm", 9 },    { false, "wasm/wat/bulk_reftypes.wasm", 5 },
    { false, "wasm/wat/exceptions_legacy.wasm", 1 }, { false, "wasm/wat/exceptions_exnref.wasm", 1 },
    { false, "wasm/wat/memory64_multi.wasm", 1 },     { false, "wasm/wat/tail_multivalue.wasm", 5 },
    { false, "wasm/wat/threads.wasm", 1 },            { false, "wasm/wat/simd.wasm", 3 },
    { false, "wasm/wat/relaxed_simd.wasm", 1 },
};

}  // namespace

TEST(test_vl_wasm_all, "wasm decompile: every function of the wasm fixtures") {
    for (const Fx& x : FIXTURES) {
        char path[512];
        const char* p = x.built ? fixture_path(x.rel, path, sizeof(path)) : mgfx_path(x.rel, path, sizeof(path));
        VlLoaded l;
        if (!vl_load(&l, p, x.rel)) { vl_unload(&l); continue; }
        const Counts c = all_funcs(x.rel, &l.a);
        CHECKF(c.ok >= x.min_ok, "%s: %u of %u functions decompiled (want %u)", x.rel, c.ok, c.funcs, x.min_ok);
        if (g_verbose) printf("  %s: %u / %u (%u unsupported)\n", x.rel, c.ok, c.funcs, c.unsupported);
        vl_unload(&l);
    }
}

TEST(test_vl_wasm_basic, "wasm decompile: wasm_basic.c (-O2 / -O0 / -g) content") {
    char path[512];
    VlLoaded l;
    if (vl_load(&l, fixture_path("wasm_basic_o2.wasm", path, sizeof(path)), "o2.wasm")) {
        DcRun r = {};
        CHECK(decomp_init(&r.d, &l.a, nullptr));
        if (dc(&l.a, vl_func(&l.a, "greet"), &r)) {
            CHECKF(has(r, "host_log(\"hello from peregrine wasm\", 25)"), "greet: %s", r.text.data);
            CHECK(has(r, "void greet(void)"));
        }
        if (dc(&l.a, vl_func(&l.a, "classify"), &r)) {
            CHECKF(has(r, "\"many\"") && has(r, "int classify(int a1)"), "classify: %s", r.text.data);
            CHECKF(has(r, "[a1]"), "classify: table index: %s", r.text.data);
        }
        if (dc(&l.a, vl_func(&l.a, "fib"), &r)) {
            CHECKF(has(r, "__int64 fib(int a1)") && has(r, "fib(a1 - 1)"), "fib: %s", r.text.data);
            CHECK(r.out.nparams == 1 && r.out.ret == RET_INT);
        }
        if (dc(&l.a, vl_func(&l.a, "mix"), &r)) {
            CHECKF(has(r, "double mix(float a1, double a2, __int64 a3, int a4)"), "mix header: %s", r.text.data);
            CHECKF(has(r, "pow(") && has(r, "0.5") && has(r, "host_time()") && has(r, "/ 3.0"), "mix: %s", r.text.data);
        }
        if (dc(&l.a, vl_func(&l.a, "grow"), &r))
            CHECKF(has(r, "__builtin_wasm_memory_grow(0, a1)") && has(r, "__builtin_wasm_memory_size(0)"), "grow: %s", r.text.data);
        if (dc(&l.a, vl_func(&l.a, "apply"), &r)) CHECKF(has(r, "switch (a1 & 3)"), "apply: %s", r.text.data);
        if (dc(&l.a, vl_func(&l.a, "checksum"), &r)) {
            CHECKF(has(r, "0x811C9DC5") && has(r, "0x1000193"), "checksum: %s", r.text.data);
            CHECK(r.out.il[0].count > 0 && r.out.il[1].count > 0);
        }
        if (dc(&l.a, vl_func(&l.a, "sum_matrix"), &r)) CHECKF(has(r, "& 255") && has(r, "return v"), "sum_matrix: %s", r.text.data);
        decomp_out_free(&r.out);
        vec_free(&r.text);
        decomp_free(&r.d);
    }
    vl_unload(&l);
    {   // -g through the CLI: parameter names and types from DWARF (the type database's prototypes)
        bool ok;
        char* t = vl_cmd(fixture_path("wasm_basic_g.wasm", path, sizeof(path)), "decompile checksum", &ok);
        CHECKF(ok && t && strstr(t, "checksum(const unsigned char *") && strstr(t, "int n") && strstr(t, "--n"), "checksum -g: %s", t ? t : "");
        free(t);
        t = vl_cmd(path, "decompile classify", &ok);
        CHECKF(ok && t && strstr(t, "classify(int x)") && strstr(t, "\"many\""), "classify -g: %s", t ? t : "");
        free(t);
    }
    if (vl_load(&l, fixture_path("wasm_basic_o0.wasm", path, sizeof(path)), "o0.wasm")) {
        DcRun r = {};
        CHECK(decomp_init(&r.d, &l.a, nullptr));
        // -O0: the shadow stack (__stack_pointer frame) becomes frame offsets, its slots plain variables
        if (dc(&l.a, vl_func(&l.a, "fib"), &r))
            CHECKF(has(r, "fib(a1 - 2)") && !has(r, "__stack_pointer") && !has(r, "*("), "fib -O0: %s", r.text.data);
        if (dc(&l.a, vl_func(&l.a, "sum_matrix"), &r))
            CHECKF(has(r, "for (int ") && has(r, "& 255") && !has(r, "__stack_pointer"), "sum_matrix -O0: %s", r.text.data);
        if (dc(&l.a, vl_func(&l.a, "checksum"), &r))
            CHECKF(has(r, "(unsigned int)*(unsigned __int8 *)(a1 + ") && has(r, "0x1000193"), "checksum -O0: %s", r.text.data);
        decomp_out_free(&r.out);
        vec_free(&r.text);
        decomp_free(&r.d);
    }
    vl_unload(&l);
}

TEST(test_vl_wasm_wat, "wasm decompile: .wat fixtures (globals, bulk memory, atomics, tail calls)") {
    char path[512];
    VlLoaded l;
    if (vl_load(&l, mgfx_path("wasm/wat/mvp.wasm", path, sizeof(path)), "mvp.wasm")) {
        DcRun r = {};
        CHECK(decomp_init(&r.d, &l.a, nullptr));
        if (dc(&l.a, vl_func(&l.a, "call_log"), &r)) CHECKF(has(r, "log(p, len)") && has(r, "mut_counter++"), "call_log: %s", r.text.data);
        decomp_out_free(&r.out);
        vec_free(&r.text);
        decomp_free(&r.d);
    }
    vl_unload(&l);
    if (vl_load(&l, mgfx_path("wasm/wat/bulk_reftypes.wasm", path, sizeof(path)), "bulk.wasm")) {
        DcRun r = {};
        CHECK(decomp_init(&r.d, &l.a, nullptr));
        if (dc(&l.a, vl_func(&l.a, "bulk"), &r)) CHECKF(has(r, "memmove(dst") && has(r, "memset(dst, 170, n)"), "bulk: %s", r.text.data);
        decomp_out_free(&r.out);
        vec_free(&r.text);
        decomp_free(&r.d);
    }
    vl_unload(&l);
    if (vl_load(&l, fixture_path("wasm_atomics_o2.wasm", path, sizeof(path)), "atomics.wasm")) {
        DcRun r = {};
        CHECK(decomp_init(&r.d, &l.a, nullptr));
        if (dc(&l.a, vl_func(&l.a, "cas"), &r)) CHECKF(has(r, "__atomic_compare_exchange("), "cas: %s", r.text.data);
        decomp_out_free(&r.out);
        vec_free(&r.text);
        decomp_free(&r.d);
    }
    vl_unload(&l);
    if (vl_load(&l, fixture_path("wasm_simd_o2.wasm", path, sizeof(path)), "simd.wasm")) {
        DcRun r = {};
        CHECK(decomp_init(&r.d, &l.a, nullptr));
        if (dc(&l.a, vl_func(&l.a, "add4"), &r))
            CHECKF(has(r, "f32x4.add(f32x4.mul(") && has(r, "v128.store(") && has(r, "v128_t "), "add4: %s", r.text.data);
        if (dc(&l.a, vl_func(&l.a, "dot"), &r)) CHECKF(has(r, "i32x4.dot_i16x8_s(") && has(r, "i32x4.extract_lane("), "dot: %s", r.text.data);
        decomp_out_free(&r.out);
        vec_free(&r.text);
        decomp_free(&r.d);
    }
    vl_unload(&l);
}

namespace {

u8* wasm_seed(u64* size) {
    char path[512];
    return mgfx_read(fixture_path("wasm_basic_o2.wasm", path, sizeof(path)), size);
}

// Mutated module: load, analyse, decompile every bytecode function.
void wasm_dc_run(const u8* data, u64 size) {
    Program p;
    char err[256];
    if (!program_open_buffer(&p, data, size, "fuzz.wasm", err, sizeof(err))) return;
    Analysis a;
    if (analysis_run(&p, &a, nullptr)) {
        Decompiler d;
        if (decomp_init(&d, &a, nullptr)) {
            DecompOut out = {};
            for (u32 f = 0; f < a.func_count && f < 64; ++f)
                if (!isa_is_x86(a.funcs[f].isa)) decomp_function(&d, f, DF_IL_LIFTED, &out);
            decomp_out_free(&out);
            decomp_free(&d);
        }
        analysis_free(&a);
    }
    program_close(&p);
}

}  // namespace

FUZZ_TARGET(s_fuzz_vl_wasm, "wasm decompile", wasm_seed, wasm_dc_run);

namespace {
u8* wasm_simd_seed(u64* size) {
    char path[512];
    return mgfx_read(fixture_path("wasm_simd_o2.wasm", path, sizeof(path)), size);
}
}  // namespace

FUZZ_TARGET(s_fuzz_vl_wasm_simd, "wasm decompile (SIMD)", wasm_simd_seed, wasm_dc_run);
