// Unit tests for Wave 3A: shared bytecode AnalysisOptions edits, Wasm entry loop prologue, element-segment
// call_indirect + WINIT_REF_NULL preservation, stripped __stack_pointer detection, multi-memory / passive /
// __heap_base / __memory_base data segments, SIMD folding (wasm_post_ssa), try_table / EH lifting, Source Map v3
// VLQ parser, external DWARF buffer extraction, DW_OP_WASM_location, and DWARF file-scope globals.
#include "test.h"
#include "analysis/analysis.h"
#include "analysis/program.h"
#include "core/arena.h"
#include "core/vec.h"
#include "db/an_cache.h"
#include "dbg/dwarf/consts.h"
#include "dbg/dwarf/dwarf.h"
#include "dbg/dwarf/elf_sections.h"
#include "decomp/decomp.h"
#include "fmt/vm/wasm.h"
#include "fmt/vm/wasm_sourcemap.h"
#include "ir/vl.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

// ---- compact Wasm binary builder ----

void w_u8(Vec<u8>* v, u8 b) { vec_push(v, b); }

void w_bytes(Vec<u8>* v, const void* p, u32 n) {
    const u8* b = (const u8*)p;
    for (u32 i = 0; i < n; ++i) vec_push(v, b[i]);
}

void w_uleb(Vec<u8>* v, u64 x) {
    do {
        u8 b = (u8)(x & 0x7F);
        x >>= 7;
        if (x) b |= 0x80;
        vec_push(v, b);
    } while (x);
}

void w_sleb(Vec<u8>* v, i64 x) {
    bool more = true;
    while (more) {
        u8 b = (u8)(x & 0x7F);
        x >>= 7;
        const bool sign = (b & 0x40) != 0;
        if ((x == 0 && !sign) || (x == -1 && sign)) more = false;
        else b |= 0x80;
        vec_push(v, b);
    }
}

void w_u32le(Vec<u8>* v, u32 x) {
    w_u8(v, (u8)x);
    w_u8(v, (u8)(x >> 8));
    w_u8(v, (u8)(x >> 16));
    w_u8(v, (u8)(x >> 24));
}

void w_str(Vec<u8>* v, const char* s) {
    const u32 n = (u32)strlen(s);
    w_uleb(v, n);
    w_bytes(v, s, n);
}

void w_hdr(Vec<u8>* mod) {
    static const u8 H[8] = { 0, 'a', 's', 'm', 1, 0, 0, 0 };
    w_bytes(mod, H, 8);
}

void w_sec(Vec<u8>* mod, u8 id, const Vec<u8>& payload) {
    w_u8(mod, id);
    w_uleb(mod, payload.count);
    w_bytes(mod, payload.data, payload.count);
}

void w_custom_sec(Vec<u8>* mod, const char* name, const u8* data, u32 size) {
    Vec<u8> p = {};
    w_str(&p, name);
    w_bytes(&p, data, size);
    w_sec(mod, 0, p);
    vec_free(&p);
}

void w_func_body(Vec<u8>* bodies, const u8* locals_and_code, u32 size) {
    w_uleb(bodies, size);
    w_bytes(bodies, locals_and_code, size);
}

struct ExtRun {
    Program p;
    Analysis a;
    bool open_ok;
    bool an_ok;
};

bool ext_open(ExtRun* r, const Vec<u8>& mod, const char* name, const AnalysisOptions* opts = nullptr) {
    *r = {};
    char err[256];
    r->open_ok = program_open_buffer(&r->p, mod.data, mod.count, name, err, sizeof(err));
    CHECKF(r->open_ok, "%s: %s", name, err);
    if (!r->open_ok) return false;
    r->an_ok = analysis_run(&r->p, &r->a, nullptr, opts);
    CHECK(r->an_ok);
    return r->an_ok;
}

void ext_close(ExtRun* r) {
    if (r->an_ok) analysis_free(&r->a);
    if (r->open_ok) program_close(&r->p);
}

bool ext_decomp(const Analysis* a, u32 func, Vec<char>* text, DecompOut* out_opt = nullptr) {
    Decompiler d = {};
    if (!decomp_init(&d, a, nullptr)) return false;
    DecompOut local_out = {};
    DecompOut* out = out_opt ? out_opt : &local_out;
    const bool ok = decomp_function(&d, func, DF_IL_LIFTED | DF_IL_SSA, out);
    if (text) {
        text->count = 0;
        if (ok) decomp_join(out, text);
        vec_push(text, '\0');
    }
    if (!out_opt) decomp_out_free(&local_out);
    decomp_free(&d);
    return ok;
}

u32 b64_enc(const u8* d, u32 n, char* out) {
    static const char A[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    u32 o = 0;
    for (u32 i = 0; i < n; i += 3) {
        const u32 v = (u32)d[i] << 16 | (i + 1 < n ? (u32)d[i + 1] << 8 : 0) | (i + 2 < n ? d[i + 2] : 0);
        out[o++] = A[(v >> 18) & 63];
        out[o++] = A[(v >> 12) & 63];
        out[o++] = i + 1 < n ? A[(v >> 6) & 63] : '=';
        out[o++] = i + 2 < n ? A[v & 63] : '=';
    }
    out[o] = 0;
    return o;
}

// ---- minimal DWARF v4 builder for testing DW_OP_WASM_location + file-scope globals ----

void dw_build_wasm_test(Vec<u8>* info, Vec<u8>* abbrev, Vec<u8>* strtab, u32 func_lo, u32 func_hi,
                        bool with_globals) {
    // .debug_str: offset 0 = ""
    w_u8(strtab, 0);
    auto add_str = [&](const char* s) -> u32 {
        const u32 off = strtab->count;
        w_bytes(strtab, s, (u32)strlen(s) + 1);
        return off;
    };
    const u32 s_cu = add_str("test.c");
    const u32 s_int = add_str("int");
    const u32 s_fn = add_str("dw_fn");
    const u32 s_loc0 = add_str("my_param");
    const u32 s_loc1 = add_str("my_local");
    const u32 s_g1 = add_str("wasm_g1");
    const u32 s_stk = add_str("wasm_stk");
    const u32 s_g3 = add_str("wasm_g3_off");
    const u32 s_global = add_str("g_counter");

    // .debug_abbrev:
    // code 1: DW_TAG_compile_unit (children=1): name(strp), low_pc(addr), high_pc(data4)
    w_uleb(abbrev, 1); w_uleb(abbrev, DW_TAG_compile_unit); w_u8(abbrev, 1);
    w_uleb(abbrev, DW_AT_name); w_uleb(abbrev, DW_FORM_strp);
    w_uleb(abbrev, DW_AT_low_pc); w_uleb(abbrev, DW_FORM_addr);
    w_uleb(abbrev, DW_AT_high_pc); w_uleb(abbrev, DW_FORM_data4);
    w_uleb(abbrev, 0); w_uleb(abbrev, 0);
    // code 2: DW_TAG_base_type (children=0): name(strp), byte_size(data1), encoding(data1)
    w_uleb(abbrev, 2); w_uleb(abbrev, DW_TAG_base_type); w_u8(abbrev, 0);
    w_uleb(abbrev, DW_AT_name); w_uleb(abbrev, DW_FORM_strp);
    w_uleb(abbrev, DW_AT_byte_size); w_uleb(abbrev, DW_FORM_data1);
    w_uleb(abbrev, DW_AT_encoding); w_uleb(abbrev, DW_FORM_data1);
    w_uleb(abbrev, 0); w_uleb(abbrev, 0);
    // code 3: DW_TAG_variable (children=0): name(strp), type(ref4), location(exprloc)
    w_uleb(abbrev, 3); w_uleb(abbrev, DW_TAG_variable); w_u8(abbrev, 0);
    w_uleb(abbrev, DW_AT_name); w_uleb(abbrev, DW_FORM_strp);
    w_uleb(abbrev, DW_AT_type); w_uleb(abbrev, DW_FORM_ref4);
    w_uleb(abbrev, DW_AT_location); w_uleb(abbrev, DW_FORM_exprloc);
    w_uleb(abbrev, 0); w_uleb(abbrev, 0);
    // code 4: DW_TAG_subprogram (children=1): name(strp), low_pc(addr), high_pc(data4)
    w_uleb(abbrev, 4); w_uleb(abbrev, DW_TAG_subprogram); w_u8(abbrev, 1);
    w_uleb(abbrev, DW_AT_name); w_uleb(abbrev, DW_FORM_strp);
    w_uleb(abbrev, DW_AT_low_pc); w_uleb(abbrev, DW_FORM_addr);
    w_uleb(abbrev, DW_AT_high_pc); w_uleb(abbrev, DW_FORM_data4);
    w_uleb(abbrev, 0); w_uleb(abbrev, 0);
    // code 5: DW_TAG_formal_parameter (children=0): name(strp), type(ref4), location(exprloc)
    w_uleb(abbrev, 5); w_uleb(abbrev, DW_TAG_formal_parameter); w_u8(abbrev, 0);
    w_uleb(abbrev, DW_AT_name); w_uleb(abbrev, DW_FORM_strp);
    w_uleb(abbrev, DW_AT_type); w_uleb(abbrev, DW_FORM_ref4);
    w_uleb(abbrev, DW_AT_location); w_uleb(abbrev, DW_FORM_exprloc);
    w_uleb(abbrev, 0); w_uleb(abbrev, 0);
    w_uleb(abbrev, 0);

    // .debug_info: DWARF v4 32-bit unit, addr_size = 4
    Vec<u8> unit = {};
    w_u8(&unit, 4); w_u8(&unit, 0);                 // version 4
    w_u32le(&unit, 0);                              // abbrev_off = 0
    w_u8(&unit, 4);                                 // addr_size = 4
    // CU DIE (unit offset 7 + 4 = 11)
    w_uleb(&unit, 1);
    w_u32le(&unit, s_cu);
    w_u32le(&unit, func_lo);
    w_u32le(&unit, func_hi - func_lo);
    // base_type DIE ("int")
    const u32 int_ref = 4 + unit.count;             // unit-relative offset (including 4-byte length field)
    w_uleb(&unit, 2);
    w_u32le(&unit, s_int);
    w_u8(&unit, 4);
    w_u8(&unit, 5);                                 // DW_ATE_signed
    // File-scope global variable with DW_OP_addr 0x1000
    if (with_globals) {
        w_uleb(&unit, 3);
        w_u32le(&unit, s_global);
        w_u32le(&unit, int_ref);
        const u8 loc[] = { DW_OP_addr, 0x00, 0x10, 0x00, 0x00 };
        w_uleb(&unit, sizeof(loc));
        w_bytes(&unit, loc, sizeof(loc));
    }
    // Subprogram DIE
    w_uleb(&unit, 4);
    w_u32le(&unit, s_fn);
    w_u32le(&unit, func_lo);
    w_u32le(&unit, func_hi - func_lo);
    // Param 0: DW_OP_WASM_location(0=local, 0); DW_OP_stack_value
    {
        w_uleb(&unit, 5);
        w_u32le(&unit, s_loc0);
        w_u32le(&unit, int_ref);
        const u8 loc[] = { DW_OP_WASM_location, 0, 0, DW_OP_stack_value };
        w_uleb(&unit, sizeof(loc));
        w_bytes(&unit, loc, sizeof(loc));
    }
    // Local 1: DW_OP_WASM_location(0=local, 1); DW_OP_stack_value
    {
        w_uleb(&unit, 3);
        w_u32le(&unit, s_loc1);
        w_u32le(&unit, int_ref);
        const u8 loc[] = { DW_OP_WASM_location, 0, 1, DW_OP_stack_value };
        w_uleb(&unit, sizeof(loc));
        w_bytes(&unit, loc, sizeof(loc));
    }
    // Wasm global (kind 1 uleb): DW_OP_WASM_location(1, 2); DW_OP_stack_value
    {
        w_uleb(&unit, 3);
        w_u32le(&unit, s_g1);
        w_u32le(&unit, int_ref);
        const u8 loc[] = { DW_OP_WASM_location, 1, 2, DW_OP_stack_value };
        w_uleb(&unit, sizeof(loc));
        w_bytes(&unit, loc, sizeof(loc));
    }
    // Wasm operand stack (kind 2 uleb): DW_OP_WASM_location(2, 3); DW_OP_stack_value
    {
        w_uleb(&unit, 3);
        w_u32le(&unit, s_stk);
        w_u32le(&unit, int_ref);
        const u8 loc[] = { DW_OP_WASM_location, 2, 3, DW_OP_stack_value };
        w_uleb(&unit, sizeof(loc));
        w_bytes(&unit, loc, sizeof(loc));
    }
    // Wasm global u32 (kind 3) + DW_OP_plus_uconst 12 + DW_OP_stack_value
    {
        w_uleb(&unit, 3);
        w_u32le(&unit, s_g3);
        w_u32le(&unit, int_ref);
        const u8 loc[] = { DW_OP_WASM_location, 3, 5, 0, 0, 0, DW_OP_plus_uconst, 12, DW_OP_stack_value };
        w_uleb(&unit, sizeof(loc));
        w_bytes(&unit, loc, sizeof(loc));
    }
    w_u8(&unit, 0);                                 // end subprogram children
    w_u8(&unit, 0);                                 // end CU children

    w_u32le(info, unit.count);
    w_bytes(info, unit.data, unit.count);
    vec_free(&unit);
}

}  // namespace

// ---- 1. Shared Bytecode AnalysisOptions edits (A.1.1) ----

TEST(test_wasm_user_edits, "wasm: AnalysisOptions deleted/data/strings/funcs on bytecode") {
    // Module with 2 functions (f0, f1) and 1 memory with active data ("abcde\0hello_user\0")
    Vec<u8> mod = {}, t = {}, fn = {}, mem = {}, code = {}, data = {};
    w_hdr(&mod);
    // type 0: () -> i32
    w_uleb(&t, 1); w_u8(&t, 0x60); w_uleb(&t, 0); w_uleb(&t, 1); w_u8(&t, 0x7F);
    w_sec(&mod, WSEC_TYPE, t);
    // 2 defined functions
    w_uleb(&fn, 2); w_uleb(&fn, 0); w_uleb(&fn, 0);
    w_sec(&mod, WSEC_FUNCTION, fn);
    // memory 0: min 1 page
    w_uleb(&mem, 1); w_u8(&mem, 0); w_uleb(&mem, 1);
    w_sec(&mod, WSEC_MEMORY, mem);
    // code: f0 = nop; nop; i32.const 1; end;  f1 = i32.const 2; end
    w_uleb(&code, 2);
    const u8 body0[] = { 0, 0x01, 0x01, 0x41, 0x01, 0x0B };
    const u8 body1[] = { 0, 0x41, 0x02, 0x0B };
    w_func_body(&code, body0, sizeof(body0));
    w_func_body(&code, body1, sizeof(body1));
    w_sec(&mod, WSEC_CODE, code);
    // data: at linear offset 16: "raw\0XY\0" (short strings not auto-detected since <4 chars)
    w_uleb(&data, 1);
    w_u8(&data, 0); w_u8(&data, 0x41); w_sleb(&data, 16); w_u8(&data, 0x0B);
    const u8 payload[] = { 'r', 'a', 'w', 0, 'X', 'Y', 0 };
    w_uleb(&data, sizeof(payload));
    w_bytes(&data, payload, sizeof(payload));
    w_sec(&mod, WSEC_DATA, data);

    ExtRun base;
    if (ext_open(&base, mod, "user_edits.wasm")) {
        const WasmInfo* w = wasm_info_of(&base.p.img);
        CHECK(w && base.a.func_count == 2);
        const Rva f0_rva = base.a.funcs[0].start;
        const Rva f1_rva = base.a.funcs[1].start;
        const Rva f0_end = base.a.funcs[0].end;
        const Rva str_rva = w->mem_base + 16;

        // 1) Delete f0 and create a user function inside f0 at f0_rva + 2 (i32.const 1; end), mark byte f1_rva as data,
        //    and define a user string at str_rva ("raw", 3 bytes).
        const Rva del[] = { f0_rva };
        const AnalysisRange dr[] = { { f1_rva, 1 } };
        const AnalysisRange sr[] = { { str_rva, 4 } };
        const UserFuncHint ufh[] = { { f0_rva + 2, f0_end } };
        AnalysisOptions opts = {};
        opts.deleted = del; opts.deleted_count = 1;
        opts.data = dr; opts.data_count = 1;
        opts.strings = sr; opts.string_count = 1;
        opts.funcs = ufh; opts.func_count = 1;

        // Verify an_cache_key changes when AnalysisOptions change on bytecode-only images.
        u8 k0[32], k1[32];
        an_cache_key(&base.p, nullptr, k0);
        an_cache_key(&base.p, &opts, k1);
        CHECK(memcmp(k0, k1, 32) != 0);

        Analysis edited = {};
        CHECK(analysis_run(&base.p, &edited, nullptr, &opts));
        CHECK(an_func_at(&edited, f0_rva) == NONE);
        CHECK(an_func_at(&edited, f1_rva) == NONE);
        CHECK((edited.bytes[f1_rva] & BF_DATA) != 0 && (edited.bytes[f1_rva] & BF_CODE) == 0);
        const u32 uf = an_func_at(&edited, f0_rva + 2);
        CHECK(uf != NONE && (edited.funcs[uf].flags & FN_USER) != 0 && edited.funcs[uf].isa == ISA_WASM);
        const u32 si = an_string_at(&edited, str_rva);
        CHECK(si != NONE && edited.strings[si].len == 3 && (edited.bytes[str_rva] & BF_STRING) != 0);
        // vl_wasm handles vm_method_starting == VM_NONE gracefully (fails cleanly, never crashes).
        if (uf != NONE) {
            DecompOut dout = {};
            Vec<char> txt = {};
            const bool ok = ext_decomp(&edited, uf, &txt, &dout);
            CHECK(!ok && dout.warn[0] != 0);
            decomp_out_free(&dout);
            vec_free(&txt);
        }
        analysis_free(&edited);
    }
    ext_close(&base);
    vec_free(&mod); vec_free(&t); vec_free(&fn); vec_free(&mem); vec_free(&code); vec_free(&data);
}

// ---- 2. Loop at entry block: prologue zero-inits (A.1.2) ----

TEST(test_wasm_loop_entry_prologue, "wasm: entry local zero-inits hoisted before loop-header entry") {
    // func (param i32) (result i32) (local i32):
    //   loop
    //     local.get 1; i32.const 1; i32.add; local.tee 1
    //     local.get 0; i32.lt_s; br_if 0
    //   end
    //   local.get 1; end
    Vec<u8> mod = {}, t = {}, fn = {}, code = {};
    w_hdr(&mod);
    w_uleb(&t, 1); w_u8(&t, 0x60); w_uleb(&t, 1); w_u8(&t, 0x7F); w_uleb(&t, 1); w_u8(&t, 0x7F);
    w_sec(&mod, WSEC_TYPE, t);
    w_uleb(&fn, 1); w_uleb(&fn, 0);
    w_sec(&mod, WSEC_FUNCTION, fn);
    w_uleb(&code, 1);
    const u8 body[] = {
        1, 1, 0x7F,                         // 1 declared i32 local (local 1)
        0x03, 0x40,                         // loop (void) at instruction 0!
        0x20, 1, 0x41, 1, 0x6A, 0x22, 1,    // local.get 1; i32.const 1; i32.add; local.tee 1
        0x20, 0, 0x48, 0x0D, 0,             // local.get 0; i32.lt_s; br_if 0
        0x0B,                               // end loop
        0x20, 1, 0x0B                       // local.get 1; end
    };
    w_func_body(&code, body, sizeof(body));
    w_sec(&mod, WSEC_CODE, code);

    ExtRun r;
    if (ext_open(&r, mod, "loop_entry.wasm")) {
        CHECK(r.a.func_count == 1);
        Decompiler d = {};
        CHECK(decomp_init(&d, &r.a, nullptr));
        PirFunc f = {};
        CHECK(vl_lift(&f, &d, 0));
        // Synthetic prologue block created before the looping entry block.
        CHECK(f.blocks.count > r.a.funcs[0].block_count);
        CHECK((f.blocks.data[f.entry].flags & PB_SYNTH) != 0);
        pir_free(&f);
        decomp_free(&d);

        Vec<char> txt = {};
        CHECK(ext_decomp(&r.a, 0, &txt));
        CHECKF(txt.data && (strstr(txt.data, "while") != nullptr || strstr(txt.data, "do") != nullptr ||
                            strstr(txt.data, "for") != nullptr),
               "loop_entry: %s", txt.data ? txt.data : "");
        vec_free(&txt);
    }
    ext_close(&r);
    vec_free(&mod); vec_free(&t); vec_free(&fn); vec_free(&code);
}

// ---- 3. Element-segment call_indirect + WINIT_REF_NULL preservation (A.2.4) ----

TEST(test_wasm_elem_call_indirect, "wasm: WINIT_REF_NULL holes, table map, call_indirect resolution") {
    // Types: 0 = (i32) -> i32, 1 = (i32, i32) -> i32
    // Funcs: f0 (type 0: add 10), f1 (type 0: add 20), f2 (type 1: add a+b),
    //        f3 (type 0: constant call_indirect slot 2 -> f1),
    //        f4 (type 1: dynamic call_indirect(type 0, table 0, idx=p1, arg=p0))
    // Element segment (flags = 4: active table 0, exprs): offset 0 -> [ref.func 0, ref.null func, ref.func 1, ref.func 2]
    Vec<u8> mod = {}, t = {}, fn = {}, tbl = {}, exp = {}, elem = {}, code = {};
    w_hdr(&mod);
    w_uleb(&t, 2);
    w_u8(&t, 0x60); w_uleb(&t, 1); w_u8(&t, 0x7F); w_uleb(&t, 1); w_u8(&t, 0x7F);
    w_u8(&t, 0x60); w_uleb(&t, 2); w_u8(&t, 0x7F); w_u8(&t, 0x7F); w_uleb(&t, 1); w_u8(&t, 0x7F);
    w_sec(&mod, WSEC_TYPE, t);
    w_uleb(&fn, 5); w_uleb(&fn, 0); w_uleb(&fn, 0); w_uleb(&fn, 1); w_uleb(&fn, 0); w_uleb(&fn, 1);
    w_sec(&mod, WSEC_FUNCTION, fn);
    w_uleb(&tbl, 1); w_u8(&tbl, 0x70); w_u8(&tbl, 0); w_uleb(&tbl, 4);
    w_sec(&mod, WSEC_TABLE, tbl);
    w_uleb(&exp, 5);
    w_str(&exp, "f_ten"); w_u8(&exp, WEXT_FUNC); w_uleb(&exp, 0);
    w_str(&exp, "f_twenty"); w_u8(&exp, WEXT_FUNC); w_uleb(&exp, 1);
    w_str(&exp, "f_other"); w_u8(&exp, WEXT_FUNC); w_uleb(&exp, 2);
    w_str(&exp, "call_const"); w_u8(&exp, WEXT_FUNC); w_uleb(&exp, 3);
    w_str(&exp, "call_dyn"); w_u8(&exp, WEXT_FUNC); w_uleb(&exp, 4);
    w_sec(&mod, WSEC_EXPORT, exp);
    // Element segment flags=4 (active, table 0, exprs)
    w_uleb(&elem, 1);
    w_uleb(&elem, 4);
    w_u8(&elem, 0x41); w_sleb(&elem, 0); w_u8(&elem, 0x0B);     // offset 0
    w_uleb(&elem, 4);                                            // 4 items
    w_u8(&elem, 0xD2); w_uleb(&elem, 0); w_u8(&elem, 0x0B);     // slot 0: ref.func 0
    w_u8(&elem, 0xD0); w_u8(&elem, 0x70); w_u8(&elem, 0x0B);    // slot 1: ref.null func (hole!)
    w_u8(&elem, 0xD2); w_uleb(&elem, 1); w_u8(&elem, 0x0B);     // slot 2: ref.func 1
    w_u8(&elem, 0xD2); w_uleb(&elem, 2); w_u8(&elem, 0x0B);     // slot 3: ref.func 2 (different type!)
    w_sec(&mod, WSEC_ELEMENT, elem);
    w_uleb(&code, 5);
    const u8 b0[] = { 0, 0x20, 0, 0x41, 10, 0x6A, 0x0B };
    const u8 b1[] = { 0, 0x20, 0, 0x41, 20, 0x6A, 0x0B };
    const u8 b2[] = { 0, 0x20, 0, 0x20, 1, 0x6A, 0x0B };
    const u8 b3[] = { 0, 0x20, 0, 0x41, 2, 0x11, 0, 0, 0x0B };          // call_indirect type 0 table 0 slot 2
    const u8 b4[] = { 0, 0x20, 0, 0x20, 1, 0x11, 0, 0, 0x0B };          // call_indirect type 0 table 0 dynamic idx
    w_func_body(&code, b0, sizeof(b0));
    w_func_body(&code, b1, sizeof(b1));
    w_func_body(&code, b2, sizeof(b2));
    w_func_body(&code, b3, sizeof(b3));
    w_func_body(&code, b4, sizeof(b4));
    w_sec(&mod, WSEC_CODE, code);

    ExtRun r;
    if (ext_open(&r, mod, "call_indirect.wasm")) {
        const WasmInfo* w = wasm_info_of(&r.p.img);
        CHECK(w != nullptr);
        if (w) {
            // Slot indices preserved across ref.null hole!
            CHECK(wasm_table_func(w, 0, 0) == 0);
            CHECK(wasm_table_func(w, 0, 1) == VM_NONE);
            CHECK(wasm_table_func(w, 0, 2) == 1);
            CHECK(wasm_table_func(w, 0, 3) == 2);
            CHECK(wasm_table_func(w, 0, 4) == VM_NONE);
            // Xrefs from call_dyn (func 4) should reach f_ten and f_twenty (type 0), NOT f_other (type 1).
            const Rva f0_rva = r.a.funcs[0].start;
            const Rva f1_rva = r.a.funcs[1].start;
            const Rva f2_rva = r.a.funcs[2].start;
            u32 first = 0;
            bool xr0 = false, xr1 = false, xr2 = false;
            const Rva dyn_call_site = r.a.funcs[4].start + 4;   // local.get 0 (2B), local.get 1 (2B), call_indirect
            const u32 nx = an_xrefs_from(&r.a, dyn_call_site, &first);
            for (u32 i = 0; i < nx; ++i) {
                const Xref& x = r.a.xrefs[r.a.xrefs_by_from[first + i]];
                if (x.kind == XREF_CALL) {
                    xr0 |= x.to == f0_rva;
                    xr1 |= x.to == f1_rva;
                    xr2 |= x.to == f2_rva;
                }
            }
            CHECKF(xr0 && xr1 && !xr2, "xrefs: f0=%d f1=%d f2=%d", xr0, xr1, xr2);

            // Constant call_indirect resolves to direct call to f_twenty!
            Vec<char> txt = {};
            CHECK(ext_decomp(&r.a, 3, &txt));
            CHECKF(txt.data && strstr(txt.data, "f_twenty(") != nullptr && !strstr(txt.data, "__table_get"),
                   "call_const: %s", txt.data ? txt.data : "");

            // Dynamic call_indirect emits PirIndirect targets (f_ten, f_twenty).
            DecompOut dout = {};
            CHECK(ext_decomp(&r.a, 4, &txt, &dout));
            CHECK(dout.indirect.count == 1 && dout.indirect.data[0].is_call && dout.targets.count == 2);
            decomp_out_free(&dout);
            vec_free(&txt);
        }
    }
    ext_close(&r);
    vec_free(&mod); vec_free(&t); vec_free(&fn); vec_free(&tbl); vec_free(&exp); vec_free(&elem); vec_free(&code);
}

// ---- 4. Stripped __stack_pointer heuristic (A.2.3) ----

TEST(test_wasm_stripped_sp, "wasm: stripped __stack_pointer detection (-O2 and clang -O0)") {
    Vec<u8> mod = {}, t = {}, fn = {}, mem = {}, glob = {}, code = {};
    w_hdr(&mod);
    w_uleb(&t, 1); w_u8(&t, 0x60); w_uleb(&t, 1); w_u8(&t, 0x7F); w_uleb(&t, 1); w_u8(&t, 0x7F);
    w_sec(&mod, WSEC_TYPE, t);
    w_uleb(&fn, 2); w_uleb(&fn, 0); w_uleb(&fn, 0);
    w_sec(&mod, WSEC_FUNCTION, fn);
    w_uleb(&mem, 1); w_u8(&mem, 0); w_uleb(&mem, 2);
    w_sec(&mod, WSEC_MEMORY, mem);
    // global 0: mut i32 = 1 (decoy), global 1: mut i32 = 0x10000 (stripped __stack_pointer)
    w_uleb(&glob, 2);
    w_u8(&glob, 0x7F); w_u8(&glob, 1); w_u8(&glob, 0x41); w_sleb(&glob, 1); w_u8(&glob, 0x0B);
    w_u8(&glob, 0x7F); w_u8(&glob, 1); w_u8(&glob, 0x41); w_sleb(&glob, 0x10000); w_u8(&glob, 0x0B);
    w_sec(&mod, WSEC_GLOBAL, glob);
    w_uleb(&code, 2);
    // func 0 (-O2 style): sp = g1 - 16; g1 = sp; [sp+12] = p0; r = [sp+12] + 1; g1 = sp + 16; return r
    const u8 b0[] = {
        1, 1, 0x7F,                                     // local 1 (sp)
        0x23, 1, 0x41, 16, 0x6B, 0x22, 1, 0x24, 1,      // global.get 1; i32.const 16; sub; local.tee 1; global.set 1
        0x20, 1, 0x20, 0, 0x36, 2, 12,                  // local.get 1; local.get 0; i32.store offset=12
        0x20, 1, 0x28, 2, 12, 0x41, 1, 0x6A,            // local.get 1; i32.load offset=12; i32.const 1; i32.add
        0x20, 1, 0x41, 16, 0x6A, 0x24, 1,               // local.get 1; i32.const 16; add; global.set 1
        0x0B
    };
    // func 1 (clang -O0 multi-local style): L1=g1; L2=16; L3=L1-L2; g1=L3; ...; L4=16; L5=L3+L4; g1=L5
    const u8 b1[] = {
        1, 5, 0x7F,                                     // locals 1..5
        0x23, 1, 0x21, 1,                               // global.get 1; local.set 1
        0x41, 16, 0x21, 2,                              // i32.const 16; local.set 2
        0x20, 1, 0x20, 2, 0x6B, 0x21, 3,                // local.get 1; local.get 2; sub; local.set 3
        0x20, 3, 0x24, 1,                               // local.get 3; global.set 1
        0x20, 3, 0x20, 0, 0x36, 2, 8,                   // store [L3+8] = p0
        0x20, 3, 0x28, 2, 8,                            // load [L3+8]
        0x41, 16, 0x21, 4,                              // i32.const 16; local.set 4
        0x20, 3, 0x20, 4, 0x6A, 0x21, 5,                // local.get 3; local.get 4; add; local.set 5
        0x20, 5, 0x24, 1,                               // local.get 5; global.set 1
        0x0B
    };
    w_func_body(&code, b0, sizeof(b0));
    w_func_body(&code, b1, sizeof(b1));
    w_sec(&mod, WSEC_CODE, code);

    ExtRun r;
    if (ext_open(&r, mod, "stripped_sp.wasm")) {
        const WasmInfo* w = wasm_info_of(&r.p.img);
        CHECKF(w && w->sp_global == 1, "sp_global=%u (want 1)", w ? w->sp_global : 999);
        Vec<char> txt = {};
        CHECK(ext_decomp(&r.a, 0, &txt));
        CHECKF(txt.data && !strstr(txt.data, "global_1") && strstr(txt.data, "+ 1"),
               "stripped_sp decomp: %s", txt.data ? txt.data : "");
        vec_free(&txt);
    }
    ext_close(&r);
    vec_free(&mod); vec_free(&t); vec_free(&fn); vec_free(&mem); vec_free(&glob); vec_free(&code);
}

// ---- 5. Multi-memory, __heap_base, __memory_base, 1-level passive init & .passive_data (A.2.5) ----

TEST(test_wasm_multi_mem_passive, "wasm: __heap_base, __memory_base, multi-memory, passive data") {
    Vec<u8> mod = {}, t = {}, imp = {}, fn = {}, mem = {}, glob = {}, exp = {}, dc = {}, code = {}, data = {};
    w_hdr(&mod);
    // type 0: () -> ()
    w_uleb(&t, 1); w_u8(&t, 0x60); w_uleb(&t, 0); w_uleb(&t, 0);
    w_sec(&mod, WSEC_TYPE, t);
    // import global 0: env.__memory_base (i32, immut)
    w_uleb(&imp, 1);
    w_str(&imp, "env"); w_str(&imp, "__memory_base"); w_u8(&imp, WEXT_GLOBAL); w_u8(&imp, 0x7F); w_u8(&imp, 0);
    w_sec(&mod, WSEC_IMPORT, imp);
    // 2 defined functions: f0 (_initialize -> calls f1), f1 (helper: memory.init seg 2 into mem 0 at 0x200)
    w_uleb(&fn, 2); w_uleb(&fn, 0); w_uleb(&fn, 0);
    w_sec(&mod, WSEC_FUNCTION, fn);
    // 2 memories: mem 0 (min 2 pages), mem 1 (min 1 page)
    w_uleb(&mem, 2);
    w_u8(&mem, 0); w_uleb(&mem, 2);
    w_u8(&mem, 0); w_uleb(&mem, 1);
    w_sec(&mod, WSEC_MEMORY, mem);
    // global 1: immut i32 = 0x18000 (exported as __heap_base)
    w_uleb(&glob, 1);
    w_u8(&glob, 0x7F); w_u8(&glob, 0); w_u8(&glob, 0x41); w_sleb(&glob, 0x18000); w_u8(&glob, 0x0B);
    w_sec(&mod, WSEC_GLOBAL, glob);
    // exports: _initialize (func 0), __heap_base (global 1), mem1 (memory 1)
    w_uleb(&exp, 3);
    w_str(&exp, "_initialize"); w_u8(&exp, WEXT_FUNC); w_uleb(&exp, 0);
    w_str(&exp, "__heap_base"); w_u8(&exp, WEXT_GLOBAL); w_uleb(&exp, 1);
    w_str(&exp, "mem1"); w_u8(&exp, WEXT_MEMORY); w_uleb(&exp, 1);
    w_sec(&mod, WSEC_EXPORT, exp);
    // datacount = 4
    w_uleb(&dc, 4);
    w_sec(&mod, WSEC_DATACOUNT, dc);
    // code: f0 = call 1; end;  f1 = i32.const 0x200; i32.const 0; i32.const 12; memory.init 2 0; i32.const 0; i32.load mem1; drop; end
    w_uleb(&code, 2);
    const u8 b0[] = { 0, 0x10, 1, 0x0B };
    Vec<u8> b1 = {};
    w_u8(&b1, 0);
    w_u8(&b1, 0x41); w_sleb(&b1, 0x200);
    w_u8(&b1, 0x41); w_sleb(&b1, 0);
    w_u8(&b1, 0x41); w_sleb(&b1, 12);
    w_u8(&b1, 0xFC); w_uleb(&b1, 8); w_uleb(&b1, 2); w_uleb(&b1, 0);    // memory.init seg=2, mem=0
    w_u8(&b1, 0x41); w_sleb(&b1, 0);
    w_u8(&b1, 0x28); w_u8(&b1, 0x42); w_uleb(&b1, 1); w_uleb(&b1, 0);   // i32.load mem=1 align=2 offset=0
    w_u8(&b1, 0x1A);                                                     // drop
    w_u8(&b1, 0x0B);
    w_func_body(&code, b0, sizeof(b0));
    w_func_body(&code, b1.data, b1.count);
    vec_free(&b1);
    w_sec(&mod, WSEC_CODE, code);
    // data: 4 segments
    w_uleb(&data, 4);
    // seg 0: active mem 0, offset = global.get 0 (__memory_base) + 0x40 -> "dyn_active\0"
    w_u8(&data, 0);
    w_u8(&data, 0x23); w_uleb(&data, 0); w_u8(&data, 0x41); w_sleb(&data, 0x40); w_u8(&data, 0x6A); w_u8(&data, 0x0B);
    w_uleb(&data, 11); w_bytes(&data, "dyn_active", 11);
    // seg 1: active mem 1, offset = 0 -> "second_mem\0"
    w_u8(&data, 2); w_uleb(&data, 1);
    w_u8(&data, 0x41); w_sleb(&data, 0); w_u8(&data, 0x0B);
    w_uleb(&data, 11); w_bytes(&data, "second_mem", 11);
    // seg 2: passive (placed by 1-level call from _initialize -> f1 at mem0+0x200): "init_helper\0" (12 bytes)
    w_u8(&data, 1);
    w_uleb(&data, 12); w_bytes(&data, "init_helper", 12);
    // seg 3: unplaced passive -> .passive_data: "passive_str\0"
    w_u8(&data, 1);
    w_uleb(&data, 12); w_bytes(&data, "passive_str", 12);
    w_sec(&mod, WSEC_DATA, data);

    ExtRun r;
    if (ext_open(&r, mod, "multi_mem_passive.wasm")) {
        const WasmInfo* w = wasm_info_of(&r.p.img);
        CHECK(w != nullptr);
        if (w) {
            // Warning emitted for assuming __memory_base = 0.
            CHECK(strstr(r.p.img.warnings, "__memory_base") != nullptr);
            // Memory 0 sized from __heap_base (0x18000).
            CHECKF(w->mem_base != RVA_NONE && w->mem_mapped == 0x18000, "mem_mapped=0x%llX", (unsigned long long)w->mem_mapped);
            // Seg 0 placed at mem0 + 0x40.
            CHECK(w->datas[0].rva == w->mem_base + 0x40 && !memcmp(r.p.img.mem + w->datas[0].rva, "dyn_active", 11));
            // Seg 1 placed in .memory_1!
            CHECK(w->mem_maps && w->mem_maps[1].base != RVA_NONE && w->datas[1].rva == w->mem_maps[1].base &&
                  !memcmp(r.p.img.mem + w->datas[1].rva, "second_mem", 11));
            // Seg 2 placed via 1-level call from _initialize!
            CHECK(w->datas[2].init_placed && w->datas[2].rva == w->mem_base + 0x200 &&
                  !memcmp(r.p.img.mem + w->datas[2].rva, "init_helper", 12));
            // Seg 3 placed in .passive_data!
            CHECK(w->passive_rva != RVA_NONE && w->datas[3].rva == w->passive_rva &&
                  !memcmp(r.p.img.mem + w->datas[3].rva, "passive_str", 12));
            // Strings discovered across mem0, mem1, and .passive_data!
            CHECK(an_string_at(&r.a, w->datas[0].rva) != NONE);
            CHECK(an_string_at(&r.a, w->datas[1].rva) != NONE);
            CHECK(an_string_at(&r.a, w->datas[2].rva) != NONE);
            CHECK(an_string_at(&r.a, w->datas[3].rva) != NONE);
            // Decompiling f1 (multi-memory load on mem1) succeeds cleanly.
            Vec<char> txt = {};
            CHECK(ext_decomp(&r.a, 1, &txt));
            CHECK(txt.data && strstr(txt.data, "__memory_load") != nullptr);
            vec_free(&txt);
        }
    }
    ext_close(&r);
    vec_free(&mod); vec_free(&t); vec_free(&imp); vec_free(&fn); vec_free(&mem);
    vec_free(&glob); vec_free(&exp); vec_free(&dc); vec_free(&code); vec_free(&data);
}

// ---- 6. SIMD folding (wasm_post_ssa, A.2.2) ----

TEST(test_wasm_simd_folding, "wasm: wasm_post_ssa SIMD constant, splat, replace_lane & memcpy folding") {
    Vec<u8> mod = {}, t = {}, fn = {}, mem = {}, code = {};
    w_hdr(&mod);
    // type 0: (i32) -> i32, type 1: () -> ()
    w_uleb(&t, 2);
    w_u8(&t, 0x60); w_uleb(&t, 1); w_u8(&t, 0x7F); w_uleb(&t, 1); w_u8(&t, 0x7F);
    w_u8(&t, 0x60); w_uleb(&t, 0); w_uleb(&t, 0);
    w_sec(&mod, WSEC_TYPE, t);
    // 4 functions: f0 (const add + extract), f1 (splat + extract), f2 (replace_lane + extract), f3 (load+store -> memcpy)
    w_uleb(&fn, 4); w_uleb(&fn, 0); w_uleb(&fn, 0); w_uleb(&fn, 0); w_uleb(&fn, 1);
    w_sec(&mod, WSEC_FUNCTION, fn);
    w_uleb(&mem, 1); w_u8(&mem, 0); w_uleb(&mem, 1);
    w_sec(&mod, WSEC_MEMORY, mem);

    w_uleb(&code, 4);
    // f0: i32x4.extract_lane(i32x4.add(v128.const(1,2,3,4), v128.const(10,20,30,40)), 2) -> 33
    {
        Vec<u8> b = {};
        w_u8(&b, 0);
        w_u8(&b, 0xFD); w_uleb(&b, 12);                 // v128.const
        w_u32le(&b, 1); w_u32le(&b, 2); w_u32le(&b, 3); w_u32le(&b, 4);
        w_u8(&b, 0xFD); w_uleb(&b, 12);                 // v128.const
        w_u32le(&b, 10); w_u32le(&b, 20); w_u32le(&b, 30); w_u32le(&b, 40);
        w_u8(&b, 0xFD); w_uleb(&b, 0xAE);               // i32x4.add
        w_u8(&b, 0xFD); w_uleb(&b, 0x1B); w_u8(&b, 2);  // i32x4.extract_lane 2
        w_u8(&b, 0x0B);
        w_func_body(&code, b.data, b.count);
        vec_free(&b);
    }
    // f1: i32x4.extract_lane(i32x4.splat(param0), 3) -> param0
    {
        Vec<u8> b = {};
        w_u8(&b, 0);
        w_u8(&b, 0x20); w_uleb(&b, 0);                  // local.get 0
        w_u8(&b, 0xFD); w_uleb(&b, 0x11);               // i32x4.splat
        w_u8(&b, 0xFD); w_uleb(&b, 0x1B); w_u8(&b, 3);  // i32x4.extract_lane 3
        w_u8(&b, 0x0B);
        w_func_body(&code, b.data, b.count);
        vec_free(&b);
    }
    // f2: i32x4.extract_lane(i32x4.replace_lane(v128.const(0), 1, param0), 1) -> param0
    {
        Vec<u8> b = {};
        w_u8(&b, 0);
        w_u8(&b, 0xFD); w_uleb(&b, 12);
        w_u32le(&b, 0); w_u32le(&b, 0); w_u32le(&b, 0); w_u32le(&b, 0);
        w_u8(&b, 0x20); w_uleb(&b, 0);                  // local.get 0
        w_u8(&b, 0xFD); w_uleb(&b, 0x1C); w_u8(&b, 1);  // i32x4.replace_lane 1
        w_u8(&b, 0xFD); w_uleb(&b, 0x1B); w_u8(&b, 1);  // i32x4.extract_lane 1
        w_u8(&b, 0x0B);
        w_func_body(&code, b.data, b.count);
        vec_free(&b);
    }
    // f3: adjacent non-aliasing v128.load(0x100) + v128.store(0x200) and v128.load(0x110) + v128.store(0x210) -> memcpy(..., 32)
    {
        Vec<u8> b = {};
        w_u8(&b, 0);
        w_u8(&b, 0x41); w_sleb(&b, 0x200);
        w_u8(&b, 0x41); w_sleb(&b, 0x100);
        w_u8(&b, 0xFD); w_uleb(&b, 0); w_u8(&b, 4); w_uleb(&b, 0);    // v128.load
        w_u8(&b, 0xFD); w_uleb(&b, 11); w_u8(&b, 4); w_uleb(&b, 0);   // v128.store
        w_u8(&b, 0x41); w_sleb(&b, 0x210);
        w_u8(&b, 0x41); w_sleb(&b, 0x110);
        w_u8(&b, 0xFD); w_uleb(&b, 0); w_u8(&b, 4); w_uleb(&b, 0);    // v128.load
        w_u8(&b, 0xFD); w_uleb(&b, 11); w_u8(&b, 4); w_uleb(&b, 0);   // v128.store
        w_u8(&b, 0x0B);
        w_func_body(&code, b.data, b.count);
        vec_free(&b);
    }
    w_sec(&mod, WSEC_CODE, code);

    ExtRun r;
    if (ext_open(&r, mod, "simd_fold.wasm")) {
        Vec<char> txt = {};
        CHECK(ext_decomp(&r.a, 0, &txt));
        CHECKF(txt.data && strstr(txt.data, "return 33") != nullptr && !strstr(txt.data, "extract_lane"),
               "f0: %s", txt.data ? txt.data : "");
        CHECK(ext_decomp(&r.a, 1, &txt));
        CHECKF(txt.data && strstr(txt.data, "return a1") != nullptr && !strstr(txt.data, "splat"),
               "f1: %s", txt.data ? txt.data : "");
        CHECK(ext_decomp(&r.a, 2, &txt));
        CHECKF(txt.data && strstr(txt.data, "return a1") != nullptr && !strstr(txt.data, "replace_lane"),
               "f2: %s", txt.data ? txt.data : "");
        CHECK(ext_decomp(&r.a, 3, &txt));
        CHECKF(txt.data && strstr(txt.data, "memcpy(") != nullptr && strstr(txt.data, "32") != nullptr &&
                   !strstr(txt.data, "v128.store"),
               "f3: %s", txt.data ? txt.data : "");
        vec_free(&txt);
    }
    ext_close(&r);
    vec_free(&mod); vec_free(&t); vec_free(&fn); vec_free(&mem); vec_free(&code);
}

// ---- 7. Wasm EH arms & try_table (A.2.1) ----

TEST(test_wasm_eh_try_table, "wasm: EH edges, legacy try/catch/delegate & try_table lifting") {
    Vec<u8> mod = {}, t = {}, imp = {}, fn = {}, tag = {}, code = {};
    w_hdr(&mod);
    // type 0: () -> (), type 1: (i32) -> (), type 2: () -> i32
    w_uleb(&t, 3);
    w_u8(&t, 0x60); w_uleb(&t, 0); w_uleb(&t, 0);
    w_u8(&t, 0x60); w_uleb(&t, 1); w_u8(&t, 0x7F); w_uleb(&t, 0);
    w_u8(&t, 0x60); w_uleb(&t, 0); w_uleb(&t, 1); w_u8(&t, 0x7F);
    w_sec(&mod, WSEC_TYPE, t);
    // import func 0: env.may_throw () -> ()
    w_uleb(&imp, 1);
    w_str(&imp, "env"); w_str(&imp, "may_throw"); w_u8(&imp, WEXT_FUNC); w_uleb(&imp, 0);
    w_sec(&mod, WSEC_IMPORT, imp);
    // 2 defined functions (indices 1, 2): type 2 (() -> i32)
    w_uleb(&fn, 2); w_uleb(&fn, 2); w_uleb(&fn, 2);
    w_sec(&mod, WSEC_FUNCTION, fn);
    // tag 0: (param i32)
    w_uleb(&tag, 1); w_u8(&tag, 0); w_uleb(&tag, 1);
    w_sec(&mod, WSEC_TAG, tag);

    w_uleb(&code, 2);
    // func 1 (legacy try/catch/catch_all):
    //   try (result i32) call 0; i32.const 10; catch 0; i32.const 1; i32.add; catch_all; i32.const -1; end; end
    const u8 b1[] = {
        0,
        0x06, 0x7F,                 // try (result i32)
        0x10, 0,                    // call 0
        0x41, 10,                   // i32.const 10
        0x07, 0,                    // catch 0
        0x41, 1, 0x6A,              // i32.const 1; i32.add
        0x19,                       // catch_all
        0x41, 0x7F,                 // i32.const -1
        0x0B,                       // end try
        0x0B                        // end func
    };
    // func 2 (try_table catch tag 0 -> label 0):
    //   block (result i32)
    //     try_table (void) (catch 0 0)
    //       call 0
    //     end
    //     i32.const 42
    //     return
    //   end
    //   end
    const u8 b2[] = {
        0,
        0x02, 0x7F,                 // block (result i32)
        0x1F, 0x40, 1, 0, 0, 0,     // try_table (void) 1 clause: kind=0 (catch), tag=0, label=0
        0x10, 0,                    // call 0
        0x0B,                       // end try_table
        0x41, 42, 0x0F,             // i32.const 42; return
        0x0B,                       // end block (catch target!)
        0x0B                        // end func
    };
    w_func_body(&code, b1, sizeof(b1));
    w_func_body(&code, b2, sizeof(b2));
    w_sec(&mod, WSEC_CODE, code);

    ExtRun r;
    if (ext_open(&r, mod, "eh_try_table.wasm")) {
        CHECK(r.a.func_count == 2);
        Decompiler d = {};
        CHECK(decomp_init(&d, &r.a, nullptr));
        for (u32 fi = 0; fi < 2; ++fi) {
            PirFunc f = {};
            CHECK(vl_lift(&f, &d, fi));
            u32 eh_blocks = 0;
            for (u32 b = 0; b < f.blocks.count; ++b) eh_blocks += f.blocks.data[b].neh > 0;
            CHECKF(eh_blocks > 0, "func %u has no neh edges", fi);
            CHECKF(!strstr(f.warn, "not shown"), "func %u unexpected warn: %s", fi, f.warn);
            pir_free(&f);
        }
        decomp_free(&d);

        Vec<char> txt = {};
        DecompOut dout = {};
        CHECK(ext_decomp(&r.a, 0, &txt, &dout));
        CHECKF(!strstr(dout.warn, "not shown"), "legacy warn: %s", dout.warn);
        CHECK(ext_decomp(&r.a, 1, &txt, &dout));
        CHECKF(txt.data && strstr(txt.data, "__exception_arg") != nullptr, "try_table: %s", txt.data ? txt.data : "");
        decomp_out_free(&dout);
        vec_free(&txt);
    }
    ext_close(&r);
    vec_free(&mod); vec_free(&t); vec_free(&imp); vec_free(&fn); vec_free(&tag); vec_free(&code);
}

// ---- 8. Source Map v3 VLQ parser + external DWARF buffer extraction (A.2.6) ----

TEST(test_wasm_sourcemap_and_ext_dwarf, "wasm: Source Map v3 VLQ, URL hygiene & external DWARF buffer") {
    Arena a = {};
    CHECK(arena_init(&a, 4 * MiB));

    // VLQ mappings:
    //   segment 0: gen_col=16 (gB), src=0 (A), line=9 -> 1-based 10 (S), col=0 (A) -> "gBASA"
    //   segment 1: delta_col=+8 (Q), delta_src=+1 (C), delta_line=-5 (L -> line 4 -> 1-based 5), delta_col=0 (A) -> "QCLA"
    const char* json = "{\"version\":3,\"sourceRoot\":\"src\",\"sources\":[\"main.c\",\"util.c\"],\"mappings\":\"gBASA,QCLA\"}";
    WasmSourceMap sm = {};
    CHECK(wasm_sourcemap_parse((const u8*)json, strlen(json), &sm, &a));
    CHECK(sm.source_count == 2 && sm.entry_count == 2);
    const char* file = nullptr;
    u32 line = 0;
    CHECK(!wasm_sourcemap_line_at(&sm, 15, &file, &line));
    CHECK(wasm_sourcemap_line_at(&sm, 16, &file, &line) && line == 10 && file && !strcmp(file, "src/main.c"));
    CHECK(wasm_sourcemap_line_at(&sm, 20, &file, &line) && line == 10 && file && !strcmp(file, "src/main.c"));
    CHECK(wasm_sourcemap_line_at(&sm, 24, &file, &line) && line == 5 && file && !strcmp(file, "src/util.c"));

    // URL hygiene: http://, https://, and path traversal rejected; data:application/json;base64,... accepted.
    WasmSourceMap sm2 = {};
    CHECK(!wasm_sourcemap_load("C:\\work\\app.wasm", "http://example.com/app.wasm.map", &sm2, &a));
    CHECK(!wasm_sourcemap_load("C:\\work\\app.wasm", "https://example.com/app.wasm.map", &sm2, &a));
    CHECK(!wasm_sourcemap_load("C:\\work\\app.wasm", "../secret.map", &sm2, &a));
    CHECK(!wasm_sourcemap_load("C:\\work\\app.wasm", "sub/../../secret.map", &sm2, &a));
    char rel_out[256];
    CHECK(!wasm_resolve_rel_path("C:\\work\\app.wasm", "..\\bad.wasm", rel_out, sizeof(rel_out)));
    CHECK(!wasm_resolve_rel_path("C:\\work\\app.wasm", "C:\\abs.wasm", rel_out, sizeof(rel_out)));
    CHECK(wasm_resolve_rel_path("C:\\work\\app.wasm", "dbg/app.debug.wasm", rel_out, sizeof(rel_out)) &&
          !strcmp(rel_out, "C:\\work\\dbg/app.debug.wasm"));

    char b64[512], data_url[600];
    b64_enc((const u8*)json, (u32)strlen(json), b64);
    snprintf(data_url, sizeof(data_url), "data:application/json;base64,%s", b64);
    CHECK(wasm_sourcemap_load("app.wasm", data_url, &sm2, &a));
    CHECK(wasm_sourcemap_line_at(&sm2, 24, &file, &line) && line == 5);

    // External DWARF .wasm buffer extraction.
    Vec<u8> dbg_wasm = {}, dinfo = {}, dabbrev = {}, dstr = {};
    dw_build_wasm_test(&dinfo, &dabbrev, &dstr, 0x10, 0x20, true);
    w_hdr(&dbg_wasm);
    w_custom_sec(&dbg_wasm, ".debug_info", dinfo.data, dinfo.count);
    w_custom_sec(&dbg_wasm, ".debug_abbrev", dabbrev.data, dabbrev.count);
    w_custom_sec(&dbg_wasm, ".debug_str", dstr.data, dstr.count);

    DwarfSections secs = {};
    CHECK(wasm_dwarf_sections_from_buf(dbg_wasm.data, dbg_wasm.count, &secs, &a));
    CHECK(secs.sec[DWS_INFO].data != nullptr && secs.sec[DWS_ABBREV].data != nullptr && secs.sec[DWS_STR].data != nullptr);
    Dwarf dw = {};
    CHECK(dwarf_open(&dw, &secs));
    // Verify file-scope global + DW_OP_WASM_location kinds 0, 1, 2, 3 (+ plus_uconst).
    CHECKF(dw.global_count == 1 && dw.globals[0].addr == 0x1000 && !strcmp(dwarf_str(&dw, dw.globals[0].name), "g_counter"),
           "globals=%u", dw.global_count);
    bool seen_k0 = false, seen_k1 = false, seen_k2 = false, seen_k3 = false;
    for (u32 i = 0; i < dw.var_count; ++i) {
        const DwVar& v = dw.vars[i];
        if (!v.loc_count || v.first_loc >= dw.loc_count) continue;
        const DwLoc& l = dw.locs[v.first_loc];
        if (l.kind != DWL_WASM_LOCAL) continue;
        const char* nm = dwarf_str(&dw, v.name);
        if (!strcmp(nm, "my_local")) seen_k0 |= l.reg == 0 && l.value == 1 && l.offset == 0;
        if (!strcmp(nm, "wasm_g1")) seen_k1 |= l.reg == 1 && l.value == 2 && l.offset == 0;
        if (!strcmp(nm, "wasm_stk")) seen_k2 |= l.reg == 2 && l.value == 3 && l.offset == 0;
        if (!strcmp(nm, "wasm_g3_off")) seen_k3 |= l.reg == 3 && l.value == 5 && l.offset == 12;
    }
    CHECKF(seen_k0 && seen_k1 && seen_k2 && seen_k3, "wasm loc kinds: %d %d %d %d", seen_k0, seen_k1, seen_k2, seen_k3);
    dwarf_free(&dw);

    vec_free(&dbg_wasm); vec_free(&dinfo); vec_free(&dabbrev); vec_free(&dstr);
    arena_free(&a);
}

// ---- 9. DWARF DWL_WASM_LOCAL applied inside vl_wasm.cpp ----

TEST(test_wasm_dwarf_local_names, "wasm: DWARF DW_OP_WASM_location names locals in decompilation") {
    // Build a stripped Wasm module (no name section) with embedded DWARF naming param 0 ("my_param") and local 1 ("my_local").
    Vec<u8> mod = {}, t = {}, fn = {}, code = {};
    w_hdr(&mod);
    w_uleb(&t, 1); w_u8(&t, 0x60); w_uleb(&t, 1); w_u8(&t, 0x7F); w_uleb(&t, 1); w_u8(&t, 0x7F);
    w_sec(&mod, WSEC_TYPE, t);
    w_uleb(&fn, 1); w_uleb(&fn, 0);
    w_sec(&mod, WSEC_FUNCTION, fn);
    // Body: local 1 (i32); my_local = my_param * 3; return my_local + 1
    w_uleb(&code, 1);
    const u8 body[] = {
        1, 1, 0x7F,
        0x20, 0, 0x41, 3, 0x6C, 0x21, 1,    // local.get 0; i32.const 3; mul; local.set 1
        0x20, 1, 0x41, 1, 0x6A, 0x0B        // local.get 1; i32.const 1; add; end
    };
    w_func_body(&code, body, sizeof(body));
    w_sec(&mod, WSEC_CODE, code);
    // Body starts at offset 1 inside code section payload (after vector count byte 0x01).
    const u32 body_off_in_code = 1;
    const u32 body_end_in_code = code.count;
    Vec<u8> dinfo = {}, dabbrev = {}, dstr = {};
    dw_build_wasm_test(&dinfo, &dabbrev, &dstr, body_off_in_code, body_end_in_code, false);
    w_custom_sec(&mod, ".debug_info", dinfo.data, dinfo.count);
    w_custom_sec(&mod, ".debug_abbrev", dabbrev.data, dabbrev.count);
    w_custom_sec(&mod, ".debug_str", dstr.data, dstr.count);

    ExtRun r;
    if (ext_open(&r, mod, "dwarf_locals.wasm")) {
        CHECK(r.p.dwarf != nullptr);
        Vec<char> txt = {};
        CHECK(ext_decomp(&r.a, 0, &txt));
        CHECKF(txt.data && strstr(txt.data, "my_param") != nullptr, "dwarf_locals: %s", txt.data ? txt.data : "");
        vec_free(&txt);
    }
    ext_close(&r);
    vec_free(&mod); vec_free(&t); vec_free(&fn); vec_free(&code);
    vec_free(&dinfo); vec_free(&dabbrev); vec_free(&dstr);
}
