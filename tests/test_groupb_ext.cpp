// Wave 3D Group B native-runtime extensions (HANDOFF_PLAN §A.5):
// - A.5.1: Shared PIR & CTree runtime idioms (write-barrier collapse, null-probe dead-load hiding, GraalVM r14
//          heap offset folding, CTree init-guard / noreturn throw / card-table barrier folding)
// - A.5.2: Unity IL2CPP pre-24 & v104+ metadata layouts, light obfuscation auto-probe & strong-encryption error,
//          il2cpp_init Zydis xref fallback, v29+ compressed enum default values & TK_ENUM
// - A.5.3: .NET NativeAOT generic instantiation naming, InvokeMap / VirtualInvokeMap, RTTI vtables, nao_types_build
// - A.5.4: GraalVM ACC_GRAAL64 ABI, Unsigned5/Signed5 decoders, stripped ImageCodeInfo method recovery,
//          DynamicHub vtables + gvm_types_build + RTTI vtables, Linux ELF .svm_heap + uncompressed 64-bit refs
#include "test.h"
#include "managed_fixtures_b.h"
#include "analysis/aot.h"
#include "analysis/graalvm.h"
#include "analysis/nativeaot.h"
#include "arch/abi.h"
#include "decomp/ctree.h"
#include "decomp/runtime_idioms.h"
#include "fmt/elf.h"
#include "fmt/il2cpp/il2.h"
#include "ir/pir.h"
#include "types/convert.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

bool open_corpus_gb(const char* rel, Program* p) {
    char pdb[600], tmp[1024], path[700], err[256];
    snprintf(pdb, sizeof(pdb), "%s", rel);
    if (char* dot = strrchr(pdb, '.')) {
        strcpy(dot, ".pdb");
        mfb_fixture_find(pdb, tmp, sizeof(tmp));
    }
    if (!mfb_fixture_find(rel, path, sizeof(path))) return false;
    wchar_t w[700];
    MultiByteToWideChar(CP_UTF8, 0, path, -1, w, 700);
    return program_open(p, w, err, sizeof(err));
}

u32 find_func_named(const Analysis* a, const char* name) {
    char buf[512];
    for (u32 f = 0; f < a->func_count; ++f)
        if (!strcmp(an_func_name(a, f, buf, sizeof(buf)), name)) return f;
    return NONE;
}

void put_b(Vec<u8>* v, const void* p, u32 n) {
    if (!vec_reserve(v, v->count + n)) return;
    memcpy(v->data + v->count, p, n);
    v->count += n;
}
void put32(Vec<u8>* v, u32 x) { put_b(v, &x, 4); }
void put16(Vec<u8>* v, u16 x) { put_b(v, &x, 2); }
void put64(Vec<u8>* v, u64 x) { put_b(v, &x, 8); }

// Encodes Unity v29+ compressed uint32 (used by defaultValueData for i4 / u4).
void put_comp_u32(Vec<u8>* v, u32 u) {
    if (u < 0x80u) {
        const u8 b = (u8)u;
        put_b(v, &b, 1);
    } else if (u < 0x4000u) {
        const u8 b[2] = { (u8)(0x80u | (u >> 8)), (u8)(u & 0xFFu) };
        put_b(v, b, 2);
    } else if (u < 0x200000u) {
        const u8 b[3] = { (u8)(0xC0u | (u >> 16)), (u8)((u >> 8) & 0xFFu), (u8)(u & 0xFFu) };
        put_b(v, b, 3);
    } else if (u < 0x10000000u) {
        const u8 b[4] = { (u8)(0xE0u | (u >> 24)), (u8)((u >> 16) & 0xFFu), (u8)((u >> 8) & 0xFFu), (u8)(u & 0xFFu) };
        put_b(v, b, 4);
    } else {
        const u8 b[5] = { 0xF0u, (u8)(u & 0xFFu), (u8)((u >> 8) & 0xFFu), (u8)((u >> 16) & 0xFFu), (u8)(u >> 24) };
        put_b(v, b, 5);
    }
}

void put_comp_i32(Vec<u8>* v, i32 s) {
    const u32 enc = s < 0 ? (((u32)(-(s + 1)) << 1) | 1u) : ((u32)s << 1);
    put_comp_u32(v, enc);
}

// Builds a minimal valid global-metadata.dat for version `file_ver` (16, 20, 23, 29, 104, 105) with 2 typedefs
// (`<Module>` and `Game.Color` enum with 4 fields) and optional extra trailing descriptors (for v104+).
void build_synth_il2_meta(u32 file_ver, bool with_enum_defvals, u32 extra_desc, Vec<u8>* out) {
    const u16 lv = (u16)(file_ver * 10);
    const bool is_v38 = lv >= 380;
    const u32 desc_sz = is_v38 ? 12u : 8u;

    Vec<u8> strs = {};
    auto add_s = [&](const char* s) -> u32 {
        const u32 o = strs.count;
        put_b(&strs, s, (u32)strlen(s) + 1);
        return o;
    };
    add_s("");
    const u32 s_mod = add_s("<Module>");
    const u32 s_game = add_s("Game");
    const u32 s_color = add_s("Color");
    const u32 s_img = add_s("Assembly-CSharp.dll");
    const u32 s_val = add_s("value__");
    const u32 s_red = add_s("Red");
    const u32 s_green = add_s("Green");
    const u32 s_blue = add_s("Blue");
    const u32 s_alpha = add_s("Alpha");

    Vec<u8> sec[IL2S_COUNT] = {};
    u32 cnt[IL2S_COUNT] = {};

    // String literal ("hi")
    if (lv <= 310) put32(&sec[IL2S_STRLIT], 2);
    put32(&sec[IL2S_STRLIT], 0);
    put_b(&sec[IL2S_STRLIT_DATA], "hi", 2);
    cnt[IL2S_STRLIT] = 1;
    if (lv >= 350) { put32(&sec[IL2S_STRLIT], 2); cnt[IL2S_STRLIT] = 2; }
    cnt[IL2S_STRLIT_DATA] = 2;

    // Strings
    put_b(&sec[IL2S_STRING], strs.data, strs.count);
    cnt[IL2S_STRING] = strs.count;

    // Helper for variable-width indices (all <= 5, so 1 byte when v38+)
    const u32 ti_w = is_v38 ? 1u : 4u;
    auto put_idx = [&](Vec<u8>* v, i32 x) {
        const u32 u = x < 0 ? (ti_w == 4 ? ~0u : 0xFFu) : (u32)x;
        put_b(v, &u, ti_w);
    };

    // 1 parameter row so v38+ header width inference derives TypeIndex width = 1 from IL2S_PARAMS
    {
        put32(&sec[IL2S_PARAMS], 0);
        if (lv >= 190) put32(&sec[IL2S_PARAMS], 0x08000001u);
        if (lv >= 210 && lv <= 240) put32(&sec[IL2S_PARAMS], 0);
        put_idx(&sec[IL2S_PARAMS], 0);
        cnt[IL2S_PARAMS] = 1;
    }

    // Fields (5 fields on Color: value__, Red, Green, Blue, Alpha)
    if (with_enum_defvals) {
        const u32 fnames[5] = { s_val, s_red, s_green, s_blue, s_alpha };
        const i32 ftypes[5] = { 0, 1, 1, 1, 1 };
        for (u32 i = 0; i < 5; ++i) {
            put32(&sec[IL2S_FIELDS], fnames[i]);
            put_idx(&sec[IL2S_FIELDS], ftypes[i]);
            if (lv >= 210 && lv <= 240) put32(&sec[IL2S_FIELDS], 0);
            if (lv >= 190) put32(&sec[IL2S_FIELDS], 0x04000001u + i);
        }
        cnt[IL2S_FIELDS] = 5;

        const i32 evals[4] = { 0, 1, -1, 300 };
        for (u32 i = 0; i < 4; ++i) {
            const u32 doff = sec[IL2S_DEFVAL_DATA].count;
            if (lv >= 290) put_comp_i32(&sec[IL2S_DEFVAL_DATA], evals[i]);
            else put32(&sec[IL2S_DEFVAL_DATA], (u32)evals[i]);
            put32(&sec[IL2S_FIELD_DEFVALS], i + 1);
            put_idx(&sec[IL2S_FIELD_DEFVALS], 1);
            put32(&sec[IL2S_FIELD_DEFVALS], doff);
        }
        cnt[IL2S_FIELD_DEFVALS] = 4;
        cnt[IL2S_DEFVAL_DATA] = sec[IL2S_DEFVAL_DATA].count;
    }

    // TypeDefs (2 rows: <Module>, Game.Color)
    for (u32 i = 0; i < 2; ++i) {
        Vec<u8>* v = &sec[IL2S_TYPEDEFS];
        put32(v, i == 0 ? s_mod : s_color);
        put32(v, i == 0 ? 0 : s_game);
        if (lv >= 210 && lv <= 240) put32(v, 0);        // customAttributeIndex
        put_idx(v, (i32)i);                             // byval
        if (lv <= 245) put_idx(v, -1);                  // byref
        put_idx(v, -1);                                 // declaring
        put_idx(v, -1);                                 // parent
        if (lv <= 310) put_idx(v, -1);                  // element
        if (lv <= 241) { put32(v, 0); put32(v, 0); }    // rgctx
        put_idx(v, -1);                                 // generic_container
        put32(v, 0x100001u);                            // flags
        put32(v, 0);                                    // field_start
        put32(v, 0);                                    // method_start
        put32(v, 0); put32(v, 0);                       // eventStart, propertyStart
        put32(v, 0);                                    // nested_start
        put32(v, 0); put32(v, 0); put32(v, 0);          // ifaces, vtable, ifaceOffsets
        put16(v, 0); put16(v, 0);                       // method_count, property_count
        put16(v, (u16)(i == 1 && with_enum_defvals ? 5 : 0)); // field_count
        put16(v, 0);                                    // event_count
        put16(v, 0); put16(v, 0);                       // nested_count, vtable_count
        put16(v, 0); put16(v, 0);                       // ifaces_count, ifaceOffsets_count
        put32(v, i == 1 && with_enum_defvals ? 3u : 0u);// bitfield: valuetype(1) | enum(2)
        if (lv >= 190) put32(v, 0x02000001u + i);       // token
    }
    cnt[IL2S_TYPEDEFS] = 2;

    // Image (1 row)
    {
        Vec<u8>* v = &sec[IL2S_IMAGES];
        put32(v, s_img);
        put32(v, 0);
        put_idx(v, 0);
        put32(v, 2);
        if (lv >= 240) { put_idx(v, 0); put32(v, 0); }
        put32(v, ~0u);
        if (lv >= 190) put32(v, 1);
        if (lv >= 241) { put32(v, 0); put32(v, 0); }
        cnt[IL2S_IMAGES] = 1;
    }

    // Assembly (1 row)
    {
        Vec<u8>* v = &sec[IL2S_ASSEMBLIES];
        put32(v, 0);                                    // image
        if (lv >= 210) put32(v, 0);                     // token / customAttributeIndex
        if (lv >= 380) put32(v, 0);                     // moduleToken
        if (lv >= 200) { put32(v, 0); put32(v, 0); }    // referencedAssemblyStart / Count
        put32(v, s_img); put32(v, 0);                   // name, culture
        if (lv <= 243) put32(v, 0);                     // hashValueIndex
        put32(v, 0); put32(v, 0); put32(v, 0); put32(v, 0);
        put32(v, 0); put32(v, 0); put32(v, 0); put32(v, 0);
        put64(v, 0);
        cnt[IL2S_ASSEMBLIES] = 1;
    }

    // Determine which sections belong in header for layout version `lv`.
    static const struct { u16 min, max; } k_has[IL2S_COUNT] = {
        {0,0xFFFF},{0,0xFFFF},{0,0xFFFF},{0,0xFFFF},{0,0xFFFF},{0,0xFFFF},{0,0xFFFF},{0,0xFFFF},{0,0xFFFF},
        {0,0xFFFF},{0,0xFFFF},{0,0xFFFF},{0,0xFFFF},{0,0xFFFF},{0,0xFFFF},{0,0xFFFF},{0,0xFFFF},{0,0xFFFF},
        {0,0xFFFF},{0,0xFFFF},
        {0,241},{0,0xFFFF},{0,0xFFFF},
        {190,245},{190,245},{190,0xFFFF},{200,0xFFFF},
        {210,272},{210,272},{290,0xFFFF},{290,0xFFFF},
        {220,0xFFFF},{220,0xFFFF},{230,0xFFFF},{270,0xFFFF},{240,0xFFFF},
    };
    u32 n_descs = 0;
    for (u32 i = 0; i < IL2S_COUNT; ++i) n_descs += (lv >= k_has[i].min && lv <= k_has[i].max);
    const u32 hdr_sz = 8 + (n_descs + extra_desc) * desc_sz;

    // Assign section offsets sequentially starting at hdr_sz.
    u32 off[IL2S_COUNT] = {};
    u32 cur = hdr_sz;
    for (u32 i = 0; i < IL2S_COUNT; ++i) {
        if (lv < k_has[i].min || lv > k_has[i].max) continue;
        off[i] = cur;
        cur += sec[i].count;
    }

    put32(out, 0xFAB11BAFu);
    put32(out, file_ver);
    for (u32 i = 0; i < IL2S_COUNT; ++i) {
        if (lv < k_has[i].min || lv > k_has[i].max) continue;
        put32(out, off[i]);
        put32(out, sec[i].count);
        if (is_v38) put32(out, cnt[i]);
    }
    for (u32 e = 0; e < extra_desc; ++e) {
        put32(out, cur);
        put32(out, 0);
        if (is_v38) put32(out, 0);
    }
    for (u32 i = 0; i < IL2S_COUNT; ++i) {
        if (lv < k_has[i].min || lv > k_has[i].max) continue;
        if (sec[i].count) put_b(out, sec[i].data, sec[i].count);
        vec_free(&sec[i]);
    }
    vec_free(&strs);
}

// Helper to append a single block with ops to a PirFunc for unit tests.
u32 add_pir_block_op(PirFunc* f, u32 blk, u32 op_id) {
    f->ops.data[op_id].block = blk;
    vec_push(&f->order, op_id);
    f->blocks.data[blk].count = f->order.count - f->blocks.data[blk].first;
    return op_id;
}

}  // namespace

// ---- A.5.1: Shared PIR runtime idioms ----

TEST(test_groupb_pir_runtime_idioms, "groupb: PIR runtime idioms (write barriers, null probes, Graal r14 fold)") {
    Program prog = {};
    arena_init(&prog.arena, 1 << 16);
    prog.img.mem_size = 0x20000;
    Symbol syms[3] = {
        { 0x1000, SYM_DEBUG, "il2cpp_gc_wbarrier_set_field", nullptr },
        { 0x1100, SYM_DEBUG, "RhpAssignRef", nullptr },
        { 0x1200, SYM_DEBUG, "R2R_WriteBarrier", nullptr },
    };
    prog.syms = syms;
    prog.sym_count = 3;

    GvmInfo gvm = {};
    gvm.heap = 0x10000;
    gvm.heap_size = 0x4000;
    gvm.heap_base = 0x8000;
    gvm.ref_shift = 3;
    prog.gvm = &gvm;

    PirFunc f = {};
    f.prog = &prog;
    f.arch = ARCH_X64;
    f.ptr = 8;
    f.ssa = true;
    f.entry = 0;
    for (u32 i = 0; i < PR_COUNT; ++i) f.reg_loc[i] = NONE;

    PirBlock blk = {};
    blk.start = 0x2000;
    blk.idom = NONE;
    blk.rpo = 0;
    vec_push(&f.blocks, blk);
    vec_push(&f.rpo, 0u);

    const u32 loc_rcx = pir_reg_loc(&f, AR_CX);
    const u32 loc_rdx = pir_reg_loc(&f, AR_DX);
    const u32 loc_r8 = pir_reg_loc(&f, AR_R8);
    const u32 loc_r14 = pir_reg_loc(&f, AR_R14);
    const u32 v_obj = pir_new_val(&f, V_SSA, 8, loc_rcx);
    const u32 v_dst = pir_new_val(&f, V_SSA, 8, loc_rdx);
    const u32 v_val = pir_new_val(&f, V_SSA, 8, loc_r8);
    const u32 v_r14 = pir_new_val(&f, V_SSA, 8, loc_r14);

    const u32 v_mem0 = pir_new_val(&f, V_SSA, 0, NONE);
    const u32 v_mem1 = pir_new_val(&f, V_SSA, 0, NONE);
    const u32 v_mem2 = pir_new_val(&f, V_SSA, 0, NONE);
    const u32 v_mem3 = pir_new_val(&f, V_SSA, 0, NONE);

    // 1. 3-arg il2cpp_gc_wbarrier_set_field(obj, dst, val) -> P_STORE(dst, val, mem_in)
    const u32 c_il2 = pir_const(&f, 0x1000, 8);
    f.vals.data[c_il2].vf |= VF_RVA;
    const u32 s_il2[5] = { c_il2, v_mem0, v_obj, v_dst, v_val };
    const u32 op_il2 = add_pir_block_op(&f, 0, pir_op(&f, P_CALL, 0, v_mem1, s_il2, 5));
    f.vals.data[v_mem1].def = op_il2;

    // 2. 2-arg RhpAssignRef(dst, val) -> P_STORE(dst, val, mem_in)
    const u32 c_nao = pir_const(&f, 0x1100, 8);
    f.vals.data[c_nao].vf |= VF_RVA;
    const u32 s_nao[4] = { c_nao, v_mem1, v_dst, v_val };
    const u32 op_nao = add_pir_block_op(&f, 0, pir_op(&f, P_CALL, 0, v_mem2, s_nao, 4));
    f.vals.data[v_mem2].def = op_nao;

    // 3. 2-arg R2R_WriteBarrier(dst, val) -> P_STORE(dst, val, mem_in)
    const u32 c_r2r = pir_const(&f, 0x1200, 8);
    f.vals.data[c_r2r].vf |= VF_RVA;
    const u32 s_r2r[4] = { c_r2r, v_mem2, v_dst, v_val };
    const u32 op_r2r = add_pir_block_op(&f, 0, pir_op(&f, P_CALL, 0, v_mem3, s_r2r, 4));
    f.vals.data[v_mem3].def = op_r2r;

    // 4. Null-probe dead load [v_obj] followed by real deref [v_obj + 0x10]
    const u32 v_probe = pir_new_val(&f, V_SSA, 1, NONE);
    const u32 op_probe = add_pir_block_op(&f, 0, pir_op(&f, P_LOAD, 1, v_probe, &v_obj, 1));
    f.vals.data[v_probe].def = op_probe;
    f.vals.data[v_probe].uses = 0;

    const u32 c_10 = pir_const(&f, 0x10, 8);
    const u32 v_field_addr = pir_new_val(&f, V_SSA, 8, NONE);
    const u32 s_faddr[2] = { v_obj, c_10 };
    const u32 op_faddr = add_pir_block_op(&f, 0, pir_op(&f, P_ADD, 8, v_field_addr, s_faddr, 2));
    f.vals.data[v_field_addr].def = op_faddr;

    const u32 v_live = pir_new_val(&f, V_SSA, 8, NONE);
    const u32 op_live = add_pir_block_op(&f, 0, pir_op(&f, P_LOAD, 8, v_live, &v_field_addr, 1));
    f.vals.data[v_live].def = op_live;
    f.vals.data[v_live].uses = 1;

    // 5. GraalVM r14 + 0x9000 -> VF_RVA 0x11000
    const u32 c_9000 = pir_const(&f, 0x9000, 8);
    const u32 v_g1 = pir_new_val(&f, V_SSA, 8, NONE);
    const u32 s_g1[2] = { v_r14, c_9000 };
    const u32 op_g1 = add_pir_block_op(&f, 0, pir_op(&f, P_ADD, 8, v_g1, s_g1, 2));
    f.vals.data[v_g1].def = op_g1;

    // 6. GraalVM r14 + (0x1200 << 3) -> VF_RVA 0x11000
    const u32 c_1200 = pir_const(&f, 0x1200, 8);
    const u32 c_3 = pir_const(&f, 3, 8);
    const u32 v_sh = pir_new_val(&f, V_SSA, 8, NONE);
    const u32 s_sh[2] = { c_1200, c_3 };
    const u32 op_sh = add_pir_block_op(&f, 0, pir_op(&f, P_SHL, 8, v_sh, s_sh, 2));
    f.vals.data[v_sh].def = op_sh;

    const u32 v_g2 = pir_new_val(&f, V_SSA, 8, NONE);
    const u32 s_g2[2] = { v_r14, v_sh };
    const u32 op_g2 = add_pir_block_op(&f, 0, pir_op(&f, P_ADD, 8, v_g2, s_g2, 2));
    f.vals.data[v_g2].def = op_g2;

    add_pir_block_op(&f, 0, pir_op(&f, P_RET, 0, NONE, &v_live, 1));

    CHECK(pir_runtime_idioms(&f));

    // Verify all 3 write barriers collapsed to P_STORE(v_dst, v_val, mem_in).
    const u32 wb_ops[3] = { op_il2, op_nao, op_r2r };
    const u32 wb_mem[3] = { v_mem0, v_mem1, v_mem2 };
    for (u32 i = 0; i < 3; ++i) {
        const PirOp& o = f.ops.data[wb_ops[i]];
        CHECK(o.kind == P_STORE && o.nsrc == 3 && o.size == 8 && o.src[0] == v_dst && o.src[1] == v_val && o.src[2] == wb_mem[i]);
    }
    // Verify null-probe dead load was hidden while live load stayed alive.
    CHECK((f.ops.data[op_probe].flags & OPF_DEAD) != 0);
    CHECK((f.ops.data[op_live].flags & OPF_DEAD) == 0);
    // Verify both GraalVM r14 offsets folded to VF_RVA 0x11000.
    const u32 g_ops[2] = { op_g1, op_g2 };
    for (u32 op_id : g_ops) {
        const PirOp& o = f.ops.data[op_id];
        CHECK(o.kind == P_COPY && o.nsrc == 1 && pir_is_const(&f, o.src[0]));
        CHECK((f.vals.data[o.src[0]].vf & VF_RVA) != 0 && pir_cval(&f, o.src[0]) == 0x11000);
    }

    pir_free(&f);
    arena_free(&prog.arena);
}

// ---- A.5.1: Shared CTree runtime idioms ----

TEST(test_groupb_ctree_runtime_idioms, "groupb: CTree runtime idioms (init guards, noreturn throws, card table)") {
    Vec<char> pool = {};
    CTree t = {};
    ct_reset(&t, &pool, false);
    t.body = ct_add(&t, CS_BLOCK);
    ct_push(&t, t.body);

    auto make_call_stmt = [&](const char* fn, const char* arg, bool noret) -> u32 {
        const u32 st = ct_add(&t, CS_STMT);
        const u32 m = ct_mark(&t);
        ct_tok(&t, DTK_FUNC, fn);
        ct_tok(&t, DTK_PUNCT, "(");
        if (arg) ct_tok(&t, DTK_VAR, arg);
        ct_tok(&t, DTK_PUNCT, ")");
        t.nodes.data[st].e[2] = ct_run(&t, m);
        t.nodes.data[st].flags |= CSF_IMPURE | (noret ? CSF_NORET : 0);
        return st;
    };

    // 1. Metadata init guard: if (!byte_14001000) { il2cpp_codegen_initialize_runtime_metadata(k); byte_14001000 = 1; }
    {
        const u32 n_if = ct_add(&t, CS_IF);
        const u32 m = ct_mark(&t);
        ct_tok(&t, DTK_PUNCT, "!");
        ct_tok(&t, DTK_GLOBAL, "byte_14001000");
        t.nodes.data[n_if].e[0] = ct_run(&t, m);
        ct_push(&t, n_if);
        make_call_stmt("il2cpp_codegen_initialize_runtime_metadata", "k_foo", false);
        const u32 set = ct_add(&t, CS_STMT);
        const u32 m0 = ct_mark(&t); ct_tok(&t, DTK_GLOBAL, "byte_14001000"); t.nodes.data[set].e[0] = ct_run(&t, m0);
        const u32 m1 = ct_mark(&t); ct_tok(&t, DTK_SPACE, " "); ct_tok(&t, DTK_PUNCT, "="); ct_tok(&t, DTK_SPACE, " "); t.nodes.data[set].e[1] = ct_run(&t, m1);
        const u32 m2 = ct_mark(&t); ct_tok(&t, DTK_NUMBER, "1"); t.nodes.data[set].e[2] = ct_run(&t, m2);
        ct_pop(&t);
    }

    // 2. Standalone RhpEnsureClassConstructorRun(ctx);
    make_call_stmt("RhpEnsureClassConstructorRun", "ctx", false);

    // 3. Pure noreturn null-check throw: if (!v1) { il2cpp_codegen_raise_null_reference_exception(); }
    {
        const u32 n_if = ct_add(&t, CS_IF);
        const u32 m = ct_mark(&t);
        ct_tok(&t, DTK_PUNCT, "!");
        ct_tok(&t, DTK_VAR, "v1");
        t.nodes.data[n_if].e[0] = ct_run(&t, m);
        ct_push(&t, n_if);
        make_call_stmt("il2cpp_codegen_raise_null_reference_exception", nullptr, true);
        ct_pop(&t);
    }

    // 4. Bounds-check throw WITH else: if (idx >= len) { RhpThrowIndexOutOfRange(); } else { r = 42; }
    {
        const u32 n_if = ct_add(&t, CS_IF);
        const u32 m = ct_mark(&t);
        ct_tok(&t, DTK_VAR, "idx");
        ct_tok(&t, DTK_SPACE, " ");
        ct_tok(&t, DTK_PUNCT, ">=");
        ct_tok(&t, DTK_SPACE, " ");
        ct_tok(&t, DTK_VAR, "len");
        t.nodes.data[n_if].e[0] = ct_run(&t, m);
        ct_push(&t, n_if);
        make_call_stmt("RhpThrowIndexOutOfRange", nullptr, true);
        ct_pop(&t);

        const u32 n_else = ct_add(&t, CS_ELSE);
        ct_push(&t, n_else);
        const u32 keep = ct_add(&t, CS_STMT);
        const u32 m0 = ct_mark(&t); ct_tok(&t, DTK_VAR, "r"); t.nodes.data[keep].e[0] = ct_run(&t, m0);
        const u32 m1 = ct_mark(&t); ct_tok(&t, DTK_SPACE, " "); ct_tok(&t, DTK_PUNCT, "="); ct_tok(&t, DTK_SPACE, " "); t.nodes.data[keep].e[1] = ct_run(&t, m1);
        const u32 m2 = ct_mark(&t); ct_tok(&t, DTK_NUMBER, "42"); t.nodes.data[keep].e[2] = ct_run(&t, m2);
        ct_pop(&t);
    }

    // 5. GraalVM card-table byte-store barrier: *(uint8_t *)((ptr >> 9) + card_base) = 0;
    {
        const u32 wb = ct_add(&t, CS_STMT);
        const u32 m0 = ct_mark(&t);
        ct_tok(&t, DTK_PUNCT, "*");
        ct_tok(&t, DTK_PUNCT, "(");
        ct_tok(&t, DTK_TYPE, "uint8_t");
        ct_tok(&t, DTK_PUNCT, " *)");
        ct_tok(&t, DTK_PUNCT, "(");
        ct_tok(&t, DTK_PUNCT, "(");
        ct_tok(&t, DTK_VAR, "ptr");
        ct_tok(&t, DTK_SPACE, " ");
        ct_tok(&t, DTK_PUNCT, ">>");
        ct_tok(&t, DTK_SPACE, " ");
        ct_tok(&t, DTK_NUMBER, "9");
        ct_tok(&t, DTK_PUNCT, ")");
        ct_tok(&t, DTK_SPACE, " ");
        ct_tok(&t, DTK_PUNCT, "+");
        ct_tok(&t, DTK_SPACE, " ");
        ct_tok(&t, DTK_VAR, "card_base");
        ct_tok(&t, DTK_PUNCT, ")");
        t.nodes.data[wb].e[0] = ct_run(&t, m0);
        const u32 m1 = ct_mark(&t); ct_tok(&t, DTK_SPACE, " "); ct_tok(&t, DTK_PUNCT, "="); ct_tok(&t, DTK_SPACE, " "); t.nodes.data[wb].e[1] = ct_run(&t, m1);
        const u32 m2 = ct_mark(&t); ct_tok(&t, DTK_NUMBER, "0"); t.nodes.data[wb].e[2] = ct_run(&t, m2);
    }

    // 6. Real return statement: return r;
    {
        const u32 ret = ct_add(&t, CS_RETURN);
        const u32 m = ct_mark(&t);
        ct_tok(&t, DTK_VAR, "r");
        t.nodes.data[ret].e[0] = ct_run(&t, m);
    }
    ct_pop(&t);

    CHECK(cpass_runtime_idioms(&t, t.body));
    // Only the promoted `r = 42;` and `return r;` should remain!
    CHECK(ct_live_count(&t, t.body) == 2);
    const u32 n0 = ct_first_live(&t, t.body);
    const u32 n1 = ct_next_live(&t, n0);
    CHECK(t.nodes.data[n0].kind == CS_STMT);
    CHECK(t.nodes.data[n1].kind == CS_RETURN);

    ct_free(&t);
    vec_free(&pool);
}

// ---- A.5.2: Unity IL2CPP extensions ----

TEST(test_groupb_il2cpp_ext, "groupb: IL2CPP v16..23 / v104+, obfuscation, enums, il2cpp_init fallback") {
    char err[256];

    // 1. Pre-24 (v16, v20, v23) and Unity 6.x (v104, v105 with trailing descriptors)
    const u32 vers[] = { 16, 20, 23, 104, 105 };
    for (u32 fv : vers) {
        Vec<u8> buf = {};
        build_synth_il2_meta(fv, false, fv >= 104 ? 2 : 0, &buf);
        Arena a = {};
        arena_init(&a, 1 << 16);
        Il2Meta m = {};
        const bool ok = il2_meta_parse(&m, &a, buf.data, buf.count, err, sizeof(err));
        CHECKF(ok, "il2 v%u parse failed: %s", fv, err);
        if (ok) {
            CHECK(m.raw_version == fv && m.type_count == 2);
            CHECK(!strcmp(il2_meta_str(&m, m.types[1].name), "Color"));
        }
        arena_free(&a);
        vec_free(&buf);
    }

    // 2. Light obfuscation auto-probe: 1-byte XOR, 4-byte XOR, shifted header; plus strong encryption warning
    {
        Vec<u8> base = {};
        build_synth_il2_meta(29, false, 0, &base);

        // 2a: 1-byte XOR
        Vec<u8> x1 = {};
        put_b(&x1, base.data, base.count);
        for (u32 i = 0; i < x1.count; ++i) x1.data[i] ^= 0x5Au;
        {
            Arena a = {};
            arena_init(&a, 1 << 16);
            Il2Meta m = {};
            CHECKF(il2_meta_parse(&m, &a, x1.data, x1.count, err, sizeof(err)), "1B XOR: %s", err);
            CHECK(m.type_count == 2 && m.warnings[0] != 0);
            arena_free(&a);
        }
        vec_free(&x1);

        // 2b: 4-byte repeating XOR
        Vec<u8> x4 = {};
        put_b(&x4, base.data, base.count);
        const u8 key4[4] = { 0x11, 0x22, 0x33, 0x44 };
        for (u32 i = 0; i < x4.count; ++i) x4.data[i] ^= key4[i & 3];
        {
            Arena a = {};
            arena_init(&a, 1 << 16);
            Il2Meta m = {};
            CHECKF(il2_meta_parse(&m, &a, x4.data, x4.count, err, sizeof(err)), "4B XOR: %s", err);
            CHECK(m.type_count == 2 && m.warnings[0] != 0);
            arena_free(&a);
        }
        vec_free(&x4);

        // 2c: shifted header (+32 junk bytes)
        Vec<u8> sh = {};
        u8 junk[32];
        memset(junk, 0xCC, sizeof(junk));
        put_b(&sh, junk, sizeof(junk));
        put_b(&sh, base.data, base.count);
        {
            Arena a = {};
            arena_init(&a, 1 << 16);
            Il2Meta m = {};
            CHECKF(il2_meta_parse(&m, &a, sh.data, sh.count, err, sizeof(err)), "shifted: %s", err);
            CHECK(m.type_count == 2 && m.warnings[0] != 0);
            arena_free(&a);
        }
        vec_free(&sh);

        // 2d: high-entropy strong encryption -> actionable error mentioning entropy and magic
        u8 rnd[512];
        u32 st = 0x12345678u;
        for (u32 i = 0; i < sizeof(rnd); ++i) {
            st = st * 1664525u + 1013904223u;
            rnd[i] = (u8)(st >> 24);
        }
        {
            Arena a = {};
            arena_init(&a, 1 << 16);
            Il2Meta m = {};
            err[0] = 0;
            CHECK(!il2_meta_parse(&m, &a, rnd, sizeof(rnd), err, sizeof(err)));
            CHECKF(strstr(err, "entropy") != nullptr && strstr(err, "FAB11BAF") != nullptr, "err='%s'", err);
            arena_free(&a);
        }
        vec_free(&base);
    }

    // 3. Enum default values (v29+ compressed int32) + TK_ENUM in il2_types_build + il2_enum_const_name
    {
        Vec<u8> buf = {};
        build_synth_il2_meta(29, true, 0, &buf);
        Il2Info info = {};
        arena_init(&info.arena, 1 << 18);
        CHECKF(il2_meta_parse(&info.meta, &info.arena, buf.data, buf.count, err, sizeof(err)), "enum meta: %s", err);
        CHECK(info.meta.field_defval_count == 4);

        i64 v = 0;
        CHECK(il2_field_defval_int(&info.meta, 1, IL2T_I4, &v) && v == 0);
        CHECK(il2_field_defval_int(&info.meta, 2, IL2T_I4, &v) && v == 1);
        CHECK(il2_field_defval_int(&info.meta, 3, IL2T_I4, &v) && v == -1);
        CHECK(il2_field_defval_int(&info.meta, 4, IL2T_I4, &v) && v == 300);

        // Minimal image with 2 Il2CppType records: [0] instance int32, [1] static|literal int32
        u8 mem[0x400] = {};
        Segment seg = { 0x100, 0x200, 0x100, 0x200, SEG_READ, ".rdata", nullptr };
        Image img = {};
        img.format = FMT_PE;
        img.arch = ARCH_X64;
        img.base = 0x140000000ull;
        img.mem = mem;
        img.mem_size = sizeof(mem);
        img.segs = &seg;
        img.seg_count = 1;

        // Il2CppType is { u64 data; u16 attrs; u8 type; u8 bits; } (16 bytes on x64)
        // [0] at RVA 0x100: attrs=0x0006 (public), type=IL2T_I4
        mem[0x100 + 8] = 0x06; mem[0x100 + 10] = IL2T_I4;
        // [1] at RVA 0x110: attrs=0x0056 (public|static|literal), type=IL2T_I4
        mem[0x110 + 8] = 0x56; mem[0x110 + 10] = IL2T_I4;

        info.img = &img;
        info.ver = 290;
        info.bin_type_count = 2;
        Rva trvas[2] = { 0x100, 0x110 };
        info.type_rva = trvas;

        CHECK(il2_enum_const_name(&info, 1, 0) && !strcmp(il2_enum_const_name(&info, 1, 0), "Red"));
        CHECK(il2_enum_const_name(&info, 1, -1) && !strcmp(il2_enum_const_name(&info, 1, -1), "Blue"));
        CHECK(il2_enum_const_name(&info, 1, 300) && !strcmp(il2_enum_const_name(&info, 1, 300), "Alpha"));

        TypeTable tt = {};
        types_init(&tt, ABI_WIN64);
        DebugTypes dt = {};
        CHECK(il2_types_build(&tt, &info, &dt));
        const u32 eid = types_find_tag(&tt, "Game_Color");
        CHECK(eid != 0 && tt.types.data[eid].kind == TK_ENUM && dt.stats.enums >= 1 && dt.stats.consts >= 4);
        debug_types_free(&dt);
        types_free(&tt);
        arena_free(&info.arena);
        vec_free(&buf);
    }

    // 4. il2_locate_from_init bounded Zydis walk from exported il2cpp_init
    {
        u8 mem[0x4000] = {};
        Segment segs[2] = {
            { 0x1000, 0x1000, 0x1000, 0x1000, SEG_READ | SEG_EXEC | SEG_CODE, ".text", nullptr },
            { 0x2000, 0x1000, 0x2000, 0x1000, SEG_READ, ".rdata", nullptr },
        };
        const u64 base = 0x140000000ull;
        // Put a plausible CodeRegistration at RVA 0x2100 and MetadataRegistration at RVA 0x2200.
        // CodeRegistration (24.2+ layout): reversePInvokeCount=0, ..., codeGenModulesCount=1, codeGenModules=VA(0x2300)
        // MetadataRegistration: genericClassesCount=0..typesCount=4, types=VA(0x2380), fieldOffsetsCount=2, fieldOffsets=VA(0x23c0)
        auto w64 = [&](Rva r, u64 v) { memcpy(mem + r, &v, 8); };
        // Point codeGenModules[0] -> module struct at 0x2320 with name="Assembly-CSharp.dll" at 0x2360
        strcpy((char*)(mem + 0x2360), "Assembly-CSharp.dll");
        w64(0x2320, base + 0x2360);
        w64(0x2300, base + 0x2320);
        // CodeRegistration @ 0x2100 (v29 layout: slot 12 = codeGenModulesCount, slot 13 = codeGenModules)
        w64(0x2100 + 12 * 8, 1);
        w64(0x2100 + 13 * 8, base + 0x2300);
        // MetadataRegistration @ 0x2200: slot 6 = typeCount(4), slot 7 = types(0x2380),
        // slot 10 = fieldOffsetsCount(2), slot 11 = fieldOffsets(0x23c0),
        // slot 12 = typeDefinitionsSizesCount(2), slot 13 = typeDefinitionsSizes(0x23e0)
        w64(0x2200 + 6 * 8, 4);
        w64(0x2200 + 7 * 8, base + 0x2380);
        w64(0x2200 + 10 * 8, 2);
        w64(0x2200 + 11 * 8, base + 0x23c0);
        w64(0x2200 + 12 * 8, 2);
        w64(0x2200 + 13 * 8, base + 0x23e0);
        for (u32 i = 0; i < 4; ++i) w64(0x2380 + i * 8, base + 0x2400 + i * 16);
        for (u32 i = 0; i < 2; ++i) w64(0x23c0 + i * 8, base + 0x2500 + i * 8);
        for (u32 i = 0; i < 2; ++i) w64(0x23e0 + i * 8, base + 0x2540 + i * 16);

        // Code at RVA 0x1000 (il2cpp_init):
        //   48 8D 0D F9 10 00 00   lea rcx, [rip + 0x10F9]  ; 0x1007 + 0x10F9 = 0x2100 (code_reg)
        //   48 8D 15 F2 11 00 00   lea rdx, [rip + 0x11F2]  ; 0x100E + 0x11F2 = 0x2200 (meta_reg)
        //   E8 01 00 00 00         call 0x1014 (il2cpp_codegen_register)
        //   C3                     ret
        //   C3                     ret (at 0x1014)
        const u8 code[] = {
            0x48, 0x8D, 0x0D, 0xF9, 0x10, 0x00, 0x00,
            0x48, 0x8D, 0x15, 0xF2, 0x11, 0x00, 0x00,
            0xE8, 0x01, 0x00, 0x00, 0x00,
            0xC3,
            0xC3,
        };
        memcpy(mem + 0x1000, code, sizeof(code));

        Export exp = { 0x1000, "il2cpp_init", nullptr, 1, nullptr };
        Image img = {};
        img.format = FMT_PE;
        img.arch = ARCH_X64;
        img.base = base;
        img.mem = mem;
        img.mem_size = sizeof(mem);
        img.segs = segs;
        img.seg_count = 2;
        img.exports = &exp;
        img.export_count = 1;

        u64 cr = 0, mr = 0;
        CHECK(il2_locate_from_init(&img, &cr, &mr));
        CHECK(cr == base + 0x2100 && mr == base + 0x2200);
    }
}

// ---- A.5.3: .NET NativeAOT extensions ----

TEST(test_groupb_nativeaot_ext, "groupb: NativeAOT generics, InvokeMap, VirtualInvokeMap, RTTI, types") {
    // Test on committed .NET 8 st and .NET 10 nost fixtures.
    {
        Program p;
        if (open_corpus_gb("aot/nao_net10_nost.exe", &p)) {
            const NaoInfo* n = p.nao;
            CHECK(n != nullptr);
            if (n) {
                CHECKF(n->generic_named_types > 0, "expected generic instantiations named");
                bool saw_generic = false;
                for (u32 i = 0; i < n->mt_count; ++i)
                    if (n->mts[i].name && strchr(n->mts[i].name, '<') && strchr(n->mts[i].name, '>')) saw_generic = true;
                CHECK(saw_generic);
                // InvokeMap recovers Program::Main even in the stripped _nost build!
                CHECKF(n->invoke_method_count > 0, "expected InvokeMap methods");
                bool saw_main = false;
                for (u32 i = 0; i < n->invoke_method_count; ++i)
                    if (n->invoke_methods[i].name && strstr(n->invoke_methods[i].name, "::Main")) saw_main = true;
                CHECKF(saw_main, "expected Program::Main from InvokeMap in nao_net10_nost");

                Analysis a;
                CHECK(analysis_run(&p, &a, nullptr));
                CHECKF(find_func_named(&a, "PeregrineFixture.Program::Main") != NONE, "PeregrineFixture.Program::Main named in Analysis");
                CHECKF(a.rtti.vtable_count > 50, "expected RTTI vtables from NativeAOT MTs (%u)", a.rtti.vtable_count);

                const NaoMethodTable* circle = nullptr;
                for (u32 i = 0; i < n->mt_count; ++i)
                    if (n->mts[i].name && !strcmp(n->mts[i].name, "PeregrineFixture.Circle")) circle = &n->mts[i];
                CHECK(circle != nullptr);
                if (circle) CHECK(an_vtable_at(&a, circle->rva + 24) != nullptr);

                TypeTable tt = {};
                types_init(&tt, ABI_WIN64);
                DebugTypes dt = {};
                CHECK(nao_types_build(&tt, n, &p.img, &dt));
                CHECK(types_find_tag(&tt, "PeregrineFixture_Circle") != 0);
                CHECK(types_find_tag(&tt, "PeregrineFixture_Circle_vtable") != 0);
                debug_types_free(&dt);
                types_free(&tt);
                analysis_free(&a);
            }
            program_close(&p);
        }
    }
    {
        Program p;
        if (open_corpus_gb("aot/nao_net8_st.exe", &p)) {
            const NaoInfo* n = p.nao;
            CHECK(n != nullptr);
            if (n) {
                CHECKF(n->generic_named_types > 0, "net8 generic instantiations");
                CHECKF(n->invoke_method_count > 10, "net8 InvokeMap (%u)", n->invoke_method_count);
                CHECKF(n->vslot_count > 0, "net8 VirtualInvokeMap (%u)", n->vslot_count);
            }
            program_close(&p);
        }
    }
}

// ---- A.5.4: GraalVM Native-Image extensions ----

TEST(test_groupb_graalvm_ext, "groupb: GraalVM ACC_GRAAL64, uv5/sv5, CodeInfo, DynamicHub vtables, uncompressed ELF") {
    // 1. ACC_GRAAL64 & ACC_GRAAL64_SYSV descriptors
    {
        const CallConvDesc* w = abi_cc(ACC_GRAAL64);
        CHECK(w != nullptr && w->int_arg_count == 6 && w->float_arg_count == 8 && !w->positional);
        CHECK(w->int_args[0] == AR_DX && w->int_args[1] == AR_R8 && w->int_args[2] == AR_R9);
        CHECK(w->int_args[3] == AR_DI && w->int_args[4] == AR_SI && w->int_args[5] == AR_CX);
        CHECK(w->home_space == 0 && w->stack_arg_offset == 8);
        // Only rsp, r14, r15 are non-volatile; rbx/rbp/r12/r13 are volatile!
        CHECK(!(w->volatile_mask & (1ull << AR_R14)) && !(w->volatile_mask & (1ull << AR_R15)));
        CHECK((w->volatile_mask & (1ull << AR_BX)) && (w->volatile_mask & (1ull << AR_BP)));

        const CallConvDesc* u = abi_cc(ACC_GRAAL64_SYSV);
        CHECK(u != nullptr && u->int_arg_count == 6 && u->int_args[0] == AR_SI && u->int_args[5] == AR_DI);
        CHECK(!(u->volatile_mask & (1ull << AR_R14)) && !(u->volatile_mask & (1ull << AR_R15)));
    }

    // 2. Unsigned5 / Signed5 decoders
    {
        const u8 b1[] = { 42 };
        u64 uv = 0;
        CHECK(gvm_read_uv5(b1, b1 + 1, &uv) == 1 && uv == 42);
        // 192 + (1 << 6) = 256 -> [192, 1]
        const u8 b2[] = { 192, 1 };
        CHECK(gvm_read_uv5(b2, b2 + 2, &uv) == 2 && uv == 256);
        // Signed5 zig-zag: 0 -> 0, 1 -> -1, 2 -> 1, 3 -> -2
        i64 sv = 0;
        const u8 s1[] = { 1 }, s2[] = { 2 }, s3[] = { 3 };
        CHECK(gvm_read_sv5(s1, s1 + 1, &sv) == 1 && sv == -1);
        CHECK(gvm_read_sv5(s2, s2 + 1, &sv) == 1 && sv == 1);
        CHECK(gvm_read_sv5(s3, s3 + 1, &sv) == 1 && sv == -2);
    }

    // 3. Stripped GraalVM 21 fixture: ImageCodeInfo method names + DynamicHub vtables + RTTI + types
    {
        Program p;
        if (open_corpus_gb("graal/gvm21_plain.exe", &p)) {
            const GvmInfo* g = p.gvm;
            CHECK(g != nullptr);
            if (g) {
                CHECKF(g->method_count > 1000, "gvm21 CodeInfo methods (%u)", g->method_count);
                CHECKF(g->hub_vtable_off > 0 && g->vtable_entry_size == 8 && !g->vtable_relative,
                       "gvm21 vtable off=0x%x esz=%u rel=%u", g->hub_vtable_off, g->vtable_entry_size, g->vtable_relative);
                bool saw_main = false, saw_area = false;
                for (u32 i = 0; i < g->method_count; ++i) {
                    if (!strcmp(g->methods[i].name, "GvmHello::main")) saw_main = true;
                    if (!strcmp(g->methods[i].name, "GvmHello$Circle::area")) saw_area = true;
                }
                CHECKF(saw_main && saw_area, "gvm21 stripped methods: main=%d area=%d", saw_main, saw_area);

                const GvmHub* circle = nullptr;
                for (u32 i = 0; i < g->hub_count; ++i)
                    if (!strcmp(g->hubs[i].name, "GvmHello$Circle")) circle = &g->hubs[i];
                CHECK(circle != nullptr && circle->vtable_count >= 5);
                if (circle) {
                    bool found_area_slot = false;
                    for (u32 s = 0; s < circle->vtable_count; ++s) {
                        const Rva t = gvm_vtable_slot(g, &p.img, circle, s);
                        const GvmMethod* gm = gvm_method_at(g, t);
                        if (gm && !strcmp(gm->name, "GvmHello$Circle::area")) found_area_slot = true;
                    }
                    CHECK(found_area_slot);
                }

                Analysis a;
                CHECK(analysis_run(&p, &a, nullptr));
                CHECKF(find_func_named(&a, "GvmHello::main") != NONE, "gvm21_plain GvmHello::main in Analysis");
                CHECKF(a.rtti.vtable_count > 100, "gvm21 RTTI vtables (%u)", a.rtti.vtable_count);

                TypeTable tt = {};
                types_init(&tt, ABI_WIN64);
                DebugTypes dt = {};
                CHECK(gvm_types_build(&tt, g, &p.img, &dt));
                CHECK(types_find_tag(&tt, "GvmHello_Circle") != 0);
                CHECK(types_find_tag(&tt, "GvmHello_Circle_vtable") != 0);
                debug_types_free(&dt);
                types_free(&tt);
                analysis_free(&a);
            }
            program_close(&p);
        }
    }

    // 4. GraalVM 25 fixture: compact CodeInfo + RelativeCodePointers vtables
    {
        Program p;
        if (open_corpus_gb("graal/gvm25_g.exe", &p)) {
            const GvmInfo* g = p.gvm;
            CHECK(g != nullptr);
            if (g) {
                CHECKF(g->method_count > 1000, "gvm25 CodeInfo methods (%u)", g->method_count);
                CHECKF(g->hub_vtable_off > 0 && g->vtable_relative, "gvm25 relative vtables off=0x%x", g->hub_vtable_off);
                bool saw_area = false;
                for (u32 i = 0; i < g->method_count; ++i)
                    if (!strcmp(g->methods[i].name, "GvmHello$Circle::area")) saw_area = true;
                CHECKF(saw_area, "gvm25 CodeInfo GvmHello$Circle::area");
            }
            program_close(&p);
        }
    }

    // 5. Synthetic Linux ELF image with .svm_heap in ElfInfo.sections + 64-bit uncompressed heap pointers
    {
        u8 mem[0x3000] = {};
        const u64 base = 0x400000ull;
        const Rva heap_lo = 0x2000;
        // Layout inside [0x2000, 0x3000):
        //   0x2000: Class hub      (header -> 0x2000, name_off +0x10 -> 0x2100)
        //   0x2040: byte[] hub     (header -> 0x2000, name_off +0x10 -> 0x2100)
        //   0x2080: String hub     (header -> 0x2000, name_off +0x10 -> 0x2100)
        //   0x2100: String obj     (header -> 0x2080, value +0x08 -> 0x2140, hash +0x10 = hash("java.lang.String"), coder +0x14 = 0)
        //   0x2140: byte[] obj     (header -> 0x2040, len +0x08 = 16, data +0x0c = "java.lang.String")
        auto w64 = [&](Rva r, u64 v) { memcpy(mem + r, &v, 8); };
        auto w32 = [&](Rva r, u32 v) { memcpy(mem + r, &v, 4); };
        w64(0x2000, base + 0x2000); w64(0x2000 + 0x10, base + 0x2100);
        w64(0x2040, base + 0x2000); w64(0x2040 + 0x10, base + 0x2100);
        w64(0x2080, base + 0x2000); w64(0x2080 + 0x10, base + 0x2100);
        w64(0x2100, base + 0x2080);
        w64(0x2100 + 0x08, base + 0x2140);
        w32(0x2100 + 0x10, (u32)gvm_java_hash((const u8*)"java.lang.String", 16, false));
        mem[0x2100 + 0x14] = 0;
        w64(0x2140, base + 0x2040);
        w32(0x2140 + 0x08, 16);
        memcpy(mem + 0x2140 + 0x0C, "java.lang.String", 16);

        Segment seg = { heap_lo, 0x1000, heap_lo, 0x1000, SEG_READ | SEG_WRITE, "LOAD1", nullptr };
        ElfSection esec = {};
        esec.name = ".svm_heap";
        esec.rva = heap_lo;
        esec.size = 0x1000;
        ElfInfo elf = {};
        elf.elf_class = 2;
        elf.sections = &esec;
        elf.section_count = 1;

        Image img = {};
        img.format = FMT_ELF;
        img.arch = ARCH_X64;
        img.base = base;
        img.mem = mem;
        img.mem_size = sizeof(mem);
        img.segs = &seg;
        img.seg_count = 1;
        img.elf = &elf;

        Arena a = {};
        arena_init(&a, 1 << 16);
        GvmInfo g = {};
        CHECK(gvm_open(&g, &a, &img));
        CHECK(g.uncompressed_refs);
        CHECK(g.str_count >= 1 && g.hub_count >= 3);
        CHECK(gvm_string_at(&g, 0x2100) != nullptr);
        const GvmHub* sh = gvm_hub_at(&g, 0x2080);
        CHECK(sh != nullptr && !strcmp(sh->name, "java.lang.String"));
        arena_free(&a);
    }
}
