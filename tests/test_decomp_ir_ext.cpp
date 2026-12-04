// Track 2 IR / lifting / intrinsics / CFG pass tests: _ReturnAddress(), _AddressOfReturnAddress(), fldcw / fnstcw,
// rdrand / rdtscp / rdpmc / cmpxchg16b / lsl / repe cmpsb / repne scasb, call+int3 padding suppression, 16-byte
// stack struct __insert elimination, x86 _SEH_prolog4 frames, x86 64-bit edx:eax returns, and IR CFG passes
// (pir_prop_conds, pir_thread_jumps, pir_split_irreducible).
#include "test.h"
#include "arch/asm.h"
#include "decomp/decomp.h"
#include <stdio.h>
#include <string.h>

namespace {
bool ext_has(const Vec<char>& t, const char* s) { return t.count && strstr(t.data, s) != nullptr; }

struct SynthImg {
    u8 buf[0x2000];
    Program p;
    Analysis a;
    Decompiler d;
    bool ok;
};

bool synth_init(SynthImg* s, Arch arch, Abi abi, u64 base, const char* code) {
    memset(s, 0, sizeof(*s));
    memset(s->buf, 0xCC, sizeof(s->buf));
    constexpr Rva TEXT_RVA = 0x1000;
    constexpr u32 TEXT_SIZE = 0x1000;
    AsmOpts aopts = {};
    aopts.arch = arch;
    aopts.va = base + TEXT_RVA;
    AsmResult ares = {};
    if (!asm_assemble(&aopts, code, s->buf + TEXT_RVA, TEXT_SIZE, &ares) || !ares.size) {
        CHECKF(false, "asm line %u: %s", ares.err_line, ares.err);
        return false;
    }
    LoadOptions lopts = {};
    lopts.format = FMT_RAW;
    lopts.arch = arch;
    lopts.has_base = true;
    lopts.base = base;
    lopts.has_entry = true;
    lopts.entry = base + TEXT_RVA;
    lopts.no_debug_info = true;
    char err[256];
    if (!program_open_buffer(&s->p, s->buf, sizeof(s->buf), "synth_ir_ext.exe", err, sizeof(err), &lopts)) {
        CHECKF(false, "open: %s", err);
        return false;
    }
    s->p.img.format = FMT_PE;
    s->p.img.abi = abi;
    Segment* segs = arena_push_array<Segment>(&s->p.arena, 1);
    if (!segs) { program_close(&s->p); return false; }
    segs[0] = Segment{ TEXT_RVA, TEXT_SIZE, TEXT_RVA, TEXT_SIZE, SEG_READ | SEG_EXEC | SEG_CODE, ".text", nullptr };
    s->p.img.segs = segs;
    s->p.img.seg_count = 1;
    if (!analysis_run(&s->p, &s->a, nullptr)) { program_close(&s->p); return false; }
    if (!decomp_init(&s->d, &s->a, nullptr)) { analysis_free(&s->a); program_close(&s->p); return false; }
    s->ok = true;
    return true;
}

void synth_free(SynthImg* s) {
    if (!s->ok) return;
    decomp_free(&s->d);
    analysis_free(&s->a);
    program_close(&s->p);
    s->ok = false;
}

u32 collect_entry_calls(const Analysis* a, Rva* out, u32 cap) {
    const u32 efi = an_func_at(a, 0x1000);
    if (efi == NONE) return 0;
    const Func& ef = a->funcs[efi];
    u32 n = 0;
    for (u32 bi = ef.first_block; bi < ef.first_block + ef.block_count; ++bi) {
        const Block& b = a->blocks[bi];
        for (u32 ii = b.first_insn; ii < b.first_insn + b.insn_count; ++ii)
            if ((a->insns[ii].flow == FLOW_CALL || a->insns[ii].flow == FLOW_CALL_NORET) &&
                a->insns[ii].target != RVA_NONE && n < cap)
                out[n++] = a->insns[ii].target;
    }
    return n;
}

bool decomp_rva(SynthImg* s, Rva rva, DecompOut* out, Vec<char>* text) {
    const u32 fi = an_func_at(&s->a, rva);
    CHECKF(fi != NONE, "func at 0x%X not found", rva);
    if (fi == NONE) return false;
    const bool ok = decomp_function(&s->d, fi, 0, out);
    CHECKF(ok, "func at 0x%X failed to decompile", rva);
    if (!ok) return false;
    text->count = 0;
    decomp_join(out, text);
    if (g_verbose) printf("---- 0x%X\n%s", rva, text->data);
    return true;
}

u32 ir_add_block(PirFunc* f, Rva start) {
    PirBlock* b = vec_push(&f->blocks);
    if (!b) return NONE;
    b->start = start;
    b->first = f->order.count;
    b->count = 0;
    b->succ = f->succs.count;
    b->nsucc = 0;
    b->idom = NONE;
    b->rpo = NONE;
    return f->blocks.count - 1;
}

void ir_set_succs(PirFunc* f, u32 b, const u32* s, u32 n) {
    f->blocks.data[b].succ = f->succs.count;
    f->blocks.data[b].nsucc = n;
    for (u32 i = 0; i < n; ++i) vec_push(&f->succs, s[i]);
}

u32 ir_emit(PirFunc* f, u32 b, u16 kind, u8 size, u32 dst, const u32* srcs, u32 nsrc) {
    const u32 oi = pir_op(f, kind, size, dst, srcs, nsrc);
    if (oi == NONE) return NONE;
    if (!f->blocks.data[b].count) f->blocks.data[b].first = f->order.count;
    f->ops.data[oi].block = b;
    f->ops.data[oi].addr = f->blocks.data[b].start;
    if (dst != NONE && f->vals.data[dst].kind == V_SSA) f->vals.data[dst].def = oi;
    vec_push(&f->order, oi);
    ++f->blocks.data[b].count;
    return oi;
}

bool is_cfg_reducible(const PirFunc* f) {
    const u32 nb = f->blocks.count;
    if (!nb || f->entry >= nb) return true;
    u8 state[64] = {};
    u32 stk[128] = {};
    if (nb > 64) return false;
    u32 sp = 0;
    stk[sp++] = f->entry;
    stk[sp++] = 0;
    state[f->entry] = 1;
    while (sp) {
        const u32 p = stk[sp - 2];
        u32& ei = stk[sp - 1];
        const PirBlock& BP = f->blocks.data[p];
        if (ei < BP.nsucc) {
            const u32 h = f->succs.data[BP.succ + ei++];
            if (h >= nb) continue;
            if (state[h] == 0) {
                state[h] = 1;
                stk[sp++] = h;
                stk[sp++] = 0;
            } else if (state[h] == 1 && !pir_dominates(f, h, p)) {
                return false;
            }
        } else {
            state[p] = 2;
            sp -= 2;
        }
    }
    return true;
}
}  // namespace

TEST(test_decomp_ir_ext_x64, "decomp IR ext x64: ReturnAddress, fldcw, intrinsics, 16B insert, call+int3") {
    const char* code =
        "entry:\n"
        "  sub rsp, 0x28\n"
        "  call fn_retaddr\n"
        "  call fn_addr_retaddr\n"
        "  call fn_fldcw\n"
        "  call fn_rdrand\n"
        "  call fn_rdtscp\n"
        "  call fn_rdpmc\n"
        "  call fn_cmpxchg16b\n"
        "  call fn_lsl\n"
        "  call fn_cmpsb\n"
        "  call fn_insert16\n"
        "  call fn_call_int3\n"
        "  add rsp, 0x28\n"
        "  ret\n"
        // 0: _ReturnAddress()
        "fn_retaddr:\n"
        "  mov rax, qword ptr [rsp]\n"
        "  ret\n"
        // 1: _AddressOfReturnAddress()
        "fn_addr_retaddr:\n"
        "  lea rax, [rsp]\n"
        "  ret\n"
        // 2: fnstcw / fldcw
        "fn_fldcw:\n"
        "  sub rsp, 0x18\n"
        "  fnstcw word ptr [rsp]\n"
        "  or word ptr [rsp], 0x0C00\n"
        "  fldcw word ptr [rsp]\n"
        "  add rsp, 0x18\n"
        "  ret\n"
        // 3: rdrand retry loop (FK_CF)
        "fn_rdrand:\n"
        "rdrand_retry:\n"
        "  rdrand eax\n"
        "  jnc rdrand_retry\n"
        "  ret\n"
        // 4: rdtscp (64-bit timestamp, aux in ecx)
        "fn_rdtscp:\n"
        "  rdtscp\n"
        "  shl rdx, 32\n"
        "  or rax, rdx\n"
        "  ret\n"
        // 5: rdpmc (ecx counter -> 64-bit value)
        "fn_rdpmc:\n"
        "  rdpmc\n"
        "  shl rdx, 32\n"
        "  or rax, rdx\n"
        "  ret\n"
        // 6: lock cmpxchg16b (FK_ZF -> sete al)
        "fn_cmpxchg16b:\n"
        "  push rbx\n"
        "  mov rbx, r8\n"
        "  mov rax, qword ptr [r9]\n"
        "  mov rdx, qword ptr [r9+8]\n"
        "  lock cmpxchg16b oword ptr [r9]\n"
        "  sete al\n"
        "  movzx eax, al\n"
        "  pop rbx\n"
        "  ret\n"
        // 7: lsl + jz (FK_ZF)
        "fn_lsl:\n"
        "  lsl eax, ecx\n"
        "  jz lsl_ok\n"
        "  xor eax, eax\n"
        "lsl_ok:\n"
        "  ret\n"
        // 8: repe cmpsb (memcmp + FK_SUB)
        "fn_cmpsb:\n"
        "  push rsi\n"
        "  push rdi\n"
        "  mov rsi, rcx\n"
        "  mov rdi, rdx\n"
        "  mov rcx, r8\n"
        "  repe cmpsb\n"
        "  sete al\n"
        "  movzx eax, al\n"
        "  pop rdi\n"
        "  pop rsi\n"
        "  ret\n"
        // 9: 16-byte stack struct written as two 8-byte halves, read as 16 bytes -> folded P_CONCAT, zero __insert
        "fn_insert16:\n"
        "  sub rsp, 0x28\n"
        "  mov qword ptr [rsp], rcx\n"
        "  mov qword ptr [rsp+8], rdx\n"
        "  movups xmm0, xmmword ptr [rsp]\n"
        "  movups xmmword ptr [r8], xmm0\n"
        "  add rsp, 0x28\n"
        "  ret\n"
        // 10: call + trailing int3 padding in dead-end block (no __debugbreak)
        "fn_call_int3:\n"
        "  sub rsp, 0x28\n"
        "  call rcx\n"
        "  int3\n";

    SynthImg s;
    if (!synth_init(&s, ARCH_X64, ABI_WIN64, 0x140000000ull, code)) return;
    Rva targets[16] = {};
    const u32 nt = collect_entry_calls(&s.a, targets, 16);
    CHECKF(nt == 11, "expected 11 x64 test funcs, got %u", nt);
    if (nt == 11) {
        DecompOut out = {};
        Vec<char> t = {};
        if (decomp_rva(&s, targets[0], &out, &t)) {
            CHECKF(ext_has(t, "_ReturnAddress()"), "fn_retaddr: missing _ReturnAddress()\n%s", t.data);
            CHECKF(!ext_has(t, "in_rsp"), "fn_retaddr: leaked in_rsp\n%s", t.data);
        }
        if (decomp_rva(&s, targets[1], &out, &t)) {
            CHECKF(ext_has(t, "_AddressOfReturnAddress()"), "fn_addr_retaddr: missing _AddressOfReturnAddress()\n%s", t.data);
        }
        if (decomp_rva(&s, targets[2], &out, &t)) {
            CHECKF(ext_has(t, "__fnstcw(") && ext_has(t, "__fldcw("), "fn_fldcw: missing __fnstcw/__fldcw\n%s", t.data);
        }
        if (decomp_rva(&s, targets[3], &out, &t)) {
            CHECKF(ext_has(t, "_rdrand32_step("), "fn_rdrand: missing _rdrand32_step\n%s", t.data);
            CHECKF(!ext_has(t, "__flag"), "fn_rdrand: unresolved flag left\n%s", t.data);
        }
        if (decomp_rva(&s, targets[4], &out, &t)) {
            CHECKF(ext_has(t, "__rdtscp("), "fn_rdtscp: missing __rdtscp\n%s", t.data);
            CHECKF(!ext_has(t, "_out"), "fn_rdtscp: _out fallback left\n%s", t.data);
        }
        if (decomp_rva(&s, targets[5], &out, &t)) {
            CHECKF(ext_has(t, "__readpmc("), "fn_rdpmc: missing __readpmc\n%s", t.data);
        }
        if (decomp_rva(&s, targets[6], &out, &t)) {
            CHECKF(ext_has(t, "_InterlockedCompareExchange128("), "fn_cmpxchg16b: missing _InterlockedCompareExchange128\n%s", t.data);
            CHECKF(!ext_has(t, "__flag"), "fn_cmpxchg16b: unresolved flag left\n%s", t.data);
        }
        if (decomp_rva(&s, targets[7], &out, &t)) {
            CHECKF(ext_has(t, "__segmentlimit("), "fn_lsl: missing __segmentlimit\n%s", t.data);
            CHECKF(!ext_has(t, "__flag"), "fn_lsl: unresolved flag left\n%s", t.data);
        }
        if (decomp_rva(&s, targets[8], &out, &t)) {
            CHECKF(ext_has(t, "memcmp("), "fn_cmpsb: missing memcmp\n%s", t.data);
            CHECKF(!ext_has(t, "__flag"), "fn_cmpsb: unresolved flag left\n%s", t.data);
        }
        if (decomp_rva(&s, targets[9], &out, &t)) {
            CHECKF(!ext_has(t, "__insert("), "fn_insert16: leftover __insert\n%s", t.data);
        }
        if (decomp_rva(&s, targets[10], &out, &t)) {
            CHECKF(!ext_has(t, "__debugbreak"), "fn_call_int3: trailing int3 emitted __debugbreak\n%s", t.data);
        }
        vec_free(&t);
        decomp_out_free(&out);
    }
    synth_free(&s);
}

TEST(test_decomp_ir_ext_x86, "decomp IR ext x86: _SEH_prolog4 frame and 64-bit edx:eax return") {
    const char* code =
        "entry:\n"
        "  call fn_seh\n"
        "  call fn_ret64_cdq\n"
        "  call fn_ret64_add\n"
        "  call fn_ret32_idiv\n"
        "  ret\n"
        // Structural __SEH_prolog4 stub: push imm32; mov eax, fs:[0]; push eax; ret
        "seh_prolog4:\n"
        "  db 0x68, 0x00, 0x10, 0x00, 0x10, 0x64, 0xA1, 0x00, 0x00, 0x00, 0x00, 0x50, 0xC3\n"
        // Structural __SEH_epilog4 stub: mov ecx, [ebp-0x10]; mov fs:[0], ecx; pop ecx; ret
        "seh_epilog4:\n"
        "  db 0x8B, 0x4D, 0xF0, 0x64, 0x89, 0x0D, 0x00, 0x00, 0x00, 0x00, 0x59, 0xC3\n"
        // 0: x86 _SEH_prolog4 frame -> zero in_ebp, suppressed prolog/epilog calls
        "fn_seh:\n"
        "  push 0x10\n"
        "  push 0x10002000\n"
        "  call seh_prolog4\n"
        "  mov eax, dword ptr [ebp+8]\n"
        "  add eax, dword ptr [ebp+0x0C]\n"
        "  mov dword ptr [ebp-0x18], eax\n"
        "  mov eax, dword ptr [ebp-0x18]\n"
        "  call seh_epilog4\n"
        "  ret\n"
        // 1: 64-bit return via cdq
        "fn_ret64_cdq:\n"
        "  mov eax, dword ptr [esp+4]\n"
        "  cdq\n"
        "  ret\n"
        // 2: 64-bit return via add/adc into edx:eax
        "fn_ret64_add:\n"
        "  mov eax, dword ptr [esp+4]\n"
        "  mov edx, dword ptr [esp+8]\n"
        "  add eax, dword ptr [esp+0x0C]\n"
        "  adc edx, dword ptr [esp+0x10]\n"
        "  ret\n"
        // 3: 32-bit return via idiv (guardrail: edx remainder must NOT become 64-bit return)
        "fn_ret32_idiv:\n"
        "  mov eax, dword ptr [esp+4]\n"
        "  cdq\n"
        "  idiv dword ptr [esp+8]\n"
        "  ret\n";

    SynthImg s;
    if (!synth_init(&s, ARCH_X86, ABI_WIN32, 0x10000000ull, code)) return;
    Rva targets[8] = {};
    const u32 nt = collect_entry_calls(&s.a, targets, 8);
    CHECKF(nt == 4, "expected 4 x86 test funcs, got %u", nt);
    if (nt == 4) {
        DecompOut out = {};
        Vec<char> t = {};
        if (decomp_rva(&s, targets[0], &out, &t)) {
            CHECKF(!ext_has(t, "in_ebp"), "fn_seh: leaked in_ebp\n%s", t.data);
            CHECKF(out.ret == RET_INT, "fn_seh: expected RET_INT, got %u\n%s", out.ret, t.data);
            const char* body = t.count ? strchr(t.data, '{') : nullptr;
            CHECKF(body && !strstr(body, "sub_10001"), "fn_seh: SEH prolog/epilog call leaked\n%s", t.data);
        }
        if (decomp_rva(&s, targets[1], &out, &t)) {
            CHECKF(out.ret == RET_INT && s.d.f.ret_size == 8, "fn_ret64_cdq: expected 8-byte int return, got ret=%u sz=%u\n%s",
                   out.ret, s.d.f.ret_size, t.data);
        }
        if (decomp_rva(&s, targets[2], &out, &t)) {
            CHECKF(out.ret == RET_INT && s.d.f.ret_size == 8, "fn_ret64_add: expected 8-byte int return, got ret=%u sz=%u\n%s",
                   out.ret, s.d.f.ret_size, t.data);
            CHECKF(!ext_has(t, "in_edx"), "fn_ret64_add: leaked in_edx\n%s", t.data);
        }
        if (decomp_rva(&s, targets[3], &out, &t)) {
            CHECKF(out.ret == RET_INT && s.d.f.ret_size == 4, "fn_ret32_idiv: expected 4-byte int return, got ret=%u sz=%u\n%s",
                   out.ret, s.d.f.ret_size, t.data);
        }
        vec_free(&t);
        decomp_out_free(&out);
    }
    synth_free(&s);
}

TEST(test_decomp_ir_cfg_passes, "decomp IR CFG passes: pir_prop_conds, pir_thread_jumps, pir_split_irreducible") {
    // Minimal synthetic image to provide a valid Decompiler (arena + cc) for direct PIR pass unit tests.
    SynthImg s;
    if (!synth_init(&s, ARCH_X64, ABI_WIN64, 0x140000000ull, "entry:\n  xor eax, eax\n  ret\n")) return;

    // 1. pir_prop_conds: dominating `x == 0` folds redundant nested `if (x == 0)` and prunes dead arm.
    {
        PirFunc f = {};
        pir_reset(&f);
        f.an = &s.a;
        f.prog = &s.p;
        f.dc = &s.d;
        f.arch = ARCH_X64;
        f.ptr = 8;
        f.cc = abi_cc(ACC_WIN64);
        f.ssa = true;

        const u32 b0 = ir_add_block(&f, 0x1000);
        const u32 b1 = ir_add_block(&f, 0x1010);
        const u32 b2 = ir_add_block(&f, 0x1020);
        const u32 b3 = ir_add_block(&f, 0x1030);
        const u32 b4 = ir_add_block(&f, 0x1040);
        const u32 b0s[2] = { b1, b2 };
        const u32 b1s[2] = { b3, b4 };
        ir_set_succs(&f, b0, b0s, 2);
        ir_set_succs(&f, b1, b1s, 2);

        const u32 xloc = pir_reg_loc(&f, AR_CX);
        const u32 x = pir_new_val(&f, V_SSA, 4, xloc);
        const u32 c0 = pir_const(&f, 0, 4);
        const u32 eq1 = pir_new_val(&f, V_SSA, 1, NONE);
        const u32 eq1s[2] = { x, c0 };
        ir_emit(&f, b0, P_EQ, 1, eq1, eq1s, 2);
        ir_emit(&f, b0, P_CBRANCH, 0, NONE, &eq1, 1);

        const u32 eq2 = pir_new_val(&f, V_SSA, 1, NONE);
        const u32 eq2s[2] = { x, c0 };
        ir_emit(&f, b1, P_EQ, 1, eq2, eq2s, 2);
        ir_emit(&f, b1, P_CBRANCH, 0, NONE, &eq2, 1);

        const u32 r2 = pir_const(&f, 99, 4);
        ir_emit(&f, b2, P_RET, 0, NONE, &r2, 1);
        const u32 r3 = pir_const(&f, 1, 4);
        ir_emit(&f, b3, P_RET, 0, NONE, &r3, 1);
        const u32 r4 = pir_const(&f, 2, 4);
        ir_emit(&f, b4, P_RET, 0, NONE, &r4, 1);

        pir_build_cfg_info(&f);
        CHECK(pir_prop_conds(&f));
        CHECKF(f.blocks.data[b1].nsucc == 1 && f.succs.data[f.blocks.data[b1].succ] == b3,
               "pir_prop_conds: expected b1 -> b3, got nsucc=%u", f.blocks.data[b1].nsucc);
        CHECKF(f.blocks.data[b4].rpo == NONE, "pir_prop_conds: b4 should be unreachable");
        pir_free(&f);
    }

    // 2. pir_thread_jumps: predecessor B1 passes constant 1 into join J(B3) -> retargets B1 directly to B4.
    {
        PirFunc f = {};
        pir_reset(&f);
        f.an = &s.a;
        f.prog = &s.p;
        f.dc = &s.d;
        f.arch = ARCH_X64;
        f.ptr = 8;
        f.cc = abi_cc(ACC_WIN64);
        f.ssa = true;

        const u32 b0 = ir_add_block(&f, 0x1000);
        const u32 b1 = ir_add_block(&f, 0x1010);
        const u32 b2 = ir_add_block(&f, 0x1020);
        const u32 b3 = ir_add_block(&f, 0x1030);
        const u32 b4 = ir_add_block(&f, 0x1040);
        const u32 b5 = ir_add_block(&f, 0x1050);
        const u32 b0s[2] = { b1, b2 };
        const u32 b3s[2] = { b4, b5 };
        ir_set_succs(&f, b0, b0s, 2);
        ir_set_succs(&f, b1, &b3, 1);
        ir_set_succs(&f, b2, &b3, 1);
        ir_set_succs(&f, b3, b3s, 2);

        const u32 cloc = pir_reg_loc(&f, AR_CX);
        const u32 dloc = pir_reg_loc(&f, AR_DX);
        const u32 cond = pir_new_val(&f, V_SSA, 1, cloc);
        const u32 x = pir_new_val(&f, V_SSA, 4, dloc);
        ir_emit(&f, b0, P_CBRANCH, 0, NONE, &cond, 1);
        ir_emit(&f, b1, P_BRANCH, 0, NONE, nullptr, 0);
        ir_emit(&f, b2, P_BRANCH, 0, NONE, nullptr, 0);

        const u32 c1 = pir_const(&f, 1, 4);
        const u32 phi_v = pir_new_val(&f, V_SSA, 4, dloc);
        const u32 ps[2] = { c1, x };
        ir_emit(&f, b3, P_PHI, 4, phi_v, ps, 2);
        const u32 cmp = pir_new_val(&f, V_SSA, 1, NONE);
        const u32 cmps[2] = { phi_v, c1 };
        ir_emit(&f, b3, P_EQ, 1, cmp, cmps, 2);
        ir_emit(&f, b3, P_CBRANCH, 0, NONE, &cmp, 1);

        const u32 r4 = pir_const(&f, 10, 4);
        ir_emit(&f, b4, P_RET, 0, NONE, &r4, 1);
        const u32 r5 = pir_const(&f, 20, 4);
        ir_emit(&f, b5, P_RET, 0, NONE, &r5, 1);

        pir_build_cfg_info(&f);
        CHECK(pir_thread_jumps(&f));
        CHECKF(f.blocks.data[b1].nsucc == 1 && f.succs.data[f.blocks.data[b1].succ] == b4,
               "pir_thread_jumps: expected b1 -> b4, got succ=%u",
               f.blocks.data[b1].nsucc ? f.succs.data[f.blocks.data[b1].succ] : NONE);
        CHECKF(f.blocks.data[b3].npred == 1, "pir_thread_jumps: expected b3 npred=1, got %u", f.blocks.data[b3].npred);
        pir_free(&f);
    }

    // 3. pir_split_irreducible: pre-SSA 2-entry irreducible loop becomes reducible and builds SSA cleanly.
    {
        PirFunc f = {};
        pir_reset(&f);
        f.an = &s.a;
        f.prog = &s.p;
        f.dc = &s.d;
        f.arch = ARCH_X64;
        f.ptr = 8;
        f.cc = abi_cc(ACC_WIN64);
        f.ssa = false;

        const u32 b0 = ir_add_block(&f, 0x1000);
        const u32 b1 = ir_add_block(&f, 0x1010);
        const u32 b2 = ir_add_block(&f, 0x1020);
        const u32 b3 = ir_add_block(&f, 0x1030);
        const u32 b0s[2] = { b1, b2 };
        const u32 b1s[2] = { b2, b3 };
        const u32 b2s[2] = { b1, b3 };
        ir_set_succs(&f, b0, b0s, 2);
        ir_set_succs(&f, b1, b1s, 2);
        ir_set_succs(&f, b2, b2s, 2);

        const u32 ax_loc = pir_reg_loc(&f, AR_AX);
        const u32 cx_loc = pir_reg_loc(&f, AR_CX);
        const u32 ax = f.locs.data[ax_loc].val;
        const u32 cx = f.locs.data[cx_loc].val;
        const u32 c0 = pir_const(&f, 0, 8);
        const u32 c1 = pir_const(&f, 1, 8);
        const u32 c2 = pir_const(&f, 2, 8);
        const u32 c10 = pir_const(&f, 10, 8);

        const u32 t0 = pir_new_val(&f, V_SSA, 1, NONE);
        const u32 cmp0[2] = { cx, c0 };
        ir_emit(&f, b0, P_NE, 1, t0, cmp0, 2);
        ir_emit(&f, b0, P_CBRANCH, 0, NONE, &t0, 1);

        const u32 add1[2] = { ax, c1 };
        ir_emit(&f, b1, P_ADD, 8, ax, add1, 2);
        const u32 t1 = pir_new_val(&f, V_SSA, 1, NONE);
        const u32 cmp1[2] = { ax, c10 };
        ir_emit(&f, b1, P_ULT, 1, t1, cmp1, 2);
        ir_emit(&f, b1, P_CBRANCH, 0, NONE, &t1, 1);

        const u32 add2[2] = { ax, c2 };
        ir_emit(&f, b2, P_ADD, 8, ax, add2, 2);
        const u32 t2 = pir_new_val(&f, V_SSA, 1, NONE);
        const u32 cmp2[2] = { ax, c10 };
        ir_emit(&f, b2, P_ULT, 1, t2, cmp2, 2);
        ir_emit(&f, b2, P_CBRANCH, 0, NONE, &t2, 1);

        ir_emit(&f, b3, P_RET, 0, NONE, &ax, 1);

        pir_build_cfg_info(&f);
        CHECKF(!is_cfg_reducible(&f), "expected initial CFG to be irreducible");
        CHECK(pir_split_irreducible(&f));
        CHECKF(f.blocks.count > 4, "expected duplicated block(s), got %u", f.blocks.count);
        CHECKF(is_cfg_reducible(&f), "expected CFG to be reducible after pir_split_irreducible");
        CHECK(pir_build_ssa(&f));
        pir_free(&f);
    }

    synth_free(&s);
}

// More unsplittable irreducible loops than pir_split_irreducible remembers as skipped: it used to find the first one it
// could not record again and again forever (the GUI's background decompile stalled with every worker spinning).
TEST(test_decomp_ir_split_many, "decomp IR: pir_split_irreducible stops on many unsplittable irreducible loops") {
    SynthImg s;
    if (!synth_init(&s, ARCH_X64, ABI_WIN64, 0x140000000ull, "entry:\n  xor eax, eax\n  ret\n")) return;
    PirFunc f = {};
    pir_reset(&f);
    f.an = &s.a;
    f.prog = &s.p;
    f.dc = &s.d;
    f.arch = ARCH_X64;
    f.ptr = 8;
    f.cc = abi_cc(ACC_WIN64);

    // Region k: d -> {x, y}, x -> {y, next}, y -> {x, next}; x and y are too big to duplicate (> 48 ops).
    constexpr u32 REGIONS = 40, BODY_OPS = 50;
    const u32 ax_loc = pir_reg_loc(&f, AR_AX);      // (may grow `locs`: not inside the subscript)
    const u32 ax = f.locs.data[ax_loc].val;
    const u32 c1 = pir_const(&f, 1, 8);
    for (u32 k = 0; k < REGIONS; ++k) {
        const u32 d = k * 3, x = d + 1, y = d + 2, next = d + 3;
        for (u32 b = d; b <= y; ++b) {
            ir_add_block(&f, 0x1000 + b * 0x10);
            const u32 t = pir_new_val(&f, V_SSA, 1, NONE);
            const u32 cmp[2] = { ax, c1 };
            for (u32 i = 0; b != d && i < BODY_OPS; ++i) ir_emit(&f, b, P_ADD, 8, ax, cmp, 2);
            ir_emit(&f, b, P_ULT, 1, t, cmp, 2);
            ir_emit(&f, b, P_CBRANCH, 0, NONE, &t, 1);
            const u32 succ[2] = { b == d ? x : b == x ? y : x, b == d ? y : next };
            ir_set_succs(&f, b, succ, 2);
        }
    }
    const u32 last = ir_add_block(&f, 0x1000 + REGIONS * 3 * 0x10);
    ir_emit(&f, last, P_RET, 0, NONE, &ax, 1);
    pir_build_cfg_info(&f);

    CHECK(!pir_split_irreducible(&f));
    CHECKF(f.blocks.count == REGIONS * 3 + 1, "expected no duplicated blocks, got %u", f.blocks.count);
    pir_free(&f);
    synth_free(&s);
}
