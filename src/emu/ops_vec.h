#pragma once
// Shared helpers of the AVX / AVX2 / AVX-512 handler files (VEX and EVEX forms; DESIGN.md §6.18). Include only from
// src/emu/**.cpp.
//
// Decoded form (block.cpp): vector operands are EMU_OPK_XMM with reg 0..31 and size 16 / 32 / 64; EmuInsn.enc says
// legacy / VEX / EVEX, emu_vlen(in) the vector length (16 for legacy, VEX.128, scalar forms), EmuInsn.evex the
// opmask / {z} / static rounding / {sae}; the EVEX {k} operand is not in op[] (operands keep their Intel order without
// it). Embedded broadcast: the memory operand has EMU_OPF_BCST and size = one element (emu_vrd replicates it).
// Gathers / scatters: the memory operand has EMU_OPF_VSIB (index = vector register, size = one data element;
// emu_ea_vsib per element). A handler serves every encoding of its mnemonic (vaddps is VEX.128/256 and
// EVEX.128/256/512 with masking): read with emu_vrd, compute on EmuZmm, write with emu_vwr.
//
//     u32 op_vpaddd(Emu* e, const EmuInsn* in) {
//         EmuZmm a, b, r;
//         VEC_RD(&in->op[1], a);
//         VEC_RDM(&in->op[2], b, 4);              // memory: o->size bytes or a {1to16} broadcast; {k}: masked
//                                                 // elements are not read (no fault)
//         const u32 n = emu_vlen(in) / 4;
//         for (u32 i = 0; i < n; ++i) r.d[i] = a.d[i] + b.d[i];
//         return emu_vwr(e, in, &in->op[0], &r, emu_vlen(in), 4, emu_kmask(e, in, n));
//     }
//
// Rules the helpers implement: VEX / EVEX register writes zero every bit above the written width (up to 511);
// legacy SSE writes keep them (ops_sse.h writes xmm[] only). EVEX merge-masking keeps disabled elements of the
// destination, {z} zeroes them; masked memory stores write only enabled elements and never fault on disabled ones.
#include "emu/ops_sse.h"

// ---- opmask ----

// The instruction's write mask for n elements (bit i = element i enabled): every bit without EVEX masking (k0).
inline u64 emu_kmask(const Emu* e, const EmuInsn* in, u32 n) {
    const u64 all = n >= 64 ? ~0ull : (1ull << n) - 1;
    const u32 k = in->evex & EMU_EVEX_MASK;
    return k ? e->cpu.k[k] & all : all;
}
// Scalar EVEX forms (vaddss xmm1 {k1}, xmm2, xmm3): only element 0 is masked; the other elements of the 128-bit
// result (copied from the first source) are always written.
inline u64 emu_kmask_scalar(const Emu* e, const EmuInsn* in) { return emu_kmask(e, in, 1) | ~1ull; }
inline bool emu_masking(const EmuInsn* in) { return (in->evex & EMU_EVEX_MASK) != 0; }

// ---- rounding / exceptions of EVEX forms ----

// The MXCSR a floating-point handler runs under: the guest's, with static rounding ({rn-sae} ...: RC replaced) and
// {sae} (every exception masked; the caller then drops the flags the operation raised: emu_vec_fp_done).
inline u32 emu_vec_mxcsr(const Emu* e, const EmuInsn* in) {
    u32 m = e->cpu.mxcsr;
    if (in->evex & EMU_EVEX_RC) m = (m & ~EMU_MXCSR_RC) | ((u32)((in->evex >> EMU_EVEX_RC_SHIFT) & 3) << 13);
    if (in->evex & EMU_EVEX_SAE) m |= EMU_MXCSR_MASKS;
    return m;
}
// Folds the MXCSR after the host operation back into the guest's: flags ORed in unless {sae}.
inline void emu_vec_fp_done(Emu* e, const EmuInsn* in, u32 csr_after) {
    if (!(in->evex & EMU_EVEX_SAE)) e->cpu.mxcsr |= csr_after & EMU_MXCSR_FLAGS;
}

// ---- operands ----

// Effective address of element i of a VSIB operand, given that element's index (sign-extended d / q index).
inline u64 emu_ea_vsib(const Emu* e, const EmuOp* o, i64 index) {
    u64 a = (u64)o->val + (u64)index * o->scale;
    if (o->base != EMU_NOREG) a += e->cpu.gpr[o->base];
    if (o->flags & EMU_OPF_ADDR32) a = (u32)a;
    if (o->seg == EMU_FS) a += e->cpu.fs_base;
    else if (o->seg == EMU_GS) a += e->cpu.gs_base;
    return a;
}

// Memory operand not aligned to `align` bytes (vmovaps / vmovdqa / vmovntps ... : #GP, checked before any #PF).
inline bool emu_vmisaligned(const Emu* e, const EmuOp* o, u32 align) {
    return o->kind == EMU_OPK_MEM && (emu_ea(e, o) & (align - 1)) != 0;
}

// Reads a vector source: a register (the whole zmm), memory (o->size bytes zero-extended; EMU_OPF_BCST: one element
// replicated over emu_vlen(in) bytes), a GPR / opmask / mm register or an immediate (in q[0]). Returns EMU_EX_NEXT or
// the fault to return.
u32 emu_vrd(Emu* e, const EmuInsn* in, const EmuOp* o, EmuZmm* v);
// The same with EVEX fault suppression: memory elements (esize bytes) disabled in `mask` are not read (zero) and
// cannot fault; a broadcast is not read when no element is enabled. Registers / a full mask: as emu_vrd. Measured on
// Zen 4: EVEX forms with a {k} mask and a memory source suppress like this (vpaddd zmm {k}, zmm, [m] too), so EVEX
// handlers read memory sources with VEC_RDM.
u32 emu_vrd_masked(Emu* e, const EmuInsn* in, const EmuOp* o, EmuZmm* v, u32 esize, u64 mask);

// Writes a vector result. Vector register: element i (esize bytes) of the low `bytes` takes r when mask bit i is set,
// else keeps the destination's (merging) or becomes 0 (EVEX {z}); bits from `bytes` up to 511 are zeroed. Memory: the
// enabled elements of the low `bytes` (each checked writable before any byte moves: a fault leaves memory unchanged).
// GPR / opmask / mm destinations: q[0] with their size rules (emu_wr). Returns EMU_EX_NEXT or the fault to return.
u32 emu_vwr(Emu* e, const EmuInsn* in, const EmuOp* o, const EmuZmm* r, u32 bytes, u32 esize, u64 mask);
// Unmasked write of the low `bytes` (VEX forms, EVEX forms without element masking).
inline u32 emu_vwr_all(Emu* e, const EmuInsn* in, const EmuOp* o, const EmuZmm* r, u32 bytes) {
    return emu_vwr(e, in, o, r, bytes, 8, ~0ull);
}

#define VEC_RD(op, var)                                             \
    do {                                                            \
        const u32 r_ = emu_vrd(e, in, (op), &(var));                \
        if (r_ != EMU_EX_NEXT) return r_;                           \
    } while (0)
// Source read with the instruction's own opmask over elements of `esize` bytes (fault suppression; the same as
// VEC_RD without EVEX masking).
#define VEC_RDM(op, var, esize)                                                                         \
    do {                                                                                                \
        const u32 es_ = (esize);                                                                        \
        const u32 r_ = emu_vrd_masked(e, in, (op), &(var), es_, emu_kmask(e, in, emu_vlen(in) / es_));  \
        if (r_ != EMU_EX_NEXT) return r_;                                                               \
    } while (0)

// Operand-form predicates.
inline bool emu_is_evex(const ZydisDecodedInstruction* zi, const ZydisDecodedOperand*) {
    return zi->encoding == ZYDIS_INSTRUCTION_ENCODING_EVEX;
}
inline bool emu_is_vex(const ZydisDecodedInstruction* zi, const ZydisDecodedOperand*) {
    return zi->encoding == ZYDIS_INSTRUCTION_ENCODING_VEX;
}
