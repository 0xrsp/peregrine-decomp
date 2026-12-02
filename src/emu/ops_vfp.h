#pragma once
// Floating point on the host FP unit (DESIGN.md §6.18): shared by ops_sse_fp.cpp (legacy SSE) and ops_avx_fp*.cpp
// (VEX / EVEX). Include only from those files.
//
// Every IEEE operation runs as a fixed host instruction (a "thunk": one asm statement that loads the MXCSR to run under,
// executes the instruction register to register and stores the MXCSR back), so results, flags, NaN propagation, DAZ /
// FTZ and the vendor's approximations (rcpps, rcp14 ...) are the host's. Thunk families by register width:
//   L  legacy SSE on xmm, two-operand: d = a, then `insn b, d` (legacy forms and the VEX.128 / VEX scalar forms of the
//      same operation: identical results on the low 128 bits, and no AVX needed on the host)
//   V  VEX on xmm (FMA, F16C: no legacy encoding)        Y  VEX on ymm (host AVX)
//   Z  EVEX on zmm with the write mask in k (masked elements are not computed: no flags, no faults; zero in d), used
//      for every EVEX form whatever its length: the mask covers only the elements of the guest's length
//   S  EVEX on xmm, no mask (EVEX-only scalar operations)
// Static rounding / {sae} run under a modified MXCSR (emu_vec_mxcsr); immediates that only select a rounding mode or
// suppress #P are folded into the MXCSR too, so one thunk serves them.
#include "emu/ops_vec.h"
#include <immintrin.h>

// d = op(a, b) under MXCSR *csr (flags accumulate in *csr). Unary operations read b; d is also an input for FMA /
// fixupimm / dot products. k: the Z family's write mask over elements (ignored by the others).
typedef void (*EmuVfFn)(EmuZmm* d, const EmuZmm* a, const EmuZmm* b, u64 k, u32* csr);

// Host features the thunks need (cpuid + XCR0, detected at startup).
enum : u32 {
    EMU_VFH_AVX = 1,
    EMU_VFH_FMA = 2,
    EMU_VFH_F16C = 4,
    EMU_VFH_512 = 8,            // AVX-512 F (zmm / opmask state enabled by the OS)
    EMU_VFH_DQ = 16,            // AVX-512 DQ
    EMU_VFH_BF16 = 32,          // AVX-512 BF16
};
bool emu_vf_host(u32 need);     // every EMU_VFH_* bit of `need` available
// Tests: pretend the host lacks the EMU_VFH_* features in `mask` (software fallbacks run instead); returns the old mask.
u32 emu_vf_host_disable(u32 mask);

// Runs fn under MXCSR `csr` (its flags cleared first) and ORs the flags it raised, & keep, into the guest MXCSR. A host
// #XM (unmasked exception in csr) becomes the guest's #XM: the guest MXCSR gets the fault's flags & keep, d is undefined.
// Returns EMU_EX_NEXT or the fault.
u32 emu_vf_exec(Emu* e, EmuVfFn fn, EmuZmm* d, const EmuZmm* a, const EmuZmm* b, u64 k, u32 csr,
                u32 keep = EMU_MXCSR_FLAGS);
// Folds software-computed flags into the guest MXCSR, or raises #XM when one of them is unmasked in csr (hardware
// checks every element before writing any: the caller writes nothing in that case).
u32 emu_vf_flags(Emu* e, u32 flags, u32 csr, u32 keep = EMU_MXCSR_FLAGS);
// Stops as unimplemented: the host lacks what this form needs and there is no software fallback.
u32 emu_vf_nohost(Emu* e, const EmuInsn* in);

// The flags an instruction keeps: none with {sae} / static rounding.
inline u32 emu_vf_keep(const EmuInsn* in) { return (in->evex & EMU_EVEX_SAE) ? 0u : (u32)EMU_MXCSR_FLAGS; }
// Number of sources (operands after the destination, without a trailing immediate).
inline u32 emu_vf_nsrc(const EmuInsn* in) {
    return in->opcount - 1u - (in->opcount && in->op[in->opcount - 1].kind == EMU_OPK_IMM ? 1u : 0u);
}

// ---- generic handlers (ops_avx_fp.cpp) ----

enum : u8 {
    EMU_VFO_DST_IN = 1,         // the destination register is also an input (FMA, fixupimm, vdpbf16ps)
};

// Software fallback: r = op(d, a, b) over n elements (bit i of k: element i enabled, disabled ones are left alone)
// under MXCSR csr; *flags = the flags raised. The caller folds them (emu_vf_flags).
typedef void (*EmuVfSoftFn)(EmuZmm* r, const EmuZmm* d, const EmuZmm* a, const EmuZmm* b, u32 n, u64 k, u32 csr,
                            u32* flags);

struct EmuVfOp {
    EmuVfFn l, y, z;            // VEX.128 (L or V thunk; scalar forms: their one thunk) / VEX.256 / EVEX (Z / S)
    u8 esd, ess;                // destination / source element bytes
    u8 flags;                   // EMU_VFO_*
    u8 need_v, need_z;          // EMU_VFH_* the l / y thunks need (beyond SSE4.1 for L) and the z thunk needs
    EmuVfSoftFn soft;           // used instead of the thunk when the host lacks its feature (null: unimplemented)
};

// Packed form: dst = op[0], sources op[1..] (one: unary, two: binary; a trailing imm is the thunk's business), EVEX
// masking over vlen / max(esd, ess) elements. Writes op[0].size bytes (memory destinations: the enabled elements).
u32 emu_vf_packed(Emu* e, const EmuInsn* in, const EmuVfOp* op, u32 csr, u32 keep);
// Scalar form: op[0] = op(op[1], op[2]) on element 0, the rest of op[1] (op[0] with EMU_VFO_DST_IN) above it; EVEX
// masking of element 0 (a disabled element is not computed and its memory operand not read). Thunk: op->l (op->z for
// EVEX forms when set).
u32 emu_vf_scalar(Emu* e, const EmuInsn* in, const EmuVfOp* op, u32 csr, u32 keep);

// ---- software floating point (ops_avx_fp_soft.cpp): fallbacks for hosts without FMA3 / F16C / AVX-512 BF16 ----
// Element operations under MXCSR csr (rounding, DAZ, FTZ, masks); flags raised are ORed into *flags. Underflow is
// detected after rounding (x86), an unmasked #O / #U hides #P of that element.

// x * y + z correctly rounded (es 4: f32, 8: f64), product negated / z negated as the FMA flavour asks; NaN priority
// is x -> y -> z (matches hardware FMA3 after 132 / 213 / 231 operand muxing, measured on Zen 4).
u64 emu_vf_fma(u32 es, u64 x, u64 y, u64 z, bool neg_prod, bool neg_z, u32 csr, u32* flags);
u32 emu_vf_h2f(u16 h, u32* flags);                          // vcvtph2ps (exact)
u16 emu_vf_f2h(u32 f, u32 csr, u32* flags);                 // vcvtps2ph (rounding from csr; FTZ not applied)
u16 emu_vf_f2bf(u32 f);                                     // vcvtneps2bf16: RNE, denormals to zero, no flags
// The flags a packed operation reports from its elements' flags: an unmasked pre-computation exception (#I #D #Z)
// stops the post-computation ones (#O #U #P) from being reported.
inline u32 emu_vf_vector_flags(u32 all, u32 csr) {
    const u32 pre = all & (EMU_MXCSR_IE | EMU_MXCSR_DE | EMU_MXCSR_ZE);
    return (pre & ~(csr >> 7)) ? pre : all;
}

// ---- thunk families ----

#define EMU_VF_PRO "stmxcsr %[save]\n\tldmxcsr %[csr]\n\t"
#define EMU_VF_EPI "\n\tstmxcsr %[csr]\n\tldmxcsr %[save]"

#define EMU_VF_TGT_AVX __attribute__((target("avx")))
#define EMU_VF_TGT_FMA __attribute__((target("avx,fma")))
#define EMU_VF_TGT_F16C __attribute__((target("avx,f16c")))
#define EMU_VF_TGT_512 __attribute__((target("avx512f")))

// One thunk template (I: the instruction's immediate, %[i]). The asm text names d / a / b / i (Z family also m: the
// write mask, kd: an opmask destination) with width modifiers (%x / %t / %g = xmm / ymm / zmm).
#define EMU_VF_THUNK(name, T, bytes, cons, tgt, init_d, text)                                                  \
    template <int I>                                                                                           \
    tgt void name(EmuZmm* d, const EmuZmm* a, const EmuZmm* b, u64, u32* csr) {                                \
        T va, vb, vd;                                                                                          \
        u32 save = 0;                                                                                          \
        memcpy(&va, a, bytes);                                                                                 \
        memcpy(&vb, b, bytes);                                                                                 \
        memcpy(&vd, init_d, bytes);                                                                            \
        __asm__ volatile(EMU_VF_PRO text EMU_VF_EPI                                                            \
                         : [d] "+" cons(vd), [csr] "+m"(*csr), [save] "+m"(save)                               \
                         : [a] cons(va), [b] cons(vb), [i] "i"(I));                                            \
        memcpy(d, &vd, bytes);                                                                                 \
    }
#define EMU_VF_ZTHUNK(name, text)                                                                              \
    template <int I>                                                                                           \
    EMU_VF_TGT_512 void name(EmuZmm* d, const EmuZmm* a, const EmuZmm* b, u64 k, u32* csr) {                   \
        __m512 va, vb, vd;                                                                                     \
        __mmask16 m = (__mmask16)k, kd = 0;                                                                    \
        u32 save = 0;                                                                                          \
        memcpy(&va, a, 64);                                                                                    \
        memcpy(&vb, b, 64);                                                                                    \
        memcpy(&vd, d, 64);                                                                                    \
        __asm__ volatile(EMU_VF_PRO text EMU_VF_EPI                                                            \
                         : [d] "+v"(vd), [kd] "=k"(kd), [csr] "+m"(*csr), [save] "+m"(save)                    \
                         : [a] "v"(va), [b] "v"(vb), [m] "Yk"(m), [i] "i"(I));                                 \
        memcpy(d, &vd, 64);                                                                                    \
        (void)kd;                                                                                              \
    }

#define EMU_VF_L(name, text) EMU_VF_THUNK(name, __m128, 16, "x", , a, text)
#define EMU_VF_V(name, tgt, text) EMU_VF_THUNK(name, __m128, 16, "x", tgt, d, text)
#define EMU_VF_Y(name, tgt, text) EMU_VF_THUNK(name, __m256, 32, "x", tgt, d, text)
#define EMU_VF_S(name, text) EMU_VF_THUNK(name, __m128, 16, "v", EMU_VF_TGT_512, d, text)
#define EMU_VF_Z(name, text) EMU_VF_ZTHUNK(name, text)

// Operand patterns (AT&T order: sources first).
#define EMU_VF_MZ " %{%[m]%}%{z%}"
#define EMU_VF_X3(insn) insn " %x[b], %x[a], %x[d]"
#define EMU_VF_Y3(insn) insn " %t[b], %t[a], %t[d]"
#define EMU_VF_Z3(insn) insn " %g[b], %g[a], %g[d]" EMU_VF_MZ
#define EMU_VF_X3I(insn) insn " %[i], %x[b], %x[a], %x[d]"
#define EMU_VF_Y3I(insn) insn " %[i], %t[b], %t[a], %t[d]"
#define EMU_VF_Z3I(insn) insn " %[i], %g[b], %g[a], %g[d]" EMU_VF_MZ
// unary: dw / sw = destination / source width modifier ("x" "t" "g")
#define EMU_VF_U(insn, dw, sw) insn " %" sw "[b], %" dw "[d]"
#define EMU_VF_UI(insn, dw, sw) insn " %[i], %" sw "[b], %" dw "[d]"
#define EMU_VF_ZU(insn, dw, sw) insn " %" sw "[b], %" dw "[d]" EMU_VF_MZ
#define EMU_VF_ZUI(insn, dw, sw) insn " %[i], %" sw "[b], %" dw "[d]" EMU_VF_MZ

// The legacy SSE thunks (ops_sse_fp.cpp), shared with the VEX.128 / scalar forms. Two-operand: d = op(a, b).
#define EMU_VF_LEGACY_LIST(X)                                                                          \
    X(ADDPS, "addps") X(ADDSS, "addss") X(ADDPD, "addpd") X(ADDSD, "addsd")                            \
    X(SUBPS, "subps") X(SUBSS, "subss") X(SUBPD, "subpd") X(SUBSD, "subsd")                            \
    X(MULPS, "mulps") X(MULSS, "mulss") X(MULPD, "mulpd") X(MULSD, "mulsd")                            \
    X(DIVPS, "divps") X(DIVSS, "divss") X(DIVPD, "divpd") X(DIVSD, "divsd")                            \
    X(MINPS, "minps") X(MINSS, "minss") X(MINPD, "minpd") X(MINSD, "minsd")                            \
    X(MAXPS, "maxps") X(MAXSS, "maxss") X(MAXPD, "maxpd") X(MAXSD, "maxsd")                            \
    X(SQRTPS, "sqrtps") X(SQRTSS, "sqrtss") X(SQRTPD, "sqrtpd") X(SQRTSD, "sqrtsd")                    \
    X(RCPPS, "rcpps") X(RCPSS, "rcpss") X(RSQRTPS, "rsqrtps") X(RSQRTSS, "rsqrtss")                    \
    X(HADDPS, "haddps") X(HADDPD, "haddpd") X(HSUBPS, "hsubps") X(HSUBPD, "hsubpd")                    \
    X(ADDSUBPS, "addsubps") X(ADDSUBPD, "addsubpd")                                                    \
    X(CVTPS2PD, "cvtps2pd") X(CVTPD2PS, "cvtpd2ps") X(CVTDQ2PS, "cvtdq2ps") X(CVTPS2DQ, "cvtps2dq")    \
    X(CVTTPS2DQ, "cvttps2dq") X(CVTDQ2PD, "cvtdq2pd") X(CVTPD2DQ, "cvtpd2dq") X(CVTTPD2DQ, "cvttpd2dq") \
    X(CVTSS2SD, "cvtss2sd") X(CVTSD2SS, "cvtsd2ss")

enum EmuVfLegacy : u32 {
#define EMU_VF_X_ID(n, s) EMU_VFL_##n,
    EMU_VF_LEGACY_LIST(EMU_VF_X_ID)
#undef EMU_VF_X_ID
    // imm8 forms at fixed immediates: compares with predicate 0 (quiet) / 1 (signaling) raise the flags of every
    // quiet / signaling predicate; round with imm 4 (MXCSR rounding, #P reported) serves every immediate
    EMU_VFL_CMPPS_Q, EMU_VFL_CMPPS_S, EMU_VFL_CMPSS_Q, EMU_VFL_CMPSS_S,
    EMU_VFL_CMPPD_Q, EMU_VFL_CMPPD_S, EMU_VFL_CMPSD_Q, EMU_VFL_CMPSD_S,
    EMU_VFL_ROUNDPS, EMU_VFL_ROUNDSS, EMU_VFL_ROUNDPD, EMU_VFL_ROUNDSD,
    // integer source b->q[0] (cvtsi2ss / sd, 32 / 64-bit), integer destination d->q[0] (zero-extended, q[1] = 0)
    EMU_VFL_CVTSI2SS32, EMU_VFL_CVTSI2SS64, EMU_VFL_CVTSI2SD32, EMU_VFL_CVTSI2SD64,
    EMU_VFL_CVTSS2SI32, EMU_VFL_CVTSS2SI64, EMU_VFL_CVTTSS2SI32, EMU_VFL_CVTTSS2SI64,
    EMU_VFL_CVTSD2SI32, EMU_VFL_CVTSD2SI64, EMU_VFL_CVTTSD2SI32, EMU_VFL_CVTTSD2SI64,
    // d->q[0] = the ZF PF CF comiss & co. set (q[1] = 0)
    EMU_VFL_COMISS, EMU_VFL_UCOMISS, EMU_VFL_COMISD, EMU_VFL_UCOMISD,
    EMU_VFL_COUNT,
};
extern const EmuVfFn g_emu_vf_legacy[EMU_VFL_COUNT];
