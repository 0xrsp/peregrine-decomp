// SSE floating point: arithmetic, compares, conversions, rounding, min / max / sqrt / rcp / rsqrt, horizontal ops,
// dot products (docs/notes/emu-sse.md).
//
// Every IEEE operation runs as the same instruction on the host's SSE unit, register to register, under the guest's
// MXCSR (rounding mode, DAZ, FTZ, exception masks; flags cleared); the flags it raises are ORed into the guest MXCSR.
// Results are therefore bit-exact with the host, including NaN propagation, denormal handling, integer-indefinite
// conversions and the implementation-specific approximations of rcpps / rsqrtps. Only fixed host instructions run on
// guest data: no guest code ever runs on the host. The whole load-MXCSR / operate / store-MXCSR / restore sequence is
// one asm statement so the compiler cannot move the operation out of the guest's MXCSR window.
//
// Unmasked exceptions (rare: Windows masks all of them): the host runs with the guest's masks, so the CPU itself
// decides what an unmasked exception reports (an exact tiny result raises #U, an unmasked #U / #O hides #P of that
// element, pre-computation exceptions stop the post-computation ones ...); the host #XM is caught (SEH) and becomes
// the guest's #XM with the destination unchanged. A masked-only MXCSR (the normal case) never faults on the host.
#include "emu/ops_sse.h"
#include <immintrin.h>
#include <windows.h>

namespace {

// x = op(x, y) under MXCSR *csr; *csr = MXCSR afterwards (flags ORed in).
typedef void (*HostFn)(EmuXmm* x, const EmuXmm* y, u32* csr);

#define HOST_PROLOG "stmxcsr %[save]\n\tldmxcsr %[csr]\n\t"
#define HOST_EPILOG "\n\tstmxcsr %[csr]\n\tldmxcsr %[save]"

// xmm, xmm forms (AT&T operand order: source, destination).
#define HOST_XX(name, insn)                                                                            \
    void h_##name(EmuXmm* x, const EmuXmm* y, u32* csr) {                                              \
        __m128 a, b;                                                                                   \
        u32 save = 0;                                                                                  \
        memcpy(&a, x, 16);                                                                             \
        memcpy(&b, y, 16);                                                                             \
        __asm__ volatile(HOST_PROLOG insn " %[b], %[a]" HOST_EPILOG                                    \
                         : [a] "+x"(a), [csr] "+m"(*csr), [save] "+m"(save)                            \
                         : [b] "x"(b));                                                                \
        memcpy(x, &a, 16);                                                                             \
    }

// xmm, xmm, imm8 forms (cmpps / roundps ...): one instance per immediate.
#define HOST_XXI(name, insn)                                                                           \
    template <int I>                                                                                   \
    void h_##name(EmuXmm* x, const EmuXmm* y, u32* csr) {                                              \
        __m128 a, b;                                                                                   \
        u32 save = 0;                                                                                  \
        memcpy(&a, x, 16);                                                                             \
        memcpy(&b, y, 16);                                                                             \
        __asm__ volatile(HOST_PROLOG insn " %[i], %[b], %[a]" HOST_EPILOG                              \
                         : [a] "+x"(a), [csr] "+m"(*csr), [save] "+m"(save)                            \
                         : [b] "x"(b), [i] "i"(I));                                                    \
        memcpy(x, &a, 16);                                                                             \
    }

// Integer source (y->q[0], 32 or 64-bit GPR) into an xmm (cvtsi2ss / cvtsi2sd).
#define HOST_XG(name, insn, T)                                                                         \
    void h_##name(EmuXmm* x, const EmuXmm* y, u32* csr) {                                              \
        __m128 a;                                                                                      \
        const T g = (T)y->q[0];                                                                        \
        u32 save = 0;                                                                                  \
        memcpy(&a, x, 16);                                                                             \
        __asm__ volatile(HOST_PROLOG insn " %[g], %[a]" HOST_EPILOG                                    \
                         : [a] "+x"(a), [csr] "+m"(*csr), [save] "+m"(save)                            \
                         : [g] "r"(g));                                                                \
        memcpy(x, &a, 16);                                                                             \
    }

// xmm source into a 32 / 64-bit integer (x->q[0], zero-extended): cvt(t)ss2si / cvt(t)sd2si.
#define HOST_GX(name, insn, T)                                                                         \
    void h_##name(EmuXmm* x, const EmuXmm* y, u32* csr) {                                              \
        __m128 b;                                                                                      \
        T g;                                                                                           \
        u32 save = 0;                                                                                  \
        memcpy(&b, y, 16);                                                                             \
        __asm__ volatile(HOST_PROLOG insn " %[b], %[g]" HOST_EPILOG                                    \
                         : [g] "=&r"(g), [csr] "+m"(*csr), [save] "+m"(save)                           \
                         : [b] "x"(b));                                                                \
        x->q[0] = (u64)g;                                                                              \
        x->q[1] = 0;                                                                                   \
    }

// comiss / ucomiss / comisd / ucomisd: x->q[0] = the ZF PF CF they set (OF SF AF cleared).
#define HOST_CMPFLAGS(name, insn)                                                                      \
    void h_##name(EmuXmm* x, const EmuXmm* y, u32* csr) {                                              \
        __m128 a, b;                                                                                   \
        u8 z, p, c;                                                                                    \
        u32 save = 0;                                                                                  \
        memcpy(&a, x, 16);                                                                             \
        memcpy(&b, y, 16);                                                                             \
        __asm__ volatile(HOST_PROLOG insn " %[b], %[a]\n\tsetz %[z]\n\tsetp %[p]\n\tsetc %[c]" HOST_EPILOG \
                         : [z] "=&q"(z), [p] "=&q"(p), [c] "=&q"(c), [csr] "+m"(*csr), [save] "+m"(save) \
                         : [a] "x"(a), [b] "x"(b)                                                      \
                         : "cc");                                                                      \
        x->q[0] = (z ? EMU_ZF : 0) | (p ? EMU_PF : 0) | (c ? EMU_CF : 0);                              \
        x->q[1] = 0;                                                                                   \
    }

// ---- the host operations ----

// Two-operand forms; the list also generates the rows (mnemonic = name) and their ids.
#define FP_XX_LIST(X)                                                                                  \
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

#define X_DEF(n, s) HOST_XX(n, s)
FP_XX_LIST(X_DEF)
#undef X_DEF

HOST_XXI(CMPPS, "cmpps")
HOST_XXI(CMPSS, "cmpss")
HOST_XXI(CMPPD, "cmppd")
HOST_XXI(CMPSD, "cmpsd")
HOST_XXI(ROUNDPS, "roundps")
HOST_XXI(ROUNDSS, "roundss")
HOST_XXI(ROUNDPD, "roundpd")
HOST_XXI(ROUNDSD, "roundsd")

HOST_XG(CVTSI2SS32, "cvtsi2ssl", u32)
HOST_XG(CVTSI2SS64, "cvtsi2ssq", u64)
HOST_XG(CVTSI2SD32, "cvtsi2sdl", u32)
HOST_XG(CVTSI2SD64, "cvtsi2sdq", u64)

HOST_GX(CVTSS2SI32, "cvtss2si", u32)
HOST_GX(CVTSS2SI64, "cvtss2si", u64)
HOST_GX(CVTTSS2SI32, "cvttss2si", u32)
HOST_GX(CVTTSS2SI64, "cvttss2si", u64)
HOST_GX(CVTSD2SI32, "cvtsd2si", u32)
HOST_GX(CVTSD2SI64, "cvtsd2si", u64)
HOST_GX(CVTTSD2SI32, "cvttsd2si", u32)
HOST_GX(CVTTSD2SI64, "cvttsd2si", u64)

HOST_CMPFLAGS(COMISS, "comiss")
HOST_CMPFLAGS(UCOMISS, "ucomiss")
HOST_CMPFLAGS(COMISD, "comisd")
HOST_CMPFLAGS(UCOMISD, "ucomisd")

#define IMM8(f) { f<0>, f<1>, f<2>, f<3>, f<4>, f<5>, f<6>, f<7> }
#define IMM16(f) { f<0>, f<1>, f<2>, f<3>, f<4>, f<5>, f<6>, f<7>, f<8>, f<9>, f<10>, f<11>, f<12>, f<13>, f<14>, f<15> }

// Legacy cmpps & co. use imm8[2:0] (bits 7:3 reserved), roundps & co. imm8[3:0].
const HostFn s_imm_fns[8][16] = {
    IMM8(h_CMPPS), IMM8(h_CMPSS), IMM8(h_CMPPD), IMM8(h_CMPSD),
    IMM16(h_ROUNDPS), IMM16(h_ROUNDSS), IMM16(h_ROUNDPD), IMM16(h_ROUNDSD),
};
enum : u32 { I_CMPPS, I_CMPSS, I_CMPPD, I_CMPSD, I_ROUNDPS, I_ROUNDSS, I_ROUNDPD, I_ROUNDSD };

// ---- handlers ----

bool is_float_exception(DWORD code) {
    switch (code) {
        case STATUS_FLOAT_DENORMAL_OPERAND: case STATUS_FLOAT_DIVIDE_BY_ZERO: case STATUS_FLOAT_INEXACT_RESULT:
        case STATUS_FLOAT_INVALID_OPERATION: case STATUS_FLOAT_OVERFLOW: case STATUS_FLOAT_UNDERFLOW:
        case STATUS_FLOAT_MULTIPLE_FAULTS: case STATUS_FLOAT_MULTIPLE_TRAPS:
            return true;
    }
    return false;
}

LONG fp_filter(EXCEPTION_POINTERS* ep, u32* csr) {
    if (!is_float_exception(ep->ExceptionRecord->ExceptionCode)) return EXCEPTION_CONTINUE_SEARCH;
    *csr = ep->ContextRecord->MxCsr;
    return EXCEPTION_EXECUTE_HANDLER;
}

// fn with unmasked exceptions in *csr: false when the host raised #XM (*csr = MXCSR at the fault, x unchanged).
__declspec(noinline) bool host_guarded(HostFn fn, EmuXmm* x, const EmuXmm* y, u32* csr) {
    const u32 host = _mm_getcsr();
    u32 at_fault = 0;
    __try {
        fn(x, y, csr);
    } __except (fp_filter(GetExceptionInformation(), &at_fault)) {
        _mm_setcsr(host);
        *csr = at_fault;
        return false;
    }
    return true;
}

// Runs fn under the guest's MXCSR and ORs the raised flags into it. EMU_EX_NEXT (result in x) or the #XM fault
// (x unchanged, exc.code = the flags the fault reported).
u32 host_run(Emu* e, HostFn fn, EmuXmm* x, const EmuXmm* y) {
    u32 csr = e->cpu.mxcsr & ~(u32)EMU_MXCSR_FLAGS;
    if ((csr & EMU_MXCSR_MASKS) == EMU_MXCSR_MASKS) {
        fn(x, y, &csr);
    } else if (!host_guarded(fn, x, y, &csr)) {
        e->cpu.mxcsr |= csr & EMU_MXCSR_FLAGS;
        return emu_raise(e, EMU_EXC_XM, csr & EMU_MXCSR_FLAGS);
    }
    e->cpu.mxcsr |= csr & EMU_MXCSR_FLAGS;
    return EMU_EX_NEXT;
}

#define HOST_RUN(fn, x, y)                                          \
    do {                                                            \
        const u32 r_ = host_run(e, (fn), (x), (y));                 \
        if (r_ != EMU_EX_NEXT) return r_;                           \
    } while (0)

// x = op(dst, src): the host function in aux. Packed m128 sources must be aligned; scalar ones read 4 / 8 bytes.
u32 run_fp(Emu* e, const EmuInsn* in, HostFn fn) {
    EmuXmm* d = emu_xmm(e, &in->op[0]);
    EmuXmm x = *d, y;
    SSE_RD(&in->op[1], y);
    HOST_RUN(fn, &x, &y);
    *d = x;
    return EMU_EX_NEXT;
}

#define X_FN(n, s) h_##n,
const HostFn s_xx_fns[] = { FP_XX_LIST(X_FN) };
#undef X_FN

u32 op_fp(Emu* e, const EmuInsn* in) { return run_fp(e, in, s_xx_fns[in->aux]); }

u32 op_fp_imm(Emu* e, const EmuInsn* in) {
    const u32 mask = in->aux < I_ROUNDPS ? 7 : 15;
    return run_fp(e, in, s_imm_fns[in->aux][emu_sse_imm(in) & mask]);
}

// cvtsi2ss / cvtsi2sd xmm, r/m32|64 (aux: 0 ss, 1 sd).
u32 op_cvtsi2f(Emu* e, const EmuInsn* in) {
    static const HostFn fns[2][2] = { { h_CVTSI2SS32, h_CVTSI2SS64 }, { h_CVTSI2SD32, h_CVTSI2SD64 } };
    return run_fp(e, in, fns[in->aux][in->op[1].size == 8]);
}

// cvt(t)ss2si / cvt(t)sd2si r32|64, xmm/m32|m64 (aux 0..3: ss, tss, sd, tsd).
u32 op_cvtf2si(Emu* e, const EmuInsn* in) {
    static const HostFn fns[4][2] = { { h_CVTSS2SI32, h_CVTSS2SI64 }, { h_CVTTSS2SI32, h_CVTTSS2SI64 },
                                      { h_CVTSD2SI32, h_CVTSD2SI64 }, { h_CVTTSD2SI32, h_CVTTSD2SI64 } };
    const EmuOp* d = &in->op[0];
    EmuXmm x = {}, y;
    SSE_RD(&in->op[1], y);
    HOST_RUN(fns[in->aux][d->size == 8], &x, &y);
    emu_gpr_set(&e->cpu, d->reg, d->size, x.q[0]);
    return EMU_EX_NEXT;
}

// comiss / ucomiss / comisd / ucomisd (aux 0..3).
u32 op_comi(Emu* e, const EmuInsn* in) {
    static const HostFn fns[4] = { h_COMISS, h_UCOMISS, h_COMISD, h_UCOMISD };
    EmuXmm x = *emu_xmm(e, &in->op[0]), y;
    SSE_RD(&in->op[1], y);
    HOST_RUN(fns[in->aux], &x, &y);
    emu_flags_put(&e->cpu, EMU_STATUS_FLAGS, x.q[0]);
    return EMU_EX_NEXT;
}

// dpps / dppd as the SDM defines them (products of the lanes selected by imm8[7:4], else +0.0; pairwise sums; the
// sum broadcast to the lanes selected by imm8[3:0]), run as the hardware stages it: one packed multiply (unselected
// lanes multiply 0 * 0: +0.0, no flags), then horizontal adds. Each stage reports its exceptions like the packed
// instruction it resembles (an unmasked invalid product suppresses the other products' overflow / precision flags),
// which the differential test confirmed against the host.
u32 op_dpps(Emu* e, const EmuInsn* in) {
    EmuXmm* d = emu_xmm(e, &in->op[0]);
    EmuXmm t = *d, b;
    SSE_RD(&in->op[1], b);
    const u32 imm = emu_sse_imm(in);
    for (u32 i = 0; i < 4; ++i)
        if (!((imm >> (4 + i)) & 1)) t.d[i] = b.d[i] = 0;
    HOST_RUN(h_MULPS, &t, &b);
    HOST_RUN(h_HADDPS, &t, &t);         // t0 + t1, t2 + t3
    HOST_RUN(h_HADDPS, &t, &t);         // (t0 + t1) + (t2 + t3)
    for (u32 i = 0; i < 4; ++i) d->d[i] = ((imm >> i) & 1) ? t.d[0] : 0;
    return EMU_EX_NEXT;
}

u32 op_dppd(Emu* e, const EmuInsn* in) {
    EmuXmm* d = emu_xmm(e, &in->op[0]);
    EmuXmm a = *d, b;
    SSE_RD(&in->op[1], b);
    const u32 imm = emu_sse_imm(in);
    EmuXmm t = a;
    for (u32 i = 0; i < 2; ++i)
        if (!((imm >> (4 + i)) & 1)) t.q[i] = b.q[i] = 0;
    HOST_RUN(h_MULPD, &t, &b);
    HOST_RUN(h_HADDPD, &t, &t);
    for (u32 i = 0; i < 2; ++i) d->q[i] = ((imm >> i) & 1) ? t.q[0] : 0;
    return EMU_EX_NEXT;
}

enum : u32 {
#define X_ID(n, s) F_##n,
    FP_XX_LIST(X_ID)
#undef X_ID
};

#define X_ROW(n, s) { ZYDIS_MNEMONIC_##n, op_fp, F_##n },
const EmuOpRow s_sse_fp_rows[] = {
    FP_XX_LIST(X_ROW)
    { ZYDIS_MNEMONIC_CMPPS, op_fp_imm, I_CMPPS },
    { ZYDIS_MNEMONIC_CMPSS, op_fp_imm, I_CMPSS },
    { ZYDIS_MNEMONIC_CMPPD, op_fp_imm, I_CMPPD },
    { ZYDIS_MNEMONIC_CMPSD, op_fp_imm, I_CMPSD, emu_sse_has_xmm },  // the string cmpsd has no xmm operand
    { ZYDIS_MNEMONIC_ROUNDPS, op_fp_imm, I_ROUNDPS },
    { ZYDIS_MNEMONIC_ROUNDSS, op_fp_imm, I_ROUNDSS },
    { ZYDIS_MNEMONIC_ROUNDPD, op_fp_imm, I_ROUNDPD },
    { ZYDIS_MNEMONIC_ROUNDSD, op_fp_imm, I_ROUNDSD },
    { ZYDIS_MNEMONIC_CVTSI2SS, op_cvtsi2f, 0 },
    { ZYDIS_MNEMONIC_CVTSI2SD, op_cvtsi2f, 1 },
    { ZYDIS_MNEMONIC_CVTSS2SI, op_cvtf2si, 0 },
    { ZYDIS_MNEMONIC_CVTTSS2SI, op_cvtf2si, 1 },
    { ZYDIS_MNEMONIC_CVTSD2SI, op_cvtf2si, 2 },
    { ZYDIS_MNEMONIC_CVTTSD2SI, op_cvtf2si, 3 },
    { ZYDIS_MNEMONIC_COMISS, op_comi, 0 },
    { ZYDIS_MNEMONIC_UCOMISS, op_comi, 1 },
    { ZYDIS_MNEMONIC_COMISD, op_comi, 2 },
    { ZYDIS_MNEMONIC_UCOMISD, op_comi, 3 },
    { ZYDIS_MNEMONIC_DPPS, op_dpps },
    { ZYDIS_MNEMONIC_DPPD, op_dppd },
};
#undef X_ROW

}  // namespace

EMU_OPS_REGISTER(s_sse_fp_rows);
