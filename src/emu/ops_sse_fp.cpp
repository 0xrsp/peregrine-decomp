// SSE floating point: arithmetic, compares, conversions, rounding, min / max / sqrt / rcp / rsqrt, horizontal ops,
// dot products (DESIGN.md §6.18), and the host-execution core every FP handler file shares (ops_vfp.h).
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
#include "emu/ops_vfp.h"
#include <intrin.h>
#include <windows.h>

namespace {

// ---- host features ----

__attribute__((target("xsave"))) u64 read_xcr0() { return _xgetbv(0); }

u32 detect_host() {
    int r[4];
    __cpuidex(r, 0, 0);
    const int max_leaf = r[0];
    __cpuidex(r, 1, 0);
    const bool osxsave = (r[2] >> 27) & 1;
    const u64 xcr0 = osxsave ? read_xcr0() : 0;
    u32 f = 0;
    if (!((r[2] >> 28) & 1) || (xcr0 & 6) != 6) return 0;
    f |= EMU_VFH_AVX;
    if ((r[2] >> 12) & 1) f |= EMU_VFH_FMA;
    if ((r[2] >> 29) & 1) f |= EMU_VFH_F16C;
    if (max_leaf < 7) return f;
    __cpuidex(r, 7, 0);
    if (!((r[1] >> 16) & 1) || (xcr0 & 0xE6) != 0xE6) return f;
    f |= EMU_VFH_512;
    if ((r[1] >> 17) & 1) f |= EMU_VFH_DQ;
    __cpuidex(r, 7, 1);
    if ((r[0] >> 5) & 1) f |= EMU_VFH_BF16;
    return f;
}

const u32 s_host_detected = detect_host();
u32 s_host_disabled;
u32 s_host = s_host_detected;

// ---- legacy thunks (L family, two-operand: d = a, insn b, d) ----

#define X_DEF(n, s) EMU_VF_L(h_##n, s " %[b], %[d]")
EMU_VF_LEGACY_LIST(X_DEF)
#undef X_DEF

// imm8 forms: one instance per immediate
EMU_VF_L(h_CMPPS, "cmpps %[i], %[b], %[d]")
EMU_VF_L(h_CMPSS, "cmpss %[i], %[b], %[d]")
EMU_VF_L(h_CMPPD, "cmppd %[i], %[b], %[d]")
EMU_VF_L(h_CMPSD, "cmpsd %[i], %[b], %[d]")
EMU_VF_L(h_ROUNDPS, "roundps %[i], %[b], %[d]")
EMU_VF_L(h_ROUNDSS, "roundss %[i], %[b], %[d]")
EMU_VF_L(h_ROUNDPD, "roundpd %[i], %[b], %[d]")
EMU_VF_L(h_ROUNDSD, "roundsd %[i], %[b], %[d]")

// Integer source (b->q[0], 32 or 64-bit GPR) into an xmm (cvtsi2ss / cvtsi2sd).
#define HOST_XG(name, insn, T)                                                                         \
    void h_##name(EmuZmm* d, const EmuZmm* a, const EmuZmm* b, u64, u32* csr) {                       \
        __m128 x;                                                                                      \
        const T g = (T)b->q[0];                                                                        \
        u32 save = 0;                                                                                  \
        memcpy(&x, a, 16);                                                                             \
        __asm__ volatile(EMU_VF_PRO insn " %[g], %[x]" EMU_VF_EPI                                      \
                         : [x] "+x"(x), [csr] "+m"(*csr), [save] "+m"(save)                            \
                         : [g] "r"(g));                                                                \
        memcpy(d, &x, 16);                                                                             \
    }

// xmm source into a 32 / 64-bit integer (d->q[0], zero-extended): cvt(t)ss2si / cvt(t)sd2si.
#define HOST_GX(name, insn, T)                                                                         \
    void h_##name(EmuZmm* d, const EmuZmm*, const EmuZmm* b, u64, u32* csr) {                         \
        __m128 y;                                                                                      \
        T g;                                                                                           \
        u32 save = 0;                                                                                  \
        memcpy(&y, b, 16);                                                                             \
        __asm__ volatile(EMU_VF_PRO insn " %[y], %[g]" EMU_VF_EPI                                      \
                         : [g] "=&r"(g), [csr] "+m"(*csr), [save] "+m"(save)                           \
                         : [y] "x"(y));                                                                \
        d->q[0] = (u64)g;                                                                              \
        d->q[1] = 0;                                                                                   \
    }

// comiss / ucomiss / comisd / ucomisd: d->q[0] = the ZF PF CF they set (OF SF AF cleared).
#define HOST_CMPFLAGS(name, insn)                                                                      \
    void h_##name(EmuZmm* d, const EmuZmm* a, const EmuZmm* b, u64, u32* csr) {                       \
        __m128 x, y;                                                                                   \
        u8 z, p, c;                                                                                    \
        u32 save = 0;                                                                                  \
        memcpy(&x, a, 16);                                                                             \
        memcpy(&y, b, 16);                                                                             \
        __asm__ volatile(EMU_VF_PRO insn " %[y], %[x]\n\tsetz %[z]\n\tsetp %[p]\n\tsetc %[c]" EMU_VF_EPI \
                         : [z] "=&q"(z), [p] "=&q"(p), [c] "=&q"(c), [csr] "+m"(*csr), [save] "+m"(save) \
                         : [x] "x"(x), [y] "x"(y)                                                      \
                         : "cc");                                                                      \
        d->q[0] = (z ? EMU_ZF : 0) | (p ? EMU_PF : 0) | (c ? EMU_CF : 0);                              \
        d->q[1] = 0;                                                                                   \
    }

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
const EmuVfFn s_imm_fns[8][16] = {
    IMM8(h_CMPPS), IMM8(h_CMPSS), IMM8(h_CMPPD), IMM8(h_CMPSD),
    IMM16(h_ROUNDPS), IMM16(h_ROUNDSS), IMM16(h_ROUNDPD), IMM16(h_ROUNDSD),
};
enum : u32 { I_CMPPS, I_CMPSS, I_CMPPD, I_CMPSD, I_ROUNDPS, I_ROUNDSS, I_ROUNDPD, I_ROUNDSD };

// ---- host execution ----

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

// fn with unmasked exceptions in *csr: false when the host raised #XM (*csr = MXCSR at the fault, d unchanged).
__declspec(noinline) bool host_guarded(EmuVfFn fn, EmuZmm* d, const EmuZmm* a, const EmuZmm* b, u64 k, u32* csr) {
    const u32 host = _mm_getcsr();
    u32 at_fault = 0;
    __try {
        fn(d, a, b, k, csr);
    } __except (fp_filter(GetExceptionInformation(), &at_fault)) {
        _mm_setcsr(host);
        *csr = at_fault;
        return false;
    }
    return true;
}

// ---- legacy handlers ----

#define VF_RUN(fn, d, a, b)                                                             \
    do {                                                                                \
        const u32 r_ = emu_vf_exec(e, (fn), (d), (a), (b), 0, e->cpu.mxcsr);            \
        if (r_ != EMU_EX_NEXT) return r_;                                               \
    } while (0)

// xmm = op(xmm, src): packed m128 sources must be aligned; scalar ones read 4 / 8 bytes. Legacy writes keep bits
// 128..511.
u32 run_fp(Emu* e, const EmuInsn* in, EmuVfFn fn) {
    EmuXmm* x = emu_xmm(e, &in->op[0]);
    EmuZmm a, b, r;
    a.x[0] = *x;
    SSE_RD(&in->op[1], b.x[0]);
    VF_RUN(fn, &r, &a, &b);
    *x = r.x[0];
    return EMU_EX_NEXT;
}

#define X_FN(n, s) h_##n<0>,
const EmuVfFn s_xx_fns[] = { EMU_VF_LEGACY_LIST(X_FN) };
#undef X_FN

u32 op_fp(Emu* e, const EmuInsn* in) { return run_fp(e, in, s_xx_fns[in->aux]); }

u32 op_fp_imm(Emu* e, const EmuInsn* in) {
    const u32 mask = in->aux < I_ROUNDPS ? 7 : 15;
    return run_fp(e, in, s_imm_fns[in->aux][emu_sse_imm(in) & mask]);
}

// cvtsi2ss / cvtsi2sd xmm, r/m32|64 (aux: 0 ss, 1 sd).
u32 op_cvtsi2f(Emu* e, const EmuInsn* in) {
    static const EmuVfFn fns[2][2] = { { h_CVTSI2SS32, h_CVTSI2SS64 }, { h_CVTSI2SD32, h_CVTSI2SD64 } };
    return run_fp(e, in, fns[in->aux][in->op[1].size == 8]);
}

// cvt(t)ss2si / cvt(t)sd2si r32|64, xmm/m32|m64 (aux 0..3: ss, tss, sd, tsd).
u32 op_cvtf2si(Emu* e, const EmuInsn* in) {
    static const EmuVfFn fns[4][2] = { { h_CVTSS2SI32, h_CVTSS2SI64 }, { h_CVTTSS2SI32, h_CVTTSS2SI64 },
                                       { h_CVTSD2SI32, h_CVTSD2SI64 }, { h_CVTTSD2SI32, h_CVTTSD2SI64 } };
    const EmuOp* d = &in->op[0];
    EmuZmm r, b;
    SSE_RD(&in->op[1], b.x[0]);
    VF_RUN(fns[in->aux][d->size == 8], &r, &b, &b);
    emu_gpr_set(&e->cpu, d->reg, d->size, r.q[0]);
    return EMU_EX_NEXT;
}

// comiss / ucomiss / comisd / ucomisd (aux 0..3).
u32 op_comi(Emu* e, const EmuInsn* in) {
    static const EmuVfFn fns[4] = { h_COMISS, h_UCOMISS, h_COMISD, h_UCOMISD };
    EmuZmm a, b, r;
    a.x[0] = *emu_xmm(e, &in->op[0]);
    SSE_RD(&in->op[1], b.x[0]);
    VF_RUN(fns[in->aux], &r, &a, &b);
    emu_flags_put(&e->cpu, EMU_STATUS_FLAGS, r.q[0]);
    return EMU_EX_NEXT;
}

// dpps / dppd as the SDM defines them (products of the lanes selected by imm8[7:4], else +0.0; pairwise sums; the
// sum broadcast to the lanes selected by imm8[3:0]), run as the hardware stages it: one packed multiply (unselected
// lanes multiply 0 * 0: +0.0, no flags), then horizontal adds. Each stage reports its exceptions like the packed
// instruction it resembles (an unmasked invalid product suppresses the other products' overflow / precision flags),
// which the differential test confirmed against the host.
u32 op_dpps(Emu* e, const EmuInsn* in) {
    EmuXmm* d = emu_xmm(e, &in->op[0]);
    EmuZmm t, b;
    t.x[0] = *d;
    SSE_RD(&in->op[1], b.x[0]);
    const u32 imm = emu_sse_imm(in);
    for (u32 i = 0; i < 4; ++i)
        if (!((imm >> (4 + i)) & 1)) t.d[i] = b.d[i] = 0;
    VF_RUN(h_MULPS<0>, &t, &t, &b);
    VF_RUN(h_HADDPS<0>, &t, &t, &t);    // t0 + t1, t2 + t3
    VF_RUN(h_HADDPS<0>, &t, &t, &t);    // (t0 + t1) + (t2 + t3)
    for (u32 i = 0; i < 4; ++i) d->d[i] = ((imm >> i) & 1) ? t.d[0] : 0;
    return EMU_EX_NEXT;
}

u32 op_dppd(Emu* e, const EmuInsn* in) {
    EmuXmm* d = emu_xmm(e, &in->op[0]);
    EmuZmm t, b;
    t.x[0] = *d;
    SSE_RD(&in->op[1], b.x[0]);
    const u32 imm = emu_sse_imm(in);
    for (u32 i = 0; i < 2; ++i)
        if (!((imm >> (4 + i)) & 1)) t.q[i] = b.q[i] = 0;
    VF_RUN(h_MULPD<0>, &t, &t, &b);
    VF_RUN(h_HADDPD<0>, &t, &t, &t);
    for (u32 i = 0; i < 2; ++i) d->q[i] = ((imm >> i) & 1) ? t.q[0] : 0;
    return EMU_EX_NEXT;
}

enum : u32 {
#define X_ID(n, s) F_##n,
    EMU_VF_LEGACY_LIST(X_ID)
#undef X_ID
};

#define X_ROW(n, s) { ZYDIS_MNEMONIC_##n, op_fp, F_##n },
const EmuOpRow s_sse_fp_rows[] = {
    EMU_VF_LEGACY_LIST(X_ROW)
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

// ---- shared with the VEX / EVEX files (ops_vfp.h) ----

#define X_FN(n, s) h_##n<0>,
const EmuVfFn g_emu_vf_legacy[EMU_VFL_COUNT] = {
    EMU_VF_LEGACY_LIST(X_FN)
    h_CMPPS<0>, h_CMPPS<1>, h_CMPSS<0>, h_CMPSS<1>, h_CMPPD<0>, h_CMPPD<1>, h_CMPSD<0>, h_CMPSD<1>,
    h_ROUNDPS<4>, h_ROUNDSS<4>, h_ROUNDPD<4>, h_ROUNDSD<4>,
    h_CVTSI2SS32, h_CVTSI2SS64, h_CVTSI2SD32, h_CVTSI2SD64,
    h_CVTSS2SI32, h_CVTSS2SI64, h_CVTTSS2SI32, h_CVTTSS2SI64,
    h_CVTSD2SI32, h_CVTSD2SI64, h_CVTTSD2SI32, h_CVTTSD2SI64,
    h_COMISS, h_UCOMISS, h_COMISD, h_UCOMISD,
};
#undef X_FN

bool emu_vf_host(u32 need) { return (s_host & need) == need; }

u32 emu_vf_host_disable(u32 mask) {
    const u32 old = s_host_disabled;
    s_host_disabled = mask;
    s_host = s_host_detected & ~mask;
    return old;
}

u32 emu_vf_exec(Emu* e, EmuVfFn fn, EmuZmm* d, const EmuZmm* a, const EmuZmm* b, u64 k, u32 csr, u32 keep) {
    csr &= EMU_MXCSR_WRITABLE & ~(u32)EMU_MXCSR_FLAGS;
    if ((csr & EMU_MXCSR_MASKS) == EMU_MXCSR_MASKS) {
        fn(d, a, b, k, &csr);
    } else if (!host_guarded(fn, d, a, b, k, &csr)) {
        e->cpu.mxcsr |= csr & keep & EMU_MXCSR_FLAGS;
        return emu_raise(e, EMU_EXC_XM, csr & EMU_MXCSR_FLAGS);
    }
    e->cpu.mxcsr |= csr & keep & EMU_MXCSR_FLAGS;
    return EMU_EX_NEXT;
}

u32 emu_vf_flags(Emu* e, u32 flags, u32 csr, u32 keep) {
    flags &= EMU_MXCSR_FLAGS;
    e->cpu.mxcsr |= flags & keep;
    if (flags & ~(csr >> 7) & EMU_MXCSR_FLAGS) return emu_raise(e, EMU_EXC_XM, flags);
    return EMU_EX_NEXT;
}

u32 emu_vf_nohost(Emu* e, const EmuInsn* in) {
    if (e->ud_on_unimplemented) return emu_raise(e, EMU_EXC_UD);
    emu_stop_set(e, EMU_STOP_UNIMPLEMENTED, "%s at 0x%llX needs a host feature the emulator lacks a fallback for",
                 emu_mnemonic_name(in->mnemonic), (unsigned long long)in->va);
    e->stop.mnemonic = in->mnemonic;
    return EMU_EX_STOP_HERE;
}
