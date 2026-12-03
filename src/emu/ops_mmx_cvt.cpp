// SSE / SSE2 conversions with an mm operand (DESIGN.md §6.18): cvtpi2ps, cvtps2pi, cvttps2pi, cvtpi2pd, cvtpd2pi,
// cvttpd2pi.
//
// Each runs on the host's SSE unit as the xmm-only twin (cvtdq2ps, cvtps2dq, cvttps2dq, cvtdq2pd, cvtpd2dq,
// cvttpd2dq) under the guest's MXCSR, as ops_sse_fp.cpp does: unused input lanes are zero (exact: no flags), so the
// results and the MXCSR flags are the host's own. Running the mm forms themselves would change the host's x87 state.
// An unmasked exception becomes the guest's #XM (host #XM caught with SEH), destination unchanged.
//
// x87 -> MMX transition (TOP = 0, all tags valid) and #MF on a pending x87 exception: every form with an mm register
// operand; cvtpi2ps / cvtpi2pd from m64 do neither (SDM, measured on the host). The transition happens after the
// source read (a #PF leaves the x87 state alone) but before an unmasked #XM (measured on Zen 4).
#include "emu/ops_mmx.h"
#include <immintrin.h>
#include <windows.h>

namespace {

typedef void (*CvtFn)(EmuXmm* x, const EmuXmm* y, u32* csr);

#define CVT_HOST(name, insn)                                                                           \
    void name(EmuXmm* x, const EmuXmm* y, u32* csr) {                                                  \
        __m128 a, b;                                                                                   \
        u32 save = 0;                                                                                  \
        memcpy(&b, y, 16);                                                                             \
        __asm__ volatile("stmxcsr %[save]\n\tldmxcsr %[csr]\n\t" insn " %[b], %[a]"                    \
                         "\n\tstmxcsr %[csr]\n\tldmxcsr %[save]"                                       \
                         : [a] "=&x"(a), [csr] "+m"(*csr), [save] "+m"(save)                           \
                         : [b] "x"(b));                                                                \
        memcpy(x, &a, 16);                                                                             \
    }

CVT_HOST(h_cvtdq2ps, "cvtdq2ps")
CVT_HOST(h_cvtps2dq, "cvtps2dq")
CVT_HOST(h_cvttps2dq, "cvttps2dq")
CVT_HOST(h_cvtdq2pd, "cvtdq2pd")
CVT_HOST(h_cvtpd2dq, "cvtpd2dq")
CVT_HOST(h_cvttpd2dq, "cvttpd2dq")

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

// fn with unmasked exceptions in *csr: false when the host raised #XM (*csr = MXCSR at the fault).
__declspec(noinline) bool host_guarded(CvtFn fn, EmuXmm* x, const EmuXmm* y, u32* csr) {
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

// x = fn(y) under the guest's MXCSR, flags ORed in. EMU_EX_NEXT or the #XM fault.
u32 host_run(Emu* e, CvtFn fn, EmuXmm* x, const EmuXmm* y) {
    u32 csr = e->cpu.mxcsr & EMU_MXCSR_WRITABLE & ~(u32)EMU_MXCSR_FLAGS;
    if ((csr & EMU_MXCSR_MASKS) == EMU_MXCSR_MASKS) {
        fn(x, y, &csr);
    } else if (!host_guarded(fn, x, y, &csr)) {
        e->cpu.mxcsr |= csr & EMU_MXCSR_FLAGS;
        return emu_raise(e, EMU_EXC_XM, csr & EMU_MXCSR_FLAGS);
    }
    e->cpu.mxcsr |= csr & EMU_MXCSR_FLAGS;
    return EMU_EX_NEXT;
}

enum : u32 { C_PI2PS, C_PS2PI, C_TPS2PI, C_PI2PD, C_PD2PI, C_TPD2PI };

// aux = C_*: the host twin, and whether the destination is an xmm (low 64 bits for ps, all 128 for pd) or an mm.
u32 op_cvt(Emu* e, const EmuInsn* in) {
    static const CvtFn fns[] = { h_cvtdq2ps, h_cvtps2dq, h_cvttps2dq, h_cvtdq2pd, h_cvtpd2dq, h_cvttpd2dq };
    const EmuOp* d = &in->op[0];
    const EmuOp* s = &in->op[1];
    const bool mmx = d->kind == EMU_OPK_MMX || s->kind == EMU_OPK_MMX;
    if (mmx) MMX_START();
    EmuXmm y = {}, x;
    if (in->aux == C_PD2PI || in->aux == C_TPD2PI) {
        SSE_RD(s, y);                   // xmm / m128 (aligned)
    } else {
        EMU_RD(s, y.q[0]);              // mm / m64 / low quadword of an xmm
    }
    if (mmx) emu_mmx_enter(&e->cpu);   // measured: an unmasked #XM is raised after the transition
    const u32 r = host_run(e, fns[in->aux], &x, &y);
    if (r != EMU_EX_NEXT) return r;
    if (d->kind == EMU_OPK_MMX) {
        emu_mmx_put(&e->cpu, d->reg, x.q[0]);
        return EMU_EX_NEXT;
    }
    EmuXmm* dx = emu_xmm(e, d);
    if (in->aux == C_PI2PD) *dx = x;
    else dx->q[0] = x.q[0];
    return EMU_EX_NEXT;
}

// Every form (the m64 sources of cvtpi2ps / cvtpi2pd have no mm operand; no other group has rows for these).
bool any_form(const ZydisDecodedInstruction*, const ZydisDecodedOperand*) { return true; }

const EmuOpRow s_mmx_cvt_rows[] = {
    { ZYDIS_MNEMONIC_CVTPI2PS, op_cvt, C_PI2PS, any_form },
    { ZYDIS_MNEMONIC_CVTPS2PI, op_cvt, C_PS2PI, any_form },
    { ZYDIS_MNEMONIC_CVTTPS2PI, op_cvt, C_TPS2PI, any_form },
    { ZYDIS_MNEMONIC_CVTPI2PD, op_cvt, C_PI2PD, any_form },
    { ZYDIS_MNEMONIC_CVTPD2PI, op_cvt, C_PD2PI, any_form },
    { ZYDIS_MNEMONIC_CVTTPD2PI, op_cvt, C_TPD2PI, any_form },
};

}  // namespace

EMU_OPS_REGISTER(s_mmx_cvt_rows);
