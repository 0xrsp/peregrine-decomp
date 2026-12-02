// AVX-512 special floating-point instructions (DESIGN.md §6.18): rcp14, rsqrt14, getexp, getmant, rndscale, reduce,
// range, scalef, fixupimm, fpclass (40 mnemonics, ps / pd / ss / sd).
//
// Most run as one 512-bit EVEX thunk (masked to the guest's elements) or one EVEX scalar thunk; rndscale / reduce fold
// imm8[3:0] (rounding override + suppress-#P) into the MXCSR and select among 16 thunks for imm8[7:4] (M = 0..15).
// fpclass and fixupimm are pure software (work on every host, verified bit-exact against Zen 4).
#include "emu/ops_vfp.h"

namespace {

// ---- simple EVEX-only operations without immediate ----

#define EV_PUN_LIST(X)                                                                                 \
    X(VRCP14PS, "vrcp14ps", 4) X(VRCP14PD, "vrcp14pd", 8)                                              \
    X(VRSQRT14PS, "vrsqrt14ps", 4) X(VRSQRT14PD, "vrsqrt14pd", 8)                                      \
    X(VGETEXPPS, "vgetexpps", 4) X(VGETEXPPD, "vgetexppd", 8)
#define EV_PBIN_LIST(X) X(VSCALEFPS, "vscalefps", 4) X(VSCALEFPD, "vscalefpd", 8)
#define EV_SCAL_LIST(X)                                                                                \
    X(VRCP14SS, "vrcp14ss", 4) X(VRCP14SD, "vrcp14sd", 8)                                              \
    X(VRSQRT14SS, "vrsqrt14ss", 4) X(VRSQRT14SD, "vrsqrt14sd", 8)                                      \
    X(VGETEXPSS, "vgetexpss", 4) X(VGETEXPSD, "vgetexpsd", 8)                                          \
    X(VSCALEFSS, "vscalefss", 4) X(VSCALEFSD, "vscalefsd", 8)

#define X_TU(n, s, es) EMU_VF_Z(z_##n, EMU_VF_ZU(s, "g", "g"))
#define X_TB(n, s, es) EMU_VF_Z(z_##n, EMU_VF_Z3(s))
#define X_TS(n, s, es) EMU_VF_S(s_##n, EMU_VF_X3(s))
EV_PUN_LIST(X_TU)
EV_PBIN_LIST(X_TB)
EV_SCAL_LIST(X_TS)
#undef X_TU
#undef X_TB
#undef X_TS

#define X_PD(n, s, es) { nullptr, nullptr, z_##n<0>, es, es, 0, 0, 0, nullptr },
#define X_SD(n, s, es) { nullptr, nullptr, s_##n<0>, es, es, 0, 0, 0, nullptr },
const EmuVfOp s_ev_pk[] = { EV_PUN_LIST(X_PD) EV_PBIN_LIST(X_PD) };
const EmuVfOp s_ev_sc[] = { EV_SCAL_LIST(X_SD) };
#undef X_PD
#undef X_SD

enum : u32 {
#define X_ID(n, ...) EP_##n,
    EV_PUN_LIST(X_ID) EV_PBIN_LIST(X_ID)
#undef X_ID
};
enum : u32 {
#define X_ID(n, ...) ES_##n,
    EV_SCAL_LIST(X_ID)
#undef X_ID
};

u32 op_ev_packed(Emu* e, const EmuInsn* in) {
    return emu_vf_packed(e, in, &s_ev_pk[in->aux], emu_vec_mxcsr(e, in), emu_vf_keep(in));
}
u32 op_ev_scalar(Emu* e, const EmuInsn* in) {
    return emu_vf_scalar(e, in, &s_ev_sc[in->aux], emu_vec_mxcsr(e, in), emu_vf_keep(in));
}

// ---- 4-bit immediate forms: getmant (AVX-512F) and range (AVX-512DQ) ----

EMU_VF_Z(z_VGETMANTPS, EMU_VF_ZUI("vgetmantps", "g", "g"))
EMU_VF_Z(z_VGETMANTPD, EMU_VF_ZUI("vgetmantpd", "g", "g"))
EMU_VF_S(s_VGETMANTSS, EMU_VF_X3I("vgetmantss"))
EMU_VF_S(s_VGETMANTSD, EMU_VF_X3I("vgetmantsd"))
EMU_VF_Z(z_VRANGEPS, EMU_VF_Z3I("vrangeps"))
EMU_VF_Z(z_VRANGEPD, EMU_VF_Z3I("vrangepd"))
EMU_VF_S(s_VRANGESS, EMU_VF_X3I("vrangess"))
EMU_VF_S(s_VRANGESD, EMU_VF_X3I("vrangesd"))

#define IMM16(f)                                                                                       \
    { f<0>, f<1>, f<2>, f<3>, f<4>, f<5>, f<6>, f<7>, f<8>, f<9>, f<10>, f<11>, f<12>, f<13>, f<14>, f<15> }

// aux: 0..3 getmant (ps/pd/ss/sd), 4..7 range (ps/pd/ss/sd).
u32 op_imm4(Emu* e, const EmuInsn* in) {
    static const EmuVfFn fns[8][16] = {
        IMM16(z_VGETMANTPS), IMM16(z_VGETMANTPD), IMM16(s_VGETMANTSS), IMM16(s_VGETMANTSD),
        IMM16(z_VRANGEPS),   IMM16(z_VRANGEPD),   IMM16(s_VRANGESS),   IMM16(s_VRANGESD),
    };
    const u32 imm = emu_sse_imm(in) & 15;
    const u8 es = (in->aux & 1) ? 8 : 4;
    const u8 dq = in->aux >= 4 ? EMU_VFH_DQ : 0;
    const EmuVfOp op = { nullptr, nullptr, fns[in->aux][imm], es, es, 0, 0, dq, nullptr };
    return (in->aux & 2) ? emu_vf_scalar(e, in, &op, emu_vec_mxcsr(e, in), emu_vf_keep(in))
                         : emu_vf_packed(e, in, &op, emu_vec_mxcsr(e, in), emu_vf_keep(in));
}

// ---- rndscale (AVX-512F) and reduce (AVX-512DQ): imm8[7:4] = M (0..15), imm8[3:0] folded into MXCSR ----

EMU_VF_Z(z_VRNDSCALEPS, EMU_VF_ZUI("vrndscaleps", "g", "g"))
EMU_VF_Z(z_VRNDSCALEPD, EMU_VF_ZUI("vrndscalepd", "g", "g"))
EMU_VF_S(s_VRNDSCALESS, EMU_VF_X3I("vrndscaless"))
EMU_VF_S(s_VRNDSCALESD, EMU_VF_X3I("vrndscalesd"))
EMU_VF_Z(z_VREDUCEPS, EMU_VF_ZUI("vreduceps", "g", "g"))
EMU_VF_Z(z_VREDUCEPD, EMU_VF_ZUI("vreducepd", "g", "g"))
EMU_VF_S(s_VREDUCESS, EMU_VF_X3I("vreducess"))
EMU_VF_S(s_VREDUCESD, EMU_VF_X3I("vreducesd"))

#define IMM_M16(f)                                                                                     \
    { f<0x04>, f<0x14>, f<0x24>, f<0x34>, f<0x44>, f<0x54>, f<0x64>, f<0x74>,                          \
      f<0x84>, f<0x94>, f<0xA4>, f<0xB4>, f<0xC4>, f<0xD4>, f<0xE4>, f<0xF4> }

// aux: 0..3 rndscale (ps/pd/ss/sd), 4..7 reduce (ps/pd/ss/sd).
u32 op_rnd_red(Emu* e, const EmuInsn* in) {
    static const EmuVfFn fns[8][16] = {
        IMM_M16(z_VRNDSCALEPS), IMM_M16(z_VRNDSCALEPD), IMM_M16(s_VRNDSCALESS), IMM_M16(s_VRNDSCALESD),
        IMM_M16(z_VREDUCEPS),   IMM_M16(z_VREDUCEPD),   IMM_M16(s_VREDUCESS),   IMM_M16(s_VREDUCESD),
    };
    const u32 imm = emu_sse_imm(in);
    u32 csr = emu_vec_mxcsr(e, in);
    u32 keep = emu_vf_keep(in);
    if (!(imm & 4)) csr = (csr & ~(u32)EMU_MXCSR_RC) | ((imm & 3) << 13);
    if (imm & 8) { csr |= EMU_MXCSR_PE << 7; keep &= ~(u32)EMU_MXCSR_PE; }
    const u8 es = (in->aux & 1) ? 8 : 4;
    const u8 dq = in->aux >= 4 ? EMU_VFH_DQ : 0;
    const EmuVfOp op = { nullptr, nullptr, fns[in->aux][(imm >> 4) & 15], es, es, 0, 0, dq, nullptr };
    return (in->aux & 2) ? emu_vf_scalar(e, in, &op, csr, keep) : emu_vf_packed(e, in, &op, csr, keep);
}

// ---- vfpclass (AVX-512DQ): pure software, k destination, honors DAZ, never raises exceptions ----

u32 fpclass_bits32(u32 v, bool daz) {
    const u32 sign = v >> 31, ex = (v >> 23) & 0xFF, mant = v & 0x7FFFFF;
    if (ex == 0xFF) return !mant ? (sign ? 0x10u : 0x08u) : (mant & 0x400000) ? 0x01u : 0x80u;
    if (ex == 0) return (!mant || daz) ? (sign ? 0x04u : 0x02u) : (0x20u | (sign ? 0x40u : 0u));
    return sign ? 0x40u : 0u;
}
u32 fpclass_bits64(u64 v, bool daz) {
    const u64 sign = v >> 63, ex = (v >> 52) & 0x7FF, mant = v & 0xFFFFFFFFFFFFFull;
    if (ex == 0x7FF) return !mant ? (sign ? 0x10u : 0x08u) : (mant & 0x8000000000000ull) ? 0x01u : 0x80u;
    if (ex == 0) return (!mant || daz) ? (sign ? 0x04u : 0x02u) : (0x20u | (sign ? 0x40u : 0u));
    return sign ? 0x40u : 0u;
}

// aux: 0 ps, 1 pd, 2 ss, 3 sd.
u32 op_vfpclass(Emu* e, const EmuInsn* in) {
    const bool pd = (in->aux & 1) != 0, scalar = in->aux >= 2;
    const u32 es = pd ? 8 : 4;
    const u32 n = scalar ? 1 : emu_vlen(in) / es;
    const u64 k = emu_kmask(e, in, n);
    const u32 imm = emu_sse_imm(in) & 0xFF;
    const bool daz = (e->cpu.mxcsr & EMU_MXCSR_DAZ) != 0;
    u64 res = 0;
    if (k) {
        EmuZmm b;
        const u32 rr = emu_vrd_masked(e, in, &in->op[1], &b, es, k);
        if (rr != EMU_EX_NEXT) return rr;
        for (u32 i = 0; i < n; ++i)
            if ((k >> i) & 1) {
                const u32 cls = pd ? fpclass_bits64(b.q[i], daz) : fpclass_bits32(b.d[i], daz);
                if (cls & imm) res |= 1ull << i;
            }
    }
    e->cpu.k[in->op[0].reg] = res;
    return EMU_EX_NEXT;
}

// ---- vfixupimm (AVX-512F): pure software, handles packed and scalar ----

u64 fixup_elem(u32 es, u64 dst, u64 src1, u32 tbl, u32 imm, bool daz, u32* flags) {
    const bool pd = es == 8;
    const u64 sbit = pd ? (1ull << 63) : (1ull << 31);
    const u64 emask = pd ? 0x7FF0000000000000ull : 0x7F800000ull;
    const u64 mmask = pd ? 0x000FFFFFFFFFFFFFull : 0x007FFFFFull;
    const u64 qbit = pd ? 0x0008000000000000ull : 0x00400000ull;
    const u64 one = pd ? 0x3FF0000000000000ull : 0x3F800000ull;
    const bool neg = (src1 & sbit) != 0;
    const u64 ex = src1 & emask, mant = src1 & mmask;
    // Classify src1 into tokens 0..7 (DAZ: denormals act as signed zero) and record #IE / #ZE per imm8.
    u32 tok;
    if (ex == emask) {
        if (mant == 0) {
            tok = neg ? 4 : 5;
            if (imm & (neg ? 0x20u : 0x80u)) *flags |= EMU_MXCSR_IE;
        } else if (mant & qbit) {
            tok = 0;
        } else {
            tok = 1;
            if (imm & 0x10u) *flags |= EMU_MXCSR_IE;
        }
    } else if (ex == 0 && (mant == 0 || daz)) {
        src1 = neg ? sbit : 0;
        tok = 2;
        if (imm & 0x01u) *flags |= EMU_MXCSR_ZE;
        if (imm & 0x02u) *flags |= EMU_MXCSR_IE;
    } else if (src1 == one) {
        tok = 3;
        if (imm & 0x04u) *flags |= EMU_MXCSR_ZE;
        if (imm & 0x08u) *flags |= EMU_MXCSR_IE;
    } else if (neg) {
        tok = 6;
        if (imm & 0x40u) *flags |= EMU_MXCSR_IE;
    } else {
        tok = 7;
    }
    const u32 resp = (tbl >> (4 * tok)) & 0xF;
    switch (resp) {
        case 0x0: return dst;
        case 0x1: return src1;                              // SRC1 unmodified (SNaN stays SNaN, DAZ already applied)
        case 0x2: return src1 | emask | qbit;               // QNaN(SRC1): keep sign + payload, set exp=all-1s and qbit
        case 0x3: return sbit | emask | qbit;
        case 0x4: return sbit | emask;
        case 0x5: return emask;
        case 0x6: return (neg ? sbit : 0) | emask;
        case 0x7: return sbit;
        case 0x8: return 0;
        case 0x9: return pd ? 0xBFF0000000000000ull : 0xBF800000ull;
        case 0xA: return one;
        case 0xB: return pd ? 0x3FE0000000000000ull : 0x3F000000ull;
        case 0xC: return pd ? 0x4056800000000000ull : 0x42B40000ull;
        case 0xD: return pd ? 0x3FF921FB54442D18ull : 0x3FC90FDBull;
        case 0xE: return pd ? 0x7FEFFFFFFFFFFFFFull : 0x7F7FFFFFull;
        default:  return pd ? 0xFFEFFFFFFFFFFFFFull : 0xFF7FFFFFull;
    }
}

// aux: 0 ps, 1 pd, 2 ss, 3 sd.
u32 op_vfixupimm(Emu* e, const EmuInsn* in) {
    const bool pd = (in->aux & 1) != 0, scalar = in->aux >= 2;
    const u32 es = pd ? 8 : 4;
    const u32 imm = emu_sse_imm(in) & 0xFF;
    const u32 csr = emu_vec_mxcsr(e, in);
    const u32 keep = emu_vf_keep(in);
    const bool daz = (csr & EMU_MXCSR_DAZ) != 0;
    const EmuOp* od = &in->op[0];
    EmuZmm d, a, b, r;
    VEC_RD(&in->op[1], a);
    VEC_RD(od, d);
    u32 flags = 0;
    if (scalar) {
        const u64 wm = emu_kmask_scalar(e, in);
        r = a;                              // DEST[127:32/64] comes from SRC1 (op[1])
        if (wm & 1) {
            VEC_RD(&in->op[2], b);
            const u64 res = fixup_elem(es, pd ? d.q[0] : d.d[0], pd ? a.q[0] : a.d[0], (u32)(pd ? b.q[0] : b.d[0]),
                                       imm, daz, &flags);
            if (pd) r.q[0] = res;
            else r.d[0] = (u32)res;
            const u32 fx = emu_vf_flags(e, flags, csr, keep);
            if (fx != EMU_EX_NEXT) return fx;
        }
        return emu_vwr(e, in, od, &r, 16, es, wm);
    }
    const u32 n = emu_vlen(in) / es;
    const u64 k = emu_kmask(e, in, n);
    const u32 rr = emu_vrd_masked(e, in, &in->op[2], &b, es, k);
    if (rr != EMU_EX_NEXT) return rr;
    r = {};
    for (u32 i = 0; i < n; ++i)
        if ((k >> i) & 1) {
            const u64 res = fixup_elem(es, pd ? d.q[i] : d.d[i], pd ? a.q[i] : a.d[i], (u32)(pd ? b.q[i] : b.d[i]),
                                       imm, daz, &flags);
            if (pd) r.q[i] = res;
            else r.d[i] = (u32)res;
        }
    const u32 fx = emu_vf_flags(e, flags, csr, keep);
    if (fx != EMU_EX_NEXT) return fx;
    return emu_vwr(e, in, od, &r, od->size, es, k);
}

#define X_PROW(n, ...) { ZYDIS_MNEMONIC_##n, op_ev_packed, EP_##n },
#define X_SROW(n, ...) { ZYDIS_MNEMONIC_##n, op_ev_scalar, ES_##n },
const EmuOpRow s_avx_512_rows[] = {
    EV_PUN_LIST(X_PROW)
    EV_PBIN_LIST(X_PROW)
    EV_SCAL_LIST(X_SROW)
    { ZYDIS_MNEMONIC_VGETMANTPS, op_imm4, 0 },
    { ZYDIS_MNEMONIC_VGETMANTPD, op_imm4, 1 },
    { ZYDIS_MNEMONIC_VGETMANTSS, op_imm4, 2 },
    { ZYDIS_MNEMONIC_VGETMANTSD, op_imm4, 3 },
    { ZYDIS_MNEMONIC_VRANGEPS, op_imm4, 4 },
    { ZYDIS_MNEMONIC_VRANGEPD, op_imm4, 5 },
    { ZYDIS_MNEMONIC_VRANGESS, op_imm4, 6 },
    { ZYDIS_MNEMONIC_VRANGESD, op_imm4, 7 },
    { ZYDIS_MNEMONIC_VRNDSCALEPS, op_rnd_red, 0 },
    { ZYDIS_MNEMONIC_VRNDSCALEPD, op_rnd_red, 1 },
    { ZYDIS_MNEMONIC_VRNDSCALESS, op_rnd_red, 2 },
    { ZYDIS_MNEMONIC_VRNDSCALESD, op_rnd_red, 3 },
    { ZYDIS_MNEMONIC_VREDUCEPS, op_rnd_red, 4 },
    { ZYDIS_MNEMONIC_VREDUCEPD, op_rnd_red, 5 },
    { ZYDIS_MNEMONIC_VREDUCESS, op_rnd_red, 6 },
    { ZYDIS_MNEMONIC_VREDUCESD, op_rnd_red, 7 },
    { ZYDIS_MNEMONIC_VFPCLASSPS, op_vfpclass, 0 },
    { ZYDIS_MNEMONIC_VFPCLASSPD, op_vfpclass, 1 },
    { ZYDIS_MNEMONIC_VFPCLASSSS, op_vfpclass, 2 },
    { ZYDIS_MNEMONIC_VFPCLASSSD, op_vfpclass, 3 },
    { ZYDIS_MNEMONIC_VFIXUPIMMPS, op_vfixupimm, 0 },
    { ZYDIS_MNEMONIC_VFIXUPIMMPD, op_vfixupimm, 1 },
    { ZYDIS_MNEMONIC_VFIXUPIMMSS, op_vfixupimm, 2 },
    { ZYDIS_MNEMONIC_VFIXUPIMMSD, op_vfixupimm, 3 },
};
#undef X_PROW
#undef X_SROW

}  // namespace

EMU_OPS_REGISTER(s_avx_512_rows);
