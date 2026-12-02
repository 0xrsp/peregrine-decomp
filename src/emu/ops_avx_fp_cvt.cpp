// AVX / AVX-512 conversions (VEX and EVEX forms; DESIGN.md §6.18): packed int <-> float incl. the AVX-512 unsigned and
// DQ 64-bit forms, float <-> double, scalar to / from GPRs, F16C half precision, bfloat16.
//
// Packed forms run through emu_vf_packed (ops_avx_fp.cpp) with a thunk per width; narrower / wider destinations are
// just thunks with different register widths (vcvtpd2ps ymm {k}, zmm). F16C falls back to software conversions on
// hosts without it; bfloat16 conversions are software everywhere (no flags, fixed rounding), vdpbf16ps runs natively
// when the host has AVX-512 BF16, else in software as the SDM defines it.
#include "emu/ops_vfp.h"

namespace {

// ---- packed int <-> float ----

// VEX + EVEX: same width, wider destination (from half a register), narrower destination.
#define CV_SAME(X) X(VCVTDQ2PS, CVTDQ2PS, "vcvtdq2ps") X(VCVTPS2DQ, CVTPS2DQ, "vcvtps2dq") X(VCVTTPS2DQ, CVTTPS2DQ, "vcvttps2dq")
#define CV_WIDE(X) X(VCVTDQ2PD, CVTDQ2PD, "vcvtdq2pd") X(VCVTPS2PD, CVTPS2PD, "vcvtps2pd")
#define CV_NARR(X) X(VCVTPD2PS, CVTPD2PS, "vcvtpd2ps") X(VCVTPD2DQ, CVTPD2DQ, "vcvtpd2dq") X(VCVTTPD2DQ, CVTTPD2DQ, "vcvttpd2dq")
// EVEX only: AVX-512F unsigned (4-byte elements / to and from doubles), AVX-512DQ 64-bit integers.
#define CE_SAME4(X) X(VCVTPS2UDQ, "vcvtps2udq") X(VCVTTPS2UDQ, "vcvttps2udq") X(VCVTUDQ2PS, "vcvtudq2ps")
#define CE_WIDE4(X) X(VCVTUDQ2PD, "vcvtudq2pd")
#define CE_NARR4(X) X(VCVTPD2UDQ, "vcvtpd2udq") X(VCVTTPD2UDQ, "vcvttpd2udq")
#define CE_SAME8(X)                                                                                    \
    X(VCVTPD2QQ, "vcvtpd2qq") X(VCVTTPD2QQ, "vcvttpd2qq") X(VCVTPD2UQQ, "vcvtpd2uqq")                  \
    X(VCVTTPD2UQQ, "vcvttpd2uqq") X(VCVTQQ2PD, "vcvtqq2pd") X(VCVTUQQ2PD, "vcvtuqq2pd")
#define CE_WIDE8(X)                                                                                    \
    X(VCVTPS2QQ, "vcvtps2qq") X(VCVTTPS2QQ, "vcvttps2qq") X(VCVTPS2UQQ, "vcvtps2uqq")                  \
    X(VCVTTPS2UQQ, "vcvttps2uqq")
#define CE_NARR8(X) X(VCVTQQ2PS, "vcvtqq2ps") X(VCVTUQQ2PS, "vcvtuqq2ps")

#define T_SAME(n, l, s) EMU_VF_Y(y_##n, EMU_VF_TGT_AVX, EMU_VF_U(s, "t", "t")) EMU_VF_Z(z_##n, EMU_VF_ZU(s, "g", "g"))
#define T_WIDE(n, l, s) EMU_VF_Y(y_##n, EMU_VF_TGT_AVX, EMU_VF_U(s, "t", "x")) EMU_VF_Z(z_##n, EMU_VF_ZU(s, "g", "t"))
#define T_NARR(n, l, s) EMU_VF_Y(y_##n, EMU_VF_TGT_AVX, EMU_VF_U(s, "x", "t")) EMU_VF_Z(z_##n, EMU_VF_ZU(s, "t", "g"))
#define TE_SAME(n, s) EMU_VF_Z(z_##n, EMU_VF_ZU(s, "g", "g"))
#define TE_WIDE(n, s) EMU_VF_Z(z_##n, EMU_VF_ZU(s, "g", "t"))
#define TE_NARR(n, s) EMU_VF_Z(z_##n, EMU_VF_ZU(s, "t", "g"))
CV_SAME(T_SAME)
CV_WIDE(T_WIDE)
CV_NARR(T_NARR)
CE_SAME4(TE_SAME)
CE_WIDE4(TE_WIDE)
CE_NARR4(TE_NARR)
CE_SAME8(TE_SAME)
CE_WIDE8(TE_WIDE)
CE_NARR8(TE_NARR)

// ---- F16C ----

EMU_VF_V(v_ph2ps, EMU_VF_TGT_F16C, EMU_VF_U("vcvtph2ps", "x", "x"))
EMU_VF_Y(y_ph2ps, EMU_VF_TGT_F16C, EMU_VF_U("vcvtph2ps", "t", "x"))
EMU_VF_Z(z_ph2ps, EMU_VF_ZU("vcvtph2ps", "g", "t"))
// imm 4: the rounding mode comes from the MXCSR (op_vcvtps2ph puts the immediate's there)
EMU_VF_V(v_ps2ph, EMU_VF_TGT_F16C, EMU_VF_UI("vcvtps2ph", "x", "x"))
EMU_VF_Y(y_ps2ph, EMU_VF_TGT_F16C, EMU_VF_UI("vcvtps2ph", "x", "t"))
EMU_VF_Z(z_ps2ph, EMU_VF_ZUI("vcvtps2ph", "t", "g"))

void soft_ph2ps(EmuZmm* r, const EmuZmm*, const EmuZmm*, const EmuZmm* b, u32 n, u64 k, u32, u32* flags) {
    for (u32 i = 0; i < n; ++i)
        if ((k >> i) & 1) r->d[i] = emu_vf_h2f(b->w[i], flags);
}
void soft_ps2ph(EmuZmm* r, const EmuZmm*, const EmuZmm*, const EmuZmm* b, u32 n, u64 k, u32 csr, u32* flags) {
    for (u32 i = 0; i < n; ++i)
        if ((k >> i) & 1) r->w[i] = emu_vf_f2h(b->d[i], csr, flags);
}

// ---- bfloat16 ----

void soft_f2bf(EmuZmm* r, const EmuZmm*, const EmuZmm*, const EmuZmm* b, u32 n, u64 k, u32, u32*) {
    for (u32 i = 0; i < n; ++i)
        if ((k >> i) & 1) r->w[i] = emu_vf_f2bf(b->d[i]);
}

EMU_VF_Z(z_dpbf16ps, EMU_VF_Z3("vdpbf16ps"))

// vdpbf16ps software fallback: fma(x0, y0, fma(x1, y1, acc)) in single precision (RNE, DAZ, FTZ, no flags).
// Verified against Zen 4 (matches NaN priority x0->y0->x1->y1->acc, intermediate exponent range, and rounding).
u32 dp_bf16(u32 acc, u32 x1, u32 y1, u32 x0, u32 y0) {
    u32 flags = 0;
    const u32 csr = 0x9FC0;                 // RNE, FTZ, DAZ, all exceptions masked
    const u32 t = (u32)emu_vf_fma(4, x1, y1, acc, false, false, csr, &flags);
    return (u32)emu_vf_fma(4, x0, y0, t, false, false, csr, &flags);
}
void soft_dpbf16(EmuZmm* r, const EmuZmm* d, const EmuZmm* a, const EmuZmm* b, u32 n, u64 k, u32, u32*) {
    for (u32 i = 0; i < n; ++i)
        if ((k >> i) & 1)
            r->d[i] = dp_bf16(d->d[i], (u32)a->w[2 * i + 1] << 16, (u32)b->w[2 * i + 1] << 16, (u32)a->w[2 * i] << 16,
                              (u32)b->w[2 * i] << 16);
}

// ---- descriptor tables ----

#define D_SAME(n, l, s) { g_emu_vf_legacy[EMU_VFL_##l], y_##n<0>, z_##n<0>, 4, 4, 0, 0, 0, nullptr },
#define D_WIDE(n, l, s) { g_emu_vf_legacy[EMU_VFL_##l], y_##n<0>, z_##n<0>, 8, 4, 0, 0, 0, nullptr },
#define D_NARR(n, l, s) { g_emu_vf_legacy[EMU_VFL_##l], y_##n<0>, z_##n<0>, 4, 8, 0, 0, 0, nullptr },
#define DE_SAME4(n, s) { nullptr, nullptr, z_##n<0>, 4, 4, 0, 0, 0, nullptr },
#define DE_WIDE4(n, s) { nullptr, nullptr, z_##n<0>, 8, 4, 0, 0, 0, nullptr },
#define DE_NARR4(n, s) { nullptr, nullptr, z_##n<0>, 4, 8, 0, 0, 0, nullptr },
#define DE_SAME8(n, s) { nullptr, nullptr, z_##n<0>, 8, 8, 0, 0, EMU_VFH_DQ, nullptr },
#define DE_WIDE8(n, s) { nullptr, nullptr, z_##n<0>, 8, 4, 0, 0, EMU_VFH_DQ, nullptr },
#define DE_NARR8(n, s) { nullptr, nullptr, z_##n<0>, 4, 8, 0, 0, EMU_VFH_DQ, nullptr },
const EmuVfOp s_cvt[] = {
    CV_SAME(D_SAME) CV_WIDE(D_WIDE) CV_NARR(D_NARR)
    CE_SAME4(DE_SAME4) CE_WIDE4(DE_WIDE4) CE_NARR4(DE_NARR4)
    CE_SAME8(DE_SAME8) CE_WIDE8(DE_WIDE8) CE_NARR8(DE_NARR8)
    { v_ph2ps<0>, y_ph2ps<0>, z_ph2ps<0>, 4, 2, 0, EMU_VFH_F16C, 0, soft_ph2ps },
    { v_ps2ph<4>, y_ps2ph<4>, z_ps2ph<4>, 2, 4, 0, EMU_VFH_F16C, 0, soft_ps2ph },
    { nullptr, nullptr, nullptr, 2, 4, 0, 0, 0, soft_f2bf },
    { nullptr, nullptr, z_dpbf16ps<0>, 4, 4, EMU_VFO_DST_IN, 0, EMU_VFH_BF16, soft_dpbf16 },
};
enum : u32 {
#define X_ID(n, ...) C_##n,
    CV_SAME(X_ID) CV_WIDE(X_ID) CV_NARR(X_ID) CE_SAME4(X_ID) CE_WIDE4(X_ID) CE_NARR4(X_ID)
    CE_SAME8(X_ID) CE_WIDE8(X_ID) CE_NARR8(X_ID)
#undef X_ID
    C_VCVTPH2PS, C_VCVTPS2PH, C_VCVTNEPS2BF16, C_VDPBF16PS,
};

u32 op_cvt(Emu* e, const EmuInsn* in) {
    return emu_vf_packed(e, in, &s_cvt[in->aux], emu_vec_mxcsr(e, in), emu_vf_keep(in));
}

// vcvtps2ph: imm8[2] = MXCSR rounding, else imm8[1:0] (bits 7:3 ignored).
u32 op_vcvtps2ph(Emu* e, const EmuInsn* in) {
    const u32 imm = emu_sse_imm(in);
    u32 csr = emu_vec_mxcsr(e, in);
    if (!(imm & 4)) csr = (csr & ~(u32)EMU_MXCSR_RC) | ((imm & 3) << 13);
    return emu_vf_packed(e, in, &s_cvt[C_VCVTPS2PH], csr, emu_vf_keep(in));
}

// vcvtne2ps2bf16 dst, src1, src2: the low half of the destination's words from src2, the high half from src1.
// EVEX class E4NF (measured on Zen 4): full memory read, no fault suppression even with masking.
u32 op_vcvtne2ps2bf16(Emu* e, const EmuInsn* in) {
    EmuZmm a, b, r = {};
    VEC_RD(&in->op[2], b);
    VEC_RD(&in->op[1], a);
    const u32 n = emu_vlen(in) / 2, h = n / 2;
    for (u32 i = 0; i < h; ++i) {
        r.w[i] = emu_vf_f2bf(b.d[i]);
        r.w[h + i] = emu_vf_f2bf(a.d[i]);
    }
    return emu_vwr(e, in, &in->op[0], &r, emu_vlen(in), 2, emu_kmask(e, in, n));
}

// ---- scalar ----

const EmuVfOp s_cvt_scalar[] = {
    { g_emu_vf_legacy[EMU_VFL_CVTSS2SD], nullptr, nullptr, 8, 4, 0, 0, 0, nullptr },
    { g_emu_vf_legacy[EMU_VFL_CVTSD2SS], nullptr, nullptr, 4, 8, 0, 0, 0, nullptr },
};
u32 op_cvt_scalar(Emu* e, const EmuInsn* in) {
    return emu_vf_scalar(e, in, &s_cvt_scalar[in->aux], emu_vec_mxcsr(e, in), emu_vf_keep(in));
}

// Unsigned integer (b->q[0]) into element 0 of a's copy: vcvtusi2ss / sd.
#define HOST_XGU(name, insn, T)                                                                        \
    EMU_VF_TGT_512 void name(EmuZmm* d, const EmuZmm* a, const EmuZmm* b, u64, u32* csr) {            \
        __m128 x;                                                                                      \
        const T g = (T)b->q[0];                                                                        \
        u32 save = 0;                                                                                  \
        memcpy(&x, a, 16);                                                                             \
        __asm__ volatile(EMU_VF_PRO insn " %[g], %[x], %[x]" EMU_VF_EPI                                \
                         : [x] "+x"(x), [csr] "+m"(*csr), [save] "+m"(save)                            \
                         : [g] "r"(g));                                                                \
        memcpy(d, &x, 16);                                                                             \
    }
// Element 0 of b into an unsigned integer d->q[0]: vcvt(t)ss2usi / vcvt(t)sd2usi.
#define HOST_GXU(name, insn, T)                                                                        \
    EMU_VF_TGT_512 void name(EmuZmm* d, const EmuZmm*, const EmuZmm* b, u64, u32* csr) {              \
        __m128 y;                                                                                      \
        T g;                                                                                           \
        u32 save = 0;                                                                                  \
        memcpy(&y, b, 16);                                                                             \
        __asm__ volatile(EMU_VF_PRO insn " %[y], %[g]" EMU_VF_EPI                                      \
                         : [g] "=&r"(g), [csr] "+m"(*csr), [save] "+m"(save)                           \
                         : [y] "x"(y));                                                                \
        d->q[0] = (u64)g;                                                                              \
    }
HOST_XGU(h_usi2ss32, "vcvtusi2ssl", u32)
HOST_XGU(h_usi2ss64, "vcvtusi2ssq", u64)
HOST_XGU(h_usi2sd32, "vcvtusi2sdl", u32)
HOST_XGU(h_usi2sd64, "vcvtusi2sdq", u64)
HOST_GXU(h_ss2usi32, "vcvtss2usi", u32)
HOST_GXU(h_ss2usi64, "vcvtss2usi", u64)
HOST_GXU(h_tss2usi32, "vcvttss2usi", u32)
HOST_GXU(h_tss2usi64, "vcvttss2usi", u64)
HOST_GXU(h_sd2usi32, "vcvtsd2usi", u32)
HOST_GXU(h_sd2usi64, "vcvtsd2usi", u64)
HOST_GXU(h_tsd2usi32, "vcvttsd2usi", u32)
HOST_GXU(h_tsd2usi64, "vcvttsd2usi", u64)

// vcvtsi2ss / sd, vcvtusi2ss / sd xmm, xmm, r/m32|64 (aux: 0 si2ss, 1 si2sd, 2 usi2ss, 3 usi2sd).
u32 op_vcvtsi2f(Emu* e, const EmuInsn* in) {
    const bool q = in->op[2].size == 8;
    EmuVfOp op = {};
    op.esd = op.ess = (in->aux & 1) ? 8 : 4;
    switch (in->aux) {
        case 0: op.l = g_emu_vf_legacy[q ? EMU_VFL_CVTSI2SS64 : EMU_VFL_CVTSI2SS32]; break;
        case 1: op.l = g_emu_vf_legacy[q ? EMU_VFL_CVTSI2SD64 : EMU_VFL_CVTSI2SD32]; break;
        case 2: op.z = q ? h_usi2ss64 : h_usi2ss32; break;
        default: op.z = q ? h_usi2sd64 : h_usi2sd32; break;
    }
    return emu_vf_scalar(e, in, &op, emu_vec_mxcsr(e, in), emu_vf_keep(in));
}

// vcvt(t)ss2(u)si / vcvt(t)sd2(u)si r32|64, xmm/m (aux 0..7: ss, tss, sd, tsd, then the unsigned ones).
u32 op_vcvt2si(Emu* e, const EmuInsn* in) {
    static const EmuVfFn fns[8][2] = {
        { g_emu_vf_legacy[EMU_VFL_CVTSS2SI32], g_emu_vf_legacy[EMU_VFL_CVTSS2SI64] },
        { g_emu_vf_legacy[EMU_VFL_CVTTSS2SI32], g_emu_vf_legacy[EMU_VFL_CVTTSS2SI64] },
        { g_emu_vf_legacy[EMU_VFL_CVTSD2SI32], g_emu_vf_legacy[EMU_VFL_CVTSD2SI64] },
        { g_emu_vf_legacy[EMU_VFL_CVTTSD2SI32], g_emu_vf_legacy[EMU_VFL_CVTTSD2SI64] },
        { h_ss2usi32, h_ss2usi64 }, { h_tss2usi32, h_tss2usi64 }, { h_sd2usi32, h_sd2usi64 }, { h_tsd2usi32, h_tsd2usi64 },
    };
    if (in->aux >= 4 && !emu_vf_host(EMU_VFH_512)) return emu_vf_nohost(e, in);
    const EmuOp* d = &in->op[0];
    EmuZmm r, b;
    VEC_RD(&in->op[1], b);
    const u32 x = emu_vf_exec(e, fns[in->aux][d->size == 8], &r, &b, &b, 0, emu_vec_mxcsr(e, in), emu_vf_keep(in));
    if (x != EMU_EX_NEXT) return x;
    emu_gpr_set(&e->cpu, d->reg, d->size, r.q[0]);
    return EMU_EX_NEXT;
}

#define X_ROW(n, ...) { ZYDIS_MNEMONIC_##n, op_cvt, C_##n },
const EmuOpRow s_avx_cvt_rows[] = {
    CV_SAME(X_ROW) CV_WIDE(X_ROW) CV_NARR(X_ROW) CE_SAME4(X_ROW) CE_WIDE4(X_ROW) CE_NARR4(X_ROW)
    CE_SAME8(X_ROW) CE_WIDE8(X_ROW) CE_NARR8(X_ROW)
    { ZYDIS_MNEMONIC_VCVTPH2PS, op_cvt, C_VCVTPH2PS },
    { ZYDIS_MNEMONIC_VCVTPS2PH, op_vcvtps2ph },
    { ZYDIS_MNEMONIC_VCVTNEPS2BF16, op_cvt, C_VCVTNEPS2BF16 },
    { ZYDIS_MNEMONIC_VDPBF16PS, op_cvt, C_VDPBF16PS },
    { ZYDIS_MNEMONIC_VCVTNE2PS2BF16, op_vcvtne2ps2bf16 },
    { ZYDIS_MNEMONIC_VCVTSS2SD, op_cvt_scalar, 0 },
    { ZYDIS_MNEMONIC_VCVTSD2SS, op_cvt_scalar, 1 },
    { ZYDIS_MNEMONIC_VCVTSI2SS, op_vcvtsi2f, 0 },
    { ZYDIS_MNEMONIC_VCVTSI2SD, op_vcvtsi2f, 1 },
    { ZYDIS_MNEMONIC_VCVTUSI2SS, op_vcvtsi2f, 2 },
    { ZYDIS_MNEMONIC_VCVTUSI2SD, op_vcvtsi2f, 3 },
    { ZYDIS_MNEMONIC_VCVTSS2SI, op_vcvt2si, 0 },
    { ZYDIS_MNEMONIC_VCVTTSS2SI, op_vcvt2si, 1 },
    { ZYDIS_MNEMONIC_VCVTSD2SI, op_vcvt2si, 2 },
    { ZYDIS_MNEMONIC_VCVTTSD2SI, op_vcvt2si, 3 },
    { ZYDIS_MNEMONIC_VCVTSS2USI, op_vcvt2si, 4 },
    { ZYDIS_MNEMONIC_VCVTTSS2USI, op_vcvt2si, 5 },
    { ZYDIS_MNEMONIC_VCVTSD2USI, op_vcvt2si, 6 },
    { ZYDIS_MNEMONIC_VCVTTSD2USI, op_vcvt2si, 7 },
};
#undef X_ROW

}  // namespace

EMU_OPS_REGISTER(s_avx_cvt_rows);
