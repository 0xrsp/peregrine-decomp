// AVX / AVX-512 floating point (VEX and EVEX forms): arithmetic, min / max, sqrt, rcp / rsqrt, round, horizontal ops,
// addsub, dot products, compares, comis (DESIGN.md §6.18), and the generic packed / scalar handlers of ops_vfp.h.
//
// One handler per mnemonic serves VEX.128 (legacy-SSE thunk), VEX.256 (VEX thunk) and every EVEX length (one 512-bit
// thunk with the guest's write mask restricted to its elements). Compares compute the predicate in software (all 32,
// DAZ applied) and take the flags from the host compare with the same quiet / signaling behaviour (predicate 0 or 1),
// so a few thunks serve every immediate.
#include "emu/ops_vfp.h"

// ---- generic handlers ----

namespace {

// The thunk for this form and what it needs from the host; false when neither the thunk nor a fallback can run.
EmuVfFn vf_pick(const EmuInsn* in, const EmuVfOp* p, bool scalar, bool* soft) {
    EmuVfFn fn;
    u32 need;
    if (in->enc == EMU_ENC_EVEX && (!scalar || p->z)) {
        fn = p->z;
        need = p->need_z | EMU_VFH_512;
    } else if (!scalar && in->vl >= 2) {
        fn = p->y;
        need = p->need_v | EMU_VFH_AVX;
    } else {
        fn = p->l;
        need = p->need_v;
    }
    *soft = !fn || !emu_vf_host(need);
    return fn;
}

// Runs the thunk (or the software fallback) over r = op(r, a, b).
u32 vf_run(Emu* e, const EmuInsn* in, const EmuVfOp* p, bool scalar, EmuZmm* r, const EmuZmm* a, const EmuZmm* b,
           u32 n, u64 k, u32 csr, u32 keep) {
    bool soft;
    const EmuVfFn fn = vf_pick(in, p, scalar, &soft);
    if (!soft) return emu_vf_exec(e, fn, r, a, b, k, csr, keep);
    if (!p->soft) return emu_vf_nohost(e, in);
    const EmuZmm d = *r;
    u32 flags = 0;
    p->soft(r, &d, a, b, n, k, csr, &flags);
    if (!scalar && n * p->esd < 64) memset(r->b + n * p->esd, 0, 64 - n * p->esd);   // as the Z thunks leave them
    return emu_vf_flags(e, emu_vf_vector_flags(flags, csr), csr, keep);
}

}  // namespace

u32 emu_vf_packed(Emu* e, const EmuInsn* in, const EmuVfOp* p, u32 csr, u32 keep) {
    const EmuOp* od = &in->op[0];
    const u32 ns = emu_vf_nsrc(in);
    const EmuOp* ob = &in->op[ns];          // the last source: the one that may be memory / a broadcast
    const bool evex = in->enc == EMU_ENC_EVEX;
    const u32 es = p->esd > p->ess ? p->esd : p->ess;
    const u32 n = emu_vlen(in) / es;
    const u64 all = n >= 64 ? ~0ull : (1ull << n) - 1;
    EmuZmm a, b, r;
    u64 k = all;
    if (evex) {
        k = emu_kmask(e, in, n);
        const u32 rr = emu_vrd_masked(e, in, ob, &b, p->ess, k);
        if (rr != EMU_EX_NEXT) return rr;
    } else {
        VEC_RD(ob, b);
    }
    if (ns >= 2) VEC_RD(&in->op[1], a);
    else a = b;
    if (p->flags & EMU_VFO_DST_IN) VEC_RD(od, r);
    else r = a;
    if (od->kind == EMU_OPK_MEM) {          // memory faults (#PF) take priority over SIMD FP exceptions (#XM)
        const u64 wm = evex ? k : all;
        const u64 ea = emu_ea(e, od);
        const u32 sz = od->size <= 64 ? od->size : 64;
        const u32 nw = sz / p->esd;
        const u64 wall = nw >= 64 ? ~0ull : (1ull << nw) - 1;
        u8 probe[64];
        if ((wm & wall) == wall) {
            if (sz && !emu_mem_read_rmw(&e->mem, ea, probe, sz)) return emu_fault_mem(e);
        } else {
            for (u32 i = 0; i < nw; ++i)
                if ((wm >> i) & 1)
                    if (!emu_mem_read_rmw(&e->mem, ea + (u64)i * p->esd, probe, p->esd)) return emu_fault_mem(e);
        }
    }
    const u32 rr = vf_run(e, in, p, false, &r, &a, &b, n, k, csr, keep);
    if (rr != EMU_EX_NEXT) return rr;
    // EVEX: elements past the guest's count (narrower destinations: vcvtpd2ps xmm {k}, xmm) are written as zero
    return emu_vwr(e, in, od, &r, od->size, p->esd, evex ? k | ~all : ~0ull);
}

u32 emu_vf_scalar(Emu* e, const EmuInsn* in, const EmuVfOp* p, u32 csr, u32 keep) {
    const EmuOp* od = &in->op[0];
    EmuZmm a, b, r;
    VEC_RD(&in->op[1], a);
    if (p->flags & EMU_VFO_DST_IN) VEC_RD(od, r);
    else r = a;
    u64 wm = ~0ull;
    if (in->enc == EMU_ENC_EVEX) wm = emu_kmask_scalar(e, in);
    if (wm & 1) {                           // a masked element is not computed and its memory operand not read
        VEC_RD(&in->op[2], b);
        const u32 rr = vf_run(e, in, p, true, &r, &a, &b, 1, 1, csr, keep);
        if (rr != EMU_EX_NEXT) return rr;
    }
    return emu_vwr(e, in, od, &r, 16, p->esd, wm);
}

namespace {

// ---- arithmetic ----

// Packed binary, VEX + EVEX: mnemonic, legacy thunk, element size.
#define PBIN_LIST(X)                                                                                   \
    X(VADDPS, ADDPS, "vaddps", 4) X(VADDPD, ADDPD, "vaddpd", 8) X(VSUBPS, SUBPS, "vsubps", 4)          \
    X(VSUBPD, SUBPD, "vsubpd", 8) X(VMULPS, MULPS, "vmulps", 4) X(VMULPD, MULPD, "vmulpd", 8)          \
    X(VDIVPS, DIVPS, "vdivps", 4) X(VDIVPD, DIVPD, "vdivpd", 8) X(VMINPS, MINPS, "vminps", 4)          \
    X(VMINPD, MINPD, "vminpd", 8) X(VMAXPS, MAXPS, "vmaxps", 4) X(VMAXPD, MAXPD, "vmaxpd", 8)
// Packed binary, VEX only.
#define PBINV_LIST(X)                                                                                  \
    X(VHADDPS, HADDPS, "vhaddps", 4) X(VHADDPD, HADDPD, "vhaddpd", 8) X(VHSUBPS, HSUBPS, "vhsubps", 4) \
    X(VHSUBPD, HSUBPD, "vhsubpd", 8) X(VADDSUBPS, ADDSUBPS, "vaddsubps", 4)                            \
    X(VADDSUBPD, ADDSUBPD, "vaddsubpd", 8)
// Packed unary: VEX + EVEX (sqrt), VEX only (rcp / rsqrt approximations).
#define PUN_LIST(X) X(VSQRTPS, SQRTPS, "vsqrtps", 4) X(VSQRTPD, SQRTPD, "vsqrtpd", 8)
#define PUNV_LIST(X) X(VRCPPS, RCPPS, "vrcpps", 4) X(VRSQRTPS, RSQRTPS, "vrsqrtps", 4)
// Scalar: mnemonic, legacy thunk, element size (EVEX forms too, except rcp / rsqrt).
#define SCAL_LIST(X)                                                                                   \
    X(VADDSS, ADDSS, 4) X(VADDSD, ADDSD, 8) X(VSUBSS, SUBSS, 4) X(VSUBSD, SUBSD, 8)                    \
    X(VMULSS, MULSS, 4) X(VMULSD, MULSD, 8) X(VDIVSS, DIVSS, 4) X(VDIVSD, DIVSD, 8)                    \
    X(VMINSS, MINSS, 4) X(VMINSD, MINSD, 8) X(VMAXSS, MAXSS, 4) X(VMAXSD, MAXSD, 8)                    \
    X(VSQRTSS, SQRTSS, 4) X(VSQRTSD, SQRTSD, 8) X(VRCPSS, RCPSS, 4) X(VRSQRTSS, RSQRTSS, 4)

#define X_THUNKS3(n, l, s, es) EMU_VF_Y(y_##n, EMU_VF_TGT_AVX, EMU_VF_Y3(s)) EMU_VF_Z(z_##n, EMU_VF_Z3(s))
#define X_THUNKS3V(n, l, s, es) EMU_VF_Y(y_##n, EMU_VF_TGT_AVX, EMU_VF_Y3(s))
#define X_THUNKS1(n, l, s, es) EMU_VF_Y(y_##n, EMU_VF_TGT_AVX, EMU_VF_U(s, "t", "t")) EMU_VF_Z(z_##n, EMU_VF_ZU(s, "g", "g"))
#define X_THUNKS1V(n, l, s, es) EMU_VF_Y(y_##n, EMU_VF_TGT_AVX, EMU_VF_U(s, "t", "t"))
PBIN_LIST(X_THUNKS3)
PBINV_LIST(X_THUNKS3V)
PUN_LIST(X_THUNKS1)
PUNV_LIST(X_THUNKS1V)
#undef X_THUNKS3
#undef X_THUNKS3V
#undef X_THUNKS1
#undef X_THUNKS1V

EMU_VF_Y(y_VROUNDPS, EMU_VF_TGT_AVX, EMU_VF_UI("vroundps", "t", "t"))
EMU_VF_Y(y_VROUNDPD, EMU_VF_TGT_AVX, EMU_VF_UI("vroundpd", "t", "t"))

#define X_PK(n, l, s, es) { g_emu_vf_legacy[EMU_VFL_##l], y_##n<0>, z_##n<0>, es, es, 0, 0, 0, nullptr },
#define X_PKV(n, l, s, es) { g_emu_vf_legacy[EMU_VFL_##l], y_##n<0>, nullptr, es, es, 0, 0, 0, nullptr },
#define X_SC(n, l, es) { g_emu_vf_legacy[EMU_VFL_##l], nullptr, nullptr, es, es, 0, 0, 0, nullptr },
const EmuVfOp s_packed[] = {
    PBIN_LIST(X_PK) PBINV_LIST(X_PKV) PUN_LIST(X_PK) PUNV_LIST(X_PKV)
    { g_emu_vf_legacy[EMU_VFL_ROUNDPS], y_VROUNDPS<4>, nullptr, 4, 4, 0, 0, 0, nullptr },
    { g_emu_vf_legacy[EMU_VFL_ROUNDPD], y_VROUNDPD<4>, nullptr, 8, 8, 0, 0, 0, nullptr },
};
const EmuVfOp s_scalar[] = {
    SCAL_LIST(X_SC)
    { g_emu_vf_legacy[EMU_VFL_ROUNDSS], nullptr, nullptr, 4, 4, 0, 0, 0, nullptr },
    { g_emu_vf_legacy[EMU_VFL_ROUNDSD], nullptr, nullptr, 8, 8, 0, 0, 0, nullptr },
};
#undef X_PK
#undef X_PKV
#undef X_SC

enum : u32 {
#define X_ID(n, ...) P_##n,
    PBIN_LIST(X_ID) PBINV_LIST(X_ID) PUN_LIST(X_ID) PUNV_LIST(X_ID) P_VROUNDPS, P_VROUNDPD,
#undef X_ID
};
enum : u32 {
#define X_ID(n, ...) S_##n,
    SCAL_LIST(X_ID) S_VROUNDSS, S_VROUNDSD,
#undef X_ID
};

u32 op_packed(Emu* e, const EmuInsn* in) {
    return emu_vf_packed(e, in, &s_packed[in->aux], emu_vec_mxcsr(e, in), emu_vf_keep(in));
}
u32 op_scalar(Emu* e, const EmuInsn* in) {
    return emu_vf_scalar(e, in, &s_scalar[in->aux], emu_vec_mxcsr(e, in), emu_vf_keep(in));
}

// vroundps / pd / ss / sd: imm8[2] = MXCSR rounding, else imm8[1:0]; imm8[3] suppresses #P. Run as the imm 4 thunk with
// the rounding put into the MXCSR and #P masked and dropped when suppressed.
u32 op_vround_packed(Emu* e, const EmuInsn* in) {
    const u32 imm = emu_sse_imm(in);
    u32 keep = EMU_MXCSR_FLAGS;
    u32 csr = e->cpu.mxcsr;
    if (!(imm & 4)) csr = (csr & ~(u32)EMU_MXCSR_RC) | ((imm & 3) << 13);
    if (imm & 8) { csr |= EMU_MXCSR_PE << 7; keep &= ~(u32)EMU_MXCSR_PE; }
    return in->aux >= 2 ? emu_vf_scalar(e, in, &s_scalar[S_VROUNDSS + (in->aux & 1)], csr, keep)
                        : emu_vf_packed(e, in, &s_packed[P_VROUNDPS + in->aux], csr, keep);
}

// ---- dot products (VEX: vdpps xmm / ymm per 128-bit lane, vdppd xmm), staged as ops_sse_fp.cpp does ----

u32 op_vdp(Emu* e, const EmuInsn* in) {
    const bool pd = in->aux != 0;
    const bool wide = in->vl >= 2;
    if (wide && !emu_vf_host(EMU_VFH_AVX)) return emu_vf_nohost(e, in);
    EmuZmm t, b, r = {};
    VEC_RD(&in->op[1], t);
    VEC_RD(&in->op[2], b);
    const u32 imm = emu_sse_imm(in);
    const u32 lanes = wide ? 2 : 1, per = pd ? 2 : 4;
    for (u32 j = 0; j < lanes; ++j)
        for (u32 i = 0; i < per; ++i)
            if (!((imm >> (4 + i)) & 1)) {
                if (pd) t.q[j * 2 + i] = b.q[j * 2 + i] = 0;
                else t.d[j * 4 + i] = b.d[j * 4 + i] = 0;
            }
    const EmuVfFn mul = pd ? g_emu_vf_legacy[EMU_VFL_MULPD] : wide ? y_VMULPS<0> : g_emu_vf_legacy[EMU_VFL_MULPS];
    const EmuVfFn hadd = pd ? g_emu_vf_legacy[EMU_VFL_HADDPD] : wide ? y_VHADDPS<0> : g_emu_vf_legacy[EMU_VFL_HADDPS];
#define RUN(fn, d, a, bb)                                                                   \
    do {                                                                                    \
        const u32 r_ = emu_vf_exec(e, (fn), (d), (a), (bb), 0, e->cpu.mxcsr);               \
        if (r_ != EMU_EX_NEXT) return r_;                                                   \
    } while (0)
    RUN(mul, &t, &t, &b);
    RUN(hadd, &t, &t, &t);
    if (!pd) RUN(hadd, &t, &t, &t);
#undef RUN
    for (u32 j = 0; j < lanes; ++j)
        for (u32 i = 0; i < per; ++i)
            if ((imm >> i) & 1) {
                if (pd) r.q[j * 2 + i] = t.q[j * 2];
                else r.d[j * 4 + i] = t.d[j * 4];
            }
    return emu_vwr_all(e, in, &in->op[0], &r, in->op[0].size);
}

// ---- compares ----

EMU_VF_Y(y_cmpps, EMU_VF_TGT_AVX, EMU_VF_Y3I("vcmpps"))
EMU_VF_Y(y_cmppd, EMU_VF_TGT_AVX, EMU_VF_Y3I("vcmppd"))
EMU_VF_Z(z_cmpps, "vcmpps %[i], %g[b], %g[a], %[kd] %{%[m]%}")
EMU_VF_Z(z_cmppd, "vcmppd %[i], %g[b], %g[a], %[kd] %{%[m]%}")
EMU_VF_Z(z_cmpss, "vcmpss %[i], %x[b], %x[a], %[kd] %{%[m]%}")
EMU_VF_Z(z_cmpsd, "vcmpsd %[i], %x[b], %x[a], %[kd] %{%[m]%}")

// Relation of two values: bit 0 less, 1 equal, 2 greater, 3 unordered (DAZ: denormals compare as zero).
u32 rel32(u32 x, u32 y, bool daz) {
    if ((x & 0x7FFFFFFF) > 0x7F800000 || (y & 0x7FFFFFFF) > 0x7F800000) return 8;
    if (daz) {
        if (!(x & 0x7F800000)) x &= 0x80000000;
        if (!(y & 0x7F800000)) y &= 0x80000000;
    }
    const i64 kx = (x >> 31) ? -(i64)(x & 0x7FFFFFFF) : (i64)(x & 0x7FFFFFFF);
    const i64 ky = (y >> 31) ? -(i64)(y & 0x7FFFFFFF) : (i64)(y & 0x7FFFFFFF);
    return kx < ky ? 1 : kx == ky ? 2 : 4;
}
u32 rel64(u64 x, u64 y, bool daz) {
    const u64 mag = 0x7FFFFFFFFFFFFFFFull, inf = 0x7FF0000000000000ull, sign = 1ull << 63;
    if ((x & mag) > inf || (y & mag) > inf) return 8;
    if (daz) {
        if (!(x & inf)) x &= sign;
        if (!(y & inf)) y &= sign;
    }
    const i64 kx = (x >> 63) ? -(i64)(x & mag) : (i64)(x & mag);
    const i64 ky = (y >> 63) ? -(i64)(y & mag) : (i64)(y & mag);
    return kx < ky ? 1 : kx == ky ? 2 : 4;
}

// Relations (bit set) for which each predicate 0..15 is true; predicates 16..31 repeat them with the opposite
// quiet / signaling behaviour.
constexpr u8 PRED_TRUE[16] = { 2, 1, 3, 8, 13, 14, 12, 7, 10, 9, 11, 0, 5, 6, 4, 15 };
inline bool pred_signaling(u32 p) {
    const u32 q = p & 3;
    return (q == 1 || q == 2) != ((p & 16) != 0);
}

// aux: 0 ps, 1 pd, 2 ss, 3 sd. VEX: all-ones / zero elements in an xmm / ymm; EVEX: bits in an opmask register.
u32 op_vcmp(Emu* e, const EmuInsn* in) {
    const bool pd = in->aux & 1, scalar = in->aux >= 2;
    const u32 es = pd ? 8 : 4;
    const u32 pred = emu_sse_imm(in) & 31;
    const bool sig = pred_signaling(pred);
    const bool daz = (e->cpu.mxcsr & EMU_MXCSR_DAZ) != 0;
    const EmuOp* od = &in->op[0];
    EmuZmm a, b, r;
    if (in->enc == EMU_ENC_EVEX) {
        const u32 n = scalar ? 1 : emu_vlen(in) / es;
        const u64 k = emu_kmask(e, in, n);
        u64 res = 0;
        if (k) {
            const u32 rr = emu_vrd_masked(e, in, &in->op[2], &b, es, k);
            if (rr != EMU_EX_NEXT) return rr;
            VEC_RD(&in->op[1], a);
            if (!emu_vf_host(EMU_VFH_512)) return emu_vf_nohost(e, in);
            static const EmuVfFn fns[4][2] = { { z_cmpps<0>, z_cmpps<1> }, { z_cmppd<0>, z_cmppd<1> },
                                               { z_cmpss<0>, z_cmpss<1> }, { z_cmpsd<0>, z_cmpsd<1> } };
            r = a;
            const u32 x = emu_vf_exec(e, fns[in->aux][sig], &r, &a, &b, k, emu_vec_mxcsr(e, in), emu_vf_keep(in));
            if (x != EMU_EX_NEXT) return x;
            for (u32 i = 0; i < n; ++i) {
                const u32 rel = pd ? rel64(a.q[i], b.q[i], daz) : rel32(a.d[i], b.d[i], daz);
                if (PRED_TRUE[pred & 15] & rel) res |= 1ull << i;
            }
            res &= k;
        }
        e->cpu.k[od->reg] = res;
        return EMU_EX_NEXT;
    }
    VEC_RD(&in->op[2], b);
    VEC_RD(&in->op[1], a);
    EmuVfFn fn;
    if (scalar) fn = g_emu_vf_legacy[(pd ? EMU_VFL_CMPSD_Q : EMU_VFL_CMPSS_Q) + sig];
    else if (in->vl == 1) fn = g_emu_vf_legacy[(pd ? EMU_VFL_CMPPD_Q : EMU_VFL_CMPPS_Q) + sig];
    else if (!emu_vf_host(EMU_VFH_AVX)) return emu_vf_nohost(e, in);
    else fn = pd ? (sig ? y_cmppd<1> : y_cmppd<0>) : (sig ? y_cmpps<1> : y_cmpps<0>);
    r = a;
    const u32 x = emu_vf_exec(e, fn, &r, &a, &b, 0, e->cpu.mxcsr);
    if (x != EMU_EX_NEXT) return x;
    r = a;
    const u32 n = scalar ? 1 : emu_vlen(in) / es;
    for (u32 i = 0; i < n; ++i) {
        const bool t = (PRED_TRUE[pred & 15] & (pd ? rel64(a.q[i], b.q[i], daz) : rel32(a.d[i], b.d[i], daz))) != 0;
        if (pd) r.q[i] = t ? ~0ull : 0;
        else r.d[i] = t ? ~0u : 0;
    }
    return emu_vwr_all(e, in, od, &r, od->size);
}

// vcomiss / vucomiss / vcomisd / vucomisd (aux 0..3; EVEX: {sae}).
u32 op_vcomi(Emu* e, const EmuInsn* in) {
    static const EmuVfLegacy ids[4] = { EMU_VFL_COMISS, EMU_VFL_UCOMISS, EMU_VFL_COMISD, EMU_VFL_UCOMISD };
    EmuZmm a, b, r;
    VEC_RD(&in->op[0], a);
    VEC_RD(&in->op[1], b);
    const u32 x = emu_vf_exec(e, g_emu_vf_legacy[ids[in->aux]], &r, &a, &b, 0, emu_vec_mxcsr(e, in), emu_vf_keep(in));
    if (x != EMU_EX_NEXT) return x;
    emu_flags_put(&e->cpu, EMU_STATUS_FLAGS, r.q[0]);
    return EMU_EX_NEXT;
}

#define X_ROW(n, ...) { ZYDIS_MNEMONIC_##n, op_packed, P_##n },
#define X_SROW(n, ...) { ZYDIS_MNEMONIC_##n, op_scalar, S_##n },
const EmuOpRow s_avx_fp_rows[] = {
    PBIN_LIST(X_ROW) PBINV_LIST(X_ROW) PUN_LIST(X_ROW) PUNV_LIST(X_ROW)
    SCAL_LIST(X_SROW)
    { ZYDIS_MNEMONIC_VROUNDPS, op_vround_packed, 0 },
    { ZYDIS_MNEMONIC_VROUNDPD, op_vround_packed, 1 },
    { ZYDIS_MNEMONIC_VROUNDSS, op_vround_packed, 2 },
    { ZYDIS_MNEMONIC_VROUNDSD, op_vround_packed, 3 },
    { ZYDIS_MNEMONIC_VDPPS, op_vdp, 0 },
    { ZYDIS_MNEMONIC_VDPPD, op_vdp, 1 },
    { ZYDIS_MNEMONIC_VCMPPS, op_vcmp, 0 },
    { ZYDIS_MNEMONIC_VCMPPD, op_vcmp, 1 },
    { ZYDIS_MNEMONIC_VCMPSS, op_vcmp, 2 },
    { ZYDIS_MNEMONIC_VCMPSD, op_vcmp, 3 },
    { ZYDIS_MNEMONIC_VCOMISS, op_vcomi, 0 },
    { ZYDIS_MNEMONIC_VUCOMISS, op_vcomi, 1 },
    { ZYDIS_MNEMONIC_VCOMISD, op_vcomi, 2 },
    { ZYDIS_MNEMONIC_VUCOMISD, op_vcomi, 3 },
};
#undef X_ROW
#undef X_SROW

}  // namespace

EMU_OPS_REGISTER(s_avx_fp_rows);
