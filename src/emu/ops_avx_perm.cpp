// AVX / AVX2 / AVX-512 permutes, shuffles, blends and align (VEX and EVEX forms; DESIGN.md §6.18). Pure data
// movement: no MXCSR involvement. Pack / unpack / extension / down-conversion: ops_avx_perm_cvt.cpp.
//
// Lane rules: the "in-lane" instructions (vpshufb, vpshufd / hw / lw, vpermilps / pd, vshufps / pd, vpalignr) work per
// 128-bit lane with the same control for every lane; the cross-lane ones (vpermd / q / b / w, vpermi2 / t2, valignd / q,
// vshuff32x4 ...) index the whole vector. Memory sources are read whole (EVEX "no fault suppression" classes: a masked
// element's data does not come from the same memory element) except for the element-wise blends.
#include "emu/ops_vec.h"

namespace {

inline u32 imm8(const EmuInsn* in) { return emu_sse_imm(in); }

// Writes an element-wise result of the full vector length to op[0] under the instruction's opmask.
inline u32 put(Emu* e, const EmuInsn* in, const EmuZmm& r, u32 es) {
    const u32 len = emu_vlen(in);
    return emu_vwr(e, in, &in->op[0], &r, len, es, emu_kmask(e, in, len / es));
}

template <typename T> inline T* el(EmuZmm& z) { return (T*)z.b; }
template <typename T> inline const T* el(const EmuZmm& z) { return (const T*)z.b; }

// call(T) with T = the unsigned type of `es` bytes.
#define ES_DISPATCH(es, call)                   \
    switch (es) {                               \
        case 1: call(u8); break;                \
        case 2: call(u16); break;               \
        case 4: call(u32); break;               \
        default: call(u64); break;              \
    }

// ---- blends ----

// vblendps / vblendpd / vpblendw / vpblendd (aux = element bytes): imm8 bit (i & 7) picks src2 for element i (vpblendw
// repeats the 8 bits in every lane; the others have at most 8 elements).
template <typename T> void blend_imm(const EmuZmm& a, const EmuZmm& b, u32 imm, u32 n, EmuZmm& r) {
    for (u32 i = 0; i < n; ++i) el<T>(r)[i] = ((imm >> (i & 7)) & 1) ? el<T>(b)[i] : el<T>(a)[i];
}
u32 op_blend_imm(Emu* e, const EmuInsn* in) {
    EmuZmm a, b, r;
    VEC_RD(&in->op[1], a);
    VEC_RD(&in->op[2], b);
    const u32 len = emu_vlen(in), imm = imm8(in);
#define C(T) blend_imm<T>(a, b, imm, len / sizeof(T), r)
    ES_DISPATCH(in->aux, C)
#undef C
    return emu_vwr_all(e, in, &in->op[0], &r, len);
}

// vblendvps / vblendvpd / vpblendvb (VEX, 4 operands; aux = element bytes): the sign bit of the selector's element
// picks src2.
template <typename T> void blend_var(const EmuZmm& a, const EmuZmm& b, const EmuZmm& c, u32 n, EmuZmm& r) {
    constexpr u32 sh = sizeof(T) * 8 - 1;
    for (u32 i = 0; i < n; ++i) el<T>(r)[i] = (el<T>(c)[i] >> sh) ? el<T>(b)[i] : el<T>(a)[i];
}
u32 op_blendv(Emu* e, const EmuInsn* in) {
    EmuZmm a, b, c, r;
    VEC_RD(&in->op[1], a);
    VEC_RD(&in->op[2], b);
    VEC_RD(&in->op[3], c);
    const u32 len = emu_vlen(in);
#define C(T) blend_var<T>(a, b, c, len / sizeof(T), r)
    ES_DISPATCH(in->aux, C)
#undef C
    return emu_vwr_all(e, in, &in->op[0], &r, len);
}

// vblendmps / vblendmpd / vpblendmb / w / d / q (EVEX; aux = element bytes): the opmask selects src2 (no mask: every
// element), disabled elements take src1, or 0 with {z}. Element-wise: masked memory elements are not read.
template <typename T> void blend_mask(const EmuZmm& a, const EmuZmm& b, u64 m, bool z, u32 n, EmuZmm& r) {
    for (u32 i = 0; i < n; ++i) el<T>(r)[i] = ((m >> i) & 1) ? el<T>(b)[i] : z ? (T)0 : el<T>(a)[i];
}
u32 op_blendm(Emu* e, const EmuInsn* in) {
    const u32 es = in->aux, len = emu_vlen(in), n = len / es;
    EmuZmm a, b, r;
    VEC_RD(&in->op[1], a);
    VEC_RDM(&in->op[2], b, es);
    const u64 m = emu_kmask(e, in, n);
    const bool z = (in->evex & EMU_EVEX_ZERO) != 0;
#define C(T) blend_mask<T>(a, b, m, z, n, r)
    ES_DISPATCH(es, C)
#undef C
    return emu_vwr_all(e, in, &in->op[0], &r, len);
}

// ---- align ----

// valignd / valignq (aux = element bytes): (src1 : src2) shifted right by imm8 elements over the whole vector
// (imm8 modulo the element count).
u32 op_valign(Emu* e, const EmuInsn* in) {
    const u32 es = in->aux, len = emu_vlen(in), n = len / es;
    EmuZmm a, b, r;
    VEC_RD(&in->op[1], a);
    VEC_RD(&in->op[2], b);
    u8 t[128];
    memcpy(t, b.b, len);
    memcpy(t + len, a.b, len);
    memcpy(r.b, t + (imm8(in) & (n - 1)) * es, len);
    return put(e, in, r, es);
}

// vpalignr: per 128-bit lane, (src1 lane : src2 lane) shifted right by imm8 bytes (zeros past 32).
u32 op_vpalignr(Emu* e, const EmuInsn* in) {
    EmuZmm a, b, r;
    VEC_RD(&in->op[1], a);
    VEC_RD(&in->op[2], b);
    const u32 len = emu_vlen(in), imm = imm8(in);
    for (u32 l = 0; l < len; l += 16) {
        u8 t[32];
        memcpy(t, b.b + l, 16);
        memcpy(t + 16, a.b + l, 16);
        for (u32 i = 0; i < 16; ++i) r.b[l + i] = i + imm < 32 ? t[i + imm] : 0;
    }
    return put(e, in, r, 1);
}

// ---- permutes ----

// vperm2f128 / vperm2i128 (VEX.256): each 128-bit half takes one of the four source halves (imm8 bits 0..1 / 4..5)
// or zero (bit 3 / bit 7).
u32 op_vperm2x128(Emu* e, const EmuInsn* in) {
    EmuZmm a, b, r;
    VEC_RD(&in->op[1], a);
    VEC_RD(&in->op[2], b);
    const EmuXmm src[4] = { a.x[0], a.x[1], b.x[0], b.x[1] };
    const u32 imm = imm8(in);
    if (imm & 0x08) memset(&r.x[0], 0, 16);
    else r.x[0] = src[imm & 3];
    if (imm & 0x80) memset(&r.x[1], 0, 16);
    else r.x[1] = src[(imm >> 4) & 3];
    return emu_vwr_all(e, in, &in->op[0], &r, 32);
}

// r[i] = t[idx[i] mod n] over the whole vector.
template <typename T> void perm_var(const EmuZmm& idx, const EmuZmm& t, u32 n, EmuZmm& r) {
    for (u32 i = 0; i < n; ++i) el<T>(r)[i] = el<T>(t)[el<T>(idx)[i] & (n - 1)];
}
// vpermd / vpermps / vpermb / vpermw and the vector forms of vpermq / vpermpd (aux = element bytes):
// dst = permute(table = src2, indices = src1). vpermq / vpermpd with an imm8: each 256-bit half permuted by the imm8's
// four 2-bit fields.
u32 op_vperm(Emu* e, const EmuInsn* in) {
    const u32 es = in->aux, len = emu_vlen(in), n = len / es;
    EmuZmm a, b, r;
    if (in->op[2].kind == EMU_OPK_IMM) {
        VEC_RD(&in->op[1], a);
        const u32 imm = imm8(in);
        for (u32 i = 0; i < n; ++i) r.q[i] = a.q[(i & ~3u) + ((imm >> ((i & 3) * 2)) & 3)];
        return put(e, in, r, 8);
    }
    VEC_RD(&in->op[1], a);
    VEC_RD(&in->op[2], b);
#define C(T) perm_var<T>(a, b, n, r)
    ES_DISPATCH(es, C)
#undef C
    return put(e, in, r, es);
}

// Two-table permute: index bit log2(n) picks the table, the bits below it the element.
template <typename T> void perm2(const EmuZmm& idx, const EmuZmm& t1, const EmuZmm& t2, u32 n, EmuZmm& r) {
    for (u32 i = 0; i < n; ++i) {
        const u32 x = (u32)el<T>(idx)[i];
        el<T>(r)[i] = (x & n) ? el<T>(t2)[x & (n - 1)] : el<T>(t1)[x & (n - 1)];
    }
}
// vpermi2* (aux = element bytes): the destination holds the indices (overwritten; masking merges from it), tables src1
// (low) / src2 (high). vpermt2* (aux | 0x10): src1 holds the indices, tables destination (low, overwritten) / src2.
u32 op_vperm2t(Emu* e, const EmuInsn* in) {
    const u32 es = in->aux & 15, len = emu_vlen(in), n = len / es;
    EmuZmm d, a, b, r;
    VEC_RD(&in->op[0], d);
    VEC_RD(&in->op[1], a);
    VEC_RD(&in->op[2], b);
    const bool t2 = (in->aux & 0x10) != 0;
    const EmuZmm& idx = t2 ? a : d;
    const EmuZmm& lo = t2 ? d : a;
#define C(T) perm2<T>(idx, lo, b, n, r)
    ES_DISPATCH(es, C)
#undef C
    return put(e, in, r, es);
}

// vpermilps / vpshufd (aux = 4) and vpermilpd (aux = 8), in-lane. imm8 form (src = src1): ps / pshufd element i takes
// lane element imm8 field (i & 3); pd element i takes lane element imm8 bit (i & 7). Vector form: the control is src2's
// element (ps: bits 0..1, pd: bit 1).
u32 op_vpermil(Emu* e, const EmuInsn* in) {
    const u32 es = in->aux, len = emu_vlen(in), n = len / es;
    EmuZmm a, c, r;
    VEC_RD(&in->op[1], a);
    if (in->op[2].kind == EMU_OPK_IMM) {
        const u32 imm = imm8(in);
        if (es == 4) for (u32 i = 0; i < n; ++i) r.d[i] = a.d[(i & ~3u) + ((imm >> ((i & 3) * 2)) & 3)];
        else for (u32 i = 0; i < n; ++i) r.q[i] = a.q[(i & ~1u) + ((imm >> (i & 7)) & 1)];
    } else {
        VEC_RD(&in->op[2], c);
        if (es == 4) for (u32 i = 0; i < n; ++i) r.d[i] = a.d[(i & ~3u) + (c.d[i] & 3)];
        else for (u32 i = 0; i < n; ++i) r.q[i] = a.q[(i & ~1u) + ((c.q[i] >> 1) & 1)];
    }
    return put(e, in, r, es);
}

// ---- shuffles ----

// vpshufb: per lane, byte i = src1 lane byte (control & 15), or 0 when the control's bit 7 is set.
u32 op_vpshufb(Emu* e, const EmuInsn* in) {
    EmuZmm a, c, r;
    VEC_RD(&in->op[1], a);
    VEC_RD(&in->op[2], c);
    const u32 len = emu_vlen(in);
    for (u32 i = 0; i < len; ++i) {
        const u8 x = c.b[i];
        r.b[i] = (x & 0x80) ? 0 : a.b[(i & ~15u) + (x & 15)];
    }
    return put(e, in, r, 1);
}

// vpshufhw (aux = 1) / vpshuflw (aux = 0): per lane, the high / low four words permuted by imm8, the other half copied.
u32 op_vpshufxw(Emu* e, const EmuInsn* in) {
    EmuZmm a, r;
    VEC_RD(&in->op[1], a);
    const u32 len = emu_vlen(in), imm = imm8(in), hi = in->aux ? 4 : 0;
    for (u32 l = 0; l < len / 2; l += 8) {
        for (u32 j = 0; j < 8; ++j) r.w[l + j] = a.w[l + j];
        for (u32 j = 0; j < 4; ++j) r.w[l + hi + j] = a.w[l + hi + ((imm >> (j * 2)) & 3)];
    }
    return put(e, in, r, 2);
}

// vshufps: per lane, elements 0..1 from src1 and 2..3 from src2, each picked by a 2-bit imm8 field.
u32 op_vshufps(Emu* e, const EmuInsn* in) {
    EmuZmm a, b, r;
    VEC_RD(&in->op[1], a);
    VEC_RD(&in->op[2], b);
    const u32 n = emu_vlen(in) / 4, imm = imm8(in);
    for (u32 i = 0; i < n; ++i) {
        const u32 sel = (i & ~3u) + ((imm >> ((i & 3) * 2)) & 3);
        r.d[i] = (i & 2) ? b.d[sel] : a.d[sel];
    }
    return put(e, in, r, 4);
}

// vshufpd: even elements from src1, odd from src2, within the lane's pair by imm8 bit i.
u32 op_vshufpd(Emu* e, const EmuInsn* in) {
    EmuZmm a, b, r;
    VEC_RD(&in->op[1], a);
    VEC_RD(&in->op[2], b);
    const u32 n = emu_vlen(in) / 8, imm = imm8(in);
    for (u32 i = 0; i < n; ++i) {
        const u32 sel = (i & ~1u) + ((imm >> i) & 1);
        r.q[i] = (i & 1) ? b.q[sel] : a.q[sel];
    }
    return put(e, in, r, 8);
}

// vshuff32x4 / vshuff64x2 / vshufi32x4 / vshufi64x2 (aux = element bytes, the masking granule): 128-bit lanes picked
// from src1 (low half of the result) and src2 (high half). 256-bit: imm8 bits 0 / 1; 512-bit: 2-bit fields.
u32 op_vshufx4(Emu* e, const EmuInsn* in) {
    EmuZmm a, b, r;
    VEC_RD(&in->op[1], a);
    VEC_RD(&in->op[2], b);
    const u32 imm = imm8(in);
    if (in->vl == 2) {
        r.x[0] = a.x[imm & 1];
        r.x[1] = b.x[(imm >> 1) & 1];
    } else {
        r.x[0] = a.x[imm & 3];
        r.x[1] = a.x[(imm >> 2) & 3];
        r.x[2] = b.x[(imm >> 4) & 3];
        r.x[3] = b.x[(imm >> 6) & 3];
    }
    return put(e, in, r, in->aux);
}

#define ROW(mn, fn, aux) { ZYDIS_MNEMONIC_##mn, fn, aux }

const EmuOpRow s_avx_perm_rows[] = {
    ROW(VBLENDPS, op_blend_imm, 4), ROW(VBLENDPD, op_blend_imm, 8), ROW(VPBLENDW, op_blend_imm, 2),
    ROW(VPBLENDD, op_blend_imm, 4),
    ROW(VBLENDVPS, op_blendv, 4), ROW(VBLENDVPD, op_blendv, 8), ROW(VPBLENDVB, op_blendv, 1),
    ROW(VBLENDMPS, op_blendm, 4), ROW(VBLENDMPD, op_blendm, 8), ROW(VPBLENDMB, op_blendm, 1),
    ROW(VPBLENDMW, op_blendm, 2), ROW(VPBLENDMD, op_blendm, 4), ROW(VPBLENDMQ, op_blendm, 8),
    ROW(VALIGND, op_valign, 4), ROW(VALIGNQ, op_valign, 8), ROW(VPALIGNR, op_vpalignr, 0),
    ROW(VPERM2F128, op_vperm2x128, 0), ROW(VPERM2I128, op_vperm2x128, 0),
    ROW(VPERMB, op_vperm, 1), ROW(VPERMW, op_vperm, 2), ROW(VPERMD, op_vperm, 4), ROW(VPERMPS, op_vperm, 4),
    ROW(VPERMQ, op_vperm, 8), ROW(VPERMPD, op_vperm, 8),
    ROW(VPERMI2B, op_vperm2t, 1), ROW(VPERMI2W, op_vperm2t, 2), ROW(VPERMI2D, op_vperm2t, 4),
    ROW(VPERMI2PS, op_vperm2t, 4), ROW(VPERMI2Q, op_vperm2t, 8), ROW(VPERMI2PD, op_vperm2t, 8),
    ROW(VPERMT2B, op_vperm2t, 0x11), ROW(VPERMT2W, op_vperm2t, 0x12), ROW(VPERMT2D, op_vperm2t, 0x14),
    ROW(VPERMT2PS, op_vperm2t, 0x14), ROW(VPERMT2Q, op_vperm2t, 0x18), ROW(VPERMT2PD, op_vperm2t, 0x18),
    ROW(VPERMILPS, op_vpermil, 4), ROW(VPERMILPD, op_vpermil, 8), ROW(VPSHUFD, op_vpermil, 4),
    ROW(VPSHUFB, op_vpshufb, 0), ROW(VPSHUFHW, op_vpshufxw, 1), ROW(VPSHUFLW, op_vpshufxw, 0),
    ROW(VSHUFPS, op_vshufps, 0), ROW(VSHUFPD, op_vshufpd, 0),
    ROW(VSHUFF32X4, op_vshufx4, 4), ROW(VSHUFF64X2, op_vshufx4, 8), ROW(VSHUFI32X4, op_vshufx4, 4),
    ROW(VSHUFI64X2, op_vshufx4, 8),
};

}  // namespace

EMU_OPS_REGISTER(s_avx_perm_rows);
