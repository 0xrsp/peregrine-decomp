// AVX / AVX2 / AVX-512 pack / unpack, zero / sign extension and down-conversion (VEX and EVEX forms; DESIGN.md
// §6.18). Pure data movement; packs and down-conversions saturate. Permutes / shuffles / blends: ops_avx_perm.cpp.
#include "emu/ops_vec.h"

namespace {

template <typename T> inline T* el(EmuZmm& z) { return (T*)z.b; }
template <typename T> inline const T* el(const EmuZmm& z) { return (const T*)z.b; }

inline u32 put(Emu* e, const EmuInsn* in, const EmuZmm& r, u32 es) {
    const u32 len = emu_vlen(in);
    return emu_vwr(e, in, &in->op[0], &r, len, es, emu_kmask(e, in, len / es));
}

inline i64 clamp(i64 v, i64 lo, i64 hi) { return v < lo ? lo : v > hi ? hi : v; }

// ---- packs ----

enum : u32 { P_SSWB, P_SSDW, P_USWB, P_USDW };

// vpacksswb / vpackssdw / vpackuswb / vpackusdw: per 128-bit lane, the low half from src1's elements and the high
// half from src2's, narrowed with signed / unsigned saturation of the signed source elements.
u32 op_vpack(Emu* e, const EmuInsn* in) {
    EmuZmm a, b, r;
    VEC_RD(&in->op[1], a);
    VEC_RD(&in->op[2], b);
    const u32 len = emu_vlen(in);
    switch (in->aux) {
        case P_SSWB:
        case P_USWB: {
            const i64 lo = in->aux == P_SSWB ? -128 : 0, hi = in->aux == P_SSWB ? 127 : 255;
            for (u32 l = 0; l < len; l += 16)
                for (u32 i = 0; i < 8; ++i) {
                    r.b[l + i] = (u8)clamp(a.sw[l / 2 + i], lo, hi);
                    r.b[l + 8 + i] = (u8)clamp(b.sw[l / 2 + i], lo, hi);
                }
            return put(e, in, r, 1);
        }
        default: {
            const i64 lo = in->aux == P_SSDW ? -32768 : 0, hi = in->aux == P_SSDW ? 32767 : 65535;
            for (u32 l = 0; l < len / 2; l += 8)
                for (u32 i = 0; i < 4; ++i) {
                    r.w[l + i] = (u16)clamp(a.sd[l / 2 + i], lo, hi);
                    r.w[l + 4 + i] = (u16)clamp(b.sd[l / 2 + i], lo, hi);
                }
            return put(e, in, r, 2);
        }
    }
}

// ---- unpacks ----

// Per 128-bit lane: elements of the lane's low (hi = 0) or high half interleaved, src1 first.
template <typename T> void unpack(const EmuZmm& a, const EmuZmm& b, u32 len, bool hi, EmuZmm& r) {
    constexpr u32 per = 16 / sizeof(T), half = per / 2;
    const u32 off = hi ? half : 0;
    for (u32 l = 0; l < len / sizeof(T); l += per)
        for (u32 j = 0; j < half; ++j) {
            el<T>(r)[l + 2 * j] = el<T>(a)[l + off + j];
            el<T>(r)[l + 2 * j + 1] = el<T>(b)[l + off + j];
        }
}
// vpunpck{l,h}{bw,wd,dq,qdq} / vunpck{l,h}{ps,pd} (aux = element bytes | 0x10 for the high halves).
u32 op_vunpck(Emu* e, const EmuInsn* in) {
    EmuZmm a, b, r;
    VEC_RD(&in->op[1], a);
    VEC_RD(&in->op[2], b);
    const u32 es = in->aux & 15, len = emu_vlen(in);
    const bool hi = (in->aux & 0x10) != 0;
    switch (es) {
        case 1: unpack<u8>(a, b, len, hi, r); break;
        case 2: unpack<u16>(a, b, len, hi, r); break;
        case 4: unpack<u32>(a, b, len, hi, r); break;
        default: unpack<u64>(a, b, len, hi, r); break;
    }
    return put(e, in, r, es);
}

// ---- zero / sign extension ----

template <typename D, typename S> void extend(const EmuZmm& s, u32 n, EmuZmm& r) {
    for (u32 i = 0; i < n; ++i) el<D>(r)[i] = (D)el<S>(s)[i];
}

// vpmovzx* / vpmovsx* (aux = source bytes | destination bytes << 4 | 0x100 signed): element i of the destination from
// element i of the source's low part (register, or a memory operand of exactly the needed size). EVEX masking: the
// memory elements of disabled destination elements are not read (element-wise fault suppression).
u32 op_vpmovx(Emu* e, const EmuInsn* in) {
    const u32 ss = in->aux & 15, ds = (in->aux >> 4) & 15, len = emu_vlen(in), n = len / ds;
    EmuZmm s, r;
    const u32 st = emu_vrd_masked(e, in, &in->op[1], &s, ss, emu_kmask(e, in, n));
    if (st != EMU_EX_NEXT) return st;
    switch (in->aux) {
        case 0x021: extend<u16, u8>(s, n, r); break;
        case 0x041: extend<u32, u8>(s, n, r); break;
        case 0x081: extend<u64, u8>(s, n, r); break;
        case 0x042: extend<u32, u16>(s, n, r); break;
        case 0x082: extend<u64, u16>(s, n, r); break;
        case 0x084: extend<u64, u32>(s, n, r); break;
        case 0x121: extend<i16, i8>(s, n, r); break;
        case 0x141: extend<i32, i8>(s, n, r); break;
        case 0x181: extend<i64, i8>(s, n, r); break;
        case 0x142: extend<i32, i16>(s, n, r); break;
        case 0x182: extend<i64, i16>(s, n, r); break;
        default: extend<i64, i32>(s, n, r); break;
    }
    return put(e, in, r, ds);
}

// ---- down-conversion ----

enum : u32 { D_TRUNC = 0, D_SIGNED = 0x100, D_UNSIGNED = 0x200 };

template <typename D, typename S> void narrow(const EmuZmm& s, u32 n, u32 mode, EmuZmm& r) {
    constexpr u32 bits = sizeof(D) * 8;
    for (u32 i = 0; i < n; ++i) {
        const S x = el<S>(s)[i];
        D v;
        if (mode == D_SIGNED) {
            const i64 lo = -(1ll << (bits - 1)), hi = (1ll << (bits - 1)) - 1;
            const i64 sx = sizeof(S) == 8 ? (i64)x : sizeof(S) == 4 ? (i64)(i32)x : (i64)(i16)x;
            v = (D)clamp(sx, lo, hi);
        } else if (mode == D_UNSIGNED) {
            const u64 hi = (1ull << bits) - 1;
            v = (D)((u64)x > hi ? hi : (u64)x);
        } else {
            v = (D)x;
        }
        el<D>(r)[i] = v;
    }
}

// vpmov{,s,us}{qb,qw,qd,db,dw,wb} (aux = source bytes | destination bytes << 4 | mode): each source element of the
// whole source vector narrowed (truncated / signed / unsigned saturation) into a packed result of n * destination
// bytes. Register destination: the bits above it are zeroed; memory: only those bytes, masked per element.
u32 op_vpmovdown(Emu* e, const EmuInsn* in) {
    const u32 ss = in->aux & 15, ds = (in->aux >> 4) & 15, mode = in->aux & 0x300, n = emu_vlen(in) / ss;
    EmuZmm s, r;
    VEC_RD(&in->op[1], s);
    switch (in->aux & 0xFF) {
        case 0x18: narrow<u8, u64>(s, n, mode, r); break;
        case 0x28: narrow<u16, u64>(s, n, mode, r); break;
        case 0x48: narrow<u32, u64>(s, n, mode, r); break;
        case 0x14: narrow<u8, u32>(s, n, mode, r); break;
        case 0x24: narrow<u16, u32>(s, n, mode, r); break;
        default: narrow<u8, u16>(s, n, mode, r); break;
    }
    return emu_vwr(e, in, &in->op[0], &r, n * ds, ds, emu_kmask(e, in, n));
}

#define ROW(mn, fn, aux) { ZYDIS_MNEMONIC_##mn, fn, aux }
#define DOWN(mn, s, d, mode) ROW(mn, op_vpmovdown, (s) | ((d) << 4) | (mode))

const EmuOpRow s_avx_perm_cvt_rows[] = {
    ROW(VPACKSSWB, op_vpack, P_SSWB), ROW(VPACKSSDW, op_vpack, P_SSDW), ROW(VPACKUSWB, op_vpack, P_USWB),
    ROW(VPACKUSDW, op_vpack, P_USDW),

    ROW(VPUNPCKLBW, op_vunpck, 1), ROW(VPUNPCKLWD, op_vunpck, 2), ROW(VPUNPCKLDQ, op_vunpck, 4),
    ROW(VPUNPCKLQDQ, op_vunpck, 8), ROW(VPUNPCKHBW, op_vunpck, 0x11), ROW(VPUNPCKHWD, op_vunpck, 0x12),
    ROW(VPUNPCKHDQ, op_vunpck, 0x14), ROW(VPUNPCKHQDQ, op_vunpck, 0x18),
    ROW(VUNPCKLPS, op_vunpck, 4), ROW(VUNPCKLPD, op_vunpck, 8), ROW(VUNPCKHPS, op_vunpck, 0x14),
    ROW(VUNPCKHPD, op_vunpck, 0x18),

    ROW(VPMOVZXBW, op_vpmovx, 0x021), ROW(VPMOVZXBD, op_vpmovx, 0x041), ROW(VPMOVZXBQ, op_vpmovx, 0x081),
    ROW(VPMOVZXWD, op_vpmovx, 0x042), ROW(VPMOVZXWQ, op_vpmovx, 0x082), ROW(VPMOVZXDQ, op_vpmovx, 0x084),
    ROW(VPMOVSXBW, op_vpmovx, 0x121), ROW(VPMOVSXBD, op_vpmovx, 0x141), ROW(VPMOVSXBQ, op_vpmovx, 0x181),
    ROW(VPMOVSXWD, op_vpmovx, 0x142), ROW(VPMOVSXWQ, op_vpmovx, 0x182), ROW(VPMOVSXDQ, op_vpmovx, 0x184),

    DOWN(VPMOVQB, 8, 1, D_TRUNC), DOWN(VPMOVQW, 8, 2, D_TRUNC), DOWN(VPMOVQD, 8, 4, D_TRUNC),
    DOWN(VPMOVDB, 4, 1, D_TRUNC), DOWN(VPMOVDW, 4, 2, D_TRUNC), DOWN(VPMOVWB, 2, 1, D_TRUNC),
    DOWN(VPMOVSQB, 8, 1, D_SIGNED), DOWN(VPMOVSQW, 8, 2, D_SIGNED), DOWN(VPMOVSQD, 8, 4, D_SIGNED),
    DOWN(VPMOVSDB, 4, 1, D_SIGNED), DOWN(VPMOVSDW, 4, 2, D_SIGNED), DOWN(VPMOVSWB, 2, 1, D_SIGNED),
    DOWN(VPMOVUSQB, 8, 1, D_UNSIGNED), DOWN(VPMOVUSQW, 8, 2, D_UNSIGNED), DOWN(VPMOVUSQD, 8, 4, D_UNSIGNED),
    DOWN(VPMOVUSDB, 4, 1, D_UNSIGNED), DOWN(VPMOVUSDW, 4, 2, D_UNSIGNED), DOWN(VPMOVUSWB, 2, 1, D_UNSIGNED),
};

}  // namespace

EMU_OPS_REGISTER(s_avx_perm_cvt_rows);
