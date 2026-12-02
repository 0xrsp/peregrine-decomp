// Software floating point for the hosts that lack an instruction the FP handlers otherwise run natively (ops_vfp.h):
// fused multiply-add (FMA3), half-precision conversions (F16C), bfloat16 conversion. Bit-exact with x86 hardware:
// MXCSR rounding / DAZ / FTZ / masks, tininess detected after rounding, the default NaN, flag precedence. The unit
// tests in tests/test_emu_avx_fp_cvt.cpp / _fma.cpp run these paths against the host instructions.
#include "emu/ops_vfp.h"

namespace {

typedef unsigned __int128 u128;

struct Fmt {
    u32 mbits;                  // stored mantissa bits
    i32 bias;                   // exponent bias (emax = bias, emin = 1 - bias)
    u32 sbit;                   // sign bit position
};
constexpr Fmt F16 = { 10, 15, 15 }, F32 = { 23, 127, 31 }, F64 = { 52, 1023, 63 };

i32 bitlen(u128 v) {
    const u64 hi = (u64)(v >> 64), lo = (u64)v;
    return hi ? 128 - __builtin_clzll(hi) : lo ? 64 - __builtin_clzll(lo) : 0;
}

// m >> shift rounded per rc (0 RN, 1 RD, 2 RU, 3 RZ) for a value of sign neg; true when bits were lost.
bool round_shift(u128 m, i32 shift, u32 rc, bool neg, u128* q) {
    if (shift <= 0) {
        *q = m << -shift;
        return false;
    }
    const bool guard = shift - 1 < 128 ? ((m >> (shift - 1)) & 1) != 0 : false;
    const bool low = shift - 1 >= 128 ? m != 0 : shift - 1 > 0 && (m & (((u128)1 << (shift - 1)) - 1)) != 0;
    u128 r = shift < 128 ? m >> shift : 0;
    const bool inexact = guard || low;
    bool up = false;
    switch (rc) {
        case 0: up = guard && (low || (r & 1)); break;
        case 1: up = neg && inexact; break;
        case 2: up = !neg && inexact; break;
        default: break;
    }
    *q = r + (up ? 1 : 0);
    return inexact;
}

// sign * m * 2^e (m != 0, exact) rounded to the format under csr.
u64 round_pack(const Fmt& f, bool neg, u128 m, i32 e, u32 csr, bool ftz, u32* flags) {
    const i32 p = (i32)f.mbits + 1, emin = 1 - f.bias, emax = f.bias;
    const u32 rc = (csr >> 13) & 3;
    const u64 sign = (u64)neg << f.sbit;
    const u64 inf = (u64)(2 * f.bias + 1) << f.mbits;
    const i32 L = bitlen(m);
    const i32 E = e + L - 1;                    // value in [2^E, 2^(E+1))
    u128 q;
    const bool inexact = round_shift(m, L - p, rc, neg, &q);
    const bool carry = (q >> p) != 0;
    const i32 Ep = E + (carry ? 1 : 0);
    if (Ep > emax) {
        *flags |= EMU_MXCSR_OE | EMU_MXCSR_PE;
        if (!(csr & (EMU_MXCSR_OE << 7))) return sign | inf;
        const bool to_max = rc == 3 || (rc == 2 && neg) || (rc == 1 && !neg);
        return sign | (to_max ? inf - 1 : inf);
    }
    if (E >= emin) {
        if (inexact) *flags |= EMU_MXCSR_PE;
        const u64 mant = (u64)(carry ? q >> 1 : q) & (((u64)1 << f.mbits) - 1);
        return sign | ((u64)(Ep + f.bias) << f.mbits) | mant;
    }
    // below the normal range: round at the fixed position of the denormals
    const bool tiny = Ep < emin;
    u128 d;
    const bool dinexact = round_shift(m, (emin - (i32)f.mbits) - e, rc, neg, &d);
    if (tiny) {
        if (!(csr & (EMU_MXCSR_UE << 7))) {
            *flags |= EMU_MXCSR_UE | (inexact ? EMU_MXCSR_PE : 0u);
            return sign | (u64)d;
        }
        if (ftz) { *flags |= EMU_MXCSR_UE | EMU_MXCSR_PE; return sign; }
        if (dinexact) *flags |= EMU_MXCSR_UE | EMU_MXCSR_PE;
    } else if (dinexact) {
        *flags |= EMU_MXCSR_PE;
    }
    return sign | (u64)d;
}

// Fields of an f32 / f64.
struct Val {
    bool neg, nan, snan, inf, zero, denorm;
    u64 m;                      // integer significand (implicit bit included)
    i32 e;                      // value = m * 2^e
};
Val decode(const Fmt& f, u64 v, bool daz) {
    Val r = {};
    const u32 emax_field = 2 * f.bias + 1;
    const u64 mant = v & (((u64)1 << f.mbits) - 1);
    const u32 ex = (u32)(v >> f.mbits) & emax_field;
    r.neg = (v >> f.sbit) & 1;
    if (ex == emax_field) {
        r.nan = mant != 0;
        r.snan = r.nan && !((mant >> (f.mbits - 1)) & 1);
        r.inf = mant == 0;
        return r;
    }
    if (ex == 0) {
        if (!mant || daz) { r.zero = true; return r; }
        r.denorm = true;
        r.m = mant;
        r.e = 1 - f.bias - (i32)f.mbits;
        return r;
    }
    r.m = mant | ((u64)1 << f.mbits);
    r.e = (i32)ex - f.bias - (i32)f.mbits;
    return r;
}

u128 shift_to(u128 v, i32 s) {
    if (s >= 0) return v << s;
    if (-s >= 128) return v != 0 ? 1 : 0;
    return (v >> -s) | ((v & (((u128)1 << -s) - 1)) != 0 ? 1 : 0);
}

}  // namespace

u64 emu_vf_fma(u32 es, u64 x, u64 y, u64 z, bool neg_prod, bool neg_z, u32 csr, u32* flags) {
    const Fmt& f = es == 4 ? F32 : F64;
    const bool daz = (csr & EMU_MXCSR_DAZ) != 0;
    const Val a = decode(f, x, daz), b = decode(f, y, daz), c = decode(f, z, daz);
    const u64 quiet = (u64)1 << (f.mbits - 1);
    const u64 dnan = ((u64)1 << f.sbit) | ((u64)(2 * f.bias + 1) << f.mbits) | quiet;   // QNaN indefinite
    const u64 signbit = (u64)1 << f.sbit;
    const u32 rc = (csr >> 13) & 3;
    if (a.snan || b.snan || c.snan) *flags |= EMU_MXCSR_IE;
    if (a.nan || b.nan || c.nan) return (a.nan ? x : b.nan ? y : z) | quiet;
    const bool sp = a.neg != b.neg != neg_prod, sz = c.neg != neg_z;
    if ((a.inf && b.zero) || (a.zero && b.inf)) { *flags |= EMU_MXCSR_IE; return dnan; }
    const u64 inf = (u64)(2 * f.bias + 1) << f.mbits;
    if (a.inf || b.inf) {
        if (c.inf && sz != sp) { *flags |= EMU_MXCSR_IE; return dnan; }
        if (a.denorm || b.denorm || c.denorm) *flags |= EMU_MXCSR_DE;
        return (sp ? signbit : 0) | inf;
    }
    if (a.denorm || b.denorm || c.denorm) *flags |= EMU_MXCSR_DE;
    if (c.inf) return (sz ? signbit : 0) | inf;
    const bool ftz = (csr & EMU_MXCSR_FZ) != 0;
    if (a.zero || b.zero) {
        if (c.zero) return (sp == sz ? sp : rc == 1) ? signbit : 0;
        return round_pack(f, sz, c.m, c.e, csr, ftz, flags);
    }
    const u128 P = (u128)a.m * b.m;
    const i32 ep = a.e + b.e;
    if (c.zero) return round_pack(f, sp, P, ep, csr, ftz, flags);
    const i32 tp = ep + bitlen(P), tz = c.e + bitlen(c.m);
    const i32 e0 = (tp > tz ? tp : tz) - 126;
    const u128 A = shift_to(P, ep - e0), B = shift_to(c.m, c.e - e0);
    u128 S;
    bool neg;
    if (sp == sz) { S = A + B; neg = sp; }
    else if (A >= B) { S = A - B; neg = sp; }
    else { S = B - A; neg = sz; }
    if (!S) return rc == 1 ? signbit : 0;
    return round_pack(f, neg, S, e0, csr, ftz, flags);
}

u32 emu_vf_h2f(u16 h, u32* flags) {
    const u32 sign = (u32)(h >> 15) << 31, ex = (h >> 10) & 31;
    u32 mant = h & 0x3FF;
    if (ex == 31) {
        if (!mant) return sign | 0x7F800000;
        if (!(mant & 0x200)) *flags |= EMU_MXCSR_IE;
        return sign | 0x7FC00000 | (mant << 13);
    }
    if (ex == 0) {
        if (!mant) return sign;
        i32 e = -14;
        while (!(mant & 0x400)) { mant <<= 1; --e; }
        return sign | ((u32)(e + 127) << 23) | ((mant & 0x3FF) << 13);
    }
    return sign | ((ex - 15 + 127) << 23) | (mant << 13);
}

u16 emu_vf_f2h(u32 v, u32 csr, u32* flags) {
    const Val a = decode(F32, v, (csr & EMU_MXCSR_DAZ) != 0);
    const u16 sign = (u16)(a.neg ? 0x8000 : 0);
    if (a.nan) {
        if (a.snan) *flags |= EMU_MXCSR_IE;
        return (u16)(sign | 0x7E00 | ((v & 0x7FFFFF) >> 13));
    }
    if (a.inf) return (u16)(sign | 0x7C00);
    if (a.zero) return sign;
    if (a.denorm) *flags |= EMU_MXCSR_DE;
    return (u16)round_pack(F16, a.neg, a.m, a.e, csr, false, flags);
}

u16 emu_vf_f2bf(u32 v) {
    if ((v & 0x7FFFFFFF) > 0x7F800000) return (u16)((v >> 16) | 0x40);
    if (!(v & 0x7F800000)) return (u16)((v >> 16) & 0x8000);
    v += 0x7FFF + ((v >> 16) & 1);
    return (u16)(v >> 16);
}
