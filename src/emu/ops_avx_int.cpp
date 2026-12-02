// VEX / EVEX packed integer and logical instructions (AVX / AVX2 / AVX-512 F BW DQ CD IFMA VBMI VBMI2 VNNI BITALG
// VPOPCNTDQ, AVX-VNNI, AVX-IFMA; DESIGN.md §6.18). Pure integer math in portable C (no host feature needed).
//
// One handler (op_vint) serves every mnemonic and encoding: the row's aux holds the operation kind, the element size
// (opmask and memory fault-suppression granularity) and flags. Kinds the legacy SSE
// rows already have (EmuSseIntKind) run once per 128-bit lane through emu_sse_int_lane; the AVX-512-only kinds are
// computed here on the whole vector. EVEX compares (vpcmp*, vptestm*, vpshufbitqmb) write an opmask:
// k = result bits & {k} (bits above the element count zeroed).
#include "emu/ops_vec.h"
#include "emu/ops_sse_int.h"

namespace {

// Kinds computed on the whole vector (above the one-lane kinds).
enum : u32 {
    N_FIRST = 0x400,
    N_ABSQ = N_FIRST, N_MINSQ, N_MAXSQ, N_MINUQ, N_MAXUQ, N_MULLQ, N_SRAQ,
    N_SLLV, N_SRLV, N_SRAV,                 // per-element counts (w / d / q)
    N_ROL, N_ROR, N_ROLV, N_RORV,           // d / q
    N_SHLD, N_SHRD, N_SHLDV, N_SHRDV,       // VBMI2 concatenated shifts (w / d / q)
    N_TERNLOG, N_TESTM, N_TESTNM, N_CMP, N_CMPU,
    N_LZCNT, N_CONFLICT, N_POPCNT,
    N_MULTISHIFT, N_SHUFBITQMB, N_MADD52LO, N_MADD52HI,
    N_DPBUSD, N_DPBUSDS, N_DPWSSD, N_DPWSSDS, N_DBPSADBW,
};

enum : u32 {
    F_SHIFT = 1,        // two sources: the second is a 128-bit count (xmm / m128, read whole, same for every lane);
                        // one source + imm8: the count is the imm8 (b.q[0])
    F_ACC = 2,          // the destination is also a source (c)
    F_FULL = 4,         // EVEX {k}: the memory source is read whole (faults are not suppressed for masked elements)
};

// aux = kind | element bytes << 12 | flags << 16.
constexpr u32 aux_of(u32 kind, u32 es, u32 fl) { return kind | es << 12 | fl << 16; }
inline u32 aux_kind(u32 aux) { return aux & 0xFFF; }
inline u32 aux_es(u32 aux) { return (aux >> 12) & 15; }
inline u32 aux_flags(u32 aux) { return aux >> 16; }

#define EACH(n, stmt) for (u32 i = 0; i < (n); ++i) { stmt; }

inline i64 sat_i32(i64 v) { return v < -0x80000000ll ? -0x80000000ll : v > 0x7FFFFFFFll ? 0x7FFFFFFFll : v; }
inline u32 rol32(u32 v, u32 c) { c &= 31; return c ? (v << c) | (v >> (32 - c)) : v; }
inline u64 rol64(u64 v, u32 c) { c &= 63; return c ? (v << c) | (v >> (64 - c)) : v; }
inline u64 ror64(u64 v, u32 c) { c &= 63; return c ? (v >> c) | (v << (64 - c)) : v; }

// Upper half of (hi:lo) << c / lower half of (hi:lo) >> c, element of `bits` bits, c already masked to bits - 1.
inline u64 shld(u64 hi, u64 lo, u32 c, u32 bits) {
    if (bits == 64) return c ? (hi << c) | (lo >> (64 - c)) : hi;
    const u64 m = (1ull << bits) - 1;
    return ((((hi & m) << bits) | (lo & m)) << c >> bits) & m;
}
inline u64 shrd(u64 hi, u64 lo, u32 c, u32 bits) {
    if (bits == 64) return c ? (lo >> c) | (hi << (64 - c)) : lo;
    const u64 m = (1ull << bits) - 1;
    return ((((hi & m) << bits) | (lo & m)) >> c) & m;
}

// Bits 52..103 of the 104-bit product of two 52-bit values (vpmadd52huq), without a 128-bit type.
inline u64 mul52_hi(u64 x, u64 y) {
    const u64 m26 = (1ull << 26) - 1;
    const u64 xl = x & m26, xh = x >> 26, yl = y & m26, yh = y >> 26;
    const u64 mid = xh * yl + xl * yh, low = xl * yl;
    return xh * yh + ((mid + (low >> 26)) >> 26);
}

// Element i of an n-element vector of es bytes, zero- / sign-extended.
inline u64 elem_u(const EmuZmm& v, u32 i, u32 es) {
    switch (es) {
        case 1: return v.b[i];
        case 2: return v.w[i];
        case 4: return v.d[i];
        default: return v.q[i];
    }
}
inline i64 elem_s(const EmuZmm& v, u32 i, u32 es) {
    switch (es) {
        case 1: return v.sb[i];
        case 2: return v.sw[i];
        case 4: return v.sd[i];
        default: return v.sq[i];
    }
}
inline void elem_put(EmuZmm& v, u32 i, u32 es, u64 x) {
    switch (es) {
        case 1: v.b[i] = (u8)x; break;
        case 2: v.w[i] = (u16)x; break;
        case 4: v.d[i] = (u32)x; break;
        default: v.q[i] = x; break;
    }
}

bool cmp_pred(i64 a, i64 b, u32 pred) {     // signed view; unsigned callers bias both sides
    switch (pred & 7) {
        case 0: return a == b;
        case 1: return a < b;
        case 2: return a <= b;
        case 3: return false;
        case 4: return a != b;
        case 5: return a >= b;
        case 6: return a > b;
        default: return true;
    }
}

// The whole-vector kinds. n = element count (bytes / es); a, b = sources, c = destination (F_ACC kinds). Opmask
// results go to r.q[0].
void compute(u32 kind, u32 es, u32 n, const EmuZmm& a, const EmuZmm& b, const EmuZmm& c, u32 imm, EmuZmm& r) {
    const u32 bits = es * 8;
    switch (kind) {
        case N_ABSQ: EACH(n, r.q[i] = a.sq[i] < 0 ? 0 - a.q[i] : a.q[i]); break;
        case N_MINSQ: EACH(n, r.sq[i] = a.sq[i] < b.sq[i] ? a.sq[i] : b.sq[i]); break;
        case N_MAXSQ: EACH(n, r.sq[i] = a.sq[i] > b.sq[i] ? a.sq[i] : b.sq[i]); break;
        case N_MINUQ: EACH(n, r.q[i] = a.q[i] < b.q[i] ? a.q[i] : b.q[i]); break;
        case N_MAXUQ: EACH(n, r.q[i] = a.q[i] > b.q[i] ? a.q[i] : b.q[i]); break;
        case N_MULLQ: EACH(n, r.q[i] = a.q[i] * b.q[i]); break;
        case N_SRAQ: {
            const u32 s = b.q[0] > 63 ? 63 : (u32)b.q[0];
            EACH(n, r.sq[i] = a.sq[i] >> s);
            break;
        }

        case N_SLLV:
            switch (es) {
                case 2: EACH(n, r.w[i] = b.w[i] > 15 ? 0 : (u16)(a.w[i] << b.w[i])); break;
                case 4: EACH(n, r.d[i] = b.d[i] > 31 ? 0 : a.d[i] << b.d[i]); break;
                default: EACH(n, r.q[i] = b.q[i] > 63 ? 0 : a.q[i] << b.q[i]); break;
            }
            break;
        case N_SRLV:
            switch (es) {
                case 2: EACH(n, r.w[i] = b.w[i] > 15 ? 0 : (u16)(a.w[i] >> b.w[i])); break;
                case 4: EACH(n, r.d[i] = b.d[i] > 31 ? 0 : a.d[i] >> b.d[i]); break;
                default: EACH(n, r.q[i] = b.q[i] > 63 ? 0 : a.q[i] >> b.q[i]); break;
            }
            break;
        case N_SRAV:
            switch (es) {
                case 2: EACH(n, r.sw[i] = (i16)(a.sw[i] >> (b.w[i] > 15 ? 15 : b.w[i]))); break;
                case 4: EACH(n, r.sd[i] = a.sd[i] >> (b.d[i] > 31 ? 31 : b.d[i])); break;
                default: EACH(n, r.sq[i] = a.sq[i] >> (b.q[i] > 63 ? 63 : b.q[i])); break;
            }
            break;

        case N_ROL:
            if (es == 4) EACH(n, r.d[i] = rol32(a.d[i], imm)) else EACH(n, r.q[i] = rol64(a.q[i], imm));
            break;
        case N_ROR:
            if (es == 4) EACH(n, r.d[i] = rol32(a.d[i], 32 - (imm & 31))) else EACH(n, r.q[i] = ror64(a.q[i], imm));
            break;
        case N_ROLV:
            if (es == 4) EACH(n, r.d[i] = rol32(a.d[i], b.d[i])) else EACH(n, r.q[i] = rol64(a.q[i], (u32)b.q[i]));
            break;
        case N_RORV:
            if (es == 4) EACH(n, r.d[i] = rol32(a.d[i], 32 - (b.d[i] & 31)))
            else EACH(n, r.q[i] = ror64(a.q[i], (u32)b.q[i]));
            break;

        case N_SHLD: EACH(n, elem_put(r, i, es, shld(elem_u(a, i, es), elem_u(b, i, es), imm & (bits - 1), bits))); break;
        case N_SHRD: EACH(n, elem_put(r, i, es, shrd(elem_u(b, i, es), elem_u(a, i, es), imm & (bits - 1), bits))); break;
        case N_SHLDV:
            EACH(n, elem_put(r, i, es, shld(elem_u(c, i, es), elem_u(a, i, es), (u32)elem_u(b, i, es) & (bits - 1), bits)));
            break;
        case N_SHRDV:
            EACH(n, elem_put(r, i, es, shrd(elem_u(a, i, es), elem_u(c, i, es), (u32)elem_u(b, i, es) & (bits - 1), bits)));
            break;

        case N_TERNLOG:         // bit j of the result = imm bit (c_j << 2 | a_j << 1 | b_j)
            EACH(n * es / 8, {
                u64 x = 0;
                for (u32 t = 0; t < 8; ++t)
                    if ((imm >> t) & 1)
                        x |= ((t & 4) ? c.q[i] : ~c.q[i]) & ((t & 2) ? a.q[i] : ~a.q[i]) & ((t & 1) ? b.q[i] : ~b.q[i]);
                r.q[i] = x;
            });
            break;
        case N_TESTM: case N_TESTNM: {
            const bool want = kind == N_TESTM;
            u64 m = 0;
            EACH(n, if (((elem_u(a, i, es) & elem_u(b, i, es)) != 0) == want) m |= 1ull << i);
            r.q[0] = m;
            break;
        }
        case N_CMP: case N_CMPU: {
            const i64 bias = kind == N_CMPU ? (i64)(1ull << (bits - 1)) : 0;   // unsigned order as signed
            u64 m = 0;
            if (kind == N_CMP) EACH(n, if (cmp_pred(elem_s(a, i, es), elem_s(b, i, es), imm)) m |= 1ull << i)
            else if (es == 8) EACH(n, if (cmp_pred((i64)(a.q[i] ^ (1ull << 63)), (i64)(b.q[i] ^ (1ull << 63)), imm)) m |= 1ull << i)
            else EACH(n, if (cmp_pred((i64)elem_u(a, i, es) - bias, (i64)elem_u(b, i, es) - bias, imm)) m |= 1ull << i);
            r.q[0] = m;
            break;
        }

        case N_LZCNT:
            if (es == 4) EACH(n, r.d[i] = a.d[i] ? (u32)__builtin_clz(a.d[i]) : 32)
            else EACH(n, r.q[i] = a.q[i] ? (u64)__builtin_clzll(a.q[i]) : 64);
            break;
        case N_CONFLICT:        // bit j of element i: element j (j < i) equals element i
            EACH(n, {
                u64 m = 0;
                const u64 x = elem_u(a, i, es);
                for (u32 j = 0; j < i; ++j)
                    if (elem_u(a, j, es) == x) m |= 1ull << j;
                elem_put(r, i, es, m);
            });
            break;
        case N_POPCNT:
            switch (es) {
                case 1: EACH(n, r.b[i] = (u8)__builtin_popcount(a.b[i])); break;
                case 2: EACH(n, r.w[i] = (u16)__builtin_popcount(a.w[i])); break;
                case 4: EACH(n, r.d[i] = (u32)__builtin_popcount(a.d[i])); break;
                default: EACH(n, r.q[i] = (u64)__builtin_popcountll(a.q[i])); break;
            }
            break;

        case N_MULTISHIFT:      // byte j of qword i = 8 bits of b.q[i] from bit (a byte & 63), wrapping
            EACH(n, r.b[i] = (u8)ror64(b.q[i / 8], a.b[i] & 63));
            break;
        case N_SHUFBITQMB: {    // bit j = bit (b byte j & 63) of a's qword holding byte j
            u64 m = 0;
            EACH(n, if ((a.q[i / 8] >> (b.b[i] & 63)) & 1) m |= 1ull << i);
            r.q[0] = m;
            break;
        }
        case N_MADD52LO: {
            const u64 m52 = (1ull << 52) - 1;
            EACH(n, r.q[i] = c.q[i] + (((a.q[i] & m52) * (b.q[i] & m52)) & m52));
            break;
        }
        case N_MADD52HI: {
            const u64 m52 = (1ull << 52) - 1;
            EACH(n, r.q[i] = c.q[i] + mul52_hi(a.q[i] & m52, b.q[i] & m52));
            break;
        }
        case N_DPBUSD: case N_DPBUSDS:      // unsigned bytes of a times signed bytes of b
            EACH(n, {
                i64 s = 0;
                for (u32 k = 0; k < 4; ++k) s += (i64)a.b[4 * i + k] * b.sb[4 * i + k];
                r.d[i] = kind == N_DPBUSD ? c.d[i] + (u32)s : (u32)(i32)sat_i32(c.sd[i] + s);
            });
            break;
        case N_DPWSSD: case N_DPWSSDS:
            EACH(n, {
                const i64 s = (i64)a.sw[2 * i] * b.sw[2 * i] + (i64)a.sw[2 * i + 1] * b.sw[2 * i + 1];
                r.d[i] = kind == N_DPWSSD ? c.d[i] + (u32)s : (u32)(i32)sat_i32(c.sd[i] + s);
            });
            break;
        case N_DBPSADBW: {      // b's dwords picked per 128-bit lane by imm, then SADs of a's quadruplets
            EmuZmm t;
            for (u32 l = 0; l < n / 8; ++l)
                for (u32 j = 0; j < 4; ++j) t.d[l * 4 + j] = b.d[l * 4 + ((imm >> (2 * j)) & 3)];
            for (u32 q = 0; q < n / 4; ++q) {
                const u8* s1 = a.b + q * 8;
                const u8* s2 = t.b + q * 8;
                static const u8 off1[4] = { 0, 0, 4, 4 }, off2[4] = { 0, 1, 2, 3 };
                for (u32 w = 0; w < 4; ++w) {
                    u32 s = 0;
                    for (u32 k = 0; k < 4; ++k) {
                        const i32 d = (i32)s1[off1[w] + k] - (i32)s2[off2[w] + k];
                        s += (u32)(d < 0 ? -d : d);
                    }
                    r.w[q * 4 + w] = (u16)s;
                }
            }
            break;
        }
        default: r = a; break;
    }
}

// A source operand; memory under an EVEX {k} mask: elements (es bytes) the mask disables are not read and cannot
// fault, except for F_FULL rows (measured on Zen 4: vpmaddwd / vpmaddubsw / vdbpsadbw / vpconflict* /
// vpmultishiftqb fault on any byte of the operand).
u32 rd_src(Emu* e, const EmuInsn* in, const EmuOp* o, EmuZmm* v, u32 es) {
    if (o->kind != EMU_OPK_MEM || !emu_masking(in) || (aux_flags(in->aux) & F_FULL)) return emu_vrd(e, in, o, v);
    return emu_vrd_masked(e, in, o, v, es, emu_kmask(e, in, emu_vlen(in) / es));
}

u32 op_vint(Emu* e, const EmuInsn* in) {
    const u32 kind = aux_kind(in->aux), es = aux_es(in->aux), fl = aux_flags(in->aux);
    const u32 bytes = emu_vlen(in), n = bytes / es;
    const bool has_imm = in->opcount && in->op[in->opcount - 1].kind == EMU_OPK_IMM;
    const u32 imm = has_imm ? (u32)(u8)in->op[in->opcount - 1].val : 0;
    const u32 nsrc = in->opcount - 1 - (has_imm ? 1 : 0);

    EmuZmm a, b, c, r;
    if (nsrc == 1) {            // unary (b = a), or a shift / rotate by imm8 (b.q[0] = count)
        const u32 x = rd_src(e, in, &in->op[1], &a, es);
        if (x != EMU_EX_NEXT) return x;
        if (fl & F_SHIFT) {
            memset(&b, 0, sizeof(b));
            b.q[0] = imm;
        } else {
            b = a;
        }
    } else {
        VEC_RD(&in->op[1], a);
        if (fl & F_SHIFT) {
            VEC_RD(&in->op[2], b);
        } else {
            const u32 x = rd_src(e, in, &in->op[2], &b, es);
            if (x != EMU_EX_NEXT) return x;
        }
    }
    if (fl & F_ACC) emu_vreg_get(&e->cpu, in->op[0].reg, &c);

    memset(&r, 0, sizeof(r));
    if (kind < SI_COUNT) {
        const EmuXmm x0 = {};
        for (u32 l = 0; l < in->vl; ++l) {
            const u32 li = kind == SI_MPSADBW && l ? imm >> 3 : imm;     // vmpsadbw ymm: lane 1 uses imm[5:3]
            emu_sse_int_lane(kind, a.x[l], (fl & F_SHIFT) ? b.x[0] : b.x[l], li, x0, false, r.x[l]);
        }
        if (in->op[0].kind == EMU_OPK_KMASK) {      // EVEX vpcmpeq* / vpcmpgt*: element all-ones -> bit
            u64 m = 0;
            for (u32 i = 0; i < n; ++i)
                if (elem_u(r, i, es)) m |= 1ull << i;
            r.q[0] = m;
        }
    } else {
        compute(kind, es, n, a, b, c, imm, r);
    }

    if (in->op[0].kind == EMU_OPK_KMASK) {
        e->cpu.k[in->op[0].reg] = r.q[0] & emu_kmask(e, in, n);
        return EMU_EX_NEXT;
    }
    return emu_vwr(e, in, &in->op[0], &r, bytes, es, emu_kmask(e, in, n));
}

#define R(mn, kind, es) { ZYDIS_MNEMONIC_##mn, op_vint, aux_of(kind, es, 0) }
#define RS(mn, kind, es) { ZYDIS_MNEMONIC_##mn, op_vint, aux_of(kind, es, F_SHIFT) }
#define RA(mn, kind, es) { ZYDIS_MNEMONIC_##mn, op_vint, aux_of(kind, es, F_ACC) }
#define RF(mn, kind, es) { ZYDIS_MNEMONIC_##mn, op_vint, aux_of(kind, es, F_FULL) }

const EmuOpRow s_avx_int_rows[] = {
    // logic (VEX vpand ... act on whole vectors; the EVEX d / q / ps / pd forms mask per element)
    R(VPAND, SI_AND, 8), R(VPANDN, SI_ANDN, 8), R(VPOR, SI_OR, 8), R(VPXOR, SI_XOR, 8),
    R(VPANDD, SI_AND, 4), R(VPANDQ, SI_AND, 8), R(VPANDND, SI_ANDN, 4), R(VPANDNQ, SI_ANDN, 8),
    R(VPORD, SI_OR, 4), R(VPORQ, SI_OR, 8), R(VPXORD, SI_XOR, 4), R(VPXORQ, SI_XOR, 8),
    R(VANDPS, SI_AND, 4), R(VANDPD, SI_AND, 8), R(VANDNPS, SI_ANDN, 4), R(VANDNPD, SI_ANDN, 8),
    R(VORPS, SI_OR, 4), R(VORPD, SI_OR, 8), R(VXORPS, SI_XOR, 4), R(VXORPD, SI_XOR, 8),
    RA(VPTERNLOGD, N_TERNLOG, 4), RA(VPTERNLOGQ, N_TERNLOG, 8),
    // add / subtract
    R(VPADDB, SI_PADDB, 1), R(VPADDW, SI_PADDW, 2), R(VPADDD, SI_PADDD, 4), R(VPADDQ, SI_PADDQ, 8),
    R(VPSUBB, SI_PSUBB, 1), R(VPSUBW, SI_PSUBW, 2), R(VPSUBD, SI_PSUBD, 4), R(VPSUBQ, SI_PSUBQ, 8),
    R(VPADDSB, SI_PADDSB, 1), R(VPADDSW, SI_PADDSW, 2), R(VPADDUSB, SI_PADDUSB, 1), R(VPADDUSW, SI_PADDUSW, 2),
    R(VPSUBSB, SI_PSUBSB, 1), R(VPSUBSW, SI_PSUBSW, 2), R(VPSUBUSB, SI_PSUBUSB, 1), R(VPSUBUSW, SI_PSUBUSW, 2),
    R(VPAVGB, SI_PAVGB, 1), R(VPAVGW, SI_PAVGW, 2),
    // compares: VEX -> vector of all-ones elements, EVEX -> opmask
    R(VPCMPEQB, SI_PCMPEQB, 1), R(VPCMPEQW, SI_PCMPEQW, 2), R(VPCMPEQD, SI_PCMPEQD, 4), R(VPCMPEQQ, SI_PCMPEQQ, 8),
    R(VPCMPGTB, SI_PCMPGTB, 1), R(VPCMPGTW, SI_PCMPGTW, 2), R(VPCMPGTD, SI_PCMPGTD, 4), R(VPCMPGTQ, SI_PCMPGTQ, 8),
    R(VPCMPB, N_CMP, 1), R(VPCMPW, N_CMP, 2), R(VPCMPD, N_CMP, 4), R(VPCMPQ, N_CMP, 8),
    R(VPCMPUB, N_CMPU, 1), R(VPCMPUW, N_CMPU, 2), R(VPCMPUD, N_CMPU, 4), R(VPCMPUQ, N_CMPU, 8),
    R(VPTESTMB, N_TESTM, 1), R(VPTESTMW, N_TESTM, 2), R(VPTESTMD, N_TESTM, 4), R(VPTESTMQ, N_TESTM, 8),
    R(VPTESTNMB, N_TESTNM, 1), R(VPTESTNMW, N_TESTNM, 2), R(VPTESTNMD, N_TESTNM, 4), R(VPTESTNMQ, N_TESTNM, 8),
    // multiply
    R(VPMULLW, SI_PMULLW, 2), R(VPMULHW, SI_PMULHW, 2), R(VPMULHUW, SI_PMULHUW, 2), R(VPMULHRSW, SI_PMULHRSW, 2),
    R(VPMULLD, SI_PMULLD, 4), R(VPMULLQ, N_MULLQ, 8), R(VPMULUDQ, SI_PMULUDQ, 8), R(VPMULDQ, SI_PMULDQ, 8),
    RF(VPMADDWD, SI_PMADDWD, 4), RF(VPMADDUBSW, SI_PMADDUBSW, 2),
    RA(VPMADD52LUQ, N_MADD52LO, 8), RA(VPMADD52HUQ, N_MADD52HI, 8),
    RA(VPDPBUSD, N_DPBUSD, 4), RA(VPDPBUSDS, N_DPBUSDS, 4), RA(VPDPWSSD, N_DPWSSD, 4), RA(VPDPWSSDS, N_DPWSSDS, 4),
    // sums of absolute differences, horizontal
    R(VPSADBW, SI_PSADBW, 8), R(VMPSADBW, SI_MPSADBW, 2), RF(VDBPSADBW, N_DBPSADBW, 2),
    R(VPHADDW, SI_PHADDW, 2), R(VPHADDD, SI_PHADDD, 4), R(VPHADDSW, SI_PHADDSW, 2),
    R(VPHSUBW, SI_PHSUBW, 2), R(VPHSUBD, SI_PHSUBD, 4), R(VPHSUBSW, SI_PHSUBSW, 2),
    R(VPHMINPOSUW, SI_PHMINPOSUW, 2),
    // min / max, abs / sign
    R(VPMINUB, SI_PMINUB, 1), R(VPMAXUB, SI_PMAXUB, 1), R(VPMINSB, SI_PMINSB, 1), R(VPMAXSB, SI_PMAXSB, 1),
    R(VPMINUW, SI_PMINUW, 2), R(VPMAXUW, SI_PMAXUW, 2), R(VPMINSW, SI_PMINSW, 2), R(VPMAXSW, SI_PMAXSW, 2),
    R(VPMINUD, SI_PMINUD, 4), R(VPMAXUD, SI_PMAXUD, 4), R(VPMINSD, SI_PMINSD, 4), R(VPMAXSD, SI_PMAXSD, 4),
    R(VPMINUQ, N_MINUQ, 8), R(VPMAXUQ, N_MAXUQ, 8), R(VPMINSQ, N_MINSQ, 8), R(VPMAXSQ, N_MAXSQ, 8),
    R(VPABSB, SI_PABSB, 1), R(VPABSW, SI_PABSW, 2), R(VPABSD, SI_PABSD, 4), R(VPABSQ, N_ABSQ, 8),
    R(VPSIGNB, SI_PSIGNB, 1), R(VPSIGNW, SI_PSIGNW, 2), R(VPSIGND, SI_PSIGND, 4),
    // shifts by xmm count / imm8, per element, rotates, concatenated shifts
    RS(VPSLLW, SI_PSLLW, 2), RS(VPSLLD, SI_PSLLD, 4), RS(VPSLLQ, SI_PSLLQ, 8),
    RS(VPSRLW, SI_PSRLW, 2), RS(VPSRLD, SI_PSRLD, 4), RS(VPSRLQ, SI_PSRLQ, 8),
    RS(VPSRAW, SI_PSRAW, 2), RS(VPSRAD, SI_PSRAD, 4), RS(VPSRAQ, N_SRAQ, 8),
    RS(VPSLLDQ, SI_PSLLDQ, 1), RS(VPSRLDQ, SI_PSRLDQ, 1),
    R(VPSLLVW, N_SLLV, 2), R(VPSLLVD, N_SLLV, 4), R(VPSLLVQ, N_SLLV, 8),
    R(VPSRLVW, N_SRLV, 2), R(VPSRLVD, N_SRLV, 4), R(VPSRLVQ, N_SRLV, 8),
    R(VPSRAVW, N_SRAV, 2), R(VPSRAVD, N_SRAV, 4), R(VPSRAVQ, N_SRAV, 8),
    RS(VPROLD, N_ROL, 4), RS(VPROLQ, N_ROL, 8), RS(VPRORD, N_ROR, 4), RS(VPRORQ, N_ROR, 8),
    R(VPROLVD, N_ROLV, 4), R(VPROLVQ, N_ROLV, 8), R(VPRORVD, N_RORV, 4), R(VPRORVQ, N_RORV, 8),
    R(VPSHLDW, N_SHLD, 2), R(VPSHLDD, N_SHLD, 4), R(VPSHLDQ, N_SHLD, 8),
    R(VPSHRDW, N_SHRD, 2), R(VPSHRDD, N_SHRD, 4), R(VPSHRDQ, N_SHRD, 8),
    RA(VPSHLDVW, N_SHLDV, 2), RA(VPSHLDVD, N_SHLDV, 4), RA(VPSHLDVQ, N_SHLDV, 8),
    RA(VPSHRDVW, N_SHRDV, 2), RA(VPSHRDVD, N_SHRDV, 4), RA(VPSHRDVQ, N_SHRDV, 8),
    // bit counts, conflicts, bit / byte selection
    R(VPLZCNTD, N_LZCNT, 4), R(VPLZCNTQ, N_LZCNT, 8), RF(VPCONFLICTD, N_CONFLICT, 4), RF(VPCONFLICTQ, N_CONFLICT, 8),
    R(VPOPCNTB, N_POPCNT, 1), R(VPOPCNTW, N_POPCNT, 2), R(VPOPCNTD, N_POPCNT, 4), R(VPOPCNTQ, N_POPCNT, 8),
    RF(VPMULTISHIFTQB, N_MULTISHIFT, 1), R(VPSHUFBITQMB, N_SHUFBITQMB, 1),
};

}  // namespace

EMU_OPS_REGISTER(s_avx_int_rows);
