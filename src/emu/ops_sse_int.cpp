// SSE packed integer, logical, shuffle / unpack / blend, insert / extract, sign / zero extension (SSE2 .. SSE4.2 on
// xmm registers; DESIGN.md §6.18). Bit-exact software: no MXCSR involvement.
#include "emu/ops_sse.h"
#include "emu/ops_sse_int.h"

namespace {

inline i32 clamp(i32 v, i32 lo, i32 hi) { return v < lo ? lo : v > hi ? hi : v; }
inline u8 sat_i8(i32 v) { return (u8)(i8)clamp(v, -128, 127); }
inline u8 sat_u8(i32 v) { return (u8)clamp(v, 0, 255); }
inline u16 sat_i16(i32 v) { return (u16)(i16)clamp(v, -32768, 32767); }
inline u16 sat_u16(i32 v) { return (u16)clamp(v, 0, 65535); }
inline i32 iabs(i32 v) { return v < 0 ? -v : v; }

// Carry-less 64 x 64 -> 128 multiplication (pclmulqdq).
void clmul(u64 x, u64 y, u64* lo, u64* hi) {
    u64 l = 0, h = 0;
    for (u32 i = 0; i < 64; ++i)
        if ((y >> i) & 1) {
            l ^= x << i;
            if (i) h ^= x >> (64 - i);
        }
    *lo = l;
    *hi = h;
}

#define LANES(n, stmt) for (u32 i = 0; i < (n); ++i) { stmt; }

}  // namespace

void emu_sse_int_lane(u32 kind, const EmuXmm& a, const EmuXmm& b, u32 imm, const EmuXmm& x0, bool src_mem, EmuXmm& r) {
    switch (kind) {
        case SI_AND: LANES(2, r.q[i] = a.q[i] & b.q[i]); break;
        case SI_ANDN: LANES(2, r.q[i] = ~a.q[i] & b.q[i]); break;
        case SI_OR: LANES(2, r.q[i] = a.q[i] | b.q[i]); break;
        case SI_XOR: LANES(2, r.q[i] = a.q[i] ^ b.q[i]); break;

        case SI_PADDB: LANES(16, r.b[i] = (u8)(a.b[i] + b.b[i])); break;
        case SI_PADDW: LANES(8, r.w[i] = (u16)(a.w[i] + b.w[i])); break;
        case SI_PADDD: LANES(4, r.d[i] = a.d[i] + b.d[i]); break;
        case SI_PADDQ: LANES(2, r.q[i] = a.q[i] + b.q[i]); break;
        case SI_PSUBB: LANES(16, r.b[i] = (u8)(a.b[i] - b.b[i])); break;
        case SI_PSUBW: LANES(8, r.w[i] = (u16)(a.w[i] - b.w[i])); break;
        case SI_PSUBD: LANES(4, r.d[i] = a.d[i] - b.d[i]); break;
        case SI_PSUBQ: LANES(2, r.q[i] = a.q[i] - b.q[i]); break;
        case SI_PADDSB: LANES(16, r.b[i] = sat_i8(a.sb[i] + b.sb[i])); break;
        case SI_PADDSW: LANES(8, r.w[i] = sat_i16(a.sw[i] + b.sw[i])); break;
        case SI_PADDUSB: LANES(16, r.b[i] = sat_u8(a.b[i] + b.b[i])); break;
        case SI_PADDUSW: LANES(8, r.w[i] = sat_u16(a.w[i] + b.w[i])); break;
        case SI_PSUBSB: LANES(16, r.b[i] = sat_i8(a.sb[i] - b.sb[i])); break;
        case SI_PSUBSW: LANES(8, r.w[i] = sat_i16(a.sw[i] - b.sw[i])); break;
        case SI_PSUBUSB: LANES(16, r.b[i] = sat_u8(a.b[i] - b.b[i])); break;
        case SI_PSUBUSW: LANES(8, r.w[i] = sat_u16(a.w[i] - b.w[i])); break;

        case SI_PCMPEQB: LANES(16, r.b[i] = a.b[i] == b.b[i] ? 0xFF : 0); break;
        case SI_PCMPEQW: LANES(8, r.w[i] = a.w[i] == b.w[i] ? 0xFFFF : 0); break;
        case SI_PCMPEQD: LANES(4, r.d[i] = a.d[i] == b.d[i] ? ~0u : 0); break;
        case SI_PCMPEQQ: LANES(2, r.q[i] = a.q[i] == b.q[i] ? ~0ull : 0); break;
        case SI_PCMPGTB: LANES(16, r.b[i] = a.sb[i] > b.sb[i] ? 0xFF : 0); break;
        case SI_PCMPGTW: LANES(8, r.w[i] = a.sw[i] > b.sw[i] ? 0xFFFF : 0); break;
        case SI_PCMPGTD: LANES(4, r.d[i] = a.sd[i] > b.sd[i] ? ~0u : 0); break;
        case SI_PCMPGTQ: LANES(2, r.q[i] = a.sq[i] > b.sq[i] ? ~0ull : 0); break;

        case SI_PMULLW: LANES(8, r.w[i] = (u16)(a.sw[i] * b.sw[i])); break;
        case SI_PMULHW: LANES(8, r.w[i] = (u16)((a.sw[i] * b.sw[i]) >> 16)); break;
        case SI_PMULHUW: LANES(8, r.w[i] = (u16)(((u32)a.w[i] * b.w[i]) >> 16)); break;
        case SI_PMULUDQ: LANES(2, r.q[i] = (u64)a.d[i * 2] * b.d[i * 2]); break;
        case SI_PMULLD: LANES(4, r.d[i] = a.d[i] * b.d[i]); break;
        case SI_PMULDQ: LANES(2, r.sq[i] = (i64)a.sd[i * 2] * b.sd[i * 2]); break;
        case SI_PMADDWD:
            LANES(4, r.d[i] = (u32)((i64)a.sw[2 * i] * b.sw[2 * i] + (i64)a.sw[2 * i + 1] * b.sw[2 * i + 1]));
            break;
        case SI_PMADDUBSW:       // destination bytes unsigned, source bytes signed
            LANES(8, r.w[i] = sat_i16(a.b[2 * i] * b.sb[2 * i] + a.b[2 * i + 1] * b.sb[2 * i + 1]));
            break;
        case SI_PMULHRSW: LANES(8, r.w[i] = (u16)((((a.sw[i] * b.sw[i]) >> 14) + 1) >> 1)); break;

        case SI_PSADBW:
            for (u32 h = 0; h < 2; ++h) {
                u32 s = 0;
                for (u32 k = 0; k < 8; ++k) s += (u32)iabs((i32)a.b[h * 8 + k] - (i32)b.b[h * 8 + k]);
                r.q[h] = s;
            }
            break;
        case SI_PAVGB: LANES(16, r.b[i] = (u8)((a.b[i] + b.b[i] + 1) >> 1)); break;
        case SI_PAVGW: LANES(8, r.w[i] = (u16)((a.w[i] + b.w[i] + 1) >> 1)); break;

        case SI_PMINUB: LANES(16, r.b[i] = a.b[i] < b.b[i] ? a.b[i] : b.b[i]); break;
        case SI_PMAXUB: LANES(16, r.b[i] = a.b[i] > b.b[i] ? a.b[i] : b.b[i]); break;
        case SI_PMINSW: LANES(8, r.sw[i] = a.sw[i] < b.sw[i] ? a.sw[i] : b.sw[i]); break;
        case SI_PMAXSW: LANES(8, r.sw[i] = a.sw[i] > b.sw[i] ? a.sw[i] : b.sw[i]); break;
        case SI_PMINSB: LANES(16, r.sb[i] = a.sb[i] < b.sb[i] ? a.sb[i] : b.sb[i]); break;
        case SI_PMAXSB: LANES(16, r.sb[i] = a.sb[i] > b.sb[i] ? a.sb[i] : b.sb[i]); break;
        case SI_PMINUW: LANES(8, r.w[i] = a.w[i] < b.w[i] ? a.w[i] : b.w[i]); break;
        case SI_PMAXUW: LANES(8, r.w[i] = a.w[i] > b.w[i] ? a.w[i] : b.w[i]); break;
        case SI_PMINSD: LANES(4, r.sd[i] = a.sd[i] < b.sd[i] ? a.sd[i] : b.sd[i]); break;
        case SI_PMAXSD: LANES(4, r.sd[i] = a.sd[i] > b.sd[i] ? a.sd[i] : b.sd[i]); break;
        case SI_PMINUD: LANES(4, r.d[i] = a.d[i] < b.d[i] ? a.d[i] : b.d[i]); break;
        case SI_PMAXUD: LANES(4, r.d[i] = a.d[i] > b.d[i] ? a.d[i] : b.d[i]); break;

        case SI_PABSB: LANES(16, r.b[i] = (u8)iabs(b.sb[i])); break;
        case SI_PABSW: LANES(8, r.w[i] = (u16)iabs(b.sw[i])); break;
        case SI_PABSD: LANES(4, r.d[i] = b.sd[i] < 0 ? 0u - b.d[i] : b.d[i]); break;
        case SI_PSIGNB: LANES(16, r.b[i] = b.sb[i] < 0 ? (u8)(0 - a.b[i]) : b.sb[i] ? a.b[i] : 0); break;
        case SI_PSIGNW: LANES(8, r.w[i] = b.sw[i] < 0 ? (u16)(0 - a.w[i]) : b.sw[i] ? a.w[i] : 0); break;
        case SI_PSIGND: LANES(4, r.d[i] = b.sd[i] < 0 ? 0u - a.d[i] : b.sd[i] ? a.d[i] : 0); break;

        case SI_PHADDW: LANES(4, { r.w[i] = (u16)(a.w[2 * i] + a.w[2 * i + 1]); r.w[4 + i] = (u16)(b.w[2 * i] + b.w[2 * i + 1]); }); break;
        case SI_PHADDD: LANES(2, { r.d[i] = a.d[2 * i] + a.d[2 * i + 1]; r.d[2 + i] = b.d[2 * i] + b.d[2 * i + 1]; }); break;
        case SI_PHADDSW:
            LANES(4, { r.w[i] = sat_i16(a.sw[2 * i] + a.sw[2 * i + 1]); r.w[4 + i] = sat_i16(b.sw[2 * i] + b.sw[2 * i + 1]); });
            break;
        case SI_PHSUBW: LANES(4, { r.w[i] = (u16)(a.w[2 * i] - a.w[2 * i + 1]); r.w[4 + i] = (u16)(b.w[2 * i] - b.w[2 * i + 1]); }); break;
        case SI_PHSUBD: LANES(2, { r.d[i] = a.d[2 * i] - a.d[2 * i + 1]; r.d[2 + i] = b.d[2 * i] - b.d[2 * i + 1]; }); break;
        case SI_PHSUBSW:
            LANES(4, { r.w[i] = sat_i16(a.sw[2 * i] - a.sw[2 * i + 1]); r.w[4 + i] = sat_i16(b.sw[2 * i] - b.sw[2 * i + 1]); });
            break;

        // shifts: the count is the source's low quadword (xmm / m128) or the imm8 (placed in b.q[0] by the caller)
        case SI_PSLLW: LANES(8, r.w[i] = b.q[0] > 15 ? 0 : (u16)(a.w[i] << b.q[0])); break;
        case SI_PSLLD: LANES(4, r.d[i] = b.q[0] > 31 ? 0 : a.d[i] << b.q[0]); break;
        case SI_PSLLQ: LANES(2, r.q[i] = b.q[0] > 63 ? 0 : a.q[i] << b.q[0]); break;
        case SI_PSRLW: LANES(8, r.w[i] = b.q[0] > 15 ? 0 : (u16)(a.w[i] >> b.q[0])); break;
        case SI_PSRLD: LANES(4, r.d[i] = b.q[0] > 31 ? 0 : a.d[i] >> b.q[0]); break;
        case SI_PSRLQ: LANES(2, r.q[i] = b.q[0] > 63 ? 0 : a.q[i] >> b.q[0]); break;
        case SI_PSRAW: LANES(8, r.sw[i] = (i16)(a.sw[i] >> (b.q[0] > 15 ? 15 : b.q[0]))); break;
        case SI_PSRAD: LANES(4, r.sd[i] = a.sd[i] >> (b.q[0] > 31 ? 31 : b.q[0])); break;
        case SI_PSLLDQ: LANES(16, r.b[i] = (b.q[0] <= i) ? a.b[i - b.q[0]] : 0); break;
        case SI_PSRLDQ: LANES(16, r.b[i] = (b.q[0] < 16 && i + b.q[0] < 16) ? a.b[i + b.q[0]] : 0); break;

        case SI_PACKSSWB: LANES(8, { r.b[i] = sat_i8(a.sw[i]); r.b[8 + i] = sat_i8(b.sw[i]); }); break;
        case SI_PACKSSDW: LANES(4, { r.w[i] = sat_i16(a.sd[i]); r.w[4 + i] = sat_i16(b.sd[i]); }); break;
        case SI_PACKUSWB: LANES(8, { r.b[i] = sat_u8(a.sw[i]); r.b[8 + i] = sat_u8(b.sw[i]); }); break;
        case SI_PACKUSDW:
            LANES(4, {
                r.w[i] = (u16)(a.sd[i] < 0 ? 0 : a.sd[i] > 65535 ? 65535 : a.sd[i]);
                r.w[4 + i] = (u16)(b.sd[i] < 0 ? 0 : b.sd[i] > 65535 ? 65535 : b.sd[i]);
            });
            break;

        case SI_UNPCKLBW: LANES(8, { r.b[2 * i] = a.b[i]; r.b[2 * i + 1] = b.b[i]; }); break;
        case SI_UNPCKLWD: LANES(4, { r.w[2 * i] = a.w[i]; r.w[2 * i + 1] = b.w[i]; }); break;
        case SI_UNPCKLDQ: LANES(2, { r.d[2 * i] = a.d[i]; r.d[2 * i + 1] = b.d[i]; }); break;
        case SI_UNPCKLQDQ: r.q[0] = a.q[0]; r.q[1] = b.q[0]; break;
        case SI_UNPCKHBW: LANES(8, { r.b[2 * i] = a.b[8 + i]; r.b[2 * i + 1] = b.b[8 + i]; }); break;
        case SI_UNPCKHWD: LANES(4, { r.w[2 * i] = a.w[4 + i]; r.w[2 * i + 1] = b.w[4 + i]; }); break;
        case SI_UNPCKHDQ: LANES(2, { r.d[2 * i] = a.d[2 + i]; r.d[2 * i + 1] = b.d[2 + i]; }); break;
        case SI_UNPCKHQDQ: r.q[0] = a.q[1]; r.q[1] = b.q[1]; break;

        case SI_PSHUFD: LANES(4, r.d[i] = b.d[(imm >> (2 * i)) & 3]); break;
        case SI_PSHUFHW: r.q[0] = b.q[0]; LANES(4, r.w[4 + i] = b.w[4 + ((imm >> (2 * i)) & 3)]); break;
        case SI_PSHUFLW: r.q[1] = b.q[1]; LANES(4, r.w[i] = b.w[(imm >> (2 * i)) & 3]); break;
        case SI_PSHUFB: LANES(16, r.b[i] = (b.b[i] & 0x80) ? 0 : a.b[b.b[i] & 15]); break;
        case SI_PALIGNR: {
            u8 t[32];
            memcpy(t, b.b, 16);
            memcpy(t + 16, a.b, 16);
            LANES(16, r.b[i] = i + imm < 32 ? t[i + imm] : 0);
            break;
        }
        case SI_SHUFPS:
            r.d[0] = a.d[imm & 3];
            r.d[1] = a.d[(imm >> 2) & 3];
            r.d[2] = b.d[(imm >> 4) & 3];
            r.d[3] = b.d[(imm >> 6) & 3];
            break;
        case SI_SHUFPD: r.q[0] = a.q[imm & 1]; r.q[1] = b.q[(imm >> 1) & 1]; break;

        case SI_BLENDPS: LANES(4, r.d[i] = ((imm >> i) & 1) ? b.d[i] : a.d[i]); break;
        case SI_BLENDPD: LANES(2, r.q[i] = ((imm >> i) & 1) ? b.q[i] : a.q[i]); break;
        case SI_PBLENDW: LANES(8, r.w[i] = ((imm >> i) & 1) ? b.w[i] : a.w[i]); break;
        case SI_BLENDVPS: LANES(4, r.d[i] = (x0.d[i] >> 31) ? b.d[i] : a.d[i]); break;
        case SI_BLENDVPD: LANES(2, r.q[i] = (x0.q[i] >> 63) ? b.q[i] : a.q[i]); break;
        case SI_PBLENDVB: LANES(16, r.b[i] = (x0.b[i] & 0x80) ? b.b[i] : a.b[i]); break;

        case SI_PMOVSXBW: LANES(8, r.sw[i] = b.sb[i]); break;
        case SI_PMOVSXBD: LANES(4, r.sd[i] = b.sb[i]); break;
        case SI_PMOVSXBQ: LANES(2, r.sq[i] = b.sb[i]); break;
        case SI_PMOVSXWD: LANES(4, r.sd[i] = b.sw[i]); break;
        case SI_PMOVSXWQ: LANES(2, r.sq[i] = b.sw[i]); break;
        case SI_PMOVSXDQ: LANES(2, r.sq[i] = b.sd[i]); break;
        case SI_PMOVZXBW: LANES(8, r.w[i] = b.b[i]); break;
        case SI_PMOVZXBD: LANES(4, r.d[i] = b.b[i]); break;
        case SI_PMOVZXBQ: LANES(2, r.q[i] = b.b[i]); break;
        case SI_PMOVZXWD: LANES(4, r.d[i] = b.w[i]); break;
        case SI_PMOVZXWQ: LANES(2, r.q[i] = b.w[i]); break;
        case SI_PMOVZXDQ: LANES(2, r.q[i] = b.d[i]); break;

        case SI_PHMINPOSUW: {
            u32 m = 0;
            for (u32 i = 1; i < 8; ++i)
                if (b.w[i] < b.w[m]) m = i;
            r.q[0] = r.q[1] = 0;
            r.w[0] = b.w[m];
            r.w[1] = (u16)m;
            break;
        }
        case SI_MPSADBW: {
            const u32 so = (imm & 3) * 4, d0 = ((imm >> 2) & 1) * 4;
            LANES(8, {
                u32 s = 0;
                for (u32 k = 0; k < 4; ++k) s += (u32)iabs((i32)a.b[d0 + i + k] - (i32)b.b[so + k]);
                r.w[i] = (u16)s;
            });
            break;
        }
        case SI_PCLMULQDQ: clmul(a.q[imm & 1], b.q[(imm >> 4) & 1], &r.q[0], &r.q[1]); break;
        case SI_INSERTPS: {
            r = a;
            r.d[(imm >> 4) & 3] = src_mem ? b.d[0] : b.d[(imm >> 6) & 3];
            LANES(4, if ((imm >> i) & 1) r.d[i] = 0);
            break;
        }
        default: r = a; break;
    }
}

namespace {

// dst (xmm) = f(dst, src [, imm]); shifts by imm8 take the count from the immediate.
u32 op_vec(Emu* e, const EmuInsn* in) {
    EmuXmm* d = emu_xmm(e, &in->op[0]);
    EmuXmm b, r;
    const EmuOp* s = &in->op[1];
    if (s->kind == EMU_OPK_IMM) {
        b.q[0] = (u8)s->val;
        b.q[1] = 0;
    } else {
        SSE_RD(s, b);
    }
    const EmuXmm x0 = e->cpu.xmm[0];
    emu_sse_int_lane(in->aux, *d, b, emu_sse_imm(in), x0, s->kind == EMU_OPK_MEM, r);
    *d = r;
    return EMU_EX_NEXT;
}

// ptest: ZF = (dst & src) == 0, CF = (~dst & src) == 0, AF OF PF SF cleared.
u32 op_ptest(Emu* e, const EmuInsn* in) {
    const EmuXmm* a = emu_xmm(e, &in->op[0]);
    EmuXmm b;
    SSE_RD(&in->op[1], b);
    u64 f = 0;
    if (!((a->q[0] & b.q[0]) | (a->q[1] & b.q[1]))) f |= EMU_ZF;
    if (!((~a->q[0] & b.q[0]) | (~a->q[1] & b.q[1]))) f |= EMU_CF;
    emu_flags_put(&e->cpu, EMU_STATUS_FLAGS, f);
    return EMU_EX_NEXT;
}

// pinsrb / pinsrw / pinsrd / pinsrq (aux = element bytes): xmm[imm] = low bytes of a GPR / memory.
u32 op_pinsr(Emu* e, const EmuInsn* in) {
    const u32 n = in->aux;
    u64 v;
    EMU_RD(&in->op[1], v);
    const u32 i = emu_sse_imm(in) & (16 / n - 1);
    memcpy(emu_xmm(e, &in->op[0])->b + i * n, &v, n);
    return EMU_EX_NEXT;
}

// pextrb / pextrw / pextrd / pextrq / extractps (aux = element bytes): a GPR destination is zero-extended to 64 bits.
u32 op_pextr(Emu* e, const EmuInsn* in) {
    const u32 n = in->aux;
    const u32 i = emu_sse_imm(in) & (16 / n - 1);
    u64 v = 0;
    memcpy(&v, emu_xmm(e, &in->op[1])->b + i * n, n);
    const EmuOp* d = &in->op[0];
    if (d->kind == EMU_OPK_GPR) {
        e->cpu.gpr[d->reg] = v;
        return EMU_EX_NEXT;
    }
    EMU_WR(d, v);
    return EMU_EX_NEXT;
}

#define VROW(mn, kind) { ZYDIS_MNEMONIC_##mn, op_vec, SI_##kind }

const EmuOpRow s_sse_int_rows[] = {
    VROW(PAND, AND), VROW(PANDN, ANDN), VROW(POR, OR), VROW(PXOR, XOR),
    VROW(ANDPS, AND), VROW(ANDNPS, ANDN), VROW(ORPS, OR), VROW(XORPS, XOR),
    VROW(ANDPD, AND), VROW(ANDNPD, ANDN), VROW(ORPD, OR), VROW(XORPD, XOR),
    VROW(PADDB, PADDB), VROW(PADDW, PADDW), VROW(PADDD, PADDD), VROW(PADDQ, PADDQ),
    VROW(PSUBB, PSUBB), VROW(PSUBW, PSUBW), VROW(PSUBD, PSUBD), VROW(PSUBQ, PSUBQ),
    VROW(PADDSB, PADDSB), VROW(PADDSW, PADDSW), VROW(PADDUSB, PADDUSB), VROW(PADDUSW, PADDUSW),
    VROW(PSUBSB, PSUBSB), VROW(PSUBSW, PSUBSW), VROW(PSUBUSB, PSUBUSB), VROW(PSUBUSW, PSUBUSW),
    VROW(PCMPEQB, PCMPEQB), VROW(PCMPEQW, PCMPEQW), VROW(PCMPEQD, PCMPEQD), VROW(PCMPEQQ, PCMPEQQ),
    VROW(PCMPGTB, PCMPGTB), VROW(PCMPGTW, PCMPGTW), VROW(PCMPGTD, PCMPGTD), VROW(PCMPGTQ, PCMPGTQ),
    VROW(PMULLW, PMULLW), VROW(PMULHW, PMULHW), VROW(PMULHUW, PMULHUW), VROW(PMULUDQ, PMULUDQ),
    VROW(PMULLD, PMULLD), VROW(PMULDQ, PMULDQ), VROW(PMADDWD, PMADDWD), VROW(PMADDUBSW, PMADDUBSW),
    VROW(PMULHRSW, PMULHRSW),
    VROW(PSADBW, PSADBW), VROW(PAVGB, PAVGB), VROW(PAVGW, PAVGW),
    VROW(PMINUB, PMINUB), VROW(PMAXUB, PMAXUB), VROW(PMINSW, PMINSW), VROW(PMAXSW, PMAXSW),
    VROW(PMINSB, PMINSB), VROW(PMAXSB, PMAXSB), VROW(PMINUW, PMINUW), VROW(PMAXUW, PMAXUW),
    VROW(PMINSD, PMINSD), VROW(PMAXSD, PMAXSD), VROW(PMINUD, PMINUD), VROW(PMAXUD, PMAXUD),
    VROW(PABSB, PABSB), VROW(PABSW, PABSW), VROW(PABSD, PABSD),
    VROW(PSIGNB, PSIGNB), VROW(PSIGNW, PSIGNW), VROW(PSIGND, PSIGND),
    VROW(PHADDW, PHADDW), VROW(PHADDD, PHADDD), VROW(PHADDSW, PHADDSW),
    VROW(PHSUBW, PHSUBW), VROW(PHSUBD, PHSUBD), VROW(PHSUBSW, PHSUBSW),
    VROW(PSLLW, PSLLW), VROW(PSLLD, PSLLD), VROW(PSLLQ, PSLLQ), VROW(PSRLW, PSRLW), VROW(PSRLD, PSRLD),
    VROW(PSRLQ, PSRLQ), VROW(PSRAW, PSRAW), VROW(PSRAD, PSRAD), VROW(PSLLDQ, PSLLDQ), VROW(PSRLDQ, PSRLDQ),
    VROW(PACKSSWB, PACKSSWB), VROW(PACKSSDW, PACKSSDW), VROW(PACKUSWB, PACKUSWB), VROW(PACKUSDW, PACKUSDW),
    VROW(PUNPCKLBW, UNPCKLBW), VROW(PUNPCKLWD, UNPCKLWD), VROW(PUNPCKLDQ, UNPCKLDQ), VROW(PUNPCKLQDQ, UNPCKLQDQ),
    VROW(PUNPCKHBW, UNPCKHBW), VROW(PUNPCKHWD, UNPCKHWD), VROW(PUNPCKHDQ, UNPCKHDQ), VROW(PUNPCKHQDQ, UNPCKHQDQ),
    VROW(UNPCKLPS, UNPCKLDQ), VROW(UNPCKHPS, UNPCKHDQ), VROW(UNPCKLPD, UNPCKLQDQ), VROW(UNPCKHPD, UNPCKHQDQ),
    VROW(PSHUFD, PSHUFD), VROW(PSHUFHW, PSHUFHW), VROW(PSHUFLW, PSHUFLW), VROW(PSHUFB, PSHUFB),
    VROW(PALIGNR, PALIGNR), VROW(SHUFPS, SHUFPS), VROW(SHUFPD, SHUFPD),
    VROW(BLENDPS, BLENDPS), VROW(BLENDPD, BLENDPD), VROW(PBLENDW, PBLENDW),
    VROW(BLENDVPS, BLENDVPS), VROW(BLENDVPD, BLENDVPD), VROW(PBLENDVB, PBLENDVB),
    VROW(PMOVSXBW, PMOVSXBW), VROW(PMOVSXBD, PMOVSXBD), VROW(PMOVSXBQ, PMOVSXBQ),
    VROW(PMOVSXWD, PMOVSXWD), VROW(PMOVSXWQ, PMOVSXWQ), VROW(PMOVSXDQ, PMOVSXDQ),
    VROW(PMOVZXBW, PMOVZXBW), VROW(PMOVZXBD, PMOVZXBD), VROW(PMOVZXBQ, PMOVZXBQ),
    VROW(PMOVZXWD, PMOVZXWD), VROW(PMOVZXWQ, PMOVZXWQ), VROW(PMOVZXDQ, PMOVZXDQ),
    VROW(PHMINPOSUW, PHMINPOSUW), VROW(MPSADBW, MPSADBW), VROW(PCLMULQDQ, PCLMULQDQ), VROW(INSERTPS, INSERTPS),
    { ZYDIS_MNEMONIC_PTEST, op_ptest },
    { ZYDIS_MNEMONIC_PINSRB, op_pinsr, 1 },
    { ZYDIS_MNEMONIC_PINSRW, op_pinsr, 2 },
    { ZYDIS_MNEMONIC_PINSRD, op_pinsr, 4 },
    { ZYDIS_MNEMONIC_PINSRQ, op_pinsr, 8 },
    { ZYDIS_MNEMONIC_PEXTRB, op_pextr, 1 },
    { ZYDIS_MNEMONIC_PEXTRW, op_pextr, 2 },
    { ZYDIS_MNEMONIC_PEXTRD, op_pextr, 4 },
    { ZYDIS_MNEMONIC_PEXTRQ, op_pextr, 8 },
    { ZYDIS_MNEMONIC_EXTRACTPS, op_pextr, 4 },
};

}  // namespace

EMU_OPS_REGISTER(s_sse_int_rows);
