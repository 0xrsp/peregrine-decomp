// MMX: every integer / move form with an mm0-7 operand (DESIGN.md §6.18): MMX proper, the SSE / SSE2 integer
// extensions on mm registers (pavgb ... pshufw, maskmovq, movntq, paddq / psubq / pmuludq, movq2dq / movdq2q) and the
// SSSE3 mm forms. Conversions with mm operands (cvtpi2ps ...): ops_mmx_cvt.cpp.
//
// The rows share their mnemonics with the legacy SSE xmm forms (ops_sse_*.cpp): they carry the emu_has_mmx predicate,
// so they are tried first and only take the mm forms. mm i is the mantissa of physical x87 register R_i (emu_ops.h).
// Every instruction here, like hardware: raises #MF first when an unmasked x87 exception is pending, reads its inputs,
// writes memory, then enters MMX state (TOP = 0, every tag valid: emu_mmx_enter) and writes the mm destination (the
// exponent / sign bytes become 0xFFFF). A fault therefore leaves the x87 state unchanged.
#include "emu/ops_mmx.h"

namespace {

union Mq {
    u8 b[8];
    u16 w[4];
    u32 d[2];
    u64 q;
    i8 sb[8];
    i16 sw[4];
    i32 sd[2];
};

// Operation kinds of op_mmx (aux): r = f(a = destination, b = source, imm).
enum : u32 {
    M_AND, M_ANDN, M_OR, M_XOR,
    M_PADDB, M_PADDW, M_PADDD, M_PADDQ, M_PSUBB, M_PSUBW, M_PSUBD, M_PSUBQ,
    M_PADDSB, M_PADDSW, M_PADDUSB, M_PADDUSW, M_PSUBSB, M_PSUBSW, M_PSUBUSB, M_PSUBUSW,
    M_PCMPEQB, M_PCMPEQW, M_PCMPEQD, M_PCMPGTB, M_PCMPGTW, M_PCMPGTD,
    M_PMULLW, M_PMULHW, M_PMULHUW, M_PMULUDQ, M_PMADDWD, M_PMADDUBSW, M_PMULHRSW,
    M_PSADBW, M_PAVGB, M_PAVGW, M_PMINUB, M_PMAXUB, M_PMINSW, M_PMAXSW,
    M_PABSB, M_PABSW, M_PABSD, M_PSIGNB, M_PSIGNW, M_PSIGND,
    M_PHADDW, M_PHADDD, M_PHADDSW, M_PHSUBW, M_PHSUBD, M_PHSUBSW,
    M_PSLLW, M_PSLLD, M_PSLLQ, M_PSRLW, M_PSRLD, M_PSRLQ, M_PSRAW, M_PSRAD,
    M_PACKSSWB, M_PACKSSDW, M_PACKUSWB,
    M_UNPCKLBW, M_UNPCKLWD, M_UNPCKLDQ, M_UNPCKHBW, M_UNPCKHWD, M_UNPCKHDQ,
    M_PSHUFW, M_PSHUFB, M_PALIGNR,
};

inline i32 clamp(i32 v, i32 lo, i32 hi) { return v < lo ? lo : v > hi ? hi : v; }
inline u8 sat_i8(i32 v) { return (u8)(i8)clamp(v, -128, 127); }
inline u8 sat_u8(i32 v) { return (u8)clamp(v, 0, 255); }
inline u16 sat_i16(i32 v) { return (u16)(i16)clamp(v, -32768, 32767); }
inline u16 sat_u16(i32 v) { return (u16)clamp(v, 0, 65535); }
inline i32 iabs(i32 v) { return v < 0 ? -v : v; }

#define LANES(n, stmt) for (u32 i = 0; i < (n); ++i) { stmt; }

Mq compute(u32 kind, Mq a, Mq b, u32 imm) {
    Mq r;
    r.q = 0;
    switch (kind) {
        case M_AND: r.q = a.q & b.q; break;
        case M_ANDN: r.q = ~a.q & b.q; break;
        case M_OR: r.q = a.q | b.q; break;
        case M_XOR: r.q = a.q ^ b.q; break;

        case M_PADDB: LANES(8, r.b[i] = (u8)(a.b[i] + b.b[i])); break;
        case M_PADDW: LANES(4, r.w[i] = (u16)(a.w[i] + b.w[i])); break;
        case M_PADDD: LANES(2, r.d[i] = a.d[i] + b.d[i]); break;
        case M_PADDQ: r.q = a.q + b.q; break;
        case M_PSUBB: LANES(8, r.b[i] = (u8)(a.b[i] - b.b[i])); break;
        case M_PSUBW: LANES(4, r.w[i] = (u16)(a.w[i] - b.w[i])); break;
        case M_PSUBD: LANES(2, r.d[i] = a.d[i] - b.d[i]); break;
        case M_PSUBQ: r.q = a.q - b.q; break;
        case M_PADDSB: LANES(8, r.b[i] = sat_i8(a.sb[i] + b.sb[i])); break;
        case M_PADDSW: LANES(4, r.w[i] = sat_i16(a.sw[i] + b.sw[i])); break;
        case M_PADDUSB: LANES(8, r.b[i] = sat_u8(a.b[i] + b.b[i])); break;
        case M_PADDUSW: LANES(4, r.w[i] = sat_u16(a.w[i] + b.w[i])); break;
        case M_PSUBSB: LANES(8, r.b[i] = sat_i8(a.sb[i] - b.sb[i])); break;
        case M_PSUBSW: LANES(4, r.w[i] = sat_i16(a.sw[i] - b.sw[i])); break;
        case M_PSUBUSB: LANES(8, r.b[i] = sat_u8(a.b[i] - b.b[i])); break;
        case M_PSUBUSW: LANES(4, r.w[i] = sat_u16(a.w[i] - b.w[i])); break;

        case M_PCMPEQB: LANES(8, r.b[i] = a.b[i] == b.b[i] ? 0xFF : 0); break;
        case M_PCMPEQW: LANES(4, r.w[i] = a.w[i] == b.w[i] ? 0xFFFF : 0); break;
        case M_PCMPEQD: LANES(2, r.d[i] = a.d[i] == b.d[i] ? ~0u : 0); break;
        case M_PCMPGTB: LANES(8, r.b[i] = a.sb[i] > b.sb[i] ? 0xFF : 0); break;
        case M_PCMPGTW: LANES(4, r.w[i] = a.sw[i] > b.sw[i] ? 0xFFFF : 0); break;
        case M_PCMPGTD: LANES(2, r.d[i] = a.sd[i] > b.sd[i] ? ~0u : 0); break;

        case M_PMULLW: LANES(4, r.w[i] = (u16)(a.sw[i] * b.sw[i])); break;
        case M_PMULHW: LANES(4, r.w[i] = (u16)((a.sw[i] * b.sw[i]) >> 16)); break;
        case M_PMULHUW: LANES(4, r.w[i] = (u16)(((u32)a.w[i] * b.w[i]) >> 16)); break;
        case M_PMULUDQ: r.q = (u64)a.d[0] * b.d[0]; break;
        case M_PMADDWD:
            LANES(2, r.d[i] = (u32)((i64)a.sw[2 * i] * b.sw[2 * i] + (i64)a.sw[2 * i + 1] * b.sw[2 * i + 1]));
            break;
        case M_PMADDUBSW:       // destination bytes unsigned, source bytes signed
            LANES(4, r.w[i] = sat_i16(a.b[2 * i] * b.sb[2 * i] + a.b[2 * i + 1] * b.sb[2 * i + 1]));
            break;
        case M_PMULHRSW: LANES(4, r.w[i] = (u16)((((a.sw[i] * b.sw[i]) >> 14) + 1) >> 1)); break;

        case M_PSADBW: {
            u32 s = 0;
            LANES(8, s += (u32)iabs((i32)a.b[i] - (i32)b.b[i]));
            r.q = s;
            break;
        }
        case M_PAVGB: LANES(8, r.b[i] = (u8)((a.b[i] + b.b[i] + 1) >> 1)); break;
        case M_PAVGW: LANES(4, r.w[i] = (u16)((a.w[i] + b.w[i] + 1) >> 1)); break;
        case M_PMINUB: LANES(8, r.b[i] = a.b[i] < b.b[i] ? a.b[i] : b.b[i]); break;
        case M_PMAXUB: LANES(8, r.b[i] = a.b[i] > b.b[i] ? a.b[i] : b.b[i]); break;
        case M_PMINSW: LANES(4, r.sw[i] = a.sw[i] < b.sw[i] ? a.sw[i] : b.sw[i]); break;
        case M_PMAXSW: LANES(4, r.sw[i] = a.sw[i] > b.sw[i] ? a.sw[i] : b.sw[i]); break;

        case M_PABSB: LANES(8, r.b[i] = (u8)iabs(b.sb[i])); break;
        case M_PABSW: LANES(4, r.w[i] = (u16)iabs(b.sw[i])); break;
        case M_PABSD: LANES(2, r.d[i] = b.sd[i] < 0 ? 0u - b.d[i] : b.d[i]); break;
        case M_PSIGNB: LANES(8, r.b[i] = b.sb[i] < 0 ? (u8)(0 - a.b[i]) : b.sb[i] ? a.b[i] : 0); break;
        case M_PSIGNW: LANES(4, r.w[i] = b.sw[i] < 0 ? (u16)(0 - a.w[i]) : b.sw[i] ? a.w[i] : 0); break;
        case M_PSIGND: LANES(2, r.d[i] = b.sd[i] < 0 ? 0u - a.d[i] : b.sd[i] ? a.d[i] : 0); break;

        case M_PHADDW:
            LANES(2, { r.w[i] = (u16)(a.w[2 * i] + a.w[2 * i + 1]); r.w[2 + i] = (u16)(b.w[2 * i] + b.w[2 * i + 1]); });
            break;
        case M_PHADDD: r.d[0] = a.d[0] + a.d[1]; r.d[1] = b.d[0] + b.d[1]; break;
        case M_PHADDSW:
            LANES(2, { r.w[i] = sat_i16(a.sw[2 * i] + a.sw[2 * i + 1]); r.w[2 + i] = sat_i16(b.sw[2 * i] + b.sw[2 * i + 1]); });
            break;
        case M_PHSUBW:
            LANES(2, { r.w[i] = (u16)(a.w[2 * i] - a.w[2 * i + 1]); r.w[2 + i] = (u16)(b.w[2 * i] - b.w[2 * i + 1]); });
            break;
        case M_PHSUBD: r.d[0] = a.d[0] - a.d[1]; r.d[1] = b.d[0] - b.d[1]; break;
        case M_PHSUBSW:
            LANES(2, { r.w[i] = sat_i16(a.sw[2 * i] - a.sw[2 * i + 1]); r.w[2 + i] = sat_i16(b.sw[2 * i] - b.sw[2 * i + 1]); });
            break;

        // shifts: the count is the whole source quadword (mm / m64) or the imm8
        case M_PSLLW: LANES(4, r.w[i] = b.q > 15 ? 0 : (u16)(a.w[i] << b.q)); break;
        case M_PSLLD: LANES(2, r.d[i] = b.q > 31 ? 0 : a.d[i] << b.q); break;
        case M_PSLLQ: r.q = b.q > 63 ? 0 : a.q << b.q; break;
        case M_PSRLW: LANES(4, r.w[i] = b.q > 15 ? 0 : (u16)(a.w[i] >> b.q)); break;
        case M_PSRLD: LANES(2, r.d[i] = b.q > 31 ? 0 : a.d[i] >> b.q); break;
        case M_PSRLQ: r.q = b.q > 63 ? 0 : a.q >> b.q; break;
        case M_PSRAW: LANES(4, r.sw[i] = (i16)(a.sw[i] >> (b.q > 15 ? 15 : b.q))); break;
        case M_PSRAD: LANES(2, r.sd[i] = a.sd[i] >> (b.q > 31 ? 31 : b.q)); break;

        case M_PACKSSWB: LANES(4, { r.b[i] = sat_i8(a.sw[i]); r.b[4 + i] = sat_i8(b.sw[i]); }); break;
        case M_PACKSSDW: LANES(2, { r.w[i] = sat_i16(a.sd[i]); r.w[2 + i] = sat_i16(b.sd[i]); }); break;
        case M_PACKUSWB: LANES(4, { r.b[i] = sat_u8(a.sw[i]); r.b[4 + i] = sat_u8(b.sw[i]); }); break;

        // punpckl*: the memory form reads only 4 bytes (m32)
        case M_UNPCKLBW: LANES(4, { r.b[2 * i] = a.b[i]; r.b[2 * i + 1] = b.b[i]; }); break;
        case M_UNPCKLWD: LANES(2, { r.w[2 * i] = a.w[i]; r.w[2 * i + 1] = b.w[i]; }); break;
        case M_UNPCKLDQ: r.d[0] = a.d[0]; r.d[1] = b.d[0]; break;
        case M_UNPCKHBW: LANES(4, { r.b[2 * i] = a.b[4 + i]; r.b[2 * i + 1] = b.b[4 + i]; }); break;
        case M_UNPCKHWD: LANES(2, { r.w[2 * i] = a.w[2 + i]; r.w[2 * i + 1] = b.w[2 + i]; }); break;
        case M_UNPCKHDQ: r.d[0] = a.d[1]; r.d[1] = b.d[1]; break;

        case M_PSHUFW: LANES(4, r.w[i] = b.w[(imm >> (2 * i)) & 3]); break;
        case M_PSHUFB: LANES(8, r.b[i] = (b.b[i] & 0x80) ? 0 : a.b[b.b[i] & 7]); break;
        case M_PALIGNR: {
            u8 t[16];
            memcpy(t, b.b, 8);
            memcpy(t + 8, a.b, 8);
            LANES(8, r.b[i] = i + imm < 16 ? t[i + imm] : 0);
            break;
        }
        default: r = a; break;
    }
    return r;
}

// mm = f(mm, mm / m64 / m32 (punpckl*) / imm8 [, imm8]).
u32 op_mmx(Emu* e, const EmuInsn* in) {
    MMX_START();
    Mq a, b;
    EMU_RD(&in->op[1], b.q);
    a.q = emu_mmx_get(&e->cpu, in->op[0].reg);
    const Mq r = compute(in->aux, a, b, emu_sse_imm(in));
    emu_mmx_write(&e->cpu, in->op[0].reg, r.q);
    return EMU_EX_NEXT;
}

// movd / movq (aux = 4 / 8): mm <- r/m32 | r/m64 | mm (zero-extended), r/m32 | r/m64 | mm <- mm.
u32 op_mov(Emu* e, const EmuInsn* in) {
    MMX_START();
    const EmuOp* d = &in->op[0];
    u64 v;
    EMU_RD(&in->op[1], v);
    v &= emu_mask(in->aux);
    if (d->kind == EMU_OPK_MMX) {
        emu_mmx_write(&e->cpu, d->reg, v);
        return EMU_EX_NEXT;
    }
    EMU_WR(d, v);
    emu_mmx_enter(&e->cpu);
    return EMU_EX_NEXT;
}

// movq2dq xmm, mm: the xmm gets the value zero-extended to 128 bits (legacy: bits above 127 kept).
u32 op_movq2dq(Emu* e, const EmuInsn* in) {
    MMX_START();
    EmuXmm* x = emu_xmm(e, &in->op[0]);
    x->q[0] = emu_mmx_get(&e->cpu, in->op[1].reg);
    x->q[1] = 0;
    emu_mmx_enter(&e->cpu);
    return EMU_EX_NEXT;
}

// movdq2q mm, xmm.
u32 op_movdq2q(Emu* e, const EmuInsn* in) {
    MMX_START();
    emu_mmx_write(&e->cpu, in->op[0].reg, emu_xmm(e, &in->op[1])->q[0]);
    return EMU_EX_NEXT;
}

// pextrw r32 / r64, mm, imm8: the word, zero-extended to 64 bits.
u32 op_pextrw(Emu* e, const EmuInsn* in) {
    MMX_START();
    const u64 v = (emu_mmx_get(&e->cpu, in->op[1].reg) >> ((emu_sse_imm(in) & 3) * 16)) & 0xFFFF;
    emu_mmx_enter(&e->cpu);
    e->cpu.gpr[in->op[0].reg] = v;
    return EMU_EX_NEXT;
}

// pinsrw mm, r32 / m16, imm8.
u32 op_pinsrw(Emu* e, const EmuInsn* in) {
    MMX_START();
    u64 v;
    EMU_RD(&in->op[1], v);
    Mq a;
    a.q = emu_mmx_get(&e->cpu, in->op[0].reg);
    a.w[emu_sse_imm(in) & 3] = (u16)v;
    emu_mmx_write(&e->cpu, in->op[0].reg, a.q);
    return EMU_EX_NEXT;
}

// pmovmskb r32 / r64, mm: the 8 byte sign bits, zero-extended.
u32 op_pmovmskb(Emu* e, const EmuInsn* in) {
    MMX_START();
    const u64 s = emu_mmx_get(&e->cpu, in->op[1].reg);
    u64 m = 0;
    for (u32 i = 0; i < 8; ++i) m |= ((s >> (i * 8 + 7)) & 1) << i;
    emu_mmx_enter(&e->cpu);
    e->cpu.gpr[in->op[0].reg] = m;
    return EMU_EX_NEXT;
}

// movntq m64, mm: a plain store.
u32 op_movntq(Emu* e, const EmuInsn* in) {
    MMX_START();
    EMU_WR(&in->op[0], emu_mmx_get(&e->cpu, in->op[1].reg));
    emu_mmx_enter(&e->cpu);
    return EMU_EX_NEXT;
}

// maskmovq mm1, mm2: bytes of mm1 whose mask byte in mm2 has the top bit set go to [rdi] (ds, or a segment override).
// Only the span between the first and last selected byte is accessed (as maskmovdqu, ops_sse_mov.cpp).
u32 op_maskmovq(Emu* e, const EmuInsn* in) {
    MMX_START();
    Mq v, m;
    v.q = emu_mmx_get(&e->cpu, in->op[0].reg);
    m.q = emu_mmx_get(&e->cpu, in->op[1].reg);
    u32 lo = 8, hi = 0;
    for (u32 i = 0; i < 8; ++i)
        if (m.b[i] & 0x80) {
            if (lo == 8) lo = i;
            hi = i + 1;
        }
    if (lo < 8) {
        u64 va = in->asize == 4 ? (u32)e->cpu.gpr[EMU_RDI] : e->cpu.gpr[EMU_RDI];
        if (in->seg == EMU_FS) va += e->cpu.fs_base;
        else if (in->seg == EMU_GS) va += e->cpu.gs_base;
        u8 buf[8];
        if (!emu_mem_read_rmw(&e->mem, va + lo, buf, hi - lo)) return emu_fault_mem(e);
        for (u32 i = lo; i < hi; ++i)
            if (m.b[i] & 0x80) buf[i - lo] = v.b[i];
        if (!emu_mem_write(&e->mem, va + lo, buf, hi - lo)) return emu_fault_mem(e);
    }
    emu_mmx_enter(&e->cpu);
    return EMU_EX_NEXT;
}

#define MROW(mn, kind) { ZYDIS_MNEMONIC_##mn, op_mmx, M_##kind, emu_has_mmx }

const EmuOpRow s_mmx_rows[] = {
    MROW(PAND, AND), MROW(PANDN, ANDN), MROW(POR, OR), MROW(PXOR, XOR),
    MROW(PADDB, PADDB), MROW(PADDW, PADDW), MROW(PADDD, PADDD), MROW(PADDQ, PADDQ),
    MROW(PSUBB, PSUBB), MROW(PSUBW, PSUBW), MROW(PSUBD, PSUBD), MROW(PSUBQ, PSUBQ),
    MROW(PADDSB, PADDSB), MROW(PADDSW, PADDSW), MROW(PADDUSB, PADDUSB), MROW(PADDUSW, PADDUSW),
    MROW(PSUBSB, PSUBSB), MROW(PSUBSW, PSUBSW), MROW(PSUBUSB, PSUBUSB), MROW(PSUBUSW, PSUBUSW),
    MROW(PCMPEQB, PCMPEQB), MROW(PCMPEQW, PCMPEQW), MROW(PCMPEQD, PCMPEQD),
    MROW(PCMPGTB, PCMPGTB), MROW(PCMPGTW, PCMPGTW), MROW(PCMPGTD, PCMPGTD),
    MROW(PMULLW, PMULLW), MROW(PMULHW, PMULHW), MROW(PMULHUW, PMULHUW), MROW(PMULUDQ, PMULUDQ),
    MROW(PMADDWD, PMADDWD), MROW(PMADDUBSW, PMADDUBSW), MROW(PMULHRSW, PMULHRSW),
    MROW(PSADBW, PSADBW), MROW(PAVGB, PAVGB), MROW(PAVGW, PAVGW),
    MROW(PMINUB, PMINUB), MROW(PMAXUB, PMAXUB), MROW(PMINSW, PMINSW), MROW(PMAXSW, PMAXSW),
    MROW(PABSB, PABSB), MROW(PABSW, PABSW), MROW(PABSD, PABSD),
    MROW(PSIGNB, PSIGNB), MROW(PSIGNW, PSIGNW), MROW(PSIGND, PSIGND),
    MROW(PHADDW, PHADDW), MROW(PHADDD, PHADDD), MROW(PHADDSW, PHADDSW),
    MROW(PHSUBW, PHSUBW), MROW(PHSUBD, PHSUBD), MROW(PHSUBSW, PHSUBSW),
    MROW(PSLLW, PSLLW), MROW(PSLLD, PSLLD), MROW(PSLLQ, PSLLQ), MROW(PSRLW, PSRLW), MROW(PSRLD, PSRLD),
    MROW(PSRLQ, PSRLQ), MROW(PSRAW, PSRAW), MROW(PSRAD, PSRAD),
    MROW(PACKSSWB, PACKSSWB), MROW(PACKSSDW, PACKSSDW), MROW(PACKUSWB, PACKUSWB),
    MROW(PUNPCKLBW, UNPCKLBW), MROW(PUNPCKLWD, UNPCKLWD), MROW(PUNPCKLDQ, UNPCKLDQ),
    MROW(PUNPCKHBW, UNPCKHBW), MROW(PUNPCKHWD, UNPCKHWD), MROW(PUNPCKHDQ, UNPCKHDQ),
    MROW(PSHUFW, PSHUFW), MROW(PSHUFB, PSHUFB), MROW(PALIGNR, PALIGNR),
    { ZYDIS_MNEMONIC_MOVD, op_mov, 4, emu_has_mmx },
    { ZYDIS_MNEMONIC_MOVQ, op_mov, 8, emu_has_mmx },
    { ZYDIS_MNEMONIC_MOVQ2DQ, op_movq2dq, 0, emu_has_mmx },
    { ZYDIS_MNEMONIC_MOVDQ2Q, op_movdq2q, 0, emu_has_mmx },
    { ZYDIS_MNEMONIC_PEXTRW, op_pextrw, 0, emu_has_mmx },
    { ZYDIS_MNEMONIC_PINSRW, op_pinsrw, 0, emu_has_mmx },
    { ZYDIS_MNEMONIC_PMOVMSKB, op_pmovmskb, 0, emu_has_mmx },
    { ZYDIS_MNEMONIC_MOVNTQ, op_movntq, 0, emu_has_mmx },
    { ZYDIS_MNEMONIC_MASKMOVQ, op_maskmovq, 0, emu_has_mmx },
};

}  // namespace

EMU_OPS_REGISTER(s_mmx_rows);
