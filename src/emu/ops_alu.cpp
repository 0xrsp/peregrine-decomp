// Integer arithmetic of the emulator (docs/notes/emu-alu.md): adc sbb, shifts / rotates (shl shr sar rol ror rcl rcr),
// shld shrd, mul imul div idiv, xadd cmpxchg cmpxchg8b cmpxchg16b, cbw cwde cdqe cwd cdq cqo. Flags follow the Intel
// SDM; where the SDM leaves a flag undefined the choice is noted (the differential tests mask those bits).
#include "emu/emu_ops.h"

namespace {

typedef unsigned __int128 u128;

// ---- adc / sbb ----

u32 op_adc(Emu* e, const EmuInsn* in) {
    u64 a, b;
    EMU_RD(&in->op[0], a);
    EMU_RD(&in->op[1], b);
    const u64 c = emu_flag(&e->cpu, EMU_CF) ? 1 : 0;
    const u64 r = a + b + c;
    EMU_WR(&in->op[0], r);
    emu_flags_add(&e->cpu, a, b, r, in->op[0].size, c);
    return EMU_EX_NEXT;
}

u32 op_sbb(Emu* e, const EmuInsn* in) {
    u64 a, b;
    EMU_RD(&in->op[0], a);
    EMU_RD(&in->op[1], b);
    const u64 c = emu_flag(&e->cpu, EMU_CF) ? 1 : 0;
    const u64 r = a - b - c;
    EMU_WR(&in->op[0], r);
    emu_flags_sub(&e->cpu, a, b, r, in->op[0].size, c);
    return EMU_EX_NEXT;
}

// ---- shifts and rotates (aux = kind) ----

enum ShiftKind : u32 { SH_SHL, SH_SHR, SH_SAR, SH_ROL, SH_ROR, SH_RCL, SH_RCR };

// A 32-bit register destination is zero-extended even when the masked count is 0 (the instruction still writes it,
// as cmovcc does; checked against the host by the differential tests).
u32 count_zero(Emu* e, const EmuOp* d) {
    if (d->kind == EMU_OPK_GPR && d->size == 4) e->cpu.gpr[d->reg] = (u32)e->cpu.gpr[d->reg];
    return EMU_EX_NEXT;
}

u32 op_shift(Emu* e, const EmuInsn* in) {
    const EmuOp* d = &in->op[0];
    const u32 size = d->size, bits = size * 8;
    const u64 m = emu_mask(size);
    u64 a, c = 1;                                   // `shl r/m, 1` has the 1 as an operand; be safe without it
    EMU_RD(d, a);
    if (in->opcount > 1) EMU_RD(&in->op[1], c);
    const u32 count = (u32)c & (size == 8 ? 63 : 31);
    if (!count) return count_zero(e, d);
    EmuCpu* cpu = &e->cpu;
    u64 r;
    switch (in->aux) {
        case SH_SHL:
            r = (a << count) & m;
            EMU_WR(d, r);
            emu_flags_shl(cpu, a, count, r, size);
            return EMU_EX_NEXT;
        case SH_SHR:
            r = a >> count;
            EMU_WR(d, r);
            emu_flags_shr(cpu, a, count, r, size);
            return EMU_EX_NEXT;
        case SH_SAR:
            r = (u64)((i64)emu_sext(a, size) >> count) & m;
            EMU_WR(d, r);
            emu_flags_sar(cpu, a, count, r, size);
            return EMU_EX_NEXT;
        case SH_ROL: case SH_ROR: {
            // Only CF and OF change. OF is defined for count 1; other counts use the same formula.
            const u32 n = count % bits;
            if (in->aux == SH_ROL) r = n ? ((a << n) | (a >> (bits - n))) & m : a;
            else r = n ? ((a >> n) | (a << (bits - n))) & m : a;
            EMU_WR(d, r);
            u64 f;
            if (in->aux == SH_ROL) {
                f = (r & 1) ? EMU_CF : 0;
                if (((r & emu_msb(size)) != 0) != ((r & 1) != 0)) f |= EMU_OF;
            } else {
                f = (r & emu_msb(size)) ? EMU_CF : 0;
                if (((r >> (bits - 1)) ^ (r >> (bits - 2))) & 1) f |= EMU_OF;
            }
            emu_flags_put(cpu, EMU_CF | EMU_OF, f);
            return EMU_EX_NEXT;
        }
        default: {
            // rcl / rcr rotate through CF: a (bits + 1)-bit rotation; 8 / 16-bit counts are taken mod 9 / 17.
            const u32 n = size == 1 ? count % 9 : size == 2 ? count % 17 : count;
            u64 cf = emu_flag(cpu, EMU_CF) ? 1 : 0;
            u64 of;
            r = a;
            if (in->aux == SH_RCL) {
                for (u32 i = 0; i < n; ++i) {
                    const u64 out = (r >> (bits - 1)) & 1;
                    r = ((r << 1) | cf) & m;
                    cf = out;
                }
                of = ((r >> (bits - 1)) & 1) ^ cf;
            } else {
                of = ((r >> (bits - 1)) & 1) ^ cf;          // before the rotation (defined for count 1)
                for (u32 i = 0; i < n; ++i) {
                    const u64 out = r & 1;
                    r = (r >> 1) | (cf << (bits - 1));
                    cf = out;
                }
            }
            EMU_WR(d, r);
            emu_flags_put(cpu, EMU_CF | EMU_OF, (cf ? EMU_CF : 0) | (of ? EMU_OF : 0));
            return EMU_EX_NEXT;
        }
    }
}

// shld / shrd dest, src, count (aux 0 = left, 1 = right). Count masked to 5 bits (6 for 64-bit); a 16-bit operand
// with a count above 16 has an undefined result: we do what AMD cores do (measured on the dev host).
u32 op_shxd(Emu* e, const EmuInsn* in) {
    const EmuOp* d = &in->op[0];
    const u32 size = d->size, bits = size * 8;
    const u64 m = emu_mask(size);
    u64 a, b, c;
    EMU_RD(d, a);
    EMU_RD(&in->op[1], b);
    EMU_RD(&in->op[2], c);
    const u32 count = (u32)c & (size == 8 ? 63 : 31);
    if (!count) return count_zero(e, d);
    u64 r, cf;
    if (size == 2) {
        // 48-bit window: dest:src:src (shld) / src:src:dest (shrd); identical to the defined result up to 16
        if (in->aux == 0) {
            const u64 t = (a << 32) | (b << 16) | b;
            r = (t >> (32 - count)) & m;
            cf = (t >> (48 - count)) & 1;
        } else {
            const u64 t = (b << 32) | (b << 16) | a;
            r = (t >> count) & m;
            cf = (t >> (count - 1)) & 1;
        }
        if (count > 16) cf = 0;
    } else if (in->aux == 0) {
        r = ((a << count) | (b >> (bits - count))) & m;
        cf = (a >> (bits - count)) & 1;
    } else {
        r = ((a >> count) | (b << (bits - count))) & m;
        cf = (a >> (count - 1)) & 1;
    }
    EMU_WR(d, r);
    u64 f = emu_szp(r, size) | (cf ? EMU_CF : 0);
    if ((r ^ a) & emu_msb(size)) f |= EMU_OF;           // sign change (defined for count 1)
    emu_flags_put(&e->cpu, EMU_STATUS_FLAGS, f);
    return EMU_EX_NEXT;
}

// ---- multiply / divide ----

// mul / imul: CF = OF = significant upper half; SF ZF PF are undefined (set from the low half), AF = 0.
void mul_flags(EmuCpu* c, bool overflow, u64 lo, u32 size) {
    emu_flags_put(c, EMU_STATUS_FLAGS, emu_szp(lo, size) | (overflow ? EMU_CF | EMU_OF : 0));
}

// Writes the double-width result of the one-operand forms: ax (8-bit) or dx:ax / edx:eax / rdx:rax.
void put_wide(EmuCpu* c, u32 size, u64 lo, u64 hi) {
    if (size == 1) {
        emu_gpr_set(c, EMU_RAX, 2, (lo & 0xFF) | ((hi & 0xFF) << 8));
        return;
    }
    emu_gpr_set(c, EMU_RAX, size, lo);
    emu_gpr_set(c, EMU_RDX, size, hi);
}

u32 op_mul(Emu* e, const EmuInsn* in) {
    const u32 size = in->op[0].size;
    u64 b;
    EMU_RD(&in->op[0], b);
    const u64 a = emu_gpr_get(&e->cpu, EMU_RAX, size);
    u64 lo, hi;
    if (size == 8) {
        const u128 p = (u128)a * b;
        lo = (u64)p;
        hi = (u64)(p >> 64);
    } else {
        const u64 p = a * b;
        lo = p & emu_mask(size);
        hi = p >> (size * 8);
    }
    put_wide(&e->cpu, size, lo, hi);
    mul_flags(&e->cpu, hi != 0, lo, size);
    return EMU_EX_NEXT;
}

// Signed size-bit product of a and b (both sign-extended to 64 bits): low and high halves, overflow flag.
void smul(i64 a, i64 b, u32 size, u64* lo, u64* hi, bool* ovf) {
    if (size == 8) {
        const __int128 p = (__int128)a * b;
        *lo = (u64)p;
        *hi = (u64)((u128)p >> 64);
        *ovf = p != (__int128)(i64)*lo;
    } else {
        const i64 p = a * b;                            // |a|, |b| < 2^31: fits
        *lo = (u64)p & emu_mask(size);
        *hi = ((u64)p >> (size * 8)) & emu_mask(size);
        *ovf = p != (i64)emu_sext((u64)p, size);
    }
}

u32 op_imul(Emu* e, const EmuInsn* in) {
    EmuCpu* cpu = &e->cpu;
    u64 lo, hi;
    bool ovf;
    if (in->opcount == 1) {
        const u32 size = in->op[0].size;
        u64 b;
        EMU_RD(&in->op[0], b);
        const u64 a = emu_gpr_get(cpu, EMU_RAX, size);
        smul((i64)emu_sext(a, size), (i64)emu_sext(b, size), size, &lo, &hi, &ovf);
        put_wide(cpu, size, lo, hi);
        mul_flags(cpu, ovf, lo, size);
        return EMU_EX_NEXT;
    }
    // imul r, r/m  and  imul r, r/m, imm (the immediate arrives sign-extended to the operand size)
    const EmuOp* s1 = in->opcount == 3 ? &in->op[1] : &in->op[0];
    const EmuOp* s2 = in->opcount == 3 ? &in->op[2] : &in->op[1];
    const u32 size = in->op[0].size;
    u64 a, b;
    EMU_RD(s1, a);
    EMU_RD(s2, b);
    smul((i64)emu_sext(a, s1->size), (i64)emu_sext(b, s2->size), size, &lo, &hi, &ovf);
    EMU_WR(&in->op[0], lo);
    mul_flags(cpu, ovf, lo, size);
    return EMU_EX_NEXT;
}

// Unsigned (hi:lo) / d with hi < d (the quotient fits in 64 bits): restoring division, one bit per step.
u64 udiv128(u64 hi, u64 lo, u64 d, u64* rem) {
    u64 r = hi, q = 0;
    for (int i = 63; i >= 0; --i) {
        const u64 carry = r >> 63;
        r = (r << 1) | ((lo >> i) & 1);
        if (carry || r >= d) {
            r -= d;
            q |= 1ull << i;
        }
    }
    *rem = r;
    return q;
}

// div / idiv: #DE for a zero divisor or a quotient that does not fit. All six status flags are undefined: left
// unchanged.
u32 op_div(Emu* e, const EmuInsn* in) {
    EmuCpu* cpu = &e->cpu;
    const u32 size = in->op[0].size, bits = size * 8;
    const bool sgn = in->aux != 0;
    u64 d;
    EMU_RD(&in->op[0], d);
    if (!d) return emu_raise(e, EMU_EXC_DE);
    // dividend hi:lo of 2 * size bytes
    u64 lo, hi;
    if (size == 1) {
        const u64 ax = cpu->gpr[EMU_RAX] & 0xFFFF;
        lo = ax & 0xFF;
        hi = ax >> 8;
    } else {
        lo = emu_gpr_get(cpu, EMU_RAX, size);
        hi = emu_gpr_get(cpu, EMU_RDX, size);
    }
    u64 q, r;
    if (!sgn) {
        if (hi >= d) return emu_raise(e, EMU_EXC_DE);
        if (size == 8) {
            q = udiv128(hi, lo, d, &r);
        } else {
            const u64 n = (hi << bits) | lo;
            q = n / d;
            r = n % d;
        }
    } else {
        // magnitudes, unsigned division, then signs (quotient: sign of dividend xor divisor; remainder: dividend)
        const bool nn = (hi >> (bits - 1)) & 1;
        const bool dn = (d >> (bits - 1)) & 1;
        const u64 m = emu_mask(size);
        u64 mhi = hi, mlo = lo;
        if (nn) {                                       // two's complement negate hi:lo at this width
            mlo = (~lo + 1) & m;
            mhi = (~hi + (mlo == 0 ? 1 : 0)) & m;
        }
        const u64 md = dn ? (~d + 1) & m : d;
        if (mhi >= md) return emu_raise(e, EMU_EXC_DE);
        u64 mq, mr;
        if (size == 8) {
            mq = udiv128(mhi, mlo, md, &mr);
        } else {
            const u64 n = (mhi << bits) | mlo;
            mq = n / md;
            mr = n % md;
        }
        const bool qn = nn != dn;
        const u64 limit = emu_msb(size);                 // |q| <= 2^(bits-1) when negative, < when positive
        if (qn ? mq > limit : mq >= limit) return emu_raise(e, EMU_EXC_DE);
        q = (qn ? 0 - mq : mq) & m;
        r = (nn ? 0 - mr : mr) & m;
    }
    if (size == 1) {
        emu_gpr_set(cpu, EMU_RAX, 2, (q & 0xFF) | ((r & 0xFF) << 8));
    } else {
        emu_gpr_set(cpu, EMU_RAX, size, q);
        emu_gpr_set(cpu, EMU_RDX, size, r);
    }
    return EMU_EX_NEXT;
}

// ---- exchange-and-add / compare-and-exchange (lock: trivially atomic, guest threads never run concurrently) ----

u32 op_xadd(Emu* e, const EmuInsn* in) {
    u64 a, b;
    EMU_RD(&in->op[0], a);
    EMU_RD(&in->op[1], b);
    const u64 r = a + b;
    // src gets the old destination, then the destination the sum (xadd rax, rax leaves the sum)
    if (in->op[0].kind == EMU_OPK_MEM) {
        EMU_WR(&in->op[0], r);
        EMU_WR(&in->op[1], a);
    } else {
        EMU_WR(&in->op[1], a);
        EMU_WR(&in->op[0], r);
    }
    emu_flags_add(&e->cpu, a, b, r, in->op[0].size);
    return EMU_EX_NEXT;
}

u32 op_cmpxchg(Emu* e, const EmuInsn* in) {
    const EmuOp* d = &in->op[0];
    const u32 size = d->size;
    u64 v, s;
    EMU_RD(d, v);
    EMU_RD(&in->op[1], s);
    const u64 acc = emu_gpr_get(&e->cpu, EMU_RAX, size);
    if (acc == v) {
        EMU_WR(d, s);
    } else {
        if (d->kind == EMU_OPK_MEM) EMU_WR(d, v);       // a locked compare always writes the destination back
        emu_gpr_set(&e->cpu, EMU_RAX, size, v);
    }
    emu_flags_sub(&e->cpu, acc, v, acc - v, size);
    return EMU_EX_NEXT;
}

// cmpxchg8b m64 (edx:eax vs memory, ecx:ebx stored) / cmpxchg16b m128 (rdx:rax, rcx:rbx; 16-byte aligned or #GP).
// Only ZF changes.
u32 op_cmpxchgNb(Emu* e, const EmuInsn* in) {
    EmuCpu* cpu = &e->cpu;
    const EmuOp* d = &in->op[0];
    if (d->kind != EMU_OPK_MEM) return emu_raise(e, EMU_EXC_UD);
    const u32 half = in->mnemonic == ZYDIS_MNEMONIC_CMPXCHG16B ? 8 : 4;
    const u64 va = emu_ea(e, d);
    if (half == 8 && (va & 15)) return emu_raise(e, EMU_EXC_GP);
    u64 mem[2] = { 0, 0 };
    if (!emu_mem_read_rmw(&e->mem, va, mem, half * 2)) return emu_fault_mem(e);
    u64 mlo, mhi;
    if (half == 8) {
        mlo = mem[0];
        mhi = mem[1];
    } else {
        mlo = (u32)mem[0];
        mhi = mem[0] >> 32;
    }
    const u64 m = emu_mask(half);
    const bool eq = mlo == (cpu->gpr[EMU_RAX] & m) && mhi == (cpu->gpr[EMU_RDX] & m);
    u64 out[2] = { 0, 0 };
    if (eq) {
        if (half == 8) {
            out[0] = cpu->gpr[EMU_RBX];
            out[1] = cpu->gpr[EMU_RCX];
        } else {
            out[0] = (cpu->gpr[EMU_RBX] & m) | (cpu->gpr[EMU_RCX] << 32);
        }
    } else {
        out[0] = mem[0];
        out[1] = mem[1];
    }
    if (!emu_mem_write(&e->mem, va, out, half * 2)) return emu_fault_mem(e);
    if (!eq) {
        emu_gpr_set(cpu, EMU_RAX, half, mlo);
        emu_gpr_set(cpu, EMU_RDX, half, mhi);
    }
    emu_flags_put(cpu, EMU_ZF, eq ? EMU_ZF : 0);
    return EMU_EX_NEXT;
}

// ---- sign extension of the accumulator ----

u32 op_cbw(Emu* e, const EmuInsn* in) {
    // cbw (osize 2): ax = sext(al); cwde (4): eax = sext(ax); cdqe (8): rax = sext(eax)
    const u32 size = in->osize;
    const u32 half = size / 2;
    emu_gpr_set(&e->cpu, EMU_RAX, size, emu_sext(e->cpu.gpr[EMU_RAX] & emu_mask(half), half));
    return EMU_EX_NEXT;
}

u32 op_cwd(Emu* e, const EmuInsn* in) {
    // cwd (2): dx:ax; cdq (4): edx:eax; cqo (8): rdx:rax
    const u32 size = in->osize;
    const bool neg = (e->cpu.gpr[EMU_RAX] & emu_msb(size)) != 0;
    emu_gpr_set(&e->cpu, EMU_RDX, size, neg ? ~0ull : 0);
    return EMU_EX_NEXT;
}

const EmuOpRow s_alu_rows[] = {
    { ZYDIS_MNEMONIC_ADC, op_adc },
    { ZYDIS_MNEMONIC_SBB, op_sbb },
    { ZYDIS_MNEMONIC_SHL, op_shift, SH_SHL },
    { ZYDIS_MNEMONIC_SHR, op_shift, SH_SHR },
    { ZYDIS_MNEMONIC_SAR, op_shift, SH_SAR },
    { ZYDIS_MNEMONIC_ROL, op_shift, SH_ROL },
    { ZYDIS_MNEMONIC_ROR, op_shift, SH_ROR },
    { ZYDIS_MNEMONIC_RCL, op_shift, SH_RCL },
    { ZYDIS_MNEMONIC_RCR, op_shift, SH_RCR },
    { ZYDIS_MNEMONIC_SHLD, op_shxd, 0 },
    { ZYDIS_MNEMONIC_SHRD, op_shxd, 1 },
    { ZYDIS_MNEMONIC_MUL, op_mul },
    { ZYDIS_MNEMONIC_IMUL, op_imul },
    { ZYDIS_MNEMONIC_DIV, op_div, 0 },
    { ZYDIS_MNEMONIC_IDIV, op_div, 1 },
    { ZYDIS_MNEMONIC_XADD, op_xadd },
    { ZYDIS_MNEMONIC_CMPXCHG, op_cmpxchg },
    { ZYDIS_MNEMONIC_CMPXCHG8B, op_cmpxchgNb },
    { ZYDIS_MNEMONIC_CMPXCHG16B, op_cmpxchgNb },
    { ZYDIS_MNEMONIC_CBW, op_cbw },
    { ZYDIS_MNEMONIC_CWDE, op_cbw },
    { ZYDIS_MNEMONIC_CDQE, op_cbw },
    { ZYDIS_MNEMONIC_CWD, op_cwd },
    { ZYDIS_MNEMONIC_CDQ, op_cwd },
    { ZYDIS_MNEMONIC_CQO, op_cwd },
};

}  // namespace

EMU_OPS_REGISTER(s_alu_rows);
