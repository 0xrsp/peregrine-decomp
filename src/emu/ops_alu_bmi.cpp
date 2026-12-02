// BMI1 / BMI2 (VEX-encoded integer) instructions of the emulator (docs/notes/emu-alu.md): andn bextr blsi blsmsk
// blsr bzhi pdep pext rorx sarx shlx shrx mulx (tzcnt is BMI1 too: ops_alu_bits.cpp). Operands in Intel order; the
// operand size is 32 or 64 (VEX.W), 32-bit destinations are zero-extended.
#include "emu/emu_ops.h"

namespace {

typedef unsigned __int128 u128;

// SF ZF from r, CF as given, OF = 0; AF PF undefined (left unchanged).
void bmi_flags(EmuCpu* c, u64 r, u32 size, bool cf, u64 extra_mask = 0, u64 extra = 0) {
    r &= emu_mask(size);
    u64 f = (r ? 0 : EMU_ZF) | ((r & emu_msb(size)) ? EMU_SF : 0) | (cf ? EMU_CF : 0);
    f = (f & ~extra_mask) | extra;
    emu_flags_put(c, EMU_CF | EMU_OF | EMU_SF | EMU_ZF, f);
}

// andn r, a, b: r = ~a & b.
u32 op_andn(Emu* e, const EmuInsn* in) {
    const u32 size = in->op[0].size;
    u64 a, b;
    EMU_RD(&in->op[1], a);
    EMU_RD(&in->op[2], b);
    const u64 r = ~a & b & emu_mask(size);
    EMU_WR(&in->op[0], r);
    bmi_flags(&e->cpu, r, size, false);
    return EMU_EX_NEXT;
}

// bextr r, src, ctl: start = ctl[7:0], length = ctl[15:8]. ZF from r, CF = OF = 0; AF SF PF undefined (SF set from r).
u32 op_bextr(Emu* e, const EmuInsn* in) {
    const u32 size = in->op[0].size, bits = size * 8;
    u64 s, c;
    EMU_RD(&in->op[1], s);
    EMU_RD(&in->op[2], c);
    const u32 start = (u32)c & 0xFF, len = (u32)(c >> 8) & 0xFF;
    u64 r = start < bits ? (s & emu_mask(size)) >> start : 0;
    if (len < 64) r &= (1ull << len) - 1;
    EMU_WR(&in->op[0], r);
    bmi_flags(&e->cpu, r, size, false);
    return EMU_EX_NEXT;
}

// blsi / blsmsk / blsr r, src (aux 0 / 1 / 2)
u32 op_bls(Emu* e, const EmuInsn* in) {
    const u32 size = in->op[0].size;
    u64 s;
    EMU_RD(&in->op[1], s);
    s &= emu_mask(size);
    u64 r;
    switch (in->aux) {
        case 0:                                     // blsi: lowest set bit; CF = (src != 0)
            r = s & (0 - s) & emu_mask(size);
            EMU_WR(&in->op[0], r);
            bmi_flags(&e->cpu, r, size, s != 0);
            break;
        case 1:                                     // blsmsk: mask up to the lowest set bit; CF = (src == 0), ZF = 0
            r = (s ^ (s - 1)) & emu_mask(size);
            EMU_WR(&in->op[0], r);
            bmi_flags(&e->cpu, r, size, s == 0, EMU_ZF, 0);
            break;
        default:                                    // blsr: clear the lowest set bit; CF = (src == 0)
            r = s & (s - 1) & emu_mask(size);
            EMU_WR(&in->op[0], r);
            bmi_flags(&e->cpu, r, size, s == 0);
            break;
    }
    return EMU_EX_NEXT;
}

// bzhi r, src, idx: clear the bits from idx[7:0] up; CF = (index >= operand bits).
u32 op_bzhi(Emu* e, const EmuInsn* in) {
    const u32 size = in->op[0].size, bits = size * 8;
    u64 s, c;
    EMU_RD(&in->op[1], s);
    EMU_RD(&in->op[2], c);
    const u32 n = (u32)c & 0xFF;
    u64 r = s & emu_mask(size);
    if (n < bits) r &= (1ull << n) - 1;
    EMU_WR(&in->op[0], r);
    bmi_flags(&e->cpu, r, size, n >= bits);
    return EMU_EX_NEXT;
}

// pdep / pext r, src, mask (aux 0 / 1); no flags.
u32 op_pdep(Emu* e, const EmuInsn* in) {
    const u32 size = in->op[0].size;
    u64 s, m;
    EMU_RD(&in->op[1], s);
    EMU_RD(&in->op[2], m);
    m &= emu_mask(size);
    u64 r = 0, k = 1;
    for (u64 bit = m & (0 - m); m; m &= m - 1, bit = m & (0 - m), k <<= 1) {
        if (in->aux == 0) {
            if (s & k) r |= bit;                    // deposit: next source bit to the next mask position
        } else if (s & bit) {
            r |= k;                                 // extract: next mask position to the next result bit
        }
    }
    EMU_WR(&in->op[0], r);
    return EMU_EX_NEXT;
}

// rorx r, src, imm: rotate right, no flags.
u32 op_rorx(Emu* e, const EmuInsn* in) {
    const u32 size = in->op[0].size, bits = size * 8;
    u64 s, c;
    EMU_RD(&in->op[1], s);
    EMU_RD(&in->op[2], c);
    const u32 n = (u32)c & (bits - 1);
    s &= emu_mask(size);
    EMU_WR(&in->op[0], n ? ((s >> n) | (s << (bits - n))) & emu_mask(size) : s);
    return EMU_EX_NEXT;
}

// sarx / shlx / shrx r, src, count (aux 0 / 1 / 2): count masked to 5 / 6 bits, no flags.
u32 op_shx(Emu* e, const EmuInsn* in) {
    const u32 size = in->op[0].size;
    u64 s, c;
    EMU_RD(&in->op[1], s);
    EMU_RD(&in->op[2], c);
    const u32 n = (u32)c & (size == 8 ? 63 : 31);
    u64 r;
    switch (in->aux) {
        case 0: r = (u64)((i64)emu_sext(s & emu_mask(size), size) >> n); break;
        case 1: r = s << n; break;
        default: r = (s & emu_mask(size)) >> n; break;
    }
    EMU_WR(&in->op[0], r & emu_mask(size));
    return EMU_EX_NEXT;
}

// mulx hi, lo, src: rdx * src unsigned, no flags. With hi == lo the register gets the high half.
u32 op_mulx(Emu* e, const EmuInsn* in) {
    const u32 size = in->op[0].size;
    u64 s;
    EMU_RD(&in->op[2], s);
    const u64 a = emu_gpr_get(&e->cpu, EMU_RDX, size);
    u64 lo, hi;
    if (size == 8) {
        const u128 p = (u128)a * s;
        lo = (u64)p;
        hi = (u64)(p >> 64);
    } else {
        const u64 p = a * (s & 0xFFFFFFFFull);
        lo = (u32)p;
        hi = p >> 32;
    }
    EMU_WR(&in->op[1], lo);
    EMU_WR(&in->op[0], hi);
    return EMU_EX_NEXT;
}

const EmuOpRow s_bmi_rows[] = {
    { ZYDIS_MNEMONIC_ANDN, op_andn },
    { ZYDIS_MNEMONIC_BEXTR, op_bextr },
    { ZYDIS_MNEMONIC_BLSI, op_bls, 0 },
    { ZYDIS_MNEMONIC_BLSMSK, op_bls, 1 },
    { ZYDIS_MNEMONIC_BLSR, op_bls, 2 },
    { ZYDIS_MNEMONIC_BZHI, op_bzhi },
    { ZYDIS_MNEMONIC_PDEP, op_pdep, 0 },
    { ZYDIS_MNEMONIC_PEXT, op_pdep, 1 },
    { ZYDIS_MNEMONIC_RORX, op_rorx },
    { ZYDIS_MNEMONIC_SARX, op_shx, 0 },
    { ZYDIS_MNEMONIC_SHLX, op_shx, 1 },
    { ZYDIS_MNEMONIC_SHRX, op_shx, 2 },
    { ZYDIS_MNEMONIC_MULX, op_mulx },
};

}  // namespace

EMU_OPS_REGISTER(s_bmi_rows);
