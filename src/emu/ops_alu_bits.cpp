// Bit instructions of the emulator (docs/notes/emu-alu.md): bt bts btr btc, bsf bsr lzcnt tzcnt popcnt, bswap, movbe,
// crc32 (SSE4.2, integer), adcx adox, and the flag instructions lahf sahf pushf popf clc stc cmc cld std.
#include "emu/emu_ops.h"

namespace {

// ---- bt / bts / btr / btc (aux = kind) ----

enum BtKind : u32 { BT_TEST, BT_SET, BT_RESET, BT_COMPLEMENT };

// Memory operand with a register bit offset: the offset is signed and may reach outside the operand; the access is
// operand-sized at ea + (offset >> log2(bits)) * size (the SDM's "may access" form, which hardware uses).
u64 bt_addr(const Emu* e, const EmuOp* o, i64 word) {
    u64 a = (u64)o->val + (u64)word;
    if (o->base != EMU_NOREG) a += e->cpu.gpr[o->base];
    if (o->index != EMU_NOREG) a += e->cpu.gpr[o->index] * o->scale;
    if (o->flags & EMU_OPF_ADDR32) a = (u32)a;
    if (o->seg == EMU_FS) a += e->cpu.fs_base;
    else if (o->seg == EMU_GS) a += e->cpu.gs_base;
    return a;
}

// CF = the selected bit; OF SF AF PF are undefined (left unchanged), ZF unchanged.
u32 op_bt(Emu* e, const EmuInsn* in) {
    const EmuOp* d = &in->op[0];
    const EmuOp* s = &in->op[1];
    const u32 size = d->size, bits = size * 8;
    u64 off;
    EMU_RD(s, off);
    const bool writes = in->aux != BT_TEST;
    u64 v, va = 0;
    u32 bit;
    if (d->kind == EMU_OPK_MEM && s->kind != EMU_OPK_IMM) {
        const i64 soff = (i64)emu_sext(off, s->size);
        const i64 word = soff >> (bits == 16 ? 4 : bits == 32 ? 5 : 6);
        bit = (u32)(soff & (bits - 1));
        va = bt_addr(e, d, word * (i64)size);
        v = 0;
        const bool ok = writes ? emu_mem_read_rmw(&e->mem, va, &v, size) : emu_mem_read(&e->mem, va, &v, size);
        if (!ok) return emu_fault_mem(e);
    } else {
        bit = (u32)(off & (bits - 1));
        EMU_RD(d, v);
        if (d->kind == EMU_OPK_MEM) va = emu_ea(e, d);
    }
    const u64 mask = 1ull << bit;
    const bool cf = (v & mask) != 0;
    if (writes) {
        const u64 r = in->aux == BT_SET ? v | mask : in->aux == BT_RESET ? v & ~mask : v ^ mask;
        if (d->kind == EMU_OPK_MEM) {
            if (!emu_store(e, va, size, r)) return emu_fault_mem(e);
        } else {
            EMU_WR(d, r);
        }
    }
    emu_flags_put(&e->cpu, EMU_CF, cf ? EMU_CF : 0);
    return EMU_EX_NEXT;
}

// ---- bit scans and counts ----

// bsf / bsr: ZF = (src == 0) and the destination is left unchanged then (AMD documents it, Intel cores do it);
// CF OF SF AF PF undefined (left unchanged).
u32 op_bsf(Emu* e, const EmuInsn* in) {
    u64 s;
    EMU_RD(&in->op[1], s);
    if (!s) {
        emu_flags_put(&e->cpu, EMU_ZF, EMU_ZF);
        return EMU_EX_NEXT;
    }
    const u64 r = in->mnemonic == ZYDIS_MNEMONIC_BSF ? (u64)__builtin_ctzll(s) : (u64)(63 - __builtin_clzll(s));
    EMU_WR(&in->op[0], r);
    emu_flags_put(&e->cpu, EMU_ZF, 0);
    return EMU_EX_NEXT;
}

// tzcnt / lzcnt: CF = (src == 0), ZF = (result == 0); OF SF AF PF undefined (left unchanged).
u32 op_xzcnt(Emu* e, const EmuInsn* in) {
    const u32 bits = in->op[0].size * 8;
    u64 s;
    EMU_RD(&in->op[1], s);
    u64 r;
    if (!s) r = bits;
    else if (in->mnemonic == ZYDIS_MNEMONIC_TZCNT) r = (u64)__builtin_ctzll(s);
    else r = (u64)__builtin_clzll(s) - (64 - bits);
    EMU_WR(&in->op[0], r);
    emu_flags_put(&e->cpu, EMU_CF | EMU_ZF, (s ? 0 : EMU_CF) | (r ? 0 : EMU_ZF));
    return EMU_EX_NEXT;
}

// popcnt: ZF = (src == 0), the other five cleared.
u32 op_popcnt(Emu* e, const EmuInsn* in) {
    u64 s;
    EMU_RD(&in->op[1], s);
    EMU_WR(&in->op[0], (u64)__builtin_popcountll(s));
    emu_flags_put(&e->cpu, EMU_STATUS_FLAGS, s ? 0 : EMU_ZF);
    return EMU_EX_NEXT;
}

// ---- byte order ----

u64 bswap_n(u64 v, u32 size) {
    v = __builtin_bswap64(v);
    return size >= 8 ? v : v >> (64 - size * 8);
}

// bswap r32 / r64; bswap r16 is undefined: Intel and AMD cores clear the 16-bit register.
u32 op_bswap(Emu* e, const EmuInsn* in) {
    const u32 size = in->op[0].size;
    u64 v;
    EMU_RD(&in->op[0], v);
    EMU_WR(&in->op[0], size == 2 ? 0 : bswap_n(v, size));
    return EMU_EX_NEXT;
}

// movbe r, m / movbe m, r: load / store with the bytes reversed; no flags.
u32 op_movbe(Emu* e, const EmuInsn* in) {
    u64 v;
    EMU_RD(&in->op[1], v);
    EMU_WR(&in->op[0], bswap_n(v, in->op[0].size));
    return EMU_EX_NEXT;
}

// ---- crc32 (CRC-32C, Castagnoli polynomial, bit-reflected, no pre / post inversion) ----

struct CrcTable {
    u32 t[256];
    constexpr CrcTable() : t() {
        for (u32 i = 0; i < 256; ++i) {
            u32 c = i;
            for (u32 k = 0; k < 8; ++k) c = (c >> 1) ^ (0x82F63B78u & (0u - (c & 1)));
            t[i] = c;
        }
    }
};
constexpr CrcTable s_crc;

u32 op_crc32(Emu* e, const EmuInsn* in) {
    u64 a, s;
    EMU_RD(&in->op[0], a);
    EMU_RD(&in->op[1], s);
    u32 c = (u32)a;
    for (u32 i = 0; i < in->op[1].size; ++i) c = (c >> 8) ^ s_crc.t[(c ^ (u32)(s >> (i * 8))) & 0xFF];
    // the destination is written as 32 bits (zero-extended) for both the r32 and r64 forms
    e->cpu.gpr[in->op[0].reg] = c;
    return EMU_EX_NEXT;
}

// ---- adcx / adox: add with carry through CF (adcx) or OF (adox) only ----

u32 op_adcx(Emu* e, const EmuInsn* in) {
    const u64 flag = in->aux;
    const u32 size = in->op[0].size;
    u64 a, b;
    EMU_RD(&in->op[0], a);
    EMU_RD(&in->op[1], b);
    const u64 c = emu_flag(&e->cpu, flag) ? 1 : 0;
    const u64 m = emu_mask(size);
    const u64 r = (a + b + c) & m;
    const bool out = c ? r <= a : r < a;
    EMU_WR(&in->op[0], r);
    emu_flags_put(&e->cpu, flag, out ? flag : 0);
    return EMU_EX_NEXT;
}

// ---- flag instructions ----

constexpr u64 RF = 1ull << 16, VM = 1ull << 17, NT = 1ull << 14;
// popf at CPL 3 with IOPL 0 changes these (IF, IOPL, VIF, VIP, VM are kept; RF is cleared).
constexpr u64 POPF_MASK = EMU_STATUS_FLAGS | EMU_TF | EMU_DF | NT | EMU_AC | EMU_ID;

u32 op_lahf(Emu* e, const EmuInsn*) {
    const u64 ah = (e->cpu.rflags & (EMU_SF | EMU_ZF | EMU_AF | EMU_PF | EMU_CF)) | EMU_FLAGS_FIXED;
    e->cpu.gpr[EMU_RAX] = (e->cpu.gpr[EMU_RAX] & ~0xFF00ull) | (ah << 8);
    return EMU_EX_NEXT;
}

u32 op_sahf(Emu* e, const EmuInsn*) {
    const u64 ah = (e->cpu.gpr[EMU_RAX] >> 8) & 0xFF;
    emu_flags_put(&e->cpu, EMU_SF | EMU_ZF | EMU_AF | EMU_PF | EMU_CF, ah);
    return EMU_EX_NEXT;
}

// pushfq / pushf (66): the image has RF and VM cleared.
u32 op_pushf(Emu* e, const EmuInsn* in) {
    const u32 size = in->osize == 2 ? 2 : 8;
    if (!emu_push(e, e->cpu.rflags & ~(RF | VM), size)) return emu_fault_mem(e);
    return EMU_EX_NEXT;
}

// popfq / popf (66, low 16 bits only). TF is stored; single-step traps are the run loop's (not modelled yet).
u32 op_popf(Emu* e, const EmuInsn* in) {
    const u32 size = in->osize == 2 ? 2 : 8;
    u64 v;
    if (!emu_pop(e, &v, size)) return emu_fault_mem(e);
    const u64 mask = POPF_MASK & emu_mask(size);
    e->cpu.rflags = ((e->cpu.rflags & ~mask & ~RF) | (v & mask)) | EMU_FLAGS_FIXED;
    if (e->cpu.rflags & EMU_TF) e->attention = 1;   // end the block: single stepping starts at the next instruction
    return EMU_EX_NEXT;
}

// clc stc cmc cld std (aux: 0 clear / 1 set / 2 complement, flag in the upper bits)
u32 op_flagop(Emu* e, const EmuInsn* in) {
    const u64 f = in->aux >> 2;
    switch (in->aux & 3) {
        case 0: e->cpu.rflags &= ~f; break;
        case 1: e->cpu.rflags |= f; break;
        default: e->cpu.rflags ^= f; break;
    }
    return EMU_EX_NEXT;
}

constexpr u32 flagop(u64 flag, u32 how) { return (u32)(flag << 2) | how; }

const EmuOpRow s_bits_rows[] = {
    { ZYDIS_MNEMONIC_BT, op_bt, BT_TEST },
    { ZYDIS_MNEMONIC_BTS, op_bt, BT_SET },
    { ZYDIS_MNEMONIC_BTR, op_bt, BT_RESET },
    { ZYDIS_MNEMONIC_BTC, op_bt, BT_COMPLEMENT },
    { ZYDIS_MNEMONIC_BSF, op_bsf },
    { ZYDIS_MNEMONIC_BSR, op_bsf },
    { ZYDIS_MNEMONIC_TZCNT, op_xzcnt },
    { ZYDIS_MNEMONIC_LZCNT, op_xzcnt },
    { ZYDIS_MNEMONIC_POPCNT, op_popcnt },
    { ZYDIS_MNEMONIC_BSWAP, op_bswap },
    { ZYDIS_MNEMONIC_MOVBE, op_movbe },
    { ZYDIS_MNEMONIC_CRC32, op_crc32 },
    { ZYDIS_MNEMONIC_ADCX, op_adcx, (u32)EMU_CF },
    { ZYDIS_MNEMONIC_ADOX, op_adcx, (u32)EMU_OF },
    { ZYDIS_MNEMONIC_LAHF, op_lahf },
    { ZYDIS_MNEMONIC_SAHF, op_sahf },
    { ZYDIS_MNEMONIC_PUSHF, op_pushf },
    { ZYDIS_MNEMONIC_PUSHFQ, op_pushf },
    { ZYDIS_MNEMONIC_POPF, op_popf },
    { ZYDIS_MNEMONIC_POPFQ, op_popf },
    { ZYDIS_MNEMONIC_CLC, op_flagop, flagop(EMU_CF, 0) },
    { ZYDIS_MNEMONIC_STC, op_flagop, flagop(EMU_CF, 1) },
    { ZYDIS_MNEMONIC_CMC, op_flagop, flagop(EMU_CF, 2) },
    { ZYDIS_MNEMONIC_CLD, op_flagop, flagop(EMU_DF, 0) },
    { ZYDIS_MNEMONIC_STD, op_flagop, flagop(EMU_DF, 1) },
};

}  // namespace

EMU_OPS_REGISTER(s_bits_rows);
