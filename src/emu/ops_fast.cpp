// Specialized handlers for the most frequent operand forms (docs/notes/emu-verify.md "speed"): the block decoder
// swaps the generic handler of mov / add sub and or xor cmp test / inc dec / lea / movzx / push / pop for one with the
// operand kinds and size fixed at compile time (no operand-kind switches, no size masks computed at run time).
// Semantics are exactly the generic handlers' (same flag helpers, same fault order: memory before registers), and
// every differential test runs through them (the harness executes the decoded blocks).
#include "emu/emu_ops.h"

namespace {

enum FastKind : u32 { K_R, K_I, K_M };     // operand: GPR (not ah..bh), immediate, plain memory

// Plain memory operand: no fs / gs, no 32-bit addressing (checked by the picker), so the address is base + index *
// scale + disp (rip-relative operands carry the absolute address in disp).
inline u64 fast_ea(const Emu* e, const EmuOp* o) {
    u64 a = (u64)o->val;
    if (o->base != EMU_NOREG) a += e->cpu.gpr[o->base];
    if (o->index != EMU_NOREG) a += e->cpu.gpr[o->index] * o->scale;
    return a;
}

template <u32 SIZE>
inline void put_gpr(Emu* e, u8 r, u64 v) {
    if (SIZE == 8) e->cpu.gpr[r] = v;
    else e->cpu.gpr[r] = (u32)v;
}

// ---- mov ----

template <u32 SIZE, u32 SK>
u32 f_mov_r(Emu* e, const EmuInsn* in) {
    u64 v;
    if (SK == K_R) v = e->cpu.gpr[in->op[1].reg];
    else if (SK == K_I) v = (u64)in->op[1].val;
    else if (!emu_mem_read(&e->mem, fast_ea(e, &in->op[1]), &(v = 0), SIZE)) return emu_fault_mem(e);
    put_gpr<SIZE>(e, in->op[0].reg, v);
    return EMU_EX_NEXT;
}

template <u32 SIZE, u32 SK>
u32 f_mov_m(Emu* e, const EmuInsn* in) {
    const u64 v = SK == K_R ? e->cpu.gpr[in->op[1].reg] : (u64)in->op[1].val;
    if (!emu_mem_write(&e->mem, fast_ea(e, &in->op[0]), &v, SIZE)) return emu_fault_mem(e);
    return EMU_EX_NEXT;
}

// movzx r32 / r64, r/m8 / r/m16 (SRC bytes)
template <u32 SRC, u32 SK>
u32 f_movzx(Emu* e, const EmuInsn* in) {
    u64 v = 0;
    if (SK == K_R) v = e->cpu.gpr[in->op[1].reg] & emu_mask(SRC);
    else if (!emu_mem_read(&e->mem, fast_ea(e, &in->op[1]), &v, SRC)) return emu_fault_mem(e);
    e->cpu.gpr[in->op[0].reg] = v;
    return EMU_EX_NEXT;
}

template <u32 SIZE>
u32 f_lea(Emu* e, const EmuInsn* in) {
    put_gpr<SIZE>(e, in->op[0].reg, fast_ea(e, &in->op[1]));
    return EMU_EX_NEXT;
}

// ---- add sub and or xor cmp test ----

enum FastAlu : u32 { A_ADD, A_SUB, A_AND, A_OR, A_XOR, A_CMP, A_TEST };

template <u32 OP, u32 SIZE, u32 DK, u32 SK>
u32 f_alu(Emu* e, const EmuInsn* in) {
    constexpr u64 M = SIZE == 8 ? ~0ull : 0xFFFFFFFFull;
    constexpr bool WRITES = OP != A_CMP && OP != A_TEST;
    u64 a = 0, b = 0, va = 0;
    if (DK == K_R) {
        a = e->cpu.gpr[in->op[0].reg] & M;
    } else {
        va = fast_ea(e, &in->op[0]);
        const bool ok = WRITES ? emu_mem_read_rmw(&e->mem, va, &a, SIZE) : emu_mem_read(&e->mem, va, &a, SIZE);
        if (!ok) return emu_fault_mem(e);
    }
    if (SK == K_R) b = e->cpu.gpr[in->op[1].reg] & M;
    else if (SK == K_I) b = (u64)in->op[1].val & M;
    else if (!emu_mem_read(&e->mem, fast_ea(e, &in->op[1]), &b, SIZE)) return emu_fault_mem(e);
    u64 r;
    switch (OP) {
        case A_ADD: r = a + b; break;
        case A_SUB: case A_CMP: r = a - b; break;
        case A_AND: case A_TEST: r = a & b; break;
        case A_OR: r = a | b; break;
        default: r = a ^ b; break;
    }
    r &= M;
    if (WRITES) {
        if (DK == K_M) {
            if (!emu_mem_write(&e->mem, va, &r, SIZE)) return emu_fault_mem(e);
        } else {
            e->cpu.gpr[in->op[0].reg] = r;      // 32-bit results zero-extend: r is masked
        }
    }
    switch (OP) {
        case A_ADD: emu_flags_add(&e->cpu, a, b, r, SIZE); break;
        case A_SUB: case A_CMP: emu_flags_sub(&e->cpu, a, b, r, SIZE); break;
        default: emu_flags_logic(&e->cpu, r, SIZE); break;
    }
    return EMU_EX_NEXT;
}

// inc / dec r32 / r64
template <bool INC, u32 SIZE>
u32 f_incdec(Emu* e, const EmuInsn* in) {
    constexpr u64 M = SIZE == 8 ? ~0ull : 0xFFFFFFFFull;
    const u8 reg = in->op[0].reg;
    const u64 a = e->cpu.gpr[reg] & M;
    const u64 r = (INC ? a + 1 : a - 1) & M;
    e->cpu.gpr[reg] = r;
    if (INC) emu_flags_inc(&e->cpu, a, r, SIZE);
    else emu_flags_dec(&e->cpu, a, r, SIZE);
    return EMU_EX_NEXT;
}

// shl / shr / sar r32 / r64 by an immediate (or the implicit 1), as ops_alu.cpp's op_shift: count masked, a zero count
// changes no flag but still zero-extends a 32-bit register.
enum FastShift : u32 { S_SHL, S_SHR, S_SAR };

template <u32 OP, u32 SIZE>
u32 f_shift(Emu* e, const EmuInsn* in) {
    constexpr u64 M = SIZE == 8 ? ~0ull : 0xFFFFFFFFull;
    const u8 reg = in->op[0].reg;
    const u64 a = e->cpu.gpr[reg] & M;
    const u32 count = (u32)(in->opcount > 1 ? (u64)in->op[1].val : 1) & (SIZE == 8 ? 63 : 31);
    if (!count) {
        e->cpu.gpr[reg] = a;
        return EMU_EX_NEXT;
    }
    u64 r;
    if (OP == S_SHL) r = (a << count) & M;
    else if (OP == S_SHR) r = a >> count;
    else r = (u64)((i64)emu_sext(a, SIZE) >> count) & M;
    e->cpu.gpr[reg] = r;
    if (OP == S_SHL) emu_flags_shl(&e->cpu, a, count, r, SIZE);
    else if (OP == S_SHR) emu_flags_shr(&e->cpu, a, count, r, SIZE);
    else emu_flags_sar(&e->cpu, a, count, r, SIZE);
    return EMU_EX_NEXT;
}

// jcc with the condition fixed (no switch on the condition code at run time)
template <u32 CC>
u32 f_jcc(Emu* e, const EmuInsn* in) {
    if (!emu_cond(&e->cpu, CC)) return EMU_EX_NEXT;
    e->cpu.rip = (u64)in->op[0].val;
    return EMU_EX_JUMP;
}

const EmuOpFn s_jcc[16] = { f_jcc<0>, f_jcc<1>, f_jcc<2>, f_jcc<3>, f_jcc<4>, f_jcc<5>, f_jcc<6>, f_jcc<7>,
                            f_jcc<8>, f_jcc<9>, f_jcc<10>, f_jcc<11>, f_jcc<12>, f_jcc<13>, f_jcc<14>, f_jcc<15> };

// push / pop r64 (pop rsp keeps the generic handler)
u32 f_push_r64(Emu* e, const EmuInsn* in) {
    if (!emu_push(e, e->cpu.gpr[in->op[0].reg], 8)) return emu_fault_mem(e);
    return EMU_EX_NEXT;
}

u32 f_pop_r64(Emu* e, const EmuInsn* in) {
    u64 v;
    if (!emu_mem_read(&e->mem, e->cpu.gpr[EMU_RSP], &v, 8)) return emu_fault_mem(e);
    e->cpu.gpr[EMU_RSP] += 8;
    e->cpu.gpr[in->op[0].reg] = v;
    return EMU_EX_NEXT;
}

// ---- picking ----

u32 kind_of(const EmuOp* o) {
    switch (o->kind) {
        case EMU_OPK_GPR: return K_R;
        case EMU_OPK_IMM: return K_I;
        case EMU_OPK_MEM: return (o->seg == EMU_NOSEG && !(o->flags & (EMU_OPF_ADDR32 | EMU_OPF_AGEN))) ? K_M : 99;
        default: return 99;
    }
}

template <u32 OP, u32 SIZE>
EmuOpFn pick_alu_sized(u32 dk, u32 sk) {
    if (dk == K_R && sk == K_R) return f_alu<OP, SIZE, K_R, K_R>;
    if (dk == K_R && sk == K_I) return f_alu<OP, SIZE, K_R, K_I>;
    if (dk == K_R && sk == K_M) return f_alu<OP, SIZE, K_R, K_M>;
    if (dk == K_M && sk == K_R) return f_alu<OP, SIZE, K_M, K_R>;
    if (dk == K_M && sk == K_I) return f_alu<OP, SIZE, K_M, K_I>;
    return nullptr;
}

template <u32 OP>
EmuOpFn pick_alu(u32 size, u32 dk, u32 sk) {
    return size == 8 ? pick_alu_sized<OP, 8>(dk, sk) : size == 4 ? pick_alu_sized<OP, 4>(dk, sk) : nullptr;
}

}  // namespace

EmuOpFn emu_fast_pick(const EmuInsn* in) {
    if (in->opcount < 1) return nullptr;
    const EmuOp* a = &in->op[0];
    const EmuOp* b = in->opcount > 1 ? &in->op[1] : nullptr;
    const u32 ka = kind_of(a), kb = b ? kind_of(b) : 99;
    const u32 size = a->size;
    switch (in->mnemonic) {
        case ZYDIS_MNEMONIC_MOV:
            if (in->opcount != 2 || (size != 4 && size != 8) || b->size != size) return nullptr;
            if (ka == K_R) {
                if (kb == K_R) return size == 8 ? f_mov_r<8, K_R> : f_mov_r<4, K_R>;
                if (kb == K_I) return size == 8 ? f_mov_r<8, K_I> : f_mov_r<4, K_I>;
                if (kb == K_M) return size == 8 ? f_mov_r<8, K_M> : f_mov_r<4, K_M>;
            } else if (ka == K_M) {
                if (kb == K_R) return size == 8 ? f_mov_m<8, K_R> : f_mov_m<4, K_R>;
                if (kb == K_I) return size == 8 ? f_mov_m<8, K_I> : f_mov_m<4, K_I>;
            }
            return nullptr;
        case ZYDIS_MNEMONIC_MOVZX:
            if (in->opcount != 2 || ka != K_R || (size != 4 && size != 8) || (kb != K_R && kb != K_M)) return nullptr;
            if (b->size == 1) return kb == K_R ? f_movzx<1, K_R> : f_movzx<1, K_M>;
            if (b->size == 2) return kb == K_R ? f_movzx<2, K_R> : f_movzx<2, K_M>;
            return nullptr;
        case ZYDIS_MNEMONIC_LEA:
            if (in->opcount != 2 || ka != K_R || b->kind != EMU_OPK_MEM || (b->flags & EMU_OPF_ADDR32) || b->seg != EMU_NOSEG)
                return nullptr;
            return size == 8 ? f_lea<8> : size == 4 ? f_lea<4> : nullptr;
        case ZYDIS_MNEMONIC_INC: case ZYDIS_MNEMONIC_DEC:
            if (in->opcount != 1 || ka != K_R || (size != 4 && size != 8)) return nullptr;
            if (in->mnemonic == ZYDIS_MNEMONIC_INC) return size == 8 ? f_incdec<true, 8> : f_incdec<true, 4>;
            return size == 8 ? f_incdec<false, 8> : f_incdec<false, 4>;
        case ZYDIS_MNEMONIC_PUSH:
            return in->opcount == 1 && ka == K_R && size == 8 && in->osize == 8 ? f_push_r64 : nullptr;
        case ZYDIS_MNEMONIC_POP:
            return in->opcount == 1 && ka == K_R && size == 8 && in->osize == 8 && a->reg != EMU_RSP ? f_pop_r64 : nullptr;
        case ZYDIS_MNEMONIC_SHL: case ZYDIS_MNEMONIC_SHR: case ZYDIS_MNEMONIC_SAR: {
            if (ka != K_R || (size != 4 && size != 8) || (in->opcount > 1 && kb != K_I) || in->opcount > 2) return nullptr;
            const bool q = size == 8;
            if (in->mnemonic == ZYDIS_MNEMONIC_SHL) return q ? f_shift<S_SHL, 8> : f_shift<S_SHL, 4>;
            if (in->mnemonic == ZYDIS_MNEMONIC_SHR) return q ? f_shift<S_SHR, 8> : f_shift<S_SHR, 4>;
            return q ? f_shift<S_SAR, 8> : f_shift<S_SAR, 4>;
        }
        default: break;
    }
    const int cc = emu_cc_of(in->mnemonic);
    if (cc >= 0 && in->mnemonic >= ZYDIS_MNEMONIC_JB && in->mnemonic <= ZYDIS_MNEMONIC_JZ && in->opcount == 1 &&
        a->kind == EMU_OPK_IMM && (u32)cc == in->aux)
        return s_jcc[cc];
    // two-operand ALU forms of 32 / 64 bits; the source has the destination's size (imm: sign-extended to it)
    if (in->opcount != 2 || (size != 4 && size != 8) || (kb != K_I && b->size != size)) return nullptr;
    switch (in->mnemonic) {
        case ZYDIS_MNEMONIC_ADD: return pick_alu<A_ADD>(size, ka, kb);
        case ZYDIS_MNEMONIC_SUB: return pick_alu<A_SUB>(size, ka, kb);
        case ZYDIS_MNEMONIC_AND: return pick_alu<A_AND>(size, ka, kb);
        case ZYDIS_MNEMONIC_OR: return pick_alu<A_OR>(size, ka, kb);
        case ZYDIS_MNEMONIC_XOR: return pick_alu<A_XOR>(size, ka, kb);
        case ZYDIS_MNEMONIC_CMP: return pick_alu<A_CMP>(size, ka, kb);
        case ZYDIS_MNEMONIC_TEST: return pick_alu<A_TEST>(size, ka, kb);
        default: return nullptr;
    }
}
