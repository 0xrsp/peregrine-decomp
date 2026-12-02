// First instruction set of the emulator core (proves the framework end to end; docs/notes/emu-core.md lists it):
// mov movzx movsx movsxd lea add sub and or xor cmp test inc dec neg not push pop call ret jmp jcc nop endbr pause
// xchg cmovcc setcc syscall int3 int int1 ud0 ud1 ud2 hlt.
#include "emu/emu_ops.h"

namespace {

// ---- data movement ----

u32 op_mov(Emu* e, const EmuInsn* in) {
    u64 v;
    EMU_RD(&in->op[1], v);
    EMU_WR(&in->op[0], v);
    return EMU_EX_NEXT;
}

u32 op_movzx(Emu* e, const EmuInsn* in) {
    u64 v;
    EMU_RD(&in->op[1], v);
    EMU_WR(&in->op[0], v);
    return EMU_EX_NEXT;
}

u32 op_movsx(Emu* e, const EmuInsn* in) {
    u64 v;
    EMU_RD(&in->op[1], v);
    EMU_WR(&in->op[0], emu_sext(v, in->op[1].size));
    return EMU_EX_NEXT;
}

u32 op_lea(Emu* e, const EmuInsn* in) {
    EMU_WR(&in->op[0], emu_ea(e, &in->op[1]));
    return EMU_EX_NEXT;
}

u32 op_xchg(Emu* e, const EmuInsn* in) {
    u64 a, b;
    EMU_RD(&in->op[0], a);
    EMU_RD(&in->op[1], b);
    // Memory operand first so a fault leaves registers untouched (xchg with memory is implicitly locked: atomic here
    // because guest threads never run concurrently).
    if (in->op[1].kind == EMU_OPK_MEM) {
        EMU_WR(&in->op[1], a);
        EMU_WR(&in->op[0], b);
    } else {
        EMU_WR(&in->op[0], b);
        EMU_WR(&in->op[1], a);
    }
    return EMU_EX_NEXT;
}

u32 op_cmov(Emu* e, const EmuInsn* in) {
    u64 v;
    EMU_RD(&in->op[1], v);                              // read (and fault) even when the condition is false
    if (emu_cond(&e->cpu, in->aux)) EMU_WR(&in->op[0], v);
    else if (in->op[0].size == 4) e->cpu.gpr[in->op[0].reg] = (u32)e->cpu.gpr[in->op[0].reg];   // 64-bit mode: zero-extends anyway
    return EMU_EX_NEXT;
}

u32 op_setcc(Emu* e, const EmuInsn* in) {
    EMU_WR(&in->op[0], emu_cond(&e->cpu, in->aux) ? 1 : 0);
    return EMU_EX_NEXT;
}

u32 op_nop(Emu*, const EmuInsn*) { return EMU_EX_NEXT; }

// ---- arithmetic / logic (aux = operation) ----

enum AluOp : u32 { ALU_ADD, ALU_SUB, ALU_AND, ALU_OR, ALU_XOR, ALU_CMP, ALU_TEST };

u32 op_alu(Emu* e, const EmuInsn* in) {
    u64 a, b;
    EMU_RD(&in->op[0], a);
    EMU_RD(&in->op[1], b);
    const u32 size = in->op[0].size;
    u64 r;
    switch (in->aux) {
        case ALU_ADD: r = a + b; break;
        case ALU_SUB: case ALU_CMP: r = a - b; break;
        case ALU_AND: case ALU_TEST: r = a & b; break;
        case ALU_OR: r = a | b; break;
        default: r = a ^ b; break;
    }
    if (in->aux != ALU_CMP && in->aux != ALU_TEST) EMU_WR(&in->op[0], r);
    switch (in->aux) {
        case ALU_ADD: emu_flags_add(&e->cpu, a, b, r, size); break;
        case ALU_SUB: case ALU_CMP: emu_flags_sub(&e->cpu, a, b, r, size); break;
        default: emu_flags_logic(&e->cpu, r, size); break;
    }
    return EMU_EX_NEXT;
}

u32 op_inc(Emu* e, const EmuInsn* in) {
    u64 a;
    EMU_RD(&in->op[0], a);
    EMU_WR(&in->op[0], a + 1);
    emu_flags_inc(&e->cpu, a, a + 1, in->op[0].size);
    return EMU_EX_NEXT;
}

u32 op_dec(Emu* e, const EmuInsn* in) {
    u64 a;
    EMU_RD(&in->op[0], a);
    EMU_WR(&in->op[0], a - 1);
    emu_flags_dec(&e->cpu, a, a - 1, in->op[0].size);
    return EMU_EX_NEXT;
}

u32 op_neg(Emu* e, const EmuInsn* in) {
    u64 a;
    EMU_RD(&in->op[0], a);
    EMU_WR(&in->op[0], 0 - a);
    emu_flags_sub(&e->cpu, 0, a, 0 - a, in->op[0].size);
    return EMU_EX_NEXT;
}

u32 op_not(Emu* e, const EmuInsn* in) {
    u64 a;
    EMU_RD(&in->op[0], a);
    EMU_WR(&in->op[0], ~a);
    return EMU_EX_NEXT;
}

// ---- stack ----

u32 op_push(Emu* e, const EmuInsn* in) {
    u64 v;
    EMU_RD(&in->op[0], v);
    if (!emu_push(e, v, in->osize)) return emu_fault_mem(e);
    return EMU_EX_NEXT;
}

u32 op_pop(Emu* e, const EmuInsn* in) {
    const u32 size = in->osize;
    const u64 sp = e->cpu.gpr[EMU_RSP];
    u64 v;
    if (!emu_load(e, sp, size, &v)) return emu_fault_mem(e);
    // pop [rsp + x]: the address is computed after rsp moves; pop rsp: the loaded value wins.
    e->cpu.gpr[EMU_RSP] = sp + size;
    if (!emu_wr(e, &in->op[0], v)) {
        e->cpu.gpr[EMU_RSP] = sp;
        return emu_fault_mem(e);
    }
    return EMU_EX_NEXT;
}

// ---- control flow ----

u32 op_jmp(Emu* e, const EmuInsn* in) {
    u64 t;
    EMU_RD(&in->op[0], t);
    e->cpu.rip = t;
    return EMU_EX_JUMP;
}

u32 op_jcc(Emu* e, const EmuInsn* in) {
    if (!emu_cond(&e->cpu, in->aux)) return EMU_EX_NEXT;
    e->cpu.rip = (u64)in->op[0].val;
    return EMU_EX_JUMP;
}

u32 op_call(Emu* e, const EmuInsn* in) {
    u64 t;
    EMU_RD(&in->op[0], t);
    if (!emu_push(e, emu_next(in), 8)) return emu_fault_mem(e);
    e->cpu.rip = t;
    return EMU_EX_JUMP;
}

u32 op_ret(Emu* e, const EmuInsn* in) {
    u64 t;
    if (!emu_load(e, e->cpu.gpr[EMU_RSP], 8, &t)) return emu_fault_mem(e);
    e->cpu.gpr[EMU_RSP] += 8 + (in->opcount ? (u64)in->op[0].val & 0xFFFF : 0);
    e->cpu.rip = t;
    return EMU_EX_JUMP;
}

// ---- traps / system ----

u32 op_syscall(Emu* e, const EmuInsn* in) {
    const u64 next = emu_next(in);
    e->cpu.gpr[EMU_RCX] = next;
    e->cpu.gpr[EMU_R11] = e->cpu.rflags & ~0x10000ull;     // RF is cleared in the saved copy
    e->cpu.rip = next;
    if (e->syscall_hook) {
        const u32 r = e->syscall_hook(e, e->syscall_user);
        if (r == EMU_HOOK_CONTINUE && !e->stop_pending) return EMU_EX_JUMP;
        if (!e->stop_pending) emu_stop_set(e, EMU_STOP_HOOK, "syscall hook stopped (rax=0x%llX)", (unsigned long long)e->cpu.gpr[EMU_RAX]);
        return EMU_EX_STOP;
    }
    emu_stop_set(e, EMU_STOP_SYSCALL, "syscall 0x%llX at 0x%llX", (unsigned long long)e->cpu.gpr[EMU_RAX], (unsigned long long)in->va);
    e->stop.rip = next;
    return EMU_EX_STOP;
}

u32 op_int3(Emu* e, const EmuInsn* in) { return emu_trap(e, in, EMU_EXC_BP); }
u32 op_int1(Emu* e, const EmuInsn* in) { return emu_trap(e, in, EMU_EXC_DB); }
u32 op_int(Emu* e, const EmuInsn* in) { return emu_trap(e, in, (u8)in->op[0].val); }
u32 op_ud(Emu* e, const EmuInsn*) { return emu_raise(e, EMU_EXC_UD); }
u32 op_hlt(Emu* e, const EmuInsn*) { return emu_raise(e, EMU_EXC_GP); }   // privileged in user mode

// ---- operand-form predicates ----

bool near_branch(const ZydisDecodedInstruction* zi, const ZydisDecodedOperand*) {
    return zi->meta.branch_type != ZYDIS_BRANCH_TYPE_FAR;
}

void setup_cc(EmuInsn* out, const ZydisDecodedInstruction* zi, const ZydisDecodedOperand*) {
    out->aux = (u32)emu_cc_of((u16)zi->mnemonic);
}

#define CC_ROWS(prefix, fn)                                                                         \
    { ZYDIS_MNEMONIC_##prefix##O, fn, 0, nullptr, setup_cc }, { ZYDIS_MNEMONIC_##prefix##NO, fn, 0, nullptr, setup_cc },     \
    { ZYDIS_MNEMONIC_##prefix##B, fn, 0, nullptr, setup_cc }, { ZYDIS_MNEMONIC_##prefix##NB, fn, 0, nullptr, setup_cc },     \
    { ZYDIS_MNEMONIC_##prefix##Z, fn, 0, nullptr, setup_cc }, { ZYDIS_MNEMONIC_##prefix##NZ, fn, 0, nullptr, setup_cc },     \
    { ZYDIS_MNEMONIC_##prefix##BE, fn, 0, nullptr, setup_cc }, { ZYDIS_MNEMONIC_##prefix##NBE, fn, 0, nullptr, setup_cc },   \
    { ZYDIS_MNEMONIC_##prefix##S, fn, 0, nullptr, setup_cc }, { ZYDIS_MNEMONIC_##prefix##NS, fn, 0, nullptr, setup_cc },     \
    { ZYDIS_MNEMONIC_##prefix##P, fn, 0, nullptr, setup_cc }, { ZYDIS_MNEMONIC_##prefix##NP, fn, 0, nullptr, setup_cc },     \
    { ZYDIS_MNEMONIC_##prefix##L, fn, 0, nullptr, setup_cc }, { ZYDIS_MNEMONIC_##prefix##NL, fn, 0, nullptr, setup_cc },     \
    { ZYDIS_MNEMONIC_##prefix##LE, fn, 0, nullptr, setup_cc }, { ZYDIS_MNEMONIC_##prefix##NLE, fn, 0, nullptr, setup_cc }

const EmuOpRow s_core_rows[] = {
    { ZYDIS_MNEMONIC_MOV, op_mov },
    { ZYDIS_MNEMONIC_MOVZX, op_movzx },
    { ZYDIS_MNEMONIC_MOVSX, op_movsx },
    { ZYDIS_MNEMONIC_MOVSXD, op_movsx },
    { ZYDIS_MNEMONIC_LEA, op_lea },
    { ZYDIS_MNEMONIC_XCHG, op_xchg },
    { ZYDIS_MNEMONIC_NOP, op_nop },
    { ZYDIS_MNEMONIC_ENDBR64, op_nop },
    { ZYDIS_MNEMONIC_ENDBR32, op_nop },
    { ZYDIS_MNEMONIC_PAUSE, op_nop },
    { ZYDIS_MNEMONIC_ADD, op_alu, ALU_ADD },
    { ZYDIS_MNEMONIC_SUB, op_alu, ALU_SUB },
    { ZYDIS_MNEMONIC_AND, op_alu, ALU_AND },
    { ZYDIS_MNEMONIC_OR, op_alu, ALU_OR },
    { ZYDIS_MNEMONIC_XOR, op_alu, ALU_XOR },
    { ZYDIS_MNEMONIC_CMP, op_alu, ALU_CMP },
    { ZYDIS_MNEMONIC_TEST, op_alu, ALU_TEST },
    { ZYDIS_MNEMONIC_INC, op_inc },
    { ZYDIS_MNEMONIC_DEC, op_dec },
    { ZYDIS_MNEMONIC_NEG, op_neg },
    { ZYDIS_MNEMONIC_NOT, op_not },
    { ZYDIS_MNEMONIC_PUSH, op_push },
    { ZYDIS_MNEMONIC_POP, op_pop },
    { ZYDIS_MNEMONIC_JMP, op_jmp, 0, near_branch },
    { ZYDIS_MNEMONIC_CALL, op_call, 0, near_branch },
    { ZYDIS_MNEMONIC_RET, op_ret, 0, near_branch },
    CC_ROWS(J, op_jcc),
    CC_ROWS(SET, op_setcc),
    CC_ROWS(CMOV, op_cmov),
    { ZYDIS_MNEMONIC_SYSCALL, op_syscall },
    { ZYDIS_MNEMONIC_INT3, op_int3 },
    { ZYDIS_MNEMONIC_INT1, op_int1 },
    { ZYDIS_MNEMONIC_INT, op_int },
    { ZYDIS_MNEMONIC_UD0, op_ud },
    { ZYDIS_MNEMONIC_UD1, op_ud },
    { ZYDIS_MNEMONIC_UD2, op_ud },
    { ZYDIS_MNEMONIC_HLT, op_hlt },
};

}  // namespace

EMU_OPS_REGISTER(s_core_rows);
