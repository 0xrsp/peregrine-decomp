// Control flow and stack frames beyond the core's near jmp / call / ret / jcc (docs/notes/emu-flow.md): jrcxz /
// jecxz, loop / loope / loopne, enter / leave, far ret / jmp / call and iretq to the same code segment.
#include "emu/emu_ops.h"

namespace {

// Count register of loop / jrcxz: rcx, or ecx with a 0x67 prefix (writes zero the upper half: a 32-bit GPR write).
u64 count_get(const Emu* e, u32 asize) { return asize == 4 ? (u32)e->cpu.gpr[EMU_RCX] : e->cpu.gpr[EMU_RCX]; }

// ---- jrcxz / jecxz / loop ----

u32 op_jrcxz(Emu* e, const EmuInsn* in) {
    if (count_get(e, in->asize)) return EMU_EX_NEXT;
    e->cpu.rip = (u64)in->op[0].val;
    return EMU_EX_JUMP;
}

enum LoopKind : u32 { LOOP_ANY, LOOP_E, LOOP_NE };

u32 op_loop(Emu* e, const EmuInsn* in) {
    const u64 c = count_get(e, in->asize) - 1;          // no flags change
    if (in->asize == 4) e->cpu.gpr[EMU_RCX] = (u32)c;
    else e->cpu.gpr[EMU_RCX] = c;
    bool take = (in->asize == 4 ? (u32)c : c) != 0;
    if (in->aux == LOOP_E) take = take && emu_flag(&e->cpu, EMU_ZF);
    else if (in->aux == LOOP_NE) take = take && !emu_flag(&e->cpu, EMU_ZF);
    if (!take) return EMU_EX_NEXT;
    e->cpu.rip = (u64)in->op[0].val;
    return EMU_EX_JUMP;
}

// ---- enter / leave ----

// enter alloc, level (Intel SDM "ENTER"): push rbp; with a nesting level, copy level-1 frame pointers from the old
// frame and push the new frame pointer; rbp = frame, rsp -= alloc. Every store happens before a register changes, so
// a fault leaves the registers as they were (the instruction restarts).
u32 op_enter(Emu* e, const EmuInsn* in) {
    const u32 os = in->osize == 2 ? 2 : 8;
    const u64 alloc = (u64)in->op[0].val & 0xFFFF;
    const u32 level = (u32)in->op[1].val & 31;
    u64 sp = e->cpu.gpr[EMU_RSP] - os;
    u64 bp = e->cpu.gpr[EMU_RBP];
    // The final stack pointer is probed for writing first (observed on the host: enter 0xFFFF, 0 off the end of the
    // stack faults at the new rsp before anything moves).
    const u64 final_sp = sp - (level ? (u64)level * os : 0) - alloc;
    u64 probe;
    if (!emu_mem_read_rmw(&e->mem, final_sp, &probe, 1)) return emu_fault_mem(e);
    if (!emu_store(e, sp, os, bp)) return emu_fault_mem(e);
    const u64 frame = sp;
    if (level) {
        for (u32 i = 1; i < level; ++i) {
            bp -= os;
            u64 v;
            if (!emu_load(e, bp, os, &v)) return emu_fault_mem(e);
            sp -= os;
            if (!emu_store(e, sp, os, v)) return emu_fault_mem(e);
        }
        sp -= os;
        if (!emu_store(e, sp, os, frame)) return emu_fault_mem(e);
    }
    emu_gpr_set(&e->cpu, EMU_RBP, os, frame);
    e->cpu.gpr[EMU_RSP] = sp - alloc;
    return EMU_EX_NEXT;
}

// leave: rsp = rbp; pop rbp (pop bp with 0x66).
u32 op_leave(Emu* e, const EmuInsn* in) {
    const u32 os = in->osize == 2 ? 2 : 8;
    const u64 sp = e->cpu.gpr[EMU_RBP];
    u64 v;
    if (!emu_load(e, sp, os, &v)) return emu_fault_mem(e);
    e->cpu.gpr[EMU_RSP] = sp + os;
    emu_gpr_set(&e->cpu, EMU_RBP, os, v);
    return EMU_EX_NEXT;
}

// ---- far transfers (same code segment only) ----

// A far transfer to another code segment would switch modes (0x23: 32-bit compatibility code, "heaven's gate"),
// which the emulator does not model: stop at the instruction and say so.
u32 mode_switch(Emu* e, const EmuInsn* in, u64 cs) {
    emu_stop_set(e, EMU_STOP_UNIMPLEMENTED, "%s to code segment 0x%llX at 0x%llX (mode switch not emulated)",
                 emu_mnemonic_name(in->mnemonic), (unsigned long long)cs, (unsigned long long)in->va);
    e->stop.mnemonic = in->mnemonic;
    return EMU_EX_STOP_HERE;
}

// Far return: pop rip, pop cs (each operand-size wide; 32-bit by default in 64-bit mode), then release imm16 bytes.
u32 op_retf(Emu* e, const EmuInsn* in) {
    const u32 os = in->osize ? in->osize : 4;
    const u64 sp = e->cpu.gpr[EMU_RSP];
    u64 rip, cs;
    if (!emu_load(e, sp, os, &rip) || !emu_load(e, sp + os, os, &cs)) return emu_fault_mem(e);
    cs &= 0xFFFF;
    if (cs != e->cpu.seg[EMU_CS]) return mode_switch(e, in, cs);
    e->cpu.gpr[EMU_RSP] = sp + 2 * os + (in->opcount ? (u64)in->op[0].val & 0xFFFF : 0);
    e->cpu.rip = rip;
    return EMU_EX_JUMP;
}

// Far jmp / call through memory (m16:16 / m16:32 / m16:64: offset then selector).
u32 far_target(Emu* e, const EmuInsn* in, u64* off, u64* cs) {
    const EmuOp* o = &in->op[0];
    if (o->kind != EMU_OPK_MEM) return emu_raise(e, EMU_EXC_UD);
    const u32 os = o->size >= 2 ? o->size - 2 : 4;
    const u64 a = emu_ea(e, o);
    if (!emu_load(e, a, os, off) || !emu_load(e, a + os, 2, cs)) return emu_fault_mem(e);
    return EMU_EX_NEXT;
}

u32 op_jmp_far(Emu* e, const EmuInsn* in) {
    u64 off, cs;
    const u32 r = far_target(e, in, &off, &cs);
    if (r != EMU_EX_NEXT) return r;
    if (cs != e->cpu.seg[EMU_CS]) return mode_switch(e, in, cs);
    e->cpu.rip = off;
    return EMU_EX_JUMP;
}

u32 op_call_far(Emu* e, const EmuInsn* in) {
    u64 off, cs;
    const u32 r = far_target(e, in, &off, &cs);
    if (r != EMU_EX_NEXT) return r;
    if (cs != e->cpu.seg[EMU_CS]) return mode_switch(e, in, cs);
    const u32 os = in->op[0].size >= 2 ? in->op[0].size - 2 : 4;
    const u64 sp = e->cpu.gpr[EMU_RSP];
    if (!emu_store(e, sp - os, os, e->cpu.seg[EMU_CS]) || !emu_store(e, sp - 2 * os, os, emu_next(in))) return emu_fault_mem(e);
    e->cpu.gpr[EMU_RSP] = sp - 2 * os;
    e->cpu.rip = off;
    return EMU_EX_JUMP;
}

// iretq / iretd / iret at CPL 3 to the same privilege level: pop rip, cs, rflags, rsp, ss (all five in 64-bit mode).
// Only the flags user code may change are taken (IOPL = 0: IF / IOPL / VM stay).
u32 op_iret(Emu* e, const EmuInsn* in) {
    const u32 os = in->osize ? in->osize : 4;
    const u64 sp = e->cpu.gpr[EMU_RSP];
    u64 v[5];
    for (u32 i = 0; i < 5; ++i)
        if (!emu_load(e, sp + i * os, os, &v[i])) return emu_fault_mem(e);
    const u64 cs = v[1] & 0xFFFF;
    if (cs != e->cpu.seg[EMU_CS]) return mode_switch(e, in, cs);
    e->cpu.rip = v[0];
    e->cpu.rflags = (e->cpu.rflags & ~EMU_USER_FLAGS) | (v[2] & EMU_USER_FLAGS) | EMU_FLAGS_FIXED;
    e->cpu.gpr[EMU_RSP] = v[3];
    e->cpu.seg[EMU_SS] = (u16)v[4];
    return EMU_EX_JUMP;
}

bool far_branch(const ZydisDecodedInstruction* zi, const ZydisDecodedOperand*) {
    return zi->meta.branch_type == ZYDIS_BRANCH_TYPE_FAR;
}

const EmuOpRow s_flow_rows[] = {
    { ZYDIS_MNEMONIC_JRCXZ, op_jrcxz },
    { ZYDIS_MNEMONIC_JECXZ, op_jrcxz },
    { ZYDIS_MNEMONIC_LOOP, op_loop, LOOP_ANY },
    { ZYDIS_MNEMONIC_LOOPE, op_loop, LOOP_E },
    { ZYDIS_MNEMONIC_LOOPNE, op_loop, LOOP_NE },
    { ZYDIS_MNEMONIC_ENTER, op_enter },
    { ZYDIS_MNEMONIC_LEAVE, op_leave },
    { ZYDIS_MNEMONIC_RET, op_retf, 0, far_branch },
    { ZYDIS_MNEMONIC_JMP, op_jmp_far, 0, far_branch },
    { ZYDIS_MNEMONIC_CALL, op_call_far, 0, far_branch },
    { ZYDIS_MNEMONIC_IRET, op_iret },
    { ZYDIS_MNEMONIC_IRETD, op_iret },
    { ZYDIS_MNEMONIC_IRETQ, op_iret },
};

}  // namespace

EMU_OPS_REGISTER(s_flow_rows);
