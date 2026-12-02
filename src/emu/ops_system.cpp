// System-ish instructions (docs/notes/emu-flow.md): cpuid from the model in cpuid.h, rdtsc / rdtscp from the
// instruction counter, xgetbv / rdrand / rdseed gated on what cpuid reports, int n with the Windows IDT's user-callable
// vectors, privileged instructions as #GP and unreported features as #UD, fences / prefetches / cache flushes, and the
// x87 control ops CRT startup uses (fninit fnstcw fldcw fnstsw fnclex fwait; full x87 later).
#include "emu/cpuid.h"
#include "emu/emu_ops.h"

namespace {

// ---- identification / time ----

u32 op_cpuid(Emu* e, const EmuInsn*) {
    u32 r[4];
    emu_cpuid(e, (u32)e->cpu.gpr[EMU_RAX], (u32)e->cpu.gpr[EMU_RCX], r);
    e->cpu.gpr[EMU_RAX] = r[0];
    e->cpu.gpr[EMU_RBX] = r[1];
    e->cpu.gpr[EMU_RCX] = r[2];
    e->cpu.gpr[EMU_RDX] = r[3];
    return EMU_EX_NEXT;
}

// The time-stamp counter is the instruction clock (emu_tsc): deterministic, never host time.
u32 op_rdtsc(Emu* e, const EmuInsn*) {
    const u64 t = emu_tsc(e);
    e->cpu.gpr[EMU_RAX] = (u32)t;
    e->cpu.gpr[EMU_RDX] = t >> 32;
    return EMU_EX_NEXT;
}

u32 op_rdtscp(Emu* e, const EmuInsn* in) {
    if (!emu_cpu_has(e, EMU_FEAT_RDTSCP)) return emu_raise(e, EMU_EXC_UD);
    op_rdtsc(e, in);
    e->cpu.gpr[EMU_RCX] = 0;                // IA32_TSC_AUX: processor 0
    return EMU_EX_NEXT;
}

// xgetbv needs CR4.OSXSAVE, which the OS sets only when cpuid reports XSAVE (the default model doesn't: #UD).
u32 op_xgetbv(Emu* e, const EmuInsn*) {
    if (!emu_cpu_has(e, EMU_FEAT_OSXSAVE)) return emu_raise(e, EMU_EXC_UD);
    if ((u32)e->cpu.gpr[EMU_RCX] != 0) return emu_raise(e, EMU_EXC_GP);
    e->cpu.gpr[EMU_RAX] = 3;                // XCR0: x87 | SSE
    e->cpu.gpr[EMU_RDX] = 0;
    return EMU_EX_NEXT;
}

u64 mix64(u64 x) {
    x += 0x9E3779B97F4A7C15ull;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ull;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBull;
    return x ^ (x >> 31);
}

// rdrand / rdseed: only when the model reports them; values are a hash of the model's seed and the instruction count
// (reproducible runs), always "ready" (CF = 1, OF SF ZF AF PF = 0).
u32 op_rdrand(Emu* e, const EmuInsn* in) {
    const bool seed = in->mnemonic == ZYDIS_MNEMONIC_RDSEED;
    if (!emu_cpu_has(e, seed ? EMU_FEAT_RDSEED : EMU_FEAT_RDRAND)) return emu_raise(e, EMU_EXC_UD);
    const u64 v = mix64(emu_cpuid_model(e)->rand_seed ^ mix64(e->icount * 2 + (seed ? 1 : 0)));
    EMU_WR(&in->op[0], v);
    emu_flags_put(&e->cpu, EMU_STATUS_FLAGS, EMU_CF);
    return EMU_EX_NEXT;
}

// ---- cache / ordering hints ----

u32 op_nop(Emu*, const EmuInsn*) { return EMU_EX_NEXT; }

// clflush / clflushopt / clwb are checked like a byte load (#PF on an unmapped line); nothing else to do.
u32 op_clflush(Emu* e, const EmuInsn* in) {
    u64 v;
    if (in->opcount && in->op[0].kind == EMU_OPK_MEM && !emu_load(e, emu_ea(e, &in->op[0]), 1, &v)) return emu_fault_mem(e);
    return EMU_EX_NEXT;
}

// ---- interrupts / privileged ----

// int n from user mode: only gates the Windows x64 IDT opens to CPL 3 deliver; the others raise #GP with the IDT
// error code (vector * 8 + 2). 3 breakpoint, 4 overflow, 0x29 __fastfail, 0x2C assertion, 0x2D debug service
// (the personality decides what each means, e.g. 0x2D skips a byte on Windows), 0x2E the legacy system call gate:
// goes to the syscall hook like `syscall` but without touching rcx / r11.
u32 op_int(Emu* e, const EmuInsn* in) {
    const u8 v = (u8)in->op[0].val;
    switch (v) {
        case 3: case 4: case 0x29: case 0x2C: case 0x2D:
            return emu_trap(e, in, v);
        case 0x2E: {
            e->cpu.rip = emu_next(in);
            if (e->syscall_hook) {
                const u32 r = e->syscall_hook(e, e->syscall_user);
                if (r == EMU_HOOK_CONTINUE && !e->stop_pending) return EMU_EX_JUMP;
                if (!e->stop_pending)
                    emu_stop_set(e, EMU_STOP_HOOK, "syscall hook stopped (rax=0x%llX)", (unsigned long long)e->cpu.gpr[EMU_RAX]);
                return EMU_EX_STOP;
            }
            emu_stop_set(e, EMU_STOP_SYSCALL, "int 0x2E system call 0x%llX at 0x%llX", (unsigned long long)e->cpu.gpr[EMU_RAX],
                         (unsigned long long)in->va);
            e->stop.rip = e->cpu.rip;
            return EMU_EX_STOP;
        }
        default:
            return emu_raise(e, EMU_EXC_GP, (u32)v * 8 + 2);
    }
}

u32 op_gp(Emu* e, const EmuInsn*) { return emu_raise(e, EMU_EXC_GP); }
u32 op_ud(Emu* e, const EmuInsn*) { return emu_raise(e, EMU_EXC_UD); }

// mov to / from control or debug registers.
bool cr_dr_operand(const ZydisDecodedInstruction* zi, const ZydisDecodedOperand* zo) {
    for (u32 i = 0; i < zi->operand_count_visible; ++i) {
        if (zo[i].type != ZYDIS_OPERAND_TYPE_REGISTER) continue;
        const ZydisRegisterClass k = ZydisRegisterGetClass(zo[i].reg.value);
        if (k == ZYDIS_REGCLASS_CONTROL || k == ZYDIS_REGCLASS_DEBUG) return true;
    }
    return false;
}

// ---- x87 control (status word: exception flags 0-5, SF 6, ES 7, B 15) ----

u32 op_fninit(Emu* e, const EmuInsn*) {
    e->cpu.fcw = 0x37F;
    e->cpu.fsw = 0;
    return EMU_EX_NEXT;
}

u32 op_fnstcw(Emu* e, const EmuInsn* in) {
    EMU_WR(&in->op[0], e->cpu.fcw);
    return EMU_EX_NEXT;
}

u32 op_fldcw(Emu* e, const EmuInsn* in) {
    u64 v;
    EMU_RD(&in->op[0], v);
    e->cpu.fcw = (u16)((v & 0x1F3F) | 0x40);  // reserved: bit 6 reads 1, bits 7 and 13-15 read 0 (as the host shows)
    return EMU_EX_NEXT;
}

u32 op_fnstsw(Emu* e, const EmuInsn* in) {
    EMU_WR(&in->op[0], e->cpu.fsw);
    return EMU_EX_NEXT;
}

u32 op_fnclex(Emu* e, const EmuInsn*) {
    e->cpu.fsw &= (u16)~0x80FFu;
    return EMU_EX_NEXT;
}

// fwait: #MF when an unmasked x87 exception is pending (nothing sets one until the x87 arithmetic exists).
u32 op_fwait(Emu* e, const EmuInsn*) {
    if (e->cpu.fsw & ~e->cpu.fcw & 0x3F) return emu_raise(e, EMU_EXC_MF);
    return EMU_EX_NEXT;
}

const EmuOpRow s_system_rows[] = {
    { ZYDIS_MNEMONIC_CPUID, op_cpuid },
    { ZYDIS_MNEMONIC_RDTSC, op_rdtsc },
    { ZYDIS_MNEMONIC_RDTSCP, op_rdtscp },
    { ZYDIS_MNEMONIC_XGETBV, op_xgetbv },
    { ZYDIS_MNEMONIC_RDRAND, op_rdrand },
    { ZYDIS_MNEMONIC_RDSEED, op_rdrand },
    // ordering / cache hints
    { ZYDIS_MNEMONIC_LFENCE, op_nop },
    { ZYDIS_MNEMONIC_MFENCE, op_nop },
    { ZYDIS_MNEMONIC_SFENCE, op_nop },
    { ZYDIS_MNEMONIC_PREFETCH, op_nop },
    { ZYDIS_MNEMONIC_PREFETCHNTA, op_nop },
    { ZYDIS_MNEMONIC_PREFETCHT0, op_nop },
    { ZYDIS_MNEMONIC_PREFETCHT1, op_nop },
    { ZYDIS_MNEMONIC_PREFETCHT2, op_nop },
    { ZYDIS_MNEMONIC_PREFETCHW, op_nop },
    { ZYDIS_MNEMONIC_PREFETCHWT1, op_nop },
    { ZYDIS_MNEMONIC_PREFETCHIT0, op_nop },
    { ZYDIS_MNEMONIC_PREFETCHIT1, op_nop },
    // CET shadow stacks are off (no mitigation in the init block, cpuid reports no CET_SS): rdssp sits in the reserved-
    // NOP space and leaves its destination unchanged (callers preset 0 and skip incssp, e.g. ucrtbase's longjmp), the
    // other shadow-stack instructions are #UD, setssbsy / clrssbsy privileged.
    { ZYDIS_MNEMONIC_RDSSPD, op_nop }, { ZYDIS_MNEMONIC_RDSSPQ, op_nop },
    { ZYDIS_MNEMONIC_INCSSPD, op_ud }, { ZYDIS_MNEMONIC_INCSSPQ, op_ud }, { ZYDIS_MNEMONIC_SAVEPREVSSP, op_ud },
    { ZYDIS_MNEMONIC_RSTORSSP, op_ud }, { ZYDIS_MNEMONIC_WRSSD, op_ud }, { ZYDIS_MNEMONIC_WRSSQ, op_ud },
    { ZYDIS_MNEMONIC_WRUSSD, op_ud }, { ZYDIS_MNEMONIC_WRUSSQ, op_ud },
    { ZYDIS_MNEMONIC_SETSSBSY, op_gp }, { ZYDIS_MNEMONIC_CLRSSBSY, op_gp },
    { ZYDIS_MNEMONIC_CLFLUSH, op_clflush },
    { ZYDIS_MNEMONIC_CLFLUSHOPT, op_clflush },
    { ZYDIS_MNEMONIC_CLWB, op_clflush },
    // interrupts
    { ZYDIS_MNEMONIC_INT, op_int },
    // privileged at CPL 3 (IOPL 0; UMIP on: sgdt / sidt / sldt / str / smsw fault too)
    { ZYDIS_MNEMONIC_MOV, op_gp, 0, cr_dr_operand },
    { ZYDIS_MNEMONIC_CLI, op_gp }, { ZYDIS_MNEMONIC_STI, op_gp },
    { ZYDIS_MNEMONIC_IN, op_gp }, { ZYDIS_MNEMONIC_OUT, op_gp },
    { ZYDIS_MNEMONIC_INSB, op_gp }, { ZYDIS_MNEMONIC_INSW, op_gp }, { ZYDIS_MNEMONIC_INSD, op_gp },
    { ZYDIS_MNEMONIC_OUTSB, op_gp }, { ZYDIS_MNEMONIC_OUTSW, op_gp }, { ZYDIS_MNEMONIC_OUTSD, op_gp },
    { ZYDIS_MNEMONIC_LGDT, op_gp }, { ZYDIS_MNEMONIC_LIDT, op_gp }, { ZYDIS_MNEMONIC_LLDT, op_gp },
    { ZYDIS_MNEMONIC_LTR, op_gp }, { ZYDIS_MNEMONIC_LMSW, op_gp }, { ZYDIS_MNEMONIC_CLTS, op_gp },
    { ZYDIS_MNEMONIC_SGDT, op_gp }, { ZYDIS_MNEMONIC_SIDT, op_gp }, { ZYDIS_MNEMONIC_SLDT, op_gp },
    { ZYDIS_MNEMONIC_STR, op_gp }, { ZYDIS_MNEMONIC_SMSW, op_gp },
    { ZYDIS_MNEMONIC_INVD, op_gp }, { ZYDIS_MNEMONIC_WBINVD, op_gp }, { ZYDIS_MNEMONIC_INVLPG, op_gp },
    { ZYDIS_MNEMONIC_INVPCID, op_gp }, { ZYDIS_MNEMONIC_RDMSR, op_gp }, { ZYDIS_MNEMONIC_WRMSR, op_gp },
    { ZYDIS_MNEMONIC_RDPMC, op_gp }, { ZYDIS_MNEMONIC_SWAPGS, op_gp }, { ZYDIS_MNEMONIC_SYSRET, op_gp },
    { ZYDIS_MNEMONIC_SYSEXIT, op_gp }, { ZYDIS_MNEMONIC_SYSENTER, op_gp },
    // features the default model doesn't report (CR4.FSGSBASE / OSXSAVE clear, no MONITOR / WAITPKG / RDPID ...)
    { ZYDIS_MNEMONIC_MONITOR, op_ud }, { ZYDIS_MNEMONIC_MWAIT, op_ud }, { ZYDIS_MNEMONIC_UMONITOR, op_ud },
    { ZYDIS_MNEMONIC_UMWAIT, op_ud }, { ZYDIS_MNEMONIC_TPAUSE, op_ud }, { ZYDIS_MNEMONIC_SERIALIZE, op_ud },
    { ZYDIS_MNEMONIC_RDPID, op_ud }, { ZYDIS_MNEMONIC_RDFSBASE, op_ud }, { ZYDIS_MNEMONIC_RDGSBASE, op_ud },
    { ZYDIS_MNEMONIC_WRFSBASE, op_ud }, { ZYDIS_MNEMONIC_WRGSBASE, op_ud },
    { ZYDIS_MNEMONIC_XSAVE, op_ud }, { ZYDIS_MNEMONIC_XSAVE64, op_ud }, { ZYDIS_MNEMONIC_XSAVEC, op_ud },
    { ZYDIS_MNEMONIC_XSAVEC64, op_ud }, { ZYDIS_MNEMONIC_XSAVEOPT, op_ud }, { ZYDIS_MNEMONIC_XSAVEOPT64, op_ud },
    { ZYDIS_MNEMONIC_XSAVES, op_ud }, { ZYDIS_MNEMONIC_XSAVES64, op_ud }, { ZYDIS_MNEMONIC_XRSTOR, op_ud },
    { ZYDIS_MNEMONIC_XRSTOR64, op_ud }, { ZYDIS_MNEMONIC_XRSTORS, op_ud }, { ZYDIS_MNEMONIC_XRSTORS64, op_ud },
    // x87 control
    { ZYDIS_MNEMONIC_FNINIT, op_fninit },
    { ZYDIS_MNEMONIC_FNSTCW, op_fnstcw },
    { ZYDIS_MNEMONIC_FLDCW, op_fldcw },
    { ZYDIS_MNEMONIC_FNSTSW, op_fnstsw },
    { ZYDIS_MNEMONIC_FNCLEX, op_fnclex },
    { ZYDIS_MNEMONIC_FWAIT, op_fwait },
    { ZYDIS_MNEMONIC_FNOP, op_nop },
};

}  // namespace

EMU_OPS_REGISTER(s_system_rows);
