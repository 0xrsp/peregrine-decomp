// User-mode exception delivery as the x64 kernel does it (KiDispatchException): hardware faults become NTSTATUS
// exception records, CONTEXT + CONTEXT_EX + EXCEPTION_RECORD + machine frame go on the guest stack and the thread
// continues at ntdll!KiUserExceptionDispatcher. NtContinue / NtContinueEx / NtRaiseException / NtTestAlert, CONTEXT
// conversion and the automatic growth of thread stacks through their guard pages (boot.h).
#include "emu/win/process_int.h"
#include "emu/win/sandbox.h"
#include "emu/emu_ops.h"
#include <stdio.h>

namespace {

constexpr u32 MACHINE_FRAME = 0x28;         // Rip, SegCs, EFlags, Rsp, SegSs
constexpr u32 ER_LENGTH = 0xA0;             // EXCEPTION_RECORD rounded to 16
constexpr u32 CTX_LENGTH = WIN_CTX_SIZE + WIN_CTX_EX_SIZE;     // 0x4F0: the dispatcher finds the record at rsp + 0x4F0
constexpr u16 SEL_CS = 0x33, SEL_DS = 0x2B, SEL_FS = 0x53, SEL_GS = 0x2B;

// Privileged instructions raise #GP in user mode; Windows reports them as STATUS_PRIVILEGED_INSTRUCTION, other #GPs
// (misaligned SSE operands, int n through a kernel gate) as access violations at address -1.
bool is_privileged(Emu* e, u64 rip) {
    char text[96];
    if (!emu_format_insn(e, rip, text, sizeof(text))) return false;
    static const char* const names[] = { "hlt", "cli", "sti", "in ", "out", "ins", "outs", "lgdt", "lidt", "lldt",
                                         "ltr", "mov cr", "mov dr", "wrmsr", "rdmsr", "invd", "wbinvd", "invlpg",
                                         "clts", "swapgs", "sysret", "sysexit", "rdpmc", "lmsw", "xsetbv" };
    for (const char* n : names)
        if (!strncmp(text, n, strlen(n))) return true;
    return false;
}

// #DE: zero divisor -> STATUS_INTEGER_DIVIDE_BY_ZERO, quotient overflow -> STATUS_INTEGER_OVERFLOW.
u32 divide_status(Emu* e, u64 rip) {
    const EmuBlock* b = emu_block_get(e, rip);
    if (!b) return WIN_EXC_INT_DIVIDE_BY_ZERO;
    const EmuInsn* in = emu_block_insns(e, b);
    for (u32 i = 0; i < b->count; ++i) {
        if (in[i].va != rip || !in[i].opcount) continue;
        const EmuOp* o = &in[i].op[in[i].opcount - 1];
        u64 v = 1;
        if (o->kind == EMU_OPK_GPR) v = emu_gpr_get(&e->cpu, o->reg, o->size);
        else if (o->kind == EMU_OPK_GPR8H) v = (e->cpu.gpr[o->reg] >> 8) & 0xFF;
        else if (o->kind == EMU_OPK_MEM) {
            v = 0;
            emu_mem_peek(&e->mem, emu_ea(e, o), &v, o->size <= 8 ? o->size : 8);
        }
        return v ? WIN_EXC_INT_OVERFLOW : WIN_EXC_INT_DIVIDE_BY_ZERO;
    }
    return WIN_EXC_INT_DIVIDE_BY_ZERO;
}

u32 float_status(u32 flags) {
    if (flags & 0x01) return WIN_EXC_FLOAT_INVALID;
    if (flags & 0x04) return WIN_EXC_FLOAT_DIVIDE_BY_ZERO;
    if (flags & 0x02) return WIN_EXC_FLOAT_DENORMAL;
    if (flags & 0x08) return WIN_EXC_FLOAT_OVERFLOW;
    if (flags & 0x10) return WIN_EXC_FLOAT_UNDERFLOW;
    return WIN_EXC_FLOAT_INEXACT;
}

// x87 #MF (unmasked flags | SF in the exception code): as measured on Windows 11, invalid (stack check with SF) before
// zero divide before denormal (reported as invalid) before overflow, underflow, inexact.
u32 x87_status(u32 flags) {
    if (flags & 0x01) return (flags & 0x40) ? WIN_EXC_FLOAT_STACK_CHECK : WIN_EXC_FLOAT_INVALID;
    if (flags & 0x04) return WIN_EXC_FLOAT_DIVIDE_BY_ZERO;
    if (flags & 0x02) return WIN_EXC_FLOAT_INVALID;
    if (flags & 0x08) return WIN_EXC_FLOAT_OVERFLOW;
    if (flags & 0x10) return WIN_EXC_FLOAT_UNDERFLOW;
    return WIN_EXC_FLOAT_INEXACT;
}

u64 av_kind(u8 access) { return (access & EMU_ACC_EXEC) ? 8 : (access & EMU_ACC_WRITE) ? 1 : 0; }

bool die(WinProcess* p, Emu* e, u32 code, const char* fmt, unsigned long long a, unsigned long long b) {
    p->exited = true;
    p->exit_code = code;
    snprintf(p->boot->stop_msg, sizeof(p->boot->stop_msg), fmt, a, b);
    emu_stop_set(e, EMU_STOP_EXCEPTION, "%s", p->boot->stop_msg);
    return false;
}

}  // namespace

// Grows the stack of thread `ti` when `va` hit one of its guard pages (as MiCheckForUserStackOverflow): the pages
// down to va become plain read / write, three guard pages go below them, TEB.StackLimit follows. Returns false when
// va is not in the thread's stack; *overflow when the guard region no longer fits (STATUS_STACK_OVERFLOW).
bool win_stack_grow(WinProcess* p, u32 ti, u64 va, bool* overflow) {
    *overflow = false;
    if (ti >= p->threads.count || ti >= p->boot->tb.count) return false;
    WinThread* t = &p->threads.data[ti];
    const u64 lo = p->boot->tb.data[ti].stack_reserve_lo;
    if (!lo || va < lo || va >= t->stack_base) return false;
    const u64 pg = emu_page_down(va);
    if (pg >= t->stack_limit) return true;                  // already committed: nothing to do
    EmuMem* m = &p->emu->mem;
    emu_mem_commit(m, pg, t->stack_limit - pg, EMU_PROT_RW);
    const u64 floor = lo + EMU_PAGE;                        // the reservation's last page is never committed
    u64 g = pg >= floor + 3 * EMU_PAGE ? pg - 3 * EMU_PAGE : floor;
    if (g < pg) emu_mem_commit(m, g, pg - g, EMU_PROT_RW | EMU_PROT_GUARD);
    if (pg - g < 3 * EMU_PAGE) *overflow = true;
    t->stack_limit = pg;
    win_poke64(p, t->teb + WIN_TEB_STACK_LIMIT, pg);
    return true;
}

void win_context_from_cpu(const EmuCpu* c, u32 flags, u8* ctx) {
    memset(ctx, 0, WIN_CTX_SIZE);
    win_put32(ctx, WIN_CTX_FLAGS, flags);
    win_put32(ctx, WIN_CTX_MXCSR, c->mxcsr);
    win_put16(ctx, WIN_CTX_SEGCS, SEL_CS);
    win_put16(ctx, WIN_CTX_SEGDS, SEL_DS);
    win_put16(ctx, WIN_CTX_SEGES, SEL_DS);
    win_put16(ctx, WIN_CTX_SEGFS, SEL_FS);
    win_put16(ctx, WIN_CTX_SEGGS, SEL_GS);
    win_put16(ctx, WIN_CTX_SEGSS, SEL_DS);
    win_put32(ctx, WIN_CTX_EFLAGS, (u32)c->rflags);
    for (u32 i = 0; i < EMU_GPR_COUNT; ++i) win_put64(ctx, WIN_CTX_RAX + 8 * i, c->gpr[i]);
    win_put64(ctx, WIN_CTX_RIP, c->rip);
    // XMM_SAVE_AREA32 in the fxsave64 layout (x87 / MMX state is stored, not computed: cpu.h)
    win_put16(ctx, WIN_CTX_FLTSAVE + 0x00, c->fcw);         // ControlWord
    win_put16(ctx, WIN_CTX_FLTSAVE + 0x02, c->fsw);         // StatusWord
    ctx[WIN_CTX_FLTSAVE + 0x04] = c->ftw;                   // TagWord (abridged)
    win_put16(ctx, WIN_CTX_FLTSAVE + 0x06, c->fop);         // ErrorOpcode
    win_put64(ctx, WIN_CTX_FLTSAVE + 0x08, c->fip);         // ErrorOffset / ErrorSelector (64-bit FIP)
    win_put64(ctx, WIN_CTX_FLTSAVE + 0x10, c->fdp);         // DataOffset / DataSelector (64-bit FDP)
    win_put32(ctx, WIN_CTX_FLTSAVE + 0x18, c->mxcsr);       // MxCsr
    win_put32(ctx, WIN_CTX_FLTSAVE + 0x1C, 0xFFFF);         // MxCsr_Mask
    memcpy(ctx + WIN_CTX_FLTSAVE + 0x20, c->st, sizeof(c->st));     // FloatRegisters
    memcpy(ctx + WIN_CTX_XMM0, c->xmm, sizeof(c->xmm));
}

void win_cpu_from_context(EmuCpu* c, const u8* ctx) {
    const u32 flags = win_get32(ctx, WIN_CTX_FLAGS);
    if ((flags & WIN_CONTEXT_CONTROL) == WIN_CONTEXT_CONTROL) {
        c->rip = win_get64(ctx, WIN_CTX_RIP);
        c->gpr[EMU_RSP] = win_get64(ctx, WIN_CTX_RAX + 8 * EMU_RSP);
        const u64 fl = win_get32(ctx, WIN_CTX_EFLAGS);
        c->rflags = (c->rflags & ~EMU_USER_FLAGS) | (fl & EMU_USER_FLAGS) | EMU_FLAGS_FIXED;
    }
    if ((flags & WIN_CONTEXT_INTEGER) == WIN_CONTEXT_INTEGER)
        for (u32 i = 0; i < EMU_GPR_COUNT; ++i)
            if (i != EMU_RSP) c->gpr[i] = win_get64(ctx, WIN_CTX_RAX + 8 * i);
    if ((flags & WIN_CONTEXT_FLOATING_POINT) == WIN_CONTEXT_FLOATING_POINT) {
        const u8* f = ctx + WIN_CTX_FLTSAVE;
        memcpy(&c->fcw, f + 0x00, 2);
        memcpy(&c->fsw, f + 0x02, 2);
        c->ftw = f[0x04];
        emu_x87_sync_es(c);
        memcpy(&c->fop, f + 0x06, 2);
        c->fip = win_get64(f, 0x08);
        c->fdp = win_get64(f, 0x10);
        memcpy(c->st, f + 0x20, sizeof(c->st));
        c->mxcsr = win_get32(ctx, WIN_CTX_FLTSAVE + 0x18) & 0xFFFF;
        memcpy(c->xmm, ctx + WIN_CTX_XMM0, sizeof(c->xmm));
    }
}

bool win_exception_deliver(WinProcess* p, const WinExceptionRecord* r, const EmuCpu* state) {
    WinBoot* b = p->boot;
    Emu* e = p->emu;
    if (!b->ki_user_exception_dispatcher) return false;
    const u64 rsp = state->gpr[EMU_RSP];
    const u64 frame = (rsp - MACHINE_FRAME) & ~15ull;
    const u64 er = frame - ER_LENGTH;
    const u64 ctx = er - CTX_LENGTH;
    // Probe like the kernel: the frame may reach into the stack guard region.
    bool overflow;
    for (u64 va = emu_page_down(ctx); va < frame + MACHINE_FRAME; va += EMU_PAGE) {
        const EmuPte* pte = emu_mem_pte(&e->mem, va);
        if (pte && pte->state == EMU_PAGE_COMMITTED && !(pte->prot & EMU_PROT_GUARD)) continue;
        if (!win_stack_grow(p, p->cur, va, &overflow)) break;
    }
    u8 buf[CTX_LENGTH + ER_LENGTH + MACHINE_FRAME];
    memset(buf, 0, sizeof(buf));
    win_context_from_cpu(state, WIN_CONTEXT_FULL | WIN_CONTEXT_SEGMENTS, buf);
    // CONTEXT_EX: All / Legacy describe the CONTEXT before it; no XState.
    win_put32(buf, WIN_CTX_SIZE + 0x00, (u32)-(i32)WIN_CTX_SIZE);
    win_put32(buf, WIN_CTX_SIZE + 0x04, CTX_LENGTH);
    win_put32(buf, WIN_CTX_SIZE + 0x08, (u32)-(i32)WIN_CTX_SIZE);
    win_put32(buf, WIN_CTX_SIZE + 0x0C, WIN_CTX_SIZE);
    win_put32(buf, WIN_CTX_SIZE + 0x10, WIN_CTX_EX_SIZE);
    u8* x = buf + CTX_LENGTH;
    const u32 np = r->nparams < WIN_ER_MAX_PARAMS ? r->nparams : WIN_ER_MAX_PARAMS;
    win_put32(x, WIN_ER_CODE, r->code);
    win_put32(x, WIN_ER_FLAGS, r->flags);
    win_put64(x, WIN_ER_RECORD, r->record);
    win_put64(x, WIN_ER_ADDRESS, r->address);
    win_put32(x, WIN_ER_NPARAMS, np);
    for (u32 i = 0; i < np; ++i) win_put64(x, WIN_ER_INFO + 8 * i, r->params[i]);
    u8* mf = buf + CTX_LENGTH + ER_LENGTH;
    win_put64(mf, 0x00, state->rip);
    win_put64(mf, 0x08, SEL_CS);
    win_put64(mf, 0x10, state->rflags);
    win_put64(mf, 0x18, rsp);
    win_put64(mf, 0x20, SEL_DS);
    // [ctx, frame + MACHINE_FRAME) is contiguous: CONTEXT + CONTEXT_EX, the record, the machine frame.
    if (!win_write(p, ctx, buf, sizeof(buf))) return false;
    e->cpu = *state;
    e->cpu.gpr[EMU_RSP] = ctx;
    e->cpu.rip = b->ki_user_exception_dispatcher;
    e->cpu.rflags &= ~(EMU_TF | EMU_DF);
    ++b->exceptions;
    b->last_exception_code = r->code;
    b->last_exception_address = r->address;
    win_sandbox_on_exception(p, r);     // run report
    return true;
}

u32 win_exception_hook(Emu* e, EmuException* x, void* user) {
    WinProcess* p = (WinProcess*)user;
    WinExceptionRecord r = {};
    EmuCpu state = e->cpu;
    state.rip = x->rip;                     // faults: the instruction; traps are reported at the instruction too
    r.address = x->rip;
    switch (x->vector) {
        case EMU_EXC_PF:
            if (x->fault_kind == EMU_FAULT_GUARD) {
                bool overflow = false;
                if (win_stack_grow(p, p->cur, x->va, &overflow)) {
                    if (!overflow) {
                        e->cpu.rip = x->rip;        // retry the access
                        return EMU_HOOK_CONTINUE;
                    }
                    r.code = WIN_EXC_STACK_OVERFLOW;
                    r.nparams = 2;
                    r.params[0] = av_kind(x->access);
                    r.params[1] = x->va;
                    break;
                }
                r.code = WIN_EXC_GUARD_PAGE;
            } else {
                r.code = WIN_EXC_ACCESS_VIOLATION;
            }
            r.nparams = 2;
            r.params[0] = av_kind(x->access);
            r.params[1] = x->va;
            break;
        case EMU_EXC_GP:
            if (x->fault_kind == EMU_FAULT_NONCANON) {
                r.code = WIN_EXC_ACCESS_VIOLATION;
                r.nparams = 2;
                r.params[0] = av_kind(x->access);
                r.params[1] = ~0ull;
            } else if (!(x->flags & EMU_EXCF_SOFT) && is_privileged(e, x->rip)) {
                r.code = WIN_EXC_PRIVILEGED_INSTRUCTION;
            } else {
                r.code = WIN_EXC_ACCESS_VIOLATION;
                r.nparams = 2;
                r.params[1] = ~0ull;
            }
            break;
        case EMU_EXC_UD: r.code = WIN_EXC_ILLEGAL_INSTRUCTION; break;
        case EMU_EXC_DE: r.code = divide_status(e, x->rip); break;
        case EMU_EXC_BP:
            r.code = WIN_EXC_BREAKPOINT;
            r.nparams = 1;              // BREAKPOINT_BREAK
            break;
        case EMU_EXC_DB:
            r.code = WIN_EXC_SINGLE_STEP;
            if (x->flags & EMU_EXCF_SOFT) state.rip = e->cpu.rip;   // int1: reported after the instruction
            else state.rflags &= ~EMU_TF;   // trap flag: the kernel clears TF in the trap frame (one step per set)
            r.address = state.rip;
            break;
        case EMU_EXC_AC: r.code = WIN_EXC_DATATYPE_MISALIGNMENT; break;
        case EMU_EXC_MF:
            r.code = x87_status(x->code);
            r.nparams = 1;              // parameter 0 is 0 (measured)
            break;
        case EMU_EXC_XM:
            r.code = float_status(x->code);
            r.nparams = 2;
            r.params[1] = e->cpu.mxcsr;
            break;
        case 0x29:      // __fastfail: never dispatched to handlers, the process ends (WER would report it)
            if (x->flags & EMU_EXCF_SOFT) {
                die(p, e, WIN_EXC_STACK_BUFFER_OVERRUN, "fast fail (code %llu) at 0x%llX", e->cpu.gpr[EMU_RCX], x->rip);
                return EMU_HOOK_STOP;
            }
            [[fallthrough]];
        case 0x2C:      // int 0x2c: assertion failure
            if (x->vector == 0x2C && (x->flags & EMU_EXCF_SOFT)) {
                r.code = WIN_EXC_ASSERTION_FAILURE;
                break;
            }
            [[fallthrough]];
        case 0x2D:      // int 0x2d: debug service; without a debugger a breakpoint after the instruction
            if (x->vector == 0x2D && (x->flags & EMU_EXCF_SOFT)) {
                r.code = WIN_EXC_BREAKPOINT;
                r.nparams = 1;
                state.rip = e->cpu.rip;
                r.address = state.rip;
                break;
            }
            [[fallthrough]];
        default:
            if (x->flags & EMU_EXCF_SOFT) {         // int n through a kernel-only gate: #GP
                r.code = WIN_EXC_ACCESS_VIOLATION;
                r.nparams = 2;
                r.params[1] = ~0ull;
            } else {
                r.code = WIN_EXC_ILLEGAL_INSTRUCTION;
            }
            break;
    }
    if (!win_exception_deliver(p, &r, &state)) {
        die(p, e, r.code, "exception 0x%llX at 0x%llX: the stack can't hold the exception frame", r.code, r.address);
        return EMU_HOOK_STOP;
    }
    return EMU_HOOK_CONTINUE;
}

// ---- system calls ----

// NtContinue(Context, TestAlert)
WIN_SYSCALL(NtContinue) {
    u8 ctx[WIN_CTX_SIZE];
    if (!win_read(sc->proc, win_sys_arg(sc, 0), ctx, sizeof(ctx))) return WIN_STATUS_ACCESS_VIOLATION;
    win_cpu_from_context(&sc->e->cpu, ctx);
    sc->no_result = true;
    return WIN_STATUS_SUCCESS;
}

// NtContinueEx(Context, KCONTINUE_ARGUMENT* or BOOLEAN TestAlert)
WIN_SYSCALL(NtContinueEx) {
    u8 ctx[WIN_CTX_SIZE];
    if (!win_read(sc->proc, win_sys_arg(sc, 0), ctx, sizeof(ctx))) return WIN_STATUS_ACCESS_VIOLATION;
    const u64 arg = win_sys_arg(sc, 1);
    if (arg > 0xFF) {
        u32 ka[2];
        if (!win_read(sc->proc, arg, ka, sizeof(ka))) return WIN_STATUS_ACCESS_VIOLATION;
        if (ka[0] > 3) return WIN_STATUS_INVALID_PARAMETER;   // KCONTINUE_UNWIND .. KCONTINUE_SET
    }
    win_cpu_from_context(&sc->e->cpu, ctx);
    sc->no_result = true;
    return WIN_STATUS_SUCCESS;
}

// NtRaiseException(ExceptionRecord, Context, FirstChance)
WIN_SYSCALL(NtRaiseException) {
    WinProcess* p = sc->proc;
    u8 er[WIN_ER_SIZE], ctx[WIN_CTX_SIZE];
    if (!win_read(p, win_sys_arg(sc, 0), er, sizeof(er)) || !win_read(p, win_sys_arg(sc, 1), ctx, sizeof(ctx)))
        return WIN_STATUS_ACCESS_VIOLATION;
    WinExceptionRecord r = {};
    r.code = win_get32(er, WIN_ER_CODE);
    r.flags = win_get32(er, WIN_ER_FLAGS);
    r.record = win_get64(er, WIN_ER_RECORD);
    r.address = win_get64(er, WIN_ER_ADDRESS);
    r.nparams = win_get32(er, WIN_ER_NPARAMS);
    if (r.nparams > WIN_ER_MAX_PARAMS) return WIN_STATUS_INVALID_PARAMETER;
    for (u32 i = 0; i < r.nparams; ++i) r.params[i] = win_get64(er, WIN_ER_INFO + 8 * i);
    EmuCpu state = sc->e->cpu;
    win_cpu_from_context(&state, ctx);
    if (!(win_sys_arg(sc, 2) & 0xFF)) {
        // Second chance: no debugger, no WER: the process ends with the exception code.
        die(p, sc->e, r.code, "unhandled exception 0x%llX at 0x%llX", r.code, r.address);
        sc->no_result = true;
        return r.code;
    }
    if (!win_exception_deliver(p, &r, &state)) {
        die(p, sc->e, r.code, "exception 0x%llX at 0x%llX: the stack can't hold the exception frame", r.code, r.address);
        sc->no_result = true;
        return r.code;
    }
    sc->no_result = true;
    return WIN_STATUS_SUCCESS;
}

// NtTestAlert(): no user APCs are queued in this sandbox, nothing to deliver.
WIN_SYSCALL(NtTestAlert) { return WIN_STATUS_SUCCESS; }
