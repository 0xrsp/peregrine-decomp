// User-mode exception delivery as the x64 kernel does it (KiDispatchException): hardware faults become NTSTATUS
// exception records, CONTEXT + CONTEXT_EX + EXCEPTION_RECORD + machine frame go on the guest stack and the thread
// continues at ntdll!KiUserExceptionDispatcher. NtContinue / NtContinueEx / NtRaiseException / NtTestAlert, CONTEXT
// conversion and the automatic growth of thread stacks through their guard pages (boot.h).
#include "emu/win/process_int.h"
#include "emu/win/sandbox.h"
#include "emu/cpuid.h"
#include "emu/emu_ops.h"
#include "emu/ops_xsave.h"
#include <stdio.h>

namespace {

constexpr u32 MACHINE_FRAME = 0x28;         // Rip, SegCs, EFlags, Rsp, SegSs
constexpr u32 ER_LENGTH = 0xA0;             // EXCEPTION_RECORD rounded to 16
constexpr u32 CTX_LENGTH = WIN_CTX_SIZE + WIN_CTX_EX_SIZE;     // 0x4F0: the dispatcher finds the record at rsp + 0x4F0
constexpr u32 XSA_OFF = (CTX_LENGTH + ER_LENGTH + MACHINE_FRAME + 63) & ~63u;  // 0x5C0: 64-byte aligned XState area
constexpr u16 SEL_CS = 0x33, SEL_DS = 0x2B, SEL_FS = 0x53, SEL_GS = 0x2B;

// Privileged instructions raise #GP in user mode; Windows reports them as STATUS_PRIVILEGED_INSTRUCTION, other #GPs
// (misaligned SSE operands, int n through a kernel gate) as access violations at address -1.
bool is_privileged(Emu* e, u64 rip) {
    char text[96];
    if (!emu_format_insn(e, rip, text, sizeof(text))) return false;
    static const char* const names[] = { "hlt", "cli", "sti", "in ", "out", "ins", "outs", "lgdt", "lidt", "lldt",
                                         "ltr", "mov cr", "mov dr", "wrmsr", "rdmsr", "invd", "wbinvd", "invlpg",
                                         "clts", "swapgs", "sysret", "sysexit", "rdpmc", "lmsw" };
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

void context_write_sections(const EmuCpu* c, u32 flags, u8* ctx) {
    if ((flags & WIN_CONTEXT_CONTROL) == WIN_CONTEXT_CONTROL) {
        win_put16(ctx, WIN_CTX_SEGCS, SEL_CS);
        win_put16(ctx, WIN_CTX_SEGSS, SEL_DS);
        win_put32(ctx, WIN_CTX_EFLAGS, (u32)c->rflags);
        win_put64(ctx, WIN_CTX_RAX + 8 * EMU_RSP, c->gpr[EMU_RSP]);
        win_put64(ctx, WIN_CTX_RIP, c->rip);
    }
    if ((flags & WIN_CONTEXT_SEGMENTS) == WIN_CONTEXT_SEGMENTS) {
        win_put16(ctx, WIN_CTX_SEGDS, SEL_DS);
        win_put16(ctx, WIN_CTX_SEGES, SEL_DS);
        win_put16(ctx, WIN_CTX_SEGFS, SEL_FS);
        win_put16(ctx, WIN_CTX_SEGGS, SEL_GS);
    }
    if ((flags & WIN_CONTEXT_INTEGER) == WIN_CONTEXT_INTEGER)
        for (u32 i = 0; i < EMU_GPR_COUNT; ++i)
            if (i != EMU_RSP) win_put64(ctx, WIN_CTX_RAX + 8 * i, c->gpr[i]);
    if ((flags & WIN_CONTEXT_FLOATING_POINT) == WIN_CONTEXT_FLOATING_POINT) {
        win_put32(ctx, WIN_CTX_MXCSR, c->mxcsr);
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
}

// Loads CONTEXT (+ CONTEXT_EX / XState when WIN_CONTEXT_XSTATE is set) from guest memory into `c`.
u32 cpu_from_context_guest(WinProcess* p, EmuCpu* c, u64 ctx_va, u32* out_flags) {
    u8 ctx[WIN_CTX_SIZE];
    if (!win_read(p, ctx_va, ctx, sizeof(ctx))) return WIN_STATUS_ACCESS_VIOLATION;
    const u32 flags = win_get32(ctx, WIN_CTX_FLAGS);
    if (out_flags) *out_flags = flags;
    win_cpu_from_context(c, ctx);
    if ((flags & WIN_CONTEXT_XSTATE) != WIN_CONTEXT_XSTATE) return WIN_STATUS_SUCCESS;
    EmuXsaveLayout l;
    emu_xsave_layout(emu_cpuid_model(p->emu), &l);
    const u64 ext_mask = l.xcr0 & ~3ull;
    if (!ext_mask) return WIN_STATUS_SUCCESS;
    u8 ex[24];
    if (!win_read(p, ctx_va + WIN_CTX_SIZE, ex, sizeof(ex))) return WIN_STATUS_ACCESS_VIOLATION;
    const i32 xs_off = (i32)win_get32(ex, 0x10);
    const u32 xs_len = win_get32(ex, 0x14);
    if (xs_len < EMU_XS_HEADER) return WIN_STATUS_SUCCESS;
    if (xs_len > EMU_XS_MAX) return WIN_STATUS_INVALID_PARAMETER;
    const u64 xsa_va = (u64)((i64)(ctx_va + WIN_CTX_SIZE) + (i64)xs_off);
    u8 xsa[EMU_XS_MAX];
    if (!win_read(p, xsa_va, xsa, xs_len)) return WIN_STATUS_ACCESS_VIOLATION;
    const u64 mask = win_get64(xsa, 0);
    const u64 comp = win_get64(xsa, 8);
    if (comp & EMU_XCOMP_COMPACTED) {
        u32 off[64] = {};
        emu_xsave_compact(&l, comp, off);
        for (u32 i = 2; i < 63; ++i) {
            if (!(((ext_mask & comp) >> i) & 1)) continue;
            const u32 at = off[i] >= EMU_XS_LEGACY ? off[i] - EMU_XS_LEGACY : 0;
            const bool load = ((mask >> i) & 1) && off[i] >= EMU_XS_EXT && at + l.size[i] <= xs_len;
            emu_xsave_put(c, i, load ? xsa + at : nullptr, l.size[i]);
        }
    } else {
        for (u32 i = 2; i < 63; ++i) {
            if (!((ext_mask >> i) & 1) || l.offset[i] < EMU_XS_EXT) continue;
            const u32 at = l.offset[i] - EMU_XS_LEGACY;
            if (at + l.size[i] > xs_len) continue;
            emu_xsave_put(c, i, ((mask >> i) & 1) ? xsa + at : nullptr, l.size[i]);
        }
    }
    return WIN_STATUS_SUCCESS;
}

// Writes the sections requested by the guest CONTEXT's ContextFlags (+ XState if present) from `c`.
u32 context_to_guest(WinProcess* p, const EmuCpu* c, u64 ctx_va) {
    u8 ctx[WIN_CTX_SIZE];
    if (!win_read(p, ctx_va, ctx, sizeof(ctx))) return WIN_STATUS_ACCESS_VIOLATION;
    u32 flags = win_get32(ctx, WIN_CTX_FLAGS);
    EmuXsaveLayout l;
    emu_xsave_layout(emu_cpuid_model(p->emu), &l);
    const u64 ext_mask = l.xcr0 & ~3ull;
    const bool want_xs = (flags & WIN_CONTEXT_XSTATE) == WIN_CONTEXT_XSTATE;
    if (want_xs && !ext_mask) {
        flags &= ~0x40u;
        win_put32(ctx, WIN_CTX_FLAGS, flags);
    }
    context_write_sections(c, flags, ctx);
    if (!win_write(p, ctx_va, ctx, sizeof(ctx))) return WIN_STATUS_ACCESS_VIOLATION;
    if (!want_xs || !ext_mask) return WIN_STATUS_SUCCESS;
    u8 ex[24];
    if (!win_read(p, ctx_va + WIN_CTX_SIZE, ex, sizeof(ex))) return WIN_STATUS_ACCESS_VIOLATION;
    const i32 xs_off = (i32)win_get32(ex, 0x10);
    const u32 xs_len = win_get32(ex, 0x14);
    if (xs_len < EMU_XS_HEADER || xs_len > EMU_XS_MAX) return WIN_STATUS_INVALID_PARAMETER;
    const u64 xsa_va = (u64)((i64)(ctx_va + WIN_CTX_SIZE) + (i64)xs_off);
    u8 xsa[EMU_XS_MAX];
    if (!win_read(p, xsa_va, xsa, xs_len)) return WIN_STATUS_ACCESS_VIOLATION;
    const u64 comp = win_get64(xsa, 8);
    const u64 inuse = emu_xinuse(c, l.xcr0, true) & ext_mask;
    u64 out_mask = 0;
    if (comp & EMU_XCOMP_COMPACTED) {
        u32 off[64] = {};
        emu_xsave_compact(&l, comp, off);
        for (u32 i = 2; i < 63; ++i) {
            if (!(((ext_mask & comp) >> i) & 1) || off[i] < EMU_XS_EXT) continue;
            const u32 at = off[i] - EMU_XS_LEGACY;
            if (at + l.size[i] > xs_len) continue;
            if ((inuse >> i) & 1) {
                emu_xsave_get(c, i, xsa + at, l.size[i]);
                out_mask |= 1ull << i;
            } else {
                memset(xsa + at, 0, l.size[i]);
            }
        }
    } else {
        for (u32 i = 2; i < 63; ++i) {
            if (!((ext_mask >> i) & 1) || l.offset[i] < EMU_XS_EXT) continue;
            const u32 at = l.offset[i] - EMU_XS_LEGACY;
            if (at + l.size[i] > xs_len) continue;
            if ((inuse >> i) & 1) {
                emu_xsave_get(c, i, xsa + at, l.size[i]);
                out_mask |= 1ull << i;
            } else {
                memset(xsa + at, 0, l.size[i]);
            }
        }
    }
    win_put64(xsa, 0, out_mask);
    return win_write(p, xsa_va, xsa, xs_len) ? WIN_STATUS_SUCCESS : WIN_STATUS_ACCESS_VIOLATION;
}

EmuCpu* thread_cpu_of(WinSyscall* sc, u64 h, u32* st) {
    WinProcess* p = sc->proc;
    if (h == WIN_CURRENT_THREAD) {
        *st = WIN_STATUS_SUCCESS;
        return &sc->e->cpu;
    }
    WinObject* o = win_handle_get(p, h, WIN_OBJ_THREAD);
    if (!o) {
        *st = WIN_STATUS_INVALID_HANDLE;
        return nullptr;
    }
    *st = WIN_STATUS_SUCCESS;
    return o->data == p->cur || o->data >= p->threads.count ? &sc->e->cpu : &p->threads.data[o->data].ctx;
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
    EmuXsaveLayout l;
    emu_xsave_layout(emu_cpuid_model(e), &l);
    const u64 ext_mask = l.xcr0 & ~3ull;
    u32 off[64] = {};
    const bool comp = l.xsavec;
    u32 xs_size = 0;
    if (ext_mask) {
        const u32 area = comp ? emu_xsave_compact(&l, ext_mask, off) : emu_xsave_std_size(&l, ext_mask);
        if (area >= EMU_XS_EXT && area <= EMU_XS_MAX) xs_size = area - EMU_XS_LEGACY;
    }
    const u64 rsp = state->gpr[EMU_RSP];
    const u32 total = xs_size ? XSA_OFF + xs_size : CTX_LENGTH + ER_LENGTH + MACHINE_FRAME;
    const u64 ctx = xs_size ? ((rsp - total) & ~63ull)
                            : (((rsp - MACHINE_FRAME) & ~15ull) - ER_LENGTH - CTX_LENGTH);
    // Probe like the kernel: the frame may reach into the stack guard region.
    bool overflow;
    for (u64 va = emu_page_down(ctx); va < ctx + total; va += EMU_PAGE) {
        const EmuPte* pte = emu_mem_pte(&e->mem, va);
        if (pte && pte->state == EMU_PAGE_COMMITTED && !(pte->prot & EMU_PROT_GUARD)) continue;
        if (!win_stack_grow(p, p->cur, va, &overflow)) break;
    }
    u8 buf[XSA_OFF + EMU_XS_MAX];
    memset(buf, 0, total);
    const u32 cflags = WIN_CONTEXT_FULL | WIN_CONTEXT_SEGMENTS | (xs_size ? WIN_CONTEXT_XSTATE : 0);
    win_context_from_cpu(state, cflags, buf);
    // CONTEXT_EX: All / Legacy describe the CONTEXT before it; XState follows the machine frame (64-byte aligned).
    win_put32(buf, WIN_CTX_SIZE + 0x00, (u32)-(i32)WIN_CTX_SIZE);
    win_put32(buf, WIN_CTX_SIZE + 0x04, xs_size ? total : CTX_LENGTH);
    win_put32(buf, WIN_CTX_SIZE + 0x08, (u32)-(i32)WIN_CTX_SIZE);
    win_put32(buf, WIN_CTX_SIZE + 0x0C, WIN_CTX_SIZE);
    win_put32(buf, WIN_CTX_SIZE + 0x10, xs_size ? (XSA_OFF - WIN_CTX_SIZE) : WIN_CTX_EX_SIZE);
    win_put32(buf, WIN_CTX_SIZE + 0x14, xs_size);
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
    if (xs_size) {
        u8* xsa = buf + XSA_OFF;
        const u64 bv = emu_xinuse(state, l.xcr0, true) & ext_mask;
        win_put64(xsa, 0, bv);
        win_put64(xsa, 8, comp ? (EMU_XCOMP_COMPACTED | ext_mask) : 0);
        for (u32 i = 2; i < 63; ++i) {
            if (!((bv >> i) & 1)) continue;
            const u32 at = (comp ? off[i] : l.offset[i]) - EMU_XS_LEGACY;
            if (at + l.size[i] <= xs_size) emu_xsave_get(state, i, xsa + at, l.size[i]);
        }
    }
    // [ctx, ctx + total) is contiguous: CONTEXT + CONTEXT_EX, the record, the machine frame, and optional XState.
    if (!win_write(p, ctx, buf, total)) return false;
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
    const u32 st = cpu_from_context_guest(sc->proc, &sc->e->cpu, win_sys_arg(sc, 0), nullptr);
    if (st != WIN_STATUS_SUCCESS) return st;
    sc->no_result = true;
    return WIN_STATUS_SUCCESS;
}

// NtContinueEx(Context, KCONTINUE_ARGUMENT* or BOOLEAN TestAlert)
WIN_SYSCALL(NtContinueEx) {
    const u64 arg = win_sys_arg(sc, 1);
    if (arg > 0xFF) {
        u32 ka[2];
        if (!win_read(sc->proc, arg, ka, sizeof(ka))) return WIN_STATUS_ACCESS_VIOLATION;
        if (ka[0] > 3) return WIN_STATUS_INVALID_PARAMETER;   // KCONTINUE_UNWIND .. KCONTINUE_SET
    }
    const u32 st = cpu_from_context_guest(sc->proc, &sc->e->cpu, win_sys_arg(sc, 0), nullptr);
    if (st != WIN_STATUS_SUCCESS) return st;
    sc->no_result = true;
    return WIN_STATUS_SUCCESS;
}

// NtGetContextThread(ThreadHandle, Context)
WIN_SYSCALL(NtGetContextThread) {
    u32 st = 0;
    EmuCpu* c = thread_cpu_of(sc, win_sys_arg(sc, 0), &st);
    if (!c) return st;
    return context_to_guest(sc->proc, c, win_sys_arg(sc, 1));
}

// NtSetContextThread(ThreadHandle, Context)
WIN_SYSCALL(NtSetContextThread) {
    u32 st = 0;
    EmuCpu* c = thread_cpu_of(sc, win_sys_arg(sc, 0), &st);
    if (!c) return st;
    u32 flags = 0;
    st = cpu_from_context_guest(sc->proc, c, win_sys_arg(sc, 1), &flags);
    if (st != WIN_STATUS_SUCCESS) return st;
    if (c == &sc->e->cpu && (flags & WIN_CONTEXT_INTEGER) == WIN_CONTEXT_INTEGER) sc->no_result = true;
    return WIN_STATUS_SUCCESS;
}

// NtRaiseException(ExceptionRecord, Context, FirstChance)
WIN_SYSCALL(NtRaiseException) {
    WinProcess* p = sc->proc;
    u8 er[WIN_ER_SIZE];
    if (!win_read(p, win_sys_arg(sc, 0), er, sizeof(er))) return WIN_STATUS_ACCESS_VIOLATION;
    WinExceptionRecord r = {};
    r.code = win_get32(er, WIN_ER_CODE);
    r.flags = win_get32(er, WIN_ER_FLAGS);
    r.record = win_get64(er, WIN_ER_RECORD);
    r.address = win_get64(er, WIN_ER_ADDRESS);
    r.nparams = win_get32(er, WIN_ER_NPARAMS);
    if (r.nparams > WIN_ER_MAX_PARAMS) return WIN_STATUS_INVALID_PARAMETER;
    for (u32 i = 0; i < r.nparams; ++i) r.params[i] = win_get64(er, WIN_ER_INFO + 8 * i);
    EmuCpu state = sc->e->cpu;
    const u32 st = cpu_from_context_guest(p, &state, win_sys_arg(sc, 1), nullptr);
    if (st != WIN_STATUS_SUCCESS) return st;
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
