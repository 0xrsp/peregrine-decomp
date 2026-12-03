// Sandbox backend of the target model (tg_sandbox.h): TgOps over a WinProcess. Breakpoints and run-to are emulator
// code / memory hooks (thread-agnostic: whichever thread reaches them stops the run); registers are per thread
// (WinThread.ctx: the scheduler loads the running thread's registers from there and saves them back at every stop).
#include "target/tg_sandbox.h"
#include "arch/x86.h"
#include "core/file.h"
#include "core/hashmap.h"
#include "target/tg_emu.h"
#include "emu/win/boot.h"
#include "emu/win/console.h"
#include "emu/win/sandbox.h"
#include "emu/win/sys.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

constexpr u32 PID = 1;
constexpr u32 TRACE_LIMIT = 20000;
constexpr u32 MAX_INDIRECT = 100000;
constexpr u32 MAX_CLS = 1u << 18;

struct TgSandbox {
    Emu e;
    WinProcess p;
    bool created;
    u64 static_base;
    wchar_t cmdline[2048];
    wchar_t host_path[1024];
    char* stdin_copy;
    WinSandboxConfig sbcfg;     // API trace mode (copied by win_process_create)
    // run state
    u32 hit_bp;
    u64 hit_addr;
    u8 hit_access;
    bool until_hit;
    u64 until_va;
    // system call trace
    Vec<TgSyscallRec> calls;
    u64 calls_total;
    // indirect branches of the sample
    u32 rec_hook;
    HashMap cls;            // va -> flow | len << 8 (decoded once per run)
    HashMap ind_map;        // hash(site, target) -> indirect index
    Vec<TgIndirect> indirect;
};

TgSandbox* sb(TgTarget* t) { return (TgSandbox*)t->impl; }

WinThread* thread_of(TgSandbox* b, u32 tid) {
    WinProcess* p = &b->p;
    if (!tid) return p->cur < p->threads.count ? &p->threads.data[p->cur] : nullptr;
    for (u32 i = 0; i < p->threads.count; ++i)
        if (p->threads.data[i].tid == tid) return &p->threads.data[i];
    return nullptr;
}

u64 op_read(TgTarget* t, u64 va, void* out, u64 size) { return emu_mem_peek(&sb(t)->e.mem, va, out, size); }
u64 op_write(TgTarget* t, u64 va, const void* in, u64 size) { return emu_mem_poke(&sb(t)->e.mem, va, in, size); }

bool op_query(TgTarget* t, u64 va, TgRegion* out) {
    TgSandbox* b = sb(t);
    EmuMemInfo mi;
    memset(out, 0, sizeof(*out));
    if (!emu_mem_query(&b->e.mem, va, &mi)) return false;
    out->base = mi.base;
    out->size = mi.size;
    out->alloc_base = mi.alloc_base;
    out->state = mi.state == EMU_PAGE_COMMITTED ? TG_MEM_COMMITTED : mi.state == EMU_PAGE_RESERVED ? TG_MEM_RESERVED : TG_MEM_FREE;
    out->prot = mi.prot & (TG_PROT_R | TG_PROT_W | TG_PROT_X | TG_PROT_GUARD);
    out->alloc_prot = mi.alloc_prot & (TG_PROT_R | TG_PROT_W | TG_PROT_X | TG_PROT_GUARD);
    out->type = mi.type == EMU_MEM_IMAGE ? TG_MEMT_IMAGE : mi.type == EMU_MEM_MAPPED ? TG_MEMT_MAPPED : TG_MEMT_PRIVATE;
    if (out->state == TG_MEM_FREE) return true;
    WinProcess* p = &b->p;
    char name[64];
    u64 base;
    if (out->type == TG_MEMT_IMAGE && win_image_name_at(p, mi.base, name, sizeof(name), &base)) {
        snprintf(out->label, sizeof(out->label), "%s", name);
    } else if (mi.base >= 0x7FFE0000 && mi.base < 0x7FFE1000) {
        snprintf(out->label, sizeof(out->label), "KUSER_SHARED_DATA");
    } else if (p->peb && mi.base <= p->peb && p->peb < mi.base + mi.size) {
        snprintf(out->label, sizeof(out->label), "PEB");
    } else {
        for (u32 i = 0; i < p->threads.count; ++i) {
            const WinThread& th = p->threads.data[i];
            const u64 lo = i < p->boot->tb.count && p->boot->tb.data[i].stack_reserve_lo ? p->boot->tb.data[i].stack_reserve_lo : th.stack_limit;
            if (mi.base >= lo && mi.base < th.stack_base) snprintf(out->label, sizeof(out->label), "stack (thread %u)", th.tid);
            else if (th.teb && mi.base <= th.teb && th.teb < mi.base + mi.size) snprintf(out->label, sizeof(out->label), "TEB (thread %u)", th.tid);
            else continue;
            break;
        }
    }
    return true;
}

u32 op_reg_count(TgTarget*) { return emu_reg_count(); }
const EmuRegDesc* op_reg_at(TgTarget*, u32 i) { return emu_reg_at(i); }
const EmuRegDesc* op_reg_find(TgTarget*, const char* name) { return emu_reg_find(name); }

bool op_reg_get(TgTarget* t, u32 tid, const EmuRegDesc* r, void* out) {
    WinThread* th = thread_of(sb(t), tid);
    if (!th) return false;
    emu_reg_get(&th->ctx, r, out);
    return true;
}

bool op_reg_set(TgTarget* t, u32 tid, const EmuRegDesc* r, const void* in) {
    TgSandbox* b = sb(t);
    WinThread* th = thread_of(b, tid);
    if (!th) return false;
    emu_reg_set(&th->ctx, r, in);
    if (th == thread_of(b, 0)) b->e.cpu = th->ctx;     // stopped: the machine holds the current thread's registers
    return true;
}

// Thread and module tables after a stop.
bool module_region(void* user, const TgRegion* r) {
    TgTarget* t = (TgTarget*)user;
    TgSandbox* b = sb(t);
    if (r->state == TG_MEM_FREE || r->type != TG_MEMT_IMAGE || !r->alloc_base) return true;
    for (u32 i = 0; i < t->modules.count; ++i) {
        TgModule& m = t->modules.data[i];
        if (m.base == r->alloc_base) {
            if (r->base + r->size > m.base + m.size) m.size = r->base + r->size - m.base;
            m.loaded = true;
            m.pid = 0xFFFFFFFFu;        // seen in this walk
            return true;
        }
    }
    char name[64];
    u64 base;
    if (!win_image_name_at(&b->p, r->alloc_base, name, sizeof(name), &base)) snprintf(name, sizeof(name), "image_%llX", (unsigned long long)r->alloc_base);
    const u32 i = tg_module_add(t, r->alloc_base, r->base + r->size - r->alloc_base, name, "", TG_NONE, r->alloc_base);
    if (i != TG_NONE) t->modules.data[i].pid = 0xFFFFFFFFu;
    return true;
}

void sync_tables(TgTarget* t) {
    TgSandbox* b = sb(t);
    WinProcess* p = &b->p;
    for (u32 i = 0; i < t->modules.count; ++i) t->modules.data[i].pid = 0;
    tg_regions(t, module_region, t);
    for (u32 i = 0; i < t->modules.count; ++i) {
        TgModule& m = t->modules.data[i];
        if (m.pid != 0xFFFFFFFFu) m.loaded = false;
        m.pid = PID;
    }
    for (u32 i = 0; i < p->threads.count; ++i) {
        const WinThread& th = p->threads.data[i];
        TgThread* x = nullptr;
        for (u32 k = 0; k < t->threads.count && !x; ++k)
            if (t->threads.data[k].tid == th.tid) x = &t->threads.data[k];
        if (!x) {
            x = vec_push(&t->threads);
            if (!x) break;
            x->tid = th.tid;
            x->pid = PID;
            snprintf(x->name, sizeof(x->name), i == 0 ? "main" : "thread %u", th.tid);
        }
        x->pc = th.ctx.rip;
        x->sp = th.ctx.gpr[EMU_RSP];
        x->teb = th.teb;
        x->state = th.state == WIN_THREAD_TERMINATED ? TG_STATE_EXITED : TG_STATE_STOPPED;
    }
    if (p->cur < p->threads.count) t->cur_tid = p->threads.data[p->cur].tid;
    if (t->procs.count) {
        t->procs.data[0].state = p->exited ? TG_STATE_EXITED : TG_STATE_STOPPED;
        t->procs.data[0].exit_code = p->exit_code;
    }
}

u32 until_hook(Emu* e, u64 va, void* user) {
    TgSandbox* b = (TgSandbox*)user;
    if (va != b->until_va) return EMU_HOOK_CONTINUE;
    b->until_hit = true;
    emu_stop_set(e, EMU_STOP_HOOK, "reached 0x%llX", (unsigned long long)va);
    return EMU_HOOK_STOP;
}

bool op_resume(TgTarget* t, const TgResume* r, TgEvent* ev) {
    TgSandbox* b = sb(t);
    Emu* e = &b->e;
    WinProcess* p = &b->p;
    if (r->tid && r->tid != t->cur_tid) {
        ev->kind = TG_EV_ERROR;
        snprintf(ev->msg, sizeof(ev->msg), "the sandbox runs the process: resume without a thread id");
        return false;
    }
    if (p->exited) {
        ev->kind = TG_EV_PROCESS_EXIT;
        ev->code = p->exit_code;
        snprintf(ev->msg, sizeof(ev->msg), "the process exited (0x%X)", p->exit_code);
        return true;
    }
    b->hit_bp = 0;
    b->hit_addr = 0;
    b->hit_access = 0;
    b->until_hit = false;
    b->until_va = r->until;
    u32 hook = 0;
    if (r->until && r->until < EMU_VA_LIMIT) hook = emu_hook_code(e, r->until, r->until + 1, until_hook, b);
    WinRunOpts ro = {};
    ro.max_insns = r->mode == TG_RESUME_STEP ? 1 : r->max_insns;
    ro.time_ms = r->time_ms;
    const u64 start = e->icount;
    const u8 why = win_process_run(p, &ro);
    if (hook) emu_hook_code_remove(e, hook);
    hm_clear(&b->cls);          // the code may change before the next run
    sync_tables(t);
    WinThread* th = thread_of(b, 0);
    ev->pid = PID;
    ev->tid = t->cur_tid;
    ev->pc = th ? th->ctx.rip : e->cpu.rip;
    ev->insns = e->icount - start;
    ev->module = TG_NONE;
    snprintf(ev->msg, sizeof(ev->msg), "%s", p->boot ? p->boot->stop_msg : "");
    if (p->exited) {
        ev->kind = TG_EV_PROCESS_EXIT;
        ev->code = p->exit_code;
        return true;
    }
    switch (why) {
        case EMU_STOP_INSN_LIMIT:
            ev->kind = r->mode == TG_RESUME_STEP ? TG_EV_STEP : TG_EV_STOPPED;
            ev->why = r->mode == TG_RESUME_STEP ? TG_WHY_NONE : TG_WHY_INSN_LIMIT;
            break;
        case EMU_STOP_HOOK:
            if (b->hit_bp) {
                ev->kind = TG_EV_BREAKPOINT;
                ev->bp = b->hit_bp;
                ev->addr = b->hit_addr;
                ev->access = b->hit_access;
            } else {
                ev->kind = TG_EV_STOPPED;
                ev->why = b->until_hit ? TG_WHY_UNTIL : TG_WHY_HOOK;
            }
            break;
        case EMU_STOP_EXCEPTION: {
            const EmuException& x = e->stop.exc;
            ev->kind = TG_EV_EXCEPTION;
            ev->vector = x.vector;
            ev->addr = x.va;
            ev->access = x.access;
            ev->code = tg_exception_code(x.vector, x.fault_kind == EMU_FAULT_GUARD, x.fault_kind != 0);
            break;
        }
        case EMU_STOP_TIME_LIMIT: ev->kind = TG_EV_STOPPED; ev->why = TG_WHY_TIME_LIMIT; break;
        case EMU_STOP_MEM_LIMIT: ev->kind = TG_EV_STOPPED; ev->why = TG_WHY_MEM_LIMIT; break;
        case EMU_STOP_REQUESTED: ev->kind = TG_EV_STOPPED; ev->why = TG_WHY_INTERRUPT; break;
        case EMU_STOP_UNIMPLEMENTED: ev->kind = TG_EV_STOPPED; ev->why = TG_WHY_UNIMPLEMENTED; break;
        case EMU_STOP_SYSCALL: ev->kind = TG_EV_STOPPED; ev->why = TG_WHY_SYSCALL; break;
        case EMU_STOP_HALT: ev->kind = TG_EV_STOPPED; ev->why = TG_WHY_HALT; break;
        case EMU_STOP_ERROR: ev->kind = TG_EV_ERROR; return false;
        default: ev->kind = TG_EV_STOPPED; ev->why = TG_WHY_HOOK; break;
    }
    return true;
}

void op_interrupt(TgTarget* t) { emu_request_stop(&sb(t)->e); }

// ---- indirect branches of the sample ----

// Target of the indirect call / jump at va, from the registers and memory before it executes: `ff /2`, `ff /4` with
// a register or a memory operand (also through fs / gs, 32-bit addressing).
bool indirect_target(TgSandbox* b, u64 va, u64* target) {
    Emu* e = &b->e;
    u8 code[16];
    const u32 n = (u32)emu_mem_peek(&e->mem, va, code, sizeof(code));
    EmuInsnInfo info;
    if (!n || !emu_insn_info(code, n, va, &info)) return false;
    for (u32 i = 0; i < info.mem_count; ++i) {
        const EmuMemOpInfo& m = info.mem[i];
        if (m.hidden || !(m.access & EMU_ACC_READ)) continue;
        u64 ea = (u64)m.disp;
        if (m.base != EMU_NOREG && m.base < EMU_GPR_COUNT) ea += e->cpu.gpr[m.base];
        if (m.index != EMU_NOREG && m.index < EMU_GPR_COUNT) ea += e->cpu.gpr[m.index] * (m.scale ? m.scale : 1);
        if (m.addr32) ea &= 0xFFFFFFFFull;
        if (m.seg == EMU_FS) ea += e->cpu.fs_base;
        else if (m.seg == EMU_GS) ea += e->cpu.gs_base;
        *target = 0;
        const u32 size = m.size == 4 ? 4 : 8;
        return emu_mem_peek(&e->mem, ea, target, size) == size;
    }
    u32 i = 0;
    u8 rex = 0;
    while (i < n && (code[i] == 0x66 || code[i] == 0x67 || code[i] == 0xF2 || code[i] == 0xF3 || code[i] == 0x2E || code[i] == 0x36 ||
                     code[i] == 0x3E || code[i] == 0x26 || code[i] == 0x64 || code[i] == 0x65))
        ++i;
    if (i < n && (code[i] & 0xF0) == 0x40) rex = code[i++];
    if (i + 1 >= n || code[i] != 0xFF || (code[i + 1] >> 6) != 3) return false;
    *target = e->cpu.gpr[(code[i + 1] & 7) | ((rex & 1) << 3)];
    return true;
}

u32 rec_hook(Emu*, u64 va, void* user) {
    TgSandbox* b = (TgSandbox*)user;
    u32 v;
    if (!hm_get(&b->cls, va, &v)) {
        u8 code[16];
        const u32 n = (u32)emu_mem_peek(&b->e.mem, va, code, sizeof(code));
        Insn in = {};
        const u32 len = n ? x86_decode(ARCH_X64, code, n, 0, 0, &in) : 0;
        v = len ? (u32)in.flow | (len << 8) : FLOW_INVALID;
        if (b->cls.count >= MAX_CLS) hm_clear(&b->cls);
        hm_put(&b->cls, va, v);
    }
    const u8 flow = (u8)v;
    if (flow != FLOW_JMP_IND && flow != FLOW_CALL_IND && flow != FLOW_JMP_TABLE) return EMU_HOOK_CONTINUE;
    u64 target;
    if (!indirect_target(b, va, &target)) return EMU_HOOK_CONTINUE;
    const u64 k[2] = { va, target };
    const u64 key = hash64(k, sizeof(k));
    u32 idx;
    if (hm_get(&b->ind_map, key, &idx) && idx < b->indirect.count && b->indirect.data[idx].site == va &&
        b->indirect.data[idx].target == target) {
        ++b->indirect.data[idx].hits;
        return EMU_HOOK_CONTINUE;
    }
    if (b->indirect.count >= MAX_INDIRECT) return EMU_HOOK_CONTINUE;
    TgIndirect* x = vec_push(&b->indirect);
    if (!x) return EMU_HOOK_CONTINUE;
    x->site = va;
    x->target = target;
    x->hits = 1;
    x->import = TG_NONE;
    x->kind = flow == FLOW_CALL_IND ? TG_IND_CALL : TG_IND_JUMP;
    hm_put(&b->ind_map, key, b->indirect.count - 1);
    return EMU_HOOK_CONTINUE;
}

u32 bp_code_hook(Emu* e, u64 va, void* user) {
    TgTarget* t = (TgTarget*)user;
    for (u32 i = 0; i < t->bps.count; ++i) {
        const TgBreakpoint& bp = t->bps.data[i];
        if (!bp.enabled || bp.va != va || (bp.kind != TG_BP_SOFTWARE && bp.kind != TG_BP_HW_EXEC)) continue;
        sb(t)->hit_bp = bp.id;
        emu_stop_set(e, EMU_STOP_HOOK, "breakpoint %u at 0x%llX", bp.id, (unsigned long long)va);
        return EMU_HOOK_STOP;
    }
    return EMU_HOOK_CONTINUE;
}

void bp_mem_hook(void* user, u64 va, u32 size, u8 access, const void*) {
    TgTarget* t = (TgTarget*)user;
    TgSandbox* b = sb(t);
    if (b->hit_bp) return;
    for (u32 i = 0; i < t->bps.count; ++i) {
        const TgBreakpoint& bp = t->bps.data[i];
        if (!bp.enabled || bp.kind < TG_BP_HW_WRITE) continue;
        const u8 want = bp.kind == TG_BP_HW_WRITE ? EMU_ACC_WRITE : bp.kind == TG_BP_HW_READ ? EMU_ACC_READ : EMU_ACC_RMW;
        if (!(access & want) || va >= bp.va + bp.size || va + size <= bp.va) continue;
        b->hit_bp = bp.id;
        b->hit_addr = va;
        b->hit_access = access & EMU_ACC_WRITE ? 2 : 1;
        emu_stop_set(&b->e, EMU_STOP_HOOK, "data breakpoint %u: %s of 0x%llX", bp.id, access & EMU_ACC_WRITE ? "write" : "read",
                     (unsigned long long)va);
        return;
    }
}

bool op_bp_arm(TgTarget* t, TgBreakpoint* bp) {
    TgSandbox* b = sb(t);
    if (bp->va >= EMU_VA_LIMIT) return false;
    if (bp->kind == TG_BP_SOFTWARE || bp->kind == TG_BP_HW_EXEC) {
        bp->handle = emu_hook_code(&b->e, bp->va, bp->va + 1, bp_code_hook, t);
    } else {
        const u8 acc = bp->kind == TG_BP_HW_WRITE ? EMU_ACC_WRITE : bp->kind == TG_BP_HW_READ ? EMU_ACC_READ : EMU_ACC_RMW;
        if (bp->size > EMU_VA_LIMIT - bp->va) return false;
        bp->handle = emu_hook_mem(&b->e, bp->va, bp->va + bp->size, acc, bp_mem_hook, t);
    }
    return bp->handle != 0;
}

void op_bp_disarm(TgTarget* t, TgBreakpoint* bp) {
    TgSandbox* b = sb(t);
    if (!bp->handle) return;
    if (bp->kind == TG_BP_SOFTWARE || bp->kind == TG_BP_HW_EXEC) emu_hook_code_remove(&b->e, bp->handle);
    else emu_hook_mem_remove(&b->e, bp->handle);
    bp->handle = 0;
}

void op_close(TgTarget* t) {
    TgSandbox* b = sb(t);
    if (!b) return;
    if (b->created) win_process_free(&b->p);
    emu_free(&b->e);
    vec_free(&b->calls);
    vec_free(&b->indirect);
    hm_free(&b->cls);
    hm_free(&b->ind_map);
    free(b->stdin_copy);
    free(b);
    t->impl = nullptr;
}

const TgOps s_sandbox_ops = { "sandbox",  op_read,   op_write,     op_query,  op_reg_count,  op_reg_at, op_reg_find, op_reg_get,
                              op_reg_set, op_resume, op_interrupt, op_bp_arm, op_bp_disarm, op_close };

// ---- system call trace ----

// The name an argument carries: an OBJECT_ATTRIBUTES (Length 0x30) -> ObjectName, else nothing. Checks args 0..2.
void object_name(WinProcess* p, WinSyscall* sc, char* out, u32 cap) {
    out[0] = 0;
    for (u32 i = 0; i < 3; ++i) {
        const u64 oa = win_sys_arg(sc, i);
        u32 len = 0;
        u64 us = 0;
        if (oa < 0x10000 || !win_read(p, oa, &len, 4) || len != 0x30 || !win_read(p, oa + 0x10, &us, 8) || !us) continue;
        wchar_t w[120];
        if (win_read_ustr(p, us, w, ARRAY_COUNT(w), nullptr)) utf8_from_wide(out, cap, w);
        return;
    }
}

void on_syscall(WinProcess* p, const WinSyscall* sc, u32 status) {
    TgSandbox* b = (TgSandbox*)p->trace_user;
    ++b->calls_total;
    if (b->calls.count >= TRACE_LIMIT) return;
    TgSyscallRec* r = vec_push(&b->calls);
    if (!r) return;
    WinSyscall copy = *sc;
    r->icount = sc->e->icount;
    r->tid = sc->thread ? sc->thread->tid : 0;
    r->nr = sc->nr;
    r->status = sc->no_result || sc->block ? ~0u : status;
    snprintf(r->name, sizeof(r->name), "%s", sc->name ? sc->name : "?");
    for (u32 i = 0; i < 4; ++i) r->args[i] = win_sys_arg(&copy, i);
    if (sc->no_result || !win_read(p, sc->e->cpu.gpr[EMU_RSP], &r->caller, 8)) r->caller = sc->e->cpu.gpr[EMU_RCX];
    object_name(p, &copy, r->object, sizeof(r->object));
}

}  // namespace

bool tg_is_sandbox(const TgTarget* t) { return t && t->ops == &s_sandbox_ops; }
Emu* tg_sandbox_emu(TgTarget* t) { return tg_is_sandbox(t) ? &sb(t)->e : nullptr; }
WinProcess* tg_sandbox_process(TgTarget* t) { return tg_is_sandbox(t) ? &sb(t)->p : nullptr; }

const u8* tg_sandbox_console(TgTarget* t, u32 stream, u32* size) {
    *size = 0;
    WinProcess* p = tg_sandbox_process(t);
    return p && p->sys && p->sys->con ? win_console_output(p->sys->con, stream, size) : nullptr;
}

const TgSyscallRec* tg_sandbox_syscalls(TgTarget* t, u32* count, u64* total) {
    *count = 0;
    *total = 0;
    if (!tg_is_sandbox(t)) return nullptr;
    *count = sb(t)->calls.count;
    *total = sb(t)->calls_total;
    return sb(t)->calls.data;
}

const WinApiTrace* tg_sandbox_api(TgTarget* t) {
    const WinSandbox* s = win_sandbox(tg_sandbox_process(t));
    return s ? s->trace : nullptr;
}

const TgIndirect* tg_sandbox_indirect(TgTarget* t, u32* count) {
    *count = tg_is_sandbox(t) ? sb(t)->indirect.count : 0;
    return *count ? sb(t)->indirect.data : nullptr;
}

const char* tg_sandbox_stop_msg(TgTarget* t) {
    WinProcess* p = tg_sandbox_process(t);
    return p && p->boot ? p->boot->stop_msg : "";
}

bool tg_sandbox_open(TgTarget* t, const TgSandboxOpts* o, char* err, u32 err_cap) {
    memset(t, 0, sizeof(*t));
    if (!o->exe || !o->exe_size) return snprintf(err, err_cap, "no program bytes"), false;
    TgSandbox* b = (TgSandbox*)calloc(1, sizeof(TgSandbox));
    if (!b) return snprintf(err, err_cap, "out of memory"), false;
    EmuConfig cfg = {};
    cfg.mem_limit = o->mem_limit ? o->mem_limit : 1 * GiB;
    cfg.max_insns = o->max_insns ? o->max_insns : 100000000ull;
    cfg.time_ms = o->time_ms ? o->time_ms : 30000;
    if (!emu_init(&b->e, &cfg)) {
        free(b);
        return snprintf(err, err_cap, "out of memory (emulator)"), false;
    }
    tg_init(t, &s_sandbox_ops, b, TG_EMU_SANDBOX);
    t->default_max_insns = cfg.max_insns;
    t->default_time_ms = cfg.time_ms;
    wchar_t name[260];
    if (!wide_from_utf8(name, ARRAY_COUNT(name), o->name && o->name[0] ? o->name : "sample.exe")) {
        tg_close(t);
        return snprintf(err, err_cap, "bad program name"), false;
    }
    WinProcessOpts po = {};
    po.dll_dir = o->dll_dir;
    if (o->path && wide_from_utf8(b->host_path, ARRAY_COUNT(b->host_path), o->path)) po.image_host = b->host_path;
    po.console_mode = o->console;
    if (o->api_trace) {
        b->sbcfg.api_trace = o->api_trace;
        po.sandbox = &b->sbcfg;
    }
    if (o->stdin_text && o->stdin_text[0]) {
        const u32 n = (u32)strlen(o->stdin_text);
        b->stdin_copy = (char*)malloc(n + 1);
        if (b->stdin_copy) {
            memcpy(b->stdin_copy, o->stdin_text, n + 1);
            po.stdin_data = b->stdin_copy;
            po.stdin_size = n;
        }
    }
    if (o->args && o->args[0]) {
        wchar_t wargs[1024];
        if (!wide_from_utf8(wargs, ARRAY_COUNT(wargs), o->args)) {
            tg_close(t);
            return snprintf(err, err_cap, "bad arguments"), false;
        }
        _snwprintf_s(b->cmdline, ARRAY_COUNT(b->cmdline), _TRUNCATE, L"\"C:\\Users\\User\\Desktop\\%s\" %s", name, wargs);
        po.command_line = b->cmdline;
    }
    b->p.on_syscall = on_syscall;
    b->p.trace_user = b;
    b->created = true;      // win_process_free is safe on a partly built process
    if (!win_process_create(&b->p, &b->e, o->exe, o->exe_size, name, &po, err, err_cap)) {
        tg_close(t);
        return false;
    }
    t->cur_pid = PID;
    TgProcess* pr = vec_push(&t->procs);
    if (pr) {
        pr->pid = PID;
        snprintf(pr->name, sizeof(pr->name), "%s", o->name && o->name[0] ? o->name : "sample.exe");
    }
    // The sample first (module 0, linked to its program for rebasing), then ntdll and whatever else is mapped.
    const u64 image_base = b->p.boot->image_base;
    u64 static_base = image_base;
    const u8* x = o->exe;
    if (o->exe_size > 0x40) {
        u32 nt = 0;
        memcpy(&nt, x + 0x3C, 4);
        if ((u64)nt + 0x18 + 0x20 <= o->exe_size) memcpy(&static_base, x + nt + 0x18 + 0x18, 8);
    }
    TgRegion rg;
    u64 size = 0;
    for (u64 va = image_base; size < (1ull << 32) && tg_query(t, va, &rg) && rg.state != TG_MEM_FREE && rg.alloc_base == image_base;
         va = rg.base + rg.size)
        size = rg.base + rg.size - image_base;
    tg_module_add(t, image_base, size ? size : 0x1000, pr ? pr->name : "sample", o->path, o->prog, static_base);
    b->rec_hook = emu_hook_code(&b->e, image_base, image_base + (size ? size : 0x1000), rec_hook, b);
    sync_tables(t);
    t->state = TG_STATE_STOPPED;
    return true;
}
