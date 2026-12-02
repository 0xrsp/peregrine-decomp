// Deterministic scheduler and clock (boot.h): guest threads run in slices of a fixed number of instructions, waits are
// resolved at slice boundaries in thread order, the clock counts retired instructions (plus time skipped while every
// thread waited), and KUSER_SHARED_DATA's time fields are rewritten from it. Also thread creation (stack + TEB +
// initial context at LdrInitializeThunk) and the system call entry wrapper.
//
// With the system call part (p->sys, sys.h) its clock is the one clock (win_sys_now / win_sys_uptime: same boot time
// and instructions per tick) and its wait engine decides object waits (win_sys_wake / win_sys_idle); the waits of
// win_wait_begin (boot.h) run alongside for handlers that don't go through objects.cpp.
#include "emu/win/process_int.h"
#include "emu/win/sys.h"
#include <windows.h>
#include <stdio.h>

namespace {

constexpr u64 MAX_STACK = 256 * MiB;
constexpr u64 INITIAL_RSP_OFFSET = 0x158;       // context rsp = StackBase - 0x158 (observed on 26300)
constexpr u32 MAX_THREADS = 1024;

void put_ksystem_time(WinProcess* p, u32 off, u64 v) {
    // Writer order of KSYSTEM_TIME: High2Time, LowPart, High1Time (readers retry until High1 == High2).
    const u32 hi = (u32)(v >> 32), lo = (u32)v;
    EmuMem* m = &p->emu->mem;
    emu_mem_poke(m, WIN_KUSD_VA + off + 8, &hi, 4);
    emu_mem_poke(m, WIN_KUSD_VA + off, &lo, 4);
    emu_mem_poke(m, WIN_KUSD_VA + off + 4, &hi, 4);
}

WinThread* thread_at(WinProcess* p, u32 i) { return i < p->threads.count ? &p->threads.data[i] : nullptr; }

bool runnable(WinProcess* p, u32 i) {
    const WinThread* t = &p->threads.data[i];
    if (t->state != WIN_THREAD_READY && t->state != WIN_THREAD_RUNNING) return false;
    return !p->boot || i >= p->boot->tb.count || !p->boot->tb.data[i].suspend;
}

bool others_runnable(WinProcess* p) {
    for (u32 i = 0; i < p->threads.count; ++i)
        if (i != p->cur && runnable(p, i)) return true;
    return false;
}

// The wait of thread i belongs to the system call part's wait engine.
bool sys_wait(WinProcess* p, u32 i) {
    if (!p->sys || i >= p->sys->threads.count) return false;
    return p->sys->threads.data[i].kind != WIN_WAIT_NONE;
}

// Wakes waiting threads whose wait is satisfied or timed out. Returns the earliest pending deadline of
// win_wait_begin waits (0 = none).
u64 poll_waits(WinProcess* p) {
    if (p->sys) win_sys_wake(p);
    u64 next = 0;
    const u64 now = win_now(p);
    for (u32 i = 0; i < p->threads.count; ++i) {
        WinThread* t = &p->threads.data[i];
        WinThreadBoot* tb = win_thread_boot(p, i);
        if (t->state != WIN_THREAD_WAITING || !tb || sys_wait(p, i)) continue;
        if (tb->wait_fn && tb->wait_fn(p, t, tb->wait_data)) {
            t->state = WIN_THREAD_READY;
            tb->wait_fn = nullptr;
            tb->deadline = 0;
            continue;
        }
        if (tb->deadline && now >= tb->deadline) {
            t->ctx.gpr[EMU_RAX] = tb->timeout_status;
            t->state = WIN_THREAD_READY;
            tb->wait_fn = nullptr;
            tb->deadline = 0;
            continue;
        }
        if (tb->deadline && (!next || tb->deadline < next)) next = tb->deadline;
    }
    return next;
}

void advance_clock(WinProcess* p, u64 ticks) {
    if (p->sys) p->sys->skew += ticks;
    else p->boot->idle_ticks += ticks;
}

// Next runnable thread at or after `from` (round robin), ~0u if none.
u32 pick(WinProcess* p, u32 from) {
    const u32 n = p->threads.count;
    for (u32 k = 0; k < n; ++k) {
        const u32 i = (from + k) % n;
        if (runnable(p, i)) return i;
    }
    return ~0u;
}

void stat_unimplemented(WinBoot* b, const char* name, u32 nr) {
    for (u32 i = 0; i < b->unimplemented.count; ++i)
        if (b->unimplemented.data[i].nr == nr) {
            ++b->unimplemented.data[i].calls;
            return;
        }
    vec_push(&b->unimplemented, WinSysStat{ name, nr, 1 });
}

// Syscall entry: clock, statistics, dispatch, then end the slice when the thread blocked / ended / yielded or the
// process ended. A handler that stopped the run while its thread can go on is a yield when another thread can run
// (NtYieldExecution), else a real stop (a deadlock report).
u32 boot_syscall(Emu* e, void* user) {
    WinProcess* p = (WinProcess*)user;
    WinBoot* b = p->boot;
    win_clock_update(p);
    const u32 nr = (u32)e->cpu.gpr[EMU_RAX];
    if (nr >= p->sys_count || !p->sys_fn[nr])
        stat_unimplemented(b, nr < p->sys_count && p->sys_name[nr] ? p->sys_name[nr] : "?", nr);
    if (p->cur < p->threads.count) p->threads.data[p->cur].state = WIN_THREAD_RUNNING;
    const u32 r = win_syscall_dispatch(e, p);
    if (p->exited) {
        if (!e->stop_pending) emu_stop_set(e, EMU_STOP_HOOK, "process exited (0x%X)", p->exit_code);
        return EMU_HOOK_STOP;
    }
    WinThread* t = thread_at(p, p->cur);
    const bool blocked = t && (t->state == WIN_THREAD_WAITING || t->state == WIN_THREAD_TERMINATED || !runnable(p, p->cur));
    if (blocked || b->switch_pending || ((r != EMU_HOOK_CONTINUE || e->stop_pending) && others_runnable(p))) {
        b->switch_pending = true;
        if (!e->stop_pending) emu_stop_set(e, EMU_STOP_HOOK, "thread switch");
        return EMU_HOOK_STOP;
    }
    return r;
}

u32 sys_create_thread(WinProcess* p, u64 start, u64 arg, u64 commit, u64 reserve, bool suspended, void*) {
    const u32 i = win_thread_create(p, start, arg, reserve, commit, false);
    // The system call part's model of a suspended thread: WAITING without a wait (NtResumeThread makes it READY).
    if (i != ~0u && suspended) p->threads.data[i].state = WIN_THREAD_WAITING;
    return i;
}

}  // namespace

void win_sched_attach_sys(WinProcess* p) {
    if (p->sys) p->sys->hooks.create_thread = sys_create_thread;
}

// ---- clock ----

u64 win_interrupt_time(const WinProcess* p) {
    if (p->sys) return win_sys_uptime(p);
    return p->emu->icount / WIN_INSNS_PER_TICK + (p->boot ? p->boot->idle_ticks : 0);
}
u64 win_system_time(const WinProcess* p) {
    if (p->sys) return win_sys_now(p);
    return (p->boot ? p->boot->start_time : WIN_DEFAULT_START_TIME) + win_interrupt_time(p);
}
u64 win_now(const WinProcess* p) { return win_interrupt_time(p); }
u64 win_qpc(const WinProcess* p) { return win_interrupt_time(p); }

u64 win_deadline(const WinProcess* p, i64 t) {
    const u64 now = win_now(p);
    u64 ticks;
    if (t < 0) {
        ticks = t == INT64_MIN ? (u64)INT64_MAX : (u64)-t;
    } else {
        const u64 st = win_system_time(p);
        ticks = (u64)t > st ? (u64)t - st : 0;
    }
    const u64 d = ticks > ~0ull - now ? ~0ull : now + ticks;
    return d ? d : 1;
}

void win_clock_update(WinProcess* p) {
    const u64 it = win_interrupt_time(p);
    put_ksystem_time(p, WIN_KUSD_INTERRUPT_TIME, it);
    put_ksystem_time(p, WIN_KUSD_SYSTEM_TIME, win_system_time(p));
    put_ksystem_time(p, WIN_KUSD_TICK_COUNT, it / 156250);     // 15.625 ms ticks (TickCountMultiplier 0x0FA00000)
}

// ---- threads ----

WinThreadBoot* win_thread_boot(WinProcess* p, u32 i) { return p->boot && i < p->boot->tb.count ? &p->boot->tb.data[i] : nullptr; }

u32 win_thread_create(WinProcess* p, u64 start, u64 arg, u64 reserve, u64 commit, bool suspended) {
    WinBoot* b = p->boot;
    EmuMem* m = &p->emu->mem;
    if (!b || p->threads.count >= MAX_THREADS) return ~0u;
    reserve = (reserve ? reserve : 1 * MiB);
    if (reserve > MAX_STACK) reserve = MAX_STACK;
    reserve = (reserve + WIN_GRAN - 1) & ~(WIN_GRAN - 1);
    commit = emu_page_up(commit ? commit : EMU_PAGE);
    if (commit + 5 * EMU_PAGE > reserve) commit = reserve - 5 * EMU_PAGE;
    u64 lo;
    if (!emu_mem_find_free(m, WIN_LOW, WIN_KUSD_VA, reserve, WIN_GRAN, false, &lo) &&
        !emu_mem_find_free(m, 0x80000000ull, EMU_VA_LIMIT, reserve, WIN_GRAN, false, &lo))
        return ~0u;
    if (emu_mem_reserve(m, lo, reserve, EMU_PROT_RW, EMU_MEM_PRIVATE) != EMU_MEM_OK) return ~0u;
    const u64 base = lo + reserve, limit = base - commit;
    if (emu_mem_commit(m, limit, commit, EMU_PROT_RW) != EMU_MEM_OK ||
        emu_mem_commit(m, limit - 3 * EMU_PAGE, 3 * EMU_PAGE, EMU_PROT_RW | EMU_PROT_GUARD) != EMU_MEM_OK) {
        emu_mem_release(m, lo);
        return ~0u;
    }
    const u32 tid = b->next_tid;
    const u64 teb = win_teb_create(p, tid, base, limit, lo, p->threads.count == 0);
    if (!teb) {
        emu_mem_release(m, lo);
        return ~0u;
    }
    // The CONTEXT RtlUserThreadStart resumes from, below the initial rsp; LdrInitializeThunk(Context, NtdllBase) is
    // entered like a called function (rsp = 8 mod 16, a zero return address).
    EmuCpu c;
    emu_cpu_reset(&c);
    c.rip = b->rtl_user_thread_start;
    c.gpr[EMU_RCX] = start;
    c.gpr[EMU_RDX] = arg;
    c.gpr[EMU_RSP] = base - INITIAL_RSP_OFFSET;
    c.rflags = 0x200 | EMU_FLAGS_FIXED;
    c.mxcsr = 0x1F80;
    c.gs_base = teb;
    u8 ctx[WIN_CTX_SIZE];
    win_context_from_cpu(&c, WIN_CONTEXT_FULL, ctx);
    const u64 ctx_va = (c.gpr[EMU_RSP] - WIN_CTX_SIZE) & ~15ull;
    if (emu_mem_poke(m, ctx_va, ctx, sizeof(ctx)) != sizeof(ctx)) return ~0u;
    WinThread* t = vec_push(&p->threads);
    WinThreadBoot* tb = vec_push(&b->tb);
    if (!t || !tb) return ~0u;
    t->tid = tid;
    t->state = WIN_THREAD_READY;
    t->teb = teb;
    t->stack_base = base;
    t->stack_limit = limit;
    t->ctx = c;
    t->ctx.rip = b->ldr_initialize_thunk;
    t->ctx.gpr[EMU_RCX] = ctx_va;
    t->ctx.gpr[EMU_RDX] = b->ntdll_base;
    t->ctx.gpr[EMU_RSP] = ctx_va - 8;
    // Thread object (waitable, signaled at exit by the system call part).
    const u32 idx = p->threads.count - 1;
    const u64 h = win_handle_new(p, WIN_OBJ_THREAD, idx, 0x1FFFFF);
    if (h) {
        t->obj = win_handle_obj(p, h);
        ++p->objects.data[t->obj - 1].refs;     // the thread's own reference outlives the handle
        win_handle_close(p, h);
    }
    tb->suspend = suspended ? 1 : 0;
    tb->stack_reserve_lo = lo;
    tb->timeout_status = WIN_STATUS_TIMEOUT;
    b->next_tid += 4;
    return idx;
}

void win_thread_exit(WinProcess* p, u32 i, u32 code) {
    if (p->sys) {
        win_sys_thread_exit(p, i, code);
    } else if (WinThread* t = thread_at(p, i)) {
        t->state = WIN_THREAD_TERMINATED;
        t->exit_code = code;
    }
    if (WinThreadBoot* tb = win_thread_boot(p, i)) tb->wait_fn = nullptr;
}

void win_wait_begin(WinSyscall* sc, u64 deadline, WinWaitFn fn, const u64* data, u32 count, u32 timeout_status) {
    WinProcess* p = sc->proc;
    WinThread* t = thread_at(p, p->cur);
    WinThreadBoot* tb = win_thread_boot(p, p->cur);
    if (!t || !tb) return;
    t->state = WIN_THREAD_WAITING;
    tb->deadline = deadline;
    tb->wait_fn = fn;
    tb->timeout_status = timeout_status;
    memset(tb->wait_data, 0, sizeof(tb->wait_data));
    if (data) memcpy(tb->wait_data, data, 8ull * (count < 6 ? count : 6));
    sc->block = true;
}

void win_thread_wake(WinProcess* p, u32 i, u32 status) {
    WinThread* t = thread_at(p, i);
    if (!t || t->state != WIN_THREAD_WAITING) return;
    t->ctx.gpr[EMU_RAX] = status;
    t->state = WIN_THREAD_READY;
    if (WinThreadBoot* tb = win_thread_boot(p, i)) {
        tb->wait_fn = nullptr;
        tb->deadline = 0;
    }
}

void win_yield(WinSyscall* sc) {
    if (sc->proc->boot) sc->proc->boot->switch_pending = true;
}

// ---- run ----

u8 win_process_run(WinProcess* p, const WinRunOpts* o) {
    Emu* e = p->emu;
    WinBoot* b = p->boot;
    const u64 budget = o && o->max_insns ? o->max_insns : e->default_max_insns;
    const u64 end = e->icount + budget < e->icount ? ~0ull : e->icount + budget;
    const u32 ms = o && o->time_ms ? o->time_ms : e->default_time_ms;
    const u64 wall_end = GetTickCount64() + ms;
    b->stop_msg[0] = 0;
    for (;;) {
        if (p->exited) {
            if (!b->stop_msg[0]) snprintf(b->stop_msg, sizeof(b->stop_msg), "process exited (0x%X)", p->exit_code);
            return EMU_STOP_NONE;
        }
        // All threads ended: the process ends with the last thread's exit code (as NtTerminateThread on the last one).
        u32 alive = 0;
        for (u32 i = 0; i < p->threads.count; ++i) alive += p->threads.data[i].state != WIN_THREAD_TERMINATED;
        if (!alive) {
            p->exited = true;
            p->exit_code = p->threads.count ? p->threads.data[p->cur < p->threads.count ? p->cur : 0].exit_code : 0;
            continue;
        }
        const u64 next_deadline = poll_waits(p);
        u32 next = pick(p, p->cur);
        if (next == ~0u) {
            // Nothing can run: only time can change that. Skip to the earliest deadline of either wait engine.
            if (p->sys && win_sys_idle(p)) continue;
            if (!next_deadline) {
                snprintf(b->stop_msg, sizeof(b->stop_msg), "every thread waits without a timeout (deadlock)");
                emu_stop_set(e, EMU_STOP_HOOK, "%s", b->stop_msg);
                return EMU_STOP_HOOK;
            }
            const u64 now = win_now(p);
            if (next_deadline > now) advance_clock(p, next_deadline - now);
            continue;
        }
        if (e->icount >= end) {
            snprintf(b->stop_msg, sizeof(b->stop_msg), "instruction limit (%llu)", (unsigned long long)budget);
            return EMU_STOP_INSN_LIMIT;
        }
        const u64 now_ms = GetTickCount64();
        if (now_ms >= wall_end) {
            snprintf(b->stop_msg, sizeof(b->stop_msg), "time limit (%u ms)", ms);
            return EMU_STOP_TIME_LIMIT;
        }
        if (next != b->last_run) ++b->switches;
        b->last_run = next;
        p->cur = next;
        WinThread* t = &p->threads.data[next];
        t->state = WIN_THREAD_RUNNING;
        e->cpu = t->ctx;
        EmuRunOpts ro = {};
        ro.max_insns = end - e->icount < b->quantum ? end - e->icount : b->quantum;
        ro.time_ms = (u32)(wall_end - now_ms);
        b->switch_pending = false;
        const u8 why = emu_run(e, &ro);
        ++b->slices;
        t = &p->threads.data[next];         // the vector may have grown (thread creation)
        t->ctx = e->cpu;
        win_clock_update(p);
        if (t->state == WIN_THREAD_RUNNING) t->state = WIN_THREAD_READY;
        if (p->exited) continue;
        if (why == EMU_STOP_INSN_LIMIT) {
            if (e->icount < end) p->cur = (next + 1) % p->threads.count;      // slice used up: round robin
            continue;
        }
        if (why == EMU_STOP_HOOK && b->switch_pending) {
            p->cur = (next + 1) % p->threads.count;
            continue;
        }
        snprintf(b->stop_msg, sizeof(b->stop_msg), "%s", e->stop.msg[0] ? e->stop.msg : emu_stop_name(why));
        return why;
    }
}

u32 win_boot_syscall_entry(Emu* e, void* user) { return boot_syscall(e, user); }
