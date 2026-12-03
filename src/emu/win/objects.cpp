// Object / handle system calls and synchronization (sys.h): NtClose / NtDuplicateObject / NtQueryObject, events,
// mutants, semaphores, timers, keyed events, alert-by-thread-id, I/O completion ports, worker factories, the wait
// engine on the bring-up scheduler (win_wait_begin + a polled wait function), object-manager directories and links, thread
// and process termination.
//
// WinObject fields per type: EVENT value bit0 = synchronization (auto-reset); MUTANT data = owner tid, value =
// recursion, flags bit0 = abandoned; SEMAPHORE value = count, data2 = maximum; TIMER value = due time (0 = not set),
// data2 = period ms, flags bit0 = synchronization timer; THREAD data = WinProcess.threads index; IOCP data =
// WinSys.iocps index + 1; OTHER flags = WinSysOtherKind.
#include "emu/win/sys.h"
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

namespace {


u32 cur_tid(WinSyscall* sc) { return sc->thread ? sc->thread->tid : 1; }
u32 cur_index(WinSyscall* sc) { return sc->proc->cur; }

// Creates a (possibly named) object and writes its handle. `exists` objects are reopened under OBJ_OPENIF.
u32 create_obj(WinSyscall* sc, u64 out_handle, u64 oa_va, u8 type, u16 flags, u32 access, WinObject** out) {
    WinProcess* p = sc->proc;
    WinObjAttr oa;
    if (const u32 st = win_sys_read_oa(sc, oa_va, &oa, true)) return st;
    *out = nullptr;
    if (oa.len) {
        const u32 old = win_sys_name_find(p, oa.name, oa.len);
        if (old) {
            WinObject* o = win_sys_obj(p, old);
            if (o->type != type || o->flags != flags) return WIN_STATUS_OBJECT_TYPE_MISMATCH;
            const u64 h = win_handle_add(p, old, access);
            if (!h) return WIN_STATUS_NO_MEMORY;
            if (!win_sys_put_u64(sc, out_handle, h)) {
                win_sys_close(p, h);
                return WIN_STATUS_ACCESS_VIOLATION;
            }
            return WIN_STATUS_OBJECT_NAME_EXISTS;   // success code: the caller keeps the existing state
        }
    }
    const u64 h = win_handle_new(p, type, 0, access);
    if (!h) return WIN_STATUS_NO_MEMORY;
    WinObject* o = win_handle_get(p, h, WIN_OBJ_NONE);
    o->flags = flags;
    if (oa.len) win_sys_name_add(p, oa.name, oa.len, win_handle_obj(p, h));
    if (!win_sys_put_u64(sc, out_handle, h)) {
        win_sys_close(p, h);
        return WIN_STATUS_ACCESS_VIOLATION;
    }
    *out = win_handle_get(p, h, WIN_OBJ_NONE);
    return WIN_STATUS_SUCCESS;
}

u32 open_obj(WinSyscall* sc, u64 out_handle, u32 access, u64 oa_va, u8 type) {
    WinProcess* p = sc->proc;
    WinObjAttr oa;
    if (const u32 st = win_sys_read_oa(sc, oa_va, &oa, false)) return st;
    if (!oa.len) return WIN_STATUS_OBJECT_NAME_INVALID;
    const u32 obj = win_sys_name_find(p, oa.name, oa.len);
    if (!obj) return WIN_STATUS_OBJECT_NAME_NOT_FOUND;
    if (win_sys_obj(p, obj)->type != type) return WIN_STATUS_OBJECT_TYPE_MISMATCH;
    const u64 h = win_handle_add(p, obj, access);
    if (!h) return WIN_STATUS_NO_MEMORY;
    if (!win_sys_put_u64(sc, out_handle, h)) {
        win_sys_close(p, h);
        return WIN_STATUS_ACCESS_VIOLATION;
    }
    return WIN_STATUS_SUCCESS;
}

// ---- waits ----

constexpr u64 INSNS_PER_MS = 1000000;       // the bring-up clock: 1 instruction = 1 ns

void timer_update(WinProcess* p, WinObject* o) {
    if (o->type != WIN_OBJ_TIMER || !o->value) return;
    const u64 now = win_now(p);
    if (now < o->value) return;
    o->signaled = 1;
    if (o->data2) {
        const u64 period = (u64)o->data2 * INSNS_PER_MS;
        const u64 steps = (now - o->value) / period + 1;
        constexpr u64 MAX_CLOCK = ~0ull / 2;
        o->value = o->value >= MAX_CLOCK || steps > (MAX_CLOCK - o->value) / period ? 0 : o->value + steps * period;
    } else {
        o->value = 0;
    }
}

void acquire(WinProcess* p, WinObject* o, u32 tid) {
    (void)p;
    switch (o->type) {
        case WIN_OBJ_EVENT:
            if (o->value & 1) o->signaled = 0;
            break;
        case WIN_OBJ_MUTANT:
            o->data = tid;
            ++o->value;
            o->signaled = 0;
            break;
        case WIN_OBJ_SEMAPHORE:
            if (o->value) --o->value;
            o->signaled = o->value != 0;
            break;
        case WIN_OBJ_TIMER:
            if (o->flags & 1) o->signaled = 0;
            break;
    }
}

WinSysIocp* iocp_of(WinProcess* p, WinObject* o) {
    if (!o || o->type != WIN_OBJ_IOCP || !o->data || o->data > p->sys->iocps.count) return nullptr;
    return &p->sys->iocps.data[o->data - 1];
}

// Pending wait completion packets whose target is signalled now: the wait is satisfied (auto-reset objects consumed)
// and the packet goes to its port, as the kernel's wait block does. Called before IOCP waits look at their queue and
// whenever an object was signalled (wake_waiters); timers signal by time, which the waits' deadlines cover (do_wait).
void fire_wait_packets(WinProcess* p) {
    Vec<WinSysWaitPacket>& v = p->sys->wait_packets;
    for (u32 i = 0; i < v.count;) {
        const WinSysWaitPacket wp = v.data[i];
        WinObject* t = win_sys_obj(p, wp.target_obj);
        WinSysIocp* q = iocp_of(p, win_sys_obj(p, wp.iocp_obj));
        if (t && q && !win_sys_signaled(p, t, 0)) {
            ++i;
            continue;
        }
        if (t && q && q->q.count < (1u << 20)) {
            acquire(p, t, 0);
            vec_push(&q->q, WinSysPacket{ wp.key, wp.apc, wp.info, wp.status });
        }
        v.data[i] = v.data[--v.count];          // fired, or its target / port is gone
    }
}

// Earliest due time (win_now units) of a timer some pending packet for port object `iocp` waits on; 0 = none.
u64 packet_timer_due(WinProcess* p, u32 iocp) {
    u64 d = 0;
    for (u32 i = 0; i < p->sys->wait_packets.count; ++i) {
        const WinSysWaitPacket& wp = p->sys->wait_packets.data[i];
        const WinObject* o = wp.iocp_obj == iocp ? win_sys_obj(p, wp.target_obj) : nullptr;
        if (o && o->type == WIN_OBJ_TIMER && o->value && (!d || o->value < d)) d = o->value;
    }
    return d;
}

// Dequeues completion packets for an IOCP wait; writes the guest outputs. False when the queue is empty.
bool iocp_take(WinProcess* p, WinSysThread* w, u32* status) {
    fire_wait_packets(p);
    WinSysIocp* q = iocp_of(p, win_sys_obj(p, w->objs[0]));
    if (!q || q->head >= q->q.count) return false;
    if (w->key == 0) {
        // NtRemoveIoCompletion: out = KeyContext*, ApcContext*, IoStatusBlock*
        const WinSysPacket pk = q->q.data[q->head++];
        const u64 iosb[2] = { pk.status, pk.info };
        if (!win_write(p, w->out[0], &pk.key, 8) || !win_write(p, w->out[1], &pk.apc_ctx, 8) ||
            !win_write(p, w->out[2], iosb, 16))
            *status = WIN_STATUS_ACCESS_VIOLATION;
        else
            *status = WIN_STATUS_SUCCESS;
    } else {
        // NtRemoveIoCompletionEx: out = entries, count, removed*. FILE_IO_COMPLETION_INFORMATION = key, apc, iosb
        u32 n = 0;
        while (n < w->out[1] && q->head < q->q.count) {
            const WinSysPacket pk = q->q.data[q->head];
            const u64 e[4] = { pk.key, pk.apc_ctx, pk.status, pk.info };
            if (!win_write(p, w->out[0] + 32ull * n, e, 32)) break;
            ++q->head;
            ++n;
        }
        if (w->out[2]) win_write(p, w->out[2], &n, 4);
        *status = n ? WIN_STATUS_SUCCESS : WIN_STATUS_ACCESS_VIOLATION;
    }
    if (q->head == q->q.count) q->head = q->q.count = 0;
    return true;
}

// Completes the wait if it can be satisfied now (timeouts are the scheduler's). Returns true with *status.
bool try_complete(WinProcess* p, u32 index, WinSysThread* w, u32* status) {
    const u32 tid = index < p->threads.count ? p->threads.data[index].tid : 1;
    switch (w->kind) {
        case WIN_WAIT_OBJECTS: {
            if (w->all) {
                for (u32 i = 0; i < w->count; ++i) {
                    WinObject* o = win_sys_obj(p, w->objs[i]);
                    if (!o || !win_sys_signaled(p, o, tid)) return false;
                }
                bool abandoned = false;
                for (u32 i = 0; i < w->count; ++i) {
                    WinObject* o = win_sys_obj(p, w->objs[i]);
                    if (o->type == WIN_OBJ_MUTANT && (o->flags & 1)) {
                        abandoned = true;
                        o->flags &= ~1;
                    }
                    acquire(p, o, tid);
                }
                *status = abandoned ? WIN_STATUS_ABANDONED_WAIT_0 : WIN_STATUS_WAIT_0;
                return true;
            }
            for (u32 i = 0; i < w->count; ++i) {
                WinObject* o = win_sys_obj(p, w->objs[i]);
                if (!o || !win_sys_signaled(p, o, tid)) continue;
                const bool abandoned = o->type == WIN_OBJ_MUTANT && (o->flags & 1);
                if (abandoned) o->flags &= ~1;
                acquire(p, o, tid);
                *status = (abandoned ? WIN_STATUS_ABANDONED_WAIT_0 : WIN_STATUS_WAIT_0) + i;
                return true;
            }
            return false;
        }
        case WIN_WAIT_ALERT:
            if (!w->alerted) return false;
            w->alerted = 0;
            *status = WIN_STATUS_ALERTED;
            return true;
        case WIN_WAIT_IOCP: return iocp_take(p, w, status);
        default: return false;
    }
}

// WinWaitFn polled by the bring-up scheduler: data[0] = the thread index.
bool wait_poll(WinProcess* p, WinThread* t, const u64* data) {
    const u32 idx = (u32)data[0];
    if (!p->sys || idx >= p->sys->threads.count) return false;
    WinSysThread* w = &p->sys->threads.data[idx];
    u32 st;
    if (!try_complete(p, idx, w, &st)) return false;
    w->kind = WIN_WAIT_NONE;
    t->ctx.gpr[EMU_RAX] = st;
    return true;
}

// Completes the waits an object signal satisfied right away (the scheduler would only see them at its next pass;
// NtPulseEvent needs it now).
void wake_waiters(WinProcess* p) {
    if (!p->sys) return;
    fire_wait_packets(p);
    for (u32 i = 0; i < p->threads.count && i < p->sys->threads.count; ++i) {
        WinThread* t = &p->threads.data[i];
        if (t->state != WIN_THREAD_WAITING || p->sys->threads.data[i].kind == WIN_WAIT_NONE) continue;
        const u64 data[1] = { i };
        if (wait_poll(p, t, data)) win_thread_wake(p, i, (u32)t->ctx.gpr[EMU_RAX]);
    }
}

// The current thread waits as described by `w` until `deadline` (win_now units, 0 = none; `poll` = a zero timeout):
// completes now, or blocks through win_wait_begin (the scheduler runs other threads, skips idle time, reports
// deadlocks). Without the bring-up scheduler a wait that can't complete times out at once, or stops the run when it
// has no timeout. Returns the status for rax (ignored when blocked).
u32 do_wait(WinSyscall* sc, WinSysThread* w, u64 deadline, bool poll, u32 timeout_status = WIN_STATUS_TIMEOUT) {
    WinProcess* p = sc->proc;
    const u32 idx = cur_index(sc);
    u32 st;
    if (try_complete(p, idx, w, &st)) {
        w->kind = WIN_WAIT_NONE;
        return st;
    }
    if (poll) {
        w->kind = WIN_WAIT_NONE;
        return timeout_status;
    }
    if (!win_thread_boot(p, idx)) {
        w->kind = WIN_WAIT_NONE;
        if (deadline) return timeout_status;
        sc->no_result = true;
        sc->e->cpu.rip -= 2;            // stop at the syscall: resuming retries it
        emu_stop_set(sc->e, EMU_STOP_HOOK, "deadlock: thread %u waits forever (%s)", cur_tid(sc), sc->name);
        return WIN_STATUS_PENDING;
    }
    // timers among the objects fire by themselves: wake up at their due time (the poll sees them signaled first)
    u64 d = deadline;
    if (w->kind == WIN_WAIT_OBJECTS)
        for (u32 i = 0; i < w->count; ++i) {
            const WinObject* o = win_sys_obj(p, w->objs[i]);
            if (o && o->type == WIN_OBJ_TIMER && o->value && (!d || o->value < d)) d = o->value;
        }
    if (w->kind == WIN_WAIT_IOCP) {     // a thread-pool timer behind a wait packet wakes the port's waiter
        const u64 due = packet_timer_due(p, w->objs[0]);
        if (due && (!d || due < d)) d = due;
    }
    const u64 data[1] = { idx };
    win_wait_begin(sc, d, wait_poll, data, 1, timeout_status);
    return WIN_STATUS_PENDING;
}

WinSysThread* cur_wait(WinSyscall* sc) {
    WinSysThread* w = win_sys_thread(sc->proc, cur_index(sc));
    if (w) {
        const u8 alerted = w->alerted;
        *w = {};
        w->alerted = alerted;
    }
    return w;
}

// Timeout argument (PLARGE_INTEGER, may be null = none): deadline in win_now units, *poll for a zero timeout.
bool read_timeout(WinSyscall* sc, u64 ptr, u64* deadline, bool* poll) {
    *deadline = 0;
    *poll = false;
    if (!ptr) return true;
    u64 v;
    if (!win_sys_get_u64(sc, ptr, &v)) return false;
    *poll = v == 0;
    *deadline = win_deadline(sc->proc, (i64)v);
    return true;
}

u32 wait_objects(WinSyscall* sc, const u64* handles, u32 n, bool all, bool alertable, u64 timeout_ptr) {
    WinProcess* p = sc->proc;
    WinSysThread* w = cur_wait(sc);
    if (!w) return WIN_STATUS_NO_MEMORY;
    w->kind = WIN_WAIT_OBJECTS;
    w->all = all;
    w->alertable = alertable;
    for (u32 i = 0; i < n; ++i) {
        u32 obj;
        if (handles[i] == WIN_CURRENT_PROCESS) {
            obj = 0;
            w->kind = WIN_WAIT_DELAY;   // the own process never ends while a thread waits on it: time only
        } else if (handles[i] == WIN_CURRENT_THREAD) {
            w->kind = WIN_WAIT_DELAY;
            obj = 0;
        } else {
            obj = win_handle_obj(p, handles[i]);
            if (!obj || !win_sys_obj(p, obj)) return WIN_STATUS_INVALID_HANDLE;
            const u8 t = win_sys_obj(p, obj)->type;
            if (t == WIN_OBJ_KEY || t == WIN_OBJ_SECTION || t == WIN_OBJ_TOKEN || t == WIN_OBJ_DIRECTORY)
                return WIN_STATUS_OBJECT_TYPE_MISMATCH;
        }
        w->objs[i] = obj;
    }
    w->count = n;
    u64 deadline;
    bool poll;
    if (!read_timeout(sc, timeout_ptr, &deadline, &poll)) return WIN_STATUS_ACCESS_VIOLATION;
    return do_wait(sc, w, deadline, poll);
}

u32 keyed_obj(WinSyscall* sc, u64 h, u32* obj) {
    WinProcess* p = sc->proc;
    if (!h) {
        *obj = 0;
        return WIN_STATUS_SUCCESS;
    }
    WinObject* o = win_handle_get(p, h, WIN_OBJ_OTHER);
    if (!o || o->flags != WIN_OTHER_KEYED_EVENT) return WIN_STATUS_INVALID_HANDLE;
    *obj = win_handle_obj(p, h);
    return WIN_STATUS_SUCCESS;
}

// A thread blocked in the counterpart keyed-event call with this (object, key): wake it with SUCCESS.
bool keyed_match(WinProcess* p, u8 kind, u32 obj, u64 key, u32 self) {
    WinSys* s = p->sys;
    for (u32 i = 0; i < s->threads.count && i < p->threads.count; ++i) {
        WinSysThread* w = &s->threads.data[i];
        if (i == self || w->kind != kind || w->keyed_obj != obj || w->key != key) continue;
        if (p->threads.data[i].state != WIN_THREAD_WAITING) continue;
        w->kind = WIN_WAIT_NONE;
        win_thread_wake(p, i, WIN_STATUS_SUCCESS);
        return true;
    }
    return false;
}

}  // namespace

// ---- threads / process ----

WinSysThread* win_sys_thread(WinProcess* p, u32 index) {
    WinSys* s = p->sys;
    if (!s || index > 0xFFFF) return nullptr;
    while (s->threads.count <= index)
        if (!vec_push(&s->threads)) return nullptr;
    return &s->threads.data[index];
}

bool win_sys_signaled(WinProcess* p, WinObject* o, u32 tid) {
    switch (o->type) {
        case WIN_OBJ_MUTANT: return o->value == 0 || o->data == tid;
        case WIN_OBJ_SEMAPHORE: return o->value != 0;
        case WIN_OBJ_TIMER: timer_update(p, o); return o->signaled != 0;
        case WIN_OBJ_PROCESS: return p->exited;
        case WIN_OBJ_THREAD:
            return o->signaled || (o->data < p->threads.count && p->threads.data[o->data].state == WIN_THREAD_TERMINATED);
        case WIN_OBJ_FILE: return true;             // synchronous I/O: always complete
        case WIN_OBJ_IOCP: {
            WinSysIocp* q = iocp_of(p, o);
            return q && q->head < q->q.count;
        }
        default: return o->signaled != 0;
    }
}

void win_sys_process_exit(WinProcess* p, u32 code) {
    if (!p->exited) {
        p->exited = true;
        p->exit_code = code;
    }
    for (u32 i = 0; i < p->threads.count; ++i)
        if (p->threads.data[i].state != WIN_THREAD_TERMINATED) {
            if (p->boot) win_thread_exit(p, i, code);
            p->threads.data[i].state = WIN_THREAD_TERMINATED;
            p->threads.data[i].exit_code = code;
        }
    if (p->emu) emu_stop_set(p->emu, EMU_STOP_HOOK, "process exited with code %u (0x%X)", code, code);
}

void win_sys_thread_exit(WinProcess* p, u32 index, u32 code) {
    if (index >= p->threads.count) {
        win_sys_process_exit(p, code);
        return;
    }
    if (p->boot) win_thread_exit(p, index, code);
    WinThread* t = &p->threads.data[index];
    t->state = WIN_THREAD_TERMINATED;
    t->exit_code = code;
    if (WinObject* o = win_sys_obj(p, t->obj)) o->signaled = 1;
    // mutants it owned are abandoned
    for (u32 i = 0; i < p->objects.count; ++i) {
        WinObject* o = &p->objects.data[i];
        if (o->refs && o->type == WIN_OBJ_MUTANT && o->value && o->data == t->tid) {
            o->value = 0;
            o->data = 0;
            o->flags |= 1;
            o->signaled = 1;
        }
    }
    // the last thread ends the process (the bring-up's run loop does the same for its threads)
    bool any = false;
    for (u32 i = 0; i < p->threads.count; ++i)
        if (p->threads.data[i].state != WIN_THREAD_TERMINATED) any = true;
    if (!any) win_sys_process_exit(p, code);
}

// ---- handles ----

WIN_SYSCALL(NtClose) {
    const u64 h = win_sys_arg(sc, 0);
    if (h == WIN_CURRENT_PROCESS || h == WIN_CURRENT_THREAD) return WIN_STATUS_SUCCESS;
    return win_sys_close(sc->proc, h) ? WIN_STATUS_SUCCESS : WIN_STATUS_INVALID_HANDLE;
}

// NtDuplicateObject(SourceProcess, SourceHandle, TargetProcess, *TargetHandle, DesiredAccess, HandleAttributes, Options)
WIN_SYSCALL(NtDuplicateObject) {
    WinProcess* p = sc->proc;
    const u64 sp = win_sys_arg(sc, 0), sh = win_sys_arg(sc, 1), tp = win_sys_arg(sc, 2), out = win_sys_arg(sc, 3);
    const u32 access = (u32)win_sys_arg(sc, 4), options = (u32)win_sys_arg(sc, 6);
    if (!win_sys_is_self(p, sp)) return WIN_STATUS_INVALID_HANDLE;
    constexpr u32 DUPLICATE_CLOSE_SOURCE = 1, DUPLICATE_SAME_ACCESS = 2;
    u32 obj;
    if (sh == WIN_CURRENT_PROCESS) {
        obj = 0;
        // a real handle to the process: create a process object
        const u64 h = win_handle_new(p, WIN_OBJ_PROCESS, 0, 0x1FFFFF);
        if (!h) return WIN_STATUS_NO_MEMORY;
        if (!tp || !win_sys_is_self(p, tp)) {
            win_sys_close(p, h);
            return tp ? WIN_STATUS_INVALID_HANDLE : WIN_STATUS_SUCCESS;
        }
        if (out && !win_sys_put_u64(sc, out, h)) return WIN_STATUS_ACCESS_VIOLATION;
        return WIN_STATUS_SUCCESS;
    }
    if (sh == WIN_CURRENT_THREAD) {
        obj = sc->thread ? sc->thread->obj : 0;
        if (!obj) {
            const u64 h = win_handle_new(p, WIN_OBJ_THREAD, p->cur, 0x1FFFFF);
            if (!h) return WIN_STATUS_NO_MEMORY;
            obj = win_handle_obj(p, h);
            if (sc->thread) {
                sc->thread->obj = obj;
                ++p->objects.data[obj - 1].refs;        // the thread's own reference
            }
            win_sys_close(p, h);
        }
    } else {
        obj = win_handle_obj(p, sh);
        if (!obj || !win_sys_obj(p, obj)) return WIN_STATUS_INVALID_HANDLE;
    }
    u64 h = 0;
    if (tp) {
        if (!win_sys_is_self(p, tp)) return WIN_STATUS_INVALID_HANDLE;
        const u32 acc = (options & DUPLICATE_SAME_ACCESS) && sh != WIN_CURRENT_THREAD
                            ? p->handles.data[(sh & ~3ull) / 4 - 1].access
                            : access;
        h = win_handle_add(p, obj, acc);
        if (!h) return WIN_STATUS_NO_MEMORY;
    }
    if ((options & DUPLICATE_CLOSE_SOURCE) && sh != WIN_CURRENT_THREAD) win_sys_close(p, sh);
    if (out && h && !win_sys_put_u64(sc, out, h)) return WIN_STATUS_ACCESS_VIOLATION;
    return WIN_STATUS_SUCCESS;
}

WIN_SYSCALL(NtCompareObjects) {
    WinProcess* p = sc->proc;
    const u32 a = win_handle_obj(p, win_sys_arg(sc, 0)), b = win_handle_obj(p, win_sys_arg(sc, 1));
    if (!a || !b) return WIN_STATUS_INVALID_HANDLE;
    return a == b ? WIN_STATUS_SUCCESS : WIN_STATUS_NOT_SAME_OBJECT;
}

namespace {

const wchar_t* type_name(u8 t, u16 flags) {
    switch (t) {
        case WIN_OBJ_PROCESS: return L"Process";
        case WIN_OBJ_THREAD: return L"Thread";
        case WIN_OBJ_FILE: return L"File";
        case WIN_OBJ_KEY: return L"Key";
        case WIN_OBJ_EVENT: return L"Event";
        case WIN_OBJ_MUTANT: return L"Mutant";
        case WIN_OBJ_SEMAPHORE: return L"Semaphore";
        case WIN_OBJ_SECTION: return L"Section";
        case WIN_OBJ_TIMER: return L"Timer";
        case WIN_OBJ_TOKEN: return L"Token";
        case WIN_OBJ_IOCP: return L"IoCompletion";
        case WIN_OBJ_DEVICE: return L"File";
        case WIN_OBJ_DIRECTORY: return L"Directory";
    }
    switch (flags) {
        case WIN_OTHER_KEYED_EVENT: return L"KeyedEvent";
        case WIN_OTHER_WORKER_FACTORY: return L"TpWorkerFactory";
        case WIN_OTHER_SYMLINK: return L"SymbolicLink";
        case WIN_OTHER_JOB: return L"Job";
        case WIN_OTHER_DEBUG: return L"DebugObject";
        case WIN_OTHER_WAIT_COMPLETION: return L"WaitCompletionPacket";
    }
    return L"Unknown";
}

}  // namespace

// NtQueryObject(Handle, Class, Info, Length, *ReturnLength)
WIN_SYSCALL(NtQueryObject) {
    WinProcess* p = sc->proc;
    const u64 h = win_sys_arg(sc, 0), buf = win_sys_arg(sc, 2), ret = win_sys_arg(sc, 4);
    const u32 cls = (u32)win_sys_arg(sc, 1), len = (u32)win_sys_arg(sc, 3);
    WinObject* o = win_handle_get(p, h, WIN_OBJ_NONE);
    if (!o && h != WIN_CURRENT_PROCESS && h != WIN_CURRENT_THREAD) return WIN_STATUS_INVALID_HANDLE;
    const u8 type = o ? o->type : (h == WIN_CURRENT_PROCESS ? WIN_OBJ_PROCESS : WIN_OBJ_THREAD);
    switch (cls) {
        case 0: {   // ObjectBasicInformation (0x38)
            u8 b[0x38] = {};
            const u32 access = o ? p->handles.data[(h & ~3ull) / 4 - 1].access : 0x1FFFFF;
            const u32 refs = o ? o->refs : 1;
            memcpy(b + 4, &access, 4);
            memcpy(b + 8, &refs, 4);
            const u32 ptrs = refs + 1;
            memcpy(b + 12, &ptrs, 4);
            return win_sys_put_info(sc, buf, len, ret, b, sizeof(b));
        }
        case 1: {   // ObjectNameInformation: UNICODE_STRING + name
            u8 b[16 + 1100 * 2] = {};
            wchar_t name[1100];
            u32 n = 0;
            if (o && o->type == WIN_OBJ_FILE && o->data) {
                wchar_t dos[1024];
                const u32 k = win_vfs_path(p->vfs, o->data, dos, ARRAY_COUNT(dos));
                // \Device\HarddiskVolume3 + the path without the drive
                if (k >= 2) n = (u32)_snwprintf_s(name, ARRAY_COUNT(name), _TRUNCATE, L"\\Device\\HarddiskVolume3%s", dos + 2);
            } else if (o && o->type == WIN_OBJ_KEY) {
                n = win_reg_key_path(p->reg, o->data, name, ARRAY_COUNT(name));
            } else {
                for (u32 i = 0; o && i < p->sys->names.count; ++i)
                    if (p->sys->names.data[i].obj == win_handle_obj(p, h)) {
                        n = p->sys->names.data[i].len < 1099 ? p->sys->names.data[i].len : 1099;
                        memcpy(name, p->sys->names.data[i].name, n * 2);
                        break;
                    }
            }
            if ((i32)n < 0) n = 0;
            const u32 size = 16 + (n + 1) * 2;
            const u16 l = (u16)(n * 2), m = (u16)(n * 2 + 2);
            const u64 ptr = n ? buf + 16 : 0;
            memcpy(b, &l, 2);
            memcpy(b + 2, &m, 2);
            memcpy(b + 8, &ptr, 8);
            memcpy(b + 16, name, n * 2);
            if (ret) win_sys_put_u32(sc, ret, size);
            if (len < size) return WIN_STATUS_INFO_LENGTH_MISMATCH;
            return win_write(p, buf, b, size) ? WIN_STATUS_SUCCESS : WIN_STATUS_ACCESS_VIOLATION;
        }
        case 2: {   // ObjectTypeInformation: OBJECT_TYPE_INFORMATION (0x68) + name
            const wchar_t* tn = type_name(type, o ? o->flags : 0);
            const u32 n = (u32)wcslen(tn);
            u8 b[0x68 + 64] = {};
            const u16 l = (u16)(n * 2), m = (u16)(n * 2 + 2);
            const u64 ptr = buf + 0x68;
            memcpy(b, &l, 2);
            memcpy(b + 2, &m, 2);
            memcpy(b + 8, &ptr, 8);
            memcpy(b + 0x68, tn, n * 2);
            const u32 size = 0x68 + (n + 1) * 2;
            if (ret) win_sys_put_u32(sc, ret, size);
            if (len < size) return WIN_STATUS_INFO_LENGTH_MISMATCH;
            return win_write(p, buf, b, size) ? WIN_STATUS_SUCCESS : WIN_STATUS_ACCESS_VIOLATION;
        }
        case 4: {   // ObjectHandleFlagInformation
            const u8 b[2] = {};
            return win_sys_put_info(sc, buf, len, ret, b, 2);
        }
    }
    win_sys_note(p, "NtQueryObject class %u", cls);
    return WIN_STATUS_INVALID_INFO_CLASS;
}

WIN_SYSCALL(NtSetInformationObject) {
    if (!win_handle_obj(sc->proc, win_sys_arg(sc, 0))) return WIN_STATUS_INVALID_HANDLE;
    return WIN_STATUS_SUCCESS;
}

WIN_SYSCALL(NtMakeTemporaryObject) { return WIN_STATUS_SUCCESS; }
WIN_SYSCALL(NtMakePermanentObject) { return WIN_STATUS_SUCCESS; }

// ---- events ----

// NtCreateEvent(*EventHandle, DesiredAccess, ObjectAttributes, EventType, InitialState)
WIN_SYSCALL(NtCreateEvent) {
    WinObject* o;
    const u32 st = create_obj(sc, win_sys_arg(sc, 0), win_sys_arg(sc, 2), WIN_OBJ_EVENT, 0, (u32)win_sys_arg(sc, 1), &o);
    if (st || !o) return st;
    o->value = (u32)win_sys_arg(sc, 3) == 1 ? 1 : 0;    // SynchronizationEvent
    o->signaled = (u8)win_sys_arg(sc, 4) ? 1 : 0;
    return WIN_STATUS_SUCCESS;
}

WIN_SYSCALL(NtOpenEvent) {
    return open_obj(sc, win_sys_arg(sc, 0), (u32)win_sys_arg(sc, 1), win_sys_arg(sc, 2), WIN_OBJ_EVENT);
}

namespace {

u32 event_set(WinSyscall* sc, int op) {     // 1 set, 0 reset, 2 pulse
    WinObject* o = win_handle_get(sc->proc, win_sys_arg(sc, 0), WIN_OBJ_EVENT);
    if (!o) return win_handle_obj(sc->proc, win_sys_arg(sc, 0)) ? WIN_STATUS_OBJECT_TYPE_MISMATCH : WIN_STATUS_INVALID_HANDLE;
    const u32 prev = o->signaled;
    const u64 prev_ptr = win_sys_arg(sc, 1);
    o->signaled = op == 1 ? 1 : 0;
    if (op == 1) wake_waiters(sc->proc);
    if (op == 2) {
        o->signaled = 1;
        wake_waiters(sc->proc);
        o->signaled = 0;
    }
    if (op != 3 && prev_ptr && !win_sys_put_u32(sc, prev_ptr, prev)) return WIN_STATUS_ACCESS_VIOLATION;
    return WIN_STATUS_SUCCESS;
}

}  // namespace

WIN_SYSCALL(NtSetEvent) { return event_set(sc, 1); }
WIN_SYSCALL(NtSetEventBoostPriority) { return event_set(sc, 3) == WIN_STATUS_SUCCESS ? event_set(sc, 1) : WIN_STATUS_INVALID_HANDLE; }
WIN_SYSCALL(NtResetEvent) { return event_set(sc, 0); }
WIN_SYSCALL(NtPulseEvent) { return event_set(sc, 2); }

WIN_SYSCALL(NtClearEvent) {
    WinObject* o = win_handle_get(sc->proc, win_sys_arg(sc, 0), WIN_OBJ_EVENT);
    if (!o) return WIN_STATUS_INVALID_HANDLE;
    o->signaled = 0;
    return WIN_STATUS_SUCCESS;
}

// NtQueryEvent(Handle, EventBasicInformation, Info {EventType, EventState}, Length, *ReturnLength)
WIN_SYSCALL(NtQueryEvent) {
    WinObject* o = win_handle_get(sc->proc, win_sys_arg(sc, 0), WIN_OBJ_EVENT);
    if (!o) return WIN_STATUS_INVALID_HANDLE;
    if (win_sys_arg(sc, 1) != 0) return WIN_STATUS_INVALID_INFO_CLASS;
    const u32 b[2] = { (u32)(o->value & 1), o->signaled };
    return win_sys_put_info(sc, win_sys_arg(sc, 2), (u32)win_sys_arg(sc, 3), win_sys_arg(sc, 4), b, 8);
}

// ---- mutants / semaphores ----

// NtCreateMutant(*Handle, Access, ObjectAttributes, InitialOwner)
WIN_SYSCALL(NtCreateMutant) {
    WinObject* o;
    const u32 st = create_obj(sc, win_sys_arg(sc, 0), win_sys_arg(sc, 2), WIN_OBJ_MUTANT, 0, (u32)win_sys_arg(sc, 1), &o);
    if (st || !o) return st;
    if ((u8)win_sys_arg(sc, 3)) {
        o->data = cur_tid(sc);
        o->value = 1;
    } else {
        o->signaled = 1;
    }
    return WIN_STATUS_SUCCESS;
}

WIN_SYSCALL(NtOpenMutant) {
    return open_obj(sc, win_sys_arg(sc, 0), (u32)win_sys_arg(sc, 1), win_sys_arg(sc, 2), WIN_OBJ_MUTANT);
}

// NtReleaseMutant(Handle, *PreviousCount)
WIN_SYSCALL(NtReleaseMutant) {
    WinObject* o = win_handle_get(sc->proc, win_sys_arg(sc, 0), WIN_OBJ_MUTANT);
    if (!o) return WIN_STATUS_INVALID_HANDLE;
    if (!o->value || o->data != cur_tid(sc)) return WIN_STATUS_MUTANT_NOT_OWNED;
    const i32 prev = 1 - (i32)o->value;     // the kernel reports the signal state (<= 0 while owned)
    if (--o->value == 0) {
        o->data = 0;
        o->signaled = 1;
        wake_waiters(sc->proc);
    }
    if (win_sys_arg(sc, 1) && !win_sys_put_u32(sc, win_sys_arg(sc, 1), (u32)prev)) return WIN_STATUS_ACCESS_VIOLATION;
    return WIN_STATUS_SUCCESS;
}

WIN_SYSCALL(NtQueryMutant) {
    WinObject* o = win_handle_get(sc->proc, win_sys_arg(sc, 0), WIN_OBJ_MUTANT);
    if (!o) return WIN_STATUS_INVALID_HANDLE;
    const i32 count = 1 - (i32)o->value;
    const u8 b[8] = { (u8)count, (u8)(count >> 8), (u8)(count >> 16), (u8)(count >> 24), (u8)(o->value && o->data == cur_tid(sc)),
                      (u8)(o->flags & 1), 0, 0 };
    return win_sys_put_info(sc, win_sys_arg(sc, 2), (u32)win_sys_arg(sc, 3), win_sys_arg(sc, 4), b, 8);
}

// NtCreateSemaphore(*Handle, Access, ObjectAttributes, InitialCount, MaximumCount)
WIN_SYSCALL(NtCreateSemaphore) {
    const i32 init = (i32)win_sys_arg(sc, 3), max = (i32)win_sys_arg(sc, 4);
    if (max <= 0 || init < 0 || init > max) return WIN_STATUS_INVALID_PARAMETER;
    WinObject* o;
    const u32 st = create_obj(sc, win_sys_arg(sc, 0), win_sys_arg(sc, 2), WIN_OBJ_SEMAPHORE, 0, (u32)win_sys_arg(sc, 1), &o);
    if (st || !o) return st;
    o->value = (u32)init;
    o->data2 = (u32)max;
    o->signaled = init > 0;
    return WIN_STATUS_SUCCESS;
}

WIN_SYSCALL(NtOpenSemaphore) {
    return open_obj(sc, win_sys_arg(sc, 0), (u32)win_sys_arg(sc, 1), win_sys_arg(sc, 2), WIN_OBJ_SEMAPHORE);
}

// NtReleaseSemaphore(Handle, ReleaseCount, *PreviousCount)
WIN_SYSCALL(NtReleaseSemaphore) {
    WinObject* o = win_handle_get(sc->proc, win_sys_arg(sc, 0), WIN_OBJ_SEMAPHORE);
    if (!o) return WIN_STATUS_INVALID_HANDLE;
    const i32 n = (i32)win_sys_arg(sc, 1);
    if (n <= 0) return WIN_STATUS_INVALID_PARAMETER;
    if (o->value + (u64)n > o->data2) return WIN_STATUS_SEMAPHORE_LIMIT_EXCEEDED;
    const u32 prev = (u32)o->value;
    o->value += (u32)n;
    o->signaled = 1;
    wake_waiters(sc->proc);
    if (win_sys_arg(sc, 2) && !win_sys_put_u32(sc, win_sys_arg(sc, 2), prev)) return WIN_STATUS_ACCESS_VIOLATION;
    return WIN_STATUS_SUCCESS;
}

WIN_SYSCALL(NtQuerySemaphore) {
    WinObject* o = win_handle_get(sc->proc, win_sys_arg(sc, 0), WIN_OBJ_SEMAPHORE);
    if (!o) return WIN_STATUS_INVALID_HANDLE;
    const u32 b[2] = { (u32)o->value, o->data2 };
    return win_sys_put_info(sc, win_sys_arg(sc, 2), (u32)win_sys_arg(sc, 3), win_sys_arg(sc, 4), b, 8);
}

// ---- waits ----

// NtWaitForSingleObject(Handle, Alertable, *Timeout)
WIN_SYSCALL(NtWaitForSingleObject) {
    const u64 h = win_sys_arg(sc, 0);
    return wait_objects(sc, &h, 1, false, (u8)win_sys_arg(sc, 1) != 0, win_sys_arg(sc, 2));
}

// NtWaitForMultipleObjects(Count, Handles[], WaitType (0 all, 1 any), Alertable, *Timeout)
WIN_SYSCALL(NtWaitForMultipleObjects) {
    const u32 n = (u32)win_sys_arg(sc, 0);
    if (!n || n > WIN_WAIT_MAX) return WIN_STATUS_INVALID_PARAMETER;
    u64 hs[WIN_WAIT_MAX];
    if (!win_read(sc->proc, win_sys_arg(sc, 1), hs, n * 8)) return WIN_STATUS_ACCESS_VIOLATION;
    const u32 type = (u32)win_sys_arg(sc, 2);
    if (type > 1) return WIN_STATUS_INVALID_PARAMETER;
    return wait_objects(sc, hs, n, type == 0, (u8)win_sys_arg(sc, 3) != 0, win_sys_arg(sc, 4));
}

// NtSignalAndWaitForSingleObject(SignalHandle, WaitHandle, Alertable, *Timeout)
WIN_SYSCALL(NtSignalAndWaitForSingleObject) {
    WinProcess* p = sc->proc;
    WinObject* s = win_handle_get(p, win_sys_arg(sc, 0), WIN_OBJ_NONE);
    if (!s) return WIN_STATUS_INVALID_HANDLE;
    if (s->type == WIN_OBJ_EVENT) s->signaled = 1;
    else if (s->type == WIN_OBJ_SEMAPHORE && s->value < s->data2) {
        ++s->value;
        s->signaled = 1;
    } else if (s->type == WIN_OBJ_MUTANT && s->value && s->data == cur_tid(sc)) {
        if (--s->value == 0) {
            s->data = 0;
            s->signaled = 1;
        }
    } else {
        return WIN_STATUS_OBJECT_TYPE_MISMATCH;
    }
    wake_waiters(p);
    const u64 h = win_sys_arg(sc, 1);
    return wait_objects(sc, &h, 1, false, (u8)win_sys_arg(sc, 2) != 0, win_sys_arg(sc, 3));
}

// NtDelayExecution(Alertable, *DelayInterval)
WIN_SYSCALL(NtDelayExecution) {
    WinSysThread* w = cur_wait(sc);
    if (!w) return WIN_STATUS_NO_MEMORY;
    if (!win_sys_arg(sc, 1)) return WIN_STATUS_ACCESS_VIOLATION;     // the interval is not optional
    w->kind = WIN_WAIT_DELAY;
    u64 deadline;
    bool poll;
    if (!read_timeout(sc, win_sys_arg(sc, 1), &deadline, &poll)) return WIN_STATUS_ACCESS_VIOLATION;
    if (poll) {             // Sleep(0): a yield point
        w->kind = WIN_WAIT_NONE;
        win_yield(sc);
        return WIN_STATUS_SUCCESS;
    }
    return do_wait(sc, w, deadline, false, WIN_STATUS_SUCCESS);
}

WIN_SYSCALL(NtYieldExecution) {
    if (!sc->proc->boot) return 0x40000024;     // STATUS_NO_YIELD_PERFORMED
    win_yield(sc);
    return WIN_STATUS_SUCCESS;
}

// NtWaitForAlertByThreadId(Address, *Timeout)
WIN_SYSCALL(NtWaitForAlertByThreadId) {
    WinSysThread* w = cur_wait(sc);
    if (!w) return WIN_STATUS_NO_MEMORY;
    w->kind = WIN_WAIT_ALERT;
    w->key = win_sys_arg(sc, 0);
    u64 deadline;
    bool poll;
    if (!read_timeout(sc, win_sys_arg(sc, 1), &deadline, &poll)) return WIN_STATUS_ACCESS_VIOLATION;
    return do_wait(sc, w, deadline, poll);
}

// NtAlertThreadByThreadId(ThreadId)
WIN_SYSCALL(NtAlertThreadByThreadId) {
    WinProcess* p = sc->proc;
    const u64 tid = win_sys_arg(sc, 0);
    for (u32 i = 0; i < p->threads.count; ++i) {
        if (p->threads.data[i].tid != tid) continue;
        WinSysThread* w = win_sys_thread(p, i);
        if (!w) return WIN_STATUS_NO_MEMORY;
        w->alerted = 1;
        wake_waiters(p);
        return WIN_STATUS_SUCCESS;
    }
    if (p->threads.count == 0 && tid == cur_tid(sc)) {      // no thread table (unit tests): alert the caller
        WinSysThread* w = win_sys_thread(p, 0);
        if (w) w->alerted = 1;
        return WIN_STATUS_SUCCESS;
    }
    return WIN_STATUS_INVALID_PARAMETER;    // STATUS_INVALID_CID would be exact; ntdll only checks for success
}

WIN_SYSCALL(NtAlertMultipleThreadByThreadId) {
    WinProcess* p = sc->proc;
    const u64 arr = win_sys_arg(sc, 0);
    const u32 n = (u32)win_sys_arg(sc, 1);
    if (n > 1024) return WIN_STATUS_INVALID_PARAMETER;
    for (u32 k = 0; k < n; ++k) {
        u64 tid;
        if (!win_read(p, arr + 8ull * k, &tid, 8)) return WIN_STATUS_ACCESS_VIOLATION;
        for (u32 i = 0; i < p->threads.count; ++i)
            if (p->threads.data[i].tid == tid)
                if (WinSysThread* w = win_sys_thread(p, i)) w->alerted = 1;
    }
    wake_waiters(p);
    return WIN_STATUS_SUCCESS;
}

// ---- keyed events ----

// NtCreateKeyedEvent(*Handle, Access, ObjectAttributes, Flags)
WIN_SYSCALL(NtCreateKeyedEvent) {
    WinObject* o;
    return create_obj(sc, win_sys_arg(sc, 0), win_sys_arg(sc, 2), WIN_OBJ_OTHER, WIN_OTHER_KEYED_EVENT,
                      (u32)win_sys_arg(sc, 1), &o);
}

WIN_SYSCALL(NtOpenKeyedEvent) {
    WinProcess* p = sc->proc;
    WinObjAttr oa;
    if (const u32 st = win_sys_read_oa(sc, win_sys_arg(sc, 2), &oa, false)) return st;
    u32 obj = win_sys_name_find(p, oa.name, oa.len);
    if (!obj) {
        // \KernelObjects\CritSecOutOfMemoryEvent exists on every system: create it on first open
        const u64 h = win_handle_new(p, WIN_OBJ_OTHER, 0, 0xF0003);
        if (!h) return WIN_STATUS_NO_MEMORY;
        win_handle_get(p, h, WIN_OBJ_NONE)->flags = WIN_OTHER_KEYED_EVENT;
        win_sys_name_add(p, oa.name, oa.len, win_handle_obj(p, h));
        if (!win_sys_put_u64(sc, win_sys_arg(sc, 0), h)) return WIN_STATUS_ACCESS_VIOLATION;
        return WIN_STATUS_SUCCESS;
    }
    return open_obj(sc, win_sys_arg(sc, 0), (u32)win_sys_arg(sc, 1), win_sys_arg(sc, 2), WIN_OBJ_OTHER);
}

// NtWaitForKeyedEvent(Handle, Key, Alertable, *Timeout) / NtReleaseKeyedEvent(Handle, Key, Alertable, *Timeout)
namespace {
u32 keyed(WinSyscall* sc, bool release) {
    WinProcess* p = sc->proc;
    u32 obj;
    if (const u32 st = keyed_obj(sc, win_sys_arg(sc, 0), &obj)) return st;
    const u64 key = win_sys_arg(sc, 1);
    if (key & 1) return WIN_STATUS_INVALID_PARAMETER;       // keys are even (the low bit is reserved)
    if (keyed_match(p, release ? WIN_WAIT_KEYED : WIN_WAIT_KEYED_RELEASE, obj, key, cur_index(sc)))
        return WIN_STATUS_SUCCESS;
    WinSysThread* w = cur_wait(sc);
    if (!w) return WIN_STATUS_NO_MEMORY;
    w->kind = release ? WIN_WAIT_KEYED_RELEASE : WIN_WAIT_KEYED;
    w->keyed_obj = obj;
    w->key = key;
    w->alertable = (u8)win_sys_arg(sc, 2);
    u64 deadline;
    bool poll;
    if (!read_timeout(sc, win_sys_arg(sc, 3), &deadline, &poll)) return WIN_STATUS_ACCESS_VIOLATION;
    return do_wait(sc, w, deadline, poll);
}
}  // namespace

WIN_SYSCALL(NtWaitForKeyedEvent) { return keyed(sc, false); }
WIN_SYSCALL(NtReleaseKeyedEvent) { return keyed(sc, true); }

// ---- timers ----

// NtCreateTimer(*Handle, Access, ObjectAttributes, TimerType (0 notification, 1 synchronization))
WIN_SYSCALL(NtCreateTimer) {
    WinObject* o;
    const u32 st = create_obj(sc, win_sys_arg(sc, 0), win_sys_arg(sc, 2), WIN_OBJ_TIMER, 0, (u32)win_sys_arg(sc, 1), &o);
    if (st || !o) return st;
    if ((u32)win_sys_arg(sc, 3) == 1) o->flags |= 1;
    return WIN_STATUS_SUCCESS;
}

// NtCreateTimer2(*Handle, Reserved1, ObjectAttributes, Attributes, DesiredAccess)
WIN_SYSCALL(NtCreateTimer2) {
    WinObject* o;
    const u32 st = create_obj(sc, win_sys_arg(sc, 0), win_sys_arg(sc, 2), WIN_OBJ_TIMER, 0, (u32)win_sys_arg(sc, 4), &o);
    if (st || !o) return st;
    if ((u32)win_sys_arg(sc, 3) & 0x4) o->flags |= 1;      // TIMER2_BUILD_SYNCHRONIZATION
    return WIN_STATUS_SUCCESS;
}

WIN_SYSCALL(NtOpenTimer) {
    return open_obj(sc, win_sys_arg(sc, 0), (u32)win_sys_arg(sc, 1), win_sys_arg(sc, 2), WIN_OBJ_TIMER);
}

namespace {
u32 timer_set(WinSyscall* sc, u64 due_ptr, u32 period_ms, u64 prev_ptr) {
    WinObject* o = win_handle_get(sc->proc, win_sys_arg(sc, 0), WIN_OBJ_TIMER);
    if (!o) return WIN_STATUS_INVALID_HANDLE;
    u64 due;
    if (!win_sys_get_u64(sc, due_ptr, &due)) return WIN_STATUS_ACCESS_VIOLATION;
    const u32 prev = o->signaled;
    o->value = win_deadline(sc->proc, (i64)due);     // win_now units
    if (!o->value) o->value = 1;
    o->data2 = period_ms;
    o->signaled = 0;
    if (prev_ptr) win_sys_put_u32(sc, prev_ptr, prev);
    return WIN_STATUS_SUCCESS;
}
}  // namespace

// NtSetTimer(Handle, *DueTime, ApcRoutine, ApcContext, ResumeTimer, Period, *PreviousState). APCs are not delivered.
WIN_SYSCALL(NtSetTimer) {
    if (win_sys_arg(sc, 2)) win_sys_note(sc->proc, "NtSetTimer with an APC routine (not delivered)");
    return timer_set(sc, win_sys_arg(sc, 1), (u32)win_sys_arg(sc, 5), win_sys_arg(sc, 6));
}

WIN_SYSCALL(NtSetTimerEx) { return WIN_STATUS_SUCCESS; }

// NtSetTimer2(Handle, *DueTime, *Period (100 ns units, optional), *Parameters)
WIN_SYSCALL(NtSetTimer2) {
    u64 period = 0;
    if (win_sys_arg(sc, 2) && !win_sys_get_u64(sc, win_sys_arg(sc, 2), &period)) return WIN_STATUS_ACCESS_VIOLATION;
    return timer_set(sc, win_sys_arg(sc, 1), (u32)(period / 10000), 0);
}

namespace {
u32 timer_cancel(WinSyscall* sc, u64 prev_ptr) {
    WinObject* o = win_handle_get(sc->proc, win_sys_arg(sc, 0), WIN_OBJ_TIMER);
    if (!o) return WIN_STATUS_INVALID_HANDLE;
    if (prev_ptr) win_sys_put_u32(sc, prev_ptr, o->signaled);
    o->value = 0;
    o->data2 = 0;
    return WIN_STATUS_SUCCESS;
}
}  // namespace

WIN_SYSCALL(NtCancelTimer) { return timer_cancel(sc, win_sys_arg(sc, 1)); }
WIN_SYSCALL(NtCancelTimer2) { return timer_cancel(sc, 0); }

WIN_SYSCALL(NtQueryTimer) {
    WinObject* o = win_handle_get(sc->proc, win_sys_arg(sc, 0), WIN_OBJ_TIMER);
    if (!o) return WIN_STATUS_INVALID_HANDLE;
    timer_update(sc->proc, o);
    const u64 now = win_now(sc->proc);
    u8 b[16] = {};
    const i64 remaining = o->value && o->value > now ? (i64)((o->value - now) / 100) : 0;   // 100 ns ticks
    memcpy(b, &remaining, 8);
    b[8] = o->signaled;
    return win_sys_put_info(sc, win_sys_arg(sc, 2), (u32)win_sys_arg(sc, 3), win_sys_arg(sc, 4), b, 16);
}

// ---- I/O completion ports ----

// NtCreateIoCompletion(*Handle, Access, ObjectAttributes, Count)
WIN_SYSCALL(NtCreateIoCompletion) {
    WinProcess* p = sc->proc;
    WinObject* o;
    const u32 st = create_obj(sc, win_sys_arg(sc, 0), win_sys_arg(sc, 2), WIN_OBJ_IOCP, 0, (u32)win_sys_arg(sc, 1), &o);
    if (st || !o) return st;
    WinSys* s = p->sys;
    u32 slot = 0;
    while (slot < s->iocps.count && s->iocps.data[slot].live) ++slot;
    if (slot == s->iocps.count && !vec_push(&s->iocps)) return WIN_STATUS_NO_MEMORY;
    s->iocps.data[slot].live = 1;
    // win_handle_new may have moved the objects array: look the object up again through the guest's handle
    u64 h;
    if (!win_sys_get_u64(sc, win_sys_arg(sc, 0), &h)) return WIN_STATUS_ACCESS_VIOLATION;
    win_handle_get(p, h, WIN_OBJ_IOCP)->data = slot + 1;
    return WIN_STATUS_SUCCESS;
}

WIN_SYSCALL(NtOpenIoCompletion) {
    return open_obj(sc, win_sys_arg(sc, 0), (u32)win_sys_arg(sc, 1), win_sys_arg(sc, 2), WIN_OBJ_IOCP);
}

namespace {
u32 iocp_post(WinSyscall* sc, u64 h, u64 key, u64 apc, u32 status, u64 info) {
    WinProcess* p = sc->proc;
    WinSysIocp* q = iocp_of(p, win_handle_get(p, h, WIN_OBJ_IOCP));
    if (!q) return WIN_STATUS_INVALID_HANDLE;
    if (q->q.count >= 1u << 20) return WIN_STATUS_NO_MEMORY;
    const WinSysPacket pk = { key, apc, info, status };
    if (!vec_push(&q->q, pk)) return WIN_STATUS_NO_MEMORY;
    wake_waiters(p);
    return WIN_STATUS_SUCCESS;
}
}  // namespace

// NtSetIoCompletion(Handle, KeyContext, ApcContext, IoStatus, IoStatusInformation)
WIN_SYSCALL(NtSetIoCompletion) {
    return iocp_post(sc, win_sys_arg(sc, 0), win_sys_arg(sc, 1), win_sys_arg(sc, 2), (u32)win_sys_arg(sc, 3),
                     win_sys_arg(sc, 4));
}

// NtSetIoCompletionEx(Handle, ReserveHandle, KeyContext, ApcContext, IoStatus, IoStatusInformation)
WIN_SYSCALL(NtSetIoCompletionEx) {
    return iocp_post(sc, win_sys_arg(sc, 0), win_sys_arg(sc, 2), win_sys_arg(sc, 3), (u32)win_sys_arg(sc, 4),
                     win_sys_arg(sc, 5));
}

// NtRemoveIoCompletion(Handle, *KeyContext, *ApcContext, *IoStatusBlock, *Timeout)
WIN_SYSCALL(NtRemoveIoCompletion) {
    WinProcess* p = sc->proc;
    const u64 h = win_sys_arg(sc, 0);
    if (!iocp_of(p, win_handle_get(p, h, WIN_OBJ_IOCP))) return WIN_STATUS_INVALID_HANDLE;
    WinSysThread* w = cur_wait(sc);
    if (!w) return WIN_STATUS_NO_MEMORY;
    w->kind = WIN_WAIT_IOCP;
    w->objs[0] = win_handle_obj(p, h);
    w->count = 1;
    w->key = 0;
    w->out[0] = win_sys_arg(sc, 1);
    w->out[1] = win_sys_arg(sc, 2);
    w->out[2] = win_sys_arg(sc, 3);
    u64 deadline;
    bool poll;
    if (!read_timeout(sc, win_sys_arg(sc, 4), &deadline, &poll)) return WIN_STATUS_ACCESS_VIOLATION;
    return do_wait(sc, w, deadline, poll);
}

// NtRemoveIoCompletionEx(Handle, Entries, Count, *NumEntriesRemoved, *Timeout, Alertable)
WIN_SYSCALL(NtRemoveIoCompletionEx) {
    WinProcess* p = sc->proc;
    const u64 h = win_sys_arg(sc, 0);
    if (!iocp_of(p, win_handle_get(p, h, WIN_OBJ_IOCP))) return WIN_STATUS_INVALID_HANDLE;
    const u32 count = (u32)win_sys_arg(sc, 2);
    if (!count || count > 4096) return WIN_STATUS_INVALID_PARAMETER;
    WinSysThread* w = cur_wait(sc);
    if (!w) return WIN_STATUS_NO_MEMORY;
    w->kind = WIN_WAIT_IOCP;
    w->objs[0] = win_handle_obj(p, h);
    w->count = 1;
    w->key = 1;
    w->out[0] = win_sys_arg(sc, 1);
    w->out[1] = count;
    w->out[2] = win_sys_arg(sc, 3);
    u64 deadline;
    bool poll;
    if (!read_timeout(sc, win_sys_arg(sc, 4), &deadline, &poll)) return WIN_STATUS_ACCESS_VIOLATION;
    return do_wait(sc, w, deadline, poll);
}

WIN_SYSCALL(NtQueryIoCompletion) {
    WinProcess* p = sc->proc;
    WinSysIocp* q = iocp_of(p, win_handle_get(p, win_sys_arg(sc, 0), WIN_OBJ_IOCP));
    if (!q) return WIN_STATUS_INVALID_HANDLE;
    const u32 depth = q->q.count - q->head;
    return win_sys_put_info(sc, win_sys_arg(sc, 2), (u32)win_sys_arg(sc, 3), win_sys_arg(sc, 4), &depth, 4);
}

WIN_SYSCALL(NtCreateWaitCompletionPacket) {
    WinObject* o;
    return create_obj(sc, win_sys_arg(sc, 0), win_sys_arg(sc, 2), WIN_OBJ_OTHER, WIN_OTHER_WAIT_COMPLETION,
                      (u32)win_sys_arg(sc, 1), &o);
}

namespace {
// Drops the pending association of packet object `packet`; true when there was one.
bool packet_unlink(WinProcess* p, u32 packet) {
    Vec<WinSysWaitPacket>& v = p->sys->wait_packets;
    for (u32 i = 0; i < v.count; ++i)
        if (v.data[i].packet_obj == packet) {
            v.data[i] = v.data[--v.count];
            return true;
        }
    return false;
}
}  // namespace

// NtAssociateWaitCompletionPacket(Packet, IoCompletion, TargetObject, Key, Apc, Status, Information, *AlreadySignaled)
// Thread-pool waits: when the target is signaled already, post at once; otherwise the association is remembered and
// the packet is posted when the target gets signalled (fire_wait_packets).
WIN_SYSCALL(NtAssociateWaitCompletionPacket) {
    WinProcess* p = sc->proc;
    const u32 packet = win_handle_obj(p, win_sys_arg(sc, 0));
    WinObject* po = packet ? win_sys_obj(p, packet) : nullptr;
    if (!po || po->type != WIN_OBJ_OTHER || po->flags != WIN_OTHER_WAIT_COMPLETION) return WIN_STATUS_INVALID_HANDLE;
    const u32 iocp = win_handle_obj(p, win_sys_arg(sc, 1));
    if (!iocp || !iocp_of(p, win_sys_obj(p, iocp))) return WIN_STATUS_INVALID_HANDLE;
    WinObject* t = win_handle_get(p, win_sys_arg(sc, 2), WIN_OBJ_NONE);
    if (!t) return WIN_STATUS_INVALID_HANDLE;
    const u64 already = win_sys_arg(sc, 7);
    const bool sig = win_sys_signaled(p, t, cur_tid(sc));
    packet_unlink(p, packet);
    if (sig) {
        acquire(p, t, cur_tid(sc));
        const u32 st = iocp_post(sc, win_sys_arg(sc, 1), win_sys_arg(sc, 3), win_sys_arg(sc, 4), (u32)win_sys_arg(sc, 5),
                                 win_sys_arg(sc, 6));
        if (st) return st;
    } else {
        if (p->sys->wait_packets.count >= 65536) return WIN_STATUS_NO_MEMORY;
        WinSysWaitPacket wp = {};
        wp.packet_obj = packet;
        wp.iocp_obj = iocp;
        wp.target_obj = win_handle_obj(p, win_sys_arg(sc, 2));
        wp.key = win_sys_arg(sc, 3);
        wp.apc = win_sys_arg(sc, 4);
        wp.status = (u32)win_sys_arg(sc, 5);
        wp.info = win_sys_arg(sc, 6);
        if (!vec_push(&p->sys->wait_packets, wp)) return WIN_STATUS_NO_MEMORY;
    }
    if (already) win_write(p, already, &sig, 1);
    return WIN_STATUS_SUCCESS;
}

// NtCancelWaitCompletionPacket(Packet, RemoveSignaledPacket): a pending association is dropped; one that already fired
// stays queued.
WIN_SYSCALL(NtCancelWaitCompletionPacket) {
    WinProcess* p = sc->proc;
    const u32 packet = win_handle_obj(p, win_sys_arg(sc, 0));
    if (!packet) return WIN_STATUS_INVALID_HANDLE;
    packet_unlink(p, packet);
    return WIN_STATUS_SUCCESS;
}

// ---- worker factories (thread pool) ----

// NtCreateWorkerFactory(*Handle, Access, ObjectAttributes, IoCompletionHandle, WorkerProcessHandle, StartRoutine,
//                       StartParameter, MaxThreadCount, StackReserve, StackCommit)
WIN_SYSCALL(NtCreateWorkerFactory) {
    constexpr u32 MAX_WORKERS = 4096;
    WinProcess* p = sc->proc;
    WinSys* s = p->sys;
    const u32 iocp = win_handle_obj(p, win_sys_arg(sc, 3));
    if (!iocp || !win_sys_obj(p, iocp) || win_sys_obj(p, iocp)->type != WIN_OBJ_IOCP) return WIN_STATUS_INVALID_HANDLE;
    u32 slot = 0;
    while (slot < s->workers.count && s->workers.data[slot].live) ++slot;
    if (slot == s->workers.count) {
        if (s->workers.count >= MAX_WORKERS || !vec_push(&s->workers)) return WIN_STATUS_NO_MEMORY;
    }
    WinSysWorker* w = &s->workers.data[slot];
    *w = {};
    w->live = 1;
    w->iocp_obj = iocp;
    ++p->objects.data[iocp - 1].refs;           // the factory keeps its port alive
    w->start = win_sys_arg(sc, 5);
    w->param = win_sys_arg(sc, 6);
    w->max_threads = (u32)win_sys_arg(sc, 7);
    w->stack_reserve = win_sys_arg(sc, 8);
    w->stack_commit = win_sys_arg(sc, 9);
    WinObject* o;
    const u32 st = create_obj(sc, win_sys_arg(sc, 0), win_sys_arg(sc, 2), WIN_OBJ_OTHER, WIN_OTHER_WORKER_FACTORY,
                              (u32)win_sys_arg(sc, 1), &o);
    if (st || !o) {
        if (p->objects.data[iocp - 1].refs) --p->objects.data[iocp - 1].refs;
        s->workers.data[slot] = {};
        return st;
    }
    o->data = slot + 1;
    return WIN_STATUS_SUCCESS;
}

namespace {
WinSysWorker* worker_of(WinSyscall* sc, u64 h) {
    WinProcess* p = sc->proc;
    WinObject* o = win_handle_get(p, h, WIN_OBJ_OTHER);
    if (!o || o->flags != WIN_OTHER_WORKER_FACTORY || !o->data || o->data > p->sys->workers.count) return nullptr;
    WinSysWorker* w = &p->sys->workers.data[o->data - 1];
    return w->live ? w : nullptr;
}

// Starts one worker thread when allowed (cfg.worker_threads and a create_thread hook): what the kernel does when work
// is pending and the factory has fewer threads than its minimum / the work needs.
void worker_spawn(WinSyscall* sc, WinSysWorker* w) {
    WinProcess* p = sc->proc;
    WinSys* s = p->sys;
    if (!s->cfg.worker_threads || !p->boot || w->threads >= (w->max_threads ? w->max_threads : 1)) return;
    const u32 t = win_thread_create(p, w->start, w->param, w->stack_reserve, w->stack_commit, false);
    if (t != ~0u) ++w->threads;
}
}  // namespace

// NtSetInformationWorkerFactory(Handle, Class, Info, Length): ThreadMinimum (4) may start threads; the rest is accepted.
WIN_SYSCALL(NtSetInformationWorkerFactory) {
    WinSysWorker* w = worker_of(sc, win_sys_arg(sc, 0));
    if (!w) return WIN_STATUS_INVALID_HANDLE;
    const u32 cls = (u32)win_sys_arg(sc, 1);
    u32 v = 0;
    if ((u32)win_sys_arg(sc, 3) >= 4) win_sys_get_u32(sc, win_sys_arg(sc, 2), &v);
    if (cls == 5) w->max_threads = v;          // WorkerFactoryThreadMaximum
    if (cls == 4 && v) worker_spawn(sc, w);     // WorkerFactoryThreadMinimum
    return WIN_STATUS_SUCCESS;
}

// NtQueryInformationWorkerFactory(Handle, WorkerFactoryBasicInformation, Info, Length, *ReturnLength)
WIN_SYSCALL(NtQueryInformationWorkerFactory) {
    WinSysWorker* w = worker_of(sc, win_sys_arg(sc, 0));
    if (!w) return WIN_STATUS_INVALID_HANDLE;
    if (win_sys_arg(sc, 1) != 7) return WIN_STATUS_INVALID_INFO_CLASS;
    u8 b[0x78] = {};       // WORKER_FACTORY_BASIC_INFORMATION
    memcpy(b + 0x38, &w->start, 8);
    memcpy(b + 0x40, &w->param, 8);
    memcpy(b + 0x58, &w->threads, 4);
    memcpy(b + 0x60, &w->stack_reserve, 8);
    memcpy(b + 0x68, &w->stack_commit, 8);
    return win_sys_put_info(sc, win_sys_arg(sc, 2), (u32)win_sys_arg(sc, 3), win_sys_arg(sc, 4), b, sizeof(b));
}

WIN_SYSCALL(NtReleaseWorkerFactoryWorker) {
    WinSysWorker* w = worker_of(sc, win_sys_arg(sc, 0));
    if (!w) return WIN_STATUS_INVALID_HANDLE;
    worker_spawn(sc, w);
    return WIN_STATUS_SUCCESS;
}

WIN_SYSCALL(NtWorkerFactoryWorkerReady) { return worker_of(sc, win_sys_arg(sc, 0)) ? WIN_STATUS_SUCCESS : WIN_STATUS_INVALID_HANDLE; }

WIN_SYSCALL(NtShutdownWorkerFactory) {
    if (!worker_of(sc, win_sys_arg(sc, 0))) return WIN_STATUS_INVALID_HANDLE;
    if (win_sys_arg(sc, 1)) win_sys_put_u32(sc, win_sys_arg(sc, 1), 0);
    return WIN_STATUS_SUCCESS;
}

// NtWaitForWorkViaWorkerFactory(Handle, MiniPackets, Count, *PacketsReturned, DeferredWork): a worker thread waits
// on the factory's port.
WIN_SYSCALL(NtWaitForWorkViaWorkerFactory) {
    WinProcess* p = sc->proc;
    WinSysWorker* wf = worker_of(sc, win_sys_arg(sc, 0));
    if (!wf) return WIN_STATUS_INVALID_HANDLE;
    const u32 count = (u32)win_sys_arg(sc, 2);
    if (!count || count > 4096) return WIN_STATUS_INVALID_PARAMETER;
    WinSysThread* w = cur_wait(sc);
    if (!w) return WIN_STATUS_NO_MEMORY;
    w->kind = WIN_WAIT_IOCP;
    w->objs[0] = wf->iocp_obj;
    w->count = 1;
    w->key = 1;
    w->out[0] = win_sys_arg(sc, 1);
    w->out[1] = count;
    w->out[2] = win_sys_arg(sc, 3);
    (void)p;
    return do_wait(sc, w, 0, false);
}

// ---- object manager namespace ----

namespace {
struct ObLink { const wchar_t* name; const wchar_t* target; };
const ObLink s_links[] = {
    { L"\\KnownDlls\\KnownDllPath", L"C:\\Windows\\System32" },
    { L"\\KnownDlls32\\KnownDllPath", L"C:\\Windows\\SysWOW64" },
    { L"\\??\\C:", L"\\Device\\HarddiskVolume3" },
    { L"\\GLOBAL??\\C:", L"\\Device\\HarddiskVolume3" },
    { L"\\SystemRoot", L"\\Device\\HarddiskVolume3\\Windows" },
};

bool eq_ci(const wchar_t* a, u32 al, const wchar_t* b) {
    const u32 bl = (u32)wcslen(b);
    if (al != bl) return false;
    for (u32 i = 0; i < al; ++i) {
        wchar_t x = a[i], y = b[i];
        if (x >= 'a' && x <= 'z') x -= 32;
        if (y >= 'a' && y <= 'z') y -= 32;
        if (x != y) return false;
    }
    return true;
}

// Full object name: root directory handle (a WIN_OBJ_DIRECTORY with its name) + relative name.
u32 full_name(WinSyscall* sc, const WinObjAttr* oa, wchar_t* out, u32 cap) {
    WinProcess* p = sc->proc;
    u32 n = 0;
    if (oa->root) {
        WinObject* d = win_handle_get(p, oa->root, WIN_OBJ_DIRECTORY);
        if (!d) return 0;
        const u32 obj = win_handle_obj(p, oa->root);
        for (u32 i = 0; i < p->sys->names.count; ++i)
            if (p->sys->names.data[i].obj == obj && p->sys->names.data[i].len + 1 < cap) {
                n = p->sys->names.data[i].len;
                memcpy(out, p->sys->names.data[i].name, n * 2);
                break;
            }
        if (n + 1 >= cap) return 0;
        out[n++] = '\\';
    }
    if (n + oa->len >= cap) return 0;
    memcpy(out + n, oa->name, oa->len * 2);
    n += oa->len;
    out[n] = 0;
    return n;
}
}  // namespace

// NtOpenDirectoryObject(*Handle, Access, ObjectAttributes): every directory "exists" (empty: lookups in it fail, so
// \KnownDlls sections are never found and the loader maps DLLs from files).
WIN_SYSCALL(NtOpenDirectoryObject) {
    WinProcess* p = sc->proc;
    WinObjAttr oa;
    if (const u32 st = win_sys_read_oa(sc, win_sys_arg(sc, 2), &oa, false)) return st;
    wchar_t name[1100];
    const u32 n = full_name(sc, &oa, name, ARRAY_COUNT(name));
    if (!n) return WIN_STATUS_OBJECT_NAME_INVALID;
    u32 obj = win_sys_name_find(p, name, n);
    u64 h;
    if (obj && win_sys_obj(p, obj)->type == WIN_OBJ_DIRECTORY) {
        h = win_handle_add(p, obj, (u32)win_sys_arg(sc, 1));
    } else {
        h = win_handle_new(p, WIN_OBJ_DIRECTORY, 0, (u32)win_sys_arg(sc, 1));
        if (h) win_sys_name_add(p, name, n, win_handle_obj(p, h));
    }
    if (!h) return WIN_STATUS_NO_MEMORY;
    return win_sys_put_u64(sc, win_sys_arg(sc, 0), h) ? WIN_STATUS_SUCCESS : WIN_STATUS_ACCESS_VIOLATION;
}

WIN_SYSCALL(NtCreateDirectoryObject) { return win_sys_syscall_call(sc, "NtOpenDirectoryObject"); }
WIN_SYSCALL(NtCreateDirectoryObjectEx) { return win_sys_syscall_call(sc, "NtOpenDirectoryObject"); }

WIN_SYSCALL(NtQueryDirectoryObject) { return WIN_STATUS_NO_MORE_ENTRIES; }

// NtOpenSymbolicLinkObject(*Handle, Access, ObjectAttributes)
WIN_SYSCALL(NtOpenSymbolicLinkObject) {
    WinProcess* p = sc->proc;
    WinObjAttr oa;
    if (const u32 st = win_sys_read_oa(sc, win_sys_arg(sc, 2), &oa, false)) return st;
    wchar_t name[1100];
    const u32 n = full_name(sc, &oa, name, ARRAY_COUNT(name));
    for (u32 i = 0; i < ARRAY_COUNT(s_links); ++i) {
        if (!eq_ci(name, n, s_links[i].name)) continue;
        const u64 h = win_handle_new(p, WIN_OBJ_OTHER, i, (u32)win_sys_arg(sc, 1));
        if (!h) return WIN_STATUS_NO_MEMORY;
        win_handle_get(p, h, WIN_OBJ_NONE)->flags = WIN_OTHER_SYMLINK;
        return win_sys_put_u64(sc, win_sys_arg(sc, 0), h) ? WIN_STATUS_SUCCESS : WIN_STATUS_ACCESS_VIOLATION;
    }
    return WIN_STATUS_OBJECT_NAME_NOT_FOUND;
}

// NtQuerySymbolicLinkObject(Handle, *LinkTarget (UNICODE_STRING in/out), *ReturnedLength)
WIN_SYSCALL(NtQuerySymbolicLinkObject) {
    WinProcess* p = sc->proc;
    WinObject* o = win_handle_get(p, win_sys_arg(sc, 0), WIN_OBJ_OTHER);
    if (!o || o->flags != WIN_OTHER_SYMLINK || o->data >= ARRAY_COUNT(s_links)) return WIN_STATUS_INVALID_HANDLE;
    const wchar_t* t = s_links[o->data].target;
    const u32 bytes = (u32)wcslen(t) * 2;
    struct { u16 length, max; u32 pad; u64 buffer; } us;
    const u64 usva = win_sys_arg(sc, 1);
    if (!win_read(p, usva, &us, sizeof(us))) return WIN_STATUS_ACCESS_VIOLATION;
    if (win_sys_arg(sc, 2)) win_sys_put_u32(sc, win_sys_arg(sc, 2), bytes + 2);
    if (us.max < bytes) return WIN_STATUS_BUFFER_TOO_SMALL;
    if (!win_write(p, us.buffer, t, bytes)) return WIN_STATUS_ACCESS_VIOLATION;
    if (us.max >= bytes + 2) {
        const u16 z = 0;
        win_write(p, us.buffer + bytes, &z, 2);
    }
    us.length = (u16)bytes;
    return win_write(p, usva, &us, 4) ? WIN_STATUS_SUCCESS : WIN_STATUS_ACCESS_VIOLATION;
}

// ---- threads / process lifetime ----

// NtCreateThreadEx(*ThreadHandle, Access, ObjectAttributes, ProcessHandle, StartRoutine, Argument, CreateFlags,
//                  ZeroBits, StackSize, MaximumStackSize, AttributeList)
WIN_SYSCALL(NtCreateThreadEx) {
    WinProcess* p = sc->proc;
    if (!win_sys_is_self(p, win_sys_arg(sc, 3))) return WIN_STATUS_ACCESS_DENIED;
    if (!p->boot) {
        win_sys_note(p, "NtCreateThreadEx without the bring-up scheduler");
        return WIN_STATUS_NOT_SUPPORTED;
    }
    const u32 flags = (u32)win_sys_arg(sc, 6);
    // StackSize (commit) / MaximumStackSize (reserve); 0 = the image's defaults
    u64 reserve = win_sys_arg(sc, 9), commit = win_sys_arg(sc, 8);
    if (!reserve) reserve = p->boot->image_info.stack_reserve;
    if (!commit) commit = p->boot->image_info.stack_commit;
    const u32 idx = win_thread_create(p, win_sys_arg(sc, 4), win_sys_arg(sc, 5), reserve, commit, (flags & 1) != 0);
    if (idx == ~0u || idx >= p->threads.count) return WIN_STATUS_NO_MEMORY;
    WinThread* t = &p->threads.data[idx];
    u64 h;
    if (t->obj && win_sys_obj(p, t->obj)) {
        h = win_handle_add(p, t->obj, (u32)win_sys_arg(sc, 1));
    } else {
        h = win_handle_new(p, WIN_OBJ_THREAD, idx, (u32)win_sys_arg(sc, 1));
        if (h) {
            t = &p->threads.data[idx];
            t->obj = win_handle_obj(p, h);
            ++p->objects.data[t->obj - 1].refs;     // the thread's own reference
        }
    }
    if (!h) return WIN_STATUS_NO_MEMORY;
    if (!win_sys_put_u64(sc, win_sys_arg(sc, 0), h)) return WIN_STATUS_ACCESS_VIOLATION;
    // PS_ATTRIBUTE_LIST { SIZE_T TotalLength; { Attribute, Size, ValuePtr, ReturnLength* } [] }
    const u64 al = win_sys_arg(sc, 10);
    u64 total;
    if (al && win_sys_get_u64(sc, al, &total) && total >= 8 && total <= 8 + 32 * 16) {
        for (u64 off = 8; off + 32 <= total; off += 32) {
            u64 a[4];
            if (!win_read(p, al + off, a, 32)) break;
            if ((a[0] & 0xFFFF) == 3 && a[1] >= 16) {          // PsAttributeClientId
                const u64 cid[2] = { p->pid, t->tid };
                win_write(p, a[2], cid, 16);
            } else if ((a[0] & 0xFFFF) == 4 && a[1] >= 8) {    // PsAttributeTebAddress
                win_write(p, a[2], &t->teb, 8);
            }
        }
    }
    return WIN_STATUS_SUCCESS;
}

namespace {
u32 thread_index(WinSyscall* sc, u64 h, u32* idx) {
    WinProcess* p = sc->proc;
    if (h == WIN_CURRENT_THREAD || h == 0) {
        *idx = p->cur;
        return WIN_STATUS_SUCCESS;
    }
    WinObject* o = win_handle_get(p, h, WIN_OBJ_THREAD);
    if (!o) return WIN_STATUS_INVALID_HANDLE;
    *idx = o->data;
    return WIN_STATUS_SUCCESS;
}
}  // namespace

// NtTerminateThread(ThreadHandle, ExitStatus)
WIN_SYSCALL(NtTerminateThread) {
    WinProcess* p = sc->proc;
    u32 idx;
    if (const u32 st = thread_index(sc, win_sys_arg(sc, 0), &idx)) return st;
    const u32 code = (u32)win_sys_arg(sc, 1);
    win_sys_thread_exit(p, idx, code);
    if (idx == p->cur) {
        sc->no_result = true;
        // the bring-up's syscall entry switches threads when the current one ended; alone, the run stops here
        if (!p->exited && !p->boot) emu_stop_set(sc->e, EMU_STOP_HOOK, "thread %u exited with code %u", cur_tid(sc), code);
    }
    return WIN_STATUS_SUCCESS;
}

// NtTerminateProcess(ProcessHandle, ExitStatus): 0 = every other thread (RtlExitUserProcess' first call)
WIN_SYSCALL(NtTerminateProcess) {
    WinProcess* p = sc->proc;
    const u64 h = win_sys_arg(sc, 0);
    const u32 code = (u32)win_sys_arg(sc, 1);
    if (h == 0) {
        for (u32 i = 0; i < p->threads.count; ++i)
            if (i != p->cur && p->threads.data[i].state != WIN_THREAD_TERMINATED) win_sys_thread_exit(p, i, code);
        return WIN_STATUS_SUCCESS;
    }
    if (!win_sys_is_self(p, h)) return WIN_STATUS_ACCESS_DENIED;
    win_sys_process_exit(p, code);
    sc->no_result = true;
    return WIN_STATUS_SUCCESS;
}

// NtSuspendThread / NtResumeThread(Handle, *PreviousSuspendCount): the bring-up's suspend count
// (WinThreadBoot.suspend; the scheduler skips suspended threads).
namespace {
u32 suspend_change(WinSyscall* sc, int delta) {
    WinProcess* p = sc->proc;
    u32 idx;
    if (const u32 st = thread_index(sc, win_sys_arg(sc, 0), &idx)) return st;
    WinThreadBoot* tb = win_thread_boot(p, idx);
    u32 prev = 0;
    if (tb) {
        prev = tb->suspend;
        if (delta > 0 && tb->suspend < 127) ++tb->suspend;
        if (delta < 0 && tb->suspend) --tb->suspend;
        if (delta > 0 && idx == p->cur) win_yield(sc);
    }
    if (win_sys_arg(sc, 1) && !win_sys_put_u32(sc, win_sys_arg(sc, 1), prev)) return WIN_STATUS_ACCESS_VIOLATION;
    return WIN_STATUS_SUCCESS;
}
}  // namespace

WIN_SYSCALL(NtResumeThread) { return suspend_change(sc, -1); }
WIN_SYSCALL(NtSuspendThread) { return suspend_change(sc, 1); }

WIN_SYSCALL(NtAlertThread) { return WIN_STATUS_SUCCESS; }
WIN_SYSCALL(NtAlertResumeThread) { return win_sys_syscall_call(sc, "NtResumeThread"); }
