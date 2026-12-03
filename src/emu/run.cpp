// Emulator machine: init, the interpreter run loop, hooks, exceptions and stop reasons (emu.h).
#include "emu/emu.h"
#include <windows.h>
#include <stdarg.h>
#include <stdio.h>

namespace {

void on_code_write(void* user, u64 page_va) { emu_blocks_invalidate_page((Emu*)user, page_va); }

u8 finish(Emu* e, u8 reason) {
    if (!e->stop.reason) e->stop.reason = reason;
    e->stop.rip = e->cpu.rip;
    e->stop_pending = 0;
    return e->stop.reason;
}

const char* vector_name(u8 v) {
    switch (v) {
        case EMU_EXC_DE: return "#DE divide error";
        case EMU_EXC_DB: return "#DB debug";
        case EMU_EXC_BP: return "#BP breakpoint";
        case EMU_EXC_OF: return "#OF overflow";
        case EMU_EXC_UD: return "#UD invalid opcode";
        case EMU_EXC_NM: return "#NM device not available";
        case EMU_EXC_GP: return "#GP general protection";
        case EMU_EXC_PF: return "#PF page fault";
        case EMU_EXC_MF: return "#MF x87 error";
        case EMU_EXC_AC: return "#AC alignment check";
        case EMU_EXC_XM: return "#XM SIMD floating point";
    }
    return "interrupt";
}

const char* fault_kind_name(u8 k) {
    switch (k) {
        case EMU_FAULT_UNMAPPED: return "unmapped";
        case EMU_FAULT_PROT: return "protection";
        case EMU_FAULT_GUARD: return "guard page";
        case EMU_FAULT_NONCANON: return "non-canonical";
        case EMU_FAULT_LIMIT: return "memory limit";
    }
    return "";
}

// Delivers e->exc to the exception hook. True: continue running at cpu.rip.
bool deliver(Emu* e) {
    if (e->exc_hook) {
        const u32 r = e->exc_hook(e, &e->exc, e->exc_user);
        e->check_time = 1;
        if (e->stop_pending) return false;
        if (r == EMU_HOOK_CONTINUE) return true;
    }
    e->stop.exc = e->exc;
    const EmuException& x = e->exc;
    if (x.vector == EMU_EXC_PF || (x.vector == EMU_EXC_GP && x.fault_kind)) {
        const char* acc = x.access == EMU_ACC_WRITE ? "write" : x.access == EMU_ACC_EXEC ? "execute" : "read";
        emu_stop_set(e, EMU_STOP_EXCEPTION, "%s (%s %s of 0x%llX) at 0x%llX", vector_name(x.vector), fault_kind_name(x.fault_kind),
                     acc, (unsigned long long)x.va, (unsigned long long)x.rip);
    } else if (x.flags & EMU_EXCF_SOFT) {
        emu_stop_set(e, EMU_STOP_EXCEPTION, "%s (int 0x%X) at 0x%llX", vector_name(x.vector), x.vector, (unsigned long long)x.rip);
    } else {
        emu_stop_set(e, EMU_STOP_EXCEPTION, "%s at 0x%llX", vector_name(x.vector), (unsigned long long)x.rip);
    }
    return false;
}

bool canonical(u64 va) { return (u64)((i64)(va << 16) >> 16) == va; }

u32 run_code_hooks(Emu* e, u64 va) {
    for (u32 i = 0; i < e->code_hooks.count; ++i) {
        const EmuCodeHook h = e->code_hooks.data[i];        // copy: hooks may add / remove hooks
        if (va < h.lo || va >= h.hi) continue;
        const u32 r = h.fn(e, va, h.user);
        e->check_time = 1;
        if (r != EMU_HOOK_CONTINUE) return r;
        if (e->stop_pending) return EMU_HOOK_STOP;
    }
    return EMU_HOOK_CONTINUE;
}

u8 interp_run(Emu* e, const EmuRunOpts* o) {
    const u64 max = o && o->max_insns ? o->max_insns : e->default_max_insns;
    const u64 limit = e->icount + max < e->icount ? ~0ull : e->icount + max;
    const u64 until = o && o->until ? o->until : EMU_NO_ADDR;
    const u32 ms = o && o->time_ms ? o->time_ms : e->default_time_ms;
    const u64 deadline = GetTickCount64() + ms;
    u64 skip = e->resume_va == e->cpu.rip ? e->cpu.rip : EMU_NO_ADDR;     // resuming at a hook / until address
    e->resume_va = EMU_NO_ADDR;
    e->stop = {};
    e->stop_pending = 0;
    e->check_time = 0;
    e->run_limit = limit;
    u32 blocks = 0;
    u64 branch_sp = 0, branch_cx = 0;
    for (;;) {
        if (skip == e->cpu.rip) e->resume_va = skip;    // stopping mid rep op / after a hook: don't re-fire on resume
        if (e->stop_pending) return finish(e, e->stop.reason);
        if (e->stop_request.load(std::memory_order_relaxed) && e->stop_request.exchange(0, std::memory_order_relaxed))
            return finish(e, EMU_STOP_REQUESTED);           // (a plain load first: no locked exchange per block)
        // the limit reached at the end of a block: stop before fetching the next one (its fetch fault belongs to the
        // next run; a step must not report it after retiring a branch or the last instruction of a page)
        if (e->icount >= limit) return finish(e, EMU_STOP_INSN_LIMIT);
        if ((++blocks & 255) == 0 || e->check_time) {
            e->check_time = 0;
            if (GetTickCount64() >= deadline) return finish(e, EMU_STOP_TIME_LIMIT);
        }
        e->resume_va = EMU_NO_ADDR;
        const EmuBlock* b = emu_block_get(e, e->cpu.rip);
        if (!b) {
            if (e->stop_pending) return finish(e, e->stop.reason);
            if (!deliver(e)) return finish(e, e->stop.reason);
            skip = EMU_NO_ADDR;
            continue;
        }
        e->attention = 0;
        const EmuInsn* in = b->insns;
        const EmuInsn* end = in + b->count;
        // Trap flag: an instruction that starts with TF = 1 is followed by a #DB single-step trap (rip = the next
        // instruction) once it completes. popf ends its block when it sets TF, iretq / NtContinue end blocks anyway,
        // so checking at block entry and running one instruction is enough.
        const bool single_step = (e->cpu.rflags & EMU_TF) != 0;
        if (single_step && b->count) end = in + 1;
        bool stepped = false;
        // Instructions before `checked` need no limit / until / hook / resume checks: the common case is a whole block
        // (no hooks in it, `until` outside it, the instruction limit not reached inside it).
        const EmuInsn* checked = in;
        if (!b->hooks && skip == EMU_NO_ADDR && (until < b->va || until >= b->end) && e->icount < limit)
            checked = limit - e->icount >= (u64)(end - in) ? end : in + (limit - e->icount);
        for (; in < end; ++in) {
            e->cpu.rip = in->va;
            if (in >= checked) {
                if (e->icount >= limit) return finish(e, EMU_STOP_INSN_LIMIT);
                if (in->va == until && in->va != skip) {
                    e->resume_va = in->va;
                    return finish(e, EMU_STOP_UNTIL);
                }
                if ((in->flags & EMU_IF_HOOK) && in->va != skip) {
                    const u32 r = run_code_hooks(e, in->va);
                    if (r == EMU_HOOK_STOP) {
                        e->resume_va = e->cpu.rip;
                        return finish(e, EMU_STOP_HOOK);
                    }
                    if (r == EMU_HOOK_JUMP) { skip = EMU_NO_ADDR; break; }
                    if (e->attention) { skip = in->va; break; }    // a hook changed code / hooks: re-decode, don't re-fire
                }
                skip = EMU_NO_ADDR;
            }
            if (in + 1 == end) {                // branches end blocks: what a faulting branch must restore
                branch_sp = e->cpu.gpr[EMU_RSP];
                branch_cx = e->cpu.gpr[EMU_RCX];
            }
            const u32 r = in->fn(e, in);
            if (r == EMU_EX_NEXT) {
                e->cpu.rip = in->va + in->len;
                ++e->icount;
                stepped = true;
                if (e->attention) break;
                continue;
            }
            if (r == EMU_EX_JUMP) {
                if (!canonical(e->cpu.rip)) {
                    // a branch to a non-canonical address faults on the branch itself (#GP, nothing retired, as the
                    // host shows); undo what the branch changed (call / ret: rsp, loop: rcx)
                    const u64 target = e->cpu.rip;
                    e->cpu.gpr[EMU_RSP] = branch_sp;
                    e->cpu.gpr[EMU_RCX] = branch_cx;
                    e->cpu.rip = in->va;
                    emu_raise(e, EMU_EXC_GP);
                    e->exc.va = target;
                    e->exc.access = EMU_ACC_READ;
                    e->exc.fault_kind = EMU_FAULT_NONCANON;
                    if (!deliver(e)) return finish(e, e->stop.reason);
                    break;
                }
                ++e->icount;
                stepped = true;
                break;
            }
            if (r == EMU_EX_REPEAT) {
                ++e->icount;
                stepped = true;
                skip = in->va;
                e->check_time = 1;
                if (e->icount >= limit) {
                    e->resume_va = in->va;
                    return finish(e, EMU_STOP_INSN_LIMIT);
                }
                break;
            }
            if (r == EMU_EX_FAULT || r == EMU_EX_TRAP) {
                if (r == EMU_EX_TRAP) ++e->icount;
                if (!deliver(e)) return finish(e, e->stop.reason);
                break;
            }
            if (r == EMU_EX_STOP) ++e->icount;
            return finish(e, e->stop.reason ? e->stop.reason : EMU_STOP_HOOK);
        }
        if (single_step && stepped) {
            e->exc = {};
            e->exc.vector = EMU_EXC_DB;
            e->exc.code = 0x4000;                       // DR6.BS
            e->exc.rip = e->cpu.rip;
            skip = EMU_NO_ADDR;
            if (!deliver(e)) return finish(e, e->stop.reason);
        }
    }
}

void interp_code_changed(Emu* e, u64 va, u64 size) {
    for (u64 p = emu_page_down(va); p < va + size && p >= emu_page_down(va); p += EMU_PAGE) emu_blocks_invalidate_page(e, p);
}

void interp_hooks_changed(Emu* e) {
    e->bc.flush_pending = true;
    e->attention = 1;
}

}  // namespace

const EmuBackend g_emu_interp = { "interpreter", interp_run, interp_code_changed, interp_hooks_changed };

const char* emu_stop_name(u8 reason) {
    switch (reason) {
        case EMU_STOP_NONE: return "none";
        case EMU_STOP_INSN_LIMIT: return "instruction limit";
        case EMU_STOP_TIME_LIMIT: return "time limit";
        case EMU_STOP_MEM_LIMIT: return "memory limit";
        case EMU_STOP_UNTIL: return "reached address";
        case EMU_STOP_HOOK: return "hook";
        case EMU_STOP_REQUESTED: return "stop requested";
        case EMU_STOP_SYSCALL: return "syscall";
        case EMU_STOP_EXCEPTION: return "exception";
        case EMU_STOP_UNIMPLEMENTED: return "unimplemented instruction";
        case EMU_STOP_HALT: return "halt";
        case EMU_STOP_RETURNED: return "returned";
        case EMU_STOP_ERROR: return "error";
    }
    return "?";
}

bool emu_init(Emu* e, const EmuConfig* cfg) {
    memset((void*)e, 0, sizeof(*e));
    e->stop_request.store(0);
    const u64 mem_limit = cfg && cfg->mem_limit ? cfg->mem_limit : 1 * GiB;
    if (!emu_mem_init(&e->mem, mem_limit)) return false;
    e->bc.jc = (EmuJcEntry*)VirtualAlloc(nullptr, EMU_JC_SIZE * sizeof(EmuJcEntry), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!e->bc.jc || !arena_init(&e->bc.arena, 64 * MiB)) {    // ~690 k decoded instructions between flushes
        if (e->bc.jc) VirtualFree(e->bc.jc, 0, MEM_RELEASE);
        e->bc.jc = nullptr;
        emu_mem_free(&e->mem);
        return false;
    }
    for (u32 i = 0; i < EMU_JC_SIZE; ++i) e->bc.jc[i].va = EMU_NO_ADDR;
    e->mem.on_code_write = on_code_write;
    e->mem.code_user = e;
    e->default_max_insns = cfg && cfg->max_insns ? cfg->max_insns : 100000000ull;
    e->default_time_ms = cfg && cfg->time_ms ? cfg->time_ms : 10000;
    e->tsc_per_insn = 1;
    e->backend = &g_emu_interp;
    e->next_hook_id = 1;
    e->resume_va = EMU_NO_ADDR;
    emu_cpu_reset(&e->cpu);
    return true;
}

void emu_free(Emu* e) {
    emu_mem_free(&e->mem);
    arena_free(&e->bc.arena);
    if (e->bc.jc) VirtualFree(e->bc.jc, 0, MEM_RELEASE);
    e->bc.jc = nullptr;
    vec_free(&e->bc.blocks);
    hm_free(&e->bc.by_va);
    hm_free(&e->bc.by_page);
    vec_free(&e->code_hooks);
}

u8 emu_run(Emu* e, const EmuRunOpts* o) { return e->backend->run(e, o); }

u8 emu_step(Emu* e) {
    EmuRunOpts o = {};
    o.max_insns = 1;
    return emu_run(e, &o);
}

void emu_request_stop(Emu* e) { e->stop_request.store(1); }

void emu_stop_set(Emu* e, u8 reason, const char* fmt, ...) {
    e->stop.reason = reason;
    e->stop.rip = e->cpu.rip;
    if (fmt) {
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(e->stop.msg, sizeof(e->stop.msg), fmt, ap);
        va_end(ap);
    } else {
        e->stop.msg[0] = 0;
    }
    e->stop_pending = 1;
    e->attention = 1;
}

bool emu_snapshot_take(Emu* e, EmuSnapshot* s) {
    s->valid = false;
    if (!emu_mem_clone(&s->mem, &e->mem)) return false;
    s->cpu = e->cpu;
    s->icount = e->icount;
    s->valid = true;
    return true;
}

bool emu_snapshot_restore(Emu* e, EmuSnapshot* s) {
    if (!s->valid) return false;
    EmuMem fresh;
    if (!emu_mem_clone(&fresh, &s->mem)) return false;
    // the machine's memory hooks and code-write callback carry over
    fresh.hooks = e->mem.hooks;
    fresh.next_hook_id = e->mem.next_hook_id;
    fresh.on_code_write = e->mem.on_code_write;
    fresh.code_user = e->mem.code_user;
    e->mem.hooks = {};
    emu_mem_free(&e->mem);
    e->mem = fresh;
    e->cpu = s->cpu;
    e->icount = s->icount;
    e->resume_va = EMU_NO_ADDR;
    emu_blocks_flush(e);
    return true;
}

void emu_snapshot_free(EmuSnapshot* s) {
    if (s->valid) emu_mem_free(&s->mem);
    s->valid = false;
}

u32 emu_hook_code(Emu* e, u64 lo, u64 hi, EmuCodeHookFn fn, void* user) {
    if (!fn || lo >= hi) return 0;
    EmuCodeHook* h = vec_push(&e->code_hooks);
    if (!h) return 0;
    *h = { lo, hi, fn, user, e->next_hook_id++ };
    e->backend->hooks_changed(e);
    return h->id;
}

bool emu_hook_code_remove(Emu* e, u32 id) {
    for (u32 i = 0; i < e->code_hooks.count; ++i) {
        if (e->code_hooks.data[i].id != id) continue;
        memmove(&e->code_hooks.data[i], &e->code_hooks.data[i + 1], (e->code_hooks.count - i - 1) * sizeof(EmuCodeHook));
        --e->code_hooks.count;
        e->backend->hooks_changed(e);
        return true;
    }
    return false;
}

u32 emu_hook_mem(Emu* e, u64 lo, u64 hi, u8 access, EmuMemHookFn fn, void* user) {
    return emu_mem_hook_add(&e->mem, lo, hi, access, fn, user);
}

bool emu_hook_mem_remove(Emu* e, u32 id) { return emu_mem_hook_remove(&e->mem, id); }

u32 emu_raise(Emu* e, u8 vector, u32 code) {
    e->exc = {};
    e->exc.vector = vector;
    e->exc.code = code;
    e->exc.rip = e->cpu.rip;
    return EMU_EX_FAULT;
}

u32 emu_trap(Emu* e, const EmuInsn* in, u8 vector) {
    e->exc = {};
    e->exc.vector = vector;
    e->exc.flags = EMU_EXCF_SOFT;
    e->exc.rip = in->va;
    e->cpu.rip = in->va + in->len;
    return EMU_EX_TRAP;
}

u32 emu_fault_mem(Emu* e) {
    const EmuFault& f = e->mem.fault;
    if (f.kind == EMU_FAULT_LIMIT) {
        emu_stop_set(e, EMU_STOP_MEM_LIMIT, "guest memory limit reached at 0x%llX", (unsigned long long)f.va);
        return EMU_EX_STOP_HERE;
    }
    e->exc = {};
    e->exc.rip = e->cpu.rip;
    e->exc.va = f.va;
    e->exc.access = f.access;
    e->exc.fault_kind = f.kind;
    if (f.kind == EMU_FAULT_NONCANON) {
        e->exc.vector = EMU_EXC_GP;
    } else {
        // Page-fault error code: P (protection, page present) | W/R | U/S (user) | I/D (fetch).
        e->exc.vector = EMU_EXC_PF;
        e->exc.code = (f.kind == EMU_FAULT_PROT ? 1u : 0u) | (f.access == EMU_ACC_WRITE ? 2u : 0u) | 4u |
                      (f.access == EMU_ACC_EXEC ? 16u : 0u);
    }
    return EMU_EX_FAULT;
}
