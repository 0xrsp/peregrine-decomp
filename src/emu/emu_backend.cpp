// Emulator backend of the target model (target/tg_emu.h): function mode over Emu + EmuFunc. The recorder (indirect
// targets, traces, import calls) is in emu_backend_rec.cpp.
#include "target/tg_emu.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// emu_backend_rec.cpp
void tg_emu_rec_free(TgEmu* b);
void tg_emu_on_import(EmuFunc* f, EmuImport* imp, void* user);
void tg_emu_rec_resume(TgEmu* b);
void tg_emu_rec_finish(TgEmu* b);

namespace {

constexpr u32 PID = 1, TID = 1;

TgEmu* be(TgTarget* t) { return (TgEmu*)t->impl; }

u64 op_read(TgTarget* t, u64 va, void* out, u64 size) { return emu_mem_peek(&be(t)->e.mem, va, out, size); }
u64 op_write(TgTarget* t, u64 va, const void* in, u64 size) { return emu_mem_poke(&be(t)->e.mem, va, in, size); }

const char* label_of(TgEmu* b, u64 va) {
    for (u32 i = 0; i < b->labels.count; ++i) {
        const TgEmuLabel& l = b->labels.data[i];
        if (va >= l.base && va - l.base < l.size) return l.name;
    }
    return "";
}

bool op_query(TgTarget* t, u64 va, TgRegion* out) {
    TgEmu* b = be(t);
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
    if (out->state != TG_MEM_FREE) {
        const u32 m = tg_module_at(t, mi.base);
        if (m == TG_NONE) {
            snprintf(out->label, sizeof(out->label), "%s", label_of(b, mi.base));
        } else {
            // "file.exe .text": the section holding the run's first page (headers have none)
            const TgModule& mod = t->modules.data[m];
            const Segment* s = m == 0 ? image_segment_at(b->img, (Rva)(mi.base - mod.base)) : nullptr;
            snprintf(out->label, sizeof(out->label), "%s%s%.12s", mod.name, s && s->name[0] ? " " : "", s ? s->name : "");
        }
    }
    return true;
}

u32 op_reg_count(TgTarget*) { return emu_reg_count(); }
const EmuRegDesc* op_reg_at(TgTarget*, u32 i) { return emu_reg_at(i); }
const EmuRegDesc* op_reg_find(TgTarget*, const char* name) { return emu_reg_find(name); }

bool op_reg_get(TgTarget* t, u32 tid, const EmuRegDesc* r, void* out) {
    if (tid && tid != TID) return false;
    emu_reg_get(&be(t)->e.cpu, r, out);
    return true;
}

bool op_reg_set(TgTarget* t, u32 tid, const EmuRegDesc* r, const void* in) {
    if (tid && tid != TID) return false;
    emu_reg_set(&be(t)->e.cpu, r, in);
    return true;
}

u8 why_of(u8 stop) {
    switch (stop) {
        case EMU_STOP_UNTIL: return TG_WHY_UNTIL;
        case EMU_STOP_INSN_LIMIT: return TG_WHY_INSN_LIMIT;
        case EMU_STOP_TIME_LIMIT: return TG_WHY_TIME_LIMIT;
        case EMU_STOP_MEM_LIMIT: return TG_WHY_MEM_LIMIT;
        case EMU_STOP_REQUESTED: return TG_WHY_INTERRUPT;
        case EMU_STOP_UNIMPLEMENTED: return TG_WHY_UNIMPLEMENTED;
        case EMU_STOP_SYSCALL: return TG_WHY_SYSCALL;
        case EMU_STOP_HALT: return TG_WHY_HALT;
    }
    return TG_WHY_HOOK;
}

void sync_thread(TgTarget* t) {
    TgEmu* b = be(t);
    if (TgThread* th = tg_thread(t, TID)) {
        th->pc = b->e.cpu.rip;
        th->sp = b->e.cpu.gpr[EMU_RSP];
        th->state = TG_STATE_STOPPED;
    }
}

bool op_resume(TgTarget* t, const TgResume* r, TgEvent* ev) {
    TgEmu* b = be(t);
    Emu* e = &b->e;
    if (r->tid && r->tid != TID) {
        ev->kind = TG_EV_ERROR;
        snprintf(ev->msg, sizeof(ev->msg), "no thread %u", r->tid);
        return false;
    }
    b->hit_bp = 0;
    b->hit_addr = 0;
    b->hit_access = 0;
    b->import_stop = TG_NONE;
    tg_emu_rec_resume(b);
    EmuRunOpts o = {};
    o.max_insns = r->mode == TG_RESUME_STEP ? 1 : r->max_insns;
    o.until = r->until ? r->until : EMU_NO_ADDR;
    o.time_ms = r->time_ms;
    const u64 start = e->icount;
    u8 stop = emu_run(e, &o);
    // A step (or run-to / interrupt) that lands on the sentinel: the function returned.
    if ((stop == EMU_STOP_INSN_LIMIT || stop == EMU_STOP_UNTIL || stop == EMU_STOP_REQUESTED || stop == EMU_STOP_TIME_LIMIT) &&
        e->cpu.rip == b->f.sentinel) {
        stop = EMU_STOP_RETURNED;
        e->stop.reason = stop;
        snprintf(e->stop.msg, sizeof(e->stop.msg), "returned 0x%llX", (unsigned long long)e->cpu.gpr[EMU_RAX]);
    }
    b->last_stop = stop;
    tg_emu_rec_finish(b);
    sync_thread(t);
    ev->pid = PID;
    ev->tid = TID;
    ev->pc = e->cpu.rip;
    ev->insns = e->icount - start;
    ev->bp = 0;
    ev->module = TG_NONE;
    snprintf(ev->msg, sizeof(ev->msg), "%s", e->stop.msg);
    switch (stop) {
        case EMU_STOP_RETURNED:
            ev->kind = TG_EV_RETURNED;
            ev->value = e->cpu.gpr[EMU_RAX];
            break;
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
                ev->why = b->import_stop != TG_NONE ? TG_WHY_IMPORT : TG_WHY_HOOK;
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
        case EMU_STOP_ERROR:
            ev->kind = TG_EV_ERROR;
            return false;
        default:
            ev->kind = TG_EV_STOPPED;
            ev->why = why_of(stop);
            break;
    }
    return true;
}

void op_interrupt(TgTarget* t) { emu_request_stop(&be(t)->e); }

u32 bp_code_hook(Emu* e, u64 va, void* user) {
    TgTarget* t = (TgTarget*)user;
    TgEmu* b = be(t);
    for (u32 i = 0; i < t->bps.count; ++i) {
        const TgBreakpoint& bp = t->bps.data[i];
        if (!bp.enabled || bp.va != va || (bp.kind != TG_BP_SOFTWARE && bp.kind != TG_BP_HW_EXEC)) continue;
        b->hit_bp = bp.id;
        emu_stop_set(e, EMU_STOP_HOOK, "breakpoint %u at 0x%llX", bp.id, (unsigned long long)va);
        return EMU_HOOK_STOP;
    }
    return EMU_HOOK_CONTINUE;
}

void bp_mem_hook(void* user, u64 va, u32 size, u8 access, const void*) {
    TgTarget* t = (TgTarget*)user;
    TgEmu* b = be(t);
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
    TgEmu* b = be(t);
    if (bp->kind == TG_BP_SOFTWARE || bp->kind == TG_BP_HW_EXEC) {
        if (bp->va >= EMU_VA_LIMIT) return false;
        bp->handle = emu_hook_code(&b->e, bp->va, bp->va + 1, bp_code_hook, t);
    } else {
        const u8 acc = bp->kind == TG_BP_HW_WRITE ? EMU_ACC_WRITE : bp->kind == TG_BP_HW_READ ? EMU_ACC_READ : EMU_ACC_RMW;
        if (bp->va >= EMU_VA_LIMIT || bp->size > EMU_VA_LIMIT - bp->va) return false;
        bp->handle = emu_hook_mem(&b->e, bp->va, bp->va + bp->size, acc, bp_mem_hook, t);
    }
    return bp->handle != 0;
}

void op_bp_disarm(TgTarget* t, TgBreakpoint* bp) {
    TgEmu* b = be(t);
    if (!bp->handle) return;
    if (bp->kind == TG_BP_SOFTWARE || bp->kind == TG_BP_HW_EXEC) emu_hook_code_remove(&b->e, bp->handle);
    else emu_hook_mem_remove(&b->e, bp->handle);
    bp->handle = 0;
}

void op_close(TgTarget* t) {
    TgEmu* b = be(t);
    if (!b) return;
    tg_emu_rec_free(b);
    emu_func_free(&b->f);
    emu_free(&b->e);
    vec_free(&b->labels);
    free(b);
    t->impl = nullptr;
}

const TgOps s_emu_ops = { "emulator",  op_read,   op_write,  op_query,     op_reg_count, op_reg_at, op_reg_find, op_reg_get,
                          op_reg_set,  op_resume, op_interrupt, op_bp_arm, op_bp_disarm, op_close };

const char* leaf(const char* path) {
    const char* s = path;
    for (const char* p = path; *p; ++p)
        if (*p == '\\' || *p == '/') s = p + 1;
    return s;
}

}  // namespace

TgEmu* tg_emu(TgTarget* t) { return t && t->ops == &s_emu_ops ? be(t) : nullptr; }

bool tg_emu_open_func(TgTarget* t, const Image* img, const TgEmuOpts* o, char* err, u32 err_cap) {
    memset(t, 0, sizeof(*t));
    TgEmu* b = (TgEmu*)calloc(1, sizeof(TgEmu));
    if (!b) {
        if (err_cap) snprintf(err, err_cap, "out of memory");
        return false;
    }
    EmuConfig cfg = {};
    cfg.mem_limit = o->mem_limit ? o->mem_limit : 256 * MiB;
    cfg.max_insns = o->max_insns ? o->max_insns : 10000000ull;
    cfg.time_ms = o->time_ms ? o->time_ms : 10000;
    if (!emu_init(&b->e, &cfg)) {
        free(b);
        if (err_cap) snprintf(err, err_cap, "out of memory (emulator)");
        return false;
    }
    tg_init(t, &s_emu_ops, b, TG_EMU_FUNC);
    b->import_stop = TG_NONE;
    b->pending_ret = TG_NONE;
    b->prev_va = EMU_NO_ADDR;
    b->cur_block = TG_NONE;
    b->img = img;
    if (!emu_func_init(&b->f, &b->e, img, o->base, err, err_cap)) {
        tg_close(t);
        return false;
    }
    b->f.unhooked_returns = o->unhooked_returns;
    b->f.unhooked_ret = o->unhooked_ret;
    b->f.on_import = tg_emu_on_import;
    b->f.on_import_user = b;
    t->default_max_insns = cfg.max_insns;
    t->default_time_ms = cfg.time_ms;
    t->cur_pid = PID;
    t->cur_tid = TID;

    const char* name = o->name && o->name[0] ? o->name : o->path && o->path[0] ? leaf(o->path) : "image";
    TgProcess* p = vec_push(&t->procs);
    TgThread* th = vec_push(&t->threads);
    if (!p || !th) {
        tg_close(t);
        if (err_cap) snprintf(err, err_cap, "out of memory");
        return false;
    }
    p->pid = PID;
    snprintf(p->name, sizeof(p->name), "%s", name);
    th->tid = TID;
    th->pid = PID;
    th->teb = b->f.teb;
    snprintf(th->name, sizeof(th->name), "main");
    tg_module_add(t, b->f.base, emu_page_up(img->mem_size), name, o->path, o->prog, img->base);
    tg_emu_label(t, b->f.stub_base, b->f.stub_size, "import stubs");
    tg_emu_label(t, b->f.stack_lo, b->f.stack_hi - b->f.stack_lo, "stack");
    tg_emu_label(t, b->f.teb, 0x2000, "TEB");
    sync_thread(t);
    return true;
}

u64 tg_emu_alloc(TgTarget* t, u64 size, const char* label) {
    TgEmu* b = tg_emu(t);
    if (!b || !size || size > 1 * GiB) return 0;
    const u64 va = emu_func_alloc(&b->f, size, EMU_PROT_RW);
    if (va && label) tg_emu_label(t, va, emu_page_up(size), label);
    return va;
}

void tg_emu_label(TgTarget* t, u64 base, u64 size, const char* label) {
    TgEmu* b = tg_emu(t);
    if (!b) return;
    TgEmuLabel* l = vec_push(&b->labels);
    if (!l) return;
    l->base = base;
    l->size = size;
    snprintf(l->name, sizeof(l->name), "%s", label);
}

bool tg_emu_stub(TgTarget* t, const char* import, u64 ret) {
    TgEmu* b = tg_emu(t);
    return b && emu_func_hook_import(&b->f, import, ret, nullptr, nullptr);
}

bool tg_emu_stub_addr(TgTarget* t, u64 va, u64 ret) {
    TgEmu* b = tg_emu(t);
    return b && emu_func_hook_addr(&b->f, va, ret, nullptr, nullptr);
}

void tg_emu_import_name(TgTarget* t, u32 import, char* buf, u32 cap) {
    TgEmu* b = tg_emu(t);
    if (!cap) return;
    if (!b || import >= b->f.imports.count) {
        snprintf(buf, cap, "?");
        return;
    }
    const EmuImport& im = b->f.imports.data[import];
    char dll[64];
    snprintf(dll, sizeof(dll), "%s", im.dll ? im.dll : "");
    const u32 n = (u32)strlen(dll);
    if (n > 4 && !_stricmp(dll + n - 4, ".dll")) dll[n - 4] = 0;
    if (!im.dll) snprintf(buf, cap, "stub@0x%llX", (unsigned long long)im.stub);
    else if (im.name) snprintf(buf, cap, "%s!%s", dll, im.name);
    else snprintf(buf, cap, "%s!#%u", dll, im.ordinal);
}

bool tg_emu_call_prepare(TgTarget* t, u64 fn, const EmuCallArgs* a) {
    TgEmu* b = tg_emu(t);
    if (!b) return false;
    b->abi = a->abi ? a->abi : ABI_WIN64;
    emu_func_prepare(&b->f, fn, a);
    t->state = TG_STATE_STOPPED;
    sync_thread(t);
    return true;
}

void tg_emu_call_result(TgTarget* t, EmuCallResult* r) {
    TgEmu* b = tg_emu(t);
    if (!b) {
        memset(r, 0, sizeof(*r));
        return;
    }
    emu_func_collect(&b->f, r);
    r->stop = b->last_stop;
}

bool tg_emu_call(TgTarget* t, u64 fn, const EmuCallArgs* a, TgEvent* ev, EmuCallResult* r) {
    if (!tg_emu_call_prepare(t, fn, a)) return false;
    tg_run(t, a->max_insns, a->time_ms, ev);
    tg_emu_call_result(t, r);
    return ev->kind == TG_EV_RETURNED;
}
