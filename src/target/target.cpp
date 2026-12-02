// Target model: the generic layer over the backend operations (target.h).
#include "target/target.h"
#include "arch/x86.h"
#include "emu/cpu.h"
#include <stdio.h>
#include <string.h>

namespace {

void copy_str(char* dst, u32 cap, const char* src) {
    if (!cap) return;
    snprintf(dst, cap, "%s", src ? src : "");
}

// Legacy / REX prefixes, then one of the string instruction opcodes (movs cmps stos lods scas ins outs) with a rep
// prefix: step over runs the whole repetition.
bool is_rep_string(const u8* b, u32 n) {
    bool rep = false;
    u32 i = 0;
    for (; i < n; ++i) {
        const u8 c = b[i];
        if (c == 0xF2 || c == 0xF3) rep = true;
        else if (c == 0x66 || c == 0x67 || c == 0x2E || c == 0x36 || c == 0x3E || c == 0x26 || c == 0x64 || c == 0x65 ||
                 (c >= 0x40 && c <= 0x4F)) {
        } else {
            break;
        }
    }
    if (!rep || i >= n) return false;
    const u8 op = b[i];
    return (op >= 0xA4 && op <= 0xA7) || (op >= 0xAA && op <= 0xAF) || (op >= 0x6C && op <= 0x6F);
}

bool decode_at(TgTarget* t, u64 va, Insn* out) {
    u8 code[16];
    const u32 n = (u32)tg_read(t, va, code, sizeof(code));
    if (!n) return false;
    return x86_decode(ARCH_X64, code, n, 0, 0, out) != 0;
}

bool resume(TgTarget* t, const TgResume* r, TgEvent* ev) {
    memset(ev, 0, sizeof(*ev));
    TgResume rr = *r;
    if (!rr.max_insns) rr.max_insns = t->default_max_insns;
    if (!rr.time_ms) rr.time_ms = t->default_time_ms;
    t->state = TG_STATE_RUNNING;
    const bool ok = t->ops->resume(t, &rr, ev);
    if (t->state == TG_STATE_RUNNING) t->state = TG_STATE_STOPPED;
    if (ev->kind == TG_EV_BREAKPOINT) {
        if (TgBreakpoint* bp = tg_bp_get(t, ev->bp)) {
            ++bp->hits;
            if (bp->temp) tg_bp_remove(t, bp->id);
        }
    }
    t->last = *ev;
    return ok;
}

}  // namespace

// ---- lifetime ----

void tg_init(TgTarget* t, const TgOps* ops, void* impl, u8 kind) {
    memset(t, 0, sizeof(*t));
    t->ops = ops;
    t->impl = impl;
    t->kind = kind;
    t->next_bp = 1;
}

void tg_close(TgTarget* t) {
    if (t->ops && t->ops->close) t->ops->close(t);
    vec_free(&t->procs);
    vec_free(&t->threads);
    vec_free(&t->modules);
    vec_free(&t->bps);
    memset(t, 0, sizeof(*t));
}

// ---- memory and registers ----

u64 tg_read(TgTarget* t, u64 va, void* out, u64 size) { return size ? t->ops->read(t, va, out, size) : 0; }
u64 tg_write(TgTarget* t, u64 va, const void* in, u64 size) { return size ? t->ops->write(t, va, in, size) : 0; }
bool tg_query(TgTarget* t, u64 va, TgRegion* out) { return t->ops->query(t, va, out); }

u32 tg_regions(TgTarget* t, bool (*fn)(void* user, const TgRegion* r), void* user) {
    u32 n = 0;
    u64 va = 0;
    TgRegion r;
    while (n < 1000000 && tg_query(t, va, &r)) {
        ++n;
        if (!fn(user, &r)) break;
        const u64 next = r.base + r.size;
        if (!r.size || next <= va) break;
        va = next;
    }
    return n;
}

u32 tg_reg_count(TgTarget* t) { return t->ops->reg_count(t); }
const EmuRegDesc* tg_reg_at(TgTarget* t, u32 i) { return t->ops->reg_at(t, i); }
const EmuRegDesc* tg_reg_find(TgTarget* t, const char* name) { return t->ops->reg_find(t, name); }

bool tg_reg_get(TgTarget* t, u32 tid, const char* name, u64* out) {
    const EmuRegDesc* d = tg_reg_find(t, name);
    *out = 0;
    if (!d || d->size > 8) return false;
    return t->ops->reg_get(t, tid, d, out);
}

bool tg_reg_set(TgTarget* t, u32 tid, const char* name, u64 v) {
    const EmuRegDesc* d = tg_reg_find(t, name);
    if (!d || d->size > 8) return false;
    return t->ops->reg_set(t, tid, d, &v);
}

u64 tg_pc(TgTarget* t) {
    u64 v = 0;
    tg_reg_get(t, 0, "rip", &v);
    return v;
}

u64 tg_sp(TgTarget* t) {
    u64 v = 0;
    tg_reg_get(t, 0, "rsp", &v);
    return v;
}

// ---- execution ----

bool tg_run(TgTarget* t, u64 max_insns, u32 time_ms, TgEvent* ev) {
    TgResume r = {};
    r.mode = TG_RESUME_RUN;
    r.max_insns = max_insns;
    r.time_ms = time_ms;
    return resume(t, &r, ev);
}

bool tg_step(TgTarget* t, TgEvent* ev) {
    TgResume r = {};
    r.mode = TG_RESUME_STEP;
    r.max_insns = 1;
    return resume(t, &r, ev);
}

bool tg_run_to(TgTarget* t, u64 va, u64 max_insns, TgEvent* ev) {
    TgResume r = {};
    r.mode = TG_RESUME_RUN;
    r.until = va;
    r.max_insns = max_insns;
    return resume(t, &r, ev);
}

bool tg_step_over(TgTarget* t, u64 max_insns, TgEvent* ev) {
    const u64 pc = tg_pc(t);
    Insn in;
    u8 code[16];
    const u32 n = (u32)tg_read(t, pc, code, sizeof(code));
    const bool over = n && x86_decode(ARCH_X64, code, n, 0, 0, &in) &&
                      (in.flow == FLOW_CALL || in.flow == FLOW_CALL_IND || is_rep_string(code, n));
    if (!over) return tg_step(t, ev);
    const u64 next = pc + in.len, sp0 = tg_sp(t);
    u64 left = max_insns ? max_insns : t->default_max_insns;
    u64 total = 0;
    for (;;) {
        TgResume r = {};
        r.mode = TG_RESUME_RUN;
        r.until = next;
        r.max_insns = left;
        const bool ok = resume(t, &r, ev);
        total += ev->insns;
        if (!ok || ev->kind != TG_EV_STOPPED || ev->why != TG_WHY_UNTIL) break;
        if (tg_sp(t) >= sp0) {      // back in this frame (a recursive call reaching `next` deeper is not it)
            ev->kind = TG_EV_STEP;
            ev->why = TG_WHY_NONE;
            break;
        }
        if (left) {
            if (ev->insns >= left) break;
            left -= ev->insns;
        }
    }
    ev->insns = total;
    t->last = *ev;
    return ev->kind != TG_EV_ERROR;
}

bool tg_step_out(TgTarget* t, u64 max_insns, TgEvent* ev) {
    const u64 sp0 = tg_sp(t);
    u64 total = 0;
    const u64 limit = max_insns ? max_insns : t->default_max_insns ? t->default_max_insns : 100000000ull;
    for (;;) {
        Insn in;
        const u64 pc = tg_pc(t);
        const bool ret = decode_at(t, pc, &in) && in.flow == FLOW_RET && tg_sp(t) >= sp0;
        const u64 left = total < limit ? limit - total : 0;
        if (!left) {
            ev->kind = TG_EV_STOPPED;
            ev->why = TG_WHY_INSN_LIMIT;
            break;
        }
        const bool ok = ret ? tg_step(t, ev) : tg_step_over(t, left, ev);
        total += ev->insns;
        if (!ok || ev->kind != TG_EV_STEP) break;
        if (ret) break;
    }
    ev->insns = total;
    t->last = *ev;
    return ev->kind != TG_EV_ERROR;
}

void tg_interrupt(TgTarget* t) {
    if (t->ops->interrupt) t->ops->interrupt(t);
}

// ---- breakpoints ----

TgBreakpoint* tg_bp_get(TgTarget* t, u32 id) {
    for (u32 i = 0; i < t->bps.count; ++i)
        if (t->bps.data[i].id == id) return &t->bps.data[i];
    return nullptr;
}

TgBreakpoint* tg_bp_find(TgTarget* t, u64 va, u8 kind) {
    for (u32 i = 0; i < t->bps.count; ++i)
        if (t->bps.data[i].va == va && t->bps.data[i].kind == kind) return &t->bps.data[i];
    return nullptr;
}

u32 tg_bp_add(TgTarget* t, u64 va, u8 kind, u8 size) {
    if (kind >= TG_BP_KIND_COUNT) return 0;
    const bool data = kind == TG_BP_HW_WRITE || kind == TG_BP_HW_READ || kind == TG_BP_HW_ACCESS;
    if (!data) size = 1;
    if (!size || size > 8) return 0;
    if (TgBreakpoint* old = tg_bp_find(t, va, kind)) {
        if (!old->enabled) tg_bp_enable(t, old->id, true);
        return old->id;
    }
    TgBreakpoint bp = {};
    bp.id = t->next_bp++;
    bp.kind = kind;
    bp.size = size;
    bp.va = va;
    bp.enabled = true;
    if (!t->ops->bp_arm(t, &bp)) return 0;
    if (!vec_push(&t->bps, bp)) {
        t->ops->bp_disarm(t, &bp);
        return 0;
    }
    return bp.id;
}

bool tg_bp_remove(TgTarget* t, u32 id) {
    for (u32 i = 0; i < t->bps.count; ++i) {
        TgBreakpoint* bp = &t->bps.data[i];
        if (bp->id != id) continue;
        if (bp->enabled) t->ops->bp_disarm(t, bp);
        t->bps.data[i] = t->bps.data[--t->bps.count];
        return true;
    }
    return false;
}

bool tg_bp_enable(TgTarget* t, u32 id, bool on) {
    TgBreakpoint* bp = tg_bp_get(t, id);
    if (!bp) return false;
    if (bp->enabled == on) return true;
    if (on) {
        if (!t->ops->bp_arm(t, bp)) return false;
    } else {
        t->ops->bp_disarm(t, bp);
    }
    bp->enabled = on;
    return true;
}

// ---- tables ----

u32 tg_module_add(TgTarget* t, u64 base, u64 size, const char* name, const char* path, u32 prog, u64 static_base) {
    TgModule* m = vec_push(&t->modules);
    if (!m) return TG_NONE;
    m->base = base;
    m->size = size;
    m->static_base = static_base;
    m->prog = prog;
    m->pid = t->cur_pid;
    m->loaded = true;
    copy_str(m->name, sizeof(m->name), name);
    copy_str(m->path, sizeof(m->path), path);
    return t->modules.count - 1;
}

u32 tg_module_at(const TgTarget* t, u64 va) {
    for (u32 i = 0; i < t->modules.count; ++i) {
        const TgModule& m = t->modules.data[i];
        if (m.loaded && va >= m.base && va - m.base < m.size) return i;
    }
    return TG_NONE;
}

bool tg_to_static(const TgTarget* t, u64 va, u32* prog, u64* static_va) {
    const u32 i = tg_module_at(t, va);
    if (i == TG_NONE || t->modules.data[i].prog == TG_NONE) return false;
    const TgModule& m = t->modules.data[i];
    *prog = m.prog;
    *static_va = va - m.base + m.static_base;
    return true;
}

bool tg_from_static(const TgTarget* t, u32 prog, u64 static_va, u64* va) {
    for (u32 i = 0; i < t->modules.count; ++i) {
        const TgModule& m = t->modules.data[i];
        if (!m.loaded || m.prog != prog || static_va < m.static_base || static_va - m.static_base >= m.size) continue;
        *va = static_va - m.static_base + m.base;
        return true;
    }
    return false;
}

TgThread* tg_thread(TgTarget* t, u32 tid) {
    if (!tid) tid = t->cur_tid;
    for (u32 i = 0; i < t->threads.count; ++i)
        if (t->threads.data[i].tid == tid) return &t->threads.data[i];
    return nullptr;
}

// ---- names ----

const char* tg_event_name(u8 kind) {
    static const char* const s[TG_EV_COUNT] = { "none", "step", "stopped", "breakpoint", "exception", "module load",
                                                "module unload", "thread create", "thread exit", "process exit",
                                                "returned", "error" };
    return kind < TG_EV_COUNT ? s[kind] : "?";
}

const char* tg_why_name(u8 why) {
    static const char* const s[TG_WHY_COUNT] = { "", "run-to address", "instruction limit", "time limit", "memory limit",
                                                 "interrupted", "unimplemented instruction", "unanswered import",
                                                 "hook", "syscall", "hlt" };
    return why < TG_WHY_COUNT ? s[why] : "?";
}

const char* tg_bp_kind_name(u8 kind) {
    static const char* const s[TG_BP_KIND_COUNT] = { "software", "hw exec", "hw write", "hw read", "hw access" };
    return kind < TG_BP_KIND_COUNT ? s[kind] : "?";
}

const char* tg_mem_state_name(u8 state) {
    return state == TG_MEM_COMMITTED ? "commit" : state == TG_MEM_RESERVED ? "reserve" : "free";
}

const char* tg_mem_type_name(u8 type) { return type == TG_MEMT_IMAGE ? "image" : type == TG_MEMT_MAPPED ? "mapped" : "private"; }

void tg_prot_text(u8 prot, char out[5]) {
    out[0] = prot & TG_PROT_R ? 'r' : '-';
    out[1] = prot & TG_PROT_W ? 'w' : '-';
    out[2] = prot & TG_PROT_X ? 'x' : '-';
    out[3] = prot & TG_PROT_GUARD ? 'g' : 0;
    out[4] = 0;
}

u32 tg_exception_code(u8 vector, bool guard, bool mem_fault) {
    switch (vector) {
        case 0: return 0xC0000094u;             // STATUS_INTEGER_DIVIDE_BY_ZERO
        case 1: return 0x80000004u;             // STATUS_SINGLE_STEP
        case 3: return 0x80000003u;             // STATUS_BREAKPOINT
        case 4: return 0xC0000095u;             // STATUS_INTEGER_OVERFLOW
        case 6: return 0xC000001Du;             // STATUS_ILLEGAL_INSTRUCTION
        case 13: return mem_fault ? 0xC0000005u : 0xC0000096u;     // access violation / privileged instruction
        case 14: return guard ? 0x80000001u : 0xC0000005u;          // guard page / access violation
        case 16: return 0xC0000090u;            // STATUS_FLOAT_INVALID_OPERATION
        case 17: return 0x80000002u;            // STATUS_DATATYPE_MISALIGNMENT
        case 19: return 0xC00002B5u;            // STATUS_FLOAT_MULTIPLE_TRAPS
    }
    return 0xC0000005u;                          // int n without a gate: access violation (as Windows reports)
}

void tg_event_text(const TgEvent* ev, char* buf, u32 cap) {
    if (!cap) return;
    const unsigned long long pc = ev->pc;
    switch (ev->kind) {
        case TG_EV_BREAKPOINT:
            if (ev->addr && ev->addr != ev->pc)
                snprintf(buf, cap, "breakpoint %u (data at 0x%llX), stopped at 0x%llX", ev->bp, (unsigned long long)ev->addr, pc);
            else snprintf(buf, cap, "breakpoint %u at 0x%llX", ev->bp, pc);
            break;
        case TG_EV_EXCEPTION:
            snprintf(buf, cap, "exception 0x%08X at 0x%llX: %s", ev->code, pc, ev->msg);
            break;
        case TG_EV_RETURNED: snprintf(buf, cap, "returned 0x%llX", (unsigned long long)ev->value); break;
        case TG_EV_STOPPED:
            if (ev->msg[0]) snprintf(buf, cap, "stopped (%s) at 0x%llX: %s", tg_why_name(ev->why), pc, ev->msg);
            else snprintf(buf, cap, "stopped (%s) at 0x%llX", tg_why_name(ev->why), pc);
            break;
        case TG_EV_STEP: snprintf(buf, cap, "step to 0x%llX", pc); break;
        default:
            if (ev->msg[0]) snprintf(buf, cap, "%s at 0x%llX: %s", tg_event_name(ev->kind), pc, ev->msg);
            else snprintf(buf, cap, "%s at 0x%llX", tg_event_name(ev->kind), pc);
            break;
    }
}
