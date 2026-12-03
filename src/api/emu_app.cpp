// Interactive emulator sessions (emu_app.h): lifetime, runs with coverage harvesting, names, snapshots and the
// results fed back into the program.
#include "api/emu_app.h"
#include "arch/x86.h"
#include "core/file.h"
#include "target/tg_names.h"
#include "target/tg_sandbox.h"
#include <new>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

constexpr u32 MAX_SESSIONS = 16;
constexpr u32 MAX_SNAPS = 64;
constexpr u32 MAX_TIME_MS = 120000;

EmuAppSess* s_sess[MAX_SESSIONS];

void sess_free(EmuAppSess* s) {
    if (!s) return;
    for (u32 i = 0; i < s->snaps.count; ++i) emu_snapshot_free(&s->snaps.data[i].core);
    vec_free(&s->snaps);
    if (s->open) tg_close(&s->t);
    free(s->cov);
    s->~EmuAppSess();
    free(s);
}

u32 slot_of(CmdCtx* ctx) {
    for (u32 i = 0; i < MAX_SESSIONS; ++i)
        if (s_sess[i] && s_sess[i]->ctx == ctx) return i;
    return MAX_SESSIONS;
}

Emu* sess_emu(EmuAppSess* s) {
    if (!s || !s->open) return nullptr;
    if (TgEmu* b = tg_emu(&s->t)) return &b->e;
    return tg_sandbox_emu(&s->t);
}

// A new session in a free slot (closing ctx's old one); the caller opens the target. Null with the error in `o`.
EmuAppSess* sess_new(CmdCtx* ctx, CmdOut* o, u32* slot_out) {
    if (!ctx->prog || !ctx->an) return out_error(o, "no program open"), nullptr;
    const u32 old = slot_of(ctx);
    if (old != MAX_SESSIONS && s_sess[old]->busy.load(std::memory_order_acquire))
        return out_error(o, "the emulator is running (break it first)"), nullptr;
    const Image* img = &ctx->prog->img;
    if (img->arch != ARCH_X64) return out_error(o, "the emulator runs x64 code only (this image is %s)", arch_name(img->arch)), nullptr;
    emu_app_close(ctx);
    u32 slot = MAX_SESSIONS;
    for (u32 i = 0; i < MAX_SESSIONS && slot == MAX_SESSIONS; ++i)
        if (!s_sess[i]) slot = i;
    if (slot == MAX_SESSIONS) return out_error(o, "too many emulator sessions"), nullptr;
    EmuAppSess* s = (EmuAppSess*)calloc(1, sizeof(EmuAppSess));
    if (!s) return out_error(o, "out of memory"), nullptr;
    new (s) EmuAppSess();
    s->ctx = ctx;
    s->prog = ctx->prog;
    s->img_mem = img->mem;
    s->next_snap = 1;
    static u32 s_serial;
    s->serial = ++s_serial;
    s->cov_bytes = img->mem_size;
    s->cov = (u8*)calloc(1, (img->mem_size >> 3) + 1);
    if (!s->cov) {
        sess_free(s);
        return out_error(o, "out of memory"), nullptr;
    }
    *slot_out = slot;
    return s;
}

void mark(EmuAppSess* s, u64 va) {
    const TgModule& m = s->t.modules.data[s->main_module];
    if (va < m.base || va - m.base >= s->cov_bytes) return;
    const u32 rva = (u32)(va - m.base);
    u8& byte = s->cov[rva >> 3];
    const u8 bit = (u8)(1u << (rva & 7));
    if (!(byte & bit)) {
        byte |= bit;
        ++s->cov_insns;
    }
}

// Marks the instructions of blocks decoded since the last harvest. A block the run stopped inside (rip after its
// start) only counts up to rip: the rest has not run yet (resuming there decodes a new block starting at rip).
void harvest(EmuAppSess* s) {
    Emu* e = sess_emu(s);
    if (!e || !s->cov || s->main_module >= s->t.modules.count) return;
    EmuBlockCache* bc = &e->bc;
    u32 start = s->cov_blocks_seen;
    if (bc->flushes != s->cov_flushes_seen || start > bc->blocks.count) start = 0;
    const TgModule& m = s->t.modules.data[s->main_module];
    const u64 rip = e->cpu.rip;
    for (u32 i = start; i < bc->blocks.count; ++i) {
        const EmuBlock* b = &bc->blocks.data[i];
        if (b->end <= m.base || b->va >= m.base + m.size || !b->insns) continue;
        const bool partial = rip > b->va && rip < b->end;
        const EmuInsn* in = emu_block_insns(e, b);
        for (u32 k = 0; k < b->count; ++k) {
            if (partial && in[k].va >= rip) break;
            mark(s, in[k].va);
        }
    }
    s->cov_blocks_seen = bc->blocks.count;
    s->cov_flushes_seen = bc->flushes;
}

void desc_append(EmuAppSess* s, const char* fmt, ...) {
    const u32 n = (u32)strlen(s->desc);
    if (n + 1 >= sizeof(s->desc)) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(s->desc + n, sizeof(s->desc) - n, fmt, ap);
    va_end(ap);
}

const char* symbolize(void* user, u64 va) {
    static char buf[300];
    EmuAppSess* s = (EmuAppSess*)user;
    const char* w = emu_app_where(s, va, buf, sizeof(buf));
    if (!w[0] || strchr(w, '+') || strchr(w, '-') || strchr(w, ' ')) return nullptr;
    return w;
}

}  // namespace

// ---- lifetime ----

EmuAppSess* emu_app_get(CmdCtx* ctx) {
    const u32 i = slot_of(ctx);
    if (i == MAX_SESSIONS) return nullptr;
    if (s_sess[i]->prog != ctx->prog || !ctx->prog || ctx->prog->img.mem != s_sess[i]->img_mem) {   // the program changed: stale
        if (s_sess[i]->busy.load(std::memory_order_acquire)) return nullptr;
        sess_free(s_sess[i]);
        s_sess[i] = nullptr;
        return nullptr;
    }
    return s_sess[i];
}

bool emu_app_busy(CmdCtx* ctx) {
    const u32 i = slot_of(ctx);
    return i != MAX_SESSIONS && s_sess[i]->busy.load(std::memory_order_acquire);
}

void emu_app_close(CmdCtx* ctx) {
    const u32 i = slot_of(ctx);
    if (i == MAX_SESSIONS) return;
    if (s_sess[i]->busy.load(std::memory_order_acquire)) return;
    sess_free(s_sess[i]);
    s_sess[i] = nullptr;
}

void emu_app_close_all() {
    for (u32 i = 0; i < MAX_SESSIONS; ++i) {
        sess_free(s_sess[i]);
        s_sess[i] = nullptr;
    }
}

EmuAppSess* emu_app_start(CmdCtx* ctx, const EmuAppStart* st, CmdOut* o) {
    if (ctx->prog && (st->fn == RVA_NONE || st->fn >= ctx->prog->img.mem_size)) return out_error(o, "no function to call"), nullptr;
    u32 slot;
    EmuAppSess* s = sess_new(ctx, o, &slot);
    if (!s) return nullptr;
    const Image* img = &ctx->prog->img;
    s->mode = EMU_APP_FUNC;
    TgEmuOpts eo = {};
    eo.path = ctx->prog->path;
    eo.prog = ctx->ws ? ctx->ws_prog : TG_NONE;
    eo.base = st->base;
    eo.max_insns = st->max_insns ? st->max_insns : 10000000ull;
    eo.time_ms = st->time_ms ? (st->time_ms > MAX_TIME_MS ? MAX_TIME_MS : st->time_ms) : 10000;
    if (st->unhooked && st->unhooked[0] && _stricmp(st->unhooked, "stop")) {
        if (!emu_parse_num(st->unhooked, &eo.unhooked_ret)) {
            sess_free(s);
            return out_error(o, "unhooked imports: expected 'stop' or a number"), nullptr;
        }
        eo.unhooked_returns = true;
    }
    char err[256];
    if (!tg_emu_open_func(&s->t, img, &eo, err, sizeof(err))) {
        sess_free(s);
        return out_error(o, "emulator: %s", err), nullptr;
    }
    s->open = true;
    s->main_module = 0;
    TgEmu* b = tg_emu(&s->t);
    s->fn = b->f.base + st->fn;
    s->call.abi = st->abi ? st->abi : img->abi == ABI_SYSV64 ? ABI_SYSV64 : ABI_WIN64;
    if ((st->args && st->args[0] && !emu_parse_call_args(&s->t, ctx, st->args, &s->call, s->args, o)) ||
        (st->stubs && st->stubs[0] && !emu_parse_stubs(&s->t, ctx, st->stubs, o))) {
        sess_free(s);
        return nullptr;
    }
    s->call.max_insns = eo.max_insns;
    s->call.time_ms = eo.time_ms;
    s->call.log_writes = true;
    tg_emu_record(&s->t, TG_REC_INDIRECT, 0);
    tg_emu_call_prepare(&s->t, s->fn, &s->call);
    // Prepared = stopped at the entry: a breakpoint set there now doesn't fire when the run starts; the recorder
    // still sees the first instruction (as after a run-to stop).
    b->e.resume_va = s->fn;
    b->last_stop = EMU_STOP_UNTIL;
    char name[256];
    desc_append(s, "%s(", emu_app_where(s, s->fn, name, sizeof(name)));
    for (u32 i = 0; i < s->call.argc; ++i) {
        if (i) desc_append(s, ", ");
        if (s->args[i].kind == EMU_ARG_VALUE) desc_append(s, "0x%llX", (unsigned long long)s->args[i].value);
        else desc_append(s, "%s @0x%llX", s->args[i].label, (unsigned long long)s->args[i].value);
    }
    desc_append(s, ")");
    s->t.last.kind = TG_EV_NONE;
    s->t.last.pc = s->fn;
    snprintf(s->t.last.msg, sizeof(s->t.last.msg), "prepared at the entry of %s", name);
    s_sess[slot] = s;
    return s;
}

EmuAppSess* emu_app_start_process(CmdCtx* ctx, const EmuAppProcStart* st, CmdOut* o) {
    u32 slot;
    EmuAppSess* s = sess_new(ctx, o, &slot);
    if (!s) return nullptr;
    const Program* prog = ctx->prog;
    if (prog->img.format != FMT_PE || !prog->img.file) {
        sess_free(s);
        return out_error(o, "the sandbox runs PE executables"), nullptr;
    }
    s->mode = EMU_APP_SANDBOX;
    const char* name = prog->path;
    for (const char* p = prog->path; *p; ++p)
        if (*p == '\\' || *p == '/') name = p + 1;
    wchar_t dlls[520];
    TgSandboxOpts so = {};
    so.exe = prog->img.file;
    so.exe_size = prog->img.file_size;
    so.name = name;
    so.path = prog->path;
    so.prog = ctx->ws ? ctx->ws_prog : TG_NONE;
    so.args = st->args;
    so.stdin_text = st->stdin_text;
    so.console = st->console;
    so.api_trace = st->api_trace;
    so.max_insns = st->max_insns ? st->max_insns : 100000000ull;
    so.time_ms = st->time_ms ? (st->time_ms > MAX_TIME_MS ? MAX_TIME_MS : st->time_ms) : 30000;
    if (st->dll_dir && st->dll_dir[0]) {
        if (!wide_from_utf8(dlls, ARRAY_COUNT(dlls), st->dll_dir)) {
            sess_free(s);
            return out_error(o, "bad DLL folder"), nullptr;
        }
        so.dll_dir = dlls;
    }
    char err[300];
    if (!tg_sandbox_open(&s->t, &so, err, sizeof(err))) {
        sess_free(s);
        return out_error(o, "sandbox: %s", err), nullptr;
    }
    s->open = true;
    s->main_module = 0;
    s->fn = tg_pc(&s->t);
    snprintf(s->desc, sizeof(s->desc), "process %s%s%s", name, st->args && st->args[0] ? " " : "", st->args ? st->args : "");
    s->t.last.kind = TG_EV_NONE;
    s->t.last.pc = s->fn;
    char where[200];
    snprintf(s->t.last.msg, sizeof(s->t.last.msg), "created, stopped at %s", emu_app_where(s, s->fn, where, sizeof(where)));
    s_sess[slot] = s;
    return s;
}

// ---- runs ----

const char* emu_app_op_name(u8 op) {
    static const char* const names[EMU_OP_COUNT] = { "run", "step", "step over", "step out", "run to" };
    return op < EMU_OP_COUNT ? names[op] : "?";
}

bool emu_app_exec(EmuAppSess* s, u8 op, u64 arg, u64 max_insns, u32 time_ms, TgEvent* ev, bool keep_busy) {
    memset(ev, 0, sizeof(*ev));
    if (!s || !s->open) {
        ev->kind = TG_EV_ERROR;
        snprintf(ev->msg, sizeof(ev->msg), "no emulator session");
        return false;
    }
    if (s->t.last.kind == TG_EV_RETURNED || s->t.last.kind == TG_EV_PROCESS_EXIT) {
        *ev = s->t.last;
        ev->insns = 0;
        snprintf(ev->msg, sizeof(ev->msg), "%s: start again or restore a snapshot",
                 s->t.last.kind == TG_EV_RETURNED ? "the function returned" : "the process exited");
        return false;
    }
    if (time_ms > MAX_TIME_MS) time_ms = MAX_TIME_MS;
    s->busy.store(true, std::memory_order_release);
    s->stop_req.store(false, std::memory_order_release);
    bool ok = true;
    switch (op) {
        case EMU_OP_RUN: ok = tg_run(&s->t, max_insns, time_ms, ev); break;
        case EMU_OP_STEP: {
            const u64 n = arg ? arg : 1;
            u64 total = 0;
            for (u64 i = 0; i < n; ++i) {
                ok = tg_step(&s->t, ev);
                total += ev->insns;
                if (!ok || ev->kind != TG_EV_STEP || s->stop_req) break;
            }
            ev->insns = total;
            s->t.last = *ev;
            break;
        }
        case EMU_OP_STEP_OVER: ok = tg_step_over(&s->t, max_insns, ev); break;
        case EMU_OP_STEP_OUT: ok = tg_step_out(&s->t, max_insns, ev); break;
        case EMU_OP_RUN_TO: ok = tg_run_to(&s->t, arg, max_insns, ev); break;
        default:
            ev->kind = TG_EV_ERROR;
            snprintf(ev->msg, sizeof(ev->msg), "unknown operation");
            ok = false;
            break;
    }
    harvest(s);
    s->insns_total += ev->insns;
    ++s->runs;
    ++s->version;
    if (!keep_busy) s->busy.store(false, std::memory_order_release);
    return ok;
}

void emu_app_interrupt(EmuAppSess* s) {
    if (!s || !s->open) return;
    s->stop_req = true;
    tg_interrupt(&s->t);
}

// ---- static views ----

bool emu_app_to_static(const EmuAppSess* s, u64 va, Rva* rva) {
    if (!s->open || s->main_module >= s->t.modules.count) return false;
    const TgModule& m = s->t.modules.data[s->main_module];
    if (va < m.base || va - m.base >= s->prog->img.mem_size) return false;
    *rva = (Rva)(va - m.base);
    return true;
}

bool emu_app_from_static(const EmuAppSess* s, Rva rva, u64* va) {
    if (!s->open || s->main_module >= s->t.modules.count || rva >= s->prog->img.mem_size) return false;
    *va = s->t.modules.data[s->main_module].base + rva;
    return true;
}

namespace {
bool all_hex(const char* s) {
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s += 2;
    if (!*s) return false;
    for (; *s; ++s)
        if (!((*s >= '0' && *s <= '9') || (*s >= 'a' && *s <= 'f') || (*s >= 'A' && *s <= 'F'))) return false;
    return true;
}
u64 hex_value(const char* s) { return _strtoui64(s[0] == '0' && (s[1] == 'x' || s[1] == 'X') ? s + 2 : s, nullptr, 16); }
}  // namespace

bool emu_app_eval(EmuAppSess* s, const char* text, u64* va, char* err, u32 cap) {
    while (text && *text == ' ') ++text;
    if (!text || !text[0]) return snprintf(err, cap, "missing address"), false;
    if (!s->open) return snprintf(err, cap, "no emulator session"), false;
    char base[256];
    snprintf(base, sizeof(base), "%s", text);
    for (u32 n = (u32)strlen(base); n && base[n - 1] == ' ';) base[--n] = 0;
    i64 off = 0;
    if (char* p = strpbrk(base + 1, "+-")) {
        const char sign = *p;
        *p = 0;
        char* q = p + 1;
        while (*q == ' ') ++q;
        for (char* e = p - 1; e > base && *e == ' '; --e) *e = 0;
        if (!all_hex(q)) return snprintf(err, cap, "bad offset in '%s'", text), false;
        const u64 v = hex_value(q);
        off = sign == '-' ? -(i64)v : (i64)v;
    }
    u64 v = 0;
    const EmuRegDesc* r = tg_reg_find(&s->t, base);
    if (r && r->size <= 8 && tg_reg_get(&s->t, 0, base, &v)) {
        *va = v + (u64)off;
        return true;
    }
    const Rva rva = s->ctx->db && s->ctx->an ? db_resolve(s->ctx->db, s->ctx->an, base) : RVA_NONE;
    if (rva != RVA_NONE && emu_app_from_static(s, rva, &v)) {
        *va = v + (u64)off;
        return true;
    }
    if (all_hex(base)) {
        *va = hex_value(base) + (u64)off;
        return true;
    }
    return snprintf(err, cap, "'%s' is neither a register, a name of the program nor an address", text), false;
}

bool emu_app_covered(const EmuAppSess* s, Rva rva) {
    return s->cov && rva < s->cov_bytes && (s->cov[rva >> 3] >> (rva & 7)) & 1;
}

const char* emu_app_where(EmuAppSess* s, u64 va, char* buf, u32 cap) {
    if (!cap) return buf;
    buf[0] = 0;
    if (!s->open) return buf;
    if (TgEmu* b = tg_emu(&s->t)) {
        if (va >= b->f.stub_base && va < b->f.stub_base + (u64)b->f.image_imports * 16) {
            tg_emu_import_name(&s->t, (u32)((va - b->f.stub_base) / 16), buf, cap);
            return buf;
        }
        if (va == b->f.sentinel) {
            snprintf(buf, cap, "(return)");
            return buf;
        }
    }
    Rva rva;
    CmdCtx* ctx = s->ctx;
    if (emu_app_to_static(s, va, &rva) && ctx->an && ctx->db) {
        u32 fn = an_func_containing(ctx->an, rva);
        // A return address after a call that never returns (exit) lies past its function: name it by the call.
        if (fn == NONE && rva) fn = an_func_containing(ctx->an, rva - 1);
        char name[256];
        if (fn != NONE) {
            const Rva start = ctx->an->funcs[fn].start;
            const char* n = db_func_name(ctx->db, ctx->an, fn, name, sizeof(name));
            if (rva == start) snprintf(buf, cap, "%s", n);
            else if (rva > start) snprintf(buf, cap, "%s+0x%X", n, rva - start);
            else snprintf(buf, cap, "%s-0x%X", n, start - rva);
        } else if (const char* n = db_name_at(ctx->db, ctx->an, rva, name, sizeof(name))) {
            snprintf(buf, cap, "%s", n);
        } else {
            snprintf(buf, cap, "%s+0x%X", s->t.modules.data[s->main_module].name, rva);
        }
        return buf;
    }
    const u32 m = tg_module_at(&s->t, va);
    if (m != TG_NONE) {
        char mod[64], sym[128];
        snprintf(mod, sizeof(mod), "%s", s->t.modules.data[m].name);
        const u32 n = (u32)strlen(mod);
        if (n > 4 && !_stricmp(mod + n - 4, ".dll")) mod[n - 4] = 0;
        u64 at;
        if (tg_export_at(&s->t, m, va, sym, sizeof(sym), &at)) {
            if (va == at) snprintf(buf, cap, "%s!%s", mod, sym);
            else snprintf(buf, cap, "%s!%s+0x%llX", mod, sym, (unsigned long long)(va - at));
        } else {
            snprintf(buf, cap, "%s+0x%llX", s->t.modules.data[m].name, (unsigned long long)(va - s->t.modules.data[m].base));
        }
        return buf;
    }
    TgRegion rg;
    if (tg_query(&s->t, va, &rg) && rg.label[0]) snprintf(buf, cap, "%s", rg.label);
    return buf;
}

bool emu_app_disasm(EmuAppSess* s, u64 va, char* buf, u32 cap, u32* len) {
    u8 code[16];
    const u32 n = s->open ? (u32)tg_read(&s->t, va, code, sizeof(code)) : 0;
    const u32 l = n ? x86_format(ARCH_X64, code, n, va, buf, cap, symbolize, s) : 0;
    if (len) *len = l;
    if (!l && cap) snprintf(buf, cap, n ? "(bad)" : "??");
    return l != 0;
}

// ---- snapshots ----

u32 emu_app_snap_take(EmuAppSess* s, const char* name, char* err, u32 cap) {
    Emu* e = sess_emu(s);
    if (!e || s->mode != EMU_APP_FUNC)
        return snprintf(err, cap, "snapshots need a function-mode session (the sandbox's OS state is not snapshotted yet)"), 0;
    if (s->snaps.count >= MAX_SNAPS) return snprintf(err, cap, "at most %u snapshots: delete one first", MAX_SNAPS), 0;
    EmuAppSnap* p = vec_push(&s->snaps);
    if (!p) return snprintf(err, cap, "out of memory"), 0;
    if (!emu_snapshot_take(e, &p->core)) {
        --s->snaps.count;
        return snprintf(err, cap, "out of memory (snapshot)"), 0;
    }
    p->id = s->next_snap++;
    p->icount = e->icount;
    p->pc = e->cpu.rip;
    p->last = s->t.last;
    if (name && name[0]) snprintf(p->name, sizeof(p->name), "%s", name);
    else snprintf(p->name, sizeof(p->name), "snapshot %u", p->id);
    ++s->version;
    return p->id;
}

bool emu_app_snap_restore(EmuAppSess* s, u32 id, char* err, u32 cap) {
    Emu* e = sess_emu(s);
    TgEmu* b = s->open ? tg_emu(&s->t) : nullptr;
    EmuAppSnap* p = nullptr;
    for (u32 i = 0; i < s->snaps.count; ++i)
        if (s->snaps.data[i].id == id) p = &s->snaps.data[i];
    if (!e || !b || !p) return snprintf(err, cap, "no snapshot %u", id), false;
    harvest(s);         // restoring drops the block cache
    if (!emu_snapshot_restore(e, &p->core)) return snprintf(err, cap, "out of memory (restore)"), false;
    // Stopped here: resuming must not re-trigger a breakpoint at pc; the recorder starts over (no stale "previous
    // instruction" that would invent an indirect edge) and sees pc when the next run resumes.
    e->resume_va = e->cpu.rip;
    b->prev_va = EMU_NO_ADDR;
    b->pending_ret = TG_NONE;
    b->import_stop = TG_NONE;
    b->last_stop = EMU_STOP_UNTIL;
    s->t.last = p->last;
    s->t.state = TG_STATE_STOPPED;
    if (TgThread* th = tg_thread(&s->t, 0)) {
        th->pc = e->cpu.rip;
        th->sp = e->cpu.gpr[EMU_RSP];
        th->state = TG_STATE_STOPPED;
    }
    s->cov_flushes_seen = e->bc.flushes;
    s->cov_blocks_seen = 0;
    ++s->version;
    return true;
}

bool emu_app_snap_delete(EmuAppSess* s, u32 id) {
    for (u32 i = 0; i < s->snaps.count; ++i) {
        if (s->snaps.data[i].id != id) continue;
        emu_snapshot_free(&s->snaps.data[i].core);
        memmove(&s->snaps.data[i], &s->snaps.data[i + 1], (s->snaps.count - i - 1) * sizeof(EmuAppSnap));
        --s->snaps.count;
        ++s->version;
        return true;
    }
    return false;
}

EmuAppSnap* emu_app_snap_find(EmuAppSess* s, const char* key) {
    if (!key || !key[0]) return nullptr;
    u64 id;
    const bool num = emu_parse_num(key, &id);
    for (u32 i = 0; i < s->snaps.count; ++i) {
        EmuAppSnap* p = &s->snaps.data[i];
        if ((num && p->id == id) || !_stricmp(p->name, key)) return p;
    }
    return nullptr;
}

// ---- results for the program ----

const TgIndirect* emu_app_indirect(EmuAppSess* s, u32* count) {
    *count = 0;
    if (!s->open) return nullptr;
    if (const TgEmuRec* rec = tg_emu_rec(&s->t)) {
        *count = rec->indirect.count;
        return rec->indirect.data;
    }
    return tg_sandbox_indirect(&s->t, count);
}

namespace {
struct SiteTarget {
    Rva site;
    u64 target;
};
int cmp_site(const void* a, const void* b) {
    const SiteTarget* x = (const SiteTarget*)a;
    const SiteTarget* y = (const SiteTarget*)b;
    if (x->site != y->site) return x->site < y->site ? -1 : 1;
    return x->target < y->target ? -1 : x->target > y->target;
}
// The site's static instruction already names its target (call [__imp_X]: an import slot): no comment needed.
bool names_import(const Program* p, const Analysis* an, Rva site) {
    const u32 i = an_insn_at(an, site);
    if (i == NONE || an->insns[i].target == RVA_NONE) return false;
    for (u32 k = 0; k < p->img.import_count; ++k)
        if (p->img.imports[k].iat == an->insns[i].target) return true;
    return false;
}
}  // namespace

bool emu_app_apply_targets(EmuAppSess* s, EmuAppApplied* out, char* err, u32 cap) {
    memset(out, 0, sizeof(*out));
    CmdCtx* ctx = s->ctx;
    u32 nind = 0;
    const TgIndirect* ind = s->open ? emu_app_indirect(s, &nind) : nullptr;
    if (!s->open || !ctx->db || !ctx->an) return snprintf(err, cap, "no emulator session"), false;
    Vec<TgResolved> res = {};
    tg_resolved_targets(&s->t, ind, nind, s->main_module, &res);
    out->resolved = res.count;
    // Sites in the program with their targets anywhere (DLL exports too), sorted by site; import stubs of function
    // mode and sites that already name an import slot are skipped.
    Vec<SiteTarget> st = {};
    for (u32 i = 0; i < nind; ++i) {
        Rva site;
        if (ind[i].import != TG_NONE || !emu_app_to_static(s, ind[i].site, &site) || names_import(s->prog, ctx->an, site)) continue;
        SiteTarget* x = vec_push(&st);
        if (!x) break;
        x->site = site;
        x->target = ind[i].target;
    }
    qsort(st.data, st.count, sizeof(SiteTarget), cmp_site);
    if (!res.count && !st.count) {
        vec_free(&res);
        vec_free(&st);
        return true;
    }
    Database* db = ctx->db;
    const Analysis* an = ctx->an;
    const u8 src = ctx->source;
    const u32 group = db_begin_edit(db);
    bool ok = true;
    for (u32 i = 0; i < res.count && ok; ++i) {
        const TgResolved& r = res.data[i];
        if (i && res.data[i - 1].target == r.target) continue;
        if (r.kind == TG_IND_CALL) {
            if (an_func_at(an, r.target) == NONE && !db_find(db, UT_FUNC, r.target)) {
                ok = db_record(db, group, UT_FUNC, r.target, 0, true, UF_CREATE, RVA_NONE, src);
                out->funcs += ok;
            }
        } else if (an_insn_at(an, r.target) == NONE) {
            ok = db_define_in(db, group, r.target, 1, DEF_CODE, 0, src);
            out->code += ok;
        }
    }
    // One comment per site listing its targets (sorted by site: consecutive entries).
    for (u32 i = 0; i < st.count && ok;) {
        const Rva site = st.data[i].site;
        u32 j = i;
        while (j < st.count && st.data[j].site == site) ++j;
        if (db_comment_at(db, site, CMT_EOL)) {
            ++out->skipped_comments;
        } else {
            char text[512] = {};
            int w = snprintf(text, sizeof(text), "emu: -> ");
            u32 n = w < 0 ? 0 : (u32)w >= sizeof(text) ? (u32)sizeof(text) - 1 : (u32)w;
            for (u32 k = i; k < j && n < sizeof(text) - 80; ++k) {
                char name[256];
                const char* nm = emu_app_where(s, st.data[k].target, name, sizeof(name));
                if (nm[0] && !strchr(nm, ' ')) w = snprintf(text + n, sizeof(text) - n, "%s%s", k > i ? ", " : "", nm);
                else w = snprintf(text + n, sizeof(text) - n, "%s0x%llX", k > i ? ", " : "", (unsigned long long)st.data[k].target);
                if (w > 0) n = (u32)w >= sizeof(text) - n ? (u32)sizeof(text) - 1 : n + (u32)w;
            }
            if (j - i > 1 && n < sizeof(text)) snprintf(text + n, sizeof(text) - n, " (%u targets)", j - i);
            const u32 off = strpool_intern(&db->pool, text);
            ok = off && db_record(db, group, UT_COMMENT, site, CMT_EOL, true, off, 0, src);
            out->comments += ok;
        }
        i = j;
    }
    vec_free(&res);
    vec_free(&st);
    if (!ok) snprintf(err, cap, "out of memory (database)");
    return ok;
}

bool emu_app_allocation(EmuAppSess* s, u64 va, u64* base, u64* size) {
    TgRegion rg;
    if (!s->open || !tg_query(&s->t, va, &rg) || rg.state == TG_MEM_FREE) return false;
    const u64 ab = rg.alloc_base ? rg.alloc_base : rg.base;
    u64 end = ab;
    for (u32 guard = 0; guard < 100000; ++guard) {
        TgRegion r;
        if (!tg_query(&s->t, end, &r) || r.state == TG_MEM_FREE || (r.alloc_base ? r.alloc_base : r.base) != ab || !r.size) break;
        end = r.base + r.size;
    }
    if (end <= ab) return false;
    *base = ab;
    *size = end - ab;
    return true;
}
