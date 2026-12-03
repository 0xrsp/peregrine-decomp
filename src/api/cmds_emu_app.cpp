// Emulator session commands (DESIGN.md §6.18 step 5): a live function-mode session per
// command context (api/emu_app.h) that agents drive like a debugger: emu_start, emu_continue, emu_step,
// emu_step_over, emu_step_out, emu_run_to, emu_bp, emu_state, emu_read, emu_write, emu_set_reg, emu_snapshot,
// emu_dump (memory as a new program in the project), emu_apply_targets, emu_coverage, emu_calls, emu_close.
// The GUI's Emulator panels use the same session, so an agent connected to the GUI's pipe steers what the user sees.
// (The stateless one-shot commands are emu_call / emu_trace / emu_regions in cmds_emu.cpp, emu_run in cmds_emu_run.cpp.)
#include "api/api.h"
#include "api/emu_app.h"
#include "core/file.h"
#include "emu/win/apitrace.h"
#include "target/tg_dump.h"
#include "target/tg_sandbox.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

namespace {

constexpr u32 MAX_READ = 64 * 1024;

// ---- helpers ----

EmuAppSess* need_sess(CmdCtx* ctx, CmdOut* o) {
    if (emu_app_busy(ctx)) {
        out_error(o, "the emulator is running (wait or break it)");
        return nullptr;
    }
    EmuAppSess* s = emu_app_get(ctx);
    if (!s) out_error(o, "no emulator session: start one with emu_start <function>");
    else if (s->busy.load(std::memory_order_acquire)) {
        out_error(o, "the emulator is running (wait or break it)");
        return nullptr;
    }
    return s;
}

bool emu_addr(EmuAppSess* s, const char* text, u64* va, CmdOut* o) {
    char err[200];
    if (!emu_app_eval(s, text, va, err, sizeof(err))) return out_error(o, "%s", err);
    return true;
}

void print_where(EmuAppSess* s, CmdOut* o, const char* key, u64 va) {
    char w[300];
    emu_app_where(s, va, w, sizeof(w));
    out_hex(o, key, va);
    if (w[0]) {
        out_text(o, " ");
        char k[64];
        snprintf(k, sizeof(k), "%s_name", key);
        out_str(o, k, w);
    }
}

void print_event(EmuAppSess* s, CmdOut* o, const TgEvent* ev) {
    char text[300];
    tg_event_text(ev, text, sizeof(text));
    out_text(o, "event: ");
    out_str(o, "event", ev->kind == TG_EV_NONE ? "prepared" : tg_event_name(ev->kind));
    if (ev->kind == TG_EV_STOPPED) {
        out_text(o, " (");
        out_str(o, "why", tg_why_name(ev->why));
        out_text(o, ")");
    }
    out_text(o, ", ");
    out_u64(o, "insns", ev->insns);
    out_text(o, " instructions\n  ");
    out_str(o, "detail", ev->kind == TG_EV_NONE ? ev->msg : text);
    out_text(o, "\n  pc = ");
    print_where(s, o, "pc", tg_pc(&s->t));
    out_text(o, "\n");
    if (ev->kind == TG_EV_RETURNED) {
        out_text(o, "  rax = ");
        out_hex(o, "value", ev->value);
        out_text(o, " (%lld)\n", (long long)ev->value);
    }
    if (ev->kind == TG_EV_STOPPED && ev->why == TG_WHY_IMPORT)
        out_text(o, "  (set rax with emu_set_reg and continue to answer it, or start again with --stub NAME=VALUE)\n");
}

void print_regs(EmuAppSess* s, CmdOut* o) {
    static const char* const names[] = { "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8",  "r9",
                                         "r10", "r11", "r12", "r13", "r14", "r15", "rip", "rflags" };
    out_obj_begin(o, "registers");
    for (u32 i = 0; i < ARRAY_COUNT(names); ++i) {
        u64 v = 0;
        tg_reg_get(&s->t, 0, names[i], &v);
        out_text(o, "%s%-6s ", i % 4 ? "  " : "  ", names[i]);
        out_hex(o, names[i], v);
        if (i % 4 == 3 || i + 1 == ARRAY_COUNT(names)) out_text(o, "\n");
    }
    out_obj_end(o);
}

void print_stack(EmuAppSess* s, CmdOut* o, u32 max) {
    TgFrame f[64];
    const u32 n = tg_unwind(&s->t, 0, f, max < 64 ? max : 64);
    static const char* const how[] = { "top", "pdata", "epilog", "leaf", "machframe" };
    out_text(o, "call stack:\n");
    out_list_begin(o, "stack");
    for (u32 i = 0; i < n; ++i) {
        out_obj_begin(o, nullptr);
        out_text(o, "  #%-2u ", i);
        print_where(s, o, "pc", f[i].pc);
        out_text(o, "  sp=");
        out_hex(o, "sp", f[i].sp);
        out_text(o, "  (");
        out_str(o, "how", f[i].how < ARRAY_COUNT(how) ? how[f[i].how] : "?");
        out_text(o, ")\n");
        out_obj_end(o);
    }
    out_list_end(o);
}

void print_code(EmuAppSess* s, CmdOut* o, u32 count) {
    out_text(o, "code:\n");
    out_list_begin(o, "code");
    u64 va = tg_pc(&s->t);
    for (u32 i = 0; i < count; ++i) {
        char text[256];
        u32 len = 0;
        emu_app_disasm(s, va, text, sizeof(text), &len);
        Rva rva;
        out_obj_begin(o, nullptr);
        out_text(o, "  %s ", i ? " " : ">");
        out_hex(o, "address", va);
        out_text(o, " %c ", emu_app_to_static(s, va, &rva) && emu_app_covered(s, rva) ? '*' : ' ');
        out_str(o, "text", text);
        out_text(o, "\n");
        out_obj_end(o);
        if (!len) break;
        va += len;
    }
    out_list_end(o);
}

void print_state(EmuAppSess* s, CmdOut* o, const TgEvent* ev, bool full) {
    print_event(s, o, ev);
    if (full) {
        print_regs(s, o);
        print_stack(s, o, 16);
    }
    if (ev->kind != TG_EV_RETURNED) print_code(s, o, full ? 8 : 4);     // (after a return pc is the sentinel)
}

u64 run_max(const CmdArgs* a) { return arg_u32(a, "max_insns", 0); }
u32 run_time(const CmdArgs* a) { return arg_u32(a, "time_ms", 0); }

#define RUN_LIMIT_ARGS                                                                          \
    { "max_insns", ARG_U32, 0, "Instruction limit for this run (default: the session's)" },    \
    { "time_ms", ARG_U32, 0, "Wall-clock limit in milliseconds (default: the session's, at most 120 000)" }

bool finish_run(EmuAppSess* s, CmdOut* o, bool ok, const TgEvent* ev) {
    if (!ok && ev->kind == TG_EV_ERROR) return out_error(o, "%s", ev->msg);
    if (!ok && (ev->kind == TG_EV_RETURNED || ev->kind == TG_EV_PROCESS_EXIT)) return out_error(o, "%s", ev->msg);
    print_state(s, o, ev, false);
    return true;
}

// ---- emu_start ----

bool cmd_emu_start(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    Rva fn;
    if (!arg_addr(ctx, args, "function", &fn, o)) return false;
    EmuAppStart st = {};
    st.fn = fn;
    st.args = arg_str(args, "args");
    st.stubs = arg_str(args, "stub");
    st.unhooked = arg_str(args, "unhooked");
    if (const char* abi = arg_str(args, "abi")) {
        if (!_stricmp(abi, "win64") || !_stricmp(abi, "ms")) st.abi = ABI_WIN64;
        else if (!_stricmp(abi, "sysv") || !_stricmp(abi, "sysv64")) st.abi = ABI_SYSV64;
        else return out_error(o, "--abi expects win64 or sysv");
    }
    if (const char* b = arg_str(args, "base"))
        if (!emu_parse_num(b, &st.base) || (st.base & 0xFFFF)) return out_error(o, "--base expects a 64 KiB-aligned address");
    st.max_insns = arg_u32(args, "max_insns", 0);
    st.time_ms = arg_u32(args, "time_ms", 0);
    EmuAppSess* s = emu_app_start(ctx, &st, o);
    if (!s) return false;
    out_text(o, "session: ");
    out_str(o, "call", s->desc);
    out_text(o, "\n");
    for (u32 i = 0; i < s->call.argc; ++i)
        if (s->args[i].kind != EMU_ARG_VALUE) out_text(o, "  arg %u: %s at 0x%llX\n", i, s->args[i].label, (unsigned long long)s->args[i].value);
    print_state(s, o, &s->t.last, false);
    return true;
}

bool cmd_emu_start_process(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    EmuAppProcStart st = {};
    st.args = arg_str(args, "args");
    st.stdin_text = arg_str(args, "stdin");
    st.console = arg_bool(args, "console");
    st.dll_dir = arg_str(args, "dlls");
    const char* api = arg_str(args, "api", "sample");
    if (!strcmp(api, "sample")) st.api_trace = 1;
    else if (!strcmp(api, "all")) st.api_trace = 2;
    else if (strcmp(api, "off")) return out_error(o, "api: sample, all or off");
    st.max_insns = arg_u32(args, "max_insns", 0);
    st.time_ms = arg_u32(args, "time_ms", 0);
    EmuAppSess* s = emu_app_start_process(ctx, &st, o);
    if (!s) return false;
    out_text(o, "session: ");
    out_str(o, "call", s->desc);
    out_text(o, "\n");
    print_state(s, o, &s->t.last, false);
    return true;
}

// ---- runs ----

bool run_op(CmdCtx* ctx, const CmdArgs* args, CmdOut* o, u8 op, u64 arg) {
    EmuAppSess* s = need_sess(ctx, o);
    if (!s) return false;
    TgEvent ev;
    const bool ok = emu_app_exec(s, op, arg, run_max(args), run_time(args), &ev);
    return finish_run(s, o, ok, &ev);
}

bool cmd_emu_continue(CmdCtx* ctx, const CmdArgs* a, CmdOut* o) { return run_op(ctx, a, o, EMU_OP_RUN, 0); }
bool cmd_emu_step(CmdCtx* ctx, const CmdArgs* a, CmdOut* o) {
    const u32 n = arg_u32(a, "count", 1);
    return run_op(ctx, a, o, EMU_OP_STEP, n ? (n > 1000000 ? 1000000 : n) : 1);
}
bool cmd_emu_step_over(CmdCtx* ctx, const CmdArgs* a, CmdOut* o) { return run_op(ctx, a, o, EMU_OP_STEP_OVER, 0); }
bool cmd_emu_step_out(CmdCtx* ctx, const CmdArgs* a, CmdOut* o) { return run_op(ctx, a, o, EMU_OP_STEP_OUT, 0); }
bool cmd_emu_run_to(CmdCtx* ctx, const CmdArgs* a, CmdOut* o) {
    EmuAppSess* s = need_sess(ctx, o);
    u64 va;
    if (!s || !emu_addr(s, arg_str(a, "address"), &va, o)) return false;
    return run_op(ctx, a, o, EMU_OP_RUN_TO, va);
}

// ---- breakpoints ----

bool cmd_emu_bp(CmdCtx* ctx, const CmdArgs* a, CmdOut* o) {
    EmuAppSess* s = need_sess(ctx, o);
    if (!s) return false;
    if (arg_has(a, "address")) {
        u64 va;
        if (!emu_addr(s, arg_str(a, "address"), &va, o)) return false;
        u8 kind = TG_BP_SOFTWARE;
        if (const char* k = arg_str(a, "kind")) {
            if (!_stricmp(k, "exec") || !_stricmp(k, "x")) kind = TG_BP_SOFTWARE;
            else if (!_stricmp(k, "write") || !_stricmp(k, "w")) kind = TG_BP_HW_WRITE;
            else if (!_stricmp(k, "read") || !_stricmp(k, "r")) kind = TG_BP_HW_READ;
            else if (!_stricmp(k, "access") || !_stricmp(k, "rw")) kind = TG_BP_HW_ACCESS;
            else return out_error(o, "--kind expects exec, write, read or access");
        }
        const u32 size = arg_u32(a, "size", kind == TG_BP_SOFTWARE ? 1 : 1);
        if (kind != TG_BP_SOFTWARE && (size < 1 || size > 8)) return out_error(o, "--size: 1 .. 8 bytes");
        TgBreakpoint* bp = tg_bp_find(&s->t, va, kind);
        if (arg_bool(a, "remove")) {
            if (!bp) return out_error(o, "no %s breakpoint at 0x%llX", tg_bp_kind_name(kind), (unsigned long long)va);
            tg_bp_remove(&s->t, bp->id);
            out_text(o, "removed breakpoint at 0x%llX\n", (unsigned long long)va);
        } else if (arg_bool(a, "disable") || arg_bool(a, "enable")) {
            if (!bp) return out_error(o, "no %s breakpoint at 0x%llX", tg_bp_kind_name(kind), (unsigned long long)va);
            tg_bp_enable(&s->t, bp->id, arg_bool(a, "enable"));
        } else {
            const u32 id = tg_bp_add(&s->t, va, kind, (u8)size);
            if (!id) return out_error(o, "can't set a breakpoint at 0x%llX", (unsigned long long)va);
            out_text(o, "breakpoint %u\n", id);
            out_json_u64(o, "id", id);
        }
        ++s->version;
    }
    out_text(o, "breakpoints: %u\n", s->t.bps.count);
    out_list_begin(o, "breakpoints");
    for (u32 i = 0; i < s->t.bps.count; ++i) {
        const TgBreakpoint& bp = s->t.bps.data[i];
        out_obj_begin(o, nullptr);
        out_text(o, "  ");
        out_u64(o, "id", bp.id, 3);
        out_text(o, "  ");
        out_str(o, "kind", tg_bp_kind_name(bp.kind), -10);
        out_text(o, "  ");
        print_where(s, o, "address", bp.va);
        if (bp.kind != TG_BP_SOFTWARE && bp.kind != TG_BP_HW_EXEC) out_text(o, " (%u bytes)", bp.size);
        out_json_u64(o, "size", bp.size);
        out_text(o, "  hits ");
        out_u64(o, "hits", bp.hits);
        out_bool(o, "enabled", bp.enabled);
        out_text(o, bp.enabled ? "\n" : "  (disabled)\n");
        out_obj_end(o);
    }
    out_list_end(o);
    return true;
}

// ---- state / memory / registers ----

bool cmd_emu_state(CmdCtx* ctx, const CmdArgs* a, CmdOut* o) {
    EmuAppSess* s = need_sess(ctx, o);
    if (!s) return false;
    out_text(o, "session: ");
    out_str(o, "call", s->desc);
    out_text(o, "\n  runs ");
    out_u64(o, "runs", s->runs);
    out_text(o, ", instructions ");
    out_u64(o, "insns_total", s->insns_total);
    out_text(o, ", covered instructions ");
    out_u64(o, "covered", s->cov_insns);
    out_text(o, ", snapshots ");
    out_u64(o, "snapshots", s->snaps.count);
    out_text(o, ", breakpoints ");
    out_u64(o, "breakpoints", s->t.bps.count);
    out_text(o, "\n");
    print_event(s, o, &s->t.last);
    print_regs(s, o);
    print_stack(s, o, arg_u32(a, "frames", 16));
    print_code(s, o, arg_u32(a, "code", 8));
    return true;
}

bool cmd_emu_read(CmdCtx* ctx, const CmdArgs* a, CmdOut* o) {
    EmuAppSess* s = need_sess(ctx, o);
    u64 va;
    if (!s || !emu_addr(s, arg_str(a, "address"), &va, o)) return false;
    u32 size = arg_u32(a, "size", 128);
    if (!size) size = 128;
    if (size > MAX_READ) size = MAX_READ;
    u8* buf = (u8*)malloc(size);
    if (!buf) return out_error(o, "out of memory");
    const u32 n = (u32)tg_read(&s->t, va, buf, size);
    out_hex(o, "address", va);
    out_text(o, ": %u of %u bytes readable\n", n, size);
    out_json_u64(o, "size", n);
    Vec<char> hex = {};
    if (o->json && vec_reserve(&hex, n * 2 + 1)) {
        for (u32 i = 0; i < n; ++i) snprintf(hex.data + 2 * i, 3, "%02x", buf[i]);
        hex.data[2 * n] = 0;
        out_json_str(o, "hex", hex.data);
    }
    vec_free(&hex);
    for (u32 row = 0; row < n && !o->json; row += 16) {
        out_text(o, "%016llX  ", (unsigned long long)(va + row));
        for (u32 k = row; k < row + 16; ++k) out_text(o, k < n ? "%02X " : "   ", k < n ? buf[k] : 0);
        out_text(o, " |");
        for (u32 k = row; k < row + 16 && k < n; ++k) out_text(o, "%c", buf[k] >= 0x20 && buf[k] < 0x7F ? buf[k] : '.');
        out_text(o, "|\n");
    }
    char str[256];
    u8 enc;
    if (tg_string_at(&s->t, va, 4, str, sizeof(str), &enc)) {
        out_text(o, "string: %s\"%s\"\n", enc == TG_STR_UTF16 ? "L" : "", str);
        out_json_str(o, "string", str);
    }
    free(buf);
    return true;
}

bool cmd_emu_write(CmdCtx* ctx, const CmdArgs* a, CmdOut* o) {
    EmuAppSess* s = need_sess(ctx, o);
    u64 va;
    if (!s || !emu_addr(s, arg_str(a, "address"), &va, o)) return false;
    const char* h = arg_str(a, "bytes");
    const u64 len = h ? strlen(h) : 0;
    if (!len || (len & 1) || len / 2 > MAX_READ) return out_error(o, "bytes: hex pairs (at most 64 KiB)");
    u8* buf = (u8*)malloc(len / 2);
    if (!buf) return out_error(o, "out of memory");
    for (u64 i = 0; i < len / 2; ++i) {
        char two[3] = { h[2 * i], h[2 * i + 1], 0 };
        char* end;
        buf[i] = (u8)strtoul(two, &end, 16);
        if (*end) {
            free(buf);
            return out_error(o, "bytes: hex pairs (at most 64 KiB)");
        }
    }
    const u64 n = tg_write(&s->t, va, buf, len / 2);
    free(buf);
    ++s->version;
    if (n != len / 2) return out_error(o, "wrote %llu of %llu bytes (unmapped memory)", (unsigned long long)n, (unsigned long long)(len / 2));
    out_text(o, "wrote %llu bytes at 0x%llX\n", (unsigned long long)n, (unsigned long long)va);
    return true;
}

bool cmd_emu_set_reg(CmdCtx* ctx, const CmdArgs* a, CmdOut* o) {
    EmuAppSess* s = need_sess(ctx, o);
    if (!s) return false;
    const char* name = arg_str(a, "register");
    u64 v;
    if (!emu_parse_num(arg_str(a, "value"), &v)) {
        const char* t = arg_str(a, "value");
        if (!t || !emu_addr(s, t, &v, o)) return o->error ? false : out_error(o, "value: a number");
    }
    if (!tg_reg_set(&s->t, 0, name, v)) return out_error(o, "unknown register '%s' (or wider than 64 bits)", name);
    ++s->version;
    out_text(o, "%s = 0x%llX\n", name, (unsigned long long)v);
    return true;
}

// ---- snapshots ----

bool cmd_emu_snapshot(CmdCtx* ctx, const CmdArgs* a, CmdOut* o) {
    EmuAppSess* s = need_sess(ctx, o);
    if (!s) return false;
    char err[256];
    if (arg_has(a, "take")) {
        const u32 id = emu_app_snap_take(s, arg_str(a, "take"), err, sizeof(err));
        if (!id) return out_error(o, "%s", err);
        out_text(o, "snapshot %u taken\n", id);
        out_json_u64(o, "id", id);
    } else if (const char* k = arg_str(a, "restore")) {
        EmuAppSnap* p = emu_app_snap_find(s, k);
        if (!p) return out_error(o, "no snapshot '%s'", k);
        if (!emu_app_snap_restore(s, p->id, err, sizeof(err))) return out_error(o, "%s", err);
        out_text(o, "restored snapshot %u (%s)\n", p->id, p->name);
        print_state(s, o, &s->t.last, false);
    } else if (const char* k2 = arg_str(a, "delete")) {
        EmuAppSnap* p = emu_app_snap_find(s, k2);
        if (!p || !emu_app_snap_delete(s, p->id)) return out_error(o, "no snapshot '%s'", k2);
        out_text(o, "deleted\n");
    }
    out_text(o, "snapshots: %u\n", s->snaps.count);
    out_list_begin(o, "snapshots");
    for (u32 i = 0; i < s->snaps.count; ++i) {
        const EmuAppSnap& p = s->snaps.data[i];
        out_obj_begin(o, nullptr);
        out_text(o, "  ");
        out_u64(o, "id", p.id, 3);
        out_text(o, "  ");
        out_str(o, "name", p.name, -20);
        out_text(o, "  clock ");
        out_u64(o, "icount", p.icount);
        out_text(o, "  pc ");
        print_where(s, o, "pc", p.pc);
        out_text(o, "\n");
        out_obj_end(o);
    }
    out_list_end(o);
    return true;
}

// ---- dump ----

bool write_file(const char* path8, const u8* data, u32 size, char* err, u32 cap) {
    wchar_t w[1024];
    if (!wide_from_utf8(w, 1024, path8)) return snprintf(err, cap, "bad path"), false;
    HANDLE h = CreateFileW(w, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return snprintf(err, cap, "can't create %s (error %lu)", path8, GetLastError()), false;
    DWORD done = 0;
    const BOOL ok = WriteFile(h, data, size, &done, nullptr);
    CloseHandle(h);
    if (!ok || done != size) return snprintf(err, cap, "can't write %s", path8), false;
    return true;
}

bool cmd_emu_dump(CmdCtx* ctx, const CmdArgs* a, CmdOut* o) {
    EmuAppSess* s = need_sess(ctx, o);
    u64 va;
    if (!s || !emu_addr(s, arg_str(a, "address"), &va, o)) return false;
    u64 base = va, size = 0;
    if (const char* sz = arg_str(a, "size")) {
        if (!emu_parse_num(sz, &size) || !size) return out_error(o, "--size: a byte count");
    } else if (!emu_app_allocation(s, va, &base, &size)) {
        return out_error(o, "0x%llX is not inside an allocation of the target (give --size)", (unsigned long long)va);
    }
    u64 entry = 0;
    if (const char* e = arg_str(a, "entry"))
        if (!emu_addr(s, e, &entry, o)) return false;
    Vec<u8> pe = {};
    TgDumpInfo info;
    char err[300];
    if (!tg_dump_pe(&s->t, base, size, entry, &pe, &info, err, sizeof(err))) {
        vec_free(&pe);
        return out_error(o, "%s", err);
    }
    char path[1024];
    if (const char* p = arg_str(a, "out")) snprintf(path, sizeof(path), "%s", p);
    else snprintf(path, sizeof(path), "%s.dump_%llX.exe", ctx->prog->path, (unsigned long long)base);
    const bool ok = write_file(path, pe.data, pe.count, err, sizeof(err));
    vec_free(&pe);
    if (!ok) return out_error(o, "%s", err);
    out_text(o, "dumped ");
    out_hex(o, "base", base);
    out_text(o, " .. +0x%llX as %s to ", (unsigned long long)size, info.kind == TG_DUMP_IMAGE ? "an image (PE header kept)" : "a wrapped PE");
    out_json_u64(o, "size", size);
    out_json_str(o, "kind", info.kind == TG_DUMP_IMAGE ? "image" : "wrapped");
    out_str(o, "path", path);
    out_text(o, "\n  image base ");
    out_hex(o, "image_base", info.image_base);
    out_text(o, ", entry ");
    out_hex(o, "entry", info.entry);
    out_text(o, ", %u section%s", info.sections, info.sections == 1 ? "" : "s");
    if (info.unreadable_pages) out_text(o, ", %u unreadable page%s zero-filled", info.unreadable_pages, info.unreadable_pages == 1 ? "" : "s");
    out_json_u64(o, "unreadable_pages", info.unreadable_pages);
    out_text(o, "\n");
    if (!arg_bool(a, "no_project")) {
        Workspace* ws = ctx_workspace(ctx, true);
        const u32 id = ws ? ws_add(ws, path, nullptr) : WS_NONE;
        if (id == WS_NONE) {
            out_text(o, "  (not added to a project)\n");
        } else {
            out_text(o, "  program %u of the project", id);
            out_json_u64(o, "program", id);
            // A project that exists on disk keeps it; an implicit one (no .pgproj) holds it for this session.
            if (ws->project.path[0] && GetFileAttributesA(ws->project.path) != INVALID_FILE_ATTRIBUTES) {
                char perr[256];
                const bool saved = project_save(&ws->project, perr, sizeof(perr));
                out_text(o, saved ? " (saved %s)" : " (project not saved: %s)", saved ? ws->project.path : perr);
            }
            out_text(o, "\n");
        }
    }
    return true;
}

// ---- results ----

bool cmd_emu_apply_targets(CmdCtx* ctx, const CmdArgs*, CmdOut* o) {
    EmuAppSess* s = need_sess(ctx, o);
    if (!s) return false;
    EmuAppApplied r;
    char err[256];
    if (!emu_app_apply_targets(s, &r, err, sizeof(err))) return out_error(o, "%s", err);
    out_text(o, "resolved indirect targets in the program: ");
    out_u64(o, "resolved", r.resolved);
    out_text(o, "\n  functions created ");
    out_u64(o, "functions", r.funcs);
    out_text(o, ", code defined ");
    out_u64(o, "code", r.code);
    out_text(o, ", sites commented ");
    out_u64(o, "comments", r.comments);
    if (r.skipped_comments) out_text(o, " (%u sites kept their comment)", r.skipped_comments);
    out_json_u64(o, "skipped_comments", r.skipped_comments);
    out_text(o, "\n");
    return true;
}

bool cmd_emu_coverage(CmdCtx* ctx, const CmdArgs* a, CmdOut* o) {
    EmuAppSess* s = need_sess(ctx, o);
    if (!s) return false;
    if (arg_bool(a, "clear")) {
        memset(s->cov, 0, (s->cov_bytes >> 3) + 1);
        s->cov_insns = 0;
        ++s->version;
    }
    const Analysis* an = ctx->an;
    out_text(o, "covered instructions: ");
    out_u64(o, "covered", s->cov_insns);
    out_text(o, "\n");
    out_list_begin(o, "functions");
    u32 shown = 0, funcs = 0;
    const u32 limit = arg_u32(a, "limit", 100);
    for (u32 f = 0; f < an->func_count; ++f) {
        const Func& fn = an->funcs[f];
        u32 hit = 0, total = 0;
        for (u32 b = fn.first_block; b < fn.first_block + fn.block_count; ++b) {
            const Block& bl = an->blocks[b];
            for (u32 i = 0; i < bl.insn_count; ++i) {
                ++total;
                hit += emu_app_covered(s, an->insns[bl.first_insn + i].rva);
            }
        }
        if (!hit) continue;
        ++funcs;
        if (limit && shown >= limit) continue;
        ++shown;
        char name[256];
        out_obj_begin(o, nullptr);
        out_text(o, "  ");
        out_hex(o, "address", s->prog->img.base + fn.start);
        out_text(o, "  ");
        out_u64(o, "covered", hit, 5);
        out_text(o, " / ");
        out_u64(o, "insns", total, -5);
        out_text(o, " %3u%%  ", total ? hit * 100 / total : 0);
        out_str(o, "name", db_func_name(ctx->db, an, f, name, sizeof(name)));
        out_text(o, "\n");
        out_obj_end(o);
    }
    out_list_end(o);
    out_text(o, "functions touched: ");
    out_u64(o, "functions_touched", funcs);
    out_text(o, shown < funcs ? " (first %u: --limit)\n" : "\n", shown);
    return true;
}

void print_syscalls(EmuAppSess* s, CmdOut* o, u32 limit) {
    u32 n;
    u64 total;
    const TgSyscallRec* r = tg_sandbox_syscalls(&s->t, &n, &total);
    out_text(o, "system calls: %llu%s\n", (unsigned long long)total, total > n ? " (the first ones recorded)" : "");
    out_json_u64(o, "syscalls_total", total);
    out_list_begin(o, "syscalls");
    const u32 first = n > limit ? n - limit : 0;      // the most recent ones
    if (first) out_text(o, "  ... %u earlier\n", first);
    for (u32 i = first; i < n; ++i) {
        out_obj_begin(o, nullptr);
        out_text(o, "  %10llu  tid %u  ", (unsigned long long)r[i].icount, r[i].tid);
        out_json_u64(o, "icount", r[i].icount);
        out_str(o, "name", r[i].name);
        out_text(o, "(0x%llX, 0x%llX, 0x%llX, 0x%llX)", (unsigned long long)r[i].args[0], (unsigned long long)r[i].args[1],
                 (unsigned long long)r[i].args[2], (unsigned long long)r[i].args[3]);
        if (r[i].object[0]) {
            out_text(o, " \"");
            out_str(o, "object", r[i].object);
            out_text(o, "\"");
        }
        if (r[i].status == ~0u) out_text(o, " -> (no result)");
        else out_text(o, " -> 0x%08X", r[i].status);
        out_json_u64(o, "status", r[i].status);
        out_text(o, "  from ");
        print_where(s, o, "caller", r[i].caller);
        out_text(o, "\n");
        out_obj_end(o);
    }
    out_list_end(o);
}

// Sandbox: the typed DLL-boundary API trace (emu_start_process --api), the most recent `limit` calls.
void print_api_calls(EmuAppSess* s, CmdOut* o, u32 limit) {
    const WinApiTrace* t = tg_sandbox_api(&s->t);
    if (!t) return;
    const u32 n = t->calls.count;
    out_text(o, "API calls: %llu%s\n", (unsigned long long)t->total, t->total > n ? " (the first ones recorded)" : "");
    out_json_u64(o, "api_total", t->total);
    out_list_begin(o, "api");
    const u32 first = n > limit ? n - limit : 0;
    if (first) out_text(o, "  ... %u earlier\n", first);
    for (u32 i = first; i < n; ++i) {
        const WinApiCall& c = t->calls.data[i];
        char line[1024];
        win_api_call_format(t, &c, line, sizeof(line));
        out_obj_begin(o, nullptr);
        out_text(o, "  %10llu  tid %u  ", (unsigned long long)c.icount, c.tid);
        out_json_u64(o, "icount", c.icount);
        out_str(o, "call", line);
        out_text(o, "  from ");
        print_where(s, o, "from", c.ret);
        out_text(o, "\n");
        out_obj_end(o);
    }
    out_list_end(o);
}

bool cmd_emu_calls(CmdCtx* ctx, const CmdArgs* a, CmdOut* o) {
    EmuAppSess* s = need_sess(ctx, o);
    if (!s) return false;
    const u32 limit = arg_u32(a, "limit", 200);
    if (s->mode == EMU_APP_SANDBOX) {
        print_api_calls(s, o, limit);
        print_syscalls(s, o, limit);
    }
    const TgEmuRec* rec = tg_emu_rec(&s->t);
    if (s->mode == EMU_APP_FUNC) out_text(o, "imports called: %u\n", rec ? rec->calls.count : 0);
    out_list_begin(o, "imports");
    for (u32 i = 0; rec && i < rec->calls.count && i < limit; ++i) {
        const TgImportCall& c = rec->calls.data[i];
        char name[200];
        tg_emu_import_name(&s->t, c.import, name, sizeof(name));
        out_obj_begin(o, nullptr);
        out_text(o, "  ");
        out_str(o, "name", name);
        out_text(o, "(0x%llX, 0x%llX, 0x%llX, 0x%llX)", (unsigned long long)c.args[0], (unsigned long long)c.args[1],
                 (unsigned long long)c.args[2], (unsigned long long)c.args[3]);
        out_text(o, " from ");
        print_where(s, o, "from", c.from);
        out_text(o, c.answered ? " -> " : " -> not answered");
        if (c.answered) out_hex(o, "ret", c.ret);
        out_bool(o, "answered", c.answered);
        out_text(o, "\n");
        out_obj_end(o);
    }
    out_list_end(o);
    u32 nind = 0;
    const TgIndirect* ind = emu_app_indirect(s, &nind);
    out_text(o, "indirect targets: %u\n", nind);
    out_list_begin(o, "indirect");
    for (u32 i = 0; i < nind && i < limit; ++i) {
        const TgIndirect& x = ind[i];
        out_obj_begin(o, nullptr);
        out_text(o, "  ");
        out_str(o, "kind", x.kind == TG_IND_CALL ? "call" : "jump", -4);
        out_text(o, " ");
        print_where(s, o, "site", x.site);
        out_text(o, " -> ");
        print_where(s, o, "target", x.target);
        out_text(o, "  x");
        out_u64(o, "hits", x.hits);
        out_text(o, "\n");
        out_obj_end(o);
    }
    out_list_end(o);
    return true;
}

bool cmd_emu_console(CmdCtx* ctx, const CmdArgs*, CmdOut* o) {
    EmuAppSess* s = need_sess(ctx, o);
    if (!s) return false;
    if (s->mode != EMU_APP_SANDBOX) return out_error(o, "function-mode sessions have no console (emu_calls lists the imports called)");
    static const char* const keys[2] = { "stdout", "stderr" };
    for (u32 k = 0; k < 2; ++k) {
        u32 n = 0;
        const u8* d = tg_sandbox_console(&s->t, k + 1, &n);
        char* text = (char*)malloc(n + 1);
        if (!text) return out_error(o, "out of memory");
        if (n) memcpy(text, d, n);
        text[n] = 0;
        out_text(o, "---- %s (%u bytes) ----\n", keys[k], n);
        out_str(o, keys[k], text);
        if (n && text[n - 1] != '\n') out_text(o, "\n");
        free(text);
    }
    return true;
}

bool cmd_emu_close(CmdCtx* ctx, const CmdArgs*, CmdOut* o) {
    if (emu_app_busy(ctx)) return out_error(o, "the emulator is running (break it first)");
    EmuAppSess* s = emu_app_get(ctx);
    emu_app_close(ctx);
    out_text(o, s ? "emulator session closed\n" : "no emulator session\n");
    return true;
}

// ---- rows ----

const ArgDesc s_start_args[] = {
    { "function", ARG_ADDR, ARGF_REQUIRED | ARGF_POSITIONAL, "Function to call: address or name" },
    EMU_RUN_ARGS,
};
const ArgDesc s_process_args[] = {
    { "args", ARG_STRING, 0, "Command-line arguments after the program name" },
    { "stdin", ARG_STRING, 0, "Text served as standard input" },
    { "console", ARG_BOOL, 0, "Standard handles are a console (ConDrv) instead of pipes" },
    { "dlls", ARG_STRING, 0, "Folder with the real system DLLs, only read (default: the host's System32)" },
    { "api", ARG_STRING, 0, "Typed DLL-boundary API trace: sample (default: the program's calls), all or off" },
    RUN_LIMIT_ARGS,
};
const ArgDesc s_run_args[] = { RUN_LIMIT_ARGS };
const ArgDesc s_step_args[] = { { "count", ARG_U32, 0, "Instructions to step (default 1)" }, RUN_LIMIT_ARGS };
const ArgDesc s_run_to_args[] = {
    { "address", ARG_STRING, ARGF_REQUIRED | ARGF_POSITIONAL, "Where to stop (not executed): name, address or register" },
    RUN_LIMIT_ARGS,
};
const ArgDesc s_bp_args[] = {
    { "address", ARG_STRING, ARGF_POSITIONAL, "Address / name / register(+offset); without it: list the breakpoints" },
    { "kind", ARG_STRING, 0, "exec (default), write, read or access (data breakpoints stop after the access)" },
    { "size", ARG_U32, 0, "Data breakpoints: bytes watched (1 .. 8)" },
    { "remove", ARG_BOOL, 0, "Remove the breakpoint" },
    { "disable", ARG_BOOL, 0, "Disable it (kept)" },
    { "enable", ARG_BOOL, 0, "Enable it again" },
};
const ArgDesc s_state_args[] = {
    { "frames", ARG_U32, 0, "Call stack frames to show (default 16)" },
    { "code", ARG_U32, 0, "Instructions to show from pc (default 8)" },
};
const ArgDesc s_read_args[] = {
    { "address", ARG_STRING, ARGF_REQUIRED | ARGF_POSITIONAL, "Address / name / register(+offset)" },
    { "size", ARG_U32, 0, "Bytes (default 128, at most 65 536)" },
};
const ArgDesc s_write_args[] = {
    { "address", ARG_STRING, ARGF_REQUIRED | ARGF_POSITIONAL, "Address / name / register(+offset)" },
    { "bytes", ARG_STRING, ARGF_REQUIRED | ARGF_POSITIONAL, "Hex bytes (00ff12...)" },
};
const ArgDesc s_set_reg_args[] = {
    { "register", ARG_STRING, ARGF_REQUIRED | ARGF_POSITIONAL, "Register (rax, eax, rip, rflags ...)" },
    { "value", ARG_STRING, ARGF_REQUIRED | ARGF_POSITIONAL, "Number (0x hex) or an address expression" },
};
const ArgDesc s_snap_args[] = {
    { "take", ARG_STRING, 0, "Take a snapshot with this name ('' for a default name)" },
    { "restore", ARG_STRING, 0, "Restore a snapshot (id or name)" },
    { "delete", ARG_STRING, 0, "Delete a snapshot (id or name)" },
};
const ArgDesc s_dump_args[] = {
    { "address", ARG_STRING, ARGF_REQUIRED | ARGF_POSITIONAL, "Address in the region (default: its whole allocation)" },
    { "size", ARG_STRING, 0, "Bytes from the address instead of the allocation" },
    { "entry", ARG_STRING, 0, "Entry point of the dumped program (default: the image's, or the start)" },
    { "out", ARG_STRING, 0, "Output file (default: <program>.dump_<base>.exe next to the program)" },
    { "no_project", ARG_BOOL, 0, "Don't add it to the project" },
};
const ArgDesc s_cov_args[] = {
    { "limit", ARG_U32, 0, "Functions to list (default 100, 0 = all)" },
    { "clear", ARG_BOOL, 0, "Clear the coverage first" },
};
const ArgDesc s_calls_args[] = { { "limit", ARG_U32, 0, "Entries per list (default 200)" } };

const CmdDesc s_emu_start = { "emu_start", "emu-start",
                              "Start an emulator session: the function prepared for a call (arguments, stubs) at its entry; "
                              "then emu_continue / emu_step / emu_bp ... (one session per open program, kept across commands)",
                              CG_CODE, CMD_ARGS(s_start_args), CMD_CLI_HIDDEN, cmd_emu_start };
const CmdDesc s_emu_start_process = { "emu_start_process", "emu-start-process",
                                      "Start an emulator session running the open program as a Windows process in the sandbox "
                                      "(real DLLs, emulated system calls, nothing runs on the host), stopped at its first "
                                      "instruction; then emu_bp / emu_continue / emu_step ..., emu_console, emu_calls",
                                      CG_CODE, CMD_ARGS(s_process_args), CMD_CLI_HIDDEN, cmd_emu_start_process };
const CmdDesc s_emu_console = { "emu_console", "emu-console", "Emulator session (sandbox): what the program wrote to stdout / stderr",
                                CG_CODE, CMD_NO_ARGS, CMD_CLI_HIDDEN, cmd_emu_console };
const CmdDesc s_emu_continue = { "emu_continue", "emu-continue", "Emulator session: run until a breakpoint, an exception, the return or the limits",
                                 CG_CODE, CMD_ARGS(s_run_args), CMD_CLI_HIDDEN | CMD_SLOW, cmd_emu_continue };
const CmdDesc s_emu_step = { "emu_step", "emu-step", "Emulator session: step instructions (into calls)", CG_CODE,
                             CMD_ARGS(s_step_args), CMD_CLI_HIDDEN | CMD_SLOW, cmd_emu_step };
const CmdDesc s_emu_step_over = { "emu_step_over", "emu-step-over", "Emulator session: step over a call / rep instruction",
                                  CG_CODE, CMD_ARGS(s_run_args), CMD_CLI_HIDDEN | CMD_SLOW, cmd_emu_step_over };
const CmdDesc s_emu_step_out = { "emu_step_out", "emu-step-out", "Emulator session: run until the current function returns",
                                 CG_CODE, CMD_ARGS(s_run_args), CMD_CLI_HIDDEN | CMD_SLOW, cmd_emu_step_out };
const CmdDesc s_emu_run_to = { "emu_run_to", "emu-run-to", "Emulator session: run until an address is reached", CG_CODE,
                               CMD_ARGS(s_run_to_args), CMD_CLI_HIDDEN | CMD_SLOW, cmd_emu_run_to };
const CmdDesc s_emu_bp = { "emu_bp", "emu-bp", "Emulator session: add / remove / enable breakpoints (execution or data), or list them",
                           CG_CODE, CMD_ARGS(s_bp_args), CMD_CLI_HIDDEN, cmd_emu_bp };
const CmdDesc s_emu_state = { "emu_state", "emu-state",
                              "Emulator session: last event, registers, call stack (unwound through .pdata) and the code at pc",
                              CG_CODE, CMD_ARGS(s_state_args), CMD_CLI_HIDDEN, cmd_emu_state };
const CmdDesc s_emu_read = { "emu_read", "emu-read", "Emulator session: read guest memory (hex dump + string)", CG_CODE,
                             CMD_ARGS(s_read_args), CMD_CLI_HIDDEN, cmd_emu_read };
const CmdDesc s_emu_write = { "emu_write", "emu-write", "Emulator session: write guest memory", CG_CODE, CMD_ARGS(s_write_args),
                              CMD_CLI_HIDDEN, cmd_emu_write };
const CmdDesc s_emu_set_reg = { "emu_set_reg", "emu-set-reg", "Emulator session: set a register", CG_CODE,
                                CMD_ARGS(s_set_reg_args), CMD_CLI_HIDDEN, cmd_emu_set_reg };
const CmdDesc s_emu_snapshot = { "emu_snapshot", "emu-snapshot",
                                 "Emulator session: take / restore / delete copy-on-write snapshots (CPU + memory), or list them",
                                 CG_CODE, CMD_ARGS(s_snap_args), CMD_CLI_HIDDEN, cmd_emu_snapshot };
const CmdDesc s_emu_dump = { "emu_dump", "emu-dump",
                             "Emulator session: dump guest memory (unpacked code, a mapped image) as a PE file that loads at "
                             "the same address, and add it to the project as a new program",
                             CG_CODE, CMD_ARGS(s_dump_args), CMD_CLI_HIDDEN | CMD_WRITES, cmd_emu_dump };
const CmdDesc s_emu_apply_targets = { "emu_apply_targets", "emu-apply-targets",
                                      "Emulator session: feed the indirect call / jump targets the runs resolved into the "
                                      "program (functions at call targets, code at jump targets, a comment per site; one undo step)",
                                      CG_EDIT, CMD_NO_ARGS, CMD_CLI_HIDDEN | CMD_MUTATES, cmd_emu_apply_targets };
const CmdDesc s_emu_coverage = { "emu_coverage", "emu-coverage", "Emulator session: instructions executed so far, per function",
                                 CG_CODE, CMD_ARGS(s_cov_args), CMD_CLI_HIDDEN, cmd_emu_coverage };
const CmdDesc s_emu_calls = { "emu_calls", "emu-calls",
                              "Emulator session: imports called (arguments, results) and indirect targets resolved; sandbox: "
                              "the typed API calls and the system calls (latest --limit)",
                              CG_CODE, CMD_ARGS(s_calls_args), CMD_CLI_HIDDEN, cmd_emu_calls };
const CmdDesc s_emu_close = { "emu_close", "emu-close", "Close the emulator session", CG_CODE, CMD_NO_ARGS, CMD_CLI_HIDDEN,
                              cmd_emu_close };

}  // namespace

CMD_REGISTER(s_emu_start);
CMD_REGISTER(s_emu_start_process);
CMD_REGISTER(s_emu_console);
CMD_REGISTER(s_emu_continue);
CMD_REGISTER(s_emu_step);
CMD_REGISTER(s_emu_step_over);
CMD_REGISTER(s_emu_step_out);
CMD_REGISTER(s_emu_run_to);
CMD_REGISTER(s_emu_bp);
CMD_REGISTER(s_emu_state);
CMD_REGISTER(s_emu_read);
CMD_REGISTER(s_emu_write);
CMD_REGISTER(s_emu_set_reg);
CMD_REGISTER(s_emu_snapshot);
CMD_REGISTER(s_emu_dump);
CMD_REGISTER(s_emu_apply_targets);
CMD_REGISTER(s_emu_coverage);
CMD_REGISTER(s_emu_calls);
CMD_REGISTER(s_emu_close);
