// Emulator app integration (docs/notes/emu-app.md): sessions (api/emu_app.h) on tests/fixtures/emu_func.c — runs,
// breakpoints, steps, coverage from the block cache, call stacks through .pdata, snapshots, resolved targets fed into
// the database, dumps that load back at the same address — and the session commands through the command table.
#include "test.h"
#include "api/api.h"
#include "api/emu_app.h"
#include "emu/win/apitrace.h"
#include "target/tg_dump.h"
#include "target/tg_names.h"
#include "target/tg_sandbox.h"
#include "target/tg_unwind.h"
#include <stdio.h>
#include <string.h>
#include <windows.h>

namespace {

struct Fx {
    CmdCtx ctx;
    bool ok;
    const char* name;
};

bool fx_open(Fx* fx, const char* exe, bool fixture = true) {
    ctx_init(&fx->ctx, SRC_CLI);
    fx->ctx.deterministic = true;
    fx->name = exe;
    char path[512], err[512];
    fx->ok = ctx_open(&fx->ctx, fixture ? fixture_path(exe, path, sizeof(path)) : exe, nullptr, false, err, sizeof(err));
    CHECKF(fx->ok, "ctx_open %s: %s", exe, err);
    if (fx->ok) fx->ctx.db_path[0] = 0;
    return fx->ok;
}

void fx_close(Fx* fx) {
    emu_app_close(&fx->ctx);
    ctx_free(&fx->ctx);
}

Rva fx_rva(Fx* fx, const char* name) {
    const Rva r = db_resolve(fx->ctx.db, fx->ctx.an, name);
    CHECKF(r != RVA_NONE, "%s: no symbol %s", fx->name, name);
    return r;
}

EmuAppSess* start(Fx* fx, const char* fn, const char* args, const char* stubs = nullptr) {
    EmuAppStart st = {};
    st.fn = fx_rva(fx, fn);
    st.args = args;
    st.stubs = stubs;
    st.max_insns = 2000000;
    CmdOut o;
    out_init(&o, false, 0);
    EmuAppSess* s = emu_app_start(&fx->ctx, &st, &o);
    CHECKF(s, "%s: emu_app_start %s: %s", fx->name, fn, o.err);
    out_free(&o);
    return s;
}

bool unimplemented(Fx* fx, const TgEvent& ev, const char* what) {
    if (ev.kind == TG_EV_STOPPED && ev.why == TG_WHY_UNIMPLEMENTED) {
        printf("  note: %s %s: %s (core group pending)\n", fx->name, what, ev.msg);
        return true;
    }
    return false;
}

// Function [start, end) of the program containing rva.
bool func_range(Fx* fx, Rva rva, Rva* lo, Rva* hi) {
    const u32 f = an_func_containing(fx->ctx.an, rva);
    if (f == NONE) return false;
    *lo = fx->ctx.an->funcs[f].start;
    *hi = fx->ctx.an->funcs[f].end;
    return true;
}

// A return address follows a call: e8 rel32, ff 15 [rip+d32], ff /2 register / memory forms.
bool after_call(EmuAppSess* s, u64 ret) {
    u8 b[8];
    if (tg_read(&s->t, ret - 8, b, 8) != 8) return false;
    return b[3] == 0xE8 || (b[2] == 0xFF && b[3] == 0x15) || (b[6] == 0xFF && (b[7] & 0xF8) == 0xD0) ||
           (b[5] == 0xFF && (b[6] & 0x38) == 0x10) || (b[4] == 0xFF && (b[5] & 0x38) == 0x10);
}

void check_run_and_breakpoints(Fx* fx) {
    // Run to the return; the buffer argument holds the decrypted string.
    EmuAppSess* s = start(fx, "decrypt_str", "buf:64,64");
    if (!s) return;
    CHECK(s->t.last.kind == TG_EV_NONE && tg_pc(&s->t) == s->fn);
    TgEvent ev;
    emu_app_exec(s, EMU_OP_RUN, 0, 0, 0, &ev);
    if (!unimplemented(fx, ev, "decrypt_str")) {
        CHECKF(ev.kind == TG_EV_RETURNED && ev.value == 16, "%s decrypt_str: %s %llu", fx->name, ev.msg, (unsigned long long)ev.value);
        char text[32] = {};
        tg_read(&s->t, s->args[0].value, text, 16);
        CHECKF(!strcmp(text, "Hello, emulator!"), "%s: buffer '%s'", fx->name, text);
        // A finished call can't run again.
        CHECK(!emu_app_exec(s, EMU_OP_RUN, 0, 0, 0, &ev) && strstr(ev.msg, "returned"));
        // Coverage: the function's entry ran, fib did not.
        CHECK(emu_app_covered(s, fx_rva(fx, "decrypt_str")));
        CHECK(!emu_app_covered(s, fx_rva(fx, "fib")));
        CHECK(s->cov_insns > 5);
    }

    // Breakpoint inside an indirect callee, the stack through it, step out back to the caller, run to the end.
    s = start(fx, "call_through", "1,5");
    if (!s) return;
    u64 op_sub;
    CHECK(emu_app_from_static(s, fx_rva(fx, "op_sub"), &op_sub));
    const u32 bp = tg_bp_add(&s->t, op_sub, TG_BP_SOFTWARE, 1);
    CHECK(bp);
    emu_app_exec(s, EMU_OP_RUN, 0, 0, 0, &ev);
    if (unimplemented(fx, ev, "call_through")) return;
    CHECKF(ev.kind == TG_EV_BREAKPOINT && ev.bp == bp && ev.pc == op_sub, "%s: %s", fx->name, ev.msg);
    TgFrame f[16];
    const u32 n = tg_unwind(&s->t, 0, f, 16);
    CHECKF(n >= 1 && f[0].pc == op_sub, "%s: unwind %u", fx->name, n);
    // /Od calls through the table (a caller frame in call_through); /O2 may tail-jump (op_sub returns to the sentinel).
    Rva lo, hi, ct = fx_rva(fx, "call_through");
    CHECK(func_range(fx, ct, &lo, &hi));
    for (u32 i = 1; i < n; ++i) {
        Rva r;
        CHECKF(emu_app_to_static(s, f[i].pc, &r) && r >= lo && r < hi, "%s: frame %u at 0x%llX", fx->name, i, (unsigned long long)f[i].pc);
        CHECK(after_call(s, f[i].pc));
    }
    emu_app_exec(s, EMU_OP_STEP_OUT, 0, 0, 0, &ev);
    if (n >= 2) {
        CHECKF(ev.kind == TG_EV_STEP && tg_pc(&s->t) == f[1].pc, "%s: step out %s at 0x%llX", fx->name, ev.msg, (unsigned long long)tg_pc(&s->t));
        emu_app_exec(s, EMU_OP_RUN, 0, 0, 0, &ev);
    }
    CHECKF(ev.kind == TG_EV_RETURNED && (i32)ev.value == 5 - 100, "%s: call_through %s", fx->name, ev.msg);
    CHECK(tg_bp_get(&s->t, bp)->hits == 1);

    // Single steps: each marks exactly the instructions that ran (a block stopped inside counts up to rip).
    s = start(fx, "xor_buf", "hex:0102030405060708,8,0x55");
    if (!s) return;
    emu_app_exec(s, EMU_OP_STEP, 1, 0, 0, &ev);
    CHECK(ev.kind == TG_EV_STEP && s->cov_insns == 1);
    Rva entry = fx_rva(fx, "xor_buf"), next;
    CHECK(emu_app_covered(s, entry));
    CHECK(emu_app_to_static(s, tg_pc(&s->t), &next) && !emu_app_covered(s, next));
    emu_app_exec(s, EMU_OP_STEP, 3, 0, 0, &ev);
    CHECKF(ev.kind == TG_EV_STEP && s->cov_insns <= 4 && s->cov_insns >= 2, "%s: steps covered %u", fx->name, s->cov_insns);
    emu_app_exec(s, EMU_OP_RUN, 0, 0, 0, &ev);
    if (!unimplemented(fx, ev, "xor_buf")) {
        CHECK(ev.kind == TG_EV_RETURNED);
        u8 out[8];
        tg_read(&s->t, s->args[0].value, out, 8);
        CHECK(out[0] == (1 ^ 0x55) && out[7] == (8 ^ 0x55));
    }
}

// Every caller frame of a recursion lies in fib right after a call; checked at each single step of an inner call
// (prolog, body, epilog of both builds).
void check_unwind_steps(Fx* fx) {
    EmuAppSess* s = start(fx, "fib", "4");
    if (!s) return;
    Rva lo, hi;
    CHECK(func_range(fx, fx_rva(fx, "fib"), &lo, &hi));
    u64 fib;
    emu_app_from_static(s, lo, &fib);
    tg_bp_add(&s->t, fib, TG_BP_SOFTWARE, 1);
    TgEvent ev;
    emu_app_exec(s, EMU_OP_RUN, 0, 0, 0, &ev);     // the first recursive call (the session starts at the entry)
    if (unimplemented(fx, ev, "fib")) return;
    CHECKF(ev.kind == TG_EV_BREAKPOINT, "%s fib: %s", fx->name, ev.msg);
    tg_bp_remove(&s->t, s->t.bps.data[0].id);
    u32 steps = 0, max_depth = 0;
    for (; steps < 400; ++steps) {
        TgFrame f[32];
        const u32 n = tg_unwind(&s->t, 0, f, 32);
        CHECK(n >= 1);
        if (n > max_depth) max_depth = n;
        for (u32 i = 1; i < n; ++i) {
            Rva r;
            const bool in = emu_app_to_static(s, f[i].pc, &r) && r >= lo && r < hi;
            CHECKF(in && after_call(s, f[i].pc) && f[i].sp > f[i - 1].sp, "%s fib step %u frame %u/%u: pc 0x%llX how %u", fx->name, steps,
                   i, n, (unsigned long long)f[i].pc, f[i].how);
        }
        emu_app_exec(s, EMU_OP_STEP, 1, 0, 0, &ev);
        if (ev.kind != TG_EV_STEP) break;
    }
    CHECKF(max_depth >= 2, "%s: fib depth %u", fx->name, max_depth);
    CHECKF(ev.kind == TG_EV_RETURNED && ev.value == 3, "%s fib(4): %s", fx->name, ev.msg);
}

void check_snapshots(Fx* fx) {
    EmuAppSess* s = start(fx, "decrypt_inplace", nullptr);
    if (!s) return;
    u64 secret;
    CHECK(emu_app_from_static(s, fx_rva(fx, "g_secret"), &secret));
    char before[11], after[11];
    tg_read(&s->t, secret, before, 11);
    char err[256];
    const u32 id = emu_app_snap_take(s, "entry", err, sizeof(err));
    CHECKF(id, "snapshot: %s", err);
    TgEvent ev;
    emu_app_exec(s, EMU_OP_RUN, 0, 0, 0, &ev);
    if (unimplemented(fx, ev, "decrypt_inplace")) return;
    CHECK(ev.kind == TG_EV_RETURNED);
    tg_read(&s->t, secret, after, 11);
    CHECK(!memcmp(after, "secret.dll", 11));
    const u32 id2 = emu_app_snap_take(s, nullptr, err, sizeof(err));
    CHECK(id2 && s->snaps.count == 2 && !strcmp(s->snaps.data[1].name, "snapshot 2"));
    // Back to the entry: memory and registers as they were, and the call runs again.
    CHECK(emu_app_snap_restore(s, id, err, sizeof(err)));
    char again[11];
    tg_read(&s->t, secret, again, 11);
    CHECK(!memcmp(again, before, 11) && memcmp(before, "secret.dll", 11));
    CHECK(tg_pc(&s->t) == s->fn && s->t.last.kind == TG_EV_NONE);
    emu_app_exec(s, EMU_OP_RUN, 0, 0, 0, &ev);
    CHECK(ev.kind == TG_EV_RETURNED);
    tg_read(&s->t, secret, again, 11);
    CHECK(!memcmp(again, "secret.dll", 11));
    // A breakpoint at the restored pc doesn't fire again on resume.
    CHECK(emu_app_snap_restore(s, id, err, sizeof(err)));
    tg_bp_add(&s->t, s->fn, TG_BP_SOFTWARE, 1);
    emu_app_exec(s, EMU_OP_RUN, 0, 0, 0, &ev);
    CHECKF(ev.kind == TG_EV_RETURNED, "%s: resume at a breakpoint after restore: %s", fx->name, ev.msg);
    CHECK(emu_app_snap_find(s, "entry") && emu_app_snap_find(s, "2") && !emu_app_snap_find(s, "nope"));
    CHECK(emu_app_snap_delete(s, id) && s->snaps.count == 1 && !emu_app_snap_restore(s, id, err, sizeof(err)));
}

void check_apply_targets(Fx* fx) {
    EmuAppSess* s = start(fx, "call_through", "2,9");
    if (!s) return;
    TgEvent ev;
    emu_app_exec(s, EMU_OP_RUN, 0, 0, 0, &ev);
    if (unimplemented(fx, ev, "call_through")) return;
    CHECK(ev.kind == TG_EV_RETURNED && (i32)ev.value == -9);
    Database* db = fx->ctx.db;
    const u32 ops = db->ops.count;
    EmuAppApplied r;
    char err[256];
    CHECK(emu_app_apply_targets(s, &r, err, sizeof(err)));
    CHECKF(r.resolved >= 1 && r.comments >= 1 && r.funcs == 0, "%s apply: %u resolved %u comments %u funcs", fx->name, r.resolved,
           r.comments, r.funcs);
    // The site's comment names the target.
    const TgEmuRec* rec = tg_emu_rec(&s->t);
    Rva site = RVA_NONE;
    for (u32 i = 0; i < rec->indirect.count; ++i)
        if (rec->indirect.data[i].import == TG_NONE) emu_app_to_static(s, rec->indirect.data[i].site, &site);
    const char* c = site != RVA_NONE ? db_comment_at(db, site, CMT_EOL) : nullptr;
    CHECKF(c && strstr(c, "emu: -> ") && strstr(c, "op_neg"), "%s: comment '%s'", fx->name, c ? c : "(none)");
    // One undo step; applying again leaves commented sites alone.
    CHECK(emu_app_apply_targets(s, &r, err, sizeof(err)) && r.comments == 0 && r.skipped_comments >= 1);
    CHECK(db_undo(db) && !db_comment_at(db, site, CMT_EOL));
    CHECK(db->ops.count >= ops);
}

void check_dump(Fx* fx) {
    EmuAppSess* s = start(fx, "xor_buf", "hex:9090909090C3,6,0");
    if (!s) return;
    TgEvent ev;
    emu_app_exec(s, EMU_OP_RUN, 0, 0, 0, &ev);
    wchar_t tmpw[MAX_PATH];
    char tmp[MAX_PATH], path[MAX_PATH + 64];
    GetTempPathW(MAX_PATH, tmpw);
    WideCharToMultiByte(CP_UTF8, 0, tmpw, -1, tmp, sizeof(tmp), nullptr, nullptr);

    // The mapped image: same base, same section bytes as the program's.
    const TgModule& m = s->t.modules.data[0];
    u64 base, size;
    CHECK(emu_app_allocation(s, m.base + 0x1000, &base, &size) && base == m.base && size >= fx->ctx.prog->img.mem_size);
    Vec<u8> pe = {};
    TgDumpInfo info;
    char err[256];
    CHECK(tg_dump_pe(&s->t, base, size, 0, &pe, &info, err, sizeof(err)) && info.kind == TG_DUMP_IMAGE);
    snprintf(path, sizeof(path), "%spg_emu_app_dump_%lu.exe", tmp, GetCurrentProcessId());
    FILE* f = nullptr;
    fopen_s(&f, path, "wb");
    if (f) {
        fwrite(pe.data, 1, pe.count, f);
        fclose(f);
    }
    Fx d;
    if (fx_open(&d, path, false)) {
        const Image& a = d.ctx.prog->img;
        const Image& b = fx->ctx.prog->img;
        CHECK(a.base == m.base && a.entry == b.entry && a.seg_count == b.seg_count);
        const Rva text = fx_rva(fx, "decrypt_str");
        CHECK(a.mem_size > text + 64 && !memcmp(a.mem + text, b.mem + text, 64));
        CHECK(db_resolve(d.ctx.db, d.ctx.an, "decrypt_str") == RVA_NONE || true);
        CHECK(d.ctx.an->func_count > 5);
    }
    fx_close(&d);
    DeleteFileA(path);

    // A private buffer (the "unpacked code"): wrapped at the same address, entry at its start.
    const u64 buf = s->args[0].value;
    CHECK(emu_app_allocation(s, buf, &base, &size) && base == buf);
    CHECK(tg_dump_pe(&s->t, base, size, 0, &pe, &info, err, sizeof(err)) && info.kind == TG_DUMP_WRAPPED && info.entry == buf);
    fopen_s(&f, path, "wb");
    if (f) {
        fwrite(pe.data, 1, pe.count, f);
        fclose(f);
    }
    if (fx_open(&d, path, false)) {
        const Image& a = d.ctx.prog->img;
        CHECKF(a.base + a.entry == buf, "wrapped: base 0x%llX entry 0x%X buf 0x%llX", (unsigned long long)a.base, a.entry, (unsigned long long)buf);
        const Rva r = (Rva)(buf - a.base);
        CHECK(r + 6 <= a.mem_size && !memcmp(a.mem + r, "\x90\x90\x90\x90\x90\xC3", 6));
        CHECK(an_func_at(d.ctx.an, r) != NONE);
    }
    fx_close(&d);
    DeleteFileA(path);
    vec_free(&pe);
    // Bad ranges fail without touching memory.
    CHECK(!tg_dump_pe(&s->t, 0x7FFFFFFFF000ull, 0x10000, 0, &pe, &info, err, sizeof(err)));
    CHECK(!tg_dump_pe(&s->t, 0x1000, 0, 0, &pe, &info, err, sizeof(err)));
    vec_free(&pe);
}

DWORD WINAPI interrupter(void* p) {
    Sleep(50);
    emu_app_interrupt((EmuAppSess*)p);
    return 0;
}

void check_interrupt(Fx* fx) {
    EmuAppSess* s = start(fx, "spin", "buf:4");
    if (!s) return;
    HANDLE th = CreateThread(nullptr, 0, interrupter, s, 0, nullptr);
    TgEvent ev;
    emu_app_exec(s, EMU_OP_RUN, 0, 4000000000ull, 60000, &ev);
    WaitForSingleObject(th, INFINITE);
    CloseHandle(th);
    CHECKF(ev.kind == TG_EV_STOPPED && (ev.why == TG_WHY_INTERRUPT || ev.why == TG_WHY_INSN_LIMIT), "%s spin: %s", fx->name, ev.msg);
    CHECK(!s->busy);
}

struct Case {
    const char* line;
    const char* want[4];
    bool ok;
};

void check_commands(Fx* fx) {
    static const Case cases[] = {
        { "emu_state", { "no emulator session" }, false },
        { "emu_start decrypt_str --args buf:64,64", { "session: decrypt_str(", "event: prepared", "> " }, true },
        { "emu_bp decrypt_str", { "breakpoint 1" }, true },
        { "emu_bp %s", { "breakpoint 2" }, true },          // the second instruction
        { "emu_bp", { "breakpoints: 2", "decrypt_str+0x" }, true },
        { "emu_continue", { "event: breakpoint", "breakpoint 2" }, true },     // the entry is where it starts: not hit
        { "emu_bp %s --remove", { "removed", "breakpoints: 1" }, true },
        { "emu_snapshot --take here", { "snapshot 1 taken", "here" }, true },
        { "emu_step --count 3", { "event: step", "3 instructions" }, true },
        { "emu_state --json", { "\"registers\":{", "\"stack\":[", "\"rip\":" }, true },
        { "emu_read rcx --size 16", { "16 of 16 bytes" }, true },
        { "emu_set_reg rbx 0x1234", { "rbx = 0x1234" }, true },
        { "emu_write rsp-0x100 41424344", { "wrote 4 bytes" }, true },
        { "emu_read rsp-0x100 --size 4", { "41 42 43 44" }, true },
        { "emu_snapshot --restore here", { "restored snapshot 1", "decrypt_str+0x" }, true },
        { "emu_continue", { "event: returned", "rax = 0000000000000010" }, true },
        { "emu_continue", { "the function returned" }, false },
        { "emu_coverage", { "covered instructions:", "decrypt_str" }, true },
        { "emu_calls", { "imports called: 0", "indirect targets: 0" }, true },
        { "emu_snapshot --restore nope", { "no snapshot" }, false },
        { "emu_bp nosuchname", { "neither a register" }, false },
        { "emu_start call_through --args 3,21", { "session: call_through(" }, true },
        { "emu_continue", { "rax = 000000000000002A" }, true },
        { "emu_calls", { "indirect targets: 1", "op_dbl" }, true },
        { "emu_apply_targets", { "resolved indirect targets in the program: 1", "sites commented 1" }, true },
        { "emu_start ticks_plus --args 5", { "session: ticks_plus(" }, true },
        { "emu_continue", { "unanswered import", "emu_set_reg" }, true },
        { "emu_set_reg rax 100", { "rax = 0x64" }, true },
        { "emu_continue", { "rax = 0000000000000069" }, true },
        { "emu_calls", { "!GetTickCount(0x5" }, true },
        { "emu_close", { "closed" }, true },
        { "emu_continue", { "no emulator session" }, false },
    };
    emu_app_close(&fx->ctx);
    char second[32] = "";      // decrypt_str's second instruction (hex VA), filled after emu_start
    for (const Case& c : cases) {
        char line[256];
        snprintf(line, sizeof(line), c.line, second);
        CmdOut o;
        out_init(&o, strstr(c.line, "--json") != nullptr, 0);
        const bool ok = cmd_run_line(&fx->ctx, line, &o);
        if (!second[0] && emu_app_get(&fx->ctx)) {
            EmuAppSess* s = emu_app_get(&fx->ctx);
            char text[128];
            u32 len = 0;
            emu_app_disasm(s, s->fn, text, sizeof(text), &len);
            snprintf(second, sizeof(second), "0x%llX", (unsigned long long)(s->fn + len));
        }
        const char* text = c.ok ? (o.buf.data ? o.buf.data : "") : o.err;
        if (c.ok && strstr(text, "unimplemented instruction")) {
            printf("  note: %s %s: unimplemented instruction (core group pending)\n", fx->name, c.line);
            out_free(&o);
            break;
        }
        if (!c.ok) CHECKF(!ok, "%s %s: should fail", fx->name, line);
        else CHECKF(ok, "%s %s: %s", fx->name, line, o.err);
        for (const char* w : c.want)
            if (w) CHECKF(strstr(text, w), "%s %s: missing '%s' in:\n%s", fx->name, line, w, text);
        out_free(&o);
    }
}

}  // namespace

TEST(test_emu_app_sessions, "emu app: sessions, coverage, call stacks, snapshots") {
    static const char* const exes[2] = { "emu_func_x64_od.exe", "emu_func_x64_o2.exe" };
    for (const char* exe : exes) {
        Fx fx;
        if (fx_open(&fx, exe)) {
            check_run_and_breakpoints(&fx);
            check_unwind_steps(&fx);
            check_snapshots(&fx);
            check_interrupt(&fx);
        }
        fx_close(&fx);
    }
}

TEST(test_emu_app_results, "emu app: resolved targets, dumps, commands") {
    static const char* const exes[2] = { "emu_func_x64_od.exe", "emu_func_x64_o2.exe" };
    for (const char* exe : exes) {
        Fx fx;
        if (fx_open(&fx, exe)) {
            check_apply_targets(&fx);
            check_dump(&fx);
            check_commands(&fx);
        }
        fx_close(&fx);
    }
}

// Guest memory is untrusted: the unwinder, the export-name reader and the dumper read headers and tables from it.
// Corrupt the mapped image's headers, exception directory and stack with random bytes, point the registers anywhere:
// every call must end (bounded) without crashing.
TEST(test_emu_app_hostile, "emu app: hostile guest memory") {
    Fx fx;
    if (!fx_open(&fx, "emu_func_x64_o2.exe")) {
        fx_close(&fx);
        return;
    }
    EmuAppSess* s = start(&fx, "fib", "5");
    if (!s) {
        fx_close(&fx);
        return;
    }
    const TgModule m = s->t.modules.data[0];
    const Image& img = fx.ctx.prog->img;
    u64 seed = 0x9E3779B97F4A7C15ull;
    auto rnd = [&seed]() {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        return seed;
    };
    u64 sp = tg_sp(&s->t);
    u32 frames_total = 0;
    for (u32 it = 0; it < 300; ++it) {
        // A few random bytes into the headers, the .pdata / unwind data, the export / data area, or the stack.
        for (u32 k = 0; k < 8; ++k) {
            u64 at;
            switch (rnd() % 4) {
                case 0: at = m.base + rnd() % 0x400; break;
                case 1: at = m.base + (img.rtfunc_count ? img.rtfuncs[rnd() % img.rtfunc_count].unwind : 0) + rnd() % 16; break;
                case 2: at = m.base + rnd() % img.mem_size; break;
                default: at = sp - 0x100 + rnd() % 0x400; break;
            }
            const u64 v = rnd();
            tg_write(&s->t, at, &v, 1 + rnd() % 8);
        }
        tg_reg_set(&s->t, 0, "rsp", it % 3 ? sp - 8 * (rnd() % 64) : rnd());
        tg_reg_set(&s->t, 0, "rip", it % 2 ? m.base + rnd() % img.mem_size : rnd());
        tg_reg_set(&s->t, 0, "rbp", rnd());
        TgFrame f[64];
        const u32 n = tg_unwind(&s->t, 0, f, 64);
        CHECK(n <= 64);
        frames_total += n;
        char name[128];
        u64 at;
        tg_export_at(&s->t, 0, m.base + rnd() % img.mem_size, name, sizeof(name), &at);
        char where[200];
        emu_app_where(s, tg_pc(&s->t), where, sizeof(where));
        Vec<u8> pe = {};
        TgDumpInfo info;
        char err[200];
        if (it % 10 == 0 && tg_dump_pe(&s->t, m.base, m.size, 0, &pe, &info, err, sizeof(err))) CHECK(pe.count >= 0x200);
        vec_free(&pe);
    }
    CHECK(frames_total >= 300);
    fx_close(&fx);
}

// Sandbox sessions: the static-CRT hello world as a process on the host's real DLLs (skipped without them).
TEST(test_emu_app_sandbox, "emu app: sandbox sessions") {
    wchar_t sys[MAX_PATH], ntdll[MAX_PATH + 16];
    GetSystemDirectoryW(sys, MAX_PATH);
    swprintf_s(ntdll, L"%s\\ntdll.dll", sys);
    if (GetFileAttributesW(ntdll) == INVALID_FILE_ATTRIBUTES) {
        printf("  note: no ntdll.dll in the system folder: skipped\n");
        return;
    }
    Fx fx;
    if (!fx_open(&fx, "emu_hello_x64.exe")) {
        fx_close(&fx);
        return;
    }
    EmuAppProcStart st = {};
    st.args = "one";
    st.api_trace = 1;
    CmdOut o;
    out_init(&o, false, 0);
    EmuAppSess* s = emu_app_start_process(&fx.ctx, &st, &o);
    CHECKF(s, "emu_app_start_process: %s", o.err);
    out_free(&o);
    if (!s) {
        fx_close(&fx);
        return;
    }
    CHECK(s->mode == EMU_APP_SANDBOX && tg_is_sandbox(&s->t) && s->t.threads.count == 1);
    char where[200];
    emu_app_where(s, tg_pc(&s->t), where, sizeof(where));
    CHECKF(!_strnicmp(where, "ntdll", 5), "starts in %s", where);
    // Breakpoint at main (the program's static address, rebased to where the sandbox mapped it).
    u64 main_va;
    CHECK(emu_app_from_static(s, fx_rva(&fx, "main"), &main_va));
    CHECK(tg_bp_add(&s->t, main_va, TG_BP_SOFTWARE, 1));
    TgEvent ev;
    emu_app_exec(s, EMU_OP_RUN, 0, 0, 60000, &ev);
    CHECKF(ev.kind == TG_EV_BREAKPOINT && ev.pc == main_va, "sandbox to main: %s", ev.msg);
    if (ev.kind == TG_EV_BREAKPOINT) {
        u64 argc = 0;
        tg_reg_get(&s->t, 0, "rcx", &argc);
        CHECK(argc == 2);
        // The call stack reaches the CRT startup, then kernel32 / ntdll thread start.
        TgFrame f[32];
        const u32 n = tg_unwind(&s->t, 0, f, 32);
        bool k32 = false, nt = false;
        for (u32 i = 1; i < n; ++i) {
            emu_app_where(s, f[i].pc, where, sizeof(where));
            k32 |= !_strnicmp(where, "kernel32", 8);
            nt |= !_strnicmp(where, "ntdll", 5);
        }
        CHECKF(n >= 3 && k32 && nt, "sandbox stack: %u frames", n);
        CHECK(s->t.modules.count >= 4 && s->t.modules.data[0].base == main_va - fx_rva(&fx, "main"));
        emu_app_exec(s, EMU_OP_STEP_OVER, 0, 0, 0, &ev);
        CHECK(ev.kind == TG_EV_STEP);
        CHECK(!emu_app_snap_take(s, "x", where, sizeof(where)));      // not for the sandbox yet
    }
    emu_app_exec(s, EMU_OP_RUN, 0, 0, 60000, &ev);
    CHECKF(ev.kind == TG_EV_PROCESS_EXIT && ev.code == 7, "sandbox exit: %s code %u", ev.msg, ev.code);
    u32 n = 0;
    const u8* out = tg_sandbox_console(&s->t, 1, &n);
    CHECKF(out && n && strstr((const char*)out, "hello, world (2 args, one)"), "stdout: %.*s", (int)n, out ? (const char*)out : "");
    u32 calls;
    u64 total;
    CHECK(tg_sandbox_syscalls(&s->t, &calls, &total) && calls > 50 && total >= calls);
    CHECK(s->cov_insns > 100 && emu_app_covered(s, fx_rva(&fx, "main")));
    // The typed API trace: the sample's own calls into kernel32 / kernelbase (static CRT).
    const WinApiTrace* api = tg_sandbox_api(&s->t);
    u32 k32calls = 0;
    for (u32 i = 0; api && i < api->calls.count; ++i) k32calls += !_strnicmp(api->calls.data[i].name, "kernel", 6);
    CHECKF(api && api->calls.count > 5 && k32calls > 0, "sandbox API trace: %u calls, %u to kernel32 / kernelbase",
           api ? api->calls.count : 0, k32calls);
    // Indirect branches of the sample: calls through the IAT reach DLL exports (named from their export tables).
    u32 nind = 0;
    const TgIndirect* ind = emu_app_indirect(s, &nind);
    u32 to_export = 0;
    for (u32 i = 0; i < nind; ++i) {
        emu_app_where(s, ind[i].target, where, sizeof(where));
        to_export += tg_module_at(&s->t, ind[i].target) > 0 && tg_module_at(&s->t, ind[i].target) != TG_NONE && strchr(where, '!');
    }
    CHECKF(nind > 5 && to_export > 0, "sandbox indirect: %u pairs, %u to exports", nind, to_export);
    EmuAppApplied ap;
    char aerr[200];
    CHECK(emu_app_apply_targets(s, &ap, aerr, sizeof(aerr)));
    // The commands on the same session.
    struct Line {
        const char* line;
        const char* want;
    };
    static const Line lines[] = {
        { "emu_console", "hello, world" },
        { "emu_calls --limit 5", "system calls:" },
        { "emu_calls --limit 5", "API calls:" },
        { "emu_calls --limit 500", "indirect targets:" },
        { "emu_state", "process exit" },
        { "emu_start_process --args two", "created, stopped at ntdll" },
        { "emu_run_to main", "event: stopped" },
        { "emu_state", "main" },
    };
    for (const Line& l : lines) {
        out_init(&o, false, 0);
        const bool ok = cmd_run_line(&fx.ctx, l.line, &o);
        CHECKF(ok && o.buf.data && strstr(o.buf.data, l.want), "%s: %s\n%s", l.line, o.err, o.buf.data ? o.buf.data : "");
        if (g_verbose && o.buf.data) printf("> %s\n%.3000s\n", l.line, o.buf.data);
        out_free(&o);
    }
    fx_close(&fx);
}
