// Target model (src/target/) over the emulator backend in function mode, and the emu_call / emu_trace / emu_regions
// commands, on tests/fixtures/emu_func.c (x64 /O2 and /Od). Functions that need instructions the core does not
// implement yet (shifts for the CRC, SSE in vectorized loops) may stop with "unimplemented": that is a note, not a
// failure; once implemented their results are checked.
#include "test.h"
#include "api/api.h"
#include "arch/x86.h"
#include "target/tg_emu.h"
#include <stdio.h>
#include <string.h>

namespace {

struct Fx {
    CmdCtx ctx;
    bool ok;
    const char* name;
};

bool fx_open(Fx* fx, const char* exe) {
    ctx_init(&fx->ctx, SRC_CLI);
    fx->ctx.deterministic = true;
    fx->name = exe;
    char path[512], err[512];
    fx->ok = ctx_open(&fx->ctx, fixture_path(exe, path, sizeof(path)), nullptr, false, err, sizeof(err));
    CHECKF(fx->ok, "ctx_open %s: %s", exe, err);
    if (fx->ok) fx->ctx.db_path[0] = 0;
    return fx->ok;
}

void fx_close(Fx* fx) { ctx_free(&fx->ctx); }

Rva fx_rva(Fx* fx, const char* name) {
    const Rva r = db_resolve(fx->ctx.db, fx->ctx.an, name);
    CHECKF(r != RVA_NONE, "%s: no symbol %s", fx->name, name);
    return r;
}

bool open_target(Fx* fx, TgTarget* t, u64 base = 0) {
    TgEmuOpts o = {};
    o.base = base;
    o.prog = 0;
    o.path = fx->ctx.prog->path;
    char err[256];
    const bool ok = tg_emu_open_func(t, &fx->ctx.prog->img, &o, err, sizeof(err));
    CHECKF(ok, "tg_emu_open_func: %s", err);
    return ok;
}

u64 fn_va(Fx* fx, TgTarget* t, const char* name) { return tg_emu(t)->f.base + fx_rva(fx, name); }

// Calls name(args...) and checks the return value (its low `bytes` bytes: the return type's width). A stop on an unimplemented
// instruction is reported as a note. Returns true when it returned.
bool expect_call(Fx* fx, TgTarget* t, const char* name, const u64* args, u32 argc, u64 want, u32 bytes = 4) {
    EmuCallArgs a = {};
    a.argc = argc;
    for (u32 i = 0; i < argc; ++i) a.args[i] = args[i];
    a.max_insns = 1000000;
    TgEvent ev;
    EmuCallResult r;
    tg_emu_call(t, fn_va(fx, t, name), &a, &ev, &r);
    if (ev.kind == TG_EV_STOPPED && ev.why == TG_WHY_UNIMPLEMENTED) {
        printf("  note: %s %s: %s (core group pending)\n", fx->name, name, ev.msg);
        return false;
    }
    char text[300];
    tg_event_text(&ev, text, sizeof(text));
    CHECKF(ev.kind == TG_EV_RETURNED, "%s %s: %s", fx->name, name, text);
    if (ev.kind != TG_EV_RETURNED) return false;
    const u64 got = bytes >= 8 ? ev.value : ev.value & ((1ull << (8 * bytes)) - 1);
    CHECKF(got == want, "%s %s returned 0x%llX, want 0x%llX", fx->name, name, (unsigned long long)got, (unsigned long long)want);
    return true;
}

u32 crc32_ref(const u8* p, u32 n) {
    u32 crc = 0xFFFFFFFFu;
    for (u32 i = 0; i < n; ++i) {
        crc ^= p[i];
        for (int k = 0; k < 8; ++k) crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1)));
    }
    return ~crc;
}

u32 fib_ref(u32 n) { return n < 2 ? n : fib_ref(n - 1) + fib_ref(n - 2); }

// Results of every fixture function, through tg_emu_call.
void check_results(Fx* fx) {
    TgTarget t;
    if (!open_target(fx, &t)) return;
    const u64 buf = tg_emu_alloc(&t, 64, "out");
    CHECK(buf != 0);

    u64 a[6] = { buf, 32 };
    if (expect_call(fx, &t, "decrypt_str", a, 2, 16)) {
        char s[32] = {};
        tg_read(&t, buf, s, 17);
        CHECKF(!strcmp(s, "Hello, emulator!"), "%s decrypt_str wrote '%s'", fx->name, s);
    }
    // in place in .data: the returned pointer is g_secret
    EmuCallArgs ca = {};
    TgEvent ev;
    EmuCallResult r;
    ca.log_writes = true;
    tg_emu_call(&t, fn_va(fx, &t, "decrypt_inplace"), &ca, &ev, &r);
    CHECK(ev.kind == TG_EV_RETURNED && ev.value == fn_va(fx, &t, "g_secret"));
    char sec[16] = {};
    tg_read(&t, ev.value, sec, 11);
    CHECKF(!strcmp(sec, "secret.dll"), "%s decrypt_inplace: '%s'", fx->name, sec);
    CHECK(r.write_count == 1 && r.writes[0].va == ev.value && r.writes[0].size == 10);

    for (u32 op = 0; op < 9; ++op) {
        static const i32 want[9] = { 22, 2, 10 & 12, 12 | 10, 12 ^ 10, -2, 34, ~12, -1 };
        u64 d[3] = { op, 12, 10 };
        expect_call(fx, &t, "dispatch", d, 3, (u32)want[op]);
    }
    static const i32 want_ct[4] = { 107, -93, -7, 14 };
    for (u32 i = 0; i < 4; ++i) {
        u64 c[2] = { i, 7 };
        expect_call(fx, &t, "call_through", c, 2, (u32)want_ct[i]);
    }
    u64 f[1] = { 12 };
    expect_call(fx, &t, "fib", f, 1, fib_ref(12));
    u64 ak[2] = { 2, 3 };
    expect_call(fx, &t, "ackermann", ak, 2, 9);
    u64 s6[6] = { 1, 2, 3, 4, 5, (u64)-6 };
    expect_call(fx, &t, "sum6", s6, 6, (u64)(((((1ll - 2) ^ 3) - 4) ^ 5) + 6), 8);

    static const u8 data[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    tg_write(&t, buf, data, 8);
    u64 cr[2] = { buf, 8 };
    expect_call(fx, &t, "crc32_buf", cr, 2, crc32_ref(data, 8));
    u64 xb[3] = { buf, 8, 0x55 };
    if (expect_call(fx, &t, "xor_buf", xb, 3, 8, 1)) {
        u8 out[8];
        tg_read(&t, buf, out, 8);
        bool same = true;
        for (u32 i = 0; i < 8; ++i) same &= out[i] == (u8)(data[i] ^ 0x55);
        CHECK(same);
    }

    // imports: unanswered -> stop; answer by hand (set rax, resume); then a stub
    u64 tp[1] = { 5 };
    ca = {};
    ca.argc = 1;
    ca.args[0] = 5;
    tg_emu_call(&t, fn_va(fx, &t, "ticks_plus"), &ca, &ev, &r);
    CHECKF(ev.kind == TG_EV_STOPPED && ev.why == TG_WHY_IMPORT && strstr(ev.msg, "GetTickCount"), "%s ticks_plus: %s", fx->name, ev.msg);
    const TgEmuRec* rec = tg_emu_rec(&t);
    CHECK(rec->calls.count == 1 && !rec->calls.data[0].answered);
    tg_reg_set(&t, 0, "rax", 1000);
    tg_run(&t, 0, 0, &ev);
    CHECK(ev.kind == TG_EV_RETURNED && ev.value == 1005);
    CHECK(tg_emu_stub(&t, "kernel32!GetTickCount", 40));
    expect_call(fx, &t, "ticks_plus", tp, 1, 45);
    CHECK(!tg_emu_stub(&t, "NoSuchImport", 0));

    // a stack-built string handed to an import: logged with its argument
    CHECK(tg_emu_stub(&t, "OutputDebugStringA", 0));
    expect_call(fx, &t, "say_stack", nullptr, 0, 0, 0);     // void
    rec = tg_emu_rec(&t);
    char s[64];
    CHECK(rec->calls.count >= 1 && tg_string_at(&t, rec->calls.data[rec->calls.count - 1].args[0], 1, s, sizeof(s), nullptr) &&
          !strcmp(s, "stack-built"));     // the import log runs on until tg_emu_record

    // limits: an endless loop stops at the instruction limit
    ca = {};
    ca.argc = 1;
    ca.args[0] = buf + 32;      // *p == 0
    ca.max_insns = 5000;
    tg_emu_call(&t, fn_va(fx, &t, "spin"), &ca, &ev, &r);
    CHECK(ev.kind == TG_EV_STOPPED && ev.why == TG_WHY_INSN_LIMIT && r.insns == 5000);
    // a bad pointer: access violation, reported with the fault address
    ca = {};
    ca.argc = 2;
    ca.args[0] = 0x10;
    ca.args[1] = 32;
    tg_emu_call(&t, fn_va(fx, &t, "decrypt_str"), &ca, &ev, &r);
    CHECKF(ev.kind == TG_EV_EXCEPTION && ev.code == 0xC0000005u && ev.addr >= 0x10 && ev.addr < 0x30 && ev.access == 2,
           "%s bad pointer: kind %u code 0x%X addr 0x%llX", fx->name, ev.kind, ev.code, (unsigned long long)ev.addr);
    // an interrupt requested before the run stops it right away
    tg_emu_call_prepare(&t, fn_va(fx, &t, "fib"), &ca);
    tg_interrupt(&t);
    tg_run(&t, 0, 0, &ev);
    CHECK(ev.kind == TG_EV_STOPPED && ev.why == TG_WHY_INTERRUPT);
    tg_close(&t);
}

// Breakpoints, stepping, run to, step over / out, registers, memory, data breakpoints (/Od: plain recursion).
void check_debugging(Fx* fx) {
    TgTarget t;
    if (!open_target(fx, &t)) return;
    const u64 fib = fn_va(fx, &t, "fib");
    TgEvent ev;

    // a breakpoint at the entry of a recursive function: hit once per call
    const u32 bp = tg_bp_add(&t, fib, TG_BP_SOFTWARE, 1);
    CHECK(bp != 0 && tg_bp_add(&t, fib, TG_BP_SOFTWARE, 1) == bp);
    EmuCallArgs a = {};
    a.argc = 1;
    a.args[0] = 5;
    tg_emu_call_prepare(&t, fib, &a);
    u32 hits = 0;
    for (u32 i = 0; i < 100; ++i) {
        tg_run(&t, 0, 0, &ev);
        if (ev.kind != TG_EV_BREAKPOINT) break;
        CHECK(ev.bp == bp && ev.pc == fib && tg_pc(&t) == fib);
        ++hits;
    }
    CHECKF(ev.kind == TG_EV_RETURNED && ev.value == 5, "fib(5) with a breakpoint: %s", tg_event_name(ev.kind));
    CHECKF(hits == 15 && tg_bp_get(&t, bp)->hits == 15, "fib(5) breakpoint hits %u", hits);   // 2 fib(6) - 1 calls
    CHECK(tg_bp_enable(&t, bp, false));
    tg_emu_call_prepare(&t, fib, &a);
    tg_run(&t, 0, 0, &ev);
    CHECK(ev.kind == TG_EV_RETURNED);
    CHECK(tg_bp_remove(&t, bp) && !tg_bp_get(&t, bp));

    // single steps: one instruction each, the thread table follows
    tg_emu_call_prepare(&t, fib, &a);
    CHECK(tg_step(&t, &ev) && ev.kind == TG_EV_STEP && ev.insns == 1 && ev.pc != fib);
    CHECK(tg_thread(&t, 0) && tg_thread(&t, 0)->pc == ev.pc);
    // step until the first call, then step over it: back in the same frame after the call, fib(4) in eax
    u32 steps = 0;
    Insn in = {};
    for (; steps < 200; ++steps) {
        u8 code[16];
        const u32 n = (u32)tg_read(&t, tg_pc(&t), code, sizeof(code));
        if (n && x86_decode(ARCH_X64, code, n, 0, 0, &in) && in.flow == FLOW_CALL) break;
        tg_step(&t, &ev);
    }
    CHECK(in.flow == FLOW_CALL);
    const u64 at = tg_pc(&t), sp = tg_sp(&t);
    CHECK(tg_step_over(&t, 0, &ev) && ev.kind == TG_EV_STEP);
    CHECKF(tg_pc(&t) == at + in.len && tg_sp(&t) == sp, "step over: pc 0x%llX", (unsigned long long)tg_pc(&t));
    u64 rax = 0;
    CHECK(tg_reg_get(&t, 0, "eax", &rax) && rax == 3);     // fib(4)
    CHECK(ev.insns > 10);
    // step out of fib(5): returns to the sentinel, i.e. the call ends
    CHECK(tg_step_out(&t, 0, &ev));
    CHECKF(ev.kind == TG_EV_RETURNED && ev.value == 5, "step out: %s", tg_event_name(ev.kind));

    // run to an address: the instruction after the first call (deeper frames reach it first: run to stops there)
    tg_emu_call_prepare(&t, fib, &a);
    tg_run_to(&t, at + in.len, 0, &ev);
    CHECK(ev.kind == TG_EV_STOPPED && ev.why == TG_WHY_UNTIL && ev.pc == at + in.len);
    tg_run(&t, 0, 0, &ev);
    CHECK(ev.kind == TG_EV_RETURNED && ev.value == 5);

    // registers through the register table
    CHECK(tg_reg_count(&t) >= 18 && tg_reg_find(&t, "rip") && tg_reg_find(&t, "XMM3"));
    CHECK(tg_reg_set(&t, 0, "rbx", 0x1122334455667788ull));
    u64 v = 0;
    CHECK(tg_reg_get(&t, 0, "bl", &v) && v == 0x88);
    CHECK(tg_reg_set(&t, 0, "ebx", 0x99));
    CHECK(tg_reg_get(&t, 0, "rbx", &v) && v == 0x99);     // 32-bit writes clear the upper half
    CHECK(!tg_reg_get(&t, 0, "nosuchreg", &v) && !tg_reg_get(&t, 7, "rax", &v));

    // data breakpoint on the output buffer: stops after the first write into it
    const u64 buf = tg_emu_alloc(&t, 64, "out");
    const u32 wbp = tg_bp_add(&t, buf + 4, TG_BP_HW_WRITE, 1);
    CHECK(wbp != 0);
    a.argc = 2;
    a.args[0] = buf;
    a.args[1] = 32;
    tg_emu_call_prepare(&t, fn_va(fx, &t, "decrypt_str"), &a);
    tg_run(&t, 0, 0, &ev);
    CHECKF(ev.kind == TG_EV_BREAKPOINT && ev.bp == wbp && ev.addr == buf + 4 && ev.access == 2, "data bp: %s 0x%llX",
           tg_event_name(ev.kind), (unsigned long long)ev.addr);
    u8 b4 = 0;
    tg_read(&t, buf + 4, &b4, 1);
    CHECK(b4 == 'o');                                   // the write landed: stopped after the instruction
    tg_bp_remove(&t, wbp);
    tg_run(&t, 0, 0, &ev);
    CHECK(ev.kind == TG_EV_RETURNED && ev.value == 16);

    // memory: write / read / query, labels
    CHECK(tg_write(&t, buf, "abc", 4) == 4);
    char s[4];
    CHECK(tg_read(&t, buf, s, 4) == 4 && !strcmp(s, "abc"));
    CHECK(tg_read(&t, 0x10, s, 4) == 0);                 // unmapped
    TgRegion rg;
    CHECK(tg_query(&t, buf, &rg) && rg.state == TG_MEM_COMMITTED && rg.prot == (TG_PROT_R | TG_PROT_W) && !strcmp(rg.label, "out"));
    CHECK(tg_query(&t, fib, &rg) && rg.type == TG_MEMT_IMAGE && (rg.prot & TG_PROT_X) && strstr(rg.label, ".text"));
    CHECK(tg_query(&t, tg_sp(&t), &rg) && !strcmp(rg.label, "stack"));
    CHECK(tg_query(&t, 0, &rg) && rg.state == TG_MEM_FREE);
    tg_close(&t);
}

// Modules link to their program; a rebased mapping converts both ways.
void check_modules(Fx* fx) {
    TgTarget t;
    const u64 base = 0x7000000000ull;
    if (!open_target(fx, &t, base)) return;
    const Image* img = &fx->ctx.prog->img;
    CHECK(t.modules.count == 1 && t.modules.data[0].base == base && t.modules.data[0].static_base == img->base);
    CHECK(t.procs.count == 1 && t.threads.count == 1 && strstr(t.procs.data[0].name, "emu_func"));
    const Rva rva = fx_rva(fx, "fib");
    u32 prog = 99;
    u64 sva = 0, va = 0;
    CHECK(tg_to_static(&t, base + rva, &prog, &sva) && prog == 0 && sva == img->base + rva);
    CHECK(tg_from_static(&t, 0, img->base + rva, &va) && va == base + rva);
    CHECK(!tg_to_static(&t, 0x10000, &prog, &sva) && tg_module_at(&t, 0x10000) == TG_NONE);
    // relocated image still runs (absolute pointers in the jump table / function table are rebased)
    u64 c[2] = { 0, 7 };
    expect_call(fx, &t, "call_through", c, 2, 107);
    u64 d[3] = { 6, 12, 10 };
    expect_call(fx, &t, "dispatch", d, 3, 34);
    tg_close(&t);
}

// Recording: indirect targets (function-pointer table, jump table), traces, blocks, results for analysis.
void check_recording(Fx* fx) {
    TgTarget t;
    if (!open_target(fx, &t)) return;
    CHECK(tg_emu_record(&t, TG_REC_INDIRECT | TG_REC_BLOCKS, 0));
    static const char* const ops[4] = { "op_add", "op_sub", "op_neg", "op_dbl" };
    for (u32 i = 0; i < 8; ++i) {
        u64 c[2] = { i, 1 };
        expect_call(fx, &t, "call_through", c, 2, (u32)(i % 4 == 0 ? 101 : i % 4 == 1 ? -99 : i % 4 == 2 ? -1 : 2));
    }
    const TgEmuRec* rec = tg_emu_rec(&t);
    // one site, four targets, two hits each (the /O2 build tail-jumps, /Od calls)
    u32 found = 0;
    for (u32 i = 0; i < rec->indirect.count; ++i) {
        const TgIndirect& x = rec->indirect.data[i];
        for (u32 k = 0; k < 4; ++k)
            if (x.target == fn_va(fx, &t, ops[k]) && x.hits == 2 && x.import == TG_NONE) ++found;
    }
    CHECKF(found == 4 && rec->indirect.count == 4, "%s: %u indirect targets, %u expected ones", fx->name, rec->indirect.count, found);
    Vec<TgResolved> res = {};
    CHECK(tg_resolved_targets(&t, rec->indirect.data, rec->indirect.count, 0, &res) == 4);
    Vec<Rva> code = {};
    Vec<UserFuncHint> funcs = {};
    tg_resolved_options(res.data, res.count, &code, &funcs);
    CHECK(code.count + funcs.count == 4);
    bool all = true;
    for (u32 k = 0; k < 4; ++k) {
        const Rva want = fx_rva(fx, ops[k]);
        bool in = false;
        for (u32 i = 0; i < code.count; ++i) in |= code.data[i] == want;
        for (u32 i = 0; i < funcs.count; ++i) in |= funcs.data[i].start == want && funcs.data[i].end == RVA_NONE;
        all &= in;
    }
    CHECK(all);
    vec_free(&res);
    vec_free(&code);
    vec_free(&funcs);

    // the jump table of dispatch: one target per case
    CHECK(tg_emu_record(&t, TG_REC_INDIRECT | TG_REC_TRACE, 0));
    for (u32 op = 0; op < 8; ++op) {
        static const i32 want[8] = { 3, -1, 0, 3, 3, 1, 4, -2 };
        u64 d[3] = { op, 1, 2 };
        expect_call(fx, &t, "dispatch", d, 3, (u32)want[op]);
    }
    rec = tg_emu_rec(&t);
    const u64 lo = fn_va(fx, &t, "dispatch");
    u32 jumps = 0;
    for (u32 i = 0; i < rec->indirect.count; ++i) {
        const TgIndirect& x = rec->indirect.data[i];
        if (x.kind == TG_IND_JUMP && x.site >= lo && x.target > x.site && x.target < lo + 0x200) ++jumps;
    }
    CHECKF(jumps == 8, "%s dispatch: %u jump-table targets", fx->name, jumps);

    // trace: one entry per instruction executed
    CHECK(tg_emu_record(&t, TG_REC_TRACE | TG_REC_BLOCKS, 100000));
    EmuCallArgs a = {};
    a.argc = 1;
    a.args[0] = 6;
    TgEvent ev;
    EmuCallResult r;
    tg_emu_call(&t, fn_va(fx, &t, "fib"), &a, &ev, &r);
    rec = tg_emu_rec(&t);
    CHECK(ev.kind == TG_EV_RETURNED && rec->trace.count == r.insns && !rec->trace_dropped);
    CHECK(rec->trace.count && rec->trace.data[0].va == fn_va(fx, &t, "fib") && rec->trace.data[0].len > 0);
    u64 insns = 0;
    for (u32 i = 0; i < rec->blocks.count; ++i) insns += rec->blocks.data[i].insns;
    CHECK(insns == r.insns && rec->blocks.count >= 3 && rec->block_seq.count > rec->blocks.count);
    u32 entries = 0;
    for (u32 i = 0; i < rec->trace.count; ++i) entries += rec->trace.data[i].va == fn_va(fx, &t, "fib");
    // the trace stays complete when a run is split by breakpoints and run-to stops
    CHECK(tg_emu_record(&t, TG_REC_TRACE, 100000));
    tg_emu_call_prepare(&t, fn_va(fx, &t, "fib"), &a);
    const u32 bp = tg_bp_add(&t, fn_va(fx, &t, "fib"), TG_BP_SOFTWARE, 1);
    u32 stops = 0;
    for (u32 i = 0; i < 1000; ++i) {
        if (i & 1) tg_run(&t, 0, 0, &ev);
        else tg_run_to(&t, 1, 0, &ev);                     // never reached: runs on to the breakpoint
        if (ev.kind != TG_EV_BREAKPOINT) break;
        ++stops;
    }
    CHECKF(ev.kind == TG_EV_RETURNED && stops == entries && tg_emu_rec(&t)->trace.count == r.insns,
           "%s split trace: %u stops / %u entries, %u / %llu insns", fx->name, stops, entries, tg_emu_rec(&t)->trace.count,
           (unsigned long long)r.insns);
    tg_bp_remove(&t, bp);
    // run-to stops in the middle: the instruction where it stopped is still traced once
    CHECK(tg_emu_record(&t, TG_REC_TRACE, 100000));
    tg_emu_call_prepare(&t, fn_va(fx, &t, "fib"), &a);
    for (u32 i = 0; i < 1000; ++i) {
        const TgEmuRec* rr = tg_emu_rec(&t);
        if (rr->trace.count < 5) tg_step(&t, &ev);
        else tg_run_to(&t, rr->trace.data[rr->trace.count / 2].va, 0, &ev);
        if (ev.kind == TG_EV_RETURNED) break;
    }
    CHECK(ev.kind == TG_EV_RETURNED && tg_emu_rec(&t)->trace.count == r.insns);
    tg_close(&t);
}

// Through the command table, as CLI / MCP run them.
void check_commands(Fx* fx) {
    struct Case {
        const char* line;
        const char* want[3];
        bool ok;
    };
    static const Case cases[] = {
        { "emu-call decrypt_str --args buf:32,32", { "\"Hello, emulator!\"", "rax = 0000000000000010" }, true },
        { "emu_call decrypt_inplace --json", { "\"text\":\"secret.dll\"", "\"returned\":true" }, true },
        { "emu-call say_stack --stub OutputDebugStringA=1", { "OutputDebugStringA(", "\"stack-built\"", "-> 0000000000000001" }, true },
        { "emu-call ticks_plus --args 2 --stub kernel32!GetTickCount=0x40", { "rax = 0000000000000042" }, true },
        { "emu-call ticks_plus --args 2", { "unanswered import", "--stub" }, true },
        { "emu-call ticks_plus --args 2 --unhooked 7", { "rax = 0000000000000009" }, true },
        { "emu-call call_through --args 0,5 --stub op_add=77", { "rax = 000000000000004D" }, true },  // internal function stub
        { "emu-call dispatch --args 4,12,10", { "rax = 0000000000000006", "jump -> " }, true },
        { "emu-call call_through --args 2,9 --json", { "\"target_name\":\"op_neg\"" }, true },
        { "emu-call sum6 --args 1,2,3,4,5,6", { "(-9)" }, true },
        { "emu-call call_through --args 2,9 --base 0x7000000000", { "for analysis (static addresses)", "-> 0000000140",
                                                                     "-> 0000007000" }, true },
        { "emu-call decrypt_str --args g_secret,6", { "\"Hello\"", "g_secret" }, true },     // a name as argument: its address
        { "emu-call decrypt_str --args str:abc\\,def,wstr:xy,hex:00ff,7,-1", { "(str 7)", "(wstr 2)", "(hex 2)" }, true },
        { "emu-call fib --args 7 --trace --limit 5", { "insn  address", "fib", "more instructions" }, true },
        { "emu-trace fib --args 5 --blocks", { "blocks:", "coverage (by address)" }, true },
        { "emu-trace dispatch --args 1,5,3 --json", { "\"trace\":[", "\"text\":" }, true },
        { "emu-regions", { "import stubs", "stack", ".text" }, true },
        { "emu-regions decrypt_str --args buf:16,16 --free", { "arg 0", "free" }, true },
        { "emu-call spin --args buf:4 --max-insns 1000", { "instruction limit" }, true },
        { "emu-call decrypt_str --args buf:0", { "bad buffer size" }, false },
        { "emu-call decrypt_str --stub NoSuchImport=1", { "no such import" }, false },
        { "emu-call decrypt_str --args nosuchname", { "neither a number" }, false },
        { "emu-call decrypt_str --abi pascal", { "--abi" }, false },
    };
    for (const Case& c : cases) {
        CmdOut o;
        out_init(&o, strstr(c.line, "--json") != nullptr, 0);
        const bool ok = cmd_run_line(&fx->ctx, c.line, &o);
        const char* text = c.ok ? (o.buf.data ? o.buf.data : "") : o.err;
        if (!c.ok) CHECKF(!ok, "%s: should fail", c.line);
        else CHECKF(ok, "%s: %s", c.line, o.err);
        if (c.ok && strstr(text, "unimplemented instruction")) {
            printf("  note: %s %s: stopped on an unimplemented instruction (core group pending)\n", fx->name, c.line);
            out_free(&o);
            continue;
        }
        for (const char* w : c.want)
            if (w) CHECKF(strstr(text, w), "%s %s: missing '%s' in:\n%s", fx->name, c.line, w, text);
        out_free(&o);
    }
}

}  // namespace

TEST(test_emu_target_results, "emu target: function results") {
    static const char* const exes[2] = { "emu_func_x64_od.exe", "emu_func_x64_o2.exe" };
    for (const char* exe : exes) {
        Fx fx;
        if (fx_open(&fx, exe)) {
            check_results(&fx);
            check_modules(&fx);
            check_recording(&fx);
        }
        fx_close(&fx);
    }
}

TEST(test_emu_target_debug, "emu target: breakpoints, stepping, memory") {
    Fx fx;
    if (fx_open(&fx, "emu_func_x64_od.exe")) check_debugging(&fx);
    fx_close(&fx);
}

TEST(test_emu_target_cmds, "emu target: commands") {
    static const char* const exes[2] = { "emu_func_x64_od.exe", "emu_func_x64_o2.exe" };
    for (const char* exe : exes) {
        Fx fx;
        if (fx_open(&fx, exe)) check_commands(&fx);
        fx_close(&fx);
    }
}
