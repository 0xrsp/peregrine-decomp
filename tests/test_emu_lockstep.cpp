// Emulator lockstep harness (tests/emu_lockstep.h): the native tracer on its own, on the emulator fixtures. Skipped
// with a note when a fixture is missing.
#include "test.h"
#include "emu_lockstep.h"
#include "emu/emu.h"
#include <windows.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

namespace {

double lk_now_ms() {
    LARGE_INTEGER f, c;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&c);
    return (double)c.QuadPart * 1000.0 / (double)f.QuadPart;
}

bool lk_fixture(const char* name, wchar_t* out, u32 cap) {
    char path[512];
    fixture_path(name, path, sizeof(path));
    if (GetFileAttributesA(path) == INVALID_FILE_ATTRIBUTES) {
        printf("  skipped: fixture %s missing\n", name);
        return false;
    }
    return MultiByteToWideChar(CP_UTF8, 0, path, -1, out, (int)cap) > 0;
}

LkNative* lk_open(const wchar_t* exe) {
    LkNativeOpts o = {};
    o.exe = exe;
    char err[256];
    LkNative* n = lk_native_start(&o, err, sizeof(err));
    CHECKF(n, "lk_native_start: %s", err);
    return n;
}

// System DLLs map at the same address in every process of a boot session: the tracer's own exports are the child's.
u64 lk_host_export(const wchar_t* dll, const char* name) {
    const HMODULE m = GetModuleHandleW(dll);
    return m ? (u64)(void*)GetProcAddress(m, name) : 0;
}

// The VA of `sym` from the fixture's map (the image may be relocated: rebased through the entry point).
u64 lk_map_va(LkNative* n, const char* map_name, const char* entry_sym, const char* sym) {
    char mp[512];
    MapFile map = {};
    if (!map_load(&map, fixture_path(map_name, mp, sizeof(mp)))) return 0;
    const Rva e = map_find(&map, entry_sym), s = map_find(&map, sym);
    map_free(&map);
    return e == RVA_NONE || s == RVA_NONE ? 0 : lk_native_entry(n) - e + s;
}

struct LkTrace {
    u32 steps;
    u32 same_rip;           // rip unchanged after a step that isn't a rep string iteration
    u32 syscalls, syscall_next, syscall_landed, syscall_r11_tf;
    u32 pushf, pushf_tf;    // pushf steps / those that left TF in memory
    u32 exc_count, exc_dispatched, exc_ctx_tf;
    u32 exc_codes[8];
    LkEvent last;           // the event that ended the trace (LK_EV_STEP: the step / time limit)
    double ms;
};

void lk_trace_steps(LkNative* n, u32 max_steps, double until_ms, u32 max_exc, u64 stop_rip, u64 kiued, EmuCpu* cpu,
                    LkTrace* t) {
    EmuCpu& c = *cpu;
    bool after_exc = false;
    while (t->steps < max_steps && lk_now_ms() < until_ms) {
        u8 code[4] = {};
        lk_native_read(n, c.rip, code, sizeof(code));
        const u64 before = c.rip;
        const LkEvent e = lk_native_step(n);
        t->last = e;
        if (e.kind == LK_EV_EXCEPTION || e.kind == LK_EV_BREAKPOINT) {
            if (t->exc_count < ARRAY_COUNT(t->exc_codes)) t->exc_codes[t->exc_count] = e.code;
            ++t->exc_count;
            after_exc = true;
            if (!lk_native_get(n, &c)) return;
            if (g_verbose) {
                char sym[128];
                lk_native_symbol(n, e.address, sym, sizeof(sym));
                printf("    step %u: exception 0x%08x at %s, rip %+lld from it\n", t->steps, e.code, sym,
                       (long long)(c.rip - e.address));
            }
            continue;
        }
        if (e.kind != LK_EV_STEP) return;
        ++t->steps;
        if (!lk_native_get(n, &c)) return;
        if (after_exc) {
            after_exc = false;
            u32 fl = 0;
            const bool landed = c.rip == kiued;
            t->exc_dispatched += landed;
            if (landed && lk_native_read(n, c.gpr[EMU_RSP] + offsetof(CONTEXT, EFlags), &fl, 4) == 4 && (fl & 0x100))
                ++t->exc_ctx_tf;
            if (t->exc_count >= max_exc) break;
            continue;
        }
        const bool rep = code[0] == 0xF3 || code[0] == 0xF2 || ((code[0] & 0xF0) == 0x40 && (code[1] == 0xF3 || code[1] == 0xF2));
        t->same_rip += c.rip == before && !rep;
        if (code[0] == 0x0F && code[1] == 0x05) {
            ++t->syscalls;
            t->syscall_next += c.rip == before + 2;
            t->syscall_landed += c.rip != before + 2;
            t->syscall_r11_tf += c.rip == before + 2 && (c.gpr[EMU_R11] & 0x100);
        }
        if (code[0] == 0x9C || (code[1] == 0x9C && (code[0] == 0x66 || (code[0] & 0xF0) == 0x40))) {
            ++t->pushf;
            u16 v = 0;
            t->pushf_tf += lk_native_read(n, c.gpr[EMU_RSP], &v, 2) == 2 && (v & 0x100);
        }
        if (c.rip == stop_rip) break;
    }
}

// Steps until `max_steps` / `max_ms` / exit / error / `max_exc` exceptions seen / rip == stop_rip (not 0). Every
// exception's next step must land
// on KiUserExceptionDispatcher's first instruction with the tracer's TF gone from the CONTEXT it got.
void lk_trace(LkNative* n, u32 max_steps, double max_ms, u32 max_exc, LkTrace* t, u64 stop_rip = 0) {
    memset(t, 0, sizeof(*t));
    const u64 kiued = lk_host_export(L"ntdll.dll", "KiUserExceptionDispatcher");
    EmuCpu c;
    if (!lk_native_get(n, &c)) return;
    const double t0 = lk_now_ms();
    lk_trace_steps(n, max_steps, t0 + max_ms, max_exc, stop_rip, kiued, &c, t);
    t->ms = lk_now_ms() - t0;
}

void lk_trace_print(const char* what, const LkTrace& t) {
    if (!g_verbose) return;
    printf("  %s: %u steps in %.0f ms (%.0f steps/s), %u syscalls (%u trap after them, %u land elsewhere), %u pushf, "
           "%u exceptions (%u dispatched), last event %u\n",
           what, t.steps, t.ms, t.ms > 0 ? t.steps * 1000.0 / t.ms : 0.0, t.syscalls, t.syscall_next,
           t.syscall_landed, t.pushf, t.exc_count, t.exc_dispatched, t.last.kind);
}

void lk_check_trace(const char* what, const LkTrace& t) {
    CHECKF(!t.same_rip, "%s: rip unchanged after %u steps", what, t.same_rip);
    CHECKF(!t.pushf_tf, "%s: %u of %u pushf left TF on the stack", what, t.pushf_tf, t.pushf);
    CHECKF(!t.syscall_r11_tf, "%s: TF in r11 after %u syscalls", what, t.syscall_r11_tf);
    CHECKF(t.exc_dispatched == t.exc_count, "%s: %u of %u exceptions continue in KiUserExceptionDispatcher", what,
           t.exc_dispatched, t.exc_count);
    CHECKF(!t.exc_ctx_tf, "%s: TF in %u exception CONTEXTs", what, t.exc_ctx_tf);
    CHECKF(t.last.kind != LK_EV_ERROR, "%s: error after %u steps", what, t.steps);
}

}  // namespace

TEST(test_emu_lockstep_native, "emu-lockstep: native tracer") {
    wchar_t nocrt[512], behave[512], cppeh[512];
    if (!lk_fixture("emu_nocrt_x64.exe", nocrt, ARRAY_COUNT(nocrt)) ||
        !lk_fixture("emu_behave_x64.exe", behave, ARRAY_COUNT(behave)) ||
        !lk_fixture("emu_cppeh_x64.exe", cppeh, ARRAY_COUNT(cppeh)))
        return;
    char sym[128];
    LkTrace t;

    // 1. the initial breakpoint: rip in ntdll after the int3, TEB, stack; then stepped through the rest of the loader
    // and NtContinue (to RtlUserThreadStart) to the entry point
    LkNative* n = lk_open(nocrt);
    if (!n) return;
    EmuCpu c;
    CHECK(lk_native_get(n, &c));
    lk_native_symbol(n, c.rip, sym, sizeof(sym));
    CHECKF(!strncmp(sym, "ntdll.dll+", 10), "initial rip %s", sym);
    u8 prev = 0;
    CHECK(lk_native_read(n, c.rip - 1, &prev, 1) == 1 && prev == 0xCC);
    LkRegion rg;
    CHECK(lk_native_query(n, c.gpr[EMU_RSP], &rg) && rg.state == MEM_COMMIT && c.gpr[EMU_RSP] - rg.base < rg.size);
    u64 self = 0;
    CHECK(c.gs_base && c.fs_base == 0 && lk_native_read(n, c.gs_base + 0x30, &self, 8) == 8 && self == c.gs_base);
    CHECK(c.mxcsr == 0x1F80 && c.fcw == 0x27F && c.seg[EMU_CS] == 0x33);
    if (g_verbose) printf("  initial breakpoint: rip %s rflags 0x%llx\n", sym, (unsigned long long)c.rflags);
    lk_trace(n, 300000, 8000, ~0u, &t, lk_native_entry(n));
    lk_trace_print("initial breakpoint to the entry point", t);
    lk_check_trace("loader", t);
    CHECKF(t.last.kind == LK_EV_STEP && lk_native_get(n, &c) && c.rip == lk_native_entry(n),
           "loader: entry not reached after %u steps, last event %u (%s)", t.steps, t.last.kind, lk_native_error(n));
    CHECKF(t.syscall_next && t.syscall_landed, "loader: %u syscalls, %u trap after them, %u land elsewhere", t.syscalls,
           t.syscall_next, t.syscall_landed);
    lk_native_close(n);

    // 2. run_to(entry) on a fresh process, a few steps, then from ExitProcess stepped to the exit (exit code 42)
    n = lk_open(nocrt);
    if (!n) return;
    const u64 entry = lk_native_entry(n);
    LkEvent e = lk_native_run_to(n, entry);
    CHECKF(e.kind == LK_EV_BREAKPOINT && e.address == entry, "run_to entry: event %u at 0x%llx", e.kind,
           (unsigned long long)e.address);
    CHECK(lk_native_get(n, &c) && c.rip == entry && (c.gpr[EMU_RSP] & 15) == 8);
    u8 b = 0;
    CHECK(lk_native_read(n, entry, &b, 1) == 1 && b != 0xCC);
    lk_trace(n, 2000, 5000, ~0u, &t);
    lk_check_trace("emu_nocrt entry", t);
    // RtlExitUserProcess calls NtTerminateProcess twice: other threads first, after the DLL detach itself
    const u64 nt_terminate = lk_host_export(L"ntdll.dll", "NtTerminateProcess");
    e = lk_native_run_to(n, nt_terminate);
    CHECKF(e.kind == LK_EV_BREAKPOINT && e.address == nt_terminate, "run_to NtTerminateProcess: event %u", e.kind);
    CHECK(lk_native_step(n).kind == LK_EV_STEP);
    e = lk_native_run_to(n, nt_terminate);
    CHECKF(e.kind == LK_EV_BREAKPOINT && e.address == nt_terminate, "run_to NtTerminateProcess: event %u", e.kind);
    lk_trace(n, 200, 5000, ~0u, &t);
    lk_trace_print("emu_nocrt NtTerminateProcess(-1) to the exit", t);
    lk_check_trace("emu_nocrt exit", t);
    CHECKF(t.last.kind == LK_EV_EXIT && t.last.exit_code == 42, "emu_nocrt: event %u exit code %u", t.last.kind,
           t.last.exit_code);
    lk_native_close(n);

    // 3. exceptions the program handles itself (vectored handler: int3, guard page, its own trap flag through
    // RtlRestoreContext): each step after one lands on KiUserExceptionDispatcher; then free run to exit code 11
    n = lk_open(behave);
    if (!n) return;
    const u64 main_va = lk_map_va(n, "emu_behave_x64.map", "mainCRTStartup", "main");
    e = lk_native_run_to(n, main_va);
    CHECKF(main_va && e.kind == LK_EV_BREAKPOINT && e.address == main_va, "run_to main: event %u", e.kind);
    lk_trace(n, 100000, 8000, 3, &t);
    lk_trace_print("emu_behave main to its third exception", t);
    lk_check_trace("emu_behave", t);
    CHECKF(t.exc_count == 3 && t.exc_codes[0] == EXCEPTION_BREAKPOINT && t.exc_codes[1] == STATUS_GUARD_PAGE_VIOLATION &&
               t.exc_codes[2] == EXCEPTION_SINGLE_STEP,
           "emu_behave: %u exceptions (0x%x 0x%x 0x%x)", t.exc_count, t.exc_codes[0], t.exc_codes[1], t.exc_codes[2]);
    lk_trace(n, 5000, 5000, ~0u, &t);     // through the handler and NtContinue back to main
    lk_check_trace("emu_behave after the handler", t);
    e = lk_native_run_to(n, lk_native_entry(n));      // never reached again: runs to the exit
    CHECKF(e.kind == LK_EV_EXIT && e.exit_code == 11, "emu_behave: event %u exit code %u", e.kind, e.exit_code);
    lk_native_close(n);

    // 4. a C++ throw (RaiseException -> NtRaiseException, reported during the syscall step) through the unwinder
    n = lk_open(cppeh);
    if (!n) return;
    const u64 thrower = lk_map_va(n, "emu_cppeh_x64.map", "mainCRTStartup", "?thrower@@YAXH@Z");
    e = lk_native_run_to(n, thrower);
    CHECKF(thrower && e.kind == LK_EV_BREAKPOINT, "run_to thrower: event %u", e.kind);
    lk_trace(n, 30000, 5000, 1, &t);
    lk_trace_print("emu_cppeh thrower to the throw", t);
    lk_check_trace("emu_cppeh", t);
    CHECKF(t.exc_count == 1 && t.exc_codes[0] == 0xE06D7363, "emu_cppeh: %u exceptions (0x%x)", t.exc_count,
           t.exc_codes[0]);
    lk_trace(n, 20000, 5000, ~0u, &t);    // into the frame handlers and the unwinder
    lk_trace_print("emu_cppeh dispatch", t);
    lk_check_trace("emu_cppeh dispatch", t);
    e = lk_native_run_to(n, lk_native_entry(n));
    CHECKF(e.kind == LK_EV_EXIT && e.exit_code == 9, "emu_cppeh: event %u exit code %u", e.kind, e.exit_code);
    CHECK(lk_native_step(n).kind == LK_EV_EXIT);
    lk_native_close(n);

    // 5. exceptions only a debugger gets: sort.exe closes an invalid handle (0xC0000008 under a debugger); continued as
    // handled, stepped through, it still exits 0 as it does on its own
    wchar_t sort_exe[MAX_PATH + 16];
    const UINT sl = GetSystemDirectoryW(sort_exe, MAX_PATH);
    wcscpy_s(sort_exe + sl, ARRAY_COUNT(sort_exe) - sl, L"\\sort.exe");
    if (sl && GetFileAttributesW(sort_exe) != INVALID_FILE_ATTRIBUTES && (n = lk_open(sort_exe)) != nullptr) {
        const u64 raise = lk_host_export(L"ntdll.dll", "KiRaiseUserExceptionDispatcher");
        u32 invalid_handle = 0, raises = 0;
        for (e = lk_native_run_to(n, raise); e.kind == LK_EV_BREAKPOINT && raises < 100; e = lk_native_run_to(n, raise)) {
            ++raises;
            // the raise (its debug event ~1 100 steps in, build 26300) and back to the caller
            for (u32 s = 0; s < 3000; ++s) {
                e = lk_native_step(n);
                if (e.kind == LK_EV_EXCEPTION) invalid_handle += e.code == 0xC0000008;
                if (g_verbose && e.kind == LK_EV_EXCEPTION)
                    printf("  sort.exe: exception 0x%x %u steps after a raise\n", e.code, s);
                if (e.kind != LK_EV_STEP && e.kind != LK_EV_EXCEPTION) break;
            }
            if (e.kind == LK_EV_EXIT || e.kind == LK_EV_ERROR) break;
        }
        CHECKF(e.kind == LK_EV_EXIT && e.exit_code == 0, "sort.exe: event %u exit code 0x%x after %u raises",
               e.kind, e.exit_code, raises);
        CHECKF(invalid_handle, "sort.exe: no STATUS_INVALID_HANDLE seen in %u raises", raises);
        lk_native_close(n);
    }

    // 6. failures: a missing program; the temporary directories are gone (emu_nocrt left a file in its own)
    LkNativeOpts o = {};
    o.exe = L"Z:\\no\\such\\program.exe";
    char err[256];
    CHECK(!lk_native_start(&o, err, sizeof(err)) && err[0]);
    lk_native_close(nullptr);
    wchar_t pat[MAX_PATH + 64], tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(pat, ARRAY_COUNT(pat), L"%lsperegrine-lk-%lu-*", tmp, GetCurrentProcessId());
    WIN32_FIND_DATAW fd;
    HANDLE f = FindFirstFileW(pat, &fd);
    CHECKF(f == INVALID_HANDLE_VALUE, "temporary directory left: %ls", fd.cFileName);
    if (f != INVALID_HANDLE_VALUE) FindClose(f);
}

// ---- the comparer on the emulator fixtures ----
//
// Each run is bounded (~50 000 steps/s on the dev host: whole programs where they are short, else a step budget
// from a point that reaches the interesting code). 0 mismatches required. The unimplemented counts are the AVX code
// ntdll runs because KUSER_SHARED_DATA reports AVX (the cpuid rewrite can't hide it); the bounds are ~1.5x measured.

namespace {

struct LkCase {
    const char* exe;
    const char* args;
    u8 start;               // LkStart
    const char* map;        // LK_FROM_ENTRY_REL: the map and the symbol to start at
    const char* sym;
    u64 steps;              // 0: to the exit
    u32 max_unimplemented;
    bool free_run;
    i32 exit_code;          // expected when the run must reach the exit (-1: not checked)
};

void lk_case(const LkCase& c) {
    wchar_t probe[512];
    if (!lk_fixture(c.exe, probe, ARRAY_COUNT(probe))) return;
    LkOpts o = {};
    o.exe = c.exe;
    o.args = c.args;
    o.start = c.start;
    o.max_steps = c.steps;
    o.max_reports = 4;
    o.free_run = c.free_run;
    if (c.start == LK_FROM_ENTRY_REL) {
        char mp[512];
        MapFile map = {};
        CHECKF(map_load(&map, fixture_path(c.map, mp, sizeof(mp))), "%s: no map", c.exe);
        const Rva e = map_find(&map, "mainCRTStartup"), s = map_find(&map, c.sym);
        map_free(&map);
        CHECKF(e != RVA_NONE && s != RVA_NONE, "%s: %s not in the map", c.exe, c.sym);
        if (e == RVA_NONE || s == RVA_NONE) return;
        o.start_va = (u64)((i64)s - (i64)e);
    }
    LkReport* r = lk_run(&o);
    CHECK(r);
    if (!r) return;
    printf("  %s%s from %s: %llu steps (%.0f/s), matched %llu, mismatched %llu, unimplemented %llu, synced %llu, "
           "exceptions %llu%s\n",
           c.exe, c.free_run ? " (free run)" : "", c.sym ? c.sym : c.start == LK_FROM_ENTRY ? "entry" : "initbp",
           (unsigned long long)r->steps, r->ms > 0 ? r->steps * 1000.0 / r->ms : 0.0, (unsigned long long)r->matched,
           (unsigned long long)r->mismatched, (unsigned long long)r->unimplemented, (unsigned long long)r->synced,
           (unsigned long long)r->exceptions, r->exited ? ", exited" : "");
    CHECKF(!r->error, "%s: %s", c.exe, r->error_msg);
    CHECKF(!r->mismatched, "%s: %llu mismatches", c.exe, (unsigned long long)r->mismatched);
    if (r->mismatched || g_verbose) lk_report_print(r, 8);
    CHECKF(r->unimplemented <= c.max_unimplemented, "%s: %llu unimplemented (bound %u)", c.exe,
           (unsigned long long)r->unimplemented, c.max_unimplemented);
    CHECKF(r->compared > (c.steps ? c.steps / 2 : 10000), "%s: only %llu steps compared", c.exe,
           (unsigned long long)r->compared);
    if (c.exit_code >= 0)
        CHECKF(r->exited && r->exit_code == (u32)c.exit_code, "%s: exited %d code %u", c.exe, r->exited, r->exit_code);
    lk_report_free(r);
}

}  // namespace

TEST(test_emu_lockstep_nocrt, "emu-lockstep: emu_nocrt whole program, also free run") {
    lk_case({ "emu_nocrt_x64.exe", nullptr, LK_FROM_INITBP, nullptr, nullptr, 0, 400, false, 42 });
    lk_case({ "emu_nocrt_x64.exe", nullptr, LK_FROM_INITBP, nullptr, nullptr, 0, 400, true, 42 });
}

TEST(test_emu_lockstep_hello_init, "emu-lockstep: emu_hello loader + CRT start") {
    lk_case({ "emu_hello_x64.exe", "first second", LK_FROM_INITBP, nullptr, nullptr, 250000, 3200, false, -1 });
}

TEST(test_emu_lockstep_hello_main, "emu-lockstep: emu_hello main") {
    lk_case({ "emu_hello_x64.exe", "first second", LK_FROM_ENTRY_REL, "emu_hello_x64.map", "main", 250000, 3200,
              false, -1 });
}

TEST(test_emu_lockstep_hello_md, "emu-lockstep: emu_hello_md (/MD) from the entry") {
    lk_case({ "emu_hello_md_x64.exe", "first second", LK_FROM_ENTRY, nullptr, nullptr, 250000, 3200, false, -1 });
}

TEST(test_emu_lockstep_cppeh, "emu-lockstep: emu_cppeh throw and unwind") {
    lk_case({ "emu_cppeh_x64.exe", nullptr, LK_FROM_ENTRY_REL, "emu_cppeh_x64.map", "?thrower@@YAXH@Z", 250000, 3200,
              false, -1 });
}

TEST(test_emu_lockstep_behave, "emu-lockstep: emu_behave exceptions (int3, guard page, trap flag)") {
    lk_case({ "emu_behave_x64.exe", nullptr, LK_FROM_ENTRY_REL, "emu_behave_x64.map", "main", 250000, 3200, false,
              -1 });
}

TEST(test_emu_lockstep_threads, "emu-lockstep: emu_threads main thread") {
    lk_case({ "emu_threads_x64.exe", nullptr, LK_FROM_ENTRY_REL, "emu_threads_x64.map", "main", 250000, 3200, false,
              -1 });
}

TEST(test_emu_lockstep_sys, "emu-lockstep: emu_sys_hello / emu_sys_files main") {
    lk_case({ "emu_sys_hello.exe", nullptr, LK_FROM_ENTRY_REL, "emu_sys_hello.map", "main", 120000, 1500, false, -1 });
    lk_case({ "emu_sys_files.exe", nullptr, LK_FROM_ENTRY_REL, "emu_sys_files.map", "main", 120000, 1500, false, -1 });
}

// The harness must not pass silently: differences planted into the emulator's results are reported, field by field.
namespace {

struct LkPlant {
    u64 reg_step, mem_step, flag_step;      // ~0: not planted yet
};

void lk_plant(Emu* e, u64 step, const u8* code, void* user) {
    LkPlant* p = (LkPlant*)user;
    if (step < 2000) return;
    if (p->reg_step == ~0ull) {
        p->reg_step = step;
        e->cpu.gpr[EMU_R13] ^= 1ull << 40;
    } else if (p->mem_step == ~0ull && code[0] >= 0x50 && code[0] <= 0x57) {     // push r64: the stored slot
        u8 b = 0;
        emu_mem_peek(&e->mem, e->cpu.gpr[EMU_RSP], &b, 1);
        b ^= 0x5A;
        emu_mem_poke(&e->mem, e->cpu.gpr[EMU_RSP], &b, 1);
        p->mem_step = step;
    } else if (p->mem_step != ~0ull && p->flag_step == ~0ull && step > p->mem_step + 100) {
        p->flag_step = step;
        e->cpu.rflags ^= EMU_DF;
    }
}

}  // namespace

TEST(test_emu_lockstep_planted, "emu-lockstep: planted differences are reported") {
    wchar_t probe[512];
    if (!lk_fixture("emu_nocrt_x64.exe", probe, ARRAY_COUNT(probe))) return;
    for (u32 mode = 0; mode < 2; ++mode) {
        LkPlant p = { ~0ull, ~0ull, ~0ull };
        LkOpts o = {};
        o.exe = "emu_nocrt_x64.exe";
        o.max_steps = 6000;
        o.max_reports = 8;
        o.free_run = mode == 1;
        o.tamper = lk_plant;
        o.tamper_user = &p;
        LkReport* r = lk_run(&o);
        CHECK(r && !r->error);
        if (!r) continue;
        CHECKF(r->mismatched == 3 && r->report_count == 3, "mode %u: %llu mismatches", mode,
               (unsigned long long)r->mismatched);
        if (r->report_count == 3) {
            CHECK(r->reports[0].step == p.reg_step && strstr(r->reports[0].diff, "r13: "));
            CHECK(r->reports[1].step == p.mem_step && strstr(r->reports[1].diff, "mem "));
            CHECK(r->reports[2].step == p.flag_step && strstr(r->reports[2].diff, "rflags: "));
            CHECK(r->reports[0].where[0] && r->reports[0].text[0]);
        }
        CHECK(mode == 0 || r->free_history[0]);      // free run: the instructions before the first divergence
        CHECK(lk_accuracy(r) < 1.0);
        if (g_verbose) lk_report_print(r, 4);
        lk_report_free(r);
    }
}
