// Emulator sandbox bring-up end to end (docs/notes/emu-bringup.md): the dummy programs run from
// ntdll!LdrInitializeThunk through the real loader, kernel32 / kernelbase (and the static CRT's init) to their exit, on
// the host's real DLLs (only read). Checks the exit code, the exact standard output, the files the program left in the
// virtual file system and the instruction count (a bound catches loops and lost work), and that two runs are identical.
// Skipped with a note when the host DLL folder has no ntdll.dll.
#include "test.h"
#include "emu_diff.h"
#include "emu_win_expect.h"
#include "core/file.h"
#include "emu/emu.h"
#include "emu/win/boot.h"
#include "emu/win/sys.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

namespace {

struct BuProgram {
    const char* exe;                // fixture file name
    const wchar_t* args;            // command-line arguments after the program name (null = none)
    u32 exit_code;
    const char* out;                // exact standard output
    u32 out_len;
    const wchar_t* file;            // a VFS file the program touches (null = none)
    u8 change;                      // its expected WinVfsChange bits
    bool exists;                    // still there at the end
    const char* content;            // its final contents (null = don't check)
    u32 exceptions;                 // exceptions delivered to KiUserExceptionDispatcher
    u64 min_insns, max_insns;       // instruction-count bounds of a complete run
};

#define BU_TEXT(s) s, (u32)(sizeof(s) - 1)

// Instruction counts measured on Windows 11 26100.9974 DLLs (emu_nocrt 5.99 M, emu_hello 7.15 M, emu_sys_files
// 7.30 M); the bounds leave room for other DLL builds.
const BuProgram s_programs[] = {
    { "emu_nocrt_x64.exe", nullptr, 42, BU_TEXT("hello from the sandbox\nfile ok\n"), L"emu_test.txt",
      WIN_VFS_CREATED | WIN_VFS_WRITTEN, true, "abc", 0, 1000000, 30000000 },
    { "emu_hello_x64.exe", L"first second", 7, BU_TEXT("hello, world (3 args, first)\r\nread back: sandbox\r\n"),
      L"emu_hello.txt", WIN_VFS_CREATED | WIN_VFS_WRITTEN, true, "sandbox", 0, 1000000, 40000000 },
    { "emu_sys_files.exe", nullptr, 3, g_emu_win_expect[2].out, g_emu_win_expect[2].out_len, L"emu_sys_files_1.txt",
      WIN_VFS_CREATED | WIN_VFS_DELETED, false, nullptr, 2, 1000000, 40000000 },
    { "emu_threads_x64.exe", nullptr, 5,
      BU_TEXT("wait 0 atomic 4000 locked 4000\r\nthread codes 410 main tls 100\r\nslept ok\r\n"), nullptr, 0, false,
      nullptr, 0, 1000000, 40000000 },
    { "emu_cppeh_x64.exe", nullptr, 9, BU_TEXT("static ctor\r\ncaught deep error\r\nint 42\r\ndestructors 6\r\n"), nullptr,
      0, false, nullptr, 0, 1000000, 40000000 },
    { "emu_hello_md_x64.exe", L"first second", 7, BU_TEXT("hello, world (3 args, first)\r\nread back: sandbox\r\n"),
      L"emu_hello.txt", WIN_VFS_CREATED | WIN_VFS_WRITTEN, true, "sandbox", 0, 1000000, 40000000 },
    // GetVersionExW reports 10.0 where Windows reports 6.2 to a program without a manifest (no SxS compatibility
    // context in the sandbox; docs/notes/emu-bringup.md); one exception per int3 / guard page / single step
    { "emu_behave_x64.exe", nullptr, 11,
      BU_TEXT("generated code 42 (old protection 0x4)\r\nvectored 111 guard value 5\r\nuser User\r\ncomputer DESKTOP-PG01\r\n"
              "registry 0 disposition 1 value 0x1234 type 4\r\nmapping mapped\r\n"
              "page 4096 processors 1 memory ok debugger 0/0\r\nwindows C:\\Windows version 10.0\r\n"),
      nullptr, 0, false, nullptr, 3, 1000000, 40000000 },
    // the thread pool: worker factory threads, wait completion packets on events and timers
    { "emu_tpool_x64.exe", nullptr, 13, BU_TEXT("work 3\r\ntimer 1\r\nwait 1\r\n"), nullptr, 0, false, nullptr, 0, 1000000,
      40000000 },
};

struct BuResult {
    bool ran;
    u8 why;
    u64 insns;
    double ms;
    u32 out_hash;
};

u32 fnv(const u8* p, u32 n) {
    u32 h = 2166136261u;
    for (u32 i = 0; i < n; ++i) h = (h ^ p[i]) * 16777619u;
    return h;
}

double now_ms() {
    LARGE_INTEGER f, c;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&c);
    return (double)c.QuadPart * 1000.0 / (double)f.QuadPart;
}

BuResult run_program(const BuProgram& x) {
    BuResult res = {};
    char path[512];
    wchar_t wpath[512], wname[64], cmd[256];
    fixture_path(x.exe, path, sizeof(path));
    wide_from_utf8(wpath, ARRAY_COUNT(wpath), path);
    wide_from_utf8(wname, ARRAY_COUNT(wname), x.exe);
    MappedFile mf = {};
    if (!file_map(&mf, wpath)) {
        CHECKF(false, "fixture %s missing", path);
        return res;
    }
    WinProcessOpts o = {};
    if (x.args) {
        swprintf(cmd, ARRAY_COUNT(cmd), L"\"C:\\Users\\User\\Desktop\\%ls\" %ls", wname, x.args);
        o.command_line = cmd;
    }
    o.image_host = wpath;
    Emu e;
    WinProcess p = {};
    char err[300];
    CHECK(emu_init(&e, nullptr));
    const double t0 = now_ms();
    const bool ok = win_process_create(&p, &e, mf.data, mf.size, wname, &o, err, sizeof(err));
    CHECKF(ok, "%s: %s", x.exe, err);
    if (ok) {
        WinRunOpts ro = {};
        ro.max_insns = x.max_insns;
        ro.time_ms = 60000;
        res.why = win_process_run(&p, &ro);
        res.ms = now_ms() - t0;
        res.insns = e.icount;
        res.ran = true;
        CHECKF(p.exited && p.exit_code == x.exit_code, "%s: %s (%s), exit 0x%X", x.exe, emu_stop_name(res.why),
               p.boot->stop_msg, p.exit_code);
        CHECKF(res.insns >= x.min_insns && res.insns <= x.max_insns, "%s: %llu instructions", x.exe,
               (unsigned long long)res.insns);
        CHECKF(p.boot->exceptions == x.exceptions, "%s: %llu exceptions", x.exe, (unsigned long long)p.boot->exceptions);
        u32 n = 0;
        const u8* out = p.sys ? win_console_output(p.sys->con, WIN_CON_STDOUT, &n) : nullptr;
        CHECKF(n == x.out_len && out && !memcmp(out, x.out, n), "%s: stdout %u bytes: %.*s", x.exe, n, (int)n,
               out ? (const char*)out : "");
        res.out_hash = out ? fnv(out, n) : 0;
        u32 err_n = 0;
        if (p.sys) win_console_output(p.sys->con, WIN_CON_STDERR, &err_n);
        CHECKF(err_n == 0, "%s: %u bytes on stderr", x.exe, err_n);
        bool seen = false;
        for (u32 i = 0; p.vfs && i < win_vfs_changed_count(p.vfs); ++i) {
            WinVfsReport r;
            if (!win_vfs_report_at(p.vfs, i, &r)) continue;
            const size_t pl = wcslen(r.path), fl = x.file ? wcslen(x.file) : 0;
            if (!x.file || pl < fl || _wcsicmp(r.path + pl - fl, x.file)) {
                CHECKF(false, "%s: unexpected VFS change %ls (0x%X)", x.exe, r.path, r.change);
                continue;
            }
            seen = true;
            CHECKF((r.change & x.change) == x.change && r.exists == x.exists, "%s: %ls change 0x%X exists %d", x.exe,
                   r.path, r.change, r.exists);
            if (x.content) {
                const u32 cl = (u32)strlen(x.content);
                CHECKF(r.size == cl && r.head_len >= (cl < 32 ? cl : 32) && !memcmp(r.head, x.content, cl < 32 ? cl : 32),
                       "%s: %ls size %llu", x.exe, r.path, (unsigned long long)r.size);
            }
        }
        CHECKF(seen || !x.file, "%s: %ls not in the VFS report", x.exe, x.file);
    }
    win_process_free(&p);
    emu_free(&e);
    file_unmap(&mf);
    return res;
}

// CPU regression snippets for instructions the real DLLs reached (raw bytes: the assembler may not know them): run
// from 0x10000 to the first exception, which must be `vector` at `at` (offset into the code).
constexpr u64 BU_CODE = 0x10000, BU_STACK = 0x30000;

bool bu_snippet(Emu* e, const u8* code, u32 len, u8 vector, u32 at) {
    if (!emu_init(e, nullptr)) return false;
    CHECK(emu_mem_map(&e->mem, BU_CODE, 0x1000, EMU_PROT_RX) == EMU_MEM_OK);
    CHECK(emu_mem_poke(&e->mem, BU_CODE, code, len) == len);
    CHECK(emu_mem_map(&e->mem, BU_STACK, 0x10000, EMU_PROT_RW) == EMU_MEM_OK);
    e->cpu.rip = BU_CODE;
    e->cpu.gpr[EMU_RSP] = BU_STACK + 0x10000 - 0x100;
    const u8 why = emu_run(e, nullptr);
    const bool ok = why == EMU_STOP_EXCEPTION && e->stop.exc.vector == vector && e->stop.exc.rip == BU_CODE + at;
    CHECKF(ok, "stopped: %s (%s)", emu_stop_name(why), e->stop.msg);
    return ok;
}

bool host_dlls_present() {
    wchar_t dir[MAX_PATH], path[MAX_PATH + 16];
    if (!GetSystemDirectoryW(dir, MAX_PATH)) return false;
    swprintf(path, ARRAY_COUNT(path), L"%ls\\ntdll.dll", dir);
    return GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES;
}

} // namespace

TEST(test_emu_bringup_programs, "emu: bring-up runs the dummy programs to exit") {
    if (!host_dlls_present()) {
        printf("  skipped: no ntdll.dll in the host DLL folder\n");
        return;
    }
    for (const BuProgram& x : s_programs) {
        const BuResult r = run_program(x);
        if (r.ran && g_verbose)
            printf("  %-18s %8.2f M instructions  %7.1f ms  %6.1f M instructions/s\n", x.exe, (double)r.insns / 1e6, r.ms,
                   r.ms > 0 ? (double)r.insns / (r.ms * 1000.0) : 0.0);
    }
}

// Real console tools of the host's System32 (each skipped when missing): cmd (MUI messages, rdssp), findstr (user32
// init through CSR over ALPC, SERVERINFO's ANSI / OEM tables, stdin), sort, reg (registry hive), tar (bcrypt's KsecDD
// seed). Checks only behaviour that is stable across Windows 10 / 11 builds.
namespace {

struct BuTool {
    const wchar_t* exe;
    const wchar_t* args;
    const char* stdin_text;
    u32 exit_code;
    const char* out_prefix;     // stdout starts with this (after leading CR / LF)
    const char* out_contains;   // and contains this (null = no check)
    const char* note;           // a system call note that starts with this (null = no check)
};

const BuTool s_tools[] = {
    { L"cmd.exe", L"/c echo hi", nullptr, 0, "hi\r\n", nullptr },
    { L"findstr.exe", L"/n b", "abc\r\nxyz\r\nbcd\r\n", 0, "1:abc\r\n3:bcd\r\n", nullptr },
    { L"sort.exe", nullptr, "pear\r\napple\r\nfig\r\n", 0, "apple\r\nfig\r\npear\r\n", nullptr },
    { L"reg.exe", L"query HKLM\\Software\\Microsoft\\Windows\\CurrentVersion /v ProgramFilesDir", nullptr, 0,
      "HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows\\CurrentVersion", "C:\\Program Files" },
    { L"tar.exe", L"--version", nullptr, 0, "bsdtar ", nullptr },
    // GUI path: the usage message box is stubbed (default button), its text lands in the notes
    { L"regsvr32.exe", L"/?", nullptr, 1, "", nullptr, "MessageBox \"RegSvr32\": " },
};

void run_tool(const BuTool& t, const wchar_t* sysdir, EmuCodeHookFn hook = nullptr, void* hook_user = nullptr) {
    wchar_t host[MAX_PATH + 32], cmd[512];
    swprintf(host, ARRAY_COUNT(host), L"%ls\\%ls", sysdir, t.exe);
    MappedFile mf = {};
    if (!file_map(&mf, host)) {
        if (g_verbose) printf("  %ls: skipped (not in the host System32)\n", t.exe);
        return;
    }
    WinProcessOpts o = {};
    o.image_host = host;
    if (t.args) {
        swprintf(cmd, ARRAY_COUNT(cmd), L"\"C:\\Users\\User\\Desktop\\%ls\" %ls", t.exe, t.args);
        o.command_line = cmd;
    }
    if (t.stdin_text) {
        o.stdin_data = t.stdin_text;
        o.stdin_size = (u32)strlen(t.stdin_text);
    }
    Emu e;
    WinProcess p = {};
    char err[300];
    CHECK(emu_init(&e, nullptr));
    const double t0 = now_ms();
    if (win_process_create(&p, &e, mf.data, mf.size, t.exe, &o, err, sizeof(err))) {
        if (hook) emu_hook_code(&e, 0x10000, 0x800000000000ull, hook, hook_user);
        WinRunOpts ro = {};
        ro.max_insns = 200000000;
        ro.time_ms = 60000;
        const u8 why = win_process_run(&p, &ro);
        CHECKF(p.exited && p.exit_code == t.exit_code, "%ls: %s (%s), exit 0x%X", t.exe, emu_stop_name(why),
               p.boot->stop_msg, p.exit_code);
        u32 n = 0;
        const u8* out = win_console_output(p.sys->con, WIN_CON_STDOUT, &n);
        u32 skip = 0;
        while (skip < n && (out[skip] == '\r' || out[skip] == '\n')) ++skip;
        const u32 pl = (u32)strlen(t.out_prefix);
        CHECKF(!pl || (out && n - skip >= pl && !memcmp(out + skip, t.out_prefix, pl)), "%ls: stdout %u bytes: %.*s", t.exe, n,
               (int)(n < 300 ? n : 300), out ? (const char*)out : "");
        if (t.out_contains) {
            bool found = false;
            const u32 cl = (u32)strlen(t.out_contains);
            for (u32 i = 0; i + cl <= n && !found; ++i) found = !memcmp(out + i, t.out_contains, cl);
            CHECKF(found, "%ls: '%s' not in stdout", t.exe, t.out_contains);
        }
        if (t.note) {
            bool found = false;
            for (u32 i = 0; !found && win_sys_note_at(&p, i); ++i) found = !strncmp(win_sys_note_at(&p, i), t.note, strlen(t.note));
            CHECKF(found, "%ls: no note '%s'", t.exe, t.note);
        }
        if (g_verbose)
            printf("  %-12ls %8.2f M instructions  %7.1f ms\n", t.exe, (double)e.icount / 1e6, now_ms() - t0);
    } else {
        CHECKF(false, "%ls: %s", t.exe, err);
    }
    win_process_free(&p);
    emu_free(&e);
    file_unmap(&mf);
}

}  // namespace

TEST(test_emu_bringup_tools, "emu: bring-up runs System32 console tools") {
    wchar_t sysdir[MAX_PATH];
    if (!host_dlls_present() || !GetSystemDirectoryW(sysdir, MAX_PATH)) {
        printf("  skipped: no ntdll.dll in the host DLL folder\n");
        return;
    }
    for (const BuTool& t : s_tools) run_tool(t, sysdir);
}

// Console mode (std handles are ConDrv objects, kernelbase connects through "\Connect" with FILE_CREATE): the no-CRT
// program's WriteFile output and the static CRT's printf reach the capture as in pipe mode.
TEST(test_emu_bringup_console, "emu: bring-up in console mode") {
    if (!host_dlls_present()) return;
    for (u32 k = 0; k < 2; ++k) {
        const BuProgram& x = s_programs[k];
        char path[512];
        wchar_t wpath[512], wname[64];
        fixture_path(x.exe, path, sizeof(path));
        wide_from_utf8(wpath, ARRAY_COUNT(wpath), path);
        wide_from_utf8(wname, ARRAY_COUNT(wname), x.exe);
        MappedFile mf = {};
        if (!file_map(&mf, wpath)) continue;
        WinProcessOpts o = {};
        o.console_mode = true;
        Emu e;
        WinProcess p = {};
        char err[300];
        CHECK(emu_init(&e, nullptr));
        if (win_process_create(&p, &e, mf.data, mf.size, wname, &o, err, sizeof(err))) {
            WinRunOpts ro = {};
            ro.max_insns = x.max_insns;
            ro.time_ms = 60000;
            const u8 why = win_process_run(&p, &ro);
            CHECKF(p.exited && p.exit_code == x.exit_code, "%s: %s (%s)", x.exe, emu_stop_name(why), p.boot->stop_msg);
            u32 n = 0;
            const u8* out = win_console_output(p.sys->con, WIN_CON_STDOUT, &n);
            // emu_hello runs without arguments here: its first line differs from the table's
            const char* want = k == 0 ? x.out : "hello, world (1 args, -)\r\nread back: sandbox\r\n";
            const u32 wl = (u32)strlen(want);
            CHECKF(n == wl && out && !memcmp(out, want, n), "%s: stdout %u bytes: %.*s", x.exe, n, (int)n,
                   out ? (const char*)out : "");
        } else {
            CHECKF(false, "%s: %s", x.exe, err);
        }
        win_process_free(&p);
        emu_free(&e);
        file_unmap(&mf);
    }
}

// Hostile samples: the no-CRT program with random byte flips (headers, sections, imports) goes through process creation
// and a run. Every outcome is fine except a host crash / hang or an ERROR stop; deterministic seed. PG_EMU_FUZZ=N in the
// environment runs N samples.
TEST(test_emu_bringup_fuzz, "emu: bring-up of mutated samples") {
    if (!host_dlls_present()) return;
    char path[512];
    wchar_t wpath[512];
    fixture_path("emu_nocrt_x64.exe", path, sizeof(path));
    wide_from_utf8(wpath, ARRAY_COUNT(wpath), path);
    MappedFile mf = {};
    if (!file_map(&mf, wpath)) return;
    u8* buf = (u8*)malloc(mf.size);
    u64 rng = 0x5EED5EED12345678ull;
    auto next = [&]() {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        return rng;
    };
    u32 created = 0, exited = 0;
    const char* env = getenv("PG_EMU_FUZZ");        // rounds (default 24)
    const u32 rounds = env ? (u32)strtoul(env, nullptr, 10) : 24;
    for (u32 round = 0; buf && round < rounds; ++round) {
        memcpy(buf, mf.data, mf.size);
        const u32 flips = 1 + (u32)(next() % 8);
        for (u32 i = 0; i < flips; ++i) {
            // half of the flips in the headers (first 0x400 bytes), the rest anywhere
            const u64 at = (next() & 1) ? next() % (mf.size < 0x400 ? mf.size : 0x400) : next() % mf.size;
            buf[at] = (next() & 3) ? (u8)next() : (u8)(buf[at] ^ (1u << (next() % 8)));
        }
        Emu e;
        WinProcess p = {};
        char err[300];
        CHECK(emu_init(&e, nullptr));
        if (win_process_create(&p, &e, buf, mf.size, L"fuzz.exe", nullptr, err, sizeof(err))) {
            ++created;
            WinRunOpts ro = {};
            ro.max_insns = 20000000;
            ro.time_ms = 10000;
            const u8 why = win_process_run(&p, &ro);
            CHECKF(why != EMU_STOP_ERROR, "round %u: %s", round, p.boot->stop_msg);
            exited += p.exited;
        }
        win_process_free(&p);
        emu_free(&e);
    }
    if (g_verbose || env) printf("  %u mutated samples: %u created, %u exited\n", rounds, created, exited);
    free(buf);
    file_unmap(&mf);
}

// Instructions the bring-up of real programs needed (docs/notes/emu-bringup.md, blocker log).
TEST(test_emu_bringup_cpu, "emu: bring-up CPU regressions") {
    Emu e;
    // rdsspq rax with CET off: a NOP that leaves rax unchanged (ucrtbase longjmp / cmd.exe); incsspq is #UD.
    static const u8 rdssp[] = { 0x48, 0xC7, 0xC0, 0x05, 0, 0, 0, 0xF3, 0x48, 0x0F, 0x1E, 0xC8, 0xCC };
    if (bu_snippet(&e, rdssp, sizeof(rdssp), 3, 12)) CHECK(e.cpu.gpr[EMU_RAX] == 5);
    emu_free(&e);
    static const u8 incssp[] = { 0xF3, 0x48, 0x0F, 0xAE, 0xE8, 0xCC };
    bu_snippet(&e, incssp, sizeof(incssp), 6, 0);
    emu_free(&e);
    // Trap flag (emu_behave's single step): pushfq; or qword [rsp], 0x100; popfq; nop; nop; int3 -> #DB after the
    // instruction following popfq, reported at the next one (offset 11)
    static const u8 tf[] = { 0x9C, 0x48, 0x81, 0x0C, 0x24, 0x00, 0x01, 0x00, 0x00, 0x9D, 0x90, 0x90, 0xCC };
    bu_snippet(&e, tf, sizeof(tf), 1, 11);
    emu_free(&e);
}

// Replay differential: every distinct instruction encoding the real DLLs executed while the dummy programs ran (the
// loader, heap, NLS, CRT init, printf ...) goes through the differential harness against the host CPU. The default run
// checks a deterministic sample; PG_EMU_REPLAY=N in the environment checks every encoding with N random states each.
namespace {

struct BuEnc {
    u8 b[15];
    u8 len;
};

struct BuEncSet {
    BuEnc* slots;
    u32 cap, count;
    u64 seen;
};

u32 on_collect(Emu* e, u64 va, void* user) {
    BuEncSet* s = (BuEncSet*)user;
    ++s->seen;
    u8 b[15];
    const u32 got = emu_mem_peek(&e->mem, va, b, 15);
    EmuInsnInfo info;
    if (!got || !emu_insn_info(b, got, va, &info) || !info.len) return EMU_HOOK_CONTINUE;
    u64 h = 1469598103934665603ull;
    for (u32 i = 0; i < info.len; ++i) h = (h ^ b[i]) * 1099511628211ull;
    for (u32 i = (u32)h & (s->cap - 1);; i = (i + 1) & (s->cap - 1)) {
        BuEnc& x = s->slots[i];
        if (!x.len) {
            if (s->count * 2 >= s->cap) return EMU_HOOK_CONTINUE;    // full enough: stop collecting
            memcpy(x.b, b, info.len);
            x.len = info.len;
            ++s->count;
            return EMU_HOOK_CONTINUE;
        }
        if (x.len == info.len && !memcmp(x.b, b, info.len)) return EMU_HOOK_CONTINUE;
    }
}

// Native-unsafe even inside the stub (they change the host thread's segment state): mov / pop to a segment register,
// lss / lfs / lgs, wrfsbase / wrgsbase.
bool native_unsafe(const BuEnc& x) {
    u32 i = 0;
    while (i < x.len && (x.b[i] == 0x66 || x.b[i] == 0x67 || x.b[i] == 0xF2 || x.b[i] == 0xF3 || x.b[i] == 0xF0 ||
                         x.b[i] == 0x2E || x.b[i] == 0x3E || x.b[i] == 0x26 || x.b[i] == 0x36 || x.b[i] == 0x64 ||
                         x.b[i] == 0x65 || (x.b[i] & 0xF0) == 0x40))
        ++i;
    if (i >= x.len) return true;
    if (x.b[i] == 0x8E || x.b[i] == 0x07 || x.b[i] == 0x17 || x.b[i] == 0x1F) return true;
    if (x.b[i] == 0x0F && i + 1 < x.len) {
        const u8 op = x.b[i + 1];
        if (op == 0xA1 || op == 0xA9 || op == 0xB2 || op == 0xB4 || op == 0xB5) return true;
        if (op == 0xAE && i + 2 < x.len && (x.b[i + 2] >> 6) == 3) {
            const u32 reg = (x.b[i + 2] >> 3) & 7;
            if (reg == 2 || reg == 3) return true;      // wrfsbase / wrgsbase (F3 0F AE /2 /3, register form)
        }
    }
    return false;
}

// The harness aims memory operands at its buffer through their registers and syncs only a window of +-512 bytes
// around rsp: absolute addresses (KUSER_SHARED_DATA is mapped natively) and far rsp displacements can't compare.
bool harness_fits(const BuEnc& x) {
    EmuInsnInfo info;
    if (!emu_insn_info(x.b, x.len, 0x10000, &info)) return false;
    for (u32 i = 0; i < info.mem_count; ++i) {
        const EmuMemOpInfo& m = info.mem[i];
        if (m.base == EMU_NOREG && m.index == EMU_NOREG) return false;
        if (m.base == EMU_RSP && (m.disp < -0x100 || m.disp > 0x100 || m.index != EMU_NOREG)) return false;
    }
    return true;
}

void disasm_bytes(const BuEnc& x, char* out, u32 cap) {
    snprintf(out, cap, "?");
    Emu tmp;
    if (!emu_init(&tmp, nullptr)) return;
    emu_mem_map(&tmp.mem, 0x10000, 0x1000, EMU_PROT_RX);
    emu_mem_poke(&tmp.mem, 0x10000, x.b, x.len);
    emu_format_insn(&tmp, 0x10000, out, cap);
    emu_free(&tmp);
}

}  // namespace

TEST(test_emu_bringup_replay, "emu: bring-up instruction replay vs host") {
    if (!host_dlls_present()) return;
    BuEncSet set = {};
    set.cap = 1u << 17;
    set.slots = (BuEnc*)calloc(set.cap, sizeof(BuEnc));
    if (!set.slots) return;
    for (const BuProgram& x : s_programs) {
        char path[512];
        wchar_t wpath[512], wname[64];
        fixture_path(x.exe, path, sizeof(path));
        wide_from_utf8(wpath, ARRAY_COUNT(wpath), path);
        wide_from_utf8(wname, ARRAY_COUNT(wname), x.exe);
        MappedFile mf = {};
        if (!file_map(&mf, wpath)) continue;
        Emu e;
        WinProcess p = {};
        char err[300];
        if (emu_init(&e, nullptr) && win_process_create(&p, &e, mf.data, mf.size, wname, nullptr, err, sizeof(err))) {
            emu_hook_code(&e, 0x10000, 0x800000000000ull, on_collect, &set);
            WinRunOpts ro = {};
            ro.max_insns = x.max_insns;
            ro.time_ms = 60000;
            win_process_run(&p, &ro);
        }
        win_process_free(&p);
        emu_free(&e);
        file_unmap(&mf);
    }
    const char* env = getenv("PG_EMU_REPLAY");
    wchar_t sysdir[MAX_PATH];
    if (env && GetSystemDirectoryW(sysdir, MAX_PATH))       // the long mode also replays the System32 tools
        for (const BuTool& t : s_tools) run_tool(t, sysdir, on_collect, &set);
    const u32 iters = env ? (u32)strtoul(env, nullptr, 10) : 2;
    const u32 stride = env ? 1 : 16;            // default: every 16th slot (a deterministic sample)
    u32 tested = 0, skipped = 0, failing = 0;
    for (u32 i = 0; i < set.cap; i += stride) {
        const BuEnc& x = set.slots[i];
        if (!x.len) continue;
        if (native_unsafe(x) || !emu_diff_supported(x.b, x.len) || !harness_fits(x)) {
            ++skipped;
            continue;
        }
        char text[128];
        u32 n = (u32)snprintf(text, sizeof(text), "db ");
        for (u32 k = 0; k < x.len; ++k) n += (u32)snprintf(text + n, sizeof(text) - n, "%s0x%02X", k ? ", " : "", x.b[k]);
        const u32 before = g_failures;
        emu_diff_check(text, iters ? iters : 1);
        if (g_failures != before) {
            ++failing;
            char dis[96];
            disasm_bytes(x, dis, sizeof(dis));
            printf("    ^ %s\n", dis);
        }
        ++tested;
    }
    if (g_verbose || env)
        printf("  %llu instructions seen, %u distinct encodings, %u tested, %u skipped (branches, rip-relative, fs / gs "
               "...), %u failing\n", (unsigned long long)set.seen, set.count, tested, skipped, failing);
    free(set.slots);
}

TEST(test_emu_bringup_determinism, "emu: bring-up runs are deterministic") {
    if (!host_dlls_present()) return;
    const BuProgram& x = s_programs[0];
    const BuResult a = run_program(x), b = run_program(x);
    CHECKF(a.ran && b.ran && a.insns == b.insns && a.out_hash == b.out_hash, "%llu vs %llu instructions",
           (unsigned long long)a.insns, (unsigned long long)b.insns);
}
