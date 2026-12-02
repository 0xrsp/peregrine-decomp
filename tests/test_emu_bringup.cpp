// Emulator sandbox bring-up end to end (docs/notes/emu-bringup.md): the dummy programs run from
// ntdll!LdrInitializeThunk through the real loader, kernel32 / kernelbase (and the static CRT's init) to their exit, on
// the host's real DLLs (only read). Checks the exit code, the exact standard output, the files the program left in the
// virtual file system and the instruction count (a bound catches loops and lost work), and that two runs are identical.
// Skipped with a note when the host DLL folder has no ntdll.dll.
#include "test.h"
#include "emu_win_expect.h"
#include "core/file.h"
#include "emu/emu.h"
#include "emu/win/boot.h"
#include "emu/win/sys.h"
#include <windows.h>
#include <stdio.h>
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
            const size_t pl = wcslen(r.path), fl = wcslen(x.file);
            if (pl < fl || _wcsicmp(r.path + pl - fl, x.file)) {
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
        CHECKF(seen, "%s: %ls not in the VFS report", x.exe, x.file);
    }
    win_process_free(&p);
    emu_free(&e);
    file_unmap(&mf);
    return res;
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

TEST(test_emu_bringup_determinism, "emu: bring-up runs are deterministic") {
    if (!host_dlls_present()) return;
    const BuProgram& x = s_programs[0];
    const BuResult a = run_program(x), b = run_program(x);
    CHECKF(a.ran && b.ran && a.insns == b.insns && a.out_hash == b.out_hash, "%llu vs %llu instructions",
           (unsigned long long)a.insns, (unsigned long long)b.insns);
}
