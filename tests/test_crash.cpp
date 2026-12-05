// End-to-end tests for the debug crash reporter (core/crash.h): spawns isolated child processes that trigger
// real segfaults, null function-pointer calls, stack overflows, and aborts, then verifies the generated .txt
// report, latest.txt copy, and .dmp minidump.
#include "test.h"
#include "zc/crash.h"
#include "core/pg_runtime.h"
#include "zc/file.h"
#include <windows.h>
#ifdef _DEBUG
#include <crtdbg.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

static HANDLE s_companion_ready;
static HANDLE s_companion_stop;

static DWORD WINAPI companion_thread_fn(void*) {
    crash_thread_init(L"crash-test-companion");
    SetEvent(s_companion_ready);
    WaitForSingleObject(s_companion_stop, 10000);
    return 0;
}

__declspec(noinline) static int trigger_segfault_near_null(volatile int* p) {
    return *(volatile int*)((const u8*)p + 0x28);
}

__declspec(noinline) static void trigger_null_call() {
    typedef void (*VoidFn)();
    volatile VoidFn fn = nullptr;
    fn();
}

static volatile u64 s_so_limit = ~0ull;

__declspec(noinline) static u64 trigger_stack_overflow(u64 depth) {
    volatile u8 pad[2048];
    pad[depth & 2047] = (u8)depth;
    if (depth >= s_so_limit) return pad[0];
    return pad[0] + trigger_stack_overflow(depth + 1);
}

__declspec(noinline) static void trigger_abort() {
    abort();
}

#ifdef _DEBUG
__declspec(noinline) static void trigger_crt_assert() {
    _CrtDbgReportW(_CRT_ASSERT, L"tests/test_crash.cpp", 46, L"crash-selftest",
                   L"intentional debug assert for crash report test");
}
#endif

static bool spawn_self_test(const char* kind, const wchar_t* dir, DWORD* exit_code) {
    wchar_t exe[MAX_PATH] = {};
    if (!GetModuleFileNameW(nullptr, exe, ARRAY_COUNT(exe))) return false;
    wchar_t kindw[64] = {};
    wide_from_utf8(kindw, ARRAY_COUNT(kindw), kind);
    wchar_t cmd[2048];
    _snwprintf_s(cmd, ARRAY_COUNT(cmd), _TRUNCATE, L"\"%ls\" --crash-self-test %ls \"%ls\"", exe, kindw, dir);
    STARTUPINFOW si = {};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi = {};
    if (!CreateProcessW(nullptr, cmd, nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) return false;
    const DWORD wait = WaitForSingleObject(pi.hProcess, 15000);
    if (wait != WAIT_OBJECT_0) {
        TerminateProcess(pi.hProcess, 99);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return false;
    }
    DWORD code = 0;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (exit_code) *exit_code = code;
    return true;
}

static char* read_all_file(const wchar_t* path, u32* out_len) {
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return nullptr;
    LARGE_INTEGER sz = {};
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart <= 0 || (u64)sz.QuadPart > 8 * MiB) {
        CloseHandle(h);
        return nullptr;
    }
    char* buf = (char*)malloc((size_t)sz.QuadPart + 1);
    if (!buf) { CloseHandle(h); return nullptr; }
    DWORD got = 0;
    const BOOL ok = ReadFile(h, buf, (DWORD)sz.QuadPart, &got, nullptr);
    CloseHandle(h);
    if (!ok) { free(buf); return nullptr; }
    buf[got] = 0;
    if (out_len) *out_len = got;
    return buf;
}

static void cleanup_dir(const wchar_t* dir) {
    wchar_t pat[1200];
    _snwprintf_s(pat, ARRAY_COUNT(pat), _TRUNCATE, L"%ls\\*", dir);
    WIN32_FIND_DATAW fd = {};
    HANDLE h = FindFirstFileW(pat, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
            wchar_t child[1200];
            _snwprintf_s(child, ARRAY_COUNT(child), _TRUNCATE, L"%ls\\%ls", dir, fd.cFileName);
            DeleteFileW(child);
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    RemoveDirectoryW(dir);
}

static bool dir_has_ext(const wchar_t* dir, const wchar_t* ext, u64* out_size) {
    wchar_t pat[1200];
    _snwprintf_s(pat, ARRAY_COUNT(pat), _TRUNCATE, L"%ls\\*%ls", dir, ext);
    WIN32_FIND_DATAW fd = {};
    HANDLE h = FindFirstFileW(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return false;
    if (out_size) *out_size = ((u64)fd.nFileSizeHigh << 32) | (u64)fd.nFileSizeLow;
    FindClose(h);
    return true;
}

}  // namespace

int run_crash_self_test(const char* kind, const char* dir8) {
    wchar_t dir[1024] = {};
    wide_from_utf8(dir, ARRAY_COUNT(dir), dir8);
    CrashConfig cfg;
    pg_crash_config(&cfg);
    cfg.dir = dir;
    cfg.app_name = "crash-selftest";
    cfg.show_dialog = false;
    cfg.write_minidump = !strcmp(kind, "segfault");
    crash_init(&cfg);
    crash_thread_init(L"selftest-main");

    crash_context_set_always("test_file", "sample_crash.bin");
    crash_breadcrumb_always("crash-test", "trigger=%s", kind);

    if (!strcmp(kind, "segfault")) {
        s_companion_ready = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        s_companion_stop = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        HANDLE th = CreateThread(nullptr, 0, companion_thread_fn, nullptr, 0, nullptr);
        if (th) {
            WaitForSingleObject(s_companion_ready, 5000);
            CloseHandle(th);
        }
        crash_breadcrumb_always("crash-test", "about to deref null+0x28");
        volatile int v = trigger_segfault_near_null(nullptr);
        return v;
    }
    if (!strcmp(kind, "nullcall")) {
        trigger_null_call();
        return 0;
    }
    if (!strcmp(kind, "stackoverflow")) {
        return (int)trigger_stack_overflow(1);
    }
    if (!strcmp(kind, "abort")) {
        trigger_abort();
        return 0;
    }
#ifdef _DEBUG
    if (!strcmp(kind, "assert")) {
        trigger_crt_assert();
        return 0;
    }
#endif
    return 2;
}

TEST(test_crash_report, "crash report") {
    // Under a debugger, unhandled exceptions break into the debugger instead of letting child processes exit cleanly.
    if (IsDebuggerPresent()) return;

#ifdef PG_CRASH_REPORT
    // In Debug builds (PG_CRASH_REPORT=1), test_main.cpp already initialized the crash reporter automatically.
    CHECK(crash_dir() && crash_dir()[0] != 0);
#endif

    wchar_t tmp[MAX_PATH + 1] = {};
    CHECK(GetTempPathW(ARRAY_COUNT(tmp), tmp) > 0);
    const DWORD pid = GetCurrentProcessId();
    const u64 stamp = GetTickCount64();

    // 1. Segfault (near-NULL read + companion thread + breadcrumbs + minidump).
    {
        wchar_t dir[1024];
        _snwprintf_s(dir, ARRAY_COUNT(dir), _TRUNCATE, L"%lspg_crash_seg_%lu_%llu", tmp, (unsigned long)pid,
                     (unsigned long long)stamp);
        DWORD code = 0;
        CHECK(spawn_self_test("segfault", dir, &code));
        CHECKF(code == EXCEPTION_ACCESS_VIOLATION, "expected 0xC0000005, got 0x%08lX", (unsigned long)code);

        wchar_t latest[1200];
        _snwprintf_s(latest, ARRAY_COUNT(latest), _TRUNCATE, L"%ls\\latest.txt", dir);
        u32 len = 0;
        char* text = read_all_file(latest, &len);
        CHECK(text != nullptr && len > 200);
        if (text) {
            CHECK(strstr(text, "PEREGRINE CRASH REPORT") != nullptr);
            CHECK(strstr(text, "EXCEPTION_ACCESS_VIOLATION") != nullptr);
            CHECK(strstr(text, "READ at 0x0000000000000028") != nullptr);
            CHECK(strstr(text, "near-NULL dereference: offset +0x28") != nullptr);
            CHECK(strstr(text, "test_file") != nullptr && strstr(text, "sample_crash.bin") != nullptr);
            CHECK(strstr(text, "about to deref null+0x28") != nullptr);
            CHECK(strstr(text, "--- CRASHING THREAD STACK ---") != nullptr);
            CHECK(strstr(text, "#00 ") != nullptr);
            CHECK(strstr(text, "--- DISASSEMBLY AT RIP ---") != nullptr);
            CHECK(strstr(text, "=> 0x") != nullptr);
            CHECK(strstr(text, "--- REGISTERS ---") != nullptr);
            CHECK(strstr(text, "--- ALL OTHER THREADS ---") != nullptr);
            CHECK(strstr(text, "crash-test-companion") != nullptr);
            CHECK(strstr(text, "--- LOADED MODULES ---") != nullptr);
            CHECK(strstr(text, "peregrine-tests.exe") != nullptr);
            CHECK(strstr(text, "Minidump:") != nullptr);
#ifdef PG_CRASH_REPORT
            // Debug preset ships peregrine-tests.pdb next to the exe: expect full function + source file:line.
            CHECK(strstr(text, "trigger_segfault_near_null") != nullptr);
            CHECK(strstr(text, "test_crash.cpp:") != nullptr);
#endif
            free(text);
        }
        u64 dmp_size = 0;
        CHECK(dir_has_ext(dir, L".dmp", &dmp_size) && dmp_size > 1024);
        cleanup_dir(dir);
    }

    // 2. NULL function-pointer call (frame 0 = 0x0, frame 1 recovered from RSP).
    {
        wchar_t dir[1024];
        _snwprintf_s(dir, ARRAY_COUNT(dir), _TRUNCATE, L"%lspg_crash_nullcall_%lu_%llu", tmp, (unsigned long)pid,
                     (unsigned long long)stamp);
        DWORD code = 0;
        CHECK(spawn_self_test("nullcall", dir, &code));
        CHECKF(code == EXCEPTION_ACCESS_VIOLATION, "expected 0xC0000005, got 0x%08lX", (unsigned long)code);

        wchar_t latest[1200];
        _snwprintf_s(latest, ARRAY_COUNT(latest), _TRUNCATE, L"%ls\\latest.txt", dir);
        char* text = read_all_file(latest, nullptr);
        CHECK(text != nullptr);
        if (text) {
            CHECK(strstr(text, "0x0000000000000000") != nullptr);
            CHECK(strstr(text, "#01 ") != nullptr);
#ifdef PG_CRASH_REPORT
            CHECK(strstr(text, "trigger_null_call") != nullptr);
#endif
            free(text);
        }
        cleanup_dir(dir);
    }

    // 3. Stack overflow (handled via clean-stack writer thread + omitted-frame summary).
    {
        wchar_t dir[1024];
        _snwprintf_s(dir, ARRAY_COUNT(dir), _TRUNCATE, L"%lspg_crash_so_%lu_%llu", tmp, (unsigned long)pid,
                     (unsigned long long)stamp);
        DWORD code = 0;
        CHECK(spawn_self_test("stackoverflow", dir, &code));
        CHECKF(code == EXCEPTION_STACK_OVERFLOW, "expected 0xC00000FD, got 0x%08lX", (unsigned long)code);

        wchar_t latest[1200];
        _snwprintf_s(latest, ARRAY_COUNT(latest), _TRUNCATE, L"%ls\\latest.txt", dir);
        char* text = read_all_file(latest, nullptr);
        CHECK(text != nullptr);
        if (text) {
            CHECK(strstr(text, "EXCEPTION_STACK_OVERFLOW") != nullptr);
            CHECK(strstr(text, "frames omitted") != nullptr);
#ifdef PG_CRASH_REPORT
            CHECK(strstr(text, "trigger_stack_overflow") != nullptr);
#endif
            free(text);
        }
        cleanup_dir(dir);
    }

    // 4. CRT abort() (SIGABRT handler).
    {
        wchar_t dir[1024];
        _snwprintf_s(dir, ARRAY_COUNT(dir), _TRUNCATE, L"%lspg_crash_abort_%lu_%llu", tmp, (unsigned long)pid,
                     (unsigned long long)stamp);
        DWORD code = 0;
        CHECK(spawn_self_test("abort", dir, &code));
        CHECKF(code == 0x40000015u, "expected 0x40000015, got 0x%08lX", (unsigned long)code);

        wchar_t latest[1200];
        _snwprintf_s(latest, ARRAY_COUNT(latest), _TRUNCATE, L"%ls\\latest.txt", dir);
        char* text = read_all_file(latest, nullptr);
        CHECK(text != nullptr);
        if (text) {
            CHECK(strstr(text, "SIGABRT") != nullptr);
#ifdef PG_CRASH_REPORT
            CHECK(strstr(text, "trigger_abort") != nullptr);
#endif
            free(text);
        }
        cleanup_dir(dir);
    }

#ifdef _DEBUG
    // 5. Debug CRT assert() (captured by _CrtSetReportHookW2 without popping up an interactive modal).
    {
        wchar_t dir[1024];
        _snwprintf_s(dir, ARRAY_COUNT(dir), _TRUNCATE, L"%lspg_crash_assert_%lu_%llu", tmp, (unsigned long)pid,
                     (unsigned long long)stamp);
        DWORD code = 0;
        CHECK(spawn_self_test("assert", dir, &code));
        CHECKF(code == 0xC0000420u, "expected 0xC0000420, got 0x%08lX", (unsigned long)code);

        wchar_t latest[1200];
        _snwprintf_s(latest, ARRAY_COUNT(latest), _TRUNCATE, L"%ls\\latest.txt", dir);
        char* text = read_all_file(latest, nullptr);
        CHECK(text != nullptr);
        if (text) {
            CHECK(strstr(text, "STATUS_ASSERTION_FAILURE") != nullptr);
            CHECK(strstr(text, "intentional debug assert for crash report test") != nullptr);
            CHECK(strstr(text, "trigger_crt_assert") != nullptr);
            free(text);
        }
        cleanup_dir(dir);
    }
#endif
}
