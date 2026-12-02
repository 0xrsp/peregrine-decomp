// Emulator sandbox target (tests/fixtures/emu_bringup.cmake, tests/test_emu_bringup.cpp): what samples typically do
// after startup. Generated code (VirtualAlloc + VirtualProtect + call), a vectored handler catching int3 / a guard page
// / single step, run-time loading (LoadLibrary + GetProcAddress), the registry (create, set, query, delete), a file
// mapping, environment and system facts, anti-debug queries. Exit code 11. Every printed value is deterministic in
// the sandbox.
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <stdio.h>

static LONG g_vectored;

static LONG CALLBACK vectored(EXCEPTION_POINTERS* x) {
    const DWORD code = x->ExceptionRecord->ExceptionCode;
    if (code == EXCEPTION_BREAKPOINT) {
        ++g_vectored;
        x->ContextRecord->Rip += 1;             // skip the int3
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (code == EXCEPTION_GUARD_PAGE) {
        g_vectored += 10;
        return EXCEPTION_CONTINUE_EXECUTION;    // the guard bit is gone: the access is retried and succeeds
    }
    if (code == EXCEPTION_SINGLE_STEP) {
        g_vectored += 100;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

typedef int (*AddFn)(int, int);

int main(void) {
    int fails = 0;
    // generated code: lea eax, [rcx + rdx]; ret
    static const unsigned char code[] = { 0x8D, 0x04, 0x11, 0xC3 };
    unsigned char* mem = (unsigned char*)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    memcpy(mem, code, sizeof(code));
    DWORD old;
    VirtualProtect(mem, 4096, PAGE_EXECUTE_READ, &old);
    FlushInstructionCache(GetCurrentProcess(), mem, sizeof(code));
    const int sum = ((AddFn)mem)(40, 2);
    printf("generated code %d (old protection 0x%lX)\n", sum, old);
    fails += sum != 42;

    // vectored exceptions: int3, a guard page, the trap flag
    PVOID h = AddVectoredExceptionHandler(1, vectored);
    __debugbreak();
    volatile int* guard = (volatile int*)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE | PAGE_GUARD);
    *guard = 5;
    CONTEXT ctx;
    RtlCaptureContext(&ctx);
    static volatile int stepped;
    if (!stepped) {
        stepped = 1;
        ctx.EFlags |= 0x100;                    // TF: one single-step exception after the context is restored
        RtlRestoreContext(&ctx, NULL);
    }
    RemoveVectoredExceptionHandler(h);
    printf("vectored %ld guard value %d\n", g_vectored, *guard);
    fails += g_vectored != 111;

    // run-time loading
    HMODULE adv = LoadLibraryW(L"advapi32.dll");
    FARPROC gun = adv ? GetProcAddress(adv, "GetUserNameW") : NULL;
    wchar_t user[64] = L"?";
    DWORD ul = 64;
    if (gun) ((BOOL(WINAPI*)(LPWSTR, LPDWORD))gun)(user, &ul);
    printf("user %ls\n", user);
    wchar_t comp[64] = L"?";
    DWORD cl = 64;
    GetComputerNameW(comp, &cl);
    printf("computer %ls\n", comp);

    // registry round trip under HKCU
    HKEY key;
    DWORD disp = 0, val = 0x1234, type = 0, got = 0, gl = sizeof(got);
    LSTATUS rs = RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\EmuBehave", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &key, &disp);
    if (rs == ERROR_SUCCESS) {
        RegSetValueExW(key, L"Value", 0, REG_DWORD, (const BYTE*)&val, sizeof(val));
        RegQueryValueExW(key, L"Value", NULL, &type, (BYTE*)&got, &gl);
        RegCloseKey(key);
        RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\EmuBehave");
    }
    printf("registry %ld disposition %lu value 0x%lX type %lu\n", rs, disp, got, type);
    fails += got != 0x1234;

    // file mapping of the page file
    HANDLE map = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 65536, L"Local\\EmuBehaveMap");
    char* view = map ? (char*)MapViewOfFile(map, FILE_MAP_ALL_ACCESS, 0, 0, 0) : NULL;
    if (view) {
        strcpy(view, "mapped");
        printf("mapping %s\n", view);
        UnmapViewOfFile(view);
    }
    if (map) CloseHandle(map);

    // system facts and anti-debug queries
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    MEMORYSTATUSEX ms = { sizeof(ms) };
    GlobalMemoryStatusEx(&ms);
    BOOL remote = TRUE;
    CheckRemoteDebuggerPresent(GetCurrentProcess(), &remote);
    OSVERSIONINFOW ov = { sizeof(ov) };
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    GetVersionExW(&ov);
#pragma clang diagnostic pop
    wchar_t windir[MAX_PATH];
    GetWindowsDirectoryW(windir, MAX_PATH);
    printf("page %lu processors %lu memory %s debugger %d/%d\n", si.dwPageSize, si.dwNumberOfProcessors,
           ms.ullTotalPhys >= (1ull << 30) ? "ok" : "small", IsDebuggerPresent(), remote);
    printf("windows %ls version %lu.%lu\n", windir, ov.dwMajorVersion, ov.dwMinorVersion);
    return fails ? 1 : 11;
}
