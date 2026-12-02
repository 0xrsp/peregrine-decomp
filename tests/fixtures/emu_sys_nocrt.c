// Emulator sandbox dummy program without a C runtime (tests/fixtures/emu_sys.cmake, expected output in
// tests/emu_win_expect.h): only kernel32 / advapi32 calls, so a run exercises the loader, the std handles, files,
// directory listing, the environment, virtual memory and the registry, then ExitProcess(42).
#include <windows.h>

// The compiler emits memset for zero-initialized arrays; there is no CRT to provide it.
void* memset(void* d, int c, size_t n) {
    volatile char* p = (volatile char*)d;
    while (n--) *p++ = (char)c;
    return d;
}

static DWORD slen(const char* s) {
    DWORD n = 0;
    while (s[n]) ++n;
    return n;
}

static void out(HANDLE h, const char* s) {
    DWORD n;
    WriteFile(h, s, slen(s), &n, 0);
}

// Wide (ASCII range) to bytes, then out.
static void outw(HANDLE h, const wchar_t* s) {
    char buf[300];
    DWORD i = 0;
    for (; s[i] && i < sizeof(buf) - 1; ++i) buf[i] = (char)s[i];
    buf[i] = 0;
    out(h, buf);
}

static void outu(HANDLE h, DWORD v) {
    char buf[16];
    int i = 15;
    buf[i] = 0;
    do {
        buf[--i] = (char)('0' + v % 10);
        v /= 10;
    } while (v && i > 0);
    out(h, buf + i);
}

static void wcat(wchar_t* d, const wchar_t* s) {
    while (*d) ++d;
    while (*s) *d++ = *s++;
    *d = 0;
}

void start(void) {
    HANDLE o = GetStdHandle(STD_OUTPUT_HANDLE);
    out(o, "hello\n");

    // a temp file: write, seek, read back, attributes, find, delete
    wchar_t dir[MAX_PATH], path[MAX_PATH], pat[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, dir);
    if (!n || n >= MAX_PATH) ExitProcess(1);
    path[0] = 0;
    wcat(path, dir);
    wcat(path, L"emu_sys_nocrt_1.txt");
    HANDLE f = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (f == INVALID_HANDLE_VALUE) ExitProcess(2);
    DWORD put = 0, got = 0;
    WriteFile(f, "file data 123", 13, &put, 0);
    SetFilePointer(f, 5, 0, FILE_BEGIN);
    char rd[8] = { 0 };
    ReadFile(f, rd, 4, &got, 0);
    CloseHandle(f);
    out(o, "wrote ");
    outu(o, put);
    out(o, ", read '");
    out(o, rd);
    out(o, "'\n");
    DWORD attrs = GetFileAttributesW(path);
    out(o, attrs != INVALID_FILE_ATTRIBUTES && !(attrs & FILE_ATTRIBUTE_DIRECTORY) ? "attributes ok\n" : "attributes bad\n");

    pat[0] = 0;
    wcat(pat, dir);
    wcat(pat, L"emu_sys_nocrt_*.txt");
    WIN32_FIND_DATAW fd;
    HANDLE fh = FindFirstFileW(pat, &fd);
    DWORD found = 0;
    if (fh != INVALID_HANDLE_VALUE) {
        do {
            ++found;
            out(o, "found ");
            outw(o, fd.cFileName);
            out(o, " size ");
            outu(o, fd.nFileSizeLow);
            out(o, "\n");
        } while (FindNextFileW(fh, &fd));
        FindClose(fh);
    }
    out(o, "found ");
    outu(o, found);
    out(o, " file(s)\n");
    DeleteFileW(path);
    out(o, GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES ? "deleted\n" : "still there\n");

    // environment
    wchar_t env[MAX_PATH];
    if (GetEnvironmentVariableW(L"SystemRoot", env, MAX_PATH)) {
        out(o, "SystemRoot=");
        outw(o, env);
        out(o, "\n");
    }

    // virtual memory
    char* mem = (char*)VirtualAlloc(0, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    DWORD old = 0;
    if (mem) {
        mem[0x1234] = 7;
        VirtualProtect(mem, 0x1000, PAGE_READONLY, &old);
        MEMORY_BASIC_INFORMATION mbi;
        VirtualQuery(mem, &mbi, sizeof(mbi));
        out(o, mem[0x1234] == 7 && old == PAGE_READWRITE && mbi.Protect == PAGE_READONLY && mbi.RegionSize == 0x1000
                   ? "memory ok\n" : "memory bad\n");
        VirtualFree(mem, 0, MEM_RELEASE);
    }

    // registry (advapi32 -> kernelbase -> NtOpenKey / NtQueryValueKey)
    HKEY key;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", 0, KEY_READ, &key) == 0) {
        DWORD major = 0, size = sizeof(major), type = 0;
        if (RegQueryValueExW(key, L"CurrentMajorVersionNumber", 0, &type, (BYTE*)&major, &size) == 0 && type == REG_DWORD) {
            out(o, "windows major ");
            outu(o, major);
            out(o, "\n");
        }
        RegCloseKey(key);
    }

    out(o, "bye\n");
    ExitProcess(42);
}
