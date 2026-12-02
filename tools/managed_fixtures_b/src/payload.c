// Payload EXE dropped by the NSIS / Inno / MSI fixtures (docs/MANAGED.md group B: payload binaries open as PE
// members). No CRT: entry point + kernel32 only, so it stays a few KB. Never run by the tests.
#include <windows.h>

static const char kMsg[] = "peregrine payload: hello from an installer member\r\n";

__declspec(noinline) static DWORD pg_checksum(const char* s)
{
    DWORD h = 2166136261u;
    while (*s) { h ^= (unsigned char)*s++; h *= 16777619u; }
    return h;
}

void __stdcall pg_start(void)
{
    DWORD written = 0;
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    WriteFile(out, kMsg, sizeof(kMsg) - 1, &written, NULL);
    ExitProcess(pg_checksum(kMsg) & 0x7f);
}
