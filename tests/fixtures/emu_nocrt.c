// Emulator sandbox target without a CRT (tests/fixtures/emu_win.cmake): console output, a file round trip in the
// virtual file system, exit code 42 when the file reads back.
#include <windows.h>

static const char s_hello[] = "hello from the sandbox\n";

void __stdcall emu_start(void) {
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD n = 0;
    WriteFile(out, s_hello, sizeof(s_hello) - 1, &n, NULL);
    UINT code = 1;
    HANDLE f = CreateFileW(L"emu_test.txt", GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f != INVALID_HANDLE_VALUE) {
        char buf[16];
        WriteFile(f, "abc", 3, &n, NULL);
        SetFilePointer(f, 0, NULL, FILE_BEGIN);
        if (ReadFile(f, buf, sizeof(buf), &n, NULL) && n == 3 && buf[0] == 'a' && buf[2] == 'c') code = 42;
        CloseHandle(f);
    }
    if (code == 42) WriteFile(out, "file ok\n", 8, &n, NULL);
    else WriteFile(out, "file failed\n", 12, &n, NULL);
    ExitProcess(code);
}
