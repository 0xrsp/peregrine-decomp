// Emulator sandbox target (tests/fixtures/emu_sandbox.cmake, tests/test_emu_sandbox.cpp): two threads append to a
// shared buffer without any synchronization, so the result shows exactly where the scheduler switched them. The run
// must reproduce byte for byte (deterministic scheduler), and a different time slice must change it. Also checks that
// Sleep advances the clock by the requested amount while both threads sleep. Exit code 19.
#include <windows.h>
#include <stdio.h>

static char g_trace[4096];
static volatile LONG g_pos;

static void spin(int n) {
    volatile int x = 0;
    for (int i = 0; i < n; ++i) x += i;
}

static DWORD WINAPI worker(void* arg) {
    const char ch = (char)(INT_PTR)arg;
    for (int i = 0; i < 40; ++i) {
        const LONG at = InterlockedIncrement(&g_pos) - 1;
        if (at < (LONG)sizeof(g_trace) - 1) g_trace[at] = ch;
        spin(2000 + 37 * i);
    }
    Sleep(30);
    return (DWORD)ch;
}

int main(void) {
    const ULONGLONG t0 = GetTickCount64();
    HANDLE a = CreateThread(NULL, 0, worker, (void*)(INT_PTR)'a', 0, NULL);
    HANDLE b = CreateThread(NULL, 0, worker, (void*)(INT_PTR)'b', 0, NULL);
    HANDLE both[2] = { a, b };
    WaitForMultipleObjects(2, both, TRUE, INFINITE);
    const ULONGLONG dt = GetTickCount64() - t0;
    DWORD ca = 0, cb = 0;
    GetExitCodeThread(a, &ca);
    GetExitCodeThread(b, &cb);
    printf("%s\n", g_trace);
    printf("codes %c%c slept %s\n", (char)ca, (char)cb, dt >= 30 && dt < 2000 ? "ok" : "wrong");
    return g_pos == 80 && ca == 'a' && cb == 'b' ? 19 : 1;
}
