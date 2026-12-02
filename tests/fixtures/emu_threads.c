// Emulator sandbox target (tests/fixtures/emu_bringup.cmake, tests/test_emu_bringup.cpp): threads on the
// deterministic scheduler. Four workers add to a shared counter (interlocked and under a critical section), each with
// its own __declspec(thread) slot, then signal an event; the main thread waits for all of them, checks the totals and
// a Sleep / GetTickCount64 round trip, prints the results and exits with 5.
#include <windows.h>
#include <stdio.h>

static volatile LONG g_atomic;
static long g_locked;
static CRITICAL_SECTION g_cs;
static HANDLE g_done;
static volatile LONG g_finished;
static __declspec(thread) int t_local = 100;

static DWORD WINAPI worker(void* arg) {
    const int id = (int)(INT_PTR)arg;
    for (int i = 0; i < 1000; ++i) {
        InterlockedIncrement(&g_atomic);
        EnterCriticalSection(&g_cs);
        ++g_locked;
        LeaveCriticalSection(&g_cs);
        if ((i & 127) == 0) Sleep(0);
    }
    t_local += id;
    const int mine = t_local;
    if (InterlockedIncrement(&g_finished) == 4) SetEvent(g_done);
    return (DWORD)mine;
}

int main(void) {
    InitializeCriticalSection(&g_cs);
    g_done = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE th[4];
    for (int i = 0; i < 4; ++i) th[i] = CreateThread(NULL, 0, worker, (void*)(INT_PTR)(i + 1), 0, NULL);
    const DWORD w = WaitForSingleObject(g_done, 10000);
    WaitForMultipleObjects(4, th, TRUE, INFINITE);
    DWORD sum = 0;
    for (int i = 0; i < 4; ++i) {
        DWORD code = 0;
        GetExitCodeThread(th[i], &code);
        sum += code;
        CloseHandle(th[i]);
    }
    const ULONGLONG t0 = GetTickCount64();
    Sleep(50);
    const ULONGLONG dt = GetTickCount64() - t0;
    printf("wait %lu atomic %ld locked %ld\n", w, g_atomic, g_locked);
    printf("thread codes %lu main tls %d\n", sum, t_local);
    printf("slept %s\n", dt >= 40 && dt < 1000 ? "ok" : "wrong");
    DeleteCriticalSection(&g_cs);
    return g_atomic == 4000 && g_locked == 4000 && sum == 410 ? 5 : 1;
}
