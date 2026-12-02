// Emulator sandbox target (tests/fixtures/emu_bringup.cmake, tests/test_emu_bringup.cpp): the Windows thread pool.
// Work items (SubmitThreadpoolWork), a timer (SetThreadpoolTimer), a wait on an event signalled later
// (RegisterWaitForSingleObject); the main thread waits for each with a timeout and prints what arrived. Exit code 13
// when everything ran. (QueueUserWorkItem posts without waking the idle worker in the sandbox: docs/notes/emu-bringup.md.)
#include <windows.h>
#include <stdio.h>

static volatile LONG g_work, g_timer, g_wait;

static void CALLBACK work_cb(PTP_CALLBACK_INSTANCE inst, void* ctx, PTP_WORK w) {
    (void)inst, (void)ctx, (void)w;
    InterlockedIncrement(&g_work);
}
static void CALLBACK timer_cb(PTP_CALLBACK_INSTANCE inst, void* ctx, PTP_TIMER t) {
    (void)inst, (void)ctx, (void)t;
    InterlockedIncrement(&g_timer);
}
static void CALLBACK wait_cb(void* ctx, BOOLEAN timed_out) {
    (void)ctx;
    if (!timed_out) InterlockedIncrement(&g_wait);
}
int main(void) {
    PTP_WORK w = CreateThreadpoolWork(work_cb, NULL, NULL);
    for (int i = 0; i < 3; ++i) SubmitThreadpoolWork(w);
    WaitForThreadpoolWorkCallbacks(w, FALSE);
    CloseThreadpoolWork(w);
    printf("work %ld\n", g_work);

    PTP_TIMER t = CreateThreadpoolTimer(timer_cb, NULL, NULL);
    FILETIME due;
    ULARGE_INTEGER rel;
    rel.QuadPart = (ULONGLONG)-200000;          // 20 ms from now
    due.dwLowDateTime = rel.LowPart;
    due.dwHighDateTime = rel.HighPart;
    SetThreadpoolTimer(t, &due, 0, 0);
    for (int i = 0; i < 100 && !g_timer; ++i) Sleep(10);
    WaitForThreadpoolTimerCallbacks(t, TRUE);
    CloseThreadpoolTimer(t);
    printf("timer %ld\n", g_timer);

    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE reg = NULL;
    RegisterWaitForSingleObject(&reg, ev, wait_cb, NULL, 5000, WT_EXECUTEONLYONCE);
    Sleep(10);
    SetEvent(ev);
    for (int i = 0; i < 100 && !g_wait; ++i) Sleep(10);
    UnregisterWaitEx(reg, INVALID_HANDLE_VALUE);
    printf("wait %ld\n", g_wait);

    return g_work == 3 && g_timer == 1 && g_wait == 1 ? 13 : 1;
}
