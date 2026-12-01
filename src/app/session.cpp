#include "app/session.h"
#include "core/timer.h"
#include <windows.h>
#include <stdlib.h>

Session g_ses;
static HWND s_notify;

void session_init(void* notify_hwnd) {
    s_notify = (HWND)notify_hwnd;
}

static DWORD WINAPI analysis_thread(void*) {
    Analysis* a = (Analysis*)calloc(1, sizeof(Analysis));
    if (a && analysis_run(&g_ses.prog, a, &g_ses.progress)) {
        g_ses.ready.store(a, std::memory_order_release);
    } else {
        free(a);
        g_ses.progress.phase.store(AP_IDLE, std::memory_order_relaxed);
    }
    if (s_notify) PostMessageW(s_notify, WM_NULL, 0, 0);
    return 0;
}

static void free_generation(Analysis* a) {
    if (!a) return;
    analysis_free(a);
    free(a);
}

// Stops (cancels) a running analysis and waits for the worker.
static void stop_worker() {
    if (!g_ses.worker) return;
    g_ses.progress.cancel.store(true, std::memory_order_relaxed);
    WaitForSingleObject((HANDLE)g_ses.worker, INFINITE);
    CloseHandle((HANDLE)g_ses.worker);
    g_ses.worker = nullptr;
    free_generation(g_ses.ready.exchange(nullptr));
}

bool session_open(const wchar_t* path, char* err, u32 err_cap) {
    session_close();
    if (!program_open(&g_ses.prog, path, err, err_cap)) return false;
    g_ses.loaded = true;
    g_ses.progress.phase.store(AP_DISCOVER, std::memory_order_relaxed);
    g_ses.progress.round.store(0, std::memory_order_relaxed);
    g_ses.progress.insns.store(0, std::memory_order_relaxed);
    g_ses.progress.cancel.store(false, std::memory_order_relaxed);
    g_ses.started = timer_now();
    g_ses.worker = CreateThread(nullptr, 0, analysis_thread, nullptr, 0, nullptr);
    return true;
}

void session_close() {
    stop_worker();
    free_generation(g_ses.an);
    g_ses.an = nullptr;
    if (g_ses.loaded) program_close(&g_ses.prog);
    g_ses.loaded = false;
    g_ses.progress.phase.store(AP_IDLE, std::memory_order_relaxed);
    ++g_ses.generation;
}

bool session_poll() {
    Analysis* a = g_ses.ready.exchange(nullptr, std::memory_order_acquire);
    if (!a) {
        if (g_ses.worker && WaitForSingleObject((HANDLE)g_ses.worker, 0) == WAIT_OBJECT_0) {   // failed / cancelled
            CloseHandle((HANDLE)g_ses.worker);
            g_ses.worker = nullptr;
        }
        return false;
    }
    if (g_ses.worker) {
        WaitForSingleObject((HANDLE)g_ses.worker, INFINITE);    // already past analysis_run: returns at once
        CloseHandle((HANDLE)g_ses.worker);
        g_ses.worker = nullptr;
    }
    free_generation(g_ses.an);      // nothing reads it between frames
    g_ses.an = a;
    g_ses.analysis_ms = (timer_now() - g_ses.started) * 1000.0;
    ++g_ses.generation;
    return true;
}

bool session_busy() {
    return g_ses.worker != nullptr;
}
