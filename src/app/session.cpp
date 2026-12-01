#include "app/session.h"
#include "core/timer.h"
#include <windows.h>
#include <stdlib.h>
#include <new>

static HWND s_notify;
static u32 s_next_generation = 1;

void session_init(void* notify_hwnd) {
    s_notify = (HWND)notify_hwnd;
}

Session* session_create() {
    void* mem = calloc(1, sizeof(Session));
    return mem ? new (mem) Session() : nullptr;     // atomics constructed in place
}

static DWORD WINAPI analysis_thread(void* param) {
    Session* s = (Session*)param;
    Generation* g = (Generation*)calloc(1, sizeof(Generation));
    bool ok = false;
    if (g) {
        const f64 t0 = timer_now();
        if (analysis_run(&s->prog, &g->an, &s->progress)) {
            const f64 t1 = timer_now();
            s->indexing.store(true, std::memory_order_relaxed);
            if (listing_build(&g->lix, &g->an, &s->progress.cancel)) ok = true;
            else analysis_free(&g->an);
            s->indexing.store(false, std::memory_order_relaxed);
            g->analysis_ms = (t1 - t0) * 1000.0;
            g->index_ms = (timer_now() - t1) * 1000.0;
        }
    }
    if (ok) {
        s->ready.store(g, std::memory_order_release);
    } else {
        free(g);
        s->progress.phase.store(AP_IDLE, std::memory_order_relaxed);
    }
    if (s_notify) PostMessageW(s_notify, WM_NULL, 0, 0);
    return 0;
}

static void free_generation(Generation* g) {
    if (!g) return;
    listing_free(&g->lix);
    analysis_free(&g->an);
    free(g);
}

// Stops (cancels) a running analysis and waits for the worker.
static void stop_worker(Session* s) {
    if (!s->worker) return;
    s->progress.cancel.store(true, std::memory_order_relaxed);
    WaitForSingleObject((HANDLE)s->worker, INFINITE);
    CloseHandle((HANDLE)s->worker);
    s->worker = nullptr;
    free_generation(s->ready.exchange(nullptr));
}

bool session_open(Session* s, const wchar_t* path, char* err, u32 err_cap) {
    session_close(s);
    if (!program_open(&s->prog, path, err, err_cap)) return false;
    s->loaded = true;
    s->progress.phase.store(AP_DISCOVER, std::memory_order_relaxed);
    s->progress.round.store(0, std::memory_order_relaxed);
    s->progress.insns.store(0, std::memory_order_relaxed);
    s->progress.cancel.store(false, std::memory_order_relaxed);
    s->started = timer_now();
    s->worker = CreateThread(nullptr, 0, analysis_thread, s, 0, nullptr);
    return true;
}

void session_close(Session* s) {
    stop_worker(s);
    free_generation(s->gen);
    s->gen = nullptr;
    s->an = nullptr;
    s->lix = nullptr;
    if (s->loaded) program_close(&s->prog);
    s->loaded = false;
    s->progress.phase.store(AP_IDLE, std::memory_order_relaxed);
    s->generation = s_next_generation++;
}

void session_destroy(Session* s) {
    if (!s) return;
    session_close(s);
    s->~Session();
    free(s);
}

bool session_poll(Session* s) {
    Generation* g = s->ready.exchange(nullptr, std::memory_order_acquire);
    if (!g) {
        if (s->worker && WaitForSingleObject((HANDLE)s->worker, 0) == WAIT_OBJECT_0) {   // failed / cancelled
            CloseHandle((HANDLE)s->worker);
            s->worker = nullptr;
        }
        return false;
    }
    if (s->worker) {
        WaitForSingleObject((HANDLE)s->worker, INFINITE);    // already past the analysis: returns at once
        CloseHandle((HANDLE)s->worker);
        s->worker = nullptr;
    }
    free_generation(s->gen);        // nothing reads it between frames
    s->gen = g;
    s->an = &g->an;
    s->lix = &g->lix;
    s->analysis_ms = (timer_now() - s->started) * 1000.0;
    s->generation = s_next_generation++;
    return true;
}

bool session_busy(const Session* s) {
    return s->worker != nullptr;
}

f32 session_progress(const Session* s) {
    if (!session_busy(s)) return 1.0f;
    if (s->indexing.load(std::memory_order_relaxed)) return 0.95f;
    const u32 phase = s->progress.phase.load(std::memory_order_relaxed);
    // Discovery dominates; its rounds get most of the bar.
    switch (phase) {
        case AP_DISCOVER: {
            const u32 round = s->progress.round.load(std::memory_order_relaxed);
            return 0.10f + 0.15f * (f32)(round < 4 ? round : 4);
        }
        case AP_CFG: return 0.75f;
        case AP_XREFS: return 0.82f;
        case AP_STRINGS: return 0.90f;
        default: return 0.05f;
    }
}

const char* session_phase(const Session* s) {
    if (s->indexing.load(std::memory_order_relaxed)) return "building the listing";
    return analysis_phase_name(s->progress.phase.load(std::memory_order_relaxed));
}
