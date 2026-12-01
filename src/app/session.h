#pragma once
// The GUI's open program and its analysis generations (PLAN.md §6.4). Auto-analysis runs on a worker thread
// into a fresh Analysis; the UI thread adopts it between frames (session_poll), so drawing never takes a lock.
// With the UI as the only reader, the old generation can be freed at that point.
#include "analysis/analysis.h"

struct Session {
    Program prog;
    bool loaded;
    Analysis* an;                       // current generation (UI thread only); null until the first one is ready
    u32 generation;                     // bumped on every adoption (views cache per generation)
    AnalysisProgress progress;
    std::atomic<Analysis*> ready;       // published by the worker
    void* worker;                       // HANDLE
    f64 started;                        // timer_now() when the analysis started
    f64 analysis_ms;                    // wall time of the last finished analysis
};
extern Session g_ses;

void session_init(void* notify_hwnd);   // the worker posts WM_NULL to this window when it finishes
bool session_open(const wchar_t* path, char* err, u32 err_cap);
void session_close();
bool session_poll();                    // between frames: adopts a finished generation; true when one was adopted
bool session_busy();                    // analysis running
