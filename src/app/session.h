#pragma once
// One open file in the GUI: its program and analysis generations (PLAN.md §6.4). Auto-analysis and the listing
// line index run on a worker thread into a fresh generation; the UI thread adopts it between frames
// (session_poll), so drawing never takes a lock. With the UI as the only reader, the old generation can be freed
// at that point. Several sessions can be open at once (one per file tab).
#include "analysis/analysis.h"
#include "app/listing.h"

struct Generation {                     // everything one analysis run produced
    Analysis an;
    ListingIndex lix;
    f64 analysis_ms, index_ms;
};

struct Session {
    Program prog;
    bool loaded;
    Analysis* an;                       // current generation (UI thread only); null until the first one is ready
    ListingIndex* lix;                  // its listing line index
    Generation* gen;
    u32 generation;                     // unique over all sessions, bumped on every adoption (views cache by it)
    AnalysisProgress progress;
    std::atomic<bool> indexing;         // the worker is building the listing index
    std::atomic<Generation*> ready;     // published by the worker
    void* worker;                       // HANDLE
    f64 started;                        // timer_now() when the analysis started
    f64 analysis_ms;                    // wall time of the last finished analysis (incl. the index)
};

void session_init(void* notify_hwnd);   // the worker posts WM_NULL to this window when it finishes
Session* session_create();              // zeroed, not loaded
void session_destroy(Session* s);       // closes and frees
bool session_open(Session* s, const wchar_t* path, char* err, u32 err_cap);
void session_close(Session* s);
bool session_poll(Session* s);          // between frames: adopts a finished generation; true when one was adopted
bool session_busy(const Session* s);    // analysis running
f32 session_progress(const Session* s); // 0..1 estimate for the status bar
const char* session_phase(const Session* s);
