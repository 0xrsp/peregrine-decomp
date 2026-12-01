#include "app/session.h"
#include "core/timer.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <new>

static HWND s_notify;
static u32 s_next_generation = 1;

void session_init(void* notify_hwnd) {
    s_notify = (HWND)notify_hwnd;
}

void session_notify() {
    if (s_notify) PostMessageW(s_notify, WM_NULL, 0, 0);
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
        if (analysis_run(&s->prog, &g->an, &s->progress, &s->opts.opts)) {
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
    session_notify();
    return 0;
}

static void free_generation(Generation* g) {
    if (!g) return;
    listing_free(&g->lix);
    analysis_free(&g->an);
    free(g);
}

static void join_worker(Session* s) {
    WaitForSingleObject((HANDLE)s->worker, INFINITE);
    CloseHandle((HANDLE)s->worker);
    s->worker = nullptr;
    db_analysis_options_free(&s->opts);
}

// Stops (cancels) a running analysis and waits for the worker.
static void stop_worker(Session* s) {
    if (!s->worker) return;
    s->progress.cancel.store(true, std::memory_order_relaxed);
    join_worker(s);
    free_generation(s->ready.exchange(nullptr));
}

static void start_worker(Session* s) {
    s->progress.phase.store(AP_DISCOVER, std::memory_order_relaxed);
    s->progress.round.store(0, std::memory_order_relaxed);
    s->progress.insns.store(0, std::memory_order_relaxed);
    s->progress.cancel.store(false, std::memory_order_relaxed);
    db_analysis_options(&s->db, &s->opts);      // a copy: the worker never reads the database
    s->db.analysis_dirty = false;
    s->started = timer_now();
    s->worker = CreateThread(nullptr, 0, analysis_thread, s, 0, nullptr);
}

static bool gui_reanalyze(CmdCtx* ctx) {
    return session_reanalyze((Session*)ctx->user);
}

bool session_open(Session* s, const wchar_t* path, const char* db_path, char* err, u32 err_cap) {
    session_close(s);
    if (!program_open(&s->prog, path, err, err_cap)) return false;
    s->loaded = true;
    if (!db_init(&s->db)) {
        snprintf(err, err_cap, "out of memory");
        session_close(s);
        return false;
    }
    db_bind(&s->db, &s->prog);
    ctx_init(&s->ctx, SRC_GUI);
    s->ctx.prog = &s->prog;
    s->ctx.db = &s->db;
    s->ctx.reanalyze = gui_reanalyze;
    s->ctx.user = s;
    s->ctx.default_limit = 200;
    if (db_path) strncpy_s(s->ctx.db_path, db_path, _TRUNCATE);
    else db_default_path(s->prog.path, s->ctx.db_path, sizeof(s->ctx.db_path));
    if (GetFileAttributesA(s->ctx.db_path) != INVALID_FILE_ATTRIBUTES) {
        char derr[256];
        if (!db_load(&s->db, &s->prog, s->ctx.db_path, derr, sizeof(derr))) {
            snprintf(err, err_cap, "%s: %s", s->ctx.db_path, derr);
            session_close(s);
            return false;
        }
    }
    start_worker(s);
    return true;
}

bool session_reanalyze(Session* s) {
    if (!s->loaded) return false;
    stop_worker(s);
    start_worker(s);
    return true;
}

bool session_save(Session* s, char* err, u32 err_cap) {
    if (!s->loaded) return false;
    return db_save(&s->db, s->ctx.db_path, err, err_cap);
}

void session_close(Session* s) {
    stop_worker(s);
    free_generation(s->gen);
    s->gen = nullptr;
    s->an = nullptr;
    s->lix = nullptr;
    if (s->loaded) {
        ctx_free(&s->ctx);          // not owned: frees the name index only
        db_free(&s->db);
        program_close(&s->prog);
    }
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
        if (s->worker && WaitForSingleObject((HANDLE)s->worker, 0) == WAIT_OBJECT_0) join_worker(s);   // failed / cancelled
        return false;
    }
    if (s->worker) join_worker(s);  // already past the analysis: returns at once
    free_generation(s->gen);        // nothing reads it between frames
    s->gen = g;
    s->an = &g->an;
    s->lix = &g->lix;
    s->lix->db = &s->db;
    listing_recount(s->lix);        // user labels / comments / defines (the worker counted without them)
    s->ctx.an = s->an;
    s->ctx.names_ok = false;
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
