#include "app/session.h"
#include "app/emu_ui.h"
#include "db/an_cache.h"
#include "db/store.h"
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

// Frees a generation that was never adopted by the UI (no UI callbacks, safe on any thread).
static void free_unadopted(Generation* g) {
    if (!g) return;
    listing_free(&g->lix);
    analysis_free(&g->an);
    free(g);
}

static void on_analysis_preview(void* user, Analysis* pv, u32 stage) {
    Session* s = (Session*)user;
    if (s->progress.cancel.load(std::memory_order_relaxed)) {
        analysis_free(pv);
        return;
    }
    Generation* g = (Generation*)calloc(1, sizeof(Generation));
    if (!g) { analysis_free(pv); return; }
    g->an = *pv;
    *pv = {};
    g->preview_stage = stage;
    const f64 t1 = timer_now();
    g->analysis_ms = (t1 - s->started) * 1000.0;
    if (!listing_build(&g->lix, &g->an, &s->progress.cancel)) {
        analysis_free(&g->an);
        free(g);
        return;
    }
    g->index_ms = (timer_now() - t1) * 1000.0;
    free_unadopted(s->ready.exchange(g, std::memory_order_acq_rel));
    session_notify();
}

static f64 preview_delay_s() {
    char env[32] = {};
    if (GetEnvironmentVariableA("PEREGRINE_PREVIEW_MS", env, sizeof(env)) && env[0]) {
        const f64 ms = atof(env);
        return ms < 0.0 ? -1.0 : ms * 0.001;
    }
    return 0.20;
}

static DWORD WINAPI analysis_thread(void* param) {
    Session* s = (Session*)param;
    Generation* g = (Generation*)calloc(1, sizeof(Generation));
    bool ok = false;
    if (g) {
        const f64 t0 = timer_now();
        // The database's cached analysis is adopted when it was made from the same inputs (db/an_cache.h).
        const char* cache = s->ctx.db_path[0] ? s->ctx.db_path : nullptr;     // its <file>.pgcache
        if (analysis_run_cached(&s->prog, &g->an, &s->progress, &s->opts.opts, cache)) {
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
        free_unadopted(s->ready.exchange(g, std::memory_order_acq_rel));
    } else {
        free(g);
        free_unadopted(s->ready.exchange(nullptr, std::memory_order_acq_rel));
        s->progress.phase.store(AP_IDLE, std::memory_order_relaxed);
    }
    session_notify();
    return 0;
}

void (*g_detach_analysis)(const Analysis* a, const Session* closing, SessionDetached* out);
void (*g_free_detached)(SessionDetached* d);
bool (*g_ui_db_unlock_if_held)();
void (*g_ui_db_relock)();

namespace {
struct ReapNode {
    ReapNode* next;
    Session* ses;                       // non-null: close and free the whole session (incl. its gen)
    Generation* gen;                    // non-null when ses == null: free only this retired generation
    SessionDetached det;
    bool save_cache;                    // write .pgcache for ses->gen (if final) before freeing
};
}  // namespace

static SRWLOCK s_reap_lock = SRWLOCK_INIT;
static CONDITION_VARIABLE s_reap_cv = CONDITION_VARIABLE_INIT;
static CONDITION_VARIABLE s_reap_idle_cv = CONDITION_VARIABLE_INIT;
static CONDITION_VARIABLE s_reap_save_cv = CONDITION_VARIABLE_INIT;
static ReapNode* s_reap_head;
static ReapNode* s_reap_tail;
static HANDLE s_reap_thread;
static bool s_reap_busy;
static bool s_reap_saving;
static bool s_reap_quit;
static std::atomic<bool> s_reap_fast_exit;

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
    free_unadopted(s->ready.exchange(nullptr, std::memory_order_acq_rel));
}

static SessionDetached detach_for(const Analysis* a, const Session* closing) {
    SessionDetached det = {};
    if (g_detach_analysis) g_detach_analysis(a, closing, &det);
    if (a) det.cmd_types = decomp_cmd_detach(a);
    return det;
}

static void finish_detached(SessionDetached* det) {
    if (g_free_detached) g_free_detached(det);
    decomp_cmd_free_detached(det->cmd_types);
    det->cmd_types = nullptr;
}

// Runs on the background reaper thread (or synchronously without the UI DB lock held).
static void reap_item(ReapNode* n, bool signal_save_done) {
    if (n->ses) {
        Session* s = n->ses;
        if (n->save_cache && s->gen && !s->gen->preview_stage && s->ctx.db_path[0]) {
            char cerr[256];
            an_cache_save(s->ctx.db_path, &s->gen->an, cerr, sizeof(cerr));
        }
        if (signal_save_done) {
            AcquireSRWLockExclusive(&s_reap_lock);
            s_reap_saving = false;
            WakeAllConditionVariable(&s_reap_save_cv);
            ReleaseSRWLockExclusive(&s_reap_lock);
        }
        if (s_reap_fast_exit.load(std::memory_order_acquire)) return;
        stop_worker(s);
        finish_detached(&n->det);
        if (s->gen) {
            listing_free(&s->gen->lix);
            analysis_free(&s->gen->an);
            free(s->gen);
            s->gen = nullptr;
        }
        s->an = nullptr;
        s->lix = nullptr;
        vec_free(&s->applied);
        vec_free(&s->memmap_applied);
        vec_free(&s->expanded);
        if (s->loaded) {
            ctx_free(&s->ctx);
            db_free(&s->db);
            program_close(&s->prog);
        }
        s->~Session();
        free(s);
    } else if (n->gen) {
        if (s_reap_fast_exit.load(std::memory_order_acquire)) return;
        finish_detached(&n->det);
        listing_free(&n->gen->lix);
        analysis_free(&n->gen->an);
        free(n->gen);
    } else {
        if (s_reap_fast_exit.load(std::memory_order_acquire)) return;
        finish_detached(&n->det);
    }
}

static DWORD WINAPI reaper_thread(void*) {
    AcquireSRWLockExclusive(&s_reap_lock);
    for (;;) {
        if (s_reap_fast_exit.load(std::memory_order_acquire)) {
            s_reap_busy = false;
            WakeAllConditionVariable(&s_reap_idle_cv);
            break;
        }
        ReapNode* n = s_reap_head;
        if (!n) {
            s_reap_busy = false;
            WakeAllConditionVariable(&s_reap_idle_cv);
            if (s_reap_quit) break;
            SleepConditionVariableSRW(&s_reap_cv, &s_reap_lock, INFINITE, 0);
            continue;
        }
        s_reap_head = n->next;
        if (!s_reap_head) s_reap_tail = nullptr;
        s_reap_busy = true;
        const bool saving = n->ses && n->save_cache;
        if (saving) s_reap_saving = true;
        ReleaseSRWLockExclusive(&s_reap_lock);

        reap_item(n, saving);
        if (!s_reap_fast_exit.load(std::memory_order_acquire)) free(n);

        AcquireSRWLockExclusive(&s_reap_lock);
    }
    ReleaseSRWLockExclusive(&s_reap_lock);
    return 0;
}

static void reap_enqueue(Session* ses, Generation* gen, SessionDetached det, bool save_cache) {
    ReapNode* n = (ReapNode*)calloc(1, sizeof(ReapNode));
    if (!n) {
        ReapNode tmp = { nullptr, ses, gen, det, save_cache };
        const bool relock = g_ui_db_unlock_if_held ? g_ui_db_unlock_if_held() : false;
        reap_item(&tmp, false);
        if (relock && g_ui_db_relock) g_ui_db_relock();
        return;
    }
    n->ses = ses;
    n->gen = gen;
    n->det = det;
    n->save_cache = save_cache;
    AcquireSRWLockExclusive(&s_reap_lock);
    if (!s_reap_thread) {
        s_reap_quit = false;
        s_reap_thread = CreateThread(nullptr, 0, reaper_thread, nullptr, 0, nullptr);
        if (s_reap_thread) SetThreadPriority(s_reap_thread, THREAD_PRIORITY_BELOW_NORMAL);
    }
    if (!s_reap_thread) {
        ReleaseSRWLockExclusive(&s_reap_lock);
        const bool relock = g_ui_db_unlock_if_held ? g_ui_db_unlock_if_held() : false;
        reap_item(n, false);
        free(n);
        if (relock && g_ui_db_relock) g_ui_db_relock();
        return;
    }
    if (s_reap_tail) s_reap_tail->next = n;
    else s_reap_head = n;
    s_reap_tail = n;
    WakeConditionVariable(&s_reap_cv);
    ReleaseSRWLockExclusive(&s_reap_lock);
}

static void retire_generation(Generation* g) {
    if (!g) return;
    SessionDetached det = detach_for(&g->an, nullptr);
    reap_enqueue(nullptr, g, det, false);
}

static void free_generation(Generation* g) {
    if (!g) return;
    SessionDetached det = detach_for(&g->an, nullptr);
    const bool relock = g_ui_db_unlock_if_held ? g_ui_db_unlock_if_held() : false;
    finish_detached(&det);
    listing_free(&g->lix);
    analysis_free(&g->an);
    free(g);
    if (relock && g_ui_db_relock) g_ui_db_relock();
}

void session_reaper_drain() {
    AcquireSRWLockExclusive(&s_reap_lock);
    if (!s_reap_head && !s_reap_busy) {
        ReleaseSRWLockExclusive(&s_reap_lock);
        return;
    }
    ReleaseSRWLockExclusive(&s_reap_lock);
    const bool relock = g_ui_db_unlock_if_held ? g_ui_db_unlock_if_held() : false;
    AcquireSRWLockExclusive(&s_reap_lock);
    while (s_reap_head || s_reap_busy)
        SleepConditionVariableSRW(&s_reap_idle_cv, &s_reap_lock, INFINITE, 0);
    ReleaseSRWLockExclusive(&s_reap_lock);
    if (relock && g_ui_db_relock) g_ui_db_relock();
}

void session_reaper_shutdown() {
    AcquireSRWLockExclusive(&s_reap_lock);
    HANDLE th = s_reap_thread;
    if (!th) {
        ReleaseSRWLockExclusive(&s_reap_lock);
        return;
    }
    s_reap_quit = true;
    WakeAllConditionVariable(&s_reap_cv);
    ReleaseSRWLockExclusive(&s_reap_lock);
    const bool relock = g_ui_db_unlock_if_held ? g_ui_db_unlock_if_held() : false;
    WaitForSingleObject(th, INFINITE);
    CloseHandle(th);
    AcquireSRWLockExclusive(&s_reap_lock);
    s_reap_thread = nullptr;
    s_reap_quit = false;
    ReleaseSRWLockExclusive(&s_reap_lock);
    if (relock && g_ui_db_relock) g_ui_db_relock();
}

void session_reaper_flush_saves() {
    AcquireSRWLockExclusive(&s_reap_lock);
    s_reap_fast_exit.store(true, std::memory_order_release);
    // Steal queued nodes that still need .pgcache persisted (FIFO); drop pure in-memory frees for OS exit.
    ReapNode* save_head = nullptr;
    ReapNode* save_tail = nullptr;
    for (ReapNode* n = s_reap_head; n; ) {
        ReapNode* next = n->next;
        if (n->ses && n->save_cache) {
            n->next = nullptr;
            if (save_tail) save_tail->next = n;
            else save_head = n;
            save_tail = n;
        }
        n = next;
    }
    s_reap_head = s_reap_tail = nullptr;
    if (s_reap_saving && s_reap_thread) SetThreadPriority(s_reap_thread, THREAD_PRIORITY_NORMAL);
    WakeAllConditionVariable(&s_reap_cv);
    // Wait only if the reaper is currently inside an_cache_save (never wait for in-memory freeing).
    while (s_reap_saving)
        SleepConditionVariableSRW(&s_reap_save_cv, &s_reap_lock, INFINITE, 0);
    ReleaseSRWLockExclusive(&s_reap_lock);

    for (ReapNode* n = save_head; n; n = n->next) {
        Session* s = n->ses;
        if (s->gen && !s->gen->preview_stage && s->ctx.db_path[0]) {
            char cerr[256];
            an_cache_save(s->ctx.db_path, &s->gen->an, cerr, sizeof(cerr));
        }
    }
}

static void start_worker(Session* s) {
    s->progress.phase.store(AP_DISCOVER, std::memory_order_relaxed);
    s->progress.round.store(0, std::memory_order_relaxed);
    s->progress.insns.store(0, std::memory_order_relaxed);
    s->progress.cancel.store(false, std::memory_order_relaxed);
    // Publish partial previews during initial analysis (not when re-analysing over an already complete generation).
    const f64 delay = preview_delay_s();
    const bool want_preview = delay >= 0.0 && (!s->gen || s->gen->preview_stage != APV_NONE);
    s->progress.on_preview = want_preview ? on_analysis_preview : nullptr;
    s->progress.preview_user = s;
    s->progress.preview_after_s = delay;
    db_analysis_options(&s->db, &s->opts);      // a copy: the worker never reads the database
    s->db.analysis_dirty = false;
    s->started = timer_now();
    s->worker = CreateThread(nullptr, 0, analysis_thread, s, 0, nullptr);
}

// After (re)opening the program: replays the database's memory map edits and writes its patches. No worker may run.
static void apply_image_edits(Session* s) {
    char warn[200];
    if (db_apply_image_edits(&s->db, &s->prog, warn, sizeof(warn)) && !s->db.warning[0])
        snprintf(s->db.warning, sizeof(s->db.warning), "%s", warn);
    s->memmap_applied.count = 0;
    const Vec<UserRec>& mm = s->db.tables[UT_MEMMAP];
    for (u32 i = 0; i < mm.count; ++i) vec_push(&s->memmap_applied, mm.data[i]);
    s->applied.count = 0;
    const Vec<UserRec>& pt = s->db.tables[UT_PATCH];
    for (u32 i = 0; i < pt.count; ++i)
        if (pt.data[i].rva < s->prog.img.mem_size) vec_push(&s->applied, pt.data[i]);
    s->patch_version = s->db.version;
}

// Restores the bytes of the patches written before, then writes the database's current ones. No worker may run.
static void write_patches(Session* s) {
    Image* img = &s->prog.img;
    for (u32 i = 0; i < s->applied.count; ++i)
        if (s->applied.data[i].rva < img->mem_size) img->mem[s->applied.data[i].rva] = (u8)s->applied.data[i].v1;
    const Vec<UserRec>& want = s->db.tables[UT_PATCH];
    s->applied.count = 0;
    for (u32 i = 0; i < want.count; ++i) {
        if (want.data[i].rva >= img->mem_size) continue;
        img->mem[want.data[i].rva] = (u8)want.data[i].v0;
        vec_push(&s->applied, want.data[i]);
    }
    s->patch_version = s->db.version;
}

static bool gui_reanalyze(CmdCtx* ctx) {
    return session_reanalyze((Session*)ctx->user);
}

bool session_open(Session* s, const wchar_t* path, const char* db_path, const LoadOptions* opts, char* err, u32 err_cap) {
    LoadOptions lo = opts ? *opts : LoadOptions{};
    char member[512] = {};
    if (lo.member) strncpy_s(member, lo.member, _TRUNCATE);
    session_close(s);
    s->load = lo;
    strncpy_s(s->member, member, _TRUNCATE);
    s->load.member = s->member[0] ? s->member : nullptr;
    if (!program_open(&s->prog, path, err, err_cap, &s->load)) return false;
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
    else store_db_path(s->prog.path, s->member, s->ctx.db_path, sizeof(s->ctx.db_path));   // members: <file>#<member>.pgdb
    if (store_file_exists(s->ctx.db_path)) {
        char derr[256];
        if (!db_load(&s->db, &s->prog, s->ctx.db_path, derr, sizeof(derr))) {
            snprintf(err, err_cap, "%s: %s", s->ctx.db_path, derr);
            session_close(s);
            return false;
        }
    }
    apply_image_edits(s);   // memory map edits and patches are part of the image the analysis sees
    start_worker(s);
    return true;
}

bool session_sync_image(Session* s) {
    if (!s->loaded || s->patch_version == s->db.version) return false;
    const Vec<UserRec>& mm = s->db.tables[UT_MEMMAP];
    if (mm.count == s->memmap_applied.count && (!mm.count || !memcmp(mm.data, s->memmap_applied.data, mm.count * sizeof(UserRec))))
        return session_sync_patches(s);
    // The memory map changed (an edit, its undo / redo): reload the image and replay everything.
    emu_ui_doc_closing(s);
    session_stop_analysis(s);
    wchar_t path[1024];
    wide_from_utf8(path, 1024, s->prog.path);
    char err[256];
    program_close(&s->prog);
    if (!program_open(&s->prog, path, err, sizeof(err), &s->load)) {
        s->loaded = false;          // the file went away: the tab shows "No file open"
        return true;
    }
    s->ctx.prog = &s->prog;
    apply_image_edits(s);
    start_worker(s);
    return true;
}

bool session_sync_patches(Session* s) {
    if (!s->loaded || s->patch_version == s->db.version) return false;
    s->patch_version = s->db.version;
    const Vec<UserRec>& want = s->db.tables[UT_PATCH];
    if (want.count == s->applied.count && (!want.count || !memcmp(want.data, s->applied.data, want.count * sizeof(UserRec))))
        return false;
    session_stop_analysis(s);   // drain analysis worker, decomp_pool / find readers and reaper before mutating prog.img.mem
    write_patches(s);
    start_worker(s);
    return true;
}

void session_stop_analysis(Session* s) {
    stop_worker(s);
    free_generation(s->gen);
    session_reaper_drain();     // retired generations of `s` still reference &s->prog
    s->gen = nullptr;
    s->an = nullptr;
    s->lix = nullptr;
    s->ctx.an = nullptr;
    s->ctx.names_ok = false;
}

void session_image_changed(Session* s) {
    if (!s->loaded) return;
    emu_ui_doc_closing(s);
    stop_worker(s);
    free_generation(s->gen);
    session_reaper_drain();
    s->gen = nullptr;
    s->an = nullptr;
    s->lix = nullptr;
    s->ctx.an = nullptr;
    s->ctx.names_ok = false;
    start_worker(s);
}

bool session_reanalyze(Session* s) {
    if (!s->loaded) return false;
    stop_worker(s);
    start_worker(s);
    return true;
}

bool session_save(Session* s, char* err, u32 err_cap) {
    if (!s->loaded) return false;
    db_set_analysis(&s->db, session_is_preview(s) ? nullptr : s->an);     // never cache a partial preview in .pgcache
    const bool ok = db_save(&s->db, s->ctx.db_path, err, err_cap);
    db_set_analysis(&s->db, nullptr);
    return ok;
}

void session_close(Session* s) {
    emu_ui_doc_closing(s);
    stop_worker(s);
    free_generation(s->gen);
    session_reaper_drain();
    s->gen = nullptr;
    s->an = nullptr;
    s->lix = nullptr;
    vec_free(&s->applied);
    vec_free(&s->memmap_applied);
    vec_free(&s->expanded);
    s->patch_version = 0;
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

void session_destroy_async(Session* s, bool save_cache) {
    if (!s) return;
    s->progress.cancel.store(true, std::memory_order_relaxed);
    const Analysis* a = s->gen ? &s->gen->an : nullptr;
    SessionDetached det = detach_for(a, s);
    reap_enqueue(s, nullptr, det, save_cache);
}

bool session_poll(Session* s) {
    Generation* g = s->ready.exchange(nullptr, std::memory_order_acquire);
    if (!g) {
        if (s->worker && WaitForSingleObject((HANDLE)s->worker, 0) == WAIT_OBJECT_0) join_worker(s);   // failed / cancelled
        return false;
    }
    if (!g->preview_stage && s->worker) join_worker(s);  // final generation: worker is done, returns at once
    retire_generation(s->gen);      // detached immediately, freed off the UI thread
    s->gen = g;
    s->an = &g->an;
    s->lix = &g->lix;
    s->lix->db = &s->db;
    s->lix->expanded = &s->expanded;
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

bool session_is_preview(const Session* s) {
    return s && s->gen && s->gen->preview_stage != APV_NONE;
}

f32 session_progress(const Session* s) {
    if (!session_busy(s)) return 1.0f;
    if (s->indexing.load(std::memory_order_relaxed)) return 0.96f;
    const u32 phase = s->progress.phase.load(std::memory_order_relaxed);
    // Discovery dominates; its rounds get most of the bar.
    switch (phase) {
        case AP_DISCOVER: {
            const u32 round = s->progress.round.load(std::memory_order_relaxed);
            return 0.10f + 0.15f * (f32)(round < 4 ? round : 4);
        }
        case AP_CFG: return 0.75f;
        case AP_XREFS: return 0.82f;
        case AP_STRINGS: return 0.88f;
        case AP_LATE: return 0.92f;
        default: return 0.05f;
    }
}

const char* session_phase(const Session* s) {
    if (s->indexing.load(std::memory_order_relaxed)) return "building the listing";
    return analysis_phase_name(s->progress.phase.load(std::memory_order_relaxed));
}
