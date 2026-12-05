#include "app/session.h"
#include "app/emu_ui.h"
#include "db/an_cache.h"
#include "db/store.h"
#include "core/crash.h"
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
    if (!mem) return nullptr;
    Session* s = new (mem) Session();     // atomics constructed in place
    s->vcs_grow_rva = RVA_NONE;
    return s;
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
#ifdef PG_CRASH_REPORT
    crash_thread_init(L"analysis-worker");
#endif
    Session* s = (Session*)param;
    crash_breadcrumb("analysis", "start %s", s->prog.path);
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
    crash_breadcrumb("analysis", "done ok=%d %s", ok ? 1 : 0, s->prog.path);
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
        patch_free(&s->vcs_applied);
        vec_free(&s->vcs_grow_sec);
        vec_free(&s->vcs_grow_rw);
        vec_free(&s->vcs_relocs);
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
#ifdef PG_CRASH_REPORT
    crash_thread_init(L"session-reaper");
#endif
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

static u64 fnv1a_bytes(u64 h, const void* data, size_t len) {
    const u8* p = (const u8*)data;
    for (size_t i = 0; i < len; ++i) {
        h ^= (u64)p[i];
        h *= 1099511628211ull;
    }
    return h;
}

static u64 vcs_effective_fingerprint(const PatchVcs* v) {
    u64 h = 14695981039346656037ull;
    u32 enabled_count = 0;
    bool any_grew = false;
    for (u32 i = 0; i < v->changes.count; ++i) {
        const PatchChange& ch = v->changes.data[i];
        if (!ch.enabled) continue;
        ++enabled_count;
        if (vcs_has_alloc(ch)) any_grew = true;
        h = fnv1a_bytes(h, &ch.id, sizeof(ch.id));
        h = fnv1a_bytes(h, &ch.rva, sizeof(ch.rva));
        h = fnv1a_bytes(h, &ch.grew, sizeof(ch.grew));
        h = fnv1a_bytes(h, &ch.flags, sizeof(ch.flags));
        h = fnv1a_bytes(h, &ch.rw_off, sizeof(ch.rw_off));
        h = fnv1a_bytes(h, &ch.alloc_rva, sizeof(ch.alloc_rva));
        h = fnv1a_bytes(h, &ch.new_bytes_len, sizeof(ch.new_bytes_len));
        if (const u8* nb = vcs_bytes(v, ch.new_bytes_off, ch.new_bytes_len))
            h = fnv1a_bytes(h, nb, ch.new_bytes_len);
        h = fnv1a_bytes(h, &ch.alloc_bytes_len, sizeof(ch.alloc_bytes_len));
        if (vcs_has_alloc(ch)) {
            if (const u8* ab = vcs_bytes(v, ch.alloc_bytes_off, ch.alloc_bytes_len))
                h = fnv1a_bytes(h, ab, ch.alloc_bytes_len);
        }
        h = fnv1a_bytes(h, &ch.reloc_count, sizeof(ch.reloc_count));
        if (ch.reloc_count > 0 && ch.reloc_first <= v->relocs.count && ch.reloc_count <= v->relocs.count - ch.reloc_first)
            h = fnv1a_bytes(h, v->relocs.data + ch.reloc_first, (size_t)ch.reloc_count * sizeof(PatchRelocRec));
    }
    h = fnv1a_bytes(h, &enabled_count, sizeof(enabled_count));
    if (any_grew) {
        h = fnv1a_bytes(h, &v->grow_base, sizeof(v->grow_base));
        h = fnv1a_bytes(h, &v->grow_align, sizeof(v->grow_align));
    }
    return h;
}

// Restores bytes modified by PatchVcs and removes any appended `.pgpatch` / `.pgdata` segments. No worker / generation may exist.
static void unapply_vcs_from_image(Session* s) {
    Image* img = &s->prog.img;
    for (u32 i = 0; i < s->vcs_applied.patches.count; ++i) {
        const Patch& p = s->vcs_applied.patches.data[i];
        if (p.rva < img->mem_size && p.len <= img->mem_size - p.rva)
            memcpy(img->mem + p.rva, patch_old(&s->vcs_applied, p), p.len);
    }
    if (s->vcs_has_growth) {
        u32 keep = 0;
        for (u32 i = 0; i < img->seg_count; ++i) {
            if (strcmp(img->segs[i].name, ".pgpatch") != 0 && strcmp(img->segs[i].name, ".pgdata") != 0) {
                if (keep != i) img->segs[keep] = img->segs[i];
                ++keep;
            }
        }
        img->seg_count = keep;
        img->mem_size = s->vcs_orig_mem_size;
    }
    patch_free(&s->vcs_applied);
    s->vcs_grow_sec.count = 0;
    s->vcs_grow_rw.count = 0;
    s->vcs_relocs.count = 0;
    s->vcs_grow_rva = RVA_NONE;
    s->vcs_has_growth = false;
}

// Computes effective PatchVcs state against unmodified `s->prog.img` and writes `.pgpatch` + patches into it.
// Caller must have stopped analysis and unapplied any prior VCS state first.
static bool apply_vcs_to_image(Session* s, char* err, u32 err_cap) {
    if (err && err_cap) err[0] = 0;
    s->vcs_version = s->db.vcs.version;
    s->vcs_effective_hash = vcs_effective_fingerprint(&s->db.vcs);
    if (!vcs_build_effective(&s->db.vcs, &s->prog.img, &s->vcs_applied, &s->vcs_grow_rva,
                             &s->vcs_grow_sec, &s->vcs_grow_rw, &s->vcs_relocs, err, err_cap)) {
        patch_free(&s->vcs_applied);
        s->vcs_grow_sec.count = 0;
        s->vcs_grow_rw.count = 0;
        s->vcs_relocs.count = 0;
        s->vcs_grow_rva = RVA_NONE;
        s->vcs_has_growth = false;
        return false;
    }
    if (s->vcs_grow_sec.count > 0 && s->vcs_grow_rva != RVA_NONE) {
        if (!grow_apply_to_image(&s->prog.img, &s->prog.arena, s->vcs_grow_rva,
                                 s->vcs_grow_sec.data, s->vcs_grow_sec.count,
                                 s->vcs_grow_rw.data, s->vcs_grow_rw.count, err, err_cap)) {
            patch_free(&s->vcs_applied);
            s->vcs_grow_sec.count = 0;
            s->vcs_grow_rw.count = 0;
            s->vcs_relocs.count = 0;
            s->vcs_grow_rva = RVA_NONE;
            s->vcs_has_growth = false;
            return false;
        }
        s->vcs_has_growth = true;
    }
    for (u32 i = 0; i < s->vcs_applied.patches.count; ++i) {
        const Patch& p = s->vcs_applied.patches.data[i];
        if (p.rva < s->prog.img.mem_size && p.len <= s->prog.img.mem_size - p.rva)
            memcpy(s->prog.img.mem + p.rva, patch_new(&s->vcs_applied, p), p.len);
    }
    return true;
}

// After (re)opening the program: replays the database's memory map edits, legacy patches and PatchVcs edits.
// No worker may run.
static void apply_image_edits(Session* s) {
    patch_free(&s->vcs_applied);
    s->vcs_grow_sec.count = 0;
    s->vcs_grow_rw.count = 0;
    s->vcs_relocs.count = 0;
    s->vcs_grow_rva = RVA_NONE;
    s->vcs_has_growth = false;

    u32 failed = 0;
    char warn[200] = {};
    s->memmap_applied.count = 0;
    const Vec<UserRec>& mm = s->db.tables[UT_MEMMAP];
    for (u32 i = 0; i < mm.count; ++i) {
        char err[200];
        if (!db_apply_memmap_edit(&s->prog.img, &s->prog.arena, db_str(&s->db, mm.data[i].v0), err, sizeof(err))) {
            if (!failed) snprintf(warn, sizeof(warn), "memory map edit %u: %s", i, err);
            ++failed;
        }
        vec_push(&s->memmap_applied, mm.data[i]);
    }
    s->applied.count = 0;
    const Vec<UserRec>& pt = s->db.tables[UT_PATCH];
    for (u32 i = 0; i < pt.count; ++i) {
        if (pt.data[i].rva < s->prog.img.mem_size) {
            s->prog.img.mem[pt.data[i].rva] = (u8)pt.data[i].v0;
            vec_push(&s->applied, pt.data[i]);
        }
    }
    s->patch_version = s->db.version;
    s->vcs_orig_mem_size = s->prog.img.mem_size;

    char vcs_err[200] = {};
    if (!apply_vcs_to_image(s, vcs_err, sizeof(vcs_err)) && vcs_err[0]) {
        if (!failed) snprintf(warn, sizeof(warn), "patch history: %s", vcs_err);
        ++failed;
    }
    if (failed && !s->db.warning[0])
        snprintf(s->db.warning, sizeof(s->db.warning), "%s", warn);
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
    s->vcs_orig_mem_size = s->prog.img.mem_size;
    s->vcs_grow_rva = RVA_NONE;
    s->vcs_has_growth = false;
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
    crash_context_set("open_file", s->prog.path);
    crash_breadcrumb("session", "open %s", s->prog.path);
    start_worker(s);
    return true;
}

bool session_sync_vcs(Session* s) {
    if (!s || !s->loaded || s->vcs_version == s->db.vcs.version) return false;
    const u64 fp = vcs_effective_fingerprint(&s->db.vcs);
    if (fp == s->vcs_effective_hash) {
        s->vcs_version = s->db.vcs.version;
        return false;
    }
    emu_ui_doc_closing(s);
    session_stop_analysis(s);
    unapply_vcs_from_image(s);
    char err[256] = {};
    if (!apply_vcs_to_image(s, err, sizeof(err)) && err[0] && !s->db.warning[0])
        snprintf(s->db.warning, sizeof(s->db.warning), "patch history: %s", err);
    start_worker(s);
    return true;
}

bool session_sync_image(Session* s) {
    if (!s->loaded) return false;
    const bool db_changed = s->patch_version != s->db.version;
    const bool vcs_changed = s->vcs_version != s->db.vcs.version;
    if (!db_changed && !vcs_changed) return false;
    if (db_changed) {
        const Vec<UserRec>& mm = s->db.tables[UT_MEMMAP];
        if (mm.count != s->memmap_applied.count ||
            (mm.count && memcmp(mm.data, s->memmap_applied.data, mm.count * sizeof(UserRec)))) {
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
    }
    const Vec<UserRec>& want = s->db.tables[UT_PATCH];
    const bool ut_patch_changed = db_changed && (want.count != s->applied.count ||
        (want.count && memcmp(want.data, s->applied.data, want.count * sizeof(UserRec))));
    if (db_changed && !ut_patch_changed) s->patch_version = s->db.version;

    if (ut_patch_changed && vcs_changed) {
        emu_ui_doc_closing(s);
        session_stop_analysis(s);
        unapply_vcs_from_image(s);
        write_patches(s);
        char err[256] = {};
        if (!apply_vcs_to_image(s, err, sizeof(err)) && err[0] && !s->db.warning[0])
            snprintf(s->db.warning, sizeof(s->db.warning), "patch history: %s", err);
        start_worker(s);
        return true;
    }
    if (vcs_changed) return session_sync_vcs(s);
    if (ut_patch_changed) return session_sync_patches(s);
    return false;
}

bool session_sync_patches(Session* s) {
    if (!s->loaded || s->patch_version == s->db.version) return false;
    s->patch_version = s->db.version;
    const Vec<UserRec>& want = s->db.tables[UT_PATCH];
    if (want.count == s->applied.count && (!want.count || !memcmp(want.data, s->applied.data, want.count * sizeof(UserRec))))
        return false;
    session_stop_analysis(s);   // drain analysis worker, decomp_pool / find readers and reaper before mutating prog.img.mem
    if (s->vcs_applied.patches.count > 0 || s->vcs_has_growth) {
        emu_ui_doc_closing(s);
        unapply_vcs_from_image(s);
        write_patches(s);
        char err[256] = {};
        if (!apply_vcs_to_image(s, err, sizeof(err)) && err[0] && !s->db.warning[0])
            snprintf(s->db.warning, sizeof(s->db.warning), "patch history: %s", err);
    } else {
        write_patches(s);
    }
    start_worker(s);
    return true;
}

bool session_original_bytes(const Session* s, Rva rva, u8* out, u32 len) {
    if (!s || !s->loaded || !out) return false;
    const Image* img = &s->prog.img;
    if (rva > img->mem_size || len > img->mem_size - rva) return false;
    for (u32 i = 0; i < len; ++i) {
        const Rva cur = rva + i;
        u8 b = img->mem[cur];
        const u32 pi = patch_find(&s->vcs_applied, cur);
        if (pi != 0xFFFFFFFFu) {
            const Patch& p = s->vcs_applied.patches.data[pi];
            b = patch_old(&s->vcs_applied, p)[cur - p.rva];
        }
        u8 legacy_orig = 0;
        if (db_patch_original(&s->db, cur, &legacy_orig)) b = legacy_orig;
        out[i] = b;
    }
    return true;
}

static bool append_merged_patch(PatchSet* dst, Rva rva, const u8* orig_bytes, const u8* new_bytes, u32 len) {
    if (!len) return true;
    Patch* p = vec_push(&dst->patches);
    if (!p || !vec_reserve(&dst->bytes, dst->bytes.count + len * 2u)) return false;
    p->rva = rva;
    p->len = len;
    p->off = dst->bytes.count;
    memcpy(dst->bytes.data + dst->bytes.count, orig_bytes, len);
    dst->bytes.count += len;
    memcpy(dst->bytes.data + dst->bytes.count, new_bytes, len);
    dst->bytes.count += len;
    return true;
}

bool session_export_patched_binary(const Session* s, const wchar_t* path, char* err, u32 err_cap, char* warn, u32 warn_cap) {
    if (err && err_cap) err[0] = 0;
    if (warn && warn_cap) warn[0] = 0;
    if (!s || !s->loaded || !path || !path[0]) {
        if (err && err_cap) snprintf(err, err_cap, "no file loaded");
        return false;
    }
    const Vec<UserRec>& legacy = s->db.tables[UT_PATCH];
    if (legacy.count == 0) {
        return grow_write_file(&s->vcs_applied, &s->prog.img, s->prog.file.data, s->prog.file.size,
                               s->vcs_grow_rva, s->vcs_grow_sec.data, s->vcs_grow_sec.count,
                               s->vcs_grow_rw.data, s->vcs_grow_rw.count, s->vcs_relocs.data, s->vcs_relocs.count, path, err, err_cap, warn, warn_cap);
    }

    // Merge legacy UT_PATCH records with s->vcs_applied (VCS takes precedence on overlapping RVAs)
    // without comparing against s->prog.img.mem (which already holds patched bytes).
    PatchSet merged = {};
    bool ok = true;
    u32 ti = 0, vi = 0;
    while (ok && (ti < legacy.count || vi < s->vcs_applied.patches.count)) {
        while (ti < legacy.count && patch_find(&s->vcs_applied, legacy.data[ti].rva) != 0xFFFFFFFFu) ++ti;
        const bool have_t = ti < legacy.count;
        const bool have_v = vi < s->vcs_applied.patches.count;
        if (!have_t && !have_v) break;
        if (have_v && (!have_t || s->vcs_applied.patches.data[vi].rva < legacy.data[ti].rva)) {
            const Patch& vp = s->vcs_applied.patches.data[vi++];
            ok = append_merged_patch(&merged, vp.rva, patch_old(&s->vcs_applied, vp), patch_new(&s->vcs_applied, vp), vp.len);
        } else {
            u32 n = 1;
            while (ti + n < legacy.count &&
                   legacy.data[ti + n].rva == legacy.data[ti].rva + n &&
                   patch_find(&s->vcs_applied, legacy.data[ti + n].rva) == 0xFFFFFFFFu) {
                ++n;
            }
            Patch* p = vec_push(&merged.patches);
            if (!p || !vec_reserve(&merged.bytes, merged.bytes.count + n * 2u)) {
                ok = false;
                break;
            }
            p->rva = legacy.data[ti].rva;
            p->len = n;
            p->off = merged.bytes.count;
            for (u32 k = 0; k < n; ++k) merged.bytes.data[merged.bytes.count++] = (u8)legacy.data[ti + k].v1;
            for (u32 k = 0; k < n; ++k) merged.bytes.data[merged.bytes.count++] = (u8)legacy.data[ti + k].v0;
            ti += n;
        }
    }
    if (!ok) {
        if (err && err_cap) snprintf(err, err_cap, "out of memory");
        patch_free(&merged);
        return false;
    }
    ok = grow_write_file(&merged, &s->prog.img, s->prog.file.data, s->prog.file.size,
                         s->vcs_grow_rva, s->vcs_grow_sec.data, s->vcs_grow_sec.count,
                         s->vcs_grow_rw.data, s->vcs_grow_rw.count, s->vcs_relocs.data, s->vcs_relocs.count, path, err, err_cap, warn, warn_cap);
    patch_free(&merged);
    return ok;
}

bool session_save_patched_binary(Session* s, char* err, u32 err_cap, char* warn, u32 warn_cap) {
    if (err && err_cap) err[0] = 0;
    if (warn && warn_cap) warn[0] = 0;
    if (!s || !s->loaded) {
        if (err && err_cap) snprintf(err, err_cap, "no file loaded");
        return false;
    }
    if (!s->db.vcs.output_path[0]) {
        if (err && err_cap) snprintf(err, err_cap, "no patched output path configured");
        return false;
    }
    wchar_t wpath[1024];
    if (!wide_from_utf8(wpath, ARRAY_COUNT(wpath), s->db.vcs.output_path)) {
        if (err && err_cap) snprintf(err, err_cap, "invalid patched output path");
        return false;
    }
    if (!session_export_patched_binary(s, wpath, err, err_cap, warn, warn_cap)) return false;
    s->db.vcs.binary_dirty = false;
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
    patch_free(&s->vcs_applied);
    vec_free(&s->vcs_grow_sec);
    vec_free(&s->vcs_grow_rw);
    vec_free(&s->vcs_relocs);
    s->patch_version = 0;
    s->vcs_version = 0;
    s->vcs_orig_mem_size = 0;
    s->vcs_has_growth = false;
    s->vcs_grow_rva = RVA_NONE;
    s->vcs_effective_hash = 0;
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
    crash_breadcrumb("session", "destroy_async %s", s->prog.path);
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
    crash_breadcrumb("session", "adopt gen=%u preview=%u %s", s->generation, g->preview_stage, s->prog.path);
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
