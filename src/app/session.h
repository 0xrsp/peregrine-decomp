#pragma once
// One open file in the GUI: its program, database (user edits, .pgdb) and analysis generations (DESIGN.md §6.4).
// Auto-analysis and the listing line index run on a worker thread into a fresh generation; the UI thread adopts it
// between frames (session_poll), so drawing never takes a lock. With the UI as the only reader, the old generation
// can be freed at that point. Several sessions can be open at once (one per file tab).
//
// Each session has a command context (api/api.h, source GUI) over its program + database: the palette, the edit
// keys and MCP clients of the GUI's pipe all run commands through it on the UI thread. Edits that change functions
// or defines restart the worker with the database's analysis options (ctx.reanalyze).
#include "analysis/analysis.h"
#include "api/api.h"
#include "app/listing.h"
#include "export/grow.h"
#include "export/patch.h"

struct Generation {                     // everything one analysis run produced
    Analysis an;
    ListingIndex lix;
    f64 analysis_ms, index_ms;
    u32 preview_stage;                  // APV_NONE (0) = final, APV_ROUND1 / APV_CORE = partial preview
};

struct Session {
    Program prog;
    bool loaded;
    Analysis* an;                       // current generation (UI thread only); null until the first one is ready
    ListingIndex* lix;                  // its listing line index (lix->db = &db once adopted)
    Generation* gen;
    u32 generation;                     // unique over all sessions, bumped on every adoption (views cache by it)
    Database db;                        // user edits
    CmdCtx ctx;                         // command context over prog / an / db (source GUI)
    DbAnalysisOpts opts;                // the running worker's analysis options (owned until it is done)
    LoadOptions load;                   // how the file was loaded (Open as..., container member)
    char member[512];                   // load.member points here ("" = none)
    Vec<UserRec> applied;               // patch records currently written into prog.img.mem
    Vec<UserRec> memmap_applied;        // memory map edits the image was built with
    u32 patch_version;                  // db.version the patches were synced at
    u32 vcs_version;                    // db.vcs.version the VCS patches were synced at
    u32 vcs_orig_mem_size;              // prog.img.mem_size before any patch area growth
    bool vcs_has_growth;                // patch area segments are currently appended to prog.img
    u64 vcs_effective_hash;             // fingerprint of enabled VCS changes currently applied
    PatchSet vcs_applied;               // effective in-place/trampoline patches over unmodified original bytes
    Rva vcs_grow_rva;                   // RVA_NONE if no active growth
    Vec<u8> vcs_grow_sec;               // effective grown area payload (.pgpatch / .pgdata)
    Vec<GrowSpan> vcs_grow_rw;          // its writable (.pgdata) spans
    Vec<GrowReloc> vcs_relocs;          // effective PE ASLR base relocations
    Vec<Rva> expanded;                  // typed data items whose fields the listing shows (lix->expanded)
    AnalysisProgress progress;
    std::atomic<bool> indexing;         // the worker is building the listing index
    std::atomic<Generation*> ready;     // published by the worker
    void* worker;                       // HANDLE
    f64 started;                        // timer_now() when the analysis started
    f64 analysis_ms;                    // wall time of the last finished analysis (incl. the index)
};

// Resources detached from UI caches / worker pools on the UI thread, to be awaited and freed on the reaper thread.
struct SessionDetached {
    const Analysis* an;                 // analysis whose background pool readers must finish before freeing
    void* pool_store;                   // detached DcPoolStore*
    void* clisting;                     // detached CDoc buffers (clisting_view)
    void* cmd_types;                    // detached DecompTypeCache* (cmds_decomp)
};

// Called on the UI thread to immediately detach UI caches / pool stores referencing `a` (and optionally `closing`)
// without blocking or freeing large buffers.
extern void (*g_detach_analysis)(const Analysis* a, const Session* closing, SessionDetached* out);
// Called off the UI thread (without the UI database lock held) to wait for background readers and free detached buffers.
extern void (*g_free_detached)(SessionDetached* d);
// Temporarily releases / reacquires the UI database lock when the UI thread must wait for the background reaper.
extern bool (*g_ui_db_unlock_if_held)();
extern void (*g_ui_db_relock)();

// The command hooks (api/ui_hooks.h) over the GUI's tabs, cursor and panels (gui_hooks.cpp): CmdCtx.ui of every
// session's context and of the MCP host's no-file context.
CmdUi* gui_cmd_ui();

void session_init(void* notify_hwnd);   // the worker posts WM_NULL to this window when it finishes
void session_notify();                  // wakes the UI thread (WM_NULL)
Session* session_create();              // zeroed, not loaded
void session_destroy(Session* s);       // closes and frees synchronously (does not save)
// Detaches UI references immediately and finishes worker cancellation / pool wait / memory freeing on a background
// reaper thread. With `save_cache`, writes <db_path>.pgcache for a final generation before freeing it.
void session_destroy_async(Session* s, bool save_cache = false);
void session_reaper_drain();            // waits until all queued background teardowns complete
void session_reaper_shutdown();         // drains and stops the background reaper thread (app shutdown)
void session_reaper_flush_saves();      // fast app exit: finishes pending .pgcache writes without waiting for frees
// Opens `path` (a binary) and its database: `db_path` when given, else <path>.pgdb (a container member:
// <path>#<member>.pgdb) when it exists. `opts` (may be null): format / arch / base / entry / member.
bool session_open(Session* s, const wchar_t* path, const char* db_path, const LoadOptions* opts, char* err, u32 err_cap);
// Writes the database's byte patches into the image (restoring removed ones) and re-runs the analysis when they
// changed. Call when db.version changed (cheap otherwise). True when the bytes changed.
bool session_sync_patches(Session* s);
// Replays enabled PatchVcs changes (including .pgpatch growth) into the image and re-runs analysis when they
// changed. Called automatically by session_sync_image. True when the image changed.
bool session_sync_vcs(Session* s);
// Same for memory map edits (UT_MEMMAP): when they changed, the program is reopened and every edit replayed, then the
// analysis re-runs. Includes session_sync_patches and session_sync_vcs. Call every frame (cheap when unchanged).
bool session_sync_image(Session* s);
// Reads unmodified source-binary bytes for [rva, rva + len) (reversing applied VCS and legacy UT_PATCH edits).
bool session_original_bytes(const Session* s, Rva rva, u8* out, u32 len);
// Exports the patched (and optionally grown) binary to `path` (merging legacy UT_PATCH and PatchVcs).
bool session_export_patched_binary(const Session* s, const wchar_t* path, char* err, u32 err_cap, char* warn, u32 warn_cap);
// Writes the patched binary to `s->db.vcs.output_path` and clears `s->db.vcs.binary_dirty` on success.
bool session_save_patched_binary(Session* s, char* err, u32 err_cap, char* warn, u32 warn_cap);
// The image itself changed (memory map edits): drops the current generation (its Rvas may be stale) and re-analyses.
void session_image_changed(Session* s);
void session_stop_analysis(Session* s);     // stops the worker and drops the generation (before editing the image)
void session_close(Session* s);
bool session_reanalyze(Session* s);     // restart the worker with the database's analysis options
bool session_save(Session* s, char* err, u32 err_cap);     // database to ctx.db_path
bool session_poll(Session* s);          // between frames: adopts a finished or preview generation; true when adopted
bool session_busy(const Session* s);    // analysis running
bool session_is_preview(const Session* s);  // current generation is a partial preview while analysis continues
f32 session_progress(const Session* s); // 0..1 estimate for the status bar
const char* session_phase(const Session* s);
