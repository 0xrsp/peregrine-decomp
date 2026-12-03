#pragma once
// Shared background decompile pool for the GUI (clisting_view, decomp_ui, find, status bar).
//
// Worker threads decompile functions off the UI thread. Each open analysis gets a DcPoolStore holding:
// - chunk-compressed compact rendered C text (app/decomp_text.h, bounded by dynamic RAM budget with LRU eviction), and
// - full DecompOut tokens/lines/var_keys (for C listing, Decompiler panel, hover preview, bounded by dynamic LRU).
//
// When the compact C-text / RAM budget is full and Ctrl+F C-mode has an active query, workers keep decompiling uncached
// functions in streaming mode — scanning each function against the active query on the worker thread and emitting
// matching lines without retaining full function text — so Ctrl+F always searches 100% of functions.
//
// Scheduling has two speeds:
// - Max speed (all workers, BELOW_NORMAL priority): while there are pending priority ("hot") functions — cursor, hover
//   preview, visible screen, functions within a few scroll screens, and clickable functions on screen — OR while Ctrl+F
//   C-mode is open on a finished analysis. During preview / in-progress analysis, only hot functions decompile.
// - Background (half the logical CPUs up to 8 workers, LOWEST priority): when idle of hot work and Ctrl+F is closed,
//   decompiles the remaining functions of the active session's final analysis in the background without starving the UI.
//
// Guarded by the GUI database lock (ui_db_lock, held by the UI thread throughout each frame), so pointers returned
// to the UI thread stay valid for the rest of the frame.
#include "app/decomp_text.h"
#include "app/find_text.h"
#include "app/session.h"
#include "decomp/decomp.h"

enum DcPoolPrio : u8 {
    DCPRIO_IMMEDIATE = 0,       // hover preview, active Decompiler / IL panel, cursor function
    DCPRIO_VISIBLE   = 1,       // functions visible on screen in a listing
    DCPRIO_NEAR      = 2,       // functions within a few scroll screens of a listing
    DCPRIO_CLICKABLE = 3,       // clickable function references visible on screen
    DCPRIO_COUNT
};

enum DcPoolState : u8 { DPS_TODO, DPS_RUNNING, DPS_DONE, DPS_FAILED };

struct DcPoolStatus {
    u32 done;                   // functions with cached compact C text
    u32 streamed;               // uncached functions searched via streaming for the active query
    u32 failed;                 // functions that failed decompilation
    u32 total;                  // total functions in the analysis
    u32 hot_pending;            // prioritized functions still waiting / running
    u32 active_workers;         // workers currently decompiling
    u32 worker_limit;           // current active worker cap derived from RAM limit
    u32 unloaded;               // total distant functions unloaded to stay within RAM budget
    u64 text_bytes;             // compressed compact C text kept across all open analyses
    u64 text_raw_bytes;         // uncompressed size of kept compact C text
    u64 out_bytes;              // full DecompOut kept across all open analyses
    u64 text_budget;            // current dynamic compact C text budget
    u64 out_budget;             // current dynamic full DecompOut budget
    f64 wall_sec;               // total wall time spent actively decompiling this analysis
    f64 cpu_sec;                // total worker CPU time spent decompiling this analysis
    bool max_speed;             // currently running in max-speed mode (hot work or Ctrl+F)
    bool full;                  // stopped at dynamic RAM/text budget limit
    bool streaming;             // currently streaming search past RAM/text budget limit
    bool preview;               // active analysis is a preview generation (background sweep deferred)
};

// A match found while streaming an uncached function past the RAM/text budget.
struct DcPoolStreamHit {
    u32 func;
    u32 line;
    Rva rva;
    u32 text_off;               // offset in the companion `text` buffer passed to decomp_pool_store_take_stream_hits
    u32 text_len;
};

struct DcPoolStore;

// ---- frame lifecycle (UI thread) ----
void decomp_pool_frame_begin(Session* active, Rva cursor);
void decomp_pool_frame_end();

// Hints collected during the frame (UI thread, cheap, deduplicated at frame_end).
void decomp_pool_hint(const Session* s, u32 func, u8 prio);
void decomp_pool_hint_rva(const Session* s, Rva rva, u8 prio);
// Requests IL (Lifted / SSA / Final) for `func` (IL panel open); priority 0.
void decomp_pool_request_il(const Session* s, u32 func);

// Ctrl+F find bar state: while C-mode find is open, the pool runs all functions of `s` at max speed starting near `near_rva`.
void decomp_pool_set_find(Session* s, bool open, Rva near_rva);
// Sets or clears the active C-mode search query for streaming search past the RAM/text budget.
void decomp_pool_set_find_query(Session* s, const FindQuery* q);
// Pauses or resumes background decompile sweep (used while non-C listing search is actively scanning).
void decomp_pool_set_paused(bool paused);

// ---- reading results (UI thread, valid for the current frame) ----
// Interactive DecompOut for function `func`, or null if not cached (or failed). Updates LRU timestamp.
const DecompOut* decomp_pool_get_out(const Session* s, u32 func, u32* out_key = nullptr, bool* has_il = nullptr, u32* il_key = nullptr);
// Same without touching LRU (for bulk sync in clisting_view).
const DecompOut* decomp_pool_peek_out(const Session* s, u32 func, u32* out_key = nullptr);
u8 decomp_pool_func_state(const Session* s, u32 func);
u32 decomp_pool_out_gen(const Session* s);
const u32* decomp_pool_out_events(const Session* s, u32* count);

// ---- compact C text access for find.cpp (caller holds ui_db_lock / ui_db_lock_bg / ui_db_lock_shared) ----
DcPoolStore* decomp_pool_store(Session* s);
DcPoolStore* decomp_pool_store_of(const Analysis* an);
u32 decomp_pool_store_count(const DcPoolStore* st);
const u32* decomp_pool_store_order(const DcPoolStore* st, u32* count);
void decomp_pool_store_reset_order(DcPoolStore* st);
void decomp_pool_store_clear_order(DcPoolStore* st);
const DcTextStore* decomp_pool_store_text_store(const DcPoolStore* st);
// Checks up to `until` (timer_now() deadline) of functions whose user names/comments changed after a db edit.
// Re-renders from cached DecompOut when present, else re-queues. Returns true while more remain.
bool decomp_pool_store_sync(DcPoolStore* st, f64 until);
bool decomp_pool_store_sync_pending(const DcPoolStore* st);
// Parallel readers under ui_db_lock_shared must pass a thread-private `cache`; exclusive/UI callers may pass null.
bool decomp_pool_store_chunk_may_match(const DcPoolStore* st, u32 func, const FindQuery* q, u64 qhash,
                                       DcTextCache* cache);
bool decomp_pool_store_text(const DcPoolStore* st, u32 func, const DcPoolLine** lines, u32* line_count,
                            const char** text, DcTextCache* cache = nullptr);
bool decomp_pool_store_has_stream_hits(const DcPoolStore* st);
void decomp_pool_store_take_stream_hits(DcPoolStore* st, Vec<DcPoolStreamHit>* hits, Vec<char>* text, u32* more);

// ---- status / sync / lifecycle ----
DcPoolStatus decomp_pool_status(const Session* s);
bool decomp_pool_busy();                        // active session is still decompiling (for UI frame refresh)
bool decomp_pool_c_busy(const Analysis* an);    // `an` still has unfinished functions or pending sync (for find_busy)
void decomp_pool_wait_cv(u32 ms);               // wait on the pool's CV under ui_db_lock_bg (for find.cpp scan_thread)
void decomp_pool_wake();                        // wake pool and scan waiters under ui_db_lock
DcPoolStore* decomp_pool_detach(const Analysis* a);     // UI thread, O(1): detaches store without waiting or freeing
void decomp_pool_wait_unused(const Analysis* a);        // background thread: waits until no worker holds `a`
void decomp_pool_free_detached(DcPoolStore* st);        // background thread, no lock: frees a detached store
void decomp_pool_on_budget_changed();           // called when RAM limit or unload setting changes; enforces budget & wakes/trims workers
u32 decomp_pool_trim_distant();                 // immediately unloads all non-near-view DecompOut & compact C text; returns count unloaded
void decomp_pool_before_free(const Analysis* a);
void decomp_pool_shutdown();
const char* decomp_pool_state();                // dev script state string
