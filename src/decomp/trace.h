#pragma once
// Speculative decompilation (trace.cpp, par.cpp): worker threads decompile functions ahead of the main thread and
// record every answer they got from the decompiler's shared state (callee summaries, the interprocedural type cache,
// inlining bodies) together with every write they made to it. The main thread replays such a trace against its own
// state in order: when every answer is the same, the run would have been the same, so its output is taken as is;
// at the first different answer the function is decompiled again, fed the answers before that point. The output is
// the one of the sequential run by construction. Internal to decomp/.
#include "decomp/internal.h"
#include <atomic>

constexpr u32 IPT_MAX_INSNS = 600;          // larger functions are not decompiled just for their types
constexpr u32 IPT_MAX_CALLERS = 3;

// Release / acquire on the fields workers read while the main thread publishes them (write-once data).
template <class T> inline void dc_publish(T* p, T v) { __atomic_store_n(p, v, __ATOMIC_RELEASE); }
template <class T> inline T dc_observe(const T* p) { return __atomic_load_n(p, __ATOMIC_ACQUIRE); }

// What a decompilation is for (Decompiler.tr_kind, set by whoever starts it): part of its key in a trace.
enum DcRunKind : u8 { DRK_FUNCLET, DRK_TOP, DRK_INFER, DRK_BODY };
enum DcTraceMode : u8 { DTM_OFF, DTM_RECORD, DTM_REPLAY };

enum DcEvKind : u8 {
    DEV_SUM,                        // decomp_summary(func) at the top level; a = DcTrace.sums index, NONE = null
    DEV_PARAM,                      // decomp_inferred_param(func, k); a = text (DcTrace.pool offset)
    DEV_RET,                        // decomp_inferred_ret(func); a = text
    DEV_BODY,                       // decomp_inline_body(func); a = DcTrace.bodies index, NONE = null
    DEV_RUN,                        // nested decompilation whose output is used (funclet); a = node
    DEV_REC_PARAM,                  // decomp_types_record: parameter k's text
    DEV_REC_RET,                    // ... the return type text
    DEV_REC_DONE,                   // ... the function's types are settled (state 2)
    DEV_REC_ARG,                    // decomp_types_record_arg(func, k, text)
};

struct DcEvent {
    u8 kind, k;
    u32 func;
    u32 a;
    u32 next;                       // next event of the same node (NONE = last)
};

// One decompile_function run inside a trace (the top-level one and the nested ones it started).
struct DcNode {
    u32 func, flags;
    u8 kind, nest, no_structs, inline_mode;
    u8 done;                        // finished (the run reached its end)
    u8 used;                        // replay: already matched
    u8 failed;                      // replay: the live run of this funclet failed (fed to the re-run as such)
    u8 remade;                      // record: made again after a memo of the same key gave other answers
    u32 first, last;                // its events (DcTrace.ev, linked by next)
    u32 gen;                        // record: summary queries seen in this node (DcTrace.seen)
    u32 pir_ev_remade;              // record: last event before memo PIR when re-running a failed memo (NONE = before first)
    DecompOut out;                  // DRK_FUNCLET / DRK_BODY: the output the caller uses
};

// Scratch PIR snapshot kept per active DRK_INFER nesting level (1..2) on worker traces; published into memo arenas.
struct DcPirSnap {
    PirFunc pir;
    Vec<u32> pir_names;
    u32 node;                       // DcTrace.nodes index owning this snapshot (NONE = empty)
    u32 pir_ev;                     // last event in that node before PIR was saved (NONE = none)
    bool has_pir;
};

// A type cache entry a worker's view took from the main thread's cache (decomp_types_view_reads).
struct DcTypeRead {
    u32 func;
    u64 hash;                       // of what the entry held
};

struct DcTrace {
    u32 func;                       // the top-level function
    bool bad;                       // incomplete (out of memory, a run that failed): not replayed
    Vec<DcNode> nodes;
    Vec<DcEvent> ev;
    Vec<char> pool;                 // texts (offset 0 = "")
    Vec<FuncSummary> sums;
    Vec<const DcInlineBody*> bodies;
    Vec<DcInlineBody*> owned;       // bodies made by this run (freed with the trace)
    Vec<char> text;                 // the top-level C text (NUL-terminated)
    Vec<DcTypeRead> reads;          // type cache entries taken from the main thread's (decomp_types_view_reads)
    u32 since;                      // tick of the first function the main thread had not finished when this started
    u32 redone;                     // times speculated again because it got out of date
    PirFunc pir;                    // the top-level run's (or published memo's) PIR before the emitter (has_pir)
    Vec<u32> pir_names;             // its intrinsic names (pool offsets)
    u32 pir_ev;                     // the last event before it was taken (NONE: none)
    bool has_pir;
    DcPirSnap* infer_pir;           // record only: 2 scratch PIR snapshots for active DRK_INFER nest 1 / 2 (null on memos)
    u32* seen;                      // record: per function, the node gen that recorded its summary (the worker's)
    u32* gen;                       // record: the worker's node counter
    u32 replayed, refed, memo_taken;    // replay statistics: nodes adopted, re-runs fed, memos adopted
};

void dc_trace_clear(DcTrace* t);
void dc_trace_free(DcTrace* t);

// decomp_function: 1 when a speculated run was adopted (its output, when the caller needs one, is in `out`), -1 when
// the adopted outcome is a failure, 0: decompile (live, or fed with the answers before the first different one).
int dc_trace_enter(Decompiler* d, u32 func, u32 flags, DecompOut* out);
void dc_trace_leave(Decompiler* d, const DecompOut* out);
// The PIR before the emitter: kept by the top-level run (record); taken by a re-run whose answers were the same up to
// there (replay), instead of lifting and optimizing again. True when taken.
void dc_trace_pir_save(Decompiler* d, const PirFunc* f, u32 flags);
bool dc_trace_pir_load(Decompiler* d, PirFunc* f);
// decomp_free of a decompiler that recorded: a run that did not finish makes the trace unusable.
void dc_trace_drop(Decompiler* d);

// The queries (d->tr set). Text answers: the fed one of a re-run, else null (ask live, then dc_trace_text).
const char* dc_trace_fed_text(Decompiler* d, u8 kind, u32 func, u32 k);
void dc_trace_text(Decompiler* d, u8 kind, u32 func, u32 k, const char* text);
const FuncSummary* dc_trace_summary(Decompiler* d, const FuncSummary* s, u32 func);
void dc_trace_body(Decompiler* d, u32 func, const DcInlineBody* b, bool made_here);

// ---- shared summary results (calls.cpp) ----
// A summary is a function of the analysis and of the answers its computation got for the callees it asked about, in
// order. Workers publish each summary they compute with those answers; a decompiler that needs the summary asks the
// same callees of its own table and takes the result when every answer is the same.
struct DcSumDep {
    u32 func;
    u8 code;                        // 0 = null, 1 = in progress, 2 = done (then `s` is the answer)
    FuncSummary s;
};
struct DcSumShared {
    FuncSummary s;
    u32 ndeps;
    DcSumDep deps[1];
};
// Per root decompiler family: the main thread's table (workers copy finished entries from it), the shared summary
// results, and memos: type inference runs (nested, DRK_INFER) any decompiler may replay instead of decompiling.
struct DcSumSpec {
    const FuncSummary* base;        // the main thread's summaries (null on the main thread)
    DcSumShared** shared;           // per function (atomic publication)
    u32 count;
    DcTrace** memo;                 // per function and nesting level 1 / 2 (func * 2 + nest - 1): a trace of one node
    std::atomic<u8>* infer_claim;   // per function and nesting level 1 / 2: 1 = claimed by a worker for pre-speculation
    Arena* arena;                   // where this thread's memos and shared results live (until the end of the run)
};
void dc_memo_free_all(DcSumSpec* sp);
void dc_sum_shared_free(DcSumSpec* s);
void dc_sum_rec_free(Decompiler* d);            // root decompiler (decomp_free)

// Single-function speculative multi-threaded callee type decompilation (par.cpp).
struct DcCalleeSpec;
DcCalleeSpec* decomp_speculate_callees(Decompiler* d, u32 func);
void decomp_speculate_callees_end(Decompiler* d, DcCalleeSpec* cs);

// ---- speculative views of the type cache (ipt.cpp) ----
// A worker's DecompTypeCache over the main thread's: reads copy entries from it, writes stay in the view (for the
// current function). Inlining bodies the view makes go into `spec` (any worker takes them from there).
DecompTypeCache* decomp_types_view_new(DecompTypeCache* base, DecompTypeCache* spec);
void decomp_types_view_reset(DecompTypeCache* v);           // after each function: forgets the view's own entries
// The entries the view took from its base in the current function.
const DcTypeRead* decomp_types_view_reads(const DecompTypeCache* v, u32* n);
// The main thread's cache notes which entries each of its functions touches (tick = that function's number + 1).
bool decomp_types_track(DecompTypeCache* c, u32 tick);
// Some entry of `reads` changed by a function with a tick >= `since` (a guess made before then is out of date).
bool decomp_types_view_stale(const DecompTypeCache* base, const DcTypeRead* reads, u32 n, u32 since);
// Raw cache operations for the replay (no trace events).
void dc_types_apply(Decompiler* d, const DcEvent* e, const char* text);
// Inlining bodies of the cache (inline.cpp): get / put one slot. The view keeps its own bodies in `own` (taken by
// the trace at the end of the run).
const DcInlineBody* dc_types_body(DecompTypeCache* c, u32 func, u32 key);
// True when the cache keeps `*bp` (else the caller's trace owns it). On a shared cache, adopts an existing entry if
// another thread published first, freeing the duplicate and updating `*bp`.
bool dc_types_body_put(DecompTypeCache* c, u32 func, DcInlineBody** bp);
// Bodies made with other options (another command before this one) are dropped before workers start.
void dc_types_body_purge(DecompTypeCache* c, u32 key);
bool decomp_types_is_done(const DecompTypeCache* c, u32 func);
bool decomp_types_is_shared(const DecompTypeCache* c);

bool dc_out_equal(const DecompOut* a, const DecompOut* b);
bool dc_out_copy(DecompOut* dst, const DecompOut* src);
bool dc_body_equal(const DcInlineBody* a, const DcInlineBody* b);
