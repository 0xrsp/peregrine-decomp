#pragma once
// Minimal fork / join for independent analysis passes (DESIGN.md §6.4): each job runs on a worker thread of its own,
// started and joined explicitly (workers are reused, so thread_local state outlives a job). A job only touches data
// no other running code writes; arenas are not shared between jobs. Every started job must be waited for.
#include "core/types.h"

struct Job {
    void (*fn)(void* arg);
    void* arg;
    void* thread;           // its worker; null when the job ran inline (no thread could be started or jobs are off)
};

// Starts `fn(arg)` on a worker (inline when none can be started or PG_NO_JOBS is set in the environment).
void job_start(Job* j, void (*fn)(void* arg), void* arg);
// Same, without RAM-budget analysis concurrency throttling (for near-zero-memory search scans).
void job_start_raw(Job* j, void (*fn)(void* arg), void* arg);
// Waits for the job to finish (no-op for an inline job).
void job_wait(Job* j);
// Threads worth splitting data-parallel work over (logical processors, at most `cap`; 1 when jobs are off).
u32 job_threads(u32 cap);
// Same, without RAM-budget analysis concurrency throttling.
u32 job_threads_raw(u32 cap);

// Data-parallel loop: fn(arg, lo, hi) over [0, n) in blocks of `block` items, on up to job_threads(cap) workers (the
// caller's thread is one of them). Blocks go out in order; fn must only write what its own range owns.
void job_for(u32 n, u32 block, u32 cap, void (*fn)(void* arg, u32 lo, u32 hi), void* arg);
template <class F> void job_for(u32 n, u32 block, u32 cap, const F& f) {
    job_for(n, block, cap, [](void* p, u32 lo, u32 hi) { (*(const F*)p)(lo, hi); }, (void*)&f);
}
