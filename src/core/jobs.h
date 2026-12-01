#pragma once
// Minimal fork / join for independent analysis passes (DESIGN.md §6.4): one Win32 thread per job, started and joined
// explicitly. A job only touches data no other running code writes; arenas are not shared between jobs.
#include "core/types.h"

struct Job {
    void (*fn)(void* arg);
    void* arg;
    void* thread;           // HANDLE; null when the job ran inline (thread creation failed or jobs are off)
};

// Starts `fn(arg)` on a new thread (inline when that fails or PG_NO_JOBS is set in the environment).
void job_start(Job* j, void (*fn)(void* arg), void* arg);
// Waits for the job to finish (no-op for an inline job).
void job_wait(Job* j);
// Threads worth splitting data-parallel work over (logical processors, at most `cap`; 1 when jobs are off).
u32 job_threads(u32 cap);
