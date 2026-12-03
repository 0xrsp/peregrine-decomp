#pragma once
// Global RAM budget and process memory monitor (DESIGN.md §6.4, §12).
//
// When enabled (limit_gb in [RAM_LIMIT_MIN_GB, RAM_LIMIT_MAX_GB]), derives dynamic memory budgets and concurrency
// caps for analysis (core/jobs.cpp), search (find.cpp, search/insn.cpp), and the GUI decompile pool
// (app/decomp_pool.cpp), aiming to keep total process RAM near the configured limit while allowing distant
// decompiled functions to be unloaded.
//
// When unset (limit_gb == 0, default in CLI and tests), concurrency is unconstrained beyond logical CPU count.
#include "core/types.h"

constexpr u32 RAM_LIMIT_MIN_GB = 1;
constexpr u32 RAM_LIMIT_MAX_GB = 64;

struct RamUsage {
    u64 working_set;            // PROCESS_MEMORY_COUNTERS_EX.WorkingSetSize
    u64 private_bytes;          // PROCESS_MEMORY_COUNTERS_EX.PrivateUsage (committed private bytes)
    u64 peak_working_set;       // PROCESS_MEMORY_COUNTERS_EX.PeakWorkingSetSize
    u64 total_phys;             // GlobalMemoryStatusEx.ullTotalPhys
    u64 avail_phys;             // GlobalMemoryStatusEx.ullAvailPhys
};

struct RamBudgets {
    u32 limit_gb;               // configured limit in GiB (clamped to [1, 64] when active)
    u64 limit_bytes;            // limit_gb * GiB
    u64 effective_limit_bytes;  // active ceiling (<= limit_bytes; lowered invisibly when sys_low_ram is true)
    u64 proc_bytes;             // live process footprint: max(working_set, private_bytes)
    u64 target_bytes;           // soft process RAM ceiling (effective_limit_bytes minus safety margin)
    u64 sweep_stop_bytes;       // stop background decompile sweep above this (hysteresis below target_bytes)
    u64 text_budget;            // max compact C text bytes for decomp_pool
    u64 out_budget;             // max full DecompOut bytes for decomp_pool
    u64 worker_code_budget;     // per-worker x86 code cache budget
    u64 sys_reserve_bytes;      // system-wide free-RAM safety floor
    u32 analysis_threads;       // max concurrent threads for analysis / core/jobs.cpp
    u32 search_threads;         // max concurrent threads for Ctrl+F and instruction search
    u32 decomp_workers;         // max concurrent workers for decomp_pool in max-speed mode
    bool sys_low_ram;           // true when system available RAM is below the safety floor (invisible cap active)
};

// Smart default for the GUI based on installed physical RAM (half of physical RAM, clamped to [2, 32] GiB; 4 fallback).
u32 ram_budget_default_gb();

// Global RAM limit in GiB: 0 = disabled (auto / unconstrained), else clamped to [RAM_LIMIT_MIN_GB, RAM_LIMIT_MAX_GB].
void ram_budget_set_gb(u32 gb);
u32 ram_budget_get_gb();

// Whether the decompile pool may unload distant (non-near-view) decompiled functions to stay near the RAM limit.
void ram_budget_set_unload_distant(bool enable);
bool ram_budget_unload_distant();

// Samples current process and system memory via K32GetProcessMemoryInfo / GlobalMemoryStatusEx.
// Cached for ~200 ms unless `force` is true.
RamUsage ram_budget_sample(bool force = false);

// Pure budget calculation (deterministic, testable without OS calls).
// When total_phys > 0, also applies the system low-RAM guard with hysteresis (prev_low_ram).
RamBudgets ram_budget_compute_for(u32 limit_gb, u32 cpus, u64 proc_bytes, u64 pool_text_bytes, u64 pool_out_bytes,
                                  u64 total_phys = 0, u64 avail_phys = 0, bool prev_low_ram = false);

// Computes live budgets from current global limit, logical CPUs, and sampled process / system memory.
// If global limit is 0 (unset), uses ram_budget_default_gb() for the returned struct's sizes.
RamBudgets ram_budget_compute(u64 pool_text_bytes, u64 pool_out_bytes, bool force_sample = false);

// True when the live system low-RAM guard is currently active.
bool ram_budget_sys_low_ram();

// Fast concurrency queries used by hot subsystems.
// Returns 0 when the global RAM limit is unset (CLI/tests: no extra cap beyond CPU count).
u32 ram_budget_analysis_threads();
// Always returns >= 1 (uses logical CPUs capped at 16 when unset).
u32 ram_budget_search_threads();
u32 ram_budget_decomp_workers();

// Log2 slider mapping for integer GiB in [RAM_LIMIT_MIN_GB, RAM_LIMIT_MAX_GB] <-> [0.0f, 1.0f].
f32 ram_gb_to_slider(u32 gb);
u32 ram_slider_to_gb(f32 t);
