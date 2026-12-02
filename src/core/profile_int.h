#pragma once
// Raw samples handed from the sampler (profile.cpp) to the report (profile_report.cpp).
#include "core/arena.h"

constexpr u32 PROF_MAX_FRAMES = 512;
constexpr u32 PROF_MAX_PHASES = 64;
constexpr u32 PROF_MAX_COUNTERS = 64;

struct ProfSample {
    u64 cycles;             // weight: CPU cycles since the thread's previous sample
    u64 first;              // frames[first, first + count), innermost first
    u32 count;
    u32 phase;
    u32 tid;
};

struct ProfPhaseInfo {
    char name[64];
    u64 wall_ticks;
    u64 page_faults;
    i64 ws_delta_bytes;
    u32 entries;
};

struct ProfCounterInfo {
    char name[64];
    u64 value;
};

struct ProfData {
    Arena samples;          // ProfSample[sample_count]
    Arena frames;           // u64 addresses
    u32 sample_count;
    u32 threads;            // seen
    u32 hz;
    f64 wall_ms, ms_per_cycle, tick_ms;
    u64 total_faults;
    u64 peak_ws_bytes;
    ProfPhaseInfo phases[PROF_MAX_PHASES];
    u32 phase_count;
    ProfCounterInfo counters[PROF_MAX_COUNTERS];
    u32 counter_count;
};

bool prof_report(const ProfData* d, const wchar_t* path, const char* what, char* err, u32 err_cap);
