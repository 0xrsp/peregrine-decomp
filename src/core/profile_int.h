#pragma once
// Raw samples handed from the sampler (profile.cpp) to the report (profile_report.cpp).
#include "core/arena.h"

constexpr u32 PROF_MAX_FRAMES = 512;
constexpr u32 PROF_MAX_PHASES = 64;

struct ProfSample {
    u64 cycles;             // weight: CPU cycles since the thread's previous sample
    u64 first;              // frames[first, first + count), innermost first
    u32 count;
    u32 phase;
};

struct ProfData {
    Arena samples;          // ProfSample[sample_count]
    Arena frames;           // u64 addresses
    u32 sample_count;
    u32 threads;            // seen
    u32 hz;
    f64 wall_ms, ms_per_cycle;
    char phases[PROF_MAX_PHASES][64];
    u32 phase_count;
};

bool prof_report(const ProfData* d, const wchar_t* path, const char* what, char* err, u32 err_cap);
