#pragma once
// In-process sampling profiler (DESIGN.md §6.20): a thread suspends every other thread of the process on a timer, walks
// its stack and weighs the sample with the CPU cycles the thread used since the last one (waiting threads cost
// nothing). The report is a call tree (the flame graph) plus flat tables. Names and lines come from the PDB through
// dbghelp, inlined functions included: build the `profile` preset. No instrumentation in the profiled code.
#include "core/types.h"

constexpr u32 PROF_DEFAULT_HZ = 1000;

bool prof_start(u32 hz);                    // false when already running / out of memory
bool prof_running();
// Fast inline flag for guarded scopes / counters (read-only outside profile.cpp).
extern bool g_prof_active;
// Names the phase the following samples belong to (one root of the call tree each); no-op while not running.
void prof_phase(const char* name);
// Scoped sub-phase: pushes the current phase and switches to `name`; pop restores the previous phase.
void prof_phase_push(const char* name);
void prof_phase_pop();
// Accumulates a named diagnostic counter (cache hits/misses, replays, etc.); no-op while not running.
void prof_count_add(const char* name, u64 delta);
inline void prof_count(const char* name, u64 delta) {
    if (g_prof_active) prof_count_add(name, delta);
}
struct ProfScope {
    bool active;
    explicit ProfScope(const char* name) : active(g_prof_active) {
        if (active) prof_phase_push(name);
    }
    ~ProfScope() {
        if (active) prof_phase_pop();
    }
};
// Stops sampling, resolves the symbols and writes the report: folded stacks (flamegraph.pl, speedscope) when `path`
// ends in .folded, else TOON. `what` describes the run.
bool prof_stop(const wchar_t* path, const char* what, char* err, u32 err_cap);
