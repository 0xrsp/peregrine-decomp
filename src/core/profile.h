#pragma once
// In-process sampling profiler (DESIGN.md §6.20): a thread suspends every other thread of the process on a timer, walks
// its stack and weighs the sample with the CPU cycles the thread used since the last one (waiting threads cost
// nothing). The report is a call tree (the flame graph) plus flat tables. Names and lines come from the PDB through
// dbghelp, inlined functions included: build the `profile` preset. No instrumentation in the profiled code.
#include "core/types.h"

constexpr u32 PROF_DEFAULT_HZ = 1000;

bool prof_start(u32 hz);                    // false when already running / out of memory
bool prof_running();
// Names the phase the following samples belong to (one root of the call tree each); no-op while not running.
void prof_phase(const char* name);
// Stops sampling, resolves the symbols and writes the report: folded stacks (flamegraph.pl, speedscope) when `path`
// ends in .folded, else TOON. `what` describes the run.
bool prof_stop(const wchar_t* path, const char* what, char* err, u32 err_cap);
