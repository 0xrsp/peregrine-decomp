#pragma once
// Peregrine's settings for libzcomms' process-wide services. The job pool (zc/jobs.h) is configured before main by
// a static initializer in pg_runtime.cpp (RAM-budget thread limit, PG_NO_JOBS, crash_thread_init on workers), so
// every exe linking peregrine_core gets it. The crash reporter (zc/crash.h, DESIGN.md §6.21) is installed by the
// mains: pg_crash_init keeps peregrine's report format (title, folders, environment variables, Zydis disassembly at
// RIP, RAM budget line).
#include "core/types.h"

struct CrashConfig;

// Fills `c` with peregrine's report settings (app name, dialog and folder left to the caller, minidump on).
void pg_crash_config(CrashConfig* c);
// app_name: "peregrine", "peregrine-cli", "peregrine-tests"; dir: report folder override (null = default search);
// thread_name: name for the calling thread (null = leave it).
void pg_crash_init(const char* app_name, bool show_dialog, const wchar_t* dir = nullptr,
                   const wchar_t* thread_name = nullptr);
