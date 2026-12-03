#pragma once
// Debug crash reporter (DESIGN.md §6.21): catches unhandled SEH exceptions (segfaults, stack overflow, illegal insn,
// divide by zero, ...), CRT abort / assertions / invalid-parameter / purecall failures, and writes a detailed text
// crash log (.txt + latest.txt) plus a minidump (.dmp) so random crashes can be diagnosed from the log alone.
//
// Automatically installed in Debug builds (PG_CRASH_REPORT=1); in Release builds the breadcrumb / context macros
// compile to no-ops and the apps do not install the handlers (tests can still call crash_init directly).
#include "core/types.h"

struct CrashConfig {
    const wchar_t* dir;         // override directory; null/empty -> PEREGRINE_CRASH_DIR, <exe_dir>\crashes, %LOCALAPPDATA%\peregrine\crashes
    const char* app_name;       // e.g. "peregrine", "peregrine-cli", "peregrine-tests"
    bool show_dialog;           // GUI interactive mode: show a MessageBoxW after writing the report (suppressed under debugger / PEREGRINE_NO_CRASH_DIALOG=1)
    bool write_minidump;        // also write a .dmp next to the .txt
};

// Installs the unhandled exception filter, CRT handlers, stack guarantee and a dormant writer thread (clean stack
// for stack-overflow reports and MiniDumpWriteDump).
void crash_init(const CrashConfig* cfg);
void crash_set_show_dialog(bool show);
void crash_shutdown();

// Reserves stack-overflow guarantee space on the current thread and sets its Win32 thread description.
void crash_thread_init(const wchar_t* name);

// Always-compiled helpers (used directly by tests and via macros when PG_CRASH_REPORT is defined).
void crash_breadcrumb_always(const char* tag, const char* fmt, ...);
void crash_context_set_always(const char* key, const char* val);

// Resolved crash output directory (valid after crash_init).
const wchar_t* crash_dir();

#ifdef PG_CRASH_REPORT
#define crash_breadcrumb(...) crash_breadcrumb_always(__VA_ARGS__)
#define crash_context_set(key, val) crash_context_set_always((key), (val))
#else
#define crash_breadcrumb(...) ((void)0)
#define crash_context_set(key, val) ((void)0)
#endif
