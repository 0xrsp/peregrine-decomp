#pragma once
// DLL-boundary API trace for sandboxed processes (docs/notes/emu-bringup.md): records every transfer of control from
// one module into an exported function of another (the sample calling kernel32!CreateFileW, kernel32 forwarding to
// kernelbase ...), with the caller, the first four arguments and the instruction count. A code hook over the whole
// address space sees each instruction; module export tables are read from guest memory the first time execution
// enters a module (bounded: at most 65 536 exports per module, 256 modules). A debugging aid: tracing slows the run
// several times. Typed arguments from the type libraries come later (DESIGN.md §6.18 step 4).
//
//   WinApiTrace t = {};  win_api_trace_start(&p, &t, 5000, true);   // only calls made by the sample's image
//   win_process_run(&p, &ro);  ... t.calls ...;  win_api_trace_free(&p, &t);
#include "emu/win/win.h"

struct WinApiCall {
    u64 icount;                 // instruction count at the call
    u64 target;                 // export address
    u64 ret;                    // [rsp] at entry: the caller's return address
    u64 args[4];                // rcx rdx r8 r9
    u32 tid;
    char name[96];              // "kernel32.dll!CreateFileW" (or "#ordinal")
};

struct WinApiMod;
struct WinApiExport;

struct WinApiTrace {
    Vec<WinApiCall> calls;      // the first `limit` calls
    u64 total;                  // all calls seen
    u32 limit;
    bool sample_only;           // only calls whose caller is the sample's image
    // internal
    u32 hook;
    WinProcess* proc;
    Vec<WinApiMod> mods;
    Vec<WinApiExport> exports;
    Vec<char> names;
    i32 cur;                    // module of the previous instruction (-1 = none)
    u64 cur_lo, cur_hi;
    u64 sample_lo, sample_hi;
};

bool win_api_trace_start(WinProcess* p, WinApiTrace* t, u32 limit, bool sample_only);
void win_api_trace_free(WinProcess* p, WinApiTrace* t);
