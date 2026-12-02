#pragma once
// DLL-boundary API trace for sandboxed processes (DESIGN.md §6.18 "API trace at export boundaries with arguments typed
// from the Win32 type libraries"; docs/notes/emu-sandbox.md): records every transfer of control into an exported
// function of another module (the sample calling kernel32!CreateFileW ...) with the caller, the arguments typed from
// the bundled type libraries (src/types: name, type, value; strings and socket addresses read from guest memory) and
// the return value, caught when execution comes back to the return address with the stack as it was. A code hook over
// the user address space sees each instruction; module export tables are read from guest memory the first time
// execution enters a module (bounded: 65 536 exports per module, 256 modules). Calls answered by DLL-boundary stubs
// (apistub.h) are recorded too (win_api_trace_stub_hit).
//
//   WinApiTrace t = {};  win_api_trace_start(&p, &t, 5000, WIN_TRACE_SAMPLE);
//   win_process_run(&p, &ro);  ... t.calls, win_api_call_format(&t, &t.calls.data[i], buf, cap) ...
//   win_api_trace_free(&p, &t);
// A sandboxed process usually gets its trace from the sandbox config instead (sandbox.h: WinSandboxConfig.api_trace).
#include "emu/win/win.h"

struct WinApiArg {
    u32 name;                   // parameter name (offset into WinApiTrace.names; 0 = unnamed)
    u32 type;                   // C type as text ("LPCWSTR")
    u32 value;                  // formatted value ("\"C:\\x.txt\"", "0x40000000", "NULL" ...)
    u64 raw;                    // the register / stack slot
};

struct WinApiCall {
    u64 icount;                 // instruction count at the call
    u64 target;                 // export address
    u64 ret;                    // [rsp] at entry: the caller's return address
    u64 args[4];                // rcx rdx r8 r9
    u64 rax;                    // return value (when `returned`)
    u32 tid;
    u32 arg_first, arg_count;   // WinApiTrace.args (typed arguments; 0 without a prototype)
    u32 ret_text;               // formatted return value (0 = void / not returned)
    bool returned;              // came back to `ret` with the entry stack
    bool typed;                 // a prototype was found
    char name[96];              // "kernel32.dll!CreateFileW" (or "#ordinal")
};

struct WinApiMod;
struct WinApiExport;
struct WinApiPending;
struct TypeLibSet;

struct WinApiTrace {
    Vec<WinApiCall> calls;      // the first `limit` calls
    Vec<WinApiArg> args;
    Vec<char> names;            // NUL-terminated strings (module / export names, typed text); offset 0 = ""
    u64 total;                  // all calls seen
    u32 limit;
    u8 mode;                    // WinApiTraceMode (sandbox.h): 1 = the sample (+ code outside images), 2 = all
    // internal
    u32 hook;
    WinProcess* proc;
    Vec<WinApiMod> mods;
    Vec<WinApiExport> exports;
    Vec<WinApiPending> pending;
    TypeLibSet* libs;           // bundled type libraries (null when not found: calls stay untyped)
    i32 cur;                    // module of the previous instruction (-1 = none / not an image)
    u64 cur_lo, cur_hi;         // its range ([0, 0) = unknown: the next instruction is a transition)
    u64 sample_lo, sample_hi;
};

bool win_api_trace_start(WinProcess* p, WinApiTrace* t, u32 limit, u8 mode);
void win_api_trace_free(WinProcess* p, WinApiTrace* t);
// A DLL-boundary stub is about to answer the export at `va` (the trace's own hook may not see it).
void win_api_trace_stub_hit(WinApiTrace* t, Emu* e, u64 va);
inline const char* win_api_str(const WinApiTrace* t, u32 off) { return off && off < t->names.count ? t->names.data + off : ""; }
// "kernel32.dll!CreateFileW(lpFileName=\"C:\\x\", dwDesiredAccess=0x40000000, ...) = 0x7C" (untyped: the four register
// arguments in hex). Returns the length (truncated to cap - 1).
u32 win_api_call_format(const WinApiTrace* t, const WinApiCall* c, char* out, u32 cap);
