#pragma once
// Sandbox backend of the target model (target.h; docs/notes/emu-app.md): a whole x64 Windows program running in the
// emulator's Windows personality (emu/win/boot.h: real DLLs from a DLL folder, emulated system calls, virtual file
// system / registry / console), driven like a debuggee: run / step / breakpoints / registers per thread, threads and
// modules kept current after every stop, the console output and a system call trace.
//
//   TgSandboxOpts o = {};  o.exe = bytes;  o.exe_size = n;  o.name = "a.exe";
//   TgTarget t;  tg_sandbox_open(&t, &o, err, cap);       // stopped at the first instruction (LdrInitializeThunk)
//   tg_run(&t, 0, 0, &ev);                                  // ... ev.kind == TG_EV_PROCESS_EXIT, ev.code = exit code
//   tg_sandbox_console(&t, WIN_CON_STDOUT, &n);  tg_close(&t);
//
// The program's bytes must stay valid while the target is open (the sandbox serves them as the sample's file).
#include "target/target.h"

struct TgSandboxOpts {
    const u8* exe;
    u64 exe_size;
    const char* name;           // file name the guest sees ("a.exe"); UTF-8
    const char* path;           // host path (module path, the VFS's copy of the sample); may be null
    u32 prog;                   // Workspace id of the program (rebasing), TG_NONE: none
    const char* args;           // command-line arguments after the program name (UTF-8), may be null
    const char* stdin_text;     // standard input, may be null
    bool console;               // std handles are a console (ConDrv) instead of pipes
    const wchar_t* dll_dir;     // null = the host's System32 (only read)
    u64 max_insns;              // per run when the caller passes 0; 0: 100 M
    u32 time_ms;                // per run when the caller passes 0; 0: 30 s
    u64 mem_limit;              // guest memory; 0: 1 GiB
    u8 api_trace;               // DLL-boundary API trace (WinApiTraceMode, emu/win/sandbox.h); 0 = off
};

struct TgSyscallRec {           // one system call of the trace
    u64 icount;                 // clock when it returned
    u64 args[4];
    u64 caller;                 // return address of the Nt* stub
    u32 tid, nr;
    u32 status;                 // ~0u: no result (the handler set the context / the thread blocked)
    char name[48];
    char object[96];            // object name of OBJECT_ATTRIBUTES / UNICODE_STRING arguments (UTF-8), "" if none
};

struct Emu;
struct WinProcess;
struct TgIndirect;
struct WinApiTrace;

bool tg_sandbox_open(TgTarget* t, const TgSandboxOpts* o, char* err, u32 err_cap);
bool tg_is_sandbox(const TgTarget* t);
Emu* tg_sandbox_emu(TgTarget* t);                       // null for other backends
WinProcess* tg_sandbox_process(TgTarget* t);
// Captured standard output / error (WIN_CON_STDOUT 1 / WIN_CON_STDERR 2): bytes valid until the next run.
const u8* tg_sandbox_console(TgTarget* t, u32 stream, u32* size);
// System call trace (the first `limit` calls, default 20 000) and the total count.
const TgSyscallRec* tg_sandbox_syscalls(TgTarget* t, u32* count, u64* total);
// Typed DLL-boundary API trace (TgSandboxOpts.api_trace), null when off; win_api_call_format prints a call.
const WinApiTrace* tg_sandbox_api(TgTarget* t);
// Indirect call / jump targets resolved in the sample's own code (module 0): a code hook over its range evaluates each
// indirect branch's target right before it executes (targets anywhere: the sample, DLL exports, heap). Always on;
// the hook costs only on the sample's instructions (the DLLs run at full speed).
const TgIndirect* tg_sandbox_indirect(TgTarget* t, u32* count);
// Why the last run stopped, in the personality's words ("process exited (0x0)", "instruction limit ...").
const char* tg_sandbox_stop_msg(TgTarget* t);
