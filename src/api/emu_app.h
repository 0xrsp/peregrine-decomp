#pragma once
// Interactive emulator sessions (DESIGN.md §6.18 step 5): one live target per command context
// (the GUI's file tab, an MCP server's open program), kept across commands so agents and the GUI can start a call,
// set breakpoints, step, look at registers / memory / the call stack, take and restore copy-on-write snapshots, and
// feed what the run found back into the program: coverage, resolved indirect targets, dumps of unpacked memory.
//
//   EmuAppStart st = {};  st.fn = rva;  st.args = "buf:64,64";
//   EmuAppSess* s = emu_app_start(ctx, &st, out);          // function mode, prepared at the function's entry
//   TgEvent ev;  emu_app_exec(s, EMU_OP_RUN, 0, &ev);      // run / step / step over / step out / run to
//   emu_app_covered(s, rva);  emu_app_snap_take(s, "before");  ...  emu_app_close(ctx);
//
// Threading: a session is used by one thread at a time. The GUI runs emu_app_exec on a worker and reads the session
// only while `busy` is false; emu_app_interrupt is the one call that is safe from any thread.
#include "api/api.h"
#include "api/emu_args.h"
#include "target/tg_unwind.h"
#include <atomic>

enum EmuAppMode : u8 { EMU_APP_FUNC, EMU_APP_SANDBOX };

enum EmuAppOp : u8 {
    EMU_OP_RUN,             // until an event or the limits
    EMU_OP_STEP,            // `arg` instructions (0 = 1), stops early on any other event
    EMU_OP_STEP_OVER,
    EMU_OP_STEP_OUT,
    EMU_OP_RUN_TO,          // `arg` = target VA (not executed)
    EMU_OP_COUNT,
};

struct EmuAppStart {
    Rva fn;                 // function to call (static RVA of the program)
    const char* args;       // emu_args.h list, may be null
    const char* stubs;
    const char* unhooked;   // "stop" / null (stop) or a number every unanswered import returns
    u8 abi;                 // 0: the image's default
    u64 base;               // map the image here (0: preferred base)
    u64 max_insns;          // per run (0: 10 M)
    u32 time_ms;            // per run (0: 10 s, capped at 120 s)
};

struct EmuAppProcStart {    // the program as a Windows process in the sandbox (emu/win, target/tg_sandbox.h)
    const char* args;       // command-line arguments after the program name, may be null
    const char* stdin_text; // standard input, may be null
    bool console;           // std handles are a console instead of pipes
    const char* dll_dir;    // folder with the real system DLLs (only read); null = the host's System32
    u64 max_insns;          // per run (0: 100 M)
    u32 time_ms;            // per run (0: 30 s, capped at 120 s)
    u8 api_trace;           // DLL-boundary API trace, WinApiTraceMode (emu/win/sandbox.h): 0 off, 1 the sample, 2 all
};

struct EmuAppSnap {
    u32 id;                 // never 0
    char name[48];
    u64 icount;             // emulator clock when taken
    u64 pc;
    EmuSnapshot core;       // CPU + guest memory (copy-on-write) + clock
    TgEvent last;
};

struct EmuAppSess {
    CmdCtx* ctx;
    const Program* prog;    // the program the session belongs to (a different ctx->prog makes it stale)
    const u8* img_mem;      // its image when the session started (a reopened image makes it stale)
    TgTarget t;
    bool open;
    u8 mode;                // EmuAppMode
    u32 main_module;        // the program's module in t.modules
    u64 fn;                 // function mode: the called function (target VA)
    EmuCallArgs call;
    EmuArgSpec args[EMU_ARGS_MAX];
    char desc[300];         // "decrypt_str(arg 0 = buf 64, 64)"
    // Coverage of the program's instructions (1 bit per byte of the image at the instruction's first byte, static
    // RVAs), from the emulator's decoded-block cache after every run.
    u8* cov;
    u32 cov_bytes;          // image size covered by the bitmap
    u32 cov_insns;          // distinct instructions marked
    u32 cov_blocks_seen;    // blocks of the cache already harvested
    u64 cov_flushes_seen;
    std::atomic<bool> busy;
    std::atomic<bool> stop_req;
    u64 insns_total;        // instructions retired by every run of the session
    u32 runs;
    u32 version;            // bumped by every change of the session (views cache by it)
    u32 serial;             // unique per session started in this process (views tell sessions apart by it)
    Vec<EmuAppSnap> snaps;
    u32 next_snap;
};

// The session of `ctx` (null when none, or when the program it was started on is no longer open there).
EmuAppSess* emu_app_get(CmdCtx* ctx);
// True when `ctx` has a session (even a stale one) whose run is still in progress.
bool emu_app_busy(CmdCtx* ctx);
// Starts a function-mode session (replacing ctx's session). Null with the error in `o`.
EmuAppSess* emu_app_start(CmdCtx* ctx, const EmuAppStart* st, CmdOut* o);
// Starts a sandbox session: the open program (a PE executable) as a Windows process, stopped at its first instruction
// (ntdll!LdrInitializeThunk); run / breakpoints / steps as in function mode, plus threads, modules, console, syscalls.
EmuAppSess* emu_app_start_process(CmdCtx* ctx, const EmuAppProcStart* st, CmdOut* o);
void emu_app_close(CmdCtx* ctx);
void emu_app_close_all();

// Runs one operation; blocks until the next event (sets busy meanwhile). max_insns / time_ms 0: the session's
// defaults. With `keep_busy`, leaves `s->busy` true on return so the caller can join a worker thread before clearing
// it. False on a backend error (ev->msg).
bool emu_app_exec(EmuAppSess* s, u8 op, u64 arg, u64 max_insns, u32 time_ms, TgEvent* ev, bool keep_busy = false);
void emu_app_interrupt(EmuAppSess* s);       // any thread
const char* emu_app_op_name(u8 op);

// ---- static views ----
// Target VA <-> static RVA of the session's program (only inside the program's own module).
bool emu_app_to_static(const EmuAppSess* s, u64 va, Rva* rva);
bool emu_app_from_static(const EmuAppSess* s, Rva rva, u64* va);
// Address expression: register (rsp, rip) or a name / VA of the program, or a raw hex address of the target, each with
// an optional +/- hex offset ("rsp+0x20", "decrypt_str+4", "7FF000001000").
bool emu_app_eval(EmuAppSess* s, const char* text, u64* va, char* err, u32 cap);
bool emu_app_covered(const EmuAppSess* s, Rva rva);
// "decrypt_str+0x1A", "kernel32!GetTickCount", "kernel32!CreateFileW+0x12" (exports of mapped DLLs), "stack", "".
const char* emu_app_where(EmuAppSess* s, u64 va, char* buf, u32 cap);
// Instruction text at a target VA (guest memory, names of the program); false when unreadable. *len = its length.
bool emu_app_disasm(EmuAppSess* s, u64 va, char* buf, u32 cap, u32* len);

// ---- snapshots (copy-on-write) ----
u32 emu_app_snap_take(EmuAppSess* s, const char* name, char* err, u32 cap);    // id, 0 on failure
bool emu_app_snap_restore(EmuAppSess* s, u32 id, char* err, u32 cap);
bool emu_app_snap_delete(EmuAppSess* s, u32 id);
EmuAppSnap* emu_app_snap_find(EmuAppSess* s, const char* key);    // by id or name

// ---- results for the program ----
struct EmuAppApplied {
    u32 resolved;           // (site, target) pairs inside the program
    u32 funcs;              // call targets created as functions
    u32 code;               // jump targets defined as code
    u32 comments;           // sites annotated
    u32 skipped_comments;   // sites that already had a comment (left alone)
};
// Resolved indirect call / jump targets of the session's runs fed into the program's database as one undo step:
// call targets that are not functions yet become functions, jump targets not decoded yet become code, and each site
// without an end-of-line comment gets "emu: -> target, ..." (DESIGN: least intrusive path through the user tables).
bool emu_app_apply_targets(EmuAppSess* s, EmuAppApplied* out, char* err, u32 cap);
// The (site, target) pairs of indirect calls / jumps the session's runs resolved (function mode: the recorder;
// sandbox: the sample's own indirect branches). Null when none.
const TgIndirect* emu_app_indirect(EmuAppSess* s, u32* count);

// The allocation containing `va` (consecutive non-free regions with the same allocation base): base and size.
bool emu_app_allocation(EmuAppSess* s, u64 va, u64* base, u64* size);
