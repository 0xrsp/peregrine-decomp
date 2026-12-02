#pragma once
// Emulator backend of the target model (target.h; implementation in src/emu/emu_backend*.cpp). Function mode now:
// one process, one thread, the program image as the only module (linked to its project program), import stubs,
// a stack and a TEB (emu/func.h). The sandbox personality (WinProcess) plugs in later as TG_EMU_SANDBOX.
//
//   TgTarget t;  TgEmuOpts o = {};  o.prog = ws_prog;
//   tg_emu_open_func(&t, img, &o, err, cap);
//   tg_emu_record(&t, TG_REC_INDIRECT | TG_REC_BLOCKS, 0);      // optional: what to collect while running
//   EmuCallArgs a = {};  a.argc = 2;  a.args[0] = tg_emu_alloc(&t, 64, "out");  a.args[1] = 64;
//   tg_emu_call_prepare(&t, fn, &a);  TgEvent ev;  tg_run(&t, 0, 0, &ev);   // or bp / step / step over ...
//   ev.kind == TG_EV_RETURNED;  tg_emu_rec(&t)->indirect ...;  tg_close(&t);
#include "emu/func.h"
#include "target/target.h"

struct TgEmuOpts {
    u64 base;               // where to map the image (0: its preferred base)
    u64 mem_limit;          // guest memory, 0: 256 MiB
    u64 max_insns;          // per run when the caller passes 0; 0: 10 M
    u32 time_ms;            // per run when the caller passes 0; 0: 10 s
    u32 prog;               // Workspace id of the program the image belongs to (rebasing), TG_NONE / 0xFFFFFFFF: none
    const char* name;       // module / process name (default: "image")
    const char* path;
    bool unhooked_returns;  // imports nobody answers return unhooked_ret instead of stopping the run
    u64 unhooked_ret;
};

// What the backend records while running (tg_emu_record). Import calls are always logged.
enum TgRecFlags : u32 {
    TG_REC_INDIRECT = 1,    // indirect call / jump targets (computed jumps, function pointers, tail calls)
    TG_REC_TRACE = 2,       // every instruction (first `cap` of them)
    TG_REC_BLOCKS = 4,      // blocks: hit counts (coverage) and the order they ran in (first `cap` entries)
};

enum TgIndirectKind : u8 { TG_IND_JUMP, TG_IND_CALL };

struct TgIndirect {         // one resolved (site, target) pair
    u64 site;               // the indirect jmp / call
    u64 target;
    u32 hits;
    u32 import;             // import index (EmuFunc.imports) when the target is an import stub, else TG_NONE
    u8 kind;                // TgIndirectKind
};

struct TgImportCall {
    u32 import;             // index into EmuFunc.imports
    bool answered;          // false: the run stopped there (no stub value)
    u64 from;               // return address
    u64 args[4];            // first four integer arguments (by the call's ABI)
    u64 ret;                // value returned in rax
    u64 icount;             // emulator clock at the call
};

struct TgTraceInsn {
    u64 va;
    u64 icount;             // emulator clock before the instruction
    u8 len;
    u8 bytes[15];           // the instruction as it was executed (self-modifying code stays visible)
};

struct TgBlockHit {         // a straight-line run entered at `va` (after a branch or a discontinuity)
    u64 va;
    u32 hits;
    u32 insns;              // instructions executed from this entry, all hits together
};

struct TgEmuRec {
    u32 flags;              // TgRecFlags
    u32 cap;                // trace / block-sequence limit
    Vec<TgImportCall> calls;
    u64 calls_dropped;
    Vec<TgIndirect> indirect;
    Vec<TgTraceInsn> trace;
    u64 trace_dropped;
    Vec<TgBlockHit> blocks;
    Vec<u32> block_seq;     // indices into blocks in execution order
    u64 block_seq_dropped;
};

struct TgEmuLabel {
    u64 base, size;
    char name[48];
};

// Backend state (TgTarget.impl). Commands and tests may read it; change it through the functions below.
struct TgEmu {
    Emu e;
    EmuFunc f;
    const Image* img;
    u8 abi;                 // ABI of the prepared call
    TgEmuRec rec;
    Vec<TgEmuLabel> labels;
    // run state
    u32 hit_bp;
    u64 hit_addr;
    u8 hit_access;
    u32 import_stop;        // import index of an unanswered import call that stopped the run, TG_NONE
    u8 last_stop;           // EmuStopReason of the last run
    u32 pending_ret;        // calls index whose return value is read at the next instruction, TG_NONE
    // recorder
    u32 rec_hook;
    HashMap cls;            // va -> (flow | len << 8) of decoded instructions
    HashMap ind_map;        // hash(site, target) -> indirect index
    HashMap blk_map;        // va -> blocks index
    u64 prev_va;            // previous instruction seen by the recorder (EMU_NO_ADDR: none)
    u8 prev_flow, prev_len;
    u32 cur_block;          // blocks index being executed, TG_NONE
};

bool tg_emu_open_func(TgTarget* t, const Image* img, const TgEmuOpts* o, char* err, u32 err_cap);
TgEmu* tg_emu(TgTarget* t);                         // null for other backends

// Starts recording (clears earlier results). cap: trace / block sequence entries (0: 10 000).
bool tg_emu_record(TgTarget* t, u32 flags, u32 cap);
void tg_emu_record_stop(TgTarget* t);               // keeps the results
inline const TgEmuRec* tg_emu_rec(TgTarget* t) { return tg_emu(t) ? &tg_emu(t)->rec : nullptr; }

// Guest scratch memory (zeroed, read / write) with a region label ("arg 0"); 0 on failure.
u64 tg_emu_alloc(TgTarget* t, u64 size, const char* label);
void tg_emu_label(TgTarget* t, u64 base, u64 size, const char* label);
// Answers an import ("name", "dll!name", "#ord") or an address with a fixed value. False when nothing matches.
bool tg_emu_stub(TgTarget* t, const char* import, u64 ret);
bool tg_emu_stub_addr(TgTarget* t, u64 va, u64 ret);
// Display name of an import ("kernel32!GetTickCount", "ws2_32!#23").
void tg_emu_import_name(TgTarget* t, u32 import, char* buf, u32 cap);

// Function mode: sets up a call of `fn` (registers, stack, rip); run / step / breakpoints from there until
// TG_EV_RETURNED. The write log (a->log_writes) runs until tg_emu_call_result.
bool tg_emu_call_prepare(TgTarget* t, u64 fn, const EmuCallArgs* a);
void tg_emu_call_result(TgTarget* t, EmuCallResult* r);
// prepare + run (a->max_insns / time_ms) + result.
bool tg_emu_call(TgTarget* t, u64 fn, const EmuCallArgs* a, TgEvent* ev, EmuCallResult* r);

// ---- results for static analysis (target/feed.cpp) ----

struct TgResolved {         // an indirect branch of a module resolved by a run, as static RVAs of its program
    Rva site, target;
    u8 kind;                // TgIndirectKind
    u32 hits;
};
// The indirect targets inside module `module` (site and target both in it; import stubs are skipped), sorted by
// (site, target). Returns the count appended to `out`.
u32 tg_resolved_targets(const TgTarget* t, const TgIndirect* ind, u32 n, u32 module, Vec<TgResolved>* out);
// The same as AnalysisOptions inputs: jump targets as `code` (define code), call targets as function seeds
// (UserFuncHint with end RVA_NONE); sorted, de-duplicated.
struct UserFuncHint;
void tg_resolved_options(const TgResolved* r, u32 n, Vec<Rva>* code, Vec<UserFuncHint>* funcs);

// ---- strings in guest memory ----

enum TgStrEnc : u8 { TG_STR_ASCII, TG_STR_UTF16 };
// Printable ASCII / UTF-16LE runs of at least `min_len` characters in [va, va + size) (size capped at 16 MiB).
// fn gets the text converted to UTF-8 (truncated to 255 bytes); returns the number found.
u32 tg_strings_in(TgTarget* t, u64 va, u64 size, u32 min_len,
                  void (*fn)(void* user, u64 va, u8 enc, const char* text, u32 chars), void* user);
// The NUL-terminated string at va if it is printable (ASCII or UTF-16LE, >= min_len chars); false otherwise.
bool tg_string_at(TgTarget* t, u64 va, u32 min_len, char* out, u32 cap, u8* enc);
