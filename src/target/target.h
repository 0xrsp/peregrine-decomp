#pragma once
// Target model shared by the emulator and the future debugger (DESIGN.md §6.19; docs/notes/emu-target.md): processes,
// threads, modules, breakpoints, registers, memory and events behind one table of backend functions, so panels,
// commands and MCP tools serve every backend the same way.
//
//   TgTarget t;  tg_emu_open_func(&t, img, &opts, err, cap);   // a backend fills the target (target/tg_emu.h)
//   u32 bp = tg_bp_add(&t, va, TG_BP_SOFTWARE, 1);
//   TgEvent ev;  tg_run(&t, 0, 0, &ev);                          // ev.kind = TG_EV_BREAKPOINT, ev.bp = bp
//   tg_step_over(&t, &ev);  tg_reg_get(&t, 0, "rax", &v);  tg_read(&t, va, buf, n);
//   tg_close(&t);
//
// The generic layer keeps the tables (processes, threads, modules, breakpoints) and implements step over / run to /
// temporary breakpoints on top of a few backend operations (TgOps). Backends report state changes as events and keep
// the tables current. Registers go through the emulator's register table (emu/cpu.h EmuRegDesc: name, offset, size,
// kind), so views stay generic; a debugger backend maps the same descriptors onto CONTEXT.
// Addresses are u64 target VAs; a module links to a project program (Workspace id) so static views rebase onto it.
#include "core/vec.h"

struct EmuRegDesc;
struct TgTarget;

constexpr u32 TG_NONE = 0xFFFFFFFFu;

enum TgKind : u8 { TG_EMU_FUNC, TG_EMU_SANDBOX, TG_WIN32_DEBUG, TG_GDB_REMOTE };
enum TgState : u8 { TG_STATE_STOPPED, TG_STATE_RUNNING, TG_STATE_EXITED };

enum TgEventKind : u8 {
    TG_EV_NONE,
    TG_EV_STEP,             // a single step / step over finished
    TG_EV_STOPPED,          // the run ended without a guest event: `why` says which (run-to address, limits, interrupt)
    TG_EV_BREAKPOINT,       // `bp` hit (data breakpoints: `addr` = the accessed address, stops after the instruction)
    TG_EV_EXCEPTION,        // guest exception nobody handled: `code` (NTSTATUS), `vector`, `addr` (fault address)
    TG_EV_MODULE_LOAD,      // `module` index, `addr` = base
    TG_EV_MODULE_UNLOAD,
    TG_EV_THREAD_CREATE,    // `tid`
    TG_EV_THREAD_EXIT,      // `tid`, `code` = exit code
    TG_EV_PROCESS_EXIT,     // `code` = exit code
    TG_EV_RETURNED,         // function mode: the called function returned, `value` = rax
    TG_EV_ERROR,            // backend failure (`msg`)
    TG_EV_COUNT,
};

enum TgStopWhy : u8 {
    TG_WHY_NONE,
    TG_WHY_UNTIL,           // reached the run-to address (not executed)
    TG_WHY_INSN_LIMIT,
    TG_WHY_TIME_LIMIT,
    TG_WHY_MEM_LIMIT,
    TG_WHY_INTERRUPT,       // tg_interrupt
    TG_WHY_UNIMPLEMENTED,   // the emulator has no handler for the instruction at pc (`msg` names it)
    TG_WHY_IMPORT,          // function mode: call to an import nobody answers (`msg` names it; resuming returns rax)
    TG_WHY_HOOK,            // another hook stopped the run (`msg`)
    TG_WHY_SYSCALL,         // `syscall` with no OS personality
    TG_WHY_HALT,
    TG_WHY_COUNT,
};

struct TgEvent {
    u8 kind;                // TgEventKind
    u8 why;                 // TgStopWhy (TG_EV_STOPPED)
    u8 vector;              // TG_EV_EXCEPTION: CPU vector (#PF 14 ...)
    u8 access;              // exception / data breakpoint: 1 read, 2 write, 4 execute
    u32 pid, tid;
    u32 bp;                 // breakpoint id
    u32 module;             // module index
    u32 code;               // exception code (NTSTATUS) / exit code
    u64 pc;                 // where the thread stopped
    u64 addr;               // fault address, data breakpoint address, module base
    u64 value;              // TG_EV_RETURNED: return value
    u64 insns;              // instructions retired by this run
    char msg[160];
};

enum TgBpKind : u8 {
    TG_BP_SOFTWARE,         // execution (a debugger writes int3; the emulator hooks the address)
    TG_BP_HW_EXEC,          // execution through a debug register
    TG_BP_HW_WRITE,         // data: stops after an instruction writes [va, va + size)
    TG_BP_HW_READ,          // data: reads (x86 debug registers only do read-or-write: backends may report both)
    TG_BP_HW_ACCESS,        // data: reads and writes
    TG_BP_KIND_COUNT,
};

struct TgBreakpoint {
    u32 id;                 // never 0
    u8 kind;                // TgBpKind
    u8 size;                // data breakpoints: 1..8 (debug registers: 1 2 4 8)
    bool enabled;
    bool temp;              // removed when hit (run to, step over)
    u64 va;
    u32 hits;
    u32 handle;             // backend's own id (code / memory hook ...)
    // conditions / hit counts / log points: later
};

struct TgProcess {
    u32 pid;
    u8 state;               // TgState
    u32 exit_code;
    char name[64];
};

struct TgThread {
    u32 tid, pid;
    u8 state;               // TgState
    u64 pc, sp;             // as of the last stop
    u64 teb;                // thread environment block (Windows), 0 when none
    char name[32];
};

struct TgModule {
    u64 base, size;
    u64 static_base;        // the linked program's preferred base (static views): static VA = va - base + static_base
    u32 prog;               // Workspace program id of the linked project program, TG_NONE when none
    u32 pid;
    bool loaded;            // false after an unload event (kept so indices stay valid)
    char name[64];
    char path[260];
};

enum TgMemState : u8 { TG_MEM_FREE, TG_MEM_RESERVED, TG_MEM_COMMITTED };
enum TgMemType : u8 { TG_MEMT_PRIVATE, TG_MEMT_IMAGE, TG_MEMT_MAPPED };
enum TgProt : u8 { TG_PROT_R = 1, TG_PROT_W = 2, TG_PROT_X = 4, TG_PROT_GUARD = 8 };

struct TgRegion {           // a run of pages with the same state / protection / allocation
    u64 base, size;
    u64 alloc_base;         // 0 when free
    u8 state;               // TgMemState
    u8 prot;                // TgProt bits (committed pages)
    u8 alloc_prot;
    u8 type;                // TgMemType
    char label[64];         // module name, "stack", "TEB", "import stubs", "arg 0" ... ("" when unknown)
};

enum TgResumeMode : u8 { TG_RESUME_RUN, TG_RESUME_STEP };

struct TgResume {
    u8 mode;                // TgResumeMode
    u32 tid;                // 0: the current thread
    u64 until;              // stop before executing this address (0 = none)
    u64 max_insns;          // 0: backend default
    u32 time_ms;            // 0: backend default
};

// Backend operations. Memory access is debugger access (ignores page protections, never faults the guest).
struct TgOps {
    const char* name;
    u64 (*read)(TgTarget* t, u64 va, void* out, u64 size);           // bytes transferred
    u64 (*write)(TgTarget* t, u64 va, const void* in, u64 size);
    // Region containing `va`; false when va is outside the target's address space.
    bool (*query)(TgTarget* t, u64 va, TgRegion* out);
    u32 (*reg_count)(TgTarget* t);
    const EmuRegDesc* (*reg_at)(TgTarget* t, u32 i);
    const EmuRegDesc* (*reg_find)(TgTarget* t, const char* name);    // also sub-registers (eax, al)
    bool (*reg_get)(TgTarget* t, u32 tid, const EmuRegDesc* r, void* out);
    bool (*reg_set)(TgTarget* t, u32 tid, const EmuRegDesc* r, const void* in);
    // Runs / steps until the next event. Blocks (call from a worker thread in a GUI; tg_interrupt stops it).
    bool (*resume)(TgTarget* t, const TgResume* r, TgEvent* ev);
    void (*interrupt)(TgTarget* t);                                    // any thread
    bool (*bp_arm)(TgTarget* t, TgBreakpoint* bp);                     // install; sets bp->handle
    void (*bp_disarm)(TgTarget* t, TgBreakpoint* bp);
    void (*close)(TgTarget* t);
};

struct TgTarget {
    const TgOps* ops;
    void* impl;             // backend data
    u8 kind;                // TgKind
    u8 state;               // TgState
    u32 cur_pid, cur_tid;
    Vec<TgProcess> procs;
    Vec<TgThread> threads;
    Vec<TgModule> modules;
    Vec<TgBreakpoint> bps;
    u32 next_bp;
    TgEvent last;           // the last event
    u64 default_max_insns;  // per run when the caller passes 0 (0: the backend's)
    u32 default_time_ms;
};

// ---- lifetime (backends call tg_init, then fill the tables) ----
void tg_init(TgTarget* t, const TgOps* ops, void* impl, u8 kind);
void tg_close(TgTarget* t);                         // backend close + the tables

// ---- memory and registers ----
u64 tg_read(TgTarget* t, u64 va, void* out, u64 size);
u64 tg_write(TgTarget* t, u64 va, const void* in, u64 size);
bool tg_query(TgTarget* t, u64 va, TgRegion* out);
// Every region from `va` upwards, free runs included; fn returns false to stop. Returns the count visited.
u32 tg_regions(TgTarget* t, bool (*fn)(void* user, const TgRegion* r), void* user);
u32 tg_reg_count(TgTarget* t);
const EmuRegDesc* tg_reg_at(TgTarget* t, u32 i);
const EmuRegDesc* tg_reg_find(TgTarget* t, const char* name);
// Integer registers by name (tid 0 = current thread); false for unknown names / registers wider than 8 bytes.
bool tg_reg_get(TgTarget* t, u32 tid, const char* name, u64* out);
bool tg_reg_set(TgTarget* t, u32 tid, const char* name, u64 v);
u64 tg_pc(TgTarget* t);
u64 tg_sp(TgTarget* t);

// ---- execution: each returns false on a backend error and fills `ev` (also t->last) ----
bool tg_run(TgTarget* t, u64 max_insns, u32 time_ms, TgEvent* ev);
bool tg_step(TgTarget* t, TgEvent* ev);                     // one instruction (an exception it raises is the event)
// Steps over calls (and rep-prefixed string instructions): runs until the instruction after it in the same frame.
bool tg_step_over(TgTarget* t, u64 max_insns, TgEvent* ev);
bool tg_run_to(TgTarget* t, u64 va, u64 max_insns, TgEvent* ev);   // run to `va` (not executed): TG_WHY_UNTIL
// Runs until the current function returns to its caller (the return address at [sp] when called at the entry).
bool tg_step_out(TgTarget* t, u64 max_insns, TgEvent* ev);
void tg_interrupt(TgTarget* t);                             // thread-safe: the running resume stops soon

// ---- breakpoints ----
u32 tg_bp_add(TgTarget* t, u64 va, u8 kind, u8 size);       // id, 0 on failure; an existing one at va / kind is reused
bool tg_bp_remove(TgTarget* t, u32 id);
bool tg_bp_enable(TgTarget* t, u32 id, bool on);
TgBreakpoint* tg_bp_get(TgTarget* t, u32 id);
TgBreakpoint* tg_bp_find(TgTarget* t, u64 va, u8 kind);

// ---- tables ----
u32 tg_module_add(TgTarget* t, u64 base, u64 size, const char* name, const char* path, u32 prog, u64 static_base);
u32 tg_module_at(const TgTarget* t, u64 va);                // index of the loaded module containing va, or TG_NONE
// Rebasing for static views: target VA -> (program, static VA of that program) and back. False outside linked modules.
bool tg_to_static(const TgTarget* t, u64 va, u32* prog, u64* static_va);
bool tg_from_static(const TgTarget* t, u32 prog, u64 static_va, u64* va);
TgThread* tg_thread(TgTarget* t, u32 tid);                  // 0 = current

// ---- names ----
const char* tg_event_name(u8 kind);
const char* tg_why_name(u8 why);
const char* tg_bp_kind_name(u8 kind);
const char* tg_mem_state_name(u8 state);
const char* tg_mem_type_name(u8 type);
void tg_prot_text(u8 prot, char out[5]);                     // "rwx", "r--", "rw-g"
// One-line description ("breakpoint 2 at 0x140001000", "exception 0xC0000005 (#PF write of 0x10) at ...").
void tg_event_text(const TgEvent* ev, char* buf, u32 cap);
// NTSTATUS-style exception code for a CPU vector (what Windows reports): #PF -> 0xC0000005, #BP -> 0x80000003 ...
u32 tg_exception_code(u8 vector, bool guard, bool mem_fault);
