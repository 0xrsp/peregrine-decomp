#pragma once
// Lockstep testing of the emulator against the host CPU on whole programs (DESIGN.md §11, "Emulator lockstep").
//
// A real x64 process runs natively under the Win32 debug API, single-stepped (TF) on its main thread. Before every
// native step the emulator's raw core (no OS personality) gets the same registers and the bytes the instruction
// touches, read from the live process; it runs that one instruction and the results are compared: GPRs, rip, RFLAGS
// (minus the instruction's undefined flags and the tracer's TF / RF), vector registers at host width (XMM / YMM / ZMM),
// k0-7, MXCSR, x87 state, written memory and
// faults (vector + address). Every instruction is checked from the exact native pre-state, so one difference never
// cascades; `free_run` keeps the emulator's own registers between steps instead (cumulative state).
//
// Instructions whose results come from the machine, not the ISA (syscall, cpuid, rdtsc(p), xgetbv, rdrand / rdseed,
// rdpid) are not compared: the emulator takes the native results ("synced"). By default the native cpuid / xgetbv
// results are rewritten to the emulator's default CPUID model, so the program takes that model's code paths;
// `host_cpuid` keeps the host's. Either way the emulator gates instructions by the host's features and XCR0
// (emu_test_host_model): the real KUSER_SHARED_DATA enables the host's extended state for ntdll whatever cpuid says.
//
//   peregrine-tests --emu-lockstep <exe | fixture name> [args...] [--count N] [--from initbp | entry | <hex va>]
//                   [--free] [--host-cpuid] [--reports N]
#include "emu/cpu.h"

// ---- native side (tests/emu_lockstep_native.cpp): a minimal single-stepping Win32 debugger ----
//
// All lk_native_* calls of one LkNative must come from the thread that called lk_native_start (Win32 debug events go
// to the thread that created the debuggee). That thread and the debuggee are pinned to one logical processor while it
// is open (2.5x more steps per second; the thread's affinity is restored by lk_native_close). Between calls the
// debuggee is frozen and no temporary int3 of the tracer is in its memory.
//
// What the host does (measured on Windows 11 build 26300, AMD Zen 4; these shape the comparer):
// - Registers are always "the state before the next instruction". TF never shows in them: the kernel clears it after
//   every trap, the tracer sets it again before each step (the comparer masks TF / RF anyway).
// - rep string instructions trap after every iteration: one step = one iteration, rip stays until the last one.
// - syscall: the trap comes after the return, at the next instruction (rax = status, rcx = that rip, r11 = rflags).
//   Where the kernel enters user mode elsewhere, TF is lost, so the step ends at a temporary int3 there, before that
//   instruction runs: ntdll!KiUserExceptionDispatcher / KiUserApcDispatcher / KiUserCallbackDispatcher /
//   KiRaiseUserExceptionDispatcher, or the CONTEXT rip of NtContinue / NtContinueEx / NtSetContextThread (current
//   thread) / NtRaiseException. NtCallbackReturn ends at the instruction after the syscall that made the callback.
// - Exceptions are reported first chance with the faulting state: a fault (access violation, guard page, ud2 ...) at
//   the instruction; int3 (code 0x80000003, address = the int3) with rip after it; NtRaiseException (RaiseException,
//   C++ throw: reported during the step over its syscall) with the raised CONTEXT, rip = address. The kernel does not
//   keep TF into KiUserExceptionDispatcher; the step after LK_EV_EXCEPTION ends on its first instruction (int3).
// - The tracer's TF would leak into the program's view: pushf stores it, syscall copies it to r11, and the kernel saves
//   it in the CONTEXT it hands to KiUserExceptionDispatcher / KiUserApcDispatcher (NtContinue would then bring it
//   back as the program's). The tracer clears it in all three, so registers and memory match an untraced run.
// - The program's own TF (popf / iretq loading it, or a CONTEXT that NtContinue loads) is tracked: its trap comes as
//   LK_EV_EXCEPTION code 0x80000004 (rip after the instruction) and goes to the program.

struct LkNative;    // opaque: one debuggee process, one traced thread (the main thread)

enum LkEventKind : u8 {
    LK_EV_STEP,         // the traced thread retired one instruction (or one rep iteration); registers = the state after
    LK_EV_EXCEPTION,    // an exception the program sees (int3 included); registers = state at the fault (see above)
    LK_EV_BREAKPOINT,   // lk_native_run_to reached its address (the loader's initial breakpoint is lk_native_start's)
    LK_EV_EXIT,         // the traced thread or the process exited (exit_code); every later call returns it again
    LK_EV_ERROR,        // the debug loop failed or no event came within 10 s (lk_native_error)
};

struct LkEvent {
    u8 kind;            // LkEventKind
    u32 code;           // exception NTSTATUS (EXCEPTION_ACCESS_VIOLATION ...)
    u64 address;        // ExceptionAddress
    u64 info[2];        // ExceptionInformation[0..1] (access violation: 0 read / 1 write / 8 execute, address)
    u32 exit_code;
};

struct LkNativeOpts {
    const wchar_t* exe;     // full path
    const wchar_t* args;    // command-line tail (may be null)
    const wchar_t* cwd;     // null: a fresh unique temp directory, deleted by lk_native_close
    bool pin;               // debugger thread and debuggee on one logical processor (faster; only on an idle machine)
};

struct LkRegion {           // MEMORY_BASIC_INFORMATION of the debuggee
    u64 base, size;
    u32 state, protect, type;
};

// Starts the process under DEBUG_ONLY_THIS_PROCESS (no console window, standard handles on NUL, kill on debugger
// exit) and runs it to the loader's initial breakpoint (ntdll!LdrpDoDebuggerBreak); the traced thread is the main
// thread, its registers are the state after that int3. Null with a message on failure.
LkNative* lk_native_start(const LkNativeOpts* o, char* err, u32 cap);
// Terminates the process if it still runs, drains the debug events and frees everything (also the temp directory).
// Safe after any failure (null too).
void lk_native_close(LkNative* n);
const char* lk_native_error(const LkNative* n);   // the first error

// Registers of the traced thread (CONTEXT_ALL | CONTEXT_XSTATE incl. FltSave and YMM / ZMM / k -> EmuCpu as
// src/emu/win/except.cpp maps it; selectors as the host has them; gs_base = the TEB, fs_base = 0). Cached until the
// next step / set.
bool lk_native_get(LkNative* n, EmuCpu* out);
// Writes GPRs / rip / rflags / XMM / YMM / ZMM / k / MXCSR / x87 back (used to rewrite cpuid / xgetbv results). The
// kernel sanitizes rflags.
bool lk_native_set(LkNative* n, const EmuCpu* in);

// One instruction on the traced thread (TF set before every continue; other threads run between events as usual,
// their exceptions go to the program). After an LK_EV_EXCEPTION the next step passes the exception to the program
// (DBG_EXCEPTION_NOT_HANDLED): first chance, LK_EV_STEP on KiUserExceptionDispatcher's first instruction; second
// chance, the process ends (LK_EV_EXIT).
LkEvent lk_native_step(LkNative* n);
// The same with the program's other threads suspended for the step: nothing else writes memory between the
// comparer's refresh and the instruction (never for a step that may block: syscall).
LkEvent lk_native_step_alone(LkNative* n);
u32 lk_native_threads(const LkNative* n);      // the program's other threads (alive, known to the tracer)
// Runs without stepping until the traced thread reaches `va` (temporary int3), the process exits or an exception the
// program doesn't handle (first-chance exceptions go to the program; a second-chance one is LK_EV_EXCEPTION).
// LK_EV_BREAKPOINT with address == va on success (rip is back at va; at va already: at once). Another thread running
// into the int3 is stepped over it; the traced thread passing va in that moment is missed.
LkEvent lk_native_run_to(LkNative* n, u64 va);

// Debuggee memory: bytes read (stops at the first unreadable page); region query in NtQueryVirtualMemory shape.
u64 lk_native_read(LkNative* n, u64 va, void* buf, u64 size);
bool lk_native_query(LkNative* n, u64 va, LkRegion* out);

u64 lk_native_entry(const LkNative* n);     // the exe's entry point VA (AddressOfEntryPoint of the mapped image)
// "ntdll.dll+0x1a2b3" from the modules loaded so far (exe and DLLs); "0x..." outside them.
void lk_native_symbol(const LkNative* n, u64 va, char* buf, u32 cap);

// ---- comparer (tests/emu_lockstep.cpp) ----
//
// Emulator memory is a cache of the live process: a page is mapped when an instruction first needs it, with the native
// protection (guard bit dropped: the kernel grows stacks through guard pages silently) and the native bytes. Before
// every step the instruction bytes and every byte its memory operands touch (hidden ones too: push / pop slots, string
// op elements, fs / gs) are refreshed from the process, so writes by other threads and the kernel never go stale; a
// changed code byte drops that page's decoded blocks (self-modifying code).
//
// One emulator step is one native step: emu_step retires one instruction or one rep iteration (rip stays until the
// last), exactly as the host traps. Faults and traps are compared as kind + address (+ the registers they leave);
// a program's int3 (0x80000003, rip past it) is a trap on both sides; the program's own TF trap (0x80000004) compares
// the completed instruction. Retry rules: an emulator fault where the host ran on re-reads that page's protection and
// bytes and runs again (once, before the host step); a host access violation where the emulator ran on re-reads the
// protection, puts back the bytes the emulator wrote and runs again (once). Only then is it a mismatch.
//
// Not compared (documented choices): TF, RF and the instruction's undefined flags (Zydis tables); x87 FIP / FDP / FOP
// (the emulator doesn't model them; the AMD host saves them only while an unmasked x87 exception is pending, Intel
// keeps the last x87 instruction / operand: vendor policy); the 6 reserved bytes of each ST slot; selectors.
// Sync points (the emulator takes the host's results, "synced"): syscall / int 2e (also when the step lands in a
// KiUser* dispatcher or an NtContinue target), cpuid, xgetbv, rdtsc(p), rdrand, rdseed, rdpid, reads of
// KUSER_SHARED_DATA's clocks, accesses to the TEB's lock-owner slots (the kernel flips their bit 63 on its own), the
// step that passes an exception to the program, guard-page / stack-overflow exceptions (memory state the cache
// doesn't mirror).
// Host artifacts handled: a step that reads or writes non-stack memory runs with the program's other threads
// suspended (nothing changes memory between the refresh and the instruction); exceptions raised only for debuggers
// (closing an invalid handle) are continued as handled; CONTEXT EFlags sometimes lack bit 1; the
// CONTEXT's FltSave selector halves are the kernel's (FIP / FDP / FOP start at 0); fxsave's MXCSR_MASK is the
// vendor's (AMD 0x2FFFF: not compared). free_run: undefined flags take the host's values after each step.

struct Emu;

enum LkStart : u8 {
    LK_FROM_INITBP,     // the loader's initial breakpoint (most of the loader still to come)
    LK_FROM_ENTRY,      // the exe's entry point (lk_native_run_to)
    LK_FROM_VA,         // start_va
    LK_FROM_ENTRY_REL,  // the entry point + (i64)start_va (an exe function from its map: ASLR moves the image)
};

struct LkOpts {
    const char* exe;            // full path, or a fixture name (fixture_path) when no such file exists
    const char* args;           // command-line tail (may be null)
    u64 max_steps;              // native steps (0: until the program exits)
    u32 max_ms;                 // wall-clock budget (0: none)
    u8 start;                   // LkStart
    u64 start_va;
    bool free_run;              // keep the emulator's registers between steps (resync at sync points / divergences)
    bool host_cpuid;            // keep the host's cpuid / xgetbv (default: rewritten to the emulator's model)
    u32 max_reports;            // mismatches kept with details (capped at LK_MAX_REPORTS)
    bool verbose;               // print every mismatch / unimplemented stop as it happens
    bool pin;                   // LkNativeOpts::pin
    // Test hook: called after the emulator ran a compared step, before the comparison (planted differences).
    void (*tamper)(Emu* e, u64 step, const u8* code, void* user);
    void* tamper_user;
};

constexpr u32 LK_MAX_REPORTS = 32;
constexpr u32 LK_MNEMONICS = 2048;      // ZydisMnemonic range

struct LkTally {
    u32 matched, mismatched, unimplemented, synced;
    u32 undef_flags;            // matched with undefined flags (not compared) unlike the host's
};

struct LkMismatch {
    u64 step;
    u64 rip;
    u8 bytes[16];
    u8 len;
    u16 mnemonic;
    char where[96];             // module+offset
    char text[96];              // Intel disassembly
    char diff[1024];            // one line per field: name, pre-state value, host after, emulator after
};

struct LkReport {
    u64 steps;                  // native steps taken
    u64 compared;               // steps the emulator ran and was compared on
    u64 matched, mismatched, unimplemented, synced;
    u64 exceptions;             // compared steps that faulted / trapped on the host
    u64 retries;                // protection / page re-reads that turned a difference into a match
    u64 fpu_ptr_changes;        // host FIP / FDP / FOP changed by a step (not compared)
    u64 undef_flag_diffs;       // matched steps whose undefined flags (not compared) differ from the host's
    u64 mem_pages;              // pages fetched into the emulator
    bool exited, error, limited;    // the process exited / the tracer failed / a step or time budget ended the run
    u32 exit_code;
    char error_msg[256];
    double ms;
    LkTally tally[LK_MNEMONICS];        // by ZydisMnemonic (0: undecodable)
    u32 report_count;
    LkMismatch reports[LK_MAX_REPORTS];
    char free_history[2048];    // free_run: the instructions before the first divergence
};

// Runs the program under the tracer and the emulator in lockstep. Null only when the report can't be allocated;
// a failure to start sets error / error_msg. Free with lk_report_free.
LkReport* lk_run(const LkOpts* o);
void lk_report_free(LkReport* r);
// Accuracy = matched / (matched + mismatched + unimplemented) (1 when nothing was compared).
double lk_accuracy(const LkReport* r);
// Summary, the top mnemonics by mismatches / unimplemented, then the kept mismatches.
void lk_report_print(const LkReport* r, u32 top);
// `peregrine-tests --emu-lockstep <exe|fixture> [args...] [--count N] [--from initbp|entry|<hexva>] [--free]
// [--host-cpuid] [--reports N] [--ms N]`; returns the process exit code (nonzero when anything mismatched).
int run_emu_lockstep(int argc, char** argv);
