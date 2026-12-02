#pragma once
// Internals shared by the bring-up files (process.cpp, peb.cpp, sched.cpp, except.cpp); the public API is boot.h.
#include "emu/win/boot.h"
#include <string.h>

constexpr u64 WIN_GRAN = 0x10000;               // allocation granularity
constexpr u64 WIN_LOW = 0x10000;                // lowest address handed out
constexpr u64 WIN_INSNS_PER_TICK = 10;          // 1 instruction = 10 ns (as the system call part's default)
constexpr u64 WIN_DEFAULT_START_TIME = 134116992000000000ull;     // 2026-01-01 00:00:00 UTC (FILETIME)
constexpr u32 WIN_DEFAULT_QUANTUM = 100000;
constexpr u32 WIN_PID = 0x1000;                 // process id; thread ids from 0x1004 up in steps of 4

inline void win_put16(u8* b, u32 off, u16 v) { memcpy(b + off, &v, 2); }
inline void win_put32(u8* b, u32 off, u32 v) { memcpy(b + off, &v, 4); }
inline void win_put64(u8* b, u32 off, u64 v) { memcpy(b + off, &v, 8); }
inline u32 win_get32(const u8* b, u32 off) { u32 v; memcpy(&v, b + off, 4); return v; }
inline u64 win_get64(const u8* b, u32 off) { u64 v; memcpy(&v, b + off, 8); return v; }
inline bool win_poke64(WinProcess* p, u64 va, u64 v) { return emu_mem_poke(&p->emu->mem, va, &v, 8) == 8; }

// Private / mapped guest memory, lowest free 64 KiB-aligned range at or above WIN_LOW (0 on failure).
u64 win_guest_alloc(WinProcess* p, u64 size, u8 prot, u8 type);

// peb.cpp
bool win_kusd_init(WinProcess* p, char* err, u32 err_cap);
bool win_apiset_init(WinProcess* p, char* err, u32 err_cap);
bool win_peb_init(WinProcess* p, char* err, u32 err_cap);
bool win_params_init(WinProcess* p, const WinProcessOpts* o, char* err, u32 err_cap);
// peb_nls.cpp: NtGetNlsSectionPtr / NtInitializeNlsFiles of the bring-up, put into p->sys_fn by name.
void win_nls_bind(WinProcess* p);
WinSyscallFn win_nls_handler(const char* name);        // the handler itself (tests)
// peb_tls.cpp: NtSetInformationProcess(ProcessTlsInformation) on the TEBs; other classes go to the registered handler.
void win_tls_bind(WinProcess* p);
WinSyscallFn win_tls_handler();
// TEB for a thread with the given stack; `initial` sets SameTebFlags.InitialThread. 0 on failure.
u64 win_teb_create(WinProcess* p, u32 tid, u64 stack_base, u64 stack_limit, u64 dealloc, bool initial);

// sched.cpp: the Emu syscall hook of a bring-up process (clock, statistics, dispatch, thread switches).
u32 win_boot_syscall_entry(Emu* e, void* user);
// Connects the system call part's seams (thread creation) to the scheduler.
void win_sched_attach_sys(WinProcess* p);

// process.cpp
bool win_init_block_write(WinProcess* p, char* err, u32 err_cap);
