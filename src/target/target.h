#pragma once
// Target model shared by the emulator and the future debugger (DESIGN.md §6.19): processes, threads, modules,
// breakpoints, registers, memory, events behind one table of functions, so panels, commands and MCP tools serve both.
// SKELETON from the emulator core (docs/notes/emu-core.md): the target-model part owns this file and may reshape it.
// Registers go through the emulator's register table (emu/cpu.h EmuRegDesc: name, offset, size), so views stay
// generic; the emulator backend wraps an Emu (+ WinProcess for the sandbox).
#include "core/types.h"

struct EmuRegDesc;

enum TgKind : u8 { TG_EMU_FUNC, TG_EMU_SANDBOX, TG_WIN32_DEBUG, TG_GDB_REMOTE };
enum TgEventKind : u8 { TG_EV_NONE, TG_EV_STOPPED, TG_EV_BREAKPOINT, TG_EV_EXCEPTION, TG_EV_MODULE_LOAD, TG_EV_THREAD, TG_EV_EXIT };

struct TgModule {
    u64 base, size;
    char name[64];
    char path[260];
};

struct TgThreadInfo {
    u32 tid;
    u64 pc;
    u8 state;
};

struct TgEvent {
    u8 kind;                // TgEventKind
    u32 tid;
    u64 pc;
    u32 code;               // exception code / exit code
    char msg[160];
};

struct TgTarget;
struct TgOps {
    // memory: bytes transferred (debugger access, ignores page protections)
    u64 (*read)(TgTarget* t, u64 va, void* out, u64 size);
    u64 (*write)(TgTarget* t, u64 va, const void* in, u64 size);
    // registers of thread `tid` (0 = current), described by the register table
    u32 (*reg_count)(TgTarget* t);
    const EmuRegDesc* (*reg_at)(TgTarget* t, u32 i);
    bool (*reg_get)(TgTarget* t, u32 tid, const EmuRegDesc* r, void* out);
    bool (*reg_set)(TgTarget* t, u32 tid, const EmuRegDesc* r, const void* in);
    // execution
    bool (*step)(TgTarget* t, TgEvent* ev);
    bool (*run)(TgTarget* t, u64 max_insns, u32 time_ms, TgEvent* ev);
    void (*interrupt)(TgTarget* t);                     // any thread
    u32 (*bp_add)(TgTarget* t, u64 va);                 // id, 0 on failure
    bool (*bp_remove)(TgTarget* t, u32 id);
    // enumeration
    u32 (*threads)(TgTarget* t, TgThreadInfo* out, u32 cap);
    u32 (*modules)(TgTarget* t, TgModule* out, u32 cap);
    void (*close)(TgTarget* t);
};

struct TgTarget {
    const TgOps* ops;
    u8 kind;                // TgKind
    void* impl;             // backend data (Emu*, debugger session ...)
};
