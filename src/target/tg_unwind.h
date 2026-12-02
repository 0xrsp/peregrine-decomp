#pragma once
// Call stacks of a target thread (DESIGN.md §6.19; docs/notes/emu-app.md): x64 stack unwinding through the exception
// directory (.pdata / UNWIND_INFO) of the PE images mapped in the target, read from target memory, so it works for
// any module the guest has mapped (function mode: the program; sandbox: ntdll, kernel32 ... too) and for a debugger
// backend alike. Functions without unwind data are leaf functions (return address at [rsp]).
//
//   TgFrame f[64];  u32 n = tg_unwind(&t, 0, f, 64);     // f[0] = the current pc
#include "target/target.h"

enum TgUnwindHow : u8 {
    TG_UNW_TOP,             // frame 0: the thread's registers
    TG_UNW_PDATA,           // unwound with the function's UNWIND_INFO
    TG_UNW_EPILOG,          // pc was in an epilog: emulated the rest of it
    TG_UNW_LEAF,            // no unwind data: return address at [rsp]
    TG_UNW_MACHFRAME,       // UWOP_PUSH_MACHFRAME (interrupt / exception frame)
};

struct TgFrame {
    u64 pc;                 // frame 0: the current instruction; callers: the return address
    u64 sp;                 // rsp in this frame at pc
    u64 func;               // start of the function (from .pdata), 0 when unknown
    u32 module;             // index into t->modules, TG_NONE outside modules
    u8 how;                 // TgUnwindHow: how this frame was reached from the one below
};

// Unwinds thread `tid` (0 = current). Returns the number of frames written (>= 1 when the registers are readable);
// stops at a zero / unreadable return address, a stack pointer that does not grow, or `max` frames.
u32 tg_unwind(TgTarget* t, u32 tid, TgFrame* out, u32 max);
