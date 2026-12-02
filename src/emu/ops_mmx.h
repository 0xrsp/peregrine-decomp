#pragma once
// Shared helpers of the MMX handler files (ops_mmx*.cpp; DESIGN.md §6.18). Include only from src/emu/ops_mmx*.cpp.
#include "emu/ops_sse.h"

// An unmasked x87 exception is pending: MMX instructions (and the SSE ones that touch mm state) raise #MF before
// doing anything (decided as ops_x87.cpp does for waiting x87 instructions).
#define MMX_START()                                                                                               \
    do {                                                                                                          \
        if (emu_x87_pending(&e->cpu))                                                                             \
            return emu_raise(e, EMU_EXC_MF, (e->cpu.fsw & ~e->cpu.fcw & 0x3F) | (e->cpu.fsw & 0x40));            \
    } while (0)

// Enters MMX state (TOP = 0, all tags valid) and writes mm `reg` (exponent / sign bytes 0xFFFF).
inline void emu_mmx_write(EmuCpu* c, u32 reg, u64 v) {
    emu_mmx_enter(c);
    emu_mmx_put(c, reg, v);
}
