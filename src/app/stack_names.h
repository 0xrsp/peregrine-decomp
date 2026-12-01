#pragma once
// Stack variable names in instruction operands: `[rsp+0x28]` / `[rbp-0x10]` -> the UT_STACKVAR name of that frame
// slot. The stack pointer before each instruction is tracked over the function's CFG (push / pop / add / sub / lea /
// mov / leave, like analysis/frames.cpp without its special cases); the frame register is entry sp +
// Frame.frame_reg_offset. Cached for the last function asked about (UI thread).
#include "db/db.h"

// Name of the stack slot the memory operand `operand` (visible index) of the instruction at `insn` addresses, or
// null. Writes the name into buf.
const char* stack_operand_name(const Database* db, const Analysis* a, Rva insn, u8 operand, char* buf, u32 cap);
