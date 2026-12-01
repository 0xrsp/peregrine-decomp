#pragma once
// x86 / x86-64 decoding and formatting on top of Zydis. Zydis types stay inside x86.cpp: tables store the
// compact Insn below and re-decode when they need operands or text (PLAN.md §5).
#include "core/types.h"
#include "fmt/image.h"

enum InsnFlow : u8 {
    FLOW_NONE,          // falls through
    FLOW_JMP,           // direct unconditional jump (target set)
    FLOW_JCC,           // direct conditional jump, loop, jcxz (target set)
    FLOW_CALL,          // direct call (target set)
    FLOW_RET,
    FLOW_JMP_IND,       // indirect jump (target = memory slot for [rip+X] / [abs])
    FLOW_CALL_IND,      // indirect call (target = memory slot for [rip+X] / [abs])
    FLOW_TRAP,          // int3, ud0/1/2, hlt, int 0x29 (__fastfail): no fall-through
    FLOW_INVALID,       // undecodable byte (len 1)
};

struct Insn {           // 16 bytes, tables sorted by rva
    Rva rva;
    u8 len;
    u8 flow;            // InsnFlow
    u16 mnemonic;       // ZydisMnemonic
    Rva target;         // branch target or rip-relative / absolute memory operand; RVA_NONE if none
    u32 block;          // owning basic block (M1)
};
static_assert(sizeof(Insn) == 16, "Insn must stay compact");

void x86_init();        // once, before any other call; afterwards everything here is thread-safe

// Decodes one instruction at image offset `rva` (`code` points at it, `avail` bytes readable).
// Returns its length, or 0 when the bytes don't decode (then `out` is a 1-byte FLOW_INVALID record).
u32 x86_decode(Arch arch, const u8* code, u32 avail, u64 base, Rva rva, Insn* out);

// Returns the name for an absolute address, or null to print the number.
typedef const char* (*SymbolizeFn)(void* user, u64 va);

// Intel-syntax text of the instruction at `va`; addresses are passed through `sym` (may be null).
// Returns the length decoded (0: "db XX" was written instead).
u32 x86_format(Arch arch, const u8* code, u32 avail, u64 va, char* buf, u32 cap, SymbolizeFn sym, void* user);

const char* x86_mnemonic_name(u16 mnemonic);
