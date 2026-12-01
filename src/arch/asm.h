#pragma once
// Intel-syntax x86 assembler (DESIGN.md §6.14): own parser → ZydisEncoderRequest → bytes. 16 / 32 / 64-bit.
//
// Text: statements separated by newlines or ';', comments start with '#' or '//'.
//   label:                          defines a label at the current address (usable before its definition)
//   [prefixes] mnemonic operands    prefixes: lock rep repe repz repne repnz bnd notrack xacquire xrelease
//   db / dw / dd / dq  values       numbers, symbols / labels, "strings" (db only)
// Operands: registers of every class (al .. r15, xmm / ymm / zmm, k, st(i) / st0, segment, control, debug);
// immediates and expressions (+ - * on numbers, symbols, `$` = this instruction); memory
// `[size ptr] [seg:][base + index*scale + disp]` with size byte / word / dword / fword / qword / tbyte /
// xmmword / ymmword / zmmword; `[rip+disp]` (relative displacement); a bare `[address]` is rip-relative in
// 64-bit mode when reachable (like the disassembler prints it), else absolute. Branch targets are absolute
// addresses, labels or symbols, encoded relative to the instruction's address (short when it fits, unless
// `near`). EVEX decorators {k1} {z} {1to16} {rn-sae} {rd-sae} {ru-sae} {rz-sae} {sae}. Far pointers seg:off.
// Numbers: 0x1F, 1Fh, 0b101, decimal, with an optional leading '-'.
#include "core/types.h"
#include "fmt/image.h"

// Resolves a symbol to a VA (analysis names, imports). Returns false when the name is unknown.
typedef bool (*AsmResolveFn)(void* user, const char* name, u64* va);

struct AsmOpts {
    Arch arch = ARCH_X64;
    u64 va = 0;                     // address of the first byte
    AsmResolveFn resolve = nullptr;
    void* user = nullptr;
};

struct AsmResult {
    u32 size;                       // bytes produced
    u32 statements;                 // statements that produced bytes
    u32 err_line;                   // 1-based line of the error (0 = none)
    char err[192];
};

// Assembles `text` into out[0..cap). False on any error (message + line in `res`).
bool asm_assemble(const AsmOpts* o, const char* text, u8* out, u32 cap, AsmResult* res);
// One instruction or directive without labels (len <= 15 for instructions). Returns the length, 0 on error.
u32 asm_one(Arch arch, u64 va, const char* text, u8* out, u32 cap, char* err, u32 err_cap);
