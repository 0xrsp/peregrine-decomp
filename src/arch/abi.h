#pragma once
// Calling conventions (DESIGN.md §6.6 "ABIs"): one static table row per convention. The decompiler takes argument /
// return registers, stack layout and register volatility from here, so new platforms (ELF / Mach-O) only pick a
// different default row.
#include "core/types.h"
#include "fmt/image.h"

// Full-register numbering shared with the IR: GPRs in x86 encoding order, then the vector registers.
enum AbiReg : u8 {
    AR_AX, AR_CX, AR_DX, AR_BX, AR_SP, AR_BP, AR_SI, AR_DI,
    AR_R8, AR_R9, AR_R10, AR_R11, AR_R12, AR_R13, AR_R14, AR_R15,
    AR_XMM0 = 16,                   // xmm0..xmm31 = 16..47
    AR_ST0 = 0xFE,                  // x87 top of stack (float returns on x86)
    AR_NONE = 0xFF,
};

enum AbiCc : u8 {
    ACC_DEFAULT,                     // the ABI's default for the architecture
    ACC_WIN64, ACC_VECTORCALL64,
    ACC_CDECL, ACC_STDCALL, ACC_FASTCALL, ACC_THISCALL, ACC_VECTORCALL32,
    ACC_SYSV64, ACC_SYSV32,
    ACC_GRAAL64, ACC_GRAAL64_SYSV,   // GraalVM SubstrateVM x64 Java calling conventions (Win64 / SysV)
    ACC_COUNT
};

struct CallConvDesc {
    const char* name;               // C keyword ("__fastcall"), "" when it is the platform default
    u8 ptr_size;                    // 4 / 8
    u8 int_args[6]; u8 int_arg_count;
    u8 float_args[8]; u8 float_arg_count;
    bool positional;                // Win64: argument n uses int_args[n] or float_args[n], never both
    u8 stack_arg_offset;            // first stack argument relative to the stack pointer at entry (return address
                                    // and home space included)
    u8 home_space;                  // caller-reserved space below the stack arguments (Win64: 32)
    bool callee_pops;               // stdcall / fastcall / thiscall: `ret N`
    u8 ret_int, ret_int_hi;         // rax / eax, rdx / edx
    u8 ret_float;                   // xmm0 or AR_ST0
    u64 volatile_mask;              // bit per AbiReg 0..47 clobbered by a call
};

const CallConvDesc* abi_cc(AbiCc cc);
AbiCc abi_default_cc(Abi abi, Arch arch);
const char* abi_reg_name(u8 reg, u8 size);     // "rcx", "ecx", "xmm0"; size 0 = full width of x64
inline bool abi_is_volatile(const CallConvDesc* cc, u8 reg) { return reg < 64 && (cc->volatile_mask >> reg) & 1; }
// Index of `reg` among the integer / float argument registers, or -1.
int abi_int_arg_index(const CallConvDesc* cc, u8 reg);
int abi_float_arg_index(const CallConvDesc* cc, u8 reg);
