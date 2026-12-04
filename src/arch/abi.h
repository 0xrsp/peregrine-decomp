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

// ARM64 register numbering for PIR (arch == ARCH_ARM64): 0..30 = X0..X30, 31..62 = V0..V31, 63 = SP.
enum Arm64AbiReg : u8 {
    A64_X0 = 0, A64_X1 = 1, A64_X2 = 2, A64_X3 = 3, A64_X4 = 4, A64_X5 = 5, A64_X6 = 6, A64_X7 = 7,
    A64_X8 = 8, A64_X16 = 16, A64_X17 = 17, A64_X18 = 18, A64_X19 = 19, A64_X28 = 28,
    A64_FP = 29, A64_LR = 30,
    A64_V0 = 31,                    // V0..V31 = 31..62
    A64_SP = 63,
};

// ARM32 register numbering for PIR (arch == ARCH_ARM32): 0..15 = R0..R15, 16..47 = D0..D31 (S0..S31).
enum Arm32AbiReg : u8 {
    A32_R0 = 0, A32_R1 = 1, A32_R2 = 2, A32_R3 = 3, A32_R4 = 4, A32_R7 = 7,
    A32_FP = 11, A32_IP = 12, A32_SP = 13, A32_LR = 14, A32_PC = 15,
    A32_D0 = 16,                    // D0..D31 = 16..47
};

enum AbiCc : u8 {
    ACC_DEFAULT,                     // the ABI's default for the architecture
    ACC_WIN64, ACC_VECTORCALL64,
    ACC_CDECL, ACC_STDCALL, ACC_FASTCALL, ACC_THISCALL, ACC_VECTORCALL32,
    ACC_SYSV64, ACC_SYSV32,
    ACC_GRAAL64, ACC_GRAAL64_SYSV,   // GraalVM SubstrateVM x64 Java calling conventions (Win64 / SysV)
    ACC_AAPCS64, ACC_WIN64_ARM64, ACC_DARWIN_ARM64,
    ACC_AAPCS32, ACC_WIN32_ARM,
    ACC_COUNT
};

struct CallConvDesc {
    const char* name;               // C keyword ("__fastcall"), "" when it is the platform default
    u8 ptr_size;                    // 4 / 8
    u8 int_args[8]; u8 int_arg_count;
    u8 float_args[8]; u8 float_arg_count;
    bool positional;                // Win64: argument n uses int_args[n] or float_args[n], never both
    u8 stack_arg_offset;            // first stack argument relative to the stack pointer at entry (return address
                                    // and home space included; 0 on ARM since LR holds the return address)
    u8 home_space;                  // caller-reserved space below the stack arguments (Win64: 32)
    bool callee_pops;               // stdcall / fastcall / thiscall: `ret N`
    u8 ret_int, ret_int_hi;         // rax / eax / x0 / r0, rdx / edx / x1 / r1
    u8 ret_float;                   // xmm0 / v0 / d0 or AR_ST0
    u64 volatile_mask;              // bit per AbiReg 0..63 clobbered by a call
    u8 sp_reg;                      // stack pointer register (AR_SP, A64_SP, A32_SP)
    u8 fp_reg;                      // frame pointer register (AR_BP, A64_FP, A32_FP)
    u8 lr_reg;                      // link register (AR_NONE on x86, A64_LR, A32_LR)
    u8 indirect_ret_reg;            // sret register (A64_X8 on ARM64, AR_NONE otherwise)
};

const CallConvDesc* abi_cc(AbiCc cc);
AbiCc abi_default_cc(Abi abi, Arch arch);
const char* abi_reg_name(Arch arch, u8 reg, u8 size);  // arch-aware: "x0"/"w0"/"v0"/"sp", "r0"/"d0", "rcx"/"xmm0"
const char* abi_reg_name(u8 reg, u8 size);             // x86/x64 default wrapper
inline bool abi_is_volatile(const CallConvDesc* cc, u8 reg) { return reg < 64 && (cc->volatile_mask >> reg) & 1; }
// Index of `reg` among the integer / float argument registers, or -1.
int abi_int_arg_index(const CallConvDesc* cc, u8 reg);
int abi_float_arg_index(const CallConvDesc* cc, u8 reg);
