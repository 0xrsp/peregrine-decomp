#include "arch/abi.h"

static constexpr u64 VOL_WIN64 = 0x7ull | 0xF00ull | (0x3Full << 16);                  // rax rcx rdx r8-r11, xmm0-5
static constexpr u64 VOL_SYSV64 = 0x7ull | 0xC0ull | 0xF00ull | (0xFFFFFFFFull << 16);  // + rsi rdi, all xmm
static constexpr u64 VOL_X86 = 0x7ull | (0xFFull << 16);                                 // eax ecx edx, xmm0-7
// GraalVM SubstrateVM x64: only rsp (4), r14 (14, heap base), r15 (15, isolate thread) are non-volatile.
static constexpr u64 VOL_GRAAL64 = (0xFFFFull & ~((1ull << AR_SP) | (1ull << AR_R14) | (1ull << AR_R15))) | (0xFFFFFFFFull << 16);
// ARM64: X0..X18 (bits 0..18) + X30/LR (bit 30) + V0..V7 (bits 31..38) + V16..V31 (bits 47..62).
static constexpr u64 VOL_AAPCS64 = 0x7FFFFull | (1ull << A64_LR) | (0xFFull << A64_V0) | (0xFFFFull << (A64_V0 + 16));
// Windows & Darwin ARM64: X18 is platform-reserved (TEB on Windows) and non-volatile; X0..X17 + X30 + V0..V7 + V16..V31.
static constexpr u64 VOL_WIN64_ARM64 = 0x3FFFFull | (1ull << A64_LR) | (0xFFull << A64_V0) | (0xFFFFull << (A64_V0 + 16));
// ARM32 (AAPCS32 / Win32 ARM): R0..R3 (0..3) + R12 (12) + R14/LR (14) + D0..D7 (16..23) + D16..D31 (32..47).
static constexpr u64 VOL_AAPCS32 = 0xFull | (1ull << A32_IP) | (1ull << A32_LR) | (0xFFull << A32_D0) | (0xFFFFull << (A32_D0 + 16));

static const CallConvDesc s_cc[ACC_COUNT] = {
    // name, ptr, int args, n, float args, n, positional, stack off, home, pops, ret, ret hi, ret float, volatile, sp, fp, lr, sret
    { "", 8, { AR_CX, AR_DX, AR_R8, AR_R9 }, 4, { 16, 17, 18, 19 }, 4, true, 0x28, 0x20, false, AR_AX, AR_DX, 16, VOL_WIN64, AR_SP, AR_BP, AR_NONE, AR_NONE },
    { "", 8, { AR_CX, AR_DX, AR_R8, AR_R9 }, 4, { 16, 17, 18, 19 }, 4, true, 0x28, 0x20, false, AR_AX, AR_DX, 16, VOL_WIN64, AR_SP, AR_BP, AR_NONE, AR_NONE },
    { "__vectorcall", 8, { AR_CX, AR_DX, AR_R8, AR_R9 }, 4, { 16, 17, 18, 19, 20, 21 }, 6, true, 0x28, 0x20, false, AR_AX, AR_DX, 16, VOL_WIN64, AR_SP, AR_BP, AR_NONE, AR_NONE },
    { "__cdecl", 4, {}, 0, {}, 0, false, 4, 0, false, AR_AX, AR_DX, AR_ST0, VOL_X86, AR_SP, AR_BP, AR_NONE, AR_NONE },
    { "__stdcall", 4, {}, 0, {}, 0, false, 4, 0, true, AR_AX, AR_DX, AR_ST0, VOL_X86, AR_SP, AR_BP, AR_NONE, AR_NONE },
    { "__fastcall", 4, { AR_CX, AR_DX }, 2, {}, 0, false, 4, 0, true, AR_AX, AR_DX, AR_ST0, VOL_X86, AR_SP, AR_BP, AR_NONE, AR_NONE },
    { "__thiscall", 4, { AR_CX }, 1, {}, 0, false, 4, 0, true, AR_AX, AR_DX, AR_ST0, VOL_X86, AR_SP, AR_BP, AR_NONE, AR_NONE },
    { "__vectorcall", 4, { AR_CX, AR_DX }, 2, { 16, 17, 18, 19, 20, 21 }, 6, false, 4, 0, true, AR_AX, AR_DX, 16, VOL_X86, AR_SP, AR_BP, AR_NONE, AR_NONE },
    { "", 8, { AR_DI, AR_SI, AR_DX, AR_CX, AR_R8, AR_R9 }, 6, { 16, 17, 18, 19, 20, 21, 22, 23 }, 8, false, 8, 0, false, AR_AX, AR_DX, 16, VOL_SYSV64, AR_SP, AR_BP, AR_NONE, AR_NONE },
    { "", 4, {}, 0, {}, 0, false, 4, 0, false, AR_AX, AR_DX, AR_ST0, VOL_X86, AR_SP, AR_BP, AR_NONE, AR_NONE },
    // GraalVM SubstrateVM x64 Java ABI (Windows: rdx, r8, r9, rdi, rsi, rcx; Linux/macOS: rsi, rdx, rcx, r8, r9, rdi).
    { "__graal", 8, { AR_DX, AR_R8, AR_R9, AR_DI, AR_SI, AR_CX }, 6, { 16, 17, 18, 19, 20, 21, 22, 23 }, 8, false, 8, 0, false, AR_AX, AR_DX, 16, VOL_GRAAL64, AR_SP, AR_BP, AR_NONE, AR_NONE },
    { "__graal", 8, { AR_SI, AR_DX, AR_CX, AR_R8, AR_R9, AR_DI }, 6, { 16, 17, 18, 19, 20, 21, 22, 23 }, 8, false, 8, 0, false, AR_AX, AR_DX, 16, VOL_GRAAL64, AR_SP, AR_BP, AR_NONE, AR_NONE },
    // ARM64 (AAPCS64, Windows ARM64, Darwin ARM64)
    { "", 8, { A64_X0, A64_X1, A64_X2, A64_X3, A64_X4, A64_X5, A64_X6, A64_X7 }, 8, { 31, 32, 33, 34, 35, 36, 37, 38 }, 8, false, 0, 0, false, A64_X0, A64_X1, A64_V0, VOL_AAPCS64, A64_SP, A64_FP, A64_LR, A64_X8 },
    { "", 8, { A64_X0, A64_X1, A64_X2, A64_X3, A64_X4, A64_X5, A64_X6, A64_X7 }, 8, { 31, 32, 33, 34, 35, 36, 37, 38 }, 8, false, 0, 0, false, A64_X0, A64_X1, A64_V0, VOL_WIN64_ARM64, A64_SP, A64_FP, A64_LR, A64_X8 },
    { "", 8, { A64_X0, A64_X1, A64_X2, A64_X3, A64_X4, A64_X5, A64_X6, A64_X7 }, 8, { 31, 32, 33, 34, 35, 36, 37, 38 }, 8, false, 0, 0, false, A64_X0, A64_X1, A64_V0, VOL_WIN64_ARM64, A64_SP, A64_FP, A64_LR, A64_X8 },
    // ARM32 (AAPCS32, Windows ARM/Thumb-2)
    { "", 4, { A32_R0, A32_R1, A32_R2, A32_R3 }, 4, { 16, 17, 18, 19, 20, 21, 22, 23 }, 8, false, 0, 0, false, A32_R0, A32_R1, A32_D0, VOL_AAPCS32, A32_SP, A32_FP, A32_LR, AR_NONE },
    { "", 4, { A32_R0, A32_R1, A32_R2, A32_R3 }, 4, { 16, 17, 18, 19, 20, 21, 22, 23 }, 8, false, 0, 0, false, A32_R0, A32_R1, A32_D0, VOL_AAPCS32, A32_SP, A32_FP, A32_LR, AR_NONE },
};

const CallConvDesc* abi_cc(AbiCc cc) { return &s_cc[cc < ACC_COUNT ? cc : ACC_DEFAULT]; }

AbiCc abi_default_cc(Abi abi, Arch arch) {
    switch (abi) {
        case ABI_SYSV64: case ABI_DARWIN64: return ACC_SYSV64;
        case ABI_SYSV32: case ABI_DARWIN32: return ACC_SYSV32;
        case ABI_WIN32: return ACC_CDECL;
        case ABI_WIN64: case ABI_UEFI: return ACC_WIN64;
        case ABI_WIN64_ARM64: return ACC_WIN64_ARM64;
        case ABI_WIN32_ARM: return ACC_WIN32_ARM;
        case ABI_AAPCS64: case ABI_UEFI_ARM64: return ACC_AAPCS64;
        case ABI_AAPCS32: case ABI_UEFI_ARM32: case ABI_DARWIN_ARM32: return ACC_AAPCS32;
        case ABI_DARWIN_ARM64: return ACC_DARWIN_ARM64;
        default:
            if (arch == ARCH_ARM64) return ACC_AAPCS64;
            if (arch == ARCH_ARM32) return ACC_AAPCS32;
            return arch == ARCH_X64 ? ACC_WIN64 : ACC_CDECL;
    }
}

const char* abi_reg_name(Arch arch, u8 reg, u8 size) {
    if (arch == ARCH_ARM64) {
        static const char* const x[31] = { "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7",
                                           "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15",
                                           "x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23",
                                           "x24", "x25", "x26", "x27", "x28", "x29", "x30" };
        static const char* const w[31] = { "w0", "w1", "w2", "w3", "w4", "w5", "w6", "w7",
                                           "w8", "w9", "w10", "w11", "w12", "w13", "w14", "w15",
                                           "w16", "w17", "w18", "w19", "w20", "w21", "w22", "w23",
                                           "w24", "w25", "w26", "w27", "w28", "w29", "w30" };
        static const char* const v[32] = { "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7",
                                           "v8", "v9", "v10", "v11", "v12", "v13", "v14", "v15",
                                           "v16", "v17", "v18", "v19", "v20", "v21", "v22", "v23",
                                           "v24", "v25", "v26", "v27", "v28", "v29", "v30", "v31" };
        static const char* const d[32] = { "d0", "d1", "d2", "d3", "d4", "d5", "d6", "d7",
                                           "d8", "d9", "d10", "d11", "d12", "d13", "d14", "d15",
                                           "d16", "d17", "d18", "d19", "d20", "d21", "d22", "d23",
                                           "d24", "d25", "d26", "d27", "d28", "d29", "d30", "d31" };
        static const char* const s[32] = { "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7",
                                           "s8", "s9", "s10", "s11", "s12", "s13", "s14", "s15",
                                           "s16", "s17", "s18", "s19", "s20", "s21", "s22", "s23",
                                           "s24", "s25", "s26", "s27", "s28", "s29", "s30", "s31" };
        if (reg <= 30) return (size <= 4 && size != 0) ? w[reg] : x[reg];
        if (reg >= A64_V0 && reg < A64_V0 + 32) {
            const u8 idx = (u8)(reg - A64_V0);
            if (size == 4) return s[idx];
            if (size == 8) return d[idx];
            return v[idx];
        }
        if (reg == A64_SP) return "sp";
        return "?";
    }
    if (arch == ARCH_ARM32) {
        static const char* const r[16] = { "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7",
                                           "r8", "r9", "r10", "r11", "r12", "sp", "lr", "pc" };
        static const char* const d[32] = { "d0", "d1", "d2", "d3", "d4", "d5", "d6", "d7",
                                           "d8", "d9", "d10", "d11", "d12", "d13", "d14", "d15",
                                           "d16", "d17", "d18", "d19", "d20", "d21", "d22", "d23",
                                           "d24", "d25", "d26", "d27", "d28", "d29", "d30", "d31" };
        static const char* const s[32] = { "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7",
                                           "s8", "s9", "s10", "s11", "s12", "s13", "s14", "s15",
                                           "s16", "s17", "s18", "s19", "s20", "s21", "s22", "s23",
                                           "s24", "s25", "s26", "s27", "s28", "s29", "s30", "s31" };
        if (reg < 16) return r[reg];
        if (reg >= A32_D0 && reg < A32_D0 + 32) return size == 4 ? s[reg - A32_D0] : d[reg - A32_D0];
        return "?";
    }
    static const char* const r64[16] = { "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
                                         "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15" };
    static const char* const r32[16] = { "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi",
                                         "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d" };
    static const char* const xmm[32] = { "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8",
                                         "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15", "xmm16",
                                         "xmm17", "xmm18", "xmm19", "xmm20", "xmm21", "xmm22", "xmm23", "xmm24",
                                         "xmm25", "xmm26", "xmm27", "xmm28", "xmm29", "xmm30", "xmm31" };
    if (reg < 16) return size == 4 ? r32[reg] : r64[reg];
    if (reg < 48) return xmm[reg - 16];
    if (reg == AR_ST0) return "st0";
    return "?";
}

const char* abi_reg_name(u8 reg, u8 size) { return abi_reg_name(ARCH_X64, reg, size); }

int abi_int_arg_index(const CallConvDesc* cc, u8 reg) {
    for (u32 i = 0; i < cc->int_arg_count; ++i)
        if (cc->int_args[i] == reg) return (int)i;
    return -1;
}

int abi_float_arg_index(const CallConvDesc* cc, u8 reg) {
    for (u32 i = 0; i < cc->float_arg_count; ++i)
        if (cc->float_args[i] == reg) return (int)i;
    return -1;
}
