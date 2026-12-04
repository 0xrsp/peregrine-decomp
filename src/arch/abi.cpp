#include "arch/abi.h"

static constexpr u64 VOL_WIN64 = 0x7ull | 0xF00ull | (0x3Full << 16);                  // rax rcx rdx r8-r11, xmm0-5
static constexpr u64 VOL_SYSV64 = 0x7ull | 0xC0ull | 0xF00ull | (0xFFFFFFFFull << 16);  // + rsi rdi, all xmm
static constexpr u64 VOL_X86 = 0x7ull | (0xFFull << 16);                                 // eax ecx edx, xmm0-7
// GraalVM SubstrateVM x64: only rsp (4), r14 (14, heap base), r15 (15, isolate thread) are non-volatile.
static constexpr u64 VOL_GRAAL64 = (0xFFFFull & ~((1ull << AR_SP) | (1ull << AR_R14) | (1ull << AR_R15))) | (0xFFFFFFFFull << 16);

static const CallConvDesc s_cc[ACC_COUNT] = {
    // name, ptr, int args, n, float args, n, positional, stack off, home, pops, ret, ret hi, ret float, volatile
    { "", 8, { AR_CX, AR_DX, AR_R8, AR_R9 }, 4, { 16, 17, 18, 19 }, 4, true, 0x28, 0x20, false, AR_AX, AR_DX, 16, VOL_WIN64 },
    { "", 8, { AR_CX, AR_DX, AR_R8, AR_R9 }, 4, { 16, 17, 18, 19 }, 4, true, 0x28, 0x20, false, AR_AX, AR_DX, 16, VOL_WIN64 },
    { "__vectorcall", 8, { AR_CX, AR_DX, AR_R8, AR_R9 }, 4, { 16, 17, 18, 19, 20, 21 }, 6, true, 0x28, 0x20, false, AR_AX, AR_DX, 16, VOL_WIN64 },
    { "__cdecl", 4, {}, 0, {}, 0, false, 4, 0, false, AR_AX, AR_DX, AR_ST0, VOL_X86 },
    { "__stdcall", 4, {}, 0, {}, 0, false, 4, 0, true, AR_AX, AR_DX, AR_ST0, VOL_X86 },
    { "__fastcall", 4, { AR_CX, AR_DX }, 2, {}, 0, false, 4, 0, true, AR_AX, AR_DX, AR_ST0, VOL_X86 },
    { "__thiscall", 4, { AR_CX }, 1, {}, 0, false, 4, 0, true, AR_AX, AR_DX, AR_ST0, VOL_X86 },
    { "__vectorcall", 4, { AR_CX, AR_DX }, 2, { 16, 17, 18, 19, 20, 21 }, 6, false, 4, 0, true, AR_AX, AR_DX, 16, VOL_X86 },
    { "", 8, { AR_DI, AR_SI, AR_DX, AR_CX, AR_R8, AR_R9 }, 6, { 16, 17, 18, 19, 20, 21, 22, 23 }, 8, false, 8, 0, false, AR_AX, AR_DX, 16, VOL_SYSV64 },
    { "", 4, {}, 0, {}, 0, false, 4, 0, false, AR_AX, AR_DX, AR_ST0, VOL_X86 },
    // GraalVM SubstrateVM x64 Java ABI (Windows: rdx, r8, r9, rdi, rsi, rcx; Linux/macOS: rsi, rdx, rcx, r8, r9, rdi).
    { "__graal", 8, { AR_DX, AR_R8, AR_R9, AR_DI, AR_SI, AR_CX }, 6, { 16, 17, 18, 19, 20, 21, 22, 23 }, 8, false, 8, 0, false, AR_AX, AR_DX, 16, VOL_GRAAL64 },
    { "__graal", 8, { AR_SI, AR_DX, AR_CX, AR_R8, AR_R9, AR_DI }, 6, { 16, 17, 18, 19, 20, 21, 22, 23 }, 8, false, 8, 0, false, AR_AX, AR_DX, 16, VOL_GRAAL64 },
};

const CallConvDesc* abi_cc(AbiCc cc) { return &s_cc[cc < ACC_COUNT ? cc : ACC_DEFAULT]; }

AbiCc abi_default_cc(Abi abi, Arch arch) {
    switch (abi) {
        case ABI_SYSV64: case ABI_DARWIN64: return ACC_SYSV64;
        case ABI_SYSV32: case ABI_DARWIN32: return ACC_SYSV32;
        case ABI_WIN32: return ACC_CDECL;
        case ABI_WIN64: case ABI_UEFI: return ACC_WIN64;
        default: return arch == ARCH_X64 ? ACC_WIN64 : ACC_CDECL;
    }
}

const char* abi_reg_name(u8 reg, u8 size) {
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
