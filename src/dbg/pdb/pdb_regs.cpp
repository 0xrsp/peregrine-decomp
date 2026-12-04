// CodeView register ids (CV_HREG_e, x86 + AMD64 + ARM64 + ARM32) -> names and shared AbiReg numbering (arch/abi.h).
#include "dbg/pdb/pdb.h"
#include "arch/abi.h"
#include <stdio.h>

static const char* const s_gpr8[] = { "al", "cl", "dl", "bl", "ah", "ch", "dh", "bh" };
static const char* const s_gpr16[] = { "ax", "cx", "dx", "bx", "sp", "bp", "si", "di" };
static const char* const s_gpr32[] = { "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi" };
static const char* const s_gpr64[] = { "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp" };    // CV order
static const u8 s_gpr64_abi[] = { AR_AX, AR_BX, AR_CX, AR_DX, AR_SI, AR_DI, AR_BP, AR_SP };
static const char* const s_low8[] = { "sil", "dil", "bpl", "spl" };
static const u8 s_low8_abi[] = { AR_SI, AR_DI, AR_BP, AR_SP };

Arch pdb_machine_arch(u16 machine) {
    switch (machine) {
        case 0x8664: return ARCH_X64;
        case 0x014C: return ARCH_X86;
        case 0xAA64: case 0xA641: case 0xA64E: return ARCH_ARM64;
        case 0x01C0: case 0x01C2: case 0x01C4: return ARCH_ARM32;
        default: return ARCH_X64;
    }
}

u8 pdb_reg_abi(Arch arch, u16 r) {
    if (arch == ARCH_ARM64) {
        // Microsoft DIA cvconst.h CV_ARM64_* register IDs
        if (r >= 10 && r <= 40) return (u8)(r - 10);                          // W0..W30 -> X0..X30
        if (r >= 50 && r <= 80) return (u8)(r - 50);                          // X0..X28, FP(79), LR(80)
        if (r == 81) return A64_SP;                                           // SP
        if (r >= 100 && r <= 131) return (u8)(A64_V0 + (r - 100));            // S0..S31
        if (r >= 140 && r <= 171) return (u8)(A64_V0 + (r - 140));            // D0..D31
        if (r >= 180 && r <= 211) return (u8)(A64_V0 + (r - 180));            // Q0..Q31
        if (r >= 230 && r <= 261) return (u8)(A64_V0 + (r - 230));            // B0..B31
        if (r >= 270 && r <= 301) return (u8)(A64_V0 + (r - 270));            // H0..H31
        if (r >= 310 && r <= 341) return (u8)(A64_V0 + (r - 310));            // V0..V31
        return AR_NONE;
    }
    if (arch == ARCH_ARM32) {
        // Microsoft DIA cvconst.h CV_ARM_* register IDs
        if (r >= 10 && r <= 22) return (u8)(r - 10);                          // R0..R12
        if (r == 23) return A32_SP;                                           // SP
        if (r == 24) return A32_LR;                                           // LR
        if (r == 25) return A32_PC;                                           // PC
        if (r >= 50 && r <= 81) return (u8)(A32_D0 + (r - 50) / 2);           // FS0..FS31 (S0..S31 -> D0..D15)
        if (r >= 300 && r <= 331) return (u8)(A32_D0 + (r - 300));            // ND0..ND31 (D0..D31)
        if (r >= 400 && r <= 415) return (u8)(A32_D0 + (r - 400) * 2);        // NQ0..NQ15 (Q0..Q15)
        return AR_NONE;
    }
    if (r >= 1 && r <= 8) return (u8)((r - 1) & 3);                       // al..bh: ah..bh map to ax..bx
    if (r >= 9 && r <= 16) return (u8)(r - 9);                            // ax..di (x86 encoding order)
    if (r >= 17 && r <= 24) return (u8)(r - 17);                          // eax..edi
    if (r >= 154 && r <= 161) return (u8)(AR_XMM0 + r - 154);             // xmm0..7
    if (r >= 252 && r <= 259) return (u8)(AR_XMM0 + 8 + r - 252);         // xmm8..15
    if (r >= 324 && r <= 327) return s_low8_abi[r - 324];                 // sil, dil, bpl, spl
    if (r >= 328 && r <= 335) return s_gpr64_abi[r - 328];                // rax..rsp
    if (r >= 336 && r <= 343) return (u8)(AR_R8 + r - 336);               // r8..r15
    if (r >= 344 && r <= 351) return (u8)(AR_R8 + r - 344);               // r8b..r15b
    if (r >= 352 && r <= 359) return (u8)(AR_R8 + r - 352);               // r8w..r15w
    if (r >= 360 && r <= 367) return (u8)(AR_R8 + r - 360);               // r8d..r15d
    return AR_NONE;
}

u8 pdb_reg_abi(u16 r) { return pdb_reg_abi(ARCH_X64, r); }

const char* pdb_reg_name(Arch arch, u16 r) {
    static thread_local char buf[16];
    if (arch == ARCH_ARM64) {
        if (r >= 10 && r <= 40) { snprintf(buf, sizeof(buf), "w%u", r - 10u); return buf; }
        if (r == 41) return "wzr";
        if (r >= 50 && r <= 78) { snprintf(buf, sizeof(buf), "x%u", r - 50u); return buf; }
        if (r == 79) return "fp";
        if (r == 80) return "lr";
        if (r == 81) return "sp";
        if (r == 82) return "xzr";
        if (r == 83) return "pc";
        if (r >= 100 && r <= 131) { snprintf(buf, sizeof(buf), "s%u", r - 100u); return buf; }
        if (r >= 140 && r <= 171) { snprintf(buf, sizeof(buf), "d%u", r - 140u); return buf; }
        if (r >= 180 && r <= 211) { snprintf(buf, sizeof(buf), "q%u", r - 180u); return buf; }
        if (r >= 230 && r <= 261) { snprintf(buf, sizeof(buf), "b%u", r - 230u); return buf; }
        if (r >= 270 && r <= 301) { snprintf(buf, sizeof(buf), "h%u", r - 270u); return buf; }
        if (r >= 310 && r <= 341) { snprintf(buf, sizeof(buf), "v%u", r - 310u); return buf; }
        if (r == 30006) return "vframe";
        return nullptr;
    }
    if (arch == ARCH_ARM32) {
        if (r >= 10 && r <= 22) { snprintf(buf, sizeof(buf), "r%u", r - 10u); return buf; }
        if (r == 23) return "sp";
        if (r == 24) return "lr";
        if (r == 25) return "pc";
        if (r == 26) return "cpsr";
        if (r >= 50 && r <= 81) { snprintf(buf, sizeof(buf), "s%u", r - 50u); return buf; }
        if (r >= 300 && r <= 331) { snprintf(buf, sizeof(buf), "d%u", r - 300u); return buf; }
        if (r >= 400 && r <= 415) { snprintf(buf, sizeof(buf), "q%u", r - 400u); return buf; }
        if (r == 30006) return "vframe";
        return nullptr;
    }
    if (r >= 1 && r <= 8) return s_gpr8[r - 1];
    if (r >= 9 && r <= 16) return s_gpr16[r - 9];
    if (r >= 17 && r <= 24) return s_gpr32[r - 17];
    if (r == 33) return "eip";
    if (r >= 154 && r <= 161) { snprintf(buf, sizeof(buf), "xmm%u", r - 154u); return buf; }
    if (r >= 252 && r <= 259) { snprintf(buf, sizeof(buf), "xmm%u", r - 244u); return buf; }
    if (r >= 324 && r <= 327) return s_low8[r - 324];
    if (r >= 328 && r <= 335) return s_gpr64[r - 328];
    if (r >= 336 && r <= 367) {
        static const char* const suffix[] = { "", "b", "w", "d" };
        snprintf(buf, sizeof(buf), "r%u%s", 8u + (r - 336u) % 8u, suffix[(r - 336u) / 8u]);
        return buf;
    }
    if (r == 30006) return "vframe";
    return nullptr;
}

const char* pdb_reg_name(u16 r) { return pdb_reg_name(ARCH_X64, r); }
