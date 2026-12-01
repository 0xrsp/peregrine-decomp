// CodeView register ids (CV_HREG_e, x86 + AMD64 subsets) -> names and the shared AbiReg numbering (arch/abi.h).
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

u8 pdb_reg_abi(u16 r) {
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

const char* pdb_reg_name(u16 r) {
    static thread_local char buf[16];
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
