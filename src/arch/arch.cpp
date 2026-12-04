// Native-ISA dispatch implementation for ARM32 / Thumb-2 / ARM64 (arch/arch.h).
// Stubs until Wave 4B wires src/arch/arm64.{h,cpp} and src/arch/arm32.{h,cpp} (vendored VIXL).
#include "arch/arch.h"
#include <stdio.h>
#include <string.h>

namespace {

u32 rd32_le(const u8* p) {
    u32 v;
    memcpy(&v, p, 4);
    return v;
}

u16 rd16_le(const u8* p) {
    u16 v;
    memcpy(&v, p, 2);
    return v;
}

}  // namespace

u32 arch_arm_decode(u8 isa, const u8* code, u32 avail, u64 base, Rva rva, Insn* out) {
    (void)code;
    (void)base;
    const u32 align = arch_insn_align(isa);
    *out = {};
    out->rva = rva;
    out->len = (u8)(avail >= align ? align : (avail ? avail : 1));
    out->flow = FLOW_INVALID;
    out->target = RVA_NONE;
    out->block = 0xFFFFFFFFu;
    return 0;
}

u32 arch_arm_format(u8 isa, const u8* code, u32 avail, u64 va, char* buf, u32 cap, SymbolizeFn sym, void* user) {
    (void)va;
    (void)sym;
    (void)user;
    if (!cap) return 0;
    if ((isa == ISA_ARM64 || isa == ISA_ARM32) && avail >= 4) {
        snprintf(buf, cap, "dd 0x%08X", rd32_le(code));
    } else if (isa == ISA_THUMB && avail >= 2) {
        snprintf(buf, cap, "dw 0x%04X", (unsigned)rd16_le(code));
    } else if (avail >= 1) {
        snprintf(buf, cap, "db %02Xh", (unsigned)code[0]);
    } else {
        snprintf(buf, cap, "??");
    }
    return 0;
}

const char* arch_arm_mnemonic_name(u8 isa, u16 mnemonic) {
    (void)isa;
    (void)mnemonic;
    return "?";
}

u8 arch_arm_mem_access(u8 isa, const u8* code, u32 avail) {
    (void)isa;
    (void)code;
    (void)avail;
    return MEM_NONE;
}

u32 arch_arm_imm_values(u8 isa, const u8* code, u32 avail, u64* out, u32 max) {
    (void)isa;
    (void)code;
    (void)avail;
    (void)out;
    (void)max;
    return 0;
}

bool arch_arm_is_nop_padding(u8 isa, const u8* code, u32 avail) {
    if (isa == ISA_ARM64) {
        if (avail < 4) return false;
        return rd32_le(code) == 0xD503201Fu;    // nop
    }
    if (isa == ISA_ARM32) {
        if (avail < 4) return false;
        const u32 w = rd32_le(code);
        return w == 0xE320F000u || w == 0xE1A00000u;    // nop / mov r0, r0
    }
    if (isa == ISA_THUMB) {
        if (avail < 2) return false;
        const u16 h = rd16_le(code);
        if (h == 0xBF00u || h == 0x46C0u) return true;  // nop / mov r8, r8
        return avail >= 4 && h == 0xF3AFu && rd16_le(code + 2) == 0x8000u;  // nop.w
    }
    return false;
}

bool arch_arm_is_trap_padding(u8 isa, const u8* code, u32 avail) {
    if (isa == ISA_ARM64) {
        if (avail < 4) return false;
        const u32 w = rd32_le(code);
        return w == 0x00000000u || (w & 0xFFE0001Fu) == 0xD4200000u || (w & 0xFFE0001Fu) == 0xD4400000u;
    }
    if (isa == ISA_ARM32) {
        if (avail < 4) return false;
        const u32 w = rd32_le(code);
        return (w & 0x0FF000F0u) == 0x01200070u || (w & 0x07F000F0u) == 0x07F000F0u;    // bkpt / udf
    }
    if (isa == ISA_THUMB) {
        if (avail < 2) return false;
        const u16 h = rd16_le(code);
        return (h & 0xFF00u) == 0xBE00u || (h & 0xFF00u) == 0xDE00u;    // bkpt / udf
    }
    return false;
}
