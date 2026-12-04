// Native-ISA dispatch implementation for ARM32 / Thumb-2 / ARM64 (arch/arch.h).
#include "arch/arch.h"
#include "arch/arm32.h"
#include "arch/arm64.h"
#include <stdio.h>

u32 arch_arm_decode(u8 isa, const u8* code, u32 avail, u64 base, Rva rva, Insn* out) {
    switch (isa) {
        case ISA_ARM64: return arm64_decode(code, avail, base, rva, out);
        case ISA_ARM32: return arm32_decode(code, avail, base, rva, out);
        case ISA_THUMB: return thumb_decode(code, avail, base, rva, out, nullptr);
        default: break;
    }
    const u32 align = arch_insn_align(isa);
    *out = {};
    out->rva = rva;
    out->len = (u8)(avail >= align ? align : (avail ? avail : 1u));
    out->flow = FLOW_INVALID;
    out->target = RVA_NONE;
    out->block = 0xFFFFFFFFu;
    return 0;
}

u32 arch_arm_format(u8 isa, const u8* code, u32 avail, u64 va, char* buf, u32 cap, SymbolizeFn sym, void* user) {
    switch (isa) {
        case ISA_ARM64: return arm64_format(code, avail, va, buf, cap, sym, user);
        case ISA_ARM32: return arm32_format(code, avail, va, false, buf, cap, sym, user, nullptr);
        case ISA_THUMB: return arm32_format(code, avail, va, true, buf, cap, sym, user, nullptr);
        default: break;
    }
    if (!cap) return 0;
    if (code && avail >= 1u) snprintf(buf, cap, "db %02Xh", (unsigned)code[0]);
    else snprintf(buf, cap, "??");
    return 0;
}

const char* arch_arm_mnemonic_name(u8 isa, u16 mnemonic) {
    switch (isa) {
        case ISA_ARM64: return arm64_mnemonic_name(mnemonic);
        case ISA_ARM32:
        case ISA_THUMB: return arm32_mnemonic_name(mnemonic);
        default:        return "?";
    }
}

u8 arch_arm_mem_access(u8 isa, const u8* code, u32 avail) {
    switch (isa) {
        case ISA_ARM64: return arm64_mem_access(code, avail);
        case ISA_ARM32: return arm32_mem_access(code, avail, false);
        case ISA_THUMB: return arm32_mem_access(code, avail, true);
        default:        return MEM_NONE;
    }
}

u32 arch_arm_imm_values(u8 isa, const u8* code, u32 avail, u64* out, u32 max) {
    switch (isa) {
        case ISA_ARM64: return arm64_imm_values(code, avail, out, max);
        case ISA_ARM32: return arm32_imm_values(code, avail, false, out, max);
        case ISA_THUMB: return arm32_imm_values(code, avail, true, out, max);
        default:        return 0;
    }
}

bool arch_arm_is_nop_padding(u8 isa, const u8* code, u32 avail) {
    switch (isa) {
        case ISA_ARM64: return arm64_is_nop_padding(code, avail);
        case ISA_ARM32: return arm32_is_nop_padding(code, avail, false);
        case ISA_THUMB: return arm32_is_nop_padding(code, avail, true);
        default:        return false;
    }
}

bool arch_arm_is_trap_padding(u8 isa, const u8* code, u32 avail) {
    switch (isa) {
        case ISA_ARM64: return arm64_is_trap_padding(code, avail);
        case ISA_ARM32: return arm32_is_trap_padding(code, avail, false);
        case ISA_THUMB: return arm32_is_trap_padding(code, avail, true);
        default:        return false;
    }
}
