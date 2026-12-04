#pragma once
// Thin native-ISA dispatch facade across x86 (x86-16 / x86 / x86-64) and ARM (ARM32 / Thumb-2 / ARM64).
// Hot x86 paths stay inline and forward straight to arch/x86.h with zero overhead; ARM paths dispatch
// out-of-line in arch.cpp (wired to arm64.{h,cpp} and arm32.{h,cpp} in Wave 4B).
#include "arch/x86.h"
#include "fmt/image.h"

inline Arch arch_of_isa(u8 isa) {
    switch (isa) {
    case ISA_X86_16: return ARCH_X86_16;
    case ISA_X86:    return ARCH_X86;
    case ISA_X64:    return ARCH_X64;
    case ISA_ARM32:
    case ISA_THUMB:  return ARCH_ARM32;
    case ISA_ARM64:  return ARCH_ARM64;
    default:         return ARCH_NONE;
    }
}

inline u32 arch_max_insn_len(u8 isa) {
    if (isa_is_x86(isa)) return 15;
    if (isa_is_arm(isa)) return 4;
    return 15;
}

inline u32 arch_insn_align(u8 isa) {
    switch (isa) {
    case ISA_ARM64:
    case ISA_ARM32: return 4;
    case ISA_THUMB: return 2;
    default:        return 1;
    }
}

// Out-of-line ARM dispatch hooks (defined in arch.cpp; plugged into arm64/arm32 VIXL wrappers in Wave 4B).
u32 arch_arm_decode(u8 isa, const u8* code, u32 avail, u64 base, Rva rva, Insn* out);
u32 arch_arm_format(u8 isa, const u8* code, u32 avail, u64 va, char* buf, u32 cap, SymbolizeFn sym, void* user);
const char* arch_arm_mnemonic_name(u8 isa, u16 mnemonic);
u8 arch_arm_mem_access(u8 isa, const u8* code, u32 avail);
u32 arch_arm_imm_values(u8 isa, const u8* code, u32 avail, u64* out, u32 max);
bool arch_arm_is_nop_padding(u8 isa, const u8* code, u32 avail);
bool arch_arm_is_trap_padding(u8 isa, const u8* code, u32 avail);

inline u32 arch_decode(u8 isa, const u8* code, u32 avail, u64 base, Rva rva, Insn* out) {
    if (isa_is_x86(isa)) return x86_decode(arch_of_isa(isa), code, avail, base, rva, out);
    return arch_arm_decode(isa, code, avail, base, rva, out);
}

inline u32 arch_format(u8 isa, const u8* code, u32 avail, u64 va, char* buf, u32 cap, SymbolizeFn sym, void* user) {
    if (isa_is_x86(isa)) return x86_format(arch_of_isa(isa), code, avail, va, buf, cap, sym, user);
    return arch_arm_format(isa, code, avail, va, buf, cap, sym, user);
}

inline const char* arch_mnemonic_name(u8 isa, u16 mnemonic) {
    if (isa_is_x86(isa)) return x86_mnemonic_name(mnemonic);
    return arch_arm_mnemonic_name(isa, mnemonic);
}

inline u8 arch_mem_access(u8 isa, const u8* code, u32 avail) {
    if (isa_is_x86(isa)) return x86_mem_access(arch_of_isa(isa), code, avail);
    return arch_arm_mem_access(isa, code, avail);
}

inline u32 arch_imm_values(u8 isa, const u8* code, u32 avail, u64* out, u32 max) {
    if (isa_is_x86(isa)) return x86_imm_values(arch_of_isa(isa), code, avail, out, max);
    return arch_arm_imm_values(isa, code, avail, out, max);
}

inline bool arch_is_nop_padding(u8 isa, const u8* code, u32 avail) {
    if (isa_is_x86(isa)) {
        u32 i = 0;
        while (i < avail && i < 8 && (code[i] == 0x66 || code[i] == 0x2E)) ++i;
        if (i < avail && code[i] == 0x90) return true;
        return i + 1 < avail && code[i] == 0x0F && code[i + 1] == 0x1F;
    }
    return arch_arm_is_nop_padding(isa, code, avail);
}

inline bool arch_is_trap_padding(u8 isa, const u8* code, u32 avail) {
    if (isa_is_x86(isa)) return avail >= 1 && code[0] == 0xCC;
    return arch_arm_is_trap_padding(isa, code, avail);
}
