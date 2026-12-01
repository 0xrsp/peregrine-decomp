#pragma once
// Zydis setup per Arch for the modules that need full decodes or the encoder (search, assembler, patching,
// exports). Include only from .cpp files inside peregrine_core (Zydis is a private dependency).
#include "fmt/image.h"
#include <Zydis.h>

inline ZydisMachineMode zyd_mode(Arch arch) {
    switch (arch) {
        case ARCH_X64: return ZYDIS_MACHINE_MODE_LONG_64;
        case ARCH_X86_16: return ZYDIS_MACHINE_MODE_REAL_16;
        default: return ZYDIS_MACHINE_MODE_LEGACY_32;
    }
}

inline ZydisStackWidth zyd_stack(Arch arch) {
    switch (arch) {
        case ARCH_X64: return ZYDIS_STACK_WIDTH_64;
        case ARCH_X86_16: return ZYDIS_STACK_WIDTH_16;
        default: return ZYDIS_STACK_WIDTH_32;
    }
}

// ZydisDecoderInit only fills a few fields: cheap enough to call per operation.
inline void zyd_decoder(ZydisDecoder* d, Arch arch) { ZydisDecoderInit(d, zyd_mode(arch), zyd_stack(arch)); }

inline u32 arch_bits(Arch arch) { return arch == ARCH_X64 ? 64 : arch == ARCH_X86_16 ? 16 : 32; }
