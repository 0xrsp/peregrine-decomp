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

// Like ZydisDecoderDecodeFull without zero-filling unused slots up to ZYDIS_MAX_OPERAND_COUNT (~1 KiB memset).
// Callers must only read ops[0 .. in->operand_count - 1].
inline bool zyd_decode_ops(const ZydisDecoder* d, const void* code, u32 avail, ZydisDecodedInstruction* in,
                           ZydisDecodedOperand* ops) {
    ZydisDecoderContext ctx;
    if (!avail || !ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(d, &ctx, code, avail, in))) return false;
    return !in->operand_count || ZYAN_SUCCESS(ZydisDecoderDecodeOperands(d, &ctx, in, ops, in->operand_count));
}

// Visible-operands-only decode (formatting, scalar search, imm checks): skips hidden operands and zero-fill.
inline bool zyd_decode_visible(const ZydisDecoder* d, const void* code, u32 avail, ZydisDecodedInstruction* in,
                               ZydisDecodedOperand* ops) {
    ZydisDecoderContext ctx;
    if (!avail || !ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(d, &ctx, code, avail, in))) return false;
    return !in->operand_count_visible || ZYAN_SUCCESS(ZydisDecoderDecodeOperands(d, &ctx, in, ops, in->operand_count_visible));
}

inline u32 arch_bits(Arch arch) { return arch == ARCH_X64 ? 64 : arch == ARCH_X86_16 ? 16 : 32; }
