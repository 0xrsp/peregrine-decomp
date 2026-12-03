#pragma once
// Fast-path x86-64 decoder and Intel-syntax formatter for the ~85-90% most common legacy-prefix-free instructions.
// Everything outside this subset (legacy prefixes, VEX/EVEX, SIMD/x87, rare opcodes, x86-16/32) returns false so the
// caller falls back to Zydis. Every field and formatted string matches Zydis byte-for-byte (verified by test_x86_fast).
#include "arch/x86.h"
#include "arch/x86_ops.h"

// Fast-path for x86_decode_cs (64-bit only). Returns true if handled (sets *out and *out_len); false = use Zydis.
bool x86_fast_decode64(const u8* code, u32 avail, u64 base, Rva rva, Insn* out, u32* out_len);

// Fast-path for x86_decode_ops (64-bit only). Returns true if handled (fills *out); false = use Zydis.
bool x86_fast_decode_ops64(const u8* code, u32 avail, u64 va, X86Ins* out);

// Fast-path for x86_format_cs (64-bit only). Returns true if handled (writes buf, sets *out_len); false = use Zydis.
bool x86_fast_format64(const u8* code, u32 avail, u64 va, char* buf, u32 cap, SymbolizeFn sym, void* user,
                       u32* out_len);

// Zydis-only 64-bit reference paths (bypassing the fast path) for differential verification in tests/test_x86_fast.cpp.
u32 x86_decode64_zydis(const u8* code, u32 avail, u64 base, Rva rva, Insn* out);
bool x86_decode_ops64_zydis(const u8* code, u32 avail, u64 va, X86Ins* out);
u32 x86_format64_zydis(const u8* code, u32 avail, u64 va, char* buf, u32 cap, SymbolizeFn sym, void* user);
