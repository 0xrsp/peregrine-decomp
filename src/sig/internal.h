#pragma once
// Shared by the signature generator and matcher.
#include "sig/sig.h"
#include "arch/x86.h"

// Hash of a function body whose relocated bytes are already zeroed (FNV-1a 64 + avalanche). Fixed forever: it is
// stored in .pgsig files.
inline u64 sig_body_hash(const u8* p, u32 n) {
    u64 h = 0xCBF29CE484222325ull;
    for (u32 i = 0; i < n; ++i) h = (h ^ p[i]) * 0x100000001B3ull;
    h ^= h >> 33;
    h *= 0xFF51AFD7ED558CCDull;
    h ^= h >> 33;
    return h;
}

// Display name of a library symbol (demangled short form; x86 COFF C names without the leading underscore).
void sig_display_name(const char* raw, Arch arch, u8 family, char* out, u32 cap);
