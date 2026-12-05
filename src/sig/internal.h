#pragma once
// Shared by the signature generator and matcher.
#include "sig/sig.h"
#include "arch/x86.h"
#include "zc/fnv.h"

// Final avalanche of the body hashes (MurmurHash3 fmix64's first half; not zc/fnv.h's hash_mix64).
inline u64 sig_hash_finish(u64 h) {
    h ^= h >> 33;
    h *= 0xFF51AFD7ED558CCDull;
    h ^= h >> 33;
    return h;
}

// Hash of a function body whose relocated bytes are already zeroed (FNV-1a 64 + avalanche). Fixed forever: it is
// stored in .pgsig files.
inline u64 sig_body_hash(const u8* p, u32 n) { return sig_hash_finish(fnv1a64(p, n)); }

// Display name of a library symbol (demangled short form; x86 COFF C names without the leading underscore).
void sig_display_name(const char* raw, Arch arch, u8 family, char* out, u32 cap);
