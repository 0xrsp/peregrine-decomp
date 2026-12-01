#pragma once
// Shared helpers of the diff area: hashing, per-instruction masking / classification (Zydis inside insn.cpp),
// one-permutation MinHash.
#include "diff/diff.h"

inline u64 mix64(u64 x) {                 // splitmix64 finalizer
    x ^= x >> 30; x *= 0xBF58476D1CE4E5B9ull;
    x ^= x >> 27; x *= 0x94D049BB133111EBull;
    x ^= x >> 31;
    return x;
}
inline u64 hash_combine(u64 h, u64 v) { return mix64(h ^ (v + 0x9E3779B97F4A7C15ull + (h << 6) + (h >> 2))); }
u64 hash_bytes(const void* p, u64 n, u64 seed);

// One decoded instruction, normalized for comparison across versions.
struct InsnInfo {
    u8 len;
    u8 cls;                               // InsnClass
    u16 mnemonic;
    u8 const_count;
    u64 consts[2];                        // plain immediates >= 0x100 (not addresses, not stack adjustments)
    u8 addr_count;
    Rva addrs[2];                         // address operands (branch target, rip-relative, absolute), operand order
    u64 h_exact;                          // raw bytes
    u64 h_masked;                         // mnemonic + bytes with relative targets / addresses zeroed
    u64 h_fuzzy;                          // h_masked with stack-frame adjustments zeroed too (similarity only)
};

// Decodes the instruction at `rva` of `img`. False (and a 1-byte "invalid" record) when it doesn't decode.
bool insn_info(const Image* img, Rva rva, InsnInfo* out);

// Fills `out[DIFF_MINHASH]` from `n` 64-bit shingle hashes (one-permutation hashing + rotation densification).
void minhash_build(const u64* shingles, u32 n, u32* out);

// Similarity helpers shared by matching and the corpus.
inline f32 ratio_sim(u32 x, u32 y) { return x == y ? 1.0f : (x < y ? (f32)(x + 1) / (f32)(y + 1) : (f32)(y + 1) / (f32)(x + 1)); }
f32 hist_similarity(const u16* a, const u16* b, u32 n);       // sum(min) / sum(max)
f32 sorted_jaccard_u64(const u64* a, u32 na, const u64* b, u32 nb);
