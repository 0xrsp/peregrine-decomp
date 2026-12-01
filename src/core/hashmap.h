#pragma once
// Open-addressing hash map from a u64 key to a u32 value (linear probing, power-of-two capacity, POD storage).
// Keys are usually hashes (hash64 of a string, an address); callers verify the value when the key is a hash.
// Key HM_EMPTY is reserved.
#include "core/types.h"

constexpr u64 HM_EMPTY = ~0ull;

struct HashMap {
    u64* keys;
    u32* vals;
    u32 cap;            // power of two (0 = not allocated)
    u32 count;
};

bool hm_put(HashMap* m, u64 key, u32 val);                 // insert or overwrite; false when out of memory
bool hm_get(const HashMap* m, u64 key, u32* val);
bool hm_remove(HashMap* m, u64 key);                       // backward-shift deletion, no tombstones
void hm_clear(HashMap* m);                                 // keeps the storage
void hm_free(HashMap* m);

// 64-bit hash of bytes / a NUL-terminated string (FNV-1a with a final avalanche); never returns HM_EMPTY.
u64 hash64(const void* data, u64 len);
u64 hash64_str(const char* s);
