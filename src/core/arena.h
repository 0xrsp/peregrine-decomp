#pragma once
// Linear allocator over one reserved address range: commit on demand, free everything at once.
// All analysis tables live in arenas; nothing is freed individually.
#include "core/types.h"

struct Arena {
    u8* base;
    u64 reserved;       // address space reserved at init
    u64 committed;      // bytes committed from base
    u64 used;           // bytes handed out
    u64 high;           // high-water mark of `used` (memory above it is still zero)
};

bool arena_init(Arena* a, u64 reserve);        // reserves address space only (e.g. 64 GiB is fine)
void arena_free(Arena* a);
void arena_reset(Arena* a);                    // keeps the committed pages
void* arena_push(Arena* a, u64 size, u64 align = 16);      // zeroed; null when the reservation is exhausted
// Not cleared: memory reused after a reset keeps old contents (scratch the caller fills completely).
void* arena_push_raw(Arena* a, u64 size, u64 align = 16);
char* arena_strdup(Arena* a, const char* s, u64 len);     // copies len bytes + NUL

template <class T> inline T* arena_push_array(Arena* a, u64 count) {
    if constexpr (sizeof(T) > 1) {
        if (count > ~0ull / sizeof(T)) return nullptr;
    }
    return (T*)arena_push(a, count * sizeof(T), alignof(T) < 16 ? 16 : alignof(T));
}
template <class T> inline T* arena_push_array_raw(Arena* a, u64 count) {
    if constexpr (sizeof(T) > 1) {
        if (count > ~0ull / sizeof(T)) return nullptr;
    }
    return (T*)arena_push_raw(a, count * sizeof(T), alignof(T) < 16 ? 16 : alignof(T));
}
