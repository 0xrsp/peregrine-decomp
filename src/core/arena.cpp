#include "core/arena.h"
#include <windows.h>
#include <string.h>

static constexpr u64 COMMIT_GRANULE = 1 * MiB;

bool arena_init(Arena* a, u64 reserve) {
    *a = {};
    a->base = (u8*)VirtualAlloc(nullptr, reserve, MEM_RESERVE, PAGE_READWRITE);
    if (!a->base) return false;
    a->reserved = reserve;
    return true;
}

void arena_free(Arena* a) {
    if (a->base) VirtualFree(a->base, 0, MEM_RELEASE);
    *a = {};
}

void arena_reset(Arena* a) {
    a->used = 0;
}

void* arena_push(Arena* a, u64 size, u64 align) {
    const u64 start = (a->used + align - 1) & ~(align - 1);
    const u64 end = start + size;
    if (end > a->reserved || end < start) return nullptr;
    if (end > a->committed) {
        u64 want = (end + COMMIT_GRANULE - 1) & ~(COMMIT_GRANULE - 1);
        if (want > a->reserved) want = a->reserved;
        if (!VirtualAlloc(a->base + a->committed, want - a->committed, MEM_COMMIT, PAGE_READWRITE)) return nullptr;
        a->committed = want;
    }
    // Pages past the high-water mark are fresh from VirtualAlloc (zero); only memory reused after a reset
    // needs clearing.
    u8* p = a->base + start;
    if (start < a->high) memset(p, 0, (end < a->high ? end : a->high) - start);
    a->used = end;
    if (end > a->high) a->high = end;
    return p;
}

char* arena_strdup(Arena* a, const char* s, u64 len) {
    char* p = (char*)arena_push(a, len + 1, 1);
    if (p) memcpy(p, s, len);
    return p;
}
