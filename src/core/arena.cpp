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

void* arena_push_raw(Arena* a, u64 size, u64 align) {
    if (!align || (align & (align - 1))) return nullptr;
    const u64 start = (a->used + align - 1) & ~(align - 1);
    if (start < a->used || start > a->reserved || size > a->reserved - start) return nullptr;
    const u64 end = start + size;
    if (end > a->committed) {
        u64 want = (end + COMMIT_GRANULE - 1) & ~(COMMIT_GRANULE - 1);
        if (want < end || want > a->reserved) want = a->reserved;
        if (!VirtualAlloc(a->base + a->committed, want - a->committed, MEM_COMMIT, PAGE_READWRITE)) return nullptr;
        a->committed = want;
    }
    a->used = end;
    if (end > a->high) a->high = end;
    return a->base + start;
}

void* arena_push(Arena* a, u64 size, u64 align) {
    const u64 high = a->high;
    u8* p = (u8*)arena_push_raw(a, size, align);
    // Pages past the high-water mark are fresh from VirtualAlloc (zero); only memory reused after a reset
    // needs clearing.
    if (p && p < a->base + high) memset(p, 0, (p + size < a->base + high ? p + size : a->base + high) - p);
    return p;
}

char* arena_strdup(Arena* a, const char* s, u64 len) {
    if (len == ~0ull) return nullptr;
    char* p = (char*)arena_push(a, len + 1, 1);
    if (p && len) memcpy(p, s, len);
    return p;
}
