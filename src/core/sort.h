#pragma once
// LSD radix sort on a u32 or u64 key extracted from each element. Stable, O(n), needs a scratch array of the same
// size. Tables are built by appending and sorted once with this (DESIGN.md §5).
#include "core/types.h"
#include <string.h>

// Sorts `a[0..n)` by key(a[i]) (u32 or u64). `tmp` must hold n elements. Skips byte passes whose digit is
// the same for every element, so small key ranges cost few passes.
template <class T, class KeyFn> void radix_sort(T* a, T* tmp, u32 n, KeyFn key) {
    if (n < 2) return;
    using K = decltype(key(a[0]));
    constexpr u32 PASSES = sizeof(K);
    u32 hist[PASSES][256];
    memset(hist, 0, sizeof(hist));
    for (u32 i = 0; i < n; ++i) {
        const K k = key(a[i]);
        for (u32 p = 0; p < PASSES; ++p) ++hist[p][(k >> (p * 8)) & 0xFF];
    }
    T* src = a;
    T* dst = tmp;
    for (u32 p = 0; p < PASSES; ++p) {
        u32* h = hist[p];
        bool trivial = false;
        for (u32 d = 0; d < 256; ++d)
            if (h[d]) { trivial = h[d] == n; break; }
        if (trivial) continue;
        u32 sum = 0;
        for (u32 d = 0; d < 256; ++d) { const u32 c = h[d]; h[d] = sum; sum += c; }
        for (u32 i = 0; i < n; ++i) dst[h[(key(src[i]) >> (p * 8)) & 0xFF]++] = src[i];
        T* t = src; src = dst; dst = t;
    }
    if (src != a) memcpy(a, src, (size_t)n * sizeof(T));
}

// Sorts a u32 array in place.
void radix_sort_u32(u32* a, u32* tmp, u32 n);
