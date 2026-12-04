#pragma once
// Shared between the files of types/ (not part of the public API).
#include "types/types.h"
#include <stdlib.h>

u32 tt_hash_str(const char* s, u32 len);
u32 tt_hash_u32(u32 x);
void tt_hidx_free(HIdx* h);
bool tt_rebuild_indices(TypeTable* t);          // all name indices from the tables (after loading an archive)

// Adds entity `id` with hash `hash`; `hash_of(entity)` recomputes the hash of stored entities when growing.
template <class HashOf> bool tt_hidx_add(HIdx* h, u32 hash, u32 id, HashOf hash_of) {
    if ((h->count + 1) * 4 > h->cap * 3) {
        const u32 cap = h->cap ? h->cap * 2 : 256;
        u32* slots = (u32*)calloc(cap, sizeof(u32));
        if (!slots) return false;
        for (u32 i = 0; i < h->cap; ++i) {
            const u32 v = h->slots[i];
            if (!v) continue;
            u32 j = hash_of(v - 1) & (cap - 1);
            while (slots[j]) j = (j + 1) & (cap - 1);
            slots[j] = v;
        }
        if (!h->borrowed) free(h->slots);
        h->slots = slots;
        h->cap = cap;
        h->borrowed = false;
    }
    u32 j = hash & (h->cap - 1);
    while (h->slots[j]) j = (j + 1) & (h->cap - 1);
    h->slots[j] = id + 1;
    ++h->count;
    return true;
}

// First entity on the probe path of `hash` for which `eq(entity)` holds, or ~0u.
template <class Eq> u32 tt_hidx_find(const HIdx* h, u32 hash, Eq eq) {
    if (!h->cap) return ~0u;
    for (u32 j = hash & (h->cap - 1);; j = (j + 1) & (h->cap - 1)) {
        const u32 v = h->slots[j];
        if (!v) return ~0u;
        if (eq(v - 1)) return v - 1;
    }
}
u32 tt_push_type(TypeTable* t, const Type& ty);
void tt_unmap(TypeTable* t);                    // archive.cpp: releases the mapping of a loaded archive

// Lookups by (pointer, length) for the parser (0 when missing).
u32 tt_find_typedef_n(const TypeTable* t, const char* s, u32 len);
u32 tt_find_tag_n(const TypeTable* t, const char* s, u32 len);
u32 tt_find_const_n(const TypeTable* t, const char* s, u32 len);

inline u8 tt_log2(u32 x) {
    u8 n = 0;
    while (x > 1) { x >>= 1; ++n; }
    return n;
}

inline bool tt_is_msvc(Abi abi) {
    return abi == ABI_WIN32 || abi == ABI_WIN64 || abi == ABI_UEFI ||
           abi == ABI_WIN64_ARM64 || abi == ABI_WIN32_ARM || abi == ABI_UEFI_ARM64 || abi == ABI_UEFI_ARM32 ||
           abi == ABI_NONE;
}
inline bool tt_is_arm(Abi abi) { return abi >= ABI_WIN64_ARM64 && abi <= ABI_UEFI_ARM32; }
inline bool tt_is_darwin(Abi abi) {
    return abi == ABI_DARWIN32 || abi == ABI_DARWIN64 || abi == ABI_DARWIN_ARM32 || abi == ABI_DARWIN_ARM64;
}

// Debug info converters (conv_common.cpp): defines a record by the ABI rules and keeps the recorded layout when
// they disagree; sorts / dedups an rva list.
struct TypeConvStats;
struct DebugTyped;
void tt_define_checked(TypeTable* t, u32 id, const Member* given, u32 n, u32 size, TypeConvStats* st);
void tt_sort_typed(Vec<DebugTyped>* v);

// Text appending helpers (print.cpp, also used by the parser for messages).
void tt_puts(Vec<char>* out, const char* s);
void tt_putn(Vec<char>* out, const char* s, u32 n);
void tt_printf(Vec<char>* out, const char* fmt, ...);
