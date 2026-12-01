#pragma once
// Shared pieces of the demanglers: a capped output buffer and the per-call scratch allocator.
#include "core/arena.h"
#include "demangle/demangle.h"

// Output text, capped at cap - 1 characters. Overflow is sticky: printers stop once it is set.
struct DemOut {
    char* buf;
    u32 cap;
    u32 len;
    bool overflow;
};

inline void dem_out_init(DemOut* o, char* buf, u32 cap) {
    o->buf = buf;
    o->cap = cap;
    o->len = 0;
    o->overflow = cap == 0;
}
inline void dem_putc(DemOut* o, char c) {
    if (o->len + 1 < o->cap) o->buf[o->len++] = c;
    else o->overflow = true;
}
void dem_putn(DemOut* o, const char* s, u64 n);
void dem_puts(DemOut* o, const char* s);
void dem_putu(DemOut* o, u64 v);
void dem_puti(DemOut* o, i64 v);
inline char dem_back(const DemOut* o) { return o->len ? o->buf[o->len - 1] : 0; }

// Scratch memory for one demangle call (zeroed; null when the per-call budget is used up).
void* dem_alloc(Arena* a, u64 size);
template <class T> inline T* dem_new(Arena* a) { return (T*)dem_alloc(a, sizeof(T)); }
template <class T> inline T* dem_array(Arena* a, u64 n) { return (T*)dem_alloc(a, n * sizeof(T)); }

// Per-call limits shared by all schemes.
constexpr u32 DEM_MAX_INPUT = 64 * 1024;        // longer names are refused
constexpr u64 DEM_MAX_SCRATCH = 64 * MiB;       // scratch bytes per call
constexpr u32 DEM_MAX_STEPS = 4u << 20;         // print / expansion steps per call (backreference bombs)
constexpr uintptr_t DEM_MAX_STACK = 128 * 1024; // stack bytes the recursive parsers / printers may use

// Current stack position: recursion guards compare it with the position at entry (frame sizes differ between
// debug and release builds, so depth counters alone don't bound the stack).
inline uintptr_t dem_stack_pos() { return (uintptr_t)__builtin_frame_address(0); }
inline bool dem_stack_ok(uintptr_t base) { return base - dem_stack_pos() < DEM_MAX_STACK; }

// Per-thread workspace next to the scratch arena: not cleared between calls (the Itanium pending-node stack, the
// MSVC render buffer).
constexpr u32 DEM_WORK_SIZE = 128 * 1024;

// Scheme back ends: parse s[0..len) and print into out. Return false on malformed input or overflow.
bool dem_itanium(const char* s, u32 len, DemOut* out, u32 flags, Arena* scratch, u8* work);
bool dem_msvc(const char* s, u32 len, DemOut* out, u32 flags, Arena* scratch, u8* work);
bool dem_rust_v0(const char* s, u32 len, DemOut* out, u32 flags);
bool dem_rust_legacy(const char* s, u32 len, DemOut* out, u32 flags);
bool dem_is_rust_legacy(const char* s, u32 len);
