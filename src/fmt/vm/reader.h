#pragma once
// Bounded byte reader for the managed / bytecode / container parsers (docs/MANAGED.md §2.10): every read is checked
// against the buffer; a failed read sets `bad`, returns 0 and leaves the position at the end, so a parser can read a
// whole record and check `bad` once. Little- and big-endian integers, LEB128 (wasm, dex) with a length cap, and
// modified UTF-8 (JVM / dex strings) to standard UTF-8.
#include "core/types.h"
#include <string.h>

struct VmReader {
    const u8* p;
    u64 size;
    u64 pos;
    bool bad;               // a read ran past the end / a LEB128 was malformed (sticky)
};

inline VmReader vr_make(const u8* p, u64 size, u64 pos = 0) { return VmReader{ p, size, pos <= size ? pos : size, pos > size }; }
inline u64 vr_left(const VmReader* r) { return r->size - r->pos; }
inline bool vr_has(const VmReader* r, u64 n) { return !r->bad && n <= r->size - r->pos; }
inline bool vr_fail(VmReader* r) { r->bad = true; r->pos = r->size; return false; }
inline bool vr_seek(VmReader* r, u64 pos) { if (pos > r->size) return vr_fail(r); r->pos = pos; return true; }
inline bool vr_skip(VmReader* r, u64 n) { if (!vr_has(r, n)) return vr_fail(r); r->pos += n; return true; }
// Pointer to the next n bytes (and advances), or null when fewer are left.
inline const u8* vr_bytes(VmReader* r, u64 n) {
    if (!vr_has(r, n)) { vr_fail(r); return nullptr; }
    const u8* q = r->p + r->pos;
    r->pos += n;
    return q;
}

inline u8 vr_u8(VmReader* r) { const u8* q = vr_bytes(r, 1); return q ? q[0] : 0; }
inline u16 vr_u16(VmReader* r) { const u8* q = vr_bytes(r, 2); return q ? (u16)(q[0] | q[1] << 8) : 0; }
inline u32 vr_u32(VmReader* r) { const u8* q = vr_bytes(r, 4); u32 v = 0; if (q) memcpy(&v, q, 4); return v; }
inline u64 vr_u64(VmReader* r) { const u8* q = vr_bytes(r, 8); u64 v = 0; if (q) memcpy(&v, q, 8); return v; }
inline u16 vr_u16be(VmReader* r) { const u8* q = vr_bytes(r, 2); return q ? (u16)(q[0] << 8 | q[1]) : 0; }
inline u32 vr_u32be(VmReader* r) {
    const u8* q = vr_bytes(r, 4);
    return q ? (u32)q[0] << 24 | (u32)q[1] << 16 | (u32)q[2] << 8 | q[3] : 0;
}
inline u64 vr_u64be(VmReader* r) { const u64 hi = vr_u32be(r); return hi << 32 | vr_u32be(r); }

// Unsigned LEB128 of at most `max_bits` (32 or 64): longer encodings or bits beyond max_bits set `bad`.
inline u64 vr_uleb(VmReader* r, u32 max_bits = 64) {
    u64 v = 0;
    for (u32 shift = 0;; shift += 7) {
        if (shift >= max_bits) { vr_fail(r); return 0; }
        const u8* q = vr_bytes(r, 1);
        if (!q) return 0;
        const u64 part = q[0] & 0x7F;
        if (shift + 7 > max_bits && (part >> (max_bits - shift))) { vr_fail(r); return 0; }
        v |= part << shift;
        if (!(q[0] & 0x80)) return v;
    }
}
inline u32 vr_uleb32(VmReader* r) { return (u32)vr_uleb(r, 32); }
// Signed LEB128 of at most `max_bits` (32 or 64), sign-extended.
inline i64 vr_sleb(VmReader* r, u32 max_bits = 64) {
    u64 v = 0;
    u32 shift = 0;
    u8 b = 0;
    do {
        if (shift >= max_bits) { vr_fail(r); return 0; }
        const u8* q = vr_bytes(r, 1);
        if (!q) return 0;
        b = q[0];
        if (max_bits == 64 && shift == 63) {
            if ((b & 0x80) || ((b & 0x7F) != 0 && (b & 0x7F) != 0x7F)) { vr_fail(r); return 0; }
        }
        v |= (u64)(b & 0x7F) << shift;
        shift += 7;
    } while (b & 0x80);
    if (shift < 64 && (b & 0x40)) v |= ~0ull << shift;
    if (max_bits < 64) {                                // must fit the signed range of max_bits
        const i64 s = (i64)v, lo = -((i64)1 << (max_bits - 1)), hi = ((i64)1 << (max_bits - 1)) - 1;
        if (s < lo || s > hi) { vr_fail(r); return 0; }
    }
    return (i64)v;
}
inline i32 vr_sleb32(VmReader* r) { return (i32)vr_sleb(r, 32); }
// dex uleb128p1: value - 1 (so 0 encodes -1 / NO_INDEX).
inline u32 vr_uleb32p1(VmReader* r) { return vr_uleb32(r) - 1; }

// Modified UTF-8 (JVM class files, dex): NUL as C0 80, supplementary characters as two 3-byte surrogates. Writes
// standard UTF-8 (NUL kept as the two bytes C0 80 so the output stays a C string; unpaired surrogates as U+FFFD) and
// NUL-terminates; returns the output length (truncated at cap - 1). `bad` (may be null) is set for malformed input,
// which is copied through byte by byte.
u32 mutf8_to_utf8(const u8* s, u32 n, char* out, u32 cap, bool* bad);
// Length in bytes of a NUL-terminated MUTF-8 string starting at s (at most n bytes; n if no terminator).
u32 mutf8_len(const u8* s, u32 n);
// True when the n bytes are valid MUTF-8 / UTF-8 (no NUL bytes, no truncated sequences).
bool mutf8_valid(const u8* s, u32 n);
