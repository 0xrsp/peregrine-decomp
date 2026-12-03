#pragma once
// Bounds-checked little-endian reader shared by the DWARF / CFI / LSDA / Go parsers. A read past `end` sets
// `bad`, returns 0 and parks the cursor at `end`, so callers check `bad` once per record instead of per field.
#include "core/types.h"
#include <string.h>

struct Cur {
    const u8* p;
    const u8* end;
    bool bad;
};

inline Cur cur_make(const u8* p, u64 size) { return Cur{ p, p + size, false }; }
inline u64 cur_left(const Cur* c) { return (u64)(c->end - c->p); }

inline bool cur_need(Cur* c, u64 n) {
    if (cur_left(c) >= n) return true;
    c->bad = true;
    c->p = c->end;
    return false;
}

inline u8 cur_u8(Cur* c) { return cur_need(c, 1) ? *c->p++ : 0; }
inline u16 cur_u16(Cur* c) {
    if (!cur_need(c, 2)) return 0;
    u16 v; memcpy(&v, c->p, 2); c->p += 2; return v;
}
inline u32 cur_u24(Cur* c) {
    if (!cur_need(c, 3)) return 0;
    const u32 v = (u32)c->p[0] | (u32)c->p[1] << 8 | (u32)c->p[2] << 16; c->p += 3; return v;
}
inline u32 cur_u32(Cur* c) {
    if (!cur_need(c, 4)) return 0;
    u32 v; memcpy(&v, c->p, 4); c->p += 4; return v;
}
inline u64 cur_u64(Cur* c) {
    if (!cur_need(c, 8)) return 0;
    u64 v; memcpy(&v, c->p, 8); c->p += 8; return v;
}
inline void cur_skip(Cur* c, u64 n) {
    if (cur_need(c, n)) c->p += n;
}

// Unsigned value of 1 / 2 / 4 / 8 bytes (other sizes: bad).
inline u64 cur_uN(Cur* c, u32 n) {
    switch (n) {
    case 1: return cur_u8(c);
    case 2: return cur_u16(c);
    case 4: return cur_u32(c);
    case 8: return cur_u64(c);
    default: c->bad = true; c->p = c->end; return 0;
    }
}

inline u64 cur_uleb(Cur* c) {
    u64 v = 0;
    u32 shift = 0;
    for (u32 n = 0; n < 10 && c->p < c->end; ++n) {
        const u8 b = *c->p++;
        if (shift < 64) v |= (u64)(b & 0x7F) << shift;
        shift += 7;
        if (!(b & 0x80)) return v;
    }
    c->bad = true;
    return 0;
}

inline i64 cur_sleb(Cur* c) {
    u64 v = 0;
    u32 shift = 0;
    for (u32 n = 0; n < 10 && c->p < c->end; ++n) {
        const u8 b = *c->p++;
        if (shift < 64) v |= (u64)(b & 0x7F) << shift;
        shift += 7;
        if (!(b & 0x80)) {
            if (shift < 64 && (b & 0x40)) v |= ~0ull << shift;
            return (i64)v;
        }
    }
    c->bad = true;
    return 0;
}

// NUL-terminated string inside the buffer; null (and bad) when unterminated.
inline const char* cur_cstr(Cur* c, u32* len) {
    const u8* nul = (const u8*)memchr(c->p, 0, (size_t)cur_left(c));
    if (!nul) { c->bad = true; c->p = c->end; if (len) *len = 0; return nullptr; }
    const char* s = (const char*)c->p;
    if (len) *len = (u32)(nul - c->p);
    c->p = nul + 1;
    return s;
}

// Initial length of a DWARF unit / CIE: 32-bit, or 0xFFFFFFFF + 64-bit. Sets *offset_size to 4 / 8.
inline u64 cur_initial_length(Cur* c, u32* offset_size) {
    const u32 l = cur_u32(c);
    if (l == 0xFFFFFFFFu) { *offset_size = 8; return cur_u64(c); }
    *offset_size = 4;
    if (l >= 0xFFFFFFF0u) { c->bad = true; return 0; }      // reserved values
    return l;
}
