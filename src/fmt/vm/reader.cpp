// Modified UTF-8 (JVMS §4.4.7, dex "MUTF-8") -> standard UTF-8.
#include "fmt/vm/reader.h"

namespace {
struct U8Out {
    char* out;
    u32 cap, n;
    void put(const char* s, u32 len) {
        if (!cap || n + len + 1 > cap) { full = true; return; }
        memcpy(out + n, s, len);
        n += len;
    }
    bool full;
};

u32 cont(const u8* s, u32 n, u32 i, u32 count) {   // number of continuation bytes present at s[i..]
    u32 k = 0;
    while (k < count && i + k < n && (s[i + k] & 0xC0) == 0x80) ++k;
    return k;
}
}  // namespace

u32 mutf8_to_utf8(const u8* s, u32 n, char* out, u32 cap, bool* bad) {
    U8Out o = { out, cap, 0, false };
    bool malformed = false;
    for (u32 i = 0; i < n && !o.full;) {
        const u8 c = s[i];
        if (c >= 0x01 && c < 0x80) { o.put((const char*)s + i, 1); ++i; continue; }
        if (c == 0) { malformed = true; o.put("\xC0\x80", 2); ++i; continue; }
        if ((c & 0xE0) == 0xC0 && cont(s, n, i + 1, 1) == 1 && (c >= 0xC2 || (c == 0xC0 && s[i + 1] == 0x80))) {
            o.put((const char*)s + i, 2); i += 2; continue;
        }
        if ((c & 0xF0) == 0xE0 && cont(s, n, i + 1, 2) == 2) {
            const u32 cp = (u32)(c & 0x0F) << 12 | (u32)(s[i + 1] & 0x3F) << 6 | (s[i + 2] & 0x3F);
            if (cp >= 0x800) {
                if (cp >= 0xD800 && cp <= 0xDBFF && i + 5 < n && (s[i + 3] & 0xF0) == 0xE0 && cont(s, n, i + 4, 2) == 2) {
                    const u32 lo = (u32)(s[i + 3] & 0x0F) << 12 | (u32)(s[i + 4] & 0x3F) << 6 | (s[i + 5] & 0x3F);
                    if (lo >= 0xDC00 && lo <= 0xDFFF) {
                        const u32 v = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                        const char u[4] = { (char)(0xF0 | v >> 18), (char)(0x80 | ((v >> 12) & 0x3F)),
                                            (char)(0x80 | ((v >> 6) & 0x3F)), (char)(0x80 | (v & 0x3F)) };
                        o.put(u, 4);
                        i += 6;
                        continue;
                    }
                }
                if (cp >= 0xD800 && cp <= 0xDFFF) { malformed = true; o.put("\xEF\xBF\xBD", 3); i += 3; continue; }
                o.put((const char*)s + i, 3);
                i += 3;
                continue;
            }
        }
        if ((c & 0xF8) == 0xF0 && cont(s, n, i + 1, 3) == 3) {
            const u32 cp = (u32)(c & 0x07) << 18 | (u32)(s[i + 1] & 0x3F) << 12 |
                           (u32)(s[i + 2] & 0x3F) << 6 | (s[i + 3] & 0x3F);
            if (cp >= 0x10000 && cp <= 0x10FFFF) { o.put((const char*)s + i, 4); i += 4; continue; }
        }
        malformed = true;
        o.put((const char*)s + i, 1);
        ++i;
    }
    if (cap) out[o.n < cap ? o.n : cap - 1] = 0;
    if (bad) *bad = malformed;
    return o.n;
}

u32 mutf8_len(const u8* s, u32 n) {
    for (u32 i = 0; i < n; ++i)
        if (!s[i]) return i;
    return n;
}

bool mutf8_valid(const u8* s, u32 n) {
    for (u32 i = 0; i < n;) {
        const u8 c = s[i];
        if (!c) return false;
        if (c < 0x80) { ++i; continue; }
        if ((c & 0xE0) == 0xC0) {
            if (cont(s, n, i + 1, 1) != 1 || (c < 0xC2 && !(c == 0xC0 && s[i + 1] == 0x80))) return false;
            i += 2;
        } else if ((c & 0xF0) == 0xE0) {
            if (cont(s, n, i + 1, 2) != 2) return false;
            const u32 cp = (u32)(c & 0x0F) << 12 | (u32)(s[i + 1] & 0x3F) << 6 | (s[i + 2] & 0x3F);
            if (cp < 0x800) return false;
            i += 3;
        } else if ((c & 0xF8) == 0xF0) {
            if (cont(s, n, i + 1, 3) != 3) return false;
            const u32 cp = (u32)(c & 0x07) << 18 | (u32)(s[i + 1] & 0x3F) << 12 |
                           (u32)(s[i + 2] & 0x3F) << 6 | (s[i + 3] & 0x3F);
            if (cp < 0x10000 || cp > 0x10FFFF) return false;
            i += 4;
        } else {
            return false;
        }
    }
    return true;
}
