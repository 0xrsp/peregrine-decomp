#include "core/lz4.h"
#include <string.h>

namespace {

constexpr u32 LZ4_MAX_INPUT = 0x7E000000u;
constexpr u32 LZ4_MIN_MATCH = 4;
constexpr u32 LZ4_LAST_LITERALS = 5;
constexpr u32 LZ4_MFLIMIT = 12;
constexpr u32 LZ4_MAX_DIST = 65535;
constexpr u32 LZ4_HASH_LOG = 13;                // 8192 entries = 32 KiB on stack
constexpr u32 LZ4_HASH_SIZE = 1u << LZ4_HASH_LOG;

inline u32 read32(const u8* p) {
    u32 v;
    memcpy(&v, p, sizeof(v));
    return v;
}

inline u64 read64(const u8* p) {
    u64 v;
    memcpy(&v, p, sizeof(v));
    return v;
}

inline u32 hash4(u32 v) { return (v * 2654435761u) >> (32 - LZ4_HASH_LOG); }

inline u32 count_match(const u8* p, const u8* ref, const u8* limit) {
    const u8* start = p;
    while (p + 8 <= limit) {
        const u64 diff = read64(p) ^ read64(ref);
        if (diff) return (u32)(p - start) + (u32)(__builtin_ctzll(diff) >> 3);
        p += 8;
        ref += 8;
    }
    while (p < limit && *p == *ref) {
        ++p;
        ++ref;
    }
    return (u32)(p - start);
}

inline bool emit_ext_len(u8** op_io, const u8* oend, u32 len) {
    u8* op = *op_io;
    while (len >= 255) {
        if (op >= oend) return false;
        *op++ = 255;
        len -= 255;
    }
    if (op >= oend) return false;
    *op++ = (u8)len;
    *op_io = op;
    return true;
}

}  // namespace

u32 lz4_compress_bound(u32 src_len) {
    if (src_len > LZ4_MAX_INPUT) return 0;
    return src_len + src_len / 255u + 16u;
}

u32 lz4_compress(const u8* src, u32 src_len, u8* dst, u32 dst_cap) {
    if (!src || !src_len || src_len > LZ4_MAX_INPUT || !dst || !dst_cap) return 0;

    u8* op = dst;
    const u8* const oend = dst + dst_cap;
    u32 anchor = 0;

    if (src_len >= LZ4_MFLIMIT + 1) {
        u32 ht[LZ4_HASH_SIZE];
        memset(ht, 0, sizeof(ht));

        const u32 mflimit = src_len - LZ4_MFLIMIT;
        const u32 matchlimit = src_len - LZ4_LAST_LITERALS;
        ht[hash4(read32(src))] = 0;
        u32 p = 1;

        for (;;) {
            u32 ref = 0;
            u32 miss = 1u << 6;
            bool found = false;
            while (p <= mflimit) {
                const u32 step = miss >> 6;
                const u32 cur_val = read32(src + p);
                const u32 h = hash4(cur_val);
                ref = ht[h];
                ht[h] = p;
                if (p - ref <= LZ4_MAX_DIST && read32(src + ref) == cur_val) {
                    found = true;
                    break;
                }
                p += step;
                ++miss;
            }
            if (!found) break;

            // Extend match backwards while literals allow.
            while (p > anchor && ref > 0 && src[p - 1] == src[ref - 1]) {
                --p;
                --ref;
            }

            // Emit literals [anchor, p).
            const u32 lit_len = p - anchor;
            if (op >= oend) return 0;
            u8* token = op++;
            if (lit_len >= 15) {
                *token = 0xF0u;
                if (!emit_ext_len(&op, oend, lit_len - 15u)) return 0;
            } else {
                *token = (u8)(lit_len << 4);
            }
            if (lit_len > (u32)(oend - op)) return 0;
            if (lit_len) {
                if (lit_len <= 8 && (size_t)(oend - op) >= 8) {
                    memcpy(op, src + anchor, 8);
                } else if (lit_len <= 16 && (size_t)(oend - op) >= 16) {
                    memcpy(op, src + anchor, 16);
                } else {
                    memcpy(op, src + anchor, lit_len);
                }
                op += lit_len;
            }

            // Encode match (and any immediately following zero-literal matches).
            for (;;) {
                const u32 dist = p - ref;
                if ((u32)(oend - op) < 2) return 0;
                op[0] = (u8)(dist & 0xFFu);
                op[1] = (u8)((dist >> 8) & 0xFFu);
                op += 2;

                const u32 ml = count_match(src + p + LZ4_MIN_MATCH, src + ref + LZ4_MIN_MATCH, src + matchlimit);
                if (ml >= 15) {
                    *token |= 0x0Fu;
                    if (!emit_ext_len(&op, oend, ml - 15u)) return 0;
                } else {
                    *token |= (u8)ml;
                }

                p += LZ4_MIN_MATCH + ml;
                anchor = p;
                if (p > mflimit) goto emit_last;

                ht[hash4(read32(src + p - 2))] = p - 2;
                const u32 cur_val = read32(src + p);
                const u32 h = hash4(cur_val);
                ref = ht[h];
                ht[h] = p;
                if (p - ref > LZ4_MAX_DIST || read32(src + ref) != cur_val) {
                    ++p;
                    break;
                }
                if (op >= oend) return 0;
                token = op++;
                *token = 0;
            }
        }
    }

emit_last:
    // Last sequence: remaining literals, no match offset.
    const u32 last_lit = src_len - anchor;
    if (op >= oend) return 0;
    if (last_lit >= 15) {
        *op++ = 0xF0u;
        if (!emit_ext_len(&op, oend, last_lit - 15u)) return 0;
    } else {
        *op++ = (u8)(last_lit << 4);
    }
    if (last_lit > (u32)(oend - op)) return 0;
    if (last_lit) {
        memcpy(op, src + anchor, last_lit);
        op += last_lit;
    }
    return (u32)(op - dst);
}

bool lz4_decompress(const u8* src, u32 src_len, u8* dst, u32 dst_len) {
    if (dst_len == 0) return src_len == 0 || (src && src_len == 1 && src[0] == 0);
    if (!src || !src_len || !dst) return false;

    const u8* ip = src;
    const u8* const iend = src + src_len;
    u8* op = dst;
    u8* const oend = dst + dst_len;

    for (;;) {
        if (ip >= iend) return false;
        const u8 token = *ip++;

        // Literals.
        u32 lit_len = (u32)(token >> 4);
        if (lit_len != 15 && (size_t)(iend - ip) >= 16 && (size_t)(oend - op) >= 16) {
            if (lit_len <= 8) {
                memcpy(op, ip, 8);
            } else {
                memcpy(op, ip, 16);
            }
            ip += lit_len;
            op += lit_len;
        } else {
            if (lit_len == 15) {
                const u32 rem_out = (u32)(oend - op);
                if (lit_len > rem_out) return false;
                for (;;) {
                    if (ip >= iend) return false;
                    const u8 s = *ip++;
                    if (s > rem_out - lit_len) return false;
                    lit_len += s;
                    if (s != 255) break;
                }
            }
            if (lit_len > (u32)(iend - ip) || lit_len > (u32)(oend - op)) return false;
            if (lit_len) {
                if (lit_len <= 8 && (size_t)(iend - ip) >= 8 && (size_t)(oend - op) >= 8) {
                    memcpy(op, ip, 8);
                } else {
                    memcpy(op, ip, lit_len);
                }
                ip += lit_len;
                op += lit_len;
            }
            if (ip == iend) return op == oend;
        }

        // Match offset (16-bit LE).
        if ((size_t)(iend - ip) < 2) return false;
        u16 off16;
        memcpy(&off16, ip, sizeof(off16));
        const u32 offset = off16;
        ip += 2;
        if (offset == 0 || offset > (u32)(op - dst)) return false;

        // Match length.
        u32 match_len = (u32)(token & 0x0Fu) + LZ4_MIN_MATCH;
        const u32 rem_out = (u32)(oend - op);
        if (match_len > rem_out) return false;
        if ((token & 0x0Fu) == 15) {
            for (;;) {
                if (ip >= iend) return false;
                const u8 s = *ip++;
                if (s > rem_out - match_len) return false;
                match_len += s;
                if (s != 255) break;
            }
        }

        const u8* match = op - offset;
        if (offset >= 8) {
            if (match_len <= 8 && (size_t)(oend - op) >= 8) {
                memcpy(op, match, 8);
                op += match_len;
            } else if (match_len <= 16 && (size_t)(oend - op) >= 16) {
                if (offset >= 16) {
                    memcpy(op, match, 16);
                } else {
                    memcpy(op, match, 8);
                    memcpy(op + 8, match + 8, 8);
                }
                op += match_len;
            } else if (offset >= match_len) {
                memcpy(op, match, match_len);
                op += match_len;
            } else {
                u32 rem = match_len;
                while (rem >= 8) {
                    memcpy(op, match, 8);
                    op += 8;
                    match += 8;
                    rem -= 8;
                }
                if (rem) {
                    if ((size_t)(oend - op) >= 8) {
                        memcpy(op, match, 8);
                        op += rem;
                    } else {
                        while (rem--) *op++ = *match++;
                    }
                }
            }
        } else if (offset == 1) {
            memset(op, *match, match_len);
            op += match_len;
        } else if (offset == 4) {
            u32 v;
            memcpy(&v, match, 4);
            const u64 v8 = (u64)v | ((u64)v << 32);
            u32 rem = match_len;
            while (rem >= 8) {
                memcpy(op, &v8, 8);
                op += 8;
                rem -= 8;
            }
            if (rem >= 4) {
                memcpy(op, &v, 4);
                op += 4;
                rem -= 4;
            }
            for (u32 i = 0; i < rem; ++i) op[i] = match[i];
            op += rem;
        } else {
            for (u32 i = 0; i < match_len; ++i) op[i] = match[i];
            op += match_len;
        }
    }
}
