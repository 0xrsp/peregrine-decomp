// Inflate (RFC 1951) with zlib (RFC 1950) and gzip (RFC 1952) wrappers. Two-level canonical Huffman tables
// (10-bit root + inline subtables for 11..15-bit codes), branchless 64-bit bit-buffer refill, and fast 8-byte
// match copies. Every length / distance is checked against the input and the output written so far; nothing is
// read past `n` or written past `cap`.
#include "core/decompress.h"
#include <string.h>

static constexpr u32 MAX_BITS = 15;
static constexpr u32 FAST_BITS = 10;
static constexpr u32 FAST_SIZE = 1u << FAST_BITS;
static constexpr u32 FAST_MASK = FAST_SIZE - 1u;
// Max subtable entries for <= 288 canonical symbols with a 10-bit root is <= 348; 512 gives ample headroom.
static constexpr u32 HUFF_TABLE_SIZE = FAST_SIZE + 512u;
static constexpr u32 CL_FAST_BITS = 7;
static constexpr u32 CL_FAST_SIZE = 1u << CL_FAST_BITS;
static constexpr u32 CL_FAST_MASK = CL_FAST_SIZE - 1u;
static constexpr u32 MAX_LCODES = 286, MAX_DCODES = 30;

// Packed 32-bit Huffman table entry:
//   Bit 31 (FLAG_LIT): literal      -> byte = (u8)(e >> 8), bits = e & 15
//   Bit 30 (FLAG_SUB): subtable ptr -> offset = (e >> 8) & 0xFFFF, sub_bits = e & 15 (root consumes FAST_BITS)
//   Bit 29 (FLAG_EOB): end-of-block -> bits = e & 15
//   Bit 28 (FLAG_BAD): invalid / unused code
//   Top 4 bits == 0:   len / dist   -> base = e >> 8, extra = (e >> 4) & 15, bits = e & 15
static constexpr u32 FLAG_LIT = 0x80000000u;
static constexpr u32 FLAG_SUB = 0x40000000u;
static constexpr u32 FLAG_EOB = 0x20000000u;
static constexpr u32 FLAG_BAD = 0x10000000u;

static constexpr u16 LBASE[29] = { 3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
                                   131, 163, 195, 227, 258 };
static constexpr u8 LEXT[29] = { 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0 };
static constexpr u16 DBASE[30] = { 1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
                                   2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577 };
static constexpr u8 DEXT[30] = { 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13 };

namespace {
struct BitIn {
    const u8* src;
    u64 n, pos;          // next byte to load
    u64 buf;
    u32 cnt;             // valid bits in buf (always 0..63)
    u32 over;            // zero bits supplied past the end of the input
};

struct Huff {
    u32 table[HUFF_TABLE_SIZE];
};

struct ClHuff {
    u16 fast[CL_FAST_SIZE];         // (symbol << 4) | length, 0 = invalid
};

struct Out {
    DecBuf* b;
    u64 cap;
    bool limited;
};
}  // namespace

FORCE_INLINE void refill(BitIn* s) {
    if (s->n - s->pos >= 8) {
        u64 w;
        memcpy(&w, s->src + s->pos, 8);
        s->buf |= w << s->cnt;
        const u32 add = (63u - s->cnt) & ~7u;
        s->pos += add >> 3;
        s->cnt += add;
        return;
    }
    while (s->cnt < 56) {
        if (s->pos < s->n) s->buf |= (u64)s->src[s->pos++] << s->cnt;
        else s->over += 8;                  // zero padding
        s->cnt += 8;
    }
}

// Reads `k` (<= 32) bits LSB-first. Running past the input sets `over`, checked by the callers.
FORCE_INLINE u32 bits(BitIn* s, u32 k) {
    if (k == 0) return 0;
    if (s->cnt < k) refill(s);
    const u32 v = (u32)(s->buf & ((1ull << k) - 1));
    s->buf >>= k;
    s->cnt -= k;
    return v;
}

// True when more bits were consumed than the input holds (the padding sits on top of the buffer).
FORCE_INLINE bool overrun(const BitIn* s) {
    return s->over > s->cnt;
}

static constexpr u32 bit_rev(u32 x, u32 l) {
    x = ((x & 0x5555u) << 1) | ((x & 0xAAAAu) >> 1);
    x = ((x & 0x3333u) << 2) | ((x & 0xCCCCu) >> 2);
    x = ((x & 0x0F0Fu) << 4) | ((x & 0xF0F0u) >> 4);
    x = ((x & 0x00FFu) << 8) | ((x & 0xFF00u) >> 8);
    return x >> (16u - l);
}

static constexpr u32 make_entry(u16 sym, u32 l, bool is_dist) {
    if (is_dist) {
        if (sym >= 30) return FLAG_BAD;
        return ((u32)DBASE[sym] << 8) | ((u32)DEXT[sym] << 4) | l;
    }
    if (sym < 256) return FLAG_LIT | ((u32)sym << 8) | l;
    if (sym == 256) return FLAG_EOB | l;
    if (sym < 286) return ((u32)LBASE[sym - 257] << 8) | ((u32)LEXT[sym - 257] << 4) | l;
    return FLAG_BAD;
}

// Builds a two-level lookup table from canonical code lengths (n <= 288). Returns false if the set is
// over-subscribed or invalidly incomplete (single-code sets and empty distance sets are allowed, as in zlib).
static bool build(Huff* h, const u8* len, u32 n, bool is_dist) {
    u16 count[MAX_BITS + 1] = {};
    for (u32 i = 0; i < n; ++i) count[len[i]]++;
    if (count[0] == n) {
        for (u32 i = 0; i < FAST_SIZE; ++i) h->table[i] = FLAG_BAD;
        return is_dist;
    }
    int left = 1;
    for (u32 l = 1; l <= MAX_BITS; ++l) {
        left <<= 1;
        left -= count[l];
        if (left < 0) return false;
    }
    if (left > 0 && n - count[0] != 1) return false;

    u16 offs[MAX_BITS + 1];
    offs[1] = 0;
    for (u32 l = 1; l < MAX_BITS; ++l) offs[l + 1] = (u16)(offs[l] + count[l]);
    u16 symbol[288];
    for (u32 i = 0; i < n; ++i)
        if (len[i]) symbol[offs[len[i]]++] = (u16)i;

    for (u32 i = 0; i < FAST_SIZE; ++i) h->table[i] = FLAG_BAD;

    u32 code = 0, idx = 0;
    for (u32 l = 1; l <= FAST_BITS; ++l) {
        for (u32 k = 0; k < count[l]; ++k, ++code, ++idx) {
            const u32 rev = bit_rev(code, l);
            const u32 entry = make_entry(symbol[idx], l, is_dist);
            for (u32 fill = rev; fill < FAST_SIZE; fill += (1u << l)) h->table[fill] = entry;
        }
        code <<= 1;
    }

    // Codes longer than FAST_BITS share a monotonically non-decreasing FAST_BITS prefix; build one inline subtable
    // per distinct prefix so every symbol decodes in at most two table lookups.
    u16 long_sym[288];
    u16 long_code[288];
    u8 long_len[288];
    u32 nlong = 0;
    for (u32 l = FAST_BITS + 1; l <= MAX_BITS; ++l) {
        for (u32 k = 0; k < count[l]; ++k, ++code, ++idx) {
            long_sym[nlong] = symbol[idx];
            long_code[nlong] = (u16)code;
            long_len[nlong] = (u8)l;
            ++nlong;
        }
        code <<= 1;
    }

    u32 sub_next = FAST_SIZE;
    for (u32 i = 0; i < nlong;) {
        const u32 pref = long_code[i] >> (long_len[i] - FAST_BITS);
        u32 j = i + 1;
        while (j < nlong && (u32)(long_code[j] >> (long_len[j] - FAST_BITS)) == pref) ++j;
        const u32 sub_bits = long_len[j - 1] - FAST_BITS;
        const u32 sub_size = 1u << sub_bits;
        if (sub_next + sub_size > HUFF_TABLE_SIZE) return false;
        for (u32 t = 0; t < sub_size; ++t) h->table[sub_next + t] = FLAG_BAD;
        for (u32 k = i; k < j; ++k) {
            const u32 sl = long_len[k] - FAST_BITS;
            const u32 suff = long_code[k] & ((1u << sl) - 1u);
            const u32 rev_suff = bit_rev(suff, sl);
            const u32 entry = make_entry(long_sym[k], sl, is_dist);
            for (u32 fill = rev_suff; fill < sub_size; fill += (1u << sl)) h->table[sub_next + fill] = entry;
        }
        h->table[bit_rev(pref, FAST_BITS)] = FLAG_SUB | (sub_next << 8) | sub_bits;
        sub_next += sub_size;
        i = j;
    }
    return true;
}

// Builds the 7-bit direct lookup table for the 19-symbol dynamic header code-length alphabet.
static bool build_cl(ClHuff* h, const u8* len) {
    u16 count[CL_FAST_BITS + 1] = {};
    for (u32 i = 0; i < 19; ++i) count[len[i]]++;
    if (count[0] == 19) return false;
    int left = 1;
    for (u32 l = 1; l <= CL_FAST_BITS; ++l) {
        left <<= 1;
        left -= count[l];
        if (left < 0) return false;
    }
    if (left != 0) return false;
    u16 offs[CL_FAST_BITS + 1];
    offs[1] = 0;
    for (u32 l = 1; l < CL_FAST_BITS; ++l) offs[l + 1] = (u16)(offs[l] + count[l]);
    u16 sym[19];
    for (u32 i = 0; i < 19; ++i)
        if (len[i]) sym[offs[len[i]]++] = (u16)i;
    memset(h->fast, 0, sizeof(h->fast));
    u32 code = 0, idx = 0;
    for (u32 l = 1; l <= CL_FAST_BITS; ++l) {
        for (u32 k = 0; k < count[l]; ++k, ++code, ++idx) {
            const u32 rev = bit_rev(code, l);
            const u16 e = (u16)((sym[idx] << 4) | l);
            for (u32 fill = rev; fill < CL_FAST_SIZE; fill += (1u << l)) h->fast[fill] = e;
        }
        code <<= 1;
    }
    return true;
}

FORCE_INLINE int decode_cl(BitIn* s, const ClHuff* h) {
    if (s->cnt < CL_FAST_BITS) refill(s);
    const u16 e = h->fast[s->buf & CL_FAST_MASK];
    if (!e) return -1;
    const u32 l = e & 15u;
    s->buf >>= l;
    s->cnt -= l;
    return e >> 4;
}

FORCE_INLINE u32 decode_entry(BitIn* s, const Huff* h) {
    if (s->cnt < MAX_BITS) refill(s);
    u32 e = h->table[s->buf & FAST_MASK];
    if (e & FLAG_SUB) {
        s->buf >>= FAST_BITS;
        s->cnt -= FAST_BITS;
        const u32 sub_off = (e >> 8) & 0xFFFFu;
        const u32 sub_bits = e & 15u;
        e = h->table[sub_off + (s->buf & ((1u << sub_bits) - 1u))];
    }
    if (e & FLAG_BAD) return FLAG_BAD;
    const u32 l = e & 15u;
    s->buf >>= l;
    s->cnt -= l;
    return e;
}

static constexpr void build_fixed_table(Huff* h, const u8* len, u32 n, bool is_dist) {
    for (u32 i = 0; i < HUFF_TABLE_SIZE; ++i) h->table[i] = FLAG_BAD;
    u16 count[FAST_BITS + 1] = {};
    for (u32 i = 0; i < n; ++i) count[len[i]]++;
    u16 offs[FAST_BITS + 1] = {};
    for (u32 l = 1; l < FAST_BITS; ++l) offs[l + 1] = (u16)(offs[l] + count[l]);
    u16 sym[288] = {};
    for (u32 i = 0; i < n; ++i)
        if (len[i]) sym[offs[len[i]]++] = (u16)i;
    u32 code = 0, idx = 0;
    for (u32 l = 1; l <= FAST_BITS; ++l) {
        for (u32 k = 0; k < count[l]; ++k, ++code, ++idx) {
            const u32 rev = bit_rev(code, l);
            const u32 e = make_entry(sym[idx], l, is_dist);
            for (u32 fill = rev; fill < FAST_SIZE; fill += (1u << l)) h->table[fill] = e;
        }
        code <<= 1;
    }
}

namespace {
struct FixedHuffs {
    Huff lens;
    Huff dists;
    constexpr FixedHuffs() : lens(), dists() {
        u8 l[288] = {};
        u32 i = 0;
        for (; i < 144; ++i) l[i] = 8;
        for (; i < 256; ++i) l[i] = 9;
        for (; i < 280; ++i) l[i] = 7;
        for (; i < 288; ++i) l[i] = 8;
        build_fixed_table(&lens, l, 288, false);
        for (i = 0; i < 32; ++i) l[i] = 5;
        build_fixed_table(&dists, l, 32, true);
    }
};
}  // namespace

static constexpr FixedHuffs FIXED_HUFFS;
static_assert(FIXED_HUFFS.lens.table[0] == (FLAG_EOB | 7u), "fixed EOB code 0000000");
static_assert(FIXED_HUFFS.dists.table[0] == ((1u << 8) | 5u), "fixed dist 0 -> base 1");
static_assert(FIXED_HUFFS.dists.table[31] == FLAG_BAD, "fixed dist 31 is invalid");

static bool put(Out* o, u8 c) {
    DecBuf* b = o->b;
    if (b->size >= o->cap) { o->limited = true; return false; }
    if (b->size == b->cap && !dec_reserve(b, b->size + 1, o->cap)) return false;
    b->data[b->size++] = c;
    return true;
}

// Decodes the literal / length + distance codes of one block. Returns a DecStatus.
static u8 codes(BitIn* s, Out* o, const Huff* lens, const Huff* dists) {
    DecBuf* const b = o->b;
    const u32* const ltable = lens->table;
    const u32* const dtable = dists->table;

    for (;;) {
        if (s->over == 0 && s->n - s->pos >= 8) {
            // Grow heap buffer (never for fixed caller buffers where b->cap == o->cap) so the fast loop can run.
            if (b->cap < o->cap && b->cap - b->size < 266) {
                const u64 want = o->cap - b->size >= 266 ? b->size + 266 : o->cap;
                if (!dec_reserve(b, want, o->cap)) return DEC_NOMEM;
            }
            const u64 limit = b->cap < o->cap ? b->cap : o->cap;
            if (limit > b->size && limit - b->size >= 266) {
                u64 bitbuf = s->buf;
                u32 bitcnt = s->cnt;
                const u8* ip = s->src + s->pos;
                const u8* const iend = s->src + s->n;
                u8* const obase = b->data;
                u8* op = obase + b->size;
                u8* const oend = obase + limit;

                while ((size_t)(oend - op) >= 266 && (size_t)(iend - ip) >= 8) {
                    // Single branchless 64-bit refill: bitcnt is in 0..63 -> 56..63, enough for any full match (<= 48 bits).
                    {
                        u64 w;
                        memcpy(&w, ip, 8);
                        bitbuf |= w << bitcnt;
                        ip += (63u - bitcnt) >> 3;
                        bitcnt |= 56u;
                    }

                    u32 entry = ltable[bitbuf & FAST_MASK];
                    if ((i32)entry < 0) {
                        *op++ = (u8)(entry >> 8);
                        bitbuf >>= (entry & 15u);
                        bitcnt -= (entry & 15u);
                        entry = ltable[bitbuf & FAST_MASK];
                        if ((i32)entry < 0) {
                            *op++ = (u8)(entry >> 8);
                            bitbuf >>= (entry & 15u);
                            bitcnt -= (entry & 15u);
                        }
                        continue;
                    }

                    if (entry & FLAG_SUB) {
                        bitbuf >>= FAST_BITS;
                        bitcnt -= FAST_BITS;
                        const u32 sub_off = (entry >> 8) & 0xFFFFu;
                        const u32 sub_bits = entry & 15u;
                        entry = ltable[sub_off + (bitbuf & ((1u << sub_bits) - 1u))];
                        if ((i32)entry < 0) {
                            *op++ = (u8)(entry >> 8);
                            bitbuf >>= (entry & 15u);
                            bitcnt -= (entry & 15u);
                            continue;
                        }
                    }

                    if (entry & (FLAG_EOB | FLAG_BAD)) {
                        if (entry & FLAG_EOB) {
                            const u32 l = entry & 15u;
                            bitbuf >>= l;
                            bitcnt -= l;
                            b->size = (u64)(op - obase);
                            s->buf = bitcnt ? (bitbuf & ((1ull << bitcnt) - 1ull)) : 0;
                            s->cnt = bitcnt;
                            s->pos = (u64)(ip - s->src);
                            return DEC_OK;
                        }
                        b->size = (u64)(op - obase);
                        s->buf = bitcnt ? (bitbuf & ((1ull << bitcnt) - 1ull)) : 0;
                        s->cnt = bitcnt;
                        s->pos = (u64)(ip - s->src);
                        return DEC_BAD;
                    }

                    const u32 lbits = entry & 15u;
                    bitbuf >>= lbits;
                    bitcnt -= lbits;
                    const u32 lextra = (entry >> 4) & 15u;
                    const u32 len = (entry >> 8) + (u32)(bitbuf & ((1u << lextra) - 1u));
                    bitbuf >>= lextra;
                    bitcnt -= lextra;

                    u32 dentry = dtable[bitbuf & FAST_MASK];
                    if (dentry & FLAG_SUB) {
                        bitbuf >>= FAST_BITS;
                        bitcnt -= FAST_BITS;
                        const u32 sub_off = (dentry >> 8) & 0xFFFFu;
                        const u32 sub_bits = dentry & 15u;
                        dentry = dtable[sub_off + (bitbuf & ((1u << sub_bits) - 1u))];
                    }
                    if (dentry & FLAG_BAD) {
                        b->size = (u64)(op - obase);
                        s->buf = bitcnt ? (bitbuf & ((1ull << bitcnt) - 1ull)) : 0;
                        s->cnt = bitcnt;
                        s->pos = (u64)(ip - s->src);
                        return DEC_BAD;
                    }
                    const u32 dbits = dentry & 15u;
                    bitbuf >>= dbits;
                    bitcnt -= dbits;
                    const u32 dextra = (dentry >> 4) & 15u;
                    const u64 dist = (dentry >> 8) + (u32)(bitbuf & ((1u << dextra) - 1u));
                    bitbuf >>= dextra;
                    bitcnt -= dextra;

                    if (dist > (u64)(op - obase)) {
                        b->size = (u64)(op - obase);
                        s->buf = bitcnt ? (bitbuf & ((1ull << bitcnt) - 1ull)) : 0;
                        s->cnt = bitcnt;
                        s->pos = (u64)(ip - s->src);
                        return DEC_BAD;
                    }

                    // Fast match copy: safe to overcopy up to 9 bytes past op + len (len <= 258, oend - op >= 266).
                    const u8* from = op - dist;
                    if (dist >= 8) {
                        u8* dst_p = op;
                        u8* const end_p = op + len;
                        do {
                            memcpy(dst_p, from, 8);
                            dst_p += 8;
                            from += 8;
                        } while (dst_p < end_p);
                        op = end_p;
                    } else if (dist == 1) {
                        memset(op, from[0], len);
                        op += len;
                    } else {
                        u8* dst_p = op;
                        u8* const end_p = op + len;
                        u32 gap = (u32)dist;
                        while (gap < 8) {
                            memcpy(dst_p, from, gap);
                            dst_p += gap;
                            gap <<= 1;
                        }
                        while (dst_p < end_p) {
                            memcpy(dst_p, from, 8);
                            dst_p += 8;
                            from += 8;
                        }
                        op = end_p;
                    }
                }

                b->size = (u64)(op - obase);
                s->buf = bitcnt ? (bitbuf & ((1ull << bitcnt) - 1ull)) : 0;
                s->cnt = bitcnt;
                s->pos = (u64)(ip - s->src);
                if (b->cap < o->cap && b->cap - b->size < 266 && s->n - s->pos >= 8) continue;
            }
        }

        // Exact bounds-checked tail loop (near end of input or within 266 bytes of output cap).
        for (;;) {
            const u32 e = decode_entry(s, lens);
            if ((e & FLAG_BAD) || overrun(s)) return DEC_BAD;
            if ((i32)e < 0) {
                if (!put(o, (u8)(e >> 8))) return o->limited ? DEC_LIMIT : DEC_NOMEM;
                continue;
            }
            if (e & FLAG_EOB) return DEC_OK;
            const u32 len = (e >> 8) + bits(s, (e >> 4) & 15u);
            const u32 de = decode_entry(s, dists);
            if (de & FLAG_BAD) return DEC_BAD;
            const u64 dist = (de >> 8) + bits(s, (de >> 4) & 15u);
            if (overrun(s)) return DEC_BAD;
            if (dist > b->size) return DEC_BAD;             // before the start of the output
            if (b->size >= o->cap) { o->limited = true; return DEC_LIMIT; }
            const u64 room = b->size < o->cap ? o->cap - b->size : 0;
            const u32 n = len <= room ? len : (u32)room;
            if (b->size + n > b->cap && !dec_reserve(b, b->size + n, o->cap)) return DEC_NOMEM;
            u8* d = b->data + b->size;
            const u8* from = d - dist;
            if (dist >= n) memcpy(d, from, n);
            else if (dist == 1) memset(d, from[0], n);
            else for (u32 i = 0; i < n; ++i) d[i] = from[i];      // overlapping: repeats the last `dist` bytes
            b->size += n;
            if (n < len) { o->limited = true; return DEC_LIMIT; }
        }
    }
}

static u8 stored(BitIn* s, Out* o) {
    // Drop to a byte boundary, then LEN / NLEN.
    bits(s, s->cnt & 7);
    const u32 len = bits(s, 16);
    const u32 nlen = bits(s, 16);
    if (overrun(s) || len != (~nlen & 0xFFFFu)) return DEC_BAD;
    // Rewind whole unread real bytes out of the bit buffer so the payload copies directly from `src`.
    const u32 buffered = (s->cnt - s->over) >> 3;
    s->pos -= buffered;
    s->buf = 0;
    s->cnt = 0;
    s->over = 0;
    if (len == 0) return DEC_OK;
    DecBuf* b = o->b;
    const u64 avail = s->n - s->pos;
    const u64 room = b->size < o->cap ? o->cap - b->size : 0;
    u64 take = len;
    if (take > avail) take = avail;
    if (take > room) take = room;
    if (take > 0) {
        if (b->size + take > b->cap && !dec_reserve(b, b->size + take, o->cap)) return DEC_NOMEM;
        memcpy(b->data + b->size, s->src + s->pos, (size_t)take);
        b->size += take;
        s->pos += take;
    }
    if (take < len) {
        if (s->pos >= s->n) return DEC_BAD;
        o->limited = true;
        return DEC_LIMIT;
    }
    return DEC_OK;
}

static u8 fixed(BitIn* s, Out* o) {
    return codes(s, o, &FIXED_HUFFS.lens, &FIXED_HUFFS.dists);
}

static u8 dynamic(BitIn* s, Out* o) {
    static const u8 ORDER[19] = { 16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15 };
    const u32 nlen = bits(s, 5) + 257;
    const u32 ndist = bits(s, 5) + 1;
    const u32 ncode = bits(s, 4) + 4;
    if (overrun(s) || nlen > MAX_LCODES || ndist > MAX_DCODES) return DEC_BAD;
    u8 lengths[MAX_LCODES + MAX_DCODES] = {};
    for (u32 i = 0; i < ncode; ++i) lengths[ORDER[i]] = (u8)bits(s, 3);
    ClHuff clcode;
    if (!build_cl(&clcode, lengths)) return DEC_BAD;
    u32 index = 0;
    while (index < nlen + ndist) {
        const int sym = decode_cl(s, &clcode);
        if (sym < 0 || overrun(s)) return DEC_BAD;
        if (sym < 16) { lengths[index++] = (u8)sym; continue; }
        u8 len = 0;
        u32 rep;
        if (sym == 16) {
            if (index == 0) return DEC_BAD;
            len = lengths[index - 1];
            rep = 3 + bits(s, 2);
        } else if (sym == 17) {
            rep = 3 + bits(s, 3);
        } else {
            rep = 11 + bits(s, 7);
        }
        if (overrun(s) || index + rep > nlen + ndist) return DEC_BAD;
        while (rep--) lengths[index++] = len;
    }
    if (lengths[256] == 0) return DEC_BAD;          // no end-of-block code
    Huff lencode, distcode;
    if (!build(&lencode, lengths, nlen, false)) return DEC_BAD;
    if (!build(&distcode, lengths + nlen, ndist, true)) return DEC_BAD;
    return codes(s, o, &lencode, &distcode);
}

static u8 inflate_into(const u8* src, u64 n, u64 cap, DecBuf* out, u64* consumed) {
    BitIn s = { src, n, 0, 0, 0, 0 };
    Out o = { out, cap, false };
    u8 st = DEC_OK;
    for (;;) {
        const u32 last = bits(&s, 1);
        const u32 type = bits(&s, 2);
        if (overrun(&s)) { st = DEC_BAD; break; }
        if (type == 0) st = stored(&s, &o);
        else if (type == 1) st = fixed(&s, &o);
        else if (type == 2) st = dynamic(&s, &o);
        else st = DEC_BAD;
        if (st != DEC_OK || last) break;
    }
    if (consumed) {
        const u64 used_bits = s.pos * 8 + s.over - s.cnt;     // a partial last byte counts as used
        const u64 bytes_used = (used_bits + 7) / 8;
        *consumed = bytes_used < s.pos ? bytes_used : s.pos;
    }
    return st;
}

u8 inflate_raw(const u8* src, u64 n, u64 cap, DecBuf* out, u64* consumed) {
    *out = {};
    return inflate_into(src, n, cap, out, consumed);
}

u8 inflate_raw_fixed(const u8* src, u64 n, u8* dst, u64 cap, u64* out_n) {
    DecBuf b = { dst, 0, cap };
    const u8 st = inflate_into(src, n, cap, &b, nullptr);
    if (out_n) *out_n = b.size;
    return st;
}

u8 inflate_raw_append(const u8* src, u64 n, u64 cap, DecBuf* out, u64* consumed) {
    return inflate_into(src, n, cap, out, consumed);
}

u8 zlib_decode(const u8* src, u64 n, u64 cap, DecBuf* out) {
    *out = {};
    if (n < 6) return DEC_BAD;
    const u8 cmf = src[0], flg = src[1];
    if ((cmf & 15) != 8 || (cmf >> 4) > 7 || ((cmf << 8) | flg) % 31 != 0 || (flg & 0x20)) return DEC_BAD;
    u64 used = 0;
    const u8 st = inflate_into(src + 2, n - 2, cap, out, &used);
    if (st != DEC_OK) return st;
    if (2 + used + 4 > n) return DEC_BAD;
    const u8* t = src + 2 + used;
    const u32 want = (u32)t[0] << 24 | (u32)t[1] << 16 | (u32)t[2] << 8 | t[3];
    return adler32(1, out->data, out->size) == want ? DEC_OK : DEC_BAD;
}

u8 gzip_decode(const u8* src, u64 n, u64 cap, DecBuf* out) {
    *out = {};
    u64 pos = 0;
    u32 members = 0;
    while (pos < n) {
        if (n - pos < 18 || src[pos] != 0x1F || src[pos + 1] != 0x8B || src[pos + 2] != 8) {
            if (members) break;                         // trailing garbage after a complete member: ignored
            return DEC_BAD;
        }
        const u8 flags = src[pos + 3];
        if (flags & 0xE0) return DEC_BAD;
        u64 p = pos + 10;
        if (flags & 4) {                                // FEXTRA
            if (p + 2 > n) return DEC_BAD;
            p += 2 + (u64)(src[p] | src[p + 1] << 8);
        }
        for (u32 f = 8; f <= 16; f <<= 1) {             // FNAME, FCOMMENT: NUL-terminated
            if (!(flags & f)) continue;
            while (p < n && src[p]) ++p;
            ++p;
        }
        if (flags & 2) {                                // FHCRC (RFC 1952 §2.3.1.2)
            if (p + 2 > n) return DEC_BAD;
            const u16 want = (u16)(src[p] | (src[p + 1] << 8));
            const u16 got = (u16)(crc32_ieee(0, src + pos, p - pos) & 0xFFFFu);
            if (got != want) return DEC_BAD;
            p += 2;
        }
        if (p >= n) return DEC_BAD;
        const u64 start = out->size;
        u64 used = 0;
        const u8 st = inflate_into(src + p, n - p, cap, out, &used);
        if (st != DEC_OK) return st;
        p += used;
        if (p + 8 > n) return DEC_BAD;
        const u32 crc = (u32)src[p] | (u32)src[p + 1] << 8 | (u32)src[p + 2] << 16 | (u32)src[p + 3] << 24;
        const u32 isize = (u32)src[p + 4] | (u32)src[p + 5] << 8 | (u32)src[p + 6] << 16 | (u32)src[p + 7] << 24;
        if (crc32_ieee(0, out->data + start, out->size - start) != crc || (u32)(out->size - start) != isize) return DEC_BAD;
        pos = p + 8;
        ++members;
    }
    return members ? DEC_OK : DEC_BAD;
}
