// Inflate (RFC 1951) with zlib (RFC 1950) and gzip (RFC 1952) wrappers. Canonical Huffman decoding in the style of
// zlib's puff.c, with a 9-bit lookup table for the common short codes. Every length / distance is checked against
// the input and the output written so far; nothing is read past `n` or written past `cap`.
#include "core/decompress.h"
#include <string.h>

static constexpr u32 MAX_BITS = 15;
static constexpr u32 FAST_BITS = 10;
static constexpr u32 MAX_LCODES = 286, MAX_DCODES = 30;

namespace {
struct BitIn {
    const u8* src;
    u64 n, pos;          // next byte to load
    u64 buf;
    u32 cnt;             // valid bits in buf
    u32 over;            // zero bits supplied past the end of the input
};
}  // namespace

FORCE_INLINE void refill(BitIn* s) {
    if (s->pos + 8 <= s->n) {
        u64 w;
        memcpy(&w, s->src + s->pos, 8);
        s->buf |= w << s->cnt;
        const u32 add = (63u - s->cnt) & ~7u;
        s->pos += add >> 3;
        s->cnt += add;
        return;
    }
    while (s->cnt <= 56) {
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

namespace {
struct Huff {
    u16 count[MAX_BITS + 1];        // codes per length
    u16 symbol[288];                // symbols ordered by code (fixed literal set: 288)
    u16 fast[1 << FAST_BITS];       // (symbol << 4) | length for codes up to FAST_BITS bits, 0 = slow path
};
}  // namespace

// Builds the decoding tables from code lengths. Returns < 0 for an over-subscribed set, 0 for a complete set,
// > 0 for an incomplete one (allowed only for single-code distance sets, as in zlib).
static int build(Huff* h, const u8* len, u32 n) {
    memset(h->count, 0, sizeof(h->count));
    for (u32 i = 0; i < n; ++i) h->count[len[i]]++;
    if (h->count[0] == n) { memset(h->fast, 0, sizeof(h->fast)); return 0; }
    int left = 1;
    for (u32 l = 1; l <= MAX_BITS; ++l) {
        left <<= 1;
        left -= h->count[l];
        if (left < 0) return left;
    }
    u16 offs[MAX_BITS + 1];
    offs[1] = 0;
    for (u32 l = 1; l < MAX_BITS; ++l) offs[l + 1] = (u16)(offs[l] + h->count[l]);
    for (u32 i = 0; i < n; ++i)
        if (len[i]) h->symbol[offs[len[i]]++] = (u16)i;

    // Fast table: walk the canonical codes in order, store each short one bit-reversed (deflate sends codes MSB-first
    // inside an LSB-first stream).
    memset(h->fast, 0, sizeof(h->fast));
    u32 code = 0, idx = 0;
    for (u32 l = 1; l <= FAST_BITS; ++l) {
        for (u32 k = 0; k < h->count[l]; ++k, ++code, ++idx) {
            u32 rev = 0;
            for (u32 b = 0; b < l; ++b) rev |= ((code >> b) & 1) << (l - 1 - b);
            for (u32 fill = rev; fill < (1u << FAST_BITS); fill += 1u << l)
                h->fast[fill] = (u16)((h->symbol[idx] << 4) | l);
        }
        code <<= 1;
    }
    return left;
}

// Decodes one symbol, or returns -1 for an invalid code.
FORCE_INLINE int decode(BitIn* s, const Huff* h) {
    if (s->cnt < MAX_BITS) refill(s);
    const u16 e = h->fast[s->buf & ((1u << FAST_BITS) - 1)];
    if (e) {
        s->buf >>= (e & 15);
        s->cnt -= (e & 15);
        return e >> 4;
    }
    int code = 0, first = 0, index = 0;
    for (u32 l = 1; l <= MAX_BITS; ++l) {
        code |= (int)bits(s, 1);
        const int count = h->count[l];
        if (code - count < first) return h->symbol[index + (code - first)];
        index += count;
        first += count;
        first <<= 1;
        code <<= 1;
    }
    return -1;
}

namespace {
struct Out {
    DecBuf* b;
    u64 cap;
    bool limited;
};
}  // namespace

static bool put(Out* o, u8 c) {
    DecBuf* b = o->b;
    if (b->size >= o->cap) { o->limited = true; return false; }
    if (b->size == b->cap && !dec_reserve(b, b->size + 1, o->cap)) return false;
    b->data[b->size++] = c;
    return true;
}

static const u16 LBASE[29] = { 3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
                               131, 163, 195, 227, 258 };
static const u8 LEXT[29] = { 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0 };
static const u16 DBASE[30] = { 1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
                               2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577 };
static const u8 DEXT[30] = { 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13 };

// Decodes the literal / length + distance codes of one block. Returns a DecStatus.
static u8 codes(BitIn* s, Out* o, const Huff* lens, const Huff* dists) {
    for (;;) {
        int sym = decode(s, lens);
        if (sym < 0 || overrun(s)) return DEC_BAD;
        if (sym < 256) {
            if (!put(o, (u8)sym)) return o->limited ? DEC_LIMIT : DEC_NOMEM;
            continue;
        }
        if (sym == 256) return DEC_OK;
        sym -= 257;
        if (sym >= 29) return DEC_BAD;
        const u32 len = LBASE[sym] + bits(s, LEXT[sym]);
        const int dsym = decode(s, dists);
        if (dsym < 0 || dsym >= 30) return DEC_BAD;
        const u64 dist = DBASE[dsym] + bits(s, DEXT[dsym]);
        if (overrun(s)) return DEC_BAD;
        DecBuf* b = o->b;
        if (dist > b->size) return DEC_BAD;             // before the start of the output
        // The whole match at once (was one put() per byte: the hot loop of jar / apk loading).
        const u64 room = b->size < o->cap ? o->cap - b->size : 0;
        const u32 n = len <= room ? len : (u32)room;
        if (b->size + n > b->cap && !dec_reserve(b, b->size + n, o->cap)) return DEC_NOMEM;
        u8* d = b->data + b->size;
        const u8* from = d - dist;
        if (dist >= n) memcpy(d, from, n);
        else for (u32 i = 0; i < n; ++i) d[i] = from[i];      // overlapping: repeats the last `dist` bytes
        b->size += n;
        if (n < len) { o->limited = true; return DEC_LIMIT; }
    }
}

static u8 stored(BitIn* s, Out* o) {
    // Drop to a byte boundary, then LEN / NLEN.
    bits(s, s->cnt & 7);
    const u32 len = bits(s, 16);
    const u32 nlen = bits(s, 16);
    if (overrun(s) || len != (~nlen & 0xFFFF)) return DEC_BAD;
    for (u32 i = 0; i < len; ++i) {
        const u8 c = (u8)bits(s, 8);
        if (overrun(s)) return DEC_BAD;
        if (!put(o, c)) return o->limited ? DEC_LIMIT : DEC_NOMEM;
    }
    return DEC_OK;
}

static u8 fixed(BitIn* s, Out* o) {
    Huff lens, dists;               // cheap to build per block; no shared state between threads
    u8 l[288];
    u32 i = 0;
    for (; i < 144; ++i) l[i] = 8;
    for (; i < 256; ++i) l[i] = 9;
    for (; i < 280; ++i) l[i] = 7;
    for (; i < 288; ++i) l[i] = 8;
    build(&lens, l, 288);
    for (i = 0; i < 30; ++i) l[i] = 5;
    build(&dists, l, 30);
    return codes(s, o, &lens, &dists);
}

static u8 dynamic(BitIn* s, Out* o) {
    static const u8 ORDER[19] = { 16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15 };
    const u32 nlen = bits(s, 5) + 257;
    const u32 ndist = bits(s, 5) + 1;
    const u32 ncode = bits(s, 4) + 4;
    if (overrun(s) || nlen > MAX_LCODES || ndist > MAX_DCODES) return DEC_BAD;
    u8 lengths[MAX_LCODES + MAX_DCODES] = {};
    for (u32 i = 0; i < ncode; ++i) lengths[ORDER[i]] = (u8)bits(s, 3);
    Huff lencode, distcode;
    if (build(&lencode, lengths, 19) != 0) return DEC_BAD;
    u32 index = 0;
    while (index < nlen + ndist) {
        const int sym = decode(s, &lencode);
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
    int err = build(&lencode, lengths, nlen);
    if (err < 0 || (err > 0 && nlen - lencode.count[0] != 1)) return DEC_BAD;
    err = build(&distcode, lengths + nlen, ndist);
    if (err < 0 || (err > 0 && ndist - distcode.count[0] != 1)) return DEC_BAD;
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
