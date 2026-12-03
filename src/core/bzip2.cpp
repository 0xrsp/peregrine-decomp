// bzip2 decoder, written from the format description (Seward's bzip2 file format; docs/MANAGED.md §2.9):
//   stream  = "BZh" level('1'..'9') block* end
//   block   = 0x314159265359 crc32 rand:1 origPtr:24 used-map selectors code-tables huffman-data
//   end     = 0x177245385090 combined-crc32, then zero bits to a byte boundary
// Bits are MSB-first. Huffman symbols carry MTF indices with zero runs (RUNA / RUNB, bijective base 2); the decoded
// block is the BWT last column, inverted with the origPtr row, then RLE1 (4 equal bytes + a repeat count) is undone.
// Every count / index read from the stream is checked; nothing is read past `n` (zero bits are supplied and flagged)
// or written past `cap`.
#include "core/bzip2.h"
#include <stdlib.h>
#include <string.h>

static constexpr u32 BZ_MAX_GROUPS = 6;
static constexpr u32 BZ_MAX_ALPHA = 258;
static constexpr u32 BZ_MAX_CODE_LEN = 20;
static constexpr u32 BZ_MAX_SELECTORS = 18002;      // 2 + 900000 / 50: more are read and ignored (as bzip2 1.0.8)
static constexpr u32 BZ_GROUP_SIZE = 50;
static constexpr u32 BZ_FAST_BITS = 10;
static constexpr u64 BZ_MAGIC_BLOCK = 0x314159265359ull;
static constexpr u64 BZ_MAGIC_END = 0x177245385090ull;

// ---- CRC (MSB-first, polynomial 0x04C11DB7) ----

namespace {
struct BzCrcTable {
    u32 t[256];
    constexpr BzCrcTable() : t() {
        for (u32 i = 0; i < 256; ++i) {
            u32 c = i << 24;
            for (int k = 0; k < 8; ++k) c = (c & 0x80000000u) ? (c << 1) ^ 0x04C11DB7u : c << 1;
            t[i] = c;
        }
    }
};
}  // namespace
static constexpr BzCrcTable BZ_CRC;

u32 bz_crc32(u32 crc, const u8* p, u64 n) {
    crc = ~crc;
    for (u64 i = 0; i < n; ++i) crc = (crc << 8) ^ BZ_CRC.t[(crc >> 24) ^ p[i]];
    return ~crc;
}

// ---- bit reader (MSB-first) ----

namespace {
struct BzBits {
    const u8* src;
    u64 n, pos;         // next byte to load
    u64 buf;            // low `cnt` bits valid, next bit = bit cnt-1
    u32 cnt;
    u32 over;           // zero bits supplied past the end of the input
};
}  // namespace

static void bz_refill(BzBits* s) {
    while (s->cnt <= 56) {
        u8 b = 0;
        if (s->pos < s->n) b = s->src[s->pos++];
        else s->over += 8;
        s->buf = (s->buf << 8) | b;
        s->cnt += 8;
    }
}

static u32 bz_peek(BzBits* s, u32 k) {           // k in 1..32
    if (s->cnt < k) bz_refill(s);
    return (u32)((s->buf >> (s->cnt - k)) & ((1ull << k) - 1));
}

static u32 bz_get(BzBits* s, u32 k) {
    const u32 v = bz_peek(s, k);
    s->cnt -= k;
    return v;
}

static bool bz_overrun(const BzBits* s) { return s->over > s->cnt; }

// Drops bits up to the next byte boundary of the input.
static void bz_align(BzBits* s) {
    const u64 used_bits = s->pos * 8 + s->over - s->cnt;
    const u32 skip = (u32)((8 - (used_bits & 7)) & 7);
    if (skip) bz_get(s, skip);
}

// Input bytes consumed so far (a partial byte counts as used).
static u64 bz_used(const BzBits* s) {
    const u64 used_bits = s->pos * 8 + s->over - s->cnt;
    const u64 bytes = (used_bits + 7) / 8;
    return bytes < s->pos ? bytes : s->pos;
}

// ---- canonical Huffman (codes assigned by length, then symbol; MSB-first) ----

namespace {
struct BzHuff {
    u16 fast[1 << BZ_FAST_BITS];     // (symbol << 5) | length for codes up to BZ_FAST_BITS, 0 = longer code
    u32 first[BZ_MAX_CODE_LEN + 1];  // first code of each length
    u16 count[BZ_MAX_CODE_LEN + 1];
    u16 offs[BZ_MAX_CODE_LEN + 1];   // index in sym[] of the first code of each length
    u16 sym[BZ_MAX_ALPHA];
};
}  // namespace

static bool bz_build(BzHuff* h, const u8* len, u32 n) {
    memset(h->count, 0, sizeof(h->count));
    for (u32 i = 0; i < n; ++i) h->count[len[i]]++;
    u32 code = 0, idx = 0;
    for (u32 l = 1; l <= BZ_MAX_CODE_LEN; ++l) {
        h->first[l] = code;
        h->offs[l] = (u16)idx;
        code += h->count[l];
        idx += h->count[l];
        if (code > (1u << l)) return false;          // over-subscribed
        code <<= 1;
    }
    u16 next[BZ_MAX_CODE_LEN + 1];
    memcpy(next, h->offs, sizeof(next));
    for (u32 i = 0; i < n; ++i)
        if (len[i]) h->sym[next[len[i]]++] = (u16)i;
    memset(h->fast, 0, sizeof(h->fast));
    for (u32 l = 1; l <= BZ_FAST_BITS; ++l) {
        for (u32 k = 0; k < h->count[l]; ++k) {
            const u32 c = h->first[l] + k;
            const u32 shift = BZ_FAST_BITS - l;
            const u16 e = (u16)((h->sym[h->offs[l] + k] << 5) | l);
            for (u32 f = 0; f < (1u << shift); ++f) h->fast[(c << shift) | f] = e;
        }
    }
    return true;
}

static int bz_decode(BzBits* s, const BzHuff* h) {
    const u32 p = bz_peek(s, BZ_MAX_CODE_LEN);
    const u16 e = h->fast[p >> (BZ_MAX_CODE_LEN - BZ_FAST_BITS)];
    if (e) {
        s->cnt -= e & 31;
        return e >> 5;
    }
    for (u32 l = BZ_FAST_BITS + 1; l <= BZ_MAX_CODE_LEN; ++l) {
        const u32 code = p >> (BZ_MAX_CODE_LEN - l);
        const u32 k = code - h->first[l];
        if (code >= h->first[l] && k < h->count[l]) {
            s->cnt -= l;
            return h->sym[h->offs[l] + k];
        }
    }
    return -1;
}

// ---- block decoding ----

namespace {
struct BzOut {
    DecBuf* b;
    u64 cap;
    bool limited;
};

struct BzState {
    BzBits bits;
    u8* block;          // BWT last column, up to max_block bytes
    u32* tt;            // inverse BWT links
    u32 max_block;
    bool nsis;
    BzHuff huff[BZ_MAX_GROUPS];
    u8 selectors[BZ_MAX_SELECTORS];
};
}  // namespace

static bool bz_put(BzOut* o, const u8* p, u64 n) {
    DecBuf* b = o->b;
    if (b->size >= o->cap) { if (n) o->limited = true; return n == 0; }
    const u64 room = o->cap - b->size;
    const u64 k = n < room ? n : room;
    if (k) {
        if (b->size + k > b->cap) {
            u64 want = b->cap * 2 > b->size + k ? b->cap * 2 : b->size + k;
            if (want < 64 * KiB) want = 64 * KiB;
            if (want > o->cap) want = o->cap;
            if (!dec_reserve(b, want, o->cap)) return false;
        }
        memcpy(b->data + b->size, p, (size_t)k);
        b->size += k;
    }
    if (k < n) { o->limited = true; return false; }
    return true;
}

// Decodes one block after its signature. Writes the RLE1-decoded bytes to `o`, returns a DecStatus; *crc gets the
// CRC of the bytes written.
static u8 bz_block(BzState* S, BzOut* o, u32* crc) {
    BzBits* s = &S->bits;
    if (!S->nsis && bz_get(s, 1)) return DEC_BAD;               // randomised (bzip2 <= 0.9.0): unsupported
    const u32 orig_ptr = bz_get(s, 24);

    // Symbol map: 16 x 16 bits of used bytes.
    u8 seq_to_unseq[256];
    u32 n_in_use = 0;
    const u32 used16 = bz_get(s, 16);
    for (u32 i = 0; i < 16; ++i) {
        if (!(used16 & (0x8000u >> i))) continue;
        const u32 m = bz_get(s, 16);
        for (u32 j = 0; j < 16; ++j)
            if (m & (0x8000u >> j)) seq_to_unseq[n_in_use++] = (u8)(i * 16 + j);
    }
    if (bz_overrun(s) || n_in_use == 0) return DEC_BAD;
    const u32 alpha = n_in_use + 2;

    const u32 n_groups = bz_get(s, 3);
    const u32 n_sel_total = bz_get(s, 15);
    if (n_groups < 2 || n_groups > BZ_MAX_GROUPS || n_sel_total < 1) return DEC_BAD;
    u8 mtf_groups[BZ_MAX_GROUPS];
    for (u32 i = 0; i < n_groups; ++i) mtf_groups[i] = (u8)i;
    const u32 n_sel = n_sel_total < BZ_MAX_SELECTORS ? n_sel_total : BZ_MAX_SELECTORS;
    for (u32 i = 0; i < n_sel_total; ++i) {
        u32 j = 0;
        while (bz_get(s, 1)) {
            if (++j >= n_groups) return DEC_BAD;
        }
        if (bz_overrun(s)) return DEC_BAD;
        if (i < n_sel) {
            const u8 v = mtf_groups[j];
            for (; j > 0; --j) mtf_groups[j] = mtf_groups[j - 1];
            mtf_groups[0] = v;
            S->selectors[i] = v;
        }
    }

    // Code lengths: a 5-bit start, then per symbol a run of (1, +-1) deltas ended by a 0 bit.
    for (u32 g = 0; g < n_groups; ++g) {
        u8 len[BZ_MAX_ALPHA];
        u32 cur = bz_get(s, 5);
        for (u32 i = 0; i < alpha; ++i) {
            for (;;) {
                if (cur < 1 || cur > BZ_MAX_CODE_LEN) return DEC_BAD;
                if (!bz_get(s, 1)) break;
                if (bz_get(s, 1)) --cur;
                else ++cur;
                if (bz_overrun(s)) return DEC_BAD;
            }
            len[i] = (u8)cur;
        }
        if (bz_overrun(s) || !bz_build(&S->huff[g], len, alpha)) return DEC_BAD;
    }

    // Huffman -> MTF / RLE2 -> block bytes.
    const u32 eob = n_in_use + 1;
    u8 mtf[256];
    for (u32 i = 0; i < 256; ++i) mtf[i] = (u8)i;
    u32 counts[256] = {};
    u32 nblock = 0, group = 0, group_left = 0;
    const BzHuff* h = nullptr;
    u32 run = 0, run_weight = 1;
    bool in_run = false;
    for (;;) {
        if (group_left == 0) {
            if (group >= n_sel) return DEC_BAD;
            h = &S->huff[S->selectors[group++]];
            group_left = BZ_GROUP_SIZE;
        }
        --group_left;
        const int sym = bz_decode(s, h);
        if (sym < 0 || bz_overrun(s)) return DEC_BAD;
        if (sym <= 1) {                                         // RUNA / RUNB: digit 1 / 2 of a bijective base-2 count
            if (!in_run) { in_run = true; run = 0; run_weight = 1; }
            if (run_weight > S->max_block) return DEC_BAD;
            run += run_weight << sym;
            run_weight <<= 1;
            if (run > S->max_block) return DEC_BAD;
            continue;
        }
        if (in_run) {
            in_run = false;
            if (run > S->max_block - nblock) return DEC_BAD;
            const u8 c = seq_to_unseq[mtf[0]];
            memset(S->block + nblock, c, run);
            counts[c] += run;
            nblock += run;
        }
        if ((u32)sym == eob) break;
        if (nblock >= S->max_block) return DEC_BAD;
        const u32 idx = (u32)sym - 1;                           // < n_in_use since sym < alpha - 1
        const u8 v = mtf[idx];
        memmove(mtf + 1, mtf, idx);
        mtf[0] = v;
        const u8 c = seq_to_unseq[v];
        S->block[nblock++] = c;
        counts[c]++;
    }
    if (orig_ptr >= nblock) return DEC_BAD;

    // Inverse BWT: tt[i] = (next row << 8) | byte.
    u32 cf[256];
    u32 sum = 0;
    for (u32 i = 0; i < 256; ++i) { cf[i] = sum; sum += counts[i]; }
    for (u32 i = 0; i < nblock; ++i) S->tt[i] = S->block[i];
    for (u32 i = 0; i < nblock; ++i) {
        const u8 c = S->block[i];
        S->tt[cf[c]++] |= i << 8;
    }

    // Walk the BWT and undo RLE1, buffered.
    u8 buf[4096];
    u32 nbuf = 0;
    u32 c = 0xFFFFFFFFu;
    u32 crc_acc = 0;
    u32 same = 0;
    u32 pos = S->tt[orig_ptr] >> 8;
    for (u32 i = 0; i < nblock; ++i) {
        const u32 e = S->tt[pos];
        const u8 b = (u8)e;
        pos = e >> 8;
        if (same == 4) {                                        // repeat count for the 4 equal bytes before
            same = 0;
            for (u32 k = 0; k < b; ++k) {
                buf[nbuf++] = (u8)c;
                if (nbuf == sizeof(buf)) {
                    crc_acc = bz_crc32(crc_acc, buf, nbuf);
                    if (!bz_put(o, buf, nbuf)) return o->limited ? DEC_LIMIT : DEC_NOMEM;
                    nbuf = 0;
                }
            }
            continue;
        }
        if (b == c) ++same;
        else { c = b; same = 1; }
        buf[nbuf++] = b;
        if (nbuf == sizeof(buf)) {
            crc_acc = bz_crc32(crc_acc, buf, nbuf);
            if (!bz_put(o, buf, nbuf)) return o->limited ? DEC_LIMIT : DEC_NOMEM;
            nbuf = 0;
        }
    }
    crc_acc = bz_crc32(crc_acc, buf, nbuf);
    if (nbuf && !bz_put(o, buf, nbuf)) return o->limited ? DEC_LIMIT : DEC_NOMEM;
    *crc = crc_acc;
    return DEC_OK;
}

static bool bz_alloc(BzState* S, u32 max_block) {
    S->max_block = max_block;
    S->block = (u8*)malloc(max_block);
    S->tt = (u32*)malloc((size_t)max_block * 4);
    return S->block && S->tt;
}

static void bz_release(BzState* S) {
    free(S->block);
    free(S->tt);
    free(S);
}

u8 bzip2_decode(const u8* src, u64 n, u64 cap, DecBuf* out) {
    *out = {};
    BzState* S = (BzState*)calloc(1, sizeof(BzState));
    if (!S) return DEC_NOMEM;
    S->bits = { src, n, 0, 0, 0, 0 };
    BzOut o = { out, cap, false };
    BzBits* s = &S->bits;
    u8 st = DEC_OK;
    u32 streams = 0;
    u32 level = 0;
    for (;;) {
        // Stream header at a byte boundary.
        const u64 at = bz_used(s);
        if (at + 4 > n || src[at] != 'B' || src[at + 1] != 'Z' || src[at + 2] != 'h' || src[at + 3] < '1' ||
            src[at + 3] > '9') {
            if (!streams) st = DEC_BAD;         // no stream at all; after one: trailing bytes ignored
            break;
        }
        bz_get(s, 32);
        const u32 lv = (u32)(src[at + 3] - '0');
        if (lv > level) {                       // buffers sized for the largest level seen so far
            free(S->block);
            free(S->tt);
            S->block = nullptr;
            S->tt = nullptr;
            if (!bz_alloc(S, lv * 100000)) { st = DEC_NOMEM; break; }
            level = lv;
        }
        S->max_block = lv * 100000;
        u32 combined = 0;
        for (;;) {
            const u64 magic = (u64)bz_get(s, 24) << 24 | bz_get(s, 24);
            if (bz_overrun(s)) { st = DEC_BAD; break; }
            if (magic == BZ_MAGIC_END) {
                const u32 want = bz_get(s, 32);
                if (bz_overrun(s) || want != combined) st = DEC_BAD;
                break;
            }
            if (magic != BZ_MAGIC_BLOCK) { st = DEC_BAD; break; }
            const u32 want = bz_get(s, 32);
            u32 got = 0;
            st = bz_block(S, &o, &got);
            if (st != DEC_OK) break;
            if (got != want) { st = DEC_BAD; break; }
            combined = ((combined << 1) | (combined >> 31)) ^ got;
        }
        if (st != DEC_OK) break;
        ++streams;
        bz_align(s);
    }
    bz_release(S);
    return st;
}

u8 bzip2_decode_nsis(const u8* src, u64 n, u64 cap, DecBuf* out, u64* consumed) {
    *out = {};
    if (consumed) *consumed = 0;
    BzState* S = (BzState*)calloc(1, sizeof(BzState));
    if (!S) return DEC_NOMEM;
    S->bits = { src, n, 0, 0, 0, 0 };
    S->nsis = true;
    BzOut o = { out, cap, false };
    u8 st = bz_alloc(S, 900000) ? DEC_OK : DEC_NOMEM;
    while (st == DEC_OK) {
        const u32 sig = bz_get(&S->bits, 8);
        if (bz_overrun(&S->bits)) { st = DEC_BAD; break; }
        if (sig == 0x17) break;
        if (sig != 0x31) { st = DEC_BAD; break; }
        u32 crc = 0;
        st = bz_block(S, &o, &crc);
    }
    if (consumed) *consumed = bz_used(&S->bits);
    bz_release(S);
    return st;
}
