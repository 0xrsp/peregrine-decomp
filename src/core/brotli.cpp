// Brotli decoder written from RFC 7932. In short:
//   stream     = WBITS header, meta-blocks until ISLAST
//   meta-block = ISLAST [ISLASTEMPTY] MNIBBLES MLEN-1 [ISUNCOMPRESSED] | metadata (skipped)
//                compressed: per category (literal / insert&copy / distance) block types + block-count codes,
//                NPOSTFIX / NDIRECT, literal context modes, literal + distance context maps, then the prefix codes,
//                then commands: insert&copy symbol -> insert length, copy length, literals (context-modelled),
//                distance (last-distance ring, direct, or postfix-coded); distances past the window select a word
//                of the static dictionary with one of 121 transforms.
// Bits are read LSB-first; prefix codes are canonical and stored MSB-first within that stream (as in deflate).
// The output buffer is the sliding window (never wrapped). Every count read from the stream is bounded: nothing is
// read past `n`, written past `cap`, or copied past the meta-block end.
#include "core/brotli.h"
#include <windows.h>
#include <stdlib.h>
#include <string.h>

#include "core/brotli_dict.inc"

static constexpr u32 BR_MAX_BITS = 15;
static constexpr u32 BR_FAST_BITS = 9;
static constexpr u32 BR_NUM_LIT = 256;
static constexpr u32 BR_NUM_CMD = 704;
static constexpr u32 BR_NUM_BLOCK_COUNT = 26;
static constexpr u32 BR_MAX_DIST_ALPHA = 16 + 120 + (48 << 3);         // NDIRECT 120, NPOSTFIX 3
static constexpr u32 BR_MAX_ALPHA = BR_NUM_CMD;
static constexpr u32 BR_INFINITE_BLOCK = 1u << 24;
static_assert(BR_MAX_DIST_ALPHA <= BR_MAX_ALPHA, "distance alphabet fits the code-length buffers");

// ---- static dictionary ----

static u8 g_br_dict[BR_DICT_SIZE];
static INIT_ONCE g_br_dict_once = INIT_ONCE_STATIC_INIT;
static bool g_br_dict_ok;

static BOOL CALLBACK br_dict_init(PINIT_ONCE, PVOID, PVOID*) {
    u64 out_n = 0;
    const u8 st = inflate_raw_fixed(BR_DICT_Z, BR_DICT_ZSIZE, g_br_dict, BR_DICT_SIZE, &out_n);
    g_br_dict_ok = st == DEC_OK && out_n == BR_DICT_SIZE;
    return TRUE;
}

const u8* brotli_dictionary() {
    InitOnceExecuteOnce(&g_br_dict_once, br_dict_init, nullptr, nullptr);
    return g_br_dict_ok ? g_br_dict : nullptr;
}

// Words of length 4..24: 2^NDBITS words each, laid out by length.
static constexpr u8 BR_NDBITS[25] = { 0, 0, 0, 0, 10, 10, 11, 11, 10, 10, 10, 10, 10, 9, 9, 8, 7, 7, 8, 7, 7, 6, 6, 5, 5 };

namespace {
struct BrDictOffsets {
    u32 off[26];
    constexpr BrDictOffsets() : off() {
        for (u32 l = 4; l < 25; ++l) off[l + 1] = off[l] + l * (1u << BR_NDBITS[l]);
    }
};

// Context lookup tables (RFC 7932 §7.1), built from their runs.
struct BrLut {
    u8 lut0[256], lut1[256], lut2[256];
    constexpr BrLut() : lut0(), lut1(), lut2() {
        // Lut0: ASCII classes for UTF8 mode (p1); 128..191 alternate 0 / 1, 192..255 alternate 2 / 3.
        const u8 a0[128] = {
            0,  0,  0,  0,  0,  0,  0,  0,  0,  4,  4,  0,  0,  4,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
            0,  0,  0,  0,  0,  0,  8,  12, 16, 12, 12, 20, 12, 16, 24, 28, 12, 12, 32, 12, 36, 12, 44, 44, 44, 44,
            44, 44, 44, 44, 44, 44, 32, 32, 24, 40, 28, 12, 12, 48, 52, 52, 52, 48, 52, 52, 52, 48, 52, 52, 52, 52,
            52, 48, 52, 52, 52, 52, 52, 48, 52, 52, 52, 52, 52, 24, 12, 28, 12, 12, 12, 56, 60, 60, 60, 56, 60, 60,
            60, 56, 60, 60, 60, 60, 60, 56, 60, 60, 60, 60, 60, 56, 60, 60, 60, 60, 60, 24, 12, 28, 12, 0,
        };
        for (u32 i = 0; i < 128; ++i) lut0[i] = a0[i];
        for (u32 i = 128; i < 192; ++i) lut0[i] = (u8)(i & 1);
        for (u32 i = 192; i < 256; ++i) lut0[i] = (u8)(2 + (i & 1));
        // Lut1 (p2): runs 0x33, 1x15, 2x10, 1x7, 2x26, 1x6, 3x26, 1x4, 0x97, 2x32.
        const u8 v1[10] = { 0, 1, 2, 1, 2, 1, 3, 1, 0, 2 };
        const u8 n1[10] = { 33, 15, 10, 7, 26, 6, 26, 4, 97, 32 };
        u32 p = 0;
        for (u32 r = 0; r < 10; ++r)
            for (u32 k = 0; k < n1[r]; ++k) lut1[p++] = v1[r];
        // Lut2 (signed mode): 0x1, 1x15, 2x48, 3x64, 4x64, 5x48, 6x15, 7x1.
        const u8 n2[8] = { 1, 15, 48, 64, 64, 48, 15, 1 };
        p = 0;
        for (u32 r = 0; r < 8; ++r)
            for (u32 k = 0; k < n2[r]; ++k) lut2[p++] = (u8)r;
    }
};

struct BrLen {
    u16 base;
    u8 extra;
};
}  // namespace

static constexpr BrDictOffsets BR_DOFF;
static constexpr BrLut BR_LUT;

static const BrLen BR_INSERT[24] = { { 0, 0 },    { 1, 0 },     { 2, 0 },    { 3, 0 },    { 4, 0 },     { 5, 0 },
                                     { 6, 1 },    { 8, 1 },     { 10, 2 },   { 14, 2 },   { 18, 3 },    { 26, 3 },
                                     { 34, 4 },   { 50, 4 },    { 66, 5 },   { 98, 5 },   { 130, 6 },   { 194, 7 },
                                     { 322, 8 },  { 578, 9 },   { 1090, 10 }, { 2114, 12 }, { 6210, 14 }, { 22594, 24 } };
static const BrLen BR_COPY[24] = { { 2, 0 },    { 3, 0 },     { 4, 0 },    { 5, 0 },    { 6, 0 },     { 7, 0 },
                                   { 8, 0 },    { 9, 0 },     { 10, 1 },   { 12, 1 },   { 14, 2 },    { 18, 2 },
                                   { 22, 3 },   { 30, 3 },    { 38, 4 },   { 54, 4 },   { 70, 5 },    { 102, 5 },
                                   { 134, 6 },  { 198, 7 },   { 326, 8 },  { 582, 9 },  { 1094, 10 }, { 2118, 24 } };
static const BrLen BR_BLOCK_COUNT[26] = {
    { 1, 2 },     { 5, 2 },     { 9, 2 },     { 13, 2 },    { 17, 3 },    { 25, 3 },     { 33, 3 },
    { 41, 3 },    { 49, 4 },    { 65, 4 },    { 81, 4 },    { 97, 4 },    { 113, 5 },    { 145, 5 },
    { 177, 5 },   { 209, 5 },   { 241, 6 },   { 305, 6 },   { 369, 7 },   { 497, 8 },    { 753, 9 },
    { 1265, 10 }, { 2289, 11 }, { 4337, 12 }, { 8433, 13 }, { 16625, 24 },
};
// Insert&copy cells (symbol >> 6): first insert-length code, first copy-length code; cells 0 and 1 use distance 0.
static const u8 BR_CELL_INSERT[11] = { 0, 0, 0, 0, 8, 8, 0, 16, 8, 16, 16 };
static const u8 BR_CELL_COPY[11] = { 0, 8, 0, 8, 0, 8, 16, 0, 16, 8, 16 };

// ---- bit reader (LSB-first) ----

namespace {
struct BrBits {
    const u8* src;
    u64 n, pos;
    u64 buf;
    u32 cnt;
    u32 over;           // zero bits supplied past the end of the input
};
}  // namespace

FORCE_INLINE void br_refill(BrBits* s) {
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
        else s->over += 8;
        s->cnt += 8;
    }
}

FORCE_INLINE u32 br_peek(BrBits* s, u32 k) {       // k <= 32
    if (s->cnt < k) br_refill(s);
    return (u32)(s->buf & ((1ull << k) - 1));
}

FORCE_INLINE void br_drop(BrBits* s, u32 k) {
    s->buf >>= k;
    s->cnt -= k;
}

FORCE_INLINE u32 br_get(BrBits* s, u32 k) {
    if (!k) return 0;
    const u32 v = br_peek(s, k);
    br_drop(s, k);
    return v;
}

static bool br_overrun(const BrBits* s) { return s->over > s->cnt; }

static u64 br_used_bits(const BrBits* s) { return s->pos * 8 + s->over - s->cnt; }

// Skips to the next byte boundary and returns the byte offset there (the buffer is emptied).
static u64 br_align(BrBits* s) {
    const u64 used = br_used_bits(s);
    const u64 at = (used + 7) / 8;
    s->pos = at < s->n ? at : s->n;
    s->buf = 0;
    s->cnt = 0;
    s->over = 0;
    return at;
}

// ---- prefix codes ----

namespace {
struct BrCode {
    u16 fast[1 << BR_FAST_BITS];    // (symbol << 4) | length for codes up to BR_FAST_BITS bits, 0 = slow path
    u16 count[BR_MAX_BITS + 1];
    u16* sym;                       // symbols ordered by code
    i32 single;                     // >= 0: one-symbol code (0 bits)
};
}  // namespace

static bool br_build(BrCode* h, const u8* len, u32 n) {
    memset(h->count, 0, sizeof(h->count));
    h->single = -1;
    for (u32 i = 0; i < n; ++i) h->count[len[i]]++;
    u16 offs[BR_MAX_BITS + 2];
    offs[1] = 0;
    for (u32 l = 1; l <= BR_MAX_BITS; ++l) offs[l + 1] = (u16)(offs[l] + h->count[l]);
    for (u32 i = 0; i < n; ++i)
        if (len[i]) h->sym[offs[len[i]]++] = (u16)i;
    memset(h->fast, 0, sizeof(h->fast));
    u32 code = 0, idx = 0;
    for (u32 l = 1; l <= BR_FAST_BITS; ++l) {
        for (u32 k = 0; k < h->count[l]; ++k, ++code, ++idx) {
            u32 rev = 0;
            for (u32 b = 0; b < l; ++b) rev |= ((code >> b) & 1) << (l - 1 - b);
            for (u32 f = rev; f < (1u << BR_FAST_BITS); f += 1u << l) h->fast[f] = (u16)((h->sym[idx] << 4) | l);
        }
        code <<= 1;
    }
    return true;
}

FORCE_INLINE int br_decode(BrBits* s, const BrCode* h) {
    if (h->single >= 0) return h->single;
    if (s->cnt < BR_MAX_BITS) br_refill(s);
    const u16 e = h->fast[s->buf & ((1u << BR_FAST_BITS) - 1)];
    if (e) {
        br_drop(s, e & 15);
        return e >> 4;
    }
    int code = 0, first = 0, index = 0;
    for (u32 l = 1; l <= BR_MAX_BITS; ++l) {
        code |= (int)br_get(s, 1);
        const int count = h->count[l];
        if (code - count < first) return h->sym[index + (code - first)];
        index += count;
        first += count;
        first <<= 1;
        code <<= 1;
    }
    return -1;
}

// Code-length code lengths are themselves sent with a fixed variable-length code (RFC 7932 §3.5).
static u32 br_read_cl_len(BrBits* s) {
    const u32 v = br_peek(s, 4);
    switch (v & 3) {
        case 0: br_drop(s, 2); return 0;
        case 1: br_drop(s, 2); return 4;
        case 2: br_drop(s, 2); return 3;
        default:
            if (!(v & 4)) { br_drop(s, 3); return 2; }
            br_drop(s, 4);
            return (v & 8) ? 5 : 1;
    }
}

// Reads one prefix code over `alpha` symbols (simple or complex form; simple-code symbols are ALPHABET_BITS wide,
// from the full alphabet size).
static bool br_read_code(BrBits* s, BrCode* h, u32 alpha) {
    u8 len[BR_MAX_ALPHA];
    memset(len, 0, alpha);
    const u32 hskip = br_get(s, 2);
    if (hskip == 1) {
        u32 bits = 0;
        while ((1u << bits) < alpha) ++bits;
        const u32 nsym = br_get(s, 2) + 1;
        u16 syms[4];
        for (u32 i = 0; i < nsym; ++i) {
            syms[i] = (u16)br_get(s, bits);
            if (syms[i] >= alpha) return false;
            for (u32 j = 0; j < i; ++j)
                if (syms[j] == syms[i]) return false;
        }
        if (br_overrun(s)) return false;
        if (nsym == 1) {
            br_build(h, len, alpha);
            h->single = syms[0];
            return true;
        }
        static const u8 L2[2] = { 1, 1 }, L3[3] = { 1, 2, 2 }, L4A[4] = { 2, 2, 2, 2 }, L4B[4] = { 1, 2, 3, 3 };
        const u8* lv = nsym == 2 ? L2 : nsym == 3 ? L3 : br_get(s, 1) ? L4B : L4A;
        if (br_overrun(s)) return false;
        for (u32 i = 0; i < nsym; ++i) len[syms[i]] = lv[i];
        return br_build(h, len, alpha);
    }

    static const u8 ORDER[18] = { 1, 2, 3, 4, 0, 5, 17, 6, 16, 7, 8, 9, 10, 11, 12, 13, 14, 15 };
    u8 cl[18] = {};
    int space = 32;
    u32 nonzero = 0;
    for (u32 i = hskip; i < 18; ++i) {
        const u32 l = br_read_cl_len(s);
        cl[ORDER[i]] = (u8)l;
        if (l) {
            space -= 32 >> l;
            ++nonzero;
            if (space <= 0) break;
        }
    }
    if (br_overrun(s) || (nonzero != 1 && space != 0)) return false;
    u16 cl_sym[18];
    BrCode clh;
    clh.sym = cl_sym;
    br_build(&clh, cl, 18);
    if (nonzero == 1) {
        for (u32 i = 0; i < 18; ++i)
            if (cl[i]) clh.single = (i32)i;
    }

    u32 sym = 0, prev_len = 8, repeat = 0, repeat_len = 0;
    int left = 32768;
    while (sym < alpha && left > 0) {
        const int c = br_decode(s, &clh);
        if (c < 0 || br_overrun(s)) return false;
        if (c < 16) {
            len[sym++] = (u8)c;
            repeat = 0;
            if (c) {
                prev_len = (u32)c;
                left -= 32768 >> c;
            }
            continue;
        }
        const u32 extra = c == 16 ? 2 : 3;
        const u32 new_len = c == 16 ? prev_len : 0;
        if (repeat_len != new_len) {
            repeat = 0;
            repeat_len = new_len;
        }
        const u32 old = repeat;
        if (repeat > 0) repeat = (repeat - 2) << extra;
        repeat += br_get(s, extra) + 3;
        const u32 delta = repeat - old;
        if (delta > alpha - sym || br_overrun(s)) return false;
        memset(len + sym, (int)repeat_len, delta);
        sym += delta;
        if (repeat_len) left -= (int)(delta * (32768u >> repeat_len));
    }
    if (left != 0) return false;
    return br_build(h, len, alpha);
}

static u32 br_varlen8(BrBits* s) {
    if (!br_get(s, 1)) return 0;
    const u32 n = br_get(s, 3);
    if (n == 0) return 1;
    return (1u << n) + br_get(s, n);
}

static u32 br_block_count(BrBits* s, const BrCode* h, bool* ok) {
    const int c = br_decode(s, h);
    if (c < 0 || c >= (int)BR_NUM_BLOCK_COUNT) { *ok = false; return 0; }
    return BR_BLOCK_COUNT[c].base + br_get(s, BR_BLOCK_COUNT[c].extra);
}

// Context map of `size` entries over `ntrees` trees (run-length zeros, optional inverse move-to-front).
static bool br_read_cmap(BrBits* s, u8* map, u32 size, u32 ntrees) {
    if (ntrees < 2) {
        memset(map, 0, size);
        return true;
    }
    const u32 rlemax = br_get(s, 1) ? br_get(s, 4) + 1 : 0;
    u16 scratch[256 + 16];
    BrCode h;
    h.sym = scratch;
    if (!br_read_code(s, &h, ntrees + rlemax)) return false;
    u32 i = 0;
    while (i < size) {
        const int c = br_decode(s, &h);
        if (c < 0 || br_overrun(s)) return false;
        if (c == 0) {
            map[i++] = 0;
        } else if ((u32)c <= rlemax) {
            const u32 run = (1u << c) + br_get(s, (u32)c);
            if (run > size - i) return false;
            memset(map + i, 0, run);
            i += run;
        } else {
            map[i++] = (u8)(c - rlemax);
        }
    }
    if (br_get(s, 1)) {                                         // inverse move-to-front
        u8 mtf[256];
        for (u32 k = 0; k < 256; ++k) mtf[k] = (u8)k;
        for (u32 k = 0; k < size; ++k) {
            const u8 idx = map[k];
            const u8 v = mtf[idx];
            map[k] = v;
            memmove(mtf + 1, mtf, idx);
            mtf[0] = v;
        }
    }
    return !br_overrun(s);
}

// ---- meta-block decoding ----

namespace {
struct BrCategory {
    u32 ntypes;
    u32 type, last, prev;           // current type; block-type ring (last two)
    u32 left;                       // symbols left in the current block
    BrCode type_code, count_code;
    u16 type_sym[256 + 2];
    u16 count_sym[BR_NUM_BLOCK_COUNT];
};

struct BrState {
    BrBits bits;
    DecBuf* out;
    u64 cap;
    u64 window;
    u32 dist[4];
    u32 dist_idx;
    const u8* dict;
    BrCategory cat[3];              // literal, insert&copy, distance
    u8 cmodes[256];
    u8 cmap_l[64 * 256];
    u8 cmap_d[4 * 256];
    BrCode* codes;                  // literal trees, then insert&copy trees, then distance trees
    u16* syms;
    u32 code_cap;
};
}  // namespace

static bool br_switch(BrBits* s, BrCategory* c) {
    if (c->ntypes < 2) {                                        // one block type: blocks never end
        c->left = BR_INFINITE_BLOCK;
        return true;
    }
    const int code = br_decode(s, &c->type_code);
    if (code < 0) return false;
    u32 t;
    if (code == 0) t = c->prev;
    else if (code == 1) t = (c->last + 1) % c->ntypes;
    else t = (u32)code - 2;
    if (t >= c->ntypes) return false;
    c->prev = c->last;
    c->last = t;
    c->type = t;
    bool ok = true;
    c->left = br_block_count(s, &c->count_code, &ok);
    return ok && !br_overrun(s);
}

static bool br_read_category(BrBits* s, BrCategory* c) {
    c->ntypes = br_varlen8(s) + 1;
    c->type = 0;
    c->last = 0;
    c->prev = 1;
    c->left = BR_INFINITE_BLOCK;
    if (c->ntypes < 2) return !br_overrun(s);
    c->type_code.sym = c->type_sym;
    c->count_code.sym = c->count_sym;
    if (!br_read_code(s, &c->type_code, c->ntypes + 2) || !br_read_code(s, &c->count_code, BR_NUM_BLOCK_COUNT))
        return false;
    bool ok = true;
    c->left = br_block_count(s, &c->count_code, &ok);
    return ok && !br_overrun(s);
}

static u8 br_context(u8 mode, u8 p1, u8 p2) {
    switch (mode) {
        case 0: return p1 & 0x3F;
        case 1: return p1 >> 2;
        case 2: return BR_LUT.lut0[p1] | BR_LUT.lut1[p2];
        default: return (u8)(BR_LUT.lut2[p1] << 3 | BR_LUT.lut2[p2]);
    }
}

static int br_ferment(u8* w, u32 pos, u32 len) {
    if (w[pos] < 192) {
        if (w[pos] >= 'a' && w[pos] <= 'z') w[pos] ^= 32;
        return 1;
    }
    if (w[pos] < 224) {
        if (pos + 1 < len) w[pos + 1] ^= 32;
        return 2;
    }
    if (pos + 2 < len) w[pos + 2] ^= 5;
    return 3;
}

// Appends n bytes; returns DEC_LIMIT when the cap is hit (out->size is then cap), DEC_NOMEM on OOM.
static u8 br_emit(BrState* S, const u8* p, u32 n) {
    DecBuf* o = S->out;
    const u64 room = S->cap - o->size;
    const u32 k = n < room ? n : (u32)room;
    if (k) {
        if (o->size + k > o->cap && !dec_reserve(o, o->size + k, S->cap)) return DEC_NOMEM;
        memcpy(o->data + o->size, p, k);
        o->size += k;
    }
    return k == n ? DEC_OK : DEC_LIMIT;
}

// Static dictionary reference: word `word_id` of length `len`, transformed. Writes at most `room` bytes.
static u8 br_dict_word(BrState* S, u32 len, u32 word_id, u64 room) {
    if (len < 4 || len > 24) return DEC_BAD;
    if (!S->dict) return DEC_NOMEM;
    const u32 nbits = BR_NDBITS[len];
    const u32 idx = word_id & ((1u << nbits) - 1);
    const u32 tr = word_id >> nbits;
    if (tr >= 121) return DEC_BAD;
    u8 w[24];
    memcpy(w, S->dict + BR_DOFF.off[len] + idx * len, len);
    const u8 type = BR_TRANSFORM_TYPE[tr];
    u32 start = 0, wlen = len;
    if (type >= 3 && type <= 11) {
        const u32 k = type - 2u;
        start = k < len ? k : len;
        wlen = len - start;
    } else if (type >= 12) {
        const u32 k = type - 11u;
        wlen = k < len ? len - k : 0;
    } else if (type == 1) {
        br_ferment(w, 0, len);
    } else if (type == 2) {
        for (u32 p = 0; p < len;) p += (u32)br_ferment(w, p, len);
    }
    const char* pre = BR_TRANSFORM_PREFIX[tr];
    const char* suf = BR_TRANSFORM_SUFFIX[tr];
    const u32 np = (u32)strlen(pre), ns = (u32)strlen(suf);
    if ((u64)np + wlen + ns > room) return DEC_BAD;
    u8 st = br_emit(S, (const u8*)pre, np);
    if (st != DEC_OK) return st;
    st = br_emit(S, w + start, wlen);
    if (st != DEC_OK) return st;
    return br_emit(S, (const u8*)suf, ns);
}

static u8 br_compressed(BrState* S, u64 mlen) {
    BrBits* s = &S->bits;
    for (u32 c = 0; c < 3; ++c)
        if (!br_read_category(s, &S->cat[c])) return DEC_BAD;
    const u32 npostfix = br_get(s, 2);
    const u32 ndirect = br_get(s, 4) << npostfix;
    BrCategory* L = &S->cat[0];
    BrCategory* I = &S->cat[1];
    BrCategory* D = &S->cat[2];
    for (u32 t = 0; t < L->ntypes; ++t) S->cmodes[t] = (u8)br_get(s, 2);
    const u32 ntrees_l = br_varlen8(s) + 1;
    if (!br_read_cmap(s, S->cmap_l, 64 * L->ntypes, ntrees_l)) return DEC_BAD;
    const u32 ntrees_d = br_varlen8(s) + 1;
    if (!br_read_cmap(s, S->cmap_d, 4 * D->ntypes, ntrees_d)) return DEC_BAD;
    if (br_overrun(s)) return DEC_BAD;

    // Prefix codes: symbol storage is a fixed slice per code (largest alphabet), allocated once per stream.
    const u32 dist_alpha = 16 + ndirect + (48u << npostfix);
    const u32 ncodes = ntrees_l + I->ntypes + ntrees_d;
    if (ncodes > S->code_cap) {
        free(S->codes);
        free(S->syms);
        S->codes = (BrCode*)malloc(sizeof(BrCode) * ncodes);
        S->syms = (u16*)malloc(sizeof(u16) * BR_MAX_ALPHA * (ncodes + 1));
        S->code_cap = S->codes && S->syms ? ncodes : 0;
        if (!S->code_cap) return DEC_NOMEM;
    }
    BrCode* lit = S->codes;
    BrCode* cmd = lit + ntrees_l;
    BrCode* dst = cmd + I->ntypes;
    for (u32 i = 0; i < ncodes; ++i) S->codes[i].sym = S->syms + (u64)BR_MAX_ALPHA * (i + 1);
    for (u32 i = 0; i < ntrees_l; ++i)
        if (!br_read_code(s, &lit[i], BR_NUM_LIT)) return DEC_BAD;
    for (u32 i = 0; i < I->ntypes; ++i)
        if (!br_read_code(s, &cmd[i], BR_NUM_CMD)) return DEC_BAD;
    for (u32 i = 0; i < ntrees_d; ++i)
        if (!br_read_code(s, &dst[i], dist_alpha)) return DEC_BAD;

    DecBuf* o = S->out;
    const u64 end = o->size + mlen;
    if (o->size < S->cap) {
        const u64 init_add = mlen < 64 * KiB ? mlen : 64 * KiB;
        const u64 want = init_add < S->cap - o->size ? o->size + init_add : S->cap;
        if (want > o->cap && !dec_reserve(o, want, S->cap)) return DEC_NOMEM;
    }
    const u32 postfix_mask = (1u << npostfix) - 1;
    while (o->size < end) {
        if (I->left == 0 && !br_switch(s, I)) return DEC_BAD;
        --I->left;
        const int sym = br_decode(s, &cmd[I->type]);
        if (sym < 0 || br_overrun(s)) return DEC_BAD;
        const u32 cell = (u32)sym >> 6;
        const u32 icode = BR_CELL_INSERT[cell] + (((u32)sym >> 3) & 7);
        const u32 ccode = BR_CELL_COPY[cell] + ((u32)sym & 7);
        const u32 ilen = BR_INSERT[icode].base + br_get(s, BR_INSERT[icode].extra);
        const u32 clen = BR_COPY[ccode].base + br_get(s, BR_COPY[ccode].extra);
        if (br_overrun(s) || ilen > end - o->size) return DEC_BAD;
        for (u32 k = 0; k < ilen; ++k) {
            if (L->left == 0 && !br_switch(s, L)) return DEC_BAD;
            --L->left;
            const u8 p1 = o->size >= 1 ? o->data[o->size - 1] : 0;
            const u8 p2 = o->size >= 2 ? o->data[o->size - 2] : 0;
            const u8 ctx = br_context(S->cmodes[L->type], p1, p2);
            const int b = br_decode(s, &lit[S->cmap_l[L->type * 64 + ctx]]);
            if (b < 0 || br_overrun(s)) return DEC_BAD;
            if (o->size >= S->cap) return DEC_LIMIT;
            if (o->size >= o->cap && !dec_reserve(o, o->size + 1, S->cap)) return DEC_NOMEM;
            o->data[o->size++] = (u8)b;
        }
        if (o->size >= end) break;                              // the copy part of the last command is ignored

        u32 dcode = 0;
        if (cell >= 2) {
            if (D->left == 0 && !br_switch(s, D)) return DEC_BAD;
            --D->left;
            const u32 dctx = clen > 4 ? 3 : clen - 2;
            const int dc = br_decode(s, &dst[S->cmap_d[D->type * 4 + dctx]]);
            if (dc < 0) return DEC_BAD;
            dcode = (u32)dc;
        }
        u64 distance;
        if (dcode < 16) {
            static const u8 RING[16] = { 0, 1, 2, 3, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1 };
            static const i8 DELTA[16] = { 0, 0, 0, 0, -1, 1, -2, 2, -3, 3, -1, 1, -2, 2, -3, 3 };
            const i64 d = (i64)S->dist[(S->dist_idx + 3 - RING[dcode]) & 3] + DELTA[dcode];
            if (d <= 0) return DEC_BAD;
            distance = (u64)d;
        } else if (dcode < 16 + ndirect) {
            distance = dcode - 15;
        } else {
            const u32 x = dcode - ndirect - 16;
            const u32 ndistbits = 1 + (x >> (npostfix + 1));
            const u32 extra = br_get(s, ndistbits);
            const u32 hcode = x >> npostfix;
            const u32 lcode = x & postfix_mask;
            const u64 offset = ((2ull + (hcode & 1)) << ndistbits) - 4;
            distance = ((offset + extra) << npostfix) + lcode + ndirect + 1;
        }
        if (br_overrun(s)) return DEC_BAD;
        const u64 max_dist = o->size < S->window ? o->size : S->window;
        if (distance > max_dist) {
            const u64 word_id = distance - max_dist - 1;
            if (word_id > 0xFFFFFFFFull) return DEC_BAD;
            const u8 st = br_dict_word(S, clen, (u32)word_id, end - o->size);
            if (st != DEC_OK) return st;
            continue;
        }
        if (dcode != 0) {
            S->dist[S->dist_idx & 3] = (u32)distance;
            ++S->dist_idx;
        }
        if (clen > end - o->size) return DEC_BAD;
        const u64 room = S->cap - o->size;
        const u32 take = clen < room ? clen : (u32)room;
        if (take) {
            if (o->size + take > o->cap && !dec_reserve(o, o->size + take, S->cap)) return DEC_NOMEM;
            u8* d = o->data + o->size;
            const u8* from = d - distance;
            if (distance >= take) memcpy(d, from, take);
            else if (distance == 1) memset(d, from[0], take);
            else for (u32 k = 0; k < take; ++k) d[k] = from[k];
            o->size += take;
        }
        if (take < clen) return DEC_LIMIT;
    }
    return o->size == end ? DEC_OK : DEC_BAD;
}

u8 brotli_decode(const u8* src, u64 n, u64 cap, DecBuf* out, u64* consumed) {
    *out = {};
    if (consumed) *consumed = 0;
    BrState* S = (BrState*)calloc(1, sizeof(BrState));
    if (!S) return DEC_NOMEM;
    S->bits = { src, n, 0, 0, 0, 0 };
    S->out = out;
    S->cap = cap;
    S->dist[0] = 16;
    S->dist[1] = 15;
    S->dist[2] = 11;
    S->dist[3] = 4;
    S->dist_idx = 4;                // last = dist[3] = 4, then 11, 15, 16
    S->dict = brotli_dictionary();
    BrBits* s = &S->bits;
    u8 st = DEC_OK;

    // WBITS: 0 -> 16; 1 + n (n != 0) -> 17 + n; 1 000 m: m = 0 -> 17, m = 1 invalid, else 8 + m.
    u32 wbits = 16;
    if (br_get(s, 1)) {
        const u32 a = br_get(s, 3);
        if (a) wbits = 17 + a;
        else {
            const u32 b = br_get(s, 3);
            if (b == 1) st = DEC_BAD;
            wbits = b ? 8 + b : 17;
        }
    }
    S->window = (1ull << wbits) - 16;

    while (st == DEC_OK) {
        const bool last = br_get(s, 1) != 0;
        if (last && br_get(s, 1)) break;                        // ISLASTEMPTY
        const u32 mnib = br_get(s, 2);
        if (br_overrun(s)) { st = DEC_BAD; break; }
        if (mnib == 3) {                                        // metadata: skipped
            if (br_get(s, 1)) { st = DEC_BAD; break; }
            const u32 nbytes = br_get(s, 2);
            u64 skip = 0;
            for (u32 i = 0; i < nbytes; ++i) {
                const u32 b = br_get(s, 8);
                if (i + 1 == nbytes && nbytes > 1 && b == 0) st = DEC_BAD;
                skip |= (u64)b << (8 * i);
            }
            if (nbytes) ++skip;
            if (st != DEC_OK || br_overrun(s)) { st = DEC_BAD; break; }
            const u64 at = br_align(s);
            if (st != DEC_OK || br_overrun(s) || at > n || skip > n - at) { st = DEC_BAD; break; }
            s->pos = at + skip;
            if (last) break;
            continue;
        }
        const u32 nnib = mnib + 4;
        u64 mlen = 0;
        for (u32 i = 0; i < nnib; ++i) {
            const u32 nib = br_get(s, 4);
            if (i + 1 == nnib && nnib > 4 && nib == 0) st = DEC_BAD;
            mlen |= (u64)nib << (4 * i);
        }
        ++mlen;
        if (st != DEC_OK) break;
        const bool raw = !last && br_get(s, 1);
        if (br_overrun(s)) { st = DEC_BAD; break; }
        if (raw) {
            const u64 at = br_align(s);
            if (at > n || mlen > n - at) { st = DEC_BAD; break; }
            const u64 room = cap - out->size;
            const u64 k = mlen < room ? mlen : room;
            if (k && !dec_reserve(out, out->size + k, cap)) { st = DEC_NOMEM; break; }
            if (k) memcpy(out->data + out->size, src + at, (size_t)k);
            out->size += k;
            if (k < mlen) { st = DEC_LIMIT; break; }
            s->pos = at + mlen;
        } else {
            st = br_compressed(S, mlen);
        }
        if (last) break;
    }
    if (st == DEC_OK && br_overrun(s)) st = DEC_BAD;
    if (consumed) {
        const u64 used = (br_used_bits(s) + 7) / 8;
        *consumed = used < n ? used : n;
    }
    free(S->codes);
    free(S->syms);
    free(S);
    return st;
}
