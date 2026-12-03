// LZX (CAB flavour) and MSZIP decoders, written from the published format descriptions (Microsoft's "LZX Data
// Compression Format" for cabinets, [MS-PATCH] for the shared LZX parts, [MS-MCI] for MSZIP; see
// docs/MANAGED.md §2.9). LZX in short:
//   stream  = e8:1 [e8_size:32]  then blocks; bits come MSB-first out of 16-bit little-endian words
//   block   = type:3 size:24, then
//             verbatim (1):     main tree (256 literals + 8 * slots) and length tree (249), as deltas
//             aligned (2):      8 x 3-bit aligned-offset tree, then as verbatim
//             uncompressed (3): pad to 16 bits (1..16 bits), R0 R1 R2 (u32 LE each), raw bytes, a pad byte if odd
//   symbol  = literal < 256, else slot = (s - 256) >> 3, length = (s & 7) + 2 (7: + length tree symbol)
//             slot 0..2 = repeat offsets R0..R2, otherwise base[slot] + extra bits - 2 (aligned blocks: the low 3
//             bits of offsets with >= 3 extra bits come from the aligned tree)
// Each CFDATA block holds one 32 KiB output frame; the bitstream is realigned to 16 bits at every frame end, so a
// frame's input starts at its own block. Matches may run past a frame end (the extra bytes start the next frame)
// but not past a block end. E8 translation is undone on each output frame (the window keeps translated bytes).
#include "core/lzx.h"
#include <stdlib.h>
#include <string.h>

static constexpr u32 LZX_MIN_WBITS = 15, LZX_MAX_WBITS = 21;
static constexpr u32 LZX_NUM_CHARS = 256;
static constexpr u32 LZX_MAX_SLOTS = 50;
static constexpr u32 LZX_MAIN_MAX = LZX_NUM_CHARS + LZX_MAX_SLOTS * 8;     // 656
static constexpr u32 LZX_LEN_ELEMS = 249;
static constexpr u32 LZX_ALIGNED_ELEMS = 8;
static constexpr u32 LZX_PRETREE_ELEMS = 20;
static constexpr u32 LZX_MAX_CODE = 16;
static constexpr u32 LZX_FAST_BITS = 10;
static constexpr u32 LZX_E8_FRAMES = 32768;     // E8 translation stops after 1 GiB of output

enum : u8 { LZX_BLOCK_NONE = 0, LZX_BLOCK_VERBATIM = 1, LZX_BLOCK_ALIGNED = 2, LZX_BLOCK_UNCOMPRESSED = 3 };

namespace {
struct LzxTables {
    u32 base[LZX_MAX_SLOTS];
    u8 extra[LZX_MAX_SLOTS];
    constexpr LzxTables() : base(), extra() {
        u32 b = 0;
        for (u32 i = 0; i < LZX_MAX_SLOTS; ++i) {
            const u32 e = i < 4 ? 0 : (i - 2) / 2 < 17 ? (i - 2) / 2 : 17;
            extra[i] = (u8)e;
            base[i] = b;
            b += 1u << e;
        }
    }
};
}  // namespace
static constexpr LzxTables LZX_T;

static u32 lzx_slots(u32 wbits) {
    static const u8 SLOTS[7] = { 30, 32, 34, 36, 38, 42, 50 };       // window bits 15..21
    return SLOTS[wbits - LZX_MIN_WBITS];
}

// ---- bit reader: 16-bit LE words, MSB-first ----

namespace {
struct LzxBits {
    const u8* src;
    u32 n, pos;         // next byte to load
    u64 buf;            // low `cnt` bits valid
    u32 cnt;
    u32 over;           // zero bits supplied past the end of the input
};
}  // namespace

static void lzx_refill(LzxBits* s) {
    while (s->cnt <= 48) {
        const u32 rem = s->pos < s->n ? s->n - s->pos : 0;
        u32 w = 0;
        if (rem >= 2) {
            w = (u32)s->src[s->pos] | (u32)s->src[s->pos + 1] << 8;
            s->pos += 2;
        } else if (rem == 1) {
            w = s->src[s->pos];                                 // odd trailing byte: low half of a word
            s->pos = s->n;
            s->over += 8;
        } else {
            s->over += 16;
        }
        s->buf = (s->buf << 16) | w;
        s->cnt += 16;
    }
}

static u32 lzx_peek(LzxBits* s, u32 k) {
    if (s->cnt < k) lzx_refill(s);
    return (u32)((s->buf >> (s->cnt - k)) & ((1ull << k) - 1));
}

static u32 lzx_get(LzxBits* s, u32 k) {
    if (!k) return 0;
    const u32 v = lzx_peek(s, k);
    s->cnt -= k;
    return v;
}

static bool lzx_overrun(const LzxBits* s) { return s->over > s->cnt; }

static void lzx_reset_bits(LzxBits* s, const u8* src, u32 n, u32 pos) {
    *s = { src, n, pos < n ? pos : n, 0, 0, 0 };
}

// Byte offset of the first unread whole word (only meaningful at a word boundary, after an align).
static u32 lzx_byte_pos(const LzxBits* s) {
    const u64 used_bits = (u64)s->pos * 8 + s->over - s->cnt;
    const u64 at = used_bits / 8;
    return at < s->n ? (u32)at : s->n;
}

// ---- canonical Huffman, MSB-first ----

namespace {
template <u32 N>
struct LzxHuff {
    u16 fast[1 << LZX_FAST_BITS];      // (symbol << 5) | length, 0 = longer code (or no code)
    u32 first[LZX_MAX_CODE + 1];
    u16 count[LZX_MAX_CODE + 1];
    u16 offs[LZX_MAX_CODE + 1];
    u16 sym[N];
    bool empty;
};
}  // namespace

// Over-subscribed sets fail; incomplete ones are accepted (unused codes fail when decoded).
template <u32 N>
static bool lzx_build(LzxHuff<N>* h, const u8* len, u32 n) {
    memset(h->count, 0, sizeof(h->count));
    for (u32 i = 0; i < n; ++i) h->count[len[i]]++;
    h->empty = h->count[0] == n;
    u32 code = 0, idx = 0;
    for (u32 l = 1; l <= LZX_MAX_CODE; ++l) {
        h->first[l] = code;
        h->offs[l] = (u16)idx;
        code += h->count[l];
        idx += h->count[l];
        if (code > (1u << l)) return false;
        code <<= 1;
    }
    u16 next[LZX_MAX_CODE + 1];
    memcpy(next, h->offs, sizeof(next));
    for (u32 i = 0; i < n; ++i)
        if (len[i]) h->sym[next[len[i]]++] = (u16)i;
    memset(h->fast, 0, sizeof(h->fast));
    for (u32 l = 1; l <= LZX_FAST_BITS; ++l) {
        const u32 shift = LZX_FAST_BITS - l;
        for (u32 k = 0; k < h->count[l]; ++k) {
            const u32 c = h->first[l] + k;
            const u16 e = (u16)((h->sym[h->offs[l] + k] << 5) | l);
            for (u32 f = 0; f < (1u << shift); ++f) h->fast[(c << shift) | f] = e;
        }
    }
    return true;
}

template <u32 N>
static int lzx_decode(LzxBits* s, const LzxHuff<N>* h) {
    const u32 p = lzx_peek(s, LZX_MAX_CODE);
    const u16 e = h->fast[p >> (LZX_MAX_CODE - LZX_FAST_BITS)];
    if (e) {
        s->cnt -= e & 31;
        return e >> 5;
    }
    for (u32 l = LZX_FAST_BITS + 1; l <= LZX_MAX_CODE; ++l) {
        const u32 code = p >> (LZX_MAX_CODE - l);
        if (code >= h->first[l] && code - h->first[l] < h->count[l]) {
            s->cnt -= l;
            return h->sym[h->offs[l] + code - h->first[l]];
        }
    }
    return -1;
}

// ---- decoder state ----

struct LzxDec {
    u8* window;
    u32 wsize, wbits;
    u32 main_elems;
    u64 pos;                    // bytes decoded into the window since the reset
    u64 frame_pos;              // stream offset of the next frame
    u32 frame_index;
    u32 r[3];
    u8 block_type;
    u32 block_remaining;
    bool block_odd;             // current uncompressed block has an odd length: one pad byte follows it
    bool pad_pending;
    bool header_read;
    bool failed;
    u32 e8_size;                // 0 = no E8 translation
    u8 main_len[LZX_MAIN_MAX];
    u8 len_len[LZX_LEN_ELEMS];
    LzxHuff<LZX_MAIN_MAX> main_h;
    LzxHuff<LZX_LEN_ELEMS> len_h;
    LzxHuff<LZX_ALIGNED_ELEMS> aligned_h;
};

LzxDec* lzx_create(u32 window_bits) {
    if (window_bits < LZX_MIN_WBITS || window_bits > LZX_MAX_WBITS) return nullptr;
    LzxDec* d = (LzxDec*)calloc(1, sizeof(LzxDec));
    if (!d) return nullptr;
    d->wbits = window_bits;
    d->wsize = 1u << window_bits;
    d->window = (u8*)malloc(d->wsize);
    if (!d->window) { free(d); return nullptr; }
    d->main_elems = LZX_NUM_CHARS + lzx_slots(window_bits) * 8;
    lzx_reset(d);
    return d;
}

void lzx_destroy(LzxDec* d) {
    if (!d) return;
    free(d->window);
    free(d);
}

void lzx_reset(LzxDec* d) {
    d->pos = 0;
    d->frame_pos = 0;
    d->frame_index = 0;
    d->r[0] = d->r[1] = d->r[2] = 1;
    d->block_type = LZX_BLOCK_NONE;
    d->block_remaining = 0;
    d->block_odd = false;
    d->pad_pending = false;
    d->header_read = false;
    d->failed = false;
    d->e8_size = 0;
    memset(d->main_len, 0, sizeof(d->main_len));
    memset(d->len_len, 0, sizeof(d->len_len));
}

// Code lengths [first, last) as deltas against the previous block's, through a 20-symbol pretree.
static bool lzx_read_lengths(LzxBits* s, u8* lens, u32 first, u32 last) {
    u8 pre_len[LZX_PRETREE_ELEMS];
    for (u32 i = 0; i < LZX_PRETREE_ELEMS; ++i) pre_len[i] = (u8)lzx_get(s, 4);
    LzxHuff<LZX_PRETREE_ELEMS> pre;
    if (lzx_overrun(s) || !lzx_build(&pre, pre_len, LZX_PRETREE_ELEMS)) return false;
    u32 i = first;
    while (i < last) {
        const int z = lzx_decode(s, &pre);
        if (z < 0 || lzx_overrun(s)) return false;
        if (z == 17 || z == 18) {                               // runs of zeros
            u32 run = z == 17 ? lzx_get(s, 4) + 4 : lzx_get(s, 5) + 20;
            if (run > last - i) run = last - i;
            memset(lens + i, 0, run);
            i += run;
        } else if (z == 19) {                                   // run of one delta-coded value
            u32 run = lzx_get(s, 1) + 4;
            const int y = lzx_decode(s, &pre);
            if (y < 0 || y > 16 || lzx_overrun(s)) return false;
            const u8 v = (u8)((lens[i] + 17 - y) % 17);
            if (run > last - i) run = last - i;
            memset(lens + i, v, run);
            i += run;
        } else {
            lens[i] = (u8)((lens[i] + 17 - z) % 17);
            ++i;
        }
    }
    return !lzx_overrun(s);
}

static bool lzx_read_block_header(LzxDec* d, LzxBits* s) {
    if (d->pad_pending) {                                       // after an odd-length uncompressed block
        const u32 bp = lzx_byte_pos(s);
        lzx_reset_bits(s, s->src, s->n, bp < s->n ? bp + 1 : s->n);
        d->pad_pending = false;
    }
    if (!d->header_read) {
        d->header_read = true;
        if (lzx_get(s, 1)) {
            const u32 hi = lzx_get(s, 16);
            d->e8_size = hi << 16 | lzx_get(s, 16);
        }
    }
    d->block_type = (u8)lzx_get(s, 3);
    d->block_remaining = lzx_get(s, 24);
    if (lzx_overrun(s) || d->block_remaining == 0) return false;
    switch (d->block_type) {
        case LZX_BLOCK_ALIGNED: {
            u8 al[LZX_ALIGNED_ELEMS];
            for (u32 i = 0; i < LZX_ALIGNED_ELEMS; ++i) al[i] = (u8)lzx_get(s, 3);
            if (!lzx_build(&d->aligned_h, al, LZX_ALIGNED_ELEMS)) return false;
        }
            [[fallthrough]];
        case LZX_BLOCK_VERBATIM:
            if (!lzx_read_lengths(s, d->main_len, 0, LZX_NUM_CHARS) ||
                !lzx_read_lengths(s, d->main_len, LZX_NUM_CHARS, d->main_elems) ||
                !lzx_build(&d->main_h, d->main_len, d->main_elems) ||
                !lzx_read_lengths(s, d->len_len, 0, LZX_LEN_ELEMS) ||
                !lzx_build(&d->len_h, d->len_len, LZX_LEN_ELEMS))
                return false;
            return !d->main_h.empty;
        case LZX_BLOCK_UNCOMPRESSED: {
            // 1..16 bits of padding to the next word boundary, then R0..R2 and raw bytes.
            const u32 drop = s->cnt % 16 ? s->cnt % 16 : 16;
            lzx_get(s, drop);
            if (lzx_overrun(s)) return false;
            const u32 at = lzx_byte_pos(s);
            if (at > s->n || s->n - at < 12) return false;
            for (u32 k = 0; k < 3; ++k) {
                const u8* p = s->src + at + 4 * k;
                d->r[k] = (u32)p[0] | (u32)p[1] << 8 | (u32)p[2] << 16 | (u32)p[3] << 24;
            }
            lzx_reset_bits(s, s->src, s->n, at + 12);
            d->block_odd = d->block_remaining & 1;
            return true;
        }
        default: return false;
    }
}

// Decodes compressed symbols until `target` or the end of the block.
static bool lzx_symbols(LzxDec* d, LzxBits* s, u64 target) {
    const u32 mask = d->wsize - 1;
    u8* w = d->window;
    const bool aligned = d->block_type == LZX_BLOCK_ALIGNED;
    while (d->pos < target && d->block_remaining) {
        const int m = lzx_decode(s, &d->main_h);
        if (m < 0) return false;
        if (m < (int)LZX_NUM_CHARS) {
            w[d->pos++ & mask] = (u8)m;
            --d->block_remaining;
            continue;
        }
        const u32 code = (u32)m - LZX_NUM_CHARS;
        u32 len = (code & 7) + 2;
        if ((code & 7) == 7) {
            const int f = lzx_decode(s, &d->len_h);
            if (f < 0) return false;
            len += (u32)f;
        }
        const u32 slot = code >> 3;
        u32 off;
        if (slot < 3) {
            off = d->r[slot];
            d->r[slot] = d->r[0];
            d->r[0] = off;
        } else {
            const u32 extra = LZX_T.extra[slot];
            u32 v;
            if (aligned && extra >= 3) {
                v = lzx_get(s, extra - 3) << 3;
                const int a = lzx_decode(s, &d->aligned_h);
                if (a < 0) return false;
                v += (u32)a;
            } else {
                v = lzx_get(s, extra);
            }
            off = LZX_T.base[slot] + v - 2;
            d->r[2] = d->r[1];
            d->r[1] = d->r[0];
            d->r[0] = off;
        }
        if (lzx_overrun(s) || len > d->block_remaining || off == 0 || off > d->wsize || off > d->pos) return false;
        for (u32 k = 0; k < len; ++k, ++d->pos) w[d->pos & mask] = w[(d->pos - off) & mask];
        d->block_remaining -= len;
    }
    return !lzx_overrun(s);
}

// Undoes the encoder's E8 (x86 CALL) translation on one output frame.
static void lzx_e8(const LzxDec* d, u8* p, u32 n) {
    const i32 e8_s = (i32)d->e8_size;
    if (e8_s <= 0 || d->frame_index >= LZX_E8_FRAMES || n <= 10) return;
    const i64 size = e8_s;
    for (u32 i = 0; i < n - 10;) {
        if (p[i] != 0xE8) { ++i; continue; }
        const i64 cur = (i64)(d->frame_pos + i);
        const i32 abs_v = (i32)((u32)p[i + 1] | (u32)p[i + 2] << 8 | (u32)p[i + 3] << 16 | (u32)p[i + 4] << 24);
        if (abs_v >= -cur && abs_v < size) {
            const i64 rel = abs_v >= 0 ? abs_v - cur : abs_v + size;
            const u32 r = (u32)rel;
            p[i + 1] = (u8)r;
            p[i + 2] = (u8)(r >> 8);
            p[i + 3] = (u8)(r >> 16);
            p[i + 4] = (u8)(r >> 24);
        }
        i += 5;
    }
}

u8 lzx_decode_frame(LzxDec* d, const u8* src, u32 n, u8* dst, u32 out_len) {
    if (d->failed || out_len > LZX_FRAME) { d->failed = true; return DEC_BAD; }
    if (out_len == 0) return DEC_OK;
    LzxBits s;
    lzx_reset_bits(&s, src, n, 0);
    const u64 target = d->frame_pos + out_len;
    const u32 mask = d->wsize - 1;
    while (d->pos < target) {
        if (d->block_remaining == 0 && !lzx_read_block_header(d, &s)) { d->failed = true; return DEC_BAD; }
        if (d->block_type == LZX_BLOCK_UNCOMPRESSED) {
            u32 at = lzx_byte_pos(&s);
            u64 k = target - d->pos;
            if (k > d->block_remaining) k = d->block_remaining;
            if (k > n - at) { d->failed = true; return DEC_BAD; }
            for (u64 i = 0; i < k; ++i) d->window[d->pos++ & mask] = src[at + i];
            at += (u32)k;
            d->block_remaining -= (u32)k;
            if (d->block_remaining == 0 && d->block_odd) d->pad_pending = true;
            lzx_reset_bits(&s, src, n, at);
        } else if (!lzx_symbols(d, &s, target)) {
            d->failed = true;
            return DEC_BAD;
        }
    }
    // Frame end: the pad byte of an odd uncompressed block that ended here is the last byte of this input.
    if (d->pad_pending && n - lzx_byte_pos(&s) == 1) d->pad_pending = false;

    for (u32 i = 0; i < out_len; ++i) dst[i] = d->window[(d->frame_pos + i) & mask];
    lzx_e8(d, dst, out_len);
    d->frame_pos = target;
    ++d->frame_index;
    return DEC_OK;
}

// ---- MSZIP ----

void mszip_init(LzxMszip* m) { *m = {}; }

void mszip_reset(LzxMszip* m) {
    m->hist.size = 0;
    m->failed = false;
}

void mszip_free(LzxMszip* m) {
    dec_free(&m->hist);
    *m = {};
}

u8 mszip_decode_block(LzxMszip* m, const u8* src, u32 n, u8* dst, u32 out_len) {
    if (m->failed || out_len > LZX_FRAME || n < 2 || src[0] != 'C' || src[1] != 'K') {
        m->failed = true;
        return DEC_BAD;
    }
    const u64 hist = m->hist.size;
    u64 used = 0;
    const u8 st = inflate_raw_append(src + 2, n - 2, hist + out_len, &m->hist, &used);
    if (st != DEC_OK || m->hist.size != hist + out_len) {
        m->failed = true;
        return st == DEC_NOMEM ? DEC_NOMEM : DEC_BAD;
    }
    if (out_len) memcpy(dst, m->hist.data + hist, out_len);
    if (m->hist.size > LZX_FRAME) {                             // keep the last 32 KiB as history
        memmove(m->hist.data, m->hist.data + m->hist.size - LZX_FRAME, LZX_FRAME);
        m->hist.size = LZX_FRAME;
    }
    return DEC_OK;
}

// ---- whole folder ----

u8 cab_folder_decode(u16 type_compress, const LzxBlockRef* blocks, u32 count, u64 cap, DecBuf* out) {
    *out = {};
    const u32 method = type_compress & 15;
    if (method != LZX_CAB_NONE && method != LZX_CAB_MSZIP && method != LZX_CAB_LZX) return DEC_BAD;
    LzxDec* lzx = nullptr;
    if (method == LZX_CAB_LZX && !(lzx = lzx_create((type_compress >> 8) & 31))) return DEC_BAD;
    LzxMszip mz;
    mszip_init(&mz);
    u8 st = DEC_OK;
    for (u32 i = 0; i < count && st == DEC_OK; ++i) {
        const LzxBlockRef& b = blocks[i];
        if (b.out_size > LZX_FRAME || (method == LZX_CAB_NONE && b.size != b.out_size)) { st = DEC_BAD; break; }
        if (b.out_size > cap - out->size) {
            // Decode the block anyway (bounded) and return the part that fits.
            u8 tmp[LZX_FRAME];
            u8 r = method == LZX_CAB_LZX     ? lzx_decode_frame(lzx, b.data, b.size, tmp, b.out_size)
                   : method == LZX_CAB_MSZIP ? mszip_decode_block(&mz, b.data, b.size, tmp, b.out_size)
                                             : (memcpy(tmp, b.data, b.out_size), (u8)DEC_OK);
            if (r != DEC_OK) { st = r; break; }
            const u64 k = cap - out->size;
            if (k && !dec_reserve(out, cap, cap)) { st = DEC_NOMEM; break; }
            if (k) memcpy(out->data + out->size, tmp, (size_t)k);
            out->size = cap;
            st = DEC_LIMIT;
            break;
        }
        u64 want = out->size + b.out_size;
        if (want > out->cap) {
            u64 grow = out->cap * 2 > want ? out->cap * 2 : want;
            if (grow > cap) grow = cap;
            if (!dec_reserve(out, grow, cap)) { st = DEC_NOMEM; break; }
        }
        u8* dst = out->data + out->size;
        if (method == LZX_CAB_LZX) st = lzx_decode_frame(lzx, b.data, b.size, dst, b.out_size);
        else if (method == LZX_CAB_MSZIP) st = mszip_decode_block(&mz, b.data, b.size, dst, b.out_size);
        else if (b.out_size) memcpy(dst, b.data, b.out_size);
        if (st == DEC_OK) out->size += b.out_size;
    }
    lzx_destroy(lzx);
    mszip_free(&mz);
    return st;
}
