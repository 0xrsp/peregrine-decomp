// UEFI "EFI Compression Algorithm" decompressor (UEFI spec, Compression chapter) and its Tiano variant: an LZ77
// window with three static-Huffman code sets per block (char & length, position, extra set for the code lengths).
// The two differ only in the width of the position-set size field (4 bits EFI, 5 bits Tiano). Follows the structure
// of EDK2's BaseUefiDecompressLib, with every table index and back reference bounds-checked: corrupt input ends the
// decode with DEC_BAD.
#include "core/decompress.h"
#include <stdlib.h>
#include <string.h>

static constexpr u32 BITBUFSIZ = 32;
static constexpr u32 MAXMATCH = 256;
static constexpr u32 THRESHOLD = 3;
static constexpr u32 CODE_BIT = 16;
static constexpr u32 NC = 0xFF + MAXMATCH + 2 - THRESHOLD;      // 510 char & length codes
static constexpr u32 CBIT = 9;
static constexpr u32 MAXPBIT = 5;
static constexpr u32 TBIT = 5;
static constexpr u32 MAXNP = (1u << MAXPBIT) - 1;               // 31
static constexpr u32 NT = CODE_BIT + 3;                          // 19
static constexpr u32 NPT = NT > MAXNP ? NT : MAXNP;
static constexpr u32 NODES = 2 * NC - 1;

namespace {
struct Tiano {
    const u8* src;
    u64 in_pos, in_end;
    u64 bits_consumed;              // exact bits consumed after initial 32-bit lookahead fill
    DecBuf* out;
    u32 out_pos, out_size;
    u32 bit_buf, sub_bit_buf;
    u32 bit_count;
    u32 pad_bytes;                  // zero bytes supplied past the end of the input
    u32 block_size;
    bool bad;
    bool nomem;
    u8 pbit;
    u16 left[NODES], right[NODES];
    u8 c_len[NC];
    u8 pt_len[NPT];
    u16 c_table[4096];
    u16 pt_table[256];
};
}  // namespace

static void fill_buf(Tiano* t, u32 n) {
    t->bits_consumed += n;
    t->bit_buf = n >= 32 ? 0 : t->bit_buf << n;
    while (n > t->bit_count) {
        n -= t->bit_count;
        t->bit_buf |= n >= 32 ? 0 : t->sub_bit_buf << n;
        if (t->in_pos < t->in_end) t->sub_bit_buf = t->src[t->in_pos++];
        else { t->sub_bit_buf = 0; t->pad_bytes++; }                        // past the end: zero bits
        t->bit_count = 8;
    }
    t->bit_count -= n;
    t->bit_buf |= t->sub_bit_buf >> t->bit_count;
}

static u32 get_bits(Tiano* t, u32 n) {
    const u32 v = n ? t->bit_buf >> (BITBUFSIZ - n) : 0;
    fill_buf(t, n);
    return v;
}

// Builds a lookup table of `table_bits` bits plus a binary tree (left / right) for longer codes. False when the
// lengths don't form a complete prefix code or the tree runs out of nodes.
static bool make_table(Tiano* t, u32 nchar, const u8* bit_len, u32 table_bits, u16* table) {
    u32 count[17] = {}, weight[17], start[18];
    for (u32 i = 0; i < nchar; ++i) {
        if (bit_len[i] > 16) return false;
        count[bit_len[i]]++;
    }
    start[0] = start[1] = 0;
    if (count[0] == nchar) return false;            // empty table (valid single-symbol sets use number == 0)
    for (u32 i = 1; i <= 16; ++i) start[i + 1] = start[i] + (count[i] << (16 - i));
    if (start[17] != 0x10000) return false;       // not a complete prefix code
    const u32 ju = 16 - table_bits;
    u32 i = 1;
    for (; i <= table_bits; ++i) {
        start[i] >>= ju;
        weight[i] = 1u << (table_bits - i);
    }
    for (; i <= 16; ++i) weight[i] = 1u << (16 - i);
    const u32 table_len = 1u << table_bits;
    const u32 first_free = start[table_bits + 1] >> ju;
    if (first_free != 0 && first_free < table_len)
        for (u32 k = first_free; k < table_len; ++k) table[k] = 0;
    u32 avail = nchar;
    const u32 mask = 1u << (15 - table_bits);
    for (u32 ch = 0; ch < nchar; ++ch) {
        const u32 len = bit_len[ch];
        if (len == 0) continue;
        const u32 next = start[len] + weight[len];
        if (len <= table_bits) {
            if (start[len] >= next || next > table_len) return false;
            for (u32 k = start[len]; k < next; ++k) table[k] = (u16)ch;
        } else {
            u32 code = start[len];
            if ((code >> ju) >= table_len) return false;
            u16* p = &table[code >> ju];
            for (u32 k = len - table_bits; k; --k) {
                if (*p == 0) {
                    if (avail >= NODES) return false;
                    t->left[avail] = t->right[avail] = 0;
                    *p = (u16)avail++;
                }
                if (*p < nchar || *p >= NODES) return false;       // a leaf where an inner node must be
                p = (code & mask) ? &t->right[*p] : &t->left[*p];
                code <<= 1;
            }
            *p = (u16)ch;
        }
        start[len] = next;
    }
    return true;
}

// Walks the tree below a table entry; `limit` = first inner node id (number of symbols of the set).
static u32 walk(Tiano* t, u32 v, u32 limit, u32 table_bits) {
    u32 mask = 1u << (BITBUFSIZ - 1 - table_bits);
    for (u32 steps = 0; v >= limit; ++steps) {
        if (v >= NODES || steps > 32) { t->bad = true; return 0; }
        v = (t->bit_buf & mask) ? t->right[v] : t->left[v];
        mask >>= 1;
    }
    return v;
}

static u32 decode_p(Tiano* t) {
    u32 v = t->pt_table[t->bit_buf >> (BITBUFSIZ - 8)];
    if (v >= MAXNP) v = walk(t, v, MAXNP, 8);
    if (t->bad) return 0;
    fill_buf(t, t->pt_len[v]);
    if (v > 1) return (1u << (v - 1)) + get_bits(t, v - 1);
    return v;
}

static bool read_pt_len(Tiano* t, u32 nn, u32 nbit, u32 special) {
    const u32 number = get_bits(t, nbit);
    if (number > nn) return false;
    if (number == 0) {
        const u32 c = get_bits(t, nbit);
        for (u32 k = 0; k < 256; ++k) t->pt_table[k] = (u16)c;
        memset(t->pt_len, 0, nn);
        return c < nn;
    }
    u32 i = 0;
    while (i < number) {
        u32 c = t->bit_buf >> (BITBUFSIZ - 3);
        if (c == 7) {
            u32 mask = 1u << (BITBUFSIZ - 1 - 3);
            while (mask & t->bit_buf) {
                mask >>= 1;
                ++c;
            }
            if (c > 16) return false;
        }
        fill_buf(t, c < 7 ? 3 : c - 3);
        t->pt_len[i++] = (u8)c;
        if (i == special) {
            u32 zeros = get_bits(t, 2);
            while (zeros-- && i < nn) t->pt_len[i++] = 0;
        }
    }
    while (i < nn) t->pt_len[i++] = 0;
    return make_table(t, nn, t->pt_len, 8, t->pt_table);
}

static bool read_c_len(Tiano* t) {
    const u32 number = get_bits(t, CBIT);
    if (number > NC) return false;
    if (number == 0) {
        const u32 c = get_bits(t, CBIT);
        memset(t->c_len, 0, NC);
        for (u32 k = 0; k < 4096; ++k) t->c_table[k] = (u16)c;
        return c < NC;
    }
    u32 i = 0;
    while (i < number) {
        u32 c = t->pt_table[t->bit_buf >> (BITBUFSIZ - 8)];
        if (c >= NT) c = walk(t, c, NT, 8);
        if (t->bad) return false;
        fill_buf(t, t->pt_len[c]);
        if (c <= 2) {
            u32 zeros = c == 0 ? 1 : c == 1 ? get_bits(t, 4) + 3 : get_bits(t, CBIT) + 20;
            while (zeros-- && i < NC) t->c_len[i++] = 0;
        } else {
            t->c_len[i++] = (u8)(c - 2);
        }
    }
    while (i < NC) t->c_len[i++] = 0;
    return make_table(t, NC, t->c_len, 12, t->c_table);
}

static u32 decode_c(Tiano* t) {
    if (t->block_size == 0) {
        t->block_size = get_bits(t, 16);
        if (t->block_size == 0 || !read_pt_len(t, NT, TBIT, 3) || !read_c_len(t) ||
            !read_pt_len(t, MAXNP, t->pbit, ~0u)) {
            t->bad = true;
            return 0;
        }
    }
    t->block_size--;
    u32 v = t->c_table[t->bit_buf >> (BITBUFSIZ - 12)];
    if (v >= NC) v = walk(t, v, NC, 12);
    if (t->bad) return 0;
    fill_buf(t, t->c_len[v]);
    return v;
}

static bool tiano_grow(Tiano* t, u32 need) {
    if (need <= t->out->cap) return true;
    u64 want = t->out->cap ? t->out->cap * 2 : 64 * KiB;
    if (want < need) want = need;
    if (want > t->out_size) want = t->out_size;
    if (!dec_reserve(t->out, want, t->out_size)) {
        t->nomem = true;
        t->bad = true;
        return false;
    }
    return true;
}

static void decode(Tiano* t) {
    const u64 in_bits = t->in_end * 8;
    while (t->out_pos < t->out_size) {
        if (t->bits_consumed > in_bits) {
            t->bad = true;
            return;
        }
        const u32 c = decode_c(t);
        if (t->bad || t->bits_consumed > in_bits) { t->bad = true; return; }
        if (c < 256) {
            if (!tiano_grow(t, t->out_pos + 1)) return;
            t->out->data[t->out_pos++] = (u8)c;
            continue;
        }
        const u32 len = c - (256 - THRESHOLD);
        const u32 dist = decode_p(t) + 1;
        if (t->bad || t->bits_consumed > in_bits) { t->bad = true; return; }
        if (dist > t->out_pos) { t->bad = true; return; }
        const u32 take = len < t->out_size - t->out_pos ? len : t->out_size - t->out_pos;
        if (!tiano_grow(t, t->out_pos + take)) return;
        u32 from = t->out_pos - dist;
        u8* dst = t->out->data;
        for (u32 k = 0; k < take; ++k) dst[t->out_pos++] = dst[from++];
    }
}

bool efi_decompress_info(const u8* src, u64 n, u32* orig_size) {
    if (n < 8) return false;
    u32 comp = 0;
    memcpy(&comp, src, 4);
    memcpy(orig_size, src + 4, 4);
    return (u64)comp + 8 <= n;
}

u8 efi_decompress(const u8* src, u64 n, bool tiano, u64 cap, DecBuf* out) {
    *out = {};
    u32 orig = 0;
    if (!efi_decompress_info(src, n, &orig)) return DEC_BAD;
    u32 comp = 0;
    memcpy(&comp, src, 4);
    const u64 want = orig < cap ? orig : cap;
    if (want == 0) return orig == 0 ? DEC_OK : DEC_LIMIT;
    Tiano* t = (Tiano*)calloc(1, sizeof(Tiano));
    if (!t) return DEC_NOMEM;
    t->src = src + 8;
    t->in_pos = 0;
    t->in_end = comp;
    t->out = out;
    t->out_size = (u32)want;
    t->pbit = tiano ? 5 : 4;
    fill_buf(t, BITBUFSIZ);
    t->bits_consumed = 0;
    decode(t);
    out->size = t->out_pos;
    const bool bad = t->bad;
    const bool nomem = t->nomem;
    free(t);
    if (nomem) return DEC_NOMEM;
    if (bad) return DEC_BAD;
    return want < orig ? DEC_LIMIT : DEC_OK;
}
