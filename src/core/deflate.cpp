// Self-contained RFC 1951 raw Deflate encoder: 3-byte hash chains + lazy matching + length-limited canonical
// Huffman blocks, decoded by core/inflate.cpp.
#include "core/deflate.h"
#include <stdlib.h>
#include <string.h>

namespace {

constexpr u32 HASH_BITS = 15;
constexpr u32 HASH_SIZE = 1u << HASH_BITS;
constexpr u32 WIN_SIZE = 32768;
constexpr u32 WIN_MASK = WIN_SIZE - 1;
constexpr u32 MIN_MATCH = 3;
constexpr u32 MAX_MATCH = 258;
constexpr u32 MAX_BLOCK_TOKS = 65536;

// RFC 1951 length and distance code tables (matching core/inflate.cpp).
constexpr u16 LBASE[29] = {
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
    35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258
};
constexpr u8 LEXT[29] = {
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
    3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0
};
constexpr u16 DBASE[30] = {
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
    257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577
};
constexpr u8 DEXT[30] = {
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
    7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13
};
constexpr u8 CL_ORDER[19] = { 16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15 };

struct Tok {
    u16 lit_len;    // dist == 0: literal (0..255); dist > 0: match length (3..258)
    u16 dist;       // 0 = literal, 1..32768 = match distance
};

struct BitOut {
    Vec<u8>* dst;
    u64 buf;
    u32 cnt;
    bool ok;
};

FORCE_INLINE void bit_put(BitOut* b, u32 val, u32 nbits) {
    if (!b->ok) return;
    b->buf |= (u64)val << b->cnt;
    b->cnt += nbits;
    if (b->cnt >= 32) {
        if (b->dst->cap - b->dst->count < 4) {
            if (b->dst->count > 0xFFFFFFFFu - 4096u || !vec_reserve(b->dst, b->dst->count + 4096u)) {
                b->ok = false;
                return;
            }
        }
        const u32 w = (u32)b->buf;
        memcpy(b->dst->data + b->dst->count, &w, 4);
        b->dst->count += 4;
        b->buf >>= 32;
        b->cnt -= 32;
    }
}

static void bit_flush_byte(BitOut* b) {
    if (!b->ok) return;
    while (b->cnt >= 8) {
        if (!vec_push(b->dst, (u8)(b->buf & 0xFFu))) { b->ok = false; return; }
        b->buf >>= 8;
        b->cnt -= 8;
    }
    if (b->cnt > 0) {
        if (!vec_push(b->dst, (u8)(b->buf & 0xFFu))) { b->ok = false; return; }
        b->buf = 0;
        b->cnt = 0;
    }
}

static void bit_align_byte(BitOut* b) {
    if (!b->ok) return;
    const u32 rem = b->cnt & 7u;
    if (rem) bit_put(b, 0, 8u - rem);
    if (!b->ok) return;
    while (b->cnt >= 8) {
        if (!vec_push(b->dst, (u8)(b->buf & 0xFFu))) { b->ok = false; return; }
        b->buf >>= 8;
        b->cnt -= 8;
    }
}

struct LenCodeLut {
    u8 code[259];
    constexpr LenCodeLut() : code() {
        for (u32 c = 0; c < 28; ++c) {
            for (u32 l = LBASE[c]; l < LBASE[c + 1]; ++l) code[l] = (u8)c;
        }
        code[258] = 28;
    }
};
constexpr LenCodeLut LEN_CODE_LUT;
static_assert(LEN_CODE_LUT.code[3] == 0 && LEN_CODE_LUT.code[10] == 7 && LEN_CODE_LUT.code[11] == 8 &&
              LEN_CODE_LUT.code[257] == 27 && LEN_CODE_LUT.code[258] == 28,
              "LEN_CODE_LUT matches RFC 1951 length codes");

FORCE_INLINE u32 len_code(u32 len) {
    return LEN_CODE_LUT.code[len];
}

FORCE_INLINE u32 dist_code(u32 dist) {
    if (dist <= 4) return dist - 1;
    const u32 v = dist - 1;
    const u32 msb = 31u - (u32)__builtin_clz(v);
    return (msb << 1) + ((v >> (msb - 1)) & 1u);
}

FORCE_INLINE u32 hash3(const u8* p) {
    const u32 v = (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16);
    return (v * 0x9E3779B1u) >> (32 - HASH_BITS);
}

FORCE_INLINE u32 match_len(const u8* a, const u8* b, u32 max_len) {
    u32 n = 0;
    while (n + 8 <= max_len) {
        u64 x, y;
        memcpy(&x, a + n, 8);
        memcpy(&y, b + n, 8);
        const u64 d = x ^ y;
        if (d) return n + ((u32)__builtin_ctzll(d) >> 3);
        n += 8;
    }
    while (n < max_len && a[n] == b[n]) ++n;
    return n;
}

FORCE_INLINE u16 bit_reverse(u32 code, u32 len) {
    u32 r = 0;
    for (u32 i = 0; i < len; ++i) r = (r << 1) | ((code >> i) & 1u);
    return (u16)r;
}

// Builds length-limited canonical Huffman code lengths (`lens[0..n-1]`) and LSB-first codes (`codes[0..n-1]`).
// If `require_complete` is true and only 1 symbol has freq > 0, assigns length 1 to a second symbol so the tree is
// complete (required by inflate.cpp for the code-length alphabet).
static void build_huff(const u32* freq, u32 n, u32 max_bits, bool require_complete, u8* lens, u16* codes) {
    memset(lens, 0, n);
    memset(codes, 0, n * sizeof(u16));

    u32 syms[286];
    u32 m = 0;
    for (u32 i = 0; i < n; ++i)
        if (freq[i] > 0) syms[m++] = i;

    if (m == 0) return;
    if (m == 1) {
        lens[syms[0]] = 1;
        codes[syms[0]] = 0;
        if (require_complete && n > 1) {
            const u32 other = syms[0] == 0 ? 1u : 0u;
            lens[other] = 1;
            codes[other] = 1;
        }
        return;
    }

    // Min-heap over Huffman nodes (max 2 * 286 = 572 nodes).
    struct Node {
        u64 weight;     // (freq << 16) | depth_tiebreaker
        i16 left, right;
        i16 parent;
    };
    Node nodes[576];
    u16 heap[288];
    u32 hsz = 0;

    auto heap_less = [&](u16 a, u16 b) { return nodes[a].weight < nodes[b].weight; };
    auto heap_push = [&](u16 idx) {
        u32 i = hsz++;
        while (i > 0) {
            const u32 p = (i - 1) >> 1;
            if (!heap_less(idx, heap[p])) break;
            heap[i] = heap[p];
            i = p;
        }
        heap[i] = idx;
    };
    auto heap_pop = [&]() -> u16 {
        const u16 top = heap[0];
        const u16 last = heap[--hsz];
        u32 i = 0;
        for (;;) {
            u32 l = (i << 1) + 1;
            if (l >= hsz) break;
            if (l + 1 < hsz && heap_less(heap[l + 1], heap[l])) ++l;
            if (!heap_less(heap[l], last)) break;
            heap[i] = heap[l];
            i = l;
        }
        if (hsz) heap[i] = last;
        return top;
    };

    for (u32 i = 0; i < m; ++i) {
        nodes[i] = Node{ ((u64)freq[syms[i]] << 16), -1, -1, -1 };
        heap_push((u16)i);
    }
    u32 next_node = m;
    while (hsz > 1) {
        const u16 a = heap_pop();
        const u16 b = heap_pop();
        const u32 da = (u32)(nodes[a].weight & 0xFFFFu);
        const u32 db = (u32)(nodes[b].weight & 0xFFFFu);
        const u64 wf = (nodes[a].weight >> 16) + (nodes[b].weight >> 16);
        const u32 nd = (da > db ? da : db) + 1;
        const u16 ni = (u16)next_node++;
        nodes[ni] = Node{ (wf << 16) | nd, (i16)a, (i16)b, -1 };
        nodes[a].parent = (i16)ni;
        nodes[b].parent = (i16)ni;
        heap_push(ni);
    }

    // Compute depths from root down.
    u8 depth[576];
    depth[next_node - 1] = 0;
    for (i32 i = (i32)next_node - 2; i >= 0; --i) depth[i] = (u8)(depth[nodes[i].parent] + 1);

    // Clamp to max_bits and fix Kraft sum == 2^max_bits.
    bool overflow = false;
    u32 sym_len[286];
    for (u32 i = 0; i < m; ++i) {
        u32 d = depth[i];
        if (d > max_bits) { d = max_bits; overflow = true; }
        sym_len[i] = d;
    }

    if (overflow) {
        // Order active indices by frequency descending (insertion sort; m <= 286).
        u16 order[286];
        for (u32 i = 0; i < m; ++i) order[i] = (u16)i;
        for (u32 i = 1; i < m; ++i) {
            const u16 x = order[i];
            const u32 fx = freq[syms[x]];
            u32 j = i;
            while (j > 0 && freq[syms[order[j - 1]]] < fx) { order[j] = order[j - 1]; --j; }
            order[j] = x;
        }
        const u32 target = 1u << max_bits;
        u32 kraft = 0;
        for (u32 i = 0; i < m; ++i) kraft += 1u << (max_bits - sym_len[i]);
        // Reduce Kraft sum by lengthening lowest-frequency symbols with len < max_bits.
        while (kraft > target) {
            for (i32 k = (i32)m - 1; k >= 0 && kraft > target; --k) {
                const u32 idx = order[k];
                if (sym_len[idx] < max_bits) {
                    kraft -= 1u << (max_bits - sym_len[idx] - 1);
                    ++sym_len[idx];
                }
            }
        }
        // Fill any slack by shortening highest-frequency symbols that fit.
        while (kraft < target) {
            bool moved = false;
            for (u32 k = 0; k < m && kraft < target; ++k) {
                const u32 idx = order[k];
                if (sym_len[idx] > 1) {
                    const u32 add = 1u << (max_bits - sym_len[idx]);
                    if (kraft + add <= target) {
                        kraft += add;
                        --sym_len[idx];
                        moved = true;
                    }
                }
            }
            if (!moved) break;
        }
    }

    u32 bl_count[16] = {};
    for (u32 i = 0; i < m; ++i) {
        const u8 l = (u8)sym_len[i];
        lens[syms[i]] = l;
        ++bl_count[l];
    }

    u32 next_code[16] = {};
    u32 code = 0;
    for (u32 b = 1; b <= max_bits; ++b) {
        code = (code + bl_count[b - 1]) << 1;
        next_code[b] = code;
    }
    for (u32 i = 0; i < n; ++i) {
        const u8 l = lens[i];
        if (l) codes[i] = bit_reverse(next_code[l]++, l);
    }
}

struct RleSym {
    u8 sym;
    u8 extra;
    u8 ebits;
};

}  // namespace

struct DeflateState {
    u32 head[HASH_SIZE];
    u32 prev[WIN_SIZE];
    u32 epoch;
    Tok toks[MAX_BLOCK_TOKS];
};

DeflateState* deflate_state_new() {
    DeflateState* st = (DeflateState*)calloc(1, sizeof(DeflateState));
    if (st) st->epoch = 1;
    return st;
}

void deflate_state_free(DeflateState* st) { free(st); }

static void emit_stored(BitOut* bo, const u8* raw, u32 raw_len, bool is_final) {
    u32 off = 0;
    do {
        const u32 take = raw_len - off > 65535u ? 65535u : (raw_len - off);
        const bool last = is_final && (off + take == raw_len);
        bit_put(bo, last ? 1u : 0u, 1);
        bit_put(bo, 0u, 2);     // BTYPE = 00 (stored)
        bit_align_byte(bo);
        if (!bo->ok) return;
        if (bo->dst->count > 0xFFFFFFFFu - 4u - take || !vec_reserve(bo->dst, bo->dst->count + 4u + take)) {
            bo->ok = false;
            return;
        }
        const u16 len16 = (u16)take;
        const u16 nlen16 = (u16)~len16;
        u8* p = bo->dst->data + bo->dst->count;
        memcpy(p, &len16, 2);
        memcpy(p + 2, &nlen16, 2);
        if (take) memcpy(p + 4, raw + off, take);
        bo->dst->count += 4 + take;
        off += take;
    } while (off < raw_len);
}

static void emit_dynamic_block(BitOut* bo, const Tok* toks, u32 ntoks, const u8* raw, u32 raw_len, bool is_final) {
    u32 lfreq[286] = {};
    u32 dfreq[30] = {};
    lfreq[256] = 1;     // EOB
    for (u32 i = 0; i < ntoks; ++i) {
        if (toks[i].dist == 0) {
            ++lfreq[toks[i].lit_len];
        } else {
            ++lfreq[257u + len_code(toks[i].lit_len)];
            ++dfreq[dist_code(toks[i].dist)];
        }
    }

    u8 llens[286], dlens[30];
    u16 lcodes[286], dcodes[30];
    build_huff(lfreq, 286, 15, false, llens, lcodes);
    build_huff(dfreq, 30, 15, false, dlens, dcodes);

    u32 nlit = 286;
    while (nlit > 257 && llens[nlit - 1] == 0) --nlit;
    u32 ndist = 30;
    while (ndist > 1 && dlens[ndist - 1] == 0) --ndist;
    if (ndist == 1 && dlens[0] == 0) dlens[0] = 1;      // valid single-code distance tree

    u8 combined[316];
    memcpy(combined, llens, nlit);
    memcpy(combined + nlit, dlens, ndist);
    const u32 ncomb = nlit + ndist;

    // RLE-encode combined lengths.
    RleSym rle[320];
    u32 cl_freq[19] = {};
    u32 nrle = 0;
    for (u32 i = 0; i < ncomb;) {
        const u8 v = combined[i];
        u32 run = 1;
        while (i + run < ncomb && combined[i + run] == v) ++run;
        i += run;
        if (v == 0) {
            while (run >= 11) {
                const u32 take = run > 138 ? 138 : run;
                rle[nrle++] = RleSym{ 18, (u8)(take - 11), 7 };
                ++cl_freq[18];
                run -= take;
            }
            if (run >= 3) {
                rle[nrle++] = RleSym{ 17, (u8)(run - 3), 3 };
                ++cl_freq[17];
                run = 0;
            }
            while (run--) {
                rle[nrle++] = RleSym{ 0, 0, 0 };
                ++cl_freq[0];
            }
        } else {
            rle[nrle++] = RleSym{ v, 0, 0 };
            ++cl_freq[v];
            --run;
            while (run >= 3) {
                const u32 take = run > 6 ? 6 : run;
                rle[nrle++] = RleSym{ 16, (u8)(take - 3), 2 };
                ++cl_freq[16];
                run -= take;
            }
            while (run--) {
                rle[nrle++] = RleSym{ v, 0, 0 };
                ++cl_freq[v];
            }
        }
    }

    u8 cl_lens[19];
    u16 cl_codes[19];
    build_huff(cl_freq, 19, 7, true, cl_lens, cl_codes);

    u32 ncode = 19;
    while (ncode > 4 && cl_lens[CL_ORDER[ncode - 1]] == 0) --ncode;

    // Compute exact dynamic block bit cost vs stored block bit cost.
    u64 dyn_bits = 3 + 5 + 5 + 4 + (u64)ncode * 3;
    for (u32 i = 0; i < nrle; ++i) dyn_bits += cl_lens[rle[i].sym] + rle[i].ebits;
    for (u32 s = 0; s < 257; ++s) dyn_bits += (u64)lfreq[s] * llens[s];
    for (u32 s = 0; s < 29; ++s) dyn_bits += (u64)lfreq[257 + s] * (llens[257 + s] + LEXT[s]);
    for (u32 s = 0; s < 30; ++s) dyn_bits += (u64)dfreq[s] * (dlens[s] + DEXT[s]);

    const u64 stored_bits = ((u64)raw_len + 5u * ((raw_len + 65534u) / 65535u + (raw_len == 0 ? 1u : 0u))) * 8u;
    if (dyn_bits >= stored_bits) {
        emit_stored(bo, raw, raw_len, is_final);
        return;
    }

    // Emit dynamic Huffman block header.
    bit_put(bo, is_final ? 1u : 0u, 1);
    bit_put(bo, 2u, 2);     // BTYPE = 10 (dynamic)
    bit_put(bo, nlit - 257u, 5);
    bit_put(bo, ndist - 1u, 5);
    bit_put(bo, ncode - 4u, 4);
    for (u32 i = 0; i < ncode; ++i) bit_put(bo, cl_lens[CL_ORDER[i]], 3);
    for (u32 i = 0; i < nrle; ++i) {
        bit_put(bo, cl_codes[rle[i].sym], cl_lens[rle[i].sym]);
        if (rle[i].ebits) bit_put(bo, rle[i].extra, rle[i].ebits);
    }

    // Emit tokens.
    for (u32 i = 0; i < ntoks; ++i) {
        const Tok tk = toks[i];
        if (tk.dist == 0) {
            const u32 lit = tk.lit_len;
            bit_put(bo, lcodes[lit], llens[lit]);
        } else {
            const u32 lc = len_code(tk.lit_len);
            bit_put(bo, lcodes[257u + lc], llens[257u + lc]);
            if (LEXT[lc]) bit_put(bo, tk.lit_len - LBASE[lc], LEXT[lc]);
            const u32 dc = dist_code(tk.dist);
            bit_put(bo, dcodes[dc], dlens[dc]);
            if (DEXT[dc]) bit_put(bo, tk.dist - DBASE[dc], DEXT[dc]);
        }
    }
    bit_put(bo, lcodes[256], llens[256]);   // EOB
}

bool deflate_raw(const u8* src, u32 src_len, Vec<u8>* dst, u32 level, DeflateState* ext_st) {
    dst->count = 0;
    if (src_len > 0xFFFFFF00u) return false;
    if (!vec_reserve(dst, src_len < 64 ? 64 : (src_len / 2 + 64))) return false;
    BitOut bo = { dst, 0, 0, true };
    if (src_len == 0) {
        emit_stored(&bo, src, 0, true);
        bit_flush_byte(&bo);
        return bo.ok;
    }

    DeflateState* st = ext_st ? ext_st : deflate_state_new();
    if (!st) return false;

    if (src_len >= 0xFFFFFF00u) return false;
    // Bump monotonic epoch so stale hash entries are ignored without memset.
    if (st->epoch > 0xFFFFFF00u - src_len) {
        memset(st->head, 0, sizeof(st->head));
        st->epoch = 1;
    }
    const u32 base = st->epoch;
    st->epoch += src_len + 1;

    // Level parameters: chain length, lazy match threshold, good match skip, max intermediate insert length.
    const u32 max_chain = level <= 1 ? 4u : level == 2 ? 8u : level == 3 ? 16u : level == 4 ? 28u : level == 5 ? 48u : 96u;
    const u32 nice_len = level <= 1 ? 16u : level <= 3 ? 32u : level == 4 ? 48u : 128u;
    const u32 lazy_max = level <= 2 ? 0u : level == 3 ? 16u : level == 4 ? 24u : 48u;
    const u32 max_ins = level <= 2 ? 32u : level == 3 ? 48u : level == 4 ? 64u : MAX_MATCH;

    u32* head = st->head;
    u32* prev = st->prev;
    Tok* toks = st->toks;
    u32 ntoks = 0;
    u32 block_start = 0;

    auto find_match = [&](u32 pos, u32 prev_best, u32* best_dist) -> u32 {
        const u32 max_len = src_len - pos < MAX_MATCH ? src_len - pos : MAX_MATCH;
        u32 best_len = prev_best < MIN_MATCH - 1 ? MIN_MATCH - 1 : prev_best;
        if (best_len >= max_len) {
            *best_dist = 0;
            return 0;
        }
        const u32 h = hash3(src + pos);
        u32 cur = head[h];
        const u32 min_ep = pos > WIN_SIZE ? base + pos - WIN_SIZE : base;
        u32 bd = 0;
        const u8* cur_p = src + pos;
        u32 chain = max_chain;
        if (max_len >= 4) {
            u32 cur4;
            memcpy(&cur4, cur_p, 4);
            u32 mask = best_len >= 3 ? 0xFFFFFFFFu : 0x00FFFFFFu;
            u8 end_b = cur_p[best_len];
            while (cur >= min_ep && chain--) {
                const u32 mpos = cur - base;
                const u8* mp = src + mpos;
                if (mp[best_len] == end_b) {
                    u32 mp4;
                    memcpy(&mp4, mp, 4);
                    if (((mp4 ^ cur4) & mask) == 0) {
                        const u32 start = mask == 0xFFFFFFFFu ? 4u : 3u;
                        const u32 len = start + match_len(mp + start, cur_p + start, max_len - start);
                        if (len > best_len) {
                            best_len = len;
                            bd = pos - mpos;
                            if (len >= nice_len || len == max_len) break;
                            mask = 0xFFFFFFFFu;
                            end_b = cur_p[best_len];
                        }
                    }
                }
                cur = prev[mpos & WIN_MASK];
            }
        } else {
            while (cur >= min_ep && chain--) {
                const u32 mpos = cur - base;
                const u8* mp = src + mpos;
                if (mp[0] == cur_p[0] && mp[1] == cur_p[1] && mp[2] == cur_p[2]) {
                    best_len = 3;
                    bd = pos - mpos;
                    break;
                }
                cur = prev[mpos & WIN_MASK];
            }
        }
        *best_dist = bd;
        return bd ? best_len : 0;
    };

    auto insert_hash = [&](u32 pos) {
        if (pos + MIN_MATCH <= src_len) {
            const u32 h = hash3(src + pos);
            prev[pos & WIN_MASK] = head[h];
            head[h] = base + pos;
        }
    };

    u32 pos = 0;
    while (pos < src_len) {
        u32 dist = 0;
        u32 len = find_match(pos, 0, &dist);
        insert_hash(pos);

        // Lazy matching: if pos+1 has a strictly better match, emit literal at pos and take pos+1's match.
        if (len >= MIN_MATCH && len <= lazy_max && pos + 1 + MIN_MATCH <= src_len) {
            u32 dist2 = 0;
            const u32 len2 = find_match(pos + 1, len, &dist2);
            if (len2 > len + (dist2 > 4096 ? 1u : 0u)) {
                toks[ntoks++] = Tok{ src[pos], 0 };
                ++pos;
                if (ntoks == MAX_BLOCK_TOKS) {
                    emit_dynamic_block(&bo, toks, ntoks, src + block_start, pos - block_start, false);
                    ntoks = 0;
                    block_start = pos;
                }
                insert_hash(pos);
                len = len2;
                dist = dist2;
            }
        }

        if (len >= MIN_MATCH) {
            toks[ntoks++] = Tok{ (u16)len, (u16)dist };
            // Insert intermediate positions for better future matches (capped for long matches on levels <= 4).
            if (len <= max_ins) {
                for (u32 k = 1; k < len; ++k) insert_hash(pos + k);
            }
            pos += len;
        } else {
            toks[ntoks++] = Tok{ src[pos], 0 };
            ++pos;
        }

        if (ntoks == MAX_BLOCK_TOKS && pos < src_len) {
            emit_dynamic_block(&bo, toks, ntoks, src + block_start, pos - block_start, false);
            ntoks = 0;
            block_start = pos;
        }
    }

    emit_dynamic_block(&bo, toks, ntoks, src + block_start, src_len - block_start, true);
    bit_flush_byte(&bo);

    if (!ext_st) deflate_state_free(st);
    return bo.ok;
}
