#include "app/decomp_text.h"
#include "app/find_text.h"
#include "core/zstd_block.h"
#include <atomic>
#include <stdlib.h>
#include <string.h>

namespace {

std::atomic<u64> s_next_store_id{ 1 };

constexpr u8 DCF_NL_DELIM  = 1u << 0;   // Stream A is '\n'-delimited lines (no explicit line lengths in Stream B)
constexpr u8 DCF_TEXT_COMP = 1u << 1;   // Stream A is Zstd compressed
constexpr u8 DCF_META_COMP = 1u << 2;   // Stream B is Zstd compressed
constexpr int DC_ZSTD_TEXT_LEVEL = 6;   // Stream A (line text): lazy2 over full 128 KiB window (~7x ratio, ~1.9 GB/s decode)
constexpr int DC_ZSTD_META_LEVEL = 3;   // Stream B (small varint metadata): fast encode + high ratio

struct DcTextHdr {
    u32 func;
    u32 line_count;
    u32 ref_count;
    u32 text_len;
};

struct DcChunkWireHdr {
    u32 n_entries;
    u32 text_raw_size;
    u32 text_comp_size;
    u32 meta_raw_size;
    u32 meta_comp_size;
    u8 flags;
    u8 pad[3];
};
static_assert(sizeof(DcChunkWireHdr) == 24, "DcChunkWireHdr must stay 24 bytes");

inline bool tok_names_address(const DcTok& t) {
    return (t.kind == DTK_FUNC || t.kind == DTK_GLOBAL || t.kind == DTK_LABEL) && t.ref != NONE;
}

inline u32 hash_str(u32 h, const char* s) {
    for (; *s; ++s) h = (h ^ (u8)*s) * 16777619u;
    return (h ^ 0xFFu) * 16777619u;
}

inline u64 entry_raw_size(u32 line_count, u32 ref_count, u32 text_len) {
    const u64 n = sizeof(DcTextHdr) + (u64)(line_count + 1) * sizeof(DcPoolLine) + (u64)ref_count * sizeof(Rva) + (u64)text_len;
    return (n + 3ull) & ~3ull;
}

FORCE_INLINE u32 zigzag_enc(i32 v) { return ((u32)v << 1) ^ (u32)(v >> 31); }
FORCE_INLINE i32 zigzag_dec(u32 u) { return (i32)((u >> 1) ^ (0u - (u & 1u))); }

FORCE_INLINE bool put_varint(Vec<u8>* dst, u32 v) {
    if (dst->count + 5 > dst->cap && !vec_reserve(dst, dst->count + 256)) return false;
    u8* p = dst->data + dst->count;
    while (v >= 0x80u) {
        *p++ = (u8)((v & 0x7Fu) | 0x80u);
        v >>= 7;
    }
    *p++ = (u8)v;
    dst->count = (u32)(p - dst->data);
    return true;
}

FORCE_INLINE bool get_varint(const u8*& p, const u8* end, u32* out) {
    u32 v = 0, shift = 0;
    for (;;) {
        if (p >= end || shift >= 35) return false;
        const u8 b = *p++;
        v |= (u32)(b & 0x7Fu) << shift;
        if (!(b & 0x80u)) { *out = v; return true; }
        shift += 7;
    }
}

void sort_unique_rvas(Vec<Rva>* v) {
    const u32 n = v->count;
    if (n <= 1) return;
    Rva* a = v->data;
    // Insertion sort for small arrays (99%+ of functions have < 32 refs); iterative quicksort/shellsort for large.
    if (n <= 32) {
        for (u32 i = 1; i < n; ++i) {
            const Rva x = a[i];
            u32 j = i;
            while (j > 0 && a[j - 1] > x) { a[j] = a[j - 1]; --j; }
            a[j] = x;
        }
    } else {
        // Shell sort with Ciura gaps: fast, zero recursion, zero heap.
        static constexpr u32 GAPS[] = { 1750, 701, 301, 132, 57, 23, 10, 4, 1 };
        for (u32 g : GAPS) {
            if (g >= n) continue;
            for (u32 i = g; i < n; ++i) {
                const Rva x = a[i];
                u32 j = i;
                while (j >= g && a[j - g] > x) { a[j] = a[j - g]; j -= g; }
                a[j] = x;
            }
        }
    }
    u32 w = 1;
    for (u32 i = 1; i < n; ++i)
        if (a[i] != a[w - 1]) a[w++] = a[i];
    v->count = w;
}

void cache_invalidate_chunk(DcTextCache* cache, u64 store_id, u32 chunk_id, u32 gen) {
    if (!cache || !store_id) return;
    for (DcTextCacheSlot& s : cache->slots)
        if (s.store_id == store_id && s.chunk_id == chunk_id && s.chunk_gen == gen) s.store_id = 0;
    if (cache->skip_store_id == store_id && cache->skip_chunk_id == chunk_id && cache->skip_chunk_gen == gen) {
        cache->skip_store_id = 0;
        cache->skip_has_text = false;
    }
}

void reset_open_buf(DcTextStore* ts) {
    if (ts->open_buf.count) {
        ts->stored_bytes -= ts->open_buf.count;
        ts->raw_bytes -= ts->open_buf.count;
        ts->open_buf.count = 0;
    }
    ts->open_funcs.count = 0;
    ts->open_live = 0;
    ts->open_stamp = 0;
}

// Compacts live entries from `ts->open_buf` into an indexed uncompressed chunk buffer:
//   [u32 n_entries] [u32 offs[n_entries]] [entry 0] [entry 1] ...
// Updates each live function's slot to (chunk_id, entry_idx). Returns heap buffer (null on OOM or 0 live).
u8* compact_open_live(DcTextStore* ts, u32 chunk_id, u32* live_out, u32* buf_size_out) {
    *live_out = 0;
    *buf_size_out = 0;
    // Pass 1: count live entries and total entry bytes.
    u32 live = 0;
    u64 data_bytes = 0;
    for (u32 i = 0; i < ts->open_funcs.count; ++i) {
        const u32 f = ts->open_funcs.data[i];
        if (f >= ts->count || ts->slots[f].chunk_id != DC_TEXT_CHUNK_OPEN) continue;
        const u32 off = ts->slots[f].slot_ref;
        if (off + sizeof(DcTextHdr) > ts->open_buf.count) continue;
        const DcTextHdr* h = (const DcTextHdr*)(ts->open_buf.data + off);
        const u64 esz = entry_raw_size(h->line_count, h->ref_count, h->text_len);
        if (off + esz > ts->open_buf.count) continue;
        ++live;
        data_bytes += esz;
    }
    if (!live) return nullptr;
    const u64 hdr_bytes = (u64)(1u + live) * sizeof(u32);
    const u64 total = hdr_bytes + data_bytes;
    if (total >= 0x7FFFFFFFull) return nullptr;
    u8* buf = (u8*)malloc((size_t)total);
    if (!buf) return nullptr;

    u32* idx_hdr = (u32*)buf;
    idx_hdr[0] = live;
    u32 cur = (u32)hdr_bytes;
    u32 ei = 0;
    for (u32 i = 0; i < ts->open_funcs.count; ++i) {
        const u32 f = ts->open_funcs.data[i];
        if (f >= ts->count || ts->slots[f].chunk_id != DC_TEXT_CHUNK_OPEN) continue;
        const u32 off = ts->slots[f].slot_ref;
        if (off + sizeof(DcTextHdr) > ts->open_buf.count) continue;
        const DcTextHdr* h = (const DcTextHdr*)(ts->open_buf.data + off);
        const u64 esz = entry_raw_size(h->line_count, h->ref_count, h->text_len);
        if (off + esz > ts->open_buf.count) continue;
        idx_hdr[1u + ei] = cur;
        memcpy(buf + cur, ts->open_buf.data + off, (size_t)esz);
        cur += (u32)esz;
        ts->slots[f].chunk_id = chunk_id;
        ts->slots[f].slot_ref = ei;
        ++ei;
    }
    *live_out = live;
    *buf_size_out = cur;
    return buf;
}

ZstdBlockD* cache_zstd_d(DcTextCache* cache) {
    if (!cache->zd) cache->zd = zstd_block_d_new();
    return cache->zd;
}

// Decompresses Stream A (text) of a compressed columnar chunk into `dst`.
bool decompress_chunk_text(const DcTextChunk& ch, Vec<u8>* dst, ZstdBlockD* zd) {
    if (!ch.data || ch.stored_size < sizeof(DcChunkWireHdr)) return false;
    DcChunkWireHdr wh;
    memcpy(&wh, ch.data, sizeof(wh));
    const u64 need = sizeof(DcChunkWireHdr) + (u64)wh.text_comp_size + (u64)wh.meta_comp_size;
    if (need > ch.stored_size) return false;
    const u8* text_src = ch.data + sizeof(DcChunkWireHdr);
    dst->count = 0;
    if (!vec_reserve(dst, wh.text_raw_size ? wh.text_raw_size : 1u)) return false;
    if (wh.flags & DCF_TEXT_COMP) {
        u32 out_n = 0;
        if (!zstd_block_decompress_fixed(text_src, wh.text_comp_size, dst->data, wh.text_raw_size, &out_n, zd) ||
            out_n != wh.text_raw_size)
            return false;
    } else if (wh.text_raw_size) {
        if (wh.text_comp_size != wh.text_raw_size) return false;
        memcpy(dst->data, text_src, wh.text_raw_size);
    }
    dst->count = wh.text_raw_size;
    return true;
}

// Decompresses a sealed columnar chunk into `slot->raw` + `slot->entry_off`.
// If `text_already_decompressed` is true, reuses `cache->text_tmp` instead of decompressing Stream A again.
bool decompress_chunk_into_slot(const DcTextChunk& ch, DcTextCache* cache, DcTextCacheSlot* slot,
                                bool text_already_decompressed) {
    if (!ch.data || ch.stored_size < sizeof(DcChunkWireHdr)) return false;
    DcChunkWireHdr wh;
    memcpy(&wh, ch.data, sizeof(wh));
    const u64 wire_need = sizeof(DcChunkWireHdr) + (u64)wh.text_comp_size + (u64)wh.meta_comp_size;
    if (wire_need > ch.stored_size || !wh.n_entries) return false;

    ZstdBlockD* zd = cache_zstd_d(cache);
    if (!text_already_decompressed || cache->text_tmp.count != wh.text_raw_size) {
        if (!decompress_chunk_text(ch, &cache->text_tmp, zd)) return false;
    }

    // Decompress Stream B (columnar metadata).
    const u8* meta_src = ch.data + sizeof(DcChunkWireHdr) + wh.text_comp_size;
    cache->meta_tmp.count = 0;
    if (!vec_reserve(&cache->meta_tmp, wh.meta_raw_size ? wh.meta_raw_size : 1u)) return false;
    if (wh.flags & DCF_META_COMP) {
        u32 out_n = 0;
        if (!zstd_block_decompress_fixed(meta_src, wh.meta_comp_size, cache->meta_tmp.data, wh.meta_raw_size, &out_n, zd) ||
            out_n != wh.meta_raw_size)
            return false;
    } else if (wh.meta_raw_size) {
        if (wh.meta_comp_size != wh.meta_raw_size) return false;
        memcpy(cache->meta_tmp.data, meta_src, wh.meta_raw_size);
    }
    cache->meta_tmp.count = wh.meta_raw_size;

    const u8* mp = cache->meta_tmp.data;
    const u8* mend = mp + wh.meta_raw_size;
    const u32 N = wh.n_entries;
    const bool nl_delim = (wh.flags & DCF_NL_DELIM) != 0;

    // Parse Column 1: per-entry (delta func, line_count, ref_count[, text_len]).
    struct EntryMeta { u32 func, lc, rc, tl; };
    EntryMeta stack_em[256];
    EntryMeta* em = N <= 256 ? stack_em : (EntryMeta*)malloc((size_t)N * sizeof(EntryMeta));
    if (!em) return false;

    u64 total_lines = 0, total_refs = 0;
    u32 prev_func = 0;
    bool ok = true;
    for (u32 e = 0; e < N; ++e) {
        u32 fcode = 0, lc = 0, rc = 0, tl = 0;
        if (!get_varint(mp, mend, &fcode) || !get_varint(mp, mend, &lc) || !get_varint(mp, mend, &rc)) { ok = false; break; }
        if (!nl_delim && !get_varint(mp, mend, &tl)) { ok = false; break; }
        prev_func += (u32)zigzag_dec(fcode);
        em[e] = EntryMeta{ prev_func, lc, rc, tl };
        total_lines += lc;
        total_refs += rc;
    }
    if (!ok) {
        if (em != stack_em) free(em);
        return false;
    }

    // Reserve output flat buffer (exact size known for !nl_delim, upper-bounded by text_raw_size for nl_delim).
    const u64 est_raw = (u64)N * (sizeof(DcTextHdr) + sizeof(DcPoolLine) + 4u) +
                        total_lines * sizeof(DcPoolLine) + total_refs * sizeof(Rva) + wh.text_raw_size;
    slot->raw.count = 0;
    slot->entry_off.count = 0;
    if (est_raw >= 0x7FFFFFFFull || !vec_reserve(&slot->raw, (u32)est_raw) || !vec_reserve(&slot->entry_off, N)) {
        if (em != stack_em) free(em);
        return false;
    }

    // Pre-pass pointers for each column so we write each entry contiguously in ONE pass.
    const u8* rva_p = mp;
    for (u64 i = 0; i < total_lines; ++i) {
        u32 dummy;
        if (!get_varint(mp, mend, &dummy)) { ok = false; break; }
    }
    const u8* ref_p = mp;
    if (ok && !nl_delim) {
        for (u64 i = 0; i < total_refs; ++i) {
            u32 dummy;
            if (!get_varint(mp, mend, &dummy)) { ok = false; break; }
        }
    }
    const u8* llen_p = mp;
    if (!ok) {
        if (em != stack_em) free(em);
        return false;
    }

    const u8* tp = cache->text_tmp.data;
    const u8* tend = tp + wh.text_raw_size;
    Rva prev_lo = 0;
    u32 raw_pos = 0;

    for (u32 e = 0; e < N; ++e) {
        const u32 lc = em[e].lc;
        const u32 rc = em[e].rc;
        const u32 eoff = raw_pos;
        slot->entry_off.data[e] = eoff;

        const u8* entry_tp = tp;
        u32 tl = 0;
        if (nl_delim) {
            const u8* scan = tp;
            for (u32 i = 0; i < lc; ++i) {
                const u8* nl = (const u8*)memchr(scan, '\n', (size_t)(tend - scan));
                if (!nl) { ok = false; break; }
                tl += (u32)(nl - scan);
                scan = nl + 1;
            }
            if (!ok) break;
        } else {
            tl = em[e].tl;
            if ((u64)tl > (u64)(tend - tp)) { ok = false; break; }
        }

        const u64 esz = entry_raw_size(lc, rc, tl);
        if (raw_pos + esz > slot->raw.cap && !vec_reserve(&slot->raw, raw_pos + (u32)esz)) { ok = false; break; }
        u8* dst = slot->raw.data + raw_pos;
        const DcTextHdr hdr = { em[e].func, lc, rc, tl };
        memcpy(dst, &hdr, sizeof(hdr));
        DcPoolLine* ln = (DcPoolLine*)(dst + sizeof(hdr));
        Rva* rf = (Rva*)(ln + lc + 1);
        u8* tx = (u8*)(rf + rc);

        u32 acc_off = 0;
        if (nl_delim) {
            const u8* scan = entry_tp;
            for (u32 i = 0; i < lc; ++i) {
                const u8* nl = (const u8*)memchr(scan, '\n', (size_t)(tend - scan));
                const u32 l = (u32)(nl - scan);
                u32 code = 0;
                if (!get_varint(rva_p, mend, &code)) { ok = false; break; }
                Rva lo = RVA_NONE;
                if (code != 0) {
                    prev_lo += (Rva)zigzag_dec(code - 1u);
                    lo = prev_lo;
                }
                ln[i] = DcPoolLine{ acc_off, lo };
                if (l) memcpy(tx + acc_off, scan, l);
                acc_off += l;
                scan = nl + 1;
            }
            tp = scan;
        } else {
            for (u32 i = 0; i < lc; ++i) {
                u32 code = 0, l = 0;
                if (!get_varint(rva_p, mend, &code) || !get_varint(llen_p, mend, &l)) { ok = false; break; }
                Rva lo = RVA_NONE;
                if (code != 0) {
                    prev_lo += (Rva)zigzag_dec(code - 1u);
                    lo = prev_lo;
                }
                ln[i] = DcPoolLine{ acc_off, lo };
                acc_off += l;
            }
            if (ok && tl) {
                memcpy(tx, tp, tl);
                tp += tl;
            }
        }
        if (!ok) break;
        ln[lc] = DcPoolLine{ acc_off, RVA_NONE };
        Rva prev_ref = 0;
        for (u32 i = 0; i < rc; ++i) {
            u32 code = 0;
            if (!get_varint(ref_p, mend, &code)) { ok = false; break; }
            prev_ref += (Rva)zigzag_dec(code);
            rf[i] = prev_ref;
        }
        if (!ok) break;

        const size_t used = sizeof(DcTextHdr) + (size_t)(lc + 1) * sizeof(DcPoolLine) + (size_t)rc * sizeof(Rva) + tl;
        if ((size_t)esz > used) memset(dst + used, 0, (size_t)esz - used);
        raw_pos += (u32)esz;
    }

    if (em != stack_em) free(em);
    if (!ok) return false;
    slot->raw.count = raw_pos;
    slot->entry_off.count = N;
    return true;
}

}  // namespace

bool dc_text_store_init(DcTextStore* ts, u32 func_count) {
    *ts = {};
    ts->store_id = s_next_store_id.fetch_add(1, std::memory_order_relaxed);
    if (!func_count) return true;
    ts->slots = (DcTextSlot*)calloc(func_count, sizeof(DcTextSlot));
    if (!ts->slots) return false;
    for (u32 i = 0; i < func_count; ++i) ts->slots[i].chunk_id = DC_TEXT_CHUNK_NONE;
    ts->count = func_count;
    ts->next_gen = 1;
    return true;
}

void dc_text_store_clear(DcTextStore* ts, DcTextCache* cache) {
    if (!ts) return;
    dc_text_cache_invalidate_store(cache, ts);
    for (u32 i = 0; i < ts->chunks.count; ++i) {
        free(ts->chunks.data[i].data);
        free(ts->chunks.data[i].bloom);
        ts->chunks.data[i].data = nullptr;
        ts->chunks.data[i].bloom = nullptr;
    }
    ts->chunks.count = 0;
    vec_free(&ts->open_buf);
    vec_free(&ts->open_funcs);
    ts->open_live = 0;
    ts->open_stamp = 0;
    ts->stored_bytes = 0;
    ts->raw_bytes = 0;
    if (ts->slots) {
        for (u32 i = 0; i < ts->count; ++i) ts->slots[i] = DcTextSlot{ DC_TEXT_CHUNK_NONE, 0, 0 };
    }
    ts->store_id = s_next_store_id.fetch_add(1, std::memory_order_relaxed);
    ++ts->next_gen;
}

void dc_text_store_free(DcTextStore* ts, DcTextCache* cache) {
    if (!ts) return;
    dc_text_store_clear(ts, cache);
    vec_free(&ts->chunks);
    free(ts->slots);
    *ts = {};
}

void dc_text_cache_invalidate_store(DcTextCache* cache, const DcTextStore* ts) {
    if (!cache || !ts || !ts->store_id) return;
    for (DcTextCacheSlot& s : cache->slots)
        if (s.store_id == ts->store_id) s.store_id = 0;
    if (cache->skip_store_id == ts->store_id) {
        cache->skip_store_id = 0;
        cache->skip_has_text = false;
    }
}

void dc_text_cache_free(DcTextCache* cache) {
    if (!cache) return;
    for (DcTextCacheSlot& s : cache->slots) {
        vec_free(&s.raw);
        vec_free(&s.entry_off);
        s = {};
    }
    zstd_block_d_free(cache->zd);
    cache->zd = nullptr;
    vec_free(&cache->text_tmp);
    vec_free(&cache->meta_tmp);
    cache->clock = 0;
    cache->skip_store_id = 0;
    cache->skip_chunk_id = 0;
    cache->skip_chunk_gen = 0;
    cache->skip_qhash = 0;
    cache->skip_matched = false;
    cache->skip_has_text = false;
}

void dc_text_comp_scratch_init(DcTextCompScratch* sc) {
    if (!sc) return;
    *sc = {};
    sc->zc = zstd_block_c_new();
}

void dc_text_comp_scratch_free(DcTextCompScratch* sc) {
    if (!sc) return;
    zstd_block_c_free(sc->zc);
    vec_free(&sc->text_raw);
    vec_free(&sc->meta_raw);
    vec_free(&sc->text_comp);
    vec_free(&sc->meta_comp);
    *sc = {};
}

u32 dc_text_sig(const Database* db, const Rva* refs, u32 nrefs, const DcPoolLine* lines, u32 nlines) {
    u32 h = 2166136261u;
    if (!db) return h;
    if (db->tables[UT_NAME].count)
        for (u32 i = 0; i < nrefs; ++i)
            if (const char* n = db_user_name(db, refs[i])) h = hash_str(h ^ refs[i], n);
    if (db->tables[UT_COMMENT].count)
        for (u32 i = 0; i < nlines; ++i)
            if (lines[i].lo != RVA_NONE)
                if (const char* c = db_comment_at(db, lines[i].lo, CMT_DECOMP)) h = hash_str(h ^ lines[i].lo, c);
    return h;
}

void dc_text_render(const DecompOut* o, const Database* db, Rva start,
                    Vec<DcPoolLine>* lines, Vec<Rva>* refs, Vec<char>* text) {
    lines->count = refs->count = text->count = 0;
    vec_reserve(lines, o->lines.count + 1);
    const u32 est = o->pool.count + o->toks.count;
    if (est) vec_reserve(text, est);
    const bool has_names = db && db->tables[UT_NAME].count != 0;
    const bool has_cmts = db && db->tables[UT_COMMENT].count != 0;
    auto put_n = [&](const char* s, u32 n) {
        if (!n) return;
        const u32 pos = text->count;
        if (!vec_reserve(text, pos + n)) return;
        memcpy(text->data + pos, s, n);
        text->count = pos + n;
    };
    auto put = [&](const char* s) { put_n(s, (u32)strlen(s)); };
    for (u32 i = 0; i < o->lines.count; ++i) {
        const DecompLine& ln = o->lines.data[i];
        vec_push(lines, DcPoolLine{ text->count, ln.lo });
        for (u32 k = ln.first_tok; k < ln.first_tok + ln.tok_count && k < o->toks.count; ++k) {
            const DcTok& t = o->toks.data[k];
            if (t.kind == DTK_NEWLINE) break;
            const char* s = decomp_tok_text(o, &t);
            u32 slen = decomp_tok_len(o, &t);
            if (tok_names_address(t)) {
                vec_push(refs, (Rva)t.ref);
                if (has_names)
                    if (const char* n = db_user_name(db, t.ref)) { s = n; slen = (u32)strlen(n); }
            }
            put_n(s, slen);
        }
        const char* c = has_cmts && ln.lo != RVA_NONE && ln.lo != start ? db_comment_at(db, ln.lo, CMT_DECOMP) : nullptr;
        for (u32 k = i > 256 ? i - 256 : 0; c && k < i; ++k)
            if (o->lines.data[k].lo == ln.lo) c = nullptr;
        if (!c) continue;
        put("  // ");
        put(c);
    }
    vec_push(lines, DcPoolLine{ text->count, RVA_NONE });
    // Sort and deduplicate address refs (~35% fewer refs stored and faster dc_text_sig + delta coding).
    sort_unique_rvas(refs);
}

u32 dc_text_pack_entry(u32 func, const Vec<DcPoolLine>& lines, const Vec<Rva>& refs, const Vec<char>& text,
                       Vec<u8>* dst, u32* off_out) {
    if (off_out) *off_out = 0;
    if (!lines.count || !dst) return 0;
    const u32 line_count = lines.count - 1;
    const u64 need = entry_raw_size(line_count, refs.count, text.count);
    if (need >= 0x7FFFFFFFull) return 0;
    const u32 off = dst->count;
    if (!vec_reserve(dst, off + (u32)need)) return 0;
    u8* p = dst->data + off;
    const DcTextHdr hdr = { func, line_count, refs.count, text.count };
    const size_t lbytes = (size_t)lines.count * sizeof(DcPoolLine);
    const size_t rbytes = (size_t)refs.count * sizeof(Rva);
    memcpy(p, &hdr, sizeof(hdr));
    memcpy(p + sizeof(hdr), lines.data, lbytes);
    if (rbytes) memcpy(p + sizeof(hdr) + lbytes, refs.data, rbytes);
    if (text.count) memcpy(p + sizeof(hdr) + lbytes + rbytes, text.data, text.count);
    const size_t used = sizeof(hdr) + lbytes + rbytes + text.count;
    if ((size_t)need > used) memset(p + used, 0, (size_t)need - used);
    dst->count = off + (u32)need;
    if (off_out) *off_out = off;
    return (u32)need;
}

bool dc_text_compress_raw(const u8* raw, u32 raw_size, Vec<u8>* comp_out, DcTextCompScratch* ext_sc) {
    comp_out->count = 0;
    if (!raw || raw_size < sizeof(u32)) return false;
    u32 N = 0;
    memcpy(&N, raw, sizeof(u32));
    if (!N || (u64)(1u + N) * sizeof(u32) > raw_size) return false;
    const u32* offs = (const u32*)(raw + sizeof(u32));

    // Check whether any entry's text contains a literal '\n'.
    bool nl_delim = true;
    u64 est_text = 0;
    for (u32 e = 0; e < N; ++e) {
        const u32 off = offs[e];
        if (off + sizeof(DcTextHdr) > raw_size) return false;
        const DcTextHdr* h = (const DcTextHdr*)(raw + off);
        const u64 esz = entry_raw_size(h->line_count, h->ref_count, h->text_len);
        if (off + esz > raw_size) return false;
        const u8* tx = raw + off + sizeof(DcTextHdr) + (size_t)(h->line_count + 1) * sizeof(DcPoolLine) +
                       (size_t)h->ref_count * sizeof(Rva);
        if (nl_delim && h->text_len && memchr(tx, '\n', h->text_len)) nl_delim = false;
        est_text += h->text_len + (nl_delim ? h->line_count : 0u);
    }

    DcTextCompScratch local_sc = {};
    DcTextCompScratch* sc = ext_sc ? ext_sc : &local_sc;
    if (!sc->zc) sc->zc = zstd_block_c_new();
    Vec<u8>& text_raw = sc->text_raw;
    Vec<u8>& meta_raw = sc->meta_raw;
    Vec<u8>& text_comp = sc->text_comp;
    Vec<u8>& meta_comp = sc->meta_comp;
    text_raw.count = 0;
    meta_raw.count = 0;
    text_comp.count = 0;
    meta_comp.count = 0;

    bool ok = vec_reserve(&text_raw, (u32)(est_text + 16)) && vec_reserve(&meta_raw, raw_size / 4 + 64);

    // Build Stream A (text) + Stream B Column 1 (delta func + counts).
    u32 prev_func = 0;
    for (u32 e = 0; ok && e < N; ++e) {
        const u8* ep = raw + offs[e];
        const DcTextHdr* h = (const DcTextHdr*)ep;
        const DcPoolLine* ln = (const DcPoolLine*)(ep + sizeof(DcTextHdr));
        const u8* tx = (const u8*)(ln + h->line_count + 1) + (size_t)h->ref_count * sizeof(Rva);
        const i32 fdelta = (i32)(h->func - prev_func);
        prev_func = h->func;
        ok = put_varint(&meta_raw, zigzag_enc(fdelta)) && put_varint(&meta_raw, h->line_count) &&
             put_varint(&meta_raw, h->ref_count);
        if (ok && !nl_delim) ok = put_varint(&meta_raw, h->text_len);
        if (!ok) break;
        if (nl_delim) {
            const u64 need = (u64)text_raw.count + h->text_len + h->line_count;
            if (!vec_reserve(&text_raw, (u32)need)) { ok = false; break; }
            u8* dst_p = text_raw.data + text_raw.count;
            for (u32 i = 0; i < h->line_count; ++i) {
                const u32 a = ln[i].off, b = ln[i + 1].off;
                const u32 l = b > a ? b - a : 0;
                if (l) { memcpy(dst_p, tx + a, l); dst_p += l; }
                *dst_p++ = '\n';
            }
            text_raw.count = (u32)(dst_p - text_raw.data);
        } else if (h->text_len) {
            if (!vec_reserve(&text_raw, text_raw.count + h->text_len)) { ok = false; break; }
            memcpy(text_raw.data + text_raw.count, tx, h->text_len);
            text_raw.count += h->text_len;
        }
    }

    // Stream B Column 2: zigzag-delta line RVAs (0 = RVA_NONE, zigzag(delta) + 1 otherwise).
    Rva prev_lo = 0;
    for (u32 e = 0; ok && e < N; ++e) {
        const u8* ep = raw + offs[e];
        const DcTextHdr* h = (const DcTextHdr*)ep;
        const DcPoolLine* ln = (const DcPoolLine*)(ep + sizeof(DcTextHdr));
        for (u32 i = 0; i < h->line_count; ++i) {
            if (ln[i].lo == RVA_NONE) {
                if (!put_varint(&meta_raw, 0)) { ok = false; break; }
            } else {
                const i32 delta = (i32)(ln[i].lo - prev_lo);
                prev_lo = ln[i].lo;
                if (!put_varint(&meta_raw, zigzag_enc(delta) + 1u)) { ok = false; break; }
            }
        }
    }

    // Stream B Column 3: zigzag-delta refs (per-entry prev_ref = 0).
    for (u32 e = 0; ok && e < N; ++e) {
        const u8* ep = raw + offs[e];
        const DcTextHdr* h = (const DcTextHdr*)ep;
        const Rva* rf = (const Rva*)(ep + sizeof(DcTextHdr) + (size_t)(h->line_count + 1) * sizeof(DcPoolLine));
        Rva prev_ref = 0;
        for (u32 i = 0; i < h->ref_count; ++i) {
            const i32 delta = (i32)(rf[i] - prev_ref);
            prev_ref = rf[i];
            if (!put_varint(&meta_raw, zigzag_enc(delta))) { ok = false; break; }
        }
    }

    // Stream B Column 4 (only when !nl_delim): line lengths.
    if (ok && !nl_delim) {
        for (u32 e = 0; ok && e < N; ++e) {
            const u8* ep = raw + offs[e];
            const DcTextHdr* h = (const DcTextHdr*)ep;
            const DcPoolLine* ln = (const DcPoolLine*)(ep + sizeof(DcTextHdr));
            for (u32 i = 0; i < h->line_count; ++i) {
                if (!put_varint(&meta_raw, ln[i + 1].off - ln[i].off)) { ok = false; break; }
            }
        }
    }

    if (ok) {
        u8 flags = nl_delim ? DCF_NL_DELIM : 0u;
        const u8* text_bytes = text_raw.data;
        u32 text_len = text_raw.count;
        if (text_raw.count > 16 &&
            zstd_block_compress(text_raw.data, text_raw.count, &text_comp, DC_ZSTD_TEXT_LEVEL, sc->zc) &&
            text_comp.count < text_raw.count) {
            flags |= DCF_TEXT_COMP;
            text_bytes = text_comp.data;
            text_len = text_comp.count;
        }
        const u8* meta_bytes = meta_raw.data;
        u32 meta_len = meta_raw.count;
        if (meta_raw.count > 16 &&
            zstd_block_compress(meta_raw.data, meta_raw.count, &meta_comp, DC_ZSTD_META_LEVEL, sc->zc) &&
            meta_comp.count < meta_raw.count) {
            flags |= DCF_META_COMP;
            meta_bytes = meta_comp.data;
            meta_len = meta_comp.count;
        }

        const u64 wire_size = sizeof(DcChunkWireHdr) + (u64)text_len + (u64)meta_len;
        if (wire_size < 0x7FFFFFFFull && vec_reserve(comp_out, (u32)wire_size)) {
            const DcChunkWireHdr wh = { N, text_raw.count, text_len, meta_raw.count, meta_len, flags, { 0, 0, 0 } };
            u8* dst_p = comp_out->data;
            memcpy(dst_p, &wh, sizeof(wh));
            if (text_len) memcpy(dst_p + sizeof(wh), text_bytes, text_len);
            if (meta_len) memcpy(dst_p + sizeof(wh) + text_len, meta_bytes, meta_len);
            comp_out->count = (u32)wire_size;
        } else {
            ok = false;
        }
    }

    if (!ext_sc) dc_text_comp_scratch_free(&local_sc);
    return ok && comp_out->count > 0;
}

bool dc_text_detach_open(DcTextStore* ts, DcTextPendingChunk* out) {
    if (out) *out = {};
    if (!ts || !ts->open_buf.count) return false;
    if (!ts->open_live) {
        reset_open_buf(ts);
        return false;
    }

    u32 chunk_id = NONE;
    for (u32 i = 0; i < ts->chunks.count; ++i)
        if (!ts->chunks.data[i].data) { chunk_id = i; break; }
    if (chunk_id == NONE) {
        if (!vec_push(&ts->chunks, DcTextChunk{})) return false;
        chunk_id = ts->chunks.count - 1;
    }

    u32 live = 0, raw_size = 0;
    u8* raw_buf = compact_open_live(ts, chunk_id, &live, &raw_size);
    if (!raw_buf || !live) {
        free(raw_buf);
        reset_open_buf(ts);
        return false;
    }

    u8* raw_copy = nullptr;
    if (out) {
        raw_copy = (u8*)malloc(raw_size);
        if (raw_copy) memcpy(raw_copy, raw_buf, raw_size);
    }

    const u32 old_open = ts->open_buf.count;
    DcTextChunk& ch = ts->chunks.data[chunk_id];
    ch.data = raw_buf;
    ch.bloom = nullptr;                         // built lazily in parallel on the first C search
    ch.stored_size = raw_size;
    ch.raw_size = raw_size;
    ch.live_count = live;
    ch.gen = ++ts->next_gen;
    ch.stamp = ts->open_stamp;
    ch.compressed = 0;

    ts->stored_bytes = ts->stored_bytes - old_open + raw_size;
    ts->raw_bytes = ts->raw_bytes - old_open + raw_size;
    ts->open_buf.count = 0;
    ts->open_funcs.count = 0;
    ts->open_live = 0;
    ts->open_stamp = 0;

    if (out && raw_copy) {
        out->store_id = ts->store_id;
        out->chunk_id = chunk_id;
        out->gen = ch.gen;
        out->raw_copy = raw_copy;
        out->raw_size = raw_size;
        return true;
    }
    return false;
}

bool dc_text_commit_compressed(DcTextStore* ts, const DcTextPendingChunk& p, const u8* comp_data, u32 comp_size,
                               DcTextCache* cache, void** old_buf_out) {
    if (old_buf_out) *old_buf_out = nullptr;
    if (!ts || !comp_data || !comp_size || p.store_id != ts->store_id || p.chunk_id >= ts->chunks.count) return false;
    DcTextChunk& ch = ts->chunks.data[p.chunk_id];
    if (!ch.data || ch.compressed || ch.gen != p.gen || comp_size >= ch.stored_size) return false;

    u8* buf = (u8*)malloc(comp_size);
    if (!buf) return false;
    memcpy(buf, comp_data, comp_size);

    cache_invalidate_chunk(cache, ts->store_id, p.chunk_id, ch.gen);
    void* old = ch.data;
    const u32 old_stored = ch.stored_size;
    ch.data = buf;
    ch.stored_size = comp_size;
    ch.compressed = 1;
    ch.gen = ++ts->next_gen;
    ts->stored_bytes = ts->stored_bytes - old_stored + comp_size;
    if (old_buf_out) *old_buf_out = old;
    else free(old);
    return true;
}

void dc_text_seal(DcTextStore* ts, Vec<u8>* comp_scratch, DcTextCompScratch* comp) {
    if (!ts || !ts->open_buf.count) return;
    if (!ts->open_live) {
        reset_open_buf(ts);
        return;
    }

    u32 chunk_id = NONE;
    for (u32 i = 0; i < ts->chunks.count; ++i)
        if (!ts->chunks.data[i].data) { chunk_id = i; break; }
    if (chunk_id == NONE) {
        if (!vec_push(&ts->chunks, DcTextChunk{})) return;
        chunk_id = ts->chunks.count - 1;
    }

    u32 live = 0, raw_size = 0;
    u8* raw_buf = compact_open_live(ts, chunk_id, &live, &raw_size);
    if (!raw_buf || !live) {
        free(raw_buf);
        reset_open_buf(ts);
        return;
    }

    Vec<u8> local_scratch = {};
    Vec<u8>* cs = comp_scratch ? comp_scratch : &local_scratch;
    const bool use_comp = dc_text_compress_raw(raw_buf, raw_size, cs, comp) && cs->count < raw_size;

    u8* stored_buf = raw_buf;
    u32 stored_size = raw_size;
    if (use_comp) {
        u8* cbuf = (u8*)malloc(cs->count);
        if (cbuf) {
            memcpy(cbuf, cs->data, cs->count);
            free(raw_buf);
            stored_buf = cbuf;
            stored_size = cs->count;
        }
    }
    vec_free(&local_scratch);

    const u32 old_open = ts->open_buf.count;
    DcTextChunk& ch = ts->chunks.data[chunk_id];
    ch.data = stored_buf;
    ch.bloom = nullptr;                         // built lazily in parallel on the first C search
    ch.stored_size = stored_size;
    ch.raw_size = raw_size;
    ch.live_count = live;
    ch.gen = ++ts->next_gen;
    ch.stamp = ts->open_stamp;
    ch.compressed = stored_buf != raw_buf ? 1 : 0;

    ts->stored_bytes = ts->stored_bytes - old_open + stored_size;
    ts->raw_bytes = ts->raw_bytes - old_open + raw_size;
    ts->open_buf.count = 0;
    ts->open_funcs.count = 0;
    ts->open_live = 0;
    ts->open_stamp = 0;
}

void dc_text_drop(DcTextStore* ts, u32 func, DcTextCache* cache) {
    if (!ts || !ts->slots || func >= ts->count) return;
    DcTextSlot& sl = ts->slots[func];
    const u32 cid = sl.chunk_id;
    if (cid == DC_TEXT_CHUNK_NONE) return;
    sl = DcTextSlot{ DC_TEXT_CHUNK_NONE, 0, 0 };

    if (cid == DC_TEXT_CHUNK_OPEN) {
        if (ts->open_live) --ts->open_live;
        if (!ts->open_live) reset_open_buf(ts);
        return;
    }
    if (cid >= ts->chunks.count) return;
    DcTextChunk& ch = ts->chunks.data[cid];
    if (ch.live_count) --ch.live_count;
    if (!ch.live_count && ch.data) {
        cache_invalidate_chunk(cache, ts->store_id, cid, ch.gen);
        free(ch.data);
        free(ch.bloom);
        ch.data = nullptr;
        ch.bloom = nullptr;
        ts->stored_bytes -= ch.stored_size;
        ts->raw_bytes -= ch.raw_size;
        ch.stored_size = ch.raw_size = 0;
        ch.gen = ++ts->next_gen;
    }
}

bool dc_text_install_entry(DcTextStore* ts, u32 func, const u8* entry, u32 entry_size, u32 sig,
                           DcTextCache* cache, Vec<u8>* comp_scratch, u64 stamp, bool defer_seal,
                           DcTextCompScratch* comp) {
    if (!ts || !ts->slots || func >= ts->count || !entry || !entry_size) return false;
    dc_text_drop(ts, func, cache);

    if (!defer_seal && ts->open_buf.count > 0 && (u64)ts->open_buf.count + entry_size > DC_TEXT_CHUNK_RAW) {
        dc_text_seal(ts, comp_scratch, comp);
    }

    const u32 off = ts->open_buf.count;
    if (!vec_reserve(&ts->open_buf, off + entry_size)) return false;
    memcpy(ts->open_buf.data + off, entry, entry_size);
    if (!vec_push(&ts->open_funcs, func)) return false;

    ts->open_buf.count = off + entry_size;
    ++ts->open_live;
    if (stamp > ts->open_stamp) ts->open_stamp = stamp;
    ts->stored_bytes += entry_size;
    ts->raw_bytes += entry_size;

    ts->slots[func] = DcTextSlot{ DC_TEXT_CHUNK_OPEN, off, sig };

    if (!defer_seal && ts->open_buf.count >= DC_TEXT_CHUNK_RAW) {
        dc_text_seal(ts, comp_scratch, comp);
    }
    return true;
}

bool dc_text_install(DcTextStore* ts, u32 func, const Vec<DcPoolLine>& lines, const Vec<Rva>& refs,
                     const Vec<char>& text, u32 sig, DcTextCache* cache, Vec<u8>* comp_scratch, u64 stamp,
                     DcTextCompScratch* comp) {
    if (!ts || !ts->slots || func >= ts->count) return false;
    dc_text_drop(ts, func, cache);
    if (!lines.count) return false;

    const u32 line_count = lines.count - 1;
    const u64 need = entry_raw_size(line_count, refs.count, text.count);
    if (need >= 0x7FFFFFFFull) return false;

    if (ts->open_buf.count > 0 && (u64)ts->open_buf.count + need > DC_TEXT_CHUNK_RAW) {
        dc_text_seal(ts, comp_scratch, comp);
    }

    const u32 off = ts->open_buf.count;
    if (!vec_reserve(&ts->open_buf, off + (u32)need)) return false;

    u8* dst_p = ts->open_buf.data + off;
    const DcTextHdr hdr = { func, line_count, refs.count, text.count };
    const size_t lbytes = (size_t)lines.count * sizeof(DcPoolLine);
    const size_t rbytes = (size_t)refs.count * sizeof(Rva);
    memcpy(dst_p, &hdr, sizeof(hdr));
    memcpy(dst_p + sizeof(hdr), lines.data, lbytes);
    if (rbytes) memcpy(dst_p + sizeof(hdr) + lbytes, refs.data, rbytes);
    if (text.count) memcpy(dst_p + sizeof(hdr) + lbytes + rbytes, text.data, text.count);
    const size_t used = sizeof(hdr) + lbytes + rbytes + text.count;
    if ((size_t)need > used) memset(dst_p + used, 0, (size_t)need - used);

    if (!vec_push(&ts->open_funcs, func)) return false;
    ts->open_buf.count = off + (u32)need;
    ++ts->open_live;
    if (stamp > ts->open_stamp) ts->open_stamp = stamp;
    ts->stored_bytes += need;
    ts->raw_bytes += need;

    ts->slots[func] = DcTextSlot{ DC_TEXT_CHUNK_OPEN, off, sig };

    if (ts->open_buf.count >= DC_TEXT_CHUNK_RAW) {
        dc_text_seal(ts, comp_scratch, comp);
    }
    return true;
}

void dc_text_touch(DcTextStore* ts, u32 func, u64 stamp) {
    if (!ts || !ts->slots || func >= ts->count) return;
    const u32 cid = ts->slots[func].chunk_id;
    if (cid == DC_TEXT_CHUNK_NONE) return;
    if (cid == DC_TEXT_CHUNK_OPEN) {
        if (stamp > ts->open_stamp) ts->open_stamp = stamp;
    } else if (cid < ts->chunks.count && stamp > ts->chunks.data[cid].stamp) {
        ts->chunks.data[cid].stamp = stamp;
    }
}

bool dc_text_chunk_may_match(const DcTextStore* ts, u32 func, DcTextCache* cache, const FindQuery* q, u64 qhash) {
    if (!ts || !ts->slots || func >= ts->count || !cache || !q || !q->anchor_len) return true;
    const DcTextSlot& sl = ts->slots[func];
    if (sl.chunk_id == DC_TEXT_CHUNK_NONE) return false;
    if (sl.chunk_id == DC_TEXT_CHUNK_OPEN || sl.chunk_id >= ts->chunks.count) return true;
    const DcTextChunk& ch = ts->chunks.data[sl.chunk_id];
    if (!ch.data) return false;
    if (!ch.compressed) return true;

    // Fast hit: already screened this exact chunk for this exact query.
    if (cache->skip_store_id == ts->store_id && cache->skip_chunk_id == sl.chunk_id &&
        cache->skip_chunk_gen == ch.gen && cache->skip_qhash == qhash) {
        return cache->skip_matched;
    }

    // If chunk is already in the LRU cache, let dc_text_get serve it directly (already unpacked).
    for (const DcTextCacheSlot& s : cache->slots) {
        if (s.store_id == ts->store_id && s.chunk_id == sl.chunk_id && s.chunk_gen == ch.gen) return true;
    }

    // Fast path: check per-chunk Bloom filter first (zero decompression on miss).
    const u64* existing_bloom = std::atomic_ref<u64*>(ch.bloom).load(std::memory_order_acquire);
    if (existing_bloom && q->bloom_count && !find_bloom_may_match(q, existing_bloom)) return false;

    // Decompress ONLY Stream A (text) and run whole-chunk SIMD anchor search.
    if (!decompress_chunk_text(ch, &cache->text_tmp, cache_zstd_d(cache))) return true;
    const bool hit = find_has_anchor(q, (const char*)cache->text_tmp.data, cache->text_tmp.count);
    cache->skip_store_id = ts->store_id;
    cache->skip_chunk_id = sl.chunk_id;
    cache->skip_chunk_gen = ch.gen;
    cache->skip_qhash = qhash;
    cache->skip_matched = hit;
    cache->skip_has_text = hit;
    return hit;
}

bool dc_text_get(const DcTextStore* ts, u32 func, DcTextCache* cache, const DcPoolLine** lines, u32* line_count,
                 const char** text, const Rva** refs, u32* ref_count) {
    if (!ts || !ts->slots || func >= ts->count) return false;
    const DcTextSlot& sl = ts->slots[func];
    if (sl.chunk_id == DC_TEXT_CHUNK_NONE) return false;

    const u8* base = nullptr;
    if (sl.chunk_id == DC_TEXT_CHUNK_OPEN) {
        if (sl.slot_ref + sizeof(DcTextHdr) > ts->open_buf.count) return false;
        base = ts->open_buf.data + sl.slot_ref;
    } else {
        if (sl.chunk_id >= ts->chunks.count) return false;
        const DcTextChunk& ch = ts->chunks.data[sl.chunk_id];
        if (!ch.data) return false;
        if (!ch.compressed) {
            if (ch.stored_size < sizeof(u32)) return false;
            const u32* idx_hdr = (const u32*)ch.data;
            const u32 n = idx_hdr[0];
            if (sl.slot_ref >= n || (u64)(1u + n) * sizeof(u32) > ch.stored_size) return false;
            const u32 eoff = idx_hdr[1u + sl.slot_ref];
            if (eoff + sizeof(DcTextHdr) > ch.stored_size) return false;
            base = ch.data + eoff;
        } else {
            if (!cache) return false;
            DcTextCacheSlot* hit = nullptr;
            DcTextCacheSlot* lru = &cache->slots[0];
            for (DcTextCacheSlot& s : cache->slots) {
                if (s.store_id == ts->store_id && s.chunk_id == sl.chunk_id && s.chunk_gen == ch.gen) {
                    hit = &s;
                    break;
                }
                if (!s.store_id) {
                    lru = &s;
                } else if (lru->store_id && s.stamp < lru->stamp) {
                    lru = &s;
                }
            }
            if (hit) {
                hit->stamp = ++cache->clock;
                if (sl.slot_ref >= hit->entry_off.count) return false;
                base = hit->raw.data + hit->entry_off.data[sl.slot_ref];
            } else {
                const bool reuse_text = cache->skip_has_text && cache->skip_store_id == ts->store_id &&
                                        cache->skip_chunk_id == sl.chunk_id && cache->skip_chunk_gen == ch.gen;
                if (!decompress_chunk_into_slot(ch, cache, lru, reuse_text)) return false;
                cache->skip_has_text = false;
                lru->store_id = ts->store_id;
                lru->chunk_id = sl.chunk_id;
                lru->chunk_gen = ch.gen;
                lru->stamp = ++cache->clock;
                if (sl.slot_ref >= lru->entry_off.count) return false;
                base = lru->raw.data + lru->entry_off.data[sl.slot_ref];
            }
        }
    }

    const DcTextHdr* h = (const DcTextHdr*)base;
    const DcPoolLine* ln = (const DcPoolLine*)(base + sizeof(DcTextHdr));
    const Rva* rf = (const Rva*)(ln + h->line_count + 1);
    const char* tx = (const char*)(rf + h->ref_count);
    if (lines) *lines = ln;
    if (line_count) *line_count = h->line_count;
    if (refs) *refs = rf;
    if (ref_count) *ref_count = h->ref_count;
    if (text) *text = tx;
    return true;
}

void dc_text_scan_chunk(const DcTextStore* ts, u32 cid, const FindQuery* q, Vec<u8>* raw_buf, Vec<u32>* line_hits,
                        Vec<DcTextScanHit>* out, u32 cap, u32* more, ZstdBlockD* zd) {
    if (!ts || !ts->slots || !q || !raw_buf || !line_hits || !out) return;

    auto publish_bloom = [](const DcTextChunk& ch, u64* bloom) {
        if (!bloom) return;
        u64* expected = nullptr;
        if (!std::atomic_ref<u64*>(ch.bloom).compare_exchange_strong(expected, bloom, std::memory_order_release,
                                                                     std::memory_order_relaxed)) {
            free(bloom);
        }
    };

    // Case 1: uncompressed staging buffer (DC_TEXT_CHUNK_OPEN).
    if (cid == DC_TEXT_CHUNK_OPEN) {
        if (!ts->open_live || !ts->open_buf.count) return;
        const u8* raw = ts->open_buf.data;
        const u32 raw_size = ts->open_buf.count;
        u32 pos = 0;
        while (pos + sizeof(DcTextHdr) <= raw_size) {
            const DcTextHdr* h = (const DcTextHdr*)(raw + pos);
            const u64 esz = entry_raw_size(h->line_count, h->ref_count, h->text_len);
            if (pos + esz > raw_size) break;
            const u32 f = h->func;
            if (f < ts->count && ts->slots[f].chunk_id == DC_TEXT_CHUNK_OPEN && ts->slots[f].slot_ref == pos &&
                h->line_count && h->text_len) {
                const DcPoolLine* ln = (const DcPoolLine*)(raw + pos + sizeof(DcTextHdr));
                const char* tx = (const char*)(ln + h->line_count + 1) + (size_t)h->ref_count * sizeof(Rva);
                if (find_has_anchor(q, tx, h->text_len) && vec_reserve(line_hits, h->line_count)) {
                    const u32 nh = find_in_lines(q, tx, h->text_len, ln, sizeof(DcPoolLine), h->line_count,
                                                 line_hits->data, h->line_count);
                    for (u32 k = 0; k < nh; ++k) {
                        const u32 li = line_hits->data[k];
                        if (out->count < cap) vec_push(out, DcTextScanHit{ f, li, ln[li].lo });
                        else if (more) ++(*more);
                    }
                }
            }
            pos += (u32)esz;
        }
        return;
    }

    if (cid >= ts->chunks.count) return;
    const DcTextChunk& ch = ts->chunks.data[cid];
    if (!ch.data || !ch.live_count || !ch.raw_size) return;

    const u64* existing_bloom = std::atomic_ref<u64*>(ch.bloom).load(std::memory_order_acquire);
    if (existing_bloom && q->bloom_count && !find_bloom_may_match(q, existing_bloom)) return;
    u64* build_bloom = existing_bloom ? nullptr : (u64*)calloc(FIND_BLOOM_WORDS, sizeof(u64));

    // Case 2: sealed uncompressed indexed chunk ([u32 N][u32 offs[N]][entries...]).
    if (!ch.compressed) {
        if (ch.stored_size < sizeof(u32)) { free(build_bloom); return; }
        const u32* idx_hdr = (const u32*)ch.data;
        const u32 N = idx_hdr[0];
        if (!N || (u64)(1u + N) * sizeof(u32) > ch.stored_size) { free(build_bloom); return; }
        for (u32 e = 0; e < N; ++e) {
            const u32 off = idx_hdr[1u + e];
            if (off + sizeof(DcTextHdr) > ch.stored_size) continue;
            const DcTextHdr* h = (const DcTextHdr*)(ch.data + off);
            const u64 esz = entry_raw_size(h->line_count, h->ref_count, h->text_len);
            if (off + esz > ch.stored_size) continue;
            const u32 f = h->func;
            if (f < ts->count && ts->slots[f].chunk_id == cid && ts->slots[f].slot_ref == e &&
                h->line_count && h->text_len) {
                const DcPoolLine* ln = (const DcPoolLine*)(ch.data + off + sizeof(DcTextHdr));
                const char* tx = (const char*)(ln + h->line_count + 1) + (size_t)h->ref_count * sizeof(Rva);
                if (build_bloom) find_bloom_add_text(build_bloom, tx, h->text_len);
                if (find_has_anchor(q, tx, h->text_len) && vec_reserve(line_hits, h->line_count)) {
                    const u32 nh = find_in_lines(q, tx, h->text_len, ln, sizeof(DcPoolLine), h->line_count,
                                                 line_hits->data, h->line_count);
                    for (u32 k = 0; k < nh; ++k) {
                        const u32 li = line_hits->data[k];
                        if (out->count < cap) vec_push(out, DcTextScanHit{ f, li, ln[li].lo });
                        else if (more) ++(*more);
                    }
                }
            }
        }
        publish_bloom(ch, build_bloom);
        return;
    }

    // Case 3: sealed two-stream columnar Zstd chunk.
    if (ch.stored_size < sizeof(DcChunkWireHdr)) { free(build_bloom); return; }
    DcChunkWireHdr wh;
    memcpy(&wh, ch.data, sizeof(wh));
    const u64 wire_need = sizeof(DcChunkWireHdr) + (u64)wh.text_comp_size + (u64)wh.meta_comp_size;
    if (wire_need > ch.stored_size || !wh.n_entries) { free(build_bloom); return; }

    // Decompress ONLY Stream A (text) into raw_buf[0 .. text_raw_size).
    if (!decompress_chunk_text(ch, raw_buf, zd)) { free(build_bloom); return; }
    if (build_bloom) {
        if (wh.text_raw_size) find_bloom_add_text(build_bloom, (const char*)raw_buf->data, wh.text_raw_size);
        publish_bloom(ch, build_bloom);
    }

    // Whole-chunk SIMD pre-filter: skip Stream B decompression and all metadata decoding on negative chunks.
    if (!wh.text_raw_size || !find_has_anchor(q, (const char*)raw_buf->data, wh.text_raw_size)) return;

    // Decompress Stream B (metadata) into raw_buf[text_raw_size .. text_raw_size + meta_raw_size).
    const u64 total_buf = (u64)wh.text_raw_size + (wh.meta_raw_size ? wh.meta_raw_size : 1u);
    if (total_buf >= 0x7FFFFFFFull || !vec_reserve(raw_buf, (u32)total_buf)) return;
    u8* meta_dst = raw_buf->data + wh.text_raw_size;
    const u8* meta_src = ch.data + sizeof(DcChunkWireHdr) + wh.text_comp_size;
    if (wh.flags & DCF_META_COMP) {
        u32 out_n = 0;
        if (!zstd_block_decompress_fixed(meta_src, wh.meta_comp_size, meta_dst, wh.meta_raw_size, &out_n, zd) ||
            out_n != wh.meta_raw_size)
            return;
    } else if (wh.meta_raw_size) {
        if (wh.meta_comp_size != wh.meta_raw_size) return;
        memcpy(meta_dst, meta_src, wh.meta_raw_size);
    }

    const u8* mp = meta_dst;
    const u8* mend = meta_dst + wh.meta_raw_size;
    const u32 N = wh.n_entries;
    const bool nl_delim = (wh.flags & DCF_NL_DELIM) != 0;

    struct EntryMeta { u32 func, lc, rc, tl; };
    EntryMeta stack_em[256];
    EntryMeta* em = N <= 256 ? stack_em : (EntryMeta*)malloc((size_t)N * sizeof(EntryMeta));
    if (!em) return;

    u64 total_lines = 0, total_refs = 0;
    u32 prev_func = 0;
    bool ok = true;
    for (u32 e = 0; e < N; ++e) {
        u32 fcode = 0, lc = 0, rc = 0, tl = 0;
        if (!get_varint(mp, mend, &fcode) || !get_varint(mp, mend, &lc) || !get_varint(mp, mend, &rc)) { ok = false; break; }
        if (!nl_delim && !get_varint(mp, mend, &tl)) { ok = false; break; }
        prev_func += (u32)zigzag_dec(fcode);
        em[e] = EntryMeta{ prev_func, lc, rc, tl };
        total_lines += lc;
        total_refs += rc;
    }

    const u8* rva_p = mp;
    const u8* llen_p = nullptr;
    if (ok && !nl_delim) {
        const u8* sp = mp;
        for (u64 i = 0; i < total_lines; ++i) {
            u32 dummy;
            if (!get_varint(sp, mend, &dummy)) { ok = false; break; }
        }
        for (u64 i = 0; ok && i < total_refs; ++i) {
            u32 dummy;
            if (!get_varint(sp, mend, &dummy)) { ok = false; break; }
        }
        llen_p = sp;
    }

    const u8* tp = raw_buf->data;
    const u8* tend = raw_buf->data + wh.text_raw_size;
    u32 rva_entry = 0;
    u32 llen_entry = 0;
    Rva prev_lo = 0;

    for (u32 e = 0; ok && e < N; ++e) {
        const u32 f = em[e].func;
        const u32 lc = em[e].lc;
        const u8* entry_tp = tp;
        u32 entry_len = 0;

        if (nl_delim) {
            const u8* scan = tp;
            for (u32 i = 0; i < lc; ++i) {
                const u8* nl = (const u8*)memchr(scan, '\n', (size_t)(tend - scan));
                if (!nl) { ok = false; break; }
                scan = nl + 1;
            }
            if (!ok) break;
            entry_len = (u32)(scan - entry_tp);
            tp = scan;
        } else {
            entry_len = em[e].tl;
            if ((u64)entry_len > (u64)(tend - tp)) { ok = false; break; }
            tp += entry_len;
        }

        if (f >= ts->count || ts->slots[f].chunk_id != cid || ts->slots[f].slot_ref != e || !lc || !entry_len) continue;
        if (!find_has_anchor(q, (const char*)entry_tp, entry_len)) continue;

        // Catch up RVA delta stream (and line-length stream for !nl_delim) to entry `e`.
        while (rva_entry < e) {
            const u32 skip_lc = em[rva_entry].lc;
            for (u32 i = 0; i < skip_lc; ++i) {
                u32 code = 0;
                if (!get_varint(rva_p, mend, &code)) { ok = false; break; }
                if (code != 0) prev_lo += (Rva)zigzag_dec(code - 1u);
            }
            if (!ok) break;
            ++rva_entry;
        }
        if (!ok) break;

        if (nl_delim) {
            const u8* scan = entry_tp;
            for (u32 i = 0; i < lc; ++i) {
                const u8* nl = (const u8*)memchr(scan, '\n', (size_t)(tend - scan));
                const u32 l = (u32)(nl - scan);
                u32 code = 0;
                if (!get_varint(rva_p, mend, &code)) { ok = false; break; }
                Rva lo = RVA_NONE;
                if (code != 0) {
                    prev_lo += (Rva)zigzag_dec(code - 1u);
                    lo = prev_lo;
                }
                if (l && find_in_line(q, (const char*)scan, l)) {
                    if (out->count < cap) vec_push(out, DcTextScanHit{ f, i, lo });
                    else if (more) ++(*more);
                }
                scan = nl + 1;
            }
            ++rva_entry;
        } else {
            while (llen_entry < e) {
                const u32 skip_lc = em[llen_entry].lc;
                for (u32 i = 0; i < skip_lc; ++i) {
                    u32 dummy = 0;
                    if (!get_varint(llen_p, mend, &dummy)) { ok = false; break; }
                }
                if (!ok) break;
                ++llen_entry;
            }
            if (!ok) break;
            const u8* scan = entry_tp;
            for (u32 i = 0; i < lc; ++i) {
                u32 code = 0, l = 0;
                if (!get_varint(rva_p, mend, &code) || !get_varint(llen_p, mend, &l)) { ok = false; break; }
                Rva lo = RVA_NONE;
                if (code != 0) {
                    prev_lo += (Rva)zigzag_dec(code - 1u);
                    lo = prev_lo;
                }
                if (l && find_in_line(q, (const char*)scan, l)) {
                    if (out->count < cap) vec_push(out, DcTextScanHit{ f, i, lo });
                    else if (more) ++(*more);
                }
                scan += l;
            }
            ++rva_entry;
            ++llen_entry;
        }
    }

    if (em != stack_em) free(em);
}
