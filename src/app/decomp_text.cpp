#include "app/decomp_text.h"
#include "core/lz4.h"
#include <stdlib.h>
#include <string.h>

namespace {

struct DcTextHdr {
    u32 line_count;
    u32 ref_count;
    u32 text_len;
};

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

void cache_invalidate_chunk(DcTextCache* cache, const DcTextStore* ts, u32 chunk_id, u32 gen) {
    if (!cache) return;
    for (DcTextCacheSlot& s : cache->slots)
        if (s.store == ts && s.chunk_id == chunk_id && s.chunk_gen == gen) s.store = nullptr;
}

void reset_open_buf(DcTextStore* ts) {
    if (ts->open_buf.count) {
        ts->stored_bytes -= ts->open_buf.count;
        ts->raw_bytes -= ts->open_buf.count;
        ts->open_buf.count = 0;
    }
    ts->open_funcs.count = 0;
    ts->open_live = 0;
}

// Lossless in-place delta filter for `lines[]` and `refs[]` before LZ4 compression.
// Uses bit 31 of line length (`lines[i].off`) to mark `RVA_NONE` without sentinel collision.
void delta_encode_chunk(u8* raw, u32 raw_size) {
    u32 pos = 0;
    while (pos + sizeof(DcTextHdr) <= raw_size) {
        const DcTextHdr* h = (const DcTextHdr*)(raw + pos);
        const u64 esz = entry_raw_size(h->line_count, h->ref_count, h->text_len);
        if (pos + esz > raw_size) break;
        DcPoolLine* ln = (DcPoolLine*)(raw + pos + sizeof(DcTextHdr));
        Rva* rf = (Rva*)(ln + h->line_count + 1);
        Rva prev_lo = 0;
        for (u32 i = 0; i < h->line_count; ++i) {
            const u32 len = ln[i + 1].off - ln[i].off;
            if (ln[i].lo == RVA_NONE) {
                ln[i].off = len | 0x80000000u;
                ln[i].lo = 0;
            } else {
                ln[i].off = len;
                const Rva cur = ln[i].lo;
                ln[i].lo = cur - prev_lo;
                prev_lo = cur;
            }
        }
        ln[h->line_count].off = 0;
        ln[h->line_count].lo = 0;
        Rva prev_ref = 0;
        for (u32 i = 0; i < h->ref_count; ++i) {
            const Rva cur = rf[i];
            rf[i] = cur - prev_ref;
            prev_ref = cur;
        }
        pos += (u32)esz;
    }
}

void delta_decode_chunk(u8* raw, u32 raw_size) {
    u32 pos = 0;
    while (pos + sizeof(DcTextHdr) <= raw_size) {
        const DcTextHdr* h = (const DcTextHdr*)(raw + pos);
        const u64 esz = entry_raw_size(h->line_count, h->ref_count, h->text_len);
        if (pos + esz > raw_size) break;
        DcPoolLine* ln = (DcPoolLine*)(raw + pos + sizeof(DcTextHdr));
        Rva* rf = (Rva*)(ln + h->line_count + 1);
        u32 acc_off = 0;
        Rva prev_lo = 0;
        for (u32 i = 0; i < h->line_count; ++i) {
            const bool no_rva = (ln[i].off & 0x80000000u) != 0;
            const u32 len = ln[i].off & 0x7FFFFFFFu;
            ln[i].off = acc_off;
            acc_off += len;
            if (no_rva) {
                ln[i].lo = RVA_NONE;
            } else {
                prev_lo += ln[i].lo;
                ln[i].lo = prev_lo;
            }
        }
        ln[h->line_count].off = acc_off;
        ln[h->line_count].lo = RVA_NONE;
        Rva prev_ref = 0;
        for (u32 i = 0; i < h->ref_count; ++i) {
            prev_ref += rf[i];
            rf[i] = prev_ref;
        }
        pos += (u32)esz;
    }
}

}  // namespace

bool dc_text_store_init(DcTextStore* ts, u32 func_count) {
    *ts = {};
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
        ts->chunks.data[i].data = nullptr;
    }
    ts->chunks.count = 0;
    vec_free(&ts->open_buf);
    vec_free(&ts->open_funcs);
    ts->open_live = 0;
    ts->stored_bytes = 0;
    ts->raw_bytes = 0;
    if (ts->slots) {
        for (u32 i = 0; i < ts->count; ++i) ts->slots[i] = { DC_TEXT_CHUNK_NONE, 0, 0, 0, 0, 0 };
    }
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
    if (!cache || !ts) return;
    for (DcTextCacheSlot& s : cache->slots)
        if (s.store == ts) s.store = nullptr;
}

void dc_text_cache_free(DcTextCache* cache) {
    if (!cache) return;
    for (DcTextCacheSlot& s : cache->slots) {
        vec_free(&s.raw);
        s = {};
    }
    cache->clock = 0;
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
    auto put = [&](const char* s) {
        const u32 n = (u32)strlen(s);
        if (!n) return;
        if (!vec_reserve(text, text->count + n)) return;
        memcpy(text->data + text->count, s, n);
        text->count += n;
    };
    for (u32 i = 0; i < o->lines.count; ++i) {
        const DecompLine& ln = o->lines.data[i];
        vec_push(lines, DcPoolLine{ text->count, ln.lo });
        for (u32 k = ln.first_tok; k < ln.first_tok + ln.tok_count && k < o->toks.count; ++k) {
            const DcTok& t = o->toks.data[k];
            if (t.kind == DTK_NEWLINE) break;
            const char* s = decomp_tok_text(o, &t);
            if (tok_names_address(t)) {
                vec_push(refs, (Rva)t.ref);
                if (const char* n = db ? db_user_name(db, t.ref) : nullptr) s = n;
            }
            put(s);
        }
        const char* c = db && ln.lo != RVA_NONE && ln.lo != start ? db_comment_at(db, ln.lo, CMT_DECOMP) : nullptr;
        for (u32 k = i > 256 ? i - 256 : 0; c && k < i; ++k)
            if (o->lines.data[k].lo == ln.lo) c = nullptr;
        if (!c) continue;
        put("  // ");
        put(c);
    }
    vec_push(lines, DcPoolLine{ text->count, RVA_NONE });
}

void dc_text_seal(DcTextStore* ts, Vec<u8>* comp_scratch) {
    if (!ts || !ts->open_buf.count) return;
    if (!ts->open_live) {
        reset_open_buf(ts);
        return;
    }

    const u32 raw_size = ts->open_buf.count;
    u32 comp_len = 0;
    if (comp_scratch && raw_size > 16 && (u64)raw_size * 2ull < 0x7FFFFFFFull && vec_reserve(comp_scratch, raw_size * 2)) {
        // Scratch layout: [0, raw_size) = delta-filtered copy, [raw_size, 2 * raw_size) = LZ4 output.
        u8* filtered = comp_scratch->data;
        u8* comp_dst = comp_scratch->data + raw_size;
        memcpy(filtered, ts->open_buf.data, raw_size);
        delta_encode_chunk(filtered, raw_size);
        comp_len = lz4_compress(filtered, raw_size, comp_dst, raw_size - 1);
    }

    const bool use_comp = comp_len > 0 && comp_len < raw_size;
    const u32 stored_size = use_comp ? comp_len : raw_size;
    u8* buf = (u8*)malloc(stored_size);
    if (!buf) return;                           // leave in open_buf rather than losing data
    memcpy(buf, use_comp ? comp_scratch->data + raw_size : ts->open_buf.data, stored_size);

    // Reuse an empty chunk slot if one exists, else append.
    u32 chunk_id = NONE;
    for (u32 i = 0; i < ts->chunks.count; ++i) {
        if (!ts->chunks.data[i].data) { chunk_id = i; break; }
    }
    if (chunk_id == NONE) {
        if (!vec_push(&ts->chunks, DcTextChunk{})) {
            free(buf);
            return;
        }
        chunk_id = ts->chunks.count - 1;
    }

    u32 live = 0;
    for (u32 i = 0; i < ts->open_funcs.count; ++i) {
        const u32 f = ts->open_funcs.data[i];
        if (f < ts->count && ts->slots[f].chunk_id == DC_TEXT_CHUNK_OPEN) {
            ts->slots[f].chunk_id = chunk_id;
            ++live;
        }
    }

    if (!live) {
        free(buf);
        reset_open_buf(ts);
        return;
    }

    DcTextChunk& ch = ts->chunks.data[chunk_id];
    ch.data = buf;
    ch.stored_size = stored_size;
    ch.raw_size = raw_size;
    ch.live_count = live;
    ch.gen = ++ts->next_gen;
    ch.compressed = use_comp ? 1 : 0;

    // `raw_bytes` already accounted for `raw_size`; adjust `stored_bytes` from raw_size to stored_size.
    ts->stored_bytes = ts->stored_bytes - raw_size + stored_size;
    ts->open_buf.count = 0;
    ts->open_funcs.count = 0;
    ts->open_live = 0;
}

void dc_text_drop(DcTextStore* ts, u32 func, DcTextCache* cache) {
    if (!ts || !ts->slots || func >= ts->count) return;
    DcTextSlot& sl = ts->slots[func];
    const u32 cid = sl.chunk_id;
    if (cid == DC_TEXT_CHUNK_NONE) return;
    sl = { DC_TEXT_CHUNK_NONE, 0, 0, 0, 0, 0 };

    if (cid == DC_TEXT_CHUNK_OPEN) {
        if (ts->open_live) --ts->open_live;
        if (!ts->open_live) reset_open_buf(ts);
        return;
    }
    if (cid >= ts->chunks.count) return;
    DcTextChunk& ch = ts->chunks.data[cid];
    if (ch.live_count) --ch.live_count;
    if (!ch.live_count && ch.data) {
        cache_invalidate_chunk(cache, ts, cid, ch.gen);
        free(ch.data);
        ch.data = nullptr;
        ts->stored_bytes -= ch.stored_size;
        ts->raw_bytes -= ch.raw_size;
        ch.stored_size = ch.raw_size = 0;
        ch.gen = ++ts->next_gen;
    }
}

bool dc_text_install(DcTextStore* ts, u32 func, const Vec<DcPoolLine>& lines, const Vec<Rva>& refs,
                     const Vec<char>& text, u32 sig, DcTextCache* cache, Vec<u8>* comp_scratch) {
    if (!ts || !ts->slots || func >= ts->count) return false;
    dc_text_drop(ts, func, cache);
    if (!lines.count) return false;

    const u32 line_count = lines.count - 1;
    const u64 need = entry_raw_size(line_count, refs.count, text.count);
    if (need >= 0x7FFFFFFFull) return false;

    // Seal existing open staging buffer before adding if it would push past target chunk size.
    if (ts->open_buf.count > 0 && (u64)ts->open_buf.count + need > DC_TEXT_CHUNK_RAW) {
        dc_text_seal(ts, comp_scratch);
    }

    const u32 off = ts->open_buf.count;
    if (!vec_reserve(&ts->open_buf, off + (u32)need)) return false;

    u8* dst = ts->open_buf.data + off;
    const DcTextHdr hdr = { line_count, refs.count, text.count };
    const size_t lbytes = (size_t)lines.count * sizeof(DcPoolLine);
    const size_t rbytes = (size_t)refs.count * sizeof(Rva);
    memcpy(dst, &hdr, sizeof(hdr));
    memcpy(dst + sizeof(hdr), lines.data, lbytes);
    if (rbytes) memcpy(dst + sizeof(hdr) + lbytes, refs.data, rbytes);
    if (text.count) memcpy(dst + sizeof(hdr) + lbytes + rbytes, text.data, text.count);
    const size_t used = sizeof(hdr) + lbytes + rbytes + text.count;
    if ((size_t)need > used) memset(dst + used, 0, (size_t)need - used);

    if (!vec_push(&ts->open_funcs, func)) return false;
    ts->open_buf.count = off + (u32)need;
    ++ts->open_live;
    ts->stored_bytes += need;
    ts->raw_bytes += need;

    ts->slots[func] = DcTextSlot{ DC_TEXT_CHUNK_OPEN, off, text.count, line_count, refs.count, sig };

    if (ts->open_buf.count >= DC_TEXT_CHUNK_RAW) {
        dc_text_seal(ts, comp_scratch);
    }
    return true;
}

bool dc_text_get(const DcTextStore* ts, u32 func, DcTextCache* cache, const DcPoolLine** lines, u32* line_count,
                 const char** text, const Rva** refs, u32* ref_count) {
    if (!ts || !ts->slots || func >= ts->count) return false;
    const DcTextSlot& sl = ts->slots[func];
    if (sl.chunk_id == DC_TEXT_CHUNK_NONE) return false;

    const u8* base = nullptr;
    if (sl.chunk_id == DC_TEXT_CHUNK_OPEN) {
        if (sl.chunk_off + sizeof(DcTextHdr) > ts->open_buf.count) return false;
        base = ts->open_buf.data + sl.chunk_off;
    } else {
        if (sl.chunk_id >= ts->chunks.count) return false;
        const DcTextChunk& ch = ts->chunks.data[sl.chunk_id];
        if (!ch.data || sl.chunk_off + sizeof(DcTextHdr) > ch.raw_size) return false;
        if (!ch.compressed) {
            base = ch.data + sl.chunk_off;
        } else {
            if (!cache) return false;
            DcTextCacheSlot* hit = nullptr;
            DcTextCacheSlot* lru = &cache->slots[0];
            for (DcTextCacheSlot& s : cache->slots) {
                if (s.store == ts && s.chunk_id == sl.chunk_id && s.chunk_gen == ch.gen) {
                    hit = &s;
                    break;
                }
                if (!s.store) {
                    lru = &s;
                } else if (lru->store && s.stamp < lru->stamp) {
                    lru = &s;
                }
            }
            if (hit) {
                hit->stamp = ++cache->clock;
                base = hit->raw.data + sl.chunk_off;
            } else {
                if (!vec_reserve(&lru->raw, ch.raw_size)) return false;
                if (!lz4_decompress(ch.data, ch.stored_size, lru->raw.data, ch.raw_size)) return false;
                delta_decode_chunk(lru->raw.data, ch.raw_size);
                lru->raw.count = ch.raw_size;
                lru->store = ts;
                lru->chunk_id = sl.chunk_id;
                lru->chunk_gen = ch.gen;
                lru->stamp = ++cache->clock;
                base = lru->raw.data + sl.chunk_off;
            }
        }
    }

    const DcPoolLine* ln = (const DcPoolLine*)(base + sizeof(DcTextHdr));
    const Rva* rf = (const Rva*)(ln + sl.line_count + 1);
    const char* tx = (const char*)(rf + sl.ref_count);
    if (lines) *lines = ln;
    if (line_count) *line_count = sl.line_count;
    if (refs) *refs = rf;
    if (ref_count) *ref_count = sl.ref_count;
    if (text) *text = tx;
    return true;
}
