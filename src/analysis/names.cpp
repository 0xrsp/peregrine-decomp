#include "analysis/names.h"
#include "analysis/crypto.h"
#include "core/jobs.h"
#include "core/sort.h"
#include "sig/sig.h"
#include <stdlib.h>
#include <string.h>

static u32 lower_char(u32 c) { return c >= 'A' && c <= 'Z' ? c + 32 : c; }

// Appends text + NUL and a lowercase copy + NUL to the pool (space reserved by the caller).
static void pool_put(NameIndex* x, const char* text, size_t len, u32* orig, u32* lower) {
    *orig = x->pool.count;
    memcpy(x->pool.data + x->pool.count, text, len);
    x->pool.count += (u32)len;
    x->pool.data[x->pool.count++] = 0;
    *lower = x->pool.count;
    for (size_t i = 0; i < len; ++i) x->pool.data[x->pool.count++] = (char)lower_char((u8)text[i]);
    x->pool.data[x->pool.count++] = 0;
}

static void add(NameIndex* x, Rva rva, u8 kind, const char* text, const char* raw = nullptr) {
    if (!text || !text[0]) return;
    if (raw && (!raw[0] || !strcmp(raw, text))) raw = nullptr;
    size_t len = strlen(text), raw_len = raw ? strlen(raw) : 0;
    if (len > 0xFFFF) len = 0xFFFF;
    if (raw_len > 0xFFFF) raw_len = 0xFFFF;
    NameEntry* e = vec_push(&x->entries);
    if (!e || !vec_reserve(&x->pool, x->pool.count + (u32)(len + raw_len) * 2 + 4)) {
        if (e) --x->entries.count;
        return;
    }
    e->rva = rva;
    e->kind = kind;
    e->len = (u16)len;
    pool_put(x, text, len, &e->text, &e->lower);
    e->raw = e->raw_lower = NAME_NO_RAW;
    e->raw_len = 0;
    if (raw) {
        e->raw_len = (u16)raw_len;
        pool_put(x, raw, raw_len, &e->raw, &e->raw_lower);
    }
}

void names_build(NameIndex* x, const Analysis* a) {
    x->entries.count = 0;
    x->pool.count = 0;
    const Program* p = a->prog;
    for (u32 i = 0; i < p->sym_count; ++i) {
        const Symbol& s = p->syms[i];
        add(x, s.rva, s.kind == SYM_EXPORT ? NAME_EXPORT : s.kind == SYM_IMPORT ? NAME_IMPORT : (s.kind == SYM_PDB || s.kind == SYM_DEBUG) ? NAME_FUNC : NAME_ENTRY,
            s.display, s.name);
    }
    char buf[256];
    for (u32 f = 0; f < a->func_count; ++f) {
        const Func& fn = a->funcs[f];
        if (program_symbol_at(p, fn.start)) continue;          // already listed as export / entry
        const SigHit* sig = (fn.flags & FN_SIG) ? an_sig_at(a, fn.start) : nullptr;     // library signature: raw name too
        add(x, fn.start, fn.name ? NAME_FUNC : NAME_SUB, an_func_name(a, f, buf, sizeof(buf)), sig ? sig->name : nullptr);
    }
    for (u32 s = 0; s < p->img.seg_count; ++s) add(x, p->img.segs[s].rva, NAME_SEGMENT, seg_display_name(&p->img.segs[s]));
    for (u32 s = 0; s < a->string_count; ++s) add(x, a->strings[s].rva, NAME_STRING, an_name_at(a, a->strings[s].rva, buf, sizeof(buf)));
    for (u32 c = 0; c < a->crypto_count; ++c)
        if (a->crypto[c].kind == CRYPTO_DATA && !program_symbol_at(p, a->crypto[c].rva)) add(x, a->crypto[c].rva, NAME_CRYPTO, a->crypto[c].name);
}

void names_add(NameIndex* x, Rva rva, u8 kind, const char* text) {
    add(x, rva, kind, text);
}

void names_free(NameIndex* x) {
    vec_free(&x->entries);
    vec_free(&x->pool);
    vec_free(&x->scratch);
}

const char* name_kind_label(u8 kind) {
    static const char* const labels[NAME_KIND_COUNT] = { "entry", "export", "function", "import", "segment", "function", "string", "user", "crypto" };
    return kind < NAME_KIND_COUNT ? labels[kind] : "?";
}

static bool word_start(const char* text, u32 pos) {
    if (pos == 0) return true;
    const char prev = text[pos - 1], c = text[pos];
    if (strchr("_!:@?.$ ", prev)) return true;
    return c >= 'A' && c <= 'Z' && prev >= 'a' && prev <= 'z';     // camelCase hump
}

// 0 exact, 1 prefix, 2 word start, 3 substring, 4 no match.
static u32 text_score(const NameIndex* x, u32 text_off, u32 lower_off, u32 len, const char* q, u32 qlen) {
    if (qlen > len) return 4;
    const char* lower = x->pool.data + lower_off;
    const char* hit = strstr(lower, q);
    if (!hit) return 4;
    if (hit == lower) return qlen == len ? 0 : 1;
    const char* text = x->pool.data + text_off;
    for (; hit; hit = strstr(hit + 1, q))
        if (word_start(text, (u32)(hit - lower))) return 2;
    return 3;
}

// Best of the display name and the raw (mangled) name.
static u32 match_score(const NameIndex* x, const NameEntry& e, const char* q, u32 qlen) {
    u32 s = text_score(x, e.text, e.lower, e.len, q, qlen);
    if (s > 0 && e.raw != NAME_NO_RAW) {
        const u32 r = text_score(x, e.raw, e.raw_lower, e.raw_len, q, qlen);
        if (r < s) s = r;
    }
    return s;
}

u32 names_match(NameIndex* x, const char* query, u32* out, u32 max) {
    while (*query == ' ') ++query;
    if (query[0] == '0' && (query[1] == 'x' || query[1] == 'X')) query += 2;
    char q[256];
    u32 qlen = 0;
    for (; query[qlen] && query[qlen] != ' ' && qlen + 1 < sizeof(q); ++qlen) q[qlen] = (char)lower_char((u8)query[qlen]);
    q[qlen] = 0;
    if (!qlen) return 0;

    // Key: score | kind | length | entry index, so one radix sort gives the ranking.
    x->scratch.count = 0;
    const u32 count = x->entries.count;
    const u32 threads = job_threads(16);
    constexpr u32 BLOCK = 2048;
    if (threads > 1 && count >= BLOCK * 2) {
        const u32 nblocks = (count + BLOCK - 1) / BLOCK;
        Vec<u64>* parts = (Vec<u64>*)calloc(nblocks, sizeof(Vec<u64>));
        if (parts) {
            job_for(nblocks, 1, threads, [&](u32 lo_b, u32 hi_b) {
                for (u32 bk = lo_b; bk < hi_b; ++bk) {
                    const u32 ilo = bk * BLOCK;
                    const u32 ihi = count - ilo < BLOCK ? count : ilo + BLOCK;
                    Vec<u64>& dst = parts[bk];
                    for (u32 i = ilo; i < ihi; ++i) {
                        const NameEntry& e = x->entries.data[i];
                        const u32 score = match_score(x, e, q, qlen);
                        if (score > 3) continue;
                        vec_push(&dst, ((u64)score << 56) | ((u64)e.kind << 48) | ((u64)e.len << 32) | i);
                    }
                }
            });
            u32 total = 0;
            for (u32 bk = 0; bk < nblocks; ++bk) total += parts[bk].count;
            if (vec_reserve(&x->scratch, total)) {
                for (u32 bk = 0; bk < nblocks; ++bk) {
                    if (parts[bk].count) {
                        memcpy(x->scratch.data + x->scratch.count, parts[bk].data, (size_t)parts[bk].count * sizeof(u64));
                        x->scratch.count += parts[bk].count;
                    }
                    vec_free(&parts[bk]);
                }
            } else {
                for (u32 bk = 0; bk < nblocks; ++bk) vec_free(&parts[bk]);
            }
            free(parts);
        }
    } else {
        for (u32 i = 0; i < count; ++i) {
            const NameEntry& e = x->entries.data[i];
            const u32 score = match_score(x, e, q, qlen);
            if (score > 3) continue;
            vec_push(&x->scratch, ((u64)score << 56) | ((u64)e.kind << 48) | ((u64)e.len << 32) | i);
        }
    }
    const u32 n = x->scratch.count;
    u64* tmp = (u64*)malloc((size_t)(n ? n : 1) * sizeof(u64));
    if (tmp) radix_sort(x->scratch.data, tmp, n, [](u64 k) { return k; });
    free(tmp);
    for (u32 i = 0; i < n && i < max; ++i) out[i] = (u32)x->scratch.data[i];
    return n;
}
