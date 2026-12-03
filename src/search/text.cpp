// Text search: a query becomes a masked byte pattern (ASCII letters fold through mask 0xDF), so it runs on the
// same scanner as byte patterns. Analysis strings are searched on their decoded text.
#include "search/internal.h"
#include "core/jobs.h"
#include <atomic>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// Next code point of UTF-8 text (invalid bytes come back as themselves).
static u32 utf8_next(const u8** s) {
    const u8* p = *s;
    u32 c = *p++;
    u32 extra = c >= 0xF0 && c < 0xF8 ? 3 : c >= 0xE0 ? 2 : c >= 0xC0 ? 1 : 0;
    if (c >= 0xF8) extra = 0;
    u32 cp = extra == 3 ? c & 7 : extra == 2 ? c & 15 : extra == 1 ? c & 31 : c;
    for (u32 i = 0; i < extra; ++i) {
        if ((p[i] & 0xC0) != 0x80) { *s = *s + 1; return c; }
        cp = cp << 6 | (p[i] & 0x3F);
    }
    *s = p + extra;
    return cp;
}

static bool is_alpha(u32 c) { return (c | 0x20) >= 'a' && (c | 0x20) <= 'z'; }

static bool put(BytePattern* p, u8 v, u8 m, char* err, u32 err_cap) {
    if (p->len >= PATTERN_MAX) {
        snprintf(err, err_cap, "text longer than the %u byte pattern limit", PATTERN_MAX);
        return false;
    }
    p->value[p->len] = v & m;
    p->mask[p->len++] = m;
    return true;
}

bool text_pattern(BytePattern* p, const char* text, u8 enc, u8 flags, char* err, u32 err_cap) {
    memset(p, 0, sizeof(*p));
    const bool icase = flags & TEXT_ICASE;
    const u8* s = (const u8*)text;
    if (enc == TEXT_ASCII) {
        for (; *s; ++s)
            if (!put(p, *s, icase && is_alpha(*s) ? 0xDF : 0xFF, err, err_cap)) return false;
    } else {
        while (*s) {
            u32 cp = utf8_next(&s);
            u16 units[2];
            u32 nu = 1;
            if (cp >= 0x10000 && cp <= 0x10FFFF) {
                cp -= 0x10000;
                units[0] = (u16)(0xD800 + (cp >> 10));
                units[1] = (u16)(0xDC00 + (cp & 0x3FF));
                nu = 2;
            } else {
                units[0] = (u16)cp;
            }
            for (u32 i = 0; i < nu; ++i) {
                const u16 u = units[i];
                if (!put(p, (u8)u, icase && is_alpha(u) ? 0xDF : 0xFF, err, err_cap)) return false;
                if (!put(p, (u8)(u >> 8), 0xFF, err, err_cap)) return false;
            }
        }
    }
    if (!p->len) { snprintf(err, err_cap, "empty text"); return false; }
    return true;
}

bool search_text(const Program* prog, const char* text, u8 enc, u8 flags, const SearchOpts* o, SearchResult* r,
                 char* err, u32 err_cap) {
    if (enc != TEXT_UTF16 && enc != TEXT_BOTH) enc = TEXT_ASCII;
    if (enc != TEXT_BOTH) {
        BytePattern pat;
        if (!text_pattern(&pat, text, enc, flags, err, err_cap)) return false;
        search_bytes(prog, &pat, o, r);
        for (u32 i = 0; i < r->hits.count; ++i) r->hits.data[i].kind = enc == TEXT_ASCII ? HIT_ASCII : HIT_UTF16;
        return true;
    }
    // Both encodings: two capped searches merged by address; the cursor resumes at the first unreported hit.
    BytePattern pa, pu;
    if (!text_pattern(&pa, text, TEXT_ASCII, flags, err, err_cap) || !text_pattern(&pu, text, TEXT_UTF16, flags, err, err_cap))
        return false;
    SearchResult ra = {}, ru = {};
    search_bytes(prog, &pa, o, &ra);
    search_bytes(prog, &pu, o, &ru);
    HitSink sink = sink_begin(r, o);
    u32 i = 0, j = 0;
    while (i < ra.hits.count || j < ru.hits.count) {
        const bool take_a = j >= ru.hits.count || (i < ra.hits.count && ra.hits.data[i].rva <= ru.hits.data[j].rva);
        SearchHit h = take_a ? ra.hits.data[i++] : ru.hits.data[j++];
        if (!sink_add(&sink, h.rva, h.len, 0, take_a ? HIT_ASCII : HIT_UTF16, h.rva)) break;
    }
    if (!sink.full) {
        // One side may have been capped: resume where the earlier of the two stopped.
        u32 next = ra.next < ru.next ? ra.next : ru.next;
        r->next = next;
    }
    search_result_free(&ra);
    search_result_free(&ru);
    return true;
}

// Decoded UTF-8 text of an analysis string into `out` (bounds-checked against the image).
static void string_utf8(const Analysis* a, const StrLit& s, Vec<char>* out) {
    out->count = 0;
    const Image* img = &a->prog->img;
    const u32 unit = s.enc == STR_UTF16 ? 2 : 1;
    u64 n = s.len;
    if (s.rva >= img->mem_size) return;
    const u64 room = (img->mem_size - s.rva) / unit;
    if (n > room) n = room;
    if (!vec_reserve(out, (u32)n * 3 + 1)) return;
    const u8* p = img->mem + s.rva;
    for (u64 i = 0; i < n; ++i) {
        u32 c = unit == 2 ? (u32)(p[i * 2] | p[i * 2 + 1] << 8) : p[i];
        char* d = out->data + out->count;
        if (c < 0x80) { d[0] = (char)c; out->count += 1; }
        else if (c < 0x800) { d[0] = (char)(0xC0 | c >> 6); d[1] = (char)(0x80 | (c & 63)); out->count += 2; }
        else { d[0] = (char)(0xE0 | c >> 12); d[1] = (char)(0x80 | ((c >> 6) & 63)); d[2] = (char)(0x80 | (c & 63)); out->count += 3; }
    }
    out->data[out->count] = 0;
}

static void lower_ascii(char* s, u32 n) {
    for (u32 i = 0; i < n; ++i)
        if (s[i] >= 'A' && s[i] <= 'Z') s[i] += 32;
}

static bool match_string_entry(const Analysis* a, const StrLit& s, u8 mode, u8 flags, const Regex* re, RegexScratch* scratch,
                               const char* needle, Vec<char>* text) {
    const Image* img = &a->prog->img;
    if (s.rva >= img->mem_size) return false;
    // Fast path for pure ASCII strings (no UTF-8 conversion needed when bytes < 0x80).
    if (s.enc == STR_ASCII) {
        const u64 room = img->mem_size - s.rva;
        const u32 n = (u32)(s.len < room ? s.len : room);
        if (!n) return false;
        const u8* p = img->mem + s.rva;
        bool ascii = true;
        for (u32 k = 0; k < n; ++k)
            if (p[k] >= 0x80) { ascii = false; break; }
        if (ascii) {
            if (mode == STRM_REGEX) return regex_find(re, scratch, (const char*)p, n);
            char sbuf[512];
            char* dst = sbuf;
            if (n + 1 > sizeof(sbuf)) {
                if (!vec_reserve(text, n + 1)) return false;
                dst = text->data;
            }
            if (flags & TEXT_ICASE) {
                for (u32 k = 0; k < n; ++k) {
                    const u8 c = p[k];
                    dst[k] = (c >= 'A' && c <= 'Z') ? (char)(c + 32) : (char)c;
                }
            } else {
                memcpy(dst, p, n);
            }
            dst[n] = 0;
            return strstr(dst, needle) != nullptr;
        }
    }
    string_utf8(a, s, text);
    if (!text->count) return false;
    if (mode == STRM_REGEX) return regex_find(re, scratch, text->data, text->count);
    if (flags & TEXT_ICASE) lower_ascii(text->data, text->count);
    return strstr(text->data, needle) != nullptr;
}

bool search_strings(const Analysis* a, const char* query, u8 mode, u8 flags, const SearchOpts* o, SearchResult* r,
                    char* err, u32 err_cap) {
    Regex re = {};
    char needle[512];
    u32 nlen = 0;
    if (mode == STRM_REGEX) {
        if (!regex_compile(&re, query, (flags & ((u8)TEXT_ICASE | (u8)RE_ICASE)) ? RE_ICASE : 0, err, err_cap)) return false;
    } else {
        nlen = (u32)strlen(query);
        if (!nlen || nlen >= sizeof(needle)) {
            snprintf(err, err_cap, nlen ? "query too long" : "empty query");
            return false;
        }
        memcpy(needle, query, nlen + 1);
        if (flags & TEXT_ICASE) lower_ascii(needle, nlen);
    }
    HitSink sink = sink_begin(r, o);
    const Rva lo = search_start(o);
    u32 first = 0, hi = a->string_count;
    while (first < hi) {
        const u32 mid = (first + hi) / 2;
        if (a->strings[mid].rva < lo) first = mid + 1;
        else hi = mid;
    }
    u32 end = a->string_count;
    if (o->to != RVA_NONE) {
        u32 l = first, h = a->string_count;
        while (l < h) {
            const u32 mid = (l + h) / 2;
            if (a->strings[mid].rva < o->to) l = mid + 1;
            else h = mid;
        }
        end = l;
    }
    const u32 total = end > first ? end - first : 0;
    const u32 threads = job_threads(16);
    constexpr u32 BLOCK = 1024;
    if (threads > 1 && total >= BLOCK * 2) {
        const u32 nblocks = (total + BLOCK - 1) / BLOCK;
        Vec<u32>* parts = (Vec<u32>*)calloc(nblocks, sizeof(Vec<u32>));
        if (parts) {
            const u32 need = sink.max < 0xFFFFFFFFu ? sink.max + 1 : 0xFFFFFFFFu;
            std::atomic<u32> cut{ nblocks };
            job_for(nblocks, 1, threads, [&](u32 lo_b, u32 hi_b) {
                RegexScratch scratch = {};
                Vec<char> text = {};
                for (u32 bk = lo_b; bk < hi_b; ++bk) {
                    if (bk >= cut.load(std::memory_order_relaxed)) break;
                    const u32 ilo = first + bk * BLOCK;
                    const u32 ihi = end - ilo < BLOCK ? end : ilo + BLOCK;
                    Vec<u32>& dst = parts[bk];
                    for (u32 i = ilo; i < ihi; ++i) {
                        const StrLit& s = a->strings[i];
                        if (!search_scope_ok(&a->prog->img, s.rva, o->scope)) continue;
                        if (match_string_entry(a, s, mode, flags, &re, &scratch, needle, &text)) {
                            vec_push(&dst, i);
                            if (dst.count >= need) {
                                u32 cur = cut.load(std::memory_order_relaxed);
                                while (bk + 1 < cur && !cut.compare_exchange_weak(cur, bk + 1, std::memory_order_relaxed)) {}
                                break;
                            }
                        }
                    }
                }
                vec_free(&text);
                regex_scratch_free(&scratch);
            });
            for (u32 bk = 0; bk < nblocks && !sink.full; ++bk)
                for (u32 k = 0; k < parts[bk].count; ++k) {
                    const u32 idx = parts[bk].data[k];
                    const StrLit& s = a->strings[idx];
                    if (!sink_add(&sink, s.rva, s.len * (s.enc == STR_UTF16 ? 2 : 1), idx, HIT_STRING, s.rva)) break;
                }
            for (u32 bk = 0; bk < nblocks; ++bk) vec_free(&parts[bk]);
            free(parts);
            regex_free(&re);
            return true;
        }
    }
    RegexScratch scratch = {};
    Vec<char> text = {};
    for (u32 i = first; i < end && !sink.full; ++i) {
        const StrLit& s = a->strings[i];
        if (!search_scope_ok(&a->prog->img, s.rva, o->scope)) continue;
        if (match_string_entry(a, s, mode, flags, &re, &scratch, needle, &text))
            sink_add(&sink, s.rva, s.len * (s.enc == STR_UTF16 ? 2 : 1), i, HIT_STRING, s.rva);
    }
    vec_free(&text);
    regex_scratch_free(&scratch);
    regex_free(&re);
    return true;
}
