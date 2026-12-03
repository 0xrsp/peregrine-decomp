// Byte pattern compiler and scanner. The scanner filters candidates with two "anchor" bytes of the pattern
// (32 positions per step with AVX2, memchr / a byte loop otherwise) and verifies the whole masked pattern.
#include "search/internal.h"
#include "core/jobs.h"
#include <atomic>
#include <intrin.h>
#include <immintrin.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void search_result_free(SearchResult* r) {
    vec_free(&r->hits);
    r->next = 0xFFFFFFFFu;
}

const char* hit_kind_name(u8 kind) {
    static const char* const names[HIT_KIND_COUNT] = { "bytes", "ascii", "utf16", "regex", "string", "scalar",
                                                        "insn", "name" };
    return kind < HIT_KIND_COUNT ? names[kind] : "?";
}

void search_ranges(const Image* img, const SearchOpts* o, Vec<ByteRange>* out) {
    out->count = 0;
    const Rva lo = search_start(o);
    const Rva hi = o->to;
    for (u32 i = 0; i < img->seg_count; ++i) {
        const Segment& s = img->segs[i];
        if (!s.vsize || s.rva >= img->mem_size) continue;
        const bool exec = (s.flags & (SEG_EXEC | SEG_CODE)) != 0;
        if ((o->scope == SCOPE_CODE && !exec) || (o->scope == SCOPE_DATA && exec)) continue;
        Rva b = s.rva;
        Rva e = s.vsize > img->mem_size - s.rva ? img->mem_size : s.rva + s.vsize;
        if (b < lo) b = lo;
        if (e > hi) e = hi;
        if (b < e) vec_push(out, ByteRange{ b, e });
    }
    // Sort (few segments: insertion sort) and merge overlapping / touching ranges.
    ByteRange* r = out->data;
    for (u32 i = 1; i < out->count; ++i) {
        const ByteRange x = r[i];
        u32 j = i;
        for (; j > 0 && r[j - 1].begin > x.begin; --j) r[j] = r[j - 1];
        r[j] = x;
    }
    u32 n = 0;
    for (u32 i = 0; i < out->count; ++i) {
        if (n && r[i].begin <= r[n - 1].end) {
            if (r[i].end > r[n - 1].end) r[n - 1].end = r[i].end;
        } else {
            r[n++] = r[i];
        }
    }
    out->count = n;
}

// ---- pattern compiler ----

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool emit(BytePattern* p, u8 value, u8 mask, char* err, u32 err_cap) {
    if (p->len >= PATTERN_MAX) {
        snprintf(err, err_cap, "pattern longer than %u bytes", PATTERN_MAX);
        return false;
    }
    p->value[p->len] = value & mask;
    p->mask[p->len] = mask;
    ++p->len;
    return true;
}

// One nibble: hex digit or '?'. Returns false if `c` is neither.
static bool nibble(char c, u8* v, u8* m) {
    if (c == '?') { *v = 0; *m = 0; return true; }
    const int h = hex_val(c);
    if (h < 0) return false;
    *v = (u8)h;
    *m = 0xF;
    return true;
}

bool pattern_compile(BytePattern* p, const char* text, char* err, u32 err_cap) {
    memset(p, 0, sizeof(*p));
    const char* s = text;
    while (*s) {
        const char c = *s;
        if (c == ' ' || c == '\t' || c == ',' || c == '\n' || c == '\r') { ++s; continue; }
        if (c == '"') {                                         // quoted text, C escapes \" \\ \n \t \0 \xHH
            ++s;
            while (*s && *s != '"') {
                u8 b = (u8)*s++;
                if (b == '\\' && *s) {
                    const char e = *s++;
                    if (e == 'n') b = '\n';
                    else if (e == 't') b = '\t';
                    else if (e == 'r') b = '\r';
                    else if (e == '0') b = 0;
                    else if (e == 'x' && hex_val(s[0]) >= 0 && hex_val(s[1]) >= 0) { b = (u8)(hex_val(s[0]) * 16 + hex_val(s[1])); s += 2; }
                    else b = (u8)e;
                }
                if (!emit(p, b, 0xFF, err, err_cap)) return false;
            }
            if (*s != '"') { snprintf(err, err_cap, "unterminated quoted text"); return false; }
            ++s;
            continue;
        }
        if ((c == 'b' || c == 'B') && (s[1] == '0' || s[1] == '1' || s[1] == 'x' || s[1] == 'X' || s[1] == '.')) {
            // bits, most significant first: exactly 8 of 0 / 1 / x / .
            u8 v = 0, m = 0;
            for (u32 i = 0; i < 8; ++i) {
                const char bc = s[1 + i];
                v <<= 1; m <<= 1;
                if (bc == '0' || bc == '1') { v |= (u8)(bc - '0'); m |= 1; }
                else if (bc != 'x' && bc != 'X' && bc != '.') {
                    snprintf(err, err_cap, "bit pattern needs 8 of 0 / 1 / x at offset %u", (u32)(s - text));
                    return false;
                }
            }
            if (!emit(p, v, m, err, err_cap)) return false;
            s += 9;
            continue;
        }
        u8 hv, hm, lv, lm;
        if (!nibble(s[0], &hv, &hm)) {
            snprintf(err, err_cap, "unexpected '%c' at offset %u", c, (u32)(s - text));
            return false;
        }
        if (s[0] == '?' && (s[1] == 0 || s[1] == ' ' || s[1] == ',' || s[1] == '\t')) {   // lone '?' = any byte
            if (!emit(p, 0, 0, err, err_cap)) return false;
            ++s;
            continue;
        }
        if (!nibble(s[1], &lv, &lm)) {
            snprintf(err, err_cap, "incomplete byte at offset %u", (u32)(s - text));
            return false;
        }
        u8 value = (u8)(hv << 4 | lv), mask = (u8)(hm << 4 | lm);
        s += 2;
        if (*s == '&') {                                        // explicit mask: XX&MM
            const int a = hex_val(s[1]), b = a >= 0 ? hex_val(s[2]) : -1;
            if (b < 0 || mask != 0xFF) {
                snprintf(err, err_cap, "bad mask at offset %u", (u32)(s - text));
                return false;
            }
            mask = (u8)(a * 16 + b);
            s += 3;
        }
        if (!emit(p, value, mask, err, err_cap)) return false;
    }
    if (!p->len) { snprintf(err, err_cap, "empty pattern"); return false; }
    bool any = false;
    for (u32 i = 0; i < p->len; ++i) any |= p->mask[i] != 0;
    if (!any) { snprintf(err, err_cap, "pattern has only wildcards"); return false; }
    return true;
}

// ---- scanner ----

// Rough commonness of byte values in x86 code / data: anchors avoid them.
static u32 byte_common(u8 b) {
    switch (b) {
        case 0x00: case 0xFF: case 0xCC: return 6;
        case 0x48: case 0x8B: case 0x89: case 0x0F: case 0x24: case 0x90: return 3;
        case 0x4C: case 0x44: case 0xE8: case 0x01: case 0x83: case 0x85: case 0xC0: return 2;
        default: return 0;
    }
}

static void pick_anchors(const BytePattern* p, u32* a0, u32* a1) {
    i32 best[2] = { -1, -1 };
    u32 pos[2] = { 0, 0 };
    for (u32 i = 0; i < p->len; ++i) {
        if (!p->mask[i]) continue;
        const i32 score = (i32)__builtin_popcount(p->mask[i]) * 4 - (i32)(p->mask[i] == 0xFF ? byte_common(p->value[i]) : 0);
        if (score > best[0]) { best[1] = best[0]; pos[1] = pos[0]; best[0] = score; pos[0] = i; }
        else if (score > best[1]) { best[1] = score; pos[1] = i; }
    }
    *a0 = pos[0];
    *a1 = best[1] >= 0 ? pos[1] : pos[0];
}

static FORCE_INLINE bool verify(const BytePattern* p, const u8* d) {
    for (u32 j = 0; j < p->len; ++j)
        if ((d[j] & p->mask[j]) != p->value[j]) return false;
    return true;
}

// Scalar scan of candidate starts [i, last] (inclusive); returns the new count.
static u32 scan_scalar_range(const BytePattern* p, const u8* data, u64 i, u64 last, u32 a0, u64* out, u32 n, u32 max) {
    const u8 m = p->mask[a0], v = p->value[a0];
    while (i <= last && n < max) {
        if (m == 0xFF) {
            const u8* hit = (const u8*)memchr(data + i + a0, v, (size_t)(last - i + 1));
            if (!hit) break;
            i = (u64)(hit - data) - a0;
        } else if ((data[i + a0] & m) != v) {
            ++i;
            continue;
        }
        if (verify(p, data + i)) out[n++] = i;
        ++i;
    }
    return n;
}

u32 pattern_scan_scalar(const BytePattern* p, const u8* data, u64 size, u64 start, u64* out, u32 max) {
    if (!p->len || size < p->len || start > size - p->len || !max) return 0;
    u32 a0, a1;
    pick_anchors(p, &a0, &a1);
    return scan_scalar_range(p, data, start, size - p->len, a0, out, 0, max);
}

TARGET_AVX2 static u32 scan_avx2(const BytePattern* p, const u8* data, u64 size, u64 start, u64* out, u32 max) {
    u32 a0, a1;
    pick_anchors(p, &a0, &a1);
    const u64 last = size - p->len;                     // last candidate start
    const u32 reach = (a0 > a1 ? a0 : a1) + 32;         // bytes read past a candidate start per step
    const __m256i v0 = _mm256_set1_epi8((char)p->value[a0]);
    const __m256i v1 = _mm256_set1_epi8((char)p->value[a1]);
    u32 n = 0;
    u64 i = start;
    auto drain = [&](u32 bits, u64 base) {
        while (bits && n < max) {
            const u64 c = base + (u64)_tzcnt_u32(bits);
            bits &= bits - 1;
            if (c <= last && verify(p, data + c)) out[n++] = c;
        }
    };
    if (p->mask[a0] == 0xFF && p->mask[a1] == 0xFF) {
        if (a0 == a1) {
            while (n < max && i + reach + 32 <= size) {
                const __m256i e0 = _mm256_cmpeq_epi8(_mm256_loadu_si256((const __m256i*)(data + i + a0)), v0);
                const __m256i e1 = _mm256_cmpeq_epi8(_mm256_loadu_si256((const __m256i*)(data + i + 32 + a0)), v0);
                if (!_mm256_testz_si256(_mm256_or_si256(e0, e1), _mm256_set1_epi8(-1))) {
                    drain((u32)_mm256_movemask_epi8(e0), i);
                    drain((u32)_mm256_movemask_epi8(e1), i + 32);
                }
                i += 64;
            }
            while (n < max && i + reach <= size) {
                const __m256i e0 = _mm256_cmpeq_epi8(_mm256_loadu_si256((const __m256i*)(data + i + a0)), v0);
                const u32 bits = (u32)_mm256_movemask_epi8(e0);
                if (bits) drain(bits, i);
                i += 32;
            }
        } else {
            while (n < max && i + reach + 32 <= size) {
                const __m256i e0 = _mm256_and_si256(
                    _mm256_cmpeq_epi8(_mm256_loadu_si256((const __m256i*)(data + i + a0)), v0),
                    _mm256_cmpeq_epi8(_mm256_loadu_si256((const __m256i*)(data + i + a1)), v1));
                const __m256i e1 = _mm256_and_si256(
                    _mm256_cmpeq_epi8(_mm256_loadu_si256((const __m256i*)(data + i + 32 + a0)), v0),
                    _mm256_cmpeq_epi8(_mm256_loadu_si256((const __m256i*)(data + i + 32 + a1)), v1));
                const __m256i any = _mm256_or_si256(e0, e1);
                if (!_mm256_testz_si256(any, any)) {
                    drain((u32)_mm256_movemask_epi8(e0), i);
                    drain((u32)_mm256_movemask_epi8(e1), i + 32);
                }
                i += 64;
            }
            while (n < max && i + reach <= size) {
                const __m256i e = _mm256_and_si256(
                    _mm256_cmpeq_epi8(_mm256_loadu_si256((const __m256i*)(data + i + a0)), v0),
                    _mm256_cmpeq_epi8(_mm256_loadu_si256((const __m256i*)(data + i + a1)), v1));
                const u32 bits = (u32)_mm256_movemask_epi8(e);
                if (bits) drain(bits, i);
                i += 32;
            }
        }
    } else {
        const __m256i m0 = _mm256_set1_epi8((char)p->mask[a0]);
        const __m256i m1 = _mm256_set1_epi8((char)p->mask[a1]);
        while (n < max && i + reach + 32 <= size) {
            const __m256i e0 = _mm256_and_si256(
                _mm256_cmpeq_epi8(_mm256_and_si256(_mm256_loadu_si256((const __m256i*)(data + i + a0)), m0), v0),
                _mm256_cmpeq_epi8(_mm256_and_si256(_mm256_loadu_si256((const __m256i*)(data + i + a1)), m1), v1));
            const __m256i e1 = _mm256_and_si256(
                _mm256_cmpeq_epi8(_mm256_and_si256(_mm256_loadu_si256((const __m256i*)(data + i + 32 + a0)), m0), v0),
                _mm256_cmpeq_epi8(_mm256_and_si256(_mm256_loadu_si256((const __m256i*)(data + i + 32 + a1)), m1), v1));
            const __m256i any = _mm256_or_si256(e0, e1);
            if (!_mm256_testz_si256(any, any)) {
                drain((u32)_mm256_movemask_epi8(e0), i);
                drain((u32)_mm256_movemask_epi8(e1), i + 32);
            }
            i += 64;
        }
        while (n < max && i + reach <= size) {
            const __m256i d0 = _mm256_loadu_si256((const __m256i*)(data + i + a0));
            const __m256i d1 = _mm256_loadu_si256((const __m256i*)(data + i + a1));
            const __m256i e = _mm256_and_si256(_mm256_cmpeq_epi8(_mm256_and_si256(d0, m0), v0),
                                               _mm256_cmpeq_epi8(_mm256_and_si256(d1, m1), v1));
            const u32 bits = (u32)_mm256_movemask_epi8(e);
            if (bits) drain(bits, i);
            i += 32;
        }
    }
    if (n < max && i <= last) n = scan_scalar_range(p, data, i, last, a0, out, n, max);
    return n;
}

__attribute__((target("xsave"))) static u64 read_xcr0() { return _xgetbv(0); }

static bool detect_avx2() {
    int r[4];
    __cpuid(r, 0);
    if (r[0] < 7) return false;
    __cpuid(r, 1);
    if (!(r[2] & (1 << 27)) || !(r[2] & (1 << 28))) return false;      // OSXSAVE, AVX
    if ((read_xcr0() & 6) != 6) return false;                           // XMM + YMM state enabled
    __cpuidex(r, 7, 0);
    return (r[1] & (1 << 5)) && (r[1] & (1 << 3));                      // AVX2, BMI1 (tzcnt)
}

static const bool s_avx2 = detect_avx2();
static bool s_force_scalar = false;

bool search_have_avx2() { return s_avx2; }
void search_force_scalar(bool on) { s_force_scalar = on; }

u32 pattern_scan(const BytePattern* p, const u8* data, u64 size, u64 start, u64* out, u32 max) {
    if (!p->len || size < p->len || start > size - p->len || !max) return 0;
    if (s_avx2 && !s_force_scalar) return scan_avx2(p, data, size, start, out, max);
    return pattern_scan_scalar(p, data, size, start, out, max);
}

bool search_bytes(const Program* prog, const BytePattern* pat, const SearchOpts* o, SearchResult* r) {
    HitSink sink = sink_begin(r, o);
    Vec<ByteRange> ranges = {};
    search_ranges(&prog->img, o, &ranges);
    const u8* mem = prog->img.mem;
    constexpr u64 PAR_CHUNK = 256 * 1024;
    const u32 threads = job_threads(16);
    for (u32 ri = 0; ri < ranges.count && !sink.full; ++ri) {
        const ByteRange br = ranges.data[ri];
        const u8* base = mem + br.begin;
        const u64 size = br.end - br.begin;
        if (size < pat->len) continue;
        const u64 start_end = size - pat->len + 1;
        const u32 rem = sink.max > r->hits.count ? sink.max - r->hits.count : 0;
        const u32 need = rem < 0xFFFFFFFFu ? rem + 1 : 0xFFFFFFFFu;
        if (threads > 1 && start_end >= PAR_CHUNK * 2) {
            const u32 nblocks = (u32)((start_end + PAR_CHUNK - 1) / PAR_CHUNK);
            Vec<Rva>* parts = (Vec<Rva>*)calloc(nblocks, sizeof(Vec<Rva>));
            if (parts) {
                std::atomic<u32> cut{ nblocks };
                job_for(nblocks, 1, threads, [&](u32 lo_b, u32 hi_b) {
                    u64 offs[256];
                    for (u32 bk = lo_b; bk < hi_b; ++bk) {
                        if (bk >= cut.load(std::memory_order_relaxed)) break;
                        const u64 blo = (u64)bk * PAR_CHUNK;
                        const u64 bhi = blo + PAR_CHUNK < start_end ? blo + PAR_CHUNK : start_end;
                        const u64 slice_size = (bhi - blo) + pat->len - 1;
                        u64 at = 0;
                        Vec<Rva>& dst = parts[bk];
                        while (dst.count < need) {
                            if (bk >= cut.load(std::memory_order_relaxed)) break;
                            const u32 want = need - dst.count < ARRAY_COUNT(offs) ? need - dst.count : ARRAY_COUNT(offs);
                            const u32 n = pattern_scan(pat, base + blo, slice_size, at, offs, want);
                            for (u32 k = 0; k < n; ++k) vec_push(&dst, br.begin + (Rva)(blo + offs[k]));
                            if (n < want) break;
                            at = offs[n - 1] + 1;
                        }
                        if (dst.count >= need) {
                            u32 cur = cut.load(std::memory_order_relaxed);
                            while (bk + 1 < cur && !cut.compare_exchange_weak(cur, bk + 1, std::memory_order_relaxed)) {}
                        }
                    }
                });
                for (u32 bk = 0; bk < nblocks && !sink.full; ++bk)
                    for (u32 k = 0; k < parts[bk].count; ++k) {
                        const Rva rva = parts[bk].data[k];
                        if (!sink_add(&sink, rva, pat->len, 0, HIT_BYTES, rva)) break;
                    }
                for (u32 bk = 0; bk < nblocks; ++bk) vec_free(&parts[bk]);
                free(parts);
                continue;
            }
        }
        u64 offs[256];
        u64 at = 0;
        for (;;) {
            const u32 n = pattern_scan(pat, base, size, at, offs, ARRAY_COUNT(offs));
            for (u32 k = 0; k < n; ++k) {
                const Rva rva = br.begin + (Rva)offs[k];
                if (!sink_add(&sink, rva, pat->len, 0, HIT_BYTES, rva)) break;
            }
            if (sink.full || n < ARRAY_COUNT(offs)) break;
            at = offs[n - 1] + 1;
        }
    }
    vec_free(&ranges);
    return true;
}
