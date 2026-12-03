#include "app/find_text.h"
#include "decomp/decomp.h"
#include "search/search.h"
#include <immintrin.h>
#include <intrin.h>
#include <string.h>

namespace {

constexpr u32 LINE_MAX = 4096;          // longer lines are searched in their first LINE_MAX characters

FORCE_INLINE bool is_space(char c) { return c == ' ' || c == '\t'; }

FORCE_INLINE bool is_word(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || (u8)c >= 0x80;
}

FORCE_INLINE char lower(char c) { return c >= 'A' && c <= 'Z' ? (char)(c + 32) : c; }

FORCE_INLINE bool is_ascii_alpha(char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }

i32 hex_digit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    c = lower(c);
    return c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
}

// Rough commonness of characters in disassembly / C lines so anchors pick selective bytes.
u32 char_common(char c) {
    switch (lower(c)) {
        case '0': return 10;
        case ' ': case 'e': case 'a': case 'r': case 'x': case '1': case '4': case '8': return 7;
        case 's': case 't': case 'i': case 'n': case 'o': case 'c': case 'd': case 'p': case '2': case 'f': return 5;
        case 'm': case 'v': case 'l': case 'u': case 'b': case '3': case '5': case '6': case '7': case '9': return 3;
        default: return 0;
    }
}

FORCE_INLINE u32 bloom_hash(u8 c0, u8 c1, u8 c2) {
    const u32 v = (u32)c0 | ((u32)c1 << 8) | ((u32)c2 << 16);
    return ((v * 2654435761u) >> 20) & (FIND_BLOOM_BITS - 1);
}

// Per-byte classification for fast canonicalization / Bloom building: bit 0 = space, bit 1 = word char.
constexpr struct CanonLut {
    u8 cls[256];
    u8 low[256];
    constexpr CanonLut() : cls{}, low{} {
        for (u32 i = 0; i < 256; ++i) {
            const bool sp = (i == ' ' || i == '\t');
            const bool wd = (i >= 'a' && i <= 'z') || (i >= 'A' && i <= 'Z') || (i >= '0' && i <= '9') || i == '_' || i >= 0x80;
            cls[i] = (u8)((sp ? 1u : 0u) | (wd ? 2u : 0u));
            low[i] = (u8)((i >= 'A' && i <= 'Z') ? (i + 32) : i);
        }
    }
} CANON_LUT{};

// "48 8B ?? C4" (two or more bytes), or "488BC4" (two or more bytes without spaces).
void parse_bytes(FindQuery* q, const char* s) {
    u32 n = 0, concrete = 0;
    while (*s) {
        if (is_space(*s)) { ++s; continue; }
        if (n >= sizeof(q->bytes)) return;
        if (s[0] == '?') {
            q->bytes[n] = q->mask[n] = 0;
            s += s[1] == '?' ? 2 : 1;
        } else {
            const i32 hi = hex_digit(s[0]), lo = hi >= 0 ? hex_digit(s[1]) : -1;
            if (lo < 0) return;
            q->bytes[n] = (u8)(hi << 4 | lo);
            q->mask[n] = 0xFF;
            ++concrete;
            s += 2;
        }
        ++n;
    }
    if (n >= 2 && concrete) q->byte_count = n;
}

const char* find_bytes(const char* s, u32 n, const char* p, u32 m) {
    if (!m || m > n) return nullptr;
    const char* end = s + (n - m) + 1;
    while (s < end) {
        s = (const char*)memchr(s, p[0], (size_t)(end - s));
        if (!s) return nullptr;
        if (!memcmp(s, p, m)) return s;
        ++s;
    }
    return nullptr;
}

FORCE_INLINE bool verify_anchor(const FindQuery* q, const u8* d) {
    const u32 m = q->anchor_len;
    for (u32 k = 0; k < m; ++k)
        if ((d[k] & q->anchor_mask[k]) != q->anchor_val[k]) return false;
    return true;
}

// First offset >= `start` in data[0..n) matching q->anchor, or ~0u if none.
u32 find_anchor_scalar(const FindQuery* q, const u8* data, u32 n, u32 start) {
    const u32 m = q->anchor_len;
    if (!m || n < m || start > n - m) return ~0u;
    const u32 last = n - m;
    const u32 a0 = q->a0, a1 = q->a1;
    const u8 m0 = q->anchor_mask[a0], v0 = q->anchor_val[a0];
    const u8 m1 = q->anchor_mask[a1], v1 = q->anchor_val[a1];
    if (m0 == 0xFF && a0 == a1) {
        for (u32 i = start; i <= last;) {
            const u8* p = (const u8*)memchr(data + i + a0, v0, (size_t)(last - i + 1));
            if (!p) return ~0u;
            i = (u32)(p - data) - a0;
            if (m == 1 || verify_anchor(q, data + i)) return i;
            ++i;
        }
        return ~0u;
    }
    for (u32 i = start; i <= last; ++i) {
        if ((data[i + a0] & m0) == v0 && (data[i + a1] & m1) == v1)
            if (m <= 2 || verify_anchor(q, data + i)) return i;
    }
    return ~0u;
}

u32 find_anchor_sse2(const FindQuery* q, const u8* data, u32 n, u32 start) {
    const u32 m = q->anchor_len;
    if (!m || n < m || start > n - m) return ~0u;
    const u32 last = n - m;
    const u32 a0 = q->a0, a1 = q->a1;
    const u32 reach = (a0 > a1 ? a0 : a1) + 16;
    const __m128i m0 = _mm_set1_epi8((char)q->anchor_mask[a0]), v0 = _mm_set1_epi8((char)q->anchor_val[a0]);
    const __m128i m1 = _mm_set1_epi8((char)q->anchor_mask[a1]), v1 = _mm_set1_epi8((char)q->anchor_val[a1]);
    u32 i = start;
    if (a0 == a1) {
        while (i + reach <= n) {
            const __m128i d0 = _mm_loadu_si128((const __m128i*)(data + i + a0));
            u32 bits = (u32)_mm_movemask_epi8(_mm_cmpeq_epi8(_mm_and_si128(d0, m0), v0));
            while (bits) {
                const u32 c = i + (u32)__builtin_ctz(bits);
                bits &= bits - 1;
                if (c <= last && (m == 1 || verify_anchor(q, data + c))) return c;
            }
            i += 16;
        }
    } else {
        while (i + reach <= n) {
            const __m128i d0 = _mm_loadu_si128((const __m128i*)(data + i + a0));
            const __m128i d1 = _mm_loadu_si128((const __m128i*)(data + i + a1));
            const __m128i e = _mm_and_si128(_mm_cmpeq_epi8(_mm_and_si128(d0, m0), v0),
                                            _mm_cmpeq_epi8(_mm_and_si128(d1, m1), v1));
            u32 bits = (u32)_mm_movemask_epi8(e);
            while (bits) {
                const u32 c = i + (u32)__builtin_ctz(bits);
                bits &= bits - 1;
                if (c <= last && (m <= 2 || verify_anchor(q, data + c))) return c;
            }
            i += 16;
        }
    }
    return i <= last ? find_anchor_scalar(q, data, n, i) : ~0u;
}

TARGET_AVX2 u32 find_anchor_avx2(const FindQuery* q, const u8* data, u32 n, u32 start) {
    const u32 m = q->anchor_len;
    if (!m || n < m || start > n - m) return ~0u;
    const u32 last = n - m;
    const u32 a0 = q->a0, a1 = q->a1;
    const u32 reach = (a0 > a1 ? a0 : a1) + 32;
    const __m256i m0 = _mm256_set1_epi8((char)q->anchor_mask[a0]), v0 = _mm256_set1_epi8((char)q->anchor_val[a0]);
    const __m256i m1 = _mm256_set1_epi8((char)q->anchor_mask[a1]), v1 = _mm256_set1_epi8((char)q->anchor_val[a1]);
    u32 i = start;
    if (a0 == a1) {
        while (i + reach <= n) {
            const __m256i d0 = _mm256_loadu_si256((const __m256i*)(data + i + a0));
            u32 bits = (u32)_mm256_movemask_epi8(_mm256_cmpeq_epi8(_mm256_and_si256(d0, m0), v0));
            while (bits) {
                const u32 c = i + _tzcnt_u32(bits);
                bits &= bits - 1;
                if (c <= last && (m == 1 || verify_anchor(q, data + c))) return c;
            }
            i += 32;
        }
    } else {
        while (i + reach <= n) {
            const __m256i d0 = _mm256_loadu_si256((const __m256i*)(data + i + a0));
            const __m256i d1 = _mm256_loadu_si256((const __m256i*)(data + i + a1));
            const __m256i e = _mm256_and_si256(_mm256_cmpeq_epi8(_mm256_and_si256(d0, m0), v0),
                                               _mm256_cmpeq_epi8(_mm256_and_si256(d1, m1), v1));
            u32 bits = (u32)_mm256_movemask_epi8(e);
            while (bits) {
                const u32 c = i + _tzcnt_u32(bits);
                bits &= bits - 1;
                if (c <= last && (m <= 2 || verify_anchor(q, data + c))) return c;
            }
            i += 32;
        }
    }
    return i <= last ? find_anchor_sse2(q, data, n, i) : ~0u;
}

FORCE_INLINE u32 find_anchor(const FindQuery* q, const char* s, u32 n, u32 start) {
    if (n - start >= 32 + q->anchor_len && search_have_avx2()) return find_anchor_avx2(q, (const u8*)s, n, start);
    if (n - start >= 16 + q->anchor_len) return find_anchor_sse2(q, (const u8*)s, n, start);
    return find_anchor_scalar(q, (const u8*)s, n, start);
}

void compile_anchor(FindQuery* q) {
    const char* src = nullptr;
    u32 slen = 0;
    if (q->len[1]) {
        // pat[1] is all hex digits (word chars) and is a suffix of pat[0]: matching pat[1] is both necessary & sufficient.
        src = q->pat[1];
        slen = q->len[1];
        q->pure_word = true;
    } else {
        // Pick the most selective contiguous word run in pat[0] (spaces cannot split adjacent word chars in find_canon).
        const char* p = q->pat[0];
        const u32 n = q->len[0];
        u32 best_off = 0, best_len = 0;
        i32 best_score = -100000;
        for (u32 i = 0; i < n;) {
            if (!is_word(p[i])) { ++i; continue; }
            u32 j = i;
            i32 rarity = 0;
            while (j < n && is_word(p[j])) { rarity += 12 - (i32)char_common(p[j]); ++j; }
            const u32 rlen = j - i;
            const i32 score = (i32)rlen * 16 + rarity;
            if (score > best_score) { best_score = score; best_off = i; best_len = rlen; }
            i = j;
        }
        if (best_len) {
            src = p + best_off;
            slen = best_len;
            q->pure_word = (best_off == 0 && best_len == n);
        } else {
            // Query has only punctuation: pick the rarest single non-space byte.
            u32 bi = 0, bc = 100;
            for (u32 i = 0; i < n; ++i) {
                const u32 c = char_common(p[i]);
                if (c < bc) { bc = c; bi = i; }
            }
            src = p + bi;
            slen = 1;
            q->pure_word = (n == 1);
        }
    }
    q->anchor_len = slen;
    for (u32 i = 0; i < slen; ++i) {
        const char c = src[i];
        const u8 m = !q->match_case && is_ascii_alpha(c) ? 0xDF : 0xFF;
        q->anchor_mask[i] = m;
        q->anchor_val[i] = (u8)c & m;
    }
    // Two rarest byte positions inside the anchor.
    i32 s0 = -1000, s1 = -1000;
    u32 p0 = 0, p1 = 0;
    for (u32 i = 0; i < slen; ++i) {
        const i32 sc = (q->anchor_mask[i] == 0xFF ? 2 : 0) + 12 - (i32)char_common(src[i]);
        if (sc > s0) { s1 = s0; p1 = p0; s0 = sc; p0 = i; }
        else if (sc > s1) { s1 = sc; p1 = i; }
    }
    q->a0 = p0;
    q->a1 = slen > 1 ? p1 : p0;
}

void compile_bloom(FindQuery* q) {
    const char* src = q->len[1] ? q->pat[1] : q->pat[0];
    const u32 n = q->len[1] ? q->len[1] : q->len[0];
    q->bloom_count = 0;
    if (n < 3) return;
    const u32 nt = n - 2;
    const u32 max_probes = FIND_BLOOM_MAX_PROBES * 2;
    const u32 probes = nt < max_probes ? nt : max_probes;
    for (u32 k = 0; k < probes; ++k) {
        const u32 i = probes == nt ? k : (u32)((u64)k * (nt - 1) / (probes - 1));
        const u32 b = bloom_hash(CANON_LUT.low[(u8)src[i]], CANON_LUT.low[(u8)src[i + 1]], CANON_LUT.low[(u8)src[i + 2]]);
        q->bloom_bits[q->bloom_count++] = (u16)b;
    }
}

FORCE_INLINE u32 line_off_at(const void* lines, u32 stride, u32 idx) {
    return *(const u32*)((const u8*)lines + (size_t)idx * stride);
}

}  // namespace

u32 find_canon(const char* s, u32 len, bool match_case, char* out, u32* map) {
    u32 n = 0;
    u8 prev_wd = 0;
    bool gap = false;
    for (u32 i = 0; i < len; ++i) {
        const u8 c = (u8)s[i];
        const u8 cl = CANON_LUT.cls[c];
        if (cl & 1u) { gap = true; continue; }
        const u8 wd = cl & 2u;
        if (gap && (prev_wd & wd)) {
            if (map) map[n] = i - 1;
            out[n++] = ' ';
        }
        gap = false;
        prev_wd = wd;
        if (map) map[n] = i;
        out[n++] = match_case ? (char)c : (char)CANON_LUT.low[c];
    }
    return n;
}

bool find_compile(FindQuery* q, const char* text, bool match_case) {
    *q = {};
    q->match_case = match_case;
    u32 len = 0;
    while (text[len] && len < FIND_QUERY_MAX - 1) ++len;
    q->len[0] = find_canon(text, len, match_case, q->pat[0], nullptr);
    if (!q->len[0]) return false;
    // An address with a prefix: the address column has none.
    const char* p = q->pat[0];
    if (q->len[0] > 5 && p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
        u32 i = 2;
        bool hex = true;
        for (u32 k = 2; k < q->len[0]; ++k) hex &= hex_digit(p[k]) >= 0;
        while (i + 1 < q->len[0] && p[i] == '0') ++i;
        if (hex && q->len[0] - i >= 4) {
            q->len[1] = q->len[0] - i;
            memcpy(q->pat[1], p + i, q->len[1]);
        }
    }
    char buf[FIND_QUERY_MAX];
    memcpy(buf, text, len);
    buf[len] = 0;
    parse_bytes(q, buf);
    compile_anchor(q);
    compile_bloom(q);
    return true;
}

bool find_match(const FindQuery* q, const char* canon, u32 n, u32 from, u32* at, u32* mlen) {
    const char* best = nullptr;
    for (u32 k = 0; k < 2; ++k) {
        if (!q->len[k] || from >= n) continue;
        const char* p = find_bytes(canon + from, n - from, q->pat[k], q->len[k]);
        if (!p || (best && p >= best)) continue;
        best = p;
        *mlen = q->len[k];
    }
    if (!best) return false;
    *at = (u32)(best - canon);
    return true;
}

bool find_has_anchor(const FindQuery* q, const char* s, u32 len) {
    if (!q->anchor_len) return true;
    return len >= q->anchor_len && find_anchor(q, s, len, 0) != ~0u;
}

bool find_in_line(const FindQuery* q, const char* s, u32 len) {
    if (len > LINE_MAX) len = LINE_MAX;
    if (q->anchor_len) {
        if (len < q->anchor_len) return false;
        if (find_anchor(q, s, len, 0) == ~0u) return false;
        if (q->pure_word) return true;
    }
    char canon[LINE_MAX];
    u32 at, m;
    const u32 n = find_canon(s, len, q->match_case, canon, nullptr);
    return find_match(q, canon, n, 0, &at, &m);
}

u32 find_in_lines(const FindQuery* q, const char* text, u32 text_len, const void* lines, u32 line_stride,
                  u32 line_count, u32* out, u32 max) {
    if (!line_count || !text_len || !max || !q->anchor_len || text_len < q->anchor_len) return 0;
    u32 count = 0;
    u32 pos = 0;
    u32 li = 0;
    while (pos <= text_len - q->anchor_len && count < max) {
        const u32 hit = find_anchor(q, text, text_len, pos);
        if (hit == ~0u) break;
        // Binary search [li, line_count) for the line containing `hit`.
        u32 lo = li, hi = line_count;
        while (lo + 1 < hi) {
            const u32 mid = (lo + hi) / 2;
            if (line_off_at(lines, line_stride, mid) <= hit) lo = mid;
            else hi = mid;
        }
        li = lo;
        const u32 lstart = line_off_at(lines, line_stride, li);
        const u32 lend = line_off_at(lines, line_stride, li + 1);
        const u32 llen = lend > lstart ? lend - lstart : 0;
        bool matched = false;
        if (q->pure_word && hit >= lstart && hit + q->anchor_len <= lend && hit + q->anchor_len - lstart <= LINE_MAX) {
            matched = true;
        } else if (llen) {
            matched = find_in_line(q, text + lstart, llen);
        }
        if (matched) out[count++] = li;
        pos = lend;
        ++li;
    }
    return count;
}

u32 find_spans(const FindQuery* q, const char* s, u32 len, FindSpan* out, u32 max) {
    char canon[LINE_MAX];
    u32 map[LINE_MAX];
    const u32 n = find_canon(s, len < LINE_MAX ? len : LINE_MAX, q->match_case, canon, map);
    u32 count = 0, from = 0, at, m;
    while (count < max && find_match(q, canon, n, from, &at, &m)) {
        out[count++] = { map[at], map[at + m - 1] + 1 - map[at] };
        from = at + m;
    }
    return count;
}

bool find_in_bytes(const FindQuery* q, const u8* mem, u32 mem_size, u32 start, u32 size) {
    const u32 m = q->byte_count;
    if (!m || m > mem_size || start > mem_size - m) return false;
    u32 end = size < mem_size - start ? start + size : mem_size;       // start positions [start, end)
    if (end > mem_size - m + 1) end = mem_size - m + 1;
    for (u32 i = start; i < end; ++i) {
        if (q->mask[0]) {
            const u8* p = (const u8*)memchr(mem + i, q->bytes[0], end - i);
            if (!p) return false;
            i = (u32)(p - mem);
        }
        u32 k = 0;
        while (k < m && (mem[i + k] & q->mask[k]) == q->bytes[k]) ++k;
        if (k == m) return true;
    }
    return false;
}

void find_bloom_add_text(u64* bits, const char* s, u32 len) {
    u32 n = 0;
    u8 c0 = 0, c1 = 0;
    u8 prev_wd = 0;
    bool gap = false;
    auto emit = [&](u8 c) {
        if (n >= 2) {
            const u32 b = bloom_hash(c0, c1, c);
            bits[b >> 6] |= 1ull << (b & 63);
        }
        c0 = c1;
        c1 = c;
        ++n;
    };
    for (u32 i = 0; i < len; ++i) {
        const u8 ch = (u8)s[i];
        const u8 cl = CANON_LUT.cls[ch];
        if (cl & 1u) { gap = true; continue; }
        const u8 wd = cl & 2u;
        if (gap && (prev_wd & wd)) emit(' ');
        gap = false;
        prev_wd = wd;
        emit(CANON_LUT.low[ch]);
    }
}

void find_bloom_add_line(u64* bits, const char* s, u32 len) {
    if (len > LINE_MAX) len = LINE_MAX;
    find_bloom_add_text(bits, s, len);
}

bool find_bloom_may_match(const FindQuery* q, const u64* bits) {
    for (u32 i = 0; i < q->bloom_count; ++i) {
        const u32 b = q->bloom_bits[i];
        if (!((bits[b >> 6] >> (b & 63)) & 1ull)) return false;
    }
    return true;
}

namespace {

bool is_ident_start(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}

bool is_ident_char(char c) {
    return is_ident_start(c) || (c >= '0' && c <= '9');
}

bool is_digit(char c) { return c >= '0' && c <= '9'; }

bool is_hex_char(char c) {
    return is_digit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

bool word_eq(const char* s, u32 n, const char* lit) {
    u32 i = 0;
    while (i < n && lit[i] && s[i] == lit[i]) ++i;
    return i == n && !lit[i];
}

bool word_starts(const char* s, u32 n, const char* pfx) {
    u32 i = 0;
    while (pfx[i]) {
        if (i >= n || s[i] != pfx[i]) return false;
        ++i;
    }
    return n > i;
}

bool is_c_keyword(const char* s, u32 n) {
    static const char* const KW[] = {
        "if", "else", "for", "while", "do", "switch", "case", "default",
        "break", "continue", "return", "goto", "sizeof", "struct", "union",
        "enum", "const", "volatile", "static", "extern", "inline", "typedef",
        "true", "false", "nullptr", "NULL", "register", "restrict", "auto",
    };
    for (const char* k : KW)
        if (word_eq(s, n, k)) return true;
    return false;
}

bool is_c_type(const char* s, u32 n) {
    static const char* const TY[] = {
        "void", "bool", "char", "short", "int", "long", "float", "double",
        "signed", "unsigned", "int8_t", "int16_t", "int32_t", "int64_t",
        "uint8_t", "uint16_t", "uint32_t", "uint64_t", "size_t", "ssize_t",
        "intptr_t", "uintptr_t", "ptrdiff_t", "wchar_t", "char16_t", "char32_t",
        "__int8", "__int16", "__int32", "__int64", "__m128", "__m128i", "__m128d",
        "__m256", "__m256i", "__m256d",
        "BYTE", "WORD", "DWORD", "QWORD", "BOOL", "BOOLEAN", "CHAR", "WCHAR",
        "SHORT", "USHORT", "INT", "UINT", "LONG", "ULONG", "LONGLONG", "ULONGLONG",
        "HRESULT", "NTSTATUS", "HANDLE", "HWND", "HMODULE", "HINSTANCE", "HDC",
        "HKEY", "PVOID", "LPVOID", "LPCVOID", "LPSTR", "LPCSTR", "LPWSTR", "LPCWSTR",
        "PSTR", "PCSTR", "PWSTR", "PCWSTR", "SIZE_T", "ULONG_PTR", "LONG_PTR",
        "DWORD_PTR", "UINT_PTR", "INT_PTR", "WPARAM", "LPARAM", "LRESULT",
        "GUID", "REFIID", "REFCLSID", "IUnknown", "IDispatch",
    };
    for (const char* t : TY)
        if (word_eq(s, n, t)) return true;
    return false;
}

bool is_param_name(const char* s, u32 n) {
    if (n < 2 || s[0] != 'a') return false;
    for (u32 i = 1; i < n; ++i)
        if (!is_digit(s[i])) return false;
    return true;
}

bool is_global_name(const char* s, u32 n) {
    static const char* const PFX[] = {
        "g_", "dat_", "off_", "unk_", "str_", "qword_", "dword_", "word_", "byte_", "flt_", "dbl_", "xmm_", "imp_",
    };
    for (const char* p : PFX)
        if (word_starts(s, n, p)) return true;
    return false;
}

}  // namespace

void find_c_color_line(const char* s, u32 len, u8* kinds) {
    if (!len || !kinds) return;
    u32 i = 0;
    u8 after_kw = 0;                    // 1 = struct/union/enum (next ident is type), 2 = goto (next ident is label)
    bool line_start = true;             // only whitespace seen so far on this line

    while (i < len) {
        const char c = s[i];

        // Whitespace.
        if (c == ' ' || c == '\t') {
            kinds[i++] = DTK_SPACE;
            continue;
        }

        // Line comment `// ...`.
        if (c == '/' && i + 1 < len && s[i + 1] == '/') {
            memset(kinds + i, DTK_COMMENT, len - i);
            return;
        }

        // Block comment `/* ... */`.
        if (c == '/' && i + 1 < len && s[i + 1] == '*') {
            const u32 a = i;
            i += 2;
            while (i + 1 < len && !(s[i] == '*' && s[i + 1] == '/')) ++i;
            i = i + 1 < len ? i + 2 : len;
            memset(kinds + a, DTK_COMMENT, i - a);
            line_start = false;
            continue;
        }

        // String or char literal (including optional L / u / U prefix).
        if (c == '"' || c == '\'' || ((c == 'L' || c == 'u' || c == 'U') && i + 1 < len && (s[i + 1] == '"' || s[i + 1] == '\''))) {
            const u32 a = i;
            if (c != '"' && c != '\'') ++i;
            const char q = s[i++];
            while (i < len) {
                if (s[i] == '\\' && i + 1 < len) { i += 2; continue; }
                const char ch = s[i++];
                if (ch == q) break;
            }
            memset(kinds + a, DTK_STRING, i - a);
            after_kw = 0;
            line_start = false;
            continue;
        }

        // Number literal (hex, binary, decimal, float).
        if (is_digit(c)) {
            const u32 a = i;
            if (c == '0' && i + 1 < len && (s[i + 1] == 'x' || s[i + 1] == 'X')) {
                i += 2;
                while (i < len && is_hex_char(s[i])) ++i;
            } else if (c == '0' && i + 1 < len && (s[i + 1] == 'b' || s[i + 1] == 'B')) {
                i += 2;
                while (i < len && (s[i] == '0' || s[i] == '1')) ++i;
            } else {
                while (i < len && is_digit(s[i])) ++i;
                if (i < len && s[i] == '.') {
                    ++i;
                    while (i < len && is_digit(s[i])) ++i;
                }
                if (i < len && (s[i] == 'e' || s[i] == 'E')) {
                    ++i;
                    if (i < len && (s[i] == '+' || s[i] == '-')) ++i;
                    while (i < len && is_digit(s[i])) ++i;
                }
            }
            while (i < len && (s[i] == 'u' || s[i] == 'U' || s[i] == 'l' || s[i] == 'L' || s[i] == 'f' || s[i] == 'F')) ++i;
            memset(kinds + a, DTK_NUMBER, i - a);
            after_kw = 0;
            line_start = false;
            continue;
        }

        // Identifier / keyword / type / function / label / param / global.
        if (is_ident_start(c)) {
            const u32 a = i++;
            while (i < len && is_ident_char(s[i])) ++i;
            const u32 n = i - a;
            u8 k = DTK_VAR;
            u8 next_after = 0;
            if (is_c_keyword(s + a, n)) {
                k = DTK_KEYWORD;
                if (word_eq(s + a, n, "struct") || word_eq(s + a, n, "union") || word_eq(s + a, n, "enum")) next_after = 1;
                else if (word_eq(s + a, n, "goto")) next_after = 2;
            } else if (after_kw == 1) {
                k = DTK_TYPE;
            } else if (after_kw == 2) {
                k = DTK_LABEL;
            } else if (is_c_type(s + a, n)) {
                k = DTK_TYPE;
            } else {
                u32 j = i;
                while (j < len && (s[j] == ' ' || s[j] == '\t')) ++j;
                if (j < len && s[j] == '(') k = DTK_FUNC;
                else if (line_start && j < len && s[j] == ':' && (j + 1 >= len || s[j + 1] != ':')) k = DTK_LABEL;
                else if (word_starts(s + a, n, "sub_")) k = DTK_FUNC;
                else if (word_starts(s + a, n, "L_")) k = DTK_LABEL;
                else if (is_param_name(s + a, n)) k = DTK_PARAM;
                else if (is_global_name(s + a, n)) k = DTK_GLOBAL;
            }
            memset(kinds + a, k, n);
            after_kw = next_after;
            line_start = false;
            continue;
        }

        // Punctuation.
        kinds[i++] = DTK_PUNCT;
        after_kw = 0;
        line_start = false;
    }
}
