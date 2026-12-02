#include "app/find_text.h"
#include "decomp/decomp.h"
#include <string.h>

namespace {

constexpr u32 LINE_MAX = 4096;          // longer lines are searched in their first LINE_MAX characters

bool is_space(char c) { return c == ' ' || c == '\t'; }

bool is_word(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || (u8)c >= 0x80;
}

char lower(char c) { return c >= 'A' && c <= 'Z' ? (char)(c + 32) : c; }

i32 hex_digit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    c = lower(c);
    return c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
}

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

}  // namespace

u32 find_canon(const char* s, u32 len, bool match_case, char* out, u32* map) {
    u32 n = 0;
    bool gap = false;
    for (u32 i = 0; i < len; ++i) {
        const char c = s[i];
        if (is_space(c)) { gap = true; continue; }
        if (gap && n && is_word(out[n - 1]) && is_word(c)) {
            if (map) map[n] = i - 1;
            out[n++] = ' ';
        }
        gap = false;
        if (map) map[n] = i;
        out[n++] = match_case ? c : lower(c);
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

bool find_in_line(const FindQuery* q, const char* s, u32 len) {
    char canon[LINE_MAX];
    u32 at, m;
    const u32 n = find_canon(s, len < LINE_MAX ? len : LINE_MAX, q->match_case, canon, nullptr);
    return find_match(q, canon, n, 0, &at, &m);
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
