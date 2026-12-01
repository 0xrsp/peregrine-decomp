// Symbol-map parsers: MSVC / lld-link .map, nm output, address-name lists.
#include "export/symmap.h"
#include <stdio.h>
#include <string.h>

const char* symmap_format_name(u8 format) {
    switch (format) {
        case SMF_MSVC_MAP: return "msvc-map";
        case SMF_NM: return "nm";
        case SMF_LIST: return "list";
        default: return "auto";
    }
}

void symmap_free(SymMap* m) {
    vec_free(&m->entries);
    vec_free(&m->names);
    *m = {};
}

namespace {
struct Span {
    const char* s;
    u32 n;
};
}  // namespace

// Splits a line into whitespace-separated tokens (up to cap). Returns the count.
static u32 split(const char* s, u32 n, Span* out, u32 cap) {
    u32 k = 0, i = 0;
    while (i < n && k < cap) {
        while (i < n && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r')) ++i;
        if (i >= n) break;
        const u32 b = i;
        while (i < n && s[i] != ' ' && s[i] != '\t' && s[i] != '\r') ++i;
        out[k++] = { s + b, i - b };
    }
    return k;
}

static bool parse_hex(Span t, u64* v) {
    const char* s = t.s;
    u32 n = t.n;
    if (n > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) { s += 2; n -= 2; }
    while (n && (s[n - 1] == ':' || s[n - 1] == '=' || s[n - 1] == ',')) --n;
    if (n && (s[n - 1] == 'h' || s[n - 1] == 'H')) --n;
    if (!n || n > 16) return false;
    u64 r = 0;
    for (u32 i = 0; i < n; ++i) {
        const char c = s[i];
        const int d = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
        if (d < 0) return false;
        r = r << 4 | (u64)d;
    }
    *v = r;
    return true;
}

static bool add(SymMap* m, u64 va, const char* name, u32 len, u8 kind, u8 global) {
    while (len && (name[len - 1] == ' ' || name[len - 1] == '\t' || name[len - 1] == '\r')) --len;
    if (!len) return false;
    if (len > 4096) len = 4096;
    if (!vec_reserve(&m->names, m->names.count + len + 1)) return false;
    SymMapEntry* e = vec_push(&m->entries);
    if (!e) return false;
    e->va = va;
    e->name = m->names.count;
    e->kind = kind;
    e->global = global;
    memcpy(m->names.data + m->names.count, name, len);
    m->names.count += len;
    m->names.data[m->names.count++] = 0;
    return true;
}

static bool is_nm_type(Span t) { return t.n == 1 && ((t.s[0] >= 'A' && t.s[0] <= 'Z') || (t.s[0] >= 'a' && t.s[0] <= 'z') || t.s[0] == '?'); }

// nm line: "addr T name" (name may contain spaces with -C), or "         U name" (undefined: ignored).
static bool nm_line(SymMap* m, const char* s, u32 n, bool count_only) {
    Span t[3];
    const u32 k = split(s, n, t, 3);
    if (k == 2 && is_nm_type(t[0])) return true;           // undefined symbol: no address
    if (k < 3 || !is_nm_type(t[1])) return false;
    u64 va;
    if (!parse_hex(t[0], &va)) return false;
    if (count_only) return true;
    const char type = t[1].s[0];
    if (type == 'U' || type == 'u' || type == 'w' || type == 'v') return true;
    const char lower = type | 0x20;
    const u8 kind = lower == 't' ? 'f' : (lower == 'd' || lower == 'b' || lower == 'r' || lower == 'g' || lower == 's') ? 'd' : 0;
    const char* name = t[2].s;
    add(m, va, name, (u32)(s + n - name), kind, type >= 'A' && type <= 'Z');
    return true;
}

// List line: "addr name", "0xaddr: name", "addr=name" or "name 0xaddr".
static bool list_line(SymMap* m, const char* s, u32 n) {
    Span t[2];
    // "addr=name" / "addr:name" without spaces
    for (u32 i = 0; i < n; ++i) {
        if ((s[i] == '=' || s[i] == ':') && i > 0) {
            u64 va;
            if (!parse_hex({ s, i }, &va)) break;
            u32 b = i + 1;
            while (b < n && (s[b] == ' ' || s[b] == '\t')) ++b;
            return add(m, va, s + b, n - b, 0, 0);
        }
        if (s[i] == ' ' || s[i] == '\t') break;
    }
    const u32 k = split(s, n, t, 2);
    if (k < 2) return false;
    u64 va;
    if (parse_hex(t[0], &va)) {
        const char* name = t[1].s;
        while (name < s + n && (*name == '=' || *name == ':' || *name == ' ' || *name == '\t')) ++name;
        return add(m, va, name, (u32)(s + n - name), 0, 0);
    }
    if (t[1].n > 2 && t[1].s[0] == '0' && (t[1].s[1] == 'x' || t[1].s[1] == 'X') && parse_hex(t[1], &va))
        return add(m, va, t[0].s, t[0].n, 0, 0);
    return false;
}

// MSVC / lld-link map: " 0001:00000000       main       0000000140001000 f   basic.obj" in the
// "Publics by Value" and "Static symbols" sections.
static void msvc_line(SymMap* m, const char* s, u32 n, bool publics) {
    Span t[6];
    const u32 k = split(s, n, t, 6);
    if (k < 3 || t[0].n < 6 || !memchr(t[0].s, ':', t[0].n)) return;
    if (t[0].s[0] == '0' && t[0].n >= 5 && !memcmp(t[0].s, "0000:", 5)) return;      // absolute symbols
    u64 va;
    if (!parse_hex(t[2], &va) || !va) { ++m->skipped; return; }
    u8 kind = 0;
    for (u32 i = 3; i < k; ++i)
        if (t[i].n == 1 && t[i].s[0] == 'f') kind = 'f';
    add(m, va, t[1].s, t[1].n, kind, publics);
}

template <class Fn> static void each_line(const char* text, u64 len, Fn fn) {
    u64 i = 0;
    while (i < len) {
        u64 e = i;
        while (e < len && text[e] != '\n') ++e;
        const u64 n = e - i;
        fn(text + i, (u32)(n > 0xFFFF ? 0xFFFF : n));
        i = e + 1;
    }
}

static bool is_comment(const char* s, u32 n) {
    u32 i = 0;
    while (i < n && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r')) ++i;
    return i == n || s[i] == '#' || s[i] == ';' || (s[i] == '/' && i + 1 < n && s[i + 1] == '/');
}

static bool contains(const char* text, u64 len, const char* needle) {
    const size_t nl = strlen(needle);
    for (u64 i = 0; i + nl <= len; ++i)
        if (text[i] == needle[0] && !memcmp(text + i, needle, nl)) return true;
    return false;
}

bool symmap_parse(SymMap* m, const char* text, u64 len, u8 format, char* err, u32 err_cap) {
    *m = {};
    if (format == SMF_AUTO) {
        if (contains(text, len < 65536 ? len : 65536, "Publics by Value")) {
            format = SMF_MSVC_MAP;
        } else {
            u32 lines = 0, nm = 0;
            SymMap dummy = {};
            each_line(text, len, [&](const char* s, u32 n) {
                if (lines >= 200 || is_comment(s, n)) return;
                ++lines;
                if (nm_line(&dummy, s, n, true)) ++nm;
            });
            format = lines && nm * 2 > lines ? SMF_NM : SMF_LIST;
        }
    }
    m->format = format;
    if (format == SMF_MSVC_MAP) {
        u32 section = 0;                // 1 = publics, 2 = statics
        each_line(text, len, [&](const char* s, u32 n) {
            Span t[8];
            const u32 k = split(s, n, t, 8);
            if (k >= 5 && t[0].n == 9 && !memcmp(t[0].s, "Preferred", 9)) {
                u64 b;
                if (parse_hex(t[k - 1], &b)) m->map_base = b;
                return;
            }
            if (contains(s, n, "Publics by Value")) { section = 1; return; }
            if (contains(s, n, "Static symbols")) { section = 2; return; }
            if (k >= 2 && t[0].n == 5 && !memcmp(t[0].s, "entry", 5)) { section = 0; return; }
            if (section) msvc_line(m, s, n, section == 1);
        });
    } else {
        each_line(text, len, [&](const char* s, u32 n) {
            if (is_comment(s, n)) return;
            const bool ok = format == SMF_NM ? nm_line(m, s, n, false) : list_line(m, s, n);
            if (!ok) ++m->skipped;
        });
    }
    if (!m->entries.count) {
        snprintf(err, err_cap, "no symbols found (%s format)", symmap_format_name(format));
        return false;
    }
    return true;
}

void symmap_rebase(SymMap* m, u64 base) {
    if (!m->map_base || m->map_base == base) return;
    const u64 delta = base - m->map_base;
    for (u32 i = 0; i < m->entries.count; ++i) m->entries.data[i].va += delta;
    m->map_base = base;
}
