// Python versions, magic numbers and pyc headers (pyc.h), the generated opcode tables, the text sink.
#include "fmt/python/pyc_internal.h"
#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "fmt/python/pyc_opcodes.inc"

#define PY_COUNT(a) (u32)(sizeof(a) / sizeof((a)[0]))

u32 py_op_table_count() { return PY_COUNT(PY_OP_TABLES); }
const PyOpTable* py_op_table_at(u32 i) { return i < py_op_table_count() ? &PY_OP_TABLES[i] : nullptr; }
u32 py_op_table_index(const PyOpTable* t) { return t ? (u32)(t - PY_OP_TABLES) : 0; }

const PyOpTable* py_op_table(u32 ver) {
    for (u32 i = 0; i < py_op_table_count(); ++i)
        if (PY_OP_TABLES[i].ver == ver) return &PY_OP_TABLES[i];
    return nullptr;
}

bool py_unicode_printable(u32 cp) {
    if (cp > 0x10FFFF) return false;
    u32 lo = 0, hi = PY_COUNT(PY_NONPRINTABLE);
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (PY_NONPRINTABLE[mid].hi < cp) lo = mid + 1;
        else hi = mid;
    }
    return !(lo < PY_COUNT(PY_NONPRINTABLE) && PY_NONPRINTABLE[lo].lo <= cp);
}

// ---- magic numbers ----

namespace {

const PyMagicRow* magic_row(u16 magic) {
    for (u32 i = 0; i < PY_COUNT(PY_MAGICS); ++i)
        if (PY_MAGICS[i].magic == magic) return &PY_MAGICS[i];
    return nullptr;
}

// Nearest supported table for a version (2.x < 2.7 -> 2.7, 3.x beyond the newest -> the newest).
u32 nearest_supported(u32 ver) {
    if (py_op_table(ver)) return ver;
    if ((ver >> 8) == 2) return 0x0207;
    if ((ver >> 8) == 3) {
        u32 best = 0;
        for (u32 i = 0; i < py_op_table_count(); ++i)
            if (PY_OP_TABLES[i].ver <= ver && PY_OP_TABLES[i].ver > best) best = PY_OP_TABLES[i].ver;
        return best ? best : 0x0300;
    }
    return 0;
}

}  // namespace

u32 py_version_for_magic(u16 magic, bool* exact) {
    bool ex = false;
    u32 ver = 0;
    if (const PyMagicRow* r = magic_row(magic)) {
        ver = r->ver;
    } else if (magic == 62212 || magic == 62172 || magic == 62182 || magic == 62192 || magic == 62202) {
        ver = 0x0207;                       // 2.7 with -U (MAGIC + 1)
    } else if (magic >= 3000 && magic < 4000) {
        // Unlisted 3.x magic (a fork, a newer release): the version whose range holds it. CPython 3.11+ numbers
        // releases 2900 + 50 * minor; older ones by the history list.
        for (u32 i = 0; i < PY_COUNT(PY_MAGICS); ++i)
            if (PY_MAGICS[i].magic >= 3000 && PY_MAGICS[i].magic < 4000 && PY_MAGICS[i].magic <= magic) ver = PY_MAGICS[i].ver;
        if (magic >= 3450) {
            const u32 minor = (magic - 2900) / 50;
            if (minor > (ver & 0xFF)) ver = 0x0300 | minor;
        }
    }
    if (!ver) { if (exact) *exact = false; return 0; }
    const u32 sup = nearest_supported(ver);
    const PyOpTable* t = py_op_table(sup);
    ex = sup == ver && t && t->magic == magic;
    if (exact) *exact = ex;
    return sup;
}

u16 py_magic_for_version(u32 ver) {
    const PyOpTable* t = py_op_table(ver);
    return t ? t->magic : 0;
}

u32 py_pyc_header_size(u32 ver) {
    if (!ver) return 0;
    if (ver < 0x0303) return 8;
    if (ver < 0x0307) return 12;
    return 16;
}

u32 py_version_parse(const char* s) {
    if (!s) return 0;
    const char* p = s;
    for (const char* q = s; *q; ++q)
        if (!_strnicmp(q, "python", 6)) { p = q + 6; break; }
    while (*p && !isdigit((u8)*p)) ++p;
    if (!isdigit((u8)p[0])) return 0;
    const u32 major = (u32)(p[0] - '0');
    u32 minor = 0, digits = 0;
    const char* q = p + 1;
    if (*q == '.') ++q;
    while (isdigit((u8)*q) && digits < 2) { minor = minor * 10 + (u32)(*q - '0'); ++q; ++digits; }
    if (!digits || (major != 2 && major != 3)) return 0;
    return major << 8 | minor;
}

u32 py_pyc_header_build(u32 ver, u8* out, u32 cap) {
    const u16 magic = py_magic_for_version(ver);
    const u32 n = py_pyc_header_size(ver);
    if (!magic || !n || cap < n) return 0;
    memset(out, 0, n);
    out[0] = (u8)magic;
    out[1] = (u8)(magic >> 8);
    out[2] = '\r';
    out[3] = '\n';
    return n;
}

u32 py_pyc_header_from_magic(const u8 magic[4], u8* out, u32 cap) {
    if (magic[2] != '\r' || magic[3] != '\n') return 0;
    const u32 ver = py_version_for_magic((u16)(magic[0] | magic[1] << 8), nullptr);
    const u32 n = py_pyc_header_size(ver);
    if (!n || cap < n) return 0;
    memset(out, 0, n);
    memcpy(out, magic, 4);
    return n;
}

bool py_pyc_detect(const u8* d, u64 n) {
    if (n < 9 || d[2] != '\r' || d[3] != '\n') return false;
    const u16 magic = (u16)(d[0] | d[1] << 8);
    const u32 ver = py_version_for_magic(magic, nullptr);
    if (!ver) return false;
    // Headers follow the magic's own version (a 3.15 magic still has the 16-byte layout).
    const u32 raw = magic_row(magic) ? magic_row(magic)->ver : ver;
    const u32 hs = py_pyc_header_size(raw > ver ? raw : ver);
    if (n < hs + 1) return false;
    if (hs == 16) {
        const u32 flags = (u32)d[4] | (u32)d[5] << 8 | (u32)d[6] << 16 | (u32)d[7] << 24;
        if (flags > 3) return false;
    }
    const u8 t = d[hs];
    return t == 'c' || t == ('c' | 0x80);
}

// ---- text sink ----

void py_put(PyOut* o, const char* s, u32 n) {
    if (!o->cap) { o->full = o->full || n; return; }
    const u32 room = o->cap - 1 - o->len;
    if (n > room) { n = room; o->full = true; }
    memcpy(o->buf + o->len, s, n);
    o->len += n;
    o->buf[o->len] = 0;
}

void py_puts(PyOut* o, const char* s) { py_put(o, s, (u32)strlen(s)); }
void py_putc(PyOut* o, char c) { py_put(o, &c, 1); }

void py_putf(PyOut* o, const char* fmt, ...) {
    char tmp[512];
    va_list ap;
    va_start(ap, fmt);
    const int n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n > 0) py_put(o, tmp, (u32)n < sizeof(tmp) ? (u32)n : (u32)sizeof(tmp) - 1);
}
