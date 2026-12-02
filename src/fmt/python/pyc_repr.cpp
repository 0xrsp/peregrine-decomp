// repr() of marshal objects as CPython prints them (dis argreprs and constants): float_repr (shortest round-trip,
// 'r' format), unicode_repr (quote choice, escapes, str.isprintable from the generated Unicode table), bytes_repr,
// arbitrary-precision ints, containers, code objects.
#include "fmt/python/pyc_internal.h"
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

constexpr u32 REPR_MAX_DEPTH = 300;         // nested containers (frames are small: ~100 bytes each)

// Shortest decimal digits that read back as v (v finite, > 0). Returns the digit count, *decpt = position of the
// decimal point relative to the first digit (value = 0.DIGITS * 10^decpt).
u32 shortest_digits(double v, char* digits, i32* decpt) {
    char buf[64];
    for (int prec = 1; prec <= 17; ++prec) {
        snprintf(buf, sizeof(buf), "%.*e", prec - 1, v);
        if (strtod(buf, nullptr) == v || prec == 17) {
            u32 n = 0;
            const char* p = buf;
            for (; *p && *p != 'e'; ++p)
                if (*p >= '0' && *p <= '9') digits[n++] = *p;
            const int e = *p == 'e' ? atoi(p + 1) : 0;
            while (n > 1 && digits[n - 1] == '0') --n;
            digits[n] = 0;
            *decpt = e + 1;
            return n;
        }
    }
    digits[0] = '0';
    digits[1] = 0;
    *decpt = 1;
    return 1;
}

void put_u32_hex(PyOut* o, const char* prefix, u32 v, u32 width) {
    char tmp[16];
    snprintf(tmp, sizeof(tmp), "%s%0*x", prefix, (int)width, v);
    py_puts(o, tmp);
}

// Decodes one UTF-8 sequence (surrogates allowed: marshal writes them with surrogatepass). Returns the byte count;
// 0 for an invalid sequence (the caller escapes the byte).
u32 utf8_next(const u8* s, u32 n, u32* cp) {
    const u8 c = s[0];
    if (c < 0x80) { *cp = c; return 1; }
    u32 len, v;
    if ((c & 0xE0) == 0xC0) { len = 2; v = c & 0x1F; }
    else if ((c & 0xF0) == 0xE0) { len = 3; v = c & 0x0F; }
    else if ((c & 0xF8) == 0xF0) { len = 4; v = c & 0x07; }
    else return 0;
    if (len > n) return 0;
    for (u32 k = 1; k < len; ++k) {
        if ((s[k] & 0xC0) != 0x80) return 0;
        v = v << 6 | (s[k] & 0x3F);
    }
    if ((len == 2 && v < 0x80) || (len == 3 && v < 0x800) || (len == 4 && (v < 0x10000 || v > 0x10FFFF))) return 0;
    *cp = v;
    return len;
}

void repr_long(PyOut* o, const PyMarshal* m, const PyObj* x, bool py2) {
    const u32 n = x->n;
    if ((u64)x->at + 2ull * n > m->size) { py_puts(o, "<long>"); return; }
    if (n == 0) { py_puts(o, py2 ? "0L" : "0"); return; }
    // 15-bit digits: 1000 = ~4500 decimal digits (CPython refuses str() beyond 4300 digits; conversion is quadratic).
    constexpr u32 MAX_DIGITS = 1000;
    if (n > MAX_DIGITS) { py_putf(o, "<int of %u digits>", n * 15); return; }
    // Little-endian base 2^15 -> repeated division by 10^4 (digits stay < 2^15, remainder * 2^15 + d fits in u32).
    u16* d = (u16*)malloc((size_t)n * sizeof(u16));
    const u32 max_chunks = n * 15 / 13 + 2;             // 10^4 > 2^13
    u16* chunks = (u16*)malloc((size_t)max_chunks * sizeof(u16));
    if (!d || !chunks) { free(d); free(chunks); py_puts(o, "<long>"); return; }
    const u8* p = m->data + x->at;
    for (u32 k = 0; k < n; ++k) d[k] = (u16)(p[2 * k] | p[2 * k + 1] << 8);
    u32 len = n, nc = 0;
    while (len && d[len - 1] == 0) --len;
    while (len && nc < max_chunks) {
        u32 rem = 0;
        for (u32 k = len; k-- > 0;) {
            const u32 cur = rem << 15 | d[k];
            d[k] = (u16)(cur / 10000);
            rem = cur % 10000;
        }
        chunks[nc++] = (u16)rem;
        while (len && d[len - 1] == 0) --len;
    }
    if (x->flags & PYF_NEG) py_putc(o, '-');
    if (!nc) py_putc(o, '0');
    else {
        py_putf(o, "%u", chunks[nc - 1]);
        for (u32 k = nc - 1; k-- > 0;) py_putf(o, "%04u", chunks[k]);
    }
    if (py2) py_putc(o, 'L');
    free(d);
    free(chunks);
}

void repr_rec(PyOut* o, const PyMarshal* m, u32 id, u32 ver, u32 depth);

// code_repr: "<code object NAME at 0x..., file "FILE", line N>" with the address written as 0x0 (deterministic).
void repr_code(PyOut* o, const PyMarshal* m, const PyObj* x) {
    const PyCode* c = x->at < m->code_count ? &m->codes[x->at] : nullptr;
    if (!c || c->obj == PY_NO_OBJ) { py_puts(o, "<code object>"); return; }
    u32 nn, fn;
    const char* name = py_str(m, c->name, &nn);
    const char* file = py_str(m, c->filename, &fn);
    py_puts(o, "<code object ");
    py_put(o, name, nn);
    py_puts(o, " at 0x0, file \"");
    py_put(o, file, fn);
    py_putf(o, "\", line %d>", c->firstlineno);
}

void repr_seq(PyOut* o, const PyMarshal* m, const PyObj* x, u32 ver, u32 depth, const char* open, const char* close,
              bool tuple1) {
    py_puts(o, open);
    for (u32 k = 0; k < x->n && !o->full; ++k) {
        if (k) py_puts(o, ", ");
        const u32 c = (u64)x->at + k < m->item_count ? m->items[x->at + k] : PY_NO_OBJ;
        repr_rec(o, m, c, ver, depth + 1);
    }
    if (tuple1 && x->n == 1) py_putc(o, ',');
    py_puts(o, close);
}

void repr_rec(PyOut* o, const PyMarshal* m, u32 id, u32 ver, u32 depth) {
    const PyObj* x = py_obj(m, id);
    if (!x) { py_puts(o, "NULL"); return; }
    if (depth > REPR_MAX_DEPTH || o->full) { py_puts(o, "..."); return; }
    const bool py2 = ver < 0x0300;
    switch (x->kind) {
        case PYT_NULL: py_puts(o, "NULL"); break;
        case PYT_NONE: py_puts(o, "None"); break;
        case PYT_TRUE: py_puts(o, "True"); break;
        case PYT_FALSE: py_puts(o, "False"); break;
        case PYT_ELLIPSIS: py_puts(o, "Ellipsis"); break;
        case PYT_STOPITER: py_puts(o, py2 ? "<type 'exceptions.StopIteration'>" : "<class 'StopIteration'>"); break;
        case PYT_INT: py_putf(o, "%lld", (long long)x->i); break;
        case PYT_LONG: repr_long(o, m, x, py2); break;
        case PYT_FLOAT: py_repr_float(o, x->f[0], true); break;
        case PYT_COMPLEX: {
            const double re = x->f[0], im = x->f[1];
            if (re == 0.0 && !signbit(re)) {
                py_repr_float(o, im, false);
                py_putc(o, 'j');
            } else {
                py_putc(o, '(');
                py_repr_float(o, re, false);
                if (!signbit(im) || isnan(im)) py_putc(o, '+');
                py_repr_float(o, im, false);
                py_puts(o, "j)");
            }
            break;
        }
        case PYT_BYTES:
            if ((u64)x->at + x->n > m->size) { py_puts(o, "b''"); break; }
            py_repr_bytes(o, m->data + x->at, x->n, py2);
            break;
        case PYT_STR:
            if ((u64)x->at + x->n > m->size) { py_puts(o, "''"); break; }
            py_repr_utf8(o, (const char*)m->data + x->at, x->n, py2);
            break;
        case PYT_TUPLE: repr_seq(o, m, x, ver, depth, "(", ")", true); break;
        case PYT_LIST: repr_seq(o, m, x, ver, depth, "[", "]", false); break;
        case PYT_SET:
            if (!x->n) py_puts(o, "set()");
            else if (py2) repr_seq(o, m, x, ver, depth, "set([", "])", false);
            else repr_seq(o, m, x, ver, depth, "{", "}", false);
            break;
        case PYT_FROZENSET:
            if (!x->n) py_puts(o, "frozenset()");
            else if (py2) repr_seq(o, m, x, ver, depth, "frozenset([", "])", false);
            else repr_seq(o, m, x, ver, depth, "frozenset({", "})", false);
            break;
        case PYT_DICT:
            py_putc(o, '{');
            for (u32 k = 0; k < x->n && !o->full; ++k) {
                if (k) py_puts(o, ", ");
                const u64 at = (u64)x->at + 2ull * k;
                repr_rec(o, m, at < m->item_count ? m->items[at] : PY_NO_OBJ, ver, depth + 1);
                py_puts(o, ": ");
                repr_rec(o, m, at + 1 < m->item_count ? m->items[at + 1] : PY_NO_OBJ, ver, depth + 1);
            }
            py_putc(o, '}');
            break;
        case PYT_SLICE: repr_seq(o, m, x, ver, depth, "slice(", ")", false); break;
        case PYT_CODE: repr_code(o, m, x); break;
        default: py_puts(o, "<unknown>"); break;
    }
}

}  // namespace

void py_repr_float(PyOut* o, double v, bool add_dot_0) {
    if (isnan(v)) { py_puts(o, "nan"); return; }
    if (isinf(v)) { py_puts(o, v < 0 ? "-inf" : "inf"); return; }
    if (signbit(v)) { py_putc(o, '-'); v = -v; }
    if (v == 0) { py_puts(o, add_dot_0 ? "0.0" : "0"); return; }
    char d[32];
    i32 decpt;
    const u32 n = shortest_digits(v, d, &decpt);
    if (decpt <= -4 || decpt > 16) {
        py_putc(o, d[0]);
        if (n > 1) { py_putc(o, '.'); py_put(o, d + 1, n - 1); }
        const i32 e = decpt - 1;
        py_putf(o, "e%c%02d", e < 0 ? '-' : '+', e < 0 ? -e : e);
    } else if (decpt <= 0) {
        py_puts(o, "0.");
        for (i32 k = 0; k < -decpt; ++k) py_putc(o, '0');
        py_put(o, d, n);
    } else if ((u32)decpt >= n) {
        py_put(o, d, n);
        for (u32 k = n; k < (u32)decpt; ++k) py_putc(o, '0');
        if (add_dot_0) py_puts(o, ".0");
    } else {
        py_put(o, d, (u32)decpt);
        py_putc(o, '.');
        py_put(o, d + decpt, n - (u32)decpt);
    }
}

void py_repr_utf8(PyOut* o, const char* s, u32 n, bool py2_unicode) {
    const u8* p = (const u8*)s;
    // Quote choice (unicode_repr): single quotes unless the text has ' and no ".
    bool sq = false, dq = false;
    for (u32 i = 0; i < n; ++i) { sq |= p[i] == '\''; dq |= p[i] == '"'; }
    const char q = sq && !dq ? '"' : '\'';
    if (py2_unicode) py_putc(o, 'u');
    py_putc(o, q);
    for (u32 i = 0; i < n && !o->full;) {
        u32 cp;
        const u32 len = utf8_next(p + i, n - i, &cp);
        if (!len) { put_u32_hex(o, "\\x", p[i], 2); ++i; continue; }
        i += len;
        if (cp == (u32)q || cp == '\\') { py_putc(o, '\\'); py_putc(o, (char)cp); }
        else if (cp == '\t') py_puts(o, "\\t");
        else if (cp == '\n') py_puts(o, "\\n");
        else if (cp == '\r') py_puts(o, "\\r");
        else if (cp < ' ' || cp == 0x7F) put_u32_hex(o, "\\x", cp, 2);
        else if (cp < 0x7F) py_putc(o, (char)cp);
        else if (!py2_unicode && py_unicode_printable(cp)) py_put(o, (const char*)p + i - len, len);
        else if (cp <= 0xFF) put_u32_hex(o, "\\x", cp, 2);
        else if (cp <= 0xFFFF) put_u32_hex(o, "\\u", cp, 4);
        else put_u32_hex(o, "\\U", cp, 8);
    }
    py_putc(o, q);
}

void py_repr_bytes(PyOut* o, const u8* s, u32 n, bool py2_str) {
    bool sq = false, dq = false;
    for (u32 i = 0; i < n; ++i) { sq |= s[i] == '\''; dq |= s[i] == '"'; }
    const char q = sq && !dq ? '"' : '\'';
    if (!py2_str) py_putc(o, 'b');
    py_putc(o, q);
    for (u32 i = 0; i < n && !o->full; ++i) {
        const u8 c = s[i];
        if (c == (u8)q || c == '\\') { py_putc(o, '\\'); py_putc(o, (char)c); }
        else if (c == '\t') py_puts(o, "\\t");
        else if (c == '\n') py_puts(o, "\\n");
        else if (c == '\r') py_puts(o, "\\r");
        else if (c < ' ' || c >= 0x7F) put_u32_hex(o, "\\x", c, 2);
        else py_putc(o, (char)c);
    }
    py_putc(o, q);
}

void py_repr(PyOut* o, const PyMarshal* m, u32 id, u32 ver) { repr_rec(o, m, id, ver, 0); }
