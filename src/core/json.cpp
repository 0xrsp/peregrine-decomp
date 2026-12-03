#include "core/json.h"
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static constexpr u32 MAX_DEPTH = 64;

// ---- buffers ----

void buf_append(Vec<char>* b, const char* s, u32 len) {
    if (len >= 0xFFFFFFFFu - b->count) return;
    if (!vec_reserve(b, b->count + len + 1)) return;
    if (len) memcpy(b->data + b->count, s, len);
    b->count += len;
    b->data[b->count] = 0;
}

void buf_printf(Vec<char>* b, const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    char small[512];
    va_list ap2;
    va_copy(ap2, ap);
    const int n = vsnprintf(small, sizeof(small), fmt, ap);
    if (n > 0 && n < (int)sizeof(small)) {
        buf_append(b, small, (u32)n);
    } else if (n > 0 && (u32)n < 0xFFFFFFFFu - b->count && vec_reserve(b, b->count + (u32)n + 1)) {
        vsnprintf(b->data + b->count, (size_t)n + 1, fmt, ap2);
        b->count += (u32)n;
    }
    va_end(ap2);
    va_end(ap);
}

// ---- reader ----

namespace {
struct Parser {
    JsonDoc* d;
    const char* begin;
    const char* p;
    const char* end;
};
}  // namespace

static bool fail(Parser* ps, const char* msg) {
    if (!ps->d->err[0]) snprintf(ps->d->err, sizeof(ps->d->err), "%s at offset %u", msg, (u32)(ps->p - ps->begin));
    return false;
}

static void skip_ws(Parser* ps) {
    while (ps->p < ps->end && (*ps->p == ' ' || *ps->p == '\t' || *ps->p == '\n' || *ps->p == '\r')) ++ps->p;
}

static u32 new_node(Parser* ps, u8 kind) {
    JsonNode* n = vec_push(&ps->d->nodes);
    if (!n) return JSON_NONE;
    n->kind = kind;
    n->key = JSON_NONE;
    n->next = JSON_NONE;
    n->first = JSON_NONE;
    return ps->d->nodes.count - 1;
}

static bool put_utf8(Vec<char>* s, u32 c) {
    char b[4];
    u32 n;
    if (c < 0x80) { b[0] = (char)c; n = 1; }
    else if (c < 0x800) { b[0] = (char)(0xC0 | (c >> 6)); b[1] = (char)(0x80 | (c & 0x3F)); n = 2; }
    else if (c < 0x10000) { b[0] = (char)(0xE0 | (c >> 12)); b[1] = (char)(0x80 | ((c >> 6) & 0x3F)); b[2] = (char)(0x80 | (c & 0x3F)); n = 3; }
    else { b[0] = (char)(0xF0 | (c >> 18)); b[1] = (char)(0x80 | ((c >> 12) & 0x3F)); b[2] = (char)(0x80 | ((c >> 6) & 0x3F)); b[3] = (char)(0x80 | (c & 0x3F)); n = 4; }
    for (u32 i = 0; i < n; ++i)
        if (!vec_push(s, b[i])) return false;
    return true;
}

static bool hex4(Parser* ps, u32* out) {
    if (ps->end - ps->p < 4) return false;
    u32 v = 0;
    for (u32 i = 0; i < 4; ++i) {
        const char c = ps->p[i];
        v <<= 4;
        if (c >= '0' && c <= '9') v |= (u32)(c - '0');
        else if (c >= 'a' && c <= 'f') v |= (u32)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') v |= (u32)(c - 'A' + 10);
        else return false;
    }
    ps->p += 4;
    *out = v;
    return true;
}

// Parses a string token at ps->p (on the opening quote); returns the offset of the unescaped text in strs.
static bool parse_string(Parser* ps, u32* off, u32* len) {
    Vec<char>* s = &ps->d->strs;
    ++ps->p;
    const u32 start = s->count;
    while (ps->p < ps->end && *ps->p != '"') {
        const u8 c = (u8)*ps->p;
        if (c < 0x20) return fail(ps, "control character in string");
        if (c != '\\') {
            if (!vec_push(s, (char)c)) return fail(ps, "out of memory");
            ++ps->p;
            continue;
        }
        if (++ps->p >= ps->end) return fail(ps, "unterminated escape");
        const char e = *ps->p++;
        switch (e) {
            case '"': if (!vec_push(s, '"')) return fail(ps, "out of memory"); break;
            case '\\': if (!vec_push(s, '\\')) return fail(ps, "out of memory"); break;
            case '/': if (!vec_push(s, '/')) return fail(ps, "out of memory"); break;
            case 'b': if (!vec_push(s, '\b')) return fail(ps, "out of memory"); break;
            case 'f': if (!vec_push(s, '\f')) return fail(ps, "out of memory"); break;
            case 'n': if (!vec_push(s, '\n')) return fail(ps, "out of memory"); break;
            case 'r': if (!vec_push(s, '\r')) return fail(ps, "out of memory"); break;
            case 't': if (!vec_push(s, '\t')) return fail(ps, "out of memory"); break;
            case 'u': {
                u32 cp;
                if (!hex4(ps, &cp)) return fail(ps, "bad \\u escape");
                if (cp >= 0xD800 && cp < 0xDC00) {        // high surrogate: needs the low half
                    u32 lo;
                    if (ps->end - ps->p >= 6 && ps->p[0] == '\\' && ps->p[1] == 'u') {
                        ps->p += 2;
                        if (!hex4(ps, &lo)) return fail(ps, "bad \\u escape");
                        if (lo >= 0xDC00 && lo < 0xE000) cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                        else cp = 0xFFFD;
                    } else {
                        cp = 0xFFFD;
                    }
                } else if (cp >= 0xDC00 && cp < 0xE000) {
                    cp = 0xFFFD;
                }
                if (!put_utf8(s, cp)) return fail(ps, "out of memory");
                break;
            }
            default: return fail(ps, "bad escape");
        }
    }
    if (ps->p >= ps->end) return fail(ps, "unterminated string");
    ++ps->p;
    *len = s->count - start;
    if (!vec_push(s, (char)0)) return fail(ps, "out of memory");
    *off = start;
    return true;
}

static u32 parse_value(Parser* ps, u32 depth);

static u32 parse_container(Parser* ps, u32 depth, bool object) {
    if (depth >= MAX_DEPTH) { fail(ps, "nesting too deep"); return JSON_NONE; }
    const u32 node = new_node(ps, object ? JSON_OBJECT : JSON_ARRAY);
    if (node == JSON_NONE) return JSON_NONE;
    ++ps->p;
    skip_ws(ps);
    const char close = object ? '}' : ']';
    if (ps->p < ps->end && *ps->p == close) { ++ps->p; return node; }
    u32 prev = JSON_NONE;
    for (;;) {
        skip_ws(ps);
        u32 key = JSON_NONE;
        if (object) {
            u32 klen;
            if (ps->p >= ps->end || *ps->p != '"') { fail(ps, "expected a key"); return JSON_NONE; }
            if (!parse_string(ps, &key, &klen)) return JSON_NONE;
            skip_ws(ps);
            if (ps->p >= ps->end || *ps->p != ':') { fail(ps, "expected ':'"); return JSON_NONE; }
            ++ps->p;
        }
        const u32 child = parse_value(ps, depth + 1);
        if (child == JSON_NONE) return JSON_NONE;
        JsonNode* nodes = ps->d->nodes.data;
        nodes[child].key = key;
        if (prev == JSON_NONE) nodes[node].first = child;
        else nodes[prev].next = child;
        ++nodes[node].count;
        prev = child;
        skip_ws(ps);
        if (ps->p < ps->end && *ps->p == ',') { ++ps->p; continue; }
        if (ps->p < ps->end && *ps->p == close) { ++ps->p; return node; }
        fail(ps, object ? "expected ',' or '}'" : "expected ',' or ']'");
        return JSON_NONE;
    }
}

static bool literal(Parser* ps, const char* word) {
    const u32 n = (u32)strlen(word);
    if ((u32)(ps->end - ps->p) < n || memcmp(ps->p, word, n)) return false;
    ps->p += n;
    return true;
}

static u32 parse_number(Parser* ps) {
    const char* start = ps->p;
    if (ps->p < ps->end && *ps->p == '-') ++ps->p;
    auto digits = [&]() {
        const char* s = ps->p;
        while (ps->p < ps->end && *ps->p >= '0' && *ps->p <= '9') ++ps->p;
        return ps->p > s;
    };
    if (!digits()) { fail(ps, "bad number"); return JSON_NONE; }
    if (ps->p < ps->end && *ps->p == '.') { ++ps->p; if (!digits()) { fail(ps, "bad number"); return JSON_NONE; } }
    if (ps->p < ps->end && (*ps->p == 'e' || *ps->p == 'E')) {
        ++ps->p;
        if (ps->p < ps->end && (*ps->p == '+' || *ps->p == '-')) ++ps->p;
        if (!digits()) { fail(ps, "bad number"); return JSON_NONE; }
    }
    const u32 len = (u32)(ps->p - start);
    if (len > 64) { fail(ps, "number too long"); return JSON_NONE; }
    const u32 node = new_node(ps, JSON_NUMBER);
    if (node == JSON_NONE) return JSON_NONE;
    Vec<char>* s = &ps->d->strs;
    const u32 off = s->count;
    for (u32 i = 0; i < len; ++i)
        if (!vec_push(s, start[i])) { fail(ps, "out of memory"); return JSON_NONE; }
    if (!vec_push(s, (char)0)) { fail(ps, "out of memory"); return JSON_NONE; }
    JsonNode* n = &ps->d->nodes.data[node];
    n->str = off;
    n->len = len;
    n->num = strtod(s->data + off, nullptr);
    return node;
}

static u32 parse_value(Parser* ps, u32 depth) {
    skip_ws(ps);
    if (ps->p >= ps->end) { fail(ps, "unexpected end"); return JSON_NONE; }
    const char c = *ps->p;
    if (c == '{') return parse_container(ps, depth, true);
    if (c == '[') return parse_container(ps, depth, false);
    if (c == '"') {
        u32 off, len;
        if (!parse_string(ps, &off, &len)) return JSON_NONE;
        const u32 node = new_node(ps, JSON_STRING);
        if (node == JSON_NONE) return JSON_NONE;
        ps->d->nodes.data[node].str = off;
        ps->d->nodes.data[node].len = len;
        return node;
    }
    if (c == '-' || (c >= '0' && c <= '9')) return parse_number(ps);
    if (literal(ps, "true")) return new_node(ps, JSON_TRUE);
    if (literal(ps, "false")) return new_node(ps, JSON_FALSE);
    if (literal(ps, "null")) return new_node(ps, JSON_NULL);
    fail(ps, "unexpected character");
    return JSON_NONE;
}

bool json_parse(JsonDoc* d, const char* text, u32 len) {
    d->nodes.count = 0;
    d->strs.count = 0;
    d->err[0] = 0;
    Parser ps = { d, text, text, text + len };
    const u32 root = parse_value(&ps, 0);
    if (root == JSON_NONE) {
        if (!d->err[0]) snprintf(d->err, sizeof(d->err), "out of memory");
        return false;
    }
    skip_ws(&ps);
    if (ps.p != ps.end) {
        snprintf(d->err, sizeof(d->err), "trailing characters after the value");
        return false;
    }
    return true;
}

void json_free(JsonDoc* d) {
    vec_free(&d->nodes);
    vec_free(&d->strs);
}

u32 json_get(const JsonDoc* d, u32 obj, const char* key) {
    if (obj >= d->nodes.count || d->nodes.data[obj].kind != JSON_OBJECT) return JSON_NONE;
    for (u32 c = d->nodes.data[obj].first; c != JSON_NONE; c = d->nodes.data[c].next)
        if (!strcmp(d->strs.data + d->nodes.data[c].key, key)) return c;
    return JSON_NONE;
}

const char* json_str(const JsonDoc* d, u32 n) {
    if (n >= d->nodes.count) return "";
    const JsonNode& x = d->nodes.data[n];
    return x.kind == JSON_STRING || x.kind == JSON_NUMBER ? d->strs.data + x.str : "";
}

bool json_u64(const JsonDoc* d, u32 n, u64* out) {
    if (n >= d->nodes.count) return false;
    const JsonNode& x = d->nodes.data[n];
    if (x.kind != JSON_NUMBER && x.kind != JSON_STRING) return false;
    const char* s = d->strs.data + x.str;
    if (!*s || *s == '-') return false;
    char* end = nullptr;
    const bool hex = s[0] == '0' && (s[1] == 'x' || s[1] == 'X');
    const u64 v = _strtoui64(hex ? s + 2 : s, &end, hex ? 16 : 10);
    if (!end || *end) return false;
    *out = v;
    return true;
}

bool json_bool(const JsonDoc* d, u32 n, bool* out) {
    const u8 k = json_kind(d, n);
    if (n >= d->nodes.count || (k != JSON_TRUE && k != JSON_FALSE)) return false;
    *out = k == JSON_TRUE;
    return true;
}

// ---- writer ----

void jw_init(JsonWriter* w, Vec<char>* out) {
    *w = {};
    w->out = out;
}

static void before_value(JsonWriter* w) {
    if (w->after_key) { w->after_key = false; return; }
    if (w->depth && w->depth < ARRAY_COUNT(w->need_comma)) {
        if (w->need_comma[w->depth]) buf_append(w->out, ",", 1);
        w->need_comma[w->depth] = true;
    }
}

static void jw_open(JsonWriter* w, char c) {
    before_value(w);
    buf_append(w->out, &c, 1);
    ++w->depth;
    if (w->depth < ARRAY_COUNT(w->need_comma)) w->need_comma[w->depth] = false;
}

static void jw_close(JsonWriter* w, char c) {
    buf_append(w->out, &c, 1);
    if (w->depth) --w->depth;
}

void jw_obj_begin(JsonWriter* w) { jw_open(w, '{'); }
void jw_obj_end(JsonWriter* w) { jw_close(w, '}'); }
void jw_arr_begin(JsonWriter* w) { jw_open(w, '['); }
void jw_arr_end(JsonWriter* w) { jw_close(w, ']'); }

void jw_key(JsonWriter* w, const char* key) {
    before_value(w);
    buf_append(w->out, "\"", 1);
    json_escape(w->out, key, (u32)strlen(key));
    buf_append(w->out, "\":", 2);
    w->after_key = true;
}

// Length of a valid UTF-8 sequence at s (max `left` bytes), or 0 if invalid.
static u32 utf8_seq(const u8* s, u32 left) {
    const u8 c = s[0];
    u32 n;
    u32 cp;
    if (c < 0x80) return 1;
    if ((c & 0xE0) == 0xC0) { n = 2; cp = c & 0x1F; }
    else if ((c & 0xF0) == 0xE0) { n = 3; cp = c & 0x0F; }
    else if ((c & 0xF8) == 0xF0) { n = 4; cp = c & 0x07; }
    else return 0;
    if (n > left) return 0;
    for (u32 i = 1; i < n; ++i) {
        if ((s[i] & 0xC0) != 0x80) return 0;
        cp = (cp << 6) | (s[i] & 0x3F);
    }
    if ((n == 2 && cp < 0x80) || (n == 3 && cp < 0x800) || (n == 4 && (cp < 0x10000 || cp > 0x10FFFF))) return 0;
    if (cp >= 0xD800 && cp < 0xE000) return 0;
    return n;
}

void json_escape(Vec<char>* out, const char* str, u32 len) {
    const u8* s = (const u8*)str;
    u32 i = 0;
    while (i < len) {
        u32 run = i;      // copy plain runs in one append
        while (run < len && s[run] >= 0x20 && s[run] < 0x80 && s[run] != '"' && s[run] != '\\') ++run;
        if (run > i) { buf_append(out, str + i, run - i); i = run; continue; }
        const u8 c = s[i];
        if (c == '"') { buf_append(out, "\\\"", 2); ++i; continue; }
        if (c == '\\') { buf_append(out, "\\\\", 2); ++i; continue; }
        if (c == '\n') { buf_append(out, "\\n", 2); ++i; continue; }
        if (c == '\r') { buf_append(out, "\\r", 2); ++i; continue; }
        if (c == '\t') { buf_append(out, "\\t", 2); ++i; continue; }
        if (c < 0x20) { buf_printf(out, "\\u%04x", c); ++i; continue; }
        const u32 n = utf8_seq(s + i, len - i);
        if (n) buf_append(out, str + i, n);
        else buf_append(out, "\xEF\xBF\xBD", 3);
        i += n ? n : 1;
    }
}

void jw_str_n(JsonWriter* w, const char* s, u32 len) {
    before_value(w);
    buf_append(w->out, "\"", 1);
    json_escape(w->out, s, len);
    buf_append(w->out, "\"", 1);
}

void jw_str(JsonWriter* w, const char* s) { jw_str_n(w, s ? s : "", s ? (u32)strlen(s) : 0); }
// Numbers are the bulk of large exports: formatted by hand (same text as %llu / "0x%llX").
void jw_u64(JsonWriter* w, u64 v) {
    before_value(w);
    char t[24];
    u32 n = sizeof(t);
    do { t[--n] = (char)('0' + v % 10); v /= 10; } while (v);
    buf_append(w->out, t + n, (u32)sizeof(t) - n);
}
void jw_i64(JsonWriter* w, i64 v) { before_value(w); buf_printf(w->out, "%lld", (long long)v); }
void jw_f64(JsonWriter* w, f64 v) {
    before_value(w);
    if (v != v || v - v != 0) buf_append(w->out, "null", 4);        // NaN / inf aren't JSON
    else buf_printf(w->out, "%.17g", v);
}
void jw_bool(JsonWriter* w, bool v) { before_value(w); buf_append(w->out, v ? "true" : "false", v ? 4 : 5); }
void jw_null(JsonWriter* w) { before_value(w); buf_append(w->out, "null", 4); }
void jw_hex(JsonWriter* w, u64 v) {
    before_value(w);
    char t[24];
    u32 n = sizeof(t);
    t[--n] = '"';
    do { t[--n] = "0123456789ABCDEF"[v & 15]; v >>= 4; } while (v);
    t[--n] = 'x';
    t[--n] = '0';
    t[--n] = '"';
    buf_append(w->out, t + n, (u32)sizeof(t) - n);
}
void jw_raw(JsonWriter* w, const char* json, u32 len) { before_value(w); buf_append(w->out, json, len); }
