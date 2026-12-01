// Rust demanglers. v0 (`_R...`, RFC 2603) follows LLVM's RustDemangle output (llvm-cxxfilt is the test ground truth):
// no crate disambiguators or hashes, closures as {closure#N}. Legacy (`_ZN...17h<hash>E`) follows rustc-demangle:
// `$LT$`-style escapes decoded, `..` as `::`, the hash kept as a last `::h...` component unless DEM_NAME_ONLY.
#include "demangle/internal.h"
#include <string.h>

namespace {

constexpr u32 MAX_RECURSION = 200;

struct Rv0 {
    const char* in;
    u32 n;
    u32 pos;
    DemOut* o;
    bool error;
    bool print;
    u32 recursion;
    u64 bound_lifetimes;
    u32 steps;
    uintptr_t stack_base;
};

static bool is_digit(char c) { return c >= '0' && c <= '9'; }
static bool is_lower(char c) { return c >= 'a' && c <= 'z'; }
static bool is_upper(char c) { return c >= 'A' && c <= 'Z'; }
static bool is_valid(char c) { return is_digit(c) || is_lower(c) || is_upper(c) || c == '_'; }

static char look(Rv0* d) { return d->error || d->pos >= d->n ? 0 : d->in[d->pos]; }
static char consume(Rv0* d) {
    if (d->error || d->pos >= d->n) {
        d->error = true;
        return 0;
    }
    return d->in[d->pos++];
}
static bool consume_if(Rv0* d, char c) {
    if (d->error || d->pos >= d->n || d->in[d->pos] != c) return false;
    ++d->pos;
    return true;
}

static void put(Rv0* d, const char* s, u32 n) {
    if (d->error || !d->print) return;
    dem_putn(d->o, s, n);
    if (d->o->overflow) d->error = true;
}
static void put(Rv0* d, const char* s) { put(d, s, (u32)strlen(s)); }
static void putc_(Rv0* d, char c) { put(d, &c, 1); }
static void put_u64(Rv0* d, u64 v) {
    if (d->error || !d->print) return;
    dem_putu(d->o, v);
    if (d->o->overflow) d->error = true;
}

static bool add_assign(Rv0* d, u64* a, u64 b) {
    if (*a > ~0ull - b) {
        d->error = true;
        return false;
    }
    *a += b;
    return true;
}
static bool mul_assign(Rv0* d, u64* a, u64 b) {
    if (b != 0 && *a > ~0ull / b) {
        d->error = true;
        return false;
    }
    *a *= b;
    return true;
}

static u64 parse_base62(Rv0* d) {
    if (consume_if(d, '_')) return 0;
    u64 v = 0;
    for (;;) {
        char c = consume(d);
        u64 digit;
        if (c == '_') break;
        if (is_digit(c)) digit = (u64)(c - '0');
        else if (is_lower(c)) digit = 10 + (u64)(c - 'a');
        else if (is_upper(c)) digit = 36 + (u64)(c - 'A');
        else {
            d->error = true;
            return 0;
        }
        if (!mul_assign(d, &v, 62) || !add_assign(d, &v, digit)) return 0;
    }
    if (!add_assign(d, &v, 1)) return 0;
    return v;
}

static u64 parse_opt_base62(Rv0* d, char tag) {
    if (!consume_if(d, tag)) return 0;
    u64 v = parse_base62(d);
    if (d->error || !add_assign(d, &v, 1)) return 0;
    return v;
}

static u64 parse_decimal(Rv0* d) {
    char c = look(d);
    if (!is_digit(c)) {
        d->error = true;
        return 0;
    }
    if (c == '0') {
        consume(d);
        return 0;
    }
    u64 v = 0;
    while (is_digit(look(d))) {
        if (!mul_assign(d, &v, 10)) return 0;
        if (!add_assign(d, &v, (u64)(consume(d) - '0'))) return 0;
    }
    return v;
}

// Hex number ending in '_'; *digits / *ndigits get the digit text.
static u64 parse_hex(Rv0* d, const char** digits, u32* ndigits) {
    u32 start = d->pos;
    u64 v = 0;
    char c0 = look(d);
    if (!(is_digit(c0) || (c0 >= 'a' && c0 <= 'f'))) d->error = true;
    if (consume_if(d, '0')) {
        if (!consume_if(d, '_')) d->error = true;
    } else {
        while (!d->error && !consume_if(d, '_')) {
            char c = consume(d);
            v *= 16;
            if (is_digit(c)) v += (u64)(c - '0');
            else if (c >= 'a' && c <= 'f') v += 10 + (u64)(c - 'a');
            else d->error = true;
        }
    }
    if (d->error) {
        *digits = nullptr;
        *ndigits = 0;
        return 0;
    }
    *digits = d->in + start;
    *ndigits = d->pos - 1 - start;
    return v;
}

struct Ident {
    const char* p;
    u32 n;
    bool punycode;
};

static Ident parse_ident(Rv0* d) {
    bool puny = consume_if(d, 'u');
    u64 bytes = parse_decimal(d);
    consume_if(d, '_');
    if (d->error || bytes > d->n - d->pos) {
        d->error = true;
        return {};
    }
    Ident id = { d->in + d->pos, (u32)bytes, puny };
    d->pos += (u32)bytes;
    for (u32 i = 0; i < id.n; ++i) {
        if (!is_valid(id.p[i])) {
            d->error = true;
            return {};
        }
    }
    return id;
}

static bool encode_utf8(u32 cp, char* out, u32* len) {
    if (cp >= 0xD800 && cp <= 0xDFFF) return false;
    if (cp < 0x80) {
        out[0] = (char)cp;
        *len = 1;
    } else if (cp < 0x800) {
        out[0] = (char)(0xC0 | (cp >> 6));
        out[1] = (char)(0x80 | (cp & 0x3F));
        *len = 2;
    } else if (cp < 0x10000) {
        out[0] = (char)(0xE0 | (cp >> 12));
        out[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
        out[2] = (char)(0x80 | (cp & 0x3F));
        *len = 3;
    } else if (cp < 0x110000) {
        out[0] = (char)(0xF0 | (cp >> 18));
        out[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
        out[2] = (char)(0x80 | ((cp >> 6) & 0x3F));
        out[3] = (char)(0x80 | (cp & 0x3F));
        *len = 4;
    } else {
        return false;
    }
    return true;
}

// RFC 3492 punycode with '_' as the delimiter (Rust's variant). Identifiers are at most a few hundred code points.
static bool decode_punycode(Rv0* d, const char* in, u32 n) {
    constexpr u32 MAX_CP = 1024;
    u32 cps[MAX_CP];
    u32 count = 0;
    u32 idx = 0;
    u32 delim = n;
    for (u32 i = 0; i < n; ++i)
        if (in[i] == '_') delim = i;
    if (delim != n) {
        for (; idx != delim; ++idx) {
            if (!is_valid(in[idx]) || count >= MAX_CP) return false;
            cps[count++] = (u8)in[idx];
        }
        ++idx;
    }
    const u64 base = 36, tmin = 1, tmax = 26, skew = 38;
    u64 damp = 700, bias = 72, cp = 0x80;
    for (u64 i = 0; idx != n; ++i) {
        u64 old_i = i, w = 1;
        for (u64 k = base;; k += base) {
            if (idx == n) return false;
            char c = in[idx++];
            u64 digit;
            if (is_lower(c)) digit = (u64)(c - 'a');
            else if (is_digit(c)) digit = 26 + (u64)(c - '0');
            else return false;
            if (digit > (~0ull - i) / w) return false;
            i += digit * w;
            u64 t = k <= bias ? tmin : k >= bias + tmax ? tmax : k - bias;
            if (digit < t) break;
            if (w > ~0ull / (base - t)) return false;
            w *= base - t;
        }
        u64 points = count + 1;
        u64 delta = (i - old_i) / damp;
        damp = 2;
        delta += delta / points;
        u64 kk = 0;
        while (delta > (base - tmin) * tmax / 2) {
            delta /= base - tmin;
            kk += base;
        }
        bias = kk + (base - tmin + 1) * delta / (delta + skew);
        if (i / points > ~0ull - cp) return false;
        cp += i / points;
        i %= points;
        if (count >= MAX_CP || cp > 0x10FFFF) return false;
        memmove(cps + i + 1, cps + i, (count - i) * sizeof(u32));
        cps[i] = (u32)cp;
        ++count;
    }
    for (u32 j = 0; j < count; ++j) {
        if (cps[j] == 0) continue;
        char u[4];
        u32 len;
        if (!encode_utf8(cps[j], u, &len)) return false;
        put(d, u, len);
    }
    return true;
}

static void print_ident(Rv0* d, Ident id) {
    if (d->error || !d->print) return;
    if (id.punycode) {
        if (!decode_punycode(d, id.p, id.n)) d->error = true;
    } else {
        put(d, id.p, id.n);
    }
}

static void print_lifetime(Rv0* d, u64 index) {
    if (index == 0) {
        put(d, "'_");
        return;
    }
    if (index - 1 >= d->bound_lifetimes) {
        d->error = true;
        return;
    }
    u64 depth = d->bound_lifetimes - index;
    putc_(d, '\'');
    if (depth < 26) {
        putc_(d, (char)('a' + depth));
    } else {
        putc_(d, 'z');
        put_u64(d, depth - 26 + 1);
    }
}

static const char* basic_type(char c) {
    switch (c) {
    case 'a': return "i8";
    case 'b': return "bool";
    case 'c': return "char";
    case 'd': return "f64";
    case 'e': return "str";
    case 'f': return "f32";
    case 'h': return "u8";
    case 'i': return "isize";
    case 'j': return "usize";
    case 'l': return "i32";
    case 'm': return "u32";
    case 'n': return "i128";
    case 'o': return "u128";
    case 's': return "i16";
    case 't': return "u16";
    case 'u': return "()";
    case 'v': return "...";
    case 'x': return "i64";
    case 'y': return "u64";
    case 'z': return "!";
    case 'p': return "_";
    }
    return nullptr;
}

enum InType : u8 { IN_TYPE_NO, IN_TYPE_YES };

static bool enter(Rv0* d) {
    if (d->error || d->recursion >= MAX_RECURSION || ++d->steps > DEM_MAX_STEPS || !dem_stack_ok(d->stack_base)) {
        d->error = true;
        return false;
    }
    ++d->recursion;
    return true;
}

static bool demangle_path(Rv0* d, InType in_type, bool leave_open = false);
static void demangle_type(Rv0* d);
static void demangle_const(Rv0* d);

// <backref> = "B" <base-62-number>: re-parse an earlier position (only while printing).
template <class F> static void backref(Rv0* d, F f) {
    u64 target = parse_base62(d);
    if (d->error || target >= d->pos) {
        d->error = true;
        return;
    }
    if (!d->print) return;
    u32 saved = d->pos;
    d->pos = (u32)target;
    f();
    d->pos = saved;
}

static void demangle_impl_path(Rv0* d, InType in_type) {
    bool saved = d->print;
    d->print = false;
    parse_opt_base62(d, 's');
    demangle_path(d, in_type);
    d->print = saved;
}

static void demangle_generic_arg(Rv0* d) {
    if (consume_if(d, 'L')) print_lifetime(d, parse_base62(d));
    else if (consume_if(d, 'K')) demangle_const(d);
    else demangle_type(d);
}

static void demangle_optional_binder(Rv0* d) {
    u64 binder = parse_opt_base62(d, 'G');
    if (d->error || binder == 0) return;
    if (binder >= d->n - d->bound_lifetimes) {
        d->error = true;
        return;
    }
    put(d, "for<");
    for (u64 i = 0; i != binder && !d->error; ++i) {
        d->bound_lifetimes += 1;
        if (i > 0) put(d, ", ");
        print_lifetime(d, 1);
    }
    put(d, "> ");
}

static void demangle_fn_sig(Rv0* d) {
    u64 saved = d->bound_lifetimes;
    demangle_optional_binder(d);
    if (consume_if(d, 'U')) put(d, "unsafe ");
    if (consume_if(d, 'K')) {
        put(d, "extern \"");
        if (consume_if(d, 'C')) {
            put(d, "C");
        } else {
            Ident id = parse_ident(d);
            if (id.punycode) d->error = true;
            for (u32 i = 0; i < id.n; ++i) putc_(d, id.p[i] == '_' ? '-' : id.p[i]);
        }
        put(d, "\" ");
    }
    put(d, "fn(");
    for (u32 i = 0; !d->error && !consume_if(d, 'E'); ++i) {
        if (i > 0) put(d, ", ");
        demangle_type(d);
    }
    put(d, ")");
    if (!consume_if(d, 'u')) {
        put(d, " -> ");
        demangle_type(d);
    }
    d->bound_lifetimes = saved;
}

static void demangle_dyn_trait(Rv0* d) {
    bool open = demangle_path(d, IN_TYPE_YES, true);
    while (!d->error && consume_if(d, 'p')) {
        if (!open) {
            open = true;
            putc_(d, '<');
        } else {
            put(d, ", ");
        }
        Ident id = parse_ident(d);
        put(d, id.p, id.n);
        put(d, " = ");
        demangle_type(d);
    }
    if (open) put(d, ">");
}

static void demangle_dyn_bounds(Rv0* d) {
    u64 saved = d->bound_lifetimes;
    put(d, "dyn ");
    demangle_optional_binder(d);
    for (u32 i = 0; !d->error && !consume_if(d, 'E'); ++i) {
        if (i > 0) put(d, " + ");
        demangle_dyn_trait(d);
    }
    d->bound_lifetimes = saved;
}

static void demangle_type(Rv0* d) {
    if (!enter(d)) return;
    u32 start = d->pos;
    char c = consume(d);
    if (const char* b = basic_type(c)) {
        put(d, b);
        --d->recursion;
        return;
    }
    switch (c) {
    case 'A':
        put(d, "[");
        demangle_type(d);
        put(d, "; ");
        demangle_const(d);
        put(d, "]");
        break;
    case 'S':
        put(d, "[");
        demangle_type(d);
        put(d, "]");
        break;
    case 'T': {
        put(d, "(");
        u32 i = 0;
        for (; !d->error && !consume_if(d, 'E'); ++i) {
            if (i > 0) put(d, ", ");
            demangle_type(d);
        }
        if (i == 1) put(d, ",");
        put(d, ")");
        break;
    }
    case 'R':
    case 'Q':
        putc_(d, '&');
        if (consume_if(d, 'L')) {
            if (u64 lt = parse_base62(d)) {
                print_lifetime(d, lt);
                putc_(d, ' ');
            }
        }
        if (c == 'Q') put(d, "mut ");
        demangle_type(d);
        break;
    case 'P':
        put(d, "*const ");
        demangle_type(d);
        break;
    case 'O':
        put(d, "*mut ");
        demangle_type(d);
        break;
    case 'F': demangle_fn_sig(d); break;
    case 'D':
        demangle_dyn_bounds(d);
        if (consume_if(d, 'L')) {
            if (u64 lt = parse_base62(d)) {
                put(d, " + ");
                print_lifetime(d, lt);
            }
        } else {
            d->error = true;
        }
        break;
    case 'B': backref(d, [&] { demangle_type(d); }); break;
    default:
        d->pos = start;
        demangle_path(d, IN_TYPE_YES);
        break;
    }
    --d->recursion;
}

static void demangle_const_int(Rv0* d) {
    if (consume_if(d, 'n')) putc_(d, '-');
    const char* digits;
    u32 nd;
    u64 v = parse_hex(d, &digits, &nd);
    if (nd <= 16) {
        put_u64(d, v);
    } else {
        put(d, "0x");
        put(d, digits, nd);
    }
}

static void demangle_const_bool(Rv0* d) {
    const char* digits;
    u32 nd;
    parse_hex(d, &digits, &nd);
    if (nd == 1 && digits[0] == '0') put(d, "false");
    else if (nd == 1 && digits[0] == '1') put(d, "true");
    else d->error = true;
}

static void demangle_const_char(Rv0* d) {
    const char* digits;
    u32 nd;
    u64 cp = parse_hex(d, &digits, &nd);
    if (d->error || nd > 6) {
        d->error = true;
        return;
    }
    putc_(d, '\'');
    switch (cp) {
    case '\t': put(d, "\\t"); break;
    case '\r': put(d, "\\r"); break;
    case '\n': put(d, "\\n"); break;
    case '\\': put(d, "\\\\"); break;
    case '"': put(d, "\""); break;
    case '\'': put(d, "\\'"); break;
    default:
        if (cp >= 0x20 && cp <= 0x7e) {
            putc_(d, (char)cp);
        } else {
            put(d, "\\u{");
            put(d, digits, nd);
            putc_(d, '}');
        }
        break;
    }
    putc_(d, '\'');
}

static void demangle_const(Rv0* d) {
    if (!enter(d)) return;
    char c = consume(d);
    switch (c) {
    case 'a':
    case 's':
    case 'l':
    case 'x':
    case 'n':
    case 'i':
    case 'h':
    case 't':
    case 'm':
    case 'y':
    case 'o':
    case 'j': demangle_const_int(d); break;
    case 'b': demangle_const_bool(d); break;
    case 'c': demangle_const_char(d); break;
    case 'p': putc_(d, '_'); break;
    case 'B': backref(d, [&] { demangle_const(d); }); break;
    default: d->error = true; break;
    }
    --d->recursion;
}

// Returns whether generic arguments were left open (leave_open, for dyn trait bindings).
static bool demangle_path(Rv0* d, InType in_type, bool leave_open) {
    if (!enter(d)) return false;
    bool open = false;
    switch (consume(d)) {
    case 'C':
        parse_opt_base62(d, 's');
        print_ident(d, parse_ident(d));
        break;
    case 'M':
        demangle_impl_path(d, in_type);
        put(d, "<");
        demangle_type(d);
        put(d, ">");
        break;
    case 'X':
        demangle_impl_path(d, in_type);
        put(d, "<");
        demangle_type(d);
        put(d, " as ");
        demangle_path(d, IN_TYPE_YES);
        put(d, ">");
        break;
    case 'Y':
        put(d, "<");
        demangle_type(d);
        put(d, " as ");
        demangle_path(d, IN_TYPE_YES);
        put(d, ">");
        break;
    case 'N': {
        char ns = consume(d);
        if (!is_lower(ns) && !is_upper(ns)) {
            d->error = true;
            break;
        }
        demangle_path(d, in_type);
        u64 dis = parse_opt_base62(d, 's');
        Ident id = parse_ident(d);
        if (is_upper(ns)) {
            put(d, "::{");
            if (ns == 'C') put(d, "closure");
            else if (ns == 'S') put(d, "shim");
            else putc_(d, ns);
            if (id.n) {
                put(d, ":");
                print_ident(d, id);
            }
            putc_(d, '#');
            put_u64(d, dis);
            putc_(d, '}');
        } else if (id.n) {
            put(d, "::");
            print_ident(d, id);
        }
        break;
    }
    case 'I': {
        demangle_path(d, in_type);
        if (in_type == IN_TYPE_NO) put(d, "::");
        put(d, "<");
        for (u32 i = 0; !d->error && !consume_if(d, 'E'); ++i) {
            if (i > 0) put(d, ", ");
            demangle_generic_arg(d);
        }
        if (leave_open) open = true;
        else put(d, ">");
        break;
    }
    case 'B': backref(d, [&] { open = demangle_path(d, in_type, leave_open); }); break;
    default: d->error = true; break;
    }
    --d->recursion;
    return open;
}

static bool is_hex_lower(char c) { return is_digit(c) || (c >= 'a' && c <= 'f'); }

}  // namespace

bool dem_rust_v0(const char* s, u32 len, DemOut* out, u32 flags) {
    (void)flags;
    if (len < 2 || s[0] != '_' || s[1] != 'R') return false;
    s += 2;
    len -= 2;
    u32 dot = len;
    for (u32 i = 0; i < len; ++i) {
        if (s[i] == '.') {
            dot = i;
            break;
        }
    }
    Rv0 d = {};
    d.in = s;
    d.n = dot;
    d.o = out;
    d.print = true;
    d.stack_base = dem_stack_pos();
    demangle_path(&d, IN_TYPE_NO);
    if (!d.error && d.pos != d.n) {
        d.print = false;
        demangle_path(&d, IN_TYPE_NO);          // instantiating crate
        d.print = true;
    }
    if (d.pos != d.n) d.error = true;
    if (!d.error && dot != len) {
        put(&d, " (");
        put(&d, s + dot, len - dot);
        put(&d, ")");
    }
    return !d.error && !out->overflow;
}

// ---- legacy ----------------------------------------------------------------------------------------------

// Splits `_ZN <len><ident>... E`; returns false if the shape doesn't match. On success *end is the index after 'E'.
static bool legacy_shape(const char* s, u32 n, u32* body, u32* end, u32* last_start, u32* last_len) {
    u32 i = 0;
    if (n >= 4 && s[0] == '_' && s[1] == '_' && s[2] == 'Z' && s[3] == 'N') i = 4;
    else if (n >= 3 && s[0] == '_' && s[1] == 'Z' && s[2] == 'N') i = 3;
    else return false;
    *body = i;
    u32 count = 0;
    while (i < n && s[i] != 'E') {
        if (s[i] < '1' || s[i] > '9') return false;
        u64 len = 0;
        while (i < n && s[i] >= '0' && s[i] <= '9') {
            len = len * 10 + (u64)(s[i++] - '0');
            if (len > n) return false;
        }
        if (len > n - i) return false;
        *last_start = i;
        *last_len = (u32)len;
        i += (u32)len;
        ++count;
    }
    if (i >= n || count == 0) return false;
    *end = i + 1;
    return true;
}

bool dem_is_rust_legacy(const char* s, u32 n) {
    u32 body, end, ls, ll;
    if (!legacy_shape(s, n, &body, &end, &ls, &ll)) return false;
    if (ll != 17 || s[ls] != 'h') return false;
    for (u32 i = 1; i < 17; ++i)
        if (!is_hex_lower(s[ls + i])) return false;
    // Only a clone / LTO suffix may follow.
    return end == n || s[end] == '.' || s[end] == '$';
}

// Decodes one legacy path component (rustc-demangle rules) into out.
static void legacy_component(const char* p, u32 n, DemOut* o) {
    u32 i = 0;
    if (n >= 2 && p[0] == '_' && p[1] == '$') i = 1;
    while (i < n) {
        char c = p[i];
        if (c == '.') {
            if (i + 1 < n && p[i + 1] == '.') {
                dem_puts(o, "::");
                i += 2;
            } else {
                dem_putc(o, '.');
                ++i;
            }
        } else if (c == '$') {
            u32 end = i + 1;
            while (end < n && p[end] != '$') ++end;
            if (end >= n) break;
            const char* e = p + i + 1;
            u32 el = end - i - 1;
            const char* rep = nullptr;
            if (el == 2 && !memcmp(e, "SP", 2)) rep = "@";
            else if (el == 2 && !memcmp(e, "BP", 2)) rep = "*";
            else if (el == 2 && !memcmp(e, "RF", 2)) rep = "&";
            else if (el == 2 && !memcmp(e, "LT", 2)) rep = "<";
            else if (el == 2 && !memcmp(e, "GT", 2)) rep = ">";
            else if (el == 2 && !memcmp(e, "LP", 2)) rep = "(";
            else if (el == 2 && !memcmp(e, "RP", 2)) rep = ")";
            else if (el == 1 && e[0] == 'C') rep = ",";
            if (rep) {
                dem_puts(o, rep);
            } else if (el >= 2 && el <= 9 && e[0] == 'u') {
                u32 cp = 0;
                bool ok = true;
                for (u32 k = 1; k < el; ++k) {
                    if (!is_hex_lower(e[k])) ok = false;
                    else cp = cp * 16 + (u32)(is_digit(e[k]) ? e[k] - '0' : e[k] - 'a' + 10);
                }
                char u[4];
                u32 ulen;
                if (!ok || cp < 0x20 || (cp >= 0x7F && cp < 0xA0) || !encode_utf8(cp, u, &ulen)) break;
                dem_putn(o, u, ulen);
            } else {
                break;
            }
            i = end + 1;
            continue;
        } else {
            u32 j = i;
            while (j < n && p[j] != '$' && p[j] != '.') ++j;
            dem_putn(o, p + i, j - i);
            i = j;
            continue;
        }
    }
    if (i < n) dem_putn(o, p + i, n - i);
}

bool dem_rust_legacy(const char* s, u32 n, DemOut* out, u32 flags) {
    if (!dem_is_rust_legacy(s, n)) return false;
    u32 body, end, ls, ll;
    legacy_shape(s, n, &body, &end, &ls, &ll);
    u32 i = body;
    bool first = true;
    while (s[i] != 'E') {
        u32 len = 0;
        while (s[i] >= '0' && s[i] <= '9') len = len * 10 + (u32)(s[i++] - '0');
        bool hash = i == ls;
        if (!(hash && (flags & DEM_NAME_ONLY))) {
            if (!first) dem_puts(out, "::");
            legacy_component(s + i, len, out);
            first = false;
        }
        i += len;
    }
    // ThinLTO renames internal symbols to name.llvm.<hex>: drop that, keep other suffixes like rustc-demangle.
    if (end < n) {
        const char* suf = s + end;
        u32 sl = n - end;
        bool llvm = sl > 6 && !memcmp(suf, ".llvm.", 6);
        if (llvm) {
            for (u32 k = 6; k < sl; ++k) {
                char c = suf[k];
                if (!((c >= 'A' && c <= 'F') || is_digit(c) || c == '@')) llvm = false;
            }
        }
        if (!llvm) dem_putn(out, suf, sl);
    }
    return !out->overflow;
}
