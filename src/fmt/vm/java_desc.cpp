// Java descriptors and generic signatures -> display text (java_desc.h). Recursive descent over JVMS §4.3 / §4.7.9.1
// with a depth cap; every read checks the end of the input.
#include "fmt/vm/java_desc.h"
#include <string.h>

namespace {

constexpr u32 MAX_DEPTH = 32;

struct JdOut {
    char* out;
    u32 cap, n;
    void put(const char* s, u32 len) {
        if (!cap) return;
        if (n + 1 >= cap) return;
        if (len > cap - 1 - n) len = cap - 1 - n;
        memcpy(out + n, s, len);
        n += len;
        out[n] = 0;
    }
    void str(const char* s) { put(s, (u32)strlen(s)); }
    void ch(char c) { put(&c, 1); }
};

struct JdIn {
    const char* s;
    u32 len, pos;
    u32 depth;
    bool bad;
    char peek() const { return pos < len ? s[pos] : 0; }
    char next() { return pos < len ? s[pos++] : (bad = true, (char)0); }
    bool eat(char c) { if (peek() == c && pos < len) { ++pos; return true; } return false; }
};

bool is_ident_stop(char c) { return c == '.' || c == ';' || c == '[' || c == '/' || c == '<' || c == '>' || c == ':' || c == 0; }

// Class name inside L...; or an internal name: '/' -> '.'.
void put_class_name(JdOut* o, const char* s, u32 len) {
    for (u32 i = 0; i < len; ++i) o->ch(s[i] == '/' ? '.' : s[i]);
}

bool field_type(JdIn* in, JdOut* o);
bool ref_type_sig(JdIn* in, JdOut* o);

// Plain descriptor (no generics): B C D F I J S Z, L<name>;, [<desc>.
bool field_type(JdIn* in, JdOut* o) {
    u32 dims = 0;
    while (in->peek() == '[') {
        ++in->pos;
        if (++dims > 255) return false;
    }
    const char c = in->next();
    if (in->bad || c == 'V') return false;
    if (const char* p = jd_primitive_name(c)) {
        o->str(p);
    } else if (c == 'L') {
        const u32 start = in->pos;
        while (in->pos < in->len && in->s[in->pos] != ';') ++in->pos;
        if (in->pos >= in->len || in->pos == start) return false;
        put_class_name(o, in->s + start, in->pos - start);
        ++in->pos;
    } else {
        return false;
    }
    for (u32 i = 0; i < dims; ++i) o->str("[]");
    return true;
}

// ---- generic signatures ----

bool ident(JdIn* in, JdOut* o) {
    const u32 start = in->pos;
    while (in->pos < in->len && !is_ident_stop(in->s[in->pos])) ++in->pos;
    if (in->pos == start) return false;
    o->put(in->s + start, in->pos - start);
    return true;
}

bool type_args(JdIn* in, JdOut* o) {
    if (!in->eat('<')) return true;
    o->ch('<');
    bool first = true;
    while (!in->eat('>')) {
        if (in->bad || in->pos >= in->len) return false;
        if (!first) o->str(", ");
        first = false;
        const char c = in->peek();
        if (c == '*') { ++in->pos; o->ch('?'); continue; }
        if (c == '+') { ++in->pos; o->str("? extends "); }
        else if (c == '-') { ++in->pos; o->str("? super "); }
        if (!ref_type_sig(in, o)) return false;
    }
    o->ch('>');
    return true;
}

// L pkg/Outer<args>.Inner<args>;
bool class_type_sig(JdIn* in, JdOut* o) {
    if (!in->eat('L')) return false;
    for (;;) {
        const u32 start = in->pos;
        while (in->pos < in->len && !is_ident_stop(in->s[in->pos])) ++in->pos;
        if (in->pos == start) return false;
        o->put(in->s + start, in->pos - start);
        if (in->eat('/')) { o->ch('.'); continue; }
        if (!type_args(in, o)) return false;
        if (in->eat('.')) { o->ch('.'); continue; }
        return in->eat(';');
    }
}

bool java_type_sig(JdIn* in, JdOut* o) {
    if (++in->depth > MAX_DEPTH) return false;
    const char c = in->peek();
    bool ok;
    if (c != 'V' && jd_primitive_name(c)) { ++in->pos; o->str(jd_primitive_name(c)); ok = true; }
    else ok = ref_type_sig(in, o);
    --in->depth;
    return ok;
}

bool ref_type_sig(JdIn* in, JdOut* o) {
    if (++in->depth > MAX_DEPTH) return false;
    bool ok = false;
    const char c = in->peek();
    if (c == 'L') {
        ok = class_type_sig(in, o);
    } else if (c == 'T') {
        ++in->pos;
        ok = ident(in, o) && in->eat(';');
    } else if (c == '[') {
        u32 dims = 0;
        while (in->peek() == '[') {
            ++in->pos;
            if (++dims > 255) { --in->depth; return false; }
        }
        const char ec = in->peek();
        if (ec != 'V' && jd_primitive_name(ec)) { ++in->pos; o->str(jd_primitive_name(ec)); ok = true; }
        else ok = ref_type_sig(in, o);
        if (ok) for (u32 i = 0; i < dims; ++i) o->str("[]");
    }
    --in->depth;
    return ok;
}

// <T:Ljava/lang/Object;U::Ljava/lang/Comparable<TU;>;>
bool type_params(JdIn* in, JdOut* o) {
    if (!in->eat('<')) return true;
    o->ch('<');
    bool first = true;
    while (!in->eat('>')) {
        if (in->bad || in->pos >= in->len) return false;
        if (!first) o->str(", ");
        first = false;
        if (!ident(in, o) || !in->eat(':')) return false;
        bool bound = false;
        const char c = in->peek();
        if (c == 'L' || c == 'T' || c == '[') {         // class bound (optional)
            o->str(" extends ");
            if (!ref_type_sig(in, o)) return false;
            bound = true;
        }
        while (in->eat(':')) {                          // interface bounds
            o->str(bound ? " & " : " extends ");
            if (!ref_type_sig(in, o)) return false;
            bound = true;
        }
    }
    o->ch('>');
    return true;
}

}  // namespace

const char* jd_primitive_name(char c) {
    switch (c) {
        case 'B': return "byte";
        case 'C': return "char";
        case 'D': return "double";
        case 'F': return "float";
        case 'I': return "int";
        case 'J': return "long";
        case 'S': return "short";
        case 'Z': return "boolean";
        case 'V': return "void";
        default: return nullptr;
    }
}

const char* jd_simple_name(const char* s, u32 len, u32* out_len) {
    u32 start = 0;
    for (u32 i = 0; i < len; ++i)
        if (s[i] == '/' || s[i] == '.') start = i + 1;
    if (len && s[len - 1] == ';' && start < len) {      // descriptor
        *out_len = len - 1 - start;
        return s + start;
    }
    *out_len = len - start;
    return s + start;
}

u32 jd_type_display(const char* s, u32 len, char* out, u32 cap) {
    if (!cap) return 0;
    out[0] = 0;
    JdOut o = { out, cap, 0 };
    if (len == 1 && s[0] == 'V') { o.str("void"); return o.n; }
    bool desc = len && (s[0] == '[' || (s[0] == 'L' && s[len - 1] == ';') || (len == 1 && jd_primitive_name(s[0])));
    if (desc) {
        JdIn in = { s, len, 0, 0, false };
        if (field_type(&in, &o) && in.pos == len) return o.n;
        o.n = 0;
        out[0] = 0;
    }
    for (u32 i = 0; i < len; ++i)
        if (!s[i]) { o.put(s, i); return 0; }
    put_class_name(&o, s, len);
    return o.n;
}

bool jd_field_desc(const char* s, u32 len, char* out, u32 cap, u32* consumed) {
    if (cap) out[0] = 0;
    JdOut o = { out, cap, 0 };
    JdIn in = { s, len, 0, 0, false };
    const bool ok = field_type(&in, &o) && !in.bad;
    if (consumed) *consumed = ok ? in.pos : 0;
    return ok;
}

bool jd_method_desc(const char* desc, u32 len, const char* name, char* out, u32 cap) {
    if (cap) out[0] = 0;
    JdIn in = { desc, len, 0, 0, false };
    if (!in.eat('(')) return false;
    char params[512];
    JdOut po = { params, sizeof(params), 0 };
    params[0] = 0;
    bool first = true;
    while (in.peek() != ')') {
        if (in.pos >= len) return false;
        if (!first) po.str(", ");
        first = false;
        if (!field_type(&in, &po)) return false;
    }
    ++in.pos;
    JdOut o = { out, cap, 0 };
    if (in.peek() == 'V') { ++in.pos; o.str("void"); }
    else if (!field_type(&in, &o)) { if (cap) out[0] = 0; return false; }
    if (in.pos != len) { if (cap) out[0] = 0; return false; }
    o.ch(' ');
    if (name) o.str(name);
    o.ch('(');
    o.str(params);
    o.ch(')');
    return true;
}

u32 jd_method_params(const char* desc, u32 len, u32* slots, char* ret) {
    JdIn in = { desc, len, 0, 0, false };
    if (!in.eat('(')) return 0xFFFFFFFFu;
    u32 count = 0, nslots = 0;
    char scratch[8];
    while (in.peek() != ')') {
        if (in.pos >= len) return 0xFFFFFFFFu;
        const char c = in.peek();
        JdOut o = { scratch, sizeof(scratch), 0 };
        if (!field_type(&in, &o)) return 0xFFFFFFFFu;
        ++count;
        nslots += c == 'J' || c == 'D' ? 2 : 1;
    }
    ++in.pos;
    if (in.pos >= len) return 0xFFFFFFFFu;
    const char rc = desc[in.pos];
    JdOut ro = { scratch, sizeof(scratch), 0 };
    if (rc == 'V') ++in.pos;
    else if (!field_type(&in, &ro)) return 0xFFFFFFFFu;
    if (in.pos != len) return 0xFFFFFFFFu;
    if (ret) *ret = rc;
    if (slots) *slots = nslots;
    return count;
}

bool jd_signature(const char* sig, u32 len, u8 kind, const char* name, char* out, u32 cap) {
    if (cap) out[0] = 0;
    JdIn in = { sig, len, 0, 0, false };
    JdOut o = { out, cap, 0 };
    bool ok = false;
    if (kind == JD_SIG_FIELD) {
        ok = ref_type_sig(&in, &o);
        if (ok && name) { o.ch(' '); o.str(name); }
    } else if (kind == JD_SIG_CLASS) {
        if (name) o.str(name);
        ok = type_params(&in, &o);
        if (ok) {
            o.str(name || o.n ? " extends " : "extends ");
            ok = class_type_sig(&in, &o);
        }
        bool first = true;
        while (ok && in.pos < len) {
            o.str(first ? " implements " : ", ");
            first = false;
            ok = class_type_sig(&in, &o);
        }
    } else {
        char tp[256];
        JdOut to = { tp, sizeof(tp), 0 };
        tp[0] = 0;
        ok = type_params(&in, &to) && in.eat('(');
        char params[768];
        JdOut po = { params, sizeof(params), 0 };
        params[0] = 0;
        bool first = true;
        while (ok && in.peek() != ')') {
            if (in.pos >= len) { ok = false; break; }
            if (!first) po.str(", ");
            first = false;
            ok = java_type_sig(&in, &po);
        }
        ok = ok && in.eat(')');
        if (ok) {
            if (tp[0]) { o.str(tp); o.ch(' '); }
            if (in.peek() == 'V') { ++in.pos; o.str("void"); }
            else ok = java_type_sig(&in, &o);
        }
        if (ok) {
            o.ch(' ');
            if (name) o.str(name);
            o.ch('(');
            o.str(params);
            o.ch(')');
        }
        bool first_throw = true;
        while (ok && in.eat('^')) {
            o.str(first_throw ? " throws " : ", ");
            first_throw = false;
            ok = ref_type_sig(&in, &o);
        }
    }
    ok = ok && !in.bad && in.pos == len;
    if (!ok && cap) out[0] = 0;
    return ok;
}
