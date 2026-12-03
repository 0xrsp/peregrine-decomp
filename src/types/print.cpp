// Types as C text: declarations ("int (*name)[3]"), definitions, and a whole table as a header that the parser
// reads back (tests round-trip it).
#include "types/internal.h"
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void tt_putn(Vec<char>* out, const char* s, u32 n) {
    if (!n || !vec_reserve(out, out->count + n)) return;
    memcpy(out->data + out->count, s, n);
    out->count += n;
}

void tt_puts(Vec<char>* out, const char* s) { tt_putn(out, s, (u32)strlen(s)); }

void tt_printf(Vec<char>* out, const char* fmt, ...) {
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n < 0) return;
    if ((u32)n < sizeof(buf)) { tt_putn(out, buf, (u32)n); return; }
    char* big = (char*)malloc((size_t)n + 1);
    if (!big) return;
    va_start(ap, fmt);
    vsnprintf(big, (size_t)n + 1, fmt, ap);
    va_end(ap);
    tt_putn(out, big, (u32)n);
    free(big);
}

static const char* cc_text(u8 cc) {
    switch (cc) {
    case CC_CDECL: return "__cdecl";
    case CC_STDCALL: return "__stdcall";
    case CC_FASTCALL: return "__fastcall";
    case CC_THISCALL: return "__thiscall";
    case CC_VECTORCALL: return "__vectorcall";
    case CC_WIN64: return "__attribute__((ms_abi))";
    case CC_SYSV: return "__attribute__((sysv_abi))";
    default: return "";
    }
}

static void qual_text(u8 q, Vec<char>* out) {
    bool first = true;
    auto word = [&](const char* w) {
        if (!first) tt_puts(out, " ");
        tt_puts(out, w);
        first = false;
    };
    if (q & Q_CONST) word("const");
    if (q & Q_VOLATILE) word("volatile");
    if (q & Q_RESTRICT) word("__restrict");
    if (q & Q_UNALIGNED) word("__unaligned");
}

namespace {
struct Printer {
    const TypeTable* t;
    const u32* alias;       // anonymous record / enum -> typedef naming it (export only), may be null
    u32 defining;           // anonymous type printed inline even though it has an alias
    u32 indent;
};
}   // namespace

static void put_indent(Vec<char>* out, u32 n) {
    for (u32 i = 0; i < n; ++i) tt_puts(out, "    ");
}

static void decl_rec(Printer* pr, u32 id, const char* inner, u32 inner_len, bool via_ptr, Vec<char>* out, u32 depth);

static void print_value(u64 v, u8 size, u8 flags, Vec<char>* out) {
    const bool sgn = (flags & CF_SIGNED) != 0;
    if (size < 4) {
        tt_printf(out, "((%s)%lld)", size == 1 ? (sgn ? "signed char" : "unsigned char") : (sgn ? "short" : "unsigned short"),
                  sgn ? (long long)(i64)v : (long long)v);
        return;
    }
    const char* suffix = size >= 8 ? (sgn ? "LL" : "ULL") : (sgn ? "" : "U");
    const i64 sv = (i64)v;
    if (sgn && sv < 0) {
        if (size >= 8 && sv == (i64)0x8000000000000000ull) tt_puts(out, "(-9223372036854775807LL - 1)");
        else if (size < 8 && sv == -2147483648ll) tt_puts(out, "(-2147483647 - 1)");
        else tt_printf(out, "(%lld%s)", (long long)sv, suffix);
        return;
    }
    const u64 m = size >= 8 ? ~0ull : 0xFFFFFFFFull;
    if (flags & CF_HEX) tt_printf(out, "0x%llX%s", (unsigned long long)(v & m), suffix);
    else tt_printf(out, "%llu%s", (unsigned long long)(v & m), suffix);
}

static void record_body(Printer* pr, const Type* x, Vec<char>* out, u32 depth) {
    if (depth > 64) { tt_puts(out, "{ }"); return; }
    const TypeTable* t = pr->t;
    tt_puts(out, "{\n");
    ++pr->indent;
    const Member* ms = type_members(t, x);
    for (u32 i = 0; i < x->count; ++i) {
        const Member& m = ms[i];
        put_indent(out, pr->indent);
        if (m.align) tt_printf(out, "__declspec(align(%u)) ", 1u << (m.align - 1));
        const char* name = types_str(t, m.name);
        const u32 saved = pr->defining;
        if (!m.name && (m.flags & MF_ANON)) pr->defining = m.type;
        decl_rec(pr, m.type, name, (u32)strlen(name), false, out, depth + 1);
        pr->defining = saved;
        if (m.flags & MF_BITFIELD) tt_printf(out, " : %u", m.bit_width);
        tt_puts(out, ";\n");
    }
    --pr->indent;
    put_indent(out, pr->indent);
    tt_puts(out, "}");
}

static void enum_body(Printer* pr, const Type* x, Vec<char>* out) {
    const TypeTable* t = pr->t;
    tt_puts(out, "{\n");
    const Const* cs = type_consts(t, x);
    for (u32 i = 0; i < x->count; ++i) {
        put_indent(out, pr->indent + 1);
        tt_printf(out, "%s = ", types_str(t, cs[i].name));
        if (const_flags(cs[i]) & CF_SIGNED) {
            const i64 v = (i64)cs[i].value;
            if (v == -2147483648ll) tt_puts(out, "(-2147483647 - 1)");
            else if (v == (i64)0x8000000000000000ull) tt_puts(out, "(-9223372036854775807LL - 1)");
            else tt_printf(out, "%lld", (long long)v);
        } else {
            tt_printf(out, "%llu%s", (unsigned long long)cs[i].value, cs[i].value > 0xFFFFFFFFull ? "ULL" : "U");
        }
        tt_puts(out, ",\n");
    }
    put_indent(out, pr->indent);
    tt_puts(out, "}");
}

static void record_attrs_before(const Type* x, Vec<char>* out) {
    if (x->base) tt_printf(out, "__declspec(align(%u)) ", x->base);
}

static void spec_text(Printer* pr, u32 id, Vec<char>* out, u32 depth) {
    if (depth > 64) { tt_puts(out, "void"); return; }
    const TypeTable* t = pr->t;
    const Type* x = type_get(t, id);
    switch (x->kind) {
    case TK_STRUCT: case TK_UNION: case TK_ENUM: {
        const char* kw = x->kind == TK_STRUCT ? "struct" : x->kind == TK_UNION ? "union" : "enum";
        if (x->name) {
            tt_printf(out, "%s %s", kw, types_str(t, x->name));
            return;
        }
        if (pr->alias && pr->alias[id] && pr->defining != id) {
            tt_puts(out, type_name(t, pr->alias[id]));
            return;
        }
        tt_printf(out, "%s ", kw);
        if (x->kind == TK_ENUM) {
            if (x->flags & TF_FIXED) {
                tt_puts(out, ": ");
                decl_rec(pr, x->base, "", 0, false, out, depth + 1);
                tt_puts(out, " ");
            }
            enum_body(pr, x, out);
        } else {
            record_attrs_before(x, out);
            record_body(pr, x, out, depth + 1);
            if (x->flags & TF_PACKED) tt_puts(out, " __attribute__((packed))");
        }
        return;
    }
    case TK_NONE: tt_puts(out, "void"); return;
    default: tt_puts(out, type_name(t, id)); return;
    }
}

static void decl_rec(Printer* pr, u32 id, const char* inner, u32 inner_len, bool via_ptr, Vec<char>* out, u32 depth) {
    const TypeTable* t = pr->t;
    if (depth > 64) { tt_puts(out, "void"); return; }
    const Type* x = type_get(t, id);
    Vec<char> n = {};
    switch (x->kind) {
    case TK_POINTER: {
        const Type* b = type_get(t, x->base);
        const bool paren = b->kind == TK_ARRAY || b->kind == TK_FUNC;
        if (paren) tt_puts(&n, "(");
        if (b->kind == TK_FUNC && b->extra) { tt_puts(&n, cc_text(b->extra)); tt_puts(&n, " "); }
        tt_puts(&n, "*");
        if (x->flags & TF_PTR32) tt_puts(&n, inner_len ? " __ptr32 " : " __ptr32");
        else if (x->flags & TF_PTR64) tt_puts(&n, inner_len ? " __ptr64 " : " __ptr64");
        tt_putn(&n, inner, inner_len);
        if (paren) tt_puts(&n, ")");
        decl_rec(pr, x->base, n.data, n.count, true, out, depth + 1);
        break;
    }
    case TK_QUAL:
        if (type_get(t, x->base)->kind == TK_POINTER) {
            qual_text(x->extra, &n);
            if (inner_len) { tt_puts(&n, " "); tt_putn(&n, inner, inner_len); }
            decl_rec(pr, x->base, n.data, n.count, via_ptr, out, depth + 1);
        } else {
            qual_text(x->extra, out);
            tt_puts(out, " ");
            decl_rec(pr, x->base, inner, inner_len, via_ptr, out, depth + 1);
        }
        break;
    case TK_ARRAY:
        tt_putn(&n, inner, inner_len);
        if (x->flags & TF_UNSIZED) tt_puts(&n, "[]");
        else tt_printf(&n, "[%u]", x->count);
        decl_rec(pr, x->base, n.data, n.count, false, out, depth + 1);
        break;
    case TK_FUNC: {
        if (!via_ptr && x->extra) { tt_puts(&n, cc_text(x->extra)); tt_puts(&n, " "); }
        tt_putn(&n, inner, inner_len);
        tt_puts(&n, "(");
        const Param* ps = type_params(t, x);
        for (u32 i = 0; i < x->count; ++i) {
            if (i) tt_puts(&n, ", ");
            const char* pn = types_str(t, ps[i].name);
            decl_rec(pr, ps[i].type, pn, (u32)strlen(pn), false, &n, depth + 1);
        }
        if (x->flags & TF_VARARGS) tt_puts(&n, x->count ? ", ..." : "...");
        else if (!x->count) tt_puts(&n, "void");
        tt_puts(&n, ")");
        decl_rec(pr, x->base, n.data, n.count, false, out, depth + 1);
        break;
    }
    default:
        spec_text(pr, id, out, depth);
        if (inner_len) {
            if (inner[0] != '[') tt_puts(out, " ");
            tt_putn(out, inner, inner_len);
        }
        break;
    }
    vec_free(&n);
}

void types_print_decl(const TypeTable* t, u32 type, const char* name, Vec<char>* out) {
    Printer pr = { t, nullptr, 0, 0 };
    decl_rec(&pr, type, name ? name : "", name ? (u32)strlen(name) : 0, false, out, 0);
}

static void print_def(Printer* pr, u32 id, Vec<char>* out) {
    const TypeTable* t = pr->t;
    const Type* x = type_get(t, id);
    switch (x->kind) {
    case TK_STRUCT: case TK_UNION: {
        if (x->flags & TF_FORWARD) {
            tt_printf(out, "%s %s;\n", x->kind == TK_STRUCT ? "struct" : "union", types_str(t, x->name));
            return;
        }
        const u32 pack = x->extra ? 1u << (x->extra - 1) : 0;
        if (pack) tt_printf(out, "#pragma pack(push, %u)\n", pack);
        tt_printf(out, "%s ", x->kind == TK_STRUCT ? "struct" : "union");
        record_attrs_before(x, out);
        if (x->name) tt_printf(out, "%s ", types_str(t, x->name));
        record_body(pr, x, out, 0);
        if (x->flags & TF_PACKED) tt_puts(out, " __attribute__((packed))");
        tt_puts(out, ";\n");
        if (pack) tt_puts(out, "#pragma pack(pop)\n");
        return;
    }
    case TK_ENUM:
        if (x->flags & TF_FORWARD) {
            tt_printf(out, "enum %s;\n", types_str(t, x->name));
            return;
        }
        tt_puts(out, "enum ");
        if (x->name) tt_printf(out, "%s ", types_str(t, x->name));
        if (x->flags & TF_FIXED) {
            tt_puts(out, ": ");
            decl_rec(pr, x->base, "", 0, false, out, 1);
            tt_puts(out, " ");
        }
        enum_body(pr, x, out);
        tt_puts(out, ";\n");
        return;
    case TK_TYPEDEF: {
        // A pack / align on an anonymous record target has to wrap the typedef.
        const Type* b = type_get(t, x->base);
        const bool anon_rec = (b->kind == TK_STRUCT || b->kind == TK_UNION) && !b->name;
        const u32 pack = anon_rec && b->extra ? 1u << (b->extra - 1) : 0;
        if (pack) tt_printf(out, "#pragma pack(push, %u)\n", pack);
        tt_puts(out, "typedef ");
        if (x->count) tt_printf(out, "__declspec(align(%u)) ", x->count);
        const u32 saved = pr->defining;
        pr->defining = x->base;
        const char* name = types_str(t, x->name);
        decl_rec(pr, x->base, name, (u32)strlen(name), false, out, 0);
        pr->defining = saved;
        tt_puts(out, ";\n");
        if (pack) tt_puts(out, "#pragma pack(pop)\n");
        return;
    }
    default:
        decl_rec(pr, id, "", 0, false, out, 0);
        tt_puts(out, ";\n");
        return;
    }
}

void types_print_def(const TypeTable* t, u32 type, Vec<char>* out) {
    Printer pr = { t, nullptr, 0, 0 };
    print_def(&pr, type, out);
}

u32 types_print(const TypeTable* t, u32 type, const char* name, char* out, u32 cap) {
    if (!cap) return 0;
    Vec<char> v = {};
    types_print_decl(t, type, name, &v);
    const u32 n = v.count < cap - 1 ? v.count : cap - 1;
    if (n) memcpy(out, v.data, n);
    out[n] = 0;
    vec_free(&v);
    return n;
}

// ---- header export ----

namespace {
struct Exporter {
    Printer pr;
    u8* state;              // 0 = not emitted, 1 = in progress, 2 = emitted
    u32* alias;
    Vec<char>* out;
};
}   // namespace

static void emit(Exporter* e, u32 id, u32 depth);

static void need(Exporter* e, u32 id, bool complete, u32 depth) {
    const TypeTable* t = e->pr.t;
    if (depth > 200 || !id || id >= t->types.count) return;
    const Type* x = &t->types.data[id];
    switch (x->kind) {
    case TK_TYPEDEF:
        emit(e, id, depth + 1);
        if (complete) need(e, x->base, true, depth + 1);
        break;
    case TK_QUAL: need(e, x->base, complete, depth + 1); break;
    case TK_POINTER: need(e, x->base, false, depth + 1); break;
    case TK_ARRAY: need(e, x->base, true, depth + 1); break;
    case TK_FUNC: {
        need(e, x->base, false, depth + 1);
        const Param* ps = type_params(t, x);
        for (u32 i = 0; i < x->count; ++i) need(e, ps[i].type, false, depth + 1);
        break;
    }
    case TK_STRUCT: case TK_UNION:
        if (x->name) {
            if (complete) emit(e, id, depth + 1);
        } else if (e->alias[id] && e->pr.defining != id) {
            emit(e, e->alias[id], depth + 1);
        } else {
            const Member* ms = type_members(t, x);
            for (u32 i = 0; i < x->count; ++i) need(e, ms[i].type, true, depth + 1);
        }
        break;
    case TK_ENUM:
        if (x->name) emit(e, id, depth + 1);
        else if (e->alias[id] && e->pr.defining != id) emit(e, e->alias[id], depth + 1);
        else need(e, x->base, true, depth + 1);
        break;
    default: break;
    }
}

static void emit(Exporter* e, u32 id, u32 depth) {
    const TypeTable* t = e->pr.t;
    if (depth > 200 || !id || id >= t->types.count || e->state[id]) return;
    const Type* x = &t->types.data[id];
    if (x->flags & TF_DELETED) { e->state[id] = 2; return; }
    e->state[id] = 1;
    switch (x->kind) {
    case TK_TYPEDEF: {
        const u32 saved = e->pr.defining;
        e->pr.defining = x->base;
        const Type* b = type_get(t, x->base);
        need(e, x->base, b->kind == TK_ARRAY, depth + 1);
        e->pr.defining = saved;
        break;
    }
    case TK_STRUCT: case TK_UNION: {
        const Member* ms = type_members(t, x);
        for (u32 i = 0; i < x->count; ++i) need(e, ms[i].type, true, depth + 1);
        break;
    }
    case TK_ENUM: need(e, x->base, true, depth + 1); break;
    default: break;
    }
    if (x->kind == TK_STRUCT || x->kind == TK_UNION) {
        if (!(x->flags & TF_FORWARD)) print_def(&e->pr, id, e->out);
    } else {
        print_def(&e->pr, id, e->out);
    }
    e->state[id] = 2;
}

void types_export_header(const TypeTable* t, Vec<char>* out) {
    const u32 n = t->types.count;
    Exporter e = {};
    e.pr.t = t;
    e.out = out;
    e.state = (u8*)calloc(n ? n : 1, 1);
    e.alias = (u32*)calloc(n ? n : 1, sizeof(u32));
    if (!e.state || !e.alias) { free(e.state); free(e.alias); return; }
    e.pr.alias = e.alias;
    for (u32 id = T_BUILTIN_COUNT; id < n; ++id) {
        const Type& x = t->types.data[id];
        if (x.kind != TK_TYPEDEF || (x.flags & TF_DELETED)) continue;
        const Type& b = t->types.data[x.base < n ? x.base : 0];
        if ((b.kind == TK_STRUCT || b.kind == TK_UNION || b.kind == TK_ENUM) && !b.name && !e.alias[x.base]) e.alias[x.base] = id;
    }
    for (u32 id = 0; id < T_BUILTIN_COUNT && id < n; ++id) e.state[id] = 2;
    tt_printf(out, "// Peregrine type library%s%s: %u types, %u constants, %u declarations\n\n",
              t->name[0] ? " " : "", t->name, n, t->consts.count ? t->consts.count - 1 : 0, t->decls.count ? t->decls.count - 1 : 0);
    // Forward declarations of every named struct / union: pointers to them can appear anywhere.
    for (u32 id = T_BUILTIN_COUNT; id < n; ++id) {
        const Type& x = t->types.data[id];
        if ((x.kind == TK_STRUCT || x.kind == TK_UNION) && x.name && !(x.flags & TF_DELETED))
            tt_printf(out, "%s %s;\n", x.kind == TK_STRUCT ? "struct" : "union", types_str(t, x.name));
    }
    tt_puts(out, "\n");
    // Anonymous enums nothing refers to (`enum { A = 1 };` declares only constants) are emitted on their own.
    u8* used = (u8*)calloc(n ? n : 1, 1);
    if (used) {
        auto mark = [&](u32 id) { if (id < n) used[id] = 1; };
        for (u32 id = 1; id < n; ++id) {
            const Type& x = t->types.data[id];
            if (x.kind == TK_TYPEDEF || x.kind == TK_POINTER || x.kind == TK_ARRAY || x.kind == TK_QUAL || x.kind == TK_FUNC) mark(x.base);
            if (x.kind == TK_STRUCT || x.kind == TK_UNION)
                for (u32 i = 0; i < x.count; ++i) mark(type_members(t, &x)[i].type);
            if (x.kind == TK_FUNC)
                for (u32 i = 0; i < x.count; ++i) mark(type_params(t, &x)[i].type);
        }
        for (u32 i = 1; i < t->decls.count; ++i) mark(t->decls.data[i].type);
    }
    for (u32 id = T_BUILTIN_COUNT; id < n; ++id) {
        const Type& x = t->types.data[id];
        const bool named = (x.kind == TK_STRUCT || x.kind == TK_UNION || x.kind == TK_ENUM) && x.name;
        const bool lone_enum = x.kind == TK_ENUM && !x.name && x.count && used && !used[id] && !(x.flags & TF_DELETED);
        if (named || x.kind == TK_TYPEDEF || lone_enum) emit(&e, id, 0);
    }
    free(used);
    tt_puts(out, "\n");
    for (u32 i = 1; i < t->consts.count; ++i) {
        const Const& c = t->consts.data[i];
        if (const_owner(c) || !c.name) continue;
        tt_printf(out, "#define %s ", types_str(t, c.name));
        print_value(c.value, const_size(c), const_flags(c), out);
        tt_puts(out, "\n");
    }
    tt_puts(out, "\n");
    for (u32 i = 1; i < t->decls.count; ++i) {
        const Decl& d = t->decls.data[i];
        const Type* x = type_get(t, d.type);
        if (d.kind == DECL_VAR) tt_puts(out, "extern ");
        if (x->kind == TK_FUNC && (x->flags & TF_NORETURN)) tt_puts(out, "__declspec(noreturn) ");
        const char* name = types_str(t, d.name);
        decl_rec(&e.pr, d.type, name, (u32)strlen(name), false, out, 0);
        tt_puts(out, ";\n");
    }
    free(e.state);
    free(e.alias);
}
