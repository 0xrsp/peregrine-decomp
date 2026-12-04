// C declaration parser over the preprocessor's token array: typedefs, struct / union / enum definitions
// (nested, anonymous, bitfields), function prototypes and variables; calling conventions, __declspec /
// __attribute__ / [[...]] (align, packed, noreturn, mode, vector_size kept, the rest skipped), SAL annotations and
// Windows API macros stripped when they weren't expanded. Function bodies and initializers are skipped. An error
// skips to the next declaration. Integer constant expressions (array sizes, bitfields, enumerators, #if, #define
// constants) are evaluated here as well.
#include "types/pp.h"
#include "core/file.h"
#include <windows.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {
struct CVal {
    u64 v;                  // normalized to `size` (sign-extended when signed)
    u8 size;
    bool uns;
};
}   // namespace

namespace {
struct Attr {
    u32 align;
    u32 vector;             // vector_size(N)
    u8 cc;
    u8 mode;                // mode(QI / HI / SI / DI / TI): size in bytes
    bool noreturn, packed, dllimport;
};
}   // namespace

enum Storage : u8 { S_TYPEDEF = 1, S_EXTERN = 2, S_STATIC = 4, S_INLINE = 8 };

namespace {
struct Spec {
    u32 type;
    u8 n_void, n_bool, n_char, n_short, n_int, n_long, n_float, n_double, n_signed, n_unsigned, n_int128, n_f128;
    u8 complex_;
    u8 storage;
    u8 quals;
    Attr attr;
};
}   // namespace

namespace {
struct Dtor {
    const PpTok* name;
    Attr attr;
    bool builtin_redef;     // `typedef unsigned short wchar_t;`: a builtin keyword as typedef name
};
}   // namespace

namespace {
struct Parser {
    TypeTable* t;
    PP* pp;                 // null when evaluating a #if line
    const PpTok* tk;
    u32 n;                  // tk[n - 1] is TOK_EOF
    u32 pos;
    const PackMark* packs;
    u32 pack_count;
    ParseResult* res;
    u32 flags;
    Abi abi;
    bool err;
    bool pp_mode;           // #if: identifiers are 0, no casts
    bool in_typedef;
    bool cexpr_bad;
    bool semicolon_optional;    // types_parse_decl: the declaration may end at the end of the input
    u32 extern_c;
    u32 depth;
    Vec<Member> ms;
    Vec<Param> ps;
    Vec<Const> cs;
    const TypeTable* const* libs;
    u32 lib_count;
    u32* lib_memo[8];
    u32 last_type;          // types_parse_decl
    const PpTok* last_name;
};
}   // namespace

// ---- tokens ----

static const PpTok* peek(const Parser* p, u32 k = 0) {
    const u32 i = p->pos + k;
    return &p->tk[i < p->n ? i : p->n - 1];
}
static bool is_p(const PpTok* t, u16 c) { return t->kind == TOK_PUNCT && t->id == c; }
static bool at(const Parser* p, u16 c) { return is_p(peek(p), c); }
static bool accept(Parser* p, u16 c) {
    if (!at(p, c)) return false;
    ++p->pos;
    return true;
}
static bool is_kw(const PpTok* t, u16 kw) { return t->kind == TOK_IDENT && t->id == kw; }
static bool tok_eq(const PpTok* t, const char* s) {
    const u32 n = (u32)strlen(s);
    return t->len == n && !memcmp(t->p, s, n);
}

static void error(Parser* p, const char* fmt, ...) {
    if (p->err) return;
    p->err = true;
    char buf[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    const PpTok* t = peek(p);
    const char* file = p->pp ? pp_file_name(p->pp, t->file) : "?";
    if (t->kind == TOK_EOF) tt_diag(p->res, true, file, t->line, "%s (at the end)", buf);
    else tt_diag(p->res, true, file, t->line, "%s (at '%.*s')", buf, (int)(t->len < 40 ? t->len : 40), t->p);
}

namespace {
struct ParseDepth {
    static constexpr u32 MAX_DEPTH = 128;
    Parser* p;
    bool ok;
    explicit ParseDepth(Parser* parser) : p(parser), ok(parser->depth < MAX_DEPTH) {
        ++p->depth;
        if (!ok) error(p, "nesting too deep");
    }
    ~ParseDepth() { --p->depth; }
};
}   // namespace

static void warn(Parser* p, const PpTok* t, const char* fmt, ...) {
    char buf[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    tt_diag(p->res, false, p->pp ? pp_file_name(p->pp, t->file) : "?", t->line, "%s", buf);
}

static bool expect(Parser* p, u16 c, const char* what) {
    if (accept(p, c)) return true;
    error(p, "expected %s", what);
    return false;
}

static u32 intern_tok(Parser* p, const PpTok* t) { return t ? types_intern(p->t, t->p, t->len) : 0; }

// Skips a balanced (...) / [...] / {...} group starting at the current token.
static void skip_group(Parser* p) {
    u32 depth = 0;
    while (peek(p)->kind != TOK_EOF) {
        const PpTok* t = peek(p);
        ++p->pos;
        if (is_p(t, '(') || is_p(t, '[') || is_p(t, '{')) ++depth;
        else if ((is_p(t, ')') || is_p(t, ']') || is_p(t, '}')) && --depth == 0) return;
        if (depth == 0) return;
    }
}

static u32 pack_at(const Parser* p, u32 pos) {
    u32 lo = 0, hi = p->pack_count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (p->packs[mid].at <= pos) lo = mid + 1;
        else hi = mid;
    }
    return lo ? p->packs[lo - 1].pack : 0;
}

// ---- names: table first, then the libraries (copied in on use) ----

static u32 lib_copy(Parser* p, u32 lib, u32 id) {
    const TypeTable* src = p->libs[lib];
    if (lib >= 8) return types_copy(p->t, src, id, nullptr);
    if (!p->lib_memo[lib]) p->lib_memo[lib] = (u32*)calloc(src->types.count, sizeof(u32));
    return types_copy(p->t, src, id, p->lib_memo[lib]);
}

static u32 find_typedef(Parser* p, const PpTok* t) {
    if (!p->t) return 0;
    const u32 id = tt_find_typedef_n(p->t, t->p, t->len);
    if (id) return id;
    for (u32 l = 0; l < p->lib_count; ++l) {
        const u32 lid = tt_find_typedef_n(p->libs[l], t->p, t->len);
        if (lid) return lib_copy(p, l, lid);
    }
    return 0;
}

static u32 find_tag(Parser* p, const PpTok* t) {
    const u32 id = tt_find_tag_n(p->t, t->p, t->len);
    if (id) return id;
    for (u32 l = 0; l < p->lib_count; ++l) {
        const u32 lid = tt_find_tag_n(p->libs[l], t->p, t->len);
        if (lid) return lib_copy(p, l, lid);
    }
    return 0;
}

// ---- annotations (only when the input wasn't preprocessed by clang) ----

enum Ann : u8 { ANN_NONE, ANN_CC, ANN_IGNORE, ANN_SAL, ANN_CONST, ANN_VOID, ANN_NORETURN, ANN_INLINE };

static const struct { const char* s; u8 ann; u8 cc; } k_annotations[] = {
    { "WINAPI", ANN_CC, CC_STDCALL }, { "APIENTRY", ANN_CC, CC_STDCALL }, { "CALLBACK", ANN_CC, CC_STDCALL },
    { "NTAPI", ANN_CC, CC_STDCALL }, { "STDMETHODCALLTYPE", ANN_CC, CC_STDCALL }, { "STDAPICALLTYPE", ANN_CC, CC_STDCALL },
    { "PASCAL", ANN_CC, CC_STDCALL }, { "WSAAPI", ANN_CC, CC_STDCALL }, { "RPC_ENTRY", ANN_CC, CC_STDCALL },
    { "__RPC_API", ANN_CC, CC_STDCALL }, { "__RPC_USER", ANN_CC, CC_STDCALL }, { "IMAGEAPI", ANN_CC, CC_STDCALL },
    { "NET_API_FUNCTION", ANN_CC, CC_STDCALL }, { "WINAPIV", ANN_CC, CC_CDECL }, { "CDECL", ANN_CC, CC_CDECL },
    { "STDMETHODVCALLTYPE", ANN_CC, CC_CDECL }, { "STDAPIVCALLTYPE", ANN_CC, CC_CDECL }, { "__CRTDECL", ANN_CC, CC_CDECL },
    { "EFIAPI", ANN_CC, CC_WIN64 }, { "FASTCALL", ANN_CC, CC_FASTCALL },
    { "IN", ANN_IGNORE, 0 }, { "OUT", ANN_IGNORE, 0 }, { "OPTIONAL", ANN_IGNORE, 0 }, { "UNALIGNED", ANN_IGNORE, 0 },
    { "FAR", ANN_IGNORE, 0 }, { "NEAR", ANN_IGNORE, 0 }, { "far", ANN_IGNORE, 0 }, { "near", ANN_IGNORE, 0 },
    { "EXTERN_C", ANN_IGNORE, 0 }, { "DECLSPEC_IMPORT", ANN_IGNORE, 0 }, { "DECLSPEC_NOINLINE", ANN_IGNORE, 0 },
    { "DECLSPEC_SELECTANY", ANN_IGNORE, 0 }, { "_CRTIMP", ANN_IGNORE, 0 }, { "_ACRTIMP", ANN_IGNORE, 0 },
    { "_DCRTIMP", ANN_IGNORE, 0 }, { "__RPC_FAR", ANN_IGNORE, 0 }, { "__THROW", ANN_IGNORE, 0 },
    { "__wur", ANN_IGNORE, 0 }, { "__nonnull", ANN_SAL, 0 }, { "__attribute_pure__", ANN_IGNORE, 0 },
    { "__attribute_malloc__", ANN_IGNORE, 0 }, { "__BEGIN_DECLS", ANN_IGNORE, 0 }, { "__END_DECLS", ANN_IGNORE, 0 },
    { "CONST", ANN_CONST, 0 }, { "VOID", ANN_VOID, 0 }, { "DECLSPEC_NORETURN", ANN_NORETURN, 0 },
    { "FORCEINLINE", ANN_INLINE, 0 },
};

static const char* const k_sal_prefixes[] = {
    "_In_", "_Inout_", "_Out_", "_Outptr_", "_Outref_", "_Ret_", "_Deref_", "_Pre_", "_Post_", "_Field_",
    "_Success_", "_Check_return_", "_When_", "_Printf_format_string_", "_Scanf_format_string_", "_Reserved_",
    "_Frees_ptr_", "_Null_terminated_", "_NullNull_terminated_", "_Must_inspect_result_", "_Use_decl_annotations_",
    "_IRQL_", "_Kernel_", "_Acquires_", "_Releases_", "_Requires_", "_Guarded_by_", "_Interlocked_operand_",
    "_Analysis_", "_Struct_size_bytes_", "_Always_", "_Return_type_success_", "_Function_class_", "_Dispatch_type_",
    "_Literal_", "_Notliteral_", "_Readable_", "_Writable_", "_Points_to_", "_Maybenull_", "_Notnull_", "_Valid_",
    "_Notvalid_", "_Unchanged_", "_Translates_", "_Strict_type_match_", "_COM_Outptr_", "_Result_", "_On_failure_",
    "_At_", "_Group_", "_Called_from_function_class_", "_Raises_SEH_exception_", "_Maybe_raises_SEH_exception_",
    "_Inexpressible_", "_Satisfies_", "_Const_", "_Alloc_", "_Callback_", "_Enum_is_bitflag_", "_Strict_",
    "_Benign_race_", "_Allocator_", "_Ret_z_", "_Ret_maybenull_", "_Post_z_", "_Pre_z_", "_Notref_", "_Param_",
    "__in", "__out", "__inout", "__deref", "__drv_", "__checkReturn", "__success", "__nullterminated", "__reserved",
    "__callback", "__format_string", "__field_", "__bcount", "__ecount", "__allocator", "__control_entrypoint",
    "__data_entrypoint", "__notnull", "__maybenull", "__readonly", "__exceptthat", "__override", "__typefix",
};

static u8 annotation(const Parser* p, const PpTok* t, u8* cc) {
    if (t->kind != TOK_IDENT || t->id != KW_NONE || (p->flags & PARSE_PREPROCESSED)) return ANN_NONE;
    for (u32 i = 0; i < ARRAY_COUNT(k_annotations); ++i)
        if (tok_eq(t, k_annotations[i].s)) {
            *cc = k_annotations[i].cc;
            if (*cc == CC_WIN64 && types_pointer_size(p->abi) == 4) *cc = CC_CDECL;
            return k_annotations[i].ann;
        }
    // Prefixes ending in '_' match any continuation; "__in" / "__out" ... only as a whole word or before '_'
    // (__incgsbyte and __int2c are intrinsics).
    for (u32 i = 0; i < ARRAY_COUNT(k_sal_prefixes); ++i) {
        const char* s = k_sal_prefixes[i];
        const u32 n = (u32)strlen(s);
        if (t->len >= n && !memcmp(t->p, s, n) && (s[n - 1] == '_' || t->len == n || t->p[n] == '_')) return ANN_SAL;
    }
    // WINBASEAPI, WINUSERAPI, NTSYSAPI ...: all-caps names ending in API, without underscores (HRESULT_FROM_SETUPAPI
    // is a function name).
    if (t->len > 4 && !memcmp(t->p + t->len - 3, "API", 3)) {
        bool caps = true;
        for (u32 i = 0; i < t->len; ++i) caps &= t->p[i] >= 'A' && t->p[i] <= 'Z';
        if (caps && !is_p(t + 1, '(')) return ANN_IGNORE;
    }
    return ANN_NONE;
}

// ---- constant expressions ----

static void cv_norm(CVal* c) {
    if (c->size < 1) c->size = 4;
    if (c->size >= 8) { c->size = 8; return; }
    const u64 m = (1ull << (c->size * 8)) - 1;
    c->v &= m;
    if (!c->uns && ((c->v >> (c->size * 8 - 1)) & 1)) c->v |= ~m;
}

static CVal cv_int(i64 v) {
    CVal c = { (u64)v, 4, false };
    cv_norm(&c);
    return c;
}

static void promote(CVal* a) {
    if (a->size < 4) { a->size = 4; a->uns = false; cv_norm(a); }
}

static void arith(CVal* a, CVal* b) {
    promote(a);
    promote(b);
    const u8 size = a->size > b->size ? a->size : b->size;
    const bool uns = a->size == b->size ? (a->uns || b->uns) : (a->size > b->size ? a->uns : b->uns);
    a->size = b->size = size;
    a->uns = b->uns = uns;
    cv_norm(a);
    cv_norm(b);
}

static u32 long_size(Abi abi) { return tt_is_msvc(abi) || types_pointer_size(abi) == 4 ? 4 : 8; }

static bool parse_number(const Parser* p, const PpTok* t, CVal* out) {
    char buf[96];
    u32 n = 0;
    for (u32 i = 0; i < t->len && n + 1 < sizeof(buf); ++i)
        if (t->p[i] != '\'') buf[n++] = t->p[i];
    buf[n] = 0;
    const char* s = buf;
    u32 base = 10;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) { base = 16; s += 2; }
    else if (s[0] == '0' && (s[1] == 'b' || s[1] == 'B')) { base = 2; s += 2; }
    else if (s[0] == '0') base = 8;
    u64 v = 0;
    bool any = false;
    for (;; ++s) {
        u32 d;
        const char c = *s;
        if (c >= '0' && c <= '9') d = (u32)(c - '0');
        else if (c >= 'a' && c <= 'f') d = (u32)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') d = (u32)(c - 'A' + 10);
        else break;
        if (d >= base) {
            if (base == 10 || base == 8) {
                if ((c == 'e' || c == 'E') && base == 10) return false;      // float
                if (base == 8 && d < 10) { base = 10; }                       // "09" is not valid, accept
                else break;
            } else break;
        }
        v = v * base + d;
        any = true;
    }
    if (!any && base != 8) return false;
    bool u = false;
    u32 l = 0;
    for (; *s; ++s) {
        const char c = *s;
        if (c == 'u' || c == 'U') u = true;
        else if (c == 'l' || c == 'L') ++l;
        else if ((c == 'i' || c == 'I') && s[1] == '6' && s[2] == '4') { l = 2; s += 2; }
        else if ((c == 'i' || c == 'I') && s[1] == '3' && s[2] == '2') { s += 2; }
        else if ((c == 'i' || c == 'I') && s[1] == '1' && s[2] == '6') { s += 2; }
        else if ((c == 'i' || c == 'I') && s[1] == '8') { s += 1; }
        else if (c == 'z' || c == 'Z') l = 2;
        else return false;      // '.', exponent, other suffixes: not an integer
    }
    const u32 ls = long_size(p->abi);
    struct Cand { u8 size; bool uns; };
    Cand cands[6];
    u32 nc = 0;
    const bool dec = base == 10;
    auto add = [&](u8 size, bool uns) { cands[nc++] = { size, uns }; };
    if (l == 0) {
        if (!u) add(4, false);
        if (u || !dec) add(4, true);
    }
    if (l <= 1) {
        if (!u) add((u8)ls, false);
        if (u || !dec) add((u8)ls, true);
    }
    if (!u) add(8, false);
    add(8, true);                   // too large for long long: unsigned (compilers accept it with a warning)
    CVal c = { v, 8, true };
    for (u32 i = 0; i < nc; ++i) {
        const u8 sz = cands[i].size;
        const u64 maxv = cands[i].uns ? (sz >= 8 ? ~0ull : (1ull << (sz * 8)) - 1) : (sz >= 8 ? 0x7FFFFFFFFFFFFFFFull : (1ull << (sz * 8 - 1)) - 1);
        if (v <= maxv) { c = { v, sz, cands[i].uns }; break; }
    }
    *out = c;
    return true;
}

static bool parse_char(const Parser* p, const PpTok* t, CVal* out) {
    const char* s = t->p;
    const char* e = t->p + t->len;
    bool wide = false;
    if (*s == 'L' || *s == 'U' || (*s == 'u' && s[1] != '8')) { wide = true; ++s; }
    else if (*s == 'u' && s[1] == '8') s += 2;
    if (s >= e || *s != '\'') return false;
    ++s;
    u64 v = 0;
    u32 nchars = 0;
    while (s < e && *s != '\'') {
        u32 c = (u8)*s++;
        if (c == '\\' && s < e) {
            const char x = *s++;
            switch (x) {
            case 'n': c = 10; break; case 't': c = 9; break; case 'r': c = 13; break; case '0': c = 0; break;
            case 'a': c = 7; break; case 'b': c = 8; break; case 'f': c = 12; break; case 'v': c = 11; break;
            case 'x': c = 0; while (s < e && ((*s >= '0' && *s <= '9') || ((*s | 32) >= 'a' && (*s | 32) <= 'f'))) { c = c * 16 + (u32)(*s <= '9' ? *s - '0' : (*s | 32) - 'a' + 10); ++s; } break;
            default:
                if (x >= '0' && x <= '7') {
                    c = (u32)(x - '0');
                    for (u32 k = 0; k < 2 && s < e && *s >= '0' && *s <= '7'; ++k) c = c * 8 + (u32)(*s++ - '0');
                } else c = (u8)x;
            }
        }
        v = wide ? c : (v << 8) | (c & 0xFF);
        ++nchars;
    }
    CVal c = {};
    if (wide) { c.v = v; c.size = 4; c.uns = false; }
    else if (nchars == 1) { c.v = (u64)(i64)(i8)(u8)v; c.size = 4; c.uns = false; }    // plain char is signed
    else { c.v = v; c.size = 4; c.uns = false; }
    cv_norm(&c);
    *out = c;
    return true;
}

static bool parse_spec(Parser* p, Spec* s);
static u32 declarator(Parser* p, u32 ty, Dtor* d);
static u32 parse_type_name(Parser* p);
static bool cond_expr(Parser* p, CVal* out);
static bool unary_expr(Parser* p, CVal* out);

static bool is_type_start(Parser* p, const PpTok* t) {
    if (t->kind != TOK_IDENT) return false;
    const u16 kw = t->id;
    if ((kw >= KW_CONST && kw <= KW_ENUM) || kw == KW_DECLSPEC || kw == KW_ATTRIBUTE || kw == KW_TYPEOF) return true;
    if (kw != KW_NONE || p->pp_mode) return false;
    if (find_typedef(p, t)) return true;
    u8 cc;
    const u8 a = annotation(p, t, &cc);
    return a == ANN_VOID || a == ANN_CONST;
}

static bool cv_from_type(Parser* p, u32 ty, CVal* v) {
    const u32 r = types_resolve(p->t, ty);
    const Type* tt = type_get(p->t, r);
    if (tt->kind == TK_BOOL) { v->v = v->v != 0; v->size = 1; v->uns = true; return true; }
    if (tt->kind == TK_POINTER) { v->size = (u8)types_pointer_size(p->abi); v->uns = true; cv_norm(v); return true; }
    if (!type_is_integer(p->t, r)) return false;
    v->size = (u8)type_size(p->t, r);
    v->uns = !type_is_signed(p->t, r);
    if (!v->size) v->size = 4;
    cv_norm(v);
    return true;
}

// Member `name` of a record, also inside anonymous members: adds its offset, returns its type (0 if missing).
static u32 find_member(const TypeTable* t, u32 rec, u32 name, u64* off, u32 depth) {
    const Type* r = type_get(t, types_resolve(t, rec));
    if ((r->kind != TK_STRUCT && r->kind != TK_UNION) || !name || depth > 8) return 0;
    const Member* ms = type_members(t, r);
    for (u32 i = 0; i < r->count; ++i)
        if (ms[i].name == name) { *off += ms[i].offset; return ms[i].type; }
    for (u32 i = 0; i < r->count; ++i) {
        if (ms[i].name) continue;
        u64 sub = 0;
        const u32 ty = find_member(t, ms[i].type, name, &sub, depth + 1);
        if (ty) { *off += ms[i].offset + sub; return ty; }
    }
    return 0;
}

// Address-like expression over a constant pointer: ((T*)0)->a.b[2] (sizeof / & / FIELD_OFFSET in headers).
struct LVal {
    u32 type;
    u64 addr;               // object address, or the pointer value when !obj
    bool obj;
};

static bool lvalue(Parser* p, LVal* out, u32 depth) {
    if (depth > 16 || !at(p, '(')) { error(p, "expected an address expression"); return false; }
    if (is_type_start(p, peek(p, 1))) {
        ++p->pos;
        const u32 ty = parse_type_name(p);
        CVal v;
        if (!ty || !expect(p, ')', "')'") || !unary_expr(p, &v)) return false;
        *out = { ty, v.v, false };
    } else {
        ++p->pos;
        if (!lvalue(p, out, depth + 1) || !expect(p, ')', "')'")) return false;
    }
    for (;;) {
        const bool arrow = at(p, P_ARROW);
        if (arrow || at(p, '.')) {
            ++p->pos;
            const PpTok* n = peek(p);
            if (n->kind != TOK_IDENT) { error(p, "expected a member name"); return false; }
            ++p->pos;
            u32 rec = out->type;
            if (arrow) {
                const Type* pt = type_get(p->t, types_resolve(p->t, out->type));
                if (pt->kind != TK_POINTER) { error(p, "'->' on a non-pointer"); return false; }
                rec = pt->base;
            } else if (!out->obj) {
                error(p, "'.' on a non-object");
                return false;
            }
            u64 off = 0;
            const u32 mt = find_member(p->t, rec, types_find_str(p->t, n->p, n->len), &off, 0);
            if (!mt) { error(p, "no member '%.*s'", (int)n->len, n->p); return false; }
            *out = { mt, out->addr + off, true };
            continue;
        }
        if (accept(p, '[')) {
            CVal idx;
            if (!cond_expr(p, &idx) || !expect(p, ']', "']'")) return false;
            const Type* at_ = type_get(p->t, types_resolve(p->t, out->type));
            if (at_->kind != TK_ARRAY && at_->kind != TK_POINTER) { error(p, "subscript of a non-array"); return false; }
            if (at_->kind == TK_ARRAY && !out->obj) { error(p, "bad subscript"); return false; }
            *out = { at_->base, out->addr + idx.v * type_size(p->t, at_->base), true };
            continue;
        }
        return true;
    }
}

// offsetof(T, a.b[3].c)
static bool builtin_offsetof(Parser* p, CVal* out) {
    if (!expect(p, '(', "'('")) return false;
    u32 ty = parse_type_name(p);
    if (!ty || !expect(p, ',', "','")) return false;
    u64 off = 0;
    for (;;) {
        const PpTok* t = peek(p);
        if (t->kind == TOK_IDENT) {
            ++p->pos;
            const Type* r = type_get(p->t, types_resolve(p->t, ty));
            if (r->kind != TK_STRUCT && r->kind != TK_UNION) { error(p, "offsetof into a non-record"); return false; }
            const u32 mt = find_member(p->t, ty, types_find_str(p->t, t->p, t->len), &off, 0);
            if (!mt) { error(p, "no member '%.*s'", (int)t->len, t->p); return false; }
            ty = mt;
        } else if (accept(p, '[')) {
            CVal idx;
            if (!cond_expr(p, &idx) || !expect(p, ']', "']'")) return false;
            const Type* r = type_get(p->t, types_resolve(p->t, ty));
            if (r->kind != TK_ARRAY) { error(p, "subscript of a non-array"); return false; }
            off += idx.v * type_size(p->t, r->base);
            ty = r->base;
        } else {
            error(p, "bad offsetof designator");
            return false;
        }
        if (accept(p, '.')) continue;
        if (at(p, '[')) continue;
        break;
    }
    if (!expect(p, ')', "')'")) return false;
    *out = { off, (u8)types_pointer_size(p->abi), true };
    cv_norm(out);
    return true;
}

static bool unary_expr(Parser* p, CVal* out) {
    ParseDepth dg(p);
    if (!dg.ok) return false;
    const PpTok* t = peek(p);
    if (t->kind == TOK_PUNCT) {
        if (t->id == '&' && !p->pp_mode) {
            ++p->pos;
            LVal lv;
            if (!lvalue(p, &lv, 0)) return false;
            if (!lv.obj) { error(p, "'&' of a non-object"); return false; }
            *out = { lv.addr, (u8)types_pointer_size(p->abi), true };
            cv_norm(out);
            return true;
        }
        if (t->id == '+' || t->id == '-' || t->id == '~' || t->id == '!') {
            ++p->pos;
            if (!unary_expr(p, out)) return false;
            promote(out);
            if (t->id == '-') out->v = 0 - out->v;
            else if (t->id == '~') out->v = ~out->v;
            else if (t->id == '!') *out = cv_int(out->v == 0);
            cv_norm(out);
            return true;
        }
        if (t->id == '(') {
            if (!p->pp_mode && is_type_start(p, peek(p, 1))) {
                ++p->pos;
                const u32 ty = parse_type_name(p);
                if (!ty || !expect(p, ')', "')'")) return false;
                if (!unary_expr(p, out)) return false;
                if (!cv_from_type(p, ty, out)) { error(p, "unsupported cast in constant expression"); return false; }
                return true;
            }
            ++p->pos;
            if (!cond_expr(p, out)) return false;
            return expect(p, ')', "')'");
        }
        error(p, "expected an expression");
        return false;
    }
    if (t->kind == TOK_NUMBER) {
        ++p->pos;
        if (!parse_number(p, t, out)) { error(p, "not an integer constant"); return false; }
        return true;
    }
    if (t->kind == TOK_CHAR) {
        ++p->pos;
        return parse_char(p, t, out) || (error(p, "bad character constant"), false);
    }
    if (t->kind == TOK_IDENT) {
        if (p->pp_mode) {
            ++p->pos;
            *out = cv_int(tok_eq(t, "true") ? 1 : 0);
            // An unknown function-like name in #if: skip its arguments.
            if (at(p, '(')) skip_group(p);
            return true;
        }
        if (t->id == KW_SIZEOF || t->id == KW_ALIGNOF) {
            ++p->pos;
            if (at(p, '(') && is_type_start(p, peek(p, 1))) {
                ++p->pos;
                const u32 ty = parse_type_name(p);
                if (!ty || !expect(p, ')', "')'")) return false;
                const u32 v = t->id == KW_SIZEOF ? type_size(p->t, ty) : type_align(p->t, ty);
                *out = { v, (u8)types_pointer_size(p->abi), true };
                cv_norm(out);
                return true;
            }
            // sizeof "literal" / sizeof("literal"): characters + NUL, times the character size.
            const bool paren = at(p, '(');
            const PpTok* s = peek(p, paren ? 1 : 0);
            if (t->id == KW_SIZEOF && s->kind == TOK_STRING && (!paren || is_p(peek(p, 2), ')'))) {
                p->pos += paren ? 3 : 1;
                const char* q = s->p;
                u32 csize = 1;
                if (*q == 'L') { csize = tt_is_msvc(p->abi) ? 2 : 4; ++q; }
                else if (*q == 'u' && q[1] == '8') q += 2;
                else if (*q == 'u') { csize = 2; ++q; }
                else if (*q == 'U') { csize = 4; ++q; }
                u32 chars = 1;
                for (const char* e = s->p + s->len - 1, *c = q + 1; c < e; ++c, ++chars)
                    if (*c == '\\' && c + 1 < e) {
                        ++c;
                        if (*c == 'x') while (c + 1 < e && ((c[1] >= '0' && c[1] <= '9') || ((c[1] | 32) >= 'a' && (c[1] | 32) <= 'f'))) ++c;
                        else if (*c >= '0' && *c <= '7') for (u32 k = 0; k < 2 && c + 1 < e && c[1] >= '0' && c[1] <= '7'; ++k) ++c;
                    }
                *out = { (u64)chars * csize, (u8)types_pointer_size(p->abi), true };
                cv_norm(out);
                return true;
            }
            if (paren) {
                LVal lv;
                if (!lvalue(p, &lv, 0)) return false;
                *out = { t->id == KW_SIZEOF ? type_size(p->t, lv.type) : type_align(p->t, lv.type),
                         (u8)types_pointer_size(p->abi), true };
                cv_norm(out);
                return true;
            }
            error(p, "sizeof of an expression isn't supported");
            return false;
        }
        if (tok_eq(t, "__builtin_offsetof") || tok_eq(t, "offsetof") || tok_eq(t, "FIELD_OFFSET")) {
            ++p->pos;
            return builtin_offsetof(p, out);
        }
        if (t->id == KW_NONE) {
            // Enumerators of the enum being parsed, then the table, then the libraries.
            for (u32 i = p->cs.count; i-- > 0;) {
                const Const& c = p->cs.data[i];
                const char* n = types_str(p->t, c.name);
                if (strlen(n) == t->len && !memcmp(n, t->p, t->len)) {
                    ++p->pos;
                    *out = { c.value, const_size(c), !(const_flags(c) & CF_SIGNED) };
                    cv_norm(out);
                    return true;
                }
            }
            const TypeTable* src = p->t;
            u32 ci = tt_find_const_n(p->t, t->p, t->len);
            for (u32 l = 0; !ci && l < p->lib_count; ++l)
                if ((ci = tt_find_const_n(p->libs[l], t->p, t->len))) src = p->libs[l];
            if (ci) {
                ++p->pos;
                const Const& c = src->consts.data[ci];
                *out = { c.value, const_size(c), !(const_flags(c) & CF_SIGNED) };
                cv_norm(out);
                return true;
            }
        }
        error(p, "unknown constant '%.*s'", (int)t->len, t->p);
        return false;
    }
    error(p, "expected an expression");
    return false;
}

static int bin_prec(const PpTok* t) {
    if (t->kind != TOK_PUNCT) return 0;
    switch (t->id) {
    case '*': case '/': case '%': return 10;
    case '+': case '-': return 9;
    case P_SHL: case P_SHR: return 8;
    case '<': case '>': case P_LE: case P_GE: return 7;
    case P_EQ: case P_NE: return 6;
    case '&': return 5;
    case '^': return 4;
    case '|': return 3;
    case P_ANDAND: return 2;
    case P_OROR: return 1;
    default: return 0;
    }
}

static bool binary_expr(Parser* p, int min_prec, CVal* out) {
    ParseDepth dg(p);
    if (!dg.ok) return false;
    if (!unary_expr(p, out)) return false;
    for (;;) {
        const PpTok* op = peek(p);
        const int prec = bin_prec(op);
        if (!prec || prec < min_prec) return true;
        ++p->pos;
        CVal r;
        if (!binary_expr(p, prec + 1, &r)) return false;
        CVal a = *out;
        switch (op->id) {
        case P_ANDAND: *out = cv_int(a.v && r.v); continue;
        case P_OROR: *out = cv_int(a.v || r.v); continue;
        case P_SHL: case P_SHR: {
            promote(&a);
            const u64 sh = r.v;
            if (sh >= (u64)a.size * 8) a.v = op->id == P_SHR && !a.uns && (i64)a.v < 0 ? ~0ull : 0;
            else if (op->id == P_SHL) a.v <<= sh;
            else a.v = a.uns ? a.v >> sh : (u64)((i64)a.v >> sh);
            cv_norm(&a);
            *out = a;
            continue;
        }
        default: break;
        }
        arith(&a, &r);
        const bool s = !a.uns;
        switch (op->id) {
        case '*': a.v *= r.v; break;
        case '/': case '%':
            if (!r.v) { p->cexpr_bad = true; a.v = 0; break; }
            if (s && (i64)a.v == (-9223372036854775807LL - 1) && (i64)r.v == -1) { p->cexpr_bad = true; a.v = 0; break; }
            if (s) a.v = op->id == '/' ? (u64)((i64)a.v / (i64)r.v) : (u64)((i64)a.v % (i64)r.v);
            else a.v = op->id == '/' ? a.v / r.v : a.v % r.v;
            break;
        case '+': a.v += r.v; break;
        case '-': a.v -= r.v; break;
        case '<': *out = cv_int(s ? (i64)a.v < (i64)r.v : a.v < r.v); continue;
        case '>': *out = cv_int(s ? (i64)a.v > (i64)r.v : a.v > r.v); continue;
        case P_LE: *out = cv_int(s ? (i64)a.v <= (i64)r.v : a.v <= r.v); continue;
        case P_GE: *out = cv_int(s ? (i64)a.v >= (i64)r.v : a.v >= r.v); continue;
        case P_EQ: *out = cv_int(a.v == r.v); continue;
        case P_NE: *out = cv_int(a.v != r.v); continue;
        case '&': a.v &= r.v; break;
        case '^': a.v ^= r.v; break;
        case '|': a.v |= r.v; break;
        }
        cv_norm(&a);
        *out = a;
    }
}

static bool cond_expr(Parser* p, CVal* out) {
    ParseDepth dg(p);
    if (!dg.ok) return false;
    if (!binary_expr(p, 1, out)) return false;
    if (!accept(p, '?')) return true;
    CVal a, b;
    if (!cond_expr(p, &a) || !expect(p, ':', "':'") || !cond_expr(p, &b)) return false;
    arith(&a, &b);
    *out = out->v ? a : b;
    return true;
}

static bool const_expr(Parser* p, CVal* out) {
    p->cexpr_bad = false;
    if (!cond_expr(p, out)) return false;
    if (p->cexpr_bad) { error(p, "division by zero or overflow in constant expression"); return false; }
    return true;
}

bool tt_eval_pp(const PpTok* toks, u32 n, Abi abi, i64* out) {
    Vec<PpTok> v = {};
    for (u32 i = 0; i < n; ++i) vec_push(&v, toks[i]);
    PpTok eof = {};
    eof.kind = TOK_EOF;
    vec_push(&v, eof);
    Parser p = {};
    p.tk = v.data;
    p.n = v.count;
    p.pp_mode = true;
    p.abi = abi;
    CVal c = {};
    const bool ok = v.data && const_expr(&p, &c) && p.pos == n;
    *out = (i64)c.v;
    vec_free(&v);
    return ok;
}

// ---- attributes ----

static u32 attr_number(Parser* p) {
    CVal v;
    if (!const_expr(p, &v)) return 0;
    return v.v > 0x10000 ? 0 : (u32)v.v;
}

static void parse_declspec(Parser* p, Attr* a) {
    ++p->pos;                                           // __declspec
    if (!expect(p, '(', "'(' after __declspec")) return;
    while (!at(p, ')') && peek(p)->kind != TOK_EOF) {
        const PpTok* t = peek(p);
        ++p->pos;
        if (t->kind == TOK_IDENT && tok_eq(t, "align") && accept(p, '(')) {
            a->align = attr_number(p);
            expect(p, ')', "')'");
            continue;
        }
        if (t->kind == TOK_IDENT && tok_eq(t, "noreturn")) a->noreturn = true;
        if (t->kind == TOK_IDENT && tok_eq(t, "dllimport")) a->dllimport = true;
        if (at(p, '(')) skip_group(p);
    }
    expect(p, ')', "')'");
}

static void attr_name(const PpTok* t, char* buf, u32 cap) {
    u32 b = 0, e = t->len;
    if (e > 4 && t->p[0] == '_' && t->p[1] == '_' && t->p[e - 1] == '_' && t->p[e - 2] == '_') { b = 2; e -= 2; }
    const u32 n = e - b < cap - 1 ? e - b : cap - 1;
    memcpy(buf, t->p + b, n);
    buf[n] = 0;
}

static void parse_gnu_attr(Parser* p, Attr* a) {
    ++p->pos;                                           // __attribute__
    if (!expect(p, '(', "'(' after __attribute__") || !expect(p, '(', "'(('")) return;
    while (!at(p, ')') && peek(p)->kind != TOK_EOF) {
        if (accept(p, ',')) continue;
        const PpTok* t = peek(p);
        ++p->pos;
        char name[48];
        attr_name(t, name, sizeof(name));
        const bool args = at(p, '(');
        if (!strcmp(name, "aligned")) {
            if (args) { ++p->pos; a->align = attr_number(p); expect(p, ')', "')'"); }
            else a->align = 16;
            continue;
        }
        if (!strcmp(name, "vector_size") && args) {
            ++p->pos;
            a->vector = attr_number(p);
            expect(p, ')', "')'");
            continue;
        }
        if (!strcmp(name, "mode") && args) {
            ++p->pos;
            char m[16];
            attr_name(peek(p), m, sizeof(m));
            a->mode = !strcmp(m, "QI") || !strcmp(m, "byte") ? 1 : !strcmp(m, "HI") ? 2 : !strcmp(m, "SI") ? 4 :
                      !strcmp(m, "DI") ? 8 : !strcmp(m, "TI") ? 16 :
                      !strcmp(m, "word") || !strcmp(m, "pointer") ? (u8)types_pointer_size(p->abi) : 0;
            ++p->pos;
            expect(p, ')', "')'");
            continue;
        }
        if (!strcmp(name, "packed")) a->packed = true;
        else if (!strcmp(name, "noreturn")) a->noreturn = true;
        else if (!strcmp(name, "stdcall")) a->cc = CC_STDCALL;
        else if (!strcmp(name, "cdecl")) a->cc = CC_CDECL;
        else if (!strcmp(name, "fastcall")) a->cc = CC_FASTCALL;
        else if (!strcmp(name, "thiscall")) a->cc = CC_THISCALL;
        else if (!strcmp(name, "vectorcall")) a->cc = CC_VECTORCALL;
        else if (!strcmp(name, "ms_abi")) a->cc = CC_WIN64;
        else if (!strcmp(name, "sysv_abi")) a->cc = CC_SYSV;
        else if (!strcmp(name, "dllimport")) a->dllimport = true;
        if (args) skip_group(p);
    }
    expect(p, ')', "')'");
    expect(p, ')', "'))'");
}

static void parse_c23_attr(Parser* p, Attr* a) {
    p->pos += 2;
    while (peek(p)->kind != TOK_EOF && !(at(p, ']') && is_p(peek(p, 1), ']'))) {
        const PpTok* t = peek(p);
        if (t->kind == TOK_IDENT && (tok_eq(t, "noreturn") || tok_eq(t, "_Noreturn"))) a->noreturn = true;
        if (is_p(t, '(')) { skip_group(p); continue; }
        ++p->pos;
    }
    p->pos += 2;
}

// Attribute-like syntax at the current token; false if there is none.
static bool parse_attr(Parser* p, Attr* a) {
    const PpTok* t = peek(p);
    if (is_kw(t, KW_DECLSPEC)) { parse_declspec(p, a); return true; }
    if (is_kw(t, KW_ATTRIBUTE)) { parse_gnu_attr(p, a); return true; }
    if (is_p(t, '[') && is_p(peek(p, 1), '[')) { parse_c23_attr(p, a); return true; }
    if (is_kw(t, KW_ASM)) {
        ++p->pos;
        while (is_kw(peek(p), KW_VOLATILE) || is_kw(peek(p), KW_INLINE)) ++p->pos;
        if (at(p, '(')) skip_group(p);
        return true;
    }
    if (is_kw(t, KW_BASED)) {
        ++p->pos;
        if (at(p, '(')) skip_group(p);
        return true;
    }
    return false;
}

static u8 cc_of(u16 kw) {
    switch (kw) {
    case KW_CDECL: return CC_CDECL;
    case KW_STDCALL: return CC_STDCALL;
    case KW_FASTCALL: return CC_FASTCALL;
    case KW_THISCALL: return CC_THISCALL;
    case KW_VECTORCALL: return CC_VECTORCALL;
    default: return CC_DEFAULT;
    }
}

static u8 qual_of(u16 kw) {
    switch (kw) {
    case KW_CONST: return Q_CONST;
    case KW_VOLATILE: return Q_VOLATILE;
    case KW_RESTRICT: return Q_RESTRICT;
    case KW_UNALIGNED: return Q_UNALIGNED;
    default: return 0;
    }
}

static bool is_func(const TypeTable* t, u32 ty) { return type_get(t, ty)->kind == TK_FUNC; }

// ---- records ----

static bool same_type(const TypeTable* t, u32 a, u32 b, u32 depth);

static bool same_members(const TypeTable* t, const Member* a, const Member* b, u32 n, u32 depth) {
    for (u32 i = 0; i < n; ++i)
        if (a[i].name != b[i].name || a[i].bit_width != b[i].bit_width || a[i].flags != b[i].flags ||
            a[i].align != b[i].align || !same_type(t, a[i].type, b[i].type, depth + 1))
            return false;
    return true;
}

static bool same_type(const TypeTable* t, u32 a, u32 b, u32 depth) {
    if (a == b) return true;
    if (depth > 16) return false;
    const Type* x = type_get(t, a);
    const Type* y = type_get(t, b);
    if (x->kind != y->kind || x->name || y->name) return false;
    if (x->kind == TK_STRUCT || x->kind == TK_UNION)
        return x->count == y->count && x->extra == y->extra && x->base == y->base &&
               same_members(t, type_members(t, x), type_members(t, y), x->count, depth);
    if (x->kind == TK_POINTER || x->kind == TK_ARRAY || x->kind == TK_QUAL)
        return x->count == y->count && x->extra == y->extra && same_type(t, x->base, y->base, depth + 1);
    return false;
}

// Same type after looking through typedefs and qualifiers (also inside pointers / arrays / functions).
static bool canon_equal(const TypeTable* t, u32 a, u32 b, u32 depth) {
    a = types_resolve(t, a);
    b = types_resolve(t, b);
    if (a == b) return true;
    if (depth > 16) return false;
    const Type* x = type_get(t, a);
    const Type* y = type_get(t, b);
    if (x->kind != y->kind) return false;
    switch (x->kind) {
    case TK_POINTER: return canon_equal(t, x->base, y->base, depth + 1);
    case TK_ARRAY: return x->count == y->count && canon_equal(t, x->base, y->base, depth + 1);
    case TK_FUNC:
        if (x->count != y->count || !canon_equal(t, x->base, y->base, depth + 1)) return false;
        for (u32 i = 0; i < x->count; ++i)
            if (!canon_equal(t, type_params(t, x)[i].type, type_params(t, y)[i].type, depth + 1)) return false;
        return true;
    default: return same_type(t, a, b, depth);
    }
}

static void member_recover(Parser* p, u32 start) {
    p->err = false;
    u32 depth = 0;
    for (u32 i = start; i + 1 < p->n; ++i) {
        const PpTok* t = &p->tk[i];
        if (is_p(t, '(') || is_p(t, '[') || is_p(t, '{')) ++depth;
        else if (is_p(t, ')') || is_p(t, ']') || is_p(t, '}')) {
            if (depth == 0) { p->pos = i > start ? i : i + 1; return; }
            --depth;
        } else if (is_p(t, ';') && depth == 0) { p->pos = i + 1; return; }
    }
    p->pos = p->n - 1;
}

static void parse_members(Parser* p) {
    while (!at(p, '}') && peek(p)->kind != TOK_EOF) {
        if (accept(p, ';')) continue;
        if (is_kw(peek(p), KW_STATIC_ASSERT)) {
            ++p->pos;
            if (at(p, '(')) skip_group(p);
            accept(p, ';');
            continue;
        }
        const u32 start = p->pos;
        Spec s;
        if (!parse_spec(p, &s)) { member_recover(p, start); continue; }
        if (at(p, ';')) {
            const Type* r = type_get(p->t, types_resolve(p->t, s.type));
            if (r->kind == TK_STRUCT || r->kind == TK_UNION) {
                Member m = {};
                m.type = s.type;
                m.flags = MF_ANON;
                vec_push(&p->ms, m);
            }
            ++p->pos;
            continue;
        }
        for (;;) {
            Dtor d = {};
            u32 ty = s.type;
            if (!at(p, ':')) ty = declarator(p, ty, &d);
            if (p->err || !ty) break;
            Member m = {};
            m.type = ty;
            m.name = intern_tok(p, d.name);
            if (accept(p, ':')) {
                CVal w;
                if (!const_expr(p, &w)) break;
                m.flags |= MF_BITFIELD;
                m.bit_width = (u8)(w.v > 128 ? 128 : w.v);
            }
            while (parse_attr(p, &d.attr)) {}
            const u32 al = d.attr.align > s.attr.align ? d.attr.align : s.attr.align;
            if (al) m.align = (u8)(tt_log2(al) + 1);
            vec_push(&p->ms, m);
            if (!accept(p, ',')) break;
        }
        if (p->err) { member_recover(p, start); continue; }
        if (!accept(p, ';')) {
            error(p, "expected ';' after a member");
            member_recover(p, start);
        }
    }
}

static u32 parse_record(Parser* p, u8 kind, const Attr* outer) {
    ParseDepth dg(p);
    if (!dg.ok) return 0;
    ++p->pos;                                           // struct / union
    Attr a = {};
    if (outer) { a.align = outer->align; a.packed = outer->packed; }
    while (parse_attr(p, &a)) {}
    const PpTok* tag = nullptr;
    if (peek(p)->kind == TOK_IDENT && peek(p)->id == KW_NONE) {
        tag = peek(p);
        ++p->pos;
    }
    while (parse_attr(p, &a)) {}
    if (!at(p, '{')) {
        if (!tag) { error(p, "expected a struct / union tag or body"); return 0; }
        const u32 found = find_tag(p, tag);
        if (found) return found;
        char name[256];
        snprintf(name, sizeof(name), "%.*s", (int)tag->len, tag->p);
        return types_tag(p->t, kind, name);
    }
    const u32 pack = pack_at(p, p->pos);
    u32 id = 0;
    bool redefine = false;
    if (tag) {
        id = tt_find_tag_n(p->t, tag->p, tag->len);
        if (id) {
            const Type* ty = type_get(p->t, id);
            if (ty->kind != kind) { error(p, "'%.*s' redeclared as a different kind", (int)tag->len, tag->p); return 0; }
            redefine = !(ty->flags & TF_FORWARD);
        } else {
            id = types_new_record(p->t, kind, intern_tok(p, tag));
        }
    } else {
        id = types_new_record(p->t, kind, 0);
    }
    if (!id) { error(p, "out of memory"); return 0; }
    ++p->pos;                                           // {
    const u32 start = p->ms.count;
    parse_members(p);
    if (!expect(p, '}', "'}'")) { p->ms.count = start; return 0; }
    while (parse_attr(p, &a)) {}
    const u32 count = p->ms.count - start;
    const u8 flags = a.packed ? TF_PACKED : 0;
    if (redefine && !(p->flags & PARSE_REPLACE)) {
        const Type* old = type_get(p->t, id);
        if (old->count != count || !same_members(p->t, type_members(p->t, old), p->ms.data + start, count, 0))
            warn(p, peek(p), "conflicting redefinition of %.*s (the first one is kept)", (int)tag->len, tag->p);
    } else {
        if (!types_define_record(p->t, id, p->ms.data + start, count, pack, a.align, flags)) {
            error(p, "invalid or recursive record definition");
            p->ms.count = start;
            return 0;
        }
        if (p->res) ++p->res->records;
    }
    p->ms.count = start;
    return id;
}

static u32 parse_enum(Parser* p) {
    ParseDepth dg(p);
    if (!dg.ok) return 0;
    ++p->pos;                                           // enum
    Attr a = {};
    while (parse_attr(p, &a)) {}
    const PpTok* tag = nullptr;
    if (peek(p)->kind == TOK_IDENT && peek(p)->id == KW_NONE) {
        tag = peek(p);
        ++p->pos;
    }
    while (parse_attr(p, &a)) {}
    u32 underlying = 0;
    if (accept(p, ':')) {
        underlying = parse_type_name(p);
        if (!underlying) return 0;
    }
    if (!at(p, '{')) {
        if (!tag) { error(p, "expected an enum tag or body"); return 0; }
        const u32 found = find_tag(p, tag);
        if (found) return found;
        char name[256];
        snprintf(name, sizeof(name), "%.*s", (int)tag->len, tag->p);
        return types_tag(p->t, TK_ENUM, name);
    }
    u32 id = 0;
    bool redefine = false;
    if (tag) {
        id = tt_find_tag_n(p->t, tag->p, tag->len);
        if (id) {
            const Type* ty = type_get(p->t, id);
            if (ty->kind != TK_ENUM) { error(p, "'%.*s' redeclared as a different kind", (int)tag->len, tag->p); return 0; }
            redefine = !(ty->flags & TF_FORWARD);
        } else {
            id = types_new_record(p->t, TK_ENUM, intern_tok(p, tag));
        }
    } else {
        id = types_new_record(p->t, TK_ENUM, 0);
    }
    ++p->pos;                                           // {
    const u32 start = p->cs.count;
    CVal next = cv_int(0);
    while (!at(p, '}') && peek(p)->kind != TOK_EOF) {
        const PpTok* name = peek(p);
        if (name->kind != TOK_IDENT) { error(p, "expected an enumerator"); break; }
        ++p->pos;
        Attr ea = {};
        while (parse_attr(p, &ea)) {}
        CVal v = next;
        if (accept(p, '=') && !const_expr(p, &v)) break;
        Const c = {};
        c.name = intern_tok(p, name);
        c.value = v.v;
        c.info = const_info(0, v.size, v.uns ? 0 : CF_SIGNED);
        vec_push(&p->cs, c);
        next = v;
        next.v += 1;
        cv_norm(&next);
        if (next.v == 0 && !v.uns && v.size == 4 && v.v == 0x7FFFFFFF) next = { 0x80000000u, 4, true };
        if (!accept(p, ',')) break;
    }
    if (p->err || !expect(p, '}', "'}'")) { p->cs.count = start; return 0; }
    const u32 count = p->cs.count - start;
    if (!redefine || (p->flags & PARSE_REPLACE)) {
        if (!types_define_enum(p->t, id, p->cs.data + start, count, underlying)) {
            error(p, "invalid enum definition");
            p->cs.count = start;
            return 0;
        }
        if (p->res) ++p->res->enums;
    }
    p->cs.count = start;
    return id;
}

static u32 va_list_type(Parser* p) {
    if (p->abi == ABI_AAPCS64) {
        u32 tag = types_find_tag(p->t, "__va_list");
        if (!tag) {
            tag = types_tag(p->t, TK_STRUCT, "__va_list");
            const u32 vp = types_pointer(p->t, T_VOID);
            Member m[5] = {};
            m[0].name = types_intern(p->t, "__stack", 7);   m[0].type = vp;
            m[1].name = types_intern(p->t, "__gr_top", 8);  m[1].type = vp;
            m[2].name = types_intern(p->t, "__vr_top", 8);  m[2].type = vp;
            m[3].name = types_intern(p->t, "__gr_offs", 9); m[3].type = T_INT;
            m[4].name = types_intern(p->t, "__vr_offs", 9); m[4].type = T_INT;
            types_define_record(p->t, tag, m, 5, 0, 0, 0);
        }
        return tag;
    }
    if (p->abi != ABI_SYSV64 && p->abi != ABI_DARWIN64) return types_pointer(p->t, T_CHAR);
    u32 tag = types_find_tag(p->t, "__va_list_tag");
    if (!tag) {
        tag = types_tag(p->t, TK_STRUCT, "__va_list_tag");
        const u32 vp = types_pointer(p->t, T_VOID);
        Member m[4] = {};
        m[0].name = types_intern(p->t, "gp_offset", 9); m[0].type = T_UINT;
        m[1].name = types_intern(p->t, "fp_offset", 9); m[1].type = T_UINT;
        m[2].name = types_intern(p->t, "overflow_arg_area", 17); m[2].type = vp;
        m[3].name = types_intern(p->t, "reg_save_area", 13); m[3].type = vp;
        types_define_record(p->t, tag, m, 4, 0, 0, 0);
    }
    return types_array(p->t, tag, 1);
}

// ---- declaration specifiers ----

static bool spec_has_type(const Spec* s) {
    return s->type || s->n_void || s->n_bool || s->n_char || s->n_short || s->n_int || s->n_long || s->n_float ||
           s->n_double || s->n_signed || s->n_unsigned || s->n_int128 || s->n_f128;
}

static bool parse_spec(Parser* p, Spec* s) {
    *s = {};
    ParseDepth dg(p);
    if (!dg.ok) return false;
    for (;;) {
        const PpTok* t = peek(p);
        if (t->kind == TOK_PUNCT) {
            if (is_p(t, '[') && is_p(peek(p, 1), '[')) { parse_c23_attr(p, &s->attr); continue; }
            break;
        }
        if (t->kind != TOK_IDENT) break;
        const u16 kw = t->id;
        switch (kw) {
        case KW_TYPEDEF: s->storage |= S_TYPEDEF; ++p->pos; continue;
        case KW_EXTERN: s->storage |= S_EXTERN; ++p->pos; continue;
        case KW_STATIC: s->storage |= S_STATIC; ++p->pos; continue;
        case KW_INLINE: s->storage |= S_INLINE; ++p->pos; continue;
        case KW_AUTO: case KW_REGISTER: case KW_THREAD_LOCAL: case KW_IGNORED_QUAL: case KW_PTR32: case KW_PTR64: case KW_EXTENSION:
        case KW_CLRCALL:
            ++p->pos;
            continue;
        case KW_CONST: case KW_VOLATILE: case KW_RESTRICT: case KW_UNALIGNED:
            s->quals |= qual_of(kw);
            ++p->pos;
            continue;
        case KW_ATOMIC:
            ++p->pos;
            if (at(p, '(')) {
                ++p->pos;
                s->type = parse_type_name(p);
                if (!s->type || !expect(p, ')', "')'")) return false;
            }
            continue;
        case KW_NORETURN: s->attr.noreturn = true; ++p->pos; continue;
        case KW_ALIGNAS:
            ++p->pos;
            if (!expect(p, '(', "'('")) return false;
            if (is_type_start(p, peek(p))) {
                const u32 ty = parse_type_name(p);
                if (!ty) return false;
                s->attr.align = type_align(p->t, ty);
            } else {
                s->attr.align = attr_number(p);
            }
            if (!expect(p, ')', "')'")) return false;
            continue;
        case KW_CDECL: case KW_STDCALL: case KW_FASTCALL: case KW_THISCALL: case KW_VECTORCALL:
            s->attr.cc = cc_of(kw);
            ++p->pos;
            continue;
        case KW_DECLSPEC: case KW_ATTRIBUTE: case KW_ASM: case KW_BASED:
            parse_attr(p, &s->attr);
            if (p->err) return false;
            continue;
        case KW_VOID: ++s->n_void; ++p->pos; continue;
        case KW_BOOL: ++s->n_bool; ++p->pos; continue;
        case KW_CHAR: case KW_INT8: ++s->n_char; ++p->pos; continue;
        case KW_SHORT: case KW_INT16: ++s->n_short; ++p->pos; continue;
        case KW_INT: case KW_INT32: ++s->n_int; ++p->pos; continue;
        case KW_LONG: ++s->n_long; ++p->pos; continue;
        case KW_INT64: s->n_long += 2; ++p->pos; continue;
        case KW_INT128: ++s->n_int128; ++p->pos; continue;
        case KW_FLOAT: ++s->n_float; ++p->pos; continue;
        case KW_DOUBLE: ++s->n_double; ++p->pos; continue;
        case KW_FLOAT128: ++s->n_f128; ++p->pos; continue;
        case KW_SIGNED: ++s->n_signed; ++p->pos; continue;
        case KW_UNSIGNED: ++s->n_unsigned; ++p->pos; continue;
        case KW_COMPLEX: s->complex_ = 1; ++p->pos; continue;
        case KW_WCHAR: case KW_CHAR8: case KW_CHAR16: case KW_CHAR32: case KW_FLOAT16: case KW_BF16:
            if (spec_has_type(s)) break;
            s->type = kw == KW_WCHAR ? T_WCHAR : kw == KW_CHAR8 ? T_CHAR8 : kw == KW_CHAR16 ? T_CHAR16 :
                      kw == KW_CHAR32 ? T_CHAR32 : kw == KW_FLOAT16 ? T_FLOAT16 : T_BF16;
            ++p->pos;
            continue;
        case KW_VA_LIST:
            if (spec_has_type(s)) break;
            s->type = va_list_type(p);
            ++p->pos;
            continue;
        case KW_STRUCT: case KW_UNION: case KW_ENUM:
            if (spec_has_type(s)) { error(p, "two types in one declaration"); return false; }
            s->type = kw == KW_ENUM ? parse_enum(p) : parse_record(p, kw == KW_STRUCT ? TK_STRUCT : TK_UNION, &s->attr);
            if (!s->type) return false;
            continue;
        case KW_TYPEOF:
            ++p->pos;
            if (!expect(p, '(', "'('")) return false;
            s->type = parse_type_name(p);
            if (!s->type || !expect(p, ')', "')'")) return false;
            continue;
        case KW_NONE: {
            if (!spec_has_type(s)) {
                const u32 td = find_typedef(p, t);
                if (td) { s->type = td; ++p->pos; continue; }
            }
            u8 cc = 0;
            const u8 ann = annotation(p, t, &cc);
            if (ann == ANN_NONE) break;
            ++p->pos;
            if (ann == ANN_CC) s->attr.cc = cc;
            else if (ann == ANN_CONST) s->quals |= Q_CONST;
            else if (ann == ANN_VOID && !spec_has_type(s)) ++s->n_void;
            else if (ann == ANN_NORETURN) s->attr.noreturn = true;
            else if (ann == ANN_INLINE) s->storage |= S_INLINE;
            else if ((ann == ANN_SAL || ann == ANN_IGNORE) && at(p, '(')) skip_group(p);
            continue;
        }
        default: break;
        }
        break;
    }
    if (p->err) return false;
    if (!spec_has_type(s)) {
        const PpTok* t = peek(p);
        if (t->kind == TOK_IDENT && t->id == KW_NONE &&
            (peek(p, 1)->kind == TOK_IDENT || is_p(peek(p, 1), '*') || is_p(peek(p, 1), '&'))) {
            error(p, "unknown type name '%.*s'", (int)t->len, t->p);
            return false;
        }
        if (!s->storage && !s->quals) return true;      // caller decides (e.g. empty declaration)
        s->n_int = 1;                                   // implicit int
    }
    if (!s->type) {
        u32 ty = T_INT;
        const bool u = s->n_unsigned != 0;
        if (s->n_void) ty = T_VOID;
        else if (s->n_bool) ty = T_BOOL;
        else if (s->n_f128) ty = T_FLOAT128;
        else if (s->n_char) ty = s->n_signed ? T_SCHAR : u ? T_UCHAR : T_CHAR;
        else if (s->n_short) ty = u ? T_USHORT : T_SHORT;
        else if (s->n_int128) ty = u ? T_UINT128 : T_INT128;
        else if (s->n_double) ty = s->n_long ? T_LDOUBLE : T_DOUBLE;
        else if (s->n_float) ty = T_FLOAT;
        else if (s->n_long >= 2) ty = u ? T_ULLONG : T_LLONG;
        else if (s->n_long == 1) ty = u ? T_ULONG : T_LONG;
        else ty = u ? T_UINT : T_INT;
        s->type = ty;
    } else if (s->n_unsigned || s->n_signed || s->n_long || s->n_short || s->n_char || s->n_int) {
        // `unsigned` + typedef / `long` + typedef is invalid C; MSVC headers don't do it.
        error(p, "invalid type specifier combination");
        return false;
    }
    if (s->complex_) s->type = types_array(p->t, s->type, 2);
    if (s->quals) s->type = types_qual(p->t, s->type, s->quals);
    return s->type != 0;
}

// ---- declarators ----

static u32 parse_params(Parser* p, u32 ret) {
    ParseDepth dg(p);
    if (!dg.ok) return 0;
    ++p->pos;                                           // (
    const u32 start = p->ps.count;
    u8 flags = 0;
    if (is_kw(peek(p), KW_VOID) && is_p(peek(p, 1), ')')) ++p->pos;
    else if (!at(p, ')')) {
        for (;;) {
            if (accept(p, P_ELLIPSIS)) { flags |= TF_VARARGS; break; }
            Spec s;
            if (!parse_spec(p, &s)) { p->ps.count = start; return 0; }
            if (!spec_has_type(&s) && !s.type) { error(p, "expected a parameter type"); p->ps.count = start; return 0; }
            Dtor d = {};
            u32 ty = declarator(p, s.type, &d);
            if (p->err || !ty) { p->ps.count = start; return 0; }
            const Type* r = type_get(p->t, ty);
            if (r->kind == TK_ARRAY) ty = types_pointer(p->t, r->base);
            else if (r->kind == TK_FUNC) ty = types_pointer(p->t, ty);
            Param prm = {};
            prm.name = intern_tok(p, d.name);
            prm.type = ty;
            vec_push(&p->ps, prm);
            if (!accept(p, ',')) break;
        }
    }
    if (!expect(p, ')', "')' after parameters")) { p->ps.count = start; return 0; }
    const u32 f = types_func(p->t, ret, p->ps.data + start, p->ps.count - start, CC_DEFAULT, flags);
    p->ps.count = start;
    if (!f) error(p, "bad function type");
    return f;
}

static u32 suffixes(Parser* p, u32 ty, Dtor* d) {
    ParseDepth dg(p);
    if (!dg.ok) return 0;
    if (at(p, '[')) {
        ++p->pos;
        while (peek(p)->kind == TOK_IDENT && (qual_of(peek(p)->id) || peek(p)->id == KW_STATIC)) ++p->pos;
        u32 count = 0;
        bool unsized = false;
        if (at(p, ']')) unsized = true;
        else if (at(p, '*') && is_p(peek(p, 1), ']')) { ++p->pos; unsized = true; }
        else {
            CVal v;
            if (!const_expr(p, &v)) return 0;
            if (!v.uns && (i64)v.v < 0) { error(p, "negative array size"); return 0; }
            count = v.v > 0xFFFFFFFFull ? 0xFFFFFFFFu : (u32)v.v;
        }
        if (!expect(p, ']', "']'")) return 0;
        ty = suffixes(p, ty, d);
        if (!ty) return 0;
        return types_array(p->t, ty, count, unsized);
    }
    if (at(p, '(')) return parse_params(p, ty);
    return ty;
}

static bool nested_declarator(Parser* p) {
    const PpTok* t = peek(p, 1);
    if (is_p(t, '*') || is_p(t, '^') || is_p(t, '&') || is_p(t, '(')) return true;
    if (t->kind != TOK_IDENT) return false;
    if (cc_of(t->id) || t->id == KW_DECLSPEC || t->id == KW_ATTRIBUTE) return true;
    if (t->id != KW_NONE) return false;
    if (find_typedef(p, t)) return false;
    u8 cc;
    const u8 ann = annotation(p, t, &cc);
    return ann == ANN_NONE || ann == ANN_CC;
}

static u32 declarator(Parser* p, u32 ty, Dtor* d) {
    ParseDepth dg(p);
    if (!dg.ok) return 0;
    for (;;) {
        const PpTok* t = peek(p);
        if (is_p(t, '*') || is_p(t, '^') || is_p(t, '&') || is_p(t, P_ANDAND)) {
            ++p->pos;
            u8 q = 0, pflags = 0;
            for (;;) {
                const PpTok* u = peek(p);
                if (u->kind == TOK_IDENT && qual_of(u->id)) { q |= qual_of(u->id); ++p->pos; continue; }
                if (is_kw(u, KW_IGNORED_QUAL)) { ++p->pos; continue; }
                if (is_kw(u, KW_PTR32)) { pflags = TF_PTR32; ++p->pos; continue; }
                if (is_kw(u, KW_PTR64)) { pflags = TF_PTR64; ++p->pos; continue; }
                if (parse_attr(p, &d->attr)) continue;
                u8 cc;
                const u8 ann = annotation(p, u, &cc);
                if (ann == ANN_CONST) { q |= Q_CONST; ++p->pos; continue; }
                if (ann == ANN_SAL || ann == ANN_IGNORE) {
                    ++p->pos;
                    if (at(p, '(')) skip_group(p);
                    continue;
                }
                break;
            }
            ty = types_pointer(p->t, ty, pflags);
            if (q) ty = types_qual(p->t, ty, q);
            continue;
        }
        if (t->kind == TOK_IDENT && cc_of(t->id)) {
            ++p->pos;
            if (is_func(p->t, ty)) ty = types_func_with_cc(p->t, ty, cc_of(t->id));
            else d->attr.cc = cc_of(t->id);
            continue;
        }
        if (is_kw(t, KW_IGNORED_QUAL) || is_kw(t, KW_CLRCALL) || is_kw(t, KW_PTR32) || is_kw(t, KW_PTR64)) { ++p->pos; continue; }
        if (t->kind == TOK_IDENT && qual_of(t->id)) {           // `int const x`, already a qualified base
            ty = types_qual(p->t, ty, qual_of(t->id));
            ++p->pos;
            continue;
        }
        if (parse_attr(p, &d->attr)) continue;
        u8 cc;
        const u8 ann = annotation(p, t, &cc);
        if (ann == ANN_CC) {
            ++p->pos;
            if (is_func(p->t, ty)) ty = types_func_with_cc(p->t, ty, cc);
            else d->attr.cc = cc;
            continue;
        }
        if (ann == ANN_SAL || ann == ANN_IGNORE) {
            ++p->pos;
            if (at(p, '(')) skip_group(p);
            continue;
        }
        if (ann == ANN_CONST) { ty = types_qual(p->t, ty, Q_CONST); ++p->pos; continue; }
        break;
    }
    if (p->err || !ty) return 0;
    if (at(p, '(') && nested_declarator(p)) {
        const u32 start = p->pos;
        skip_group(p);
        ty = suffixes(p, ty, d);
        if (p->err || !ty) return 0;
        const u32 end = p->pos;
        p->pos = start + 1;
        ty = declarator(p, ty, d);
        if (p->err || !ty || !expect(p, ')', "')'")) return 0;
        p->pos = end;
        return ty;
    }
    const PpTok* t = peek(p);
    if (t->kind == TOK_IDENT && t->id == KW_NONE) {
        d->name = t;
        ++p->pos;
    } else if (p->in_typedef && t->kind == TOK_IDENT &&
               (t->id == KW_WCHAR || t->id == KW_CHAR8 || t->id == KW_CHAR16 || t->id == KW_CHAR32 || t->id == KW_BOOL)) {
        d->name = t;
        d->builtin_redef = true;
        ++p->pos;
    }
    ty = suffixes(p, ty, d);
    if (p->err || !ty) return 0;
    for (;;) {
        if (parse_attr(p, &d->attr)) continue;
        u8 cc;
        const u8 ann = annotation(p, peek(p), &cc);
        if (ann == ANN_SAL || ann == ANN_IGNORE) {
            ++p->pos;
            if (at(p, '(')) skip_group(p);
            continue;
        }
        break;
    }
    return p->err ? 0 : ty;
}

// Applies calling convention / noreturn / mode / vector_size from the specifiers and declarator.
static u32 finish_type(Parser* p, u32 ty, const Spec* s, const Dtor* d) {
    const u8 cc = d->attr.cc ? d->attr.cc : s->attr.cc;
    const bool noreturn = d->attr.noreturn || s->attr.noreturn;
    const u8 mode = d->attr.mode ? d->attr.mode : s->attr.mode;
    if (mode && type_is_integer(p->t, ty)) {
        const bool sg = type_is_signed(p->t, ty);
        const u32 b = mode == 1 ? (sg ? T_SCHAR : T_UCHAR) : mode == 2 ? (sg ? T_SHORT : T_USHORT) :
                      mode == 4 ? (sg ? T_INT : T_UINT) : mode == 8 ? (sg ? T_LLONG : T_ULLONG) :
                      (sg ? T_INT128 : T_UINT128);
        ty = b;
    }
    const u32 vec = d->attr.vector ? d->attr.vector : s->attr.vector;
    if (vec) {
        const u32 es = type_size(p->t, ty);
        if (es) ty = types_array(p->t, ty, vec / es);
    }
    if (!cc && !noreturn) return ty;
    auto fix = [&](u32 f) {
        const Type* ft = type_get(p->t, f);
        if (cc && ft->extra == CC_DEFAULT) f = types_func_with_cc(p->t, f, cc);
        if (noreturn && !(type_get(p->t, f)->flags & TF_NORETURN)) {
            const Type fx = *type_get(p->t, f);
            Vec<Param> tmp = {};
            for (u32 i = 0; i < fx.count; ++i) vec_push(&tmp, p->t->params.data[fx.first + i]);
            f = types_func(p->t, fx.base, tmp.data, fx.count, fx.extra, (u8)(fx.flags | TF_NORETURN));
            vec_free(&tmp);
        }
        return f;
    };
    const Type* t = type_get(p->t, ty);
    if (t->kind == TK_FUNC) return fix(ty);
    if (t->kind == TK_POINTER && type_get(p->t, t->base)->kind == TK_FUNC) return types_pointer(p->t, fix(t->base));
    return ty;
}

static u32 parse_type_name(Parser* p) {
    Spec s;
    if (!parse_spec(p, &s)) return 0;
    if (!s.type) { error(p, "expected a type"); return 0; }
    Dtor d = {};
    u32 ty = declarator(p, s.type, &d);
    if (!ty) return 0;
    if (d.name) { error(p, "unexpected name in a type"); return 0; }
    return finish_type(p, ty, &s, &d);
}

// ---- top level ----

static void recover(Parser* p, u32 start) {
    p->err = false;
    u32 depth = 0;
    bool body = false;                  // the outermost { } is a function body: the declaration ends with it
    for (u32 i = start; i + 1 < p->n; ++i) {
        const PpTok* t = &p->tk[i];
        if (is_p(t, '(') || is_p(t, '[') || is_p(t, '{')) {
            if (depth == 0 && is_p(t, '{')) body = i > start && is_p(&p->tk[i - 1], ')');
            ++depth;
        } else if (is_p(t, ')') || is_p(t, ']') || is_p(t, '}')) {
            if (depth == 0) { p->pos = i > start ? i : i + 1; return; }
            --depth;
            if (depth == 0 && is_p(t, '}')) {
                const PpTok* nx = &p->tk[i + 1];
                if (body || (!is_p(nx, ';') && !is_p(nx, ',') && !is_p(nx, '*') && nx->kind != TOK_IDENT)) { p->pos = i + 1; return; }
            }
        } else if (is_p(t, ';') && depth == 0) {
            p->pos = i + 1;
            return;
        }
    }
    p->pos = p->n - 1;
}

static void skip_initializer(Parser* p) {
    u32 depth = 0;
    while (peek(p)->kind != TOK_EOF) {
        const PpTok* t = peek(p);
        if (depth == 0 && (is_p(t, ',') || is_p(t, ';'))) return;
        if (is_p(t, '(') || is_p(t, '[') || is_p(t, '{')) ++depth;
        else if ((is_p(t, ')') || is_p(t, ']') || is_p(t, '}')) && depth) --depth;
        ++p->pos;
    }
}

static void parse_external(Parser* p) {
    const u32 start = p->pos;
    const PpTok* t = peek(p);
    if (accept(p, ';')) return;
    if (p->extern_c && at(p, '}')) { ++p->pos; --p->extern_c; return; }
    if (is_kw(t, KW_STATIC_ASSERT)) {
        ++p->pos;
        if (at(p, '(')) skip_group(p);
        accept(p, ';');
        return;
    }
    if (is_kw(t, KW_ASM) && is_p(peek(p, 1), '(')) {
        ++p->pos;
        skip_group(p);
        accept(p, ';');
        return;
    }
    if (is_kw(t, KW_EXTERN) && peek(p, 1)->kind == TOK_STRING) {
        p->pos += 2;
        if (accept(p, '{')) ++p->extern_c;
        return;
    }
    Spec s;
    if (!parse_spec(p, &s)) { recover(p, start); return; }
    if (!s.type) { error(p, "expected a declaration"); recover(p, start); return; }
    if (accept(p, ';') || (p->semicolon_optional && peek(p)->kind == TOK_EOF)) {
        p->last_type = s.type;
        p->last_name = nullptr;
        return;
    }
    for (;;) {
        Dtor d = {};
        p->in_typedef = (s.storage & S_TYPEDEF) != 0;
        u32 ty = declarator(p, s.type, &d);
        p->in_typedef = false;
        if (p->err || !ty) break;
        ty = finish_type(p, ty, &s, &d);
        if (!d.name) { error(p, "expected a name in the declaration"); break; }
        char name[512];
        snprintf(name, sizeof(name), "%.*s", (int)d.name->len, d.name->p);
        const bool replace = (p->flags & PARSE_REPLACE) != 0;
        p->last_type = ty;
        p->last_name = d.name;
        if (s.storage & S_TYPEDEF) {
            if (!d.builtin_redef) {
                const u32 al = d.attr.align > s.attr.align ? d.attr.align : s.attr.align;
                const u32 vec = d.attr.vector ? d.attr.vector : s.attr.vector;
                const u32 old = replace ? 0 : tt_find_typedef_n(p->t, d.name->p, d.name->len);
                if (old && !canon_equal(p->t, old, ty, 0))
                    warn(p, d.name, "conflicting typedef %s (the first one is kept)", name);
                if (types_typedef(p->t, name, ty, vec > al ? vec : al, replace) && p->res) ++p->res->typedefs;
            }
        } else if (is_func(p->t, ty)) {
            const u8 fl = (u8)(((s.storage & S_INLINE) ? DF_INLINE : 0) | ((s.attr.dllimport || d.attr.dllimport) ? DF_IMPORT : 0));
            if (types_add_decl(p->t, name, ty, DECL_FUNC, fl, replace) && p->res) ++p->res->decls;
            if (at(p, '{')) { skip_group(p); return; }  // function definition
        } else {
            if (types_add_decl(p->t, name, ty, DECL_VAR, (s.attr.dllimport || d.attr.dllimport) ? DF_IMPORT : 0, replace) && p->res)
                ++p->res->decls;
            if (accept(p, '=')) skip_initializer(p);
        }
        if (!accept(p, ',')) break;
    }
    if (p->err) { recover(p, start); return; }
    if (!accept(p, ';') && !(p->semicolon_optional && peek(p)->kind == TOK_EOF)) {
        error(p, "expected ';' after a declaration");
        recover(p, start);
    }
}

static void parser_free(Parser* p) {
    vec_free(&p->ms);
    vec_free(&p->ps);
    vec_free(&p->cs);
    for (u32 i = 0; i < 8; ++i) free(p->lib_memo[i]);
}

// ---- driver ----

static void predefines(Abi abi, Vec<char>* out) {
    const bool p64 = types_pointer_size(abi) == 8;
    const bool arm = tt_is_arm(abi);
    if (tt_is_msvc(abi)) {
        tt_puts(out, "#define _WIN32 1\n#define _MSC_VER 1940\n#define _MSC_EXTENSIONS 1\n#define _INTEGRAL_MAX_BITS 64\n");
        if (arm) {
            tt_puts(out, p64 ? "#define _WIN64 1\n#define _M_ARM64 1\n" : "#define _M_ARM 7\n#define _M_THUMB 1\n");
            if (abi == ABI_UEFI_ARM64) tt_puts(out, "#define MDE_CPU_AARCH64 1\n");
            else if (abi == ABI_UEFI_ARM32) tt_puts(out, "#define MDE_CPU_ARM 1\n");
        } else {
            tt_puts(out, p64 ? "#define _WIN64 1\n#define _M_X64 100\n#define _M_AMD64 100\n" : "#define _M_IX86 600\n");
            if (abi == ABI_UEFI) tt_puts(out, p64 ? "#define MDE_CPU_X64 1\n" : "#define MDE_CPU_IA32 1\n");
        }
        return;
    }
    tt_puts(out, "#define __STDC__ 1\n#define __GNUC__ 4\n#define __CHAR_BIT__ 8\n");
    if (tt_is_darwin(abi)) tt_puts(out, "#define __APPLE__ 1\n#define __MACH__ 1\n");
    else tt_puts(out, "#define __linux__ 1\n#define __linux 1\n#define __unix__ 1\n#define __ELF__ 1\n");
    if (arm) {
        tt_puts(out, p64 ? "#define __aarch64__ 1\n#define __arm64__ 1\n#define __LP64__ 1\n#define _LP64 1\n"
                           "#define __SIZEOF_POINTER__ 8\n#define __SIZEOF_LONG__ 8\n"
                         : "#define __arm__ 1\n#define __ARM_EABI__ 1\n#define __SIZEOF_POINTER__ 4\n#define __SIZEOF_LONG__ 4\n");
    } else {
        tt_puts(out, p64 ? "#define __x86_64__ 1\n#define __x86_64 1\n#define __amd64__ 1\n#define __LP64__ 1\n#define _LP64 1\n"
                           "#define __SIZEOF_POINTER__ 8\n#define __SIZEOF_LONG__ 8\n"
                         : "#define __i386__ 1\n#define __i386 1\n#define __SIZEOF_POINTER__ 4\n#define __SIZEOF_LONG__ 4\n");
    }
}

static void harvest_macros(Parser* p, PP* pp) {
    Vec<PpTok> exp = {};
    for (u32 round = 0; round < 2; ++round) {
        for (u32 i = 1; i < pp->macros.count; ++i) {
            const PpMacro m = pp->macros.data[i];
            if ((round == 0) == (m.dead != 0)) continue;
            if (m.func || m.builtin || !m.body_count || m.name_len < 2) continue;
            if (m.name[0] == '_' && m.name[1] == '_') continue;
            if (tt_find_const_n(p->t, m.name, m.name_len)) continue;
            const PpTok* body = pp_macro_body(pp, &m);
            if (body[0].kind == TOK_STRING) continue;
            bool hex = false;
            for (u32 k = 0; k < m.body_count; ++k)
                if (body[k].kind == TOK_NUMBER && body[k].len > 2 && body[k].p[0] == '0' && (body[k].p[1] | 32) == 'x') hex = true;
            exp.count = 0;
            pp_expand_list(pp, body, m.body_count, &exp);
            if (!exp.count) continue;
            PpTok eof = {};
            eof.kind = TOK_EOF;
            vec_push(&exp, eof);
            Parser sub = {};
            sub.t = p->t;
            sub.pp = pp;
            sub.tk = exp.data;
            sub.n = exp.count;
            sub.abi = p->abi;
            sub.flags = p->flags;
            sub.libs = p->libs;
            sub.lib_count = p->lib_count;
            CVal v;
            if (!const_expr(&sub, &v) || sub.pos != exp.count - 1) { parser_free(&sub); continue; }
            parser_free(&sub);
            char name[256];
            snprintf(name, sizeof(name), "%.*s", (int)m.name_len, m.name);
            const u8 fl = (u8)(CF_MACRO | (v.uns ? 0 : CF_SIGNED) | (hex ? CF_HEX : 0));
            if (types_add_const(p->t, name, v.v, v.size, fl) && p->res) ++p->res->consts;
        }
    }
    vec_free(&exp);
}

static bool parse_run(TypeTable* t, const char* text, u32 len, const ParseOptions* opts, ParseResult* res, u32 mode,
                      u32* out_type, char* out_name, u32 name_cap, const char* file_path = nullptr) {
    ParseOptions o = opts ? *opts : ParseOptions{};
    if (res) *res = {};
    if (!types_make_writable(t)) return false;
    PP pp;
    if (!pp_init(&pp, t->abi, &o, res)) return false;
    if (file_path) {
        if (!pp_push_file(&pp, file_path)) {
            pp_free(&pp);
            return false;
        }
    } else {
        const char* fname = o.filename ? o.filename : "<input>";
        pp_push_text(&pp, text, len, fname);
    }
    Vec<char> pre = {};
    if (!(o.flags & PARSE_NO_PREDEFINES) && !(o.flags & PARSE_PREPROCESSED)) predefines(t->abi, &pre);
    for (u32 i = 0; i < o.define_count; ++i) {
        const char* d = o.defines[i];
        const char* eq = strchr(d, '=');
        tt_puts(&pre, "#define ");
        if (eq) { tt_putn(&pre, d, (u32)(eq - d)); tt_puts(&pre, " "); tt_puts(&pre, eq + 1); }
        else { tt_puts(&pre, d); tt_puts(&pre, " 1"); }
        tt_puts(&pre, "\n");
    }
    if (pre.count) pp_push_text(&pp, pre.data, pre.count, "<built-in>");
    vec_free(&pre);
    Vec<PpTok> toks = {};
    Vec<PackMark> packs = {};
    pp_run(&pp, &toks, &packs);
    Parser p = {};
    p.t = t;
    p.pp = &pp;
    p.tk = toks.data;
    p.n = toks.count;
    p.packs = packs.data;
    p.pack_count = packs.count;
    p.res = res;
    p.flags = o.flags;
    p.abi = t->abi;
    p.libs = o.libs;
    p.lib_count = o.lib_count;
    bool ok = toks.count > 0;
    if (ok && mode == 0) {
        while (peek(&p)->kind != TOK_EOF) {
            const u32 before = p.pos;
            parse_external(&p);
            if (p.pos <= before) ++p.pos;
        }
        if (!(o.flags & PARSE_NO_EQUATES)) harvest_macros(&p, &pp);
    } else if (ok && mode == 1) {           // type name
        const u32 ty = parse_type_name(&p);
        ok = ty && peek(&p)->kind == TOK_EOF;
        if (ty && !ok && !p.err) error(&p, "unexpected text after the type");
        *out_type = ok ? ty : 0;
    } else if (ok && mode == 2) {           // one declaration
        p.semicolon_optional = true;
        parse_external(&p);
        ok = !(res && res->errors) && p.last_type;
        if (ok && peek(&p)->kind != TOK_EOF) { error(&p, "more than one declaration"); ok = false; }
        *out_type = ok ? p.last_type : 0;
        if (out_name && name_cap) {
            out_name[0] = 0;
            if (ok && p.last_name) snprintf(out_name, name_cap, "%.*s", (int)p.last_name->len, p.last_name->p);
        }
    }
    parser_free(&p);
    vec_free(&toks);
    vec_free(&packs);
    pp_free(&pp);
    return ok && !(res && res->errors && mode != 0);
}

bool types_parse(TypeTable* t, const char* text, u32 len, const ParseOptions* opts, ParseResult* res) {
    ParseResult local;
    ParseResult* r = res ? res : &local;
    parse_run(t, text, len, opts, r, 0, nullptr, nullptr, 0);
    return r->errors == 0;
}

bool types_parse_file(TypeTable* t, const char* path, const ParseOptions* opts, ParseResult* res) {
    ParseOptions o = opts ? *opts : ParseOptions{};
    wchar_t w[1024], full[1024];
    char abs[1024];
    if (!path || !path[0] || ((path[0] == '\\' || path[0] == '/') && (path[1] == '\\' || path[1] == '/')) ||
        !wide_from_utf8(w, 1024, path)) {
        if (res) { *res = {}; tt_diag(res, true, path ? path : "?", 0, "bad path"); }
        return false;
    }
    const DWORD fn = GetFullPathNameW(w, 1024, full, nullptr);
    if (!fn || fn >= 1024 || ((full[0] == L'\\' || full[0] == L'/') && (full[1] == L'\\' || full[1] == L'/')) ||
        !utf8_from_wide(abs, sizeof(abs), full)) {
        if (res) { *res = {}; tt_diag(res, true, path, 0, "bad path"); }
        return false;
    }
    ParseResult local;
    ParseResult* r = res ? res : &local;
    parse_run(t, nullptr, 0, &o, r, 0, nullptr, nullptr, 0, abs);
    return r->errors == 0;
}

u32 types_parse_type(TypeTable* t, const char* text, char* err, u32 err_cap, const ParseOptions* opts) {
    ParseResult res;
    ParseOptions o = opts ? *opts : ParseOptions{};
    o.flags |= PARSE_NO_EQUATES;
    u32 ty = 0;
    parse_run(t, text, (u32)strlen(text), &o, &res, 1, &ty, nullptr, 0);
    if (err && err_cap) snprintf(err, err_cap, "%s", ty ? "" : res.messages);
    return ty;
}

u32 types_parse_decl(TypeTable* t, const char* text, char* name, u32 name_cap, char* err, u32 err_cap,
                     const ParseOptions* opts) {
    ParseResult res;
    ParseOptions o = opts ? *opts : ParseOptions{};
    o.flags |= PARSE_NO_EQUATES | PARSE_REPLACE;
    u32 ty = 0;
    parse_run(t, text, (u32)strlen(text), &o, &res, 2, &ty, name, name_cap);
    if (err && err_cap) snprintf(err, err_cap, "%s", ty ? "" : res.messages);
    return ty;
}
