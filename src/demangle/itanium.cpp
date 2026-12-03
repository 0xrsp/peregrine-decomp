// Itanium C++ ABI demangler. Grammar coverage and output format follow LLVM's ItaniumDemangle (llvm-cxxfilt is the
// ground truth in the tests): the name is parsed into a node tree in scratch memory, then printed with left / right
// parts so declarators (pointers to functions, arrays, member pointers) come out in C++ syntax.
#include "demangle/internal.h"
#include <stdio.h>
#include <string.h>

namespace {

constexpr u32 MAX_DEPTH = 160;          // parser recursion
constexpr u32 MAX_PRINT_DEPTH = 400;    // printer recursion (also breaks reference cycles)
constexpr u32 MAX_LEVELS = 64;          // template parameter levels
constexpr u32 STACK_CAP = 8192;         // pending node list entries

enum Prec : u8 {
    P_Primary, P_Postfix, P_Unary, P_Cast, P_PtrMem, P_Multiplicative, P_Additive, P_Shift, P_Spaceship,
    P_Relational, P_Equality, P_And, P_Xor, P_Ior, P_AndIf, P_OrIf, P_Conditional, P_Assign, P_Comma, P_Default
};

enum Cache : u8 { C_No, C_Yes, C_Unknown };

enum Qual : u8 { Q_CONST = 1, Q_VOLATILE = 2, Q_RESTRICT = 4 };
enum RefQual : u8 { REF_NONE, REF_LVALUE, REF_RVALUE };
enum SpecialSub : u8 { SS_ALLOCATOR, SS_BASIC_STRING, SS_STRING, SS_ISTREAM, SS_OSTREAM, SS_IOSTREAM };

// Node kinds. Field use per kind is noted after each (a..d nodes, v / w node arrays, s / t strings, q / r small).
enum Kind : u8 {
    K_Name,                 // s
    K_Nested,               // a::b
    K_Qualified,            // a::b (unresolved names)
    K_GlobalQualified,      // ::a
    K_Local,                // a (encoding) :: b (entity)
    K_TemplateArgs,         // <v>
    K_NameWithTA,           // a b
    K_SpecialName,          // s a
    K_CtorVtable,           // construction vtable for a-in-b
    K_CtorDtor,             // a basename, r dtor
    K_SpecialSub,           // q SpecialSub
    K_ExpandedSpecialSub,   // q SpecialSub
    K_FunctionEncoding,     // a ret, b name, v params, c attrs, d requires, q cv, r refqual
    K_FunctionType,         // a ret, v params, q cv, r refqual, b exception spec
    K_Pointer,              // a
    K_Reference,            // a, r 0 lvalue / 1 rvalue
    K_PtrToMember,          // a class, b member type
    K_Array,                // a base, b dimension
    K_QualType,             // a, q
    K_VendorExtQual,        // a, s ext, b template args
    K_PostfixQual,          // a, s
    K_Elaborated,           // s kind, a
    K_AbiTag,               // a base, s tag
    K_Vector,               // a base, b dimension
    K_PixelVector,          // b dimension
    K_BinaryFP,             // a dimension
    K_BitInt,               // a size, r signed
    K_Transformed,          // s transform, a base
    K_ConversionOp,         // a type
    K_LiteralOp,            // a name
    K_UnnamedType,          // s count
    K_Closure,              // v template params, w params, a / b requires, s count
    K_StructuredBinding,    // v
    K_ModuleName,           // a parent, b name, r partition
    K_ModuleEntity,         // a module, b name
    K_MemberLikeFriend,     // a qual, b name
    K_DotSuffix,            // a, s
    K_ParameterPack,        // v
    K_TemplateArgPack,      // v
    K_PackExpansion,        // a
    K_ForwardRef,           // a (resolved later), num index
    K_SyntheticParam,       // r kind (0 type, 1 non-type, 2 template), num index
    K_TypeParamDecl,        // a name
    K_NonTypeParamDecl,     // a name, b type
    K_TemplateParamDecl,    // a name, v params, b requires
    K_ParamPackDecl,        // a param
    K_ConstrainedParamDecl, // a constraint, b name
    K_ParamQualifiedArg,    // a param, b arg
    K_EnableIf,             // v
    K_NoexceptSpec,         // a
    K_DynExceptionSpec,     // v
    K_ExplicitObjectParam,  // a
    K_DtorName,             // a
    // expressions
    K_Binary,               // a s b
    K_Prefix,               // s a
    K_Postfix,              // a s
    K_ArraySubscript,       // a [b]
    K_Member,               // a s b
    K_New,                  // v exprs, a type, w inits, r 1 global | 2 array
    K_Delete,               // a, r 1 global | 2 array
    K_Call,                 // a callee, v args, r paren
    K_ConversionExpr,       // a type, v exprs
    K_PtrMemConversion,     // a type, b expr
    K_Conditional,          // a ? b : c
    K_Cast,                 // s kind, a to, b from
    K_Enclosing,            // s prefix, a
    K_SizeofPack,           // a
    K_Throw,                // a
    K_IntLit,               // s type, t value
    K_FloatLit,             // s hex digits, r 0 float / 1 double / 2 long double
    K_Bool,                 // r
    K_StringLit,            // a type
    K_LambdaExpr,           // a closure type
    K_EnumLit,              // a type, s value
    K_FunctionParam,        // s number
    K_InitList,             // a type (or null), v inits
    K_Braced,               // a elem, b init, r array
    K_BracedRange,          // a first, b last, c init
    K_Fold,                 // r left, s op, a pack, b init
    K_NodeArray,            // v
    K_Subobject,            // a type, b expr, s offset
    K_RequiresExpr,         // v params, w requirements
    K_ExprRequirement,      // a expr, b type constraint, r noexcept
    K_TypeRequirement,      // a type
    K_NestedRequirement,    // a constraint
};

struct Str {
    const char* p;
    u32 n;
};

struct Node {
    Kind kind;
    Prec prec;
    Cache rhs, arr, fn;
    bool printing;
    u8 q, r;
    u32 nv, nw;
    u64 num;
    Node* a;
    Node* b;
    Node* c;
    Node* d;
    Node** v;
    Node** w;
    Str s, t;
};

struct List {
    Node** items;
    u32 n, cap;
};

struct NameState {
    bool ctor_dtor_conversion;
    bool ends_with_template_args;
    bool explicit_object_param;
    u8 cv;
    u8 ref;
    u32 fwd_begin;
};

struct Parser {
    const char* first;
    const char* last;
    Arena* arena;
    bool fail;
    u32 depth;
    uintptr_t stack_base;

    Node** names;           // pending node lists (popTrailingNodeArray)
    u32 nnames;
    List subs;
    List outer;             // OuterTemplateParams
    List* levels[MAX_LEVELS];   // TemplateParams (null entries allowed)
    u32 nlevels;
    List fwd;               // ForwardTemplateRefs

    bool try_template_args;
    bool permit_forward_refs;
    bool in_constraint;
    u32 lambda_level;       // ParsingLambdaParamsAtLevel
    u32 synthetic[3];       // NumSyntheticTemplateParameters
};

static Str str(const char* p, u32 n) { return { p, n }; }
static Str cstr(const char* p) { return { p, (u32)strlen(p) }; }
static bool str_eq(Str a, const char* b) { return a.n == strlen(b) && memcmp(a.p, b, a.n) == 0; }

// ---- parser helpers -------------------------------------------------------------------------------------

static u32 left(Parser* p) { return (u32)(p->last - p->first); }
static char look(Parser* p, u32 i = 0) { return left(p) > i ? p->first[i] : 0; }
static bool consume_if(Parser* p, char c) {
    if (look(p) != c) return false;
    ++p->first;
    return true;
}
static bool consume_if(Parser* p, const char* s) {
    u32 n = (u32)strlen(s);
    if (left(p) < n || memcmp(p->first, s, n) != 0) return false;
    p->first += n;
    return true;
}
static char consume(Parser* p) { return p->first < p->last ? *p->first++ : 0; }
static bool is_digit(char c) { return c >= '0' && c <= '9'; }

static Node* make(Parser* p, Kind k, Prec prec = P_Primary) {
    Node* n = dem_new<Node>(p->arena);
    if (!n) {
        p->fail = true;
        return nullptr;
    }
    n->kind = k;
    n->prec = prec;
    return n;
}

static Node* make_name(Parser* p, Str s) {
    Node* n = make(p, K_Name);
    if (n) n->s = s;
    return n;
}
static Node* make_name(Parser* p, const char* s) { return make_name(p, cstr(s)); }

static Node* make1(Parser* p, Kind k, Node* a, Prec prec = P_Primary) {
    Node* n = make(p, k, prec);
    if (n) n->a = a;
    return n;
}
static Node* make2(Parser* p, Kind k, Node* a, Node* b, Prec prec = P_Primary) {
    Node* n = make(p, k, prec);
    if (n) {
        n->a = a;
        n->b = b;
    }
    return n;
}

static bool list_push(Parser* p, List* l, Node* n) {
    if (l->n == l->cap) {
        u32 cap = l->cap ? l->cap * 2 : 8;
        Node** items = dem_array<Node*>(p->arena, cap);
        if (!items) {
            p->fail = true;
            return false;
        }
        if (l->n) memcpy(items, l->items, l->n * sizeof(Node*));
        l->items = items;
        l->cap = cap;
    }
    l->items[l->n++] = n;
    return true;
}

static bool push_name(Parser* p, Node* n) {
    if (p->nnames >= STACK_CAP) {
        p->fail = true;
        return false;
    }
    p->names[p->nnames++] = n;
    return true;
}

static Node** pop_names(Parser* p, u32 begin, u32* count) {
    u32 n = p->nnames - begin;
    *count = n;
    Node** out = nullptr;
    if (n) {
        out = dem_array<Node*>(p->arena, n);
        if (!out) {
            p->fail = true;
            p->nnames = begin;
            return nullptr;
        }
        memcpy(out, p->names + begin, n * sizeof(Node*));
    }
    p->nnames = begin;
    return out;
}

static bool push_sub(Parser* p, Node* n) { return list_push(p, &p->subs, n); }

// Number: optional 'n' then digits. Returns an empty string when there are no digits.
static Str parse_number(Parser* p, bool allow_negative = false) {
    const char* start = p->first;
    if (allow_negative) consume_if(p, 'n');
    if (!is_digit(look(p))) return str(start, 0);
    while (is_digit(look(p))) ++p->first;
    return str(start, (u32)(p->first - start));
}

// Decimal number into *out; true on failure (LLVM convention).
static bool parse_positive(Parser* p, u64* out) {
    *out = 0;
    if (!is_digit(look(p))) return true;
    while (is_digit(look(p))) {
        if (*out > 100000000ull) return true;
        *out = *out * 10 + (u64)(consume(p) - '0');
    }
    return false;
}

static bool parse_seq_id(Parser* p, u64* out) {
    char c = look(p);
    if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z'))) return true;
    u64 id = 0;
    for (;;) {
        c = look(p);
        if (c >= '0' && c <= '9') id = id * 36 + (u64)(c - '0');
        else if (c >= 'A' && c <= 'Z') id = id * 36 + (u64)(c - 'A' + 10);
        else break;
        if (id > 0xFFFFFFFFull) return true;
        ++p->first;
    }
    *out = id;
    return false;
}

static Str parse_bare_source_name(Parser* p) {
    u64 n;
    if (parse_positive(p, &n) || n == 0 || n > left(p)) return str(nullptr, 0);
    Str s = str(p->first, (u32)n);
    p->first += n;
    return s;
}

static u8 parse_cv(Parser* p) {
    u8 q = 0;
    if (consume_if(p, 'r')) q |= Q_RESTRICT;
    if (consume_if(p, 'V')) q |= Q_VOLATILE;
    if (consume_if(p, 'K')) q |= Q_CONST;
    return q;
}

static void parse_discriminator(Parser* p) {
    const char* f = p->first;
    const char* l = p->last;
    if (f == l) return;
    if (*f == '_') {
        const char* t = f + 1;
        if (t != l) {
            if (is_digit(*t)) {
                p->first = t + 1;
            } else if (*t == '_') {
                for (++t; t != l && is_digit(*t); ++t) {}
                if (t != l && *t == '_') p->first = t + 1;
            }
        }
    } else if (is_digit(*f)) {
        const char* t = f + 1;
        while (t != l && is_digit(*t)) ++t;
        if (t == l) p->first = l;
    }
}

// Depth guard for the recursive parse functions.
struct Depth {
    Parser* p;
    bool ok;
    explicit Depth(Parser* pp) : p(pp) { ok = ++p->depth <= MAX_DEPTH && !p->fail && dem_stack_ok(p->stack_base); }
    ~Depth() { --p->depth; }
};

// Saves and clears the template parameter state (an <encoding>'s parameters are unrelated to the enclosing ones).
struct SaveTemplateParams {
    Parser* p;
    List* levels[MAX_LEVELS];
    u32 nlevels;
    List outer;
    explicit SaveTemplateParams(Parser* pp) : p(pp) {
        nlevels = p->nlevels;
        memcpy(levels, p->levels, nlevels * sizeof(List*));
        outer = p->outer;
        p->nlevels = 0;
        p->outer = {};
    }
    ~SaveTemplateParams() {
        p->nlevels = nlevels;
        memcpy(p->levels, levels, nlevels * sizeof(List*));
        p->outer = outer;
    }
};

static bool push_level(Parser* p, List* l) {
    if (p->nlevels >= MAX_LEVELS) {
        p->fail = true;
        return false;
    }
    p->levels[p->nlevels++] = l;
    return true;
}

// ---- operator table -------------------------------------------------------------------------------------

enum OpKind : u8 {
    OK_Prefix, OK_Postfix, OK_Binary, OK_Array, OK_Member, OK_New, OK_Del, OK_Call, OK_CCast, OK_Conditional,
    OK_NameOnly, OK_Unnameable, OK_NamedCast = OK_Unnameable, OK_OfIdOp
};

struct OpInfo {
    char enc[3];
    OpKind kind;
    bool flag;
    Prec prec;
    const char* name;
};

static const OpInfo s_ops[] = {
    { "aN", OK_Binary, false, P_Assign, "operator&=" },
    { "aS", OK_Binary, false, P_Assign, "operator=" },
    { "aa", OK_Binary, false, P_AndIf, "operator&&" },
    { "ad", OK_Prefix, false, P_Unary, "operator&" },
    { "an", OK_Binary, false, P_And, "operator&" },
    { "at", OK_OfIdOp, true, P_Unary, "alignof " },
    { "aw", OK_NameOnly, false, P_Primary, "operator co_await" },
    { "az", OK_OfIdOp, false, P_Unary, "alignof " },
    { "cc", OK_NamedCast, false, P_Postfix, "const_cast" },
    { "cl", OK_Call, false, P_Postfix, "operator()" },
    { "cm", OK_Binary, false, P_Comma, "operator," },
    { "co", OK_Prefix, false, P_Unary, "operator~" },
    { "cp", OK_Call, true, P_Postfix, "operator()" },
    { "cv", OK_CCast, false, P_Cast, "operator" },
    { "dV", OK_Binary, false, P_Assign, "operator/=" },
    { "da", OK_Del, true, P_Unary, "operator delete[]" },
    { "dc", OK_NamedCast, false, P_Postfix, "dynamic_cast" },
    { "de", OK_Prefix, false, P_Unary, "operator*" },
    { "dl", OK_Del, false, P_Unary, "operator delete" },
    { "ds", OK_Member, false, P_PtrMem, "operator.*" },
    { "dt", OK_Member, false, P_Postfix, "operator." },
    { "dv", OK_Binary, false, P_Multiplicative, "operator/" },
    { "eO", OK_Binary, false, P_Assign, "operator^=" },
    { "eo", OK_Binary, false, P_Xor, "operator^" },
    { "eq", OK_Binary, false, P_Equality, "operator==" },
    { "ge", OK_Binary, false, P_Relational, "operator>=" },
    { "gt", OK_Binary, false, P_Relational, "operator>" },
    { "ix", OK_Array, false, P_Postfix, "operator[]" },
    { "lS", OK_Binary, false, P_Assign, "operator<<=" },
    { "le", OK_Binary, false, P_Relational, "operator<=" },
    { "ls", OK_Binary, false, P_Shift, "operator<<" },
    { "lt", OK_Binary, false, P_Relational, "operator<" },
    { "mI", OK_Binary, false, P_Assign, "operator-=" },
    { "mL", OK_Binary, false, P_Assign, "operator*=" },
    { "mi", OK_Binary, false, P_Additive, "operator-" },
    { "ml", OK_Binary, false, P_Multiplicative, "operator*" },
    { "mm", OK_Postfix, false, P_Postfix, "operator--" },
    { "na", OK_New, true, P_Unary, "operator new[]" },
    { "ne", OK_Binary, false, P_Equality, "operator!=" },
    { "ng", OK_Prefix, false, P_Unary, "operator-" },
    { "nt", OK_Prefix, false, P_Unary, "operator!" },
    { "nw", OK_New, false, P_Unary, "operator new" },
    { "oR", OK_Binary, false, P_Assign, "operator|=" },
    { "oo", OK_Binary, false, P_OrIf, "operator||" },
    { "or", OK_Binary, false, P_Ior, "operator|" },
    { "pL", OK_Binary, false, P_Assign, "operator+=" },
    { "pl", OK_Binary, false, P_Additive, "operator+" },
    { "pm", OK_Member, true, P_PtrMem, "operator->*" },
    { "pp", OK_Postfix, false, P_Postfix, "operator++" },
    { "ps", OK_Prefix, false, P_Unary, "operator+" },
    { "pt", OK_Member, true, P_Postfix, "operator->" },
    { "qu", OK_Conditional, false, P_Conditional, "operator?" },
    { "rM", OK_Binary, false, P_Assign, "operator%=" },
    { "rS", OK_Binary, false, P_Assign, "operator>>=" },
    { "rc", OK_NamedCast, false, P_Postfix, "reinterpret_cast" },
    { "rm", OK_Binary, false, P_Multiplicative, "operator%" },
    { "rs", OK_Binary, false, P_Shift, "operator>>" },
    { "sc", OK_NamedCast, false, P_Postfix, "static_cast" },
    { "ss", OK_Binary, false, P_Spaceship, "operator<=>" },
    { "st", OK_OfIdOp, true, P_Unary, "sizeof " },
    { "sz", OK_OfIdOp, false, P_Unary, "sizeof " },
    { "te", OK_OfIdOp, false, P_Postfix, "typeid " },
    { "ti", OK_OfIdOp, true, P_Postfix, "typeid " },
};

// The operator symbol without "operator" (and the space after it), for expressions.
static Str op_symbol(const OpInfo* op) {
    Str s = cstr(op->name);
    if (op->kind < OK_Unnameable) {
        s.p += 8;
        s.n -= 8;
        if (s.n && s.p[0] == ' ') {
            ++s.p;
            --s.n;
        }
    }
    return s;
}

static const OpInfo* parse_operator_encoding(Parser* p) {
    if (left(p) < 2) return nullptr;
    u32 lo = 0, hi = ARRAY_COUNT(s_ops);
    char c0 = p->first[0], c1 = p->first[1];
    while (lo < hi) {
        u32 mid = (lo + hi) / 2;
        const OpInfo* o = &s_ops[mid];
        int d = o->enc[0] != c0 ? (u8)o->enc[0] - (u8)c0 : (u8)o->enc[1] - (u8)c1;
        if (d == 0) {
            p->first += 2;
            return o;
        }
        if (d < 0) lo = mid + 1;
        else hi = mid;
    }
    return nullptr;
}

// ---- grammar ---------------------------------------------------------------------------------------------

static Node* parse_type(Parser* p);
static Node* parse_expr(Parser* p);
static Node* parse_encoding(Parser* p, bool params = true);
static Node* parse_name(Parser* p, NameState* st = nullptr);
static Node* parse_template_args(Parser* p, bool tag = false);
static Node* parse_template_arg(Parser* p);
static Node* parse_template_param(Parser* p);
static Node* parse_source_name(Parser* p);
static Node* parse_unresolved_type(Parser* p);
static Node* parse_substitution(Parser* p);
static Node* parse_operator_name(Parser* p, NameState* st);
static Node* parse_unqualified_name(Parser* p, NameState* st, Node* scope, Node* module);

static Node* parse_abi_tags(Parser* p, Node* n) {
    while (n && consume_if(p, 'B')) {
        Str tag = parse_bare_source_name(p);
        if (!tag.n) return nullptr;
        Node* t = make(p, K_AbiTag, n->prec);
        if (!t) return nullptr;
        t->a = n;
        t->s = tag;
        t->rhs = n->rhs;
        t->arr = n->arr;
        t->fn = n->fn;
        n = t;
    }
    return n;
}

static Node* parse_source_name(Parser* p) {
    Str s = parse_bare_source_name(p);
    if (!s.n) return nullptr;
    if (s.n >= 10 && memcmp(s.p, "_GLOBAL__N", 10) == 0) return make_name(p, "(anonymous namespace)");
    return make_name(p, s);
}

static bool parse_module_name_opt(Parser* p, Node** module) {
    while (consume_if(p, 'W')) {
        bool partition = consume_if(p, 'P');
        Node* sub = parse_source_name(p);
        if (!sub) return true;
        Node* m = make2(p, K_ModuleName, *module, sub);
        if (!m) return true;
        m->r = partition;
        *module = m;
        if (!push_sub(p, m)) return true;
    }
    return false;
}

static Node* parse_substitution(Parser* p) {
    if (!consume_if(p, 'S')) return nullptr;
    char c = look(p);
    if (c >= 'a' && c <= 'z') {
        u8 k;
        switch (c) {
        case 'a': k = SS_ALLOCATOR; break;
        case 'b': k = SS_BASIC_STRING; break;
        case 'd': k = SS_IOSTREAM; break;
        case 'i': k = SS_ISTREAM; break;
        case 'o': k = SS_OSTREAM; break;
        case 's': k = SS_STRING; break;
        default: return nullptr;
        }
        ++p->first;
        Node* n = make(p, K_SpecialSub);
        if (!n) return nullptr;
        n->q = k;
        Node* tagged = parse_abi_tags(p, n);
        if (tagged != n) {
            if (!tagged || !push_sub(p, tagged)) return nullptr;
            n = tagged;
        }
        return n;
    }
    if (consume_if(p, '_')) return p->subs.n ? p->subs.items[0] : nullptr;
    u64 idx;
    if (parse_seq_id(p, &idx)) return nullptr;
    ++idx;
    if (!consume_if(p, '_') || idx >= p->subs.n) return nullptr;
    return p->subs.items[idx];
}

static Node* parse_ctor_dtor_name(Parser* p, Node** scope, NameState* st) {
    if ((*scope)->kind == K_SpecialSub) {
        Node* e = make(p, K_ExpandedSpecialSub);
        if (!e) return nullptr;
        e->q = (*scope)->q;
        *scope = e;
    }
    if (consume_if(p, 'C')) {
        bool inherited = consume_if(p, 'I');
        char c = look(p);
        if (c < '1' || c > '5') return nullptr;
        ++p->first;
        if (st) st->ctor_dtor_conversion = true;
        if (inherited && !parse_name(p, st)) return nullptr;
        Node* n = make1(p, K_CtorDtor, *scope);
        if (n) n->q = (u8)(c - '0');
        return n;
    }
    char c1 = look(p, 1);
    if (look(p) == 'D' && (c1 == '0' || c1 == '1' || c1 == '2' || c1 == '4' || c1 == '5')) {
        p->first += 2;
        if (st) st->ctor_dtor_conversion = true;
        Node* n = make1(p, K_CtorDtor, *scope);
        if (n) {
            n->r = 1;
            n->q = (u8)(c1 - '0');
        }
        return n;
    }
    return nullptr;
}

static bool is_template_param_decl(Parser* p) {
    return look(p) == 'T' && look(p, 1) && strchr("yptnk", look(p, 1));
}

static Node* parse_template_param_decl(Parser* p, List* params) {
    Depth dg(p);
    if (!dg.ok) return nullptr;
    auto invent = [&](u8 kind) -> Node* {
        Node* n = make(p, K_SyntheticParam);
        if (!n) return nullptr;
        n->r = kind;
        n->num = p->synthetic[kind]++;
        if (params && !list_push(p, params, n)) return nullptr;
        return n;
    };
    if (consume_if(p, "Ty")) {
        Node* name = invent(0);
        if (!name) return nullptr;
        Node* n = make1(p, K_TypeParamDecl, name);
        if (n) n->rhs = C_Yes;
        return n;
    }
    if (consume_if(p, "Tk")) {
        Node* constraint = parse_name(p);
        if (!constraint) return nullptr;
        Node* name = invent(0);
        if (!name) return nullptr;
        Node* n = make2(p, K_ConstrainedParamDecl, constraint, name);
        if (n) n->rhs = C_Yes;
        return n;
    }
    if (consume_if(p, "Tn")) {
        Node* name = invent(1);
        if (!name) return nullptr;
        Node* type = parse_type(p);
        if (!type) return nullptr;
        Node* n = make2(p, K_NonTypeParamDecl, name, type);
        if (n) n->rhs = C_Yes;
        return n;
    }
    if (consume_if(p, "Tt")) {
        Node* name = invent(2);
        if (!name) return nullptr;
        u32 begin = p->nnames;
        List inner = {};
        u32 old_levels = p->nlevels;
        if (!push_level(p, &inner)) return nullptr;
        Node* requires_ = nullptr;
        while (!consume_if(p, 'E')) {
            Node* d = parse_template_param_decl(p, &inner);
            if (!d || !push_name(p, d)) {
                p->nlevels = old_levels;
                return nullptr;
            }
            if (consume_if(p, 'Q')) {
                bool saved = p->in_constraint;
                p->in_constraint = true;
                requires_ = parse_expr(p);
                p->in_constraint = saved;
                if (!requires_ || !consume_if(p, 'E')) {
                    p->nlevels = old_levels;
                    return nullptr;
                }
                break;
            }
        }
        p->nlevels = old_levels;
        u32 count;
        Node** v = pop_names(p, begin, &count);
        Node* n = make2(p, K_TemplateParamDecl, name, requires_);
        if (n) {
            n->v = v;
            n->nv = count;
            n->rhs = C_Yes;
        }
        return n;
    }
    if (consume_if(p, "Tp")) {
        Node* param = parse_template_param_decl(p, params);
        if (!param) return nullptr;
        Node* n = make1(p, K_ParamPackDecl, param);
        if (n) n->rhs = C_Yes;
        return n;
    }
    return nullptr;
}

static Node* parse_constraint_expr(Parser* p) {
    bool saved = p->in_constraint;
    p->in_constraint = true;
    Node* n = parse_expr(p);
    p->in_constraint = saved;
    return n;
}

static Node* parse_unnamed_type_name(Parser* p, NameState* st) {
    if (st) p->nlevels = 0;
    if (consume_if(p, "Ut")) {
        Str count = parse_number(p);
        if (!consume_if(p, '_')) return nullptr;
        Node* n = make(p, K_UnnamedType);
        if (n) n->s = count;
        return n;
    }
    if (consume_if(p, "Ul")) {
        u32 saved_lambda = p->lambda_level;
        p->lambda_level = p->nlevels;
        u32 old_levels = p->nlevels;
        List* lparams = dem_new<List>(p->arena);
        Node* result = nullptr;
        if (lparams && push_level(p, lparams)) {
            u32 begin = p->nnames;
            bool ok = true;
            while (ok && is_template_param_decl(p)) {
                Node* d = parse_template_param_decl(p, lparams);
                ok = d && push_name(p, d);
            }
            u32 ntp = 0;
            Node** tparams = ok ? pop_names(p, begin, &ntp) : nullptr;
            if (ok && ntp == 0 && p->nlevels) --p->nlevels;
            Node* req1 = nullptr;
            if (ok && consume_if(p, 'Q')) ok = (req1 = parse_constraint_expr(p)) != nullptr;
            begin = p->nnames;
            if (ok && !consume_if(p, 'v')) {
                do {
                    Node* t = parse_type(p);
                    ok = t && push_name(p, t);
                } while (ok && look(p) != 'E' && look(p) != 'Q');
            }
            u32 np = 0;
            Node** params = ok ? pop_names(p, begin, &np) : nullptr;
            Node* req2 = nullptr;
            if (ok && consume_if(p, 'Q')) ok = (req2 = parse_constraint_expr(p)) != nullptr;
            if (ok && consume_if(p, 'E')) {
                Str count = parse_number(p);
                if (consume_if(p, '_')) {
                    result = make2(p, K_Closure, req1, req2);
                    if (result) {
                        result->v = tparams;
                        result->nv = ntp;
                        result->w = params;
                        result->nw = np;
                        result->s = count;
                    }
                }
            }
        }
        p->nlevels = old_levels < p->nlevels ? old_levels : p->nlevels;
        p->lambda_level = saved_lambda;
        return result;
    }
    if (consume_if(p, "Ub")) {
        parse_number(p);
        if (!consume_if(p, '_')) return nullptr;
        return make_name(p, "'block-literal'");
    }
    return nullptr;
}

static Node* parse_unqualified_name(Parser* p, NameState* st, Node* scope, Node* module) {
    if (parse_module_name_opt(p, &module)) return nullptr;
    bool friend_ = scope && consume_if(p, 'F');
    consume_if(p, 'L');
    Node* r;
    char c = look(p);
    if (c >= '1' && c <= '9') {
        r = parse_source_name(p);
    } else if (c == 'U') {
        r = parse_unnamed_type_name(p, st);
    } else if (consume_if(p, "DC")) {
        u32 begin = p->nnames;
        do {
            Node* b = parse_source_name(p);
            if (!b || !push_name(p, b)) return nullptr;
        } while (!consume_if(p, 'E'));
        u32 n;
        Node** v = pop_names(p, begin, &n);
        r = make(p, K_StructuredBinding);
        if (r) {
            r->v = v;
            r->nv = n;
        }
    } else if (c == 'C' || c == 'D') {
        if (!scope || module) return nullptr;
        r = parse_ctor_dtor_name(p, &scope, st);
    } else {
        r = parse_operator_name(p, st);
    }
    if (r && module) r = make2(p, K_ModuleEntity, module, r);
    if (r) r = parse_abi_tags(p, r);
    if (r && friend_) r = make2(p, K_MemberLikeFriend, scope, r);
    else if (r && scope) r = make2(p, K_Nested, scope, r);
    return r;
}

static Node* parse_unscoped_name(Parser* p, NameState* st, bool* is_subst) {
    Node* std_ = nullptr;
    if (consume_if(p, "St")) {
        std_ = make_name(p, "std");
        if (!std_) return nullptr;
    }
    Node* res = nullptr;
    Node* module = nullptr;
    if (look(p) == 'S') {
        Node* s = parse_substitution(p);
        if (!s) return nullptr;
        if (s->kind == K_ModuleName) module = s;
        else if (is_subst && !std_) {
            res = s;
            *is_subst = true;
        } else {
            return nullptr;
        }
    }
    if (!res || std_) res = parse_unqualified_name(p, st, std_, module);
    return res;
}

static Node* parse_decltype(Parser* p) {
    if (!consume_if(p, 'D')) return nullptr;
    if (!consume_if(p, 't') && !consume_if(p, 'T')) return nullptr;
    Node* e = parse_expr(p);
    if (!e || !consume_if(p, 'E')) return nullptr;
    Node* n = make1(p, K_Enclosing, e);
    if (n) n->s = cstr("decltype");
    return n;
}

static Node* parse_nested_name(Parser* p, NameState* st) {
    if (!consume_if(p, 'N')) return nullptr;
    if (!consume_if(p, 'H')) {
        u8 cv = parse_cv(p);
        if (st) st->cv = cv;
        if (consume_if(p, 'O')) {
            if (st) st->ref = REF_RVALUE;
        } else if (consume_if(p, 'R')) {
            if (st) st->ref = REF_LVALUE;
        } else if (st) {
            st->ref = REF_NONE;
        }
    } else if (st) {
        st->explicit_object_param = true;
    }
    Node* so_far = nullptr;
    while (!consume_if(p, 'E')) {
        if (p->fail) return nullptr;
        if (st) st->ends_with_template_args = false;
        char c = look(p);
        if (c == 'T') {
            if (so_far) return nullptr;
            so_far = parse_template_param(p);
        } else if (c == 'I') {
            if (!so_far) return nullptr;
            Node* ta = parse_template_args(p, st != nullptr);
            if (!ta || so_far->kind == K_NameWithTA) return nullptr;
            if (st) st->ends_with_template_args = true;
            so_far = make2(p, K_NameWithTA, so_far, ta);
        } else if (c == 'D' && (look(p, 1) == 't' || look(p, 1) == 'T')) {
            if (so_far) return nullptr;
            so_far = parse_decltype(p);
        } else {
            Node* module = nullptr;
            if (c == 'S') {
                Node* s;
                if (look(p, 1) == 't') {
                    p->first += 2;
                    s = make_name(p, "std");
                } else {
                    s = parse_substitution(p);
                }
                if (!s) return nullptr;
                if (s->kind == K_ModuleName) {
                    module = s;
                } else if (so_far) {
                    return nullptr;
                } else {
                    so_far = s;
                    continue;
                }
            }
            so_far = parse_unqualified_name(p, st, so_far, module);
        }
        if (!so_far || !push_sub(p, so_far)) return nullptr;
        consume_if(p, 'M');
    }
    if (!so_far || p->subs.n == 0) return nullptr;
    --p->subs.n;
    return so_far;
}

static Node* parse_local_name(Parser* p, NameState* st) {
    if (!consume_if(p, 'Z')) return nullptr;
    Node* enc = parse_encoding(p);
    if (!enc || !consume_if(p, 'E')) return nullptr;
    if (consume_if(p, 's')) {
        parse_discriminator(p);
        Node* lit = make_name(p, "string literal");
        return lit ? make2(p, K_Local, enc, lit) : nullptr;
    }
    SaveTemplateParams save(p);
    if (consume_if(p, 'd')) {
        parse_number(p, true);
        if (!consume_if(p, '_')) return nullptr;
        Node* n = parse_name(p, st);
        return n ? make2(p, K_Local, enc, n) : nullptr;
    }
    Node* entity = parse_name(p, st);
    if (!entity) return nullptr;
    parse_discriminator(p);
    return make2(p, K_Local, enc, entity);
}

static Node* parse_name(Parser* p, NameState* st) {
    Depth dg(p);
    if (!dg.ok) return nullptr;
    if (look(p) == 'N') return parse_nested_name(p, st);
    if (look(p) == 'Z') return parse_local_name(p, st);
    bool is_subst = false;
    Node* r = parse_unscoped_name(p, st, &is_subst);
    if (!r) return nullptr;
    if (look(p) == 'I') {
        if (!is_subst && !push_sub(p, r)) return nullptr;
        Node* ta = parse_template_args(p, st != nullptr);
        if (!ta) return nullptr;
        if (st) st->ends_with_template_args = true;
        return make2(p, K_NameWithTA, r, ta);
    }
    if (is_subst) return nullptr;
    return r;
}

static Node* parse_operator_name(Parser* p, NameState* st) {
    if (const OpInfo* op = parse_operator_encoding(p)) {
        if (op->kind == OK_CCast) {
            bool saved_try = p->try_template_args;
            bool saved_permit = p->permit_forward_refs;
            p->try_template_args = false;
            p->permit_forward_refs = saved_permit || st != nullptr;
            Node* ty = parse_type(p);
            p->try_template_args = saved_try;
            p->permit_forward_refs = saved_permit;
            if (!ty) return nullptr;
            if (st) st->ctor_dtor_conversion = true;
            return make1(p, K_ConversionOp, ty);
        }
        if (op->kind >= OK_Unnameable) return nullptr;
        if (op->kind == OK_Member && !op->flag) return nullptr;
        return make_name(p, op->name);
    }
    if (consume_if(p, "li")) {
        Node* sn = parse_source_name(p);
        return sn ? make1(p, K_LiteralOp, sn) : nullptr;
    }
    if (consume_if(p, 'v')) {
        if (is_digit(look(p))) {
            ++p->first;
            Node* sn = parse_source_name(p);
            return sn ? make1(p, K_ConversionOp, sn) : nullptr;
        }
        return nullptr;
    }
    return nullptr;
}

static Node* parse_template_param(Parser* p) {
    const char* begin = p->first;
    if (!consume_if(p, 'T')) return nullptr;
    u64 level = 0;
    if (consume_if(p, 'L')) {
        if (parse_positive(p, &level)) return nullptr;
        ++level;
        if (!consume_if(p, '_')) return nullptr;
    }
    u64 index = 0;
    if (!consume_if(p, '_')) {
        if (parse_positive(p, &index)) return nullptr;
        ++index;
        if (!consume_if(p, '_')) return nullptr;
    }
    if (p->in_constraint) return make_name(p, str(begin, (u32)(p->first - 1 - begin)));
    if (p->permit_forward_refs && level == 0) {
        Node* f = make(p, K_ForwardRef);
        if (!f) return nullptr;
        f->num = index;
        f->rhs = f->arr = f->fn = C_Unknown;
        if (!list_push(p, &p->fwd, f)) return nullptr;
        return f;
    }
    if (level >= p->nlevels || !p->levels[level] || index >= p->levels[level]->n) {
        if (p->lambda_level == level && level <= p->nlevels) {
            if (level == p->nlevels && !push_level(p, nullptr)) return nullptr;
            return make_name(p, "auto");
        }
        return nullptr;
    }
    return p->levels[level]->items[index];
}

static Node* make_parameter_pack(Parser* p, Node** v, u32 n) {
    Node* pk = make(p, K_ParameterPack);
    if (!pk) return nullptr;
    pk->v = v;
    pk->nv = n;
    pk->rhs = pk->arr = pk->fn = C_Unknown;
    bool all_no_rhs = true, all_no_arr = true, all_no_fn = true;
    for (u32 i = 0; i < n; ++i) {
        all_no_rhs &= v[i]->rhs == C_No;
        all_no_arr &= v[i]->arr == C_No;
        all_no_fn &= v[i]->fn == C_No;
    }
    if (all_no_arr) pk->arr = C_No;
    if (all_no_fn) pk->fn = C_No;
    if (all_no_rhs) pk->rhs = C_No;
    return pk;
}

static Node* parse_template_args(Parser* p, bool tag) {
    Depth dg(p);
    if (!dg.ok) return nullptr;
    if (!consume_if(p, 'I')) return nullptr;
    if (tag) {
        p->nlevels = 0;
        if (!push_level(p, &p->outer)) return nullptr;
        p->outer.n = 0;
    }
    u32 begin = p->nnames;
    Node* requires_ = nullptr;
    while (!consume_if(p, 'E')) {
        if (p->fail) return nullptr;
        Node* arg = parse_template_arg(p);
        if (!arg || !push_name(p, arg)) return nullptr;
        if (tag) {
            // A <template-param-decl>-qualified pack stays a plain argument pack in the table (like LLVM: expanding
            // it then prints "...").
            Node* entry = arg;
            if (arg->kind == K_ParamQualifiedArg) entry = arg->b;
            if (arg->kind == K_TemplateArgPack) entry = make_parameter_pack(p, entry->v, entry->nv);
            if (!entry || !list_push(p, &p->outer, entry)) return nullptr;
        }
        if (consume_if(p, 'Q')) {
            requires_ = parse_constraint_expr(p);
            if (!requires_ || !consume_if(p, 'E')) return nullptr;
            break;
        }
    }
    u32 n;
    Node** v = pop_names(p, begin, &n);
    Node* ta = make1(p, K_TemplateArgs, requires_);
    if (ta) {
        ta->v = v;
        ta->nv = n;
    }
    return ta;
}

static Node* parse_integer_literal(Parser* p, const char* type) {
    Str v = parse_number(p, true);
    if (!v.n || !consume_if(p, 'E')) return nullptr;
    Node* n = make(p, K_IntLit);
    if (n) {
        n->s = cstr(type);
        n->t = v;
    }
    return n;
}

static Node* parse_float_literal(Parser* p, u8 kind) {
    u32 len = kind == 0 ? 8 : 16;          // long double: same as double (MSVC ABI host, like llvm-cxxfilt here)
    if (left(p) <= len) return nullptr;
    for (u32 i = 0; i < len; ++i) {
        char c = p->first[i];
        if (!is_digit(c) && !(c >= 'a' && c <= 'f')) return nullptr;
    }
    Str data = str(p->first, len);
    p->first += len;
    if (!consume_if(p, 'E')) return nullptr;
    Node* n = make(p, K_FloatLit);
    if (n) {
        n->s = data;
        n->r = kind;
    }
    return n;
}

static Node* parse_expr_primary(Parser* p) {
    if (!consume_if(p, 'L')) return nullptr;
    switch (look(p)) {
    case 'w': ++p->first; return parse_integer_literal(p, "wchar_t");
    case 'b': {
        if (consume_if(p, "b0E") || consume_if(p, "b1E")) {
            Node* n = make(p, K_Bool);
            if (n) n->r = p->first[-2] == '1';
            return n;
        }
        return nullptr;
    }
    case 'c': ++p->first; return parse_integer_literal(p, "char");
    case 'a': ++p->first; return parse_integer_literal(p, "signed char");
    case 'h': ++p->first; return parse_integer_literal(p, "unsigned char");
    case 's': ++p->first; return parse_integer_literal(p, "short");
    case 't': ++p->first; return parse_integer_literal(p, "unsigned short");
    case 'i': ++p->first; return parse_integer_literal(p, "");
    case 'j': ++p->first; return parse_integer_literal(p, "u");
    case 'l': ++p->first; return parse_integer_literal(p, "l");
    case 'm': ++p->first; return parse_integer_literal(p, "ul");
    case 'x': ++p->first; return parse_integer_literal(p, "ll");
    case 'y': ++p->first; return parse_integer_literal(p, "ull");
    case 'n': ++p->first; return parse_integer_literal(p, "__int128");
    case 'o': ++p->first; return parse_integer_literal(p, "unsigned __int128");
    case 'f': ++p->first; return parse_float_literal(p, 0);
    case 'd': ++p->first; return parse_float_literal(p, 1);
    case 'e': ++p->first; return parse_float_literal(p, 2);
    case '_':
        if (consume_if(p, "_Z")) {
            Node* r = parse_encoding(p);
            if (r && consume_if(p, 'E')) return r;
        }
        return nullptr;
    case 'A': {
        Node* t = parse_type(p);
        if (!t || !consume_if(p, 'E')) return nullptr;
        return make1(p, K_StringLit, t);
    }
    case 'D':
        if (consume_if(p, "Dn") && (consume_if(p, '0'), consume_if(p, 'E'))) return make_name(p, "nullptr");
        return nullptr;
    case 'T': return nullptr;
    case 'U': {
        if (look(p, 1) != 'l') return nullptr;
        Node* t = parse_unnamed_type_name(p, nullptr);
        if (!t || !consume_if(p, 'E')) return nullptr;
        return make1(p, K_LambdaExpr, t);
    }
    default: {
        Node* t = parse_type(p);
        if (!t) return nullptr;
        Str v = parse_number(p, true);
        if (!v.n || !consume_if(p, 'E')) return nullptr;
        Node* n = make1(p, K_EnumLit, t);
        if (n) n->s = v;
        return n;
    }
    }
}

static Node* parse_template_arg(Parser* p) {
    Depth dg(p);
    if (!dg.ok) return nullptr;
    switch (look(p)) {
    case 'X': {
        ++p->first;
        Node* a = parse_expr(p);
        if (!a || !consume_if(p, 'E')) return nullptr;
        return a;
    }
    case 'J': {
        ++p->first;
        u32 begin = p->nnames;
        while (!consume_if(p, 'E')) {
            if (p->fail) return nullptr;
            Node* a = parse_template_arg(p);
            if (!a || !push_name(p, a)) return nullptr;
        }
        u32 n;
        Node** v = pop_names(p, begin, &n);
        Node* pk = make(p, K_TemplateArgPack);
        if (pk) {
            pk->v = v;
            pk->nv = n;
        }
        return pk;
    }
    case 'L': {
        if (look(p, 1) == 'Z') {
            p->first += 2;
            Node* a = parse_encoding(p);
            if (!a || !consume_if(p, 'E')) return nullptr;
            return a;
        }
        return parse_expr_primary(p);
    }
    case 'T': {
        if (!is_template_param_decl(p)) return parse_type(p);
        Node* param = parse_template_param_decl(p, nullptr);
        if (!param) return nullptr;
        Node* arg = parse_template_arg(p);
        if (!arg) return nullptr;
        return make2(p, K_ParamQualifiedArg, param, arg);
    }
    default: return parse_type(p);
    }
}

static Node* parse_simple_id(Parser* p) {
    Node* sn = parse_source_name(p);
    if (!sn) return nullptr;
    if (look(p) == 'I') {
        Node* ta = parse_template_args(p);
        if (!ta) return nullptr;
        return make2(p, K_NameWithTA, sn, ta);
    }
    return sn;
}

static Node* parse_destructor_name(Parser* p) {
    Node* r = is_digit(look(p)) ? parse_simple_id(p) : parse_unresolved_type(p);
    return r ? make1(p, K_DtorName, r) : nullptr;
}

static Node* parse_unresolved_type(Parser* p) {
    if (look(p) == 'T') {
        Node* tp = parse_template_param(p);
        if (!tp || !push_sub(p, tp)) return nullptr;
        return tp;
    }
    if (look(p) == 'D') {
        Node* dt = parse_decltype(p);
        if (!dt || !push_sub(p, dt)) return nullptr;
        return dt;
    }
    return parse_substitution(p);
}

static Node* parse_base_unresolved_name(Parser* p) {
    if (is_digit(look(p))) return parse_simple_id(p);
    if (consume_if(p, "dn")) return parse_destructor_name(p);
    consume_if(p, "on");
    Node* op = parse_operator_name(p, nullptr);
    if (!op) return nullptr;
    if (look(p) == 'I') {
        Node* ta = parse_template_args(p);
        if (!ta) return nullptr;
        return make2(p, K_NameWithTA, op, ta);
    }
    return op;
}

static Node* parse_unresolved_name(Parser* p, bool global) {
    Node* so_far = nullptr;
    if (consume_if(p, "srN")) {
        so_far = parse_unresolved_type(p);
        if (!so_far) return nullptr;
        if (look(p) == 'I') {
            Node* ta = parse_template_args(p);
            if (!ta) return nullptr;
            so_far = make2(p, K_NameWithTA, so_far, ta);
            if (!so_far) return nullptr;
        }
        while (!consume_if(p, 'E')) {
            if (p->fail) return nullptr;
            Node* q = parse_simple_id(p);
            if (!q) return nullptr;
            so_far = make2(p, K_Qualified, so_far, q);
            if (!so_far) return nullptr;
        }
        Node* base = parse_base_unresolved_name(p);
        return base ? make2(p, K_Qualified, so_far, base) : nullptr;
    }
    if (!consume_if(p, "sr")) {
        so_far = parse_base_unresolved_name(p);
        if (!so_far) return nullptr;
        if (global) so_far = make1(p, K_GlobalQualified, so_far);
        return so_far;
    }
    if (is_digit(look(p))) {
        do {
            if (p->fail) return nullptr;
            Node* q = parse_simple_id(p);
            if (!q) return nullptr;
            if (so_far) so_far = make2(p, K_Qualified, so_far, q);
            else if (global) so_far = make1(p, K_GlobalQualified, q);
            else so_far = q;
            if (!so_far) return nullptr;
        } while (!consume_if(p, 'E'));
    } else {
        so_far = parse_unresolved_type(p);
        if (!so_far) return nullptr;
        if (look(p) == 'I') {
            Node* ta = parse_template_args(p);
            if (!ta) return nullptr;
            so_far = make2(p, K_NameWithTA, so_far, ta);
            if (!so_far) return nullptr;
        }
    }
    Node* base = parse_base_unresolved_name(p);
    return base ? make2(p, K_Qualified, so_far, base) : nullptr;
}

static Node* parse_function_param(Parser* p) {
    if (consume_if(p, "fpT")) return make_name(p, "this");
    if (consume_if(p, "fp")) {
        parse_cv(p);
        Str num = parse_number(p);
        if (!consume_if(p, '_')) return nullptr;
        Node* n = make(p, K_FunctionParam);
        if (n) n->s = num;
        return n;
    }
    if (consume_if(p, "fL")) {
        if (!parse_number(p).n) return nullptr;
        if (!consume_if(p, 'p')) return nullptr;
        parse_cv(p);
        Str num = parse_number(p);
        if (!consume_if(p, '_')) return nullptr;
        Node* n = make(p, K_FunctionParam);
        if (n) n->s = num;
        return n;
    }
    return nullptr;
}

static Node* parse_fold_expr(Parser* p) {
    if (!consume_if(p, 'f')) return nullptr;
    bool left_fold = false, has_init = false;
    switch (look(p)) {
    case 'L': left_fold = has_init = true; break;
    case 'R': has_init = true; break;
    case 'l': left_fold = true; break;
    case 'r': break;
    default: return nullptr;
    }
    ++p->first;
    const OpInfo* op = parse_operator_encoding(p);
    if (!op) return nullptr;
    size_t nl = strlen(op->name);
    if (!(op->kind == OK_Binary || (op->kind == OK_Member && op->name[nl - 1] == '*'))) return nullptr;
    Node* pack = parse_expr(p);
    if (!pack) return nullptr;
    Node* init = nullptr;
    if (has_init) {
        init = parse_expr(p);
        if (!init) return nullptr;
    }
    if (left_fold && init) {
        Node* t = pack;
        pack = init;
        init = t;
    }
    Node* n = make2(p, K_Fold, pack, init);
    if (n) {
        n->r = left_fold;
        n->s = op_symbol(op);
    }
    return n;
}

static Node* parse_braced_expr(Parser* p) {
    Depth dg(p);
    if (!dg.ok) return nullptr;
    if (look(p) == 'd') {
        switch (look(p, 1)) {
        case 'i': {
            p->first += 2;
            Node* field = parse_source_name(p);
            if (!field) return nullptr;
            Node* init = parse_braced_expr(p);
            if (!init) return nullptr;
            return make2(p, K_Braced, field, init);
        }
        case 'x': {
            p->first += 2;
            Node* idx = parse_expr(p);
            if (!idx) return nullptr;
            Node* init = parse_braced_expr(p);
            if (!init) return nullptr;
            Node* n = make2(p, K_Braced, idx, init);
            if (n) n->r = 1;
            return n;
        }
        case 'X': {
            p->first += 2;
            Node* b = parse_expr(p);
            if (!b) return nullptr;
            Node* e = parse_expr(p);
            if (!e) return nullptr;
            Node* init = parse_braced_expr(p);
            if (!init) return nullptr;
            Node* n = make2(p, K_BracedRange, b, e);
            if (n) n->c = init;
            return n;
        }
        }
    }
    return parse_expr(p);
}

static Node* parse_expr_list(Parser* p, char end, Kind k, Node* a, Node* (*elem)(Parser*)) {
    u32 begin = p->nnames;
    while (!consume_if(p, end)) {
        if (p->fail) return nullptr;
        Node* e = elem(p);
        if (!e || !push_name(p, e)) return nullptr;
    }
    u32 n;
    Node** v = pop_names(p, begin, &n);
    Node* r = make1(p, k, a);
    if (r) {
        r->v = v;
        r->nv = n;
    }
    return r;
}

// <expression> ::= rQ <bare-function-type> _ <requirement>+ E  |  rq <requirement>+ E
static Node* parse_requires_expr(Parser* p) {
    u32 begin = p->nnames;
    if (consume_if(p, "rQ")) {
        while (!consume_if(p, '_')) {
            if (p->fail) return nullptr;
            Node* t = parse_type(p);
            if (!t || !push_name(p, t)) return nullptr;
        }
    } else if (!consume_if(p, "rq")) {
        return nullptr;
    }
    u32 np;
    Node** params = pop_names(p, begin, &np);
    begin = p->nnames;
    do {
        if (p->fail) return nullptr;
        Node* req = nullptr;
        if (consume_if(p, 'X')) {
            Node* e = parse_expr(p);
            if (!e) return nullptr;
            bool nx = consume_if(p, 'N');
            Node* tc = nullptr;
            if (consume_if(p, 'R')) {
                tc = parse_name(p);
                if (!tc) return nullptr;
            }
            req = make2(p, K_ExprRequirement, e, tc);
            if (req) req->r = nx;
        } else if (consume_if(p, 'T')) {
            Node* t = parse_type(p);
            if (!t) return nullptr;
            req = make1(p, K_TypeRequirement, t);
        } else if (consume_if(p, 'Q')) {
            Node* e = parse_expr(p);
            if (!e) return nullptr;
            req = make1(p, K_NestedRequirement, e);
        }
        if (!req || !push_name(p, req)) return nullptr;
    } while (!consume_if(p, 'E'));
    u32 nr;
    Node** reqs = pop_names(p, begin, &nr);
    Node* n = make(p, K_RequiresExpr);
    if (n) {
        n->v = params;
        n->nv = np;
        n->w = reqs;
        n->nw = nr;
    }
    return n;
}

static Node* parse_expr(Parser* p) {
    Depth dg(p);
    if (!dg.ok) return nullptr;
    bool global = consume_if(p, "gs");
    if (const OpInfo* op = parse_operator_encoding(p)) {
        Str sym = op_symbol(op);
        switch (op->kind) {
        case OK_Binary: {
            Node* l = parse_expr(p);
            if (!l) return nullptr;
            Node* r = parse_expr(p);
            if (!r) return nullptr;
            Node* n = make2(p, K_Binary, l, r, op->prec);
            if (n) n->s = sym;
            return n;
        }
        case OK_Prefix: {
            Node* e = parse_expr(p);
            if (!e) return nullptr;
            Node* n = make1(p, K_Prefix, e, op->prec);
            if (n) n->s = sym;
            return n;
        }
        case OK_Postfix: {
            if (consume_if(p, '_')) {
                Node* e = parse_expr(p);
                if (!e) return nullptr;
                Node* n = make1(p, K_Prefix, e, op->prec);
                if (n) n->s = sym;
                return n;
            }
            Node* e = parse_expr(p);
            if (!e) return nullptr;
            Node* n = make1(p, K_Postfix, e, op->prec);
            if (n) n->s = sym;
            return n;
        }
        case OK_Array: {
            Node* b = parse_expr(p);
            if (!b) return nullptr;
            Node* i = parse_expr(p);
            if (!i) return nullptr;
            return make2(p, K_ArraySubscript, b, i, op->prec);
        }
        case OK_Member: {
            Node* l = parse_expr(p);
            if (!l) return nullptr;
            Node* r = parse_expr(p);
            if (!r) return nullptr;
            Node* n = make2(p, K_Member, l, r, op->prec);
            if (n) n->s = sym;
            return n;
        }
        case OK_New: {
            u32 begin = p->nnames;
            while (!consume_if(p, '_')) {
                if (p->fail) return nullptr;
                Node* e = parse_expr(p);
                if (!e || !push_name(p, e)) return nullptr;
            }
            u32 ne;
            Node** exprs = pop_names(p, begin, &ne);
            Node* ty = parse_type(p);
            if (!ty) return nullptr;
            bool inits = consume_if(p, "pi");
            begin = p->nnames;
            while (!consume_if(p, 'E')) {
                if (!inits || p->fail) return nullptr;
                Node* e = parse_expr(p);
                if (!e || !push_name(p, e)) return nullptr;
            }
            u32 ni;
            Node** iv = pop_names(p, begin, &ni);
            Node* n = make1(p, K_New, ty, op->prec);
            if (n) {
                n->v = exprs;
                n->nv = ne;
                n->w = iv;
                n->nw = ni;
                n->r = (u8)((global ? 1 : 0) | (op->flag ? 2 : 0));
            }
            return n;
        }
        case OK_Del: {
            Node* e = parse_expr(p);
            if (!e) return nullptr;
            Node* n = make1(p, K_Delete, e, op->prec);
            if (n) n->r = (u8)((global ? 1 : 0) | (op->flag ? 2 : 0));
            return n;
        }
        case OK_Call: {
            Node* callee = parse_expr(p);
            if (!callee) return nullptr;
            Node* n = parse_expr_list(p, 'E', K_Call, callee, parse_expr);
            if (n) {
                n->r = op->flag;
                n->prec = op->prec;
            }
            return n;
        }
        case OK_CCast: {
            bool saved = p->try_template_args;
            p->try_template_args = false;
            Node* ty = parse_type(p);
            p->try_template_args = saved;
            if (!ty) return nullptr;
            u32 begin = p->nnames;
            bool many = consume_if(p, '_');
            while (!consume_if(p, 'E')) {
                if (p->fail) return nullptr;
                Node* e = parse_expr(p);
                if (!e || !push_name(p, e)) return nullptr;
                if (!many) break;
            }
            u32 ne;
            Node** exprs = pop_names(p, begin, &ne);
            if (!many && ne != 1) return nullptr;
            Node* n = make1(p, K_ConversionExpr, ty, op->prec);
            if (n) {
                n->v = exprs;
                n->nv = ne;
            }
            return n;
        }
        case OK_Conditional: {
            Node* c = parse_expr(p);
            if (!c) return nullptr;
            Node* l = parse_expr(p);
            if (!l) return nullptr;
            Node* r = parse_expr(p);
            if (!r) return nullptr;
            Node* n = make2(p, K_Conditional, c, l, op->prec);
            if (n) n->c = r;
            return n;
        }
        case OK_NamedCast: {
            Node* ty = parse_type(p);
            if (!ty) return nullptr;
            Node* e = parse_expr(p);
            if (!e) return nullptr;
            Node* n = make2(p, K_Cast, ty, e, op->prec);
            if (n) n->s = sym;
            return n;
        }
        case OK_OfIdOp: {
            Node* arg = op->flag ? parse_type(p) : parse_expr(p);
            if (!arg) return nullptr;
            Node* n = make1(p, K_Enclosing, arg, op->prec);
            if (n) n->s = sym;
            return n;
        }
        case OK_NameOnly: return nullptr;
        }
        return nullptr;
    }
    if (left(p) < 2) return nullptr;
    if (look(p) == 'L') return parse_expr_primary(p);
    if (look(p) == 'T') return parse_template_param(p);
    if (look(p) == 'f') {
        if (look(p, 1) == 'p' || (look(p, 1) == 'L' && is_digit(look(p, 2)))) return parse_function_param(p);
        return parse_fold_expr(p);
    }
    if (consume_if(p, "il")) return parse_expr_list(p, 'E', K_InitList, nullptr, parse_braced_expr);
    if (consume_if(p, "mc")) {
        Node* ty = parse_type(p);
        if (!ty) return nullptr;
        Node* e = parse_expr(p);
        if (!e) return nullptr;
        Str off = parse_number(p, true);
        if (!consume_if(p, 'E')) return nullptr;
        Node* n = make2(p, K_PtrMemConversion, ty, e, P_Unary);
        if (n) n->s = off;
        return n;
    }
    if (consume_if(p, "nx")) {
        Node* e = parse_expr(p);
        if (!e) return nullptr;
        Node* n = make1(p, K_Enclosing, e, P_Unary);
        if (n) n->s = cstr("noexcept ");
        return n;
    }
    if (look(p) == 'r' && (look(p, 1) == 'q' || look(p, 1) == 'Q')) return parse_requires_expr(p);
    if (consume_if(p, "so")) {
        Node* ty = parse_type(p);
        if (!ty) return nullptr;
        Node* e = parse_expr(p);
        if (!e) return nullptr;
        Str off = parse_number(p, true);
        while (consume_if(p, '_')) parse_number(p);
        consume_if(p, 'p');
        if (!consume_if(p, 'E')) return nullptr;
        Node* n = make2(p, K_Subobject, ty, e);
        if (n) n->s = off;
        return n;
    }
    if (consume_if(p, "sp")) {
        Node* c = parse_expr(p);
        return c ? make1(p, K_PackExpansion, c) : nullptr;
    }
    if (consume_if(p, "sZ")) {
        if (look(p) == 'T') {
            Node* r = parse_template_param(p);
            return r ? make1(p, K_SizeofPack, r) : nullptr;
        }
        Node* fp = parse_function_param(p);
        if (!fp) return nullptr;
        Node* n = make1(p, K_Enclosing, fp);
        if (n) n->s = cstr("sizeof... ");
        return n;
    }
    if (consume_if(p, "sP")) {
        Node* arr = parse_expr_list(p, 'E', K_NodeArray, nullptr, parse_template_arg);
        if (!arr) return nullptr;
        Node* n = make1(p, K_Enclosing, arr);
        if (n) n->s = cstr("sizeof... ");
        return n;
    }
    if (consume_if(p, "tl")) {
        Node* ty = parse_type(p);
        if (!ty) return nullptr;
        return parse_expr_list(p, 'E', K_InitList, ty, parse_braced_expr);
    }
    if (consume_if(p, "tr")) return make_name(p, "throw");
    if (consume_if(p, "tw")) {
        Node* e = parse_expr(p);
        return e ? make1(p, K_Throw, e) : nullptr;
    }
    if (consume_if(p, 'u')) {
        Node* name = parse_source_name(p);
        if (!name) return nullptr;
        if (str_eq(name->s, "__uuidof")) {
            Node* uuid = nullptr;
            bool is_uuid = false;
            if (consume_if(p, 't')) {
                uuid = parse_type(p);
                is_uuid = true;
            } else if (consume_if(p, 'z')) {
                uuid = parse_expr(p);
                is_uuid = true;
            }
            if (is_uuid) {
                if (!uuid) return nullptr;
                Node** v = dem_array<Node*>(p->arena, 1);
                if (!v) return nullptr;
                v[0] = uuid;
                Node* n = make1(p, K_Call, name, P_Postfix);
                if (n) {
                    n->v = v;
                    n->nv = 1;
                }
                return n;
            }
        }
        Node* n = parse_expr_list(p, 'E', K_Call, name, parse_template_arg);
        if (n) n->prec = P_Postfix;
        return n;
    }
    return parse_unresolved_name(p, global);
}

static Node* parse_function_type(Parser* p) {
    u8 cv = parse_cv(p);
    Node* exc = nullptr;
    if (consume_if(p, "Do")) {
        exc = make_name(p, "noexcept");
        if (!exc) return nullptr;
    } else if (consume_if(p, "DO")) {
        Node* e = parse_expr(p);
        if (!e || !consume_if(p, 'E')) return nullptr;
        exc = make1(p, K_NoexceptSpec, e);
        if (!exc) return nullptr;
    } else if (consume_if(p, "Dw")) {
        exc = parse_expr_list(p, 'E', K_DynExceptionSpec, nullptr, parse_type);
        if (!exc) return nullptr;
    }
    consume_if(p, "Dx");
    if (!consume_if(p, 'F')) return nullptr;
    consume_if(p, 'Y');
    Node* ret = parse_type(p);
    if (!ret) return nullptr;
    u8 ref = REF_NONE;
    u32 begin = p->nnames;
    for (;;) {
        if (p->fail) return nullptr;
        if (consume_if(p, 'E')) break;
        if (consume_if(p, 'v')) continue;
        if (consume_if(p, "RE")) {
            ref = REF_LVALUE;
            break;
        }
        if (consume_if(p, "OE")) {
            ref = REF_RVALUE;
            break;
        }
        Node* t = parse_type(p);
        if (!t || !push_name(p, t)) return nullptr;
    }
    u32 n;
    Node** v = pop_names(p, begin, &n);
    Node* f = make2(p, K_FunctionType, ret, exc);
    if (f) {
        f->v = v;
        f->nv = n;
        f->q = cv;
        f->r = ref;
        f->rhs = f->fn = C_Yes;
    }
    return f;
}

static Node* parse_qualified_type(Parser* p) {
    Depth dg(p);
    if (!dg.ok) return nullptr;
    if (consume_if(p, 'U')) {
        Str q = parse_bare_source_name(p);
        if (!q.n) return nullptr;
        if (q.n >= 9 && memcmp(q.p, "objcproto", 9) == 0) return nullptr;     // Objective-C protocols: not supported
        Node* ta = nullptr;
        if (look(p) == 'I') {
            ta = parse_template_args(p);
            if (!ta) return nullptr;
        }
        Node* child = parse_qualified_type(p);
        if (!child) return nullptr;
        Node* n = make2(p, K_VendorExtQual, child, ta);
        if (n) n->s = q;
        return n;
    }
    u8 q = parse_cv(p);
    Node* t = parse_type(p);
    if (!t) return nullptr;
    if (q) {
        Node* qt = make1(p, K_QualType, t);
        if (!qt) return nullptr;
        qt->q = q;
        qt->rhs = t->rhs;
        qt->arr = t->arr;
        qt->fn = t->fn;
        t = qt;
    }
    return t;
}

static Node* parse_class_enum_type(Parser* p) {
    const char* elab = nullptr;
    if (consume_if(p, "Ts")) elab = "struct";
    else if (consume_if(p, "Tu")) elab = "union";
    else if (consume_if(p, "Te")) elab = "enum";
    Node* name = parse_name(p);
    if (!name) return nullptr;
    if (elab) {
        Node* n = make1(p, K_Elaborated, name);
        if (n) n->s = cstr(elab);
        return n;
    }
    return name;
}

static Node* parse_array_type(Parser* p) {
    if (!consume_if(p, 'A')) return nullptr;
    Node* dim = nullptr;
    if (is_digit(look(p))) {
        dim = make_name(p, parse_number(p));
        if (!dim || !consume_if(p, '_')) return nullptr;
    } else if (!consume_if(p, '_')) {
        dim = parse_expr(p);
        if (!dim || !consume_if(p, '_')) return nullptr;
    }
    Node* ty = parse_type(p);
    if (!ty) return nullptr;
    Node* n = make2(p, K_Array, ty, dim);
    if (n) n->rhs = n->arr = C_Yes;
    return n;
}

static Node* parse_vector_type(Parser* p) {
    if (!consume_if(p, "Dv")) return nullptr;
    if (look(p) >= '1' && look(p) <= '9') {
        Node* dim = make_name(p, parse_number(p));
        if (!dim || !consume_if(p, '_')) return nullptr;
        if (consume_if(p, 'p')) return make2(p, K_PixelVector, nullptr, dim);
        Node* elem = parse_type(p);
        return elem ? make2(p, K_Vector, elem, dim) : nullptr;
    }
    if (!consume_if(p, '_')) {
        Node* dim = parse_expr(p);
        if (!dim || !consume_if(p, '_')) return nullptr;
        Node* elem = parse_type(p);
        return elem ? make2(p, K_Vector, elem, dim) : nullptr;
    }
    Node* elem = parse_type(p);
    return elem ? make2(p, K_Vector, elem, nullptr) : nullptr;
}

static const char* builtin_type(char c) {
    switch (c) {
    case 'v': return "void";
    case 'w': return "wchar_t";
    case 'b': return "bool";
    case 'c': return "char";
    case 'a': return "signed char";
    case 'h': return "unsigned char";
    case 's': return "short";
    case 't': return "unsigned short";
    case 'i': return "int";
    case 'j': return "unsigned int";
    case 'l': return "long";
    case 'm': return "unsigned long";
    case 'x': return "long long";
    case 'y': return "unsigned long long";
    case 'n': return "__int128";
    case 'o': return "unsigned __int128";
    case 'f': return "float";
    case 'd': return "double";
    case 'e': return "long double";
    case 'g': return "__float128";
    case 'z': return "...";
    }
    return nullptr;
}

static Node* parse_type(Parser* p) {
    Depth dg(p);
    if (!dg.ok) return nullptr;
    Node* result = nullptr;
    char c = look(p);
    switch (c) {
    case 'r':
    case 'V':
    case 'K': {
        u32 after = 0;
        if (look(p, after) == 'r') ++after;
        if (look(p, after) == 'V') ++after;
        if (look(p, after) == 'K') ++after;
        char n1 = look(p, after + 1);
        if (look(p, after) == 'F' || (look(p, after) == 'D' && (n1 == 'o' || n1 == 'O' || n1 == 'w' || n1 == 'x'))) {
            result = parse_function_type(p);
            break;
        }
        result = parse_qualified_type(p);
        break;
    }
    case 'U': result = parse_qualified_type(p); break;
    case 'u': {
        ++p->first;
        Str res = parse_bare_source_name(p);
        if (!res.n) return nullptr;
        if (consume_if(p, 'I')) {
            Node* base = parse_type(p);
            if (!base || !consume_if(p, 'E')) return nullptr;
            result = make1(p, K_Transformed, base);
            if (result) result->s = res;
        } else {
            result = make_name(p, res);
        }
        break;
    }
    case 'D':
        switch (look(p, 1)) {
        case 'd': p->first += 2; return make_name(p, "decimal64");
        case 'e': p->first += 2; return make_name(p, "decimal128");
        case 'f': p->first += 2; return make_name(p, "decimal32");
        case 'h': p->first += 2; return make_name(p, "half");
        case 'F': {
            p->first += 2;
            Node* dim = make_name(p, parse_number(p));
            if (!dim || !consume_if(p, '_')) return nullptr;
            return make1(p, K_BinaryFP, dim);
        }
        case 'B':
        case 'U': {
            bool sgn = look(p, 1) == 'B';
            p->first += 2;
            Node* size = is_digit(look(p)) ? make_name(p, parse_number(p)) : parse_expr(p);
            if (!size || !consume_if(p, '_')) return nullptr;
            Node* n = make1(p, K_BitInt, size);
            if (n) n->r = sgn;
            return n;
        }
        case 'i': p->first += 2; return make_name(p, "char32_t");
        case 's': p->first += 2; return make_name(p, "char16_t");
        case 'u': p->first += 2; return make_name(p, "char8_t");
        case 'a': p->first += 2; return make_name(p, "auto");
        case 'c': p->first += 2; return make_name(p, "decltype(auto)");
        case 'n': p->first += 2; return make_name(p, "std::nullptr_t");
        case 't':
        case 'T': result = parse_decltype(p); break;
        case 'v': result = parse_vector_type(p); break;
        case 'p': {
            p->first += 2;
            Node* child = parse_type(p);
            if (!child) return nullptr;
            result = make1(p, K_PackExpansion, child);
            break;
        }
        case 'o':
        case 'O':
        case 'w':
        case 'x': result = parse_function_type(p); break;
        default: return nullptr;
        }
        break;
    case 'F': result = parse_function_type(p); break;
    case 'A': result = parse_array_type(p); break;
    case 'M': {
        ++p->first;
        Node* cls = parse_type(p);
        if (!cls) return nullptr;
        Node* mem = parse_type(p);
        if (!mem) return nullptr;
        result = make2(p, K_PtrToMember, cls, mem);
        if (result) result->rhs = mem->rhs;
        break;
    }
    case 'T': {
        char c1 = look(p, 1);
        if (c1 == 's' || c1 == 'u' || c1 == 'e') {
            result = parse_class_enum_type(p);
            break;
        }
        result = parse_template_param(p);
        if (!result) return nullptr;
        if (p->try_template_args && look(p) == 'I') {
            if (!push_sub(p, result)) return nullptr;
            Node* ta = parse_template_args(p);
            if (!ta) return nullptr;
            result = make2(p, K_NameWithTA, result, ta);
        }
        break;
    }
    case 'P': {
        ++p->first;
        Node* ptr = parse_type(p);
        if (!ptr) return nullptr;
        result = make1(p, K_Pointer, ptr);
        if (result) result->rhs = ptr->rhs;
        break;
    }
    case 'R':
    case 'O': {
        ++p->first;
        Node* ref = parse_type(p);
        if (!ref) return nullptr;
        result = make1(p, K_Reference, ref);
        if (result) {
            result->r = c == 'O';
            result->rhs = ref->rhs;
        }
        break;
    }
    case 'C':
    case 'G': {
        ++p->first;
        Node* t = parse_type(p);
        if (!t) return nullptr;
        result = make1(p, K_PostfixQual, t);
        if (result) result->s = cstr(c == 'C' ? " complex" : " imaginary");
        break;
    }
    case 'S': {
        if (look(p, 1) != 't') {
            bool is_subst = false;
            result = parse_unscoped_name(p, nullptr, &is_subst);
            if (!result) return nullptr;
            if (look(p) == 'I' && (!is_subst || p->try_template_args)) {
                if (!is_subst && !push_sub(p, result)) return nullptr;
                Node* ta = parse_template_args(p);
                if (!ta) return nullptr;
                result = make2(p, K_NameWithTA, result, ta);
            } else if (is_subst) {
                return result;
            }
            break;
        }
        result = parse_class_enum_type(p);
        break;
    }
    default: {
        if (const char* b = builtin_type(c)) {
            ++p->first;
            return make_name(p, b);
        }
        result = parse_class_enum_type(p);
        break;
    }
    }
    if (result && !push_sub(p, result)) return nullptr;
    return result;
}

static bool resolve_forward_refs(Parser* p, NameState* st) {
    for (u32 i = st->fwd_begin; i < p->fwd.n; ++i) {
        Node* f = p->fwd.items[i];
        if (p->nlevels == 0 || !p->levels[0] || f->num >= p->levels[0]->n) return true;
        f->a = p->levels[0]->items[f->num];
    }
    p->fwd.n = st->fwd_begin;
    return false;
}

static Node* parse_call_offset_encoding(Parser* p, const char* label) {
    Node* enc = parse_encoding(p);
    if (!enc) return nullptr;
    Node* n = make1(p, K_SpecialName, enc);
    if (n) n->s = cstr(label);
    return n;
}

static bool parse_call_offset(Parser* p) {
    if (consume_if(p, 'h')) return !parse_number(p, true).n || !consume_if(p, '_');
    if (consume_if(p, 'v'))
        return !parse_number(p, true).n || !consume_if(p, '_') || !parse_number(p, true).n || !consume_if(p, '_');
    return true;
}

static Node* special(Parser* p, const char* label, Node* child) {
    if (!child) return nullptr;
    Node* n = make1(p, K_SpecialName, child);
    if (n) n->s = cstr(label);
    return n;
}

static Node* parse_special_name(Parser* p) {
    if (look(p) == 'T') {
        switch (look(p, 1)) {
        case 'A': p->first += 2; return special(p, "template parameter object for ", parse_template_arg(p));
        case 'V': p->first += 2; return special(p, "vtable for ", parse_type(p));
        case 'T': p->first += 2; return special(p, "VTT for ", parse_type(p));
        case 'I': p->first += 2; return special(p, "typeinfo for ", parse_type(p));
        case 'S': p->first += 2; return special(p, "typeinfo name for ", parse_type(p));
        case 'c':
            p->first += 2;
            if (parse_call_offset(p) || parse_call_offset(p)) return nullptr;
            return parse_call_offset_encoding(p, "covariant return thunk to ");
        case 'C': {
            p->first += 2;
            Node* first_t = parse_type(p);
            if (!first_t) return nullptr;
            if (!parse_number(p, true).n || !consume_if(p, '_')) return nullptr;
            Node* second_t = parse_type(p);
            if (!second_t) return nullptr;
            return make2(p, K_CtorVtable, second_t, first_t);
        }
        case 'W': p->first += 2; return special(p, "thread-local wrapper routine for ", parse_name(p));
        case 'H': p->first += 2; return special(p, "thread-local initialization routine for ", parse_name(p));
        default: {
            ++p->first;
            bool virt = look(p) == 'v';
            if (parse_call_offset(p)) return nullptr;
            return parse_call_offset_encoding(p, virt ? "virtual thunk to " : "non-virtual thunk to ");
        }
        }
    }
    if (look(p) == 'G') {
        switch (look(p, 1)) {
        case 'V': p->first += 2; return special(p, "guard variable for ", parse_name(p));
        case 'R': {
            p->first += 2;
            Node* name = parse_name(p);
            if (!name) return nullptr;
            u64 count;
            bool parsed = !parse_seq_id(p, &count);
            if (!consume_if(p, '_') && parsed) return nullptr;
            return special(p, "reference temporary for ", name);
        }
        case 'I': {
            p->first += 2;
            Node* module = nullptr;
            if (parse_module_name_opt(p, &module) || !module) return nullptr;
            return special(p, "initializer for module ", module);
        }
        }
    }
    return nullptr;
}

static Node* parse_encoding(Parser* p, bool params) {
    Depth dg(p);
    if (!dg.ok) return nullptr;
    SaveTemplateParams save(p);
    if (look(p) == 'G' || look(p) == 'T') return parse_special_name(p);
    auto is_end = [&]() { return left(p) == 0 || look(p) == 'E' || look(p) == '.' || look(p) == '_'; };

    NameState st = {};
    st.fwd_begin = p->fwd.n;
    Node* name = parse_name(p, &st);
    if (!name) return nullptr;
    if (resolve_forward_refs(p, &st)) return nullptr;
    if (is_end()) return name;
    if (!params) {
        p->first = p->last;
        return name;
    }
    Node* attrs = nullptr;
    if (consume_if(p, "Ua9enable_ifI")) {
        attrs = parse_expr_list(p, 'E', K_EnableIf, nullptr, parse_template_arg);
        if (!attrs) return nullptr;
    }
    Node* ret = nullptr;
    if (!st.ctor_dtor_conversion && st.ends_with_template_args) {
        ret = parse_type(p);
        if (!ret) return nullptr;
    }
    Node** pv = nullptr;
    u32 np = 0;
    if (!consume_if(p, 'v')) {
        u32 begin = p->nnames;
        do {
            if (p->fail) return nullptr;
            Node* ty = parse_type(p);
            if (!ty) return nullptr;
            if (st.explicit_object_param && begin == p->nnames) {
                ty = make1(p, K_ExplicitObjectParam, ty);
                if (!ty) return nullptr;
            }
            if (!push_name(p, ty)) return nullptr;
        } while (!is_end() && look(p) != 'Q');
        pv = pop_names(p, begin, &np);
    }
    Node* requires_ = nullptr;
    if (consume_if(p, 'Q')) {
        requires_ = parse_constraint_expr(p);
        if (!requires_) return nullptr;
    }
    Node* f = make2(p, K_FunctionEncoding, ret, name);
    if (!f) return nullptr;
    f->v = pv;
    f->nv = np;
    f->c = attrs;
    f->d = requires_;
    f->q = st.cv;
    f->r = st.ref;
    f->rhs = f->fn = C_Yes;
    return f;
}

static Node* parse_top(Parser* p, bool params) {
    if (consume_if(p, "_Z") || consume_if(p, "__Z")) {
        Node* enc = parse_encoding(p, params);
        if (!enc) return nullptr;
        if (look(p) == '.') {
            Node* d = make1(p, K_DotSuffix, enc);
            if (!d) return nullptr;
            d->s = str(p->first, left(p));
            p->first = p->last;
            enc = d;
        }
        return left(p) == 0 && !p->fail ? enc : nullptr;
    }
    if (consume_if(p, "___Z") || consume_if(p, "____Z")) {
        Node* enc = parse_encoding(p, params);
        if (!enc || !consume_if(p, "_block_invoke")) return nullptr;
        bool need_number = consume_if(p, '_');
        if (!parse_number(p).n && need_number) return nullptr;
        if (look(p) == '.') p->first = p->last;
        if (left(p) != 0 || p->fail) return nullptr;
        return special(p, "invocation function for block in ", enc);
    }
    return nullptr;
}

// ---- printer ---------------------------------------------------------------------------------------------

struct Printer {
    DemOut* o;
    u32 pack_idx, pack_max;
    u32 depth;
    u32 steps;
    bool fail;
    uintptr_t stack_base;
};

constexpr u32 NO_PACK = 0xFFFFFFFFu;

static void put(Printer* pr, const char* s) { dem_puts(pr->o, s); }
static void put(Printer* pr, Str s) { dem_putn(pr->o, s.p, s.n); }
static void putc_(Printer* pr, char c) { dem_putc(pr->o, c); }
static void print_open(Printer* pr, char c = '(') { putc_(pr, c); }
static void print_close(Printer* pr, char c = ')') { putc_(pr, c); }

static void print_left(Printer* pr, const Node* n);
static void print_right(Printer* pr, const Node* n);
static void print(Printer* pr, const Node* n) {
    print_left(pr, n);
    if (n->rhs != C_No) print_right(pr, n);
}

static void init_pack(Printer* pr, const Node* pack) {
    if (pr->pack_max == NO_PACK) {
        pr->pack_max = pack->nv;
        pr->pack_idx = 0;
    }
}

static bool has_rhs(Printer* pr, const Node* n);
static bool has_array(Printer* pr, const Node* n);
static bool has_function(Printer* pr, const Node* n);

static bool slow_rhs(Printer* pr, const Node* n) {
    switch (n->kind) {
    case K_Pointer:
    case K_Reference:
    case K_QualType: return has_rhs(pr, n->a);
    case K_PtrToMember: return has_rhs(pr, n->b);
    case K_ParameterPack: init_pack(pr, n); return pr->pack_idx < n->nv && has_rhs(pr, n->v[pr->pack_idx]);
    case K_ForwardRef: {
        if (n->printing || !n->a) return false;
        ((Node*)n)->printing = true;
        bool r = has_rhs(pr, n->a);
        ((Node*)n)->printing = false;
        return r;
    }
    default: return false;
    }
}
static bool has_rhs(Printer* pr, const Node* n) { return n->rhs != C_Unknown ? n->rhs == C_Yes : slow_rhs(pr, n); }

static bool slow_array(Printer* pr, const Node* n) {
    switch (n->kind) {
    case K_QualType: return has_array(pr, n->a);
    case K_ParameterPack: init_pack(pr, n); return pr->pack_idx < n->nv && has_array(pr, n->v[pr->pack_idx]);
    case K_ForwardRef: {
        if (n->printing || !n->a) return false;
        ((Node*)n)->printing = true;
        bool r = has_array(pr, n->a);
        ((Node*)n)->printing = false;
        return r;
    }
    default: return false;
    }
}
static bool has_array(Printer* pr, const Node* n) { return n->arr != C_Unknown ? n->arr == C_Yes : slow_array(pr, n); }

static bool slow_function(Printer* pr, const Node* n) {
    switch (n->kind) {
    case K_QualType: return has_function(pr, n->a);
    case K_ParameterPack: init_pack(pr, n); return pr->pack_idx < n->nv && has_function(pr, n->v[pr->pack_idx]);
    case K_ForwardRef: {
        if (n->printing || !n->a) return false;
        ((Node*)n)->printing = true;
        bool r = has_function(pr, n->a);
        ((Node*)n)->printing = false;
        return r;
    }
    default: return false;
    }
}
static bool has_function(Printer* pr, const Node* n) { return n->fn != C_Unknown ? n->fn == C_Yes : slow_function(pr, n); }

static const Node* syntax_node(Printer* pr, const Node* n) {
    if (n->kind == K_ForwardRef) {
        if (n->printing || !n->a) return n;
        ((Node*)n)->printing = true;
        const Node* r = syntax_node(pr, n->a);
        ((Node*)n)->printing = false;
        return r;
    }
    if (n->kind == K_ParameterPack) {
        init_pack(pr, n);
        if (pr->pack_idx < n->nv) return syntax_node(pr, n->v[pr->pack_idx]);
    }
    return n;
}

static Str base_name(const Node* n) {
    for (u32 guard = 0; n && guard < 256; ++guard) {
        switch (n->kind) {
        case K_Name: return n->s;
        case K_Nested:
        case K_Qualified:
        case K_ModuleEntity:
        case K_MemberLikeFriend: n = n->b; break;
        case K_NameWithTA:
        case K_AbiTag:
        case K_GlobalQualified: n = n->a; break;
        case K_SpecialSub:
        case K_ExpandedSpecialSub: {
            static const char* names[] = { "allocator", "basic_string", "basic_string", "basic_istream",
                                           "basic_ostream", "basic_iostream" };
            Str s = cstr(names[n->q]);
            if (n->kind == K_SpecialSub && n->q >= SS_STRING) {
                s.p += 6;
                s.n -= 6;
            }
            return s;
        }
        default: return str("", 0);
        }
    }
    return str("", 0);
}

static void print_quals(Printer* pr, u8 q) {
    if (q & Q_CONST) put(pr, " const");
    if (q & Q_VOLATILE) put(pr, " volatile");
    if (q & Q_RESTRICT) put(pr, " restrict");
}

static void print_as_operand(Printer* pr, const Node* n, Prec p = P_Default, bool strictly_worse = false) {
    bool paren = (u32)n->prec >= (u32)p + (u32)strictly_worse;
    if (paren) print_open(pr);
    print(pr, n);
    if (paren) print_close(pr);
}

static void print_with_comma(Printer* pr, Node* const* v, u32 n) {
    bool first = true;
    for (u32 i = 0; i < n && !pr->fail; ++i) {
        u32 before = pr->o->len;
        if (!first) put(pr, ", ");
        u32 after = pr->o->len;
        print_as_operand(pr, v[i], P_Comma);
        if (after == pr->o->len && !pr->o->overflow) {
            pr->o->len = before;
            continue;
        }
        first = false;
    }
}

static void print_pack_expansion(Printer* pr, const Node* child) {
    u32 save_idx = pr->pack_idx, save_max = pr->pack_max;
    pr->pack_idx = NO_PACK;
    pr->pack_max = NO_PACK;
    u32 start = pr->o->len;
    print(pr, child);
    if (pr->pack_max == NO_PACK) {
        put(pr, "...");
    } else if (pr->pack_max == 0) {
        if (!pr->o->overflow) pr->o->len = start;
    } else {
        for (u32 i = 1, e = pr->pack_max; i < e && !pr->fail && !pr->o->overflow; ++i) {
            put(pr, ", ");
            pr->pack_idx = i;
            print(pr, child);
        }
    }
    pr->pack_idx = save_idx;
    pr->pack_max = save_max;
}

static void print_float(Printer* pr, const Node* n) {
    u32 len = n->r == 0 ? 8 : 16;
    if (n->s.n < len) return;
    u8 bytes[8];
    for (u32 i = 0; i < len / 2; ++i) {
        auto hex = [](char c) { return (u32)(c <= '9' ? c - '0' : c - 'a' + 10); };
        bytes[len / 2 - 1 - i] = (u8)((hex(n->s.p[2 * i]) << 4) | hex(n->s.p[2 * i + 1]));
    }
    char buf[64];
    int k;
    if (n->r == 0) {
        float f;
        memcpy(&f, bytes, 4);
        k = snprintf(buf, sizeof(buf), "%af", (double)f);
    } else {
        double d;
        memcpy(&d, bytes, 8);
        if (n->r == 1) k = snprintf(buf, sizeof(buf), "%a", d);
        else k = snprintf(buf, sizeof(buf), "%LaL", (long double)d);
    }
    if (k > 0) dem_putn(pr->o, buf, (u64)k < sizeof(buf) ? (u64)k : sizeof(buf) - 1);
}

static void print_closure_declarator(Printer* pr, const Node* n) {
    if (n->nv) {
        put(pr, "<");
        print_with_comma(pr, n->v, n->nv);
        put(pr, ">");
    }
    if (n->a) {
        put(pr, " requires ");
        print(pr, n->a);
        put(pr, " ");
    }
    print_open(pr);
    print_with_comma(pr, n->w, n->nw);
    print_close(pr);
    if (n->b) {
        put(pr, " requires ");
        print(pr, n->b);
    }
}

// Collapses references to references: && + && stays &&, anything else becomes &.
static const Node* collapse_ref(Printer* pr, const Node* n, u8* kind) {
    *kind = n->r;
    const Node* cur = n->a;
    for (u32 guard = 0; guard < 256; ++guard) {
        const Node* sn = syntax_node(pr, cur);
        if (sn->kind != K_Reference) return cur;
        cur = sn->a;
        if (sn->r < *kind) *kind = sn->r;
    }
    return nullptr;
}

static void print_left(Printer* pr, const Node* n) {
    if (pr->fail || pr->o->overflow) return;
    if (++pr->steps > DEM_MAX_STEPS || pr->depth >= MAX_PRINT_DEPTH || !dem_stack_ok(pr->stack_base)) {
        pr->fail = true;
        return;
    }
    ++pr->depth;
    switch (n->kind) {
    case K_Name: put(pr, n->s); break;
    case K_Nested:
    case K_Qualified:
        print(pr, n->a);
        put(pr, "::");
        print(pr, n->b);
        break;
    case K_GlobalQualified:
        put(pr, "::");
        print(pr, n->a);
        break;
    case K_Local:
        print(pr, n->a);
        put(pr, "::");
        print(pr, n->b);
        break;
    case K_TemplateArgs: {
        put(pr, "<");
        print_with_comma(pr, n->v, n->nv);
        put(pr, ">");
        break;
    }
    case K_NameWithTA:
        print(pr, n->a);
        print(pr, n->b);
        break;
    case K_SpecialName:
        put(pr, n->s);
        print(pr, n->a);
        break;
    case K_CtorVtable:
        put(pr, "construction vtable for ");
        print(pr, n->a);
        put(pr, "-in-");
        print(pr, n->b);
        break;
    case K_CtorDtor:
        if (n->r) put(pr, "~");
        put(pr, base_name(n->a));
        break;
    case K_SpecialSub:
        put(pr, "std::");
        put(pr, base_name(n));
        break;
    case K_ExpandedSpecialSub:
        put(pr, "std::");
        put(pr, base_name(n));
        if (n->q >= SS_STRING) {
            put(pr, "<char, std::char_traits<char>");
            if (n->q == SS_STRING) put(pr, ", std::allocator<char>");
            put(pr, ">");
        }
        break;
    case K_FunctionEncoding:
        if (n->a) {
            print_left(pr, n->a);
            if (!has_rhs(pr, n->a)) put(pr, " ");
        }
        print(pr, n->b);
        break;
    case K_FunctionType:
        print_left(pr, n->a);
        put(pr, " ");
        break;
    case K_Pointer: {
        const Node* pt = n->a;
        print_left(pr, pt);
        bool arr = has_array(pr, pt);
        if (arr) put(pr, " ");
        if (arr || has_function(pr, pt)) put(pr, "(");
        put(pr, "*");
        break;
    }
    case K_Reference: {
        if (n->printing) break;
        ((Node*)n)->printing = true;
        u8 kind;
        const Node* c = collapse_ref(pr, n, &kind);
        if (c) {
            print_left(pr, c);
            bool arr = has_array(pr, c);
            if (arr) put(pr, " ");
            if (arr || has_function(pr, c)) put(pr, "(");
            put(pr, kind == 0 ? "&" : "&&");
        } else {
            pr->fail = true;
        }
        ((Node*)n)->printing = false;
        break;
    }
    case K_PtrToMember:
        print_left(pr, n->b);
        if (has_array(pr, n->b) || has_function(pr, n->b)) put(pr, "(");
        else put(pr, " ");
        print(pr, n->a);
        put(pr, "::*");
        break;
    case K_Array: print_left(pr, n->a); break;
    case K_QualType:
        print_left(pr, n->a);
        print_quals(pr, n->q);
        break;
    case K_VendorExtQual:
        print(pr, n->a);
        put(pr, " ");
        put(pr, n->s);
        if (n->b) print(pr, n->b);
        break;
    case K_PostfixQual:
        print_left(pr, n->a);
        put(pr, n->s);
        break;
    case K_Elaborated:
        put(pr, n->s);
        put(pr, " ");
        print(pr, n->a);
        break;
    case K_AbiTag:
        print_left(pr, n->a);
        put(pr, "[abi:");
        put(pr, n->s);
        put(pr, "]");
        break;
    case K_Vector:
        print(pr, n->a);
        put(pr, " vector[");
        if (n->b) print(pr, n->b);
        put(pr, "]");
        break;
    case K_PixelVector:
        put(pr, "pixel vector[");
        print(pr, n->b);
        put(pr, "]");
        break;
    case K_BinaryFP:
        put(pr, "_Float");
        print(pr, n->a);
        break;
    case K_BitInt:
        if (!n->r) put(pr, "unsigned ");
        put(pr, "_BitInt");
        print_open(pr);
        print(pr, n->a);
        print_close(pr);
        break;
    case K_Transformed:
        put(pr, n->s);
        put(pr, "(");
        print(pr, n->a);
        put(pr, ")");
        break;
    case K_ConversionOp:
        put(pr, "operator ");
        print(pr, n->a);
        break;
    case K_LiteralOp:
        put(pr, "operator\"\" ");
        print(pr, n->a);
        break;
    case K_UnnamedType:
        put(pr, "'unnamed");
        put(pr, n->s);
        put(pr, "'");
        break;
    case K_Closure:
        put(pr, "'lambda");
        put(pr, n->s);
        put(pr, "'");
        print_closure_declarator(pr, n);
        break;
    case K_StructuredBinding:
        put(pr, "[");
        print_with_comma(pr, n->v, n->nv);
        put(pr, "]");
        break;
    case K_ModuleName:
        if (n->a) print(pr, n->a);
        if (n->a || n->r) putc_(pr, n->r ? ':' : '.');
        print(pr, n->b);
        break;
    case K_ModuleEntity:
        print(pr, n->b);
        put(pr, "@");
        print(pr, n->a);
        break;
    case K_MemberLikeFriend:
        print(pr, n->a);
        put(pr, "::friend ");
        print(pr, n->b);
        break;
    case K_DotSuffix:
        print(pr, n->a);
        put(pr, " (");
        put(pr, n->s);
        put(pr, ")");
        break;
    case K_ParameterPack:
        init_pack(pr, n);
        if (pr->pack_idx < n->nv) print_left(pr, n->v[pr->pack_idx]);
        break;
    case K_TemplateArgPack: print_with_comma(pr, n->v, n->nv); break;
    case K_PackExpansion: print_pack_expansion(pr, n->a); break;
    case K_ForwardRef:
        if (n->printing || !n->a) break;
        ((Node*)n)->printing = true;
        print_left(pr, n->a);
        ((Node*)n)->printing = false;
        break;
    case K_SyntheticParam:
        put(pr, n->r == 0 ? "$T" : n->r == 1 ? "$N" : "$TT");
        if (n->num > 0) dem_putu(pr->o, n->num - 1);
        break;
    case K_TypeParamDecl: put(pr, "typename "); break;
    case K_NonTypeParamDecl:
        print_left(pr, n->b);
        if (!has_rhs(pr, n->b)) put(pr, " ");
        break;
    case K_TemplateParamDecl: {
        put(pr, "template<");
        print_with_comma(pr, n->v, n->nv);
        put(pr, "> typename ");
        break;
    }
    case K_ParamPackDecl:
        print_left(pr, n->a);
        put(pr, "...");
        break;
    case K_ConstrainedParamDecl:
        print(pr, n->a);
        put(pr, " ");
        break;
    case K_ParamQualifiedArg: print(pr, n->b); break;
    case K_EnableIf:
        put(pr, " [enable_if:");
        print_with_comma(pr, n->v, n->nv);
        put(pr, "]");
        break;
    case K_NoexceptSpec:
        put(pr, "noexcept");
        print_open(pr);
        print(pr, n->a);
        print_close(pr);
        break;
    case K_DynExceptionSpec:
        put(pr, "throw");
        print_open(pr);
        print_with_comma(pr, n->v, n->nv);
        print_close(pr);
        break;
    case K_ExplicitObjectParam:
        put(pr, "this ");
        print(pr, n->a);
        break;
    case K_DtorName:
        put(pr, "~");
        print_left(pr, n->a);
        break;
    case K_Binary: {
        // '>' and '>>' are always parenthesized (they could close a template argument list).
        bool paren_all = str_eq(n->s, ">") || str_eq(n->s, ">>");
        if (paren_all) print_open(pr);
        bool assign = n->prec == P_Assign;
        print_as_operand(pr, n->a, assign ? P_OrIf : n->prec, !assign);
        if (!str_eq(n->s, ",")) put(pr, " ");
        put(pr, n->s);
        put(pr, " ");
        print_as_operand(pr, n->b, n->prec, assign);
        if (paren_all) print_close(pr);
        break;
    }
    case K_Prefix:
        put(pr, n->s);
        print_as_operand(pr, n->a, n->prec);
        break;
    case K_Postfix:
        print_as_operand(pr, n->a, n->prec, true);
        put(pr, n->s);
        break;
    case K_ArraySubscript:
        print_as_operand(pr, n->a, n->prec);
        print_open(pr, '[');
        print_as_operand(pr, n->b);
        print_close(pr, ']');
        break;
    case K_Member:
        print_as_operand(pr, n->a, n->prec, true);
        put(pr, n->s);
        print_as_operand(pr, n->b, n->prec, false);
        break;
    case K_New:
        if (n->r & 1) put(pr, "::");
        put(pr, "new");
        if (n->r & 2) put(pr, "[]");
        if (n->nv) {
            print_open(pr);
            print_with_comma(pr, n->v, n->nv);
            print_close(pr);
        }
        put(pr, " ");
        print(pr, n->a);
        if (n->nw) {
            print_open(pr);
            print_with_comma(pr, n->w, n->nw);
            print_close(pr);
        }
        break;
    case K_Delete:
        if (n->r & 1) put(pr, "::");
        put(pr, "delete");
        if (n->r & 2) put(pr, "[]");
        put(pr, " ");
        print(pr, n->a);
        break;
    case K_Call:
        if (n->r) print_open(pr);
        print(pr, n->a);
        if (n->r) print_close(pr);
        print_open(pr);
        print_with_comma(pr, n->v, n->nv);
        print_close(pr);
        break;
    case K_ConversionExpr:
        print_open(pr);
        print(pr, n->a);
        print_close(pr);
        print_open(pr);
        print_with_comma(pr, n->v, n->nv);
        print_close(pr);
        break;
    case K_PtrMemConversion:
        print_open(pr);
        print(pr, n->a);
        print_close(pr);
        print_open(pr);
        print(pr, n->b);
        print_close(pr);
        break;
    case K_Conditional:
        print_as_operand(pr, n->a);
        put(pr, " ? ");
        print_as_operand(pr, n->b);
        put(pr, " : ");
        print_as_operand(pr, n->c, P_Assign, true);
        break;
    case K_Cast: {
        put(pr, n->s);
        put(pr, "<");
        print_left(pr, n->a);
        put(pr, ">");
        print_open(pr);
        print_as_operand(pr, n->b);
        print_close(pr);
        break;
    }
    case K_Enclosing:
        put(pr, n->s);
        print_open(pr);
        print(pr, n->a);
        print_close(pr);
        break;
    case K_SizeofPack:
        put(pr, "sizeof...(");
        print_pack_expansion(pr, n->a);
        put(pr, ")");
        break;
    case K_Throw:
        put(pr, "throw ");
        print(pr, n->a);
        break;
    case K_IntLit:
        if (n->s.n > 3) {
            print_open(pr);
            put(pr, n->s);
            print_close(pr);
        }
        if (n->t.n && n->t.p[0] == 'n') {
            putc_(pr, '-');
            dem_putn(pr->o, n->t.p + 1, n->t.n - 1);
        } else {
            put(pr, n->t);
        }
        if (n->s.n <= 3) put(pr, n->s);
        break;
    case K_FloatLit: print_float(pr, n); break;
    case K_Bool: put(pr, n->r ? "true" : "false"); break;
    case K_StringLit:
        put(pr, "\"<");
        print(pr, n->a);
        put(pr, ">\"");
        break;
    case K_LambdaExpr:
        put(pr, "[]");
        if (n->a->kind == K_Closure) print_closure_declarator(pr, n->a);
        put(pr, "{...}");
        break;
    case K_EnumLit:
        print_open(pr);
        print(pr, n->a);
        print_close(pr);
        if (n->s.n && n->s.p[0] == 'n') {
            putc_(pr, '-');
            dem_putn(pr->o, n->s.p + 1, n->s.n - 1);
        } else {
            put(pr, n->s);
        }
        break;
    case K_FunctionParam:
        put(pr, "fp");
        put(pr, n->s);
        break;
    case K_InitList:
        if (n->a) print(pr, n->a);
        putc_(pr, '{');
        print_with_comma(pr, n->v, n->nv);
        putc_(pr, '}');
        break;
    case K_Braced:
        if (n->r) {
            putc_(pr, '[');
            print(pr, n->a);
            putc_(pr, ']');
        } else {
            putc_(pr, '.');
            print(pr, n->a);
        }
        if (n->b->kind != K_Braced && n->b->kind != K_BracedRange) put(pr, " = ");
        print(pr, n->b);
        break;
    case K_BracedRange:
        putc_(pr, '[');
        print(pr, n->a);
        put(pr, " ... ");
        print(pr, n->b);
        putc_(pr, ']');
        if (n->c->kind != K_Braced && n->c->kind != K_BracedRange) put(pr, " = ");
        print(pr, n->c);
        break;
    case K_Fold: {
        auto print_pack = [&]() {
            print_open(pr);
            print_pack_expansion(pr, n->a);
            print_close(pr);
        };
        bool left_fold = n->r != 0;
        print_open(pr);
        if (!left_fold || n->b) {
            if (left_fold) print_as_operand(pr, n->b, P_Cast, true);
            else print_pack();
            put(pr, " ");
            put(pr, n->s);
            put(pr, " ");
        }
        put(pr, "...");
        if (left_fold || n->b) {
            put(pr, " ");
            put(pr, n->s);
            put(pr, " ");
            if (left_fold) print_pack();
            else print_as_operand(pr, n->b, P_Cast, true);
        }
        print_close(pr);
        break;
    }
    case K_NodeArray: print_with_comma(pr, n->v, n->nv); break;
    case K_RequiresExpr:
        put(pr, "requires");
        if (n->nv) {
            put(pr, " ");
            print_open(pr);
            print_with_comma(pr, n->v, n->nv);
            print_close(pr);
        }
        put(pr, " ");
        print_open(pr, '{');
        for (u32 i = 0; i < n->nw; ++i) print(pr, n->w[i]);
        put(pr, " ");
        print_close(pr, '}');
        break;
    case K_ExprRequirement:
        put(pr, " ");
        if (n->r || n->b) print_open(pr, '{');
        print(pr, n->a);
        if (n->r || n->b) print_close(pr, '}');
        if (n->r) put(pr, " noexcept");
        if (n->b) {
            put(pr, " -> ");
            print(pr, n->b);
        }
        put(pr, ";");
        break;
    case K_TypeRequirement:
        put(pr, " typename ");
        print(pr, n->a);
        put(pr, ";");
        break;
    case K_NestedRequirement:
        put(pr, " requires ");
        print(pr, n->a);
        put(pr, ";");
        break;
    case K_Subobject:
        print(pr, n->b);
        put(pr, ".<");
        print(pr, n->a);
        put(pr, " at offset ");
        if (!n->s.n) put(pr, "0");
        else if (n->s.p[0] == 'n') {
            put(pr, "-");
            dem_putn(pr->o, n->s.p + 1, n->s.n - 1);
        } else put(pr, n->s);
        put(pr, ">");
        break;
    }
    --pr->depth;
}

static void print_right(Printer* pr, const Node* n) {
    if (pr->fail || pr->o->overflow) return;
    if (++pr->steps > DEM_MAX_STEPS || pr->depth >= MAX_PRINT_DEPTH || !dem_stack_ok(pr->stack_base)) {
        pr->fail = true;
        return;
    }
    ++pr->depth;
    switch (n->kind) {
    case K_FunctionEncoding:
        print_open(pr);
        print_with_comma(pr, n->v, n->nv);
        print_close(pr);
        if (n->a) print_right(pr, n->a);
        print_quals(pr, n->q);
        if (n->r == REF_LVALUE) put(pr, " &");
        else if (n->r == REF_RVALUE) put(pr, " &&");
        if (n->c) print(pr, n->c);
        if (n->d) {
            put(pr, " requires ");
            print(pr, n->d);
        }
        break;
    case K_FunctionType:
        print_open(pr);
        print_with_comma(pr, n->v, n->nv);
        print_close(pr);
        print_right(pr, n->a);
        print_quals(pr, n->q);
        if (n->r == REF_LVALUE) put(pr, " &");
        else if (n->r == REF_RVALUE) put(pr, " &&");
        if (n->b) {
            putc_(pr, ' ');
            print(pr, n->b);
        }
        break;
    case K_Pointer:
        if (has_array(pr, n->a) || has_function(pr, n->a)) put(pr, ")");
        print_right(pr, n->a);
        break;
    case K_Reference: {
        if (n->printing) break;
        ((Node*)n)->printing = true;
        u8 kind;
        const Node* c = collapse_ref(pr, n, &kind);
        if (c) {
            if (has_array(pr, c) || has_function(pr, c)) put(pr, ")");
            print_right(pr, c);
        }
        ((Node*)n)->printing = false;
        break;
    }
    case K_PtrToMember:
        if (has_array(pr, n->b) || has_function(pr, n->b)) put(pr, ")");
        print_right(pr, n->b);
        break;
    case K_Array:
        if (dem_back(pr->o) != ']') put(pr, " ");
        put(pr, "[");
        if (n->b) print(pr, n->b);
        put(pr, "]");
        print_right(pr, n->a);
        break;
    case K_QualType: print_right(pr, n->a); break;
    case K_PostfixQual: break;
    case K_ParameterPack:
        init_pack(pr, n);
        if (pr->pack_idx < n->nv) print_right(pr, n->v[pr->pack_idx]);
        break;
    case K_ForwardRef:
        if (n->printing || !n->a) break;
        ((Node*)n)->printing = true;
        print_right(pr, n->a);
        ((Node*)n)->printing = false;
        break;
    case K_TypeParamDecl:
    case K_ConstrainedParamDecl: print(pr, n->kind == K_TypeParamDecl ? n->a : n->b); break;
    case K_NonTypeParamDecl:
        print(pr, n->a);
        print_right(pr, n->b);
        break;
    case K_TemplateParamDecl:
        print(pr, n->a);
        if (n->b) {
            put(pr, " requires ");
            print(pr, n->b);
        }
        break;
    case K_ParamPackDecl: print_right(pr, n->a); break;
    default: break;
    }
    --pr->depth;
}

}  // namespace

bool dem_itanium(const char* s, u32 len, DemOut* out, u32 flags, Arena* scratch, u8* work) {
    Parser p = {};
    p.first = s;
    p.last = s + len;
    p.arena = scratch;
    p.try_template_args = true;
    p.lambda_level = 0xFFFFFFFFu;
    p.stack_base = dem_stack_pos();
    static_assert(STACK_CAP * sizeof(Node*) <= DEM_WORK_SIZE, "pending-node stack lives in the workspace");
    p.names = (Node**)work;
    Node* root = parse_top(&p, !(flags & DEM_NAME_ONLY));
    if (!root || p.fail) return false;

    Printer pr = {};
    pr.o = out;
    pr.pack_idx = NO_PACK;
    pr.pack_max = NO_PACK;
    pr.stack_base = dem_stack_pos();
    print(&pr, root);
    return !pr.fail && !out->overflow;
}
