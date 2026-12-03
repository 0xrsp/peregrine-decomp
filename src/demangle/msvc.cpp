// MSVC C++ demangler (`?...`, `??@md5@`, `.?AV...` RTTI type names). Structure and output follow LLVM's
// MicrosoftDemangle (llvm-undname is the ground truth in the tests): the name is parsed into nodes in scratch memory
// with the two back-reference tables (names, function parameter types), then printed with pre / post parts.
#include "demangle/internal.h"
#include <string.h>

namespace {

constexpr u32 MAX_DEPTH = 128;
constexpr u32 RENDER_CAP = 64 * 1024;       // internal renders (back-referenced template names, local scopes)

struct Str {
    const char* p;
    u32 n;
};

enum Q : u8 {
    Q_NONE = 0, Q_CONST = 1, Q_VOLATILE = 2, Q_FAR = 4, Q_HUGE = 8, Q_UNALIGNED = 0x10, Q_RESTRICT = 0x20,
    Q_POINTER64 = 0x40
};

enum FuncClass : u32 {
    FC_None = 0, FC_Public = 1 << 0, FC_Protected = 1 << 1, FC_Private = 1 << 2, FC_Global = 1 << 3,
    FC_Static = 1 << 4, FC_Virtual = 1 << 5, FC_Far = 1 << 6, FC_ExternC = 1 << 7, FC_NoParameterList = 1 << 8,
    FC_VirtualThisAdjust = 1 << 9, FC_VirtualThisAdjustEx = 1 << 10, FC_StaticThisAdjust = 1 << 11,
};

enum CallConv : u8 {
    CC_None, CC_Cdecl, CC_Pascal, CC_Thiscall, CC_Stdcall, CC_Fastcall, CC_Clrcall, CC_Eabi, CC_Vectorcall,
    CC_Regcall, CC_Swift, CC_SwiftAsync
};

enum Prim : u8 {
    PR_Void, PR_Bool, PR_Char, PR_Schar, PR_Uchar, PR_Char8, PR_Char16, PR_Char32, PR_Short, PR_Ushort, PR_Int,
    PR_Uint, PR_Long, PR_Ulong, PR_Int64, PR_Uint64, PR_Wchar, PR_Float, PR_Double, PR_Ldouble, PR_Nullptr, PR_Auto,
    PR_DecltypeAuto
};

static const char* const s_prim_names[] = {
    "void", "bool", "char", "signed char", "unsigned char", "char8_t", "char16_t", "char32_t", "short",
    "unsigned short", "int", "unsigned int", "long", "unsigned long", "__int64", "unsigned __int64", "wchar_t",
    "float", "double", "long double", "std::nullptr_t", "auto", "decltype(auto)",
};

enum Affinity : u8 { AF_None, AF_Pointer, AF_Reference, AF_RValueReference };
enum Tag : u8 { TAG_Class, TAG_Struct, TAG_Union, TAG_Enum };
enum Storage : u8 { SC_None, SC_PrivateStatic, SC_ProtectedStatic, SC_PublicStatic, SC_Global, SC_FunctionLocalStatic };
enum CharKind : u8 { CH_Char, CH_Char16, CH_Char32, CH_Wchar };
enum RefQ : u8 { RQ_None, RQ_Reference, RQ_RValueReference };

enum OutFlags : u32 {
    OF_Default = 0, OF_NoCallingConvention = 1, OF_NoTagSpecifier = 2, OF_NoAccessSpecifier = 4,
    OF_NoMemberType = 8, OF_NoReturnType = 16, OF_NoVariableType = 32,
};

enum Kind : u8 {
    // types
    K_Primitive, K_FunctionSig, K_Pointer, K_Tag, K_Array, K_Custom,
    // identifiers
    K_NamedId, K_IntrinsicId, K_LiteralOpId, K_LocalStaticGuardId, K_ConversionOpId, K_StructorId,
    K_DynamicStructorId, K_VcallThunkId, K_RttiBaseClassDescriptor,
    // other
    K_NodeArray, K_QualifiedName, K_TemplateParamRef, K_IntegerLiteral,
    // symbols
    K_Md5Symbol, K_SpecialTableSymbol, K_LocalStaticGuardVar, K_StringLiteral, K_VariableSymbol, K_FunctionSymbol,
};

// Field use per kind:
//   Primitive: sub = Prim.  FunctionSig: func_class, cc, quals, refq, a = return type, b = params (NodeArray or
//   null), variadic, noexcept_, thunk (+ off[0] static, off[1] vbptr, off[2] vboffset, off[3] vtordisp).
//   Pointer: sub = Affinity, a = pointee, b = class parent (QualifiedName).  Tag: sub = Tag, a = QualifiedName.
//   Array: a = element type, b = dimensions (NodeArray of IntegerLiteral).  Custom: a = identifier.
//   identifiers: tparams = template parameters (NodeArray or null); NamedId / LiteralOpId: s;
//   IntrinsicId: sub = operator; LocalStaticGuardId: flag = thread, value = scope index; ConversionOpId: a = type;
//   StructorId: a = class identifier, flag = destructor; DynamicStructorId: a = variable, b = name, flag = dtor;
//   VcallThunkId: value; RttiBaseClassDescriptor: off[0..3].
//   NodeArray: nodes / count.  QualifiedName: a = components.  TemplateParamRef: a = symbol, sub = Affinity,
//   nthunk / off[0..2], flag = member pointer.  IntegerLiteral: value, flag = negative.
//   symbols: name = QualifiedName; SpecialTableSymbol: c = target, quals; LocalStaticGuardVar: flag = visible;
//   StringLiteral: s, flag = truncated, sub = CharKind; VariableSymbol: sub = Storage, a = type,
//   synthesized = name made up by the demangler; FunctionSymbol: a = signature.
struct Node {
    Kind kind;
    u8 quals;
    u8 sub;
    u8 cc;
    u8 refq;
    bool flag, variadic, noexcept_, thunk, synthesized;
    u8 nthunk;
    u32 func_class;
    u32 count;
    Node** nodes;
    Node* a;
    Node* b;
    Node* c;
    Node* tparams;
    Node* name;
    Str s;
    u64 value;
    i64 off[4];
};

struct Backrefs {
    Node* names[10];
    u32 nnames;
    Node* params[10];
    u32 nparams;
};

struct Parser {
    const char* p;
    const char* end;
    Arena* arena;
    bool error;
    u32 depth;
    uintptr_t stack_base;
    Backrefs br;
    char* render;           // scratch for internal renders
};

static u32 left(Parser* d) { return (u32)(d->end - d->p); }
static bool empty(Parser* d) { return d->p >= d->end; }
static char front(Parser* d) { return d->p < d->end ? *d->p : 0; }
static bool starts(Parser* d, const char* s) {
    u32 n = (u32)strlen(s);
    return left(d) >= n && memcmp(d->p, s, n) == 0;
}
static bool consume(Parser* d, const char* s) {
    u32 n = (u32)strlen(s);
    if (left(d) < n || memcmp(d->p, s, n) != 0) return false;
    d->p += n;
    return true;
}
static bool consume(Parser* d, char c) {
    if (front(d) != c || empty(d)) return false;
    ++d->p;
    return true;
}
static bool starts_digit(Parser* d) { return !empty(d) && *d->p >= '0' && *d->p <= '9'; }

static Node* make(Parser* d, Kind k) {
    Node* n = dem_new<Node>(d->arena);
    if (!n) {
        d->error = true;
        return nullptr;
    }
    n->kind = k;
    return n;
}

static Str copy_str(Parser* d, const char* s, u32 n) {
    char* c = (char*)dem_alloc(d->arena, n + 1);
    if (!c) {
        d->error = true;
        return { "", 0 };
    }
    memcpy(c, s, n);
    return { c, n };
}

struct Depth {
    Parser* d;
    bool ok;
    explicit Depth(Parser* dd) : d(dd) {
        ok = ++d->depth <= MAX_DEPTH && !d->error && dem_stack_ok(d->stack_base);
        if (!ok) d->error = true;
    }
    ~Depth() { --d->depth; }
};

// Nodes collected in order into a NodeArray.
struct ListBuilder {
    Node* items[64];
    u32 n;
    Node** overflow;
    u32 overflow_cap;
};

static bool lb_push(Parser* d, ListBuilder* lb, Node* n) {
    if (lb->n < 64) {
        lb->items[lb->n++] = n;
        return true;
    }
    u32 idx = lb->n - 64;
    if (idx >= lb->overflow_cap) {
        u32 cap = lb->overflow_cap ? lb->overflow_cap * 2 : 64;
        Node** nv = dem_array<Node*>(d->arena, cap);
        if (!nv) {
            d->error = true;
            return false;
        }
        if (lb->overflow_cap) memcpy(nv, lb->overflow, lb->overflow_cap * sizeof(Node*));
        lb->overflow = nv;
        lb->overflow_cap = cap;
    }
    lb->overflow[idx] = n;
    ++lb->n;
    return true;
}

static Node* lb_finish(Parser* d, ListBuilder* lb) {
    Node* arr = make(d, K_NodeArray);
    if (!arr) return nullptr;
    arr->count = lb->n;
    if (lb->n) {
        arr->nodes = dem_array<Node*>(d->arena, lb->n);
        if (!arr->nodes) {
            d->error = true;
            return nullptr;
        }
        u32 first = lb->n < 64 ? lb->n : 64;
        memcpy(arr->nodes, lb->items, first * sizeof(Node*));
        if (lb->n > 64) memcpy(arr->nodes + 64, lb->overflow, (lb->n - 64) * sizeof(Node*));
    }
    return arr;
}

// ---- printing --------------------------------------------------------------------------------------------

struct Out {
    DemOut* o;
    u32 depth;
    u32 steps;
    bool fail;
    uintptr_t stack_base;
};

static void put(Out* o, const char* s) { dem_puts(o->o, s); }
static void put(Out* o, Str s) { dem_putn(o->o, s.p, s.n); }
static void putc_(Out* o, char c) { dem_putc(o->o, c); }
static char back(Out* o) { return dem_back(o->o); }

static void output(Out* o, const Node* n, u32 flags);
static void output_pre(Out* o, const Node* n, u32 flags);
static void output_post(Out* o, const Node* n, u32 flags);

static bool is_alnum(char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

static void space_if_necessary(Out* o) {
    if (o->o->len == 0) return;
    char c = back(o);
    if (is_alnum(c) || c == '>') putc_(o, ' ');
}

static void output_qualifiers(Out* o, u8 q, bool space_before, bool space_after) {
    if (q == Q_NONE) return;
    u32 pos1 = o->o->len;
    static const u8 masks[3] = { Q_CONST, Q_VOLATILE, Q_RESTRICT };
    static const char* const names[3] = { "const", "volatile", "__restrict" };
    for (u32 i = 0; i < 3; ++i) {
        if (!(q & masks[i])) continue;
        if (space_before) putc_(o, ' ');
        put(o, names[i]);
        space_before = true;
    }
    if (space_after && o->o->len > pos1) putc_(o, ' ');
}

static void output_calling_convention(Out* o, u8 cc) {
    space_if_necessary(o);
    switch (cc) {
    case CC_Cdecl: put(o, "__cdecl"); break;
    case CC_Fastcall: put(o, "__fastcall"); break;
    case CC_Pascal: put(o, "__pascal"); break;
    case CC_Regcall: put(o, "__regcall"); break;
    case CC_Stdcall: put(o, "__stdcall"); break;
    case CC_Thiscall: put(o, "__thiscall"); break;
    case CC_Eabi: put(o, "__eabi"); break;
    case CC_Vectorcall: put(o, "__vectorcall"); break;
    case CC_Clrcall: put(o, "__clrcall"); break;
    case CC_Swift: put(o, "__attribute__((__swiftcall__)) "); break;
    case CC_SwiftAsync: put(o, "__attribute__((__swiftasynccall__)) "); break;
    default: break;
    }
}

static void output_array(Out* o, const Node* arr, u32 flags, const char* sep) {
    if (!arr || arr->count == 0) return;
    if (arr->nodes[0]) output(o, arr->nodes[0], flags);
    for (u32 i = 1; i < arr->count && !o->fail; ++i) {
        put(o, sep);
        output(o, arr->nodes[i], flags);
    }
}

static void output_template_params(Out* o, const Node* id, u32 flags) {
    if (!id->tparams) return;
    putc_(o, '<');
    output_array(o, id->tparams, flags, ", ");
    putc_(o, '>');
}

static const char* const s_intrinsic_names[] = {
    "", "operator new", "operator delete", "operator=", "operator>>", "operator<<", "operator!", "operator==",
    "operator!=", "operator[]", "operator->", "operator++", "operator--", "operator-", "operator+", "operator*",
    "operator&", "operator->*", "operator/", "operator%", "operator<", "operator<=", "operator>", "operator>=",
    "operator,", "operator()", "operator~", "operator^", "operator|", "operator&&", "operator||", "operator*=",
    "operator+=", "operator-=", "operator/=", "operator%=", "operator>>=", "operator<<=", "operator&=",
    "operator|=", "operator^=", "`vbase dtor'", "`vector deleting dtor'", "`default ctor closure'",
    "`scalar deleting dtor'", "`vector ctor iterator'", "`vector dtor iterator'", "`vector vbase ctor iterator'",
    "`virtual displacement map'", "`eh vector ctor iterator'", "`eh vector dtor iterator'",
    "`eh vector vbase ctor iterator'", "`copy ctor closure'", "`local vftable ctor closure'", "operator new[]",
    "operator delete[]", "`managed vector ctor iterator'", "`managed vector dtor iterator'",
    "`EH vector copy ctor iterator'", "`EH vector vbase copy ctor iterator'", "`vector copy ctor iterator'",
    "`vector vbase copy constructor iterator'", "`managed vector vbase copy constructor iterator'",
    "operator co_await", "operator<=>",
};

enum Intrinsic : u8 {
    IF_None, IF_New, IF_Delete, IF_Assign, IF_RightShift, IF_LeftShift, IF_LogicalNot, IF_Equals, IF_NotEquals,
    IF_ArraySubscript, IF_Pointer, IF_Increment, IF_Decrement, IF_Minus, IF_Plus, IF_Dereference, IF_BitwiseAnd,
    IF_MemberPointer, IF_Divide, IF_Modulus, IF_LessThan, IF_LessThanEqual, IF_GreaterThan, IF_GreaterThanEqual,
    IF_Comma, IF_Parens, IF_BitwiseNot, IF_BitwiseXor, IF_BitwiseOr, IF_LogicalAnd, IF_LogicalOr, IF_TimesEqual,
    IF_PlusEqual, IF_MinusEqual, IF_DivEqual, IF_ModEqual, IF_RshEqual, IF_LshEqual, IF_BitwiseAndEqual,
    IF_BitwiseOrEqual, IF_BitwiseXorEqual, IF_VbaseDtor, IF_VecDelDtor, IF_DefaultCtorClosure, IF_ScalarDelDtor,
    IF_VecCtorIter, IF_VecDtorIter, IF_VecVbaseCtorIter, IF_VdispMap, IF_EHVecCtorIter, IF_EHVecDtorIter,
    IF_EHVecVbaseCtorIter, IF_CopyCtorClosure, IF_LocalVftableCtorClosure, IF_ArrayNew, IF_ArrayDelete,
    IF_ManVectorCtorIter, IF_ManVectorDtorIter, IF_EHVectorCopyCtorIter, IF_EHVectorVbaseCopyCtorIter,
    IF_VectorCopyCtorIter, IF_VectorVbaseCopyCtorIter, IF_ManVectorVbaseCopyCtorIter, IF_CoAwait, IF_Spaceship,
};

static void output_signature_pre(Out* o, const Node* f, u32 flags) {
    if (f->thunk) put(o, "[thunk]: ");
    if (!(flags & OF_NoAccessSpecifier)) {
        if (f->func_class & FC_Public) put(o, "public: ");
        if (f->func_class & FC_Protected) put(o, "protected: ");
        if (f->func_class & FC_Private) put(o, "private: ");
    }
    if (!(flags & OF_NoMemberType)) {
        if (!(f->func_class & FC_Global) && (f->func_class & FC_Static)) put(o, "static ");
        if (f->func_class & FC_Virtual) put(o, "virtual ");
        if (f->func_class & FC_ExternC) put(o, "extern \"C\" ");
    }
    if (!(flags & OF_NoReturnType) && f->a) {
        output_pre(o, f->a, flags);
        putc_(o, ' ');
    }
    if (!(flags & OF_NoCallingConvention)) output_calling_convention(o, f->cc);
}

static void output_signature_post(Out* o, const Node* f, u32 flags) {
    if (f->thunk) {
        if (f->func_class & FC_StaticThisAdjust) {
            put(o, "`adjustor{");
            dem_puti(o->o, f->off[0]);
            put(o, "}'");
        } else if (f->func_class & FC_VirtualThisAdjust) {
            if (f->func_class & FC_VirtualThisAdjustEx) {
                put(o, "`vtordispex{");
                dem_puti(o->o, f->off[1]);
                put(o, ", ");
                dem_puti(o->o, f->off[2]);
                put(o, ", ");
                dem_puti(o->o, f->off[3]);
                put(o, ", ");
                dem_puti(o->o, f->off[0]);
                put(o, "}'");
            } else {
                put(o, "`vtordisp{");
                dem_puti(o->o, f->off[3]);
                put(o, ", ");
                dem_puti(o->o, f->off[0]);
                put(o, "}'");
            }
        }
    }
    if (!(f->func_class & FC_NoParameterList)) {
        putc_(o, '(');
        if (f->b) output_array(o, f->b, flags, ", ");
        else put(o, "void");
        if (f->variadic) {
            if (back(o) != '(') put(o, ", ");
            put(o, "...");
        }
        putc_(o, ')');
    }
    if (f->quals & Q_CONST) put(o, " const");
    if (f->quals & Q_VOLATILE) put(o, " volatile");
    if (f->quals & Q_RESTRICT) put(o, " __restrict");
    if (f->quals & Q_UNALIGNED) put(o, " __unaligned");
    if (f->noexcept_) put(o, " noexcept");
    if (f->refq == RQ_Reference) put(o, " &");
    else if (f->refq == RQ_RValueReference) put(o, " &&");
    if (!(flags & OF_NoReturnType) && f->a) output_post(o, f->a, flags);
}

static bool enter(Out* o) {
    if (o->fail || o->o->overflow || o->depth >= 4 * MAX_DEPTH || ++o->steps > DEM_MAX_STEPS ||
        !dem_stack_ok(o->stack_base)) {
        o->fail = true;
        return false;
    }
    ++o->depth;
    return true;
}

static void output_pre(Out* o, const Node* n, u32 flags) {
    if (!enter(o)) return;
    switch (n->kind) {
    case K_Primitive:
        put(o, s_prim_names[n->sub]);
        output_qualifiers(o, n->quals, true, false);
        break;
    case K_FunctionSig: output_signature_pre(o, n, flags); break;
    case K_Pointer: {
        const Node* pt = n->a;
        if (pt->kind == K_FunctionSig) output_signature_pre(o, pt, OF_NoCallingConvention);
        else output_pre(o, pt, flags);
        space_if_necessary(o);
        if (n->quals & Q_UNALIGNED) put(o, "__unaligned ");
        if (pt->kind == K_Array) {
            putc_(o, '(');
        } else if (pt->kind == K_FunctionSig) {
            putc_(o, '(');
            output_calling_convention(o, pt->cc);
            putc_(o, ' ');
        }
        if (n->b) {
            output(o, n->b, flags);
            put(o, "::");
        }
        switch (n->sub) {
        case AF_Pointer: putc_(o, '*'); break;
        case AF_Reference: putc_(o, '&'); break;
        case AF_RValueReference: put(o, "&&"); break;
        default: break;
        }
        output_qualifiers(o, n->quals, false, false);
        break;
    }
    case K_Tag:
        if (!(flags & OF_NoTagSpecifier)) {
            static const char* const tags[] = { "class", "struct", "union", "enum" };
            put(o, tags[n->sub]);
            putc_(o, ' ');
        }
        output(o, n->a, flags);
        output_qualifiers(o, n->quals, true, false);
        break;
    case K_Array:
        output_pre(o, n->a, flags);
        output_qualifiers(o, n->quals, true, false);
        break;
    case K_Custom: output(o, n->a, flags); break;
    default: output(o, n, flags); break;
    }
    --o->depth;
}

static void output_post(Out* o, const Node* n, u32 flags) {
    if (!enter(o)) return;
    switch (n->kind) {
    case K_FunctionSig: output_signature_post(o, n, flags); break;
    case K_Pointer:
        if (n->a->kind == K_Array || n->a->kind == K_FunctionSig) putc_(o, ')');
        output_post(o, n->a, flags);
        break;
    case K_Array: {
        putc_(o, '[');
        const Node* dims = n->b;
        for (u32 i = 0; dims && i < dims->count; ++i) {
            if (i) put(o, "][");
            const Node* lit = dims->nodes[i];
            if (lit->value != 0) output(o, lit, flags);
        }
        putc_(o, ']');
        output_post(o, n->a, flags);
        break;
    }
    default: break;
    }
    --o->depth;
}

static void output(Out* o, const Node* n, u32 flags) {
    if (!enter(o)) return;
    switch (n->kind) {
    case K_Primitive:
    case K_FunctionSig:
    case K_Pointer:
    case K_Tag:
    case K_Array:
    case K_Custom:
        output_pre(o, n, flags);
        output_post(o, n, flags);
        break;
    case K_NamedId:
        put(o, n->s);
        output_template_params(o, n, flags);
        break;
    case K_IntrinsicId:
        put(o, s_intrinsic_names[n->sub]);
        output_template_params(o, n, flags);
        break;
    case K_LiteralOpId:
        put(o, "operator \"\"");
        put(o, n->s);
        output_template_params(o, n, flags);
        break;
    case K_LocalStaticGuardId:
        put(o, n->flag ? "`local static thread guard'" : "`local static guard'");
        if (n->value > 0) {
            putc_(o, '{');
            dem_putu(o->o, n->value);
            putc_(o, '}');
        }
        break;
    case K_ConversionOpId:
        put(o, "operator");
        output_template_params(o, n, flags);
        putc_(o, ' ');
        if (n->a) output(o, n->a, flags);
        break;
    case K_StructorId:
        if (n->flag) putc_(o, '~');
        if (n->a) output(o, n->a, flags);
        output_template_params(o, n, flags);
        break;
    case K_DynamicStructorId:
        put(o, n->flag ? "`dynamic atexit destructor for " : "`dynamic initializer for ");
        if (n->a) {
            putc_(o, '`');
            output(o, n->a, flags);
            put(o, "''");
        } else {
            putc_(o, '\'');
            output(o, n->b, flags);
            put(o, "''");
        }
        break;
    case K_VcallThunkId:
        put(o, "`vcall'{");
        dem_putu(o->o, n->value);
        put(o, ", {flat}}");
        break;
    case K_RttiBaseClassDescriptor:
        put(o, "`RTTI Base Class Descriptor at (");
        dem_puti(o->o, n->off[0]);
        put(o, ", ");
        dem_puti(o->o, n->off[1]);
        put(o, ", ");
        dem_puti(o->o, n->off[2]);
        put(o, ", ");
        dem_puti(o->o, n->off[3]);
        put(o, ")'");
        break;
    case K_NodeArray: output_array(o, n, flags, ", "); break;
    case K_QualifiedName: output_array(o, n->a, flags, "::"); break;
    case K_TemplateParamRef:
        if (n->nthunk > 0) putc_(o, '{');
        else if (n->sub == AF_Pointer) putc_(o, '&');
        if (n->a) {
            output(o, n->a, flags);
            if (n->nthunk > 0) put(o, ", ");
        }
        for (u32 i = 0; i < n->nthunk; ++i) {
            if (i) put(o, ", ");
            dem_puti(o->o, n->off[i]);
        }
        if (n->nthunk > 0) putc_(o, '}');
        break;
    case K_IntegerLiteral:
        if (n->flag) putc_(o, '-');
        dem_putu(o->o, n->value);
        break;
    case K_Md5Symbol:
    case K_LocalStaticGuardVar: output(o, n->name, flags); break;
    case K_SpecialTableSymbol:
        output_qualifiers(o, n->quals, false, true);
        output(o, n->name, flags);
        if (n->c) {
            put(o, "{for `");
            output(o, n->c, flags);
            put(o, "'}");
        }
        break;
    case K_StringLiteral: {
        static const char* const pre[] = { "\"", "u\"", "U\"", "L\"" };
        put(o, pre[n->sub]);
        put(o, n->s);
        putc_(o, '"');
        if (n->flag) put(o, "...");
        break;
    }
    case K_VariableSymbol: {
        const char* access = nullptr;
        bool is_static = true;
        switch (n->sub) {
        case SC_PrivateStatic: access = "private"; break;
        case SC_PublicStatic: access = "public"; break;
        case SC_ProtectedStatic: access = "protected"; break;
        default: is_static = false; break;
        }
        if (!(flags & OF_NoAccessSpecifier) && access) {
            put(o, access);
            put(o, ": ");
        }
        if (!(flags & OF_NoMemberType) && is_static) put(o, "static ");
        if (!(flags & OF_NoVariableType) && n->a) {
            output_pre(o, n->a, flags);
            space_if_necessary(o);
        }
        output(o, n->name, flags);
        if (!(flags & OF_NoVariableType) && n->a) output_post(o, n->a, flags);
        break;
    }
    case K_FunctionSymbol:
        output_signature_pre(o, n->a, flags);
        space_if_necessary(o);
        output(o, n->name, flags);
        output_signature_post(o, n->a, flags);
        break;
    }
    --o->depth;
}

// Renders a node into scratch (for back-references and local scope names).
static Str render(Parser* d, const Node* n, const char* prefix, const char* suffix, u64 number, bool with_number) {
    DemOut out;
    dem_out_init(&out, d->render, RENDER_CAP);
    Out o = { &out, 0, 0, false, d->stack_base };
    dem_puts(&out, prefix);
    output(&o, n, OF_Default);
    dem_puts(&out, suffix);
    if (with_number) {
        dem_putu(&out, number);
        dem_putc(&out, '\'');
    }
    if (o.fail || out.overflow) {
        d->error = true;
        return { "", 0 };
    }
    return copy_str(d, d->render, out.len);
}

// ---- parsing ---------------------------------------------------------------------------------------------

static Node* parse_symbol(Parser* d);
static Node* demangle_type(Parser* d, u8 mode);
static Node* demangle_function_type(Parser* d, bool this_quals);
static Node* demangle_fully_qualified_type_name(Parser* d);
static Node* demangle_unqualified_symbol_name(Parser* d, bool memorize_simple, bool is_template);
static Node* demangle_name_scope_chain(Parser* d, Node* unqualified);
static Node* demangle_declarator(Parser* d);

enum QualMode : u8 { QM_Drop, QM_Mangle, QM_Result };

static void demangle_number(Parser* d, u64* value, bool* negative) {
    *negative = consume(d, '?');
    *value = 0;
    if (starts_digit(d)) {
        *value = (u64)(*d->p - '0') + 1;
        ++d->p;
        return;
    }
    u64 ret = 0;
    for (const char* q = d->p; q < d->end; ++q) {
        char c = *q;
        if (c == '@') {
            d->p = q + 1;
            *value = ret;
            return;
        }
        if (c >= 'A' && c <= 'P') {
            ret = (ret << 4) + (u64)(c - 'A');
            continue;
        }
        break;
    }
    d->error = true;
    *negative = false;
}

static u64 demangle_unsigned(Parser* d) {
    u64 v;
    bool neg;
    demangle_number(d, &v, &neg);
    if (neg) d->error = true;
    return v;
}

static i64 demangle_signed(Parser* d) {
    u64 v;
    bool neg;
    demangle_number(d, &v, &neg);
    if (v > 0x7FFFFFFFFFFFFFFFull) d->error = true;
    i64 i = (i64)v;
    return neg ? -i : i;
}

static void memorize_string(Parser* d, Str s) {
    if (d->br.nnames >= 10) return;
    for (u32 i = 0; i < d->br.nnames; ++i) {
        Str t = d->br.names[i]->s;
        if (t.n == s.n && memcmp(t.p, s.p, s.n) == 0) return;
    }
    Node* n = make(d, K_NamedId);
    if (!n) return;
    n->s = s;
    d->br.names[d->br.nnames++] = n;
}

static void memorize_identifier(Parser* d, const Node* id) {
    Str s = render(d, id, "", "", 0, false);
    if (!d->error) memorize_string(d, s);
}

static Str demangle_simple_string(Parser* d, bool memorize) {
    for (const char* q = d->p; q < d->end; ++q) {
        if (*q != '@') continue;
        if (q == d->p) break;
        Str s = { d->p, (u32)(q - d->p) };
        d->p = q + 1;
        if (memorize) memorize_string(d, s);
        return s;
    }
    d->error = true;
    return { "", 0 };
}

static Node* demangle_simple_name(Parser* d, bool memorize) {
    Str s = demangle_simple_string(d, memorize);
    if (d->error) return nullptr;
    Node* n = make(d, K_NamedId);
    if (n) n->s = s;
    return n;
}

static Node* demangle_backref_name(Parser* d) {
    u32 i = (u32)(*d->p - '0');
    if (i >= d->br.nnames) {
        d->error = true;
        return nullptr;
    }
    ++d->p;
    return d->br.names[i];
}

static Node* qualified_name_of(Parser* d, Node* id) {
    Node* arr = make(d, K_NodeArray);
    Node* qn = make(d, K_QualifiedName);
    if (!arr || !qn) return nullptr;
    arr->nodes = dem_array<Node*>(d->arena, 1);
    if (!arr->nodes) {
        d->error = true;
        return nullptr;
    }
    arr->nodes[0] = id;
    arr->count = 1;
    qn->a = arr;
    return qn;
}

static Node* synthesize_named(Parser* d, const char* name) {
    Node* id = make(d, K_NamedId);
    if (!id) return nullptr;
    id->s = { name, (u32)strlen(name) };
    return qualified_name_of(d, id);
}

static Node* unqualified_identifier(const Node* qn) {
    const Node* arr = qn->a;
    return arr->count ? arr->nodes[arr->count - 1] : nullptr;
}

static Node* demangle_template_parameter_list(Parser* d);

static Node* demangle_template_instantiation_name(Parser* d, bool is_template) {
    Depth dg(d);
    if (!dg.ok) return nullptr;
    consume(d, "?$");
    Backrefs outer = d->br;
    d->br = {};
    Node* id = demangle_unqualified_symbol_name(d, true, false);
    if (!d->error && id) id->tparams = demangle_template_parameter_list(d);
    d->br = outer;
    if (d->error || !id) return nullptr;
    if (is_template) {
        if (id->kind == K_ConversionOpId || id->kind == K_StructorId) {
            d->error = true;
            return nullptr;
        }
        memorize_identifier(d, id);
    }
    return id;
}

static u8 translate_intrinsic(char ch, int group) {
    if (!((ch >= '0' && ch <= '9') || (ch >= 'A' && ch <= 'Z'))) return IF_None;
    static const u8 basic[36] = {
        IF_None, IF_None, IF_New, IF_Delete, IF_Assign, IF_RightShift, IF_LeftShift, IF_LogicalNot, IF_Equals,
        IF_NotEquals, IF_ArraySubscript, IF_None, IF_Pointer, IF_Dereference, IF_Increment, IF_Decrement, IF_Minus,
        IF_Plus, IF_BitwiseAnd, IF_MemberPointer, IF_Divide, IF_Modulus, IF_LessThan, IF_LessThanEqual,
        IF_GreaterThan, IF_GreaterThanEqual, IF_Comma, IF_Parens, IF_BitwiseNot, IF_BitwiseXor, IF_BitwiseOr,
        IF_LogicalAnd, IF_LogicalOr, IF_TimesEqual, IF_PlusEqual, IF_MinusEqual,
    };
    static const u8 under[36] = {
        IF_DivEqual, IF_ModEqual, IF_RshEqual, IF_LshEqual, IF_BitwiseAndEqual, IF_BitwiseOrEqual,
        IF_BitwiseXorEqual, IF_None, IF_None, IF_None, IF_None, IF_None, IF_None, IF_VbaseDtor, IF_VecDelDtor,
        IF_DefaultCtorClosure, IF_ScalarDelDtor, IF_VecCtorIter, IF_VecDtorIter, IF_VecVbaseCtorIter, IF_VdispMap,
        IF_EHVecCtorIter, IF_EHVecDtorIter, IF_EHVecVbaseCtorIter, IF_CopyCtorClosure, IF_None, IF_None, IF_None,
        IF_None, IF_LocalVftableCtorClosure, IF_ArrayNew, IF_ArrayDelete, IF_None, IF_None, IF_None, IF_None,
    };
    static const u8 double_under[36] = {
        IF_None, IF_None, IF_None, IF_None, IF_None, IF_None, IF_None, IF_None, IF_None, IF_None,
        IF_ManVectorCtorIter, IF_ManVectorDtorIter, IF_EHVectorCopyCtorIter, IF_EHVectorVbaseCopyCtorIter, IF_None,
        IF_None, IF_VectorCopyCtorIter, IF_VectorVbaseCopyCtorIter, IF_ManVectorVbaseCopyCtorIter, IF_None, IF_None,
        IF_CoAwait, IF_Spaceship, IF_None, IF_None, IF_None, IF_None, IF_None, IF_None, IF_None, IF_None, IF_None,
        IF_None, IF_None, IF_None, IF_None,
    };
    int idx = (ch >= '0' && ch <= '9') ? ch - '0' : ch - 'A' + 10;
    return group == 0 ? basic[idx] : group == 1 ? under[idx] : double_under[idx];
}

static Node* demangle_function_identifier_code(Parser* d) {
    consume(d, '?');
    if (empty(d)) {
        d->error = true;
        return nullptr;
    }
    int group = 0;
    if (consume(d, "__")) group = 2;
    else if (consume(d, '_')) group = 1;
    if (empty(d)) {
        d->error = true;
        return nullptr;
    }
    char ch = *d->p++;
    if (group == 0 && (ch == '0' || ch == '1')) {
        Node* n = make(d, K_StructorId);
        if (n) n->flag = ch == '1';
        return n;
    }
    if (group == 0 && ch == 'B') return make(d, K_ConversionOpId);
    if (group == 2 && ch == 'K') {
        Node* n = make(d, K_LiteralOpId);
        if (n) n->s = demangle_simple_string(d, false);
        return n;
    }
    Node* n = make(d, K_IntrinsicId);
    if (n) n->sub = translate_intrinsic(ch, group);
    return n;
}

static Node* demangle_unqualified_symbol_name(Parser* d, bool memorize_simple, bool is_template) {
    if (starts_digit(d)) return demangle_backref_name(d);
    if (starts(d, "?$")) return demangle_template_instantiation_name(d, is_template);
    if (starts(d, "?")) return demangle_function_identifier_code(d);
    return demangle_simple_name(d, memorize_simple);
}

static Node* demangle_unqualified_type_name(Parser* d, bool memorize) {
    if (starts_digit(d)) return demangle_backref_name(d);
    if (starts(d, "?$")) return demangle_template_instantiation_name(d, true);
    return demangle_simple_name(d, memorize);
}

static Node* demangle_anonymous_namespace_name(Parser* d) {
    consume(d, "?A");
    Node* n = make(d, K_NamedId);
    if (!n) return nullptr;
    n->s = { "`anonymous namespace'", 21 };
    const char* q = d->p;
    while (q < d->end && *q != '@') ++q;
    if (q >= d->end) {
        d->error = true;
        return nullptr;
    }
    memorize_string(d, { d->p, (u32)(q - d->p) });
    d->p = q + 1;
    return n;
}

static bool starts_with_local_scope_pattern(Parser* d) {
    const char* s = d->p;
    const char* e = d->end;
    if (s >= e || *s != '?') return false;
    ++s;
    const char* q = s;
    while (q < e && *q != '?') ++q;
    if (q >= e) return false;
    u32 len = (u32)(q - s);
    if (len == 0) return false;
    if (len == 1) return s[0] == '@' || (s[0] >= '0' && s[0] <= '9');
    if (s[len - 1] != '@') return false;
    --len;
    if (s[0] < 'B' || s[0] > 'P') return false;
    for (u32 i = 1; i < len; ++i)
        if (s[i] < 'A' || s[i] > 'P') return false;
    return true;
}

static Node* demangle_locally_scoped_name_piece(Parser* d) {
    consume(d, '?');
    u64 number;
    bool neg;
    demangle_number(d, &number, &neg);
    consume(d, '?');
    if (d->error) return nullptr;
    Node* scope = parse_symbol(d);
    if (d->error || !scope) return nullptr;
    Node* id = make(d, K_NamedId);
    if (!id) return nullptr;
    id->s = render(d, scope, "`", "'::`", number, true);
    return d->error ? nullptr : id;
}

static Node* demangle_name_scope_piece(Parser* d) {
    if (starts_digit(d)) return demangle_backref_name(d);
    if (starts(d, "?$")) return demangle_template_instantiation_name(d, true);
    if (starts(d, "?A")) return demangle_anonymous_namespace_name(d);
    if (starts_with_local_scope_pattern(d)) return demangle_locally_scoped_name_piece(d);
    return demangle_simple_name(d, true);
}

static Node* demangle_name_scope_chain(Parser* d, Node* unqualified) {
    Depth dg(d);
    if (!dg.ok) return nullptr;
    ListBuilder lb = {};
    // Collected innermost first, then reversed.
    if (!lb_push(d, &lb, unqualified)) return nullptr;
    while (!consume(d, '@')) {
        if (empty(d) || d->error) {
            d->error = true;
            return nullptr;
        }
        Node* elem = demangle_name_scope_piece(d);
        if (d->error || !elem) return nullptr;
        if (!lb_push(d, &lb, elem)) return nullptr;
    }
    Node* arr = lb_finish(d, &lb);
    if (!arr) return nullptr;
    for (u32 i = 0, j = arr->count - 1; i < j; ++i, --j) {
        Node* t = arr->nodes[i];
        arr->nodes[i] = arr->nodes[j];
        arr->nodes[j] = t;
    }
    Node* qn = make(d, K_QualifiedName);
    if (qn) qn->a = arr;
    return qn;
}

static Node* demangle_fully_qualified_type_name(Parser* d) {
    Node* id = demangle_unqualified_type_name(d, true);
    if (d->error || !id) return nullptr;
    return demangle_name_scope_chain(d, id);
}

static Node* demangle_fully_qualified_symbol_name(Parser* d) {
    Node* id = demangle_unqualified_symbol_name(d, true, false);
    if (d->error || !id) return nullptr;
    Node* qn = demangle_name_scope_chain(d, id);
    if (d->error || !qn) return nullptr;
    if (id->kind == K_StructorId) {
        if (qn->a->count < 2) {
            d->error = true;
            return nullptr;
        }
        id->a = qn->a->nodes[qn->a->count - 2];
    }
    return qn;
}

static void demangle_qualifiers(Parser* d, u8* quals, bool* member) {
    *quals = Q_NONE;
    *member = false;
    if (empty(d)) {
        d->error = true;
        return;
    }
    switch (*d->p++) {
    case 'Q': *member = true; return;
    case 'R': *quals = Q_CONST; *member = true; return;
    case 'S': *quals = Q_VOLATILE; *member = true; return;
    case 'T': *quals = Q_CONST | Q_VOLATILE; *member = true; return;
    case 'A': return;
    case 'B': *quals = Q_CONST; return;
    case 'C': *quals = Q_VOLATILE; return;
    case 'D': *quals = Q_CONST | Q_VOLATILE; return;
    }
    d->error = true;
}

static u8 demangle_pointer_ext_qualifiers(Parser* d) {
    u8 q = 0;
    if (consume(d, 'E')) q |= Q_POINTER64;
    if (consume(d, 'I')) q |= Q_RESTRICT;
    if (consume(d, 'F')) q |= Q_UNALIGNED;
    return q;
}

static u8 demangle_calling_convention(Parser* d) {
    if (empty(d)) {
        d->error = true;
        return CC_None;
    }
    switch (*d->p++) {
    case 'A':
    case 'B': return CC_Cdecl;
    case 'C':
    case 'D': return CC_Pascal;
    case 'E':
    case 'F': return CC_Thiscall;
    case 'G':
    case 'H': return CC_Stdcall;
    case 'I':
    case 'J': return CC_Fastcall;
    case 'M':
    case 'N': return CC_Clrcall;
    case 'O':
    case 'P': return CC_Eabi;
    case 'Q': return CC_Vectorcall;
    case 'S': return CC_Swift;
    case 'W': return CC_SwiftAsync;
    }
    return CC_None;
}

static u32 demangle_function_class(Parser* d) {
    if (empty(d)) {
        d->error = true;
        return FC_Public;
    }
    switch (*d->p++) {
    case '9': return FC_ExternC | FC_NoParameterList;
    case 'A': return FC_Private;
    case 'B': return FC_Private | FC_Far;
    case 'C': return FC_Private | FC_Static;
    case 'D': return FC_Private | FC_Static | FC_Far;
    case 'E': return FC_Private | FC_Virtual;
    case 'F': return FC_Private | FC_Virtual | FC_Far;
    case 'G': return FC_Private | FC_StaticThisAdjust;
    case 'H': return FC_Private | FC_StaticThisAdjust | FC_Far;
    case 'I': return FC_Protected;
    case 'J': return FC_Protected | FC_Far;
    case 'K': return FC_Protected | FC_Static;
    case 'L': return FC_Protected | FC_Static | FC_Far;
    case 'M': return FC_Protected | FC_Virtual;
    case 'N': return FC_Protected | FC_Virtual | FC_Far;
    case 'O': return FC_Protected | FC_Virtual | FC_StaticThisAdjust;
    case 'P': return FC_Protected | FC_Virtual | FC_StaticThisAdjust | FC_Far;
    case 'Q': return FC_Public;
    case 'R': return FC_Public | FC_Far;
    case 'S': return FC_Public | FC_Static;
    case 'T': return FC_Public | FC_Static | FC_Far;
    case 'U': return FC_Public | FC_Virtual;
    case 'V': return FC_Public | FC_Virtual | FC_Far;
    case 'W': return FC_Public | FC_Virtual | FC_StaticThisAdjust;
    case 'X': return FC_Public | FC_Virtual | FC_StaticThisAdjust | FC_Far;
    case 'Y': return FC_Global;
    case 'Z': return FC_Global | FC_Far;
    case '$': {
        u32 vflag = FC_VirtualThisAdjust;
        if (consume(d, 'R')) vflag |= FC_VirtualThisAdjustEx;
        if (empty(d)) break;
        switch (*d->p++) {
        case '0': return FC_Private | FC_Virtual | vflag;
        case '1': return FC_Private | FC_Virtual | vflag | FC_Far;
        case '2': return FC_Protected | FC_Virtual | vflag;
        case '3': return FC_Protected | FC_Virtual | vflag | FC_Far;
        case '4': return FC_Public | FC_Virtual | vflag;
        case '5': return FC_Public | FC_Virtual | vflag | FC_Far;
        }
        break;
    }
    }
    d->error = true;
    return FC_Public;
}

static Node* demangle_function_parameter_list(Parser* d, bool* variadic) {
    if (consume(d, 'X')) return nullptr;
    ListBuilder lb = {};
    while (!d->error && !starts(d, "@") && !starts(d, "Z")) {
        if (empty(d)) {
            d->error = true;
            return nullptr;
        }
        if (starts_digit(d)) {
            u32 n = (u32)(*d->p - '0');
            if (n >= d->br.nparams) {
                d->error = true;
                return nullptr;
            }
            ++d->p;
            if (!lb_push(d, &lb, d->br.params[n])) return nullptr;
            continue;
        }
        u32 old = left(d);
        Node* t = demangle_type(d, QM_Drop);
        if (!t || d->error) {
            d->error = true;
            return nullptr;
        }
        if (!lb_push(d, &lb, t)) return nullptr;
        if (d->br.nparams <= 9 && old - left(d) > 1) d->br.params[d->br.nparams++] = t;
    }
    if (d->error) return nullptr;
    Node* arr = lb_finish(d, &lb);
    if (consume(d, '@')) return arr;
    if (consume(d, 'Z')) {
        *variadic = true;
        return arr;
    }
    d->error = true;
    return nullptr;
}

static Node* demangle_function_type(Parser* d, bool this_quals) {
    Depth dg(d);
    if (!dg.ok) return nullptr;
    Node* f = make(d, K_FunctionSig);
    if (!f) return nullptr;
    if (this_quals) {
        f->quals = demangle_pointer_ext_qualifiers(d);
        if (consume(d, 'G')) f->refq = RQ_Reference;
        else if (consume(d, 'H')) f->refq = RQ_RValueReference;
        u8 q;
        bool member;
        demangle_qualifiers(d, &q, &member);
        f->quals |= q;
    }
    f->cc = demangle_calling_convention(d);
    if (!consume(d, '@')) f->a = demangle_type(d, QM_Result);
    if (d->error) return nullptr;
    f->b = demangle_function_parameter_list(d, &f->variadic);
    if (d->error) return nullptr;
    if (consume(d, "_E")) f->noexcept_ = true;
    else if (!consume(d, 'Z')) d->error = true;
    return d->error ? nullptr : f;
}

static Node* demangle_primitive_type(Parser* d) {
    Node* n = make(d, K_Primitive);
    if (!n) return nullptr;
    if (consume(d, "$$T")) {
        n->sub = PR_Nullptr;
        return n;
    }
    char c = *d->p++;
    switch (c) {
    case 'X': n->sub = PR_Void; return n;
    case 'D': n->sub = PR_Char; return n;
    case 'C': n->sub = PR_Schar; return n;
    case 'E': n->sub = PR_Uchar; return n;
    case 'F': n->sub = PR_Short; return n;
    case 'G': n->sub = PR_Ushort; return n;
    case 'H': n->sub = PR_Int; return n;
    case 'I': n->sub = PR_Uint; return n;
    case 'J': n->sub = PR_Long; return n;
    case 'K': n->sub = PR_Ulong; return n;
    case 'M': n->sub = PR_Float; return n;
    case 'N': n->sub = PR_Double; return n;
    case 'O': n->sub = PR_Ldouble; return n;
    case '_': {
        if (empty(d)) break;
        switch (*d->p++) {
        case 'N': n->sub = PR_Bool; return n;
        case 'J': n->sub = PR_Int64; return n;
        case 'K': n->sub = PR_Uint64; return n;
        case 'W': n->sub = PR_Wchar; return n;
        case 'Q': n->sub = PR_Char8; return n;
        case 'S': n->sub = PR_Char16; return n;
        case 'U': n->sub = PR_Char32; return n;
        case 'P': n->sub = PR_Auto; return n;
        case 'T': n->sub = PR_DecltypeAuto; return n;
        }
        break;
    }
    }
    d->error = true;
    return nullptr;
}

static Node* demangle_class_type(Parser* d) {
    Node* t = make(d, K_Tag);
    if (!t) return nullptr;
    switch (*d->p++) {
    case 'T': t->sub = TAG_Union; break;
    case 'U': t->sub = TAG_Struct; break;
    case 'V': t->sub = TAG_Class; break;
    case 'W':
        if (!consume(d, '4')) {
            d->error = true;
            return nullptr;
        }
        t->sub = TAG_Enum;
        break;
    }
    t->a = demangle_fully_qualified_type_name(d);
    return d->error ? nullptr : t;
}

static bool is_member_pointer(Parser* d, bool* error) {
    *error = false;
    const char* s = d->p;
    const char* e = d->end;
    char f = *s++;
    switch (f) {
    case '$':
    case 'A': return false;
    case 'P':
    case 'Q':
    case 'R':
    case 'S': break;
    default: *error = true; return false;
    }
    if (s < e && *s >= '0' && *s <= '9') {
        if (*s != '6' && *s != '8') {
            *error = true;
            return false;
        }
        return *s == '8';
    }
    if (s < e && *s == 'E') ++s;
    if (s < e && *s == 'I') ++s;
    if (s < e && *s == 'F') ++s;
    if (s >= e) {
        *error = true;
        return false;
    }
    switch (*s) {
    case 'A':
    case 'B':
    case 'C':
    case 'D': return false;
    case 'Q':
    case 'R':
    case 'S':
    case 'T': return true;
    default: *error = true; return false;
    }
}

static void demangle_pointer_cv(Parser* d, u8* quals, u8* affinity) {
    *quals = Q_NONE;
    if (consume(d, "$$Q")) {
        *affinity = AF_RValueReference;
        return;
    }
    switch (*d->p++) {
    case 'A': *affinity = AF_Reference; return;
    case 'P': *affinity = AF_Pointer; return;
    case 'Q': *quals = Q_CONST; *affinity = AF_Pointer; return;
    case 'R': *quals = Q_VOLATILE; *affinity = AF_Pointer; return;
    case 'S': *quals = Q_CONST | Q_VOLATILE; *affinity = AF_Pointer; return;
    }
    d->error = true;
}

static Node* demangle_pointer_type(Parser* d) {
    Node* p = make(d, K_Pointer);
    if (!p) return nullptr;
    demangle_pointer_cv(d, &p->quals, &p->sub);
    if (d->error) return nullptr;
    if (consume(d, '6')) {
        p->a = demangle_function_type(d, false);
        return d->error || !p->a ? nullptr : p;
    }
    p->quals |= demangle_pointer_ext_qualifiers(d);
    p->a = demangle_type(d, QM_Mangle);
    return d->error || !p->a ? nullptr : p;
}

static Node* demangle_member_pointer_type(Parser* d) {
    Node* p = make(d, K_Pointer);
    if (!p) return nullptr;
    demangle_pointer_cv(d, &p->quals, &p->sub);
    p->quals |= demangle_pointer_ext_qualifiers(d);
    if (consume(d, '8')) {
        p->b = demangle_fully_qualified_type_name(d);
        if (d->error) return nullptr;
        p->a = demangle_function_type(d, true);
    } else {
        u8 pq;
        bool member;
        demangle_qualifiers(d, &pq, &member);
        p->b = demangle_fully_qualified_type_name(d);
        if (d->error) return nullptr;
        p->a = demangle_type(d, QM_Drop);
        if (p->a) p->a->quals = pq;
    }
    return d->error || !p->a ? nullptr : p;
}

static Node* demangle_array_type(Parser* d) {
    consume(d, 'Y');
    u64 rank;
    bool neg;
    demangle_number(d, &rank, &neg);
    if (d->error || neg || rank == 0) {
        d->error = true;
        return nullptr;
    }
    Node* at = make(d, K_Array);
    if (!at) return nullptr;
    ListBuilder lb = {};
    for (u64 i = 0; i < rank; ++i) {
        u64 dim;
        demangle_number(d, &dim, &neg);
        if (d->error || neg) {
            d->error = true;
            return nullptr;
        }
        Node* lit = make(d, K_IntegerLiteral);
        if (!lit || !lb_push(d, &lb, lit)) return nullptr;
        lit->value = dim;
    }
    at->b = lb_finish(d, &lb);
    if (consume(d, "$$C")) {
        bool member;
        demangle_qualifiers(d, &at->quals, &member);
        if (member) {
            d->error = true;
            return nullptr;
        }
    }
    at->a = demangle_type(d, QM_Drop);
    return d->error || !at->a ? nullptr : at;
}

static Node* demangle_custom_type(Parser* d) {
    consume(d, '?');
    Node* c = make(d, K_Custom);
    if (!c) return nullptr;
    c->a = demangle_unqualified_type_name(d, true);
    if (!consume(d, '@')) d->error = true;
    return d->error || !c->a ? nullptr : c;
}

static Node* demangle_type(Parser* d, u8 mode) {
    Depth dg(d);
    if (!dg.ok) return nullptr;
    u8 quals = Q_NONE;
    bool member = false;
    if (mode == QM_Mangle) {
        demangle_qualifiers(d, &quals, &member);
    } else if (mode == QM_Result) {
        if (consume(d, '?')) demangle_qualifiers(d, &quals, &member);
    }
    if (empty(d) || d->error) {
        d->error = true;
        return nullptr;
    }
    Node* t = nullptr;
    char c = *d->p;
    if (c == 'T' || c == 'U' || c == 'V' || c == 'W') {
        t = demangle_class_type(d);
    } else if (starts(d, "$$Q") || c == 'A' || c == 'P' || c == 'Q' || c == 'R' || c == 'S') {
        bool err;
        bool mp = is_member_pointer(d, &err);
        if (err) {
            d->error = true;
            return nullptr;
        }
        t = mp ? demangle_member_pointer_type(d) : demangle_pointer_type(d);
    } else if (c == 'Y') {
        t = demangle_array_type(d);
    } else if (starts(d, "$$A8@@")) {
        d->p += 6;
        t = demangle_function_type(d, true);
    } else if (starts(d, "$$A6")) {
        d->p += 4;
        t = demangle_function_type(d, false);
    } else if (c == '?') {
        t = demangle_custom_type(d);
    } else {
        t = demangle_primitive_type(d);
    }
    if (!t || d->error) return nullptr;
    t->quals |= quals;
    return t;
}

static Node* demangle_template_parameter_list(Parser* d) {
    Depth dg(d);
    if (!dg.ok) return nullptr;
    ListBuilder lb = {};
    while (!starts(d, "@")) {
        if (empty(d) || d->error) {
            d->error = true;
            return nullptr;
        }
        if (consume(d, "$S") || consume(d, "$$V") || consume(d, "$$$V") || consume(d, "$$Z")) continue;
        bool auto_nttp = consume(d, "$M");
        if (auto_nttp) {
            demangle_type(d, QM_Drop);
            if (d->error) return nullptr;
        }
        Node* tp = nullptr;
        auto sw = [&](const char* a, const char* b) { return starts(d, auto_nttp ? b : a); };
        if (consume(d, "$$Y")) {
            tp = demangle_fully_qualified_type_name(d);
        } else if (consume(d, "$$B")) {
            tp = demangle_type(d, QM_Drop);
        } else if (consume(d, "$$C")) {
            tp = demangle_type(d, QM_Mangle);
        } else if (sw("$1", "1") || sw("$H", "H") || sw("$I", "I") || sw("$J", "J")) {
            Node* r = make(d, K_TemplateParamRef);
            if (!r) return nullptr;
            r->flag = true;
            if (!auto_nttp) ++d->p;
            char inh = empty(d) ? 0 : *d->p++;
            Node* sym = nullptr;
            if (starts(d, "?")) {
                sym = parse_symbol(d);
                if (d->error || !sym || !sym->name) {
                    d->error = true;
                    return nullptr;
                }
                Node* uid = unqualified_identifier(sym->name);
                if (uid) memorize_identifier(d, uid);
            }
            switch (inh) {
            case 'J': r->off[r->nthunk++] = demangle_signed(d); [[fallthrough]];
            case 'I': r->off[r->nthunk++] = demangle_signed(d); [[fallthrough]];
            case 'H': r->off[r->nthunk++] = demangle_signed(d); [[fallthrough]];
            case '1': break;
            default: d->error = true; return nullptr;
            }
            r->sub = AF_Pointer;
            r->a = sym;
            tp = r;
        } else if (starts(d, "$E?")) {
            d->p += 2;
            Node* r = make(d, K_TemplateParamRef);
            if (!r) return nullptr;
            r->a = parse_symbol(d);
            r->sub = AF_Reference;
            tp = r;
        } else if (sw("$F", "F") || sw("$G", "G")) {
            Node* r = make(d, K_TemplateParamRef);
            if (!r) return nullptr;
            if (!auto_nttp) ++d->p;
            char inh = empty(d) ? 0 : *d->p++;
            switch (inh) {
            case 'G': r->off[r->nthunk++] = demangle_signed(d); [[fallthrough]];
            case 'F':
                r->off[r->nthunk++] = demangle_signed(d);
                r->off[r->nthunk++] = demangle_signed(d);
                break;
            default: d->error = true; return nullptr;
            }
            r->flag = true;
            tp = r;
        } else if (consume(d, auto_nttp ? "0" : "$0")) {
            Node* lit = make(d, K_IntegerLiteral);
            if (!lit) return nullptr;
            bool neg;
            demangle_number(d, &lit->value, &neg);
            lit->flag = neg;
            tp = lit;
        } else {
            tp = demangle_type(d, QM_Drop);
        }
        if (d->error || !tp) {
            d->error = true;
            return nullptr;
        }
        if (!lb_push(d, &lb, tp)) return nullptr;
    }
    consume(d, '@');
    return lb_finish(d, &lb);
}

static Node* demangle_variable_encoding(Parser* d, u8 sc) {
    Node* v = make(d, K_VariableSymbol);
    if (!v) return nullptr;
    v->a = demangle_type(d, QM_Drop);
    v->sub = sc;
    if (d->error || !v->a) return nullptr;
    if (v->a->kind == K_Pointer) {
        Node* pt = v->a;
        pt->quals |= demangle_pointer_ext_qualifiers(d);
        u8 extra;
        bool member;
        demangle_qualifiers(d, &extra, &member);
        if (pt->b) demangle_fully_qualified_type_name(d);
        pt->a->quals |= extra;
    } else {
        bool member;
        demangle_qualifiers(d, &v->a->quals, &member);
    }
    return d->error ? nullptr : v;
}

static Node* demangle_function_encoding(Parser* d) {
    u32 extra = FC_None;
    if (consume(d, "$$J0")) extra = FC_ExternC;
    if (empty(d)) {
        d->error = true;
        return nullptr;
    }
    u32 fc = demangle_function_class(d) | extra;
    i64 off[4] = {};
    bool thunk = false;
    if (fc & FC_StaticThisAdjust) {
        thunk = true;
        off[0] = (i32)demangle_signed(d);
    } else if (fc & FC_VirtualThisAdjust) {
        thunk = true;
        if (fc & FC_VirtualThisAdjustEx) {
            off[1] = (i32)demangle_signed(d);
            off[2] = (i32)demangle_signed(d);
        }
        off[3] = (i32)demangle_signed(d);
        off[0] = (i32)demangle_signed(d);
    }
    Node* sig;
    if (fc & FC_NoParameterList) sig = make(d, K_FunctionSig);
    else sig = demangle_function_type(d, !(fc & (FC_Global | FC_Static)));
    if (d->error || !sig) return nullptr;
    sig->thunk = thunk;
    memcpy(sig->off, off, sizeof(off));
    sig->func_class = fc;
    Node* f = make(d, K_FunctionSymbol);
    if (f) f->a = sig;
    return f;
}

static Node* demangle_encoded_symbol(Parser* d, Node* name) {
    if (empty(d)) {
        d->error = true;
        return nullptr;
    }
    char c = *d->p;
    if (c >= '0' && c <= '4') {
        ++d->p;
        static const u8 sc[5] = { SC_PrivateStatic, SC_ProtectedStatic, SC_PublicStatic, SC_Global,
                                  SC_FunctionLocalStatic };
        return demangle_variable_encoding(d, sc[c - '0']);
    }
    Node* f = demangle_function_encoding(d);
    Node* uid = unqualified_identifier(name);
    if (uid && uid->kind == K_ConversionOpId && f) uid->a = f->a->a;
    return f;
}

static Node* demangle_declarator(Parser* d) {
    Node* qn = demangle_fully_qualified_symbol_name(d);
    if (d->error || !qn) return nullptr;
    Node* sym = demangle_encoded_symbol(d, qn);
    if (d->error || !sym) return nullptr;
    sym->name = qn;
    Node* uid = unqualified_identifier(qn);
    if (uid && uid->kind == K_ConversionOpId && !uid->a) {
        d->error = true;
        return nullptr;
    }
    return sym;
}

// ---- special names ---------------------------------------------------------------------------------------

static Node* demangle_string_literal(Parser* d) {
    if (!consume(d, "@_") || empty(d)) {
        d->error = true;
        return nullptr;
    }
    char f = *d->p++;
    bool wide;
    if (f == '1') wide = true;
    else if (f == '0') wide = false;
    else {
        d->error = true;
        return nullptr;
    }
    u64 size;
    bool neg;
    demangle_number(d, &size, &neg);
    if (d->error || neg || size < (wide ? 2u : 1u)) {
        d->error = true;
        return nullptr;
    }
    const char* crc_end = d->p;
    while (crc_end < d->end && *crc_end != '@') ++crc_end;
    if (crc_end >= d->end) {
        d->error = true;
        return nullptr;
    }
    d->p = crc_end + 1;
    if (empty(d)) {
        d->error = true;
        return nullptr;
    }
    Node* r = make(d, K_StringLiteral);
    if (!r) return nullptr;

    DemOut out;
    dem_out_init(&out, d->render, RENDER_CAP);
    auto char_literal = [&]() -> u8 {
        if (empty(d)) {
            d->error = true;
            return 0;
        }
        if (*d->p != '?') return (u8)*d->p++;
        ++d->p;
        if (empty(d)) {
            d->error = true;
            return 0;
        }
        if (consume(d, '$')) {
            if (left(d) < 2) {
                d->error = true;
                return 0;
            }
            char a = d->p[0], b = d->p[1];
            if (a < 'A' || a > 'P' || b < 'A' || b > 'P') {
                d->error = true;
                return 0;
            }
            d->p += 2;
            return (u8)(((a - 'A') << 4) | (b - 'A'));
        }
        char c = *d->p++;
        if (c >= '0' && c <= '9') return (u8)",/\\:. \n\t'-"[c - '0'];
        if (c >= 'a' && c <= 'z') return (u8)(0xE1 + (c - 'a'));
        if (c >= 'A' && c <= 'Z') return (u8)(0xC1 + (c - 'A'));
        d->error = true;
        return 0;
    };
    auto escaped = [&](u32 c) {
        switch (c) {
        case 0: dem_puts(&out, "\\0"); return;
        case '\'': dem_puts(&out, "\\'"); return;
        case '"': dem_puts(&out, "\\\""); return;
        case '\\': dem_puts(&out, "\\\\"); return;
        case '\a': dem_puts(&out, "\\a"); return;
        case '\b': dem_puts(&out, "\\b"); return;
        case '\f': dem_puts(&out, "\\f"); return;
        case '\n': dem_puts(&out, "\\n"); return;
        case '\r': dem_puts(&out, "\\r"); return;
        case '\t': dem_puts(&out, "\\t"); return;
        case '\v': dem_puts(&out, "\\v"); return;
        }
        if (c > 0x1F && c < 0x7F) {
            dem_putc(&out, (char)c);
            return;
        }
        char tmp[17] = {};
        int pos = 15;
        while (c != 0) {
            for (int i = 0; i < 2; ++i) {
                u32 digit = c % 16;
                tmp[pos--] = (char)(digit < 10 ? '0' + digit : 'A' + digit - 10);
                c /= 16;
            }
        }
        tmp[pos--] = 'x';
        tmp[pos--] = '\\';
        dem_puts(&out, &tmp[pos + 1]);
    };

    if (wide) {
        r->sub = CH_Wchar;
        if (size > 64) r->flag = true;
        while (!consume(d, '@')) {
            if (left(d) < 2) {
                d->error = true;
                return nullptr;
            }
            u8 c1 = char_literal();
            if (d->error || empty(d)) {
                d->error = true;
                return nullptr;
            }
            u8 c2 = char_literal();
            if (d->error) return nullptr;
            u32 w = ((u32)c1 << 8) | c2;
            if (size != 2 || r->flag) escaped(w);
            size -= 2;
        }
    } else {
        constexpr u32 MAX_BYTES = 32 * 4;
        u8 bytes[MAX_BYTES];
        u32 decoded = 0;
        while (!consume(d, '@')) {
            if (empty(d) || decoded >= MAX_BYTES) {
                d->error = true;
                return nullptr;
            }
            bytes[decoded++] = char_literal();
            if (d->error) return nullptr;
        }
        if (size > decoded) r->flag = true;
        u32 char_bytes = 1;
        if (size % 2 == 1) {
            char_bytes = 1;
        } else if (size < 32) {
            u32 trailing = 0;
            for (u32 i = decoded; i > 0 && bytes[i - 1] == 0; --i) ++trailing;
            if (trailing >= 4 && size % 4 == 0) char_bytes = 4;
            else if (trailing >= 2) char_bytes = 2;
        } else {
            u32 nulls = 0;
            for (u32 i = 0; i < decoded; ++i) nulls += bytes[i] == 0;
            if (nulls >= 2 * decoded / 3 && size % 4 == 0) char_bytes = 4;
            else if (nulls >= decoded / 3) char_bytes = 2;
        }
        r->sub = char_bytes == 1 ? CH_Char : char_bytes == 2 ? CH_Char16 : CH_Char32;
        u32 nchars = decoded / char_bytes;
        for (u32 ci = 0; ci < nchars; ++ci) {
            u32 v = 0;
            for (u32 b = 0; b < char_bytes; ++b) v |= (u32)bytes[ci * char_bytes + b] << (8 * b);
            if (ci + 1 < nchars || r->flag) escaped(v);
        }
    }
    if (out.overflow) {
        d->error = true;
        return nullptr;
    }
    r->s = copy_str(d, d->render, out.len);
    r->name = synthesize_named(d, "`string'");
    return d->error ? nullptr : r;
}

static Node* demangle_special_table(Parser* d, const char* label) {
    Node* id = make(d, K_NamedId);
    if (!id) return nullptr;
    id->s = { label, (u32)strlen(label) };
    Node* qn = demangle_name_scope_chain(d, id);
    if (d->error || !qn) return nullptr;
    Node* t = make(d, K_SpecialTableSymbol);
    if (!t) return nullptr;
    t->name = qn;
    if (empty(d)) {
        d->error = true;
        return nullptr;
    }
    char f = *d->p++;
    if (f != '6' && f != '7') {
        d->error = true;
        return nullptr;
    }
    bool member;
    demangle_qualifiers(d, &t->quals, &member);
    if (!consume(d, '@')) t->c = demangle_fully_qualified_type_name(d);
    return d->error ? nullptr : t;
}

static Node* demangle_untyped_variable(Parser* d, const char* label) {
    Node* id = make(d, K_NamedId);
    if (!id) return nullptr;
    id->s = { label, (u32)strlen(label) };
    Node* qn = demangle_name_scope_chain(d, id);
    if (d->error || !qn) return nullptr;
    Node* v = make(d, K_VariableSymbol);
    if (!v) return nullptr;
    v->name = qn;
    if (consume(d, '8')) return v;
    d->error = true;
    return nullptr;
}

static Node* demangle_local_static_guard(Parser* d, bool thread) {
    Node* id = make(d, K_LocalStaticGuardId);
    if (!id) return nullptr;
    id->flag = thread;
    Node* qn = demangle_name_scope_chain(d, id);
    if (d->error || !qn) return nullptr;
    Node* v = make(d, K_LocalStaticGuardVar);
    if (!v) return nullptr;
    v->name = qn;
    if (consume(d, "4IA")) v->flag = false;
    else if (consume(d, '5')) v->flag = true;
    else {
        d->error = true;
        return nullptr;
    }
    if (!empty(d)) id->value = demangle_unsigned(d);
    return d->error ? nullptr : v;
}

static Node* demangle_init_fini_stub(Parser* d, bool dtor) {
    Node* id = make(d, K_DynamicStructorId);
    if (!id) return nullptr;
    id->flag = dtor;
    bool known_static_member = consume(d, '?');
    Node* sym = demangle_declarator(d);
    if (d->error || !sym) return nullptr;
    Node* f;
    if (sym->kind == K_VariableSymbol) {
        id->a = sym;
        int ats = known_static_member ? 2 : 1;
        for (int i = 0; i < ats; ++i) {
            if (!consume(d, '@')) {
                d->error = true;
                return nullptr;
            }
        }
        f = demangle_function_encoding(d);
        if (!f || d->error) return nullptr;
        f->name = qualified_name_of(d, id);
    } else {
        if (known_static_member) {
            d->error = true;
            return nullptr;
        }
        f = sym;
        id->b = sym->name;
        f->name = qualified_name_of(d, id);
    }
    return d->error ? nullptr : f;
}

static Node* demangle_vcall_thunk(Parser* d) {
    Node* f = make(d, K_FunctionSymbol);
    Node* id = make(d, K_VcallThunkId);
    Node* sig = make(d, K_FunctionSig);
    if (!f || !id || !sig) return nullptr;
    sig->thunk = true;
    sig->func_class = FC_NoParameterList;
    f->a = sig;
    f->name = demangle_name_scope_chain(d, id);
    if (!d->error && !consume(d, "$B")) d->error = true;
    if (!d->error) id->value = demangle_unsigned(d);
    if (!d->error && !consume(d, 'A')) d->error = true;
    if (!d->error) sig->cc = demangle_calling_convention(d);
    return d->error ? nullptr : f;
}

static Node* demangle_rtti_base_class_descriptor(Parser* d) {
    Node* id = make(d, K_RttiBaseClassDescriptor);
    if (!id) return nullptr;
    id->off[0] = (u32)demangle_unsigned(d);
    id->off[1] = (i32)demangle_signed(d);
    id->off[2] = (u32)demangle_unsigned(d);
    id->off[3] = (u32)demangle_unsigned(d);
    if (d->error) return nullptr;
    Node* v = make(d, K_VariableSymbol);
    if (!v) return nullptr;
    v->name = demangle_name_scope_chain(d, id);
    consume(d, '8');
    return d->error ? nullptr : v;
}

static Node* synthesize_variable(Parser* d, Node* type, const char* name) {
    Node* v = make(d, K_VariableSymbol);
    if (!v) return nullptr;
    v->a = type;
    v->name = synthesize_named(d, name);
    v->synthesized = true;
    return d->error ? nullptr : v;
}

// Returns null with error unset when the name isn't a special intrinsic.
static Node* demangle_special_intrinsic(Parser* d) {
    if (consume(d, "?_7")) return demangle_special_table(d, "`vftable'");
    if (consume(d, "?_8")) return demangle_special_table(d, "`vbtable'");
    if (consume(d, "?_9")) return demangle_vcall_thunk(d);
    if (consume(d, "?_A") || consume(d, "?_P")) {
        d->error = true;                        // typeof / udt returning: not demangled (like llvm-undname)
        return nullptr;
    }
    if (consume(d, "?_B")) return demangle_local_static_guard(d, false);
    if (consume(d, "?_C")) return demangle_string_literal(d);
    if (consume(d, "?_R0")) {
        Node* t = demangle_type(d, QM_Result);
        if (d->error || !t || !consume(d, "@8") || !empty(d)) {
            d->error = true;
            return nullptr;
        }
        return synthesize_variable(d, t, "`RTTI Type Descriptor'");
    }
    if (consume(d, "?_R1")) return demangle_rtti_base_class_descriptor(d);
    if (consume(d, "?_R2")) return demangle_untyped_variable(d, "`RTTI Base Class Array'");
    if (consume(d, "?_R3")) return demangle_untyped_variable(d, "`RTTI Class Hierarchy Descriptor'");
    if (consume(d, "?_R4")) return demangle_special_table(d, "`RTTI Complete Object Locator'");
    if (consume(d, "?_S")) return demangle_special_table(d, "`local vftable'");
    if (consume(d, "?__E")) return demangle_init_fini_stub(d, false);
    if (consume(d, "?__F")) return demangle_init_fini_stub(d, true);
    if (consume(d, "?__J")) return demangle_local_static_guard(d, true);
    return nullptr;
}

static Node* parse_symbol(Parser* d) {
    Depth dg(d);
    if (!dg.ok) return nullptr;
    if (starts(d, ".")) {
        ++d->p;
        Node* t = demangle_type(d, QM_Result);
        if (d->error || !t || !empty(d)) {
            d->error = true;
            return nullptr;
        }
        return synthesize_variable(d, t, "`RTTI Type Descriptor Name'");
    }
    if (starts(d, "??@")) {
        const char* q = d->p + 3;
        while (q < d->end && *q != '@') ++q;
        if (q >= d->end) {
            d->error = true;
            return nullptr;
        }
        const char* start = d->p;
        d->p = q + 1;
        consume(d, "??_R4@");
        Node* s = make(d, K_Md5Symbol);
        if (!s) return nullptr;
        Node* id = make(d, K_NamedId);
        if (!id) return nullptr;
        id->s = { start, (u32)(d->p - start) };
        s->name = qualified_name_of(d, id);
        return d->error ? nullptr : s;
    }
    if (!consume(d, '?')) {
        d->error = true;
        return nullptr;
    }
    Node* si = demangle_special_intrinsic(d);
    if (si || d->error) return d->error ? nullptr : si;
    return demangle_declarator(d);
}

}  // namespace

bool dem_msvc(const char* s, u32 len, DemOut* out, u32 flags, Arena* scratch, u8* work) {
    Parser d = {};
    d.p = s;
    d.end = s + len;
    d.arena = scratch;
    d.stack_base = dem_stack_pos();
    static_assert(RENDER_CAP <= DEM_WORK_SIZE, "render buffer lives in the workspace");
    d.render = (char*)work;
    Node* sym = parse_symbol(&d);
    if (d.error || !sym) return false;

    Out o = { out, 0, 0, false, d.stack_base };
    bool name_only = (flags & DEM_NAME_ONLY) != 0;
    if (name_only && sym->name && !sym->synthesized &&
        (sym->kind == K_FunctionSymbol || sym->kind == K_VariableSymbol || sym->kind == K_SpecialTableSymbol)) {
        output(&o, sym->name, OF_Default);
        if (sym->kind == K_SpecialTableSymbol && sym->c) {
            put(&o, "{for `");
            output(&o, sym->c, OF_Default);
            put(&o, "'}");
        }
    } else {
        output(&o, sym, OF_Default);
    }
    return !o.fail && !out->overflow;
}
