// Interpreter over the decompiler's C output of bytecode functions (tests/vl_eval.h): parses the token stream
// (DecompOut.toks: kinds tell types, variables, parameters, functions and globals apart) into a small AST and runs it
// with the semantics of the module's VM — Java / Dalvik (32 / 64-bit wrapping ints, masked shift counts, saturating
// float-to-int, ArithmeticException), .NET (the same, DivideByZeroException / OverflowException) and wasm (C on
// linear memory, traps). Callees that are functions of the module are decompiled and run the same way; the runtime
// library the fixtures use is a table of builtins below (extend it rather than special-casing a fixture).
//
// It is deliberately literal: what the text says is what runs. A construct it doesn't know makes the case
// "unsupported" (reported with the text), never a silent pass.
#include "vl_eval.h"
#include "managed_fixtures.h"
#include "dbg/dwarf/dwarf.h"
#include "decomp/decomp.h"
#include "fmt/vm/module.h"
#include "fmt/vm/wasm.h"
#include "fmt/dotnet/cli_module.h"
#include <ctype.h>
#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

// ---- values ----

enum VeKind : u8 { VK_VOID, VK_INT, VK_F32, VK_F64, VK_REF, VK_ADDR, VK_FUNC /* wasm funcref: i = function index */,
                   VK_V128 /* wasm v128: bytes in v */ };
enum VeAddrKind : u8 { VA_CELL, VA_ELEM };

struct VeVal {
    u8 k;                           // VeKind
    u8 bits;                        // VK_INT: 8 / 16 / 32 / 64, 0 = an untyped literal (adapts to the other operand)
    u8 uns;                         // VK_INT: unsigned; VK_ADDR: VeAddrKind
    u32 ptr;                        // VK_INT: pointee type (wasm C pointers), 0 = none
    i64 i;                          // VK_INT value (sign- / zero-extended to 64 by bits), VK_REF object id (0 = null),
                                    // VK_ADDR cell id or (array << 32 | index)
    f64 d;                          // VK_F32 / VK_F64
    u8 v[16];                       // VK_V128
};

VeVal vint(i64 v, u8 bits, bool uns = false) {
    VeVal r = {};
    r.k = VK_INT;
    r.bits = bits;
    r.uns = uns;
    if (bits == 8) r.i = uns ? (i64)(u8)v : (i64)(i8)v;
    else if (bits == 16) r.i = uns ? (i64)(u16)v : (i64)(i16)v;
    else if (bits == 32) r.i = uns ? (i64)(u32)v : (i64)(i32)v;
    else r.i = v;
    return r;
}
VeVal vfloat(f64 d, bool single) {
    VeVal r = {};
    r.k = single ? VK_F32 : VK_F64;
    r.d = single ? (f64)(f32)d : d;
    return r;
}
VeVal vref(u32 obj) {
    VeVal r = {};
    r.k = VK_REF;
    r.i = obj;
    return r;
}

// ---- types (parsed from DTK_TYPE text) ----

enum VeTyKind : u8 { TY_VOID, TY_INT, TY_F32, TY_F64, TY_REF, TY_PTR, TY_STRUCT, TY_V128 };

struct VeType {
    u8 k;
    u8 bits;
    u8 uns;
    u32 elem;                       // TY_PTR: pointee; TY_REF array: element type (0 = not an array)
    u32 strct;                      // TY_STRUCT: VeStruct id
    u32 size;                       // bytes (wasm memory)
    char name[96];                  // as written
};

struct VeField {
    char name[48];
    u32 off, type;
    u32 count;                      // `T name[count]`, 0 = not an array
};
struct VeStruct {
    char name[48];
    Vec<VeField> fields;
};

// ---- heap ----

enum VeObjKind : u8 { OB_OBJ, OB_ARR, OB_STR, OB_SB /* string builder */, OB_BOX, OB_CLASS,
                      // .NET runtime objects: List<T> (items), Dictionary<K, V> (items: key, value pairs), a delegate
                      // (items: target, method pairs; a multicast one has several), an enumerator (items: collection, index)
                      OB_LIST, OB_DICT, OB_DELEG, OB_ENUMR,
                      OB_LAMBDA };
// OB_LAMBDA (JVM `__lambda(impl, captures...)`, `->`, `::`): calling any method of its functional interface runs the
// target with the captures first; LK_THEN / LK_COMPOSE are Function.andThen / compose of two lambdas (items[0],
// items[1]); LK_EXPR is a parsed `->` expression lambda; LK_CTOR is a `Type::new` constructor reference.
enum VeLambdaKind : u8 { LK_CALL, LK_THEN, LK_COMPOSE, LK_EXPR, LK_CTOR };

struct VeSlot {
    char name[128];
    u32 cell;
};

struct VeObj {
    u8 kind;
    bool valuetype;
    char cls[96];                   // class short name ("ArithmeticException", "Circle"); arrays: element type text + "[]"
    u32 elem;                       // OB_ARR: element type
    Vec<VeVal> items;               // OB_ARR elements, OB_BOX value (items[0]), OB_LAMBDA captures / frame snapshot
    Vec<u16> str;                   // OB_STR / OB_SB text (UTF-16)
    Vec<VeSlot> fields;             // OB_OBJ fields by name
    // OB_LAMBDA: target function (analysis index, NONE: a runtime method `cls`.`mname`), its declared parameter count
    u8 lkind;
    u8 lparams;
    u32 lfunc;
    Rva ltarget;
    u32 lparam_ids[8];              // LK_EXPR: local indices of lambda parameters
    char mname[64];
};

// ---- AST ----

enum VeNodeKind : u8 {
    // statements
    N_BLOCK, N_DECL, N_EXPR, N_IF, N_WHILE, N_DO, N_FOR, N_SWITCH, N_CASE, N_DEFAULT, N_BREAK, N_CONTINUE, N_RETURN,
    N_GOTO, N_LABEL, N_TRY, N_CATCH, N_FINALLY, N_FAULT, N_THROW, N_EMPTY, N_LOCK, N_USING, N_FOREACH,
    // expressions
    E_NUM, E_FNUM, E_STR, E_NULL, E_VAR, E_GLOBAL, E_TYPE, E_BIN, E_LAND, E_LOR, E_NOT, E_NEG, E_BITNOT, E_ASSIGN,
    E_TERN, E_CALL, E_FIELD, E_ARROW, E_INDEX, E_CAST, E_NEW, E_NEWARR, E_INSTOF, E_AS, E_PREINC, E_POSTINC, E_DEREF,
    E_ADDR, E_SUPER, E_COMMA, E_FUNCREF, E_DEFAULT, E_LAMBDA, E_MREF,
};

struct VeNode {
    u8 kind;
    u8 op;                          // E_BIN / E_ASSIGN: operator (VeOp); E_PREINC / E_POSTINC: +1 / -1 as 0 / 1
    u32 a, b, c, d;                 // children (NONE when absent); lists use `first` / `next`
    u32 first;                      // first child of a list (statements of a block, call arguments, handlers)
    u32 next;                       // sibling in a list
    u32 type;                       // VeType id (decl / cast / new / catch / instanceof)
    u32 tok;                        // the token it came from (names)
    u32 pre, post;                  // preorder range of the subtree (goto targets)
    i64 num;
    f64 fnum;
};

enum VeOp : u8 { OP_ADD, OP_SUB, OP_MUL, OP_DIV, OP_REM, OP_SHL, OP_SHR, OP_USHR, OP_AND, OP_OR, OP_XOR, OP_EQ, OP_NE, OP_LT,
                 OP_LE, OP_GT, OP_GE, OP_SET };

struct VeTok {
    u8 kind;
    const char* text;
    u32 ref;
    Rva site;
};

struct VeLocal {
    char name[64];
    u32 type;                       // declared type, 0 = none (arrays: the element type)
    u32 arr;                        // declared as `T name[arr]` (product of the dimensions), 0 = not an array
    bool addressed;                 // `&name` appears
};

// One decompiled + parsed function.
struct VeFunc {
    u32 func;
    bool ok;                        // decompiled and parsed
    char why[256];                  // when not ok
    Vec<VeTok> toks;
    Vec<char> pool;                 // token text
    Vec<char> text;                 // the C text (failure messages)
    Vec<VeLocal> locals;            // params first
    u32 nparams;
    u32 ret_type;
    u32 body;                       // N_BLOCK
    i64 mem_bias;
};

enum VeFlow : u8 { F_NORMAL, F_BREAK, F_CONTINUE, F_RETURN, F_GOTO, F_THROW, F_ABORT };

struct VeFrame {
    VeFunc* fn;
    u32 cells;                      // first cell of its locals (locals[i] -> cells + i)
    VeVal ret;
    u32 label;                      // F_GOTO: the label node to reach
    bool seeking;
};

struct VeCtx {
    VlLoaded* l;
    const VmModule* m;
    u8 isa;
    bool netfx;                     // .NET module built against mscorlib: .NET Framework semantics (float -> int)
    Decompiler dc;
    bool dc_ok;
    DecompOut out;
    Vec<VeFunc*> funcs;             // cache, by analysis function (linear search; few functions per module)
    Vec<VeType> types;
    Vec<VeStruct> structs;
    Vec<VeNode> nodes;              // AST of every parsed function (shared)
    // per case
    Vec<VeObj> heap;                // [0] unused (null)
    Vec<VeVal> cells;
    Vec<VeSlot> statics;            // "Type.field" -> cell
    Vec<VeSlot> inited;             // classes whose static initializer ran
    Vec<u32> interned;              // literal rva -> string object (pairs)
    u8* mem;                        // wasm linear memory (a copy of the image from the bias), per case
    u32 mem_size;
    u32 sp;                         // wasm: simulated stack for locals in memory (top 8 MiB of `mem`, growing down)
    u64 steps;
    u32 depth;
    VeVal exc;                      // the exception in flight (F_THROW)
    VeVal caught[32];               // exceptions of the catch blocks running (innermost last): 	hrow;/ rethrow
    u32 ncaught;
    bool filtering;                 // in the filter part of a when (/* filter below */) handler
    char unsup[256];                // why the case can't run (F_ABORT)
    VeFrame* fr;                    // current frame
};

const u64 STEP_LIMIT = 50000000;
bool g_ve_trace;                    // PG_VE_TRACE set: assignments are printed (debugging a wrong case)

// Java / Dalvik: char and boolean are their own types (string concatenation prints them as such).
bool java_vm(const VeCtx* X) { return X->isa == ISA_JVM || X->isa == ISA_DALVIK; }

bool abortf(VeCtx* X, const char* fmt, ...) {
    if (X->unsup[0]) return false;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(X->unsup, sizeof(X->unsup), fmt, ap);
    va_end(ap);
    return false;
}

// ---- types ----

u32 type_add(VeCtx* X, const VeType& t) {
    vec_push(&X->types, t);
    return X->types.count - 1;
}

u32 type_int(VeCtx* X, u8 bits, bool uns) {
    for (u32 i = 1; i < X->types.count; ++i)
        if (X->types.data[i].k == TY_INT && X->types.data[i].bits == bits && X->types.data[i].uns == uns && !X->types.data[i].elem)
            return i;
    VeType t = {};
    t.k = TY_INT;
    t.bits = bits;
    t.uns = uns;
    t.size = bits / 8;
    snprintf(t.name, sizeof(t.name), "%sint%u", uns ? "u" : "", bits);
    return type_add(X, t);
}

// Primitive C type names the front ends print (vl_cil / vl_jvm / vl_dalvik / vl_wasm, emit.cpp).
struct VePrim {
    const char* name;
    u8 k, bits, uns;
};
const VePrim PRIMS[] = {
    { "void", TY_VOID, 0, 0 }, { "bool", TY_INT, 8, 1 }, { "_BOOL1", TY_INT, 8, 1 }, { "char", TY_INT, 8, 0 },
    { "signed char", TY_INT, 8, 0 }, { "unsigned char", TY_INT, 8, 1 }, { "__int8", TY_INT, 8, 0 },
    { "unsigned __int8", TY_INT, 8, 1 }, { "_BYTE", TY_INT, 8, 1 }, { "short", TY_INT, 16, 0 },
    { "__int16", TY_INT, 16, 0 }, { "unsigned short", TY_INT, 16, 1 }, { "unsigned __int16", TY_INT, 16, 1 },
    { "wchar_t", TY_INT, 16, 1 }, { "_WORD", TY_INT, 16, 1 }, { "int", TY_INT, 32, 0 }, { "__int32", TY_INT, 32, 0 },
    { "unsigned int", TY_INT, 32, 1 }, { "unsigned __int32", TY_INT, 32, 1 }, { "unsigned", TY_INT, 32, 1 },
    { "long", TY_INT, 32, 0 }, { "unsigned long", TY_INT, 32, 1 }, { "_DWORD", TY_INT, 32, 1 },
    { "__int64", TY_INT, 64, 0 }, { "long long", TY_INT, 64, 0 }, { "unsigned __int64", TY_INT, 64, 1 },
    { "unsigned long long", TY_INT, 64, 1 }, { "_QWORD", TY_INT, 64, 1 }, { "intptr_t", TY_INT, 64, 0 },
    { "uintptr_t", TY_INT, 64, 1 }, { "float", TY_F32, 32, 0 }, { "double", TY_F64, 64, 0 }, { "v128_t", TY_V128, 128, 0 },
};

u32 type_parse(VeCtx* X, const char* text);

u32 type_size(VeCtx* X, u32 t) { return t && t < X->types.count ? X->types.data[t].size : 0; }

u32 type_ptr(VeCtx* X, u32 elem, u32 size) {
    const u32 sz = size ? size : 4;
    for (u32 i = 1; i < X->types.count; ++i)
        if (X->types.data[i].k == TY_PTR && X->types.data[i].elem == elem && X->types.data[i].size == sz) return i;
    VeType t = {};
    t.k = TY_PTR;
    t.elem = elem;
    t.size = sz;
    snprintf(t.name, sizeof(t.name), "%s*", elem && elem < X->types.count ? X->types.data[elem].name : "void");
    return type_add(X, t);
}

u32 dwarf_to_ve_type(VeCtx* X, const Dwarf* dw, u32 tid, bool peel_array, u32 depth = 0) {
    if (!dw || depth > 16) return 0;
    for (u32 guard = 0; guard < 32 && tid != DW_NONE && tid < dw->type_count; ++guard) {
        const DwType& dt = dw->types[tid];
        if (dt.kind == DWT_CONST || dt.kind == DWT_VOLATILE || dt.kind == DWT_RESTRICT ||
            dt.kind == DWT_ATOMIC || dt.kind == DWT_TYPEDEF) {
            tid = dt.target;
            continue;
        }
        if (peel_array && dt.kind == DWT_ARRAY) {
            tid = dt.target;
            continue;
        }
        break;
    }
    if (tid == DW_NONE || tid >= dw->type_count) return type_parse(X, "void");
    const DwType& dt = dw->types[tid];
    switch (dt.kind) {
        case DWT_BASE: {
            // DWARF DW_ATE_*: 2 boolean, 4 float, 5 signed, 6 signed_char, 7 unsigned, 8 unsigned_char
            if (dt.encoding == 4) {
                if (dt.size == 4) return type_parse(X, "float");
                if (dt.size == 8) return type_parse(X, "double");
            }
            if (dt.size == 1 || dt.size == 2 || dt.size == 4 || dt.size == 8) {
                const bool uns = dt.encoding == 2 || dt.encoding == 7 || dt.encoding == 8;
                return type_int(X, (u8)(dt.size * 8), uns);
            }
            return 0;
        }
        case DWT_POINTER: {
            const u32 elem = dt.target != DW_NONE ? dwarf_to_ve_type(X, dw, dt.target, false, depth + 1) : type_parse(X, "void");
            return type_ptr(X, elem ? elem : type_parse(X, "void"), (u32)dt.size);
        }
        case DWT_ENUM: {
            if (dt.target != DW_NONE) return dwarf_to_ve_type(X, dw, dt.target, false, depth + 1);
            if (dt.size == 1 || dt.size == 2 || dt.size == 4 || dt.size == 8)
                return type_int(X, (u8)(dt.size * 8), dt.encoding == 7);
            return 0;
        }
        case DWT_STRUCT: case DWT_CLASS: case DWT_UNION: {
            const char* nm = dwarf_str(dw, dt.name);
            if (nm[0]) {
                for (u32 i = 0; i < X->structs.count; ++i)
                    if (!strcmp(X->structs.data[i].name, nm)) {
                        char sb[96];
                        snprintf(sb, sizeof(sb), "struct %s", nm);
                        return type_parse(X, sb);
                    }
            }
            if (dt.size == 1 || dt.size == 2 || dt.size == 4 || dt.size == 8)
                return type_int(X, (u8)(dt.size * 8), true);
            return 0;
        }
        default: return 0;
    }
}

u32 type_parse(VeCtx* X, const char* text) {
    char s[96];
    snprintf(s, sizeof(s), "%s", text);
    // trim
    u32 n = (u32)strlen(s);
    while (n && s[n - 1] == ' ') s[--n] = 0;
    const char* p = s;
    while (*p == ' ') ++p;
    for (u32 i = 1; i < X->types.count; ++i)
        if (!strcmp(X->types.data[i].name, p)) return i;
    VeType t = {};
    snprintf(t.name, sizeof(t.name), "%s", p);
    n = (u32)strlen(p);
    if (n > 2 && !strcmp(p + n - 2, "[]")) {                   // managed array
        char e[96];
        snprintf(e, sizeof(e), "%.*s", (int)(n - 2), p);
        t.k = TY_REF;
        t.elem = type_parse(X, e);
        t.size = 4;
        return type_add(X, t);
    }
    if (n > 1 && p[n - 1] == '*') {                             // C pointer (wasm linear memory)
        char e[96];
        snprintf(e, sizeof(e), "%.*s", (int)(n - 1), p);
        t.k = TY_PTR;
        t.elem = type_parse(X, e);
        t.size = 4;
        return type_add(X, t);
    }
    if (p[0] == 'c' && !strncmp(p, "const ", 6)) return type_parse(X, p + 6);
    if (p[0] == 'v' && !strncmp(p, "volatile ", 9)) return type_parse(X, p + 9);
    if (p[0] == 'r' && !strncmp(p, "restrict ", 9)) return type_parse(X, p + 9);
    if (p[0] == '_' && !strncmp(p, "_Atomic ", 8)) return type_parse(X, p + 8);
    if (java_vm(X) || X->isa == ISA_CIL) {
        static const VePrim JPRIMS[] = {
            { "boolean", TY_INT, 8, 1 }, { "byte", TY_INT, 8, 0 }, { "char", TY_INT, 16, 1 }, { "long", TY_INT, 64, 0 },
        };
        static const VePrim CPRIMS[] = {
            { "sbyte", TY_INT, 8, 0 }, { "byte", TY_INT, 8, 1 }, { "char", TY_INT, 16, 1 }, { "ushort", TY_INT, 16, 1 },
            { "uint", TY_INT, 32, 1 }, { "long", TY_INT, 64, 0 }, { "ulong", TY_INT, 64, 1 }, { "nint", TY_INT, 64, 0 },
            { "nuint", TY_INT, 64, 1 },
        };
        const VePrim* tab = java_vm(X) ? JPRIMS : CPRIMS;
        const u32 tn = java_vm(X) ? ARRAY_COUNT(JPRIMS) : ARRAY_COUNT(CPRIMS);
        for (u32 i = 0; i < tn; ++i)
            if (!strcmp(tab[i].name, p)) {
                t.k = tab[i].k;
                t.bits = tab[i].bits;
                t.uns = tab[i].uns;
                t.size = tab[i].bits / 8;
                return type_add(X, t);
            }
    }
    for (const VePrim& pr : PRIMS)
        if (!strcmp(pr.name, p)) {
            t.k = pr.k;
            t.bits = pr.bits;
            t.uns = pr.uns;
            t.size = pr.bits / 8;
            return type_add(X, t);
        }
    if (!strncmp(p, "struct ", 7)) {
        for (u32 i = 0; i < X->structs.count; ++i)
            if (!strcmp(X->structs.data[i].name, p + 7)) {
                t.k = TY_STRUCT;
                t.strct = i;
                u32 sz = 0, align = 1;                          // C layout: padded to the widest member's alignment
                for (u32 f = 0; f < X->structs.data[i].fields.count; ++f) {
                    const VeField& fl = X->structs.data[i].fields.data[f];
                    const u32 fs = type_size(X, fl.type);
                    const u32 e = fl.off + fs * (fl.count ? fl.count : 1);
                    if (e > sz) sz = e;
                    if (fs > align && fs <= 8) align = fs;
                }
                t.size = (sz + align - 1) / align * align;
                return type_add(X, t);
            }
    }
    if (X->isa == ISA_WASM && X->l && X->l->p.dwarf) {
        const Dwarf* dw = X->l->p.dwarf;
        const char* en = !strncmp(p, "enum ", 5) ? p + 5 : nullptr;
        for (u32 i = 0; i < dw->type_count; ++i) {
            const DwType& dt = dw->types[i];
            if (en) {
                if (dt.kind != DWT_ENUM || strcmp(dwarf_str(dw, dt.name), en)) continue;
            } else {
                if (dt.kind != DWT_TYPEDEF && dt.kind != DWT_BASE) continue;
                if (strcmp(dwarf_str(dw, dt.name), p)) continue;
            }
            const u32 vt = dwarf_to_ve_type(X, dw, i, false);
            if (vt && vt < X->types.count) {
                VeType alias = X->types.data[vt];
                snprintf(alias.name, sizeof(alias.name), "%s", p);
                return type_add(X, alias);
            }
            break;
        }
    }
    t.k = TY_REF;                                               // a class / interface / string / object
    t.size = 4;
    return type_add(X, t);
}

// ---- heap ----

u32 heap_new(VeCtx* X, u8 kind, const char* cls) {
    VeObj* o = vec_push(&X->heap);
    if (!o) return 0;
    o->kind = kind;
    snprintf(o->cls, sizeof(o->cls), "%s", cls ? cls : "");
    return X->heap.count - 1;
}
VeObj* obj(VeCtx* X, VeVal v) { return v.k == VK_REF && v.i > 0 && v.i < X->heap.count ? &X->heap.data[v.i] : nullptr; }

u32 cell_new(VeCtx* X, VeVal v) {
    vec_push(&X->cells, v);
    return X->cells.count - 1;
}

u32 str_new16(VeCtx* X, const u16* s, u32 n) {
    const u32 id = heap_new(X, OB_STR, "String");
    if (!id) return 0;
    VeObj* o = &X->heap.data[id];
    vec_reserve(&o->str, n + 1);
    for (u32 i = 0; i < n; ++i) vec_push(&o->str, s[i]);
    return id;
}
u32 str_new8(VeCtx* X, const char* s) {
    Vec<u16> t = {};
    for (const u8* p = (const u8*)s; *p;) {                    // UTF-8 -> UTF-16
        u32 c = *p++;
        if (c >= 0xC0) {
            const u32 n = c >= 0xF0 ? 3 : c >= 0xE0 ? 2 : 1;
            c &= 0x3F >> n;
            for (u32 k = 0; k < n && (*p & 0xC0) == 0x80; ++k) c = c << 6 | (*p++ & 0x3F);
        }
        if (c >= 0x10000) {
            vec_push(&t, (u16)(0xD800 + ((c - 0x10000) >> 10)));
            vec_push(&t, (u16)(0xDC00 + ((c - 0x10000) & 0x3FF)));
        } else vec_push(&t, (u16)c);
    }
    const u32 id = str_new16(X, t.data, t.count);
    vec_free(&t);
    return id;
}
// UTF-8 of a string object into buf (messages, truth comparison).
u32 str_utf8(const VeObj* o, char* buf, u32 cap) {          // (returns the length: U+0000 is a byte too)
    u32 n = 0;
    for (u32 i = 0; i < o->str.count && n + 5 < cap; ++i) {
        u32 c = o->str.data[i];
        if (c >= 0xD800 && c < 0xDC00 && i + 1 < o->str.count) c = 0x10000 + ((c - 0xD800) << 10) + (o->str.data[++i] - 0xDC00);
        if (c < 0x80) buf[n++] = (char)c;
        else if (c < 0x800) { buf[n++] = (char)(0xC0 | c >> 6); buf[n++] = (char)(0x80 | (c & 0x3F)); }
        else if (c < 0x10000) { buf[n++] = (char)(0xE0 | c >> 12); buf[n++] = (char)(0x80 | (c >> 6 & 0x3F)); buf[n++] = (char)(0x80 | (c & 0x3F)); }
        else { buf[n++] = (char)(0xF0 | c >> 18); buf[n++] = (char)(0x80 | (c >> 12 & 0x3F)); buf[n++] = (char)(0x80 | (c >> 6 & 0x3F)); buf[n++] = (char)(0x80 | (c & 0x3F)); }
    }
    buf[n] = 0;
    return n;
}

// The literal at `rva` as a string object (interned: the same literal is the same object, as in both VMs).
u32 str_literal(VeCtx* X, Rva rva) {
    for (u32 i = 0; i + 1 < X->interned.count; i += 2)
        if (X->interned.data[i] == rva) return X->interned.data[i + 1];
    const Image* img = &X->l->p.img;
    u32 id = 0;
    const u32 si = X->m ? vm_string_at(X->m, rva) : VM_NONE;
    if (si != VM_NONE) {
        const VmString& s = X->m->strings[si];
        if (s.enc == VSE_UTF16 && (u64)rva + (u64)s.len * 2 <= img->mem_size) {
            Vec<u16> t = {};
            for (u32 i = 0; i < s.len; ++i) vec_push(&t, (u16)(img->mem[rva + 2 * i] | img->mem[rva + 2 * i + 1] << 8));
            id = str_new16(X, t.data, t.count);
            vec_free(&t);
        } else if ((u64)rva + s.len <= img->mem_size) {
            char* b = (char*)malloc(s.len + 1);
            if (b) {
                // MUTF-8: C0 80 is NUL, surrogates are encoded one by one (decoded the same way as UTF-8 here, then
                // the 3-byte surrogate halves come out as two units)
                u32 n = 0;
                for (u32 i = 0; i < s.len; ++i) {
                    const u8 c = img->mem[rva + i];
                    if (c == 0xC0 && i + 1 < s.len && img->mem[rva + i + 1] == 0x80) { b[n++] = 1; ++i; continue; }   // marked
                    b[n++] = (char)c;
                }
                b[n] = 0;
                id = str_new8(X, b);
                if (id) for (u32 i = 0; i < X->heap.data[id].str.count; ++i) if (X->heap.data[id].str.data[i] == 1 && s.enc == VSE_MUTF8) X->heap.data[id].str.data[i] = 0;
                free(b);
            }
        }
    } else {
        const u32 s = an_string_at(&X->l->a, rva);
        if (s != NONE) {
            const StrLit& lit = X->l->a.strings[s];
            Vec<u16> t = {};
            for (u32 i = 0; i < lit.len && rva + i < img->mem_size; ++i) {
                if (lit.enc == STR_UTF16) vec_push(&t, (u16)(img->mem[rva + 2 * i] | img->mem[rva + 2 * i + 1] << 8));
                else vec_push(&t, (u16)img->mem[rva + i]);
            }
            id = str_new16(X, t.data, t.count);
            vec_free(&t);
        }
    }
    vec_push(&X->interned, (u32)rva);
    vec_push(&X->interned, id);
    return id;
}

// ---- exceptions ----

// Base classes of runtime exceptions (Java and .NET) by simple name; user classes come from the module's types.
const char* const EXC_BASES[][2] = {
    { "Exception", "Throwable" }, { "Error", "Throwable" }, { "RuntimeException", "Exception" },
    { "ArithmeticException", "RuntimeException" }, { "ArrayIndexOutOfBoundsException", "IndexOutOfBoundsException" },
    { "StringIndexOutOfBoundsException", "IndexOutOfBoundsException" }, { "IndexOutOfBoundsException", "RuntimeException" },
    { "NullPointerException", "RuntimeException" }, { "ClassCastException", "RuntimeException" },
    { "NegativeArraySizeException", "RuntimeException" }, { "IllegalArgumentException", "RuntimeException" },
    { "NumberFormatException", "IllegalArgumentException" }, { "IllegalStateException", "RuntimeException" },
    { "UnsupportedOperationException", "RuntimeException" }, { "ArrayStoreException", "RuntimeException" },
    { "IOException", "Exception" }, { "InterruptedException", "Exception" },
    // .NET
    { "SystemException", "Exception" }, { "DivideByZeroException", "ArithmeticException_NET" },
    { "OverflowException", "ArithmeticException_NET" }, { "ArithmeticException_NET", "SystemException" },
    { "IndexOutOfRangeException", "SystemException" }, { "NullReferenceException", "SystemException" },
    { "InvalidCastException", "SystemException" }, { "ArgumentException", "SystemException" },
    { "ArgumentOutOfRangeException", "ArgumentException" }, { "ArgumentNullException", "ArgumentException" },
    { "InvalidOperationException", "SystemException" }, { "NotSupportedException", "SystemException" },
    { "FormatException", "SystemException" }, { "KeyNotFoundException", "SystemException" },
    { "NotImplementedException", "SystemException" },
};

const char* short_name(const char* s) {
    const char* r = s;
    for (const char* p = s; *p; ++p)
        if (*p == '.' || *p == '/' || *p == '$' || *p == '+') r = p + 1;
    return r;
}

// Number of type arguments of "<A, B<C, D>>" (top-level commas + 1).
u32 net_type_arity(const char* lt) {
    u32 n = 1;
    int depth = 0;
    for (const char* p = lt; *p; ++p) {
        if (*p == '<') ++depth;
        else if (*p == '>' && --depth == 0) break;
        else if (*p == ',' && depth == 1) ++n;
    }
    return n;
}

// VmType id of a class by its (short or full) name, VM_NONE.
// The class part of a type name without its package / descriptor wrapping: "com.x.Fn$Tri", "Lcom/x/Fn$Tri;" ->
// "Fn$Tri" (nested classes keep their outer class: `Tri` and `Fn$Tri` are different types).
void class_tail(const char* s, char* buf, u32 cap) {
    const char* r = s;
    for (const char* p = s; *p; ++p)
        if (*p == '.' || *p == '/') r = p + 1;
    snprintf(buf, cap, "%s", r);
    const u32 n = (u32)strlen(buf);
    if (n && buf[n - 1] == ';') buf[n - 1] = 0;
}

u32 vm_type_by_name(VeCtx* X, const char* name) {
    if (!X->m) return VM_NONE;
    const char* sn = name;
    char want[128], have[128];
    class_tail(sn, want, sizeof(want));
    u32 loose = VM_NONE;
    for (u32 i = 0; i < X->m->type_count; ++i) {
        const char* tn = vm_str(X->m, X->m->types[i].name);
        if (!strcmp(tn, sn)) return i;
        class_tail(tn, have, sizeof(have));
        if (!strcmp(have, want)) return i;
        if (loose == VM_NONE && !strcmp(short_name(tn), short_name(sn))) loose = i;
    }
    // .NET generic instances: Box<string> is the type Box`1
    const char* lt = X->isa == ISA_CIL ? strchr(name, '<') : nullptr;
    if (lt && lt > name) {
        char base[96];
        snprintf(base, sizeof(base), "%.*s`%u", (int)(lt - name), name, net_type_arity(lt));
        for (u32 i = 0; i < X->m->type_count; ++i)
            if (!strcmp(short_name(vm_str(X->m, X->m->types[i].name)), short_name(base))) return i;
    }
    return loose;
}

// Is class `cls` (simple name) `base` or derived from it?
bool class_is(VeCtx* X, const char* cls, const char* base) {
    char cur[96], wantb[96];
    class_tail(cls, cur, sizeof(cur));                           // (Shade$1, not 1)
    class_tail(base, wantb, sizeof(wantb));
    const char* want = wantb;
    if (!strcmp(want, "Object") || !strcmp(want, "object")) return true;
    for (u32 guard = 0; guard < 32 && cur[0]; ++guard) {
        if (!strcmp(cur, want)) return true;
        if (!strchr(cur, '$') && !strchr(want, '$') && !strcmp(short_name(cur), short_name(want))) return true;   // (.NET A+B)
        if (!strcmp(want, "ArithmeticException") && !strcmp(cur, "ArithmeticException_NET")) return true;
        if (!strcmp(want, "Throwable") && !strcmp(cur, "Exception")) return true;
        const char* next = nullptr;
        for (const auto& e : EXC_BASES)
            if (!strcmp(e[0], cur)) { next = e[1]; break; }
        if (!next) {
            const u32 t = vm_type_by_name(X, cur);
            if (t != VM_NONE && X->m->types[t].base) next = vm_str(X->m, X->m->types[t].base);
        }
        if (!next) return false;
        class_tail(next, cur, sizeof(cur));
    }
    return false;
}

// `A | B` (a multi-catch type printed as one type token): any of them.
bool class_is_any(VeCtx* X, const char* cls, const char* types) {
    char buf[96];
    snprintf(buf, sizeof(buf), "%s", types);
    for (char* p = buf; p && *p;) {
        char* bar = strchr(p, '|');
        if (bar) *bar = 0;
        while (*p == ' ') ++p;
        u32 n = (u32)strlen(p);
        while (n && p[n - 1] == ' ') p[--n] = 0;
        if (class_is(X, cls, p)) return true;
        p = bar ? bar + 1 : nullptr;
    }
    return false;
}

VeFlow throw_new(VeCtx* X, const char* cls) {
    // the .NET runtime's arithmetic exceptions have their own names
    const bool net = X->isa == ISA_CIL;
    if (net && !strcmp(cls, "ArithmeticException")) cls = "DivideByZeroException";
    if (net && !strcmp(cls, "ArrayIndexOutOfBoundsException")) cls = "IndexOutOfRangeException";
    if (net && !strcmp(cls, "NullPointerException")) cls = "NullReferenceException";
    if (net && !strcmp(cls, "ClassCastException")) cls = "InvalidCastException";
    if (net && !strcmp(cls, "NegativeArraySizeException")) cls = "OverflowException";
    if (X->isa == ISA_WASM) { abortf(X, "wasm trap (%s)", cls); return F_ABORT; }
    X->exc = vref(heap_new(X, OB_OBJ, cls));
    return F_THROW;
}

// ---- tokens -> AST ----

struct VeParser {
    VeCtx* X;
    VeFunc* fn;
    u32 pos;
    bool bad;
    char why[200];
};

const VeTok* pk(VeParser* P, u32 k = 0) {
    static const VeTok END = { DTK_PUNCT, "", NONE, RVA_NONE };
    return P->pos + k < P->fn->toks.count ? &P->fn->toks.data[P->pos + k] : &END;
}
bool is(const VeTok* t, const char* s) { return !strcmp(t->text, s); }
bool at(VeParser* P, const char* s, u32 k = 0) { return is(pk(P, k), s) && pk(P, k)->kind != DTK_STRING; }
bool fail(VeParser* P, const char* what) {
    if (!P->bad) snprintf(P->why, sizeof(P->why), "parse: %s at token %u '%s'", what, P->pos, pk(P)->text);
    P->bad = true;
    return false;
}
bool expect(VeParser* P, const char* s) {
    if (!at(P, s)) return fail(P, s);
    ++P->pos;
    return true;
}

u32 node(VeParser* P, u8 kind) {
    VeNode* n = vec_push(&P->X->nodes);
    if (!n) { P->bad = true; return 0; }
    n->kind = kind;
    n->a = n->b = n->c = n->d = n->first = n->next = NONE;
    n->tok = P->pos;
    return P->X->nodes.count - 1;
}
VeNode& N(VeCtx* X, u32 i) { return X->nodes.data[i]; }

u32 local_find(VeFunc* fn, const char* name) {
    for (u32 i = 0; i < fn->locals.count; ++i)
        if (!strcmp(fn->locals.data[i].name, name)) return i;
    return NONE;
}
u32 local_get(VeFunc* fn, const char* name, u32 type) {
    u32 i = local_find(fn, name);
    if (i == NONE) {
        VeLocal* l = vec_push(&fn->locals);
        if (!l) return NONE;
        snprintf(l->name, sizeof(l->name), "%s", name);
        i = fn->locals.count - 1;
    }
    if (type) fn->locals.data[i].type = type;
    return i;
}

// A type at the current position: DTK_TYPE tokens plus trailing `*` / `[` `]`. 0 when none.
u32 parse_type(VeParser* P) {
    if (pk(P)->kind != DTK_TYPE) return 0;
    char buf[96] = {};
    u32 n = 0;
    while (pk(P)->kind == DTK_TYPE) {
        n += (u32)snprintf(buf + n, sizeof(buf) - n, "%s%s", n ? " " : "", pk(P)->text);
        ++P->pos;
        if (n >= sizeof(buf) - 1) break;
    }
    for (;;) {
        if (at(P, "*")) { n += (u32)snprintf(buf + n, sizeof(buf) - n, "*"); ++P->pos; continue; }
        if (at(P, "[") && at(P, "]", 1)) { n += (u32)snprintf(buf + n, sizeof(buf) - n, "[]"); P->pos += 2; continue; }
        break;
    }
    if (!strncmp(buf, "struct ", 7)) {                          // the function's own struct_N (parse_struct)
        char t[96];
        snprintf(t, sizeof(t), "struct F%u_%s", P->fn->func, buf + 7);
        return type_parse(P->X, t);
    }
    return type_parse(P->X, buf);
}

u32 parse_expr(VeParser* P, int min_prec = 0);
u32 parse_stmt(VeParser* P);

struct VeBinOp {
    const char* s;
    int prec;
    u8 op;
};
const VeBinOp BINOPS[] = {
    { "||", 1, 0xFE }, { "&&", 2, 0xFD }, { "|", 3, OP_OR }, { "^", 4, OP_XOR }, { "&", 5, OP_AND }, { "==", 6, OP_EQ },
    { "!=", 6, OP_NE }, { "<", 7, OP_LT }, { "<=", 7, OP_LE }, { ">", 7, OP_GT }, { ">=", 7, OP_GE }, { "<<", 8, OP_SHL },
    { ">>", 8, OP_SHR }, { ">>>", 8, OP_USHR }, { "+", 9, OP_ADD }, { "-", 9, OP_SUB }, { "*", 10, OP_MUL }, { "/", 10, OP_DIV }, { "%", 10, OP_REM },
};
const VeBinOp ASSIGNOPS[] = {
    { "=", 0, OP_SET }, { "+=", 0, OP_ADD }, { "-=", 0, OP_SUB }, { "*=", 0, OP_MUL }, { "/=", 0, OP_DIV },
    { "%=", 0, OP_REM }, { "<<=", 0, OP_SHL }, { ">>=", 0, OP_SHR }, { ">>>=", 0, OP_USHR }, { "&=", 0, OP_AND }, { "|=", 0, OP_OR }, { "^=", 0, OP_XOR },
};

u32 parse_args(VeParser* P) {          // after '(' ... ')': first argument node (linked by next)
    u32 first = NONE, last = NONE;
    if (at(P, ")")) { ++P->pos; return NONE; }
    for (;;) {
        const u32 e = parse_expr(P, 0);
        if (P->bad) return NONE;
        if (last == NONE) first = e;
        else N(P->X, last).next = e;
        last = e;
        if (at(P, ",")) { ++P->pos; continue; }
        expect(P, ")");
        return first;
    }
}

// Is `(` at the current position a cast? A type token inside, then `)`, then the start of an operand.
bool is_cast(VeParser* P) {
    if (!at(P, "(") || pk(P, 1)->kind != DTK_TYPE) return false;
    u32 k = 1;
    while (pk(P, k)->kind == DTK_TYPE) ++k;
    for (;;) {
        if (is(pk(P, k), "*")) { ++k; continue; }
        if (is(pk(P, k), "[") && is(pk(P, k + 1), "]")) { k += 2; continue; }
        break;
    }
    if (!is(pk(P, k), ")")) return false;
    const VeTok* nx = pk(P, k + 1);
    if (nx->kind == DTK_PUNCT) return is(nx, "(") || is(nx, "-") || is(nx, "!") || is(nx, "~") || is(nx, "*") || is(nx, "&");
    if (nx->kind == DTK_TYPE) return !is(pk(P, k + 2), ".") || true;
    return true;
}

// Is `(` at the current position a Java lambda parameter list `() ->` or `(p0, p1) ->`?
bool is_lambda_parens(VeParser* P) {
    if (!java_vm(P->X) || !at(P, "(")) return false;
    if (at(P, ")", 1) && at(P, "->", 2)) return true;
    u32 k = 1;
    for (;;) {
        if (pk(P, k)->kind == DTK_TYPE) {
            while (pk(P, k)->kind == DTK_TYPE) ++k;
            while (is(pk(P, k), "*") || (is(pk(P, k), "[") && is(pk(P, k + 1), "]"))) k += is(pk(P, k), "*") ? 1 : 2;
        }
        if (pk(P, k)->kind != DTK_PARAM && pk(P, k)->kind != DTK_VAR) return false;
        ++k;
        if (is(pk(P, k), ",")) { ++k; continue; }
        break;
    }
    return is(pk(P, k), ")") && is(pk(P, k + 1), "->");
}

u32 parse_primary(VeParser* P) {
    VeCtx* X = P->X;
    const VeTok* t = pk(P);
    if (t->kind == DTK_NUMBER) {
        const char* s = t->text;
        ++P->pos;
        const size_t len = strlen(s);
        const bool isf = strpbrk(s, ".eEn") && !(s[0] == '0' && (s[1] == 'x' || s[1] == 'X'));
        if (isf || !strcmp(s, "inf") || !strcmp(s, "-inf") || !strcmp(s, "nan") || !strcmp(s, "-nan")) {
            const u32 n = node(P, E_FNUM);
            N(X, n).op = len && (s[len - 1] == 'f' || s[len - 1] == 'F') ? 1 : 0;
            if (strstr(s, "nan")) N(X, n).fnum = NAN;
            else if (strstr(s, "inf")) N(X, n).fnum = s[0] == '-' ? -INFINITY : INFINITY;
            else N(X, n).fnum = strtod(s, nullptr);
            return n;
        }
        if (s[0] == '\'') {                                      // 'c' (DFO_CHAR) and its escapes
            const u32 n = node(P, E_NUM);
            i64 v = (u8)s[1];
            if (s[1] == '\\') {
                switch (s[2]) {
                    case 'n': v = 10; break; case 't': v = 9; break; case 'r': v = 13; break; case '0': v = 0; break;
                    case 'x': v = strtoll(s + 3, nullptr, 16); break;
                    default: v = (u8)s[2]; break;
                }
            }
            N(X, n).num = v;
            N(X, n).op = 2;                                       // (managed code: a char)
            return n;
        }
        // C literal types (the text is C: `x >= 0xFFFFFF9C` is an unsigned compare): decimal int / long long, hex /
        // octal int / unsigned int / long long / unsigned long long, suffixes u / l / ll / i64
        const u32 n = node(P, E_NUM);
        char* end = nullptr;
        const u64 v = strtoull(s, &end, 0);
        bool uns = false, ll = false;
        for (const char* q = end; q && *q; ++q) {
            if (*q == 'u' || *q == 'U') uns = true;
            if (*q == 'l' || *q == 'L') { if (q[1] == 'l' || q[1] == 'L' || java_vm(X)) ll = true; }
            else if (*q == '6') ll = true;
        }
        const bool dec = !(s[0] == '0' && s[1]);
        u8 bits = 32;
        if (ll || v > 0xFFFFFFFFull || (dec && !uns && v > 0x7FFFFFFFull)) bits = 64;
        if (bits == 32 && !uns && !dec && v > 0x7FFFFFFFull) uns = true;
        if (bits == 64 && !uns && !dec && v > 0x7FFFFFFFFFFFFFFFull) uns = true;
        N(X, n).num = (i64)v;
        N(X, n).type = type_int(X, bits, uns);
        return n;
    }
    if (t->kind == DTK_STRING) {
        const u32 n = node(P, E_STR);
        N(X, n).num = t->ref;                                     // the literal's rva
        ++P->pos;
        return n;
    }
    if (java_vm(X) && (t->kind == DTK_VAR || t->kind == DTK_PARAM) && at(P, "->", 1)) {
        const u32 n = node(P, E_LAMBDA);
        const u32 pn = node(P, E_VAR);
        N(X, pn).num = local_get(P->fn, t->text, 0);
        N(X, n).first = pn;
        N(X, n).num = 1;
        P->pos += 2;
        N(X, n).a = parse_expr(P, 0);
        return n;
    }
    if (t->kind == DTK_VAR || t->kind == DTK_PARAM) {
        const u32 n = node(P, E_VAR);
        N(X, n).num = local_get(P->fn, t->text, 0);
        ++P->pos;
        return n;
    }
    if (t->kind == DTK_GLOBAL) {
        const u32 n = node(P, E_GLOBAL);
        N(X, n).num = t->ref;
        ++P->pos;
        return n;
    }
    if (t->kind == DTK_FUNC) {                                   // a call of a function by name (no receiver)
        const u32 n = node(P, E_CALL);                           // tok = the name
        ++P->pos;
        if (!at(P, "(")) { N(X, n).kind = E_FUNCREF; N(X, n).num = t->ref; return n; }
        ++P->pos;
        N(X, n).first = parse_args(P);
        return n;
    }
    if (t->kind == DTK_TYPE) {                                   // Type.member (static) or a type operand
        const u32 n = node(P, E_TYPE);
        N(X, n).type = parse_type(P);
        return n;
    }
    if (t->kind == DTK_KEYWORD) {
        if (is(t, "null")) { ++P->pos; return node(P, E_NULL); }
        if (is(t, "true") || is(t, "false")) { const u32 n = node(P, E_NUM); N(X, n).num = is(t, "true"); N(X, n).op = 3; ++P->pos; return n; }
        if (is(t, "default") && at(P, "(", 1)) {
            P->pos += 2;
            const u32 n = node(P, E_DEFAULT);
            u32 ty = parse_type(P);
            if (!ty && !at(P, ")")) { ty = type_parse(X, pk(P)->text); ++P->pos; }
            N(X, n).type = ty;
            expect(P, ")");
            return n;
        }
        if (is(t, "super") || is(t, "base")) {
            const u32 tok = P->pos++;
            const u32 sn = node(P, E_SUPER);
            if (at(P, "(")) {
                ++P->pos;
                const u32 n = node(P, E_CALL);
                N(X, n).tok = tok;
                N(X, n).a = sn;
                N(X, n).first = parse_args(P);
                return n;
            }
            return sn;
        }
        if (is(t, "this")) {
            const u32 tok = P->pos++;
            const u32 tn = node(P, E_VAR);
            N(X, tn).num = local_get(P->fn, "this", 0);
            if (at(P, "(")) {
                ++P->pos;
                const u32 n = node(P, E_CALL);
                N(X, n).tok = tok;
                N(X, n).a = tn;
                N(X, n).first = parse_args(P);
                return n;
            }
            return tn;
        }
        if (is(t, "new")) {
            ++P->pos;
            const u32 n = node(P, E_NEW);
            // new T[n] / new T[n][m] (managed arrays) or new T(args)
            char buf[96] = {};
            u32 len = 0;
            while (pk(P)->kind == DTK_TYPE) { len += (u32)snprintf(buf + len, sizeof(buf) - len, "%s%s", len ? " " : "", pk(P)->text); ++P->pos; }
            if (!len) { fail(P, "type after new"); return n; }
            if (at(P, "[")) {
                ++P->pos;
                N(X, n).kind = E_NEWARR;
                N(X, n).a = parse_expr(P, 0);
                expect(P, "]");
                char at_[100];
                snprintf(at_, sizeof(at_), "%s[]", buf);
                while (at(P, "[") && at(P, "]", 1)) { strncat(at_, "[]", sizeof(at_) - strlen(at_) - 1); P->pos += 2; }
                N(X, n).type = type_parse(X, at_);
                return n;
            }
            N(X, n).type = type_parse(X, buf);
            if (!expect(P, "(")) return n;
            N(X, n).first = parse_args(P);
            return n;
        }
        if (is(t, "sizeof")) { fail(P, "sizeof"); return node(P, E_NULL); }
    }
    if (t->kind == DTK_LABEL) { fail(P, "label in expression"); return node(P, E_NULL); }
    if (is_lambda_parens(P)) {
        ++P->pos;
        const u32 n = node(P, E_LAMBDA);
        u32 first = NONE, last = NONE, np = 0;
        if (!at(P, ")")) {
            for (;;) {
                u32 pty = 0;
                if (pk(P)->kind == DTK_TYPE) pty = parse_type(P);
                const VeTok* pt = pk(P);
                const u32 pn = node(P, E_VAR);
                N(X, pn).num = local_get(P->fn, pt->text, pty);
                ++P->pos;
                if (last == NONE) first = pn;
                else N(X, last).next = pn;
                last = pn;
                ++np;
                if (at(P, ",")) { ++P->pos; continue; }
                break;
            }
        }
        expect(P, ")");
        expect(P, "->");
        N(X, n).first = first;
        N(X, n).num = np;
        N(X, n).a = parse_expr(P, 0);
        return n;
    }
    if (at(P, "(")) {
        ++P->pos;
        const u32 e = parse_expr(P, 0);
        expect(P, ")");
        return e;
    }
    fail(P, "expression");
    ++P->pos;
    return node(P, E_NULL);
}

u32 parse_postfix(VeParser* P, u32 e) {
    VeCtx* X = P->X;
    for (;;) {
        if (P->bad) return e;
        if (at(P, "::")) {
            ++P->pos;
            ++P->pos;
            const u32 n = node(P, E_MREF);
            N(X, n).tok = P->pos - 1;
            N(X, n).a = e;
            e = n;
            continue;
        }
        if (at(P, ".") || at(P, "->")) {
            const bool arrow = at(P, "->");
            ++P->pos;
            const VeTok* m = pk(P);
            ++P->pos;
            if (m->kind == DTK_FUNC && at(P, "(")) {             // receiver.Method(args)
                ++P->pos;
                const u32 n = node(P, E_CALL);
                N(X, n).tok = P->pos - 2;
                N(X, n).a = e;
                N(X, n).first = parse_args(P);
                e = n;
                continue;
            }
            const u32 n = node(P, arrow ? E_ARROW : E_FIELD);
            N(X, n).tok = P->pos - 1;
            N(X, n).a = e;
            e = n;
            continue;
        }
        if (at(P, "[")) {
            ++P->pos;
            const u32 n = node(P, E_INDEX);
            N(X, n).a = e;
            N(X, n).b = parse_expr(P, 0);
            expect(P, "]");
            e = n;
            continue;
        }
        if (at(P, "++") || at(P, "--")) {
            const u32 n = node(P, E_POSTINC);
            N(X, n).op = at(P, "--");
            N(X, n).a = e;
            ++P->pos;
            e = n;
            continue;
        }
        if (at(P, "(") && N(X, e).kind != E_TYPE) {               // call through an expression (function pointer)
            ++P->pos;
            const u32 n = node(P, E_CALL);
            N(X, n).b = e;
            N(X, n).first = parse_args(P);
            e = n;
            continue;
        }
        return e;
    }
}

u32 parse_unary(VeParser* P) {
    VeCtx* X = P->X;
    if (is_cast(P)) {
        ++P->pos;
        const u32 n = node(P, E_CAST);
        N(X, n).type = parse_type(P);
        expect(P, ")");
        N(X, n).a = parse_unary(P);
        return n;
    }
    static const struct { const char* s; u8 k; } UN[] = {
        { "-", E_NEG }, { "!", E_NOT }, { "~", E_BITNOT }, { "*", E_DEREF }, { "&", E_ADDR }, { "++", E_PREINC }, { "--", E_PREINC },
    };
    for (const auto& u : UN)
        if (at(P, u.s)) {
            const bool dec = at(P, "--");
            ++P->pos;
            const u32 n = node(P, u.k);
            N(X, n).op = dec;
            N(X, n).a = parse_unary(P);
            if (u.k == E_ADDR && N(X, N(X, n).a).kind == E_VAR) P->fn->locals.data[N(X, N(X, n).a).num].addressed = true;
            return n;
        }
    if (at(P, "+")) { ++P->pos; return parse_unary(P); }
    return parse_postfix(P, parse_primary(P));
}

u32 parse_expr(VeParser* P, int min_prec) {
    VeCtx* X = P->X;
    u32 lhs = parse_unary(P);
    for (;;) {
        if (P->bad) return lhs;
        const VeTok* t = pk(P);
        if (t->kind == DTK_KEYWORD && (is(t, "instanceof") || is(t, "as") || is(t, "is")) && min_prec <= 7) {
            const bool inst = !is(t, "as");
            ++P->pos;
            const u32 n = node(P, inst ? E_INSTOF : E_AS);
            N(X, n).a = lhs;
            N(X, n).type = parse_type(P);
            lhs = n;
            continue;
        }
        if (t->kind != DTK_PUNCT) return lhs;
        if (min_prec == 0) {
            for (const VeBinOp& a : ASSIGNOPS)
                if (is(t, a.s)) {
                    ++P->pos;
                    const u32 n = node(P, E_ASSIGN);
                    N(X, n).op = a.op;
                    N(X, n).a = lhs;
                    N(X, n).b = parse_expr(P, 0);
                    return n;
                }
            if (is(t, "?")) {
                ++P->pos;
                const u32 n = node(P, E_TERN);
                N(X, n).a = lhs;
                N(X, n).b = parse_expr(P, 0);
                expect(P, ":");
                N(X, n).c = parse_expr(P, 0);
                return n;
            }
        }
        const VeBinOp* op = nullptr;
        for (const VeBinOp& b : BINOPS)
            if (is(t, b.s)) { op = &b; break; }
        if (!op || op->prec + 1 <= min_prec) return lhs;
        ++P->pos;
        const u32 rhs = parse_expr(P, op->prec + 1);
        const u32 n = node(P, op->op == 0xFE ? E_LOR : op->op == 0xFD ? E_LAND : E_BIN);
        N(X, n).op = op->op;
        N(X, n).a = lhs;
        N(X, n).b = rhs;
        lhs = n;
        // ternary below an operator: `a + b ? c : d` binds as `(a + b) ? c : d`, handled by the min_prec 0 loop
        if (min_prec == 0) continue;
    }
}

u32 parse_block(VeParser* P) {           // '{' stmts '}'
    const u32 b = node(P, N_BLOCK);
    if (!expect(P, "{")) return b;
    u32 last = NONE;
    while (!P->bad && !at(P, "}")) {
        if (P->pos >= P->fn->toks.count) { fail(P, "end of text in block"); break; }
        const u32 s = parse_stmt(P);
        if (s == NONE) continue;
        if (last == NONE) N(P->X, b).first = s;
        else N(P->X, last).next = s;
        last = s;
        while (N(P->X, last).next != NONE) last = N(P->X, last).next;    // a declaration list returns a chain
    }
    expect(P, "}");
    return b;
}

// A statement or a block in statement position (if / loop bodies).
u32 parse_body(VeParser* P) {
    if (at(P, "{")) return parse_block(P);
    const u32 b = node(P, N_BLOCK);
    N(P->X, b).first = parse_stmt(P);
    return b;
}

// type name [= init] {, name [= init]} ;  -> a chain of N_DECL nodes
u32 parse_decl(VeParser* P, u32 type, bool need_semi) {
    VeCtx* X = P->X;
    u32 first = NONE, last = NONE;
    for (;;) {
        const VeTok* v = pk(P);
        if (v->kind != DTK_VAR && v->kind != DTK_PARAM) { fail(P, "declared name"); return first; }
        ++P->pos;
        u32 vt = type;
        // `char name[16]`: an escaped array; not used by the managed front ends
        u32 count = 0;                                          // `T name[N]` (escaped stack arrays)
        while (at(P, "[")) {
            if (pk(P, 1)->kind != DTK_NUMBER || !is(pk(P, 2), "]")) { fail(P, "array size"); return first; }
            const u32 d = (u32)strtoul(pk(P, 1)->text, nullptr, 0);
            count = count ? count * d : d;
            P->pos += 3;
        }
        const u32 n = node(P, N_DECL);
        N(X, n).num = local_get(P->fn, v->text, vt);
        if (count) P->fn->locals.data[N(X, n).num].arr = count;
        N(X, n).type = vt;
        if (at(P, "=")) {
            ++P->pos;
            N(X, n).a = parse_expr(P, 0);
        }
        if (last == NONE) first = n;
        else N(X, last).next = n;
        last = n;
        if (at(P, ",")) {
            ++P->pos;
            // `int a, *b` is not emitted; same type
            continue;
        }
        break;
    }
    if (need_semi) expect(P, ";");
    return first;
}

bool starts_decl(VeParser* P) {
    if (pk(P)->kind != DTK_TYPE) return false;
    u32 k = 0;
    while (pk(P, k)->kind == DTK_TYPE) ++k;
    while (is(pk(P, k), "*") || (is(pk(P, k), "[") && is(pk(P, k + 1), "]"))) k += is(pk(P, k), "*") ? 1 : 2;
    return pk(P, k)->kind == DTK_VAR || pk(P, k)->kind == DTK_PARAM;
}

u32 parse_stmt(VeParser* P) {
    VeCtx* X = P->X;
    const VeTok* t = pk(P);
    if (P->bad) return NONE;
    if (at(P, ";")) { ++P->pos; return node(P, N_EMPTY); }
    if (at(P, "{")) return parse_block(P);
    if (t->kind == DTK_LABEL && is(pk(P, 1), ":")) {
        const u32 n = node(P, N_LABEL);
        P->pos += 2;
        return n;
    }
    if (t->kind == DTK_KEYWORD) {
        if (is(t, "if")) {
            ++P->pos;
            const u32 n = node(P, N_IF);
            expect(P, "(");
            N(X, n).a = parse_expr(P, 0);
            expect(P, ")");
            N(X, n).b = parse_body(P);
            if (at(P, "else")) {
                ++P->pos;
                N(X, n).c = parse_body(P);
            }
            return n;
        }
        if (is(t, "while")) {
            ++P->pos;
            const u32 n = node(P, N_WHILE);
            expect(P, "(");
            N(X, n).a = parse_expr(P, 0);
            expect(P, ")");
            N(X, n).b = parse_body(P);
            return n;
        }
        if (is(t, "do")) {
            ++P->pos;
            const u32 n = node(P, N_DO);
            N(X, n).b = parse_body(P);
            expect(P, "while");
            expect(P, "(");
            N(X, n).a = parse_expr(P, 0);
            if (at(P, ");")) ++P->pos;                            // (`} while (c);` closes with one token)
            else {
                expect(P, ")");
                expect(P, ";");
            }
            return n;
        }
        if (is(t, "for")) {
            ++P->pos;
            const u32 n = node(P, N_FOR);
            expect(P, "(");
            if (!at(P, ";")) {
                if (starts_decl(P)) { const u32 ty = parse_type(P); N(X, n).c = parse_decl(P, ty, false); }
                else { const u32 e = node(P, N_EXPR); N(X, e).a = parse_expr(P, 0); N(X, n).c = e; }
            }
            expect(P, ";");
            if (!at(P, ";")) N(X, n).a = parse_expr(P, 0);
            expect(P, ";");
            if (!at(P, ")")) {
                const u32 e = node(P, N_EXPR);
                N(X, e).a = parse_expr(P, 0);
                u32 last = e;
                while (at(P, ",")) {               // for (...; ...; i++, j++)
                    ++P->pos;
                    const u32 e2 = node(P, N_EXPR);
                    N(X, e2).a = parse_expr(P, 0);
                    N(X, last).next = e2;
                    last = e2;
                }
                N(X, n).d = e;
            }
            expect(P, ")");
            N(X, n).b = parse_body(P);
            return n;
        }
        if (is(t, "switch")) {
            ++P->pos;
            const u32 n = node(P, N_SWITCH);
            expect(P, "(");
            N(X, n).a = parse_expr(P, 0);
            expect(P, ")");
            N(X, n).b = parse_block(P);
            return n;
        }
        if (is(t, "case")) {
            ++P->pos;
            const u32 n = node(P, N_CASE);
            N(X, n).a = parse_expr(P, 1);           // no ternary / assignment: stops at ':'
            expect(P, ":");
            return n;
        }
        if (is(t, "default") && at(P, ":", 1)) {
            ++P->pos;
            const u32 n = node(P, N_DEFAULT);
            expect(P, ":");
            return n;
        }
        if (is(t, "lock") || is(t, "synchronized")) {
            ++P->pos;
            const u32 n = node(P, N_LOCK);
            expect(P, "(");
            N(X, n).a = parse_expr(P, 0);
            expect(P, ")");
            N(X, n).b = parse_body(P);
            return n;
        }
        if (is(t, "using")) {
            ++P->pos;
            const u32 n = node(P, N_USING);
            expect(P, "(");
            if (starts_decl(P)) {
                const u32 ty = parse_type(P);
                N(X, n).a = parse_decl(P, ty, false);
            } else {
                const u32 e = node(P, N_EXPR);
                N(X, e).a = parse_expr(P, 0);
                N(X, n).a = e;
            }
            expect(P, ")");
            N(X, n).b = parse_body(P);
            return n;
        }
        if (is(t, "foreach")) {
            ++P->pos;
            const u32 n = node(P, N_FOREACH);
            expect(P, "(");
            const u32 ty = parse_type(P);
            const VeTok* v = pk(P);
            if (v->kind != DTK_VAR && v->kind != DTK_PARAM) { fail(P, "foreach variable"); return n; }
            ++P->pos;
            N(X, n).type = ty;
            N(X, n).num = local_get(P->fn, v->text, ty);
            expect(P, "in");
            N(X, n).a = parse_expr(P, 0);
            expect(P, ")");
            N(X, n).b = parse_body(P);
            return n;
        }
        if (is(t, "break") || is(t, "continue")) {
            const u32 n = node(P, is(t, "break") ? N_BREAK : N_CONTINUE);
            ++P->pos;
            expect(P, ";");
            return n;
        }
        if (is(t, "return")) {
            ++P->pos;
            const u32 n = node(P, N_RETURN);
            if (!at(P, ";")) N(X, n).a = parse_expr(P, 0);
            expect(P, ";");
            return n;
        }
        if (is(t, "throw")) {
            ++P->pos;
            const u32 n = node(P, N_THROW);
            if (!at(P, ";")) N(X, n).a = parse_expr(P, 0);
            expect(P, ";");
            return n;
        }
        if (is(t, "goto")) {
            ++P->pos;
            const u32 n = node(P, N_GOTO);
            if (pk(P)->kind != DTK_LABEL) { fail(P, "goto target"); return n; }
            N(X, n).tok = P->pos;
            ++P->pos;
            expect(P, ";");
            return n;
        }
        if (is(t, "try")) {
            ++P->pos;
            const u32 n = node(P, N_TRY);
            if (at(P, "(")) {
                ++P->pos;
                const u32 rblk = node(P, N_BLOCK);
                u32 rlast = NONE;
                while (!P->bad && !at(P, ")")) {
                    u32 r = NONE;
                    if (starts_decl(P)) {
                        const u32 ty = parse_type(P);
                        r = parse_decl(P, ty, false);
                    } else if ((pk(P)->kind == DTK_VAR || pk(P)->kind == DTK_PARAM) && at(P, "=", 1)) {
                        r = node(P, N_DECL);
                        N(X, r).num = local_get(P->fn, pk(P)->text, 0);
                        P->pos += 2;
                        N(X, r).a = parse_expr(P, 0);
                    } else {
                        r = node(P, N_EXPR);
                        N(X, r).a = parse_expr(P, 0);
                    }
                    if (r != NONE) {
                        if (rlast == NONE) N(X, rblk).first = r;
                        else N(X, rlast).next = r;
                        rlast = r;
                        while (N(X, rlast).next != NONE) rlast = N(X, rlast).next;
                    }
                    if (at(P, ";")) { ++P->pos; continue; }
                    break;
                }
                expect(P, ")");
                N(X, n).c = rblk;
            }
            N(X, n).a = parse_block(P);
            u32 last = NONE;
            while (!P->bad && (at(P, "catch") || at(P, "finally") || at(P, "fault"))) {
                const bool fin = at(P, "finally"), flt = at(P, "fault");
                ++P->pos;
                const u32 h = node(P, fin ? N_FINALLY : flt ? N_FAULT : N_CATCH);
                N(X, h).num = NONE;                 // exception variable
                N(X, h).c = NONE;                   // `when` condition
                if (!fin && !flt && at(P, "(")) {
                    ++P->pos;
                    // catch (A | B v): types as a chain of E_TYPE nodes in `first`
                    u32 tl = NONE;
                    for (;;) {
                        const u32 tn = node(P, E_TYPE);
                        N(X, tn).type = parse_type(P);
                        if (!N(X, tn).type) { fail(P, "catch type"); break; }
                        if (tl == NONE) N(X, h).first = tn;
                        else N(X, tl).next = tn;
                        tl = tn;
                        if (at(P, "|")) { ++P->pos; continue; }
                        break;
                    }
                    if (pk(P)->kind == DTK_VAR || pk(P)->kind == DTK_PARAM) {
                        N(X, h).num = local_get(P->fn, pk(P)->text, 0);
                        ++P->pos;
                    }
                    expect(P, ")");
                }
                if (at(P, "when")) {
                    ++P->pos;
                    expect(P, "(");
                    if (at(P, ")")) {                       // when (/* filter below */): the body runs the filter
                        ++P->pos;                               // up to __endfilter(v), then the handler
                        N(X, h).op = 1;                          // c stays NONE
                    } else {
                        N(X, h).c = parse_expr(P, 0);
                        expect(P, ")");
                    }
                }
                N(X, h).a = parse_block(P);
                if (last == NONE) N(X, n).first = h;
                else N(X, last).next = h;
                last = h;
            }
            return n;
        }
        if (is(t, "__try")) { fail(P, "__try"); return NONE; }
    }
    if (starts_decl(P)) {
        const u32 ty = parse_type(P);
        return parse_decl(P, ty, true);
    }
    const u32 n = node(P, N_EXPR);
    N(X, n).a = parse_expr(P, 0);
    expect(P, ";");
    return n;
}

// `struct struct_1 { unsigned __int8 field_0; ... };` before the function (wasm memory structs).
void parse_struct(VeParser* P) {
    VeCtx* X = P->X;
    ++P->pos;                                                   // struct
    VeStruct* s = vec_push(&X->structs);
    if (!s) { P->bad = true; return; }
    snprintf(s->name, sizeof(s->name), "F%u_%s", P->fn->func, pk(P)->text);        // struct_N is per function
    ++P->pos;
    if (!expect(P, "{")) return;
    while (!P->bad && !at(P, "}")) {
        const u32 ty = parse_type(P);
        const VeTok* f = pk(P);
        ++P->pos;
        u32 arr = 0;
        if (at(P, "[")) { arr = (u32)strtoul(pk(P, 1)->text, nullptr, 0); P->pos += 3; }
        Vec<VeField>* fields = &X->structs.data[X->structs.count - 1].fields;
        u32 next = 0;                                           // members follow each other (padding has its own names)
        if (fields->count) {
            const VeField& pv = fields->data[fields->count - 1];
            next = pv.off + type_size(X, pv.type) * (pv.count ? pv.count : 1);
        }
        VeField* fl = vec_push(fields);
        if (fl) {
            snprintf(fl->name, sizeof(fl->name), "%s", f->text);
            fl->type = ty;
            fl->count = arr;
            fl->off = !strncmp(f->text, "field_", 6) ? (u32)strtoul(f->text + 6, nullptr, 16) : next;
        }
        expect(P, ";");
    }
    expect(P, "}");
    expect(P, ";");
}

void number(VeCtx* X, u32 n, u32* pre) {          // preorder ranges for goto containment
    if (n == NONE) return;
    VeNode& x = N(X, n);
    x.pre = (*pre)++;
    const u32 kids[4] = { x.a, x.b, x.c, x.d };
    for (u32 k : kids) number(X, k, pre);
    for (u32 c = x.first; c != NONE; c = N(X, c).next) number(X, c, pre);
    N(X, n).post = *pre - 1;
}

static const char* const VE_PUNCTS[] = { ">>>=", ">>>", ">>=", "<<=", "...", "::", "->", "++", "--", "<<", ">>", "<=", ">=",
                                         "==", "!=", "&&", "||", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=" };

// True if `id[0..len)` names a variable / parameter in the function's token stream (or a lambda parameter `p0..p9`).
bool is_known_var_name(const DecompOut* out, const char* id, u32 len) {
    if (len == 2 && id[0] == 'p' && id[1] >= '0' && id[1] <= '9') return true;
    for (u32 i = 0; i < out->toks.count; ++i) {
        const DcTok& k = out->toks.data[i];
        if (k.kind != DTK_VAR && k.kind != DTK_PARAM) continue;
        const char* s = out->pool.data + k.text;
        if (strlen(s) == len && !memcmp(s, id, len)) return true;
    }
    return false;
}

// Re-lexes a single-token inlined Java lambda body (`java_idioms.cpp` inline_jvm_lambda_expr) into VeToks.
bool lex_java_lambda_expr(VeFunc* fn, const DecompOut* out, const char* s) {
    bool prev_dot = false;
    for (const char* p = s; *p;) {
        if (*p == ' ' || *p == '\t') { ++p; continue; }
        u32 len = 1;
        u8 kind = DTK_PUNCT;
        if (*p >= '0' && *p <= '9') {
            kind = DTK_NUMBER;
            while (isalnum((u8)p[len]) || p[len] == '.') ++len;
            prev_dot = false;
        } else if (isalpha((u8)*p) || *p == '_' || *p == '$') {
            while (isalnum((u8)p[len]) || p[len] == '_' || p[len] == '$') ++len;
            const char* q = p + len;
            while (*q == ' ' || *q == '\t') ++q;
            if (!prev_dot && ((len == 4 && !memcmp(p, "null", 4)) || (len == 4 && !memcmp(p, "this", 4)) ||
                              (len == 4 && !memcmp(p, "true", 4)) || (len == 5 && !memcmp(p, "false", 5))))
                kind = DTK_KEYWORD;
            else if (*q == '(') kind = DTK_FUNC;
            else if (prev_dot) kind = DTK_GLOBAL;
            else if (*q == '.' && !is_known_var_name(out, p, len)) kind = DTK_TYPE;
            else kind = DTK_VAR;
            prev_dot = false;
        } else {
            for (const char* q : VE_PUNCTS)
                if (!strncmp(p, q, strlen(q))) { len = (u32)strlen(q); break; }
            prev_dot = (len == 1 && *p == '.');
        }
        const u32 off = fn->pool.count;
        for (u32 k = 0; k < len; ++k) vec_push(&fn->pool, p[k]);
        vec_push(&fn->pool, '\0');
        VeTok* v = vec_push(&fn->toks);
        if (!v) return false;
        v->kind = kind;
        v->text = (const char*)(uintptr_t)off;
        v->ref = NONE;
        v->site = RVA_NONE;
        p += len;
    }
    return true;
}

// Decompiles and parses analysis function f (cached).
VeFunc* get_func(VeCtx* X, u32 f) {
    for (u32 i = 0; i < X->funcs.count; ++i)
        if (X->funcs.data[i]->func == f) return X->funcs.data[i];
    VeFunc* fn = (VeFunc*)calloc(1, sizeof(VeFunc));
    if (!fn) return nullptr;
    fn->func = f;
    vec_push(&X->funcs, fn);
    if (!X->dc_ok) { snprintf(fn->why, sizeof(fn->why), "decompiler init failed"); return fn; }
    if (!decomp_function(&X->dc, f, 0, &X->out)) {
        snprintf(fn->why, sizeof(fn->why), "decompile failed: %s", X->out.warn);
        return fn;
    }
    if (X->dc.f.vm) fn->mem_bias = X->dc.f.vm->mem_bias;
    decomp_join(&X->out, &fn->text);
    vec_push(&fn->text, '\0');
    // copy the tokens (the decompiler's buffers are reused)
    for (u32 i = 0; i < X->out.pool.count; ++i) vec_push(&fn->pool, X->out.pool.data[i]);
    for (u32 i = 0; i < X->out.toks.count; ++i) {
        const DcTok& t = X->out.toks.data[i];
        if (t.kind == DTK_SPACE || t.kind == DTK_NEWLINE || t.kind == DTK_COMMENT) continue;
        const bool after_arrow = java_vm(X) && fn->toks.count > 0 &&
                                 fn->toks.data[fn->toks.count - 1].kind == DTK_PUNCT &&
                                 !strcmp(fn->pool.data + (uintptr_t)fn->toks.data[fn->toks.count - 1].text, "->");
        if (after_arrow && t.kind == DTK_VAR) {
            if (!lex_java_lambda_expr(fn, &X->out, X->out.pool.data + t.text)) return fn;
            continue;
        }
        if (t.kind != DTK_PUNCT) {
            VeTok* v = vec_push(&fn->toks);
            if (!v) return fn;
            v->kind = t.kind;
            v->text = (const char*)(uintptr_t)t.text;          // offset, fixed up below
            v->ref = t.ref;
            v->site = t.site;
            continue;
        }
        // punctuation tokens may hold several C tokens (" *)", ");", "[64];", ";;"): split them
        for (const char* p = X->out.pool.data + t.text; *p;) {
            if (*p == ' ') { ++p; continue; }
            u32 len = 1;
            u8 kind = DTK_PUNCT;
            if (*p >= '0' && *p <= '9') {
                kind = DTK_NUMBER;
                while (isalnum((u8)p[len])) ++len;
            } else {
                for (const char* q : VE_PUNCTS)
                    if (!strncmp(p, q, strlen(q))) { len = (u32)strlen(q); break; }
            }
            const u32 off = fn->pool.count;
            for (u32 k = 0; k < len; ++k) vec_push(&fn->pool, p[k]);
            vec_push(&fn->pool, '\0');
            VeTok* v = vec_push(&fn->toks);
            if (!v) return fn;
            v->kind = kind;
            v->text = (const char*)(uintptr_t)off;
            v->ref = NONE;
            v->site = RVA_NONE;
            p += len;
        }
    }
    for (u32 i = 0; i < fn->toks.count; ++i) fn->toks.data[i].text = fn->pool.data + (uintptr_t)fn->toks.data[i].text;
    VeParser P = { X, fn, 0, false, {} };
    while (at(&P, "struct") && P.pos < fn->toks.count) parse_struct(&P);
    // header: return type, name, (params)
    fn->ret_type = parse_type(&P);
    while (!P.bad && pk(&P)->kind != DTK_FUNC && P.pos < fn->toks.count) ++P.pos;   // calling convention words
    ++P.pos;
    expect(&P, "(");
    // managed instance methods omit `this` from the printed parameter list; restore it as param 0 for evaluation
    if (X->m && (java_vm(X) || X->isa == ISA_CIL)) {
        const u32 vmm = vm_method_starting(X->m, X->l->a.funcs[f].start);
        if (vmm != VM_NONE) {
            const u32 fl = X->m->methods[vmm].flags;
            const bool is_static = X->isa == ISA_CIL ? (fl & 0x0010u) != 0 : (fl & 0x0008u) != 0;
            if (!is_static && !(pk(&P)->kind == DTK_TYPE && is(pk(&P, 1), "this"))) {
                u32 tty = 0;
                if (X->m->methods[vmm].type < X->m->type_count) {
                    char tb[128];
                    vm_type_display(X->m, X->m->methods[vmm].type, tb, sizeof(tb));
                    tty = type_parse(X, short_name(tb));
                }
                local_get(fn, "this", tty);
                ++fn->nparams;
            }
        }
    }
    if (at(&P, "void") && at(&P, ")", 1)) P.pos += 2;
    else if (!at(&P, ")")) {
        for (;;) {
            const u32 ty = parse_type(&P);
            const VeTok* nm = pk(&P);
            if (nm->kind != DTK_PARAM && nm->kind != DTK_VAR) { fail(&P, "parameter name"); break; }
            ++P.pos;
            local_get(fn, nm->text, ty);
            ++fn->nparams;
            if (at(&P, ",")) { ++P.pos; continue; }
            if (at(&P, "...")) { fail(&P, "variadic"); break; }
            expect(&P, ")");
            break;
        }
    } else ++P.pos;
    fn->body = parse_block(&P);
    if (P.bad) { snprintf(fn->why, sizeof(fn->why), "%s", P.why); return fn; }
    u32 pre = 0;
    number(X, fn->body, &pre);
    fn->ok = true;
    return fn;
}

// ---- conversions ----

bool truthy(VeVal v) {
    if (v.k == VK_F32 || v.k == VK_F64) return v.d != 0;
    return v.i != 0;
}

// .NET Framework x64 (legacy JIT): cvttsd2si, out of range / NaN = the integer indefinite (INT_MIN); conv.u4 through
// the 64-bit conversion, conv.u8 through the helper that subtracts 2^63 above it.
i64 f2i_netfx(f64 d, u8 bits, bool uns) {
    auto cvt64 = [](f64 x) -> i64 { return x != x || x >= 9223372036854775808.0 || x < -9223372036854775808.0 ? INT64_MIN : (i64)x; };
    if (bits == 64 && uns) return d < 9223372036854775808.0 ? cvt64(d) : (i64)((u64)cvt64(d - 9223372036854775808.0) + (1ull << 63));
    if (bits == 64) return cvt64(d);
    if (uns) return (i64)(u32)cvt64(d);
    return d != d || d >= 2147483648.0 || d <= -2147483649.0 ? INT32_MIN : (i64)(i32)d;
}

// Float to integer with the VM's rules (Java / .NET Core / wasm saturating; NaN -> 0).
i64 f2i(VeCtx* X, f64 d, u8 bits, bool uns) {
    if (X->netfx) return f2i_netfx(d, bits, uns);
    if (d != d) return 0;
    if (uns) {
        const f64 mx = bits == 64 ? 18446744073709551615.0 : (f64)((1ull << bits) - 1);
        if (d <= 0) return 0;
        if (d >= mx) return bits == 64 ? (i64)~0ull : (i64)((1ull << bits) - 1);
        return (i64)(u64)d;
    }
    const f64 mx = bits == 64 ? 9223372036854775807.0 : (f64)((1ll << (bits - 1)) - 1);
    const f64 mn = bits == 64 ? -9223372036854775808.0 : -(f64)(1ll << (bits - 1));
    if (d >= mx) return bits == 64 ? INT64_MAX : (i64)((1ll << (bits - 1)) - 1);
    if (d <= mn) return bits == 64 ? INT64_MIN : -(1ll << (bits - 1));
    return (i64)d;
}

// Value converted to type t (assignment, cast, argument passing).
VeVal convert(VeCtx* X, VeVal v, u32 t) {
    if (!t || t >= X->types.count) return v;
    const VeType& ty = X->types.data[t];
    switch (ty.k) {
        case TY_INT: {
            if (ty.elem) return v;
            if (v.k == VK_F32 || v.k == VK_F64) {
                // narrow targets go through int first (Java d2i then i2b; .NET conv.i1 is unspecified out of range)
                const u8 b = ty.bits < 32 ? 32 : ty.bits;
                return vint(f2i(X, v.d, b, ty.uns && ty.bits >= 32), ty.bits, ty.uns);
            }
            if (v.k == VK_INT) {
                VeVal r = vint(v.i, ty.bits, ty.uns);
                return r;
            }
            if (v.k == VK_REF && !v.i) return vint(0, ty.bits, ty.uns);
            return v;
        }
        case TY_F32: case TY_F64: {
            if (v.k == VK_INT) {
                f64 d = v.uns && v.bits == 64 ? (f64)(u64)v.i : (f64)v.i;
                if (v.bits == 0 && v.uns) d = (f64)(u64)v.i;
                if (ty.k == TY_F32) d = v.uns && v.bits == 64 ? (f64)(f32)(u64)v.i : (f64)(f32)v.i;
                return vfloat(d, ty.k == TY_F32);
            }
            if (v.k == VK_F32 || v.k == VK_F64) return vfloat(v.d, ty.k == TY_F32);
            return v;
        }
        case TY_PTR: {
            if (v.k == VK_INT) { VeVal r = vint(v.i, 32, true); r.ptr = ty.elem; return r; }
            return v;
        }
        default: return v;
    }
}

// Common type of a binary operation (C usual arithmetic conversions; untyped literals take the other side's type).
void balance(VeVal* a, VeVal* b) {
    if (a->k != VK_INT || b->k != VK_INT) return;
    u8 bits = a->bits > b->bits ? a->bits : b->bits;
    if (!bits) bits = 64;
    if (bits < 32) bits = 32;                                    // integer promotion
    bool uns = (a->bits == bits && a->uns) || (b->bits == bits && b->uns);
    if (a->bits < 32 && b->bits < 32 && a->bits && b->bits) uns = false;
    if (!a->bits) uns = b->uns && b->bits >= 32;
    if (!b->bits) uns = a->uns && a->bits >= 32;
    if (!a->bits && !b->bits) uns = false;
    *a = vint(a->i, bits, uns);
    *b = vint(b->i, bits, uns);
}

f64 fval(VeVal v) {
    if (v.k == VK_F32 || v.k == VK_F64) return v.d;
    if (v.k == VK_INT) return v.uns && v.bits == 64 ? (f64)(u64)v.i : (f64)v.i;
    return 0;
}

// ---- evaluation ----

VeVal eval(VeCtx* X, u32 n);
VeFlow exec(VeCtx* X, u32 n);
VeVal call_func(VeCtx* X, u32 f, const VeVal* args, u32 nargs, bool* ok);

#define CHK(X) do { if ((X)->unsup[0] || (X)->exc.k) return VeVal{}; } while (0)

bool stopped(VeCtx* X) { return X->unsup[0] || X->exc.k; }

// Reads / writes of linear memory (wasm).
bool mem_ok(VeCtx* X, i64 addr, u32 size) { return addr >= 0 && (u64)addr + size <= X->mem_size; }

// Access type of a global by its name: byte_ / word_ / dword_ / qword_ (the emitter names globals without a
// declared type by access size), or its DWARF type for symbolized Wasm linear-memory globals; 0 when unknown.
u32 global_type(VeCtx* X, u32 tok) {
    const VeTok& t = X->fr->fn->toks.data[tok];
    const char* s = t.text;
    static const struct { const char* p; u8 bits; } SZ[] = { { "byte_", 8 }, { "word_", 16 }, { "dword_", 32 }, { "qword_", 64 } };
    for (const auto& z : SZ)
        if (!strncmp(s, z.p, strlen(z.p))) return type_int(X, z.bits, true);
    if (X->isa == ISA_WASM && X->l && X->l->p.dwarf && t.ref != NONE && t.ref != RVA_NONE) {
        const Dwarf* dw = X->l->p.dwarf;
        const i64 off = (i64)t.ref - X->fr->fn->mem_bias;
        if (off >= 0) {
            u32 fallback_ty = DW_NONE;
            for (u32 i = 0; i < dw->global_count; ++i) {
                const DwGlobal& g = dw->globals[i];
                if (g.addr != (u64)off || g.type == DW_NONE || g.type >= dw->type_count) continue;
                if (!strcmp(dwarf_str(dw, g.name), s)) return dwarf_to_ve_type(X, dw, g.type, true);
                if (fallback_ty == DW_NONE) fallback_ty = g.type;
            }
            if (fallback_ty != DW_NONE) return dwarf_to_ve_type(X, dw, fallback_ty, true);
        }
    }
    return 0;
}

// `var_<hex>` exactly: a frame slot at that offset (`var_8_2` is another variable the decompiler split off it).
bool frame_slot(const char* name) {
    if (strncmp(name, "var_", 4) || !name[4]) return false;
    for (const char* p = name + 4; *p; ++p)
        if (!isxdigit((u8)*p)) return false;
    return true;
}

// wasm locals that live in linear memory: arrays, structs and scalars whose address is taken.
bool local_in_memory(VeCtx* X, const VeLocal& lc) {
    // (var_<offset> names are frame slots: all of them, since one slot's address reaches the others)
    if (X->isa == ISA_CIL) {                                     // .NET: a number whose address the code takes (&x, ref / out,
        const u8 k = X->types.data[lc.type].k;                   // a pointer cast of it) lives in memory; objects stay cells
        return X->mem && lc.addressed && lc.type && (k == TY_INT || k == TY_F32 || k == TY_F64) && !X->types.data[lc.type].elem;
    }
    return X->isa == ISA_WASM && (lc.arr || X->types.data[lc.type].k == TY_STRUCT || lc.addressed || frame_slot(lc.name));
}

VeVal mem_load(VeCtx* X, i64 addr, u32 t) {
    const VeType& ty = X->types.data[t];
    if (ty.k == TY_STRUCT) {                                     // a struct "value" is its address (members are read from it)
        VeVal r = vint(addr, 32, true);
        r.ptr = t;
        return r;
    }
    if (ty.k == TY_V128) {
        if (!mem_ok(X, addr, 16)) { throw_new(X, "out of bounds memory access"); return {}; }
        VeVal r = {};
        r.k = VK_V128;
        memcpy(r.v, X->mem + addr, 16);
        return r;
    }
    const u32 size = ty.size ? ty.size : 4;
    if (!mem_ok(X, addr, size)) { throw_new(X, "out of bounds memory access"); return {}; }
    u64 raw = 0;
    memcpy(&raw, X->mem + addr, size > 8 ? 8 : size);
    if (ty.k == TY_F32) { f32 f; memcpy(&f, &raw, 4); return vfloat(f, true); }
    if (ty.k == TY_F64) { f64 d; memcpy(&d, &raw, 8); return vfloat(d, false); }
    if (ty.k == TY_PTR) { VeVal r = vint((i64)raw, 32, true); r.ptr = ty.elem; return r; }
    return vint((i64)raw, ty.bits ? ty.bits : 32, ty.uns);
}

void mem_store(VeCtx* X, i64 addr, u32 t, VeVal v) {
    const VeType& ty = X->types.data[t];
    if (ty.k == TY_STRUCT) {                                     // struct assignment: copy the bytes from the source's address
        if (v.k != VK_INT || !mem_ok(X, addr, ty.size) || !mem_ok(X, v.i, ty.size)) { abortf(X, "struct copy"); return; }
        memmove(X->mem + addr, X->mem + v.i, ty.size);
        return;
    }
    if (ty.k == TY_V128) {
        if (v.k != VK_V128) { abortf(X, "store of a non-vector into a v128"); return; }
        if (!mem_ok(X, addr, 16)) { throw_new(X, "out of bounds memory access"); return; }
        memcpy(X->mem + addr, v.v, 16);
        return;
    }
    const u32 size = ty.size ? ty.size : 4;
    if (!mem_ok(X, addr, size)) { throw_new(X, "out of bounds memory access"); return; }
    v = convert(X, v, t);
    u64 raw = 0;
    if (ty.k == TY_F32) { const f32 f = (f32)v.d; memcpy(&raw, &f, 4); }
    else if (ty.k == TY_F64) memcpy(&raw, &v.d, 8);
    else raw = (u64)v.i;
    memcpy(X->mem + addr, &raw, size > 8 ? 8 : size);
}

// Lvalues: a cell, an array element, a memory location, a static.
struct VeLval {
    u8 kind;                        // 0 cell, 1 array element, 2 memory, 3 invalid
    u32 cell;
    u32 arr, index;
    i64 addr;
    u32 type;                       // declared type (cells of locals), memory type
};

VeVal load(VeCtx* X, const VeLval& lv) {
    switch (lv.kind) {
        case 0: return X->cells.data[lv.cell];
        case 1: return X->heap.data[lv.arr].items.data[lv.index];
        case 2: return mem_load(X, lv.addr, lv.type);
        default: return {};
    }
}

VeVal copy_value(VeCtx* X, VeVal v);

bool value_class(const char* n);

void store(VeCtx* X, const VeLval& lv, VeVal v) {
    v = copy_value(X, v);
    switch (lv.kind) {
        case 0: X->cells.data[lv.cell] = convert(X, v, lv.type); return;
        case 1: {
            VeObj& a = X->heap.data[lv.arr];
            // Java's array store check, for the runtime value classes (String[] given an Integer)
            if (java_vm(X) && v.k == VK_REF && v.i && a.elem < X->types.count && X->types.data[a.elem].k == TY_REF) {
                const char* en = short_name(X->types.data[a.elem].name);
                VeObj* o = obj(X, v);
                const char* vn = !o ? "" : o->kind == OB_STR ? "String" : o->kind == OB_SB ? "StringBuilder" : o->kind == OB_BOX ? o->cls : "";
                if (o && value_class(en) && strcmp(en, vn)) { throw_new(X, "ArrayStoreException"); return; }
            }
            X->heap.data[lv.arr].items.data[lv.index] = convert(X, v, X->heap.data[lv.arr].elem);
            return;
        }
        case 2: mem_store(X, lv.addr, lv.type, v); return;
        default: return;
    }
}

// Struct (value type) objects are copied when assigned.
VeVal copy_value(VeCtx* X, VeVal v) {
    VeObj* o = obj(X, v);
    if (!o || !o->valuetype) return v;
    const u32 id = heap_new(X, OB_OBJ, o->cls);
    VeObj* src = &X->heap.data[(u32)v.i];
    VeObj* dst = &X->heap.data[id];
    dst->valuetype = true;
    for (u32 i = 0; i < src->fields.count; ++i) {
        VeSlot s = src->fields.data[i];
        const VeVal fv = copy_value(X, X->cells.data[s.cell]);
        s.cell = cell_new(X, fv);
        src = &X->heap.data[(u32)v.i];
        dst = &X->heap.data[id];
        vec_push(&dst->fields, s);
    }
    return vref(id);
}

void static_init(VeCtx* X, const char* cls);

u32 field_cell(VeCtx* X, Vec<VeSlot>* fields, const char* name, bool create) {
    for (u32 i = 0; i < fields->count; ++i)
        if (!strcmp(fields->data[i].name, name)) return fields->data[i].cell;
    if (!create) return NONE;
    VeSlot s = {};
    snprintf(s.name, sizeof(s.name), "%s", name);
    s.cell = cell_new(X, vint(0, 0));
    vec_push(fields, s);
    return s.cell;
}

u32 static_cell(VeCtx* X, const char* cls, const char* field) {
    static_init(X, cls);
    char key[160], tail[96];
    class_tail(cls, tail, sizeof(tail));                         // (Switches$1 and Obj$1 are different classes)
    snprintf(key, sizeof(key), "%s.%s", tail, field);

    for (u32 i = 0; i < X->statics.count; ++i)
        if (!strcmp(X->statics.data[i].name, key)) return X->statics.data[i].cell;
    return field_cell(X, &X->statics, key, true);
}

bool lval(VeCtx* X, u32 n, VeLval* out) {
    const VeNode e = N(X, n);
    *out = {};
    out->kind = 3;
    switch (e.kind) {
        case E_VAR: {
            const VeFrame* fr = X->fr;
            const VeLocal& lc = fr->fn->locals.data[e.num];
            if (local_in_memory(X, lc)) {                        // its bytes are on the (simulated) wasm stack
                out->kind = 2;
                out->addr = X->cells.data[fr->cells + (u32)e.num].i;
                out->type = lc.type;
                return true;
            }
            out->kind = 0;
            out->cell = fr->cells + (u32)e.num;
            out->type = lc.type;
            return true;
        }
        case E_FIELD: case E_ARROW: {
            const char* fname = X->fr->fn->toks.data[e.tok].text;
            const VeNode& o = N(X, e.a);
            if (o.kind == E_TYPE) {                              // Type.field
                out->kind = 0;
                out->cell = static_cell(X, X->types.data[o.type].name, fname);
                return !stopped(X);
            }
            VeVal ov = eval(X, e.a);
            if (stopped(X)) return false;
            if (ov.k == VK_INT && ov.ptr) {                      // wasm struct pointer: p->field_N
                const VeType& pt = X->types.data[ov.ptr];
                if (pt.k == TY_STRUCT) {
                    const VeStruct& s = X->structs.data[pt.strct];
                    for (u32 i = 0; i < s.fields.count; ++i)
                        if (!strcmp(s.fields.data[i].name, fname)) {
                            out->kind = 2;
                            out->addr = ov.i + s.fields.data[i].off;
                            out->type = s.fields.data[i].type;
                            return true;
                        }
                }
                return abortf(X, "field %s of a pointer", fname);
            }
            if (ov.k == VK_ADDR && ov.uns == VA_CELL) ov = X->cells.data[ov.i];      // (&v).f
            VeObj* ob = obj(X, ov);
            if (!ob) { throw_new(X, "NullPointerException"); return false; }
            out->kind = 0;
            out->cell = field_cell(X, &ob->fields, fname, true);
            return true;
        }
        case E_INDEX: {
            VeVal av;
            if (N(X, e.a).kind == E_GLOBAL) {                    // dword_X[i]: the global is an array (decays to its address)
                av = vint((i64)N(X, e.a).num - X->fr->fn->mem_bias, 32, true);
                av.ptr = global_type(X, N(X, e.a).tok);
                if (!av.ptr) return abortf(X, "indexing global %s of unknown element size", X->fr->fn->toks.data[N(X, e.a).tok].text);
            } else av = eval(X, e.a);
            if (stopped(X)) return false;
            VeVal iv = eval(X, e.b);
            if (stopped(X)) return false;
            if (av.k == VK_ADDR && av.uns == VA_ELEM) {          // .NET: p[i] of a pointer into an array
                VeObj* a = &X->heap.data[(u32)(av.i >> 32)];
                const i64 i = (i64)(u32)av.i + (iv.k == VK_INT ? iv.i : (i64)fval(iv));
                if (i < 0 || i >= (i64)a->items.count) { throw_new(X, "ArrayIndexOutOfBoundsException"); return false; }
                out->kind = 1;
                out->arr = (u32)(av.i >> 32);
                out->index = (u32)i;
                return true;
            }
            if (av.k == VK_INT) {                                // C array / pointer indexing (wasm)
                const u32 et = av.ptr ? av.ptr : type_int(X, 8, true);
                const u32 es = type_size(X, et) ? type_size(X, et) : 1;
                out->kind = 2;
                out->addr = av.i + iv.i * (i64)es;
                out->type = et;
                return true;
            }
            VeObj* a = obj(X, av);
            if (!a) { throw_new(X, "NullPointerException"); return false; }
            if (a->kind != OB_ARR) return abortf(X, "indexing a %s", a->cls);
            const i64 i = iv.k == VK_INT ? iv.i : (i64)fval(iv);
            if (i < 0 || i >= (i64)a->items.count) { throw_new(X, "ArrayIndexOutOfBoundsException"); return false; }
            out->kind = 1;
            out->arr = (u32)av.i;
            out->index = (u32)i;
            return true;
        }
        case E_DEREF: {
            const VeNode in = N(X, e.a);
            u32 pt = 0;
            u32 inner = e.a;
            if (in.kind == E_CAST) {
                const VeType& ct = X->types.data[in.type];
                if (ct.k == TY_PTR) { pt = ct.elem; inner = in.a; }
            }
            VeVal p = eval(X, inner);
            if (stopped(X)) return false;
            if (p.k == VK_ADDR) {
                if (p.uns == VA_CELL) { out->kind = 0; out->cell = (u32)p.i; return true; }
                out->kind = 1;
                out->arr = (u32)(p.i >> 32);
                out->index = (u32)p.i;
                return true;
            }
            if (p.k != VK_INT) return abortf(X, "dereferencing a non-pointer");
            if (!pt) pt = p.ptr ? p.ptr : type_int(X, 32, false);
            out->kind = 2;
            out->addr = p.i;
            out->type = pt;
            return true;
        }
        case E_GLOBAL: {                                         // a global of the image (wasm data, statics by address)
            const Rva rva = (Rva)e.num;
            out->kind = 2;
            out->addr = (i64)rva - X->fr->fn->mem_bias;
            out->type = global_type(X, e.tok);
            if (!out->type) return abortf(X, "global %s of unknown size", X->fr->fn->toks.data[e.tok].text);
            return true;
        }
        default: return abortf(X, "not an lvalue (node %u)", e.kind);
    }
}

VeVal arith(VeCtx* X, u8 op, VeVal a, VeVal b) {
    if ((a.k == VK_REF || b.k == VK_REF) && (op == OP_EQ || op == OP_NE)) {
        const bool eq = (a.k == VK_REF ? a.i : 0) == (b.k == VK_REF ? b.i : 0) && (a.k == VK_REF || a.i == 0) && (b.k == VK_REF || b.i == 0);
        return vint(op == OP_EQ ? eq : !eq, 32);
    }
    if (a.k == VK_ADDR || b.k == VK_ADDR) {
        if (op == OP_EQ || op == OP_NE) { const bool eq = a.k == b.k && a.i == b.i; return vint(op == OP_EQ ? eq : !eq, 32); }
        // .NET: a pointer into an array (fixed, &a[0]) moves by elements
        if (a.k == VK_ADDR && a.uns == VA_ELEM && b.k == VK_INT && (op == OP_ADD || op == OP_SUB)) {
            VeVal r = a;
            r.i = (a.i & ~0xFFFFFFFFll) | (u32)((u32)a.i + (u32)(op == OP_ADD ? b.i : -b.i));
            return r;
        }
        if (a.k == VK_ADDR && b.k == VK_ADDR && a.uns == VA_ELEM && b.uns == VA_ELEM && (a.i >> 32) == (b.i >> 32)) {
            const i64 d = (i64)(u32)a.i - (i64)(u32)b.i;
            switch (op) {
                case OP_SUB: return vint(d, 64);
                case OP_LT: return vint(d < 0, 32);
                case OP_LE: return vint(d <= 0, 32);
                case OP_GT: return vint(d > 0, 32);
                case OP_GE: return vint(d >= 0, 32);
                default: break;
            }
        }
        abortf(X, "arithmetic on a reference address");
        return {};
    }
    if (a.k == VK_REF || b.k == VK_REF) { abortf(X, "arithmetic on an object"); return {}; }
    if (a.k == VK_F32 || a.k == VK_F64 || b.k == VK_F32 || b.k == VK_F64) {
        const bool single = (a.k == VK_F32 || a.k == VK_INT) && (b.k == VK_F32 || b.k == VK_INT);
        const f64 x = fval(a), y = fval(b);
        f64 r;
        switch (op) {
            case OP_ADD: r = x + y; break;
            case OP_SUB: r = x - y; break;
            case OP_MUL: r = x * y; break;
            case OP_DIV: r = x / y; break;
            case OP_REM: r = fmod(x, y); break;
            case OP_EQ: return vint(x == y, 32);
            case OP_NE: return vint(x != y, 32);
            case OP_LT: return vint(x < y, 32);
            case OP_LE: return vint(x <= y, 32);
            case OP_GT: return vint(x > y, 32);
            case OP_GE: return vint(x >= y, 32);
            default: abortf(X, "bit operation on a float"); return {};
        }
        if (single) {
            const f32 xs = (f32)x, ys = (f32)y;
            switch (op) {
                case OP_ADD: r = xs + ys; break;
                case OP_SUB: r = xs - ys; break;
                case OP_MUL: r = xs * ys; break;
                case OP_DIV: r = xs / ys; break;
                case OP_REM: r = fmodf(xs, ys); break;
                default: break;
            }
        }
        return vfloat(r, single);
    }
    // pointer arithmetic (wasm): p + n scales by the pointee size
    if ((op == OP_ADD || op == OP_SUB) && (a.ptr || b.ptr) && !(a.ptr && b.ptr)) {
        const VeVal& p = a.ptr ? a : b;
        const VeVal& n = a.ptr ? b : a;
        const u32 es = type_size(X, p.ptr) ? type_size(X, p.ptr) : 1;
        VeVal r = vint(op == OP_ADD ? p.i + n.i * (i64)es : p.i - n.i * (i64)es, 32, true);
        r.ptr = p.ptr;
        return r;
    }
    const bool shift = op == OP_SHL || op == OP_SHR || op == OP_USHR;
    if (shift) {                                                  // the left operand's type; count masked (PIR semantics)
        VeVal l = a;
        if (!l.bits) l = vint(l.i, b.bits > 32 ? 64 : 32);
        if (l.bits < 32) l = vint(l.i, 32);
        const u32 c = (u32)b.i & (l.bits == 64 ? 63 : 31);
        if (op == OP_SHL) return vint((i64)((u64)l.i << c), l.bits, l.uns);
        if (op == OP_USHR) return vint((i64)((l.bits == 64 ? (u64)l.i : (u64)(u32)l.i) >> c), l.bits, false);
        if (l.uns) return vint((i64)((l.bits == 64 ? (u64)l.i : (u64)(u32)l.i) >> c), l.bits, true);
        return vint(l.i >> c, l.bits, false);
    }
    balance(&a, &b);
    const u8 bits = a.bits;
    const bool uns = a.uns;
    const u64 mask = bits == 64 ? ~0ull : (1ull << bits) - 1;
    const u64 x = (u64)a.i & mask, y = (u64)b.i & mask;
    switch (op) {
        case OP_ADD: return vint((i64)(x + y), bits, uns);
        case OP_SUB: return vint((i64)(x - y), bits, uns);
        case OP_MUL: return vint((i64)(x * y), bits, uns);
        case OP_DIV: case OP_REM: {
            if (!y) { throw_new(X, "ArithmeticException"); return {}; }
            if (uns) return vint((i64)(op == OP_DIV ? x / y : x % y), bits, true);
            const i64 sx = a.i, sy = b.i;
            const i64 mn = bits == 64 ? INT64_MIN : -(1ll << (bits - 1));
            if (sx == mn && sy == -1) {
                if (X->isa == ISA_CIL) { throw_new(X, "OverflowException"); return {}; }
                if (X->isa == ISA_WASM && op == OP_DIV) { throw_new(X, "integer overflow"); return {}; }
                return vint(op == OP_DIV ? mn : 0, bits, false);
            }
            return vint(op == OP_DIV ? sx / sy : sx % sy, bits, false);
        }
        case OP_AND: return vint((i64)(x & y), bits, uns);
        case OP_OR: return vint((i64)(x | y), bits, uns);
        case OP_XOR: return vint((i64)(x ^ y), bits, uns);
        case OP_EQ: return vint(x == y, 32);
        case OP_NE: return vint(x != y, 32);
        case OP_LT: return vint(uns ? x < y : a.i < b.i, 32);
        case OP_LE: return vint(uns ? x <= y : a.i <= b.i, 32);
        case OP_GT: return vint(uns ? x > y : a.i > b.i, 32);
        case OP_GE: return vint(uns ? x >= y : a.i >= b.i, 32);
        default: abortf(X, "operator %u", op); return {};
    }
}

// ---- builtins (the runtime library the fixtures use) ----

struct VeArgs {
    VeVal recv;                     // receiver (VK_VOID for static calls)
    VeVal a[16];
    u32 n;
    const char* owner;              // the type text of a static call / the extern owner, "" when unknown
    const char* name;
    const char* sig;                // parameter types of an imported method ("(char)"), "" when unknown
};

VeVal default_of(VeCtx* X, u32 t);

u32 arr_new(VeCtx* X, u32 elem_type, i64 n, const char* cls) {
    if (n < 0) { throw_new(X, "NegativeArraySizeException"); return 0; }
    if (n > 64 * 1024 * 1024) { abortf(X, "array of %lld elements", (long long)n); return 0; }
    const u32 id = heap_new(X, OB_ARR, cls);
    if (!id) return 0;
    VeObj* a = &X->heap.data[id];
    a->elem = elem_type;
    vec_reserve(&a->items, (u32)n + 1);
    const VeType& et = X->types.data[elem_type];
    VeVal z = et.k == TY_F32 || et.k == TY_F64 ? vfloat(0, et.k == TY_F32) : et.k == TY_REF ? vref(0) : vint(0, et.bits ? et.bits : 32, et.uns);
    for (i64 i = 0; i < n; ++i) vec_push(&a->items, z);
    if (et.k == TY_REF && X->isa == ISA_CIL)                     // value-type elements: zeroed structs
        for (i64 i = 0; i < n && !stopped(X); ++i) {
            const VeVal d = default_of(X, elem_type);
            X->heap.data[id].items.data[i] = d;
        }
    return id;
}

// Java's Double.toString / Float.toString (shortest repr that round-trips, Java's layout).
void java_double(f64 d, bool single, char* out, u32 cap) {
    if (d != d) { snprintf(out, cap, "NaN"); return; }
    if (isinf(d)) { snprintf(out, cap, d > 0 ? "Infinity" : "-Infinity"); return; }
    if (d == 0) { snprintf(out, cap, signbit(d) ? "-0.0" : "0.0"); return; }
    char digits[40];
    int exp10 = 0;
    for (int p = 1; p <= 17; ++p) {
        char b[48];
        snprintf(b, sizeof(b), "%.*e", p - 1, d);
        const f64 back = strtod(b, nullptr);
        if (single ? (f32)back == (f32)d : back == d) {
            // b = [-]D.DDDe[+-]XX
            u32 n = 0;
            for (const char* q = b; *q && *q != 'e'; ++q) if (*q >= '0' && *q <= '9') digits[n++] = *q;
            while (n > 1 && digits[n - 1] == '0') --n;
            digits[n] = 0;
            exp10 = atoi(strchr(b, 'e') + 1);
            break;
        }
    }
    const char* sgn = d < 0 ? "-" : "";
    const int nd = (int)strlen(digits);
    char buf[64];
    if (exp10 >= -3 && exp10 < 7) {
        if (exp10 >= 0) {
            char ip[32], fp[32];
            int k = 0;
            for (int i = 0; i <= exp10; ++i) ip[k++] = i < nd ? digits[i] : '0';
            ip[k] = 0;
            k = 0;
            for (int i = exp10 + 1; i < nd; ++i) fp[k++] = digits[i];
            if (!k) fp[k++] = '0';
            fp[k] = 0;
            snprintf(buf, sizeof(buf), "%s%s.%s", sgn, ip, fp);
        } else {
            char fp[40];
            int k = 0;
            for (int i = 0; i < -exp10 - 1; ++i) fp[k++] = '0';
            for (int i = 0; i < nd; ++i) fp[k++] = digits[i];
            fp[k] = 0;
            snprintf(buf, sizeof(buf), "%s0.%s", sgn, fp);
        }
    } else {
        snprintf(buf, sizeof(buf), "%s%c.%sE%d", sgn, digits[0], nd > 1 ? digits + 1 : "0", exp10);
    }
    snprintf(out, cap, "%s", buf);
}

// Appends the string form of a value (Java rules, `ty` = the static type text when known: char / bool).
void append_str(VeCtx* X, Vec<u16>* s, VeVal v, const char* ty) {
    char b[64];
    if (v.k == VK_REF) {
        VeObj* o = obj(X, v);
        if (!o) { if (X->isa != ISA_CIL) for (const char* p = "null"; *p; ++p) vec_push(s, (u16)*p); return; }   // .NET: ""
        if (o->kind == OB_STR || o->kind == OB_SB) { for (u32 i = 0; i < o->str.count; ++i) vec_push(s, o->str.data[i]); return; }
        if (o->kind == OB_BOX && o->items.count) { append_str(X, s, o->items.data[0], o->cls); return; }
        abortf(X, "toString of a %s", o->cls);
        return;
    }
    if (v.k == VK_F32 || v.k == VK_F64) java_double(v.d, v.k == VK_F32, b, sizeof(b));
    else if (ty && (!strcmp(ty, "wchar_t") || !strcmp(ty, "Character"))) { vec_push(s, (u16)v.i); return; }
    else if (ty && (!strcmp(ty, "bool") || !strcmp(ty, "Boolean"))) snprintf(b, sizeof(b), "%s", v.i ? "true" : "false");
    // managed values by their type: char (unsigned 16-bit), boolean (unsigned 8-bit)
    else if (java_vm(X) && v.k == VK_INT && v.uns && v.bits == 16) { vec_push(s, (u16)v.i); return; }
    else if (java_vm(X) && v.k == VK_INT && v.uns && v.bits == 8) snprintf(b, sizeof(b), "%s", v.i ? "true" : "false");
    else if (v.uns && v.bits == 64) snprintf(b, sizeof(b), "%llu", (unsigned long long)v.i);
    else snprintf(b, sizeof(b), "%lld", (long long)v.i);
    for (const char* p = b; *p; ++p) vec_push(s, (u16)*p);
}

u32 str_from(VeCtx* X, const Vec<u16>& s) { return str_new16(X, s.data, s.count); }

VeObj* str_of(VeCtx* X, VeVal v) {
    VeObj* o = obj(X, v);
    return o && (o->kind == OB_STR || o->kind == OB_SB) ? o : nullptr;
}

i32 java_hash(const VeObj* o) {
    u32 h = 0;
    for (u32 i = 0; i < o->str.count; ++i) h = 31 * h + o->str.data[i];
    return (i32)h;
}

// .NET box class of a primitive value: the C spelling of its type (`o is int` and unbox.any compare with it).
const char* net_box_name(VeVal v) {
    if (v.k == VK_F64) return "double";
    if (v.k == VK_F32) return "float";
    switch (v.bits) {
        case 8: return v.uns ? "unsigned char" : "signed char";
        case 16: return v.uns ? "wchar_t" : "short";
        case 64: return v.uns ? "unsigned __int64" : "__int64";
        default: return v.uns ? "unsigned int" : "int";
    }
}

VeVal box(VeCtx* X, VeVal v, const char* cls) {
    const u32 id = heap_new(X, OB_BOX, cls);
    if (!id) return {};
    vec_push(&X->heap.data[id].items, v);
    return vref(id);
}

// Returns true when handled (result in *r; exceptions / unsupported through X).
u32 multi_array(VeCtx* X, u32 t, const i64* dims, u32 nd);

// ---- Java runtime (java.lang / java.util.Objects): the methods the semantic fixtures call ----

// Simple class name of an owner text: "java/lang/String", "Ljava/lang/String;", "String" -> "String".
void owner_name(const char* owner, char* buf, u32 cap) {
    snprintf(buf, cap, "%s", short_name(owner ? owner : ""));
    const u32 n = (u32)strlen(buf);
    if (n && buf[n - 1] == ';') buf[n - 1] = 0;
}

bool jchar_letter(u32 c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == 0xAA || c == 0xB5 || c == 0xBA ||
           (c >= 0xC0 && c <= 0xFF && c != 0xD7 && c != 0xF7) || (c >= 0x100 && c <= 0x24F) || (c >= 0x370 && c <= 0x3FF) ||
           (c >= 0x400 && c <= 0x4FF) || (c >= 0x3040 && c <= 0x30FF) || (c >= 0x4E00 && c <= 0x9FFF) || (c >= 0xAC00 && c <= 0xD7A3);
}
bool jchar_upper(u32 c) { return (c >= 'A' && c <= 'Z') || (c >= 0xC0 && c <= 0xDE && c != 0xD7); }
bool jchar_lower(u32 c) { return (c >= 'a' && c <= 'z') || (c >= 0xDF && c <= 0xFF && c != 0xF7) || c == 0xB5; }
u32 jchar_to_lower(u32 c) { return jchar_upper(c) ? c + 0x20 : c; }
u32 jchar_to_upper(u32 c) { return (c >= 'a' && c <= 'z') || (c >= 0xE0 && c <= 0xFE && c != 0xF7) ? c - 0x20 : c == 0xFF ? 0x178 : c; }
bool jchar_space(u32 c) { return c == ' ' || (c >= 9 && c <= 13) || (c >= 0x1C && c <= 0x1F); }

// Java's Integer.toString(v, radix) / toBinaryString / toHexString (unsigned) texts.
void jradix(i64 v, u32 radix, bool uns, u32 bits, char* out, u32 cap) {
    if (radix < 2 || radix > 36) radix = 10;
    u64 x = uns ? (bits == 64 ? (u64)v : (u64)(u32)v) : (v < 0 ? (u64)0 - (u64)v : (u64)v);
    char t[72];
    u32 n = 0;
    do { const u32 d = (u32)(x % radix); t[n++] = (char)(d < 10 ? '0' + d : 'a' + d - 10); x /= radix; } while (x && n < 70);
    u32 k = 0;
    if (!uns && v < 0 && k + 1 < cap) out[k++] = '-';
    while (n && k + 1 < cap) out[k++] = t[--n];
    out[k] = 0;
}

// Java's String.compareTo, indexOf(String, from).
i32 jstr_compare(const VeObj* a, const VeObj* b) {
    const u32 n = a->str.count < b->str.count ? a->str.count : b->str.count;
    for (u32 i = 0; i < n; ++i)
        if (a->str.data[i] != b->str.data[i]) return (i32)a->str.data[i] - (i32)b->str.data[i];
    return (i32)a->str.count - (i32)b->str.count;
}
i64 jstr_index(const VeObj* s, const u16* w, u32 wn, i64 from, bool last) {
    if (from < 0) from = 0;
    if (wn > s->str.count) return -1;
    if (last) {
        for (i64 i = (i64)s->str.count - wn; i >= 0; --i)
            if (!memcmp(s->str.data + i, w, wn * 2)) return i;
        return -1;
    }
    for (i64 i = from; i + wn <= s->str.count; ++i)
        if (!memcmp(s->str.data + i, w, wn * 2)) return i;
    return -1;
}

VeVal jstr(VeCtx* X, const u16* s, u32 n) { return vref(str_new16(X, s, n)); }

// A lambda object from `__lambda(target, captures...)`.
u32 lambda_new(VeCtx* X, u8 kind) {
    const u32 id = heap_new(X, OB_LAMBDA, "lambda");
    if (id) { X->heap.data[id].lkind = kind; X->heap.data[id].lfunc = NONE; X->heap.data[id].ltarget = RVA_NONE; }
    return id;
}

VeVal call_lambda(VeCtx* X, VeVal lam, const VeVal* args, u32 n, const char* method);

bool builtin_java(VeCtx* X, const VeArgs& c, VeVal* r) {
    if (!java_vm(X) && strcmp(c.name, "fmod") && strcmp(c.name, "fmodf")) return false;
    const char* nm = c.name;
    char ow[96];
    owner_name(c.owner, ow, sizeof(ow));
    VeObj* ro = obj(X, c.recv);
    const u32 n = c.n;
    auto A = [&](u32 k) { return c.a[k].i; };
    auto is = [&](const char* s) { return !strcmp(nm, s); };
    // C runtime calls the lifters use for frem / drem (Java % on floats is C's fmod)
    if ((is("fmod") || is("fmodf")) && n == 2) { *r = vfloat(fmod(fval(c.a[0]), fval(c.a[1])), nm[4] == 'f'); return true; }
    // records (javac ObjectMethods): __record_<method>("a;b", this[, other]) over the component fields
    if (!strncmp(nm, "__record_", 9) && n >= 2) {
        VeObj* names = str_of(X, c.a[0]);
        if (!names) return abortf(X, "record component names"), true;
        char nb[256];
        u32 nl = 0;
        for (u32 i = 0; i < names->str.count && nl + 1 < sizeof(nb); ++i) nb[nl++] = (char)names->str.data[i];
        nb[nl] = 0;
        if (!obj(X, c.a[1])) return throw_new(X, "NullPointerException"), true;
        auto comp = [&](VeVal self, const char* field) {
            VeObj* o = obj(X, self);
            const u32 cell = o ? field_cell(X, &o->fields, field, false) : NONE;
            return cell != NONE ? X->cells.data[cell] : VeVal{};
        };
        auto hash = [&](VeVal v) -> i32 {
            if (v.k == VK_F64) { i64 b; memcpy(&b, &v.d, 8); return (i32)(b ^ (i64)((u64)b >> 32)); }
            if (v.k == VK_F32) { const f32 fv = (f32)v.d; i32 b; memcpy(&b, &fv, 4); return b; }
            if (v.k == VK_INT) return v.bits == 64 ? (i32)(v.i ^ (i64)((u64)v.i >> 32)) : (i32)v.i;
            VeObj* o = obj(X, v);
            if (!o) return 0;
            if (o->kind == OB_STR) return java_hash(o);
            if (o->kind == OB_BOX && o->items.count) return (i32)o->items.data[0].i;
            return 0;
        };
        const bool eq = !strcmp(nm, "__record_equals"), hc = !strcmp(nm, "__record_hashCode");
        if (eq && n < 3) return false;
        VeObj* self = obj(X, c.a[1]);
        VeObj* other = eq ? obj(X, c.a[2]) : nullptr;
        bool same = eq && other && !strcmp(other->cls, self->cls);
        i32 h = 0;
        Vec<u16> s = {};
        if (!eq && !hc) {                                         // Simple[a=1, b=2]
            const char* cl = strrchr(self->cls, '$') ? strrchr(self->cls, '$') + 1 : self->cls;
            for (const char* p = cl; *p; ++p) vec_push(&s, (u16)*p);
            vec_push(&s, (u16)'[');
        }
        u32 k = 0;
        for (char* save = nullptr, *f = strtok_s(nb, ";", &save); f; f = strtok_s(nullptr, ";", &save), ++k) {
            const VeVal v = comp(c.a[1], f);
            if (hc) h = h * 31 + hash(v);
            else if (eq && same) {
                const VeVal w = comp(c.a[2], f);
                if (v.k == VK_REF) {
                    VeObj* a = obj(X, v);
                    VeObj* b = obj(X, w);
                    same = a == b || (a && b && a->kind == OB_STR && b->kind == OB_STR && a->str.count == b->str.count &&
                                      !memcmp(a->str.data, b->str.data, a->str.count * 2));
                } else {
                    same = v.k == w.k && (v.k == VK_INT ? v.i == w.i : v.d == w.d || (v.d != v.d && w.d != w.d));
                }
            } else if (!eq) {
                if (k) { vec_push(&s, (u16)','); vec_push(&s, (u16)' '); }
                for (const char* p = f; *p; ++p) vec_push(&s, (u16)*p);
                vec_push(&s, (u16)'=');
                append_str(X, &s, v, nullptr);
            }
        }
        if (hc) *r = vint(h, 32);
        else if (eq) *r = vint(same, 8, true);
        else { vec_push(&s, (u16)']'); *r = jstr(X, s.data, s.count); }
        vec_free(&s);
        return true;
    }
    // any object: getClass (also strings / boxes: the null check javac / d8 emit)
    if (ro && is("getClass") && !n) {
        const char* cn = ro->kind == OB_STR ? "String" : ro->kind == OB_SB ? "StringBuilder" : ro->cls;
        *r = vref(heap_new(X, OB_CLASS, cn));
        return true;
    }
    if (ro && ro->kind == OB_CLASS && is("getSimpleName") && !n) {
        const char* s = strrchr(ro->cls, '$') ? strrchr(ro->cls, '$') + 1 : short_name(ro->cls);
        *r = vref(str_new8(X, s));
        return true;
    }
    // Function.andThen / compose of a module object implementing the interface (d8's lambda classes)
    if (ro && ro->kind == OB_OBJ && (is("andThen") || is("compose")) && n == 1) {
        const u32 l = lambda_new(X, is("andThen") ? LK_THEN : LK_COMPOSE);
        if (!l) return abortf(X, "out of memory"), true;
        vec_push(&X->heap.data[l].items, c.recv);
        vec_push(&X->heap.data[l].items, c.a[0]);
        *r = vref(l);
        return true;
    }
    // lambdas: their functional method, Function.andThen / compose
    if (ro && ro->kind == OB_LAMBDA) {
        if ((is("andThen") || is("compose")) && n == 1) {
            const u32 l = lambda_new(X, is("andThen") ? LK_THEN : LK_COMPOSE);
            if (!l) return abortf(X, "out of memory"), true;
            vec_push(&X->heap.data[l].items, c.recv);
            vec_push(&X->heap.data[l].items, c.a[0]);
            *r = vref(l);
            return true;
        }
        if (is("equals") || is("hashCode") || is("toString") || is("getClass")) return false;
        *r = call_lambda(X, c.recv, c.a, n, nm);
        return true;
    }
    // new String(char[]) / new String(char[], offset, count) / new String(String)
    if ((is("init") || is("<init>")) && ro && ro->kind == OB_STR && n >= 1) {
        VeObj* a = obj(X, c.a[0]);
        if (!a) return throw_new(X, "NullPointerException"), true;
        if (a->kind == OB_STR || a->kind == OB_SB) { Vec<u16> t = {}; for (u32 i = 0; i < a->str.count; ++i) vec_push(&t, a->str.data[i]); ro = obj(X, c.recv); for (u32 i = 0; i < t.count; ++i) vec_push(&ro->str, t.data[i]); vec_free(&t); return true; }
        if (a->kind != OB_ARR) return false;
        const i64 off = n == 3 ? A(1) : 0, cnt = n == 3 ? A(2) : (i64)a->items.count;
        if (off < 0 || cnt < 0 || off + cnt > a->items.count) return throw_new(X, "StringIndexOutOfBoundsException"), true;
        Vec<u16> t = {};
        for (i64 i = 0; i < cnt; ++i) vec_push(&t, (u16)a->items.data[off + i].i);
        ro = obj(X, c.recv);
        for (u32 i = 0; i < t.count; ++i) vec_push(&ro->str, t.data[i]);
        vec_free(&t);
        return true;
    }
    // String instance methods
    if (ro && ro->kind == OB_STR) {
        VeObj* o2 = n >= 1 ? str_of(X, c.a[0]) : nullptr;
        if (n >= 1 && c.a[0].k == VK_REF && !o2 && !is("equals") && !is("equalsIgnoreCase") && !is("contentEquals"))
            return throw_new(X, "NullPointerException"), true;
        if ((is("indexOf") || is("lastIndexOf")) && n >= 1 && n <= 2) {
            u16 one = (u16)A(0);
            const u16* w = o2 ? o2->str.data : &one;
            const u32 wn = o2 ? o2->str.count : 1;
            const i64 from = n == 2 ? A(1) : 0;
            if (is("lastIndexOf") && n == 2) {
                i64 best = -1;
                for (i64 i = 0; i + wn <= ro->str.count && i <= from; ++i) if (!memcmp(ro->str.data + i, w, wn * 2)) best = i;
                *r = vint(best, 32);
            } else {
                *r = vint(jstr_index(ro, w, wn, from, is("lastIndexOf")), 32);
            }
            return true;
        }
        if ((is("startsWith") || is("endsWith")) && n == 1 && o2) {
            const bool ok = o2->str.count <= ro->str.count &&
                            !memcmp(ro->str.data + (is("startsWith") ? 0 : ro->str.count - o2->str.count), o2->str.data, o2->str.count * 2);
            *r = vint(ok, 8, true);
            return true;
        }
        if (is("contains") && n == 1 && o2) { *r = vint(jstr_index(ro, o2->str.data, o2->str.count, 0, false) >= 0, 8, true); return true; }
        if (is("concat") && n == 1 && o2) {
            Vec<u16> t = {};
            for (u32 i = 0; i < ro->str.count; ++i) vec_push(&t, ro->str.data[i]);
            for (u32 i = 0; i < o2->str.count; ++i) vec_push(&t, o2->str.data[i]);
            *r = jstr(X, t.data, t.count);
            vec_free(&t);
            return true;
        }
        if (is("compareTo") && n == 1 && o2) { *r = vint(jstr_compare(ro, o2), 32); return true; }
        if (is("equalsIgnoreCase") && n == 1) {
            bool eq = o2 && o2->str.count == ro->str.count;
            for (u32 i = 0; eq && i < ro->str.count; ++i)
                eq = jchar_to_upper(ro->str.data[i]) == jchar_to_upper(o2->str.data[i]) || jchar_to_lower(ro->str.data[i]) == jchar_to_lower(o2->str.data[i]);
            *r = vint(eq, 8, true);
            return true;
        }
        if (is("replace") && n == 2 && c.a[0].k == VK_INT) {
            Vec<u16> t = {};
            for (u32 i = 0; i < ro->str.count; ++i) vec_push(&t, ro->str.data[i] == (u16)A(0) ? (u16)A(1) : ro->str.data[i]);
            *r = jstr(X, t.data, t.count);
            vec_free(&t);
            return true;
        }
        if ((is("trim") || is("strip")) && !n) {
            u32 b = 0, e = ro->str.count;
            auto ws = [&](u16 ch) { return is("trim") ? ch <= ' ' : jchar_space(ch); };
            while (b < e && ws(ro->str.data[b])) ++b;
            while (e > b && ws(ro->str.data[e - 1])) --e;
            *r = jstr(X, ro->str.data + b, e - b);
            return true;
        }
        if (is("isBlank") && !n) {
            bool blank = true;
            for (u32 i = 0; i < ro->str.count && blank; ++i) blank = jchar_space(ro->str.data[i]);
            *r = vint(blank, 8, true);
            return true;
        }
        if (is("repeat") && n == 1) {
            if (A(0) < 0) return throw_new(X, "IllegalArgumentException"), true;
            Vec<u16> t = {};
            for (i64 k = 0; k < A(0) && t.count < (1u << 24); ++k)
                for (u32 i = 0; i < ro->str.count; ++i) vec_push(&t, obj(X, c.recv)->str.data[i]);
            *r = jstr(X, t.data, t.count);
            vec_free(&t);
            return true;
        }
        if ((is("toUpperCase") || is("toLowerCase")) && !n) {
            Vec<u16> t = {};
            for (u32 i = 0; i < ro->str.count; ++i) vec_push(&t, (u16)(is("toUpperCase") ? jchar_to_upper(ro->str.data[i]) : jchar_to_lower(ro->str.data[i])));
            *r = jstr(X, t.data, t.count);
            vec_free(&t);
            return true;
        }
        if (is("codePointAt") && n == 1) {
            if (A(0) < 0 || A(0) >= ro->str.count) return throw_new(X, "StringIndexOutOfBoundsException"), true;
            *r = vint(ro->str.data[A(0)], 32);
            return true;
        }
    }
    // StringBuilder
    if (ro && ro->kind == OB_SB) {
        if (is("reverse") && !n) {
            for (u32 i = 0, j = ro->str.count; i + 1 < j; ++i, --j) { const u16 t = ro->str.data[i]; ro->str.data[i] = ro->str.data[j - 1]; ro->str.data[j - 1] = t; }
            *r = c.recv;
            return true;
        }
        if (is("setLength") && n == 1) {
            if (A(0) < 0) return throw_new(X, "StringIndexOutOfBoundsException"), true;
            while (ro->str.count > A(0)) --ro->str.count;
            while (ro->str.count < A(0)) vec_push(&ro->str, (u16)0);
            return true;
        }
        if (is("setCharAt") && n == 2) {
            if (A(0) < 0 || A(0) >= ro->str.count) return throw_new(X, "StringIndexOutOfBoundsException"), true;
            ro->str.data[A(0)] = (u16)A(1);
            return true;
        }
        if (is("insert") && n == 2) {
            if (A(0) < 0 || A(0) > ro->str.count) return throw_new(X, "StringIndexOutOfBoundsException"), true;
            Vec<u16> t = {};
            append_str(X, &t, c.a[1], nullptr);
            ro = obj(X, c.recv);
            Vec<u16> all = {};
            for (u32 i = 0; i < ro->str.count; ++i) { if (i == A(0)) for (u32 k = 0; k < t.count; ++k) vec_push(&all, t.data[k]); vec_push(&all, ro->str.data[i]); }
            if (A(0) == ro->str.count) for (u32 k = 0; k < t.count; ++k) vec_push(&all, t.data[k]);
            ro->str.count = 0;
            for (u32 i = 0; i < all.count; ++i) vec_push(&ro->str, all.data[i]);
            vec_free(&t);
            vec_free(&all);
            *r = c.recv;
            return true;
        }
    }
    // boxes: equals / hashCode / compareTo / isNaN / xxxValue
    if (ro && ro->kind == OB_BOX && ro->items.count) {
        const VeVal v = ro->items.data[0];
        if (is("equals") && n == 1) {
            VeObj* o2 = obj(X, c.a[0]);
            bool eq = o2 && o2->kind == OB_BOX && !strcmp(o2->cls, ro->cls) && o2->items.count;
            if (eq) {
                const VeVal w = o2->items.data[0];
                if (v.k == VK_F32 || v.k == VK_F64) {
                    const bool nn = v.d != v.d && w.d != w.d;
                    eq = nn || (v.d == w.d && signbit(v.d) == signbit(w.d));
                } else {
                    eq = v.i == w.i;
                }
            }
            *r = vint(eq, 8, true);
            return true;
        }
        if (is("hashCode") && !n) {
            if (v.k == VK_F64) { i64 b; memcpy(&b, &v.d, 8); *r = vint((i32)(b ^ (i64)((u64)b >> 32)), 32); }
            else if (v.k == VK_F32) { f32 fv = (f32)v.d; i32 b; memcpy(&b, &fv, 4); *r = vint(b, 32); }
            else if (v.bits == 64) *r = vint((i32)(v.i ^ (i64)((u64)v.i >> 32)), 32);
            else if (v.bits == 8 && v.uns) *r = vint(v.i ? 1231 : 1237, 32);
            else *r = vint((i32)v.i, 32);
            return true;
        }
        if (is("compareTo") && n == 1) {
            VeObj* o2 = obj(X, c.a[0]);
            if (!o2 || !o2->items.count) return throw_new(X, "NullPointerException"), true;
            const VeVal w = o2->items.data[0];
            if (v.k == VK_F32 || v.k == VK_F64) *r = vint(v.d < w.d ? -1 : v.d > w.d ? 1 : 0, 32);
            else *r = vint(v.i < w.i ? -1 : v.i > w.i ? 1 : 0, 32);
            return true;
        }
        if (is("isNaN") && !n) { *r = vint(v.d != v.d, 8, true); return true; }
        if (is("isInfinite") && !n) { *r = vint(isinf(v.d) != 0, 8, true); return true; }
        if (is("toString") && !n) { Vec<u16> t = {}; append_str(X, &t, c.recv, nullptr); *r = jstr(X, t.data, t.count); vec_free(&t); return true; }
    }
    // a primitive used as its box (a lambda's boxed result): intValue() / longValue() / ...
    if (c.recv.k == VK_INT || c.recv.k == VK_F32 || c.recv.k == VK_F64) {
        static const char* const VALS[][2] = { { "intValue", "int" }, { "longValue", "__int64" }, { "doubleValue", "double" },
                                               { "floatValue", "float" }, { "shortValue", "short" }, { "byteValue", "signed char" },
                                               { "charValue", "wchar_t" }, { "booleanValue", "bool" } };
        for (const auto& v : VALS)
            if (is(v[0]) && !n) { *r = convert(X, c.recv, type_parse(X, v[1])); return true; }
    }
    // objects of the module: getClass (the null check javac emits), Throwable.getSuppressed / getCause
    if (ro && ro->kind == OB_OBJ) {
        if (is("getClass") && !n) { *r = vref(heap_new(X, OB_CLASS, ro->cls)); return true; }
        if (is("addSuppressed") && n == 1) {
            const u32 cell = field_cell(X, &ro->fields, "$suppressed", true);
            VeVal list = X->cells.data[cell];
            VeObj* lo = obj(X, list);
            if (!lo) {
                const u32 a = arr_new(X, type_parse(X, "Throwable"), 0, "Throwable[]");
                list = vref(a);
                ro = obj(X, c.recv);
                store(X, VeLval{ 0, field_cell(X, &ro->fields, "$suppressed", true) }, list);
                lo = obj(X, list);
            }
            if (lo) vec_push(&lo->items, c.a[0]);
            return true;
        }
        if (is("getSuppressed") && !n) {
            const u32 cell = field_cell(X, &ro->fields, "$suppressed", false);
            VeObj* lo = cell != NONE ? obj(X, X->cells.data[cell]) : nullptr;
            const u32 cnt = lo ? lo->items.count : 0;
            const u32 a = arr_new(X, type_parse(X, "Throwable"), cnt, "Throwable[]");
            ro = obj(X, c.recv);
            const u32 c2 = field_cell(X, &ro->fields, "$suppressed", false);
            lo = c2 != NONE ? obj(X, X->cells.data[c2]) : nullptr;
            for (u32 i = 0; i < cnt && a && lo; ++i) X->heap.data[a].items.data[i] = lo->items.data[i];
            *r = vref(a);
            return true;
        }
        if (is("getCause") && !n) {
            const u32 cell = field_cell(X, &ro->fields, "$cause", false);
            *r = cell != NONE ? X->cells.data[cell] : vref(0);
            return true;
        }
    }
    // static helpers
    const bool I32 = !strcmp(ow, "Integer"), I64 = !strcmp(ow, "Long");
    if (I32 || I64) {
        const u32 bits = I64 ? 64 : 32;
        const u64 m = I64 ? ~0ull : 0xFFFFFFFFull;
        const u64 x = n >= 1 ? (u64)A(0) & m : 0, y = n >= 2 ? (u64)A(1) & m : 0;
        if (is("compareUnsigned") && n == 2) { *r = vint(x < y ? -1 : x > y ? 1 : 0, 32); return true; }
        if ((is("divideUnsigned") || is("remainderUnsigned")) && n == 2) {
            if (!y) return throw_new(X, "ArithmeticException"), true;
            *r = vint((i64)(is("divideUnsigned") ? x / y : x % y), bits);
            return true;
        }
        if (is("reverse") && n == 1) { u64 v = 0; for (u32 i = 0; i < bits; ++i) if (x >> i & 1) v |= 1ull << (bits - 1 - i); *r = vint((i64)v, bits); return true; }
        if (is("reverseBytes") && n == 1) { u64 v = 0; for (u32 i = 0; i < bits / 8; ++i) v |= (x >> (8 * i) & 0xFF) << (bits - 8 - 8 * i); *r = vint((i64)v, bits); return true; }
        if (is("numberOfLeadingZeros") && n == 1) { u32 k = 0; while (k < bits && !(x >> (bits - 1 - k) & 1)) ++k; *r = vint(k, 32); return true; }
        if (is("numberOfTrailingZeros") && n == 1) { u32 k = 0; while (k < bits && !(x >> k & 1)) ++k; *r = vint(k, 32); return true; }
        if (is("bitCount") && n == 1) { *r = vint(__builtin_popcountll(x), 32); return true; }
        if ((is("rotateLeft") || is("rotateRight")) && n == 2) {
            const u32 s = (u32)A(1) & (bits - 1);
            const u64 v = !s ? x : is("rotateLeft") ? (x << s | x >> (bits - s)) & m : (x >> s | x << (bits - s)) & m;
            *r = vint((i64)v, bits);
            return true;
        }
        if (is("hashCode") && n == 1) { *r = vint(I64 ? (i32)(x ^ (x >> 32)) : (i32)x, 32); return true; }
        if (is("signum") && n == 1) { *r = vint(A(0) < 0 ? -1 : A(0) > 0 ? 1 : 0, 32); return true; }
        if ((is("sum") || is("max") || is("min")) && n == 2) {
            const VeVal a = vint(c.a[0].i, (u8)bits), b = vint(c.a[1].i, (u8)bits);     // (int / long parameters)
            *r = is("sum") ? vint(a.i + b.i, bits) : is("max") ? (a.i > b.i ? a : b) : (a.i < b.i ? a : b);
            return true;
        }
        char t[80];
        if (is("toString") && n == 2) { jradix(I64 ? A(0) : (i64)(i32)A(0), (u32)A(1), false, bits, t, sizeof(t)); *r = vref(str_new8(X, t)); return true; }
        if (is("toString") && n == 1) { jradix(I64 ? A(0) : (i64)(i32)A(0), 10, false, bits, t, sizeof(t)); *r = vref(str_new8(X, t)); return true; }
        if ((is("toHexString") || is("toBinaryString") || is("toOctalString")) && n == 1) {
            jradix(A(0), is("toHexString") ? 16 : is("toBinaryString") ? 2 : 8, true, bits, t, sizeof(t));
            *r = vref(str_new8(X, t));
            return true;
        }
        if ((is("parseInt") || is("parseLong") || is("valueOf")) && (n == 1 || n == 2) && c.a[0].k == VK_REF) {
            VeObj* s = str_of(X, c.a[0]);
            const u32 radix = n == 2 ? (u32)A(1) : 10;
            if (!s || !s->str.count) return throw_new(X, "NumberFormatException"), true;
            u32 i = 0;
            bool neg = false;
            if (s->str.data[0] == '-' || s->str.data[0] == '+') { neg = s->str.data[0] == '-'; ++i; }
            if (i == s->str.count) return throw_new(X, "NumberFormatException"), true;
            const u64 lim = neg ? (I64 ? 0x8000000000000000ull : 0x80000000ull) : (I64 ? 0x7FFFFFFFFFFFFFFFull : 0x7FFFFFFFull);
            u64 v = 0;
            for (; i < s->str.count; ++i) {
                const u32 ch = s->str.data[i];
                const u32 d = ch >= '0' && ch <= '9' ? ch - '0' : ch >= 'a' && ch <= 'z' ? ch - 'a' + 10 : ch >= 'A' && ch <= 'Z' ? ch - 'A' + 10 : 99;
                if (d >= radix || v > (lim - d) / radix) return throw_new(X, "NumberFormatException"), true;
                v = v * radix + d;
            }
            const i64 sv = neg ? (i64)((u64)0 - v) : (i64)v;
            *r = is("valueOf") ? box(X, vint(sv, bits), ow) : vint(sv, bits);
            return true;
        }
    }
    if (!strcmp(ow, "Float") || !strcmp(ow, "Double")) {
        const bool dbl = ow[0] == 'D';
        if ((is("floatToIntBits") || is("floatToRawIntBits")) && n == 1) {
            const f32 v = (f32)fval(c.a[0]);
            i32 b;
            memcpy(&b, &v, 4);
            if (is("floatToIntBits") && v != v) b = 0x7FC00000;
            *r = vint(b, 32);
            return true;
        }
        if ((is("doubleToLongBits") || is("doubleToRawLongBits")) && n == 1) {
            const f64 v = fval(c.a[0]);
            i64 b;
            memcpy(&b, &v, 8);
            if (is("doubleToLongBits") && v != v) b = 0x7FF8000000000000ll;
            *r = vint(b, 64);
            return true;
        }
        if (is("intBitsToFloat") && n == 1) { const u32 b = (u32)A(0); f32 v; memcpy(&v, &b, 4); *r = vfloat(v, true); return true; }
        if (is("longBitsToDouble") && n == 1) { const u64 b = (u64)A(0); f64 v; memcpy(&v, &b, 8); *r = vfloat(v, false); return true; }
        if (is("isInfinite") && n == 1) { *r = vint(isinf(fval(c.a[0])) != 0, 8, true); return true; }
        if (is("isFinite") && n == 1) { *r = vint(isfinite(fval(c.a[0])) != 0, 8, true); return true; }
        if (is("hashCode") && n == 1) {
            if (dbl) { const f64 v = fval(c.a[0]); i64 b; memcpy(&b, &v, 8); if (v != v) b = 0x7FF8000000000000ll; *r = vint((i32)(b ^ (i64)((u64)b >> 32)), 32); }
            else { const f32 v = (f32)fval(c.a[0]); i32 b; memcpy(&b, &v, 4); if (v != v) b = 0x7FC00000; *r = vint(b, 32); }
            return true;
        }
    }
    if (!strcmp(ow, "Character") && n == 1) {
        const u32 ch = (u32)(u16)A(0);
        if (is("isDigit")) { *r = vint(ch >= '0' && ch <= '9', 8, true); return true; }
        if (is("isLetter")) { *r = vint(jchar_letter(ch), 8, true); return true; }
        if (is("isLetterOrDigit")) { *r = vint(jchar_letter(ch) || (ch >= '0' && ch <= '9'), 8, true); return true; }
        if (is("isUpperCase")) { *r = vint(jchar_upper(ch), 8, true); return true; }
        if (is("isLowerCase")) { *r = vint(jchar_lower(ch), 8, true); return true; }
        if (is("isWhitespace")) { *r = vint(jchar_space(ch), 8, true); return true; }
        if (is("toLowerCase")) { *r = vint(jchar_to_lower(ch), 16, true); return true; }
        if (is("toUpperCase")) { *r = vint(jchar_to_upper(ch), 16, true); return true; }
        if (is("valueOf")) { *r = box(X, vint(ch, 16, true), "Character"); return true; }
    }
    if (!strcmp(ow, "Math") || !strcmp(ow, "StrictMath")) {
        if (is("floorDiv") && n == 2) {
            VeVal a = c.a[0], b = c.a[1];
            balance(&a, &b);
            if (!b.i) return throw_new(X, "ArithmeticException"), true;
            const i64 mn = a.bits == 64 ? INT64_MIN : (i64)INT32_MIN;
            if (a.i == mn && b.i == -1) { *r = vint(mn, a.bits); return true; }
            i64 q = a.i / b.i;
            if ((a.i % b.i != 0) && ((a.i < 0) != (b.i < 0))) --q;
            *r = vint(q, a.bits);
            return true;
        }
    }
    if (!strcmp(ow, "Objects")) {
        if (is("requireNonNull") && n >= 1) {
            if (c.a[0].k == VK_REF && !c.a[0].i) return throw_new(X, "NullPointerException"), true;
            *r = c.a[0];
            return true;
        }
        if (is("checkIndex") && n == 2) {
            if (A(0) < 0 || A(0) >= A(1)) return throw_new(X, "IndexOutOfBoundsException"), true;
            *r = c.a[0];
            return true;
        }
        if (is("equals") && n == 2) {
            VeObj* a = obj(X, c.a[0]);
            VeObj* b = obj(X, c.a[1]);
            *r = vint(a == b || (a && b && a->kind == OB_STR && b->kind == OB_STR && a->str.count == b->str.count &&
                                 !memcmp(a->str.data, b->str.data, a->str.count * 2)), 8, true);
            return true;
        }
    }
    if (!strcmp(ow, "Character") && is("charCount") && n == 1) { *r = vint(A(0) >= 0x10000 ? 2 : 1, 32); return true; }
    if (!strcmp(ow, "Character") && (is("codePointBefore") || is("codePointAt")) && n == 2) {   // (CharSequence / char[], index)
        VeObj* s = obj(X, c.a[0]);
        if (!s) return throw_new(X, "NullPointerException"), true;
        const u32 len = s->kind == OB_ARR ? s->items.count : s->str.count;
        const i64 i = is("codePointBefore") ? A(1) - 1 : A(1);
        if (i < 0 || i >= len) return throw_new(X, "StringIndexOutOfBoundsException"), true;
        auto at = [&](i64 k) { return (u32)(s->kind == OB_ARR ? (u16)s->items.data[k].i : s->str.data[k]); };
        u32 cp = at(i);
        if (is("codePointBefore") && cp >= 0xDC00 && cp < 0xE000 && i > 0 && at(i - 1) >= 0xD800 && at(i - 1) < 0xDC00)
            cp = 0x10000 + ((at(i - 1) - 0xD800) << 10) + (cp - 0xDC00);
        else if (!is("codePointBefore") && cp >= 0xD800 && cp < 0xDC00 && i + 1 < len && at(i + 1) >= 0xDC00 && at(i + 1) < 0xE000)
            cp = 0x10000 + ((cp - 0xD800) << 10) + (at(i + 1) - 0xDC00);
        *r = vint(cp, 32);
        return true;
    }
    // Enum.valueOf(Class, name): the class's static constant of that name
    if (!strcmp(ow, "Enum") && is("valueOf") && n == 2) {
        VeObj* k = obj(X, c.a[0]);
        VeObj* s = str_of(X, c.a[1]);
        if (!k || !s) return throw_new(X, "NullPointerException"), true;
        char cls[96], name[96];
        snprintf(cls, sizeof(cls), "%s", k->cls);
        u32 nn = 0;
        for (u32 i = 0; i < s->str.count && nn + 1 < sizeof(name); ++i) name[nn++] = (char)s->str.data[i];
        name[nn] = 0;
        const u32 cell = static_cell(X, cls, name);
        if (stopped(X)) return true;
        if (cell == NONE || !obj(X, X->cells.data[cell])) return throw_new(X, "IllegalArgumentException"), true;
        *r = X->cells.data[cell];
        return true;
    }
    // String.split with a plain separator (no regex characters)
    if (ro && ro->kind == OB_STR && is("split") && n == 1) {
        VeObj* sep = str_of(X, c.a[0]);
        if (!sep) return throw_new(X, "NullPointerException"), true;
        for (u32 i = 0; i < sep->str.count; ++i)
            if (strchr(".$|()[]{}^?*+\\", (int)sep->str.data[i])) return abortf(X, "split on a regex"), true;
        Vec<u32> parts = {};                                       // (start, end) pairs
        u32 st = 0;
        const u32 sl = sep->str.count;
        for (u32 i = 0; sl && i + sl <= ro->str.count;) {
            if (!memcmp(ro->str.data + i, sep->str.data, sl * 2)) { vec_push(&parts, st); vec_push(&parts, i); i += sl; st = i; }
            else ++i;
        }
        vec_push(&parts, st);
        vec_push(&parts, ro->str.count);
        u32 np = parts.count / 2;
        while (np > 1 && parts.data[2 * (np - 1)] == parts.data[2 * (np - 1) + 1]) --np;     // trailing empty strings go
        const u32 a = arr_new(X, type_parse(X, "String"), np, "String[]");
        for (u32 i = 0; i < np && a; ++i) {
            ro = obj(X, c.recv);
            const VeVal sv = jstr(X, ro->str.data + parts.data[2 * i], parts.data[2 * i + 1] - parts.data[2 * i]);
            X->heap.data[a].items.data[i] = sv;
        }
        vec_free(&parts);
        *r = vref(a);
        return true;
    }
    if (!strcmp(ow, "String") && is("valueOf") && n == 1) {
        VeObj* a = obj(X, c.a[0]);
        if (a && a->kind == OB_ARR) {                             // valueOf(char[])
            Vec<u16> t = {};
            for (u32 i = 0; i < a->items.count; ++i) vec_push(&t, (u16)a->items.data[i].i);
            *r = jstr(X, t.data, t.count);
            vec_free(&t);
            return true;
        }
    }
    return false;
}

// ---- .NET: CIL intrinsics of the decompiler and the base class library ----

VeFlow throw_overflow(VeCtx* X) { return throw_new(X, "OverflowException"); }

// __add_ovf / __sub_ovf / __mul_ovf (_un): the operands' width, signed or (_un) unsigned, OverflowException out of range.
bool net_ovf_arith(VeCtx* X, const char* nm, const VeArgs& c, VeVal* r) {
    const bool un = strstr(nm, "_un") != nullptr;
    VeVal a = c.a[0], b = c.a[1];
    if (a.k != VK_INT || b.k != VK_INT) return abortf(X, "%s of a non-integer", nm), true;
    u8 bits = a.bits > b.bits ? a.bits : b.bits;
    if (bits < 32) bits = 32;
    const u64 mask = bits == 64 ? ~0ull : (1ull << bits) - 1;
    const u64 x = (u64)a.i & mask, y = (u64)b.i & mask;
    const char op = nm[2];                                       // a / s / m
    bool ovf;
    u64 v;
    if (un) {
        if (op == 'a') { v = (x + y) & mask; ovf = v < x; }
        else if (op == 's') { v = (x - y) & mask; ovf = y > x; }
        else { unsigned __int128 p = (unsigned __int128)x * y; v = (u64)p & mask; ovf = p > mask; }
    } else {
        const i64 sx = bits == 64 ? (i64)x : (i64)(i32)x, sy = bits == 64 ? (i64)y : (i64)(i32)y;
        __int128 p = op == 'a' ? (__int128)sx + sy : op == 's' ? (__int128)sx - sy : (__int128)sx * sy;
        const __int128 mn = bits == 64 ? (__int128)INT64_MIN : (__int128)INT32_MIN, mx = bits == 64 ? (__int128)INT64_MAX : (__int128)INT32_MAX;
        ovf = p < mn || p > mx;
        v = (u64)p & mask;
    }
    if (ovf) { throw_overflow(X); return true; }
    *r = vint((i64)v, bits, un ? true : (a.uns && b.uns));
    return true;
}

// __conv_ovf_<i1 u1 i2 u2 i4 u4 i8 u8 i u>[_un](x): x at its own type (_un: an integer read as unsigned).
bool net_conv_ovf(VeCtx* X, const char* nm, const VeArgs& c, VeVal* r) {
    const char* t = nm + 11;                                     // after "__conv_ovf_"
    const bool uns = t[0] == 'u', un = strstr(t, "_un") != nullptr;
    u8 bits = t[1] >= '0' && t[1] <= '9' ? (u8)((t[1] - '0') * 8) : 64;   // i / u: native int (x64)
    const VeVal a = c.a[0];
    const f64 mx = uns ? (bits == 64 ? 18446744073709551616.0 : (f64)(1ull << bits)) : (f64)(1ull << (bits - 1));
    const f64 mn = uns ? 0.0 : -(f64)(1ull << (bits - 1));
    i64 v;
    if (a.k == VK_F32 || a.k == VK_F64) {
        const f64 d = trunc(a.d);
        if (d != d || d < mn || d >= mx) { throw_overflow(X); return true; }
        v = uns && bits == 64 ? (i64)(u64)d : (i64)d;
    } else if (a.k == VK_INT) {
        const bool src_uns = un || a.uns;
        if (src_uns) {
            const u64 x = a.bits && a.bits < 64 ? (u64)a.i & ((1ull << a.bits) - 1) : (u64)a.i;
            const u64 lim = uns ? (bits == 64 ? ~0ull : (1ull << bits) - 1) : (1ull << (bits - 1)) - 1;
            if (x > lim) { throw_overflow(X); return true; }
            v = (i64)x;
        } else {
            const i64 x = a.i;
            const i64 lo = uns ? 0 : bits == 64 ? INT64_MIN : -(1ll << (bits - 1));
            if (x < lo || (!uns && bits < 64 && x > (1ll << (bits - 1)) - 1) || (uns && bits < 64 && x > (i64)((1ull << bits) - 1))) {
                throw_overflow(X);
                return true;
            }
            v = x;
        }
    } else {
        return abortf(X, "%s of a non-number", nm), true;
    }
    *r = vint(v, bits, uns);
    return true;
}

template <class T> void ve_insert(Vec<T>* v, u32 at, const T& x) {
    if (!vec_push(v, x) || at >= v->count) return;
    memmove(v->data + at + 1, v->data + at, (v->count - 1 - at) * sizeof(T));
    v->data[at] = x;
}

// Value equality of the base class library (Equals, dictionary keys, IndexOf): numbers by value, strings by content,
// boxes by type and value, other objects by identity.
bool net_equal(VeCtx* X, VeVal a, VeVal b) {
    if (a.k == VK_REF || b.k == VK_REF) {
        VeObj* x = obj(X, a);
        VeObj* y = obj(X, b);
        if (!x || !y) return !x && !y;
        if (x == y) return true;
        if (x->kind == OB_STR && y->kind == OB_STR) return x->str.count == y->str.count && !memcmp(x->str.data, y->str.data, x->str.count * 2);
        if (x->kind == OB_BOX && y->kind == OB_BOX && x->items.count && y->items.count)
            return !strcmp(x->cls, y->cls) && net_equal(X, x->items.data[0], y->items.data[0]);
        return false;
    }
    if (a.k == VK_F32 || a.k == VK_F64 || b.k == VK_F32 || b.k == VK_F64) {
        const f64 x = fval(a), y = fval(b);
        return x == y || (x != x && y != y);
    }
    VeVal x = a, y = b;
    balance(&x, &y);
    return x.i == y.i;
}

// Ordering of List<T>.Sort / CompareTo: numbers (signed or not), strings ordinal.
int net_compare(VeCtx* X, VeVal a, VeVal b) {
    if (a.k == VK_REF || b.k == VK_REF) {
        VeObj* x = str_of(X, a);
        VeObj* y = str_of(X, b);
        if (!x || !y) return x ? 1 : y ? -1 : 0;
        for (u32 i = 0; i < x->str.count && i < y->str.count; ++i)
            if (x->str.data[i] != y->str.data[i]) return x->str.data[i] < y->str.data[i] ? -1 : 1;
        return x->str.count < y->str.count ? -1 : x->str.count > y->str.count ? 1 : 0;
    }
    if (a.k == VK_F32 || a.k == VK_F64 || b.k == VK_F32 || b.k == VK_F64) {
        const f64 x = fval(a), y = fval(b);
        return x < y ? -1 : x > y ? 1 : x == y ? 0 : x != x ? (y != y ? 0 : -1) : 1;      // NaN sorts first
    }
    VeVal x = a, y = b;
    balance(&x, &y);
    if (x.uns) return (u64)x.i < (u64)y.i ? -1 : (u64)x.i > (u64)y.i ? 1 : 0;
    return x.i < y.i ? -1 : x.i > y.i ? 1 : 0;
}

// Type argument k of a generic runtime class name ("Dictionary<string, int>", 1 -> int), 0 when none.
u32 net_targ(VeCtx* X, const char* cls, u32 k) {
    const char* p = strchr(cls, '<');
    if (!p) return 0;
    ++p;
    for (u32 i = 0; *p; ++i) {
        const char* q = p;
        int depth = 0;
        while (*q && (depth || (*q != ',' && *q != '>'))) {
            if (*q == '<') ++depth;
            if (*q == '>') --depth;
            ++q;
        }
        if (i == k) {
            char buf[96];
            u32 n = (u32)(q - p) < sizeof(buf) - 1 ? (u32)(q - p) : (u32)sizeof(buf) - 1;
            memcpy(buf, p, n);
            buf[n] = 0;
            return type_parse(X, buf);
        }
        if (*q != ',') return 0;
        p = q + 1;
        while (*p == ' ') ++p;
    }
    return 0;
}

// Stores v through an address argument (`out` / `ref` parameters: &local, &array[i]).
void net_store_addr(VeCtx* X, VeVal addr, VeVal v) {
    if (addr.k == VK_INT) {                                      // a local in memory: the value's own type
        u32 t = addr.ptr;
        if (!t) t = v.k == VK_F64 ? type_parse(X, "double") : v.k == VK_F32 ? type_parse(X, "float") : type_int(X, v.bits ? v.bits : 32, v.uns);
        mem_store(X, addr.i, t, v);
        return;
    }
    if (addr.k != VK_ADDR) { abortf(X, "out parameter without an address"); return; }
    VeLval lv = {};
    if (addr.uns == VA_CELL) { lv.kind = 0; lv.cell = (u32)addr.i; }
    else { lv.kind = 1; lv.arr = (u32)(addr.i >> 32); lv.index = (u32)addr.i; }
    store(X, lv, v);
}

VeVal net_str16(VeCtx* X, const Vec<u16>& s) { return vref(str_from(X, s)); }

// Calls every (target, method) of delegate d with the arguments; the last result.
VeVal net_invoke(VeCtx* X, u32 d, const VeArgs& c) {
    VeVal r = {};
    for (u32 i = 0; i + 1 < X->heap.data[d].items.count && !stopped(X); i += 2) {
        const VeVal target = X->heap.data[d].items.data[i];
        const u32 f = (u32)X->heap.data[d].items.data[i + 1].i;
        VeFunc* fn = get_func(X, f);
        VeVal args[17];
        u32 na = 0;
        if (fn && fn->ok && fn->nparams == c.n + 1) args[na++] = target;       // an instance method: the target is `this`
        for (u32 k = 0; k < c.n && na < 17; ++k) args[na++] = c.a[k];
        bool ok = false;
        r = call_func(X, f, args, na, &ok);
    }
    return r;
}

// Flat index of a rectangular array element (Get / Set / Address), false (thrown) when out of range.
bool net_md_index(VeCtx* X, VeVal arr, const VeVal* idx, u32 n, u32* out) {
    VeObj* a = obj(X, arr);
    if (!a) { throw_new(X, "NullPointerException"); return false; }
    u64 flat = 0;
    for (u32 d = 0; d < n; ++d) {
        const u32 cell = field_cell(X, &a->fields, d == 0 ? "$d0" : d == 1 ? "$d1" : d == 2 ? "$d2" : "$d3", false);
        const i64 dim = cell != NONE ? X->cells.data[cell].i : 0;
        if (idx[d].i < 0 || idx[d].i >= dim) { throw_new(X, "ArrayIndexOutOfBoundsException"); return false; }
        flat = flat * (u64)dim + (u64)idx[d].i;
    }
    if (flat >= a->items.count) { throw_new(X, "ArrayIndexOutOfBoundsException"); return false; }
    *out = (u32)flat;
    return true;
}

// The base class library the fixtures use (System.String / StringBuilder / Array / List / Dictionary / Nullable /
// delegates / Math / RuntimeHelpers), by receiver kind then by owner.
bool builtin_net_lib(VeCtx* X, const VeArgs& c, VeVal* r) {
    const char* nm = c.name;
    const char* pn = !strncmp(nm, "get_", 4) ? nm + 4 : nm;      // property name
    const char* ow = short_name(c.owner);
    const char* sig = c.sig ? c.sig : "";
    VeVal recv = c.recv;
    if (recv.k == VK_ADDR && recv.uns == VA_CELL) recv = X->cells.data[recv.i];      // (&x).Method(): the value
    VeObj* ro = obj(X, recv);
    const u32 rid = ro ? (u32)recv.i : 0;
    const bool ctor = !strcmp(nm, "init") || !strcmp(nm, ".ctor") || !strcmp(nm, "ctor");

    // primitive receivers (int.ToString(), x.CompareTo(y), boxed values)
    if (recv.k == VK_INT || recv.k == VK_F32 || recv.k == VK_F64 || (ro && ro->kind == OB_BOX && ro->items.count)) {
        const VeVal v = ro ? ro->items.data[0] : recv;
        if (!strcmp(nm, "ToString") && !c.n) {
            Vec<u16> s = {};
            append_str(X, &s, v, ro ? ro->cls : nullptr);
            *r = net_str16(X, s);
            vec_free(&s);
            return true;
        }
        if (!strcmp(nm, "CompareTo") && c.n == 1) {
            VeVal o = c.a[0];
            if (VeObj* b = obj(X, o)) if (b->kind == OB_BOX && b->items.count) o = b->items.data[0];
            *r = vint(net_compare(X, v, o), 32);
            return true;
        }
        if (!strcmp(nm, "Equals") && c.n == 1) {
            VeVal o = c.a[0];
            VeObj* b = obj(X, o);
            if (ro && !b) { *r = vint(0, 8, true); return true; }
            *r = vint(ro && b ? net_equal(X, recv, o) : net_equal(X, v, b && b->kind == OB_BOX && b->items.count ? b->items.data[0] : o), 8, true);
            return true;
        }
        if (!strcmp(nm, "GetHashCode") && !c.n && v.k == VK_INT) { *r = vint(v.bits == 64 ? (i32)(v.i ^ (v.i >> 32)) : (i32)v.i, 32); return true; }
    }
    if (ro && ro->kind == OB_OBJ && !strcmp(nm, "get_Message") && !c.n) {       // exceptions
        const u32 cell = field_cell(X, &ro->fields, "$message", false);
        *r = cell != NONE ? X->cells.data[cell] : vref(0);
        return true;
    }
    // Nullable<T>
    if (ro && ro->kind == OB_OBJ && !strncmp(ro->cls, "Nullable<", 9)) {
        const u32 hc = field_cell(X, &ro->fields, "$has", false);
        const bool has = hc != NONE && truthy(X->cells.data[hc]);
        auto value = [&]() { const u32 vc = field_cell(X, &obj(X, recv)->fields, "$val", false); return vc != NONE ? X->cells.data[vc] : vint(0, 0); };
        if (ctor && c.n == 1) {
            store(X, VeLval{ 0, field_cell(X, &ro->fields, "$has", true) }, vint(1, 8, true));
            store(X, VeLval{ 0, field_cell(X, &obj(X, recv)->fields, "$val", true) }, c.a[0]);
            return true;
        }
        if (!strcmp(pn, "HasValue") && !c.n) { *r = vint(has, 8, true); return true; }
        if (!strcmp(pn, "Value") && !c.n) { if (!has) throw_new(X, "InvalidOperationException"); else *r = value(); return true; }
        if (!strcmp(nm, "GetValueOrDefault")) { *r = has ? value() : c.n ? c.a[0] : vint(0, 0); return true; }
    }
    // value types through their address (ldobj / stobj / cpobj of a struct, a ref local)
    if ((!strcmp(nm, "__ldobj") && c.n == 1) || (!strcmp(nm, "__stobj") && c.n == 2) || (!strcmp(nm, "__cpobj") && c.n == 2)) {
        auto lv_of = [&](VeVal a, VeLval* lv) {
            *lv = {};
            if (a.k == VK_ADDR && a.uns == VA_CELL) { lv->kind = 0; lv->cell = (u32)a.i; return true; }
            if (a.k == VK_ADDR) { lv->kind = 1; lv->arr = (u32)(a.i >> 32); lv->index = (u32)a.i; return true; }
            if (a.k == VK_INT && a.ptr) { lv->kind = 2; lv->addr = a.i; lv->type = a.ptr; return true; }
            return false;
        };
        VeLval dst, src;
        if (!lv_of(c.a[0], &dst)) return abortf(X, "%s of a non-address", nm), true;
        if (nm[2] == 'l') { *r = copy_value(X, load(X, dst)); return true; }
        if (nm[2] == 's') { store(X, dst, c.a[1]); return true; }
        if (!lv_of(c.a[1], &src)) return abortf(X, "%s of a non-address", nm), true;
        store(X, dst, load(X, src));
        return true;
    }
    // Span<T> / ReadOnlySpan<T>: over an array ($arr, $off) or memory ($ptr: stackalloc, RVA data), $len elements
    const bool span_owner = !strncmp(ow, "Span<", 5) || !strncmp(ow, "ReadOnlySpan<", 13);
    const bool span_recv = ro && ro->kind == OB_OBJ && (!strncmp(ro->cls, "Span<", 5) || !strncmp(ro->cls, "ReadOnlySpan<", 13));
    if (span_recv || (span_owner && !strcmp(nm, "op_Implicit"))) {
        auto fget = [&](u32 id, const char* f) { const u32 cell = field_cell(X, &X->heap.data[id].fields, f, false); return cell != NONE ? X->cells.data[cell] : vint(0, 0); };
        auto fset = [&](u32 id, const char* f, VeVal v) { store(X, VeLval{ 0, field_cell(X, &X->heap.data[id].fields, f, true) }, v); };
        auto make = [&](const char* cls, VeVal arr, i64 off, i64 len, i64 ptr) {
            const u32 id = heap_new(X, OB_OBJ, cls);
            if (!id) return vref(0);
            X->heap.data[id].valuetype = true;
            fset(id, "$arr", arr);
            fset(id, "$off", vint(off, 64));
            fset(id, "$len", vint(len, 32));
            fset(id, "$ptr", vint(ptr, 32, true));
            return vref(id);
        };
        if (!span_recv) {                                        // (Span<T>)array
            VeObj* a = obj(X, c.a[0]);
            *r = make(ow, c.a[0], 0, a ? a->items.count : 0, 0);
            return true;
        }
        const u32 et = net_targ(X, ro->cls, 0);
        const u32 es = et && type_size(X, et) ? type_size(X, et) : et && X->types.data[et].bits ? X->types.data[et].bits / 8u : 4;
        if (ctor) {
            if (c.n >= 1 && c.a[0].k == VK_REF) {                // (array [, start, length])
                VeObj* a = obj(X, c.a[0]);
                const i64 n = a ? a->items.count : 0, st = c.n == 3 ? c.a[1].i : 0, ln = c.n == 3 ? c.a[2].i : n;
                if (st < 0 || ln < 0 || st + ln > n) { throw_new(X, "ArgumentOutOfRangeException"); return true; }
                fset(rid, "$arr", c.a[0]); fset(rid, "$off", vint(st, 64)); fset(rid, "$len", vint(ln, 32)); fset(rid, "$ptr", vint(0, 32, true));
                return true;
            }
            if (c.n == 2) {                                     // (void* pointer, int length)
                fset(rid, "$arr", vref(0)); fset(rid, "$off", vint(0, 64)); fset(rid, "$len", c.a[1]); fset(rid, "$ptr", vint(c.a[0].i, 32, true));
                return true;
            }
        }
        const VeVal arr = fget(rid, "$arr");
        const i64 off = fget(rid, "$off").i, len = fget(rid, "$len").i, ptr = fget(rid, "$ptr").i;
        auto ref_at = [&](i64 i) {                               // the address of element i
            VeVal a = {};
            if (arr.k == VK_REF && arr.i) { a.k = VK_ADDR; a.uns = VA_ELEM; a.i = arr.i << 32 | (u32)(off + i); }
            else { a = vint(ptr + i * (i64)es, 32, true); a.ptr = et ? et : type_int(X, 32, false); }
            return a;
        };
        if (!strcmp(pn, "Length") && !c.n) { *r = vint(len, 32); return true; }
        if (!strcmp(pn, "IsEmpty") && !c.n) { *r = vint(len == 0, 8, true); return true; }
        if (!strcmp(nm, "get_Item") && c.n == 1) {
            if (c.a[0].i < 0 || c.a[0].i >= len) { throw_new(X, "IndexOutOfRangeException"); return true; }
            *r = ref_at(c.a[0].i);
            return true;
        }
        if (!strcmp(nm, "Slice") && (c.n == 1 || c.n == 2)) {
            const i64 st = c.a[0].i, ln = c.n == 2 ? c.a[1].i : len - st;
            if (st < 0 || ln < 0 || st + ln > len) { throw_new(X, "ArgumentOutOfRangeException"); return true; }
            *r = make(ro->cls, arr, off + st, ln, ptr + st * (i64)es);
            return true;
        }
        if ((!strcmp(nm, "CopyTo") || !strcmp(nm, "ToArray")) && c.n <= 1) {
            VeVal dst = c.n ? c.a[0] : vref(0);
            if (!c.n) {
                char an[100];
                snprintf(an, sizeof(an), "%s[]", et ? X->types.data[et].name : "int");
                dst = vref(arr_new(X, et, len, an));
            }
            VeObj* d = obj(X, dst);
            if (!d) { throw_new(X, "NullReferenceException"); return true; }
            const bool dspan = d->kind == OB_OBJ;
            const u32 did = (u32)dst.i;
            const i64 dlen = dspan ? fget(did, "$len").i : (i64)d->items.count;
            if (len > dlen) { throw_new(X, "ArgumentException"); return true; }
            for (i64 i = 0; i < len && !stopped(X); ++i) {
                VeVal from = ref_at(i), v;
                VeLval lv = {};
                if (from.k == VK_ADDR) { lv.kind = 1; lv.arr = (u32)(from.i >> 32); lv.index = (u32)from.i; }
                else { lv.kind = 2; lv.addr = from.i; lv.type = from.ptr; }
                v = load(X, lv);
                VeLval to = {};
                if (dspan) {
                    const VeVal da = fget(did, "$arr");
                    if (da.k == VK_REF && da.i) { to.kind = 1; to.arr = (u32)da.i; to.index = (u32)(fget(did, "$off").i + i); }
                    else { to.kind = 2; to.addr = fget(did, "$ptr").i + i * (i64)es; to.type = from.k == VK_ADDR ? (et ? et : type_int(X, 32, false)) : from.ptr; }
                } else { to.kind = 1; to.arr = did; to.index = (u32)i; }
                store(X, to, v);
            }
            if (!c.n) *r = dst;
            return true;
        }
    }
    if (!strcmp(ow, "RuntimeHelpers") && !strncmp(nm, "CreateSpan", 10) && c.n == 1) {      // RVA data as ReadOnlySpan<T>
        char tn[96];
        const char* lt = strchr(nm, '<');
        snprintf(tn, sizeof(tn), "%s", lt ? lt + 1 : "int");
        if (char* e = strrchr(tn, '>')) *e = 0;
        // the field whose RVA data the handle names, its size from its type's ClassLayout (as the runtime reads it)
        const CliModule* cm = cli_module_of(&X->l->p.img);
        const Rva rva = (Rva)c.a[0].i;
        u32 size = 0;
        const u32 nf = cm ? cli_rows(&cm->meta, CLT_FIELD) : 0;
        for (u32 f = 0; f < nf && !size; ++f) {
            if (cm->field_addr[f] != rva) continue;
            const u8* p;
            u32 n;
            if (!cli_blob(&cm->meta, cli_cell(&cm->meta, CLT_FIELD, f + 1, 2), &p, &n) || n < 3 || p[0] != 0x06 || p[1] != 0x11) break;
            const u8* q = p + 2;
            u32 coded;
            if (!cli_uncompress(&q, p + n, &coded)) break;
            const u32 td = cli_coded_token(CLC_TYPEDEFORREF, coded);
            if (cli_tok_table(td) != CLT_TYPEDEF) break;
            const u32 rows = cli_rows(&cm->meta, CLT_CLASSLAYOUT);
            for (u32 r2 = 1; r2 <= rows; ++r2)
                if (cli_cell(&cm->meta, CLT_CLASSLAYOUT, r2, 2) == cli_tok_rid(td)) size = cli_cell(&cm->meta, CLT_CLASSLAYOUT, r2, 1);
        }
        const u32 et = type_parse(X, tn);
        const u32 es = type_size(X, et);
        if (!size || !es || (u64)rva + size > X->mem_size) return abortf(X, "CreateSpan<%s> of an unknown field", tn), true;
        char cls[110];
        snprintf(cls, sizeof(cls), "ReadOnlySpan<%s>", tn);
        const u32 id = heap_new(X, OB_OBJ, cls);
        X->heap.data[id].valuetype = true;
        store(X, VeLval{ 0, field_cell(X, &X->heap.data[id].fields, "$arr", true) }, vref(0));
        store(X, VeLval{ 0, field_cell(X, &X->heap.data[id].fields, "$off", true) }, vint(0, 64));
        store(X, VeLval{ 0, field_cell(X, &X->heap.data[id].fields, "$len", true) }, vint(size / es, 32));
        store(X, VeLval{ 0, field_cell(X, &X->heap.data[id].fields, "$ptr", true) }, vint(rva, 32, true));
        *r = vref(id);
        return true;
    }
    // DefaultInterpolatedStringHandler ($"..."): the text in the object's string
    if (ro && ro->kind == OB_OBJ && !strcmp(ro->cls, "DefaultInterpolatedStringHandler")) {
        if (ctor) { ro->str.count = 0; return true; }
        if (!strcmp(nm, "AppendLiteral") && c.n == 1) { Vec<u16> s = {}; append_str(X, &s, c.a[0], nullptr); for (u32 i = 0; i < s.count; ++i) vec_push(&obj(X, recv)->str, s.data[i]); vec_free(&s); return true; }
        if (!strncmp(nm, "AppendFormatted", 15) && c.n >= 1 && c.n <= 3) {
            i64 align = 0;
            VeObj* fmt = nullptr;
            for (u32 k = 1; k < c.n; ++k) { if (c.a[k].k == VK_INT) align = c.a[k].i; else fmt = str_of(X, c.a[k]); }
            Vec<u16> s = {};
            if (fmt) {
                char fb[16];
                str_utf8(fmt, fb, sizeof(fb));
                if ((fb[0] == 'X' || fb[0] == 'x') && c.a[0].k == VK_INT && !fb[1]) {
                    char hb[24];
                    const u64 v = c.a[0].bits == 64 ? (u64)c.a[0].i : c.a[0].bits == 16 ? (u16)c.a[0].i : c.a[0].bits == 8 ? (u8)c.a[0].i : (u32)c.a[0].i;
                    snprintf(hb, sizeof(hb), fb[0] == 'X' ? "%llX" : "%llx", (unsigned long long)v);
                    for (const char* q = hb; *q; ++q) vec_push(&s, (u16)*q);
                } else { vec_free(&s); return abortf(X, "format \"%s\"", fb), true; }
            } else append_str(X, &s, c.a[0], nullptr);
            ro = obj(X, recv);
            const i64 pad = (align < 0 ? -align : align) - (i64)s.count;
            if (align > 0) for (i64 i = 0; i < pad; ++i) vec_push(&ro->str, (u16)' ');
            for (u32 i = 0; i < s.count; ++i) vec_push(&ro->str, s.data[i]);
            if (align < 0) for (i64 i = 0; i < pad; ++i) vec_push(&ro->str, (u16)' ');
            vec_free(&s);
            return true;
        }
        if ((!strcmp(nm, "ToStringAndClear") || !strcmp(nm, "ToString")) && !c.n) {
            *r = vref(str_new16(X, ro->str.data, ro->str.count));
            if (nm[8] == 'A') obj(X, recv)->str.count = 0;
            return true;
        }
    }
    // EqualityComparer<T>.Default, Encoding.UTF8, List.AddRange, CollectionsMarshal
    if (!strncmp(ow, "EqualityComparer<", 17) && !strcmp(pn, "Default") && !c.n) { *r = vref(heap_new(X, OB_OBJ, "EqualityComparer")); return true; }
    if (ro && ro->kind == OB_OBJ && !strcmp(ro->cls, "EqualityComparer")) {
        if (!strcmp(nm, "Equals") && c.n == 2) { *r = vint(net_equal(X, c.a[0], c.a[1]), 8, true); return true; }
        if (!strcmp(nm, "GetHashCode") && c.n == 1 && c.a[0].k == VK_INT) { *r = vint((i32)c.a[0].i, 32); return true; }
    }
    if (!strcmp(ow, "Encoding") && !strcmp(pn, "UTF8") && !c.n) { *r = vref(heap_new(X, OB_OBJ, "UTF8Encoding")); return true; }
    if (ro && ro->kind == OB_OBJ && !strcmp(ro->cls, "UTF8Encoding") && !strcmp(nm, "GetByteCount") && c.n == 1) {
        VeObj* s = str_of(X, c.a[0]);
        if (!s) { throw_new(X, "ArgumentNullException"); return true; }
        i64 n = 0;
        for (u32 i = 0; i < s->str.count; ++i) {
            const u16 ch = s->str.data[i];
            if (ch >= 0xD800 && ch < 0xDC00 && i + 1 < s->str.count) { n += 4; ++i; }
            else n += ch < 0x80 ? 1 : ch < 0x800 ? 2 : 3;
        }
        *r = vint(n, 32);
        return true;
    }
    if (ro && ro->kind == OB_LIST && !strcmp(nm, "AddRange") && c.n == 1) {
        VeObj* src = obj(X, c.a[0]);
        if (!src) { throw_new(X, "ArgumentNullException"); return true; }
        if (src->kind != OB_ARR && src->kind != OB_LIST) return abortf(X, "AddRange of a %s", src->cls), true;
        const u32 n = src->items.count;
        for (u32 i = 0; i < n; ++i) vec_push(&obj(X, recv)->items, obj(X, c.a[0])->items.data[i]);
        return true;
    }
    if (!strcmp(ow, "CollectionsMarshal") && c.n >= 1) {
        VeObj* l = obj(X, c.a[0]);
        if (!l || l->kind != OB_LIST) return abortf(X, "CollectionsMarshal on a non-list"), true;
        if (!strncmp(nm, "SetCount", 8) && c.n == 2) {
            const u32 et = net_targ(X, l->cls, 0);
            if (c.a[1].i < 0) { throw_new(X, "ArgumentOutOfRangeException"); return true; }
            while ((i64)obj(X, c.a[0])->items.count < c.a[1].i) { const VeVal d = default_of(X, et); vec_push(&obj(X, c.a[0])->items, d); }
            obj(X, c.a[0])->items.count = (u32)c.a[1].i;
            return true;
        }
        if (!strncmp(nm, "AsSpan", 6) && c.n == 1) {
            char cls[100];
            snprintf(cls, sizeof(cls), "Span%s", strchr(l->cls, '<') ? strchr(l->cls, '<') : "<int>");
            const u32 id = heap_new(X, OB_OBJ, cls);
            X->heap.data[id].valuetype = true;
            store(X, VeLval{ 0, field_cell(X, &X->heap.data[id].fields, "$arr", true) }, c.a[0]);
            store(X, VeLval{ 0, field_cell(X, &X->heap.data[id].fields, "$off", true) }, vint(0, 64));
            store(X, VeLval{ 0, field_cell(X, &X->heap.data[id].fields, "$len", true) }, vint(obj(X, c.a[0])->items.count, 32));
            store(X, VeLval{ 0, field_cell(X, &X->heap.data[id].fields, "$ptr", true) }, vint(0, 32, true));
            *r = vref(id);
            return true;
        }
    }
    // System.Tuple / ValueTuple: Item1..Item7 fields
    if (ro && ro->kind == OB_OBJ && (!strncmp(ro->cls, "Tuple<", 6) || !strncmp(ro->cls, "ValueTuple<", 11))) {
        static const char* const IT[] = { "Item1", "Item2", "Item3", "Item4", "Item5", "Item6", "Item7" };
        if (ctor && c.n <= 7) {
            for (u32 i = 0; i < c.n; ++i) store(X, VeLval{ 0, field_cell(X, &obj(X, recv)->fields, IT[i], true) }, c.a[i]);
            return true;
        }
        if (!strncmp(pn, "Item", 4) && !c.n) {
            const u32 cell = field_cell(X, &ro->fields, pn, false);
            *r = cell != NONE ? X->cells.data[cell] : vint(0, 0);
            return true;
        }
    }
    // F# closures: FSharpFunc<A, B>.InvokeFast(f, a, b, ...) -> the closure's own Invoke of that many arguments
    if (!strncmp(ow, "FSharpFunc<", 11) && !strncmp(nm, "InvokeFast", 10) && c.n >= 2) {
        VeObj* fo = obj(X, c.a[0]);
        if (!fo) { throw_new(X, "NullPointerException"); return true; }
        const u32 t = vm_type_by_name(X, fo->cls);
        u32 hit = NONE;
        for (u32 cls = t; cls != VM_NONE && hit == NONE;) {
            const VmType& ty = X->m->types[cls];
            for (u32 i = 0; i < ty.method_count && hit == NONE; ++i) {
                const VmMethod& m = X->m->methods[ty.first_method + i];
                if (m.code == RVA_NONE || strcmp(vm_str(X->m, m.name), "Invoke")) continue;
                const u32 f = an_func_at(&X->l->a, m.code);
                VeFunc* fn = f != NONE ? get_func(X, f) : nullptr;
                if (fn && fn->ok && fn->nparams == c.n) hit = f;
            }
            cls = ty.base ? vm_type_by_name(X, vm_str(X->m, ty.base)) : VM_NONE;
        }
        if (hit == NONE) return abortf(X, "InvokeFast of a %s without Invoke/%u", fo->cls, c.n - 1), true;
        bool ok = false;
        *r = call_func(X, hit, c.a, c.n, &ok);
        return true;
    }
    if ((!strcmp(nm, "__initblk") || !strcmp(nm, "__cpblk")) && c.n == 3) {          // initblk / cpblk on memory
        const i64 d = c.a[0].i, s = c.a[1].i, n = c.a[2].i;
        if (c.a[0].k != VK_INT || n < 0 || !mem_ok(X, d, (u32)n) || (nm[2] == 'c' && (c.a[1].k != VK_INT || !mem_ok(X, s, (u32)n)))) return abortf(X, "%s outside memory", nm), true;
        if (nm[2] == 'i') memset(X->mem + d, (int)s, (size_t)n);
        else memmove(X->mem + d, X->mem + s, (size_t)n);
        return true;
    }
    if (!strcmp(nm, "stackalloc") && c.n == 1) {                 // localloc: zeroed bytes in the evaluator's memory
        const i64 n = c.a[0].i;
        if (!X->mem || n < 0 || n > 1024 * 1024 || X->sp < (u32)n + 64 || X->sp - (u32)n - 64 < X->mem_size / 2) return abortf(X, "stackalloc of %lld bytes", (long long)n), true;
        X->sp = (u32)((X->sp - n) & ~15ll);
        memset(X->mem + X->sp, 0, (size_t)n);
        *r = vint(X->sp, 32, true);
        return true;
    }
    if (!strcmp(nm, "__initobj") && c.n == 1) {                  // default(T) through its address
        const VeVal a = c.a[0];
        if (a.k == VK_ADDR && a.uns == VA_CELL) {
            VeVal& cur = X->cells.data[a.i];
            if (VeObj* o = obj(X, cur)) { if (o->valuetype) o->fields.count = 0; else cur = vref(0); }
            else if (cur.k == VK_F32 || cur.k == VK_F64) cur.d = 0;
            else cur.i = 0;
            return true;
        }
        return abortf(X, "__initobj of a non-local"), true;
    }
    // delegates
    if (ctor && ro && ro->kind == OB_OBJ && c.n == 2 && c.a[1].k == VK_FUNC) {
        ro->kind = OB_DELEG;
        vec_push(&ro->items, c.a[0]);
        vec_push(&obj(X, recv)->items, c.a[1]);
        return true;
    }
    if (ro && ro->kind == OB_DELEG && !strcmp(nm, "Invoke")) { *r = net_invoke(X, rid, c); return true; }
    if (!strcmp(ow, "Delegate") && (!strcmp(nm, "Combine") || !strcmp(nm, "Remove")) && c.n == 2) {
        VeObj* a = obj(X, c.a[0]);
        VeObj* b = obj(X, c.a[1]);
        if (!a || !b) { *r = a ? c.a[0] : c.a[1]; if (!strcmp(nm, "Remove") && !a) *r = vref(0); return true; }
        const u32 id = heap_new(X, OB_DELEG, obj(X, c.a[0])->cls);
        a = obj(X, c.a[0]);
        b = obj(X, c.a[1]);
        Vec<VeVal> items = {};
        for (u32 i = 0; i < a->items.count; ++i) vec_push(&items, a->items.data[i]);
        if (!strcmp(nm, "Combine")) for (u32 i = 0; i < b->items.count; ++i) vec_push(&items, b->items.data[i]);
        else if (b->items.count == 2)                                        // removes the last occurrence
            for (u32 i = items.count; i >= 2; i -= 2)
                if (items.data[i - 2].i == b->items.data[0].i && items.data[i - 1].i == b->items.data[1].i) {
                    memmove(items.data + i - 2, items.data + i, (items.count - i) * sizeof(VeVal));
                    items.count -= 2;
                    break;
                }
        for (u32 i = 0; i < items.count; ++i) vec_push(&X->heap.data[id].items, items.data[i]);
        vec_free(&items);
        *r = X->heap.data[id].items.count ? vref(id) : vref(0);
        return true;
    }
    // strings
    if (ro && ro->kind == OB_STR && ctor) {                     // new string(char[] [, start, count]) / (char, count)
        Vec<u16> s = {};
        if (c.n >= 1 && c.a[0].k == VK_INT && c.n == 2) for (i64 i = 0; i < c.a[1].i; ++i) vec_push(&s, (u16)c.a[0].i);
        else if (VeObj* a = obj(X, c.a[0])) {
            const i64 b = c.n == 3 ? c.a[1].i : 0, n = c.n == 3 ? c.a[2].i : (i64)a->items.count;
            if (b < 0 || n < 0 || b + n > (i64)a->items.count) { vec_free(&s); throw_new(X, "ArgumentOutOfRangeException"); return true; }
            for (i64 i = b; i < b + n; ++i) vec_push(&s, (u16)a->items.data[i].i);
        }
        VeObj* o = obj(X, recv);
        for (u32 i = 0; i < s.count; ++i) vec_push(&o->str, s.data[i]);
        vec_free(&s);
        return true;
    }
    const bool sown = !strcmp(ow, "string") || !strcmp(ow, "String");
    if (sown && (!strcmp(nm, "op_Equality") || !strcmp(nm, "op_Inequality") || !strcmp(nm, "Equals")) && c.n == 2) {
        const bool eq = net_equal(X, c.a[0], c.a[1]);
        *r = vint(nm[3] == 'I' ? !eq : eq, 8, true);
        return true;
    }
    if (sown && !strcmp(nm, "CompareOrdinal") && c.n == 2) {
        VeObj* a = str_of(X, c.a[0]);
        VeObj* b = str_of(X, c.a[1]);
        int v = 0;
        if (!a || !b) v = a ? 1 : b ? -1 : 0;
        else {
            for (u32 i = 0; i < a->str.count && i < b->str.count && !v; ++i) v = (int)a->str.data[i] - (int)b->str.data[i];
            if (!v) v = (int)a->str.count - (int)b->str.count;
        }
        *r = vint(v, 32);
        return true;
    }
    if (sown && !strcmp(nm, "IsNullOrEmpty") && c.n == 1) { VeObj* a = str_of(X, c.a[0]); *r = vint(!a || !a->str.count, 8, true); return true; }
    if (sown && !strcmp(nm, "Concat") && c.n == 1) {           // Concat(string[] / object[])
        VeObj* a = obj(X, c.a[0]);
        if (a && a->kind == OB_ARR) {
            Vec<u16> s = {};
            for (u32 i = 0; i < obj(X, c.a[0])->items.count && !stopped(X); ++i) {
                const VeVal it = obj(X, c.a[0])->items.data[i];
                if (it.k == VK_REF && !it.i) continue;                       // null: ""
                append_str(X, &s, it, nullptr);
            }
            *r = net_str16(X, s);
            vec_free(&s);
            return true;
        }
    }
    if (ro && ro->kind == OB_STR) {
        const Vec<u16>& t = ro->str;
        if (!strcmp(nm, "IndexOf") && c.n >= 1 && c.a[0].k == VK_REF) {          // IndexOf(string [, StringComparison])
            VeObj* n = str_of(X, c.a[0]);
            if (!n) { throw_new(X, "ArgumentNullException"); return true; }
            i64 at_ = -1;
            for (u32 i = 0; i + n->str.count <= t.count && at_ < 0; ++i)
                if (!memcmp(t.data + i, n->str.data, n->str.count * 2)) at_ = i;
            *r = vint(at_, 32);
            return true;
        }
        if (!strcmp(nm, "IndexOf") && c.n == 2 && c.a[0].k == VK_INT && c.a[1].k == VK_INT) {
            i64 at_ = -1;
            for (i64 i = c.a[1].i; i >= 0 && i < (i64)t.count && at_ < 0; ++i) if (t.data[i] == (u16)c.a[0].i) at_ = i;
            *r = vint(at_, 32);
            return true;
        }
        if (!strcmp(nm, "LastIndexOf") && c.n == 1 && c.a[0].k == VK_INT) {
            i64 at_ = -1;
            for (u32 i = 0; i < t.count; ++i) if (t.data[i] == (u16)c.a[0].i) at_ = i;
            *r = vint(at_, 32);
            return true;
        }
        if ((!strcmp(nm, "Contains") || !strcmp(nm, "StartsWith") || !strcmp(nm, "EndsWith")) && c.n >= 1 && c.a[0].k == VK_REF) {
            VeObj* n = str_of(X, c.a[0]);
            if (!n) { throw_new(X, "ArgumentNullException"); return true; }
            const u32 m = n->str.count;
            bool hit = false;
            if (nm[0] == 'C') { for (u32 i = 0; i + m <= t.count && !hit; ++i) hit = !memcmp(t.data + i, n->str.data, m * 2); }
            else if (m <= t.count) hit = !memcmp(t.data + (nm[0] == 'S' ? 0 : t.count - m), n->str.data, m * 2);
            *r = vint(hit, 8, true);
            return true;
        }
        if (!strcmp(nm, "Replace") && c.n == 2) {
            Vec<u16> s = {};
            if (c.a[0].k == VK_INT) {
                for (u32 i = 0; i < t.count; ++i) vec_push(&s, t.data[i] == (u16)c.a[0].i ? (u16)c.a[1].i : t.data[i]);
            } else {
                VeObj* a = str_of(X, c.a[0]);
                VeObj* b = str_of(X, c.a[1]);
                if (!a || !a->str.count) { vec_free(&s); throw_new(X, a ? "ArgumentException" : "ArgumentNullException"); return true; }
                for (u32 i = 0; i < t.count;) {
                    if (i + a->str.count <= t.count && !memcmp(t.data + i, a->str.data, a->str.count * 2)) {
                        for (u32 k = 0; b && k < b->str.count; ++k) vec_push(&s, b->str.data[k]);
                        i += a->str.count;
                    } else vec_push(&s, t.data[i++]);
                }
            }
            *r = net_str16(X, s);
            vec_free(&s);
            return true;
        }
        if (!strcmp(nm, "Trim") && !c.n) {
            u32 b = 0, e = t.count;
            auto ws = [](u16 ch) { return ch == ' ' || (ch >= 9 && ch <= 13) || ch == 0x85 || ch == 0xA0; };
            while (b < e && ws(t.data[b])) ++b;
            while (e > b && ws(t.data[e - 1])) --e;
            Vec<u16> s = {};
            for (u32 i = b; i < e; ++i) vec_push(&s, t.data[i]);
            *r = net_str16(X, s);
            vec_free(&s);
            return true;
        }
        if ((!strcmp(nm, "ToUpperInvariant") || !strcmp(nm, "ToLowerInvariant")) && !c.n) {
            Vec<u16> s = {};
            const bool up = nm[2] == 'U';
            for (u32 i = 0; i < t.count; ++i) {
                u16 ch = t.data[i];
                if (up && ch >= 'a' && ch <= 'z') ch -= 32;
                else if (!up && ch >= 'A' && ch <= 'Z') ch += 32;
                else if (ch >= 0x80) { vec_free(&s); return abortf(X, "%s of non-ASCII text", nm), true; }
                vec_push(&s, ch);
            }
            *r = net_str16(X, s);
            vec_free(&s);
            return true;
        }
        if (!strcmp(nm, "ToCharArray") && !c.n) {
            const u32 a = arr_new(X, type_parse(X, "wchar_t"), t.count, "wchar_t[]");
            for (u32 i = 0; i < obj(X, recv)->str.count && a; ++i) X->heap.data[a].items.data[i] = vint(obj(X, recv)->str.data[i], 16, true);
            *r = vref(a);
            return true;
        }
    }
    // StringBuilder
    if (ro && ro->kind == OB_SB) {
        if (!strcmp(nm, "Append") && c.n == 1 && strstr(sig, "(char)")) { vec_push(&ro->str, (u16)c.a[0].i); *r = recv; return true; }
        if (!strcmp(nm, "Insert") && c.n == 2) {
            const i64 at_ = c.a[0].i;
            if (at_ < 0 || at_ > (i64)ro->str.count) { throw_new(X, "ArgumentOutOfRangeException"); return true; }
            Vec<u16> s = {};
            if (strstr(sig, ", char)")) vec_push(&s, (u16)c.a[1].i);
            else append_str(X, &s, c.a[1], nullptr);
            ro = obj(X, recv);
            for (u32 i = 0; i < s.count; ++i) ve_insert(&ro->str, (u32)at_ + i, s.data[i]);
            vec_free(&s);
            *r = recv;
            return true;
        }
        if (!strcmp(pn, "Length") && !c.n) { *r = vint(ro->str.count, 32); return true; }
    }
    // arrays: rectangular ones (new int[,](n, m), Get / Set / Address / GetLength), Clone, Array.Copy / Reverse
    if (ro && ro->kind == OB_ARR && ctor && c.n >= 1 && c.n <= 4) {
        char en[96];
        snprintf(en, sizeof(en), "%s", ro->cls);
        if (char* b = strchr(en, '[')) *b = 0;
        u64 total = 1;
        for (u32 d = 0; d < c.n; ++d) {
            if (c.a[d].i < 0) { throw_new(X, "NegativeArraySizeException"); return true; }
            total *= (u64)c.a[d].i;
        }
        if (total > 16 * 1024 * 1024) return abortf(X, "array of %llu elements", (unsigned long long)total), true;
        const u32 et = type_parse(X, en);
        const u32 tmp = arr_new(X, et, (i64)total, ro->cls);
        ro = obj(X, recv);
        ro->elem = et;
        VeObj* src = &X->heap.data[tmp];
        for (u32 i = 0; i < src->items.count; ++i) vec_push(&obj(X, recv)->items, X->heap.data[tmp].items.data[i]);
        static const char* const DN[] = { "$d0", "$d1", "$d2", "$d3" };
        for (u32 d = 0; d < c.n; ++d) store(X, VeLval{ 0, field_cell(X, &obj(X, recv)->fields, DN[d], true) }, vint(c.a[d].i, 32));
        return true;
    }
    if (ro && ro->kind == OB_ARR) {
        u32 at_;
        if (!strcmp(nm, "Get") && c.n >= 1) { if (net_md_index(X, recv, c.a, c.n, &at_)) *r = obj(X, recv)->items.data[at_]; return true; }
        if (!strcmp(nm, "Set") && c.n >= 2) {
            if (net_md_index(X, recv, c.a, c.n - 1, &at_)) store(X, VeLval{ 1, 0, rid, at_ }, c.a[c.n - 1]);
            return true;
        }
        if (!strcmp(nm, "Address") && c.n >= 1) {
            if (net_md_index(X, recv, c.a, c.n, &at_)) { r->k = VK_ADDR; r->uns = VA_ELEM; r->i = (i64)rid << 32 | at_; }
            return true;
        }
        if ((!strcmp(nm, "GetLength") || !strcmp(nm, "GetUpperBound") || !strcmp(nm, "GetLowerBound")) && c.n == 1) {
            static const char* const DN[] = { "$d0", "$d1", "$d2", "$d3" };
            const i64 d = c.a[0].i;
            const u32 cell = d >= 0 && d < 4 ? field_cell(X, &ro->fields, DN[d], false) : NONE;
            i64 len = cell != NONE ? X->cells.data[cell].i : d == 0 ? (i64)ro->items.count : -1;
            if (len < 0) { throw_new(X, "IndexOutOfRangeException"); return true; }
            *r = vint(nm[3] == 'L' && nm[4] == 'e' ? len : nm[3] == 'U' ? len - 1 : 0, 32);
            return true;
        }
        if (!strcmp(nm, "Clone") && !c.n) {
            const u32 a = arr_new(X, ro->elem, ro->items.count, ro->cls);
            for (u32 i = 0; a && i < obj(X, recv)->items.count; ++i) X->heap.data[a].items.data[i] = copy_value(X, obj(X, recv)->items.data[i]);
            if (a) for (u32 i = 0; i < obj(X, recv)->fields.count; ++i) vec_push(&X->heap.data[a].fields, obj(X, recv)->fields.data[i]);
            *r = vref(a);
            return true;
        }
    }
    if (!strcmp(ow, "Array") && !strcmp(nm, "Copy") && (c.n == 3 || c.n == 5)) {
        const VeVal sa = c.a[0], da = c.n == 3 ? c.a[1] : c.a[2];
        const i64 sp = c.n == 3 ? 0 : c.a[1].i, dp = c.n == 3 ? 0 : c.a[3].i, n = c.a[c.n - 1].i;
        VeObj* s = obj(X, sa);
        VeObj* d = obj(X, da);
        if (!s || !d) { throw_new(X, "ArgumentNullException"); return true; }
        if (sp < 0 || dp < 0 || n < 0) { throw_new(X, "ArgumentOutOfRangeException"); return true; }
        if (sp + n > (i64)s->items.count || dp + n > (i64)d->items.count) { throw_new(X, "ArgumentException"); return true; }
        memmove(d->items.data + dp, s->items.data + sp, (size_t)n * sizeof(VeVal));
        return true;
    }
    if (!strcmp(ow, "Array") && !strcmp(nm, "Reverse") && c.n == 1) {
        VeObj* a = obj(X, c.a[0]);
        if (!a) { throw_new(X, "ArgumentNullException"); return true; }
        for (u32 i = 0, j = a->items.count; i + 1 < j; ++i, --j) { const VeVal t = a->items.data[i]; a->items.data[i] = a->items.data[j - 1]; a->items.data[j - 1] = t; }
        return true;
    }
    if (!strcmp(nm, "__ldtoken") && c.n == 1) { *r = c.a[0]; return true; }
    if (!strcmp(ow, "RuntimeHelpers") && !strcmp(nm, "InitializeArray") && c.n == 2) {   // array from RVA field data
        VeObj* a = obj(X, c.a[0]);
        if (!a) { throw_new(X, "ArgumentNullException"); return true; }
        const Image* img = &X->l->p.img;
        const VeType& et = X->types.data[a->elem];
        const u32 w = et.k == TY_F32 ? 4 : et.k == TY_F64 ? 8 : et.bits ? et.bits / 8 : 0;
        const u64 p = (u64)c.a[1].i;
        if (!w || p + (u64)a->items.count * w > img->mem_size) return abortf(X, "InitializeArray data (%s)", et.name), true;
        for (u32 i = 0; i < a->items.count; ++i) {
            u64 v = 0;
            memcpy(&v, img->mem + p + (u64)i * w, w);
            VeVal x;
            if (et.k == TY_F32) { f32 f; memcpy(&f, &v, 4); x = vfloat(f, true); }
            else if (et.k == TY_F64) { f64 d; memcpy(&d, &v, 8); x = vfloat(d, false); }
            else x = vint((i64)v, et.bits, et.uns);
            a->items.data[i] = convert(X, x, a->elem);
        }
        return true;
    }
    // List<T>
    if (ro && ro->kind == OB_LIST) {
        if (ctor) { if (c.n == 1 && c.a[0].k == VK_INT && c.a[0].i < 0) throw_new(X, "ArgumentOutOfRangeException"); return true; }
        const u32 n = ro->items.count;
        if (!strcmp(pn, "Count") && !c.n) { *r = vint(n, 32); return true; }
        if (!strcmp(nm, "Add") && c.n == 1) { vec_push(&ro->items, copy_value(X, c.a[0])); return true; }
        if ((!strcmp(nm, "get_Item") || !strcmp(nm, "set_Item")) && c.n >= 1) {
            if (c.a[0].i < 0 || c.a[0].i >= (i64)n) { throw_new(X, "ArgumentOutOfRangeException"); return true; }
            if (nm[0] == 'g') *r = ro->items.data[c.a[0].i];
            else if (c.n == 2) ro->items.data[c.a[0].i] = copy_value(X, c.a[1]);
            return true;
        }
        if ((!strcmp(nm, "IndexOf") || !strcmp(nm, "Contains") || !strcmp(nm, "Remove")) && c.n == 1) {
            i64 at_ = -1;
            for (u32 i = 0; i < obj(X, recv)->items.count && at_ < 0; ++i) if (net_equal(X, obj(X, recv)->items.data[i], c.a[0])) at_ = i;
            ro = obj(X, recv);
            if (nm[0] == 'I') *r = vint(at_, 32);
            else *r = vint(at_ >= 0, 8, true);
            if (nm[0] == 'R' && at_ >= 0) { memmove(ro->items.data + at_, ro->items.data + at_ + 1, (n - at_ - 1) * sizeof(VeVal)); --ro->items.count; }
            return true;
        }
        if (!strcmp(nm, "RemoveAt") && c.n == 1) {
            if (c.a[0].i < 0 || c.a[0].i >= (i64)n) { throw_new(X, "ArgumentOutOfRangeException"); return true; }
            memmove(ro->items.data + c.a[0].i, ro->items.data + c.a[0].i + 1, (n - c.a[0].i - 1) * sizeof(VeVal));
            --ro->items.count;
            return true;
        }
        if (!strcmp(nm, "Insert") && c.n == 2) {
            if (c.a[0].i < 0 || c.a[0].i > (i64)n) { throw_new(X, "ArgumentOutOfRangeException"); return true; }
            ve_insert(&ro->items, (u32)c.a[0].i, copy_value(X, c.a[1]));
            return true;
        }
        if (!strcmp(nm, "Clear") && !c.n) { ro->items.count = 0; return true; }
        if (!strcmp(nm, "Sort") && !c.n) {                     // insertion sort: stable is fine for primitives
            for (u32 i = 1; i < n; ++i) {
                const VeVal x = ro->items.data[i];
                u32 j = i;
                while (j > 0 && net_compare(X, ro->items.data[j - 1], x) > 0) { ro->items.data[j] = ro->items.data[j - 1]; --j; }
                ro->items.data[j] = x;
            }
            return true;
        }
        if (!strcmp(nm, "ToArray") && !c.n) {
            char an[100];
            const u32 et = net_targ(X, ro->cls, 0);
            snprintf(an, sizeof(an), "%s[]", et ? X->types.data[et].name : "int");
            const u32 a = arr_new(X, et, n, an);
            for (u32 i = 0; a && i < n; ++i) X->heap.data[a].items.data[i] = convert(X, obj(X, recv)->items.data[i], et);
            *r = vref(a);
            return true;
        }
    }
    // Dictionary<K, V>
    if (ro && ro->kind == OB_DICT) {
        if (ctor) return true;
        auto find = [&](VeVal k) -> i64 {
            VeObj* d = obj(X, recv);
            for (u32 i = 0; i + 1 < d->items.count; i += 2) if (net_equal(X, d->items.data[i], k)) return i;
            return -1;
        };
        if (c.n >= 1 && c.a[0].k == VK_REF && !c.a[0].i && strcmp(pn, "Count")) { throw_new(X, "ArgumentNullException"); return true; }
        if (!strcmp(pn, "Count") && !c.n) { *r = vint(ro->items.count / 2, 32); return true; }
        if (!strcmp(nm, "get_Item") && c.n == 1) {
            const i64 i = find(c.a[0]);
            if (i < 0) throw_new(X, "KeyNotFoundException");
            else *r = obj(X, recv)->items.data[i + 1];
            return true;
        }
        if ((!strcmp(nm, "set_Item") || !strcmp(nm, "Add")) && c.n == 2) {
            const i64 i = find(c.a[0]);
            if (i >= 0 && nm[0] == 'A') { throw_new(X, "ArgumentException"); return true; }
            if (i >= 0) obj(X, recv)->items.data[i + 1] = copy_value(X, c.a[1]);
            else { vec_push(&obj(X, recv)->items, copy_value(X, c.a[0])); vec_push(&obj(X, recv)->items, copy_value(X, c.a[1])); }
            return true;
        }
        if (!strcmp(nm, "TryGetValue") && c.n == 2) {
            const i64 i = find(c.a[0]);
            net_store_addr(X, c.a[1], i >= 0 ? obj(X, recv)->items.data[i + 1] : default_of(X, net_targ(X, obj(X, recv)->cls, 1)));
            *r = vint(i >= 0, 8, true);
            return true;
        }
        if (!strcmp(nm, "ContainsKey") && c.n == 1) { *r = vint(find(c.a[0]) >= 0, 8, true); return true; }
        if (!strcmp(nm, "Remove") && c.n == 1) {
            const i64 i = find(c.a[0]);
            if (i >= 0) {
                VeObj* d = obj(X, recv);
                memmove(d->items.data + i, d->items.data + i + 2, (d->items.count - i - 2) * sizeof(VeVal));
                d->items.count -= 2;
            }
            *r = vint(i >= 0, 8, true);
            return true;
        }
    }
    // enumerators of List / arrays / strings (foreach)
    if (ro && (ro->kind == OB_LIST || ro->kind == OB_ARR || ro->kind == OB_STR) && !strcmp(nm, "GetEnumerator") && !c.n) {
        const u32 id = heap_new(X, OB_ENUMR, "Enumerator");
        vec_push(&X->heap.data[id].items, recv);
        vec_push(&X->heap.data[id].items, vint(-1, 32));
        *r = vref(id);
        return true;
    }
    if (ro && ro->kind == OB_ENUMR && ro->items.count == 2) {
        VeObj* col = obj(X, ro->items.data[0]);
        const u32 cnt = !col ? 0 : col->kind == OB_STR ? col->str.count : col->items.count;
        if (!strcmp(nm, "MoveNext") && !c.n) {
            const i64 i = ++ro->items.data[1].i;
            *r = vint(col && i < (i64)cnt, 8, true);
            return true;
        }
        if (!strcmp(pn, "Current") && !c.n) {
            const i64 i = ro->items.data[1].i;
            if (!col || i < 0 || i >= (i64)cnt) { throw_new(X, "InvalidOperationException"); return true; }
            *r = col->kind == OB_STR ? vint(col->str.data[i], 16, true) : col->items.data[i];
            return true;
        }
        if (!strcmp(nm, "Dispose") && !c.n) return true;
    }
    // System.Math / Environment / Monitor
    if (!strcmp(ow, "Math")) {
        if (!strcmp(nm, "Truncate") && c.n == 1) { *r = vfloat(trunc(fval(c.a[0])), false); return true; }
        if (!strcmp(nm, "Round") && c.n == 1) { *r = vfloat(nearbyint(fval(c.a[0])), false); return true; }      // to even
        if (!strcmp(nm, "Sign") && c.n == 1) {
            if (c.a[0].k == VK_INT) { *r = vint(c.a[0].i < 0 ? -1 : c.a[0].i > 0, 32); return true; }
            const f64 d = fval(c.a[0]);
            if (d != d) { throw_new(X, "ArithmeticException_NET"); return true; }
            *r = vint(d < 0 ? -1 : d > 0, 32);
            return true;
        }
    }
    if (!strcmp(ow, "Environment") && !strcmp(pn, "CurrentManagedThreadId") && !c.n) { *r = vint(1, 32); return true; }
    // Visual Basic runtime: binary string compare (Option Compare Binary; Nothing = ""), error-object bookkeeping
    if (!strcmp(ow, "Operators") && !strcmp(nm, "CompareString") && c.n == 3) {
        if (truthy(c.a[2])) return abortf(X, "CompareString with text compare"), true;
        VeObj* a = str_of(X, c.a[0]);
        VeObj* b = str_of(X, c.a[1]);
        const u32 na = a ? a->str.count : 0, nb = b ? b->str.count : 0;
        int v = 0;
        for (u32 i = 0; i < na && i < nb && !v; ++i) v = a->str.data[i] < b->str.data[i] ? -1 : a->str.data[i] > b->str.data[i] ? 1 : 0;
        if (!v) v = na < nb ? -1 : na > nb ? 1 : 0;
        *r = vint(v, 32);
        return true;
    }
    if (!strcmp(ow, "ProjectData") && (!strcmp(nm, "SetProjectError") || !strcmp(nm, "ClearProjectError"))) return true;
    // F# core: failwith's exception and the Failure pattern (Some message for a plain System.Exception)
    if (!strcmp(ow, "Operators") && !strcmp(nm, "Failure") && c.n == 1) {
        const u32 id = heap_new(X, OB_OBJ, "Exception");
        store(X, VeLval{ 0, field_cell(X, &X->heap.data[id].fields, "$message", true) }, c.a[0]);
        *r = vref(id);
        return true;
    }
    if (!strcmp(ow, "Operators") && !strcmp(nm, "FailurePattern") && c.n == 1) {
        VeObj* e = obj(X, c.a[0]);
        if (!e || strcmp(e->cls, "Exception")) { *r = vref(0); return true; }
        const u32 cell = field_cell(X, &e->fields, "$message", false);
        const VeVal msg = cell != NONE ? X->cells.data[cell] : vref(0);
        const u32 id = heap_new(X, OB_OBJ, "FSharpOption<string>");
        store(X, VeLval{ 0, field_cell(X, &X->heap.data[id].fields, "$val", true) }, msg);
        *r = vref(id);
        return true;
    }
    if (ro && ro->kind == OB_OBJ && !strncmp(ro->cls, "FSharpOption<", 13) && !strcmp(pn, "Value") && !c.n) {
        const u32 cell = field_cell(X, &ro->fields, "$val", false);
        *r = cell != NONE ? X->cells.data[cell] : vref(0);
        return true;
    }
    if (!strcmp(ow, "ArrayModule") && !strncmp(nm, "ZeroCreate<", 11) && c.n == 1) {        // Array.zeroCreate<T> n
        char tn[96];
        snprintf(tn, sizeof(tn), "%s", nm + 11);
        if (char* e = strrchr(tn, '>')) *e = 0;
        if (c.a[0].i < 0) { throw_new(X, "ArgumentException"); return true; }
        char an[100];
        snprintf(an, sizeof(an), "%s[]", tn);
        *r = vref(arr_new(X, type_parse(X, tn), c.a[0].i, an));
        return true;
    }
    if (!strcmp(ow, "Monitor") && (!strcmp(nm, "Enter") || !strcmp(nm, "Exit"))) {
        if (c.n >= 1 && c.a[0].k == VK_REF && !c.a[0].i) { throw_new(X, "ArgumentNullException"); return true; }
        if (c.n == 2) net_store_addr(X, c.a[1], vint(1, 8, true));
        return true;
    }
    return false;
}

bool builtin_net(VeCtx* X, const VeArgs& c, VeVal* r) {
    if (builtin_net_lib(X, c, r)) return true;
    const char* nm = c.name;
    if (!strncmp(nm, "__add_ovf", 9) || !strncmp(nm, "__sub_ovf", 9) || !strncmp(nm, "__mul_ovf", 9))
        return c.n == 2 ? net_ovf_arith(X, nm, c, r) : false;
    if (!strncmp(nm, "__conv_ovf_", 11)) return c.n == 1 ? net_conv_ovf(X, nm, c, r) : false;
    if (!strcmp(nm, "__ckfinite") && c.n == 1) {
        const f64 d = fval(c.a[0]);
        if (d != d || isinf(d)) { throw_overflow(X); return true; }      // the CLR throws OverflowException
        *r = c.a[0];
        return true;
    }
    if (!strcmp(nm, "__endfilter") && c.n == 1) {                // the filter's verdict; false: the next handler
        X->filtering = false;
        if (!truthy(c.a[0])) X->exc = vref(heap_new(X, OB_OBJ, "$filter_reject"));
        return true;
    }
    if ((!strcmp(nm, "fmod") || !strcmp(nm, "fmodf")) && c.n == 2) {
        const bool single = nm[4] == 'f';
        *r = vfloat(single ? (f64)fmodf((f32)fval(c.a[0]), (f32)fval(c.a[1])) : fmod(fval(c.a[0]), fval(c.a[1])), single);
        return true;
    }
    return false;
}

// ---- wasm SIMD (v128) intrinsics: `<shape>.<op>(...)` as the wasm front end prints them ----

u64 lane_get(const VeVal& v, u32 w, u32 k) { u64 x = 0; memcpy(&x, v.v + k * w, w); return x; }
void lane_set(VeVal* v, u32 w, u32 k, u64 x) { memcpy(v->v + k * w, &x, w); }
i64 lane_sext(u64 x, u32 w) { return w == 8 ? (i64)x : (i64)(x << (64 - 8 * w)) >> (64 - 8 * w); }

bool simd(VeCtx* X, const char* nm, const VeArgs& c, VeVal* r) {
    static const struct { const char* p; u8 w; bool f; } SHAPES[] = {
        { "i8x16.", 1, false }, { "i16x8.", 2, false }, { "i32x4.", 4, false }, { "i64x2.", 8, false },
        { "f32x4.", 4, true }, { "f64x2.", 8, true }, { "v128.", 1, false },
    };
    u32 w = 0;
    bool fl = false;
    const char* o = nullptr;
    for (const auto& s : SHAPES)
        if (!strncmp(nm, s.p, strlen(s.p))) { w = s.w; fl = s.f; o = nm + strlen(s.p); break; }
    if (!o) return false;
    const u32 n = 16 / w;
    VeVal z = {};
    z.k = VK_V128;
    auto vec = [&](u32 i) -> const VeVal* { return i < c.n && c.a[i].k == VK_V128 ? &c.a[i] : nullptr; };
    auto is = [&](const char* s) { return !strcmp(o, s); };
    auto starts = [&](const char* s) { return !strncmp(o, s, strlen(s)); };
    *r = z;
    if (is("const") && c.n == 2) { memcpy(r->v, &c.a[0].i, 8); memcpy(r->v + 8, &c.a[1].i, 8); return true; }
    if (starts("load") && c.n >= 1 && !strstr(o, "_lane") && !strstr(o, "_splat") && !strstr(o, "_zero") && o[4] == 0) {
        *r = mem_load(X, c.a[0].i, type_parse(X, "v128_t"));
        return true;
    }
    // load32_zero / load64_zero, load8_splat .. load64_splat, load8x8_s .. load32x2_u
    if (starts("load") && c.n >= 1 && !strstr(o, "_lane")) {
        u32 bytes = 0, lw = 0;
        bool zero = false, splat = false, ext = false, sg = false;
        if (!strcmp(o, "load32_zero")) { bytes = 4; zero = true; }
        else if (!strcmp(o, "load64_zero")) { bytes = 8; zero = true; }
        else if (strstr(o, "_splat")) { bytes = (u32)atoi(o + 4) / 8; splat = true; }
        else if (strchr(o, 'x')) { lw = (u32)atoi(o + 4) / 8; bytes = 8; ext = true; sg = o[strlen(o) - 1] == 's'; }
        if (!bytes || !mem_ok(X, c.a[0].i, bytes)) { if (bytes) throw_new(X, "out of bounds memory access"); return bytes != 0; }
        u8 m[8] = {};
        memcpy(m, X->mem + c.a[0].i, bytes);
        if (zero) memcpy(r->v, m, bytes);
        else if (splat) for (u32 k = 0; k < 16 / bytes; ++k) memcpy(r->v + k * bytes, m, bytes);
        else if (ext && lw) {
            for (u32 k = 0; k < 8 / lw; ++k) {
                u64 x = 0;
                memcpy(&x, m + k * lw, lw);
                lane_set(r, lw * 2, k, sg ? (u64)lane_sext(x, lw) : x);
            }
        }
        return true;
    }
    if (is("store") && c.n >= 2) { mem_store(X, c.a[0].i, type_parse(X, "v128_t"), c.a[1]); *r = {}; return true; }
    if (is("shuffle") && vec(0) && vec(1) && c.n == 4) {
        u8 idx[16];
        memcpy(idx, &c.a[2].i, 8);
        memcpy(idx + 8, &c.a[3].i, 8);
        for (u32 k = 0; k < 16; ++k) r->v[k] = idx[k] < 16 ? c.a[0].v[idx[k]] : idx[k] < 32 ? c.a[1].v[idx[k] - 16] : 0;
        return true;
    }
    if (is("splat") && c.n == 1) {
        u64 x = (u64)c.a[0].i;
        if (fl && w == 4) { const f32 f = (f32)fval(c.a[0]); memcpy(&x, &f, 4); }
        if (fl && w == 8) { const f64 d = fval(c.a[0]); memcpy(&x, &d, 8); }
        for (u32 k = 0; k < n; ++k) lane_set(r, w, k, x);
        return true;
    }
    if (starts("extract_lane") && vec(0) && c.n == 2) {
        const u32 k = (u32)c.a[1].i % n;
        const u64 x = lane_get(c.a[0], w, k);
        if (fl) { if (w == 4) { f32 f; memcpy(&f, &x, 4); *r = vfloat(f, true); } else { f64 d; memcpy(&d, &x, 8); *r = vfloat(d, false); } }
        else if (w >= 4) *r = vint((i64)x, (u8)(w * 8));
        else *r = vint(strstr(o, "_s") ? lane_sext(x, w) : (i64)x, 32);      // i8 / i16 lanes extend to i32
        return true;
    }
    if (starts("replace_lane") && vec(0) && c.n == 3) {
        *r = c.a[0];
        u64 x = (u64)c.a[2].i;
        if (fl && w == 4) { const f32 f = (f32)fval(c.a[2]); memcpy(&x, &f, 4); }
        if (fl && w == 8) { const f64 d = fval(c.a[2]); memcpy(&x, &d, 8); }
        lane_set(r, w, (u32)c.a[1].i % n, x);
        return true;
    }
    if (starts("extend_low") || starts("extend_high")) {     // i32x4.extend_low_i16x8_u: half the source lanes widened
        if (!vec(0)) return false;
        const u32 sw = w / 2;
        const bool hi = starts("extend_high"), sg = o[strlen(o) - 1] == 's';
        for (u32 k = 0; k < n; ++k) {
            const u64 x = lane_get(c.a[0], sw, k + (hi ? n : 0));
            lane_set(r, w, k, sg ? (u64)lane_sext(x, sw) : x);
        }
        return true;
    }
    if ((is("any_true") || is("all_true") || is("bitmask")) && vec(0)) {
        u32 any = 0, all = 1, mask = 0;
        for (u32 k = 0; k < n; ++k) {
            const u64 x = lane_get(c.a[0], w, k);
            any |= x != 0;
            all &= x != 0;
            if (lane_sext(x, w) < 0) mask |= 1u << k;
        }
        *r = vint(is("any_true") ? any : is("all_true") ? all : mask, 32);
        return true;
    }
    if ((is("not") || is("abs") || is("neg")) && vec(0)) {
        for (u32 k = 0; k < n; ++k) {
            const u64 x = lane_get(c.a[0], w, k);
            if (is("not")) lane_set(r, w, k, ~x);
            else if (fl) lane_set(r, w, k, is("neg") ? x ^ (1ull << (8 * w - 1)) : x & ~(1ull << (8 * w - 1)));
            else { const i64 s = lane_sext(x, w); lane_set(r, w, k, (u64)(is("neg") ? -s : s < 0 ? -s : s)); }
        }
        return true;
    }
    if ((is("shl") || is("shr_u") || is("shr_s")) && vec(0) && c.n == 2) {
        const u32 sh = (u32)c.a[1].i & (8 * w - 1);
        for (u32 k = 0; k < n; ++k) {
            const u64 x = lane_get(c.a[0], w, k);
            const u64 m = w == 8 ? ~0ull : (1ull << (8 * w)) - 1;
            lane_set(r, w, k, is("shl") ? x << sh : is("shr_u") ? (x & m) >> sh : (u64)(lane_sext(x, w) >> sh));
        }
        return true;
    }
    if (vec(0) && vec(1) && c.n == 2) {
        for (u32 k = 0; k < n; ++k) {
            const u64 x = lane_get(c.a[0], w, k), y = lane_get(c.a[1], w, k);
            const i64 sx = lane_sext(x, w), sy = lane_sext(y, w);
            const u64 m = w == 8 ? ~0ull : (1ull << (8 * w)) - 1;
            const u64 ux = x & m, uy = y & m;
            u64 v;
            if (fl) {
                f64 a, b;
                if (w == 4) { f32 fa, fb; memcpy(&fa, &x, 4); memcpy(&fb, &y, 4); a = fa; b = fb; }
                else { memcpy(&a, &x, 8); memcpy(&b, &y, 8); }
                f64 q;
                bool cmp = false, cr = false;
                if (is("add")) q = a + b;
                else if (is("sub")) q = a - b;
                else if (is("mul")) q = a * b;
                else if (is("div")) q = a / b;
                else if (is("min")) q = a != a || b != b ? NAN : a < b ? a : b;
                else if (is("max")) q = a != a || b != b ? NAN : a > b ? a : b;
                else if (is("eq")) { cmp = true; cr = a == b; q = 0; }
                else if (is("ne")) { cmp = true; cr = a != b; q = 0; }
                else if (is("lt")) { cmp = true; cr = a < b; q = 0; }
                else if (is("le")) { cmp = true; cr = a <= b; q = 0; }
                else if (is("gt")) { cmp = true; cr = a > b; q = 0; }
                else if (is("ge")) { cmp = true; cr = a >= b; q = 0; }
                else { abortf(X, "simd %s", nm); return true; }
                if (cmp) v = cr ? ~0ull : 0;
                else if (w == 4) { const f32 f = (f32)q; u32 b4; memcpy(&b4, &f, 4); v = b4; }
                else memcpy(&v, &q, 8);
            } else if (is("add")) v = x + y;
            else if (is("sub")) v = x - y;
            else if (is("mul")) v = x * y;
            else if (is("and")) v = x & y;
            else if (is("or")) v = x | y;
            else if (is("xor")) v = x ^ y;
            else if (is("andnot")) v = x & ~y;
            else if (is("eq")) v = ux == uy ? ~0ull : 0;
            else if (is("ne")) v = ux != uy ? ~0ull : 0;
            else if (is("lt_s")) v = sx < sy ? ~0ull : 0;
            else if (is("lt_u")) v = ux < uy ? ~0ull : 0;
            else if (is("gt_s")) v = sx > sy ? ~0ull : 0;
            else if (is("gt_u")) v = ux > uy ? ~0ull : 0;
            else if (is("le_s")) v = sx <= sy ? ~0ull : 0;
            else if (is("le_u")) v = ux <= uy ? ~0ull : 0;
            else if (is("ge_s")) v = sx >= sy ? ~0ull : 0;
            else if (is("ge_u")) v = ux >= uy ? ~0ull : 0;
            else if (is("min_s")) v = sx < sy ? x : y;
            else if (is("min_u")) v = ux < uy ? x : y;
            else if (is("max_s")) v = sx > sy ? x : y;
            else if (is("max_u")) v = ux > uy ? x : y;
            else { abortf(X, "simd %s", nm); return true; }
            lane_set(r, w, k, v);
        }
        return true;
    }
    return false;
}

bool builtin(VeCtx* X, const VeArgs& c, VeVal* r) {
    if (simd(X, c.name, c, r)) return true;
    const char* nm = c.name;
    char owb[96];
    owner_name(c.owner, owb, sizeof(owb));                       // (Dalvik owners are descriptors: Ljava/lang/Integer;)
    const char* ow = owb;
    *r = {};
    if (builtin_java(X, c, r)) return true;
    if (X->isa == ISA_CIL && builtin_net(X, c, r)) return true;
    VeObj* ro = obj(X, c.recv);
    if (!strcmp(nm, "__monitor_enter") || !strcmp(nm, "__monitor_exit")) return true;
    if (ro && ro->kind != OB_OBJ && !strncmp(nm, "get_", 4)) nm += 4;      // properties of runtime objects
    // object construction of runtime classes: Object / Enum / exceptions (this.init(...) / this.ctor(...))
    if (!strcmp(nm, "init") || !strcmp(nm, "ctor") || !strcmp(nm, "<init>") || !strcmp(nm, ".ctor")) {
        if (ro && ro->kind == OB_OBJ) {
            if (c.n >= 1 && str_of(X, c.a[0])) store(X, VeLval{ 0, field_cell(X, &ro->fields, "$message", true) }, c.a[0]);
            if (c.n == 2 && c.a[1].k == VK_INT) {                // java.lang.Enum(name, ordinal)
                ro = obj(X, c.recv);
                store(X, VeLval{ 0, field_cell(X, &ro->fields, "$name", true) }, c.a[0]);
                ro = obj(X, c.recv);
                store(X, VeLval{ 0, field_cell(X, &ro->fields, "$ordinal", true) }, c.a[1]);
            } else if (c.n == 2 && c.a[1].k == VK_REF) {          // (message, cause)
                ro = obj(X, c.recv);
                store(X, VeLval{ 0, field_cell(X, &ro->fields, "$cause", true) }, c.a[1]);
            }
        }
        if (ro && ro->kind == OB_SB && c.n == 1) {              // new StringBuilder(String)
            VeObj* s = str_of(X, c.a[0]);
            if (s) for (u32 i = 0; i < s->str.count; ++i) vec_push(&obj(X, c.recv)->str, s->str.data[i]);
        }
        return true;
    }
    // strings
    if (ro && (ro->kind == OB_STR || ro->kind == OB_SB)) {
        if ((!strcmp(nm, "length") || !strcmp(nm, "Length")) && !c.n) { *r = vint(ro->str.count, 32); return true; }
        if ((!strcmp(nm, "charAt") || !strcmp(nm, "Chars") || !strcmp(nm, "get_Chars")) && c.n == 1) {
            if (c.a[0].i < 0 || c.a[0].i >= ro->str.count) { throw_new(X, X->isa == ISA_CIL ? "IndexOutOfRangeException" : "StringIndexOutOfBoundsException"); return true; }
            *r = vint(ro->str.data[c.a[0].i], 16, true);
            return true;
        }
        if ((!strcmp(nm, "equals") || !strcmp(nm, "Equals")) && c.n == 1) {
            VeObj* o2 = str_of(X, c.a[0]);
            ro = obj(X, c.recv);
            bool eq = o2 && o2->str.count == ro->str.count && !memcmp(o2->str.data, ro->str.data, ro->str.count * 2);
            *r = vint(eq, 8, true);
            return true;
        }
        if (!strcmp(nm, "hashCode") && !c.n) { *r = vint(java_hash(ro), 32); return true; }
        if ((!strcmp(nm, "toString") || !strcmp(nm, "ToString")) && !c.n) {
            *r = ro->kind == OB_STR ? c.recv : vref(str_new16(X, ro->str.data, ro->str.count));
            if (ro->kind == OB_SB) { ro = obj(X, c.recv); VeObj* s = obj(X, *r); (void)s; }
            return true;
        }
        if ((!strcmp(nm, "append") || !strcmp(nm, "Append")) && c.n == 1) {
            Vec<u16> tmp = {};
            append_str(X, &tmp, c.a[0], nullptr);
            ro = obj(X, c.recv);
            for (u32 i = 0; i < tmp.count; ++i) vec_push(&ro->str, tmp.data[i]);
            vec_free(&tmp);
            *r = c.recv;
            return true;
        }
        if (!strcmp(nm, "isEmpty") && !c.n) { *r = vint(ro->str.count == 0, 8, true); return true; }
        if (!strcmp(nm, "toCharArray") && !c.n) {
            const u32 n = ro->str.count;
            const u32 a = arr_new(X, type_parse(X, "wchar_t"), n, "wchar_t[]");
            ro = obj(X, c.recv);
            for (u32 i = 0; i < n && a; ++i) X->heap.data[a].items.data[i] = vint(ro->str.data[i], 16, true);
            *r = vref(a);
            return true;
        }
        if ((!strcmp(nm, "substring") || !strcmp(nm, "Substring")) && (c.n == 1 || c.n == 2)) {
            const i64 b = c.a[0].i;
            const i64 e = c.n == 2 ? (X->isa == ISA_CIL ? b + c.a[1].i : c.a[1].i) : ro->str.count;
            if (b < 0 || e > ro->str.count || b > e) { throw_new(X, X->isa == ISA_CIL ? "ArgumentOutOfRangeException" : "StringIndexOutOfBoundsException"); return true; }
            Vec<u16> tmp = {};
            for (i64 i = b; i < e; ++i) vec_push(&tmp, ro->str.data[i]);
            *r = vref(str_from(X, tmp));
            vec_free(&tmp);
            return true;
        }
        if ((!strcmp(nm, "indexOf") || !strcmp(nm, "IndexOf")) && c.n == 1 && c.a[0].k == VK_INT) {
            i64 at_ = -1;
            for (u32 i = 0; i < ro->str.count; ++i) if (ro->str.data[i] == (u16)c.a[0].i) { at_ = i; break; }
            *r = vint(at_, 32);
            return true;
        }
    }
    // static string helpers / concatenation
    if (!strcmp(nm, "__concat") || ((!strcmp(ow, "String") || !strcmp(ow, "string")) && !strcmp(nm, "Concat"))) {
        Vec<u16> s = {};
        for (u32 i = 0; i < c.n && !stopped(X); ++i) append_str(X, &s, c.a[i], nullptr);
        *r = vref(str_from(X, s));
        vec_free(&s);
        return true;
    }
    if ((!strcmp(ow, "String") || !strcmp(ow, "string")) && !strcmp(nm, "valueOf") && c.n == 1) {
        Vec<u16> s = {};
        append_str(X, &s, c.a[0], nullptr);
        *r = vref(str_from(X, s));
        vec_free(&s);
        return true;
    }
    if (!strcmp(ow, "String") && !strcmp(nm, "op_Equality") && c.n == 2) {
        VeObj* a = str_of(X, c.a[0]);
        VeObj* b = str_of(X, c.a[1]);
        *r = vint(a == b || (a && b && a->str.count == b->str.count && !memcmp(a->str.data, b->str.data, a->str.count * 2)), 8, true);
        return true;
    }
    // exceptions
    if (ro && ro->kind == OB_OBJ && (!strcmp(nm, "getMessage") || !strcmp(nm, "Message")) && !c.n) {
        const u32 cell = field_cell(X, &ro->fields, "$message", false);
        *r = cell != NONE ? X->cells.data[cell] : vref(0);
        return true;
    }
    if (ro && ro->kind == OB_OBJ && !strcmp(nm, "ordinal") && !c.n) {
        const u32 cell = field_cell(X, &ro->fields, "$ordinal", false);
        *r = cell != NONE ? convert(X, X->cells.data[cell], type_int(X, 32, false)) : vint(0, 32);
        return true;
    }
    if (ro && ro->kind == OB_OBJ && (!strcmp(nm, "name") || !strcmp(nm, "toString")) && !c.n) {
        const u32 cell = field_cell(X, &ro->fields, "$name", false);
        if (cell != NONE) { *r = X->cells.data[cell]; return true; }
    }
    if (ro && ro->kind == OB_OBJ && !strcmp(nm, "addSuppressed")) return true;
    // arrays
    if (ro && ro->kind == OB_ARR && !strcmp(nm, "clone") && !c.n) {
        const u32 a = arr_new(X, ro->elem, ro->items.count, ro->cls);
        ro = obj(X, c.recv);
        for (u32 i = 0; i < ro->items.count && a; ++i) X->heap.data[a].items.data[i] = ro->items.data[i];
        *r = vref(a);
        return true;
    }
    if (!strcmp(nm, "__fill_array_data") && c.n == 2) {          // Dalvik fill-array-data: payload at the global's rva
        VeObj* a = obj(X, c.a[0]);
        if (!a) { throw_new(X, "NullPointerException"); return true; }
        const Image* img = &X->l->p.img;
        const u64 p = (u64)c.a[1].i;
        if (p + 8 > img->mem_size || img->mem[p] != 0 || img->mem[p + 1] != 3) { abortf(X, "fill-array-data payload"); return true; }
        const u32 w = img->mem[p + 2] | img->mem[p + 3] << 8;
        const u32 n = img->mem[p + 4] | img->mem[p + 5] << 8 | img->mem[p + 6] << 16 | (u32)img->mem[p + 7] << 24;
        if (n > a->items.count) { throw_new(X, "ArrayIndexOutOfBoundsException"); return true; }
        if (w > 8 || p + 8 + (u64)n * w > img->mem_size) { abortf(X, "fill-array-data size"); return true; }
        for (u32 i = 0; i < n; ++i) {
            u64 v = 0;
            memcpy(&v, img->mem + p + 8 + (u64)i * w, w);
            const VeType& et = X->types.data[a->elem];
            VeVal x;
            if (et.k == TY_F32) { f32 f; memcpy(&f, &v, 4); x = vfloat(f, true); }
            else if (et.k == TY_F64) { f64 d; memcpy(&d, &v, 8); x = vfloat(d, false); }
            else x = vint((i64)v, et.bits ? et.bits : 32, et.uns);
            a->items.data[i] = convert(X, x, a->elem);
        }
        return true;
    }
    if (!strcmp(ow, "Array") && !strcmp(nm, "newInstance") && c.n == 2) {      // Array.newInstance(Integer.TYPE, dims)
        VeObj* k = obj(X, c.a[0]);
        VeObj* d = obj(X, c.a[1]);
        if (!k || !d) { throw_new(X, "NullPointerException"); return true; }
        if (k->kind != OB_CLASS || d->kind != OB_ARR || d->items.count > 8) { abortf(X, "Array.newInstance of a %s", k->cls); return true; }
        char tn[96];
        snprintf(tn, sizeof(tn), "%s", k->cls);
        i64 dims[8];
        const u32 nd = d->items.count;
        for (u32 i = 0; i < nd; ++i) {
            dims[i] = d->items.data[i].i;
            strncat(tn, "[]", sizeof(tn) - strlen(tn) - 1);
        }
        *r = vref(multi_array(X, type_parse(X, tn), dims, nd));
        return true;
    }
    if (!strcmp(ow, "System") && !strcmp(nm, "arraycopy") && c.n == 5) {
        VeObj* s = obj(X, c.a[0]);
        VeObj* d = obj(X, c.a[2]);
        if (!s || !d) { throw_new(X, "NullPointerException"); return true; }
        const i64 sp = c.a[1].i, dp = c.a[3].i, n = c.a[4].i;
        if (sp < 0 || dp < 0 || n < 0 || sp + n > s->items.count || dp + n > d->items.count) { throw_new(X, "ArrayIndexOutOfBoundsException"); return true; }
        memmove(d->items.data + dp, s->items.data + sp, (size_t)n * sizeof(VeVal));
        return true;
    }
    // boxing
    static const char* const BOXES[][2] = { { "Integer", "int" }, { "Long", "__int64" }, { "Short", "short" }, { "Byte", "signed char" },
                                            { "Character", "wchar_t" }, { "Boolean", "bool" }, { "Double", "double" }, { "Float", "float" } };
    for (const auto& bx : BOXES) {
        if (!strcmp(ow, bx[0]) && !strcmp(nm, "valueOf") && c.n == 1) { *r = box(X, convert(X, c.a[0], type_parse(X, bx[1])), bx[0]); return true; }
        if (ro && ro->kind == OB_BOX && !c.n && strstr(nm, "Value") && ro->items.count) {
            *r = ro->items.data[0];
            return true;
        }
    }
    if ((!strcmp(ow, "Integer") || !strcmp(ow, "Long") || !strcmp(ow, "Short") || !strcmp(ow, "Byte") || !strcmp(ow, "Character")) && !strcmp(nm, "compare") && c.n == 2) {
        // the parameters are the class's own type (a C unsigned argument converts): Character unsigned 16, Long 64, ...
        const u8 pb = !strcmp(ow, "Long") ? 64 : !strcmp(ow, "Integer") ? 32 : !strcmp(ow, "Byte") ? 8 : 16;
        const bool pu = !strcmp(ow, "Character");
        const VeVal a = vint(c.a[0].i, pb, pu), b = vint(c.a[1].i, pb, pu);

        *r = vint(a.i < b.i ? -1 : a.i > b.i ? 1 : 0, 32);
        return true;
    }
    if ((!strcmp(ow, "Double") || !strcmp(ow, "Float")) && !strcmp(nm, "compare") && c.n == 2) {
        const f64 a = fval(c.a[0]), b = fval(c.a[1]);
        int v;
        if (a < b) v = -1;
        else if (a > b) v = 1;
        else if (a == b && a != 0) v = 0;
        else {                                                    // NaN / signed zeros: by bits (Java)
            const bool an = a != a, bn = b != b;
            if (an || bn) v = an && bn ? 0 : an ? 1 : -1;
            else v = signbit(a) == signbit(b) ? 0 : signbit(a) ? -1 : 1;
        }
        *r = vint(v, 32);
        return true;
    }
    if ((!strcmp(ow, "Double") || !strcmp(ow, "Float")) && (!strcmp(nm, "isNaN") || !strcmp(nm, "IsNaN")) && c.n == 1) { *r = vint(fval(c.a[0]) != fval(c.a[0]), 8, true); return true; }
    if (!strcmp(ow, "Double") && !strcmp(nm, "doubleToRawLongBits") && c.n == 1) { i64 b; const f64 d = fval(c.a[0]); memcpy(&b, &d, 8); *r = vint(b, 64); return true; }
    if (!strcmp(ow, "Float") && !strcmp(nm, "floatToRawIntBits") && c.n == 1) { i32 b; const f32 d = (f32)fval(c.a[0]); memcpy(&b, &d, 4); *r = vint(b, 32); return true; }
    if (!strcmp(ow, "Integer") && !strcmp(nm, "rotateLeft") && c.n == 2) { const u32 x = (u32)c.a[0].i, s = (u32)c.a[1].i & 31; *r = vint((i32)(s ? x << s | x >> (32 - s) : x), 32); return true; }
    if (!strcmp(ow, "Integer") && !strcmp(nm, "rotateRight") && c.n == 2) { const u32 x = (u32)c.a[0].i, s = (u32)c.a[1].i & 31; *r = vint((i32)(s ? x >> s | x << (32 - s) : x), 32); return true; }
    if (!strcmp(ow, "Integer") && !strcmp(nm, "bitCount") && c.n == 1) { *r = vint(__builtin_popcount((u32)c.a[0].i), 32); return true; }
    if (!strcmp(ow, "Long") && !strcmp(nm, "bitCount") && c.n == 1) { *r = vint(__builtin_popcountll((u64)c.a[0].i), 32); return true; }
    if (!strcmp(ow, "Integer") && !strcmp(nm, "numberOfLeadingZeros") && c.n == 1) { const u32 x = (u32)c.a[0].i; *r = vint(x ? __builtin_clz(x) : 32, 32); return true; }
    if (!strcmp(ow, "Integer") && !strcmp(nm, "numberOfTrailingZeros") && c.n == 1) { const u32 x = (u32)c.a[0].i; *r = vint(x ? __builtin_ctz(x) : 32, 32); return true; }
    if (!strcmp(ow, "Integer") && !strcmp(nm, "toHexString") && c.n == 1) { char b[16]; snprintf(b, sizeof(b), "%x", (u32)c.a[0].i); *r = vref(str_new8(X, b)); return true; }
    if ((!strcmp(ow, "Integer") || !strcmp(ow, "Long")) && !strcmp(nm, "toString") && c.n == 1) { char b[32]; snprintf(b, sizeof(b), "%lld", (long long)c.a[0].i); *r = vref(str_new8(X, b)); return true; }
    // Math
    if (!strcmp(ow, "Math") || !strcmp(ow, "StrictMath")) {
        const bool fl = c.n && (c.a[0].k == VK_F32 || c.a[0].k == VK_F64);
        if ((!strcmp(nm, "abs") || !strcmp(nm, "Abs")) && c.n == 1) {
            if (fl) *r = vfloat(fabs(c.a[0].d), c.a[0].k == VK_F32);
            else {
                if (X->isa == ISA_CIL && c.a[0].i == (c.a[0].bits == 64 ? INT64_MIN : (i64)INT32_MIN)) { throw_new(X, "OverflowException"); return true; }
                *r = vint(c.a[0].i < 0 ? -c.a[0].i : c.a[0].i, c.a[0].bits ? c.a[0].bits : 32);
            }
            return true;
        }
        if ((!strcmp(nm, "min") || !strcmp(nm, "max") || !strcmp(nm, "Min") || !strcmp(nm, "Max")) && c.n == 2) {
            const bool mn = nm[1] == 'i';
            if (fl || c.a[1].k == VK_F32 || c.a[1].k == VK_F64) {
                const f64 a = fval(c.a[0]), b = fval(c.a[1]);
                f64 v = a != a || b != b ? NAN : mn ? (a < b ? a : b == a && signbit(a) ? a : b) : (a > b ? a : b == a && !signbit(a) ? a : b);
                *r = vfloat(v, c.a[0].k == VK_F32 && c.a[1].k == VK_F32);
            } else {
                VeVal a = c.a[0], b = c.a[1];
                balance(&a, &b);
                const bool lt = a.uns ? (u64)a.i < (u64)b.i : a.i < b.i;
                *r = mn ? (lt ? a : b) : (lt ? b : a);
            }
            return true;
        }
        static const struct { const char* n; f64 (*f)(f64); } F1[] = {
            { "sqrt", sqrt }, { "Sqrt", sqrt }, { "floor", floor }, { "Floor", floor }, { "ceil", ceil }, { "Ceiling", ceil },
            { "sin", sin }, { "Sin", sin }, { "cos", cos }, { "Cos", cos }, { "exp", exp }, { "Exp", exp }, { "log", log }, { "Log", log },
        };
        for (const auto& f : F1)
            if (!strcmp(nm, f.n) && c.n == 1) { *r = vfloat(f.f(fval(c.a[0])), false); return true; }
        if ((!strcmp(nm, "pow") || !strcmp(nm, "Pow")) && c.n == 2) { *r = vfloat(pow(fval(c.a[0]), fval(c.a[1])), false); return true; }
        if (!strcmp(nm, "floorMod") && c.n == 2) {
            VeVal a = c.a[0], b = c.a[1];
            balance(&a, &b);
            if (!b.i) { throw_new(X, "ArithmeticException"); return true; }
            i64 m = a.i % b.i;
            if (m != 0 && ((m < 0) != (b.i < 0))) m += b.i;
            *r = vint(m, a.bits);
            return true;
        }
    }
    // wasm runtime
    if (!strcmp(nm, "memset") && c.n == 3) {
        if (!mem_ok(X, c.a[0].i, (u32)c.a[2].i)) { throw_new(X, "out of bounds memory access"); return true; }
        memset(X->mem + c.a[0].i, (int)c.a[1].i, (size_t)(u32)c.a[2].i);
        *r = c.a[0];
        return true;
    }
    if ((!strcmp(nm, "memcpy") || !strcmp(nm, "memmove")) && c.n == 3) {
        if (!mem_ok(X, c.a[0].i, (u32)c.a[2].i) || !mem_ok(X, c.a[1].i, (u32)c.a[2].i)) { throw_new(X, "out of bounds memory access"); return true; }
        memmove(X->mem + c.a[0].i, X->mem + c.a[1].i, (size_t)(u32)c.a[2].i);
        *r = c.a[0];
        return true;
    }
    if (c.n == 1 && (!strcmp(nm, "__float_as_int") || !strcmp(nm, "__double_as_longlong"))) {
        if (nm[2] == 'f') { const f32 f = (f32)fval(c.a[0]); u32 b; memcpy(&b, &f, 4); *r = vint((i32)b, 32); }
        else { const f64 d = fval(c.a[0]); i64 b; memcpy(&b, &d, 8); *r = vint(b, 64); }
        return true;
    }
    if (c.n == 1 && (!strcmp(nm, "__int_as_float") || !strcmp(nm, "__longlong_as_double"))) {
        if (nm[2] == 'i') { const u32 b = (u32)c.a[0].i; f32 f; memcpy(&f, &b, 4); *r = vfloat(f, true); }
        else { const u64 b = (u64)c.a[0].i; f64 d; memcpy(&d, &b, 8); *r = vfloat(d, false); }
        return true;
    }
    if (c.n == 1 && (!strcmp(nm, "__u64_to_f64") || !strcmp(nm, "__u64_to_f32"))) {
        const u64 u = (u64)c.a[0].i;
        *r = nm[11] == '3' ? vfloat((f32)u, true) : vfloat((f64)u, false);
        return true;
    }
    if (c.n == 1 && !strcmp(nm, "abs") && c.a[0].k == VK_INT) {      // integer abs (wraps at the minimum)
        const u8 bits = c.a[0].bits ? c.a[0].bits : 32;
        *r = vint(c.a[0].i < 0 ? (i64)(0 - (u64)c.a[0].i) : c.a[0].i, bits < 32 ? 32 : bits);
        return true;
    }
    if (c.n == 2 && (!strcmp(nm, "min") || !strcmp(nm, "max")) && c.a[0].k == VK_INT && c.a[1].k == VK_INT) {   // signed select idioms
        VeVal a = c.a[0], b = c.a[1];
        balance(&a, &b);
        const bool lt = a.uns ? (u64)a.i < (u64)b.i : a.i < b.i;
        *r = nm[1] == 'i' ? (lt ? a : b) : (lt ? b : a);
        return true;
    }
    {   // float intrinsics (wasm f32 / f64 ops; `f` suffix = single precision)
        static const char* const F1[] = { "fabs", "floor", "ceil", "trunc", "nearbyint", "rint", "sqrt" };
        static const char* const F2[] = { "min", "max", "fmin", "fmax", "copysign" };
        char base[32];
        snprintf(base, sizeof(base), "%s", nm);
        const size_t bl = strlen(base);
        const bool fsuf = bl > 1 && base[bl - 1] == 'f' && strcmp(base, "fabsf") != 0 ? true : !strcmp(base, "fabsf");
        if (fsuf && strcmp(base, "fabs")) base[bl - 1] = 0;
        bool is1 = false, is2 = false;
        for (const char* f : F1) is1 |= !strcmp(base, f);
        for (const char* f : F2) is2 |= !strcmp(base, f);
        if ((is1 && c.n == 1) || (is2 && c.n == 2)) {
            const bool single = fsuf || (c.a[0].k == VK_F32 && (c.n == 1 || c.a[1].k == VK_F32));
            const f64 x = fval(c.a[0]), y = c.n > 1 ? fval(c.a[1]) : 0;
            f64 v = 0;
            if (!strcmp(base, "fabs")) v = fabs(x);
            else if (!strcmp(base, "floor")) v = floor(x);
            else if (!strcmp(base, "ceil")) v = ceil(x);
            else if (!strcmp(base, "trunc")) v = trunc(x);
            else if (!strcmp(base, "nearbyint") || !strcmp(base, "rint")) v = nearbyint(x);
            else if (!strcmp(base, "sqrt")) v = single ? (f64)sqrtf((f32)x) : sqrt(x);
            else if (!strcmp(base, "copysign")) v = copysign(x, y);
            else {                                                // wasm min / max: NaN propagates, -0 < +0
                const bool mn = base[1] == 'i' || base[2] == 'i';
                if (x != x || y != y) v = NAN;
                else if (x == y) v = mn ? (signbit(x) ? x : y) : (signbit(x) ? y : x);
                else v = mn ? (x < y ? x : y) : (x > y ? x : y);
            }
            *r = vfloat(v, single);
            return true;
        }
    }
    if (!strcmp(nm, "__table_get") && c.n == 2) {                // wasm: funcref from an active element segment
        const WasmInfo* w = wasm_info(X->m);
        if (!w) { abortf(X, "__table_get without a wasm module"); return true; }
        for (u32 i = 0; i < w->elem_count; ++i) {
            const WasmElem& el = w->elems[i];
            if (el.mode != WSEG_ACTIVE || el.table != (u32)c.a[0].i || el.exprs) continue;
            const u64 k = (u64)(u32)c.a[1].i;
            if (k >= el.offset && k - el.offset < el.func_count && el.first_func + (k - el.offset) < w->elem_func_count) {
                r->k = VK_FUNC;
                r->i = w->elem_funcs[el.first_func + (k - el.offset)];
                return true;
            }
        }
        r->k = VK_FUNC;                                           // an empty slot: calling it traps
        r->i = -1;
        return true;
    }
    if (!strcmp(nm, "__builtin_popcount") && c.n == 1) { *r = vint(__builtin_popcount((u32)c.a[0].i), 32); return true; }
    if (!strcmp(nm, "__builtin_popcountll") && c.n == 1) { *r = vint(__builtin_popcountll((u64)c.a[0].i), 64); return true; }
    if (!strcmp(nm, "__builtin_clz") && c.n == 1) { const u32 x = (u32)c.a[0].i; *r = vint(x ? __builtin_clz(x) : 32, 32); return true; }
    if (!strcmp(nm, "__builtin_ctz") && c.n == 1) { const u32 x = (u32)c.a[0].i; *r = vint(x ? __builtin_ctz(x) : 32, 32); return true; }
    if (!strcmp(nm, "__builtin_clzll") && c.n == 1) { const u64 x = (u64)c.a[0].i; *r = vint(x ? __builtin_clzll(x) : 64, 64); return true; }
    if (!strcmp(nm, "__builtin_ctzll") && c.n == 1) { const u64 x = (u64)c.a[0].i; *r = vint(x ? __builtin_ctzll(x) : 64, 64); return true; }
    if ((!strcmp(nm, "_rotl") || !strcmp(nm, "_rotr")) && c.n == 2) {
        const u32 x = (u32)c.a[0].i, s = (u32)c.a[1].i & 31;
        const u32 v = !s ? x : nm[4] == 'l' ? x << s | x >> (32 - s) : x >> s | x << (32 - s);
        *r = vint((i32)v, 32, c.a[0].uns);
        return true;
    }
    if ((!strcmp(nm, "_rotl64") || !strcmp(nm, "_rotr64")) && c.n == 2) {
        const u64 x = (u64)c.a[0].i, s = (u64)c.a[1].i & 63;
        const u64 v = !s ? x : nm[4] == 'l' ? x << s | x >> (64 - s) : x >> s | x << (64 - s);
        *r = vint((i64)v, 64, c.a[0].uns);
        return true;
    }
    if ((!strcmp(nm, "umin") || !strcmp(nm, "umax") || !strcmp(nm, "smin") || !strcmp(nm, "smax")) && c.n == 2) {
        VeVal a = c.a[0], b = c.a[1];
        balance(&a, &b);
        const bool lt = nm[0] == 'u' ? (u64)a.i < (u64)b.i : a.i < b.i;
        *r = nm[2] == 'i' ? (lt ? a : b) : (lt ? b : a);
        return true;
    }
    return false;
}

// ---- calls ----

// Analysis function of method `name` in class `cls` or its bases (virtual dispatch / static lookup), NONE.
u32 find_method(VeCtx* X, const char* cls, const char* name, u32 nargs, bool own_only = false) {
    if (!X->m) return NONE;
    char cur[96];
    snprintf(cur, sizeof(cur), "%s", cls);
    for (u32 guard = 0; guard < 32 && cur[0]; ++guard) {
        if (guard && own_only) return NONE;
        const u32 t = vm_type_by_name(X, cur);
        if (t == VM_NONE) return NONE;
        const VmType& ty = X->m->types[t];
        u32 hit = NONE, hits = 0, exact = NONE, known = 0;
        for (u32 i = 0; i < ty.method_count; ++i) {
            const VmMethod& m = X->m->methods[ty.first_method + i];
            if (m.code == RVA_NONE) continue;
            const char* mn = vm_str(X->m, m.name);
            const size_t ml = strlen(mn), nl = strlen(name);   // explicit interface implementations: "I<T>.Name"
            if (strcmp(mn, name) && !(X->isa == ISA_CIL && ml > nl && mn[ml - nl - 1] == '.' && !strcmp(mn + ml - nl, name))) continue;
            const u32 f = an_func_at(&X->l->a, m.code);
            if (f == NONE) continue;
            if (hits && strcmp(mn, name)) continue;            // an exact name wins
            ++hits;
            hit = f;
            // overloads (javac's synthetic constructors with an extra access parameter): the one taking nargs
            const char* sig = vm_str(X->m, m.sig);
            if (sig && sig[0] == '(' && nargs != NONE && java_vm(X)) {         // (JVM descriptors)
                u32 np = 0;
                ++known;
                for (const char* d = sig + 1; *d && *d != ')'; ++np) {
                    while (*d == '[') ++d;
                    if (*d == 'L') { while (*d && *d != ';') ++d; if (*d) ++d; }
                    else if (*d) ++d;
                }
                if (np == nargs && exact == NONE) exact = f;
            }
        }
        if (hits > 1 && exact != NONE) return exact;
        // a constructor of another arity: the superclass's (R8 calls it directly on a class whose own is unused)
        const bool ctor = !strcmp(name, "<init>") || !strcmp(name, ".ctor");
        if (hits >= 1 && !(ctor && exact == NONE && known == hits)) return hit;
        if (own_only && ctor && hits) return NONE;
        if (!ty.base) return NONE;
        snprintf(cur, sizeof(cur), "%s", vm_str(X->m, ty.base));
    }
    return NONE;
}

// The VmRef whose .extern slot is `rva` (imported member): owner and name.
const VmRef* extern_ref(VeCtx* X, Rva rva) {
    if (!X->m || rva == NONE || rva == RVA_NONE) return nullptr;
    for (u32 i = 0; i < X->m->ref_count; ++i)
        if (X->m->refs[i].slot == rva) return &X->m->refs[i];
    return nullptr;
}

void static_init(VeCtx* X, const char* cls) {
    char snb[128];
    class_tail(cls, snb, sizeof(snb));                           // (nested classes keep their outer: Shade$1)
    const char* sn = snb;
    for (u32 i = 0; i < X->inited.count; ++i)
        if (!strcmp(X->inited.data[i].name, sn)) return;
    VeSlot s = {};
    snprintf(s.name, sizeof(s.name), "%s", sn);
    vec_push(&X->inited, s);
    const u32 f = find_method(X, sn, X->isa == ISA_CIL ? ".cctor" : "<clinit>", 0, true);
    if (f == NONE) return;
    bool ok = false;
    (void)call_func(X, f, nullptr, 0, &ok);
}

// The class of a `new T(...)` / static call operand: the type text (may be a short name).
const char* type_text(VeCtx* X, u32 t) { return t && t < X->types.count ? X->types.data[t].name : ""; }

bool is_valuetype(VeCtx* X, const char* cls) {
    const u32 t = vm_type_by_name(X, cls);
    if (t == VM_NONE) return false;
    const char* b = vm_str(X->m, X->m->types[t].base);
    return !strcmp(short_name(b), "ValueType") || !strcmp(short_name(b), "Enum");
}

// .NET structs a local / array element of type `name` holds: the module's own (base ValueType) and the runtime's
// generic ones the fixtures use. Their default is a zeroed object, not null.
bool net_struct(VeCtx* X, const char* name) {
    if (X->isa != ISA_CIL || !name[0]) return false;
    if (!strncmp(name, "Nullable<", 9) || !strncmp(name, "KeyValuePair<", 13) || !strncmp(name, "ValueTuple<", 11) ||
        !strncmp(name, "Span<", 5) || !strncmp(name, "ReadOnlySpan<", 13) || !strcmp(name, "DefaultInterpolatedStringHandler"))
        return true;
    const u32 t = vm_type_by_name(X, name);
    return t != VM_NONE && !strcmp(short_name(vm_str(X->m, X->m->types[t].base)), "ValueType");
}

VeVal default_of(VeCtx* X, u32 t) {
    if (!t || t >= X->types.count) return vint(0, 0);
    const VeType& ty = X->types.data[t];
    if (ty.k == TY_F32 || ty.k == TY_F64) return vfloat(0, ty.k == TY_F32);
    if (ty.k == TY_REF) {
        if (ty.elem || !net_struct(X, ty.name)) return vref(0);
        const u32 id = heap_new(X, OB_OBJ, ty.name);
        if (id) X->heap.data[id].valuetype = true;
        return vref(id);
    }
    return vint(0, ty.bits ? ty.bits : 32, ty.uns);
}

VeVal invoke(VeCtx* X, VeArgs& c, Rva target, bool is_static, bool is_super);

// new T[d0][d1]... (array type t = "int[][]"); trailing dimensions may be missing (null sub-arrays).
u32 multi_array(VeCtx* X, u32 t, const i64* dims, u32 nd) {
    if (!nd) return 0;
    const VeType& at_ = X->types.data[t];
    if (at_.k != TY_REF || !at_.elem) { abortf(X, "multi-array of a non-array type"); return 0; }
    for (u32 i = 0; i < nd; ++i)
        if (dims[i] < 0) { throw_new(X, "NegativeArraySizeException"); return 0; }
    char name[96];
    snprintf(name, sizeof(name), "%s", at_.name);
    const u32 elem = at_.elem;
    const u32 a = arr_new(X, elem, dims[0], name);
    if (!a) return 0;
    for (i64 i = 0; nd > 1 && i < dims[0] && !stopped(X); ++i) {
        const u32 sub = multi_array(X, elem, dims + 1, nd - 1);
        X->heap.data[a].items.data[i] = vref(sub);
    }
    return a;
}

// Property / indexer accessor on an object: get_X / set_X / add_X / remove_X / get_Item / set_Item.
VeVal accessor(VeCtx* X, VeVal recv, const char* owner, const char* prefix, const char* prop, Rva target, const VeVal* args, u32 n) {
    char name[96];
    snprintf(name, sizeof(name), "%s%s", prefix, prop);
    VeArgs c = {};
    c.recv = recv;
    c.owner = owner ? owner : "";
    c.name = name;
    for (u32 i = 0; i < n && i < 16; ++i) c.a[c.n++] = args[i];
    // the token's rva is the getter's; other accessors are found by name on the receiver's class
    VeObj* ro = obj(X, recv);
    u32 f = NONE;
    if (ro && ro->kind == OB_OBJ) f = find_method(X, ro->cls, name, n);
    else if (owner && owner[0]) f = find_method(X, owner, name, n);
    if (f != NONE) target = X->l->a.funcs[f].start;
    else if (strcmp(prefix, "get_")) target = RVA_NONE;
    return invoke(X, c, target, recv.k == VK_VOID, false);
}

bool instance_of(VeCtx* X, VeVal v, u32 t);

VeVal do_call(VeCtx* X, u32 n) {
    const VeNode e = N(X, n);
    const VeFunc* fn = X->fr->fn;
    VeArgs c = {};
    c.owner = "";
    const VeTok* nt = &fn->toks.data[e.tok];
    c.name = nt->kind == DTK_FUNC ? nt->text
           : nt->kind == DTK_KEYWORD && (is(nt, "super") || is(nt, "base") || is(nt, "this"))
                 ? (X->isa == ISA_CIL ? "ctor" : "init")
                 : "";
    // receiver / owner
    bool is_static = true;
    bool is_super = false;
    if (e.a != NONE) {
        const VeNode& r = N(X, e.a);
        if (r.kind == E_TYPE) c.owner = type_text(X, r.type);
        else if (r.kind == E_SUPER) { is_super = true; is_static = false; c.recv = X->cells.data[X->fr->cells + local_find(X->fr->fn, "this")]; }
        else { is_static = false; c.recv = eval(X, e.a); CHK(X); }
    }
    if (!strcmp(c.name, "__new_multiarray") && e.first != NONE && N(X, e.first).kind == E_ADDR &&
        (N(X, N(X, e.first).a).kind == E_TYPE || N(X, N(X, e.first).a).kind == E_GLOBAL)) {
        const VeNode tn = N(X, N(X, e.first).a);                // __new_multiarray(&int[][], d0, d1, ...)
        const u32 t = tn.kind == E_TYPE ? tn.type : type_parse(X, fn->toks.data[tn.tok].text);
        i64 dims[8];
        u32 nd = 0;
        for (u32 a = N(X, e.first).next; a != NONE && nd < 8; a = N(X, a).next) {
            const VeVal d = eval(X, a);
            CHK(X);
            dims[nd++] = d.i;
        }
        return vref(multi_array(X, t, dims, nd));
    }
    // JVM pattern switches (SwitchBootstraps): __type_switch / __enum_switch(obj, restart, labels...) is the index of
    // the first label from `restart` on that matches (a type: instanceof; a string: equal, or an enum constant's
    // name; an integer: an equal box), -1 for null, the label count when none does
    if ((!strcmp(c.name, "__type_switch") || !strcmp(c.name, "__enum_switch")) && e.first != NONE && N(X, e.first).next != NONE) {
        const VeVal o = eval(X, e.first);
        CHK(X);
        const VeVal restart = eval(X, N(X, e.first).next);
        CHK(X);
        VeObj* ob = obj(X, o);
        if (!ob) return vint(-1, 32);
        i64 idx = 0;
        for (u32 a = N(X, N(X, e.first).next).next; a != NONE; a = N(X, a).next, ++idx) {
            if (idx < restart.i) continue;
            const VeNode ln = N(X, a);
            bool hit = false;
            if (ln.kind == E_TYPE) hit = instance_of(X, o, ln.type);
            else if (ln.kind == E_STR) {
                VeObj* s = obj(X, vref(str_literal(X, (Rva)ln.num)));
                ob = obj(X, o);
                const VeObj* name = ob;
                if (ob && ob->kind == OB_OBJ) {                  // an enum constant: its name
                    const u32 cell = field_cell(X, &ob->fields, "$name", false);
                    name = cell != NONE ? obj(X, X->cells.data[cell]) : nullptr;
                }
                hit = s && name && (name->kind == OB_STR) && name->str.count == s->str.count &&
                      !memcmp(name->str.data, s->str.data, s->str.count * 2);
            } else if (ln.kind == E_NUM) {
                ob = obj(X, o);
                hit = ob && ob->kind == OB_BOX && ob->items.count && ob->items.data[0].k == VK_INT && ob->items.data[0].i == ln.num;
            }
            if (hit) return vint(idx, 32);
        }
        return vint(idx, 32);
    }
    // JVM: __alloc(T) (an object whose constructor call follows as obj.init(...)), __class(T)
    if ((!strcmp(c.name, "__alloc") || !strcmp(c.name, "__class")) && e.first != NONE && N(X, e.first).kind == E_TYPE) {
        const char* tn = type_text(X, N(X, e.first).type);
        char snb[128];
        class_tail(tn, snb, sizeof(snb));
        const char* sn = snb;
        if (c.name[2] == 'c') return vref(heap_new(X, OB_CLASS, sn));
        static_init(X, tn);
        CHK(X);
        const u8 kind = !strcmp(sn, "StringBuilder") || !strcmp(sn, "StringBuffer") ? OB_SB : !strcmp(sn, "String") ? OB_STR : OB_OBJ;
        return vref(heap_new(X, kind, sn));
    }
    // JVM: __lambda(impl, captures...) with impl a function of the module (its name carries the parameter list) or
    // &Owner.method(params) of the runtime
    if (!strcmp(c.name, "__lambda") && e.first != NONE) {
        u32 fnode = e.first;
        if (N(X, fnode).kind == E_ADDR) fnode = N(X, fnode).a;
        const VeNode fn_ = N(X, fnode);
        if (fn_.kind == E_CALL || fn_.kind == E_FUNCREF || fn_.kind == E_FIELD || fn_.kind == E_GLOBAL) {
            const VeTok& ft = fn->toks.data[fn_.tok];
            const u32 l = lambda_new(X, LK_CALL);
            if (!l) { abortf(X, "out of memory"); return {}; }
            VeObj* lo = &X->heap.data[l];
            lo->ltarget = ft.ref;
            lo->lfunc = ft.ref != NONE && ft.ref != RVA_NONE ? an_func_at(&X->l->a, ft.ref) : NONE;
            const char* paren = strchr(ft.text, '(');
            u32 np = 0;
            if (paren) {                                         // "name(int, int)": count the listed types
                if (paren[1] != ')') { np = 1; for (const char* q = paren; *q; ++q) np += *q == ','; }
            } else if (fn_.kind == E_CALL) {
                for (u32 a = fn_.first; a != NONE; a = N(X, a).next) ++np;
            }
            lo->lparams = (u8)np;
            snprintf(lo->mname, sizeof(lo->mname), "%.*s", paren ? (int)(paren - ft.text) : (int)strlen(ft.text), ft.text);
            if (fn_.kind == E_GLOBAL) {                          // &Owner.method(params): a runtime method's slot
                char* dot = strrchr(lo->mname, '.');
                if (dot) {
                    *dot = 0;
                    snprintf(lo->cls, sizeof(lo->cls), "%s", lo->mname);
                    memmove(lo->mname, dot + 1, strlen(dot + 1) + 1);
                }
            }
            if (fn_.kind != E_GLOBAL && fn_.a != NONE && N(X, fn_.a).kind == E_TYPE) snprintf(lo->cls, sizeof(lo->cls), "%s", type_text(X, N(X, fn_.a).type));
            for (u32 a = N(X, e.first).next; a != NONE; a = N(X, a).next) {
                const VeVal v = copy_value(X, eval(X, a));
                CHK(X);
                vec_push(&X->heap.data[l].items, v);
            }
            return vref(l);
        }
    }
    if (e.b != NONE) {                                           // through a function value (wasm call_indirect)
        const VeVal fv = eval(X, e.b);
        CHK(X);
        VeVal args[17];
        u32 na = 0;
        for (u32 a = e.first; a != NONE && na < 16; a = N(X, a).next) {
            args[na++] = eval(X, a);
            CHK(X);
        }
        const WasmInfo* w = wasm_info(X->m);
        if (fv.k != VK_FUNC || !w || fv.i < 0 || fv.i >= w->func_count) {
            if (fv.k == VK_FUNC) return throw_new(X, "null function or function signature mismatch"), VeVal{};
            abortf(X, "call through a non-function value");
            return {};
        }
        const WasmFunc& wf = w->funcs[fv.i];
        if (wf.method == VM_NONE || X->m->methods[wf.method].code == RVA_NONE) { abortf(X, "indirect call of an import"); return {}; }
        const u32 f = an_func_at(&X->l->a, X->m->methods[wf.method].code);
        if (f == NONE) { abortf(X, "indirect call target not a function"); return {}; }
        bool ok = false;
        return call_func(X, f, args, na, &ok);
    }
    for (u32 a = e.first; a != NONE; a = N(X, a).next) {
        if (c.n >= 16) { abortf(X, "more than 16 arguments"); return {}; }
        c.a[c.n++] = copy_value(X, eval(X, a));
        CHK(X);
    }
    return invoke(X, c, nt->ref, is_static, is_super);
}

// Calls `c.name` (a function of the module at `target`, a virtual method of the receiver's class, or a builtin).
VeVal invoke(VeCtx* X, VeArgs& c, Rva target, bool is_static, bool is_super) {
    u32 f = target != NONE && target != RVA_NONE ? an_func_at(&X->l->a, target) : NONE;
    const VmRef* ref = f == NONE ? extern_ref(X, target) : nullptr;
    if (ref && !c.owner[0]) c.owner = vm_str(X->m, ref->owner);
    if (!c.sig) c.sig = ref ? vm_str(X->m, ref->sig) : "";
    if (!is_static && !is_super) {
        VeObj* ro = obj(X, c.recv);
        if (!ro && c.recv.k == VK_REF) return throw_new(X, "NullPointerException"), VeVal{};
        if (!ro && java_vm(X) && c.recv.k == VK_INT && !c.recv.i) return throw_new(X, "NullPointerException"), VeVal{};    // null as 0
        if (ro && ro->kind == OB_OBJ && strcmp(c.name, "init") && strcmp(c.name, "ctor")) {
            const u32 v = find_method(X, ro->cls, c.name, c.n);          // virtual: the object's class first
            if (v != NONE) f = v;
        }
    }
    if (c.owner[0] && is_static) {
        static_init(X, c.owner);
        CHK(X);
        if (f == NONE) f = find_method(X, c.owner, c.name, c.n);
    }
    if (f != NONE && X->l->a.funcs[f].isa == X->isa) {
        VeVal args[17];
        u32 na = 0;
        if (!is_static) args[na++] = c.recv;
        for (u32 i = 0; i < c.n; ++i) args[na++] = c.a[i];
        bool ok = false;
        const VeVal r = call_func(X, f, args, na, &ok);
        return r;
    }
    VeVal r;
    if (builtin(X, c, &r)) return r;
    VeObj* ro = obj(X, c.recv);
    abortf(X, "unknown call %s%s%s (%u args)%s%s", c.owner, c.owner[0] ? "." : "", c.name, c.n, ro ? " on a " : "", ro ? ro->cls : "");
    return {};
}

u32 jvm_desc_nparams(const char* sig) {
    if (!sig || sig[0] != '(') return 0;
    u32 np = 0;
    for (const char* d = sig + 1; *d && *d != ')'; ++np) {
        while (*d == '[') ++d;
        if (*d == 'L') { while (*d && *d != ';') ++d; if (*d) ++d; }
        else if (*d) ++d;
    }
    return np;
}

// Runs a lambda's functional method with `args` (captures first; a runtime method reference takes its receiver
// from the arguments when it has one more than its declared parameters).
VeVal call_lambda(VeCtx* X, VeVal lam, const VeVal* args, u32 n, const char* method) {
    VeObj* lo = obj(X, lam);
    if (lo && lo->kind == OB_OBJ && method) {                    // a module object implementing the interface
        VeArgs c = {};
        c.owner = "";
        c.name = method;
        c.recv = lam;
        for (u32 i = 0; i < n && i < 16; ++i) c.a[c.n++] = args[i];
        return invoke(X, c, RVA_NONE, false, false);
    }
    if (!lo || lo->kind != OB_LAMBDA) { abortf(X, "call of a non-lambda"); return {}; }
    if (lo->lkind == LK_THEN || lo->lkind == LK_COMPOSE) {
        if (lo->items.count < 2) { abortf(X, "bad lambda composition"); return {}; }
        const VeVal first = lo->items.data[lo->lkind == LK_THEN ? 0 : 1], second = lo->items.data[lo->lkind == LK_THEN ? 1 : 0];
        const VeVal mid = call_lambda(X, first, args, n, method);
        CHK(X);
        return call_lambda(X, second, &mid, 1, method);
    }
    if (lo->lkind == LK_EXPR) {
        VeFunc* lfn = get_func(X, lo->lfunc);
        if (!lfn || !lfn->ok) { abortf(X, "lambda function unavailable"); return {}; }
        if (X->depth > 200) { abortf(X, "call depth"); return {}; }
        const u32 lid = (u32)lam.i;
        const u32 body_node = (u32)lo->ltarget;
        const u8 lp = lo->lparams;
        u32 pids[8];
        for (u32 k = 0; k < lp && k < 8u; ++k) pids[k] = lo->lparam_ids[k];
        VeFrame lfr = {};
        lfr.fn = lfn;
        lfr.cells = X->cells.count;
        for (u32 i = 0; i < lfn->locals.count; ++i) {
            const VeVal cv = i < X->heap.data[lid].items.count ? X->heap.data[lid].items.data[i] : vint(0, 0);
            cell_new(X, cv);
        }
        for (u32 k = 0; k < n && k < lp && k < 8u; ++k)
            if (pids[k] < lfn->locals.count) X->cells.data[lfr.cells + pids[k]] = args[k];
        VeFrame* saved = X->fr;
        X->fr = &lfr;
        ++X->depth;
        const VeVal r = eval(X, body_node);
        --X->depth;
        X->fr = saved;
        return r;
    }
    if (lo->lkind == LK_CTOR) {
        char cls[96];
        snprintf(cls, sizeof(cls), "%s", lo->cls);
        const u32 lid = (u32)lam.i;
        VeVal all[17];
        u32 na = 0;
        for (u32 i = 0; i < X->heap.data[lid].items.count && na < 16; ++i) all[na++] = X->heap.data[lid].items.data[i];
        for (u32 i = 0; i < n && na < 16; ++i) all[na++] = args[i];
        const size_t cl = strlen(cls);
        if (cl > 2 && !strcmp(cls + cl - 2, "[]") && na == 1) {
            char en[96];
            snprintf(en, sizeof(en), "%.*s", (int)(cl - 2), cls);
            return vref(arr_new(X, type_parse(X, en), all[0].i, cls));
        }
        static_init(X, cls);
        CHK(X);
        char snb[128];
        class_tail(cls, snb, sizeof(snb));
        const char* sn = snb;
        u8 kind = OB_OBJ;
        if (!strcmp(sn, "StringBuilder") || !strcmp(sn, "StringBuffer")) kind = OB_SB;
        else if (!strcmp(sn, "String")) kind = OB_STR;
        const u32 id = heap_new(X, kind, sn);
        if (!id) { abortf(X, "out of memory"); return {}; }
        X->heap.data[id].valuetype = is_valuetype(X, sn) || net_struct(X, sn);
        VeArgs c = {};
        c.owner = cls;
        c.name = "init";
        c.recv = vref(id);
        for (u32 i = 0; i < na; ++i) c.a[c.n++] = all[i];
        const u32 ctor = find_method(X, sn, X->isa == ISA_CIL ? ".ctor" : "<init>", c.n);
        if (ctor != NONE) {
            VeVal cargs[17];
            cargs[0] = c.recv;
            for (u32 i = 0; i < c.n; ++i) cargs[i + 1] = c.a[i];
            bool ok = false;
            call_func(X, ctor, cargs, c.n + 1, &ok);
            CHK(X);
            return vref(id);
        }
        VeVal r;
        if (builtin(X, c, &r)) { CHK(X); return vref(id); }
        abortf(X, "new %s", cls);
        return {};
    }
    VeVal all[17];
    u32 na = 0;
    for (u32 i = 0; i < lo->items.count && na < 16; ++i) all[na++] = lo->items.data[i];
    for (u32 i = 0; i < n && na < 16; ++i) all[na++] = args[i];
    if (lo->lfunc != NONE) {
        bool ok = false;
        return call_func(X, lo->lfunc, all, na, &ok);
    }
    char owner[96], name[64];
    snprintf(owner, sizeof(owner), "%s", lo->cls);
    snprintf(name, sizeof(name), "%s", lo->mname);
    const Rva target = lo->ltarget;
    VeArgs c = {};
    c.owner = owner;
    c.name = name;
    const bool inst = na == (u32)lo->lparams + 1;
    if (inst) c.recv = all[0];
    for (u32 i = inst ? 1 : 0; i < na; ++i) c.a[c.n++] = all[i];
    return invoke(X, c, target, !inst, false);
}

VeVal do_new(VeCtx* X, u32 n) {
    const VeNode e = N(X, n);
    const char* cls = type_text(X, e.type);
    static_init(X, cls);
    CHK(X);
    VeArgs c = {};
    c.owner = cls;
    c.name = "init";
    for (u32 a = e.first; a != NONE; a = N(X, a).next) {
        if (c.n >= 16) { abortf(X, "more than 16 arguments"); return {}; }
        c.a[c.n++] = copy_value(X, eval(X, a));
        CHK(X);
    }
    char snb[128];
    class_tail(cls, snb, sizeof(snb));                           // (nested classes keep their outer: Shade$1)
    const char* sn = snb;
    u8 kind = OB_OBJ;
    if (!strcmp(sn, "StringBuilder") || !strcmp(sn, "StringBuffer")) kind = OB_SB;
    if (X->isa == ISA_CIL) {                                     // runtime classes with their own representation
        if (!strcmp(sn, "string") || !strcmp(sn, "String")) kind = OB_STR;
        else if (!strncmp(sn, "List<", 5)) kind = OB_LIST;
        else if (!strncmp(sn, "Dictionary<", 11)) kind = OB_DICT;
        else if (strchr(sn, '[') && strchr(sn, ',')) kind = OB_ARR;                  // int[,]: rectangular array
    }
    if (!strcmp(sn, "String")) kind = OB_STR;
    const u32 id = heap_new(X, kind, sn);
    if (!id) { abortf(X, "out of memory"); return {}; }
    X->heap.data[id].valuetype = is_valuetype(X, sn) || net_struct(X, sn);
    c.recv = vref(id);
    const u32 ctor = find_method(X, sn, X->isa == ISA_CIL ? ".ctor" : "<init>", c.n);
    if (ctor != NONE) {
        VeVal args[17];
        args[0] = c.recv;
        for (u32 i = 0; i < c.n; ++i) args[i + 1] = c.a[i];
        bool ok = false;
        call_func(X, ctor, args, c.n + 1, &ok);
        CHK(X);
        return vref(id);
    }
    VeVal r;
    if (builtin(X, c, &r)) { CHK(X); return vref(id); }
    abortf(X, "new %s", cls);
    return {};
}

bool instance_of(VeCtx* X, VeVal v, u32 t) {
    VeObj* o = obj(X, v);
    if (!o) return false;
    const char* tn = type_text(X, t);
    if (o->kind == OB_ARR) return !strcmp(o->cls, tn) || !strcmp(tn, "Object") || !strcmp(tn, "object");
    const char* sn = short_name(tn);
    if (o->kind == OB_STR)
        return !strcmp(sn, "String") || !strcmp(tn, "string") || !strcmp(sn, "Object") || !strcmp(tn, "object") ||
               !strcmp(sn, "CharSequence") || !strcmp(sn, "Comparable") || !strcmp(sn, "Serializable");
    if (o->kind == OB_BOX && (!strcmp(sn, "Comparable") || !strcmp(sn, "Serializable") ||
                              (!strcmp(sn, "Number") && strcmp(o->cls, "Character") && strcmp(o->cls, "Boolean"))))
        return true;
    return class_is(X, o->cls, tn) || (o->kind == OB_BOX && !strcmp(o->cls, sn));
}

// A runtime value class (String, the boxes, StringBuilder): a cast to another one of them fails.
bool value_class(const char* n) {
    static const char* const V[] = { "String", "Integer", "Long", "Short", "Byte", "Character", "Boolean", "Float", "Double", "StringBuilder" };
    for (const char* v : V) if (!strcmp(short_name(n), v)) return true;
    return false;
}

VeVal eval(VeCtx* X, u32 n) {
    if (++X->steps > STEP_LIMIT) { abortf(X, "step limit"); return {}; }
    const VeNode e = N(X, n);
    switch (e.kind) {
        case E_NUM: {
            if (!e.type) {                                        // char literals / true / false: int in C
                if (java_vm(X) && e.op == 2) return vint(e.num, 16, true);     // Java / C# char
                if (java_vm(X) && e.op == 3) return vint(e.num, 8, true);      // boolean
                return vint(e.num, 32);
            }
            const VeType& t = X->types.data[e.type];
            return vint(e.num, t.bits, t.uns);
        }
        case E_FNUM: return vfloat(e.fnum, e.op == 1);
        case E_NULL: return vref(0);
        case E_STR: {
            if (X->isa == ISA_WASM) return vint((i64)e.num - X->fr->fn->mem_bias, 32, true);     // a C string: its address
            return vref(str_literal(X, (Rva)e.num));
        }
        case E_VAR: case E_FIELD: case E_ARROW: case E_INDEX: case E_DEREF: case E_GLOBAL: {
            if (e.kind == E_VAR) {                                    // an array local decays to its address
                const VeLocal& lc = X->fr->fn->locals.data[e.num];
                if (lc.arr && local_in_memory(X, lc)) return X->cells.data[X->fr->cells + (u32)e.num];
            }
            if (e.kind == E_FIELD) {
                const VeTok& mt = X->fr->fn->toks.data[e.tok];
                const VeNode o = N(X, e.a);
                if (o.kind == E_TYPE && mt.kind == DTK_FUNC)          // static property: Type.X
                    return accessor(X, VeVal{}, type_text(X, o.type), "get_", mt.text, mt.ref, nullptr, 0);
                if (o.kind == E_TYPE && !strcmp(mt.text, "TYPE")) {   // Integer.TYPE: the primitive's class
                    static const char* const PRIM_OF[][2] = { { "Integer", "int" }, { "Long", "__int64" }, { "Short", "short" },
                                                              { "Byte", "signed char" }, { "Character", "wchar_t" }, { "Boolean", "bool" },
                                                              { "Double", "double" }, { "Float", "float" } };
                    for (const auto& p : PRIM_OF)
                        if (!strcmp(short_name(type_text(X, o.type)), p[0])) return vref(heap_new(X, OB_CLASS, p[1]));
                }
                if (o.kind != E_TYPE) {
                    VeVal ov = eval(X, e.a);
                    CHK(X);
                    if (ov.k == VK_ADDR && ov.uns == VA_CELL) ov = X->cells.data[ov.i];
                    VeObj* ob = obj(X, ov);
                    if (ov.k == VK_REF && !ob) return throw_new(X, "NullPointerException"), VeVal{};
                    if (ob && (!strcmp(mt.text, "Length") || !strcmp(mt.text, "length")) && ob->kind == OB_ARR) return vint(ob->items.count, 32);
                    if (mt.kind == DTK_FUNC) return accessor(X, ov, "", "get_", mt.text, mt.ref, nullptr, 0);
                    if (ob && ob->kind != OB_OBJ) {
                        VeArgs c = {};
                        c.recv = ov;
                        c.owner = "";
                        c.name = mt.text;
                        VeVal r;
                        if (builtin(X, c, &r)) return r;
                        abortf(X, "member %s of a %s", c.name, ob->cls);
                        return {};
                    }
                    if (ob) {
                        const u32 cell = field_cell(X, &ob->fields, mt.text, true);
                        return X->cells.data[cell];
                    }
                    if (java_vm(X) && ov.k == VK_INT && !ov.i) return throw_new(X, "NullPointerException"), VeVal{};    // null as 0
                    if (!ov.ptr) { abortf(X, "field %s of a non-object", mt.text); return {}; }
                }
            }
            if (e.kind == E_INDEX && X->isa != ISA_WASM) {            // indexers of objects / strings (get_Item / get_Chars)
                VeVal ov = eval(X, e.a);
                CHK(X);
                VeObj* ob = obj(X, ov);
                if (ob && ob->kind != OB_ARR) {
                    const VeVal i = eval(X, e.b);
                    CHK(X);
                    if (ob->kind == OB_STR || ob->kind == OB_SB) return accessor(X, ov, "", "get_", "Chars", RVA_NONE, &i, 1);
                    return accessor(X, ov, "", "get_", "Item", RVA_NONE, &i, 1);
                }
            }
            if (e.kind == E_GLOBAL && X->isa != ISA_WASM) { abortf(X, "global in managed code"); return {}; }
            VeLval lv;
            if (!lval(X, n, &lv)) return {};
            return load(X, lv);
        }
        case E_TYPE: abortf(X, "type used as a value (%s)", type_text(X, e.type)); return {};
        case E_FUNCREF: {                                         // .NET: a method as a delegate's target
            const u32 f = X->isa == ISA_CIL && e.num ? an_func_at(&X->l->a, (Rva)e.num) : NONE;
            if (f == NONE) { abortf(X, "function used as a value"); return {}; }
            VeVal r = {};
            r.k = VK_FUNC;
            r.i = f;
            return r;
        }
        case E_SUPER: abortf(X, "super used as a value"); return {};
        case E_BIN: {
            const VeVal a = eval(X, e.a);
            CHK(X);
            const VeVal b = eval(X, e.b);
            CHK(X);
            const VeVal r = arith(X, e.op, a, b);
            // managed code: a compare is a boolean (string concatenation prints true / false)
            if (java_vm(X) && e.op >= OP_EQ && e.op <= OP_GE && r.k == VK_INT) return vint(r.i, 8, true);
            return r;
        }
        case E_LAND: case E_LOR: {
            const VeVal a = eval(X, e.a);
            CHK(X);
            const bool ta = truthy(a);
            const u8 bb = java_vm(X) ? 8 : 32;
            if (e.kind == E_LAND ? !ta : ta) return vint(ta, bb, bb == 8);
            const VeVal b = eval(X, e.b);
            CHK(X);
            return vint(truthy(b), bb, bb == 8);
        }
        case E_NOT: { const VeVal a = eval(X, e.a); CHK(X); return java_vm(X) ? vint(!truthy(a), 8, true) : vint(!truthy(a), 32); }
        case E_NEG: {
            VeVal a = eval(X, e.a);
            CHK(X);
            if (a.k == VK_F32 || a.k == VK_F64) return vfloat(-a.d, a.k == VK_F32);
            if (a.bits && a.bits < 32) a = vint(a.i, 32);
            return vint(-(i64)(u64)a.i, a.bits ? a.bits : 0, a.uns);
        }
        case E_BITNOT: {
            VeVal a = eval(X, e.a);
            CHK(X);
            if (a.bits && a.bits < 32) a = vint(a.i, 32);
            return vint(~a.i, a.bits ? a.bits : 0, a.uns);
        }
        case E_TERN: {
            const VeVal c = eval(X, e.a);
            CHK(X);
            return eval(X, truthy(c) ? e.b : e.c);
        }
        case E_ASSIGN: {
            const VeNode lhs = N(X, e.a);
            if (lhs.kind == E_FIELD && X->fr->fn->toks.data[lhs.tok].kind == DTK_FUNC) {     // obj.X = v / obj.E += h
                const VeTok& mt = X->fr->fn->toks.data[lhs.tok];
                const VeNode o = N(X, lhs.a);
                VeVal recv = {};
                const char* owner = "";
                if (o.kind == E_TYPE) owner = type_text(X, o.type);
                else { recv = eval(X, lhs.a); CHK(X); }
                VeVal v = eval(X, e.b);
                CHK(X);
                const char* pre = e.op == OP_SET ? "set_" : e.op == OP_ADD ? "add_" : e.op == OP_SUB ? "remove_" : nullptr;
                if (!pre) { abortf(X, "compound assignment to a property"); return {}; }
                accessor(X, recv, owner, pre, mt.text, RVA_NONE, &v, 1);
                return v;
            }
            if (lhs.kind == E_INDEX && X->isa != ISA_WASM) {
                VeVal ov = eval(X, lhs.a);
                CHK(X);
                VeObj* ob = obj(X, ov);
                if (ob && ob->kind != OB_ARR) {
                    VeVal args[2];
                    args[0] = eval(X, lhs.b);
                    CHK(X);
                    args[1] = eval(X, e.b);
                    CHK(X);
                    if (e.op != OP_SET) {
                        const VeVal old = accessor(X, ov, "", "get_", "Item", RVA_NONE, args, 1);
                        CHK(X);
                        args[1] = arith(X, e.op, old, args[1]);
                        CHK(X);
                    }
                    accessor(X, ov, "", "set_", "Item", RVA_NONE, args, 2);
                    return args[1];
                }
            }
            VeLval lv;
            if (N(X, e.a).kind == E_GLOBAL && X->isa != ISA_WASM) { abortf(X, "global in managed code"); return {}; }
            if (!lval(X, e.a, &lv)) return {};
            VeVal v = eval(X, e.b);
            CHK(X);
            if (e.op != OP_SET) {
                const VeVal old = load(X, lv);
                CHK(X);
                v = arith(X, e.op, old, v);
                CHK(X);
            }
            store(X, lv, v);
            CHK(X);
            if (g_ve_trace) {                                     // PG_VE_TRACE=1: every assignment
                const VeVal r = load(X, lv);
                const VeNode ln = N(X, e.a);
                printf("    [%s] %s = %lld / %g\n", X->l->a.funcs[X->fr->fn->func].name ? X->l->a.funcs[X->fr->fn->func].name : "?",
                       ln.kind == E_VAR ? X->fr->fn->locals.data[ln.num].name : "(lvalue)", (long long)r.i, r.d);
            }
            return load(X, lv);
        }
        case E_PREINC: case E_POSTINC: {
            VeLval lv;
            if (!lval(X, e.a, &lv)) return {};
            const VeVal old = load(X, lv);
            CHK(X);
            const VeVal nv = arith(X, e.op ? OP_SUB : OP_ADD, old, vint(1, 0));
            CHK(X);
            store(X, lv, nv);
            return e.kind == E_PREINC ? load(X, lv) : old;
        }
        case E_CALL: return do_call(X, n);
        case E_NEW: return do_new(X, n);
        case E_NEWARR: {
            VeVal len = eval(X, e.a);
            CHK(X);
            const VeType& at_ = X->types.data[e.type];
            return vref(arr_new(X, at_.elem, len.i, at_.name));
        }
        case E_CAST: {
            VeVal v = eval(X, e.a);
            CHK(X);
            const VeType& ct = X->types.data[e.type];
            if (ct.k == TY_REF) {
                // (Integer)x of a primitive (a lambda's result the runtime boxes): the box
                static const char* const BOXT[][2] = { { "Integer", "int" }, { "Long", "__int64" }, { "Double", "double" },
                                                       { "Float", "float" }, { "Short", "short" }, { "Byte", "signed char" },
                                                       { "Character", "wchar_t" }, { "Boolean", "bool" } };
                if (java_vm(X) && v.k != VK_REF && v.k != VK_ADDR)
                    for (const auto& bt : BOXT)
                        if (!strcmp(short_name(ct.name), bt[0])) return box(X, convert(X, v, type_parse(X, bt[1])), bt[0]);
                if (v.k == VK_INT && !v.i && (X->isa != ISA_CIL || !v.bits)) return vref(0);     // .NET (object)0 of an int: a box
                if (v.k != VK_REF) {                              // (object)x: boxing
                    if (X->isa == ISA_CIL && v.k != VK_ADDR && v.k != VK_FUNC) return box(X, v, net_box_name(v));
                    if (!strcmp(ct.name, "object") || !strcmp(short_name(ct.name), "Object")) return box(X, v, v.k == VK_F64 ? "Double" : v.k == VK_F32 ? "Float" : "Integer");
                    return v;
                }
                if (v.i && !instance_of(X, v, e.type)) {
                    VeObj* o = obj(X, v);
                    // unboxing / casts to interfaces or classes we can't see: let them through
                    const bool net_other = X->isa == ISA_CIL && o && o->kind != OB_OBJ && !strchr(ct.name, '<');
                    if (o && (o->kind == OB_OBJ || net_other) && vm_type_by_name(X, ct.name) != VM_NONE) return throw_new(X, "ClassCastException"), VeVal{};
                    if (o && java_vm(X) && (o->kind == OB_STR || o->kind == OB_BOX || o->kind == OB_SB) && value_class(ct.name))
                        return throw_new(X, "ClassCastException"), VeVal{};
                }
                return v;
            }
            if (v.k == VK_REF) {                                  // unboxing
                VeObj* o = obj(X, v);
                if (!o) return throw_new(X, "NullPointerException"), VeVal{};
                // .NET: unbox.any of another primitive type (a boxed int read as long) is an InvalidCastException
                if (X->isa == ISA_CIL && o->kind == OB_BOX && o->items.count && strcmp(o->cls, net_box_name(convert(X, o->items.data[0], e.type))))
                    return throw_new(X, "ClassCastException"), VeVal{};
                if (o->kind == OB_BOX && o->items.count) return convert(X, o->items.data[0], e.type);
                abortf(X, "cast of a %s to %s", o->cls, ct.name);
                return {};
            }
            return convert(X, v, e.type);
        }
        case E_INSTOF: { VeVal v = eval(X, e.a); CHK(X); return vint(instance_of(X, v, e.type), 8, true); }
        case E_AS: { VeVal v = eval(X, e.a); CHK(X); return instance_of(X, v, e.type) ? v : vref(0); }
        case E_ADDR: {
            const VeNode& in = N(X, e.a);
            if (in.kind == E_GLOBAL) return vint((i64)in.num - X->fr->fn->mem_bias, 32, true);
            // .NET &Type.field of a field with RVA data (<PrivateImplementationDetails>): its bytes in the mapped image
            if (X->isa == ISA_CIL && in.kind == E_FIELD && N(X, in.a).kind == E_TYPE) {
                const CliModule* cm = cli_module_of(&X->l->p.img);
                const Rva fr = X->fr->fn->toks.data[in.tok].ref;
                if (cm && fr != NONE && fr != RVA_NONE && fr < X->l->p.img.mem_size && (fr < cm->meta_seg || fr >= cm->meta_seg + cm->meta_seg_size))
                    return vint(fr, 32, true);
            }
            VeLval lv;
            if (!lval(X, e.a, &lv)) return {};
            VeVal r = {};
            r.k = VK_ADDR;
            if (lv.kind == 0) { r.uns = VA_CELL; r.i = lv.cell; }
            else if (lv.kind == 1) { r.uns = VA_ELEM; r.i = (i64)lv.arr << 32 | lv.index; }
            else return vint(lv.addr, 32, true);
            return r;
        }
        case E_DEFAULT: return default_of(X, e.type);
        case E_LAMBDA: {
            const u32 l = lambda_new(X, LK_EXPR);
            if (!l) { abortf(X, "out of memory"); return {}; }
            VeObj* lo = &X->heap.data[l];
            lo->lfunc = X->fr->fn->func;
            lo->ltarget = e.a;
            u8 np = 0;
            for (u32 p = e.first; p != NONE && np < 8; p = N(X, p).next)
                lo->lparam_ids[np++] = (u32)N(X, p).num;
            lo->lparams = np;
            const u32 nloc = X->fr->fn->locals.count;
            for (u32 i = 0; i < nloc; ++i) {
                const VeVal v = copy_value(X, X->cells.data[X->fr->cells + i]);
                vec_push(&X->heap.data[l].items, v);
            }
            return vref(l);
        }
        case E_MREF: {
            const VeTok& mt = X->fr->fn->toks.data[e.tok];
            const Rva target = mt.ref;
            const bool is_ctor = !strcmp(mt.text, "new");
            const bool has_recv = N(X, e.a).kind != E_TYPE;
            VeVal cap = {};
            if (has_recv) {
                cap = copy_value(X, eval(X, e.a));
                CHK(X);
            }
            const u32 l = lambda_new(X, is_ctor ? LK_CTOR : LK_CALL);
            if (!l) { abortf(X, "out of memory"); return {}; }
            VeObj* lo = &X->heap.data[l];
            lo->ltarget = target;
            lo->lfunc = !is_ctor && target != NONE && target != RVA_NONE ? an_func_at(&X->l->a, target) : NONE;
            snprintf(lo->mname, sizeof(lo->mname), "%s", mt.text);
            if (!has_recv) {
                snprintf(lo->cls, sizeof(lo->cls), "%s", type_text(X, N(X, e.a).type));
            } else {
                vec_push(&lo->items, cap);
                if (VeObj* co = obj(X, cap)) snprintf(lo->cls, sizeof(lo->cls), "%s", co->cls);
            }
            if (X->m && target != NONE && target != RVA_NONE) {
                const u32 vmm = vm_method_starting(X->m, target);
                if (vmm != VM_NONE && vmm < X->m->method_count) {
                    lo->lparams = (u8)jvm_desc_nparams(vm_str(X->m, X->m->methods[vmm].sig));
                    if ((!lo->cls[0] || !strcmp(lo->cls, "this") || is_ctor) && X->m->methods[vmm].type < X->m->type_count) {
                        char td[128];
                        vm_type_display(X->m, X->m->methods[vmm].type, td, sizeof(td));
                        class_tail(td, lo->cls, sizeof(lo->cls));
                    }
                } else if (const VmRef* ref = extern_ref(X, target)) {
                    lo->lparams = (u8)jvm_desc_nparams(vm_str(X->m, ref->sig));
                    if (!lo->cls[0] || !strcmp(lo->cls, "this") || is_ctor) owner_name(vm_str(X->m, ref->owner), lo->cls, sizeof(lo->cls));
                }
            }
            return vref(l);
        }
        case E_COMMA: { eval(X, e.a); CHK(X); return eval(X, e.b); }
        default: abortf(X, "expression kind %u", e.kind); return {};
    }
}

// Label at token index `tok` -> its N_LABEL node in fn (by text).
bool label_is(VeCtx* X, u32 label_node, const char* name) {
    return !strcmp(X->fr->fn->toks.data[N(X, label_node).tok].text, name);
}

// Finds the N_LABEL node named like the goto's target inside node n (preorder search).
u32 find_label(VeCtx* X, u32 n, const char* name) {
    if (n == NONE) return NONE;
    VeNode& x = N(X, n);
    if (x.kind == N_LABEL && label_is(X, n, name)) return n;
    const u32 kids[4] = { x.a, x.b, x.c, x.d };
    for (u32 k : kids) {
        const u32 r = find_label(X, k, name);
        if (r != NONE) return r;
    }
    for (u32 c = x.first; c != NONE; c = N(X, c).next) {
        const u32 r = find_label(X, c, name);
        if (r != NONE) return r;
    }
    return NONE;
}

bool contains(VeCtx* X, u32 n, u32 target) { return n != NONE && N(X, n).pre <= N(X, target).pre && N(X, target).pre <= N(X, n).post; }

// Statement list execution with goto support: a goto to a label inside this list restarts the scan in seeking mode.
VeFlow exec_list(VeCtx* X, u32 first) {
    u32 s = first;
    while (s != NONE) {
        if (X->fr->seeking && !contains(X, s, X->fr->label)) { s = N(X, s).next; continue; }
        const VeFlow f = exec(X, s);
        if (f == F_GOTO) {
            bool inside = false;
            for (u32 t = first; t != NONE; t = N(X, t).next)
                if (contains(X, t, X->fr->label)) { inside = true; break; }
            if (!inside) return f;
            X->fr->seeking = true;
            s = first;
            continue;
        }
        if (f != F_NORMAL) return f;
        s = N(X, s).next;
    }
    return F_NORMAL;
}

VeFlow exec_loop_body(VeCtx* X, u32 body, bool* brk) {
    const VeFlow f = exec(X, body);
    *brk = false;
    if (f == F_BREAK) { *brk = true; return F_NORMAL; }
    if (f == F_CONTINUE || f == F_NORMAL) return F_NORMAL;
    return f;
}

VeFlow run_handlers(VeCtx* X, u32 tryn, VeFlow f);

VeFlow exec(VeCtx* X, u32 n) {
    if (n == NONE) return F_NORMAL;
    if (++X->steps > STEP_LIMIT) { abortf(X, "step limit"); return F_ABORT; }
    const VeNode s = N(X, n);
    const bool seek = X->fr->seeking;
    switch (s.kind) {
        case N_EMPTY: case N_CASE: case N_DEFAULT: return F_NORMAL;
        case N_LABEL:
            if (seek && n == X->fr->label) X->fr->seeking = false;
            return F_NORMAL;
        case N_BLOCK: return exec_list(X, s.first);
        case N_DECL: {
            if (seek) return F_NORMAL;
            const VeFunc* fn = X->fr->fn;
            const u32 cell = X->fr->cells + (u32)s.num;
            if (s.a != NONE) {
                const VeVal v = eval(X, s.a);
                if (stopped(X)) return X->exc.k ? F_THROW : F_ABORT;
                const VeLocal& lc = fn->locals.data[s.num];
                if (local_in_memory(X, lc)) mem_store(X, X->cells.data[cell].i, lc.type, v);      // the cell holds its address
                else X->cells.data[cell] = convert(X, copy_value(X, v), lc.type);
                if (stopped(X)) return X->exc.k ? F_THROW : F_ABORT;
            }
            return F_NORMAL;
        }
        case N_EXPR: {
            if (seek) return F_NORMAL;
            eval(X, s.a);
            return X->unsup[0] ? F_ABORT : X->exc.k ? F_THROW : F_NORMAL;
        }
        case N_RETURN: {
            if (seek) return F_NORMAL;
            if (s.a != NONE) {
                X->fr->ret = eval(X, s.a);
                if (stopped(X)) return X->unsup[0] ? F_ABORT : F_THROW;
            }
            return F_RETURN;
        }
        case N_THROW: {
            if (seek) return F_NORMAL;
            if (s.a == NONE) {                                   // throw; : the exception of the innermost catch
                if (!X->ncaught) { abortf(X, "rethrow without an exception"); return F_ABORT; }
                X->exc = X->caught[X->ncaught - 1];
                return F_THROW;
            }
            const VeVal v = eval(X, s.a);
            if (stopped(X)) return X->unsup[0] ? F_ABORT : F_THROW;
            if (!obj(X, v)) return throw_new(X, "NullPointerException");
            X->exc = v;
            return F_THROW;
        }
        case N_BREAK: return seek ? F_NORMAL : F_BREAK;
        case N_CONTINUE: return seek ? F_NORMAL : F_CONTINUE;
        case N_GOTO: {
            if (seek) return F_NORMAL;
            const char* name = X->fr->fn->toks.data[s.tok].text;
            const u32 l = find_label(X, X->fr->fn->body, name);
            if (l == NONE) { abortf(X, "goto %s: no label", name); return F_ABORT; }
            X->fr->label = l;
            return F_GOTO;
        }
        case N_IF: {
            if (seek) {
                if (contains(X, s.b, X->fr->label)) return exec(X, s.b);
                if (contains(X, s.c, X->fr->label)) return exec(X, s.c);
                return F_NORMAL;
            }
            const VeVal c = eval(X, s.a);
            if (stopped(X)) return X->unsup[0] ? F_ABORT : F_THROW;
            return truthy(c) ? exec(X, s.b) : exec(X, s.c);
        }
        case N_WHILE: case N_DO: case N_FOR: {
            bool first = true;
            if (!seek && s.kind == N_FOR && s.c != NONE) {
                const VeFlow f = exec_list(X, s.c);
                if (f != F_NORMAL) return f;
            }
            for (;;) {
                const bool skip_cond = (first && (s.kind == N_DO || X->fr->seeking));
                if (!skip_cond && s.a != NONE) {
                    const VeVal c = eval(X, s.a);
                    if (stopped(X)) return X->unsup[0] ? F_ABORT : F_THROW;
                    if (!truthy(c)) return F_NORMAL;
                }
                first = false;
                bool brk;
                const VeFlow f = exec_loop_body(X, s.b, &brk);
                if (f == F_GOTO && contains(X, s.b, X->fr->label)) { X->fr->seeking = true; first = true; continue; }
                if (f != F_NORMAL) return f;
                if (brk) return F_NORMAL;
                if (s.kind == N_FOR && s.d != NONE) {
                    const VeFlow g = exec_list(X, s.d);
                    if (g != F_NORMAL) return g;
                }
                if (++X->steps > STEP_LIMIT) { abortf(X, "step limit"); return F_ABORT; }
            }
        }
        case N_LOCK: {
            if (seek) return contains(X, s.b, X->fr->label) ? exec(X, s.b) : F_NORMAL;
            const VeVal lv = eval(X, s.a);
            if (stopped(X)) return X->unsup[0] ? F_ABORT : F_THROW;
            if ((lv.k == VK_REF && !lv.i) || (java_vm(X) && lv.k == VK_INT && !lv.i))
                return throw_new(X, X->isa == ISA_CIL ? "ArgumentNullException" : "NullPointerException");
            return exec(X, s.b);
        }
        case N_USING: {
            if (seek) return contains(X, s.b, X->fr->label) ? exec(X, s.b) : F_NORMAL;
            VeVal rv = {};
            if (N(X, s.a).kind == N_DECL) {
                const VeFlow df = exec(X, s.a);
                if (df != F_NORMAL) return df;
                rv = X->cells.data[X->fr->cells + (u32)N(X, s.a).num];
            } else {
                rv = eval(X, N(X, s.a).a);
                if (stopped(X)) return X->unsup[0] ? F_ABORT : F_THROW;
            }
            const VeFlow f = exec(X, s.b);
            if (f == F_ABORT || X->unsup[0]) return F_ABORT;
            if (rv.k == VK_REF && rv.i) {
                const VeVal ex = X->exc;
                const VeVal ret = X->fr->ret;
                const u32 label = X->fr->label;
                X->exc = {};
                VeArgs dc = {};
                dc.recv = rv;
                dc.owner = "";
                dc.name = "Dispose";
                invoke(X, dc, RVA_NONE, false, false);
                if (X->unsup[0]) return F_ABORT;
                if (X->exc.k) return F_THROW;
                X->exc = ex;
                X->fr->ret = ret;
                X->fr->label = label;
            }
            return f;
        }
        case N_FOREACH: {
            if (seek) return contains(X, s.b, X->fr->label) ? exec(X, s.b) : F_NORMAL;
            const VeVal col = eval(X, s.a);
            if (stopped(X)) return X->unsup[0] ? F_ABORT : F_THROW;
            if (col.k == VK_REF && !col.i) return throw_new(X, "NullReferenceException");
            VeArgs ge = {};
            ge.recv = col;
            ge.owner = "";
            ge.name = "GetEnumerator";
            const VeVal en = invoke(X, ge, RVA_NONE, false, false);
            if (stopped(X)) return X->unsup[0] ? F_ABORT : F_THROW;
            VeFlow f = F_NORMAL;
            for (;;) {
                VeArgs mn = {};
                mn.recv = en;
                mn.owner = "";
                mn.name = "MoveNext";
                const VeVal has = invoke(X, mn, RVA_NONE, false, false);
                if (stopped(X)) { f = X->unsup[0] ? F_ABORT : F_THROW; break; }
                if (!truthy(has)) { f = F_NORMAL; break; }
                const VeVal cur = accessor(X, en, "", "get_", "Current", RVA_NONE, nullptr, 0);
                if (stopped(X)) { f = X->unsup[0] ? F_ABORT : F_THROW; break; }
                const VeLocal& lc = X->fr->fn->locals.data[s.num];
                const u32 cell = X->fr->cells + (u32)s.num;
                if (local_in_memory(X, lc)) mem_store(X, X->cells.data[cell].i, lc.type, cur);
                else X->cells.data[cell] = convert(X, copy_value(X, cur), lc.type);
                if (stopped(X)) { f = X->unsup[0] ? F_ABORT : F_THROW; break; }
                bool brk = false;
                const VeFlow bf = exec_loop_body(X, s.b, &brk);
                if (bf == F_GOTO && contains(X, s.b, X->fr->label)) { X->fr->seeking = true; continue; }
                if (bf != F_NORMAL) { f = bf; break; }
                if (brk) { f = F_NORMAL; break; }
                if (++X->steps > STEP_LIMIT) { abortf(X, "step limit"); return F_ABORT; }
            }
            if (f == F_ABORT || X->unsup[0]) return F_ABORT;
            if (VeObj* eo = obj(X, en)) {
                const bool can_disp = eo->kind == OB_ENUMR || (eo->kind == OB_OBJ && find_method(X, eo->cls, "Dispose", 0) != NONE);
                if (can_disp) {
                    const VeVal ex = X->exc;
                    const VeVal ret = X->fr->ret;
                    const u32 label = X->fr->label;
                    X->exc = {};
                    VeArgs dc = {};
                    dc.recv = en;
                    dc.owner = "";
                    dc.name = "Dispose";
                    invoke(X, dc, RVA_NONE, false, false);
                    if (X->unsup[0]) return F_ABORT;
                    if (X->exc.k) return F_THROW;
                    X->exc = ex;
                    X->fr->ret = ret;
                    X->fr->label = label;
                }
            }
            return f;
        }
        case N_SWITCH: {
            const u32 body = s.b;
            u32 start = NONE;
            if (seek) start = N(X, body).first;
            else {
                const VeVal v = eval(X, s.a);
                if (stopped(X)) return X->unsup[0] ? F_ABORT : F_THROW;
                if (java_vm(X) && v.k == VK_REF && !v.i) return throw_new(X, "NullPointerException");
                u32 dflt = NONE;
                for (u32 c = N(X, body).first; c != NONE; c = N(X, c).next) {
                    if (N(X, c).kind == N_DEFAULT) { dflt = c; continue; }
                    if (N(X, c).kind != N_CASE) continue;
                    const u32 ce = N(X, c).a;
                    if (v.k == VK_REF && N(X, ce).kind == E_GLOBAL) {
                        VeObj* ob = obj(X, v);
                        const char* cname = X->fr->fn->toks.data[N(X, ce).tok].text;
                        bool hit = false;
                        if (ob && ob->kind == OB_OBJ) {
                            const u32 ncell = field_cell(X, &ob->fields, "$name", false);
                            VeObj* ns = ncell != NONE ? str_of(X, X->cells.data[ncell]) : nullptr;
                            if (ns) {
                                char nb[128];
                                str_utf8(ns, nb, sizeof(nb));
                                hit = !strcmp(nb, cname);
                            } else if (ncell == NONE && ob->cls[0]) {
                                const u32 sc = static_cell(X, ob->cls, cname);
                                if (!stopped(X) && sc != NONE && X->cells.data[sc].k == VK_REF && X->cells.data[sc].i == v.i) hit = true;
                            }
                        }
                        if (hit) { start = c; break; }
                        continue;
                    }
                    VeVal cv = eval(X, ce);
                    if (stopped(X)) return X->unsup[0] ? F_ABORT : F_THROW;
                    VeVal sv = v;
                    if (sv.k == VK_INT && cv.k == VK_INT) {
                        const u8 bits = sv.bits ? sv.bits : 64;
                        const u64 mask = bits == 64 ? ~0ull : (1ull << bits) - 1;
                        if (((u64)sv.i & mask) == ((u64)cv.i & mask)) { start = c; break; }
                    } else if (sv.k == VK_REF && cv.k == VK_REF) {
                        if (sv.i == cv.i) { start = c; break; }
                        VeObj* a = str_of(X, sv);
                        VeObj* b = str_of(X, cv);
                        if (a && b && a->str.count == b->str.count && !memcmp(a->str.data, b->str.data, a->str.count * 2)) { start = c; break; }
                    }
                }
                if (start == NONE) start = dflt;
                if (start == NONE) return F_NORMAL;
            }
            const VeFlow f = exec_list(X, start);
            if (f == F_BREAK) return F_NORMAL;
            return f;
        }
        case N_TRY: {
            VeFlow f = F_NORMAL;
            if (seek && !contains(X, s.a, X->fr->label)) {
                // a label inside a handler: run that handler's code from the label (no exception variable)
                for (u32 h = s.first; h != NONE; h = N(X, h).next)
                    if (contains(X, N(X, h).a, X->fr->label)) return exec(X, N(X, h).a);
                return F_NORMAL;
            }
            if (s.c != NONE && !seek) {
                VeVal res[16];
                u32 nres = 0;
                for (u32 r = N(X, s.c).first; r != NONE; r = N(X, r).next) {
                    if (N(X, r).kind == N_DECL) {
                        f = exec(X, r);
                        if (f != F_NORMAL) break;
                        if (nres < 16) res[nres++] = X->cells.data[X->fr->cells + (u32)N(X, r).num];
                    } else {
                        const VeVal rv = eval(X, N(X, r).a);
                        if (stopped(X)) { f = X->unsup[0] ? F_ABORT : F_THROW; break; }
                        if (nres < 16) res[nres++] = rv;
                    }
                }
                if (f == F_NORMAL) f = exec(X, s.a);
                if (f == F_ABORT || X->unsup[0]) return F_ABORT;
                for (u32 i = nres; i-- > 0;) {
                    const VeVal rv = res[i];
                    if (rv.k != VK_REF || !rv.i) continue;
                    const VeVal prim_ex = X->exc;
                    const VeVal saved_ret = X->fr->ret;
                    const u32 saved_lbl = X->fr->label;
                    const bool had_throw = (f == F_THROW);
                    X->exc = {};
                    VeArgs cc = {};
                    cc.recv = rv;
                    cc.owner = "";
                    cc.name = "close";
                    invoke(X, cc, RVA_NONE, false, false);
                    if (X->unsup[0]) return F_ABORT;
                    if (X->exc.k) {
                        const VeVal close_ex = X->exc;
                        if (had_throw && obj(X, prim_ex)) {
                            X->exc = {};
                            VeArgs sa = {};
                            sa.recv = prim_ex;
                            sa.owner = "";
                            sa.name = "addSuppressed";
                            sa.a[0] = close_ex;
                            sa.n = 1;
                            invoke(X, sa, RVA_NONE, false, false);
                            if (X->unsup[0]) return F_ABORT;
                            X->exc = prim_ex;
                            f = F_THROW;
                        } else {
                            X->exc = close_ex;
                            f = F_THROW;
                        }
                    } else {
                        X->exc = prim_ex;
                        X->fr->ret = saved_ret;
                        X->fr->label = saved_lbl;
                    }
                }
                return run_handlers(X, n, f);
            }
            f = exec(X, s.a);
            return run_handlers(X, n, f);
        }
        default: abortf(X, "statement kind %u", s.kind); return F_ABORT;
    }
}

VeFlow run_handlers(VeCtx* X, u32 tryn, VeFlow f) {
    const VeNode s = N(X, tryn);
    if (f == F_THROW) {
        for (u32 h = s.first; h != NONE; h = N(X, h).next) {
            const VeNode hn = N(X, h);
            if (hn.kind != N_CATCH && hn.kind != N_FAULT) continue;
            bool match = hn.kind == N_FAULT || hn.first == NONE;
            VeObj* eo = obj(X, X->exc);
            for (u32 t = hn.first; t != NONE && !match; t = N(X, t).next)
                match = eo && class_is_any(X, eo->cls, type_text(X, N(X, t).type));
            if (!match) continue;
            const VeVal ex = X->exc;
            if (hn.num != NONE) X->cells.data[X->fr->cells + (u32)hn.num] = ex;
            else if (const u32 exv = local_find(X->fr->fn, "ex"); exv != NONE) X->cells.data[X->fr->cells + exv] = ex;   // `ex` in a filter
            if (hn.kind == N_CATCH && hn.op == 1) {                            // filter code in the body: __endfilter(0) rejects
                if (X->ncaught < 32) X->caught[X->ncaught++] = ex;
                X->exc = {};
                X->filtering = true;
                f = exec(X, hn.a);
                X->filtering = false;
                if (X->ncaught) --X->ncaught;
                VeObj* fo = obj(X, X->exc);
                if (f == F_THROW && fo && !strcmp(fo->cls, "$filter_reject")) { X->exc = ex; f = F_THROW; continue; }
                break;
            }
            if (hn.c != NONE) {                                    // when (cond)
                X->exc = {};
                const VeVal c = eval(X, hn.c);
                if (X->unsup[0]) return F_ABORT;
                if (X->exc.k) { X->exc = ex; continue; }
                if (!truthy(c)) { X->exc = ex; continue; }
            }
            if (hn.kind == N_FAULT) {
                X->exc = {};
                const VeFlow g = exec(X, hn.a);
                if (g != F_NORMAL) return g;
                X->exc = ex;
                break;                                             // fault: the exception goes on
            }
            X->exc = {};
            // the caught exception is also available as `ex` / through __exception() when the handler names none
            if (X->ncaught < 32) X->caught[X->ncaught++] = ex;
            f = exec(X, hn.a);
            if (X->ncaught) --X->ncaught;
            break;
        }
    }
    for (u32 h = s.first; h != NONE; h = N(X, h).next) {
        if (N(X, h).kind != N_FINALLY) continue;
        const VeVal ex = X->exc;
        const VeVal ret = X->fr->ret;
        const u32 label = X->fr->label;
        X->exc = {};
        const VeFlow g = exec(X, N(X, h).a);
        if (g != F_NORMAL) return g;                              // return / throw in finally wins
        X->exc = ex;
        X->fr->ret = ret;
        X->fr->label = label;
    }
    return f;
}

VeVal call_func(VeCtx* X, u32 f, const VeVal* args, u32 nargs, bool* ok) {
    *ok = false;
    if (X->depth > 200) { abortf(X, "call depth"); return {}; }
    if (g_ve_trace) printf("    call %s (depth %u)\n", X->l->a.funcs[f].name ? X->l->a.funcs[f].name : "?", X->depth);
    VeFunc* fn = get_func(X, f);
    if (!fn || !fn->ok) { abortf(X, "%s: %s", X->l->a.funcs[f].name ? X->l->a.funcs[f].name : "?", fn ? fn->why : "?"); return {}; }
    if (nargs != fn->nparams) { abortf(X, "%s takes %u arguments, called with %u", X->l->a.funcs[f].name, fn->nparams, nargs); return {}; }
    VeFrame fr = {};
    fr.fn = fn;
    fr.cells = X->cells.count;
    const u32 sp0 = X->sp;
    // `var_<hex>` locals in memory are the frame slots at that offset below the frame base, laid out as the names say
    // (a struct passed by address spans adjacent slots); other locals in memory get their own space below the frame
    u32 frame = 0;
    for (u32 i = 0; i < fn->locals.count; ++i) {
        const VeLocal& lc = fn->locals.data[i];
        if (local_in_memory(X, lc) && frame_slot(lc.name)) {
            const u32 off = (u32)strtoul(lc.name + 4, nullptr, 16);
            if (off > frame) frame = off;
        }
    }
    frame = (frame + 15) & ~15u;
    if (frame) {
        if (frame > 1024 * 1024 || X->sp < frame + 16 || X->sp - frame < X->mem_size - 8 * MiB) { abortf(X, "stack overflow"); return {}; }
        X->sp -= frame;
        memset(X->mem + X->sp, 0, frame);
    }
    const u32 frame_base = X->sp + frame;
    for (u32 i = 0; i < fn->locals.count; ++i) {
        const VeLocal& lc = fn->locals.data[i];
        const VeType& t = X->types.data[lc.type];
        VeVal z = !lc.type ? vint(0, 0) : t.k == TY_F32 || t.k == TY_F64 ? vfloat(0, t.k == TY_F32) : t.k == TY_REF ? vref(0)
                  : vint(0, t.bits ? t.bits : 32, t.uns);
        if (X->isa == ISA_CIL && i >= nargs) z = default_of(X, lc.type);         // structs: a zeroed object
        if (t.k == TY_V128) { z = {}; z.k = VK_V128; }
        VeVal v = i < nargs ? convert(X, args[i], lc.type) : z;
        if (local_in_memory(X, lc) && frame_slot(lc.name) && frame) {
            const u32 at_ = frame_base - (u32)strtoul(lc.name + 4, nullptr, 16);
            if (i < nargs) mem_store(X, at_, lc.type, v);
            VeVal a = vint(at_, 32, true);
            a.ptr = lc.type;
            v = a;
        } else if (local_in_memory(X, lc)) {                     // a frame slot in linear memory: the cell holds its address
            const u32 es = t.size ? t.size : 4;
            const u32 size = (lc.arr ? lc.arr : 1) * es;
            if (size > 1024 * 1024 || X->sp < size + 16 || X->sp - size - 16 < X->mem_size - 8 * MiB) { abortf(X, "stack overflow"); X->sp = sp0; return {}; }
            X->sp = (X->sp - size) & ~15u;
            memset(X->mem + X->sp, 0, size);
            if (i < nargs) mem_store(X, X->sp, lc.type, v);
            VeVal a = vint(X->sp, 32, true);
            a.ptr = lc.type;
            v = a;
        }
        cell_new(X, v);
    }
    VeFrame* saved = X->fr;
    X->fr = &fr;
    ++X->depth;
    const VeFlow fl = exec(X, fn->body);
    --X->depth;
    X->fr = saved;
    X->sp = sp0;
    if (fl == F_ABORT || X->unsup[0]) return {};
    if (fl == F_THROW) return {};
    if (fl == F_GOTO) { abortf(X, "goto out of the function"); return {}; }
    if (fl == F_BREAK || fl == F_CONTINUE) { abortf(X, "break / continue outside a loop"); return {}; }
    const VeType& rt = X->types.data[fn->ret_type];
    if (fl != F_RETURN && rt.k != TY_VOID && fn->ret_type) { abortf(X, "fell off the end of a non-void function"); return {}; }
    *ok = true;
    if (rt.k == TY_VOID) return {};
    return convert(X, fr.ret, fn->ret_type);
}

// ---- truth files ----

struct VeCase {
    char func[256];
    char args[2048];
    char result[1024];
    u32 line;
};

u32 hexval(char c) { return c >= '0' && c <= '9' ? (u32)(c - '0') : c >= 'a' && c <= 'f' ? (u32)(c - 'a' + 10) : c >= 'A' && c <= 'F' ? (u32)(c - 'A' + 10) : 0; }

// One truth value -> a VeVal (heap objects created in X).
bool parse_value(VeCtx* X, const char* s, VeVal* out) {
    const char k = s[0];
    if (!k || s[1] != ':') return false;
    const char* v = s + 2;
    switch (k) {
        case 'i': *out = vint(strtoll(v, nullptr, 10), 32, false); return true;
        case 'u': *out = vint((i64)strtoull(v, nullptr, 10), 32, true); return true;
        case 'l': *out = vint(strtoll(v, nullptr, 10), 64, false); return true;
        case 'L': *out = vint((i64)strtoull(v, nullptr, 10), 64, true); return true;
        case 'f': { const u32 b = (u32)strtoul(v, nullptr, 16); f32 f; memcpy(&f, &b, 4); *out = vfloat(f, true); return true; }
        case 'd': { const u64 b = strtoull(v, nullptr, 16); f64 d; memcpy(&d, &b, 8); *out = vfloat(d, false); return true; }
        case 'n': *out = vref(0); return true;
        case 's': {
            const size_t n = strlen(v) / 2;
            char* b = (char*)malloc(n + 1);
            if (!b) return false;
            for (size_t i = 0; i < n; ++i) b[i] = (char)(hexval(v[2 * i]) << 4 | hexval(v[2 * i + 1]));
            b[n] = 0;
            *out = vref(str_new8(X, b));          // NUL inside: not supported by the format
            free(b);
            return true;
        }
        case 'b': {
            const u32 n = (u32)(strlen(v) / 2);
            const u32 a = arr_new(X, type_parse(X, X->isa == ISA_CIL ? "unsigned char" : "signed char"), n, X->isa == ISA_CIL ? "unsigned char[]" : "signed char[]");
            for (u32 i = 0; i < n && a; ++i) X->heap.data[a].items.data[i] = vint((i64)(hexval(v[2 * i]) << 4 | hexval(v[2 * i + 1])), 8, X->isa == ISA_CIL);
            *out = vref(a);
            return a != 0;
        }
        case 'I': case 'J': {
            u32 n = 0;
            for (const char* p = v; *p; ++p) n += *p == ',';
            n += *v != 0;
            const char* tn = k == 'I' ? "int" : "__int64";
            char an[16];
            snprintf(an, sizeof(an), "%s[]", tn);
            const u32 a = arr_new(X, type_parse(X, tn), n, an);
            const char* p = v;
            for (u32 i = 0; i < n && a; ++i) {
                char* e;
                X->heap.data[a].items.data[i] = vint(strtoll(p, &e, 10), k == 'I' ? 32 : 64);
                p = *e == ',' ? e + 1 : e;
            }
            *out = vref(a);
            return a != 0;
        }
        default: return false;
    }
}

// The result as truth text (for comparison and messages).
void format_value(VeCtx* X, VeVal v, char want_kind, char* out, u32 cap) {
    switch (want_kind) {
        case 'i': snprintf(out, cap, "i:%d", (i32)(v.k == VK_INT ? v.i : 0)); return;
        case 'u': snprintf(out, cap, "u:%u", (u32)(v.k == VK_INT ? v.i : 0)); return;
        case 'l': snprintf(out, cap, "l:%lld", (long long)(v.k == VK_INT ? v.i : 0)); return;
        case 'L': snprintf(out, cap, "L:%llu", (unsigned long long)(v.k == VK_INT ? v.i : 0)); return;
        case 'f': {
            f32 f = (f32)(v.k == VK_F32 || v.k == VK_F64 ? v.d : 0);
            u32 b;
            memcpy(&b, &f, 4);
            if (f != f) b = 0x7FC00000;
            snprintf(out, cap, "f:%08X", b);
            return;
        }
        case 'd': {
            f64 d = v.k == VK_F32 || v.k == VK_F64 ? v.d : 0;
            u64 b;
            memcpy(&b, &d, 8);
            if (d != d) b = 0x7FF8000000000000ull;
            snprintf(out, cap, "d:%016llX", (unsigned long long)b);
            return;
        }
        default: break;
    }
    if (v.k == VK_VOID) { snprintf(out, cap, "void"); return; }
    VeObj* o = obj(X, v);
    if (v.k == VK_REF && !o) { snprintf(out, cap, "n:"); return; }
    if (o && (o->kind == OB_STR || o->kind == OB_SB)) {
        char u8s[700];
        const u32 un = str_utf8(o, u8s, sizeof(u8s));
        u32 n = (u32)snprintf(out, cap, "s:");
        for (u32 i = 0; i < un && n + 3 < cap; ++i) n += (u32)snprintf(out + n, cap - n, "%02X", (u8)u8s[i]);
        return;
    }
    if (o && o->kind == OB_ARR) {
        const VeType& et = X->types.data[o->elem];
        if (et.k == TY_INT && et.bits == 8) {
            u32 n = (u32)snprintf(out, cap, "b:");
            for (u32 i = 0; i < o->items.count && n + 3 < cap; ++i) n += (u32)snprintf(out + n, cap - n, "%02X", (u8)o->items.data[i].i);
            return;
        }
        if (et.k == TY_INT) {
            u32 n = (u32)snprintf(out, cap, "%c:", et.bits == 64 ? 'J' : 'I');
            for (u32 i = 0; i < o->items.count && n + 24 < cap; ++i)
                n += (u32)snprintf(out + n, cap - n, "%s%lld", i ? "," : "", (long long)(et.bits == 64 ? o->items.data[i].i : (i32)o->items.data[i].i));
            return;
        }
    }
    if (v.k == VK_INT) { snprintf(out, cap, "i:%d", (i32)v.i); return; }
    snprintf(out, cap, "<%s>", o ? o->cls : "?");
}

void reset_case(VeCtx* X) {
    for (u32 i = 0; i < X->heap.count; ++i) {
        vec_free(&X->heap.data[i].items);
        vec_free(&X->heap.data[i].str);
        vec_free(&X->heap.data[i].fields);
    }
    X->heap.count = 0;
    vec_push(&X->heap);                                          // id 0 = null
    X->cells.count = 0;
    X->statics.count = 0;
    X->inited.count = 0;
    X->interned.count = 0;
    X->steps = 0;
    X->depth = 0;
    X->exc = {};
    X->ncaught = 0;
    X->unsup[0] = 0;
    X->fr = nullptr;
    // wasm: linear memory from the image (bias: linear address 0 = image rva mem_bias)
    if (X->isa == ISA_WASM) {
        // linear memory: [0, mem_mapped) of the module is mapped at image rva mem_base (= the decompiler's bias for
        // VF_MEM constants); a fresh 64 MiB copy per case, the top 8 MiB of it the evaluator's stack
        const Image* img = &X->l->p.img;
        const WasmInfo* w = wasm_info(X->m);
        free(X->mem);
        const u64 mapped = w && w->mem_base != RVA_NONE ? w->mem_mapped : 0;
        const u32 sz = mapped + 16 * MiB > 64 * MiB ? (u32)(mapped + 16 * MiB) : 64 * MiB;
        X->mem = (u8*)calloc(1, sz);
        X->mem_size = X->mem ? sz : 0;
        if (X->mem && mapped && (u64)w->mem_base + mapped <= img->mem_size) memcpy(X->mem, img->mem + w->mem_base, (size_t)mapped);
        X->sp = X->mem_size;
    } else if (X->isa == ISA_CIL) {                              // .NET: memory for stackalloc and locals whose address is taken
        if (!X->mem) {                                           // the image mapped at 0 (RVA data), the stack at the top
            X->mem = (u8*)calloc(1, 16 * MiB);
            X->mem_size = X->mem ? 16 * MiB : 0;
            const Image* img = &X->l->p.img;
            if (X->mem) memcpy(X->mem, img->mem, img->mem_size < 8 * MiB ? img->mem_size : 8 * MiB);
        }
        X->sp = X->mem_size;
    }
}

u32 find_func(const Analysis* a, const char* name) {
    const size_t n = strlen(name);
    for (u32 i = 0; i < a->func_count; ++i) {
        const char* f = a->funcs[i].name;
        if (!f || strncmp(f, name, n)) continue;
        if (!f[n] || f[n] == '(') return i;
    }
    return NONE;
}

void ctx_free(VeCtx* X) {
    reset_case(X);
    vec_free(&X->heap);
    vec_free(&X->cells);
    vec_free(&X->statics);
    vec_free(&X->inited);
    vec_free(&X->interned);
    for (u32 i = 0; i < X->funcs.count; ++i) {
        VeFunc* fn = X->funcs.data[i];
        vec_free(&fn->toks);
        vec_free(&fn->pool);
        vec_free(&fn->text);
        vec_free(&fn->locals);
        free(fn);
    }
    vec_free(&X->funcs);
    for (u32 i = 0; i < X->structs.count; ++i) vec_free(&X->structs.data[i].fields);
    vec_free(&X->structs);
    vec_free(&X->types);
    vec_free(&X->nodes);
    free(X->mem);
    if (X->dc_ok) {
        decomp_out_free(&X->out);
        decomp_free(&X->dc);
    }
}

}  // namespace

VeStats ve_run_truth_on(const char* label, VlLoaded* l, const char* truth_path) {
    VeStats st = {};
    u64 size = 0;
    u8* text = mgfx_read(truth_path, &size);
    CHECKF(text != nullptr, "%s: truth file %s missing", label, truth_path ? truth_path : "?");
    if (!text) return st;
    VeCtx* X = (VeCtx*)calloc(1, sizeof(VeCtx));
    if (!X) { free(text); return st; }
    X->l = l;
    g_ve_trace = getenv("PG_VE_TRACE") != nullptr;
    const char* only = getenv("PG_VE_ONLY");             // debugging: only the cases of this function
    X->m = l->p.img.vm;
    X->isa = X->m ? X->m->isa : (u8)ISA_X64;
    bool core = false;                                            // .NET Core / 5+ reference assemblies win over mscorlib
    for (u32 i = 0; X->isa == ISA_CIL && i < X->m->ref_count; ++i) {
        const char* sc = vm_str(X->m, X->m->refs[i].scope);
        if (!strcmp(sc, "mscorlib")) X->netfx = true;
        if (!strcmp(sc, "System.Runtime") || !strcmp(sc, "netstandard") || !strcmp(sc, "System.Private.CoreLib")) core = true;
    }
    if (core) X->netfx = false;
    vec_push(&X->types);                                          // type 0 = none
    X->dc_ok = decomp_init(&X->dc, &l->a, nullptr);
    CHECKF(X->dc_ok, "%s: decompiler init", label);
    Vec<u32> seen = {}, shown_funcs = {};
    u32 shown = 0;
    char* save = nullptr;
    u32 line_no = 0;
    for (char* line = strtok_s((char*)text, "\n", &save); line; line = strtok_s(nullptr, "\n", &save)) {
        ++line_no;
        size_t ln = strlen(line);
        while (ln && (line[ln - 1] == '\r' || line[ln - 1] == ' ')) line[--ln] = 0;
        if (!ln || line[0] == '#') continue;
        char* bar1 = strchr(line, '|');
        char* bar2 = bar1 ? strrchr(line, '|') : nullptr;
        if (!bar1 || bar2 == bar1) { CHECKF(false, "%s: truth line %u malformed", label, line_no); continue; }
        *bar1 = 0;
        *bar2 = 0;
        const char* fname = line;
        if (only && strcmp(only, fname)) continue;
        char shown_args[512];
        snprintf(shown_args, sizeof(shown_args), "%s", bar1 + 1);
        char* args = bar1 + 1;
        const char* want = bar2 + 1;
        ++st.cases;
        const u32 f = find_func(&l->a, fname);
        bool known = false;
        for (u32 i = 0; i < seen.count; ++i) known |= seen.data[i] == f;
        if (!known) { vec_push(&seen, f); ++st.funcs; }
        if (f == NONE) { ++st.unsupported; CHECKF(false, "%s: line %u: no function %s", label, line_no, fname); continue; }
        reset_case(X);
        VeVal av[17];
        u32 na = 0;
        bool bad = false;
        // instance methods aren't in the format: static functions only
        char* asave = nullptr;
        for (char* a = strtok_s(args, ";", &asave); a && !bad; a = strtok_s(nullptr, ";", &asave)) {
            if (na >= 16 || !parse_value(X, a, &av[na++])) bad = true;
        }
        if (bad) { CHECKF(false, "%s: line %u: bad argument", label, line_no); continue; }
        bool ok = false;
        const VeVal r = call_func(X, f, av, na, &ok);
        char got[1100];
        if (X->unsup[0]) {
            ++st.unsupported;
            snprintf(got, sizeof(got), "unsupported: %s", X->unsup);
        } else if (X->exc.k) {
            VeObj* eo = obj(X, X->exc);
            snprintf(got, sizeof(got), "!%s", eo ? eo->cls : "?");
            if (!strcmp(got, "!ArithmeticException_NET")) snprintf(got, sizeof(got), "!ArithmeticException");
        } else {
            format_value(X, r, want[0] && want[1] == ':' ? want[0] : 0, got, sizeof(got));
        }
        if (!X->unsup[0] && !strcmp(got, want)) { ++st.pass; continue; }
        if (!X->unsup[0]) ++st.wrong;
        VeFunc* fn = get_func(X, f);
        bool text_shown = false;                                  // the text once per function, with its first failure
        for (u32 i = 0; i < shown_funcs.count; ++i) text_shown |= shown_funcs.data[i] == f;
        const bool first_of_func = shown < 40 && !text_shown;
        if (first_of_func) vec_push(&shown_funcs, f);
        CHECKF(false, "%s: %s(%s): want %s, got %s%s%s", label, fname, shown_args, want, got, first_of_func && fn && fn->text.count ? "\n" : "",
               first_of_func && fn && fn->text.count ? fn->text.data : "");
        if (first_of_func) ++shown;
    }
    vec_free(&seen);
    vec_free(&shown_funcs);
    ctx_free(X);
    free(X);
    free(text);
    if (g_verbose || st.pass != st.cases)
        printf("  %s: %u / %u cases pass (%u functions; %u wrong, %u unsupported)\n", label, st.pass, st.cases, st.funcs, st.wrong, st.unsupported);
    return st;
}

VeStats ve_run_truth(const char* label, const char* module_path, const char* truth_path) {
    VlLoaded l;
    VeStats st = {};
    if (vl_load(&l, module_path, label)) st = ve_run_truth_on(label, &l, truth_path);
    vl_unload(&l);
    return st;
}
