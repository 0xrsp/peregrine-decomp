// .NET CIL front end of the decompiler (docs/MANAGED.md §2.8 / §3.2 T4). The evaluation
// stack is simulated per block: values are PIR temporaries inside a block, and the stack that crosses a block boundary
// goes through LS_VAR slot locations per (depth, kind), written before the branch and read at the start of the
// successor (CIL guarantees one stack shape per join). Blocks are lifted in worklist order from the entry and the
// exception handlers (catch / filter blocks start with the exception object), so every block knows its incoming stack
// kinds. Arguments and locals are LS_VAR locations; those whose address is taken (ldarga / ldloca) become escaped stack
// slots (memory at frame offset -16 (k + 1)), so `&v` and `out` arguments keep their meaning. The object model maps
// onto the P_MCALL / P_NEW / P_FLOAD ... ops; types, names and parameter / local names come from the metadata and the
// portable PDB. Output types use C spellings for primitives and short managed names for classes.
#include "ir/vl.h"
#include "fmt/dotnet/cli_module.h"
#include "fmt/dotnet/cli_sig.h"
#include "fmt/vm/isa.h"
#include <stdio.h>
#include <string.h>

static u32 vl_cil_insn_name(const PirFunc* f, Rva insn, u8 what, char* buf, u32 cap);

namespace {

enum CilKind : u8 { CK4, CK8, CKR4, CKR8, CKREF, CKPTR, CKVT, CK_COUNT };

constexpr u32 MAX_ARGS = 256, MAX_LOCALS = 4096, MAX_STACK = 4096, MAX_SIG_DEPTH = 16;
constexpr i32 ESC_STRIDE = 16;

struct Ent {
    u32 v;
    u8 k;
};

struct VarInfo {
    u32 loc;                    // LS_VAR location (NONE when escaped)
    i32 esc;                    // escaped: frame offset, else 0
    u8 k;                       // CilKind
    const char* name;
    const char* type;           // display type text
};

struct BlkIn {
    u8 seen;                    // entry stack known
    u8 lifted;
    u32 first, count;           // CL.kinds_pool: kinds of the incoming stack
};

struct CL {
    VlBuild b;
    PirFunc* f;
    const Analysis* a;
    const Image* img;
    const CliModule* c;
    const CliMeta* m;
    const VmModule* mod;
    const Func* fn;
    u32 func, rid, vmm;
    u8 ptr;
    bool ok;
    VarInfo* vars;              // arguments then locals
    u32 nargs, nlocals;
    bool hasthis;
    Vec<Ent> stk;
    Vec<u32> slots;             // depth * CK_COUNT + kind -> location
    BlkIn* bin;
    Vec<u8> kinds_pool;
    Vec<u32> work;
    u32 nblocks;
};

u8 kind_size(const CL* L, u8 k) {
    switch (k) {
        case CK4: case CKR4: return 4;
        case CK8: case CKR8: return 8;
        default: return L->ptr;
    }
}
bool kind_float(u8 k) { return k == CKR4 || k == CKR8; }

// ---- signatures ----

bool skip_type(const u8** p, const u8* end, u32 depth);

bool skip_coded(const u8** p, const u8* end) {
    u32 x;
    return cli_uncompress(p, end, &x);
}

bool skip_type(const u8** p, const u8* end, u32 depth) {
    if (depth > MAX_SIG_DEPTH || *p >= end) return false;
    const u8 e = *(*p)++;
    u32 x;
    switch (e) {
        case 0x0F: case 0x10: case 0x1D: case 0x45: return skip_type(p, end, depth + 1);
        case 0x11: case 0x12: return skip_coded(p, end);
        case 0x13: case 0x1E: return cli_uncompress(p, end, &x);
        case 0x1F: case 0x20: return skip_coded(p, end) && skip_type(p, end, depth + 1);
        case 0x14: {                                    // ARRAY type rank nsizes sizes nlo los
            if (!skip_type(p, end, depth + 1) || !cli_uncompress(p, end, &x)) return false;
            u32 n;
            if (!cli_uncompress(p, end, &n) || n > 64) return false;
            for (u32 i = 0; i < n; ++i) if (!cli_uncompress(p, end, &x)) return false;
            if (!cli_uncompress(p, end, &n) || n > 64) return false;
            i32 y;
            for (u32 i = 0; i < n; ++i) if (!cli_uncompress_signed(p, end, &y)) return false;
            return true;
        }
        case 0x15: {                                    // GENERICINST (CLASS | VALUETYPE) type count args
            if (*p >= end) return false;
            ++*p;
            u32 n;
            if (!skip_coded(p, end) || !cli_uncompress(p, end, &n) || n > 64) return false;
            for (u32 i = 0; i < n; ++i) if (!skip_type(p, end, depth + 1)) return false;
            return true;
        }
        case 0x1B: {                                    // FNPTR method sig
            if (*p >= end) return false;
            const u8 conv = *(*p)++;
            if (conv & CLI_CC_GENERIC) if (!cli_uncompress(p, end, &x)) return false;
            u32 n;
            if (!cli_uncompress(p, end, &n) || n > 256) return false;
            for (u32 i = 0; i <= n; ++i) if (!skip_type(p, end, depth + 1)) return false;
            return true;
        }
        default: return true;
    }
}

// Type argument n of the instance being lifted / named (set_inst), null when unknown; *end = its blob's end.
const u8* inst_arg(bool method, u32 n, const u8** end);
void inst_suspend(bool on);

// Stack kind of the type at p (not advanced).
u8 type_kind(const CL* L, const u8* p, const u8* end) {
    for (u32 guard = 0; p < end && guard < 8; ++guard) {
        switch (*p) {
            case 0x13: case 0x1E: {                    // !N / !!N: the instance's type argument (List<int>::get_Item: int)
                const u8* q = p + 1;
                u32 n;
                const u8* aend = nullptr;
                const u8* a = cli_uncompress(&q, end, &n) ? inst_arg(*p == 0x1E, n, &aend) : nullptr;
                if (!a) return CKREF;
                inst_suspend(true);                     // the argument is in the caller's context
                const u8 k = type_kind(L, a, aend);
                inst_suspend(false);
                return k;
            }
            case 0x02: case 0x03: case 0x04: case 0x05: case 0x06: case 0x07: case 0x08: case 0x09: return CK4;
            case 0x0A: case 0x0B: return CK8;
            case 0x0C: return CKR4;
            case 0x0D: return CKR8;
            case 0x0F: case 0x10: case 0x18: case 0x19: case 0x1B: return CKPTR;
            case 0x11: case 0x16: return CKVT;
            case 0x15: return p + 1 < end && p[1] == 0x11 ? CKVT : CKREF;
            case 0x1F: case 0x20: {                    // modifiers: skip
                const u8* q = p + 1;
                if (!skip_coded(&q, end)) return CKREF;
                p = q;
                continue;
            }
            case 0x45: ++p; continue;                   // pinned
            default: return CKREF;
        }
    }
    (void)L;
    return CKREF;
}

// Stack kind of a type token (unbox.any / ldelem / ldobj operands): System primitives by name, enums as int32,
// other value types opaque, classes references; TypeSpecs by their signature.
u8 tok_kind(const CL* L, u32 tok) {
    const CliMeta* m = L->m;
    if (!cli_tok_valid(m, tok)) return CKREF;
    const u32 rid = cli_tok_rid(tok);
    const char *name = "", *ns = "";
    u32 base = 0;
    switch (cli_tok_table(tok)) {
        case CLT_TYPESPEC: {
            const u8* p;
            u32 n;
            return cli_blob(m, cli_cell(m, CLT_TYPESPEC, rid, 0), &p, &n) ? type_kind(L, p, p + n) : CKREF;
        }
        case CLT_TYPEREF:
            name = cli_string(m, cli_cell(m, CLT_TYPEREF, rid, 1));
            ns = cli_string(m, cli_cell(m, CLT_TYPEREF, rid, 2));
            break;
        case CLT_TYPEDEF:
            name = cli_string(m, cli_cell(m, CLT_TYPEDEF, rid, 1));
            ns = cli_string(m, cli_cell(m, CLT_TYPEDEF, rid, 2));
            base = cli_coded_token(CLC_TYPEDEFORREF, cli_cell(m, CLT_TYPEDEF, rid, 3));
            break;
        default: return CKREF;
    }
    if (!strcmp(ns, "System")) {
        static const struct { const char* n; u8 k; } prim[] = {
            { "Boolean", CK4 }, { "Char", CK4 }, { "SByte", CK4 }, { "Byte", CK4 }, { "Int16", CK4 }, { "UInt16", CK4 },
            { "Int32", CK4 }, { "UInt32", CK4 }, { "Int64", CK8 }, { "UInt64", CK8 }, { "Single", CKR4 }, { "Double", CKR8 },
            { "IntPtr", CKPTR }, { "UIntPtr", CKPTR },
        };
        for (const auto& x : prim)
            if (!strcmp(name, x.n)) return x.k;
    }
    if (base && (cli_tok_table(base) == CLT_TYPEREF || cli_tok_table(base) == CLT_TYPEDEF)) {
        const u8 bt = cli_tok_table(base);
        const char* bn = cli_string(m, cli_cell(m, bt, cli_tok_rid(base), 1));
        const char* bns = cli_string(m, cli_cell(m, bt, cli_tok_rid(base), 2));
        if (!strcmp(bns, "System") && !strcmp(bn, "Enum")) return CK4;
        if (!strcmp(bns, "System") && !strcmp(bn, "ValueType")) return CKVT;
    }
    return CKREF;
}

// Short display name of a TypeDef / TypeRef row's name: "List`1" -> "List".
void short_type_name(char* buf, u32 cap, const char* name) {
    u32 n = 0;
    for (const char* q = name; *q && *q != '`' && n + 1 < cap; ++q) buf[n++] = *q;
    buf[n] = 0;
}

void type_tok_name(const CliMeta* m, u32 tok, char* buf, u32 cap, u32 depth);

// Generic context for !N / !!N names (the type / method whose code is being lifted or named); thread-local because
// decompilations may run on several threads.
thread_local u32 t_gen_type, t_gen_method;

// Instantiation of the member being named (a call of `List<int>::Add`, `Volatile.Read<object>`): !N / !!N print as the
// N-th type argument of the parent TypeSpec / the MethodSpec instead of a placeholder.
struct GenInst {
    const u8* targs[16];
    const u8* tend;
    u32 tn;
    const u8* margs[16];
    const u8* mend;
    u32 mn;
};
thread_local GenInst t_inst;
thread_local GenInst t_inst_saved;
thread_local bool t_placeholder;   // type_text printed a T0 / M0 it could not resolve

struct SaveGenCtx {
    u32 gt, gm;
    GenInst inst;
    bool ph;
    SaveGenCtx() : gt(t_gen_type), gm(t_gen_method), inst(t_inst), ph(t_placeholder) {}
    ~SaveGenCtx() { t_gen_type = gt; t_gen_method = gm; t_inst = inst; t_placeholder = ph; }
};

// True when `tok` is a TypeSpec wrapping an unresolved generic type/method parameter (!N / !!N).
bool is_generic_var_tok(const CliMeta* m, u32 tok) {
    if (cli_tok_table(tok) != CLT_TYPESPEC || !cli_tok_valid(m, tok)) return false;
    const u8* p = nullptr;
    u32 n = 0;
    if (!cli_blob(m, cli_cell(m, CLT_TYPESPEC, cli_tok_rid(tok), 0), &p, &n)) return false;
    const u8* const end = p + n;
    for (u32 guard = 0; p < end && guard < 8; ++guard) {
        if (*p == 0x13 || *p == 0x1E) return true;
        if (*p == 0x45) { ++p; continue; }
        if (*p == 0x1F || *p == 0x20) {
            ++p;
            if (!skip_coded(&p, end)) return false;
            continue;
        }
        return false;
    }
    return false;
}

const u8* inst_arg(bool method, u32 n, const u8** end) {
    if (method ? n >= t_inst.mn : n >= t_inst.tn) return nullptr;
    *end = method ? t_inst.mend : t_inst.tend;
    return method ? t_inst.margs[n] : t_inst.targs[n];
}

void inst_suspend(bool on) {
    if (on) { t_inst_saved = t_inst; t_inst = {}; }
    else t_inst = t_inst_saved;
}

bool skip_type(const u8** p, const u8* end, u32 depth);

// Type arguments of a GENERICINST type blob (0x15 kind type count args...) or a MethodSpec instantiation (0x0A count
// args...): pointers to each argument.
u32 inst_args(const u8* p, const u8* end, const u8** args, u32 cap) {
    if (p >= end) return 0;
    if (*p == 0x15) {
        p += 2;                                         // GENERICINST, CLASS / VALUETYPE
        u32 coded;
        if (!cli_uncompress(&p, end, &coded)) return 0;
    } else if (*p == 0x0A) {
        ++p;
    } else {
        return 0;
    }
    u32 n;
    if (!cli_uncompress(&p, end, &n) || n > cap) return 0;
    for (u32 i = 0; i < n; ++i) {
        args[i] = p;
        if (!skip_type(&p, end, 0)) return 0;
    }
    return n;
}

// The instantiation context of member token `tok` (MemberRef with a TypeSpec parent, MethodSpec), as written.
void set_inst(const CliMeta* m, u32 tok) {
    t_inst = {};
    const u8* p;
    u32 n;
    if (cli_tok_table(tok) == CLT_METHODSPEC && cli_tok_valid(m, tok)) {
        if (cli_blob(m, cli_cell(m, CLT_METHODSPEC, cli_tok_rid(tok), 1), &p, &n)) { t_inst.mend = p + n; t_inst.mn = inst_args(p, p + n, t_inst.margs, 16); }
        tok = cli_coded_token(CLC_METHODDEFORREF, cli_cell(m, CLT_METHODSPEC, cli_tok_rid(tok), 0));
    }
    if (cli_tok_table(tok) != CLT_MEMBERREF || !cli_tok_valid(m, tok)) return;
    const u32 parent = cli_coded_token(CLC_MEMBERREFPARENT, cli_cell(m, CLT_MEMBERREF, cli_tok_rid(tok), 0));
    if (cli_tok_table(parent) != CLT_TYPESPEC || !cli_tok_valid(m, parent)) return;
    if (cli_blob(m, cli_cell(m, CLT_TYPESPEC, cli_tok_rid(parent), 0), &p, &n)) { t_inst.tend = p + n; t_inst.tn = inst_args(p, p + n, t_inst.targs, 16); }
}

// Name of generic parameter `number` of a TypeDef / MethodDef token (GenericParam rows, sorted by owner), null.
const char* generic_name(const CliMeta* m, u32 owner_tok, u32 number) {
    const u32 coded = cli_coded_value(CLC_TYPEORMETHODDEF, owner_tok);
    if (coded == 0xFFFFFFFFu) return nullptr;
    const u32 rows = cli_rows(m, CLT_GENERICPARAM);
    for (u32 r = cli_find_first(m, CLT_GENERICPARAM, 2, coded); r && r <= rows && cli_cell(m, CLT_GENERICPARAM, r, 2) == coded; ++r)
        if (cli_cell(m, CLT_GENERICPARAM, r, 0) == number) {
            const char* s = cli_string(m, cli_cell(m, CLT_GENERICPARAM, r, 3));
            return s[0] ? s : nullptr;
        }
    return nullptr;
}

// Display text of the type at *p (advanced): C# spellings for primitives, short managed names otherwise.
bool type_text(const CliMeta* m, const u8** p, const u8* end, CliOut* o, u32 depth) {
    if (depth > MAX_SIG_DEPTH || *p >= end) return false;
    const u8 e = *(*p)++;
    static const char* const prim[] = { nullptr, "void", "bool", "char", "sbyte", "byte", "short",
                                         "ushort", "int", "uint", "long", "ulong", "float",
                                         "double", "string" };
    if (e >= 0x01 && e <= 0x0E) { cli_put(o, prim[e]); return true; }
    u32 x;
    switch (e) {
        case 0x18: cli_put(o, "nint"); return true;
        case 0x19: cli_put(o, "nuint"); return true;
        case 0x1C: cli_put(o, "object"); return true;
        case 0x16: cli_put(o, "TypedReference"); return true;
        case 0x0F: if (!type_text(m, p, end, o, depth + 1)) return false; cli_put(o, " *"); return true;
        case 0x10: cli_put(o, "ref "); return type_text(m, p, end, o, depth + 1);
        case 0x1D: if (!type_text(m, p, end, o, depth + 1)) return false; cli_put(o, "[]"); return true;
        case 0x45: return type_text(m, p, end, o, depth + 1);
        case 0x1F: case 0x20: return skip_coded(p, end) && type_text(m, p, end, o, depth + 1);
        case 0x11: case 0x12: {
            if (!cli_uncompress(p, end, &x)) return false;
            char nb[96];
            type_tok_name(m, cli_coded_token(CLC_TYPEDEFORREF, x), nb, sizeof(nb), depth + 1);
            cli_put(o, nb);
            return true;
        }
        case 0x13: case 0x1E: {
            if (!cli_uncompress(p, end, &x)) return false;
            // an argument of the instance being named, in the caller's own generic context
            const bool tv = e == 0x13;
            if (tv ? x < t_inst.tn : x < t_inst.mn) {
                const GenInst saved = t_inst;
                const u8* q = tv ? saved.targs[x] : saved.margs[x];
                t_inst = {};
                const bool ok = type_text(m, &q, tv ? saved.tend : saved.mend, o, depth + 1);
                t_inst = saved;
                return ok;
            }
            // the generic parameter's name in the current context (the method being decompiled / named), else T0 / M0
            const u32 owner = e == 0x13 ? (t_gen_type ? cli_tok(CLT_TYPEDEF, t_gen_type) : 0) : (t_gen_method ? cli_tok(CLT_METHODDEF, t_gen_method) : 0);
            const char* gn = owner ? generic_name(m, owner, x) : nullptr;
            if (gn) cli_put(o, gn);
            else { cli_putf(o, "%s%u", e == 0x13 ? "T" : "M", x); t_placeholder = true; }
            return true;
        }
        case 0x14: {
            const u8* q = *p;
            if (!type_text(m, &q, end, o, depth + 1)) return false;
            *p = q;
            u32 rank = 0;
            if (!cli_uncompress(p, end, &rank) || rank > 32) return false;
            u32 n;
            if (!cli_uncompress(p, end, &n) || n > 64) return false;
            for (u32 i = 0; i < n; ++i) if (!cli_uncompress(p, end, &x)) return false;
            if (!cli_uncompress(p, end, &n) || n > 64) return false;
            i32 y;
            for (u32 i = 0; i < n; ++i) if (!cli_uncompress_signed(p, end, &y)) return false;
            cli_put(o, "[");
            for (u32 i = 1; i < rank; ++i) cli_put(o, ",");
            cli_put(o, "]");
            return true;
        }
        case 0x15: {
            if (*p >= end) return false;
            ++*p;
            if (!cli_uncompress(p, end, &x)) return false;
            char nb[96];
            type_tok_name(m, cli_coded_token(CLC_TYPEDEFORREF, x), nb, sizeof(nb), depth + 1);
            cli_put(o, nb);
            u32 n;
            if (!cli_uncompress(p, end, &n) || n > 64) return false;
            cli_put(o, "<");
            for (u32 i = 0; i < n; ++i) {
                if (i) cli_put(o, ", ");
                if (!type_text(m, p, end, o, depth + 1)) return false;
            }
            cli_put(o, ">");
            return true;
        }
        case 0x1B: cli_put(o, "void *"); --*p; return skip_type(p, end, depth);      // function pointer
        default: cli_put(o, "?"); return true;
    }
}

// Short name of a TypeDef / TypeRef / TypeSpec token.
// C# spelling of a System primitive type name ("Int32" -> "int"), null for others.
const char* system_prim(const char* ns, const char* name) {
    if (strcmp(ns, "System")) return nullptr;
    static const struct { const char* n; const char* c; } k[] = {
        { "Boolean", "bool" }, { "Char", "char" }, { "SByte", "sbyte" }, { "Byte", "byte" },
        { "Int16", "short" }, { "UInt16", "ushort" }, { "Int32", "int" }, { "UInt32", "uint" },
        { "Int64", "long" }, { "UInt64", "ulong" }, { "Single", "float" }, { "Double", "double" },
        { "String", "string" }, { "Object", "object" }, { "IntPtr", "nint" }, { "UIntPtr", "nuint" }, { "Void", "void" },
    };
    for (const auto& x : k)
        if (!strcmp(name, x.n)) return x.c;
    return nullptr;
}

void type_tok_name(const CliMeta* m, u32 tok, char* buf, u32 cap, u32 depth) {
    buf[0] = 0;
    if (!cli_tok_valid(m, tok) || depth > MAX_SIG_DEPTH) { snprintf(buf, cap, "?"); return; }
    const u32 rid = cli_tok_rid(tok);
    const u8 tt = cli_tok_table(tok);
    if (tt == CLT_TYPEDEF || tt == CLT_TYPEREF)
        if (const char* c = system_prim(cli_string(m, cli_cell(m, tt, rid, 2)), cli_string(m, cli_cell(m, tt, rid, 1)))) {
            snprintf(buf, cap, "%s", c);
            return;
        }
    switch (tt) {
        case CLT_TYPEDEF: short_type_name(buf, cap, cli_string(m, cli_cell(m, CLT_TYPEDEF, rid, 1))); return;
        case CLT_TYPEREF: short_type_name(buf, cap, cli_string(m, cli_cell(m, CLT_TYPEREF, rid, 1))); return;
        case CLT_TYPESPEC: {
            const u8* p;
            u32 n;
            if (!cli_blob(m, cli_cell(m, CLT_TYPESPEC, rid, 0), &p, &n)) { snprintf(buf, cap, "?"); return; }
            CliOut o = cli_out(buf, cap);
            type_text(m, &p, p + n, &o, depth + 1);
            return;
        }
        default: snprintf(buf, cap, "?"); return;
    }
}

// Method signature of a MethodDef / MemberRef / MethodSpec token.
bool method_sig(const CliMeta* m, u32 tok, CliMethodSig* s) {
    u32 blob = 0;
    const u32 rid = cli_tok_rid(tok);
    switch (cli_tok_table(tok)) {
        case CLT_METHODDEF: blob = cli_cell(m, CLT_METHODDEF, rid, 4); break;
        case CLT_MEMBERREF: blob = cli_cell(m, CLT_MEMBERREF, rid, 2); break;
        case CLT_METHODSPEC: {
            const u32 meth = cli_coded_token(CLC_METHODDEFORREF, cli_cell(m, CLT_METHODSPEC, rid, 0));
            return cli_tok_table(meth) != CLT_METHODSPEC && method_sig(m, meth, s);
        }
        default: return false;
    }
    const u8* p;
    u32 n;
    return cli_blob(m, blob, &p, &n) && cli_method_sig(p, n, s);
}

// Field signature type of a Field / MemberRef token: pointer to its type (after 0x06), false when malformed.
bool field_sig(const CliMeta* m, u32 tok, const u8** p, const u8** end) {
    u32 blob = 0;
    const u32 rid = cli_tok_rid(tok);
    if (cli_tok_table(tok) == CLT_FIELD) blob = cli_cell(m, CLT_FIELD, rid, 2);
    else if (cli_tok_table(tok) == CLT_MEMBERREF) blob = cli_cell(m, CLT_MEMBERREF, rid, 2);
    else return false;
    u32 n;
    if (!cli_blob(m, blob, p, &n) || !n || **p != 0x06) return false;
    *end = *p + n;
    ++*p;
    return true;
}

// ---- stack ----

void push(CL* L, u32 v, u8 k) {
    if (L->stk.count >= MAX_STACK) { L->ok = false; return; }
    if (kind_float(k) && v != NONE) L->f->vals.data[v].vf |= VF_FLOAT;
    vec_push(&L->stk, Ent{ v, k });
}

Ent pop_ent(CL* L) {
    if (L->stk.count) return L->stk.data[--L->stk.count];
    return Ent{ vb_const(&L->b, 0, 4), CK4 };
}

u32 pop(CL* L) { return pop_ent(L).v; }

// Pops a value converted to kind k's size.
u32 pop_as(CL* L, u8 k) {
    const Ent e = pop_ent(L);
    const u8 want = kind_size(L, k);
    if (L->f->vals.data[e.v].size == want) return e.v;
    return vb_resize(&L->b, e.v, want, e.k == CK4);
}

// One location per stack depth and kind; references, pointers and value types share one (a join may see a value-type
// local on one path and a `newobj` of it on the other).
u32 slot_loc(CL* L, u32 depth, u8 k) {
    if (k == CKVT || k == CKPTR) k = CKREF;
    const u32 key = depth * CK_COUNT + k;
    while (L->slots.count <= key) vec_push(&L->slots, NONE);
    if (L->slots.data[key] == NONE)
        L->slots.data[key] = pir_loc(L->f, LS_VAR, 0, kind_size(L, k), (i32)(L->nargs + L->nlocals + key));
    return L->slots.data[key];
}

// The stack crossing a block boundary: into the slot locations.
void spill_all(CL* L) {
    for (u32 i = 0; i < L->stk.count; ++i) {
        const Ent e = L->stk.data[i];
        const u32 loc = slot_loc(L, i, e.k);
        vb_copy_to(&L->b, L->f->locs.data[loc].val, vb_resize(&L->b, e.v, kind_size(L, e.k), false));
    }
}

// ---- variables ----

u32 var_read(CL* L, u32 i) {
    const VarInfo& v = L->vars[i];
    if (v.esc) {
        const u32 a = pir_stack_const(L->f, v.esc, L->ptr);
        const u32 r = vb_tmp(&L->b, P_LOAD, kind_size(L, v.k), 2, a, L->b.mem);
        if (kind_float(v.k)) L->f->vals.data[r].vf |= VF_FLOAT;
        return r;
    }
    return vb_read(&L->b, v.loc);
}

void var_write(CL* L, u32 i, u32 val) {
    const VarInfo& v = L->vars[i];
    const u32 x = vb_resize(&L->b, val, kind_size(L, v.k), false);
    if (v.esc) {
        const u32 s[3] = { pir_stack_const(L->f, v.esc, L->ptr), x, L->b.mem };
        vb_place(&L->b, pir_op(L->f, P_STORE, kind_size(L, v.k), L->b.mem, s, 3));
        return;
    }
    vb_copy_to(&L->b, L->f->locs.data[v.loc].val, x);
}

// ---- instruction operands ----

struct CilIns {
    u16 op;
    u32 len;
    u32 tok;                    // token / u32 operand
    u64 imm;                    // i8 / r8 / i4 values
    i32 br;                     // branch offset
    u32 var;                    // local / arg index
};

// Decodes the opcode and operand at p (avail bytes). False when truncated.
bool cil_decode(const u8* p, u32 avail, CilIns* in) {
    *in = {};
    if (!avail) return false;
    u32 n = 1;
    u16 op = p[0];
    if (op == 0xFE) {
        if (avail < 2) return false;
        op = 0x100 | p[1];
        n = 2;
    }
    in->op = op;
    auto need = [&](u32 k) { return n + k <= avail; };
    auto rd32 = [&](u32 at) { u32 v; memcpy(&v, p + at, 4); return v; };
    u32 osz = 0;
    if (op < 0x100) {
        const u8 b = (u8)op;
        if ((b >= 0x0E && b <= 0x13) || b == 0x1F || (b >= 0x2B && b <= 0x37) || b == 0xDE) osz = 1;
        else if (b == 0x20 || (b >= 0x27 && b <= 0x29) || (b >= 0x38 && b <= 0x44) || (b >= 0x6F && b <= 0x75) || b == 0x79 ||
                 (b >= 0x7B && b <= 0x81) || b == 0x8C || b == 0x8D || b == 0x8F || (b >= 0xA3 && b <= 0xA5) || b == 0xC2 ||
                 b == 0xC6 || b == 0xD0 || b == 0xDD || b == 0x22)
            osz = 4;
        else if (b == 0x21 || b == 0x23) osz = 8;
        else if (b == 0x45) {
            if (!need(4)) return false;
            const u32 cnt = rd32(n);
            if (cnt > 0x10000 || !need(4 + cnt * 4)) return false;
            in->tok = cnt;
            in->len = n + 4 + cnt * 4;
            return true;
        }
    } else {
        const u8 b = (u8)op;
        if (b == 0x06 || b == 0x07 || b == 0x15 || b == 0x16 || b == 0x1C) osz = 4;
        else if (b >= 0x09 && b <= 0x0E) osz = 2;
        else if (b == 0x12 || b == 0x19) osz = 1;
    }
    if (!need(osz)) return false;
    in->len = n + osz;
    if (osz == 1) {
        in->var = p[n];
        in->br = (i8)p[n];
        in->imm = (u64)(i64)(i8)p[n];
    } else if (osz == 2) {
        in->var = (u32)(p[n] | p[n + 1] << 8);
    } else if (osz == 4) {
        in->tok = rd32(n);
        in->br = (i32)in->tok;
        in->imm = (u64)(i64)(i32)in->tok;
    } else if (osz == 8) {
        memcpy(&in->imm, p + n, 8);
    }
    return true;
}

// ---- object ops ----

u32 tok_const(CL* L, u32 tok) {
    const Rva a = cli_token_addr(L->c, tok);
    return vb_const_flag(&L->b, a != RVA_NONE ? L->img->base + a : 0, L->ptr, a != RVA_NONE ? VF_RVA : 0);
}

// A virtual method (MethodDef flag 0x40) as the target of `tok`; members of other assemblies: any instance method but a
// constructor (their flags aren't known; a non-virtual `call` of one on `this` prints the same as base.).
bool is_virtual_target(const CL* L, u32 tok) {
    if (cli_tok_table(tok) == CLT_METHODSPEC) tok = cli_coded_token(CLC_METHODDEFORREF, cli_cell(L->m, CLT_METHODSPEC, cli_tok_rid(tok), 0));
    if (!cli_tok_valid(L->m, tok)) return false;
    if (cli_tok_table(tok) == CLT_METHODDEF) return (cli_cell(L->m, CLT_METHODDEF, cli_tok_rid(tok), 2) & 0x40) != 0;
    if (cli_tok_table(tok) == CLT_MEMBERREF) return cli_string(L->m, cli_cell(L->m, CLT_MEMBERREF, cli_tok_rid(tok), 1))[0] != '.';
    return false;
}

// call / callvirt / newobj / jmp of token `tok`.
void lift_call(CL* L, u16 op, u32 tok) {
    CliMethodSig s;
    if (!method_sig(L->m, tok, &s)) { pir_warn(L->f, "bad method signature %08X", tok); L->ok = false; return; }
    set_inst(L->m, tok);                                // kinds of !N / !!N from the instance's type arguments
    struct ClearInst { ~ClearInst() { t_inst = {}; } } clear_inst;
    const bool hasthis = (s.conv & CLI_CC_HASTHIS) && !(s.conv & CLI_CC_EXPLICITTHIS);
    const u32 np = s.param_count < 60 ? s.param_count : 60;
    u32 args[64];
    // parameter kinds (sizes for the popped values)
    u8 pk[64];
    const u8* p = s.ret;
    const u8 rk = type_kind(L, p, s.end);
    const bool rvoid = p < s.end && *p == 0x01;
    if (!skip_type(&p, s.end, 0)) { L->ok = false; return; }
    for (u32 i = 0; i < np; ++i) {
        if (p < s.end && *p == 0x41) ++p;               // vararg sentinel
        pk[i] = type_kind(L, p, s.end);
        if (!skip_type(&p, s.end, 0)) { L->ok = false; return; }
    }
    const bool is_new = op == 0x73;
    const u32 nthis = hasthis && !is_new ? 1 : 0;
    for (u32 i = np; i-- > 0;) args[nthis + i] = pop_as(L, pk[i]);
    if (nthis) args[0] = pop_as(L, CKREF);
    const u32 target = tok_const(L, tok);
    PirFunc* f = L->f;
    // System.Threading.Monitor::Enter / Exit -> P_MONITOR
    if (!is_new && cli_tok_table(tok) == CLT_MEMBERREF && np >= 1) {
        const char* name = cli_string(L->m, cli_cell(L->m, CLT_MEMBERREF, cli_tok_rid(tok), 1));
        const u32 cls = cli_coded_token(CLC_MEMBERREFPARENT, cli_cell(L->m, CLT_MEMBERREF, cli_tok_rid(tok), 0));
        if (cli_tok_table(cls) == CLT_TYPEREF && !strcmp(cli_string(L->m, cli_cell(L->m, CLT_TYPEREF, cli_tok_rid(cls), 1)), "Monitor") &&
            !strcmp(cli_string(L->m, cli_cell(L->m, CLT_TYPEREF, cli_tok_rid(cls), 2)), "System.Threading") &&
            (!strcmp(name, "Enter") || !strcmp(name, "Exit"))) {
            const bool is_exit = name[1] == 'x';
            if (!is_exit && np >= 2) {
                const u32 ms[3] = { args[0], args[1], L->b.mem };
                const u32 o = vb_place(&L->b, pir_op(f, P_MONITOR, 0, L->b.mem, ms, 3));
                if (o != NONE) f->ops.data[o].aux = 0;
            } else {
                const u32 ms[2] = { args[0], L->b.mem };
                const u32 o = vb_place(&L->b, pir_op(f, P_MONITOR, 0, L->b.mem, ms, 2));
                if (o != NONE) f->ops.data[o].aux = is_exit ? 1 : 0;
            }
            return;
        }
    }
    u32 a[66];
    u32 n = 0;
    a[n++] = target;
    a[n++] = L->b.mem;
    for (u32 i = 0; i < nthis + np; ++i) a[n++] = args[i];
    const u32 call = vb_place(&L->b, pir_op(f, is_new ? P_NEW : P_MCALL, 0, L->b.mem, a, n));
    if (call == NONE) { L->ok = false; return; }
    f->ops.data[call].aux = is_new ? (u8)VNEW_OBJECT : op == 0x6F ? (u8)VCK_VIRTUAL : hasthis ? (u8)VCK_INSTANCE : (u8)VCK_STATIC;
    // `call` (not callvirt) of a virtual method on `this`: base.Method(), not a virtual call
    if (op == 0x28 && nthis && L->hasthis && !L->vars[0].esc && is_virtual_target(L, tok)) {
        const PirOp* d = pir_def(f, args[0]);
        if (d && d->kind == P_COPY && d->src[0] == f->locs.data[L->vars[0].loc].val) f->ops.data[call].aux = VCK_SPECIAL;
    }
    if (is_new) {
        push(L, vb_tmp_aux(&L->b, P_CALLOUT, L->ptr, CO_INT, 0, 1, L->b.mem), CKREF);
        return;
    }
    if (op == 0x27) {                                   // jmp: tail call with the same arguments
        vb_ret(&L->b, NONE);
        return;
    }
    if (!rvoid) push(L, vb_tmp_aux(&L->b, P_CALLOUT, kind_size(L, rk), kind_float(rk) ? CO_FLOAT : CO_INT, 0, 1, L->b.mem), rk);
}

void lift_field(CL* L, u16 op, u32 tok) {
    const u8* p;
    const u8* end;
    u8 k = CK4;
    set_inst(L->m, tok);                                // a field of a generic instance: its type argument's kind
    if (field_sig(L->m, tok, &p, &end)) k = type_kind(L, p, end);
    t_inst = {};
    const bool st = op == 0x7E || op == 0x7F || op == 0x80;
    const bool addr = op == 0x7C || op == 0x7F;
    PirFunc* f = L->f;
    const u32 id = tok_const(L, tok);
    if (op == 0x7D || op == 0x80) {                     // stfld / stsfld
        const u32 v = pop_as(L, k);
        const u32 obj = st ? NONE : pop_as(L, CKREF);
        const u32 s[4] = { id, obj, v, L->b.mem };
        const u32 o = vb_place(&L->b, pir_op(f, P_FSTORE, kind_size(L, k), L->b.mem, s, 4));
        if (o != NONE) f->ops.data[o].aux = st ? VFA_STATIC : VFA_INSTANCE;
        return;
    }
    const u32 obj = st ? NONE : pop_as(L, CKREF);
    const u8 rk = addr ? CKPTR : k;
    const u32 r = vb_tmp_aux(&L->b, P_FLOAD, kind_size(L, rk), (u8)((st ? VFA_STATIC : VFA_INSTANCE) | (addr ? VFA_ADDR : 0)), 0, 3, id, obj, L->b.mem);
    push(L, r, rk);
}

// ldelem.* / stelem.*: (element size, kind, signed)
void lift_array(CL* L, u16 op, u32 tok) {
    struct E { u8 size, k, sign; };
    PirFunc* f = L->f;
    auto elem_of_tok = [&](u32 t) -> u8 { return tok_kind(L, t); };
    if (op == 0x8E) {                                   // ldlen
        const u32 arr = pop_as(L, CKREF);
        push(L, vb_tmp(&L->b, P_ALEN, L->ptr, 1, arr), CKPTR);
        return;
    }
    if (op == 0x8F) {                                   // ldelema T
        const u32 idx = pop(L), arr = pop_as(L, CKREF);
        push(L, vb_tmp_aux(&L->b, P_ALOAD, L->ptr, VFA_ADDR, 0, 3, arr, idx, L->b.mem), CKPTR);
        return;
    }
    E e = { 4, CK4, 1 };
    bool store = false;
    switch (op) {
        case 0x90: e = { 1, CK4, 1 }; break;
        case 0x91: e = { 1, CK4, 0 }; break;
        case 0x92: e = { 2, CK4, 1 }; break;
        case 0x93: e = { 2, CK4, 0 }; break;
        case 0x94: e = { 4, CK4, 1 }; break;
        case 0x95: e = { 4, CK4, 0 }; break;
        case 0x96: e = { 8, CK8, 1 }; break;
        case 0x97: e = { L->ptr, CKPTR, 1 }; break;
        case 0x98: e = { 4, CKR4, 0 }; break;
        case 0x99: e = { 8, CKR8, 0 }; break;
        case 0x9A: e = { L->ptr, CKREF, 0 }; break;
        case 0xA3: { const u8 k = elem_of_tok(tok); e = { kind_size(L, k), k, 1 }; break; }
        case 0x9B: e = { L->ptr, CKPTR, 0 }; store = true; break;
        case 0x9C: e = { 1, CK4, 0 }; store = true; break;
        case 0x9D: e = { 2, CK4, 0 }; store = true; break;
        case 0x9E: e = { 4, CK4, 0 }; store = true; break;
        case 0x9F: e = { 8, CK8, 0 }; store = true; break;
        case 0xA0: e = { 4, CKR4, 0 }; store = true; break;
        case 0xA1: e = { 8, CKR8, 0 }; store = true; break;
        case 0xA2: e = { L->ptr, CKREF, 0 }; store = true; break;
        case 0xA4: { const u8 k = elem_of_tok(tok); e = { kind_size(L, k), k, 0 }; store = true; break; }
        default: break;
    }
    if (store) {
        const Ent ve = pop_ent(L);
        const u32 idx = pop(L), arr = pop_as(L, CKREF);
        const u32 v = vb_resize(&L->b, ve.v, e.size, false);
        const u32 s[4] = { arr, idx, v, L->b.mem };
        vb_place(&L->b, pir_op(f, P_ASTORE, e.size, L->b.mem, s, 4));
        return;
    }
    const u32 idx = pop(L), arr = pop_as(L, CKREF);
    u32 r = vb_tmp(&L->b, P_ALOAD, e.size, 3, arr, idx, L->b.mem);
    if (e.size < kind_size(L, e.k)) r = vb_resize(&L->b, r, kind_size(L, e.k), e.sign != 0);
    push(L, r, e.k);
}

// ldind.* / stind.*
void lift_ind(CL* L, u16 op) {
    struct E { u8 size, k, sign; };
    static const E ld[] = { { 1, CK4, 1 }, { 1, CK4, 0 }, { 2, CK4, 1 }, { 2, CK4, 0 }, { 4, CK4, 1 }, { 4, CK4, 0 },
                            { 8, CK8, 1 }, { 0, CKPTR, 0 }, { 4, CKR4, 0 }, { 8, CKR8, 0 }, { 0, CKREF, 0 } };   // 0x46..0x50
    if (op >= 0x46 && op <= 0x50) {
        E e = ld[op - 0x46];
        if (!e.size) e.size = L->ptr;
        const u32 addr = pop_as(L, CKPTR);
        u32 r = vb_tmp(&L->b, P_LOAD, e.size, 2, addr, L->b.mem);
        if (e.size < kind_size(L, e.k)) r = vb_resize(&L->b, r, kind_size(L, e.k), e.sign != 0);
        push(L, r, e.k);
        return;
    }
    u8 size = L->ptr;
    switch (op) {
        case 0x52: size = 1; break;
        case 0x53: size = 2; break;
        case 0x54: case 0x56: size = 4; break;
        case 0x55: case 0x57: size = 8; break;
        default: break;                                 // stind.ref (0x51), stind.i (0xDF)
    }
    const u32 v = pop(L), addr = pop_as(L, CKPTR);
    const u32 s[3] = { addr, vb_resize(&L->b, v, size, false), L->b.mem };
    vb_place(&L->b, pir_op(L->f, P_STORE, size, L->b.mem, s, 3));
}

void binop(CL* L, u16 ik, u16 fk) {
    const Ent b = pop_ent(L), a = pop_ent(L);
    u8 k = a.k;
    if (kind_float(a.k) || kind_float(b.k)) k = a.k == CKR8 || b.k == CKR8 ? CKR8 : CKR4;
    else if (a.k == CK8 || b.k == CK8) k = CK8;
    else if (a.k == CKPTR || b.k == CKPTR || a.k == CKREF || b.k == CKREF) k = CKPTR;
    const u8 sz = kind_size(L, k);
    const u32 x = vb_resize(&L->b, a.v, sz, a.k == CK4), y = vb_resize(&L->b, b.v, sz, b.k == CK4);
    if (kind_float(k)) {
        if (!fk) {
            const u32 args[2] = { x, y };
            push(L, vb_intrin(&L->b, k == CKR4 ? "fmodf" : "fmod", sz, args, 2, false), k);
            return;
        }
        push(L, vb_tmp(&L->b, fk, sz, 2, x, y), k);
        return;
    }
    const u32 r = vb_tmp(&L->b, ik, sz, 2, x, y);
    // integer division by zero (or MIN / -1) throws: the op stays even when its result is unused
    if (ik == P_SDIV || ik == P_UDIV || ik == P_SREM || ik == P_UREM) {
        const PirVal& dv = L->f->vals.data[y];
        const u64 c = dv.c & pir_mask(sz);
        const bool safe = dv.kind == V_CONST && c && !((ik == P_SDIV || ik == P_SREM) && c == pir_mask(sz));
        if (!safe && L->f->vals.data[r].def != NONE) L->f->ops.data[L->f->vals.data[r].def].flags |= OPF_SIDE;
    }
    push(L, r, k);
}

void shift(CL* L, u16 kind) {
    const u32 cnt = pop(L);
    const Ent a = pop_ent(L);
    push(L, vb_tmp(&L->b, kind, kind_size(L, a.k), 2, a.v, vb_resize(&L->b, cnt, kind_size(L, a.k), false)), a.k);
}

// Comparison of the two top values: 1-byte boolean (float compares through FLT / FLE / FEQ).
u32 compare(CL* L, u16 icmp, bool unord_or_unsigned) {
    const Ent b = pop_ent(L), a = pop_ent(L);
    const bool fl = kind_float(a.k) || kind_float(b.k);
    const u8 sz = fl ? (a.k == CKR8 || b.k == CKR8 ? 8 : 4)
                     : (a.k == CK8 || b.k == CK8 ? 8 : (a.k == CK4 && b.k == CK4 ? 4 : L->ptr));
    const u32 x = vb_resize(&L->b, a.v, sz, a.k == CK4 && !unord_or_unsigned), y = vb_resize(&L->b, b.v, sz, b.k == CK4 && !unord_or_unsigned);
    // references against null: `x > null` (cgt.un, the C# compiler's x != null) is !=
    const bool null_b = pir_is_const(L->f, b.v) && (L->f->vals.data[b.v].vf & VF_NULL);
    if (null_b && icmp == P_UGT) icmp = P_NE;
    if (null_b && icmp == P_ULE) icmp = P_EQ;
    if (fl) {
        // the .un forms are true when unordered (NaN): the negation of the opposite ordered compare
        if (unord_or_unsigned && icmp != P_EQ && icmp != P_NE) {
            u32 c;
            switch (icmp) {
                case P_UGE: case P_SGE: c = vb_tmp(&L->b, P_FLT, 1, 2, x, y); break;       // !(a < b)
                case P_UGT: case P_SGT: c = vb_tmp(&L->b, P_FLE, 1, 2, x, y); break;       // !(a <= b)
                case P_ULE: case P_SLE: c = vb_tmp(&L->b, P_FLT, 1, 2, y, x); break;       // !(a > b)
                default: c = vb_tmp(&L->b, P_FLE, 1, 2, y, x); break;                      // !(a >= b)
            }
            return vb_tmp(&L->b, P_LNOT, 1, 1, c);
        }
        switch (icmp) {
            case P_EQ: return vb_tmp(&L->b, P_FEQ, 1, 2, x, y);
            case P_NE: return vb_tmp(&L->b, P_FNE, 1, 2, x, y);
            case P_SLT: case P_ULT: return vb_tmp(&L->b, P_FLT, 1, 2, x, y);
            case P_SLE: case P_ULE: return vb_tmp(&L->b, P_FLE, 1, 2, x, y);
            case P_SGT: case P_UGT: return vb_tmp(&L->b, P_FLT, 1, 2, y, x);
            default: return vb_tmp(&L->b, P_FLE, 1, 2, y, x);
        }
    }
    return vb_tmp(&L->b, icmp, 1, 2, x, y);
}

void conv(CL* L, u8 size, bool sign, u8 k) {
    const Ent a = pop_ent(L);
    u32 v = a.v;
    if (kind_float(k)) {
        if (kind_float(a.k)) v = kind_size(L, a.k) == size ? v : vb_tmp(&L->b, P_F2F, size, 1, v);
        else v = vb_tmp_aux(&L->b, P_I2F, size, sign ? 0 : PIR_CVT_UNSIGNED, 0, 1, v);    // conv.r.un: unsigned source
        push(L, v, k);
        return;
    }
    // float -> int: small and signed targets through int32 / int64 (saturating), unsigned 32 / 64-bit ones directly
    if (kind_float(a.k)) v = vb_tmp_aux(&L->b, P_F2I, size > 4 ? size : 4, size >= 4 && !sign ? PIR_CVT_UNSIGNED : 0, 0, 1, v);
    if (size < 4) {
        v = vb_resize(&L->b, v, size, false);
        v = vb_resize(&L->b, v, 4, sign);
    } else {
        v = vb_resize(&L->b, v, size, a.k == CK4 ? sign : false);
    }
    push(L, v, k);
}

// add.ovf / sub.ovf / mul.ovf (.un): `__add_ovf(a, b)`, ... an OverflowException out of range (a side effect).
void ovf_binop(CL* L, const char* name, bool un) {
    const Ent b = pop_ent(L), a = pop_ent(L);
    u8 k = CK4;
    if (a.k == CK8 || b.k == CK8) k = CK8;
    else if (a.k == CKPTR || b.k == CKPTR || a.k == CKREF || b.k == CKREF) k = CKPTR;
    const u8 sz = kind_size(L, k);
    const u32 args[2] = { vb_resize(&L->b, a.v, sz, a.k == CK4 && !un), vb_resize(&L->b, b.v, sz, b.k == CK4 && !un) };
    push(L, vb_intrin(&L->b, name, sz, args, 2, true), k);
}

// conv.ovf.<to>[.un]: `__conv_ovf_i1(x)`, ... of the value at its own type (.un: an integer source is unsigned); an
// OverflowException out of the target's range (a side effect). size 0: native int.
void conv_ovf(CL* L, u16 op) {
    struct C { u16 op; const char* name; u8 size; bool sign; };
    static const C T[] = {
        { 0xB3, "__conv_ovf_i1", 1, true }, { 0xB4, "__conv_ovf_u1", 1, false }, { 0xB5, "__conv_ovf_i2", 2, true },
        { 0xB6, "__conv_ovf_u2", 2, false }, { 0xB7, "__conv_ovf_i4", 4, true }, { 0xB8, "__conv_ovf_u4", 4, false },
        { 0xB9, "__conv_ovf_i8", 8, true }, { 0xBA, "__conv_ovf_u8", 8, false }, { 0xD4, "__conv_ovf_i", 0, true },
        { 0xD5, "__conv_ovf_u", 0, false }, { 0x82, "__conv_ovf_i1_un", 1, true }, { 0x83, "__conv_ovf_i2_un", 2, true },
        { 0x84, "__conv_ovf_i4_un", 4, true }, { 0x85, "__conv_ovf_i8_un", 8, true }, { 0x86, "__conv_ovf_u1_un", 1, false },
        { 0x87, "__conv_ovf_u2_un", 2, false }, { 0x88, "__conv_ovf_u4_un", 4, false }, { 0x89, "__conv_ovf_u8_un", 8, false },
        { 0x8A, "__conv_ovf_i_un", 0, true }, { 0x8B, "__conv_ovf_u_un", 0, false },
    };
    const C* c = nullptr;
    for (const C& e : T)
        if (e.op == op) c = &e;
    if (!c) { L->ok = false; return; }
    const Ent a = pop_ent(L);
    const u8 sz = c->size ? c->size : L->ptr;
    const u32 args[1] = { a.v };
    u32 v = vb_intrin(&L->b, c->name, sz, args, 1, true);
    if (sz < 4) v = vb_resize(&L->b, v, 4, c->sign);
    push(L, v, !c->size ? CKPTR : sz == 8 ? CK8 : CK4);
}

// The exception object at the start of a catch / filter handler.
// (pure: unused ones vanish; the block address keeps two handlers' values apart)
u32 exception_value(CL* L) {
    const u32 a[1] = { vb_const(&L->b, L->b.at, 4) };
    return vb_intrin(&L->b, "__exception", L->ptr, a, 1, false);
}

// ---- one instruction ----

// Lifts one instruction; `term` = it is the last of its block (stack spilled before its terminator op).
void lift_insn(CL* L, Rva rva, u32 avail, bool term) {
    const u8* p = L->img->mem + rva;
    CilIns in;
    if (!cil_decode(p, avail, &in)) { pir_warn(L->f, "undecodable IL at %llX", (unsigned long long)(L->img->base + rva)); L->ok = false; return; }
    L->b.at = rva;
    PirFunc* f = L->f;
    const u16 op = in.op;
    const Rva next = rva + in.len;
    auto spill_if = [&]() { if (term) spill_all(L); };
    // locals / args
    auto ldarg = [&](u32 i) { if (i < L->nargs) push(L, var_read(L, i), L->vars[i].k); else { pir_warn(f, "bad arg"); L->ok = false; } };
    auto starg = [&](u32 i) { if (i < L->nargs) var_write(L, i, pop(L)); else { pir_warn(f, "bad arg"); L->ok = false; } };
    auto ldloc = [&](u32 i) { if (i < L->nlocals) push(L, var_read(L, L->nargs + i), L->vars[L->nargs + i].k); else { pir_warn(f, "bad local"); L->ok = false; } };
    auto stloc = [&](u32 i) { if (i < L->nlocals) var_write(L, L->nargs + i, pop(L)); else { pir_warn(f, "bad local"); L->ok = false; } };
    auto addr_of = [&](u32 i) {
        if (i >= L->nargs + L->nlocals || !L->vars[i].esc) { pir_warn(f, "address of a variable"); L->ok = false; return; }
        push(L, pir_stack_const(f, L->vars[i].esc, L->ptr), CKPTR);
    };
    auto cbr = [&](u32 cond) { spill_if(); vb_cbranch(&L->b, cond); };
    auto cmp_br = [&](u16 k, bool un) { const u32 c = compare(L, k, un); cbr(c); };
    switch (op) {
        case 0x00: case 0x112: case 0x113: case 0x114: case 0x116: case 0x119: case 0x11E: break;   // nop, prefixes
        case 0x01: vb_intrin_void(&L->b, "__debugbreak", nullptr, 0); break;
        case 0x02: case 0x03: case 0x04: case 0x05: ldarg(op - 0x02); break;
        case 0x06: case 0x07: case 0x08: case 0x09: ldloc(op - 0x06); break;
        case 0x0A: case 0x0B: case 0x0C: case 0x0D: stloc(op - 0x0A); break;
        case 0x0E: case 0x109: ldarg(in.var); break;
        case 0x0F: case 0x10A: addr_of(in.var); break;
        case 0x10: case 0x10B: starg(in.var); break;
        case 0x11: case 0x10C: ldloc(in.var); break;
        case 0x12: case 0x10D: addr_of(L->nargs + in.var); break;
        case 0x13: case 0x10E: stloc(in.var); break;
        case 0x14: push(L, vb_const_flag(&L->b, 0, L->ptr, VF_NULL), CKREF); break;
        case 0x15: case 0x16: case 0x17: case 0x18: case 0x19: case 0x1A: case 0x1B: case 0x1C: case 0x1D: case 0x1E:
            push(L, vb_const(&L->b, (u64)(i64)(op - 0x16), 4), CK4);
            break;
        case 0x1F: case 0x20: push(L, vb_const(&L->b, in.imm, 4), CK4); break;
        case 0x21: push(L, vb_const(&L->b, in.imm, 8), CK8); break;
        case 0x22: push(L, vb_const_flag(&L->b, in.tok, 4, VF_FLOAT), CKR4); break;
        case 0x23: push(L, vb_const_flag(&L->b, in.imm, 8, VF_FLOAT), CKR8); break;
        case 0x25: { const Ent e = pop_ent(L); push(L, e.v, e.k); push(L, e.v, e.k); break; }   // dup
        case 0x26: pop(L); break;
        case 0x27: case 0x28: case 0x6F: case 0x73: lift_call(L, op, in.tok); break;
        case 0x29: {                                    // calli: signature token, target on top
            const u32 target = pop(L);
            u32 blob = cli_cell(L->m, CLT_STANDALONESIG, cli_tok_rid(in.tok), 0);
            const u8* sp;
            u32 sn;
            CliMethodSig s;
            if (!cli_blob(L->m, blob, &sp, &sn) || !cli_method_sig(sp, sn, &s)) { L->ok = false; break; }
            const u32 np = s.param_count < 48 ? s.param_count : 48;
            const bool hasthis = (s.conv & CLI_CC_HASTHIS) != 0;
            u32 args[49];
            const u8* q = s.ret;
            const u8 rk = type_kind(L, q, s.end);
            const bool rvoid = q < s.end && *q == 0x01;
            for (u32 i = np + hasthis; i-- > 0;) args[i] = pop(L);
            const u32 r = vb_call(&L->b, target, args, np + hasthis, rvoid ? 0 : kind_size(L, rk), kind_float(rk), false);
            if (!rvoid) push(L, r, rk);
            break;
        }
        case 0x2A: {                                    // ret
            u32 v = NONE;
            if (f->ret_kind != RET_VOID && L->stk.count) {
                const Ent e = pop_ent(L);
                v = vb_resize(&L->b, e.v, f->ret_size, e.k == CK4);
            }
            vb_ret(&L->b, v);
            L->stk.count = 0;
            break;
        }
        case 0x2B: case 0x38: case 0xDD: case 0xDE:     // br / leave (leave empties the stack)
            if (op == 0xDD || op == 0xDE) L->stk.count = 0;
            spill_if();
            vb_branch(&L->b);
            break;
        case 0x2C: case 0x39: case 0x2D: case 0x3A: {   // brfalse / brtrue (references against null)
            const Ent e = pop_ent(L);
            const u32 z = vb_const_flag(&L->b, 0, L->f->vals.data[e.v].size, e.k == CKREF ? VF_NULL : 0);
            cbr(vb_tmp(&L->b, op == 0x2C || op == 0x39 ? P_EQ : P_NE, 1, 2, e.v, z));
            break;
        }
        case 0x2E: case 0x3B: cmp_br(P_EQ, false); break;
        case 0x2F: case 0x3C: cmp_br(P_SGE, false); break;
        case 0x30: case 0x3D: cmp_br(P_SGT, false); break;
        case 0x31: case 0x3E: cmp_br(P_SLE, false); break;
        case 0x32: case 0x3F: cmp_br(P_SLT, false); break;
        case 0x33: case 0x40: cmp_br(P_NE, true); break;
        case 0x34: case 0x41: cmp_br(P_UGE, true); break;
        case 0x35: case 0x42: cmp_br(P_UGT, true); break;
        case 0x36: case 0x43: cmp_br(P_ULE, true); break;
        case 0x37: case 0x44: cmp_br(P_ULT, true); break;
        case 0x45: {                                    // switch: targets relative to the next instruction
            const u32 idx = pop_as(L, CK4);
            spill_if();
            const u32 n = in.tok;
            Rva* t = arena_push_array<Rva>(&f->dc->arena, n + 1);
            if (!t) { L->ok = false; break; }
            const Rva end = rva + in.len;
            for (u32 i = 0; i < n; ++i) {
                i32 d;
                memcpy(&d, p + 5 + 4 * i, 4);
                t[i] = (Rva)((i64)end + d);
            }
            vb_switch(&L->b, idx, t, n, end);
            break;
        }
        case 0x46: case 0x47: case 0x48: case 0x49: case 0x4A: case 0x4B: case 0x4C: case 0x4D: case 0x4E: case 0x4F: case 0x50:
        case 0x51: case 0x52: case 0x53: case 0x54: case 0x55: case 0x56: case 0x57: case 0xDF:
            lift_ind(L, op);
            break;
        case 0x58: binop(L, P_ADD, P_FADD); break;
        case 0x59: binop(L, P_SUB, P_FSUB); break;
        case 0x5A: binop(L, P_MUL, P_FMUL); break;
        case 0xD6: ovf_binop(L, "__add_ovf", false); break;
        case 0xD7: ovf_binop(L, "__add_ovf_un", true); break;
        case 0xD8: ovf_binop(L, "__mul_ovf", false); break;
        case 0xD9: ovf_binop(L, "__mul_ovf_un", true); break;
        case 0xDA: ovf_binop(L, "__sub_ovf", false); break;
        case 0xDB: ovf_binop(L, "__sub_ovf_un", true); break;
        case 0x5B: binop(L, P_SDIV, P_FDIV); break;
        case 0x5C: binop(L, P_UDIV, P_FDIV); break;
        case 0x5D: binop(L, P_SREM, 0); break;
        case 0x5E: binop(L, P_UREM, 0); break;
        case 0x5F: binop(L, P_AND, P_AND); break;
        case 0x60: binop(L, P_OR, P_OR); break;
        case 0x61: binop(L, P_XOR, P_XOR); break;
        case 0x62: shift(L, P_SHL); break;
        case 0x63: shift(L, P_SAR); break;
        case 0x64: shift(L, P_SHR); break;
        case 0x65: { const Ent a = pop_ent(L); push(L, vb_tmp(&L->b, kind_float(a.k) ? P_FNEG : P_NEG, kind_size(L, a.k), 1, a.v), a.k); break; }
        case 0x66: { const Ent a = pop_ent(L); push(L, vb_tmp(&L->b, P_NOT, kind_size(L, a.k), 1, a.v), a.k); break; }
        case 0x67: conv(L, 1, true, CK4); break;
        case 0xD2: conv(L, 1, false, CK4); break;
        case 0x68: conv(L, 2, true, CK4); break;
        case 0xD1: conv(L, 2, false, CK4); break;
        case 0x69: conv(L, 4, true, CK4); break;
        case 0x6D: conv(L, 4, false, CK4); break;
        case 0x6A: conv(L, 8, true, CK8); break;
        case 0x6E: conv(L, 8, false, CK8); break;
        case 0xD3: conv(L, L->ptr, true, CKPTR); break;
        case 0xE0: conv(L, L->ptr, false, CKPTR); break;
        case 0xB3: case 0xB4: case 0xB5: case 0xB6: case 0xB7: case 0xB8: case 0xB9: case 0xBA: case 0xD4: case 0xD5:
        case 0x82: case 0x83: case 0x84: case 0x85: case 0x86: case 0x87: case 0x88: case 0x89: case 0x8A: case 0x8B:
            conv_ovf(L, op);
            break;
        case 0x6B: conv(L, 4, true, CKR4); break;
        case 0x6C: conv(L, 8, true, CKR8); break;
        case 0x76: conv(L, 8, false, CKR8); break;
        case 0x70: case 0x117: case 0x118: {            // cpobj / cpblk / initblk
            const u32 n = op >= 0x117 ? 3 : 2;
            u32 a[3];
            for (u32 i = n; i-- > 0;) a[i] = pop(L);
            static const char* const names[] = { "__cpobj", "__cpblk", "__initblk" };
            vb_intrin_void(&L->b, names[op == 0x70 ? 0 : op == 0x117 ? 1 : 2], a, n);
            break;
        }
        case 0x81: {                                    // stobj T
            const u8 k = tok_kind(L, in.tok);
            if (k != CKVT && !is_generic_var_tok(L->m, in.tok)) {
                const u32 val = pop_as(L, k);
                const u32 addr = pop_as(L, CKPTR);
                const u32 s[3] = { addr, val, L->b.mem };
                vb_place(&L->b, pir_op(f, P_STORE, kind_size(L, k), L->b.mem, s, 3));
            } else {
                const u32 val = pop(L);
                const u32 addr = pop_as(L, CKPTR);
                const u32 a[2] = { addr, val };
                vb_intrin_void(&L->b, "__stobj", a, 2);
            }
            break;
        }
        case 0x71: {                                    // ldobj T
            const u32 a[1] = { pop(L) };
            const u8 k = tok_kind(L, in.tok);
            if (k != CKVT && k != CKREF) push(L, vb_tmp(&L->b, P_LOAD, kind_size(L, k), 2, a[0], L->b.mem), k);
            else push(L, vb_intrin(&L->b, "__ldobj", L->ptr, a, 1, true), k);
            break;
        }
        case 0x115: {                                   // initobj T
            const u8 k = tok_kind(L, in.tok);
            const u32 addr = pop_as(L, CKPTR);
            if (k != CKVT && !is_generic_var_tok(L->m, in.tok)) {
                const u8 sz = kind_size(L, k);
                const u8 vf = k == CKREF ? VF_NULL : kind_float(k) ? VF_FLOAT : 0;
                const u32 z = vb_const_flag(&L->b, 0, sz, vf);
                const u32 s[3] = { addr, z, L->b.mem };
                vb_place(&L->b, pir_op(f, P_STORE, sz, L->b.mem, s, 3));
            } else {
                const u32 a[1] = { addr };
                vb_intrin_void(&L->b, "__initobj", a, 1);
            }
            break;
        }
        case 0x72: {                                    // ldstr
            VmInsn vi;
            IsaCtx ctx = {};
            ctx.img = L->img;
            ctx.mod = L->mod;
            ctx.method = L->vmm;
            ctx.func = L->fn->start;
            ctx.func_size = L->fn->end - L->fn->start;
            ctx.cs_base = X86_CS_UNKNOWN;
            ctx.version = L->mod->version;
            const bool ok = isa_decode(&ctx, ISA_CIL, rva, &vi) && vi.ref != RVA_NONE;
            push(L, ok ? vb_const_flag(&L->b, L->img->base + vi.ref, L->ptr, VF_RVA) : vb_const(&L->b, 0, L->ptr), CKREF);
            break;
        }
        case 0x74: case 0x75: case 0x8C: case 0x79: case 0xA5: {   // castclass / isinst / box / unbox / unbox.any
            const Ent e = pop_ent(L);
            const u16 k = op == 0x74 ? P_CAST : op == 0x75 ? P_INSTOF : op == 0x8C ? P_BOX : P_UNBOX;
            const u8 rk = op == 0x79 ? CKPTR : op == 0xA5 ? tok_kind(L, in.tok) : CKREF;
            const u32 r = vb_tmp_aux(&L->b, k, kind_size(L, rk), op == 0x79 ? VFA_ADDR : 0, 0, 2, tok_const(L, in.tok), e.v);
            push(L, r, rk);
            break;
        }
        case 0x7A: {                                    // throw
            const u32 x = pop_as(L, CKREF);
            const u32 s[2] = { x, L->b.mem };
            vb_place(&L->b, pir_op(f, P_THROW, 0, NONE, s, 2));
            L->stk.count = 0;
            break;
        }
        case 0x11A: {                                   // rethrow
            const u32 s[2] = { NONE, L->b.mem };
            vb_place(&L->b, pir_op(f, P_THROW, 0, NONE, s, 2));
            L->stk.count = 0;
            break;
        }
        case 0x7B: case 0x7C: case 0x7D: case 0x7E: case 0x7F: case 0x80: lift_field(L, op, in.tok); break;
        case 0x8D: {                                    // newarr T
            const u32 n = pop(L);
            const u32 a[4] = { tok_const(L, in.tok), L->b.mem, n };
            const u32 o = vb_place(&L->b, pir_op(f, P_NEW, 0, L->b.mem, a, 3));
            if (o != NONE) f->ops.data[o].aux = VNEW_ARRAY;
            push(L, vb_tmp_aux(&L->b, P_CALLOUT, L->ptr, CO_INT, 0, 1, L->b.mem), CKREF);
            break;
        }
        case 0x8E: case 0x8F: case 0x90: case 0x91: case 0x92: case 0x93: case 0x94: case 0x95: case 0x96: case 0x97:
        case 0x98: case 0x99: case 0x9A: case 0x9B: case 0x9C: case 0x9D: case 0x9E: case 0x9F: case 0xA0: case 0xA1:
        case 0xA2: case 0xA3: case 0xA4:
            lift_array(L, op, in.tok);
            break;
        case 0xC2: case 0xC6: {                         // refanyval / mkrefany
            const u32 a[1] = { pop(L) };
            push(L, vb_intrin(&L->b, op == 0xC2 ? "__refanyval" : "__makeref", L->ptr, a, 1, false), op == 0xC2 ? CKPTR : CKVT);
            break;
        }
        case 0x11D: {                                   // refanytype
            const u32 a[1] = { pop(L) };
            push(L, vb_intrin(&L->b, "__reftype", L->ptr, a, 1, false), CKVT);
            break;
        }
        case 0xC3: {                                    // ckfinite: ArithmeticException for NaN / infinity
            const Ent e = pop_ent(L);
            const u32 a[1] = { e.v };
            push(L, vb_intrin(&L->b, "__ckfinite", kind_size(L, e.k), a, 1, true), e.k);
            break;
        }
        case 0xD0: {                                    // ldtoken
            const u32 a[1] = { tok_const(L, in.tok) };
            push(L, vb_intrin(&L->b, "__ldtoken", L->ptr, a, 1, false), CKVT);
            break;
        }
        case 0x106: push(L, tok_const(L, in.tok), CKPTR); break;          // ldftn
        case 0x107: { pop(L); push(L, tok_const(L, in.tok), CKPTR); break; }   // ldvirtftn
        case 0x11C: {                                   // sizeof: a primitive's size is a constant
            char tn[96];
            type_tok_name(L->m, in.tok, tn, sizeof(tn), 0);
            static const struct { const char* n; u8 s; } PRIM[] = {
                { "bool", 1 }, { "char", 2 }, { "sbyte", 1 }, { "byte", 1 }, { "short", 2 }, { "ushort", 2 },
                { "int", 4 }, { "uint", 4 }, { "long", 8 }, { "ulong", 8 }, { "float", 4 }, { "double", 8 },
            };
            u8 ps = 0;
            for (const auto& x : PRIM) if (!strcmp(tn, x.n)) ps = x.s;
            if (!strcmp(tn, "nint") || !strcmp(tn, "nuint")) ps = L->ptr;
            if (ps) { push(L, vb_const(&L->b, ps, 4), CK4); break; }
            const u32 a[1] = { tok_const(L, in.tok) };
            push(L, vb_intrin(&L->b, "sizeof", 4, a, 1, false), CK4);
            break;
        }
        case 0x10F: {                                   // localloc
            const u32 a[1] = { pop(L) };
            push(L, vb_intrin(&L->b, "stackalloc", L->ptr, a, 1, true), CKPTR);
            break;
        }
        case 0x100: push(L, vb_intrin(&L->b, "__arglist", L->ptr, nullptr, 0, true), CKVT); break;
        case 0x101: push(L, vb_tmp(&L->b, P_ZEXT, 4, 1, compare(L, P_EQ, false)), CK4); break;
        case 0x102: push(L, vb_tmp(&L->b, P_ZEXT, 4, 1, compare(L, P_SGT, false)), CK4); break;
        case 0x103: push(L, vb_tmp(&L->b, P_ZEXT, 4, 1, compare(L, P_UGT, true)), CK4); break;
        case 0x104: push(L, vb_tmp(&L->b, P_ZEXT, 4, 1, compare(L, P_SLT, false)), CK4); break;
        case 0x105: push(L, vb_tmp(&L->b, P_ZEXT, 4, 1, compare(L, P_ULT, true)), CK4); break;
        case 0xDC: L->stk.count = 0; break;             // endfinally: back to the leave target
        case 0x111: {                                   // endfilter: its value decides `catch when (...)`
            const u32 a[1] = { pop(L) };
            vb_intrin_void(&L->b, "__endfilter", a, 1);
            L->stk.count = 0;
            break;
        }
        default: {
            char buf[32];
            snprintf(buf, sizeof(buf), "%X", op);
            pir_warn(f, "unsupported IL opcode %s at %llX", buf, (unsigned long long)(L->img->base + rva));
            L->ok = false;
            return;
        }
    }
    (void)next;
    // a block that falls through: the stack goes into the slots
    if (term) {
        const u16 k = op;
        const bool branches = k == 0x2A || k == 0x2B || k == 0x38 || k == 0xDD || k == 0xDE || (k >= 0x2C && k <= 0x37) ||
                              (k >= 0x39 && k <= 0x45) || k == 0x7A || k == 0x11A || k == 0xDC || k == 0x111 || k == 0x27;
        if (!branches) spill_all(L);
    }
}

// ---- setup ----

bool setup_vars(CL* L, Arena* ar) {
    t_gen_method = L->rid;
    t_gen_type = L->c->method_type[L->rid - 1];
    const CliMeta* m = L->m;
    const u32 sigb = cli_cell(m, CLT_METHODDEF, L->rid, 4);
    const u8* p;
    u32 n;
    CliMethodSig s;
    if (!cli_blob(m, sigb, &p, &n) || !cli_method_sig(p, n, &s)) return false;
    L->hasthis = (s.conv & CLI_CC_HASTHIS) && !(s.conv & CLI_CC_EXPLICITTHIS);
    L->nargs = s.param_count + (L->hasthis ? 1 : 0);
    if (L->nargs > MAX_ARGS) return false;
    // locals
    const CliBody& body = L->c->bodies[L->rid - 1];
    const u8* lp = nullptr;
    const u8* lend = nullptr;
    u32 nloc = 0;
    if (body.locals_tok && cli_tok_table(body.locals_tok) == CLT_STANDALONESIG) {
        u32 ln;
        if (cli_blob(m, cli_cell(m, CLT_STANDALONESIG, cli_tok_rid(body.locals_tok), 0), &lp, &ln) && ln && lp[0] == 0x07) {
            lend = lp + ln;
            ++lp;
            if (!cli_uncompress(&lp, lend, &nloc) || nloc > MAX_LOCALS) return false;
        }
    }
    L->nlocals = nloc;
    const u32 nv = L->nargs + L->nlocals;
    L->vars = arena_push_array<VarInfo>(ar, nv + 1);
    if (!L->vars) return false;
    memset(L->vars, 0, sizeof(VarInfo) * (nv + 1));
    char tb[160];
    auto type_str = [&](const u8* q, const u8* end) -> const char* {
        CliOut o = cli_out(tb, sizeof(tb));
        if (!type_text(m, &q, end, &o, 0) || o.full) return nullptr;
        return arena_strdup(ar, tb, o.n);
    };
    u32 vi = 0;
    if (L->hasthis) {
        L->vars[0].k = CKREF;
        L->vars[0].name = "this";
        const u32 owner = L->c->method_type[L->rid - 1];
        if (owner) {
            type_tok_name(m, cli_tok(CLT_TYPEDEF, owner), tb, sizeof(tb), 0);
            L->vars[0].type = arena_strdup(ar, tb, (u32)strlen(tb));
        }
        vi = 1;
    }
    const u8* q = s.ret;
    if (!skip_type(&q, s.end, 0)) return false;
    for (u32 i = 0; i < s.param_count; ++i, ++vi) {
        L->vars[vi].k = type_kind(L, q, s.end);
        L->vars[vi].type = type_str(q, s.end);
        L->vars[vi].name = cli_param_name(m, L->rid, i + 1);
        if (!skip_type(&q, s.end, 0)) return false;
    }
    for (u32 i = 0; i < nloc; ++i, ++vi) {
        if (lp >= lend) return false;
        if (*lp == 0x16) { L->vars[vi].k = CKVT; ++lp; continue; }     // TYPEDBYREF
        L->vars[vi].k = type_kind(L, lp, lend);
        L->vars[vi].type = type_str(lp, lend);
        L->vars[vi].name = cli_local_name(L->c, L->rid, i, 0xFFFFFFFFu);
        if (!skip_type(&lp, lend, 0)) return false;
    }
    // return type
    const u8 rk = type_kind(L, s.ret, s.end);
    if (s.ret < s.end && *s.ret == 0x01) L->f->ret_kind = RET_VOID;
    else {
        L->f->ret_kind = kind_float(rk) ? RET_FLOAT : RET_INT;
        L->f->ret_size = kind_size(L, rk);
    }
    return true;
}

// ldarga / ldloca anywhere in the method: those variables live in memory (escaped frame slots).
void find_escapes(CL* L) {
    const Func& fn = *L->fn;
    for (u32 b = 0; b < fn.block_count; ++b) {
        const Block& blk = L->a->blocks[fn.first_block + b];
        for (u32 k = 0; k < blk.insn_count; ++k) {
            const Insn& ins = L->a->insns[blk.first_insn + k];
            CilIns in;
            if (!cil_decode(L->img->mem + ins.rva, fn.end - ins.rva, &in)) continue;
            u32 v = NONE;
            if (in.op == 0x0F || in.op == 0x10A) v = in.var;
            else if (in.op == 0x12 || in.op == 0x10D) v = L->nargs + in.var;
            if (v < L->nargs + L->nlocals) L->vars[v].esc = -ESC_STRIDE * (i32)(v + 1);
        }
    }
}

// Entry stack of block s from the current stack (first visit wins).
void reach(CL* L, u32 s, bool from_stack) {
    if (s >= L->nblocks || L->bin[s].seen) return;
    BlkIn& bi = L->bin[s];
    bi.seen = 1;
    bi.first = L->kinds_pool.count;
    bi.count = from_stack ? L->stk.count : 0;
    for (u32 i = 0; from_stack && i < L->stk.count; ++i) vec_push(&L->kinds_pool, L->stk.data[i].k);
    vec_push(&L->work, s);
}

// Function entry: locals start zeroed (.locals init; escaped ones are left), an argument whose address is taken goes
// into its frame slot.
void entry_inits(CL* L, u32 nv) {
    for (u32 i = L->nargs; i < nv; ++i)
        if (!L->vars[i].esc) var_write(L, i, vb_const(&L->b, 0, kind_size(L, L->vars[i].k)));
    for (u32 i = 0; i < L->nargs; ++i)
        if (L->vars[i].esc) var_write(L, i, vb_read(&L->b, L->vars[i].loc));
}

bool cil_lift(PirFunc* f, Decompiler* dc, u32 func) {
    SaveGenCtx save_ctx;
    const Analysis* a = dc->an;
    CL L = {};
    L.f = f;
    L.a = a;
    L.img = &a->prog->img;
    L.c = cli_module_of(L.img);
    L.mod = L.img->vm;
    L.fn = &a->funcs[func];
    L.func = func;
    L.ok = true;
    L.ptr = f->ptr;
    if (!L.c || !L.mod) { pir_warn(f, "no .NET metadata"); return false; }
    L.m = &L.c->meta;
    L.vmm = vm_method_starting(L.mod, L.fn->start);
    if (L.vmm == VM_NONE) L.vmm = vm_method_at(L.mod, L.fn->start);
    if (L.vmm == VM_NONE || L.vmm >= L.mod->method_count) { pir_warn(f, "no method"); return false; }
    L.rid = L.c->vm_method_rid[L.vmm];
    if (!L.rid || L.rid > cli_rows(L.m, CLT_METHODDEF)) { pir_warn(f, "no MethodDef"); return false; }
    vb_init(&L.b, f);
    if (!setup_vars(&L, &dc->arena)) { pir_warn(f, "bad signature / locals"); return false; }
    find_escapes(&L);
    for (u32 i = 0; i < L.nargs + L.nlocals; ++i)
        if (!L.vars[i].esc || i < L.nargs) {
            L.vars[i].loc = pir_loc(f, LS_VAR, 0, kind_size(&L, L.vars[i].k), (i32)i);
            if (kind_float(L.vars[i].k)) f->vals.data[f->locs.data[L.vars[i].loc].val].vf |= VF_FLOAT;    // float variables
        }
    const u32 nv = L.nargs + L.nlocals;
    // PirVmInfo
    PirVmInfo* vm = arena_push_array<PirVmInfo>(&dc->arena, 1);
    const char** names = arena_push_array<const char*>(&dc->arena, nv + 1);
    const char** types = arena_push_array<const char*>(&dc->arena, nv + 1);
    if (!vm || !names || !types) return false;
    memset(vm, 0, sizeof(*vm));
    for (u32 i = 0; i < nv; ++i) { names[i] = L.vars[i].name; types[i] = L.vars[i].type; }
    vm->nparams = L.nargs;
    vm->nvars = nv;
    vm->names = names;
    vm->types = types;
    vm->isa = ISA_CIL;
    vm->managed = 1;
    vm->esc_stride = ESC_STRIDE;
    vm->insn_name = vl_cil_insn_name;
    f->vm = vm;

    // Blocks.
    const u32 nb = L.fn->block_count;
    L.nblocks = nb;
    if (!nb || !vec_reserve(&f->blocks, nb + 1)) return false;
    for (u32 b = 0; b < nb; ++b) {
        PirBlock* pb = vec_push(&f->blocks);
        memset(pb, 0, sizeof(*pb));
        pb->start = a->blocks[L.fn->first_block + b].start;
    }
    const u32 entry = L.fn->entry_block - L.fn->first_block < nb ? L.fn->entry_block - L.fn->first_block : 0;
    f->entry = entry;
    L.bin = arena_push_array<BlkIn>(&dc->arena, nb + 1);
    if (!L.bin) return false;
    memset(L.bin, 0, sizeof(BlkIn) * (nb + 1));
    // A branch back to the first instruction (a loop at entry): zeroed locals and escaped arg copies run once in a
    // synthetic PB_SYNTH prologue block placed in front of `entry`.
    const u32 pro = vl_prologue_begin(&L.b, a, func, entry);
    if (pro != NONE) {
        entry_inits(&L, nv);
        vl_prologue_end(&L.b, pro, entry);
    }
    // EH: handler / filter blocks (entered with the exception object), extra successors of the try's first block
    const VmMethod& vmeth = L.mod->methods[L.vmm];
    struct EhEdge { u32 from, to; };
    Vec<EhEdge> eh_edges = {};
    reach(&L, entry, false);
    for (u32 e = vmeth.first_eh; e < (u32)vmeth.first_eh + vmeth.eh_count && e < L.mod->eh_count; ++e) {
        const VmEh& h = L.mod->ehs[e];
        const u32 tb = h.try_start != RVA_NONE ? vl_block_at(a, func, h.try_start) : NONE;
        const Rva entries[2] = { h.filter, h.handler };
        for (Rva r : entries) {
            if (r == RVA_NONE) continue;
            const u32 hb = vl_block_at(a, func, r);
            if (hb == NONE) continue;
            // every block of the try may throw: the handler sees the variables as any of them leaves them (a finally
            // also as the try's `leave`s leave them), not only as they were when the try was entered
            // (a filtered handler is entered from its filter's endfilter, with the filter's side effects)
            const bool after_filter = r == h.handler && h.filter != RVA_NONE;
            if (tb != NONE)
                for (u32 b = 0; b < nb; ++b) {
                    const Block& blk = a->blocks[L.fn->first_block + b];
                    const Rva s = blk.start;
                    if (after_filter) {
                        if (s < h.filter || s >= h.handler || !blk.insn_count) continue;
                        const Rva last = a->insns[blk.first_insn + blk.insn_count - 1].rva;
                        if (last + 1 < L.img->mem_size && L.img->mem[last] == 0xFE && L.img->mem[last + 1] == 0x11) vec_push(&eh_edges, EhEdge{ b, hb });
                        continue;
                    }
                    if (b == tb || (s >= h.try_start && s < h.try_end)) vec_push(&eh_edges, EhEdge{ b, hb });
                }
            if (!L.bin[hb].seen) {
                const bool exc = h.kind == VEH_CATCH || h.kind == VEH_FILTER || r == h.filter;
                L.bin[hb].seen = 1;
                L.bin[hb].first = L.kinds_pool.count;
                L.bin[hb].count = exc ? 1 : 0;
                if (exc) vec_push(&L.kinds_pool, (u8)CKREF);
            }
        }
    }
    // finally / fault handlers continue where the try's `leave`s go: edges from their endfinally blocks to those targets
    // (exception edges: SSA sees what the handler did, the structurer ignores them)
    for (u32 e = vmeth.first_eh; e < (u32)vmeth.first_eh + vmeth.eh_count && e < L.mod->eh_count && e < L.c->clause_count; ++e) {
        const VmEh& h = L.mod->ehs[e];
        if ((h.kind != VEH_FINALLY && h.kind != VEH_FAULT) || h.handler == RVA_NONE) continue;
        const Rva hend = h.handler + L.c->clauses[e].handler_len;
        u32 targets[8];
        u32 nt = 0;
        for (u32 b = 0; b < nb; ++b) {
            const Block& blk = a->blocks[L.fn->first_block + b];
            if (blk.start < h.try_start || blk.start >= h.try_end || !blk.insn_count) continue;
            const Insn& last = a->insns[blk.first_insn + blk.insn_count - 1];
            const u8 opc = L.img->mem[last.rva];
            if ((opc != 0xDD && opc != 0xDE) || last.target == RVA_NONE || (last.target >= h.try_start && last.target < h.try_end)) continue;
            const u32 tb = vl_block_at(a, func, last.target);
            bool dup = tb == NONE;
            for (u32 k = 0; k < nt && !dup; ++k) dup = targets[k] == tb;
            if (!dup && nt < 8) targets[nt++] = tb;
        }
        for (u32 b = 0; b < nb && nt; ++b) {
            const Block& blk = a->blocks[L.fn->first_block + b];
            if (blk.start < h.handler || blk.start >= hend || !blk.insn_count) continue;
            const Insn& last = a->insns[blk.first_insn + blk.insn_count - 1];
            if (L.img->mem[last.rva] != 0xDC) continue;
            for (u32 k = 0; k < nt; ++k) vec_push(&eh_edges, EhEdge{ b, targets[k] });
        }
    }
    // Worklist: entry first, handlers after the code that reaches them.
    for (u32 b = 0; b < nb; ++b)
        if (L.bin[b].seen && b != entry) vec_push(&L.work, b);
    for (u32 pass = 0; pass < 2 && L.ok; ++pass) {
        for (u32 wi = 0; wi < L.work.count && L.ok; ++wi) {
            const u32 b = L.work.data[wi];
            if (L.bin[b].lifted) continue;
            L.bin[b].lifted = 1;
            const Block& blk = a->blocks[L.fn->first_block + b];
            vb_begin_block(&L.b, b);
            L.b.at = blk.start;
            if (b == entry && pro == NONE) entry_inits(&L, nv);
            // incoming stack: from the slots; a catch / filter block: the exception object
            L.stk.count = 0;
            const BlkIn bi = L.bin[b];
            bool exc_entry = false;
            for (u32 e = vmeth.first_eh; e < (u32)vmeth.first_eh + vmeth.eh_count && e < L.mod->eh_count; ++e) {
                const VmEh& h = L.mod->ehs[e];
                if ((h.handler == blk.start && (h.kind == VEH_CATCH || h.kind == VEH_FILTER)) || h.filter == blk.start) exc_entry = true;
            }
            for (u32 i = 0; i < bi.count; ++i) {
                const u8 k = L.kinds_pool.data[bi.first + i];
                if (exc_entry && i == 0) { push(&L, exception_value(&L), CKREF); continue; }
                push(&L, vb_read(&L.b, slot_loc(&L, i, k)), k);
            }
            for (u32 k = 0; k < blk.insn_count && L.ok; ++k) {
                const Insn& ins = a->insns[blk.first_insn + k];
                lift_insn(&L, ins.rva, L.fn->end > ins.rva ? L.fn->end - ins.rva : 0, k + 1 == blk.insn_count);
            }
            // successors: the bytecode CFG (taken first), then the exception edges of a try's first block
            u32 succ[600];
            u32 ns = 0;
            for (u32 ps = 0; ps < 2; ++ps)
                for (u32 e = blk.first_edge; e < (u32)blk.first_edge + blk.edge_count && ns < 512; ++e) {
                    const Edge& ed = a->edges[e];
                    if ((ps == 0) != (ed.kind == EDGE_COND_TAKEN)) continue;
                    if (ed.to < L.fn->first_block || ed.to - L.fn->first_block >= nb) continue;
                    succ[ns++] = ed.to - L.fn->first_block;
                }
            const u32 normal = ns;
            for (u32 i = 0; i < eh_edges.count && ns < 600; ++i)
                if (eh_edges.data[i].from == b) succ[ns++] = eh_edges.data[i].to;
            if (ns > normal) {
                // a fall-through block with exception edges: an explicit branch keeps succ 0 its only flow successor
                const PirBlock& pb = f->blocks.data[b];
                const bool has_term = pb.count && pir_is_terminator(f->ops.data[f->order.data[pb.first + pb.count - 1]].kind);
                if (!has_term && normal == 1) vb_branch(&L.b);
            }
            vb_succs(&L.b, b, succ, ns);
            f->blocks.data[b].neh = (u16)(ns - normal);
            for (u32 i = 0; i < normal; ++i) reach(&L, succ[i], true);
        }
        // blocks nothing reaches (dead code): lifted with an empty stack, dropped by SSA
        for (u32 b = 0; b < nb; ++b)
            if (!L.bin[b].lifted && !L.bin[b].seen) { L.bin[b].seen = 1; vec_push(&L.work, b); }
    }
    vec_free(&eh_edges);
    vec_free(&L.stk);
    vec_free(&L.slots);
    vec_free(&L.kinds_pool);
    vec_free(&L.work);
    return L.ok;
}

}  // namespace

// ---- names for the emitter (PirVmInfo.insn_name): re-decode the instruction's token ----

// Type of the value an instruction produces: field / return / created / cast type.
static u32 value_type_name(const CliMeta* m, const CliModule* c, const CilIns& in, u32 tok, char* buf, u32 cap) {
    CliOut o = cli_out(buf, cap);
    switch (in.op) {
        case 0x7B: case 0x7E: {                         // ldfld / ldsfld
            const u8* p;
            const u8* end;
            if (!field_sig(m, tok, &p, &end) || !type_text(m, &p, end, &o, 0) || o.full) return 0;
            return o.n;
        }
        case 0x28: case 0x6F: {                         // call / callvirt: return type
            CliMethodSig s;
            if (!method_sig(m, tok, &s) || (s.ret < s.end && *s.ret == 0x01)) return 0;
            const u8* p = s.ret;
            if (!type_text(m, &p, s.end, &o, 0) || o.full) return 0;
            return o.n;
        }
        case 0x73: {                                    // newobj: the type
            u32 owner = 0;
            const u32 rid = cli_tok_rid(tok);
            if (cli_tok_table(tok) == CLT_METHODDEF) owner = c->method_type[rid - 1] ? cli_tok(CLT_TYPEDEF, c->method_type[rid - 1]) : 0;
            else if (cli_tok_table(tok) == CLT_MEMBERREF) owner = cli_coded_token(CLC_MEMBERREFPARENT, cli_cell(m, CLT_MEMBERREF, rid, 0));
            if (!owner || cli_tok_table(owner) == CLT_METHODDEF || cli_tok_table(owner) == CLT_MODULEREF) return 0;
            type_tok_name(m, owner, buf, cap, 0);
            return (u32)strlen(buf);
        }
        case 0x8D: {                                    // newarr
            char t[96];
            type_tok_name(m, in.tok, t, sizeof(t), 0);
            return (u32)snprintf(buf, cap, "%s[]", t) < cap ? (u32)strlen(buf) : 0;
        }
        case 0x71: case 0x74: case 0x75: case 0xA5: case 0xA3: // ldobj / castclass / isinst / unbox.any / ldelem T
            type_tok_name(m, in.tok, buf, cap, 0);
            return (u32)strlen(buf);
        default: return 0;
    }
}

static u32 vl_cil_insn_name(const PirFunc* f, Rva insn, u8 what, char* buf, u32 cap) {
    if (!cap) return 0;
    buf[0] = 0;
    const Image* img = &f->prog->img;
    const CliModule* c = cli_module_of(img);
    if (!c || insn >= img->mem_size) return 0;
    SaveGenCtx save_ctx;
    {   // generic names in the context of the function being decompiled
        const u32 vmm = img->vm ? vm_method_at(img->vm, insn) : VM_NONE;
        const u32 rid = vmm != VM_NONE && vmm < img->vm->method_count ? c->vm_method_rid[vmm] : 0;
        t_gen_method = rid && rid <= cli_rows(&c->meta, CLT_METHODDEF) ? rid : 0;
        t_gen_type = t_gen_method ? c->method_type[rid - 1] : 0;
    }
    CilIns in;
    if (!cil_decode(img->mem + insn, img->mem_size - insn, &in) || !in.tok) return 0;
    const CliMeta* m = &c->meta;
    u32 tok = in.tok;
    if (cli_tok_table(tok) == CLT_METHODSPEC) tok = cli_coded_token(CLC_METHODDEFORREF, cli_cell(m, CLT_METHODSPEC, cli_tok_rid(tok), 0));
    if (in.op != 0x8D && in.op != 0x74 && in.op != 0x75 && in.op != 0xA5 && in.op != 0xA3 &&
        in.op != 0x71 && in.op != 0x81 && in.op != 0x115 && !cli_tok_valid(m, tok))
        return 0;
    const u32 rid = cli_tok_rid(tok);
    if (what == VIN_VTYPE) {
        set_inst(m, in.tok);                            // T0 / M0 of a generic instance: its type arguments
        return value_type_name(m, c, in, tok, buf, cap);
    }
    if (what == VIN_TYPE) {
        if (in.op == 0x73) {                            // newobj: the constructor's type
            what = VIN_OWNER;
        } else {
            type_tok_name(m, tok, buf, cap, 0);
            return (u32)strlen(buf);
        }
    }
    if (what == VIN_MEMBER) {
        const char* s = "";
        switch (cli_tok_table(tok)) {
            case CLT_METHODDEF: s = cli_string(m, cli_cell(m, CLT_METHODDEF, rid, 3)); break;
            case CLT_MEMBERREF: s = cli_string(m, cli_cell(m, CLT_MEMBERREF, rid, 1)); break;
            case CLT_FIELD: s = cli_string(m, cli_cell(m, CLT_FIELD, rid, 1)); break;
            default: break;
        }
        if (s[0] == '.') ++s;                           // .ctor / .cctor
        if ((u32)snprintf(buf, cap, "%s", s) >= cap) return 0;
        // a generic method's instantiation: Name<int, string> (the type arguments C# would infer or name)
        const u8* p;
        u32 n;
        if (cli_tok_table(in.tok) == CLT_METHODSPEC && cli_blob(m, cli_cell(m, CLT_METHODSPEC, cli_tok_rid(in.tok), 1), &p, &n) && n && *p == 0x0A) {
            const u8* end = p + n;
            ++p;
            u32 cnt;
            CliOut o = cli_out(buf + strlen(buf), cap - (u32)strlen(buf));
            if (cli_uncompress(&p, end, &cnt) && cnt && cnt <= 16) {
                cli_put(&o, "<");
                for (u32 i = 0; i < cnt && type_text(m, &p, end, &o, 0); ++i)
                    cli_put(&o, i + 1 < cnt ? ", " : ">");
            }
            if (o.full) return 0;
        }
        return (u32)strlen(buf);
    }
    // VIN_OWNER: declaring type
    u32 owner = 0;
    switch (cli_tok_table(tok)) {
        case CLT_METHODDEF: owner = c->method_type[rid - 1] ? cli_tok(CLT_TYPEDEF, c->method_type[rid - 1]) : 0; break;
        case CLT_FIELD: owner = c->field_type[rid - 1] ? cli_tok(CLT_TYPEDEF, c->field_type[rid - 1]) : 0; break;
        case CLT_MEMBERREF: {
            owner = cli_coded_token(CLC_MEMBERREFPARENT, cli_cell(m, CLT_MEMBERREF, rid, 0));
            if (!cli_tok_valid(m, owner)) owner = 0;
            else if (cli_tok_table(owner) == CLT_METHODDEF) owner = c->method_type[cli_tok_rid(owner) - 1] ? cli_tok(CLT_TYPEDEF, c->method_type[cli_tok_rid(owner) - 1]) : 0;
            break;
        }
        default: break;
    }
    if (!owner) return 0;
    type_tok_name(m, owner, buf, cap, 0);
    return (u32)strlen(buf);
}

namespace {

// Builds a DecompProto for a MethodDef / MemberRef / MethodSpec token `tok`, substituting generic arguments from
// `tok` in the enclosing generic context (`gen_type`, `gen_method`).
bool proto_for_tok(const CliModule* c, const Image* img, u32 tok, u32 gen_type, u32 gen_method, DecompProto* out) {
    SaveGenCtx save_ctx;
    const CliMeta* m = &c->meta;
    t_gen_type = gen_type;
    t_gen_method = gen_method;
    CliMethodSig s;
    if (!method_sig(m, tok, &s)) return false;
    set_inst(m, tok);                                   // a member of a generic instance / MethodSpec: its type arguments
    memset(out, 0, sizeof(*out));
    out->stack_pop = 0xFFFF;
    const bool hasthis = (s.conv & CLI_CC_HASTHIS) && !(s.conv & CLI_CC_EXPLICITTHIS);
    const u32 np = s.param_count + (hasthis ? 1 : 0);
    out->nargs = (u8)(np < 16 ? np : 16);
    CL dummy = {};
    dummy.ptr = img->arch == ARCH_X64 ? 8 : 4;
    const u8* p = s.ret;
    const u8 rk = type_kind(&dummy, p, s.end);
    const bool allow_placeholder = cli_tok_table(tok) == CLT_METHODDEF;
    {
        CliOut o = cli_out(out->ret_type, sizeof(out->ret_type));
        const u8* q = p;
        t_placeholder = false;
        type_text(m, &q, s.end, &o, 0);
        // a reference's generic parameter with no instance here (an uninstantiated M0): no type rather than a placeholder
        if (o.full || (t_placeholder && !allow_placeholder)) out->ret_type[0] = 0;
    }
    if (p < s.end && *p == 0x01) { out->ret = RET_VOID; out->ret_type[0] = 0; }
    else {
        out->ret = kind_float(rk) ? RET_FLOAT : RET_INT;
        out->ret_size = kind_size(&dummy, rk);
    }
    if (!skip_type(&p, s.end, 0)) return false;
    u32 base_tok = tok;
    if (cli_tok_table(base_tok) == CLT_METHODSPEC && cli_tok_valid(m, base_tok))
        base_tok = cli_coded_token(CLC_METHODDEFORREF, cli_cell(m, CLT_METHODSPEC, cli_tok_rid(base_tok), 0));
    u32 def_rid = 0;
    if (cli_tok_table(base_tok) == CLT_METHODDEF && cli_tok_valid(m, base_tok)) {
        def_rid = cli_tok_rid(base_tok);
    } else if (cli_tok_table(base_tok) == CLT_MEMBERREF && cli_tok_valid(m, base_tok)) {
        const u32 loc = c->memberref_local[cli_tok_rid(base_tok) - 1];
        if (cli_tok_table(loc) == CLT_METHODDEF && cli_tok_valid(m, loc)) def_rid = cli_tok_rid(loc);
    }
    u32 i = 0;
    if (hasthis && i < out->nargs) {
        out->arg_kind[i] = ARGK_INT;
        out->arg_size[i] = dummy.ptr;
        out->arg_names[i] = "this";
        u32 owner = 0;
        if (cli_tok_table(base_tok) == CLT_MEMBERREF && cli_tok_valid(m, base_tok)) {
            owner = cli_coded_token(CLC_MEMBERREFPARENT, cli_cell(m, CLT_MEMBERREF, cli_tok_rid(base_tok), 0));
            if (!cli_tok_valid(m, owner) || cli_tok_table(owner) == CLT_MODULEREF) owner = 0;
            else if (cli_tok_table(owner) == CLT_METHODDEF)
                owner = c->method_type[cli_tok_rid(owner) - 1] ? cli_tok(CLT_TYPEDEF, c->method_type[cli_tok_rid(owner) - 1]) : 0;
        } else if (def_rid && c->method_type[def_rid - 1]) {
            owner = cli_tok(CLT_TYPEDEF, c->method_type[def_rid - 1]);
        }
        if (owner) {
            const GenInst saved = t_inst;
            t_inst = {};                                // owner TypeSpec lives in the caller's generic context
            t_placeholder = false;
            type_tok_name(m, owner, out->arg_type[i], sizeof(out->arg_type[i]), 0);
            if (t_placeholder && !allow_placeholder) out->arg_type[i][0] = 0;
            t_inst = saved;
        }
        ++i;
    }
    for (u32 k = 0; i < out->nargs; ++i, ++k) {
        if (p < s.end && *p == 0x41) ++p;
        const u8 kk = type_kind(&dummy, p, s.end);
        out->arg_kind[i] = kind_float(kk) ? ARGK_FLOAT : ARGK_INT;
        out->arg_size[i] = kind_size(&dummy, kk);
        CliOut o = cli_out(out->arg_type[i], sizeof(out->arg_type[i]));
        const u8* q = p;
        t_placeholder = false;
        type_text(m, &q, s.end, &o, 0);
        if (o.full || (t_placeholder && !allow_placeholder)) out->arg_type[i][0] = 0;
        out->arg_names[i] = def_rid ? cli_param_name(m, def_rid, k + 1) : nullptr;
        if (!skip_type(&p, s.end, 0)) break;
    }
    return true;
}

// Prototype of a method from its code start / import slot / .meta slot.
bool cil_proto(const Analysis* a, Rva target, DecompProto* out) {
    const Image* img = &a->prog->img;
    const CliModule* c = cli_module_of(img);
    if (!c || !img->vm) return false;
    u32 tok = 0;
    const u32 vmm = vm_method_starting(img->vm, target);
    if (vmm != VM_NONE && vmm < img->vm->method_count && c->vm_method_rid[vmm]) tok = cli_tok(CLT_METHODDEF, c->vm_method_rid[vmm]);
    // generic names: those of a local method's own declaration; none for references (their !N belong to the instance)
    const u32 gen_method = tok ? cli_tok_rid(tok) : 0;
    const u32 gen_type = tok ? c->method_type[cli_tok_rid(tok) - 1] : 0;
    if (!tok)
        for (u32 r = 0; r < img->vm->ref_count && !tok; ++r)
            if (img->vm->refs[r].slot == target && c->ref_tok[r] && cli_tok_table(c->ref_tok[r]) != CLT_TYPEREF) tok = c->ref_tok[r];
    if (!tok) return false;
    return proto_for_tok(c, img, tok, gen_type, gen_method, out);
}

// Call-site prototype at CIL instruction `insn`: re-decodes `in.tok` (MethodSpec / MemberRef / MethodDef) and
// instantiates generic type/method arguments in the caller's generic context.
bool cil_call_proto(const PirFunc* f, Rva insn, DecompProto* out) {
    const Image* img = f && f->prog ? &f->prog->img : nullptr;
    const CliModule* c = cli_module_of(img);
    if (!c || !out || insn == RVA_NONE || insn >= img->mem_size) return false;
    CilIns in;
    if (!cil_decode(img->mem + insn, img->mem_size - insn, &in) || !in.tok) return false;
    if (in.op != 0x28 && in.op != 0x6F && in.op != 0x73 && in.op != 0x27) return false;
    const CliMeta* m = &c->meta;
    const u8 tt = cli_tok_table(in.tok);
    if ((tt != CLT_METHODSPEC && tt != CLT_MEMBERREF && tt != CLT_METHODDEF) || !cli_tok_valid(m, in.tok)) return false;
    u32 gen_type = 0, gen_method = 0;
    if (tt == CLT_METHODDEF) {
        gen_method = cli_tok_rid(in.tok);
        gen_type = c->method_type[gen_method - 1];
    } else if (img->vm) {
        const u32 vmm = vm_method_at(img->vm, insn);
        const u32 rid = vmm != VM_NONE && vmm < img->vm->method_count ? c->vm_method_rid[vmm] : 0;
        if (rid && rid <= cli_rows(m, CLT_METHODDEF)) {
            gen_method = rid;
            gen_type = c->method_type[rid - 1];
        }
    }
    return proto_for_tok(c, img, in.tok, gen_type, gen_method, out);
}

const VlLifterDesc s_vl_cil = { ISA_CIL, "cil", cil_lift, cil_proto, nullptr, true, cil_call_proto };
VL_LIFTER_REGISTER(s_vl_cil);

}  // namespace
