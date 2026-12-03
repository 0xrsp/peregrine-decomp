// Signature decoding and type names in ilasm syntax (cli_sig.h, ECMA-335 II.23.2 / II.23.3).
#include "fmt/dotnet/cli_sig.h"
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

constexpr u32 MAX_DEPTH = 48;
constexpr u32 MAX_SIG_STEPS = 2048;

enum : u8 {
    ET_END = 0x00, ET_VOID = 0x01, ET_BOOLEAN = 0x02, ET_CHAR = 0x03, ET_I1 = 0x04, ET_U1 = 0x05, ET_I2 = 0x06,
    ET_U2 = 0x07, ET_I4 = 0x08, ET_U4 = 0x09, ET_I8 = 0x0A, ET_U8 = 0x0B, ET_R4 = 0x0C, ET_R8 = 0x0D, ET_STRING = 0x0E,
    ET_PTR = 0x0F, ET_BYREF = 0x10, ET_VALUETYPE = 0x11, ET_CLASS = 0x12, ET_VAR = 0x13, ET_ARRAY = 0x14,
    ET_GENERICINST = 0x15, ET_TYPEDBYREF = 0x16, ET_I = 0x18, ET_U = 0x19, ET_FNPTR = 0x1B, ET_OBJECT = 0x1C,
    ET_SZARRAY = 0x1D, ET_MVAR = 0x1E, ET_CMOD_REQD = 0x1F, ET_CMOD_OPT = 0x20, ET_INTERNAL = 0x21, ET_SENTINEL = 0x41,
    ET_PINNED = 0x45,
    CA_TYPE = 0x50, CA_BOXED = 0x51, CA_FIELD = 0x53, CA_PROPERTY = 0x54, CA_ENUM = 0x55,
};

const char* prim_name(u8 et) {
    switch (et) {
        case ET_VOID: return "void";
        case ET_BOOLEAN: return "bool";
        case ET_CHAR: return "char";
        case ET_I1: return "int8";
        case ET_U1: return "uint8";
        case ET_I2: return "int16";
        case ET_U2: return "uint16";
        case ET_I4: return "int32";
        case ET_U4: return "uint32";
        case ET_I8: return "int64";
        case ET_U8: return "uint64";
        case ET_R4: return "float32";
        case ET_R8: return "float64";
        case ET_STRING: return "string";
        case ET_TYPEDBYREF: return "typedref";
        case ET_I: return "native int";
        case ET_U: return "native unsigned int";
        case ET_OBJECT: return "object";
        default: return nullptr;
    }
}

bool read_tdor(const u8** p, const u8* end, u32* tok) {
    u32 v;
    if (!cli_uncompress(p, end, &v)) return false;
    *tok = cli_coded_token(CLC_TYPEDEFORREF, v);
    return *tok != 0;
}

const char* gp_name(const CliMeta* m, u32 owner_tok, u32 number) {
    const u32 coded = cli_coded_value(CLC_TYPEORMETHODDEF, owner_tok);
    if (coded == 0xFFFFFFFFu || !cli_tok_rid(owner_tok)) return nullptr;
    const u32 rows = cli_rows(m, CLT_GENERICPARAM);
    if ((m->sorted >> CLT_GENERICPARAM) & 1) {
        for (u32 r = cli_find_first(m, CLT_GENERICPARAM, 2, coded); r && r <= rows && cli_cell(m, CLT_GENERICPARAM, r, 2) == coded; ++r)
            if (cli_cell(m, CLT_GENERICPARAM, r, 0) == number) {
                const char* s = cli_string(m, cli_cell(m, CLT_GENERICPARAM, r, 3));
                return s[0] ? s : nullptr;
            }
        return nullptr;
    }
    for (u32 r = 1; r <= rows; ++r)
        if (cli_cell(m, CLT_GENERICPARAM, r, 2) == coded && cli_cell(m, CLT_GENERICPARAM, r, 0) == number) {
            const char* s = cli_string(m, cli_cell(m, CLT_GENERICPARAM, r, 3));
            return s[0] ? s : nullptr;
        }
    return nullptr;
}

bool type_tok(CliOut* o, const CliMeta* m, u32 tok, const CliGenCtx* ctx, u32 depth, u32* budget);
bool sig_type(CliOut* o, const CliMeta* m, const u8** p, const u8* end, const CliGenCtx* ctx, u32 depth, u32* budget);

void typedef_name(CliOut* o, const CliMeta* m, u32 rid, u32 depth) {
    if (depth > MAX_DEPTH) { cli_put(o, "..."); return; }
    const u32 outer = cli_enclosing(m, rid);
    if (outer && outer != rid) {
        typedef_name(o, m, outer, depth + 1);
        cli_put(o, "/");
    } else {
        const char* ns = cli_string(m, cli_cell(m, CLT_TYPEDEF, rid, 2));
        if (ns[0]) { cli_put(o, ns); cli_put(o, "."); }
    }
    cli_put(o, cli_string(m, cli_cell(m, CLT_TYPEDEF, rid, 1)));
}

void typeref_name(CliOut* o, const CliMeta* m, u32 rid, u32 depth, bool scope) {
    if (depth > MAX_DEPTH) { cli_put(o, "..."); return; }
    const u32 rs = cli_coded_token(CLC_RESOLUTIONSCOPE, cli_cell(m, CLT_TYPEREF, rid, 0));
    const char* ns = cli_string(m, cli_cell(m, CLT_TYPEREF, rid, 2));
    const char* name = cli_string(m, cli_cell(m, CLT_TYPEREF, rid, 1));
    if (cli_tok_table(rs) == CLT_TYPEREF && cli_tok_valid(m, rs) && cli_tok_rid(rs) != rid) {
        typeref_name(o, m, cli_tok_rid(rs), depth + 1, scope);
        cli_put(o, "/");
    } else {
        if (scope && cli_tok_valid(m, rs)) {
            if (cli_tok_table(rs) == CLT_ASSEMBLYREF) cli_putf(o, "[%s]", cli_string(m, cli_cell(m, CLT_ASSEMBLYREF, cli_tok_rid(rs), 6)));
            else if (cli_tok_table(rs) == CLT_MODULEREF) cli_putf(o, "[.module %s]", cli_string(m, cli_cell(m, CLT_MODULEREF, cli_tok_rid(rs), 0)));
        }
        if (ns[0]) { cli_put(o, ns); cli_put(o, "."); }
    }
    cli_put(o, name);
}

bool type_tok(CliOut* o, const CliMeta* m, u32 tok, const CliGenCtx* ctx, u32 depth, u32* budget) {
    if (!*budget) { cli_put(o, "..."); return false; }
    --*budget;
    const u32 rid = cli_tok_rid(tok);
    if (!cli_tok_valid(m, tok)) { cli_putf(o, "<token 0x%08X>", tok); return true; }
    switch (cli_tok_table(tok)) {
        case CLT_TYPEDEF: typedef_name(o, m, rid, depth); return true;
        case CLT_TYPEREF: typeref_name(o, m, rid, depth, true); return true;
        case CLT_TYPESPEC: {
            const u8* p;
            u32 n;
            if (depth > MAX_DEPTH || !cli_blob(m, cli_cell(m, CLT_TYPESPEC, rid, 0), &p, &n)) { cli_put(o, "<bad typespec>"); return true; }
            return sig_type(o, m, &p, p + n, ctx, depth + 1, budget) || *budget != 0;
        }
        case CLT_EXPORTEDTYPE: {
            const char* ns = cli_string(m, cli_cell(m, CLT_EXPORTEDTYPE, rid, 3));
            if (ns[0]) { cli_put(o, ns); cli_put(o, "."); }
            cli_put(o, cli_string(m, cli_cell(m, CLT_EXPORTEDTYPE, rid, 2)));
            return true;
        }
        default: cli_putf(o, "<token 0x%08X>", tok); return true;
    }
}

void put_gvar(CliOut* o, const CliMeta* m, bool method, u32 n, const CliGenCtx* ctx) {
    const char* name = nullptr;
    if (ctx) {
        if (method && ctx->method_rid) name = gp_name(m, cli_tok(CLT_METHODDEF, ctx->method_rid), n);
        if (!method && ctx->type_rid) name = gp_name(m, cli_tok(CLT_TYPEDEF, ctx->type_rid), n);
    }
    if (name) cli_putf(o, "%s%s", method ? "!!" : "!", name);
    else cli_putf(o, "%s%u", method ? "!!" : "!", n);
}

bool method_sig_rest(CliOut* o, const CliMeta* m, const u8** p, const u8* end, const CliGenCtx* ctx, u32 depth, bool fnptr, u32* budget);

bool sig_type(CliOut* o, const CliMeta* m, const u8** p, const u8* end, const CliGenCtx* ctx, u32 depth, u32* budget) {
    if (!*budget) { cli_put(o, "..."); return false; }
    --*budget;
    if (depth > MAX_DEPTH || *p >= end) { cli_put(o, "<bad>"); return false; }
    const u8 et = *(*p)++;
    if (const char* s = prim_name(et)) { cli_put(o, s); return true; }
    switch (et) {
        case ET_PTR: case ET_BYREF: case ET_PINNED: {
            if (!sig_type(o, m, p, end, ctx, depth + 1, budget)) return false;
            cli_put(o, et == ET_PTR ? "*" : et == ET_BYREF ? "&" : " pinned");
            return true;
        }
        case ET_SZARRAY:
            if (!sig_type(o, m, p, end, ctx, depth + 1, budget)) return false;
            cli_put(o, "[]");
            return true;
        case ET_CMOD_REQD: case ET_CMOD_OPT: {
            u32 tok;
            if (!read_tdor(p, end, &tok)) return false;
            if (!sig_type(o, m, p, end, ctx, depth + 1, budget)) return false;
            cli_put(o, et == ET_CMOD_REQD ? " modreq(" : " modopt(");
            if (!type_tok(o, m, tok, ctx, depth + 1, budget)) return false;
            cli_put(o, ")");
            return true;
        }
        case ET_VALUETYPE: case ET_CLASS: {
            u32 tok;
            if (!read_tdor(p, end, &tok)) return false;
            cli_put(o, et == ET_CLASS ? "class " : "valuetype ");
            return type_tok(o, m, tok, ctx, depth + 1, budget);
        }
        case ET_VAR: case ET_MVAR: {
            u32 n;
            if (!cli_uncompress(p, end, &n)) return false;
            put_gvar(o, m, et == ET_MVAR, n, ctx);
            return true;
        }
        case ET_GENERICINST: {
            if (*p >= end) return false;
            const u8 kind = *(*p)++;
            u32 tok, count;
            if ((kind != ET_CLASS && kind != ET_VALUETYPE) || !read_tdor(p, end, &tok) || !cli_uncompress(p, end, &count))
                return false;
            cli_put(o, kind == ET_CLASS ? "class " : "valuetype ");
            if (!type_tok(o, m, tok, ctx, depth + 1, budget)) return false;
            cli_put(o, "<");
            for (u32 i = 0; i < count; ++i) {
                if (i) cli_put(o, ", ");
                if (!sig_type(o, m, p, end, ctx, depth + 1, budget)) return false;
            }
            cli_put(o, ">");
            return true;
        }
        case ET_ARRAY: {
            if (!sig_type(o, m, p, end, ctx, depth + 1, budget)) return false;
            u32 rank, nsizes, nlo;
            if (!cli_uncompress(p, end, &rank) || !cli_uncompress(p, end, &nsizes) || rank > 32 || nsizes > rank) return false;
            u32 sizes[32] = {};
            i32 lo[32] = {};
            for (u32 i = 0; i < nsizes; ++i)
                if (!cli_uncompress(p, end, &sizes[i])) return false;
            if (!cli_uncompress(p, end, &nlo) || nlo > rank) return false;
            for (u32 i = 0; i < nlo; ++i)
                if (!cli_uncompress_signed(p, end, &lo[i])) return false;
            cli_put(o, "[");
            for (u32 i = 0; i < rank; ++i) {
                if (i) cli_put(o, ",");
                if (i < nlo && i < nsizes) cli_putf(o, "%d...%lld", lo[i], (long long)((i64)lo[i] + (i64)sizes[i] - 1));
                else if (i < nlo) cli_putf(o, "%d...", lo[i]);
                else if (i < nsizes) cli_putf(o, "%u", sizes[i]);
            }
            cli_put(o, "]");
            return true;
        }
        case ET_FNPTR:
            cli_put(o, "method ");
            return method_sig_rest(o, m, p, end, ctx, depth + 1, true, budget);
        case ET_SENTINEL:
            cli_put(o, "...");
            return true;
        case 0x3E:                          // ReadyToRun ELEMENT_TYPE_CANON_ZAPSIG: shared code's canonical type
            cli_put(o, "__Canon");
            return true;
        default:
            cli_putf(o, "<et 0x%02X>", et);
            return false;
    }
}

const char* conv_text(u8 conv) {
    switch (conv & 0x0F) {
        case CLI_CC_VARARG: return "vararg ";
        case CLI_CC_C: return "unmanaged cdecl ";
        case CLI_CC_STDCALL: return "unmanaged stdcall ";
        case CLI_CC_THISCALL: return "unmanaged thiscall ";
        case CLI_CC_FASTCALL: return "unmanaged fastcall ";
        case CLI_CC_UNMANAGED: return "unmanaged ";
        default: return "";
    }
}

// Function pointer: "ret *(params)" after the calling-convention byte.
bool method_sig_rest(CliOut* o, const CliMeta* m, const u8** p, const u8* end, const CliGenCtx* ctx, u32 depth, bool fnptr, u32* budget) {
    if (*p >= end) return false;
    CliMethodSig s;
    if (!cli_method_sig(*p, (u32)(end - *p), &s)) return false;
    if (s.conv & CLI_CC_HASTHIS) cli_put(o, "instance ");
    if (s.conv & CLI_CC_EXPLICITTHIS) cli_put(o, "explicit ");
    cli_put(o, conv_text(s.conv));
    const u8* q = s.ret;
    if (!sig_type(o, m, &q, end, ctx, depth + 1, budget)) return false;
    cli_put(o, fnptr ? " *(" : "(");
    for (u32 i = 0; i < s.param_count; ++i) {
        if (i) cli_put(o, ", ");
        if (q < end && *q == ET_SENTINEL) { ++q; cli_put(o, "..., "); }
        if (!sig_type(o, m, &q, end, ctx, depth + 1, budget)) return false;
    }
    cli_put(o, ")");
    *p = q;
    return true;
}

}  // namespace

// ---- writer ----

void cli_put(CliOut* o, const char* s, u32 len) {
    if (!o->cap) return;
    if (len == 0xFFFFFFFFu) len = (u32)strlen(s);
    if (o->n + 1 >= o->cap) { o->full = o->full || len; return; }
    u32 room = o->cap - 1 - o->n;
    if (len > room) { len = room; o->full = true; }
    memcpy(o->buf + o->n, s, len);
    o->n += len;
    o->buf[o->n] = 0;
}

void cli_putf(CliOut* o, const char* fmt, ...) {
    char tmp[512];
    va_list ap;
    va_start(ap, fmt);
    const int k = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (k > 0) cli_put(o, tmp, (u32)(k < (int)sizeof(tmp) ? k : (int)sizeof(tmp) - 1));
}

// ---- types ----

u32 cli_enclosing(const CliMeta* m, u32 rid) {
    const u32 r = cli_find_first(m, CLT_NESTEDCLASS, 0, rid);
    return r ? cli_cell(m, CLT_NESTEDCLASS, r, 1) : 0;
}

void cli_type_tok(CliOut* o, const CliMeta* m, u32 tok, const CliGenCtx* ctx) {
    u32 budget = MAX_SIG_STEPS;
    type_tok(o, m, tok, ctx, 0, &budget);
}

void cli_type_fullname(CliOut* o, const CliMeta* m, u32 tok) {
    const u32 rid = cli_tok_rid(tok);
    if (!cli_tok_valid(m, tok)) return;
    if (cli_tok_table(tok) == CLT_TYPEDEF) {
        u32 chain[16], n = 0;
        for (u32 r = rid; r && n < 16; r = cli_enclosing(m, r)) {
            bool seen = false;
            for (u32 i = 0; i < n; ++i) seen |= chain[i] == r;
            if (seen) break;
            chain[n++] = r;
        }
        for (u32 i = n; i-- > 0;) {
            const char* ns = cli_string(m, cli_cell(m, CLT_TYPEDEF, chain[i], 2));
            if (i == n - 1 && ns[0]) { cli_put(o, ns); cli_put(o, "."); }
            cli_put(o, cli_string(m, cli_cell(m, CLT_TYPEDEF, chain[i], 1)));
            if (i) cli_put(o, "+");
        }
    } else if (cli_tok_table(tok) == CLT_TYPEREF) {
        CliOut t = *o;
        typeref_name(&t, m, rid, 0, false);
        for (u32 i = o->n; i < t.n; ++i)
            if (t.buf[i] == '/') t.buf[i] = '+';
        *o = t;
    }
}

bool cli_sig_type(CliOut* o, const CliMeta* m, const u8** p, const u8* end, const CliGenCtx* ctx) {
    u32 budget = MAX_SIG_STEPS;
    return sig_type(o, m, p, end, ctx, 0, &budget);
}

bool cli_method_sig(const u8* p, u32 n, CliMethodSig* s) {
    *s = {};
    const u8* end = p + n;
    if (!n) return false;
    s->conv = *p++;
    s->end = end;
    const u8 kind = s->conv & 0x0F;
    if (kind == CLI_CC_FIELD || kind == CLI_CC_LOCAL || kind == CLI_CC_GENERICINST || kind > CLI_CC_UNMANAGED) return false;
    if ((s->conv & CLI_CC_GENERIC) && !cli_uncompress(&p, end, &s->gen_count)) return false;
    if (!cli_uncompress(&p, end, &s->param_count) || s->param_count > 0xFFFF) return false;
    s->ret = p;
    return p < end;
}

bool cli_sig_prefix(CliOut* o, const CliMeta* m, const CliMethodSig* s, const CliGenCtx* ctx) {
    if (s->conv & CLI_CC_HASTHIS) cli_put(o, "instance ");
    if (s->conv & CLI_CC_EXPLICITTHIS) cli_put(o, "explicit ");
    cli_put(o, conv_text(s->conv));
    const u8* q = s->ret;
    u32 budget = MAX_SIG_STEPS;
    const bool ok = sig_type(o, m, &q, s->end, ctx, 0, &budget);
    cli_put(o, " ");
    return ok;
}

bool cli_sig_params(CliOut* o, const CliMeta* m, const CliMethodSig* s, const CliGenCtx* ctx) {
    const u8* q = s->ret;
    CliOut sink = cli_out(nullptr, 0);
    u32 budget = MAX_SIG_STEPS;
    if (!sig_type(&sink, m, &q, s->end, ctx, 0, &budget)) { cli_put(o, "(?)"); return false; }
    cli_put(o, "(");
    for (u32 i = 0; i < s->param_count; ++i) {
        if (i) cli_put(o, ", ");
        if (q < s->end && *q == ET_SENTINEL) { ++q; cli_put(o, "..., "); }
        if (!sig_type(o, m, &q, s->end, ctx, 0, &budget)) { cli_put(o, ")"); return false; }
    }
    cli_put(o, ")");
    return true;
}

bool cli_sig_text(CliOut* o, const CliMeta* m, const u8* p, u32 n, const char* name, const CliGenCtx* ctx) {
    if (!n) return false;
    const u8* end = p + n;
    const u8 kind = p[0] & 0x0F;
    u32 budget = MAX_SIG_STEPS;
    if (p[0] == CLI_CC_FIELD) {
        ++p;
        const bool ok = sig_type(o, m, &p, end, ctx, 0, &budget);
        if (name) { cli_put(o, " "); cli_put(o, name); }
        return ok;
    }
    if (p[0] == CLI_CC_LOCAL || p[0] == CLI_CC_GENERICINST) {
        const bool locals = p[0] == CLI_CC_LOCAL;
        ++p;
        u32 count;
        if (!cli_uncompress(&p, end, &count)) return false;
        cli_put(o, locals ? "(" : "<");
        for (u32 i = 0; i < count; ++i) {
            if (i) cli_put(o, ", ");
            if (!sig_type(o, m, &p, end, ctx, 0, &budget)) return false;
        }
        cli_put(o, locals ? ")" : ">");
        return true;
    }
    if (kind <= CLI_CC_UNMANAGED && kind != CLI_CC_FIELD && kind != CLI_CC_LOCAL) {
        CliMethodSig s;
        if (!cli_method_sig(p, n, &s)) return false;
        bool ok = cli_sig_prefix(o, m, &s, ctx);
        if (name) cli_put(o, name);
        return cli_sig_params(o, m, &s, ctx) && ok;
    }
    return sig_type(o, m, &p, end, ctx, 0, &budget);     // TypeSpec
}

bool cli_sig_blob(CliOut* o, const CliMeta* m, u32 blob, const char* name, const CliGenCtx* ctx) {
    const u8* p;
    u32 n;
    if (!cli_blob(m, blob, &p, &n)) return false;
    return cli_sig_text(o, m, p, n, name, ctx);
}

bool cli_type_sig_blob(CliOut* o, const CliMeta* m, u32 blob, const CliGenCtx* ctx) {
    const u8* p;
    u32 n;
    if (!cli_blob(m, blob, &p, &n) || !n) return false;
    const u8* end = p + n;
    u32 budget = MAX_SIG_STEPS;
    return sig_type(o, m, &p, end, ctx, 0, &budget);
}

u8 cli_field_elem(const CliMeta* m, u32 blob) {
    const u8* p;
    u32 n;
    if (!cli_blob(m, blob, &p, &n) || n < 2 || p[0] != CLI_CC_FIELD) return 0;
    const u8* end = p + n;
    ++p;
    while (p < end && (*p == ET_CMOD_OPT || *p == ET_CMOD_REQD)) {
        ++p;
        u32 tok;
        if (!read_tdor(&p, end, &tok)) return 0;
    }
    return p < end ? *p : 0;
}

void cli_member_text(CliOut* o, const CliMeta* m, u32 tok, const CliGenCtx* ctx) {
    const u32 rid = cli_tok_rid(tok);
    if (!cli_tok_valid(m, tok)) { cli_putf(o, "<token 0x%08X>", tok); return; }
    switch (cli_tok_table(tok)) {
        case CLT_METHODDEF: case CLT_FIELD: {
            const bool method = cli_tok_table(tok) == CLT_METHODDEF;
            const u32 owner = cli_owner_type(m, tok);
            char nb[1024];
            CliOut name = cli_out(nb, sizeof(nb));
            if (owner) { typedef_name(&name, m, owner, 0); cli_put(&name, "::"); }
            cli_put(&name, cli_string(m, cli_cell(m, method ? CLT_METHODDEF : CLT_FIELD, rid, method ? 3 : 1)));
            cli_sig_blob(o, m, cli_cell(m, method ? CLT_METHODDEF : CLT_FIELD, rid, method ? 4 : 2), nb, ctx);
            return;
        }
        case CLT_MEMBERREF: {
            const u32 parent = cli_coded_token(CLC_MEMBERREFPARENT, cli_cell(m, CLT_MEMBERREF, rid, 0));
            char nb[1024];
            CliOut name = cli_out(nb, sizeof(nb));
            if (cli_tok_table(parent) == CLT_METHODDEF) {       // vararg call site: the definition's owner
                if (const u32 owner = cli_owner_type(m, parent)) { typedef_name(&name, m, owner, 0); cli_put(&name, "::"); }
            } else if (cli_tok_table(parent) == CLT_MODULEREF) cli_putf(&name, "[.module %s]::", cli_string(m, cli_cell(m, CLT_MODULEREF, cli_tok_rid(parent), 0)));
            else if (parent) { u32 budget = MAX_SIG_STEPS; type_tok(&name, m, parent, ctx, 0, &budget); cli_put(&name, "::"); }
            cli_put(&name, cli_string(m, cli_cell(m, CLT_MEMBERREF, rid, 1)));
            cli_sig_blob(o, m, cli_cell(m, CLT_MEMBERREF, rid, 2), nb, ctx);
            return;
        }
        case CLT_METHODSPEC: {
            const u32 meth = cli_coded_token(CLC_METHODDEFORREF, cli_cell(m, CLT_METHODSPEC, rid, 0));
            char inst[512];
            CliOut io = cli_out(inst, sizeof(inst));
            cli_sig_blob(&io, m, cli_cell(m, CLT_METHODSPEC, rid, 1), nullptr, ctx);
            // Insert the instantiation between the name and the parameters: print the method, then splice.
            char whole[1536];
            CliOut w = cli_out(whole, sizeof(whole));
            cli_member_text(&w, m, meth, ctx);
            const char* paren = nullptr;
            int level = 0;
            for (u32 i = w.n; i-- > 0;) {                // the parameter list's '(' matching the last ')'
                if (whole[i] == ')') ++level;
                else if (whole[i] == '(' && --level == 0) { paren = whole + i; break; }
            }
            if (paren) {
                cli_put(o, whole, (u32)(paren - whole));
                cli_put(o, inst);
                cli_put(o, paren);
            } else {
                cli_put(o, whole);
                cli_put(o, inst);
            }
            return;
        }
        default: { u32 budget = MAX_SIG_STEPS; type_tok(o, m, tok, ctx, 0, &budget); }
    }
}

// ---- strings ----

void cli_put_utf16(CliOut* o, const u8* p, u32 units, u32 max_units) {
    cli_put(o, "\"");
    for (u32 i = 0; i < units && i < max_units; ++i) {
        u32 c = (u32)p[2 * i] | (u32)p[2 * i + 1] << 8;
        if (c >= 0xD800 && c < 0xDC00 && i + 1 < units) {
            const u32 d = (u32)p[2 * i + 2] | (u32)p[2 * i + 3] << 8;
            if (d >= 0xDC00 && d < 0xE000) { c = 0x10000 + ((c - 0xD800) << 10) + (d - 0xDC00); ++i; }
        }
        char t[8];
        switch (c) {
            case '"': cli_put(o, "\\\""); continue;
            case '\\': cli_put(o, "\\\\"); continue;
            case '\n': cli_put(o, "\\n"); continue;
            case '\r': cli_put(o, "\\r"); continue;
            case '\t': cli_put(o, "\\t"); continue;
            case 0: cli_put(o, "\\0"); continue;
            default: break;
        }
        if (c < 0x20 || c == 0x7F || (c >= 0xD800 && c < 0xE000)) { cli_putf(o, "\\u%04X", c); continue; }
        u32 k = 0;
        if (c < 0x80) t[k++] = (char)c;
        else if (c < 0x800) { t[k++] = (char)(0xC0 | c >> 6); t[k++] = (char)(0x80 | (c & 0x3F)); }
        else if (c < 0x10000) { t[k++] = (char)(0xE0 | c >> 12); t[k++] = (char)(0x80 | (c >> 6 & 0x3F)); t[k++] = (char)(0x80 | (c & 0x3F)); }
        else {
            t[k++] = (char)(0xF0 | c >> 18); t[k++] = (char)(0x80 | (c >> 12 & 0x3F));
            t[k++] = (char)(0x80 | (c >> 6 & 0x3F)); t[k++] = (char)(0x80 | (c & 0x3F));
        }
        cli_put(o, t, k);
    }
    if (units > max_units) cli_put(o, "...");
    cli_put(o, "\"");
}

// ---- custom attributes ----

namespace {

struct CaType {
    u8 et;                      // primitive / ET_STRING; CA_TYPE (System.Type), CA_BOXED (object), ET_SZARRAY
    u8 elem_et;                 // ET_SZARRAY: element kind (same encoding, one level); enums: underlying primitive
    bool is_enum, elem_enum;
    u8 elem_under;
    char label[160];            // enum / array label for printing
};

// Underlying primitive of a local enum TypeDef (its instance field "value__"), else int32.
u8 enum_underlying(const CliMeta* m, u32 tok) {
    if (cli_tok_table(tok) != CLT_TYPEDEF || !cli_tok_valid(m, tok)) return ET_I4;
    u32 a, b;
    cli_list(m, CLT_TYPEDEF, cli_tok_rid(tok), 4, CLT_FIELD, &a, &b);
    for (u32 i = a; i < b; ++i) {
        const u32 f = cli_list_row(m, CLT_FIELD, i);
        if (!(cli_cell(m, CLT_FIELD, f, 0) & 0x10)) {           // not static
            const u8 et = cli_field_elem(m, cli_cell(m, CLT_FIELD, f, 2));
            if (et >= ET_BOOLEAN && et <= ET_U8) return et;
            if (et == ET_I || et == ET_U) return et;
        }
    }
    return ET_I4;
}

u32 typedef_by_fullname(const CliMeta* m, const char* name, u32 len) {
    const u32 rows = cli_rows(m, CLT_TYPEDEF);
    for (u32 r = 1; r <= rows; ++r) {
        char buf[512];
        CliOut o = cli_out(buf, sizeof(buf));
        cli_type_fullname(&o, m, cli_tok(CLT_TYPEDEF, r));
        if (o.n == len && !memcmp(buf, name, len)) return r;
    }
    return 0;
}

bool is_system_type(const CliMeta* m, u32 tok) {
    if (!cli_tok_valid(m, tok)) return false;
    const u8 tbl = cli_tok_table(tok);
    if (tbl != CLT_TYPEREF && tbl != CLT_TYPEDEF) return false;
    return !strcmp(cli_string(m, cli_cell(m, tbl, cli_tok_rid(tok), 1)), "Type") &&
           !strcmp(cli_string(m, cli_cell(m, tbl, cli_tok_rid(tok), 2)), "System");
}

// From a constructor parameter type (signature syntax).
bool ca_type_sig(const CliMeta* m, const u8** p, const u8* end, CaType* t, bool elem) {
    while (*p < end && (**p == ET_CMOD_OPT || **p == ET_CMOD_REQD)) {
        ++*p;
        u32 tok;
        if (!read_tdor(p, end, &tok)) return false;
    }
    if (*p >= end) return false;
    const u8 et = *(*p)++;
    if ((et >= ET_BOOLEAN && et <= ET_STRING)) { t->et = et; return true; }
    if (et == ET_OBJECT) { t->et = CA_BOXED; return true; }
    if (et == ET_CLASS || et == ET_VALUETYPE) {
        u32 tok;
        if (!read_tdor(p, end, &tok)) return false;
        if (et == ET_CLASS) {
            if (!is_system_type(m, tok)) return false;
            t->et = CA_TYPE;
            return true;
        }
        t->et = enum_underlying(m, tok);
        t->is_enum = true;
        CliOut o = cli_out(t->label, sizeof(t->label));
        cli_type_tok(&o, m, tok, nullptr);
        return true;
    }
    if (et == ET_SZARRAY && !elem) {
        CaType e = {};
        if (!ca_type_sig(m, p, end, &e, true)) return false;
        t->et = ET_SZARRAY;
        t->elem_et = e.et;
        t->elem_enum = e.is_enum;
        if (e.is_enum) snprintf(t->label, sizeof(t->label), "%s", e.label);
        return true;
    }
    return false;
}

bool ser_string(const u8** p, const u8* end, const u8** s, u32* n, bool* null) {
    *null = false;
    if (*p < end && **p == 0xFF) { ++*p; *null = true; *s = nullptr; *n = 0; return true; }
    u32 len;
    if (!cli_uncompress(p, end, &len) || len > (u64)(end - *p)) return false;
    *s = *p;
    *n = len;
    *p += len;
    return true;
}

// From a named argument / boxed value (FieldOrPropType encoding).
bool ca_type_named(const CliMeta* m, const u8** p, const u8* end, CaType* t, bool elem) {
    if (*p >= end) return false;
    const u8 et = *(*p)++;
    if (et >= ET_BOOLEAN && et <= ET_STRING) { t->et = et; return true; }
    if (et == CA_TYPE || et == CA_BOXED) { t->et = et; return true; }
    if (et == CA_ENUM) {
        const u8* s;
        u32 n;
        bool null;
        if (!ser_string(p, end, &s, &n, &null) || null) return false;
        u32 len = 0;                                // assembly-qualified: the type name ends at the first ','
        while (len < n && s[len] != ',') ++len;
        const u32 rid = typedef_by_fullname(m, (const char*)s, len);
        t->et = rid ? enum_underlying(m, cli_tok(CLT_TYPEDEF, rid)) : ET_I4;
        t->is_enum = true;
        snprintf(t->label, sizeof(t->label), "%.*s", (int)(len < 150 ? len : 150), (const char*)s);
        return true;
    }
    if (et == ET_SZARRAY && !elem) {
        CaType e = {};
        if (!ca_type_named(m, p, end, &e, true)) return false;
        t->et = ET_SZARRAY;
        t->elem_et = e.et;
        t->elem_enum = e.is_enum;
        if (e.is_enum) snprintf(t->label, sizeof(t->label), "%s", e.label);
        return true;
    }
    return false;
}

void put_double(CliOut* o, double v) {
    char b[64];
    snprintf(b, sizeof(b), "%.15g", v);
    if (strtod(b, nullptr) != v) snprintf(b, sizeof(b), "%.17g", v);
    cli_put(o, b);
}

bool ca_value(CliOut* o, const CliMeta* m, const CaType* t, const u8** p, const u8* end, u32 depth);

bool ca_scalar(CliOut* o, const CliMeta* m, u8 et, bool is_enum, const char* label, const u8** p, const u8* end, u32 depth) {
    auto need = [&](u32 n) { return (u64)(end - *p) >= n; };
    u64 v = 0;
    u32 size = 0;
    switch (et) {
        case ET_BOOLEAN: case ET_I1: case ET_U1: size = 1; break;
        case ET_CHAR: case ET_I2: case ET_U2: size = 2; break;
        case ET_I4: case ET_U4: case ET_R4: size = 4; break;
        case ET_I8: case ET_U8: case ET_R8: case ET_I: case ET_U: size = 8; break;
        case ET_STRING: case CA_TYPE: {
            const u8* s;
            u32 n;
            bool null;
            if (!ser_string(p, end, &s, &n, &null)) return false;
            cli_put(o, et == ET_STRING ? "string(" : "type(");
            if (null) cli_put(o, "null");
            else {
                cli_put(o, "\"");
                for (u32 i = 0; i < n && i < 400; ++i) {
                    const char c = (char)s[i];
                    if (c == '"' || c == '\\') { char e[2] = { '\\', c }; cli_put(o, e, 2); }
                    else if ((u8)c < 0x20) cli_putf(o, "\\x%02X", (u8)c);
                    else cli_put(o, &c, 1);
                }
                if (n > 400) cli_put(o, "...");
                cli_put(o, "\"");
            }
            cli_put(o, ")");
            return true;
        }
        case CA_BOXED: {
            CaType bt = {};
            if (depth > 4 || !ca_type_named(m, p, end, &bt, false)) return false;
            return ca_value(o, m, &bt, p, end, depth + 1);
        }
        default: return false;
    }
    if (!need(size)) return false;
    memcpy(&v, *p, size);
    *p += size;
    if (is_enum) { cli_putf(o, "%s(%lld)", label, et == ET_I1 ? (long long)(i8)v : et == ET_I2 ? (long long)(i16)v : et == ET_I4 ? (long long)(i32)v : (long long)v); return true; }
    switch (et) {
        case ET_BOOLEAN: cli_put(o, v ? "bool(true)" : "bool(false)"); break;
        case ET_CHAR: if (v >= 0x20 && v < 0x7F) cli_putf(o, "char('%c')", (char)v); else cli_putf(o, "char(0x%04X)", (u32)v); break;
        case ET_I1: cli_putf(o, "int8(%d)", (i8)v); break;
        case ET_U1: cli_putf(o, "uint8(%u)", (u8)v); break;
        case ET_I2: cli_putf(o, "int16(%d)", (i16)v); break;
        case ET_U2: cli_putf(o, "uint16(%u)", (u16)v); break;
        case ET_I4: cli_putf(o, "int32(%d)", (i32)v); break;
        case ET_U4: cli_putf(o, "uint32(%u)", (u32)v); break;
        case ET_I8: case ET_I: cli_putf(o, "int64(%lld)", (long long)v); break;
        case ET_U8: case ET_U: cli_putf(o, "uint64(%llu)", (unsigned long long)v); break;
        case ET_R4: { f32 f; memcpy(&f, &v, 4); cli_put(o, "float32("); put_double(o, f); cli_put(o, ")"); break; }
        case ET_R8: { double d; memcpy(&d, &v, 8); cli_put(o, "float64("); put_double(o, d); cli_put(o, ")"); break; }
    }
    return true;
}

bool ca_value(CliOut* o, const CliMeta* m, const CaType* t, const u8** p, const u8* end, u32 depth) {
    if (t->et != ET_SZARRAY) return ca_scalar(o, m, t->et, t->is_enum, t->label, p, end, depth);
    if (end - *p < 4) return false;
    u32 count;
    memcpy(&count, *p, 4);
    *p += 4;
    const char* ename = t->elem_enum ? t->label : t->elem_et == CA_TYPE ? "type" : t->elem_et == CA_BOXED ? "object" : prim_name(t->elem_et);
    if (count == 0xFFFFFFFFu) { cli_putf(o, "%s[](null)", ename ? ename : "?"); return true; }
    if (count > (u64)(end - *p)) return false;     // every element takes at least one byte
    cli_putf(o, "%s[]{", ename ? ename : "?");
    for (u32 i = 0; i < count; ++i) {
        if (i) cli_put(o, ", ");
        if (!ca_scalar(o, m, t->elem_et, t->elem_enum, t->label, p, end, depth)) return false;
    }
    cli_put(o, "}");
    return true;
}

bool ctor_sig(const CliMeta* m, u32 ctor, const u8** p, u32* n) {
    const u32 rid = cli_tok_rid(ctor);
    if (!cli_tok_valid(m, ctor)) return false;
    if (cli_tok_table(ctor) == CLT_METHODDEF) return cli_blob(m, cli_cell(m, CLT_METHODDEF, rid, 4), p, n);
    if (cli_tok_table(ctor) == CLT_MEMBERREF) return cli_blob(m, cli_cell(m, CLT_MEMBERREF, rid, 2), p, n);
    return false;
}

}  // namespace

u32 cli_ca_type(const CliMeta* m, u32 ctor) {
    if (!cli_tok_valid(m, ctor)) return 0;
    if (cli_tok_table(ctor) == CLT_MEMBERREF) {
        const u32 parent = cli_coded_token(CLC_MEMBERREFPARENT, cli_cell(m, CLT_MEMBERREF, cli_tok_rid(ctor), 0));
        return cli_tok_table(parent) == CLT_TYPEREF || cli_tok_table(parent) == CLT_TYPEDEF ? parent : 0;
    }
    if (cli_tok_table(ctor) == CLT_METHODDEF) {
        const u32 t = cli_owner_type(m, ctor);
        return t ? cli_tok(CLT_TYPEDEF, t) : 0;
    }
    return 0;
}

bool cli_ca_text(CliOut* o, const CliMeta* m, u32 ctor, const u8* p, u32 n) {
    const u8* sp;
    u32 sn;
    CliMethodSig s;
    if (!ctor_sig(m, ctor, &sp, &sn) || !cli_method_sig(sp, sn, &s)) { cli_put(o, "(?)"); return false; }
    const u8* end = p + n;
    if (n < 2 || p[0] != 1 || p[1] != 0) { cli_put(o, "(bad prolog)"); return false; }
    p += 2;
    const u8* q = s.ret;
    CliOut sink = cli_out(nullptr, 0);
    if (!cli_sig_type(&sink, m, &q, s.end, nullptr)) return false;
    cli_put(o, "(");
    for (u32 i = 0; i < s.param_count; ++i) {
        CaType t = {};
        if (i) cli_put(o, ", ");
        if (!ca_type_sig(m, &q, s.end, &t, false) || !ca_value(o, m, &t, &p, end, 0)) { cli_put(o, "?)"); return false; }
    }
    cli_put(o, ")");
    if (end - p < 2) return p == end;
    const u32 named = (u32)p[0] | (u32)p[1] << 8;
    p += 2;
    if (!named) return true;
    cli_put(o, " {");
    for (u32 i = 0; i < named; ++i) {
        if (end - p < 2) { cli_put(o, "?}"); return false; }
        const u8 kind = *p++;
        CaType t = {};
        const u8* nm;
        u32 nn;
        bool null;
        if ((kind != CA_FIELD && kind != CA_PROPERTY) || !ca_type_named(m, &p, end, &t, false) || !ser_string(&p, end, &nm, &nn, &null)) {
            cli_put(o, "?}");
            return false;
        }
        if (i) cli_put(o, ", ");
        cli_putf(o, "%s %.*s=", kind == CA_FIELD ? "field" : "property", (int)(nn < 200 ? nn : 200), null ? "" : (const char*)nm);
        if (!ca_value(o, m, &t, &p, end, 0)) { cli_put(o, "?}"); return false; }
    }
    cli_put(o, "}");
    return true;
}

bool cli_ca_first_string(const CliMeta* m, const u8* p, u32 n, char* buf, u32 cap) {
    (void)m;
    if (cap) buf[0] = 0;
    const u8* end = p + n;
    if (n < 3 || p[0] != 1 || p[1] != 0) return false;
    p += 2;
    const u8* s;
    u32 len;
    bool null;
    if (!ser_string(&p, end, &s, &len, &null) || null || !cap) return false;
    if (len >= cap) len = cap - 1;
    memcpy(buf, s, len);
    buf[len] = 0;
    return true;
}
