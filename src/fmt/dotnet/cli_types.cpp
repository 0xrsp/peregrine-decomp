// Prototypes of ReadyToRun bodies (docs/MANAGED.md §3.2): each precompiled method's signature becomes a C function
// type in the database's type table, keyed by the native body's address (DebugTypes.funcs, like PDB procedures), so
// the decompiler and the listing know the argument count and kinds. Managed code on x64 Windows uses the platform
// calling convention: `this` first for instance methods, then the parameters; object references, strings, arrays,
// pointers and byrefs are pointers; value types of 1 / 2 / 4 / 8 bytes travel in a register, larger ones by reference
// (unknown external value types are treated as pointers). Generic methods with shared code may take a hidden
// instantiation argument the signature doesn't show.
#include "fmt/dotnet/cli_module.h"
#include "fmt/dotnet/cli_sig.h"
#include "types/convert.h"
#include "types/types.h"
#include <stdio.h>
#include <string.h>

namespace {

// C spelling of a signature type (advances p). Unknown / complex types become "void*".
const char* c_type(const CliMeta* m, const u8** p, const u8* end, u32 depth = 0) {
    if (*p >= end || depth > 16) return "void*";
    const u8 et = *(*p)++;
    switch (et) {
        case 0x01: return "void";
        case 0x02: case 0x05: return "unsigned char";
        case 0x03: case 0x07: return "unsigned short";
        case 0x04: return "signed char";
        case 0x06: return "short";
        case 0x08: return "int";
        case 0x09: return "unsigned int";
        case 0x0A: return "long long";
        case 0x0B: return "unsigned long long";
        case 0x0C: return "float";
        case 0x0D: return "double";
        case 0x18: return "long long";
        case 0x19: return "unsigned long long";
        case 0x0E: case 0x1C: case 0x13: case 0x1E: case 0x16: { // string, object, generic vars, typedref
            u32 n;
            if (et == 0x13 || et == 0x1E) cli_uncompress(p, end, &n);
            return "void*";
        }
        case 0x0F: case 0x10: case 0x1D: case 0x45:          // pointer, byref, szarray, pinned: skip the element type
            c_type(m, p, end, depth + 1);
            return "void*";
        case 0x1F: case 0x20: {                               // custom modifier
            u32 v;
            if (!cli_uncompress(p, end, &v)) return "void*";
            return c_type(m, p, end, depth + 1);
        }
        case 0x11: case 0x12: {                               // valuetype / class
            u32 v;
            cli_uncompress(p, end, &v);
            if (et == 0x12) return "void*";
            // Enums of this module: their underlying type; other value types: by reference (size unknown).
            const u32 tok = cli_coded_token(CLC_TYPEDEFORREF, v);
            if (cli_tok_table(tok) == CLT_TYPEDEF && cli_tok_valid(m, tok)) {
                const u32 ext = cli_coded_token(CLC_TYPEDEFORREF, cli_cell(m, CLT_TYPEDEF, cli_tok_rid(tok), 3));
                if (cli_tok_table(ext) == CLT_TYPEREF && !strcmp(cli_string(m, cli_cell(m, CLT_TYPEREF, cli_tok_rid(ext), 1)), "Enum")) return "int";
            }
            return "void*";
        }
        case 0x15: {                                          // generic instantiation: skip it
            if (*p >= end) return "void*";
            ++*p;
            u32 v, n;
            if (!cli_uncompress(p, end, &v) || !cli_uncompress(p, end, &n)) return "void*";
            if (n > 256) { *p = end; return "void*"; }
            for (u32 i = 0; i < n && *p < end; ++i) c_type(m, p, end, depth + 1);
            return "void*";
        }
        case 0x14: {                                          // general array
            c_type(m, p, end, depth + 1);
            u32 rank, ns, nl, x;
            if (!cli_uncompress(p, end, &rank) || !cli_uncompress(p, end, &ns) || ns > 64) { *p = end; return "void*"; }
            for (u32 i = 0; i < ns && *p < end; ++i) cli_uncompress(p, end, &x);
            if (!cli_uncompress(p, end, &nl) || nl > 64) { *p = end; return "void*"; }
            for (u32 i = 0; i < nl && *p < end; ++i) cli_uncompress(p, end, &x);
            return "void*";
        }
        case 0x1B: {                                          // function pointer: skip its signature
            CliMethodSig s;
            if (!cli_method_sig(*p, (u32)(end - *p), &s)) return "void*";
            const u8* q = s.ret;
            c_type(m, &q, end, depth + 1);
            for (u32 i = 0; i < s.param_count && i < 256 && q < end; ++i) {
                if (*q == 0x41) ++q;                           // ET_SENTINEL
                c_type(m, &q, end, depth + 1);
            }
            *p = s.param_count > 256 ? end : q;
            return "void*";
        }
        default: return "void*";
    }
}

// Identifier-safe copy of a parameter name.
void ident(const char* s, char* out, u32 cap) {
    u32 k = 0;
    for (; *s && k + 1 < cap; ++s) {
        const char c = *s;
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || (k && c >= '0' && c <= '9');
        out[k++] = ok ? c : '_';
    }
    out[k] = 0;
}

}  // namespace

bool cli_r2r_types(TypeTable* t, const Image* img, DebugTypes* out) {
    const CliModule* c = cli_module_of(img);
    if (!c || !c->r2r || !c->r2r_count) return false;
    const CliMeta* m = &c->meta;
    char decl[2048], err[160], name[64];
    u32 made = 0;
    for (u32 k = 0; k < c->r2r_count; ++k) {
        const CliR2rMethod& x = c->r2r_methods[k];
        const u8* sp;
        u32 sn;
        CliMethodSig s;
        if (!cli_blob(m, cli_cell(m, CLT_METHODDEF, x.method_rid, 4), &sp, &sn) || !cli_method_sig(sp, sn, &s)) continue;
        const u8* q = s.ret;
        const u8* end = s.end;
        u32 n = (u32)snprintf(decl, sizeof(decl), "%s r2r_%u_%u(", c_type(m, &q, end), x.method_rid, k);
        u32 params = 0;
        if (s.conv & CLI_CC_HASTHIS) {
            n += (u32)snprintf(decl + n, sizeof(decl) - n, "void* this_");
            ++params;
            if (x.needs_generic_ctx && n + 32 < sizeof(decl)) {
                n += (u32)snprintf(decl + n, sizeof(decl) - n, ", void* __generic_ctx");
                ++params;
            }
        } else if (x.needs_generic_ctx && n + 32 < sizeof(decl)) {
            n += (u32)snprintf(decl + n, sizeof(decl) - n, "void* __generic_ctx");
            ++params;
        }
        for (u32 i = 0; i < s.param_count && i < 32 && n + 80 < sizeof(decl); ++i) {
            if (q < end && *q == 0x41) ++q;                   // vararg sentinel
            const char* ty = c_type(m, &q, end);
            const char* pn = cli_param_name(m, x.method_rid, i + 1);
            if (pn) ident(pn, name, sizeof(name));
            else snprintf(name, sizeof(name), "a%u", i + 1);
            n += (u32)snprintf(decl + n, sizeof(decl) - n, "%s%s %s", params++ ? ", " : "", ty, name);
        }
        if ((s.conv & 0x0F) == CLI_CC_VARARG && n + 8 < sizeof(decl)) n += (u32)snprintf(decl + n, sizeof(decl) - n, "%s...", params ? ", " : "");
        else if (!params && n + 8 < sizeof(decl)) n += (u32)snprintf(decl + n, sizeof(decl) - n, "void");
        snprintf(decl + n, sizeof(decl) - n, ");");
        char dn[64];
        const u32 ty = types_parse_decl(t, decl, dn, sizeof(dn), err, sizeof(err));
        if (!ty) continue;
        if (!vec_push(&out->funcs, DebugTyped{ x.begin, ty })) break;
        ++made;
    }
    debug_typed_sort(&out->funcs);
    out->stats.funcs = made;
    return made > 0;
}
