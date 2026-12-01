// Type commands (M6): list / show types, prototypes, user type definitions and headers, applying types to data,
// typed data, equates, exporting a type table as a C header.
#include "api/api.h"
#include "db/db_types.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

const char* kind_label(u8 kind) {
    switch (kind) {
    case TK_STRUCT: return "struct";
    case TK_UNION: return "union";
    case TK_ENUM: return "enum";
    case TK_TYPEDEF: return "typedef";
    default: return "type";
    }
}

const char* cc_label(u8 cc) {
    static const char* const names[CC_COUNT] = { "default", "cdecl", "stdcall", "fastcall", "thiscall", "vectorcall", "win64", "sysv" };
    return cc < CC_COUNT ? names[cc] : "?";
}

// The table a --lib argument names: "program" (default) or a bundled library ("win32-x64", ...). Null if unknown.
const TypeTable* pick_table(CmdCtx* ctx, const char* lib, CmdOut* o) {
    if (!lib || !lib[0] || !_stricmp(lib, "program")) return db_types(ctx->db);
    const TypeLibSet* s = db_typelibs(ctx->db);
    for (u32 i = 0; s && i < s->count; ++i)
        if (!_stricmp(s->libs[i].name, lib)) return &s->libs[i];
    out_error(o, "unknown type library '%s' (program%s%s)", lib, s && s->count ? ", " : "", s && s->count ? s->libs[0].name : "");
    return nullptr;
}

// A named type in the program's table, else in a library (not copied). Writes the table it was found in.
u32 find_anywhere(CmdCtx* ctx, const char* name, const TypeTable** where) {
    const TypeTable* t = db_types(ctx->db);
    if (u32 id = types_find(t, name)) { *where = t; return id; }
    const TypeLibSet* s = db_typelibs(ctx->db);
    for (u32 i = 0; s && i < s->count; ++i)
        if (u32 id = types_find(&s->libs[i], name)) { *where = &s->libs[i]; return id; }
    return 0;
}

const char* table_label(const TypeTable* t) { return t->name[0] ? t->name : "program"; }

void done(CmdOut* o, const char* what) {
    out_text(o, "%s\n", what);
    out_bool(o, "ok", true);
    out_json_str(o, "result", what);
}

bool parse_value(const char* s, u64* v) {
    if (!s || !s[0]) return false;
    char* end = nullptr;
    *v = s[0] == '-' ? (u64)strtoll(s, &end, 0) : strtoull(s, &end, 0);
    return end && !*end;
}

} // namespace

// ---- types ----

static const ArgDesc s_types_args[] = {
    { "filter", ARG_STRING, ARGF_POSITIONAL, "Substring of the type name" },
    { "lib", ARG_STRING, 0, "Table: program (default) or a bundled library (win32-x64, ucrt-x64, posix-x64, uefi-x64, ...)" },
    PAGING_ARGS,
};

static bool cmd_types(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    const TypeTable* t = pick_table(ctx, arg_str(args, "lib"), o);
    if (!t) return false;
    const char* filter = arg_str(args, "filter");
    Pager pg;
    pager_init(&pg, ctx, args);
    out_list_begin(o, "types");
    for (u32 id = T_BUILTIN_COUNT; id < t->types.count; ++id) {
        const Type& x = t->types.data[id];
        if (!x.name || (x.flags & TF_DELETED)) continue;
        if (x.kind != TK_STRUCT && x.kind != TK_UNION && x.kind != TK_ENUM && x.kind != TK_TYPEDEF) continue;
        const char* name = types_str(t, x.name);
        if (!text_matches(name, filter) || !pager_take(&pg, o)) continue;
        out_obj_begin(o, nullptr);
        out_str(o, "kind", kind_label(x.kind), -8);
        out_text(o, " ");
        out_u64(o, "size", type_size(t, id), 6);
        out_text(o, "  ");
        out_str(o, "name", name);
        if ((x.kind == TK_STRUCT || x.kind == TK_UNION) && (x.flags & TF_FORWARD)) out_text(o, "  (declared only)");
        out_bool(o, "declared_only", (x.flags & TF_FORWARD) != 0);
        out_text(o, "\n");
        out_obj_end(o);
    }
    out_list_end(o);
    pager_end(&pg, o, "types");
    return true;
}

static const CmdDesc s_types = { "list_types", "types", "Named types (structs, unions, enums, typedefs) of the program's type "
                                 "table or a bundled library", CG_LISTS, CMD_ARGS(s_types_args), CMD_PAGED, cmd_types };
CMD_REGISTER(s_types);

// ---- type ----

static const ArgDesc s_type_args[] = {
    { "name", ARG_STRING, ARGF_REQUIRED | ARGF_POSITIONAL | ARGF_REST, "Type name (DWORD, struct _PEB, enum color, ...)" },
};

static bool cmd_type(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    char name[512] = {};
    arg_words(args, "name", [](void* u, const char* w, u32 n) {
        char* b = (char*)u;
        const u32 l = (u32)strlen(b);
        if (l + n + 2 < 512) { if (l) b[l] = ' '; memcpy(b + l + (l ? 1 : 0), w, n); b[l + (l ? 1 : 0) + n] = 0; }
    }, name);
    const TypeTable* t = nullptr;
    u32 id = find_anywhere(ctx, name, &t);
    if (!id) {
        char err[256];
        TypeTable* pt = db_types(ctx->db);
        id = db_parse_type(ctx->db, name, err, sizeof(err));
        t = pt;
        if (!id) return out_error(o, "unknown type '%s'", name);
    }
    Vec<char> def = {};
    const Type* x = type_get(t, id);
    if (x->kind == TK_STRUCT || x->kind == TK_UNION || x->kind == TK_ENUM || x->kind == TK_TYPEDEF) types_print_def(t, id, &def);
    else { types_print_decl(t, id, nullptr, &def); vec_push(&def, '\n'); }
    // A typedef of a named record: its definition too.
    const u32 under = types_resolve(t, id);
    const Type* u = type_get(t, under);
    if (x->kind == TK_TYPEDEF && u->name && (u->kind == TK_STRUCT || u->kind == TK_UNION || u->kind == TK_ENUM))
        types_print_def(t, under, &def);
    vec_push(&def, '\0');
    out_text(o, "%s", def.data);
    out_json_str(o, "definition", def.data);
    out_json_str(o, "name", name);
    out_text(o, "// size %u, align %u, from %s\n", type_size(t, id), type_align(t, id), table_label(t));
    out_json_u64(o, "size", type_size(t, id));
    out_json_u64(o, "align", type_align(t, id));
    out_json_str(o, "library", table_label(t));
    vec_free(&def);
    const Type* r = type_get(t, types_resolve(t, id));
    if (r->kind == TK_STRUCT || r->kind == TK_UNION || r->kind == TK_ARRAY) {
        DataField f[256];
        const u32 n = types_data_layout(t, id, f, 256, 16);
        out_list_begin(o, "fields");
        out_text(o, "offset  size  field\n");
        for (u32 i = 1; i < n && i < 256; ++i) {
            char ty[200];
            types_print(t, f[i].type, nullptr, ty, sizeof(ty));
            char fname[128];
            if (f[i].index != ~0u) snprintf(fname, sizeof(fname), "[%u]", f[i].index);
            else snprintf(fname, sizeof(fname), "%s", f[i].name ? types_str(t, f[i].name) : "(anonymous)");
            out_obj_begin(o, nullptr);
            out_text(o, "%04X", f[i].offset);
            out_json_u64(o, "offset", f[i].offset);
            if (f[i].bit_width) out_text(o, ".%-2u", f[i].bit_offset);
            else out_text(o, "   ");
            out_text(o, "%5u  %*s", f[i].bit_width ? f[i].bit_width : f[i].size, (int)(f[i].depth - 1) * 2, "");
            out_json_u64(o, "size", f[i].size);
            if (f[i].bit_width) { out_json_u64(o, "bit_offset", f[i].bit_offset); out_json_u64(o, "bit_width", f[i].bit_width); }
            out_json_u64(o, "depth", f[i].depth);
            out_str(o, "name", fname);
            out_text(o, "  ");
            out_str(o, "type", ty);
            out_text(o, "\n");
            out_obj_end(o);
        }
        out_list_end(o);
    }
    return true;
}

static const CmdDesc s_type = { "get_type", "type", "Definition and layout (offsets, sizes, fields) of a type from the "
                                "program's table or the bundled libraries", CG_CODE, CMD_ARGS(s_type_args), 0, cmd_type };
CMD_REGISTER(s_type);

// ---- proto ----

static const ArgDesc s_proto_args[] = {
    { "symbol", ARG_STRING, ARGF_REQUIRED | ARGF_POSITIONAL, "Function / import address or name, or any symbol name (CreateFileW)" },
};

static bool cmd_proto(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    const char* sym = arg_str(args, "symbol", "");
    const Rva rva = db_resolve(ctx->db, ctx->an, sym);
    u32 f = rva != RVA_NONE ? db_proto_of(ctx->db, rva) : 0;
    char name[256];
    snprintf(name, sizeof(name), "%s", sym);
    if (rva != RVA_NONE) {
        char buf[256];
        const char* n = db_name_at(ctx->db, ctx->an, rva, buf, sizeof(buf));
        if (n && n[0]) snprintf(name, sizeof(name), "%s", n);
    }
    if (!f) f = db_proto_by_name(ctx->db, sym);
    if (!f) return out_error(o, "no prototype known for '%s'", sym);
    const TypeTable* t = db_types(ctx->db);
    ProtoInfo pi;
    types_proto_info(t, f, &pi);
    char decl[1024];
    types_print(t, f, name, decl, sizeof(decl));
    out_text(o, "%s;  // %s\n", decl, cc_label(pi.cc));
    out_json_str(o, "declaration", decl);
    out_json_str(o, "name", name);
    out_json_str(o, "calling_convention", cc_label(pi.cc));
    out_bool(o, "varargs", pi.varargs);
    out_bool(o, "noreturn", pi.noreturn);
    if (o->json) {
        char ty[256];
        types_print(t, pi.ret.type, nullptr, ty, sizeof(ty));
        out_json_str(o, "returns", ty);
        out_list_begin(o, "params");
        for (u32 i = 0; i < pi.param_count && i < PROTO_MAX_PARAMS; ++i) {
            out_obj_begin(o, nullptr);
            types_print(t, pi.params[i].type, nullptr, ty, sizeof(ty));
            out_json_str(o, "name", types_str(t, pi.params[i].name));
            out_json_str(o, "type", ty);
            out_json_u64(o, "size", pi.params[i].size);
            out_obj_end(o);
        }
        out_list_end(o);
    }
    return true;
}

static const CmdDesc s_proto = { "get_prototype", "proto", "Prototype of a function or import (user, debug info, then the "
                                 "bundled type libraries by name)", CG_CODE, CMD_ARGS(s_proto_args), 0, cmd_proto };
CMD_REGISTER(s_proto);

// ---- define_type / parse_header ----

static const ArgDesc s_define_args[] = {
    { "declaration", ARG_STRING, ARGF_REQUIRED | ARGF_POSITIONAL | ARGF_REST,
      "C declarations, e.g. \"struct pt { int x, y; };\" or \"typedef unsigned long u32_t;\"" },
};

static void join_words(void* u, const char* w, u32 n) {
    Vec<char>* v = (Vec<char>*)u;
    if (v->count) vec_push(v, ' ');
    for (u32 i = 0; i < n; ++i) vec_push(v, w[i]);
}

static bool cmd_define(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    Vec<char> text = {};
    arg_words(args, "declaration", join_words, &text);
    vec_push(&text, '\0');
    char err[1024];
    const bool ok = db_define_type(ctx->db, text.data, nullptr, ctx->source, err, sizeof(err));
    vec_free(&text);
    if (!ok) return out_error(o, "%s", err[0] ? err : "nothing to define");
    done(o, "type definitions added");
    return true;
}

static const CmdDesc s_define = { "define_type", "define_type", "Add C type definitions to the program's types; undoable",
                                  CG_EDIT, CMD_ARGS(s_define_args), CMD_MUTATES, cmd_define };
CMD_REGISTER(s_define);

static const ArgDesc s_header_args[] = {
    { "file", ARG_STRING, ARGF_REQUIRED | ARGF_POSITIONAL, "C header file (its relative #includes are followed)" },
};

static bool cmd_header(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    const char* path = arg_str(args, "file", "");
    wchar_t w[1024], full[1024];
    char abs[1024];
    if (!wide_from_utf8(w, 1024, path) || !GetFullPathNameW(w, 1024, full, nullptr) || !utf8_from_wide(abs, sizeof(abs), full))
        return out_error(o, "bad path '%s'", path);
    MappedFile f;
    if (!file_map(&f, full)) return out_error(o, "can't read %s", path);
    Vec<char> text = {};
    if (f.size < 64 * MiB) {
        vec_reserve(&text, (u32)f.size + 1);
        if (f.size) memcpy(text.data, f.data, (size_t)f.size);
        text.count = (u32)f.size;
    }
    file_unmap(&f);
    vec_push(&text, '\0');
    for (u32 i = 0; i + 1 < text.count; ++i)
        if (!text.data[i]) text.data[i] = ' ';                      // the record is a C string
    char err[1024];
    const bool ok = db_define_type(ctx->db, text.data, abs, ctx->source, err, sizeof(err));
    vec_free(&text);
    if (!ok) return out_error(o, "%s", err[0] ? err : "empty header");
    char msg[1100];
    snprintf(msg, sizeof(msg), "parsed %s", path);
    done(o, msg);
    return true;
}

static const CmdDesc s_header = { "parse_header", "parse_header", "Add the types and prototypes of a C header to the program's "
                                  "types; undoable", CG_EDIT, CMD_ARGS(s_header_args), CMD_MUTATES, cmd_header };
CMD_REGISTER(s_header);

// ---- apply_type / data ----

static const ArgDesc s_apply_args[] = {
    { "address", ARG_ADDR, ARGF_REQUIRED | ARGF_POSITIONAL, "Data address or name" },
    { "type", ARG_STRING, ARGF_POSITIONAL | ARGF_REST, "Type (\"GUID\", \"struct _IMAGE_DOS_HEADER\", \"DWORD[4]\"); empty: remove" },
};

static void print_lines(CmdCtx* ctx, CmdOut* o, Rva rva) {
    DataLine lines[256];
    const u32 n = db_data_lines(ctx->db, ctx->an, rva, lines, 256);
    out_list_begin(o, "lines");
    for (u32 i = 0; i < n && i < 256; ++i) {
        const DataLine& l = lines[i];
        out_obj_begin(o, nullptr);
        out_hex(o, "address", ctx_va(ctx, l.rva));
        out_text(o, "  %*s", (int)l.depth * 2, "");
        out_str(o, "name", l.name[0] ? l.name : "");
        out_text(o, l.name[0] ? "  " : "");
        out_str(o, "type", l.type);
        if (l.value[0]) out_text(o, " = ");
        out_str(o, "value", l.value);
        out_text(o, "\n");
        out_obj_end(o);
    }
    out_list_end(o);
}

static bool cmd_apply(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    Rva rva;
    if (!arg_addr(ctx, args, "address", &rva, o)) return false;
    Vec<char> text = {};
    arg_words(args, "type", join_words, &text);
    vec_push(&text, '\0');
    char err[512];
    const bool ok = db_apply_type(ctx->db, rva, text.data, ctx->source, err, sizeof(err));
    const bool removed = !text.data[0];
    vec_free(&text);
    if (!ok) return out_error(o, "%s", err[0] ? err : "out of memory");
    if (removed) { done(o, "type removed"); return true; }
    print_lines(ctx, o, rva);
    out_bool(o, "ok", true);
    return true;
}

static const CmdDesc s_apply = { "apply_type", "apply_type", "Apply a type to the data at an address (defines it as data); "
                                 "undoable", CG_EDIT, CMD_ARGS(s_apply_args), CMD_MUTATES, cmd_apply };
CMD_REGISTER(s_apply);

static const ArgDesc s_data_args[] = {
    { "address", ARG_ADDR, ARGF_REQUIRED | ARGF_POSITIONAL, "Address inside a typed data item" },
};

static bool cmd_data(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    Rva rva;
    if (!arg_addr(ctx, args, "address", &rva, o)) return false;
    if (!db_type_at(ctx->db, rva, nullptr)) return out_error(o, "no type applied at %016llX", (unsigned long long)ctx_va(ctx, rva));
    print_lines(ctx, o, rva);
    return true;
}

static const CmdDesc s_data = { "show_data", "data", "Typed data at an address: fields with types and values (applied or "
                                "debug-info types)", CG_CODE, CMD_ARGS(s_data_args), 0, cmd_data };
CMD_REGISTER(s_data);

// ---- equates ----

static const ArgDesc s_equates_args[] = {
    { "value", ARG_STRING, ARGF_REQUIRED | ARGF_POSITIONAL, "Value (decimal, 0x hex, negative)" },
    { "width", ARG_U32, 0, "Operand width in bytes: 1, 2, 4 (default) or 8" },
    PAGING_ARGS,
};

static bool cmd_equates(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    u64 v;
    if (!parse_value(arg_str(args, "value", ""), &v)) return out_error(o, "bad value '%s'", arg_str(args, "value", ""));
    const u32 width = arg_u32(args, "width", 4);
    if (width != 1 && width != 2 && width != 4 && width != 8) return out_error(o, "width must be 1, 2, 4 or 8");
    DbEquate eq[512];
    const u32 n = db_equates(ctx->db, v, (u8)width, eq, 512);
    Pager pg;
    pager_init(&pg, ctx, args);
    out_list_begin(o, "equates");
    for (u32 i = 0; i < n && i < 512; ++i) {
        if (!pager_take(&pg, o)) continue;
        out_obj_begin(o, nullptr);
        out_str(o, "name", eq[i].name, -40);
        out_text(o, "  ");
        out_str(o, "group", eq[i].group, -24);
        out_text(o, "  ");
        out_str(o, "library", eq[i].lib);
        out_text(o, "\n");
        out_obj_end(o);
    }
    out_list_end(o);
    pager_end(&pg, o, "constants");
    return true;
}

static const CmdDesc s_equates = { "list_equates", "equates", "Named constants (enumerators, #defines) with a value, from the "
                                   "program's types and the bundled libraries", CG_LISTS, CMD_ARGS(s_equates_args), CMD_PAGED,
                                   cmd_equates };
CMD_REGISTER(s_equates);

static const ArgDesc s_set_equate_args[] = {
    { "address", ARG_ADDR, ARGF_REQUIRED | ARGF_POSITIONAL, "Instruction address" },
    { "operand", ARG_U32, ARGF_REQUIRED | ARGF_POSITIONAL, "Operand index (0 = first)" },
    { "name", ARG_STRING, ARGF_POSITIONAL, "Enum (or constant) name; empty: remove" },
};

static bool cmd_set_equate(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    Rva rva;
    if (!arg_addr(ctx, args, "address", &rva, o)) return false;
    const u32 op = arg_u32(args, "operand", 0);
    const char* name = arg_str(args, "name", "");
    if (op > 7) return out_error(o, "operand index out of range");
    if (name[0] && !db_find_type(ctx->db, name) && !types_find_const(db_types(ctx->db), name)) {
        char full[300];
        snprintf(full, sizeof(full), "enum %s", name);
        bool known = db_find_type(ctx->db, full) != 0;
        const TypeLibSet* s = db_typelibs(ctx->db);
        for (u32 i = 0; s && i < s->count && !known; ++i) known = types_find_const(&s->libs[i], name) != 0;
        if (!known) return out_error(o, "unknown enum or constant '%s'", name);
    }
    if (!db_set_equate(ctx->db, rva, (u8)op, name, ctx->source)) return out_error(o, "out of memory");
    done(o, name[0] ? "equate set" : "equate removed");
    return true;
}

static const CmdDesc s_set_equate = { "set_equate", "set_equate", "Show an instruction operand with an enum's (or a constant's) "
                                      "name; undoable", CG_EDIT, CMD_ARGS(s_set_equate_args), CMD_MUTATES, cmd_set_equate };
CMD_REGISTER(s_set_equate);

// ---- typelib_export ----

static const ArgDesc s_export_args[] = {
    { "lib", ARG_STRING, ARGF_POSITIONAL, "program (default) or a bundled library name" },
    { "out", ARG_STRING, 0, "Write the header to this file instead of the output" },
};

static bool cmd_export(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    const TypeTable* t = pick_table(ctx, arg_str(args, "lib"), o);
    if (!t) return false;
    Vec<char> text = {};
    types_export_header(t, &text);
    const char* out = arg_str(args, "out");
    if (out && out[0]) {
        wchar_t w[1024];
        wide_from_utf8(w, 1024, out);
        HANDLE h = CreateFileW(w, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        DWORD written = 0;
        const bool ok = h != INVALID_HANDLE_VALUE && WriteFile(h, text.data, text.count, &written, nullptr) && written == text.count;
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        vec_free(&text);
        if (!ok) return out_error(o, "can't write %s", out);
        char msg[1100];
        snprintf(msg, sizeof(msg), "wrote %s", out);
        done(o, msg);
        return true;
    }
    vec_push(&text, '\0');
    out_text(o, "%s", text.data);
    out_json_str(o, "header", text.data);
    vec_free(&text);
    return true;
}

static const CmdDesc s_export = { "typelib_export", "typelib_export", "A type table (the program's or a bundled library) as a C "
                                  "header", CG_DATABASE, CMD_ARGS(s_export_args), CMD_WRITES, cmd_export };
CMD_REGISTER(s_export);
