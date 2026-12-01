// Annotation commands (all go through the database undo log with the context's source): rename, comments,
// bookmarks, tags, define code / data / string / undefine, function create / delete / set end, prototypes,
// undo / redo / history, listing annotations, save.
#include "db/db_types.h"
#include "api/api.h"
#include <windows.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

static bool edit_failed(CmdOut* o) {
    return out_error(o, "invalid value (names: no spaces or control characters, max 255 bytes) or out of memory");
}

// "rename 0x140001000 -> main" style confirmation, as text and as {"ok": true, ...}.
static void done(CmdOut* o, const char* what) {
    out_text(o, "%s\n", what);
    out_bool(o, "ok", true);
    out_json_str(o, "result", what);
}

// ---- rename ----

static const ArgDesc s_rename_args[] = {
    { "address", ARG_ADDR, ARGF_REQUIRED | ARGF_POSITIONAL, "Address (VA) or current name" },
    { "name", ARG_STRING, ARGF_POSITIONAL, "New name (empty: remove the user name, back to the automatic one)" },
};

static bool cmd_rename(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    Rva rva;
    if (!arg_addr(ctx, args, "address", &rva, o)) return false;
    const char* name = arg_str(args, "name", "");
    if (name[0]) {
        const Rva other = db_resolve(ctx->db, ctx->an, name);
        if (other != RVA_NONE && other != rva)
            return out_error(o, "'%s' already refers to %016llX", name, (unsigned long long)ctx_va(ctx, other));
    }
    char old[256];
    const char* prev = db_name_at(ctx->db, ctx->an, rva, old, sizeof(old));
    char prev_copy[256];
    snprintf(prev_copy, sizeof(prev_copy), "%s", prev ? prev : "");
    if (!db_set_name(ctx->db, rva, name, ctx->source)) return edit_failed(o);
    char msg[700];
    char now[256];
    const char* cur = db_name_at(ctx->db, ctx->an, rva, now, sizeof(now));
    snprintf(msg, sizeof(msg), "renamed %016llX: %s -> %s", (unsigned long long)ctx_va(ctx, rva), prev_copy[0] ? prev_copy : "(none)",
             cur ? cur : "(none)");
    done(o, msg);
    return true;
}

static const CmdDesc s_rename = { "rename", "rename", "Rename an address (function, label, data); undoable", CG_EDIT,
                                  CMD_ARGS(s_rename_args), CMD_MUTATES, cmd_rename };
CMD_REGISTER(s_rename);

// ---- comments ----

static const ArgDesc s_comment_args[] = {
    { "address", ARG_ADDR, ARGF_REQUIRED | ARGF_POSITIONAL, "Address (VA) or name" },
    { "text", ARG_STRING, ARGF_POSITIONAL, "Comment text (empty: remove)" },
    { "kind", ARG_STRING, 0, "eol (default), pre (line before), func (function header) or decomp (decompiler)" },
};

static bool cmd_comment(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    Rva rva;
    if (!arg_addr(ctx, args, "address", &rva, o)) return false;
    u8 kind = CMT_EOL;
    if (arg_has(args, "kind") && !comment_kind_parse(arg_str(args, "kind"), &kind))
        return out_error(o, "kind must be eol, pre, func or decomp");
    if (kind == CMT_FUNC) {     // function comments live at the function start
        u32 f = an_func_at(ctx->an, rva);
        if (f == NONE) f = an_func_containing(ctx->an, rva);
        if (f != NONE) rva = ctx->an->funcs[f].start;
    }
    const char* text = arg_str(args, "text", "");
    if (!db_set_comment(ctx->db, rva, kind, text, ctx->source)) return edit_failed(o);
    char msg[200];
    snprintf(msg, sizeof(msg), "%s comment %s at %016llX", comment_kind_name(kind), text[0] ? "set" : "removed",
             (unsigned long long)ctx_va(ctx, rva));
    done(o, msg);
    return true;
}

static const CmdDesc s_comment = { "set_comment", "comment", "Set or remove a comment (eol / pre / func / decomp); undoable",
                                   CG_EDIT, CMD_ARGS(s_comment_args), CMD_MUTATES, cmd_comment };
CMD_REGISTER(s_comment);

// ---- bookmarks / tags ----

static const ArgDesc s_bookmark_args[] = {
    { "address", ARG_ADDR, ARGF_REQUIRED | ARGF_POSITIONAL, "Address (VA) or name" },
    { "text", ARG_STRING, ARGF_POSITIONAL, "Description" },
    { "remove", ARG_BOOL, 0, "Remove the bookmark instead" },
};

static bool cmd_bookmark(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    Rva rva;
    if (!arg_addr(ctx, args, "address", &rva, o)) return false;
    const bool remove = arg_bool(args, "remove");
    const bool ok = remove ? db_remove_bookmark(ctx->db, rva, ctx->source) : db_set_bookmark(ctx->db, rva, arg_str(args, "text", ""), ctx->source);
    if (!ok) return edit_failed(o);
    char msg[128];
    snprintf(msg, sizeof(msg), "bookmark %s at %016llX", remove ? "removed" : "set", (unsigned long long)ctx_va(ctx, rva));
    done(o, msg);
    return true;
}

static const CmdDesc s_bookmark = { "bookmark", "bookmark", "Add, change or remove a bookmark; undoable", CG_EDIT,
                                    CMD_ARGS(s_bookmark_args), CMD_MUTATES, cmd_bookmark };
CMD_REGISTER(s_bookmark);

static const ArgDesc s_tag_args[] = {
    { "address", ARG_ADDR, ARGF_REQUIRED | ARGF_POSITIONAL, "Address (VA) or name" },
    { "tag", ARG_STRING, ARGF_REQUIRED | ARGF_POSITIONAL, "Tag (no spaces), e.g. crypto, todo" },
    { "remove", ARG_BOOL, 0, "Remove the tag instead" },
};

static bool cmd_tag(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    Rva rva;
    if (!arg_addr(ctx, args, "address", &rva, o)) return false;
    const char* tag = arg_str(args, "tag", "");
    const bool remove = arg_bool(args, "remove");
    const bool ok = remove ? db_remove_tag(ctx->db, rva, tag, ctx->source) : db_add_tag(ctx->db, rva, tag, ctx->source);
    if (!ok) return edit_failed(o);
    char msg[200];
    snprintf(msg, sizeof(msg), "tag '%s' %s at %016llX", tag, remove ? "removed" : "added", (unsigned long long)ctx_va(ctx, rva));
    done(o, msg);
    return true;
}

static const CmdDesc s_tag = { "tag", "tag", "Add or remove a tag on an address; undoable", CG_EDIT, CMD_ARGS(s_tag_args),
                               CMD_MUTATES, cmd_tag };
CMD_REGISTER(s_tag);

// ---- define ----

static const ArgDesc s_define_args[] = {
    { "address", ARG_ADDR, ARGF_REQUIRED | ARGF_POSITIONAL, "Address (VA) or name" },
    { "kind", ARG_STRING, ARGF_REQUIRED | ARGF_POSITIONAL, "code, data, string or undefine" },
    { "size", ARG_U32, 0, "Bytes (data: default the element size; string: default up to the terminator; undefine: "
                          "default the item at the address)" },
    { "elem", ARG_U32, 0, "Data element size: 1, 2, 4 or 8 (default 1)" },
};

// Size of the analysed item at rva (instruction, string literal), 1 otherwise.
static u32 item_size(const Analysis* a, Rva rva) {
    const u32 i = an_insn_at(a, rva);
    if (i != NONE) return a->insns[i].len;
    const u32 s = an_string_at(a, rva);
    if (s != NONE) return (a->strings[s].len + 1) * (a->strings[s].enc == STR_UTF16 ? 2 : 1);
    return 1;
}

static bool cmd_define(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    Rva rva;
    if (!arg_addr(ctx, args, "address", &rva, o)) return false;
    u8 kind;
    if (!define_kind_parse(arg_str(args, "kind", ""), &kind)) return out_error(o, "kind must be code, data, string or undefine");
    const u32 elem = arg_u32(args, "elem", 1);
    if (elem != 1 && elem != 2 && elem != 4 && elem != 8) return out_error(o, "elem must be 1, 2, 4 or 8");
    u32 size = arg_u32(args, "size", 0);
    if (kind == DEF_DATA && !size) size = elem;
    if (kind == DEF_UNDEFINE && !size) size = item_size(ctx->an, rva);
    if (kind == DEF_CODE) size = 0;
    if ((u64)rva + size > ctx->prog->img.mem_size) return out_error(o, "the range runs past the end of the image");
    if (kind == DEF_CODE && !image_is_exec(&ctx->prog->img, rva)) return out_error(o, "not in an executable segment");
    if (!db_define(ctx->db, rva, size, kind, (u8)elem, ctx->source)) return edit_failed(o);
    char msg[160];
    snprintf(msg, sizeof(msg), "defined %s at %016llX%s", define_kind_name(kind), (unsigned long long)ctx_va(ctx, rva),
             kind == DEF_UNDEFINE ? " (undefined)" : "");
    done(o, msg);
    return true;
}

static const CmdDesc s_define = { "define", "define", "Define code / data / string at an address, or undefine it; "
                                  "re-runs the analysis; undoable", CG_EDIT, CMD_ARGS(s_define_args), CMD_MUTATES, cmd_define };
CMD_REGISTER(s_define);

// ---- functions ----

static const ArgDesc s_create_args[] = {
    { "address", ARG_ADDR, ARGF_REQUIRED | ARGF_POSITIONAL, "Start address (VA)" },
    { "end", ARG_ADDR, 0, "End address (exclusive): unowned code up to it joins the function" },
};

static bool cmd_create_function(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    Rva rva, end = RVA_NONE;
    if (!arg_addr(ctx, args, "address", &rva, o)) return false;
    if (arg_has(args, "end") && !arg_addr(ctx, args, "end", &end, o)) return false;
    if (!image_is_exec(&ctx->prog->img, rva)) return out_error(o, "not in an executable segment");
    if (end != RVA_NONE && end <= rva) return out_error(o, "end must be after the start");
    const u32 in = an_insn_containing(ctx->an, rva);
    if (in != NONE && ctx->an->insns[in].rva != rva)
        return out_error(o, "%016llX is inside the instruction at %016llX", (unsigned long long)ctx_va(ctx, rva),
                         (unsigned long long)ctx_va(ctx, ctx->an->insns[in].rva));
    if (!db_create_function(ctx->db, rva, end, ctx->source)) return edit_failed(o);
    char msg[128];
    snprintf(msg, sizeof(msg), "function created at %016llX", (unsigned long long)ctx_va(ctx, rva));
    done(o, msg);
    return true;
}

static const CmdDesc s_create_function = { "create_function", "func-create", "Create a function at an address; re-runs the "
                                           "analysis; undoable", CG_EDIT, CMD_ARGS(s_create_args), CMD_MUTATES, cmd_create_function };
CMD_REGISTER(s_create_function);

static const ArgDesc s_delete_args[] = {
    { "address", ARG_ADDR, ARGF_REQUIRED | ARGF_POSITIONAL, "Function start (VA) or name" },
};

static bool cmd_delete_function(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    Rva rva;
    if (!arg_addr(ctx, args, "address", &rva, o)) return false;
    const UserRec* r = db_find(ctx->db, UT_FUNC, rva);
    if (an_func_at(ctx->an, rva) == NONE && !(r && r->v0 == UF_CREATE))
        return out_error(o, "no function starts at %016llX", (unsigned long long)ctx_va(ctx, rva));
    if (!db_delete_function(ctx->db, rva, ctx->source)) return edit_failed(o);
    char msg[128];
    snprintf(msg, sizeof(msg), "function at %016llX deleted (its code joins the previous function)", (unsigned long long)ctx_va(ctx, rva));
    done(o, msg);
    return true;
}

static const CmdDesc s_delete_function = { "delete_function", "func-delete", "Delete a function (the code stays); re-runs the "
                                           "analysis; undoable", CG_EDIT, CMD_ARGS(s_delete_args), CMD_MUTATES, cmd_delete_function };
CMD_REGISTER(s_delete_function);

static const ArgDesc s_set_end_args[] = {
    { "address", ARG_ADDR, ARGF_REQUIRED | ARGF_POSITIONAL, "Function (start, name or any address inside)" },
    { "end", ARG_ADDR, ARGF_REQUIRED | ARGF_POSITIONAL, "New end address (exclusive)" },
};

static bool cmd_set_end(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    Rva rva, end;
    if (!arg_addr(ctx, args, "address", &rva, o) || !arg_addr(ctx, args, "end", &end, o)) return false;
    u32 f = an_func_at(ctx->an, rva);
    if (f == NONE) f = an_func_containing(ctx->an, rva);
    const Rva start = f != NONE ? ctx->an->funcs[f].start : rva;
    if (end <= start) return out_error(o, "end must be after the function start");
    if (!db_create_function(ctx->db, start, end, ctx->source)) return edit_failed(o);
    char msg[128];
    snprintf(msg, sizeof(msg), "function at %016llX now ends at %016llX", (unsigned long long)ctx_va(ctx, start),
             (unsigned long long)ctx_va(ctx, end));
    done(o, msg);
    return true;
}

static const CmdDesc s_set_end = { "set_function_end", "func-end", "Extend a function over the following unowned code; re-runs "
                                   "the analysis; undoable", CG_EDIT, CMD_ARGS(s_set_end_args), CMD_MUTATES, cmd_set_end };
CMD_REGISTER(s_set_end);

static const ArgDesc s_proto_args[] = {
    { "address", ARG_ADDR, ARGF_REQUIRED | ARGF_POSITIONAL, "Function (start, name or any address inside)" },
    { "prototype", ARG_STRING, ARGF_POSITIONAL, "C prototype, e.g. \"int __fastcall f(char* s)\" (empty: remove)" },
};

static bool cmd_proto(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    Rva rva;
    if (!arg_addr(ctx, args, "address", &rva, o)) return false;
    u32 f = an_func_at(ctx->an, rva);
    if (f == NONE) f = an_func_containing(ctx->an, rva);
    if (f == NONE) return out_error(o, "no function contains %016llX", (unsigned long long)ctx_va(ctx, rva));
    const Rva start = ctx->an->funcs[f].start;
    const char* proto = arg_str(args, "prototype", "");
    char perr[512];
    if (!db_check_proto(ctx->db, proto, perr, sizeof(perr))) return out_error(o, "bad prototype: %s", perr);
    if (!db_set_proto(ctx->db, start, proto, ctx->source)) return edit_failed(o);
    char msg[128];
    snprintf(msg, sizeof(msg), "prototype %s for %016llX", proto[0] ? "set" : "removed", (unsigned long long)ctx_va(ctx, start));
    done(o, msg);
    return true;
}

static const CmdDesc s_proto = { "set_function_type", "set_proto", "Set a function prototype (a C declaration or function "
                                 "type; names from the program's types and the bundled libraries); undoable", CG_EDIT, CMD_ARGS(s_proto_args), CMD_MUTATES, cmd_proto };
CMD_REGISTER(s_proto);

// ---- stack variables ----

static const ArgDesc s_stack_var_args[] = {
    { "address", ARG_ADDR, ARGF_REQUIRED | ARGF_POSITIONAL, "Function (start, name or any address inside)" },
    { "offset", ARG_STRING, ARGF_REQUIRED | ARGF_POSITIONAL, "Frame offset from the entry stack pointer (-0x28, 8, ...)" },
    { "name", ARG_STRING, ARGF_POSITIONAL, "Variable name (empty: none)" },
    { "type", ARG_STRING, 0, "C type text (int, char[16], struct _GUID *, ...)" },
};

static bool cmd_stack_var(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    Rva rva;
    if (!arg_addr(ctx, args, "address", &rva, o)) return false;
    u32 f = an_func_at(ctx->an, rva);
    if (f == NONE) f = an_func_containing(ctx->an, rva);
    if (f == NONE) return out_error(o, "no function contains %016llX", (unsigned long long)ctx_va(ctx, rva));
    const char* off_text = arg_str(args, "offset", "");
    char* end = nullptr;
    const long long off = strtoll(off_text, &end, 0);
    if (!off_text[0] || (end && *end) || off < INT32_MIN || off > INT32_MAX) return out_error(o, "bad offset '%s'", off_text);
    const char* name = arg_str(args, "name", "");
    const char* type = arg_str(args, "type", "");
    if (type[0]) {
        char terr[256];
        if (!db_parse_type(ctx->db, type, terr, sizeof(terr))) return out_error(o, "bad type: %s", terr);
    }
    const Rva start = ctx->an->funcs[f].start;
    if (!db_set_stack_var(ctx->db, start, (i32)off, name, type, ctx->source)) return edit_failed(o);
    char msg[160];
    snprintf(msg, sizeof(msg), "stack variable %+lld of %016llX %s", off, (unsigned long long)ctx_va(ctx, start),
             name[0] || type[0] ? "set" : "removed");
    done(o, msg);
    return true;
}

static const CmdDesc s_stack_var = { "set_stack_var", "stack_var", "Name and type a stack frame slot of a function (offsets as "
                                     "get_frame shows them; empty name and type: remove); undoable", CG_EDIT,
                                     CMD_ARGS(s_stack_var_args), CMD_MUTATES, cmd_stack_var };
CMD_REGISTER(s_stack_var);

// ---- undo / redo / history ----

// "name at 0x...: old -> new" for one op.
static void describe_op(CmdCtx* ctx, const Op& op, bool reverse, char* buf, u32 cap) {
    const Database* db = ctx->db;
    auto value = [&](bool has, u32 v0, u32 v1, char* out, u32 n) {
        if (!has) { snprintf(out, n, "(none)"); return; }
        switch (op.table) {
            case UT_STACKVAR: snprintf(out, n, "%s %s", v0 ? db_str(db, v0) : "", v1 ? db_str(db, v1) : ""); break;
            case UT_NAME: case UT_COMMENT: case UT_PROTO: case UT_TYPE: case UT_DATATYPE: case UT_EQUATE: case UT_VARNAME:
                snprintf(out, n, "\"%.120s\"", db_str(db, v0)); break;
            case UT_BOOKMARK: snprintf(out, n, "bookmark \"%.120s\"", db_str(db, v0)); break;
            case UT_TAG: snprintf(out, n, "tag %s", db_str(db, op.sub)); break;
            case UT_FUNC:
                if (v0 == UF_DELETE) snprintf(out, n, "deleted");
                else if (v1 == RVA_NONE) snprintf(out, n, "created");
                else snprintf(out, n, "created, end %llX", (unsigned long long)ctx_va(ctx, v1));
                break;
            case UT_DEFINE: snprintf(out, n, "%s, %u bytes", define_kind_name((u8)v0), v1); break;
            case UT_PATCH: snprintf(out, n, "%02X", v0 & 0xFF); break;
            case UT_MEMMAP: snprintf(out, n, "\"%.120s\"", db_str(db, v0)); break;
            case UT_INLINE: snprintf(out, n, "%s %s", op.sub ? "function" : "call", v0 == INLC_ON ? "inline" : "never inline"); break;
            default: snprintf(out, n, "?"); break;
        }
    };
    char a[200], b[200];
    value((op.flags & OP_HAD_OLD) != 0, op.old_v0, op.old_v1, a, sizeof(a));
    value((op.flags & OP_HAS_NEW) != 0, op.new_v0, op.new_v1, b, sizeof(b));
    char kind[24];
    snprintf(kind, sizeof(kind), "%s%s%s", table_name(op.table), op.table == UT_COMMENT ? " " : "",
             op.table == UT_COMMENT ? comment_kind_name((u8)op.sub) : "");
    snprintf(buf, cap, "%s at %016llX: %s -> %s (%s)", kind, (unsigned long long)ctx_va(ctx, op.rva), reverse ? b : a,
             reverse ? a : b, source_name(op.source));
}

static bool undo_redo(CmdCtx* ctx, CmdOut* o, bool redo) {
    Database* db = ctx->db;
    const u32 before = db->undo_pos;
    const u32 n = redo ? db_redo(db) : db_undo(db);
    if (!n) {
        out_text(o, "nothing to %s\n", redo ? "redo" : "undo");
        out_bool(o, "ok", false);
        out_json_str(o, "result", redo ? "nothing to redo" : "nothing to undo");
        return true;
    }
    out_text(o, "%s %u change%s:\n", redo ? "redone" : "undone", n, n == 1 ? "" : "s");
    out_bool(o, "ok", true);
    out_list_begin(o, "changes");
    const u32 lo = redo ? before : db->undo_pos, hi = redo ? db->undo_pos : before;
    for (u32 i = lo; i < hi; ++i) {
        char line[600];
        describe_op(ctx, db->ops.data[i], !redo, line, sizeof(line));
        out_text(o, "  ");
        out_str(o, nullptr, line);
        out_text(o, "\n");
    }
    out_list_end(o);
    return true;
}

static bool cmd_undo(CmdCtx* ctx, const CmdArgs*, CmdOut* o) { return undo_redo(ctx, o, false); }
static bool cmd_redo(CmdCtx* ctx, const CmdArgs*, CmdOut* o) { return undo_redo(ctx, o, true); }

static const CmdDesc s_undo = { "undo", "undo", "Undo the last edit (any source: GUI, CLI or agent)", CG_EDIT, CMD_NO_ARGS,
                                CMD_MUTATES, cmd_undo };
CMD_REGISTER(s_undo);
static const CmdDesc s_redo = { "redo", "redo", "Redo the last undone edit", CG_EDIT, CMD_NO_ARGS, CMD_MUTATES, cmd_redo };
CMD_REGISTER(s_redo);

static const ArgDesc s_history_args[] = {
    { "source", ARG_STRING, 0, "Only edits from gui, cli or agent" },
    PAGING_ARGS,
};

static bool cmd_history(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    const Database* db = ctx->db;
    const char* src = arg_str(args, "source");
    Pager pg;
    pager_init(&pg, ctx, args);
    out_list_begin(o, "ops");
    for (u32 i = 0; i < db->ops.count; ++i) {
        const Op& op = db->ops.data[i];
        if (src && _stricmp(src, source_name(op.source))) continue;
        if (!pager_take(&pg, o)) continue;
        char line[600];
        describe_op(ctx, op, false, line, sizeof(line));
        out_obj_begin(o, nullptr);
        out_u64(o, "index", i, 4);
        out_text(o, "  ");
        out_str(o, "state", i < db->undo_pos ? "done" : "undone", -6);
        out_text(o, "  ");
        out_json_u64(o, "group", op.group);
        out_json_str(o, "source", source_name(op.source));
        out_json_str(o, "table", table_name(op.table));
        out_hex(o, "address", ctx_va(ctx, op.rva));
        out_text(o, "  ");
        if (!ctx->deterministic) {
            FILETIME ft = { (DWORD)op.time, (DWORD)(op.time >> 32) };
            SYSTEMTIME st;
            FileTimeToSystemTime(&ft, &st);
            char when[32];
            snprintf(when, sizeof(when), "%04u-%02u-%02uT%02u:%02u:%02uZ", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
            out_str(o, "time", when);
            out_text(o, "  ");
        }
        out_str(o, "change", line);
        out_text(o, "\n");
        out_obj_end(o);
    }
    out_list_end(o);
    pager_end(&pg, o, "edits");
    return true;
}

static const CmdDesc s_history = { "history", "history", "The undo log: every edit with its source (gui / cli / agent)",
                                   CG_DATABASE, CMD_ARGS(s_history_args), CMD_PAGED, cmd_history };
CMD_REGISTER(s_history);

// ---- list_annotations ----

static const ArgDesc s_annot_args[] = {
    { "table", ARG_STRING, ARGF_POSITIONAL, "name, comment, bookmark, tag, function, define or prototype (default all)" },
    { "filter", ARG_STRING, 0, "Only entries whose text contains this (case-insensitive)" },
    PAGING_ARGS,
};

static bool cmd_annotations(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    const Database* db = ctx->db;
    const char* which = arg_str(args, "table");
    const char* filter = arg_str(args, "filter");
    u32 only = UT_COUNT;
    if (which) {
        for (u32 t = 0; t < UT_COUNT; ++t)
            if (!_stricmp(which, table_name((u8)t)) || (strlen(which) > 1 && !_strnicmp(which, table_name((u8)t), strlen(which)))) only = t;
        if (only == UT_COUNT) return out_error(o, "unknown table '%s'", which);
    }
    Pager pg;
    pager_init(&pg, ctx, args);
    out_list_begin(o, "annotations");
    for (u32 t = 0; t < UT_COUNT; ++t) {
        if (only != UT_COUNT && t != only) continue;
        const Vec<UserRec>& tab = db->tables[t];
        for (u32 i = 0; i < tab.count; ++i) {
            const UserRec& r = tab.data[i];
            char text[300];
            switch (t) {
                case UT_STACKVAR:
                    snprintf(text, sizeof(text), "%+d: %s %s", (i32)r.sub, r.v0 ? db_str(db, r.v0) : "", r.v1 ? db_str(db, r.v1) : "");
                    break;
                case UT_NAME: case UT_PROTO: case UT_BOOKMARK: case UT_TYPE: case UT_DATATYPE: case UT_EQUATE:
                    snprintf(text, sizeof(text), "%s", db_str(db, r.v0)); break;
                case UT_COMMENT: snprintf(text, sizeof(text), "[%s] %s", comment_kind_name((u8)r.sub), db_str(db, r.v0)); break;
                case UT_TAG: snprintf(text, sizeof(text), "%s", db_str(db, r.sub)); break;
                case UT_FUNC:
                    if (r.v0 == UF_DELETE) snprintf(text, sizeof(text), "deleted");
                    else if (r.v1 == RVA_NONE) snprintf(text, sizeof(text), "created");
                    else snprintf(text, sizeof(text), "created, ends at %llX", (unsigned long long)ctx_va(ctx, r.v1));
                    break;
                case UT_DEFINE: snprintf(text, sizeof(text), "%s, %u bytes", define_kind_name((u8)r.v0), r.v1); break;
                case UT_PATCH: snprintf(text, sizeof(text), "%02X (was %02X)", r.v0 & 0xFF, r.v1 & 0xFF); break;
                case UT_MEMMAP: snprintf(text, sizeof(text), "%s", db_str(db, r.v0)); break;
                case UT_INLINE:
                    snprintf(text, sizeof(text), "%s: %s", r.sub ? "every call" : "this call", r.v0 == INLC_ON ? "inline" : "never inline");
                    break;
                default: text[0] = 0; break;
            }
            if (!text_matches(text, filter)) continue;
            if (!pager_take(&pg, o)) continue;
            out_obj_begin(o, nullptr);
            out_hex(o, "address", ctx_va(ctx, r.rva));
            out_text(o, "  ");
            out_str(o, "table", table_name((u8)t), -9);
            out_text(o, "  ");
            out_str(o, "text", text);
            out_text(o, "\n");
            out_obj_end(o);
        }
    }
    out_list_end(o);
    pager_end(&pg, o, "annotations");
    return true;
}

static const CmdDesc s_annotations = { "list_annotations", "annotations", "User names, comments, bookmarks, tags, function "
                                       "edits, defines and prototypes", CG_LISTS, CMD_ARGS(s_annot_args), CMD_PAGED, cmd_annotations };
CMD_REGISTER(s_annotations);

// ---- save ----

static const ArgDesc s_save_args[] = {
    { "path", ARG_STRING, ARGF_POSITIONAL, "Database file (default: <binary>.pgdb, or the one that was opened)" },
};

static bool cmd_save(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    const char* path = arg_str(args, "path", ctx->db_path);
    if (!path || !path[0]) return out_error(o, "no database path: give one");
    char err[512];
    if (!db_save(ctx->db, path, err, sizeof(err))) return out_error(o, "%s", err);
    if (path != ctx->db_path) strncpy_s(ctx->db_path, path, _TRUNCATE);
    char msg[1200];
    snprintf(msg, sizeof(msg), "saved %s", ctx->deterministic ? "database" : path);
    done(o, msg);
    return true;
}

static const CmdDesc s_save = { "save", "save", "Save the database (.pgdb: user edits + undo log)", CG_DATABASE,
                                CMD_ARGS(s_save_args), CMD_WRITES, cmd_save };
CMD_REGISTER(s_save);
