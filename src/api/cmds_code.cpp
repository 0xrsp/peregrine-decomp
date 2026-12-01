// Code commands: functions, disassembly, cross references, strings, names.
#include "api/api.h"
#include "analysis/lowlevel.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char* FLAG_LEGEND = "(flags: E entry, X export, P pdata, C called, T tls, G cfg, S seh, D data ptr, "
                                 "B tail-jump target, Y symbol, R pdb, L library signature, U user, A gap, V vtable slot, H EH funclet, O orphan, N noreturn, J thunk)";

static const char* flag_letters(u32 flags, char* buf, u32 cap) {
    func_flag_letters(flags, buf, cap);
    if (flags & FN_USER) {
        const size_t n = strlen(buf);
        if (n + 1 < cap) { buf[n] = 'U'; buf[n + 1] = 0; }
    }
    return buf;
}

// ---- list_functions ----

static const ArgDesc s_funcs_args[] = {
    { "filter", ARG_STRING, ARGF_POSITIONAL, "Only functions whose name contains this text (case-insensitive)" },
    PAGING_ARGS,
};

static bool cmd_funcs(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    const Analysis* a = ctx->an;
    const char* filter = arg_str(args, "filter");
    char buf[256], flags[24];
    Pager pg;
    pager_init(&pg, ctx, args);
    out_text(o, "%-16s  %8s  %6s  %6s  %-6s  %s\n", "address", "size", "blocks", "insns", "flags", "name");
    out_list_begin(o, "functions");
    for (u32 f = 0; f < a->func_count; ++f) {
        const Func& fn = a->funcs[f];
        const char* name = db_func_name(ctx->db, a, f, buf, sizeof(buf));
        if (!text_matches(name, filter)) continue;
        if (!pager_take(&pg, o)) continue;
        out_obj_begin(o, nullptr);
        out_hex(o, "address", ctx_va(ctx, fn.start));
        out_text(o, "  %8X  ", fn.end - fn.start);
        out_json_u64(o, "size", fn.end - fn.start);
        out_u64(o, "blocks", fn.block_count, 6);
        out_text(o, "  ");
        out_u64(o, "instructions", fn.insn_count, 6);
        out_text(o, "  ");
        out_str(o, "flags", flag_letters(fn.flags, flags, sizeof(flags)), -6);
        out_text(o, "  ");
        out_str(o, "name", name);
        out_text(o, "\n");
        out_obj_end(o);
    }
    out_list_end(o);
    pager_end(&pg, o, "functions", FLAG_LEGEND);
    return true;
}

static const CmdDesc s_funcs = { "list_functions", "funcs", "Functions found by the analysis (with user names)", CG_LISTS,
                                 CMD_ARGS(s_funcs_args), CMD_PAGED, cmd_funcs };
CMD_REGISTER(s_funcs);

// ---- get_function ----

static const ArgDesc s_func_args[] = {
    { "address", ARG_ADDR, ARGF_REQUIRED | ARGF_POSITIONAL, "Any address inside the function, or its name" },
};

static u32 func_for(CmdCtx* ctx, Rva rva, CmdOut* o) {
    u32 f = an_func_at(ctx->an, rva);
    if (f == NONE) f = an_func_containing(ctx->an, rva);
    if (f == NONE) out_error(o, "no function contains %016llX", (unsigned long long)ctx_va(ctx, rva));
    return f;
}

static bool cmd_get_function(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    Rva rva;
    if (!arg_addr(ctx, args, "address", &rva, o)) return false;
    const u32 f = func_for(ctx, rva, o);
    if (f == NONE) return false;
    const Analysis* a = ctx->an;
    const Func& fn = a->funcs[f];
    char name[256], other[256], flags[24];
    out_str(o, "name", db_func_name(ctx->db, a, f, name, sizeof(name)));
    out_text(o, "\n  start    ");
    out_hex(o, "start", ctx_va(ctx, fn.start));
    out_text(o, "\n  end      ");
    out_hex(o, "end", ctx_va(ctx, fn.end));
    out_text(o, "\n  size     0x%X, %u blocks, %u instructions\n  flags    ", fn.end - fn.start, fn.block_count, fn.insn_count);
    out_json_u64(o, "blocks", fn.block_count);
    out_json_u64(o, "instructions", fn.insn_count);
    out_str(o, "flags", flag_letters(fn.flags, flags, sizeof(flags)));
    out_text(o, "\n");
    if (const char* c = db_comment_at(ctx->db, fn.start, CMT_FUNC)) {
        out_text(o, "  comment  ");
        out_str(o, "comment", c);
        out_text(o, "\n");
    }
    if (const UserRec* pr = db_find(ctx->db, UT_PROTO, fn.start)) {
        out_text(o, "  type     ");
        out_str(o, "prototype", db_str(ctx->db, pr->v0));
        out_text(o, "\n");
    }
    // Callers: code references to the start, grouped per calling function.
    out_text(o, "callers:\n");
    out_list_begin(o, "callers");
    u32 first = 0, prev = NONE, shown = 0;
    const u32 n_to = an_xrefs_to(a, fn.start, &first);
    for (u32 i = 0; i < n_to && shown < 200; ++i) {
        const Xref& x = a->xrefs[first + i];
        if (x.kind != XREF_CALL && x.kind != XREF_JUMP) continue;
        const u32 g = an_func_containing(a, x.from);
        if (g == NONE || g == prev) continue;
        prev = g;
        ++shown;
        out_obj_begin(o, nullptr);
        out_text(o, "  ");
        out_hex(o, "address", ctx_va(ctx, a->funcs[g].start));
        out_text(o, "  ");
        out_str(o, "name", db_func_name(ctx->db, a, g, other, sizeof(other)));
        out_text(o, "  (%s at ", xref_kind_name(x.kind));
        out_hex(o, "site", ctx_va(ctx, x.from));
        out_text(o, ")\n");
        out_obj_end(o);
    }
    out_list_end(o);
    // Callees: direct call targets from the function's instructions, unique, in address order of the call site.
    out_text(o, "callees:\n");
    out_list_begin(o, "callees");
    Rva seen[256];
    u32 nseen = 0;
    for (u32 bi = fn.first_block; bi < fn.first_block + fn.block_count; ++bi) {
        const Block& blk = a->blocks[bi];
        for (u32 k = 0; k < blk.insn_count; ++k) {
            u32 ff = 0;
            const u32 n = an_xrefs_from(a, a->insns[blk.first_insn + k].rva, &ff);
            for (u32 j = 0; j < n; ++j) {
                const Xref& x = a->xrefs[a->xrefs_by_from[ff + j]];
                if (x.kind != XREF_CALL && !(x.kind == XREF_JUMP && an_func_at(a, x.to) != NONE && x.to != fn.start)) continue;
                bool dup = false;
                for (u32 s = 0; s < nseen; ++s) dup |= seen[s] == x.to;
                if (dup || nseen == ARRAY_COUNT(seen)) continue;
                seen[nseen++] = x.to;
                const char* tn = db_name_at(ctx->db, a, x.to, other, sizeof(other));
                out_obj_begin(o, nullptr);
                out_text(o, "  ");
                out_hex(o, "address", ctx_va(ctx, x.to));
                out_text(o, "  ");
                out_str(o, "name", tn ? tn : "");
                out_text(o, x.kind == XREF_JUMP ? "  (tail call)\n" : "\n");
                out_obj_end(o);
            }
        }
    }
    out_list_end(o);
    return true;
}

static const CmdDesc s_get_function = { "get_function", "func", "Function extent, flags, comment, callers and callees",
                                        CG_CODE, CMD_ARGS(s_func_args), 0, cmd_get_function };
CMD_REGISTER(s_get_function);

// ---- disassemble ----

static const ArgDesc s_disasm_args[] = {
    { "address", ARG_ADDR, ARGF_POSITIONAL, "Start address (VA) or name (default: the entry point)", "at" },
    { "count", ARG_U32, 0, "Number of instructions (default 32; whole function with --func)" },
    { "func", ARG_BOOL, 0, "Disassemble the whole function containing the address" },
    { "cursor", ARG_U32, 0, "With --func: index of the first instruction (from next_cursor)" },
};

// Prints each line of a (possibly multi-line) comment with a prefix.
static void comment_lines(CmdOut* o, const char* prefix, const char* text) {
    while (*text) {
        const char* nl = strchr(text, '\n');
        const u32 n = nl ? (u32)(nl - text) : (u32)strlen(text);
        out_text(o, "%s%.*s\n", prefix, (int)(n && text[n - 1] == '\r' ? n - 1 : n), text);
        text += n + (nl ? 1 : 0);
    }
}

// One listing line: function header, comments, label, address, bytes, instruction, end-of-line comment.
static u32 write_insn(CmdCtx* ctx, Rva rva, CmdOut* o) {
    const Analysis* a = ctx->an;
    const Database* db = ctx->db;
    const Image* img = &ctx->prog->img;
    char name[256], text[256], bytes[3 * 10 + 2] = {};
    out_obj_begin(o, nullptr);
    const u32 f = an_func_at(a, rva);
    if (f != NONE) {
        char flags[24];
        const Func& fn = a->funcs[f];
        const char* fname = db_func_name(db, a, f, name, sizeof(name));
        out_text(o, "\n; ---- %s  (%u blocks, %u instructions, %s)\n", fname, fn.block_count, fn.insn_count,
                 flag_letters(fn.flags, flags, sizeof(flags)));
        out_json_str(o, "function", fname);
        if (const UserRec* pr = db_find(db, UT_PROTO, rva)) {
            out_text(o, "; type: %s\n", db_str(db, pr->v0));
            out_json_str(o, "prototype", db_str(db, pr->v0));
        }
        if (const char* c = db_comment_at(db, rva, CMT_FUNC)) {
            comment_lines(o, "; ", c);
            out_json_str(o, "function_comment", c);
        }
    }
    if (const char* c = db_comment_at(db, rva, CMT_PRE)) {
        comment_lines(o, "  ; ", c);
        out_json_str(o, "pre_comment", c);
    }
    const char* label = db_name_at(db, a, rva, name, sizeof(name));
    if (label) {
        out_text(o, "%s:\n", label);
        out_json_str(o, "label", label);
    }
    u32 len = db_format_insn(db, a, rva, text, sizeof(text));
    if (!len) len = 1;
    for (u32 b = 0; b < len && b < 10 && rva + b < img->mem_size; ++b) snprintf(bytes + b * 3, 4, "%02X ", img->mem[rva + b]);
    out_text(o, "  ");
    out_hex(o, "address", ctx_va(ctx, rva));
    out_text(o, "  %-30s %s", bytes, text);
    if (o->json) {
        char hex[2 * 15 + 1] = {};
        for (u32 b = 0; b < len && b < 15 && rva + b < img->mem_size; ++b) snprintf(hex + b * 2, 3, "%02X", img->mem[rva + b]);
        out_str(o, "bytes", hex);
        out_str(o, "text", text);
    }
    const u32 i = an_insn_at(a, rva);
    if (i != NONE && a->insns[i].target != RVA_NONE) {
        const u32 s = an_string_at(a, a->insns[i].target);
        if (s != NONE) {
            char str[160];
            an_string_text(a, s, str, sizeof(str));
            out_text(o, "  ; %s\"%s\"", a->strings[s].enc == STR_UTF16 ? "L" : "", str);
            out_json_str(o, "string", str);
        }
    }
    char auto_buf[160];
    if (const char* c = db_comment_at(db, rva, CMT_EOL)) {
        out_text(o, "  ; ");
        out_str(o, "comment", c);
    } else if (const char* ac = an_auto_comment(a, rva, auto_buf, sizeof(auto_buf))) {     // syscall names, overlaps
        out_text(o, "  ; ");
        out_str(o, "auto_comment", ac);
    }
    if (i == NONE) out_bool(o, "code", false);
    out_text(o, "\n");
    // Instructions of an overlapping stream that start inside this one (anti-disassembly).
    u32 first_ov;
    if (const u32 nov = an_overlaps_in(a, rva, rva + len, &first_ov)) {
        out_list_begin(o, "overlaps");
        for (u32 k = 0; k < nov; ++k) {
            const OverlapInsn& ov = a->overlaps[first_ov + k];
            char otext[256];
            an_format_insn(a, ov.rva, otext, sizeof(otext));
            out_obj_begin(o, nullptr);
            out_text(o, "  ~ ");
            out_hex(o, "address", ctx_va(ctx, ov.rva));
            out_text(o, "  %-30s ", "(overlapping)");
            out_str(o, "text", otext);
            out_text(o, "\n");
            out_obj_end(o);
        }
        out_list_end(o);
    }
    out_obj_end(o);
    return len;
}

static bool cmd_disasm(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    const Analysis* a = ctx->an;
    Rva rva = ctx->prog->img.entry;
    if (arg_has(args, "address") && !arg_addr(ctx, args, "address", &rva, o)) return false;
    if (rva == RVA_NONE) return out_error(o, "no entry point: give an address");
    Pager pg = {};
    pg.cursor = arg_u32(args, "cursor", 0);
    if (arg_bool(args, "func")) {
        const u32 f = func_for(ctx, rva, o);
        if (f == NONE) return false;
        pg.limit = arg_u32(args, "count", ctx->default_limit);
        const Func& fn = a->funcs[f];
        out_list_begin(o, "lines");
        for (u32 bi = fn.first_block; bi < fn.first_block + fn.block_count; ++bi) {
            const Block& blk = a->blocks[bi];
            for (u32 k = 0; k < blk.insn_count; ++k)
                if (pager_take(&pg, o)) write_insn(ctx, a->insns[blk.first_insn + k].rva, o);
            if (pg.more || pg.index <= pg.cursor) continue;
            if (blk.flags & BLK_TAILCALL) out_text(o, "  ; tail call\n");
            if (blk.flags & BLK_INDIRECT) out_text(o, "  ; unresolved indirect jump\n");
            if (blk.flags & BLK_SWITCH) out_text(o, "  ; switch: %u cases\n", blk.edge_count);
        }
        out_list_end(o);
        if (pg.more) {
            out_text(o, "(truncated: %u of %u instructions, more with --cursor %u)\n", pg.shown, pg.index, pg.next);
            out_json_u64(o, "next_cursor", pg.next);
        }
        return true;
    }
    const u32 count = arg_u32(args, "count", 32);
    out_list_begin(o, "lines");
    u32 done = 0;
    for (; done < count && rva < ctx->prog->img.mem_size && !out_full(o); ++done) rva += write_insn(ctx, rva, o);
    out_list_end(o);
    if (done < count && rva < ctx->prog->img.mem_size) {
        out_text(o, "(truncated: continue at %016llX)\n", (unsigned long long)ctx_va(ctx, rva));
        out_hex(o, "next_address", ctx_va(ctx, rva));
    }
    return true;
}

static const CmdDesc s_disasm = { "disassemble", "disasm", "Disassemble from an address, or a whole function (--func)",
                                  CG_CODE, CMD_ARGS(s_disasm_args), 0, cmd_disasm };
CMD_REGISTER(s_disasm);

// ---- xrefs ----

static const ArgDesc s_xrefs_args[] = {
    { "address", ARG_ADDR, ARGF_REQUIRED | ARGF_POSITIONAL, "Address (VA) or name" },
    { "direction", ARG_STRING, 0, "to, from or both (default both)" },
    PAGING_ARGS,
    { "project", ARG_BOOL, 0, "Also across the project: where an import goes, and callers of an export in other programs" },
};

// Cross-program part of xrefs: the export an import slot / thunk / call resolves to, and references to this
// address from the other programs of the project (through their imports).
static void xrefs_project(CmdCtx* ctx, Rva rva, CmdOut* o) {
    Workspace* ws = ctx_workspace(ctx, true);
    if (!ws) return;
    char name[300];
    out_text(o, "across the project (%u programs):\n", ws_count(ws));
    out_obj_begin(o, "project");
    ProgAddr t;
    if (ws_resolve(ws, ctx->ws_prog, rva, &t)) {
        const Program* tp = ws_program(ws, t.prog);
        const char* n = ws_export_name(ws, t, name, sizeof(name));
        out_text(o, "  resolves to ");
        out_obj_begin(o, "resolves_to");
        out_str(o, "program", ws_name(ws, t.prog));
        out_json_u64(o, "program_id", t.prog);
        out_text(o, " [%u] ", t.prog);
        out_hex(o, "address", tp ? program_va(tp, t.rva) : t.rva);
        out_text(o, "  ");
        out_str(o, "name", n ? n : "");
        out_obj_end(o);
        out_text(o, "\n");
    }
    ProgCaller callers[256];
    const u32 total = ws_callers(ws, ProgAddr{ ctx->ws_prog, rva }, callers, ARRAY_COUNT(callers));
    out_list_begin(o, "callers");
    for (u32 i = 0; i < total && i < ARRAY_COUNT(callers); ++i) {
        const ProgCaller& c = callers[i];
        const Program* cp = ws_program(ws, c.site.prog);
        const Analysis* ca = ws_analysis(ws, c.site.prog);
        const u32 f = ca && c.func != RVA_NONE ? an_func_at(ca, c.func) : NONE;
        const char* fname = f != NONE ? db_func_name(ws_database(ws, c.site.prog), ca, f, name, sizeof(name)) : "";
        out_obj_begin(o, nullptr);
        out_text(o, "  ");
        out_str(o, "kind", xref_kind_name(c.kind), -6);
        out_text(o, " from ");
        out_str(o, "program", ws_name(ws, c.site.prog));
        out_json_u64(o, "program_id", c.site.prog);
        out_text(o, " [%u] ", c.site.prog);
        out_hex(o, "from", cp ? program_va(cp, c.site.rva) : c.site.rva);
        out_text(o, "  ");
        out_str(o, "function", fname);
        if (c.via_thunk) out_text(o, "  (through a thunk)");
        out_bool(o, "via_thunk", c.via_thunk);
        out_text(o, "\n");
        out_obj_end(o);
    }
    out_list_end(o);
    out_json_u64(o, "callers_total", total);
    out_text(o, "%u references from other programs\n", total);
    out_obj_end(o);
}

static bool cmd_xrefs(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    Rva rva;
    if (!arg_addr(ctx, args, "address", &rva, o)) return false;
    const char* dir = arg_str(args, "direction", "both");
    const bool want_to = !strcmp(dir, "both") || !strcmp(dir, "to");
    const bool want_from = !strcmp(dir, "both") || !strcmp(dir, "from");
    if (!want_to && !want_from) return out_error(o, "direction must be to, from or both");
    const Analysis* a = ctx->an;
    const Database* db = ctx->db;
    char name[256], fname[256];
    const char* label = db_name_at(db, a, rva, name, sizeof(name));
    out_text(o, "xrefs to ");
    out_hex(o, "address", ctx_va(ctx, rva));
    out_text(o, " ");
    out_str(o, "name", label ? label : "");
    out_text(o, "\n");
    Pager pg;
    pager_init(&pg, ctx, args);
    u32 first = 0;
    const u32 n_to = an_xrefs_to(a, rva, &first);
    out_list_begin(o, "to");
    for (u32 i = 0; want_to && i < n_to; ++i) {
        const Xref& x = a->xrefs[first + i];
        if (!pager_take(&pg, o)) continue;
        const u32 f = an_func_containing(a, x.from);
        out_obj_begin(o, nullptr);
        out_text(o, "  ");
        out_str(o, "kind", xref_kind_name(x.kind), -6);
        out_text(o, " from ");
        out_hex(o, "from", ctx_va(ctx, x.from));
        out_text(o, "  ");
        out_str(o, "function", f != NONE ? db_func_name(db, a, f, fname, sizeof(fname)) : "");
        out_text(o, "\n");
        out_obj_end(o);
    }
    out_list_end(o);
    // From: the instruction (or data item) at rva; for a function start, everything the function references.
    const u32 f = an_func_at(a, rva);
    u32 n_from = 0;
    if (want_from) out_text(o, "xrefs from %s\n", f != NONE ? "the function" : "this address");
    out_list_begin(o, "from");
    auto write_from = [&](Rva from) {
        u32 ff = 0;
        const u32 n = an_xrefs_from(a, from, &ff);
        for (u32 i = 0; i < n; ++i) {
            const Xref& x = a->xrefs[a->xrefs_by_from[ff + i]];
            ++n_from;
            if (!pager_take(&pg, o)) continue;
            const char* to = db_name_at(db, a, x.to, name, sizeof(name));
            out_obj_begin(o, nullptr);
            out_text(o, "  ");
            out_str(o, "kind", xref_kind_name(x.kind), -6);
            out_text(o, " to   ");
            out_hex(o, "to", ctx_va(ctx, x.to));
            out_text(o, "  ");
            out_str(o, "name", to ? to : "");
            out_text(o, "   (at ");
            out_hex(o, "at", ctx_va(ctx, x.from));
            out_text(o, ")\n");
            out_obj_end(o);
        }
    };
    if (want_from && f != NONE) {
        const Func& fn = a->funcs[f];
        for (u32 bi = fn.first_block; bi < fn.first_block + fn.block_count; ++bi)
            for (u32 k = 0; k < a->blocks[bi].insn_count; ++k) write_from(a->insns[a->blocks[bi].first_insn + k].rva);
    } else if (want_from) {
        write_from(rva);
    }
    out_list_end(o);
    out_json_u64(o, "to_count", want_to ? n_to : 0);
    out_json_u64(o, "from_count", n_from);
    out_text(o, "%u to, %u from\n", want_to ? n_to : 0, n_from);
    if (pg.more) {
        out_text(o, "(truncated: more with --cursor %u)\n", pg.next);
        out_json_u64(o, "next_cursor", pg.next);
    }
    if (arg_bool(args, "project")) xrefs_project(ctx, rva, o);
    return true;
}

static const CmdDesc s_xrefs = { "xrefs", "xrefs", "References to and from an address or function", CG_CODE,
                                 CMD_ARGS(s_xrefs_args), CMD_PAGED, cmd_xrefs };
CMD_REGISTER(s_xrefs);

// ---- list_strings ----

static const ArgDesc s_strings_args[] = {
    { "filter", ARG_STRING, ARGF_POSITIONAL, "Only strings containing this text (case-insensitive)" },
    { "min", ARG_U32, 0, "Minimum length in characters" },
    PAGING_ARGS,
};

static bool cmd_strings(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    const Analysis* a = ctx->an;
    const char* filter = arg_str(args, "filter");
    const u32 min = arg_u32(args, "min", 0);
    char text[512];
    Pager pg;
    pager_init(&pg, ctx, args);
    out_list_begin(o, "strings");
    for (u32 i = 0; i < a->string_count; ++i) {
        const StrLit& s = a->strings[i];
        if (min && s.len < min) continue;
        an_string_text(a, i, text, sizeof(text));
        if (!text_matches(text, filter)) continue;
        if (!pager_take(&pg, o)) continue;
        u32 first;
        const u32 refs = an_xrefs_to(a, s.rva, &first);
        out_obj_begin(o, nullptr);
        out_hex(o, "address", ctx_va(ctx, s.rva));
        out_text(o, "  ");
        out_str(o, "encoding", s.enc == STR_UTF16 ? "utf16" : "ascii", -5);
        out_text(o, " ");
        out_u64(o, "refs", refs, 4);
        out_text(o, " refs  \"");
        out_str(o, "text", text);
        out_text(o, "\"\n");
        out_obj_end(o);
    }
    out_list_end(o);
    pager_end(&pg, o, "strings");
    return true;
}

static const CmdDesc s_strings = { "list_strings", "strings", "String literals with reference counts", CG_LISTS,
                                   CMD_ARGS(s_strings_args), CMD_PAGED, cmd_strings };
CMD_REGISTER(s_strings);

// ---- list_names ----

static const ArgDesc s_names_args[] = {
    { "query", ARG_STRING, ARGF_POSITIONAL, "Ranked search: exact, prefix, word start, then substring (all names if empty)" },
    { "mangled", ARG_BOOL, 0, "Text output: also show the raw (mangled) name of demangled symbols (JSON always has it)" },
    PAGING_ARGS,
};

static bool cmd_names(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    NameIndex* x = ctx_names(ctx);
    const char* query = arg_str(args, "query");
    const bool mangled = arg_bool(args, "mangled");
    u32 total = x->entries.count;
    u32* order = nullptr;
    if (query && query[0]) {
        order = (u32*)malloc((size_t)(x->entries.count ? x->entries.count : 1) * sizeof(u32));
        if (!order) return out_error(o, "out of memory");
        total = names_match(x, query, order, x->entries.count);
    }
    Pager pg;
    pager_init(&pg, ctx, args);
    out_list_begin(o, "names");
    for (u32 i = 0; i < total; ++i) {
        if (!pager_take(&pg, o)) continue;
        const u32 e = order ? order[i] : i;
        const NameEntry& n = x->entries.data[e];
        out_obj_begin(o, nullptr);
        out_hex(o, "address", ctx_va(ctx, n.rva));
        out_text(o, "  ");
        out_str(o, "kind", name_kind_label(n.kind), -8);
        out_text(o, "  ");
        out_str(o, "name", names_text(x, e));
        if (const char* raw = names_raw(x, e)) {
            out_json_str(o, "mangled", raw);
            if (mangled) out_text(o, "  [%s]", raw);
        }
        out_text(o, "\n");
        out_obj_end(o);
    }
    out_list_end(o);
    free(order);
    pager_end(&pg, o, "names");
    return true;
}

static const CmdDesc s_names = { "list_names", "names", "Search every name (functions, imports, exports, labels, user names)",
                                 CG_LISTS, CMD_ARGS(s_names_args), CMD_PAGED, cmd_names };
CMD_REGISTER(s_names);
