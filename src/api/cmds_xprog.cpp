// Cross-program commands (DESIGN.md §6.15): the programs of the context's project with their dependencies, import ->
// export resolution, switching to another program. `xrefs --project` (cmds_code.cpp) adds callers from other
// programs. Without a .pgproj the context uses an implicit project: the binary + its dependencies next to it.
#include "api/api.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>

namespace {

Workspace* need_ws(CmdCtx* ctx, CmdOut* o) {
    Workspace* ws = ctx_workspace(ctx, true);
    if (!ws) out_error(o, "no program is open");
    return ws;
}

const char* link_kind_name(u8 kind) {
    return kind == XL_ORDINAL ? "ordinal" : kind == XL_FORWARDED ? "forwarded" : kind == XL_DYNAMIC ? "dynamic"
         : kind == XL_HASH ? "hash" : "name";
}

}  // namespace

// ---- list_programs ----

static const ArgDesc s_programs_args[] = {
    { "project", ARG_STRING, ARGF_POSITIONAL, "Project file (.pgproj); default: the open program's project" },
};

static bool cmd_programs(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    Workspace own = {};
    Workspace* ws = nullptr;
    const char* path = arg_str(args, "project");
    if (path && is_project_file(path)) {
        char err[512];
        if (!ws_open(&own, path, err, sizeof(err))) return out_error(o, "%s", err);
        ws = &own;
    } else if (path && !ctx->prog) {        // a binary: its implicit project (it + the dependencies next to it)
        char err[512];
        if (!ctx_open(ctx, path, nullptr, true, err, sizeof(err))) return out_error(o, "%s", err);
        if (!(ws = need_ws(ctx, o))) return false;
    } else if (!(ws = need_ws(ctx, o))) {
        return false;
    }
    const bool mine = ws == ctx->ws;
    u32 nlinks;
    const XLink* L = ws_links(ws, &nlinks);
    out_text(o, "project %s\n", ws->project.path);
    out_json_str(o, "project", ws->project.path);
    out_list_begin(o, "programs");
    for (u32 id = 0; id < ws_count(ws); ++id) {
        char bin[1024];
        ws_paths(ws, id, bin, sizeof(bin), nullptr, 0);
        const Program* p = ws_program(ws, id);
        u32 in = 0, out_n = 0, dyn_n = 0;
        for (u32 i = 0; i < nlinks; ++i) {
            in += L[i].to == id;
            out_n += L[i].from == id && !xlink_dynamic(L[i]);
            dyn_n += L[i].from == id && xlink_dynamic(L[i]) && ws_link_primary(ws, L[i]);
        }
        out_obj_begin(o, nullptr);
        out_u64(o, "id", id, 3);
        out_text(o, "%s ", mine && id == ctx->ws_prog ? "*" : " ");
        out_bool(o, "current", mine && id == ctx->ws_prog);
        out_str(o, "name", ws_name(ws, id), -24);
        out_text(o, "  ");
        if (p) out_text(o, "%s %s, ", format_name(p->img.format), arch_name(p->img.arch));
        else out_text(o, "(not loadable: %s) ", ws->progs.data[id].err);
        out_text(o, "%u imports resolved, %u run-time lookups resolved, %u references in\n", out_n, dyn_n, in);
        out_json_u64(o, "dynamic_out", dyn_n);
        out_json_str(o, "path", bin);
        out_json_str(o, "member", project_member(&ws->project, id));
        if (p) out_json_str(o, "format", format_name(p->img.format));
        out_json_u64(o, "links_out", out_n);
        out_json_u64(o, "links_in", in);
        WsDep deps[128];
        const u32 nd = ws_dependencies(ws, id, deps, ARRAY_COUNT(deps));
        out_list_begin(o, "dependencies");
        for (u32 d = 0; d < nd; ++d) {
            out_obj_begin(o, nullptr);
            out_text(o, "        -> ");
            out_str(o, "library", deps[d].lib, -28);
            out_bool(o, "runtime", deps[d].runtime);
            if (deps[d].prog != WS_NONE) {
                out_text(o, "  program %u, %u imports", deps[d].prog, deps[d].imports);
                if (deps[d].dynamic) out_text(o, ", %u run-time lookups", deps[d].dynamic);
                out_json_u64(o, "program", deps[d].prog);
                out_json_u64(o, "imports", deps[d].imports);
                out_json_u64(o, "dynamic", deps[d].dynamic);
            } else {
                out_text(o, "  (not in the project)");
            }
            out_text(o, "%s\n", deps[d].runtime ? "  [loaded at run time]" : "");
            out_obj_end(o);
        }
        out_list_end(o);
        out_obj_end(o);
    }
    out_list_end(o);
    out_text(o, "%u programs, %u cross-program links\n", ws_count(ws), nlinks);
    out_json_u64(o, "links", nlinks);
    if (ws == &own) ws_free(&own);
    return true;
}

static const CmdDesc s_programs = { "list_programs", "programs", "Programs of the project with their libraries and "
                                    "resolved imports (* = open)", CG_PROJECT, CMD_ARGS(s_programs_args), CMD_NO_PROGRAM,
                                    cmd_programs };
CMD_REGISTER(s_programs);

// ---- resolve_import ----

static const ArgDesc s_resolve_args[] = {
    { "import", ARG_STRING, ARGF_POSITIONAL, "Import name (name, lib!name, #ordinal) or address of its slot, a thunk or "
                                             "a call through it; all imports if omitted" },
    PAGING_ARGS,
};

// One import of the open program and where it goes.
static void write_resolution(CmdCtx* ctx, Workspace* ws, u32 imp, CmdOut* o) {
    const Image* img = &ctx->prog->img;
    const Import& im = img->imports[imp];
    const XLink* l = ws_link_at(ws, ctx->ws_prog, im.iat);
    char iname[400];
    if (im.by_ordinal || !im.name) snprintf(iname, sizeof(iname), "%s!#%u", im.dll ? im.dll : "", im.ordinal);
    else snprintf(iname, sizeof(iname), "%s%s%s", im.dll && im.dll[0] ? im.dll : "", im.dll && im.dll[0] ? "!" : "", im.name);
    out_obj_begin(o, nullptr);
    out_hex(o, "slot", ctx_va(ctx, im.iat));
    out_text(o, "  ");
    out_str(o, "import", iname, -40);
    if (!l) {
        out_text(o, "  unresolved\n");
        out_bool(o, "resolved", false);
        out_obj_end(o);
        return;
    }
    out_bool(o, "resolved", true);
    const Program* tp = ws_program(ws, l->to);
    char buf[300];
    const char* ename = tp && l->export_index < tp->img.export_count ? tp->img.exports[l->export_index].name : nullptr;
    const char* shown = ws_export_name(ws, ProgAddr{ l->to, l->target }, buf, sizeof(buf));
    out_text(o, "  -> ");
    out_str(o, "program", ws_name(ws, l->to));
    out_json_u64(o, "program_id", l->to);
    out_text(o, " [%u] ", l->to);
    out_hex(o, "address", tp ? program_va(tp, l->target) : l->target);
    out_text(o, "  ");
    out_str(o, "name", shown ? shown : "");
    if (ename && shown && strcmp(ename, shown)) {
        out_text(o, " (export ");
        out_str(o, "export", ename);
        out_text(o, ")");
    }
    out_text(o, "  by %s", link_kind_name(l->kind));
    out_json_str(o, "link", link_kind_name(l->kind));
    if (const char* proto = ws_export_proto(ws, ProgAddr{ l->to, l->target })) {
        out_text(o, "\n      type ");
        out_str(o, "prototype", proto);
    }
    out_text(o, "\n");
    out_obj_end(o);
}

static bool cmd_resolve(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    Workspace* ws = need_ws(ctx, o);
    if (!ws) return false;
    const Image* img = &ctx->prog->img;
    if (const char* text = arg_str(args, "import")) {
        const u32 imp = ws_find_import(ws, ctx->ws_prog, text);
        if (imp == WS_NONE) return out_error(o, "no import '%s' in %s", text, ctx->prog->path);
        out_list_begin(o, "imports");
        write_resolution(ctx, ws, imp, o);
        out_list_end(o);
        if (!ws_link_at(ws, ctx->ws_prog, img->imports[imp].iat))
            out_text(o, "(the library isn't in the project, or doesn't export it: project-add <project> <library>)\n");
        return true;
    }
    Pager pg;
    pager_init(&pg, ctx, args);
    out_list_begin(o, "imports");
    u32 resolved = 0;
    for (u32 i = 0; i < img->import_count; ++i) {
        resolved += ws_link_at(ws, ctx->ws_prog, img->imports[i].iat) != nullptr;
        if (pager_take(&pg, o)) write_resolution(ctx, ws, i, o);
    }
    out_list_end(o);
    char extra[64];
    snprintf(extra, sizeof(extra), "(%u resolved in the project)", resolved);
    out_json_u64(o, "resolved", resolved);
    pager_end(&pg, o, "imports", extra);
    return true;
}

static const CmdDesc s_resolve = { "resolve_import", "resolve", "Where an import goes: the program, address, name and "
                                   "prototype of the export it binds to in the project", CG_PROJECT, CMD_ARGS(s_resolve_args),
                                   CMD_PAGED, cmd_resolve };
CMD_REGISTER(s_resolve);

// ---- open_program ----

static const ArgDesc s_open_prog_args[] = {
    { "program", ARG_STRING, ARGF_REQUIRED | ARGF_POSITIONAL, "Program of the project (name, path or id from list_programs)" },
    { "address", ARG_STRING, 0, "Address in it to report (e.g. from resolve_import), checked against the image" },
};

static bool cmd_open_program(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    Workspace* ws = need_ws(ctx, o);
    if (!ws) return false;
    if (!ctx->owned) return out_error(o, "this front end opens programs itself (see PLAN §6.15 for the GUI API)");
    const u32 id = ws_find(ws, arg_str(args, "program"));
    if (id == WS_NONE) return out_error(o, "no program '%s' in the project", arg_str(args, "program"));
    char err[512], bin[1024], proj[1024], member[512];
    if (ctx->db->dirty && ctx->db_path[0] && !db_save(ctx->db, ctx->db_path, err, sizeof(err))) return out_error(o, "%s", err);
    ws_paths(ws, id, bin, sizeof(bin), nullptr, 0);
    strncpy_s(proj, ws->project.path, _TRUNCATE);
    strncpy_s(member, project_member(&ws->project, id), _TRUNCATE);
    // A saved project reopens through its file (keeps the project); an implicit one is rebuilt on demand.
    wchar_t w[1024];
    wide_from_utf8(w, ARRAY_COUNT(w), proj);
    const bool saved = GetFileAttributesW(w) != INVALID_FILE_ATTRIBUTES;
    char key[16];
    snprintf(key, sizeof(key), "%u", id);
    ctx->load = {};
    if (!saved) {
        strncpy_s(ctx->load_member, member, _TRUNCATE);
        ctx->load.member = member[0] ? ctx->load_member : nullptr;
    }
    if (!ctx_open(ctx, saved ? proj : bin, saved ? key : nullptr, true, err, sizeof(err))) return out_error(o, "%s", err);
    out_text(o, "opened program %u: %s (%u functions)\n", id, ctx->prog->path, ctx->an->func_count);
    out_bool(o, "ok", true);
    out_json_u64(o, "program_id", id);
    out_json_str(o, "file", ctx->prog->path);
    if (const char* a = arg_str(args, "address")) {
        const Rva rva = db_resolve(ctx->db, ctx->an, a);
        if (rva == RVA_NONE) return out_error(o, "%s is not in %s", a, ctx->prog->path);
        char name[256];
        const char* n = db_name_at(ctx->db, ctx->an, rva, name, sizeof(name));
        out_text(o, "at %016llX %s\n", (unsigned long long)ctx_va(ctx, rva), n ? n : "");
        out_hex(o, "address", ctx_va(ctx, rva));
    }
    return true;
}

static const CmdDesc s_open_program = { "open_program", "open-program", "Switch to another program of the project (saves "
                                        "the current database first)", CG_PROJECT, CMD_ARGS(s_open_prog_args),
                                        CMD_CLI_HIDDEN | CMD_WRITES, cmd_open_program };
CMD_REGISTER(s_open_program);
