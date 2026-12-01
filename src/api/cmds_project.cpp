// Project file commands (DESIGN.md §6.15): create, add / remove programs, list. Opening a program of a project:
// `peregrine-cli <command> app.pgproj --program <name>` or MCP open_binary { path, program }.
#include "api/api.h"
#include <stdio.h>
#include <string.h>

static const ArgDesc s_new_args[] = {
    { "project", ARG_STRING, ARGF_REQUIRED | ARGF_POSITIONAL, "Project file to create (.pgproj)" },
};

static bool cmd_project_new(CmdCtx*, const CmdArgs* args, CmdOut* o) {
    const char* path = arg_str(args, "project");
    if (!is_project_file(path)) return out_error(o, "project files end in .pgproj");
    Project pr;
    char err[512];
    const bool ok = project_init(&pr, path) && project_save(&pr, err, sizeof(err));
    project_free(&pr);
    if (!ok) return out_error(o, "%s", err);
    out_text(o, "created %s\n", path);
    out_bool(o, "ok", true);
    return true;
}

static const CmdDesc s_project_new = { "project_create", "project-new", "Create an empty project file", CG_PROJECT,
                                       CMD_ARGS(s_new_args), CMD_NO_PROGRAM | CMD_WRITES, cmd_project_new };
CMD_REGISTER(s_project_new);

static const ArgDesc s_add_args[] = {
    { "project", ARG_STRING, ARGF_REQUIRED | ARGF_POSITIONAL, "Project file (.pgproj)" },
    { "binary", ARG_STRING, ARGF_REQUIRED | ARGF_POSITIONAL, "Binary to add (its database is <binary>.pgdb)" },
    { "member", ARG_STRING, 0, "Container member to add (archive member, fat slice, UEFI module)" },
    { "deps", ARG_BOOL, 0, "Also add the libraries it depends on found next to it (DLLs, DT_NEEDED, dylibs), recursively" },
};

static bool cmd_project_add(CmdCtx*, const CmdArgs* args, CmdOut* o) {
    Project pr;
    char err[512];
    if (!project_load(&pr, arg_str(args, "project"), err, sizeof(err))) return out_error(o, "%s", err);
    u32 existing = NONE;
    const u32 idx = project_add(&pr, arg_str(args, "binary"), &existing, arg_str(args, "member"));
    const u32 i = idx != NONE ? idx : existing;
    bool ok = i != NONE;
    if (!ok) snprintf(err, sizeof(err), "out of memory");
    u32 deps = 0;
    if (ok && arg_bool(args, "deps")) {
        char derr[512];
        deps = project_add_dependencies(&pr, i, 256, derr, sizeof(derr));
        if (derr[0]) out_text(o, "warning: %s\n", derr);
    }
    if (ok && (idx != NONE || deps)) ok = project_save(&pr, err, sizeof(err));
    if (ok) {
        out_text(o, "%s program %u: %s\n", idx != NONE ? "added" : "already listed as", i, strpool_get(&pr.pool, pr.programs.data[i].name));
        for (u32 k = pr.programs.count - deps; k < pr.programs.count; ++k)
            out_text(o, "added dependency %u: %s\n", k, strpool_get(&pr.pool, pr.programs.data[k].name));
        out_bool(o, "ok", true);
        out_json_u64(o, "index", i);
        out_json_str(o, "name", strpool_get(&pr.pool, pr.programs.data[i].name));
        out_json_u64(o, "dependencies_added", deps);
    }
    project_free(&pr);
    return ok ? true : out_error(o, "%s", err);
}

static const CmdDesc s_project_add = { "project_add", "project-add", "Add a binary to a project", CG_PROJECT,
                                       CMD_ARGS(s_add_args), CMD_NO_PROGRAM | CMD_WRITES, cmd_project_add };
CMD_REGISTER(s_project_add);

static const ArgDesc s_remove_args[] = {
    { "project", ARG_STRING, ARGF_REQUIRED | ARGF_POSITIONAL, "Project file (.pgproj)" },
    { "program", ARG_STRING, ARGF_REQUIRED | ARGF_POSITIONAL, "Program name, path or index" },
};

static bool cmd_project_remove(CmdCtx*, const CmdArgs* args, CmdOut* o) {
    Project pr;
    char err[512];
    if (!project_load(&pr, arg_str(args, "project"), err, sizeof(err))) return out_error(o, "%s", err);
    const u32 idx = project_find(&pr, arg_str(args, "program"));
    bool ok = idx != NONE && project_remove(&pr, idx) && project_save(&pr, err, sizeof(err));
    if (idx == NONE) snprintf(err, sizeof(err), "no program '%s' in the project", arg_str(args, "program"));
    project_free(&pr);
    if (!ok) return out_error(o, "%s", err);
    out_text(o, "removed program %u (its database file is kept)\n", idx);
    out_bool(o, "ok", true);
    return true;
}

static const CmdDesc s_project_remove = { "project_remove", "project-remove", "Remove a program from a project", CG_PROJECT,
                                          CMD_ARGS(s_remove_args), CMD_NO_PROGRAM | CMD_WRITES, cmd_project_remove };
CMD_REGISTER(s_project_remove);

static const ArgDesc s_list_args[] = {
    { "project", ARG_STRING, ARGF_REQUIRED | ARGF_POSITIONAL, "Project file (.pgproj)" },
};

static bool cmd_project_list(CmdCtx*, const CmdArgs* args, CmdOut* o) {
    Project pr;
    char err[512];
    if (!project_load(&pr, arg_str(args, "project"), err, sizeof(err))) return out_error(o, "%s", err);
    out_list_begin(o, "programs");
    for (u32 i = 0; i < pr.programs.count; ++i) {
        const ProjectProgram& p = pr.programs.data[i];
        out_obj_begin(o, nullptr);
        out_u64(o, "index", i, 3);
        out_text(o, "  ");
        out_str(o, "name", strpool_get(&pr.pool, p.name), -24);
        out_text(o, "  ");
        out_str(o, "path", strpool_get(&pr.pool, p.path));
        out_text(o, "  (db ");
        out_str(o, "db", strpool_get(&pr.pool, p.db));
        out_text(o, ")\n");
        out_obj_end(o);
    }
    out_list_end(o);
    out_text(o, "%u programs\n", pr.programs.count);
    project_free(&pr);
    return true;
}

static const CmdDesc s_project_list = { "project_list", "project-list", "Programs of a project", CG_PROJECT,
                                        CMD_ARGS(s_list_args), CMD_NO_PROGRAM, cmd_project_list };
CMD_REGISTER(s_project_list);
