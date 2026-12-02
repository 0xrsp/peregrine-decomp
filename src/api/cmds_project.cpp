// Project file commands (DESIGN.md §6.15): create, add / remove programs, list. Opening a program of a project:
// `peregrine-cli <command> app.pgproj --program <name>` or MCP open_binary { path, program }.
#include "api/api.h"
#include <stdio.h>
#include <string.h>

namespace {

struct AddState {
    Project* pr;
    CmdOut* o;
    const char* member;
    bool deps;
    u32 added, listed, deps_added, first;     // first: index of the first program named (added or listed)
    char err[512];
};

// One spec (file / folder / pattern) of project-new / project-add. With --member the spec is one container file.
void add_word(void* user, const char* word, u32 len) {
    AddState* s = (AddState*)user;
    char spec[1024];
    snprintf(spec, sizeof(spec), "%.*s", (int)len, word);
    const u32 before = s->pr->programs.count;
    if (s->member) {
        u32 existing = NONE;
        const u32 idx = project_add(s->pr, spec, &existing, s->member);
        if (idx != NONE) ++s->added;
        else if (existing != NONE) ++s->listed;
        if (s->first == NONE) s->first = idx != NONE ? idx : existing;
    } else {
        u32 listed = 0;
        char err[512];
        const u32 n = project_add_spec(s->pr, spec, &listed, err, sizeof(err));
        s->added += n;
        s->listed += listed;
        if (err[0]) out_text(s->o, "warning: %s\n", err);
        if (err[0] && !s->err[0]) snprintf(s->err, sizeof(s->err), "%s", err);
        if (s->first == NONE && n) s->first = before;
    }
    for (u32 k = before; k < s->pr->programs.count; ++k) {
        out_text(s->o, "added program %u: %s\n", k, strpool_get(&s->pr->pool, s->pr->programs.data[k].name));
        if (!s->deps) continue;
        char derr[512];
        const u32 d0 = s->pr->programs.count;
        const u32 nd = project_add_dependencies(s->pr, k, 256, derr, sizeof(derr));
        if (derr[0]) out_text(s->o, "warning: %s\n", derr);
        for (u32 j = d0; j < d0 + nd; ++j)
            out_text(s->o, "added dependency %u: %s\n", j, strpool_get(&s->pr->pool, s->pr->programs.data[j].name));
        s->deps_added += nd;
    }
}

// Adds the `binary` words to `pr`, prints what happened. Returns false (error set) when nothing could be added.
bool add_binaries(Project* pr, const CmdArgs* args, CmdOut* o, AddState* s) {
    *s = {};
    s->pr = pr;
    s->o = o;
    s->member = arg_str(args, "member");
    s->deps = arg_bool(args, "deps");
    s->first = NONE;
    const u32 words = arg_words(args, "binary", add_word, s);
    if (words && !s->added && !s->listed && !s->deps_added) return out_error(o, "%s", s->err[0] ? s->err : "nothing to add");
    if (s->listed) out_text(o, "%u already in the project\n", s->listed);
    out_json_u64(o, "added", s->added);
    out_json_u64(o, "already_listed", s->listed);
    out_json_u64(o, "dependencies_added", s->deps_added);
    if (s->first != NONE) {
        out_json_u64(o, "index", s->first);
        out_json_str(o, "name", strpool_get(&pr->pool, pr->programs.data[s->first].name));
    }
    return true;
}

}  // namespace

static const ArgDesc s_new_args[] = {
    { "project", ARG_STRING, ARGF_REQUIRED | ARGF_POSITIONAL, "Project file to create (.pgproj)" },
    { "binary", ARG_STRING, ARGF_POSITIONAL | ARGF_REST, "Binaries to put in it: files, folders (their PE / ELF / Mach-O "
                                                         "images) or wildcard patterns; they need not import each other" },
    { "deps", ARG_BOOL, 0, "Also add the libraries they depend on found next to them, recursively" },
};

static bool cmd_project_new(CmdCtx*, const CmdArgs* args, CmdOut* o) {
    const char* path = arg_str(args, "project");
    if (!is_project_file(path)) return out_error(o, "project files end in .pgproj");
    Project pr;
    char err[512];
    if (!project_init(&pr, path)) return out_error(o, "out of memory");
    AddState s;
    bool ok = add_binaries(&pr, args, o, &s);
    if (ok && !project_save(&pr, err, sizeof(err))) ok = out_error(o, "%s", err);
    if (ok) {
        out_text(o, "created %s (%u programs)\n", path, pr.programs.count);
        out_bool(o, "ok", true);
    }
    project_free(&pr);
    return ok;
}

static const CmdDesc s_project_new = { "project_create", "project-new", "Create a project file, optionally with binaries "
                                       "(several unrelated exes / dlls, folders, patterns)", CG_PROJECT,
                                       CMD_ARGS(s_new_args), CMD_NO_PROGRAM | CMD_WRITES, cmd_project_new };
CMD_REGISTER(s_project_new);

static const ArgDesc s_add_args[] = {
    { "project", ARG_STRING, ARGF_REQUIRED | ARGF_POSITIONAL, "Project file (.pgproj)" },
    { "binary", ARG_STRING, ARGF_REQUIRED | ARGF_POSITIONAL | ARGF_REST, "Binaries to add: files, folders (their PE / ELF / "
                                                                         "Mach-O images) or wildcard patterns (databases: "
                                                                         "<binary>.pgdb)" },
    { "member", ARG_STRING, 0, "Container member to add (archive member, fat slice, UEFI module)" },
    { "deps", ARG_BOOL, 0, "Also add the libraries they depend on found next to them (DLLs, DT_NEEDED, dylibs), recursively" },
};

static bool cmd_project_add(CmdCtx*, const CmdArgs* args, CmdOut* o) {
    Project pr;
    char err[512];
    if (!project_load(&pr, arg_str(args, "project"), err, sizeof(err))) return out_error(o, "%s", err);
    AddState s;
    bool ok = add_binaries(&pr, args, o, &s);
    if (ok && (s.added || s.deps_added) && !project_save(&pr, err, sizeof(err))) ok = out_error(o, "%s", err);
    if (ok) out_bool(o, "ok", true);
    project_free(&pr);
    return ok;
}

static const CmdDesc s_project_add = { "project_add", "project-add", "Add binaries to a project (files, folders, wildcard "
                                       "patterns; any binaries, not only libraries)", CG_PROJECT,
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
