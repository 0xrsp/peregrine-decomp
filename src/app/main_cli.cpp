// Console front end over the command table (src/api/, DESIGN.md §9): every registered row is a subcommand,
// plus `mcp` (MCP server on stdio, or --attach to a running GUI) and `help`.
#include "api/api.h"
#include "core/crash.h"
#include "core/profile.h"
#include "db/store.h"
#include "mcp/host.h"
#include "mcp/mcp.h"
#include <windows.h>
#include <io.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static const char* GLOBAL_OPTIONS =
    "  --json          JSON output\n"
    "  --no-db         ignore the program's .pgdb (don't load or save the database)\n"
    "  --no-save       don't save edits to the database\n"
    "  --program P     program of a .pgproj project (name, path or index)\n"
    "  --project P     project (.pgproj) the binary belongs to: resolve, xrefs --project across programs\n"
    "  --member M      archive / container member or fat slice (name, path or #index; see `members`)\n"
    "  --format F      force the format: pe, te, elf, macho, coff, raw\n"
    "  --arch A        x86-16, x86, x64, arm32, thumb or arm64 (raw files)\n"
    "  --base X        base address, hex (raw files, objects)\n"
    "  --entry X       entry point VA, hex (raw files)\n"
    "  --no-debug-info don't load PDB / DWARF / separate debug files\n"
    "  --profile F     sample the CPU while the command runs; F: .toon report or .folded stacks (`profile` build preset)\n"
    "  --profile-hz N  samples per second (default 1000)\n"
    "  --metadata F    Unity IL2CPP global-metadata.dat (default: found next to GameAssembly.dll / libil2cpp.so)\n";

static void print_usage(FILE* f) {
    fprintf(f, "Usage: peregrine-cli <command> <file> [arguments] [options]\n"
               "       peregrine-cli mcp [file] [--attach [pid]]     MCP server on stdio (or bridge to a running GUI)\n"
               "       peregrine-cli help [command]\n"
               "<file> is a binary, its .pgdb database or a .pgproj project. Addresses are hex VAs or names.\n");
    u8 group = 0xFF;
    Vec<char> line = {};
    for (u32 i = 0; i < cmd_count(); ++i) {
        const CmdDesc* c = cmd_at(i);
        if (c->flags & CMD_CLI_HIDDEN) continue;
        if (c->group != group) {
            group = c->group;
            fprintf(f, "\n%s:\n", cmd_group_name(group));
        }
        line.count = 0;
        cmd_usage(c, &line);
        fprintf(f, "  %-52s %s\n", line.data, c->help);
    }
    vec_free(&line);
    fprintf(f, "\nOptions for every command:\n%s", GLOBAL_OPTIONS);
}

static void print_command_help(const CmdDesc* c) {
    Vec<char> line = {};
    cmd_usage(c, &line);
    printf("peregrine-cli %s%s\n  %s\n  MCP tool: %s\n", line.data, (c->flags & CMD_NO_PROGRAM) ? "" : "  (after <file>)", c->help,
           (c->flags & CMD_MCP_HIDDEN) ? "(none)" : c->name);
    vec_free(&line);
    for (u32 i = 0; i < c->arg_count; ++i) {
        const ArgDesc& a = c->args[i];
        printf("  --%-12s %s%s\n", a.name, a.help, (a.flags & ARGF_REQUIRED) ? " (required)" : "");
    }
    printf("%s", GLOBAL_OPTIONS);
}

static void write_out(FILE* f, const Vec<char>& buf) {
    if (buf.count) fwrite(buf.data, 1, buf.count, f);
    fflush(f);
}

// Removes global options from argv (in place); returns the remaining count.
namespace {
struct Globals {
    bool json, no_db, no_save, attach;
    const char* program;
    const char* project;
    const char* attach_target;
    const char* profile;
    u32 profile_hz;
};
}  // namespace

static int take_globals(int argc, char** argv, Globals* g) {
    int n = 0;
    for (int i = 0; i < argc; ++i) {
        const char* s = argv[i];
        if (!strcmp(s, "--json")) g->json = true;
        else if (!strcmp(s, "--no-db")) g->no_db = true;
        else if (!strcmp(s, "--no-save")) g->no_save = true;
        else if (!strcmp(s, "--program") && i + 1 < argc) g->program = argv[++i];
        else if (!strcmp(s, "--project") && i + 1 < argc && is_project_file(argv[i + 1])) g->project = argv[++i];   // else xrefs --project
        else if (!strcmp(s, "--profile") && i + 1 < argc) g->profile = argv[++i];
        else if (!strcmp(s, "--profile-hz") && i + 1 < argc) g->profile_hz = (u32)strtoul(argv[++i], nullptr, 10);
        else if (!strcmp(s, "--attach")) {
            g->attach = true;
            if (i + 1 < argc && argv[i + 1][0] != '-') g->attach_target = argv[++i];
        } else argv[n++] = argv[i];
    }
    return n;
}

static void stop_profile(const Globals& g, const char* command) {
    if (!prof_running()) return;
    wchar_t path[1024];
    wide_from_utf8(path, ARRAY_COUNT(path), g.profile);
    char err[256];
    if (!prof_stop(path, command, err, sizeof(err))) fprintf(stderr, "error: --profile: %s\n", err);
    else fprintf(stderr, "wrote profile: %s\n", g.profile);
}

static int run_mcp(int argc, char** argv, const Globals& g) {
    _setmode(_fileno(stdout), _O_BINARY);
    if (g.attach) return mcp_attach(g.attach_target);
    CmdCtx ctx;
    ctx_init(&ctx, SRC_AGENT);
    ctx.default_limit = 100;
    ctx.out_cap = 32 * 1024;
    char err[512];
    argc = ctx_take_load_options(&ctx, argc, argv, err, sizeof(err));
    if (argc < 0) {
        fprintf(stderr, "peregrine: %s\n", err);
        return 1;
    }
    if (argc > 0) {
        if (!ctx_open(&ctx, argv[0], g.program, !g.no_db, err, sizeof(err)) ||
            (g.project && !ctx_attach_project(&ctx, g.project, err, sizeof(err)))) {
            fprintf(stderr, "peregrine: %s\n", err);
            return 1;
        }
    }
    const int rc = mcp_serve_stdio(&ctx);
    ctx_free(&ctx);
    return rc;
}

int wmain(int argc, wchar_t** wargv) {
#ifdef PG_CRASH_REPORT
    {
        CrashConfig ccfg = {};
        ccfg.app_name = "peregrine-cli";
        ccfg.show_dialog = false;
        ccfg.write_minidump = true;
        crash_init(&ccfg);
        crash_thread_init(L"cli-main");
    }
#endif
    SetConsoleOutputCP(CP_UTF8);
    x86_init();
    // Arguments as UTF-8 (names may be non-ASCII); they live until exit.
    static char store[64][2048];
    static char* argv[64];
    if (argc > 64) argc = 64;
    for (int i = 0; i < argc; ++i) {
        utf8_from_wide(store[i], sizeof(store[i]), wargv[i]);
        argv[i] = store[i];
    }
    if (argc < 2 || !strcmp(argv[1], "-h") || !strcmp(argv[1], "--help")) {
        print_usage(argc < 2 ? stderr : stdout);
        return argc < 2 ? 1 : 0;
    }
    if (!strcmp(argv[1], "help")) {
        const CmdDesc* c = argc > 2 ? cmd_find(argv[2]) : nullptr;
        if (c) print_command_help(c);
        else print_usage(stdout);
        return 0;
    }
    store_init(store_ini_central());        // same place as the GUI
    Globals g = {};
    int rest = take_globals(argc - 2, argv + 2, &g);
    if (g.profile && strcmp(argv[1], "mcp") && !prof_start(g.profile_hz ? g.profile_hz : PROF_DEFAULT_HZ))
        fprintf(stderr, "error: --profile: cannot start the profiler\n");
    if (!strcmp(argv[1], "mcp")) return run_mcp(rest, argv + 2, g);

    const CmdDesc* c = cmd_find(argv[1]);
    if (!c || (c->flags & CMD_CLI_HIDDEN)) {
        fprintf(stderr, "error: unknown command '%s'\n\n", argv[1]);
        print_usage(stderr);
        return 1;
    }
    crash_context_set("command", c->name);
    crash_breadcrumb("cli", "cmd=%s", c->name);
    CmdCtx ctx;
    ctx_init(&ctx, SRC_CLI);
    char** args = argv + 2;
    {
        char err[512];
        rest = ctx_take_load_options(&ctx, rest, args, err, sizeof(err));
        if (rest < 0) {
            fprintf(stderr, "error: %s\n", err);
            return 1;
        }
    }
    if (!(c->flags & CMD_NO_PROGRAM)) {
        if (rest < 1) {
            Vec<char> line = {};
            cmd_usage(c, &line);
            fprintf(stderr, "usage: peregrine-cli %s <file>%s\n", cmd_cli_name(c), line.data + strlen(cmd_cli_name(c)));
            vec_free(&line);
            return 1;
        }
        char err[512];
        crash_context_set("open_file", args[0]);
        crash_breadcrumb("cli", "open %s", args[0]);
        if (!ctx_open(&ctx, args[0], g.program, !g.no_db, err, sizeof(err)) ||
            (g.project && !ctx_attach_project(&ctx, g.project, err, sizeof(err)))) {
            fprintf(stderr, "error: %s\n", err);
            ctx_free(&ctx);
            return 1;
        }
        ++args;
        --rest;
    } else if (g.project) {     // project commands take --project as their own argument
        args[rest++] = (char*)"--project";
        args[rest++] = (char*)g.project;
    }
    CmdArgs cargs;
    char err[512];
    if (!cmd_parse_argv(c, rest, args, &cargs, err, sizeof(err))) {
        fprintf(stderr, "error: %s\n", err);
        ctx_free(&ctx);
        return 1;
    }
    CmdOut out;
    out_init(&out, g.json, 0);
    const bool ok = cmd_invoke(&ctx, c, &cargs, &out);
    stop_profile(g, c->name);
    if (g.json) buf_append(&out.buf, "\n", 1);
    if (ok || g.json) write_out(stdout, out.buf);
    if (!ok) fprintf(stderr, "error: %s\n", out.err);
    // Edits from the CLI persist: save the database next to the binary (or the one that was opened).
    int rc = ok ? 0 : 1;
    if (ok && ctx.db && ctx.db->dirty && !g.no_save && !g.no_db && ctx.db_path[0]) {
        if (!db_save(ctx.db, ctx.db_path, err, sizeof(err))) {
            fprintf(stderr, "error: %s\n", err);
            rc = 1;
        }
    }
    out_free(&out);
    ctx_free(&ctx);
    return rc;
}
