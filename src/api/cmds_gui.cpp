// GUI view commands (DESIGN.md §6.9): an agent attached to the GUI (`peregrine-cli mcp --attach`) or the palette reads
// what the user is looking at (tabs, focused panel, cursor, selection, decompiler line) and moves the view (go to an
// address in a panel, switch tabs). open_binary opens a visible tab there (gui_open_binary). Everything goes through
// CmdCtx.ui (api/ui_hooks.h), set only by the GUI: elsewhere the commands say so.
#include "api/ui_hooks.h"
#include <stdio.h>
#include <string.h>

static const char* GUI_ONLY = "only in a GUI session (connect with peregrine-cli mcp --attach)";

const char* cmd_ui_panel_name(u8 panel) {
    static const char* const names[CUP_COUNT] = { "listing", "decompiler", "graph", "hex" };
    return panel < CUP_COUNT ? names[panel] : "?";
}

const char* cmd_ui_tab_state_name(u8 state) {
    static const char* const names[] = { "closed", "analysing", "preview", "ready" };
    return state < ARRAY_COUNT(names) ? names[state] : "?";
}

static bool parse_panel(const char* s, u8* out) {
    static const struct { const char* name; u8 panel; } names[] = {
        { "listing", CUP_LISTING }, { "disassembly", CUP_LISTING }, { "decompiler", CUP_DECOMPILER },
        { "decomp", CUP_DECOMPILER }, { "pseudocode", CUP_DECOMPILER }, { "graph", CUP_GRAPH }, { "cfg", CUP_GRAPH },
        { "hex", CUP_HEX },
    };
    if (!s || !s[0]) { *out = CUP_LISTING; return true; }
    for (const auto& n : names)
        if (!_stricmp(s, n.name)) { *out = n.panel; return true; }
    return false;
}

static const char* leaf_name(const char* path) {
    const char* leaf = path;
    for (const char* p = path; *p; ++p)
        if (*p == '\\' || *p == '/') leaf = p + 1;
    return leaf;
}

// "name" or "func+0x10" for an address of the context's program ("" without an analysis).
static void describe(CmdCtx* ctx, Rva rva, char* name, u32 name_cap, char* func, u32 func_cap, Rva* func_start) {
    name[0] = func[0] = 0;
    *func_start = RVA_NONE;
    if (!ctx->an || !ctx->db || rva == RVA_NONE) return;
    char buf[256];
    if (const char* n = db_name_at(ctx->db, ctx->an, rva, buf, sizeof(buf))) snprintf(name, name_cap, "%s", n);
    const u32 f = an_func_containing(ctx->an, rva);
    if (f == NONE) return;
    *func_start = ctx->an->funcs[f].start;
    const char* fn = db_func_name(ctx->db, ctx->an, f, buf, sizeof(buf));
    if (rva == *func_start) snprintf(func, func_cap, "%s", fn ? fn : "");
    else snprintf(func, func_cap, "%s+0x%X", fn ? fn : "", rva - *func_start);
}

// The tab-state note for replies about a tab other commands will run on.
static const char* state_note(u8 state) {
    switch (state) {
        case CUT_ANALYSING: return "analysing: commands that need the analysis fail until it is ready (gui_state shows when)";
        case CUT_PREVIEW: return "partial analysis (preview) while the full one runs";
        case CUT_CLOSED: return "the file could not be reloaded";
        default: return nullptr;
    }
}

static void write_tab(CmdOut* o, u32 index, const CmdUiTab* t) {
    out_obj_begin(o, nullptr);
    out_text(o, "%c %u  ", t->active ? '*' : ' ', index);
    out_json_u64(o, "index", index);
    out_str(o, "name", t->name);
    out_text(o, "  ");
    out_str(o, "state", cmd_ui_tab_state_name(t->state));
    if (t->busy && t->state != CUT_ANALYSING) out_text(o, " (re-analysing)");
    out_bool(o, "busy", t->busy);
    out_bool(o, "active", t->active);
    out_text(o, "  ");
    out_str(o, "path", t->path);
    if (t->member[0]) {
        out_text(o, "  member ");
        out_str(o, "member", t->member);
    }
    out_text(o, "\n");
    out_obj_end(o);
}

// ---- gui_state ----

static bool cmd_gui_state(CmdCtx* ctx, const CmdArgs*, CmdOut* o) {
    CmdUi* ui = ctx->ui;
    if (!ui) return out_error(o, "%s", GUI_ONLY);
    const u32 n = ui->tab_count(ui->user);
    out_text(o, "tabs (%u)\n", n);
    out_list_begin(o, "tabs");
    u32 active = NONE;
    for (u32 i = 0; i < n; ++i) {
        CmdUiTab t;
        if (!ui->tab_info(ui->user, i, &t)) continue;
        if (t.active) active = i;
        write_tab(o, i, &t);
    }
    out_list_end(o);
    if (active != NONE) out_json_u64(o, "active_tab", active);
    CmdUiView v;
    const bool has_view = ui->view(ui->user, &v);
    out_text(o, "focus      %s\n", v.focus[0] ? v.focus : "-");
    out_json_str(o, "focus", v.focus);
    // Addresses need the active tab's program: the context commands run with is that tab's.
    if (!has_view || !ctx->prog) return true;
    char name[300], func[300];
    Rva fstart;
    describe(ctx, v.cursor, name, sizeof(name), func, sizeof(func), &fstart);
    out_obj_begin(o, "cursor");
    out_text(o, "cursor     ");
    out_hex(o, "address", ctx_va(ctx, v.cursor));
    if (name[0]) out_text(o, "  %s", name);
    out_json_str(o, "name", name);
    if (func[0]) {
        if (strcmp(func, name)) out_text(o, "  in %s", func);
        out_json_str(o, "function", func);
        out_json_u64(o, "function_offset", v.cursor - fstart);
        if (o->json) out_hex(o, "function_address", ctx_va(ctx, fstart));
    }
    out_text(o, "\n");
    out_obj_end(o);
    out_text(o, "listing    %u%s  back %u  forward %u\n", v.listing, v.c_mode ? " (C)" : "", v.back, v.fwd);
    out_json_u64(o, "listing", v.listing);
    out_bool(o, "c_mode", v.c_mode);
    out_json_u64(o, "back", v.back);
    out_json_u64(o, "forward", v.fwd);
    if (v.sel_lo != RVA_NONE && v.sel_hi > v.sel_lo) {
        out_obj_begin(o, "selection");
        out_text(o, "selection  ");
        out_hex(o, "start", ctx_va(ctx, v.sel_lo));
        out_text(o, " - ");
        out_hex(o, "end", ctx_va(ctx, v.sel_hi));
        out_text(o, "  (");
        out_u64(o, "size", v.sel_hi - v.sel_lo);
        out_text(o, " bytes)\n");
        out_obj_end(o);
    }
    if (v.decomp) {
        char dname[300], dfunc[300];
        Rva dstart;
        describe(ctx, v.decomp_func, dname, sizeof(dname), dfunc, sizeof(dfunc), &dstart);
        out_obj_begin(o, "decompiler");
        out_text(o, "decompiler ");
        out_str(o, "function", dfunc[0] ? dfunc : dname);
        if (o->json && v.decomp_func != RVA_NONE) out_hex(o, "function_address", ctx_va(ctx, v.decomp_func));
        if (v.decomp_line >= 0) {
            out_text(o, "  line %d", v.decomp_line + 1);
            out_json_u64(o, "line", (u64)v.decomp_line + 1);
            if (v.decomp_rva != RVA_NONE) {
                out_text(o, " at ");
                out_hex(o, "address", ctx_va(ctx, v.decomp_rva));
            }
            out_text(o, ": %s", v.decomp_text);
            out_json_str(o, "text", v.decomp_text);
        }
        out_text(o, "\n");
        out_obj_end(o);
    }
    return true;
}

static const CmdDesc s_gui_state = { "gui_state", "gui-state", "What the user sees in the GUI: open tabs, focused panel, "
                                     "cursor (name, function), selection, decompiler line", CG_PROGRAM, CMD_NO_ARGS,
                                     CMD_NO_PROGRAM | CMD_CLI_HIDDEN, cmd_gui_state };
CMD_REGISTER(s_gui_state);

// ---- gui_goto ----

static const ArgDesc s_goto_args[] = {
    { "address", ARG_ADDR, ARGF_REQUIRED | ARGF_POSITIONAL, "Where to go (VA or name)" },
    { "panel", ARG_STRING, 0, "Panel to show it in: listing (default), decompiler, graph, hex" },
};

static bool cmd_gui_goto(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    CmdUi* ui = ctx->ui;
    if (!ui) return out_error(o, "%s", GUI_ONLY);
    u8 panel;
    if (!parse_panel(arg_str(args, "panel"), &panel))
        return out_error(o, "unknown panel '%s' (listing, decompiler, graph, hex)", arg_str(args, "panel"));
    if (!ctx->prog || !ctx->db) return out_error(o, "no file is open in the GUI (use open_binary)");
    if (!ctx->an) return out_error(o, "the file is still being analysed: retry once gui_state shows it ready");
    Rva rva;
    if (!arg_addr(ctx, args, "address", &rva, o)) return false;
    char err[256] = {};
    if (!ui->navigate(ui->user, rva, panel, err, sizeof(err))) return out_error(o, "%s", err[0] ? err : "can't go there");
    char name[300], func[300];
    Rva fstart;
    describe(ctx, rva, name, sizeof(name), func, sizeof(func), &fstart);
    out_text(o, "at ");
    out_hex(o, "address", ctx_va(ctx, rva));
    if (name[0]) out_text(o, "  %s", name);
    out_json_str(o, "name", name);
    if (func[0] && strcmp(func, name)) out_text(o, "  in %s", func);
    out_json_str(o, "function", func);
    out_text(o, "  (");
    out_str(o, "panel", cmd_ui_panel_name(panel));
    out_text(o, "; the user's Back returns)\n");
    return true;
}

static const CmdDesc s_gui_goto = { "gui_goto", "gui-goto", "Move the GUI's cursor to an address and show it in a panel "
                                    "(listing, decompiler, graph, hex); the user's Back history keeps the previous spot",
                                    CG_PROGRAM, CMD_ARGS(s_goto_args), CMD_NO_PROGRAM | CMD_CLI_HIDDEN, cmd_gui_goto };
CMD_REGISTER(s_gui_goto);

// ---- gui_tab ----

static const ArgDesc s_tab_args[] = {
    { "index", ARG_U32, 0, "Tab index (from gui_state)" },
    { "path", ARG_STRING, 0, "File path, or the file / tab name, of an open tab" },
};

// Index of the tab whose path (full, case-insensitive) or file / tab name matches; NONE, or `ambiguous`.
static u32 find_tab(CmdUi* ui, const char* path, bool* ambiguous) {
    const u32 n = ui->tab_count(ui->user);
    u32 by_name = NONE, names = 0;
    *ambiguous = false;
    for (u32 i = 0; i < n; ++i) {
        CmdUiTab t;
        if (!ui->tab_info(ui->user, i, &t)) continue;
        if (!_stricmp(t.path, path)) return i;
        if (!_stricmp(t.name, path) || !_stricmp(leaf_name(t.path), path)) {
            by_name = i;
            ++names;
        }
    }
    *ambiguous = names > 1;
    return names == 1 ? by_name : NONE;
}

static bool cmd_gui_tab(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    CmdUi* ui = ctx->ui;
    if (!ui) return out_error(o, "%s", GUI_ONLY);
    const u32 n = ui->tab_count(ui->user);
    u32 index = NONE;
    if (arg_has(args, "index")) {
        index = arg_u32(args, "index", 0);
        if (index >= n) return out_error(o, "no tab %u (%u open)", index, n);
    } else if (const char* path = arg_str(args, "path")) {
        bool ambiguous;
        index = find_tab(ui, path, &ambiguous);
        if (index == NONE)
            return out_error(o, ambiguous ? "several tabs match '%s': give the full path or the index"
                                          : "no open tab for '%s' (open_binary opens one)", path);
    } else {
        return out_error(o, "give index or path (gui_state lists the tabs)");
    }
    CmdUiTab t;
    if (!ui->select_tab(ui->user, index) || !ui->tab_info(ui->user, index, &t)) return out_error(o, "can't switch to tab %u", index);
    out_text(o, "switched to tab ");
    out_u64(o, "index", index);
    out_text(o, ": ");
    out_str(o, "name", t.name);
    out_text(o, " (");
    out_str(o, "state", cmd_ui_tab_state_name(t.state));
    out_text(o, "); the following commands run on it\n");
    out_json_str(o, "path", t.path);
    if (const char* note = state_note(t.state)) {
        out_text(o, "%s\n", note);
        out_json_str(o, "note", note);
    }
    return true;
}

static const CmdDesc s_gui_tab = { "gui_tab", "gui-tab", "Switch the GUI to another open tab (by index or path): the "
                                   "following commands run on its program", CG_PROGRAM, CMD_ARGS(s_tab_args),
                                   CMD_NO_PROGRAM | CMD_CLI_HIDDEN | CMD_WRITES, cmd_gui_tab };
CMD_REGISTER(s_gui_tab);

// ---- open_binary in the GUI ----

bool gui_open_binary(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    CmdUi* ui = ctx->ui;
    // What the GUI's open path (Open as...) doesn't take. A PDB / metadata path would also have to outlive the tab
    // (session reloads reopen the file with the same options).
    static const char* const unsupported[] = { "program", "no_db", "pdb", "metadata", "project" };
    for (const char* name : unsupported)
        if (arg_has(args, name))
            return out_error(o, "%s isn't supported when attached to the GUI (it takes member, format, arch, base, entry, "
                                "no_debug_info, no_pdb)", name);
    // The load options parsed as the CLI does (scratch context: only its `load` fields are used; UI thread only).
    static CmdCtx s_opts;
    ctx_init(&s_opts, ctx->source);
    char err[512];
    static const char* const load_args[] = { "member", "format", "arch", "base", "entry" };
    for (const char* name : load_args)
        if (arg_has(args, name) && !ctx_load_option(&s_opts, name, arg_str(args, name), err, sizeof(err)))
            return out_error(o, "%s", err);
    LoadOptions lo = s_opts.load;
    if (arg_bool(args, "no_debug_info")) lo.no_debug_info = true;
    if (arg_bool(args, "no_pdb")) lo.no_pdb = true;
    const char* path = arg_str(args, "path");
    bool already = false;
    err[0] = 0;
    if (!ui->open_file(ui->user, path, &lo, &already, err, sizeof(err))) return out_error(o, "%s", err[0] ? err : "can't open the file");
    // The tab now in front (a .pgproj opens its first program).
    const u32 n = ui->tab_count(ui->user);
    CmdUiTab t = {};
    u32 index = NONE;
    for (u32 i = 0; i < n && index == NONE; ++i)
        if (ui->tab_info(ui->user, i, &t) && t.active) index = i;
    if (index == NONE) return out_error(o, "the file opened but no tab is active");
    out_text(o, "%s tab ", already ? "switched to the open" : "opened a new");
    out_u64(o, "tab", index);
    out_text(o, ": ");
    out_str(o, "file", t.path);
    if (t.member[0]) {
        out_text(o, "  member ");
        out_str(o, "member", t.member);
    }
    out_text(o, " (");
    out_str(o, "state", cmd_ui_tab_state_name(t.state));
    out_text(o, "); the following commands run on it\n");
    out_bool(o, "already_open", already);
    if (const char* note = state_note(t.state)) {
        out_text(o, "%s\n", note);
        out_json_str(o, "note", note);
    }
    return true;
}
