// Command table -> McpServerCore adapter and the stdio transport (the JSON-RPC envelope is zc/mcp_server.h).
#include "mcp/mcp.h"
#include "core/version.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>

static constexpr u32 HARD_CAP = 256 * 1024;

static const char* SERVER_NAME = "peregrine";
static const char* SERVER_VERSION = PG_VERSION_STR;
static const char* SERVER_TITLE = "Peregrine binary analysis";
static const char* INSTRUCTIONS =
    "Peregrine: x86 / x64 binary analysis (PE, ELF, Mach-O, raw). Addresses are hex virtual addresses "
    "(0x optional) or names (exports, imports, sub_<va>, loc_<va>, user names). If no program is open, call "
    "open_binary first. List tools page with cursor / limit (follow next_cursor). Edits (rename, set_comment, "
    "define, create_function, ...) are recorded with source=agent, are undoable and visible to the user; call save "
    "to write the database. Pass json=true to any tool for JSON output. Attached to the GUI (mcp --attach): "
    "gui_state shows the user's tabs and cursor, gui_goto moves their view, open_binary opens a visible tab.";

namespace {
// What tool calls on this thread run on: set around mcp_server_handle (in-process, stdio) or inside with_ctx (pipe).
struct McpEnv {
    CmdCtx* ctx;
    u32 hard_cap;
};
}  // namespace

static thread_local McpEnv t_env;

// ---- tool table ----

static bool tool_listed(const CmdDesc* c) {
    return !(c->flags & CMD_MCP_HIDDEN);
}

static void arg_schema(JsonWriter* w, const ArgDesc& a) {
    jw_obj_begin(w);
    jw_key(w, "type");
    switch (a.type) {
        case ARG_U32: jw_str(w, "integer"); jw_key(w, "minimum"); jw_u64(w, 0); break;
        case ARG_BOOL: jw_str(w, "boolean"); break;
        default: jw_str(w, "string"); break;
    }
    jw_key(w, "description");
    if (a.type == ARG_ADDR) {
        char help[512];
        snprintf(help, sizeof(help), "%s. Hex VA (e.g. 0x140001000) or a name.", a.help);
        jw_str(w, help);
    } else {
        jw_str(w, a.help);
    }
    jw_obj_end(w);
}

static void input_schema(Vec<char>* out, const CmdDesc* c) {
    JsonWriter w;
    jw_init(&w, out);
    jw_obj_begin(&w);
    jw_key(&w, "type");
    jw_str(&w, "object");
    jw_key(&w, "properties");
    jw_obj_begin(&w);
    for (u32 k = 0; k < c->arg_count; ++k) {
        jw_key(&w, c->args[k].name);
        arg_schema(&w, c->args[k]);
    }
    jw_key(&w, "json");
    jw_obj_begin(&w);
    jw_key(&w, "type");
    jw_str(&w, "boolean");
    jw_key(&w, "description");
    jw_str(&w, "Return the result as JSON instead of compact text");
    jw_obj_end(&w);
    jw_obj_end(&w);
    u32 required = 0;
    for (u32 k = 0; k < c->arg_count; ++k) required += (c->args[k].flags & ARGF_REQUIRED) != 0;
    if (required) {
        jw_key(&w, "required");
        jw_arr_begin(&w);
        for (u32 k = 0; k < c->arg_count; ++k)
            if (c->args[k].flags & ARGF_REQUIRED) jw_str(&w, c->args[k].name);
        jw_arr_end(&w);
    }
    jw_key(&w, "additionalProperties");
    jw_bool(&w, false);
    jw_obj_end(&w);
}

// Cuts a text result at a line boundary below `cap` and says so.
static void cap_text(Vec<char>* text, u32 cap) {
    if (!cap || text->count <= cap) return;
    u32 cut = cap;
    while (cut > cap / 2 && text->data[cut - 1] != '\n') --cut;
    text->count = cut;
    buf_printf(text, "... (output truncated at %u bytes: narrow the request or page with cursor / limit)\n", cut);
}

static void run_cmd(void*, const McpToolDef* t, const JsonDoc* d, u32 args, McpToolResult* res) {
    const CmdDesc* c = (const CmdDesc*)t->data;
    const McpEnv env = t_env;
    if (!env.ctx) {
        mcp_result_error(res, "no command context for %s", c->name);
        return;
    }
    bool json = false;
    json_bool(d, json_get(d, args, "json"), &json);

    CmdOut o;
    out_init(&o, json, env.ctx->out_cap);
    CmdArgs a;
    char err[300];
    bool ok;
    if (cmd_parse_json(c, d, args, &a, err, sizeof(err))) {
        ok = cmd_invoke(env.ctx, c, &a, &o);
    } else {
        out_error(&o, "%s", err);
        out_finish(&o);
        ok = false;
    }
    if (!json) {
        if (!ok) {
            o.buf.count = 0;
            buf_printf(&o.buf, "error: %s", o.err);
        }
        cap_text(&o.buf, env.hard_cap);
    }
    mcp_result_text(res, o.buf.data ? o.buf.data : "", o.buf.count);
    if (json && o.buf.count) buf_append(&res->structured, o.buf.data, o.buf.count);
    res->is_error = !ok;
    out_free(&o);
}

static McpServerCore s_core;
static Vec<McpToolDef> s_tools;
static Vec<char> s_schemas;         // the tools' input schemas, NUL-separated
static INIT_ONCE s_once = INIT_ONCE_STATIC_INIT;

static BOOL CALLBACK build_core(PINIT_ONCE, void*, void**) {
    Vec<u32> offs = {};
    for (u32 i = 0; i < cmd_count(); ++i) {
        const CmdDesc* c = cmd_at(i);
        if (!tool_listed(c)) continue;
        if (!vec_push(&offs, s_schemas.count)) break;
        McpToolDef* t = vec_push(&s_tools);
        if (!t) {
            --offs.count;
            break;
        }
        input_schema(&s_schemas, c);
        vec_push(&s_schemas, (char)0);
        t->name = c->name;
        t->description = c->help;
        t->call = run_cmd;
        t->data = c;
        if (!(c->flags & (CMD_MUTATES | CMD_WRITES))) t->hints |= MCP_TOOL_READONLY;
        if (c->flags & CMD_WRITES) t->hints |= MCP_TOOL_DESTRUCTIVE;
        if (!(c->flags & CMD_MUTATES)) t->hints |= MCP_TOOL_IDEMPOTENT;
    }
    // Schemas only now: s_schemas may have moved while it grew.
    for (u32 i = 0; i < offs.count; ++i) s_tools.data[i].input_schema_json = s_schemas.data + offs.data[i];
    vec_free(&offs);
    s_core.name = SERVER_NAME;
    s_core.version = SERVER_VERSION;
    s_core.instructions = INSTRUCTIONS;
    s_core.tools = s_tools.data;
    s_core.tool_count = s_tools.count;
    s_core.title = SERVER_TITLE;
    s_core.flags = MCP_SERVER_LEGACY_ONLY | MCP_SERVER_IDEMPOTENT_HINT;
    s_core.result_text_max = MCP_RESULT_TEXT_UNLIMITED;     // cap_text cuts text results; JSON stays whole
    return TRUE;
}

const McpServerCore* mcp_core() {
    InitOnceExecuteOnce(&s_once, build_core, nullptr, nullptr);
    return &s_core;
}

void mcp_run_with_ctx(CmdCtx* ctx, void (*fn)(void* job), void* job) {
    const McpEnv saved = t_env;
    t_env = McpEnv{ ctx, HARD_CAP };
    fn(job);
    t_env = saved;
}

void mcp_tools_json(Vec<char>* out) {
    mcp_server_tools_json(mcp_core(), out);
}

// ---- in-process sessions ----

void mcp_init(McpServer* s, CmdCtx* ctx) {
    *s = {};
    s->ctx = ctx;
    s->hard_cap = HARD_CAP;
}

void mcp_handle(McpServer* s, const char* msg, u32 len, Vec<char>* out) {
    const McpServerCore* core = mcp_core();
    const McpEnv saved = t_env;
    t_env = McpEnv{ s->ctx, s->hard_cap };
    mcp_server_handle(core, &s->session, msg, len, out);
    t_env = saved;
}

// ---- stdio transport ----

int mcp_serve_stdio(CmdCtx* ctx) {
    const McpServerCore* core = mcp_core();
    const McpEnv saved = t_env;
    t_env = McpEnv{ ctx, HARD_CAP };
    mcp_serve_lines(core, GetStdHandle(STD_INPUT_HANDLE), GetStdHandle(STD_OUTPUT_HANDLE), LINES_TRUNCATE_LONG);
    t_env = saved;
    if (ctx->db && ctx->db->dirty && ctx->owned && ctx->db_path[0]) {
        char err[512];
        if (db_save(ctx->db, ctx->db_path, err, sizeof(err))) fprintf(stderr, "peregrine: saved %s\n", ctx->db_path);
        else fprintf(stderr, "peregrine: %s\n", err);
    }
    return 0;
}
