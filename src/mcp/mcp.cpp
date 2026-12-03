// MCP JSON-RPC handling and the stdio transport.
#include "mcp/mcp.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>

const char* const MCP_PROTOCOL_VERSIONS[] = { "2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05" };
const u32 MCP_PROTOCOL_VERSION_COUNT = (u32)ARRAY_COUNT(MCP_PROTOCOL_VERSIONS);

static constexpr u32 MAX_LINE_BYTES = 16u << 20;
static constexpr u32 MAX_BATCH_ITEMS = 128;

static const char* SERVER_NAME = "peregrine";
static const char* SERVER_VERSION = "0.3.0";
static const char* INSTRUCTIONS =
    "Peregrine: x86 / x64 binary analysis (PE, ELF, Mach-O, raw). Addresses are hex virtual addresses "
    "(0x optional) or names (exports, imports, sub_<va>, loc_<va>, user names). If no program is open, call "
    "open_binary first. List tools page with cursor / limit (follow next_cursor). Edits (rename, set_comment, "
    "define, create_function, ...) are recorded with source=agent, are undoable and visible to the user; call save "
    "to write the database. Pass json=true to any tool for JSON output.";

void mcp_init(McpServer* s, CmdCtx* ctx) {
    *s = {};
    s->ctx = ctx;
    s->hard_cap = 256 * 1024;
    strncpy_s(s->protocol, MCP_PROTOCOL_VERSIONS[0], _TRUNCATE);
}

// ---- JSON-RPC envelope ----

// Writes the request id exactly as received (number text or string).
static void write_id(JsonWriter* w, const JsonDoc* d, u32 id) {
    const u8 k = json_kind(d, id);
    if (id == JSON_NONE || k == JSON_NULL) jw_null(w);
    else if (k == JSON_NUMBER) jw_raw(w, json_str(d, id), d->nodes.data[id].len);
    else jw_str(w, json_str(d, id));
}

static void begin_result(JsonWriter* w, const JsonDoc* d, u32 id) {
    jw_obj_begin(w);
    jw_key(w, "jsonrpc");
    jw_str(w, "2.0");
    jw_key(w, "id");
    write_id(w, d, id);
    jw_key(w, "result");
}

static void error_reply(Vec<char>* out, const JsonDoc* d, u32 id, int code, const char* msg) {
    JsonWriter w;
    jw_init(&w, out);
    jw_obj_begin(&w);
    jw_key(&w, "jsonrpc");
    jw_str(&w, "2.0");
    jw_key(&w, "id");
    write_id(&w, d, id);
    jw_key(&w, "error");
    jw_obj_begin(&w);
    jw_key(&w, "code");
    jw_i64(&w, code);
    jw_key(&w, "message");
    jw_str(&w, msg);
    jw_obj_end(&w);
    jw_obj_end(&w);
}

enum RpcError { RPC_PARSE = -32700, RPC_INVALID_REQUEST = -32600, RPC_NO_METHOD = -32601, RPC_INVALID_PARAMS = -32602 };

// ---- tools ----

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

void mcp_tools_json(Vec<char>* out) {
    JsonWriter w;
    jw_init(&w, out);
    jw_obj_begin(&w);
    jw_key(&w, "tools");
    jw_arr_begin(&w);
    for (u32 i = 0; i < cmd_count(); ++i) {
        const CmdDesc* c = cmd_at(i);
        if (!tool_listed(c)) continue;
        jw_obj_begin(&w);
        jw_key(&w, "name");
        jw_str(&w, c->name);
        jw_key(&w, "description");
        jw_str(&w, c->help);
        jw_key(&w, "inputSchema");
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
        jw_key(&w, "annotations");
        jw_obj_begin(&w);
        jw_key(&w, "readOnlyHint");
        jw_bool(&w, !(c->flags & (CMD_MUTATES | CMD_WRITES)));
        jw_key(&w, "destructiveHint");
        jw_bool(&w, (c->flags & CMD_WRITES) != 0);
        jw_key(&w, "idempotentHint");
        jw_bool(&w, !(c->flags & CMD_MUTATES));
        jw_key(&w, "openWorldHint");
        jw_bool(&w, false);
        jw_obj_end(&w);
        jw_obj_end(&w);
    }
    jw_arr_end(&w);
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

static void tools_call(McpServer* s, const JsonDoc* d, u32 id, u32 params, Vec<char>* out) {
    const u32 name_node = json_get(d, params, "name");
    if (json_kind(d, name_node) != JSON_STRING) {
        error_reply(out, d, id, RPC_INVALID_PARAMS, "tools/call needs a tool name");
        return;
    }
    const char* name = json_str(d, name_node);
    const CmdDesc* c = cmd_find(name);
    if (!c || !tool_listed(c) || strcmp(c->name, name)) {
        char msg[200];
        snprintf(msg, sizeof(msg), "Unknown tool: %s", name);
        error_reply(out, d, id, RPC_INVALID_PARAMS, msg);
        return;
    }
    const u32 argobj = json_get(d, params, "arguments");
    bool json = false;
    json_bool(d, json_get(d, argobj, "json"), &json);

    CmdOut o;
    out_init(&o, json, s->ctx->out_cap);
    CmdArgs args;
    char err[300];
    bool ok;
    if (cmd_parse_json(c, d, argobj, &args, err, sizeof(err))) {
        ok = cmd_invoke(s->ctx, c, &args, &o);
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
        cap_text(&o.buf, s->hard_cap);
    }

    JsonWriter w;
    jw_init(&w, out);
    begin_result(&w, d, id);
    jw_obj_begin(&w);
    jw_key(&w, "content");
    jw_arr_begin(&w);
    jw_obj_begin(&w);
    jw_key(&w, "type");
    jw_str(&w, "text");
    jw_key(&w, "text");
    jw_str_n(&w, o.buf.data ? o.buf.data : "", o.buf.count);
    jw_obj_end(&w);
    jw_arr_end(&w);
    if (json && o.buf.count) {
        jw_key(&w, "structuredContent");
        jw_raw(&w, o.buf.data, o.buf.count);
    }
    jw_key(&w, "isError");
    jw_bool(&w, !ok);
    jw_obj_end(&w);
    jw_obj_end(&w);
    out_free(&o);
}

static void initialize(McpServer* s, const JsonDoc* d, u32 id, u32 params, Vec<char>* out) {
    const char* want = json_str(d, json_get(d, params, "protocolVersion"));
    const char* chosen = MCP_PROTOCOL_VERSIONS[0];
    for (u32 i = 0; i < MCP_PROTOCOL_VERSION_COUNT; ++i)
        if (!strcmp(want, MCP_PROTOCOL_VERSIONS[i])) chosen = MCP_PROTOCOL_VERSIONS[i];
    strncpy_s(s->protocol, chosen, _TRUNCATE);
    strncpy_s(s->client, json_str(d, json_get(d, json_get(d, params, "clientInfo"), "name")), _TRUNCATE);
    s->initialized = true;

    JsonWriter w;
    jw_init(&w, out);
    begin_result(&w, d, id);
    jw_obj_begin(&w);
    jw_key(&w, "protocolVersion");
    jw_str(&w, chosen);
    jw_key(&w, "capabilities");
    jw_obj_begin(&w);
    jw_key(&w, "tools");
    jw_obj_begin(&w);
    jw_key(&w, "listChanged");
    jw_bool(&w, false);
    jw_obj_end(&w);
    jw_obj_end(&w);
    jw_key(&w, "serverInfo");
    jw_obj_begin(&w);
    jw_key(&w, "name");
    jw_str(&w, SERVER_NAME);
    jw_key(&w, "title");
    jw_str(&w, "Peregrine binary analysis");
    jw_key(&w, "version");
    jw_str(&w, SERVER_VERSION);
    jw_obj_end(&w);
    jw_key(&w, "instructions");
    jw_str(&w, INSTRUCTIONS);
    jw_obj_end(&w);
    jw_obj_end(&w);
}

// One message object (not a batch). Returns true if a reply was written.
static bool handle_one(McpServer* s, const JsonDoc* d, u32 msg, Vec<char>* out) {
    if (json_kind(d, msg) != JSON_OBJECT) {
        error_reply(out, d, JSON_NONE, RPC_INVALID_REQUEST, "Invalid Request");
        return true;
    }
    const u32 id = json_get(d, msg, "id");
    const u32 method_node = json_get(d, msg, "method");
    const bool is_request = id != JSON_NONE;
    if (json_kind(d, method_node) != JSON_STRING) {
        if (json_get(d, msg, "result") != JSON_NONE || json_get(d, msg, "error") != JSON_NONE) return false;   // a response
        error_reply(out, d, id, RPC_INVALID_REQUEST, "Invalid Request: no method");
        return true;
    }
    const char* method = json_str(d, method_node);
    const u32 params = json_get(d, msg, "params");
    if (!is_request) {          // notifications: no reply
        if (!strcmp(method, "notifications/initialized")) s->ready = true;
        return false;
    }
    if (!strcmp(method, "initialize")) {
        initialize(s, d, id, params, out);
    } else if (!strcmp(method, "ping")) {
        JsonWriter w;
        jw_init(&w, out);
        begin_result(&w, d, id);
        jw_obj_begin(&w);
        jw_obj_end(&w);
        jw_obj_end(&w);
    } else if (!strcmp(method, "tools/list")) {
        JsonWriter w;
        jw_init(&w, out);
        begin_result(&w, d, id);
        mcp_tools_json(out);
        jw_obj_end(&w);
    } else if (!strcmp(method, "tools/call")) {
        if (json_kind(d, params) != JSON_OBJECT) error_reply(out, d, id, RPC_INVALID_PARAMS, "tools/call needs params");
        else tools_call(s, d, id, params, out);
    } else {
        char m[200];
        snprintf(m, sizeof(m), "Method not found: %s", method);
        error_reply(out, d, id, RPC_NO_METHOD, m);
    }
    return true;
}

void mcp_handle(McpServer* s, const char* msg, u32 len, Vec<char>* out) {
    while (len && (msg[len - 1] == '\r' || msg[len - 1] == ' ' || msg[len - 1] == '\t')) --len;
    if (!len) return;
    JsonDoc d = {};
    if (!json_parse(&d, msg, len)) {
        char m[200];
        snprintf(m, sizeof(m), "Parse error: %s", d.err);
        error_reply(out, &d, JSON_NONE, RPC_PARSE, m);
        buf_append(out, "\n", 1);
        json_free(&d);
        return;
    }
    if (json_kind(&d, 0) == JSON_ARRAY) {       // batch (2025-03-26)
        if (d.nodes.data[0].count > MAX_BATCH_ITEMS) {
            error_reply(out, &d, JSON_NONE, RPC_INVALID_REQUEST, "Invalid Request: batch too large");
            buf_append(out, "\n", 1);
        } else {
            const u32 start = out->count;
            buf_append(out, "[", 1);
            bool any = false;
            for (u32 c = d.nodes.data[0].first; c != JSON_NONE; c = d.nodes.data[c].next) {
                const u32 mark = out->count;
                if (any) buf_append(out, ",", 1);
                if (handle_one(s, &d, c, out)) any = true;
                else out->count = mark;
            }
            if (!d.nodes.data[0].count) {
                out->count = start;
                error_reply(out, &d, JSON_NONE, RPC_INVALID_REQUEST, "Invalid Request: empty batch");
                any = true;
            } else if (any) {
                buf_append(out, "]", 1);
            } else {
                out->count = start;
            }
            if (any) buf_append(out, "\n", 1);
        }
    } else if (handle_one(s, &d, 0, out)) {
        buf_append(out, "\n", 1);
    }
    if (out->data) out->data[out->count] = 0;
    json_free(&d);
}

// ---- stdio transport ----

bool write_all(void* handle, const char* data, u32 len) {
    while (len) {
        DWORD n = 0;
        if (!WriteFile((HANDLE)handle, data, len, &n, nullptr) || !n) return false;
        data += n;
        len -= n;
    }
    return true;
}

void read_lines(void* handle, LineFn fn, void* user) {
    Vec<char> line = {};
    char buf[65536];
    for (;;) {
        DWORD n = 0;
        if (!ReadFile((HANDLE)handle, buf, sizeof(buf), &n, nullptr) || !n) break;
        for (DWORD i = 0; i < n; ++i) {
            if (buf[i] != '\n') {
                if (line.count < MAX_LINE_BYTES) vec_push(&line, buf[i]);     // drop absurdly long lines' tails
                continue;
            }
            u32 len = line.count;
            if (len && line.data[len - 1] == '\r') --len;
            fn(user, line.data ? line.data : "", len);
            line.count = 0;
        }
    }
    if (line.count) fn(user, line.data, line.count);
    vec_free(&line);
}

namespace {
struct StdioState {
    McpServer* server;
    HANDLE out;
    Vec<char> reply;
};
}  // namespace

static void stdio_line(void* user, const char* line, u32 len) {
    StdioState* st = (StdioState*)user;
    st->reply.count = 0;
    mcp_handle(st->server, line, len, &st->reply);
    if (st->reply.count) write_all(st->out, st->reply.data, st->reply.count);
}

int mcp_serve_stdio(CmdCtx* ctx) {
    McpServer s;
    mcp_init(&s, ctx);
    StdioState st = {};
    st.server = &s;
    st.out = GetStdHandle(STD_OUTPUT_HANDLE);
    read_lines(GetStdHandle(STD_INPUT_HANDLE), stdio_line, &st);
    vec_free(&st.reply);
    if (ctx->db && ctx->db->dirty && ctx->owned && ctx->db_path[0]) {
        char err[512];
        if (db_save(ctx->db, ctx->db_path, err, sizeof(err))) fprintf(stderr, "peregrine: saved %s\n", ctx->db_path);
        else fprintf(stderr, "peregrine: %s\n", err);
    }
    return 0;
}
