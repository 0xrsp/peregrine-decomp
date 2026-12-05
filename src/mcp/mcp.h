#pragma once
// MCP server (DESIGN.md §6.9): the command table rows as the tools of a libzcomms McpServerCore (zc/mcp_server.h:
// JSON-RPC 2.0 envelope, initialize / ping / tools/list / tools/call). This file only adapts the command table; the
// stdio server, the GUI's named-pipe host (host.h) and tests serve the core through the functions below.
#include "api/api.h"
#include "zc/mcp_server.h"

// Per-connection state for in-process callers (tests): the library session plus the command context tool calls run on.
struct McpServer {
    CmdCtx* ctx;
    McpServerSession session;   // negotiated version, clientInfo.name, initialized / ready
    u32 hard_cap;               // text results are cut at this size (bytes) with a note
};

void mcp_init(McpServer* s, CmdCtx* ctx);
// Handles one message (request, notification, response or batch). Appends the reply line ('\n'-terminated) to
// `out`; nothing for notifications.
void mcp_handle(McpServer* s, const char* msg, u32 len, Vec<char>* out);
// The tools/list result object ({"tools":[...]}), also used by tests and docs.
void mcp_tools_json(Vec<char>* out);

// The core (built from the command table on first use) and the thread-local context its tool calls run on:
// mcp_run_with_ctx calls fn(job) with `ctx` as that context (the pipe host's UI-thread hand-off).
const McpServerCore* mcp_core();
void mcp_run_with_ctx(CmdCtx* ctx, void (*fn)(void* job), void* job);

// Serves MCP on stdin / stdout until stdin closes. Saves a dirty database on exit. Returns the process exit code.
int mcp_serve_stdio(CmdCtx* ctx);
