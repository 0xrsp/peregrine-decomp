#pragma once
// MCP over a named pipe, so an agent can work in the session the user is looking at (PLAN.md §6.9):
// the GUI calls mcp_host_start; `peregrine-cli mcp --attach [pid]` bridges the agent's stdio to the pipe.
// Each pipe client gets its own McpServer state; every message runs through the front end's with_ctx callback,
// which executes it with the front end's command context on the thread that owns it (the GUI: its UI thread
// between frames) and returns when done. Pipe name: \\.\pipe\peregrine-mcp-<pid>, current user only.
#include "mcp/mcp.h"

typedef void (*McpCtxFn)(CmdCtx* ctx, void* arg);

struct McpHostCallbacks {
    void* user;
    // Must call fn(ctx, arg) exactly once with the front end's context (any thread may call with_ctx).
    void (*with_ctx)(void* user, McpCtxFn fn, void* arg);
};

// Starts the listener thread. `pipe_name` (may be null) receives the UTF-8 pipe path. One host per process.
bool mcp_host_start(const McpHostCallbacks* cb, char* pipe_name, u32 cap);
void mcp_host_stop();                         // disconnects clients and joins the threads
u32 mcp_host_clients();                       // connected clients (status bar)

// Bridges stdin / stdout to a host's pipe until stdin closes and every request sent was answered.
// `target`: a pid, a full pipe path, or null for the first peregrine-mcp-* pipe found. Returns an exit code.
int mcp_attach(const char* target);
// Same with explicit handles (tests): copies lines from `in` to the pipe and replies from the pipe to `out`.
int mcp_bridge(void* in, void* out, const wchar_t* pipe_path);
