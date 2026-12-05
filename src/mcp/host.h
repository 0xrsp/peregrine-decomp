#pragma once
// MCP over a named pipe, so an agent can work in the session the user is looking at (DESIGN.md §6.9):
// the GUI calls mcp_host_start; `peregrine-cli mcp --attach [pid]` bridges the agent's stdio to the pipe.
// Each pipe client gets its own McpServerSession; every message runs through the front end's with_ctx callback,
// which executes it with the front end's command context on the thread that owns it (the GUI: its UI thread
// between frames) and returns when done. Pipe name: \\.\pipe\peregrine-mcp-<pid>, current user only.
// The pipe server, the MCP envelope and the bridge relay are libzcomms' (zc/pipe.h, zc/mcp_server.h); host.cpp holds
// peregrine's settings for them.
#include "mcp/mcp.h"

typedef void (*McpCtxFn)(CmdCtx* ctx, void* arg);

struct McpHostCallbacks {
    void* user;
    // Calls fn(ctx, arg) once with the front end's context and returns when it is done (any thread may call
    // with_ctx). May skip fn once mcp_host_stopping() is true (the client gets no reply).
    void (*with_ctx)(void* user, McpCtxFn fn, void* arg);
};

// Starts the listener thread. `pipe_name` (may be null) receives the UTF-8 pipe path. One host per process.
bool mcp_host_start(const McpHostCallbacks* cb, char* pipe_name, u32 cap);
// Disconnects clients and joins the threads. A client thread may be inside with_ctx: with_ctx must not wait for
// the thread that calls mcp_host_stop (the GUI: run queued jobs, or return without calling fn once
// mcp_host_stopping() is true).
void mcp_host_stop();
bool mcp_host_stopping();
u32 mcp_host_clients();                       // connected clients (status bar)

// Bridges stdin / stdout to a host's pipe until stdin closes and every request sent was answered.
// `target`: a pid, a full pipe path, or null for the first peregrine-mcp-* pipe found. Returns an exit code.
int mcp_attach(const char* target);
// Same with explicit handles (tests): relays `in` to the pipe and replies from the pipe to `out` (`out` must be a pipe
// or console, not a disk file: the relay writes with OVERLAPPED at offset 0).
int mcp_bridge(void* in, void* out, const wchar_t* pipe_path);
