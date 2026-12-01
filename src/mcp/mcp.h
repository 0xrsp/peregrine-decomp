#pragma once
// MCP server (DESIGN.md §6.9): JSON-RPC 2.0, newline-delimited UTF-8 messages. Lifecycle (initialize /
// notifications/initialized), ping, tools/list and tools/call; the tools are the command table rows.
// Transport-neutral core (mcp_handle) used by the stdio server, the GUI's named-pipe host (host.h) and tests.
#include "api/api.h"

// Protocol revisions we speak, newest first; initialize answers with the client's version if listed, else the newest.
extern const char* const MCP_PROTOCOL_VERSIONS[];
extern const u32 MCP_PROTOCOL_VERSION_COUNT;

struct McpServer {
    CmdCtx* ctx;
    bool initialized;           // initialize answered
    bool ready;                 // notifications/initialized received
    char protocol[32];          // negotiated version
    char client[64];            // clientInfo.name
    u32 hard_cap;               // text results are cut at this size (bytes) with a note
};

void mcp_init(McpServer* s, CmdCtx* ctx);
// Handles one message (request, notification, response or batch). Appends the reply line ('\n'-terminated) to
// `out`; nothing for notifications.
void mcp_handle(McpServer* s, const char* msg, u32 len, Vec<char>* out);
// The tools/list result object ({"tools":[...]}), also used by tests and docs.
void mcp_tools_json(Vec<char>* out);

// Serves MCP on stdin / stdout until stdin closes. Saves a dirty database on exit. Returns the process exit code.
int mcp_serve_stdio(CmdCtx* ctx);
// Reads '\n'-separated lines from a handle, calling fn for each (CR stripped). Returns at EOF / error.
typedef void (*LineFn)(void* user, const char* line, u32 len);
void read_lines(void* handle, LineFn fn, void* user);
bool write_all(void* handle, const char* data, u32 len);
