// Named-pipe MCP host and the stdio <-> pipe bridge used by `peregrine-cli mcp --attach`: peregrine's settings over
// the libzcomms pipe server / MCP pipe host / bridge relay (zc/pipe.h, zc/mcp_server.h).
#include "mcp/host.h"
#include "zc/crash.h"
#include "zc/str.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>

static const char* PIPE_PREFIX = "peregrine-mcp-";

static McpHostCallbacks s_cb;
static McpPipeHost* s_host;
static volatile LONG s_stop;

namespace {
struct HostHop {
    PipeJobFn fn;
    void* job;
};
}  // namespace

static void hop(CmdCtx* ctx, void* arg) {
    HostHop* h = (HostHop*)arg;
    mcp_run_with_ctx(ctx, h->fn, h->job);
}

// Every request line runs through the front end's with_ctx (the GUI: on its UI thread between frames).
static void dispatch(void*, const PipeServer*, PipeJobFn fn, void* job) {
    HostHop h = { fn, job };
    s_cb.with_ctx(s_cb.user, hop, &h);
}

#ifdef PG_CRASH_REPORT
static void thread_start(void*, bool listener) {
    crash_thread_init(listener ? L"mcp-listener" : L"mcp-client");
}
#endif

bool mcp_host_start(const McpHostCallbacks* cb, char* pipe_name, u32 cap) {
    if (s_host || !cb || !cb->with_ctx) return false;
    s_cb = *cb;
    s_stop = 0;
    PipeServerConfig cfg = {};
    cfg.prefix = PIPE_PREFIX;
    cfg.flags = PIPE_SERVER_PID_NAME | PIPE_SERVER_RUN_LAST_LINE;
    cfg.line_flags = LINES_TRUNCATE_LONG;
    cfg.dispatch = dispatch;
#ifdef PG_CRASH_REPORT
    cfg.on_thread_start = thread_start;
#endif
    s_host = mcp_pipe_host_start(mcp_core(), &cfg, pipe_name, cap);
    return s_host != nullptr;
}

void mcp_host_stop() {
    if (!s_host) return;
    InterlockedExchange(&s_stop, 1);
    mcp_pipe_host_stop(s_host);
    s_host = nullptr;
}

bool mcp_host_stopping() {
    return s_stop != 0;
}

u32 mcp_host_clients() {
    return mcp_pipe_host_clients(s_host);
}

// ---- bridge ----------------------------------------------------------------------------------------

int mcp_bridge(void* in, void* out, const wchar_t* pipe_path) {
    char path[1024];
    u32 code = ERROR_INVALID_NAME;
    char err[512];
    const PipeBridgeOptions opt = { "peregrine/flush", "peregrine-flush-", PIPE_WAIT_FOREVER };
    const int rc = utf8_from_wide(path, sizeof(path), pipe_path)
                       ? pipe_bridge(in, out, path, PIPE_CONNECT_OWNER_USER_ONLY, nullptr, &opt, err, sizeof(err), &code)
                       : 1;
    if (!rc) return 0;
    if (code == ERROR_INVALID_OWNER)
        fprintf(stderr, "peregrine: refusing to connect to %ls: pipe is not owned by the current user\n", pipe_path);
    else if (code)
        fprintf(stderr, "peregrine: can't connect to %ls (error %lu): is the GUI running with the MCP host on?\n", pipe_path,
                (unsigned long)code);
    else
        fprintf(stderr, "peregrine: can't relay to %ls: the bridge threads didn't start\n", pipe_path);
    return 1;
}

int mcp_attach(const char* target) {
    wchar_t path[300] = {};
    if (!target || !target[0]) {
        char found[600];
        if (!pipe_find(PIPE_PREFIX, found, sizeof(found), true) || !wide_from_utf8(path, ARRAY_COUNT(path), found)) {
            fprintf(stderr, "peregrine: no running Peregrine GUI with an MCP host found\n");
            return 1;
        }
    } else {
        char name[600];
        const bool pid = target[0] >= '0' && target[0] <= '9';
        const int n = pid ? snprintf(name, sizeof(name), "\\\\.\\pipe\\%s%s", PIPE_PREFIX, target)
                          : snprintf(name, sizeof(name), "%s", target);
        if (n <= 0 || (u32)n >= sizeof(name) || !wide_from_utf8(path, ARRAY_COUNT(path), name)) {
            fprintf(stderr, "peregrine: pipe name too long: %s\n", target);
            return 1;
        }
    }
    return mcp_bridge(GetStdHandle(STD_INPUT_HANDLE), GetStdHandle(STD_OUTPUT_HANDLE), path);
}
