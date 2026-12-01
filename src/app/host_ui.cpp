// MCP named-pipe host of the GUI (DESIGN.md §6.9): `peregrine-cli mcp --attach` bridges an agent to this process.
// Each request arrives on a pipe-client thread, which queues a job and waits; the UI thread runs the queue between
// frames with the current file's command context (source AGENT, so edits are marked and undoable), then wakes the
// client. On shutdown the client stops waiting and takes back a job the UI never started, so mcp_host_stop (called
// on the UI thread) never waits for a job that can't run.
#include "app/ui.h"
#include "mcp/host.h"
#include <windows.h>
#include <string.h>

namespace {
struct Job {
    McpCtxFn fn;
    void* arg;
    HANDLE done;
    Job* next;
};
}  // namespace

static SRWLOCK s_lock = SRWLOCK_INIT;
static Job* s_head;                 // queued jobs (LIFO list, run in arrival order)
static bool s_running;
static char s_pipe[256];
static u32 s_requests;
static CmdCtx s_none;               // context while no file is open: commands report "no program is open"

static bool remove_job(Job* j) {
    for (Job** p = &s_head; *p; p = &(*p)->next)
        if (*p == j) { *p = j->next; return true; }
    return false;
}

static void with_ctx(void*, McpCtxFn fn, void* arg) {
    if (mcp_host_stopping()) return;
    Job j = { fn, arg, CreateEventW(nullptr, TRUE, FALSE, nullptr), nullptr };
    if (!j.done) return;
    AcquireSRWLockExclusive(&s_lock);
    j.next = s_head;
    s_head = &j;
    ReleaseSRWLockExclusive(&s_lock);
    session_notify();
    for (;;) {
        if (WaitForSingleObject(j.done, 50) == WAIT_OBJECT_0) break;
        if (mcp_host_stopping()) {
            AcquireSRWLockExclusive(&s_lock);
            const bool taken_back = remove_job(&j);
            ReleaseSRWLockExclusive(&s_lock);
            if (taken_back) break;          // never started: the client gets no reply
        }
    }
    CloseHandle(j.done);
}

u32 host_ui_run_jobs() {
    u32 ran = 0;
    for (;;) {
        // Oldest first: the list is LIFO, take its tail.
        AcquireSRWLockExclusive(&s_lock);
        Job* j = s_head;
        Job** link = &s_head;
        while (j && j->next) { link = &j->next; j = j->next; }
        if (j) *link = nullptr;
        ReleaseSRWLockExclusive(&s_lock);
        if (!j) return ran;
        Session* s = ui_ses();
        CmdCtx* ctx = s && s->loaded ? &s->ctx : &s_none;
        const u8 source = ctx->source;
        ctx->source = SRC_AGENT;
        j->fn(ctx, j->arg);
        ctx->source = source;
        ++s_requests;
        ++ran;
        SetEvent(j->done);
    }
}

void host_ui_start() {
    if (s_running) return;
    ctx_init(&s_none, SRC_AGENT);
    McpHostCallbacks cb = { nullptr, with_ctx };
    s_running = mcp_host_start(&cb, s_pipe, sizeof(s_pipe));
    if (!s_running) s_pipe[0] = 0;
}

void host_ui_stop() {
    if (!s_running) return;
    mcp_host_stop();
    s_running = false;
    s_pipe[0] = 0;
    ctx_free(&s_none);
}

const char* host_ui_pipe() { return s_pipe; }
u32 host_ui_requests() { return s_requests; }
