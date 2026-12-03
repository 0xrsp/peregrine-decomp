// Named-pipe MCP host (one thread per client, messages executed through the front end's with_ctx) and the
// stdio <-> pipe bridge used by `peregrine-cli mcp --attach`.
#include "mcp/host.h"
#include "core/crash.h"
#include <windows.h>
#include <aclapi.h>
#include <bcrypt.h>
#include <sddl.h>
#include <stdio.h>
#include <string.h>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "bcrypt.lib")

static constexpr u32 MAX_CLIENTS = 16;
static constexpr u32 PIPE_BUF = 64 * 1024;
static constexpr u32 MAX_BRIDGE_LINE = 16u << 20;

namespace {
struct HostClient {
    HANDLE pipe;
    HANDLE thread;
};
}  // namespace

static McpHostCallbacks s_cb;
static HANDLE s_listener;
static volatile LONG s_stop;
static wchar_t s_pipe[128];
static PSECURITY_DESCRIPTOR s_sd;
static SRWLOCK s_lock = SRWLOCK_INIT;
static HostClient s_clients[MAX_CLIENTS];
static volatile LONG s_active;

static bool current_user_sid(u8* buf, DWORD cap, PSID* out_sid) {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return false;
    DWORD n = 0;
    const bool ok = GetTokenInformation(tok, TokenUser, buf, cap, &n) != 0;
    CloseHandle(tok);
    if (!ok) return false;
    *out_sid = ((TOKEN_USER*)buf)->User.Sid;
    return true;
}

// Pipe access for the current user only (plus PIPE_REJECT_REMOTE_CLIENTS).
static bool make_security(SECURITY_ATTRIBUTES* sa) {
    if (!s_sd) {
        u8 buf[512];
        PSID user_sid = nullptr;
        if (!current_user_sid(buf, sizeof(buf), &user_sid)) return false;
        wchar_t* sid = nullptr;
        if (!ConvertSidToStringSidW(user_sid, &sid)) return false;
        wchar_t sddl[256];
        _snwprintf_s(sddl, ARRAY_COUNT(sddl), _TRUNCATE, L"D:P(A;;GA;;;%s)", sid);
        LocalFree(sid);
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &s_sd, nullptr)) return false;
    }
    sa->nLength = sizeof(*sa);
    sa->lpSecurityDescriptor = s_sd;
    sa->bInheritHandle = FALSE;
    return true;
}

static bool verify_pipe_owner(HANDLE pipe) {
    u8 tok_buf[512];
    PSID my_sid = nullptr;
    if (!current_user_sid(tok_buf, sizeof(tok_buf), &my_sid)) return false;
    PSID owner_sid = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (GetSecurityInfo(pipe, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION, &owner_sid, nullptr, nullptr, nullptr, &sd) != ERROR_SUCCESS)
        return false;
    const bool match = owner_sid && EqualSid(owner_sid, my_sid) != 0;
    if (sd) LocalFree(sd);
    return match;
}

namespace {
struct HostJob {
    McpServer* server;
    const char* line;
    u32 len;
    Vec<char>* out;
};
}  // namespace

static void run_job(CmdCtx* ctx, void* arg) {
    HostJob* j = (HostJob*)arg;
    j->server->ctx = ctx;
    mcp_handle(j->server, j->line, j->len, j->out);
}

namespace {
struct ClientState {
    McpServer server;
    HANDLE pipe;
    Vec<char> reply;
};
}  // namespace

static void client_line(void* user, const char* line, u32 len) {
    ClientState* st = (ClientState*)user;
    if (s_stop) return;
    st->reply.count = 0;
    HostJob job = { &st->server, line, len, &st->reply };
    s_cb.with_ctx(s_cb.user, run_job, &job);
    if (st->reply.count) write_all(st->pipe, st->reply.data, st->reply.count);
}

static DWORD WINAPI client_thread(void* arg) {
#ifdef PG_CRASH_REPORT
    crash_thread_init(L"mcp-client");
#endif
    HostClient* c = (HostClient*)arg;
    ClientState st = {};
    mcp_init(&st.server, nullptr);
    st.pipe = c->pipe;
    InterlockedIncrement(&s_active);
    read_lines(c->pipe, client_line, &st);
    vec_free(&st.reply);
    FlushFileBuffers(c->pipe);
    DisconnectNamedPipe(c->pipe);
    AcquireSRWLockExclusive(&s_lock);
    CloseHandle(c->pipe);
    c->pipe = nullptr;
    ReleaseSRWLockExclusive(&s_lock);
    InterlockedDecrement(&s_active);
    return 0;
}

static HANDLE new_instance(bool first) {
    SECURITY_ATTRIBUTES sa;
    if (!make_security(&sa)) return INVALID_HANDLE_VALUE;
    const DWORD open_mode = PIPE_ACCESS_DUPLEX | (first ? FILE_FLAG_FIRST_PIPE_INSTANCE : 0);
    return CreateNamedPipeW(s_pipe, open_mode, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                            PIPE_UNLIMITED_INSTANCES, PIPE_BUF, PIPE_BUF, 0, &sa);
}

// `first` is the instance mcp_host_start created, so the pipe exists as soon as start returns.
static DWORD WINAPI listener_thread(void* first) {
#ifdef PG_CRASH_REPORT
    crash_thread_init(L"mcp-listener");
#endif
    HANDLE p = (HANDLE)first;
    while (!s_stop) {
        if (!p) p = new_instance(false);
        if (p == INVALID_HANDLE_VALUE) break;
        const bool connected = ConnectNamedPipe(p, nullptr) || GetLastError() == ERROR_PIPE_CONNECTED;
        if (s_stop || !connected) {
            CloseHandle(p);
            p = nullptr;
            continue;
        }
        HostClient* slot = nullptr;
        AcquireSRWLockExclusive(&s_lock);
        for (u32 i = 0; i < MAX_CLIENTS && !slot; ++i) {
            HostClient* c = &s_clients[i];
            if (c->thread && !c->pipe) {        // finished: reuse the slot
                WaitForSingleObject(c->thread, INFINITE);
                CloseHandle(c->thread);
                c->thread = nullptr;
            }
            if (!c->thread) slot = c;
        }
        if (slot) {
            slot->pipe = p;
            slot->thread = CreateThread(nullptr, 0, client_thread, slot, 0, nullptr);
            if (!slot->thread) {
                slot->pipe = nullptr;
                CloseHandle(p);
            }
        } else {
            CloseHandle(p);                     // too many clients
        }
        ReleaseSRWLockExclusive(&s_lock);
        p = nullptr;
    }
    if (p && p != INVALID_HANDLE_VALUE) CloseHandle(p);
    return 0;
}

bool mcp_host_start(const McpHostCallbacks* cb, char* pipe_name, u32 cap) {
    if (s_listener || !cb || !cb->with_ctx) return false;
    s_cb = *cb;
    s_stop = 0;
    _snwprintf_s(s_pipe, ARRAY_COUNT(s_pipe), _TRUNCATE, L"\\\\.\\pipe\\peregrine-mcp-%lu", GetCurrentProcessId());
    if (pipe_name) utf8_from_wide(pipe_name, cap, s_pipe);
    HANDLE first = new_instance(true);
    if (first == INVALID_HANDLE_VALUE) return false;
    s_listener = CreateThread(nullptr, 0, listener_thread, first, 0, nullptr);
    if (!s_listener) CloseHandle(first);
    return s_listener != nullptr;
}

void mcp_host_stop() {
    if (!s_listener) return;
    InterlockedExchange(&s_stop, 1);
    // Unblock ConnectNamedPipe with throwaway connections until the listener has seen the flag (it may be between
    // two pipe instances when the first attempt runs).
    while (WaitForSingleObject(s_listener, 0) == WAIT_TIMEOUT) {
        HANDLE h = CreateFileW(s_pipe, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                               SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS, nullptr);
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        WaitForSingleObject(s_listener, 20);
    }
    CloseHandle(s_listener);
    s_listener = nullptr;
    // Clients block in ReadFile: cancel until each thread has left (a cancel between two reads is lost).
    for (u32 i = 0; i < MAX_CLIENTS; ++i) {
        HostClient* c = &s_clients[i];
        if (!c->thread) continue;
        while (WaitForSingleObject(c->thread, 20) == WAIT_TIMEOUT) CancelSynchronousIo(c->thread);
        CloseHandle(c->thread);
        c->thread = nullptr;
    }
}

bool mcp_host_stopping() {
    return s_stop != 0;
}

u32 mcp_host_clients() {
    return (u32)s_active;
}

// ---- bridge ----------------------------------------------------------------------------------------

// Overlapped I/O on the pipe: one thread reads replies while the other writes requests (synchronous handles
// would serialize the two and deadlock).
static bool pipe_io(HANDLE pipe, void* buf, u32 len, bool write, HANDLE event, u32* done) {
    OVERLAPPED ov = {};
    ov.hEvent = event;
    DWORD n = 0;
    BOOL ok = write ? WriteFile(pipe, buf, len, &n, &ov) : ReadFile(pipe, buf, len, &n, &ov);
    if (!ok && GetLastError() == ERROR_IO_PENDING) ok = GetOverlappedResult(pipe, &ov, &n, TRUE);
    *done = n;
    return ok && (n || write);
}

namespace {
struct Bridge {
    HANDLE pipe;
    HANDLE out;
    HANDLE in_thread;           // to cancel the stdin read when the pipe closes
    HANDLE write_event;
    volatile LONG flushing;
    volatile LONG finished;
    char flush_id[64];
};
}  // namespace

static DWORD WINAPI bridge_reader(void* arg) {
    Bridge* b = (Bridge*)arg;
    HANDLE ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    Vec<char> line = {};
    char buf[PIPE_BUF];
    bool flushed = false;
    bool overlong = false;
    while (!flushed) {
        u32 n = 0;
        if (!pipe_io(b->pipe, buf, sizeof(buf), false, ev, &n)) break;
        for (u32 i = 0; i < n && !flushed; ++i) {
            const char ch = buf[i];
            if (ch != '\n') {
                if (line.count < MAX_BRIDGE_LINE) vec_push(&line, ch);
                else overlong = true;
                continue;
            }
            if (!overlong && vec_reserve(&line, line.count + 2)) {
                line.data[line.count++] = '\n';
                line.data[line.count] = 0;
                if (InterlockedCompareExchange(&b->flushing, 0, 0) && strstr(line.data, b->flush_id)) flushed = true;
                else write_all(b->out, line.data, line.count);
            }
            line.count = 0;
            overlong = false;
        }
    }
    vec_free(&line);
    CloseHandle(ev);
    InterlockedExchange(&b->finished, 1);
    if (!flushed && b->in_thread) CancelSynchronousIo(b->in_thread);    // host went away: stop reading stdin
    return 0;
}

static void bridge_line(void* user, const char* line, u32 len) {
    Bridge* b = (Bridge*)user;
    if (b->finished) return;
    u32 n;
    if (len) pipe_io(b->pipe, (void*)line, len, true, b->write_event, &n);
    pipe_io(b->pipe, (void*)"\n", 1, true, b->write_event, &n);
}

int mcp_bridge(void* in, void* out, const wchar_t* pipe_path) {
    HANDLE pipe = INVALID_HANDLE_VALUE;
    for (u32 tries = 0; tries < 20; ++tries) {
        pipe = CreateFileW(pipe_path, GENERIC_READ | GENERIC_WRITE | READ_CONTROL, 0, nullptr, OPEN_EXISTING,
                           FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS, nullptr);
        const DWORD e = pipe == INVALID_HANDLE_VALUE ? GetLastError() : 0;
        if (e == ERROR_PIPE_BUSY) WaitNamedPipeW(pipe_path, 500);
        else if (e == ERROR_FILE_NOT_FOUND && tries < 10) Sleep(50);   // between two instances of a busy host
        else break;
    }
    if (pipe == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "peregrine: can't connect to %ls (error %lu): is the GUI running with the MCP host on?\n", pipe_path,
                GetLastError());
        return 1;
    }
    if (!verify_pipe_owner(pipe)) {
        fprintf(stderr, "peregrine: refusing to connect to %ls: pipe is not owned by the current user\n", pipe_path);
        CloseHandle(pipe);
        return 1;
    }
    Bridge b = {};
    b.pipe = pipe;
    b.out = (HANDLE)out;
    u64 rnd[2] = {};
    if (BCryptGenRandom(nullptr, (PUCHAR)rnd, sizeof(rnd), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        LARGE_INTEGER qpc = {};
        QueryPerformanceCounter(&qpc);
        rnd[0] = ((u64)GetCurrentProcessId() << 32) ^ GetTickCount64();
        rnd[1] = (u64)qpc.QuadPart ^ (u64)(uintptr_t)&b;
    }
    snprintf(b.flush_id, sizeof(b.flush_id), "peregrine-flush-%016llx%016llx",
             (unsigned long long)rnd[0], (unsigned long long)rnd[1]);
    b.write_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &b.in_thread, 0, FALSE, DUPLICATE_SAME_ACCESS);
    HANDLE reader = CreateThread(nullptr, 0, bridge_reader, &b, 0, nullptr);
    read_lines(in, bridge_line, &b);
    // stdin closed: ask the host for a reply that comes after every pending one, then stop at it.
    if (!b.finished) {
        InterlockedExchange(&b.flushing, 1);
        char flush[160];
        const int n = snprintf(flush, sizeof(flush), "{\"jsonrpc\":\"2.0\",\"id\":\"%s\",\"method\":\"peregrine/flush\"}", b.flush_id);
        if (n > 0 && (u32)n < sizeof(flush)) bridge_line(&b, flush, (u32)n);
    }
    if (reader) {
        WaitForSingleObject(reader, INFINITE);
        CloseHandle(reader);
    }
    if (b.in_thread) CloseHandle(b.in_thread);
    CloseHandle(b.write_event);
    CloseHandle(pipe);
    return 0;
}

int mcp_attach(const char* target) {
    wchar_t path[300] = {};
    if (!target || !target[0]) {
        WIN32_FIND_DATAW fd;
        HANDLE f = FindFirstFileW(L"\\\\.\\pipe\\*", &fd);
        if (f != INVALID_HANDLE_VALUE) {
            do {
                if (!wcsncmp(fd.cFileName, L"peregrine-mcp-", 14)) {
                    wchar_t cand[300];
                    _snwprintf_s(cand, ARRAY_COUNT(cand), _TRUNCATE, L"\\\\.\\pipe\\%s", fd.cFileName);
                    HANDLE probe = CreateFileW(cand, READ_CONTROL, 0, nullptr, OPEN_EXISTING,
                                               SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS, nullptr);
                    if (probe != INVALID_HANDLE_VALUE) {
                        const bool mine = verify_pipe_owner(probe);
                        CloseHandle(probe);
                        if (mine) {
                            wcsncpy_s(path, cand, _TRUNCATE);
                            break;
                        }
                    }
                }
            } while (FindNextFileW(f, &fd));
            FindClose(f);
        }
        if (!path[0]) {
            fprintf(stderr, "peregrine: no running Peregrine GUI with an MCP host found\n");
            return 1;
        }
    } else if (target[0] >= '0' && target[0] <= '9') {
        wchar_t pid[32];
        wide_from_utf8(pid, ARRAY_COUNT(pid), target);
        _snwprintf_s(path, ARRAY_COUNT(path), _TRUNCATE, L"\\\\.\\pipe\\peregrine-mcp-%s", pid);
    } else {
        wide_from_utf8(path, ARRAY_COUNT(path), target);
    }
    return mcp_bridge(GetStdHandle(STD_INPUT_HANDLE), GetStdHandle(STD_OUTPUT_HANDLE), path);
}
