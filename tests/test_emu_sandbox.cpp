// Emulator sandbox environment (docs/notes/emu-sandbox.md): the fake network (DNS sinkhole, sockets, canned replies,
// wininet / winhttp), the DLL-boundary stubs (win32k, COM, processes), the typed API trace, the run report's event log
// and the deterministic scheduler, on the fixtures of tests/fixtures/emu_sandbox.cmake run on the host's real DLLs
// (only read). Skipped when the host DLL folder has no ntdll.dll.
#include "test.h"
#include "api/emu_report.h"
#include "core/file.h"
#include "emu/emu.h"
#include "emu/win/apistub.h"
#include "emu/win/boot.h"
#include "emu/win/reg.h"
#include "emu/win/sandbox.h"
#include "emu/win/sys.h"
#include "emu/win/vfs.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

namespace {

struct SbRun {
    Emu e;
    WinProcess p;
    MappedFile mf;
    bool created;
    u8 why;
};

bool host_dlls() {
    wchar_t dir[MAX_PATH], path[MAX_PATH + 16];
    if (!GetSystemDirectoryW(dir, MAX_PATH)) return false;
    swprintf(path, ARRAY_COUNT(path), L"%ls\\ntdll.dll", dir);
    return GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES;
}

// Creates and runs a host executable in the sandbox (args: the command line after the program name, may be null).
bool sb_run_host(SbRun* r, const wchar_t* wpath, const wchar_t* args, const WinSandboxConfig* cfg, u32 quantum = 0) {
    memset(r, 0, sizeof(*r));
    if (!file_map(&r->mf, wpath)) return false;
    const wchar_t* wname = wcsrchr(wpath, L'\\');
    const wchar_t* fs = wcsrchr(wpath, L'/');
    wname = fs > wname ? fs + 1 : wname ? wname + 1 : wpath;
    WinProcessOpts o = {};
    o.image_host = wpath;
    o.sandbox = cfg;
    o.quantum = quantum;
    wchar_t cmd[600];
    if (args) {
        swprintf(cmd, ARRAY_COUNT(cmd), L"\"C:\\Users\\User\\Desktop\\%ls\" %ls", wname, args);
        o.command_line = cmd;
    }
    char err[300];
    if (!emu_init(&r->e, nullptr)) return false;
    r->created = win_process_create(&r->p, &r->e, r->mf.data, r->mf.size, wname, &o, err, sizeof(err));
    CHECKF(r->created, "%ls: %s", wname, err);
    if (!r->created) return false;
    WinRunOpts ro = {};
    ro.max_insns = 60000000;
    ro.time_ms = 60000;
    r->why = win_process_run(&r->p, &ro);
    return true;
}

// Creates and runs a fixture in the sandbox; the caller inspects r->p and calls sb_free.
bool sb_run(SbRun* r, const char* exe, const WinSandboxConfig* cfg, u32 quantum = 0) {
    char path[512];
    wchar_t wpath[512];
    fixture_path(exe, path, sizeof(path));
    wide_from_utf8(wpath, ARRAY_COUNT(wpath), path);
    const bool ok = sb_run_host(r, wpath, nullptr, cfg, quantum);
    CHECKF(ok, "fixture %s missing or not run", path);
    return ok;
}

void sb_free(SbRun* r) {
    win_process_free(&r->p);
    emu_free(&r->e);
    file_unmap(&r->mf);
}

const char* sb_stdout(SbRun* r, u32* n) {
    *n = 0;
    return r->p.sys ? (const char*)win_console_output(r->p.sys->con, WIN_CON_STDOUT, n) : nullptr;
}

bool stdout_is(SbRun* r, const char* want) {
    u32 n;
    const char* out = sb_stdout(r, &n);
    const bool ok = out && n == strlen(want) && !memcmp(out, want, n);
    CHECKF(ok, "stdout %u bytes: %.*s", n, (int)n, out ? out : "");
    return ok;
}

// n-th event of a kind whose text contains `sub` (null = any).
const WinSbEvent* find_event(const WinSandbox* s, u8 kind, const char* sub, u32 nth = 0) {
    for (u32 i = 0; i < s->events.count; ++i) {
        const WinSbEvent& ev = s->events.data[i];
        if (ev.kind != kind || (sub && !strstr(win_sb_str(s, ev.text), sub))) continue;
        if (!nth--) return &ev;
    }
    return nullptr;
}

u32 count_events(const WinSandbox* s, u8 kind) {
    u32 n = 0;
    for (u32 i = 0; i < s->events.count; ++i) n += s->events.data[i].kind == kind;
    return n;
}

// A formatted API call containing all of `subs` (null-terminated list); its index or -1.
i32 find_call(const WinApiTrace* t, const char* const* subs) {
    char line[4096];
    for (u32 i = 0; t && i < t->calls.count; ++i) {
        win_api_call_format(t, &t->calls.data[i], line, sizeof(line));
        bool all = true;
        for (u32 k = 0; subs[k] && all; ++k) all = strstr(line, subs[k]) != nullptr;
        if (all) return (i32)i;
    }
    return -1;
}

u64 fnv64(u64 h, const void* d, u32 n) {
    for (u32 i = 0; i < n; ++i) h = (h ^ ((const u8*)d)[i]) * 1099511628211ull;
    return h;
}

// Hash of the whole observable run: stdout, instruction count, every API call line, every event.
u64 run_hash(SbRun* r) {
    u64 h = 14695981039346656037ull;
    u32 n;
    const char* out = sb_stdout(r, &n);
    if (out) h = fnv64(h, out, n);
    h = fnv64(h, &r->e.icount, 8);
    const WinSandbox* s = win_sandbox(&r->p);
    if (!s) return h;
    char line[4096];
    for (u32 i = 0; s->trace && i < s->trace->calls.count; ++i) {
        const u32 len = win_api_call_format(s->trace, &s->trace->calls.data[i], line, sizeof(line));
        h = fnv64(h, line, len);
        h = fnv64(h, &s->trace->calls.data[i].icount, 8);
        h = fnv64(h, &s->trace->calls.data[i].tid, 4);
    }
    for (u32 i = 0; i < s->events.count; ++i) {
        const WinSbEvent& ev = s->events.data[i];
        h = fnv64(h, &ev.icount, 8);
        h = fnv64(h, &ev.tid, 4);
        h = fnv64(h, &ev.kind, 1);
        const char* t = win_sb_str(s, ev.text);
        h = fnv64(h, t, (u32)strlen(t));
    }
    return h;
}

const char k_net_out[] = "wsastartup 0 version 2.2\r\nresolve 0 c2.example.com 192.0.2.1\r\n"
                         "connect 0 sent 54 received 84: HTTP/1.1 200 OK\r\nfile 84 bytes\r\n"
                         "registry read 0 Windows 10 Pro write 0\r\nthread 21\r\n"
                         "messagebox 1 coinit 0x0 cocreate 0x80040154\r\nwindow failed (class registered)\r\n"
                         "process refused\r\nservice created started\r\n";

}  // namespace

TEST(test_emu_sandbox_net, "emu: sandbox network, stubs and run report (emu_net)") {
    if (!host_dlls()) return;
    SbRun* r = (SbRun*)calloc(1, sizeof(SbRun));
    WinSandboxConfig cfg = {};
    cfg.api_trace = WIN_TRACE_SAMPLE;
    if (sb_run(r, "emu_net_x64.exe", &cfg)) {
        WinProcess* p = &r->p;
        CHECKF(p->exited && p->exit_code == 17, "%s (%s), exit %u", emu_stop_name(r->why), p->boot->stop_msg, p->exit_code);
        stdout_is(r, k_net_out);
        const WinSandbox* s = win_sandbox(p);
        CHECK(s != nullptr);
        if (s) {
            const u32 main_tid = p->threads.data[0].tid;
            // network: DNS (per-name sinkhole addresses), connection, request, canned reply, the thread's UDP datagram
            const WinSbEvent* dns = find_event(s, WIN_SB_DNS, "c2.example.com");
            CHECK(dns && dns->ip == 0xC0000201 && dns->tid == main_tid);
            const WinSbEvent* con = find_event(s, WIN_SB_CONNECT, "c2.example.com");
            CHECK(con && con->ip == 0xC0000201 && con->port == 80 && con->proto == WIN_SB_TCP);
            const WinSbEvent* snd = find_event(s, WIN_SB_SEND, "c2.example.com");
            CHECK(snd && snd->bytes == 54 && snd->data_len >= 20 && !memcmp(win_sb_str(s, snd->data), "GET /gate.php?id=42 ", 20));
            const WinSbEvent* rcv = find_event(s, WIN_SB_RECV, "c2.example.com");
            CHECK(rcv && rcv->bytes == 84);
            const WinSbEvent* dns2 = find_event(s, WIN_SB_DNS, "beacon.example.net");
            CHECK(dns2 && dns2->ip == 0xC0000202 && dns2->tid != main_tid);
            const WinSbEvent* udp = find_event(s, WIN_SB_SEND, "beacon.example.net");
            CHECK(udp && udp->proto == WIN_SB_UDP && udp->port == 53 && udp->bytes == 4);
            // processes, threads, UI, COM
            CHECK(find_event(s, WIN_SB_PROCESS, "cmd.exe /c whoami") != nullptr);
            CHECK(find_event(s, WIN_SB_SERVICE, "create \"EmuNetSvc\": C:\\Users\\User\\AppData\\Local\\Temp\\emu_net.exe (auto start, service)"));
            CHECK(find_event(s, WIN_SB_SERVICE, "start \"EmuNetSvc\""));
            const WinSbEvent* th = find_event(s, WIN_SB_THREAD, "emu_net_x64.exe+0x");
            CHECK(th && th->value > p->boot->image_base && th->value < p->boot->image_base + p->boot->image_info.size);
            const WinSbEvent* mb = find_event(s, WIN_SB_MSGBOX, "Updater: Installing update");
            CHECK(mb && mb->value == 1);
            CHECK(find_event(s, WIN_SB_COM, "{00021401-0000-0000-C000-000000000046}") != nullptr);
            CHECK(find_event(s, WIN_SB_WINDOW, "create class \"EmuNetWindow\" title \"hidden\"") != nullptr);
            CHECKF(count_events(s, WIN_SB_EXCEPTION) == 0, "%u exceptions", count_events(s, WIN_SB_EXCEPTION));
            // file written with the reply
            bool file = false;
            for (u32 i = 0; p->vfs && i < win_vfs_changed_count(p->vfs); ++i) {
                WinVfsReport vr;
                if (win_vfs_report_at(p->vfs, i, &vr) && wcsstr(vr.path, L"emu_net.dat"))
                    file = vr.exists && vr.size == 84 && !memcmp(vr.head, "HTTP/1.1 200 OK", 15);
            }
            CHECK(file);
            // registry: the Run key and nothing else (no system noise such as the Winsock catalog)
            const u32 nreg = p->reg ? win_reg_changed_count(p->reg) : 0;
            CHECKF(nreg == 2, "%u registry changes", nreg);
            WinRegChange* rc = (WinRegChange*)malloc(sizeof(WinRegChange));
            if (rc && nreg >= 2 && win_reg_changed_at(p->reg, 1, rc))
                CHECK(rc->op == WIN_REG_OP_SET_VALUE && !wcscmp(rc->value, L"updater") && rc->type == 1 &&
                      wcsstr(rc->key, L"\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"));
            free(rc);
            // typed API trace: names, strings, socket addresses, return values
            const WinApiTrace* t = s->trace;
            CHECK(t && t->calls.count > 50);
            static const char* const c1[] = { "ws2_32.dll!getaddrinfo(pNodeName=\"c2.example.com\", pServiceName=\"80\"",
                                              ") = 0", nullptr };
            static const char* const c2[] = { "ws2_32.dll!connect(", "name={AF_INET 192.0.2.1:80}, namelen=16) = 0", nullptr };
            static const char* const c3[] = { "!CreateFileW(lpFileName=L\"C:\\\\Users\\\\User\\\\AppData\\\\Local\\\\Temp\\\\emu_net.dat\"",
                                              "dwDesiredAccess=0x40000000", nullptr };
            static const char* const c4[] = { "!RegOpenKeyExW(", "lpSubKey=L\"SOFTWARE\\\\Microsoft\\\\Windows NT\\\\CurrentVersion\"",
                                              ") = 0", nullptr };
            static const char* const c5[] = { "ws2_32.dll!send(", "buf=\"GET /gate.php", ") = 54", nullptr };
            static const char* const c6[] = { "user32.dll!MessageBoxW(", "lpText=L\"Installing update\"", ") = 1", nullptr };
            static const char* const c7[] = { "ws2_32.dll!gethostbyname(name=\"beacon.example.net\")", nullptr };
            static const char* const* const calls[] = { c1, c2, c3, c4, c5, c6, c7 };
            for (u32 i = 0; i < ARRAY_COUNT(calls); ++i) CHECKF(find_call(t, calls[i]) >= 0, "API call %s not traced", calls[i][0]);
            const i32 gh = find_call(t, c7);
            CHECK(gh >= 0 && t->calls.data[gh].tid != main_tid && t->calls.data[gh].returned);
            if (g_verbose) printf("  emu_net: %llu instructions, %u code hooks, %u events, %llu API calls\n", (unsigned long long)r->e.icount, r->e.code_hooks.count,
                                  s->events.count, (unsigned long long)(t ? t->total : 0));
        }
    }
    sb_free(r);
    free(r);
}

TEST(test_emu_sandbox_replies, "emu: sandbox sinkhole address and canned replies") {
    if (!host_dlls()) return;
    SbRun* r = (SbRun*)calloc(1, sizeof(SbRun));
    static const char reply[] = "HELLO C2";
    WinNetReply rep[2] = {};
    rep[0].host = "C2.Example.COM";            // names match case-insensitively
    rep[0].port = 80;
    rep[0].data = (const u8*)reply;
    rep[0].size = sizeof(reply) - 1;
    rep[1].port = 9999;                         // never used
    rep[1].data = (const u8*)"x";
    rep[1].size = 1;
    WinSandboxConfig cfg = {};
    cfg.sinkhole_ip = 0x0A090807;
    cfg.replies = rep;
    cfg.reply_count = 2;
    if (sb_run(r, "emu_net_x64.exe", &cfg)) {
        CHECKF(r->p.exited && r->p.exit_code == 17, "exit %u (%s)", r->p.exit_code, r->p.boot->stop_msg);
        u32 n;
        const char* out = sb_stdout(r, &n);
        CHECKF(out && strstr(out, "resolve 0 c2.example.com 10.9.8.7\r\n") && strstr(out, "received 8: HELLO C2\r\nfile 8 bytes"),
               "stdout: %.*s", (int)n, out ? out : "");
        const WinSandbox* s = win_sandbox(&r->p);
        const WinSbEvent* dns = s ? find_event(s, WIN_SB_DNS, "beacon.example.net") : nullptr;
        CHECK(dns && dns->ip == 0x0A090807);
        CHECK(s && !s->trace);                 // no trace unless asked for
    }
    sb_free(r);
    free(r);
}

TEST(test_emu_sandbox_http, "emu: sandbox HTTP through wininet and winhttp (emu_inet)") {
    if (!host_dlls()) return;
    SbRun* r = (SbRun*)calloc(1, sizeof(SbRun));
    static const char api_reply[] = "HTTP/1.1 200 OK\r\nX-Test: 1\r\nContent-Length: 15\r\n\r\n{\"cmd\":\"sleep\"}";
    WinNetReply rep = {};
    rep.host = "api.example.org";
    rep.data = (const u8*)api_reply;
    rep.size = sizeof(api_reply) - 1;
    WinSandboxConfig cfg = {};
    cfg.replies = &rep;
    cfg.reply_count = 1;
    cfg.api_trace = WIN_TRACE_SAMPLE;
    if (sb_run(r, "emu_inet_x64.exe", &cfg)) {
        CHECKF(r->p.exited && r->p.exit_code == 23, "exit %u (%s)", r->p.exit_code, r->p.boot->stop_msg);
        stdout_is(r, "wininet ok 2: OK\r\nwinhttp ok status 200 read 15\r\n");
        const WinSandbox* s = win_sandbox(&r->p);
        if (s) {
            const WinSbEvent* get = find_event(s, WIN_SB_HTTP, "GET http://dl.example.com:80/payload.bin");
            CHECK(get && get->value == 200 && get->proto == WIN_SB_HTTP_PLAIN && get->ip == 0xC0000201);
            const WinSbEvent* post = find_event(s, WIN_SB_HTTP, "POST https://api.example.org:443/v1/report");
            CHECK(post && post->bytes == 17 && post->proto == WIN_SB_HTTPS && post->data_len == 17 &&
                  !memcmp(win_sb_str(s, post->data), "host=DESKTOP-PG01", 17));
            CHECK(find_event(s, WIN_SB_DNS, "api.example.org") != nullptr);
            static const char* const c1[] = { "wininet.dll!InternetOpenUrlW(", "lpszUrl=L\"http://dl.example.com/payload.bin\"", nullptr };
            static const char* const c2[] = { "winhttp.dll!WinHttpConnect(", "pswzServerName=L\"api.example.org\", nServerPort=443", nullptr };
            CHECK(find_call(s->trace, c1) >= 0);
            CHECK(find_call(s->trace, c2) >= 0);
        }
    }
    sb_free(r);
    free(r);
}

TEST(test_emu_sandbox_determinism, "emu: sandbox runs with threads reproduce exactly") {
    if (!host_dlls()) return;
    SbRun* r = (SbRun*)calloc(1, sizeof(SbRun));
    WinSandboxConfig cfg = {};
    cfg.api_trace = WIN_TRACE_SAMPLE;
    u64 h[3] = {};
    u64 insns[3] = {};
    char out[3][512] = {};
    u32 switches[3] = {};
    const u32 quanta[3] = { 0, 0, 7000 };
    for (u32 k = 0; k < 3; ++k) {
        if (sb_run(r, "emu_sched_x64.exe", &cfg, quanta[k])) {
            CHECKF(r->p.exited && r->p.exit_code == 19, "run %u: exit %u (%s)", k, r->p.exit_code, r->p.boot->stop_msg);
            h[k] = run_hash(r);
            insns[k] = r->e.icount;
            u32 n;
            const char* o = sb_stdout(r, &n);
            if (o) memcpy(out[k], o, n < sizeof(out[k]) - 1 ? n : sizeof(out[k]) - 1);
            CHECKF(strstr(out[k], "codes ab slept ok"), "run %u: %s", k, out[k]);
            for (const char* c = out[k]; c[0] && c[1] && c[1] != '\r'; ++c) switches[k] += (c[0] == 'a' && c[1] == 'b') || (c[0] == 'b' && c[1] == 'a');
        }
        sb_free(r);
    }
    CHECKF(h[0] == h[1] && insns[0] == insns[1], "two identical runs differ: %llu vs %llu instructions",
           (unsigned long long)insns[0], (unsigned long long)insns[1]);
    CHECKF(switches[0] >= 2 && switches[2] >= 2, "interleavings %u / %u", switches[0], switches[2]);
    CHECKF(strcmp(out[0], out[2]) != 0, "a smaller time slice should move the switch points: %s", out[2]);
    if (g_verbose) printf("  quantum 100000: %s  quantum 7000: %s", out[0], out[2]);

    // the downloader fixture (2 threads, network, stubs) twice: same trace and events
    u64 hn[2] = {};
    for (u32 k = 0; k < 2; ++k) {
        if (sb_run(r, "emu_net_x64.exe", &cfg)) hn[k] = run_hash(r);
        sb_free(r);
    }
    CHECK(hn[0] && hn[0] == hn[1]);
    free(r);
}

// Every registered DLL-boundary stub with hostile arguments (null / unmapped / kernel / odd pointers, huge sizes, valid
// buffers with random contents): nothing may crash or hang the host.
TEST(test_emu_sandbox_stub_fuzz, "emu: sandbox stubs survive hostile arguments") {
    if (!host_dlls()) return;
    SbRun* r = (SbRun*)calloc(1, sizeof(SbRun));
    WinSandboxConfig cfg = {};
    if (sb_run(r, "emu_net_x64.exe", &cfg)) {
        WinProcess* p = &r->p;
        const u64 buf = win_sb_alloc(p, 4096);
        CHECK(buf != 0);
        u64 seed = 0x5EEDF00Dull, calls = 0;
        auto rnd = [&]() {
            seed = seed * 6364136223846793005ull + 1442695040888963407ull;
            return seed >> 17;
        };
        const char* env = getenv("PG_EMU_STUB_FUZZ");
        const u32 rounds = env ? (u32)atoi(env) : 24;
        for (u32 round = 0; round < rounds; ++round) {
            u8 junk[4096];
            for (u32 i = 0; i < sizeof(junk); ++i) junk[i] = (u8)(rnd() % 7 ? rnd() : 0);
            emu_mem_poke(&r->e.mem, buf, junk, sizeof(junk));
            for (const WinApiStubReg* reg = win_api_stub_list(); reg; reg = reg->next) {
                WinApiCallCtx c = {};
                c.proc = p;
                c.emu = &r->e;
                for (u32 i = 0; i < ARRAY_COUNT(c.arg); ++i) {
                    const u64 pick = rnd() % 10;
                    c.arg[i] = pick == 0 ? 0 : pick == 1 ? ~0ull : pick == 2 ? 0x1000 : pick == 3 ? 0xFFFF800000000000ull
                             : pick == 4 ? buf + rnd() % 4096 : pick == 5 ? rnd() % 0x100 : pick == 6 ? 0x7FFFFFFF
                             : pick == 7 ? buf + 4096 - 2 : pick == 8 ? (rnd() & 0xFFFF) * 4 : rnd();
                }
                reg->fn(&c);
                ++calls;
            }
        }
        if (g_verbose) printf("  %llu hostile stub calls\n", (unsigned long long)calls);
        CHECK(calls > 0);
    }
    sb_free(r);
    free(r);
}

TEST(test_emu_sandbox_reply_parse, "emu: --net-reply parser") {
    Vec<WinNetReply> out = {};
    Vec<char> mem = {};
    char err[200] = "";
    CHECK(emu_parse_net_replies("80=HTTP/1.1 200 OK\\r\\n\\r\\nhi;;c2.example.com=\\x41\\x00B;;evil.org:443=x;;*=fallback", &out,
                                &mem, err, sizeof(err)));
    CHECKF(out.count == 4, "%u replies (%s)", out.count, err);
    if (out.count == 4) {
        CHECK(out.data[0].port == 80 && !out.data[0].host && out.data[0].size == 21 && !memcmp(out.data[0].data, "HTTP/1.1 200 OK\r\n\r\nhi", 21));
        CHECK(out.data[1].port == 0 && out.data[1].host && !strcmp(out.data[1].host, "c2.example.com") && out.data[1].size == 3 &&
              !memcmp(out.data[1].data, "A\0B", 3));
        CHECK(out.data[2].port == 443 && !strcmp(out.data[2].host, "evil.org") && out.data[2].size == 1);
        CHECK(out.data[3].port == 0 && !out.data[3].host && out.data[3].size == 8);
    }
    vec_free(&out);
    vec_free(&mem);
    err[0] = 0;
    CHECK(!emu_parse_net_replies("no-equals-sign", &out, &mem, err, sizeof(err)) && err[0]);
    vec_free(&out);
    vec_free(&mem);
}

// Real System32 network tools against the fake network (stable facts only: they change with Windows updates). A tool
// missing from the host is skipped.
TEST(test_emu_sandbox_tools, "emu: sandbox System32 tools (curl, ping, nslookup, hostname, sc)") {
    if (!host_dlls()) return;
    struct Tool {
        const wchar_t* exe;
        const wchar_t* args;
        u32 exit_code;
        const char* out;            // substring of stdout
        u8 kind;                    // an event that must be there
        const char* text;
    };
    static const Tool tools[] = {
        { L"curl.exe", L"-s http://example.com/", 0, "OK", WIN_SB_CONNECT, "example.com" },
        { L"ping.exe", L"-n 1 example.com", 0, "Reply from 192.0.2.1: bytes=32 time=1ms TTL=128", WIN_SB_DNS, "example.com" },
        { L"nslookup.exe", L"example.com", 0, "Name:    example.com\r\nAddress:  192.0.2.1", WIN_SB_DNS, "example.com" },
        { L"hostname.exe", nullptr, 0, "DESKTOP-PG01", WIN_SB_KIND_COUNT, nullptr },
        { L"sc.exe", L"create EvilSvc binPath= C:\\evil.exe start= auto", 0, "[SC] CreateService SUCCESS", WIN_SB_SERVICE,
          "create \"EvilSvc\": C:\\evil.exe (auto start, service)" },
    };
    wchar_t dir[MAX_PATH];
    if (!GetSystemDirectoryW(dir, MAX_PATH)) return;
    SbRun* r = (SbRun*)calloc(1, sizeof(SbRun));
    WinSandboxConfig cfg = {};
    for (const Tool& t : tools) {
        wchar_t path[MAX_PATH + 32];
        swprintf(path, ARRAY_COUNT(path), L"%ls\\%ls", dir, t.exe);
        if (GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES) continue;
        if (sb_run_host(r, path, t.args, &cfg)) {
            u32 n;
            const char* out = sb_stdout(r, &n);
            char buf[2048] = "";
            if (out) memcpy(buf, out, n < sizeof(buf) - 1 ? n : sizeof(buf) - 1);
            CHECKF(r->p.exited && r->p.exit_code == t.exit_code && strstr(buf, t.out), "%ls: exit %u (%s), stdout %s", t.exe,
                   r->p.exit_code, r->p.boot->stop_msg, buf);
            const WinSandbox* s = win_sandbox(&r->p);
            if (t.text) CHECKF(s && find_event(s, t.kind, t.text), "%ls: no %s event for %s", t.exe, win_sb_kind_name(t.kind), t.text);
        }
        sb_free(r);
    }
    free(r);
}