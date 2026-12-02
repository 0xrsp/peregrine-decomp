#pragma once
// Sandbox environment of a Windows process (DESIGN.md §6.18 step 4, docs/notes/emu-sandbox.md): what a run of a sample
// did, collected while it runs, plus the services the DLL-boundary stubs (apistub.h) share:
//   - a fake network (net.cpp: ws2_32 / mswsock; net_http.cpp: wininet / winhttp / urlmon): every name resolves to a
//     sinkhole address, connections / sends / receives are logged and answered with canned replies;
//   - an event log for the run report (DNS, connections, HTTP requests, processes / threads started, COM classes,
//     windows, message boxes, exceptions), next to the VFS / registry change logs and the typed API trace;
//   - a small guest heap for stub results (hostent, addrinfo).
// Created by a setup hook for every bring-up process (report.cpp); configured through WinProcessOpts.sandbox.
//
//   WinSandboxConfig sc = {};  sc.api_trace = WIN_TRACE_SAMPLE;  o.sandbox = &sc;
//   win_process_create(&p, ...);  win_process_run(&p, &ro);
//   WinSandbox* s = win_sandbox(&p);   ... s->events, s->trace ...
#include "emu/win/apitrace.h"
#include "emu/win/boot.h"

// A canned reply of the fake network: served to receives on a connection (raw sockets: the bytes as given; HTTP APIs:
// a reply starting with "HTTP/" gives the status line and headers, the rest is the body).
struct WinNetReply {
    const char* host;           // DNS name the connection went to (case-insensitive; null / "" = any)
    u16 port;                   // 0 = any
    const u8* data;
    u32 size;
};

enum WinApiTraceMode : u8 {
    WIN_TRACE_OFF,
    WIN_TRACE_SAMPLE,           // calls made by the sample's image or by code outside any image (unpacked / injected)
    WIN_TRACE_ALL,              // every cross-module export call (DLLs calling each other too)
};

struct WinSandboxConfig {
    u32 sinkhole_ip;            // IPv4 a.b.c.d as 0xAABBCCDD every name resolves to; 0 = one address per name in
                                // 192.0.2.0/24 (TEST-NET-1), so connections can be attributed to names
    const WinNetReply* replies; // first match wins; no match: WIN_NET_DEFAULT_REPLY for TCP, nothing for UDP
    u32 reply_count;
    u8 api_trace;               // WinApiTraceMode
    u32 trace_limit;            // calls kept (0 = 5000); every call is still counted
};

// The reply for TCP connections no configured reply matches.
extern const char WIN_NET_DEFAULT_REPLY[];

enum WinSbEventKind : u8 {
    WIN_SB_DNS,                 // text = name, ip = answer (0: refused / IPv6 only)
    WIN_SB_CONNECT,             // ip:port, text = name (if it came from the fake DNS), proto
    WIN_SB_LISTEN,              // port (bind + listen / accept)
    WIN_SB_SEND,                // bytes, data = first bytes, ip:port of the connection
    WIN_SB_RECV,                // bytes served from the canned reply
    WIN_SB_HTTP,                // text = "VERB url", port, value = status served, bytes = request body size
    WIN_SB_PROCESS,             // text = command line (application name if no command line); refused
    WIN_SB_THREAD,              // value = start address, value2 = parameter; ip = 1 when in another process
    WIN_SB_EXCEPTION,           // value = code, value2 = address
    WIN_SB_COM,                 // text = CLSID / ProgID / moniker, value = HRESULT returned
    WIN_SB_WINDOW,              // text = class / title; value = 0 (creation fails)
    WIN_SB_MSGBOX,              // text = "caption: text", value = button returned
    WIN_SB_HOOK,                // text = "SetWindowsHookEx id N"
    WIN_SB_SERVICE,             // text = "create NAME: binary path" / "start NAME" / "delete NAME" ...
    WIN_SB_KIND_COUNT
};

enum WinSbProto : u8 { WIN_SB_TCP, WIN_SB_UDP, WIN_SB_HTTP_PLAIN, WIN_SB_HTTPS, WIN_SB_ICMP };

struct WinSbEvent {
    u8 kind;                    // WinSbEventKind
    u8 proto;                   // WinSbProto (network events)
    u16 port;
    u32 tid;
    u64 icount;                 // instruction count when it happened
    u32 ip;                     // IPv4 as 0xAABBCCDD
    u32 bytes;
    u64 value, value2;          // kind-specific (see WinSbEventKind)
    u32 text;                   // offset into WinSandbox.texts (0 = none)
    u32 data, data_len;         // first payload bytes (offset into texts)
};

constexpr u32 WIN_SB_MAX_EVENTS = 20000;
constexpr u32 WIN_SB_DATA_HEAD = 64;    // payload bytes kept per event

struct WinNet;                  // net.cpp
struct WinSbBlock { u64 va; u32 size; u32 used; };
struct WinSbCom { u32 tid; u32 count; };

struct WinSandbox {
    WinSandboxConfig cfg;       // replies copied into `reply_mem`
    Vec<WinNetReply> replies;
    Vec<char> reply_mem;
    Vec<WinSbEvent> events;
    u64 events_dropped;
    Vec<char> texts;            // NUL-terminated strings / payload heads; offset 0 = ""
    WinApiTrace* trace;         // the running API trace (null = none)
    WinNet* net;
    // guest heap for stub results: one private region, blocks reused after a free (bounded)
    u64 heap_base, heap_size, heap_top;
    Vec<WinSbBlock> blocks;
    Vec<WinSbCom> com;          // threads with COM initialized (stubs_com.cpp)
    u64 uuid_counter;
    u32 next_atom;              // window classes registered (stubs_win32k.cpp)
    u32 hooks;                  // SetWindowsHookEx handles given out
    Vec<u32> services;          // services created by the guest (name text offsets; handle = index, stubs_svc.cpp)
};

WinSandbox* win_sandbox(const WinProcess* p);       // null without the bring-up

// Adds an event (thread / instruction count filled in); null when the log is full (counted in events_dropped).
WinSbEvent* win_sb_event(WinProcess* p, u8 kind);
u32 win_sb_text(WinProcess* p, const char* s, u32 len = ~0u);       // copies a string, returns its offset (0 on failure)
void win_sb_data(WinProcess* p, WinSbEvent* ev, const void* data, u32 size);  // first WIN_SB_DATA_HEAD bytes
inline const char* win_sb_str(const WinSandbox* s, u32 off) { return off && off < s->texts.count ? s->texts.data + off : ""; }
const char* win_sb_kind_name(u8 kind);

// Guest string (ANSI / UTF-16, NUL-terminated, at most cap - 1 bytes of UTF-8 out); "" when unreadable / null.
u32 win_sb_read_str(WinProcess* p, u64 va, bool wide, char* out, u32 cap);
// GUID at va as "{xxxxxxxx-xxxx-...}" (false when unreadable).
bool win_sb_read_guid(WinProcess* p, u64 va, char* out, u32 cap);

// Guest heap: zeroed read / write memory owned by the sandbox (stub results the guest frees with our stubs, or never).
u64 win_sb_alloc(WinProcess* p, u32 size);          // 0 when the heap is exhausted (1 MiB)
bool win_sb_free(WinProcess* p, u64 va);            // false when va is not a live block

// Hooks of the bring-up (except.cpp, apistub.cpp) into the sandbox.
void win_sandbox_on_exception(WinProcess* p, const WinExceptionRecord* r);
void win_sandbox_on_stub(WinProcess* p, Emu* e, u64 va);       // a DLL-boundary stub is about to run at va

void win_net_free(WinSandbox* s);                   // net.cpp's state (sockets, names, HTTP handles)

// Network names (net.cpp): the name the fake DNS gave `ip` (0 when none), the address it gives `name`.
u32 win_net_name_of(WinProcess* p, u32 ip);         // text offset
u32 win_net_resolve(WinProcess* p, const char* name, const char* api);   // logs a DNS event; 0 = refused
// The canned reply for a connection to (name text offset, port): data / size (null when none).
const u8* win_net_reply(WinProcess* p, u32 name, u16 port, bool udp, u32* size);
