#pragma once
// Internals of the fake network (net.cpp: names, sockets; net_http.cpp: wininet / winhttp / urlmon handles).
#include "emu/win/apistub.h"
#include "emu/win/sandbox.h"

struct WinNetName {
    u32 text;               // WinSandbox.texts offset of the name (lower case)
    u32 ip;
};

enum WinNetSockState : u8 { WIN_SOCK_CREATED, WIN_SOCK_CONNECTED, WIN_SOCK_LISTENING, WIN_SOCK_CLOSED };

struct WinNetSock {
    u64 handle;
    u32 obj;                // handle's object (index + 1): a handle closed with CloseHandle and reused is not ours
    u16 af, type;
    u32 proto;
    u32 ip;                 // remote (connect / last sendto)
    u16 port, local_port;
    u8 state;               // WinNetSockState
    bool nonblock;
    u32 name;               // the DNS name of `ip` (text offset, 0 = none)
    const u8* reply;        // canned reply (sandbox-owned) and how much of it was served
    u32 reply_size, reply_pos;
    bool reply_inline;      // the reply is `dns` (a synthesized DNS answer; the socket table may move)
    u8 dns[320];
    u64 sent, received;
    u64 event;              // WSAEventSelect event handle
    u32 event_mask;
};

struct WinNetTls {          // per-thread buffers the real ws2_32 keeps per thread too (hostent, inet_ntoa)
    u32 tid;
    u64 va;
};

enum WinHttpKind : u8 { WIN_HTTP_SESSION, WIN_HTTP_CONNECT, WIN_HTTP_REQUEST };

struct WinHttpH {
    u64 handle;
    u8 kind;                // WinHttpKind
    bool winhttp;           // winhttp (else wininet)
    bool https;
    bool sent, closed;
    u16 port;
    u32 host;               // text offsets
    u32 verb, path, agent;
    u32 event;              // WinSandbox.events index + 1 of its HTTP event
    u32 status;             // served status code
    const u8* head;         // reply headers ("HTTP/1.1 200 OK\r\n...") and body
    u32 head_size;
    const u8* body;
    u32 body_size, body_pos;
};

struct WinNet {
    Vec<WinNetName> names;
    Vec<WinNetSock> socks;
    Vec<WinNetTls> tls;
    Vec<WinHttpH> http;
    Vec<char> synth;        // synthesized HTTP headers for replies without them
    i32 startups;           // WSAStartup - WSACleanup
};

WinNet* win_net(WinProcess* p);                     // created on first use (null on out of memory)
// Parses "a.b.c.d" (strict) into 0xAABBCCDD.
bool win_net_parse_ip(const char* s, u32* ip);
// Resolves a URL / host for an HTTP API: DNS event + name text offset.
u32 win_net_host_text(WinProcess* p, const char* host);
// Writes guest memory, false on failure (stubs then fail with an access error).
inline bool win_net_put(WinProcess* p, u64 va, const void* data, u32 n) { return va && win_write(p, va, data, n); }
