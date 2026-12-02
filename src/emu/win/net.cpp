// Fake network, socket level (sandbox.h, DESIGN.md §6.18: AFD is stubbed at the DLL boundary): ws2_32 / mswsock /
// dnsapi exports answered on the host. Names resolve to a sinkhole address (one per name in 192.0.2.0/24 unless a
// single sinkhole is configured), connections and datagrams never leave the process: they are logged as report events
// and receives are served from the configured canned replies. Sockets are handles of the process handle table
// (WIN_OBJ_OTHER), so CloseHandle on one works. WSAStartup / WSACleanup run the real code (it works without AFD) and
// are only counted. Every guest pointer is untrusted: failures become WSAEFAULT.
#include "emu/win/net_int.h"
#include "emu/win/sys.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

// Winsock error codes
constexpr u32 WSAEINTR = 10004, WSAEFAULT = 10014, WSAEINVAL = 10022, WSAEWOULDBLOCK = 10035, WSAENOTSOCK = 10038,
              WSAEOPNOTSUPP = 10045, WSAEAFNOSUPPORT = 10047, WSAENOTCONN = 10057, WSAETIMEDOUT = 10060,
              WSANOTINITIALISED = 10093, WSATYPE_NOT_FOUND = 10109, WSAHOST_NOT_FOUND = 11001;
constexpr u32 DNS_INFO_NO_RECORDS = 9501;
constexpr u16 AF_INET_ = 2, AF_INET6_ = 23;
constexpr u32 SOCK_STREAM_ = 1, SOCK_DGRAM_ = 2;
constexpr u64 INVALID_SOCKET_ = ~0ull;
constexpr u64 SOCKET_ERROR_ = 0xFFFFFFFFull;        // int -1 (callers read eax)
constexpr u32 LOCAL_IP = 0xC0A80117;                // 192.168.1.23: the sandbox's own address
constexpr u32 MAX_SOCKS = 4096, MAX_NAMES = 4096;

bool fail(WinApiCallCtx* c, u32 err, u64 ret) {
    win_api_set_last_error(c, err);
    c->ret = ret;
    return true;
}

bool done(WinApiCallCtx* c, u64 ret) { return fail(c, 0, ret); }

u32 lower_text(WinProcess* p, const char* s) {
    char buf[256];
    u32 n = 0;
    for (; s[n] && n + 1 < sizeof(buf); ++n) buf[n] = s[n] >= 'A' && s[n] <= 'Z' ? (char)(s[n] + 32) : s[n];
    buf[n] = 0;
    return win_sb_text(p, buf, n);
}

WinNetSock* sock_of(WinProcess* p, u64 h) {
    WinNet* n = win_net(p);
    if (!n || !h || h == INVALID_SOCKET_) return nullptr;
    for (u32 i = 0; i < n->socks.count; ++i) {
        WinNetSock& s = n->socks.data[i];
        if (s.handle == h && s.state != WIN_SOCK_CLOSED && win_handle_obj(p, h) == s.obj) return &s;
    }
    return nullptr;
}

// sockaddr at va (namelen bytes): IPv4 address / port; false for other families / unreadable.
bool read_sockaddr(WinProcess* p, u64 va, u32 len, u16* fam, u32* ip, u16* port) {
    u8 sa[16] = {};
    if (!va || len < 8 || !win_read(p, va, sa, 8)) return false;
    *fam = (u16)(sa[0] | sa[1] << 8);
    *port = (u16)(sa[2] << 8 | sa[3]);
    *ip = (u32)sa[4] << 24 | (u32)sa[5] << 16 | (u32)sa[6] << 8 | sa[7];
    return true;
}

void make_sockaddr(u8 sa[16], u32 ip, u16 port) {
    memset(sa, 0, 16);
    sa[0] = AF_INET_;
    sa[2] = (u8)(port >> 8);
    sa[3] = (u8)port;
    sa[4] = (u8)(ip >> 24);
    sa[5] = (u8)(ip >> 16);
    sa[6] = (u8)(ip >> 8);
    sa[7] = (u8)ip;
}

// Writes a sockaddr_in to (va, *lenp) as getpeername / recvfrom do.
bool put_sockaddr(WinProcess* p, u64 va, u64 lenp, u32 ip, u16 port) {
    if (!va || !lenp) return true;
    u32 len = 0;
    if (!win_read(p, lenp, &len, 4) || len < 16) return false;
    u8 sa[16];
    make_sockaddr(sa, ip, port);
    len = 16;
    return win_write(p, va, sa, 16) && win_write(p, lenp, &len, 4);
}

bool bytes_readable(WinProcess* p, u64 buf, u32 len) {
    u8 b;
    if (!len) return true;
    return buf && win_read(p, buf, &b, 1) && win_read(p, buf + len - 1, &b, 1);
}

void attach_reply(WinProcess* p, WinNetSock* s) {
    s->name = win_net_name_of(p, s->ip);
    s->reply = win_net_reply(p, s->name, s->port, s->type == SOCK_DGRAM_, &s->reply_size);
    s->reply_pos = 0;
    s->reply_inline = false;
}

// A DNS query sent over UDP to port 53 without a configured reply: answered from the fake DNS (A records: the
// sinkhole address; other types: no answer, NOERROR). The answer is served to the next receives.
void answer_dns(WinProcess* p, WinNetSock* s, u64 buf, u32 len) {
    u8 q[300];
    if (len < 17 || len > 512) return;
    const u32 n = len < sizeof(q) ? len : (u32)sizeof(q);
    if (!win_read(p, buf, q, n)) return;
    if ((q[2] & 0x80) || q[4] != 0 || q[5] != 1) return;            // a query with one question
    char name[256];
    u32 at = 12, nl = 0;
    while (at < n && q[at]) {
        const u32 l = q[at];
        if (l > 63 || at + 1 + l >= n || nl + l + 1 >= sizeof(name)) return;
        if (nl) name[nl++] = '.';
        memcpy(name + nl, q + at + 1, l);
        nl += l;
        at += 1 + l;
    }
    if (at + 5 > n || !nl) return;
    name[nl] = 0;
    const u32 qend = at + 5;                                        // terminating 0, type, class
    const u16 qtype = (u16)(q[at + 1] << 8 | q[at + 2]);
    u32 ip;
    if (!win_net_parse_ip(name, &ip)) ip = win_net_resolve(p, name, "dns over udp");
    const bool a = qtype == 1 && ip;
    u8* r = s->dns;
    if (qend + 16 > sizeof(s->dns)) return;
    memcpy(r, q, qend);
    r[2] = 0x81;                                                    // response, recursion desired + available
    r[3] = 0x80;
    r[6] = 0;
    r[7] = a ? 1 : 0;
    memset(r + 8, 0, 4);
    u32 o = qend;
    if (a) {
        static const u8 rr[] = { 0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0x01, 0x2C, 0, 4 };   // name ptr, A, IN, TTL 300
        memcpy(r + o, rr, sizeof(rr));
        o += sizeof(rr);
        r[o++] = (u8)(ip >> 24);
        r[o++] = (u8)(ip >> 16);
        r[o++] = (u8)(ip >> 8);
        r[o++] = (u8)ip;
    }
    s->reply_inline = true;
    s->reply = nullptr;
    s->reply_size = o;
    s->reply_pos = 0;
}

const u8* reply_data(const WinNetSock* s) { return s->reply_inline ? s->dns : s->reply; }

WinSbEvent* net_event(WinProcess* p, u8 kind, const WinNetSock* s) {
    WinSbEvent* ev = win_sb_event(p, kind);
    if (ev && s) {
        ev->proto = s->type == SOCK_DGRAM_ ? WIN_SB_UDP : WIN_SB_TCP;
        ev->ip = s->ip;
        ev->port = s->port;
        ev->text = s->name;
    }
    return ev;
}

// send / sendto / WSASend body: logs `len` bytes at buf (the first ones kept).
void log_send(WinProcess* p, WinNetSock* s, u64 buf, u32 len) {
    WinSbEvent* ev = net_event(p, WIN_SB_SEND, s);
    s->sent += len;
    if (ev) {
        ev->bytes = len;
        u8 head[WIN_SB_DATA_HEAD];
        const u32 n = len < sizeof(head) ? len : (u32)sizeof(head);
        if (n && win_read(p, buf, head, n)) win_sb_data(p, ev, head, n);
    }
    if (s->type == SOCK_DGRAM_ && s->port == 53 && !s->reply) answer_dns(p, s, buf, len);
}

// Serves up to `len` bytes of the reply into buf; returns the count (0 = closed / nothing).
u32 serve(WinProcess* p, WinNetSock* s, u64 buf, u32 len, bool peek, bool* fault) {
    *fault = false;
    const u8* data = reply_data(s);
    if (!data || s->reply_pos >= s->reply_size) return 0;
    u32 n = s->reply_size - s->reply_pos;
    if (n > len) n = len;
    if (!n) return 0;
    if (!win_write(p, buf, data + s->reply_pos, n)) {
        *fault = true;
        return 0;
    }
    WinSbEvent* ev = net_event(p, WIN_SB_RECV, s);
    if (ev) {
        ev->bytes = n;
        win_sb_data(p, ev, data + s->reply_pos, n);
    }
    if (!peek) {
        s->reply_pos += n;
        s->received += n;
    }
    return n;
}

u64 tls_block(WinProcess* p) {
    WinNet* n = win_net(p);
    if (!n) return 0;
    const u32 tid = p->cur < p->threads.count ? p->threads.data[p->cur].tid : 0;
    for (u32 i = 0; i < n->tls.count; ++i)
        if (n->tls.data[i].tid == tid) return n->tls.data[i].va;
    const u64 va = win_sb_alloc(p, 1024);
    if (va) vec_push(&n->tls, WinNetTls{ tid, va });
    return va;
}

u16 service_port(const char* s, bool* ok) {
    *ok = true;
    if (!s || !*s) return 0;
    char* end = nullptr;
    const unsigned long v = strtoul(s, &end, 10);
    if (end && !*end && v < 65536) return (u16)v;
    static const struct { const char* name; u16 port; } k[] = {
        { "http", 80 }, { "https", 443 }, { "ftp", 21 }, { "ssh", 22 }, { "telnet", 23 }, { "smtp", 25 },
        { "domain", 53 }, { "pop3", 110 }, { "imap", 143 }, { "irc", 6667 },
    };
    for (const auto& x : k)
        if (!_stricmp(s, x.name)) return x.port;
    *ok = false;
    return 0;
}

// One addrinfo / ADDRINFOW / ADDRINFOEXW answer: the record, its sockaddr_in and the canonical name in one block.
// Layout (x64): flags 0, family 4, socktype 8, protocol 12, addrlen 16, canonname 24, addr 32, next 40
// (ADDRINFOEXW: blob 40, bloblen 48, provider 56, next 64).
u64 build_addrinfo(WinProcess* p, u32 ip, u16 port, const u8* hints, bool wide, bool ex, const char* canon) {
    const u32 rec = ex ? 72 : 48;
    const u32 clen = canon ? (u32)strlen(canon) : 0;
    const u32 size = rec + 16 + (clen + 1) * (wide ? 2 : 1);
    const u64 va = win_sb_alloc(p, size);
    if (!va) return 0;
    u8 b[512] = {};
    if (size > sizeof(b)) return 0;
    u32 socktype = 0, proto = 0;
    if (hints) {
        memcpy(&socktype, hints + 8, 4);
        memcpy(&proto, hints + 12, 4);
    }
    const u32 fam = AF_INET_;
    memcpy(b + 4, &fam, 4);
    memcpy(b + 8, &socktype, 4);
    memcpy(b + 12, &proto, 4);
    const u64 addrlen = 16, addr = va + rec, cn = canon ? va + rec + 16 : 0;
    memcpy(b + 16, &addrlen, 8);
    memcpy(b + 24, &cn, 8);
    memcpy(b + 32, &addr, 8);
    make_sockaddr(b + rec, ip, port);
    for (u32 i = 0; canon && i <= clen; ++i) {
        if (wide) {
            const u16 w = (u8)canon[i];
            memcpy(b + rec + 16 + 2 * i, &w, 2);
        } else {
            b[rec + 16 + i] = (u8)canon[i];
        }
    }
    if (!win_write(p, va, b, size)) return 0;
    return va;
}

// getaddrinfo / GetAddrInfoW / GetAddrInfoExW: returns the error code (0 = ok) and writes *res.
u32 addrinfo_common(WinApiCallCtx* c, u64 node, u64 service, u64 hints_va, u64 res, bool wide, bool ex, const char* api) {
    WinProcess* p = c->proc;
    char name[256], svc[64];
    win_sb_read_str(p, node, wide, name, sizeof(name));
    win_sb_read_str(p, service, wide, svc, sizeof(svc));
    u8 hints[16] = {};
    const bool have_hints = hints_va && win_read(p, hints_va, hints, 16);
    u32 flags, family;
    memcpy(&flags, hints, 4);
    memcpy(&family, hints + 4, 4);
    bool ok;
    const u16 port = service_port(svc, &ok);
    if (!ok) return WSATYPE_NOT_FOUND;
    if (!res) return WSAEFAULT;
    u32 ip = 0;
    if (!node || !name[0]) ip = flags & 1 ? 0 : 0x7F000001;      // AI_PASSIVE: any address, else loopback
    else if (!win_net_parse_ip(name, &ip)) {
        if (flags & 4) return WSAHOST_NOT_FOUND;                   // AI_NUMERICHOST
        if (family == AF_INET6_) {
            win_net_resolve(p, name, api);
            return WSAHOST_NOT_FOUND;                                // the sinkhole answers IPv4 only
        }
        ip = win_net_resolve(p, name, api);
        if (!ip) return WSAHOST_NOT_FOUND;
    }
    if (family && family != AF_INET_) return WSAHOST_NOT_FOUND;
    const u64 ai = build_addrinfo(p, ip, port, have_hints ? hints : nullptr, wide, ex, flags & 2 ? name : nullptr);
    if (!ai) return 8;                                              // WSA_NOT_ENOUGH_MEMORY
    if (!win_write(p, res, &ai, 8)) return WSAEFAULT;
    return 0;
}

// ---- stubs ----

// Counted only: the real WSAStartup / WSACleanup run (they work without AFD).
WIN_API_STUB(ws2_WSAStartup, "ws2_32.dll", "WSAStartup") {
    if (WinNet* n = win_net(c->proc)) ++n->startups;
    return false;
}
WIN_API_STUB(ws2_WSACleanup, "ws2_32.dll", "WSACleanup") {
    if (WinNet* n = win_net(c->proc)) n->startups -= n->startups > 0;
    return false;
}

bool new_socket(WinApiCallCtx* c, u32 af, u32 type, u32 proto) {
    WinProcess* p = c->proc;
    WinNet* n = win_net(p);
    if (!n) return fail(c, 8, INVALID_SOCKET_);
    if (n->startups <= 0) return fail(c, WSANOTINITIALISED, INVALID_SOCKET_);
    if (af != AF_INET_ && af != AF_INET6_) return fail(c, WSAEAFNOSUPPORT, INVALID_SOCKET_);
    if (type != SOCK_STREAM_ && type != SOCK_DGRAM_) return fail(c, WSAEOPNOTSUPP, INVALID_SOCKET_);
    if (n->socks.count >= MAX_SOCKS) return fail(c, 10024, INVALID_SOCKET_);      // WSAEMFILE
    const u64 h = win_handle_new(p, WIN_OBJ_OTHER, n->socks.count, 0x1F01FF);
    if (!h) return fail(c, 10024, INVALID_SOCKET_);
    WinNetSock s = {};
    s.handle = h;
    s.obj = win_handle_obj(p, h);
    s.af = (u16)af;
    s.type = (u16)type;
    s.proto = proto;
    s.local_port = (u16)(49152 + n->socks.count % 16000);
    if (!vec_push(&n->socks, s)) return fail(c, 8, INVALID_SOCKET_);
    win_api_set_last_error(c, 0);
    c->ret = h;
    return true;
}

WIN_API_STUB(ws2_socket, "ws2_32.dll", "socket") { return new_socket(c, (u32)c->arg[0], (u32)c->arg[1], (u32)c->arg[2]); }
WIN_API_STUB(ws2_WSASocketW, "ws2_32.dll", "WSASocketW") { return new_socket(c, (u32)c->arg[0], (u32)c->arg[1], (u32)c->arg[2]); }
WIN_API_STUB(ws2_WSASocketA, "ws2_32.dll", "WSASocketA") { return new_socket(c, (u32)c->arg[0], (u32)c->arg[1], (u32)c->arg[2]); }

WIN_API_STUB(ws2_closesocket, "ws2_32.dll", "closesocket") {
    WinNetSock* s = sock_of(c->proc, c->arg[0]);
    if (!s) return fail(c, WSAENOTSOCK, SOCKET_ERROR_);
    s->state = WIN_SOCK_CLOSED;
    win_sys_close(c->proc, s->handle);
    c->ret = 0;
    return true;
}

bool do_connect(WinApiCallCtx* c, u64 sock, u64 name, u32 namelen) {
    WinProcess* p = c->proc;
    WinNetSock* s = sock_of(p, sock);
    if (!s) return fail(c, WSAENOTSOCK, SOCKET_ERROR_);
    u16 fam, port;
    u32 ip;
    if (!read_sockaddr(p, name, namelen, &fam, &ip, &port)) return fail(c, WSAEFAULT, SOCKET_ERROR_);
    if (fam != AF_INET_) {
        WinSbEvent* ev = win_sb_event(p, WIN_SB_CONNECT);
        if (ev) {
            ev->port = port;
            ev->text = win_sb_text(p, fam == AF_INET6_ ? "(IPv6)" : "(other family)");
        }
        return fail(c, 10051, SOCKET_ERROR_);                       // WSAENETUNREACH
    }
    s->ip = ip;
    s->port = port;
    s->state = WIN_SOCK_CONNECTED;
    attach_reply(p, s);
    net_event(p, WIN_SB_CONNECT, s);
    win_api_set_last_error(c, 0);
    c->ret = 0;
    return true;
}

WIN_API_STUB(ws2_connect, "ws2_32.dll", "connect") { return do_connect(c, c->arg[0], c->arg[1], (u32)c->arg[2]); }
WIN_API_STUB(ws2_WSAConnect, "ws2_32.dll", "WSAConnect") { return do_connect(c, c->arg[0], c->arg[1], (u32)c->arg[2]); }

WIN_API_STUB(ws2_bind, "ws2_32.dll", "bind") {
    WinNetSock* s = sock_of(c->proc, c->arg[0]);
    if (!s) return fail(c, WSAENOTSOCK, SOCKET_ERROR_);
    u16 fam, port;
    u32 ip;
    if (!read_sockaddr(c->proc, c->arg[1], (u32)c->arg[2], &fam, &ip, &port)) return fail(c, WSAEFAULT, SOCKET_ERROR_);
    if (port) s->local_port = port;
    c->ret = 0;
    return true;
}

WIN_API_STUB(ws2_listen, "ws2_32.dll", "listen") {
    WinNetSock* s = sock_of(c->proc, c->arg[0]);
    if (!s) return fail(c, WSAENOTSOCK, SOCKET_ERROR_);
    s->state = WIN_SOCK_LISTENING;
    if (WinSbEvent* ev = win_sb_event(c->proc, WIN_SB_LISTEN)) {
        ev->port = s->local_port;
        ev->proto = WIN_SB_TCP;
    }
    c->ret = 0;
    return true;
}

// Nobody ever connects to the sandbox: a non-blocking accept would block, a blocking one is "interrupted".
WIN_API_STUB(ws2_accept, "ws2_32.dll", "accept") {
    WinNetSock* s = sock_of(c->proc, c->arg[0]);
    if (!s) return fail(c, WSAENOTSOCK, INVALID_SOCKET_);
    return fail(c, s->nonblock ? WSAEWOULDBLOCK : WSAEINTR, INVALID_SOCKET_);
}
WIN_API_STUB(ws2_WSAAccept, "ws2_32.dll", "WSAAccept") {
    WinNetSock* s = sock_of(c->proc, c->arg[0]);
    if (!s) return fail(c, WSAENOTSOCK, INVALID_SOCKET_);
    return fail(c, s->nonblock ? WSAEWOULDBLOCK : WSAEINTR, INVALID_SOCKET_);
}

WIN_API_STUB(ws2_send, "ws2_32.dll", "send") {
    WinNetSock* s = sock_of(c->proc, c->arg[0]);
    if (!s) return fail(c, WSAENOTSOCK, SOCKET_ERROR_);
    if (s->state != WIN_SOCK_CONNECTED) return fail(c, WSAENOTCONN, SOCKET_ERROR_);
    const i32 len = (i32)c->arg[2];
    if (len < 0 || !bytes_readable(c->proc, c->arg[1], (u32)len)) return fail(c, WSAEFAULT, SOCKET_ERROR_);
    log_send(c->proc, s, c->arg[1], (u32)len);
    c->ret = (u32)len;
    return true;
}

WIN_API_STUB(ws2_sendto, "ws2_32.dll", "sendto") {
    WinProcess* p = c->proc;
    WinNetSock* s = sock_of(p, c->arg[0]);
    if (!s) return fail(c, WSAENOTSOCK, SOCKET_ERROR_);
    const i32 len = (i32)c->arg[2];
    if (len < 0 || !bytes_readable(p, c->arg[1], (u32)len)) return fail(c, WSAEFAULT, SOCKET_ERROR_);
    if (c->arg[4]) {
        u16 fam, port;
        u32 ip;
        if (!read_sockaddr(p, c->arg[4], (u32)c->arg[5], &fam, &ip, &port)) return fail(c, WSAEFAULT, SOCKET_ERROR_);
        if (fam == AF_INET_ && (ip != s->ip || port != s->port || !s->reply)) {
            s->ip = ip;
            s->port = port;
            attach_reply(p, s);
        }
    } else if (s->state != WIN_SOCK_CONNECTED) {
        return fail(c, WSAENOTCONN, SOCKET_ERROR_);
    }
    log_send(p, s, c->arg[1], (u32)len);
    c->ret = (u32)len;
    return true;
}

// recv / recvfrom: TCP without (more) reply data is a closed connection (0); UDP without a reply times out.
bool do_recv(WinApiCallCtx* c, WinNetSock* s, u64 buf, i32 len, u32 flags, u64* got) {
    if (len < 0) return fail(c, WSAEINVAL, SOCKET_ERROR_);
    bool fault;
    const u32 n = serve(c->proc, s, buf, (u32)len, (flags & 2) != 0, &fault);
    if (fault) return fail(c, WSAEFAULT, SOCKET_ERROR_);
    if (!n && s->type == SOCK_DGRAM_) return fail(c, WSAETIMEDOUT, SOCKET_ERROR_);
    if (!n && s->nonblock && reply_data(s) && s->reply_pos < s->reply_size) return fail(c, WSAEWOULDBLOCK, SOCKET_ERROR_);
    *got = n;
    return false;
}

WIN_API_STUB(ws2_recv, "ws2_32.dll", "recv") {
    WinNetSock* s = sock_of(c->proc, c->arg[0]);
    if (!s) return fail(c, WSAENOTSOCK, SOCKET_ERROR_);
    if (s->state != WIN_SOCK_CONNECTED) return fail(c, WSAENOTCONN, SOCKET_ERROR_);
    u64 got = 0;
    if (do_recv(c, s, c->arg[1], (i32)c->arg[2], (u32)c->arg[3], &got)) return true;
    c->ret = got;
    return true;
}

WIN_API_STUB(ws2_recvfrom, "ws2_32.dll", "recvfrom") {
    WinNetSock* s = sock_of(c->proc, c->arg[0]);
    if (!s) return fail(c, WSAENOTSOCK, SOCKET_ERROR_);
    u64 got = 0;
    if (do_recv(c, s, c->arg[1], (i32)c->arg[2], (u32)c->arg[3], &got)) return true;
    if (!put_sockaddr(c->proc, c->arg[4], c->arg[5], s->ip, s->port)) return fail(c, WSAEFAULT, SOCKET_ERROR_);
    c->ret = got;
    return true;
}

// WSABUF array (x64: ULONG len, pad, CHAR* buf).
bool wsabuf(WinProcess* p, u64 bufs, u32 i, u32* len, u64* buf) {
    u8 b[16];
    if (!win_read(p, bufs + 16ull * i, b, 16)) return false;
    memcpy(len, b, 4);
    memcpy(buf, b + 8, 8);
    return true;
}

// Overlapped requests complete at once: Internal / InternalHigh set, the event (+24) signalled.
void complete_overlapped(WinProcess* p, u64 ov, u64 bytes) {
    if (!ov) return;
    const u64 status = 0;
    win_write(p, ov, &status, 8);
    win_write(p, ov + 8, &bytes, 8);
    u64 ev = 0;
    if (win_read(p, ov + 24, &ev, 8) && ev)
        if (WinObject* o = win_handle_get(p, ev & ~1ull, WIN_OBJ_EVENT)) o->signaled = 1;
}

WIN_API_STUB(ws2_WSASend, "ws2_32.dll", "WSASend") {
    WinProcess* p = c->proc;
    WinNetSock* s = sock_of(p, c->arg[0]);
    if (!s) return fail(c, WSAENOTSOCK, SOCKET_ERROR_);
    if (s->state != WIN_SOCK_CONNECTED) return fail(c, WSAENOTCONN, SOCKET_ERROR_);
    const u32 count = (u32)c->arg[2] < 64 ? (u32)c->arg[2] : 64;
    u64 total = 0;
    for (u32 i = 0; i < count; ++i) {
        u32 len;
        u64 buf;
        if (!wsabuf(p, c->arg[1], i, &len, &buf) || !bytes_readable(p, buf, len)) return fail(c, WSAEFAULT, SOCKET_ERROR_);
        log_send(p, s, buf, len);
        total += len;
    }
    const u32 t32 = (u32)total;
    if (c->arg[3]) win_write(p, c->arg[3], &t32, 4);
    complete_overlapped(p, c->arg[5], total);
    c->ret = 0;
    return true;
}

WIN_API_STUB(ws2_WSARecv, "ws2_32.dll", "WSARecv") {
    WinProcess* p = c->proc;
    WinNetSock* s = sock_of(p, c->arg[0]);
    if (!s) return fail(c, WSAENOTSOCK, SOCKET_ERROR_);
    if (s->state != WIN_SOCK_CONNECTED) return fail(c, WSAENOTCONN, SOCKET_ERROR_);
    const u32 count = (u32)c->arg[2] < 64 ? (u32)c->arg[2] : 64;
    u32 flags = 0;
    if (c->arg[4]) win_read(p, c->arg[4], &flags, 4);
    u64 total = 0;
    for (u32 i = 0; i < count; ++i) {
        u32 len;
        u64 buf;
        if (!wsabuf(p, c->arg[1], i, &len, &buf)) return fail(c, WSAEFAULT, SOCKET_ERROR_);
        bool fault;
        const u32 n = serve(p, s, buf, len, (flags & 2) != 0, &fault);
        if (fault) return fail(c, WSAEFAULT, SOCKET_ERROR_);
        total += n;
        if (n < len) break;
    }
    const u32 t32 = (u32)total;
    if (c->arg[3]) win_write(p, c->arg[3], &t32, 4);
    complete_overlapped(p, c->arg[5], total);
    c->ret = 0;
    return true;
}

WIN_API_STUB(ws2_shutdown, "ws2_32.dll", "shutdown") {
    if (!sock_of(c->proc, c->arg[0])) return fail(c, WSAENOTSOCK, SOCKET_ERROR_);
    c->ret = 0;
    return true;
}

WIN_API_STUB(ws2_ioctlsocket, "ws2_32.dll", "ioctlsocket") {
    WinProcess* p = c->proc;
    WinNetSock* s = sock_of(p, c->arg[0]);
    if (!s) return fail(c, WSAENOTSOCK, SOCKET_ERROR_);
    const u32 cmd = (u32)c->arg[1];
    u32 v = 0;
    if (cmd == 0x8004667E) {                                       // FIONBIO
        if (!win_read(p, c->arg[2], &v, 4)) return fail(c, WSAEFAULT, SOCKET_ERROR_);
        s->nonblock = v != 0;
    } else if (cmd == 0x4004667F) {                                // FIONREAD
        v = reply_data(s) && s->reply_pos < s->reply_size ? s->reply_size - s->reply_pos : 0;
        if (!win_write(p, c->arg[2], &v, 4)) return fail(c, WSAEFAULT, SOCKET_ERROR_);
    }
    c->ret = 0;
    return true;
}

// WSAIoctl: extension function pointers (ConnectEx, AcceptEx ...) are not offered; everything else succeeds empty.
WIN_API_STUB(ws2_WSAIoctl, "ws2_32.dll", "WSAIoctl") {
    WinProcess* p = c->proc;
    if (!sock_of(p, c->arg[0])) return fail(c, WSAENOTSOCK, SOCKET_ERROR_);
    if ((u32)c->arg[1] == 0xC8000006 || (u32)c->arg[1] == 0xC8000024) return fail(c, WSAEOPNOTSUPP, SOCKET_ERROR_);
    const u32 zero = 0;
    if (c->arg[6]) win_write(p, c->arg[6], &zero, 4);
    c->ret = 0;
    return true;
}

WIN_API_STUB(ws2_setsockopt, "ws2_32.dll", "setsockopt") {
    if (!sock_of(c->proc, c->arg[0])) return fail(c, WSAENOTSOCK, SOCKET_ERROR_);
    c->ret = 0;
    return true;
}

WIN_API_STUB(ws2_getsockopt, "ws2_32.dll", "getsockopt") {
    WinProcess* p = c->proc;
    WinNetSock* s = sock_of(p, c->arg[0]);
    if (!s) return fail(c, WSAENOTSOCK, SOCKET_ERROR_);
    i32 len = 0;
    if (!c->arg[3] || !c->arg[4] || !win_read(p, c->arg[4], &len, 4) || len < 4) return fail(c, WSAEFAULT, SOCKET_ERROR_);
    const u32 opt = (u32)c->arg[2];
    const u32 v = opt == 0x1008 ? s->type : opt == 0x1001 || opt == 0x1002 ? 65536 : 0;   // SO_TYPE, SO_SNDBUF / RCVBUF
    len = 4;
    if (!win_write(p, c->arg[3], &v, 4) || !win_write(p, c->arg[4], &len, 4)) return fail(c, WSAEFAULT, SOCKET_ERROR_);
    c->ret = 0;
    return true;
}

WIN_API_STUB(ws2_getpeername, "ws2_32.dll", "getpeername") {
    WinNetSock* s = sock_of(c->proc, c->arg[0]);
    if (!s) return fail(c, WSAENOTSOCK, SOCKET_ERROR_);
    if (s->state != WIN_SOCK_CONNECTED) return fail(c, WSAENOTCONN, SOCKET_ERROR_);
    if (!put_sockaddr(c->proc, c->arg[1], c->arg[2], s->ip, s->port)) return fail(c, WSAEFAULT, SOCKET_ERROR_);
    c->ret = 0;
    return true;
}

WIN_API_STUB(ws2_getsockname, "ws2_32.dll", "getsockname") {
    WinNetSock* s = sock_of(c->proc, c->arg[0]);
    if (!s) return fail(c, WSAENOTSOCK, SOCKET_ERROR_);
    if (!put_sockaddr(c->proc, c->arg[1], c->arg[2], LOCAL_IP, s->local_port)) return fail(c, WSAEFAULT, SOCKET_ERROR_);
    c->ret = 0;
    return true;
}

// select: every socket in the read / write sets is ready (replies are local), none has an exception.
WIN_API_STUB(ws2_select, "ws2_32.dll", "select") {
    WinProcess* p = c->proc;
    u32 total = 0;
    for (u32 k = 1; k <= 2; ++k) {
        u32 n = 0;
        if (c->arg[k] && win_read(p, c->arg[k], &n, 4)) total += n < 64 ? n : 64;
    }
    const u32 zero = 0;
    if (c->arg[3]) win_write(p, c->arg[3], &zero, 4);
    c->ret = total;
    return true;
}

WIN_API_STUB(ws2_WSAPoll, "ws2_32.dll", "WSAPoll") {
    WinProcess* p = c->proc;
    const u32 n = (u32)c->arg[1] < 1024 ? (u32)c->arg[1] : 1024;
    u32 ready = 0;
    for (u32 i = 0; i < n; ++i) {
        u8 fd[16];
        if (!win_read(p, c->arg[0] + 16ull * i, fd, 16)) return fail(c, WSAEFAULT, SOCKET_ERROR_);
        u16 events;
        memcpy(&events, fd + 8, 2);
        const u16 rev = events & 0x0130;                            // POLLRDNORM | POLLRDBAND | POLLWRNORM
        win_write(p, c->arg[0] + 16ull * i + 10, &rev, 2);
        ready += rev != 0;
    }
    c->ret = ready;
    return true;
}

WIN_API_STUB(ws2_WSAEventSelect, "ws2_32.dll", "WSAEventSelect") {
    WinProcess* p = c->proc;
    WinNetSock* s = sock_of(p, c->arg[0]);
    if (!s) return fail(c, WSAENOTSOCK, SOCKET_ERROR_);
    s->event = c->arg[1];
    s->event_mask = (u32)c->arg[2];
    if (WinObject* o = win_handle_get(p, s->event, WIN_OBJ_EVENT)) o->signaled = 1;   // ready at once
    c->ret = 0;
    return true;
}

WIN_API_STUB(ws2_WSAEnumNetworkEvents, "ws2_32.dll", "WSAEnumNetworkEvents") {
    WinProcess* p = c->proc;
    WinNetSock* s = sock_of(p, c->arg[0]);
    if (!s) return fail(c, WSAENOTSOCK, SOCKET_ERROR_);
    const bool data = reply_data(s) && s->reply_pos < s->reply_size;
    u32 ev = 0x2 | 0x10;                                            // FD_WRITE | FD_CONNECT
    ev |= data ? 0x1 : s->state == WIN_SOCK_CONNECTED ? 0x20 : 0;    // FD_READ, else FD_CLOSE
    u8 rec[44] = {};
    ev &= s->event_mask;
    memcpy(rec, &ev, 4);
    if (!c->arg[2] || !win_write(p, c->arg[2], rec, sizeof(rec))) return fail(c, WSAEFAULT, SOCKET_ERROR_);
    if (c->arg[1])
        if (WinObject* o = win_handle_get(p, c->arg[1], WIN_OBJ_EVENT)) o->signaled = 0;
    c->ret = 0;
    return true;
}

WIN_API_STUB(ws2_WSAAsyncSelect, "ws2_32.dll", "WSAAsyncSelect") {
    if (!sock_of(c->proc, c->arg[0])) return fail(c, WSAENOTSOCK, SOCKET_ERROR_);
    c->ret = 0;                                                     // no windows: the messages never arrive
    return true;
}

// ---- names ----

WIN_API_STUB(ws2_getaddrinfo, "ws2_32.dll", "getaddrinfo") {
    const u32 r = addrinfo_common(c, c->arg[0], c->arg[1], c->arg[2], c->arg[3], false, false, "getaddrinfo");
    win_api_set_last_error(c, r);
    c->ret = r;
    return true;
}
WIN_API_STUB(ws2_GetAddrInfoW, "ws2_32.dll", "GetAddrInfoW") {
    const u32 r = addrinfo_common(c, c->arg[0], c->arg[1], c->arg[2], c->arg[3], true, false, "GetAddrInfoW");
    win_api_set_last_error(c, r);
    c->ret = r;
    return true;
}
// GetAddrInfoExW(name, service, namespace, nspid, hints, result, timeout, overlapped, ...): completes synchronously.
WIN_API_STUB(ws2_GetAddrInfoExW, "ws2_32.dll", "GetAddrInfoExW") {
    const u32 r = addrinfo_common(c, c->arg[0], c->arg[1], c->arg[4], c->arg[5], true, true, "GetAddrInfoExW");
    win_api_set_last_error(c, r);
    c->ret = r;
    return true;
}
WIN_API_STUB(ws2_GetAddrInfoExA, "ws2_32.dll", "GetAddrInfoExA") {
    const u32 r = addrinfo_common(c, c->arg[0], c->arg[1], c->arg[4], c->arg[5], false, true, "GetAddrInfoExA");
    win_api_set_last_error(c, r);
    c->ret = r;
    return true;
}

bool free_ai(WinApiCallCtx* c) {
    win_sb_free(c->proc, c->arg[0]);        // ours: one block per answer (anything else is ignored, as a bad pointer)
    c->ret = 0;
    return true;
}
WIN_API_STUB(ws2_freeaddrinfo, "ws2_32.dll", "freeaddrinfo") { return free_ai(c); }
WIN_API_STUB(ws2_FreeAddrInfoW, "ws2_32.dll", "FreeAddrInfoW") { return free_ai(c); }
WIN_API_STUB(ws2_FreeAddrInfoExW, "ws2_32.dll", "FreeAddrInfoExW") { return free_ai(c); }
WIN_API_STUB(ws2_FreeAddrInfoEx, "ws2_32.dll", "FreeAddrInfoEx") { return free_ai(c); }

// gethostbyname: the per-thread HOSTENT (x64: h_name 0, h_aliases 8, h_addrtype 16, h_length 18, h_addr_list 24).
WIN_API_STUB(ws2_gethostbyname, "ws2_32.dll", "gethostbyname") {
    WinProcess* p = c->proc;
    WinNet* n = win_net(p);
    if (!n || n->startups <= 0) return fail(c, WSANOTINITIALISED, 0);
    char name[256];
    if (!c->arg[0] || !win_sb_read_str(p, c->arg[0], false, name, sizeof(name))) return fail(c, WSAEFAULT, 0);
    u32 ip;
    if (!win_net_parse_ip(name, &ip)) ip = win_net_resolve(p, name, "gethostbyname");
    if (!ip) return fail(c, WSAHOST_NOT_FOUND, 0);
    const u64 va = tls_block(p);
    if (!va) return fail(c, 8, 0);
    u8 b[512] = {};
    const u64 addr = va + 64, list = va + 48, aliases = va + 40, hname = va + 72;
    const u16 type = AF_INET_, len = 4;
    memcpy(b + 0, &hname, 8);
    memcpy(b + 8, &aliases, 8);
    memcpy(b + 16, &type, 2);
    memcpy(b + 18, &len, 2);
    memcpy(b + 24, &list, 8);
    memcpy(b + 48, &addr, 8);                   // h_addr_list = { addr, NULL }, h_aliases = { NULL }
    b[64] = (u8)(ip >> 24);
    b[65] = (u8)(ip >> 16);
    b[66] = (u8)(ip >> 8);
    b[67] = (u8)ip;
    memcpy(b + 72, name, strlen(name) + 1);
    if (!win_write(p, va, b, sizeof(b))) return fail(c, 8, 0);
    c->ret = va;
    return true;
}

WIN_API_STUB(ws2_gethostbyaddr, "ws2_32.dll", "gethostbyaddr") { return fail(c, WSAHOST_NOT_FOUND, 0); }

// Writes `s` (ANSI or UTF-16) into a guest buffer of `cap` characters; false when it doesn't fit / faults.
bool put_text(WinProcess* p, u64 va, u32 cap, const char* s, bool wide) {
    const u32 n = (u32)strlen(s);
    if (!va || cap <= n) return false;
    for (u32 i = 0; i <= n; ++i) {
        const u16 ch = (u8)s[i];
        if (!win_write(p, va + (u64)i * (wide ? 2 : 1), &ch, wide ? 2 : 1)) return false;
    }
    return true;
}

// getnameinfo / GetNameInfoW(sockaddr, length, host, host chars, service, service chars, flags): the fake DNS name
// of the address (numeric with NI_NUMERICHOST or when the name is not known), the port as a number.
bool name_info(WinApiCallCtx* c, bool wide) {
    WinProcess* p = c->proc;
    u16 fam, port;
    u32 ip;
    if (!read_sockaddr(p, c->arg[0], (u32)c->arg[1], &fam, &ip, &port)) return fail(c, WSAEFAULT, WSAEFAULT);
    if (fam != AF_INET_) return fail(c, WSAEAFNOSUPPORT, WSAEAFNOSUPPORT);
    const u32 flags = (u32)c->arg[6];
    char host[300], serv[16];
    const u32 name = flags & 2 ? 0 : win_net_name_of(p, ip);
    if (!name && (flags & 4)) return fail(c, WSAHOST_NOT_FOUND, WSAHOST_NOT_FOUND);       // NI_NAMEREQD
    if (name) snprintf(host, sizeof(host), "%s", win_sb_str(win_sandbox(p), name));
    else snprintf(host, sizeof(host), "%u.%u.%u.%u", ip >> 24, (ip >> 16) & 0xFF, (ip >> 8) & 0xFF, ip & 0xFF);
    snprintf(serv, sizeof(serv), "%u", port);
    if (c->arg[2] && !put_text(p, c->arg[2], (u32)c->arg[3], host, wide)) return fail(c, WSAEFAULT, WSAEFAULT);
    if (c->arg[4] && !put_text(p, c->arg[4], (u32)c->arg[5], serv, wide)) return fail(c, WSAEFAULT, WSAEFAULT);
    return done(c, 0);
}
WIN_API_STUB(ws2_getnameinfo, "ws2_32.dll", "getnameinfo") { return name_info(c, false); }
WIN_API_STUB(ws2_GetNameInfoW, "ws2_32.dll", "GetNameInfoW") { return name_info(c, true); }

// WSAAddressToString(A|W)(sockaddr, length, protocol info, buffer, *length in chars): "a.b.c.d[:port]".
bool addr_to_string(WinApiCallCtx* c, bool wide) {
    WinProcess* p = c->proc;
    u16 fam, port;
    u32 ip, cap = 0;
    if (!read_sockaddr(p, c->arg[0], (u32)c->arg[1], &fam, &ip, &port) || !c->arg[4] || !win_read(p, c->arg[4], &cap, 4))
        return fail(c, WSAEFAULT, SOCKET_ERROR_);
    if (fam != AF_INET_) return fail(c, WSAEINVAL, SOCKET_ERROR_);
    char s[32];
    if (port) snprintf(s, sizeof(s), "%u.%u.%u.%u:%u", ip >> 24, (ip >> 16) & 0xFF, (ip >> 8) & 0xFF, ip & 0xFF, port);
    else snprintf(s, sizeof(s), "%u.%u.%u.%u", ip >> 24, (ip >> 16) & 0xFF, (ip >> 8) & 0xFF, ip & 0xFF);
    const u32 need = (u32)strlen(s) + 1;
    win_write(p, c->arg[4], &need, 4);
    if (!put_text(p, c->arg[3], cap, s, wide)) return fail(c, WSAEFAULT, SOCKET_ERROR_);
    return done(c, 0);
}
WIN_API_STUB(ws2_WSAAddressToStringW, "ws2_32.dll", "WSAAddressToStringW") { return addr_to_string(c, true); }
WIN_API_STUB(ws2_WSAAddressToStringA, "ws2_32.dll", "WSAAddressToStringA") { return addr_to_string(c, false); }

WIN_API_STUB(ws2_gethostname, "ws2_32.dll", "gethostname") {
    static const char k[] = "DESKTOP-PG01";
    if ((i32)c->arg[1] < (i32)sizeof(k)) return fail(c, WSAEFAULT, SOCKET_ERROR_);
    if (!win_write(c->proc, c->arg[0], k, sizeof(k))) return fail(c, WSAEFAULT, SOCKET_ERROR_);
    c->ret = 0;
    return true;
}
WIN_API_STUB(ws2_GetHostNameW, "ws2_32.dll", "GetHostNameW") {
    static const wchar_t k[] = L"DESKTOP-PG01";
    if ((i32)c->arg[1] < (i32)ARRAY_COUNT(k)) return fail(c, WSAEFAULT, SOCKET_ERROR_);
    if (!win_write(c->proc, c->arg[0], k, sizeof(k))) return fail(c, WSAEFAULT, SOCKET_ERROR_);
    c->ret = 0;
    return true;
}

// inet_ntoa(in_addr by value): per-thread buffer, as ws2_32 keeps one.
WIN_API_STUB(ws2_inet_ntoa, "ws2_32.dll", "inet_ntoa") {
    const u32 a = (u32)c->arg[0];               // network order in memory: first octet in the low byte
    char s[20];
    const int n = snprintf(s, sizeof(s), "%u.%u.%u.%u", a & 0xFF, (a >> 8) & 0xFF, (a >> 16) & 0xFF, a >> 24);
    const u64 va = tls_block(c->proc);
    if (!va || !win_write(c->proc, va + 512, s, (u32)n + 1)) return fail(c, 8, 0);
    c->ret = va + 512;
    return true;
}

// mswsock: AcceptEx never gets a connection; TransmitFile is logged as a send of the file's size.
WIN_API_STUB(mswsock_AcceptEx, "mswsock.dll", "AcceptEx") { return fail(c, WSAEOPNOTSUPP, 0); }
WIN_API_STUB(mswsock_TransmitFile, "mswsock.dll", "TransmitFile") {
    WinNetSock* s = sock_of(c->proc, c->arg[0]);
    if (!s) return fail(c, WSAENOTSOCK, 0);
    if (WinSbEvent* ev = net_event(c->proc, WIN_SB_SEND, s)) ev->text = win_sb_text(c->proc, "TransmitFile");
    c->ret = 1;
    return true;
}

// dnsapi: DnsQuery_A / W / UTF8 (name, type, options, extra, PDNS_RECORD* results, reserved). A records only
// (x64 DNS_RECORD: pNext 0, pName 8, wType 16, wDataLength 18, Flags 20, dwTtl 24, Data 32).
bool dns_query(WinApiCallCtx* c, bool wide, const char* api) {
    WinProcess* p = c->proc;
    char name[256];
    if (!win_sb_read_str(p, c->arg[0], wide, name, sizeof(name)) || !c->arg[4]) {
        c->ret = 87;
        return true;
    }
    u32 ip;
    if (!win_net_parse_ip(name, &ip)) ip = win_net_resolve(p, name, api);
    if ((u16)c->arg[1] != 1 || !ip) {           // DNS_TYPE_A
        c->ret = DNS_INFO_NO_RECORDS;
        return true;
    }
    const u32 nl = (u32)strlen(name);
    const u64 va = win_sb_alloc(p, 64 + (nl + 1) * 2);
    if (!va) {
        c->ret = 14;                            // ERROR_OUTOFMEMORY
        return true;
    }
    u8 b[64 + 512] = {};
    const u64 pname = va + 64;
    const u16 type = 1, dlen = 4;
    const u32 flags = 0x2009, ttl = 300;        // section answer, charset (set below)
    memcpy(b + 8, &pname, 8);
    memcpy(b + 16, &type, 2);
    memcpy(b + 18, &dlen, 2);
    memcpy(b + 20, &flags, 4);
    memcpy(b + 24, &ttl, 4);
    b[32] = (u8)(ip >> 24);
    b[33] = (u8)(ip >> 16);
    b[34] = (u8)(ip >> 8);
    b[35] = (u8)ip;
    for (u32 i = 0; i <= nl; ++i) {
        if (wide) {
            const u16 w = (u8)name[i];
            memcpy(b + 64 + 2 * i, &w, 2);
        } else {
            b[64 + i] = (u8)name[i];
        }
    }
    if (!win_write(p, va, b, 64 + (nl + 1) * 2) || !win_write(p, c->arg[4], &va, 8)) {
        c->ret = 87;
        return true;
    }
    c->ret = 0;
    return true;
}
WIN_API_STUB(dnsapi_DnsQuery_A, "dnsapi.dll", "DnsQuery_A") { return dns_query(c, false, "DnsQuery_A"); }
WIN_API_STUB(dnsapi_DnsQuery_UTF8, "dnsapi.dll", "DnsQuery_UTF8") { return dns_query(c, false, "DnsQuery_UTF8"); }
WIN_API_STUB(dnsapi_DnsQuery_W, "dnsapi.dll", "DnsQuery_W") { return dns_query(c, true, "DnsQuery_W"); }
WIN_API_STUB(dnsapi_DnsRecordListFree, "dnsapi.dll", "DnsRecordListFree") {
    win_sb_free(c->proc, c->arg[0]);
    c->ret = 0;
    return true;
}
WIN_API_STUB(dnsapi_DnsFree, "dnsapi.dll", "DnsFree") {
    win_sb_free(c->proc, c->arg[0]);
    c->ret = 0;
    return true;
}

// iphlpapi ICMP echo (ping): every echo is logged and answered at once by the target (1 ms, TTL 128, the request data
// echoed). ICMP_ECHO_REPLY (x64): Address 0, Status 4, RoundTripTime 8, DataSize 12, Data 16, Options 24 (Ttl ...),
// 40 bytes, the data after it.
constexpr u64 ICMP_HANDLE = 0xCD0004;
WIN_API_STUB(iphlpapi_IcmpCreateFile, "iphlpapi.dll", "IcmpCreateFile") { return done(c, ICMP_HANDLE); }
WIN_API_STUB(iphlpapi_IcmpCloseHandle, "iphlpapi.dll", "IcmpCloseHandle") { return done(c, 1); }

bool icmp_echo(WinApiCallCtx* c, u64 event, u32 dest, u64 data, u32 size, u64 reply, u32 reply_size) {
    WinProcess* p = c->proc;
    if (c->arg[0] != ICMP_HANDLE) return fail(c, 6, 0);                // ERROR_INVALID_HANDLE
    const u32 ip = (dest & 0xFF) << 24 | (dest & 0xFF00) << 8 | (dest >> 8 & 0xFF00) | dest >> 24;
    if (WinSbEvent* ev = win_sb_event(p, WIN_SB_SEND)) {
        ev->proto = WIN_SB_ICMP;
        ev->ip = ip;
        ev->bytes = size;
        ev->text = win_net_name_of(p, ip);
    }
    if (size > 65500 || reply_size < 40 + size + 8) return fail(c, 122, 0);          // ERROR_INSUFFICIENT_BUFFER
    u8 rec[40] = {};
    const u32 status = 0, rtt = 1;
    const u16 ds = (u16)size;
    const u64 dva = reply + 40;
    memcpy(rec, &dest, 4);
    memcpy(rec + 4, &status, 4);
    memcpy(rec + 8, &rtt, 4);
    memcpy(rec + 12, &ds, 2);
    memcpy(rec + 16, &dva, 8);
    rec[24] = 128;                                                      // TTL
    if (!win_write(p, reply, rec, sizeof(rec))) return fail(c, 998, 0);
    for (u32 o = 0; o < size; o += 256) {                               // echo the request data
        u8 chunk[256];
        const u32 n = size - o < sizeof(chunk) ? size - o : (u32)sizeof(chunk);
        if (!win_read(p, data + o, chunk, n) || !win_write(p, dva + o, chunk, n)) return fail(c, 998, 0);
    }
    if (event) {                                                        // asynchronous form: done already
        if (WinObject* o = win_handle_get(p, event, WIN_OBJ_EVENT)) o->signaled = 1;
        return fail(c, 997, 0);                                         // ERROR_IO_PENDING
    }
    return done(c, 1);
}
// IcmpSendEcho(handle, dest, data, size, options, reply, reply size, timeout)
WIN_API_STUB(iphlpapi_IcmpSendEcho, "iphlpapi.dll", "IcmpSendEcho") {
    return icmp_echo(c, 0, (u32)c->arg[1], c->arg[2], (u16)c->arg[3], c->arg[5], (u32)c->arg[6]);
}
// IcmpSendEcho2(handle, event, apc, apc context, dest, data, size, options, reply, reply size, timeout)
WIN_API_STUB(iphlpapi_IcmpSendEcho2, "iphlpapi.dll", "IcmpSendEcho2") {
    return icmp_echo(c, c->arg[1], (u32)c->arg[4], c->arg[5], (u16)c->arg[6], c->arg[8], (u32)c->arg[9]);
}
// IcmpSendEcho2Ex(handle, event, apc, apc context, source, dest, data, size, options, reply, reply size, timeout)
WIN_API_STUB(iphlpapi_IcmpSendEcho2Ex, "iphlpapi.dll", "IcmpSendEcho2Ex") {
    return icmp_echo(c, c->arg[1], (u32)c->arg[5], c->arg[6], (u16)c->arg[7], c->arg[9], (u32)c->arg[10]);
}
WIN_API_STUB(iphlpapi_IcmpParseReplies, "iphlpapi.dll", "IcmpParseReplies") { return done(c, 1); }

}  // namespace

// ---- shared (net_int.h / sandbox.h) ----

WinNet* win_net(WinProcess* p) {
    WinSandbox* s = win_sandbox(p);
    if (!s) return nullptr;
    if (!s->net) s->net = (WinNet*)calloc(1, sizeof(WinNet));
    return s->net;
}

void win_net_free(WinSandbox* s) {
    if (!s || !s->net) return;
    vec_free(&s->net->names);
    vec_free(&s->net->socks);
    vec_free(&s->net->tls);
    vec_free(&s->net->http);
    vec_free(&s->net->synth);
    free(s->net);
    s->net = nullptr;
}

bool win_net_parse_ip(const char* s, u32* ip) {
    u32 v = 0;
    for (u32 part = 0; part < 4; ++part) {
        if (*s < '0' || *s > '9') return false;
        u32 x = 0, digits = 0;
        while (*s >= '0' && *s <= '9' && digits < 4) x = x * 10 + (u32)(*s++ - '0'), ++digits;
        if (x > 255 || digits > 3) return false;
        v = v << 8 | x;
        if (part < 3 && *s++ != '.') return false;
    }
    if (*s) return false;
    *ip = v;
    return true;
}

u32 win_net_resolve(WinProcess* p, const char* name, const char* api) {
    WinSandbox* s = win_sandbox(p);
    WinNet* n = win_net(p);
    if (!s || !n || !name || !*name) return 0;
    u32 ip = 0;
    bool known = false;
    for (u32 i = 0; i < n->names.count; ++i)
        if (!_stricmp(win_sb_str(s, n->names.data[i].text), name)) {
            ip = n->names.data[i].ip;
            known = true;
            break;
        }
    if (!known) {
        if (!_stricmp(name, "localhost")) ip = 0x7F000001;
        else if (s->cfg.sinkhole_ip) ip = s->cfg.sinkhole_ip;
        else ip = n->names.count < 254 ? 0xC0000201 + n->names.count : 0xC00002FE;      // 192.0.2.1 ..
        if (n->names.count < MAX_NAMES) vec_push(&n->names, WinNetName{ lower_text(p, name), ip });
    }
    if (WinSbEvent* ev = win_sb_event(p, WIN_SB_DNS)) {
        ev->ip = ip;
        ev->text = lower_text(p, name);
        ev->value2 = win_sb_text(p, api);       // text offset of the API that asked
    }
    return ip;
}

u32 win_net_name_of(WinProcess* p, u32 ip) {
    WinNet* n = win_net(p);
    if (!n) return 0;
    for (u32 i = n->names.count; i-- > 0;)
        if (n->names.data[i].ip == ip) return n->names.data[i].text;
    return 0;
}

u32 win_net_host_text(WinProcess* p, const char* host) {
    u32 ip;
    if (win_net_parse_ip(host, &ip)) return lower_text(p, host);
    win_net_resolve(p, host, "http");
    return lower_text(p, host);
}

const u8* win_net_reply(WinProcess* p, u32 name, u16 port, bool udp, u32* size) {
    WinSandbox* s = win_sandbox(p);
    *size = 0;
    if (!s) return nullptr;
    const char* host = win_sb_str(s, name);
    for (u32 i = 0; i < s->cfg.reply_count; ++i) {
        const WinNetReply& r = s->cfg.replies[i];
        if (r.port && r.port != port) continue;
        if (r.host && r.host[0] && _stricmp(r.host, host)) continue;
        *size = r.size;
        return r.data;
    }
    if (udp) return nullptr;
    *size = (u32)strlen(WIN_NET_DEFAULT_REPLY);
    return (const u8*)WIN_NET_DEFAULT_REPLY;
}
