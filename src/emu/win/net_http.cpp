// Fake network, HTTP level (sandbox.h): wininet / winhttp / urlmon exports answered on the host. A request is logged
// as an HTTP event (verb + URL, request body size and first bytes; TLS never happens, so HTTPS requests are seen in
// plain text) and answered from the canned replies: a reply starting with "HTTP/" gives status and headers, anything
// else is the body of a "200 OK". Handles are opaque values from a small table. urlmon's URLDownloadToFile writes the
// body into the virtual file system (logged as a file write).
#include "emu/win/net_int.h"
#include "core/file.h"
#include "emu/win/sys.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

constexpr u64 HANDLE_BASE = 0xCC0000;
constexpr u32 MAX_HANDLES = 4096;
constexpr u32 ERROR_INVALID_HANDLE_ = 6, ERROR_INSUFFICIENT_BUFFER_ = 122, ERROR_INVALID_PARAMETER_ = 87;
constexpr u32 ERROR_INTERNET_NAME_NOT_RESOLVED = 12007, ERROR_INTERNET_INVALID_OPTION = 12009,
              ERROR_HTTP_HEADER_NOT_FOUND = 12150;

bool fail(WinApiCallCtx* c, u32 err, u64 ret) {
    win_api_set_last_error(c, err);
    c->ret = ret;
    return true;
}
bool ok(WinApiCallCtx* c, u64 ret) {
    win_api_set_last_error(c, 0);
    c->ret = ret;
    return true;
}

WinHttpH* handle_of(WinProcess* p, u64 h, i32 kind = -1) {
    WinNet* n = win_net(p);
    if (!n || h < HANDLE_BASE + 4 || (h - HANDLE_BASE) % 4) return nullptr;
    const u64 i = (h - HANDLE_BASE) / 4 - 1;
    if (i >= n->http.count) return nullptr;
    WinHttpH* x = &n->http.data[i];
    if (x->closed || (kind >= 0 && x->kind != (u8)kind)) return nullptr;
    return x;
}

WinHttpH* new_handle(WinProcess* p, u8 kind, bool winhttp, u64* out) {
    WinNet* n = win_net(p);
    if (!n || n->http.count >= MAX_HANDLES) return nullptr;
    WinHttpH* x = vec_push(&n->http);
    if (!x) return nullptr;
    *x = {};
    x->kind = kind;
    x->winhttp = winhttp;
    *out = HANDLE_BASE + 4ull * n->http.count;
    x->handle = *out;
    return x;
}

// Splits the canned reply for (host, port) into status / headers / body.
void attach_reply(WinProcess* p, WinHttpH* r) {
    u32 size = 0;
    const u8* d = win_net_reply(p, r->host, r->port, false, &size);
    r->status = 200;
    r->head = nullptr;
    r->head_size = 0;
    r->body = d;
    r->body_size = size;
    r->body_pos = 0;
    if (!d || size < 5 || memcmp(d, "HTTP/", 5)) return;
    const u8* sp = (const u8*)memchr(d, ' ', size);
    if (sp) r->status = (u32)strtoul((const char*)sp + 1, nullptr, 10);
    u32 end = size;
    for (u32 i = 0; i + 3 < size; ++i)
        if (!memcmp(d + i, "\r\n\r\n", 4)) {
            end = i + 4;
            break;
        }
    r->head = d;
    r->head_size = end;
    r->body = d + end;
    r->body_size = size - end;
}

// The request goes out: DNS + the HTTP event.
void send_request(WinProcess* p, WinHttpH* r, u64 body, u32 body_len) {
    WinSandbox* s = win_sandbox(p);
    char url[700];
    snprintf(url, sizeof(url), "%s %s://%s:%u%s", r->verb ? win_sb_str(s, r->verb) : "GET", r->https ? "https" : "http",
             win_sb_str(s, r->host), r->port, r->path ? win_sb_str(s, r->path) : "/");
    attach_reply(p, r);
    r->sent = true;
    WinSbEvent* ev = win_sb_event(p, WIN_SB_HTTP);
    if (!ev) return;
    ev->proto = r->https ? WIN_SB_HTTPS : WIN_SB_HTTP_PLAIN;
    ev->port = r->port;
    u32 ip = 0;
    if (!win_net_parse_ip(win_sb_str(s, r->host), &ip)) {
        WinNet* n = win_net(p);
        for (u32 i = 0; n && i < n->names.count; ++i)
            if (n->names.data[i].text == r->host || !strcmp(win_sb_str(s, n->names.data[i].text), win_sb_str(s, r->host)))
                ip = n->names.data[i].ip;
    }
    ev->ip = ip;
    ev->text = win_sb_text(p, url);
    ev->value = r->status;
    ev->bytes = body_len;
    if (body && body_len) {
        u8 head[WIN_SB_DATA_HEAD];
        const u32 n = body_len < sizeof(head) ? body_len : (u32)sizeof(head);
        if (win_read(p, body, head, n)) win_sb_data(p, ev, head, n);
    }
    r->event = s->events.count;     // index + 1 of the event just added
}

u32 read_body(WinProcess* p, WinHttpH* r, u64 buf, u32 want, bool* fault) {
    *fault = false;
    if (!r->body || r->body_pos >= r->body_size) return 0;
    u32 n = r->body_size - r->body_pos;
    if (n > want) n = want;
    if (n && !win_write(p, buf, r->body + r->body_pos, n)) {
        *fault = true;
        return 0;
    }
    if (n)
        if (WinSbEvent* ev = win_sb_event(p, WIN_SB_RECV)) {
            ev->proto = r->https ? WIN_SB_HTTPS : WIN_SB_HTTP_PLAIN;
            ev->port = r->port;
            ev->text = r->host;
            ev->bytes = n;
            win_sb_data(p, ev, r->body + r->body_pos, n);
        }
    r->body_pos += n;
    return n;
}

// "scheme://host[:port]/path" -> parts (host lower-cased by the text helper). False when it is no http(s) URL.
bool parse_url(const char* url, char* host, u32 hcap, u16* port, bool* https, const char** path) {
    const char* p = url;
    *https = false;
    if (!_strnicmp(p, "https://", 8)) {
        *https = true;
        p += 8;
    } else if (!_strnicmp(p, "http://", 7)) {
        p += 7;
    } else {
        return false;
    }
    const char* at = p;
    for (const char* q = p; *q && *q != '/'; ++q)
        if (*q == '@') at = q + 1;          // user:password@
    p = at;
    u32 n = 0;
    while (*p && *p != '/' && *p != ':' && *p != '?' && n + 1 < hcap) host[n++] = *p++;
    host[n] = 0;
    *port = *https ? 443 : 80;
    if (*p == ':') {
        *port = (u16)strtoul(p + 1, nullptr, 10);
        while (*p && *p != '/' && *p != '?') ++p;
    }
    *path = *p ? p : "/";
    return n > 0;
}

// ---- headers (HttpQueryInfo / WinHttpQueryHeaders) ----

u32 headers_text(const WinHttpH* r, char* out, u32 cap) {
    if (r->head) {
        const u32 n = r->head_size < cap - 1 ? r->head_size : cap - 1;
        memcpy(out, r->head, n);
        out[n] = 0;
        return n;
    }
    const int n = snprintf(out, cap, "HTTP/1.1 %u OK\r\nContent-Length: %u\r\n\r\n", r->status, r->body_size);
    return n > 0 ? (u32)n : 0;
}

// Value of header `name` in the reply headers ("" + false when missing).
bool header_value(const WinHttpH* r, const char* name, char* out, u32 cap) {
    char h[2048];
    headers_text(r, h, sizeof(h));
    const u32 nl = (u32)strlen(name);
    for (char* line = strstr(h, "\r\n"); line; line = strstr(line + 2, "\r\n")) {
        char* l = line + 2;
        if (!_strnicmp(l, name, nl) && l[nl] == ':') {
            l += nl + 1;
            while (*l == ' ') ++l;
            u32 n = 0;
            while (l[n] && l[n] != '\r' && n + 1 < cap) {
                out[n] = l[n];
                ++n;
            }
            out[n] = 0;
            return true;
        }
    }
    out[0] = 0;
    return false;
}

// Answers an info level: number (FLAG_NUMBER) or string, A or W, into the guest buffer.
bool query_info(WinApiCallCtx* c, WinHttpH* r, u32 level, u64 name_va, u64 buf, u64 lenp, bool wide) {
    WinProcess* p = c->proc;
    const u32 id = level & 0xFFFF;
    const bool number = (level & 0x20000000) != 0;
    char v[2048];
    v[0] = 0;
    bool found = true;
    switch (id) {
    case 19: snprintf(v, sizeof(v), "%u", r->status); break;                          // STATUS_CODE
    case 20: snprintf(v, sizeof(v), "%s", r->status == 200 ? "OK" : "Status"); break;  // STATUS_TEXT
    case 18: snprintf(v, sizeof(v), "HTTP/1.1"); break;                                // VERSION
    case 5:                                                                            // CONTENT_LENGTH
        if (!header_value(r, "Content-Length", v, sizeof(v))) snprintf(v, sizeof(v), "%u", r->body_size);
        break;
    case 1: found = header_value(r, "Content-Type", v, sizeof(v)); break;
    case 21:
    case 22: headers_text(r, v, sizeof(v)); break;                                     // RAW_HEADERS(_CRLF)
    case 0xFFFF: {                                                                     // CUSTOM: name given
        char nm[128];
        win_sb_read_str(p, name_va ? name_va : buf, wide, nm, sizeof(nm));     // winhttp: name argument; wininet: buffer
        found = nm[0] && header_value(r, nm, v, sizeof(v));
        break;
    }
    default: found = false; break;
    }
    if (!found) return fail(c, ERROR_HTTP_HEADER_NOT_FOUND, 0);
    u32 cap = 0;
    if (!lenp || !win_read(p, lenp, &cap, 4)) return fail(c, ERROR_INVALID_PARAMETER_, 0);
    if (number) {
        const u32 x = (u32)strtoul(v, nullptr, 10);
        if (cap < 4 || !buf) {
            const u32 need = 4;
            win_write(p, lenp, &need, 4);
            return fail(c, ERROR_INSUFFICIENT_BUFFER_, 0);
        }
        const u32 four = 4;
        if (!win_write(p, buf, &x, 4) || !win_write(p, lenp, &four, 4)) return fail(c, ERROR_INVALID_PARAMETER_, 0);
        return ok(c, 1);
    }
    const u32 len = (u32)strlen(v), unit = wide ? 2 : 1;
    if (!buf || cap < (len + 1) * unit) {
        const u32 need = (len + 1) * unit;
        win_write(p, lenp, &need, 4);
        return fail(c, ERROR_INSUFFICIENT_BUFFER_, 0);
    }
    for (u32 i = 0; i <= len; ++i) {
        const u16 ch = (u8)v[i];
        if (!win_write(p, buf + (u64)i * unit, &ch, unit)) return fail(c, ERROR_INVALID_PARAMETER_, 0);
    }
    const u32 put = len * unit;
    win_write(p, lenp, &put, 4);
    return ok(c, 1);
}

u32 text_arg(WinProcess* p, u64 va, bool wide) {
    char s[600];
    if (!va || !win_sb_read_str(p, va, wide, s, sizeof(s))) return 0;
    return win_sb_text(p, s);
}

// ---- wininet ----

bool inet_open(WinApiCallCtx* c, bool wide) {
    u64 h;
    WinHttpH* x = new_handle(c->proc, WIN_HTTP_SESSION, false, &h);
    if (!x) return fail(c, 8, 0);
    x->agent = text_arg(c->proc, c->arg[0], wide);
    return ok(c, h);
}
WIN_API_STUB(wininet_InternetOpenA, "wininet.dll", "InternetOpenA") { return inet_open(c, false); }
WIN_API_STUB(wininet_InternetOpenW, "wininet.dll", "InternetOpenW") { return inet_open(c, true); }

// InternetConnect(session, server, port, user, password, service, flags, context)
bool inet_connect(WinApiCallCtx* c, bool wide) {
    WinProcess* p = c->proc;
    if (!handle_of(p, c->arg[0], WIN_HTTP_SESSION)) return fail(c, ERROR_INVALID_HANDLE_, 0);
    char host[256];
    if (!win_sb_read_str(p, c->arg[1], wide, host, sizeof(host)) || !host[0]) return fail(c, ERROR_INTERNET_NAME_NOT_RESOLVED, 0);
    u64 h;
    WinHttpH* x = new_handle(p, WIN_HTTP_CONNECT, false, &h);
    if (!x) return fail(c, 8, 0);
    x->host = win_net_host_text(p, host);
    x->port = (u16)c->arg[2] ? (u16)c->arg[2] : 80;
    x->https = x->port == 443;
    return ok(c, h);
}
WIN_API_STUB(wininet_InternetConnectA, "wininet.dll", "InternetConnectA") { return inet_connect(c, false); }
WIN_API_STUB(wininet_InternetConnectW, "wininet.dll", "InternetConnectW") { return inet_connect(c, true); }

// HttpOpenRequest(connect, verb, object, version, referrer, accept types, flags, context)
bool http_open_request(WinApiCallCtx* c, bool wide, bool winhttp) {
    WinProcess* p = c->proc;
    const WinHttpH* con = handle_of(p, c->arg[0], WIN_HTTP_CONNECT);
    if (!con) return fail(c, ERROR_INVALID_HANDLE_, 0);
    const WinHttpH copy = *con;
    u64 h;
    WinHttpH* x = new_handle(p, WIN_HTTP_REQUEST, winhttp, &h);
    if (!x) return fail(c, 8, 0);
    x->host = copy.host;
    x->port = copy.port;
    x->https = copy.https || (c->arg[6] & 0x00800000);              // INTERNET_FLAG_SECURE / WINHTTP_FLAG_SECURE
    x->verb = text_arg(p, c->arg[1], wide);
    x->path = text_arg(p, c->arg[2], wide);
    return ok(c, h);
}
WIN_API_STUB(wininet_HttpOpenRequestA, "wininet.dll", "HttpOpenRequestA") { return http_open_request(c, false, false); }
WIN_API_STUB(wininet_HttpOpenRequestW, "wininet.dll", "HttpOpenRequestW") { return http_open_request(c, true, false); }

// HttpSendRequest(request, headers, headers length, optional, optional length)
bool http_send(WinApiCallCtx* c) {
    WinHttpH* r = handle_of(c->proc, c->arg[0], WIN_HTTP_REQUEST);
    if (!r) return fail(c, ERROR_INVALID_HANDLE_, 0);
    send_request(c->proc, r, c->arg[3], (u32)c->arg[4]);
    return ok(c, 1);
}
WIN_API_STUB(wininet_HttpSendRequestA, "wininet.dll", "HttpSendRequestA") { return http_send(c); }
WIN_API_STUB(wininet_HttpSendRequestW, "wininet.dll", "HttpSendRequestW") { return http_send(c); }
bool http_send_ex(WinApiCallCtx* c) {
    WinHttpH* r = handle_of(c->proc, c->arg[0], WIN_HTTP_REQUEST);
    if (!r) return fail(c, ERROR_INVALID_HANDLE_, 0);
    send_request(c->proc, r, 0, 0);
    return ok(c, 1);
}
WIN_API_STUB(wininet_HttpSendRequestExA, "wininet.dll", "HttpSendRequestExA") { return http_send_ex(c); }
WIN_API_STUB(wininet_HttpSendRequestExW, "wininet.dll", "HttpSendRequestExW") { return http_send_ex(c); }
WIN_API_STUB(wininet_HttpEndRequestA, "wininet.dll", "HttpEndRequestA") { return ok(c, 1); }
WIN_API_STUB(wininet_HttpEndRequestW, "wininet.dll", "HttpEndRequestW") { return ok(c, 1); }

// Request body written after HttpSendRequestEx / WinHttpSendRequest: counted on the request's event.
bool write_body(WinApiCallCtx* c, u64 h, u64 buf, u32 len, u64 written) {
    WinProcess* p = c->proc;
    WinHttpH* r = handle_of(p, h, WIN_HTTP_REQUEST);
    if (!r) return fail(c, ERROR_INVALID_HANDLE_, 0);
    WinSandbox* s = win_sandbox(p);
    if (s && r->event && r->event <= s->events.count) {
        WinSbEvent* ev = &s->events.data[r->event - 1];
        if (!ev->data_len && buf && len) {
            u8 head[WIN_SB_DATA_HEAD];
            const u32 n = len < sizeof(head) ? len : (u32)sizeof(head);
            if (win_read(p, buf, head, n)) win_sb_data(p, ev, head, n);
        }
        ev->bytes += len;
    }
    if (written) win_write(p, written, &len, 4);
    return ok(c, 1);
}
WIN_API_STUB(wininet_InternetWriteFile, "wininet.dll", "InternetWriteFile") {
    return write_body(c, c->arg[0], c->arg[1], (u32)c->arg[2], c->arg[3]);
}

// InternetOpenUrl(session, url, headers, headers length, flags, context)
bool open_url(WinApiCallCtx* c, bool wide) {
    WinProcess* p = c->proc;
    if (!handle_of(p, c->arg[0], WIN_HTTP_SESSION)) return fail(c, ERROR_INVALID_HANDLE_, 0);
    char url[600], host[256];
    u16 port;
    bool https;
    const char* path;
    if (!win_sb_read_str(p, c->arg[1], wide, url, sizeof(url)) || !parse_url(url, host, sizeof(host), &port, &https, &path))
        return fail(c, 12006, 0);                                   // ERROR_INTERNET_UNRECOGNIZED_SCHEME
    u64 h;
    WinHttpH* x = new_handle(p, WIN_HTTP_REQUEST, false, &h);
    if (!x) return fail(c, 8, 0);
    x->host = win_net_host_text(p, host);
    x->port = port;
    x->https = https;
    x->path = win_sb_text(p, path);
    send_request(p, x, 0, 0);
    return ok(c, h);
}
WIN_API_STUB(wininet_InternetOpenUrlA, "wininet.dll", "InternetOpenUrlA") { return open_url(c, false); }
WIN_API_STUB(wininet_InternetOpenUrlW, "wininet.dll", "InternetOpenUrlW") { return open_url(c, true); }

// InternetReadFile(request, buffer, to read, *read)
WIN_API_STUB(wininet_InternetReadFile, "wininet.dll", "InternetReadFile") {
    WinHttpH* r = handle_of(c->proc, c->arg[0], WIN_HTTP_REQUEST);
    if (!r) return fail(c, ERROR_INVALID_HANDLE_, 0);
    bool fault;
    const u32 n = read_body(c->proc, r, c->arg[1], (u32)c->arg[2], &fault);
    if (fault || !win_net_put(c->proc, c->arg[3], &n, 4)) return fail(c, ERROR_INVALID_PARAMETER_, 0);
    return ok(c, 1);
}

bool data_available(WinApiCallCtx* c) {
    WinHttpH* r = handle_of(c->proc, c->arg[0], WIN_HTTP_REQUEST);
    if (!r) return fail(c, ERROR_INVALID_HANDLE_, 0);
    const u32 n = r->body && r->body_pos < r->body_size ? r->body_size - r->body_pos : 0;
    if (c->arg[1] && !win_write(c->proc, c->arg[1], &n, 4)) return fail(c, ERROR_INVALID_PARAMETER_, 0);
    return ok(c, 1);
}
WIN_API_STUB(wininet_InternetQueryDataAvailable, "wininet.dll", "InternetQueryDataAvailable") { return data_available(c); }

// HttpQueryInfo(request, level, buffer, *length, *index)
WIN_API_STUB(wininet_HttpQueryInfoA, "wininet.dll", "HttpQueryInfoA") {
    WinHttpH* r = handle_of(c->proc, c->arg[0], WIN_HTTP_REQUEST);
    if (!r || !r->sent) return fail(c, ERROR_INVALID_HANDLE_, 0);
    return query_info(c, r, (u32)c->arg[1], 0, c->arg[2], c->arg[3], false);
}
WIN_API_STUB(wininet_HttpQueryInfoW, "wininet.dll", "HttpQueryInfoW") {
    WinHttpH* r = handle_of(c->proc, c->arg[0], WIN_HTTP_REQUEST);
    if (!r || !r->sent) return fail(c, ERROR_INVALID_HANDLE_, 0);
    return query_info(c, r, (u32)c->arg[1], 0, c->arg[2], c->arg[3], true);
}

bool close_handle(WinApiCallCtx* c) {
    WinHttpH* x = handle_of(c->proc, c->arg[0]);
    if (!x) return fail(c, ERROR_INVALID_HANDLE_, 0);
    x->closed = true;
    return ok(c, 1);
}
WIN_API_STUB(wininet_InternetCloseHandle, "wininet.dll", "InternetCloseHandle") { return close_handle(c); }
WIN_API_STUB(wininet_InternetSetOptionA, "wininet.dll", "InternetSetOptionA") { return ok(c, 1); }
WIN_API_STUB(wininet_InternetSetOptionW, "wininet.dll", "InternetSetOptionW") { return ok(c, 1); }
WIN_API_STUB(wininet_InternetQueryOptionA, "wininet.dll", "InternetQueryOptionA") { return fail(c, ERROR_INTERNET_INVALID_OPTION, 0); }
WIN_API_STUB(wininet_InternetQueryOptionW, "wininet.dll", "InternetQueryOptionW") { return fail(c, ERROR_INTERNET_INVALID_OPTION, 0); }
WIN_API_STUB(wininet_InternetSetStatusCallbackA, "wininet.dll", "InternetSetStatusCallbackA") { return ok(c, 0); }
WIN_API_STUB(wininet_InternetSetStatusCallbackW, "wininet.dll", "InternetSetStatusCallbackW") { return ok(c, 0); }
WIN_API_STUB(wininet_HttpAddRequestHeadersA, "wininet.dll", "HttpAddRequestHeadersA") { return ok(c, 1); }
WIN_API_STUB(wininet_HttpAddRequestHeadersW, "wininet.dll", "HttpAddRequestHeadersW") { return ok(c, 1); }
WIN_API_STUB(wininet_InternetCheckConnectionA, "wininet.dll", "InternetCheckConnectionA") { return ok(c, 1); }
WIN_API_STUB(wininet_InternetCheckConnectionW, "wininet.dll", "InternetCheckConnectionW") { return ok(c, 1); }
// InternetGetConnectedState(*flags, reserved): connected through a LAN.
WIN_API_STUB(wininet_InternetGetConnectedState, "wininet.dll", "InternetGetConnectedState") {
    const u32 lan = 2;
    if (c->arg[0]) win_write(c->proc, c->arg[0], &lan, 4);
    return ok(c, 1);
}

// ---- winhttp ----

WIN_API_STUB(winhttp_WinHttpOpen, "winhttp.dll", "WinHttpOpen") {
    u64 h;
    WinHttpH* x = new_handle(c->proc, WIN_HTTP_SESSION, true, &h);
    if (!x) return fail(c, 8, 0);
    x->agent = text_arg(c->proc, c->arg[0], true);
    return ok(c, h);
}

// WinHttpConnect(session, server, port, reserved)
WIN_API_STUB(winhttp_WinHttpConnect, "winhttp.dll", "WinHttpConnect") {
    WinProcess* p = c->proc;
    if (!handle_of(p, c->arg[0], WIN_HTTP_SESSION)) return fail(c, ERROR_INVALID_HANDLE_, 0);
    char host[256];
    if (!win_sb_read_str(p, c->arg[1], true, host, sizeof(host)) || !host[0]) return fail(c, 12005, 0);   // INVALID_URL
    u64 h;
    WinHttpH* x = new_handle(p, WIN_HTTP_CONNECT, true, &h);
    if (!x) return fail(c, 8, 0);
    x->host = win_net_host_text(p, host);
    x->port = (u16)c->arg[2] ? (u16)c->arg[2] : 80;
    x->https = x->port == 443;
    return ok(c, h);
}

WIN_API_STUB(winhttp_WinHttpOpenRequest, "winhttp.dll", "WinHttpOpenRequest") { return http_open_request(c, true, true); }

// WinHttpSendRequest(request, headers, headers length, optional, optional length, total length, context)
WIN_API_STUB(winhttp_WinHttpSendRequest, "winhttp.dll", "WinHttpSendRequest") { return http_send(c); }
WIN_API_STUB(winhttp_WinHttpWriteData, "winhttp.dll", "WinHttpWriteData") {
    return write_body(c, c->arg[0], c->arg[1], (u32)c->arg[2], c->arg[3]);
}
WIN_API_STUB(winhttp_WinHttpReceiveResponse, "winhttp.dll", "WinHttpReceiveResponse") {
    WinHttpH* r = handle_of(c->proc, c->arg[0], WIN_HTTP_REQUEST);
    if (!r || !r->sent) return fail(c, ERROR_INVALID_HANDLE_, 0);
    return ok(c, 1);
}
// WinHttpQueryHeaders(request, level, name, buffer, *length, *index)
WIN_API_STUB(winhttp_WinHttpQueryHeaders, "winhttp.dll", "WinHttpQueryHeaders") {
    WinHttpH* r = handle_of(c->proc, c->arg[0], WIN_HTTP_REQUEST);
    if (!r || !r->sent) return fail(c, ERROR_INVALID_HANDLE_, 0);
    return query_info(c, r, (u32)c->arg[1], c->arg[2], c->arg[3], c->arg[4], true);
}
WIN_API_STUB(winhttp_WinHttpQueryDataAvailable, "winhttp.dll", "WinHttpQueryDataAvailable") { return data_available(c); }
// WinHttpReadData(request, buffer, to read, *read)
WIN_API_STUB(winhttp_WinHttpReadData, "winhttp.dll", "WinHttpReadData") {
    WinHttpH* r = handle_of(c->proc, c->arg[0], WIN_HTTP_REQUEST);
    if (!r) return fail(c, ERROR_INVALID_HANDLE_, 0);
    bool fault;
    const u32 n = read_body(c->proc, r, c->arg[1], (u32)c->arg[2], &fault);
    if (fault || (c->arg[3] && !win_write(c->proc, c->arg[3], &n, 4))) return fail(c, ERROR_INVALID_PARAMETER_, 0);
    return ok(c, 1);
}
WIN_API_STUB(winhttp_WinHttpCloseHandle, "winhttp.dll", "WinHttpCloseHandle") { return close_handle(c); }
WIN_API_STUB(winhttp_WinHttpSetOption, "winhttp.dll", "WinHttpSetOption") { return ok(c, 1); }
WIN_API_STUB(winhttp_WinHttpSetTimeouts, "winhttp.dll", "WinHttpSetTimeouts") { return ok(c, 1); }
WIN_API_STUB(winhttp_WinHttpAddRequestHeaders, "winhttp.dll", "WinHttpAddRequestHeaders") { return ok(c, 1); }
WIN_API_STUB(winhttp_WinHttpSetStatusCallback, "winhttp.dll", "WinHttpSetStatusCallback") { return ok(c, 0); }
WIN_API_STUB(winhttp_WinHttpQueryOption, "winhttp.dll", "WinHttpQueryOption") { return fail(c, 12018, 0); }  // INCORRECT_HANDLE_TYPE

// ---- urlmon ----

// Writes the reply body of a GET of `url` into the VFS at `path` (DOS path; relative to the sample's folder).
u32 download(WinProcess* p, const char* url, const wchar_t* path_in) {
    char host[256];
    u16 port;
    bool https;
    const char* path;
    if (!parse_url(url, host, sizeof(host), &port, &https, &path)) return 0x800C0005;     // INET_E_RESOURCE_NOT_FOUND
    WinNet* n = win_net(p);
    if (!n) return 0x8007000E;
    WinHttpH r = {};
    r.host = win_net_host_text(p, host);
    r.port = port;
    r.https = https;
    r.path = win_sb_text(p, path);
    send_request(p, &r, 0, 0);
    if (!p->vfs || !p->boot) return 0x800C0008;                    // INET_E_DOWNLOAD_FAILURE
    wchar_t full[600];
    if (path_in[0] && path_in[1] == L':') wcsncpy_s(full, ARRAY_COUNT(full), path_in, _TRUNCATE);
    else {
        wchar_t dir[260];
        wcsncpy_s(dir, ARRAY_COUNT(dir), p->boot->image_path, _TRUNCATE);
        wchar_t* slash = wcsrchr(dir, L'\\');
        if (slash) slash[1] = 0;
        _snwprintf_s(full, ARRAY_COUNT(full), _TRUNCATE, L"%s%s", dir, path_in);
    }
    u32 node = 0, action = 0, put = 0;
    if (win_vfs_open(p->vfs, full, (u32)wcslen(full), WIN_FILE_OVERWRITE_IF, WIN_FILE_NON_DIRECTORY_FILE, &node, &action) ||
        win_vfs_set_size(p->vfs, node, 0) ||
        (r.body_size && win_vfs_write(p->vfs, node, 0, r.body, r.body_size, &put)))
        return 0x800C0008;
    if (WinSbEvent* ev = win_sb_event(p, WIN_SB_RECV)) {
        ev->proto = https ? WIN_SB_HTTPS : WIN_SB_HTTP_PLAIN;
        ev->port = port;
        ev->text = r.host;
        ev->bytes = r.body_size;
        win_sb_data(p, ev, r.body, r.body_size);
    }
    return 0;
}

// URLDownloadToFile(caller, url, file name, reserved, callback)
bool url_download(WinApiCallCtx* c, bool wide) {
    char url[600];
    char file8[600];
    wchar_t file[600];
    if (!win_sb_read_str(c->proc, c->arg[1], wide, url, sizeof(url)) ||
        !win_sb_read_str(c->proc, c->arg[2], wide, file8, sizeof(file8)) || !wide_from_utf8(file, ARRAY_COUNT(file), file8)) {
        c->ret = 0x80070057;                                        // E_INVALIDARG
        return true;
    }
    c->ret = download(c->proc, url, file);
    return true;
}
WIN_API_STUB(urlmon_URLDownloadToFileA, "urlmon.dll", "URLDownloadToFileA") { return url_download(c, false); }
WIN_API_STUB(urlmon_URLDownloadToFileW, "urlmon.dll", "URLDownloadToFileW") { return url_download(c, true); }

// URLDownloadToCacheFile(caller, url, file name buffer, buffer chars, reserved, callback): the cache path is returned.
bool url_cache(WinApiCallCtx* c, bool wide) {
    WinProcess* p = c->proc;
    char url[600];
    if (!win_sb_read_str(p, c->arg[1], wide, url, sizeof(url))) {
        c->ret = 0x80070057;
        return true;
    }
    const char* name = strrchr(url, '/');
    name = name && name[1] ? name + 1 : "download.bin";
    wchar_t wname[200], path[400];
    if (!wide_from_utf8(wname, ARRAY_COUNT(wname), name)) wcscpy_s(wname, L"download.bin");
    for (wchar_t* q = wname; *q; ++q)
        if (*q == L'?' || *q == L'\\' || *q == L':' || *q == L'*') *q = L'_';
    _snwprintf_s(path, ARRAY_COUNT(path), _TRUNCATE, L"C:\\Users\\User\\AppData\\Local\\Microsoft\\Windows\\INetCache\\IE\\%s", wname);
    const u32 cap = (u32)c->arg[3];
    const u32 len = (u32)wcslen(path);
    if (!c->arg[2] || cap <= len) {
        c->ret = 0x8007007A;                                        // ERROR_INSUFFICIENT_BUFFER as HRESULT
        return true;
    }
    c->ret = download(p, url, path);
    if (c->ret) return true;
    for (u32 i = 0; i <= len; ++i) {
        const u16 ch = (u16)path[i];
        if (!win_write(p, c->arg[2] + (u64)i * (wide ? 2 : 1), &ch, wide ? 2 : 1)) break;
    }
    return true;
}
WIN_API_STUB(urlmon_URLDownloadToCacheFileA, "urlmon.dll", "URLDownloadToCacheFileA") { return url_cache(c, false); }
WIN_API_STUB(urlmon_URLDownloadToCacheFileW, "urlmon.dll", "URLDownloadToCacheFileW") { return url_cache(c, true); }

}  // namespace
