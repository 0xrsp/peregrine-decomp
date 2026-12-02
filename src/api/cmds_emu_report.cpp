// Run report of emu_run (emu_report.h): what the sample did, from the sandbox's event log (sandbox.h), the VFS and
// registry change logs, the thread table and the typed API trace.
#include "api/emu_report.h"
#include "core/file.h"
#include "emu/win/reg.h"
#include "emu/win/sys.h"
#include "emu/win/vfs.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

// Printable rendering of payload bytes: C escapes, quotes.
void escape(const u8* d, u32 n, char* out, u32 cap) {
    u32 o = 0;
    if (cap < 8) {
        if (cap) out[0] = 0;
        return;
    }
    out[o++] = '"';
    for (u32 i = 0; i < n && o + 6 < cap; ++i) {
        const u8 ch = d[i];
        if (ch == '"' || ch == '\\') o += (u32)snprintf(out + o, cap - o, "\\%c", ch);
        else if (ch == '\r') o += (u32)snprintf(out + o, cap - o, "\\r");
        else if (ch == '\n') o += (u32)snprintf(out + o, cap - o, "\\n");
        else if (ch >= 0x20 && ch < 0x7F) out[o++] = (char)ch;
        else o += (u32)snprintf(out + o, cap - o, "\\x%02X", ch);
    }
    out[o++] = '"';
    out[o] = 0;
}

const char* proto_name(u8 p) {
    switch (p) {
    case WIN_SB_TCP: return "tcp";
    case WIN_SB_UDP: return "udp";
    case WIN_SB_HTTP_PLAIN: return "http";
    case WIN_SB_HTTPS: return "https";
    case WIN_SB_ICMP: return "icmp";
    default: return "?";
    }
}

bool is_network(u8 kind) {
    return kind == WIN_SB_DNS || kind == WIN_SB_CONNECT || kind == WIN_SB_LISTEN || kind == WIN_SB_SEND ||
           kind == WIN_SB_RECV || kind == WIN_SB_HTTP;
}

// One event as a text line (without the tid / icount prefix).
void event_line(WinProcess* p, const WinSandbox* s, const WinSbEvent& ev, char* out, u32 cap) {
    const char* text = win_sb_str(s, ev.text);
    char ip[24], data[WIN_SB_DATA_HEAD * 4 + 8] = "";
    snprintf(ip, sizeof(ip), "%u.%u.%u.%u", ev.ip >> 24, (ev.ip >> 16) & 0xFF, (ev.ip >> 8) & 0xFF, ev.ip & 0xFF);
    if (ev.data_len) escape((const u8*)win_sb_str(s, ev.data), ev.data_len, data, sizeof(data));
    switch (ev.kind) {
    case WIN_SB_DNS:
        snprintf(out, cap, "%s -> %s (%s)", text, ev.ip ? ip : "no answer", win_sb_str(s, (u32)ev.value2));
        break;
    case WIN_SB_CONNECT:
        snprintf(out, cap, "%s %s:%u%s%s%s", proto_name(ev.proto), ip, ev.port, *text ? " (" : "", text, *text ? ")" : "");
        break;
    case WIN_SB_LISTEN: snprintf(out, cap, "%s port %u", proto_name(ev.proto), ev.port); break;
    case WIN_SB_SEND:
    case WIN_SB_RECV: {
        // HTTP events carry the host name instead of an address; socket / ICMP events the address (+ its DNS name)
        const bool http = ev.proto == WIN_SB_HTTP_PLAIN || ev.proto == WIN_SB_HTTPS;
        snprintf(out, cap, "%s %s:%u%s%s%s %u bytes %s", proto_name(ev.proto), http && *text ? text : ip, ev.port,
                 !http && *text ? " (" : "", !http ? text : "", !http && *text ? ")" : "", ev.bytes, data);
        break;
    }
    case WIN_SB_HTTP:
        snprintf(out, cap, "%s -> %llu, request body %u bytes %s", text, (unsigned long long)ev.value, ev.bytes, data);
        break;
    case WIN_SB_THREAD:
        snprintf(out, cap, "%s, parameter 0x%llX%s", text, (unsigned long long)ev.value2, ev.ip ? " (other process)" : "");
        break;
    case WIN_SB_EXCEPTION: {
        char w[128];
        emu_where(p, ev.value2, w, sizeof(w));
        snprintf(out, cap, "0x%08llX at %s%s%s", (unsigned long long)ev.value, w, *text ? ": " : "", text);
        break;
    }
    case WIN_SB_COM: snprintf(out, cap, "%s -> 0x%08llX", text, (unsigned long long)ev.value); break;
    case WIN_SB_MSGBOX: snprintf(out, cap, "%s -> button %llu", text, (unsigned long long)ev.value); break;
    case WIN_SB_PROCESS: snprintf(out, cap, "%s (refused)", text); break;
    default: snprintf(out, cap, "%s", text); break;
    }
}

void event_json(CmdOut* o, const WinSandbox* s, const WinSbEvent& ev) {
    out_json_str(o, "kind", win_sb_kind_name(ev.kind));
    out_json_u64(o, "tid", ev.tid);
    out_json_u64(o, "icount", ev.icount);
    if (is_network(ev.kind)) {
        char ip[24];
        snprintf(ip, sizeof(ip), "%u.%u.%u.%u", ev.ip >> 24, (ev.ip >> 16) & 0xFF, (ev.ip >> 8) & 0xFF, ev.ip & 0xFF);
        out_json_str(o, "proto", proto_name(ev.proto));
        out_json_str(o, "ip", ip);
        out_json_u64(o, "port", ev.port);
        out_json_u64(o, "bytes", ev.bytes);
    }
    if (ev.text) out_json_str(o, "text", win_sb_str(s, ev.text));
    if (ev.kind == WIN_SB_DNS) out_json_str(o, "api", win_sb_str(s, (u32)ev.value2));
    else if (ev.kind != WIN_SB_PROCESS || ev.value) {
        out_json_u64(o, "value", ev.value);
        if (ev.kind == WIN_SB_THREAD || ev.kind == WIN_SB_EXCEPTION || ev.kind == WIN_SB_HOOK) out_json_u64(o, "value2", ev.value2);
    }
    if (ev.data_len) {
        char data[WIN_SB_DATA_HEAD * 4 + 8];
        escape((const u8*)win_sb_str(s, ev.data), ev.data_len, data, sizeof(data));
        data[strlen(data) - 1] = 0;
        out_json_str(o, "data", data + 1);
    }
}

// Event section: text lines of the given kinds, JSON list under `key`.
void events_out(CmdOut* o, WinProcess* p, const WinSandbox* s, const char* title, const char* key, const u8* kinds, u32 nk) {
    u32 n = 0;
    for (u32 i = 0; i < s->events.count; ++i)
        for (u32 k = 0; k < nk; ++k) n += s->events.data[i].kind == kinds[k];
    out_text(o, "-- %s (%u) --\n", title, n);
    out_list_begin(o, key);
    for (u32 i = 0; i < s->events.count; ++i) {
        const WinSbEvent& ev = s->events.data[i];
        bool want = false;
        for (u32 k = 0; k < nk; ++k) want |= ev.kind == kinds[k];
        if (!want) continue;
        char line[1200];
        event_line(p, s, ev, line, sizeof(line));
        out_obj_begin(o, nullptr);
        out_text(o, "  %-10s %5u %11llu  %s\n", win_sb_kind_name(ev.kind), ev.tid, (unsigned long long)ev.icount, line);
        event_json(o, s, ev);
        out_obj_end(o);
    }
    out_list_end(o);
}

const char* reg_op_name(u8 op) {
    switch (op) {
    case WIN_REG_OP_CREATE_KEY: return "create key";
    case WIN_REG_OP_SET_VALUE: return "set value";
    case WIN_REG_OP_DELETE_VALUE: return "delete value";
    case WIN_REG_OP_DELETE_KEY: return "delete key";
    default: return "?";
    }
}

// First bytes of a registry value as text: strings, DWORD / QWORD, else hex.
void reg_data(const WinRegChange& c, char* out, u32 cap) {
    const u32 n = c.size < sizeof(c.head) ? c.size : (u32)sizeof(c.head);
    if ((c.type == 1 || c.type == 2 || c.type == 7) && n >= 2) {
        wchar_t w[20] = {};
        memcpy(w, c.head, n & ~1u);
        char u[64];
        utf8_from_wide(u, sizeof(u), w);
        snprintf(out, cap, "\"%s%s\"", u, c.size > sizeof(c.head) ? "..." : "");
    } else if (c.type == 4 && n >= 4) {
        u32 v;
        memcpy(&v, c.head, 4);
        snprintf(out, cap, "0x%X", v);
    } else if (c.type == 11 && n >= 8) {
        u64 v;
        memcpy(&v, c.head, 8);
        snprintf(out, cap, "0x%llX", (unsigned long long)v);
    } else {
        u32 o = 0;
        out[0] = 0;
        for (u32 i = 0; i < n && o + 4 < cap; ++i) o += (u32)snprintf(out + o, cap - o, "%02X ", c.head[i]);
    }
}

const char* reg_type_name(u32 t) {
    static const char* const k[] = { "REG_NONE", "REG_SZ", "REG_EXPAND_SZ", "REG_BINARY", "REG_DWORD", "REG_DWORD_BE",
                                     "REG_LINK", "REG_MULTI_SZ", "REG_RESOURCE_LIST", "REG_FULL_RESOURCE", "REG_REQ_LIST",
                                     "REG_QWORD" };
    return t < ARRAY_COUNT(k) ? k[t] : "?";
}

const char* thread_state(u8 st) {
    switch (st) {
    case WIN_THREAD_READY: return "ready";
    case WIN_THREAD_RUNNING: return "running";
    case WIN_THREAD_WAITING: return "waiting";
    case WIN_THREAD_TERMINATED: return "exited";
    default: return "?";
    }
}

int hexval(char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; }

}  // namespace

void emu_where(WinProcess* p, u64 va, char* buf, u32 cap) {
    char name[64];
    u64 base;
    if (win_image_name_at(p, va, name, sizeof(name), &base)) snprintf(buf, cap, "%s+0x%llX", name, (unsigned long long)(va - base));
    else snprintf(buf, cap, "0x%llX", (unsigned long long)va);
}

void emu_api_trace_out(CmdOut* o, WinProcess* p, const WinApiTrace* t, const char* key) {
    out_list_begin(o, key);
    char line[4096], w[160];
    for (u32 i = 0; i < t->calls.count; ++i) {
        const WinApiCall& c = t->calls.data[i];
        emu_where(p, c.ret, w, sizeof(w));
        win_api_call_format(t, &c, line, sizeof(line));
        out_obj_begin(o, nullptr);
        out_text(o, "%5u %11llu  %s  from %s\n", c.tid, (unsigned long long)c.icount, line, w);
        out_json_u64(o, "tid", c.tid);
        out_json_u64(o, "icount", c.icount);
        out_json_str(o, "name", c.name);
        if (c.typed) {
            out_list_begin(o, "args");
            for (u32 k = 0; k < c.arg_count; ++k) {
                const WinApiArg& a = t->args.data[c.arg_first + k];
                out_obj_begin(o, nullptr);
                out_json_str(o, "name", win_api_str(t, a.name));
                out_json_str(o, "type", win_api_str(t, a.type));
                out_json_str(o, "value", win_api_str(t, a.value));
                out_obj_end(o);
            }
            out_list_end(o);
        } else {
            out_list_begin(o, "regs");
            for (u32 k = 0; k < 4; ++k) {
                out_obj_begin(o, nullptr);
                out_json_u64(o, "value", c.args[k]);
                out_obj_end(o);
            }
            out_list_end(o);
        }
        if (c.returned) {
            out_json_u64(o, "rax", c.rax);
            if (c.ret_text) out_json_str(o, "ret", win_api_str(t, c.ret_text));
        }
        out_json_str(o, "from", w);
        out_obj_end(o);
    }
    out_list_end(o);
}

void emu_report_out(CmdOut* o, WinProcess* p, u8 why) {
    WinSandbox* s = win_sandbox(p);
    WinBoot* b = p->boot;
    out_obj_begin(o, "report");
    out_text(o, "==== run report ====\n");
    out_text(o, "stop        ");
    out_str(o, "stop", p->exited ? "exited" : emu_stop_name(why));
    if (p->exited) {
        out_text(o, ", exit code ");
        out_u64(o, "exit_code", p->exit_code);
    }
    out_text(o, " (");
    out_str(o, "reason", b ? b->stop_msg : "");
    out_text(o, ")\nrun         ");
    out_u64(o, "instructions", p->emu->icount);
    out_text(o, " instructions, %u threads, %llu exceptions, %llu thread switches\n", p->threads.count,
             (unsigned long long)(b ? b->exceptions : 0), (unsigned long long)(b ? b->switches : 0));
    out_json_u64(o, "threads_total", p->threads.count);
    if (!s) {
        out_obj_end(o);
        return;
    }
    if (s->events_dropped) out_text(o, "(%llu events dropped: log full)\n", (unsigned long long)s->events_dropped);
    out_json_u64(o, "events_dropped", s->events_dropped);

    static const u8 k_net[] = { WIN_SB_DNS, WIN_SB_CONNECT, WIN_SB_LISTEN, WIN_SB_SEND, WIN_SB_RECV, WIN_SB_HTTP };
    events_out(o, p, s, "network", "network", k_net, ARRAY_COUNT(k_net));

    // files
    const u32 nf = p->vfs ? win_vfs_changed_count(p->vfs) : 0;
    out_text(o, "-- files written (%u) --\n", nf);
    out_list_begin(o, "files");
    for (u32 i = 0; i < nf; ++i) {
        WinVfsReport r;
        if (!win_vfs_report_at(p->vfs, i, &r)) continue;
        char path[800], ch[64] = "", head[160] = "", sha[72] = "";
        utf8_from_wide(path, sizeof(path), r.path);
        static const char* const bits[] = { "created", "written", "deleted", "renamed" };
        for (u32 k = 0; k < 4; ++k)
            if (r.change & (1u << k)) snprintf(ch + strlen(ch), sizeof(ch) - strlen(ch), "%s%s", ch[0] ? "+" : "", bits[k]);
        if (r.head_len) escape(r.head, r.head_len, head, sizeof(head));
        for (u32 k = 0; r.exists && r.size && k < 32; ++k) snprintf(sha + 2 * k, 3, "%02x", r.sha256[k]);
        out_obj_begin(o, nullptr);
        out_text(o, "  %-22s %s  %llu bytes%s%s %s\n", ch, path, (unsigned long long)r.size, sha[0] ? " sha256 " : "", sha,
                 head);
        out_json_str(o, "path", path);
        out_json_str(o, "change", ch);
        out_bool(o, "exists", r.exists);
        out_json_u64(o, "size", r.size);
        if (sha[0]) out_json_str(o, "sha256", sha);
        if (head[0]) {
            head[strlen(head) - 1] = 0;
            out_json_str(o, "head", head + 1);
        }
        out_obj_end(o);
    }
    out_list_end(o);

    // registry
    const u32 nr = p->reg ? win_reg_changed_count(p->reg) : 0;
    out_text(o, "-- registry written (%u) --\n", nr);
    out_list_begin(o, "registry");
    WinRegChange* rc = (WinRegChange*)malloc(sizeof(WinRegChange));
    for (u32 i = 0; rc && i < nr; ++i) {
        if (!win_reg_changed_at(p->reg, i, rc)) continue;
        char key[1100], val[600], data[200] = "";
        utf8_from_wide(key, sizeof(key), rc->key);
        utf8_from_wide(val, sizeof(val), rc->value);
        if (rc->op == WIN_REG_OP_SET_VALUE) reg_data(*rc, data, sizeof(data));
        out_obj_begin(o, nullptr);
        if (rc->op == WIN_REG_OP_SET_VALUE)
            out_text(o, "  %-12s %s\\%s  %s %s\n", reg_op_name(rc->op), key, val[0] ? val : "(default)", reg_type_name(rc->type), data);
        else
            out_text(o, "  %-12s %s%s%s\n", reg_op_name(rc->op), key, val[0] ? "\\" : "", val);
        out_json_str(o, "op", reg_op_name(rc->op));
        out_json_str(o, "key", key);
        out_json_str(o, "value", val);
        if (rc->op == WIN_REG_OP_SET_VALUE) {
            out_json_str(o, "type", reg_type_name(rc->type));
            out_json_u64(o, "size", rc->size);
            out_json_str(o, "data", data);
        }
        out_obj_end(o);
    }
    free(rc);
    out_list_end(o);

    static const u8 k_proc[] = { WIN_SB_PROCESS };
    events_out(o, p, s, "processes started", "processes", k_proc, 1);
    static const u8 k_svc[] = { WIN_SB_SERVICE };
    events_out(o, p, s, "services", "services", k_svc, 1);
    static const u8 k_thr[] = { WIN_SB_THREAD };
    events_out(o, p, s, "threads created", "threads_created", k_thr, 1);
    out_text(o, "-- threads (%u) --\n", p->threads.count);
    out_list_begin(o, "threads");
    for (u32 i = 0; i < p->threads.count; ++i) {
        const WinThread& t = p->threads.data[i];
        out_obj_begin(o, nullptr);
        out_text(o, "  tid %u %s", t.tid, thread_state(t.state));
        if (t.state == WIN_THREAD_TERMINATED) out_text(o, " (exit code %u)", t.exit_code);
        out_text(o, "\n");
        out_json_u64(o, "tid", t.tid);
        out_json_str(o, "state", thread_state(t.state));
        out_json_u64(o, "exit_code", t.exit_code);
        out_obj_end(o);
    }
    out_list_end(o);
    static const u8 k_ui[] = { WIN_SB_COM, WIN_SB_WINDOW, WIN_SB_MSGBOX, WIN_SB_HOOK };
    events_out(o, p, s, "COM, windows, message boxes, hooks", "ui", k_ui, ARRAY_COUNT(k_ui));
    static const u8 k_exc[] = { WIN_SB_EXCEPTION };
    events_out(o, p, s, "exceptions", "exceptions", k_exc, 1);

    if (s->trace) {
        out_text(o, "-- API calls (%llu, %u shown) --\n", (unsigned long long)s->trace->total, s->trace->calls.count);
        out_json_u64(o, "api_total", s->trace->total);
        emu_api_trace_out(o, p, s->trace, "api");
    }
    out_obj_end(o);
}

bool emu_parse_net_replies(const char* spec, Vec<WinNetReply>* out, Vec<char>* mem, char* err, u32 err_cap) {
    struct EmuNetReplyPending {
        u32 host, data, size;
        u16 port;
        bool has_host;
    };
    Vec<EmuNetReplyPending> pend = {};
    bool ok = true;
    const char* p = spec;
    while (ok && *p) {
        const char* end = strstr(p, ";;");
        const u32 len = end ? (u32)(end - p) : (u32)strlen(p);
        const char* eq = (const char*)memchr(p, '=', len);
        if (!eq) {
            snprintf(err, err_cap, "--net-reply entry without '=': %.*s", (int)len, p);
            ok = false;
            break;
        }
        EmuNetReplyPending e = {};
        // SPEC: port | host | host:port | *
        char sp[256];
        const u32 sl = (u32)(eq - p) < sizeof(sp) - 1 ? (u32)(eq - p) : (u32)sizeof(sp) - 1;
        memcpy(sp, p, sl);
        sp[sl] = 0;
        char* colon = strrchr(sp, ':');
        bool numeric = sl > 0;
        for (u32 i = 0; i < sl; ++i) numeric &= sp[i] >= '0' && sp[i] <= '9';
        if (numeric) {
            e.port = (u16)strtoul(sp, nullptr, 10);
        } else if (strcmp(sp, "*") && sl) {
            if (colon) {
                e.port = (u16)strtoul(colon + 1, nullptr, 10);
                *colon = 0;
            }
            e.has_host = true;
            e.host = mem->count;
            const u32 hl = (u32)strlen(sp);
            if (!vec_reserve(mem, mem->count + hl + 1)) ok = false;
            else {
                memcpy(mem->data + mem->count, sp, hl + 1);
                mem->count += hl + 1;
            }
        }
        // TEXT
        const char* t = eq + 1;
        const u32 tl = len - (u32)(t - p);
        e.data = mem->count;
        if (tl && t[0] == '@') {
            char path[600];
            snprintf(path, sizeof(path), "%.*s", (int)(tl - 1), t + 1);
            wchar_t wp[600];
            MappedFile f = {};
            if (!wide_from_utf8(wp, ARRAY_COUNT(wp), path) || !file_map(&f, wp)) {
                snprintf(err, err_cap, "--net-reply: can't read %s", path);
                ok = false;
                break;
            }
            if (f.size > (16u << 20) || !vec_reserve(mem, mem->count + (u32)f.size + 1)) ok = false;
            else {
                memcpy(mem->data + mem->count, f.data, f.size);
                mem->count += (u32)f.size;
                e.size = (u32)f.size;
            }
            file_unmap(&f);
        } else {
            if (!vec_reserve(mem, mem->count + tl + 1)) ok = false;
            for (u32 i = 0; ok && i < tl; ++i) {
                char ch = t[i];
                if (ch == '\\' && i + 1 < tl) {
                    const char n = t[++i];
                    if (n == 'r') ch = '\r';
                    else if (n == 'n') ch = '\n';
                    else if (n == 't') ch = '\t';
                    else if (n == '0') ch = 0;
                    else if (n == 'x' && i + 2 < tl && hexval(t[i + 1]) >= 0 && hexval(t[i + 2]) >= 0) {
                        ch = (char)(hexval(t[i + 1]) * 16 + hexval(t[i + 2]));
                        i += 2;
                    } else ch = n;
                }
                mem->data[mem->count++] = ch;
                ++e.size;
            }
        }
        if (ok) vec_push(&pend, e);
        p = end ? end + 2 : p + len;
    }
    if (ok)
        for (u32 i = 0; i < pend.count; ++i) {
            const EmuNetReplyPending& e = pend.data[i];
            WinNetReply r = {};
            r.host = e.has_host ? mem->data + e.host : nullptr;
            r.port = e.port;
            r.data = (const u8*)mem->data + e.data;
            r.size = e.size;
            vec_push(out, r);
        }
    if (!ok && !err[0]) snprintf(err, err_cap, "--net-reply: out of memory");
    vec_free(&pend);
    return ok;
}
