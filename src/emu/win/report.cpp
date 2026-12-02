// Sandbox environment state (sandbox.h): created for every bring-up process by a setup hook, holds the event log of
// the run report, the configured canned replies, the API trace (when the config asks for one) and a small guest heap
// for stub results.
#include "emu/win/sandbox.h"
#include "emu/win/process_int.h"
#include "core/file.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

const char WIN_NET_DEFAULT_REPLY[] =
    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";

namespace {

constexpr u32 HEAP_SIZE = 1u << 20;
constexpr u32 MAX_BLOCKS = 16384;
constexpr u32 MAX_REPLY_BYTES = 16u << 20;

const char* const s_kind_names[WIN_SB_KIND_COUNT] = { "dns", "connect", "listen", "send", "recv", "http", "process",
                                                      "thread", "exception", "com", "window", "messagebox", "hook", "service" };

bool setup_sandbox(WinProcess* p, char* err, u32 err_cap) {
    (void)err;
    (void)err_cap;
    WinSandbox* s = (WinSandbox*)calloc(1, sizeof(WinSandbox));
    if (!s) return false;
    p->boot->sandbox = s;
    vec_push(&s->texts, (char)0);
    if (const WinSandboxConfig* c = p->boot->opts.sandbox) {
        s->cfg = *c;
        // copy the replies: the caller's buffers only need to live through win_process_create
        u64 total = 0;
        for (u32 i = 0; c->replies && i < c->reply_count; ++i) total += c->replies[i].size + 1 + (c->replies[i].host ? strlen(c->replies[i].host) + 1 : 0);
        if (total <= MAX_REPLY_BYTES && vec_reserve(&s->reply_mem, (u32)total + 1)) {
            for (u32 i = 0; c->replies && i < c->reply_count; ++i) {
                WinNetReply r = c->replies[i];
                const u32 at = s->reply_mem.count;
                memcpy(s->reply_mem.data + at, r.data, r.size);
                s->reply_mem.data[at + r.size] = 0;
                s->reply_mem.count += r.size + 1;
                u32 hat = ~0u;
                if (r.host) {
                    const u32 hl = (u32)strlen(r.host);
                    hat = s->reply_mem.count;
                    memcpy(s->reply_mem.data + hat, r.host, hl + 1);
                    s->reply_mem.count += hl + 1;
                }
                r.data = (const u8*)(uintptr_t)at;          // offsets until the buffer stops moving
                r.host = (const char*)(uintptr_t)hat;
                vec_push(&s->replies, r);
            }
            for (u32 i = 0; i < s->replies.count; ++i) {
                WinNetReply& r = s->replies.data[i];
                r.data = (const u8*)s->reply_mem.data + (uintptr_t)r.data;
                r.host = (uintptr_t)r.host == ~0u ? nullptr : s->reply_mem.data + (uintptr_t)r.host;
            }
        }
        s->cfg.replies = s->replies.data;
        s->cfg.reply_count = s->replies.count;
    }
    if (!s->cfg.trace_limit) s->cfg.trace_limit = 5000;
    if (s->cfg.api_trace) {
        WinApiTrace* t = (WinApiTrace*)calloc(1, sizeof(WinApiTrace));
        if (t && !win_api_trace_start(p, t, s->cfg.trace_limit, s->cfg.api_trace)) {
            win_api_trace_free(p, t);
            free(t);
            t = nullptr;
        }
        s->trace = t;
    }
    return true;
}

void free_sandbox(WinProcess* p) {
    WinSandbox* s = p->boot ? p->boot->sandbox : nullptr;
    if (!s) return;
    if (s->trace) {
        WinApiTrace* t = s->trace;
        win_api_trace_free(p, t);
        free(t);
    }
    win_net_free(s);
    vec_free(&s->replies);
    vec_free(&s->reply_mem);
    vec_free(&s->events);
    vec_free(&s->texts);
    vec_free(&s->blocks);
    vec_free(&s->com);
    vec_free(&s->services);
    free(s);
    p->boot->sandbox = nullptr;
}

WinSetupReg s_setup_sandbox = { "sandbox", WIN_SETUP_LATE, setup_sandbox, free_sandbox, nullptr };
WinSetupAutoReg s_setup_sandbox_auto(&s_setup_sandbox);

}  // namespace

WinSandbox* win_sandbox(const WinProcess* p) { return p && p->boot ? p->boot->sandbox : nullptr; }

const char* win_sb_kind_name(u8 kind) { return kind < WIN_SB_KIND_COUNT ? s_kind_names[kind] : "?"; }

WinSbEvent* win_sb_event(WinProcess* p, u8 kind) {
    WinSandbox* s = win_sandbox(p);
    if (!s) return nullptr;
    if (s->events.count >= WIN_SB_MAX_EVENTS) {
        ++s->events_dropped;
        return nullptr;
    }
    WinSbEvent* ev = vec_push(&s->events);
    if (!ev) return nullptr;
    *ev = {};
    ev->kind = kind;
    ev->tid = p->cur < p->threads.count ? p->threads.data[p->cur].tid : 0;
    ev->icount = p->emu->icount;
    return ev;
}

u32 win_sb_text(WinProcess* p, const char* str, u32 len) {
    WinSandbox* s = win_sandbox(p);
    if (!s || !str) return 0;
    if (len == ~0u) len = (u32)strlen(str);
    if (len > 4096) len = 4096;
    if (s->texts.count > (64u << 20)) return 0;     // bounded: 64 MiB of report text
    const u32 off = s->texts.count;
    if (!vec_reserve(&s->texts, off + len + 1)) return 0;
    memcpy(s->texts.data + off, str, len);
    s->texts.data[off + len] = 0;
    s->texts.count += len + 1;
    return off;
}

void win_sb_data(WinProcess* p, WinSbEvent* ev, const void* data, u32 size) {
    if (!ev || !data || !size) return;
    const u32 n = size < WIN_SB_DATA_HEAD ? size : WIN_SB_DATA_HEAD;
    ev->data = win_sb_text(p, (const char*)data, n);
    ev->data_len = ev->data ? n : 0;
}

u32 win_sb_read_str(WinProcess* p, u64 va, bool wide, char* out, u32 cap) {
    if (!cap) return 0;
    out[0] = 0;
    if (!va) return 0;
    if (!wide) {
        u32 n = 0;
        for (; n + 1 < cap; ++n) {
            char ch;
            if (!win_read(p, va + n, &ch, 1) || !ch) break;
            out[n] = ch;
        }
        out[n] = 0;
        return n;
    }
    wchar_t w[1024];
    const u32 maxw = cap / 3 < ARRAY_COUNT(w) ? cap / 3 : ARRAY_COUNT(w);      // UTF-8 needs at most 3 bytes per char
    u32 n = 0;
    for (; n + 1 < maxw; ++n) {
        u16 ch;
        if (!win_read(p, va + 2ull * n, &ch, 2) || !ch) break;
        w[n] = (wchar_t)ch;
    }
    w[n] = 0;
    return utf8_from_wide(out, cap, w);
}

bool win_sb_read_guid(WinProcess* p, u64 va, char* out, u32 cap) {
    u8 g[16];
    if (!va || !win_read(p, va, g, 16)) return false;
    u32 d1;
    u16 d2, d3;
    memcpy(&d1, g, 4);
    memcpy(&d2, g + 4, 2);
    memcpy(&d3, g + 6, 2);
    snprintf(out, cap, "{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}", d1, d2, d3, g[8], g[9], g[10], g[11], g[12],
             g[13], g[14], g[15]);
    return true;
}

u64 win_sb_alloc(WinProcess* p, u32 size) {
    WinSandbox* s = win_sandbox(p);
    if (!s || !size || size > HEAP_SIZE / 4) return 0;
    size = (size + 15) & ~15u;
    if (!s->heap_base) {
        s->heap_base = win_guest_alloc(p, HEAP_SIZE, EMU_PROT_RW, EMU_MEM_PRIVATE);
        if (!s->heap_base) return 0;
        s->heap_size = HEAP_SIZE;
    }
    // a freed block of the same size first (stubs allocate few distinct sizes)
    for (u32 i = 0; i < s->blocks.count; ++i) {
        WinSbBlock& b = s->blocks.data[i];
        if (!b.used && b.size == size) {
            b.used = 1;
            u8 zero[256] = {};
            for (u32 o = 0; o < size; o += sizeof(zero))
                emu_mem_poke(&p->emu->mem, b.va + o, zero, size - o < sizeof(zero) ? size - o : (u32)sizeof(zero));
            return b.va;
        }
    }
    if (s->blocks.count >= MAX_BLOCKS || s->heap_top + size > s->heap_size) return 0;
    const u64 va = s->heap_base + s->heap_top;
    s->heap_top += size;
    if (!vec_push(&s->blocks, WinSbBlock{ va, size, 1 })) return 0;
    return va;                                      // never used before: still demand-zero
}

bool win_sb_free(WinProcess* p, u64 va) {
    WinSandbox* s = win_sandbox(p);
    if (!s || !va) return false;
    for (u32 i = 0; i < s->blocks.count; ++i)
        if (s->blocks.data[i].va == va && s->blocks.data[i].used) {
            s->blocks.data[i].used = 0;
            return true;
        }
    return false;
}

void win_sandbox_on_exception(WinProcess* p, const WinExceptionRecord* r) {
    WinSbEvent* ev = win_sb_event(p, WIN_SB_EXCEPTION);
    if (!ev) return;
    ev->value = r->code;
    ev->value2 = r->address;
    if (r->code == WIN_EXC_ACCESS_VIOLATION && r->nparams >= 2) {
        char t[64];
        snprintf(t, sizeof(t), "%s 0x%llX", r->params[0] == 8 ? "execute" : r->params[0] ? "write" : "read",
                 (unsigned long long)r->params[1]);
        ev->text = win_sb_text(p, t);
    }
}

void win_sandbox_on_stub(WinProcess* p, Emu* e, u64 va) {
    WinSandbox* s = win_sandbox(p);
    if (s && s->trace) win_api_trace_stub_hit(s->trace, e, va);
}
