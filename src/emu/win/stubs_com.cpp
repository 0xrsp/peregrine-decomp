// COM / RPC basics at the DLL boundary (sandbox.h, DESIGN.md §6.18: "ALPC (combase / rpcrt4)"): the sandbox has no
// RPCSS, no service control manager and no out-of-process servers (ALPC ports are not found), and combase's own
// CoInitializeEx fails without them. Apartments are entered and left here (S_OK, then S_FALSE on the same thread);
// class activation (CoCreateInstance / CoGetClassObject / CoGetObject) fails with REGDB_E_CLASSNOTREG / MK_E_SYNTAX and
// is logged with the CLSID / moniker (what a sample wanted from COM: WMI, the task scheduler, BITS ...). UUIDs come from
// a deterministic generator (bcrypt's random device is not there).
#include "emu/win/apistub.h"
#include "emu/win/sandbox.h"
#include <stdio.h>
#include <string.h>

namespace {

constexpr u32 S_OK_ = 0, S_FALSE_ = 1;
constexpr u32 REGDB_E_CLASSNOTREG = 0x80040154, MK_E_SYNTAX = 0x800401E4, E_POINTER_ = 0x80004003,
              CO_E_NOTINITIALIZED = 0x800401F0;

u32 tid_of(WinProcess* p) { return p->cur < p->threads.count ? p->threads.data[p->cur].tid : 0; }

WinSbCom* com_thread(WinProcess* p, bool create) {
    WinSandbox* s = win_sandbox(p);
    if (!s) return nullptr;
    const u32 tid = tid_of(p);
    for (u32 i = 0; i < s->com.count; ++i)
        if (s->com.data[i].tid == tid) return &s->com.data[i];
    if (!create || s->com.count >= 4096) return nullptr;
    WinSbCom* t = vec_push(&s->com);
    if (t) *t = WinSbCom{ tid, 0 };
    return t;
}

bool co_init(WinApiCallCtx* c) {
    WinSbCom* t = com_thread(c->proc, true);
    if (!t) return false;
    c->ret = t->count++ ? S_FALSE_ : S_OK_;
    return true;
}
WIN_API_STUB(combase_CoInitializeEx, "combase.dll", "CoInitializeEx") { return co_init(c); }
WIN_API_STUB(combase_CoInitialize, "combase.dll", "CoInitialize") { return co_init(c); }
WIN_API_STUB(ole32_CoInitialize, "ole32.dll", "CoInitialize") { return co_init(c); }
WIN_API_STUB(ole32_OleInitialize, "ole32.dll", "OleInitialize") { return co_init(c); }

bool co_uninit(WinApiCallCtx* c) {
    if (WinSbCom* t = com_thread(c->proc, false))
        if (t->count) --t->count;
    c->ret = 0;
    return true;
}
WIN_API_STUB(combase_CoUninitialize, "combase.dll", "CoUninitialize") { return co_uninit(c); }
WIN_API_STUB(ole32_OleUninitialize, "ole32.dll", "OleUninitialize") { return co_uninit(c); }
WIN_API_STUB(combase_CoInitializeSecurity, "combase.dll", "CoInitializeSecurity") {
    c->ret = S_OK_;
    return true;
}
WIN_API_STUB(combase_CoSetProxyBlanket, "combase.dll", "CoSetProxyBlanket") {
    c->ret = S_OK_;
    return true;
}

bool initialized(WinProcess* p) {
    const WinSbCom* t = com_thread(p, false);
    return t && t->count;
}

void log_com(WinProcess* p, const char* what, u64 clsid, u64 iid, u32 hr) {
    WinSbEvent* ev = win_sb_event(p, WIN_SB_COM);
    if (!ev) return;
    char g1[48] = "?", g2[48] = "?", t[160];
    win_sb_read_guid(p, clsid, g1, sizeof(g1));
    if (iid) win_sb_read_guid(p, iid, g2, sizeof(g2));
    if (iid) snprintf(t, sizeof(t), "%s %s iid %s", what, g1, g2);
    else snprintf(t, sizeof(t), "%s %s", what, g1);
    ev->text = win_sb_text(p, t);
    ev->value = hr;
}

// CoCreateInstance(clsid, outer, context, iid, *ppv) / CoGetClassObject(clsid, context, server info, iid, *ppv)
bool create_fails(WinApiCallCtx* c, const char* what, u64 clsid, u64 iid, u64 ppv) {
    const u64 null = 0;
    if (!ppv || !win_write(c->proc, ppv, &null, 8)) {
        c->ret = E_POINTER_;
        return true;
    }
    const u32 hr = initialized(c->proc) ? REGDB_E_CLASSNOTREG : CO_E_NOTINITIALIZED;
    log_com(c->proc, what, clsid, iid, hr);
    c->ret = hr;
    return true;
}
WIN_API_STUB(combase_CoCreateInstance, "combase.dll", "CoCreateInstance") {
    return create_fails(c, "CoCreateInstance", c->arg[0], c->arg[3], c->arg[4]);
}
WIN_API_STUB(combase_CoGetClassObject, "combase.dll", "CoGetClassObject") {
    return create_fails(c, "CoGetClassObject", c->arg[0], c->arg[3], c->arg[4]);
}
// CoCreateInstanceEx(clsid, outer, context, server info, count, MULTI_QI* results): each {iid, itf = NULL, hr}.
WIN_API_STUB(combase_CoCreateInstanceEx, "combase.dll", "CoCreateInstanceEx") {
    WinProcess* p = c->proc;
    const u32 hr = initialized(p) ? REGDB_E_CLASSNOTREG : CO_E_NOTINITIALIZED;
    const u32 n = (u32)c->arg[4] < 256 ? (u32)c->arg[4] : 256;
    u64 first_iid = 0;
    for (u32 i = 0; i < n; ++i) {
        const u64 at = c->arg[5] + 24ull * i;
        u64 iid = 0;
        const u64 null = 0;
        if (!win_read(p, at, &iid, 8) || !win_write(p, at + 8, &null, 8) || !win_write(p, at + 16, &hr, 4)) {
            c->ret = E_POINTER_;
            return true;
        }
        if (!i) first_iid = iid;
    }
    log_com(p, "CoCreateInstanceEx", c->arg[0], first_iid, hr);
    c->ret = hr;
    return true;
}

// CoGetObject(name, bind options, iid, *ppv): monikers ("winmgmts:\\.\root\cimv2", "Elevation:Administrator!new:...").
WIN_API_STUB(ole32_CoGetObject, "ole32.dll", "CoGetObject") {
    WinProcess* p = c->proc;
    char name[300], t[340];
    win_sb_read_str(p, c->arg[0], true, name, sizeof(name));
    const u64 null = 0;
    if (c->arg[3]) win_write(p, c->arg[3], &null, 8);
    if (WinSbEvent* ev = win_sb_event(p, WIN_SB_COM)) {
        snprintf(t, sizeof(t), "CoGetObject \"%s\"", name);
        ev->text = win_sb_text(p, t);
        ev->value = MK_E_SYNTAX;
    }
    c->ret = MK_E_SYNTAX;
    return true;
}

// CLSIDFromProgID(progid, *clsid): logged, then the real lookup runs (the registry has no such classes).
WIN_API_STUB(combase_CLSIDFromProgID, "combase.dll", "CLSIDFromProgID") {
    char name[200], t[240];
    win_sb_read_str(c->proc, c->arg[0], true, name, sizeof(name));
    if (WinSbEvent* ev = win_sb_event(c->proc, WIN_SB_COM)) {
        snprintf(t, sizeof(t), "CLSIDFromProgID \"%s\"", name);
        ev->text = win_sb_text(c->proc, t);
    }
    return false;
}

// UuidCreate(UUID*): version 4 from a counter mixed with splitmix64 (deterministic per run).
u64 mix(u64 x) {
    x += 0x9E3779B97F4A7C15ull;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ull;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBull;
    return x ^ (x >> 31);
}
WIN_API_STUB(rpcrt4_UuidCreate, "rpcrt4.dll", "UuidCreate") {
    WinSandbox* s = win_sandbox(c->proc);
    if (!s) return false;
    u64 g[2] = { mix(0x5EED0000ull + 2 * s->uuid_counter), mix(0x5EED0001ull + 2 * s->uuid_counter) };
    ++s->uuid_counter;
    u8* b = (u8*)g;
    b[7] = (u8)((b[7] & 0x0F) | 0x40);         // version 4 (Data3 high nibble)
    b[8] = (u8)((b[8] & 0x3F) | 0x80);         // variant RFC 4122
    c->ret = c->arg[0] && win_write(c->proc, c->arg[0], g, 16) ? 0 : 1783;   // RPC_S_OK / RPC_X_NULL_REF_POINTER
    return true;
}
// UuidCreateSequential: version 1 with the instruction clock as time and a fixed node (MAC) address.
WIN_API_STUB(rpcrt4_UuidCreateSequential, "rpcrt4.dll", "UuidCreateSequential") {
    WinSandbox* s = win_sandbox(c->proc);
    if (!s) return false;
    const u64 t = 0x01DC0000000000ull + c->emu->icount / 100 + s->uuid_counter++;
    u8 g[16];
    const u32 lo = (u32)t;
    const u16 mid = (u16)(t >> 32), hi = (u16)(((t >> 48) & 0x0FFF) | 0x1000);
    memcpy(g, &lo, 4);
    memcpy(g + 4, &mid, 2);
    memcpy(g + 6, &hi, 2);
    g[8] = 0x80 | (u8)(s->uuid_counter >> 8 & 0x3F);
    g[9] = (u8)s->uuid_counter;
    static const u8 node[6] = { 0xD4, 0x5D, 0x64, 0x1A, 0x2B, 0x3C };
    memcpy(g + 10, node, 6);
    c->ret = c->arg[0] && win_write(c->proc, c->arg[0], g, 16) ? 0 : 1783;
    return true;
}

}  // namespace
