// DLL-boundary stubs (apistub.h): registry, hooks on mapped images, the call convention.
#include "emu/win/apistub.h"
#include "emu/win/boot.h"
#include "emu/win/sandbox.h"
#include <stdlib.h>
#include <string.h>

namespace {

WinApiStubReg* s_first;

constexpr u32 MAX_STUB_HOOKS = 1024;

struct StubHook {
    WinProcess* p;
    const WinApiStubReg* reg;
    u64 base;               // image the hook belongs to
    u32 id;                 // emu code hook
};

}  // namespace

struct WinApiStubState {
    StubHook* hooks[MAX_STUB_HOOKS];
    u32 count;
    u64 calls;
};

namespace {

WinApiStubState* state(WinProcess* p, bool create) {
    if (!p->boot) return nullptr;
    if (!p->boot->api_stubs && create) p->boot->api_stubs = (WinApiStubState*)calloc(1, sizeof(WinApiStubState));
    return p->boot->api_stubs;
}

u32 on_stub(Emu* e, u64 va, void* user) {
    StubHook* h = (StubHook*)user;
    (void)va;
    WinApiCallCtx c = {};
    c.proc = h->p;
    c.emu = e;
    const u64 rsp = e->cpu.gpr[EMU_RSP];
    c.arg[0] = e->cpu.gpr[EMU_RCX];
    c.arg[1] = e->cpu.gpr[EMU_RDX];
    c.arg[2] = e->cpu.gpr[EMU_R8];
    c.arg[3] = e->cpu.gpr[EMU_R9];
    if (!win_read(h->p, rsp, &c.ret_addr, 8)) return EMU_HOOK_CONTINUE;    // let the real code fault
    for (u32 i = 4; i < ARRAY_COUNT(c.arg); ++i) win_read(h->p, rsp + 0x28 + 8 * (u64)(i - 4), &c.arg[i], 8);
    win_sandbox_on_stub(h->p, e, va);           // the API trace records the call (the stub may skip the export)
    if (!h->reg->fn(&c)) return EMU_HOOK_CONTINUE;
    if (WinApiStubState* s = state(h->p, false)) ++s->calls;
    e->cpu.gpr[EMU_RAX] = c.ret;
    e->cpu.gpr[EMU_RSP] = rsp + 8;
    e->cpu.rip = c.ret_addr;
    return EMU_HOOK_JUMP;
}

bool setup_stubs(WinProcess*, char*, u32) { return true; }

void free_stubs(WinProcess* p) {
    WinApiStubState* s = p->boot ? p->boot->api_stubs : nullptr;
    if (!s) return;
    for (u32 i = 0; i < s->count; ++i) free(s->hooks[i]);
    free(s);
    p->boot->api_stubs = nullptr;
}

WinSetupReg s_setup_stubs = { "api_stubs", WIN_SETUP_LATE, setup_stubs, free_stubs, nullptr };
WinSetupAutoReg s_setup_stubs_auto(&s_setup_stubs);

}  // namespace

void win_api_stub_register(WinApiStubReg* r) {
    r->next = s_first;
    s_first = r;
}

void win_api_stubs_attach(WinProcess* p, u64 base, u64 size) {
    if (!s_first || !p->boot) return;
    char name[64];
    u64 b;
    if (!win_image_name_at(p, base, name, sizeof(name), &b) || b != base) return;
    for (const WinApiStubReg* r = s_first; r; r = r->next) {
        if (_stricmp(r->dll, name)) continue;
        const u64 va = win_export_find(p, base, r->name);
        if (!va || va < base || va - base >= size) continue;
        WinApiStubState* s = state(p, true);
        if (!s || s->count >= MAX_STUB_HOOKS) return;
        StubHook* h = (StubHook*)calloc(1, sizeof(StubHook));
        if (!h) return;
        h->p = p;
        h->reg = r;
        h->base = base;
        h->id = emu_hook_code(p->emu, va, va + 1, on_stub, h);
        if (!h->id) {
            free(h);
            continue;
        }
        s->hooks[s->count++] = h;
    }
}

void win_api_stubs_detach(WinProcess* p, u64 base) {
    WinApiStubState* s = state(p, false);
    if (!s) return;
    for (u32 i = 0; i < s->count;) {
        if (s->hooks[i]->base != base) {
            ++i;
            continue;
        }
        emu_hook_code_remove(p->emu, s->hooks[i]->id);
        free(s->hooks[i]);
        s->hooks[i] = s->hooks[--s->count];
    }
}

void win_api_set_last_error(WinApiCallCtx* c, u32 err) {
    const u64 teb = c->emu->cpu.gs_base;
    if (teb) win_write(c->proc, teb + WIN_TEB_LAST_ERROR, &err, 4);
}

const WinApiStubReg* win_api_stub_list() { return s_first; }

u64 win_api_stub_calls(const WinProcess* p) { return p->boot && p->boot->api_stubs ? p->boot->api_stubs->calls : 0; }
