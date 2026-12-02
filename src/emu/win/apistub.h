#pragma once
// DLL-boundary stubs (DESIGN.md §6.18 "Sandbox environment": kernel interfaces too large for the system call level
// are answered at the DLL boundary). A stub replaces one export of a real DLL: when the DLL is mapped
// (win_map_image), a code hook goes on the export's address; when execution reaches it the stub runs on the host with
// the Win64 arguments and either returns to the caller (rax = result) or lets the real function run. Used where the
// real implementation needs a service process the sandbox does not have (lsass over RPC for account names ...).
//
//   WIN_API_STUB(sspicli_GetUserNameExW, "sspicli.dll", "GetUserNameExW") {
//       ... c->arg[0..11], win_read / win_write on c->proc ...
//       c->ret = TRUE;  return true;          // handled: back to the caller; false = run the real export
//   }
// Stubs set the thread's last error with win_api_set_last_error. Every guest pointer is untrusted (win_read / write).
#include "emu/win/win.h"

struct WinApiCallCtx {
    WinProcess* proc;
    Emu* emu;
    u64 arg[12];            // rcx rdx r8 r9, then the stack arguments (0 when unreadable)
    u64 ret;                // rax when handled
    u64 ret_addr;           // the caller's return address
};

typedef bool (*WinApiStubFn)(WinApiCallCtx* c);

struct WinApiStubReg {
    const char* dll;        // lower-case file name as in the export directory ("sspicli.dll")
    const char* name;       // export name
    WinApiStubFn fn;
    WinApiStubReg* next;
};
void win_api_stub_register(WinApiStubReg* r);
struct WinApiStubAutoReg {
    WinApiStubAutoReg(WinApiStubReg* r) { win_api_stub_register(r); }
};
#define WIN_API_STUB(Id, Dll, Name)                                                  \
    static bool win_api_stub_##Id(WinApiCallCtx* c);                                 \
    static WinApiStubReg win_api_stub_##Id##_reg = { Dll, Name, win_api_stub_##Id, nullptr }; \
    static WinApiStubAutoReg win_api_stub_##Id##_auto(&win_api_stub_##Id##_reg);     \
    static bool win_api_stub_##Id(WinApiCallCtx* c)

// Called by win_map_image after an image is in guest memory: hooks the stubbed exports of that DLL.
void win_api_stubs_attach(WinProcess* p, u64 base, u64 size);
// The image at `base` was unmapped: its hooks go away.
void win_api_stubs_detach(WinProcess* p, u64 base);
// TEB.LastErrorValue of the current thread.
void win_api_set_last_error(WinApiCallCtx* c, u32 err);
// Calls handled so far (statistics for tools).
u64 win_api_stub_calls(const WinProcess* p);
// Every registered stub (a list; tests call them with hostile arguments).
const WinApiStubReg* win_api_stub_list();
