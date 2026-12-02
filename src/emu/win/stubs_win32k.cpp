// win32k at the DLL boundary (sandbox.h, DESIGN.md §6.18: "win32k (user32 / win32u, minimal GUI)"): the sandbox has no
// window manager (sys_user.cpp only gives user32's DllMain what it reads), so user32 exports that would reach NtUser*
// system calls are answered here. Window classes register (fake atoms), window and dialog creation fails gracefully
// (NULL, ERROR_ACCESS_DENIED: as for a desktop the process may not use), message loops end at once (WM_QUIT), window
// searches find nothing, and the screen looks like a 1920x1080 single-monitor desktop. Message boxes are in
// stub_user.cpp. Everything a sample tries is logged as a report event.
#include "emu/win/apistub.h"
#include "emu/win/sandbox.h"
#include <stdio.h>
#include <string.h>

namespace {

constexpr u64 DESKTOP_HWND = 0x10010;
constexpr u32 ERROR_ACCESS_DENIED_ = 5, ERROR_INVALID_WINDOW_HANDLE = 1400;

bool done(WinApiCallCtx* c, u64 ret, u32 err = 0) {
    win_api_set_last_error(c, err);
    c->ret = ret;
    return true;
}

// Class name or atom (MAKEINTATOM) at va.
void class_name(WinProcess* p, u64 va, bool wide, char* out, u32 cap) {
    if (va && va < 0x10000) snprintf(out, cap, "#%llu", (unsigned long long)va);
    else win_sb_read_str(p, va, wide, out, cap);
}

void log_window(WinProcess* p, const char* what, u64 cls, u64 title, bool wide) {
    WinSbEvent* ev = win_sb_event(p, WIN_SB_WINDOW);
    if (!ev) return;
    char cn[128], tn[128], t[300];
    class_name(p, cls, wide, cn, sizeof(cn));
    win_sb_read_str(p, title, wide, tn, sizeof(tn));
    snprintf(t, sizeof(t), "%s class \"%s\" title \"%s\"", what, cn, tn);
    ev->text = win_sb_text(p, t);
}

// RegisterClass(W|A)(WNDCLASS*) / RegisterClassEx(W|A)(WNDCLASSEX*): lpszClassName is at +64 in both (x64).
bool register_class(WinApiCallCtx* c, bool wide) {
    u64 name = 0;
    if (!c->arg[0] || !win_read(c->proc, c->arg[0] + 64, &name, 8)) return done(c, 0, 87);
    WinSandbox* s = win_sandbox(c->proc);
    if (!s) return false;
    log_window(c->proc, "register", name, 0, wide);
    return done(c, 0xC000 + (s->next_atom++ % 0x3FFF));
}
WIN_API_STUB(user32_RegisterClassW, "user32.dll", "RegisterClassW") { return register_class(c, true); }
WIN_API_STUB(user32_RegisterClassA, "user32.dll", "RegisterClassA") { return register_class(c, false); }
WIN_API_STUB(user32_RegisterClassExW, "user32.dll", "RegisterClassExW") { return register_class(c, true); }
WIN_API_STUB(user32_RegisterClassExA, "user32.dll", "RegisterClassExA") { return register_class(c, false); }
WIN_API_STUB(user32_UnregisterClassW, "user32.dll", "UnregisterClassW") { return done(c, 1); }
WIN_API_STUB(user32_UnregisterClassA, "user32.dll", "UnregisterClassA") { return done(c, 1); }

// CreateWindowEx(W|A)(ex style, class, title, style, x, y, w, h, parent, menu, instance, param)
WIN_API_STUB(user32_CreateWindowExW, "user32.dll", "CreateWindowExW") {
    log_window(c->proc, "create", c->arg[1], c->arg[2], true);
    return done(c, 0, ERROR_ACCESS_DENIED_);
}
WIN_API_STUB(user32_CreateWindowExA, "user32.dll", "CreateWindowExA") {
    log_window(c->proc, "create", c->arg[1], c->arg[2], false);
    return done(c, 0, ERROR_ACCESS_DENIED_);
}
// Dialogs: DialogBoxParam -> -1, CreateDialogParam -> NULL
WIN_API_STUB(user32_DialogBoxParamW, "user32.dll", "DialogBoxParamW") {
    log_window(c->proc, "dialog", 0, 0, true);
    return done(c, ~0ull, ERROR_ACCESS_DENIED_);
}
WIN_API_STUB(user32_DialogBoxParamA, "user32.dll", "DialogBoxParamA") {
    log_window(c->proc, "dialog", 0, 0, false);
    return done(c, ~0ull, ERROR_ACCESS_DENIED_);
}
WIN_API_STUB(user32_CreateDialogParamW, "user32.dll", "CreateDialogParamW") {
    log_window(c->proc, "dialog", 0, 0, true);
    return done(c, 0, ERROR_ACCESS_DENIED_);
}
WIN_API_STUB(user32_CreateDialogParamA, "user32.dll", "CreateDialogParamA") {
    log_window(c->proc, "dialog", 0, 0, false);
    return done(c, 0, ERROR_ACCESS_DENIED_);
}

// Message loops end at once: GetMessage retrieves WM_QUIT (MSG x64: hwnd 0, message 8, wParam 16, lParam 24).
bool get_message(WinApiCallCtx* c) {
    u8 msg[48] = {};
    msg[8] = 0x12;                              // WM_QUIT
    if (c->arg[0]) win_write(c->proc, c->arg[0], msg, sizeof(msg));
    return done(c, 0);
}
WIN_API_STUB(user32_GetMessageW, "user32.dll", "GetMessageW") { return get_message(c); }
WIN_API_STUB(user32_GetMessageA, "user32.dll", "GetMessageA") { return get_message(c); }
WIN_API_STUB(user32_PeekMessageW, "user32.dll", "PeekMessageW") { return done(c, 0); }
WIN_API_STUB(user32_PeekMessageA, "user32.dll", "PeekMessageA") { return done(c, 0); }
WIN_API_STUB(user32_TranslateMessage, "user32.dll", "TranslateMessage") { return done(c, 0); }
WIN_API_STUB(user32_DispatchMessageW, "user32.dll", "DispatchMessageW") { return done(c, 0); }
WIN_API_STUB(user32_DispatchMessageA, "user32.dll", "DispatchMessageA") { return done(c, 0); }
WIN_API_STUB(user32_PostQuitMessage, "user32.dll", "PostQuitMessage") { return done(c, 0); }
WIN_API_STUB(user32_PostMessageW, "user32.dll", "PostMessageW") { return done(c, 0, ERROR_INVALID_WINDOW_HANDLE); }
WIN_API_STUB(user32_PostMessageA, "user32.dll", "PostMessageA") { return done(c, 0, ERROR_INVALID_WINDOW_HANDLE); }
WIN_API_STUB(user32_SendMessageW, "user32.dll", "SendMessageW") { return done(c, 0, ERROR_INVALID_WINDOW_HANDLE); }
WIN_API_STUB(user32_SendMessageA, "user32.dll", "SendMessageA") { return done(c, 0, ERROR_INVALID_WINDOW_HANDLE); }
WIN_API_STUB(user32_ShowWindow, "user32.dll", "ShowWindow") { return done(c, 0); }
WIN_API_STUB(user32_UpdateWindow, "user32.dll", "UpdateWindow") { return done(c, 0, ERROR_INVALID_WINDOW_HANDLE); }
WIN_API_STUB(user32_DestroyWindow, "user32.dll", "DestroyWindow") { return done(c, 0, ERROR_INVALID_WINDOW_HANDLE); }
WIN_API_STUB(user32_EnumWindows, "user32.dll", "EnumWindows") { return done(c, 1); }       // no windows to enumerate

// Window searches (debugger / analysis-tool windows) find nothing; logged.
WIN_API_STUB(user32_FindWindowW, "user32.dll", "FindWindowW") {
    log_window(c->proc, "find", c->arg[0], c->arg[1], true);
    return done(c, 0);
}
WIN_API_STUB(user32_FindWindowA, "user32.dll", "FindWindowA") {
    log_window(c->proc, "find", c->arg[0], c->arg[1], false);
    return done(c, 0);
}
WIN_API_STUB(user32_FindWindowExW, "user32.dll", "FindWindowExW") {
    log_window(c->proc, "find", c->arg[2], c->arg[3], true);
    return done(c, 0);
}
WIN_API_STUB(user32_FindWindowExA, "user32.dll", "FindWindowExA") {
    log_window(c->proc, "find", c->arg[2], c->arg[3], false);
    return done(c, 0);
}
WIN_API_STUB(user32_GetDesktopWindow, "user32.dll", "GetDesktopWindow") { return done(c, DESKTOP_HWND); }
WIN_API_STUB(user32_GetForegroundWindow, "user32.dll", "GetForegroundWindow") { return done(c, DESKTOP_HWND); }
bool window_text(WinApiCallCtx* c, bool wide) {
    const u16 zero = 0;
    if (c->arg[1] && (i32)c->arg[2] > 0) win_write(c->proc, c->arg[1], &zero, wide ? 2 : 1);
    return done(c, 0);
}
WIN_API_STUB(user32_GetWindowTextW, "user32.dll", "GetWindowTextW") { return window_text(c, true); }
WIN_API_STUB(user32_GetWindowTextA, "user32.dll", "GetWindowTextA") { return window_text(c, false); }

// Screen metrics of a 1920x1080, 96 DPI, one-monitor desktop with a mouse (the SERVERINFO the sandbox gives user32 has
// no metrics: user32's own GetSystemMetrics would answer 0).
WIN_API_STUB(user32_GetSystemMetrics, "user32.dll", "GetSystemMetrics") {
    u32 v = 0;
    switch ((u32)c->arg[0]) {
    case 0: case 16: case 78: v = 1920; break;         // SM_CXSCREEN, SM_CXFULLSCREEN, SM_CXVIRTUALSCREEN
    case 1: case 79: v = 1080; break;                  // SM_CYSCREEN, SM_CYVIRTUALSCREEN
    case 17: v = 1017; break;                          // SM_CYFULLSCREEN
    case 4: v = 23; break;                             // SM_CYCAPTION
    case 5: case 6: v = 1; break;                      // SM_CXBORDER, SM_CYBORDER
    case 11: case 12: v = 32; break;                   // SM_CXICON, SM_CYICON
    case 13: case 14: v = 32; break;                   // SM_CXCURSOR, SM_CYCURSOR
    case 19: v = 1; break;                             // SM_MOUSEPRESENT
    case 43: v = 5; break;                             // SM_CMOUSEBUTTONS
    case 75: v = 1; break;                             // SM_MOUSEWHEELPRESENT
    case 80: v = 1; break;                             // SM_CMONITORS
    case 81: v = 1; break;                             // SM_SAMEDISPLAYFORMAT
    default: v = 0; break;                             // incl. SM_REMOTESESSION, SM_CLEANBOOT, SM_DEBUG
    }
    return done(c, v);
}

// The cursor wanders slowly with the instruction clock (deterministic; "has the mouse moved" checks see movement).
WIN_API_STUB(user32_GetCursorPos, "user32.dll", "GetCursorPos") {
    const u64 t = c->emu->icount / 5000000;
    const i32 pt[2] = { (i32)(400 + (t * 37) % 1100), (i32)(300 + (t * 23) % 500) };
    if (!c->arg[0] || !win_write(c->proc, c->arg[0], pt, sizeof(pt))) return done(c, 0, 998);   // ERROR_NOACCESS
    return done(c, 1);
}

// SetWindowsHookEx(W|A)(id, proc, module, thread): a handle is given, the hook never fires (no input). Logged: keyboard /
// mouse hooks are what keyloggers install.
bool set_hook(WinApiCallCtx* c) {
    WinSandbox* s = win_sandbox(c->proc);
    if (!s) return false;
    if (WinSbEvent* ev = win_sb_event(c->proc, WIN_SB_HOOK)) {
        static const char* const names[] = { "WH_MSGFILTER", "WH_JOURNALRECORD", "WH_JOURNALPLAYBACK", "WH_KEYBOARD",
                                             "WH_GETMESSAGE", "WH_CALLWNDPROC", "WH_CBT", "WH_SYSMSGFILTER", "WH_MOUSE",
                                             "?", "WH_DEBUG", "WH_SHELL", "WH_FOREGROUNDIDLE", "WH_CALLWNDPROCRET",
                                             "WH_KEYBOARD_LL", "WH_MOUSE_LL" };
        const i32 id = (i32)c->arg[0];
        char t[96];
        snprintf(t, sizeof(t), "SetWindowsHookEx %s (%d) proc 0x%llX thread %u", id >= -1 && id <= 14 ? names[id + 1] : "?",
                 id, (unsigned long long)c->arg[1], (u32)c->arg[3]);
        ev->text = win_sb_text(c->proc, t);
        ev->value = (u64)(i64)id;
        ev->value2 = c->arg[1];
    }
    return done(c, 0x30000 + 4ull * ++s->hooks);
}
WIN_API_STUB(user32_SetWindowsHookExW, "user32.dll", "SetWindowsHookExW") { return set_hook(c); }
WIN_API_STUB(user32_SetWindowsHookExA, "user32.dll", "SetWindowsHookExA") { return set_hook(c); }
WIN_API_STUB(user32_UnhookWindowsHookEx, "user32.dll", "UnhookWindowsHookEx") { return done(c, 1); }
WIN_API_STUB(user32_CallNextHookEx, "user32.dll", "CallNextHookEx") { return done(c, 0); }
WIN_API_STUB(user32_GetAsyncKeyState, "user32.dll", "GetAsyncKeyState") { return done(c, 0); }
WIN_API_STUB(user32_GetKeyState, "user32.dll", "GetKeyState") { return done(c, 0); }
WIN_API_STUB(user32_OpenClipboard, "user32.dll", "OpenClipboard") { return done(c, 0, ERROR_ACCESS_DENIED_); }
WIN_API_STUB(user32_GetKeyboardLayout, "user32.dll", "GetKeyboardLayout") { return done(c, 0x04090409); }
// GetKeyboardLayoutList(count, list): en-US only.
WIN_API_STUB(user32_GetKeyboardLayoutList, "user32.dll", "GetKeyboardLayoutList") {
    const u64 hkl = 0x04090409;
    if ((i32)c->arg[0] > 0 && c->arg[1]) win_write(c->proc, c->arg[1], &hkl, 8);
    return done(c, 1);
}
WIN_API_STUB(user32_GetDC, "user32.dll", "GetDC") { return done(c, 0); }
WIN_API_STUB(user32_GetWindowDC, "user32.dll", "GetWindowDC") { return done(c, 0); }
WIN_API_STUB(user32_ReleaseDC, "user32.dll", "ReleaseDC") { return done(c, 0); }
WIN_API_STUB(user32_SystemParametersInfoW, "user32.dll", "SystemParametersInfoW") { return done(c, 0, 87); }
WIN_API_STUB(user32_SystemParametersInfoA, "user32.dll", "SystemParametersInfoA") { return done(c, 0, 87); }
WIN_API_STUB(user32_LoadIconW, "user32.dll", "LoadIconW") { return done(c, 0x10020); }
WIN_API_STUB(user32_LoadIconA, "user32.dll", "LoadIconA") { return done(c, 0x10020); }
WIN_API_STUB(user32_LoadCursorW, "user32.dll", "LoadCursorW") { return done(c, 0x10024); }
WIN_API_STUB(user32_LoadCursorA, "user32.dll", "LoadCursorA") { return done(c, 0x10024); }

}  // namespace
