// user32 dialogs stubbed at the DLL boundary (apistub.h): the sandbox's win32k has no windows (sys_user.cpp), so a
// message box would fault inside user32's drawing code. The box "is clicked" at once: the default button's result
// (IDOK for MB_OK / MB_OKCANCEL, IDYES for the yes / no styles, IDABORT -> IDIGNORE... see below), and its caption and
// text go to the system call notes, which is what an analyst wants from a sample's message box.
#include "emu/win/apistub.h"
#include "emu/win/sandbox.h"
#include "emu/win/sys.h"
#include <stdio.h>
#include <string.h>

namespace {

constexpr u32 ID_OK = 1, ID_IGNORE = 5, ID_YES = 6, ID_CONTINUE = 11;

// The result of pressing the default (first) button of style `type`.
u32 default_button(u32 type) {
    switch (type & 0xF) {
        case 2: return ID_IGNORE;       // MB_ABORTRETRYIGNORE: ignore lets the program go on
        case 3:                         // MB_YESNOCANCEL
        case 4: return ID_YES;          // MB_YESNO
        case 6: return ID_CONTINUE;     // MB_CANCELTRYCONTINUE
        default: return ID_OK;          // MB_OK, MB_OKCANCEL, MB_RETRYCANCEL (retry would loop): OK
    }
}

void read_text(WinProcess* p, u64 va, bool wide, char* out, u32 cap) {
    u32 o = 0;
    for (u32 i = 0; va && o + 1 < cap && i < 4096; ++i) {
        u16 ch = 0;
        if (!win_read(p, va + (wide ? 2ull * i : i), &ch, wide ? 2 : 1) || !ch) break;
        out[o++] = ch >= 0x20 && ch < 0x7F ? (char)ch : ch == '\n' ? '|' : '?';
    }
    out[o] = 0;
}

bool message_box(WinApiCallCtx* c, u64 text, u64 caption, u32 type, bool wide) {
    char t[160], cap[80];
    read_text(c->proc, text, wide, t, sizeof(t));
    read_text(c->proc, caption, wide, cap, sizeof(cap));
    win_sys_note(c->proc, "MessageBox \"%s\": %s", cap, t);
    c->ret = default_button(type);
    if (WinSbEvent* ev = win_sb_event(c->proc, WIN_SB_MSGBOX)) {     // run report (sandbox.h)
        char line[260];
        snprintf(line, sizeof(line), "%s: %s", cap, t);
        ev->text = win_sb_text(c->proc, line);
        ev->value = c->ret;
    }
    return true;
}

}  // namespace

// MessageBox(A|W)(hWnd, Text, Caption, Type), MessageBoxEx(A|W)(+ LanguageId), MessageBoxTimeout(A|W)(+ Language,
// Milliseconds)
WIN_API_STUB(user32_MessageBoxW, "user32.dll", "MessageBoxW") { return message_box(c, c->arg[1], c->arg[2], (u32)c->arg[3], true); }
WIN_API_STUB(user32_MessageBoxA, "user32.dll", "MessageBoxA") { return message_box(c, c->arg[1], c->arg[2], (u32)c->arg[3], false); }
WIN_API_STUB(user32_MessageBoxExW, "user32.dll", "MessageBoxExW") { return message_box(c, c->arg[1], c->arg[2], (u32)c->arg[3], true); }
WIN_API_STUB(user32_MessageBoxExA, "user32.dll", "MessageBoxExA") { return message_box(c, c->arg[1], c->arg[2], (u32)c->arg[3], false); }
WIN_API_STUB(user32_MessageBoxTimeoutW, "user32.dll", "MessageBoxTimeoutW") {
    return message_box(c, c->arg[1], c->arg[2], (u32)c->arg[3], true);
}
WIN_API_STUB(user32_MessageBoxTimeoutA, "user32.dll", "MessageBoxTimeoutA") {
    return message_box(c, c->arg[1], c->arg[2], (u32)c->arg[3], false);
}
