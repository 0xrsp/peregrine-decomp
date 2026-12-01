#pragma once
// Keyboard shortcuts: one static table maps key chords to commands. views.cpp dispatches it every frame; the
// menus and the F1 window print their keys from it, and README.md lists the same table — keep them in sync.
#include "core/types.h"

enum Cmd : u8 {
    // File
    CMD_OPEN, CMD_CLOSE, CMD_RELOAD, CMD_NEXT_FILE, CMD_PREV_FILE,
    // Navigate (jumps: recorded in the back / forward history)
    CMD_GOTO, CMD_BACK, CMD_FORWARD, CMD_ENTRY, CMD_FOLLOW,
    // Move (no history)
    CMD_UP, CMD_DOWN, CMD_PAGE_UP, CMD_PAGE_DOWN, CMD_HOME, CMD_END, CMD_FIRST, CMD_LAST, CMD_PREV_FUNC, CMD_NEXT_FUNC,
    CMD_LEFT, CMD_RIGHT,
    // Panels
    CMD_SHOW_LISTING, CMD_SHOW_FUNCTIONS, CMD_SHOW_STRINGS, CMD_SHOW_XREFS, CMD_SHOW_IMPORTS, CMD_SHOW_EXPORTS,
    CMD_SHOW_SEGMENTS, CMD_SHOW_SUMMARY, CMD_SHOW_HEX, CMD_NEW_LISTING, CMD_FILTER, CMD_CLEAR_FILTER,
    // Edit
    CMD_COPY, CMD_COPY_ADDRESS,
    // View
    CMD_ZOOM_IN, CMD_ZOOM_OUT, CMD_ZOOM_RESET, CMD_TOGGLE_BYTES, CMD_RESET_LAYOUT, CMD_HELP,
    CMD_COUNT
};

enum CmdGroup : u8 { GROUP_FILE, GROUP_NAVIGATE, GROUP_MOVE, GROUP_PANELS, GROUP_EDIT, GROUP_VIEW, GROUP_COUNT };

// Where a hotkey works: anywhere, only with a listing focused, only in a list panel (Functions, Strings, Xrefs,
// Imports, Exports, Segments), in a listing or the hex view, or in all of those.
enum Scope : u8 { SCOPE_GLOBAL, SCOPE_LISTING, SCOPE_LIST, SCOPE_NAV, SCOPE_CODE };

enum HotkeyFlags : u8 {
    HK_REPEAT = 1,          // fires again while held
    HK_IN_TEXT = 2,         // also works while a text box has focus
};

struct CmdDesc {
    const char* name;       // menu / help text
    u8 group;               // CmdGroup
};

struct Hotkey {
    int chord;              // ImGuiKeyChord: ImGuiMod_* | ImGuiKey_*
    u8 cmd;                 // Cmd
    u8 scope;               // Scope
    u8 flags;               // HotkeyFlags
};

extern const CmdDesc g_cmds[CMD_COUNT];
extern const Hotkey g_hotkeys[];
extern const u32 g_hotkey_count;

const char* group_name(u8 group);
const char* scope_name(u8 scope);
// "Ctrl+Shift+C", "Alt+Left", "F1", ...
const char* chord_name(int chord, char* buf, u32 cap);
// Inverse of chord_name ("Ctrl+Shift+C", case-insensitive); 0 when not a key. Used by the --keys dev flag.
int chord_parse(const char* text);
// All keys bound to `cmd`, joined with ", " (empty when none). `scope_filter` < 0: every scope.
const char* cmd_keys(u8 cmd, char* buf, u32 cap, int scope_filter = -1);
