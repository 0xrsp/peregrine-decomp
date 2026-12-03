#pragma once
// Keyboard shortcuts: one static table maps key chords to GUI commands. views.cpp dispatches it every frame; the
// menus and the F1 window print their keys from it (README.md lists only a few main keys).
// (GUI commands are not the api/ command table rows: those run through the palette, Ctrl+Shift+P.)
#include "core/types.h"

enum Cmd : u8 {
    // File
    CMD_OPEN, CMD_CLOSE, CMD_RELOAD, CMD_SAVE, CMD_NEXT_FILE, CMD_PREV_FILE, CMD_DIFF, CMD_SETTINGS,
    // Navigate (jumps: recorded in the back / forward history)
    CMD_GOTO, CMD_BACK, CMD_FORWARD, CMD_ENTRY, CMD_FOLLOW, CMD_SEARCH_BYTES, CMD_SEARCH_TEXT, CMD_SEARCH_IMM,
    CMD_SEARCH_NEXT, CMD_SEARCH_PREV,
    // Move (no history)
    CMD_UP, CMD_DOWN, CMD_PAGE_UP, CMD_PAGE_DOWN, CMD_HOME, CMD_END, CMD_FIRST, CMD_LAST, CMD_PREV_FUNC, CMD_NEXT_FUNC,
    CMD_LEFT, CMD_RIGHT,
    // Panels
    CMD_SHOW_LISTING, CMD_SHOW_FUNCTIONS, CMD_SHOW_STRINGS, CMD_SHOW_XREFS, CMD_SHOW_IMPORTS, CMD_SHOW_EXPORTS,
    CMD_SHOW_SEGMENTS, CMD_SHOW_SUMMARY, CMD_SHOW_HEX, CMD_SHOW_BOOKMARKS, CMD_NEW_LISTING,
    CMD_TOGGLE_GRAPH, CMD_SHOW_GRAPH, CMD_SHOW_CALLGRAPH, CMD_SHOW_CALLS, CMD_SHOW_SYMBOLS, CMD_SHOW_DECOMP, CMD_TOGGLE_DECOMP,
    CMD_SHOW_IL, CMD_SHOW_TYPES, CMD_SHOW_FRAME, CMD_SHOW_PROJECT, CMD_SHOW_MEMBERS, CMD_SHOW_MANIFEST, CMD_SHOW_METADATA,
    CMD_PALETTE, CMD_FILTER,
    CMD_CLEAR_FILTER,
    // Edit
    CMD_COPY, CMD_SELECT_FUNC, CMD_COPY_ADDRESS, CMD_RENAME, CMD_COMMENT, CMD_COMMENT_PRE, CMD_BOOKMARK, CMD_UNDO, CMD_REDO,
    CMD_DEFINE_CODE, CMD_DEFINE_DATA, CMD_DEFINE_STRING, CMD_UNDEFINE, CMD_CREATE_FUNCTION, CMD_ASSEMBLE, CMD_PATCH_NOP,
    CMD_REVERT_PATCH, CMD_SET_TYPE, CMD_MAKE_ARRAY, CMD_EQUATE, CMD_INLINE_CALL, CMD_INLINE_FUNC,
    // View
    CMD_ZOOM_IN, CMD_ZOOM_OUT, CMD_ZOOM_RESET, CMD_TOGGLE_BYTES, CMD_TOGGLE_REGIONS, CMD_LISTING_C, CMD_GRAPH_FIT, CMD_GRAPH_ZOOM_IN, CMD_GRAPH_ZOOM_OUT,
    CMD_GRAPH_ZOOM_100, CMD_RESET_LAYOUT, CMD_HELP,
    // Emulator (emu_ui.cpp)
    CMD_EMU_START, CMD_EMU_RUN, CMD_EMU_STEP, CMD_EMU_STEP_OVER, CMD_EMU_STEP_OUT, CMD_EMU_RUN_TO, CMD_EMU_BREAK,
    CMD_EMU_TOGGLE_BP, CMD_EMU_SNAPSHOT, CMD_EMU_SHOW,
    CMD_COUNT
};

enum UiCmdGroup : u8 { GROUP_FILE, GROUP_NAVIGATE, GROUP_MOVE, GROUP_PANELS, GROUP_EDIT, GROUP_VIEW, GROUP_EMU, GROUP_COUNT };

// Where a hotkey works: anywhere; with a listing (or the Graph, its other face) focused; in a list panel
// (Functions, Strings, Xrefs, Imports, Exports, Segments, Bookmarks, and the Members / Manifest / Metadata panels);
// in a listing / graph / hex / list; in a listing, the hex view or the Members / Metadata panels (Left / Right:
// collapse / expand, previous / next table); in the Graph panel (CFG / Calls / Refs).
enum KeyScope : u8 { KS_GLOBAL, KS_LISTING, KS_LIST, KS_NAV, KS_CODE, KS_GRAPH };

enum HotkeyFlags : u8 {
    HK_REPEAT = 1,          // fires again while held
    HK_IN_TEXT = 2,         // also works while a text box has focus
};

struct UiCmdDesc {
    const char* name;       // menu / help text
    u8 group;               // UiCmdGroup
};

struct Hotkey {
    int chord;              // ImGuiKeyChord: ImGuiMod_* | ImGuiKey_*
    u8 cmd;                 // Cmd
    u8 scope;               // Scope
    u8 flags;               // HotkeyFlags
};

extern const UiCmdDesc g_ui_cmds[CMD_COUNT];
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
