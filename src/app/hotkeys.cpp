#include "app/hotkeys.h"
#include "imgui.h"
#include <stdio.h>
#include <string.h>

const UiCmdDesc g_ui_cmds[CMD_COUNT] = {
    { "Open files", GROUP_FILE },
    { "Close the file (saves its database when changed)", GROUP_FILE },
    { "Reload the file and analyse it again", GROUP_FILE },
    { "Save the database (<file>.pgdb)", GROUP_FILE },
    { "Next file tab", GROUP_FILE },
    { "Previous file tab", GROUP_FILE },
    { "Diff with another file", GROUP_FILE },
    { "Settings", GROUP_FILE },

    { "Go to an address or name", GROUP_NAVIGATE },
    { "Back", GROUP_NAVIGATE },
    { "Forward", GROUP_NAVIGATE },
    { "Go to the entry point", GROUP_NAVIGATE },
    { "Follow: jump to the token's / instruction's target, expand / collapse typed data; hex: back to the listing; lists: open the row", GROUP_NAVIGATE },
    { "Search bytes (hex with ?? wildcards)", GROUP_NAVIGATE },
    { "Search text (ASCII / UTF-16)", GROUP_NAVIGATE },
    { "Search an immediate / scalar value", GROUP_NAVIGATE },
    { "Next search result", GROUP_NAVIGATE },
    { "Previous search result", GROUP_NAVIGATE },

    { "Up one item (listing) / row (lists) / 16 bytes (hex)", GROUP_MOVE },
    { "Down one item (listing) / row (lists) / 16 bytes (hex)", GROUP_MOVE },
    { "Up one page", GROUP_MOVE },
    { "Down one page", GROUP_MOVE },
    { "Start of the function (listing) / first row (lists)", GROUP_MOVE },
    { "End of the function (listing) / last row (lists)", GROUP_MOVE },
    { "First item / first byte", GROUP_MOVE },
    { "Last item / last byte", GROUP_MOVE },
    { "Previous function", GROUP_MOVE },
    { "Next function", GROUP_MOVE },
    { "Previous token on the line, highlights its uses (listing) / byte (hex) / collapse (Members) / previous table (Metadata)", GROUP_MOVE },
    { "Next token on the line, highlights its uses (listing) / byte (hex) / expand (Members) / next table (Metadata)", GROUP_MOVE },

    { "Listing", GROUP_PANELS },
    { "Functions", GROUP_PANELS },
    { "Strings", GROUP_PANELS },
    { "Xrefs (references to / from the cursor)", GROUP_PANELS },
    { "Imports", GROUP_PANELS },
    { "Exports", GROUP_PANELS },
    { "Segments", GROUP_PANELS },
    { "Summary (triage: format, sections, entropy, imports, counts, timings)", GROUP_PANELS },
    { "Hex", GROUP_PANELS },
    { "Bookmarks", GROUP_PANELS },
    { "New listing view (own cursor and history)", GROUP_PANELS },
    { "Switch between the listing and the graph", GROUP_PANELS },
    { "Graph (control flow, call graph, and references)", GROUP_PANELS },
    { "Graph: Call graph mode (callers / callees around the current function)", GROUP_PANELS },
    { "Calls (caller / callee trees)", GROUP_PANELS },
    { "Symbols (functions, imports, exports, labels, classes)", GROUP_PANELS },
    { "Decompiler (C of the cursor's function)", GROUP_PANELS },
    { "Switch between the listing and the decompiler", GROUP_PANELS },
    { "IL (lifted, SSA, final PIR of the cursor's function)", GROUP_PANELS },
    { "Types (program types: struct editor; bundled type libraries)", GROUP_PANELS },
    { "Stack frame of the current function (name / type its slots)", GROUP_PANELS },
    { "Project (programs of a .pgproj, callers in the other programs)", GROUP_PANELS },
    { "Members (containers, installers, wrappers: nested member tree, open, extract)", GROUP_PANELS },
    { "Manifest (the program's description of itself: module, versions, entry, dependencies, payloads)", GROUP_PANELS },
    { "Metadata (raw format tables: sortable, filterable)", GROUP_PANELS },
    { "Command palette (every command of the CLI / MCP table)", GROUP_PANELS },
    { "Find in the listing (any text it shows, or C code); in other panels: focus the filter box", GROUP_NAVIGATE },
    { "Clear the filter", GROUP_PANELS },

    { "Copy the selected text, else the line (listing, decompiler) / byte (hex) / row (lists)", GROUP_EDIT },
    { "Select the whole function's text (listing, decompiler)", GROUP_EDIT },
    { "Copy the cursor address", GROUP_EDIT },
    { "Rename the name under the token cursor, else the cursor's item", GROUP_EDIT },
    { "Comment at the end of the line", GROUP_EDIT },
    { "Comment line above the item", GROUP_EDIT },
    { "Add, edit or remove a bookmark at the cursor", GROUP_EDIT },
    { "Undo (any source: GUI, CLI, agent)", GROUP_EDIT },
    { "Redo", GROUP_EDIT },
    { "Define code at the cursor", GROUP_EDIT },
    { "Define data at the cursor (again: byte / word / dword / qword)", GROUP_EDIT },
    { "Define a string at the cursor", GROUP_EDIT },
    { "Undefine the item at the cursor", GROUP_EDIT },
    { "Create a function at the cursor", GROUP_EDIT },
    { "Assemble at the cursor (patch)", GROUP_EDIT },
    { "NOP out the instruction at the cursor (patch)", GROUP_EDIT },
    { "Revert the patch at the cursor", GROUP_EDIT },
    { "Set the type at the cursor (instruction: function prototype; data: apply a type)", GROUP_EDIT },
    { "Array of the cursor item's type (or element size)", GROUP_EDIT },
    { "Enum / constant for the operand under the token cursor (equate)", GROUP_EDIT },
    { "Inline the call under the token cursor (decompiler, C listing) or at the cursor (disassembly); on an \"inlined from\" marker: never inline it", GROUP_EDIT },
    { "Always inline the called function under the token cursor / at the cursor (again: back to the default)", GROUP_EDIT },

    { "Zoom in", GROUP_VIEW },
    { "Zoom out", GROUP_VIEW },
    { "Reset zoom", GROUP_VIEW },
    { "Show / hide opcode bytes in the listing", GROUP_VIEW },
    { "Listing backgrounds by region (functions, padding, data, strings, imports, unexplored)", GROUP_VIEW },
    { "Listing: disassembly / C (the whole program decompiled, function after function)", GROUP_VIEW },
    { "Graph: fit the whole graph", GROUP_VIEW },
    { "Graph: zoom in", GROUP_VIEW },
    { "Graph: zoom out", GROUP_VIEW },
    { "Graph: 100 %", GROUP_VIEW },
    { "Reset the panel layout", GROUP_VIEW },
    { "Keyboard shortcuts", GROUP_VIEW },

    { "Emulate the cursor's function (arguments, stubs; then run / step with the keys below)", GROUP_EMU },
    { "Emulator: run / continue", GROUP_EMU },
    { "Emulator: step into", GROUP_EMU },
    { "Emulator: step over", GROUP_EMU },
    { "Emulator: step out (run until the function returns)", GROUP_EMU },
    { "Emulator: run to the cursor", GROUP_EMU },
    { "Emulator: break (stop the run)", GROUP_EMU },
    { "Emulator: toggle a breakpoint at the cursor", GROUP_EMU },
    { "Emulator: take a snapshot", GROUP_EMU },
    { "Emulator panels", GROUP_EMU },
};

// Order matters only for display: the first key of a command is the one the menus show.
const Hotkey g_hotkeys[] = {
    { ImGuiMod_Ctrl | ImGuiKey_O, CMD_OPEN, KS_GLOBAL, HK_IN_TEXT },
    { ImGuiMod_Ctrl | ImGuiKey_W, CMD_CLOSE, KS_GLOBAL, HK_IN_TEXT },
    { ImGuiMod_Ctrl | ImGuiKey_R, CMD_RELOAD, KS_GLOBAL, HK_IN_TEXT },
    { ImGuiMod_Ctrl | ImGuiKey_S, CMD_SAVE, KS_GLOBAL, HK_IN_TEXT },
    { ImGuiMod_Ctrl | ImGuiKey_PageDown, CMD_NEXT_FILE, KS_GLOBAL, HK_IN_TEXT },
    { ImGuiMod_Ctrl | ImGuiKey_PageUp, CMD_PREV_FILE, KS_GLOBAL, HK_IN_TEXT },
    { ImGuiMod_Ctrl | ImGuiKey_Comma, CMD_SETTINGS, KS_GLOBAL, HK_IN_TEXT },

    { ImGuiKey_G, CMD_GOTO, KS_GLOBAL, 0 },
    { ImGuiMod_Ctrl | ImGuiKey_G, CMD_GOTO, KS_GLOBAL, HK_IN_TEXT },
    { ImGuiKey_Escape, CMD_BACK, KS_LISTING, 0 },
    { ImGuiMod_Alt | ImGuiKey_LeftArrow, CMD_BACK, KS_GLOBAL, HK_IN_TEXT | HK_REPEAT },
    { ImGuiMod_Alt | ImGuiKey_RightArrow, CMD_FORWARD, KS_GLOBAL, HK_IN_TEXT | HK_REPEAT },
    { ImGuiMod_Ctrl | ImGuiKey_Enter, CMD_FORWARD, KS_GLOBAL, 0 },
    { ImGuiMod_Ctrl | ImGuiKey_E, CMD_ENTRY, KS_GLOBAL, HK_IN_TEXT },
    { ImGuiKey_Enter, CMD_FOLLOW, KS_NAV, 0 },
    { ImGuiKey_KeypadEnter, CMD_FOLLOW, KS_NAV, 0 },
    { ImGuiMod_Alt | ImGuiKey_B, CMD_SEARCH_BYTES, KS_GLOBAL, HK_IN_TEXT },
    { ImGuiMod_Ctrl | ImGuiMod_Alt | ImGuiKey_B, CMD_SEARCH_BYTES, KS_GLOBAL, HK_IN_TEXT },
    { ImGuiMod_Alt | ImGuiKey_T, CMD_SEARCH_TEXT, KS_GLOBAL, HK_IN_TEXT },
    { ImGuiMod_Alt | ImGuiKey_I, CMD_SEARCH_IMM, KS_GLOBAL, HK_IN_TEXT },
    { ImGuiKey_F3, CMD_SEARCH_NEXT, KS_GLOBAL, 0 },
    { ImGuiMod_Ctrl | ImGuiKey_F3, CMD_SEARCH_PREV, KS_GLOBAL, 0 },

    { ImGuiKey_UpArrow, CMD_UP, KS_NAV, HK_REPEAT },
    { ImGuiKey_DownArrow, CMD_DOWN, KS_NAV, HK_REPEAT },
    { ImGuiKey_PageUp, CMD_PAGE_UP, KS_NAV, HK_REPEAT },
    { ImGuiKey_PageDown, CMD_PAGE_DOWN, KS_NAV, HK_REPEAT },
    { ImGuiKey_Home, CMD_HOME, KS_NAV, 0 },
    { ImGuiKey_End, CMD_END, KS_NAV, 0 },
    { ImGuiMod_Ctrl | ImGuiKey_Home, CMD_FIRST, KS_CODE, 0 },
    { ImGuiMod_Ctrl | ImGuiKey_End, CMD_LAST, KS_CODE, 0 },
    { ImGuiMod_Ctrl | ImGuiKey_UpArrow, CMD_PREV_FUNC, KS_LISTING, HK_REPEAT },
    { ImGuiMod_Ctrl | ImGuiKey_DownArrow, CMD_NEXT_FUNC, KS_LISTING, HK_REPEAT },
    { ImGuiKey_LeftArrow, CMD_LEFT, KS_CODE, HK_REPEAT },
    { ImGuiKey_RightArrow, CMD_RIGHT, KS_CODE, HK_REPEAT },

    { ImGuiMod_Alt | ImGuiKey_1, CMD_SHOW_LISTING, KS_GLOBAL, HK_IN_TEXT },
    { ImGuiMod_Alt | ImGuiKey_2, CMD_SHOW_FUNCTIONS, KS_GLOBAL, HK_IN_TEXT },
    { ImGuiMod_Shift | ImGuiKey_F3, CMD_SHOW_FUNCTIONS, KS_GLOBAL, HK_IN_TEXT },
    { ImGuiMod_Alt | ImGuiKey_3, CMD_SHOW_STRINGS, KS_GLOBAL, HK_IN_TEXT },
    { ImGuiMod_Shift | ImGuiKey_F12, CMD_SHOW_STRINGS, KS_GLOBAL, HK_IN_TEXT },
    { ImGuiMod_Alt | ImGuiKey_4, CMD_SHOW_XREFS, KS_GLOBAL, HK_IN_TEXT },
    { ImGuiKey_X, CMD_SHOW_XREFS, KS_GLOBAL, 0 },
    { ImGuiMod_Ctrl | ImGuiKey_X, CMD_SHOW_XREFS, KS_GLOBAL, 0 },
    { ImGuiMod_Alt | ImGuiKey_5, CMD_SHOW_IMPORTS, KS_GLOBAL, HK_IN_TEXT },
    { ImGuiMod_Alt | ImGuiKey_6, CMD_SHOW_EXPORTS, KS_GLOBAL, HK_IN_TEXT },
    { ImGuiMod_Alt | ImGuiKey_7, CMD_SHOW_SEGMENTS, KS_GLOBAL, HK_IN_TEXT },
    { ImGuiMod_Shift | ImGuiKey_F7, CMD_SHOW_SEGMENTS, KS_GLOBAL, HK_IN_TEXT },
    { ImGuiMod_Alt | ImGuiKey_8, CMD_SHOW_SUMMARY, KS_GLOBAL, HK_IN_TEXT },
    { ImGuiMod_Alt | ImGuiKey_9, CMD_SHOW_HEX, KS_GLOBAL, HK_IN_TEXT },
    { ImGuiMod_Alt | ImGuiKey_0, CMD_SHOW_BOOKMARKS, KS_GLOBAL, HK_IN_TEXT },
    { ImGuiMod_Ctrl | ImGuiMod_Shift | ImGuiKey_N, CMD_NEW_LISTING, KS_GLOBAL, HK_IN_TEXT },
    { ImGuiKey_Space, CMD_TOGGLE_GRAPH, KS_LISTING, 0 },
    { ImGuiMod_Ctrl | ImGuiMod_Shift | ImGuiKey_G, CMD_SHOW_CALLGRAPH, KS_GLOBAL, HK_IN_TEXT },
    { ImGuiMod_Ctrl | ImGuiMod_Shift | ImGuiKey_T, CMD_SHOW_CALLS, KS_GLOBAL, HK_IN_TEXT },
    { ImGuiMod_Ctrl | ImGuiMod_Alt | ImGuiKey_S, CMD_SHOW_SYMBOLS, KS_GLOBAL, HK_IN_TEXT },
    { ImGuiKey_F5, CMD_SHOW_DECOMP, KS_GLOBAL, HK_IN_TEXT },
    { ImGuiKey_Tab, CMD_TOGGLE_DECOMP, KS_LISTING, 0 },
    { ImGuiMod_Ctrl | ImGuiMod_Shift | ImGuiKey_I, CMD_SHOW_IL, KS_GLOBAL, HK_IN_TEXT },
    { ImGuiMod_Shift | ImGuiKey_F1, CMD_SHOW_TYPES, KS_GLOBAL, HK_IN_TEXT },
    { ImGuiMod_Ctrl | ImGuiKey_K, CMD_SHOW_FRAME, KS_LISTING, 0 },
    { ImGuiMod_Ctrl | ImGuiMod_Alt | ImGuiKey_P, CMD_SHOW_PROJECT, KS_GLOBAL, HK_IN_TEXT },
    { ImGuiMod_Ctrl | ImGuiMod_Alt | ImGuiKey_M, CMD_SHOW_MEMBERS, KS_GLOBAL, HK_IN_TEXT },
    { ImGuiMod_Ctrl | ImGuiMod_Alt | ImGuiKey_F, CMD_SHOW_MANIFEST, KS_GLOBAL, HK_IN_TEXT },
    { ImGuiMod_Ctrl | ImGuiMod_Alt | ImGuiKey_T, CMD_SHOW_METADATA, KS_GLOBAL, HK_IN_TEXT },
    { ImGuiMod_Ctrl | ImGuiMod_Shift | ImGuiKey_P, CMD_PALETTE, KS_GLOBAL, HK_IN_TEXT },
    { ImGuiMod_Ctrl | ImGuiKey_F, CMD_FILTER, KS_GLOBAL, 0 },
    { ImGuiKey_Escape, CMD_CLEAR_FILTER, KS_LIST, 0 },

    { ImGuiMod_Ctrl | ImGuiKey_C, CMD_COPY, KS_NAV, 0 },
    { ImGuiMod_Ctrl | ImGuiKey_A, CMD_SELECT_FUNC, KS_LISTING, 0 },
    { ImGuiMod_Ctrl | ImGuiMod_Shift | ImGuiKey_C, CMD_COPY_ADDRESS, KS_GLOBAL, 0 },
    { ImGuiKey_N, CMD_RENAME, KS_LISTING, 0 },
    { ImGuiKey_Semicolon, CMD_COMMENT, KS_LISTING, 0 },
    { ImGuiMod_Shift | ImGuiKey_Semicolon, CMD_COMMENT_PRE, KS_LISTING, 0 },
    { ImGuiMod_Ctrl | ImGuiKey_D, CMD_BOOKMARK, KS_GLOBAL, 0 },
    { ImGuiMod_Ctrl | ImGuiKey_Z, CMD_UNDO, KS_GLOBAL, HK_REPEAT },
    { ImGuiMod_Ctrl | ImGuiKey_Y, CMD_REDO, KS_GLOBAL, HK_REPEAT },
    { ImGuiMod_Ctrl | ImGuiMod_Shift | ImGuiKey_Z, CMD_REDO, KS_GLOBAL, HK_REPEAT },
    { ImGuiKey_C, CMD_DEFINE_CODE, KS_LISTING, 0 },
    { ImGuiKey_D, CMD_DEFINE_DATA, KS_LISTING, 0 },
    { ImGuiKey_A, CMD_DEFINE_STRING, KS_LISTING, 0 },
    { ImGuiKey_U, CMD_UNDEFINE, KS_LISTING, 0 },
    { ImGuiKey_P, CMD_CREATE_FUNCTION, KS_LISTING, 0 },
    { ImGuiMod_Ctrl | ImGuiMod_Alt | ImGuiKey_A, CMD_ASSEMBLE, KS_LISTING, 0 },
    { ImGuiMod_Ctrl | ImGuiMod_Alt | ImGuiKey_N, CMD_PATCH_NOP, KS_LISTING, 0 },
    { ImGuiMod_Ctrl | ImGuiMod_Alt | ImGuiKey_R, CMD_REVERT_PATCH, KS_CODE, 0 },
    { ImGuiKey_Y, CMD_SET_TYPE, KS_LISTING, 0 },
    { ImGuiMod_Shift | ImGuiKey_8, CMD_MAKE_ARRAY, KS_LISTING, 0 },
    { ImGuiKey_KeypadMultiply, CMD_MAKE_ARRAY, KS_LISTING, 0 },
    { ImGuiKey_M, CMD_EQUATE, KS_LISTING, 0 },
    { ImGuiKey_I, CMD_INLINE_CALL, KS_LISTING, 0 },
    { ImGuiMod_Shift | ImGuiKey_I, CMD_INLINE_FUNC, KS_LISTING, 0 },

    { ImGuiMod_Ctrl | ImGuiKey_Equal, CMD_ZOOM_IN, KS_GLOBAL, HK_IN_TEXT | HK_REPEAT },
    { ImGuiMod_Ctrl | ImGuiKey_KeypadAdd, CMD_ZOOM_IN, KS_GLOBAL, HK_IN_TEXT | HK_REPEAT },
    { ImGuiMod_Ctrl | ImGuiKey_Minus, CMD_ZOOM_OUT, KS_GLOBAL, HK_IN_TEXT | HK_REPEAT },
    { ImGuiMod_Ctrl | ImGuiKey_KeypadSubtract, CMD_ZOOM_OUT, KS_GLOBAL, HK_IN_TEXT | HK_REPEAT },
    { ImGuiMod_Ctrl | ImGuiKey_0, CMD_ZOOM_RESET, KS_GLOBAL, HK_IN_TEXT },
    { ImGuiMod_Ctrl | ImGuiKey_Keypad0, CMD_ZOOM_RESET, KS_GLOBAL, HK_IN_TEXT },
    { ImGuiMod_Ctrl | ImGuiKey_B, CMD_TOGGLE_BYTES, KS_GLOBAL, 0 },
    { ImGuiMod_Ctrl | ImGuiKey_F5, CMD_LISTING_C, KS_LISTING, 0 },
    { ImGuiKey_W, CMD_GRAPH_FIT, KS_GRAPH, 0 },
    { ImGuiKey_Equal, CMD_GRAPH_ZOOM_IN, KS_GRAPH, HK_REPEAT },
    { ImGuiKey_KeypadAdd, CMD_GRAPH_ZOOM_IN, KS_GRAPH, HK_REPEAT },
    { ImGuiKey_Minus, CMD_GRAPH_ZOOM_OUT, KS_GRAPH, HK_REPEAT },
    { ImGuiKey_KeypadSubtract, CMD_GRAPH_ZOOM_OUT, KS_GRAPH, HK_REPEAT },
    { ImGuiKey_1, CMD_GRAPH_ZOOM_100, KS_GRAPH, 0 },
    { ImGuiKey_F1, CMD_HELP, KS_GLOBAL, HK_IN_TEXT },

    { ImGuiMod_Shift | ImGuiKey_F9, CMD_EMU_START, KS_GLOBAL, 0 },
    { ImGuiKey_F9, CMD_EMU_RUN, KS_GLOBAL, 0 },
    { ImGuiKey_F7, CMD_EMU_STEP, KS_GLOBAL, HK_REPEAT },
    { ImGuiKey_F8, CMD_EMU_STEP_OVER, KS_GLOBAL, HK_REPEAT },
    { ImGuiMod_Ctrl | ImGuiKey_F9, CMD_EMU_STEP_OUT, KS_GLOBAL, 0 },
    { ImGuiKey_F4, CMD_EMU_RUN_TO, KS_GLOBAL, 0 },
    { ImGuiKey_F12, CMD_EMU_BREAK, KS_GLOBAL, HK_IN_TEXT },
    { ImGuiKey_F2, CMD_EMU_TOGGLE_BP, KS_GLOBAL, 0 },
    { ImGuiMod_Ctrl | ImGuiMod_Shift | ImGuiKey_F9, CMD_EMU_SNAPSHOT, KS_GLOBAL, 0 },
    { ImGuiMod_Alt | ImGuiKey_F9, CMD_EMU_SHOW, KS_GLOBAL, HK_IN_TEXT },
};
const u32 g_hotkey_count = ARRAY_COUNT(g_hotkeys);

const char* group_name(u8 group) {
    static const char* const names[GROUP_COUNT] = { "File", "Navigate", "Move", "Panels", "Edit", "View", "Emulator" };
    return group < GROUP_COUNT ? names[group] : "?";
}

const char* scope_name(u8 scope) {
    static const char* const names[] = { "anywhere", "listing, graph, decompiler", "lists", "listing, graph, decompiler, hex, lists",
                                         "listing, decompiler, hex, Members, Metadata", "graphs" };
    return scope < ARRAY_COUNT(names) ? names[scope] : "?";
}

// Friendlier names than ImGui's debug names for the keys we bind.
static const char* key_name(ImGuiKey key) {
    switch (key) {
        case ImGuiKey_LeftArrow: return "Left";
        case ImGuiKey_RightArrow: return "Right";
        case ImGuiKey_UpArrow: return "Up";
        case ImGuiKey_DownArrow: return "Down";
        case ImGuiKey_Escape: return "Esc";
        case ImGuiKey_Equal: return "=";
        case ImGuiKey_Minus: return "-";
        case ImGuiKey_KeypadAdd: return "Num+";
        case ImGuiKey_KeypadSubtract: return "Num-";
        case ImGuiKey_KeypadMultiply: return "Num*";
        case ImGuiKey_Keypad0: return "Num0";
        case ImGuiKey_KeypadEnter: return "NumEnter";
        case ImGuiKey_PageUp: return "PageUp";
        case ImGuiKey_PageDown: return "PageDown";
        case ImGuiKey_Semicolon: return ";";
        case ImGuiKey_Comma: return ",";
        default: return ImGui::GetKeyName(key);
    }
}

const char* chord_name(int chord, char* buf, u32 cap) {
    snprintf(buf, cap, "%s%s%s%s", (chord & ImGuiMod_Ctrl) ? "Ctrl+" : "", (chord & ImGuiMod_Shift) ? "Shift+" : "",
             (chord & ImGuiMod_Alt) ? "Alt+" : "", key_name((ImGuiKey)(chord & ~ImGuiMod_Mask_)));
    return buf;
}

int chord_parse(const char* text) {
    int mods = 0;
    for (;;) {
        if (!_strnicmp(text, "Ctrl+", 5)) { mods |= ImGuiMod_Ctrl; text += 5; }
        else if (!_strnicmp(text, "Shift+", 6)) { mods |= ImGuiMod_Shift; text += 6; }
        else if (!_strnicmp(text, "Alt+", 4)) { mods |= ImGuiMod_Alt; text += 4; }
        else break;
    }
    for (int k = ImGuiKey_NamedKey_BEGIN; k < ImGuiKey_NamedKey_END; ++k) {
        const char* name = key_name((ImGuiKey)k);
        if (name && !_stricmp(name, text)) return mods | k;
    }
    return 0;
}

const char* cmd_keys(u8 cmd, char* buf, u32 cap, int scope_filter) {
    u32 n = 0;
    if (cap) buf[0] = 0;
    for (u32 i = 0; i < g_hotkey_count; ++i) {
        const Hotkey& hk = g_hotkeys[i];
        if (hk.cmd != cmd || (scope_filter >= 0 && hk.scope != scope_filter)) continue;
        char name[64];
        chord_name(hk.chord, name, sizeof(name));
        const int w = snprintf(buf + n, cap - n, "%s%s", n ? ", " : "", name);
        if (w < 0 || (u32)w >= cap - n) break;
        n += (u32)w;
    }
    return buf;
}
