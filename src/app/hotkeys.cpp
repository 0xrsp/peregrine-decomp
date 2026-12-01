#include "app/hotkeys.h"
#include "imgui.h"
#include <stdio.h>
#include <string.h>

const CmdDesc g_cmds[CMD_COUNT] = {
    { "Open a file", GROUP_FILE },
    { "Close the file", GROUP_FILE },
    { "Reload the file and analyse it again", GROUP_FILE },
    { "Next file tab", GROUP_FILE },
    { "Previous file tab", GROUP_FILE },

    { "Go to an address or name", GROUP_NAVIGATE },
    { "Back", GROUP_NAVIGATE },
    { "Forward", GROUP_NAVIGATE },
    { "Go to the entry point", GROUP_NAVIGATE },
    { "Follow: jump to the token's / instruction's target; hex: back to the listing; lists: open the row", GROUP_NAVIGATE },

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
    { "Previous token on the line, highlights its uses (listing) / byte (hex)", GROUP_MOVE },
    { "Next token on the line, highlights its uses (listing) / byte (hex)", GROUP_MOVE },

    { "Listing", GROUP_PANELS },
    { "Functions", GROUP_PANELS },
    { "Strings", GROUP_PANELS },
    { "Xrefs (references to / from the cursor)", GROUP_PANELS },
    { "Imports", GROUP_PANELS },
    { "Exports", GROUP_PANELS },
    { "Segments", GROUP_PANELS },
    { "Summary (triage: format, sections, entropy, imports, counts, timings)", GROUP_PANELS },
    { "Hex", GROUP_PANELS },
    { "New listing view (own cursor and history)", GROUP_PANELS },
    { "Focus the filter box (from the listing: the Functions filter)", GROUP_PANELS },
    { "Clear the filter", GROUP_PANELS },

    { "Copy the line (listing) / row (lists)", GROUP_EDIT },
    { "Copy the cursor address", GROUP_EDIT },

    { "Zoom in", GROUP_VIEW },
    { "Zoom out", GROUP_VIEW },
    { "Reset zoom", GROUP_VIEW },
    { "Show / hide opcode bytes in the listing", GROUP_VIEW },
    { "Reset the panel layout", GROUP_VIEW },
    { "Keyboard shortcuts", GROUP_VIEW },
};

// Order matters only for display: the first key of a command is the one the menus show.
const Hotkey g_hotkeys[] = {
    { ImGuiMod_Ctrl | ImGuiKey_O, CMD_OPEN, SCOPE_GLOBAL, HK_IN_TEXT },
    { ImGuiMod_Ctrl | ImGuiKey_W, CMD_CLOSE, SCOPE_GLOBAL, HK_IN_TEXT },
    { ImGuiMod_Ctrl | ImGuiKey_R, CMD_RELOAD, SCOPE_GLOBAL, HK_IN_TEXT },
    { ImGuiMod_Ctrl | ImGuiKey_PageDown, CMD_NEXT_FILE, SCOPE_GLOBAL, HK_IN_TEXT },
    { ImGuiMod_Ctrl | ImGuiKey_PageUp, CMD_PREV_FILE, SCOPE_GLOBAL, HK_IN_TEXT },

    { ImGuiKey_G, CMD_GOTO, SCOPE_GLOBAL, 0 },
    { ImGuiMod_Ctrl | ImGuiKey_G, CMD_GOTO, SCOPE_GLOBAL, HK_IN_TEXT },
    { ImGuiKey_Escape, CMD_BACK, SCOPE_LISTING, 0 },
    { ImGuiMod_Alt | ImGuiKey_LeftArrow, CMD_BACK, SCOPE_GLOBAL, HK_IN_TEXT | HK_REPEAT },
    { ImGuiMod_Alt | ImGuiKey_RightArrow, CMD_FORWARD, SCOPE_GLOBAL, HK_IN_TEXT | HK_REPEAT },
    { ImGuiMod_Ctrl | ImGuiKey_Enter, CMD_FORWARD, SCOPE_GLOBAL, 0 },
    { ImGuiMod_Ctrl | ImGuiKey_E, CMD_ENTRY, SCOPE_GLOBAL, HK_IN_TEXT },
    { ImGuiKey_Enter, CMD_FOLLOW, SCOPE_NAV, 0 },
    { ImGuiKey_KeypadEnter, CMD_FOLLOW, SCOPE_NAV, 0 },

    { ImGuiKey_UpArrow, CMD_UP, SCOPE_NAV, HK_REPEAT },
    { ImGuiKey_DownArrow, CMD_DOWN, SCOPE_NAV, HK_REPEAT },
    { ImGuiKey_PageUp, CMD_PAGE_UP, SCOPE_NAV, HK_REPEAT },
    { ImGuiKey_PageDown, CMD_PAGE_DOWN, SCOPE_NAV, HK_REPEAT },
    { ImGuiKey_Home, CMD_HOME, SCOPE_NAV, 0 },
    { ImGuiKey_End, CMD_END, SCOPE_NAV, 0 },
    { ImGuiMod_Ctrl | ImGuiKey_Home, CMD_FIRST, SCOPE_CODE, 0 },
    { ImGuiMod_Ctrl | ImGuiKey_End, CMD_LAST, SCOPE_CODE, 0 },
    { ImGuiMod_Ctrl | ImGuiKey_UpArrow, CMD_PREV_FUNC, SCOPE_LISTING, HK_REPEAT },
    { ImGuiMod_Ctrl | ImGuiKey_DownArrow, CMD_NEXT_FUNC, SCOPE_LISTING, HK_REPEAT },
    { ImGuiKey_LeftArrow, CMD_LEFT, SCOPE_CODE, HK_REPEAT },
    { ImGuiKey_RightArrow, CMD_RIGHT, SCOPE_CODE, HK_REPEAT },

    { ImGuiMod_Alt | ImGuiKey_1, CMD_SHOW_LISTING, SCOPE_GLOBAL, HK_IN_TEXT },
    { ImGuiMod_Alt | ImGuiKey_2, CMD_SHOW_FUNCTIONS, SCOPE_GLOBAL, HK_IN_TEXT },
    { ImGuiMod_Shift | ImGuiKey_F3, CMD_SHOW_FUNCTIONS, SCOPE_GLOBAL, HK_IN_TEXT },
    { ImGuiMod_Alt | ImGuiKey_3, CMD_SHOW_STRINGS, SCOPE_GLOBAL, HK_IN_TEXT },
    { ImGuiMod_Shift | ImGuiKey_F12, CMD_SHOW_STRINGS, SCOPE_GLOBAL, HK_IN_TEXT },
    { ImGuiMod_Alt | ImGuiKey_4, CMD_SHOW_XREFS, SCOPE_GLOBAL, HK_IN_TEXT },
    { ImGuiKey_X, CMD_SHOW_XREFS, SCOPE_GLOBAL, 0 },
    { ImGuiMod_Ctrl | ImGuiKey_X, CMD_SHOW_XREFS, SCOPE_GLOBAL, 0 },
    { ImGuiMod_Alt | ImGuiKey_5, CMD_SHOW_IMPORTS, SCOPE_GLOBAL, HK_IN_TEXT },
    { ImGuiMod_Alt | ImGuiKey_6, CMD_SHOW_EXPORTS, SCOPE_GLOBAL, HK_IN_TEXT },
    { ImGuiMod_Alt | ImGuiKey_7, CMD_SHOW_SEGMENTS, SCOPE_GLOBAL, HK_IN_TEXT },
    { ImGuiMod_Shift | ImGuiKey_F7, CMD_SHOW_SEGMENTS, SCOPE_GLOBAL, HK_IN_TEXT },
    { ImGuiMod_Alt | ImGuiKey_8, CMD_SHOW_SUMMARY, SCOPE_GLOBAL, HK_IN_TEXT },
    { ImGuiMod_Alt | ImGuiKey_9, CMD_SHOW_HEX, SCOPE_GLOBAL, HK_IN_TEXT },
    { ImGuiMod_Ctrl | ImGuiMod_Shift | ImGuiKey_N, CMD_NEW_LISTING, SCOPE_GLOBAL, HK_IN_TEXT },
    { ImGuiMod_Ctrl | ImGuiKey_F, CMD_FILTER, SCOPE_GLOBAL, 0 },
    { ImGuiKey_Escape, CMD_CLEAR_FILTER, SCOPE_LIST, 0 },

    { ImGuiMod_Ctrl | ImGuiKey_C, CMD_COPY, SCOPE_NAV, 0 },
    { ImGuiMod_Ctrl | ImGuiMod_Shift | ImGuiKey_C, CMD_COPY_ADDRESS, SCOPE_GLOBAL, 0 },

    { ImGuiMod_Ctrl | ImGuiKey_Equal, CMD_ZOOM_IN, SCOPE_GLOBAL, HK_IN_TEXT | HK_REPEAT },
    { ImGuiMod_Ctrl | ImGuiKey_KeypadAdd, CMD_ZOOM_IN, SCOPE_GLOBAL, HK_IN_TEXT | HK_REPEAT },
    { ImGuiMod_Ctrl | ImGuiKey_Minus, CMD_ZOOM_OUT, SCOPE_GLOBAL, HK_IN_TEXT | HK_REPEAT },
    { ImGuiMod_Ctrl | ImGuiKey_KeypadSubtract, CMD_ZOOM_OUT, SCOPE_GLOBAL, HK_IN_TEXT | HK_REPEAT },
    { ImGuiMod_Ctrl | ImGuiKey_0, CMD_ZOOM_RESET, SCOPE_GLOBAL, HK_IN_TEXT },
    { ImGuiMod_Ctrl | ImGuiKey_Keypad0, CMD_ZOOM_RESET, SCOPE_GLOBAL, HK_IN_TEXT },
    { ImGuiMod_Ctrl | ImGuiKey_B, CMD_TOGGLE_BYTES, SCOPE_GLOBAL, 0 },
    { ImGuiKey_F1, CMD_HELP, SCOPE_GLOBAL, HK_IN_TEXT },
};
const u32 g_hotkey_count = ARRAY_COUNT(g_hotkeys);

const char* group_name(u8 group) {
    static const char* const names[GROUP_COUNT] = { "File", "Navigate", "Move", "Panels", "Edit", "View" };
    return group < GROUP_COUNT ? names[group] : "?";
}

const char* scope_name(u8 scope) {
    static const char* const names[] = { "anywhere", "listing", "lists", "listing, hex, lists", "listing, hex" };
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
        case ImGuiKey_Keypad0: return "Num0";
        case ImGuiKey_KeypadEnter: return "NumEnter";
        case ImGuiKey_PageUp: return "PageUp";
        case ImGuiKey_PageDown: return "PageDown";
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
