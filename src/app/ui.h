#pragma once
// Shared state of the GUI panels (internal to src/app): open documents (one Session per file tab), listing
// instances with their own cursor + history, panel ids and focus, and helpers the panel files share.
// views.cpp owns the shell (menus, tabs, status bar, hotkey dispatch); each panel lives in its own *_view.cpp.
#include "app/hotkeys.h"
#include "app/session.h"

struct ImFont;

constexpr u32 MAX_DOCS = 16;
constexpr u32 MAX_LISTINGS = 4;
constexpr u32 HISTORY_MAX = 256;

enum Panel : u8 {
    PANEL_FUNCTIONS, PANEL_STRINGS, PANEL_XREFS, PANEL_IMPORTS, PANEL_EXPORTS, PANEL_SEGMENTS, PANEL_BOOKMARKS,  // lists
    PANEL_SUMMARY, PANEL_HEX,
    PANEL_GRAPH, PANEL_CALLGRAPH, PANEL_CALLS,      // M5: graph_view.cpp, calltree_view.cpp (they Begin their windows)
    PANEL_LISTING,          // listing instance i = PANEL_LISTING + i
    PANEL_COUNT = PANEL_LISTING + MAX_LISTINGS,
    PANEL_NONE = 0xFF
};
inline bool panel_is_list(u8 p) { return p <= PANEL_BOOKMARKS; }
inline bool panel_is_graph(u8 p) { return p == PANEL_GRAPH || p == PANEL_CALLGRAPH; }
inline bool panel_is_listing(u8 p) { return p >= PANEL_LISTING && p < PANEL_COUNT; }
const char* panel_name(u8 p);           // ImGui window name ("Listing", "Listing 2", "Hex", ...)

enum ScrollMode : u8 { SCROLL_NONE, SCROLL_KEEP_VISIBLE, SCROLL_CENTER };

struct Highlight {                      // token whose uses the listing highlights; text[0] == 0: none
    char text[64];
    u8 family;                          // registers: compare families (rax == eax == al)
};

// One listing instance of one document. The cursor is an address; the listing shows the item containing it.
struct Nav {
    Rva cursor;
    u8 scroll;                          // ScrollMode: bring the cursor into view this frame
    Rva back[HISTORY_MAX];
    u32 back_count;
    Rva fwd[HISTORY_MAX];
    u32 fwd_count;
    u32 top;                            // first visible line
    u32 page;                           // visible lines (measured while drawing)
    f32 scroll_x;                       // horizontal scroll in pixels
    i32 token;                          // token cursor on the cursor line (index into its tokens), -1 = none
    Highlight hl;
};

// Keyboard selection of a list panel (row index into what the panel shows).
struct ListNav {
    u32 sel, count, page;
    bool scroll;                        // bring the selection into view
    bool moved;                         // selection moved by keys: the panel reacts once
    bool activate;                      // Enter
    bool copy;                          // Ctrl+C
};

struct Doc {
    Session* ses;
    u32 id;                             // unique per opened document (tab ids)
    char name[260];                     // file name (tab label)
    Nav nav[MAX_LISTINGS];
    u32 active;                         // listing instance the other panels follow (last focused)
    ListNav lists[PANEL_COUNT];
    u32 synced_func;                    // function the Functions selection was last synced to
    u32 hex_top;                        // hex view: first visible row
    Rva hex_seen;                       // cursor the hex view last scrolled to
};

struct Ui {
    Doc* docs[MAX_DOCS];
    u32 doc_count;
    u32 cur;                            // current document (tab)
    bool select_tab;                    // select docs[cur]'s tab next frame
    bool listing_open[MAX_LISTINGS];
    u8 focus;                           // panel focused during the last frame
    u8 focus_next;
    bool show_bytes;
    f32 zoom;
    bool capture_copies;                // dev scripts: copies go to `captured_copy`, never the clipboard
    char captured_copy[512];
    char hover[160];                    // dev: what the last hover preview showed
    bool scripted;                      // dev key script run: no automatic saves of databases
};
extern Ui g_ui;

Doc* ui_doc();                          // current document, or null
Nav* ui_nav();                          // its active listing instance, or null
Session* ui_ses();                      // current session, or null
u64 ui_va(Rva rva);
void nav_jump(Nav* nv, Rva rva);       // jump (history) in one listing instance
void ui_navigate(Rva rva);              // jump (history) in the active listing
void ui_move_to(Rva rva);               // move without history; the listing keeps the cursor visible
void ui_select(Rva rva);                // move without history or scrolling
void ui_navigate_back();
void ui_navigate_forward();
void ui_copy_text(const char* text);
void ui_focus_panel(u8 panel);
// Begins a docked panel window (focus tracking). Returns false when collapsed (End already called).
bool ui_begin_panel(u8 panel, bool* open = nullptr);
void ui_waiting_text();
ImFont* ui_mono();

// ---- edits and commands (edit_ui.cpp) ----
// Runs one command-table line ("rename 0x140001000 main") on the current session; the first output line (or the
// error) goes to the status bar. False on error.
bool ui_run(const char* fmt, ...);
void ui_status(const char* fmt, ...);   // status bar message for a few seconds
const char* ui_status_text();           // current message or ""
void ui_quote(const char* in, char* out, u32 cap);     // "..." with \" and \\ escapes, for command lines
void edit_ui_command(u8 cmd);           // rename / comments / bookmark / undo / redo / define / create function / palette
void edit_ui_draw();                    // their popups, the palette and the command output window
const char* edit_ui_state();            // dev: open popup ("rename", "comment", "palette", ...) or "-"
// ---- MCP named-pipe host (host_ui.cpp): agents run commands in this GUI's session ----
void host_ui_start();
void host_ui_stop();
u32 host_ui_run_jobs();                 // between frames: runs queued MCP requests on the UI thread (returns how many)
const char* host_ui_pipe();             // pipe path or ""
u32 host_ui_requests();                 // requests run so far
// ---- diff (diff_ui.cpp) ----
void diff_ui_start(const wchar_t* other_path);     // diff the current file with another one (worker), show the panel
void diff_ui_draw();
bool diff_ui_busy();
const char* diff_ui_state();            // dev: "matches=N ..." or "-"
void diff_ui_close();                   // frees the diff (shutdown)

// ---- panels (one file each) ----
void listing_view_draw(u32 instance);
void listing_view_command(u8 cmd);      // movement / follow / copy in the focused listing
void listing_preview_tooltip(Rva rva);  // hover preview of a target: its first listing lines
Rva listing_view_token_target();        // what the token under the active listing's token cursor names, or RVA_NONE
void hex_view_draw();
void hex_view_command(u8 cmd);
void summary_view_draw();
void lists_draw();                      // Functions, Strings, Imports, Exports, Segments, Xrefs
void list_command(u8 panel, u8 cmd);
void list_filter_focus(u8 panel);
bool list_filter_clear(u8 panel);
bool list_has_filter(u8 panel);
const char* list_filter_text(u8 panel);
