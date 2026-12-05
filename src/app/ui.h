#pragma once
// Shared state of the GUI panels (internal to src/app): open documents (one Session per file tab), listing
// instances with their own cursor + history, panel ids and focus, and helpers the panel files share.
// views.cpp owns the shell (menus, tabs, status bar, hotkey dispatch); each panel lives in its own *_view.cpp.
#include "app/hotkeys.h"
#include "app/session.h"
#include "app/text_sel.h"

struct ImFont;
struct ImDrawList;

constexpr u32 MAX_DOCS = 16;
constexpr u32 MAX_LISTINGS = 4;
constexpr u32 HISTORY_MAX = 256;

enum Panel : u8 {
    PANEL_FUNCTIONS, PANEL_STRINGS, PANEL_XREFS, PANEL_IMPORTS, PANEL_EXPORTS, PANEL_SEGMENTS, PANEL_BOOKMARKS,  // lists
    PANEL_SUMMARY, PANEL_HEX,
    PANEL_GRAPH, PANEL_CALLS,                       // M5: graph_view.cpp (CFG / Calls / Refs), calltree_view.cpp (Calls tree)
    PANEL_SEARCH, PANEL_SYMBOLS, PANEL_MEMBERS, PANEL_MEMMAP, PANEL_DECOMP, PANEL_IL, PANEL_TYPES, PANEL_FRAME, PANEL_PROJECT,
    PANEL_MANIFEST, PANEL_METADATA,                 // managed formats: mg_ui.h (Members is PANEL_MEMBERS)
    PANEL_CHANGES,                                  // patch history mini-VCS (changes_view.h)
    PANEL_CLASSES,                                  // Java class / package hierarchy + dependencies (java_tree_view.cpp)
    PANEL_CEDIT,                                    // Edit function: C source editor + recompile (crecompile_ui.cpp)
    PANEL_LISTING,          // listing instance i = PANEL_LISTING + i
    PANEL_COUNT = PANEL_LISTING + MAX_LISTINGS,
    PANEL_NONE = 0xFF
};
inline bool panel_is_list(u8 p) { return p <= PANEL_BOOKMARKS; }
inline bool panel_is_graph(u8 p) { return p == PANEL_GRAPH; }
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
    TextSel sel;                        // selected text of the mode shown (disassembly: block 0, line index)
    // C mode (clisting_view.cpp): the listing with decompiled functions shown as C. Positions are (block, line in it)
    // so blocks above that change height (assembly replaced by C) don't move the view.
    bool c_mode;
    u32 c_block, c_line;                // cursor
    u32 c_top_block, c_top_line;        // first visible line
    i32 c_tok;                          // token cursor on the cursor line, -1 = none
    Rva c_synced;                       // `cursor` the C position was last derived from / written to
    f32 c_scroll_x;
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
    bool panel_open[PANEL_COUNT];       // non-listing panels; closed with the tab's x, reopened by ui_focus_panel
    bool focus_pending[PANEL_COUNT];    // reopened this frame: focus it once its window exists again
    u8 focus;                          // panel focused during the last frame
    u8 focus_next;
    bool show_bytes;
    bool region_colors;                 // listing rows tinted by region (listing_region)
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
void ui_select_tab(u32 doc);            // makes docs[doc] the current document (its tab selected next frame)
u64 ui_va(Rva rva);
void nav_jump(Nav* nv, Rva rva);       // jump (history) in one listing instance
void ui_navigate(Rva rva);              // jump (history) in the active listing
void ui_move_to(Rva rva);               // move without history; the listing keeps the cursor visible
void ui_select(Rva rva);                // move without history or scrolling
void ui_navigate_back();
void ui_navigate_forward();
void ui_copy_text(const char* text);
void ui_focus_panel(u8 panel);         // opens the panel if it was closed, then focuses it
bool* ui_panel_open(u8 panel);          // the panel's open flag (the tab's close button writes it)
bool ui_java_mode();                    // current document is a JVM (.jar / .class) program
bool ui_panel_available(u8 panel);      // false for panels hidden in the current document's language mode
void ui_focus_decomp();                 // focuses PANEL_DECOMP when available, else active listing in decompiled mode
u32 ui_dockspace();                     // main ImGui dock space id (0 before the first frame)
void ui_reset_layout();                 // rebuild the default docking layout on the next frame
// Begins a docked panel window with a close button (focus tracking). Returns false when closed or collapsed (End
// already called when it was begun).
bool ui_begin_panel(u8 panel);
// For panels that call ImGui::Begin themselves (graphs): false when closed; else places it and, when it was just
// reopened, focuses it at its Begin. Pass ui_panel_open(panel) to Begin for the close button.
bool ui_panel_prepare(u8 panel);
void ui_waiting_text();
ImFont* ui_mono();

// ---- edits and commands (edit_ui.cpp) ----
// Runs one command-table line ("rename 0x140001000 main") on the current session; the first output line (or the
// error) goes to the status bar. False on error.
bool ui_run(const char* fmt, ...);
// Same with the arguments as words (no quoting, no length limit): ui_run_args("define_type", 1, &text).
bool ui_run_args(const char* cmd, u32 argc, const char* const* argv);
void ui_status(const char* fmt, ...);   // status bar message for a few seconds
const char* ui_status_text();           // current message or ""
void ui_quote(const char* in, char* out, u32 cap);     // "..." with \" and \\ escapes, for command lines
void edit_ui_command(u8 cmd);           // rename / comments / bookmark / undo / redo / define / create function / palette
void edit_ui_draw();                    // their popups, the palette and the command output window
const char* edit_ui_state();            // dev: open popup ("rename", "comment", "palette", ...) or "-"
enum EditPopup : u8 { EP_RENAME, EP_COMMENT_EOL, EP_COMMENT_PRE, EP_COMMENT_DECOMP, EP_BOOKMARK, EP_PROTO, EP_DATA_TYPE, EP_ARRAY, EP_VAR, EP_COUNT };
// EditPopup at `target`; EP_ARRAY: `prefill` = element count, `aux` = element type; EP_VAR: target = function
// start, `aux` = the decompiler variable key (DecompOut.var_keys; applied with decomp_rename_var_key).
void edit_ui_open_popup(u8 which, Rva target, const char* prefill = nullptr, const char* aux = nullptr);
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

// ---- search (search_ui.cpp) ----
enum SearchMode : u8 { SM_BYTES, SM_TEXT, SM_REGEX, SM_IMMEDIATE, SM_INSN, SM_NAMES, SM_STRINGS, SM_COUNT };
void search_ui_open(u8 mode);           // focus the Search panel in that mode, keyboard on the query
void search_ui_step(int dir);           // next / previous result (F3 / Ctrl+F3)
void search_view_draw();
const char* search_ui_state();          // dev: "mode=... hits=N sel=K"
bool search_ui_run(u8 mode, const char* query);     // dev scripts / tests: run a search now
// ---- patching (patch_ui.cpp): bytes live in the database (UT_PATCH), sessions write them into the image ----
void patch_ui_assemble();               // popup: assemble at the cursor
bool patch_ui_quick(u8 kind);           // QuickPatch at the cursor's instruction
void patch_ui_revert();                 // revert patches of the cursor's item
bool patch_ui_write_byte(Rva rva, u8 value);       // hex editing
bool patch_ui_assemble_text(Rva rva, const char* text);     // assemble + patch (dev scripts too)
void patch_ui_draw();                   // the assemble popup
bool patch_ui_request_edit_func(u32 func_idx);
void patch_ui_output_chosen(const wchar_t* path);
void patch_ui_output_cancelled();
bool ui_save_patched_binary();
void listing_context_menu(Rva item, bool c_view = false);    // right-click menu of a listing line (patches, edits)
// ---- import / export (export_ui.cpp) and loading (load_ui.cpp) ----
enum FileDialogKind : u8 {
    FD_NONE, FD_DIFF, FD_OPEN_AS, FD_EXPORT_LISTING, FD_EXPORT_JSON, FD_EXPORT_BINEXPORT, FD_EXPORT_PATCHED,
    FD_IMPORT_SYMBOLS, FD_MEMMAP_FILE, FD_SAVE_PROJECT, FD_EXTRACT_MEMBER, FD_EXTRACT_ALL /* a folder */,
    FD_CHOOSE_PATCH_OUTPUT, FD_COMPILER_DIR /* a folder */, FD_COUNT
};
void ui_request_file_dialog(u8 kind);   // the shell runs the OS dialog between frames, then views_file_chosen
bool export_ui_save(u8 kind, const wchar_t* path);      // FD_EXPORT_* / FD_IMPORT_SYMBOLS
void load_ui_open(const char* path8, const char* err);  // "Open as" dialog (err: why the normal open failed, or null)
void load_ui_open_member(const char* path8, const char* member);    // the same with a container member filled in
void load_ui_draw();
const char* load_ui_state();            // dev
void members_view_draw();               // containers of the current file as one tree (members_view.cpp, mg_ui.h)
void memmap_view_draw();                // memory map editor
void memmap_ui_add_file(const wchar_t* path);       // FD_MEMMAP_FILE result
void symtree_view_draw();               // symbol tree
void java_tree_view_draw();             // Java class / package hierarchy + dependencies (java_tree_view.cpp)
bool java_tree_command(u8 cmd);
void java_tree_filter_focus();
const char* java_tree_state(char* buf, u32 cap);
void java_tree_shutdown();
// Opens `path` with load options (container member, raw format / arch / base / entry) in a new tab.
bool ui_open_as(const wchar_t* path, const LoadOptions* opts);
// The same (or a switch to its tab when it is open) without the error popup: the reason goes to `err` (command hooks).
bool ui_open_quiet(const wchar_t* path, const LoadOptions* opts, char* err, u32 err_cap);
// Drops the current analysis and re-runs it after the image itself changed (memory map edits).
void ui_image_changed();

// ---- decompiler / IL (decomp_ui.cpp): reads cached results from the shared decompile pool (decomp_pool.h) ----
void decomp_view_draw();
void il_view_draw();
bool decomp_ui_command(u8 cmd);         // keys with the Decompiler focused; false = not handled there
void decomp_ui_shutdown();
bool decomp_ui_function_text(Session* s, u32 func, Vec<char>* out);
struct DecompOut;
struct DcTok;
u32 decomp_ui_key(const Session* s);           // results are current while this stays the same (types, renames)
const char* decomp_ui_token_text(const Session* s, const DecompOut* o, const DcTok& t);   // user names for addresses
u32 decomp_ui_token_color(u8 kind);            // ImU32 of a DcTokKind
bool decomp_ui_token_names_address(const DcTok& t);
// Renames a decompiler variable by its key (DecompOut.var_keys): stack slot -> set_stack_var, else rename_var.
bool decomp_rename_var_key(Rva func, const char* key, const char* name);
// The database lock: the UI thread holds it while it runs (main loop), decompiler workers take it for prototype
// lookups. Released around message waits and Present.
void ui_db_lock();
bool ui_db_held();                              // by the UI thread (UI thread only)
// Background threads that take it often (decomp_pool.cpp, find.cpp): they let the UI thread in first. ui_db_wait
// sleeps on a CONDITION_VARIABLE with the lock held around it (either kind of holder). Shared lock allows read-only
// scan waves to run in parallel across workers without racing UI edits.
void ui_db_lock_bg();
void ui_db_unlock_bg();
void ui_db_lock_shared();
void ui_db_unlock_shared();
bool ui_db_wanted();
void ui_db_wait(void* cv, u32 ms);
// A Decompiler with the panel's callbacks over `db` (any thread; names they return live until the thread's next call),
// the output options now in use, per-function scratch reset, and thread cleanup.
struct Decompiler;
struct DecompTypeCache;
struct DecompSumCache;
bool decomp_ui_init(Decompiler* dc, const Analysis* an, Database* db, DecompTypeCache* types, DecompSumCache* sums,
                    u32 key, u32 opts);
u32 decomp_ui_opts();
void decomp_ui_reset_scratch();
void decomp_ui_release_scratch();
void decomp_ui_thread_end();
void decomp_ui_hook();                          // session detach / free hooks for the decompiler pool & find threads
void ui_db_unlock();
const char* decomp_ui_state();          // dev
// The panel's cursor in the current session (command hooks, gui_hooks.cpp): shown function's start, cursor line (-1 =
// none), its code address and text. False when nothing is shown.
bool decomp_ui_cursor(Rva* func, i32* line, Rva* rva, char* text, u32 cap);
void decomp_ui_reveal();                // next draw: cursor to the listing cursor's statement, even while focused
// Output options (declarations, inlining, readability passes; persisted in the ini): the Options button + popup of the
// Decompiler panel and the C listing, plus the reusable body embedded in Settings.
void decomp_options_button();
void decomp_draw_options_body();
const char* decomp_options_state();     // dev
// `I` / Shift+I on a decompiler token: inline this call / always inline this function (set_inline, UT_INLINE).
bool decomp_inline_token(const Session* s, const DcTok* t, bool func);
// Hook for variable renaming (IR M8): null until the decompiler can store variable names.
extern bool (*g_decomp_rename_var)(Rva func, u32 var, const char* name);
// ---- types (types_ui.cpp) ----
void types_panel_draw();
void types_ui_set_type();               // Y: function prototype on an instruction, else the data type (apply_type)
void types_ui_make_array();             // *: array of the cursor item's type (or element size)
void types_ui_equate();                 // M: equate picker for the cursor's operand (set_equate)
void types_ui_equate_at(Rva insn, u8 operand, u64 value);   // the picker for that operand (decompiler constants)
void types_ui_draw();                   // the equate picker popup
const char* types_ui_state();           // dev: "equates=N" while the picker is open, else "-"
void types_ui_shutdown();
// ---- projects (project_ui.cpp): one Workspace (db/workspace.h) for an open .pgproj; tabs of its programs lend it
// their live tables, following an import opens the library's tab at the export ----
bool project_ui_open(const char* path8);       // opens a .pgproj (closing the previous project) and its first program
void project_ui_from_current();                // implicit project: the current file + the libraries found next to it
// Binaries opened together (multi-select, drop, command line) join one project: the open one, else a new implicit
// one named after the first. They need not import each other.
void project_ui_add_files(const char* const* paths8, u32 n);
void project_ui_add_open_tabs();               // every open tab's program joins the project (a new one if none)
void project_ui_sync();                        // once per frame: ws_attach / ws_install_hooks for the open tabs
void project_ui_doc_closing(Session* s);       // before a tab's session is destroyed
void project_ui_save_dirty();                  // fast app exit: persist dirty owned workspace databases only
void project_ui_close();
// Go to across programs: `target` (an import slot / thunk) or the instruction at `insn` (a call / jump through
// one) -> the export in the other program's tab (opened when needed). False when nothing resolves.
bool project_ui_follow(Rva insn, Rva target);
void project_view_draw();
const char* project_ui_state();                // dev
bool project_ui_save_as(const char* path8);    // FD_SAVE_PROJECT result: the project at that path, saved
// Initial path for the Save project dialog: the main program's folder, "<program>.pgproj" (or the current path).
bool project_ui_default_path(char* out, u32 cap);
// ---- stack frame (frame_ui.cpp): slots of the cursor's function, named / typed as UT_STACKVAR records ----
void frame_view_draw();

// ---- listing C mode (clisting_view.cpp): the whole program decompiled, in a listing instance ----
void clisting_view_draw(Nav* nv, u32 inst);    // inside the listing window, below its toolbar
bool clisting_preview(Rva rva);                // C in the hover preview; false = not in a function that decompiles
bool clisting_command(Nav* nv, u8 cmd);        // keys while that listing is in C mode; false = not handled there
const char* clisting_state(const Nav* nv);     // dev
void clisting_before_free(const Analysis* a);
void* clisting_detach(const Analysis* a);       // detaches CDoc buffers without freeing them on the UI thread
void clisting_free_detached(void* detached);
void clisting_shutdown();
// Puts the C cursor on a line of a function's C once it is shown (after a jump to rva, the line's address). `text`: how
// it reads, in case the C differs from the one it was found in.
void clisting_goto(u32 func, u32 line, Rva rva, const char* text, u32 len);

// ---- find bar of a listing (find_ui.cpp; the search: find.h) ----
void find_ui_open(u32 inst);                    // open it in that listing, keyboard on the query
bool find_ui_close();                           // false when it wasn't open
bool find_ui_step(int dir);                     // next / previous match; false when the bar is closed
void find_ui_draw(Nav* nv, u32 inst);           // at the top of the listing's text area (nothing when closed there)
// Marks the matches in a line of that listing: (x, y) = column 0. `current`: the line the last step went to.
void find_ui_mark(ImDrawList* dl, u32 inst, const char* text, u32 len, f32 x, f32 y, f32 cw, f32 lh, bool current);
bool find_ui_marks(u32 inst);                    // there is something to mark in that listing
bool find_ui_is_current(u32 inst, u32 func, u32 line, Rva rva, u8 kind);    // func NONE: a listing line
const char* find_ui_state();                    // dev
void listing_view_set_c(Nav* nv, bool c);       // C / disassembly mode, keeping the position

// ---- panels (one file each) ----
void listing_view_draw(u32 instance);
void listing_view_command(u8 cmd);      // movement / follow / copy in the focused listing
void listing_view_toggle_c();           // the active listing: disassembly <-> C, same function and statement
void listing_view_shutdown();
// Hover preview of a target: its first listing lines, or its C while the listing is in C mode (nv: the listing hovered,
// null: the active one decides).
void listing_preview_tooltip(Rva rva, const Nav* nv = nullptr);
// Disassembly lines inside the C mode (code not decompiled yet), drawn and formatted like the disassembly listing.
bool listing_tok_selectable(const LsTok* k);
u32 listing_tok_color(u8 kind);                // ImU32 of an LsTokKind
const LsLineText* listing_format_line(ListingIndex* ix, u32 line);     // static buffer, null past the end
const LsLineText* listing_draw_asm_line(ListingIndex* ix, u32 line, f32 x, f32 y, f32 right, const Highlight* hl, i32 token_cursor);
// The overview bar / scrollbar of a listing (either mode) in the rectangle x0,y0 - x1,y1; [view_lo, view_hi) is what is
// on screen (RVA_NONE: no thumb). Clicks jump and drags move the cursor; true while the thumb is dragged, with
// *thumb_rva the address under its top edge for the caller to scroll to.
bool listing_overview(Nav* nv, ListingIndex* ix, f32 x0, f32 y0, f32 x1, f32 y1, Rva view_lo, Rva view_hi, Rva* thumb_rva);
// Horizontal scrollbar of a listing (either mode) in x0,y0 - x1,y1. Clamps *scroll_x to [0, content_w - view_w]
// (in integer pixels) and draws the scrollbar when `draw` is true and content overflows.
void listing_hscrollbar(f32 x0, f32 y0, f32 x1, f32 y1, f32 view_w, f32 content_w, f32* scroll_x, bool draw);
// Library of a signature match ("C:\...\libcmt.lib(obj)" -> "libcmt.lib"): start and length in `lib`.
inline const char* sig_lib_name(const char* lib, u32* len) {
    if (!lib || !lib[0]) { *len = 1; return "?"; }
    u32 end = 0;
    while (lib[end]) ++end;
    if (lib[end - 1] == ')') {          // the trailing "(member)" (paths may contain parentheses too)
        u32 k = end - 1;
        while (k && lib[k] != '(') --k;
        if (k) end = k;
    }
    u32 start = 0;
    for (u32 i = 0; i < end; ++i)
        if (lib[i] == '\\' || lib[i] == '/') start = i + 1;
    if (start == end) start = 0;
    *len = end - start;
    return lib + start;
}
Rva listing_view_token_target();        // what the token under the active listing's token cursor names, or RVA_NONE
// The number under the token cursor (else the line's last one) of the cursor's instruction: operand index and value.
bool listing_view_operand(Rva* insn, u8* operand, u64* value);
void hex_view_draw();
void hex_view_command(u8 cmd);
void summary_view_draw();
void lists_draw();                      // Functions, Strings, Imports, Exports, Segments, Xrefs
void list_command(u8 panel, u8 cmd);
void list_filter_focus(u8 panel);
bool list_filter_clear(u8 panel);
bool list_has_filter(u8 panel);
const char* list_filter_text(u8 panel);

// ---- settings (settings_ui.cpp): unified Settings window + footer RAM slider ----
void settings_ui_open(u8 tab = 0);
void settings_ui_toggle();
void settings_ui_draw();
f32 settings_ui_footer_ram_width();
void settings_ui_draw_footer_ram(f32 text_y, f32 bar_h);
void settings_ui_apply_ram(u32 gb);
void settings_ui_apply_all();
const char* settings_ui_state();

// Right-anchored, width-latched tooltip above the status bar (no horizontal jitter as live values change).
void ui_begin_footer_tooltip(f32 min_w, f32* latched_w);
void ui_end_footer_tooltip(f32* latched_w);
