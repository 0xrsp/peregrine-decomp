#include "app/decomp_pool.h"
#include "app/find.h"
#include "app/views.h"
#include "app/calltree_view.h"
#include "app/changes_view.h"
#include "app/crecompile_ui.h"
#include "app/emu_ui.h"
#include "export/patch.h"
#include "mcp/host.h"
#include "app/goto_ui.h"
#include "app/graph_canvas.h"
#include "app/graph_view.h"
#include "app/mg_ui.h"
#include "app/settings.h"
#include "app/theme.h"
#include "app/ui.h"
#include "app/update_ui.h"
#include "core/version.h"
#include "zc/appdirs.h"
#include "zc/file.h"
#include "zc/str.h"
#include "zc/timer.h"
#include "db/an_cache.h"
#include "db/store.h"
#include "decomp/class_fmt.h"
#include "decomp/decomp.h"
#include "fmt/vm/module.h"
#include "imgui.h"
#include "imgui_internal.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

Ui g_ui;

static char s_error[700];
static bool s_error_popup;
static bool s_open_dialog;
static u8 s_file_dialog;                // FileDialogKind requested for the shell
static bool s_title_dirty;
static bool s_layout_built;
static bool s_show_help;
static bool s_show_about;
static u32 s_next_doc_id = 1;
static f64 s_panels_ms_max;             // dev: slowest panel pass since the last state line
static f64 s_close_ms;                  // dev: last close_doc duration on the UI thread

static const char* const PANEL_NAMES[PANEL_COUNT] = {
    "Functions", "Strings", "Xrefs", "Imports", "Exports", "Segments", "Bookmarks", "Summary", "Hex", "Graph", "Calls",
    "Search", "Symbols", "Members", "Memory map", "Decompiler", "IL", "Types", "Stack frame", "Project", "Manifest", "Metadata",
    "Changes", "Classes", "Edit function",
    "Listing", "Listing 2", "Listing 3", "Listing 4",
};

const char* panel_name(u8 p) { return p < PANEL_COUNT ? PANEL_NAMES[p] : "?"; }

// ---- shared helpers (ui.h) ---------------------------------------------------------------------------

Doc* ui_doc() { return g_ui.cur < g_ui.doc_count ? g_ui.docs[g_ui.cur] : nullptr; }
Session* ui_ses() { Doc* d = ui_doc(); return d ? d->ses : nullptr; }
Nav* ui_nav() { Doc* d = ui_doc(); return d ? &d->nav[d->active < MAX_LISTINGS ? d->active : 0] : nullptr; }
ImFont* ui_mono() { return g_fonts.mono; }

u64 ui_va(Rva rva) {
    const Session* s = ui_ses();
    return s ? program_va(&s->prog, rva) : rva;
}

static void push_history(Rva* stack, u32* count, Rva rva) {
    if (*count == HISTORY_MAX) {
        memmove(stack, stack + 1, (HISTORY_MAX - 1) * sizeof(Rva));
        --*count;
    }
    stack[(*count)++] = rva;
}

void nav_jump(Nav* nv, Rva rva) {
    if (!nv || rva == RVA_NONE) return;
    if (nv->cursor != rva) {
        push_history(nv->back, &nv->back_count, nv->cursor);
        nv->fwd_count = 0;
    }
    nv->cursor = rva;
    nv->token = -1;
    nv->scroll = SCROLL_CENTER;
}

void ui_navigate(Rva rva) {
    const Session* s = ui_ses();
    if (s && s->loaded) nav_jump(ui_nav(), rva);
}

void ui_navigate_back() {
    Nav* nv = ui_nav();
    if (!nv || !nv->back_count) return;
    push_history(nv->fwd, &nv->fwd_count, nv->cursor);
    nv->cursor = nv->back[--nv->back_count];
    nv->token = -1;
    nv->scroll = SCROLL_CENTER;
}

void ui_navigate_forward() {
    Nav* nv = ui_nav();
    if (!nv || !nv->fwd_count) return;
    push_history(nv->back, &nv->back_count, nv->cursor);
    nv->cursor = nv->fwd[--nv->fwd_count];
    nv->token = -1;
    nv->scroll = SCROLL_CENTER;
}

void ui_move_to(Rva rva) {
    Nav* nv = ui_nav();
    if (!nv) return;
    if (nv->cursor != rva) nv->token = -1;
    nv->cursor = rva;
    nv->scroll = SCROLL_KEEP_VISIBLE;
}

void ui_select(Rva rva) {
    Nav* nv = ui_nav();
    if (!nv) return;
    nv->cursor = rva;
    nv->token = -1;
}

// During a dev key script copies go to an internal buffer: a test must never read or overwrite the clipboard.
void ui_copy_text(const char* text) {
    if (g_ui.capture_copies) strncpy_s(g_ui.captured_copy, text, _TRUNCATE);
    else ImGui::SetClipboardText(text);
}

bool* ui_panel_open(u8 p) {
    if (p >= PANEL_COUNT) return nullptr;
    return panel_is_listing(p) ? &g_ui.listing_open[p - PANEL_LISTING] : &g_ui.panel_open[p];
}

bool ui_java_mode() {
    const Session* s = ui_ses();
    return s && s->loaded && view_lang_program(&s->prog) == VLANG_JAVA;
}

bool ui_panel_available(u8 panel) {
    if (panel >= PANEL_COUNT) return false;
    const Session* s = ui_ses();
    const ViewLangInfo* li = s && s->loaded ? view_lang_info(view_lang_program(&s->prog)) : nullptr;
    if (panel == PANEL_DECOMP) return !li || li->has_decomp_panel;
    if (panel == PANEL_CEDIT) return crecompile_ui_active();
    const bool java = li && li->lang == VLANG_JAVA;
    if (panel == PANEL_CLASSES) return java;
    if (java) {
        switch (panel) {
            case PANEL_FUNCTIONS: case PANEL_SYMBOLS: case PANEL_IMPORTS: case PANEL_EXPORTS: case PANEL_PROJECT:
                return false;
            default: break;
        }
    }
    return true;
}

void ui_focus_decomp() {
    if (ui_panel_available(PANEL_DECOMP)) {
        ui_focus_panel(PANEL_DECOMP);
        return;
    }
    if (Nav* nv = ui_nav()) listing_view_set_c(nv, true);
    const Doc* d = ui_doc();
    ui_focus_panel((u8)(PANEL_LISTING + (d && g_ui.listing_open[d->active] ? d->active : 0)));
}

static bool s_editor_front;                 // the Edit function tab is in front (update_editor_focus_layout)
static bool s_below_editor[PANEL_COUNT];    // panels hidden meanwhile
static bool s_restore_tab[PANEL_COUNT];     // was its dock node's selected tab: selected again when it comes back
static u32 s_restore_frames;                // frames left to apply s_restore_tab / s_restore_focus
static ImGuiWindow* s_restore_focus;        // had the keyboard when the tab left the front

void ui_focus_panel(u8 p) {
    if (!ui_panel_available(p)) {
        if (p == PANEL_DECOMP) { ui_focus_decomp(); return; }
        if (ui_java_mode() && (p == PANEL_FUNCTIONS || p == PANEL_SYMBOLS)) p = PANEL_CLASSES;
        else return;
    }
    bool* open = ui_panel_open(p);
    if (!open) return;
    if (!*open || s_below_editor[p]) {
        // Its window doesn't exist this frame: focus it right after its next Begin.
        *open = true;
        g_ui.focus_pending[p] = true;
        return;
    }
    ImGui::SetWindowFocus(panel_name(p));
}


// The panel whose dock node a panel joins when a saved layout doesn't place it: panels added after the layout was saved
// have no entry in the ini, and ImGui would open them as small floating windows at (60, 60) over the dock space.
static u8 layout_sibling(u8 panel) {
    if (panel_is_listing(panel)) return PANEL_LISTING;
    switch (panel) {
        case PANEL_SUMMARY: case PANEL_SEGMENTS: case PANEL_MEMBERS: case PANEL_MEMMAP: case PANEL_TYPES: case PANEL_MANIFEST:
            return PANEL_SUMMARY;
        case PANEL_CLASSES:
            return PANEL_STRINGS;
        case PANEL_FUNCTIONS: case PANEL_SYMBOLS: case PANEL_STRINGS: case PANEL_IMPORTS: case PANEL_EXPORTS: case PANEL_PROJECT:
            return PANEL_FUNCTIONS;
        case PANEL_GRAPH: case PANEL_DECOMP: case PANEL_IL: case PANEL_METADATA: case PANEL_CEDIT: return PANEL_LISTING;
        case PANEL_HEX: case PANEL_FRAME: return PANEL_HEX;
        default: return PANEL_XREFS;        // Xrefs, Calls, Bookmarks, Search, Changes
    }
}

static ImGuiID s_dockspace;             // the main dock space (views_draw)
static bool s_placed[PANEL_COUNT];      // placement checked this session

u32 ui_dockspace() { return s_dockspace; }
void ui_reset_layout() { s_layout_built = false; }

// The dock node of a window (live, else from the ini), or 0.
static ImGuiID window_dock_id(const char* name) {
    if (const ImGuiWindow* w = ImGui::FindWindowByName(name)) return w->DockId;
    const ImGuiWindowSettings* ws = ImGui::FindWindowSettingsByID(ImHashStr(name));
    return ws ? ws->DockId : 0;
}

// Docked somewhere inside the main dock space (not floating, not in a floating dock node)?
static bool in_dockspace(ImGuiID dock_id) {
    const ImGuiDockNode* n = dock_id ? ImGui::DockBuilderGetNode(dock_id) : nullptr;
    while (n && n->ParentNode) n = n->ParentNode;
    return n && n->ID == s_dockspace;
}

// Once per session, before a panel's first Begin: a panel the saved layout doesn't know (or, for a layout from an
// older version, left floating) joins its sibling's dock node. Fresh layouts place everything in build_layout.
static void place_panel(u8 panel) {
    if (s_placed[panel] || !s_dockspace) return;
    s_placed[panel] = true;
    const char* name = panel_name(panel);
    const bool known = ImGui::FindWindowByName(name) || ImGui::FindWindowSettingsByID(ImHashStr(name));
    const bool repair = g_settings.layout_version < LAYOUT_VERSION && !in_dockspace(window_dock_id(name));
    if (known && !repair) return;
    const u8 sib = layout_sibling(panel);
    if (sib == panel) return;
    const ImGuiID target = window_dock_id(panel_name(sib));
    if (target && in_dockspace(target)) ImGui::SetNextWindowDockID(target, ImGuiCond_Always);
}

// The window title a panel is submitted with.
static const char* panel_title(u8 panel) {
    if (panel == PANEL_DECOMP) {
        const Session* s = ui_ses();
        if (s && s->loaded) return view_lang_info(view_lang_program(&s->prog))->panel_title;
    }
    return panel_name(panel);
}

// The hidden panels come back as windows that "appear": ImGui focuses each one, and the last one submitted becomes its
// node's selected tab. For a few frames, give the keyboard back to the window that had it and select the old tabs.
static void restore_below_editor() {
    if (!s_restore_frames) return;
    ImGuiWindow* nav = GImGui->NavWindow ? GImGui->NavWindow->RootWindow : nullptr;
    for (u8 p = 0; p < PANEL_COUNT; ++p) {
        ImGuiWindow* w = s_restore_tab[p] || nav ? ImGui::FindWindowByName(panel_title(p)) : nullptr;
        if (!w) continue;
        if (w == nav && s_restore_focus && s_restore_focus != w && s_restore_focus->WasActive) {
            ImGui::FocusWindow(s_restore_focus);
            nav = nullptr;
        }
        if (s_restore_tab[p] && w->DockNode && w->DockNode->TabBar) w->DockNode->TabBar->NextSelectedTabId = w->TabId;
    }
    if (--s_restore_frames == 0) {
        memset(s_restore_tab, 0, sizeof(s_restore_tab));
        s_restore_focus = nullptr;
    }
}

// While the Edit function tab is in front, the panels docked below it (Xrefs, Bookmarks, Hex, ... in the default
// layout) are not submitted, so ImGui collapses their dock nodes and the editor gets the height. The set is taken
// when the tab comes to the front (from last frame's dock rects) and kept until it leaves.
static void update_editor_focus_layout() {
    const ImGuiWindow* ed = crecompile_ui_active() ? ImGui::FindWindowByName(panel_name(PANEL_CEDIT)) : nullptr;
    const ImGuiDockNode* en = ed && ed->WasActive ? ed->DockNode : nullptr;
    const bool front = en && en->VisibleWindow == ed && in_dockspace(en->ID);
    if (!front) {
        if (s_editor_front) {
            memset(s_below_editor, 0, sizeof(s_below_editor));
            s_restore_frames = 3;
            s_restore_focus = GImGui->NavWindow ? GImGui->NavWindow->RootWindow : nullptr;
            if (!s_restore_focus || s_restore_focus == ImGui::FindWindowByName(panel_name(PANEL_CEDIT)))     // closed
                s_restore_focus = ImGui::FindWindowByName(panel_name(PANEL_LISTING));
        }
        s_editor_front = false;
        restore_below_editor();
        return;
    }
    if (s_editor_front) return;
    s_editor_front = true;
    const f32 ex0 = en->Pos.x, ex1 = en->Pos.x + en->Size.x, ey1 = en->Pos.y + en->Size.y;
    for (u8 p = 0; p < PANEL_COUNT; ++p) {
        const ImGuiWindow* w = ImGui::FindWindowByName(panel_title(p));
        const ImGuiDockNode* n = w && w->WasActive ? w->DockNode : nullptr;
        if (!n || n == en || !in_dockspace(n->ID)) continue;
        if (n->Pos.y >= ey1 - 1.0f && n->Pos.x < ex1 && n->Pos.x + n->Size.x > ex0) {
            s_below_editor[p] = true;
            s_restore_tab[p] = n->VisibleWindow == w;
        }
    }
}

bool ui_panel_prepare(u8 p) {
    if (!ui_panel_available(p)) return false;
    bool* open = ui_panel_open(p);
    if (!open || !*open) return false;
    if (s_below_editor[p]) {
        if (!g_ui.focus_pending[p]) return false;
        s_below_editor[p] = false;          // asked for (a key, a menu): show it again
        s_restore_tab[p] = false;
    }
    place_panel(p);
    if (g_ui.focus_pending[p]) {
        g_ui.focus_pending[p] = false;
        ImGui::SetNextWindowFocus();
    }
    return true;
}

bool ui_begin_panel(u8 panel) {
    if (!ui_panel_prepare(panel)) return false;
    ImGuiWindowFlags flags = 0;
    if (panel_is_listing(panel) || panel == PANEL_HEX) flags |= ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse;
    const bool visible = ImGui::Begin(panel_title(panel), ui_panel_open(panel), flags);
    if (ImGui::IsWindowFocused(ImGuiFocusedFlags_ChildWindows | ImGuiFocusedFlags_NoPopupHierarchy)) {
        g_ui.focus_next = panel;
        Doc* d = ui_doc();
        if (d && panel_is_listing(panel)) d->active = panel - PANEL_LISTING;
    }
    if (!visible) ImGui::End();
    return visible;
}

void ui_waiting_text() {
    const Session* s = ui_ses();
    if (!s || !s->loaded) ImGui::TextDisabled("No file open.");
    else ImGui::TextDisabled("Analyzing...");
}

// ---- documents -------------------------------------------------------------------------------------

static void doc_reset_navs(Doc* d, Rva at) {
    const ViewLangInfo* li = d->ses && d->ses->loaded ? view_lang_info(view_lang_program(&d->ses->prog)) : nullptr;
    const bool allow_c = !li || li->has_decomp;
    const bool open_c = (li && li->lang == VLANG_JAVA) ? true : (g_settings.listing_c && allow_c);
    for (u32 i = 0; i < MAX_LISTINGS; ++i) {
        d->nav[i] = {};
        d->nav[i].cursor = at;
        d->nav[i].scroll = SCROLL_CENTER;
        d->nav[i].token = -1;
        d->nav[i].c_mode = open_c; // the decompiled view looks the cursor up (not in sync)
        d->nav[i].c_synced = at + 1;
    }
    d->synced_func = NONE;
    d->hex_seen = RVA_NONE;
}

// Where a new document's cursor starts: the entry point, else the first VM method with code, else the first executable segment.
static Rva start_address(const Image* img) {
    if (img->entry != RVA_NONE) return img->entry;
    if (img->vm && img->vm->by_code_count) {
        const Rva r = img->vm->methods[img->vm->by_code[0]].code;
        if (r != RVA_NONE) return r;
    }
    for (u32 i = 0; i < img->seg_count; ++i)
        if (img->segs[i].flags & (SEG_EXEC | SEG_CODE)) return img->segs[i].rva;
    return img->seg_count ? img->segs[0].rva : 0;
}

static void doc_destroy(Doc* d, bool async = false, bool save_cache = false) {
    if (!d) return;
    emu_ui_doc_closing(d->ses);
    if (async) session_destroy_async(d->ses, save_cache);
    else session_destroy(d->ses);
    free(d);
}

static void set_current(u32 i) {
    if (i >= g_ui.doc_count) return;
    if (g_ui.cur != i) s_title_dirty = true;
    g_ui.cur = i;
    g_ui.select_tab = true;
}

void ui_select_tab(u32 i) { set_current(i); }

// Saves a changed database next to its file (not in dev script runs, which must not leave files behind).
static void save_doc(Doc* d, bool quiet) {
    Session* s = d->ses;
    if (!s->loaded) return;
    char err[300];
    if (session_save(s, err, sizeof(err))) {
        if (!quiet) ui_status("Saved %s", s->ctx.db_path);
    } else {
        ui_status("Can't save %s: %s", s->ctx.db_path, err);
    }
}

bool ui_save_patched_binary() {
    Session* s = ui_ses();
    if (!s || !s->loaded) return false;
    if (!s->db.vcs.output_path[0] && s->db.vcs.changes.count > 0) {
        ui_request_file_dialog(FD_CHOOSE_PATCH_OUTPUT);
        return false;
    }
    char err[300] = {};
    if (!session_save(s, err, sizeof(err))) {
        ui_status("Can't save %s: %s", s->ctx.db_path, err);
        return false;
    }
    if (!s->db.vcs.output_path[0]) {
        ui_status("Saved %s", s->ctx.db_path);
        return true;
    }
    char warn[300] = {};
    err[0] = 0;
    if (session_save_patched_binary(s, err, sizeof(err), warn, sizeof(warn))) {
        ui_status("Saved patched binary to %s%s%s", s->db.vcs.output_path, warn[0] ? " — " : "", warn);
        return true;
    }
    ui_status("Patched binary save failed: %s", err);
    return false;
}

static void close_doc(u32 i) {
    if (i >= g_ui.doc_count) return;
    const f64 t0 = timer_now();
    Session* s = g_ui.docs[i]->ses;
    bool save_cache = false;
    if (!g_ui.scripted && s->loaded && s->db.dirty) {
        // Persist user edits (.pgdb) right away; the large .pgcache write runs on the background reaper thread.
        char err[300];
        if (!db_save(&s->db, s->ctx.db_path, err, sizeof(err)))
            ui_status("Can't save %s: %s", s->ctx.db_path, err);
        else if (s->an && !session_is_preview(s))
            save_cache = true;
    }
    project_ui_doc_closing(s);
    doc_destroy(g_ui.docs[i], true, save_cache);
    memmove(&g_ui.docs[i], &g_ui.docs[i + 1], (g_ui.doc_count - i - 1) * sizeof(Doc*));
    --g_ui.doc_count;
    if (g_ui.cur > i || g_ui.cur >= g_ui.doc_count) g_ui.cur = g_ui.cur ? g_ui.cur - 1 : 0;
    g_ui.select_tab = true;
    s_title_dirty = true;
    s_close_ms = (timer_now() - t0) * 1000.0;
}

static void script_close_out();

void views_flush_for_exit() {
    script_close_out();
    if (g_ui.scripted) return;
    // Save dirty databases under ui_db_lock (decomp_pool workers may still be reading Database), then persist any
    // pending .pgcache files without waiting for background worker joins or in-memory frees.
    const char* cache_paths[MAX_DOCS];
    const Analysis* cache_ans[MAX_DOCS];
    u32 cache_count = 0;
    ui_db_lock();
    project_ui_save_dirty();
    for (u32 i = 0; i < g_ui.doc_count; ++i) {
        Session* s = g_ui.docs[i]->ses;
        if (!s->loaded || !s->db.dirty) continue;
        char err[300];
        if (db_save(&s->db, s->ctx.db_path, err, sizeof(err)) && s->an && !session_is_preview(s) && s->ctx.db_path[0] &&
            cache_count < MAX_DOCS) {
            cache_paths[cache_count] = s->ctx.db_path;
            cache_ans[cache_count] = s->an;
            ++cache_count;
        }
    }
    ui_db_unlock();
    // Finish previously-closed tabs' .pgcache writes first (FIFO), then write the still-open tabs' caches.
    session_reaper_flush_saves();
    for (u32 i = 0; i < cache_count; ++i) {
        char cerr[256];
        an_cache_save(cache_paths[i], cache_ans[i], cerr, sizeof(cerr));
    }
}

void views_close_all() {
    find_shutdown();
    diff_ui_close();
    listing_view_shutdown();
    clisting_shutdown();
    project_ui_close();
    while (g_ui.doc_count) close_doc(g_ui.doc_count - 1);
    session_reaper_shutdown();
    emu_ui_shutdown();
    decomp_pool_shutdown();
    decomp_ui_shutdown();
    java_tree_shutdown();
    types_ui_shutdown();
}

static void open_error(const char* path8, const char* err) {
    snprintf(s_error, sizeof(s_error), "%s\n\n%s", path8, err);
    s_error_popup = true;
}

static bool open_doc(const wchar_t* path, const LoadOptions* opts, bool offer_open_as);

bool views_open(const wchar_t* path) { return open_doc(path, nullptr, true); }

void views_open_many(const wchar_t* const* paths, u32 n) {
    static char store[64][1024];
    const char* bins[64];
    u32 nb = 0;
    for (u32 i = 0; i < n; ++i) {
        char p8[1024];
        utf8_from_wide(p8, sizeof(p8), paths[i]);
        const size_t len = strlen(p8);
        const bool special = is_project_file(p8) || (len > 5 && !_stricmp(p8 + len - 5, ".pgdb"));
        if (!views_open(paths[i]) || special || nb >= ARRAY_COUNT(bins)) continue;
        snprintf(store[nb], sizeof(store[nb]), "%s", p8);
        bins[nb] = store[nb];
        ++nb;
    }
    if (nb >= 2) project_ui_add_files(bins, nb);
}

bool ui_open_as(const wchar_t* path, const LoadOptions* opts) { return open_doc(path, opts, false); }

bool ui_open_quiet(const wchar_t* path, const LoadOptions* opts, char* err, u32 err_cap) {
    char saved[sizeof(s_error)];
    memcpy(saved, s_error, sizeof(saved));
    const bool popup = s_error_popup;
    s_error[0] = 0;
    const bool ok = open_doc(path, opts, false);
    if (!ok && err_cap) {
        const char* why = strstr(s_error, "\n\n");      // open_error: "<path>\n\n<reason>"
        snprintf(err, err_cap, "%s", why ? why + 2 : s_error[0] ? s_error : "can't open the file");
    }
    memcpy(s_error, saved, sizeof(saved));
    s_error_popup = popup;
    return ok;
}

// Opens a file (a .pgdb: its binary with that database) in a new tab, or switches to it. When the normal open fails,
// `offer_open_as` shows the Open as dialog (raw / firmware / forced format) instead of an error.
static bool open_doc(const wchar_t* path, const LoadOptions* opts, bool offer_open_as) {
    wchar_t full[1024];
    const DWORD n = GetFullPathNameW(path, ARRAY_COUNT(full), full, nullptr);
    if (!n || n >= ARRAY_COUNT(full)) wcsncpy_s(full, path, _TRUNCATE);
    char path8[1024];
    utf8_from_wide(path8, sizeof(path8), full);
    if (is_project_file(path8)) return project_ui_open(path8);     // .pgproj: the project and its first program
    // A .pgdb opens its input binary with that database.
    char db8[1024] = {};
    const size_t plen = strlen(path8);
    if (plen > 5 && !_stricmp(path8 + plen - 5, ".pgdb")) {
        strncpy_s(db8, path8, _TRUNCATE);
        if (!db_peek_input(db8, path8, sizeof(path8))) {
            open_error(db8, "Not a readable .pgdb file.");
            return false;
        }
        wide_from_utf8(full, ARRAY_COUNT(full), path8);
    }
    // Already open (same file and member): switch to it.
    const char* member = opts && opts->member ? opts->member : "";
    for (u32 i = 0; i < g_ui.doc_count; ++i)
        if (!_stricmp(g_ui.docs[i]->ses->prog.path, path8) && !strcmp(g_ui.docs[i]->ses->member, member)) {
            set_current(i);
            settings_add_recent(path8);
            return true;
        }
    if (g_ui.doc_count == MAX_DOCS) {
        open_error(path8, "Too many open files: close one first.");
        return false;
    }
    Doc* d = (Doc*)calloc(1, sizeof(Doc));
    Session* s = d ? session_create() : nullptr;
    if (!s) {
        free(d);
        open_error(path8, "Out of memory.");
        return false;
    }
    d->ses = s;
    char err[256];
    if (!session_open(s, full, db8[0] ? db8 : nullptr, opts, err, sizeof(err))) {
        doc_destroy(d);
        if (offer_open_as && GetFileAttributesW(full) != INVALID_FILE_ATTRIBUTES) {
            load_ui_open(path8, err);
        } else {
            open_error(path8, err);
            settings_remove_recent(path8);
        }
        return false;
    }
    d->id = s_next_doc_id++;
    const char* slash = strrchr(s->prog.path, '\\');
    if (s->member[0]) {     // "fw.bin: DxeCore" for a container member
        const char* leaf = strrchr(s->member, '/');
        snprintf(d->name, sizeof(d->name), "%s: %s", slash ? slash + 1 : s->prog.path, leaf ? leaf + 1 : s->member);
    } else {
        strncpy_s(d->name, slash ? slash + 1 : s->prog.path, _TRUNCATE);
    }
    doc_reset_navs(d, start_address(&s->prog.img));
    g_ui.docs[g_ui.doc_count++] = d;
    set_current(g_ui.doc_count - 1);
    s_title_dirty = true;
    if (!s->member[0]) settings_add_recent(s->prog.path);
    if (s->db.warning[0]) ui_status("%s", s->db.warning);
    else if (s->db.ops.count) ui_status("Loaded %s (%u edits)", s->ctx.db_path, s->db.ops.count);
    return true;
}

// Reopens the current file and analyses it again; cursors and history stay.
static void reload() {
    Doc* d = ui_doc();
    if (!d) return;
    Session* old = d->ses;
    Session* ns = session_create();
    if (!ns) {
        open_error(old->prog.path[0] ? old->prog.path : d->name, "Out of memory.");
        return;
    }
    char path8[1024];
    strncpy_s(path8, old->prog.path[0] ? old->prog.path : d->name, _TRUNCATE);
    wchar_t path[1024];
    wide_from_utf8(path, 1024, old->prog.path);
    char db8[1024];
    strncpy_s(db8, old->ctx.db_path, _TRUNCATE);
    if (!g_ui.scripted && old->loaded && old->db.dirty) {
        char serr[300];
        if (!db_save(&old->db, old->ctx.db_path, serr, sizeof(serr)))
            ui_status("Can't save %s: %s", old->ctx.db_path, serr);
    }
    LoadOptions load = old->load;
    char member[512] = {};
    if (load.member) { strncpy_s(member, load.member, _TRUNCATE); load.member = member; }
    project_ui_doc_closing(old);
    emu_ui_doc_closing(old);                    // the emulator's image goes away
    session_destroy_async(old, false);
    d->ses = ns;
    char err[256];
    if (!session_open(ns, path, db8, &load, err, sizeof(err))) {
        open_error(path8, err);
        close_doc(g_ui.cur);
        return;
    }
    for (u32 i = 0; i < MAX_LISTINGS; ++i) d->nav[i].scroll = SCROLL_CENTER;
}

bool views_poll() {
    bool any = emu_ui_poll();
    for (u32 i = 0; i < g_ui.doc_count; ++i) {
        Doc* d = g_ui.docs[i];
        const bool first = d->ses->an == nullptr;
        if (!session_poll(d->ses)) continue;
        any = true;
        for (u32 k = 0; k < MAX_LISTINGS; ++k)      // the lines changed: find the cursor (re-analysis: keep the view)
            d->nav[k].scroll = first ? SCROLL_CENTER : SCROLL_KEEP_VISIBLE;
        d->hex_seen = RVA_NONE;
    }
    return any;
}

bool views_busy() {
    for (u32 i = 0; i < g_ui.doc_count; ++i)
        if (session_busy(g_ui.docs[i]->ses)) return true;
    return false;
}

bool views_take_open_dialog() {
    const bool r = s_open_dialog;
    s_open_dialog = false;
    return r;
}

void ui_request_file_dialog(u8 kind) { s_file_dialog = kind; }

u8 views_take_file_dialog() {
    const u8 k = s_file_dialog;
    s_file_dialog = FD_NONE;
    return k;
}

void views_file_dialog_initial(u8 kind, wchar_t* path, u32 cap) {
    if (cap) path[0] = 0;
    char p8[1024];
    if (kind == FD_SAVE_PROJECT && project_ui_default_path(p8, sizeof(p8))) wide_from_utf8(path, cap, p8);
    if (kind == FD_EXTRACT_MEMBER || kind == FD_EXTRACT_ALL) mg_members_dialog_initial(kind, path, cap);
    if (kind == FD_CHOOSE_PATCH_OUTPUT && cap) {
        const Doc* d = ui_doc();
        const Session* s = ui_ses();
        const char* src = (s && s->prog.path[0]) ? s->prog.path : (d && d->name[0] ? d->name : "binary");
        const char* b1 = strrchr(src, '\\');
        const char* b2 = strrchr(src, '/');
        const char* base = (b1 && b2) ? (b1 > b2 ? b1 + 1 : b2 + 1) : b1 ? b1 + 1 : b2 ? b2 + 1 : src;
        if (!base[0]) base = "binary";
        const size_t blen = strlen(base);
        char def8[512];
        if (blen >= 4 && !_stricmp(base + blen - 4, ".exe"))
            snprintf(def8, sizeof(def8), "%.*s.patched.exe", (int)(blen - 4), base);
        else
            snprintf(def8, sizeof(def8), "%s.patched.exe", base);
        wchar_t defw[512];
        wide_from_utf8(defw, ARRAY_COUNT(defw), def8);
        char desk8[1024];
        wchar_t desk[1024];
        if (known_folder(KNOWN_DESKTOP, desk8, sizeof(desk8)) && wide_from_utf8(desk, ARRAY_COUNT(desk), desk8))
            swprintf(path, cap, L"%s\\%s", desk, defw);
        else
            wcsncpy_s(path, cap, defw, _TRUNCATE);
    }
}

// Shared OPENFILENAMEW filters: All files first so extensionless binaries (ELF, Mach-O, dyld caches, raw dumps) are
// never hidden, followed by All supported files and grouped format filters.
#define PG_EXT_NATIVE   L"*.exe;*.dll;*.sys;*.ocx;*.efi;*.cpl;*.scr;*.drv;*.pyd;*.elf;*.so;*.so.*;*.ko;*.dylib;*.bundle;*.kext;*.o;*.obj;*.lib;*.a"
#define PG_EXT_MANAGED  L"*.netmodule;*.winmd;*.class;*.jar;*.war;*.ear;*.jmod;*.apk;*.apks;*.xapk;*.aab;*.aar;*.dex;*.wasm;*.pyc;*.pyo;*.pyz"
#define PG_EXT_PACKAGES L"*.msi;*.msm;*.msp;*.mst;*.cab;*.msix;*.appx;*.msixbundle;*.appxbundle;*.zip;*.nupkg;*.asar;*.par;*.resources"
#define PG_EXT_FIRMWARE L"*.bin;*.rom;*.fd;*.fv;*.cap;*.te;*.img;*.hex;*.ihex;*.srec;*.s19;*.s28;*.s37;*.mot"
#define PG_EXT_PROJECTS L"*.pgproj;*.pgdb"
#define PG_FILTER_GROUPS                                                                                           \
    L"Native binaries (PE, ELF, Mach-O, COFF)\0" PG_EXT_NATIVE L"\0"                                               \
    L"Managed & bytecode (.NET, Java, Android, Wasm, Python)\0" L"*.dll;*.exe;" PG_EXT_MANAGED L"\0"               \
    L"Installers & packages (MSI, CAB, MSIX, ZIP, ASAR)\0" PG_EXT_PACKAGES L"\0"                                   \
    L"Firmware & raw (UEFI, ROM, HEX, S-record)\0" L"*.efi;" PG_EXT_FIRMWARE L"\0"
#define PG_FILTER_OPEN                                                                                             \
    L"All files (*.*)\0*.*\0"                                                                                      \
    L"All supported files\0" PG_EXT_NATIVE L";" PG_EXT_MANAGED L";" PG_EXT_PACKAGES L";" PG_EXT_FIRMWARE L";" PG_EXT_PROJECTS L"\0" \
    PG_FILTER_GROUPS                                                                                               \
    L"Projects & databases (*.pgproj, *.pgdb)\0" PG_EXT_PROJECTS L"\0"
#define PG_FILTER_DIFF                                                                                             \
    L"All files (*.*)\0*.*\0"                                                                                      \
    L"All supported files\0" PG_EXT_NATIVE L";" PG_EXT_MANAGED L";" PG_EXT_PACKAGES L";" PG_EXT_FIRMWARE L"\0"     \
    PG_FILTER_GROUPS

const wchar_t* views_open_dialog_filter() { return PG_FILTER_OPEN; }

const FileDialogSpec* views_file_dialog_spec(u8 kind) {
    static const FileDialogSpec specs[FD_COUNT] = {
        {},
        { L"Diff with", PG_FILTER_DIFF, nullptr, false },
        { L"Open as", L"All files\0*.*\0", nullptr, false },
        { L"Export listing", L"Text\0*.txt\0All files\0*.*\0", L"txt", true },
        { L"Export project JSON", L"JSON\0*.json\0All files\0*.*\0", L"json", true },
        { L"Export BinExport2", L"BinExport\0*.BinExport\0All files\0*.*\0", L"BinExport", true },
        { L"Export patched file", L"All files\0*.*\0", nullptr, true },
        { L"Import symbols", L"Symbol maps (*.map, *.txt, *.sym)\0*.map;*.txt;*.sym\0All files\0*.*\0", nullptr, false },
        { L"Add a block from a file", L"All files\0*.*\0", nullptr, false },
        { L"Save project as", L"Projects (*.pgproj)\0*.pgproj\0All files\0*.*\0", L"pgproj", true },
        { L"Extract member", L"All files\0*.*\0", nullptr, true },
        { L"Extract every member into a folder", nullptr, nullptr, false, true },
        { L"Save patched binary as", L"Executables (*.exe;*.dll)\0*.exe;*.dll\0All files\0*.*\0", L"exe", true },
        { L"Add a compiler search folder", nullptr, nullptr, false, true },
    };
    return kind < FD_COUNT ? &specs[kind] : &specs[0];
}

#undef PG_FILTER_DIFF
#undef PG_FILTER_OPEN
#undef PG_FILTER_GROUPS
#undef PG_EXT_PROJECTS
#undef PG_EXT_FIRMWARE
#undef PG_EXT_PACKAGES
#undef PG_EXT_MANAGED
#undef PG_EXT_NATIVE

void views_file_chosen(u8 kind, const wchar_t* path) {
    switch (kind) {
        case FD_DIFF: diff_ui_start(path); break;
        case FD_OPEN_AS: {
            char path8[1024];
            utf8_from_wide(path8, sizeof(path8), path);
            load_ui_open(path8, nullptr);
            break;
        }
        case FD_MEMMAP_FILE: memmap_ui_add_file(path); break;
        case FD_SAVE_PROJECT: {
            char path8[1024];
            utf8_from_wide(path8, sizeof(path8), path);
            project_ui_save_as(path8);
            break;
        }
        case FD_EXPORT_LISTING: case FD_EXPORT_JSON: case FD_EXPORT_BINEXPORT: case FD_EXPORT_PATCHED: case FD_IMPORT_SYMBOLS:
            export_ui_save(kind, path);
            break;
        case FD_EXTRACT_MEMBER: case FD_EXTRACT_ALL: mg_members_file_chosen(kind, path); break;
        case FD_CHOOSE_PATCH_OUTPUT: patch_ui_output_chosen(path); break;
        case FD_COMPILER_DIR: {
            char path8[3 * 1024];
            utf8_from_wide(path8, sizeof(path8), path);
            settings_add_compiler_dir(path8);
            break;
        }
        default: break;
    }
}

void views_file_cancelled(u8 kind) {
    if (kind == FD_CHOOSE_PATCH_OUTPUT) patch_ui_output_cancelled();
}

void ui_image_changed() {
    Doc* d = ui_doc();
    if (!d) return;
    session_image_changed(d->ses);
    for (u32 k = 0; k < MAX_LISTINGS; ++k) d->nav[k].scroll = SCROLL_CENTER;
    d->hex_seen = RVA_NONE;
}

bool views_take_title_dirty() {
    const bool r = s_title_dirty;
    s_title_dirty = false;
    return r;
}

const char* views_title() {
    const Doc* d = ui_doc();
    return d ? d->name : nullptr;
}

static void zoom_ui(int dir) {
    g_ui.zoom = dir == 0 ? 1.0f : g_ui.zoom + 0.1f * (f32)dir;
    if (g_ui.zoom < 0.5f) g_ui.zoom = 0.5f;
    if (g_ui.zoom > 3.0f) g_ui.zoom = 3.0f;
    settings_dirty();
}

// Ctrl+Wheel from the shell: zooms the graph under the mouse (M5), else the UI.
void views_zoom(int dir) {
    if (dir && graph_canvas_wheel_zoom(dir)) return;
    zoom_ui(dir);
}

void views_init() {
    decomp_ui_hook();
    g_ui.zoom = g_settings.zoom;
    g_ui.show_bytes = g_settings.show_bytes;
    g_ui.region_colors = g_settings.region_colors;
    for (u32 i = 0; i < MAX_LISTINGS; ++i) g_ui.listing_open[i] = i == 0 || (g_settings.listings >> i) & 1;
    u64 closed = g_settings.closed_panels;
    if (g_settings.layout_saved && g_settings.layout_version < 4) {
        // LAYOUT_VERSION 4 merged PANEL_CALLGRAPH (old bit 10) into PANEL_GRAPH: shift bits above 10 down by 1.
        closed = (closed & ((1ull << 10) - 1)) | ((closed >> 11) << 10);
    }
    for (u32 p = 0; p < PANEL_LISTING; ++p) g_ui.panel_open[p] = !((closed >> p) & 1);
    s_layout_built = g_settings.layout_saved;
    g_ui.focus = g_ui.focus_next = PANEL_NONE;
}

void views_save_settings() {
    g_settings.zoom = g_ui.zoom;
    g_settings.show_bytes = g_ui.show_bytes;
    g_settings.region_colors = g_ui.region_colors;
    u32 mask = 1;
    for (u32 i = 1; i < MAX_LISTINGS; ++i) mask |= g_ui.listing_open[i] ? 1u << i : 0;
    g_settings.listings = mask;
    u64 closed = 0;
    for (u32 p = 0; p < PANEL_LISTING; ++p) closed |= g_ui.panel_open[p] ? 0 : 1ull << p;
    g_settings.closed_panels = closed;
}

// A new listing instance starts where the active one is (own cursor and history from here on).
static void new_listing() {
    u32 inst = 1;
    while (inst < MAX_LISTINGS && g_ui.listing_open[inst]) ++inst;
    if (inst == MAX_LISTINGS) return;
    g_ui.listing_open[inst] = true;
    for (u32 i = 0; i < g_ui.doc_count; ++i) {
        Doc* d = g_ui.docs[i];
        const Nav& from = d->nav[d->active < MAX_LISTINGS ? d->active : 0];
        d->nav[inst] = {};
        d->nav[inst].cursor = from.cursor;
        d->nav[inst].scroll = SCROLL_CENTER;
        d->nav[inst].token = -1;
        d->nav[inst].hl = from.hl;
        const ViewLangInfo* li = d->ses && d->ses->loaded ? view_lang_info(view_lang_program(&d->ses->prog)) : nullptr;
        const bool allow_c = !li || li->has_decomp;
        d->nav[inst].c_mode = (li && li->lang == VLANG_JAVA) ? true : (g_settings.listing_c && allow_c);
        d->nav[inst].c_synced = from.cursor + 1;
    }
    // Dock it next to the main listing (split right) the first time it appears.
    ImGuiWindow* main = ImGui::FindWindowByName(panel_name(PANEL_LISTING));
    if (main && main->DockNode && !ImGui::FindWindowByName(panel_name((u8)(PANEL_LISTING + inst)))) {
        ImGuiID right = 0, left = 0;
        ImGui::DockBuilderSplitNode(main->DockNode->ID, ImGuiDir_Right, 0.5f, &right, &left);
        ImGui::DockBuilderDockWindow(panel_name((u8)(PANEL_LISTING + inst)), right);
        ImGui::DockBuilderFinish(main->DockNode->ID);
    }
    ui_focus_panel((u8)(PANEL_LISTING + inst));
    settings_dirty();
}

// ---- hotkeys ---------------------------------------------------------------------------------------

static bool scope_active(u8 scope) {
    const u8 f = g_ui.focus;
    switch (scope) {
        case KS_GLOBAL: return true;
        case KS_LISTING: return panel_is_listing(f) || f == PANEL_GRAPH || f == PANEL_DECOMP;
        case KS_LIST: return panel_is_list(f) || mg_ui_panel(f);
        case KS_NAV: return panel_is_listing(f) || f == PANEL_GRAPH || f == PANEL_DECOMP || panel_is_list(f) || f == PANEL_HEX || mg_ui_panel(f);
        case KS_CODE: return panel_is_listing(f) || f == PANEL_DECOMP || f == PANEL_HEX || mg_ui_panel(f);
        case KS_GRAPH: return panel_is_graph(f);
        default: return false;
    }
}

static void run_command(u8 cmd) {
    if (emu_ui_command(cmd)) return;
    Session* s = ui_ses();
    if (g_ui.focus == PANEL_DECOMP && decomp_ui_command(cmd)) return;     // its own cursor, names and comments
    if (g_ui.focus == PANEL_GRAPH && graph_view_command(cmd)) return;     // inline find, Esc, Enter in Calls/Refs
    if (panel_is_listing(g_ui.focus) && clisting_command(ui_nav(), cmd)) return;     // a listing in C mode
    if (mg_ui_panel(g_ui.focus) && mg_ui_command(g_ui.focus, cmd)) return;            // Members / Manifest / Metadata
    switch (cmd) {
        case CMD_OPEN: s_open_dialog = true; break;
        case CMD_CLOSE: if (g_ui.doc_count) close_doc(g_ui.cur); break;
        case CMD_RELOAD: reload(); break;
        case CMD_NEXT_FILE: if (g_ui.doc_count > 1) set_current((g_ui.cur + 1) % g_ui.doc_count); break;
        case CMD_PREV_FILE: if (g_ui.doc_count > 1) set_current((g_ui.cur + g_ui.doc_count - 1) % g_ui.doc_count); break;
        case CMD_GOTO: if (s && s->an) goto_ui_open(); break;
        case CMD_BACK: ui_navigate_back(); break;
        case CMD_FORWARD: ui_navigate_forward(); break;
        case CMD_ENTRY: if (s && s->loaded && s->prog.img.entry != RVA_NONE) ui_navigate(s->prog.img.entry); break;
        case CMD_SHOW_LISTING: {
            const Doc* d = ui_doc();
            ui_focus_panel((u8)(PANEL_LISTING + (d && g_ui.listing_open[d->active] ? d->active : 0)));
            break;
        }
        case CMD_SHOW_FUNCTIONS: ui_focus_panel(PANEL_FUNCTIONS); break;
        case CMD_SHOW_STRINGS: ui_focus_panel(PANEL_STRINGS); break;
        case CMD_SHOW_XREFS: ui_focus_panel(PANEL_XREFS); break;
        case CMD_SHOW_IMPORTS: ui_focus_panel(PANEL_IMPORTS); break;
        case CMD_SHOW_EXPORTS: ui_focus_panel(PANEL_EXPORTS); break;
        case CMD_SHOW_SEGMENTS: ui_focus_panel(PANEL_SEGMENTS); break;
        case CMD_SHOW_SUMMARY: ui_focus_panel(PANEL_SUMMARY); break;
        case CMD_SHOW_HEX: ui_focus_panel(PANEL_HEX); break;
        case CMD_NEW_LISTING: new_listing(); break;
        case CMD_FILTER: {
            if (panel_is_listing(g_ui.focus)) { find_ui_open((u32)(g_ui.focus - PANEL_LISTING)); break; }
            if (g_ui.focus == PANEL_CLASSES) { java_tree_filter_focus(); break; }
            if (ui_java_mode() && !list_has_filter(g_ui.focus)) {
                ui_focus_panel(PANEL_CLASSES);
                java_tree_filter_focus();
                break;
            }
            const u8 p = list_has_filter(g_ui.focus) ? g_ui.focus : (u8)PANEL_FUNCTIONS;
            ui_focus_panel(p);
            list_filter_focus(p);
            break;
        }
        case CMD_CLEAR_FILTER: list_filter_clear(g_ui.focus); break;
        case CMD_COPY_ADDRESS:
            if (s && s->loaded) {
                char buf[32];
                snprintf(buf, sizeof(buf), "0x%llX", (unsigned long long)ui_va(ui_nav()->cursor));
                ui_copy_text(buf);
            }
            break;
        case CMD_ZOOM_IN: zoom_ui(1); break;
        case CMD_ZOOM_OUT: zoom_ui(-1); break;
        case CMD_ZOOM_RESET: zoom_ui(0); break;
        case CMD_TOGGLE_GRAPH:
            if (g_ui.focus == PANEL_GRAPH) {
                const Doc* d = ui_doc();
                ui_focus_panel((u8)(PANEL_LISTING + (d ? d->active : 0)));
                if (Nav* nv = ui_nav()) nv->scroll = SCROLL_CENTER;
            } else {
                graph_view_set_mode(GRAPH_MODE_CFG);
                ui_focus_panel(PANEL_GRAPH);
                graph_view_reveal();
            }
            break;
        case CMD_SHOW_GRAPH: ui_focus_panel(PANEL_GRAPH); graph_view_reveal(); break;
        case CMD_SHOW_CALLGRAPH: graph_view_set_mode(GRAPH_MODE_CALLS); ui_focus_panel(PANEL_GRAPH); break;
        case CMD_SHOW_CALLS: ui_focus_panel(PANEL_CALLS); break;
        case CMD_GRAPH_FIT: case CMD_GRAPH_ZOOM_IN: case CMD_GRAPH_ZOOM_OUT: case CMD_GRAPH_ZOOM_100: graph_canvas_command(cmd); break;
        case CMD_TOGGLE_BYTES: g_ui.show_bytes = !g_ui.show_bytes; settings_dirty(); break;
        case CMD_TOGGLE_REGIONS: g_ui.region_colors = !g_ui.region_colors; settings_dirty(); break;
        case CMD_RESET_LAYOUT: ui_reset_layout(); break;
        case CMD_HELP: s_show_help = !s_show_help; break;
        case CMD_SETTINGS: settings_ui_toggle(); break;
        case CMD_SAVE:
            if (ui_doc() && s && s->loaded) {
                if (s->db.vcs.output_path[0] || s->db.vcs.changes.count > 0) ui_save_patched_binary();
                else save_doc(ui_doc(), false);
            }
            break;
        case CMD_DIFF: if (s && s->loaded) s_file_dialog = FD_DIFF; break;
        case CMD_SEARCH_BYTES: search_ui_open(SM_BYTES); break;
        case CMD_SEARCH_TEXT: search_ui_open(SM_TEXT); break;
        case CMD_SEARCH_IMM: search_ui_open(SM_IMMEDIATE); break;
        case CMD_SEARCH_NEXT: if (!find_ui_step(1)) search_ui_step(1); break;
        case CMD_SEARCH_PREV: if (!find_ui_step(-1)) search_ui_step(-1); break;
        case CMD_SHOW_SYMBOLS: ui_focus_panel(PANEL_SYMBOLS); break;
        case CMD_SHOW_DECOMP: ui_focus_decomp(); break;
        case CMD_TOGGLE_DECOMP:
            if (ui_panel_available(PANEL_DECOMP)) ui_focus_panel(PANEL_DECOMP);     // from the decompiler: decomp_ui_command
            else {
                listing_view_toggle_c();
                const Doc* d = ui_doc();
                ui_focus_panel((u8)(PANEL_LISTING + (d && g_ui.listing_open[d->active] ? d->active : 0)));
            }
            break;
        case CMD_SHOW_IL: ui_focus_panel(PANEL_IL); break;
        case CMD_SHOW_TYPES: ui_focus_panel(PANEL_TYPES); break;
        case CMD_SET_TYPE: types_ui_set_type(); break;
        case CMD_SHOW_PROJECT: ui_focus_panel(PANEL_PROJECT); break;
        case CMD_SHOW_MEMBERS: ui_focus_panel(PANEL_MEMBERS); break;
        case CMD_SHOW_MANIFEST: ui_focus_panel(PANEL_MANIFEST); break;
        case CMD_SHOW_METADATA: ui_focus_panel(PANEL_METADATA); break;
        case CMD_SHOW_CHANGES: ui_focus_panel(PANEL_CHANGES); break;
        case CMD_LISTING_C: listing_view_toggle_c(); break;
        case CMD_MAKE_ARRAY: types_ui_make_array(); break;
        case CMD_EQUATE: types_ui_equate(); break;
        case CMD_INLINE_CALL: case CMD_INLINE_FUNC: {
            // the disassembly: a call / tail jump to a function at the cursor, as if its name token were selected
            DcTok t = { DTK_FUNC, 0, 0xFFFFu, 0, NONE, RVA_NONE };
            const Nav* nv = ui_nav();
            if (s && s->an && nv) {
                u32 first;
                const u32 n = an_xrefs_from(s->an, nv->cursor, &first);
                for (u32 i = 0; i < n && t.ref == NONE; ++i) {
                    const Xref& x = s->an->xrefs[s->an->xrefs_by_from[first + i]];
                    if ((x.kind == XREF_CALL || x.kind == XREF_JUMP) && an_func_at(s->an, x.to) != NONE) { t.ref = x.to; t.site = nv->cursor; }
                }
            }
            decomp_inline_token(s, t.ref != NONE ? &t : nullptr, cmd == CMD_INLINE_FUNC);
            break;
        }
        case CMD_SHOW_FRAME: ui_focus_panel(PANEL_FRAME); break;
        case CMD_EDIT_FUNC: if (Nav* nv = ui_nav()) crecompile_ui_open_at(nv->cursor); break;
        case CMD_ASSEMBLE: patch_ui_assemble(); break;
        case CMD_PATCH_NOP: patch_ui_quick(QP_NOP); break;
        case CMD_REVERT_PATCH: patch_ui_revert(); break;
        case CMD_SHOW_BOOKMARKS: ui_focus_panel(PANEL_BOOKMARKS); break;
        case CMD_PALETTE: case CMD_RENAME: case CMD_COMMENT: case CMD_COMMENT_PRE: case CMD_BOOKMARK: case CMD_UNDO:
        case CMD_REDO:
            edit_ui_command(cmd);
            break;
        default:        // movement / follow / copy: the focused listing, hex view or list
            if (panel_is_listing(g_ui.focus) || g_ui.focus == PANEL_GRAPH) listing_view_command(cmd);
            else if (g_ui.focus == PANEL_HEX) hex_view_command(cmd);
            else if (panel_is_list(g_ui.focus)) list_command(g_ui.focus, cmd);
            break;
    }
}

static void dispatch_hotkeys() {
    const bool typing = ImGui::GetIO().WantTextInput;
    for (u32 i = 0; i < g_hotkey_count; ++i) {
        const Hotkey& hk = g_hotkeys[i];
        if (typing && !(hk.flags & HK_IN_TEXT)) continue;
        if (!scope_active(hk.scope)) continue;
        if (!ImGui::IsKeyChordPressed(hk.chord, (hk.flags & HK_REPEAT) ? ImGuiInputFlags_Repeat : ImGuiInputFlags_None)) continue;
        if (hk.chord == ImGuiKey_Escape && hk.scope == KS_LISTING && find_ui_close()) continue;      // before going back
        run_command(hk.cmd);
    }
    // Mouse back / forward buttons (Win32 XBUTTON1 / XBUTTON2).
    if (ImGui::IsMouseClicked(3)) ui_navigate_back();
    if (ImGui::IsMouseClicked(4)) ui_navigate_forward();
}

static void menu_item(const char* label, u8 cmd, bool enabled = true, bool checked = false) {
    char keys[64];
    if (ImGui::MenuItem(label, cmd_keys(cmd, keys, sizeof(keys)), checked, enabled)) run_command(cmd);
}

// ---- menu, file tabs, status bar -------------------------------------------------------------------

static void draw_menu(bool* quit) {
    if (!ImGui::BeginMainMenuBar()) return;
    const Session* s = ui_ses();
    const bool loaded = s && s->loaded, ready = s && s->an;
    const Nav* nv = ui_nav();
    if (ImGui::BeginMenu("File")) {
        menu_item("Open...", CMD_OPEN);
        if (ImGui::BeginMenu("Recent", g_settings.recent_count > 0)) {
            for (u32 i = 0; i < g_settings.recent_count; ++i) {
                ImGui::PushID((int)i);
                if (ImGui::MenuItem(g_settings.recent[i])) {
                    wchar_t path[1024];
                    wide_from_utf8(path, 1024, g_settings.recent[i]);
                    views_open(path);
                    ImGui::PopID();
                    break;      // the list may have been reordered
                }
                ImGui::PopID();
            }
            ImGui::Separator();
            if (ImGui::MenuItem("Clear recent files")) settings_clear_recent();
            ImGui::EndMenu();
        }
        const bool has_patch_out = loaded && (s->db.vcs.output_path[0] != 0 || s->db.vcs.changes.count > 0);
        menu_item(has_patch_out ? "Save (database & patched binary)" : "Save database", CMD_SAVE, loaded);
        if (ImGui::MenuItem("Keep databases in the user folder", nullptr, &g_settings.central_store)) {
            store_set_central(g_settings.central_store);
            settings_dirty();
        }
        ImGui::SetItemTooltip("On: new databases go to %%LOCALAPPDATA%%\\peregrine\\db and analysis caches to %%TEMP%%\\peregrine.\n"
                              "Off: next to the binary. Existing databases are used where they are.");
        menu_item("Reload", CMD_RELOAD, loaded);
        menu_item("Diff with...", CMD_DIFF, loaded);
        ImGui::Separator();
        if (ImGui::MenuItem("Open as...")) s_file_dialog = FD_OPEN_AS;
        if (ImGui::MenuItem("Import symbols...", nullptr, false, ready)) s_file_dialog = FD_IMPORT_SYMBOLS;
        if (ImGui::BeginMenu("Export", ready)) {
            if (ImGui::MenuItem("Listing text...")) s_file_dialog = FD_EXPORT_LISTING;
            if (ImGui::MenuItem("Project JSON...")) s_file_dialog = FD_EXPORT_JSON;
            if (ImGui::MenuItem("BinExport2 (BinDiff)...")) s_file_dialog = FD_EXPORT_BINEXPORT;
            if (ImGui::MenuItem("Patched file...", nullptr, false,
                                s->db.tables[UT_PATCH].count > 0 || s->db.vcs.changes.count > 0))
                s_file_dialog = FD_EXPORT_PATCHED;
            ImGui::EndMenu();
        }
        menu_item("Close", CMD_CLOSE, g_ui.doc_count > 0);
        menu_item("Next file", CMD_NEXT_FILE, g_ui.doc_count > 1);
        menu_item("Previous file", CMD_PREV_FILE, g_ui.doc_count > 1);
        ImGui::Separator();
        menu_item("Settings...", CMD_SETTINGS);
        ImGui::Separator();
        if (ImGui::MenuItem("Exit", "Alt+F4")) *quit = true;
        ImGui::EndMenu();
    }
    if (ImGui::BeginMenu("Navigate")) {
        menu_item("Go to...", CMD_GOTO, ready);
        menu_item("Back", CMD_BACK, nv && nv->back_count > 0);
        menu_item("Forward", CMD_FORWARD, nv && nv->fwd_count > 0);
        menu_item("Entry point", CMD_ENTRY, loaded && s->prog.img.entry != RVA_NONE);
        ImGui::Separator();
        if (ImGui::MenuItem("Previous function", "Ctrl+Up", false, ready)) listing_view_command(CMD_PREV_FUNC);
        if (ImGui::MenuItem("Next function", "Ctrl+Down", false, ready)) listing_view_command(CMD_NEXT_FUNC);
        ImGui::Separator();
        menu_item("Copy cursor address", CMD_COPY_ADDRESS, loaded);
        ImGui::EndMenu();
    }
    if (ImGui::BeginMenu("Edit")) {
        menu_item("Undo", CMD_UNDO, ready && s->db.undo_pos > 0);
        menu_item("Redo", CMD_REDO, ready && s->db.undo_pos < s->db.ops.count);
        ImGui::Separator();
        menu_item("Rename...", CMD_RENAME, ready);
        menu_item("Comment...", CMD_COMMENT, ready);
        menu_item("Comment above...", CMD_COMMENT_PRE, ready);
        menu_item("Bookmark...", CMD_BOOKMARK, ready);
        ImGui::Separator();
        menu_item("Edit function (C)...", CMD_EDIT_FUNC, ready);
        menu_item("Assemble...", CMD_ASSEMBLE, ready);
        menu_item("NOP out", CMD_PATCH_NOP, ready);
        if (ImGui::MenuItem("Invert branch", nullptr, false, ready)) patch_ui_quick(QP_INVERT);
        if (ImGui::MenuItem("Always jump", nullptr, false, ready)) patch_ui_quick(QP_ALWAYS);
        if (ImGui::MenuItem("Never jump", nullptr, false, ready)) patch_ui_quick(QP_NEVER);
        menu_item("Revert patch", CMD_REVERT_PATCH, ready);
        menu_item("Set type...", CMD_SET_TYPE, ready);
        menu_item("Array...", CMD_MAKE_ARRAY, ready);
        menu_item("Enum / constant...", CMD_EQUATE, ready);
        ImGui::Separator();
        menu_item("Search bytes...", CMD_SEARCH_BYTES, ready);
        menu_item("Search text...", CMD_SEARCH_TEXT, ready);
        menu_item("Search immediate...", CMD_SEARCH_IMM, ready);
        menu_item("Next result", CMD_SEARCH_NEXT, ready);
        menu_item("Previous result", CMD_SEARCH_PREV, ready);
        ImGui::Separator();
        menu_item("Command palette...", CMD_PALETTE);
        menu_item("Copy cursor address", CMD_COPY_ADDRESS, loaded);
        ImGui::EndMenu();
    }
    if (ImGui::BeginMenu("View")) {
        static const u8 panel_cmds[][2] = {
            { PANEL_LISTING, CMD_SHOW_LISTING }, { PANEL_CLASSES, CMD_SHOW_FUNCTIONS }, { PANEL_FUNCTIONS, CMD_SHOW_FUNCTIONS },
            { PANEL_STRINGS, CMD_SHOW_STRINGS }, { PANEL_XREFS, CMD_SHOW_XREFS }, { PANEL_IMPORTS, CMD_SHOW_IMPORTS },
            { PANEL_EXPORTS, CMD_SHOW_EXPORTS }, { PANEL_SEGMENTS, CMD_SHOW_SEGMENTS }, { PANEL_SUMMARY, CMD_SHOW_SUMMARY },
            { PANEL_HEX, CMD_SHOW_HEX }, { PANEL_GRAPH, CMD_SHOW_GRAPH }, { PANEL_CALLS, CMD_SHOW_CALLS },
            { PANEL_BOOKMARKS, CMD_SHOW_BOOKMARKS }, { PANEL_SYMBOLS, CMD_SHOW_SYMBOLS }, { PANEL_DECOMP, CMD_SHOW_DECOMP },
            { PANEL_IL, CMD_SHOW_IL }, { PANEL_TYPES, CMD_SHOW_TYPES }, { PANEL_FRAME, CMD_SHOW_FRAME }, { PANEL_PROJECT, CMD_SHOW_PROJECT },
            { PANEL_MEMBERS, CMD_SHOW_MEMBERS }, { PANEL_MANIFEST, CMD_SHOW_MANIFEST }, { PANEL_METADATA, CMD_SHOW_METADATA },
            { PANEL_CHANGES, CMD_SHOW_CHANGES },
        };
        const ViewLangInfo* li = s && s->loaded ? view_lang_info(view_lang_program(&s->prog)) : view_lang_info(VLANG_NATIVE);
        for (const auto& pc : panel_cmds) {
            if (!ui_panel_available(pc[0])) continue;
            if (pc[0] == PANEL_DECOMP && s && s->loaded) {
                char dlabel[48];
                snprintf(dlabel, sizeof(dlabel), "Decompiler (%s)", li->decomp_name ? li->decomp_name : "Python");
                menu_item(dlabel, pc[1], true, *ui_panel_open(pc[0]));
            } else {
                menu_item(panel_name(pc[0]), pc[1], true, *ui_panel_open(pc[0]));     // ✓ = open
            }
        }
        static const u8 extra[] = { PANEL_SEARCH, PANEL_MEMMAP };
        for (u8 p : extra)
            if (ui_panel_available(p) && ImGui::MenuItem(panel_name(p), nullptr, *ui_panel_open(p))) ui_focus_panel(p);

        menu_item("New listing view", CMD_NEW_LISTING, !g_ui.listing_open[MAX_LISTINGS - 1]);
        ImGui::Separator();
        menu_item("Opcode bytes", CMD_TOGGLE_BYTES, true, g_ui.show_bytes);
        menu_item("Region backgrounds", CMD_TOGGLE_REGIONS, true, g_ui.region_colors);
        {
            char clabel[48];
            snprintf(clabel, sizeof(clabel), "Listing as %s", li->decomp_name ? li->decomp_name : "C");
            menu_item(clabel, CMD_LISTING_C, ui_nav() != nullptr && li->has_decomp, ui_nav() && ui_nav()->c_mode && li->has_decomp);
        }
        menu_item("Zoom in", CMD_ZOOM_IN);
        menu_item("Zoom out", CMD_ZOOM_OUT);
        menu_item("Reset zoom", CMD_ZOOM_RESET);
        ImGui::Separator();
        menu_item("Reset layout", CMD_RESET_LAYOUT);
        ImGui::EndMenu();
    }
    emu_ui_menu();
    if (ImGui::BeginMenu("Help")) {
        menu_item("Keyboard shortcuts", CMD_HELP);
        if (ImGui::MenuItem("Check for updates...")) update_ui_check_manual();
        ImGui::Separator();
        if (ImGui::MenuItem("About")) s_show_about = true;
        ImGui::EndMenu();
    }
    ImGui::EndMainMenuBar();
}

// One tab per open file, under the menu bar (shown while any file is open; each tab has a close button).
static void draw_file_tabs() {
    if (!g_ui.doc_count) return;
    const f32 h = ImGui::GetFrameHeight() + ImGui::GetStyle().FramePadding.y;
    const ImGuiWindowFlags flags = ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoSavedSettings | ImGuiWindowFlags_NoScrollWithMouse;
    ImGui::PushStyleColor(ImGuiCol_WindowBg, g_pal.page);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(ImGui::GetStyle().WindowPadding.x, 2.0f));
    if (ImGui::BeginViewportSideBar("##files", ImGui::GetMainViewport(), ImGuiDir_Up, h, flags)) {
        if (ImGui::BeginTabBar("##filetabs", ImGuiTabBarFlags_Reorderable | ImGuiTabBarFlags_FittingPolicyShrink | ImGuiTabBarFlags_AutoSelectNewTabs)) {
            i32 close = -1;
            for (u32 i = 0; i < g_ui.doc_count; ++i) {
                Doc* d = g_ui.docs[i];
                char label[300];
                snprintf(label, sizeof(label), "%s%s%s###doc%u", d->name, d->ses->loaded && d->ses->db.dirty ? " *" : "",
                         session_busy(d->ses) ? " ..." : "", d->id);
                bool open = true;
                const ImGuiTabItemFlags tf = g_ui.select_tab && i == g_ui.cur ? ImGuiTabItemFlags_SetSelected : 0;
                if (ImGui::BeginTabItem(label, &open, tf)) {
                    if (!g_ui.select_tab && g_ui.cur != i) { g_ui.cur = i; s_title_dirty = true; }
                    ImGui::EndTabItem();
                }
                if (ImGui::IsItemHovered(ImGuiHoveredFlags_DelayNormal)) ImGui::SetTooltip("%s", d->ses->prog.path);
                if (!open) close = (i32)i;
            }
            g_ui.select_tab = false;
            ImGui::EndTabBar();
            if (close >= 0) close_doc((u32)close);
        }
    }
    ImGui::End();
    ImGui::PopStyleVar();
    ImGui::PopStyleColor();
}

void ui_begin_footer_tooltip(f32 min_w, f32* latched_w) {
    const ImGuiViewport* vp = ImGui::GetMainViewport();
    const f32 pad = 8.0f * theme_scale();
    const f32 bar_top = ImGui::GetWindowPos().y;
    const f32 w = (latched_w && *latched_w > min_w) ? *latched_w : min_w;
    const f32 max_w = vp->WorkSize.x > pad * 2.0f ? vp->WorkSize.x - pad * 2.0f : min_w;
    ImGui::SetNextWindowPos(ImVec2(vp->WorkPos.x + vp->WorkSize.x - pad, bar_top - 4.0f),
                            ImGuiCond_Always, ImVec2(1.0f, 1.0f));
    ImGui::SetNextWindowSizeConstraints(ImVec2(w < max_w ? w : max_w, 0.0f), ImVec2(max_w, FLT_MAX));
    ImGui::BeginTooltip();
}

void ui_end_footer_tooltip(f32* latched_w) {
    if (latched_w) {
        const f32 cur_w = ImGui::GetWindowSize().x;
        if (cur_w > *latched_w) *latched_w = cur_w;
    }
    ImGui::EndTooltip();
}

// Progress bar drawn centered in the status bar without shifting ImGui's line baseline (which would push
// subsequent SameLine() text downward).
static void draw_status_bar_progress(f32 frac, f32 bar_w, f32 bar_h, f32 row_h, f32 win_top_y) {
    if (frac < 0.0f) frac = 0.0f;
    if (frac > 1.0f) frac = 1.0f;
    const ImVec2 pos = ImGui::GetCursorScreenPos();
    ImGui::Dummy(ImVec2(bar_w, ImGui::GetTextLineHeight()));
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const f32 y0 = win_top_y + floorf((row_h - bar_h) * 0.5f);
    const f32 r = 2.0f * theme_scale();
    dl->AddRectFilled(ImVec2(pos.x, y0), ImVec2(pos.x + bar_w, y0 + bar_h),
                      ImGui::GetColorU32(g_pal.container_highest), r);
    if (frac > 0.0f) {
        const f32 fw = floorf(bar_w * frac);
        if (fw >= 1.0f)
            dl->AddRectFilled(ImVec2(pos.x, y0), ImVec2(pos.x + fw, y0 + bar_h),
                              ImGui::GetColorU32(g_pal.primary), r);
    }
}

static f32 s_dc_tip_w;

static void fmt_duration(f64 sec, char* buf, u32 cap) {
    if (sec < 0.0) sec = 0.0;
    if (sec < 0.00995) snprintf(buf, cap, "%.1f ms", sec * 1000.0);
    else if (sec < 0.9995) snprintf(buf, cap, "%.0f ms", sec * 1000.0);
    else if (sec < 9.995) snprintf(buf, cap, "%.2f s", sec);
    else if (sec < 59.95) snprintf(buf, cap, "%.1f s", sec);
    else if (sec < 3599.5) {
        const u32 s = (u32)(sec + 0.5);
        snprintf(buf, cap, "%um %us", s / 60u, s % 60u);
    } else {
        const u32 s = (u32)(sec + 0.5);
        snprintf(buf, cap, "%uh %um %us", s / 3600u, (s / 60u) % 60u, s % 60u);
    }
}

static void draw_status_bar() {
    const f32 h = ImGui::GetFrameHeight();
    const ImGuiWindowFlags flags = ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoSavedSettings | ImGuiWindowFlags_MenuBar;
    if (ImGui::BeginViewportSideBar("##status", ImGui::GetMainViewport(), ImGuiDir_Down, h, flags)) {
        if (ImGui::BeginMenuBar()) {
            const ImGuiStyle& st = ImGui::GetStyle();
            const f32 fs = ImGui::GetFontSize();
            const f32 base_y = ImGui::GetCursorPosY();
            const ImVec2 win_pos = ImGui::GetWindowPos();
            const f32 win_w = ImGui::GetWindowWidth();
            const Session* s = ui_ses();

            // Precompute right-hand group width so left-hand text clips cleanly before it and the RAM slider
            // always keeps comfortable padding from the right edge of the window.
            const DcPoolStatus ds = s && s->an ? decomp_pool_status(s) : DcPoolStatus{};
            const u32 dc_done = ds.done + ds.failed;
            const bool show_dc = s && s->an && !session_is_preview(s) && !session_busy(s) && ds.total > 0 && dc_done < ds.total && !ds.full;
            const bool show_dc_done = !show_dc && s && s->an && !session_is_preview(s) && !session_busy(s) && dc_done > 0;
            const bool show_zoom = g_ui.zoom != 1.0f;
            const f32 gap = fs * 1.5f;
            const f32 bar_w = floorf(fs * 7.5f), dc_bar_h = floorf(fs * 0.50f);
            char dc_txt[128] = "", zoom_txt[32] = "";
            char dc_wall[32] = "", dc_cpu[32] = "";
            const f32 right_pad = st.WindowPadding.x > 8.0f * theme_scale() ? st.WindowPadding.x : 8.0f * theme_scale();
            f32 right_w = settings_ui_footer_ram_width();
            if (show_zoom) {
                snprintf(zoom_txt, sizeof(zoom_txt), "Zoom %d%%", (int)(g_ui.zoom * 100.0f + 0.5f));
                right_w += ImGui::CalcTextSize(zoom_txt).x + gap;
            }
            if (show_dc) {
                snprintf(dc_txt, sizeof(dc_txt), "Decompiling %u / %u", dc_done, ds.total);
                right_w += ImGui::CalcTextSize(dc_txt).x + st.ItemSpacing.x + bar_w + gap;
            } else if (show_dc_done) {
                fmt_duration(ds.wall_sec, dc_wall, sizeof(dc_wall));
                fmt_duration(ds.cpu_sec, dc_cpu, sizeof(dc_cpu));
                if (ds.done == ds.total)
                    snprintf(dc_txt, sizeof(dc_txt), "Decompiled %u function%s in %s (%s CPU)",
                             ds.done, ds.done == 1 ? "" : "s", dc_wall, dc_cpu);
                else
                    snprintf(dc_txt, sizeof(dc_txt), "Decompiled %u / %u function%s in %s (%s CPU)",
                             ds.done, ds.total, ds.total == 1 ? "" : "s", dc_wall, dc_cpu);
                right_w += ImGui::CalcTextSize(dc_txt).x + gap;
            }
            const f32 right_x = win_w - right_pad - right_w;
            const f32 left_clip_x = win_pos.x + (right_x > fs ? right_x - fs : 0.0f);

            ImGui::PushClipRect(win_pos, ImVec2(left_clip_x, win_pos.y + h), true);
            if (s && session_busy(s)) {
                const AnalysisProgress& pr = s->progress;
                const f32 bar_h = floorf(fs * 0.45f);
                ImGui::SetCursorPosY(base_y);
                draw_status_bar_progress(session_progress(s), fs * 8.0f, bar_h, h, win_pos.y);
                ImGui::SameLine();
                ImGui::SetCursorPosY(base_y);
                ImGui::Text("%s: %s (round %u, %u instructions)  %.1f s",
                            session_is_preview(s) ? "Preview — analyzing" : "Analyzing",
                            session_phase(s), pr.round.load(), pr.insns.load(), timer_now() - s->started);
            } else if (s && s->loaded) {
                char name[256];
                const Nav* nv = ui_nav();
                const Segment* seg = image_segment_at(&s->prog.img, nv->cursor);
                const u32 f = s->an ? an_func_containing(s->an, nv->cursor) : NONE;
                ImGui::SetCursorPosY(base_y);
                ImGui::Text("%0*llX  %s  %s", s->lix ? (int)s->lix->addr_digits : 16, (unsigned long long)ui_va(nv->cursor), seg ? seg_display_name(seg) : "",
                            f != NONE ? db_func_name(&s->db, s->an, f, name, sizeof(name)) : "");
                if (s->an) {
                    ImGui::SameLine(0.0f, fs * 2.0f);
                    ImGui::SetCursorPosY(base_y);
                    ImGui::TextDisabled("%u functions, analysed in %.0f ms", s->an->func_count, s->analysis_ms);
                }
            } else {
                ImGui::SetCursorPosY(base_y);
                ImGui::TextDisabled("Ready");
            }
            if (s && s->loaded && s->db.vcs.changes.count > 0) {
                ImGui::SameLine(0.0f, fs * 1.5f);
                ImGui::SetCursorPosY(base_y);
                ImGui::TextColored(s->db.vcs.binary_dirty ? g_pal.warn : g_pal.primary, "Changes: %u%s",
                                   s->db.vcs.changes.count, s->db.vcs.binary_dirty ? "*" : "");
                if (ImGui::IsItemHovered()) {
                    ImGui::SetMouseCursor(ImGuiMouseCursor_Hand);
                    ImGui::SetTooltip(s->db.vcs.binary_dirty
                                          ? "Unwritten patch changes (click to open Changes, Ctrl+S to save patched binary)"
                                          : "Patch changes saved (click to open Changes)");
                }
                if (ImGui::IsItemClicked()) ui_focus_panel(PANEL_CHANGES);
            }
            if (const char* msg = ui_status_text(); msg[0]) {
                ImGui::SameLine(0.0f, fs * 2.0f);
                ImGui::SetCursorPosY(base_y);
                ImGui::TextColored(g_pal.primary, "%s", msg);
            }
            update_ui_draw_status(base_y);
            if (mcp_host_clients()) {
                ImGui::SameLine(0.0f, fs * 2.0f);
                ImGui::SetCursorPosY(base_y);
                ImGui::TextDisabled("MCP: %u agent%s", mcp_host_clients(), mcp_host_clients() == 1 ? "" : "s");
            }
            u32 others = 0;
            for (u32 i = 0; i < g_ui.doc_count; ++i) others += i != g_ui.cur && session_busy(g_ui.docs[i]->ses);
            if (others) {
                ImGui::SameLine(0.0f, fs * 2.0f);
                ImGui::SetCursorPosY(base_y);
                ImGui::TextDisabled("(%u more file%s analysing)", others, others == 1 ? "" : "s");
            }
            ImGui::PopClipRect();

            {
                const f32 x = right_x > 0.0f ? right_x : 0.0f;
                ImGui::SameLine();
                ImGui::SetCursorPosX(x);
                bool dc_hov = false;
                if (show_dc || show_dc_done) {
                    ImGui::SetCursorPosY(base_y);
                    ImGui::TextDisabled("%s", dc_txt);
                    dc_hov = ImGui::IsItemHovered();
                    if (show_dc) {
                        ImGui::SameLine();
                        ImGui::SetCursorPosY(base_y);
                        draw_status_bar_progress((f32)dc_done / (f32)ds.total, bar_w, dc_bar_h, h, win_pos.y);
                        dc_hov = dc_hov || ImGui::IsItemHovered();
                    }
                    if (dc_hov) {
                        ui_begin_footer_tooltip(floorf(fs * 28.0f), &s_dc_tip_w);
                        char note[64] = "";
                        if (ds.failed && ds.full) snprintf(note, sizeof(note), " (%u failed, RAM limit)", ds.failed);
                        else if (ds.failed) snprintf(note, sizeof(note), " (%u failed)", ds.failed);
                        else if (ds.full) snprintf(note, sizeof(note), " (RAM limit)");
                        ImGui::Text("%u / %u functions decompiled%s", ds.done, ds.total, note);
                        if (ds.wall_sec > 0.0 || ds.cpu_sec > 0.0) {
                            if (!dc_wall[0]) {
                                fmt_duration(ds.wall_sec, dc_wall, sizeof(dc_wall));
                                fmt_duration(ds.cpu_sec, dc_cpu, sizeof(dc_cpu));
                            }
                            ImGui::Text("Time: %s total, %s CPU", dc_wall, dc_cpu);
                        }
                        if (show_dc || ds.active_workers > 0) {
                            ImGui::Text("Mode: %s (%u / %u worker%s)",
                                        ds.max_speed ? "max speed" : "background (low priority)",
                                        ds.active_workers, ds.worker_limit, ds.worker_limit == 1 ? "" : "s");
                        }
                        if (ds.text_raw_bytes > ds.text_bytes && ds.text_bytes > 0) {
                            ImGui::Text("Cache: %.1f / %.0f MB C (%.1f MB raw, %.1fx), %.1f / %.0f MB tokens",
                                        (f64)ds.text_bytes / (1024.0 * 1024.0), (f64)ds.text_budget / (1024.0 * 1024.0),
                                        (f64)ds.text_raw_bytes / (1024.0 * 1024.0), (f64)ds.text_raw_bytes / (f64)ds.text_bytes,
                                        (f64)ds.out_bytes / (1024.0 * 1024.0), (f64)ds.out_budget / (1024.0 * 1024.0));
                        } else {
                            ImGui::Text("Cache: %.1f / %.0f MB C, %.1f / %.0f MB tokens",
                                        (f64)ds.text_bytes / (1024.0 * 1024.0), (f64)ds.text_budget / (1024.0 * 1024.0),
                                        (f64)ds.out_bytes / (1024.0 * 1024.0), (f64)ds.out_budget / (1024.0 * 1024.0));
                        }
                        ui_end_footer_tooltip(&s_dc_tip_w);
                    }
                    ImGui::SameLine(0.0f, gap);
                }
                if (!dc_hov) s_dc_tip_w = 0.0f;
                if (show_zoom) {
                    ImGui::SetCursorPosY(base_y);
                    ImGui::TextDisabled("%s", zoom_txt);
                    ImGui::SameLine(0.0f, gap);
                }
                settings_ui_draw_footer_ram(base_y, h);
            }
            ImGui::EndMenuBar();
        }
    }
    ImGui::End();
}

// F1: every hotkey from the table, grouped, plus the mouse bindings (the full list; README.md has only the main keys).
static void draw_help() {
    if (!s_show_help) return;
    ImGui::SetNextWindowSize(ImVec2(ImGui::GetFontSize() * 48.0f, ImGui::GetFontSize() * 40.0f), ImGuiCond_FirstUseEver);
    if (ImGui::Begin("Keyboard shortcuts", &s_show_help, ImGuiWindowFlags_NoDocking)) {
        if (ImGui::IsKeyPressed(ImGuiKey_Escape) && ImGui::IsWindowFocused()) s_show_help = false;
        const ImVec4 title = ImGui::ColorConvertU32ToFloat4(g_syn.func);
        if (ImGui::BeginTable("##keys", 3, ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_SizingFixedFit)) {
            ImGui::TableSetupScrollFreeze(0, 1);
            ImGui::TableSetupColumn("Keys");
            ImGui::TableSetupColumn("Action", ImGuiTableColumnFlags_WidthStretch);
            ImGui::TableSetupColumn("Where");
            theme_table_headers();
            char chord[64];
            for (u8 g = 0; g < GROUP_COUNT; ++g) {
                ImGui::TableNextRow();
                ImGui::TableNextColumn();
                ImGui::TextColored(title, "%s", group_name(g));
                u8 last_cmd = 0xFF;
                for (u32 i = 0; i < g_hotkey_count; ++i) {
                    const Hotkey& hk = g_hotkeys[i];
                    if (g_ui_cmds[hk.cmd].group != g) continue;
                    ImGui::TableNextRow();
                    ImGui::TableNextColumn();
                    ImGui::PushFont(ui_mono(), 0.0f);
                    ImGui::TextUnformatted(chord_name(hk.chord, chord, sizeof(chord)));
                    ImGui::PopFont();
                    ImGui::TableNextColumn();
                    if (hk.cmd != last_cmd) ImGui::TextUnformatted(g_ui_cmds[hk.cmd].name);
                    ImGui::TableNextColumn();
                    ImGui::TextDisabled("%s", scope_name(hk.scope));
                    last_cmd = hk.cmd;
                }
            }
            static const char* const mouse[][3] = {
                { "Click", "Listing: put the cursor on the line, highlight every use of the token", "listing" },
                { "Drag, Shift+click", "Select text (Ctrl+C copies it)", "listing, decompiler" },
                { "Double-click", "Follow the token's / instruction's target; lists: open the row", "listing, lists" },
                { "Hover", "Preview the target of a name or address", "listing, lists" },
                { "Click", "Go to the function / export / segment / reference", "lists" },
                { "Click / drag", "Overview bar: go to that part of the file", "listing" },
                { "Click", "Move the cursor to the byte", "hex" },
                { "Back button", "Back", "anywhere" },
                { "Forward button", "Forward", "anywhere" },
                { "Ctrl+Wheel", "Zoom", "anywhere" },
                { "Shift+Wheel", "Scroll sideways", "listing" },
                { "Ctrl+Tab", "Switch panels", "anywhere" },
                { "Drag, Wheel", "Pan / scroll (Shift+Wheel: sideways)", "graphs" },
                { "Ctrl+Wheel", "Zoom at the mouse", "graphs" },
                { "Click, double-click", "Move the cursor to the line / follow its target (call graph: go to)", "graphs" },
                { "Drop files", "Open them (one tab each)", "anywhere" },
                { "Right-click", "Edit / patch menu of the line (rename, comment, assemble, NOP, branches, revert)", "listing" },
                { "Type hex digits", "Patch the byte at the cursor (two digits each)", "hex" },
                { "Double-click", "Open the member in a new tab (folders: open / close)", "Members" },
                { "Right-click", "Open, open as, extract, extract all, copy the member path", "Members" },
                { "Click a header", "Sort by the column (again: descending, then file order)", "Metadata" },
                { "Double-click", "Go to the row's address", "Metadata" },
            };
            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            ImGui::TextColored(title, "Mouse & other");
            for (const auto& m : mouse) {
                ImGui::TableNextRow();
                ImGui::TableNextColumn();
                ImGui::PushFont(ui_mono(), 0.0f);
                ImGui::TextUnformatted(m[0]);
                ImGui::PopFont();
                ImGui::TableNextColumn();
                ImGui::TextUnformatted(m[1]);
                ImGui::TableNextColumn();
                ImGui::TextDisabled("%s", m[2]);
            }
            ImGui::EndTable();
        }
    }
    ImGui::End();
}

static void draw_about() {
    if (s_show_about) {
        ImGui::OpenPopup("About Peregrine");
        s_show_about = false;
    }
    if (!ImGui::BeginPopupModal("About Peregrine", nullptr, ImGuiWindowFlags_AlwaysAutoResize)) return;
    ImGui::Text("Peregrine %s - native reverse-engineering tool (x86 / x86-64)", PG_VERSION_STR);
    ImGui::TextDisabled("Zydis 4.1.1, Dear ImGui " IMGUI_VERSION " (docking), Inter 4.1");
    char keys[64];
    ImGui::TextDisabled("%s: keyboard shortcuts", cmd_keys(CMD_HELP, keys, sizeof(keys)));
    if (settings_path()[0]) ImGui::TextDisabled("Settings: %s", settings_path());
    if (theme_button("OK") || ImGui::IsKeyPressed(ImGuiKey_Escape) || ImGui::IsKeyPressed(ImGuiKey_Enter)) ImGui::CloseCurrentPopup();
    ImGui::EndPopup();
}

// Default layout: Summary over the lists on the left, the listing in the center, Xrefs and Hex under it.
static void build_layout(ImGuiID dock) {
    ImGui::DockBuilderRemoveNode(dock);
    ImGui::DockBuilderAddNode(dock, ImGuiDockNodeFlags_DockSpace);
    ImGui::DockBuilderSetNodeSize(dock, ImGui::GetMainViewport()->WorkSize);
    ImGuiID left = 0, center = 0, left_top = 0, left_bottom = 0, main = 0, bottom = 0, bottom_left = 0, bottom_right = 0;
    ImGui::DockBuilderSplitNode(dock, ImGuiDir_Left, 0.28f, &left, &center);
    ImGui::DockBuilderSplitNode(left, ImGuiDir_Up, 0.35f, &left_top, &left_bottom);
    ImGui::DockBuilderSplitNode(center, ImGuiDir_Down, 0.28f, &bottom, &main);
    ImGui::DockBuilderSplitNode(bottom, ImGuiDir_Left, 0.42f, &bottom_left, &bottom_right);
    ImGui::DockBuilderDockWindow(panel_name(PANEL_SUMMARY), left_top);
    ImGui::DockBuilderDockWindow(panel_name(PANEL_SEGMENTS), left_top);
    ImGui::DockBuilderDockWindow(panel_name(PANEL_MEMBERS), left_top);
    ImGui::DockBuilderDockWindow(panel_name(PANEL_MEMMAP), left_top);
    ImGui::DockBuilderDockWindow(panel_name(PANEL_MANIFEST), left_top);
    ImGui::DockBuilderDockWindow(panel_name(PANEL_CLASSES), left_bottom);
    ImGui::DockBuilderDockWindow(panel_name(PANEL_FUNCTIONS), left_bottom);
    ImGui::DockBuilderDockWindow(panel_name(PANEL_SYMBOLS), left_bottom);
    ImGui::DockBuilderDockWindow(panel_name(PANEL_STRINGS), left_bottom);
    ImGui::DockBuilderDockWindow(panel_name(PANEL_IMPORTS), left_bottom);
    ImGui::DockBuilderDockWindow(panel_name(PANEL_EXPORTS), left_bottom);
    for (u32 i = 0; i < MAX_LISTINGS; ++i) ImGui::DockBuilderDockWindow(panel_name((u8)(PANEL_LISTING + i)), main);
    ImGui::DockBuilderDockWindow(panel_name(PANEL_GRAPH), main);          // M5: unified Graph tab next to Listing
    ImGui::DockBuilderDockWindow(panel_name(PANEL_DECOMP), main);
    ImGui::DockBuilderDockWindow(panel_name(PANEL_IL), main);
    ImGui::DockBuilderDockWindow(panel_name(PANEL_METADATA), main);
    ImGui::DockBuilderDockWindow(panel_name(PANEL_CEDIT), main);
    ImGui::DockBuilderDockWindow(panel_name(PANEL_TYPES), left_top);
    ImGui::DockBuilderDockWindow(panel_name(PANEL_FRAME), bottom_right);
    ImGui::DockBuilderDockWindow(panel_name(PANEL_PROJECT), left_bottom);
    ImGui::DockBuilderDockWindow(panel_name(PANEL_XREFS), bottom_left);
    ImGui::DockBuilderDockWindow(panel_name(PANEL_CALLS), bottom_left);
    ImGui::DockBuilderDockWindow(panel_name(PANEL_BOOKMARKS), bottom_left);
    ImGui::DockBuilderDockWindow(panel_name(PANEL_SEARCH), bottom_left);
    ImGui::DockBuilderDockWindow(panel_name(PANEL_CHANGES), bottom_left);
    ImGui::DockBuilderDockWindow(panel_name(PANEL_HEX), bottom_right);
    ImGui::DockBuilderFinish(dock);
    emu_ui_layout_reset();
    for (u32 i = 1; i < MAX_LISTINGS; ++i) g_ui.listing_open[i] = false;
}

// ---- dev: scripted input (--keys / --state-out / --exit) --------------------------------------------
// Feeds key chords and mouse events into ImGui one at a time once the analysis is ready, so the GUI can be tested
// without a real keyboard (posted window messages can't carry modifier state).
namespace {
struct Script {
    char tokens[160][260];
    u32 count, next;
    int held;                   // chord pressed last frame, released this frame
    bool mouse_held;
    u32 clicks_left;            // remaining clicks of a "dclick"
    u32 wait;
    bool wait_find;             // until the find bar's search is done
    FILE* out;
    bool active, exit_when_done;
    wchar_t shot[1024];
};
}  // namespace
static Script s_script;

static void script_close_out() {
    if (s_script.out) {
        fclose(s_script.out);
        s_script.out = nullptr;
    }
}

void views_script(const char* keys, const char* state_out, bool exit_when_done) {
    s_script = {};
    for (const char* p = keys; *p && s_script.count < ARRAY_COUNT(s_script.tokens);) {
        while (*p == ' ') ++p;
        u32 n = 0;
        while (*p && *p != ' ' && n + 1 < sizeof(s_script.tokens[0])) s_script.tokens[s_script.count][n++] = *p++;
        if (n) ++s_script.count;
        while (*p && *p != ' ') ++p;
    }
    if (state_out) s_script.out = fopen(state_out, "w");
    s_script.exit_when_done = exit_when_done;
    s_script.active = true;
    s_script.wait = 3;          // let the layout settle
    g_ui.capture_copies = true; // for the rest of the session: never touch the user's clipboard
    g_ui.scripted = true;       // and never save databases on close
}

bool views_script_running() {
    return s_script.active;
}

const wchar_t* views_take_shot() {
    if (!s_script.shot[0]) return nullptr;
    static wchar_t path[1024];
    wcscpy_s(path, s_script.shot);
    s_script.shot[0] = 0;
    return path;
}

static void add_chord_event(int chord, bool down) {
    ImGuiIO& io = ImGui::GetIO();
    if (chord & ImGuiMod_Ctrl) io.AddKeyEvent(ImGuiMod_Ctrl, down);
    if (chord & ImGuiMod_Shift) io.AddKeyEvent(ImGuiMod_Shift, down);
    if (chord & ImGuiMod_Alt) io.AddKeyEvent(ImGuiMod_Alt, down);
    io.AddKeyEvent((ImGuiKey)(chord & ~ImGuiMod_Mask_), down);
}

static void script_state_line(u32 step) {
    if (!s_script.out) return;
    char name[256];
    const Doc* d = ui_doc();
    const Session* s = ui_ses();
    const Analysis* a = s ? s->an : nullptr;
    const Nav* nv = ui_nav();
    const Rva cursor = nv ? nv->cursor : 0;
    const u32 f = a ? an_func_containing(a, cursor) : NONE;
    ListingIndex* ix = s ? s->lix : nullptr;
    const u32 line = ix ? listing_line_of(ix, cursor) : NONE;
    u32 open_mask = 0;
    for (u32 i = 0; i < MAX_LISTINGS; ++i) open_mask |= g_ui.listing_open[i] ? 1u << i : 0;
    fprintf(s_script.out,
            "step=%u docs=%u doc=%u file=%s loaded=%d typing=%d cursor=0x%llX func=%s focus=%s listing=%u listings=%X line=%d "
            "top=%u lines=%u token=%d hl=\"%s\" hex_top=%u zoom=%.2f bytes=%d theme=%s help=%d goto=%d back=%u fwd=%u "
            "fn_sel=%u str_sel=%u xref_sel=%u fn_filter=\"%s\" copied=\"%s\" hover=\"%s\"\n",
            step, g_ui.doc_count, g_ui.cur, d ? d->name : "-", s && s->loaded, ImGui::GetIO().WantTextInput,
            (unsigned long long)ui_va(cursor), f != NONE ? db_func_name(&s->db, a, f, name, sizeof(name)) : "-",
            g_ui.focus < PANEL_COUNT ? panel_name(g_ui.focus) : "-", d ? d->active : 0, open_mask, line == NONE ? -1 : (int)line,
            nv ? nv->top : 0, ix ? ix->line_count : 0, nv ? nv->token : -1, nv ? nv->hl.text : "", d ? d->hex_top : 0, g_ui.zoom,
            g_ui.show_bytes, theme_id(theme_mode()), s_show_help, goto_ui_is_open(), nv ? nv->back_count : 0, nv ? nv->fwd_count : 0,
            d ? d->lists[PANEL_FUNCTIONS].sel : 0, d ? d->lists[PANEL_STRINGS].sel : 0, d ? d->lists[PANEL_XREFS].sel : 0,
            list_filter_text(PANEL_FUNCTIONS), g_ui.captured_copy, g_ui.hover);
    if (goto_ui_is_open()) fprintf(s_script.out, "  goto: matches=%u highlighted=\"%s\"\n", goto_ui_match_count(), goto_ui_selected_name());
    {
        char name[256];
        const char* un = s && s->an ? db_name_at(&s->db, s->an, cursor, name, sizeof(name)) : nullptr;
        const char* eol = s && s->loaded ? db_comment_at(&s->db, cursor, CMT_EOL) : nullptr;
        const char* pre = s && s->loaded ? db_comment_at(&s->db, cursor, CMT_PRE) : nullptr;
        fprintf(s_script.out, "  db: version=%u dirty=%d ops=%u undo=%u bookmarks=%u name=\"%s\" eol=\"%s\" pre=\"%s\" popup=%s "
                "status=\"%s\" pipe=%s mcp_requests=%u diff=%s\n",
                s && s->loaded ? s->db.version : 0, s && s->loaded && s->db.dirty, s && s->loaded ? s->db.ops.count : 0,
                s && s->loaded ? s->db.undo_pos : 0, s && s->loaded ? s->db.tables[UT_BOOKMARK].count : 0, un ? un : "",
                eol ? eol : "", pre ? pre : "", edit_ui_state(), ui_status_text(), host_ui_pipe()[0] ? host_ui_pipe() : "-",
                host_ui_requests(), diff_ui_state());
        fprintf(s_script.out, "  %s  %s  project: %s\n", decomp_ui_state(), decomp_options_state(), project_ui_state());
        fprintf(s_script.out, "  %s\n", decomp_pool_state());
        fprintf(s_script.out, "  c: %s\n", clisting_state(nv));
        fprintf(s_script.out, "  find: %s\n", find_ui_state());
        fprintf(s_script.out, "  emu: %s\n", emu_ui_state());
        fprintf(s_script.out, "  cedit: %s\n", crecompile_ui_state());
        // The cursor line's text and the next few (typed data fields, equates).
        fprintf(s_script.out, "  types: %s datatypes=%u equates=%u stackvars=%u expanded=%u\n", types_ui_state(),
                s && s->loaded ? s->db.tables[UT_DATATYPE].count : 0, s && s->loaded ? s->db.tables[UT_EQUATE].count : 0,
                s && s->loaded ? s->db.tables[UT_STACKVAR].count : 0, s ? s->expanded.count : 0);
        if (ix && line != NONE) {
            ListingFormat fmt = {};
            static LsLineText t;
            for (u32 k = 0; k < 4 && line + k < ix->line_count; ++k) {
                listing_format(ix, listing_line(ix, line + k), &fmt, &t);
                fprintf(s_script.out, "  | %s\n", t.text);
            }
        }
        fprintf(s_script.out, "  search: %s  load: %s  patches=%u segs=%u base=%llX\n", search_ui_state(), load_ui_state(),
                s && s->loaded ? s->db.tables[UT_PATCH].count : 0, s && s->loaded ? s->prog.img.seg_count : 0,
                s && s->loaded ? (unsigned long long)s->prog.img.base : 0ull);
    }
    char graph[512];                    // M5
    graph_view_state(graph, sizeof(graph));
    fprintf(s_script.out, "  %s\n", graph);
    fprintf(s_script.out, "  %s\n", mg_ui_state());
    const ImGuiContext& g = *GImGui;
    fprintf(s_script.out, "  mouse=%.0f,%.0f hovered_window=\"%s\" analysis_ms=%.1f index_ms=%.1f items=%u chunks=%u panels_ms_max=%.2f close_ms=%.2f\n", g.IO.MousePos.x,
            g.IO.MousePos.y, g.HoveredWindow ? g.HoveredWindow->Name : "-", s && s->gen ? s->gen->analysis_ms : 0.0,
            s && s->gen ? s->gen->index_ms : 0.0, ix ? ix->item_count : 0, ix ? ix->chunk_count : 0, s_panels_ms_max, s_close_ms);
    s_panels_ms_max = 0.0;
    s_close_ms = 0.0;
    fflush(s_script.out);
}

// Script payloads can't hold spaces (tokens split on them): "%20" stands for one.
static const char* script_text(const char* in) {
    static char buf[512];
    u32 n = 0;
    for (const char* p = in; *p && n + 1 < sizeof(buf); ++p) {
        if (p[0] == '%' && p[1] == '2' && p[2] == '0') { buf[n++] = ' '; p += 2; }
        else buf[n++] = *p;
    }
    buf[n] = 0;
    return buf;
}

static void script_frame(bool* quit) {
    Script& sc = s_script;
    if (!sc.active || views_busy() || emu_ui_running()) return;     // wait for the analyses and emulator runs
    for (u32 i = 0; i < g_ui.doc_count; ++i)
        if (g_ui.docs[i]->ses->loaded && !g_ui.docs[i]->ses->an) return;
    ImGuiIO& io = ImGui::GetIO();
    if (sc.held) {
        add_chord_event(sc.held, false);
        sc.held = 0;
        sc.wait = 1;
        return;
    }
    if (sc.mouse_held) {
        io.AddMouseButtonEvent(0, false);
        sc.mouse_held = false;
        if (sc.clicks_left) {
            --sc.clicks_left;
            io.AddMouseButtonEvent(0, true);
            sc.mouse_held = true;
        }
        sc.wait = 1;
        return;
    }
    if (sc.wait) { --sc.wait; return; }
    if (sc.wait_find && find_busy()) return;
    sc.wait_find = false;
    if (sc.next >= sc.count) {
        sc.active = false;
        if (sc.out) fclose(sc.out);
        sc.out = nullptr;
        if (sc.exit_when_done) *quit = true;
        return;
    }
    const char* tok = sc.tokens[sc.next++];
    if (tok[0] == '@') { script_state_line(sc.next); return; }
    if (!strcmp(tok, "wait")) { sc.wait = 10; return; }
    if (!strncmp(tok, "find-wait", 9)) { sc.wait_find = true; sc.wait = 2; return; }
    if (!strncmp(tok, "wait:", 5)) { sc.wait = (u32)atoi(tok + 5); return; }
    if (!strncmp(tok, "type:", 5)) { io.AddInputCharactersUTF8(script_text(tok + 5)); sc.wait = 1; return; }
    if (!strncmp(tok, "search:", 7)) {             // search:<mode letter>:<query>  (b t r i p n s)
        static const char modes[] = "btripns";
        const char* m = strchr(modes, tok[7]);
        if (m && tok[8] == ':') search_ui_run((u8)(m - modes), script_text(tok + 9));
        sc.wait = 2;
        return;
    }
    if (!strncmp(tok, "asm:", 4)) {                // asm:<instruction> at the cursor ("%20" = space)
        Nav* nv = ui_nav();
        if (nv) patch_ui_assemble_text(nv->cursor, script_text(tok + 4));
        sc.wait = 2;
        return;
    }
    if (!strncmp(tok, "file:", 5)) {               // file:<kind>:<path>, what a file dialog would pick
        static const char* const kinds[FD_COUNT] = { "", "diff", "openas", "listing", "json", "binexport", "patched", "symbols", "memmap", "project",
                                                     "extract", "extractall", "patchout", "compilerdir" };
        const char* colon = strchr(tok + 5, ':');
        for (u8 k = 1; colon && k < FD_COUNT; ++k)
            if (!strncmp(tok + 5, kinds[k], colon - (tok + 5)) && strlen(kinds[k]) == (size_t)(colon - (tok + 5))) {
                wchar_t path[1024];
                wide_from_utf8(path, 1024, colon + 1);
                views_file_chosen(k, path);
            }
        sc.wait = 2;
        return;
    }
    if (!strncmp(tok, "member:", 7)) {             // member:<path>: select it in the Members tree (levels expanded)
        if (!mg_members_reveal(script_text(tok + 7)) && sc.out) fprintf(sc.out, "member not found: %s\n", tok + 7);
        sc.wait = 2;
        return;
    }
    if (!strncmp(tok, "mdtable:", 8)) {            // mdtable:<name>: show that Metadata table
        if (!mg_metadata_select(script_text(tok + 8)) && sc.out) fprintf(sc.out, "no metadata table: %s\n", tok + 8);
        sc.wait = 2;
        return;
    }
    if (!strncmp(tok, "open:", 5)) {
        wchar_t path[1024];
        wide_from_utf8(path, 1024, tok + 5);
        views_open(path);
        sc.wait = 2;
        return;
    }
    if (!strncmp(tok, "mouse:", 6)) {
        f32 x = 0, y = 0;
        sscanf(tok + 6, "%f,%f", &x, &y);
        io.AddMousePosEvent(x, y);
        sc.wait = 1;
        return;
    }
    if (!strcmp(tok, "click") || !strcmp(tok, "dclick")) {
        io.AddMouseButtonEvent(0, true);
        sc.mouse_held = true;
        sc.clicks_left = tok[0] == 'd' ? 1 : 0;
        return;
    }
    if (!strcmp(tok, "rclick")) { io.AddMouseButtonEvent(1, true); io.AddMouseButtonEvent(1, false); sc.wait = 3; return; }
    if (!strcmp(tok, "mdown") || !strcmp(tok, "mup")) { io.AddMouseButtonEvent(0, tok[1] == 'd'); sc.wait = 1; return; }    // drags (M5)
    if (!strcmp(tok, "sdown") || !strcmp(tok, "sup")) { io.AddKeyEvent(ImGuiMod_Shift, tok[1] == 'd'); sc.wait = 1; return; }  // Shift+click
    if (!strncmp(tok, "wheel:", 6)) { io.AddMouseWheelEvent(0.0f, (f32)atof(tok + 6)); sc.wait = 1; return; }
    if (!strncmp(tok, "theme:", 6)) {
        ThemeMode t;
        if (theme_find(tok + 6, &t)) theme_set_mode(t);
        sc.wait = 2;
        return;
    }
    if (!strncmp(tok, "diff:", 5)) {
        wchar_t path[1024];
        wide_from_utf8(path, 1024, tok + 5);
        diff_ui_start(path);
        sc.wait = 2;
        return;
    }
    if (!strncmp(tok, "shot:", 5)) {
        wide_from_utf8(sc.shot, ARRAY_COUNT(sc.shot), tok + 5);
        sc.wait = 1;
        return;
    }
    const int chord = chord_parse(tok);
    if (!chord) {
        if (sc.out) fprintf(sc.out, "bad key token: %s\n", tok);
        return;
    }
    add_chord_event(chord, true);
    sc.held = chord;
}

// ---- frame -----------------------------------------------------------------------------------------

// M5 graphs: unified Graph (CFG / Calls / Refs) and Calls (caller / callee trees).
static void draw_graph_panels() {
    static const u8 panels[] = { PANEL_GRAPH, PANEL_CALLS };
    const Session* s = ui_ses();
    const Analysis* a = s ? s->an : nullptr;
    const u32 gen = s ? s->generation * 2654435761u + s->db.version : 0;      // renames re-layout the graphs
    Nav* nv = ui_nav();
    for (u8 p : panels) {
        GraphNav gn = { nv ? nv->cursor : RVA_NONE, RVA_NONE, RVA_NONE };
        const char* title = panel_name(p);
        if (!ui_panel_prepare(p)) continue;
        bool* open = ui_panel_open(p);
        const bool focused = p == PANEL_GRAPH ? graph_view_draw(title, open, a, gen, ui_mono(), &gn)
                                              : calltree_view_draw(title, open, a, gen, ui_mono(), &gn);
        if (focused) g_ui.focus_next = p;
        if (gn.jump != RVA_NONE) ui_navigate(gn.jump);
        else if (gn.select != RVA_NONE) ui_move_to(gn.select);
    }
}

void views_draw(bool* quit) {
    views_save_settings();                        // the ini is written periodically: keep it current
    ImGui::GetStyle().FontScaleMain = g_ui.zoom;       // applies from the next frame
    script_frame(quit);
    dispatch_hotkeys();
    draw_menu(quit);
    draw_file_tabs();
    draw_status_bar();
    // No window-menu button (the triangle left of each tab bar): tabs shrink, then scroll, when they don't fit.
    const ImGuiID dock = ImGui::DockSpaceOverViewport(0, ImGui::GetMainViewport(), (ImGuiDockNodeFlags)ImGuiDockNodeFlags_NoWindowMenuButton);
    s_dockspace = dock;
    const bool fresh_layout = !s_layout_built;
    if (fresh_layout) {
        build_layout(dock);
        s_layout_built = true;
    }
    // In a fresh layout the first window submitted to a dock node is its selected tab: Summary, Functions.
    g_ui.focus_next = PANEL_NONE;
    update_editor_focus_layout();
    // User edits (keys, palette, MCP jobs) changed the database: the listing's lines follow.
    for (u32 i = 0; i < g_ui.doc_count; ++i)       // memory map edits / patches -> image (and re-analysis)
        if (session_sync_image(g_ui.docs[i]->ses)) {
            for (u32 k = 0; k < MAX_LISTINGS; ++k) g_ui.docs[i]->nav[k].scroll = SCROLL_KEEP_VISIBLE;
            g_ui.docs[i]->hex_seen = RVA_NONE;
        }
    project_ui_sync();
    if (Session* cs = ui_ses())
        if (cs->lix && cs->lix->db_version != cs->db.version) listing_recount(cs->lix);
    {
        Session* cs = ui_ses();
        const Nav* cnv = ui_nav();
        decomp_pool_frame_begin(cs, cnv ? cnv->cursor : RVA_NONE);
    }
    const f64 t0 = timer_now();
    summary_view_draw();
    java_tree_view_draw();
    lists_draw();
    hex_view_draw();
    search_view_draw();
    symtree_view_draw();
    decomp_view_draw();
    il_view_draw();
    types_panel_draw();
    frame_view_draw();
    project_view_draw();
    members_view_draw();
    mg_manifest_view_draw();
    mg_metadata_view_draw();
    memmap_view_draw();
    changes_view_draw();
    crecompile_ui_draw();
    for (u32 i = 1; i < MAX_LISTINGS; ++i) listing_view_draw(i);
    static bool s_started;
    if (fresh_layout || !s_started) ImGui::SetNextWindowFocus();  // keyboard focus starts in the listing
    s_started = true;
    listing_view_draw(0);
    draw_graph_panels();
    emu_ui_draw();
    decomp_pool_frame_end();
    const f64 panels_ms = (timer_now() - t0) * 1000.0;
    if (panels_ms > s_panels_ms_max) s_panels_ms_max = panels_ms;
    Rva target = RVA_NONE;
    const Session* s = ui_ses();
    if (goto_ui_draw(s ? s->an : nullptr, s ? s->generation : 0, ui_mono(), &target, s && s->loaded ? (CmdCtx*)&s->ctx : nullptr))
        ui_navigate(target);
    edit_ui_draw();
    patch_ui_draw();
    types_ui_draw();
    load_ui_draw();
    diff_ui_draw();
    draw_help();
    draw_about();
    update_ui_draw(quit);
    settings_ui_draw();
    g_ui.focus = g_ui.focus_next;
    // A closed listing instance: the others follow the main one again.
    for (u32 i = 0; i < g_ui.doc_count; ++i)
        if (!g_ui.listing_open[g_ui.docs[i]->active]) g_ui.docs[i]->active = 0;

    if (s_error_popup) {
        ImGui::OpenPopup("Can't open file");
        s_error_popup = false;
    }
    if (ImGui::BeginPopupModal("Can't open file", nullptr, ImGuiWindowFlags_AlwaysAutoResize)) {
        ImGui::TextUnformatted(s_error);
        if (theme_button("OK") || ImGui::IsKeyPressed(ImGuiKey_Escape) || ImGui::IsKeyPressed(ImGuiKey_Enter)) ImGui::CloseCurrentPopup();
        ImGui::EndPopup();
    }
}
