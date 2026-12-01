#include "app/views.h"
#include "app/calltree_view.h"
#include "app/goto_ui.h"
#include "app/graph_canvas.h"
#include "app/graph_view.h"
#include "app/hotkeys.h"
#include "app/session.h"
#include "core/timer.h"
#include "core/vec.h"
#include "imgui.h"
#include "imgui_internal.h"
#include <stdio.h>
#include <string.h>

static ImFont* s_font_mono;
static char s_error[512];
static bool s_error_popup;
static bool s_open_dialog;
static bool s_title_dirty;
static bool s_layout_built;
static bool s_show_demo;
static bool s_show_help;
static bool s_show_about;
static f32 s_zoom = 1.0f;

// Docked panels. The focused one decides which hotkeys apply (hotkeys.h scopes).
enum Panel : u8 {
    PANEL_LISTING, PANEL_FUNCTIONS, PANEL_STRINGS, PANEL_XREFS, PANEL_IMPORTS, PANEL_EXPORTS, PANEL_SEGMENTS, PANEL_INFO,
    PANEL_GRAPH, PANEL_CALLGRAPH, PANEL_CALLS,      // M5 graphs (graph_view.cpp, calltree_view.cpp)
    PANEL_COUNT, PANEL_NONE = 0xFF
};
static const char* const PANEL_NAMES[PANEL_COUNT] = { "Listing", "Functions", "Strings", "Xrefs", "Imports", "Exports",
                                                      "Segments", "Info", "Graph", "Call graph", "Calls" };
static u8 s_focus = PANEL_NONE;         // focused panel during the last frame
static u8 s_focus_next = PANEL_NONE;    // collected while drawing this frame

static bool is_list(u8 p) { return p >= PANEL_FUNCTIONS && p <= PANEL_SEGMENTS; }

// Navigation: the cursor is an address (code or data). The listing shows it when it is code; the Xrefs panel
// always follows it. History holds addresses, so it survives generation changes.
static constexpr u32 HISTORY_MAX = 256;
enum ScrollMode : u8 { SCROLL_NONE, SCROLL_KEEP_VISIBLE, SCROLL_CENTER };
struct Nav {
    Rva cursor;
    u8 scroll;                  // bring the cursor into view in the listing this frame
    Rva back[HISTORY_MAX];
    u32 back_count;
    Rva fwd[HISTORY_MAX];
    u32 fwd_count;
    u32 page;                   // listing rows per page (measured while drawing)
};
static Nav s_nav;

// Keyboard selection of a list panel (row index into what the panel shows).
struct ListNav {
    u32 sel, count, page;
    bool scroll;                // bring the selection into view
    bool moved;                 // selection moved by keys: the panel reacts once (e.g. Strings selects the address)
    bool activate;              // Enter
    bool copy;                  // Ctrl+C
};
static ListNav s_lists[PANEL_COUNT];
static bool s_filter_focus[PANEL_COUNT];

// Filtered row lists, rebuilt when the generation or the filter text changes.
struct RowCache {
    u32 generation;
    char filter[256];
    bool valid;
    Vec<u32> rows;
};
static ImGuiTextFilter s_fn_filter, s_str_filter, s_imp_filter, s_exp_filter;
static RowCache s_fn_rows, s_str_rows;
static u32 s_synced_func = NONE;        // function the Functions selection was last synced to

static const ImVec4 COL_FUNC = ImVec4(1.0f, 0.82f, 0.45f, 1.0f);
static const ImVec4 COL_LABEL = ImVec4(0.55f, 0.85f, 0.55f, 1.0f);
static const ImVec4 COL_COMMENT = ImVec4(0.55f, 0.62f, 0.70f, 1.0f);
static const ImVec4 COL_STRING = ImVec4(0.85f, 0.65f, 0.95f, 1.0f);
static const ImVec4 COL_WARN = ImVec4(1.0f, 0.75f, 0.3f, 1.0f);

void views_set_fonts(ImFont* ui, ImFont* mono) {
    (void)ui;           // the default font
    s_font_mono = mono;
}

static u64 va(Rva rva) { return program_va(&g_ses.prog, rva); }

// Copy to the clipboard. During a dev key script the text goes to an internal buffer instead: a test must
// never read or overwrite the user's clipboard.
static bool s_capture_copies;
static char s_captured_copy[512];
static void copy_text(const char* text) {
    if (s_capture_copies) strncpy_s(s_captured_copy, text, _TRUNCATE);
    else ImGui::SetClipboardText(text);
}

static ImGuiTextFilter* panel_filter(u8 p) {
    switch (p) {
        case PANEL_FUNCTIONS: return &s_fn_filter;
        case PANEL_STRINGS: return &s_str_filter;
        case PANEL_IMPORTS: return &s_imp_filter;
        case PANEL_EXPORTS: return &s_exp_filter;
        default: return nullptr;
    }
}

// ---- navigation ------------------------------------------------------------------------------------

static void push_history(Rva* stack, u32* count, Rva rva) {
    if (*count == HISTORY_MAX) {
        memmove(stack, stack + 1, (HISTORY_MAX - 1) * sizeof(Rva));
        --*count;
    }
    stack[(*count)++] = rva;
}

// A jump: recorded in the history.
static void navigate(Rva rva) {
    if (!g_ses.loaded || rva == RVA_NONE) return;
    if (s_nav.cursor != rva) {
        push_history(s_nav.back, &s_nav.back_count, s_nav.cursor);
        s_nav.fwd_count = 0;
    }
    s_nav.cursor = rva;
    s_nav.scroll = SCROLL_CENTER;
}

static void navigate_back() {
    if (!s_nav.back_count) return;
    push_history(s_nav.fwd, &s_nav.fwd_count, s_nav.cursor);
    s_nav.cursor = s_nav.back[--s_nav.back_count];
    s_nav.scroll = SCROLL_CENTER;
}

static void navigate_forward() {
    if (!s_nav.fwd_count) return;
    push_history(s_nav.back, &s_nav.back_count, s_nav.cursor);
    s_nav.cursor = s_nav.fwd[--s_nav.fwd_count];
    s_nav.scroll = SCROLL_CENTER;
}

// A move (arrow keys, Home / End, ...): no history; the listing keeps the cursor just visible.
static void move_to(Rva rva) {
    s_nav.cursor = rva;
    s_nav.scroll = SCROLL_KEEP_VISIBLE;
}

static void select_address(Rva rva) {        // move the cursor without a history entry or listing scroll
    s_nav.cursor = rva;
}

static void open_goto() {
    if (!g_ses.an) return;
    goto_ui_open();
}

bool views_open(const wchar_t* path) {
    char err[256];
    s_nav = {};
    s_title_dirty = true;
    s_synced_func = NONE;
    if (!session_open(path, err, sizeof(err))) {
        char path8[1024];
        utf8_from_wide(path8, sizeof(path8), path);
        snprintf(s_error, sizeof(s_error), "%s\n\n%s", path8, err);
        s_error_popup = true;
        return false;
    }
    s_nav.cursor = g_ses.prog.img.entry != RVA_NONE ? g_ses.prog.img.entry : 0;
    s_nav.scroll = SCROLL_CENTER;
    return true;
}

void views_close() {
    session_close();
    s_nav = {};
    s_title_dirty = true;
}

static void reload() {
    if (!g_ses.loaded) return;
    wchar_t path[1024];
    wide_from_utf8(path, 1024, g_ses.prog.path);
    const Nav keep = s_nav;
    if (views_open(path)) {
        s_nav = keep;
        s_nav.scroll = SCROLL_CENTER;
    }
}

bool views_take_open_dialog() {
    const bool r = s_open_dialog;
    s_open_dialog = false;
    return r;
}

bool views_take_title_dirty() {
    const bool r = s_title_dirty;
    s_title_dirty = false;
    return r;
}

void views_on_generation() {
    s_nav.scroll = SCROLL_CENTER;       // the listing's rows changed: find the cursor again
}

static void zoom_ui(int dir) {
    s_zoom = dir == 0 ? 1.0f : s_zoom + 0.1f * (f32)dir;
    if (s_zoom < 0.5f) s_zoom = 0.5f;
    if (s_zoom > 3.0f) s_zoom = 3.0f;
}

// Ctrl+Wheel from the shell: zooms the graph under the mouse (M5), else the UI.
void views_zoom(int dir) {
    if (dir && graph_canvas_wheel_zoom(dir)) return;
    zoom_ui(dir);
}

static void focus_panel(u8 p) {
    ImGui::SetWindowFocus(PANEL_NAMES[p]);
}

// ---- lists -----------------------------------------------------------------------------------------

static void list_move(ListNav* l, i64 delta, bool absolute = false) {
    if (!l->count) return;
    i64 s = absolute ? delta : (i64)l->sel + delta;
    if (s < 0) s = 0;
    if (s >= (i64)l->count) s = l->count - 1;
    l->sel = (u32)s;
    l->scroll = true;
    l->moved = true;
}

static void list_command(u8 panel, u8 cmd) {
    ListNav* l = &s_lists[panel];
    const i64 page = l->page ? l->page : 10;
    switch (cmd) {
        case CMD_UP: list_move(l, -1); break;
        case CMD_DOWN: list_move(l, 1); break;
        case CMD_PAGE_UP: list_move(l, -page); break;
        case CMD_PAGE_DOWN: list_move(l, page); break;
        case CMD_HOME: list_move(l, 0, true); break;
        case CMD_END: list_move(l, (i64)l->count - 1, true); break;
        case CMD_FOLLOW: l->activate = true; break;
        case CMD_COPY: l->copy = true; break;
        default: break;
    }
}

static f32 row_height() {
    return ImGui::GetTextLineHeight() + ImGui::GetStyle().CellPadding.y * 2.0f;
}

// Starts a clipped list body (inside BeginTable) of `count` rows.
static void list_begin(ListNav* l, u32 count, ImGuiListClipper* clip) {
    l->count = count;
    if (l->sel >= count) l->sel = count ? count - 1 : 0;
    l->page = (u32)(ImGui::GetWindowHeight() / row_height());
    l->page = l->page > 2 ? l->page - 2 : 1;
    clip->Begin((int)count);
    if (l->scroll && count) clip->IncludeItemByIndex((int)l->sel);
}

static void list_end(ListNav* l) {
    l->scroll = l->moved = l->activate = l->copy = false;     // only the selected row consumes these
}

enum RowFlags : u32 {
    RF_CLICK = 1,           // clicked
    RF_SELECTED = 2,        // became selected (click or keys)
    RF_OPEN = 4,            // Enter or double-click
    RF_COPY = 8,            // Ctrl+C on this row
};

// One selectable row spanning the table; `label` is its first column.
static u32 list_row(ListNav* l, u32 row, const char* label) {
    u32 r = 0;
    const bool sel = row == l->sel;
    ImGui::PushID((int)row);
    if (ImGui::Selectable(label, sel, ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowDoubleClick)) {
        l->sel = row;
        r |= RF_CLICK | RF_SELECTED;
        if (ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left)) r |= RF_OPEN;
    }
    ImGui::PopID();
    if (sel) {
        if (l->scroll) { ImGui::ScrollToItem(ImGuiScrollFlags_KeepVisibleEdgeY); l->scroll = false; }
        if (l->moved) { r |= RF_SELECTED; l->moved = false; }
        if (l->activate) { r |= RF_OPEN; l->activate = false; }
        if (l->copy) { r |= RF_COPY; l->copy = false; }
    }
    return r;
}

// Filter box of a list panel (Ctrl+F focuses it, Esc in the list clears it).
static void draw_filter(u8 panel) {
    ImGuiTextFilter* f = panel_filter(panel);
    if (s_filter_focus[panel]) {
        ImGui::SetKeyboardFocusHere();
        s_filter_focus[panel] = false;
    }
    ImGui::SetNextItemWidth(-FLT_MIN);
    char keys[64], hint[128];
    snprintf(hint, sizeof(hint), "Filter (%s)    a,b = either    -x = exclude", cmd_keys(CMD_FILTER, keys, sizeof(keys)));
    if (f->DrawWithHint("##filter", hint)) s_lists[panel].sel = 0;
    // Enter (ImGui) or Down: keep the filter and go back to the list. Esc undoes the edit.
    if (ImGui::IsItemActive() && (ImGui::IsKeyPressed(ImGuiKey_DownArrow) || ImGui::IsKeyPressed(ImGuiKey_Enter) ||
                                  ImGui::IsKeyPressed(ImGuiKey_KeypadEnter)))
        ImGui::ClearActiveID();
}

// Rebuilds `c` when the generation or filter changed. `keep(i)` decides whether row i passes.
template <class Keep> static void refresh_rows(RowCache* c, const ImGuiTextFilter& f, u32 total, Keep keep) {
    if (c->valid && c->generation == g_ses.generation && !strcmp(c->filter, f.InputBuf)) return;
    c->valid = true;
    c->generation = g_ses.generation;
    strncpy_s(c->filter, f.InputBuf, _TRUNCATE);
    c->rows.count = 0;
    for (u32 i = 0; i < total; ++i)
        if (keep(i)) vec_push(&c->rows, i);
}

static bool begin_panel(u8 panel) {
    const bool open = ImGui::Begin(PANEL_NAMES[panel]);
    if (ImGui::IsWindowFocused(ImGuiFocusedFlags_ChildWindows | ImGuiFocusedFlags_NoPopupHierarchy)) s_focus_next = panel;
    if (!open) ImGui::End();
    return open;
}

static void waiting_text() {
    if (!g_ses.loaded) ImGui::TextDisabled("No file open.");
    else ImGui::TextDisabled("Analyzing...");
}

static ImVec4 flow_color(u8 flow) {
    switch (flow) {
        case FLOW_CALL: case FLOW_CALL_IND: case FLOW_CALL_NORET: return ImVec4(0.55f, 0.78f, 1.0f, 1.0f);
        case FLOW_JMP: case FLOW_JCC: case FLOW_JMP_IND: case FLOW_JMP_TABLE: return ImVec4(0.95f, 0.80f, 0.45f, 1.0f);
        case FLOW_RET: return ImVec4(1.0f, 0.55f, 0.55f, 1.0f);
        case FLOW_TRAP: case FLOW_INVALID: return ImVec4(0.55f, 0.55f, 0.55f, 1.0f);
        default: return ImGui::GetStyleColorVec4(ImGuiCol_Text);
    }
}

static const ImGuiTableFlags LIST_TABLE = ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable |
                                          ImGuiTableFlags_SizingFixedFit;

// ---- listing commands ------------------------------------------------------------------------------

// Listing line as text: address, bytes, label, instruction.
static void copy_listing_line(const Analysis* a, u32 row) {
    const Insn& in = a->insns[row];
    char text[256], name[256], bytes[40] = {}, line[700];
    an_format_insn(a, in.rva, text, sizeof(text));
    for (u32 b = 0, n = 0; b < in.len && b < 12; ++b) n += (u32)snprintf(bytes + n, sizeof(bytes) - n, "%02X", g_ses.prog.img.mem[in.rva + b]);
    const char* label = (a->bytes[in.rva] & (BF_FUNC_START | BF_BLOCK_START)) ? an_name_at(a, in.rva, name, sizeof(name)) : nullptr;
    snprintf(line, sizeof(line), "%016llX  %-24s %s%s%s", (unsigned long long)va(in.rva), bytes, label ? label : "", label ? ": " : "", text);
    copy_text(line);
}

static void listing_command(u8 cmd) {
    const Analysis* a = g_ses.an;
    if (!a || !a->insn_count) return;
    u32 row = an_insn_containing(a, s_nav.cursor);
    if (row == NONE) {
        row = an_insn_lower_bound(a, s_nav.cursor);
        if (row >= a->insn_count) row = a->insn_count - 1;
    }
    const u32 page = s_nav.page ? s_nav.page : 20;
    const u32 f = an_func_containing(a, a->insns[row].rva);
    switch (cmd) {
        case CMD_UP: if (row > 0) move_to(a->insns[row - 1].rva); break;
        case CMD_DOWN: if (row + 1 < a->insn_count) move_to(a->insns[row + 1].rva); break;
        case CMD_PAGE_UP: move_to(a->insns[row > page ? row - page : 0].rva); break;
        case CMD_PAGE_DOWN: move_to(a->insns[row + page < a->insn_count ? row + page : a->insn_count - 1].rva); break;
        case CMD_HOME: if (f != NONE) move_to(a->funcs[f].start); break;
        case CMD_END:
            if (f != NONE) {
                const u32 last = an_insn_containing(a, a->funcs[f].end - 1);
                if (last != NONE) move_to(a->insns[last].rva);
            }
            break;
        case CMD_FIRST: move_to(a->insns[0].rva); break;
        case CMD_LAST: move_to(a->insns[a->insn_count - 1].rva); break;
        case CMD_PREV_FUNC:
        case CMD_NEXT_FUNC: {
            if (!a->func_count) break;
            // Index of the first function starting after the cursor (lower bound by start).
            u32 lo = 0, hi = a->func_count;
            while (lo < hi) {
                const u32 mid = (lo + hi) / 2;
                if (a->funcs[mid].start <= s_nav.cursor) lo = mid + 1;
                else hi = mid;
            }
            if (cmd == CMD_NEXT_FUNC) {
                if (lo < a->func_count) move_to(a->funcs[lo].start);
            } else {
                // lo - 1 starts at or before the cursor: go to it, or to the one before when already at its start.
                if (lo == 0) break;
                const u32 at = lo - 1;
                move_to(a->funcs[a->funcs[at].start == s_nav.cursor && at > 0 ? at - 1 : at].start);
            }
            break;
        }
        case CMD_FOLLOW:
            if (a->insns[row].target != RVA_NONE) navigate(a->insns[row].target);
            break;
        case CMD_COPY: copy_listing_line(a, row); break;
        default: break;
    }
}

// ---- hotkeys ---------------------------------------------------------------------------------------

static bool scope_active(u8 scope) {
    switch (scope) {
        case SCOPE_GLOBAL: return true;
        case SCOPE_LISTING: return s_focus == PANEL_LISTING || s_focus == PANEL_GRAPH;
        case SCOPE_LIST: return is_list(s_focus);
        case SCOPE_NAV: return s_focus == PANEL_LISTING || s_focus == PANEL_GRAPH || is_list(s_focus);
        case SCOPE_GRAPH: return s_focus == PANEL_GRAPH || s_focus == PANEL_CALLGRAPH;
        default: return false;
    }
}

static void run_command(u8 cmd) {
    switch (cmd) {
        case CMD_OPEN: s_open_dialog = true; break;
        case CMD_CLOSE: if (g_ses.loaded) views_close(); break;
        case CMD_RELOAD: reload(); break;
        case CMD_GOTO: open_goto(); break;
        case CMD_BACK: navigate_back(); break;
        case CMD_FORWARD: navigate_forward(); break;
        case CMD_ENTRY: if (g_ses.loaded && g_ses.prog.img.entry != RVA_NONE) navigate(g_ses.prog.img.entry); break;
        case CMD_SHOW_LISTING: focus_panel(PANEL_LISTING); break;
        case CMD_SHOW_FUNCTIONS: focus_panel(PANEL_FUNCTIONS); break;
        case CMD_SHOW_STRINGS: focus_panel(PANEL_STRINGS); break;
        case CMD_SHOW_XREFS: focus_panel(PANEL_XREFS); break;
        case CMD_SHOW_IMPORTS: focus_panel(PANEL_IMPORTS); break;
        case CMD_SHOW_EXPORTS: focus_panel(PANEL_EXPORTS); break;
        case CMD_SHOW_SEGMENTS: focus_panel(PANEL_SEGMENTS); break;
        case CMD_SHOW_INFO: focus_panel(PANEL_INFO); break;
        case CMD_FILTER: {
            const u8 p = panel_filter(s_focus) ? s_focus : (u8)PANEL_FUNCTIONS;
            focus_panel(p);
            s_filter_focus[p] = true;
            break;
        }
        case CMD_CLEAR_FILTER:
            if (ImGuiTextFilter* f = panel_filter(s_focus)) f->Clear();
            break;
        case CMD_COPY_ADDRESS:
            if (g_ses.loaded) {
                char buf[32];
                snprintf(buf, sizeof(buf), "0x%llX", (unsigned long long)va(s_nav.cursor));
                copy_text(buf);
            }
            break;
        case CMD_ZOOM_IN: zoom_ui(1); break;
        case CMD_ZOOM_OUT: zoom_ui(-1); break;
        case CMD_ZOOM_RESET: zoom_ui(0); break;
        case CMD_RESET_LAYOUT: s_layout_built = false; break;
        case CMD_HELP: s_show_help = !s_show_help; break;
        // M5 graphs
        case CMD_TOGGLE_GRAPH:
            if (s_focus == PANEL_GRAPH) { focus_panel(PANEL_LISTING); s_nav.scroll = SCROLL_CENTER; }
            else { focus_panel(PANEL_GRAPH); graph_view_reveal(); }
            break;
        case CMD_SHOW_GRAPH: focus_panel(PANEL_GRAPH); graph_view_reveal(); break;
        case CMD_SHOW_CALLGRAPH: focus_panel(PANEL_CALLGRAPH); break;
        case CMD_SHOW_CALLS: focus_panel(PANEL_CALLS); break;
        case CMD_GRAPH_FIT: case CMD_GRAPH_ZOOM_IN: case CMD_GRAPH_ZOOM_OUT: case CMD_GRAPH_ZOOM_100: graph_canvas_command(cmd); break;
        default:        // movement / follow / copy: the focused listing (or graph) or list
            if (s_focus == PANEL_LISTING || s_focus == PANEL_GRAPH) listing_command(cmd);
            else if (is_list(s_focus)) list_command(s_focus, cmd);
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
        run_command(hk.cmd);
    }
    // Mouse back / forward buttons (Win32 XBUTTON1 / XBUTTON2).
    if (ImGui::IsMouseClicked(3)) navigate_back();
    if (ImGui::IsMouseClicked(4)) navigate_forward();
}

static void menu_item(const char* label, u8 cmd, bool enabled = true) {
    char keys[64];
    if (ImGui::MenuItem(label, cmd_keys(cmd, keys, sizeof(keys)), false, enabled)) run_command(cmd);
}

// ---- panels ----------------------------------------------------------------------------------------

static void draw_info() {
    if (!begin_panel(PANEL_INFO)) return;
    if (!g_ses.loaded) {
        ImGui::TextDisabled("No file open.");
        ImGui::End();
        return;
    }
    const Program* p = &g_ses.prog;
    const Image* img = &p->img;
    ImGui::TextWrapped("%s", p->path);
    ImGui::Separator();
    ImGui::Text("Format     %s%s, %s", img->arch == ARCH_X64 ? "PE32+" : "PE32", img->is_dll ? " DLL" : "", arch_name(img->arch));
    ImGui::Text("Base       %016llX", (unsigned long long)img->base);
    if (img->entry != RVA_NONE) ImGui::Text("Entry      %016llX", (unsigned long long)va(img->entry));
    ImGui::Text("Image      0x%X bytes, file %llu bytes", img->mem_size, (unsigned long long)img->file_size);
    ImGui::Text("Imports    %u, exports %u", img->import_count, img->export_count);
    ImGui::Text("Pdata      %u, relocs %u, CFG %u", img->rtfunc_count, img->reloc_count, img->guard_count);
    if (img->debug.present) ImGui::Text("PDB        %s", img->debug.pdb_path);
    if (img->warnings[0]) ImGui::TextColored(COL_WARN, "Warnings: %s", img->warnings);
    ImGui::Separator();
    if (const Analysis* a = g_ses.an) {
        ImGui::Text("Functions  %u (%u noreturn)", a->func_count, a->stats.noreturn_funcs);
        ImGui::Text("Blocks     %u, instructions %u", a->block_count, a->insn_count);
        ImGui::Text("Xrefs      %u, strings %u", a->xref_count, a->string_count);
        ImGui::Text("Switches   %u recovered, %u indirect jumps unresolved", a->stats.switches, a->stats.indirect_jumps);
        ImGui::Text("Analysis   %.1f ms (%u rounds)", g_ses.analysis_ms, a->stats.rounds);
    } else {
        waiting_text();
    }
    ImGui::End();
}

static void draw_segments() {
    if (!begin_panel(PANEL_SEGMENTS)) return;
    ListNav* l = &s_lists[PANEL_SEGMENTS];
    if (g_ses.loaded && ImGui::BeginTable("##segs", 4, LIST_TABLE)) {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("Name");
        ImGui::TableSetupColumn("Start");
        ImGui::TableSetupColumn("Size");
        ImGui::TableSetupColumn("Flags", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableHeadersRow();
        ImGui::PushFont(s_font_mono, 0.0f);
        ImGuiListClipper clip;
        list_begin(l, g_ses.prog.img.seg_count, &clip);
        while (clip.Step()) {
            for (int r = clip.DisplayStart; r < clip.DisplayEnd; ++r) {
                const Segment* s = &g_ses.prog.img.segs[r];
                ImGui::TableNextRow();
                ImGui::TableNextColumn();
                const u32 ev = list_row(l, (u32)r, s->name);
                if (ev & (RF_CLICK | RF_OPEN)) navigate(s->rva);
                if (ev & RF_COPY) copy_text(s->name);
                ImGui::TableNextColumn();
                ImGui::Text("%016llX", (unsigned long long)va(s->rva));
                ImGui::TableNextColumn();
                ImGui::Text("%X", s->vsize);
                ImGui::TableNextColumn();
                ImGui::Text("%c%c%c", (s->flags & SEG_READ) ? 'r' : '-', (s->flags & SEG_WRITE) ? 'w' : '-', (s->flags & SEG_EXEC) ? 'x' : '-');
            }
        }
        list_end(l);
        ImGui::PopFont();
        ImGui::EndTable();
    }
    ImGui::End();
}

static void draw_imports() {
    if (!begin_panel(PANEL_IMPORTS)) return;
    if (g_ses.loaded) {
        draw_filter(PANEL_IMPORTS);
        ListNav* l = &s_lists[PANEL_IMPORTS];
        if (ImGui::BeginTable("##imps", 3, LIST_TABLE)) {
            ImGui::TableSetupScrollFreeze(0, 1);
            ImGui::TableSetupColumn("IAT slot");
            ImGui::TableSetupColumn("DLL");
            ImGui::TableSetupColumn("Name", ImGuiTableColumnFlags_WidthStretch);
            ImGui::TableHeadersRow();
            ImGui::PushFont(s_font_mono, 0.0f);
            u32 row = 0;                // not clipped (imports are few): the count is known after the loop
            for (u32 i = 0; i < g_ses.prog.img.import_count; ++i) {
                const Import* im = &g_ses.prog.img.imports[i];
                const char* name = im->name ? im->name : "";
                if (!s_imp_filter.PassFilter(name) && !s_imp_filter.PassFilter(im->dll)) continue;
                ImGui::TableNextRow();
                ImGui::TableNextColumn();
                char addr[24];
                snprintf(addr, sizeof(addr), "%016llX", (unsigned long long)va(im->iat));
                // Selecting an import puts the cursor on its IAT slot: the Xrefs panel lists its callers.
                const u32 ev = list_row(l, row++, addr);
                if (ev & RF_SELECTED) select_address(im->iat);
                if (ev & RF_OPEN) { select_address(im->iat); focus_panel(PANEL_XREFS); }
                if (ev & RF_COPY) {
                    char text[600];
                    snprintf(text, sizeof(text), "%s!%s", im->dll, name);
                    copy_text(text);
                }
                ImGui::TableNextColumn();
                ImGui::TextUnformatted(im->dll);
                ImGui::TableNextColumn();
                if (im->by_ordinal || !im->name) ImGui::Text("#%u", im->ordinal);
                else ImGui::TextUnformatted(name);
            }
            l->count = row;
            l->page = (u32)(ImGui::GetWindowHeight() / row_height());
            if (l->sel >= row) l->sel = row ? row - 1 : 0;
            list_end(l);
            ImGui::PopFont();
            ImGui::EndTable();
        }
    }
    ImGui::End();
}

static void draw_exports() {
    if (!begin_panel(PANEL_EXPORTS)) return;
    if (g_ses.loaded) {
        draw_filter(PANEL_EXPORTS);
        ListNav* l = &s_lists[PANEL_EXPORTS];
        if (ImGui::BeginTable("##exps", 3, LIST_TABLE)) {
            ImGui::TableSetupScrollFreeze(0, 1);
            ImGui::TableSetupColumn("Address");
            ImGui::TableSetupColumn("Ord");
            ImGui::TableSetupColumn("Name", ImGuiTableColumnFlags_WidthStretch);
            ImGui::TableHeadersRow();
            ImGui::PushFont(s_font_mono, 0.0f);
            u32 row = 0;
            for (u32 i = 0; i < g_ses.prog.img.export_count; ++i) {
                const Export* e = &g_ses.prog.img.exports[i];
                const char* name = e->name ? e->name : "";
                if (!s_exp_filter.PassFilter(name)) continue;
                ImGui::TableNextRow();
                ImGui::TableNextColumn();
                char addr[32];
                if (e->forward) snprintf(addr, sizeof(addr), "forward");
                else snprintf(addr, sizeof(addr), "%016llX", (unsigned long long)va(e->rva));
                const u32 ev = list_row(l, row++, addr);
                if ((ev & (RF_CLICK | RF_OPEN)) && !e->forward) navigate(e->rva);
                if (ev & RF_COPY) {
                    char text[600];
                    snprintf(text, sizeof(text), "%s %s", addr, e->forward ? e->forward : name);
                    copy_text(text);
                }
                ImGui::TableNextColumn();
                ImGui::Text("%u", e->ordinal);
                ImGui::TableNextColumn();
                if (e->forward) ImGui::Text("%s -> %s", name, e->forward);
                else ImGui::TextUnformatted(name);
            }
            l->count = row;
            l->page = (u32)(ImGui::GetWindowHeight() / row_height());
            if (l->sel >= row) l->sel = row ? row - 1 : 0;
            list_end(l);
            ImGui::PopFont();
            ImGui::EndTable();
        }
    }
    ImGui::End();
}

// Row of function `f` in the filtered list (rows are in function order), or NONE.
static u32 function_row(u32 f) {
    u32 lo = 0, hi = s_fn_rows.rows.count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (s_fn_rows.rows.data[mid] < f) lo = mid + 1;
        else hi = mid;
    }
    return lo < s_fn_rows.rows.count && s_fn_rows.rows.data[lo] == f ? lo : NONE;
}

static void draw_functions() {
    if (!begin_panel(PANEL_FUNCTIONS)) return;
    const Analysis* a = g_ses.an;
    if (!a) { waiting_text(); ImGui::End(); return; }
    draw_filter(PANEL_FUNCTIONS);
    char name[256], flags[16];
    refresh_rows(&s_fn_rows, s_fn_filter, a->func_count, [&](u32 f) {
        return s_fn_filter.PassFilter(an_func_name(a, f, name, sizeof(name)));
    });
    ListNav* l = &s_lists[PANEL_FUNCTIONS];
    // Follow the cursor: when it enters another function, select that one (unless the user is in this list).
    const u32 cur = an_func_containing(a, s_nav.cursor);
    if (cur != s_synced_func && s_focus != PANEL_FUNCTIONS) {
        s_synced_func = cur;
        const u32 r = cur != NONE ? function_row(cur) : NONE;
        if (r != NONE) { l->sel = r; l->scroll = true; }
    }
    ImGui::TextDisabled("%u of %u", s_fn_rows.rows.count, a->func_count);
    if (ImGui::BeginTable("##funcs", 4, LIST_TABLE)) {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("Name", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableSetupColumn("Address");
        ImGui::TableSetupColumn("Size");
        ImGui::TableSetupColumn("Flags");
        ImGui::TableHeadersRow();
        ImGui::PushFont(s_font_mono, 0.0f);
        ImGuiListClipper clip;
        list_begin(l, s_fn_rows.rows.count, &clip);
        while (clip.Step()) {
            for (int r = clip.DisplayStart; r < clip.DisplayEnd; ++r) {
                const u32 f = s_fn_rows.rows.data[r];
                const Func& fn = a->funcs[f];
                ImGui::TableNextRow();
                ImGui::TableNextColumn();
                const char* fname = an_func_name(a, f, name, sizeof(name));
                const u32 ev = list_row(l, (u32)r, fname);
                if (ev & (RF_CLICK | RF_OPEN)) { navigate(fn.start); s_synced_func = f; }
                if (ev & RF_COPY) {
                    char text[300];
                    snprintf(text, sizeof(text), "0x%llX %s", (unsigned long long)va(fn.start), fname);
                    copy_text(text);
                }
                ImGui::TableNextColumn();
                ImGui::TextDisabled("%016llX", (unsigned long long)va(fn.start));
                ImGui::TableNextColumn();
                ImGui::Text("%X", fn.end - fn.start);
                ImGui::TableNextColumn();
                ImGui::TextDisabled("%s", func_flag_letters(fn.flags, flags, sizeof(flags)));
            }
        }
        list_end(l);
        ImGui::PopFont();
        ImGui::EndTable();
    }
    ImGui::End();
}

static void draw_strings() {
    if (!begin_panel(PANEL_STRINGS)) return;
    const Analysis* a = g_ses.an;
    if (!a) { waiting_text(); ImGui::End(); return; }
    draw_filter(PANEL_STRINGS);
    char text[512];
    refresh_rows(&s_str_rows, s_str_filter, a->string_count, [&](u32 s) {
        if (!s_str_filter.IsActive()) return true;
        an_string_text(a, s, text, sizeof(text));
        return s_str_filter.PassFilter(text);
    });
    ImGui::TextDisabled("%u of %u", s_str_rows.rows.count, a->string_count);
    ListNav* l = &s_lists[PANEL_STRINGS];
    if (ImGui::BeginTable("##strings", 3, LIST_TABLE)) {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("Address");
        ImGui::TableSetupColumn("Refs");
        ImGui::TableSetupColumn("String", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableHeadersRow();
        ImGui::PushFont(s_font_mono, 0.0f);
        ImGuiListClipper clip;
        list_begin(l, s_str_rows.rows.count, &clip);
        char addr[24];
        while (clip.Step()) {
            for (int r = clip.DisplayStart; r < clip.DisplayEnd; ++r) {
                const u32 s = s_str_rows.rows.data[r];
                const StrLit& sl = a->strings[s];
                ImGui::TableNextRow();
                ImGui::TableNextColumn();
                snprintf(addr, sizeof(addr), "%016llX", (unsigned long long)va(sl.rva));
                an_string_text(a, s, text, sizeof(text));
                // Selecting a string puts the cursor on it (Xrefs shows who uses it); Enter / double-click
                // jumps to the first reference.
                const u32 ev = list_row(l, (u32)r, addr);
                u32 first;
                const u32 refs = an_xrefs_to(a, sl.rva, &first);
                if (ev & RF_SELECTED) select_address(sl.rva);
                if ((ev & RF_OPEN) && refs) navigate(a->xrefs[first].from);
                if (ev & RF_COPY) copy_text(text);
                ImGui::TableNextColumn();
                ImGui::Text("%u", refs);
                ImGui::TableNextColumn();
                ImGui::TextColored(COL_STRING, "%s%s", sl.enc == STR_UTF16 ? "L" : "", text);
            }
        }
        list_end(l);
        ImGui::PopFont();
        ImGui::EndTable();
    }
    ImGui::End();
}

// References to the cursor (and to its function when the cursor is inside one), and from the cursor's
// instruction: one flat list so it scrolls and selects like the other lists.
static void draw_xrefs() {
    if (!begin_panel(PANEL_XREFS)) return;
    const Analysis* a = g_ses.an;
    if (!a) { waiting_text(); ImGui::End(); return; }
    char name[256], fname[256];
    const Rva cur = s_nav.cursor;
    const u32 f = an_func_containing(a, cur);
    const Rva fstart = f != NONE && a->funcs[f].start != cur ? a->funcs[f].start : RVA_NONE;
    u32 first_to = 0, first_fn = 0, first_from = 0;
    const u32 n_to = an_xrefs_to(a, cur, &first_to);
    const u32 n_fn = fstart != RVA_NONE ? an_xrefs_to(a, fstart, &first_fn) : 0;
    const u32 n_from = an_xrefs_from(a, cur, &first_from);
    const char* label = an_name_at(a, cur, name, sizeof(name));
    ImGui::TextColored(COL_COMMENT, "%016llX %s: %u to here, %u to the function, %u from here", (unsigned long long)va(cur),
                       label ? label : "", n_to, n_fn, n_from);
    ListNav* l = &s_lists[PANEL_XREFS];
    if (ImGui::BeginTable("##xrefs", 4, LIST_TABLE)) {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("Direction");
        ImGui::TableSetupColumn("Kind");
        ImGui::TableSetupColumn("Address");
        ImGui::TableSetupColumn("Function / target", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableHeadersRow();
        ImGui::PushFont(s_font_mono, 0.0f);
        ImGuiListClipper clip;
        list_begin(l, n_to + n_fn + n_from, &clip);
        while (clip.Step()) {
            for (int r = clip.DisplayStart; r < clip.DisplayEnd; ++r) {
                const char* dir;
                const Xref* x;
                Rva addr;
                const char* where;
                if ((u32)r < n_to + n_fn) {
                    const bool to_fn = (u32)r >= n_to;
                    x = &a->xrefs[to_fn ? first_fn + (r - n_to) : first_to + r];
                    dir = to_fn ? "to function" : "to here";
                    addr = x->from;
                    const u32 ff = an_func_containing(a, x->from);
                    where = ff != NONE ? an_func_name(a, ff, fname, sizeof(fname)) : "";
                } else {
                    x = &a->xrefs[a->xrefs_by_from[first_from + (r - n_to - n_fn)]];
                    dir = "from here";
                    addr = x->to;
                    where = an_name_at(a, x->to, fname, sizeof(fname));
                    if (!where) where = "";
                }
                ImGui::TableNextRow();
                ImGui::TableNextColumn();
                const u32 ev = list_row(l, (u32)r, dir);
                if (ev & (RF_CLICK | RF_OPEN)) navigate(addr);
                if (ev & RF_COPY) {
                    char text[400];
                    snprintf(text, sizeof(text), "%s %s 0x%llX %s", dir, xref_kind_name(x->kind), (unsigned long long)va(addr), where);
                    copy_text(text);
                }
                ImGui::TableNextColumn();
                ImGui::TextUnformatted(xref_kind_name(x->kind));
                ImGui::TableNextColumn();
                ImGui::Text("%016llX", (unsigned long long)va(addr));
                ImGui::TableNextColumn();
                ImGui::TextUnformatted(where);
            }
        }
        list_end(l);
        ImGui::PopFont();
        ImGui::EndTable();
    }
    ImGui::End();
}

static void draw_goto_popup(const Analysis* a) {
    Rva target = RVA_NONE;
    if (goto_ui_draw(a, g_ses.generation, s_font_mono, &target)) navigate(target);
}

static void draw_listing() {
    if (!begin_panel(PANEL_LISTING)) return;
    const Analysis* a = g_ses.an;
    if (!g_ses.loaded) {
        char keys[64];
        ImGui::TextDisabled("Open a file: File > Open (%s), drag & drop, or pass it on the command line.", cmd_keys(CMD_OPEN, keys, sizeof(keys)));
        ImGui::TextDisabled("%s: keyboard shortcuts.", cmd_keys(CMD_HELP, keys, sizeof(keys)));
        ImGui::End();
        return;
    }
    if (!a) { waiting_text(); ImGui::End(); return; }

    const u32 cur_row = an_insn_containing(a, s_nav.cursor);
    ImGui::PushFont(s_font_mono, 0.0f);
    const ImGuiTableFlags flags = ImGuiTableFlags_ScrollY | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable | ImGuiTableFlags_SizingFixedFit;
    if (ImGui::BeginTable("##listing", 5, flags)) {
        ImGui::TableSetupColumn("Address");
        ImGui::TableSetupColumn("Bytes");
        ImGui::TableSetupColumn("Label");
        ImGui::TableSetupColumn("Instruction");
        ImGui::TableSetupColumn("Comment", ImGuiTableColumnFlags_WidthStretch);
        const u32 visible = (u32)(ImGui::GetWindowHeight() / row_height());
        s_nav.page = visible > 2 ? visible - 2 : 1;
        ImGuiListClipper clip;
        clip.Begin((int)a->insn_count);
        if (s_nav.scroll && cur_row != NONE) clip.IncludeItemByIndex((int)cur_row);
        char text[256], addr[24], bytes[32], name[256], comment[256];
        while (clip.Step()) {
            for (int row = clip.DisplayStart; row < clip.DisplayEnd; ++row) {
                const Insn& in = a->insns[row];
                const u8 bf = a->bytes[in.rva];
                ImGui::TableNextRow();
                if (bf & BF_FUNC_START) ImGui::TableSetBgColor(ImGuiTableBgTarget_RowBg1, ImGui::GetColorU32(ImVec4(0.30f, 0.25f, 0.10f, 0.35f)));
                ImGui::TableNextColumn();
                snprintf(addr, sizeof(addr), "%016llX", (unsigned long long)va(in.rva));
                ImGui::PushID(row);
                if (ImGui::Selectable(addr, (u32)row == cur_row, ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowDoubleClick)) {
                    select_address(in.rva);
                    if (ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left) && in.target != RVA_NONE) navigate(in.target);
                }
                ImGui::PopID();
                if (s_nav.scroll && (u32)row == cur_row) {
                    if (s_nav.scroll == SCROLL_CENTER) ImGui::SetScrollHereY(0.25f);
                    else ImGui::ScrollToItem(ImGuiScrollFlags_KeepVisibleEdgeY);
                    s_nav.scroll = SCROLL_NONE;
                }
                ImGui::TableNextColumn();
                u32 n = 0;
                for (u32 b = 0; b < in.len && b < 8; ++b) n += (u32)snprintf(bytes + n, sizeof(bytes) - n, "%02X", g_ses.prog.img.mem[in.rva + b]);
                if (in.len > 8) snprintf(bytes + n, sizeof(bytes) - n, "+");
                ImGui::TextDisabled("%s", bytes);
                ImGui::TableNextColumn();
                if (bf & (BF_FUNC_START | BF_BLOCK_START)) {
                    if (const char* label = an_name_at(a, in.rva, name, sizeof(name)))
                        ImGui::TextColored((bf & BF_FUNC_START) ? COL_FUNC : COL_LABEL, "%s", label);
                }
                ImGui::TableNextColumn();
                an_format_insn(a, in.rva, text, sizeof(text));
                ImGui::TextColored(flow_color(in.flow), "%s", text);
                ImGui::TableNextColumn();
                comment[0] = 0;
                if (in.target != RVA_NONE) {
                    const u32 s = an_string_at(a, in.target);
                    if (s != NONE) {
                        an_string_text(a, s, name, 120);
                        snprintf(comment, sizeof(comment), "%s\"%s\"", a->strings[s].enc == STR_UTF16 ? "L" : "", name);
                    }
                }
                if (!comment[0] && (bf & BF_FUNC_START)) {
                    u32 first;
                    const u32 nx = an_xrefs_to(a, in.rva, &first);
                    if (nx) snprintf(comment, sizeof(comment), "; %u xref%s", nx, nx == 1 ? "" : "s");
                }
                if (comment[0]) ImGui::TextColored(comment[0] == '"' || comment[0] == 'L' ? COL_STRING : COL_COMMENT, "%s", comment);
            }
        }
        ImGui::EndTable();
    }
    ImGui::PopFont();
    if (cur_row == NONE) s_nav.scroll = SCROLL_NONE;     // cursor on data: nothing to scroll to
    ImGui::End();
}

// M5 graphs: Graph (CFG), Call graph, Calls. They read the cursor and report clicks (moves) and jumps.
static void draw_graph_panels() {
    static const u8 panels[] = { PANEL_GRAPH, PANEL_CALLGRAPH, PANEL_CALLS };
    for (u8 p : panels) {
        GraphNav gn = { s_nav.cursor, RVA_NONE, RVA_NONE };
        const char* title = PANEL_NAMES[p];
        const bool focused = p == PANEL_GRAPH       ? graph_view_draw(title, g_ses.an, g_ses.generation, s_font_mono, &gn)
                             : p == PANEL_CALLGRAPH ? callgraph_view_draw(title, g_ses.an, g_ses.generation, s_font_mono, &gn)
                                                    : calltree_view_draw(title, g_ses.an, g_ses.generation, s_font_mono, &gn);
        if (focused) s_focus_next = p;
        if (gn.jump != RVA_NONE) navigate(gn.jump);
        else if (gn.select != RVA_NONE) move_to(gn.select);
    }
}

static void draw_status_bar() {
    const f32 h = ImGui::GetFrameHeight();
    const ImGuiWindowFlags flags = ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoSavedSettings | ImGuiWindowFlags_MenuBar;
    if (ImGui::BeginViewportSideBar("##status", ImGui::GetMainViewport(), ImGuiDir_Down, h, flags)) {
        if (ImGui::BeginMenuBar()) {
            if (session_busy()) {
                const AnalysisProgress& pr = g_ses.progress;
                ImGui::Text("Analyzing: %s (round %u, %u instructions)  %.1f s", analysis_phase_name(pr.phase.load()), pr.round.load(),
                            pr.insns.load(), timer_now() - g_ses.started);
            } else if (g_ses.loaded) {
                char name[256];
                const Segment* seg = image_segment_at(&g_ses.prog.img, s_nav.cursor);
                const u32 f = g_ses.an ? an_func_containing(g_ses.an, s_nav.cursor) : NONE;
                ImGui::Text("%016llX  %s  %s", (unsigned long long)va(s_nav.cursor), seg ? seg->name : "",
                            f != NONE ? an_func_name(g_ses.an, f, name, sizeof(name)) : "");
            } else {
                ImGui::TextDisabled("Ready");
            }
            if (s_zoom != 1.0f) {
                ImGui::SameLine(ImGui::GetWindowWidth() - ImGui::GetFontSize() * 6.0f);
                ImGui::TextDisabled("Zoom %d%%", (int)(s_zoom * 100.0f + 0.5f));
            }
            ImGui::EndMenuBar();
        }
    }
    ImGui::End();
}

static void draw_menu(bool* quit) {
    if (!ImGui::BeginMainMenuBar()) return;
    const bool loaded = g_ses.loaded, ready = g_ses.an != nullptr;
    if (ImGui::BeginMenu("File")) {
        menu_item("Open...", CMD_OPEN);
        menu_item("Reload", CMD_RELOAD, loaded);
        menu_item("Close", CMD_CLOSE, loaded);
        ImGui::Separator();
        if (ImGui::MenuItem("Exit", "Alt+F4")) *quit = true;
        ImGui::EndMenu();
    }
    if (ImGui::BeginMenu("Navigate")) {
        menu_item("Go to...", CMD_GOTO, ready);
        menu_item("Back", CMD_BACK, s_nav.back_count > 0);
        menu_item("Forward", CMD_FORWARD, s_nav.fwd_count > 0);
        menu_item("Entry point", CMD_ENTRY, loaded && g_ses.prog.img.entry != RVA_NONE);
        ImGui::Separator();
        if (ImGui::MenuItem("Previous function", "Ctrl+Up", false, ready)) listing_command(CMD_PREV_FUNC);
        if (ImGui::MenuItem("Next function", "Ctrl+Down", false, ready)) listing_command(CMD_NEXT_FUNC);
        ImGui::Separator();
        menu_item("Copy cursor address", CMD_COPY_ADDRESS, loaded);
        ImGui::EndMenu();
    }
    if (ImGui::BeginMenu("View")) {
        static const u8 panel_cmds[PANEL_COUNT] = { CMD_SHOW_LISTING, CMD_SHOW_FUNCTIONS, CMD_SHOW_STRINGS, CMD_SHOW_XREFS,
                                                    CMD_SHOW_IMPORTS, CMD_SHOW_EXPORTS, CMD_SHOW_SEGMENTS, CMD_SHOW_INFO,
                                                    CMD_SHOW_GRAPH, CMD_SHOW_CALLGRAPH, CMD_SHOW_CALLS };
        for (u32 p = 0; p < PANEL_COUNT; ++p) menu_item(PANEL_NAMES[p], panel_cmds[p]);
        ImGui::Separator();
        menu_item("Zoom in", CMD_ZOOM_IN);
        menu_item("Zoom out", CMD_ZOOM_OUT);
        menu_item("Reset zoom", CMD_ZOOM_RESET);
        ImGui::Separator();
        menu_item("Reset layout", CMD_RESET_LAYOUT);
        ImGui::MenuItem("ImGui demo", nullptr, &s_show_demo);
        ImGui::EndMenu();
    }
    if (ImGui::BeginMenu("Help")) {
        menu_item("Keyboard shortcuts", CMD_HELP);
        if (ImGui::MenuItem("About")) s_show_about = true;
        ImGui::EndMenu();
    }
    ImGui::EndMainMenuBar();
}

// F1: every hotkey from the table, grouped, plus the mouse bindings. README.md has the same list.
static void draw_help() {
    if (!s_show_help) return;
    ImGui::SetNextWindowSize(ImVec2(ImGui::GetFontSize() * 44.0f, ImGui::GetFontSize() * 40.0f), ImGuiCond_FirstUseEver);
    if (ImGui::Begin("Keyboard shortcuts", &s_show_help, ImGuiWindowFlags_NoDocking)) {
        if (ImGui::IsKeyPressed(ImGuiKey_Escape) && ImGui::IsWindowFocused()) s_show_help = false;
        if (ImGui::BeginTable("##keys", 3, ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_SizingFixedFit)) {
            ImGui::TableSetupScrollFreeze(0, 1);
            ImGui::TableSetupColumn("Keys");
            ImGui::TableSetupColumn("Action", ImGuiTableColumnFlags_WidthStretch);
            ImGui::TableSetupColumn("Where");
            ImGui::TableHeadersRow();
            char chord[64];
            for (u8 g = 0; g < GROUP_COUNT; ++g) {
                ImGui::TableNextRow();
                ImGui::TableNextColumn();
                ImGui::TextColored(COL_FUNC, "%s", group_name(g));
                u8 last_cmd = 0xFF;
                for (u32 i = 0; i < g_hotkey_count; ++i) {
                    const Hotkey& hk = g_hotkeys[i];
                    if (g_cmds[hk.cmd].group != g) continue;
                    ImGui::TableNextRow();
                    ImGui::TableNextColumn();
                    ImGui::PushFont(s_font_mono, 0.0f);
                    ImGui::TextUnformatted(chord_name(hk.chord, chord, sizeof(chord)));
                    ImGui::PopFont();
                    ImGui::TableNextColumn();
                    if (hk.cmd != last_cmd) ImGui::TextUnformatted(g_cmds[hk.cmd].name);
                    ImGui::TableNextColumn();
                    ImGui::TextDisabled("%s", scope_name(hk.scope));
                    last_cmd = hk.cmd;
                }
            }
            static const char* const mouse[][3] = {
                { "Double-click", "Follow the instruction's target / open the row", "listing, lists" },
                { "Click", "Go to the function / export / segment / reference", "lists" },
                { "Back button", "Back", "anywhere" },
                { "Forward button", "Forward", "anywhere" },
                { "Ctrl+Wheel", "Zoom", "anywhere" },
                { "Ctrl+Tab", "Switch panels", "anywhere" },
                { "Drag, Wheel", "Pan / scroll (Shift+Wheel: sideways)", "graphs" },
                { "Ctrl+Wheel", "Zoom at the mouse", "graphs" },
                { "Click, double-click", "Move the cursor to the line / follow its target (call graph: go to)", "graphs" },
            };
            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            ImGui::TextColored(COL_FUNC, "Mouse & other");
            for (const auto& m : mouse) {
                ImGui::TableNextRow();
                ImGui::TableNextColumn();
                ImGui::PushFont(s_font_mono, 0.0f);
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
    ImGui::TextUnformatted("Peregrine - native reverse-engineering tool (x86 / x86-64 PE)");
    ImGui::TextDisabled("Zydis 4.1.1, Dear ImGui " IMGUI_VERSION " (docking), Inter 4.1");
    char keys[64];
    ImGui::TextDisabled("%s: keyboard shortcuts", cmd_keys(CMD_HELP, keys, sizeof(keys)));
    if (ImGui::Button("OK") || ImGui::IsKeyPressed(ImGuiKey_Escape) || ImGui::IsKeyPressed(ImGuiKey_Enter)) ImGui::CloseCurrentPopup();
    ImGui::EndPopup();
}

// Default layout: tables on the left, listing in the center, xrefs under it. Rebuilt on start (no imgui.ini yet).
static void build_layout(ImGuiID dock) {
    ImGui::DockBuilderRemoveNode(dock);
    ImGui::DockBuilderAddNode(dock, ImGuiDockNodeFlags_DockSpace);
    ImGui::DockBuilderSetNodeSize(dock, ImGui::GetMainViewport()->WorkSize);
    ImGuiID left = 0, center = 0, left_top = 0, left_bottom = 0, main = 0, bottom = 0;
    ImGui::DockBuilderSplitNode(dock, ImGuiDir_Left, 0.30f, &left, &center);
    ImGui::DockBuilderSplitNode(left, ImGuiDir_Up, 0.30f, &left_top, &left_bottom);
    ImGui::DockBuilderSplitNode(center, ImGuiDir_Down, 0.25f, &bottom, &main);
    ImGui::DockBuilderDockWindow("Info", left_top);
    ImGui::DockBuilderDockWindow("Segments", left_top);
    ImGui::DockBuilderDockWindow("Functions", left_bottom);
    ImGui::DockBuilderDockWindow("Strings", left_bottom);
    ImGui::DockBuilderDockWindow("Imports", left_bottom);
    ImGui::DockBuilderDockWindow("Exports", left_bottom);
    ImGui::DockBuilderDockWindow("Listing", main);
    ImGui::DockBuilderDockWindow("Xrefs", bottom);
    ImGui::DockBuilderDockWindow("Graph", main);            // M5: tabs next to the listing / xrefs
    ImGui::DockBuilderDockWindow("Call graph", main);
    ImGui::DockBuilderDockWindow("Calls", bottom);
    ImGui::DockBuilderFinish(dock);
}

// ---- dev: scripted keys (--keys / --state-out / --exit) ---------------------------------------------
// Feeds key chords into ImGui one at a time once the analysis is ready, so hotkeys can be tested without a real
// keyboard (posted window messages can't carry modifier state). Tokens: a chord ("Ctrl+End", "G", "F1"),
// "@" writes a state line to the --state-out file, "wait" idles a few frames, "type:<text>" types characters.
struct Script {
    char tokens[128][64];
    u32 count, next;
    int held;                   // chord pressed last frame, released this frame
    u32 wait;
    FILE* out;
    bool active, exit_when_done;
};
static Script s_script;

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
    s_capture_copies = true;    // for the rest of the session: never touch the user's clipboard
}

bool views_script_running() {
    return s_script.active;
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
    const Analysis* a = g_ses.an;
    const u32 f = a ? an_func_containing(a, s_nav.cursor) : NONE;
    const char* clip = s_captured_copy;     // what the app copied; the OS clipboard is never read
    fprintf(s_script.out, "step=%u loaded=%d typing=%d cursor=0x%llX func=%s focus=%s zoom=%.2f help=%d goto=%d back=%u fwd=%u "
            "fn_sel=%u str_sel=%u xref_sel=%u fn_filter=\"%s\" copied=\"%s\"\n",
            step, g_ses.loaded, ImGui::GetIO().WantTextInput, (unsigned long long)va(s_nav.cursor), f != NONE ? an_func_name(a, f, name, sizeof(name)) : "-",
            s_focus < PANEL_COUNT ? PANEL_NAMES[s_focus] : "-", s_zoom, s_show_help, goto_ui_is_open(),
            s_nav.back_count, s_nav.fwd_count, s_lists[PANEL_FUNCTIONS].sel, s_lists[PANEL_STRINGS].sel,
            s_lists[PANEL_XREFS].sel, s_fn_filter.InputBuf, clip);
    if (goto_ui_is_open()) fprintf(s_script.out, "  goto: matches=%u highlighted=\"%s\"\n", goto_ui_match_count(), goto_ui_selected_name());
    char graph[512];                    // M5
    graph_view_state(graph, sizeof(graph));
    fprintf(s_script.out, "  %s\n", graph);
    callgraph_view_state(graph, sizeof(graph));
    fprintf(s_script.out, "  %s\n", graph);
    fflush(s_script.out);
}

static void script_frame(bool* quit) {
    Script& s = s_script;
    if (!s.active || session_busy() || (g_ses.loaded && !g_ses.an)) return;     // wait for the analysis
    if (s.held) {
        add_chord_event(s.held, false);
        s.held = 0;
        s.wait = 1;
        return;
    }
    if (s.wait) { --s.wait; return; }
    if (s.next >= s.count) {
        s.active = false;
        if (s.out) fclose(s.out);
        s.out = nullptr;
        if (s.exit_when_done) *quit = true;
        return;
    }
    const char* tok = s.tokens[s.next++];
    if (tok[0] == '@') { script_state_line(s.next); return; }
    if (!strcmp(tok, "wait")) { s.wait = 10; return; }
    if (!strncmp(tok, "type:", 5)) {
        ImGui::GetIO().AddInputCharactersUTF8(tok + 5);
        s.wait = 1;
        return;
    }
    const int chord = chord_parse(tok);
    if (!chord) {
        if (s.out) fprintf(s.out, "bad key token: %s\n", tok);
        return;
    }
    add_chord_event(chord, true);
    s.held = chord;
}

void views_draw(bool* quit) {
    ImGui::GetStyle().FontScaleMain = s_zoom;       // applies from the next frame
    script_frame(quit);
    dispatch_hotkeys();
    draw_menu(quit);
    draw_status_bar();
    const ImGuiID dock = ImGui::DockSpaceOverViewport(0, ImGui::GetMainViewport());
    const bool fresh_layout = !s_layout_built;
    if (fresh_layout) {
        build_layout(dock);
        s_layout_built = true;
    }
    // In a fresh layout the first window submitted to a dock node is its selected tab: Info, Functions.
    s_focus_next = PANEL_NONE;
    draw_info();
    draw_segments();
    draw_functions();
    draw_strings();
    draw_imports();
    draw_exports();
    draw_xrefs();
    if (fresh_layout) ImGui::SetNextWindowFocus();  // keyboard focus starts in the listing
    draw_listing();
    draw_graph_panels();
    draw_goto_popup(g_ses.an);
    draw_help();
    draw_about();
    if (s_show_demo) ImGui::ShowDemoWindow(&s_show_demo);
    s_focus = s_focus_next;

    if (s_error_popup) {
        ImGui::OpenPopup("Can't open file");
        s_error_popup = false;
    }
    if (ImGui::BeginPopupModal("Can't open file", nullptr, ImGuiWindowFlags_AlwaysAutoResize)) {
        ImGui::TextUnformatted(s_error);
        if (ImGui::Button("OK") || ImGui::IsKeyPressed(ImGuiKey_Escape) || ImGui::IsKeyPressed(ImGuiKey_Enter)) ImGui::CloseCurrentPopup();
        ImGui::EndPopup();
    }
}
