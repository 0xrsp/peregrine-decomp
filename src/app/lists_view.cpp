// Table panels: Functions, Strings, Imports, Exports, Segments, Xrefs. Each list has keyboard selection
// (ListNav in the document), a filter box where it makes sense, and follows / moves the active listing's cursor.
#include "analysis/dynimport.h"
#include "app/decomp_pool.h"
#include "app/listing.h"
#include "app/theme.h"
#include "app/ui.h"
#include "core/vec.h"
#include "demangle/demangle.h"
#include "imgui.h"
#include "imgui_internal.h"
#include <stdio.h>
#include <string.h>

// Filtered row lists, rebuilt when the generation (unique over all documents) or the filter text changes.
namespace {
struct RowCache {
    u32 generation;
    char filter[256];
    bool valid;
    Vec<u32> rows;
};
}  // namespace
static ImGuiTextFilter s_fn_filter, s_str_filter, s_imp_filter, s_exp_filter;
static RowCache s_fn_rows, s_str_rows;
static bool s_filter_focus[PANEL_COUNT];

static const ImGuiTableFlags LIST_TABLE = ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable |
                                          ImGuiTableFlags_SizingFixedFit;

static ImGuiTextFilter* panel_filter(u8 p) {
    switch (p) {
        case PANEL_FUNCTIONS: return &s_fn_filter;
        case PANEL_STRINGS: return &s_str_filter;
        case PANEL_IMPORTS: return &s_imp_filter;
        case PANEL_EXPORTS: return &s_exp_filter;
        default: return nullptr;
    }
}

bool list_has_filter(u8 panel) { return panel_filter(panel) != nullptr; }
const char* list_filter_text(u8 panel) { return panel_filter(panel) ? panel_filter(panel)->InputBuf : ""; }
void list_filter_focus(u8 panel) { if (panel < PANEL_COUNT) s_filter_focus[panel] = true; }

bool list_filter_clear(u8 panel) {
    ImGuiTextFilter* f = panel_filter(panel);
    if (!f) return false;
    f->Clear();
    return true;
}

static void list_move(ListNav* l, i64 delta, bool absolute = false) {
    if (!l->count) return;
    i64 s = absolute ? delta : (i64)l->sel + delta;
    if (s < 0) s = 0;
    if (s >= (i64)l->count) s = l->count - 1;
    l->sel = (u32)s;
    l->scroll = true;
    l->moved = true;
}

void list_command(u8 panel, u8 cmd) {
    Doc* d = ui_doc();
    if (!d || panel >= PANEL_COUNT) return;
    ListNav* l = &d->lists[panel];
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

namespace {
enum RowFlags : u32 {
    RF_CLICK = 1,           // clicked
    RF_SELECTED = 2,        // became selected (click or keys)
    RF_OPEN = 4,            // Enter or double-click
    RF_COPY = 8,            // Ctrl+C on this row
};
}  // namespace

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

// Hover preview of the row's target (after a short delay).
static void row_preview(Rva rva) {
    if (rva != RVA_NONE && ImGui::IsItemHovered(ImGuiHoveredFlags_DelayNormal)) listing_preview_tooltip(rva);
}

// Filter box of a list panel (Ctrl+F focuses it, Esc in the list clears it).
static void draw_filter(u8 panel, ListNav* l) {
    ImGuiTextFilter* f = panel_filter(panel);
    if (s_filter_focus[panel]) {
        ImGui::SetKeyboardFocusHere();
        s_filter_focus[panel] = false;
    }
    ImGui::SetNextItemWidth(-FLT_MIN);
    char keys[64], hint[128];
    snprintf(hint, sizeof(hint), "Filter (%s)    a,b = either    -x = exclude", cmd_keys(CMD_FILTER, keys, sizeof(keys)));
    if (f->DrawWithHint("##filter", hint)) l->sel = 0;
    // Enter (ImGui) or Down: keep the filter and go back to the list. Esc undoes the edit.
    if (ImGui::IsItemActive() && (ImGui::IsKeyPressed(ImGuiKey_DownArrow) || ImGui::IsKeyPressed(ImGuiKey_Enter) ||
                                  ImGui::IsKeyPressed(ImGuiKey_KeypadEnter)))
        ImGui::ClearActiveID();
}

// Rebuilds `c` when the generation or filter changed. `keep(i)` decides whether row i passes.
template <class Keep> static void refresh_rows(RowCache* c, const ImGuiTextFilter& f, u32 generation, u32 total, Keep keep) {
    if (c->valid && c->generation == generation && !strcmp(c->filter, f.InputBuf)) return;
    c->valid = true;
    c->generation = generation;
    strncpy_s(c->filter, f.InputBuf, _TRUNCATE);
    c->rows.count = 0;
    for (u32 i = 0; i < total; ++i)
        if (keep(i)) vec_push(&c->rows, i);
}

// Columns with initial widths in characters (a table that starts empty would size them to the headers).
static void table_setup(const char* const* cols, const u8* chars, u32 n, u32 stretch) {
    ImGui::TableSetupScrollFreeze(0, 1);
    const f32 cw = ImGui::GetFontSize() * 0.6f;
    for (u32 i = 0; i < n; ++i) {
        if (i == stretch) ImGui::TableSetupColumn(cols[i], ImGuiTableColumnFlags_WidthStretch);
        else ImGui::TableSetupColumn(cols[i], ImGuiTableColumnFlags_WidthFixed, chars[i] * cw);
    }
    theme_table_headers();
}

static int addr_digits(const Session* s) { return s && s->lix ? (int)s->lix->addr_digits : 16; }

static void draw_segments(Doc* d) {
    if (!ui_begin_panel(PANEL_SEGMENTS)) return;
    const Session* s = d ? d->ses : nullptr;
    if (s && s->loaded) {
        ListNav* l = &d->lists[PANEL_SEGMENTS];
        const Image* img = &s->prog.img;
        const ListingIndex* lix = s->lix;
        if (ImGui::BeginTable("##segs", 6, LIST_TABLE)) {
            static const char* const cols[] = { "Name", "Start", "Size", "File", "Flags", "Entropy" };
            const u8 w[] = { (u8)(img->seg_count && img->segs[0].long_name ? 32 : 9), (u8)(addr_digits(s) + 1), 8, 8, 5, 0 };
            table_setup(cols, w, 6, 5);
            ImGui::PushFont(ui_mono(), 0.0f);
            ImGuiListClipper clip;
            list_begin(l, img->seg_count, &clip);
            while (clip.Step()) {
                for (int r = clip.DisplayStart; r < clip.DisplayEnd; ++r) {
                    const Segment* sg = &img->segs[r];
                    ImGui::TableNextRow();
                    ImGui::TableNextColumn();
                    const u32 ev = list_row(l, (u32)r, seg_display_name(sg));     // bundle members: their paths
                    if (sg->long_name && ImGui::IsItemHovered(ImGuiHoveredFlags_DelayNormal)) ImGui::SetTooltip("%s (%s)", sg->long_name, sg->name);
                    if (ev & (RF_CLICK | RF_OPEN)) ui_navigate(sg->rva);
                    if (ev & RF_COPY) ui_copy_text(seg_display_name(sg));
                    ImGui::TableNextColumn();
                    ImGui::Text("%0*llX", addr_digits(s), (unsigned long long)ui_va(sg->rva));
                    ImGui::TableNextColumn();
                    ImGui::Text("%X", sg->vsize);
                    ImGui::TableNextColumn();
                    ImGui::Text("%X", sg->file_size);
                    ImGui::TableNextColumn();
                    ImGui::Text("%c%c%c", (sg->flags & SEG_READ) ? 'r' : '-', (sg->flags & SEG_WRITE) ? 'w' : '-', (sg->flags & SEG_EXEC) ? 'x' : '-');
                    ImGui::TableNextColumn();
                    if (lix && lix->seg_entropy[r] >= 0.0f) ImGui::Text("%.2f", lix->seg_entropy[r]);
                }
            }
            list_end(l);
            ImGui::PopFont();
            ImGui::EndTable();
        }
    }
    ImGui::End();
}

// Demangles a dynamic import name for display; returns `name` unchanged when not mangled.
static const char* demangle_dyn_name(const char* name, bool windows, char* buf, u32 cap) {
    if (!name || !name[0]) return name;
    const DemangleKind k = demangle_kind(name);
    if (k == DEM_NONE || (k == DEM_MSVC_C && !windows)) return name;
    if (demangle(name, buf, cap, DEM_NAME_ONLY | DEM_TRUNCATE) && buf[0]) return buf;
    return name;
}

// On hover over a demangled row, show the full signature (when longer) and the raw mangled name.
static void mangled_tooltip(const char* raw, const char* disp) {
    if (!raw || !disp || disp == raw || !strcmp(raw, disp)) return;
    if (!ImGui::IsItemHovered(ImGuiHoveredFlags_DelayNormal)) return;
    char full[512];
    if (demangle(raw, full, sizeof(full), DEM_TRUNCATE) && full[0] && strcmp(full, disp))
        ImGui::SetTooltip("%s\n%s", full, raw);
    else
        ImGui::SetTooltip("%s", raw);
}

static void draw_imports(Doc* d) {
    if (!ui_begin_panel(PANEL_IMPORTS)) return;
    const Session* s = d ? d->ses : nullptr;
    if (s && s->loaded) {
        ListNav* l = &d->lists[PANEL_IMPORTS];
        draw_filter(PANEL_IMPORTS, l);
        if (ImGui::BeginTable("##imps", 3, LIST_TABLE)) {
            static const char* const cols[] = { "Slot", "DLL", "Name" };
            const u8 w[] = { (u8)(addr_digits(s) + 1), 16, 0 };
            table_setup(cols, w, 3, 2);
            ImGui::PushFont(ui_mono(), 0.0f);
            const Format fmt = s->prog.img.format;
            const bool windows = fmt == FMT_PE || fmt == FMT_COFF_OBJ || fmt == FMT_TE;
            u32 row = 0;                // not clipped (imports are few): the count is known after the loop
            for (u32 i = 0; i < s->prog.img.import_count; ++i) {
                const Import* im = &s->prog.img.imports[i];
                const char* dll = im->dll ? im->dll : "";
                char ord[16];
                const bool by_ord = im->by_ordinal || !im->name;
                const char* raw = by_ord ? "" : im->name;
                const char* disp = by_ord ? (snprintf(ord, sizeof(ord), "#%u", im->ordinal), ord) : import_display_name(im);
                if (!s_imp_filter.PassFilter(disp) && (!raw[0] || disp == raw || !s_imp_filter.PassFilter(raw)) && !s_imp_filter.PassFilter(dll)) continue;
                ImGui::TableNextRow();
                ImGui::TableNextColumn();
                char addr[24];
                snprintf(addr, sizeof(addr), "%0*llX", addr_digits(s), (unsigned long long)ui_va(im->iat));
                // Selecting an import puts the cursor on its IAT slot: the Xrefs panel lists its callers.
                const u32 ev = list_row(l, row++, addr);
                if (!by_ord) mangled_tooltip(raw, disp);
                if (ev & RF_SELECTED) ui_select(im->iat);
                if (ev & RF_OPEN) { ui_select(im->iat); ui_focus_panel(PANEL_XREFS); }
                if (ev & RF_COPY) {
                    char text[600];
                    snprintf(text, sizeof(text), "%s!%s", dll, disp);
                    ui_copy_text(text);
                }
                ImGui::TableNextColumn();
                ImGui::TextUnformatted(dll);
                ImGui::TableNextColumn();
                ImGui::TextUnformatted(disp);
            }
            // Functions looked up at run time (GetProcAddress, export hashes), at the global holding the pointer.
            for (u32 i = 0; s->an && i < s->an->dynimport_count; ++i) {
                const DynImport& di = s->an->dynimports[i];
                if (!dynimport_is_function(di)) continue;
                const char* shown = dynimport_lib(di);
                const char* lib = shown ? shown : "?";
                char dem[512], ord[16];
                const char* raw = di.name ? di.name : "";
                const char* disp = di.name ? demangle_dyn_name(di.name, windows, dem, sizeof(dem)) : (snprintf(ord, sizeof(ord), "#%u", di.ordinal), ord);
                if (!s_imp_filter.PassFilter(disp) && (!raw[0] || disp == raw || !s_imp_filter.PassFilter(raw)) && !s_imp_filter.PassFilter(lib)) continue;
                ImGui::TableNextRow();
                ImGui::TableNextColumn();
                const Rva at = dynimport_addr(di);
                char addr[24];
                snprintf(addr, sizeof(addr), "%0*llX", addr_digits(s), (unsigned long long)ui_va(at));
                const u32 ev = list_row(l, row++, addr);
                if (di.lib && strstr(di.lib, " | ") && ImGui::IsItemHovered(ImGuiHoveredFlags_DelayNormal)) {
                    if (di.name && disp != raw && strcmp(raw, disp)) ImGui::SetTooltip("%s\n%s", di.lib, raw);
                    else ImGui::SetTooltip("%s", di.lib);
                } else if (di.name) mangled_tooltip(raw, disp);
                if (ev & RF_SELECTED) ui_select(at);
                if (ev & RF_OPEN) { ui_select(at); if (di.slot != RVA_NONE) ui_focus_panel(PANEL_XREFS); }
                if (ev & RF_COPY) {
                    char text[1024];
                    ui_copy_text(dynimport_text(&di, text, sizeof(text)));
                }
                ImGui::TableNextColumn();
                if (di.lib) ImGui::TextUnformatted(di.lib);
                else ImGui::TextDisabled("%s", lib);
                ImGui::TableNextColumn();
                ImGui::TextUnformatted(disp);
                ImGui::SameLine();
                ImGui::TextDisabled("(run time)");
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

static void draw_exports(Doc* d) {
    if (!ui_begin_panel(PANEL_EXPORTS)) return;
    const Session* s = d ? d->ses : nullptr;
    if (s && s->loaded) {
        ListNav* l = &d->lists[PANEL_EXPORTS];
        draw_filter(PANEL_EXPORTS, l);
        if (ImGui::BeginTable("##exps", 3, LIST_TABLE)) {
            static const char* const cols[] = { "Address", "Ord", "Name" };
            const u8 w[] = { (u8)(addr_digits(s) + 1), 5, 0 };
            table_setup(cols, w, 3, 2);
            ImGui::PushFont(ui_mono(), 0.0f);
            u32 row = 0;
            for (u32 i = 0; i < s->prog.img.export_count; ++i) {
                const Export* e = &s->prog.img.exports[i];
                const char* raw = e->name ? e->name : "";
                const char* disp = e->name ? export_display_name(e) : "";
                if (!s_exp_filter.PassFilter(disp) && (disp == raw || !s_exp_filter.PassFilter(raw))) continue;
                ImGui::TableNextRow();
                ImGui::TableNextColumn();
                char addr[32];
                if (e->forward) snprintf(addr, sizeof(addr), "forward");
                else snprintf(addr, sizeof(addr), "%0*llX", addr_digits(s), (unsigned long long)ui_va(e->rva));
                const u32 ev = list_row(l, row++, addr);
                if (!e->forward && ImGui::IsItemVisible()) decomp_pool_hint_rva(s, e->rva, DCPRIO_CLICKABLE);
                if (!e->forward && s->lix) row_preview(e->rva);
                if ((ev & (RF_CLICK | RF_OPEN)) && !e->forward) ui_navigate(e->rva);
                if (ev & RF_COPY) {
                    char text[600];
                    snprintf(text, sizeof(text), "%s %s", addr, e->forward ? e->forward : disp);
                    ui_copy_text(text);
                }
                ImGui::TableNextColumn();
                ImGui::Text("%u", e->ordinal);
                ImGui::TableNextColumn();
                if (e->forward) ImGui::Text("%s -> %s", disp, e->forward);
                else ImGui::TextUnformatted(disp);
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

static void draw_functions(Doc* d) {
    if (!ui_begin_panel(PANEL_FUNCTIONS)) return;
    const Session* s = d ? d->ses : nullptr;
    const Analysis* a = s ? s->an : nullptr;
    if (!a) { ui_waiting_text(); ImGui::End(); return; }
    ListNav* l = &d->lists[PANEL_FUNCTIONS];
    draw_filter(PANEL_FUNCTIONS, l);
    char name[256], flags[16];
    // Keyed by generation and database version: renames change what the filter matches.
    refresh_rows(&s_fn_rows, s_fn_filter, s->generation * 2654435761u + s->db.version, a->func_count, [&](u32 f) {
        return s_fn_filter.PassFilter(db_func_name(&s->db, a, f, name, sizeof(name)));
    });
    // Follow the cursor: when it enters another function, select that one (unless the user is in this list).
    const u32 cur = an_func_containing(a, ui_nav()->cursor);
    if (cur != d->synced_func && g_ui.focus != PANEL_FUNCTIONS) {
        d->synced_func = cur;
        const u32 r = cur != NONE ? function_row(cur) : NONE;
        if (r != NONE) { l->sel = r; l->scroll = true; }
    }
    ImGui::TextDisabled("%u of %u", s_fn_rows.rows.count, a->func_count);
    if (ImGui::BeginTable("##funcs", 4, LIST_TABLE)) {
        static const char* const cols[] = { "Name", "Address", "Size", "Flags" };
        const u8 w[] = { 0, (u8)(addr_digits(s) + 1), 6, 5 };
        table_setup(cols, w, 4, 0);
        ImGui::PushFont(ui_mono(), 0.0f);
        ImGuiListClipper clip;
        list_begin(l, s_fn_rows.rows.count, &clip);
        while (clip.Step()) {
            for (int r = clip.DisplayStart; r < clip.DisplayEnd; ++r) {
                const u32 f = s_fn_rows.rows.data[r];
                const Func& fn = a->funcs[f];
                ImGui::TableNextRow();
                ImGui::TableNextColumn();
                const char* fname = db_func_name(&s->db, a, f, name, sizeof(name));
                const u32 ev = list_row(l, (u32)r, fname);
                decomp_pool_hint(s, f, DCPRIO_CLICKABLE);
                row_preview(fn.start);
                if (ev & (RF_CLICK | RF_OPEN)) { ui_navigate(fn.start); d->synced_func = f; }
                if (ev & RF_COPY) {
                    char text[300];
                    snprintf(text, sizeof(text), "0x%llX %s", (unsigned long long)ui_va(fn.start), fname);
                    ui_copy_text(text);
                }
                ImGui::TableNextColumn();
                ImGui::TextDisabled("%0*llX", addr_digits(s), (unsigned long long)ui_va(fn.start));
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

static void draw_strings(Doc* d) {
    if (!ui_begin_panel(PANEL_STRINGS)) return;
    const Session* s = d ? d->ses : nullptr;
    const Analysis* a = s ? s->an : nullptr;
    if (!a) { ui_waiting_text(); ImGui::End(); return; }
    ListNav* l = &d->lists[PANEL_STRINGS];
    draw_filter(PANEL_STRINGS, l);
    char text[512];
    refresh_rows(&s_str_rows, s_str_filter, s->generation, a->string_count, [&](u32 i) {
        if (!s_str_filter.IsActive()) return true;
        an_string_text(a, i, text, sizeof(text));
        return s_str_filter.PassFilter(text);
    });
    ImGui::TextDisabled("%u of %u", s_str_rows.rows.count, a->string_count);
    if (ImGui::BeginTable("##strings", 3, LIST_TABLE)) {
        static const char* const cols[] = { "Address", "Refs", "String" };
        const u8 w[] = { (u8)(addr_digits(s) + 1), 5, 0 };
        table_setup(cols, w, 3, 2);
        ImGui::PushFont(ui_mono(), 0.0f);
        ImGuiListClipper clip;
        list_begin(l, s_str_rows.rows.count, &clip);
        char addr[24];
        const ImVec4 str_col = ImGui::ColorConvertU32ToFloat4(g_syn.string);
        while (clip.Step()) {
            for (int r = clip.DisplayStart; r < clip.DisplayEnd; ++r) {
                const u32 si = s_str_rows.rows.data[r];
                const StrLit& sl = a->strings[si];
                ImGui::TableNextRow();
                ImGui::TableNextColumn();
                snprintf(addr, sizeof(addr), "%0*llX", addr_digits(s), (unsigned long long)ui_va(sl.rva));
                an_string_text(a, si, text, sizeof(text));
                // Selecting a string puts the cursor on it (Xrefs shows who uses it); Enter / double-click
                // jumps to the first reference.
                const u32 ev = list_row(l, (u32)r, addr);
                u32 first;
                const u32 refs = an_xrefs_to(a, sl.rva, &first);
                if (refs) {
                    decomp_pool_hint_rva(s, a->xrefs[first].from, DCPRIO_CLICKABLE);
                    row_preview(a->xrefs[first].from);
                }
                if (ev & RF_SELECTED) ui_select(sl.rva);
                if ((ev & RF_OPEN) && refs) ui_navigate(a->xrefs[first].from);
                if (ev & RF_COPY) ui_copy_text(text);
                ImGui::TableNextColumn();
                ImGui::Text("%u", refs);
                ImGui::TableNextColumn();
                ImGui::TextColored(str_col, "%s%s", sl.enc == STR_UTF16 ? "L" : "", text);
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
static void draw_xrefs(Doc* d) {
    if (!ui_begin_panel(PANEL_XREFS)) return;
    const Session* s = d ? d->ses : nullptr;
    const Analysis* a = s ? s->an : nullptr;
    if (!a) { ui_waiting_text(); ImGui::End(); return; }
    char name[256], fname[256];
    const Rva cur = ui_nav()->cursor;
    const u32 f = an_func_containing(a, cur);
    const Rva fstart = f != NONE && a->funcs[f].start != cur ? a->funcs[f].start : RVA_NONE;
    u32 first_to = 0, first_fn = 0, first_from = 0;
    const u32 n_to = an_xrefs_to(a, cur, &first_to);
    const u32 n_fn = fstart != RVA_NONE ? an_xrefs_to(a, fstart, &first_fn) : 0;
    const u32 n_from = an_xrefs_from(a, cur, &first_from);
    const char* label = db_name_at(&s->db, a, cur, name, sizeof(name));
    ImGui::TextDisabled("%0*llX %s: %u to here, %u to the function, %u from here", addr_digits(s), (unsigned long long)ui_va(cur),
                        label ? label : "", n_to, n_fn, n_from);
    ListNav* l = &d->lists[PANEL_XREFS];
    if (ImGui::BeginTable("##xrefs", 4, LIST_TABLE)) {
        static const char* const cols[] = { "Direction", "Kind", "Address", "Function / target" };
        const u8 w[] = { 12, 7, (u8)(addr_digits(s) + 1), 0 };
        table_setup(cols, w, 4, 3);
        ImGui::PushFont(ui_mono(), 0.0f);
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
                    where = ff != NONE ? db_func_name(&s->db, a, ff, fname, sizeof(fname)) : "";
                } else {
                    x = &a->xrefs[a->xrefs_by_from[first_from + (r - n_to - n_fn)]];
                    dir = "from here";
                    addr = x->to;
                    where = db_name_at(&s->db, a, x->to, fname, sizeof(fname));
                    if (!where) where = "";
                }
                ImGui::TableNextRow();
                ImGui::TableNextColumn();
                const u32 ev = list_row(l, (u32)r, dir);
                decomp_pool_hint_rva(s, addr, DCPRIO_CLICKABLE);
                row_preview(addr);
                if (ev & (RF_CLICK | RF_OPEN)) ui_navigate(addr);
                if (ev & RF_COPY) {
                    char text[400];
                    snprintf(text, sizeof(text), "%s %s 0x%llX %s", dir, xref_kind_name(x->kind), (unsigned long long)ui_va(addr), where);
                    ui_copy_text(text);
                }
                ImGui::TableNextColumn();
                ImGui::TextUnformatted(xref_kind_name(x->kind));
                ImGui::TableNextColumn();
                ImGui::Text("%0*llX", addr_digits(s), (unsigned long long)ui_va(addr));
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

// Bookmarks of the database (Ctrl+D adds / edits one at the cursor): click / Enter goes there.
static void draw_bookmarks(Doc* d) {
    if (!ui_begin_panel(PANEL_BOOKMARKS)) return;
    const Session* s = d ? d->ses : nullptr;
    const Analysis* a = s ? s->an : nullptr;
    if (!a) { ui_waiting_text(); ImGui::End(); return; }
    const Vec<UserRec>& bm = s->db.tables[UT_BOOKMARK];
    char keys[64];
    ImGui::TextDisabled("%u bookmark%s    %s: add / edit at the cursor", bm.count, bm.count == 1 ? "" : "s",
                        cmd_keys(CMD_BOOKMARK, keys, sizeof(keys)));
    ListNav* l = &d->lists[PANEL_BOOKMARKS];
    if (ImGui::BeginTable("##bookmarks2", 2, LIST_TABLE)) {
        static const char* const cols[] = { "Address", "Note" };
        const u8 addr_w = (u8)(addr_digits(s) + 1);
        const u8 w[] = { addr_w < 24 ? (u8)24 : addr_w, 0 };
        table_setup(cols, w, 2, 1);
        ImGui::PushFont(ui_mono(), 0.0f);
        ImGuiListClipper clip;
        list_begin(l, bm.count, &clip);
        char addr[24], name[256];
        Rva remove_rva = RVA_NONE;
        while (clip.Step()) {
            for (int r = clip.DisplayStart; r < clip.DisplayEnd; ++r) {
                const UserRec& b = bm.data[r];
                ImGui::TableNextRow();
                ImGui::TableNextColumn();
                snprintf(addr, sizeof(addr), "%0*llX", addr_digits(s), (unsigned long long)ui_va(b.rva));
                const char* n = db_name_at(&s->db, a, b.rva, name, sizeof(name));
                const char* label = n && n[0] ? n : addr;
                const u32 ev = list_row(l, (u32)r, label);
                decomp_pool_hint_rva(s, b.rva, DCPRIO_CLICKABLE);
                row_preview(b.rva);
                ImGui::PushID(r);
                if (ImGui::BeginPopupContextItem("##ctx")) {
                    ImGui::PushFont(g_fonts.regular, 0.0f);
                    if (ImGui::MenuItem("Edit note...")) edit_ui_open_popup(EP_BOOKMARK, b.rva);
                    if (ImGui::MenuItem("Remove")) remove_rva = b.rva;
                    ImGui::PopFont();
                    ImGui::EndPopup();
                }
                ImGui::PopID();
                if (ev & (RF_CLICK | RF_OPEN)) ui_navigate(b.rva);
                const char* text = b.v0 ? db_str(&s->db, b.v0) : "";
                if (ev & RF_COPY) ui_copy_text(addr);
                ImGui::TableNextColumn();
                ImGui::TextUnformatted(text ? text : "");
            }
        }
        list_end(l);
        ImGui::PopFont();
        ImGui::EndTable();
        if (remove_rva != RVA_NONE) ui_run("bookmark 0x%llX --remove", (unsigned long long)ui_va(remove_rva));
    }
    ImGui::End();
}

void lists_draw() {
    Doc* d = ui_doc();
    draw_segments(d);
    draw_functions(d);
    draw_strings(d);
    draw_imports(d);
    draw_exports(d);
    draw_xrefs(d);
    draw_bookmarks(d);
}
