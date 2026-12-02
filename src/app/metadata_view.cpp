// Metadata panel (docs/MANAGED.md §2.6-2.7): every table of the table providers (fmt/mf.h: .NET metadata tables,
// constant pool, dex / wasm sections, MSI tables, installer entries, the module tables, container members ...) in one
// generic view generated from their column descriptors: a table picker, a filter over every cell, sorting by any
// column (numbers as numbers), addresses that go to the listing. Only the visible rows are formatted per frame; the
// filter and the sort format a column / the cells once per change.
#include "app/mg_ui.h"
#include "app/theme.h"
#include "app/ui.h"
#include "core/arena.h"
#include "core/vec.h"
#include "fmt/mf.h"
#include "imgui.h"
#include "imgui_internal.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {
struct MdTable {
    u32 provider;               // index into Metadata.providers
    const MfTableDesc* desc;    // a static table of the provider or one of its file-defined (dyn_tables) ones
    void* state;                // provider state, or the dynamic table's own
    u32 rows;
};

struct MdProvider {
    const MfTableProvider* p;
    void* state;
};

struct Metadata {
    u64 key;
    const Session* ses;
    Arena arena;
    bool arena_ok;
    MfSource src;
    Vec<MdProvider> providers;
    Vec<MdTable> tables;
    u32 cur = NONE;             // index into tables
    char cur_name[192];         // "provider.table" of the current table (kept across reloads)
    // the row view of the current table
    u32 view_for = NONE;        // table index the rows were made for
    Vec<u32> rows;              // filtered + sorted row ids
    ImGuiTextFilter filter;
    char shown_filter[256];
    i32 sort_col = -1;          // -1 = file order
    bool sort_desc, view_dirty = true, filter_focus;
};
}  // namespace
static Metadata s_md;

static const MfTableDesc* table_desc(u32 i) {
    if (i >= s_md.tables.count) return nullptr;
    return s_md.tables.data[i].desc;
}
static void* table_state(u32 i) { return s_md.tables.data[i].state; }

static void table_name(u32 i, char* buf, u32 cap) {
    const MdTable& t = s_md.tables.data[i];
    snprintf(buf, cap, "%s.%s", s_md.providers.data[t.provider].p->name, table_desc(i)->name);
}

static void select_table(u32 i) {
    if (i >= s_md.tables.count) return;
    s_md.cur = i;
    table_name(i, s_md.cur_name, sizeof(s_md.cur_name));
    s_md.view_dirty = true;
    s_md.sort_col = -1;
    if (Doc* d = ui_doc()) { d->lists[PANEL_METADATA].sel = 0; d->lists[PANEL_METADATA].scroll = true; }
}

static void refresh(Session* s) {
    const u64 key = mg_prog_key(s);
    if (key == s_md.key && s == s_md.ses) return;
    s_md.key = key;
    s_md.ses = s;
    if (s_md.arena_ok) arena_reset(&s_md.arena);
    else s_md.arena_ok = arena_init(&s_md.arena, 32 * GiB);
    s_md.providers.count = s_md.tables.count = 0;
    s_md.cur = s_md.view_for = NONE;
    s_md.view_dirty = true;
    if (!s_md.arena_ok) return;
    s_md.src = {};
    s_md.src.img = &s->prog.img;
    s_md.src.payloads = s->prog.payloads;
    s_md.src.payload_count = s->prog.payload_count;
    s_md.src.path = s->prog.path;
    s_md.src.arena = &s_md.arena;
    for (u32 pi = 0; pi < mf_tables_count(); ++pi) {
        const MfTableProvider* p = mf_tables_at(pi);
        if (!p || (p->applies && !p->applies(&s_md.src))) continue;
        MdProvider mp = { p, p->open ? p->open(&s_md.src) : nullptr };
        if (!vec_push(&s_md.providers, mp)) break;
        for (u32 ti = 0; ti < p->table_count; ++ti) {
            const MfTableDesc* t = &p->tables[ti];
            MdTable mt = { s_md.providers.count - 1, t, mp.state, t->rows ? t->rows(&s_md.src, mp.state) : 0 };
            vec_push(&s_md.tables, mt);
        }
        const MfDynTable* dyn = nullptr;
        const u32 ndyn = p->dyn_tables ? p->dyn_tables(&s_md.src, mp.state, &dyn) : 0;
        for (u32 di = 0; di < ndyn && dyn; ++di) {
            const MfTableDesc* t = &dyn[di].desc;
            MdTable mt = { s_md.providers.count - 1, t, dyn[di].state, t->rows ? t->rows(&s_md.src, dyn[di].state) : 0 };
            vec_push(&s_md.tables, mt);
        }
    }
    // The table shown before (same name), else the first one with rows.
    char name[192];
    for (u32 i = 0; i < s_md.tables.count && s_md.cur == NONE; ++i) {
        table_name(i, name, sizeof(name));
        if (s_md.cur_name[0] && !strcmp(name, s_md.cur_name)) s_md.cur = i;
    }
    for (u32 i = 0; i < s_md.tables.count && s_md.cur == NONE; ++i)
        if (s_md.tables.data[i].rows) select_table(i);
    if (s_md.cur == NONE && s_md.tables.count) select_table(0);
}

// Text of one cell (empty cells: "", addresses RVA_NONE: "-").
static const char* cell_text(u32 ti, u32 row, u32 col, MfCell* c, char* text, u32 cap) {
    const MfTableDesc* t = table_desc(ti);
    char buf[512];
    buf[0] = 0;
    *c = {};
    if (!t->cell || !t->cell(&s_md.src, table_state(ti), row, col, c, buf, sizeof(buf))) {
        *c = {};
        c->num = t->cols[col].type == MFC_RVA ? RVA_NONE : 0;
        if (t->cols[col].type != MFC_RVA) { text[0] = 0; return text; }
    }
    return mf_cell_text(&s_md.src, &t->cols[col], c, text, cap);
}

// ---- sorting ----------------------------------------------------------------------------------------

namespace {
struct SortKey {
    u32 row;
    u64 num;
    u32 str;                    // offset into the string pool
};
}  // namespace
static const char* s_sort_pool;
static u8 s_sort_type;
static bool s_sort_desc;

static int cmp_keys(const void* x, const void* y) {
    const SortKey* a = (const SortKey*)x;
    const SortKey* b = (const SortKey*)y;
    int r = 0;
    if (s_sort_type == MFC_STR) r = _stricmp(s_sort_pool + a->str, s_sort_pool + b->str);
    else if (s_sort_type == MFC_I64) r = (i64)a->num < (i64)b->num ? -1 : (i64)a->num > (i64)b->num ? 1 : 0;
    else r = a->num < b->num ? -1 : a->num > b->num ? 1 : 0;
    if (s_sort_desc) r = -r;
    return r ? r : (a->row < b->row ? -1 : a->row > b->row ? 1 : 0);      // stable: file order
}

static void sort_rows(u32 ti) {
    const MfTableDesc* t = table_desc(ti);
    if (s_md.sort_col < 0 || (u32)s_md.sort_col >= t->col_count || s_md.rows.count < 2) return;
    const u32 col = (u32)s_md.sort_col;
    Vec<SortKey> keys = {};
    Vec<char> pool = {};
    if (!vec_reserve(&keys, s_md.rows.count)) return;
    char text[512];
    for (u32 i = 0; i < s_md.rows.count; ++i) {
        MfCell c;
        cell_text(ti, s_md.rows.data[i], col, &c, text, sizeof(text));
        SortKey k = { s_md.rows.data[i], c.num, 0 };
        if (t->cols[col].type == MFC_STR) {
            k.str = pool.count;
            for (const char* p = text; *p; ++p) vec_push(&pool, *p);
            vec_push(&pool, '\0');
        }
        vec_push(&keys, k);
    }
    s_sort_pool = pool.data;
    s_sort_type = t->cols[col].type;
    s_sort_desc = s_md.sort_desc;
    qsort(keys.data, keys.count, sizeof(SortKey), cmp_keys);
    for (u32 i = 0; i < keys.count; ++i) s_md.rows.data[i] = keys.data[i].row;
    vec_free(&keys);
    vec_free(&pool);
}

static void rebuild_view() {
    s_md.rows.count = 0;
    s_md.view_for = s_md.cur;
    s_md.view_dirty = false;
    strncpy_s(s_md.shown_filter, s_md.filter.InputBuf, _TRUNCATE);
    if (s_md.cur == NONE) return;
    const MfTableDesc* t = table_desc(s_md.cur);
    const u32 total = s_md.tables.data[s_md.cur].rows;
    if (!vec_reserve(&s_md.rows, total)) return;
    const bool filtering = s_md.filter.IsActive();
    char text[512];
    for (u32 r = 0; r < total; ++r) {
        bool keep = !filtering;
        for (u32 c = 0; c < t->col_count && !keep; ++c) {
            MfCell cell;
            keep = s_md.filter.PassFilter(cell_text(s_md.cur, r, c, &cell, text, sizeof(text)));
        }
        if (keep) s_md.rows.data[s_md.rows.count++] = r;
    }
    sort_rows(s_md.cur);
}

// ---- actions ----------------------------------------------------------------------------------------

// First address cell of a row inside the image, RVA_NONE.
static Rva row_address(u32 ti, u32 row) {
    const MfTableDesc* t = table_desc(ti);
    char text[512];
    for (u32 c = 0; c < t->col_count; ++c) {
        if (t->cols[c].type != MFC_RVA) continue;
        MfCell cell;
        cell_text(ti, row, c, &cell, text, sizeof(text));
        const Rva rva = (Rva)cell.num;
        if (rva != RVA_NONE && image_segment_at(s_md.src.img, rva)) return rva;
    }
    return RVA_NONE;
}

static void copy_row(u32 ti, u32 row) {
    const MfTableDesc* t = table_desc(ti);
    Vec<char> out = {};
    char text[512];
    for (u32 c = 0; c < t->col_count; ++c) {
        MfCell cell;
        const char* s = cell_text(ti, row, c, &cell, text, sizeof(text));
        if (c) vec_push(&out, '\t');
        for (const char* p = s; *p; ++p) vec_push(&out, *p);
    }
    vec_push(&out, '\0');
    ui_copy_text(out.data ? out.data : "");
    vec_free(&out);
}

bool mg_metadata_command(u8 cmd) {
    switch (cmd) {
        case CMD_LEFT: if (s_md.cur != NONE && s_md.cur > 0) select_table(s_md.cur - 1); break;
        case CMD_RIGHT: if (s_md.cur != NONE && s_md.cur + 1 < s_md.tables.count) select_table(s_md.cur + 1); break;
        case CMD_FIRST: list_command(PANEL_METADATA, CMD_HOME); break;
        case CMD_LAST: list_command(PANEL_METADATA, CMD_END); break;
        case CMD_FILTER: s_md.filter_focus = true; break;
        case CMD_CLEAR_FILTER: s_md.filter.Clear(); break;
        default: list_command(PANEL_METADATA, cmd); break;
    }
    return true;
}

bool mg_metadata_select(const char* name) {
    char n[192];
    for (u32 i = 0; i < s_md.tables.count; ++i) {
        table_name(i, n, sizeof(n));
        if (!_stricmp(n, name) || !_stricmp(table_desc(i)->name, name)) { select_table(i); return true; }
    }
    return false;
}

// ---- panel ------------------------------------------------------------------------------------------

static void table_picker() {
    char label[256], name[192];
    const MdTable& ct = s_md.tables.data[s_md.cur];
    snprintf(label, sizeof(label), "%s  (%u rows)", s_md.cur_name, ct.rows);
    const f32 em = ImGui::GetFontSize();
    ImGui::SetNextItemWidth(em * 22.0f);
    if (ImGui::BeginCombo("##mdtable", label, ImGuiComboFlags_HeightLarge)) {
        u32 last_provider = NONE;
        for (u32 i = 0; i < s_md.tables.count; ++i) {
            const MdTable& t = s_md.tables.data[i];
            if (t.provider != last_provider) {
                ImGui::TextDisabled("%s", s_md.providers.data[t.provider].p->name);
                last_provider = t.provider;
            }
            table_name(i, name, sizeof(name));
            snprintf(label, sizeof(label), "  %s  (%u)##%u", table_desc(i)->name, t.rows, i);
            if (ImGui::Selectable(label, i == s_md.cur)) select_table(i);
            if (ImGui::IsItemHovered(ImGuiHoveredFlags_DelayNormal) && table_desc(i)->help) ImGui::SetTooltip("%s", table_desc(i)->help);
        }
        ImGui::EndCombo();
    }
}

void mg_metadata_view_draw() {
    if (!ui_begin_panel(PANEL_METADATA)) return;
    Session* s = ui_ses();
    Doc* d = ui_doc();
    if (!s || !s->loaded || !d) { ui_waiting_text(); ImGui::End(); return; }
    refresh(s);
    if (s_md.cur == NONE) {
        ImGui::PushTextWrapPos(0.0f);
        ImGui::TextDisabled("No metadata tables for this program (bytecode modules, .NET assemblies, installers and containers "
                            "have them).");
        ImGui::PopTextWrapPos();
        ImGui::End();
        return;
    }
    const f32 em = ImGui::GetFontSize();
    table_picker();
    ImGui::SameLine();
    if (s_md.filter_focus) { ImGui::SetKeyboardFocusHere(); s_md.filter_focus = false; }
    const f32 avail = ImGui::GetContentRegionAvail().x;
    ImGui::SetNextItemWidth(avail > em * 10 ? avail : em * 10);
    s_md.filter.DrawWithHint("##mdfilter", "Filter rows (any cell)    a,b = either    -x = exclude");
    if (ImGui::IsItemActive() && (ImGui::IsKeyPressed(ImGuiKey_DownArrow) || ImGui::IsKeyPressed(ImGuiKey_Enter))) ImGui::ClearActiveID();
    if (strcmp(s_md.shown_filter, s_md.filter.InputBuf) || s_md.view_for != s_md.cur) s_md.view_dirty = true;
    if (s_md.view_dirty) rebuild_view();
    const MfTableDesc* t = table_desc(s_md.cur);
    ImGui::TextDisabled("%u of %u rows    %s", s_md.rows.count, s_md.tables.data[s_md.cur].rows, t->help ? t->help : "");

    const u32 cols = t->col_count < 64 ? t->col_count : 64;
    if (!cols) { ImGui::End(); return; }
    const ImGuiTableFlags tf = ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_ScrollX | ImGuiTableFlags_Resizable |
                               ImGuiTableFlags_Reorderable | ImGuiTableFlags_Hideable | ImGuiTableFlags_Sortable |
                               ImGuiTableFlags_SortTristate | ImGuiTableFlags_SizingFixedFit;
    char id[220];
    snprintf(id, sizeof(id), "##md_%s", s_md.cur_name);         // per table: its own widths / order / sort
    if (ImGui::BeginTable(id, (int)cols, tf)) {
        ImGui::TableSetupScrollFreeze(1, 1);
        const f32 cw = ImGui::GetFontSize() * 0.6f;
        for (u32 c = 0; c < cols; ++c) {
            const i32 w = t->cols[c].width < 0 ? -t->cols[c].width : t->cols[c].width;
            const f32 chars = w ? (f32)(w < 6 ? 6 : w) : 28.0f;
            ImGui::TableSetupColumn(t->cols[c].name, ImGuiTableColumnFlags_WidthFixed, (chars + 1.0f) * cw);
        }
        ImGui::TableHeadersRow();
        if (ImGuiTableSortSpecs* ss = ImGui::TableGetSortSpecs(); ss && ss->SpecsDirty) {
            const i32 col = ss->SpecsCount ? ss->Specs[0].ColumnIndex : -1;
            const bool desc = ss->SpecsCount && ss->Specs[0].SortDirection == ImGuiSortDirection_Descending;
            if (col != s_md.sort_col || desc != s_md.sort_desc) {
                s_md.sort_col = col;
                s_md.sort_desc = desc;
                if (col < 0) rebuild_view();        // back to file order
                else sort_rows(s_md.cur);
            }
            ss->SpecsDirty = false;
        }
        ListNav* l = &d->lists[PANEL_METADATA];
        l->count = s_md.rows.count;
        if (l->sel >= l->count) l->sel = l->count ? l->count - 1 : 0;
        l->page = (u32)(ImGui::GetWindowHeight() / (ImGui::GetTextLineHeight() + ImGui::GetStyle().CellPadding.y * 2.0f));
        l->page = l->page > 3 ? l->page - 3 : 1;
        ImGui::PushFont(ui_mono(), 0.0f);
        ImGuiListClipper clip;
        clip.Begin((int)s_md.rows.count);
        if (l->scroll && s_md.rows.count) clip.IncludeItemByIndex((int)l->sel);
        char text[512];
        Rva go = RVA_NONE;
        while (clip.Step()) {
            for (int r = clip.DisplayStart; r < clip.DisplayEnd; ++r) {
                const u32 row = s_md.rows.data[r];
                ImGui::TableNextRow();
                for (u32 c = 0; c < cols; ++c) {
                    if (!ImGui::TableSetColumnIndex((int)c)) continue;
                    MfCell cell;
                    const char* txt = cell_text(s_md.cur, row, c, &cell, text, sizeof(text));
                    if (c == 0) {
                        ImGui::PushID(r);
                        const bool sel = (u32)r == l->sel;
                        if (ImGui::Selectable(txt[0] ? txt : " ", sel, ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowDoubleClick)) {
                            l->sel = (u32)r;
                            if (ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left)) go = row_address(s_md.cur, row);
                        }
                        if (ImGui::BeginPopupContextItem("##ctx")) {
                            l->sel = (u32)r;
                            const Rva at = row_address(s_md.cur, row);
                            if (ImGui::MenuItem("Go to the address", "Enter", false, at != RVA_NONE)) go = at;
                            if (ImGui::MenuItem("Copy row", "Ctrl+C")) copy_row(s_md.cur, row);
                            if (ImGui::MenuItem("Copy cell")) ui_copy_text(txt);
                            ImGui::EndPopup();
                        }
                        if (sel) {
                            if (l->scroll) { ImGui::ScrollToItem(ImGuiScrollFlags_KeepVisibleEdgeY); l->scroll = false; }
                            if (l->activate) { l->activate = false; go = row_address(s_md.cur, row); }
                            if (l->copy) { l->copy = false; copy_row(s_md.cur, row); }
                        }
                        ImGui::PopID();
                    } else if (t->cols[c].type == MFC_RVA && (Rva)cell.num != RVA_NONE) {
                        ImGui::TextColored(ImGui::ColorConvertU32ToFloat4(g_syn.label), "%s", txt);
                        if (ImGui::IsItemHovered(ImGuiHoveredFlags_DelayNormal) && image_segment_at(s_md.src.img, (Rva)cell.num))
                            listing_preview_tooltip((Rva)cell.num);
                    } else if (t->cols[c].type == MFC_STR) {
                        ImGui::TextUnformatted(txt);
                        if (ImGui::IsItemHovered(ImGuiHoveredFlags_DelayNormal) && ImGui::CalcTextSize(txt).x > ImGui::GetColumnWidth())
                            ImGui::SetTooltip("%s", txt);
                    } else {        // numbers right-aligned
                        const f32 tw = ImGui::CalcTextSize(txt).x, colw = ImGui::GetColumnWidth();
                        if (tw < colw) ImGui::SetCursorPosX(ImGui::GetCursorPosX() + colw - tw);
                        ImGui::TextUnformatted(txt);
                    }
                }
            }
        }
        l->scroll = l->moved = l->activate = l->copy = false;
        ImGui::PopFont();
        ImGui::EndTable();
        if (go != RVA_NONE) ui_navigate(go);
    }
    ImGui::End();
}

const char* mg_metadata_state(char* buf, u32 cap) {
    const Doc* d = ui_doc();
    snprintf(buf, cap, "metadata: tables=%u table=\"%s\" rows=%u shown=%u sort=%d%s sel=%u filter=\"%s\"", s_md.tables.count,
             s_md.cur != NONE ? s_md.cur_name : "", s_md.cur != NONE ? s_md.tables.data[s_md.cur].rows : 0, s_md.rows.count, s_md.sort_col,
             s_md.sort_desc ? "d" : "a", d ? d->lists[PANEL_METADATA].sel : 0, s_md.filter.InputBuf);
    return buf;
}
