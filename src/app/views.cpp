#include "app/views.h"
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
static bool s_layout_built;
static bool s_show_demo;

// Navigation: the cursor is an address (code or data). The listing shows it when it is code; the Xrefs panel
// always follows it. History holds addresses, so it survives generation changes.
static constexpr u32 HISTORY_MAX = 256;
struct Nav {
    Rva cursor;
    bool scroll;                // bring the cursor into view in the listing this frame
    Rva history[HISTORY_MAX];
    u32 history_count;
    char goto_buf[256];
    bool goto_open;
};
static Nav s_nav;

// Filtered row lists, rebuilt when the generation or the filter text changes.
struct RowCache {
    u32 generation;
    char filter[256];
    bool valid;
    Vec<u32> rows;
};
static ImGuiTextFilter s_fn_filter, s_str_filter, s_imp_filter, s_exp_filter;
static RowCache s_fn_rows, s_str_rows;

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

// ---- navigation ------------------------------------------------------------------------------------

static void navigate(Rva rva) {
    if (!g_ses.loaded || rva == RVA_NONE) return;
    if (s_nav.history_count == HISTORY_MAX) {
        memmove(s_nav.history, s_nav.history + 1, (HISTORY_MAX - 1) * sizeof(Rva));
        --s_nav.history_count;
    }
    if (s_nav.cursor != rva) s_nav.history[s_nav.history_count++] = s_nav.cursor;
    s_nav.cursor = rva;
    s_nav.scroll = true;
}

static void navigate_back() {
    if (!s_nav.history_count) return;
    s_nav.cursor = s_nav.history[--s_nav.history_count];
    s_nav.scroll = true;
}

static void select_address(Rva rva) {        // move the cursor without a history entry or listing scroll
    s_nav.cursor = rva;
}

bool views_open(const wchar_t* path) {
    char err[256];
    s_nav = {};
    if (!session_open(path, err, sizeof(err))) {
        char path8[1024];
        utf8_from_wide(path8, sizeof(path8), path);
        snprintf(s_error, sizeof(s_error), "%s\n\n%s", path8, err);
        s_error_popup = true;
        return false;
    }
    s_nav.cursor = g_ses.prog.img.entry != RVA_NONE ? g_ses.prog.img.entry : 0;
    s_nav.scroll = true;
    return true;
}

void views_close() {
    session_close();
    s_nav = {};
}

bool views_take_open_dialog() {
    const bool r = s_open_dialog;
    s_open_dialog = false;
    return r;
}

void views_on_generation() {
    s_nav.scroll = true;        // the listing's rows changed: find the cursor again
}

// ---- helpers ---------------------------------------------------------------------------------------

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

static bool begin_panel(const char* name) {
    if (!ImGui::Begin(name)) { ImGui::End(); return false; }
    return true;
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

// ---- panels ----------------------------------------------------------------------------------------

static void draw_info() {
    if (!begin_panel("Info")) return;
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
        ImGui::Text("Analysis   %.1f ms (%u rounds)", g_ses.analysis_ms, a->stats.rounds);
    } else {
        waiting_text();
    }
    ImGui::End();
}

static void draw_segments() {
    if (!begin_panel("Segments")) return;
    if (g_ses.loaded && ImGui::BeginTable("##segs", 4, ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable)) {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("Name");
        ImGui::TableSetupColumn("Start");
        ImGui::TableSetupColumn("Size");
        ImGui::TableSetupColumn("Flags");
        ImGui::TableHeadersRow();
        ImGui::PushFont(s_font_mono, 0.0f);
        for (u32 i = 0; i < g_ses.prog.img.seg_count; ++i) {
            const Segment* s = &g_ses.prog.img.segs[i];
            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            ImGui::PushID((int)i);
            if (ImGui::Selectable(s->name, false, ImGuiSelectableFlags_SpanAllColumns)) navigate(s->rva);
            ImGui::PopID();
            ImGui::TableNextColumn();
            ImGui::Text("%016llX", (unsigned long long)va(s->rva));
            ImGui::TableNextColumn();
            ImGui::Text("%X", s->vsize);
            ImGui::TableNextColumn();
            ImGui::Text("%c%c%c", (s->flags & SEG_READ) ? 'r' : '-', (s->flags & SEG_WRITE) ? 'w' : '-', (s->flags & SEG_EXEC) ? 'x' : '-');
        }
        ImGui::PopFont();
        ImGui::EndTable();
    }
    ImGui::End();
}

static void draw_imports() {
    if (!begin_panel("Imports")) return;
    if (g_ses.loaded) {
        ImGui::SetNextItemWidth(-FLT_MIN);
        s_imp_filter.Draw("##filter");
        const ImGuiTableFlags flags = ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable | ImGuiTableFlags_SizingFixedFit;
        if (ImGui::BeginTable("##imps", 3, flags)) {
            ImGui::TableSetupScrollFreeze(0, 1);
            ImGui::TableSetupColumn("IAT slot");
            ImGui::TableSetupColumn("DLL");
            ImGui::TableSetupColumn("Name", ImGuiTableColumnFlags_WidthStretch);
            ImGui::TableHeadersRow();
            ImGui::PushFont(s_font_mono, 0.0f);
            for (u32 i = 0; i < g_ses.prog.img.import_count; ++i) {
                const Import* im = &g_ses.prog.img.imports[i];
                const char* name = im->name ? im->name : "";
                if (!s_imp_filter.PassFilter(name) && !s_imp_filter.PassFilter(im->dll)) continue;
                ImGui::TableNextRow();
                ImGui::TableNextColumn();
                char addr[24];
                snprintf(addr, sizeof(addr), "%016llX", (unsigned long long)va(im->iat));
                ImGui::PushID((int)i);
                if (ImGui::Selectable(addr, s_nav.cursor == im->iat, ImGuiSelectableFlags_SpanAllColumns)) select_address(im->iat);
                ImGui::PopID();
                ImGui::TableNextColumn();
                ImGui::TextUnformatted(im->dll);
                ImGui::TableNextColumn();
                if (im->by_ordinal || !im->name) ImGui::Text("#%u", im->ordinal);
                else ImGui::TextUnformatted(name);
            }
            ImGui::PopFont();
            ImGui::EndTable();
        }
    }
    ImGui::End();
}

static void draw_exports() {
    if (!begin_panel("Exports")) return;
    if (g_ses.loaded) {
        ImGui::SetNextItemWidth(-FLT_MIN);
        s_exp_filter.Draw("##filter");
        const ImGuiTableFlags flags = ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable | ImGuiTableFlags_SizingFixedFit;
        if (ImGui::BeginTable("##exps", 3, flags)) {
            ImGui::TableSetupScrollFreeze(0, 1);
            ImGui::TableSetupColumn("Address");
            ImGui::TableSetupColumn("Ord");
            ImGui::TableSetupColumn("Name", ImGuiTableColumnFlags_WidthStretch);
            ImGui::TableHeadersRow();
            ImGui::PushFont(s_font_mono, 0.0f);
            for (u32 i = 0; i < g_ses.prog.img.export_count; ++i) {
                const Export* e = &g_ses.prog.img.exports[i];
                const char* name = e->name ? e->name : "";
                if (!s_exp_filter.PassFilter(name)) continue;
                ImGui::TableNextRow();
                ImGui::TableNextColumn();
                char addr[32];
                if (e->forward) snprintf(addr, sizeof(addr), "forward");
                else snprintf(addr, sizeof(addr), "%016llX", (unsigned long long)va(e->rva));
                ImGui::PushID((int)i);
                if (ImGui::Selectable(addr, false, ImGuiSelectableFlags_SpanAllColumns) && !e->forward) navigate(e->rva);
                ImGui::PopID();
                ImGui::TableNextColumn();
                ImGui::Text("%u", e->ordinal);
                ImGui::TableNextColumn();
                if (e->forward) ImGui::Text("%s -> %s", name, e->forward);
                else ImGui::TextUnformatted(name);
            }
            ImGui::PopFont();
            ImGui::EndTable();
        }
    }
    ImGui::End();
}

static void draw_functions() {
    if (!begin_panel("Functions")) return;
    const Analysis* a = g_ses.an;
    if (!a) { waiting_text(); ImGui::End(); return; }
    ImGui::SetNextItemWidth(-FLT_MIN);
    s_fn_filter.Draw("##filter");
    char name[256], flags[16];
    refresh_rows(&s_fn_rows, s_fn_filter, a->func_count, [&](u32 f) {
        return s_fn_filter.PassFilter(an_func_name(a, f, name, sizeof(name)));
    });
    ImGui::TextDisabled("%u of %u", s_fn_rows.rows.count, a->func_count);
    const ImGuiTableFlags tf = ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable | ImGuiTableFlags_SizingFixedFit;
    if (ImGui::BeginTable("##funcs", 4, tf)) {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("Name", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableSetupColumn("Address");
        ImGui::TableSetupColumn("Size");
        ImGui::TableSetupColumn("Flags");
        ImGui::TableHeadersRow();
        ImGui::PushFont(s_font_mono, 0.0f);
        const u32 cur = an_func_containing(a, s_nav.cursor);
        ImGuiListClipper clip;
        clip.Begin((int)s_fn_rows.rows.count);
        while (clip.Step()) {
            for (int r = clip.DisplayStart; r < clip.DisplayEnd; ++r) {
                const u32 f = s_fn_rows.rows.data[r];
                const Func& fn = a->funcs[f];
                ImGui::TableNextRow();
                ImGui::TableNextColumn();
                ImGui::PushID((int)f);
                if (ImGui::Selectable(an_func_name(a, f, name, sizeof(name)), f == cur, ImGuiSelectableFlags_SpanAllColumns)) navigate(fn.start);
                ImGui::PopID();
                ImGui::TableNextColumn();
                ImGui::TextDisabled("%016llX", (unsigned long long)va(fn.start));
                ImGui::TableNextColumn();
                ImGui::Text("%X", fn.end - fn.start);
                ImGui::TableNextColumn();
                ImGui::TextDisabled("%s", func_flag_letters(fn.flags, flags, sizeof(flags)));
            }
        }
        ImGui::PopFont();
        ImGui::EndTable();
    }
    ImGui::End();
}

static void draw_strings() {
    if (!begin_panel("Strings")) return;
    const Analysis* a = g_ses.an;
    if (!a) { waiting_text(); ImGui::End(); return; }
    ImGui::SetNextItemWidth(-FLT_MIN);
    s_str_filter.Draw("##filter");
    char text[512];
    refresh_rows(&s_str_rows, s_str_filter, a->string_count, [&](u32 s) {
        if (!s_str_filter.IsActive()) return true;
        an_string_text(a, s, text, sizeof(text));
        return s_str_filter.PassFilter(text);
    });
    ImGui::TextDisabled("%u of %u", s_str_rows.rows.count, a->string_count);
    const ImGuiTableFlags tf = ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable | ImGuiTableFlags_SizingFixedFit;
    if (ImGui::BeginTable("##strings", 3, tf)) {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("Address");
        ImGui::TableSetupColumn("Refs");
        ImGui::TableSetupColumn("String", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableHeadersRow();
        ImGui::PushFont(s_font_mono, 0.0f);
        ImGuiListClipper clip;
        clip.Begin((int)s_str_rows.rows.count);
        char addr[24];
        while (clip.Step()) {
            for (int r = clip.DisplayStart; r < clip.DisplayEnd; ++r) {
                const u32 s = s_str_rows.rows.data[r];
                const StrLit& sl = a->strings[s];
                ImGui::TableNextRow();
                ImGui::TableNextColumn();
                snprintf(addr, sizeof(addr), "%016llX", (unsigned long long)va(sl.rva));
                ImGui::PushID((int)s);
                // Click: select (the Xrefs panel shows who uses it). Double-click: go to the first reference.
                if (ImGui::Selectable(addr, s_nav.cursor == sl.rva, ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowDoubleClick)) {
                    select_address(sl.rva);
                    u32 first;
                    if (ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left) && an_xrefs_to(a, sl.rva, &first)) navigate(a->xrefs[first].from);
                }
                ImGui::PopID();
                ImGui::TableNextColumn();
                u32 first;
                ImGui::Text("%u", an_xrefs_to(a, sl.rva, &first));
                ImGui::TableNextColumn();
                an_string_text(a, s, text, sizeof(text));
                ImGui::TextColored(COL_STRING, "%s%s", sl.enc == STR_UTF16 ? "L" : "", text);
            }
        }
        ImGui::PopFont();
        ImGui::EndTable();
    }
    ImGui::End();
}

// References to the cursor (and to its function), and from the cursor's instruction.
static void draw_xrefs() {
    if (!begin_panel("Xrefs")) return;
    const Analysis* a = g_ses.an;
    if (!a) { waiting_text(); ImGui::End(); return; }
    char name[256], fname[256];
    ImGui::PushFont(s_font_mono, 0.0f);
    auto list_to = [&](Rva rva, const char* what) {
        u32 first;
        const u32 n = an_xrefs_to(a, rva, &first);
        const char* label = an_name_at(a, rva, name, sizeof(name));
        ImGui::TextColored(COL_COMMENT, "%u references to %s %s", n, what, label ? label : "");
        for (u32 i = 0; i < n; ++i) {
            const Xref& x = a->xrefs[first + i];
            const u32 f = an_func_containing(a, x.from);
            char line[400];
            snprintf(line, sizeof(line), "%-6s %016llX  %s", xref_kind_name(x.kind), (unsigned long long)va(x.from),
                     f != NONE ? an_func_name(a, f, fname, sizeof(fname)) : "");
            ImGui::PushID((int)(first + i));
            if (ImGui::Selectable(line)) navigate(x.from);
            ImGui::PopID();
        }
    };
    const Rva cur = s_nav.cursor;
    list_to(cur, "");
    const u32 f = an_func_containing(a, cur);
    if (f != NONE && a->funcs[f].start != cur) {
        ImGui::Spacing();
        list_to(a->funcs[f].start, "function");
    }
    u32 first;
    const u32 n = an_xrefs_from(a, cur, &first);
    if (n) {
        ImGui::Spacing();
        ImGui::TextColored(COL_COMMENT, "%u references from here", n);
        for (u32 i = 0; i < n; ++i) {
            const Xref& x = a->xrefs[a->xrefs_by_from[first + i]];
            const char* to = an_name_at(a, x.to, name, sizeof(name));
            char line[400];
            snprintf(line, sizeof(line), "%-6s %016llX  %s", xref_kind_name(x.kind), (unsigned long long)va(x.to), to ? to : "");
            ImGui::PushID((int)(100000000 + first + i));
            if (ImGui::Selectable(line)) navigate(x.to);
            ImGui::PopID();
        }
    }
    ImGui::PopFont();
    ImGui::End();
}

static void draw_listing() {
    if (!begin_panel("Listing")) return;
    const Analysis* a = g_ses.an;
    if (!g_ses.loaded) {
        ImGui::TextDisabled("Open a file: File > Open (Ctrl+O), drag & drop, or pass it on the command line.");
        ImGui::End();
        return;
    }
    if (!a) { waiting_text(); ImGui::End(); return; }

    u32 cur_row = an_insn_containing(a, s_nav.cursor);
    // Keys while the listing is focused: G go to, Esc / Alt+Left back, Up / Down move, Enter follow, X xrefs.
    if (ImGui::IsWindowFocused(ImGuiFocusedFlags_ChildWindows) && !ImGui::GetIO().WantTextInput) {
        if (ImGui::IsKeyPressed(ImGuiKey_G)) { s_nav.goto_open = true; s_nav.goto_buf[0] = 0; }
        if (ImGui::IsKeyPressed(ImGuiKey_X)) ImGui::SetWindowFocus("Xrefs");
        if (ImGui::IsKeyPressed(ImGuiKey_Escape) || (ImGui::GetIO().KeyAlt && ImGui::IsKeyPressed(ImGuiKey_LeftArrow))) navigate_back();
        if (cur_row != NONE) {
            if (ImGui::IsKeyPressed(ImGuiKey_DownArrow) && cur_row + 1 < a->insn_count) { select_address(a->insns[cur_row + 1].rva); s_nav.scroll = true; }
            if (ImGui::IsKeyPressed(ImGuiKey_UpArrow) && cur_row > 0) { select_address(a->insns[cur_row - 1].rva); s_nav.scroll = true; }
            if (ImGui::IsKeyPressed(ImGuiKey_Enter) && a->insns[cur_row].target != RVA_NONE) navigate(a->insns[cur_row].target);
        }
        cur_row = an_insn_containing(a, s_nav.cursor);
    }

    ImGui::PushFont(s_font_mono, 0.0f);
    const ImGuiTableFlags flags = ImGuiTableFlags_ScrollY | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable | ImGuiTableFlags_SizingFixedFit;
    if (ImGui::BeginTable("##listing", 5, flags)) {
        ImGui::TableSetupColumn("Address");
        ImGui::TableSetupColumn("Bytes");
        ImGui::TableSetupColumn("Label");
        ImGui::TableSetupColumn("Instruction");
        ImGui::TableSetupColumn("Comment", ImGuiTableColumnFlags_WidthStretch);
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
                    ImGui::SetScrollHereY(0.25f);
                    s_nav.scroll = false;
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
    if (cur_row == NONE) s_nav.scroll = false;      // cursor on data: nothing to scroll to

    if (s_nav.goto_open) {
        ImGui::OpenPopup("Go to");
        s_nav.goto_open = false;
    }
    if (ImGui::BeginPopupModal("Go to", nullptr, ImGuiWindowFlags_AlwaysAutoResize)) {
        ImGui::TextUnformatted("Address (hex) or name:");
        if (ImGui::IsWindowAppearing()) ImGui::SetKeyboardFocusHere();
        const bool enter = ImGui::InputText("##goto", s_nav.goto_buf, sizeof(s_nav.goto_buf), ImGuiInputTextFlags_EnterReturnsTrue);
        const Rva rva = s_nav.goto_buf[0] ? an_resolve(a, s_nav.goto_buf) : RVA_NONE;
        if (rva == RVA_NONE && s_nav.goto_buf[0]) ImGui::TextDisabled("not found");
        if ((enter || ImGui::Button("Go")) && rva != RVA_NONE) {
            navigate(rva);
            ImGui::CloseCurrentPopup();
        }
        ImGui::SameLine();
        if (ImGui::Button("Cancel") || ImGui::IsKeyPressed(ImGuiKey_Escape)) ImGui::CloseCurrentPopup();
        ImGui::EndPopup();
    }
    ImGui::End();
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
            ImGui::EndMenuBar();
        }
    }
    ImGui::End();
}

static void draw_menu(bool* quit) {
    if (ImGui::Shortcut(ImGuiMod_Ctrl | ImGuiKey_O, ImGuiInputFlags_RouteGlobal)) s_open_dialog = true;
    if (!ImGui::BeginMainMenuBar()) return;
    const bool ready = g_ses.an != nullptr;
    if (ImGui::BeginMenu("File")) {
        if (ImGui::MenuItem("Open...", "Ctrl+O")) s_open_dialog = true;
        if (ImGui::MenuItem("Close", nullptr, false, g_ses.loaded)) views_close();
        ImGui::Separator();
        if (ImGui::MenuItem("Exit", "Alt+F4")) *quit = true;
        ImGui::EndMenu();
    }
    if (ImGui::BeginMenu("Navigate")) {
        if (ImGui::MenuItem("Go to...", "G", false, ready)) { s_nav.goto_open = true; s_nav.goto_buf[0] = 0; }
        if (ImGui::MenuItem("Back", "Esc", false, s_nav.history_count > 0)) navigate_back();
        if (ImGui::MenuItem("Entry point", nullptr, false, g_ses.loaded && g_ses.prog.img.entry != RVA_NONE)) navigate(g_ses.prog.img.entry);
        ImGui::EndMenu();
    }
    if (ImGui::BeginMenu("View")) {
        if (ImGui::MenuItem("Reset layout")) s_layout_built = false;
        ImGui::MenuItem("ImGui demo", nullptr, &s_show_demo);
        ImGui::EndMenu();
    }
    ImGui::EndMainMenuBar();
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
    ImGui::DockBuilderFinish(dock);
}

void views_draw(bool* quit) {
    draw_menu(quit);
    draw_status_bar();
    const ImGuiID dock = ImGui::DockSpaceOverViewport(0, ImGui::GetMainViewport());
    if (!s_layout_built) {
        build_layout(dock);
        s_layout_built = true;
    }
    // In a fresh layout the first window submitted to a dock node is its selected tab: Info, Functions.
    draw_info();
    draw_segments();
    draw_functions();
    draw_strings();
    draw_imports();
    draw_exports();
    draw_xrefs();
    draw_listing();
    if (s_show_demo) ImGui::ShowDemoWindow(&s_show_demo);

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
