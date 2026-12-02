// Diff window: tables on the left (matches, unmatched A / B), the selected pair's instruction diff on the right.
#include "app/diff_view.h"
#include "app/theme.h"
#include "imgui.h"
#include <stdio.h>
#include <string.h>

namespace {
struct DiffView {
    const DiffResult* r;
    u32 selected;                 // match index or NONE
    u32 diffed;                   // match index whose FuncDiff is cached
    FuncDiff fd;
    bool only_changed;
    char filter[128];
    bool clicked;                 // a match was clicked (diff_view_take_click)
    bool port_requested;          // "Port annotations" was clicked (diff_view_take_port)
    bool port_overwrite;
    char port_result[200];        // last result line (diff_view_set_port_result)
};
}   // namespace

static DiffView s_dv = { nullptr, NONE, NONE };

static const ImGuiTableFlags TABLE = ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerV | ImGuiTableFlags_ScrollY |
                                     ImGuiTableFlags_Resizable | ImGuiTableFlags_SizingFixedFit;

static ImU32 line_color(u8 kind) {
    switch (kind) {
        case LINE_CHANGED: return IM_COL32(200, 160, 40, 60);
        case LINE_REMOVED: return IM_COL32(220, 60, 60, 60);
        case LINE_ADDED: return IM_COL32(60, 180, 80, 60);
        default: return 0;
    }
}

static bool name_passes(const char* a, const char* b) {
    if (!s_dv.filter[0]) return true;
    return (a && strstr(a, s_dv.filter)) || (b && strstr(b, s_dv.filter));
}

static void draw_matches(const DiffResult* r) {
    char na[256], nb[256];
    if (!ImGui::BeginTable("##matches", 5, TABLE)) return;
    ImGui::TableSetupScrollFreeze(0, 1);
    ImGui::TableSetupColumn("A");
    ImGui::TableSetupColumn("B");
    ImGui::TableSetupColumn("round");
    ImGui::TableSetupColumn("score");
    ImGui::TableSetupColumn("");
    theme_table_headers();
    // Visible rows (filtered), rebuilt each frame; matches stay in discovery order.
    static Vec<u32> rows = {};
    rows.count = 0;
    for (u32 i = 0; i < r->matches.count; ++i) {
        const DiffMatch& m = r->matches.data[i];
        if (s_dv.only_changed && m.identical) continue;
        if (s_dv.filter[0] && !name_passes(an_func_name(r->a, m.a, na, sizeof(na)), an_func_name(r->b, m.b, nb, sizeof(nb)))) continue;
        vec_push(&rows, i);
    }
    ImGuiListClipper clip;
    clip.Begin((int)rows.count);
    while (clip.Step())
        for (int row = clip.DisplayStart; row < clip.DisplayEnd; ++row) {
            const u32 i = rows.data[row];
            const DiffMatch& m = r->matches.data[i];
            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            char label[300];
            snprintf(label, sizeof(label), "%s##m%u", an_func_name(r->a, m.a, na, sizeof(na)), i);
            if (ImGui::Selectable(label, s_dv.selected == i, ImGuiSelectableFlags_SpanAllColumns)) { s_dv.selected = i; s_dv.clicked = true; }
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(an_func_name(r->b, m.b, nb, sizeof(nb)));
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(match_round_name(m.round));
            ImGui::TableNextColumn();
            ImGui::Text("%.3f", m.score);
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(m.identical ? "=" : "changed");
        }
    ImGui::EndTable();
}

static void draw_unmatched(const Analysis* a, const Vec<u32>* ids, const char* id) {
    char name[256];
    if (!ImGui::BeginTable(id, 3, TABLE)) return;
    ImGui::TableSetupScrollFreeze(0, 1);
    ImGui::TableSetupColumn("function");
    ImGui::TableSetupColumn("address");
    ImGui::TableSetupColumn("insns");
    theme_table_headers();
    ImGuiListClipper clip;
    clip.Begin((int)ids->count);
    while (clip.Step())
        for (int row = clip.DisplayStart; row < clip.DisplayEnd; ++row) {
            const Func& f = a->funcs[ids->data[row]];
            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(an_func_name(a, ids->data[row], name, sizeof(name)));
            ImGui::TableNextColumn();
            ImGui::Text("%llX", (unsigned long long)program_va(a->prog, f.start));
            ImGui::TableNextColumn();
            ImGui::Text("%u", f.insn_count);
        }
    ImGui::EndTable();
}

static void draw_func_diff(const DiffResult* r, ImFont* mono) {
    if (s_dv.selected >= r->matches.count) {
        ImGui::TextDisabled("Select a matched function.");
        return;
    }
    const DiffMatch& m = r->matches.data[s_dv.selected];
    if (s_dv.diffed != s_dv.selected) {
        func_diff_free(&s_dv.fd);
        s_dv.diffed = func_diff(&s_dv.fd, r->a, m.a, r->b, m.b) ? s_dv.selected : NONE;
    }
    if (s_dv.diffed == NONE) return;
    const FuncDiff& d = s_dv.fd;
    ImGui::Text("%u blocks   same %u   changed %u   removed %u   added %u", d.blocks.count, d.same, d.changed, d.removed, d.added);
    if (!ImGui::BeginTable("##lines", 4, TABLE)) return;
    ImGui::TableSetupScrollFreeze(0, 1);
    ImGui::TableSetupColumn("A");
    ImGui::TableSetupColumn("", ImGuiTableColumnFlags_WidthStretch);
    ImGui::TableSetupColumn("B");
    ImGui::TableSetupColumn(" ", ImGuiTableColumnFlags_WidthStretch);
    theme_table_headers();
    if (mono) ImGui::PushFont(mono, 0.0f);
    char text[192];
    ImGuiListClipper clip;
    clip.Begin((int)d.lines.count);
    while (clip.Step())
        for (int row = clip.DisplayStart; row < clip.DisplayEnd; ++row) {
            const LineDiff& l = d.lines.data[row];
            ImGui::TableNextRow();
            if (const ImU32 c = line_color(l.kind)) ImGui::TableSetBgColor(ImGuiTableBgTarget_RowBg1, c);
            const bool block_start = row == 0 || d.lines.data[row - 1].block_match != l.block_match;
            if (block_start) ImGui::TableSetBgColor(ImGuiTableBgTarget_RowBg0, IM_COL32(128, 128, 128, 30));
            for (u32 side = 0; side < 2; ++side) {
                const Analysis* an = side ? r->b : r->a;
                const Rva rva = side ? l.b : l.a;
                ImGui::TableNextColumn();
                if (rva == RVA_NONE) { ImGui::TableNextColumn(); continue; }
                ImGui::Text("%llX", (unsigned long long)program_va(an->prog, rva));
                ImGui::TableNextColumn();
                an_format_insn(an, rva, text, sizeof(text));
                ImGui::TextUnformatted(text);
            }
        }
    if (mono) ImGui::PopFont();
    ImGui::EndTable();
}

void diff_view_draw(const DiffResult* r, ImFont* mono, bool* open) {
    if (s_dv.r != r) {
        func_diff_free(&s_dv.fd);
        s_dv.r = r;
        s_dv.selected = s_dv.diffed = NONE;
    }
    if (!ImGui::Begin("Diff", open)) { ImGui::End(); return; }
    if (!r) {
        ImGui::TextDisabled("No diff.");
        ImGui::End();
        return;
    }
    ImGui::Text("A %u functions   B %u functions   matched %u (changed %u)   only in A %u   only in B %u   %.0f ms", r->fa.count,
                r->fb.count, r->matches.count, r->changed, r->unmatched_a.count, r->unmatched_b.count, r->ms_features + r->ms_match);
    ImGui::SetNextItemWidth(220.0f);
    ImGui::InputTextWithHint("##filter", "filter names", s_dv.filter, sizeof(s_dv.filter));
    ImGui::SameLine();
    ImGui::Checkbox("changed only", &s_dv.only_changed);
    ImGui::SameLine();
    if (ImGui::Button("Port annotations from B")) s_dv.port_requested = true;
    if (ImGui::IsItemHovered())
        ImGui::SetTooltip("Copy B's user names, comments and prototypes (its .pgdb) to the matching places here, one undo step");
    ImGui::SameLine();
    ImGui::Checkbox("overwrite", &s_dv.port_overwrite);
    if (s_dv.port_result[0]) {
        ImGui::SameLine();
        ImGui::TextDisabled("%s", s_dv.port_result);
    }

    const float left = ImGui::GetContentRegionAvail().x * 0.42f;
    if (ImGui::BeginChild("##tables", ImVec2(left, 0), ImGuiChildFlags_ResizeX)) {
        if (ImGui::BeginTabBar("##difftabs")) {
            if (ImGui::BeginTabItem("Matched")) { draw_matches(r); ImGui::EndTabItem(); }
            char label[64];
            snprintf(label, sizeof(label), "Only in A (%u)###ua", r->unmatched_a.count);
            if (ImGui::BeginTabItem(label)) { draw_unmatched(r->a, &r->unmatched_a, "##ua"); ImGui::EndTabItem(); }
            snprintf(label, sizeof(label), "Only in B (%u)###ub", r->unmatched_b.count);
            if (ImGui::BeginTabItem(label)) { draw_unmatched(r->b, &r->unmatched_b, "##ub"); ImGui::EndTabItem(); }
            ImGui::EndTabBar();
        }
    }
    ImGui::EndChild();
    ImGui::SameLine();
    if (ImGui::BeginChild("##funcdiff")) draw_func_diff(r, mono);
    ImGui::EndChild();
    ImGui::End();
}

bool diff_view_take_click(u32* match) {
    if (!s_dv.clicked || s_dv.selected == NONE) return false;
    s_dv.clicked = false;
    *match = s_dv.selected;
    return true;
}

bool diff_view_take_port(bool* overwrite) {
    if (!s_dv.port_requested) return false;
    s_dv.port_requested = false;
    if (overwrite) *overwrite = s_dv.port_overwrite;
    return true;
}

void diff_view_set_port_result(const char* text) {
    snprintf(s_dv.port_result, sizeof(s_dv.port_result), "%s", text ? text : "");
}

void diff_view_reset() {
    func_diff_free(&s_dv.fd);
    s_dv.r = nullptr;
    s_dv.selected = s_dv.diffed = NONE;
    s_dv.clicked = false;
    s_dv.port_requested = false;
    s_dv.port_result[0] = 0;
}
