// Type manager panel: list (filter by name), C definition and layout of the selected type.
#include "app/types_view.h"
#include "app/theme.h"
#include "imgui.h"
#include <stdio.h>
#include <string.h>

static char lower(char c) { return c >= 'A' && c <= 'Z' ? (char)(c + 32) : c; }

static bool contains_ci(const char* s, const char* q) {
    if (!q[0]) return true;
    for (; *s; ++s) {
        u32 i = 0;
        while (q[i] && lower(s[i]) == lower(q[i])) ++i;
        if (!q[i]) return true;
    }
    return false;
}

static const char* kind_label(u8 kind) {
    switch (kind) {
    case TK_STRUCT: return "struct";
    case TK_UNION: return "union";
    case TK_ENUM: return "enum";
    case TK_TYPEDEF: return "typedef";
    default: return "";
    }
}

static void rebuild_rows(const TypeTable* t, TypesViewState* st) {
    st->rows.count = 0;
    for (u32 id = T_BUILTIN_COUNT; id < t->types.count; ++id) {
        const Type& x = t->types.data[id];
        if (!x.name || (x.flags & TF_DELETED)) continue;
        if (x.kind != TK_STRUCT && x.kind != TK_UNION && x.kind != TK_ENUM && x.kind != TK_TYPEDEF) continue;
        if (contains_ci(types_str(t, x.name), st->filter)) vec_push(&st->rows, id);
    }
    memcpy(st->built_filter, st->filter, sizeof(st->filter));
    st->built_count = t->types.count;
    st->built_table = t;
}

static void draw_layout(const TypeTable* t, u32 type) {
    DataField fields[512];
    const u32 n = types_data_layout(t, type, fields, 512, 16);
    const u32 shown = n < 512 ? n : 512;
    if (!ImGui::BeginTable("##layout", 4, ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerV | ImGuiTableFlags_Resizable |
                                          ImGuiTableFlags_ScrollY))
        return;
    ImGui::TableSetupScrollFreeze(0, 1);
    ImGui::TableSetupColumn("Offset", ImGuiTableColumnFlags_WidthFixed);
    ImGui::TableSetupColumn("Size", ImGuiTableColumnFlags_WidthFixed);
    ImGui::TableSetupColumn("Field");
    ImGui::TableSetupColumn("Type");
    theme_table_headers();
    ImGuiListClipper clip;
    clip.Begin((int)shown);
    while (clip.Step()) {
        for (int r = clip.DisplayStart; r < clip.DisplayEnd; ++r) {
            const DataField& f = fields[r];
            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            if (f.bit_width) ImGui::Text("%04X.%u", f.offset, f.bit_offset);
            else ImGui::Text("%04X", f.offset);
            ImGui::TableNextColumn();
            if (f.bit_width) ImGui::Text("%u bit%s", f.bit_width, f.bit_width == 1 ? "" : "s");
            else ImGui::Text("%u", f.size);
            ImGui::TableNextColumn();
            ImGui::Indent((float)f.depth * 12.0f);
            if (f.index != ~0u) ImGui::Text("[%u]", f.index);
            else if (f.name) ImGui::TextUnformatted(types_str(t, f.name));
            else ImGui::TextDisabled(f.depth ? "(anonymous)" : "(item)");
            ImGui::Unindent((float)f.depth * 12.0f);
            ImGui::TableNextColumn();
            char buf[256];
            types_print(t, f.type, nullptr, buf, sizeof(buf));
            ImGui::TextUnformatted(buf);
        }
    }
    if (n > shown) {
        ImGui::TableNextRow();
        ImGui::TableNextColumn();
        ImGui::TextDisabled("... %u more", n - shown);
    }
    ImGui::EndTable();
}

void types_view_draw(const TypeTable* t, TypesViewState* st, ImFont* mono) {
    if (!t || !t->types.count) {
        ImGui::TextDisabled("No type table");
        return;
    }
    ImGui::SetNextItemWidth(-1.0f);
    ImGui::InputTextWithHint("##typefilter", "Filter types", st->filter, sizeof(st->filter));
    if (st->built_table != t || st->built_count != t->types.count || strcmp(st->built_filter, st->filter)) rebuild_rows(t, st);
    const float list_w = ImGui::GetContentRegionAvail().x * 0.35f;
    if (ImGui::BeginChild("##typelist", ImVec2(list_w, 0), ImGuiChildFlags_ResizeX)) {
        if (ImGui::BeginTable("##types", 3, ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable)) {
            ImGui::TableSetupScrollFreeze(0, 1);
            ImGui::TableSetupColumn("Name");
            ImGui::TableSetupColumn("Kind", ImGuiTableColumnFlags_WidthFixed);
            ImGui::TableSetupColumn("Size", ImGuiTableColumnFlags_WidthFixed);
            theme_table_headers();
            ImGuiListClipper clip;
            clip.Begin((int)st->rows.count);
            while (clip.Step()) {
                for (int r = clip.DisplayStart; r < clip.DisplayEnd; ++r) {
                    const u32 id = st->rows.data[r];
                    const Type* x = type_get(t, id);
                    ImGui::TableNextRow();
                    ImGui::TableNextColumn();
                    ImGui::PushID((int)id);
                    if (ImGui::Selectable(types_str(t, x->name), st->selected == id, ImGuiSelectableFlags_SpanAllColumns))
                        st->selected = id;
                    ImGui::PopID();
                    ImGui::TableNextColumn();
                    ImGui::TextUnformatted(kind_label(x->kind));
                    ImGui::TableNextColumn();
                    if (x->kind == TK_TYPEDEF || !(x->flags & TF_FORWARD)) ImGui::Text("%u", type_size(t, id));
                }
            }
            ImGui::EndTable();
        }
    }
    ImGui::EndChild();
    ImGui::SameLine();
    if (ImGui::BeginChild("##typedetail", ImVec2(0, 0))) {
        if (st->selected && st->selected < t->types.count) {
            Vec<char> def = {};
            types_print_def(t, st->selected, &def);
            vec_push(&def, '\0');
            if (mono) ImGui::PushFont(mono, 0.0f);
            const float h = ImGui::GetContentRegionAvail().y * 0.45f;
            if (ImGui::BeginChild("##typedef", ImVec2(0, h), ImGuiChildFlags_ResizeY, ImGuiWindowFlags_HorizontalScrollbar))
                ImGui::TextUnformatted(def.data ? def.data : "");
            ImGui::EndChild();
            draw_layout(t, st->selected);
            if (mono) ImGui::PopFont();
            vec_free(&def);
        } else {
            ImGui::TextDisabled("Select a type");
        }
    }
    ImGui::EndChild();
}

void types_view_free(TypesViewState* st) {
    vec_free(&st->rows);
    *st = {};
}
