#include "app/goto_ui.h"
#include "analysis/names.h"
#include "api/api.h"
#include "imgui.h"
#include "imgui_internal.h"
#include <stdio.h>
#include <string.h>

static constexpr u32 MAX_SHOWN = 200;
static constexpr u32 VISIBLE_ROWS = 12;

namespace {
struct GotoUi {
    bool request_open;
    char buf[256];
    char last_query[256];       // matches were computed for this text
    NameIndex index;            // built here when there is no command context
    NameIndex* ix;              // the index in use (own, or the context's, which has the user names)
    u32 index_generation;
    bool index_valid;
    u32 results[MAX_SHOWN];
    u32 shown, total;
    i32 sel;                    // highlighted suggestion, -1 = none (Enter uses the typed address)
    bool scroll_to_sel;
    const char* complete_with;  // set before InputText: Tab replaces the text with this name
};
}  // namespace
static GotoUi s_g;

void goto_ui_open() {
    s_g.request_open = true;
    s_g.buf[0] = 0;
    s_g.last_query[0] = 1;      // force a refresh
}

bool goto_ui_is_open() {
    return ImGui::IsPopupOpen("Go to");
}

void goto_ui_shutdown() {
    names_free(&s_g.index);
    s_g = {};
}

const char* goto_ui_selected_name() {
    return s_g.ix && s_g.sel >= 0 && (u32)s_g.sel < s_g.shown ? names_text(s_g.ix, s_g.results[s_g.sel]) : "";
}

u32 goto_ui_match_count() {
    return s_g.total;
}

// Tab: complete the text with the highlighted suggestion.
static int input_callback(ImGuiInputTextCallbackData* data) {
    if (data->EventFlag == ImGuiInputTextFlags_CallbackCompletion && s_g.complete_with) {
        data->DeleteChars(0, data->BufTextLen);
        data->InsertChars(0, s_g.complete_with);
    }
    return 0;
}

// Recompute suggestions when the text changed. A typed address inside the image wins over suggestions unless the
// user picks one; otherwise the best match is highlighted.
static void refresh(const Analysis* a) {
    if (!strcmp(s_g.last_query, s_g.buf)) return;
    strncpy_s(s_g.last_query, s_g.buf, _TRUNCATE);
    s_g.total = names_match(s_g.ix, s_g.buf, s_g.results, MAX_SHOWN);
    s_g.shown = s_g.total < MAX_SHOWN ? s_g.total : MAX_SHOWN;
    const char* p = s_g.buf;
    while (*p == ' ') ++p;
    char* end = nullptr;
    const u64 va = _strtoui64(p, &end, 16);
    const bool is_address = end && end != p && (!*end || *end == ' ') && image_rva(&a->prog->img, va) != RVA_NONE;
    s_g.sel = s_g.shown && !is_address ? 0 : -1;
    s_g.scroll_to_sel = true;
}

static void move_sel(i32 delta) {
    if (!s_g.shown) return;
    i32 s = s_g.sel < 0 ? (delta > 0 ? -1 : 0) : s_g.sel;
    s += delta;
    if (s < 0) s = 0;
    if (s >= (i32)s_g.shown) s = (i32)s_g.shown - 1;
    s_g.sel = s;
    s_g.scroll_to_sel = true;
}

bool goto_ui_draw(const Analysis* a, u32 generation, ImFont* mono, Rva* out, CmdCtx* ctx) {
    if (s_g.request_open) {
        ImGui::OpenPopup("Go to");
        s_g.request_open = false;
    }
    const f32 em = ImGui::GetFontSize();
    ImGui::SetNextWindowSize(ImVec2(em * 40.0f, 0.0f));
    if (!ImGui::BeginPopupModal("Go to", nullptr, ImGuiWindowFlags_AlwaysAutoResize | ImGuiWindowFlags_NoSavedSettings)) return false;
    if (!a) {
        ImGui::TextDisabled("Wait for the analysis to finish.");
        if (ImGui::Button("Close") || ImGui::IsKeyPressed(ImGuiKey_Escape)) ImGui::CloseCurrentPopup();
        ImGui::EndPopup();
        return false;
    }
    // The context's index includes the user names (rebuilt when they change); its version joins the generation.
    const bool use_ctx = ctx && ctx->an == a && ctx->db;
    const u32 key = use_ctx ? generation * 2654435761u + ctx->db->version : generation;
    if (use_ctx) s_g.ix = ctx_names(ctx);
    if (!s_g.index_valid || s_g.index_generation != key || (!use_ctx && s_g.ix != &s_g.index)) {
        if (!use_ctx) {
            names_build(&s_g.index, a);
            s_g.ix = &s_g.index;
        }
        s_g.index_generation = key;
        s_g.index_valid = true;
        s_g.last_query[0] = 1;
    }

    // Keys inside the text box: Up / Down / PageUp / PageDown choose, Tab completes, Enter goes, Esc cancels.
    if (ImGui::IsKeyPressed(ImGuiKey_DownArrow)) move_sel(1);
    if (ImGui::IsKeyPressed(ImGuiKey_UpArrow)) move_sel(-1);
    if (ImGui::IsKeyPressed(ImGuiKey_PageDown)) move_sel((i32)VISIBLE_ROWS);
    if (ImGui::IsKeyPressed(ImGuiKey_PageUp)) move_sel(-(i32)VISIBLE_ROWS);
    s_g.complete_with = s_g.sel >= 0 ? names_text(s_g.ix, s_g.results[s_g.sel]) : nullptr;

    ImGui::TextUnformatted("Address (hex) or name:");
    if (ImGui::IsWindowAppearing()) ImGui::SetKeyboardFocusHere();
    ImGui::SetNextItemWidth(-FLT_MIN);
    const bool enter = ImGui::InputText("##goto", s_g.buf, sizeof(s_g.buf),
                                        ImGuiInputTextFlags_EnterReturnsTrue | ImGuiInputTextFlags_CallbackCompletion, input_callback);
    refresh(a);

    bool picked = false;
    Rva target = RVA_NONE;
    // Suggestions
    const f32 row_h = ImGui::GetTextLineHeightWithSpacing();
    if (ImGui::BeginChild("##suggest", ImVec2(0.0f, row_h * (f32)VISIBLE_ROWS + ImGui::GetStyle().WindowPadding.y),
                          ImGuiChildFlags_Borders, ImGuiWindowFlags_NoNav)) {
        if (mono) ImGui::PushFont(mono, 0.0f);
        if (s_g.shown && ImGui::BeginTable("##names", 3, ImGuiTableFlags_SizingFixedFit)) {
            ImGui::TableSetupColumn("Name", ImGuiTableColumnFlags_WidthStretch);
            ImGui::TableSetupColumn("Kind");
            ImGui::TableSetupColumn("Address");
            for (u32 i = 0; i < s_g.shown; ++i) {
                const NameEntry& e = s_g.ix->entries.data[s_g.results[i]];
                ImGui::TableNextRow();
                ImGui::TableNextColumn();
                ImGui::PushID((int)i);
                if (ImGui::Selectable(names_text(s_g.ix, s_g.results[i]), s_g.sel == (i32)i, ImGuiSelectableFlags_SpanAllColumns)) {
                    s_g.sel = (i32)i;
                    target = e.rva;
                    picked = true;
                }
                if (s_g.scroll_to_sel && s_g.sel == (i32)i) {
                    ImGui::ScrollToItem(ImGuiScrollFlags_KeepVisibleEdgeY);
                    s_g.scroll_to_sel = false;
                }
                ImGui::PopID();
                ImGui::TableNextColumn();
                ImGui::TextDisabled("%s", name_kind_label(e.kind));
                ImGui::TableNextColumn();
                ImGui::TextDisabled("%llX", (unsigned long long)(a->prog->img.base + e.rva));
            }
            ImGui::EndTable();
        }
        if (mono) ImGui::PopFont();
        if (!s_g.shown && s_g.buf[0]) ImGui::TextDisabled("no matching names");
    }
    ImGui::EndChild();
    s_g.scroll_to_sel = false;

    // What Enter would do, and the counts.
    const Rva typed = !s_g.buf[0] ? RVA_NONE : use_ctx ? db_resolve(ctx->db, a, s_g.buf) : an_resolve(a, s_g.buf);
    if (s_g.sel >= 0) ImGui::TextDisabled("%u match%s  |  Enter: go to the highlighted name  Tab: complete", s_g.total,
                                          s_g.total == 1 ? "" : "es");
    else if (typed != RVA_NONE) ImGui::TextDisabled("Enter: go to %llX  |  Down: choose a suggestion", (unsigned long long)(a->prog->img.base + typed));
    else if (s_g.buf[0]) ImGui::TextDisabled("not found");
    else ImGui::TextDisabled("Type part of a name or an address");

    if (enter && !picked) {
        target = s_g.sel >= 0 ? s_g.ix->entries.data[s_g.results[s_g.sel]].rva : typed;
        picked = target != RVA_NONE;
    }
    if (ImGui::Button("Go") && !picked) {
        target = s_g.sel >= 0 ? s_g.ix->entries.data[s_g.results[s_g.sel]].rva : typed;
        picked = target != RVA_NONE;
    }
    ImGui::SameLine();
    if (ImGui::Button("Cancel") || ImGui::IsKeyPressed(ImGuiKey_Escape)) ImGui::CloseCurrentPopup();
    if (picked) {
        *out = target;
        ImGui::CloseCurrentPopup();
    }
    ImGui::EndPopup();
    return picked;
}
