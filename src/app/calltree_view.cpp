// Caller / callee tree panel ("Calls") and the shared per-generation CallGraph cache (calltree_view.h).
#include "app/calltree_view.h"
#include "app/decomp_pool.h"
#include "app/theme.h"
#include "app/ui.h"
#include "core/arena.h"
#include "imgui.h"
#include <stdio.h>
#include <string.h>

static constexpr u32 MAX_TREE_CHILDREN = 500;      // per expanded node; the rest is summarized
static constexpr u32 MAX_TREE_DEPTH = 64;

// ---- call graph of the current generation (shared with graph_view.cpp) --------------------------------

static Arena s_cg_arena;
static CallGraph s_cg;
static u32 s_cg_gen = NONE;
static bool s_cg_ok;

const CallGraph* calltree_shared_callgraph(const Analysis* a, u32 generation) {
    if (!a) return nullptr;
    if (s_cg_gen != generation) {
        s_cg_gen = generation;
        s_cg_ok = (s_cg_arena.base || arena_init(&s_cg_arena, 4 * GiB));
        if (s_cg_ok) {
            arena_reset(&s_cg_arena);
            s_cg_ok = callgraph_build(&s_cg, a, &s_cg_arena);
        }
    }
    return s_cg_ok ? &s_cg : nullptr;
}

static const char* ct_node_name(const CallGraph* cg, const Analysis* a, u32 node, char* buf, u32 cap) {
    const Session* s = ui_ses();
    if (node < cg->func_count && s && s->an == a) return db_func_name(&s->db, a, node, buf, cap);
    return cg_node_name(cg, a, node, buf, cap);
}

// ---- caller / callee trees ----------------------------------------------------------------------------

namespace {
struct TreeView {
    bool follow;
    u32 root;
};
}  // namespace
static TreeView s_tree = { true, NONE };

// Children of `node` (callers or callees) as tree nodes; expanded nodes recurse lazily.
static void tree_children(const CallGraph* cg, const Analysis* a, u32 node, bool callers, u32* path, u32 depth, GraphNav* nav) {
    const u32 count = callers ? cg_caller_count(cg, node) : cg_callee_count(cg, node);
    const u32 shown = count < MAX_TREE_CHILDREN ? count : MAX_TREE_CHILDREN;
    char name[256];
    for (u32 i = 0; i < shown; ++i) {
        const CallEdge* e = callers ? cg_caller(cg, node, i) : cg_callee(cg, node, i);
        const u32 child = callers ? e->caller : e->callee;
        bool recursive = false;
        for (u32 k = 0; k < depth; ++k) recursive |= path[k] == child;
        const u32 grand = callers ? cg_caller_count(cg, child) : cg_callee_count(cg, child);
        const bool leaf = recursive || !grand || depth + 1 >= MAX_TREE_DEPTH;
        ImGuiTreeNodeFlags flags = ImGuiTreeNodeFlags_OpenOnArrow | ImGuiTreeNodeFlags_SpanAvailWidth;
        if (leaf) flags |= ImGuiTreeNodeFlags_Leaf | ImGuiTreeNodeFlags_NoTreePushOnOpen;
        ImGui::PushID((int)i);
        const bool import = cg_is_import(cg, child);
        const char* cname = ct_node_name(cg, a, child, name, sizeof(name));
        if (import) ImGui::PushStyleColor(ImGuiCol_Text, ImGui::ColorConvertU32ToFloat4(g_syn.import));
        const bool open = ImGui::TreeNodeEx("##n", flags, "%s%s%s", cname,
                                            recursive ? "  (recursive)" : "", (e->flags & CALL_DIRECT) ? "" : "  (tail)");
        if (import) ImGui::PopStyleColor();
        const Rva rva = cg_node_rva(cg, a, child);
        if (!import && ImGui::IsItemVisible()) decomp_pool_hint(ui_ses(), child, DCPRIO_CLICKABLE);
        if (ImGui::IsItemHovered(ImGuiHoveredFlags_DelayNormal) && rva != RVA_NONE) listing_preview_tooltip(rva);
        if (ImGui::IsItemHovered() && ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left)) nav->jump = rva;
        if (ImGui::BeginPopupContextItem("##ctx")) {
            if (ImGui::MenuItem("Go to in Listing")) {
                nav->jump = rva;
                const Doc* d = ui_doc();
                ui_focus_panel((u8)(PANEL_LISTING + (d ? d->active : 0)));
            }
            if (!import && ImGui::MenuItem("Open in Graph (CFG)")) {
                nav->jump = rva;
                graph_view_set_mode(GRAPH_MODE_CFG);
                ui_focus_panel(PANEL_GRAPH);
                graph_view_reveal();
            }
            if (!import && ImGui::MenuItem("Open in Graph (Calls)")) {
                nav->jump = rva;
                graph_view_set_mode(GRAPH_MODE_CALLS);
                ui_focus_panel(PANEL_GRAPH);
            }
            if (ImGui::MenuItem("Open in Graph (Refs)")) {
                nav->jump = rva;
                graph_view_set_mode(GRAPH_MODE_REFS);
                ui_focus_panel(PANEL_GRAPH);
            }
            ImGui::Separator();
            if (ImGui::MenuItem("Copy name")) ui_copy_text(cname);
            if (rva != RVA_NONE && ImGui::MenuItem("Copy address")) {
                char addr[32];
                snprintf(addr, sizeof(addr), "0x%llX", (unsigned long long)program_va(a->prog, rva));
                ui_copy_text(addr);
            }
            ImGui::EndPopup();
        }
        ImGui::SameLine();
        if (import) ImGui::TextDisabled("%s", a->prog->img.imports[child - cg->func_count].dll);
        else ImGui::TextDisabled("%llX", (unsigned long long)program_va(a->prog, a->funcs[child].start));
        if (e->sites > 1) { ImGui::SameLine(); ImGui::TextDisabled("x%u", e->sites); }
        if (open && !leaf) {
            path[depth] = child;
            tree_children(cg, a, child, callers, path, depth + 1, nav);
            ImGui::TreePop();
        }
        ImGui::PopID();
    }
    if (count > shown) ImGui::TextDisabled("... %u more", count - shown);
    if (!count && depth == 1) ImGui::TextDisabled(callers ? "(no callers)" : "(no callees)");
}

static void draw_tree(const char* id, const char* heading, const CallGraph* cg, const Analysis* a, bool callers, ImFont* mono,
                      GraphNav* nav) {
    ImGui::BeginChild(id, ImVec2(0, 0), ImGuiChildFlags_None);
    const u32 count = callers ? cg_caller_count(cg, s_tree.root) : cg_callee_count(cg, s_tree.root);
    ImGui::TextDisabled("%s (%u)", heading, count);
    ImGui::PushFont(mono, 0.0f);
    u32 path[MAX_TREE_DEPTH];
    path[0] = s_tree.root;
    ImGui::PushID((int)s_tree.root);
    tree_children(cg, a, s_tree.root, callers, path, 1, nav);
    ImGui::PopID();
    ImGui::PopFont();
    ImGui::EndChild();
}

bool calltree_view_draw(const char* title, bool* p_open, const Analysis* a, u32 generation, ImFont* mono, GraphNav* nav) {
    nav->select = nav->jump = RVA_NONE;
    const bool open = ImGui::Begin(title, p_open, ImGuiWindowFlags_NoFocusOnAppearing);
    const bool focused = ImGui::IsWindowFocused(ImGuiFocusedFlags_ChildWindows | ImGuiFocusedFlags_NoPopupHierarchy);
    if (!open) { ImGui::End(); return focused; }
    const CallGraph* cg = a ? calltree_shared_callgraph(a, generation) : nullptr;
    if (!cg) {
        ImGui::TextDisabled(a ? "Out of memory building the call graph." : "No analysis yet.");
        ImGui::End();
        return focused;
    }
    if (s_tree.follow) {
        const u32 f = an_func_containing(a, nav->cursor);
        if (f != NONE) s_tree.root = f;
    }
    if (s_tree.root >= cg->node_count) {
        ImGui::TextDisabled("The cursor is not inside a function.");
        ImGui::End();
        return focused;
    }
    char name[256];
    theme_tool_toggle("Follow cursor", &s_tree.follow);
    ImGui::SameLine();
    ImGui::TextUnformatted(ct_node_name(cg, a, s_tree.root, name, sizeof(name)));
    ImGui::SameLine();
    ImGui::TextDisabled("(double-click to jump, right-click for Graph)");
    if (ImGui::BeginTable("##calltrees", 2, ImGuiTableFlags_Resizable | ImGuiTableFlags_BordersInnerV, ImVec2(0, 0))) {
        ImGui::TableNextRow();
        ImGui::TableNextColumn();
        draw_tree("##callers", "Callers", cg, a, true, mono, nav);
        ImGui::TableNextColumn();
        draw_tree("##callees", "Callees", cg, a, false, mono, nav);
        ImGui::EndTable();
    }
    ImGui::End();
    return focused;
}
