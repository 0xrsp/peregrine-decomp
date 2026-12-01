// Call graph and caller / callee tree panels (calltree_view.h).
#include "app/calltree_view.h"
#include "app/ui.h"
#include "app/graph_canvas.h"
#include "app/hotkeys.h"
#include "core/arena.h"
#include "core/timer.h"
#include "graph/callgraph.h"
#include "imgui.h"
#include <stdio.h>
#include <string.h>

// Function nodes with the user's renames when `a` is the current session's analysis.
static const char* ct_node_name(const CallGraph* cg, const Analysis* a, u32 node, char* buf, u32 cap) {
    const Session* s = ui_ses();
    if (node < cg->func_count && s && s->an == a) return db_func_name(&s->db, a, node, buf, cap);
    return cg_node_name(cg, a, node, buf, cap);
}

static constexpr u32 MAX_GRAPH_NODES = 300;
static constexpr u32 MAX_TREE_CHILDREN = 500;      // per expanded node; the rest is summarized
static constexpr u32 MAX_TREE_DEPTH = 64;

// ---- call graph of the current generation (shared by both panels) -----------------------------------

static Arena s_cg_arena;
static CallGraph s_cg;
static u32 s_cg_gen = NONE;
static bool s_cg_ok;

static const CallGraph* call_graph(const Analysis* a, u32 generation) {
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

// Node (function) under the cursor, or NONE.
static u32 cursor_node(const Analysis* a, Rva cursor) {
    return an_func_containing(a, cursor);
}

// ---- call graph panel --------------------------------------------------------------------------------

namespace {
struct CgLayout {
    Arena arena;
    bool valid;
    u32 generation, center, up, down;
    f32 font_px;
    CallSubgraph sg;
    Layout L;
    ImU32* edge_col;
    f32* edge_w;
    ImU32* mini_col;
    f32 char_w, line_h, pad;
    f64 ms;
};

struct CgView {
    GraphCanvas canvas;
    CgLayout lay;
    int up, down;
    bool follow;
    u32 center;                 // node in the middle (the cursor's function while following)
    u32 sel;                    // selected node (call graph node id), NONE
    bool recenter;
};
}  // namespace
static CgView s_cgv = { { 0.0f, ImVec2(0, 0), true }, {}, 2, 2, true, NONE, NONE, true };

// Second line of a node: the DLL of an import, or the address and caller / callee counts of a function.
static const char* node_info(const CallGraph* cg, const Analysis* a, u32 node, char* buf, u32 cap) {
    if (cg_is_import(cg, node)) snprintf(buf, cap, "%s", a->prog->img.imports[node - cg->func_count].dll);
    else snprintf(buf, cap, "%llX  in %u out %u", (unsigned long long)program_va(a->prog, a->funcs[node].start),
                  cg_caller_count(cg, node), cg_callee_count(cg, node));
    return buf;
}

static bool build_cg_layout(CgLayout* l, const CallGraph* cg, const Analysis* a, u32 center, u32 up, u32 down, ImFont* font,
                            f32 font_px) {
    if (!l->arena.base && !arena_init(&l->arena, 1 * GiB)) return false;
    arena_reset(&l->arena);
    l->valid = false;
    const f64 t0 = timer_now();
    if (!callgraph_neighbourhood(&l->sg, cg, center, up, down, MAX_GRAPH_NODES, &l->arena)) return false;
    l->char_w = font ? font->CalcTextSizeA(font_px, 1e9f, 0.0f, "M").x : font_px * 0.6f;
    l->line_h = font_px + 1.0f;
    l->pad = font_px * 0.5f;
    const u32 n = l->sg.node_count;
    LayoutSize* sizes = arena_push_array<LayoutSize>(&l->arena, n + 1);
    if (!sizes) return false;
    char name[256], info[96];
    for (u32 i = 0; i < n; ++i) {
        const u32 len = (u32)strlen(ct_node_name(cg, a, l->sg.nodes[i], name, sizeof(name)));
        const u32 info_len = (u32)strlen(node_info(cg, a, l->sg.nodes[i], info, sizeof(info)));
        const u32 chars = len > info_len ? len : info_len;
        sizes[i] = { (f32)chars * l->char_w + 2.0f * l->pad, 2.0f * l->line_h + 2.0f * l->pad };
    }
    LayoutParams p = layout_default_params();
    p.node_gap = l->char_w * 3.0f;
    p.layer_gap = l->line_h * 2.5f;
    p.track_gap = l->line_h * 0.5f;
    p.margin = l->line_h * 2.0f;
    if (!layout_graph(&l->L, &l->arena, sizes, n, l->sg.edges, l->sg.edge_count, NONE, &p)) return false;
    l->edge_col = arena_push_array<ImU32>(&l->arena, l->sg.edge_count + 1);
    l->edge_w = arena_push_array<f32>(&l->arena, l->sg.edge_count + 1);
    l->mini_col = arena_push_array<ImU32>(&l->arena, n + 1);
    if (!l->edge_col || !l->edge_w || !l->mini_col) return false;
    l->generation = s_cg_gen;
    l->center = center;
    l->up = up;
    l->down = down;
    l->font_px = font_px;
    l->ms = (timer_now() - t0) * 1000.0;
    l->valid = true;
    return true;
}

static ImU32 node_fill(const CgLayout* l, u32 i, bool import) {
    if (i == 0) return IM_COL32(70, 58, 28, 255);
    if (import) return IM_COL32(48, 38, 56, 255);
    if (l->sg.dist_up[i] != 0xFF && l->sg.dist_down[i] == 0xFF) return IM_COL32(28, 40, 62, 255);     // caller side
    return IM_COL32(28, 50, 36, 255);                                                                  // callee side
}

bool callgraph_view_draw(const char* title, const Analysis* a, u32 generation, ImFont* mono, GraphNav* nav) {
    nav->select = nav->jump = RVA_NONE;
    const bool open = ImGui::Begin(title, nullptr, ImGuiWindowFlags_NoFocusOnAppearing);
    const bool focused = ImGui::IsWindowFocused(ImGuiFocusedFlags_ChildWindows | ImGuiFocusedFlags_NoPopupHierarchy);
    if (!open) { ImGui::End(); return focused; }
    CgView& v = s_cgv;
    const CallGraph* cg = a ? call_graph(a, generation) : nullptr;
    if (!cg) {
        ImGui::TextDisabled(a ? "Out of memory building the call graph." : "No analysis yet.");
        ImGui::End();
        return focused;
    }
    if (v.follow) {
        const u32 f = cursor_node(a, nav->cursor);
        if (f != NONE && f != v.center) { v.center = f; v.sel = NONE; }
    }
    if (v.center >= cg->node_count) {
        ImGui::TextDisabled("The cursor is not inside a function.");
        ImGui::End();
        return focused;
    }

    // Toolbar.
    char name[256];
    ImGui::SetNextItemWidth(ImGui::GetFontSize() * 5.0f);
    ImGui::InputInt("callers", &v.up);
    ImGui::SameLine();
    ImGui::SetNextItemWidth(ImGui::GetFontSize() * 5.0f);
    ImGui::InputInt("callees", &v.down);
    v.up = v.up < 0 ? 0 : v.up > 8 ? 8 : v.up;
    v.down = v.down < 0 ? 0 : v.down > 8 ? 8 : v.down;
    ImGui::SameLine();
    ImGui::Checkbox("Follow cursor", &v.follow);
    ImGui::SameLine();
    if (ImGui::SmallButton("Fit")) canvas_command(&v.canvas, CMD_GRAPH_FIT);
    ImGui::SameLine();
    ImGui::Checkbox("Overview", &v.canvas.overview);

    ImGui::PushFont(mono, 0.0f);
    const f32 font_px = ImGui::GetFontSize();
    ImFont* font = ImGui::GetFont();
    CgLayout* l = &v.lay;
    if (!l->valid || l->generation != generation || l->center != v.center || l->up != (u32)v.up || l->down != (u32)v.down ||
        l->font_px != font_px) {
        if (!build_cg_layout(l, cg, a, v.center, (u32)v.up, (u32)v.down, font, font_px)) {
            ImGui::PopFont();
            ImGui::TextDisabled("Out of memory laying out the call graph.");
            ImGui::End();
            return focused;
        }
        v.recenter = true;
    }
    if (l->sg.truncated) {
        ImGui::PopFont();
        ImGui::TextColored(ImVec4(1.0f, 0.75f, 0.3f, 1.0f), "Showing the first %u functions; lower the depth for the rest.", MAX_GRAPH_NODES);
        ImGui::PushFont(mono, 0.0f);
    }
    GraphCanvas& c = v.canvas;
    canvas_begin(&c, "##callgraph", l->L.width, l->L.height);
    if (v.recenter && l->L.node_count) {
        const LayoutRect& r = l->L.nodes[0];
        if (l->L.width * c.scale <= c.size.x && l->L.height * c.scale <= c.size.y) canvas_center_on(&c, l->L.width * 0.5f, l->L.height * 0.5f);
        else canvas_center_on(&c, r.x + r.w * 0.5f, r.y + r.h * 0.5f);
        v.recenter = false;
    }

    // Selected node's local index.
    u32 sel_local = NONE;
    for (u32 i = 0; i < l->sg.node_count && v.sel != NONE; ++i)
        if (l->sg.nodes[i] == v.sel) sel_local = i;
    for (u32 i = 0; i < l->L.edge_count; ++i) {
        const LayoutEdge& le = l->L.edges[i];
        const bool lit = sel_local != NONE && (le.from == sel_local || le.to == sel_local);
        const bool tail = !(l->sg.edge_flags[i] & CALL_DIRECT);
        l->edge_col[i] = lit ? IM_COL32(255, 220, 140, 255) : tail ? IM_COL32(200, 150, 90, 255) : IM_COL32(120, 150, 210, 255);
        l->edge_w[i] = lit ? 2.5f : 1.2f;
    }
    canvas_draw_edges(&c, &l->L, l->edge_col, l->edge_w);

    ImDrawList* dl = ImGui::GetWindowDrawList();
    const f32 text_px = (f32)(int)(font_px * c.scale);
    const bool text = text_px >= 5.0f;
    for (u32 i = 0; i < l->L.node_count; ++i) {
        const LayoutRect& r = l->L.nodes[i];
        const u32 node = l->sg.nodes[i];
        const bool import = cg_is_import(cg, node);
        l->mini_col[i] = i == 0 ? IM_COL32(255, 196, 90, 255) : IM_COL32(150, 155, 165, 255);
        if (!canvas_visible(&c, r.x, r.y, r.w, r.h)) continue;
        const ImVec2 p0 = canvas_to_screen(&c, r.x, r.y), p1 = canvas_to_screen(&c, r.x + r.w, r.y + r.h);
        dl->AddRectFilled(p0, p1, node_fill(l, i, import), 3.0f);
        const bool hi = i == 0 || i == sel_local;
        dl->AddRect(p0, p1, i == sel_local ? IM_COL32(255, 220, 140, 255) : i == 0 ? IM_COL32(255, 196, 90, 255) : IM_COL32(85, 92, 105, 255),
                    3.0f, hi ? 2.0f : 1.0f);
        if (!text) continue;
        const ImVec2 t(p0.x + l->pad * c.scale, p0.y + l->pad * c.scale);
        dl->AddText(font, text_px, t, import ? IM_COL32(220, 170, 240, 255) : IM_COL32(255, 209, 115, 255), ct_node_name(cg, a, node, name, sizeof(name)));
        char info[96];
        dl->AddText(font, text_px, ImVec2(t.x, t.y + l->line_h * c.scale), IM_COL32(130, 136, 148, 255), node_info(cg, a, node, info, sizeof(info)));
    }
    if (c.hovered && !text) {
        // Tooltip with the full name for the node under the mouse.
        const ImVec2 m = ImGui::GetIO().MousePos;
        const ImVec2 lp(c.scroll.x + (m.x - c.pos.x) / c.scale, c.scroll.y + (m.y - c.pos.y) / c.scale);
        for (u32 i = 0; i < l->L.node_count; ++i) {
            const LayoutRect& r = l->L.nodes[i];
            if (lp.x >= r.x && lp.x < r.x + r.w && lp.y >= r.y && lp.y < r.y + r.h) {
                ImGui::SetTooltip("%s", ct_node_name(cg, a, l->sg.nodes[i], name, sizeof(name)));
                break;
            }
        }
    }
    if (c.clicked) {
        v.sel = NONE;
        for (u32 i = 0; i < l->L.node_count; ++i) {
            const LayoutRect& r = l->L.nodes[i];
            if (c.click_at.x >= r.x && c.click_at.x < r.x + r.w && c.click_at.y >= r.y && c.click_at.y < r.y + r.h) {
                v.sel = l->sg.nodes[i];
                if (c.double_clicked) {
                    nav->jump = cg_node_rva(cg, a, v.sel);
                    if (!v.follow && v.sel < cg->func_count) v.center = v.sel;
                }
                break;
            }
        }
    }
    canvas_end(&c, &l->L, l->mini_col);
    ImGui::PopFont();
    ImGui::End();
    return focused;
}

void callgraph_view_state(char* buf, u32 cap) {
    const CgLayout* l = &s_cgv.lay;
    snprintf(buf, cap, "callgraph_center=%d nodes=%u edges=%u layers=%u scale=%.2f layout_ms=%.2f", s_cgv.center == NONE ? -1 : (int)s_cgv.center,
             l->valid ? l->sg.node_count : 0, l->valid ? l->sg.edge_count : 0, l->valid ? l->L.layer_count : 0, s_cgv.canvas.scale,
             l->valid ? l->ms : 0.0);
}

// ---- caller / callee trees ---------------------------------------------------------------------------

namespace {
struct TreeView {
    bool follow;
    u32 root;
};
}  // namespace
static TreeView s_tree = { true, NONE };

// Children of `node` (callers or callees) as tree nodes; expanded nodes recurse (ImGui only asks for open nodes, so
// the tree is built lazily). `path` holds the nodes from the root: a node already on it is shown as recursion.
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
        if (import) ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(0.86f, 0.67f, 0.94f, 1.0f));
        const bool open = ImGui::TreeNodeEx("##n", flags, "%s%s%s", ct_node_name(cg, a, child, name, sizeof(name)),
                                            recursive ? "  (recursive)" : "", (e->flags & CALL_DIRECT) ? "" : "  (tail)");
        if (import) ImGui::PopStyleColor();
        if (ImGui::IsItemHovered() && ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left)) nav->jump = cg_node_rva(cg, a, child);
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

bool calltree_view_draw(const char* title, const Analysis* a, u32 generation, ImFont* mono, GraphNav* nav) {
    nav->select = nav->jump = RVA_NONE;
    const bool open = ImGui::Begin(title, nullptr, ImGuiWindowFlags_NoFocusOnAppearing);
    const bool focused = ImGui::IsWindowFocused(ImGuiFocusedFlags_ChildWindows | ImGuiFocusedFlags_NoPopupHierarchy);
    if (!open) { ImGui::End(); return focused; }
    const CallGraph* cg = a ? call_graph(a, generation) : nullptr;
    if (!cg) {
        ImGui::TextDisabled(a ? "Out of memory building the call graph." : "No analysis yet.");
        ImGui::End();
        return focused;
    }
    if (s_tree.follow) {
        const u32 f = cursor_node(a, nav->cursor);
        if (f != NONE) s_tree.root = f;
    }
    if (s_tree.root >= cg->node_count) {
        ImGui::TextDisabled("The cursor is not inside a function.");
        ImGui::End();
        return focused;
    }
    char name[256];
    ImGui::Checkbox("Follow cursor", &s_tree.follow);
    ImGui::SameLine();
    ImGui::TextUnformatted(ct_node_name(cg, a, s_tree.root, name, sizeof(name)));
    ImGui::SameLine();
    ImGui::TextDisabled("(double-click a row to go there)");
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
