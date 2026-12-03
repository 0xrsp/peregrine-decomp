// Call graph and caller / callee tree panels (calltree_view.h).
#include "app/calltree_view.h"
#include "app/decomp_pool.h"
#include "app/ui.h"
#include "app/graph_canvas.h"
#include "app/hotkeys.h"
#include "app/theme.h"
#include "core/arena.h"
#include "core/timer.h"
#include "graph/callgraph.h"
#include "graph/proximity.h"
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
// Two modes over one node model: Calls (callers / callees of the cursor's function) and References (the proximity
// graph: what references the item at the cursor and what it references, graph/proximity.h).

enum CgMode : int { CGM_CALLS, CGM_REFS };

namespace {
struct GNode {
    Rva rva;                    // where a double-click goes
    const char* name;
    const char* info;           // second line
    ImU32 fill, text;
};

struct CgLayout {
    Arena arena;
    bool valid;
    u32 generation;
    int mode;
    Rva center;
    u32 up, down;
    f32 font_px;
    GNode* nodes; u32 node_count;
    LayoutInEdge* edges; u32 edge_count;
    ImU32* edge_base;           // edge color by kind (calls / tail calls / data references)
    bool truncated;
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
    int mode;                   // CgMode
    int up, down, depth;
    bool follow;
    Rva center;                 // the item in the middle (the cursor's while following)
    Rva sel;                    // selected node, RVA_NONE
    bool recenter;
};
}  // namespace

static CgView s_cgv = { { 0.0f, ImVec2(0, 0), true }, {}, CGM_CALLS, 2, 2, 1, true, RVA_NONE, RVA_NONE, true };

static const ImU32 COL_CENTER = IM_COL32(70, 58, 28, 255);
static const ImU32 COL_CALLER = IM_COL32(28, 40, 62, 255);
static const ImU32 COL_CALLEE = IM_COL32(28, 50, 36, 255);
static const ImU32 COL_IMPORT = IM_COL32(48, 38, 56, 255);
static const ImU32 COL_DATA = IM_COL32(52, 44, 30, 255);
static const ImU32 TXT_FUNC = IM_COL32(255, 209, 115, 255);
static const ImU32 TXT_IMPORT = IM_COL32(220, 170, 240, 255);
static const ImU32 TXT_STRING = IM_COL32(150, 210, 140, 255);
static const ImU32 TXT_DATA = IM_COL32(200, 200, 205, 255);

static const char* dup(CgLayout* l, const char* s) {
    return arena_strdup(&l->arena, s, strlen(s));
}

// Calls mode: the call graph neighbourhood of the function starting at l->center.
static bool fill_calls(CgLayout* l, const CallGraph* cg, const Analysis* a) {
    const u32 f = an_func_at(a, l->center);
    CallSubgraph sg;
    if (f == NONE || !callgraph_neighbourhood(&sg, cg, f, l->up, l->down, MAX_GRAPH_NODES, &l->arena)) return false;
    l->nodes = arena_push_array<GNode>(&l->arena, sg.node_count + 1);
    l->edge_base = arena_push_array<ImU32>(&l->arena, sg.edge_count + 1);
    if (!l->nodes || !l->edge_base) return false;
    char name[256], info[96];
    for (u32 i = 0; i < sg.node_count; ++i) {
        const u32 node = sg.nodes[i];
        const bool import = cg_is_import(cg, node);
        if (import) snprintf(info, sizeof(info), "%s", a->prog->img.imports[node - cg->func_count].dll);
        else snprintf(info, sizeof(info), "%llX  in %u out %u", (unsigned long long)program_va(a->prog, a->funcs[node].start),
                      cg_caller_count(cg, node), cg_callee_count(cg, node));
        GNode& g = l->nodes[i];
        g.rva = cg_node_rva(cg, a, node);
        g.name = dup(l, ct_node_name(cg, a, node, name, sizeof(name)));
        g.info = dup(l, info);
        g.fill = i == 0 ? COL_CENTER : import ? COL_IMPORT : (sg.dist_up[i] != 0xFF && sg.dist_down[i] == 0xFF) ? COL_CALLER : COL_CALLEE;
        g.text = import ? TXT_IMPORT : TXT_FUNC;
        if (!g.name || !g.info) return false;
    }
    for (u32 e = 0; e < sg.edge_count; ++e)
        l->edge_base[e] = (sg.edge_flags[e] & CALL_DIRECT) ? IM_COL32(120, 150, 210, 255) : IM_COL32(200, 150, 90, 255);
    l->node_count = sg.node_count;
    l->edges = sg.edges;
    l->edge_count = sg.edge_count;
    l->truncated = sg.truncated;
    return true;
}

// References mode: the proximity graph of the item at l->center.
static bool fill_refs(CgLayout* l, const Analysis* a) {
    ProxGraph g;
    if (!proximity_build(&g, a, l->center, l->up, MAX_GRAPH_NODES, &l->arena)) return false;
    l->nodes = arena_push_array<GNode>(&l->arena, g.node_count + 1);
    l->edge_base = arena_push_array<ImU32>(&l->arena, g.edge_count + 1);
    if (!l->nodes || !l->edge_base) return false;
    const Session* s = ui_ses();
    const Database* db = s && s->an == a ? &s->db : nullptr;
    char name[256], info[160], text[96];
    for (u32 i = 0; i < g.node_count; ++i) {
        const ProxNode& n = g.nodes[i];
        const char* nm = nullptr;
        if (n.kind == PX_FUNC) nm = db ? db_func_name(db, a, n.id, name, sizeof(name)) : an_func_name(a, n.id, name, sizeof(name));
        else if (n.kind == PX_IMPORT && a->prog->img.imports[n.id].name && !a->prog->img.imports[n.id].by_ordinal)
            nm = import_display_name(&a->prog->img.imports[n.id]);
        else nm = db ? db_name_at(db, a, n.rva, name, sizeof(name)) : an_name_at(a, n.rva, name, sizeof(name));
        if (!nm) { snprintf(name, sizeof(name), "data_%llX", (unsigned long long)program_va(a->prog, n.rva)); nm = name; }
        if (n.kind == PX_STRING) {
            an_string_text(a, n.id, text, 48);
            snprintf(info, sizeof(info), "\"%s\"", text);
        } else if (n.kind == PX_IMPORT) {
            snprintf(info, sizeof(info), "%s", a->prog->img.imports[n.id].dll);
        } else {
            snprintf(info, sizeof(info), "%llX  %s", (unsigned long long)program_va(a->prog, n.rva), prox_kind_name(n.kind));
        }
        GNode& gn = l->nodes[i];
        gn.rva = n.rva;
        gn.name = dup(l, nm);
        gn.info = dup(l, info);
        gn.fill = i == 0 ? COL_CENTER : n.kind == PX_FUNC ? COL_CALLEE : n.kind == PX_IMPORT ? COL_IMPORT : COL_DATA;
        gn.text = n.kind == PX_FUNC ? TXT_FUNC : n.kind == PX_IMPORT ? TXT_IMPORT : n.kind == PX_STRING ? TXT_STRING : TXT_DATA;
        if (!gn.name || !gn.info) return false;
    }
    for (u32 e = 0; e < g.edge_count; ++e) {
        const u8 k = g.edge_kind[e];
        l->edge_base[e] = k == XREF_CALL ? IM_COL32(120, 150, 210, 255) : k == XREF_JUMP ? IM_COL32(200, 150, 90, 255)
                        : k == XREF_WRITE ? IM_COL32(220, 110, 100, 255) : IM_COL32(140, 190, 130, 255);
    }
    l->node_count = g.node_count;
    l->edges = g.edges;
    l->edge_count = g.edge_count;
    l->truncated = g.truncated;
    return true;
}

static bool build_cg_layout(CgLayout* l, const CallGraph* cg, const Analysis* a, int mode, Rva center, u32 up, u32 down,
                            ImFont* font, f32 font_px) {
    if (!l->arena.base && !arena_init(&l->arena, 1 * GiB)) return false;
    arena_reset(&l->arena);
    l->valid = false;
    const f64 t0 = timer_now();
    l->mode = mode;
    l->center = center;
    l->up = up;
    l->down = down;
    if (!(mode == CGM_CALLS ? fill_calls(l, cg, a) : fill_refs(l, a))) return false;
    l->char_w = font ? font->CalcTextSizeA(font_px, 1e9f, 0.0f, "M").x : font_px * 0.6f;
    l->line_h = font_px + 1.0f;
    l->pad = font_px * 0.5f;
    const u32 n = l->node_count;
    LayoutSize* sizes = arena_push_array<LayoutSize>(&l->arena, n + 1);
    if (!sizes) return false;
    for (u32 i = 0; i < n; ++i) {
        const u32 len = (u32)strlen(l->nodes[i].name), info_len = (u32)strlen(l->nodes[i].info);
        const u32 chars = len > info_len ? len : info_len;
        sizes[i] = { (f32)chars * l->char_w + 2.0f * l->pad, 2.0f * l->line_h + 2.0f * l->pad };
    }
    LayoutParams p = layout_default_params();
    p.node_gap = l->char_w * 3.0f;
    p.layer_gap = l->line_h * 2.5f;
    p.track_gap = l->line_h * 0.5f;
    p.margin = l->line_h * 2.0f;
    if (!layout_graph(&l->L, &l->arena, sizes, n, l->edges, l->edge_count, NONE, &p)) return false;
    l->edge_col = arena_push_array<ImU32>(&l->arena, l->edge_count + 1);
    l->edge_w = arena_push_array<f32>(&l->arena, l->edge_count + 1);
    l->mini_col = arena_push_array<ImU32>(&l->arena, n + 1);
    if (!l->edge_col || !l->edge_w || !l->mini_col) return false;
    l->generation = s_cg_gen;
    l->font_px = font_px;
    l->ms = (timer_now() - t0) * 1000.0;
    l->valid = true;
    return true;
}

bool callgraph_view_draw(const char* title, bool* p_open, const Analysis* a, u32 generation, ImFont* mono, GraphNav* nav) {
    nav->select = nav->jump = RVA_NONE;
    const bool open = ImGui::Begin(title, p_open, ImGuiWindowFlags_NoFocusOnAppearing);
    const bool focused = ImGui::IsWindowFocused(ImGuiFocusedFlags_ChildWindows | ImGuiFocusedFlags_NoPopupHierarchy);
    if (!open) { ImGui::End(); return focused; }
    CgView& v = s_cgv;
    const CallGraph* cg = a ? call_graph(a, generation) : nullptr;
    if (!cg) {
        ImGui::TextDisabled(a ? "Out of memory building the call graph." : "No analysis yet.");
        ImGui::End();
        return focused;
    }

    // Toolbar.
    ImGui::SetNextItemWidth(ImGui::GetFontSize() * 7.0f);
    ImGui::Combo("##mode", &v.mode, "Calls\0References\0");
    ImGui::SameLine();
    if (v.mode == CGM_CALLS) {
        const f32 w = theme_int_input_width(2);         // the field fits its digits next to the - / + buttons
        ImGui::SetNextItemWidth(w);
        ImGui::InputInt("callers", &v.up);
        ImGui::SameLine();
        ImGui::SetNextItemWidth(w);
        ImGui::InputInt("callees", &v.down);
    } else {
        ImGui::SetNextItemWidth(theme_int_input_width(2));
        ImGui::InputInt("depth", &v.depth);
    }
    v.up = v.up < 0 ? 0 : v.up > 8 ? 8 : v.up;
    v.down = v.down < 0 ? 0 : v.down > 8 ? 8 : v.down;
    v.depth = v.depth < 1 ? 1 : v.depth > 4 ? 4 : v.depth;
    ImGui::SameLine();
    theme_tool_toggle("Follow cursor", &v.follow);
    ImGui::SameLine();
    if (theme_tool_button("Fit")) canvas_command(&v.canvas, CMD_GRAPH_FIT);
    ImGui::SameLine();
    theme_tool_toggle("Overview", &v.canvas.overview);

    // Center: the cursor's function (Calls), or its function / the item itself (References).
    const u32 cf = cursor_node(a, nav->cursor);
    if (v.follow || v.center == RVA_NONE) {
        Rva want = cf != NONE ? a->funcs[cf].start : RVA_NONE;
        if (v.mode == CGM_REFS && want == RVA_NONE && nav->cursor < a->prog->img.mem_size) want = nav->cursor;
        if (want != RVA_NONE && want != v.center) { v.center = want; v.sel = RVA_NONE; }
    }
    if (v.center == RVA_NONE || (v.mode == CGM_CALLS && an_func_at(a, v.center) == NONE)) {
        ImGui::TextDisabled(v.mode == CGM_CALLS ? "The cursor is not inside a function." : "Nothing at the cursor.");
        ImGui::End();
        return focused;
    }

    ImGui::PushFont(mono, 0.0f);
    const f32 font_px = ImGui::GetFontSize();
    ImFont* font = ImGui::GetFont();
    CgLayout* l = &v.lay;
    const u32 up = v.mode == CGM_CALLS ? (u32)v.up : (u32)v.depth, down = v.mode == CGM_CALLS ? (u32)v.down : 0;
    if (!l->valid || l->generation != generation || l->mode != v.mode || l->center != v.center || l->up != up || l->down != down ||
        l->font_px != font_px) {
        if (!build_cg_layout(l, cg, a, v.mode, v.center, up, down, font, font_px)) {
            l->valid = false;
            ImGui::PopFont();
            ImGui::TextDisabled("Nothing to show (or out of memory).");
            ImGui::End();
            return focused;
        }
        v.recenter = true;
    }
    if (l->truncated) {
        ImGui::PopFont();
        ImGui::TextColored(ImVec4(1.0f, 0.75f, 0.3f, 1.0f), "Showing the first %u items; lower the depth for the rest.", MAX_GRAPH_NODES);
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

    // Selected node's index.
    u32 sel = NONE;
    for (u32 i = 0; i < l->node_count && v.sel != RVA_NONE; ++i)
        if (l->nodes[i].rva == v.sel) sel = i;
    for (u32 i = 0; i < l->L.edge_count; ++i) {
        const LayoutEdge& le = l->L.edges[i];
        const bool lit = sel != NONE && (le.from == sel || le.to == sel);
        l->edge_col[i] = lit ? IM_COL32(255, 220, 140, 255) : l->edge_base[i];
        l->edge_w[i] = lit ? 2.5f : 1.2f;
    }
    canvas_draw_edges(&c, &l->L, l->edge_col, l->edge_w);

    ImDrawList* dl = ImGui::GetWindowDrawList();
    const f32 text_px = (f32)(int)(font_px * c.scale);
    const bool text = text_px >= 5.0f;
    for (u32 i = 0; i < l->L.node_count; ++i) {
        const LayoutRect& r = l->L.nodes[i];
        const GNode& g = l->nodes[i];
        l->mini_col[i] = i == 0 ? IM_COL32(255, 196, 90, 255) : IM_COL32(150, 155, 165, 255);
        if (!canvas_visible(&c, r.x, r.y, r.w, r.h)) continue;
        decomp_pool_hint_rva(ui_ses(), g.rva, DCPRIO_CLICKABLE);
        const ImVec2 p0 = canvas_to_screen(&c, r.x, r.y), p1 = canvas_to_screen(&c, r.x + r.w, r.y + r.h);
        dl->AddRectFilled(p0, p1, g.fill, 3.0f);
        const bool hi = i == 0 || i == sel;
        dl->AddRect(p0, p1, i == sel ? IM_COL32(255, 220, 140, 255) : i == 0 ? IM_COL32(255, 196, 90, 255) : IM_COL32(85, 92, 105, 255),
                    3.0f, hi ? 2.0f : 1.0f);
        if (!text) continue;
        const ImVec2 t(p0.x + l->pad * c.scale, p0.y + l->pad * c.scale);
        dl->AddText(font, text_px, t, g.text, g.name);
        dl->AddText(font, text_px, ImVec2(t.x, t.y + l->line_h * c.scale), IM_COL32(130, 136, 148, 255), g.info);
    }
    if (c.hovered && !text) {
        // Tooltip with the full name for the node under the mouse.
        const ImVec2 m = ImGui::GetIO().MousePos;
        const ImVec2 lp(c.scroll.x + (m.x - c.pos.x) / c.scale, c.scroll.y + (m.y - c.pos.y) / c.scale);
        for (u32 i = 0; i < l->L.node_count; ++i) {
            const LayoutRect& r = l->L.nodes[i];
            if (lp.x >= r.x && lp.x < r.x + r.w && lp.y >= r.y && lp.y < r.y + r.h) {
                ImGui::SetTooltip("%s\n%s", l->nodes[i].name, l->nodes[i].info);
                break;
            }
        }
    }
    if (c.clicked) {
        v.sel = RVA_NONE;
        for (u32 i = 0; i < l->L.node_count; ++i) {
            const LayoutRect& r = l->L.nodes[i];
            if (c.click_at.x >= r.x && c.click_at.x < r.x + r.w && c.click_at.y >= r.y && c.click_at.y < r.y + r.h) {
                v.sel = l->nodes[i].rva;
                if (c.double_clicked) {
                    nav->jump = v.sel;
                    if (!v.follow) v.center = v.sel;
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
    snprintf(buf, cap, "callgraph_mode=%s center=0x%X nodes=%u edges=%u layers=%u scale=%.2f layout_ms=%.2f",
             s_cgv.mode == CGM_CALLS ? "calls" : "refs", s_cgv.center, l->valid ? l->node_count : 0, l->valid ? l->edge_count : 0,
             l->valid ? l->L.layer_count : 0, s_cgv.canvas.scale, l->valid ? l->ms : 0.0);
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
        if (!import && ImGui::IsItemVisible()) decomp_pool_hint(ui_ses(), child, DCPRIO_CLICKABLE);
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

bool calltree_view_draw(const char* title, bool* p_open, const Analysis* a, u32 generation, ImFont* mono, GraphNav* nav) {
    nav->select = nav->jump = RVA_NONE;
    const bool open = ImGui::Begin(title, p_open, ImGuiWindowFlags_NoFocusOnAppearing);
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
    theme_tool_toggle("Follow cursor", &s_tree.follow);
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
