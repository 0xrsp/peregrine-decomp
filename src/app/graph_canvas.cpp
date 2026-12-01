#include "app/graph_canvas.h"
#include "app/hotkeys.h"
#include <math.h>

enum Pending : u8 { PEND_FIT = 1, PEND_IN = 2, PEND_OUT = 4, PEND_100 = 8 };
static constexpr f32 ZOOM_STEP = 1.2f;
static constexpr f32 WHEEL_PX = 80.0f;          // screen px per wheel notch

static GraphCanvas* s_hover;                    // canvas under the mouse in frame s_hover_frame
static int s_hover_frame = -1;
static GraphCanvas* s_focus;                    // canvas in the focused window in frame s_focus_frame
static int s_focus_frame = -1;

static f32 clamp_scale(f32 s) {
    return s < CANVAS_MIN_SCALE ? CANVAS_MIN_SCALE : s > CANVAS_MAX_SCALE ? CANVAS_MAX_SCALE : s;
}

static ImVec2 to_layout(const GraphCanvas* c, ImVec2 p) {
    return ImVec2(c->scroll.x + (p.x - c->pos.x) / c->scale, c->scroll.y + (p.y - c->pos.y) / c->scale);
}

void canvas_zoom_at(GraphCanvas* c, f32 scale, ImVec2 anchor) {
    scale = clamp_scale(scale);
    const ImVec2 l = to_layout(c, anchor);
    c->scale = scale;
    c->scroll = ImVec2(l.x - (anchor.x - c->pos.x) / scale, l.y - (anchor.y - c->pos.y) / scale);
}

void canvas_fit(GraphCanvas* c) {
    const f32 sx = (c->size.x - 16.0f) / c->graph_w, sy = (c->size.y - 16.0f) / c->graph_h;
    f32 s = sx < sy ? sx : sy;
    c->scale = clamp_scale(s > 1.0f ? 1.0f : s);
    c->scroll = ImVec2(c->graph_w * 0.5f - c->size.x * 0.5f / c->scale, c->graph_h * 0.5f - c->size.y * 0.5f / c->scale);
}

void canvas_center_on(GraphCanvas* c, f32 x, f32 y) {
    c->scroll = ImVec2(x - c->size.x * 0.5f / c->scale, y - c->size.y * 0.5f / c->scale);
}

void canvas_top_on(GraphCanvas* c, f32 x, f32 y) {
    c->scroll = ImVec2(x - c->size.x * 0.5f / c->scale, y - 24.0f / c->scale);
}

bool canvas_visible(const GraphCanvas* c, f32 x, f32 y, f32 w, f32 h, bool fully) {
    const f32 x0 = c->scroll.x, y0 = c->scroll.y;
    const f32 x1 = x0 + c->size.x / c->scale, y1 = y0 + c->size.y / c->scale;
    if (fully) return x >= x0 && y >= y0 && x + w <= x1 && y + h <= y1;
    return x < x1 && x + w > x0 && y < y1 && y + h > y0;
}

// Minimap rect on screen (bottom-right corner) and its layout -> screen scale.
static void minimap_rect(const GraphCanvas* c, ImVec2* mn, ImVec2* mx, f32* ms) {
    const f32 max_w = fminf(c->size.x * 0.25f, 240.0f), max_h = fminf(c->size.y * 0.30f, 240.0f);
    *ms = fminf(max_w / c->graph_w, max_h / c->graph_h);
    *mx = ImVec2(c->pos.x + c->size.x - 8.0f, c->pos.y + c->size.y - 8.0f);
    *mn = ImVec2(mx->x - c->graph_w * *ms, mx->y - c->graph_h * *ms);
}

static bool inside(ImVec2 p, ImVec2 mn, ImVec2 mx) {
    return p.x >= mn.x && p.y >= mn.y && p.x <= mx.x && p.y <= mx.y;
}

void canvas_begin(GraphCanvas* c, const char* id, f32 graph_w, f32 graph_h) {
    ImGui::BeginChild(id, ImVec2(0, 0), ImGuiChildFlags_None,
                      ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse | ImGuiWindowFlags_NoMove);
    c->pos = ImGui::GetCursorScreenPos();
    c->size = ImGui::GetContentRegionAvail();
    if (c->size.x < 1.0f) c->size.x = 1.0f;
    if (c->size.y < 1.0f) c->size.y = 1.0f;
    c->graph_w = graph_w > 1.0f ? graph_w : 1.0f;
    c->graph_h = graph_h > 1.0f ? graph_h : 1.0f;
    if (c->scale <= 0.0f) { c->scale = 1.0f; c->scroll = ImVec2(0, 0); }

    // Hotkey commands from the last frame.
    const ImVec2 center(c->pos.x + c->size.x * 0.5f, c->pos.y + c->size.y * 0.5f);
    if (c->pending & PEND_FIT) canvas_fit(c);
    if (c->pending & PEND_100) canvas_zoom_at(c, 1.0f, center);
    if (c->pending & PEND_IN) canvas_zoom_at(c, c->scale * ZOOM_STEP, center);
    if (c->pending & PEND_OUT) canvas_zoom_at(c, c->scale / ZOOM_STEP, center);
    c->pending = 0;

    ImGui::InvisibleButton("##canvas", c->size,
                           ImGuiButtonFlags_MouseButtonLeft | ImGuiButtonFlags_MouseButtonRight | ImGuiButtonFlags_MouseButtonMiddle);
    ImGui::SetItemKeyOwner(ImGuiKey_MouseWheelY);
    ImGui::SetItemKeyOwner(ImGuiKey_MouseWheelX);
    c->hovered = ImGui::IsItemHovered();
    const int frame = ImGui::GetFrameCount();
    if (c->hovered) { s_hover = c; s_hover_frame = frame; }
    if (ImGui::IsWindowFocused(ImGuiFocusedFlags_RootAndChildWindows)) { s_focus = c; s_focus_frame = frame; }

    const ImGuiIO& io = ImGui::GetIO();
    ImVec2 mm_min, mm_max;
    f32 ms;
    minimap_rect(c, &mm_min, &mm_max, &ms);
    c->clicked = c->double_clicked = false;
    c->grab_delta = ImVec2(0, 0);
    if (ImGui::IsItemActivated()) {
        if (c->overview && inside(io.MousePos, mm_min, mm_max)) {
            c->drag = 2;
        } else {
            c->drag = 1;
            if (ImGui::IsMouseClicked(ImGuiMouseButton_Left)) {
                c->clicked = true;
                c->double_clicked = ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left);
                c->click_at = to_layout(c, io.MousePos);
            }
        }
    }
    if (ImGui::IsItemActive()) {
        if (c->drag == 1) {
            if (ImGui::IsMouseDragging(ImGuiMouseButton_Left) || ImGui::IsMouseDragging(ImGuiMouseButton_Right) ||
                ImGui::IsMouseDragging(ImGuiMouseButton_Middle)) {
                c->scroll.x -= io.MouseDelta.x / c->scale;
                c->scroll.y -= io.MouseDelta.y / c->scale;
            }
        } else if (c->drag == 2) {
            canvas_center_on(c, (io.MousePos.x - mm_min.x) / ms, (io.MousePos.y - mm_min.y) / ms);
        } else if (c->drag == 3 && ImGui::IsMouseDragging(ImGuiMouseButton_Left)) {
            c->grab_delta = ImVec2(io.MouseDelta.x / c->scale, io.MouseDelta.y / c->scale);
        }
    } else {
        c->drag = 0;
    }
    if (c->hovered && (io.MouseWheel != 0.0f || io.MouseWheelH != 0.0f)) {
        if (io.KeyCtrl) {
            canvas_zoom_at(c, c->scale * powf(ZOOM_STEP, io.MouseWheel), io.MousePos);
        } else {
            f32 wy = io.MouseWheel, wx = io.MouseWheelH;
            if (io.KeyShift) { wx = wy; wy = 0.0f; }
            c->scroll.x -= wx * WHEEL_PX / c->scale;
            c->scroll.y -= wy * WHEEL_PX / c->scale;
        }
    }
    // Keep part of the graph in view.
    const f32 keep = 48.0f / c->scale;
    const f32 vw = c->size.x / c->scale, vh = c->size.y / c->scale;
    if (c->scroll.x > c->graph_w - keep) c->scroll.x = c->graph_w - keep;
    if (c->scroll.y > c->graph_h - keep) c->scroll.y = c->graph_h - keep;
    if (c->scroll.x < keep - vw) c->scroll.x = keep - vw;
    if (c->scroll.y < keep - vh) c->scroll.y = keep - vh;
}

void canvas_draw_edges(const GraphCanvas* c, const Layout* L, const ImU32* colors, const f32* widths) {
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const f32 arrow = fminf(fmaxf(4.5f * c->scale, 2.5f), 7.0f);
    for (u32 e = 0; e < L->edge_count; ++e) {
        const LayoutEdge& le = L->edges[e];
        if (le.point_count < 2) continue;
        const LayoutPoint* p = L->points + le.first_point;
        f32 x0 = p[0].x, x1 = p[0].x, y0 = p[0].y, y1 = p[0].y;
        for (u32 i = 1; i < le.point_count; ++i) {
            x0 = fminf(x0, p[i].x); x1 = fmaxf(x1, p[i].x);
            y0 = fminf(y0, p[i].y); y1 = fmaxf(y1, p[i].y);
        }
        if (!canvas_visible(c, x0 - 8.0f, y0 - 8.0f, x1 - x0 + 16.0f, y1 - y0 + 16.0f)) continue;
        const f32 w = widths ? widths[e] : 1.0f;
        const ImU32 col = colors[e];
        ImVec2 prev = canvas_to_screen(c, p[0].x, p[0].y);
        for (u32 i = 1; i < le.point_count; ++i) {
            ImVec2 cur = canvas_to_screen(c, p[i].x, p[i].y);
            if (i + 1 == le.point_count) cur.y -= arrow * 1.2f;      // stop at the arrowhead's base
            dl->AddLine(prev, cur, col, w);
            prev = cur;
        }
        const ImVec2 tip = canvas_to_screen(c, p[le.point_count - 1].x, p[le.point_count - 1].y);
        dl->AddTriangleFilled(ImVec2(tip.x - arrow * 0.6f, tip.y - arrow * 1.4f), ImVec2(tip.x + arrow * 0.6f, tip.y - arrow * 1.4f), tip, col);
    }
}

void canvas_end(GraphCanvas* c, const Layout* L, const ImU32* node_colors) {
    if (c->overview && L) {
        ImDrawList* dl = ImGui::GetWindowDrawList();
        ImVec2 mn, mx;
        f32 ms;
        minimap_rect(c, &mn, &mx, &ms);
        dl->AddRectFilled(ImVec2(mn.x - 4, mn.y - 4), ImVec2(mx.x + 4, mx.y + 4), IM_COL32(20, 22, 26, 225), 3.0f);
        dl->AddRect(ImVec2(mn.x - 4, mn.y - 4), ImVec2(mx.x + 4, mx.y + 4), IM_COL32(90, 95, 105, 255), 3.0f);
        for (u32 i = 0; i < L->node_count; ++i) {
            const LayoutRect& r = L->nodes[i];
            const ImVec2 a(mn.x + r.x * ms, mn.y + r.y * ms);
            ImVec2 b(mn.x + (r.x + r.w) * ms, mn.y + (r.y + r.h) * ms);
            if (b.x - a.x < 1.0f) b.x = a.x + 1.0f;
            if (b.y - a.y < 1.0f) b.y = a.y + 1.0f;
            dl->AddRectFilled(a, b, node_colors ? node_colors[i] : IM_COL32(150, 155, 165, 255));
        }
        // Visible part.
        const ImVec2 va(mn.x + c->scroll.x * ms, mn.y + c->scroll.y * ms);
        const ImVec2 vb(va.x + c->size.x / c->scale * ms, va.y + c->size.y / c->scale * ms);
        dl->PushClipRect(ImVec2(mn.x - 4, mn.y - 4), ImVec2(mx.x + 4, mx.y + 4), true);
        dl->AddRectFilled(va, vb, IM_COL32(255, 255, 255, 28));
        dl->AddRect(va, vb, IM_COL32(255, 210, 120, 255), 0.0f, 1.5f);
        dl->PopClipRect();
    }
    ImGui::EndChild();
}

void canvas_command(GraphCanvas* c, u8 cmd) {
    switch (cmd) {
        case CMD_GRAPH_FIT: c->pending |= PEND_FIT; break;
        case CMD_GRAPH_ZOOM_IN: c->pending |= PEND_IN; break;
        case CMD_GRAPH_ZOOM_OUT: c->pending |= PEND_OUT; break;
        case CMD_GRAPH_ZOOM_100: c->pending |= PEND_100; break;
        default: break;
    }
}

void graph_canvas_command(u8 cmd) {
    if (s_focus && s_focus_frame >= ImGui::GetFrameCount() - 1) canvas_command(s_focus, cmd);
}

bool graph_canvas_wheel_zoom(int dir) {
    if (!s_hover || s_hover_frame != ImGui::GetFrameCount() || !dir) return false;
    canvas_zoom_at(s_hover, s_hover->scale * (dir > 0 ? ZOOM_STEP : 1.0f / ZOOM_STEP), ImGui::GetIO().MousePos);
    return true;
}

const GraphCanvas* graph_canvas_focused() {
    return s_focus && s_focus_frame >= ImGui::GetFrameCount() - 1 ? s_focus : nullptr;
}
