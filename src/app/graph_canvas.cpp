#include "app/graph_canvas.h"
#include "app/hotkeys.h"
#include "app/theme.h"
#include <math.h>
#include <string.h>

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

static ImU32 col_with_alpha(ImVec4 v, f32 a) {
    v.w = a;
    return ImGui::ColorConvertFloat4ToU32(v);
}

static ImU32 mix_u32(ImVec4 a, ImVec4 b, f32 t, f32 alpha_out = 1.0f) {
    return ImGui::ColorConvertFloat4ToU32(ImVec4(a.x + (b.x - a.x) * t, a.y + (b.y - a.y) * t, a.z + (b.z - a.z) * t, alpha_out));
}

void canvas_zoom_at(GraphCanvas* c, f32 scale, ImVec2 anchor) {
    scale = clamp_scale(scale);
    const ImVec2 l = to_layout(c, anchor);
    c->scale = scale;
    c->scroll = ImVec2(l.x - (anchor.x - c->pos.x) / scale, l.y - (anchor.y - c->pos.y) / scale);
}

void canvas_fit(GraphCanvas* c) {
    const f32 sx = (c->size.x - 24.0f) / c->graph_w, sy = (c->size.y - 24.0f) / c->graph_h;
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
    const f32 max_w = fminf(c->size.x * 0.24f, 240.0f), max_h = fminf(c->size.y * 0.28f, 220.0f);
    *ms = fminf(max_w / c->graph_w, max_h / c->graph_h);
    *mx = ImVec2(c->pos.x + c->size.x - 10.0f, c->pos.y + c->size.y - 10.0f);
    *mn = ImVec2(mx->x - c->graph_w * *ms, mx->y - c->graph_h * *ms);
}

static bool inside(ImVec2 p, ImVec2 mn, ImVec2 mx) {
    return p.x >= mn.x && p.y >= mn.y && p.x <= mx.x && p.y <= mx.y;
}

// Subtle adaptive architectural grid in the canvas backdrop.
static void draw_grid(const GraphCanvas* c) {
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const ImVec2 p1(c->pos.x + c->size.x, c->pos.y + c->size.y);
    dl->AddRectFilled(c->pos, p1, mix_u32(g_pal.card, g_pal.page, 0.45f));
    if (c->scale < 0.04f) return;
    f32 step = 32.0f;
    for (int i = 0; i < 8 && step * c->scale < 28.0f; ++i) step *= 2.0f;
    for (int i = 0; i < 6 && step * c->scale > 96.0f; ++i) step *= 0.5f;
    const f32 scr_step = step * c->scale;
    if (scr_step < 14.0f) return;
    const f32 fade = fminf(1.0f, (scr_step - 14.0f) / 18.0f);
    const ImU32 minor_col = col_with_alpha(g_pal.outline_variant, 0.26f * fade);
    const ImU32 major_col = col_with_alpha(g_pal.outline_variant, 0.52f * fade);

    const f32 x0 = floorf(c->scroll.x / step) * step;
    const f32 y0 = floorf(c->scroll.y / step) * step;
    const f32 x1 = c->scroll.x + c->size.x / c->scale;
    const f32 y1 = c->scroll.y + c->size.y / c->scale;
    for (f32 x = x0; x <= x1; x += step) {
        const i64 ix = (i64)llroundf(x / step);
        const f32 sx = floorf(c->pos.x + (x - c->scroll.x) * c->scale) + 0.5f;
        if (sx >= c->pos.x && sx <= p1.x) dl->AddLine(ImVec2(sx, c->pos.y), ImVec2(sx, p1.y), (ix & 3) == 0 ? major_col : minor_col, 1.0f);
    }
    for (f32 y = y0; y <= y1; y += step) {
        const i64 iy = (i64)llroundf(y / step);
        const f32 sy = floorf(c->pos.y + (y - c->scroll.y) * c->scale) + 0.5f;
        if (sy >= c->pos.y && sy <= p1.y) dl->AddLine(ImVec2(c->pos.x, sy), ImVec2(p1.x, sy), (iy & 3) == 0 ? major_col : minor_col, 1.0f);
    }
}

void canvas_begin(GraphCanvas* c, const char* id, f32 graph_w, f32 graph_h) {
    ImGui::BeginChild(id, ImVec2(0, 0), ImGuiChildFlags_Borders,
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
    c->mm_hovered = c->hovered && c->overview && inside(io.MousePos, ImVec2(mm_min.x - 5, mm_min.y - 5), ImVec2(mm_max.x + 5, mm_max.y + 5));
    c->clicked = c->double_clicked = c->right_clicked = false;
    c->grab_delta = ImVec2(0, 0);

    if (ImGui::IsItemActivated()) {
        if (c->overview && inside(io.MousePos, mm_min, mm_max)) {
            c->drag = 2;
            c->rdown_valid = false;
        } else {
            c->drag = 1;
            if (ImGui::IsMouseClicked(ImGuiMouseButton_Left)) {
                c->clicked = true;
                c->double_clicked = ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left);
                c->click_at = to_layout(c, io.MousePos);
            }
            if (ImGui::IsMouseClicked(ImGuiMouseButton_Right)) {
                c->rdown_pos = io.MousePos;
                c->rdown_valid = true;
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
        if (c->rdown_valid && ImGui::IsMouseReleased(ImGuiMouseButton_Right)) {
            const f32 dx = io.MousePos.x - c->rdown_pos.x, dy = io.MousePos.y - c->rdown_pos.y;
            if (dx * dx + dy * dy <= 16.0f && inside(io.MousePos, c->pos, ImVec2(c->pos.x + c->size.x, c->pos.y + c->size.y))) {
                c->right_clicked = true;
                c->right_click_at = to_layout(c, io.MousePos);
            }
        }
        c->rdown_valid = false;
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
    c->hover_at = to_layout(c, io.MousePos);

    draw_grid(c);
}

// Dashed line segment from a to b.
static void draw_dashed_seg(ImDrawList* dl, ImVec2 a, ImVec2 b, ImU32 col, f32 w, f32 dash, f32 gap) {
    const f32 dx = b.x - a.x, dy = b.y - a.y;
    const f32 len = sqrtf(dx * dx + dy * dy);
    if (len < 0.5f) return;
    const f32 ux = dx / len, uy = dy / len;
    const f32 step = dash + gap;
    for (f32 t = 0.0f; t < len; t += step) {
        const f32 t1 = fminf(t + dash, len);
        dl->AddLine(ImVec2(a.x + ux * t, a.y + uy * t), ImVec2(a.x + ux * t1, a.y + uy * t1), col, w);
    }
}

// Midpoint of a polyline at 50 % of its total arc length (screen coordinates).
static ImVec2 polyline_midpoint(const GraphCanvas* c, const LayoutPoint* p, u32 n) {
    f32 total = 0.0f;
    for (u32 i = 1; i < n; ++i) total += fabsf(p[i].x - p[i - 1].x) + fabsf(p[i].y - p[i - 1].y);
    f32 half = total * 0.5f;
    for (u32 i = 1; i < n; ++i) {
        const f32 seg = fabsf(p[i].x - p[i - 1].x) + fabsf(p[i].y - p[i - 1].y);
        if (half <= seg && seg > 1e-4f) {
            const f32 t = half / seg;
            return canvas_to_screen(c, p[i - 1].x + (p[i].x - p[i - 1].x) * t, p[i - 1].y + (p[i].y - p[i - 1].y) * t);
        }
        half -= seg;
    }
    return canvas_to_screen(c, p[n / 2].x, p[n / 2].y);
}

static void draw_one_edge(ImDrawList* dl, const GraphCanvas* c, const Layout* L, const LayoutEdge& le,
                          const CanvasEdgeStyle& st, f32 arrow, ImFont* font, f32 font_px) {
    if (le.point_count < 2) return;
    const LayoutPoint* p = L->points + le.first_point;
    f32 x0 = p[0].x, x1 = p[0].x, y0 = p[0].y, y1 = p[0].y;
    for (u32 i = 1; i < le.point_count; ++i) {
        if (p[i].x < x0) x0 = p[i].x;
        if (p[i].x > x1) x1 = p[i].x;
        if (p[i].y < y0) y0 = p[i].y;
        if (p[i].y > y1) y1 = p[i].y;
    }
    if (!canvas_visible(c, x0 - 12.0f, y0 - 12.0f, x1 - x0 + 24.0f, y1 - y0 + 24.0f)) return;

    const u32 n = le.point_count;
    const ImVec2 tip = canvas_to_screen(c, p[n - 1].x, p[n - 1].y);
    // Final incoming direction (walk backwards past any zero-length trailing vertex).
    f32 dir_x = L->horizontal ? 1.0f : 0.0f, dir_y = L->horizontal ? 0.0f : 1.0f;
    for (u32 i = n - 1; i > 0; --i) {
        const ImVec2 a = canvas_to_screen(c, p[i - 1].x, p[i - 1].y);
        const ImVec2 b = canvas_to_screen(c, p[i].x, p[i].y);
        const f32 dx = b.x - a.x, dy = b.y - a.y;
        const f32 len = sqrtf(dx * dx + dy * dy);
        if (len > 0.25f) { dir_x = dx / len; dir_y = dy / len; break; }
    }
    const ImVec2 end_pt(tip.x - dir_x * (arrow * 1.15f), tip.y - dir_y * (arrow * 1.15f));
    const ImU32 col = st.color;
    const f32 w = st.width > 0.0f ? st.width : 1.2f;

    if (st.flags & CE_DASHED) {
        const f32 dash = fminf(fmaxf(6.0f * c->scale, 3.0f), 9.0f);
        const f32 gap = fminf(fmaxf(4.0f * c->scale, 2.0f), 6.0f);
        ImVec2 prev = canvas_to_screen(c, p[0].x, p[0].y);
        for (u32 i = 1; i < n; ++i) {
            const ImVec2 cur = (i + 1 == n) ? end_pt : canvas_to_screen(c, p[i].x, p[i].y);
            draw_dashed_seg(dl, prev, cur, col, w, dash, gap);
            prev = cur;
        }
    } else {
        // Rounded-corner orthogonal polyline via one PathStroke.
        const f32 max_r = fminf(7.5f * c->scale, 10.0f);
        dl->PathClear();
        dl->PathLineTo(canvas_to_screen(c, p[0].x, p[0].y));
        for (u32 i = 1; i + 1 < n; ++i) {
            const ImVec2 prev = canvas_to_screen(c, p[i - 1].x, p[i - 1].y);
            const ImVec2 cur = canvas_to_screen(c, p[i].x, p[i].y);
            const ImVec2 next = (i + 2 == n) ? end_pt : canvas_to_screen(c, p[i + 1].x, p[i + 1].y);
            const f32 d0x = cur.x - prev.x, d0y = cur.y - prev.y;
            const f32 d1x = next.x - cur.x, d1y = next.y - cur.y;
            const f32 len0 = sqrtf(d0x * d0x + d0y * d0y);
            const f32 len1 = sqrtf(d1x * d1x + d1y * d1y);
            const f32 r = fminf(max_r, fminf(len0, len1) * 0.45f);
            if (r >= 1.5f && len0 > 0.5f && len1 > 0.5f) {
                const ImVec2 c0(cur.x - (d0x / len0) * r, cur.y - (d0y / len0) * r);
                const ImVec2 c1(cur.x + (d1x / len1) * r, cur.y + (d1y / len1) * r);
                dl->PathLineTo(c0);
                // Smooth 3-step quadratic curve around the bend.
                for (int s = 1; s <= 3; ++s) {
                    const f32 t = (f32)s * 0.25f;
                    const f32 u = 1.0f - t;
                    dl->PathLineTo(ImVec2(u * u * c0.x + 2.0f * u * t * cur.x + t * t * c1.x,
                                          u * u * c0.y + 2.0f * u * t * cur.y + t * t * c1.y));
                }
                dl->PathLineTo(c1);
            } else {
                dl->PathLineTo(cur);
            }
        }
        dl->PathLineTo(end_pt);
        dl->PathStroke(col, w);
    }

    // Direction-aware arrowhead.
    const f32 perp_x = -dir_y, perp_y = dir_x;
    const ImVec2 base(tip.x - dir_x * (arrow * 1.45f), tip.y - dir_y * (arrow * 1.45f));
    const ImVec2 lpt(base.x + perp_x * (arrow * 0.6f), base.y + perp_y * (arrow * 0.6f));
    const ImVec2 rpt(base.x - perp_x * (arrow * 0.6f), base.y - perp_y * (arrow * 0.6f));
    dl->AddTriangleFilled(lpt, rpt, tip, col);

    // Optional midpoint pill label (e.g. "x3" call-site badge).
    if (st.label && st.label[0] && font && font_px > 0.0f && c->scale >= 0.48f) {
        const f32 lpx = fmaxf(9.0f, floorf(font_px * 0.78f * fminf(c->scale, 1.1f)));
        const ImVec2 ts = font->CalcTextSizeA(lpx, 1e9f, 0.0f, st.label);
        const ImVec2 mid = polyline_midpoint(c, p, n);
        const f32 px = 4.0f, py = 1.5f;
        const ImVec2 a(floorf(mid.x - ts.x * 0.5f - px), floorf(mid.y - ts.y * 0.5f - py));
        const ImVec2 b(floorf(mid.x + ts.x * 0.5f + px), floorf(mid.y + ts.y * 0.5f + py));
        dl->AddRectFilled(a, b, col_with_alpha(g_pal.card, 0.92f), 3.0f);
        dl->AddRect(a, b, col, 3.0f, 1.0f);
        dl->AddText(font, lpx, ImVec2(a.x + px, a.y + py), col, st.label);
    }
}

void canvas_draw_edges(const GraphCanvas* c, const Layout* L, const CanvasEdgeStyle* styles, ImFont* font, f32 font_px) {
    if (!L || !styles) return;
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const f32 arrow = fminf(fmaxf(5.0f * c->scale, 2.8f), 7.5f);
    for (int pass = 0; pass < 2; ++pass) {
        for (u32 e = 0; e < L->edge_count; ++e) {
            const bool top = (styles[e].flags & CE_TOP) != 0;
            if ((pass == 1) != top) continue;
            draw_one_edge(dl, c, L, L->edges[e], styles[e], arrow, font, font_px);
        }
    }
}

static f32 dist_sq_seg(ImVec2 p, LayoutPoint a, LayoutPoint b) {
    const f32 abx = b.x - a.x, aby = b.y - a.y;
    const f32 apx = p.x - a.x, apy = p.y - a.y;
    const f32 len2 = abx * abx + aby * aby;
    f32 t = len2 > 1e-6f ? (apx * abx + apy * aby) / len2 : 0.0f;
    if (t < 0.0f) t = 0.0f;
    else if (t > 1.0f) t = 1.0f;
    const f32 cx = a.x + abx * t - p.x, cy = a.y + aby * t - p.y;
    return cx * cx + cy * cy;
}

u32 canvas_edge_at(const GraphCanvas* c, const Layout* L, const CanvasEdgeStyle* styles, ImVec2 p, f32 tol_px) {
    if (!L || c->scale <= 0.0f) return 0xFFFFFFFFu;
    const f32 tol = tol_px / c->scale;
    const f32 tol2 = tol * tol;
    u32 best = 0xFFFFFFFFu;
    f32 best_d2 = tol2;
    bool best_top = false;
    for (u32 e = 0; e < L->edge_count; ++e) {
        const LayoutEdge& le = L->edges[e];
        if (le.point_count < 2) continue;
        const LayoutPoint* pts = L->points + le.first_point;
        const bool top = styles && (styles[e].flags & CE_TOP) != 0;
        if (best_top && !top) continue;
        for (u32 i = 1; i < le.point_count; ++i) {
            const f32 x0 = fminf(pts[i - 1].x, pts[i].x) - tol, x1 = fmaxf(pts[i - 1].x, pts[i].x) + tol;
            const f32 y0 = fminf(pts[i - 1].y, pts[i].y) - tol, y1 = fmaxf(pts[i - 1].y, pts[i].y) + tol;
            if (p.x < x0 || p.x > x1 || p.y < y0 || p.y > y1) continue;
            const f32 d2 = dist_sq_seg(p, pts[i - 1], pts[i]);
            if (d2 <= tol2 && ((top && !best_top) || d2 < best_d2)) {
                best = e;
                best_d2 = d2;
                best_top = top;
            }
        }
    }
    return best;
}

void canvas_end(GraphCanvas* c, const Layout* L, const ImU32* node_colors) {
    if (c->overview && L && L->node_count) {
        ImDrawList* dl = ImGui::GetWindowDrawList();
        ImVec2 mn, mx;
        f32 ms;
        minimap_rect(c, &mn, &mx, &ms);
        const ImVec2 box_a(mn.x - 5.0f, mn.y - 5.0f), box_b(mx.x + 5.0f, mx.y + 5.0f);
        dl->AddRectFilled(box_a, box_b, col_with_alpha(g_pal.card, 0.92f), 4.0f);
        dl->AddRect(box_a, box_b, ImGui::ColorConvertFloat4ToU32(g_pal.outline), 4.0f, 1.0f);
        dl->PushClipRect(box_a, box_b, true);
        // Faint topology edges behind the node blocks (skip on huge graphs to stay fast).
        if (L->edge_count <= 2000) {
            const ImU32 ecol = col_with_alpha(g_pal.on_surface_variant, 0.28f);
            for (u32 e = 0; e < L->edge_count; ++e) {
                const LayoutEdge& le = L->edges[e];
                if (le.point_count < 2) continue;
                const LayoutPoint* p = L->points + le.first_point;
                const ImVec2 a(mn.x + p[0].x * ms, mn.y + p[0].y * ms);
                const ImVec2 b(mn.x + p[le.point_count - 1].x * ms, mn.y + p[le.point_count - 1].y * ms);
                dl->AddLine(a, b, ecol, 1.0f);
            }
        }
        const ImU32 def_node = col_with_alpha(g_pal.on_surface_variant, 0.65f);
        for (u32 i = 0; i < L->node_count; ++i) {
            const LayoutRect& r = L->nodes[i];
            const ImVec2 a(mn.x + r.x * ms, mn.y + r.y * ms);
            ImVec2 b(mn.x + (r.x + r.w) * ms, mn.y + (r.y + r.h) * ms);
            if (b.x - a.x < 1.5f) b.x = a.x + 1.5f;
            if (b.y - a.y < 1.5f) b.y = a.y + 1.5f;
            dl->AddRectFilled(a, b, node_colors ? node_colors[i] : def_node, 1.0f);
        }
        // Visible viewport rectangle.
        const ImVec2 va(mn.x + c->scroll.x * ms, mn.y + c->scroll.y * ms);
        const ImVec2 vb(va.x + c->size.x / c->scale * ms, va.y + c->size.y / c->scale * ms);
        dl->AddRectFilled(va, vb, col_with_alpha(g_pal.primary, 0.14f), 1.5f);
        dl->AddRect(va, vb, ImGui::ColorConvertFloat4ToU32(g_pal.primary), 1.5f, 1.5f);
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
