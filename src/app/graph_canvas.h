#pragma once
// Pan / zoom canvas showing a graph Layout (graph/layout.h), used by the unified Graph panel (graph_view).
// The owner draws the nodes; the canvas draws the subtle grid, handles input (drag to pan, wheel to scroll,
// Ctrl+Wheel to zoom at the mouse, right-click detection, edge hit-testing), draws rounded / styled orthogonal
// edges with direction-aware arrowheads and midpoint pills, and draws a theme-aware overview minimap.
#include "graph/layout.h"
#include "imgui.h"

enum CanvasEdgeFlags : u8 {
    CE_DASHED = 1,              // dashed stroke (EH edges, tail calls, data references)
    CE_TOP = 2,                 // drawn in the second pass above background edges
};

struct CanvasEdgeStyle {
    ImU32 color;
    f32 width;
    u8 flags;                   // CanvasEdgeFlags
    const char* label;          // optional pill label at the edge midpoint (e.g. "x3"), null = none
};

struct GraphCanvas {
    f32 scale;                  // screen px per layout unit (1 = 100 %); 0 = not set up yet
    ImVec2 scroll;              // layout coordinates at the canvas' top-left corner
    bool overview;              // minimap in the bottom-right corner
    // this frame (set by canvas_begin)
    ImVec2 pos, size;           // canvas rect on screen
    f32 graph_w, graph_h;
    bool hovered;
    bool mm_hovered;            // mouse is over the minimap
    bool clicked;               // left button pressed on the canvas (not on the minimap)
    bool double_clicked;
    bool right_clicked;         // right button clicked and released without dragging (not on the minimap)
    ImVec2 hover_at;            // layout coordinates of the mouse while hovered
    ImVec2 click_at;            // layout coordinates of the left click
    ImVec2 right_click_at;      // layout coordinates of the right click
    ImVec2 grab_delta;          // after canvas_grab: layout units the mouse moved this frame (node dragging)
    // internal
    u8 drag;                    // 0 none, 1 panning, 2 minimap, 3 grabbed by the owner
    u8 pending;                 // commands applied at the next canvas_begin
    ImVec2 rdown_pos;           // screen pos where right button went down (distinguishes click vs pan)
    bool rdown_valid;
};

constexpr f32 CANVAS_MIN_SCALE = 0.003f;
constexpr f32 CANVAS_MAX_SCALE = 4.0f;

// Starts the canvas as a child region of the remaining window, draws the subtle grid and handles input.
void canvas_begin(GraphCanvas* c, const char* id, f32 graph_w, f32 graph_h);
// Draws the theme-aware minimap (faint edges + node rects tinted with `node_colors`) and ends the child region.
void canvas_end(GraphCanvas* c, const Layout* L, const ImU32* node_colors);

inline ImVec2 canvas_to_screen(const GraphCanvas* c, f32 x, f32 y) {
    return ImVec2(c->pos.x + (x - c->scroll.x) * c->scale, c->pos.y + (y - c->scroll.y) * c->scale);
}
// On the frame of `clicked`: the owner takes this drag (moves a node) instead of panning.
inline void canvas_grab(GraphCanvas* c) { c->drag = 3; }
// True when the layout rect intersects (fully: contains) the visible part of the canvas.
bool canvas_visible(const GraphCanvas* c, f32 x, f32 y, f32 w, f32 h, bool fully = false);

// Styled orthogonal polylines with rounded bends, direction-aware arrowheads, and optional midpoint pills.
void canvas_draw_edges(const GraphCanvas* c, const Layout* L, const CanvasEdgeStyle* styles, ImFont* font = nullptr,
                       f32 font_px = 0.0f);
// Edge closest to layout point `p` within `tol_px` screen pixels (prefers CE_TOP edges), or NONE.
u32 canvas_edge_at(const GraphCanvas* c, const Layout* L, const CanvasEdgeStyle* styles, ImVec2 p, f32 tol_px = 6.0f);

void canvas_fit(GraphCanvas* c);                                   // whole graph, at most 100 %
void canvas_zoom_at(GraphCanvas* c, f32 scale, ImVec2 screen_anchor);
void canvas_center_on(GraphCanvas* c, f32 x, f32 y);               // layout point to the canvas center
void canvas_top_on(GraphCanvas* c, f32 x, f32 y);                  // layout point to the top center (plus a margin)

// CMD_GRAPH_FIT / ZOOM_IN / ZOOM_OUT / ZOOM_100, applied at the canvas' next canvas_begin.
void canvas_command(GraphCanvas* c, u8 cmd);
// The same for the canvas that was focused last frame (hotkeys).
void graph_canvas_command(u8 cmd);
// Ctrl+Wheel from the shell (outside the frame): zooms the canvas under the mouse; false when there is none.
bool graph_canvas_wheel_zoom(int dir);
// The canvas whose window had keyboard focus during the last frame, or null.
const GraphCanvas* graph_canvas_focused();
