#pragma once
// Layered (Sugiyama) layout of a directed graph with sized nodes (DESIGN.md §6.7 Graph): cycle removal by DFS back
// edges, longest-path layering with a sinking pass, dummy nodes for long edges, barycenter crossing reduction,
// Brandes-Köpf x coordinates and orthogonal edge routing through horizontal tracks between the layers.
// Used for CFGs (nodes = blocks) and call graphs (nodes = functions). Deterministic; plain arrays out.
//
// Edges leave their source at a port on its bottom side and enter their target at a port on its top side. Back
// edges (and self loops) leave downwards too, run up beside the nodes in their own lane and come in from above.
#include "core/types.h"

struct Arena;

struct LayoutSize {
    f32 w, h;
};

struct LayoutInEdge {
    u32 from, to;                   // node indices
};

struct LayoutParams {
    f32 node_gap;                   // min horizontal space between nodes of one layer (vertical when horizontal)
    f32 layer_gap;                  // min vertical space between layers (horizontal when horizontal)
    f32 track_gap;                  // space between parallel edge tracks / lanes / ports
    f32 margin;                     // around the drawing
    u32 sweeps;                     // max crossing-reduction sweeps (0 = default)
    bool horizontal;                // false: top-to-bottom (CFG), true: left-to-right (call graph)
};
LayoutParams layout_default_params();

enum LayoutEdgeFlags : u8 {
    LE_BACK = 1,                    // reversed for layering: target is above the source (loop)
    LE_SELF = 2,                    // from == to
    LE_INVALID = 4,                 // endpoint out of range: no points
};

struct LayoutPoint {
    f32 x, y;
};

struct LayoutRect {
    f32 x, y, w, h;                 // top-left corner + size
};

struct LayoutEdge {
    u32 from, to;
    u32 first_point, point_count;   // orthogonal polyline in Layout.points: first on from's bottom, last on to's top
    u8 flags;                       // LayoutEdgeFlags
};

struct Layout {
    LayoutRect* nodes; u32 node_count;          // same order as the input sizes
    LayoutEdge* edges; u32 edge_count;          // same order as the input edges
    LayoutPoint* points; u32 point_count;
    u32* node_layer;                            // layer of each node (0 = top)
    u32 layer_count;
    u32 dummy_count;                            // virtual nodes inserted for long / back edges
    u32 crossings;                              // edge crossings between adjacent layers after reduction
    f32 width, height;                          // drawing size, margins included
    bool horizontal;                            // true: layers run left-to-right (edges exit right, enter left)
};

// Lays out `node_count` nodes with `sizes` and directed `edges`. `root` (or NONE = 0xFFFFFFFF) is where the DFS for
// cycle removal starts, so it ends up on top (CFG entry block). Everything (scratch and result) is allocated from
// `arena`; the caller frees or resets it. False only when the arena is exhausted.
bool layout_graph(Layout* out, Arena* arena, const LayoutSize* sizes, u32 node_count, const LayoutInEdge* edges,
                  u32 edge_count, u32 root, const LayoutParams* params);
