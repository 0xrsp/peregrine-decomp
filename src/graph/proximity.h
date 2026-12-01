#pragma once
// Proximity (cross-reference) graph around one item, Binary Ninja style: the function or data item at an address,
// what references it (calling functions, data pointing at it) and what it references (callees, imports, strings,
// globals), expanded breadth first to a depth. Edges point from the referencing item to the referenced one.
#include "analysis/analysis.h"
#include "graph/layout.h"

enum ProxKind : u8 { PX_FUNC, PX_IMPORT, PX_STRING, PX_DATA, PX_KIND_COUNT };

struct ProxNode {
    Rva rva;                        // function start, IAT slot, string start or data address
    u32 id;                         // function index (PX_FUNC), import index (PX_IMPORT), string index (PX_STRING), else NONE
    u8 kind;                        // ProxKind
    u8 dist;                        // steps from the center (0 = center)
};

struct ProxGraph {
    ProxNode* nodes; u32 node_count;        // nodes[0] is the center
    LayoutInEdge* edges; u32 edge_count;    // referencing -> referenced, unique per pair
    u8* edge_kind;                          // lowest XrefKind seen for the pair (call < jump < read < ...)
    u32* edge_count_refs;                   // number of references behind each edge
    bool truncated;                         // hit max_nodes or max_edges
};

// Builds the graph around the item at `at` (the function containing it, else the data item / address itself).
// False when out of memory or `at` is outside the image.
bool proximity_build(ProxGraph* g, const Analysis* a, Rva at, u32 depth, u32 max_nodes, Arena* arena);
const char* prox_kind_name(u8 kind);
