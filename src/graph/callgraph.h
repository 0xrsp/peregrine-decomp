#pragma once
// Graph data derived from one analysis generation (DESIGN.md §6.7): the CFG of a function as layout input, and the
// program's call graph (callers / callees per function, imports as external nodes) built from the call / jump xrefs.
#include "analysis/analysis.h"
#include "graph/layout.h"

// ---- CFG of one function --------------------------------------------------------------------------------

// Exception clause of a bytecode function (fmt/vm/module.h VmEh) as graph regions: the guarded range and its handler.
struct FlowEh {
    Rva try_start, try_end;         // [try_start, try_end)
    u32 try_block;                  // local block holding try_start, NONE
    u32 last_block;                 // last local block starting inside the range, NONE
    u32 handler, filter;            // local blocks, NONE
    u8 kind;                        // VmEhKind
    const char* type;               // caught type as written ("" = any / finally)
};

struct FlowGraph {
    u32 func;
    u32 block_count;                // node i = block func.first_block + i
    u32 entry;                      // local index of the entry block
    LayoutInEdge* edges; u32 edge_count;
    u8* kinds;                      // EdgeKind per edge (EDGE_EH: try block -> handler / filter, bytecode only)
    FlowEh* ehs; u32 eh_count;      // bytecode exception clauses (MANAGED.md §2.8), empty for native code
};

// Block-local successor edges of `func`, plus one EDGE_EH edge per exception clause of a bytecode function (try block
// -> handler, and -> filter) so handlers are not disconnected. False when out of memory.
bool flowgraph_build(FlowGraph* g, const Analysis* a, u32 func, Arena* arena);

// ---- call graph -----------------------------------------------------------------------------------------

enum CallFlags : u8 {
    CALL_DIRECT = 1,                // call instruction
    CALL_TAIL = 2,                  // jump to another function's start (tail call / thunk)
};

struct CallEdge {
    u32 caller, callee;             // node ids
    u32 sites;                      // number of call / jump instructions
    u8 flags;                       // CallFlags
};

// Nodes 0 .. func_count-1 are the analysis functions; func_count .. node_count-1 are imports (Image.imports order).
struct CallGraph {
    u32 func_count, import_count, node_count;
    CallEdge* edges; u32 edge_count;            // unique (caller, callee), sorted by caller then callee
    u32* out_first;                             // [node_count + 1]: callees of n are edges[out_first[n] .. out_first[n+1])
    u32* in_first;                              // [node_count + 1] into in_edges
    u32* in_edges;                              // edge ids sorted by callee then caller
};

// Builds the call graph into `arena`. False when out of memory.
bool callgraph_build(CallGraph* cg, const Analysis* a, Arena* arena);

inline u32 cg_callee_count(const CallGraph* cg, u32 node) { return cg->out_first[node + 1] - cg->out_first[node]; }
inline u32 cg_caller_count(const CallGraph* cg, u32 node) { return cg->in_first[node + 1] - cg->in_first[node]; }
inline const CallEdge* cg_callee(const CallGraph* cg, u32 node, u32 i) { return &cg->edges[cg->out_first[node] + i]; }
inline const CallEdge* cg_caller(const CallGraph* cg, u32 node, u32 i) { return &cg->edges[cg->in_edges[cg->in_first[node] + i]]; }
inline bool cg_is_import(const CallGraph* cg, u32 node) { return node >= cg->func_count; }

u32 cg_node_of_func(const CallGraph* cg, u32 func);             // identity, NONE when out of range
Rva cg_node_rva(const CallGraph* cg, const Analysis* a, u32 node);      // function start or IAT slot
const char* cg_node_name(const CallGraph* cg, const Analysis* a, u32 node, char* buf, u32 cap);

// Neighbourhood of `center` for a call-graph view: nodes reachable within `up` caller steps and `down` callee steps
// (breadth first, at most `max_nodes`), and every call edge among them. Node lists / edges are allocated in `arena`;
// `nodes[0]` is the center; edges use indices into `nodes`.
struct CallSubgraph {
    u32* nodes; u32 node_count;
    u8* dist_up;                    // caller distance (0 for the center and callees), 0xFF when not reached that way
    u8* dist_down;
    LayoutInEdge* edges; u32 edge_count;
    u8* edge_flags;                 // CallFlags
    u32* edge_sites;                // call / jump site count per edge
    bool truncated;                 // hit max_nodes
};
bool callgraph_neighbourhood(CallSubgraph* sg, const CallGraph* cg, u32 center, u32 up, u32 down, u32 max_nodes,
                             Arena* arena, bool include_imports = true);
