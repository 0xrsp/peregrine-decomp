#pragma once
// Caller / callee tree panel ("Calls", DESIGN.md §6.7) and the shared per-generation CallGraph cache used by both
// Calls and the unified Graph panel (graph_view.h).
#include "app/graph_view.h"
#include "graph/callgraph.h"

// Shared call graph built once per analysis generation (null on OOM).
const CallGraph* calltree_shared_callgraph(const Analysis* a, u32 generation);
// Draws the "Calls" expandable caller / callee tree panel; returns true when it has keyboard focus.
bool calltree_view_draw(const char* title, bool* p_open, const Analysis* a, u32 generation, ImFont* mono, GraphNav* nav);
