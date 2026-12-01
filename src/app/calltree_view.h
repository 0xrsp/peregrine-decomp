#pragma once
// Call graph panels (DESIGN.md §6.7): "Call graph" lays out the callers / callees of the function under the cursor up to
// a chosen depth; "Calls" shows the same as two expandable trees (callers, callees), expanded lazily. Both follow the
// shared cursor (unless unpinned) and report navigation through GraphNav (graph_view.h).
#include "app/graph_view.h"

// Draw the panel windows; each returns true when it has keyboard focus.
bool callgraph_view_draw(const char* title, bool* p_open, const Analysis* a, u32 generation, ImFont* mono, GraphNav* nav);
bool calltree_view_draw(const char* title, bool* p_open, const Analysis* a, u32 generation, ImFont* mono, GraphNav* nav);
// Dev / tests: one line describing the call graph view state.
void callgraph_view_state(char* buf, u32 cap);
