#pragma once
// Graph panel: the control-flow graph of the function under the shared cursor (DESIGN.md §6.7). Blocks are boxes with
// their disassembly, edges are colored by kind (conditional taken green / not taken red, unconditional blue, back
// edges thicker). Layouts are cached per (generation, function, font size). views.cpp owns the cursor and history;
// this panel reports what the user did through GraphNav.
#include "analysis/analysis.h"

struct ImFont;

struct GraphNav {
    Rva cursor;                 // in: shared cursor
    Rva select;                 // out: move the cursor here (no history), RVA_NONE = nothing
    Rva jump;                   // out: navigate here (history), RVA_NONE = nothing
};

// Draws the panel window `title`; returns true when it has keyboard focus.
bool graph_view_draw(const char* title, bool* p_open, const Analysis* a, u32 generation, ImFont* mono, GraphNav* nav);
// Bring the cursor into view the next time the graph is drawn (after switching to it with Space).
void graph_view_reveal();
// Dev / tests: one line describing the graph state (function, blocks, zoom, layout time).
void graph_view_state(char* buf, u32 cap);
