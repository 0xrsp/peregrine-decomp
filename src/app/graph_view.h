#pragma once
// Unified Graph panel (DESIGN.md §6.7): combines the Control-Flow Graph (CFG), Call Graph (Calls), and Proximity /
// Cross-Reference Graph (Refs) in one canvas with shared pan / zoom / minimap, inline search, node dragging, hover
// previews, token & call-chain highlighting, and seamless pivoting between modes.
#include "analysis/analysis.h"

struct ImFont;

enum GraphMode : u8 {
    GRAPH_MODE_CFG = 0,         // control flow of the current function
    GRAPH_MODE_CALLS = 1,       // call graph neighbourhood (callers / callees)
    GRAPH_MODE_REFS = 2,        // proximity / cross-reference graph around the cursor item
};

struct GraphNav {
    Rva cursor;                 // in: shared cursor
    Rva select;                 // out: move the cursor here (no history), RVA_NONE = nothing
    Rva jump;                   // out: navigate here (history), RVA_NONE = nothing
};

// Draws the panel window `title`; returns true when it has keyboard focus.
bool graph_view_draw(const char* title, bool* p_open, const Analysis* a, u32 generation, ImFont* mono, GraphNav* nav);
// Bring the cursor into view the next time CFG mode is drawn (after switching to it with Space).
void graph_view_reveal();
// Switch the unified Graph panel's active mode (GraphMode).
void graph_view_set_mode(u8 mode);
u8 graph_view_mode();
// Graph-specific hotkey dispatch while PANEL_GRAPH is focused (Ctrl+F find, Esc close find, Enter follow in Calls/Refs).
bool graph_view_command(u8 cmd);
// Dev / tests: one line describing the graph state (mode, nodes, edges, zoom, layout time).
void graph_view_state(char* buf, u32 cap);
