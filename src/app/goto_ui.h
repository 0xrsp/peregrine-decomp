#pragma once
// "Go to" dialog with name completion (analysis/names.h): type part of a name or address, pick a suggestion.
#include "core/types.h"

struct Analysis;
struct ImFont;

void goto_ui_open();
bool goto_ui_is_open();
// Draws the dialog (if open). Returns true when the user chose a target (stored in *out).
// `generation` changes whenever `a` is a new analysis, so the name index is rebuilt.
bool goto_ui_draw(const Analysis* a, u32 generation, ImFont* mono, Rva* out);
void goto_ui_shutdown();

// Dev scripts (views.cpp state line): the highlighted suggestion and the number of matches.
const char* goto_ui_selected_name();
u32 goto_ui_match_count();
