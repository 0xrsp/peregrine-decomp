#pragma once
// "Go to" dialog with name completion (analysis/names.h): type part of a name or address, pick a suggestion.
#include "core/types.h"

struct Analysis;
struct CmdCtx;
struct ImFont;

void goto_ui_open();
bool goto_ui_is_open();
// Draws the dialog (if open). Returns true when the user chose a target (stored in *out).
// `generation` changes whenever `a` is a new analysis, so the name index is rebuilt.
// `ctx` (may be null): its name index (with user names) and db_resolve are used when it is over `a`.
bool goto_ui_draw(const Analysis* a, u32 generation, ImFont* mono, Rva* out, CmdCtx* ctx = nullptr);
void goto_ui_shutdown();

// Dev scripts (views.cpp state line): the highlighted suggestion and the number of matches.
const char* goto_ui_selected_name();
u32 goto_ui_match_count();
