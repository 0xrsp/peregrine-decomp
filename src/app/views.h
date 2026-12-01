#pragma once
// Docked panels of the main window (listing, functions, strings, xrefs, imports, exports, segments, info),
// menu, status bar and navigation. Reads the session's current analysis generation (app/session.h).
#include "core/types.h"

struct ImFont;

void views_set_fonts(ImFont* ui, ImFont* mono);
void views_draw(bool* quit);                // one frame of the main window contents
bool views_open(const wchar_t* path);       // open + start the analysis; errors go to a popup
void views_close();
bool views_take_open_dialog();              // true once after File > Open (the shell runs the OS dialog)
void views_on_generation();                 // a new analysis generation was adopted
