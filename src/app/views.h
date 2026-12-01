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
bool views_take_title_dirty();              // true once after the open file changed (the shell sets the title)
void views_on_generation();                 // a new analysis generation was adopted
void views_zoom(int dir);                   // +1 / -1 step, 0 = reset (also Ctrl+Wheel from the shell)

// Dev: scripted key chords for testing hotkeys (--keys "Ctrl+End @ G type:main Enter @", --state-out, --exit).
void views_script(const char* keys, const char* state_out, bool exit_when_done);
bool views_script_running();                // the shell keeps rendering frames while true
