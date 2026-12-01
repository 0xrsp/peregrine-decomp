#pragma once
// The main window's contents: file tabs (one Session per open file), docked panels (listing instances, hex,
// lists, summary), menus, status bar, hotkey dispatch and the dev key scripts. Panels share state through
// app/ui.h and live in their own *_view.cpp files.
#include "core/types.h"

void views_init();                          // after settings_init: view options from the ini
void views_draw(bool* quit);                // one frame of the main window contents
bool views_open(const wchar_t* path);       // open (or switch to) a file + start its analysis; errors go to a popup
void views_close_all();
bool views_poll();                          // between frames: adopt finished analyses; true when one was adopted
bool views_busy();                          // some file is being analyzed
bool views_take_open_dialog();              // true once after File > Open (the shell runs the OS dialog)
bool views_take_diff_dialog();              // true once after File > Diff with... (the shell asks for the other file)
void views_diff_with(const wchar_t* path);  // diff the current file with `path`
bool views_take_title_dirty();              // true once after the current file changed (the shell sets the title)
const char* views_title();                  // current file name (UTF-8), or null
void views_zoom(int dir);                   // +1 / -1 step, 0 = reset (also Ctrl+Wheel from the shell)
void views_save_settings();                 // copy view state into g_settings (before the ini is written)

// Dev: scripted input for testing (--keys "Ctrl+End @ G type:main Enter @", --state-out, --exit). Tokens: key
// chords, "@" (state line), "wait" / "wait:N" (frames), "type:<text>", "open:<path>", "mouse:<x>,<y>", "click",
// "dclick", "wheel:<n>", "theme:<id>", "diff:<path>", "shot:<file.png>" (PrintWindow capture of the app window).
void views_script(const char* keys, const char* state_out, bool exit_when_done);
bool views_script_running();                // the shell keeps rendering frames while true
const wchar_t* views_take_shot();           // a "shot:" token asks the shell for a capture after this frame
