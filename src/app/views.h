#pragma once
// The main window's contents: file tabs (one Session per open file), docked panels (listing instances, hex,
// lists, summary), menus, status bar, hotkey dispatch and the dev key scripts. Panels share state through
// app/ui.h and live in their own *_view.cpp files.
#include "core/types.h"

void views_init();                          // after settings_init: view options from the ini
void views_draw(bool* quit);                // one frame of the main window contents
bool views_open(const wchar_t* path);       // open (or switch to) a file + start its analysis; errors go to a popup
// Several files at once: each opens in its tab; two or more binaries also join one project (project_ui_add_files).
void views_open_many(const wchar_t* const* paths, u32 n);
void views_close_all();
void views_flush_for_exit();                // fast app exit: persist dirty state without freeing memory
bool views_poll();                          // between frames: adopt finished analyses; true when one was adopted
bool views_busy();                          // some file is being analyzed
bool views_take_open_dialog();              // true once after File > Open (the shell runs the OS dialog)
const wchar_t* views_open_dialog_filter();  // OPENFILENAME filter for File > Open (double-NUL terminated)
// Other file dialogs (Diff with, Open as, Export, Import symbols, ...): the shell asks views which one was requested,
// runs it with this spec and hands back the path.
struct FileDialogSpec {
    const wchar_t* title;
    const wchar_t* filter;      // OPENFILENAME filter (double-NUL terminated)
    const wchar_t* ext;         // default extension for save dialogs, or null
    bool save;
    bool folder;                // pick a folder (FD_EXTRACT_ALL); `filter` / `ext` unused
};
u8 views_take_file_dialog();                // FileDialogKind (app/ui.h), 0 = none
const FileDialogSpec* views_file_dialog_spec(u8 kind);
// Initial file name / folder for a dialog (empty = the system's choice).
void views_file_dialog_initial(u8 kind, wchar_t* path, u32 cap);
void views_file_chosen(u8 kind, const wchar_t* path);
void views_file_cancelled(u8 kind);
bool views_take_title_dirty();              // true once after the current file changed (the shell sets the title)
const char* views_title();                  // current file name (UTF-8), or null
void views_zoom(int dir);                   // +1 / -1 step, 0 = reset (also Ctrl+Wheel from the shell)
void views_save_settings();                 // copy view state into g_settings (before the ini is written)

// Dev: scripted input for testing (--keys "Ctrl+End @ G type:main Enter @", --state-out, --exit). Tokens: key
// chords, "@" (state line), "wait" / "wait:N" (frames), "type:<text>", "open:<path>", "mouse:<x>,<y>", "click",
// "dclick", "rclick", "mdown" / "mup" (drags), "sdown" / "sup" (hold Shift), "wheel:<n>", "theme:<id>", "diff:<path>",
// "search:<b|t|r|i|p|n|s>:<query>", "asm:<text>", "file:<kind>:<path>",
// "member:<path>" (select it in the Members tree), "mdtable:<name>" (show that Metadata table),
// "shot:<file.png>" (PrintWindow capture of the app window); "%20" in a payload is a space.
void views_script(const char* keys, const char* state_out, bool exit_when_done);
bool views_script_running();                // the shell keeps rendering frames while true
const wchar_t* views_take_shot();           // a "shot:" token asks the shell for a capture after this frame
