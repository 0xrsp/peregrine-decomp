#pragma once
// Edit function panel (PANEL_CEDIT, a tab next to the listing): lets the user edit a function's decompiled C source, test-compile or compile & patch
// via external Clang/MSVC/GCC or vendored TinyCC fallback, and commit the result (in-place or grown into `.pgpatch`)
// to the session's PatchVcs.
#include "core/types.h"

// Opens the C function editor for `func_idx` (or the function containing `rva`), prompting for the patched output
// binary path first if none has been chosen yet in this session.
void crecompile_ui_open(u32 func_idx);
void crecompile_ui_open_at(Rva rva);

// Called internally by patch_ui once the first-edit output path dialog completes for a pending C-edit request.
void crecompile_ui_open_confirmed(u32 func_idx);

// The current document has a function open in the editor (the panel is available).
bool crecompile_ui_active();

// Draws the Edit function panel when a function is open. Call once per frame from views_draw().
void crecompile_ui_draw();
const char* crecompile_ui_state();          // dev state line
