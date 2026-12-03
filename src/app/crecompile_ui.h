#pragma once
// C Function Editor modal: lets the user edit a function's decompiled C source, test-compile or compile & patch
// via external Clang/MSVC/GCC or vendored TinyCC fallback, and commit the result (in-place or grown into `.pgpatch`)
// to the session's PatchVcs.
#include "core/types.h"

// Opens the C function editor for `func_idx` (or the function containing `rva`), prompting for the patched output
// binary path first if none has been chosen yet in this session.
void crecompile_ui_open(u32 func_idx);
void crecompile_ui_open_at(Rva rva);

// Called internally by patch_ui once the first-edit output path dialog completes for a pending C-edit request.
void crecompile_ui_open_confirmed(u32 func_idx);

// Draws the C Function Editor modal when open. Call once per frame from views_draw().
void crecompile_ui_draw();
