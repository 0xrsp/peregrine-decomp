#pragma once
// Text selection with the mouse (disassembly, C listing, Decompiler panel): positions are (block, line, column); the
// panel says which text position is under the mouse and formats its lines, this does the rest (drag, Shift+click,
// drag scrolling, highlight, copy). Columns are bytes of the line's text, as the panels draw them.
#include "core/types.h"
#include "zc/vec.h"

struct ImDrawList;

struct SelPos {
    u32 block;                  // C listing: document block; 0 elsewhere
    u32 line;
    u32 col;                    // NONE = end of the line
};

struct TextSel {
    SelPos anchor, caret;       // where the drag started / is now
    bool set;                   // `anchor` is valid (the selection itself is empty until caret != anchor)
    bool dragging;
    Rva cursor;                 // listings: Nav.cursor and the line layout it was made with; another one drops it
    u32 key;
};

bool sel_empty(const TextSel* s);
// Drops the selection when the cursor moved since (keys, go to, other panels) or the lines were laid out again.
void sel_check(TextSel* s, Rva cursor, u32 key);
// First and last position.
void sel_ends(const TextSel* s, SelPos* first, SelPos* last);
bool sel_has_line(const TextSel* s, u32 block, u32 line);
// Mouse, once per frame after the panel's text item: `pressed` this frame / `held` on that item, `at` = the position
// under the mouse (clamped to the text), `home` = what Shift+click extends from when nothing was clicked before.
void sel_mouse(TextSel* s, bool pressed, bool held, SelPos at, SelPos home);
// Lines to scroll this frame while dragging above y0 / below y1 (faster further out), else 0.
i32 sel_autoscroll(const TextSel* s, f32 y0, f32 y1, f32 line_height);
bool sel_dragging();            // some panel is selecting: keep rendering (drag scrolling needs frames, not input)
// Highlight of one line's selected part; (x, y) = column 0, `len` = the line's length.
void sel_draw_line(ImDrawList* dl, const TextSel* s, u32 block, u32 line, u32 len, f32 x, f32 y, f32 char_width, f32 line_height);
// Copy: append every selected line in order (false: too much text, stop), then sel_copy puts it on the clipboard.
bool sel_append(const TextSel* s, u32 block, u32 line, const char* text, u32 len, Vec<char>* out);
void sel_copy(Vec<char>* out);  // frees `out`
