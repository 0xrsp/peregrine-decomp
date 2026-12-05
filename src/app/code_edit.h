#pragma once
// C source editor widget (the Edit function panel): syntax colors (find_c_color_line plus multi-line comments), line
// numbers, bracket matching, completion (keywords, the buffer's identifiers, program names from a callback), smart
// indent (Enter keeps / adds a level after `{` or a brace-less `if` / `for` / `while` / `else`, `}` dedents, Tab /
// Shift+Tab indent the selected lines), auto-closed brackets and quotes, Ctrl+/ line comments, undo / redo.
// The text is one UTF-8 buffer with byte offsets for cursor and selection; lines are re-indexed after each change
// (function-sized sources, so a full pass is cheap). Diagnostic marks (compiler errors / warnings) are drawn as
// squiggles with a gutter dot and show their message on hover; edits above a mark move it with its line.
#include "core/vec.h"

struct CeUndo {
    u32 pos;                    // where the change starts
    u32 del_off, del_len;       // removed text (CodeEdit.undo_text)
    u32 ins_off, ins_len;       // inserted text
    u32 cur_before, anchor_before, cur_after;
    u8 kind;                    // CeOpKind: consecutive typing / deleting merges into one step
};

struct CeCand {
    u32 text;                   // offset into CodeEdit.comp_text
    u16 len;
    u8 kind;                    // CeCandKind
};

enum CeMarkSev : u8 { CE_MARK_ERROR, CE_MARK_WARNING };

struct CeMark {
    u32 line;                   // 0-based
    u32 col;                    // 0-based byte column, NONE = the whole line
    u32 msg, msg_len;           // in CodeEdit.mark_text
    u8 sev;                     // CeMarkSev
};

constexpr u32 CE_MAX_CANDS = 64;

struct CodeEdit {
    Vec<char> text;             // NUL-terminated; count = length without the NUL
    Vec<u32> lines;             // start offset of each line
    Vec<u8> line_in_comment;    // per line: starts inside a /* */ comment
    u32 max_cols;               // widest line (columns, tabs expanded)
    u32 cur, anchor;            // byte offsets; the selection is [min, max)
    i32 want_col;               // column Up / Down / PageUp / PageDown keep, -1 = the cursor's
    u32 version;                // bumped by every change of the text
    bool tabs;                  // indent with tabs (the text was indented with tabs), else 4 spaces
    bool active;               // has the keyboard
    bool focus_request;         // take the keyboard next frame
    bool dragging;              // mouse selection
    bool scroll_to_cursor;
    // Undo: records [0, undo_count), redo from undo_at.
    Vec<CeUndo> undo;
    u32 undo_at;
    Vec<char> undo_text;
    f64 last_edit_time;
    // Completion list (open while comp_open).
    bool comp_open;
    bool comp_forced;           // Ctrl+Space: also for a one-letter or empty word
    bool comp_scroll;           // bring the selection into view
    u32 comp_word;              // start of the word being completed
    u32 comp_version;           // `version` the list was built for
    i32 comp_sel;
    u32 comp_count;
    CeCand comp[CE_MAX_CANDS];
    Vec<char> comp_text;
    Vec<u8> kinds;              // syntax kinds of the line being drawn
    Vec<CeMark> marks;
    Vec<char> mark_text;
};

// Program names for completion: writes up to `max` names matching prefix[0, n) (best first) to `out`. The pointers
// must stay valid until the end of the frame. Names that aren't C identifiers are skipped by the editor.
typedef u32 (*CodeEditNamesFn)(void* user, const char* prefix, u32 n, const char** out, u32 max);

struct CodeEditOpts {
    CodeEditNamesFn names = nullptr;
    void* user = nullptr;
};

void code_edit_set_text(CodeEdit* e, const char* text);    // replaces the text, clears the undo history
inline const char* code_edit_text(const CodeEdit* e) { return e->text.data ? e->text.data : ""; }
void code_edit_free(CodeEdit* e);
void code_edit_clear_marks(CodeEdit* e);
void code_edit_add_mark(CodeEdit* e, u32 line, u32 col, u8 sev, const char* msg, u32 msg_len);
// Draws the editor filling `size` (ImGui sizing: 0 = default, negative = right / bottom edge minus that much) and
// handles its input. Returns true when the text changed this frame.
bool code_edit_draw(CodeEdit* e, const char* id, f32 w, f32 h, const CodeEditOpts* opts);
// Dev state line: cursor line:column, selection, completion, undo depth and the first lines ('|' = line break).
void code_edit_state(const CodeEdit* e, char* buf, u32 cap);
