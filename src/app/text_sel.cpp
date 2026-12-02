// Text selection shared by the code panels (text_sel.h).
#include "app/text_sel.h"
#include "app/ui.h"
#include "core/json.h"
#include "imgui.h"
#include <math.h>

static constexpr u32 SEL_COPY_MAX = 64u << 20;     // bytes of one copy
static int s_drag_frame = -1;                       // last frame a panel was selecting

static bool same_line(const SelPos& a, const SelPos& b) { return a.block == b.block && a.line == b.line; }

static bool before(const SelPos& a, const SelPos& b) {
    if (a.block != b.block) return a.block < b.block;
    if (a.line != b.line) return a.line < b.line;
    return a.col < b.col;
}

bool sel_empty(const TextSel* s) { return !s->set || (same_line(s->anchor, s->caret) && s->anchor.col == s->caret.col); }

void sel_check(TextSel* s, Rva cursor, u32 key) {
    if (s->set && (s->cursor != cursor || s->key != key)) *s = {};
}

void sel_ends(const TextSel* s, SelPos* first, SelPos* last) {
    const bool swap = before(s->caret, s->anchor);
    *first = swap ? s->caret : s->anchor;
    *last = swap ? s->anchor : s->caret;
}

bool sel_has_line(const TextSel* s, u32 block, u32 line) {
    if (sel_empty(s)) return false;
    SelPos a, b;
    sel_ends(s, &a, &b);
    const SelPos p = { block, line, 0 };
    return (same_line(p, a) || before(a, p)) && (same_line(p, b) || before(p, b));
}

// Selected columns [c0, c1) of a line; `more`: the selection goes on in the next line.
static bool line_range(const TextSel* s, u32 block, u32 line, u32 len, u32* c0, u32* c1, bool* more) {
    if (!sel_has_line(s, block, line)) return false;
    SelPos a, b;
    sel_ends(s, &a, &b);
    const SelPos p = { block, line, 0 };
    *more = !same_line(p, b);
    *c0 = same_line(p, a) && a.col < len ? a.col : same_line(p, a) ? len : 0;
    *c1 = !*more && b.col < len ? b.col : len;
    return true;
}

void sel_mouse(TextSel* s, bool pressed, bool held, SelPos at, SelPos home) {
    if (pressed) {
        const bool extend = ImGui::GetIO().KeyShift;
        if (!extend) s->anchor = at;
        else if (!s->set) s->anchor = home;
        s->caret = at;
        s->set = s->dragging = true;
    } else if (!held) {
        s->dragging = false;
    } else if (s->dragging && ImGui::IsMouseDragging(ImGuiMouseButton_Left)) {
        s->caret = at;
    }
    if (s->dragging) s_drag_frame = ImGui::GetFrameCount();
}

i32 sel_autoscroll(const TextSel* s, f32 y0, f32 y1, f32 line_height) {
    static f32 s_rest;          // part of a line not scrolled yet
    if (!s->dragging || !ImGui::IsMouseDragging(ImGuiMouseButton_Left)) return 0;
    const f32 y = ImGui::GetIO().MousePos.y;
    const f32 out = y < y0 ? y - y0 : y > y1 ? y - y1 : 0.0f;
    if (out == 0.0f) { s_rest = 0.0f; return 0; }
    f32 rate = 10.0f + 12.0f * fabsf(out) / line_height;       // lines per second
    if (rate > 400.0f) rate = 400.0f;
    s_rest += (out < 0.0f ? -rate : rate) * ImGui::GetIO().DeltaTime;
    const i32 lines = (i32)s_rest;
    s_rest -= (f32)lines;
    return lines;
}

bool sel_dragging() { return s_drag_frame >= 0 && s_drag_frame == ImGui::GetFrameCount(); }

void sel_draw_line(ImDrawList* dl, const TextSel* s, u32 block, u32 line, u32 len, f32 x, f32 y, f32 char_width, f32 line_height) {
    u32 c0, c1;
    bool more;
    if (!line_range(s, block, line, len, &c0, &c1, &more)) return;
    const f32 x1 = x + ((f32)c1 + (more ? 0.5f : 0.0f)) * char_width;      // the line break shows as half a character
    const f32 x0 = x + (f32)c0 * char_width;
    if (x1 > x0) dl->AddRectFilled(ImVec2(x0, y), ImVec2(x1, y + line_height), ImGui::GetColorU32(ImGuiCol_TextSelectedBg));
}

// Back to the start of the UTF-8 character holding `col`.
static u32 char_start(const char* text, u32 len, u32 col) {
    while (col && col < len && ((u8)text[col] & 0xC0) == 0x80) --col;
    return col;
}

bool sel_append(const TextSel* s, u32 block, u32 line, const char* text, u32 len, Vec<char>* out) {
    u32 c0, c1;
    bool more;
    if (!line_range(s, block, line, len, &c0, &c1, &more)) return true;
    if (out->count > SEL_COPY_MAX) return false;
    c0 = char_start(text, len, c0);
    c1 = char_start(text, len, c1);
    if (c1 > c0) buf_append(out, text + c0, c1 - c0);
    if (more) vec_push(out, '\n');
    return true;
}

void sel_copy(Vec<char>* out) {
    u32 lines = 1;
    for (u32 i = 0; i < out->count; ++i) lines += out->data[i] == '\n';
    const bool cut = out->count > SEL_COPY_MAX;
    if (vec_push(out, '\0')) {
        ui_copy_text(out->data);
        if (cut) ui_status("Selection too large: copied its first %u lines.", lines);
        else ui_status("Copied %u line%s.", lines, lines == 1 ? "" : "s");
    } else {
        ui_status("Copy failed: out of memory.");
    }
    vec_free(out);
}
