// C source editor widget (code_edit.h).
#include "app/code_edit.h"
#include "app/find_text.h"
#include "app/theme.h"
#include "app/ui.h"
#include "decomp/decomp.h"
#include "imgui.h"
#include "imgui_internal.h"
#include <float.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

namespace {

enum CeOpKind : u8 { CE_OP_OTHER, CE_OP_TYPE, CE_OP_BACKSPACE, CE_OP_DELETE };
enum CeCandKind : u8 { CE_CAND_LOCAL, CE_CAND_KEYWORD, CE_CAND_TYPE, CE_CAND_PROGRAM };

constexpr u32 CE_TAB = 4;                       // tab stops and the indent width
constexpr u32 CE_UNDO_TEXT_MAX = 16u << 20;     // history text beyond this: start over
constexpr u32 CE_COMP_ROWS = 10;
constexpr u32 CE_BRACKET_SCAN = 256u << 10;

}  // namespace

static const char* const CE_KEYWORDS[] = {
    "break", "case", "continue", "default", "do", "else", "enum", "extern", "for", "goto", "if", "inline", "register",
    "restrict", "return", "sizeof", "static", "struct", "switch", "typedef", "union", "volatile", "while", "const",
    "NULL", "true", "false",
};
static const char* const CE_TYPES[] = {
    "void", "bool", "char", "short", "int", "long", "float", "double", "signed", "unsigned",
    "int8_t", "int16_t", "int32_t", "int64_t", "uint8_t", "uint16_t", "uint32_t", "uint64_t", "intptr_t", "uintptr_t",
    "size_t", "ptrdiff_t", "wchar_t", "__int8", "__int16", "__int32", "__int64",
    "BYTE", "WORD", "DWORD", "QWORD", "BOOL", "HANDLE", "PVOID", "LPVOID", "LPCSTR", "LPCWSTR", "SIZE_T", "ULONG_PTR",
};

static bool is_ident(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
}
static bool is_space(char c) { return c == ' ' || c == '\t'; }
static bool is_cont(char c) { return ((u8)c & 0xC0) == 0x80; }     // UTF-8 continuation byte
static char lower(char c) { return c >= 'A' && c <= 'Z' ? (char)(c + 32) : c; }

static char at(const CodeEdit* e, u32 i) { return i < e->text.count ? e->text.data[i] : 0; }
static u32 sel_lo(const CodeEdit* e) { return e->cur < e->anchor ? e->cur : e->anchor; }
static u32 sel_hi(const CodeEdit* e) { return e->cur < e->anchor ? e->anchor : e->cur; }
static bool has_sel(const CodeEdit* e) { return e->cur != e->anchor; }

// ---- lines -----------------------------------------------------------------------------------------

static u32 line_of(const CodeEdit* e, u32 off) {
    u32 lo = 0, hi = e->lines.count;
    while (hi - lo > 1) {
        const u32 mid = (lo + hi) / 2;
        if (e->lines.data[mid] <= off) lo = mid;
        else hi = mid;
    }
    return lo;
}
static u32 line_start(const CodeEdit* e, u32 li) { return e->lines.data[li]; }
static u32 line_end(const CodeEdit* e, u32 li) {      // excluding the '\n'
    return li + 1 < e->lines.count ? e->lines.data[li + 1] - 1 : e->text.count;
}

static u32 col_step(u32 col, char c) {
    if (c == '\t') return (col / CE_TAB + 1) * CE_TAB;
    return is_cont(c) ? col : col + 1;
}

static u32 col_of(const CodeEdit* e, u32 off) {
    const u32 li = line_of(e, off);
    u32 col = 0;
    for (u32 i = line_start(e, li); i < off; ++i) col = col_step(col, e->text.data[i]);
    return col;
}

// The offset in line `li` nearest to column `col`.
static u32 off_at_col(const CodeEdit* e, u32 li, u32 col) {
    const u32 end = line_end(e, li);
    u32 c = 0, i = line_start(e, li);
    while (i < end) {
        u32 n = i + 1;
        while (n < end && is_cont(e->text.data[n])) ++n;
        const u32 next = col_step(c, e->text.data[i]);
        if (col < next) return (col - c) * 2 < next - c ? i : n;
        c = next;
        i = n;
    }
    return end;
}

static u32 indent_len(const CodeEdit* e, u32 li) {      // bytes of leading whitespace
    const u32 s = line_start(e, li), end = line_end(e, li);
    u32 i = s;
    while (i < end && is_space(e->text.data[i])) ++i;
    return i - s;
}

// Line starts and which lines begin inside a block comment; also the widest line.
static void reindex(CodeEdit* e) {
    e->lines.count = 0;
    e->line_in_comment.count = 0;
    vec_push(&e->lines, 0u);
    vec_push(&e->line_in_comment, (u8)0);
    u8 st = 0;                  // 0 code, 1 block comment, 2 line comment, 3 "string", 4 'char'
    u32 col = 0, widest = 0;
    const char* t = e->text.data;
    const u32 n = e->text.count;
    for (u32 i = 0; i < n; ++i) {
        const char c = t[i];
        if (c == '\n') {
            if (st != 1) st = 0;
            if (col > widest) widest = col;
            col = 0;
            vec_push(&e->lines, i + 1);
            vec_push(&e->line_in_comment, (u8)(st == 1));
            continue;
        }
        col = col_step(col, c);
        const char nx = i + 1 < n ? t[i + 1] : 0;
        switch (st) {
            case 0:
                if (c == '/' && nx == '*') { st = 1; ++i; ++col; }
                else if (c == '/' && nx == '/') st = 2;
                else if (c == '"') st = 3;
                else if (c == '\'') st = 4;
                break;
            case 1:
                if (c == '*' && nx == '/') { st = 0; ++i; ++col; }
                break;
            case 3: case 4:
                if (c == '\\' && nx && nx != '\n') { ++i; ++col; }
                else if (c == (st == 3 ? '"' : '\'')) st = 0;
                break;
            default: break;
        }
    }
    e->max_cols = col > widest ? col : widest;
}

// ---- editing ---------------------------------------------------------------------------------------

// Marks below an edit follow their line; marks on removed lines go to the line the edit starts in.
static void shift_marks(CodeEdit* e, u32 a, u32 b, const char* s, u32 n) {
    if (!e->marks.count || !e->lines.count) return;
    u32 del_nl = 0, ins_nl = 0;
    for (u32 i = a; i < b; ++i) del_nl += e->text.data[i] == '\n';
    for (u32 i = 0; i < n; ++i) ins_nl += s[i] == '\n';
    if (del_nl == ins_nl) return;
    const u32 la = line_of(e, a);
    for (u32 i = 0; i < e->marks.count; ++i) {
        CeMark& m = e->marks.data[i];
        if (m.line <= la) continue;
        if (m.line <= la + del_nl) m.line = la;
        else m.line = m.line - del_nl + ins_nl;
    }
}

static bool raw_replace(CodeEdit* e, u32 a, u32 b, const char* s, u32 n) {
    const u32 old = e->text.count;
    if (b > old) b = old;
    if (a > b) a = b;
    const u64 len = (u64)old - (b - a) + n;
    if (len >= 0x7FFFFFFFu || !vec_reserve(&e->text, (u32)len + 1)) return false;
    shift_marks(e, a, b, s, n);
    memmove(e->text.data + a + n, e->text.data + b, old - b + 1);      // with the NUL
    if (n) memcpy(e->text.data + a, s, n);
    e->text.count = (u32)len;
    reindex(e);
    ++e->version;
    return true;
}

static bool pool_append(Vec<char>* v, const char* s, u32 n) {
    if (!n) return true;
    if (!vec_reserve(v, v->count + n)) return false;
    memcpy(v->data + v->count, s, n);
    v->count += n;
    return true;
}

static void clear_history(CodeEdit* e) {
    e->undo.count = 0;
    e->undo_at = 0;
    e->undo_text.count = 0;
}

// Tries to extend the last undo step with this change (typing a word, holding Backspace / Delete).
static bool merge_undo(CodeEdit* e, u32 a, u32 b, const char* s, u32 n, u8 kind) {
    if (kind == CE_OP_OTHER || !e->undo_at || e->undo_at != e->undo.count) return false;
    if (ImGui::GetTime() - e->last_edit_time > 1.5) return false;
    CeUndo* u = &e->undo.data[e->undo_at - 1];
    if (u->kind != kind) return false;
    const u32 pool_end = e->undo_text.count;
    switch (kind) {
        case CE_OP_TYPE: {
            if (a != b || a != u->pos + u->ins_len || u->ins_off + u->ins_len != pool_end || !u->ins_len) return false;
            const char last = e->undo_text.data[u->ins_off + u->ins_len - 1];
            if (n == 1 && is_space(s[0]) && !is_space(last)) return false;     // a new word starts a new step
            if (!pool_append(&e->undo_text, s, n)) return false;
            u->ins_len += n;
            return true;
        }
        case CE_OP_BACKSPACE: {
            if (n || u->ins_len || b != u->pos || u->del_off + u->del_len != pool_end) return false;
            const u32 k = b - a;
            if (!vec_reserve(&e->undo_text, pool_end + k)) return false;
            char* d = e->undo_text.data + u->del_off;
            memmove(d + k, d, u->del_len);
            memcpy(d, e->text.data + a, k);
            e->undo_text.count += k;
            u->pos = a;
            u->del_len += k;
            u->ins_off = u->del_off + u->del_len;
            return true;
        }
        case CE_OP_DELETE: {
            if (n || u->ins_len || a != u->pos || u->del_off + u->del_len != pool_end) return false;
            if (!pool_append(&e->undo_text, e->text.data + a, b - a)) return false;
            u->del_len += b - a;
            u->ins_off = u->del_off + u->del_len;
            return true;
        }
        default: return false;
    }
}

// Replaces [a, b) with s[0, n) as one undo step; the cursor goes to `cur_after` (NONE: after the new text).
static void edit(CodeEdit* e, u32 a, u32 b, const char* s, u32 n, u32 cur_after = NONE, u8 kind = CE_OP_OTHER) {
    if (a > b) { const u32 t = a; a = b; b = t; }
    if (b > e->text.count) b = e->text.count;
    if (a > b) a = b;
    if (a == b && !n) return;
    // Text inside the buffer would move under memmove: copy it out first.
    Vec<char> tmp = {};
    if (n && s >= e->text.data && s < e->text.data + e->text.cap) {
        if (!pool_append(&tmp, s, n)) return;
        s = tmp.data;
    }
    if (!merge_undo(e, a, b, s, n, kind)) {
        e->undo.count = e->undo_at;
        e->undo_text.count = e->undo_at ? e->undo.data[e->undo_at - 1].ins_off + e->undo.data[e->undo_at - 1].ins_len : 0;
        if (e->undo_text.count + (b - a) + n > CE_UNDO_TEXT_MAX) clear_history(e);
        CeUndo u = {};
        u.pos = a;
        u.del_off = e->undo_text.count;
        u.del_len = b - a;
        u.cur_before = e->cur;
        u.anchor_before = e->anchor;
        u.kind = kind;
        if (pool_append(&e->undo_text, e->text.data + a, b - a)) {
            u.ins_off = e->undo_text.count;
            u.ins_len = n;
            if (pool_append(&e->undo_text, s, n) && vec_push(&e->undo, u)) e->undo_at = e->undo.count;
            else clear_history(e);
        } else {
            clear_history(e);
        }
    }
    if (!raw_replace(e, a, b, s, n)) { vec_free(&tmp); return; }
    vec_free(&tmp);
    const u32 c = cur_after == NONE ? a + n : cur_after;
    e->cur = e->anchor = c < e->text.count ? c : e->text.count;
    if (e->undo_at) e->undo.data[e->undo_at - 1].cur_after = e->cur;
    e->last_edit_time = ImGui::GetTime();
    e->want_col = -1;
    e->scroll_to_cursor = true;
}

static void undo(CodeEdit* e) {
    if (!e->undo_at) return;
    const CeUndo u = e->undo.data[--e->undo_at];
    raw_replace(e, u.pos, u.pos + u.ins_len, e->undo_text.data + u.del_off, u.del_len);
    e->cur = u.cur_before <= e->text.count ? u.cur_before : e->text.count;
    e->anchor = u.anchor_before <= e->text.count ? u.anchor_before : e->text.count;
    e->last_edit_time = 0;
    e->want_col = -1;
    e->scroll_to_cursor = true;
}

static void redo(CodeEdit* e) {
    if (e->undo_at >= e->undo.count) return;
    const CeUndo u = e->undo.data[e->undo_at++];
    raw_replace(e, u.pos, u.pos + u.del_len, e->undo_text.data + u.ins_off, u.ins_len);
    e->cur = e->anchor = u.cur_after <= e->text.count ? u.cur_after : e->text.count;
    e->last_edit_time = 0;
    e->want_col = -1;
    e->scroll_to_cursor = true;
}

void code_edit_set_text(CodeEdit* e, const char* text) {
    const u32 n = text ? (u32)strlen(text) : 0;
    e->text.count = 0;
    if (!vec_reserve(&e->text, n + 1)) return;
    if (n) memcpy(e->text.data, text, n);
    e->text.data[n] = 0;
    e->text.count = n;
    reindex(e);
    ++e->version;
    e->cur = e->anchor = 0;
    e->want_col = -1;
    e->tabs = false;
    for (u32 li = 0; li < e->lines.count; ++li) {         // the first indented line decides
        const char c = at(e, line_start(e, li));
        if (c == ' ' || c == '\t') { e->tabs = c == '\t'; break; }
    }
    clear_history(e);
    code_edit_clear_marks(e);
    e->comp_open = false;
    e->scroll_to_cursor = true;
}

void code_edit_clear_marks(CodeEdit* e) {
    e->marks.count = 0;
    e->mark_text.count = 0;
}

void code_edit_add_mark(CodeEdit* e, u32 line, u32 col, u8 sev, const char* msg, u32 msg_len) {
    CeMark m = { line, col, e->mark_text.count, msg_len, sev };
    if (!pool_append(&e->mark_text, msg, msg_len)) return;
    vec_push(&e->marks, m);
}

void code_edit_free(CodeEdit* e) {
    vec_free(&e->text);
    vec_free(&e->lines);
    vec_free(&e->line_in_comment);
    vec_free(&e->undo);
    vec_free(&e->undo_text);
    vec_free(&e->comp_text);
    vec_free(&e->kinds);
    vec_free(&e->marks);
    vec_free(&e->mark_text);
    *e = {};
}

// ---- movement --------------------------------------------------------------------------------------

static void move_to(CodeEdit* e, u32 off, bool extend, bool keep_col = false) {
    e->cur = off < e->text.count ? off : e->text.count;
    if (!extend) e->anchor = e->cur;
    if (!keep_col) e->want_col = -1;
    e->scroll_to_cursor = true;
}

static u32 prev_char(const CodeEdit* e, u32 i) {
    if (!i) return 0;
    --i;
    while (i && is_cont(e->text.data[i])) --i;
    return i;
}
static u32 next_char(const CodeEdit* e, u32 i) {
    if (i >= e->text.count) return e->text.count;
    ++i;
    while (i < e->text.count && is_cont(e->text.data[i])) ++i;
    return i;
}

static u32 word_left(const CodeEdit* e, u32 i) {
    while (i && is_space(e->text.data[i - 1])) --i;
    if (i && e->text.data[i - 1] == '\n') return i - 1;
    if (i && is_ident(e->text.data[i - 1])) {
        while (i && is_ident(e->text.data[i - 1])) --i;
    } else {
        while (i && !is_ident(e->text.data[i - 1]) && !is_space(e->text.data[i - 1]) && e->text.data[i - 1] != '\n') --i;
    }
    return i;
}
static u32 word_right(const CodeEdit* e, u32 i) {
    const u32 n = e->text.count;
    if (i < n && e->text.data[i] == '\n') return i + 1;
    if (i < n && is_ident(e->text.data[i])) {
        while (i < n && is_ident(e->text.data[i])) ++i;
    } else {
        while (i < n && !is_ident(e->text.data[i]) && !is_space(e->text.data[i]) && e->text.data[i] != '\n') ++i;
    }
    while (i < n && is_space(e->text.data[i])) ++i;
    return i;
}

static void move_lines(CodeEdit* e, i32 delta, bool extend) {
    const u32 li = line_of(e, e->cur);
    if (e->want_col < 0) e->want_col = (i32)col_of(e, e->cur);
    i64 target = (i64)li + delta;
    if (target < 0) { move_to(e, 0, extend, true); return; }
    if (target >= (i64)e->lines.count) { move_to(e, e->text.count, extend, true); return; }
    move_to(e, off_at_col(e, (u32)target, (u32)e->want_col), extend, true);
}

// ---- smart indent ----------------------------------------------------------------------------------

static void indent_unit(const CodeEdit* e, char* out, u32* n) {
    if (e->tabs) { out[0] = '\t'; *n = 1; return; }
    memset(out, ' ', CE_TAB);
    *n = CE_TAB;
}

static bool starts_word(const char* s, u32 n, const char* w) {
    const u32 k = (u32)strlen(w);
    return n >= k && !memcmp(s, w, k) && (n == k || !is_ident(s[k]));
}

// A brace-less control header ("if (x)", "for (...)", "while (x)", "else", "else if (x)"): its statement is
// indented one level on the next line.
static bool is_header(const char* s, u32 n) {
    while (n && is_space(s[n - 1])) --n;
    while (n && is_space(*s)) { ++s; --n; }
    if (!n) return false;
    if (s[0] == '}') {                  // "} else"
        ++s; --n;
        while (n && is_space(*s)) { ++s; --n; }
    }
    if (starts_word(s, n, "else")) {
        if (n == 4) return true;
        s += 4; n -= 4;
        while (n && is_space(*s)) { ++s; --n; }
    }
    if (!starts_word(s, n, "if") && !starts_word(s, n, "for") && !starts_word(s, n, "while")) return false;
    return s[n - 1] == ')';
}

static void smart_enter(CodeEdit* e) {
    const u32 a0 = sel_lo(e), b0 = sel_hi(e);
    const u32 li = line_of(e, a0), ls = line_start(e, li);
    u32 ind = indent_len(e, li);
    if (ls + ind > a0) ind = a0 - ls;
    // Trailing whitespace before the cursor and leading whitespace after it go.
    u32 a = a0;
    while (a > ls && is_space(e->text.data[a - 1])) --a;
    u32 b = b0;
    const u32 be = line_end(e, line_of(e, b0));
    while (b < be && is_space(e->text.data[b])) ++b;
    const char before = a > ls ? e->text.data[a - 1] : 0;
    const char after = at(e, b);
    char unit[CE_TAB];
    u32 unit_n;
    indent_unit(e, unit, &unit_n);

    const char* indent = e->text.data + ls;
    u32 indent_n = ind;
    bool extra = before == '{' || before == '(' || before == '[' || is_header(e->text.data + ls, a - ls);
    // The statement after a brace-less header: back to the header's indent.
    if (!extra && before == ';' && li > 0) {
        const u32 pl = li - 1, ps = line_start(e, pl);
        if (is_header(e->text.data + ps, line_end(e, pl) - ps) && indent_len(e, pl) < ind) {
            indent = e->text.data + ps;
            indent_n = indent_len(e, pl);
        }
    }
    const bool split = (before == '{' && after == '}') || (before == '(' && after == ')') || (before == '[' && after == ']');

    Vec<char> ins = {};
    vec_push(&ins, '\n');
    pool_append(&ins, indent, indent_n);
    if (extra) pool_append(&ins, unit, unit_n);
    const u32 cur = a + ins.count;
    if (split) {
        vec_push(&ins, '\n');
        pool_append(&ins, indent, indent_n);
    }
    edit(e, a, b, ins.data, ins.count, cur);
    vec_free(&ins);
}

// Offset of the bracket matching the one at `i`, or NONE.
static u32 match_bracket(const CodeEdit* e, u32 i) {
    const char c = at(e, i);
    const char* open = "([{";
    const char* close = ")]}";
    const char* po = strchr(open, c);
    const char* pc = strchr(close, c);
    if (!c || (!po && !pc)) return NONE;
    const char want = po ? close[po - open] : open[pc - close];
    i32 depth = 0;
    if (po) {
        const u32 end = e->text.count - i > CE_BRACKET_SCAN ? i + CE_BRACKET_SCAN : e->text.count;
        for (u32 j = i; j < end; ++j) {
            if (e->text.data[j] == c) ++depth;
            else if (e->text.data[j] == want && --depth == 0) return j;
        }
    } else {
        const u32 stop = i > CE_BRACKET_SCAN ? i - CE_BRACKET_SCAN : 0;
        for (u32 j = i + 1; j-- > stop;) {
            if (e->text.data[j] == c) ++depth;
            else if (e->text.data[j] == want && --depth == 0) return j;
        }
    }
    return NONE;
}

// Indents (dir > 0) or unindents the lines of the selection (or the cursor's line) by one level.
static void indent_lines(CodeEdit* e, i32 dir) {
    const bool sel = has_sel(e);
    const u32 lo = sel_lo(e), hi = sel_hi(e);
    const u32 l0 = line_of(e, lo);
    u32 l1 = line_of(e, hi);
    if (l1 > l0 && hi == line_start(e, l1)) --l1;
    char unit[CE_TAB];
    u32 unit_n;
    indent_unit(e, unit, &unit_n);
    const u32 a = line_start(e, l0), b = line_end(e, l1);
    Vec<char> out = {};
    i32 cur_delta = 0;          // for the cursor's line when there is no selection
    for (u32 li = l0; li <= l1; ++li) {
        const u32 s = line_start(e, li), end = line_end(e, li);
        u32 i = s;
        if (dir > 0) {
            if (end > s) { pool_append(&out, unit, unit_n); cur_delta = (i32)unit_n; }
        } else {
            u32 cols = 0;
            while (i < end && cols < CE_TAB && is_space(e->text.data[i])) {
                cols = e->text.data[i] == '\t' ? CE_TAB : cols + 1;
                ++i;
            }
            cur_delta = -(i32)(i - s);
        }
        pool_append(&out, e->text.data + i, end - i);
        if (li < l1) vec_push(&out, '\n');
    }
    const u32 ls0 = line_start(e, l0);
    const u32 old_cur = e->cur;
    edit(e, a, b, out.data, out.count, a);
    if (sel) {
        e->anchor = a;
        e->cur = a + out.count;
    } else {
        i64 c = (i64)old_cur + cur_delta;
        if (c < ls0) c = ls0;
        e->cur = e->anchor = (u32)c;
    }
    if (e->undo_at) e->undo.data[e->undo_at - 1].cur_after = e->cur;
    vec_free(&out);
}

// Ctrl+/: adds "// " to every line of the selection, or removes it when all of them have it.
static void toggle_comment(CodeEdit* e) {
    const bool sel = has_sel(e);
    const u32 lo = sel_lo(e), hi = sel_hi(e);
    const u32 l0 = line_of(e, lo);
    u32 l1 = line_of(e, hi);
    if (l1 > l0 && hi == line_start(e, l1)) --l1;
    u32 min_ind = NONE;
    bool all = true;
    for (u32 li = l0; li <= l1; ++li) {
        const u32 s = line_start(e, li), ind = indent_len(e, li);
        if (s + ind == line_end(e, li)) continue;       // blank
        if (ind < min_ind) min_ind = ind;
        if (!(at(e, s + ind) == '/' && at(e, s + ind + 1) == '/')) all = false;
    }
    if (min_ind == NONE) return;
    const u32 a = line_start(e, l0), b = line_end(e, l1);
    Vec<char> out = {};
    i32 cur_delta = 0;
    for (u32 li = l0; li <= l1; ++li) {
        const u32 s = line_start(e, li), end = line_end(e, li), ind = indent_len(e, li);
        if (s + ind == end) {
            pool_append(&out, e->text.data + s, end - s);
        } else if (all) {
            u32 k = s + ind + 2;
            if (at(e, k) == ' ') ++k;
            pool_append(&out, e->text.data + s, ind);
            pool_append(&out, e->text.data + k, end - k);
            cur_delta = -(i32)(k - s - ind);
        } else {
            pool_append(&out, e->text.data + s, min_ind);
            pool_append(&out, "// ", 3);
            pool_append(&out, e->text.data + s + min_ind, end - s - min_ind);
            cur_delta = 3;
        }
        if (li < l1) vec_push(&out, '\n');
    }
    const u32 old_cur = e->cur;
    edit(e, a, b, out.data, out.count, a);
    if (sel) {
        e->anchor = a;
        e->cur = a + out.count;
    } else {
        i64 c = (i64)old_cur + cur_delta;
        if (c < a) c = a;
        e->cur = e->anchor = (u32)c;
    }
    if (e->undo_at) e->undo.data[e->undo_at - 1].cur_after = e->cur;
    vec_free(&out);
}

// Is offset `i` (on its line) inside a comment or a string literal?
static bool in_comment_or_string(CodeEdit* e, u32 i) {
    const u32 li = line_of(e, i), s = line_start(e, li);
    const u32 n = i - s;
    if (!n) return e->line_in_comment.data[li] != 0;
    if (!vec_reserve(&e->kinds, n)) return false;
    u32 from = 0;
    if (e->line_in_comment.data[li]) {
        const char* close = nullptr;
        for (u32 k = 0; k + 1 < n; ++k)
            if (e->text.data[s + k] == '*' && e->text.data[s + k + 1] == '/') { close = e->text.data + s + k; break; }
        if (!close) return true;
        from = (u32)(close - (e->text.data + s)) + 2;
        if (from >= n) return false;
    }
    find_c_color_line(e->text.data + s + from, n - from, e->kinds.data + from);
    const u8 k = e->kinds.data[n - 1];
    if (k == DTK_COMMENT) return true;
    if (k != DTK_STRING) return false;
    // A string token that ends right before i is closed: count its unescaped quotes.
    u32 t = n - 1;
    while (t > from && e->kinds.data[t - 1] == DTK_STRING) --t;
    const char* p = e->text.data + s;
    const char q = p[t] == '"' || p[t] == '\'' ? p[t] : p[t + 1];
    u32 quotes = 0;
    for (u32 k2 = t; k2 < n; ++k2) {
        if (p[k2] == '\\') { ++k2; continue; }
        if (p[k2] == q) ++quotes;
    }
    return quotes < 2;
}

static char closer_of(char c) {
    switch (c) {
        case '(': return ')';
        case '[': return ']';
        case '{': return '}';
        case '"': return '"';
        case '\'': return '\'';
        default: return 0;
    }
}

static void type_char(CodeEdit* e, const char* s, u32 n) {
    const char c = n == 1 ? s[0] : 0;
    const u32 cur = e->cur;
    // Typing a closer over the same one (an auto-closed pair): step over it.
    if (!has_sel(e) && (c == ')' || c == ']' || c == '}' || c == '"' || c == '\'') && at(e, cur) == c) {
        move_to(e, cur + 1, false);
        return;
    }
    // '}' on a line of whitespace: indent it like the line of its '{'.
    if (c == '}' && !has_sel(e)) {
        const u32 li = line_of(e, cur), ls = line_start(e, li);
        if (ls + indent_len(e, li) >= cur && ls) {
            i32 depth = 0;
            u32 open = NONE;
            const u32 stop = ls > CE_BRACKET_SCAN ? ls - CE_BRACKET_SCAN : 0;
            for (u32 j = ls; j-- > stop;) {
                const char d = e->text.data[j];
                if (d == '}') ++depth;
                else if (d == '{' && depth-- == 0) { open = j; break; }
            }
            if (open != NONE) {
                const u32 ol = line_of(e, open);
                Vec<char> ins = {};
                pool_append(&ins, e->text.data + line_start(e, ol), indent_len(e, ol));
                vec_push(&ins, '}');
                edit(e, ls, cur, ins.data, ins.count);
                vec_free(&ins);
                return;
            }
        }
    }
    const char close = closer_of(c);
    if (close) {
        if (has_sel(e)) {           // wrap the selection
            const u32 lo = sel_lo(e), hi = sel_hi(e);
            Vec<char> ins = {};
            vec_push(&ins, c);
            pool_append(&ins, e->text.data + lo, hi - lo);
            vec_push(&ins, close);
            edit(e, lo, hi, ins.data, ins.count, hi + 1);
            e->anchor = lo + 1;
            vec_free(&ins);
            return;
        }
        const char next = at(e, cur);
        const char prev = cur ? e->text.data[cur - 1] : 0;
        bool pair = !next || next == '\n' || is_space(next) || next == ')' || next == ']' || next == '}' || next == ';' || next == ',';
        if (c == '"' || c == '\'') pair = pair && !is_ident(prev) && prev != '\\' && prev != c;
        if (pair && !in_comment_or_string(e, cur)) {
            const char ins[2] = { c, close };
            edit(e, cur, cur, ins, 2, cur + 1);
            return;
        }
    }
    edit(e, sel_lo(e), sel_hi(e), s, n, NONE, has_sel(e) ? CE_OP_OTHER : CE_OP_TYPE);
}

static void backspace(CodeEdit* e, bool word) {
    if (has_sel(e)) { edit(e, sel_lo(e), sel_hi(e), "", 0); return; }
    const u32 cur = e->cur;
    if (!cur) return;
    if (word) { edit(e, word_left(e, cur), cur, "", 0, NONE, CE_OP_BACKSPACE); return; }
    const char prev = e->text.data[cur - 1];
    if (closer_of(prev) && at(e, cur) == closer_of(prev)) { edit(e, cur - 1, cur + 1, "", 0); return; }
    // In the indentation (spaces): back to the previous indent stop.
    const u32 li = line_of(e, cur), ls = line_start(e, li);
    if (prev == ' ' && ls + indent_len(e, li) >= cur) {
        const u32 col = cur - ls;
        bool spaces = true;
        for (u32 i = ls; i < cur; ++i) spaces = spaces && e->text.data[i] == ' ';
        if (spaces) {
            const u32 stop = (col - 1) / CE_TAB * CE_TAB;
            edit(e, ls + stop, cur, "", 0, NONE, CE_OP_BACKSPACE);
            return;
        }
    }
    edit(e, prev_char(e, cur), cur, "", 0, NONE, CE_OP_BACKSPACE);
}

static void del(CodeEdit* e, bool word) {
    if (has_sel(e)) { edit(e, sel_lo(e), sel_hi(e), "", 0); return; }
    const u32 cur = e->cur;
    if (cur >= e->text.count) return;
    edit(e, cur, word ? word_right(e, cur) : next_char(e, cur), "", 0, NONE, CE_OP_DELETE);
}

static void tab(CodeEdit* e, bool shift) {
    if (shift || (has_sel(e) && line_of(e, sel_lo(e)) != line_of(e, sel_hi(e)))) {
        indent_lines(e, shift ? -1 : 1);
        return;
    }
    if (e->tabs) { edit(e, sel_lo(e), sel_hi(e), "\t", 1); return; }
    const u32 col = col_of(e, sel_lo(e));
    const char spaces[CE_TAB + 1] = "    ";
    edit(e, sel_lo(e), sel_hi(e), spaces, CE_TAB - col % CE_TAB);
}

// ---- clipboard -------------------------------------------------------------------------------------

// Without a selection Copy / Cut take the whole line.
static void copy_range(const CodeEdit* e, u32* a, u32* b) {
    if (has_sel(e)) { *a = sel_lo(e); *b = sel_hi(e); return; }
    const u32 li = line_of(e, e->cur);
    *a = line_start(e, li);
    *b = li + 1 < e->lines.count ? line_start(e, li + 1) : e->text.count;
}

static void copy(CodeEdit* e, bool cut) {
    u32 a, b;
    copy_range(e, &a, &b);
    if (a == b) return;
    Vec<char> out = {};
    pool_append(&out, e->text.data + a, b - a);
    if (!has_sel(e) && (b == e->text.count || out.data[out.count - 1] != '\n')) vec_push(&out, '\n');
    if (vec_push(&out, '\0')) ui_copy_text(out.data);
    vec_free(&out);
    if (cut) edit(e, a, b, "", 0);
}

static void paste(CodeEdit* e) {
    const char* clip = g_ui.capture_copies ? g_ui.captured_copy : ImGui::GetClipboardText();
    if (!clip || !clip[0]) return;
    Vec<char> t = {};
    for (const char* p = clip; *p; ++p)
        if (*p != '\r') vec_push(&t, *p);
    if (t.count) edit(e, sel_lo(e), sel_hi(e), t.data, t.count);
    vec_free(&t);
}

// ---- completion ------------------------------------------------------------------------------------

static u32 word_start(const CodeEdit* e, u32 i) {
    while (i && is_ident(e->text.data[i - 1])) --i;
    return i;
}

static bool prefix_ci(const char* s, u32 n, const char* p, u32 pn) {
    if (n < pn) return false;
    for (u32 i = 0; i < pn; ++i)
        if (lower(s[i]) != lower(p[i])) return false;
    return true;
}

static const char* cand_text(const CodeEdit* e, const CeCand& c) { return e->comp_text.data + c.text; }

static bool add_cand(CodeEdit* e, const char* s, u32 n, u8 kind, const char* word, u32 wn) {
    if (e->comp_count >= CE_MAX_CANDS || !n || n > 0xFFFF) return false;
    if (n == wn && !memcmp(s, word, n)) return true;           // what is typed already
    for (u32 i = 0; i < e->comp_count; ++i)
        if (e->comp[i].len == n && !memcmp(cand_text(e, e->comp[i]), s, n)) return true;
    const u32 off = e->comp_text.count;
    if (!pool_append(&e->comp_text, s, n) || !vec_push(&e->comp_text, '\0')) return false;
    e->comp[e->comp_count++] = { off, (u16)n, kind };
    return true;
}

static bool valid_ident(const char* s, u32 n) {
    if (!n || n > 255 || (s[0] >= '0' && s[0] <= '9')) return false;
    for (u32 i = 0; i < n; ++i)
        if (!is_ident(s[i])) return false;
    return true;
}

// Rank: case-exact prefix, then any-case prefix, then the rest (program names matched inside); then by kind,
// length, text.
static u32 cand_rank(const CodeEdit* e, const CeCand& c, const char* word, u32 wn) {
    const char* s = cand_text(e, c);
    const u32 m = c.len >= wn && !memcmp(s, word, wn) ? 0 : prefix_ci(s, c.len, word, wn) ? 1 : 2;
    return m << 24 | (u32)c.kind << 16 | c.len;
}

static void sort_cands(CodeEdit* e, const char* word, u32 wn) {
    for (u32 i = 1; i < e->comp_count; ++i) {
        const CeCand c = e->comp[i];
        const u32 r = cand_rank(e, c, word, wn);
        u32 j = i;
        while (j > 0) {
            const CeCand& p = e->comp[j - 1];
            const u32 pr = cand_rank(e, p, word, wn);
            if (pr < r || (pr == r && strcmp(cand_text(e, p), cand_text(e, c)) <= 0)) break;
            e->comp[j] = e->comp[j - 1];
            --j;
        }
        e->comp[j] = c;
    }
}

static void close_completion(CodeEdit* e) {
    e->comp_open = false;
    e->comp_forced = false;
}

static void build_completion(CodeEdit* e, const CodeEditOpts* opts) {
    const u32 ws = word_start(e, e->cur);
    const u32 wn = e->cur - ws;
    const char* word = e->text.data + ws;
    if ((wn && word[0] >= '0' && word[0] <= '9') || (!e->comp_forced && wn < 2) || wn > 200) {
        close_completion(e);
        return;
    }
    e->comp_word = ws;
    e->comp_version = e->version;
    e->comp_count = 0;
    e->comp_text.count = 0;
    char w[256];
    memcpy(w, word, wn);
    w[wn] = 0;

    // Identifiers of the buffer (outside comments and strings).
    const char* t = e->text.data;
    const u32 n = e->text.count;
    u32 locals = 0;
    for (u32 i = 0; i < n && locals < 24;) {
        const char c = t[i];
        if (c == '/' && i + 1 < n && t[i + 1] == '/') { while (i < n && t[i] != '\n') ++i; continue; }
        if (c == '/' && i + 1 < n && t[i + 1] == '*') {
            i += 2;
            while (i + 1 < n && !(t[i] == '*' && t[i + 1] == '/')) ++i;
            i += 2;
            continue;
        }
        if (c == '"' || c == '\'') {
            ++i;
            while (i < n && t[i] != c && t[i] != '\n') i += t[i] == '\\' ? 2 : 1;
            ++i;
            continue;
        }
        if (is_ident(c) && !(c >= '0' && c <= '9')) {
            const u32 s = i;
            while (i < n && is_ident(t[i])) ++i;
            if (s != ws && prefix_ci(t + s, i - s, w, wn) && !(i - s == wn && !memcmp(t + s, w, wn))) {
                bool kw = false;
                for (const char* k : CE_KEYWORDS) kw = kw || (strlen(k) == i - s && !memcmp(k, t + s, i - s));
                for (const char* k : CE_TYPES) kw = kw || (strlen(k) == i - s && !memcmp(k, t + s, i - s));
                if (!kw && add_cand(e, t + s, i - s, CE_CAND_LOCAL, w, wn)) ++locals;
            }
            continue;
        }
        ++i;
    }
    for (const char* k : CE_KEYWORDS)
        if (prefix_ci(k, (u32)strlen(k), w, wn)) add_cand(e, k, (u32)strlen(k), CE_CAND_KEYWORD, w, wn);
    for (const char* k : CE_TYPES)
        if (prefix_ci(k, (u32)strlen(k), w, wn)) add_cand(e, k, (u32)strlen(k), CE_CAND_TYPE, w, wn);
    if (opts && opts->names && wn) {
        const char* names[CE_MAX_CANDS];
        const u32 room = CE_MAX_CANDS - e->comp_count;
        const u32 got = opts->names(opts->user, w, wn, names, room < CE_MAX_CANDS ? room : CE_MAX_CANDS);
        for (u32 i = 0; i < got && i < CE_MAX_CANDS; ++i) {
            const u32 len = (u32)strlen(names[i]);
            if (valid_ident(names[i], len)) add_cand(e, names[i], len, CE_CAND_PROGRAM, w, wn);
        }
    }
    sort_cands(e, w, wn);
    e->comp_open = e->comp_count > 0;
    e->comp_sel = 0;
    e->comp_scroll = true;
}

static void accept_completion(CodeEdit* e, u32 i) {
    if (i >= e->comp_count) return;
    u32 end = e->cur;
    while (end < e->text.count && is_ident(e->text.data[end])) ++end;
    const CeCand c = e->comp[i];
    close_completion(e);
    edit(e, e->comp_word, end, cand_text(e, c), c.len);
}

static const char* cand_label(u8 kind) {
    switch (kind) {
        case CE_CAND_LOCAL: return "word";
        case CE_CAND_KEYWORD: return "keyword";
        case CE_CAND_TYPE: return "type";
        default: return "symbol";
    }
}

// ---- input -----------------------------------------------------------------------------------------

static bool key(ImGuiKey k) { return ImGui::IsKeyPressed(k, true); }

// Keys of the completion list; true when the key was used.
static bool completion_keys(CodeEdit* e) {
    if (!e->comp_open || !e->comp_count) return false;
    const ImGuiIO& io = ImGui::GetIO();
    if (io.KeyCtrl || io.KeyAlt) return false;
    const i32 n = (i32)e->comp_count;
    i32 step = 0;
    if (key(ImGuiKey_DownArrow)) step = 1;
    else if (key(ImGuiKey_UpArrow)) step = -1;
    else if (key(ImGuiKey_PageDown)) step = (i32)CE_COMP_ROWS - 1;
    else if (key(ImGuiKey_PageUp)) step = -(i32)CE_COMP_ROWS + 1;
    if (step) {
        i32 s = e->comp_sel + step;
        if (step == 1 || step == -1) s = (s % n + n) % n;
        else s = s < 0 ? 0 : s >= n ? n - 1 : s;
        e->comp_sel = s;
        e->comp_scroll = true;
        return true;
    }
    if (key(ImGuiKey_Enter) || key(ImGuiKey_KeypadEnter) || key(ImGuiKey_Tab)) {
        accept_completion(e, (u32)e->comp_sel);
        return true;
    }
    if (key(ImGuiKey_Escape)) {
        close_completion(e);
        return true;
    }
    return false;
}

// Keyboard and typed text.
static void handle_keys(CodeEdit* e, const CodeEditOpts* opts, u32 page) {
    ImGuiIO& io = ImGui::GetIO();
    bool typed_ident = false;
    const bool ctrl = io.KeyCtrl && !io.KeyAlt, shift = io.KeyShift, alt = io.KeyAlt && !io.KeyCtrl;

    if (!completion_keys(e) && !alt) {
        if (key(ImGuiKey_LeftArrow)) {
            if (has_sel(e) && !shift && !ctrl) move_to(e, sel_lo(e), false);
            else move_to(e, ctrl ? word_left(e, e->cur) : prev_char(e, e->cur), shift);
        } else if (key(ImGuiKey_RightArrow)) {
            if (has_sel(e) && !shift && !ctrl) move_to(e, sel_hi(e), false);
            else move_to(e, ctrl ? word_right(e, e->cur) : next_char(e, e->cur), shift);
        } else if (key(ImGuiKey_UpArrow)) {
            if (!ctrl) move_lines(e, -1, shift);
            else ImGui::SetScrollY(ImGui::GetScrollY() - ImGui::GetTextLineHeight());
        } else if (key(ImGuiKey_DownArrow)) {
            if (!ctrl) move_lines(e, 1, shift);
            else ImGui::SetScrollY(ImGui::GetScrollY() + ImGui::GetTextLineHeight());
        } else if (key(ImGuiKey_PageUp)) {
            move_lines(e, -(i32)page, shift);
        } else if (key(ImGuiKey_PageDown)) {
            move_lines(e, (i32)page, shift);
        } else if (key(ImGuiKey_Home)) {
            if (ctrl) move_to(e, 0, shift);
            else {
                const u32 li = line_of(e, e->cur), first = line_start(e, li) + indent_len(e, li);
                move_to(e, e->cur == first ? line_start(e, li) : first, shift);
            }
        } else if (key(ImGuiKey_End)) {
            move_to(e, ctrl ? e->text.count : line_end(e, line_of(e, e->cur)), shift);
        } else if (key(ImGuiKey_Backspace)) {
            backspace(e, ctrl);
        } else if (key(ImGuiKey_Delete)) {
            if (shift && !ctrl && !has_sel(e)) copy(e, true);
            else del(e, ctrl);
        } else if ((key(ImGuiKey_Enter) || key(ImGuiKey_KeypadEnter)) && !io.KeyCtrl) {
            smart_enter(e);
        } else if (key(ImGuiKey_Tab) && !ctrl) {
            tab(e, shift);
        } else if (key(ImGuiKey_Insert) && shift && !ctrl) {
            paste(e);
        } else if (key(ImGuiKey_Insert) && ctrl) {
            copy(e, false);
        } else if (key(ImGuiKey_Escape)) {
            if (has_sel(e)) move_to(e, e->cur, false);
        } else if (ctrl) {
            if (key(ImGuiKey_A)) { e->anchor = 0; e->cur = e->text.count; }
            else if (key(ImGuiKey_C)) copy(e, false);
            else if (key(ImGuiKey_X)) copy(e, true);
            else if (key(ImGuiKey_V)) paste(e);
            else if (key(ImGuiKey_Z)) { if (shift) redo(e); else undo(e); close_completion(e); }
            else if (key(ImGuiKey_Y)) { redo(e); close_completion(e); }
            else if (key(ImGuiKey_Slash)) toggle_comment(e);
            else if (key(ImGuiKey_Space)) { e->comp_forced = true; build_completion(e, opts); }
        }
    }

    // Typed characters (AltGr arrives as Ctrl+Alt). Control characters come as keys above.
    if (!(io.KeyCtrl && !io.KeyAlt)) {
        for (int i = 0; i < io.InputQueueCharacters.Size; ++i) {
            const unsigned int c = io.InputQueueCharacters[i];
            if (c < 32 || c == 127) continue;
            char buf[5];
            const int n = ImTextCharToUtf8(buf, c);
            if (n <= 0) continue;
            type_char(e, buf, (u32)n);
            typed_ident = n == 1 && is_ident(buf[0]);
        }
    }
    io.InputQueueCharacters.resize(0);

    // Completion follows the word at the cursor.
    if (typed_ident && !e->comp_open) build_completion(e, opts);
    else if (e->comp_open && (e->version != e->comp_version || word_start(e, e->cur) != e->comp_word)) {
        if (word_start(e, e->cur) != e->comp_word || e->cur == e->comp_word) close_completion(e);
        else build_completion(e, opts);
    }
}

// ---- drawing ---------------------------------------------------------------------------------------

static ImU32 kind_color(u8 kind) {
    switch (kind) {
        case DTK_KEYWORD: return g_syn.keyword;
        case DTK_TYPE: return g_syn.reg;
        case DTK_VAR: return g_syn.text;
        case DTK_PARAM: return g_syn.label;
        case DTK_FUNC: return g_syn.func;
        case DTK_GLOBAL: return g_syn.name;
        case DTK_NUMBER: return g_syn.num;
        case DTK_STRING: return g_syn.string;
        case DTK_LABEL: return g_syn.label;
        case DTK_COMMENT: return g_syn.comment;
        default: return g_syn.faint;
    }
}

// Syntax kinds of line `li` into e->kinds.
static void color_line(CodeEdit* e, u32 li, const char* s, u32 n) {
    if (!vec_reserve(&e->kinds, n + 1)) return;
    u32 from = 0;
    if (e->line_in_comment.data[li]) {
        from = n;
        for (u32 k = 0; k + 1 < n; ++k)
            if (s[k] == '*' && s[k + 1] == '/') { from = k + 2; break; }
        memset(e->kinds.data, DTK_COMMENT, from);
    }
    if (from < n) find_c_color_line(s + from, n - from, e->kinds.data + from);
}

static void draw_line_text(ImDrawList* dl, ImFont* font, f32 fs, const char* s, const u8* kinds, u32 n, f32 x, f32 y,
                           f32 cw, f32 clip_l, f32 clip_r) {
    u32 col = 0, i = 0;
    while (i < n) {
        if (s[i] == '\t') { col = col_step(col, '\t'); ++i; continue; }
        const u8 k = kinds[i];
        const u32 a = i, c0 = col;
        while (i < n && s[i] != '\t' && kinds[i] == k) col = col_step(col, s[i++]);
        const f32 x0 = x + (f32)c0 * cw, x1 = x + (f32)col * cw;
        if (x1 < clip_l || x0 > clip_r) continue;
        dl->AddText(font, fs, ImVec2(x0, y), kind_color(k), s + a, s + i);
    }
}

static void draw_completion(CodeEdit* e, const char* id, ImVec2 caret, f32 lh, f32 cw, ImGuiWindow* editor) {
    const ImGuiStyle& st = ImGui::GetStyle();
    const f32 row_h = ImGui::GetTextLineHeightWithSpacing();
    const u32 rows = e->comp_count < CE_COMP_ROWS ? e->comp_count : CE_COMP_ROWS;
    u32 widest = 12;
    for (u32 i = 0; i < e->comp_count; ++i) widest = e->comp[i].len > widest ? e->comp[i].len : widest;
    if (widest > 60) widest = 60;
    const ImVec2 pad(cw * 0.5f, cw * 0.4f);
    ImVec2 size((f32)(widest + 10) * cw + pad.x * 2 + st.ScrollbarSize, (f32)rows * row_h + pad.y * 2);
    ImVec2 pos(caret.x - (f32)(e->cur - e->comp_word) * cw - pad.x, caret.y + lh);
    const ImGuiViewport* vp = editor->Viewport;
    if (pos.y + size.y > vp->WorkPos.y + vp->WorkSize.y) pos.y = caret.y - size.y;
    if (pos.x + size.x > vp->WorkPos.x + vp->WorkSize.x) pos.x = vp->WorkPos.x + vp->WorkSize.x - size.x;
    ImGui::SetNextWindowPos(pos);
    ImGui::SetNextWindowSize(size);
    ImGui::SetNextWindowViewport(vp->ID);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, pad);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowBorderSize, 1.0f);
    ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(st.ItemSpacing.x, 0.0f));
    char name[96];
    snprintf(name, sizeof(name), "##ce_completion_%s", id);
    const ImGuiWindowFlags flags = ImGuiWindowFlags_NoDecoration | ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoSavedSettings |
                                   ImGuiWindowFlags_NoDocking | ImGuiWindowFlags_NoFocusOnAppearing | ImGuiWindowFlags_NoNav;
    if (ImGui::Begin(name, nullptr, flags | (e->comp_count > CE_COMP_ROWS ? ImGuiWindowFlags_AlwaysVerticalScrollbar : 0))) {
        ImGui::BringWindowToDisplayFront(ImGui::GetCurrentWindow());
        const f32 label_x = ImGui::GetContentRegionAvail().x - cw * 8.0f;
        for (u32 i = 0; i < e->comp_count; ++i) {
            ImGui::PushID((int)i);
            const ImVec2 p = ImGui::GetCursorScreenPos();
            if (ImGui::Selectable("##c", (i32)i == e->comp_sel, 0, ImVec2(0, row_h))) {
                accept_completion(e, i);
                ImGui::FocusWindow(editor);
            }
            if ((i32)i == e->comp_sel && e->comp_scroll) ImGui::SetScrollHereY();
            ImDrawList* dl = ImGui::GetWindowDrawList();
            const f32 ty = p.y + (row_h - ImGui::GetTextLineHeight()) * 0.5f;
            const CeCand& c = e->comp[i];
            const char* s = cand_text(e, c);
            const u32 wn = e->cur - e->comp_word;
            const u32 hl = prefix_ci(s, c.len, e->text.data + e->comp_word, wn) ? wn : 0;
            dl->AddText(ImVec2(p.x, ty), ImGui::GetColorU32(g_pal.primary), s, s + hl);
            dl->AddText(ImVec2(p.x + (f32)hl * cw, ty), c.kind == CE_CAND_PROGRAM ? g_syn.func : g_syn.text, s + hl, s + c.len);
            dl->AddText(ImVec2(p.x + label_x, ty), g_syn.dim, cand_label(c.kind));
            ImGui::PopID();
        }
        e->comp_scroll = false;
    }
    ImGui::End();
    ImGui::PopStyleVar(3);
}

// ---- diagnostic marks ------------------------------------------------------------------------------

static ImU32 mark_color(u8 sev) { return ImGui::GetColorU32(sev == CE_MARK_ERROR ? g_pal.error : g_pal.warn); }

static bool line_has_error(const CodeEdit* e, u32 li) {
    for (u32 i = 0; i < e->marks.count; ++i)
        if (e->marks.data[i].line == li && e->marks.data[i].sev == CE_MARK_ERROR) return true;
    return false;
}

// The text a mark underlines: the token at its column (an identifier, else one character), or the line's text without
// its indent for a whole-line mark or a column past the end.
static void mark_span(const CodeEdit* e, const CeMark& m, u32* a, u32* b) {
    const u32 s = line_start(e, m.line), end = line_end(e, m.line);
    if (m.col == NONE || m.col >= end - s) {
        *a = s + indent_len(e, m.line);
        *b = end;
        if (m.col != NONE && *a < end) *a = prev_char(e, end);     // "expected ';'" past the end: the last character
        return;
    }
    u32 i = s + m.col;
    while (i > s && is_cont(e->text.data[i])) --i;
    *a = i;
    if (is_ident(e->text.data[i])) {
        while (i < end && is_ident(e->text.data[i])) ++i;
        *b = i;
    } else {
        *b = next_char(e, i);
    }
}

static void draw_squiggle(ImDrawList* dl, f32 x0, f32 x1, f32 y, ImU32 col, f32 amp) {
    ImVec2 pts[256];
    u32 n = 0;
    const f32 step = amp * 1.5f;
    for (f32 x = x0; n < 256; x += step) {
        const f32 cx = x < x1 ? x : x1;
        pts[n] = ImVec2(cx, (n & 1) ? y - amp : y);
        ++n;
        if (cx >= x1) break;
    }
    dl->AddPolyline(pts, (int)n, col, 1.0f);
}

void code_edit_state(const CodeEdit* e, char* buf, u32 cap) {
    if (!cap) return;
    const u32 li = e->lines.count ? line_of(e, e->cur) : 0;
    int n = snprintf(buf, cap, "active=%d cur=%u:%u sel=%u lines=%u undo=%u/%u comp=%u marks=%u", e->active, li + 1,
                     e->lines.count ? col_of(e, e->cur) + 1 : 1, sel_hi(e) - sel_lo(e), e->lines.count, e->undo_at,
                     e->undo.count, e->comp_open ? e->comp_count : 0, e->marks.count);
    if (e->comp_open && e->comp_count && n > 0 && (u32)n < cap)
        n += snprintf(buf + n, cap - n, " first=\"%s\"", cand_text(e, e->comp[e->comp_sel >= 0 ? e->comp_sel : 0]));
    if (n <= 0 || (u32)n + 10 >= cap) return;
    u32 w = (u32)n;
    const char* lead = " text=\"";
    for (const char* p = lead; *p && w + 1 < cap; ++p) buf[w++] = *p;
    for (u32 i = 0; i < e->text.count && w + 3 < cap; ++i) {
        const char c = e->text.data[i];
        buf[w++] = c == '\n' ? '|' : c == '"' ? '\'' : c;
    }
    buf[w++] = '"';
    buf[w] = 0;
}

bool code_edit_draw(CodeEdit* e, const char* id, f32 w, f32 h, const CodeEditOpts* opts) {
    if (!e->text.data) code_edit_set_text(e, "");
    const u32 v0 = e->version;
    ImGui::PushFont(ui_mono(), 0.0f);
    ImFont* font = ImGui::GetFont();
    const f32 fs = ImGui::GetFontSize();
    const f32 cw = font->CalcTextSizeA(fs, FLT_MAX, 0.0f, "0").x;
    const f32 lh = floorf(ImGui::GetTextLineHeight() * 1.2f);
    u32 digits = 3;
    for (u32 n = e->lines.count; n >= 1000; n /= 10) ++digits;
    const f32 gutter = (f32)(digits + 2) * cw;
    const f32 pad_x = cw * 0.75f, pad_y = lh * 0.25f;

    if (e->focus_request) ImGui::SetNextWindowFocus();
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(0, 0));
    ImGui::PushStyleColor(ImGuiCol_ChildBg, ImGui::GetColorU32(ImGuiCol_FrameBg));
    const bool open = ImGui::BeginChild(id, ImVec2(w, h), ImGuiChildFlags_Borders,
                                        ImGuiWindowFlags_HorizontalScrollbar | ImGuiWindowFlags_NoNavInputs | ImGuiWindowFlags_NoMove);
    ImGui::PopStyleColor();
    ImGui::PopStyleVar();
    if (!open) {
        ImGui::EndChild();
        ImGui::PopFont();
        return false;
    }
    ImGuiWindow* win = ImGui::GetCurrentWindow();
    ImGuiContext& g = *GImGui;
    const ImRect inner = win->InnerRect;
    const f32 view_w = inner.GetWidth() - gutter - pad_x, view_h = inner.GetHeight();
    const u32 page = view_h / lh > 2.0f ? (u32)(view_h / lh) - 1 : 1;
    ImGuiIO& io = ImGui::GetIO();

    if (e->focus_request) {
        e->focus_request = false;
        e->active = true;
        e->scroll_to_cursor = true;
    }

    // The completion list is a window of its own: clicking it must not take the keyboard away.
    char comp_name[96];
    snprintf(comp_name, sizeof(comp_name), "##ce_completion_%s", id);
    ImGuiWindow* comp_win = e->comp_open ? ImGui::FindWindowByName(comp_name) : nullptr;
    const bool comp_hovered = comp_win && comp_win->WasActive && g.HoveredWindow == comp_win;
    if (e->active && g.NavWindow != win && !(comp_win && g.NavWindow == comp_win)) {
        e->active = false;
        e->dragging = false;
    }

    // ---- mouse ----
    const f32 scroll_x = ImGui::GetScrollX(), scroll_y = ImGui::GetScrollY();
    const f32 text_x = inner.Min.x + gutter + pad_x - scroll_x;
    const f32 text_y = inner.Min.y + pad_y - scroll_y;
    const ImVec2 mp = io.MousePos;
    const bool hovered = ImGui::IsWindowHovered() && inner.Contains(mp) && !comp_hovered;
    auto pos_at_mouse = [&]() -> u32 {
        f32 fl = (mp.y - text_y) / lh;
        u32 li = fl < 0 ? 0 : (u32)fl;
        if (li >= e->lines.count) li = e->lines.count - 1;
        const f32 fc = (mp.x - text_x) / cw + 0.5f;
        return off_at_col(e, li, fc < 0 ? 0 : (u32)fc);
    };
    if (hovered) ImGui::SetMouseCursor(ImGuiMouseCursor_TextInput);
    if (hovered && ImGui::IsMouseClicked(ImGuiMouseButton_Left)) {
        e->active = true;
        close_completion(e);
        const u32 p = pos_at_mouse();
        const int clicks = ImGui::GetMouseClickedCount(ImGuiMouseButton_Left);
        if (clicks >= 3) {                  // the whole line
            const u32 li = line_of(e, p);
            e->anchor = line_start(e, li);
            e->cur = li + 1 < e->lines.count ? line_start(e, li + 1) : e->text.count;
            e->dragging = false;
        } else if (clicks == 2) {
            u32 a = p, b = p;
            if (is_ident(at(e, p)) || (p && is_ident(at(e, p - 1)))) {
                a = word_start(e, p);
                while (b < e->text.count && is_ident(e->text.data[b])) ++b;
            } else if (at(e, p) && at(e, p) != '\n') {
                b = next_char(e, p);
            }
            e->anchor = a;
            e->cur = b;
            e->dragging = false;
        } else {
            move_to(e, p, io.KeyShift);
            e->dragging = true;
        }
    } else if (e->dragging) {
        if (ImGui::IsMouseDown(ImGuiMouseButton_Left)) {
            e->cur = pos_at_mouse();
            if (mp.y < inner.Min.y) ImGui::SetScrollY(scroll_y - lh);
            else if (mp.y > inner.Max.y) ImGui::SetScrollY(scroll_y + lh);
        } else {
            e->dragging = false;
        }
    } else if (!hovered && !comp_hovered && (ImGui::IsMouseClicked(ImGuiMouseButton_Left) || ImGui::IsMouseClicked(ImGuiMouseButton_Right))) {
        e->active = false;
    }

    // ---- keyboard ----
    if (e->active) {
        handle_keys(e, opts, page);
        ImGui::SetNextFrameWantCaptureKeyboard(true);
    }
    if (!e->active) close_completion(e);

    // ---- layout ----
    const u32 cur_line = line_of(e, e->cur);
    const u32 cur_col = col_of(e, e->cur);
    if (e->scroll_to_cursor) {
        e->scroll_to_cursor = false;
        const f32 cy = pad_y + (f32)cur_line * lh, cx = (f32)cur_col * cw;
        if (cy < scroll_y + lh * 0.5f) ImGui::SetScrollY(cy - pad_y - (cur_line ? lh : 0.0f));
        else if (cy + lh * 1.5f > scroll_y + view_h) ImGui::SetScrollY(cy + lh * 1.5f - view_h + pad_y);
        if (cx < scroll_x) ImGui::SetScrollX(cx > cw * 4 ? cx - cw * 4 : 0.0f);
        else if (cx + cw * 2 > scroll_x + view_w) ImGui::SetScrollX(cx + cw * 6 - view_w);
    }
    ImGui::SetCursorPos(ImVec2(0, 0));
    ImGui::Dummy(ImVec2(gutter + pad_x + (f32)(e->max_cols + 8) * cw, pad_y * 2 + (f32)e->lines.count * lh + view_h * 0.5f));

    // ---- text ----
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const u32 first = scroll_y > pad_y ? (u32)((scroll_y - pad_y) / lh) : 0;
    const u32 last = first + (u32)(view_h / lh) + 2;
    const u32 lo = sel_lo(e), hi = sel_hi(e);
    const ImU32 sel_col = ImGui::GetColorU32(ImGuiCol_TextSelectedBg);
    // Matching brackets around the cursor.
    u32 br_a = NONE, br_b = NONE;
    if (!has_sel(e)) {
        br_b = match_bracket(e, e->cur);
        br_a = br_b != NONE ? e->cur : NONE;
        if (br_a == NONE && e->cur) {
            br_b = match_bracket(e, e->cur - 1);
            br_a = br_b != NONE ? e->cur - 1 : NONE;
        }
    }
    if (!has_sel(e) && cur_line >= first && cur_line <= last) {
        const f32 y = text_y + (f32)cur_line * lh;
        dl->AddRectFilled(ImVec2(inner.Min.x, y), ImVec2(inner.Max.x, y + lh), g_syn.cursor_bg);
    }
    const f32 ty_off = (lh - fs) * 0.5f;
    for (u32 li = first; li < e->lines.count && li <= last; ++li) {
        const u32 s = line_start(e, li), end = line_end(e, li);
        const f32 y = text_y + (f32)li * lh;
        if (hi > lo && lo <= end && hi > s) {
            const u32 a = lo > s ? lo : s, b = hi < end ? hi : end;
            const f32 x0 = text_x + (f32)col_of(e, a) * cw;
            f32 x1 = text_x + (f32)col_of(e, b) * cw;
            if (hi > end) x1 += cw * 0.5f;      // the line break
            dl->AddRectFilled(ImVec2(x0, y), ImVec2(x1, y + lh), sel_col);
        }
        const u32 brackets[2] = { br_a, br_b };
        for (u32 bpos : brackets) {
            if (bpos == NONE || bpos < s || bpos >= end) continue;
            const f32 x0 = text_x + (f32)col_of(e, bpos) * cw;
            dl->AddRectFilled(ImVec2(x0, y), ImVec2(x0 + cw, y + lh), g_syn.highlight_bg);
            dl->AddRect(ImVec2(x0, y), ImVec2(x0 + cw, y + lh), g_syn.dim);
        }
        if (end > s) {
            color_line(e, li, e->text.data + s, end - s);
            if (e->kinds.cap >= end - s)
                draw_line_text(dl, font, fs, e->text.data + s, e->kinds.data, end - s, text_x, y + ty_off, cw,
                               inner.Min.x + gutter, inner.Max.x);
        }
    }
    // Diagnostic squiggles; the line under the mouse collects its messages for the tooltip.
    const u32 mouse_line = hovered && mp.y >= text_y ? (u32)((mp.y - text_y) / lh) : NONE;
    bool show_marks = false;
    for (u32 i = 0; i < e->marks.count; ++i) {
        const CeMark& m = e->marks.data[i];
        if (m.line >= e->lines.count || m.line < first || m.line > last) continue;
        u32 a, b;
        mark_span(e, m, &a, &b);
        const f32 x0 = text_x + (f32)col_of(e, a) * cw;
        const f32 x1 = ImMax(text_x + (f32)col_of(e, b) * cw, x0 + cw);
        const f32 y = text_y + (f32)m.line * lh + lh - 2.0f;
        draw_squiggle(dl, x0, x1, y, mark_color(m.sev), ImMax(1.5f, floorf(cw * 0.2f)));
        if (m.line == mouse_line && (mp.x < inner.Min.x + gutter || (mp.x >= x0 && mp.x < x1))) show_marks = true;
    }

    const ImVec2 caret(text_x + (f32)cur_col * cw, text_y + (f32)cur_line * lh);
    if (e->active && caret.x >= inner.Min.x + gutter) {
        dl->AddRectFilled(ImVec2(caret.x, caret.y + 1), ImVec2(caret.x + ImMax(1.0f, floorf(cw * 0.15f)), caret.y + lh - 1),
                          g_syn.text);
    }

    // ---- gutter (fixed while scrolling sideways) ----
    dl->AddRectFilled(ImVec2(inner.Min.x, inner.Min.y), ImVec2(inner.Min.x + gutter, inner.Max.y), ImGui::GetColorU32(ImGuiCol_FrameBg));
    if (!has_sel(e) && cur_line >= first && cur_line <= last) {
        const f32 y = text_y + (f32)cur_line * lh;
        dl->AddRectFilled(ImVec2(inner.Min.x, y), ImVec2(inner.Min.x + gutter, y + lh), g_syn.cursor_bg);
    }
    for (u32 li = first; li < e->lines.count && li <= last; ++li) {
        char num[16];
        const int n = snprintf(num, sizeof(num), "%u", li + 1);
        const f32 x = inner.Min.x + gutter - cw * (f32)(n + 1);
        dl->AddText(font, fs, ImVec2(x, text_y + (f32)li * lh + ty_off), li == cur_line ? g_syn.text : g_syn.faint, num, num + n);
    }
    for (u32 i = 0; i < e->marks.count; ++i) {          // a dot per marked line, errors over warnings
        const CeMark& m = e->marks.data[i];
        if (m.line >= e->lines.count || m.line < first || m.line > last) continue;
        if (m.sev != CE_MARK_ERROR && line_has_error(e, m.line)) continue;
        const f32 r = ImMax(2.0f, floorf(cw * 0.3f));
        dl->AddCircleFilled(ImVec2(inner.Min.x + cw * 0.6f, text_y + (f32)m.line * lh + lh * 0.5f), r, mark_color(m.sev));
    }
    dl->AddLine(ImVec2(inner.Min.x + gutter - 1, inner.Min.y), ImVec2(inner.Min.x + gutter - 1, inner.Max.y), g_syn.rule);
    if (show_marks && !ImGui::IsMouseDown(ImGuiMouseButton_Left)) {
        ImGui::BeginTooltip();
        for (u32 i = 0; i < e->marks.count; ++i) {
            const CeMark& m = e->marks.data[i];
            if (m.line != mouse_line) continue;
            ImGui::PushStyleColor(ImGuiCol_Text, mark_color(m.sev));
            ImGui::PushTextWrapPos(cw * 100.0f);
            ImGui::TextUnformatted(e->mark_text.data + m.msg, e->mark_text.data + m.msg + m.msg_len);
            ImGui::PopTextWrapPos();
            ImGui::PopStyleColor();
        }
        ImGui::EndTooltip();
    }

    // IME window next to the caret; io.WantTextInput keeps the single-key hotkeys out while typing.
    if (e->active) {
        g.PlatformImeData.WantVisible = true;
        g.PlatformImeData.WantTextInput = true;
        g.PlatformImeData.InputPos = ImVec2(caret.x, caret.y);
        g.PlatformImeData.InputLineHeight = lh;
        g.PlatformImeData.ViewportId = win->Viewport->ID;
    }
    if (e->active && e->comp_open && e->comp_count) draw_completion(e, id, caret, lh, cw, win);

    ImGui::EndChild();
    ImGui::PopFont();
    return e->version != v0;
}
