// Listing C mode (Ctrl+F5 / the toolbar toggle): the disassembly listing with every function shown as C once it is
// decompiled. The document is the listing cut into blocks: one per function (its header lines up to the next function
// or its end) and the runs between functions (padding, data). A function block shows its disassembly until its C text
// arrives from the Decompiler panel's worker (decomp_ui_request, asked for as blocks scroll into view), then a header
// line and the C text; a failed decompile stays assembly. Positions are (block, line in it); when a block switches
// between assembly and C, or the listing is recounted (edits), positions are remapped through their addresses. Texts
// are kept for the CL_TEXTS most recently used functions per session (an evicted one shows assembly until it is
// decompiled again). Lines map to addresses through DecompOut.lines (lo / hi) for C and LsLine.rva for assembly: the
// listing cursor (Nav.cursor) follows the C cursor, and go to / back / forward / xrefs move the C cursor to the line
// holding the address. Edits on assembly lines (rename, comment, patch, ...) are the disassembly's own commands.
#include "app/listing.h"
#include "app/theme.h"
#include "app/ui.h"
#include "core/json.h"
#include "core/timer.h"
#include "decomp/decomp.h"
#include "imgui.h"
#include "imgui_internal.h"
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {
constexpr u32 CL_HEAD = 2;              // lines before a function's C text: a blank line, "// ---- name ----"
constexpr u32 CL_TEXTS = 384;           // decompiled functions kept per session
constexpr u32 CL_DOCS = 4;              // sessions with a C document

enum ClState : u8 { CLS_NONE, CLS_DONE, CLS_FAILED };

struct ClFunc {
    u32 body;                           // C lines (state DONE)
    u32 key;                            // decomp_ui_key the text was made with
    u32 block;                          // its block, NONE when it has no listing lines of its own
    u8 state;                           // ClState
    u16 text;                           // ClText index + 1, 0 = not held
};

struct ClBlock {
    u32 first, count;                   // listing lines
    u32 func;                           // NONE: between functions (always assembly)
};

struct ClText {
    u32 func;                           // NONE = free
    u32 stamp;
    DecompOut out;
};

struct CDoc {
    const Session* ses;
    const Analysis* an;
    ListingIndex* ix;                   // the listing the blocks were cut from ...
    const void* ix_chunks;              // ... and its line count generation (recounts replace `chunks`)
    u32 ix_lines;
    ClFunc* funcs;
    u32 count;
    ClBlock* blocks;
    u32* start;                         // first document line of block i (block_count + 1 entries)
    u32 block_count;
    u32 gen;                            // changes whenever the blocks are re-cut (positions must be remapped)
    bool dirty;                         // `start` is out of date
    ClText texts[CL_TEXTS];
    u32 stamp;
};

struct ClView {                         // per listing instance: what its positions were last drawn against
    char hl[64];                        // highlighted token text
    const CDoc* doc;
    u32 gen;
    bool cur_c, top_c;                  // the cursor's / top line's block showed C
    Rva top_rva;                        // address of the top line
    u32 cur_row;                        // cursor row on screen, NONE when off screen
    bool sel_c[2];                      // selection anchor / caret: their blocks showed C, and their addresses
    Rva sel_rva[2];
};
}  // namespace

static CDoc s_docs[CL_DOCS];
static u32 s_doc_stamp[CL_DOCS], s_doc_clock, s_gen;
static u32 s_last_want;                 // dev: functions asked for in the last frame
static u32 s_want[24];                  // what the C listing asked for, and in which frame
static int s_want_frame = -10;
static const Analysis* s_peek_an;       // the hover preview waits for this function (asked for first)
static u32 s_peek_func;
static int s_peek_frame = -10;

namespace {
struct GotoLine {                       // clisting_goto: waits until the function's C is shown
    const Analysis* an;
    u32 func, line;
    Rva rva;
    char text[256];
    u32 len;
};
}  // namespace
static GotoLine s_goto;
static ClView s_views[MAX_LISTINGS] = {};

// ---- document ---------------------------------------------------------------------------------------------

static void doc_free(CDoc* d) {
    for (u32 i = 0; i < CL_TEXTS; ++i)
        if (d->texts[i].func != NONE) decomp_out_free(&d->texts[i].out);
    free(d->funcs);
    free(d->blocks);
    free(d->start);
    memset(d, 0, sizeof(*d));
}

// Cuts the listing into blocks: per function from its header lines to the next function (or its end), and the runs
// between functions.
static bool cut_blocks(CDoc* d, ListingIndex* ix) {
    free(d->blocks);
    free(d->start);
    const Analysis* a = d->an;
    d->blocks = (ClBlock*)calloc((size_t)a->func_count * 2 + 1, sizeof(ClBlock));
    d->start = (u32*)calloc((size_t)a->func_count * 2 + 2, sizeof(u32));
    if (!d->blocks || !d->start) return false;
    u32 n = 0, pos = 0;
    for (u32 f = 0; f < a->func_count; ++f) {
        d->funcs[f].block = NONE;
        const Func& fn = a->funcs[f];
        const u32 item = listing_line_of(ix, fn.start);
        const LsLine* il = item != NONE ? listing_line(ix, item) : nullptr;
        if (!il || il->rva != fn.start || item < pos) continue;     // not an item start (inside data / another item)
        u32 hs = listing_header_start(ix, item);
        if (hs < pos) hs = pos;
        Rva er = fn.end > fn.start ? fn.end : fn.start + 1;
        if (f + 1 < a->func_count && a->funcs[f + 1].start < er) er = a->funcs[f + 1].start;
        u32 el = listing_line_of(ix, er);
        el = el == NONE ? ix->line_count : listing_header_start(ix, el);
        if (el <= item) el = item + 1;
        if (hs > pos) d->blocks[n++] = { pos, hs - pos, NONE };
        d->blocks[n++] = { hs, el - hs, f };
        d->funcs[f].block = n - 1;
        pos = el;
    }
    if (pos < ix->line_count) d->blocks[n++] = { pos, ix->line_count - pos, NONE };
    d->block_count = n;
    return n != 0;
}

static bool is_c(const CDoc* d, u32 b) {
    const u32 f = d->blocks[b].func;
    return f != NONE && d->funcs[f].state == CLS_DONE && d->funcs[f].text;
}

static u32 block_lines(const CDoc* d, u32 b) { return is_c(d, b) ? CL_HEAD + d->funcs[d->blocks[b].func].body : d->blocks[b].count; }

// The session's document for its current analysis and listing.
static CDoc* doc_for(Session* s) {
    if (!s || !s->an || !s->lix || !s->lix->line_count) return nullptr;
    CDoc* d = nullptr;
    for (u32 i = 0; i < CL_DOCS && !d; ++i)
        if (s_docs[i].ses == s) d = &s_docs[i];
    if (d && d->an != s->an) doc_free(d);
    if (!d || !d->an) {
        if (!d) {
            u32 victim = 0;
            for (u32 i = 0; i < CL_DOCS; ++i) {
                if (!s_docs[i].ses) { victim = i; break; }
                if (s_doc_stamp[i] < s_doc_stamp[victim]) victim = i;
            }
            d = &s_docs[victim];
            doc_free(d);
        }
        const Analysis* a = s->an;
        d->funcs = (ClFunc*)calloc(a->func_count ? a->func_count : 1, sizeof(ClFunc));
        if (!d->funcs) { doc_free(d); return nullptr; }
        for (u32 i = 0; i < CL_TEXTS; ++i) d->texts[i].func = NONE;
        d->ses = s;
        d->an = a;
        d->count = a->func_count;
    }
    ListingIndex* ix = s->lix;
    if (d->ix != ix || d->ix_chunks != ix->chunks || d->ix_lines != ix->line_count) {
        if (!cut_blocks(d, ix)) { doc_free(d); return nullptr; }
        d->ix = ix;
        d->ix_chunks = ix->chunks;
        d->ix_lines = ix->line_count;
        d->gen = ++s_gen;
        d->dirty = true;
    }
    s_doc_stamp[d - s_docs] = ++s_doc_clock;
    if (d->dirty) {
        u32 line = 0;
        for (u32 b = 0; b < d->block_count; ++b) {
            d->start[b] = line;
            line += block_lines(d, b);
        }
        d->start[d->block_count] = line;
        d->dirty = false;
    }
    return d;
}

static u32 doc_lines(const CDoc* d) { return d->start[d->block_count]; }

// Block holding document line `line` (binary search over `start`).
static u32 block_of_line(const CDoc* d, u32 line) {
    u32 lo = 0, hi = d->block_count;
    while (lo + 1 < hi) {
        const u32 mid = (lo + hi) / 2;
        if (d->start[mid] <= line) lo = mid;
        else hi = mid;
    }
    return lo;
}

// Block holding listing line `line`.
static u32 block_of_listing_line(const CDoc* d, u32 line) {
    u32 lo = 0, hi = d->block_count;
    while (lo + 1 < hi) {
        const u32 mid = (lo + hi) / 2;
        if (d->blocks[mid].first <= line) lo = mid;
        else hi = mid;
    }
    return lo;
}

static const ClText* text_of(const CDoc* d, u32 f) {
    const u16 t = d->funcs[f].text;
    return t ? &d->texts[t - 1] : nullptr;
}

// A finished decompile from the worker: kept in the least recently used slot.
static void take_done(void* user, const Analysis* an, u32 func, u32 key, bool ok, DecompOut* out) {
    (void)user;
    CDoc* d = nullptr;
    for (u32 i = 0; i < CL_DOCS && !d; ++i)
        if (s_docs[i].an == an && s_docs[i].ses) d = &s_docs[i];
    if (!d || func >= d->count) return;
    ClFunc& cf = d->funcs[func];
    cf.key = key;
    d->dirty = true;
    if (!ok) { cf.state = CLS_FAILED; return; }        // stays assembly
    u32 slot = cf.text ? cf.text - 1u : NONE;
    if (slot == NONE) {
        slot = 0;
        for (u32 i = 0; i < CL_TEXTS; ++i) {
            if (d->texts[i].func == NONE) { slot = i; break; }
            if (d->texts[i].stamp < d->texts[slot].stamp) slot = i;
        }
        if (d->texts[slot].func != NONE) d->funcs[d->texts[slot].func].text = 0;     // back to assembly
    }
    ClText& t = d->texts[slot];
    if (t.func != NONE) decomp_out_free(&t.out);
    t.out = *out;
    memset(out, 0, sizeof(*out));       // ours now
    t.func = func;
    t.stamp = ++d->stamp;
    cf.text = (u16)(slot + 1);
    cf.state = CLS_DONE;
    cf.body = t.out.lines.count ? t.out.lines.count : 1;
}

// ---- positions ------------------------------------------------------------------------------------------------

// The address a line stands for: the listing item, or the C statement's lowest instruction (else the function start).
static Rva line_rva(const CDoc* d, u32 b, u32 l) {
    const ClBlock& k = d->blocks[b];
    if (!is_c(d, b)) {
        const LsLine* ln = listing_line(d->ix, k.first + (l < k.count ? l : k.count - 1));
        return ln ? ln->rva : RVA_NONE;
    }
    const Rva start = d->an->funcs[k.func].start;
    if (l < CL_HEAD) return start;
    const ClText* t = text_of(d, k.func);
    const u32 i = l - CL_HEAD;
    if (t && i < t->out.lines.count && t->out.lines.data[i].lo != RVA_NONE) return t->out.lines.data[i].lo;
    return start;
}

// The C line holding `rva` (the narrowest statement range), NONE if there is none.
static u32 stmt_line(const ClText* t, Rva rva) {
    u32 best = NONE, best_size = 0xFFFFFFFFu;
    for (u32 i = 0; i < t->out.lines.count; ++i) {
        const DecompLine& ln = t->out.lines.data[i];
        if (ln.lo == RVA_NONE || rva < ln.lo || rva >= ln.hi || ln.hi - ln.lo >= best_size) continue;
        best = i;
        best_size = ln.hi - ln.lo;
    }
    return best;
}

// The line of C block b holding `rva`, else its signature line.
static u32 line_in_c(const CDoc* d, u32 b, Rva rva) {
    const u32 f = d->blocks[b].func;
    const ClText* t = text_of(d, f);
    if (!t || rva == d->an->funcs[f].start) return CL_HEAD;
    const u32 i = stmt_line(t, rva);
    return i != NONE ? CL_HEAD + i : CL_HEAD;
}

// The line of block b holding `rva`.
static u32 line_for_rva(const CDoc* d, u32 b, Rva rva) {
    if (is_c(d, b)) return line_in_c(d, b, rva);
    const ClBlock& k = d->blocks[b];
    const u32 line = listing_line_of(d->ix, rva);
    if (line == NONE || line < k.first) return 0;
    return line - k.first < k.count ? line - k.first : k.count - 1;
}

// Block and line showing `rva`: a decompiled function containing it, else wherever the listing has it.
static void place(const CDoc* d, Rva rva, u32* b, u32* l) {
    const u32 f = an_func_containing(d->an, rva);
    if (f != NONE && d->funcs[f].block != NONE && is_c(d, d->funcs[f].block)) {
        *b = d->funcs[f].block;
        *l = line_in_c(d, *b, rva);
        return;
    }
    u32 line = listing_line_of(d->ix, rva);
    if (line == NONE) line = d->ix->line_count - 1;
    *b = block_of_listing_line(d, line);
    *l = line_for_rva(d, *b, rva);
}

static u32 abs_line(const CDoc* d, u32 b, u32 l) {
    if (b >= d->block_count) return 0;
    const u32 n = block_lines(d, b);
    return d->start[b] + (l < n ? l : n - 1);
}

static void set_from_abs(const CDoc* d, u32 line, u32* b, u32* l) {
    const u32 total = doc_lines(d);
    if (line >= total) line = total ? total - 1 : 0;
    *b = block_of_line(d, line);
    *l = line - d->start[*b];
}

// The listing line behind an assembly line, NONE for a C block.
static u32 asm_line(const CDoc* d, u32 b, u32 l) { return is_c(d, b) ? NONE : d->blocks[b].first + l; }

// The C cursor moved: the listing cursor follows (no history), the view keeps it visible.
static void cursor_moved(Nav* nv, const CDoc* d, u32 visible) {
    nv->cursor = line_rva(d, nv->c_block, nv->c_line);
    nv->c_synced = nv->cursor;
    nv->sel.cursor = nv->cursor;        // clicks and the wheel keep the selection; keys drop it (go_abs)
    nv->c_tok = -1;
    nv->token = -1;
    const u32 cur = abs_line(d, nv->c_block, nv->c_line), top = abs_line(d, nv->c_top_block, nv->c_top_line);
    u32 nt = top;
    if (cur < top) nt = cur;
    else if (visible && cur >= top + visible) nt = cur - visible + 1;
    if (nt != top) set_from_abs(d, nt, &nv->c_top_block, &nv->c_top_line);
}

// Nav.cursor changed outside (go to, back, xrefs, the other panels): put the C cursor on that line, about a quarter
// from the top like the disassembly's SCROLL_CENTER — anchored inside the cursor's own block, since blocks above may
// still change height when their C text arrives.
static void follow_cursor(Nav* nv, const CDoc* d, u32 visible) {
    nv->c_synced = nv->cursor;
    place(d, nv->cursor, &nv->c_block, &nv->c_line);
    nv->c_tok = -1;
    const u32 lead = visible / 4 > 1 ? visible / 4 : 1;
    nv->c_top_block = nv->c_block;
    nv->c_top_line = nv->c_line > lead ? nv->c_line - lead : 0;
    if (is_c(d, nv->c_block) && nv->c_line <= CL_HEAD + lead) nv->c_top_line = 0;      // with its header
}

// Positions drawn against an older layout: the blocks were re-cut (or this is another document), or the cursor's /
// top line's block switched between assembly and C. Remapped through addresses, the cursor keeping its screen row.
static void remap(Nav* nv, ClView* v, const CDoc* d, u32 visible) {
    if (v->doc != d || v->gen != d->gen) {
        if (v->doc != d) { follow_cursor(nv, d, visible); return; }
        place(d, nv->cursor, &nv->c_block, &nv->c_line);
        place(d, v->top_rva, &nv->c_top_block, &nv->c_top_line);
        return;
    }
    const bool cur_flip = is_c(d, nv->c_block) != v->cur_c, top_flip = is_c(d, nv->c_top_block) != v->top_c;
    if (cur_flip) nv->c_line = line_for_rva(d, nv->c_block, nv->cursor);
    if (cur_flip && v->cur_row != NONE) {
        const u32 ca = abs_line(d, nv->c_block, nv->c_line);
        u32 row = v->cur_row;
        if (is_c(d, nv->c_block) && nv->c_line == CL_HEAD && row < CL_HEAD) row = CL_HEAD;     // keep its header on screen
        set_from_abs(d, ca > row ? ca - row : 0, &nv->c_top_block, &nv->c_top_line);
    } else if (top_flip) {
        nv->c_top_line = line_for_rva(d, nv->c_top_block, v->top_rva);
        if (is_c(d, nv->c_top_block) && nv->c_top_line == CL_HEAD) nv->c_top_line = 0;
    }
}

// ---- line text and selection ----------------------------------------------------------------------------------

// Is `l` the first line of C block b whose comment address is `rva` (a comment shows once)?
static bool first_with_rva(const CDoc* d, u32 b, u32 l, Rva rva) {
    for (u32 k = l > 256 + CL_HEAD ? l - 256 : CL_HEAD; k < l; ++k)
        if (line_rva(d, b, k) == rva) return false;
    return true;
}

// The comment shown at the end of a C line, or null.
static const char* line_comment(const Session* s, const CDoc* d, u32 b, u32 l) {
    const Rva start = d->an->funcs[d->blocks[b].func].start;
    if (l == 1) return db_comment_at(&s->db, start, CMT_DECOMP);
    const ClText* t = text_of(d, d->blocks[b].func);
    if (!t || l < CL_HEAD || l - CL_HEAD >= t->out.lines.count) return nullptr;
    const Rva lo = t->out.lines.data[l - CL_HEAD].lo;
    return lo != RVA_NONE && lo != start && first_with_rva(d, b, l, lo) ? db_comment_at(&s->db, lo, CMT_DECOMP) : nullptr;
}

// A line as shown (C lines without the address gutter); valid until the next call.
static Vec<char> s_line;
static const char* line_text(const Session* s, const CDoc* d, u32 b, u32 l, u32* len) {
    s_line.count = 0;
    const u32 al = asm_line(d, b, l);
    if (al != NONE) {
        if (const LsLineText* t = listing_format_line(d->ix, al)) buf_append(&s_line, t->text, t->len);
    } else if (l) {
        const u32 f = d->blocks[b].func;
        const ClText* t = text_of(d, f);
        char name[256];
        if (l == 1) {
            buf_printf(&s_line, "// ---- %s  %llX ----", db_func_name(&s->db, d->an, f, name, sizeof(name)),
                       (unsigned long long)ui_va(d->an->funcs[f].start));
        } else if (t && l - CL_HEAD < t->out.lines.count) {
            const DecompLine& ln = t->out.lines.data[l - CL_HEAD];
            for (u32 k = ln.first_tok; k < ln.first_tok + ln.tok_count && k < t->out.toks.count; ++k) {
                const DcTok& tk = t->out.toks.data[k];
                if (tk.kind == DTK_NEWLINE) break;
                const char* text = decomp_ui_token_text(s, &t->out, tk);
                buf_append(&s_line, text, (u32)strlen(text));
            }
        }
        if (const char* c = line_comment(s, d, b, l)) {
            buf_append(&s_line, "  // ", 5);
            buf_append(&s_line, c, (u32)strlen(c));
        }
    }
    *len = s_line.count;
    return vec_push(&s_line, '\0') ? s_line.data : "";
}

// Text x of a line: C lines have the address gutter in front.
static f32 text_x(const CDoc* d, u32 b, f32 x, f32 cw) { return is_c(d, b) ? x + (d->ix->addr_digits + 2) * cw : x; }

// A selection end whose block switched between assembly and C since it was drawn: whole lines from its address on.
static void remap_selection(Nav* nv, const ClView* v, const CDoc* d) {
    sel_check(&nv->sel, nv->cursor, d->gen);
    if (v->doc != d) nv->sel = {};
    if (!nv->sel.set) return;
    SelPos* ends[2] = { &nv->sel.anchor, &nv->sel.caret };
    bool flipped[2];
    for (u32 i = 0; i < 2; ++i) {
        flipped[i] = is_c(d, ends[i]->block) != v->sel_c[i];
        if (flipped[i]) ends[i]->line = line_for_rva(d, ends[i]->block, v->sel_rva[i]);
    }
    if (!flipped[0] && !flipped[1]) return;
    const bool down = ends[0]->block != ends[1]->block ? ends[0]->block < ends[1]->block : ends[0]->line <= ends[1]->line;
    if (flipped[0]) ends[0]->col = down ? 0 : NONE;
    if (flipped[1]) ends[1]->col = down ? NONE : 0;
}

static void copy_selection(const Session* s, const CDoc* d, const TextSel* sel) {
    SelPos first, last;
    sel_ends(sel, &first, &last);
    Vec<char> out = {};
    bool fits = true;
    for (u32 b = first.block; b <= last.block && b < d->block_count && fits; ++b) {
        const u32 n = block_lines(d, b);
        for (u32 l = b == first.block ? first.line : 0; l < n && (b < last.block || l <= last.line) && fits; ++l) {
            u32 len;
            const char* text = line_text(s, d, b, l, &len);
            fits = sel_append(sel, b, l, text, len, &out);
        }
    }
    sel_copy(&out);
}

// ---- hover preview ------------------------------------------------------------------------------------------

static bool is_current(const ClFunc& cf, u32 key) {
    return cf.state != CLS_NONE && cf.key == key && (cf.state == CLS_FAILED || cf.text);
}

// The C of the function holding `rva` as a tooltip: from its signature, or around the statement at `rva`. A function
// that isn't decompiled yet goes to the front of the worker's queue.
bool clisting_preview(Rva rva) {
    Session* s = ui_ses();
    const int frame = ImGui::GetFrameCount();
    const bool listing_drawn = frame - s_want_frame <= 1;
    if (!listing_drawn) decomp_ui_take(take_done, nullptr);     // no C listing on screen does it
    CDoc* d = doc_for(s);
    if (!d) return false;
    const u32 f = an_func_containing(d->an, rva);
    if (f == NONE || f >= d->count) return false;
    const ClFunc& cf = d->funcs[f];
    if (!is_current(cf, decomp_ui_key(s))) {
        s_peek_an = d->an;
        s_peek_func = f;
        s_peek_frame = frame;
        u32 want[ARRAY_COUNT(s_want) + 1] = { f };
        u32 n = 1;
        for (u32 i = 0; listing_drawn && i < s_last_want; ++i)
            if (s_want[i] != f) want[n++] = s_want[i];
        decomp_ui_request(s, want, n);
    }
    if (cf.state == CLS_FAILED) return false;
    ClText* t = cf.text ? &d->texts[cf.text - 1] : nullptr;
    const Rva start = d->an->funcs[f].start;
    char name[256];
    const char* nm = db_func_name(&s->db, d->an, f, name, sizeof(name));
    snprintf(g_ui.hover, sizeof(g_ui.hover), "%.100s @ %llX (C%s)", nm, (unsigned long long)ui_va(rva), t ? "" : " pending");
    ImGui::BeginTooltip();
    ImGui::PushFont(ui_mono(), 0.0f);
    if (!t) {
        ImGui::TextDisabled("%s: decompiling...", nm);
        ImGui::PopFont();
        ImGui::EndTooltip();
        return true;
    }
    t->stamp = ++d->stamp;
    constexpr u32 PREVIEW_LINES = 20, PREVIEW_COLS = 110, LEAD = 4;
    const u32 total = t->out.lines.count;
    const u32 at = rva != start ? stmt_line(t, rva) : NONE;
    const u32 first = at != NONE && at > LEAD ? at - LEAD : 0;
    const u32 rows = total - first < PREVIEW_LINES ? total - first : PREVIEW_LINES;
    const bool more = first + rows < total;
    const f32 cw = ImGui::CalcTextSize("0").x, lh = floorf(ImGui::GetFontSize() * 1.25f + 0.5f);
    u32 cols = 20;
    auto each_tok = [&](u32 line, auto fn) {
        const DecompLine& ln = t->out.lines.data[line];
        for (u32 i = ln.first_tok; i < ln.first_tok + ln.tok_count && i < t->out.toks.count; ++i) {
            const DcTok& tk = t->out.toks.data[i];
            if (tk.kind == DTK_NEWLINE) break;
            fn(tk, decomp_ui_token_text(s, &t->out, tk));
        }
    };
    for (u32 r = 0; r < rows; ++r) {
        u32 len = 0;
        each_tok(first + r, [&](const DcTok&, const char* text) { len += (u32)strlen(text); });
        if (len > cols) cols = len;
    }
    if (cols > PREVIEW_COLS) cols = PREVIEW_COLS;
    const ImVec2 p = ImGui::GetCursorScreenPos();
    const ImVec2 size(cols * cw, (rows + (more ? 1 : 0)) * lh);
    ImGui::Dummy(size);
    ImDrawList* dl = ImGui::GetWindowDrawList();
    dl->PushClipRect(p, ImVec2(p.x + size.x, p.y + size.y), true);
    for (u32 r = 0; r < rows; ++r) {
        f32 x = p.x;
        const f32 y = p.y + r * lh;
        if (first + r == at) dl->AddRectFilled(ImVec2(p.x, y), ImVec2(p.x + size.x, y + lh), g_syn.cursor_bg);
        each_tok(first + r, [&](const DcTok& tk, const char* text) {
            dl->AddText(ImVec2(x, y + 1), decomp_ui_token_color(tk.kind), text);
            x += (f32)strlen(text) * cw;
        });
    }
    if (more) dl->AddText(ImVec2(p.x, p.y + rows * lh + 1), g_syn.dim, "...");
    dl->PopClipRect();
    ImGui::PopFont();
    ImGui::EndTooltip();
    return true;
}

// ---- going to a line of C -----------------------------------------------------------------------------------

void clisting_goto(u32 func, u32 line, Rva rva, const char* text, u32 len) {
    const Session* s = ui_ses();
    s_goto = { s ? s->an : nullptr, func, line, rva, {}, len < sizeof(s_goto.text) ? len : (u32)sizeof(s_goto.text) };
    memcpy(s_goto.text, text, s_goto.len);
}

static void apply_goto(const Session* s, Nav* nv, const CDoc* d, u32 visible) {
    if (!s_goto.an) return;
    if (s_goto.an != d->an || s_goto.func >= d->count || nv->cursor != s_goto.rva) { s_goto.an = nullptr; return; }    // moved on
    const u32 b = d->funcs[s_goto.func].block;
    if (b == NONE || d->funcs[s_goto.func].state == CLS_FAILED) { s_goto.an = nullptr; return; }
    if (!is_c(d, b)) return;                            // still being decompiled
    // The same text nearest to where it was found (that decompile may have had other lines above it).
    const u32 n = block_lines(d, b), want = CL_HEAD + s_goto.line;
    u32 best = NONE, best_off = NONE;
    for (u32 l = CL_HEAD; l < n; ++l) {
        u32 len;
        const char* t = line_text(s, d, b, l, &len);
        const u32 off = l > want ? l - want : want - l;
        if (off < best_off && len >= s_goto.len && !memcmp(t, s_goto.text, s_goto.len)) { best = l; best_off = off; }
    }
    s_goto.an = nullptr;
    if (best == NONE) return;
    nv->c_block = b;
    nv->c_line = best;
    cursor_moved(nv, d, visible);
    const u32 lead = visible / 4 > 1 ? visible / 4 : 1;
    set_from_abs(d, abs_line(d, b, best) > lead ? abs_line(d, b, best) - lead : 0, &nv->c_top_block, &nv->c_top_line);
}

// ---- drawing ------------------------------------------------------------------------------------------------

void clisting_view_draw(Nav* nv, u32 inst) {
    Session* s = ui_ses();
    CDoc* d = doc_for(s);
    if (!d) { ui_waiting_text(); return; }
    ClView* v = &s_views[inst < MAX_LISTINGS ? inst : 0];
    decomp_ui_take(take_done, nullptr);
    if (d->dirty) d = doc_for(s);           // line counts changed: new starts (positions are per block)
    if (!d) { ui_waiting_text(); return; }
    ListingIndex* ix = d->ix;

    ImGui::SameLine();                      // on the toolbar row: the decompiler's output options
    decomp_options_button();
    find_ui_draw(nv, inst);
    if (!nv->c_mode) return;                // it went to a match in the disassembly
    ImGui::PushFont(ui_mono(), 0.0f);
    const f32 cw = ImGui::CalcTextSize("0").x, lh = floorf(ImGui::GetFontSize() * 1.25f + 0.5f);
    const f32 ov_w = floorf(18.0f * theme_scale()), gap = floorf(4.0f * theme_scale());
    const ImVec2 p0 = ImGui::GetCursorScreenPos();
    const ImVec2 avail = ImGui::GetContentRegionAvail();
    const f32 text_w = avail.x - ov_w - gap;        // the overview bar is the scrollbar, as in the disassembly
    if (text_w < 20.0f || avail.y < lh) { ImGui::PopFont(); return; }
    const u32 visible = (u32)(avail.y / lh) ? (u32)(avail.y / lh) : 1;
    nv->page = visible > 2 ? visible - 2 : 1;
    if (nv->c_block >= d->block_count) nv->c_block = 0;
    if (nv->c_top_block >= d->block_count) nv->c_top_block = 0;

    // Follow the listing cursor when something else moved it; else keep positions valid across layout changes.
    if (nv->cursor != nv->c_synced) follow_cursor(nv, d, visible);
    else remap(nv, v, d, visible);
    remap_selection(nv, v, d);
    apply_goto(s, nv, d, visible);
    if (nv->scroll) {       // the disassembly asked for its cursor to be visible: same here
        const u32 cur = abs_line(d, nv->c_block, nv->c_line), top = abs_line(d, nv->c_top_block, nv->c_top_line);
        if (cur < top || cur >= top + visible) {
            const u32 lead = visible / 4 > 1 ? visible / 4 : 1;
            set_from_abs(d, cur > lead ? cur - lead : 0, &nv->c_top_block, &nv->c_top_line);
        }
        nv->scroll = SCROLL_NONE;
    }

    // Wheel (whole lines); the overview bar scrolls after the lines are drawn.
    ImGuiIO& io = ImGui::GetIO();
    const u32 total = doc_lines(d);
    const u32 max_top = total > visible ? total - visible + 1 : 0;
    u32 top = abs_line(d, nv->c_top_block, nv->c_top_line);
    bool wheeled = false;
    if (ImGui::IsWindowHovered() && !io.KeyCtrl) {
        if (!io.KeyShift && io.MouseWheel != 0.0f) {
            const i64 t = (i64)top - (i64)(io.MouseWheel * 3.0f);
            top = t < 0 ? 0 : (u32)t;
            wheeled = true;
        }
        const f32 wx = io.KeyShift ? io.MouseWheel : io.MouseWheelH;
        if (wx != 0.0f) nv->c_scroll_x -= wx * cw * 8.0f;
    }
    if (const i32 by = sel_autoscroll(&nv->sel, p0.y, p0.y + avail.y, lh)) {
        const i64 t = (i64)top + by;
        top = t < 0 ? 0 : (u32)t;
    }
    if (top > max_top) top = max_top;
    if (nv->c_scroll_x < 0.0f) nv->c_scroll_x = 0.0f;
    set_from_abs(d, top, &nv->c_top_block, &nv->c_top_line);
    if (wheeled) {          // the wheel keeps the cursor on screen (the listing cursor follows it)
        const u32 cur = abs_line(d, nv->c_block, nv->c_line);
        const u32 last = top + visible - 1 < total ? top + visible - 1 : total - 1;
        if (cur < top || cur > last) {
            set_from_abs(d, cur < top ? top : last, &nv->c_block, &nv->c_line);
            cursor_moved(nv, d, visible);
        }
    }

    // Lines.
    ImGui::SetCursorScreenPos(p0);
    ImGui::InvisibleButton("##clines", ImVec2(text_w, avail.y), ImGuiButtonFlags_MouseButtonLeft | ImGuiButtonFlags_MouseButtonRight);
    const bool hovered = ImGui::IsItemHovered(), held = ImGui::IsItemActive() && ImGui::IsMouseDown(ImGuiMouseButton_Left);
    const bool rclicked = ImGui::IsItemClicked(ImGuiMouseButton_Right);
    const bool clicked = ImGui::IsItemClicked(ImGuiMouseButton_Left) || rclicked;
    const bool dclicked = hovered && ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left);
    ImDrawList* dl = ImGui::GetWindowDrawList();
    dl->PushClipRect(p0, ImVec2(p0.x + text_w, p0.y + avail.y), true);
    const ImVec2 mouse = io.MousePos;
    const u32 rows = visible + 1;
    // Text selection: the gap between characters nearest to the mouse.
    const bool extend = clicked && !rclicked && io.KeyShift;
    {
        const f32 row = (mouse.y - p0.y) / lh;
        SelPos at = {};
        set_from_abs(d, top + (row <= 0.0f ? 0 : row >= (f32)(visible - 1) ? visible - 1 : (u32)row), &at.block, &at.line);
        if (clicked || held) {
            u32 len;
            line_text(s, d, at.block, at.line, &len);
            const f32 col = (mouse.x - text_x(d, at.block, p0.x + cw - nv->c_scroll_x, cw)) / cw;
            at.col = col <= 0.0f ? 0 : col >= (f32)len ? len : (u32)(col + 0.5f);
        }
        sel_mouse(&nv->sel, clicked && !rclicked, held, at, { nv->c_block, nv->c_line, 0 });
        if (rclicked && !sel_has_line(&nv->sel, at.block, at.line)) nv->sel = {};
    }
    u32 want[ARRAY_COUNT(s_want)];
    u32 nwant = 0;
    u32 b = nv->c_top_block, l = nv->c_top_line;
    u32 hit_b = NONE, hit_l = 0;
    i32 hit_tok = -1;
    Rva hit_ref = RVA_NONE;
    char hit_text[64] = "";
    char buf[512];
    const u32 key = decomp_ui_key(s);
    const u32 addr_digits = ix->addr_digits;
    Highlight asm_hl = {};
    snprintf(asm_hl.text, sizeof(asm_hl.text), "%s", v->hl);
    Rva view_lo = RVA_NONE, view_hi = 0;           // addresses on screen: the overview's thumb
    auto widen = [&](Rva lo, Rva hi) {
        if (lo < view_lo) view_lo = lo;
        if (hi > view_hi) view_hi = hi;
    };
    auto want_func = [&](u32 fn) {      // every frame: the worker's queue is what is on screen and still missing
        if (is_current(d->funcs[fn], key) || nwant == ARRAY_COUNT(want)) return;
        for (u32 i = 0; i < nwant; ++i)
            if (want[i] == fn) return;
        want[nwant++] = fn;
    };
    if (s_peek_an == d->an && s_peek_func < d->count && ImGui::GetFrameCount() - s_peek_frame <= 1) want_func(s_peek_func);
    for (u32 r = 0; r < rows && b < d->block_count; ++r) {
        const f32 y = p0.y + r * lh;
        const bool at_cursor = b == nv->c_block && l == nv->c_line;
        if (g_ui.region_colors && !at_cursor) {     // C text: its function's tint (not the blank line above it)
            const u8 reg = is_c(d, b) ? (l ? listing_func_region(d->blocks[b].func) : LR_NONE) : listing_region(ix, d->blocks[b].first + l);
            if (const ImU32 bg = g_syn.region_bg[reg]) dl->AddRectFilled(ImVec2(p0.x, y), ImVec2(p0.x + text_w, y + lh), bg);
        }
        if (at_cursor) dl->AddRectFilled(ImVec2(p0.x, y), ImVec2(p0.x + text_w, y + lh), g_syn.cursor_bg);
        const bool row_hovered = hovered && mouse.y >= y && mouse.y < y + lh;
        if (row_hovered) { hit_b = b; hit_l = l; }
        f32 x = p0.x + cw - nv->c_scroll_x;
        if (sel_has_line(&nv->sel, b, l)) {
            u32 len;
            line_text(s, d, b, l, &len);
            sel_draw_line(dl, &nv->sel, b, l, len, text_x(d, b, x, cw), y, cw, lh);
        }
        const ClBlock& blk = d->blocks[b];
        if (blk.func != NONE) want_func(blk.func);
        if (!is_c(d, b)) {
            // Assembly: the disassembly's own line (its address column lines up with the C gutter).
            const u32 al = blk.first + l;
            const LsLine* ln = listing_line(ix, al);
            if (ln) widen(ln->rva, ln->rva + (ln->size ? ln->size : 1));
            if (ln && ln->kind != LK_RULE)
                if (const LsLineText* mt = listing_format_line(ix, al))
                    find_ui_mark(dl, inst, mt->text, mt->len, x, y, cw, lh, find_ui_is_current(inst, NONE, al, ln->rva, ln->kind));
            const LsLineText* t = ln ? listing_draw_asm_line(ix, al, x, y, p0.x + text_w, &asm_hl, at_cursor ? nv->c_tok : -1) : nullptr;
            if (t && row_hovered) {
                const f32 col = (mouse.x - x) / cw;
                for (u32 k = 0; k < t->tok_count; ++k) {
                    const LsTok& tk = t->toks[k];
                    if (col < tk.start || col >= tk.start + tk.len || !listing_tok_selectable(&tk)) continue;
                    hit_tok = (i32)k;
                    hit_ref = ln->kind == LK_LABEL && tk.ref == ln->rva ? RVA_NONE : tk.ref;   // a label previews itself: skip
                    snprintf(hit_text, sizeof(hit_text), "%.*s", (int)tk.len, t->text + tk.start);
                }
            }
        } else {
            const u32 fn = blk.func;
            const Rva fstart = d->an->funcs[fn].start;
            ClText* t = &d->texts[d->funcs[fn].text - 1];
            t->stamp = ++d->stamp;              // recently used
            // Address gutter, like the disassembly: the statement's first instruction (the function start on its header).
            Rva ar = RVA_NONE;
            if (l == 1) ar = fstart;
            else if (l >= CL_HEAD && l - CL_HEAD < t->out.lines.count) ar = t->out.lines.data[l - CL_HEAD].lo;
            if (ar != RVA_NONE) {
                snprintf(buf, sizeof(buf), "%0*llX", (int)addr_digits, (unsigned long long)ui_va(ar));
                dl->AddText(ImVec2(x, y + 1), g_syn.dim, buf);
            }
            x += (addr_digits + 2) * cw;
            if (l < CL_HEAD) widen(fstart, fstart + 1);
            else if (ar != RVA_NONE) widen(ar, t->out.lines.data[l - CL_HEAD].hi);
            if (l == 1) {
                u32 len;
                dl->AddText(ImVec2(x, y + 1), g_syn.comment, line_text(s, d, b, 1, &len));
            } else if (l >= CL_HEAD && l - CL_HEAD < t->out.lines.count) {
                const DecompLine& ln = t->out.lines.data[l - CL_HEAD];
                if (find_ui_marks(inst)) {
                    u32 len;
                    const char* lt = line_text(s, d, b, l, &len);
                    find_ui_mark(dl, inst, lt, len, x, y, cw, lh, at_cursor && find_ui_is_current(inst, fn, l - CL_HEAD, ar, 0));
                }
                i32 k = 0;
                for (u32 i = ln.first_tok; i < ln.first_tok + ln.tok_count && i < t->out.toks.count; ++i, ++k) {
                    const DcTok& tk = t->out.toks.data[i];
                    if (tk.kind == DTK_NEWLINE) break;
                    const char* text = decomp_ui_token_text(s, &t->out, tk);
                    const f32 tw = (f32)strlen(text) * cw;
                    const bool sel = tk.kind != DTK_SPACE && tk.kind != DTK_PUNCT;
                    if (row_hovered && sel && mouse.x >= x && mouse.x < x + tw) {
                        hit_tok = k;
                        if (decomp_ui_token_names_address(tk)) hit_ref = tk.ref;
                        snprintf(hit_text, sizeof(hit_text), "%s", text);
                    }
                    if (at_cursor && k == nv->c_tok) dl->AddRectFilled(ImVec2(x - 1, y), ImVec2(x + tw + 1, y + lh), g_syn.token_bg, 2.0f);
                    else if (sel && v->hl[0] && !strcmp(text, v->hl))
                        dl->AddRectFilled(ImVec2(x - 1, y), ImVec2(x + tw + 1, y + lh), g_syn.highlight_bg, 2.0f);
                    dl->AddText(ImVec2(x, y + 1), decomp_ui_token_color(tk.kind), text);
                    x += tw;
                }
                if (const char* c = line_comment(s, d, b, l)) {
                    snprintf(buf, sizeof(buf), "  // %s", c);
                    dl->AddText(ImVec2(x, y + 1), g_syn.comment, buf);
                }
            }
        }
        if (++l >= block_lines(d, b)) { ++b; l = 0; }
    }
    // Also the next function after the screen, so scrolling down finds it ready.
    for (u32 k = b; k < d->block_count && k < b + 2; ++k)
        if (d->blocks[k].func != NONE) { want_func(d->blocks[k].func); break; }
    dl->PopClipRect();
    decomp_ui_request(s, want, nwant);
    s_last_want = nwant;
    memcpy(s_want, want, nwant * sizeof(u32));
    s_want_frame = ImGui::GetFrameCount();

    if (clicked && !extend && hit_b != NONE) {
        nv->c_block = hit_b;
        nv->c_line = hit_l;
        cursor_moved(nv, d, visible);
        nv->c_tok = hit_tok;
        snprintf(v->hl, sizeof(v->hl), "%s", hit_tok >= 0 ? hit_text : "");
        // Assembly item line: the disassembly's token cursor too, for its commands (rename, follow, equates).
        const u32 al = asm_line(d, hit_b, hit_l);
        const LsLine* ln = al != NONE ? listing_line(ix, al) : nullptr;
        if (ln && lk_is_item(ln->kind)) nv->token = hit_tok;
        if (rclicked) ImGui::OpenPopup("##clisting_menu");
    }
    if (clicked) { nv->sel.cursor = nv->cursor; nv->sel.key = d->gen; }
    if (dclicked && hit_b != NONE) {
        Rva target = hit_ref;
        const u32 al = asm_line(d, hit_b, hit_l);
        const LsLine* ln = al != NONE ? listing_line(ix, al) : nullptr;
        if (target == RVA_NONE && ln && ln->kind == LK_INSN) {
            const u32 in = an_insn_at(d->an, ln->rva);
            if (in != NONE) target = d->an->insns[in].target;
        }
        if (target != RVA_NONE) ui_navigate(target);
    } else if (hovered && !held && hit_ref != RVA_NONE && ImGui::IsItemHovered(ImGuiHoveredFlags_DelayNormal)) {
        listing_preview_tooltip(hit_ref, nv);
    }
    if (ImGui::BeginPopup("##clisting_menu")) {     // right-click: edits and patches for the line's item
        listing_context_menu(nv->cursor);
        ImGui::EndPopup();
    }

    // Overview bar: clicks and drags move the listing cursor (follow_cursor brings the C cursor along next frame); the
    // thumb scrolls to the line at its top edge.
    if (view_lo == RVA_NONE) view_hi = RVA_NONE;
    Rva trva = RVA_NONE;
    if (listing_overview(nv, ix, p0.x + avail.x - ov_w, p0.y, p0.x + avail.x, p0.y + avail.y, view_lo, view_hi, &trva)) {
        u32 tb, tl;
        place(d, trva, &tb, &tl);
        if (is_c(d, tb) && tl == CL_HEAD) tl = 0;
        const u32 nt = abs_line(d, tb, tl);
        set_from_abs(d, nt < max_top ? nt : max_top, &nv->c_top_block, &nv->c_top_line);
    }
    ImGui::PopFont();

    // What the positions were drawn against (remap() next frame).
    v->doc = d;
    v->gen = d->gen;
    v->cur_c = is_c(d, nv->c_block);
    v->top_c = is_c(d, nv->c_top_block);
    v->top_rva = line_rva(d, nv->c_top_block, nv->c_top_line);
    const u32 ca = abs_line(d, nv->c_block, nv->c_line), ta = abs_line(d, nv->c_top_block, nv->c_top_line);
    v->cur_row = ca >= ta && ca < ta + visible ? ca - ta : NONE;
    const SelPos ends[2] = { nv->sel.anchor, nv->sel.caret };
    for (u32 i = 0; i < 2 && nv->sel.set; ++i) {
        v->sel_c[i] = is_c(d, ends[i].block);
        v->sel_rva[i] = line_rva(d, ends[i].block, ends[i].line);
    }
}

// ---- commands ---------------------------------------------------------------------------------------------------

// The C token under the C cursor, or null (also on assembly lines).
static const DcTok* cursor_token(const CDoc* d, const Nav* nv, const DecompOut** out) {
    if (!is_c(d, nv->c_block) || nv->c_line < CL_HEAD || nv->c_tok < 0) return nullptr;
    const ClText* t = text_of(d, d->blocks[nv->c_block].func);
    const u32 i = nv->c_line - CL_HEAD;
    if (i >= t->out.lines.count) return nullptr;
    const DecompLine& ln = t->out.lines.data[i];
    if ((u32)nv->c_tok >= ln.tok_count) return nullptr;
    *out = &t->out;
    return &t->out.toks.data[ln.first_tok + nv->c_tok];
}

static const char* var_key_of(const DecompOut* o, u32 var) {
    if ((u64)var * 2 + 1 >= o->var_keys.count) return nullptr;
    const u32 k = o->var_keys.data[var * 2];
    return k != NONE && k < o->pool.count ? o->pool.data + k : nullptr;
}

// First line of function block b: its C header, else the item line of its start.
static u32 entry_line(const CDoc* d, u32 b) {
    return is_c(d, b) ? 1 : line_for_rva(d, b, d->an->funcs[d->blocks[b].func].start);
}

bool clisting_command(Nav* nv, u8 cmd) {
    if (!nv || !nv->c_mode) return false;
    Session* s = ui_ses();
    CDoc* d = doc_for(s);
    if (!d) return cmd != CMD_LISTING_C;
    if (nv->c_block >= d->block_count) nv->c_block = 0;
    const Doc* doc = ui_doc();
    ClView* v = &s_views[doc && doc->active < MAX_LISTINGS ? doc->active : 0];
    const u32 page = nv->page ? nv->page : 20;
    const u32 cur = abs_line(d, nv->c_block, nv->c_line);
    const u32 al = asm_line(d, nv->c_block, nv->c_line);
    auto go_abs = [&](i64 line) {
        const u32 total = doc_lines(d);
        set_from_abs(d, line < 0 ? 0 : line >= total ? total - 1 : (u32)line, &nv->c_block, &nv->c_line);
        cursor_moved(nv, d, page + 2);
        nv->sel = {};
    };
    switch (cmd) {
        case CMD_UP: go_abs((i64)cur - 1); return true;
        case CMD_DOWN: go_abs((i64)cur + 1); return true;
        case CMD_PAGE_UP: go_abs((i64)cur - page); return true;
        case CMD_PAGE_DOWN: go_abs((i64)cur + page); return true;
        case CMD_HOME: go_abs(d->start[nv->c_block]); return true;
        case CMD_END: go_abs((i64)d->start[nv->c_block + 1] - 1); return true;
        case CMD_FIRST: go_abs(0); return true;
        case CMD_LAST: go_abs((i64)doc_lines(d) - 1); return true;
        case CMD_PREV_FUNC: {
            // The start of this function when the cursor is past it, else the previous function's.
            for (u32 b = nv->c_block + 1; b-- > 0;) {
                if (d->blocks[b].func == NONE) continue;
                const u32 at = d->start[b] + entry_line(d, b);
                if (at < cur) { go_abs(at); break; }
            }
            return true;
        }
        case CMD_NEXT_FUNC:
            for (u32 b = nv->c_block + 1; b < d->block_count; ++b)
                if (d->blocks[b].func != NONE) { go_abs(d->start[b] + entry_line(d, b)); break; }
            return true;
        case CMD_LEFT: case CMD_RIGHT: {
            const i32 dir = cmd == CMD_RIGHT ? 1 : -1;
            if (al != NONE) {
                const LsLineText* t = listing_format_line(d->ix, al);
                if (!t) return true;
                for (i32 k = nv->c_tok + dir; k >= 0 && k < (i32)t->tok_count; k += dir) {
                    if (!listing_tok_selectable(&t->toks[k])) continue;
                    nv->c_tok = k;
                    snprintf(v->hl, sizeof(v->hl), "%.*s", (int)t->toks[k].len, t->text + t->toks[k].start);
                    const LsLine* ln = listing_line(d->ix, al);
                    nv->token = ln && lk_is_item(ln->kind) ? k : -1;
                    break;
                }
                return true;
            }
            const ClText* t = text_of(d, d->blocks[nv->c_block].func);
            if (!t || nv->c_line < CL_HEAD || nv->c_line - CL_HEAD >= t->out.lines.count) return true;
            const DecompLine& ln = t->out.lines.data[nv->c_line - CL_HEAD];
            for (i32 k = nv->c_tok + dir; k >= 0 && k < (i32)ln.tok_count; k += dir) {
                const DcTok& tk = t->out.toks.data[ln.first_tok + k];
                if (tk.kind == DTK_SPACE || tk.kind == DTK_PUNCT || tk.kind == DTK_NEWLINE) continue;
                nv->c_tok = k;
                snprintf(v->hl, sizeof(v->hl), "%s", decomp_ui_token_text(s, &t->out, tk));
                break;
            }
            return true;
        }
        case CMD_SELECT_FUNC: {
            if (d->blocks[nv->c_block].func == NONE) { ui_status("The cursor is not in a function."); return true; }
            const u32 first = is_c(d, nv->c_block) ? 1 : 0;        // without the blank line above the header
            nv->sel = { { nv->c_block, first, 0 }, { nv->c_block, block_lines(d, nv->c_block) - 1, NONE }, true, false, nv->cursor, d->gen };
            for (u32 i = 0; i < 2; ++i) {
                v->sel_c[i] = is_c(d, nv->c_block);
                v->sel_rva[i] = line_rva(d, nv->c_block, i ? nv->sel.caret.line : first);
            }
            return true;
        }
        case CMD_COPY: {
            sel_check(&nv->sel, nv->cursor, d->gen);
            if (!sel_empty(&nv->sel)) { copy_selection(s, d, &nv->sel); return true; }
            u32 len;
            ui_copy_text(line_text(s, d, nv->c_block, nv->c_line, &len));
            return true;
        }
        default: break;
    }
    if (al != NONE) {
        // Assembly line: a token naming an address is followed here (header lines too); the rest are the
        // disassembly's commands on the cursor item (Nav.cursor / Nav.token).
        if (cmd == CMD_FOLLOW && nv->c_tok >= 0) {
            const LsLineText* t = listing_format_line(d->ix, al);
            const LsLine* ln = listing_line(d->ix, al);
            if (t && ln && (u32)nv->c_tok < t->tok_count) {
                const Rva ref = t->toks[nv->c_tok].ref;
                if (ref != RVA_NONE && !(ln->kind == LK_LABEL && ref == ln->rva)) { ui_navigate(ref); return true; }
            }
        }
        return false;
    }
    switch (cmd) {
        case CMD_FOLLOW: {
            const DecompOut* o = nullptr;
            const DcTok* tk = cursor_token(d, nv, &o);
            if (tk && decomp_ui_token_names_address(*tk)) ui_navigate(tk->ref);
            return true;
        }
        case CMD_RENAME: {
            const DecompOut* o = nullptr;
            const DcTok* tk = cursor_token(d, nv, &o);
            const Rva func = d->an->funcs[d->blocks[nv->c_block].func].start;
            if (tk && decomp_ui_token_names_address(*tk)) edit_ui_open_popup(EP_RENAME, tk->ref);
            else if (tk && (tk->kind == DTK_VAR || tk->kind == DTK_PARAM)) {
                const char* key = var_key_of(o, tk->ref);
                if (key) edit_ui_open_popup(EP_VAR, func, decomp_ui_token_text(s, o, *tk), key);
                else ui_status("This variable has no key (temporary): it can't be renamed.");
            } else edit_ui_open_popup(EP_RENAME, func);
            return true;
        }
        case CMD_COMMENT: case CMD_COMMENT_PRE:
            edit_ui_open_popup(EP_COMMENT_DECOMP, line_rva(d, nv->c_block, nv->c_line));
            return true;
        case CMD_INLINE_CALL: case CMD_INLINE_FUNC: {
            const DecompOut* o = nullptr;
            return decomp_inline_token(s, cursor_token(d, nv, &o), cmd == CMD_INLINE_FUNC);
        }
        default: return false;
    }
}

const char* clisting_state(const Nav* nv) {
    static char buf[240];
    Session* s = ui_ses();
    if (!nv || !nv->c_mode) return "cmode=0";
    const CDoc* d = nullptr;
    for (u32 i = 0; i < CL_DOCS && !d; ++i)
        if (s_docs[i].ses == s && s_docs[i].an == (s ? s->an : nullptr) && s_docs[i].block_count) d = &s_docs[i];
    if (!d) return "cmode=1 doc=-";
    if (nv->c_block >= d->block_count) return "cmode=1 block=-";
    u32 held = 0, failed = 0;
    for (u32 i = 0; i < CL_TEXTS; ++i) held += d->texts[i].func != NONE;
    for (u32 f = 0; f < d->count; ++f) failed += d->funcs[f].state == CLS_FAILED;
    u32 len;
    const char* text = line_text(s, d, nv->c_block, nv->c_line, &len);
    snprintf(buf, sizeof(buf), "cmode=1 block=%u line=%u asm=%d tok=%d hl=\"%s\" blocks=%u lines=%u held=%u failed=%u want=%u text=\"%s\"",
             nv->c_block, nv->c_line, !is_c(d, nv->c_block), nv->c_tok, s_views[0].hl, d->block_count, doc_lines(d), held, failed,
             s_last_want, text);
    return buf;
}

void clisting_shutdown() {
    for (u32 i = 0; i < CL_DOCS; ++i) doc_free(&s_docs[i]);
    vec_free(&s_line);
}
