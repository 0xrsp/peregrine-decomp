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
};
}  // namespace

static CDoc s_docs[CL_DOCS];
static u32 s_doc_stamp[CL_DOCS], s_doc_clock, s_gen;
static u32 s_last_want;                 // dev: functions asked for in the last frame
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

// The line of C block b holding `rva` (the narrowest statement range), else its signature line.
static u32 line_in_c(const CDoc* d, u32 b, Rva rva) {
    const u32 f = d->blocks[b].func;
    const ClText* t = text_of(d, f);
    if (!t || rva == d->an->funcs[f].start) return CL_HEAD;
    u32 best = CL_HEAD, best_size = 0xFFFFFFFFu;
    for (u32 i = 0; i < t->out.lines.count; ++i) {
        const DecompLine& ln = t->out.lines.data[i];
        if (ln.lo == RVA_NONE || rva < ln.lo || rva >= ln.hi || ln.hi - ln.lo >= best_size) continue;
        best = CL_HEAD + i;
        best_size = ln.hi - ln.lo;
    }
    return best;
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

// ---- drawing ------------------------------------------------------------------------------------------------

static void line_text(const Session* s, const CDoc* d, u32 b, u32 l, char* out, u32 cap) {
    out[0] = 0;
    const u32 al = asm_line(d, b, l);
    if (al != NONE) {
        if (const LsLineText* t = listing_format_line(d->ix, al)) snprintf(out, cap, "%.*s", (int)t->len, t->text);
        return;
    }
    if (l == 0) return;
    const u32 f = d->blocks[b].func;
    char name[256];
    if (l == 1) {
        snprintf(out, cap, "// ---- %s  %llX ----", db_func_name(&s->db, d->an, f, name, sizeof(name)),
                 (unsigned long long)ui_va(d->an->funcs[f].start));
        return;
    }
    const ClText* t = text_of(d, f);
    const u32 i = l - CL_HEAD;
    if (!t || i >= t->out.lines.count) return;
    const DecompLine& ln = t->out.lines.data[i];
    u32 n = 0;
    for (u32 k = ln.first_tok; k < ln.first_tok + ln.tok_count && k < t->out.toks.count && n + 1 < cap; ++k) {
        const DcTok& tk = t->out.toks.data[k];
        if (tk.kind == DTK_NEWLINE) break;
        n += (u32)snprintf(out + n, cap - n, "%s", decomp_ui_token_text(s, &t->out, tk));
    }
}

// Is `l` the first line of C block b whose comment address is `rva` (a comment shows once)?
static bool first_with_rva(const CDoc* d, u32 b, u32 l, Rva rva) {
    for (u32 k = l > 256 + CL_HEAD ? l - 256 : CL_HEAD; k < l; ++k)
        if (line_rva(d, b, k) == rva) return false;
    return true;
}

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
    const bool hovered = ImGui::IsItemHovered();
    const bool rclicked = ImGui::IsItemClicked(ImGuiMouseButton_Right);
    const bool clicked = ImGui::IsItemClicked(ImGuiMouseButton_Left) || rclicked;
    const bool dclicked = hovered && ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left);
    ImDrawList* dl = ImGui::GetWindowDrawList();
    dl->PushClipRect(p0, ImVec2(p0.x + text_w, p0.y + avail.y), true);
    const ImVec2 mouse = io.MousePos;
    const u32 rows = visible + 1;
    u32 want[24];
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
        const ClFunc& cf = d->funcs[fn];
        const bool current = cf.state != CLS_NONE && cf.key == key && (cf.state == CLS_FAILED || cf.text);
        if (current || nwant == ARRAY_COUNT(want)) return;
        for (u32 i = 0; i < nwant; ++i)
            if (want[i] == fn) return;
        want[nwant++] = fn;
    };
    for (u32 r = 0; r < rows && b < d->block_count; ++r) {
        const f32 y = p0.y + r * lh;
        const bool at_cursor = b == nv->c_block && l == nv->c_line;
        if (at_cursor) dl->AddRectFilled(ImVec2(p0.x, y), ImVec2(p0.x + text_w, y + lh), g_syn.cursor_bg);
        const bool row_hovered = hovered && mouse.y >= y && mouse.y < y + lh;
        if (row_hovered) { hit_b = b; hit_l = l; }
        f32 x = p0.x + cw - nv->c_scroll_x;
        const ClBlock& blk = d->blocks[b];
        if (blk.func != NONE) want_func(blk.func);
        if (!is_c(d, b)) {
            // Assembly: the disassembly's own line (its address column lines up with the C gutter).
            const u32 al = blk.first + l;
            const LsLine* ln = listing_line(ix, al);
            if (ln) widen(ln->rva, ln->rva + (ln->size ? ln->size : 1));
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
                line_text(s, d, b, 1, buf, sizeof(buf));
                dl->AddText(ImVec2(x, y + 1), g_syn.comment, buf);
                if (const char* c = db_comment_at(&s->db, fstart, CMT_DECOMP)) {
                    x += (strlen(buf) + 2) * cw;
                    snprintf(buf, sizeof(buf), "// %s", c);
                    dl->AddText(ImVec2(x, y + 1), g_syn.comment, buf);
                }
            } else if (l >= CL_HEAD && l - CL_HEAD < t->out.lines.count) {
                const DecompLine& ln = t->out.lines.data[l - CL_HEAD];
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
                if (ln.lo != RVA_NONE && ln.lo != fstart && first_with_rva(d, b, l, ln.lo))
                    if (const char* c = db_comment_at(&s->db, ln.lo, CMT_DECOMP)) {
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

    if (clicked && hit_b != NONE) {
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
    if (dclicked && hit_b != NONE) {
        Rva target = hit_ref;
        const u32 al = asm_line(d, hit_b, hit_l);
        const LsLine* ln = al != NONE ? listing_line(ix, al) : nullptr;
        if (target == RVA_NONE && ln && ln->kind == LK_INSN) {
            const u32 in = an_insn_at(d->an, ln->rva);
            if (in != NONE) target = d->an->insns[in].target;
        }
        if (target != RVA_NONE) ui_navigate(target);
    } else if (hovered && hit_ref != RVA_NONE && ImGui::IsItemHovered(ImGuiHoveredFlags_DelayNormal)) {
        listing_preview_tooltip(hit_ref);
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
        case CMD_COPY: {
            char text[1024];
            line_text(s, d, nv->c_block, nv->c_line, text, sizeof(text));
            ui_copy_text(text);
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
    char text[160];
    line_text(s, d, nv->c_block, nv->c_line, text, sizeof(text));
    snprintf(buf, sizeof(buf), "cmode=1 block=%u line=%u asm=%d tok=%d hl=\"%s\" blocks=%u lines=%u held=%u failed=%u want=%u text=\"%s\"",
             nv->c_block, nv->c_line, !is_c(d, nv->c_block), nv->c_tok, s_views[0].hl, d->block_count, doc_lines(d), held, failed,
             s_last_want, text);
    return buf;
}

void clisting_shutdown() {
    for (u32 i = 0; i < CL_DOCS; ++i) doc_free(&s_docs[i]);
}
