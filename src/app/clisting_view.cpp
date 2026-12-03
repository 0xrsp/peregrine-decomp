// Listing C mode (Ctrl+F5 / the toolbar toggle): the disassembly listing with every function shown as C once it is
// decompiled. The document is the listing cut into blocks: one per function (its header lines up to the next function
// or its end) and the runs between functions (padding, data). A function block shows its disassembly until its C
// output arrives in the shared decompile pool (app/decomp_pool.h), then a header line and the C text; a failed
// decompile stays assembly. Positions are (block, line in it); when a block switches between assembly and C, or the
// listing is recounted (edits), positions are remapped through their addresses. Lines map to addresses through
// DecompOut.lines (lo / hi) for C and LsLine.rva for assembly: the listing cursor (Nav.cursor) follows the C cursor,
// and go to / back / forward / xrefs move the C cursor to the line holding the address. Edits on assembly lines
// (rename, comment, patch, ...) are the disassembly's own commands.
#include "app/crecompile_ui.h"
#include "app/decomp_pool.h"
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
constexpr u32 CL_DOCS = 4;              // sessions with a C document
constexpr u32 NEAR_SCREENS = 3;         // scroll screens above and below to pre-decompile at max speed

struct ClFunc {
    u32 body;                           // C lines when shown_c != 0
    u32 block;                          // its block, NONE when it has no listing lines of its own
    u8 shown_c;                         // 1 when this function's block currently displays C
};

struct ClBlock {
    u32 first, count;                   // listing lines
    u32 func;                           // NONE: between functions (always assembly)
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
    u32 pool_gen;                       // decomp_pool_out_gen last synced
    u32 pool_seq;                       // decomp_pool_out_events index last synced
    bool dirty;                         // `start` is out of date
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
static u32 s_last_want;                 // dev: un-decompiled visible/near functions hinted in the last frame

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

namespace {
struct ClDetached {
    ClFunc* funcs;
    ClBlock* blocks;
    u32* start;
};
}  // namespace

static void doc_free(CDoc* d) {
    free(d->funcs);
    free(d->blocks);
    free(d->start);
    memset(d, 0, sizeof(*d));
}

void* clisting_detach(const Analysis* a) {
    if (!a) return nullptr;
    ClDetached* out = nullptr;
    for (u32 i = 0; i < CL_DOCS; ++i) {
        if (s_docs[i].an != a) continue;
        if (!out && (s_docs[i].funcs || s_docs[i].blocks || s_docs[i].start)) {
            out = (ClDetached*)malloc(sizeof(ClDetached));
            if (out) {
                out->funcs = s_docs[i].funcs;
                out->blocks = s_docs[i].blocks;
                out->start = s_docs[i].start;
                memset(&s_docs[i], 0, sizeof(s_docs[i]));
                continue;
            }
        }
        doc_free(&s_docs[i]);
    }
    if (s_goto.an == a) s_goto.an = nullptr;
    return out;
}

void clisting_free_detached(void* detached) {
    ClDetached* d = (ClDetached*)detached;
    if (!d) return;
    free(d->funcs);
    free(d->blocks);
    free(d->start);
    free(d);
}

void clisting_before_free(const Analysis* a) {
    clisting_free_detached(clisting_detach(a));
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
        LsFuncLines fl;
        if (!listing_func_lines(ix, f, &fl) || fl.item < pos) continue;     // not an item start (inside data / another item)
        const u32 hs = fl.head < pos ? pos : fl.head, el = fl.end;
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
    return f != NONE && d->funcs[f].shown_c != 0;
}

static u32 block_lines(const CDoc* d, u32 b) { return is_c(d, b) ? CL_HEAD + d->funcs[d->blocks[b].func].body : d->blocks[b].count; }

static void sync_func(CDoc* d, u32 f) {
    const DecompOut* o = decomp_pool_peek_out(d->ses, f);
    ClFunc& cf = d->funcs[f];
    const u8 shown = o != nullptr ? 1u : 0u;
    const u32 body = o ? (o->lines.count ? o->lines.count : 1u) : 0u;
    if (cf.shown_c != shown || cf.body != body) {
        cf.shown_c = shown;
        cf.body = body;
        d->dirty = true;
    }
}

static void sync_doc(CDoc* d) {
    const u32 gen = decomp_pool_out_gen(d->ses);
    u32 nev = 0;
    const u32* ev = decomp_pool_out_events(d->ses, &nev);
    if (d->pool_gen != gen || d->pool_seq > nev) {
        for (u32 f = 0; f < d->count; ++f) sync_func(d, f);
        d->pool_gen = gen;
        d->pool_seq = nev;
    } else if (d->pool_seq < nev) {
        for (u32 i = d->pool_seq; i < nev; ++i)
            if (ev[i] < d->count) sync_func(d, ev[i]);
        d->pool_seq = nev;
    }
}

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
    sync_doc(d);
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

static const DecompOut* out_of(const CDoc* d, u32 f) {
    return d->funcs[f].shown_c ? decomp_pool_peek_out(d->ses, f) : nullptr;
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
    const DecompOut* o = out_of(d, k.func);
    const u32 i = l - CL_HEAD;
    if (o && i < o->lines.count && o->lines.data[i].lo != RVA_NONE) return o->lines.data[i].lo;
    return start;
}

// The line of C block b holding `rva`, else its signature line.
static u32 line_in_c(const CDoc* d, u32 b, Rva rva) {
    const u32 f = d->blocks[b].func;
    const DecompOut* o = out_of(d, f);
    if (!o || rva == d->an->funcs[f].start) return CL_HEAD;
    const u32 i = decomp_line_for_rva(d->an, f, o, rva);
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
    nv->sel.cursor = nv->cursor;        // clicks keep the selection; keys drop it (go_abs)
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
    const DecompOut* o = out_of(d, d->blocks[b].func);
    if (!o || l < CL_HEAD || l - CL_HEAD >= o->lines.count) return nullptr;
    const Rva lo = o->lines.data[l - CL_HEAD].lo;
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
        const DecompOut* o = out_of(d, f);
        char name[256];
        if (l == 1) {
            buf_printf(&s_line, "// ---- %s  %llX ----", db_func_name(&s->db, d->an, f, name, sizeof(name)),
                       (unsigned long long)ui_va(d->an->funcs[f].start));
        } else if (o && l - CL_HEAD < o->lines.count) {
            const DecompLine& ln = o->lines.data[l - CL_HEAD];
            for (u32 k = ln.first_tok; k < ln.first_tok + ln.tok_count && k < o->toks.count; ++k) {
                const DcTok& tk = o->toks.data[k];
                if (tk.kind == DTK_NEWLINE) break;
                const char* text = decomp_ui_token_text(s, o, tk);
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

// The C of the function holding `rva` as a tooltip: from its signature, or around the statement at `rva`. A function
// that isn't decompiled yet is hinted at immediate priority in the shared pool.
bool clisting_preview(Rva rva) {
    Session* s = ui_ses();
    if (!s || !s->an) return false;
    const u32 f = an_func_containing(s->an, rva);
    if (f == NONE || f >= s->an->func_count) return false;
    decomp_pool_hint(s, f, DCPRIO_IMMEDIATE);
    const DecompOut* o = decomp_pool_get_out(s, f);
    if (!o && decomp_pool_func_state(s, f) == DPS_FAILED) return false;
    const Rva start = s->an->funcs[f].start;
    char name[256];
    const char* nm = db_func_name(&s->db, s->an, f, name, sizeof(name));
    snprintf(g_ui.hover, sizeof(g_ui.hover), "%.100s @ %llX (C%s)", nm, (unsigned long long)ui_va(rva), o ? "" : " pending");
    ImGui::BeginTooltip();
    ImGui::PushFont(ui_mono(), 0.0f);
    if (!o) {
        ImGui::TextDisabled("%s: decompiling...", nm);
        ImGui::PopFont();
        ImGui::EndTooltip();
        return true;
    }
    constexpr u32 PREVIEW_LINES = 20, PREVIEW_COLS = 110, LEAD = 4;
    const u32 total = o->lines.count;
    const u32 at = rva != start ? decomp_line_for_rva(s->an, f, o, rva) : NONE;
    const u32 first = at != NONE && at > LEAD ? at - LEAD : 0;
    const u32 rows = total - first < PREVIEW_LINES ? total - first : PREVIEW_LINES;
    const bool more = first + rows < total;
    const f32 cw = ImGui::CalcTextSize("0").x, lh = floorf(ImGui::GetFontSize() * 1.25f + 0.5f);
    u32 cols = 20;
    auto each_tok = [&](u32 line, auto fn) {
        const DecompLine& ln = o->lines.data[line];
        for (u32 i = ln.first_tok; i < ln.first_tok + ln.tok_count && i < o->toks.count; ++i) {
            const DcTok& tk = o->toks.data[i];
            if (tk.kind == DTK_NEWLINE) break;
            fn(tk, decomp_ui_token_text(s, o, tk));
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
    if (b == NONE || decomp_pool_func_state(s, s_goto.func) == DPS_FAILED) { s_goto.an = nullptr; return; }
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
    ListingIndex* ix = d->ix;

    ImGui::SameLine();                      // on the toolbar row: the decompiler's output options
    decomp_options_button();
    const u32 cur_func = nv->c_block < d->block_count && is_c(d, nv->c_block)
                             ? d->blocks[nv->c_block].func
                             : an_func_containing(d->an, nv->cursor);
    if (cur_func != NONE) {
        ImGui::SameLine();
        if (theme_tool_button("Edit function")) crecompile_ui_open(cur_func);
    }
    find_ui_draw(nv, inst);
    if (!nv->c_mode) return;                // it went to a match in the disassembly
    ImGui::PushFont(ui_mono(), 0.0f);
    const f32 sc = theme_scale();
    const f32 cw = ImGui::CalcTextSize("0").x, lh = floorf(ImGui::GetFontSize() * 1.25f + 0.5f);
    const f32 ov_w = floorf(18.0f * sc), gap = floorf(4.0f * sc);
    const ImVec2 p0 = ImGui::GetCursorScreenPos();
    const ImVec2 avail = ImGui::GetContentRegionAvail();
    const f32 text_w = avail.x - ov_w - gap;        // the overview bar is the scrollbar, as in the disassembly
    if (text_w < 20.0f || avail.y < lh) { ImGui::PopFont(); return; }
    const f32 sb_h = ImGui::GetStyle().ScrollbarSize;
    const f32 sb_total = sb_h + gap;
    const bool fits_hbar = avail.y >= lh + sb_total;
    const u32 full_visible = (u32)(avail.y / lh) ? (u32)(avail.y / lh) : 1;
    const u32 hbar_visible = fits_hbar && (u32)((avail.y - sb_total) / lh) ? (u32)((avail.y - sb_total) / lh) : 1;
    if (nv->c_block >= d->block_count) nv->c_block = 0;
    if (nv->c_top_block >= d->block_count) nv->c_top_block = 0;

    // Follow the listing cursor when something else moved it; else keep positions valid across layout changes.
    const bool want_scroll = nv->scroll != SCROLL_NONE;
    if (nv->cursor != nv->c_synced) follow_cursor(nv, d, full_visible);
    else remap(nv, v, d, full_visible);
    remap_selection(nv, v, d);
    apply_goto(s, nv, d, full_visible);
    if (want_scroll) {       // the disassembly asked for its cursor to be visible: same here
        const u32 cur = abs_line(d, nv->c_block, nv->c_line), top = abs_line(d, nv->c_top_block, nv->c_top_line);
        if (cur < top || cur >= top + full_visible) {
            const u32 lead = full_visible / 4 > 1 ? full_visible / 4 : 1;
            set_from_abs(d, cur > lead ? cur - lead : 0, &nv->c_top_block, &nv->c_top_line);
        }
        nv->scroll = SCROLL_NONE;
    }

    // Wheel (whole lines); the overview bar scrolls after the lines are drawn.
    ImGuiIO& io = ImGui::GetIO();
    const u32 total = doc_lines(d);
    const u32 max_top_lo = total > hbar_visible ? total - hbar_visible + 1 : 0;
    u32 top = abs_line(d, nv->c_top_block, nv->c_top_line);
    if (ImGui::IsWindowHovered() && !io.KeyCtrl) {
        if (!io.KeyShift && io.MouseWheel != 0.0f) {
            const i64 t = (i64)top - (i64)(io.MouseWheel * 3.0f);
            top = t < 0 ? 0 : (u32)t;
        }
        const f32 wx = io.KeyShift ? io.MouseWheel : io.MouseWheelH;
        if (wx != 0.0f) nv->c_scroll_x -= wx * cw * 8.0f;
    }
    if (const i32 by = sel_autoscroll(&nv->sel, p0.y, p0.y + avail.y, lh)) {
        const i64 t = (i64)top + by;
        top = t < 0 ? 0 : (u32)t;
    }
    if (top > max_top_lo) top = max_top_lo;
    set_from_abs(d, top, &nv->c_top_block, &nv->c_top_line);

    // Widest line across the full viewport span so horizontal overflow is known before drawing (no bottom-line flicker).
    auto measure_max_cols = [&]() -> u32 {
        u32 max_cols = 0;
        u32 mb = nv->c_top_block, ml = nv->c_top_line;
        const u32 addr_w = ix->addr_digits + 2;
        for (u32 r = 0; r <= full_visible && mb < d->block_count; ++r) {
            const ClBlock& blk = d->blocks[mb];
            u32 cols = 0;
            if (!is_c(d, mb)) {
                const u32 al = blk.first + ml;
                const LsLine* ln = listing_line(ix, al);
                if (ln && ln->kind != LK_RULE)
                    if (const LsLineText* t = listing_format_line(ix, al)) cols = t->len;
            } else if (ml) {
                const DecompOut* o = out_of(d, blk.func);
                if (o) {
                    if (ml == 1) {
                        u32 len;
                        line_text(s, d, mb, 1, &len);
                        cols = addr_w + len;
                    } else if (ml >= CL_HEAD && ml - CL_HEAD < o->lines.count) {
                        const DecompLine& ln = o->lines.data[ml - CL_HEAD];
                        u32 len = 0;
                        for (u32 i = ln.first_tok; i < ln.first_tok + ln.tok_count && i < o->toks.count; ++i) {
                            const DcTok& tk = o->toks.data[i];
                            if (tk.kind == DTK_NEWLINE) break;
                            len += (u32)strlen(decomp_ui_token_text(s, o, tk));
                        }
                        if (const char* c = line_comment(s, d, mb, ml)) len += 5 + (u32)strlen(c);
                        cols = addr_w + len;
                    }
                }
            }
            if (cols > max_cols) max_cols = cols;
            if (++ml >= block_lines(d, mb)) { ++mb; ml = 0; }
        }
        return max_cols;
    };
    u32 max_cols = measure_max_cols();
    f32 content_w = max_cols ? (f32)(max_cols + 2) * cw : 0.0f;
    const bool has_hbar = fits_hbar && (ImS64)ceilf(content_w) > (ImS64)floorf(text_w);
    const f32 text_h = has_hbar ? avail.y - sb_total : avail.y;
    const u32 visible = (u32)(text_h / lh) ? (u32)(text_h / lh) : 1;
    nv->page = visible > 2 ? visible - 2 : 1;
    const u32 max_top = total > visible ? total - visible + 1 : 0;
    u32 adj_top = top;
    if (want_scroll) {
        const u32 cur = abs_line(d, nv->c_block, nv->c_line);
        if (cur >= adj_top + visible) adj_top = cur - visible + 1;
    }
    if (adj_top > max_top) adj_top = max_top;
    if (adj_top != top) {
        top = adj_top;
        set_from_abs(d, top, &nv->c_top_block, &nv->c_top_line);
        max_cols = measure_max_cols();
        content_w = max_cols ? (f32)(max_cols + 2) * cw : 0.0f;
    }
    listing_hscrollbar(p0.x, p0.y + text_h + gap, p0.x + text_w, p0.y + avail.y, text_w, content_w, &nv->c_scroll_x, has_hbar);

    // Lines.
    ImGui::SetCursorScreenPos(p0);
    ImGui::InvisibleButton("##clines", ImVec2(text_w, text_h), ImGuiButtonFlags_MouseButtonLeft | ImGuiButtonFlags_MouseButtonRight);
    const bool hovered = ImGui::IsItemHovered(), held = ImGui::IsItemActive() && ImGui::IsMouseDown(ImGuiMouseButton_Left);
    const bool rclicked = ImGui::IsItemClicked(ImGuiMouseButton_Right);
    const bool clicked = ImGui::IsItemClicked(ImGuiMouseButton_Left) || rclicked;
    const bool dclicked = hovered && ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left);
    ImDrawList* dl = ImGui::GetWindowDrawList();
    dl->PushClipRect(p0, ImVec2(p0.x + text_w, p0.y + text_h), true);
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
    u32 nwant = 0;
    u32 b = nv->c_top_block, l = nv->c_top_line;
    const u32 top_b = b;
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
    auto hint_func = [&](u32 fn, u8 prio) {
        decomp_pool_hint(s, fn, prio);
        u32 okey = 0;
        const DecompOut* o = decomp_pool_peek_out(s, fn, &okey);
        if ((!o || okey != key) && decomp_pool_func_state(s, fn) != DPS_FAILED) ++nwant;
    };
    u32 last_vis_fn = NONE;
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
        if (blk.func != NONE && blk.func != last_vis_fn) {
            hint_func(blk.func, DCPRIO_VISIBLE);
            last_vis_fn = blk.func;
        }
        if (!is_c(d, b)) {
            // Assembly: the disassembly's own line (its address column lines up with the C gutter).
            const u32 al = blk.first + l;
            const LsLine* ln = listing_line(ix, al);
            if (ln) widen(ln->rva, ln->rva + (ln->size ? ln->size : 1));
            if (ln && ln->kind != LK_RULE)
                if (const LsLineText* mt = listing_format_line(ix, al))
                    find_ui_mark(dl, inst, mt->text, mt->len, x, y, cw, lh, find_ui_is_current(inst, NONE, al, ln->rva, ln->kind));
            const LsLineText* t = ln ? listing_draw_asm_line(ix, al, x, y, p0.x + text_w, &asm_hl, at_cursor ? nv->c_tok : -1) : nullptr;
            if (t) {
                const f32 col = (mouse.x - x) / cw;
                for (u32 k = 0; k < t->tok_count; ++k) {
                    const LsTok& tk = t->toks[k];
                    if (tk.ref != RVA_NONE && !(ln->kind == LK_LABEL && tk.ref == ln->rva))
                        decomp_pool_hint_rva(s, tk.ref, DCPRIO_CLICKABLE);
                    if (!row_hovered || col < tk.start || col >= tk.start + tk.len || !listing_tok_selectable(&tk)) continue;
                    hit_tok = (i32)k;
                    hit_ref = ln->kind == LK_LABEL && tk.ref == ln->rva ? RVA_NONE : tk.ref;   // a label previews itself: skip
                    snprintf(hit_text, sizeof(hit_text), "%.*s", (int)tk.len, t->text + tk.start);
                }
            }
        } else {
            const u32 fn = blk.func;
            const Rva fstart = d->an->funcs[fn].start;
            const DecompOut* o = decomp_pool_get_out(s, fn);
            if (o) {
                // Address gutter, like the disassembly: the statement's first instruction (the function start on its header).
                Rva ar = RVA_NONE;
                if (l == 1) ar = fstart;
                else if (l >= CL_HEAD && l - CL_HEAD < o->lines.count) ar = o->lines.data[l - CL_HEAD].lo;
                if (ar != RVA_NONE) {
                    snprintf(buf, sizeof(buf), "%0*llX", (int)addr_digits, (unsigned long long)ui_va(ar));
                    dl->AddText(ImVec2(x, y + 1), g_syn.dim, buf);
                }
                x += (addr_digits + 2) * cw;
                if (l < CL_HEAD) widen(fstart, fstart + 1);
                else if (ar != RVA_NONE) widen(ar, o->lines.data[l - CL_HEAD].hi);
                if (l == 1) {
                    u32 len;
                    dl->AddText(ImVec2(x, y + 1), g_syn.comment, line_text(s, d, b, 1, &len));
                } else if (l >= CL_HEAD && l - CL_HEAD < o->lines.count) {
                    const DecompLine& ln = o->lines.data[l - CL_HEAD];
                    if (find_ui_marks(inst)) {
                        u32 len;
                        const char* lt = line_text(s, d, b, l, &len);
                        find_ui_mark(dl, inst, lt, len, x, y, cw, lh, at_cursor && find_ui_is_current(inst, fn, l - CL_HEAD, ar, 0));
                    }
                    i32 k = 0;
                    for (u32 i = ln.first_tok; i < ln.first_tok + ln.tok_count && i < o->toks.count; ++i, ++k) {
                        const DcTok& tk = o->toks.data[i];
                        if (tk.kind == DTK_NEWLINE) break;
                        if (decomp_ui_token_names_address(tk)) decomp_pool_hint_rva(s, tk.ref, DCPRIO_CLICKABLE);
                        const char* text = decomp_ui_token_text(s, o, tk);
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
        }
        if (++l >= block_lines(d, b)) { ++b; l = 0; }
    }
    // Pre-decompile functions within +/- NEAR_SCREENS scroll screens (alternating down and up from the viewport).
    const u32 margin = visible * NEAR_SCREENS;
    u32 dn = b, up = top_b, dn_lines = 0, up_lines = 0, dn_funcs = 0, up_funcs = 0, near_total = 0;
    while (near_total < 128 && ((dn < d->block_count && (dn_lines < margin || dn_funcs < 2)) ||
                                (up > 0 && (up_lines < margin || up_funcs < 2)))) {
        if (dn < d->block_count && (dn_lines < margin || dn_funcs < 2)) {
            if (d->blocks[dn].func != NONE) {
                hint_func(d->blocks[dn].func, DCPRIO_NEAR);
                ++dn_funcs;
                ++near_total;
            }
            dn_lines += block_lines(d, dn);
            ++dn;
        }
        if (up > 0 && (up_lines < margin || up_funcs < 2) && near_total < 128) {
            --up;
            if (d->blocks[up].func != NONE) {
                hint_func(d->blocks[up].func, DCPRIO_NEAR);
                ++up_funcs;
                ++near_total;
            }
            up_lines += block_lines(d, up);
        }
    }
    dl->PopClipRect();
    s_last_want = nwant;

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
        listing_context_menu(nv->cursor, nv->c_block < d->block_count && is_c(d, nv->c_block));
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
    const DecompOut* o = out_of(d, d->blocks[nv->c_block].func);
    if (!o) return nullptr;
    const u32 i = nv->c_line - CL_HEAD;
    if (i >= o->lines.count) return nullptr;
    const DecompLine& ln = o->lines.data[i];
    if ((u32)nv->c_tok >= ln.tok_count) return nullptr;
    *out = o;
    return &o->toks.data[ln.first_tok + nv->c_tok];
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
            const DecompOut* o = out_of(d, d->blocks[nv->c_block].func);
            if (!o || nv->c_line < CL_HEAD || nv->c_line - CL_HEAD >= o->lines.count) return true;
            const DecompLine& ln = o->lines.data[nv->c_line - CL_HEAD];
            for (i32 k = nv->c_tok + dir; k >= 0 && k < (i32)ln.tok_count; k += dir) {
                const DcTok& tk = o->toks.data[ln.first_tok + k];
                if (tk.kind == DTK_SPACE || tk.kind == DTK_PUNCT || tk.kind == DTK_NEWLINE) continue;
                nv->c_tok = k;
                snprintf(v->hl, sizeof(v->hl), "%s", decomp_ui_token_text(s, o, tk));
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
    u32 held = 0;
    for (u32 f = 0; f < d->count; ++f) held += d->funcs[f].shown_c != 0;
    const u32 failed = decomp_pool_status(s).failed;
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
