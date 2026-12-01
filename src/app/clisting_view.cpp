// Listing C mode (Ctrl+F5 / the toolbar toggle): the whole program as one continuous C document, every function in
// address order with a header line, decompiled lazily on the Decompiler panel's worker (decomp_ui_request) as it
// scrolls into view. Until a function's text arrives it shows placeholder lines (an estimate from its instruction
// count); positions are (function, line in it), so replacing an estimate never moves what is on screen. Texts are kept
// for the CL_TEXTS most recently used functions per session; an evicted function keeps its line count and comes back
// the same height. Lines map to addresses through DecompOut.lines (lo / hi): the listing cursor (Nav.cursor) follows
// the C cursor, and go to / back / forward / xrefs move the C cursor to the statement holding the address.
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
constexpr u32 CL_HEAD = 2;              // lines before a function's text: a blank line, "// ---- name ----"
constexpr u32 CL_TEXTS = 384;           // decompiled functions kept per session
constexpr u32 CL_DOCS = 4;              // sessions with a C document
constexpr f64 CL_RETRY = 3.0;           // seconds before an unanswered request is sent again

enum ClState : u8 { CLS_ESTIMATE, CLS_DONE, CLS_FAILED };

struct ClFunc {
    u32 body;                           // body lines: real (DONE / FAILED) or estimated
    u32 key;                            // decomp_ui_key the text was made with
    u8 state;                           // ClState
    u16 text;                           // ClText index + 1, 0 = not held
    f64 requested;                      // timer_now() of the last request, 0 = none
};

struct ClText {
    u32 func;                           // NONE = free
    u32 stamp;
    DecompOut out;
};

struct CDoc {
    const Session* ses;
    const Analysis* an;
    ClFunc* funcs;
    u32* start;                         // first document line of function i (count + 1 entries)
    u32 count;
    bool dirty;                         // `start` is out of date
    ClText texts[CL_TEXTS];
    u32 stamp, used;
};

struct ClView {                         // per listing instance
    char hl[64];                        // highlighted token text
    Rva pending;                        // cursor address placed before its function's text arrived (RVA_NONE: none)
};
}  // namespace

static CDoc s_docs[CL_DOCS];
static u32 s_doc_stamp[CL_DOCS], s_doc_clock;
static ClView s_views[MAX_LISTINGS] = {};

// ---- document ---------------------------------------------------------------------------------------------

static void doc_free(CDoc* d) {
    for (u32 i = 0; i < CL_TEXTS; ++i)
        if (d->texts[i].func != NONE) decomp_out_free(&d->texts[i].out);
    free(d->funcs);
    free(d->start);
    memset(d, 0, sizeof(*d));
}

static u32 estimate(const Analysis* a, u32 f) {
    const u32 n = 3 + a->funcs[f].insn_count / 3;
    return n > 4000 ? 4000 : n;
}

// The session's document for its current analysis (built from estimates on first use).
static CDoc* doc_for(Session* s) {
    if (!s || !s->an) return nullptr;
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
        d->start = (u32*)calloc((size_t)a->func_count + 1, sizeof(u32));
        if (!d->funcs || !d->start) { doc_free(d); return nullptr; }
        for (u32 i = 0; i < CL_TEXTS; ++i) d->texts[i].func = NONE;
        for (u32 f = 0; f < a->func_count; ++f) d->funcs[f].body = estimate(a, f);
        d->ses = s;
        d->an = a;
        d->count = a->func_count;
        d->dirty = true;
    }
    s_doc_stamp[d - s_docs] = ++s_doc_clock;
    if (d->dirty) {
        u32 line = 0;
        for (u32 f = 0; f < d->count; ++f) {
            d->start[f] = line;
            line += CL_HEAD + d->funcs[f].body;
        }
        d->start[d->count] = line;
        d->dirty = false;
    }
    return d;
}

static u32 doc_lines(const CDoc* d) { return d->start[d->count]; }
static u32 func_lines(const CDoc* d, u32 f) { return CL_HEAD + d->funcs[f].body; }

// Function holding document line `line` (binary search over `start`).
static u32 func_of_line(const CDoc* d, u32 line) {
    u32 lo = 0, hi = d->count;
    while (lo + 1 < hi) {
        const u32 mid = (lo + hi) / 2;
        if (d->start[mid] <= line) lo = mid;
        else hi = mid;
    }
    return lo;
}

static const ClText* text_of(const CDoc* d, u32 f) {
    const u16 t = d->funcs[f].text;
    return t ? &d->texts[t - 1] : nullptr;
}

// A finished decompile from the worker: kept in the least recently used slot, the line count corrected.
static void take_done(void* user, const Analysis* an, u32 func, u32 key, bool ok, DecompOut* out) {
    (void)user;
    CDoc* d = nullptr;
    for (u32 i = 0; i < CL_DOCS && !d; ++i)
        if (s_docs[i].an == an && s_docs[i].ses) d = &s_docs[i];
    if (!d || func >= d->count) return;
    ClFunc& cf = d->funcs[func];
    const u32 before = cf.body;
    cf.key = key;
    cf.requested = 0.0;
    if (!ok) {
        cf.state = CLS_FAILED;
        cf.body = 1;
    } else {
        u32 slot = cf.text ? cf.text - 1u : NONE;
        if (slot == NONE) {
            slot = 0;
            for (u32 i = 0; i < CL_TEXTS; ++i) {
                if (d->texts[i].func == NONE) { slot = i; break; }
                if (d->texts[i].stamp < d->texts[slot].stamp) slot = i;
            }
            if (d->texts[slot].func != NONE) d->funcs[d->texts[slot].func].text = 0;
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
    if (cf.body != before) d->dirty = true;
}

// ---- positions ------------------------------------------------------------------------------------------------

// The address a line stands for: the statement's lowest instruction, else the function start.
static Rva line_rva(const CDoc* d, u32 f, u32 l) {
    const Rva start = d->an->funcs[f].start;
    if (l < CL_HEAD) return start;
    const ClText* t = text_of(d, f);
    const u32 b = l - CL_HEAD;
    if (t && b < t->out.lines.count && t->out.lines.data[b].lo != RVA_NONE) return t->out.lines.data[b].lo;
    return start;
}

// The line of function f holding `rva` (the narrowest statement range), else its header line.
static u32 line_in_func(const CDoc* d, u32 f, Rva rva) {
    const ClText* t = text_of(d, f);
    if (!t || rva == d->an->funcs[f].start) return t ? CL_HEAD : 1;
    u32 best = 1, best_size = 0xFFFFFFFFu;
    for (u32 b = 0; b < t->out.lines.count; ++b) {
        const DecompLine& ln = t->out.lines.data[b];
        if (ln.lo == RVA_NONE || rva < ln.lo || rva >= ln.hi || ln.hi - ln.lo >= best_size) continue;
        best = CL_HEAD + b;
        best_size = ln.hi - ln.lo;
    }
    return best;
}

// Function holding (or, outside every function, the last one before) rva.
static u32 func_near(const CDoc* d, Rva rva) {
    const u32 f = an_func_containing(d->an, rva);
    if (f != NONE) return f;
    u32 lo = 0, hi = d->count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (d->an->funcs[mid].start <= rva) lo = mid + 1;
        else hi = mid;
    }
    return lo ? lo - 1 : 0;
}

static u32 abs_line(const CDoc* d, u32 f, u32 l) {
    if (f >= d->count) return 0;
    const u32 n = func_lines(d, f);
    return d->start[f] + (l < n ? l : n - 1);
}

static void set_from_abs(const CDoc* d, u32 line, u32* f, u32* l) {
    const u32 total = doc_lines(d);
    if (line >= total) line = total ? total - 1 : 0;
    *f = func_of_line(d, line);
    *l = line - d->start[*f];
}

// The C cursor moved: the listing cursor follows (no history), the view keeps it visible.
static void cursor_moved(Nav* nv, const CDoc* d, u32 visible) {
    nv->cursor = line_rva(d, nv->c_func, nv->c_line);
    nv->c_synced = nv->cursor;
    nv->c_tok = -1;
    const u32 cur = abs_line(d, nv->c_func, nv->c_line), top = abs_line(d, nv->c_top_func, nv->c_top_line);
    u32 nt = top;
    if (cur < top) nt = cur;
    else if (visible && cur >= top + visible) nt = cur - visible + 1;
    if (nt != top) set_from_abs(d, nt, &nv->c_top_func, &nv->c_top_line);
}

// Nav.cursor changed outside (go to, back, xrefs, the other panels): put the C cursor on that statement.
static void follow_cursor(Nav* nv, ClView* v, const CDoc* d, u32 visible) {
    const Rva rva = nv->cursor;
    nv->c_synced = rva;
    nv->c_func = func_near(d, rva);
    nv->c_line = line_in_func(d, nv->c_func, rva);
    nv->c_tok = -1;
    v->pending = text_of(d, nv->c_func) ? RVA_NONE : rva;
    // About a quarter from the top, like the disassembly's SCROLL_CENTER — but anchored inside the cursor's own
    // function: functions above it may still change height when their text arrives, which would push it off screen.
    const u32 lead = visible / 4 > 1 ? visible / 4 : 1;
    nv->c_top_func = nv->c_func;
    nv->c_top_line = nv->c_line > lead ? nv->c_line - lead : 0;
}

// ---- drawing ------------------------------------------------------------------------------------------------

static void line_text(const Session* s, const CDoc* d, u32 f, u32 l, char* out, u32 cap) {
    u32 n = 0;
    out[0] = 0;
    if (l == 0) return;
    char name[256];
    if (l == 1) {
        snprintf(out, cap, "// ---- %s  %llX ----", db_func_name(&s->db, d->an, f, name, sizeof(name)),
                 (unsigned long long)ui_va(d->an->funcs[f].start));
        return;
    }
    const ClText* t = text_of(d, f);
    const u32 b = l - CL_HEAD;
    if (!t || b >= t->out.lines.count) return;
    const DecompLine& ln = t->out.lines.data[b];
    for (u32 i = ln.first_tok; i < ln.first_tok + ln.tok_count && i < t->out.toks.count && n + 1 < cap; ++i) {
        const DcTok& k = t->out.toks.data[i];
        if (k.kind == DTK_NEWLINE) break;
        n += (u32)snprintf(out + n, cap - n, "%s", decomp_ui_token_text(s, &t->out, k));
    }
}

// Is `l` the first line of function f whose comment address is `rva` (a comment shows once)?
static bool first_with_rva(const CDoc* d, u32 f, u32 l, Rva rva) {
    for (u32 k = l > 256 + CL_HEAD ? l - 256 : CL_HEAD; k < l; ++k)
        if (line_rva(d, f, k) == rva) return false;
    return true;
}

void clisting_view_draw(Nav* nv, u32 inst) {
    Session* s = ui_ses();
    CDoc* d = doc_for(s);
    if (!d) { ui_waiting_text(); return; }
    ClView* v = &s_views[inst < MAX_LISTINGS ? inst : 0];
    decomp_ui_take(take_done, nullptr);
    if (d->dirty) d = doc_for(s);           // line counts changed: new starts (positions are per function)
    if (!d->count) { ImGui::TextDisabled("No functions."); return; }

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
    if (nv->c_func >= d->count) nv->c_func = 0;
    if (nv->c_top_func >= d->count) nv->c_top_func = 0;

    // Follow the listing cursor when something else moved it; place it exactly once its function's text is in.
    if (nv->cursor != nv->c_synced) follow_cursor(nv, v, d, visible);
    else if (v->pending != RVA_NONE && text_of(d, nv->c_func)) {
        nv->c_line = line_in_func(d, nv->c_func, v->pending);
        v->pending = RVA_NONE;
        cursor_moved(nv, d, visible);
    }
    if (nv->scroll) {       // the disassembly asked for its cursor to be visible: same here
        const u32 cur = abs_line(d, nv->c_func, nv->c_line), top = abs_line(d, nv->c_top_func, nv->c_top_line);
        if (cur < top || cur >= top + visible) {
            const u32 lead = visible / 4 > 1 ? visible / 4 : 1;
            set_from_abs(d, cur > lead ? cur - lead : 0, &nv->c_top_func, &nv->c_top_line);
        }
        nv->scroll = SCROLL_NONE;
    }

    // Wheel (whole lines); the overview bar scrolls after the lines are drawn.
    ImGuiIO& io = ImGui::GetIO();
    const u32 total = doc_lines(d);
    const u32 max_top = total > visible ? total - visible + 1 : 0;
    u32 top = abs_line(d, nv->c_top_func, nv->c_top_line);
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
    set_from_abs(d, top, &nv->c_top_func, &nv->c_top_line);
    if (wheeled) {          // the wheel keeps the cursor on screen (the listing cursor follows it)
        const u32 cur = abs_line(d, nv->c_func, nv->c_line);
        const u32 last = top + visible - 1 < total ? top + visible - 1 : total - 1;
        if (cur < top || cur > last) {
            set_from_abs(d, cur < top ? top : last, &nv->c_func, &nv->c_line);
            v->pending = RVA_NONE;
            cursor_moved(nv, d, visible);
        }
    }

    // Lines.
    ImGui::SetCursorScreenPos(p0);
    ImGui::InvisibleButton("##clines", ImVec2(text_w, avail.y), ImGuiButtonFlags_MouseButtonLeft);
    const bool hovered = ImGui::IsItemHovered();
    const bool clicked = ImGui::IsItemClicked(ImGuiMouseButton_Left);
    const bool dclicked = hovered && ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left);
    ImDrawList* dl = ImGui::GetWindowDrawList();
    dl->PushClipRect(p0, ImVec2(p0.x + text_w, p0.y + avail.y), true);
    const ImVec2 mouse = io.MousePos;
    const u32 rows = visible + 1;
    u32 want[24];
    u32 nwant = 0;
    u32 f = nv->c_top_func, l = nv->c_top_line;
    u32 hit_f = NONE, hit_l = 0;
    i32 hit_tok = -1;
    Rva hit_ref = RVA_NONE;
    char buf[512];
    const f64 now = timer_now();
    const u32 key = decomp_ui_key(s);
    const u32 addr_digits = s->lix ? s->lix->addr_digits : 16;
    Rva view_lo = RVA_NONE, view_hi = 0;           // addresses on screen: the overview's thumb
    auto widen = [&](Rva lo, Rva hi) {
        if (lo < view_lo) view_lo = lo;
        if (hi > view_hi) view_hi = hi;
    };
    auto want_func = [&](u32 fn) {
        const ClFunc& cf = d->funcs[fn];
        const bool current = cf.state != CLS_ESTIMATE && cf.key == key && (cf.state == CLS_FAILED || cf.text);
        if (current || nwant == ARRAY_COUNT(want) || (cf.requested > 0.0 && now - cf.requested < CL_RETRY)) return;
        for (u32 i = 0; i < nwant; ++i)
            if (want[i] == fn) return;
        want[nwant++] = fn;
    };
    for (u32 r = 0; r < rows && f < d->count; ++r) {
        const f32 y = p0.y + r * lh;
        const bool at_cursor = f == nv->c_func && l == nv->c_line;
        if (at_cursor) dl->AddRectFilled(ImVec2(p0.x, y), ImVec2(p0.x + text_w, y + lh), g_syn.cursor_bg);
        const bool row_hovered = hovered && mouse.y >= y && mouse.y < y + lh;
        if (row_hovered) { hit_f = f; hit_l = l; }
        f32 x = p0.x + cw - nv->c_scroll_x;
        const ClText* t = text_of(d, f);
        // Address gutter, like the disassembly: the statement's first instruction (the function start on its header).
        {
            Rva ar = RVA_NONE;
            if (l == 1) ar = d->an->funcs[f].start;
            else if (l >= CL_HEAD && t && l - CL_HEAD < t->out.lines.count) ar = t->out.lines.data[l - CL_HEAD].lo;
            if (ar != RVA_NONE) {
                snprintf(buf, sizeof(buf), "%0*llX", (int)addr_digits, (unsigned long long)ui_va(ar));
                dl->AddText(ImVec2(x, y + 1), g_syn.dim, buf);
            }
            x += (addr_digits + 2) * cw;
            const Func& fn = d->an->funcs[f];
            if (l < CL_HEAD) widen(fn.start, fn.start + 1);
            else if (!t) widen(fn.start, fn.end > fn.start ? fn.end : fn.start + 1);      // estimate lines
            else if (ar != RVA_NONE) widen(ar, t->out.lines.data[l - CL_HEAD].hi);
        }
        if (t && l >= CL_HEAD) d->texts[d->funcs[f].text - 1].stamp = ++d->stamp;       // recently used
        want_func(f);
        if (l == 1) {
            line_text(s, d, f, 1, buf, sizeof(buf));
            dl->AddText(ImVec2(x, y + 1), g_syn.comment, buf);
            if (const char* c = db_comment_at(&s->db, d->an->funcs[f].start, CMT_DECOMP)) {
                x += (strlen(buf) + 2) * cw;
                snprintf(buf, sizeof(buf), "// %s", c);
                dl->AddText(ImVec2(x, y + 1), g_syn.comment, buf);
            }
        } else if (l >= CL_HEAD) {
            const u32 b = l - CL_HEAD;
            if (t && b < t->out.lines.count) {
                const DecompLine& ln = t->out.lines.data[b];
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
                    }
                    if (at_cursor && k == nv->c_tok) dl->AddRectFilled(ImVec2(x - 1, y), ImVec2(x + tw + 1, y + lh), g_syn.token_bg, 2.0f);
                    else if (sel && v->hl[0] && !strcmp(text, v->hl))
                        dl->AddRectFilled(ImVec2(x - 1, y), ImVec2(x + tw + 1, y + lh), g_syn.highlight_bg, 2.0f);
                    dl->AddText(ImVec2(x, y + 1), decomp_ui_token_color(tk.kind), text);
                    x += tw;
                }
                const Rva lr = ln.lo;
                if (lr != RVA_NONE && lr != d->an->funcs[f].start && first_with_rva(d, f, l, lr))
                    if (const char* c = db_comment_at(&s->db, lr, CMT_DECOMP)) {
                        snprintf(buf, sizeof(buf), "  // %s", c);
                        dl->AddText(ImVec2(x, y + 1), g_syn.comment, buf);
                    }
            } else if (b == 0) {
                dl->AddText(ImVec2(x, y + 1), g_syn.faint,
                            d->funcs[f].state == CLS_FAILED ? "// decompilation failed" : "// decompiling...");
            }
        }
        if (++l >= func_lines(d, f)) { ++f; l = 0; }
    }
    // Also the function after the screen, so scrolling down finds it ready.
    if (f < d->count) want_func(f);
    dl->PopClipRect();
    decomp_ui_request(s, want, nwant);
    for (u32 i = 0; i < nwant; ++i) d->funcs[want[i]].requested = now;

    if (clicked && hit_f != NONE) {
        nv->c_func = hit_f;
        nv->c_line = hit_l;
        cursor_moved(nv, d, visible);
        nv->c_tok = hit_tok;
        v->hl[0] = 0;
        if (hit_tok >= 0) {
            const ClText* t = text_of(d, hit_f);
            const DcTok& tk = t->out.toks.data[t->out.lines.data[hit_l - CL_HEAD].first_tok + hit_tok];
            snprintf(v->hl, sizeof(v->hl), "%s", decomp_ui_token_text(s, &t->out, tk));
        }
    }
    if (dclicked && hit_ref != RVA_NONE) ui_navigate(hit_ref);
    else if (hovered && hit_ref != RVA_NONE && ImGui::IsItemHovered(ImGuiHoveredFlags_DelayNormal)) listing_preview_tooltip(hit_ref);

    // Overview bar: clicks and drags move the listing cursor (follow_cursor brings the C cursor along next frame); the
    // thumb scrolls to the statement at its top edge.
    if (s->lix) {
        if (view_lo == RVA_NONE) view_hi = RVA_NONE;
        Rva trva = RVA_NONE;
        if (listing_overview(nv, s->lix, p0.x + avail.x - ov_w, p0.y, p0.x + avail.x, p0.y + avail.y, view_lo, view_hi, &trva)) {
            const u32 tf = func_near(d, trva);
            const u32 tl = trva == d->an->funcs[tf].start ? 0 : line_in_func(d, tf, trva);
            const u32 nt = abs_line(d, tf, tl);
            set_from_abs(d, nt < max_top ? nt : max_top, &nv->c_top_func, &nv->c_top_line);
        }
    }
    ImGui::PopFont();
}

// ---- commands ---------------------------------------------------------------------------------------------------

// The token under the C cursor, or null.
static const DcTok* cursor_token(const CDoc* d, const Nav* nv, const DecompOut** out) {
    const ClText* t = text_of(d, nv->c_func);
    if (!t || nv->c_line < CL_HEAD || nv->c_tok < 0) return nullptr;
    const u32 b = nv->c_line - CL_HEAD;
    if (b >= t->out.lines.count) return nullptr;
    const DecompLine& ln = t->out.lines.data[b];
    if ((u32)nv->c_tok >= ln.tok_count) return nullptr;
    *out = &t->out;
    return &t->out.toks.data[ln.first_tok + nv->c_tok];
}

static const char* var_key_of(const DecompOut* o, u32 var) {
    if ((u64)var * 2 + 1 >= o->var_keys.count) return nullptr;
    const u32 k = o->var_keys.data[var * 2];
    return k != NONE && k < o->pool.count ? o->pool.data + k : nullptr;
}

bool clisting_command(Nav* nv, u8 cmd) {
    if (!nv || !nv->c_mode) return false;
    Session* s = ui_ses();
    CDoc* d = doc_for(s);
    if (!d || !d->count) return cmd != CMD_LISTING_C;
    const Doc* doc = ui_doc();
    ClView* v = &s_views[doc && doc->active < MAX_LISTINGS ? doc->active : 0];
    const u32 page = nv->page ? nv->page : 20;
    const u32 cur = abs_line(d, nv->c_func, nv->c_line);
    auto go_abs = [&](i64 line) {
        const u32 total = doc_lines(d);
        set_from_abs(d, line < 0 ? 0 : line >= total ? total - 1 : (u32)line, &nv->c_func, &nv->c_line);
        cursor_moved(nv, d, page + 2);
    };
    switch (cmd) {
        case CMD_UP: go_abs((i64)cur - 1); return true;
        case CMD_DOWN: go_abs((i64)cur + 1); return true;
        case CMD_PAGE_UP: go_abs((i64)cur - page); return true;
        case CMD_PAGE_DOWN: go_abs((i64)cur + page); return true;
        case CMD_HOME: go_abs(d->start[nv->c_func]); return true;
        case CMD_END: go_abs((i64)d->start[nv->c_func + 1] - 1); return true;
        case CMD_FIRST: go_abs(0); return true;
        case CMD_LAST: go_abs((i64)doc_lines(d) - 1); return true;
        case CMD_PREV_FUNC: go_abs(nv->c_func ? d->start[nv->c_func - 1] + 1 : 1); return true;
        case CMD_NEXT_FUNC: go_abs(nv->c_func + 1 < d->count ? d->start[nv->c_func + 1] + 1 : cur); return true;
        case CMD_LEFT: case CMD_RIGHT: {
            const ClText* t = text_of(d, nv->c_func);
            if (!t || nv->c_line < CL_HEAD || nv->c_line - CL_HEAD >= t->out.lines.count) return true;
            const DecompLine& ln = t->out.lines.data[nv->c_line - CL_HEAD];
            const i32 dir = cmd == CMD_RIGHT ? 1 : -1;
            for (i32 k = nv->c_tok + dir; k >= 0 && k < (i32)ln.tok_count; k += dir) {
                const DcTok& tk = t->out.toks.data[ln.first_tok + k];
                if (tk.kind == DTK_SPACE || tk.kind == DTK_PUNCT || tk.kind == DTK_NEWLINE) continue;
                nv->c_tok = k;
                snprintf(v->hl, sizeof(v->hl), "%s", decomp_ui_token_text(s, &t->out, tk));
                break;
            }
            return true;
        }
        case CMD_FOLLOW: {
            const DecompOut* o = nullptr;
            const DcTok* tk = cursor_token(d, nv, &o);
            if (tk && decomp_ui_token_names_address(*tk)) ui_navigate(tk->ref);
            return true;
        }
        case CMD_RENAME: {
            const DecompOut* o = nullptr;
            const DcTok* tk = cursor_token(d, nv, &o);
            const Rva func = d->an->funcs[nv->c_func].start;
            if (tk && decomp_ui_token_names_address(*tk)) edit_ui_open_popup(EP_RENAME, tk->ref);
            else if (tk && (tk->kind == DTK_VAR || tk->kind == DTK_PARAM)) {
                const char* key = var_key_of(o, tk->ref);
                if (key) edit_ui_open_popup(EP_VAR, func, decomp_ui_token_text(s, o, *tk), key);
                else ui_status("This variable has no key (temporary): it can't be renamed.");
            } else edit_ui_open_popup(EP_RENAME, func);
            return true;
        }
        case CMD_COMMENT: case CMD_COMMENT_PRE:
            edit_ui_open_popup(EP_COMMENT_DECOMP, line_rva(d, nv->c_func, nv->c_line));
            return true;
        case CMD_INLINE_CALL: case CMD_INLINE_FUNC: {
            const DecompOut* o = nullptr;
            return decomp_inline_token(s, cursor_token(d, nv, &o), cmd == CMD_INLINE_FUNC);
        }
        case CMD_COPY: {
            char text[1024];
            line_text(s, d, nv->c_func, nv->c_line, text, sizeof(text));
            ui_copy_text(text);
            return true;
        }
        default: return false;
    }
}

const char* clisting_state(const Nav* nv) {
    static char buf[200];
    Session* s = ui_ses();
    if (!nv || !nv->c_mode) return "cmode=0";
    const CDoc* d = nullptr;
    for (u32 i = 0; i < CL_DOCS && !d; ++i)
        if (s_docs[i].ses == s && s_docs[i].an == (s ? s->an : nullptr)) d = &s_docs[i];
    if (!d) return "cmode=1 doc=-";
    u32 held = 0;
    for (u32 i = 0; i < CL_TEXTS; ++i) held += d->texts[i].func != NONE;
    char text[160];
    line_text(s, d, nv->c_func, nv->c_line, text, sizeof(text));
    snprintf(buf, sizeof(buf), "cmode=1 func=%u line=%u tok=%d hl=\"%s\" lines=%u held=%u text=\"%s\"", nv->c_func, nv->c_line, nv->c_tok,
             s_views[0].hl, doc_lines(d), held, text);
    return buf;
}

void clisting_shutdown() {
    for (u32 i = 0; i < CL_DOCS; ++i) doc_free(&s_docs[i]);
}
