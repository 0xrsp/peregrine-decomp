// Listing panel: draws the visible lines of the listing line index (app/listing.h) with its own virtual scrolling
// (a u32 top line + a 64-bit ImGui scrollbar: ImGui's float pixel scrolling loses lines past ~16 M pixels), so a
// frame costs the same for any binary size. Tokens are colored by kind; clicking one (or Left / Right) highlights
// every use of it, hovering a name / address previews its target, double-click / Enter follows it. The overview
// bar on the right shows the whole address space (code / data / strings / unexplored + entropy) and navigates.
#include "app/decomp_pool.h"
#include "app/emu_ui.h"
#include "app/listing.h"
#include "app/settings.h"
#include "app/theme.h"
#include "app/ui.h"
#include "app/views.h"
#include "core/timer.h"
#include "decomp/class_fmt.h"
#include "imgui.h"
#include "imgui_internal.h"
#include <math.h>
#include <stdio.h>
#include <string.h>

static ImU32 tok_color(u8 kind) {
    switch (kind) {
        case LT_ADDR: return g_syn.dim;
        case LT_BYTES: return g_syn.faint;
        case LT_MNEMONIC: return g_syn.mnemonic;
        case LT_CALL: return g_syn.call;
        case LT_JUMP: return g_syn.jump;
        case LT_RET: return g_syn.ret;
        case LT_TRAP: return g_syn.trap;
        case LT_REG: return g_syn.reg;
        case LT_NUM: return g_syn.num;
        case LT_NAME: return g_syn.name;
        case LT_FUNC: return g_syn.func;
        case LT_LABEL: return g_syn.label;
        case LT_IMPORT: return g_syn.import;
        case LT_STRING: return g_syn.string;
        case LT_COMMENT: return g_syn.comment;
        case LT_KEYWORD: return g_syn.keyword;
        case LT_PUNCT: return g_syn.faint;
        case LT_SEGMENT: return g_syn.segment;
        case LT_PATCH: return g_syn.patch;
        default: return g_syn.text;
    }
}

u32 listing_tok_color(u8 kind) { return tok_color(kind); }
static_assert(ARRAY_COUNT(Syntax{}.region_bg) == LR_COUNT, "one region background per ListingRegion");

// Tokens a click / the token cursor can land on (names, registers, numbers, mnemonics, ...).
static bool tok_selectable(const LsTok& k) {
    return k.kind != LT_ADDR && k.kind != LT_BYTES && k.kind != LT_PATCH && k.kind != LT_PUNCT && k.kind != LT_COMMENT;
}

static bool hl_match(const Highlight* hl, const LsLineText* t, const LsTok& k) {
    if (!hl->text[0] || !tok_selectable(k)) return false;
    if (hl->family && k.family) return hl->family == k.family;
    if (k.len != strlen(hl->text)) return false;
    return _strnicmp(t->text + k.start, hl->text, k.len) == 0;
}

static void set_highlight(Nav* nv, const LsLineText* t, i32 tok) {
    if (tok < 0 || (u32)tok >= t->tok_count || !tok_selectable(t->toks[tok])) {
        nv->hl.text[0] = 0;
        nv->hl.family = 0;
        return;
    }
    const LsTok& k = t->toks[tok];
    const u32 n = k.len < sizeof(nv->hl.text) - 1 ? k.len : (u32)sizeof(nv->hl.text) - 1;
    memcpy(nv->hl.text, t->text + k.start, n);
    nv->hl.text[n] = 0;
    nv->hl.family = k.family;
}

static bool toggle_expanded(Rva r);
static void toggle_c(Nav* nv);
static void user_toggle_c(Nav* nv);

static ListingFormat format_opts() {
    ListingFormat f = {};
    f.show_bytes = g_ui.show_bytes;
    return f;
}

namespace {
struct Metrics {
    f32 cw, lh, pad;            // char width, line height, text offset in the line
};
}  // namespace

static Metrics metrics() {
    Metrics m;
    m.cw = ImGui::CalcTextSize("0").x;
    m.lh = floorf(ImGui::GetFontSize() * 1.25f + 0.5f);
    m.pad = floorf((m.lh - ImGui::GetFontSize()) * 0.5f);
    return m;
}

// Draws one formatted line at `pos` (top-left of column 0). `right`: clip x.
static void draw_line(ImDrawList* dl, ImVec2 pos, f32 right, const Metrics& m, const LsLine* ln, const LsLineText* t,
                      const Highlight* hl, i32 token_cursor) {
    if (ln->kind == LK_RULE) {
        const f32 y = floorf(pos.y + m.lh * 0.5f) + 0.5f;
        dl->AddLine(ImVec2(pos.x + t->body_col * m.cw, y), ImVec2(right, y), g_syn.rule, 1.0f);
        return;
    }
    ImFont* font = ImGui::GetFont();
    const f32 fs = ImGui::GetFontSize();
    for (u32 i = 0; i < t->tok_count; ++i) {
        const LsTok& k = t->toks[i];
        const f32 x = pos.x + k.start * m.cw;
        if (x > right) break;
        const f32 x1 = x + k.len * m.cw;
        if ((i32)i == token_cursor) dl->AddRectFilled(ImVec2(x - 1, pos.y), ImVec2(x1 + 1, pos.y + m.lh), g_syn.token_bg, 2.0f);
        else if (hl_match(hl, t, k)) dl->AddRectFilled(ImVec2(x - 1, pos.y), ImVec2(x1 + 1, pos.y + m.lh), g_syn.highlight_bg, 2.0f);
        dl->AddText(font, fs, ImVec2(x, pos.y + m.pad), tok_color(k.kind), t->text + k.start, t->text + k.start + k.len);
    }
}

bool listing_tok_selectable(const LsTok* k) { return tok_selectable(*k); }

const LsLineText* listing_format_line(ListingIndex* ix, u32 line) {
    const LsLine* ln = listing_line(ix, line);
    if (!ln) return nullptr;
    static LsLineText t;
    const ListingFormat fmt = format_opts();
    listing_format(ix, ln, &fmt, &t);
    return &t;
}

const LsLineText* listing_draw_asm_line(ListingIndex* ix, u32 line, f32 x, f32 y, f32 right, const Highlight* hl, i32 token_cursor) {
    const LsLineText* t = listing_format_line(ix, line);
    if (t) draw_line(ImGui::GetWindowDrawList(), ImVec2(x, y), right, metrics(), listing_line(ix, line), t, hl, token_cursor);
    return t;
}

// ---- hover preview ---------------------------------------------------------------------------------

void listing_preview_tooltip(Rva rva, const Nav* nv) {
    Session* s = ui_ses();
    if (!s || !s->lix || rva == RVA_NONE) return;
    if (!nv) nv = ui_nav();
    if (nv && nv->c_mode && clisting_preview(rva)) return;
    ListingIndex* ix = s->lix;
    const u32 item = listing_line_of(ix, rva);
    if (item == NONE) return;
    u32 start = listing_header_start(ix, item);
    while (start < item) {      // skip segment headers, blank lines and the rule
        const u8 k = listing_line(ix, start)->kind;
        if (k != LK_SEGMENT && k != LK_BLANK && k != LK_RULE) break;
        ++start;
    }
    constexpr u32 PREVIEW_LINES = 14;
    const ListingFormat fmt = {};
    static LsLineText texts[PREVIEW_LINES];
    static LsLine lines[PREVIEW_LINES];
    u32 n = 0, cols = 20;
    for (u32 l = start; l < ix->line_count && n < PREVIEW_LINES; ++l) {
        lines[n] = *listing_line(ix, l);
        listing_format(ix, &lines[n], &fmt, &texts[n]);
        if (texts[n].len > cols) cols = texts[n].len;
        ++n;
    }
    if (cols > 110) cols = 110;
    char name[256];
    const char* nm = listing_name_at(ix, rva, name, sizeof(name));
    snprintf(g_ui.hover, sizeof(g_ui.hover), "%s @ %llX", nm ? nm : "?", (unsigned long long)ui_va(rva));
    ImGui::BeginTooltip();
    ImGui::PushFont(ui_mono(), 0.0f);
    const Metrics m = metrics();
    const ImVec2 pos = ImGui::GetCursorScreenPos();
    ImGui::Dummy(ImVec2(cols * m.cw, n * m.lh));
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const Highlight none = {};
    for (u32 i = 0; i < n; ++i)
        draw_line(dl, ImVec2(pos.x, pos.y + i * m.lh), pos.x + cols * m.cw, m, &lines[i], &texts[i], &none, -1);
    ImGui::PopFont();
    ImGui::EndTooltip();
}

// ---- overview bar ----------------------------------------------------------------------------------

static ImU32 class_color(u8 cls) {
    switch (cls) {
        case BC_CODE: return g_syn.ov_code;
        case BC_DATA: return g_syn.ov_data;
        case BC_STRING: return g_syn.ov_string;
        case BC_UNINIT: return g_syn.ov_uninit;
        default: return g_syn.ov_unexplored;
    }
}

// The overview bar is also the listing's scrollbar (disassembly and C mode): the framed box is the visible part (the
// thumb). Dragging the box scrolls without moving the cursor; clicking elsewhere jumps there (history) and dragging from
// there moves the cursor.
static f32 s_thumb_grab = -1.0f;        // mouse offset inside the thumb while it is dragged, < 0 when not
bool listing_overview(Nav* nv, ListingIndex* ix, f32 x0, f32 y0_, f32 x1, f32 y1_, Rva view_lo, Rva view_hi, Rva* thumb_rva) {
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const ImVec2 a(x0, y0_), b(x1, y1_);
    const f32 h = b.y - a.y, w = b.x - a.x;
    if (!ix->bin_count || h < 4.0f || !ix->byte_count) return false;
    const f32 ew = floorf(w * 0.3f);            // entropy strip on the right
    const f32 cx1 = b.x - ew - 1.0f;
    const u32 rows = (u32)h;
    u32 run_y = 0;
    ImU32 run_c = 0, run_e = 0;
    u32 run_ey = 0;
    for (u32 y = 0; y <= rows; ++y) {
        ImU32 c = 0, e = 0;
        if (y < rows) {
            const u32 b0 = (u32)((u64)y * ix->bin_count / rows);
            u32 b1 = (u32)((u64)(y + 1) * ix->bin_count / rows);
            if (b1 <= b0) b1 = b0 + 1;
            u32 counts[BC_COUNT] = {};
            u32 esum = 0;
            for (u32 k = b0; k < b1 && k < ix->bin_count; ++k) {
                ++counts[ix->bins[k].cls];
                esum += ix->bins[k].entropy;
            }
            static const u8 prio[BC_COUNT] = { BC_CODE, BC_STRING, BC_DATA, BC_UNEXPLORED, BC_UNINIT };
            u8 best = BC_UNINIT;
            u32 best_n = 0;
            for (u32 k = 0; k < BC_COUNT; ++k)
                if (counts[prio[k]] > best_n) { best_n = counts[prio[k]]; best = prio[k]; }
            c = class_color(best);
            const f32 ent = (f32)esum / (f32)(b1 - b0) / 255.0f;
            e = theme_heat(floorf(ent * 12.0f) / 12.0f);
        }
        if (y == rows || c != run_c) {
            if (y > run_y && run_c) dl->AddRectFilled(ImVec2(a.x, a.y + run_y), ImVec2(cx1, a.y + y), run_c);
            run_c = c;
            run_y = y;
        }
        if (y == rows || e != run_e) {
            if (y > run_ey && run_e) dl->AddRectFilled(ImVec2(b.x - ew, a.y + run_ey), ImVec2(b.x, a.y + y), run_e);
            run_e = e;
            run_ey = y;
        }
    }
    // Visible part of the listing and the cursor.
    auto y_of = [&](Rva rva) { return a.y + floorf((f32)((f64)listing_offset_of(ix, rva) / (f64)ix->byte_count * h)); };
    const bool view = view_lo != RVA_NONE && view_hi != RVA_NONE;
    f32 y0 = a.y, y1 = a.y;
    if (view) {
        y0 = y_of(view_lo);
        y1 = y_of(view_hi);
        if (y1 < y0) { const f32 t = y0; y0 = y1; y1 = t; }
        const f32 min_h = floorf(8.0f * theme_scale());     // stays grabbable on huge files
        if (y1 < y0 + min_h) y1 = y0 + min_h > b.y ? b.y : y0 + min_h;
    }
    ImGui::SetCursorScreenPos(a);
    ImGui::InvisibleButton("##overview", ImVec2(w, h));
    const bool hot = ImGui::IsItemHovered() || ImGui::IsItemActive();
    const f32 mouse_y = ImGui::GetIO().MousePos.y;
    const bool over_thumb = mouse_y >= y0 && mouse_y < y1;
    if (view) {
        const bool lit = s_thumb_grab >= 0.0f || (hot && over_thumb);
        dl->AddRectFilled(ImVec2(a.x, y0), ImVec2(b.x, y1), lit ? g_syn.ov_view & 0x50FFFFFF : g_syn.ov_view & 0x28FFFFFF);
        dl->AddRect(ImVec2(a.x, y0), ImVec2(b.x, y1), g_syn.ov_view, 0.0f, 1.5f);
    }
    const f32 yc = y_of(nv->cursor);
    dl->AddRectFilled(ImVec2(a.x - 2.0f, yc - 1.0f), ImVec2(b.x, yc + 1.0f), g_syn.ov_cursor);

    const f32 my = mouse_y - a.y;
    const u64 off = (u64)((my < 0 ? 0 : my > h ? h : my) / h * (f64)ix->byte_count);
    const Rva rva = listing_rva_of_offset(ix, off);
    if (ImGui::IsItemActivated()) s_thumb_grab = over_thumb && view ? mouse_y - y0 : -1.0f;
    if (!ImGui::IsItemActive()) s_thumb_grab = -1.0f;
    bool thumb = false;
    if (s_thumb_grab >= 0.0f) {
        // Thumb drag: the box's top edge follows the mouse; the caller scrolls, the cursor stays.
        const f32 ty = my - s_thumb_grab;
        const u64 toff = (u64)((ty < 0 ? 0 : ty > h ? h : ty) / h * (f64)ix->byte_count);
        *thumb_rva = listing_rva_of_offset(ix, toff);
        thumb = *thumb_rva != RVA_NONE;
    } else if (ImGui::IsItemActivated() && rva != RVA_NONE) {
        nav_jump(nv, rva);
    } else if (ImGui::IsItemActive() && rva != RVA_NONE && ImGui::IsMouseDragging(ImGuiMouseButton_Left, 0.0f)) {
        nv->cursor = rva;
        nv->scroll = SCROLL_CENTER;
    }
    if (ImGui::IsItemHovered() && !ImGui::IsItemActive() && rva != RVA_NONE && !over_thumb) {
        const u32 bin = (u32)(off / ix->bin_bytes);
        const OvBin bn = bin < ix->bin_count ? ix->bins[bin] : OvBin{};
        const Segment* sg = image_segment_at(&ix->an->prog->img, rva);
        ImGui::SetTooltip("%s  %llX\n%s, entropy %.0f%%", sg ? sg->name : "", (unsigned long long)ui_va(rva), byte_class_name(bn.cls),
                          bn.entropy * 100.0f / 255.0f);
    }
    return thumb;
}

void listing_hscrollbar(f32 x0, f32 y0, f32 x1, f32 y1, f32 view_w, f32 content_w, f32* scroll_x, bool draw) {
    const ImS64 vis_px = (ImS64)floorf(view_w);
    const ImS64 con_px = (ImS64)ceilf(content_w);
    if (con_px <= vis_px) {
        *scroll_x = 0.0f;
        return;
    }
    const ImS64 max_px = con_px - vis_px;
    if (*scroll_x < 0.0f) *scroll_x = 0.0f;
    if (*scroll_x > (f32)max_px) *scroll_x = (f32)max_px;
    if (!draw || x1 <= x0 || y1 <= y0) return;
    ImS64 sx = (ImS64)roundf(*scroll_x);
    const ImS64 sx0 = sx;
    ImGui::ScrollbarEx(ImRect(ImVec2(x0, y0), ImVec2(x1, y1)), ImGui::GetID("##hscroll"), ImGuiAxis_X, &sx, vis_px, con_px,
                       ImDrawFlags_RoundAll);
    if (sx != sx0) *scroll_x = (f32)(sx < 0 ? 0 : sx > max_px ? max_px : sx);
}

// ---- panel -----------------------------------------------------------------------------------------

static void draw_welcome(bool recent) {
    char keys[64];
    ImGui::TextDisabled("Open a file: File > Open (%s), drag & drop, or pass it on the command line.", cmd_keys(CMD_OPEN, keys, sizeof(keys)));
    ImGui::TextDisabled("%s: keyboard shortcuts.", cmd_keys(CMD_HELP, keys, sizeof(keys)));
    if (!recent || !g_settings.recent_count) return;
    ImGui::Spacing();
    ImGui::PushFont(g_fonts.medium, 0.0f);
    ImGui::TextUnformatted("Recent files");
    ImGui::PopFont();
    for (u32 i = 0; i < g_settings.recent_count; ++i) {
        const char* path8 = g_settings.recent[i];
        const char* slash = strrchr(path8, '\\');
        ImGui::PushID((int)i);
        const bool open = ImGui::Selectable(slash ? slash + 1 : path8, false, ImGuiSelectableFlags_None,
                                            ImVec2(ImGui::GetFontSize() * 16.0f, 0.0f));
        if (slash) {
            ImGui::SameLine();
            ImGui::TextDisabled("%.*s", (int)(slash - path8), path8);
        }
        ImGui::PopID();
        if (open) {
            wchar_t path[1024];
            wide_from_utf8(path, 1024, path8);
            views_open(path);
            break;      // the list was reordered
        }
    }
}

// Line layout the selection's line numbers belong to.
static u32 sel_key(const ListingIndex* ix) { return (ix->db_version * 2654435761u) ^ (u32)(uintptr_t)ix->chunks ^ (ix->line_count * 31u); }

namespace {
struct HoverState {
    u32 line;
    i32 tok;
    f64 since;
};
struct VisLine {
    LsLine ln;
    LsLineText text;
};
}  // namespace
static HoverState s_hover = { NONE, -1, 0.0 };
static Vec<VisLine> s_vis = {};

void listing_view_shutdown() { vec_free(&s_vis); }

void listing_view_draw(u32 inst) {
    if (inst >= MAX_LISTINGS) return;
    const u8 panel = (u8)(PANEL_LISTING + inst);
    if (!ui_begin_panel(panel)) return;
    Doc* d = ui_doc();
    Session* s = d ? d->ses : nullptr;
    if (!s || !s->loaded) { draw_welcome(inst == 0); ImGui::End(); return; }
    if (!s->lix) { ui_waiting_text(); ImGui::End(); return; }
    ListingIndex* ix = s->lix;
    Nav* nv = &d->nav[inst];
    const ListingFormat fmt = format_opts();
    // Toolbar: language-aware disassembly / decompiler mode switch.
    const ViewLangInfo* li = view_lang_info(view_lang_program(&s->prog));
    if (!li->has_decomp && nv->c_mode) nv->c_mode = false;
    {
        char keys[48], tip[128];
        if (li->has_decomp) {
            const char* const views[2] = { li->disasm_name, li->decomp_name };
            u32 view = nv->c_mode ? 1 : 0;
            if (theme_segmented("##view", views, 2, &view)) user_toggle_c(nv);
            snprintf(tip, sizeof(tip), "%s or decompiled %s (%s)", li->disasm_name, li->decomp_name, cmd_keys(CMD_LISTING_C, keys, sizeof(keys)));
            theme_help(tip);
        } else {
            const char* const views[1] = { li->disasm_name };
            u32 view = 0;
            theme_segmented("##view", views, 1, &view);
            snprintf(tip, sizeof(tip), "%s (disassembly only; no decompiler for this format)", li->disasm_name);
            theme_help(tip);
        }
        if (session_is_preview(s)) {
            ImGui::SameLine(0.0f, ImGui::GetFontSize());
            const char* note = s->gen->preview_stage == APV_ROUND1 ? "round 1, xrefs/strings pending" : "finishing late passes";
            ImGui::TextColored(g_pal.primary, "Preview (%s — %s...)", note, session_phase(s));
        }
    }
    if (nv->c_mode) {
        clisting_view_draw(nv, inst);
        ImGui::End();
        return;
    }
    find_ui_draw(nv, inst);
    if (nv->c_mode) { ImGui::End(); return; }      // it went to a match in C

    ImGui::PushFont(ui_mono(), 0.0f);
    const Metrics m = metrics();
    const f32 sc = theme_scale();
    const ImVec2 p0 = ImGui::GetCursorScreenPos();
    const ImVec2 avail = ImGui::GetContentRegionAvail();
    const f32 ov_w = floorf(18.0f * sc), gap = floorf(4.0f * sc);
    const f32 text_w = avail.x - ov_w - gap;        // the overview bar doubles as the scrollbar
    if (text_w < 20.0f || avail.y < m.lh) { ImGui::PopFont(); ImGui::End(); return; }
    const f32 sb_h = ImGui::GetStyle().ScrollbarSize;
    const f32 sb_total = sb_h + gap;
    const bool fits_hbar = avail.y >= m.lh + sb_total;
    const u32 full_visible = (u32)(avail.y / m.lh) ? (u32)(avail.y / m.lh) : 1;
    const u32 hbar_visible = fits_hbar && (u32)((avail.y - sb_total) / m.lh) ? (u32)((avail.y - sb_total) / m.lh) : 1;
    const u32 total = ix->line_count;
    const u32 cur_line = listing_line_of(ix, nv->cursor);
    const u32 layout = sel_key(ix);
    sel_check(&nv->sel, nv->cursor, layout);

    // Bring the cursor into view (its header lines too when scrolling up to it).
    const u8 want_scroll = nv->scroll;
    if (want_scroll && cur_line != NONE) {
        const u32 head = listing_header_start(ix, cur_line);
        if (want_scroll == SCROLL_CENTER) {
            nv->top = head > full_visible / 4 ? head - full_visible / 4 : 0;
            if (cur_line >= nv->top + full_visible) nv->top = cur_line - full_visible + 1;
        } else {
            if (head < nv->top) nv->top = head;
            else if (cur_line >= nv->top + full_visible) nv->top = cur_line - full_visible + 1;
        }
    }
    nv->scroll = SCROLL_NONE;

    // Mouse wheel (the window itself doesn't scroll).
    ImGuiIO& io = ImGui::GetIO();
    const bool hovered_win = ImGui::IsWindowHovered();
    if (hovered_win && !io.KeyCtrl) {
        const f32 wheel_y = io.KeyShift ? 0.0f : io.MouseWheel;
        const f32 wheel_x = io.KeyShift ? io.MouseWheel : io.MouseWheelH;
        if (wheel_y != 0.0f) {
            const i64 t = (i64)nv->top - (i64)(wheel_y * 3.0f);
            nv->top = t < 0 ? 0 : (u32)t;
        }
        if (wheel_x != 0.0f) nv->scroll_x -= wheel_x * m.cw * 8.0f;
    }
    if (const i32 by = sel_autoscroll(&nv->sel, p0.y, p0.y + avail.y, m.lh)) {
        const i64 t = (i64)nv->top + by;
        nv->top = t < 0 ? 0 : (u32)t;
    }
    const u32 max_top_lo = total > hbar_visible ? total - hbar_visible + 1 : 0;
    if (nv->top > max_top_lo) nv->top = max_top_lo;

    // Format the full viewport span once so horizontal overflow is known before drawing (avoids bottom-line flicker
    // and keeps horizontal scrollbar drags zero-lag).
    auto fill_visible = [&](u32 n) -> u32 {
        s_vis.count = 0;
        u32 max_len = 0;
        if (!vec_reserve(&s_vis, n)) return 0;
        for (u32 i = 0; i < n; ++i) {
            const u32 line = nv->top + i;
            if (line >= total) break;
            const LsLine* ln = listing_line(ix, line);
            if (!ln) break;
            VisLine& vl = s_vis.data[s_vis.count++];
            vl.ln = *ln;
            listing_format(ix, &vl.ln, &fmt, &vl.text);
            if (vl.ln.kind != LK_RULE && vl.text.len > max_len) max_len = vl.text.len;
        }
        return max_len;
    };
    const f32 pad_x = 4.0f * sc;
    u32 max_len = fill_visible(full_visible + 1);
    f32 content_w = max_len ? pad_x + (f32)max_len * m.cw + pad_x : 0.0f;
    const bool has_hbar = fits_hbar && (ImS64)ceilf(content_w) > (ImS64)floorf(text_w);
    const f32 text_h = has_hbar ? avail.y - sb_total : avail.y;
    const u32 visible = (u32)(text_h / m.lh) ? (u32)(text_h / m.lh) : 1;
    nv->page = visible > 2 ? visible - 2 : 1;
    const u32 max_top = total > visible ? total - visible + 1 : 0;
    u32 adj_top = nv->top;
    if (want_scroll && cur_line != NONE && cur_line >= adj_top + visible) adj_top = cur_line - visible + 1;
    if (adj_top > max_top) adj_top = max_top;
    if (adj_top != nv->top) {
        nv->top = adj_top;
        max_len = fill_visible(full_visible + 1);
        content_w = max_len ? pad_x + (f32)max_len * m.cw + pad_x : 0.0f;
    }
    listing_hscrollbar(p0.x, p0.y + text_h + gap, p0.x + text_w, p0.y + avail.y, text_w, content_w, &nv->scroll_x, has_hbar);

    // Lines.
    ImGui::SetCursorScreenPos(p0);
    ImGui::InvisibleButton("##lines", ImVec2(text_w, text_h), ImGuiButtonFlags_MouseButtonLeft);
    const bool rclicked = ImGui::IsItemClicked(ImGuiMouseButton_Right);
    const bool clicked = ImGui::IsItemClicked(ImGuiMouseButton_Left) || rclicked;
    const bool dclicked = ImGui::IsItemHovered() && ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left);
    const bool hovered = ImGui::IsItemHovered(), held = ImGui::IsItemActive();
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const ImVec2 clip0 = p0, clip1(p0.x + text_w, p0.y + text_h);
    dl->PushClipRect(clip0, clip1, true);
    const f32 x0 = p0.x + pad_x - nv->scroll_x;
    const u32 mouse_row = hovered ? (u32)((io.MousePos.y - p0.y) / m.lh) : NONE;
    const f32 mouse_col = (io.MousePos.x - x0) / m.cw;
    // Text selection: the gap between characters nearest to the mouse.
    const bool extend = clicked && !rclicked && io.KeyShift;
    if (total) {
        const f32 row = (io.MousePos.y - p0.y) / m.lh;
        u32 line = nv->top + (row <= 0.0f ? 0 : row >= (f32)(visible - 1) ? visible - 1 : (u32)row);
        if (line >= total) line = total - 1;
        SelPos at = { 0, line, 0 };
        if (clicked || held) {
            u32 len = 0;
            if (line >= nv->top && line - nv->top < s_vis.count) {
                len = s_vis.data[line - nv->top].text.len;
            } else if (const LsLine* ln = listing_line(ix, line)) {
                static LsLineText tmp;
                listing_format(ix, ln, &fmt, &tmp);
                len = tmp.len;
            }
            at.col = mouse_col <= 0.0f ? 0 : mouse_col >= (f32)len ? len : (u32)(mouse_col + 0.5f);
        }
        sel_mouse(&nv->sel, clicked && !rclicked, held, at, { 0, cur_line != NONE ? cur_line : line, 0 });
        if (rclicked && !sel_has_line(&nv->sel, 0, line)) nv->sel = {};
    }
    u32 hit_line = NONE;
    i32 hit_tok = -1;
    Rva hit_ref = RVA_NONE;
    for (u32 i = 0; i <= visible && i < s_vis.count; ++i) {
        const u32 line = nv->top + i;
        const LsLine* ln = &s_vis.data[i].ln;
        const LsLineText& t = s_vis.data[i].text;
        const f32 y = p0.y + i * m.lh;
        const bool is_cur = line == cur_line;
        if (g_ui.region_colors && !is_cur)
            if (const ImU32 bg = g_syn.region_bg[listing_region(ix, line)]) dl->AddRectFilled(ImVec2(p0.x, y), ImVec2(p0.x + text_w, y + m.lh), bg);
        if (is_cur) dl->AddRectFilled(ImVec2(p0.x, y), ImVec2(p0.x + text_w, y + m.lh), g_syn.cursor_bg);
        if (ln->kind == LK_INSN)        // emulator: pc, breakpoints, executed instructions
            if (const u8 mk = emu_ui_mark(ln->rva)) emu_ui_draw_marks(dl, p0.x, y, p0.x + text_w, m.lh, mk);
        for (u32 k = 0; k < t.tok_count; ++k) {
            const LsTok& tk = t.toks[k];
            if (tk.ref != RVA_NONE && !(ln->kind == LK_LABEL && tk.ref == ln->rva))
                decomp_pool_hint_rva(s, tk.ref, DCPRIO_CLICKABLE);
            if (i == mouse_row && mouse_col >= tk.start && mouse_col < tk.start + tk.len && tok_selectable(tk)) {
                hit_tok = (i32)k;
                hit_ref = tk.ref;
                // A label's own name previews itself: skip.
                if (ln->kind == LK_LABEL && hit_ref == ln->rva) hit_ref = RVA_NONE;
            }
        }
        if (i == mouse_row) {
            hit_line = line;
            if (clicked && !extend) {
                // Click: the cursor goes to the line's item; the token under the mouse becomes the highlight.
                nv->cursor = ln->rva;
                nv->token = lk_is_item(ln->kind) ? hit_tok : -1;
                set_highlight(nv, &t, hit_tok);
                if (rclicked) ImGui::OpenPopup("##listing_menu");
            }
        }
        sel_draw_line(dl, &nv->sel, 0, line, t.len, x0, y, m.cw, m.lh);
        if (ln->kind != LK_RULE) find_ui_mark(dl, inst, t.text, t.len, x0, y, m.cw, m.lh, find_ui_is_current(inst, NONE, line, ln->rva, ln->kind));
        draw_line(dl, ImVec2(x0, y), clip1.x, m, ln, &t, &nv->hl, is_cur ? nv->token : -1);
    }
    dl->PopClipRect();
    // Hint functions visible on screen and within +/- 3 scroll screens so switching to C / hovering / Tab is instant.
    if (total && s->an && s->an->func_count) {
        const Analysis* a = s->an;
        const u32 vis_end = nv->top + visible < total ? nv->top + visible : total - 1;
        const u32 near_lo_l = nv->top > visible * 3 ? nv->top - visible * 3 : 0;
        const u32 near_hi_l = nv->top + visible * 4 < total ? nv->top + visible * 4 : total - 1;
        const LsLine* l_vt = listing_line(ix, nv->top);
        const LsLine* l_vb = listing_line(ix, vis_end);
        const LsLine* l_nt = listing_line(ix, near_lo_l);
        const LsLine* l_nb = listing_line(ix, near_hi_l);
        if (l_vt && l_vb && l_nt && l_nb) {
            auto first_fn_ending_after = [&](Rva r) {
                u32 lo = 0, hi = a->func_count;
                while (lo < hi) {
                    const u32 mid = (lo + hi) / 2;
                    if (a->funcs[mid].end <= r) lo = mid + 1;
                    else hi = mid;
                }
                return lo;
            };
            const u32 vf0 = first_fn_ending_after(l_vt->rva);
            u32 vf1 = vf0;
            while (vf1 < a->func_count && a->funcs[vf1].start <= l_vb->rva + l_vb->size) {
                decomp_pool_hint(s, vf1, DCPRIO_VISIBLE);
                ++vf1;
            }
            const u32 nf0 = first_fn_ending_after(l_nt->rva);
            u32 nf1 = vf1;
            while (nf1 < a->func_count && a->funcs[nf1].start <= l_nb->rva + l_nb->size && nf1 - vf1 < 128) ++nf1;
            u32 dn = vf1, up = vf0, added = 0;
            while (added < 128 && (dn < nf1 || up > nf0)) {
                if (dn < nf1) { decomp_pool_hint(s, dn++, DCPRIO_NEAR); ++added; }
                if (up > nf0 && added < 128) { decomp_pool_hint(s, --up, DCPRIO_NEAR); ++added; }
            }
        }
    }
    if (clicked) { nv->sel.cursor = nv->cursor; nv->sel.key = layout; }

    // Double-click: follow the token's target, else the instruction's.
    if (dclicked && hit_line != NONE) {
        const LsLine* ln = listing_line(ix, hit_line);
        Rva target = hit_ref;
        if (target == RVA_NONE && ln && ln->kind == LK_INSN) {
            const u32 in = an_insn_at(ix->an, ln->rva);
            if (in != NONE) target = ix->an->insns[in].target;
        }
        if (project_ui_follow(ln && ln->kind == LK_INSN ? ln->rva : RVA_NONE, target)) {}
        else if (target != RVA_NONE) nav_jump(nv, target);
        else if (ln && (ln->kind == LK_TYPED || ln->kind == LK_FIELD)) toggle_expanded(ln->rva);
    }
    // Hover preview after a short rest on a token that names an address.
    if (hit_ref != RVA_NONE && !ImGui::IsMouseDown(ImGuiMouseButton_Left)) {
        if (s_hover.line != hit_line || s_hover.tok != hit_tok) s_hover = { hit_line, hit_tok, timer_now() };
        else if (timer_now() - s_hover.since > 0.3) listing_preview_tooltip(hit_ref, nv);
    } else if (hovered) {
        s_hover = { NONE, -1, 0.0 };
    }

    if (ImGui::BeginPopup("##listing_menu")) {      // right-click: edits and patches for the clicked item
        listing_context_menu(nv->cursor);
        ImGui::EndPopup();
    }
    {
        const LsLine* lt = listing_line(ix, nv->top);
        const LsLine* lb = listing_line(ix, nv->top + visible < total ? nv->top + visible : total - 1);
        Rva trva = RVA_NONE;
        if (listing_overview(nv, ix, p0.x + avail.x - ov_w, p0.y, p0.x + avail.x, p0.y + avail.y, lt && lb ? lt->rva : RVA_NONE,
                             lt && lb ? lb->rva + lb->size : RVA_NONE, &trva)) {
            const u32 line = listing_line_of(ix, trva);
            if (line != NONE) nv->top = line < max_top ? line : max_top;
        }
    }
    ImGui::PopFont();
    ImGui::End();
}

// ---- commands --------------------------------------------------------------------------------------

static Nav* active_nav(ListingIndex** ix) {
    Session* s = ui_ses();
    if (!s || !s->lix || !s->lix->line_count) return nullptr;
    *ix = s->lix;
    return ui_nav();
}

static void move_line(Nav* nv, ListingIndex* ix, u32 line) {
    if (line == NONE) return;
    const LsLine* l = listing_line(ix, line);
    if (!l) return;
    if (l->rva != nv->cursor) nv->token = -1;
    nv->cursor = l->rva;
    nv->scroll = SCROLL_KEEP_VISIBLE;
}

// Selectable tokens of the cursor line, for Left / Right.
static void move_token(Nav* nv, ListingIndex* ix, int dir) {
    const u32 line = listing_line_of(ix, nv->cursor);
    if (line == NONE) return;
    const ListingFormat fmt = format_opts();
    static LsLineText t;
    listing_format(ix, listing_line(ix, line), &fmt, &t);
    i32 k = nv->token;
    if (k >= (i32)t.tok_count) k = -1;
    for (i32 i = k + dir; i >= 0 && i < (i32)t.tok_count; i += dir) {
        if (!tok_selectable(t.toks[i])) continue;
        nv->token = i;
        set_highlight(nv, &t, i);
        return;
    }
}

Rva listing_view_token_target() {
    ListingIndex* ix = nullptr;
    Nav* nv = active_nav(&ix);
    if (!nv || nv->token < 0) return RVA_NONE;
    const u32 line = listing_line_of(ix, nv->cursor);
    if (line == NONE) return RVA_NONE;
    const ListingFormat fmt = format_opts();
    static LsLineText t;
    listing_format(ix, listing_line(ix, line), &fmt, &t);
    return (u32)nv->token < t.tok_count ? t.toks[nv->token].ref : RVA_NONE;
}

bool listing_view_operand(Rva* insn, u8* operand, u64* value) {
    ListingIndex* ix = nullptr;
    Nav* nv = active_nav(&ix);
    if (!nv) return false;
    const u32 line = listing_line_of(ix, nv->cursor);
    const LsLine* l = line != NONE ? listing_line(ix, line) : nullptr;
    if (!l || l->kind != LK_INSN) return false;
    ListingFormat fmt = format_opts();
    fmt.no_equates = true;      // the numbers themselves (same token indices as with equates)
    static LsLineText t;
    listing_format(ix, l, &fmt, &t);
    int pick = -1;
    if (nv->token >= 0 && (u32)nv->token < t.tok_count && t.toks[nv->token].kind == LT_NUM && t.toks[nv->token].operand != 0xFF)
        pick = nv->token;
    for (int i = (int)t.tok_count - 1; pick < 0 && i >= 0; --i)        // else the last number (the immediate)
        if (t.toks[i].kind == LT_NUM && t.toks[i].operand != 0xFF) pick = i;
    if (pick < 0) return false;
    char num[40];
    const LsTok& k = t.toks[pick];
    const u32 n = k.len < sizeof(num) - 1 ? k.len : (u32)sizeof(num) - 1;
    memcpy(num, t.text + k.start, n);
    num[n] = 0;
    *insn = l->rva;
    *operand = k.operand;
    *value = _strtoui64(num, nullptr, 0);
    return true;
}

// Disassembly <-> C keeping the position: the C view places its cursor on the statement holding the listing cursor
// (it follows Nav.cursor), the disassembly centers the address the C cursor stood for.
static void toggle_c(Nav* nv) {
    nv->c_mode = !nv->c_mode;
    if (nv->c_mode) nv->c_synced = nv->cursor + 1;      // not in sync: the C view looks the cursor up
    else nv->scroll = SCROLL_CENTER;
    nv->token = -1;
    nv->sel = {};
}

// The user's choice (toolbar, Ctrl+F5): what listings open as from now on. Switches made for them (a find match in C)
// don't change it.
static void user_toggle_c(Nav* nv) {
    const Session* s = ui_ses();
    const ViewLangInfo* li = s && s->loaded ? view_lang_info(view_lang_program(&s->prog)) : nullptr;
    if (li && !nv->c_mode && !li->has_decomp) {
        ui_status("Decompiler view is not available for %s.", li->disasm_name);
        return;
    }
    toggle_c(nv);
    if (!li || li->lang != VLANG_JAVA) {
        g_settings.listing_c = nv->c_mode;
        settings_dirty();
    }
}

void listing_view_set_c(Nav* nv, bool c) {
    const Session* s = ui_ses();
    if (c && s && s->loaded && !view_lang_info(view_lang_program(&s->prog))->has_decomp) return;
    if (nv && nv->c_mode != c) toggle_c(nv);
}

void listing_view_toggle_c() {
    Doc* d = ui_doc();
    if (!d) return;
    user_toggle_c(&d->nav[d->active < MAX_LISTINGS ? d->active : 0]);
}

// Shows / hides the fields of the typed data item at r (Enter or double-click on it).
static bool toggle_expanded(Rva r) {
    Session* s = ui_ses();
    if (!s || !s->lix) return false;
    Rva start = r;
    u32 size;
    if (listing_item_at(s->lix, r, &start, &size)) r = start;
    const u32 line = listing_line_of(s->lix, r);
    const LsLine* l = line != NONE ? listing_line(s->lix, line) : nullptr;
    if (!l || l->kind != LK_TYPED) return false;
    bool removed = false;
    for (u32 i = 0; i < s->expanded.count; ++i)
        if (s->expanded.data[i] == r) {
            s->expanded.data[i] = s->expanded.data[--s->expanded.count];
            removed = true;
            break;
        }
    if (!removed && !vec_push(&s->expanded, r)) return false;
    listing_recount(s->lix);
    return true;
}

// Selects the lines of the cursor's function: from its label to the next item's header lines.
static void select_function(Nav* nv, ListingIndex* ix) {
    const Analysis* a = ix->an;
    const u32 f = an_func_containing(a, nv->cursor);
    if (f == NONE) { ui_status("The cursor is not in a function."); return; }
    const u32 item = listing_line_of(ix, a->funcs[f].start);
    if (item == NONE) return;
    u32 first = listing_header_start(ix, item);
    while (first < item) {
        const u8 k = listing_line(ix, first)->kind;
        if (k != LK_SEGMENT && k != LK_BLANK && k != LK_RULE) break;
        ++first;
    }
    const u32 next = listing_line_of(ix, a->funcs[f].end);
    u32 end = next == NONE || next <= item ? ix->line_count : listing_header_start(ix, next);
    while (end > item + 1 && listing_line(ix, end - 1)->kind == LK_BLANK) --end;
    nv->sel = {};
    nv->sel.anchor = { 0, first, 0 };
    nv->sel.caret = { 0, end - 1, NONE };
    nv->sel.set = true;
    nv->sel.cursor = nv->cursor;
    nv->sel.key = sel_key(ix);
}

void listing_view_command(u8 cmd) {
    ListingIndex* ix = nullptr;
    Nav* nv = active_nav(&ix);
    if (!nv) return;
    const Analysis* a = ix->an;
    const u32 line = listing_line_of(ix, nv->cursor);
    if (line == NONE) return;
    const u32 page = nv->page ? nv->page : 20;
    switch (cmd) {
        case CMD_UP: if (line > 0) move_line(nv, ix, listing_item_line(ix, line - 1, -1)); break;
        case CMD_DOWN: move_line(nv, ix, listing_item_line(ix, line + 1, 1)); break;
        case CMD_PAGE_UP: move_line(nv, ix, listing_item_line(ix, line > page ? line - page : 0, line > page ? -1 : 1)); break;
        case CMD_PAGE_DOWN: {
            u32 l = listing_item_line(ix, line + page, -1);
            if (l == NONE || l <= line) l = listing_item_line(ix, line + 1, 1);
            move_line(nv, ix, l);
            break;
        }
        case CMD_FIRST: move_line(nv, ix, listing_item_line(ix, 0, 1)); break;
        case CMD_LAST: move_line(nv, ix, listing_item_line(ix, ix->line_count - 1, -1)); break;
        case CMD_HOME:
        case CMD_END: {
            const u32 f = an_func_containing(a, nv->cursor);
            if (f == NONE) break;
            if (cmd == CMD_HOME) { nv->cursor = a->funcs[f].start; nv->scroll = SCROLL_KEEP_VISIBLE; break; }
            const u32 last = an_insn_containing(a, a->funcs[f].end - 1);
            if (last != NONE) { nv->cursor = a->insns[last].rva; nv->scroll = SCROLL_KEEP_VISIBLE; }
            break;
        }
        case CMD_PREV_FUNC:
        case CMD_NEXT_FUNC: {
            if (!a->func_count) break;
            u32 lo = 0, hi = a->func_count;     // first function starting after the cursor
            while (lo < hi) {
                const u32 mid = (lo + hi) / 2;
                if (a->funcs[mid].start <= nv->cursor) lo = mid + 1;
                else hi = mid;
            }
            Rva to = RVA_NONE;
            if (cmd == CMD_NEXT_FUNC) { if (lo < a->func_count) to = a->funcs[lo].start; }
            else if (lo > 0) {
                const u32 at = lo - 1;
                to = a->funcs[a->funcs[at].start == nv->cursor && at > 0 ? at - 1 : at].start;
            }
            if (to != RVA_NONE) { nv->cursor = to; nv->token = -1; nv->scroll = SCROLL_KEEP_VISIBLE; }
            break;
        }
        case CMD_LEFT: move_token(nv, ix, -1); break;
        case CMD_RIGHT: move_token(nv, ix, 1); break;
        case CMD_FOLLOW: {
            const LsLine* l = listing_line(ix, line);
            Rva target = RVA_NONE;
            if (nv->token >= 0) {
                const ListingFormat fmt = format_opts();
                static LsLineText t;
                listing_format(ix, l, &fmt, &t);
                if ((u32)nv->token < t.tok_count) target = t.toks[nv->token].ref;
            }
            if (target == RVA_NONE && l->kind == LK_INSN) {
                const u32 in = an_insn_at(a, l->rva);
                if (in != NONE) target = a->insns[in].target;
            }
            if (target == RVA_NONE && l->kind == LK_PTR) {
                u64 v;
                if (image_read_ptr(&a->prog->img, l->rva, &v)) target = image_rva(&a->prog->img, v);
            }
            if (project_ui_follow(l->kind == LK_INSN ? l->rva : RVA_NONE, target)) break;      // into another program
            if (target != RVA_NONE) { ui_navigate(target); nv->token = -1; }
            else toggle_expanded(l->rva);
            break;
        }
        case CMD_SELECT_FUNC: if (g_ui.focus != PANEL_GRAPH) select_function(nv, ix); break;
        case CMD_COPY: {
            const ListingFormat fmt = format_opts();
            static LsLineText t;
            sel_check(&nv->sel, nv->cursor, sel_key(ix));
            if (!sel_empty(&nv->sel) && g_ui.focus != PANEL_GRAPH) {
                SelPos first, last;
                sel_ends(&nv->sel, &first, &last);
                Vec<char> out = {};
                for (u32 l = first.line; l <= last.line && l < ix->line_count; ++l) {
                    listing_format(ix, listing_line(ix, l), &fmt, &t);
                    if (!sel_append(&nv->sel, 0, l, t.text, t.len, &out)) break;
                }
                sel_copy(&out);
                break;
            }
            listing_format(ix, listing_line(ix, line), &fmt, &t);
            ui_copy_text(t.text);
            break;
        }
        default: break;
    }
}
