// The find bar of a listing (Ctrl+F): a query box, match-case and C toggles (remembered in the settings), the number of
// matches and the list of them, filling while the search runs (find.h). With C on it searches the C of every function
// and shows how many are decompiled so far.
//
// Enter / Shift+Enter (or Down / Up, F3 / Ctrl+F3) go to the next / previous match, first the one after the cursor; a
// click goes to a match; Esc closes. A match is shown where it is: matches in C switch the listing to C, matches in a
// function's disassembly switch it back. One bar at a time, in the listing it was opened in. An address or an exact
// name is offered on top of the list, whatever the text search finds.
#include "app/find.h"
#include "app/settings.h"
#include "app/theme.h"
#include "app/ui.h"
#include "decomp/class_fmt.h"
#include "imgui.h"
#include "imgui_internal.h"
#include <stdio.h>
#include <string.h>

namespace {
struct FindUi {
    u32 inst;                           // listing instance, NONE = closed
    char query[FIND_QUERY_MAX];
    char last[FIND_QUERY_MAX];          // the query of the last frame
    bool focus;                         // keyboard to the query box
    bool keep;                          // back to it after Enter: keep the text cursor at the end, nothing selected
    bool typing;                        // it had the keyboard in the last frame
    bool scroll;                        // bring the current match into view in the list
    int pending;                        // a step waiting for the search to find something
    bool has_cur;
    bool jumped;                        // a step since the query changed: later ones don't fill the history
    FindHit cur;                        // the match the last step went to
    Rva pin;                            // what the query names exactly (address, function, ...), RVA_NONE
    char pin_for[FIND_QUERY_MAX];
    u32 pin_key;
};
}  // namespace
static FindUi s_f = { NONE };

static void jump(Nav* nv, const FindHit& h) {
    s_f.cur = h;
    s_f.has_cur = true;
    s_f.scroll = true;
    const Session* s = ui_ses();
    if (h.func == NONE) {
        if (nv->c_mode && an_func_containing(s->an, h.rva) != NONE) listing_view_set_c(nv, false);
    } else {
        listing_view_set_c(nv, true);
    }
    if (!s_f.jumped) nav_jump(nv, h.rva);
    nv->cursor = h.rva;
    nv->token = -1;
    nv->scroll = SCROLL_CENTER;
    s_f.jumped = true;
    if (h.func != NONE) {
        u32 len;
        const char* text = find_c_line(h, &len);
        clisting_goto(h.func, h.line, h.rva, text, len);
    }
}

// Where the next match is looked for: the match shown last, else the cursor.
static FindHit position(const Nav* nv) {
    FindHit at = {};
    const Session* s = ui_ses();
    if (s_f.has_cur) return s_f.cur;
    if (g_settings.find_c) {
        at.func = an_func_containing(s->an, nv->cursor);
        if (at.func == NONE) at.func = 0;
        return at;
    }
    at.func = NONE;
    at.line = listing_line_of(s->lix, nv->cursor);
    if (at.line == NONE) at.line = 0;
    return at;
}

static bool is_hit(const FindHit& a, const FindHit& b) { return a.func == b.func && a.line == b.line; }

static bool step(Nav* nv, int dir) {
    u32 n;
    const FindHit* h = find_hits(&n);
    if (!n) return false;
    const FindHit at = position(nv);
    u32 i = find_hit_lower_bound(at);
    if (dir > 0) {
        if (s_f.has_cur && i < n && is_hit(h[i], at)) ++i;
        if (i >= n) {
            if (find_busy() && s_f.has_cur) return false;       // the rest isn't searched yet
            i = 0;
        }
    } else {
        i = i ? i - 1 : n - 1;
    }
    jump(nv, h[i]);
    return true;
}

static Nav* find_nav() {
    Doc* d = ui_doc();
    return d && d->ses && d->ses->an && d->ses->lix && s_f.inst < MAX_LISTINGS ? &d->nav[s_f.inst] : nullptr;
}

void find_ui_open(u32 inst) {
    s_f.inst = inst < MAX_LISTINGS ? inst : 0;
    s_f.focus = true;
    s_f.keep = false;
    s_f.has_cur = s_f.jumped = false;
    s_f.pending = 0;
}

bool find_ui_close() {
    if (s_f.inst == NONE) return false;
    ui_focus_panel((u8)(PANEL_LISTING + s_f.inst));
    s_f.inst = NONE;
    find_stop();
    return true;
}

bool find_ui_step(int dir) {
    if (s_f.inst == NONE) return false;
    Nav* nv = find_nav();
    const Session* s = ui_ses();
    s_f.pending = nv && !step(nv, dir) && (find_busy() || session_is_preview(s)) ? dir : 0;
    return true;
}

// ---- marks in the listing --------------------------------------------------------------------------------------

bool find_ui_marks(u32 inst) { return s_f.inst == inst && find_query(); }

bool find_ui_is_current(u32 inst, u32 func, u32 line, Rva rva, u8 kind) {
    if (s_f.inst != inst || !s_f.has_cur || s_f.cur.func != func) return false;
    if (func != NONE) return true;              // the caller's cursor line
    return s_f.cur.line == line && s_f.cur.rva == rva && s_f.cur.ln.kind == kind;
}

void find_ui_mark(ImDrawList* dl, u32 inst, const char* text, u32 len, f32 x, f32 y, f32 cw, f32 lh, bool current) {
    const FindQuery* q = s_f.inst == inst ? find_query() : nullptr;
    if (!q) return;
    FindSpan sp[32];
    const u32 n = find_spans(q, text, len, sp, 32);
    for (u32 i = 0; i < n; ++i) {
        const ImVec2 a(x + sp[i].start * cw, y), b(x + (sp[i].start + sp[i].len) * cw, y + lh);
        dl->AddRectFilled(a, b, current ? g_syn.token_bg : g_syn.highlight_bg, 2.0f);
        if (current) dl->AddRect(a, b, g_syn.num, 2.0f);
    }
}

// ---- the bar ---------------------------------------------------------------------------------------------------

// A toggle that looks pressed while on.
static bool toggle(const char* label, bool* on, const char* tip) {
    const bool was = *on;
    if (was) ImGui::PushStyleColor(ImGuiCol_Button, ImGui::GetStyleColorVec4(ImGuiCol_ButtonActive));
    const bool hit = ImGui::Button(label);
    if (was) ImGui::PopStyleColor();
    if (ImGui::IsItemHovered(ImGuiHoveredFlags_DelayNormal)) ImGui::SetTooltip("%s", tip);
    if (hit) {
        *on = !was;
        settings_dirty();
    }
    return hit;
}

// The address / name the query is, looked up once per query and database version.
static void update_pin(Session* s) {
    const u32 key = s->generation * 2654435761u + s->db.version;
    if (s_f.pin_key == key && !strcmp(s_f.pin_for, s_f.query)) return;
    s_f.pin_key = key;
    memcpy(s_f.pin_for, s_f.query, sizeof(s_f.pin_for));
    s_f.pin = RVA_NONE;
    char t[FIND_QUERY_MAX];
    const char* q = s_f.query;
    while (*q == ' ') ++q;
    snprintf(t, sizeof(t), "%s", q);
    u32 len = (u32)strlen(t);
    while (len && t[len - 1] == ' ') t[--len] = 0;
    if (len < 3) return;                        // "a", "ff": text
    const Rva r = db_resolve(&s->db, s->an, t);
    Rva start;
    u32 size;
    if (r != RVA_NONE && listing_item_at(s->lix, r, &start, &size)) s_f.pin = r;
}

// A matched line with the listing's / decompiler's colors: `color(i)` is the color of byte i. Leading blanks go.
template <class ColorFn> static void draw_hit_text(const char* text, u32 len, const FindQuery* q, ColorFn color) {
    u32 from = 0;
    while (from < len && (text[from] == ' ' || text[from] == '\t')) ++from;
    const ImVec2 p = ImGui::GetCursorScreenPos();
    const f32 cw = ImGui::CalcTextSize("0").x, lh = ImGui::GetTextLineHeight();
    FindSpan sp[8];
    const u32 n = q ? find_spans(q, text + from, len - from, sp, 8) : 0;
    ImDrawList* dl = ImGui::GetWindowDrawList();
    for (u32 i = 0; i < n; ++i)
        dl->AddRectFilled(ImVec2(p.x + sp[i].start * cw, p.y), ImVec2(p.x + (sp[i].start + sp[i].len) * cw, p.y + lh), g_syn.highlight_bg, 2.0f);
    for (u32 i = from; i < len;) {             // runs of one color
        const u32 c = color(i);
        u32 k = i + 1;
        while (k < len && color(k) == c) ++k;
        dl->AddText(ImVec2(p.x + (i - from) * cw, p.y), c, text + i, text + k);
        i = k;
    }
    ImGui::Dummy(ImVec2((len - from) * cw, lh));
}

static void draw_list(Nav* nv, Session* s, f32 height) {
    u32 n;
    const FindHit* h = find_hits(&n);
    const FindQuery* q = find_query();
    const bool pin = s_f.pin != RVA_NONE;
    if (!ImGui::BeginTable("##found", 3, ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable | ImGuiTableFlags_BordersInnerV,
                           ImVec2(0, height)))
        return;
    ImGui::PushFont(ui_mono(), 0.0f);
    const f32 cw = ImGui::CalcTextSize("0").x;
    ImGui::TableSetupColumn("a", ImGuiTableColumnFlags_WidthFixed, cw * (s->lix->addr_digits > 9 ? 10 : 9));
    ImGui::TableSetupColumn("f", ImGuiTableColumnFlags_WidthFixed, cw * 24);
    ImGui::TableSetupColumn("t", ImGuiTableColumnFlags_WidthStretch);
    u32 sel = NONE;
    if (s_f.has_cur) {
        const u32 i = find_hit_lower_bound(s_f.cur);
        if (i < n && is_hit(h[i], s_f.cur)) sel = i + pin;
    }
    if (s_f.scroll && sel != NONE) {
        const f32 row = ImGui::GetTextLineHeight() + ImGui::GetStyle().CellPadding.y * 2.0f, y = sel * row;
        if (y < ImGui::GetScrollY() || y + row > ImGui::GetScrollY() + height) ImGui::SetScrollY(y > height * 0.4f ? y - height * 0.4f : 0.0f);
    }
    s_f.scroll = false;
    static LsLineText t;
    ListingFormat fmt = {};
    i32 clicked = -1;
    ImGuiListClipper clip;
    clip.Begin((int)(n + pin));
    while (clip.Step())
        for (int r = clip.DisplayStart; r < clip.DisplayEnd; ++r) {
            ImGui::PushID(r);
            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            const bool is_pin = pin && r == 0;
            const FindHit* k = is_pin ? nullptr : &h[r - pin];
            const Rva rva = is_pin ? s_f.pin : k->rva;
            char addr[24], name[256];
            snprintf(addr, sizeof(addr), "%llX", (unsigned long long)ui_va(rva));
            if (ImGui::Selectable(addr, (u32)r == sel, ImGuiSelectableFlags_SpanAllColumns)) clicked = r;
            ImGui::TableNextColumn();
            const u32 f = k && k->func != NONE ? k->func : an_func_containing(s->an, rva);
            if (f != NONE) ImGui::TextUnformatted(db_func_name(&s->db, s->an, f, name, sizeof(name)));
            ImGui::TableNextColumn();
            if (is_pin) {
                const char* nm = listing_name_at(s->lix, rva, name, sizeof(name));
                ImGui::TextDisabled("go to %s", nm ? nm : addr);
            } else if (k->func != NONE) {
                u32 len;
                const u8* kinds;
                const char* text = find_c_line(*k, &len, &kinds);
                draw_hit_text(text, len, q, [&](u32 i) { return kinds ? decomp_ui_token_color(kinds[i]) : g_syn.text; });
            } else {
                fmt.show_bytes = q && q->byte_count;        // what was matched
                listing_format(s->lix, &k->ln, &fmt, &t);
                const u32 from = s->lix->addr_digits + 2 < t.len ? s->lix->addr_digits + 2 : 0;
                u8 kind[LINE_TEXT_MAX];                     // the listing's token colors, per character
                memset(kind, 0xFF, sizeof(kind));
                for (u32 j = 0; j < t.tok_count; ++j)
                    for (u32 c = t.toks[j].start; c < t.toks[j].start + t.toks[j].len && c < LINE_TEXT_MAX; ++c) kind[c] = t.toks[j].kind;
                draw_hit_text(t.text + from, t.len - from, q, [&](u32 i) { return kind[from + i] == 0xFF ? g_syn.text : listing_tok_color(kind[from + i]); });
            }
            ImGui::PopID();
        }
    ImGui::PopFont();
    ImGui::EndTable();
    if (clicked < 0) return;
    if (pin && clicked == 0) nav_jump(nv, s_f.pin);
    else if ((u32)clicked - pin < n) jump(nv, h[clicked - pin]);
}

// Went down this frame. IsKeyPressed doesn't see keys the query box owns.
static bool key_down(ImGuiKey k) { return ImGui::GetKeyData(k)->DownDuration == 0.0f; }

void find_ui_draw(Nav* nv, u32 inst) {
    if (s_f.inst != inst) return;
    Session* s = ui_ses();
    if (!s || !s->an || !s->lix) return;
    const ImGuiStyle& st = ImGui::GetStyle();
    const ViewLangInfo* li = view_lang_info(view_lang_program(&s->prog));
    const bool find_c = li->has_decomp && g_settings.find_c;
    ImGui::PushID("find");
    const f32 bw_case = ImGui::CalcTextSize("Aa").x + st.FramePadding.x * 2.0f + st.ItemSpacing.x;
    const f32 bw_lang = li->has_decomp ? ImGui::CalcTextSize(li->decomp_name).x + st.FramePadding.x * 2.0f + st.ItemSpacing.x : 0.0f;
    ImGui::SetNextItemWidth(ImGui::GetContentRegionAvail().x - bw_case - bw_lang - (ImGui::GetFrameHeight() + st.ItemSpacing.x) * 3.0f);
    if (s_f.focus) ImGui::SetKeyboardFocusHere();
    const bool enter = ImGui::InputTextWithHint("##q", find_c ? li->find_hint : "Find: address, bytes, name, instruction, string, comment...",
                                                s_f.query, sizeof(s_f.query), ImGuiInputTextFlags_EnterReturnsTrue | ImGuiInputTextFlags_AutoSelectAll);
    const bool active = ImGui::IsItemActive(), esc = s_f.typing && key_down(ImGuiKey_Escape);
    s_f.typing = active;
    if (active && s_f.keep && ImGui::IsItemActivated()) {
        ImGuiInputTextState* is = ImGui::GetInputTextState(ImGui::GetItemID());
        const int end = (int)strlen(s_f.query);
        if (is) is->SetSelection(end, end);
        s_f.keep = false;
    }
    s_f.focus = false;
    int dir = 0;
    if (enter) { dir = ImGui::GetIO().KeyShift ? -1 : 1; s_f.focus = s_f.keep = true; }
    if (active && key_down(ImGuiKey_DownArrow)) dir = 1;
    if (active && key_down(ImGuiKey_UpArrow)) dir = -1;
    if (active && ImGui::GetIO().KeyCtrl && key_down(ImGuiKey_F)) ImGui::GetInputTextState(ImGui::GetItemID())->SelectAll();
    if (active && key_down(ImGuiKey_F3)) dir = ImGui::GetIO().KeyCtrl ? -1 : 1;
    ImGui::SameLine();
    toggle("Aa", &g_settings.find_case, "Match case");
    bool mode = false;
    if (li->has_decomp) {
        ImGui::SameLine();
        mode = toggle(li->decomp_name, &g_settings.find_c, li->find_tip);
    }
    ImGui::SameLine();
    if (ImGui::ArrowButton("##prev", ImGuiDir_Up)) dir = -1;
    ImGui::SameLine();
    if (ImGui::ArrowButton("##next", ImGuiDir_Down)) dir = 1;
    ImGui::SameLine();
    const bool close = ImGui::Button("x", ImVec2(ImGui::GetFrameHeight(), 0));

    // A new query starts over from the cursor.
    if (esc) memcpy(s_f.query, s_f.last, sizeof(s_f.query));     // the box took it back to what it was when focused
    if (mode || strcmp(s_f.last, s_f.query)) {
        memcpy(s_f.last, s_f.query, sizeof(s_f.last));
        s_f.has_cur = s_f.jumped = false;
        s_f.pending = 0;
    }
    find_update(s, s_f.query, g_settings.find_case, li->has_decomp && g_settings.find_c, nv->cursor);
    update_pin(s);

    // Status: "3 of 120" and how far the search / the decompiling is.
    const bool waiting_an = session_is_preview(s);
    const FindStatus fs = find_status();
    char text[256] = "";
    u32 at = 0;
    const bool has_q = find_query() != nullptr;
    if (waiting_an) {
        snprintf(text, sizeof(text), "Waiting for analysis to finish...");
    } else {
        if (has_q) {
            u32 n;
            const FindHit* h = find_hits(&n);
            const u32 i = s_f.has_cur ? find_hit_lower_bound(s_f.cur) : n;
            if (i < n && is_hit(h[i], s_f.cur)) at += snprintf(text, sizeof(text), "%u of ", i + 1);
            at += snprintf(text + at, sizeof(text) - at, "%u match%s", n + fs.more, n + fs.more == 1 ? "" : "es");
            if (fs.more) at += snprintf(text + at, sizeof(text) - at, " (first %u listed)", n);
            if (fs.pos < fs.total) at += snprintf(text + at, sizeof(text) - at, ", searching %u%%", (u32)((u64)fs.pos * 100 / fs.total));
        }
        if (g_settings.find_c && fs.c_total) {
            const u32 done = fs.c_done + fs.c_failed;
            if (done < fs.c_total) {
                const u32 pct = (u32)((u64)done * 100 / fs.c_total);
                const bool paused = fs.c_full && !fs.c_streaming;
                at += snprintf(text + at, sizeof(text) - at, "%s%s %u%%",
                               at ? ", " : "",
                               paused ? (at ? "decompiled" : "Decompiled") : (at ? "decompiling" : "Decompiling"),
                               pct);
            }
            if (fs.c_failed && (at || has_q))
                at += snprintf(text + at, sizeof(text) - at, " (%u failed)", fs.c_failed);
            if (fs.c_streaming)
                at += snprintf(text + at, sizeof(text) - at, "%s(streaming: RAM limit)", at ? " " : "");
            else if (fs.c_full && (at || has_q || done < fs.c_total))
                at += snprintf(text + at, sizeof(text) - at, "%s%s", at ? " " : "",
                               done >= fs.c_total ? "(RAM limit)" : "(RAM limit: type to search all)");
        }
    }
    if (text[0]) ImGui::TextDisabled("%s", text);
    if (dir) s_f.pending = dir;
    if (s_f.pending && !waiting_an && (step(nv, s_f.pending) || !find_busy())) s_f.pending = 0;
    if ((has_q && fs.hits) || s_f.pin != RVA_NONE) {
        const u32 rows = (has_q ? fs.hits : 0u) + (s_f.pin != RVA_NONE);
        const f32 row = ImGui::GetTextLineHeight() + st.CellPadding.y * 2.0f;
        const f32 want = (rows < 10 ? rows : 10) * row + 2.0f, most = ImGui::GetContentRegionAvail().y * 0.4f;
        draw_list(nv, s, want < most ? want : most > row ? most : row);
    }
    ImGui::PopID();
    if (esc || close) find_ui_close();
}

const char* find_ui_state() {
    static char buf[700];
    if (s_f.inst == NONE) return "-";
    const FindStatus fs = find_status();
    u32 n;
    const FindHit* h = find_hits(&n);
    const u32 i = s_f.has_cur ? find_hit_lower_bound(s_f.cur) : n;
    snprintf(buf, sizeof(buf), "inst=%u q=\"%s\" c=%d hits=%u more=%u at=%d func=%d line=%u rva=%llX done=%d decompiled=%u/%u failed=%u bytes=%llu pin=%llX",
             s_f.inst, s_f.query, g_settings.find_c, n, fs.more, i < n && is_hit(h[i], s_f.cur) ? (int)i : -1, s_f.has_cur ? (int)s_f.cur.func : -2,
             s_f.cur.line, (unsigned long long)(s_f.has_cur ? ui_va(s_f.cur.rva) : 0), !find_busy(), fs.c_done, fs.c_total, fs.c_failed,
             (unsigned long long)fs.c_bytes, (unsigned long long)(s_f.pin != RVA_NONE ? ui_va(s_f.pin) : 0));
    return buf;
}
