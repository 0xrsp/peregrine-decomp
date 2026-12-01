// Search panel (M11, search/search.h): one query box with modes — bytes (hex, ?? wildcards), text (ASCII / UTF-16),
// regex over the bytes, immediate / scalar values, instruction patterns, names, strings — scope and case options,
// and a paged results table (1000 hits per page, "More" continues from the search's cursor). Clicking a result or
// F3 / Ctrl+F3 moves the listing there.
#include "app/listing.h"
#include "app/theme.h"
#include "app/ui.h"
#include "core/timer.h"
#include "search/search.h"
#include "imgui.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char* const MODE_NAMES[SM_COUNT] = { "Bytes", "Text", "Regex", "Immediate", "Instructions", "Names", "Strings" };
static const char* const MODE_HINTS[SM_COUNT] = {
    "48 8B ?? 24 ?0   (hex, ?? / ? nibble wildcards)",
    "text to find in the image",
    "regular expression over the bytes",
    "value or range: 0x40, -1, 0x1000-0x1FFF",
    "instruction pattern: mov *, [rsp+*]; call *",
    "part of a name",
    "part of a string literal",
};

namespace {
struct SearchUi {
    u8 mode;
    char query[512];
    u8 scope;                   // SearchScope
    bool icase;
    u8 enc = TEXT_BOTH;         // TextEnc
    bool focus_query;
    // results
    Vec<SearchHit> hits;
    u32 next;                   // cursor of the next page, NONE = complete
    u32 sel;
    u32 generation;             // session generation the hits belong to
    char ran[512];              // the query that produced them
    u8 ran_mode;
    char err[200];
    f64 ms;
};
}  // namespace
static SearchUi s_s;

static bool parse_u64(const char* s, u64* out, bool* neg) {
    while (*s == ' ') ++s;
    *neg = *s == '-';
    if (*neg) ++s;
    char* end = nullptr;
    *out = _strtoui64(s, &end, 0);
    if (end == s) return false;
    while (*end == ' ') ++end;
    return *end == 0 || *end == '-';
}

// One page into r. False with s_s.err on a bad query.
static bool run_page(Session* s, u8 mode, const char* q, u32 cursor, SearchResult* r) {
    SearchOpts o;
    o.cursor = cursor;
    o.max_hits = 1000;
    o.scope = s_s.scope;
    char* err = s_s.err;
    const u32 cap = sizeof(s_s.err);
    switch (mode) {
        case SM_BYTES: {
            BytePattern pat;
            if (!pattern_compile(&pat, q, err, cap)) return false;
            return search_bytes(&s->prog, &pat, &o, r);
        }
        case SM_TEXT:
            return search_text(&s->prog, q, s_s.enc, s_s.icase ? TEXT_ICASE : 0, &o, r, err, cap);
        case SM_REGEX: {
            Regex re = {};
            if (!regex_compile(&re, q, s_s.icase ? RE_ICASE : 0, err, cap)) { regex_free(&re); return false; }
            const bool ok = search_regex(&s->prog, &re, &o, r);
            regex_free(&re);
            return ok;
        }
        case SM_IMMEDIATE: {
            ScalarQuery sq;
            bool neg = false, neg2 = false;
            u64 lo, hi;
            if (!parse_u64(q, &lo, &neg)) { snprintf(err, cap, "expected a number or a range lo-hi"); return false; }
            const char* dash = strchr(q + (q[0] == '-' ? 1 : 0), '-');
            if (dash && parse_u64(dash + 1, &hi, &neg2)) {
                if (neg2) hi = (u64)-(i64)hi;
            } else {
                hi = neg ? (u64)-(i64)lo : lo;
            }
            if (neg) lo = (u64)-(i64)lo;
            sq.lo = lo;
            sq.hi = hi;
            sq.is_signed = neg || neg2;
            sq.what = SCALAR_IMM | SCALAR_DISP;
            return search_scalar(s->an, &sq, &o, r);
        }
        case SM_INSN: {
            static InsnPattern pat;
            if (!insn_pattern_compile(&pat, q, err, cap)) return false;
            return search_insn_pattern(s->an, &pat, &o, r);
        }
        case SM_NAMES: return search_names(ctx_names(&s->ctx), q, &o, r);
        case SM_STRINGS: return search_strings(s->an, q, STRM_SUBSTR, s_s.icase ? TEXT_ICASE : 0, &o, r, err, cap);
        default: return false;
    }
}

static void run(bool more) {
    Session* s = ui_ses();
    s_s.err[0] = 0;
    if (!s || !s->an) { snprintf(s_s.err, sizeof(s_s.err), "Wait for the analysis to finish."); return; }
    if (!more) {
        s_s.hits.count = 0;
        s_s.sel = 0;
        s_s.next = 0;
        strncpy_s(s_s.ran, s_s.query, _TRUNCATE);
        s_s.ran_mode = s_s.mode;
        s_s.generation = s->generation;
    }
    if (!s_s.ran[0] || s_s.next == NONE) return;
    SearchResult r = {};
    const f64 t0 = timer_now();
    if (run_page(s, s_s.ran_mode, s_s.ran, s_s.next, &r)) {
        for (u32 i = 0; i < r.hits.count; ++i) vec_push(&s_s.hits, r.hits.data[i]);
        s_s.next = r.next;
        ui_status("%u result%s%s", s_s.hits.count, s_s.hits.count == 1 ? "" : "s", s_s.next != NONE ? " (more available)" : "");
    } else {
        s_s.next = NONE;
        if (!s_s.err[0]) snprintf(s_s.err, sizeof(s_s.err), "search failed");
    }
    s_s.ms = (timer_now() - t0) * 1000.0;
    search_result_free(&r);
}

bool search_ui_run(u8 mode, const char* query) {
    if (mode >= SM_COUNT) return false;
    s_s.mode = mode;
    strncpy_s(s_s.query, query, _TRUNCATE);
    run(false);
    if (s_s.hits.count) ui_navigate(s_s.hits.data[0].rva);
    return s_s.err[0] == 0;
}

void search_ui_open(u8 mode) {
    if (mode < SM_COUNT) s_s.mode = mode;
    s_s.focus_query = true;
    ui_focus_panel(PANEL_SEARCH);
}

void search_ui_step(int dir) {
    if (!s_s.hits.count) { search_ui_open(s_s.mode); return; }
    i64 n = (i64)s_s.sel + dir;
    if (n < 0) n = 0;
    if (n >= (i64)s_s.hits.count) {
        if (s_s.next != NONE) run(true);        // the next page
        if (n >= (i64)s_s.hits.count) n = (i64)s_s.hits.count - 1;
    }
    s_s.sel = (u32)n;
    ui_navigate(s_s.hits.data[s_s.sel].rva);
}

const char* search_ui_state() {
    static char buf[160];
    snprintf(buf, sizeof(buf), "mode=%s hits=%u sel=%u more=%d err=\"%s\"", MODE_NAMES[s_s.mode], s_s.hits.count, s_s.sel,
             s_s.next != NONE && s_s.hits.count, s_s.err);
    return buf;
}

// Preview of a hit: the instruction, the string or the bytes there.
static void preview(const Session* s, const SearchHit& h, char* buf, u32 cap) {
    buf[0] = 0;
    const Analysis* a = s->an;
    const u32 in = an_insn_containing(a, h.rva);
    if (in != NONE && h.kind != HIT_NAME) { db_format_insn(&s->db, a, a->insns[in].rva, buf, cap); return; }
    const u32 st = h.kind == HIT_STRING ? h.aux : an_string_at(a, h.rva);
    if (st != NONE && st < a->string_count) {
        char text[200];
        an_string_text(a, st, text, sizeof(text));
        snprintf(buf, cap, "\"%s\"", text);
        return;
    }
    u32 n = 0;
    const Image* img = &s->prog.img;
    for (u32 i = 0; i < 16 && h.rva + i < img->mem_size && n + 4 < cap; ++i) n += (u32)snprintf(buf + n, cap - n, "%02X ", img->mem[h.rva + i]);
}

void search_view_draw() {
    if (!ui_begin_panel(PANEL_SEARCH)) return;
    Session* s = ui_ses();
    const f32 em = ImGui::GetFontSize();
    // Mode / options row.
    ImGui::SetNextItemWidth(em * 8.0f);
    int mode = s_s.mode;
    if (ImGui::Combo("##mode", &mode, MODE_NAMES, SM_COUNT)) { s_s.mode = (u8)mode; s_s.focus_query = true; }
    ImGui::SameLine();
    if (s_s.focus_query) { ImGui::SetKeyboardFocusHere(); s_s.focus_query = false; }
    ImGui::SetNextItemWidth(-em * 7.0f);
    ImGui::PushFont(ui_mono(), 0.0f);
    const bool enter = ImGui::InputTextWithHint("##query", MODE_HINTS[s_s.mode], s_s.query, sizeof(s_s.query), ImGuiInputTextFlags_EnterReturnsTrue);
    ImGui::PopFont();
    ImGui::SameLine();
    if (enter || theme_button_primary("Search")) run(false);
    if (s_s.mode == SM_BYTES || s_s.mode == SM_TEXT || s_s.mode == SM_REGEX) {
        static const char* const scopes[] = { "everywhere", "code", "data" };
        int sc = s_s.scope;
        ImGui::SetNextItemWidth(em * 8.0f);
        if (ImGui::Combo("##scope", &sc, scopes, 3)) s_s.scope = (u8)sc;
        ImGui::SameLine();
    }
    if (s_s.mode == SM_TEXT || s_s.mode == SM_REGEX || s_s.mode == SM_STRINGS) {
        ImGui::Checkbox("ignore case", &s_s.icase);
        ImGui::SameLine();
    }
    if (s_s.mode == SM_TEXT) {
        static const char* const encs[] = { "ASCII + UTF-16", "ASCII", "UTF-16" };
        int e = s_s.enc == TEXT_BOTH ? 0 : s_s.enc == TEXT_ASCII ? 1 : 2;
        ImGui::SetNextItemWidth(em * 9.0f);
        if (ImGui::Combo("##enc", &e, encs, 3)) s_s.enc = e == 0 ? TEXT_BOTH : e == 1 ? TEXT_ASCII : TEXT_UTF16;
        ImGui::SameLine();
    }
    char keys[64];
    if (s_s.err[0]) ImGui::TextColored(g_pal.error, "%s", s_s.err);
    else if (s_s.ran[0]) ImGui::TextDisabled("%u result%s for \"%s\" (%s, %.1f ms)   %s: next", s_s.hits.count, s_s.hits.count == 1 ? "" : "s",
                                             s_s.ran, MODE_NAMES[s_s.ran_mode], s_s.ms, cmd_keys(CMD_SEARCH_NEXT, keys, sizeof(keys)));
    else ImGui::TextDisabled("Alt+B bytes, Alt+T text, Alt+I immediate");
    if (s && s_s.generation != s->generation && s_s.hits.count) ImGui::TextColored(g_pal.warn, "(results from an older analysis)");

    if (s && s->an && s_s.hits.count &&
        ImGui::BeginTable("##hits", 4, ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable | ImGuiTableFlags_SizingFixedFit)) {
        const f32 cw = em * 0.6f;
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("Address", ImGuiTableColumnFlags_WidthFixed, cw * 17);
        ImGui::TableSetupColumn("Kind", ImGuiTableColumnFlags_WidthFixed, cw * 8);
        ImGui::TableSetupColumn("Function / name", ImGuiTableColumnFlags_WidthFixed, cw * 26);
        ImGui::TableSetupColumn("Preview", ImGuiTableColumnFlags_WidthStretch);
        theme_table_headers();
        ImGui::PushFont(ui_mono(), 0.0f);
        ImGuiListClipper clip;
        clip.Begin((int)s_s.hits.count);
        char addr[24], name[256], text[300];
        while (clip.Step()) {
            for (int row = clip.DisplayStart; row < clip.DisplayEnd; ++row) {
                const SearchHit& h = s_s.hits.data[row];
                ImGui::TableNextRow();
                ImGui::TableNextColumn();
                snprintf(addr, sizeof(addr), "%llX", (unsigned long long)ui_va(h.rva));
                ImGui::PushID(row);
                if (ImGui::Selectable(addr, s_s.sel == (u32)row, ImGuiSelectableFlags_SpanAllColumns)) {
                    s_s.sel = (u32)row;
                    ui_navigate(h.rva);
                }
                if (ImGui::IsItemHovered(ImGuiHoveredFlags_DelayNormal)) listing_preview_tooltip(h.rva);
                ImGui::PopID();
                ImGui::TableNextColumn();
                ImGui::TextDisabled("%s", hit_kind_name(h.kind));
                ImGui::TableNextColumn();
                const u32 f = an_func_containing(s->an, h.rva);
                const char* n = f != NONE ? db_func_name(&s->db, s->an, f, name, sizeof(name)) : db_name_at(&s->db, s->an, h.rva, name, sizeof(name));
                ImGui::TextUnformatted(n ? n : "");
                ImGui::TableNextColumn();
                preview(s, h, text, sizeof(text));
                ImGui::TextUnformatted(text);
            }
        }
        if (s_s.next != NONE) {
            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            if (theme_button("More...")) run(true);
        }
        ImGui::PopFont();
        ImGui::EndTable();
    }
    ImGui::End();
}
