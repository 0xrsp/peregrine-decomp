// CFG graph panel (graph_view.h): block text, layout cache, drawing with token colors, click / double-click,
// cursor sync with the listing.
#include "app/graph_view.h"
#include "app/ui.h"
#include "app/graph_canvas.h"
#include "app/hotkeys.h"
#include "core/arena.h"
#include "core/timer.h"
#include "graph/callgraph.h"
#include "imgui.h"
#include <stdio.h>
#include <string.h>

// Names with the user's renames when `a` is the current session's analysis (db_* overlay), else the analysis' own.
static const Database* gv_db(const Analysis* a) {
    const Session* s = ui_ses();
    return s && s->an == a ? &s->db : nullptr;
}
static const char* gv_name_at(const Analysis* a, Rva rva, char* buf, u32 cap) {
    const Database* db = gv_db(a);
    return db ? db_name_at(db, a, rva, buf, cap) : an_name_at(a, rva, buf, cap);
}
static const char* gv_func_name(const Analysis* a, u32 f, char* buf, u32 cap) {
    const Database* db = gv_db(a);
    return db ? db_func_name(db, a, f, buf, cap) : an_func_name(a, f, buf, cap);
}
static u32 gv_format_insn(const Analysis* a, Rva rva, char* buf, u32 cap) {
    const Database* db = gv_db(a);
    return db ? db_format_insn(db, a, rva, buf, cap) : an_format_insn(a, rva, buf, cap);
}

static constexpr u32 CACHE_SLOTS = 6;
static constexpr u32 MAX_AUTO_BLOCKS = 10000;     // bigger functions wait for a click (layout may take a while)

namespace {
struct GLine {
    Rva rva;                    // instruction (or block start for the header)
    const char* text;
    u16 len;
    u8 header;                  // block label line
    u8 flow;                    // InsnFlow (token colors)
};

// One laid-out function, owning its arena.
struct CfgLayout {
    Arena arena;
    bool valid;
    u32 generation, func;
    f32 font_px;
    bool addresses;
    u64 stamp;                  // last use (LRU)
    FlowGraph fg;
    Layout L;
    GLine* lines;
    u32* node_line;             // [block_count + 1]: first line of each block
    ImU32* edge_col;
    f32* edge_w;
    ImU32* mini_col;
    f32 char_w, line_h, pad;
    f64 ms;                     // layout time
};
}  // namespace

static CfgLayout s_cache[CACHE_SLOTS];
static u64 s_stamp;

// View state of the panel.
namespace {
struct GraphViewState {
    GraphCanvas canvas;
    const CfgLayout* shown;     // layout the canvas position belongs to (identity: generation, func, font, addresses)
    u32 shown_gen, shown_func;
    f32 shown_px;
    bool shown_addr;
    Rva last_cursor;
    bool reveal;
    bool addresses;
    u32 force_func;             // user asked to lay out a huge function
    char state[256];
};
}  // namespace
static GraphViewState s_gv = { { 0.0f, ImVec2(0, 0), true }, nullptr, 0, NONE, 0.0f, false, RVA_NONE, false, false, NONE, {} };

static const ImU32 COL_NODE_BG = IM_COL32(32, 35, 41, 255);
static const ImU32 COL_NODE_BORDER = IM_COL32(78, 84, 96, 255);
static const ImU32 COL_NODE_CURRENT = IM_COL32(255, 196, 90, 255);
static const ImU32 COL_CURSOR_LINE = IM_COL32(70, 90, 130, 150);
static const ImU32 COL_EDGE_TRUE = IM_COL32(80, 190, 95, 255);
static const ImU32 COL_EDGE_FALSE = IM_COL32(220, 85, 80, 255);
static const ImU32 COL_EDGE_JUMP = IM_COL32(95, 140, 235, 255);

static ImU32 edge_color(u8 kind, bool lit) {
    ImU32 c;
    switch (kind) {
        case EDGE_COND_TAKEN: c = COL_EDGE_TRUE; break;
        case EDGE_COND_FALL: c = COL_EDGE_FALSE; break;
        default: c = COL_EDGE_JUMP; break;
    }
    if (!lit) return c;
    // Brighter: halfway to white.
    const u32 r = (c >> IM_COL32_R_SHIFT) & 0xFF, g = (c >> IM_COL32_G_SHIFT) & 0xFF, b = (c >> IM_COL32_B_SHIFT) & 0xFF;
    return IM_COL32((r + 255) / 2, (g + 255) / 2, (b + 255) / 2, 255);
}

// ---- layout cache ------------------------------------------------------------------------------------

static u32 hex_digits(u64 v) {
    u32 n = 1;
    while (v >>= 4) ++n;
    return n;
}

static bool build_layout(CfgLayout* e, const Analysis* a, u32 func, ImFont* font, f32 font_px, bool addresses) {
    if (!e->arena.base && !arena_init(&e->arena, 1 * GiB)) return false;
    arena_reset(&e->arena);
    e->valid = false;
    const f64 t0 = timer_now();
    const Func& fn = a->funcs[func];
    const Image* img = &a->prog->img;
    if (!flowgraph_build(&e->fg, a, func, &e->arena)) return false;
    const u32 nb = e->fg.block_count;

    e->char_w = font ? font->CalcTextSizeA(font_px, 1e9f, 0.0f, "M").x : font_px * 0.6f;
    e->line_h = font_px + 1.0f;
    e->pad = font_px * 0.45f;
    u32 total_lines = 0;
    for (u32 b = 0; b < nb; ++b) total_lines += 1 + a->blocks[fn.first_block + b].insn_count;
    e->lines = arena_push_array<GLine>(&e->arena, total_lines + 1);
    e->node_line = arena_push_array<u32>(&e->arena, nb + 1);
    LayoutSize* sizes = arena_push_array<LayoutSize>(&e->arena, nb + 1);
    if (!e->lines || !e->node_line || !sizes) return false;

    const u32 digits = hex_digits(img->base + img->mem_size);
    char text[320], insn[256], name[256];
    u32 nl = 0;
    for (u32 b = 0; b < nb; ++b) {
        const Block& blk = a->blocks[fn.first_block + b];
        e->node_line[b] = nl;
        u32 max_chars = 0;
        // Header: the function name on the entry block, loc_ labels elsewhere.
        const char* label = gv_name_at(a, blk.start, name, sizeof(name));
        int n = snprintf(text, sizeof(text), "%s:", label ? label : "?");
        if (n < 0) n = 0;
        if ((u32)n >= sizeof(text)) n = sizeof(text) - 1;
        e->lines[nl++] = { blk.start, arena_strdup(&e->arena, text, (u64)n), (u16)n, 1, FLOW_NONE };
        max_chars = (u32)n;
        for (u32 i = 0; i < blk.insn_count; ++i) {
            const Insn& in = a->insns[blk.first_insn + i];
            gv_format_insn(a, in.rva, insn, sizeof(insn));
            if (addresses) n = snprintf(text, sizeof(text), "%0*llX  %s", (int)digits, (unsigned long long)(img->base + in.rva), insn);
            else n = snprintf(text, sizeof(text), "%s", insn);
            if (n < 0) n = 0;
            if ((u32)n >= sizeof(text)) n = sizeof(text) - 1;
            e->lines[nl++] = { in.rva, arena_strdup(&e->arena, text, (u64)n), (u16)n, 0, in.flow };
            if ((u32)n > max_chars) max_chars = (u32)n;
        }
        const u32 lines = nl - e->node_line[b];
        sizes[b] = { (f32)max_chars * e->char_w + 2.0f * e->pad, (f32)lines * e->line_h + 2.0f * e->pad };
    }
    e->node_line[nb] = nl;

    LayoutParams p = layout_default_params();
    p.node_gap = e->char_w * 4.0f;
    p.layer_gap = e->line_h * 2.0f;
    p.track_gap = e->line_h * 0.6f;
    p.margin = e->line_h * 2.0f;
    if (!layout_graph(&e->L, &e->arena, sizes, nb, e->fg.edges, e->fg.edge_count, e->fg.entry, &p)) return false;

    e->edge_col = arena_push_array<ImU32>(&e->arena, e->fg.edge_count + 1);
    e->edge_w = arena_push_array<f32>(&e->arena, e->fg.edge_count + 1);
    e->mini_col = arena_push_array<ImU32>(&e->arena, nb + 1);
    if (!e->edge_col || !e->edge_w || !e->mini_col) return false;
    e->ms = (timer_now() - t0) * 1000.0;
    e->generation = 0;
    e->func = func;
    e->font_px = font_px;
    e->addresses = addresses;
    e->valid = true;
    return true;
}

static CfgLayout* get_layout(const Analysis* a, u32 generation, u32 func, ImFont* font, f32 font_px, bool addresses) {
    for (u32 i = 0; i < CACHE_SLOTS; ++i) {
        CfgLayout* e = &s_cache[i];
        if (e->valid && e->generation == generation && e->func == func && e->font_px == font_px && e->addresses == addresses) {
            e->stamp = ++s_stamp;
            return e;
        }
    }
    // Reuse an empty slot, else one of an older generation, else the least recently used.
    CfgLayout* slot = nullptr;
    for (u32 i = 0; i < CACHE_SLOTS && !slot; ++i)
        if (!s_cache[i].valid) slot = &s_cache[i];
    for (u32 i = 0; i < CACHE_SLOTS && !slot; ++i)
        if (s_cache[i].generation != generation) slot = &s_cache[i];
    if (!slot) {
        slot = &s_cache[0];
        for (u32 i = 1; i < CACHE_SLOTS; ++i)
            if (s_cache[i].stamp < slot->stamp) slot = &s_cache[i];
    }
    if (!build_layout(slot, a, func, font, font_px, addresses)) { slot->valid = false; return nullptr; }
    slot->generation = generation;
    slot->stamp = ++s_stamp;
    return slot;
}

// ---- drawing -----------------------------------------------------------------------------------------

static bool is_ident_char(char ch) {
    return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_' || ch == '@' ||
           ch == '$' || ch == '?' || ch == '.' || ch == '!';
}

static bool is_register(const char* s, u32 n) {
    static const char* const regs[] = {
        "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "rip", "eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp",
        "eip", "ax", "bx", "cx", "dx", "si", "di", "bp", "sp", "al", "bl", "cl", "dl", "ah", "bh", "ch", "dh", "sil", "dil",
        "bpl", "spl", "cs", "ds", "es", "fs", "gs", "ss", "st",
    };
    if (n >= 2 && n <= 5 && s[0] == 'r' && s[1] >= '0' && s[1] <= '9') return true;            // r8..r15[dwb]
    if (n >= 4 && n <= 6 && (s[0] == 'x' || s[0] == 'y' || s[0] == 'z') && s[1] == 'm' && s[2] == 'm') return true;
    if (n >= 3 && n <= 4 && (s[0] == 'k' || (s[0] == 'm' && s[1] == 'm') || (s[0] == 'c' && s[1] == 'r') || (s[0] == 'd' && s[1] == 'r')) &&
        s[n - 1] >= '0' && s[n - 1] <= '9')
        return true;
    for (const char* r : regs)
        if (strlen(r) == n && !memcmp(r, s, n)) return true;
    return false;
}

static bool is_size_word(const char* s, u32 n) {
    static const char* const words[] = { "byte", "word", "dword", "qword", "tbyte", "fword", "xmmword", "ymmword", "zmmword",
                                         "ptr", "short", "near", "far", "rep", "repe", "repne", "lock", "bnd", "notrack" };
    for (const char* w : words)
        if (strlen(w) == n && !memcmp(w, s, n)) return true;
    return false;
}

static ImU32 flow_col(u8 flow) {
    switch (flow) {
        case FLOW_CALL: case FLOW_CALL_IND: case FLOW_CALL_NORET: return IM_COL32(140, 199, 255, 255);
        case FLOW_JMP: case FLOW_JCC: case FLOW_JMP_IND: case FLOW_JMP_TABLE: return IM_COL32(242, 204, 115, 255);
        case FLOW_RET: return IM_COL32(255, 140, 140, 255);
        case FLOW_TRAP: case FLOW_INVALID: return IM_COL32(140, 140, 140, 255);
        default: return IM_COL32(225, 228, 232, 255);
    }
}

// One text line with token colors: address (dim), mnemonic (by flow), registers, numbers, names, punctuation.
static void draw_line(ImDrawList* dl, ImFont* font, f32 px, f32 adv, ImVec2 pos, const GLine& ln, bool addresses, bool func_header) {
    const char* s = ln.text;
    const u32 n = ln.len;
    if (ln.header) {
        dl->AddText(font, px, pos, func_header ? IM_COL32(255, 209, 115, 255) : IM_COL32(140, 217, 140, 255), s, s + n);
        return;
    }
    u32 i = 0;
    if (addresses) {
        while (i < n && s[i] != ' ') ++i;
        dl->AddText(font, px, pos, IM_COL32(120, 126, 136, 255), s, s + i);
        while (i < n && s[i] == ' ') ++i;
    }
    bool mnemonic = true;
    while (i < n) {
        const u32 start = i;
        ImU32 col;
        if (s[i] == ' ') {
            while (i < n && s[i] == ' ') ++i;
            continue;
        }
        if (is_ident_char(s[i])) {
            while (i < n && is_ident_char(s[i])) ++i;
            const u32 len = i - start;
            if (mnemonic) {
                col = flow_col(ln.flow);
                if (!is_size_word(s + start, len)) mnemonic = false;      // prefixes (rep, lock) keep the color going
            } else if (s[start] >= '0' && s[start] <= '9') col = IM_COL32(181, 206, 168, 255);
            else if (is_register(s + start, len)) col = IM_COL32(156, 220, 254, 255);
            else if (is_size_word(s + start, len)) col = IM_COL32(128, 134, 145, 255);
            else col = IM_COL32(220, 170, 240, 255);
        } else {
            ++i;
            col = IM_COL32(160, 165, 175, 255);
        }
        dl->AddText(font, px, ImVec2(pos.x + (f32)start * adv, pos.y), col, s + start, s + i);
    }
}

static u32 block_at(const CfgLayout* e, ImVec2 p) {
    for (u32 i = 0; i < e->L.node_count; ++i) {
        const LayoutRect& r = e->L.nodes[i];
        if (p.x >= r.x && p.x < r.x + r.w && p.y >= r.y && p.y < r.y + r.h) return i;
    }
    return NONE;
}

// Line of the instruction containing `rva` (or NONE) and its block.
static u32 line_of(const CfgLayout* e, const Analysis* a, Rva rva, u32* block) {
    const u32 ii = an_insn_containing(a, rva);
    if (ii == NONE) return NONE;
    const u32 gb = a->insns[ii].block;
    const Func& fn = a->funcs[e->func];
    if (gb == NONE || gb < fn.first_block || gb - fn.first_block >= fn.block_count) return NONE;
    const u32 b = gb - fn.first_block;
    *block = b;
    const Rva at = a->insns[ii].rva;
    for (u32 l = e->node_line[b] + 1; l < e->node_line[b + 1]; ++l)
        if (e->lines[l].rva == at) return l;
    return NONE;
}

static void line_rect(const CfgLayout* e, u32 block, u32 line, f32* x, f32* y, f32* w, f32* h) {
    const LayoutRect& r = e->L.nodes[block];
    *x = r.x;
    *y = r.y + e->pad + (f32)(line - e->node_line[block]) * e->line_h;
    *w = r.w;
    *h = e->line_h;
}

void graph_view_reveal() {
    s_gv.reveal = true;
}

void graph_view_state(char* buf, u32 cap) {
    snprintf(buf, cap, "%s", s_gv.state[0] ? s_gv.state : "graph=-");
}

bool graph_view_draw(const char* title, const Analysis* a, u32 generation, ImFont* mono, GraphNav* nav) {
    nav->select = nav->jump = RVA_NONE;
    const bool open = ImGui::Begin(title, nullptr, ImGuiWindowFlags_NoFocusOnAppearing);
    const bool focused = ImGui::IsWindowFocused(ImGuiFocusedFlags_ChildWindows | ImGuiFocusedFlags_NoPopupHierarchy);
    if (!open) { ImGui::End(); return focused; }
    GraphViewState& v = s_gv;
    if (!a) {
        ImGui::TextDisabled("No analysis yet.");
        ImGui::End();
        return focused;
    }
    const u32 f = an_func_containing(a, nav->cursor);
    if (f == NONE) {
        ImGui::TextDisabled("The cursor is not inside a function.");
        snprintf(v.state, sizeof(v.state), "graph=-");
        ImGui::End();
        return focused;
    }
    char name[256];
    const Func& fn = a->funcs[f];
    if (fn.block_count > MAX_AUTO_BLOCKS && v.force_func != f) {
        ImGui::Text("%s has %u blocks.", gv_func_name(a, f, name, sizeof(name)), fn.block_count);
        if (ImGui::Button("Lay out anyway")) v.force_func = f;
        ImGui::End();
        return focused;
    }

    // Toolbar.
    ImGui::TextUnformatted(gv_func_name(a, f, name, sizeof(name)));
    ImGui::SameLine();
    ImGui::TextDisabled(v.canvas.scale < 0.1f ? "%u blocks  %.1f%%" : "%u blocks  %.0f%%", fn.block_count, v.canvas.scale * 100.0f);
    ImGui::SameLine();
    if (ImGui::SmallButton("Fit")) canvas_command(&v.canvas, CMD_GRAPH_FIT);
    ImGui::SameLine();
    if (ImGui::SmallButton("100%")) canvas_command(&v.canvas, CMD_GRAPH_ZOOM_100);
    ImGui::SameLine();
    ImGui::Checkbox("Overview", &v.canvas.overview);
    ImGui::SameLine();
    ImGui::Checkbox("Addresses", &v.addresses);

    ImGui::PushFont(mono, 0.0f);
    const f32 font_px = ImGui::GetFontSize();
    ImFont* font = ImGui::GetFont();
    CfgLayout* e = get_layout(a, generation, f, font, font_px, v.addresses);
    if (!e) {
        ImGui::PopFont();
        ImGui::TextDisabled("Out of memory laying out the graph.");
        ImGui::End();
        return focused;
    }
    GraphCanvas& c = v.canvas;
    canvas_begin(&c, "##cfg", e->L.width, e->L.height);

    // Cursor line, and where the view should go.
    u32 cur_block = NONE;
    const u32 cur_line = line_of(e, a, nav->cursor, &cur_block);
    const bool new_layout = v.shown_gen != generation || v.shown_func != f || v.shown_px != font_px || v.shown_addr != v.addresses;
    const bool new_func = v.shown_func != f || v.shown_gen != generation;
    if (new_layout || nav->cursor != v.last_cursor || v.reveal) {
        f32 lx, ly, lw, lh;
        if (new_func && nav->cursor == fn.start && e->fg.block_count) {
            const LayoutRect& r = e->L.nodes[e->fg.entry];
            canvas_top_on(&c, r.x + r.w * 0.5f, r.y);
        } else if (cur_line != NONE) {
            line_rect(e, cur_block, cur_line, &lx, &ly, &lw, &lh);
            if (new_layout || !canvas_visible(&c, lx, ly, lw < c.size.x / c.scale ? lw : 1.0f, lh, true))
                canvas_center_on(&c, lx + lw * 0.5f, ly + lh * 0.5f);
        }
        v.shown_gen = generation;
        v.shown_func = f;
        v.shown_px = font_px;
        v.shown_addr = v.addresses;
        v.last_cursor = nav->cursor;
        v.reveal = false;
    }

    // Edges: colored by kind, back edges thicker, edges of the cursor's block lit.
    for (u32 i = 0; i < e->L.edge_count; ++i) {
        const LayoutEdge& le = e->L.edges[i];
        const bool lit = cur_block != NONE && (le.from == cur_block || le.to == cur_block);
        e->edge_col[i] = edge_color(e->fg.kinds[i], lit);
        e->edge_w[i] = (lit ? 2.5f : 1.2f) + ((le.flags & (LE_BACK | LE_SELF)) ? 1.0f : 0.0f);
    }
    canvas_draw_edges(&c, &e->L, e->edge_col, e->edge_w);

    // Blocks.
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const f32 text_px = (f32)(int)(font_px * c.scale);
    const bool text = text_px >= 5.0f;
    const f32 adv = e->char_w * (text ? text_px / font_px : c.scale);
    const f32 lh = e->line_h * c.scale;
    for (u32 b = 0; b < e->L.node_count; ++b) {
        const LayoutRect& r = e->L.nodes[b];
        e->mini_col[b] = b == cur_block ? COL_NODE_CURRENT : IM_COL32(150, 155, 165, 255);
        if (!canvas_visible(&c, r.x, r.y, r.w, r.h)) continue;
        const ImVec2 p0 = canvas_to_screen(&c, r.x, r.y), p1 = canvas_to_screen(&c, r.x + r.w, r.y + r.h);
        dl->AddRectFilled(p0, p1, COL_NODE_BG, 2.0f);
        const f32 x0 = p0.x + e->pad * c.scale;
        const u32 first = e->node_line[b], last = e->node_line[b + 1];
        // Only the lines inside the canvas.
        const f32 top = p0.y + e->pad * c.scale;
        u32 l0 = first, l1 = last;
        if (top < c.pos.y) l0 = first + (u32)((c.pos.y - top) / lh);
        if (top + (f32)(last - first) * lh > c.pos.y + c.size.y) l1 = first + (u32)((c.pos.y + c.size.y - top) / lh) + 1;
        if (l1 > last) l1 = last;
        for (u32 l = l0; l < l1; ++l) {
            const f32 y = top + (f32)(l - first) * lh;
            if (l == cur_line) dl->AddRectFilled(ImVec2(p0.x + 1, y), ImVec2(p1.x - 1, y + lh), COL_CURSOR_LINE);
            if (text) {
                draw_line(dl, font, text_px, adv, ImVec2(x0, y), e->lines[l], v.addresses, b == e->fg.entry);
            } else if (lh >= 1.5f) {
                const ImU32 col = e->lines[l].header ? IM_COL32(140, 200, 140, 160) : IM_COL32(170, 175, 185, 110);
                dl->AddRectFilled(ImVec2(x0, y + lh * 0.25f), ImVec2(x0 + (f32)e->lines[l].len * adv, y + lh * 0.75f), col);
            }
        }
        dl->AddRect(p0, p1, b == cur_block ? COL_NODE_CURRENT : COL_NODE_BORDER, 2.0f, b == cur_block ? 2.0f : 1.0f);
    }

    // Click: move the cursor to the line; double-click: follow the instruction's target.
    if (c.clicked) {
        const u32 b = block_at(e, c.click_at);
        if (b != NONE) {
            const LayoutRect& r = e->L.nodes[b];
            const i32 row = (i32)((c.click_at.y - r.y - e->pad) / e->line_h);
            const u32 count = e->node_line[b + 1] - e->node_line[b];
            const u32 l = e->node_line[b] + (row < 0 ? 0 : (u32)row >= count ? count - 1 : (u32)row);
            const Rva rva = e->lines[l].rva;
            nav->select = rva;
            v.last_cursor = rva;
            if (c.double_clicked && !e->lines[l].header) {
                const u32 ii = an_insn_at(a, rva);
                if (ii != NONE && a->insns[ii].target != RVA_NONE) nav->jump = a->insns[ii].target;
            }
        }
    }
    canvas_end(&c, &e->L, e->mini_col);
    ImGui::PopFont();
    snprintf(v.state, sizeof(v.state), "graph_func=%s blocks=%u edges=%u layers=%u crossings=%u scale=%.2f layout_ms=%.2f cur_block=%d canvas=%.0fx%.0f scroll=%.0f,%.0f",
             gv_func_name(a, f, name, sizeof(name)), e->fg.block_count, e->fg.edge_count, e->L.layer_count, e->L.crossings, c.scale,
             e->ms, cur_block == NONE ? -1 : (int)cur_block, c.size.x, c.size.y, c.scroll.x, c.scroll.y);
    ImGui::End();
    return focused;
}
