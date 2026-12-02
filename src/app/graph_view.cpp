// CFG graph panel (graph_view.h): block text (the listing's tokens, user names and comments), layout cache, node
// dragging, saved view per function, drawing, click / double-click, cursor sync with the listing.
#include "app/graph_view.h"
#include "app/decomp_pool.h"
#include "app/emu_ui.h"
#include "app/graph_canvas.h"
#include "app/hotkeys.h"
#include "app/listing.h"
#include "app/theme.h"
#include "app/ui.h"
#include "core/arena.h"
#include "core/timer.h"
#include "core/vec.h"
#include "graph/callgraph.h"
#include "imgui.h"
#include <stdio.h>
#include <string.h>

static constexpr u32 CACHE_SLOTS = 6;
static constexpr u32 MAX_AUTO_BLOCKS = 10000;     // bigger functions wait for a click (layout may take a while)
static constexpr u32 SAVED_VIEWS = 64;
static constexpr u32 COMMENT_LINES = 4;           // lines shown of a multi-line comment
static constexpr u32 LINE_MAX = 300;

// The session whose analysis is `a` (names, comments, listing tokens come from it), or null.
static Session* gv_session(const Analysis* a) {
    Session* s = ui_ses();
    return s && s->an == a ? s : nullptr;
}

static const char* gv_func_name(const Analysis* a, u32 f, char* buf, u32 cap) {
    const Session* s = gv_session(a);
    return s ? db_func_name(&s->db, a, f, buf, cap) : an_func_name(a, f, buf, cap);
}

enum GLineKind : u8 { LN_HEADER, LN_COMMENT, LN_INSN };

namespace {
struct GTok {
    u16 start, len;
    u8 kind;                    // LsTokKind
};

namespace {
struct GLine {
    Rva rva;                    // instruction (block start for the header, commented instruction for comments)
    const char* text;
    u16 len;
    u8 kind;                    // GLineKind
    u8 tok_count;
    u32 first_tok;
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
    Layout L;                   // as laid out
    Layout V;                   // as shown: nodes moved by the user and their edges re-routed (== L until something moves)
    LayoutPoint* off;           // per node: the user's offset
    LayoutRect* vnodes;         // V's own arrays once something moved
    LayoutEdge* vedges;
    LayoutPoint* vpoints;
    bool moved, dirty;
    GLine* lines; u32 line_count;
    GTok* toks;
    u32* node_line;             // [block_count + 1]: first line of each block
    ImU32* edge_col;
    f32* edge_w;
    ImU32* mini_col;
    f32 char_w, line_h, pad;
    f64 ms;                     // layout time
};
}  // namespace

struct SavedView {              // where the user left a function's graph
    const Session* ses;
    Rva func;
    ImVec2 center;              // layout coordinates at the canvas center
    f32 scale;
    u64 stamp;
};

struct GraphViewState {
    GraphCanvas canvas;
    u32 shown_gen, shown_func;
    Rva shown_start;
    const Session* shown_ses;
    f32 shown_px;
    bool shown_addr;
    Rva last_cursor;
    bool reveal;
    bool addresses;
    u32 force_func;             // user asked to lay out a huge function
    u32 drag_node;              // node being dragged, NONE
    bool restored;              // the last function switch restored a saved view
    char state[320];
};
}  // namespace

static CfgLayout s_cache[CACHE_SLOTS];
static u64 s_stamp;
static SavedView s_views[SAVED_VIEWS];
static GraphViewState s_gv = { { 0.0f, ImVec2(0, 0), true }, 0, NONE, RVA_NONE, nullptr, 0.0f, false, RVA_NONE, false, false, NONE, NONE, false, {} };

static const ImU32 COL_NODE_CURRENT = IM_COL32(255, 196, 90, 255);
static const ImU32 COL_EDGE_TRUE = IM_COL32(80, 190, 95, 255);
static const ImU32 COL_EDGE_FALSE = IM_COL32(220, 85, 80, 255);
static const ImU32 COL_EDGE_JUMP = IM_COL32(95, 140, 235, 255);
static const ImU32 COL_EDGE_EH = IM_COL32(150, 150, 150, 200);     // bytecode try -> handler

static ImU32 edge_color(u8 kind, bool lit) {
    ImU32 c;
    switch (kind) {
        case EDGE_COND_TAKEN: c = COL_EDGE_TRUE; break;
        case EDGE_COND_FALL: c = COL_EDGE_FALSE; break;
        case EDGE_EH: c = COL_EDGE_EH; break;
        default: c = COL_EDGE_JUMP; break;
    }
    if (!lit) return c;
    // Brighter: halfway to white.
    const u32 r = (c >> IM_COL32_R_SHIFT) & 0xFF, g = (c >> IM_COL32_G_SHIFT) & 0xFF, b = (c >> IM_COL32_B_SHIFT) & 0xFF;
    return IM_COL32((r + 255) / 2, (g + 255) / 2, (b + 255) / 2, 255);
}

// Same colors as the listing (listing_view.cpp).
static ImU32 tok_color(u8 kind) {
    switch (kind) {
        case LT_ADDR: return g_syn.dim;
        case LT_BYTES: case LT_PUNCT: return g_syn.faint;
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
        case LT_SEGMENT: return g_syn.segment;
        case LT_PATCH: return g_syn.patch;
        default: return g_syn.text;
    }
}

// ---- block text --------------------------------------------------------------------------------------

namespace {
struct LineBuilder {
    CfgLayout* e;
    Vec<GLine> lines;
    Vec<GTok> toks;
    u32 max_chars;              // of the current block
    bool oom;
};
}  // namespace

static void add_line(LineBuilder* lb, Rva rva, u8 kind, const char* text, u32 len, const GTok* toks, u32 tok_count) {
    if (len > LINE_MAX) len = LINE_MAX;
    GLine ln = { rva, arena_strdup(&lb->e->arena, text, len), (u16)len, kind, 0, lb->toks.count };
    if (!ln.text) { lb->oom = true; return; }
    for (u32 i = 0; i < tok_count && i < 255; ++i) {
        if (toks[i].start >= len) break;
        GTok t = toks[i];
        if (t.start + t.len > len) t.len = (u16)(len - t.start);
        if (!vec_push(&lb->toks, t)) { lb->oom = true; return; }
        ++ln.tok_count;
    }
    if (!vec_push(&lb->lines, ln)) lb->oom = true;
    if (len > lb->max_chars) lb->max_chars = len;
}

// A user comment as up to COMMENT_LINES "; ..." lines.
static void add_comment(LineBuilder* lb, Rva rva, const char* c) {
    for (u32 n = 0; c && *c && n < COMMENT_LINES; ++n) {
        const char* end = strchr(c, '\n');
        const u32 len = end ? (u32)(end - c) : (u32)strlen(c);
        char buf[LINE_MAX + 8];
        const int w = snprintf(buf, sizeof(buf), "; %.*s%s", (int)(len < LINE_MAX ? len : LINE_MAX), c,
                               n + 1 == COMMENT_LINES && end ? " ..." : "");
        const u32 bl = w < 0 ? 0 : (u32)w >= sizeof(buf) ? (u32)sizeof(buf) - 1 : (u32)w;
        const GTok t = { 0, (u16)bl, LT_COMMENT };
        add_line(lb, rva, LN_COMMENT, buf, bl, &t, 1);
        c = end ? end + 1 : nullptr;
    }
}

// One instruction line from the listing's formatter: optional address, the instruction, an EOL comment (padding
// before it squeezed to two spaces). Without a listing index: plain text.
static void add_insn(LineBuilder* lb, Session* s, const Analysis* a, const Insn& in, bool addresses) {
    char text[LINE_MAX + 8];
    GTok toks[LINE_TOKS_MAX];
    u32 n = 0, nt = 0;
    if (s && s->lix && s->lix->an == a) {
        static LsLineText t;            // UI thread only; large
        const LsLine ln = { in.rva, in.len, LK_INSN, 0, 0 };
        const ListingFormat fmt = { false };
        listing_format(s->lix, &ln, &fmt, &t);
        auto put = [&](const LsTok& k, const char* gap, u32 gap_len) {
            if (n + gap_len + k.len >= LINE_MAX) return;
            memcpy(text + n, gap, gap_len);
            n += gap_len;
            toks[nt++] = { (u16)n, k.len, k.kind };
            memcpy(text + n, t.text + k.start, k.len);
            n += k.len;
        };
        u32 prev_end = NONE;
        for (u32 i = 0; i < t.tok_count && nt < LINE_TOKS_MAX; ++i) {
            const LsTok& k = t.toks[i];
            if (k.start < t.body_col) {
                if (addresses && (k.kind == LT_ADDR || k.kind == LT_PATCH) && !n) put(k, "", 0);
                continue;
            }
            if (prev_end == NONE) put(k, "  ", n ? 2 : 0);
            else if (k.kind == LT_COMMENT) put(k, "  ", 2);
            else put(k, t.text + prev_end, k.start > prev_end ? k.start - prev_end : 0);
            prev_end = k.start + k.len;
        }
    } else {
        char insn[256];
        if (s) db_format_insn(&s->db, a, in.rva, insn, sizeof(insn));
        else an_format_insn(a, in.rva, insn, sizeof(insn));
        const int w = addresses ? snprintf(text, sizeof(text), "%llX  %s", (unsigned long long)program_va(a->prog, in.rva), insn)
                                : snprintf(text, sizeof(text), "%s", insn);
        n = w < 0 ? 0 : (u32)w >= sizeof(text) ? (u32)sizeof(text) - 1 : (u32)w;
    }
    text[n] = 0;
    add_line(lb, in.rva, LN_INSN, text, n, toks, nt);
}

static bool build_layout(CfgLayout* e, const Analysis* a, u32 func, ImFont* font, f32 font_px, bool addresses) {
    if (!e->arena.base && !arena_init(&e->arena, 1 * GiB)) return false;
    arena_reset(&e->arena);
    e->valid = e->moved = e->dirty = false;
    e->vnodes = nullptr;
    e->vedges = nullptr;
    e->vpoints = nullptr;
    const f64 t0 = timer_now();
    const Func& fn = a->funcs[func];
    Session* s = gv_session(a);
    const Database* db = s ? &s->db : nullptr;
    if (!flowgraph_build(&e->fg, a, func, &e->arena)) return false;
    const u32 nb = e->fg.block_count;
    e->char_w = font ? font->CalcTextSizeA(font_px, 1e9f, 0.0f, "M").x : font_px * 0.6f;
    e->line_h = font_px + 1.0f;
    e->pad = font_px * 0.45f;
    e->node_line = arena_push_array<u32>(&e->arena, nb + 1);
    LayoutSize* sizes = arena_push_array<LayoutSize>(&e->arena, nb + 1);
    if (!e->node_line || !sizes) return false;

    LineBuilder lb = { e, {}, {}, 0, false };
    char name[256], text[LINE_MAX + 8];
    for (u32 b = 0; b < nb && !lb.oom; ++b) {
        const Block& blk = a->blocks[fn.first_block + b];
        e->node_line[b] = lb.lines.count;
        lb.max_chars = 0;
        // Header: the (user) name of the block, then the function comment on the entry block.
        const char* label = db ? db_name_at(db, a, blk.start, name, sizeof(name)) : an_name_at(a, blk.start, name, sizeof(name));
        const int w = snprintf(text, sizeof(text), "%s:", label ? label : "?");
        const u32 len = w < 0 ? 0 : (u32)w >= sizeof(text) ? (u32)sizeof(text) - 1 : (u32)w;
        const GTok ht = { 0, (u16)(len ? len - 1 : 0), (u8)(blk.start == fn.start ? LT_FUNC : LT_LABEL) };
        add_line(&lb, blk.start, LN_HEADER, text, len, &ht, 1);
        if (db && blk.start == fn.start) add_comment(&lb, blk.start, db_comment_at(db, blk.start, CMT_FUNC));
        for (u32 i = 0; i < blk.insn_count; ++i) {
            const Insn& in = a->insns[blk.first_insn + i];
            if (db && i > 0) {             // a user label inside the block
                if (const char* user = db_user_name(db, in.rva)) {
                    const int uw = snprintf(text, sizeof(text), "%s:", user);
                    const u32 ul = uw < 0 ? 0 : (u32)uw >= sizeof(text) ? (u32)sizeof(text) - 1 : (u32)uw;
                    const GTok ut = { 0, (u16)(ul ? ul - 1 : 0), LT_LABEL };
                    add_line(&lb, in.rva, LN_HEADER, text, ul, &ut, 1);
                }
            }
            if (db) add_comment(&lb, in.rva, db_comment_at(db, in.rva, CMT_PRE));
            add_insn(&lb, s, a, in, addresses);
        }
        const u32 lines = lb.lines.count - e->node_line[b];
        sizes[b] = { (f32)lb.max_chars * e->char_w + 2.0f * e->pad, (f32)lines * e->line_h + 2.0f * e->pad };
    }
    bool ok = !lb.oom;
    if (ok) {
        e->node_line[nb] = lb.lines.count;
        e->line_count = lb.lines.count;
        e->lines = arena_push_array<GLine>(&e->arena, lb.lines.count + 1);
        e->toks = arena_push_array<GTok>(&e->arena, lb.toks.count + 1);
        ok = e->lines && e->toks;
        if (ok) {
            if (lb.lines.count) memcpy(e->lines, lb.lines.data, lb.lines.count * sizeof(GLine));
            if (lb.toks.count) memcpy(e->toks, lb.toks.data, lb.toks.count * sizeof(GTok));
        }
    }
    vec_free(&lb.lines);
    vec_free(&lb.toks);
    if (!ok) return false;

    LayoutParams p = layout_default_params();
    p.node_gap = e->char_w * 4.0f;
    p.layer_gap = e->line_h * 2.0f;
    p.track_gap = e->line_h * 0.6f;
    p.margin = e->line_h * 2.0f;
    if (!layout_graph(&e->L, &e->arena, sizes, nb, e->fg.edges, e->fg.edge_count, e->fg.entry, &p)) return false;
    e->V = e->L;
    e->off = arena_push_array<LayoutPoint>(&e->arena, nb + 1);
    e->edge_col = arena_push_array<ImU32>(&e->arena, e->fg.edge_count + 1);
    e->edge_w = arena_push_array<f32>(&e->arena, e->fg.edge_count + 1);
    e->mini_col = arena_push_array<ImU32>(&e->arena, nb + 1);
    if (!e->off || !e->edge_col || !e->edge_w || !e->mini_col) return false;
    e->ms = (timer_now() - t0) * 1000.0;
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

// ---- moved nodes -------------------------------------------------------------------------------------

// Rebuilds the shown layout V: moved nodes at their offsets; edges touching a moved node re-routed as a simple
// orthogonal connector (down, across, down; or around the right side when the target isn't below).
static bool rebuild_view(CfgLayout* e) {
    e->dirty = false;
    if (!e->moved) { e->V = e->L; return true; }
    const Layout& L = e->L;
    Layout& V = e->V;
    if (!e->vnodes) {                   // first move: own arrays for V
        e->vnodes = arena_push_array<LayoutRect>(&e->arena, L.node_count + 1);
        e->vedges = arena_push_array<LayoutEdge>(&e->arena, L.edge_count + 1);
        e->vpoints = arena_push_array<LayoutPoint>(&e->arena, (u64)L.point_count + 6ull * L.edge_count + 1);
        if (!e->vnodes || !e->vedges || !e->vpoints) { e->vnodes = nullptr; V = L; e->moved = false; return false; }
    }
    V = L;
    V.nodes = e->vnodes;
    V.edges = e->vedges;
    V.points = e->vpoints;
    f32 w = L.width, h = L.height;
    for (u32 i = 0; i < L.node_count; ++i) {
        V.nodes[i] = L.nodes[i];
        V.nodes[i].x += e->off[i].x;
        V.nodes[i].y += e->off[i].y;
        if (V.nodes[i].x + V.nodes[i].w + e->line_h > w) w = V.nodes[i].x + V.nodes[i].w + e->line_h;
        if (V.nodes[i].y + V.nodes[i].h + e->line_h > h) h = V.nodes[i].y + V.nodes[i].h + e->line_h;
    }
    V.width = w;
    V.height = h;
    u32 np = 0;
    const f32 gap = e->line_h;
    for (u32 k = 0; k < L.edge_count; ++k) {
        const LayoutEdge& le = L.edges[k];
        V.edges[k] = le;
        V.edges[k].first_point = np;
        const LayoutPoint* p = L.points + le.first_point;
        const bool touched = le.point_count >= 2 && (e->off[le.from].x != 0.0f || e->off[le.from].y != 0.0f ||
                                                     e->off[le.to].x != 0.0f || e->off[le.to].y != 0.0f);
        if (!touched) {
            for (u32 i = 0; i < le.point_count; ++i) V.points[np++] = p[i];
        } else {
            const LayoutRect& S = V.nodes[le.from];
            const LayoutRect& D = V.nodes[le.to];
            const f32 sx = p[0].x - L.nodes[le.from].x + S.x, tx = p[le.point_count - 1].x - L.nodes[le.to].x + D.x;
            const f32 sb = S.y + S.h, dt = D.y;
            V.points[np++] = { sx, sb };
            if (dt - sb >= 2.0f * gap) {
                const f32 ym = (sb + dt) * 0.5f;
                if (sx != tx) { V.points[np++] = { sx, ym }; V.points[np++] = { tx, ym }; }
            } else {
                const f32 xr = (S.x + S.w > D.x + D.w ? S.x + S.w : D.x + D.w) + gap;
                V.points[np++] = { sx, sb + gap };
                V.points[np++] = { xr, sb + gap };
                V.points[np++] = { xr, dt - gap };
                V.points[np++] = { tx, dt - gap };
            }
            V.points[np++] = { tx, dt };
        }
        V.edges[k].point_count = np - V.edges[k].first_point;
    }
    V.point_count = np;
    return true;
}

// ---- saved views -------------------------------------------------------------------------------------

static void save_view(const Session* ses, Rva func, const GraphCanvas* c) {
    if (func == RVA_NONE || c->scale <= 0.0f) return;
    SavedView* slot = &s_views[0];
    for (u32 i = 0; i < SAVED_VIEWS; ++i) {
        if (s_views[i].ses == ses && s_views[i].func == func) { slot = &s_views[i]; break; }
        if (s_views[i].stamp < slot->stamp) slot = &s_views[i];
    }
    slot->ses = ses;
    slot->func = func;
    slot->center = ImVec2(c->scroll.x + c->size.x * 0.5f / c->scale, c->scroll.y + c->size.y * 0.5f / c->scale);
    slot->scale = c->scale;
    slot->stamp = ++s_stamp;
}

static const SavedView* find_view(const Session* ses, Rva func) {
    for (u32 i = 0; i < SAVED_VIEWS; ++i)
        if (s_views[i].stamp && s_views[i].ses == ses && s_views[i].func == func) return &s_views[i];
    return nullptr;
}

// ---- drawing -----------------------------------------------------------------------------------------

static void draw_line(ImDrawList* dl, ImFont* font, f32 px, f32 adv, ImVec2 pos, const CfgLayout* e, const GLine& ln) {
    if (!ln.tok_count) {
        dl->AddText(font, px, pos, g_syn.text, ln.text, ln.text + ln.len);
        return;
    }
    u32 at = 0;
    for (u32 i = 0; i < ln.tok_count; ++i) {
        const GTok& t = e->toks[ln.first_tok + i];
        if (t.start > at) dl->AddText(font, px, ImVec2(pos.x + (f32)at * adv, pos.y), g_syn.faint, ln.text + at, ln.text + t.start);
        dl->AddText(font, px, ImVec2(pos.x + (f32)t.start * adv, pos.y), tok_color(t.kind), ln.text + t.start, ln.text + t.start + t.len);
        at = t.start + t.len;
    }
    if (at < ln.len) dl->AddText(font, px, ImVec2(pos.x + (f32)at * adv, pos.y), g_syn.faint, ln.text + at, ln.text + ln.len);
}

static u32 block_at(const CfgLayout* e, ImVec2 p) {
    for (u32 i = e->V.node_count; i-- > 0;) {      // topmost (last drawn) first
        const LayoutRect& r = e->V.nodes[i];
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
    for (u32 l = e->node_line[b]; l < e->node_line[b + 1]; ++l)
        if (e->lines[l].kind == LN_INSN && e->lines[l].rva == at) return l;
    return NONE;
}

static void line_rect(const CfgLayout* e, u32 block, u32 line, f32* x, f32* y, f32* w, f32* h) {
    const LayoutRect& r = e->V.nodes[block];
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

bool graph_view_draw(const char* title, bool* p_open, const Analysis* a, u32 generation, ImFont* mono, GraphNav* nav) {
    nav->select = nav->jump = RVA_NONE;
    const bool open = ImGui::Begin(title, p_open, ImGuiWindowFlags_NoFocusOnAppearing);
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
    const Session* ses = gv_session(a);

    // Toolbar.
    ImGui::AlignTextToFramePadding();
    ImGui::TextUnformatted(gv_func_name(a, f, name, sizeof(name)));
    ImGui::SameLine();
    ImGui::TextDisabled(v.canvas.scale < 0.1f ? "%u blocks  %.1f%%" : "%u blocks  %.0f%%", fn.block_count, v.canvas.scale * 100.0f);
    ImGui::SameLine();
    if (theme_tool_button("Fit")) canvas_command(&v.canvas, CMD_GRAPH_FIT);
    ImGui::SameLine();
    if (theme_tool_button("100%")) canvas_command(&v.canvas, CMD_GRAPH_ZOOM_100);
    ImGui::SameLine();
    theme_tool_toggle("Overview", &v.canvas.overview);
    ImGui::SameLine();
    theme_tool_toggle("Addresses", &v.addresses);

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
    if (e->moved) {
        ImGui::PopFont();
        ImGui::SameLine();
        if (theme_tool_button("Reset layout")) {
            memset(e->off, 0, (size_t)e->L.node_count * sizeof(LayoutPoint));
            e->moved = false;
            e->dirty = true;
        }
        ImGui::PushFont(mono, 0.0f);
    }
    if (e->dirty) rebuild_view(e);
    const Layout& V = e->V;
    GraphCanvas& c = v.canvas;
    canvas_begin(&c, "##cfg", V.width, V.height);

    // Cursor line, and where the view should go. Leaving a function saves its view; coming back restores it.
    u32 cur_block = NONE;
    u32 cur_line = line_of(e, a, nav->cursor, &cur_block);
    const bool new_func = v.shown_func != f || v.shown_gen != generation || v.shown_ses != ses;
    const bool new_layout = new_func || v.shown_px != font_px || v.shown_addr != v.addresses;
    if (new_func && v.shown_start != fn.start) {
        if (v.shown_start != RVA_NONE) save_view(v.shown_ses, v.shown_start, &c);
        v.restored = false;
        if (const SavedView* sv = find_view(ses, fn.start)) {
            c.scale = sv->scale;
            canvas_center_on(&c, sv->center.x, sv->center.y);
            v.restored = true;
        }
    }
    if (new_layout || nav->cursor != v.last_cursor || v.reveal) {
        f32 lx, ly, lw, lh;
        const bool keep_restored = new_func && v.restored && v.shown_start != fn.start;
        if (new_func && !keep_restored && nav->cursor == fn.start && e->fg.block_count) {
            const LayoutRect& r = V.nodes[e->fg.entry];
            canvas_top_on(&c, r.x + r.w * 0.5f, r.y);
        } else if (cur_line != NONE && !(keep_restored && nav->cursor == fn.start)) {
            line_rect(e, cur_block, cur_line, &lx, &ly, &lw, &lh);
            const bool visible = canvas_visible(&c, lx, ly, lw < c.size.x / c.scale ? lw : 1.0f, lh, true);
            if ((new_layout && !keep_restored) || !visible) canvas_center_on(&c, lx + lw * 0.5f, ly + lh * 0.5f);
        }
        v.shown_gen = generation;
        v.shown_func = f;
        v.shown_start = fn.start;
        v.shown_ses = ses;
        v.shown_px = font_px;
        v.shown_addr = v.addresses;
        v.last_cursor = nav->cursor;
        v.reveal = false;
    }

    // Edges: colored by kind, back edges thicker, edges of the cursor's block lit.
    for (u32 i = 0; i < V.edge_count; ++i) {
        const LayoutEdge& le = V.edges[i];
        const bool lit = cur_block != NONE && (le.from == cur_block || le.to == cur_block);
        e->edge_col[i] = edge_color(e->fg.kinds[i], lit);
        e->edge_w[i] = (lit ? 2.5f : 1.2f) + ((le.flags & (LE_BACK | LE_SELF)) ? 1.0f : 0.0f);
    }
    canvas_draw_edges(&c, &V, e->edge_col, e->edge_w);

    // Blocks (theme colors: the text uses the listing palette).
    const ImU32 node_bg = ImGui::ColorConvertFloat4ToU32(g_pal.container);
    const ImU32 node_border = ImGui::ColorConvertFloat4ToU32(g_pal.outline_variant);
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const f32 text_px = (f32)(int)(font_px * c.scale);
    const bool text = text_px >= 5.0f;
    const f32 adv = e->char_w * (text ? text_px / font_px : c.scale);
    const f32 lh = e->line_h * c.scale;
    for (u32 b = 0; b < V.node_count; ++b) {
        const LayoutRect& r = V.nodes[b];
        e->mini_col[b] = b == cur_block ? COL_NODE_CURRENT : IM_COL32(150, 155, 165, 255);
        if (!canvas_visible(&c, r.x, r.y, r.w, r.h)) continue;
        const ImVec2 p0 = canvas_to_screen(&c, r.x, r.y), p1 = canvas_to_screen(&c, r.x + r.w, r.y + r.h);
        dl->AddRectFilled(p0, p1, node_bg, 2.0f);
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
            const GLine& ln = e->lines[l];
            if (l == cur_line) dl->AddRectFilled(ImVec2(p0.x + 1, y), ImVec2(p1.x - 1, y + lh), g_syn.cursor_bg);
            if (ln.kind == LN_INSN) {   // emulator: pc, breakpoints, executed instructions + clickable targets
                if (const u8 mk = emu_ui_mark(ln.rva)) emu_ui_draw_marks(dl, p0.x + 1, y, p1.x - 1, lh, mk);
                const u32 ii = an_insn_at(a, ln.rva);
                if (ii != NONE && a->insns[ii].target != RVA_NONE) decomp_pool_hint_rva(ses, a->insns[ii].target, DCPRIO_CLICKABLE);
            }
            if (text) {
                draw_line(dl, font, text_px, adv, ImVec2(x0, y), e, ln);
            } else if (lh >= 1.5f) {
                const ImU32 col = ln.kind == LN_HEADER ? IM_COL32(140, 200, 140, 160) : ln.kind == LN_COMMENT ? IM_COL32(120, 140, 160, 110)
                                                                                                             : IM_COL32(170, 175, 185, 110);
                dl->AddRectFilled(ImVec2(x0, y + lh * 0.25f), ImVec2(x0 + (f32)ln.len * adv, y + lh * 0.75f), col);
            }
        }
        dl->AddRect(p0, p1, b == cur_block ? COL_NODE_CURRENT : node_border, 2.0f, b == cur_block ? 2.0f : 1.0f);
    }

    // Click: move the cursor to the line and grab the block (dragging moves it); double-click: follow the target.
    if (c.clicked) {
        const u32 b = block_at(e, c.click_at);
        v.drag_node = b;
        if (b != NONE) {
            canvas_grab(&c);
            const LayoutRect& r = V.nodes[b];
            const i32 row = (i32)((c.click_at.y - r.y - e->pad) / e->line_h);
            const u32 count = e->node_line[b + 1] - e->node_line[b];
            const u32 l = e->node_line[b] + (row < 0 ? 0 : (u32)row >= count ? count - 1 : (u32)row);
            const Rva rva = e->lines[l].rva;
            nav->select = rva;
            v.last_cursor = rva;
            if (c.double_clicked && e->lines[l].kind == LN_INSN) {
                const u32 ii = an_insn_at(a, rva);
                if (ii != NONE && a->insns[ii].target != RVA_NONE) nav->jump = a->insns[ii].target;
            }
        }
    }
    if (v.drag_node != NONE && v.drag_node < V.node_count && (c.grab_delta.x != 0.0f || c.grab_delta.y != 0.0f)) {
        e->off[v.drag_node].x += c.grab_delta.x;
        e->off[v.drag_node].y += c.grab_delta.y;
        e->moved = e->dirty = true;
    }
    if (c.drag != 3) v.drag_node = NONE;
    canvas_end(&c, &V, e->mini_col);
    ImGui::PopFont();
    u32 comments = 0, toks = 0;
    for (u32 l = 0; l < e->line_count; ++l) {
        comments += e->lines[l].kind == LN_COMMENT;
        toks += e->lines[l].tok_count;
    }
    snprintf(v.state, sizeof(v.state), "graph_func=%s blocks=%u edges=%u layers=%u crossings=%u scale=%.2f layout_ms=%.2f cur_block=%d "
             "lines=%u comment_lines=%u tokens=%u moved=%d restored=%d canvas=%.0fx%.0f scroll=%.0f,%.0f",
             gv_func_name(a, f, name, sizeof(name)), e->fg.block_count, e->fg.edge_count, e->L.layer_count, e->L.crossings, c.scale,
             e->ms, cur_block == NONE ? -1 : (int)cur_block, e->line_count, comments, toks, e->moved, v.restored, c.size.x, c.size.y,
             c.scroll.x, c.scroll.y);
    ImGui::End();
    return focused;
}
