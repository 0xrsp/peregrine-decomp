// Unified Graph panel (graph_view.h): Control-Flow Graph (CFG), Call Graph (Calls), and Proximity / Cross-Reference
// Graph (Refs) over one pan / zoom / minimap canvas with inline search, node dragging in all modes, theme-harmonized
// cards & edges, token highlighting, call-chain highlighting, hover previews, edge inspection, and context menus.
#include "app/graph_view.h"
#include "app/calltree_view.h"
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
#include "graph/proximity.h"
#include "imgui.h"
#include <ctype.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static constexpr u32 CACHE_SLOTS = 6;
static constexpr u32 MAX_AUTO_BLOCKS = 10000;     // bigger CFGs wait for a click (layout may take a while)
static constexpr u32 MAX_NET_NODES = 300;         // node cap for Calls / Refs subgraphs
static constexpr u32 MAX_NODE_CHARS = 54;         // wrap/truncate long C++ names in Calls / Refs cards
static constexpr u32 SAVED_VIEWS = 64;
static constexpr u32 COMMENT_LINES = 4;           // lines shown of a multi-line comment
static constexpr u32 LINE_MAX = 300;
static constexpr f64 PREVIEW_DELAY_S = 0.35;

// ---- theme & color helpers ---------------------------------------------------------------------------

static ImVec4 series_vec4(u32 idx) {
    const u32 rgb = g_pal.series[idx % THEME_SERIES];
    return ImVec4((f32)((rgb >> 16) & 0xFF) / 255.0f, (f32)((rgb >> 8) & 0xFF) / 255.0f, (f32)(rgb & 0xFF) / 255.0f, 1.0f);
}

static ImU32 u32_alpha(ImVec4 v, f32 a = 1.0f) {
    v.w = a;
    return ImGui::ColorConvertFloat4ToU32(v);
}

static ImU32 u32_mix(ImVec4 a, ImVec4 b, f32 t, f32 alpha = 1.0f) {
    return ImGui::ColorConvertFloat4ToU32(ImVec4(a.x + (b.x - a.x) * t, a.y + (b.y - a.y) * t, a.z + (b.z - a.z) * t, alpha));
}

static ImU32 col_scale_alpha(ImU32 col, f32 mult) {
    const u32 a = (col >> IM_COL32_A_SHIFT) & 0xFF;
    u32 na = (u32)(a * mult);
    if (na > 255) na = 255;
    return (col & ~(0xFFu << IM_COL32_A_SHIFT)) | (na << IM_COL32_A_SHIFT);
}

static ImU32 col_brighten(ImU32 col, f32 toward_white = 0.35f) {
    const u32 r = (col >> IM_COL32_R_SHIFT) & 0xFF;
    const u32 g = (col >> IM_COL32_G_SHIFT) & 0xFF;
    const u32 b = (col >> IM_COL32_B_SHIFT) & 0xFF;
    const u32 a = (col >> IM_COL32_A_SHIFT) & 0xFF;
    const f32 target = theme_is_dark() ? 255.0f : 20.0f;
    const u32 nr = (u32)(r + (target - (f32)r) * toward_white);
    const u32 ng = (u32)(g + (target - (f32)g) * toward_white);
    const u32 nb = (u32)(b + (target - (f32)b) * toward_white);
    return IM_COL32(nr > 255 ? 255 : nr, ng > 255 ? 255 : ng, nb > 255 ? 255 : nb, a);
}

static bool contains_ci(const char* hay, u32 hay_len, const char* needle) {
    if (!needle || !needle[0]) return false;
    const u32 nlen = (u32)strlen(needle);
    if (nlen > hay_len) return false;
    for (u32 i = 0; i + nlen <= hay_len; ++i) {
        u32 j = 0;
        while (j < nlen && tolower((unsigned char)hay[i + j]) == tolower((unsigned char)needle[j])) ++j;
        if (j == nlen) return true;
    }
    return false;
}

static Session* gv_session(const Analysis* a) {
    Session* s = ui_ses();
    return s && s->an == a ? s : nullptr;
}

static const char* gv_func_name(const Analysis* a, u32 f, char* buf, u32 cap) {
    const Session* s = gv_session(a);
    return s ? db_func_name(&s->db, a, f, buf, cap) : an_func_name(a, f, buf, cap);
}

static const char* gv_cg_name(const CallGraph* cg, const Analysis* a, u32 node, char* buf, u32 cap) {
    const Session* s = gv_session(a);
    if (node < cg->func_count && s) return db_func_name(&s->db, a, node, buf, cap);
    return cg_node_name(cg, a, node, buf, cap);
}

static ImU32 cfg_edge_color(u8 kind) {
    switch (kind) {
        case EDGE_COND_TAKEN: return u32_alpha(g_pal.ok);
        case EDGE_COND_FALL: return u32_alpha(g_pal.error);
        case EDGE_EH: return u32_alpha(g_pal.warn, 0.9f);
        default: return u32_alpha(g_pal.primary);
    }
}

static const char* cfg_edge_kind_name(u8 kind, u8 layout_flags) {
    if (kind == EDGE_EH) return "exception";
    if (layout_flags & LE_SELF) return "self-loop";
    if (layout_flags & LE_BACK) return kind == EDGE_COND_TAKEN ? "loop (true)" : kind == EDGE_COND_FALL ? "loop (false)" : "loop";
    switch (kind) {
        case EDGE_COND_TAKEN: return "true branch";
        case EDGE_COND_FALL: return "false branch";
        default: return "unconditional";
    }
}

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

static bool tok_highlightable(u8 kind) {
    switch (kind) {
        case LT_REG: case LT_NUM: case LT_NAME: case LT_FUNC: case LT_LABEL: case LT_IMPORT: case LT_STRING: case LT_MNEMONIC:
        case LT_CALL: case LT_JUMP: case LT_SEGMENT:
            return true;
        default:
            return false;
    }
}

// ---- shared editable layout (node dragging for all modes, TB and LR) ---------------------------------

namespace {
struct EditableLayout {
    Layout L;                   // original layout
    Layout V;                   // shown layout (== L until a node is moved)
    LayoutPoint* off;           // per-node user drag offset
    LayoutRect* vnodes;         // V's arrays once moved
    LayoutEdge* vedges;
    LayoutPoint* vpoints;
    bool moved, dirty;
};
}  // namespace

static bool editable_init(Arena* arena, EditableLayout* ed) {
    ed->V = ed->L;
    ed->moved = ed->dirty = false;
    ed->vnodes = nullptr;
    ed->vedges = nullptr;
    ed->vpoints = nullptr;
    ed->off = arena_push_array<LayoutPoint>(arena, ed->L.node_count + 1);
    return ed->off != nullptr;
}

static void editable_reset_node(EditableLayout* ed, u32 node) {
    if (node >= ed->L.node_count) return;
    ed->off[node] = { 0.0f, 0.0f };
    bool any = false;
    for (u32 i = 0; i < ed->L.node_count; ++i)
        if (ed->off[i].x != 0.0f || ed->off[i].y != 0.0f) { any = true; break; }
    ed->moved = any;
    ed->dirty = true;
}

static Rva insn_ref_target(const Analysis* a, Rva rva) {
    const u32 ii = an_insn_at(a, rva);
    if (ii != NONE && a->insns[ii].target != RVA_NONE) return a->insns[ii].target;
    u32 first;
    if (an_xrefs_from(a, rva, &first)) return a->xrefs[a->xrefs_by_from[first]].to;
    return RVA_NONE;
}

// Rebuilds V with moved node positions and cleanly re-routed orthogonal edges (both TB and LR).
static bool editable_rebuild(Arena* arena, EditableLayout* ed, f32 gap) {
    ed->dirty = false;
    if (!ed->moved) { ed->V = ed->L; return true; }
    const Layout& L = ed->L;
    Layout& V = ed->V;
    if (!ed->vnodes) {
        ed->vnodes = arena_push_array<LayoutRect>(arena, L.node_count + 1);
        ed->vedges = arena_push_array<LayoutEdge>(arena, L.edge_count + 1);
        ed->vpoints = arena_push_array<LayoutPoint>(arena, (u64)L.point_count + 6ull * L.edge_count + 1);
        if (!ed->vnodes || !ed->vedges || !ed->vpoints) { ed->vnodes = nullptr; V = L; ed->moved = false; return false; }
    }
    V = L;
    V.nodes = ed->vnodes;
    V.edges = ed->vedges;
    V.points = ed->vpoints;
    f32 w = L.width, h = L.height;
    for (u32 i = 0; i < L.node_count; ++i) {
        V.nodes[i] = L.nodes[i];
        V.nodes[i].x += ed->off[i].x;
        V.nodes[i].y += ed->off[i].y;
        if (V.nodes[i].x + V.nodes[i].w + gap > w) w = V.nodes[i].x + V.nodes[i].w + gap;
        if (V.nodes[i].y + V.nodes[i].h + gap > h) h = V.nodes[i].y + V.nodes[i].h + gap;
    }
    V.width = w;
    V.height = h;
    u32 np = 0;
    for (u32 k = 0; k < L.edge_count; ++k) {
        const LayoutEdge& le = L.edges[k];
        V.edges[k] = le;
        V.edges[k].first_point = np;
        const LayoutPoint* p = L.points + le.first_point;
        const bool touched = le.point_count >= 2 && (ed->off[le.from].x != 0.0f || ed->off[le.from].y != 0.0f ||
                                                     ed->off[le.to].x != 0.0f || ed->off[le.to].y != 0.0f);
        if (!touched) {
            for (u32 i = 0; i < le.point_count; ++i) V.points[np++] = p[i];
        } else if (!L.horizontal) {
            const LayoutRect& S = V.nodes[le.from];
            const LayoutRect& D = V.nodes[le.to];
            const f32 sx = p[0].x - L.nodes[le.from].x + S.x;
            const f32 tx = p[le.point_count - 1].x - L.nodes[le.to].x + D.x;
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
        } else {
            const LayoutRect& S = V.nodes[le.from];
            const LayoutRect& D = V.nodes[le.to];
            const f32 sy = p[0].y - L.nodes[le.from].y + S.y;
            const f32 ty = p[le.point_count - 1].y - L.nodes[le.to].y + D.y;
            const f32 sr = S.x + S.w, dl = D.x;
            V.points[np++] = { sr, sy };
            if (dl - sr >= 2.0f * gap) {
                const f32 xm = (sr + dl) * 0.5f;
                if (sy != ty) { V.points[np++] = { xm, sy }; V.points[np++] = { xm, ty }; }
            } else {
                const f32 yb = (S.y + S.h > D.y + D.h ? S.y + S.h : D.y + D.h) + gap;
                V.points[np++] = { sr + gap, sy };
                V.points[np++] = { sr + gap, yb };
                V.points[np++] = { dl - gap, yb };
                V.points[np++] = { dl - gap, ty };
            }
            V.points[np++] = { dl, ty };
        }
        V.edges[k].point_count = np - V.edges[k].first_point;
    }
    V.point_count = np;
    return true;
}

static u32 layout_node_at(const Layout* V, ImVec2 p) {
    for (u32 i = V->node_count; i-- > 0;) {
        const LayoutRect& r = V->nodes[i];
        if (p.x >= r.x && p.x < r.x + r.w && p.y >= r.y && p.y < r.y + r.h) return i;
    }
    return NONE;
}

// ---- CFG layout model --------------------------------------------------------------------------------

enum GLineKind : u8 { LN_HEADER, LN_COMMENT, LN_INSN };
enum BlockRoleFlags : u8 { BF_ENTRY = 1, BF_EXIT = 2, BF_EH = 4, BF_LOOP = 8 };

namespace {
struct GTok {
    u16 start, len;
    u8 kind;                    // LsTokKind
};

struct GLine {
    Rva rva;
    const char* text;
    u16 len;
    u8 kind;                    // GLineKind
    u8 tok_count;
    u32 first_tok;
};

struct CfgLayout {
    Arena arena;
    bool valid;
    u32 generation, func;
    f32 font_px;
    bool addresses;
    u64 stamp;                  // LRU
    FlowGraph fg;
    EditableLayout ed;
    GLine* lines; u32 line_count;
    GTok* toks;
    u32* node_line;             // [block_count + 1]
    u8* block_flags;            // BlockRoleFlags per block
    const char** block_tag;     // optional short badge ("entry", "loop", "catch", "ret", ...)
    u8* block_match;            // search match marker per block
    CanvasEdgeStyle* edge_style;
    ImU32* mini_col;
    f32 char_w, line_h, pad, hdr_extra;
    f64 ms;
};

struct SavedView {
    const Session* ses;
    Rva func;
    ImVec2 center;
    f32 scale;
    u64 stamp;
};

// ---- Calls & Refs network layout model ---------------------------------------------------------------

enum NetNodeKind : u8 { NK_CENTER, NK_CALLER, NK_CALLEE, NK_BOTH, NK_IMPORT, NK_STRING, NK_DATA };

struct NetNode {
    Rva rva;
    u32 func_id;                // function index or NONE
    const char* name;           // display name (truncated for card width)
    const char* full_name;      // full untruncated name (for tooltip / copy)
    const char* info;           // secondary line
    const char* badge;          // short right-aligned pill on line 1 (may be "")
    u8 kind;                    // NetNodeKind
    u8 dist_up, dist_down;
};

struct NetEdgeMeta {
    u8 kind;                    // Calls: CallFlags; Refs: XrefKind
    u32 sites;                  // call / xref site count
    const char* label;          // "xN" when sites > 1, else nullptr
};

struct NetLayout {
    Arena arena;
    bool valid;
    u32 generation;
    u8 mode;                    // GRAPH_MODE_CALLS or GRAPH_MODE_REFS
    Rva center;
    u32 up, down;
    bool show_imports;
    bool horizontal;
    f32 font_px;
    NetNode* nodes; u32 node_count;
    LayoutInEdge* edges; u32 edge_count;
    NetEdgeMeta* emeta;
    bool truncated;
    EditableLayout ed;
    CanvasEdgeStyle* edge_style;
    ImU32* mini_col;
    f32 char_w, line_h, pad, stripe_w;
    f64 ms;
};

// Context menu target captured on right-click.
struct CtxMenu {
    bool open_req;
    u8 mode;
    u32 node;                   // block or net node, NONE for empty canvas
    Rva rva;                    // clicked instruction / node RVA
    Rva target;                 // instruction's target RVA (CFG), RVA_NONE
    u32 func_id;                // function id if applicable, NONE
    char name[256];
};

struct UnifiedGraphState {
    u8 mode;                    // GraphMode
    GraphCanvas canvas[3];      // per-mode pan/zoom (overview synced across all 3)
    // CFG state
    u32 shown_gen, shown_func;
    Rva shown_start;
    const Session* shown_ses;
    f32 shown_px;
    bool shown_addr;
    Rva last_cursor;
    bool reveal;
    bool addresses;
    u32 force_func;
    char hl_text[64];           // clicked token highlight in CFG
    // Calls / Refs state
    NetLayout net;
    int up, down, depth;
    bool follow;
    bool show_imports;
    bool horizontal;            // LR layout for Calls / Refs (default true)
    Rva net_center;
    Rva net_sel;
    bool net_recenter;
    // Shared interaction: dragging, hover preview, search, context menu
    u32 drag_node;
    Rva hover_rva;
    f64 hover_since;
    bool find_open;
    bool find_focus;
    char find_buf[128];
    u32 find_cur;               // current match index
    u32 find_total;
    bool find_jump;             // center on find_cur this frame
    CtxMenu ctx;
    bool restored;
    char state[384];
};
}  // namespace

static CfgLayout s_cfg_cache[CACHE_SLOTS];
static u64 s_stamp;
static SavedView s_views[SAVED_VIEWS];
static UnifiedGraphState s_g = {
    GRAPH_MODE_CFG,
    { { 0.0f, ImVec2(0, 0), true }, { 0.0f, ImVec2(0, 0), true }, { 0.0f, ImVec2(0, 0), true } },
    0, NONE, RVA_NONE, nullptr, 0.0f, false, RVA_NONE, false, false, NONE, {},
    {}, 2, 2, 1, true, true, true, RVA_NONE, RVA_NONE, true,
    NONE, RVA_NONE, 0.0, false, false, {}, 0, 0, false, {}, false, {}
};

// ---- CFG block text & layout builder -----------------------------------------------------------------

namespace {
struct LineBuilder {
    CfgLayout* e;
    Vec<GLine> lines;
    Vec<GTok> toks;
    u32 max_chars;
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

static void add_insn(LineBuilder* lb, Session* s, const Analysis* a, const Insn& in, bool addresses) {
    char text[LINE_MAX + 8];
    GTok toks[LINE_TOKS_MAX];
    u32 n = 0, nt = 0;
    if (s && s->lix && s->lix->an == a) {
        static LsLineText t;            // UI thread only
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

static bool build_cfg_layout(CfgLayout* e, const Analysis* a, u32 func, ImFont* font, f32 font_px, bool addresses) {
    if (!e->arena.base && !arena_init(&e->arena, 1 * GiB)) return false;
    arena_reset(&e->arena);
    e->valid = false;
    const f64 t0 = timer_now();
    const Func& fn = a->funcs[func];
    Session* s = gv_session(a);
    const Database* db = s ? &s->db : nullptr;
    if (!flowgraph_build(&e->fg, a, func, &e->arena)) return false;
    const u32 nb = e->fg.block_count;
    e->char_w = font ? font->CalcTextSizeA(font_px, 1e9f, 0.0f, "M").x : font_px * 0.6f;
    e->line_h = font_px + 2.0f;
    e->pad = font_px * 0.5f;
    e->hdr_extra = 5.0f;
    e->node_line = arena_push_array<u32>(&e->arena, nb + 1);
    e->block_flags = arena_push_array<u8>(&e->arena, nb + 1);
    e->block_tag = arena_push_array<const char*>(&e->arena, nb + 1);
    e->block_match = arena_push_array<u8>(&e->arena, nb + 1);
    LayoutSize* sizes = arena_push_array<LayoutSize>(&e->arena, nb + 1);
    if (!e->node_line || !e->block_flags || !e->block_tag || !e->block_match || !sizes) return false;

    // Identify entry, exit (no outgoing non-EH edge), and EH handler blocks.
    u8* has_out = arena_push_array<u8>(&e->arena, nb + 1);
    if (!has_out) return false;
    for (u32 i = 0; i < e->fg.edge_count; ++i)
        if (e->fg.kinds[i] != EDGE_EH && e->fg.edges[i].from < nb) has_out[e->fg.edges[i].from] = 1;
    if (e->fg.entry < nb) e->block_flags[e->fg.entry] |= BF_ENTRY;
    for (u32 b = 0; b < nb; ++b)
        if (!has_out[b]) e->block_flags[b] |= BF_EXIT;
    for (u32 i = 0; i < e->fg.eh_count; ++i) {
        const FlowEh& eh = e->fg.ehs[i];
        if (eh.handler < nb) { e->block_flags[eh.handler] |= BF_EH; e->block_tag[eh.handler] = eh.type && eh.type[0] ? "catch" : "finally"; }
        if (eh.filter < nb) { e->block_flags[eh.filter] |= BF_EH; e->block_tag[eh.filter] = "filter"; }
    }

    LineBuilder lb = { e, {}, {}, 0, false };
    char name[256], text[LINE_MAX + 8];
    for (u32 b = 0; b < nb && !lb.oom; ++b) {
        const Block& blk = a->blocks[fn.first_block + b];
        e->node_line[b] = lb.lines.count;
        lb.max_chars = 0;
        const char* label = db ? db_name_at(db, a, blk.start, name, sizeof(name)) : an_name_at(a, blk.start, name, sizeof(name));
        const int w = snprintf(text, sizeof(text), "%s:", label ? label : "?");
        const u32 len = w < 0 ? 0 : (u32)w >= sizeof(text) ? (u32)sizeof(text) - 1 : (u32)w;
        const GTok ht = { 0, (u16)(len ? len - 1 : 0), (u8)(blk.start == fn.start ? LT_FUNC : LT_LABEL) };
        add_line(&lb, blk.start, LN_HEADER, text, len, &ht, 1);
        // Reserve space for a right-aligned role tag ("entry", "loop", "catch", "exit") on the header row.
        if (len + 9 > lb.max_chars) lb.max_chars = len + 9;
        if (db && blk.start == fn.start) add_comment(&lb, blk.start, db_comment_at(db, blk.start, CMT_FUNC));
        for (u32 i = 0; i < blk.insn_count; ++i) {
            const Insn& in = a->insns[blk.first_insn + i];
            if (db && i > 0) {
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
        sizes[b] = { (f32)lb.max_chars * e->char_w + 2.0f * e->pad, (f32)lines * e->line_h + e->hdr_extra + 2.0f * e->pad };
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
    p.node_gap = e->char_w * 4.5f;
    p.layer_gap = e->line_h * 2.2f;
    p.track_gap = e->line_h * 0.65f;
    p.margin = e->line_h * 2.5f;
    if (!layout_graph(&e->ed.L, &e->arena, sizes, nb, e->fg.edges, e->fg.edge_count, e->fg.entry, &p)) return false;
    if (!editable_init(&e->arena, &e->ed)) return false;

    // Mark loop header targets from layout back-edges and assign short role badges.
    for (u32 i = 0; i < e->ed.L.edge_count; ++i) {
        const LayoutEdge& le = e->ed.L.edges[i];
        if ((le.flags & (LE_BACK | LE_SELF)) && le.to < nb) e->block_flags[le.to] |= BF_LOOP;
    }
    for (u32 b = 0; b < nb; ++b) {
        if (e->block_tag[b]) continue;
        const u16 bfl = a->blocks[fn.first_block + b].flags;
        if (e->block_flags[b] & BF_ENTRY) e->block_tag[b] = "entry";
        else if (e->block_flags[b] & BF_LOOP) e->block_tag[b] = "loop";
        else if (bfl & BLK_SWITCH) e->block_tag[b] = "switch";
        else if (bfl & BLK_TAILCALL) e->block_tag[b] = "tail";
        else if (bfl & BLK_TRAP) e->block_tag[b] = "trap";
        else if (bfl & BLK_NORETURN_CALL) e->block_tag[b] = "noreturn";
        else if (bfl & BLK_RET) e->block_tag[b] = "ret";
        else if ((e->block_flags[b] & BF_EXIT) && nb > 1) e->block_tag[b] = "exit";
    }

    e->edge_style = arena_push_array<CanvasEdgeStyle>(&e->arena, e->fg.edge_count + 1);
    e->mini_col = arena_push_array<ImU32>(&e->arena, nb + 1);
    if (!e->edge_style || !e->mini_col) return false;
    e->ms = (timer_now() - t0) * 1000.0;
    e->func = func;
    e->font_px = font_px;
    e->addresses = addresses;
    e->valid = true;
    return true;
}

static CfgLayout* get_cfg_layout(const Analysis* a, u32 generation, u32 func, ImFont* font, f32 font_px, bool addresses) {
    for (u32 i = 0; i < CACHE_SLOTS; ++i) {
        CfgLayout* e = &s_cfg_cache[i];
        if (e->valid && e->generation == generation && e->func == func && e->font_px == font_px && e->addresses == addresses) {
            e->stamp = ++s_stamp;
            return e;
        }
    }
    CfgLayout* slot = nullptr;
    for (u32 i = 0; i < CACHE_SLOTS && !slot; ++i)
        if (!s_cfg_cache[i].valid) slot = &s_cfg_cache[i];
    for (u32 i = 0; i < CACHE_SLOTS && !slot; ++i)
        if (s_cfg_cache[i].generation != generation) slot = &s_cfg_cache[i];
    if (!slot) {
        slot = &s_cfg_cache[0];
        for (u32 i = 1; i < CACHE_SLOTS; ++i)
            if (s_cfg_cache[i].stamp < slot->stamp) slot = &s_cfg_cache[i];
    }
    if (!build_cfg_layout(slot, a, func, font, font_px, addresses)) { slot->valid = false; return nullptr; }
    slot->generation = generation;
    slot->stamp = ++s_stamp;
    return slot;
}

// ---- saved CFG views ---------------------------------------------------------------------------------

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

// ---- Calls / Refs network layout builder -------------------------------------------------------------

static const char* arena_dup(Arena* a, const char* s) {
    return arena_strdup(a, s ? s : "", s ? strlen(s) : 0);
}

static const char* arena_trunc(Arena* a, const char* s, u32 max_chars) {
    const u32 len = s ? (u32)strlen(s) : 0;
    if (len <= max_chars) return arena_dup(a, s);
    char buf[128];
    const u32 keep = max_chars > 3 && max_chars < sizeof(buf) - 1 ? max_chars - 3 : 32;
    snprintf(buf, sizeof(buf), "%.*s...", (int)keep, s);
    return arena_dup(a, buf);
}

static bool fill_calls_net(NetLayout* l, const CallGraph* cg, const Analysis* a) {
    const u32 f = an_func_at(a, l->center);
    CallSubgraph sg;
    if (f == NONE || !callgraph_neighbourhood(&sg, cg, f, l->up, l->down, MAX_NET_NODES, &l->arena, l->show_imports)) return false;
    l->nodes = arena_push_array<NetNode>(&l->arena, sg.node_count + 1);
    l->emeta = arena_push_array<NetEdgeMeta>(&l->arena, sg.edge_count + 1);
    if (!l->nodes || !l->emeta) return false;
    char name[256], info[128], badge[48];
    for (u32 i = 0; i < sg.node_count; ++i) {
        const u32 node = sg.nodes[i];
        const bool import = cg_is_import(cg, node);
        const char* raw = gv_cg_name(cg, a, node, name, sizeof(name));
        NetNode& g = l->nodes[i];
        g.rva = cg_node_rva(cg, a, node);
        g.func_id = import ? NONE : node;
        g.full_name = arena_dup(&l->arena, raw);
        g.name = arena_trunc(&l->arena, raw, MAX_NODE_CHARS);
        g.dist_up = sg.dist_up[i];
        g.dist_down = sg.dist_down[i];
        if (import) {
            const char* dll = a->prog->img.imports[node - cg->func_count].dll;
            snprintf(info, sizeof(info), "%s  in:%u", dll ? dll : "import", cg_caller_count(cg, node));
            snprintf(badge, sizeof(badge), "import");
            g.kind = NK_IMPORT;
        } else {
            const Func& fn = a->funcs[node];
            const u32 fsize = fn.end > fn.start ? fn.end - fn.start : 0;
            snprintf(info, sizeof(info), "%llX  %u blk  %u B", (unsigned long long)program_va(a->prog, fn.start),
                     fn.block_count, fsize);
            snprintf(badge, sizeof(badge), "in:%u out:%u", cg_caller_count(cg, node), cg_callee_count(cg, node));
            if (i == 0) g.kind = NK_CENTER;
            else if (sg.dist_up[i] != 0xFF && sg.dist_down[i] != 0xFF) g.kind = NK_BOTH;
            else if (sg.dist_up[i] != 0xFF) g.kind = NK_CALLER;
            else g.kind = NK_CALLEE;
        }
        g.info = arena_dup(&l->arena, info);
        g.badge = arena_dup(&l->arena, badge);
        if (!g.full_name || !g.name || !g.info || !g.badge) return false;
    }
    char lbuf[24];
    for (u32 e = 0; e < sg.edge_count; ++e) {
        l->emeta[e].kind = sg.edge_flags[e];
        l->emeta[e].sites = sg.edge_sites[e];
        if (sg.edge_sites[e] > 1) {
            snprintf(lbuf, sizeof(lbuf), "x%u", sg.edge_sites[e]);
            l->emeta[e].label = arena_dup(&l->arena, lbuf);
        } else {
            l->emeta[e].label = nullptr;
        }
    }
    l->node_count = sg.node_count;
    l->edges = sg.edges;
    l->edge_count = sg.edge_count;
    l->truncated = sg.truncated;
    return true;
}

static bool fill_refs_net(NetLayout* l, const Analysis* a) {
    ProxGraph pg;
    if (!proximity_build(&pg, a, l->center, l->up, MAX_NET_NODES, &l->arena)) return false;
    l->nodes = arena_push_array<NetNode>(&l->arena, pg.node_count + 1);
    l->emeta = arena_push_array<NetEdgeMeta>(&l->arena, pg.edge_count + 1);
    if (!l->nodes || !l->emeta) return false;
    const Session* s = gv_session(a);
    const Database* db = s ? &s->db : nullptr;
    char name[256], info[160], text[96];
    for (u32 i = 0; i < pg.node_count; ++i) {
        const ProxNode& n = pg.nodes[i];
        const char* nm = nullptr;
        if (n.kind == PX_FUNC) nm = db ? db_func_name(db, a, n.id, name, sizeof(name)) : an_func_name(a, n.id, name, sizeof(name));
        else if (n.kind == PX_IMPORT && a->prog->img.imports[n.id].name && !a->prog->img.imports[n.id].by_ordinal)
            nm = import_display_name(&a->prog->img.imports[n.id]);
        else nm = db ? db_name_at(db, a, n.rva, name, sizeof(name)) : an_name_at(a, n.rva, name, sizeof(name));
        if (!nm) { snprintf(name, sizeof(name), "data_%llX", (unsigned long long)program_va(a->prog, n.rva)); nm = name; }
        if (n.kind == PX_STRING) {
            an_string_text(a, n.id, text, 46);
            snprintf(info, sizeof(info), "\"%s\"", text);
        } else if (n.kind == PX_IMPORT) {
            snprintf(info, sizeof(info), "%s", a->prog->img.imports[n.id].dll);
        } else {
            snprintf(info, sizeof(info), "%llX", (unsigned long long)program_va(a->prog, n.rva));
        }
        NetNode& gn = l->nodes[i];
        gn.rva = n.rva;
        gn.func_id = n.kind == PX_FUNC ? n.id : NONE;
        gn.full_name = arena_dup(&l->arena, nm);
        gn.name = arena_trunc(&l->arena, nm, MAX_NODE_CHARS);
        gn.info = arena_dup(&l->arena, info);
        gn.badge = arena_dup(&l->arena, i == 0 ? "center" : prox_kind_name(n.kind));
        gn.kind = i == 0 ? NK_CENTER : n.kind == PX_FUNC ? NK_CALLEE : n.kind == PX_IMPORT ? NK_IMPORT
                : n.kind == PX_STRING ? NK_STRING : NK_DATA;
        gn.dist_up = gn.dist_down = n.dist;
        if (!gn.full_name || !gn.name || !gn.info || !gn.badge) return false;
    }
    char lbuf[24];
    for (u32 e = 0; e < pg.edge_count; ++e) {
        l->emeta[e].kind = pg.edge_kind[e];
        l->emeta[e].sites = pg.edge_count_refs[e];
        if (pg.edge_count_refs[e] > 1) {
            snprintf(lbuf, sizeof(lbuf), "x%u", pg.edge_count_refs[e]);
            l->emeta[e].label = arena_dup(&l->arena, lbuf);
        } else {
            l->emeta[e].label = nullptr;
        }
    }
    l->node_count = pg.node_count;
    l->edges = pg.edges;
    l->edge_count = pg.edge_count;
    l->truncated = pg.truncated;
    return true;
}

static bool build_net_layout(NetLayout* l, const CallGraph* cg, const Analysis* a, u32 generation, u8 mode, Rva center,
                             u32 up, u32 down, bool show_imports, bool horizontal, ImFont* font, f32 font_px) {
    if (!l->arena.base && !arena_init(&l->arena, 1 * GiB)) return false;
    arena_reset(&l->arena);
    l->valid = false;
    const f64 t0 = timer_now();
    l->mode = mode;
    l->center = center;
    l->up = up;
    l->down = down;
    l->show_imports = show_imports;
    l->horizontal = horizontal;
    if (!(mode == GRAPH_MODE_CALLS ? fill_calls_net(l, cg, a) : fill_refs_net(l, a))) return false;
    l->char_w = font ? font->CalcTextSizeA(font_px, 1e9f, 0.0f, "M").x : font_px * 0.6f;
    l->line_h = font_px + 3.0f;
    l->pad = font_px * 0.55f;
    l->stripe_w = 4.0f;
    const u32 n = l->node_count;
    LayoutSize* sizes = arena_push_array<LayoutSize>(&l->arena, n + 1);
    if (!sizes) return false;
    for (u32 i = 0; i < n; ++i) {
        const u32 nlen = (u32)strlen(l->nodes[i].name);
        const u32 blen = (u32)strlen(l->nodes[i].badge);
        const u32 ilen = (u32)strlen(l->nodes[i].info);
        const u32 line1 = nlen + (blen ? blen + 4 : 0);
        u32 chars = line1 > ilen ? line1 : ilen;
        if (chars < 20) chars = 20;
        sizes[i] = { (f32)chars * l->char_w + 2.0f * l->pad + l->stripe_w + 4.0f, 2.0f * l->line_h + 2.0f * l->pad };
    }
    LayoutParams p = layout_default_params();
    p.horizontal = horizontal;
    p.node_gap = horizontal ? l->line_h * 1.1f : l->char_w * 3.5f;
    p.layer_gap = horizontal ? l->char_w * 8.0f : l->line_h * 2.8f;
    p.track_gap = l->line_h * 0.55f;
    p.margin = l->line_h * 2.5f;
    if (!layout_graph(&l->ed.L, &l->arena, sizes, n, l->edges, l->edge_count, NONE, &p)) return false;
    if (!editable_init(&l->arena, &l->ed)) return false;
    l->edge_style = arena_push_array<CanvasEdgeStyle>(&l->arena, l->edge_count + 1);
    l->mini_col = arena_push_array<ImU32>(&l->arena, n + 1);
    if (!l->edge_style || !l->mini_col) return false;
    l->generation = generation;
    l->font_px = font_px;
    l->ms = (timer_now() - t0) * 1000.0;
    l->valid = true;
    return true;
}

// ---- hover preview helper ----------------------------------------------------------------------------

static void update_hover_preview(const GraphCanvas& c, Rva rva, bool block_preview) {
    if (block_preview || !c.hovered || c.mm_hovered || c.drag != 0 || ImGui::IsPopupOpen(nullptr, ImGuiPopupFlags_AnyPopup)) {
        s_g.hover_rva = RVA_NONE;
        return;
    }
    if (rva == RVA_NONE) { s_g.hover_rva = RVA_NONE; return; }
    const f64 now = timer_now();
    if (rva != s_g.hover_rva) {
        s_g.hover_rva = rva;
        s_g.hover_since = now;
    } else if (now - s_g.hover_since >= PREVIEW_DELAY_S) {
        listing_preview_tooltip(rva);
    }
}

// ---- bottom-left HUD legend + zoom pill --------------------------------------------------------------

namespace {
struct HudSwatch {
    ImU32 col;
    const char* label;
};
}  // namespace

static void draw_canvas_hud(GraphCanvas* c, const HudSwatch* swatches, u32 count) {
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const f32 fs = ImGui::GetFontSize();
    const f32 h = fs + 10.0f;
    char zoom[24];
    snprintf(zoom, sizeof(zoom), c->scale < 0.1f ? "%.1f%%" : "%.0f%%", c->scale * 100.0f);
    const f32 zw = ImGui::CalcTextSize(zoom).x;
    const bool show_legend = c->size.x >= 440.0f && count > 0;
    f32 w = zw + 16.0f;
    if (show_legend) {
        for (u32 i = 0; i < count; ++i) w += 12.0f + ImGui::CalcTextSize(swatches[i].label).x + 10.0f;
        w += 8.0f;
    }
    const ImVec2 a(c->pos.x + 10.0f, c->pos.y + c->size.y - h - 10.0f);
    const ImVec2 b(a.x + w, a.y + h);
    dl->AddRectFilled(a, b, u32_alpha(g_pal.card, 0.88f), 4.0f);
    dl->AddRect(a, b, u32_alpha(g_pal.outline_variant, 0.9f), 4.0f, 1.0f);
    f32 x = a.x + 8.0f;
    const f32 ty = a.y + floorf((h - fs) * 0.5f);
    if (show_legend) {
        for (u32 i = 0; i < count; ++i) {
            const f32 cy = a.y + h * 0.5f;
            dl->AddCircleFilled(ImVec2(x + 4.0f, cy), 3.5f, swatches[i].col);
            x += 12.0f;
            dl->AddText(ImVec2(x, ty), u32_alpha(g_pal.on_surface_variant), swatches[i].label);
            x += ImGui::CalcTextSize(swatches[i].label).x + 10.0f;
        }
        dl->AddLine(ImVec2(x, a.y + 4.0f), ImVec2(x, b.y - 4.0f), u32_alpha(g_pal.outline_variant, 0.7f));
        x += 8.0f;
    }
    dl->AddText(ImVec2(x, ty), u32_alpha(g_pal.on_surface), zoom);
}

// ---- CFG drawing helpers -----------------------------------------------------------------------------

static void draw_cfg_line(ImDrawList* dl, ImFont* font, f32 px, f32 adv, f32 lh, ImVec2 pos, const CfgLayout* e, const GLine& ln,
                          const char* hl) {
    if (!ln.tok_count) {
        dl->AddText(font, px, pos, g_syn.text, ln.text, ln.text + ln.len);
        return;
    }
    const u32 hl_len = hl && hl[0] ? (u32)strlen(hl) : 0;
    u32 at = 0;
    for (u32 i = 0; i < ln.tok_count; ++i) {
        const GTok& t = e->toks[ln.first_tok + i];
        if (t.start > at)
            dl->AddText(font, px, ImVec2(pos.x + (f32)at * adv, pos.y), g_syn.faint, ln.text + at, ln.text + t.start);
        const f32 tx = pos.x + (f32)t.start * adv;
        if (hl_len && t.len == hl_len && tok_highlightable(t.kind) && !_strnicmp(ln.text + t.start, hl, hl_len))
            dl->AddRectFilled(ImVec2(tx - 1.0f, pos.y), ImVec2(tx + (f32)t.len * adv + 1.0f, pos.y + lh), g_syn.highlight_bg, 2.0f);
        dl->AddText(font, px, ImVec2(tx, pos.y), tok_color(t.kind), ln.text + t.start, ln.text + t.start + t.len);
        at = t.start + t.len;
    }
    if (at < ln.len) dl->AddText(font, px, ImVec2(pos.x + (f32)at * adv, pos.y), g_syn.faint, ln.text + at, ln.text + ln.len);
}

static u32 cfg_line_of(const CfgLayout* e, const Analysis* a, Rva rva, u32* block) {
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

static f32 cfg_line_y(const CfgLayout* e, u32 block, u32 line) {
    const u32 row = line - e->node_line[block];
    return e->ed.V.nodes[block].y + e->pad + (f32)row * e->line_h + (row > 0 ? e->hdr_extra : 0.0f);
}

static u32 cfg_line_at_y(const CfgLayout* e, u32 block, f32 layout_y) {
    const LayoutRect& r = e->ed.V.nodes[block];
    const u32 count = e->node_line[block + 1] - e->node_line[block];
    const f32 rel = layout_y - r.y - e->pad;
    if (rel < e->line_h + e->hdr_extra || count <= 1) return e->node_line[block];
    const i32 row = 1 + (i32)((rel - e->line_h - e->hdr_extra) / e->line_h);
    return e->node_line[block] + (row < 1 ? 1 : (u32)row >= count ? count - 1 : (u32)row);
}

static void cfg_copy_block(const CfgLayout* e, u32 block) {
    if (block >= e->ed.V.node_count) return;
    char buf[4096];
    u32 n = 0;
    for (u32 l = e->node_line[block]; l < e->node_line[block + 1]; ++l) {
        const GLine& ln = e->lines[l];
        if (n + ln.len + 2 >= sizeof(buf)) break;
        memcpy(buf + n, ln.text, ln.len);
        n += ln.len;
        buf[n++] = '\n';
    }
    buf[n] = 0;
    ui_copy_text(buf);
}

static void draw_cfg_mode(const Analysis* a, u32 generation, ImFont* mono, GraphNav* nav) {
    UnifiedGraphState& v = s_g;
    const u32 f = an_func_containing(a, nav->cursor);
    if (f == NONE) {
        ImGui::TextDisabled("The cursor is not inside a function.");
        snprintf(v.state, sizeof(v.state), "graph_mode=cfg graph=-");
        return;
    }
    char name[256];
    const Func& fn = a->funcs[f];
    if (fn.block_count > MAX_AUTO_BLOCKS && v.force_func != f) {
        ImGui::Text("%s has %u blocks.", gv_func_name(a, f, name, sizeof(name)), fn.block_count);
        if (theme_button("Lay out anyway")) v.force_func = f;
        snprintf(v.state, sizeof(v.state), "graph_mode=cfg graph=too_large blocks=%u", fn.block_count);
        return;
    }
    const Session* ses = gv_session(a);

    ImGui::PushFont(mono, 0.0f);
    const f32 font_px = ImGui::GetFontSize();
    ImFont* font = ImGui::GetFont();
    CfgLayout* e = get_cfg_layout(a, generation, f, font, font_px, v.addresses);
    if (!e) {
        ImGui::PopFont();
        ImGui::TextDisabled("Out of memory laying out the graph.");
        return;
    }
    if (e->ed.dirty) editable_rebuild(&e->arena, &e->ed, e->line_h);
    const Layout& V = e->ed.V;
    GraphCanvas& c = v.canvas[GRAPH_MODE_CFG];
    canvas_begin(&c, "##cfg", V.width, V.height);

    // Cursor line & saved view restoration.
    u32 cur_block = NONE;
    const u32 cur_line = cfg_line_of(e, a, nav->cursor, &cur_block);
    const bool new_func = v.shown_func != f || v.shown_gen != generation || v.shown_ses != ses;
    const bool new_layout = new_func || v.shown_px != font_px || v.shown_addr != v.addresses;
    if (new_func && v.shown_start != fn.start) {
        if (v.shown_start != RVA_NONE) save_view(v.shown_ses, v.shown_start, &c);
        v.restored = false;
        v.hl_text[0] = 0;
        if (const SavedView* sv = find_view(ses, fn.start)) {
            c.scale = sv->scale;
            canvas_center_on(&c, sv->center.x, sv->center.y);
            v.restored = true;
        }
    }
    if (new_layout || nav->cursor != v.last_cursor || v.reveal) {
        const bool keep_restored = new_func && v.restored && v.shown_start != fn.start;
        if (new_func && !keep_restored && nav->cursor == fn.start && e->fg.block_count) {
            const LayoutRect& r = V.nodes[e->fg.entry];
            canvas_top_on(&c, r.x + r.w * 0.5f, r.y);
        } else if (cur_line != NONE && !(keep_restored && nav->cursor == fn.start)) {
            const LayoutRect& r = V.nodes[cur_block];
            const f32 ly = cfg_line_y(e, cur_block, cur_line);
            const bool visible = canvas_visible(&c, r.x, ly, r.w < c.size.x / c.scale ? r.w : 1.0f, e->line_h, true);
            if ((new_layout && !keep_restored) || !visible) canvas_center_on(&c, r.x + r.w * 0.5f, ly + e->line_h * 0.5f);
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

    // Inline find: compute matching blocks / lines and center when stepped.
    u32 find_hit_block = NONE, find_hit_line = NONE;
    v.find_total = 0;
    memset(e->block_match, 0, V.node_count);
    if (v.find_open && v.find_buf[0]) {
        for (u32 b = 0; b < V.node_count; ++b) {
            for (u32 l = e->node_line[b]; l < e->node_line[b + 1]; ++l) {
                if (!contains_ci(e->lines[l].text, e->lines[l].len, v.find_buf)) continue;
                e->block_match[b] = 1;
                if (v.find_total == v.find_cur) { find_hit_block = b; find_hit_line = l; }
                ++v.find_total;
            }
        }
        if (v.find_total && v.find_cur >= v.find_total) {
            v.find_cur = 0;
            // Re-find index 0 on wrap.
            for (u32 b = 0; b < V.node_count && find_hit_line == NONE; ++b)
                for (u32 l = e->node_line[b]; l < e->node_line[b + 1]; ++l)
                    if (contains_ci(e->lines[l].text, e->lines[l].len, v.find_buf)) { find_hit_block = b; find_hit_line = l; break; }
        }
        if (v.find_jump && find_hit_block != NONE) {
            const LayoutRect& r = V.nodes[find_hit_block];
            canvas_center_on(&c, r.x + r.w * 0.5f, cfg_line_y(e, find_hit_block, find_hit_line) + e->line_h * 0.5f);
        }
    }
    v.find_jump = false;

    // Hover detection (block or edge).
    const u32 hov_block = (c.hovered && !c.mm_hovered && c.drag == 0) ? layout_node_at(&V, c.hover_at) : NONE;
    // Build edge styles first so canvas_edge_at knows CE_TOP.
    const u32 focus_blk = hov_block != NONE ? hov_block : cur_block;
    for (u32 i = 0; i < V.edge_count; ++i) {
        const LayoutEdge& le = V.edges[i];
        const bool lit = focus_blk != NONE && (le.from == focus_blk || le.to == focus_blk);
        const bool back = (le.flags & (LE_BACK | LE_SELF)) != 0;
        const bool eh = e->fg.kinds[i] == EDGE_EH;
        ImU32 col = cfg_edge_color(e->fg.kinds[i]);
        if (lit) col = col_brighten(col, 0.25f);
        else if (focus_blk != NONE) col = col_scale_alpha(col, 0.52f);
        e->edge_style[i] = { col, (lit ? 2.4f : 1.35f) + (back ? 0.7f : 0.0f),
                             (u8)((eh ? CE_DASHED : 0) | (lit ? CE_TOP : 0)), nullptr };
    }
    const u32 hov_edge = (hov_block == NONE && c.hovered && !c.mm_hovered && c.drag == 0)
                             ? canvas_edge_at(&c, &V, e->edge_style, c.hover_at, 7.0f) : NONE;
    if (hov_edge != NONE) {
        e->edge_style[hov_edge].color = col_brighten(cfg_edge_color(e->fg.kinds[hov_edge]), 0.4f);
        e->edge_style[hov_edge].width = 3.2f;
        e->edge_style[hov_edge].flags |= CE_TOP;
    }
    canvas_draw_edges(&c, &V, e->edge_style, font, font_px);

    // Draw blocks.
    const ImU32 node_bg = u32_alpha(g_pal.container);
    const ImU32 hdr_bg = u32_alpha(g_pal.container_high);
    const ImU32 node_border = u32_alpha(g_pal.outline_variant);
    const ImU32 cur_border = u32_alpha(g_pal.primary);
    const ImU32 hov_border = u32_mix(g_pal.outline, g_pal.primary, 0.45f);
    const ImU32 match_border = u32_alpha(g_pal.warn);
    const ImU32 shadow_col = IM_COL32(0, 0, 0, theme_is_dark() ? 70 : 24);
    const ImU32 match_line_bg = u32_alpha(g_pal.warn, theme_is_dark() ? 0.22f : 0.20f);
    const ImU32 cur_match_bg = u32_alpha(g_pal.warn, theme_is_dark() ? 0.42f : 0.36f);
    const ImU32 mini_def = u32_alpha(g_pal.on_surface_variant, 0.65f);

    ImDrawList* dl = ImGui::GetWindowDrawList();
    const f32 text_px = (f32)(int)(font_px * c.scale);
    const bool text = text_px >= 5.0f;
    const f32 adv = e->char_w * (text ? text_px / font_px : c.scale);
    const f32 lh = e->line_h * c.scale;
    const f32 hdr_ex = e->hdr_extra * c.scale;
    const f32 pad_s = e->pad * c.scale;
    const f32 rad = fminf(4.0f, 3.5f * c.scale + 1.0f);
    const bool draw_shadow = c.scale >= 0.42f;
    Rva hover_target = RVA_NONE;

    for (u32 b = 0; b < V.node_count; ++b) {
        const LayoutRect& r = V.nodes[b];
        const bool is_cur = b == cur_block;
        const bool is_hov = b == hov_block;
        const bool is_match = e->block_match[b] != 0;
        const u8 bf = e->block_flags[b];
        e->mini_col[b] = is_cur ? cur_border : is_match ? match_border
                       : (bf & BF_ENTRY) ? u32_alpha(g_pal.ok, 0.85f)
                       : (bf & BF_EH) ? u32_alpha(g_pal.warn, 0.85f) : mini_def;
        if (!canvas_visible(&c, r.x, r.y, r.w, r.h)) continue;

        const ImVec2 p0 = canvas_to_screen(&c, r.x, r.y);
        const ImVec2 p1 = canvas_to_screen(&c, r.x + r.w, r.y + r.h);
        if (draw_shadow)
            dl->AddRectFilled(ImVec2(p0.x + 2.0f, p0.y + 3.0f), ImVec2(p1.x + 2.0f, p1.y + 3.0f), shadow_col, rad);
        dl->AddRectFilled(p0, p1, node_bg, rad);

        // Header band on line 0 with subtle role tint.
        const f32 hdr_bot = p0.y + pad_s + lh + hdr_ex * 0.65f;
        if (hdr_bot < p1.y) {
            ImU32 hcol = hdr_bg;
            if (is_cur) hcol = u32_mix(g_pal.container_high, g_pal.primary, theme_is_dark() ? 0.22f : 0.14f);
            else if (bf & BF_ENTRY) hcol = u32_mix(g_pal.container_high, g_pal.ok, theme_is_dark() ? 0.18f : 0.12f);
            else if (bf & BF_EH) hcol = u32_mix(g_pal.container_high, g_pal.warn, theme_is_dark() ? 0.20f : 0.14f);
            dl->AddRectFilled(p0, ImVec2(p1.x, hdr_bot), hcol, rad, ImDrawFlags_RoundTop);
            dl->AddLine(ImVec2(p0.x, hdr_bot), ImVec2(p1.x, hdr_bot), u32_alpha(g_pal.outline_variant, 0.7f), 1.0f);
        }
        // Subtle 2.5px top accent bar for entry / EH / loop blocks.
        if (c.scale >= 0.3f && (bf & (BF_ENTRY | BF_EH | BF_LOOP))) {
            const ImU32 acol = (bf & BF_ENTRY) ? u32_alpha(g_pal.ok) : (bf & BF_EH) ? u32_alpha(g_pal.warn) : u32_alpha(g_pal.primary);
            dl->AddRectFilled(p0, ImVec2(p1.x, p0.y + fmaxf(2.0f, 2.5f * c.scale)), acol, rad, ImDrawFlags_RoundTop);
        }

        const f32 x0 = p0.x + pad_s;
        const u32 first = e->node_line[b], last = e->node_line[b + 1];
        const f32 top = p0.y + pad_s;
        u32 l0 = first, l1 = last;
        if (top < c.pos.y) {
            const f32 dy = c.pos.y - top;
            l0 = first + (dy > lh + hdr_ex ? 1u + (u32)((dy - lh - hdr_ex) / lh) : 0u);
        }
        if (top + (f32)(last - first) * lh + hdr_ex > c.pos.y + c.size.y) {
            const f32 dy = c.pos.y + c.size.y - top;
            l1 = first + (dy > 0.0f ? (u32)(dy / lh) + 2u : 1u);
        }
        if (l1 > last) l1 = last;

        for (u32 l = l0; l < l1; ++l) {
            const u32 row = l - first;
            const f32 y = top + (f32)row * lh + (row > 0 ? hdr_ex : 0.0f);
            const GLine& ln = e->lines[l];
            if (is_match && v.find_open && v.find_buf[0] && contains_ci(ln.text, ln.len, v.find_buf))
                dl->AddRectFilled(ImVec2(p0.x + 1, y), ImVec2(p1.x - 1, y + lh), l == find_hit_line ? cur_match_bg : match_line_bg);
            if (l == cur_line) dl->AddRectFilled(ImVec2(p0.x + 1, y), ImVec2(p1.x - 1, y + lh), g_syn.cursor_bg);
            if (ln.kind == LN_INSN) {
                if (const u8 mk = emu_ui_mark(ln.rva)) emu_ui_draw_marks(dl, p0.x + 1, y, p1.x - 1, lh, mk);
                const Rva tgt = insn_ref_target(a, ln.rva);
                if (tgt != RVA_NONE) {
                    decomp_pool_hint_rva(ses, tgt, DCPRIO_CLICKABLE);
                    if (is_hov && cfg_line_at_y(e, b, c.hover_at.y) == l) hover_target = tgt;
                }
            }
            if (text) {
                draw_cfg_line(dl, font, text_px, adv, lh, ImVec2(x0, y), e, ln, v.hl_text);
                // Right-aligned role tag on header line 0.
                if (row == 0 && e->block_tag[b] && c.scale >= 0.55f) {
                    const char* tag = e->block_tag[b];
                    const f32 tpx = fmaxf(8.0f, floorf(text_px * 0.82f));
                    const ImVec2 ts = font->CalcTextSizeA(tpx, 1e9f, 0.0f, tag);
                    const f32 tx = p1.x - pad_s - ts.x;
                    if (tx > x0 + (f32)ln.len * adv + 6.0f) {
                        const ImU32 tcol = (bf & BF_ENTRY) ? u32_alpha(g_pal.ok) : (bf & BF_EH) ? u32_alpha(g_pal.warn)
                                         : (bf & BF_LOOP) ? u32_alpha(g_pal.primary) : g_syn.dim;
                        dl->AddText(font, tpx, ImVec2(tx, y + (lh - ts.y) * 0.5f), tcol, tag);
                    }
                }
            } else if (lh >= 1.5f) {
                const ImU32 col = ln.kind == LN_HEADER ? col_scale_alpha(g_syn.func, 0.65f)
                                : ln.kind == LN_COMMENT ? col_scale_alpha(g_syn.comment, 0.5f)
                                : col_scale_alpha(g_syn.text, 0.35f);
                dl->AddRectFilled(ImVec2(x0, y + lh * 0.25f), ImVec2(fminf(x0 + (f32)ln.len * adv, p1.x - pad_s), y + lh * 0.75f), col);
            }
        }
        const ImU32 bcol = is_cur ? cur_border : is_match ? match_border : is_hov ? hov_border : node_border;
        const f32 bw = (is_cur || is_match) ? 2.0f : is_hov ? 1.5f : 1.0f;
        dl->AddRect(p0, p1, bcol, rad, bw);
    }

    // Edge tooltip on hover.
    if (hov_edge != NONE && !ImGui::IsPopupOpen(nullptr, ImGuiPopupFlags_AnyPopup)) {
        const LayoutEdge& le = V.edges[hov_edge];
        const GLine& s_hdr = e->lines[e->node_line[le.from]];
        const GLine& d_hdr = e->lines[e->node_line[le.to]];
        ImGui::PopFont();
        ImGui::SetTooltip("%.*s -> %.*s  (%s)\nDouble-click to jump to endpoint",
                          (int)(s_hdr.len ? s_hdr.len - 1 : 0), s_hdr.text,
                          (int)(d_hdr.len ? d_hdr.len - 1 : 0), d_hdr.text,
                          cfg_edge_kind_name(e->fg.kinds[hov_edge], le.flags));
        ImGui::PushFont(mono, 0.0f);
    } else {
        ImGui::PopFont();
        update_hover_preview(c, hover_target, hov_edge != NONE);
        ImGui::PushFont(mono, 0.0f);
    }

    // Left click: select line + highlight clicked token + grab block; double-click insn -> follow target; double-click edge -> pan to far end.
    if (c.clicked) {
        const u32 b = layout_node_at(&V, c.click_at);
        v.drag_node = b;
        if (b != NONE) {
            canvas_grab(&c);
            const u32 l = cfg_line_at_y(e, b, c.click_at.y);
            const GLine& ln = e->lines[l];
            nav->select = ln.rva;
            v.last_cursor = ln.rva;
            // Token click highlighting.
            v.hl_text[0] = 0;
            const LayoutRect& r = V.nodes[b];
            const f32 col_f = (c.click_at.x - r.x - e->pad) / e->char_w;
            if (col_f >= 0.0f) {
                const u32 col_i = (u32)col_f;
                for (u32 ti = 0; ti < ln.tok_count; ++ti) {
                    const GTok& t = e->toks[ln.first_tok + ti];
                    if (col_i >= t.start && col_i < t.start + t.len && tok_highlightable(t.kind)) {
                        const u32 cp = t.len < sizeof(v.hl_text) - 1 ? t.len : (u32)sizeof(v.hl_text) - 1;
                        memcpy(v.hl_text, ln.text + t.start, cp);
                        v.hl_text[cp] = 0;
                        break;
                    }
                }
            }
            if (c.double_clicked && ln.kind == LN_INSN) {
                const Rva tgt = insn_ref_target(a, ln.rva);
                if (tgt != RVA_NONE) nav->jump = tgt;
            }
        } else {
            v.hl_text[0] = 0;
            if (c.double_clicked && hov_edge != NONE) {
                const LayoutEdge& le = V.edges[hov_edge];
                const LayoutRect& A = V.nodes[le.from];
                const LayoutRect& B = V.nodes[le.to];
                const f32 da = (A.x + A.w * 0.5f - c.click_at.x) * (A.x + A.w * 0.5f - c.click_at.x) +
                               (A.y + A.h * 0.5f - c.click_at.y) * (A.y + A.h * 0.5f - c.click_at.y);
                const f32 db = (B.x + B.w * 0.5f - c.click_at.x) * (B.x + B.w * 0.5f - c.click_at.x) +
                               (B.y + B.h * 0.5f - c.click_at.y) * (B.y + B.h * 0.5f - c.click_at.y);
                const LayoutRect& dst = db >= da ? B : A;
                canvas_center_on(&c, dst.x + dst.w * 0.5f, dst.y + dst.h * 0.5f);
            }
        }
    }
    if (v.drag_node != NONE && v.drag_node < V.node_count && (c.grab_delta.x != 0.0f || c.grab_delta.y != 0.0f)) {
        e->ed.off[v.drag_node].x += c.grab_delta.x;
        e->ed.off[v.drag_node].y += c.grab_delta.y;
        e->ed.moved = e->ed.dirty = true;
    }
    if (c.drag != 3) v.drag_node = NONE;

    // Right-click context menu.
    if (c.right_clicked) {
        const u32 b = layout_node_at(&V, c.right_click_at);
        v.ctx = {};
        v.ctx.mode = GRAPH_MODE_CFG;
        v.ctx.node = b;
        v.ctx.func_id = f;
        v.ctx.rva = fn.start;
        v.ctx.target = RVA_NONE;
        if (b != NONE) {
            const u32 l = cfg_line_at_y(e, b, c.right_click_at.y);
            const GLine& ln = e->lines[l];
            v.ctx.rva = ln.rva;
            nav->select = ln.rva;
            v.last_cursor = ln.rva;
            if (ln.kind == LN_INSN) v.ctx.target = insn_ref_target(a, ln.rva);
        }
        ImGui::OpenPopup("##gctx");
    }
    ImGui::PopFont();
    if (ImGui::BeginPopup("##gctx")) {
        if (v.ctx.node != NONE) {
            if (v.ctx.target != RVA_NONE && ImGui::MenuItem("Follow target")) nav->jump = v.ctx.target;
            const Rva call_target = (v.ctx.target != RVA_NONE && an_func_at(a, v.ctx.target) != NONE) ? v.ctx.target : fn.start;
            if (ImGui::MenuItem(call_target != fn.start ? "View target in Call Graph" : "View function in Call Graph")) {
                v.net_center = call_target;
                v.net_sel = RVA_NONE;
                v.net_recenter = true;
                v.mode = GRAPH_MODE_CALLS;
            }
            if (ImGui::MenuItem("View in References Graph")) {
                v.net_center = v.ctx.target != RVA_NONE ? v.ctx.target : fn.start;
                v.net_sel = RVA_NONE;
                v.net_recenter = true;
                v.mode = GRAPH_MODE_REFS;
            }
            ImGui::Separator();
            if (ImGui::MenuItem("Go to in Listing")) {
                nav->select = v.ctx.rva;
                const Doc* d = ui_doc();
                ui_focus_panel((u8)(PANEL_LISTING + (d ? d->active : 0)));
            }
            if (ui_panel_available(PANEL_DECOMP) && ImGui::MenuItem("Open in Decompiler")) {
                nav->select = v.ctx.rva;
                ui_focus_panel(PANEL_DECOMP);
            }
            if (ImGui::MenuItem("Show Xrefs")) {
                nav->select = v.ctx.rva;
                ui_focus_panel(PANEL_XREFS);
            }
            ImGui::Separator();
            if (ImGui::MenuItem("Rename...", "N")) edit_ui_open_popup(EP_RENAME, v.ctx.target != RVA_NONE ? v.ctx.target : v.ctx.rva);
            if (ImGui::MenuItem("Comment...", ";")) edit_ui_open_popup(EP_COMMENT_EOL, v.ctx.rva);
            if (ImGui::MenuItem("Toggle Breakpoint", "F2")) { ui_move_to(v.ctx.rva); emu_ui_command(CMD_EMU_TOGGLE_BP); }
            ImGui::Separator();
            if (ImGui::MenuItem("Copy address")) {
                char addr[32];
                snprintf(addr, sizeof(addr), "0x%llX", (unsigned long long)program_va(a->prog, v.ctx.rva));
                ui_copy_text(addr);
            }
            if (ImGui::MenuItem("Copy block disassembly")) cfg_copy_block(e, v.ctx.node);
            if (v.ctx.node < V.node_count && (e->ed.off[v.ctx.node].x != 0.0f || e->ed.off[v.ctx.node].y != 0.0f)) {
                ImGui::Separator();
                if (ImGui::MenuItem("Reset block position")) editable_reset_node(&e->ed, v.ctx.node);
            }
        } else {
            if (ImGui::MenuItem("Fit graph", "W")) canvas_command(&c, CMD_GRAPH_FIT);
            if (ImGui::MenuItem("Zoom 100%", "1")) canvas_command(&c, CMD_GRAPH_ZOOM_100);
            if (cur_block != NONE && ImGui::MenuItem("Center on cursor")) {
                const LayoutRect& r = V.nodes[cur_block];
                canvas_center_on(&c, r.x + r.w * 0.5f, cur_line != NONE ? cfg_line_y(e, cur_block, cur_line) : r.y + r.h * 0.5f);
            }
            ImGui::Separator();
            if (ImGui::MenuItem("View function in Call Graph")) {
                v.net_center = fn.start;
                v.net_recenter = true;
                v.mode = GRAPH_MODE_CALLS;
            }
            if (ImGui::MenuItem("Overview minimap", nullptr, c.overview)) {
                c.overview = !c.overview;
                for (int m = 0; m < 3; ++m) v.canvas[m].overview = c.overview;
            }
            if (ImGui::MenuItem("Addresses", nullptr, v.addresses)) v.addresses = !v.addresses;
            if (e->ed.moved && ImGui::MenuItem("Reset layout")) {
                memset(e->ed.off, 0, (size_t)e->ed.L.node_count * sizeof(LayoutPoint));
                e->ed.moved = false;
                e->ed.dirty = true;
            }
        }
        ImGui::EndPopup();
    }

    const HudSwatch hud[] = {
        { u32_alpha(g_pal.ok), "True" },
        { u32_alpha(g_pal.error), "False" },
        { u32_alpha(g_pal.primary), "Jump" },
        { u32_alpha(g_pal.warn), "EH" },
    };
    draw_canvas_hud(&c, hud, e->fg.eh_count ? 4 : 3);
    canvas_end(&c, &V, e->mini_col);

    u32 comments = 0, toks = 0;
    for (u32 l = 0; l < e->line_count; ++l) {
        comments += e->lines[l].kind == LN_COMMENT;
        toks += e->lines[l].tok_count;
    }
    snprintf(v.state, sizeof(v.state), "graph_mode=cfg graph_func=%s blocks=%u edges=%u layers=%u crossings=%u scale=%.2f layout_ms=%.2f "
             "cur_block=%d lines=%u comment_lines=%u tokens=%u moved=%d restored=%d matches=%u canvas=%.0fx%.0f scroll=%.0f,%.0f",
             gv_func_name(a, f, name, sizeof(name)), e->fg.block_count, e->fg.edge_count, e->ed.L.layer_count, e->ed.L.crossings, c.scale,
             e->ms, cur_block == NONE ? -1 : (int)cur_block, e->line_count, comments, toks, e->ed.moved, v.restored, v.find_total,
             c.size.x, c.size.y, c.scroll.x, c.scroll.y);
}

// ---- Calls & Refs drawing ----------------------------------------------------------------------------

static ImVec4 net_accent_vec4(u8 kind) {
    switch (kind) {
        case NK_CENTER: return g_pal.primary;
        case NK_CALLER: return series_vec4(7);
        case NK_CALLEE: return g_pal.ok;
        case NK_BOTH: return g_pal.warn;
        case NK_IMPORT: return ImGui::ColorConvertU32ToFloat4(g_syn.import);
        case NK_STRING: return ImGui::ColorConvertU32ToFloat4(g_syn.string);
        default: return g_pal.on_surface_variant;
    }
}

static ImU32 net_text_color(u8 kind) {
    switch (kind) {
        case NK_IMPORT: return g_syn.import;
        case NK_STRING: return g_syn.string;
        case NK_DATA: return g_syn.text;
        default: return g_syn.func;
    }
}

static ImU32 net_edge_base_color(u8 mode, u8 kind) {
    if (mode == GRAPH_MODE_CALLS) {
        return (kind & CALL_DIRECT) ? u32_alpha(g_pal.primary) : u32_alpha(g_pal.warn);
    }
    switch (kind) {
        case XREF_CALL: return u32_alpha(g_pal.primary);
        case XREF_JUMP: return u32_alpha(g_pal.warn);
        case XREF_WRITE: return u32_alpha(g_pal.error);
        default: return u32_alpha(g_pal.ok);
    }
}

static const char* net_edge_desc(u8 mode, u8 kind) {
    if (mode == GRAPH_MODE_CALLS) {
        if ((kind & CALL_DIRECT) && (kind & CALL_TAIL)) return "call + tail jump";
        return (kind & CALL_DIRECT) ? "direct call" : "tail jump";
    }
    switch (kind) {
        case XREF_CALL: return "call";
        case XREF_JUMP: return "jump";
        case XREF_READ: return "read";
        case XREF_WRITE: return "write";
        default: return "data ref";
    }
}

// Marks ancestors (bit 2), descendants (bit 4), direct neighbors (bit 8), and focus itself (bit 1) in `reach`.
static void compute_reach(const Layout* V, u32 focus, u8* reach) {
    const u32 n = V->node_count;
    memset(reach, 0, n);
    if (focus >= n) return;
    reach[focus] = 1 | 2 | 4 | 8;
    u32 q[MAX_NET_NODES];
    // Mark direct neighbors first.
    for (u32 e = 0; e < V->edge_count; ++e) {
        const LayoutEdge& le = V->edges[e];
        if (le.from == focus && le.to < n) reach[le.to] |= 8;
        if (le.to == focus && le.from < n) reach[le.from] |= 8;
    }
    // BFS backward (ancestors: bit 2).
    u32 h = 0, t = 0;
    q[t++] = focus;
    while (h < t) {
        const u32 cur = q[h++];
        for (u32 e = 0; e < V->edge_count; ++e) {
            const LayoutEdge& le = V->edges[e];
            if (le.to == cur && le.from < n && !(reach[le.from] & 2)) {
                reach[le.from] |= 2;
                if (t < MAX_NET_NODES) q[t++] = le.from;
            }
        }
    }
    // BFS forward (descendants: bit 4).
    h = t = 0;
    q[t++] = focus;
    while (h < t) {
        const u32 cur = q[h++];
        for (u32 e = 0; e < V->edge_count; ++e) {
            const LayoutEdge& le = V->edges[e];
            if (le.from == cur && le.to < n && !(reach[le.to] & 4)) {
                reach[le.to] |= 4;
                if (t < MAX_NET_NODES) q[t++] = le.to;
            }
        }
    }
}

static void draw_net_mode(const Analysis* a, u32 generation, ImFont* mono, GraphNav* nav) {
    UnifiedGraphState& v = s_g;
    const CallGraph* cg = calltree_shared_callgraph(a, generation);
    if (!cg) {
        ImGui::TextDisabled("Out of memory building the call graph.");
        return;
    }

    // Resolve center item.
    const u32 cf = an_func_containing(a, nav->cursor);
    if (v.follow || v.net_center == RVA_NONE) {
        Rva want = cf != NONE ? a->funcs[cf].start : RVA_NONE;
        if (v.mode == GRAPH_MODE_REFS && want == RVA_NONE && nav->cursor < a->prog->img.mem_size) want = nav->cursor;
        if (want != RVA_NONE && want != v.net_center) {
            v.net_center = want;
            v.net_sel = RVA_NONE;
        }
    }
    if (v.net_center == RVA_NONE || (v.mode == GRAPH_MODE_CALLS && an_func_at(a, v.net_center) == NONE)) {
        ImGui::TextDisabled(v.mode == GRAPH_MODE_CALLS ? "The cursor is not inside a function." : "Nothing at the cursor.");
        snprintf(v.state, sizeof(v.state), "graph_mode=%s nodes=0", v.mode == GRAPH_MODE_CALLS ? "calls" : "refs");
        return;
    }

    ImGui::PushFont(mono, 0.0f);
    const f32 font_px = ImGui::GetFontSize();
    ImFont* font = ImGui::GetFont();
    NetLayout* l = &v.net;
    const u32 up = v.mode == GRAPH_MODE_CALLS ? (u32)v.up : (u32)v.depth;
    const u32 down = v.mode == GRAPH_MODE_CALLS ? (u32)v.down : 0;
    const bool inc_imp = v.mode == GRAPH_MODE_CALLS ? v.show_imports : true;
    if (!l->valid || l->generation != generation || l->mode != v.mode || l->center != v.net_center ||
        l->up != up || l->down != down || l->show_imports != inc_imp || l->horizontal != v.horizontal || l->font_px != font_px) {
        if (!build_net_layout(l, cg, a, generation, v.mode, v.net_center, up, down, inc_imp, v.horizontal, font, font_px)) {
            l->valid = false;
            ImGui::PopFont();
            ImGui::TextDisabled("Nothing to show (or out of memory).");
            return;
        }
        v.net_recenter = true;
    }
    if (l->ed.dirty) editable_rebuild(&l->arena, &l->ed, l->line_h);
    if (l->truncated) {
        ImGui::PopFont();
        ImGui::TextColored(g_pal.warn, "Showing the first %u items; lower the depth%s to see the rest.",
                           MAX_NET_NODES, v.mode == GRAPH_MODE_CALLS && v.show_imports ? " or hide Imports" : "");
        ImGui::PushFont(mono, 0.0f);
    }

    const Layout& V = l->ed.V;
    GraphCanvas& c = v.canvas[v.mode];
    canvas_begin(&c, v.mode == GRAPH_MODE_CALLS ? "##calls" : "##refs", V.width, V.height);
    if (v.net_recenter && V.node_count) {
        if (V.width <= c.size.x && V.height <= c.size.y) {
            c.scale = 1.0f;
            canvas_center_on(&c, V.width * 0.5f, V.height * 0.5f);
        } else {
            canvas_fit(&c);
            if (c.scale < 0.55f) {
                // Large graph: keep readable zoom centered on the focus item rather than shrinking to specks.
                c.scale = 0.75f;
                const LayoutRect& r = V.nodes[0];
                canvas_center_on(&c, r.x + r.w * 0.5f, r.y + r.h * 0.5f);
            }
        }
        v.net_recenter = false;
    }

    // Inline find over node names and secondary info.
    u8 match_mask[MAX_NET_NODES] = {};
    u32 find_hit_node = NONE;
    v.find_total = 0;
    const bool find_active = v.find_open && v.find_buf[0] != 0;
    if (find_active) {
        for (u32 i = 0; i < l->node_count; ++i) {
            const NetNode& gn = l->nodes[i];
            if (contains_ci(gn.full_name, (u32)strlen(gn.full_name), v.find_buf) ||
                contains_ci(gn.info, (u32)strlen(gn.info), v.find_buf)) {
                match_mask[i] = 1;
                if (v.find_total == v.find_cur) find_hit_node = i;
                ++v.find_total;
            }
        }
        if (v.find_total && v.find_cur >= v.find_total) {
            v.find_cur = 0;
            for (u32 i = 0; i < l->node_count; ++i)
                if (match_mask[i]) { find_hit_node = i; break; }
        }
        if (v.find_jump && find_hit_node != NONE) {
            const LayoutRect& r = V.nodes[find_hit_node];
            canvas_center_on(&c, r.x + r.w * 0.5f, r.y + r.h * 0.5f);
        }
    }
    v.find_jump = false;

    // Selected & hovered node + call/reference chain highlight.
    u32 sel_node = NONE;
    for (u32 i = 0; i < l->node_count && v.net_sel != RVA_NONE; ++i)
        if (l->nodes[i].rva == v.net_sel) { sel_node = i; break; }
    const u32 hov_node = (c.hovered && !c.mm_hovered && c.drag == 0) ? layout_node_at(&V, c.hover_at) : NONE;
    const u32 focus_node = hov_node != NONE ? hov_node : sel_node;
    u8 reach[MAX_NET_NODES] = {};
    const bool chain_on = focus_node != NONE;
    if (chain_on) compute_reach(&V, focus_node, reach);

    // Style edges.
    for (u32 i = 0; i < V.edge_count; ++i) {
        const LayoutEdge& le = V.edges[i];
        const NetEdgeMeta& em = l->emeta[i];
        const bool direct = chain_on && (le.from == focus_node || le.to == focus_node);
        const bool in_chain = chain_on && !direct && (((reach[le.from] & 2) && (reach[le.to] & 2)) ||
                                                      ((reach[le.from] & 4) && (reach[le.to] & 4)));
        const bool back = (le.flags & (LE_BACK | LE_SELF)) != 0;
        const bool dashed = (v.mode == GRAPH_MODE_CALLS && !(em.kind & CALL_DIRECT)) ||
                            (v.mode == GRAPH_MODE_REFS && em.kind != XREF_CALL && em.kind != XREF_JUMP);
        ImU32 col = net_edge_base_color(v.mode, em.kind);
        f32 width = 1.4f + (back ? 0.6f : 0.0f);
        u8 flags = dashed ? CE_DASHED : 0;
        if (direct) {
            col = col_brighten(col, 0.3f);
            width = 2.6f;
            flags |= CE_TOP;
        } else if (in_chain) {
            width = 1.85f;
            flags |= CE_TOP;
        } else if (chain_on) {
            col = col_scale_alpha(col, 0.22f);
            width = 1.1f;
        }
        l->edge_style[i] = { col, width, flags, (!chain_on || direct || in_chain) ? em.label : nullptr };
    }
    const u32 hov_edge = (hov_node == NONE && c.hovered && !c.mm_hovered && c.drag == 0)
                             ? canvas_edge_at(&c, &V, l->edge_style, c.hover_at, 7.0f) : NONE;
    if (hov_edge != NONE) {
        l->edge_style[hov_edge].color = col_brighten(net_edge_base_color(v.mode, l->emeta[hov_edge].kind), 0.4f);
        l->edge_style[hov_edge].width = 3.2f;
        l->edge_style[hov_edge].flags |= CE_TOP;
        l->edge_style[hov_edge].label = l->emeta[hov_edge].label;
    }
    canvas_draw_edges(&c, &V, l->edge_style, font, font_px);

    // Draw node cards.
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const f32 text_px = (f32)(int)(font_px * c.scale);
    const bool text = text_px >= 5.0f;
    const f32 rad = fminf(5.0f, 3.5f * c.scale + 1.0f);
    const bool draw_shadow = c.scale >= 0.42f;
    const ImU32 shadow_col = IM_COL32(0, 0, 0, theme_is_dark() ? 70 : 24);
    const f32 stripe_s = fmaxf(2.0f, l->stripe_w * c.scale);

    for (u32 i = 0; i < V.node_count; ++i) {
        const LayoutRect& r = V.nodes[i];
        const NetNode& gn = l->nodes[i];
        const bool is_center = i == 0;
        const bool is_sel = i == sel_node;
        const bool is_hov = i == hov_node;
        const bool is_match = find_active && match_mask[i] != 0;
        const bool dim_chain = chain_on && reach[i] == 0;
        const bool dim_find = find_active && v.find_total > 0 && !is_match;
        const f32 alpha = (dim_chain || dim_find) ? 0.38f : 1.0f;
        const ImVec4 acc = net_accent_vec4(gn.kind);

        l->mini_col[i] = is_match ? u32_alpha(g_pal.warn) : is_center ? u32_alpha(g_pal.primary)
                       : is_sel ? u32_alpha(g_pal.warn) : u32_alpha(acc, dim_chain ? 0.35f : 0.85f);
        if (!canvas_visible(&c, r.x, r.y, r.w, r.h)) continue;
        if (gn.func_id != NONE) decomp_pool_hint(gv_session(a), gn.func_id, DCPRIO_CLICKABLE);

        const ImVec2 p0 = canvas_to_screen(&c, r.x, r.y);
        const ImVec2 p1 = canvas_to_screen(&c, r.x + r.w, r.y + r.h);
        if (draw_shadow && alpha > 0.5f)
            dl->AddRectFilled(ImVec2(p0.x + 2.0f, p0.y + 3.0f), ImVec2(p1.x + 2.0f, p1.y + 3.0f), shadow_col, rad);
        const ImU32 fill = is_center
            ? u32_mix(g_pal.container, g_pal.primary, theme_is_dark() ? 0.18f : 0.10f, alpha)
            : u32_mix(g_pal.container, acc, theme_is_dark() ? 0.06f : 0.04f, alpha);
        dl->AddRectFilled(p0, p1, fill, rad);
        // Colored left accent stripe.
        dl->AddRectFilled(p0, ImVec2(p0.x + stripe_s, p1.y), u32_alpha(acc, alpha), rad, ImDrawFlags_RoundLeft);

        const ImU32 bcol = is_match ? u32_alpha(g_pal.warn)
                         : (is_sel || is_hov) ? u32_alpha(g_pal.primary)
                         : is_center ? u32_alpha(g_pal.primary, 0.9f * alpha)
                         : u32_alpha(g_pal.outline_variant, alpha);
        const f32 bw = (is_sel || is_center || is_match) ? 2.0f : is_hov ? 1.5f : 1.0f;
        dl->AddRect(p0, p1, bcol, rad, bw);
        if (!text) continue;

        const f32 tx = p0.x + stripe_s + (l->pad + 3.0f) * c.scale;
        const f32 ty = p0.y + l->pad * c.scale;
        dl->AddText(font, text_px, ImVec2(tx, ty), col_scale_alpha(net_text_color(gn.kind), alpha), gn.name);
        if (gn.badge[0] && c.scale >= 0.58f) {
            const f32 bpx = fmaxf(8.0f, floorf(text_px * 0.80f));
            const ImVec2 bs = font->CalcTextSizeA(bpx, 1e9f, 0.0f, gn.badge);
            const f32 bx = p1.x - l->pad * c.scale - bs.x;
            const f32 name_end = tx + font->CalcTextSizeA(text_px, 1e9f, 0.0f, gn.name).x + 6.0f;
            if (bx > name_end)
                dl->AddText(font, bpx, ImVec2(bx, ty + (text_px - bs.y) * 0.5f), col_scale_alpha(g_syn.dim, alpha), gn.badge);
        }
        dl->AddText(font, text_px, ImVec2(tx, ty + l->line_h * c.scale), col_scale_alpha(g_syn.dim, alpha), gn.info);
    }

    // Hover tooltips & delayed disassembly/C preview.
    ImGui::PopFont();
    if (hov_edge != NONE && !ImGui::IsPopupOpen(nullptr, ImGuiPopupFlags_AnyPopup)) {
        const LayoutEdge& le = V.edges[hov_edge];
        const NetEdgeMeta& em = l->emeta[hov_edge];
        ImGui::SetTooltip("%s -> %s\n%s (%u %s)\nDouble-click to jump to endpoint",
                          l->nodes[le.from].full_name, l->nodes[le.to].full_name,
                          net_edge_desc(v.mode, em.kind), em.sites,
                          v.mode == GRAPH_MODE_CALLS ? (em.sites == 1 ? "site" : "sites") : (em.sites == 1 ? "ref" : "refs"));
    } else if (hov_node != NONE) {
        const NetNode& gn = l->nodes[hov_node];
        if (!text && !ImGui::IsPopupOpen(nullptr, ImGuiPopupFlags_AnyPopup)) {
            ImGui::SetTooltip("%s\n%s", gn.full_name, gn.info);
        } else {
            update_hover_preview(c, gn.rva, false);
        }
    } else {
        update_hover_preview(c, RVA_NONE, true);
    }
    ImGui::PushFont(mono, 0.0f);

    // Left click: select + grab for drag; double-click -> jump (Shift+double-click -> inspect CFG).
    if (c.clicked) {
        const u32 hit = layout_node_at(&V, c.click_at);
        v.drag_node = hit;
        if (hit != NONE) {
            canvas_grab(&c);
            const NetNode& gn = l->nodes[hit];
            v.net_sel = gn.rva;
            if (c.double_clicked) {
                nav->jump = gn.rva;
                if (ImGui::GetIO().KeyShift && gn.func_id != NONE) {
                    v.mode = GRAPH_MODE_CFG;
                    v.reveal = true;
                } else if (!v.follow) {
                    v.net_center = gn.rva;
                }
            }
        } else {
            v.net_sel = RVA_NONE;
            if (c.double_clicked && hov_edge != NONE) {
                const LayoutEdge& le = V.edges[hov_edge];
                const LayoutRect& A = V.nodes[le.from];
                const LayoutRect& B = V.nodes[le.to];
                const f32 da = (A.x + A.w * 0.5f - c.click_at.x) * (A.x + A.w * 0.5f - c.click_at.x) +
                               (A.y + A.h * 0.5f - c.click_at.y) * (A.y + A.h * 0.5f - c.click_at.y);
                const f32 db = (B.x + B.w * 0.5f - c.click_at.x) * (B.x + B.w * 0.5f - c.click_at.x) +
                               (B.y + B.h * 0.5f - c.click_at.y) * (B.y + B.h * 0.5f - c.click_at.y);
                const LayoutRect& dst = db >= da ? B : A;
                canvas_center_on(&c, dst.x + dst.w * 0.5f, dst.y + dst.h * 0.5f);
            }
        }
    }
    if (v.drag_node != NONE && v.drag_node < V.node_count && (c.grab_delta.x != 0.0f || c.grab_delta.y != 0.0f)) {
        l->ed.off[v.drag_node].x += c.grab_delta.x;
        l->ed.off[v.drag_node].y += c.grab_delta.y;
        l->ed.moved = l->ed.dirty = true;
    }
    if (c.drag != 3) v.drag_node = NONE;

    // Right-click context menu.
    if (c.right_clicked) {
        const u32 hit = layout_node_at(&V, c.right_click_at);
        v.ctx = {};
        v.ctx.mode = v.mode;
        v.ctx.node = hit;
        v.ctx.func_id = NONE;
        v.ctx.rva = RVA_NONE;
        if (hit != NONE) {
            const NetNode& gn = l->nodes[hit];
            v.net_sel = gn.rva;
            v.ctx.rva = gn.rva;
            v.ctx.func_id = gn.func_id;
            strncpy_s(v.ctx.name, gn.full_name, _TRUNCATE);
        }
        ImGui::OpenPopup("##gctx");
    }
    ImGui::PopFont();
    if (ImGui::BeginPopup("##gctx")) {
        if (v.ctx.node != NONE) {
            if (v.ctx.func_id != NONE && ImGui::MenuItem("Inspect Control Flow (CFG)")) {
                nav->jump = v.ctx.rva;
                v.mode = GRAPH_MODE_CFG;
                v.reveal = true;
            }
            if (ImGui::MenuItem("Center Graph here")) {
                v.net_center = v.ctx.rva;
                v.net_sel = v.ctx.rva;
                v.net_recenter = true;
                if (v.follow) nav->jump = v.ctx.rva;
            }
            if (v.mode == GRAPH_MODE_CALLS && ImGui::MenuItem("View References around item")) {
                v.net_center = v.ctx.rva;
                v.net_sel = RVA_NONE;
                v.net_recenter = true;
                v.mode = GRAPH_MODE_REFS;
            } else if (v.mode == GRAPH_MODE_REFS && v.ctx.func_id != NONE && ImGui::MenuItem("View Call Graph around function")) {
                v.net_center = v.ctx.rva;
                v.net_sel = RVA_NONE;
                v.net_recenter = true;
                v.mode = GRAPH_MODE_CALLS;
            }
            ImGui::Separator();
            if (ImGui::MenuItem("Go to in Listing")) {
                nav->jump = v.ctx.rva;
                const Doc* d = ui_doc();
                ui_focus_panel((u8)(PANEL_LISTING + (d ? d->active : 0)));
            }
            if (v.ctx.func_id != NONE && ui_panel_available(PANEL_DECOMP) && ImGui::MenuItem("Open in Decompiler")) {
                nav->jump = v.ctx.rva;
                ui_focus_panel(PANEL_DECOMP);
            }
            if (ImGui::MenuItem("Show Xrefs")) {
                nav->jump = v.ctx.rva;
                ui_focus_panel(PANEL_XREFS);
            }
            ImGui::Separator();
            if (ImGui::MenuItem("Copy name")) ui_copy_text(v.ctx.name);
            if (v.ctx.rva != RVA_NONE && ImGui::MenuItem("Copy address")) {
                char addr[32];
                snprintf(addr, sizeof(addr), "0x%llX", (unsigned long long)program_va(a->prog, v.ctx.rva));
                ui_copy_text(addr);
            }
            if (v.ctx.node < V.node_count && (l->ed.off[v.ctx.node].x != 0.0f || l->ed.off[v.ctx.node].y != 0.0f)) {
                ImGui::Separator();
                if (ImGui::MenuItem("Reset node position")) editable_reset_node(&l->ed, v.ctx.node);
            }
        } else {
            if (ImGui::MenuItem("Fit graph", "W")) canvas_command(&c, CMD_GRAPH_FIT);
            if (ImGui::MenuItem("Zoom 100%", "1")) canvas_command(&c, CMD_GRAPH_ZOOM_100);
            if (V.node_count && ImGui::MenuItem("Center on focus node")) {
                const LayoutRect& r = V.nodes[0];
                canvas_center_on(&c, r.x + r.w * 0.5f, r.y + r.h * 0.5f);
            }
            ImGui::Separator();
            if (ImGui::MenuItem("Horizontal layout (LR)", nullptr, v.horizontal)) v.horizontal = !v.horizontal;
            if (v.mode == GRAPH_MODE_CALLS && ImGui::MenuItem("Show imports", nullptr, v.show_imports)) v.show_imports = !v.show_imports;
            if (ImGui::MenuItem("Follow cursor", nullptr, v.follow)) v.follow = !v.follow;
            if (ImGui::MenuItem("Overview minimap", nullptr, c.overview)) {
                c.overview = !c.overview;
                for (int m = 0; m < 3; ++m) v.canvas[m].overview = c.overview;
            }
            if (l->ed.moved && ImGui::MenuItem("Reset layout")) {
                memset(l->ed.off, 0, (size_t)l->ed.L.node_count * sizeof(LayoutPoint));
                l->ed.moved = false;
                l->ed.dirty = true;
            }
        }
        ImGui::EndPopup();
    }

    if (v.mode == GRAPH_MODE_CALLS) {
        const HudSwatch hud[] = {
            { u32_alpha(series_vec4(7)), "Caller" },
            { u32_alpha(g_pal.primary), "Center" },
            { u32_alpha(g_pal.ok), "Callee" },
            { g_syn.import, "Import" },
        };
        draw_canvas_hud(&c, hud, v.show_imports ? 4 : 3);
    } else {
        const HudSwatch hud[] = {
            { u32_alpha(g_pal.primary), "Center" },
            { u32_alpha(g_pal.ok), "Func" },
            { g_syn.import, "Import" },
            { g_syn.string, "String" },
        };
        draw_canvas_hud(&c, hud, 4);
    }
    canvas_end(&c, &V, l->mini_col);

    snprintf(v.state, sizeof(v.state), "graph_mode=%s center=0x%X nodes=%u edges=%u layers=%u horiz=%d imports=%d scale=%.2f "
             "layout_ms=%.2f moved=%d matches=%u",
             v.mode == GRAPH_MODE_CALLS ? "calls" : "refs", v.net_center, l->node_count, l->edge_count, l->ed.L.layer_count,
             v.horizontal ? 1 : 0, v.show_imports ? 1 : 0, c.scale, l->ms, l->ed.moved ? 1 : 0, v.find_total);
}

// ---- public entry points -----------------------------------------------------------------------------

void graph_view_reveal() { s_g.reveal = true; }

void graph_view_set_mode(u8 mode) {
    if (mode > GRAPH_MODE_REFS) return;
    if (s_g.mode != mode) {
        s_g.mode = mode;
        s_g.drag_node = NONE;
        s_g.hover_rva = RVA_NONE;
        if (mode == GRAPH_MODE_CFG) s_g.reveal = true;
        else s_g.net_recenter = true;
    }
}

u8 graph_view_mode() { return s_g.mode; }

bool graph_view_command(u8 cmd) {
    if (cmd == CMD_FILTER) {
        s_g.find_open = true;
        s_g.find_focus = true;
        return true;
    }
    if ((cmd == CMD_BACK || cmd == CMD_CLEAR_FILTER) && s_g.find_open) {
        s_g.find_open = false;
        s_g.find_buf[0] = 0;
        return true;
    }
    if (cmd == CMD_FOLLOW && s_g.mode != GRAPH_MODE_CFG && s_g.net_sel != RVA_NONE) {
        ui_navigate(s_g.net_sel);
        return true;
    }
    return false;
}

void graph_view_state(char* buf, u32 cap) {
    snprintf(buf, cap, "%s", s_g.state[0] ? s_g.state : "graph=-");
}

bool graph_view_draw(const char* title, bool* p_open, const Analysis* a, u32 generation, ImFont* mono, GraphNav* nav) {
    nav->select = nav->jump = RVA_NONE;
    const bool open = ImGui::Begin(title, p_open, ImGuiWindowFlags_NoFocusOnAppearing);
    const bool focused = ImGui::IsWindowFocused(ImGuiFocusedFlags_ChildWindows | ImGuiFocusedFlags_NoPopupHierarchy);
    if (!open) { ImGui::End(); return focused; }
    UnifiedGraphState& v = s_g;
    if (!a) {
        ImGui::TextDisabled("No analysis yet.");
        snprintf(v.state, sizeof(v.state), "graph=-");
        ImGui::End();
        return focused;
    }

    // ---- unified toolbar ----
    static const char* const mode_labels[3] = { "CFG", "Calls", "Refs" };
    u32 m = v.mode;
    if (theme_segmented("##gmode", mode_labels, 3, &m)) graph_view_set_mode((u8)m);
    theme_help("CFG: control flow of the current function\nCalls: caller / callee graph\nRefs: cross-reference proximity graph");

    GraphCanvas& active_c = v.canvas[v.mode];
    ImGui::SameLine();
    if (v.mode == GRAPH_MODE_CFG) {
        const u32 f = an_func_containing(a, nav->cursor);
        if (f != NONE) {
            char name[256];
            ImGui::AlignTextToFramePadding();
            ImGui::TextUnformatted(gv_func_name(a, f, name, sizeof(name)));
            ImGui::SameLine();
            ImGui::TextDisabled("%u blk", a->funcs[f].block_count);
            ImGui::SameLine();
        }
        theme_tool_toggle("Addresses", &v.addresses);
        theme_help("Show instruction addresses inside CFG blocks");
    } else if (v.mode == GRAPH_MODE_CALLS) {
        const f32 iw = theme_int_input_width(2);
        ImGui::SetNextItemWidth(iw);
        ImGui::InputInt("callers", &v.up);
        ImGui::SameLine();
        ImGui::SetNextItemWidth(iw);
        ImGui::InputInt("callees", &v.down);
        v.up = v.up < 0 ? 0 : v.up > 8 ? 8 : v.up;
        v.down = v.down < 0 ? 0 : v.down > 8 ? 8 : v.down;
        ImGui::SameLine();
        theme_tool_toggle("Imports", &v.show_imports);
        theme_help("Include external imported functions");
        ImGui::SameLine();
        theme_tool_toggle("LR", &v.horizontal);
        theme_help("Left-to-right (horizontal) vs top-to-bottom layout");
        ImGui::SameLine();
        theme_tool_toggle("Follow", &v.follow);
        theme_help("Follow the active listing cursor");
    } else {
        ImGui::SetNextItemWidth(theme_int_input_width(2));
        ImGui::InputInt("depth", &v.depth);
        v.depth = v.depth < 1 ? 1 : v.depth > 4 ? 4 : v.depth;
        ImGui::SameLine();
        theme_tool_toggle("LR", &v.horizontal);
        theme_help("Left-to-right (horizontal) vs top-to-bottom layout");
        ImGui::SameLine();
        theme_tool_toggle("Follow", &v.follow);
        theme_help("Follow the active listing cursor");
    }

    ImGui::SameLine();
    if (theme_tool_button("Fit")) canvas_command(&active_c, CMD_GRAPH_FIT);
    theme_help("Fit whole graph (W)");
    ImGui::SameLine();
    if (theme_tool_button("100%")) canvas_command(&active_c, CMD_GRAPH_ZOOM_100);
    theme_help("Reset zoom to 100% (1)");
    ImGui::SameLine();
    bool ov = active_c.overview;
    if (theme_tool_toggle("Overview", &ov)) {
        for (int i = 0; i < 3; ++i) v.canvas[i].overview = ov;
    }
    ImGui::SameLine();
    if (theme_tool_toggle("Find", &v.find_open) && v.find_open) v.find_focus = true;
    theme_help("Find inside graph (Ctrl+F)");

    // Reset layout button when the active layout has manually dragged nodes.
    if (v.mode == GRAPH_MODE_CFG) {
        const u32 f = an_func_containing(a, nav->cursor);
        for (u32 i = 0; i < CACHE_SLOTS; ++i) {
            CfgLayout* e = &s_cfg_cache[i];
            if (e->valid && e->generation == generation && e->func == f && e->ed.moved) {
                ImGui::SameLine();
                if (theme_tool_button("Reset layout")) {
                    memset(e->ed.off, 0, (size_t)e->ed.L.node_count * sizeof(LayoutPoint));
                    e->ed.moved = false;
                    e->ed.dirty = true;
                }
                break;
            }
        }
    } else if (v.net.valid && v.net.ed.moved) {
        ImGui::SameLine();
        if (theme_tool_button("Reset layout")) {
            memset(v.net.ed.off, 0, (size_t)v.net.ed.L.node_count * sizeof(LayoutPoint));
            v.net.ed.moved = false;
            v.net.ed.dirty = true;
        }
    }

    // ---- optional inline find bar ----
    if (v.find_open) {
        if (v.find_focus) { ImGui::SetKeyboardFocusHere(); v.find_focus = false; }
        ImGui::SetNextItemWidth(ImGui::GetFontSize() * 18.0f);
        const bool enter = ImGui::InputTextWithHint("##gfind", v.mode == GRAPH_MODE_CFG ? "Find in CFG..." : "Find node...",
                                                    v.find_buf, sizeof(v.find_buf), ImGuiInputTextFlags_EnterReturnsTrue);
        if (ImGui::IsItemEdited()) { v.find_cur = 0; v.find_jump = true; }
        if (enter && v.find_total) {
            if (ImGui::GetIO().KeyShift) v.find_cur = v.find_cur ? v.find_cur - 1 : v.find_total - 1;
            else v.find_cur = (v.find_cur + 1) % v.find_total;
            v.find_jump = true;
            v.find_focus = true;
        }
        if (ImGui::IsItemFocused() && ImGui::IsKeyPressed(ImGuiKey_Escape)) {
            v.find_open = false;
            v.find_buf[0] = 0;
        }
        ImGui::SameLine();
        if (theme_tool_button("Prev") && v.find_total) {
            v.find_cur = v.find_cur ? v.find_cur - 1 : v.find_total - 1;
            v.find_jump = true;
        }
        ImGui::SameLine();
        if (theme_tool_button("Next") && v.find_total) {
            v.find_cur = (v.find_cur + 1) % v.find_total;
            v.find_jump = true;
        }
        ImGui::SameLine();
        if (v.find_buf[0]) {
            if (v.find_total) ImGui::TextDisabled("%u / %u", v.find_cur + 1, v.find_total);
            else ImGui::TextColored(g_pal.warn, "0 matches");
        }
        ImGui::SameLine();
        if (theme_tool_button("x")) { v.find_open = false; v.find_buf[0] = 0; }
    }

    // ---- active mode canvas ----
    if (v.mode == GRAPH_MODE_CFG) draw_cfg_mode(a, generation, mono, nav);
    else draw_net_mode(a, generation, mono, nav);

    ImGui::End();
    return focused;
}
