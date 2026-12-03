// Graph commands (DESIGN.md §6.7, §9): a function's control-flow graph, the call graph around a function, and caller /
// callee trees. Output as text, JSON (--json or --format json) or Graphviz DOT (--format dot), so agents can read
// the structure and tools can draw it; `cfg --layout` adds the coordinates of the GUI's layered layout.
#include "api/api.h"
#include "core/arena.h"
#include "graph/callgraph.h"
#include "graph/proximity.h"
#include <stdio.h>
#include <string.h>

enum GraphFormat : u8 { GF_TEXT, GF_DOT };

typedef bool (*ScratchFn)(CmdCtx* ctx, const CmdArgs* args, CmdOut* o, Arena* scratch);

// Runs `fn` with a scratch arena (call graphs, layouts) that is freed afterwards.
static bool with_scratch(CmdCtx* ctx, const CmdArgs* args, CmdOut* o, ScratchFn fn) {
    Arena arena;
    if (!arena_init(&arena, 4 * GiB)) return out_error(o, "out of memory");
    const bool ok = fn(ctx, args, o, &arena);
    arena_free(&arena);
    return ok;
}

static const char* FORMAT_HELP = "Output: text (default), json (same as --json) or dot (Graphviz)";

static bool graph_format(const CmdArgs* args, CmdOut* o, u8* fmt) {
    const char* f = arg_str(args, "format", "text");
    *fmt = GF_TEXT;
    if (!_stricmp(f, "dot")) *fmt = GF_DOT;
    else if (!_stricmp(f, "json")) {
        if (!o->json && !o->buf.count) {        // switch the writer to JSON before anything is written
            o->json = true;
            jw_obj_begin(&o->jw);
        }
    } else if (_stricmp(f, "text")) {
        return out_error(o, "format must be text, json or dot");
    }
    return true;
}

static u32 func_at_arg(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    Rva rva;
    if (!arg_addr(ctx, args, "address", &rva, o)) return NONE;
    u32 f = an_func_at(ctx->an, rva);
    if (f == NONE) f = an_func_containing(ctx->an, rva);
    if (f == NONE) out_error(o, "no function contains %016llX", (unsigned long long)ctx_va(ctx, rva));
    return f;
}

// DOT string literal contents: quotes and backslashes escaped; `left` ends lines with \l (left-justified).
static void dot_escape(Vec<char>* b, const char* s) {
    for (; *s; ++s) {
        if (*s == '"' || *s == '\\') buf_append(b, "\\", 1);
        if (*s == '\n') { buf_append(b, "\\l", 2); continue; }
        buf_append(b, s, 1);
    }
}

static const char* edge_kind_name(u8 kind) {
    switch (kind) {
        case EDGE_FALL: return "fall";
        case EDGE_JUMP: return "jump";
        case EDGE_COND_TAKEN: return "taken";
        case EDGE_COND_FALL: return "not_taken";
        case EDGE_SWITCH: return "case";
        case EDGE_EH: return "eh";
        default: return "?";
    }
}

static const char* node_name(CmdCtx* ctx, const CallGraph* cg, u32 node, char* buf, u32 cap) {
    if (node < cg->func_count) return db_func_name(ctx->db, ctx->an, node, buf, cap);
    return cg_node_name(cg, ctx->an, node, buf, cap);
}

// ---- cfg ----

static const ArgDesc s_cfg_args[] = {
    { "address", ARG_ADDR, ARGF_REQUIRED | ARGF_POSITIONAL, "Any address inside the function, or its name" },
    { "format", ARG_STRING, 0, FORMAT_HELP },
    { "insns", ARG_BOOL, 0, "Include each block's disassembly" },
    { "layout", ARG_BOOL, 0, "Include the layered layout (block rects, edge polylines; 8 units per column, 16 per line)" },
};

static void block_flags(u16 f, char* buf, u32 cap) {
    static const struct { u16 bit; const char* name; } names[] = {
        { BLK_RET, "ret" }, { BLK_TAILCALL, "tailcall" }, { BLK_NORETURN_CALL, "noreturn_call" },
        { BLK_INDIRECT, "indirect" }, { BLK_TRAP, "trap" }, { BLK_SWITCH, "switch" },
    };
    u32 n = 0;
    buf[0] = 0;
    for (const auto& x : names)
        if ((f & x.bit) && n + strlen(x.name) + 2 < cap) n += (u32)snprintf(buf + n, cap - n, "%s%s", n ? "," : "", x.name);
}

// A local block index, "-" (text) / omitted (JSON) when there is none.
static void blk_ref(CmdOut* o, const char* key, u32 b) {
    if (b == NONE) out_text(o, "-");
    else out_u64(o, key, b);
}

// Exception clauses of a bytecode function: guarded block range, handler (and filter) block, kind and caught type.
static void cfg_ehs(CmdCtx* ctx, const FlowGraph* g, CmdOut* o) {
    if (!g->eh_count) return;
    static const char* const kinds[] = { "catch", "finally", "fault", "filter" };
    out_list_begin(o, "eh");
    for (u32 i = 0; i < g->eh_count && !out_full(o); ++i) {
        const FlowEh& e = g->ehs[i];
        out_obj_begin(o, nullptr);
        out_text(o, "  eh ");
        out_str(o, "kind", e.kind < ARRAY_COUNT(kinds) ? kinds[e.kind] : "?");
        out_text(o, " ");
        out_hex(o, "try_start", ctx_va(ctx, e.try_start));
        out_text(o, "..");
        out_hex(o, "try_end", ctx_va(ctx, e.try_end));
        out_text(o, "  blocks ");
        blk_ref(o, "try_block", e.try_block);
        out_text(o, "..");
        blk_ref(o, "last_block", e.last_block);
        out_text(o, " -> handler ");
        blk_ref(o, "handler", e.handler);
        if (e.filter != NONE) {
            out_text(o, ", filter ");
            blk_ref(o, "filter", e.filter);
        }
        if (e.type && e.type[0]) {
            out_text(o, "  ");
            out_str(o, "type", e.type);
        }
        out_text(o, "\n");
        out_obj_end(o);
    }
    out_list_end(o);
}

static bool cfg_impl(CmdCtx* ctx, const CmdArgs* args, CmdOut* o, Arena* scratch) {
    u8 fmt;
    if (!graph_format(args, o, &fmt)) return false;
    const u32 f = func_at_arg(ctx, args, o);
    if (f == NONE) return false;
    const Analysis* a = ctx->an;
    const Func& fn = a->funcs[f];
    const bool insns = arg_bool(args, "insns"), want_layout = arg_bool(args, "layout");
    FlowGraph g;
    if (!flowgraph_build(&g, a, f, scratch)) return out_error(o, "out of memory");
    char name[256], text[256], flags[64];
    const char* fname = db_func_name(ctx->db, a, f, name, sizeof(name));

    Layout L = {};
    if (want_layout) {
        LayoutSize* sizes = arena_push_array<LayoutSize>(scratch, g.block_count + 1);
        if (!sizes) return out_error(o, "out of memory");
        for (u32 b = 0; b < g.block_count; ++b) {
            const Block& blk = a->blocks[fn.first_block + b];
            u32 cols = (u32)strlen(db_name_at(ctx->db, a, blk.start, text, sizeof(text)) ? text : "") + 1;
            for (u32 i = 0; insns && i < blk.insn_count; ++i) {
                const u32 n = db_format_insn(ctx->db, a, a->insns[blk.first_insn + i].rva, text, sizeof(text));
                if (n > cols) cols = n;
            }
            const u32 lines = 1 + (insns ? blk.insn_count : 1);
            sizes[b] = { 8.0f * (f32)(cols < 12 ? 12 : cols) + 8.0f, 16.0f * (f32)lines + 8.0f };
        }
        LayoutParams p = layout_default_params();
        p.node_gap = 32.0f;
        p.layer_gap = 32.0f;
        p.track_gap = 10.0f;
        if (!layout_graph(&L, scratch, sizes, g.block_count, g.edges, g.edge_count, g.entry, &p)) return out_error(o, "out of memory");
    }

    if (fmt == GF_DOT) {
        Vec<char> b = {};
        buf_printf(&b, "digraph \"");
        dot_escape(&b, fname);
        buf_printf(&b, "\" {\n  node [shape=box fontname=\"Consolas\" fontsize=10];\n");
        for (u32 i = 0; i < g.block_count; ++i) {
            const Block& blk = a->blocks[fn.first_block + i];
            buf_printf(&b, "  b%u [label=\"", i);
            const char* label = db_name_at(ctx->db, a, blk.start, text, sizeof(text));
            dot_escape(&b, label ? label : "?");
            buf_append(&b, ":\\l", 3);
            if (insns) {
                for (u32 k = 0; k < blk.insn_count; ++k) {
                    db_format_insn(ctx->db, a, a->insns[blk.first_insn + k].rva, text, sizeof(text));
                    dot_escape(&b, text);
                    buf_append(&b, "\\l", 2);
                }
            } else {
                buf_printf(&b, "%u instructions\\l", blk.insn_count);
            }
            buf_printf(&b, "\"%s];\n", i == g.entry ? " style=bold" : "");
        }
        for (u32 e = 0; e < g.edge_count; ++e) {
            const u8 k = g.kinds[e];
            const char* color = k == EDGE_COND_TAKEN ? "darkgreen" : k == EDGE_COND_FALL ? "red" : k == EDGE_EH ? "gray" : "blue";
            buf_printf(&b, "  b%u -> b%u [color=%s%s];\n", g.edges[e].from, g.edges[e].to, color, k == EDGE_EH ? " style=dashed" : "");
        }
        buf_printf(&b, "}\n");
        vec_push(&b, '\0');
        out_str(o, "dot", b.data);
        vec_free(&b);
        return true;
    }

    out_text(o, "cfg of ");
    out_str(o, "function", fname);
    out_text(o, " (");
    out_hex(o, "address", ctx_va(ctx, fn.start));
    out_text(o, "): ");
    out_u64(o, "block_count", g.block_count);
    out_text(o, " blocks, ");
    out_u64(o, "edge_count", g.edge_count);
    out_text(o, " edges, entry block ");
    out_u64(o, "entry", g.entry);
    out_text(o, "\n");
    out_list_begin(o, "blocks");
    for (u32 i = 0; i < g.block_count && !out_full(o); ++i) {
        const Block& blk = a->blocks[fn.first_block + i];
        out_obj_begin(o, nullptr);
        out_text(o, "  [");
        out_u64(o, "index", i);
        out_text(o, "] ");
        out_hex(o, "start", ctx_va(ctx, blk.start));
        out_text(o, "..");
        out_hex(o, "end", ctx_va(ctx, blk.start + blk.size));
        out_text(o, "  ");
        out_u64(o, "instructions", blk.insn_count, 4);
        out_text(o, " insns  ");
        const char* label = db_name_at(ctx->db, a, blk.start, text, sizeof(text));
        out_str(o, "name", label ? label : "");
        block_flags(blk.flags, flags, sizeof(flags));
        if (flags[0]) out_text(o, "  [%s]", flags);
        out_json_str(o, "flags", flags);
        out_text(o, "  ->");
        out_list_begin(o, "successors");
        for (u32 e = 0; e < g.edge_count; ++e) {
            if (g.edges[e].from != i) continue;
            out_obj_begin(o, nullptr);
            out_text(o, " ");
            out_u64(o, "to", g.edges[e].to);
            out_text(o, " (");
            out_str(o, "kind", edge_kind_name(g.kinds[e]));
            out_text(o, ")");
            out_obj_end(o);
        }
        out_list_end(o);
        out_text(o, "\n");
        if (want_layout) {
            const LayoutRect& r = L.nodes[i];
            out_obj_begin(o, "rect");
            out_text(o, "      rect ");
            out_u64(o, "x", (u64)(r.x + 0.5f));
            out_text(o, ",");
            out_u64(o, "y", (u64)(r.y + 0.5f));
            out_text(o, " ");
            out_u64(o, "w", (u64)(r.w + 0.5f));
            out_text(o, "x");
            out_u64(o, "h", (u64)(r.h + 0.5f));
            out_text(o, "  layer %u\n", L.node_layer[i]);
            out_obj_end(o);
            out_json_u64(o, "layer", L.node_layer[i]);
        }
        if (insns) {
            out_list_begin(o, "insns");
            for (u32 k = 0; k < blk.insn_count; ++k) {
                const Rva r = a->insns[blk.first_insn + k].rva;
                db_format_insn(ctx->db, a, r, text, sizeof(text));
                out_obj_begin(o, nullptr);
                out_text(o, "      ");
                out_hex(o, "address", ctx_va(ctx, r));
                out_text(o, "  ");
                out_str(o, "text", text);
                out_text(o, "\n");
                out_obj_end(o);
            }
            out_list_end(o);
        }
        out_obj_end(o);
    }
    out_list_end(o);
    cfg_ehs(ctx, &g, o);
    if (o->json) {
        out_list_begin(o, "edges");
        for (u32 e = 0; e < g.edge_count; ++e) {
            out_obj_begin(o, nullptr);
            out_u64(o, "from", g.edges[e].from);
            out_u64(o, "to", g.edges[e].to);
            out_str(o, "kind", edge_kind_name(g.kinds[e]));
            if (want_layout) {
                const LayoutEdge& le = L.edges[e];
                out_bool(o, "back", (le.flags & (LE_BACK | LE_SELF)) != 0);
                jw_key(&o->jw, "points");
                jw_arr_begin(&o->jw);
                for (u32 k = 0; k < le.point_count; ++k) {
                    jw_arr_begin(&o->jw);
                    jw_u64(&o->jw, (u64)(L.points[le.first_point + k].x + 0.5f));
                    jw_u64(&o->jw, (u64)(L.points[le.first_point + k].y + 0.5f));
                    jw_arr_end(&o->jw);
                }
                jw_arr_end(&o->jw);
            }
            out_obj_end(o);
        }
        out_list_end(o);
        if (want_layout) {
            out_u64(o, "width", (u64)(L.width + 0.5f));
            out_u64(o, "height", (u64)(L.height + 0.5f));
        }
    } else if (want_layout) {
        out_text(o, "layout %u x %u, %u layers, %u crossings\n", (u32)(L.width + 0.5f), (u32)(L.height + 0.5f), L.layer_count, L.crossings);
    }
    if (out_full(o)) out_text(o, "(output truncated)\n");
    return true;
}

static bool cmd_cfg(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) { return with_scratch(ctx, args, o, cfg_impl); }

static const CmdDesc s_cfg = { "get_cfg", "cfg", "Control-flow graph of a function: blocks, successor edges (taken / not_taken / "
                               "jump / fall / case), optional disassembly and layout", CG_CODE, CMD_ARGS(s_cfg_args), 0, cmd_cfg };
CMD_REGISTER(s_cfg);

// ---- callgraph ----

static const ArgDesc s_cg_args[] = {
    { "address", ARG_ADDR, ARGF_REQUIRED | ARGF_POSITIONAL, "Any address inside the center function, or its name" },
    { "depth", ARG_U32, 0, "Caller and callee levels to include (default 1)" },
    { "up", ARG_U32, 0, "Caller levels (overrides depth)" },
    { "down", ARG_U32, 0, "Callee levels (overrides depth)" },
    { "max", ARG_U32, 0, "Maximum number of functions (default 200)" },
    { "format", ARG_STRING, 0, FORMAT_HELP },
};

static bool callgraph_impl(CmdCtx* ctx, const CmdArgs* args, CmdOut* o, Arena* scratch) {
    u8 fmt;
    if (!graph_format(args, o, &fmt)) return false;
    const u32 f = func_at_arg(ctx, args, o);
    if (f == NONE) return false;
    const u32 depth = arg_u32(args, "depth", 1);
    u32 up = arg_u32(args, "up", depth), down = arg_u32(args, "down", depth);
    up = up > 16 ? 16 : up;
    down = down > 16 ? 16 : down;
    u32 max = arg_u32(args, "max", 200);
    max = max < 1 ? 1 : max > 5000 ? 5000 : max;
    CallGraph cg;
    CallSubgraph sg;
    if (!callgraph_build(&cg, ctx->an, scratch) || !callgraph_neighbourhood(&sg, &cg, f, up, down, max, scratch))
        return out_error(o, "out of memory");
    char name[256];
    if (fmt == GF_DOT) {
        Vec<char> b = {};
        buf_printf(&b, "digraph callgraph {\n  node [shape=box fontname=\"Consolas\" fontsize=10];\n");
        for (u32 i = 0; i < sg.node_count; ++i) {
            buf_printf(&b, "  n%u [label=\"", i);
            dot_escape(&b, node_name(ctx, &cg, sg.nodes[i], name, sizeof(name)));
            buf_printf(&b, "\"%s];\n", i == 0 ? " style=bold" : cg_is_import(&cg, sg.nodes[i]) ? " style=dashed" : "");
        }
        for (u32 e = 0; e < sg.edge_count; ++e)
            buf_printf(&b, "  n%u -> n%u%s;\n", sg.edges[e].from, sg.edges[e].to, (sg.edge_flags[e] & CALL_DIRECT) ? "" : " [style=dashed]");
        buf_printf(&b, "}\n");
        vec_push(&b, '\0');
        out_str(o, "dot", b.data);
        vec_free(&b);
        return true;
    }
    out_text(o, "call graph around ");
    out_str(o, "function", node_name(ctx, &cg, f, name, sizeof(name)));
    out_text(o, ": ");
    out_u64(o, "node_count", sg.node_count);
    out_text(o, " nodes, ");
    out_u64(o, "edge_count", sg.edge_count);
    out_text(o, " calls (callers up to %u, callees down to %u levels)%s\n", up, down, sg.truncated ? ", truncated" : "");
    out_bool(o, "truncated", sg.truncated);
    out_list_begin(o, "nodes");
    for (u32 i = 0; i < sg.node_count; ++i) {
        const u32 n = sg.nodes[i];
        out_obj_begin(o, nullptr);
        out_text(o, "  [");
        out_u64(o, "index", i, 3);
        out_text(o, "] ");
        out_hex(o, "address", ctx_va(ctx, cg_node_rva(&cg, ctx->an, n)));
        out_text(o, "  ");
        out_str(o, "name", node_name(ctx, &cg, n, name, sizeof(name)), -32);
        out_bool(o, "import", cg_is_import(&cg, n));
        if (cg_is_import(&cg, n)) out_text(o, "  import");
        if (sg.dist_up[i] != 0xFF) { out_text(o, "  caller dist "); out_u64(o, "caller_distance", sg.dist_up[i]); }
        if (sg.dist_down[i] != 0xFF) { out_text(o, "  callee dist "); out_u64(o, "callee_distance", sg.dist_down[i]); }
        out_text(o, "\n");
        out_obj_end(o);
    }
    out_list_end(o);
    out_text(o, "calls:\n");
    out_list_begin(o, "edges");
    for (u32 e = 0; e < sg.edge_count; ++e) {
        out_obj_begin(o, nullptr);
        out_text(o, "  ");
        out_u64(o, "from", sg.edges[e].from);
        out_text(o, " -> ");
        out_u64(o, "to", sg.edges[e].to);
        out_bool(o, "tail", !(sg.edge_flags[e] & CALL_DIRECT));
        if (!(sg.edge_flags[e] & CALL_DIRECT)) out_text(o, "  (tail)");
        out_text(o, "\n");
        out_obj_end(o);
    }
    out_list_end(o);
    return true;
}

static bool cmd_callgraph(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) { return with_scratch(ctx, args, o, callgraph_impl); }

static const CmdDesc s_callgraph = { "get_callgraph", "callgraph", "Call graph around a function: callers / callees up to a depth, "
                                     "imports as external nodes", CG_CODE, CMD_ARGS(s_cg_args), 0, cmd_callgraph };
CMD_REGISTER(s_callgraph);

// ---- callers / callees trees ----

static const ArgDesc s_tree_args[] = {
    { "address", ARG_ADDR, ARGF_REQUIRED | ARGF_POSITIONAL, "Any address inside the function, or its name" },
    { "depth", ARG_U32, 0, "Tree levels (default 1 = direct only, max 16)" },
};

namespace {
struct TreeWalk {
    CmdCtx* ctx;
    const CallGraph* cg;
    CmdOut* o;
    bool callers;
    u32 depth;
    u32 path[17];
    u32 rows, max_rows;
};
}  // namespace

static void tree_level(TreeWalk* w, u32 node, u32 level) {
    const u32 count = w->callers ? cg_caller_count(w->cg, node) : cg_callee_count(w->cg, node);
    CmdOut* o = w->o;
    char name[256];
    for (u32 i = 0; i < count; ++i) {
        if (w->rows >= w->max_rows || out_full(o)) {
            if (i == 0 || w->rows == w->max_rows) out_text(o, "%*s...\n", (int)(level * 2 + 2), "");
            w->rows = w->max_rows + 1;
            return;
        }
        ++w->rows;
        const CallEdge* e = w->callers ? cg_caller(w->cg, node, i) : cg_callee(w->cg, node, i);
        const u32 child = w->callers ? e->caller : e->callee;
        bool recursive = false;
        for (u32 k = 0; k <= level; ++k) recursive |= w->path[k] == child;
        out_obj_begin(o, nullptr);
        out_text(o, "%*s", (int)(level * 2 + 2), "");
        out_str(o, "name", node_name(w->ctx, w->cg, child, name, sizeof(name)));
        out_text(o, "  ");
        out_hex(o, "address", ctx_va(w->ctx, cg_node_rva(w->cg, w->ctx->an, child)));
        out_json_u64(o, "sites", e->sites);
        if (e->sites > 1) out_text(o, "  x%u", e->sites);
        out_bool(o, "tail", !(e->flags & CALL_DIRECT));
        if (!(e->flags & CALL_DIRECT)) out_text(o, "  (tail)");
        out_bool(o, "import", cg_is_import(w->cg, child));
        out_bool(o, "recursive", recursive);
        if (recursive) out_text(o, "  (recursive)");
        out_text(o, "\n");
        if (!recursive && level + 1 < w->depth) {
            w->path[level + 1] = child;
            const u32 more = w->callers ? cg_caller_count(w->cg, child) : cg_callee_count(w->cg, child);
            if (more) {
                out_list_begin(o, "children");
                tree_level(w, child, level + 1);
                out_list_end(o);
            }
        }
        out_obj_end(o);
    }
}

static bool tree_impl(CmdCtx* ctx, const CmdArgs* args, CmdOut* o, Arena* scratch, bool callers) {
    const u32 f = func_at_arg(ctx, args, o);
    if (f == NONE) return false;
    u32 depth = arg_u32(args, "depth", 1);
    depth = depth < 1 ? 1 : depth > 16 ? 16 : depth;
    CallGraph cg;
    if (!callgraph_build(&cg, ctx->an, scratch)) return out_error(o, "out of memory");
    char name[256];
    const u32 count = callers ? cg_caller_count(&cg, f) : cg_callee_count(&cg, f);
    out_text(o, "%s of ", callers ? "callers" : "callees");
    out_str(o, "function", node_name(ctx, &cg, f, name, sizeof(name)));
    out_text(o, " (");
    out_hex(o, "address", ctx_va(ctx, cg.func_count > f ? ctx->an->funcs[f].start : 0));
    out_text(o, "): ");
    out_u64(o, "count", count);
    out_text(o, "\n");
    TreeWalk w = { ctx, &cg, o, callers, depth, {}, 0, 2000 };
    w.path[0] = f;
    out_list_begin(o, callers ? "callers" : "callees");
    tree_level(&w, f, 0);
    out_list_end(o);
    out_bool(o, "truncated", w.rows > w.max_rows);
    return true;
}

static bool callers_impl(CmdCtx* ctx, const CmdArgs* args, CmdOut* o, Arena* scratch) { return tree_impl(ctx, args, o, scratch, true); }
static bool callees_impl(CmdCtx* ctx, const CmdArgs* args, CmdOut* o, Arena* scratch) { return tree_impl(ctx, args, o, scratch, false); }
static bool cmd_callers(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) { return with_scratch(ctx, args, o, callers_impl); }
static bool cmd_callees(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) { return with_scratch(ctx, args, o, callees_impl); }

static const CmdDesc s_callers = { "get_callers", "callers", "Caller tree of a function (who calls it, recursively to a depth)",
                                   CG_CODE, CMD_ARGS(s_tree_args), 0, cmd_callers };
static const CmdDesc s_callees = { "get_callees", "callees", "Callee tree of a function (what it calls, imports included)",
                                   CG_CODE, CMD_ARGS(s_tree_args), 0, cmd_callees };
CMD_REGISTER(s_callers);
CMD_REGISTER(s_callees);

// ---- proximity ----

static const ArgDesc s_prox_args[] = {
    { "address", ARG_ADDR, ARGF_REQUIRED | ARGF_POSITIONAL, "Function, string, import slot or data address (or a name)" },
    { "depth", ARG_U32, 0, "Reference steps to follow (default 1, max 8)" },
    { "max", ARG_U32, 0, "Maximum number of items (default 100)" },
    { "format", ARG_STRING, 0, FORMAT_HELP },
};

static const char* prox_name(CmdCtx* ctx, const ProxNode& n, char* buf, u32 cap) {
    const Analysis* a = ctx->an;
    if (n.kind == PX_FUNC) return db_func_name(ctx->db, a, n.id, buf, cap);
    if (n.kind == PX_IMPORT) {
        const Import& im = a->prog->img.imports[n.id];
        if (im.name && !im.by_ordinal) return import_display_name(&im);
        snprintf(buf, cap, "%s#%u", im.dll ? im.dll : "?", im.ordinal);
        return buf;
    }
    const char* name = db_name_at(ctx->db, a, n.rva, buf, cap);
    if (name) return name;
    snprintf(buf, cap, "data_%llX", (unsigned long long)ctx_va(ctx, n.rva));
    return buf;
}

static bool proximity_impl(CmdCtx* ctx, const CmdArgs* args, CmdOut* o, Arena* scratch) {
    u8 fmt;
    if (!graph_format(args, o, &fmt)) return false;
    Rva rva;
    if (!arg_addr(ctx, args, "address", &rva, o)) return false;
    u32 depth = arg_u32(args, "depth", 1), max = arg_u32(args, "max", 100);
    depth = depth > 8 ? 8 : depth;
    max = max < 1 ? 1 : max > 2000 ? 2000 : max;
    ProxGraph g;
    if (!proximity_build(&g, ctx->an, rva, depth, max, scratch)) return out_error(o, "nothing at %016llX", (unsigned long long)ctx_va(ctx, rva));
    char name[256], text[96];
    if (fmt == GF_DOT) {
        Vec<char> b = {};
        buf_printf(&b, "digraph proximity {\n  node [shape=box fontname=\"Consolas\" fontsize=10];\n");
        for (u32 i = 0; i < g.node_count; ++i) {
            static const char* const shapes[PX_KIND_COUNT] = { "box", "box", "note", "cylinder" };
            buf_printf(&b, "  n%u [shape=%s label=\"", i, shapes[g.nodes[i].kind]);
            dot_escape(&b, prox_name(ctx, g.nodes[i], name, sizeof(name)));
            buf_printf(&b, "\"%s];\n", i == 0 ? " style=bold" : g.nodes[i].kind == PX_IMPORT ? " style=dashed" : "");
        }
        for (u32 e = 0; e < g.edge_count; ++e)
            buf_printf(&b, "  n%u -> n%u [label=\"%s\"];\n", g.edges[e].from, g.edges[e].to, xref_kind_name(g.edge_kind[e]));
        buf_printf(&b, "}\n");
        vec_push(&b, '\0');
        out_str(o, "dot", b.data);
        vec_free(&b);
        return true;
    }
    out_text(o, "proximity of ");
    out_str(o, "item", prox_name(ctx, g.nodes[0], name, sizeof(name)));
    out_text(o, ": ");
    out_u64(o, "node_count", g.node_count);
    out_text(o, " items, ");
    out_u64(o, "edge_count", g.edge_count);
    out_text(o, " references (depth %u)%s\n", depth, g.truncated ? ", truncated" : "");
    out_bool(o, "truncated", g.truncated);
    out_list_begin(o, "nodes");
    for (u32 i = 0; i < g.node_count; ++i) {
        const ProxNode& n = g.nodes[i];
        out_obj_begin(o, nullptr);
        out_text(o, "  [");
        out_u64(o, "index", i, 3);
        out_text(o, "] ");
        out_hex(o, "address", ctx_va(ctx, n.rva));
        out_text(o, "  ");
        out_str(o, "kind", prox_kind_name(n.kind), -8);
        out_text(o, "  ");
        out_str(o, "name", prox_name(ctx, n, name, sizeof(name)));
        out_json_u64(o, "distance", n.dist);
        if (n.kind == PX_STRING) {          // text mode: the name already shows the string
            an_string_text(ctx->an, n.id, text, sizeof(text));
            out_json_str(o, "text", text);
        }
        out_text(o, "\n");
        out_obj_end(o);
    }
    out_list_end(o);
    out_text(o, "references:\n");
    out_list_begin(o, "edges");
    for (u32 e = 0; e < g.edge_count; ++e) {
        out_obj_begin(o, nullptr);
        out_text(o, "  ");
        out_u64(o, "from", g.edges[e].from);
        out_text(o, " -> ");
        out_u64(o, "to", g.edges[e].to);
        out_text(o, "  ");
        out_str(o, "kind", xref_kind_name(g.edge_kind[e]));
        if (g.edge_count_refs[e] > 1) out_text(o, " x%u", g.edge_count_refs[e]);
        out_json_u64(o, "refs", g.edge_count_refs[e]);
        out_text(o, "\n");
        out_obj_end(o);
    }
    out_list_end(o);
    return true;
}

static bool cmd_proximity(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) { return with_scratch(ctx, args, o, proximity_impl); }

static const CmdDesc s_proximity = { "get_proximity", "proximity", "Cross-reference graph around an item: what references it and "
                                     "what it references (functions, imports, strings, data), to a depth", CG_CODE,
                                     CMD_ARGS(s_prox_args), 0, cmd_proximity };
CMD_REGISTER(s_proximity);
