// Graph layout and call graph (src/graph): layout invariants on hand-made graphs, on every function of every fixture
// and of ntdll, timing of a 500-block CFG, and call-graph facts on the fixtures.
#include "test.h"
#include "core/arena.h"
#include "core/file.h"
#include "core/timer.h"
#include "graph/callgraph.h"
#include "graph/layout.h"
#include <math.h>
#include <stdio.h>
#include <string.h>

static constexpr f32 EPS = 0.01f;

// Checks one layout; returns the first problem (or null). `segments`: also check that no edge passes through a node.
static const char* layout_problem(const Layout* L, const LayoutSize* sizes, u32 n, const LayoutInEdge* edges, u32 m,
                                  bool segments, char* buf, u32 cap) {
    if (L->node_count != n || L->edge_count != m) return "counts";
    for (u32 i = 0; i < n; ++i) {
        const LayoutRect& r = L->nodes[i];
        if (!isfinite(r.x) || !isfinite(r.y)) return "non-finite node";
        if (fabsf(r.w - sizes[i].w) > EPS || fabsf(r.h - sizes[i].h) > EPS) return "node size changed";
        if (r.x < -EPS || r.y < -EPS || r.x + r.w > L->width + EPS || r.y + r.h > L->height + EPS) {
            snprintf(buf, cap, "node %u outside the drawing", i);
            return buf;
        }
    }
    for (u32 i = 0; i < n; ++i)
        for (u32 j = i + 1; j < n; ++j) {
            const LayoutRect& a = L->nodes[i];
            const LayoutRect& b = L->nodes[j];
            if (a.x < b.x + b.w - EPS && b.x < a.x + a.w - EPS && a.y < b.y + b.h - EPS && b.y < a.y + a.h - EPS) {
                snprintf(buf, cap, "nodes %u and %u overlap", i, j);
                return buf;
            }
        }
    for (u32 e = 0; e < m; ++e) {
        const LayoutEdge& le = L->edges[e];
        if (le.from != edges[e].from || le.to != edges[e].to) return "edge endpoints changed";
        if (le.flags & LE_INVALID) {
            if (edges[e].from < n && edges[e].to < n) return "valid edge marked invalid";
            continue;
        }
        if ((edges[e].from == edges[e].to) != ((le.flags & LE_SELF) != 0)) return "self-loop flag";
        if (le.point_count < 2 || le.first_point + le.point_count > L->point_count) return "edge without points";
        const LayoutPoint* p = L->points + le.first_point;
        const LayoutRect& s = L->nodes[le.from];
        const LayoutRect& d = L->nodes[le.to];
        const LayoutPoint& q = p[le.point_count - 1];
        if (!L->horizontal) {
            if (fabsf(p[0].y - (s.y + s.h)) > EPS || p[0].x < s.x - EPS || p[0].x > s.x + s.w + EPS) {
                snprintf(buf, cap, "edge %u (%u->%u) doesn't start on the source's bottom", e, le.from, le.to);
                return buf;
            }
            if (fabsf(q.y - d.y) > EPS || q.x < d.x - EPS || q.x > d.x + d.w + EPS) {
                snprintf(buf, cap, "edge %u (%u->%u) doesn't end on the target's top", e, le.from, le.to);
                return buf;
            }
            if (p[le.point_count - 2].y > q.y + EPS) {
                snprintf(buf, cap, "edge %u enters its target from below", e);
                return buf;
            }
        } else {
            if (fabsf(p[0].x - (s.x + s.w)) > EPS || p[0].y < s.y - EPS || p[0].y > s.y + s.h + EPS) {
                snprintf(buf, cap, "edge %u (%u->%u) doesn't start on the source's right", e, le.from, le.to);
                return buf;
            }
            if (fabsf(q.x - d.x) > EPS || q.y < d.y - EPS || q.y > d.y + d.h + EPS) {
                snprintf(buf, cap, "edge %u (%u->%u) doesn't end on the target's left", e, le.from, le.to);
                return buf;
            }
            if (p[le.point_count - 2].x > q.x + EPS) {
                snprintf(buf, cap, "edge %u enters its target from the right", e);
                return buf;
            }
        }
        for (u32 i = 1; i < le.point_count; ++i) {
            if (fabsf(p[i].x - p[i - 1].x) > EPS && fabsf(p[i].y - p[i - 1].y) > EPS) {
                snprintf(buf, cap, "edge %u has a diagonal segment", e);
                return buf;
            }
            if (!segments) continue;
            const f32 x0 = fminf(p[i].x, p[i - 1].x), x1 = fmaxf(p[i].x, p[i - 1].x);
            const f32 y0 = fminf(p[i].y, p[i - 1].y), y1 = fmaxf(p[i].y, p[i - 1].y);
            for (u32 k = 0; k < n; ++k) {
                const LayoutRect& r = L->nodes[k];
                if (x0 < r.x + r.w - 0.5f && x1 > r.x + 0.5f && y0 < r.y + r.h - 0.5f && y1 > r.y + 0.5f) {
                    snprintf(buf, cap, "edge %u (%u->%u) runs through node %u", e, le.from, le.to, k);
                    return buf;
                }
            }
        }
    }
    return nullptr;
}

namespace {
struct Graph {
    LayoutSize sizes[64];
    LayoutInEdge edges[128];
    u32 n, m;
};
}  // namespace

static void g_node(Graph* g, f32 w, f32 h) { g->sizes[g->n++] = { w, h }; }
static void g_edge(Graph* g, u32 a, u32 b) { g->edges[g->m++] = { a, b }; }

static bool run_layout(Arena* arena, const Graph* g, Layout* L, const char* what) {
    arena_reset(arena);
    const bool ok = layout_graph(L, arena, g->sizes, g->n, g->edges, g->m, 0, nullptr);
    CHECKF(ok, "%s: layout failed", what);
    char buf[160];
    const char* problem = ok ? layout_problem(L, g->sizes, g->n, g->edges, g->m, true, buf, sizeof(buf)) : nullptr;
    CHECKF(!problem, "%s: %s", what, problem);
    return ok && !problem;
}

TEST(test_layout_basic, "layout basics") {
    Arena arena;
    CHECK(arena_init(&arena, 1 * GiB));
    Layout L;
    Graph g = {};
    run_layout(&arena, &g, &L, "empty");
    CHECK(L.node_count == 0 && L.layer_count == 0);

    g_node(&g, 100, 40);
    run_layout(&arena, &g, &L, "single");
    CHECK(L.layer_count == 1);

    // Diamond: 0 -> 1, 0 -> 2, 1 -> 3, 2 -> 3.
    g = {};
    for (u32 i = 0; i < 4; ++i) g_node(&g, 80 + 10.0f * i, 30);
    g_edge(&g, 0, 1); g_edge(&g, 0, 2); g_edge(&g, 1, 3); g_edge(&g, 2, 3);
    if (run_layout(&arena, &g, &L, "diamond")) {
        CHECK(L.layer_count == 3 && L.node_layer[0] == 0 && L.node_layer[3] == 2);
        CHECK(L.crossings == 0 && L.dummy_count == 0);
        CHECK(L.nodes[1].y == L.nodes[2].y);
    }

    // Loop: 0 -> 1 -> 2 -> 1 (back), 1 -> 3; self loop on 3; parallel edges 0 -> 3 twice.
    g = {};
    for (u32 i = 0; i < 4; ++i) g_node(&g, 120, 20 + 15.0f * i);
    g_edge(&g, 0, 1); g_edge(&g, 1, 2); g_edge(&g, 2, 1); g_edge(&g, 1, 3); g_edge(&g, 3, 3); g_edge(&g, 0, 3); g_edge(&g, 0, 3);
    if (run_layout(&arena, &g, &L, "loop")) {
        CHECK(L.edges[2].flags & LE_BACK);
        CHECK(L.edges[4].flags & LE_SELF);
        CHECK(!(L.edges[0].flags & LE_BACK) && !(L.edges[1].flags & LE_BACK));
        CHECK(L.nodes[2].y > L.nodes[1].y);
        // The back edge enters node 1 from above.
        const LayoutEdge& be = L.edges[2];
        CHECK(L.points[be.first_point + be.point_count - 2].y < L.nodes[1].y);
    }

    // Disconnected parts, an out-of-range edge, a wide fan-out and a long edge.
    g = {};
    for (u32 i = 0; i < 40; ++i) g_node(&g, 40 + (f32)(i * 7 % 50), 16 + (f32)(i * 13 % 40));
    for (u32 i = 1; i < 20; ++i) g_edge(&g, 0, i);
    for (u32 i = 20; i < 39; ++i) g_edge(&g, i, i + 1);
    g_edge(&g, 20, 39);
    g_edge(&g, 39, 20);
    g_edge(&g, 5, 99);
    if (run_layout(&arena, &g, &L, "mixed")) {
        CHECK(L.edges[g.m - 1].flags & LE_INVALID);
        CHECK(L.dummy_count > 0);
    }

    // Deterministic: the same input gives the same bytes.
    Arena arena2;
    CHECK(arena_init(&arena2, 1 * GiB));
    Layout L2;
    CHECK(layout_graph(&L2, &arena2, g.sizes, g.n, g.edges, g.m, 0, nullptr));
    CHECK(!memcmp(L.nodes, L2.nodes, g.n * sizeof(LayoutRect)));
    CHECK(L.point_count == L2.point_count && !memcmp(L.points, L2.points, L.point_count * sizeof(LayoutPoint)));
    // Horizontal (left-to-right) layout on the same mixed graph.
    arena_reset(&arena2);
    LayoutParams hp = layout_default_params();
    hp.horizontal = true;
    Layout LH;
    CHECK(layout_graph(&LH, &arena2, g.sizes, g.n, g.edges, g.m, 0, &hp));
    CHECK(LH.horizontal);
    char hbuf[160];
    const char* hprob = layout_problem(&LH, g.sizes, g.n, g.edges, g.m, true, hbuf, sizeof(hbuf));
    CHECKF(!hprob, "horizontal mixed: %s", hprob);
    arena_free(&arena2);
    arena_free(&arena);
}

// Block box sizes like the graph view's (text lines of ~7 px glyphs): good enough for the invariants.
static void block_sizes(const Analysis* a, const Func& f, LayoutSize* out) {
    for (u32 b = 0; b < f.block_count; ++b) {
        const Block& blk = a->blocks[f.first_block + b];
        out[b] = { 90.0f + (f32)((blk.start * 2654435761u) >> 26), 14.0f * (f32)(blk.insn_count + 1) + 8.0f };
    }
}

namespace {
struct LayoutRun {
    u32 funcs, failures, max_blocks;
    u64 crossings;
    f64 total_ms, max_ms;
};
}  // namespace

// Lays out every function of `a`; checks all invariants (edge-through-node checks up to `seg_limit` blocks).
static void layout_all(const Analysis* a, const char* what, u32 seg_limit, LayoutRun* run) {
    Arena arena;
    if (!arena_init(&arena, 4 * GiB)) { CHECK(false); return; }
    for (u32 f = 0; f < a->func_count; ++f) {
        const Func& fn = a->funcs[f];
        arena_reset(&arena);
        FlowGraph g;
        LayoutSize* sizes = arena_push_array<LayoutSize>(&arena, fn.block_count + 1);
        if (!sizes || !flowgraph_build(&g, a, f, &arena)) { CHECK(false); break; }
        block_sizes(a, fn, sizes);
        Layout L;
        const f64 t0 = timer_now();
        const bool ok = layout_graph(&L, &arena, sizes, g.block_count, g.edges, g.edge_count, g.entry, nullptr);
        const f64 ms = (timer_now() - t0) * 1000.0;
        run->funcs++;
        run->total_ms += ms;
        if (ok) run->crossings += L.crossings;
        if (ms > run->max_ms) { run->max_ms = ms; run->max_blocks = g.block_count; }
        char buf[200];
        const char* problem = ok ? layout_problem(&L, sizes, g.block_count, g.edges, g.edge_count, g.block_count <= seg_limit,
                                                  buf, sizeof(buf))
                                 : "layout failed";
        if (ok && !problem && g.block_count && L.node_layer[g.entry] != 0) problem = "entry block not on top";
        if (problem) {
            if (run->failures++ < 5) {
                char name[256];
                CHECKF(false, "%s: %s (%u blocks): %s", what, an_func_name(a, f, name, sizeof(name)), g.block_count, problem);
            }
        }
    }
    arena_free(&arena);
}

static void print_run(const LayoutRun* run) {
    printf("  %u functions, %.1f ms total, slowest %.2f ms (%u blocks), %llu crossings\n", run->funcs, run->total_ms, run->max_ms,
           run->max_blocks, (unsigned long long)run->crossings);
}

static bool open_analyse(const char* path, Program* p, Analysis* a) {
    wchar_t wpath[1024];
    wide_from_utf8(wpath, 1024, path);
    char err[256];
    if (!program_open(p, wpath, err, sizeof(err))) return false;
    if (!analysis_run(p, a, nullptr)) { program_close(p); return false; }
    return true;
}

static const char* const FIXTURES[] = {
    "basic_x64_o2.exe", "basic_x64_od.exe", "basic_x86_o2.exe", "basic_x86_od.exe", "tls_seh_x64_o2.exe",
    "tls_seh_x86_o2.exe", "cpp_x64_o2.exe", "cpp_x64_od.exe", "cpp_x86_o2.exe", "dll_x64_o2.dll", "dll_x86_o2.dll",
};

TEST(test_layout_fixtures, "layout fixtures") {
    LayoutRun run = {};
    for (const char* file : FIXTURES) {
        char path[1024];
        Program p;
        Analysis a;
        if (!open_analyse(fixture_path(file, path, sizeof(path)), &p, &a)) { CHECKF(false, "can't open %s", file); continue; }
        layout_all(&a, file, 400, &run);
        analysis_free(&a);
        program_close(&p);
    }
    CHECK(run.funcs > 3000);
    print_run(&run);
}

TEST(test_layout_ntdll, "layout ntdll") {
    const char* path = "C:\\Windows\\System32\\ntdll.dll";
    Program p;
    Analysis a;
    if (!open_analyse(path, &p, &a)) { printf("  (ntdll.dll not available, skipped)\n"); return; }
    LayoutRun run = {};
    layout_all(&a, "ntdll", 120, &run);
    CHECK(run.funcs == a.func_count);
    print_run(&run);
    Arena arena;
    CHECK(arena_init(&arena, 1 * GiB));
    CallGraph cg;
    const f64 t0 = timer_now();
    CHECK(callgraph_build(&cg, &a, &arena));
    printf("  call graph: %u nodes, %u edges, %.2f ms\n", cg.node_count, cg.edge_count, (timer_now() - t0) * 1000.0);
    arena_free(&arena);
    analysis_free(&a);
    program_close(&p);
}

// Deterministic CFG-like graph: mostly fall-through chains with forward branches, some loops and returns.
static u32 synthetic_cfg(u32 n, LayoutSize* sizes, LayoutInEdge* edges) {
    u64 s = 0x9E3779B97F4A7C15ull;
    auto rnd = [&](u32 mod) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; return (u32)(s % mod); };
    u32 m = 0;
    for (u32 i = 0; i < n; ++i) {
        sizes[i] = { 80.0f + (f32)rnd(220), 20.0f + 14.0f * (f32)rnd(12) };
        if (i + 1 == n) break;
        const u32 r = rnd(100);
        if (r < 8) continue;                                        // ret
        edges[m++] = { i, i + 1 };
        if (r < 60) {
            const u32 t = i + 2 + rnd(25);
            edges[m++] = { i, t < n ? t : n - 1 };                  // forward branch
        } else if (r < 70 && i > 3) {
            edges[m++] = { i, i - 1 - rnd(i < 30 ? i : 30) };       // loop
        }
    }
    return m;
}

TEST(test_layout_timing, "layout timing") {
    static LayoutSize sizes[500];
    static LayoutInEdge edges[1000];
    const u32 m = synthetic_cfg(500, sizes, edges);
    Arena arena;
    CHECK(arena_init(&arena, 1 * GiB));
    f64 best = 1e9;
    Layout L = {};
    for (u32 i = 0; i < 5; ++i) {
        arena_reset(&arena);
        const f64 t0 = timer_now();
        CHECK(layout_graph(&L, &arena, sizes, 500, edges, m, 0, nullptr));
        const f64 ms = (timer_now() - t0) * 1000.0;
        if (ms < best) best = ms;
    }
    char buf[200];
    const char* problem = layout_problem(&L, sizes, 500, edges, m, true, buf, sizeof(buf));
    CHECKF(!problem, "synthetic 500: %s", problem);
    printf("  500 blocks, %u edges: %.2f ms (%u layers, %u dummies, %u crossings)\n", m, best, L.layer_count, L.dummy_count,
           L.crossings);
#ifdef NDEBUG
    CHECKF(best < 20.0, "500-block layout took %.2f ms", best);
#endif
    arena_free(&arena);
}

// ---- call graph ------------------------------------------------------------------------------------------

static u32 func_named(const Analysis* a, const MapFile* map, const char* name) {
    const Rva rva = map_find(map, name);
    return rva == RVA_NONE ? NONE : an_func_at(a, rva);
}

static const CallEdge* find_call(const CallGraph* cg, u32 caller, u32 callee) {
    if (caller == NONE || callee == NONE) return nullptr;
    for (u32 i = 0; i < cg_callee_count(cg, caller); ++i)
        if (cg_callee(cg, caller, i)->callee == callee) return cg_callee(cg, caller, i);
    return nullptr;
}

TEST(test_callgraph, "call graph") {
    static const char* const files[] = { "basic_x64_od.exe", "basic_x64_o2.exe", "basic_x86_od.exe" };
    for (const char* file : files) {
        char path[1024], map_path[1024], name[64];
        Program p;
        Analysis a;
        if (!open_analyse(fixture_path(file, path, sizeof(path)), &p, &a)) { CHECKF(false, "can't open %s", file); continue; }
        snprintf(name, sizeof(name), "%.*s.map", (int)(strchr(file, '.') - file), file);
        MapFile map = {};
        CHECK(map_load(&map, fixture_path(name, map_path, sizeof(map_path))));
        Arena arena;
        CHECK(arena_init(&arena, 1 * GiB));
        CallGraph cg;
        CHECK(callgraph_build(&cg, &a, &arena));
        CHECK(cg.node_count == a.func_count + p.img.import_count);
        // Consistency: in-edges mirror out-edges, edges sorted and unique.
        u32 in_total = 0;
        for (u32 nd = 0; nd < cg.node_count; ++nd) {
            for (u32 i = 0; i < cg_caller_count(&cg, nd); ++i) CHECK(cg_caller(&cg, nd, i)->callee == nd);
            for (u32 i = 0; i < cg_callee_count(&cg, nd); ++i) CHECK(cg_callee(&cg, nd, i)->caller == nd);
            in_total += cg_caller_count(&cg, nd);
        }
        CHECK(in_total == cg.edge_count);
        for (u32 i = 1; i < cg.edge_count; ++i) {
            const CallEdge& x = cg.edges[i - 1];
            const CallEdge& y = cg.edges[i];
            CHECK(x.caller < y.caller || (x.caller == y.caller && x.callee < y.callee));
        }
        const u32 main_f = func_named(&a, &map, "main");
        const u32 check = func_named(&a, &map, "fx_check");
        const u32 fatal = func_named(&a, &map, "fx_fatal");
        const u32 tail = func_named(&a, &map, "fx_tail");
        const u32 rec = func_named(&a, &map, "fx_recursive");
        const u32 die = func_named(&a, &map, "fx_die");
        CHECKF(find_call(&cg, main_f, check), "%s: main -> fx_check", file);
        CHECKF(find_call(&cg, check, fatal), "%s: fx_check -> fx_fatal", file);
        CHECKF(find_call(&cg, tail, rec), "%s: fx_tail -> fx_recursive", file);
        if (strstr(file, "_od")) CHECKF(find_call(&cg, rec, rec), "%s: fx_recursive recursion", file);
        // fx_die calls ExitProcess (an import node).
        bool exit_import = false;
        for (u32 i = 0; die != NONE && i < cg_callee_count(&cg, die); ++i) {
            const u32 callee = cg_callee(&cg, die, i)->callee;
            char buf[128];
            if (cg_is_import(&cg, callee) && !strcmp(cg_node_name(&cg, &a, callee, buf, sizeof(buf)), "ExitProcess")) exit_import = true;
        }
        CHECKF(exit_import, "%s: fx_die -> ExitProcess", file);

        // Neighbourhood of fx_check: callers (main) above, callees (fx_fatal) below, edges inside the set.
        CallSubgraph sg;
        CHECK(callgraph_neighbourhood(&sg, &cg, check, 2, 2, 64, &arena));
        CHECK(sg.node_count >= 3 && sg.nodes[0] == check);
        bool has_main = false, has_fatal = false;
        for (u32 i = 0; i < sg.node_count; ++i) {
            if (sg.nodes[i] == main_f) has_main = sg.dist_up[i] == 1;
            if (sg.nodes[i] == fatal) has_fatal = sg.dist_down[i] == 1;
        }
        CHECK(has_main && has_fatal);
        for (u32 i = 0; i < sg.edge_count; ++i) {
            CHECK(sg.edges[i].from < sg.node_count && sg.edges[i].to < sg.node_count);
            CHECK(sg.edge_sites[i] >= 1);
        }
        // Horizontal call-graph layout invariants.
        Layout L;
        LayoutSize sizes[64];
        for (u32 i = 0; i < sg.node_count; ++i) sizes[i] = { 120, 24 };
        CHECK(layout_graph(&L, &arena, sizes, sg.node_count, sg.edges, sg.edge_count, NONE, nullptr));
        char buf[160];
        const char* problem = layout_problem(&L, sizes, sg.node_count, sg.edges, sg.edge_count, true, buf, sizeof(buf));
        CHECKF(!problem, "%s call graph layout: %s", file, problem);
        LayoutParams hp = layout_default_params();
        hp.horizontal = true;
        Layout LH;
        CHECK(layout_graph(&LH, &arena, sizes, sg.node_count, sg.edges, sg.edge_count, NONE, &hp));
        problem = layout_problem(&LH, sizes, sg.node_count, sg.edges, sg.edge_count, true, buf, sizeof(buf));
        CHECKF(!problem, "%s horizontal call graph layout: %s", file, problem);

        // Filtering out imports excludes ExitProcess from fx_die's neighbourhood.
        if (die != NONE) {
            CallSubgraph no_imp;
            CHECK(callgraph_neighbourhood(&no_imp, &cg, die, 1, 2, 64, &arena, false));
            for (u32 i = 0; i < no_imp.node_count; ++i) CHECK(!cg_is_import(&cg, no_imp.nodes[i]));
        }

        arena_free(&arena);
        map_free(&map);
        analysis_free(&a);
        program_close(&p);
    }
}
