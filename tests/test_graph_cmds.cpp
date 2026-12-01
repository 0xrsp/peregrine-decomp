// Graph commands (src/api/cmds_graph.cpp: cfg, callgraph, callers, callees, proximity) and the proximity graph
// (src/graph/proximity.*) on the basic fixture.
#include "test.h"
#include "api/api.h"
#include "core/arena.h"
#include "graph/proximity.h"
#include <stdio.h>
#include <string.h>

static bool gc_open(CmdCtx* ctx, const char* file) {
    ctx_init(ctx, SRC_CLI);
    ctx->deterministic = true;
    char path[512], err[512];
    if (!ctx_open(ctx, fixture_path(file, path, sizeof(path)), nullptr, false, err, sizeof(err))) {
        CHECKF(false, "open %s: %s", file, err);
        return false;
    }
    ctx->db_path[0] = 0;
    return true;
}

// Runs a command line; true when it succeeded and the output contains every one of `want` (null-terminated list).
static bool gc_run(CmdCtx* ctx, const char* line, bool json, const char* const* want) {
    CmdOut o;
    out_init(&o, json, 0);
    bool ok = cmd_run_line(ctx, line, &o);
    out_finish(&o);
    vec_push(&o.buf, '\0');
    CHECKF(ok, "%s: %s", line, o.err);
    for (u32 i = 0; ok && want[i]; ++i) {
        const bool has = strstr(o.buf.data, want[i]) != nullptr;
        CHECKF(has, "%s: output lacks \"%s\":\n%.600s", line, want[i], o.buf.data);
        ok &= has;
    }
    out_free(&o);
    return ok;
}

TEST(test_graph_commands, "graph commands") {
    CmdCtx ctx;
    if (!gc_open(&ctx, "basic_x64_od.exe")) return;
    {
        const char* want[] = { "cfg of fx_loop", "4 blocks, 4 edges", "(taken)", "(not_taken)", "[ret]", nullptr };
        gc_run(&ctx, "cfg fx_loop", false, want);
    }
    {
        const char* want[] = { "\"block_count\":4", "\"kind\":\"taken\"", "\"rect\":{", "\"points\":[[", "\"back\":true", nullptr };
        gc_run(&ctx, "cfg fx_loop --layout", true, want);
    }
    {
        const char* want[] = { "\"block_count\":4", nullptr };          // --format json without --json
        gc_run(&ctx, "cfg fx_loop --format json", false, want);
    }
    {
        const char* want[] = { "digraph \"fx_loop\"", "b2 -> b1 [color=blue]", "jmp loc_", nullptr };
        gc_run(&ctx, "cfg fx_loop --format dot --insns", false, want);
    }
    {
        const char* want[] = { "call graph around fx_check", "main", "fx_fatal", "callee dist 1", "caller dist 1", nullptr };
        gc_run(&ctx, "callgraph fx_check", false, want);
    }
    {
        const char* want[] = { "digraph callgraph", "n1 -> n0", nullptr };
        gc_run(&ctx, "callgraph fx_check --format dot", false, want);
    }
    {
        const char* want[] = { "callers of fx_recursive", "(recursive)", "fx_tail", "__scrt_common_main_seh", nullptr };
        gc_run(&ctx, "callers fx_recursive --depth 3", false, want);
    }
    {
        const char* want[] = { "\"callees\":[", "\"name\":\"fx_check\"", "\"children\":[", nullptr };
        gc_run(&ctx, "callees main --depth 2", true, want);
    }
    {
        const char* want[] = { "proximity of fx_strings", "string", "peregrine fixture string", "puts", "offset", nullptr };
        gc_run(&ctx, "proximity fx_strings", false, want);
    }
    {
        const char* want[] = { "\"kind\":\"import\"", "\"name\":\"ExitProcess\"", nullptr };
        gc_run(&ctx, "proximity fx_die --json", true, want);
    }
    {
        CmdOut o;
        out_init(&o, false, 0);
        CHECK(!cmd_run_line(&ctx, "cfg fx_loop --format svg", &o));     // bad format is an error
        out_free(&o);
    }
    ctx_free(&ctx);
}

TEST(test_proximity, "proximity graph") {
    CmdCtx ctx;
    if (!gc_open(&ctx, "basic_x64_od.exe")) return;
    const Analysis* a = ctx.an;
    Arena arena;
    CHECK(arena_init(&arena, 1 * GiB));
    const Rva strings = db_resolve(ctx.db, a, "fx_strings");
    CHECK(strings != RVA_NONE);
    ProxGraph g;
    CHECK(proximity_build(&g, a, strings, 1, 100, &arena));
    CHECK(g.node_count >= 5 && g.nodes[0].kind == PX_FUNC && g.nodes[0].rva == strings);
    u32 kinds[PX_KIND_COUNT] = {};
    for (u32 i = 0; i < g.node_count; ++i) ++kinds[g.nodes[i].kind];
    CHECK(kinds[PX_STRING] == 2);           // ASCII + UTF-16 literal
    for (u32 e = 0; e < g.edge_count; ++e) {
        CHECK(g.edges[e].from < g.node_count && g.edges[e].to < g.node_count);
        CHECK(g.edges[e].from == 0 || g.edges[e].to == 0);      // depth 1: everything touches the center
        if (e) CHECK(((u64)g.edges[e - 1].from << 32 | g.edges[e - 1].to) < ((u64)g.edges[e].from << 32 | g.edges[e].to));
    }
    // From a string: the function using it, then (depth 2) that function's callers.
    u32 s = NONE;
    for (u32 i = 0; i < g.node_count; ++i)
        if (g.nodes[i].kind == PX_STRING) s = i;
    if (s != NONE) {
        ProxGraph h;
        CHECK(proximity_build(&h, a, g.nodes[s].rva, 2, 100, &arena));
        CHECK(h.nodes[0].kind == PX_STRING);
        bool user = false, caller = false;
        for (u32 i = 0; i < h.node_count; ++i) {
            if (h.nodes[i].rva == strings && h.nodes[i].dist == 1) user = true;
            if (h.nodes[i].kind == PX_FUNC && h.nodes[i].dist == 2) caller = true;
        }
        CHECK(user && caller);
    }
    // Every function of the fixture: a bounded graph, never out of range.
    for (u32 f = 0; f < a->func_count; ++f) {
        arena_reset(&arena);
        ProxGraph p;
        if (!proximity_build(&p, a, a->funcs[f].start, 2, 50, &arena)) { CHECK(false); break; }
        CHECK(p.node_count <= 50);
        for (u32 e = 0; e < p.edge_count; ++e) CHECK(p.edges[e].from < p.node_count && p.edges[e].to < p.node_count);
    }
    arena_free(&arena);
    ctx_free(&ctx);
}
