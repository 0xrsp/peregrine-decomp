// Control-flow graphs of bytecode functions (docs/MANAGED.md §2.8 first step, docs/notes/mg-t4.md): blocks and edges
// from the ISA decoders' flow (vm_pass.cpp), switch cases, and exception clauses as EDGE_EH edges + FlowEh regions
// (graph/callgraph.cpp) for CIL / JVM / Dalvik / Wasm / pyc fixtures. Also the shared helpers of test_vl.h.
#include "test_vl.h"
#include "managed_fixtures.h"
#include "core/arena.h"
#include "graph/callgraph.h"
#include "api/api.h"
#include <stdlib.h>
#include <string.h>

bool vl_load(VlLoaded* l, const char* path, const char* name) {
    *l = {};
    u64 size = 0;
    l->file = path ? mgfx_read(path, &size) : nullptr;
    if (!l->file) { CHECKF(false, "missing fixture %s", path ? path : name); return false; }
    char err[256];
    l->ok = program_open_buffer(&l->p, l->file, size, name, err, sizeof(err));
    CHECKF(l->ok, "%s: %s", name, err);
    if (!l->ok) return false;
    l->analysed = analysis_run(&l->p, &l->a, nullptr);
    CHECK(l->analysed);
    return l->analysed;
}

void vl_unload(VlLoaded* l) {
    if (l->analysed) analysis_free(&l->a);
    if (l->ok) program_close(&l->p);
    free(l->file);
    *l = {};
}

u32 vl_func(const Analysis* a, const char* name) {
    const size_t n = strlen(name);
    u32 prefix = NONE;
    for (u32 i = 0; i < a->func_count; ++i) {
        const char* f = a->funcs[i].name;
        if (!f) continue;
        if (!strcmp(f, name)) return i;
        if (prefix == NONE && !strncmp(f, name, n)) prefix = i;
    }
    return prefix;
}

char* vl_cmd(const char* path, const char* line, bool* ok) {
    *ok = false;
    CmdCtx ctx;
    ctx_init(&ctx, SRC_CLI);
    ctx.deterministic = true;
    char err[512];
    if (!path || !ctx_open(&ctx, path, nullptr, false, err, sizeof(err))) {
        CHECKF(false, "open %s: %s", path ? path : "?", err);
        ctx_free(&ctx);
        return nullptr;
    }
    ctx.db_path[0] = 0;                 // never write next to the fixtures
    CmdOut o;
    out_init(&o, false, 0);
    *ok = cmd_run_line(&ctx, line, &o);
    char* text = (char*)malloc((size_t)o.buf.count + 1);
    if (text) {
        if (o.buf.count) memcpy(text, o.buf.data, o.buf.count);
        text[o.buf.count] = 0;
    }
    out_free(&o);
    ctx_free(&ctx);
    return text;
}

namespace {

// Blocks reachable from the entry over all graph edges (EH edges included).
u32 reachable(const FlowGraph& g, u8* seen, u32* stack) {
    memset(seen, 0, g.block_count);
    u32 sp = 0, n = 0;
    if (!g.block_count) return 0;
    stack[sp++] = g.entry;
    seen[g.entry] = 1;
    while (sp) {
        const u32 b = stack[--sp];
        ++n;
        for (u32 e = 0; e < g.edge_count; ++e)
            if (g.edges[e].from == b && !seen[g.edges[e].to]) {
                seen[g.edges[e].to] = 1;
                stack[sp++] = g.edges[e].to;
            }
    }
    return n;
}

struct GraphStats {
    u32 funcs, ehs, eh_edges, switch_edges, handlers_unreached;
};

// Every function of a bytecode fixture: the graph builds, edges stay inside the function, handlers are reachable
// through the EH edges.
GraphStats check_all(const char* label, const Analysis* a) {
    GraphStats st = {};
    Arena ar;
    if (!arena_init(&ar, 256 * MiB)) { CHECK(false); return st; }
    for (u32 f = 0; f < a->func_count; ++f) {
        if (isa_is_x86(a->funcs[f].isa)) continue;
        arena_reset(&ar);
        FlowGraph g;
        CHECKF(flowgraph_build(&g, a, f, &ar), "%s: graph of %u", label, f);
        ++st.funcs;
        u8* seen = arena_push_array<u8>(&ar, g.block_count + 1);
        u32* stack = arena_push_array<u32>(&ar, g.block_count + 1);
        bool bad_edge = false;
        for (u32 e = 0; e < g.edge_count; ++e) {
            bad_edge |= g.edges[e].from >= g.block_count || g.edges[e].to >= g.block_count;
            st.eh_edges += g.kinds[e] == EDGE_EH;
            st.switch_edges += g.kinds[e] == EDGE_SWITCH;
        }
        CHECKF(!bad_edge, "%s: edge outside function %u", label, f);
        if (bad_edge || !seen || !stack) continue;
        st.ehs += g.eh_count;
        reachable(g, seen, stack);
        for (u32 i = 0; i < g.eh_count; ++i) {
            const FlowEh& h = g.ehs[i];
            if (h.handler != NONE && !seen[h.handler]) ++st.handlers_unreached;
            CHECKF(h.try_block == NONE || h.try_block < g.block_count, "%s: try block", label);
        }
    }
    arena_free(&ar);
    return st;
}

struct Case {
    const char* label;
    bool build_dir;                 // fixture_path (built by the build) vs mgfx_path (committed)
    const char* rel;
    const char* func;               // a function with EH clauses
    u32 min_ehs;                    // ... at least this many
    u32 min_switch_edges;           // over the whole module
};

const Case CASES[] = {
    { "cil", true, "dotnet_cs_basic.exe", "Peregrine.Fixture.Shape::Finalize", 1, 2 },
    { "cil opcodes", true, "dotnet_il_opcodes.dll", nullptr, 0, 1 },
    { "jvm", false, "java/classes/jdk17/com/peregrine/fx/Flow.class", "com.peregrine.fx.Flow.tryFinally(int)", 4, 0 },
    { "jvm switches", false, "java/classes/jdk17/com/peregrine/fx/Switches.class", nullptr, 0, 4 },
    { "dalvik", false, "android/dex/fx-api26.dex", "com.peregrine.fx.Flow.resources", 3, 4 },
    { "wasm legacy eh", false, "wasm/wat/exceptions_legacy.wasm", "legacy", 2, 0 },
    { "wasm", true, "wasm_basic_o0.wasm", nullptr, 0, 4 },
    { "pyc", false, "python/3.12/mg_py310.pyc", "context_managers", 3, 0 },
};

}  // namespace

TEST(test_vl_cfg, "bytecode CFG: blocks, switch and EH edges (CIL / JVM / Dalvik / Wasm / pyc)") {
    for (const Case& c : CASES) {
        char path[512];
        const char* p = c.build_dir ? fixture_path(c.rel, path, sizeof(path)) : mgfx_path(c.rel, path, sizeof(path));
        VlLoaded l;
        if (!vl_load(&l, p, c.rel)) { vl_unload(&l); continue; }
        const GraphStats st = check_all(c.label, &l.a);
        CHECKF(st.funcs > 0, "%s: no bytecode functions", c.label);
        CHECKF(st.handlers_unreached == 0, "%s: %u handlers unreachable over EH edges", c.label, st.handlers_unreached);
        CHECKF(st.switch_edges >= c.min_switch_edges, "%s: %u switch edges", c.label, st.switch_edges);
        if (c.func) {
            const u32 f = vl_func(&l.a, c.func);
            CHECKF(f != NONE, "%s: no function %s", c.label, c.func);
            if (f != NONE) {
                Arena ar;
                if (arena_init(&ar, 64 * MiB)) {
                    FlowGraph g;
                    CHECK(flowgraph_build(&g, &l.a, f, &ar));
                    CHECKF(g.eh_count >= c.min_ehs, "%s: %u EH clauses in %s", c.label, g.eh_count, c.func);
                    u32 eh_edges = 0;
                    for (u32 e = 0; e < g.edge_count; ++e) eh_edges += g.kinds[e] == EDGE_EH;
                    CHECKF(eh_edges >= 1 || !c.min_ehs, "%s: no EH edges", c.label);
                    for (u32 i = 0; i < g.eh_count; ++i) CHECKF(g.ehs[i].handler != NONE, "%s: clause %u handler", c.label, i);
                    arena_free(&ar);
                }
            }
        }
        vl_unload(&l);
    }
}

TEST(test_vl_cfg_native, "native CFG has no EH regions / edges in the flow graph") {
    char path[512];
    VlLoaded l;
    if (vl_load(&l, fixture_path("basic_x64_o2.exe", path, sizeof(path)), "basic_x64_o2.exe")) {
        Arena ar;
        if (arena_init(&ar, 64 * MiB)) {
            u32 eh = 0, regions = 0;
            for (u32 f = 0; f < l.a.func_count; ++f) {
                arena_reset(&ar);
                FlowGraph g;
                CHECK(flowgraph_build(&g, &l.a, f, &ar));
                regions += g.eh_count;
                for (u32 e = 0; e < g.edge_count; ++e) eh += g.kinds[e] == EDGE_EH;
            }
            CHECK(eh == 0 && regions == 0);
            arena_free(&ar);
        }
    }
    vl_unload(&l);
}
