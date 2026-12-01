// Proximity graph (proximity.h): breadth first over the xrefs to and from each item.
#include "graph/proximity.h"
#include "core/arena.h"
#include "core/sort.h"
#include "core/vec.h"
#include <string.h>

namespace {
struct ProxIat {
    Rva iat;
    u32 import;
};

struct ProxEdgeKey {
    u64 key;                        // from << 32 | to
    u8 kind;
};

struct ProxBuild {
    const Analysis* a;
    ProxGraph* g;
    u32 max_nodes;
    ProxIat* iats; u32 iat_count;
    Vec<ProxEdgeKey> edges;
    bool oom;
};
}  // namespace

const char* prox_kind_name(u8 kind) {
    static const char* const names[PX_KIND_COUNT] = { "function", "import", "string", "data" };
    return kind < PX_KIND_COUNT ? names[kind] : "?";
}

static u32 import_at(const ProxBuild* b, Rva rva) {
    u32 lo = 0, hi = b->iat_count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (b->iats[mid].iat < rva) lo = mid + 1;
        else hi = mid;
    }
    return lo < b->iat_count && b->iats[lo].iat == rva ? b->iats[lo].import : NONE;
}

// What lives at `t`: a function (also for code inside one), an import slot, a string, or plain data.
static ProxNode classify(const ProxBuild* b, Rva t) {
    const Analysis* a = b->a;
    u32 f = an_func_at(a, t);
    if (f != NONE) return { a->funcs[f].start, f, PX_FUNC, 0 };
    const u32 imp = import_at(b, t);
    if (imp != NONE) return { t, imp, PX_IMPORT, 0 };
    f = an_func_containing(a, t);
    if (f != NONE) return { a->funcs[f].start, f, PX_FUNC, 0 };
    const u32 s = an_string_at(a, t);
    if (s != NONE) return { t, s, PX_STRING, 0 };
    return { t, NONE, PX_DATA, 0 };
}

// Index of the node (added at distance `dist` when new), or NONE when the graph is full.
static u32 node_index(ProxBuild* b, const ProxNode& n, u8 dist) {
    ProxGraph* g = b->g;
    for (u32 i = 0; i < g->node_count; ++i)
        if (g->nodes[i].kind == n.kind && g->nodes[i].rva == n.rva) return i;
    if (g->node_count == b->max_nodes) { g->truncated = true; return NONE; }
    g->nodes[g->node_count] = n;
    g->nodes[g->node_count].dist = dist;
    return g->node_count++;
}

static void add_edge(ProxBuild* b, u32 from, u32 to, u8 kind) {
    if (from == NONE || to == NONE) return;
    if (!vec_push(&b->edges, ProxEdgeKey{ ((u64)from << 32) | to, kind })) b->oom = true;
}

// References made by the code of function `f` (other functions, imports, strings, data). Jumps inside the
// function are skipped.
static void expand_function_out(ProxBuild* b, u32 node, u32 f, u8 dist) {
    const Analysis* a = b->a;
    const Func& fn = a->funcs[f];
    for (u32 bi = 0; bi < fn.block_count; ++bi) {
        const Block& blk = a->blocks[fn.first_block + bi];
        for (u32 k = 0; k < blk.insn_count; ++k) {
            u32 first;
            const u32 n = an_xrefs_from(a, a->insns[blk.first_insn + k].rva, &first);
            for (u32 x = 0; x < n; ++x) {
                const Xref& xr = a->xrefs[a->xrefs_by_from[first + x]];
                const ProxNode t = classify(b, xr.to);
                if (t.kind == PX_FUNC && t.id == f && !(xr.kind == XREF_CALL && xr.to == fn.start)) continue;
                add_edge(b, node, node_index(b, t, dist), xr.kind);
            }
        }
    }
}

// What references `rva` (functions containing the referencing code, or data holding a pointer).
static void expand_in(ProxBuild* b, u32 node, Rva rva, u8 dist) {
    const Analysis* a = b->a;
    u32 first;
    const u32 n = an_xrefs_to(a, rva, &first);
    for (u32 x = 0; x < n; ++x) {
        const Xref& xr = a->xrefs[first + x];
        const u32 f = an_func_containing(a, xr.from);
        const ProxNode src = f != NONE ? ProxNode{ a->funcs[f].start, f, PX_FUNC, 0 } : classify(b, xr.from);
        if (src.kind == PX_FUNC && b->g->nodes[node].kind == PX_FUNC && src.id == b->g->nodes[node].id && xr.kind != XREF_CALL) continue;
        add_edge(b, node_index(b, src, dist), node, xr.kind);
    }
}

// Pointers stored in a data item.
static void expand_data_out(ProxBuild* b, u32 node, Rva rva, u8 dist) {
    const Analysis* a = b->a;
    u32 first;
    const u32 n = an_xrefs_from(a, rva, &first);
    for (u32 x = 0; x < n; ++x) {
        const Xref& xr = a->xrefs[a->xrefs_by_from[first + x]];
        add_edge(b, node, node_index(b, classify(b, xr.to), dist), xr.kind);
    }
}

bool proximity_build(ProxGraph* g, const Analysis* a, Rva at, u32 depth, u32 max_nodes, Arena* arena) {
    *g = {};
    if (at >= a->prog->img.mem_size || !max_nodes) return false;
    ProxBuild b = {};
    b.a = a;
    b.g = g;
    b.max_nodes = max_nodes;
    const Image* img = &a->prog->img;
    b.iats = arena_push_array<ProxIat>(arena, img->import_count + 1);
    ProxIat* tmp = arena_push_array<ProxIat>(arena, img->import_count + 1);
    g->nodes = arena_push_array<ProxNode>(arena, max_nodes);
    if (!b.iats || !tmp || !g->nodes) return false;
    for (u32 i = 0; i < img->import_count; ++i) b.iats[i] = { img->imports[i].iat, i };
    b.iat_count = img->import_count;
    radix_sort(b.iats, tmp, b.iat_count, [](const ProxIat& k) { return k.iat; });

    node_index(&b, classify(&b, at), 0);
    for (u32 i = 0; i < g->node_count && !b.oom; ++i) {      // the node list is the BFS queue
        const ProxNode n = g->nodes[i];
        if (n.dist >= depth) continue;
        const u8 next = (u8)(n.dist + 1);
        switch (n.kind) {
            case PX_FUNC:
                expand_in(&b, i, n.rva, next);
                expand_function_out(&b, i, n.id, next);
                break;
            case PX_IMPORT:
                expand_in(&b, i, n.rva, next);
                break;
            default:
                expand_in(&b, i, n.rva, next);
                expand_data_out(&b, i, n.rva, next);
                break;
        }
    }

    // Unique edges, kind = the lowest seen, with reference counts.
    const u32 m = b.edges.count;
    ProxEdgeKey* etmp = arena_push_array<ProxEdgeKey>(arena, m + 1);
    g->edges = arena_push_array<LayoutInEdge>(arena, m + 1);
    g->edge_kind = arena_push_array<u8>(arena, m + 1);
    g->edge_count_refs = arena_push_array<u32>(arena, m + 1);
    if (b.oom || !etmp || !g->edges || !g->edge_kind || !g->edge_count_refs) { vec_free(&b.edges); return false; }
    radix_sort(b.edges.data, etmp, m, [](const ProxEdgeKey& k) { return k.key; });
    for (u32 i = 0; i < m; ++i) {
        const ProxEdgeKey& k = b.edges.data[i];
        if (i && k.key == b.edges.data[i - 1].key) {
            u8& kind = g->edge_kind[g->edge_count - 1];
            if (k.kind < kind) kind = k.kind;
            ++g->edge_count_refs[g->edge_count - 1];
            continue;
        }
        g->edges[g->edge_count] = { (u32)(k.key >> 32), (u32)k.key };
        g->edge_kind[g->edge_count] = k.kind;
        g->edge_count_refs[g->edge_count] = 1;
        ++g->edge_count;
    }
    vec_free(&b.edges);
    return true;
}
