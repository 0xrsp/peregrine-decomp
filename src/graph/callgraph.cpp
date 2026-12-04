// CFG edges of one function and the call graph (callgraph.h).
#include "graph/callgraph.h"
#include "core/arena.h"
#include "core/sort.h"
#include "core/vec.h"
#include "fmt/vm/module.h"
#include <stdio.h>
#include <string.h>

// Local block of `func` starting at / containing `rva` (blocks of a function are sorted by start), NONE.
static u32 local_block_at(const Analysis* a, const Func& f, Rva rva, bool containing) {
    u32 lo = 0, hi = f.block_count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (a->blocks[f.first_block + mid].start <= rva) lo = mid + 1;
        else hi = mid;
    }
    if (!lo) return NONE;
    const Block& b = a->blocks[f.first_block + lo - 1];
    if (b.start == rva) return lo - 1;
    return containing && rva < b.start + b.size ? lo - 1 : NONE;
}

// Exception clauses of a bytecode function (VmEh of its method) -> FlowEh + EDGE_EH edges.
static bool flow_ehs(FlowGraph* g, const Analysis* a, const Func& f, Arena* arena, u32 cap_edges) {
    const VmModule* mod = a->prog->img.vm;
    if (isa_is_native(f.isa) || !mod || !mod->frozen) return true;
    const u32 m = vm_method_starting(mod, f.start);
    if (m == VM_NONE) return true;
    const VmMethod& vm = mod->methods[m];
    const u32 first = vm.first_eh, n = vm.first_eh < mod->eh_count ? (u32)vm.eh_count : 0;
    const u32 count = first + n <= mod->eh_count ? n : mod->eh_count - first;
    if (!count) return true;
    g->ehs = arena_push_array<FlowEh>(arena, count);
    if (!g->ehs) return false;
    for (u32 i = 0; i < count; ++i) {
        const VmEh& h = mod->ehs[first + i];
        FlowEh& e = g->ehs[g->eh_count++];
        e.try_start = h.try_start;
        e.try_end = h.try_end;
        e.try_block = local_block_at(a, f, h.try_start, true);
        e.last_block = h.try_end > h.try_start ? local_block_at(a, f, h.try_end - 1, true) : NONE;
        e.handler = h.handler != RVA_NONE ? local_block_at(a, f, h.handler, true) : NONE;
        e.filter = h.filter != RVA_NONE ? local_block_at(a, f, h.filter, true) : NONE;
        e.kind = h.kind;
        e.type = vm_str(mod, h.catch_type);
        const u32 to[2] = { e.filter, e.handler };
        for (u32 t : to) {
            if (e.try_block == NONE || t == NONE || t == e.try_block || g->edge_count >= cap_edges) continue;
            bool dup = false;
            for (u32 k = 0; k < g->edge_count && !dup; ++k)
                dup = g->kinds[k] == EDGE_EH && g->edges[k].from == e.try_block && g->edges[k].to == t;
            if (dup) continue;
            g->edges[g->edge_count] = { e.try_block, t };
            g->kinds[g->edge_count] = EDGE_EH;
            ++g->edge_count;
        }
    }
    return true;
}

bool flowgraph_build(FlowGraph* g, const Analysis* a, u32 func, Arena* arena) {
    *g = {};
    if (func >= a->func_count) return true;
    const Func& f = a->funcs[func];
    g->func = func;
    g->block_count = f.block_count;
    g->entry = f.entry_block >= f.first_block && f.entry_block - f.first_block < f.block_count ? f.entry_block - f.first_block : 0;
    u32 total = 0;
    for (u32 b = 0; b < f.block_count; ++b) total += a->blocks[f.first_block + b].edge_count;
    const VmModule* mod = a->prog->img.vm;
    u32 neh = 0;
    if (!isa_is_native(f.isa) && mod && mod->frozen) {
        const u32 m = vm_method_starting(mod, f.start);
        if (m != VM_NONE) neh = mod->methods[m].eh_count;
    }
    total += 2 * neh;
    g->edges = arena_push_array<LayoutInEdge>(arena, total ? total : 1);
    g->kinds = arena_push_array<u8>(arena, total ? total : 1);
    if (!g->edges || !g->kinds) return false;
    for (u32 b = 0; b < f.block_count; ++b) {
        const Block& blk = a->blocks[f.first_block + b];
        for (u32 i = 0; i < blk.edge_count; ++i) {
            const Edge& e = a->edges[blk.first_edge + i];
            if (e.to < f.first_block || e.to - f.first_block >= f.block_count) continue;     // defensive
            g->edges[g->edge_count] = { b, e.to - f.first_block };
            g->kinds[g->edge_count] = e.kind;
            ++g->edge_count;
        }
    }
    return flow_ehs(g, a, f, arena, total);
}

namespace {
struct CallKey {
    u64 key;                        // caller << 32 | callee
    u8 flags;
};
}  // namespace

namespace {
struct IatKey {
    u32 iat;
    u32 import;
};
}  // namespace

bool callgraph_build(CallGraph* cg, const Analysis* a, Arena* arena) {
    *cg = {};
    const Image* img = &a->prog->img;
    cg->func_count = a->func_count;
    cg->import_count = img->import_count;
    cg->node_count = a->func_count + img->import_count;

    // IAT slot -> import, sorted for binary search.
    IatKey* iats = arena_push_array<IatKey>(arena, img->import_count + 1);
    IatKey* iat_tmp = arena_push_array<IatKey>(arena, img->import_count + 1);
    if (!iats || !iat_tmp) return false;
    for (u32 i = 0; i < img->import_count; ++i) iats[i] = { img->imports[i].iat, i };
    radix_sort(iats, iat_tmp, img->import_count, [](const IatKey& k) { return k.iat; });
    auto import_at = [&](Rva rva) {
        u32 lo = 0, hi = img->import_count;
        while (lo < hi) {
            const u32 mid = (lo + hi) / 2;
            if (iats[mid].iat < rva) lo = mid + 1;
            else hi = mid;
        }
        return lo < img->import_count && iats[lo].iat == rva ? iats[lo].import : NONE;
    };

    Vec<CallKey> calls = {};
    for (u32 i = 0; i < a->xref_count; ++i) {
        const Xref& x = a->xrefs[i];
        if (x.kind != XREF_CALL && x.kind != XREF_JUMP) continue;
        const u32 caller = an_func_containing(a, x.from);
        if (caller == NONE) continue;
        u32 callee = an_func_at(a, x.to);
        if (callee == NONE) {
            const u32 imp = import_at(x.to);         // call [iat] / jmp [iat]
            if (imp == NONE) continue;
            callee = a->func_count + imp;
        } else if (x.kind == XREF_JUMP && callee == caller) {
            continue;                                 // loop back to the own start
        }
        if (!vec_push(&calls, CallKey{ ((u64)caller << 32) | callee, (u8)(x.kind == XREF_CALL ? CALL_DIRECT : CALL_TAIL) })) {
            vec_free(&calls);
            return false;
        }
    }
    CallKey* tmp = arena_push_array<CallKey>(arena, calls.count + 1);
    if (!tmp) { vec_free(&calls); return false; }
    radix_sort(calls.data, tmp, calls.count, [](const CallKey& k) { return k.key; });

    u32 unique = 0;
    for (u32 i = 0; i < calls.count; ++i)
        if (i == 0 || calls.data[i].key != calls.data[i - 1].key) ++unique;
    cg->edges = arena_push_array<CallEdge>(arena, unique + 1);
    cg->out_first = arena_push_array<u32>(arena, (u64)cg->node_count + 1);
    cg->in_first = arena_push_array<u32>(arena, (u64)cg->node_count + 1);
    cg->in_edges = arena_push_array<u32>(arena, unique + 1);
    u64* in_keys = arena_push_array<u64>(arena, (u64)unique * 2 + 2);
    if (!cg->edges || !cg->out_first || !cg->in_first || !cg->in_edges || !in_keys) { vec_free(&calls); return false; }
    for (u32 i = 0; i < calls.count; ++i) {
        const CallKey& k = calls.data[i];
        if (i == 0 || k.key != calls.data[i - 1].key) {
            cg->edges[cg->edge_count++] = { (u32)(k.key >> 32), (u32)k.key, 0, 0 };
        }
        CallEdge& e = cg->edges[cg->edge_count - 1];
        ++e.sites;
        e.flags |= k.flags;
    }
    vec_free(&calls);

    for (u32 i = 0; i < cg->edge_count; ++i) {
        ++cg->out_first[cg->edges[i].caller + 1];
        ++cg->in_first[cg->edges[i].callee + 1];
    }
    for (u32 n = 0; n < cg->node_count; ++n) {
        cg->out_first[n + 1] += cg->out_first[n];
        cg->in_first[n + 1] += cg->in_first[n];
    }
    // In-edges: edge ids sorted by (callee, caller); key in the high bits, id in the low ones.
    for (u32 i = 0; i < cg->edge_count; ++i) in_keys[i] = ((u64)cg->edges[i].callee << 32) | i;
    radix_sort(in_keys, in_keys + cg->edge_count, cg->edge_count, [](u64 k) { return k; });
    for (u32 i = 0; i < cg->edge_count; ++i) cg->in_edges[i] = (u32)in_keys[i];
    return true;
}

u32 cg_node_of_func(const CallGraph* cg, u32 func) {
    return func < cg->func_count ? func : NONE;
}

Rva cg_node_rva(const CallGraph* cg, const Analysis* a, u32 node) {
    if (node < cg->func_count) return a->funcs[node].start;
    if (node < cg->node_count) return a->prog->img.imports[node - cg->func_count].iat;
    return RVA_NONE;
}

const char* cg_node_name(const CallGraph* cg, const Analysis* a, u32 node, char* buf, u32 cap) {
    if (node < cg->func_count) return an_func_name(a, node, buf, cap);
    if (node >= cg->node_count) return "?";
    const Import& im = a->prog->img.imports[node - cg->func_count];
    if (im.name && !im.by_ordinal) return import_display_name(&im);
    snprintf(buf, cap, "%s#%u", im.dll ? im.dll : "?", im.ordinal);
    return buf;
}

bool callgraph_neighbourhood(CallSubgraph* sg, const CallGraph* cg, u32 center, u32 up, u32 down, u32 max_nodes,
                             Arena* arena, bool include_imports) {
    *sg = {};
    if (center >= cg->node_count || !max_nodes) return true;
    u32* local = arena_push_array<u32>(arena, cg->node_count);
    sg->nodes = arena_push_array<u32>(arena, max_nodes);
    sg->dist_up = arena_push_array<u8>(arena, max_nodes);
    sg->dist_down = arena_push_array<u8>(arena, max_nodes);
    if (!local || !sg->nodes || !sg->dist_up || !sg->dist_down) return false;
    memset(local, 0xFF, (size_t)cg->node_count * sizeof(u32));
    auto add = [&](u32 node) {
        if (local[node] != NONE) return local[node];
        if (sg->node_count == max_nodes) { sg->truncated = true; return NONE; }
        local[node] = sg->node_count;
        sg->nodes[sg->node_count] = node;
        sg->dist_up[sg->node_count] = sg->dist_down[sg->node_count] = 0xFF;
        return sg->node_count++;
    };
    add(center);
    sg->dist_up[0] = sg->dist_down[0] = 0;
    // Breadth first in each direction (queue of local indices).
    u32* queue = arena_push_array<u32>(arena, max_nodes);
    if (!queue) return false;
    for (u32 dir = 0; dir < 2; ++dir) {
        const u32 limit = dir == 0 ? up : down;
        u8* dist = dir == 0 ? sg->dist_up : sg->dist_down;
        u32 head = 0, tail = 0;
        queue[tail++] = 0;
        while (head < tail) {
            const u32 cur = queue[head++];
            if (dist[cur] >= limit) continue;
            const u32 node = sg->nodes[cur];
            const u32 count = dir == 0 ? cg_caller_count(cg, node) : cg_callee_count(cg, node);
            for (u32 i = 0; i < count; ++i) {
                const CallEdge* e = dir == 0 ? cg_caller(cg, node, i) : cg_callee(cg, node, i);
                const u32 next_node = dir == 0 ? e->caller : e->callee;
                if (!include_imports && cg_is_import(cg, next_node)) continue;
                const u32 l = add(next_node);
                if (l == NONE) break;
                if (dist[l] == 0xFF) {
                    dist[l] = (u8)(dist[cur] + 1);
                    if (tail < max_nodes) queue[tail++] = l;
                }
            }
        }
    }
    // Every call edge between included nodes.
    u32 total = 0;
    for (u32 i = 0; i < sg->node_count; ++i) total += cg_callee_count(cg, sg->nodes[i]);
    sg->edges = arena_push_array<LayoutInEdge>(arena, total + 1);
    sg->edge_flags = arena_push_array<u8>(arena, total + 1);
    sg->edge_sites = arena_push_array<u32>(arena, total + 1);
    if (!sg->edges || !sg->edge_flags || !sg->edge_sites) return false;
    for (u32 i = 0; i < sg->node_count; ++i) {
        const u32 node = sg->nodes[i];
        for (u32 k = 0; k < cg_callee_count(cg, node); ++k) {
            const CallEdge* e = cg_callee(cg, node, k);
            const u32 to = local[e->callee];
            if (to == NONE) continue;
            sg->edges[sg->edge_count] = { i, to };
            sg->edge_flags[sg->edge_count] = e->flags;
            sg->edge_sites[sg->edge_count] = e->sites;
            ++sg->edge_count;
        }
    }
    return true;
}
