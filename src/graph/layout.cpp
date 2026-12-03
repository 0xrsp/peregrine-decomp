// Layered graph layout (layout.h). Steps, each a function over flat arrays in one Ctx:
//   1. cycle removal: DFS from the root; edges to a node on the DFS stack are back edges and get reversed
//   2. layering: longest path from the sources, then sinking (a cheap stand-in for network simplex: a node with more
//      out- than in-edges moves down next to its highest successor), empty layers removed
//   3. virtual nodes: dummies on every layer a long edge crosses; a back edge gets a lane of dummies from its
//      target's layer down to its source's layer (the end dummies sit right of their node)
//   4. ordering: DFS initial order, barycenter sweeps down / up, the order with the fewest crossings wins
//   5. x: Brandes-Köpf (4 alignments, median balance) with width-aware separation
//   6. y + routing: ports spread over node bottoms / tops, every horizontal run gets a track in the channel
//      between two layers (interval packing), channel heights follow their track counts
#include "graph/layout.h"
#include "core/arena.h"
#include "core/sort.h"
#include <string.h>

static constexpr u32 NIL = 0xFFFFFFFFu;
static constexpr f32 BIG = 3.0e38f;

LayoutParams layout_default_params() {
    LayoutParams p = {};
    p.node_gap = 24.0f;
    p.layer_gap = 28.0f;
    p.track_gap = 8.0f;
    p.margin = 16.0f;
    p.sweeps = 0;
    return p;
}

template <class T> static T* alloc(Arena* a, u64 n) {
    return arena_push_array<T>(a, n ? n : 1);
}

// Compressed adjacency: items[first[k] .. first[k + 1]) belong to key k, in input order.
namespace {
struct Csr {
    u32* first;
    u32* items;
};
}  // namespace

static bool csr_build(Arena* a, Csr* c, u32 keys, u32 count, const u32* key_of, const u32* value_of) {
    c->first = alloc<u32>(a, keys + 1);
    c->items = alloc<u32>(a, count);
    u32* fill = alloc<u32>(a, keys + 1);
    if (!c->first || !c->items || !fill) return false;
    for (u32 i = 0; i < count; ++i) ++c->first[key_of[i] + 1];
    for (u32 k = 0; k < keys; ++k) c->first[k + 1] += c->first[k];
    memcpy(fill, c->first, (size_t)(keys + 1) * sizeof(u32));
    for (u32 i = 0; i < count; ++i) c->items[fill[key_of[i]]++] = value_of ? value_of[i] : i;
    return true;
}

static u32 f32_key(f32 f) {             // order-preserving bits for any finite float
    u32 u;
    memcpy(&u, &f, 4);
    return (u & 0x80000000u) ? ~u : u | 0x80000000u;
}

namespace {
struct KeyIdx {
    u32 key;
    u32 idx;
};
}  // namespace

namespace {
struct Ctx {
    Arena* arena;
    LayoutParams p;
    u32 n, m;                           // real nodes, input edges
    const LayoutSize* size;
    const LayoutInEdge* in;
    u8* eflag;                          // LayoutEdgeFlags per input edge
    Csr out_by_src, in_by_dst;          // input edges by source / target (valid, incl. self loops)
    u32* pre;                           // DFS preorder of real nodes
    u32* topo;                          // real nodes in topological order (after reversal)
    u32 K;                              // layers

    // virtual nodes: 0..n-1 real, n.. dummies
    u32 vn;
    u32* layer;
    f32* vw;                            // width (dummies 0)
    u32* attach;                        // end dummy of a back edge / self loop -> its real node, else NIL
    Csr attached;                       // real node -> its end dummies
    u32* chain_first; u32* chain_count; u32* chain;     // per input edge: virtual nodes top to bottom

    // proper edges (between adjacent layers)
    u32 pm;
    u32* pe_up; u32* pe_down;
    Csr up, down;                       // virtual node -> proper edges to the layer above / below

    // order
    u32* layer_first;                   // [K + 1]
    u32* order;                         // nodes per layer, left to right
    u32* pos;                           // index within the layer
    f32* x;                             // center x
    KeyIdx* sort_buf; KeyIdx* sort_tmp; // scratch for radix sorts (vn + pm entries)
    u32 crossings;
};
}  // namespace

static bool is_dummy(const Ctx* c, u32 v) { return v >= c->n; }
static u32 layer_len(const Ctx* c, u32 L) { return c->layer_first[L + 1] - c->layer_first[L]; }

// Stable sort of `items[0..count)` by f32 key (insertion sort when short).
template <class KeyFn> static void sort_by(Ctx* c, u32* items, u32 count, KeyFn key) {
    if (count < 2) return;
    if (count <= 24) {
        for (u32 i = 1; i < count; ++i) {
            const u32 v = items[i];
            const f32 k = key(v);
            u32 j = i;
            while (j > 0 && key(items[j - 1]) > k) { items[j] = items[j - 1]; --j; }
            items[j] = v;
        }
        return;
    }
    for (u32 i = 0; i < count; ++i) c->sort_buf[i] = { f32_key(key(items[i])), items[i] };
    radix_sort(c->sort_buf, c->sort_tmp, count, [](const KeyIdx& k) { return k.key; });
    for (u32 i = 0; i < count; ++i) items[i] = c->sort_buf[i].idx;
}

// ---- 1. cycle removal ----------------------------------------------------------------------------------

static bool remove_cycles(Ctx* c, u32 root) {
    const u32 n = c->n;
    u8* state = alloc<u8>(c->arena, n);         // 0 new, 1 on the stack, 2 done
    u32* stack = alloc<u32>(c->arena, n);
    u32* next = alloc<u32>(c->arena, n);        // next out-edge to look at
    c->pre = alloc<u32>(c->arena, n);
    if (!state || !stack || !next || !c->pre) return false;
    u32 counter = 0;
    for (u32 s = 0; s <= n; ++s) {
        const u32 start = s == 0 ? root : s - 1;
        if (start >= n || state[start]) continue;
        u32 sp = 0;
        stack[sp++] = start;
        state[start] = 1;
        c->pre[start] = counter++;
        while (sp) {
            const u32 v = stack[sp - 1];
            const u32 beg = c->out_by_src.first[v], end = c->out_by_src.first[v + 1];
            if (beg + next[v] < end) {
                const u32 e = c->out_by_src.items[beg + next[v]++];
                const u32 w = c->in[e].to;
                if (w == v) c->eflag[e] |= LE_SELF;
                else if (state[w] == 1) c->eflag[e] |= LE_BACK;
                else if (state[w] == 0) {
                    state[w] = 1;
                    c->pre[w] = counter++;
                    stack[sp++] = w;
                }
            } else {
                state[v] = 2;
                --sp;
            }
        }
    }
    // The root stays on top: edges into it from code it can't reach (orphan blocks) are reversed as well. Every path
    // into the root ends in such an edge, so this can't close a cycle.
    if (root < n)
        for (u32 e = 0; e < c->m; ++e)
            if (!(c->eflag[e] & (LE_INVALID | LE_SELF)) && c->in[e].to == root) c->eflag[e] |= LE_BACK;
    return true;
}

// ---- 2. layering ---------------------------------------------------------------------------------------

static bool assign_layers(Ctx* c, u32 root) {
    const u32 n = c->n, m = c->m;
    // DAG edges a -> b (back edges reversed, self loops and invalid edges left out).
    u32* da = alloc<u32>(c->arena, m);
    u32* db = alloc<u32>(c->arena, m);
    u32* indeg = alloc<u32>(c->arena, n);
    u32* outdeg = alloc<u32>(c->arena, n);
    c->layer = alloc<u32>(c->arena, n);         // real nodes only for now (resized in build_virtual)
    c->topo = alloc<u32>(c->arena, n);
    if (!da || !db || !indeg || !outdeg || !c->layer || !c->topo) return false;
    u32 dm = 0;
    for (u32 e = 0; e < m; ++e) {
        if (c->eflag[e] & (LE_SELF | LE_INVALID)) continue;
        const bool back = c->eflag[e] & LE_BACK;
        da[dm] = back ? c->in[e].to : c->in[e].from;
        db[dm] = back ? c->in[e].from : c->in[e].to;
        ++indeg[db[dm]];
        ++outdeg[da[dm]];
        ++dm;
    }
    Csr dag;
    if (!csr_build(c->arena, &dag, n, dm, da, nullptr)) return false;

    // Kahn's algorithm; longest path from the sources.
    u32* deg = alloc<u32>(c->arena, n);
    if (!deg) return false;
    memcpy(deg, indeg, (size_t)n * sizeof(u32));
    u32 head = 0, tail = 0;
    for (u32 v = 0; v < n; ++v)
        if (!deg[v]) c->topo[tail++] = v;
    while (head < tail) {
        const u32 a = c->topo[head++];
        for (u32 i = dag.first[a]; i < dag.first[a + 1]; ++i) {
            const u32 b = db[dag.items[i]];
            if (c->layer[b] < c->layer[a] + 1) c->layer[b] = c->layer[a] + 1;
            if (--deg[b] == 0) c->topo[tail++] = b;
        }
    }
    // A DFS back-edge reversal always leaves a DAG; if not (bug), the rest still terminates: the stragglers keep
    // their layers and edges that don't go down are dropped from routing below.
    for (u32 v = 0; v < n && tail < n; ++v)
        if (deg[v]) { deg[v] = 0; c->topo[tail++] = v; }

    // Sinking: in reverse topological order, a node with more out- than in-edges moves down to just above its
    // highest successor (shortens the total edge length; keeps unreachable blocks next to where they jump).
    for (u32 i = n; i-- > 0;) {
        const u32 v = c->topo[i];
        if (v == root || outdeg[v] <= indeg[v]) continue;
        u32 lowest = NIL;
        for (u32 k = dag.first[v]; k < dag.first[v + 1]; ++k) {
            const u32 l = c->layer[db[dag.items[k]]];
            if (l < lowest) lowest = l;
        }
        if (lowest != NIL && lowest > c->layer[v] + 1) c->layer[v] = lowest - 1;
    }

    // Remove empty layers.
    u32 max_layer = 0;
    for (u32 v = 0; v < n; ++v)
        if (c->layer[v] > max_layer) max_layer = c->layer[v];
    u32* remap = alloc<u32>(c->arena, (u64)max_layer + 1);
    if (!remap) return false;
    for (u32 v = 0; v < n; ++v) remap[c->layer[v]] = 1;
    u32 K = 0;
    for (u32 l = 0; l <= max_layer; ++l) remap[l] = remap[l] ? K++ : NIL;
    for (u32 v = 0; v < n; ++v) c->layer[v] = remap[c->layer[v]];
    c->K = n ? K : 0;
    return true;
}

// ---- 3. virtual nodes and proper edges -----------------------------------------------------------------

static bool build_virtual(Ctx* c) {
    const u32 n = c->n, m = c->m;
    u32 dummies = 0, proper = 0, chain_len = 0;
    for (u32 e = 0; e < m; ++e) {
        const u8 f = c->eflag[e];
        if (f & LE_INVALID) continue;
        const u32 lu = c->layer[c->in[e].from], lv = c->layer[c->in[e].to];
        if (f & LE_SELF) { dummies += 1; chain_len += 1; }
        else if (f & LE_BACK) {
            if (lu <= lv) { c->eflag[e] |= LE_INVALID; continue; }     // not a DAG edge (can't happen)
            dummies += lu - lv + 1; proper += lu - lv; chain_len += lu - lv + 1;
        } else {
            if (lv <= lu) { c->eflag[e] |= LE_INVALID; continue; }
            dummies += lv - lu - 1; proper += lv - lu; chain_len += lv - lu + 1;
        }
    }
    const u32 vn = n + dummies;
    c->vn = vn;
    c->pm = proper;
    u32* layer = alloc<u32>(c->arena, vn);
    c->vw = alloc<f32>(c->arena, vn);
    c->attach = alloc<u32>(c->arena, vn);
    c->chain_first = alloc<u32>(c->arena, m);
    c->chain_count = alloc<u32>(c->arena, m);
    c->chain = alloc<u32>(c->arena, chain_len);
    c->pe_up = alloc<u32>(c->arena, proper);
    c->pe_down = alloc<u32>(c->arena, proper);
    if (!layer || !c->vw || !c->attach || !c->chain_first || !c->chain_count || !c->chain || !c->pe_up || !c->pe_down) return false;
    memcpy(layer, c->layer, (size_t)n * sizeof(u32));
    c->layer = layer;
    for (u32 v = 0; v < n; ++v) { c->vw[v] = c->size[v].w; c->attach[v] = NIL; }

    u32 next = n, pe = 0, ch = 0;
    auto new_dummy = [&](u32 L, u32 att) {
        c->layer[next] = L;
        c->vw[next] = 0.0f;
        c->attach[next] = att;
        return next++;
    };
    auto link = [&](u32 a, u32 b) { c->pe_up[pe] = a; c->pe_down[pe] = b; ++pe; };
    for (u32 e = 0; e < m; ++e) {
        const u8 f = c->eflag[e];
        c->chain_first[e] = ch;
        if (f & LE_INVALID) continue;
        const u32 u = c->in[e].from, v = c->in[e].to;
        const u32 lu = c->layer[u], lv = c->layer[v];
        if (f & LE_SELF) {
            c->chain[ch++] = new_dummy(lu, u);
        } else if (f & LE_BACK) {
            // Lane from v's layer (top, next to v) down to u's layer (next to u).
            for (u32 L = lv; L <= lu; ++L) {
                const u32 d = new_dummy(L, L == lv ? v : L == lu ? u : NIL);
                if (L > lv) link(c->chain[ch - 1], d);
                c->chain[ch++] = d;
            }
        } else {
            c->chain[ch++] = u;
            for (u32 L = lu + 1; L < lv; ++L) {
                const u32 d = new_dummy(L, NIL);
                link(c->chain[ch - 1], d);
                c->chain[ch++] = d;
            }
            link(c->chain[ch - 1], v);
            c->chain[ch++] = v;
        }
        c->chain_count[e] = ch - c->chain_first[e];
    }

    // Adjacency by proper edge, and real node -> attached end dummies.
    if (!csr_build(c->arena, &c->down, vn, proper, c->pe_up, nullptr)) return false;
    if (!csr_build(c->arena, &c->up, vn, proper, c->pe_down, nullptr)) return false;
    u32* att_key = alloc<u32>(c->arena, dummies);
    u32* att_val = alloc<u32>(c->arena, dummies);
    if (!att_key || !att_val) return false;
    u32 na = 0;
    for (u32 d = n; d < vn; ++d)
        if (c->attach[d] != NIL) { att_key[na] = c->attach[d]; att_val[na] = d; ++na; }
    if (!csr_build(c->arena, &c->attached, n, na, att_key, att_val)) return false;

    c->sort_buf = alloc<KeyIdx>(c->arena, (u64)vn + proper);
    c->sort_tmp = alloc<KeyIdx>(c->arena, (u64)vn + proper);
    return c->sort_buf && c->sort_tmp;
}

// ---- 4. ordering ---------------------------------------------------------------------------------------

static u32 count_crossings_between(Ctx* c, u32 L, u32* seq, u32* tree) {
    // Lower positions of the edges between L and L + 1, ordered by (upper, lower) position; crossings = inversions.
    u32 k = 0;
    for (u32 i = c->layer_first[L]; i < c->layer_first[L + 1]; ++i) {
        const u32 u = c->order[i];
        const u32 beg = k;
        for (u32 j = c->down.first[u]; j < c->down.first[u + 1]; ++j) seq[k++] = c->pos[c->pe_down[c->down.items[j]]];
        if (k - beg > 1) sort_by(c, seq + beg, k - beg, [](u32 p) { return (f32)p; });
    }
    const u32 len = layer_len(c, L + 1);
    memset(tree, 0, (size_t)(len + 1) * sizeof(u32));
    u32 crossings = 0, inserted = 0;
    for (u32 i = 0; i < k; ++i) {
        // Fenwick tree over positions: count inserted values <= seq[i]; the rest are greater (= crossings).
        u32 le = 0;
        for (u32 p = seq[i] + 1; p > 0; p -= p & (0u - p)) le += tree[p];
        crossings += inserted - le;
        for (u32 p = seq[i] + 1; p <= len; p += p & (0u - p)) ++tree[p];
        ++inserted;
    }
    return crossings;
}

static u32 count_crossings(Ctx* c, u32* seq, u32* tree) {
    u32 total = 0;
    for (u32 L = 0; L + 1 < c->K; ++L) total += count_crossings_between(c, L, seq, tree);
    return total;
}

// Reorders layer L by the barycenter of its neighbors in the layer above (`from_above`) or below. Nodes without
// neighbors there keep their position; end dummies follow their node.
static void barycenter_layer(Ctx* c, u32 L, bool from_above, f32* key) {
    u32* nodes = c->order + c->layer_first[L];
    const u32 len = layer_len(c, L);
    const Csr& adj = from_above ? c->up : c->down;
    const u32* other = from_above ? c->pe_up : c->pe_down;
    for (u32 i = 0; i < len; ++i) {
        const u32 v = nodes[i];
        const u32 beg = adj.first[v], end = adj.first[v + 1];
        if (beg == end) { key[v] = (f32)c->pos[v]; continue; }
        f32 sum = 0.0f;
        for (u32 j = beg; j < end; ++j) sum += (f32)c->pos[other[adj.items[j]]];
        key[v] = sum / (f32)(end - beg);
    }
    for (u32 i = 0; i < len; ++i) {
        const u32 v = nodes[i];
        if (c->attach[v] != NIL) key[v] = key[c->attach[v]] + 0.001f;
    }
    sort_by(c, nodes, len, [key](u32 v) { return key[v]; });
    for (u32 i = 0; i < len; ++i) c->pos[nodes[i]] = i;
}

// Crossings among the edges of u and v (both directions) when u is left of v; NIL when too costly to count.
static u32 pair_crossings(const Ctx* c, u32 u, u32 v) {
    u32 n = 0;
    for (u32 dir = 0; dir < 2; ++dir) {
        const Csr& adj = dir ? c->down : c->up;
        const u32* other = dir ? c->pe_down : c->pe_up;
        const u32 ub = adj.first[u], ue = adj.first[u + 1], vb = adj.first[v], ve = adj.first[v + 1];
        if ((u64)(ue - ub) * (ve - vb) > 4096) return NIL;
        for (u32 i = ub; i < ue; ++i) {
            const u32 pa = c->pos[other[adj.items[i]]];
            for (u32 j = vb; j < ve; ++j) n += pa > c->pos[other[adj.items[j]]];
        }
    }
    return n;
}

// Transposition: swap neighbors while that removes crossings (nodes with lane dummies beside them stay put).
static void transpose(Ctx* c) {
    auto pinned = [c](u32 v) { return c->attach[v] != NIL || (v < c->n && c->attached.first[v + 1] > c->attached.first[v]); };
    for (u32 pass = 0; pass < 4; ++pass) {
        bool improved = false;
        for (u32 L = 0; L < c->K; ++L) {
            u32* nodes = c->order + c->layer_first[L];
            const u32 len = layer_len(c, L);
            for (u32 i = 0; i + 1 < len; ++i) {
                const u32 u = nodes[i], v = nodes[i + 1];
                if (pinned(u) || pinned(v)) continue;
                const u32 now = pair_crossings(c, u, v);
                if (now == 0 || now == NIL) continue;
                if (pair_crossings(c, v, u) < now) {
                    nodes[i] = v;
                    nodes[i + 1] = u;
                    c->pos[v] = i;
                    c->pos[u] = i + 1;
                    improved = true;
                }
            }
        }
        if (!improved) break;
    }
}

static bool order_nodes(Ctx* c) {
    const u32 n = c->n, vn = c->vn, K = c->K;
    c->layer_first = alloc<u32>(c->arena, (u64)K + 1);
    c->order = alloc<u32>(c->arena, vn);
    c->pos = alloc<u32>(c->arena, vn);
    u32* fill = alloc<u32>(c->arena, (u64)K + 1);
    u8* placed = alloc<u8>(c->arena, vn);
    u32* stack = alloc<u32>(c->arena, (u64)vn + c->pm);
    u32* starts = alloc<u32>(c->arena, n);
    u32* tmp = alloc<u32>(c->arena, n);
    if (!c->layer_first || !c->order || !c->pos || !fill || !placed || !stack || !starts || !tmp) return false;
    for (u32 v = 0; v < vn; ++v) ++c->layer_first[c->layer[v] + 1];
    for (u32 L = 0; L < K; ++L) c->layer_first[L + 1] += c->layer_first[L];
    memcpy(fill, c->layer_first, (size_t)(K + 1) * sizeof(u32));

    // Initial order: DFS down the proper edges from the real nodes taken by (layer, DFS preorder); end dummies
    // are placed right after their node.
    for (u32 v = 0; v < n; ++v) starts[v] = v;
    radix_sort(starts, tmp, n, [c](u32 v) { return ((u64)c->layer[v] << 32) | c->pre[v]; });
    auto place = [&](u32 v, u32* sp) {
        placed[v] = 1;
        c->order[fill[c->layer[v]]++] = v;
        for (u32 j = c->down.first[v + 1]; j-- > c->down.first[v];) {
            const u32 w = c->pe_down[c->down.items[j]];
            if (!placed[w]) stack[(*sp)++] = w;
        }
    };
    for (u32 s = 0; s < n; ++s) {
        u32 sp = 0;
        stack[sp++] = starts[s];
        while (sp) {
            const u32 v = stack[--sp];
            if (placed[v]) continue;
            place(v, &sp);
            if (v < n)
                for (u32 j = c->attached.first[v]; j < c->attached.first[v + 1]; ++j)
                    if (!placed[c->attached.items[j]]) place(c->attached.items[j], &sp);
        }
    }
    for (u32 v = n; v < vn; ++v)        // dummies not reachable from a real node (none expected)
        if (!placed[v]) { placed[v] = 1; c->order[fill[c->layer[v]]++] = v; }
    for (u32 L = 0; L < K; ++L)
        for (u32 i = c->layer_first[L]; i < c->layer_first[L + 1]; ++i) c->pos[c->order[i]] = i - c->layer_first[L];

    // Barycenter sweeps; keep the best order seen.
    u32* best = alloc<u32>(c->arena, vn);
    f32* key = alloc<f32>(c->arena, vn);
    u32* seq = alloc<u32>(c->arena, c->pm);
    u32* tree = alloc<u32>(c->arena, (u64)vn + 1);
    if (!best || !key || !seq || !tree) return false;
    memcpy(best, c->order, (size_t)vn * sizeof(u32));
    u32 best_cross = count_crossings(c, seq, tree);
    const u32 sweeps = c->p.sweeps ? c->p.sweeps : 16;
    u32 stall = 0;
    for (u32 it = 0; it < sweeps && best_cross > 0 && K > 1; ++it) {
        if ((it & 1) == 0) for (u32 L = 1; L < K; ++L) barycenter_layer(c, L, true, key);
        else for (u32 L = K - 1; L-- > 0;) barycenter_layer(c, L, false, key);
        transpose(c);
        const u32 cross = count_crossings(c, seq, tree);
        if (cross < best_cross) {
            best_cross = cross;
            memcpy(best, c->order, (size_t)vn * sizeof(u32));
            stall = 0;
        } else if (++stall >= 4) {
            break;
        }
    }
    memcpy(c->order, best, (size_t)vn * sizeof(u32));
    for (u32 L = 0; L < K; ++L)
        for (u32 i = c->layer_first[L]; i < c->layer_first[L + 1]; ++i) c->pos[c->order[i]] = i - c->layer_first[L];
    c->crossings = best_cross;

    // Neighbor lists sorted by position (medians in Brandes-Köpf, port order).
    for (u32 v = 0; v < vn; ++v) {
        sort_by(c, c->up.items + c->up.first[v], c->up.first[v + 1] - c->up.first[v], [c](u32 e) { return (f32)c->pos[c->pe_up[e]]; });
        sort_by(c, c->down.items + c->down.first[v], c->down.first[v + 1] - c->down.first[v],
                [c](u32 e) { return (f32)c->pos[c->pe_down[e]]; });
    }
    return true;
}

// ---- 5. x coordinates (Brandes-Köpf) -------------------------------------------------------------------

static f32 half_gap(const Ctx* c, u32 v) {
    return is_dummy(c, v) ? c->p.track_gap * 0.5f : c->p.node_gap * 0.5f;
}

static f32 sep(const Ctx* c, u32 a, u32 b) {     // min distance between the centers of neighbors a, b
    return c->vw[a] * 0.5f + half_gap(c, a) + c->vw[b] * 0.5f + half_gap(c, b);
}

namespace {
struct BkScratch {
    u32* root; u32* align; u8* conflict;
    u32* edge_from; u32* edge_to; f32* edge_w;
    u32* indeg; u32* queue; f32* xs;
};
}  // namespace

// One of the four alignments: vertical from the top (`down` false: align with upper neighbors) or from the bottom,
// horizontal from the left or the right (`right`: mirrored positions, x negated at the end).
static bool bk_alignment(Ctx* c, BkScratch* s, bool down, bool right, f32* out_x) {
    const u32 vn = c->vn, K = c->K;
    for (u32 v = 0; v < vn; ++v) { s->root[v] = v; s->align[v] = v; }
    auto vpos = [c, right](u32 v) {
        const u32 L = c->layer[v];
        return right ? layer_len(c, L) - 1 - c->pos[v] : c->pos[v];
    };
    const Csr& adj = down ? c->down : c->up;
    const u32* other = down ? c->pe_down : c->pe_up;
    for (u32 li = 0; li < K; ++li) {
        const u32 L = down ? K - 1 - li : li;
        const u32 len = layer_len(c, L);
        i64 r = -1;
        for (u32 i = 0; i < len; ++i) {
            const u32 v = c->order[c->layer_first[L] + (right ? len - 1 - i : i)];
            const u32 beg = adj.first[v], d = adj.first[v + 1] - beg;
            if (!d) continue;
            const u32 lo = (d - 1) / 2, hi = d / 2;
            for (u32 mi = lo; mi <= hi; ++mi) {
                const u32 e = adj.items[beg + (right ? d - 1 - mi : mi)];
                const u32 w = other[e];
                if (s->align[v] == v && r < (i64)vpos(w) && !s->conflict[e]) {
                    s->align[w] = v;
                    s->align[v] = s->root[v] = s->root[w];
                    r = (i64)vpos(w);
                }
            }
        }
    }

    // Block graph: left neighbor's root -> right neighbor's root, weighted with their separation.
    u32 be = 0;
    for (u32 L = 0; L < K; ++L) {
        const u32 len = layer_len(c, L);
        for (u32 i = 1; i < len; ++i) {
            const u32 a = c->order[c->layer_first[L] + (right ? len - i : i - 1)];
            const u32 b = c->order[c->layer_first[L] + (right ? len - 1 - i : i)];
            s->edge_from[be] = s->root[a];
            s->edge_to[be] = s->root[b];
            s->edge_w[be] = sep(c, a, b);
            ++be;
        }
    }
    Csr out;
    const u64 mark = c->arena->used;
    if (!csr_build(c->arena, &out, vn, be, s->edge_from, nullptr)) return false;
    memset(s->indeg, 0, (size_t)vn * sizeof(u32));
    for (u32 i = 0; i < be; ++i) ++s->indeg[s->edge_to[i]];
    u32 head = 0, tail = 0;
    for (u32 v = 0; v < vn; ++v) {
        s->xs[v] = 0.0f;
        if (s->root[v] == v && !s->indeg[v]) s->queue[tail++] = v;
    }
    // Pass 1: smallest coordinates (longest path in the block graph).
    while (head < tail) {
        const u32 a = s->queue[head++];
        for (u32 j = out.first[a]; j < out.first[a + 1]; ++j) {
            const u32 e = out.items[j];
            const u32 b = s->edge_to[e];
            if (s->xs[b] < s->xs[a] + s->edge_w[e]) s->xs[b] = s->xs[a] + s->edge_w[e];
            if (--s->indeg[b] == 0) s->queue[tail++] = b;
        }
    }
    // Pass 2 (reverse topological order): pull blocks right towards their right neighbors where there is room.
    for (u32 i = tail; i-- > 0;) {
        const u32 a = s->queue[i];
        f32 mn = BIG;
        for (u32 j = out.first[a]; j < out.first[a + 1]; ++j) {
            const u32 e = out.items[j];
            const f32 x = s->xs[s->edge_to[e]] - s->edge_w[e];
            if (x < mn) mn = x;
        }
        if (mn != BIG && mn > s->xs[a]) s->xs[a] = mn;
    }
    c->arena->used = mark;              // the CSR was scratch (arena memory above `mark` is reused)
    for (u32 v = 0; v < vn; ++v) out_x[v] = right ? -s->xs[s->root[v]] : s->xs[s->root[v]];
    return true;
}

static void mark_type1_conflicts(Ctx* c, u8* conflict) {
    // A non-inner segment crossing an inner segment (dummy - dummy) is marked so long edges stay straight.
    for (u32 L = 1; L < c->K; ++L) {
        const u32 len = layer_len(c, L), prev_len = layer_len(c, L - 1);
        const u32* cur = c->order + c->layer_first[L];
        u32 k0 = 0, scan = 0;
        for (u32 i = 0; i < len; ++i) {
            const u32 v = cur[i];
            u32 w = NIL;
            if (is_dummy(c, v))
                for (u32 j = c->up.first[v]; j < c->up.first[v + 1]; ++j)
                    if (is_dummy(c, c->pe_up[c->up.items[j]])) w = c->pe_up[c->up.items[j]];
            if (w == NIL && i + 1 != len) continue;
            const u32 k1 = w != NIL ? c->pos[w] : prev_len;
            for (; scan <= i; ++scan) {
                const u32 node = cur[scan];
                for (u32 j = c->up.first[node]; j < c->up.first[node + 1]; ++j) {
                    const u32 e = c->up.items[j];
                    const u32 u = c->pe_up[e];
                    const u32 up = c->pos[u];
                    if ((up < k0 || up > k1) && !(is_dummy(c, u) && is_dummy(c, node))) conflict[e] = 1;
                }
            }
            k0 = k1;
        }
    }
}

static bool assign_x(Ctx* c) {
    const u32 vn = c->vn;
    BkScratch s = {};
    s.root = alloc<u32>(c->arena, vn);
    s.align = alloc<u32>(c->arena, vn);
    s.conflict = alloc<u8>(c->arena, c->pm);
    s.edge_from = alloc<u32>(c->arena, vn);
    s.edge_to = alloc<u32>(c->arena, vn);
    s.edge_w = alloc<f32>(c->arena, vn);
    s.indeg = alloc<u32>(c->arena, vn);
    s.queue = alloc<u32>(c->arena, vn);
    s.xs = alloc<f32>(c->arena, vn);
    f32* xa[4];
    for (u32 i = 0; i < 4; ++i) xa[i] = alloc<f32>(c->arena, vn);
    c->x = alloc<f32>(c->arena, vn);
    if (!s.root || !s.align || !s.conflict || !s.edge_from || !s.edge_to || !s.edge_w || !s.indeg || !s.queue || !s.xs ||
        !xa[0] || !xa[1] || !xa[2] || !xa[3] || !c->x)
        return false;
    mark_type1_conflicts(c, s.conflict);
    f32 lo[4], hi[4];
    u32 smallest = 0;
    for (u32 i = 0; i < 4; ++i) {
        if (!bk_alignment(c, &s, (i & 2) != 0, (i & 1) != 0, xa[i])) return false;
        lo[i] = BIG; hi[i] = -BIG;
        for (u32 v = 0; v < vn; ++v) {
            if (xa[i][v] - c->vw[v] * 0.5f < lo[i]) lo[i] = xa[i][v] - c->vw[v] * 0.5f;
            if (xa[i][v] + c->vw[v] * 0.5f > hi[i]) hi[i] = xa[i][v] + c->vw[v] * 0.5f;
        }
        if (hi[i] - lo[i] < hi[smallest] - lo[smallest]) smallest = i;
    }
    // Align the left alignments' left edges (the right ones' right edges) with the narrowest one, then take the
    // average of the two median candidates per node. Medians of layouts that all keep the separations keep them too.
    for (u32 i = 0; i < 4; ++i) {
        const f32 shift = (i & 1) ? hi[smallest] - hi[i] : lo[smallest] - lo[i];
        for (u32 v = 0; v < vn; ++v) xa[i][v] += shift;
    }
    for (u32 v = 0; v < vn; ++v) {
        f32 t[4] = { xa[0][v], xa[1][v], xa[2][v], xa[3][v] };
        for (u32 i = 1; i < 4; ++i)
            for (u32 j = i; j > 0 && t[j - 1] > t[j]; --j) { const f32 k = t[j]; t[j] = t[j - 1]; t[j - 1] = k; }
        c->x[v] = (t[1] + t[2]) * 0.5f;
    }
    // Rounding safety: enforce the separations left to right.
    for (u32 L = 0; L < c->K; ++L)
        for (u32 i = c->layer_first[L] + 1; i < c->layer_first[L + 1]; ++i) {
            const u32 a = c->order[i - 1], b = c->order[i];
            const f32 min_x = c->x[a] + sep(c, a, b);
            if (c->x[b] < min_x) c->x[b] = min_x;
        }
    return true;
}

// ---- 6. ports, tracks, y, polylines --------------------------------------------------------------------

namespace {
struct Seg {
    f32 x1, x2;                         // entering / leaving x (x1 == x2: straight, no track)
    u32 chan;                           // channel c lies above layer c (channel K below the last layer)
    u32 track;
};
}  // namespace

static bool route(Ctx* c, Layout* out) {
    const u32 n = c->n, m = c->m, K = c->K;
    f32* port_out = alloc<f32>(c->arena, m);
    f32* port_in = alloc<f32>(c->arena, m);
    f32* key = alloc<f32>(c->arena, m);
    u32* items = alloc<u32>(c->arena, m);
    if (!port_out || !port_in || !key || !items) return false;
    const u32* ch = c->chain;
    // Spread each node's out-edges over its bottom and in-edges over its top, ordered by where they go.
    for (u32 pass = 0; pass < 2; ++pass) {
        const Csr& by = pass == 0 ? c->out_by_src : c->in_by_dst;
        f32* port = pass == 0 ? port_out : port_in;
        for (u32 e = 0; e < m; ++e) {
            const u8 f = c->eflag[e];
            if (f & LE_INVALID) continue;
            const u32 first = c->chain_first[e], cnt = c->chain_count[e];
            u32 toward;
            if (f & LE_SELF) toward = ch[first];
            else if (f & LE_BACK) toward = pass == 0 ? ch[first + cnt - 1] : ch[first];
            else toward = pass == 0 ? ch[first + 1] : ch[first + cnt - 2];
            key[e] = c->x[toward];
        }
        for (u32 v = 0; v < n; ++v) {
            u32 k = 0;
            for (u32 j = by.first[v]; j < by.first[v + 1]; ++j)
                if (!(c->eflag[by.items[j]] & LE_INVALID)) items[k++] = by.items[j];
            sort_by(c, items, k, [key](u32 e) { return key[e]; });
            const f32 w = c->vw[v];
            f32 step = w / (f32)(k + 1);
            if (step > c->p.track_gap * 1.5f) step = c->p.track_gap * 1.5f;
            for (u32 i = 0; i < k; ++i) port[items[i]] = c->x[v] + ((f32)i - (f32)(k - 1) * 0.5f) * step;
        }
    }

    // Channel segments per edge, in path order.
    u32* seg_first = alloc<u32>(c->arena, m);
    u32* seg_count = alloc<u32>(c->arena, m);
    if (!seg_first || !seg_count) return false;
    u32 total = 0;
    for (u32 e = 0; e < m; ++e) {
        const u8 f = c->eflag[e];
        seg_first[e] = total;
        if (f & LE_INVALID) continue;
        const u32 cnt = c->chain_count[e];
        seg_count[e] = (f & LE_SELF) ? 2 : (f & LE_BACK) ? cnt + 1 : cnt - 1;
        total += seg_count[e];
    }
    Seg* segs = alloc<Seg>(c->arena, total);
    if (!segs) return false;
    for (u32 e = 0; e < m; ++e) {
        const u8 f = c->eflag[e];
        if (f & LE_INVALID) continue;
        Seg* s = segs + seg_first[e];
        const u32 first = c->chain_first[e], cnt = c->chain_count[e];
        const u32 u = c->in[e].from, v = c->in[e].to;
        if (f & LE_SELF) {
            const u32 d = ch[first];
            s[0] = { port_out[e], c->x[d], c->layer[u] + 1, 0 };
            s[1] = { c->x[d], port_in[e], c->layer[u], 0 };
        } else if (f & LE_BACK) {
            // Down out of u into the channel below it, over to the lane, up the lane, over to v's top port.
            const u32 lu = c->layer[u];
            s[0] = { port_out[e], c->x[ch[first + cnt - 1]], lu + 1, 0 };
            for (u32 i = cnt - 1; i > 0; --i)
                s[cnt - i] = { c->x[ch[first + i]], c->x[ch[first + i - 1]], c->layer[ch[first + i]], 0 };
            s[cnt] = { c->x[ch[first]], port_in[e], c->layer[v], 0 };
        } else {
            for (u32 i = 0; i + 1 < cnt; ++i) {
                const u32 a = ch[first + i], b = ch[first + i + 1];
                s[i] = { a == u ? port_out[e] : c->x[a], b == v ? port_in[e] : c->x[b], c->layer[b], 0 };
            }
        }
    }

    // Tracks: per channel, pack the horizontal runs (sorted by left end) first-fit into rows.
    u32* chan_key = alloc<u32>(c->arena, total);
    u32* ntracks = alloc<u32>(c->arena, (u64)K + 1);
    f32* track_end = alloc<f32>(c->arena, total);
    if (!chan_key || !ntracks || !track_end) return false;
    u32 runs = 0;
    for (u32 i = 0; i < total; ++i)
        if (segs[i].x1 != segs[i].x2) chan_key[runs++] = i;
    {
        KeyIdx* buf = alloc<KeyIdx>(c->arena, runs);
        KeyIdx* tmp = alloc<KeyIdx>(c->arena, runs);
        if (!buf || !tmp) return false;
        for (u32 i = 0; i < runs; ++i) {
            const Seg& s = segs[chan_key[i]];
            buf[i] = { f32_key(s.x1 < s.x2 ? s.x1 : s.x2), chan_key[i] };
        }
        radix_sort(buf, tmp, runs, [](const KeyIdx& k) { return k.key; });
        for (u32 i = 0; i < runs; ++i) tmp[i] = { segs[buf[i].idx].chan, buf[i].idx };
        radix_sort(tmp, buf, runs, [](const KeyIdx& k) { return k.key; });     // stable: by channel, then left end
        for (u32 i = 0; i < runs;) {
            const u32 chan = tmp[i].key;
            u32 nt = 0;
            for (; i < runs && tmp[i].key == chan; ++i) {
                Seg& s = segs[tmp[i].idx];
                const f32 l = s.x1 < s.x2 ? s.x1 : s.x2, r = s.x1 < s.x2 ? s.x2 : s.x1;
                u32 t = 0;
                while (t < nt && track_end[t] + c->p.track_gap > l) ++t;
                if (t == nt) ++nt;
                track_end[t] = r;
                s.track = t;
            }
            ntracks[chan] = nt;
        }
    }

    // y: channels and layers top to bottom; channel heights follow their track counts.
    f32* layer_top = alloc<f32>(c->arena, K);
    f32* layer_h = alloc<f32>(c->arena, K);
    f32* chan_top = alloc<f32>(c->arena, (u64)K + 1);
    f32* chan_h = alloc<f32>(c->arena, (u64)K + 1);
    if (!layer_top || !layer_h || !chan_top || !chan_h) return false;
    for (u32 v = 0; v < n; ++v)
        if (c->size[v].h > layer_h[c->layer[v]]) layer_h[c->layer[v]] = c->size[v].h;
    f32 y = c->p.margin;
    for (u32 k = 0; k <= K; ++k) {
        const u32 nt = ntracks[k];
        f32 h = nt ? (f32)(nt + 1) * c->p.track_gap : 0.0f;
        if (k > 0 && k < K && h < c->p.layer_gap) h = c->p.layer_gap;
        chan_top[k] = y;
        chan_h[k] = h;
        y += h;
        if (k < K) { layer_top[k] = y; y += layer_h[k]; }
    }
    out->height = y + c->p.margin;
    auto track_y = [&](const Seg& s) {
        return chan_top[s.chan] + chan_h[s.chan] * (f32)(s.track + 1) / (f32)(ntracks[s.chan] + 1);
    };

    // x: shift so the leftmost thing (node, lane or port) starts at the margin.
    f32 min_x = BIG, max_x = -BIG;
    for (u32 v = 0; v < c->vn; ++v) {
        if (c->x[v] - c->vw[v] * 0.5f < min_x) min_x = c->x[v] - c->vw[v] * 0.5f;
        if (c->x[v] + c->vw[v] * 0.5f > max_x) max_x = c->x[v] + c->vw[v] * 0.5f;
    }
    if (!c->vn) min_x = max_x = 0.0f;
    const f32 dx = c->p.margin - min_x;
    out->width = max_x - min_x + 2.0f * c->p.margin;

    for (u32 v = 0; v < n; ++v)
        out->nodes[v] = { c->x[v] + dx - c->size[v].w * 0.5f, layer_top[c->layer[v]], c->size[v].w, c->size[v].h };

    // Polylines: start on the source's bottom, a turn pair per run with a track, end on the target's top.
    u32 np = 0;
    for (u32 e = 0; e < m; ++e) {
        LayoutEdge& le = out->edges[e];
        le.from = c->in[e].from;
        le.to = c->in[e].to;
        le.flags = c->eflag[e];
        le.first_point = np;
        if (c->eflag[e] & LE_INVALID) continue;
        const LayoutRect& src = out->nodes[le.from];
        const LayoutRect& dst = out->nodes[le.to];
        out->points[np++] = { port_out[e] + dx, src.y + src.h };
        for (u32 i = 0; i < seg_count[e]; ++i) {
            const Seg& s = segs[seg_first[e] + i];
            if (s.x1 == s.x2) continue;
            const f32 ty = track_y(s);
            out->points[np++] = { s.x1 + dx, ty };
            out->points[np++] = { s.x2 + dx, ty };
        }
        out->points[np++] = { port_in[e] + dx, dst.y };
        le.point_count = np - le.first_point;
    }
    out->point_count = np;
    return true;
}

// ---- driver ----------------------------------------------------------------------------------------------

bool layout_graph(Layout* out, Arena* arena, const LayoutSize* sizes, u32 node_count, const LayoutInEdge* edges,
                  u32 edge_count, u32 root, const LayoutParams* params) {
    *out = {};
    Ctx c = {};
    c.arena = arena;
    c.p = params ? *params : layout_default_params();
    c.n = node_count;
    c.m = edge_count;
    if (c.p.horizontal) {
        LayoutSize* tsz = alloc<LayoutSize>(arena, node_count);
        if (!tsz) return false;
        for (u32 i = 0; i < node_count; ++i) tsz[i] = { sizes[i].h, sizes[i].w };
        c.size = tsz;
    } else {
        c.size = sizes;
    }
    c.in = edges;
    c.eflag = alloc<u8>(arena, edge_count);
    out->nodes = alloc<LayoutRect>(arena, node_count);
    out->edges = alloc<LayoutEdge>(arena, edge_count);
    if (!c.eflag || !out->nodes || !out->edges) return false;
    out->node_count = node_count;
    out->edge_count = edge_count;

    u32* src = alloc<u32>(arena, edge_count);
    u32* dst = alloc<u32>(arena, edge_count);
    u32* ids = alloc<u32>(arena, edge_count);
    if (!src || !dst || !ids) return false;
    u32 valid = 0;
    for (u32 e = 0; e < edge_count; ++e) {
        if (edges[e].from >= node_count || edges[e].to >= node_count) { c.eflag[e] = LE_INVALID; continue; }
        src[valid] = edges[e].from;
        dst[valid] = edges[e].to;
        ids[valid] = e;
        ++valid;
    }
    if (!csr_build(arena, &c.out_by_src, node_count, valid, src, ids)) return false;
    if (!csr_build(arena, &c.in_by_dst, node_count, valid, dst, ids)) return false;

    if (!remove_cycles(&c, root)) return false;
    if (!assign_layers(&c, root)) return false;
    if (!build_virtual(&c)) return false;
    if (!order_nodes(&c)) return false;
    if (!assign_x(&c)) return false;

    // Points: start + end + 2 per channel run (at most chain length + 1 runs per edge).
    u64 max_points = 0;
    for (u32 e = 0; e < edge_count; ++e)
        if (!(c.eflag[e] & LE_INVALID)) max_points += 2 + 2 * ((u64)c.chain_count[e] + 1);
    out->points = alloc<LayoutPoint>(arena, max_points);
    out->node_layer = alloc<u32>(arena, node_count);
    if (!out->points || !out->node_layer) return false;
    if (!route(&c, out)) return false;
    if (c.p.horizontal) {
        const f32 w = out->width;
        out->width = out->height;
        out->height = w;
        for (u32 v = 0; v < node_count; ++v) {
            const LayoutRect r = out->nodes[v];
            out->nodes[v] = { r.y, r.x, r.h, r.w };
        }
        for (u32 i = 0; i < out->point_count; ++i) {
            const LayoutPoint pt = out->points[i];
            out->points[i] = { pt.y, pt.x };
        }
        out->horizontal = true;
    }
    memcpy(out->node_layer, c.layer, (size_t)node_count * sizeof(u32));
    out->layer_count = c.K;
    out->dummy_count = c.vn - c.n;
    out->crossings = c.crossings;
    return true;
}
