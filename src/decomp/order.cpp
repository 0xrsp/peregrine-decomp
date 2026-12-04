// Block order for the structurer (DESIGN.md §6.6 "Structuring"). The structurer turns contiguous ranges of this order
// into if / else, loop, switch and try statements and falls back to gotos; address order puts join blocks, shared
// tails and cold paths wherever the compiler laid them out, so it is reordered into a loop-aware topological order.
#include "decomp/order.h"
#include <stdlib.h>
#include <string.h>

namespace {
struct OrdLoop {
    u32 head;
    u32 first, count;               // OrdState.members[first, first + count): the body (header included)
    u32 parent;                     // enclosing loop, NONE
    u32 rem;                        // body blocks not placed yet
};

struct OrdState {
    const PirFunc* f;
    const u8* live;
    Vec<u8> in_set, retreat, mark;
    Vec<u32> indeg, loop_of, pos, members, ready, stack;
    Vec<OrdLoop> loops;
};
}  // namespace

template <class T> static bool ord_fill(Vec<T>* v, u32 n, u8 byte) {
    if (!vec_reserve(v, n + 1)) return false;
    v->count = n;
    memset(v->data, byte, (size_t)n * sizeof(T));
    return true;
}

static bool ord_edge(const OrdState* S, u32 p, u32 s) {
    const PirBlock& P = S->f->blocks.data[p];
    for (u32 k = 0; k < P.nsucc; ++k)
        if (S->f->succs.data[P.succ + k] == s && S->live[P.succ + k]) return true;
    return false;
}

static bool ord_retreating(const OrdState* S, u32 p, u32 s) {
    const PirBlock& P = S->f->blocks.data[p];
    for (u32 k = 0; k < P.nsucc; ++k)
        if (S->f->succs.data[P.succ + k] == s && S->live[P.succ + k] && S->retreat.data[P.succ + k]) return true;
    return false;
}

// Retreating edges: those to a block on the DFS stack (back edges of loops, or the cycle edges of irreducible regions).
static void ord_dfs(OrdState* S, u32 entry) {
    const PirFunc* f = S->f;
    Vec<u8> state = {};
    if (!ord_fill(&state, f->blocks.count, 0)) return;
    S->stack.count = 0;
    vec_push(&S->stack, entry);
    vec_push(&S->stack, 0u);
    state.data[entry] = 1;
    while (S->stack.count) {
        const u32 b = S->stack.data[S->stack.count - 2];
        u32& k = S->stack.data[S->stack.count - 1];
        const PirBlock& B = f->blocks.data[b];
        if (k >= B.nsucc) {
            state.data[b] = 2;
            S->stack.count -= 2;
            continue;
        }
        const u32 slot = B.succ + k++;
        const u32 s = f->succs.data[slot];
        if (!S->live[slot] || !S->in_set.data[s]) continue;
        if (state.data[s] == 1) S->retreat.data[slot] = 1;
        else if (state.data[s] == 0) {
            state.data[s] = 1;
            vec_push(&S->stack, s);
            vec_push(&S->stack, 0u);
        }
    }
    vec_free(&state);
}

// Natural loops: one per header that dominates the source of a retreating edge into it.
static void ord_loops(OrdState* S, const Vec<u32>* order) {
    const PirFunc* f = S->f;
    if (!ord_fill(&S->mark, f->blocks.count, 0)) return;
    for (u32 i = 0; i < order->count; ++i) {
        const u32 h = order->data[i];
        const PirBlock& H = f->blocks.data[h];
        bool any = false;
        for (u32 k = 0; k < H.npred && !any; ++k) {
            const u32 p = f->preds.data[H.pred + k];
            any = S->in_set.data[p] && ord_retreating(S, p, h) && pir_dominates(f, h, p);
        }
        if (!any) continue;
        OrdLoop L = {};
        L.head = h;
        L.first = S->members.count;
        L.parent = NONE;
        vec_push(&S->members, h);
        S->mark.data[h] = 1;
        S->stack.count = 0;
        for (u32 k = 0; k < H.npred; ++k) {
            const u32 p = f->preds.data[H.pred + k];
            if (!S->in_set.data[p] || S->mark.data[p] || !ord_retreating(S, p, h) || !pir_dominates(f, h, p)) continue;
            S->mark.data[p] = 1;
            vec_push(&S->members, p);
            vec_push(&S->stack, p);
        }
        while (S->stack.count) {
            const u32 x = S->stack.data[--S->stack.count];
            const PirBlock& X = f->blocks.data[x];
            for (u32 k = 0; k < X.npred; ++k) {
                const u32 p = f->preds.data[X.pred + k];
                if (!S->in_set.data[p] || S->mark.data[p] || !pir_dominates(f, h, p) || !ord_edge(S, p, x)) continue;
                S->mark.data[p] = 1;
                vec_push(&S->members, p);
                vec_push(&S->stack, p);
            }
        }
        L.count = S->members.count - L.first;
        L.rem = L.count;
        for (u32 m = L.first; m < S->members.count; ++m) S->mark.data[S->members.data[m]] = 0;
        vec_push(&S->loops, L);
    }
    // innermost loop per block: larger loops first, smaller ones (nested) overwrite
    const u32 nl = S->loops.count;
    Vec<u32> by_size = {};
    for (u32 l = 0; l < nl; ++l) vec_push(&by_size, l);
    for (u32 a = 1; a < nl; ++a)                    // insertion sort: loops are few
        for (u32 b = a; b > 0 && S->loops.data[by_size.data[b - 1]].count < S->loops.data[by_size.data[b]].count; --b) {
            const u32 t = by_size.data[b];
            by_size.data[b] = by_size.data[b - 1];
            by_size.data[b - 1] = t;
        }
    for (u32 i = 0; i < nl; ++i) {
        OrdLoop& L = S->loops.data[by_size.data[i]];
        L.parent = S->loop_of.data[L.head];
        for (u32 m = L.first; m < L.first + L.count; ++m) S->loop_of.data[S->members.data[m]] = by_size.data[i];
    }
    vec_free(&by_size);
}

// Loop l is `cur` or nested in it.
static bool ord_within(const OrdState* S, u32 l, u32 cur) {
    if (cur == NONE) return true;
    for (; l != NONE; l = S->loops.data[l].parent)
        if (l == cur) return true;
    return false;
}

static u32 ord_popcount(u32 x) {
    u32 n = 0;
    for (; x; x &= x - 1) ++n;
    return n;
}

// r tests the same value as one of its predecessors (the next node of a compare tree / condition chain).
static bool ord_same_test(const OrdState* S, const u32* key, u32 r) {
    if (!key || key[r] == NONE) return false;
    const PirBlock& R = S->f->blocks.data[r];
    for (u32 k = 0; k < R.npred; ++k) {
        const u32 p = S->f->preds.data[R.pred + k];
        if (S->in_set.data[p] && key[p] == key[r] && ord_edge(S, p, r)) return true;
    }
    return false;
}

// Block b has no live outgoing edges (return / noreturn / trap).
static bool ord_is_returning(const OrdState* S, u32 b) {
    const PirBlock& B = S->f->blocks.data[b];
    for (u32 k = 0; k < B.nsucc; ++k) {
        const u32 slot = B.succ + k;
        if (S->live[slot] && S->in_set.data[S->f->succs.data[slot]]) return false;
    }
    return true;
}

// The order itself (S filled in): see dc_structure_order.
static void ord_emit(OrdState* S, const u32* group, const u32* key, const Vec<u32>* order, Vec<u32>* out) {
    const PirFunc* f = S->f;
    const u8* live = S->live;
    for (u32 i = 0; i < order->count; ++i) S->in_set.data[order->data[i]] = 1;
    const u32 entry = order->data[0];
    ord_dfs(S, entry);
    ord_loops(S, order);
    for (u32 i = 0; i < order->count; ++i) {
        const PirBlock& B = f->blocks.data[order->data[i]];
        for (u32 k = 0; k < B.nsucc; ++k) {
            const u32 slot = B.succ + k, s = f->succs.data[slot];
            if (live[slot] && S->in_set.data[s] && !S->retreat.data[slot]) ++S->indeg.data[s];
        }
    }
    vec_push(&S->ready, entry);
    u32 cur = NONE, last = NONE, prefer = NONE, scan = 0;
    while (out->count < order->count) {
        // the best block that may come next: ready, and in the open loop (or the header of a loop directly inside it)
        u32 best = NONE, bi = NONE;
        i64 bidom = -2;
        u32 bgrp = 0, bhand = 0;
        bool btest = false;
        auto better = [&](u32 r) {
            const u32 id = f->blocks.data[r].idom;
            const i64 ip = id == NONE || S->pos.data[id] == NONE ? -1 : (i64)S->pos.data[id];
            const u32 g = group && last != NONE ? ord_popcount(group[r] & group[last]) : 0;
            // handler group (bits 16..31) immediately follows its TryReg group once no ready block stays inside a try
            const u32 h = (group && last != NONE && g == 0 && !(group[r] & 0xFFFFu))
                              ? ord_popcount((group[r] >> 16) & (group[last] & 0xFFFFu))
                              : 0;
            const bool test = ord_same_test(S, key, r);
            if (best == NONE || test > btest ||
                (test == btest &&
                 (g > bgrp || (g == bgrp && (h > bhand || (h == bhand && (ip > bidom || (ip == bidom && r < best)))))))) {
                best = r;
                bidom = ip;
                bgrp = g;
                bhand = h;
                btest = test;
                return true;
            }
            return false;
        };
        for (u32 i = 0; i < S->ready.count; ++i) {
            const u32 r = S->ready.data[i];
            const u32 l = S->loop_of.data[r];
            if (l == cur || (l != NONE && S->loops.data[l].head == r && S->loops.data[l].parent == cur)) {
                if (r == prefer) { best = r; bi = i; break; }
                if (better(r)) bi = i;
            }
        }
        // irreducible remains: any ready block inside the open loop, else break a cycle at the lowest index
        if (best == NONE)
            for (u32 i = 0; i < S->ready.count; ++i)
                if (ord_within(S, S->loop_of.data[S->ready.data[i]], cur) && better(S->ready.data[i])) bi = i;
        if (best == NONE && cur != NONE) {
            const OrdLoop& L = S->loops.data[cur];
            for (u32 m = L.first; m < L.first + L.count; ++m) {
                const u32 b = S->members.data[m];
                if (S->pos.data[b] == NONE && (best == NONE || b < best)) best = b;
            }
        }
        while (best == NONE && S->pos.data[order->data[scan]] != NONE) ++scan;      // (out->count < order->count)
        if (best == NONE) best = order->data[scan];
        if (bi != NONE) S->ready.data[bi] = S->ready.data[--S->ready.count];
        else
            for (u32 i = 0; i < S->ready.count; ++i)
                if (S->ready.data[i] == best) { S->ready.data[i] = S->ready.data[--S->ready.count]; break; }
        S->pos.data[best] = out->count;
        vec_push(out, best);
        last = best;
        cur = S->loop_of.data[best];
        for (u32 l = S->loop_of.data[best]; l != NONE; l = S->loops.data[l].parent) --S->loops.data[l].rem;
        // a loop just closed: prefer placing the most-frequent non-returning exit right after the loop latch
        // (so multi-exit continuations get `break;` instead of `goto`), falling back to the latch's own exit (do-while)
        prefer = NONE;
        const u32 closed = cur;
        while (cur != NONE && S->loops.data[cur].rem == 0) cur = S->loops.data[cur].parent;
        if (closed != cur) {
            u32 latch_exit = NONE;
            const PirBlock& LB = f->blocks.data[best];
            for (u32 k = 0; k < LB.nsucc; ++k) {
                const u32 slot = LB.succ + k, s = f->succs.data[slot];
                if (live[slot] && S->in_set.data[s] && !S->retreat.data[slot] && !ord_within(S, S->loop_of.data[s], closed))
                    latch_exit = s;
            }
            const OrdLoop& CL = S->loops.data[closed];
            u32 exits[32], cnt[32], nex = 0;
            for (u32 m = CL.first; m < CL.first + CL.count; ++m) {
                const PirBlock& MB = f->blocks.data[S->members.data[m]];
                for (u32 k = 0; k < MB.nsucc; ++k) {
                    const u32 slot = MB.succ + k, s = f->succs.data[slot];
                    if (!live[slot] || !S->in_set.data[s] || S->retreat.data[slot] || S->pos.data[s] != NONE ||
                        ord_within(S, S->loop_of.data[s], closed))
                        continue;
                    u32 idx = 0;
                    while (idx < nex && exits[idx] != s) ++idx;
                    if (idx < nex) ++cnt[idx];
                    else if (nex < ARRAY_COUNT(exits)) { exits[nex] = s; cnt[nex++] = 1; }
                }
            }
            u32 best_ex = NONE, best_cnt = 0;
            bool best_nonret = false;
            for (u32 i = 0; i < nex; ++i) {
                const u32 s = exits[i];
                const bool nonret = !ord_is_returning(S, s);
                const bool better_ex =
                    best_ex == NONE ||
                    (nonret != best_nonret ? nonret :
                     (cnt[i] != best_cnt ? cnt[i] > best_cnt :
                      ((s == latch_exit) != (best_ex == latch_exit) ? s == latch_exit : s < best_ex)));
                if (better_ex) {
                    best_ex = s;
                    best_cnt = cnt[i];
                    best_nonret = nonret;
                }
            }
            prefer = best_ex != NONE ? best_ex : latch_exit;
        }
        const PirBlock& B = f->blocks.data[best];
        for (u32 k = 0; k < B.nsucc; ++k) {
            const u32 slot = B.succ + k, s = f->succs.data[slot];
            if (!live[slot] || !S->in_set.data[s] || S->retreat.data[slot] || S->pos.data[s] != NONE) continue;
            if (S->indeg.data[s] && --S->indeg.data[s] == 0) vec_push(&S->ready, s);
        }
    }
}

void dc_structure_order(const PirFunc* f, const u8* live, const u32* group, const u32* key, Vec<u32>* order) {
    if (order->count < 3) return;
    const u32 nb = f->blocks.count;
    OrdState S = {};
    S.f = f;
    S.live = live;
    Vec<u32> out = {};
    // (out of memory: the address order stays)
    if (ord_fill(&S.in_set, nb, 0) && ord_fill(&S.retreat, f->succs.count, 0) && ord_fill(&S.indeg, nb, 0) &&
        ord_fill(&S.loop_of, nb, 0xFF) && ord_fill(&S.pos, nb, 0xFF) && vec_reserve(&out, order->count)) {
        ord_emit(&S, group, key, order, &out);
        if (out.count == order->count) memcpy(order->data, out.data, (size_t)out.count * sizeof(u32));
    }
    vec_free(&out);
    vec_free(&S.in_set); vec_free(&S.retreat); vec_free(&S.mark); vec_free(&S.indeg); vec_free(&S.loop_of);
    vec_free(&S.pos); vec_free(&S.members); vec_free(&S.ready); vec_free(&S.stack); vec_free(&S.loops);
}
