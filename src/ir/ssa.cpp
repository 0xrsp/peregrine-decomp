// SSA construction (DESIGN.md §6.6 step 2): predecessors, reverse post order, dominators (Cooper / Harvey / Kennedy,
// "A Simple, Fast Dominance Algorithm"), dominance frontiers, semi-pruned phi placement (Cytron et al. with Briggs'
// "global names") and renaming over the dominator tree. Registers, stack slots, flags and memory are all locations.
#include "ir/pir.h"
#include "core/sort.h"
#include <stdlib.h>
#include <string.h>

void pir_build_cfg_info(PirFunc* f) {
    const u32 nb = f->blocks.count;
    PirBlock* B = f->blocks.data;
    // predecessors (CSR)
    for (u32 b = 0; b < nb; ++b) { B[b].npred = 0; B[b].idom = NONE; B[b].rpo = NONE; }
    for (u32 b = 0; b < nb; ++b)
        for (u32 i = 0; i < B[b].nsucc; ++i) {
            const u32 s = f->succs.data[B[b].succ + i];
            if (s < nb) ++B[s].npred;
        }
    u32 at = 0;
    for (u32 b = 0; b < nb; ++b) { B[b].pred = at; at += B[b].npred; B[b].npred = 0; }
    f->preds.count = 0;
    vec_reserve(&f->preds, at + 1);
    f->preds.count = at;
    for (u32 b = 0; b < nb; ++b)
        for (u32 i = 0; i < B[b].nsucc; ++i) {
            const u32 s = f->succs.data[B[b].succ + i];
            if (s < nb) f->preds.data[B[s].pred + B[s].npred++] = b;
        }
    // reverse post order (iterative DFS)
    f->rpo.count = 0;
    if (!nb) return;
    u32* stack = (u32*)malloc(sizeof(u32) * 2 * (nb + 1));
    u8* seen = (u8*)calloc(nb, 1);
    u32* post = (u32*)malloc(sizeof(u32) * nb);
    if (!stack || !seen || !post) { free(stack); free(seen); free(post); return; }
    u32 sp = 0, np = 0;
    stack[sp++] = f->entry;
    stack[sp++] = 0;
    seen[f->entry] = 1;
    while (sp) {
        const u32 b = stack[sp - 2];
        u32& i = stack[sp - 1];
        if (i < B[b].nsucc) {
            const u32 s = f->succs.data[B[b].succ + i++];
            if (s < nb && !seen[s]) { seen[s] = 1; stack[sp++] = s; stack[sp++] = 0; }
        } else {
            post[np++] = b;
            sp -= 2;
        }
    }
    vec_reserve(&f->rpo, np);
    for (u32 i = 0; i < np; ++i) {
        f->rpo.data[i] = post[np - 1 - i];
        B[post[np - 1 - i]].rpo = i;
    }
    f->rpo.count = np;
    // dominators
    B[f->entry].idom = f->entry;
    bool changed = true;
    while (changed) {
        changed = false;
        for (u32 i = 1; i < np; ++i) {
            const u32 b = f->rpo.data[i];
            u32 nd = NONE;
            for (u32 k = 0; k < B[b].npred; ++k) {
                const u32 p = f->preds.data[B[b].pred + k];
                if (B[p].rpo == NONE || B[p].idom == NONE) continue;
                if (nd == NONE) { nd = p; continue; }
                u32 x = p, y = nd;
                while (x != y) {
                    while (B[x].rpo > B[y].rpo) x = B[x].idom;
                    while (B[y].rpo > B[x].rpo) y = B[y].idom;
                }
                nd = x;
            }
            if (nd != B[b].idom) { B[b].idom = nd; changed = true; }
        }
    }
    // dominator tree numbering: children via a counting pass
    u32* nchild = (u32*)calloc(nb + 1, sizeof(u32));
    u32* child = (u32*)malloc(sizeof(u32) * (nb + 1));
    if (nchild && child) {
        for (u32 i = 1; i < np; ++i) ++nchild[B[f->rpo.data[i]].idom + 1];
        for (u32 b = 0; b < nb; ++b) nchild[b + 1] += nchild[b];
        u32* fill = post;               // reuse as cursor
        for (u32 b = 0; b < nb; ++b) fill[b] = nchild[b];
        for (u32 i = 1; i < np; ++i) {
            const u32 b = f->rpo.data[i];
            child[fill[B[b].idom]++] = b;
        }
        u32 counter = 0;
        sp = 0;
        stack[sp++] = f->entry;
        stack[sp++] = 0;
        B[f->entry].dom_pre = counter++;
        while (sp) {
            const u32 b = stack[sp - 2];
            u32& i = stack[sp - 1];
            if (nchild[b] + i < nchild[b + 1]) {
                const u32 c = child[nchild[b] + i++];
                B[c].dom_pre = counter++;
                stack[sp++] = c;
                stack[sp++] = 0;
            } else {
                B[b].dom_post = counter++;
                sp -= 2;
            }
        }
    }
    B[f->entry].idom = NONE;
    for (u32 b = 0; b < nb; ++b)
        if (B[b].rpo == NONE) B[b].flags |= PB_UNREACHABLE;
    free(nchild);
    free(child);
    free(stack);
    free(seen);
    free(post);
}

bool pir_dominates(const PirFunc* f, u32 a, u32 b) {
    const PirBlock& A = f->blocks.data[a];
    const PirBlock& Bk = f->blocks.data[b];
    if (A.rpo == NONE || Bk.rpo == NONE) return false;
    return A.dom_pre <= Bk.dom_pre && Bk.dom_post <= A.dom_post;
}

namespace {
struct Pair {
    u32 a, b;
};
}  // namespace

// An entry block that is also a jump target (a loop at the very first instruction: a wasm `loop` opening the body, x86
// tail recursion turned into a jump to the start) has an implicit edge from the caller that SSA can't see: without a
// block in front of it, the loop header gets no phis and the values the loop carries back look dead.
static void split_entry(PirFunc* f) {
    if (f->entry >= f->blocks.count) return;
    bool pred = false;
    for (u32 b = 0; b < f->blocks.count && !pred; ++b)
        for (u32 i = 0; i < f->blocks.data[b].nsucc; ++i)
            pred |= f->succs.data[f->blocks.data[b].succ + i] == f->entry;
    if (!pred) return;
    const Rva start = f->blocks.data[f->entry].start;
    PirBlock* nb = vec_push(&f->blocks);
    if (!nb) return;
    const u32 n = f->blocks.count - 1;
    nb->start = RVA_NONE;
    nb->flags = PB_SYNTH;
    nb->succ = f->succs.count;
    nb->nsucc = 1;
    vec_push(&f->succs, f->entry);
    const u32 op = pir_op(f, P_BRANCH, 0, NONE, nullptr, 0);
    f->ops.data[op].block = n;
    f->ops.data[op].addr = start;
    f->blocks.data[n].first = f->order.count;
    f->blocks.data[n].count = 1;
    vec_push(&f->order, op);
    f->entry = n;
}

bool pir_build_ssa(PirFunc* f) {
    split_entry(f);
    pir_build_cfg_info(f);
    const u32 nb = f->blocks.count;
    const u32 nl = f->locs.count;
    PirBlock* B = f->blocks.data;
    if (!nb) return true;

    // Unreachable blocks are dropped.
    for (u32 b = 0; b < nb; ++b)
        if (B[b].rpo == NONE)
            for (u32 i = 0; i < B[b].count; ++i) f->ops.data[f->order.data[B[b].first + i]].flags |= OPF_DEAD;

    // Dominance frontiers as (block, frontier block) pairs sorted by block.
    Vec<Pair> df = {};
    for (u32 b = 0; b < nb; ++b) {
        if (B[b].rpo == NONE || B[b].npred < 2) continue;
        for (u32 k = 0; k < B[b].npred; ++k) {
            u32 r = f->preds.data[B[b].pred + k];
            if (B[r].rpo == NONE) continue;
            const u32 stop = B[b].idom;
            u32 guard = 0;
            while (r != stop && r != NONE && guard++ < nb) {
                vec_push(&df, Pair{ r, b });
                r = B[r].idom;
            }
        }
    }
    Pair* tmp = (Pair*)malloc(sizeof(Pair) * (df.count + 1));
    radix_sort(df.data, tmp, df.count, [](const Pair& p) { return p.a; });
    free(tmp);
    u32* df_first = (u32*)calloc(nb + 1, sizeof(u32));
    for (u32 i = 0; i < df.count; ++i) ++df_first[df.data[i].a + 1];
    for (u32 b = 0; b < nb; ++b) df_first[b + 1] += df_first[b];

    // Global names and definition sites.
    u8* global = (u8*)calloc(nl + 1, 1);
    u32* stamp = (u32*)malloc(sizeof(u32) * (nl + 1));
    Vec<Pair> defs = {};
    for (u32 l = 0; l < nl; ++l) stamp[l] = NONE;
    for (u32 b = 0; b < nb; ++b) {
        if (B[b].rpo == NONE) continue;
        for (u32 i = 0; i < B[b].count; ++i) {
            const PirOp* op = &f->ops.data[f->order.data[B[b].first + i]];
            const u32* s = pir_srcs(f, op);
            for (u32 k = 0; k < op->nsrc; ++k) {
                if (s[k] == NONE) continue;
                const PirVal& v = f->vals.data[s[k]];
                if (v.kind == V_LOC && stamp[v.loc] != b) global[v.loc] = 1;
            }
            if (op->dst != NONE && f->vals.data[op->dst].kind == V_LOC) {
                const u32 l = f->vals.data[op->dst].loc;
                if (stamp[l] != b) vec_push(&defs, Pair{ l, b });
                stamp[l] = b;
            }
        }
    }
    tmp = (Pair*)malloc(sizeof(Pair) * (defs.count + 1));
    radix_sort(defs.data, tmp, defs.count, [](const Pair& p) { return p.a; });
    free(tmp);

    // Phi placement.
    Vec<Pair> phis = {};           // (block, loc)
    u32* has_phi = (u32*)malloc(sizeof(u32) * nb);
    u32* in_work = (u32*)malloc(sizeof(u32) * nb);
    u32* work = (u32*)malloc(sizeof(u32) * (nb + 1));
    for (u32 b = 0; b < nb; ++b) has_phi[b] = in_work[b] = NONE;
    for (u32 i = 0; i < defs.count;) {
        const u32 l = defs.data[i].a;
        u32 j = i;
        while (j < defs.count && defs.data[j].a == l) ++j;
        if (global[l]) {
            u32 nw = 0;
            for (u32 k = i; k < j; ++k) { work[nw++] = defs.data[k].b; in_work[defs.data[k].b] = l; }
            while (nw) {
                const u32 x = work[--nw];
                for (u32 d = df_first[x]; d < df_first[x + 1]; ++d) {
                    const u32 y = df.data[d].b;
                    if (has_phi[y] == l) continue;
                    has_phi[y] = l;
                    vec_push(&phis, Pair{ y, l });
                    if (in_work[y] != l) { in_work[y] = l; work[nw++] = y; }
                }
            }
        }
        i = j;
    }
    // Insert the phi ops at block starts (rebuild the order array).
    u32* nphi = (u32*)calloc(nb + 1, sizeof(u32));
    for (u32 i = 0; i < phis.count; ++i) ++nphi[phis.data[i].a];
    const u32 base_ops = f->ops.count;
    u32 srcbuf[256];
    for (u32 i = 0; i < phis.count; ++i) {
        const u32 b = phis.data[i].a, l = phis.data[i].b;
        const u32 lv = f->locs.data[l].val;
        const u32 np = B[b].npred < 256 ? B[b].npred : 255;
        for (u32 k = 0; k < np; ++k) srcbuf[k] = lv;
        const u32 op = pir_op(f, P_PHI, f->vals.data[lv].size, lv, srcbuf, np);
        f->ops.data[op].block = b;
        f->ops.data[op].addr = B[b].start;
    }
    if (phis.count) {
        Vec<u32> order = {};
        vec_reserve(&order, f->order.count + phis.count);
        u32* cursor = (u32*)malloc(sizeof(u32) * (nb + 1));
        u32 at = base_ops;
        // phis were appended in `phis` order; collect per block
        u32* first_phi = (u32*)malloc(sizeof(u32) * (nb + 1));
        u32 sum = 0;
        for (u32 b = 0; b < nb; ++b) { first_phi[b] = sum; sum += nphi[b]; cursor[b] = first_phi[b]; }
        u32* byblock = (u32*)malloc(sizeof(u32) * (phis.count + 1));
        for (u32 i = 0; i < phis.count; ++i) byblock[cursor[phis.data[i].a]++] = at++;
        for (u32 b = 0; b < nb; ++b) {
            const u32 first = order.count;
            for (u32 k = 0; k < nphi[b]; ++k) vec_push(&order, byblock[first_phi[b] + k]);
            for (u32 k = 0; k < B[b].count; ++k) vec_push(&order, f->order.data[B[b].first + k]);
            B[b].first = first;
            B[b].count = order.count - first;
        }
        vec_free(&f->order);
        f->order = order;
        free(cursor);
        free(first_phi);
        free(byblock);
    }

    // Renaming over the dominator tree.
    u32* cur = (u32*)malloc(sizeof(u32) * (nl + 1));
    u32* input = (u32*)malloc(sizeof(u32) * (nl + 1));
    u16* ver = (u16*)calloc(nl + 1, sizeof(u16));
    for (u32 l = 0; l < nl; ++l) cur[l] = input[l] = NONE;
    Vec<Pair> undo = {};            // (loc, previous value)
    // dominator tree children
    u32* cfirst = (u32*)calloc(nb + 2, sizeof(u32));
    u32* child = (u32*)malloc(sizeof(u32) * (nb + 1));
    for (u32 b = 0; b < nb; ++b)
        if (B[b].rpo != NONE && B[b].idom != NONE) ++cfirst[B[b].idom + 1];
    for (u32 b = 0; b < nb; ++b) cfirst[b + 1] += cfirst[b];
    u32* fill = (u32*)malloc(sizeof(u32) * (nb + 1));
    for (u32 b = 0; b <= nb; ++b) fill[b] = cfirst[b];
    for (u32 b = 0; b < nb; ++b)
        if (B[b].rpo != NONE && B[b].idom != NONE) child[fill[B[b].idom]++] = b;
    free(fill);

    auto current = [&](u32 l) -> u32 {
        if (cur[l] != NONE) return cur[l];
        if (input[l] == NONE) {
            const PirLoc& L = f->locs.data[l];
            input[l] = pir_new_val(f, V_SSA, (u8)(L.size > 255 ? 255 : L.size), l);
        }
        return input[l];
    };

    struct Frame {
        u32 b, i, mark;
    };
    Frame* st = (Frame*)malloc(sizeof(Frame) * (nb + 1));
    u32 sp = 0;
    st[sp++] = Frame{ f->entry, NONE, 0 };
    while (sp) {
        Frame& fr = st[sp - 1];
        const u32 b = fr.b;
        if (fr.i == NONE) {
            fr.mark = undo.count;
            fr.i = 0;
            for (u32 k = 0; k < B[b].count; ++k) {
                const u32 oi = f->order.data[B[b].first + k];
                PirOp* op = &f->ops.data[oi];
                if (op->kind != P_PHI) {
                    u32* s = pir_srcs_mut(f, op);
                    for (u32 j = 0; j < op->nsrc; ++j) {
                        if (s[j] == NONE) continue;
                        const PirVal& v = f->vals.data[s[j]];
                        if (v.kind == V_LOC) s[j] = current(v.loc);
                    }
                }
                if (op->dst != NONE && f->vals.data[op->dst].kind == V_LOC) {
                    const u32 l = f->vals.data[op->dst].loc;
                    const PirLoc& L = f->locs.data[l];
                    const u32 nv = pir_new_val(f, V_SSA, (u8)(L.size > 255 ? 255 : L.size), l);
                    op = &f->ops.data[oi];
                    f->vals.data[nv].def = oi;
                    f->vals.data[nv].ver = ++ver[l];
                    op->dst = nv;
                    vec_push(&undo, Pair{ l, cur[l] });
                    cur[l] = nv;
                }
            }
            // phi arguments of the successors
            for (u32 k = 0; k < B[b].nsucc; ++k) {
                const u32 s = f->succs.data[B[b].succ + k];
                if (s >= nb) continue;
                for (u32 p = 0; p < B[s].npred; ++p) {
                    if (f->preds.data[B[s].pred + p] != b) continue;
                    for (u32 q = 0; q < B[s].count; ++q) {
                        PirOp* op = &f->ops.data[f->order.data[B[s].first + q]];
                        if (op->kind != P_PHI) break;
                        if (p >= op->nsrc) continue;
                        const u32 l = f->vals.data[op->dst].loc;
                        pir_srcs_mut(f, op)[p] = current(l);
                    }
                }
            }
        }
        if (cfirst[b] + fr.i < cfirst[b + 1]) {
            const u32 c = child[cfirst[b] + fr.i++];
            st[sp++] = Frame{ c, NONE, 0 };
            continue;
        }
        while (undo.count > fr.mark) {
            const Pair p = undo.data[--undo.count];
            cur[p.a] = p.b;
        }
        --sp;
    }
    // Arguments from unreachable predecessors never flow: make them self references (ignored by phi folding).
    for (u32 i = base_ops; i < f->ops.count; ++i) {
        PirOp* op = &f->ops.data[i];
        if (op->kind != P_PHI) continue;
        u32* s = pir_srcs_mut(f, op);
        for (u32 k = 0; k < op->nsrc; ++k)
            if (s[k] == NONE || f->vals.data[s[k]].kind == V_LOC) s[k] = op->dst;
    }
    f->ssa = true;

    free(st); free(cfirst); free(child); free(cur); free(input); free(ver); free(nphi);
    free(has_phi); free(in_work); free(work); free(global); free(stamp); free(df_first);
    vec_free(&df); vec_free(&defs); vec_free(&phis); vec_free(&undo);
    return true;
}
