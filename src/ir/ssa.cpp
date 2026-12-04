// SSA construction (DESIGN.md §6.6 step 2): predecessors, reverse post order, dominators (Cooper / Harvey / Kennedy,
// "A Simple, Fast Dominance Algorithm"), dominance frontiers, semi-pruned phi placement (Cytron et al. with Briggs'
// "global names") and renaming over the dominator tree. Registers, stack slots, flags and memory are all locations.
#include "ir/pir.h"
#include "decomp/decomp.h"
#include <stdlib.h>
#include <string.h>

// Scratch arrays from the decompiler's arena, released by restoring its mark when the pass ends.
template <class T> static T* arr(PirFunc* f, u64 n) { return arena_push_array<T>(&f->dc->arena, n ? n : 1); }
template <class T> static T* arr_raw(PirFunc* f, u64 n) { return arena_push_array_raw<T>(&f->dc->arena, n ? n : 1); }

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
    if (nb == 1 && !B[0].nsucc) {
        vec_reserve(&f->rpo, 1);
        f->rpo.data[0] = 0;
        f->rpo.count = 1;
        B[0].rpo = 0;
        B[0].idom = NONE;
        B[0].dom_pre = 0;
        B[0].dom_post = 1;
        return;
    }
    Arena* A = &f->dc->arena;
    const u64 mark = A->used;
    u32* stack = arr_raw<u32>(f, 2 * (nb + 1));
    u8* seen = arr<u8>(f, nb);
    u32* post = arr_raw<u32>(f, nb);
    if (!stack || !seen || !post) { A->used = mark; return; }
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
    u32* nchild = arr<u32>(f, nb + 1);
    u32* child = arr_raw<u32>(f, nb + 1);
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
    A->used = mark;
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

struct LocRename {
    u32 cur, input;
    u16 ver;
    u8 size;
    u8 _pad;
};

template <u32 N>
struct SmallPairs {
    Pair* data;
    u32 count, cap;
    bool heap;
    Pair buf[N];

    void init() { data = buf; count = 0; cap = N; heap = false; }
    void release() { if (heap) free(data); data = nullptr; count = cap = 0; heap = false; }
    bool push(Pair p) {
        if (count == cap) {
            const u32 ncap = cap * 2;
            Pair* nd = (Pair*)malloc((size_t)ncap * sizeof(Pair));
            if (!nd) return false;
            memcpy(nd, data, (size_t)count * sizeof(Pair));
            if (heap) free(data);
            data = nd;
            cap = ncap;
            heap = true;
        }
        data[count++] = p;
        return true;
    }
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
    if (f->blk_wmask.count == n) vec_push(&f->blk_wmask, PirBlkMask{ 0, 1 });
    f->entry = n;
}

// Pre-SSA bounded node splitting for irreducible loops: detects retreating edges `p -> h` where `!pir_dominates(f, h, p)`,
// duplicates small secondary-entry subgraphs (<= 8 blocks, <= 48 ops, <= 32 duplicated blocks total), and rebuilds CFG info.
bool pir_split_irreducible(PirFunc* f) {
    if (!f || f->ssa || !f->dc || f->blocks.count < 3) return false;
    if (!f->rpo.count || f->entry >= f->blocks.count || f->blocks.data[f->entry].rpo != 0) pir_build_cfg_info(f);
    for (u32 b = 0; b < f->blocks.count; ++b)
        if (f->blocks.data[b].neh) return false;
    constexpr u32 MAX_SUB_BLOCKS = 8;
    constexpr u32 MAX_SUB_OPS = 48;
    constexpr u32 MAX_DUP_BLOCKS = 32;
    u32 total_dups = 0;
    u32 skipped[64];
    u32 nskipped = 0;
    auto is_skipped = [&](u32 b) {
        for (u32 i = 0; i < nskipped; ++i)
            if (skipped[i] == b) return true;
        return false;
    };

    while (total_dups < MAX_DUP_BLOCKS) {
        const u32 nb = f->blocks.count;
        const PirBlock* B = f->blocks.data;
        Arena* A = &f->dc->arena;
        const u64 mark = A->used;
        u8* state = arr<u8>(f, nb);
        u32* stk = arr_raw<u32>(f, 2 * (nb + 1));
        if (!state || !stk) { A->used = mark; break; }

        // Iterative DFS to find a retreating edge `p -> h` where `!pir_dominates(f, h, p)`.
        u32 irred_h = NONE;
        u32 sp = 0;
        stk[sp++] = f->entry;
        stk[sp++] = 0;
        state[f->entry] = 1;
        while (sp && irred_h == NONE) {
            const u32 p = stk[sp - 2];
            u32& ei = stk[sp - 1];
            if (ei < B[p].nsucc) {
                const u32 h = f->succs.data[B[p].succ + ei++];
                if (h >= nb) continue;
                if (state[h] == 0) {
                    state[h] = 1;
                    stk[sp++] = h;
                    stk[sp++] = 0;
                } else if (state[h] == 1 && !pir_dominates(f, h, p) && !is_skipped(h)) {
                    irred_h = h;
                    break;
                }
            } else {
                state[p] = 2;
                sp -= 2;
            }
        }
        if (irred_h == NONE) { A->used = mark; break; }

        // Maximal SCC containing `irred_h`: fwd(irred_h) intersect bwd(irred_h).
        u8* fwd = arr<u8>(f, nb);
        u8* in_scc = arr<u8>(f, nb);
        u32* q = arr_raw<u32>(f, nb + 1);
        if (!fwd || !in_scc || !q) { A->used = mark; break; }
        u32 qh = 0, qt = 0;
        fwd[irred_h] = 1;
        q[qt++] = irred_h;
        while (qh < qt) {
            const u32 u = q[qh++];
            for (u32 i = 0; i < B[u].nsucc; ++i) {
                const u32 v = f->succs.data[B[u].succ + i];
                if (v < nb && B[v].rpo != NONE && !fwd[v]) { fwd[v] = 1; q[qt++] = v; }
            }
        }
        qh = qt = 0;
        in_scc[irred_h] = 1;
        q[qt++] = irred_h;
        while (qh < qt) {
            const u32 u = q[qh++];
            for (u32 i = 0; i < B[u].npred; ++i) {
                const u32 p = f->preds.data[B[u].pred + i];
                if (p < nb && fwd[p] && !in_scc[p]) { in_scc[p] = 1; q[qt++] = p; }
            }
        }

        // Collect all entry blocks of this SCC.
        u32 entries[32];
        u32 nent = 0;
        for (u32 u = 0; u < nb && nent < 32; ++u) {
            if (!in_scc[u]) continue;
            bool is_ent = (u == f->entry);
            for (u32 i = 0; i < B[u].npred && !is_ent; ++i) {
                const u32 p = f->preds.data[B[u].pred + i];
                if (p < nb && B[p].rpo != NONE && !in_scc[p]) is_ent = true;
            }
            if (is_ent) entries[nent++] = u;
        }
        if (nent < 2) {
            if (nskipped < 64) skipped[nskipped++] = irred_h;
            A->used = mark;
            if (!is_skipped(irred_h)) break;        // no room to remember it: the next pass would find it again
            continue;
        }

        // Find the smallest valid secondary-entry subgraph (blocks in SCC \ {e_main} reachable from e_sec).
        u32 best_sub[MAX_SUB_BLOCKS];
        u32 best_nsub = NONE, best_nops = NONE;
        u8* sub_mark = arr<u8>(f, nb);
        if (!sub_mark) { A->used = mark; break; }
        for (u32 mi = 0; mi < nent; ++mi) {
            const u32 e_main = entries[mi];
            for (u32 si = 0; si < nent; ++si) {
                if (si == mi || entries[si] == f->entry) continue;
                const u32 e_sec = entries[si];
                u32 sub[MAX_SUB_BLOCKS];
                u32 nsub = 0, nops = 0;
                bool ok = true;
                qh = qt = 0;
                sub_mark[e_sec] = 1;
                q[qt++] = e_sec;
                while (qh < qt && ok) {
                    const u32 u = q[qh++];
                    if (nsub >= MAX_SUB_BLOCKS || total_dups + nsub >= MAX_DUP_BLOCKS) { ok = false; break; }
                    sub[nsub++] = u;
                    for (u32 k = 0; k < B[u].count; ++k) {
                        const PirOp& op = f->ops.data[f->order.data[B[u].first + k]];
                        if (op.flags & OPF_DEAD) continue;
                        if (op.kind == P_SWITCH || op.kind == P_JMPIND || op.kind == P_PHI) { ok = false; break; }
                        if (++nops > MAX_SUB_OPS) { ok = false; break; }
                    }
                    if (!ok) break;
                    for (u32 i = 0; i < B[u].nsucc; ++i) {
                        const u32 v = f->succs.data[B[u].succ + i];
                        if (v < nb && in_scc[v] && v != e_main && !sub_mark[v]) { sub_mark[v] = 1; q[qt++] = v; }
                    }
                }
                for (u32 k = 0; k < qt; ++k) sub_mark[q[k]] = 0;     // the next pair starts clean (no nb-wide memset)
                if (ok && nsub && (best_nsub == NONE || nsub < best_nsub || (nsub == best_nsub && nops < best_nops))) {
                    best_nsub = nsub;
                    best_nops = nops;
                    memcpy(best_sub, sub, nsub * sizeof(u32));
                }
            }
        }
        if (best_nsub == NONE) {
            for (u32 u = 0; u < nb && nskipped < 64; ++u)
                if (in_scc[u] && !is_skipped(u)) skipped[nskipped++] = u;
            A->used = mark;
            if (!is_skipped(irred_h)) break;
            continue;
        }

        // Duplicate `best_sub[0..best_nsub)` into fresh blocks `nb .. nb + best_nsub - 1`.
        u32* clone_of = arr_raw<u32>(f, nb);
        if (!clone_of) { A->used = mark; break; }
        memset(clone_of, 0xFF, (size_t)nb * sizeof(u32));
        for (u32 i = 0; i < best_nsub; ++i) clone_of[best_sub[i]] = nb + i;
        const bool has_wmask = (f->blk_wmask.count == nb);
        if (!vec_reserve(&f->blocks, nb + best_nsub) || (has_wmask && !vec_reserve(&f->blk_wmask, nb + best_nsub))) {
            A->used = mark;
            break;
        }
        for (u32 i = 0; i < best_nsub; ++i) {
            const u32 orig = best_sub[i];
            PirBlock* nbk = vec_push(&f->blocks);
            if (!nbk) { A->used = mark; return total_dups > 0; }
            nbk->start = f->blocks.data[orig].start;
            nbk->flags = (u16)(f->blocks.data[orig].flags | PB_SYNTH);
            if (has_wmask) vec_push(&f->blk_wmask, f->blk_wmask.data[orig]);
        }

        // Clone ops (pass 1: copy ops + mint fresh V_SSA dsts; pass 2: remap V_SSA sources within cloned ops).
        u32 old_ssa[MAX_SUB_OPS], new_ssa[MAX_SUB_OPS], cloned_ops[MAX_SUB_OPS];
        u32 nssa = 0, ncloned = 0;
        u32 sbuf[256];
        for (u32 i = 0; i < best_nsub; ++i) {
            const u32 orig = best_sub[i];
            const u32 dup = nb + i;
            f->blocks.data[dup].first = f->order.count;
            f->blocks.data[dup].count = 0;
            const u32 orig_first = f->blocks.data[orig].first;
            const u32 orig_cnt = f->blocks.data[orig].count;
            for (u32 k = 0; k < orig_cnt; ++k) {
                const u32 orig_oi = f->order.data[orig_first + k];
                const PirOp orig_op = f->ops.data[orig_oi];
                if (orig_op.flags & OPF_DEAD) continue;
                u32 ndst = orig_op.dst;
                if (ndst != NONE && f->vals.data[ndst].kind == V_SSA) {
                    const u32 nv = pir_new_val(f, V_SSA, f->vals.data[ndst].size, f->vals.data[ndst].loc);
                    if (nv == NONE) { A->used = mark; return total_dups > 0; }
                    if (nssa < MAX_SUB_OPS) { old_ssa[nssa] = ndst; new_ssa[nssa] = nv; ++nssa; }
                    ndst = nv;
                }
                const u32 nsrc = orig_op.nsrc;
                const u32* os = pir_srcs(f, &orig_op);
                for (u32 j = 0; j < nsrc && j < 256; ++j) sbuf[j] = os[j];
                const u32 new_oi = pir_op(f, orig_op.kind, orig_op.size, ndst, sbuf, nsrc < 256 ? nsrc : 255);
                if (new_oi == NONE) { A->used = mark; return total_dups > 0; }
                PirOp& no = f->ops.data[new_oi];
                no.flags = orig_op.flags;
                no.aux = orig_op.aux;
                no.aux2 = orig_op.aux2;
                no.block = dup;
                no.addr = orig_op.addr;
                if (ndst != NONE && f->vals.data[ndst].kind == V_SSA) f->vals.data[ndst].def = new_oi;
                vec_push(&f->order, new_oi);
                ++f->blocks.data[dup].count;
                if (ncloned < MAX_SUB_OPS) cloned_ops[ncloned++] = new_oi;
                if (orig_op.kind == P_CALL) {
                    for (u32 cm = 0; cm + 1 < f->call_masks.count; cm += 2) {
                        if (f->call_masks.data[cm] == orig_oi) {
                            const u64 mask = f->call_masks.data[cm + 1];
                            vec_push(&f->call_masks, (u64)new_oi);
                            vec_push(&f->call_masks, mask);
                            break;
                        }
                    }
                }
            }
            // Successors of `dup`: internal targets inside `best_sub` go to their clones; others stay original.
            const u32 osucc = f->blocks.data[orig].succ;
            const u32 onsucc = f->blocks.data[orig].nsucc;
            f->blocks.data[dup].succ = f->succs.count;
            f->blocks.data[dup].nsucc = onsucc;
            for (u32 e = 0; e < onsucc; ++e) {
                const u32 v = f->succs.data[osucc + e];
                vec_push(&f->succs, v < nb && clone_of[v] != NONE ? clone_of[v] : v);
            }
        }
        if (nssa) {
            for (u32 ci = 0; ci < ncloned; ++ci) {
                PirOp* op = &f->ops.data[cloned_ops[ci]];
                u32* s = pir_srcs_mut(f, op);
                for (u32 k = 0; k < op->nsrc; ++k)
                    for (u32 m = 0; m < nssa; ++m)
                        if (s[k] == old_ssa[m]) { s[k] = new_ssa[m]; break; }
            }
        }
        // Redirect external predecessors (outside this SCC) entering `best_sub` to their cloned blocks.
        for (u32 qblk = 0; qblk < nb; ++qblk) {
            if (in_scc[qblk] || f->blocks.data[qblk].rpo == NONE) continue;
            const u32 qs = f->blocks.data[qblk].succ;
            const u32 qn = f->blocks.data[qblk].nsucc;
            for (u32 e = 0; e < qn; ++e) {
                const u32 v = f->succs.data[qs + e];
                if (v < nb && clone_of[v] != NONE) f->succs.data[qs + e] = clone_of[v];
            }
        }

        total_dups += best_nsub;
        A->used = mark;
        pir_build_cfg_info(f);
    }
    if (total_dups) pir_opt_reset(f);
    return total_dups > 0;
}

bool pir_build_ssa(PirFunc* f) {
    split_entry(f);
    pir_opt_reset(f);                                       // every op is rewritten
    pir_build_cfg_info(f);
    const u32 nb = f->blocks.count;
    const u32 nl = f->locs.count;
    PirBlock* B = f->blocks.data;
    if (!nb) return true;
    Arena* A = &f->dc->arena;
    const u64 mark = A->used;

    // Unreachable blocks are dropped.
    for (u32 b = 0; b < nb; ++b)
        if (B[b].rpo == NONE)
            for (u32 i = 0; i < B[b].count; ++i) f->ops.data[f->order.data[B[b].first + i]].flags |= OPF_DEAD;

    // Dominance frontiers as (block, frontier block) pairs grouped by block via 1-pass stable counting sort.
    SmallPairs<512> df;
    df.init();
    u32* df_first = nullptr;
    for (u32 b = 0; b < nb; ++b) {
        if (B[b].rpo == NONE || B[b].npred < 2) continue;
        for (u32 k = 0; k < B[b].npred; ++k) {
            u32 r = f->preds.data[B[b].pred + k];
            if (B[r].rpo == NONE) continue;
            const u32 stop = B[b].idom;
            u32 guard = 0;
            while (r != stop && r != NONE && guard++ < nb) {
                if (df.push(Pair{ r, b })) {
                    if (!df_first) df_first = arr<u32>(f, nb + 1);
                    ++df_first[r + 1];
                }
                r = B[r].idom;
            }
        }
    }
    const u32 base_ops = f->ops.count;
    const u32 base_vals = f->vals.count;
    // Compact L1-resident table mapping pre-SSA value id -> location id (0xFFFF = not V_LOC),
    // avoiding 24-byte PirVal random loads during global-names scan and SSA renaming.
    u16* val_loc = (nl < 0xFFFFu && base_vals) ? arr_raw<u16>(f, base_vals) : nullptr;
    if (val_loc) {
        memset(val_loc, 0xFF, (size_t)base_vals * sizeof(u16));
        const PirLoc* locs0 = f->locs.data;
        for (u32 l = 0; l < nl; ++l) {
            const u32 lv = locs0[l].val;
            if (lv < base_vals) val_loc[lv] = (u16)l;
        }
    }

    if (df.count) {
        for (u32 b = 0; b < nb; ++b) df_first[b + 1] += df_first[b];
        u32* df_dst = arr_raw<u32>(f, df.count + 1);
        {
            u32* df_cur = arr_raw<u32>(f, nb + 1);
            memcpy(df_cur, df_first, (size_t)nb * sizeof(u32));
            for (u32 i = 0; i < df.count; ++i) df_dst[df_cur[df.data[i].a]++] = df.data[i].b;
        }
        df.release();

        // Global names and definition sites, grouped by location via 1-pass stable counting sort.
        u8* global = arr<u8>(f, nl + 1);
        u32* stamp = arr_raw<u32>(f, nl + 1);
        u32* def_first = arr<u32>(f, nl + 1);
        Pair* defs = arr_raw<Pair>(f, f->order.count + 1);      // at most one per op
        u32 ndefs = 0;
        memset(stamp, 0xFF, (size_t)nl * sizeof(u32));
        const PirVal* vals_ro = f->vals.data;
        const PirOp* ops_ro = f->ops.data;
        const u32* order_ro = f->order.data;
        const u32* ext_ro = f->ext.data;
        for (u32 b = 0; b < nb; ++b) {
            if (B[b].rpo == NONE) continue;
            const u32 end = B[b].first + B[b].count;
            for (u32 idx = B[b].first; idx < end; ++idx) {
                const PirOp* op = &ops_ro[order_ro[idx]];
                const u32* s = op->nsrc <= 3 ? op->src : ext_ro + op->src[0];
                const u32 nsrc = op->nsrc;
                if (val_loc) {
                    for (u32 k = 0; k < nsrc; ++k) {
                        const u32 sv = s[k];
                        if (sv < base_vals) {
                            const u16 l = val_loc[sv];
                            if (l != 0xFFFFu && stamp[l] != b) global[l] = 1;
                        }
                    }
                    const u32 dst = op->dst;
                    if (dst < base_vals) {
                        const u16 l = val_loc[dst];
                        if (l != 0xFFFFu) {
                            if (stamp[l] != b) { defs[ndefs++] = Pair{ l, b }; ++def_first[l + 1]; }
                            stamp[l] = b;
                        }
                    }
                } else {
                    for (u32 k = 0; k < nsrc; ++k) {
                        const u32 sv = s[k];
                        if (sv == NONE) continue;
                        const PirVal& v = vals_ro[sv];
                        if (v.kind == V_LOC && stamp[v.loc] != b) global[v.loc] = 1;
                    }
                    if (op->dst != NONE && vals_ro[op->dst].kind == V_LOC) {
                        const u32 l = vals_ro[op->dst].loc;
                        if (stamp[l] != b) { defs[ndefs++] = Pair{ l, b }; ++def_first[l + 1]; }
                        stamp[l] = b;
                    }
                }
            }
        }
        for (u32 l = 0; l < nl; ++l) def_first[l + 1] += def_first[l];
        u32* def_blk = arr_raw<u32>(f, ndefs + 1);
        {
            u32* def_cur = arr_raw<u32>(f, nl + 1);
            memcpy(def_cur, def_first, (size_t)nl * sizeof(u32));
            for (u32 i = 0; i < ndefs; ++i) def_blk[def_cur[defs[i].a]++] = defs[i].b;
        }

        // Phi placement.
        SmallPairs<256> phis;          // (block, loc)
        phis.init();
        u32* has_phi = arr_raw<u32>(f, nb);
        u32* in_work = arr_raw<u32>(f, nb);
        u32* work = arr_raw<u32>(f, nb + 1);
        memset(has_phi, 0xFF, (size_t)nb * sizeof(u32));
        memset(in_work, 0xFF, (size_t)nb * sizeof(u32));
        for (u32 l = 0; l < nl; ++l) {
            if (!global[l]) continue;
            const u32 i = def_first[l], j = def_first[l + 1];
            if (i == j) continue;
            u32 nw = 0;
            for (u32 k = i; k < j; ++k) { const u32 blk = def_blk[k]; work[nw++] = blk; in_work[blk] = l; }
            while (nw) {
                const u32 x = work[--nw];
                for (u32 d = df_first[x]; d < df_first[x + 1]; ++d) {
                    const u32 y = df_dst[d];
                    if (has_phi[y] == l) continue;
                    has_phi[y] = l;
                    phis.push(Pair{ y, l });
                    if (in_work[y] != l) { in_work[y] = l; work[nw++] = y; }
                }
            }
        }
        // Insert the phi ops at block starts (rebuild the order array in place using arena scratch).
        u32* nphi = arr<u32>(f, nb + 1);
        for (u32 i = 0; i < phis.count; ++i) ++nphi[phis.data[i].a];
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
            const u32 old_n = f->order.count;
            u32* old_order = arr_raw<u32>(f, old_n + 1);
            if (!old_order || !vec_reserve(&f->order, old_n + phis.count)) {
                phis.release();
                A->used = mark;
                return false;
            }
            if (old_n) memcpy(old_order, f->order.data, (size_t)old_n * sizeof(u32));
            u32* cursor = arr_raw<u32>(f, nb + 1);
            u32 at = base_ops;
            // phis were appended in `phis` order; collect per block
            u32* first_phi = arr_raw<u32>(f, nb + 1);
            u32 sum = 0;
            for (u32 b = 0; b < nb; ++b) { first_phi[b] = sum; sum += nphi[b]; cursor[b] = first_phi[b]; }
            u32* byblock = arr_raw<u32>(f, phis.count + 1);
            for (u32 i = 0; i < phis.count; ++i) byblock[cursor[phis.data[i].a]++] = at++;
            u32 out_n = 0;
            u32* dst_order = f->order.data;
            for (u32 b = 0; b < nb; ++b) {
                const u32 first = out_n;
                const u32 np_b = nphi[b];
                if (np_b) {
                    memcpy(dst_order + out_n, byblock + first_phi[b], (size_t)np_b * sizeof(u32));
                    out_n += np_b;
                }
                const u32 cnt_b = B[b].count;
                if (cnt_b) {
                    memcpy(dst_order + out_n, old_order + B[b].first, (size_t)cnt_b * sizeof(u32));
                    out_n += cnt_b;
                }
                B[b].first = first;
                B[b].count = out_n - first;
            }
            f->order.count = out_n;
        }
        phis.release();
    } else {
        df.release();
    }

    // Renaming over the dominator tree (packed per-location state + pre-reserved f->vals).
    if (!vec_reserve(&f->vals, f->vals.count + f->order.count + nl + 1)) {
        A->used = mark;
        return false;
    }
    LocRename* lr = arr_raw<LocRename>(f, nl + 1);
    const PirLoc* locs = f->locs.data;
    for (u32 l = 0; l < nl; ++l) {
        const u32 sz = locs[l].size;
        lr[l] = LocRename{ NONE, NONE, 0, (u8)(sz > 255 ? 255 : sz), 0 };
    }
    PirVal* vals = f->vals.data;
    PirOp* ops = f->ops.data;
    const u32* order = f->order.data;

    auto new_ssa = [&](u32 l, u32 def_op, u16 ver) -> u32 {
        const u32 nv = f->vals.count++;
        PirVal& v = vals[nv];
        v.loc = l;
        v.def = def_op;
        v.uses = 0;
        v.ver = ver;
        v.kind = V_SSA;
        v.vf = 0;
        v.size = lr[l].size;
        return nv;
    };

    auto current = [&](u32 l) -> u32 {
        LocRename& r = lr[l];
        if (r.cur != NONE) return r.cur;
        if (r.input == NONE) r.input = new_ssa(l, NONE, 0);
        return r.input;
    };

    // Single-block leaf function: rename linearly in one pass without dominator-tree arrays, stack, or undo log.
    if (nb == 1 && !B[0].nsucc) {
        u32* ext_m = f->ext.data;
        const u32 bend = B[0].first + B[0].count;
        for (u32 idx = B[0].first; idx < bend; ++idx) {
            const u32 oi = order[idx];
            PirOp* op = &ops[oi];
            u32* s = op->nsrc <= 3 ? op->src : ext_m + op->src[0];
            const u32 nsrc = op->nsrc;
            if (val_loc) {
                for (u32 j = 0; j < nsrc; ++j) {
                    const u32 sv = s[j];
                    if (sv < base_vals) {
                        const u16 l = val_loc[sv];
                        if (l != 0xFFFFu) s[j] = current(l);
                    }
                }
                const u32 dst = op->dst;
                if (dst < base_vals) {
                    const u16 l = val_loc[dst];
                    if (l != 0xFFFFu) {
                        LocRename& r = lr[l];
                        const u32 nv = new_ssa(l, oi, ++r.ver);
                        op->dst = nv;
                        r.cur = nv;
                    }
                }
            } else {
                for (u32 j = 0; j < nsrc; ++j) {
                    const u32 sv = s[j];
                    if (sv == NONE) continue;
                    const PirVal& v = vals[sv];
                    if (v.kind == V_LOC) s[j] = current(v.loc);
                }
                if (op->dst != NONE && vals[op->dst].kind == V_LOC) {
                    const u32 l = vals[op->dst].loc;
                    LocRename& r = lr[l];
                    const u32 nv = new_ssa(l, oi, ++r.ver);
                    op->dst = nv;
                    r.cur = nv;
                }
            }
        }
        f->ssa = true;
        A->used = mark;
        return true;
    }

    Pair* undo = arr_raw<Pair>(f, f->order.count + 1);      // (loc, previous value), at most one per op
    u32 nundo = 0;
    // dominator tree children
    u32* cfirst = arr<u32>(f, nb + 2);
    u32* child = arr_raw<u32>(f, nb + 1);
    for (u32 b = 0; b < nb; ++b)
        if (B[b].rpo != NONE && B[b].idom != NONE) ++cfirst[B[b].idom + 1];
    for (u32 b = 0; b < nb; ++b) cfirst[b + 1] += cfirst[b];
    u32* fill = arr_raw<u32>(f, nb + 1);
    memcpy(fill, cfirst, (size_t)(nb + 1) * sizeof(u32));
    for (u32 b = 0; b < nb; ++b)
        if (B[b].rpo != NONE && B[b].idom != NONE) child[fill[B[b].idom]++] = b;

    struct Frame {
        u32 b, i, mark;
    };
    Frame* st = arr_raw<Frame>(f, nb + 1);
    u32 sp = 0;
    st[sp++] = Frame{ f->entry, NONE, 0 };
    u32* ext_m = f->ext.data;
    while (sp) {
        Frame& fr = st[sp - 1];
        const u32 b = fr.b;
        if (fr.i == NONE) {
            fr.mark = nundo;
            fr.i = 0;
            const u32 bend = B[b].first + B[b].count;
            for (u32 idx = B[b].first; idx < bend; ++idx) {
                const u32 oi = order[idx];
                PirOp* op = &ops[oi];
                if (val_loc) {
                    if (op->kind != P_PHI) {
                        u32* s = op->nsrc <= 3 ? op->src : ext_m + op->src[0];
                        const u32 nsrc = op->nsrc;
                        for (u32 j = 0; j < nsrc; ++j) {
                            const u32 sv = s[j];
                            if (sv < base_vals) {
                                const u16 l = val_loc[sv];
                                if (l != 0xFFFFu) s[j] = current(l);
                            }
                        }
                    }
                    const u32 dst = op->dst;
                    if (dst < base_vals) {
                        const u16 l = val_loc[dst];
                        if (l != 0xFFFFu) {
                            LocRename& r = lr[l];
                            const u32 nv = new_ssa(l, oi, ++r.ver);
                            op->dst = nv;
                            undo[nundo++] = Pair{ l, r.cur };
                            r.cur = nv;
                        }
                    }
                } else {
                    if (op->kind != P_PHI) {
                        u32* s = op->nsrc <= 3 ? op->src : ext_m + op->src[0];
                        for (u32 j = 0; j < op->nsrc; ++j) {
                            const u32 sv = s[j];
                            if (sv == NONE) continue;
                            const PirVal& v = vals[sv];
                            if (v.kind == V_LOC) s[j] = current(v.loc);
                        }
                    }
                    if (op->dst != NONE && vals[op->dst].kind == V_LOC) {
                        const u32 l = vals[op->dst].loc;
                        LocRename& r = lr[l];
                        const u32 nv = new_ssa(l, oi, ++r.ver);
                        op->dst = nv;
                        undo[nundo++] = Pair{ l, r.cur };
                        r.cur = nv;
                    }
                }
            }
            // phi arguments of the successors
            for (u32 k = 0; k < B[b].nsucc; ++k) {
                const u32 s = f->succs.data[B[b].succ + k];
                if (s >= nb) continue;
                for (u32 p = 0; p < B[s].npred; ++p) {
                    if (f->preds.data[B[s].pred + p] != b) continue;
                    const u32 send = B[s].first + B[s].count;
                    for (u32 q = B[s].first; q < send; ++q) {
                        PirOp* op = &ops[order[q]];
                        if (op->kind != P_PHI) break;
                        if (p >= op->nsrc) continue;
                        const u32 l = vals[op->dst].loc;
                        (op->nsrc <= 3 ? op->src : ext_m + op->src[0])[p] = current(l);
                    }
                }
            }
        }
        if (cfirst[b] + fr.i < cfirst[b + 1]) {
            const u32 c = child[cfirst[b] + fr.i++];
            st[sp++] = Frame{ c, NONE, 0 };
            continue;
        }
        while (nundo > fr.mark) {
            const Pair p = undo[--nundo];
            lr[p.a].cur = p.b;
        }
        --sp;
    }
    // Arguments from unreachable predecessors never flow: make them self references (ignored by phi folding).
    for (u32 i = base_ops; i < f->ops.count; ++i) {
        PirOp* op = &ops[i];
        if (op->kind != P_PHI) continue;
        u32* s = pir_srcs_mut(f, op);
        for (u32 k = 0; k < op->nsrc; ++k)
            if (s[k] == NONE || vals[s[k]].kind == V_LOC) s[k] = op->dst;
    }
    f->ssa = true;

    A->used = mark;
    return true;
}
