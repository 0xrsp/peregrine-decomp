// Value-set analysis (bounded, intra-procedural) for indirect jumps and calls (DESIGN.md §6.5 "later passes", §6.6).
//
// The jump target is an expression over one bounded variable: the index of a table. Bounds come from the dominating
// conditional branches (`if (idx > 8) goto default` makes idx <= 8 on the other edge); the target expression is then
// evaluated for every index value, reading table entries from read-only image memory. Results go to
// PirFunc.indirect (per-index targets, so the emitter can print a switch) and are exported for the analysis to add
// edges later. Indirect calls whose target became a constant after propagation are reported too.
#include "ir/pir.h"
#include <string.h>

static constexpr u32 MAX_CASES = 1024;

namespace {
struct VEval {
    PirFunc* f;
    u32 y;                          // the index variable
    u64 yv;
    u32 steps;
};
}  // namespace

static bool read_image(const PirFunc* f, u64 va, u32 size, u64* out) {
    const Image* img = &f->prog->img;
    const Rva rva = image_rva(img, va);
    if (rva == RVA_NONE || size > 8 || rva + size > img->mem_size || rva + size < rva) return false;
    const Segment* s = image_segment_at(img, rva);
    if (!s || (s->flags & SEG_WRITE)) return false;        // tables are constant data (or inside code on x86)
    u64 v = 0;
    memcpy(&v, img->mem + rva, size);
    *out = v;
    return true;
}

static bool veval(VEval* e, u32 v, u64* out, u32 depth) {
    PirFunc* f = e->f;
    if (v == NONE) return false;
    const u32 size = f->vals.data[v].size;
    if (!size) return false;
    const u64 m = pir_mask(size);
    if (v == e->y) { *out = e->yv & m; return true; }
    if (pir_is_int(f, v)) { *out = f->vals.data[v].c; return true; }
    const PirOp* d = pir_def(f, v);
    if (!d || depth > 20 || ++e->steps > 200 || d->nsrc > 3 || size > 8) return false;
    u64 a = 0, b = 0;
    if (d->nsrc >= 1 && !veval(e, d->src[0], &a, depth + 1)) return false;
    switch (d->kind) {
        case P_COPY: *out = a; return true;
        case P_ZEXT: *out = a & m; return true;
        case P_SEXT: *out = (u64)pir_sext(a, f->vals.data[d->src[0]].size) & m; return true;
        case P_TRUNC: *out = d->aux2 >= 8 ? 0 : (a >> (d->aux2 * 8)) & m; return true;
        case P_NEG: *out = (0 - a) & m; return true;
        case P_NOT: *out = ~a & m; return true;
        case P_LOAD: return !d->aux && read_image(f, a, size, out);
        default: break;
    }
    if (d->nsrc < 2 || !veval(e, d->src[1], &b, depth + 1)) return false;
    switch (d->kind) {
        case P_ADD: *out = (a + b) & m; return true;
        case P_SUB: *out = (a - b) & m; return true;
        case P_MUL: *out = (a * b) & m; return true;
        case P_AND: *out = a & b; return true;
        case P_OR: *out = (a | b) & m; return true;
        case P_XOR: *out = (a ^ b) & m; return true;
        case P_SHL: *out = b >= size * 8ull ? 0 : (a << b) & m; return true;
        case P_SHR: *out = b >= size * 8ull ? 0 : (a & m) >> b; return true;
        case P_SAR: *out = (u64)(pir_sext(a, size) >> (b >= size * 8ull ? size * 8 - 1 : b)) & m; return true;
        default: return false;
    }
}

// Is `y` a node of v's expression tree?
static bool in_tree(PirFunc* f, u32 v, u32 y, u32 depth) {
    if (v == y) return true;
    const PirOp* d = pir_def(f, v);
    if (!d || depth > 20 || d->nsrc > 3 || d->kind == P_PHI || d->kind == P_CALL) return false;
    for (u32 i = 0; i < d->nsrc; ++i)
        if (in_tree(f, d->src[i], y, depth + 1)) return true;
    return false;
}

namespace {
struct Bound {
    u32 v;
    u64 hi;                         // v <= hi (unsigned)
};
}  // namespace

// Upper bounds implied by the conditional branches dominating block `b`.
static u32 dominating_bounds(PirFunc* f, u32 b, Bound* out, u32 cap) {
    u32 n = 0;
    u32 child = b;
    for (u32 dblk = f->blocks.data[b].idom; dblk != NONE && n < cap; child = dblk, dblk = f->blocks.data[dblk].idom) {
        const PirBlock& D = f->blocks.data[dblk];
        if (D.nsucc != 2 || !D.count) continue;
        const PirOp& t = f->ops.data[f->order.data[D.first + D.count - 1]];
        if (t.kind != P_CBRANCH || (t.flags & OPF_DEAD)) continue;
        // which edge leads to b: the successor that dominates b (and is not reached through the other one)
        const u32 s0 = f->succs.data[D.succ], s1 = f->succs.data[D.succ + 1];
        int taken = -1;
        if (s0 != s1) {
            if (pir_dominates(f, s0, b) && !pir_dominates(f, s1, b)) taken = 1;
            else if (pir_dominates(f, s1, b) && !pir_dominates(f, s0, b)) taken = 0;
        }
        if (taken < 0) continue;
        const PirOp* c = pir_def(f, t.src[0]);
        if (!c || c->nsrc != 2) continue;
        u16 k = c->kind;
        u32 x = c->src[0], y = c->src[1];
        if (pir_is_int(f, x) && !pir_is_int(f, y)) {           // c < x  ->  x > c
            const u32 tmp = x; x = y; y = tmp;
            switch (k) {
                case P_ULT: k = P_UGT; break; case P_UGT: k = P_ULT; break;
                case P_ULE: k = P_UGE; break; case P_UGE: k = P_ULE; break;
                default: break;
            }
        }
        if (!pir_is_int(f, y)) continue;
        const u64 cval = f->vals.data[y].c;
        // the condition holds on the taken edge (succ 0), fails on succ 1
        const bool holds = taken == 1;
        u64 hi = ~0ull;
        if ((k == P_ULE && holds) || (k == P_UGT && !holds)) hi = cval;
        else if ((k == P_ULT && holds) || (k == P_UGE && !holds)) { if (!cval) continue; hi = cval - 1; }
        else if (k == P_EQ && holds) hi = cval;
        else continue;
        out[n++] = Bound{ x, hi };
        (void)child;
    }
    return n;
}

static void resolve_jump(PirFunc* f, u32 oi) {
    const PirOp& op = f->ops.data[oi];
    const u32 target = op.src[0];
    Bound bounds[16];
    const u32 nb = dominating_bounds(f, op.block, bounds, ARRAY_COUNT(bounds));
    for (u32 i = 0; i < nb; ++i) {
        const Bound& bd = bounds[i];
        if (bd.hi >= MAX_CASES || !in_tree(f, target, bd.v, 0)) continue;
        const u32 count = (u32)bd.hi + 1;
        const u32 first = f->ind_targets.count;
        bool ok = true;
        for (u32 k = 0; k < count && ok; ++k) {
            VEval e = { f, bd.v, k, 0 };
            u64 va;
            ok = veval(&e, target, &va, 0);
            const Rva rva = ok ? image_rva(&f->prog->img, va & pir_mask(f->ptr)) : RVA_NONE;
            ok = ok && rva != RVA_NONE && image_is_exec(&f->prog->img, rva);
            if (ok) vec_push(&f->ind_targets, rva);
        }
        if (!ok) { f->ind_targets.count = first; continue; }
        PirIndirect* r = vec_push(&f->indirect);
        if (!r) return;
        r->site = op.addr;
        r->first = first;
        r->count = count;
        r->is_call = 0;
        r->is_table = 1;
        r->index = bd.v;
        return;
    }
}

void pir_vsa(PirFunc* f) {
    if (!f->ssa) return;
    const u32 n = f->ops.count;
    for (u32 oi = 0; oi < n; ++oi) {
        const PirOp& op = f->ops.data[oi];
        if ((op.flags & OPF_DEAD) || op.block == NONE || f->blocks.data[op.block].rpo == NONE) continue;
        if (op.kind == P_SWITCH || op.kind == P_JMPIND) {
            if (!pir_is_int(f, op.src[0])) { resolve_jump(f, oi); continue; }
            // constant target: a computed jump that propagation resolved
            const Rva rva = image_rva(&f->prog->img, f->vals.data[op.src[0]].c);
            if (rva == RVA_NONE) continue;
            PirIndirect* r = vec_push(&f->indirect);
            if (!r) return;
            *r = PirIndirect{ op.addr, f->ind_targets.count, 1, 0, 0, NONE };
            vec_push(&f->ind_targets, rva);
            continue;
        }
        if (op.kind == P_CALL && op.addr != RVA_NONE && op.nsrc >= 1) {
            const u32 tgt = pir_srcs(f, &op)[0];
            if (!pir_is_int(f, tgt)) continue;
            // an indirect call instruction whose target is now a known constant
            const u32 ii = an_insn_at(f->an, op.addr);
            if (ii == NONE || f->an->insns[ii].flow != FLOW_CALL_IND) continue;
            if (f->an->insns[ii].target != RVA_NONE) continue;          // call [slot]: the analysis knows the slot
            const Rva rva = image_rva(&f->prog->img, f->vals.data[tgt].c);
            if (rva == RVA_NONE || !image_is_exec(&f->prog->img, rva)) continue;
            PirIndirect* r = vec_push(&f->indirect);
            if (!r) return;
            *r = PirIndirect{ op.addr, f->ind_targets.count, 1, 1, 0, NONE };
            vec_push(&f->ind_targets, rva);
        }
    }
}
