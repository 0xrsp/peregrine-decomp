// Data-flow passes on SSA (DESIGN.md §6.6 step 3), iterated to a fixpoint: copy / constant propagation, constant
// folding and algebraic rules, sub-register narrowing (TRUNC / INSERT / ZEXT), flag folding (a flags producer +
// condition become one comparison), store-to-load forwarding, loads from read-only data, dead code elimination.
#include "ir/pir.h"
#include "decomp/decomp.h"
#include <stdlib.h>
#include <string.h>

// Pass-local arrays come from the decompiler's arena (zeroed; dropped by restoring its mark when the pass ends): the
// passes run many times per function, and heap allocations were a visible part of their cost.
static Arena* scratch(PirFunc* f) { return &f->dc->arena; }

// ---- inserting ops ----

u32 pir_new_op_before(PirFunc* f, u32 anchor, u16 kind, u8 size, const u32* srcs, u32 nsrc) {
    const u32 dst = pir_new_val(f, V_SSA, size, NONE);
    const u32 op = pir_op(f, kind, size, dst, srcs, nsrc);
    if (op == NONE) return NONE;
    f->ops.data[op].block = f->ops.data[anchor].block;
    f->ops.data[op].addr = f->ops.data[anchor].addr;
    f->vals.data[dst].def = op;
    vec_push(&f->pending, anchor);
    vec_push(&f->pending, op);
    return dst;
}

void pir_apply_inserts(PirFunc* f) {
    if (!f->pending.count) return;
    const u32 nops = f->ops.count;
    const u32 npairs = f->pending.count / 2;
    Arena* A = scratch(f);
    const u64 mark = A->used;
    u32* head = arena_push_array<u32>(A, nops ? nops : 1);
    u32* tail = arena_push_array<u32>(A, nops ? nops : 1);
    u32* next = arena_push_array<u32>(A, npairs + 1);
    if (!head || !tail || !next) { A->used = mark; return; }
    for (u32 i = 0; i < nops; ++i) head[i] = NONE;
    for (u32 p = 0; p < npairs; ++p) {
        const u32 anchor = f->pending.data[2 * p];
        next[p] = NONE;
        if (head[anchor] == NONE) head[anchor] = p;
        else next[tail[anchor]] = p;
        tail[anchor] = p;
    }
    Vec<u32> order = {};
    vec_reserve(&order, f->order.count + npairs);
    // An inserted op may itself be an anchor (inserted before an inserted op): emit recursively, depth-first.
    u32 stack[64];
    for (u32 b = 0; b < f->blocks.count; ++b) {
        PirBlock& B = f->blocks.data[b];
        const u32 first = order.count;
        for (u32 k = 0; k < B.count; ++k) {
            const u32 oi = f->order.data[B.first + k];
            u32 sp = 0;
            stack[sp++] = oi;
            // emit inserted ops (and their own inserts) before oi
            u32 out[64];
            u32 nout = 0;
            while (sp && nout < 64) {
                const u32 x = stack[--sp];
                out[nout++] = x;
                // push inserts of x in reverse so they come out in order (we reverse `out` below)
                u32 tmp[32];
                u32 nt = 0;
                for (u32 p = x < nops ? head[x] : NONE; p != NONE && nt < 32; p = next[p]) tmp[nt++] = f->pending.data[2 * p + 1];
                for (u32 t = 0; t < nt && sp < 64; ++t) stack[sp++] = tmp[t];
            }
            for (u32 i = nout; i-- > 0;) vec_push(&order, out[i]);
        }
        B.first = first;
        B.count = order.count - first;
    }
    vec_free(&f->order);
    f->order = order;
    f->pending.count = 0;
    A->used = mark;
}

// ---- helpers ----

static u32 vsz(const PirFunc* f, u32 v) { return f->vals.data[v].size; }
static bool is_c(const PirFunc* f, u32 v) { return pir_is_int(f, v); }
static u64 cv(const PirFunc* f, u32 v) { return f->vals.data[v].c; }

static u32 resolve(PirFunc* f, u32 v) {
    for (u32 i = 0; i < 64 && v != NONE; ++i) {
        const PirOp* d = pir_def(f, v);
        if (!d || d->kind != P_COPY || d->src[0] == NONE || d->src[0] == v) break;
        if (vsz(f, d->src[0]) != vsz(f, v)) break;
        v = d->src[0];
    }
    return v;
}

static bool is_bool(PirFunc* f, u32 v) {
    if (vsz(f, v) != 1) return false;
    if (is_c(f, v)) return cv(f, v) <= 1;
    const PirOp* d = pir_def(f, v);
    return d && (pir_is_compare(d->kind) || d->kind == P_COND || d->kind == P_LNOT || d->kind == P_LAND || d->kind == P_LOR);
}

static PirOp* op_at(PirFunc* f, u32 oi) { return &f->ops.data[oi]; }

static bool set2(PirFunc* f, u32 oi, u16 kind, u32 a, u32 b, u16 aux2 = 0) {
    PirOp* op = op_at(f, oi);
    op->kind = kind;
    op->nsrc = b == NONE ? 1 : 2;
    op->src[0] = a;
    op->src[1] = b;
    op->src[2] = NONE;
    op->aux2 = aux2;
    return true;
}

static bool to_copy(PirFunc* f, u32 oi, u32 v) { return set2(f, oi, P_COPY, v, NONE); }
static bool to_const(PirFunc* f, u32 oi, u64 c) { return to_copy(f, oi, pir_const(f, c, op_at(f, oi)->size)); }

static u32 mk(PirFunc* f, u32 anchor, u16 kind, u8 size, u32 a, u32 b = NONE, u16 aux2 = 0) {
    const u32 s[2] = { a, b };
    const u32 v = pir_new_op_before(f, anchor, kind, size, s, b == NONE ? 1 : 2);
    if (v != NONE) f->ops.data[f->vals.data[v].def].aux2 = aux2;
    return v;
}

u32 pir_peel_low(PirFunc* f, u32 v, u32 max_size) {
    for (u32 i = 0; i < 8; ++i) {
        const PirOp* d = pir_def(f, v);
        if (!d) break;
        if (d->kind == P_ZEXT) v = d->src[0];
        else if (d->kind == P_INSERT && d->aux2 == 0 && vsz(f, d->src[1]) <= max_size) { v = d->src[1]; break; }
        else if (d->kind == P_INSERT && d->aux2 == 0) v = d->src[1];
        else break;
        if (vsz(f, v) <= max_size) break;
    }
    return v;
}

// Value of `v` narrowed to `size` bytes (low part), without new ops when possible.
static u32 narrow(PirFunc* f, u32 anchor, u32 v, u32 size) {
    if (vsz(f, v) == size) return v;
    if (is_c(f, v)) return pir_const(f, cv(f, v), (u8)size);
    if (const PirOp* d = pir_def(f, v)) {
        if ((d->kind == P_ZEXT || d->kind == P_SEXT) && vsz(f, d->src[0]) == size) return d->src[0];
        if (d->kind == P_INSERT && d->aux2 == 0 && vsz(f, d->src[1]) == size) return d->src[1];
    }
    if (vsz(f, v) < size) return mk(f, anchor, P_ZEXT, (u8)size, v);
    return mk(f, anchor, P_TRUNC, (u8)size, v, NONE, 0);
}

static bool fold_bin(u16 k, u64 x, u64 y, u32 size, u64* r) {
    const u64 m = pir_mask(size);
    const u32 bits = size * 8;
    x &= m;
    switch (k) {
        case P_ADD: *r = x + y; break;
        case P_SUB: *r = x - y; break;
        case P_MUL: *r = x * y; break;
        case P_AND: *r = x & y; break;
        case P_OR: *r = x | y; break;
        case P_XOR: *r = x ^ y; break;
        case P_SHL: *r = y >= bits ? 0 : x << y; break;
        case P_SHR: *r = y >= bits ? 0 : x >> y; break;
        case P_SAR: *r = (u64)(pir_sext(x, size) >> (y >= bits ? bits - 1 : y)); break;
        case P_ROL: { const u32 n = (u32)(y % bits); *r = n ? (x << n) | (x >> (bits - n)) : x; break; }
        case P_ROR: { const u32 n = (u32)(y % bits); *r = n ? (x >> n) | (x << (bits - n)) : x; break; }
        case P_UDIV: if (!(y & m)) return false; *r = x / (y & m); break;
        case P_UREM: if (!(y & m)) return false; *r = x % (y & m); break;
        case P_SDIV: {
            const i64 a = pir_sext(x, size), b = pir_sext(y, size);
            if (!b || (b == -1 && a == pir_sext(1ull << (bits - 1), size))) return false;
            *r = (u64)(a / b);
            break;
        }
        case P_SREM: {
            const i64 a = pir_sext(x, size), b = pir_sext(y, size);
            if (!b || b == -1) return false;
            *r = (u64)(a % b);
            break;
        }
        default: return false;
    }
    *r &= m;
    return true;
}

static bool fold_cmp(u16 k, u64 x, u64 y, u32 size, u64* r) {
    x &= pir_mask(size);
    y &= pir_mask(size);
    const i64 sx = pir_sext(x, size), sy = pir_sext(y, size);
    switch (k) {
        case P_EQ: *r = x == y; break;
        case P_NE: *r = x != y; break;
        case P_ULT: *r = x < y; break;
        case P_ULE: *r = x <= y; break;
        case P_UGT: *r = x > y; break;
        case P_UGE: *r = x >= y; break;
        case P_SLT: *r = sx < sy; break;
        case P_SLE: *r = sx <= sy; break;
        case P_SGT: *r = sx > sy; break;
        case P_SGE: *r = sx >= sy; break;
        default: return false;
    }
    return true;
}

static u16 swap_cmp(u16 k) {
    switch (k) {
        case P_ULT: return P_UGT; case P_UGT: return P_ULT; case P_ULE: return P_UGE; case P_UGE: return P_ULE;
        case P_SLT: return P_SGT; case P_SGT: return P_SLT; case P_SLE: return P_SGE; case P_SGE: return P_SLE;
        default: return k;
    }
}

// v = zext(gt) - zext(lt), the three-way compare of x and y that vb_cmp3 (ir/vl.cpp) builds: gt is x > y (SGT, or
// float `y < x` / `!(x <= y)`), lt is x < y (SLT, or float `x < y` / `!(y <= x)`); at most one holds. *fl: float.
static bool cmp3_parts(PirFunc* f, u32 v, u32* gt, u32* lt, u32* x, u32* y, bool* fl) {
    const PirOp* d = pir_def(f, v);
    if (!d || d->kind != P_SUB || d->nsrc != 2) return false;
    const PirOp* za = pir_def(f, d->src[0]);
    const PirOp* zb = pir_def(f, d->src[1]);
    if (!za || !zb || za->kind != P_ZEXT || zb->kind != P_ZEXT) return false;
    // (x, y) a relation stands for: kind 0 int, 1 float; `greater`: the gt side
    auto rel = [&](u32 c, bool greater, u32* rx, u32* ry, u8* kind) {
        const PirOp* o = pir_def(f, c);
        if (!o || vsz(f, c) != 1) return false;
        if (o->kind == P_LNOT) {
            const PirOp* le = pir_def(f, o->src[0]);
            if (!le || le->kind != P_FLE) return false;
            *kind = 1;
            *rx = greater ? le->src[0] : le->src[1];
            *ry = greater ? le->src[1] : le->src[0];
            return true;
        }
        if (o->kind == (greater ? P_SGT : P_SLT)) { *kind = 0; *rx = o->src[0]; *ry = o->src[1]; return true; }
        if (o->kind == P_FLT) {
            *kind = 1;
            *rx = greater ? o->src[1] : o->src[0];
            *ry = greater ? o->src[0] : o->src[1];
            return true;
        }
        return false;
    };
    u32 x1, y1, x2, y2;
    u8 k1, k2;
    if (!rel(za->src[0], true, &x1, &y1, &k1) || !rel(zb->src[0], false, &x2, &y2, &k2)) return false;
    if (x1 != x2 || y1 != y2 || k1 != k2) return false;
    *gt = za->src[0];
    *lt = zb->src[0];
    *x = x1;
    *y = y1;
    *fl = k1 == 1;
    return true;
}

static u16 negate_cmp(u16 k) {
    switch (k) {
        case P_EQ: return P_NE; case P_NE: return P_EQ;
        case P_FEQ: return P_FNE; case P_FNE: return P_FEQ;        // (C == / != on floats: exact inverses, NaN included)
        case P_ULT: return P_UGE; case P_UGE: return P_ULT; case P_ULE: return P_UGT; case P_UGT: return P_ULE;
        case P_SLT: return P_SGE; case P_SGE: return P_SLT; case P_SLE: return P_SGT; case P_SGT: return P_SLE;
        default: return 0;
    }
}

// v == x * k for a constant k (x * c, x << c, or v itself with k = 1).
static bool linear(PirFunc* f, u32 v, u32* x, u64* k) {
    const PirOp* d = pir_def(f, v);
    if (d && d->kind == P_MUL && pir_is_int(f, d->src[1])) { *x = d->src[0]; *k = f->vals.data[d->src[1]].c; return true; }
    if (d && d->kind == P_SHL && pir_is_int(f, d->src[1]) && f->vals.data[d->src[1]].c < 63) {
        *x = d->src[0];
        *k = 1ull << f->vals.data[d->src[1]].c;
        return true;
    }
    *x = v;
    *k = 1;
    return !pir_is_const(f, v);
}

static bool is_commutative(u16 k) {
    return k == P_ADD || k == P_MUL || k == P_AND || k == P_OR || k == P_XOR || k == P_EQ || k == P_NE;
}

// ---- flags ----

static bool cmp_to(PirFunc* f, u32 oi, u16 k, u32 a, u32 b) {
    if (a == NONE || b == NONE) return false;
    return set2(f, oi, k, a, b);
}

// a and b are the same value: equal ids, or two reads of one register before CSE merged them.
static bool same_value(PirFunc* f, u32 a, u32 b) {
    a = resolve(f, a);
    b = resolve(f, b);
    if (a == b || (is_c(f, a) && is_c(f, b) && cv(f, a) == cv(f, b))) return true;
    const PirOp* x = pir_def(f, a);
    const PirOp* y = pir_def(f, b);
    return x && y && x->kind == y->kind && (x->kind == P_TRUNC || x->kind == P_ZEXT || x->kind == P_SEXT) &&
           x->src[0] == y->src[0] && x->aux2 == y->aux2 && x->size == y->size;
}

static u32 mk_cond(PirFunc* f, u32 anchor, u8 cc, u32 flags) {
    const u32 v = mk(f, anchor, P_COND, 1, flags);
    if (v != NONE) f->ops.data[f->vals.data[v].def].aux = cc;
    return v;
}

static u32 mk_intrin(PirFunc* f, u32 anchor, const char* name, u8 size, u32 a, u32 b, u32 c = NONE) {
    const u32 s[3] = { a, b, c };
    const u32 v = pir_new_op_before(f, anchor, P_INTRIN, size, s, c == NONE ? 2 : 3);
    if (v != NONE) f->ops.data[f->vals.data[v].def].aux2 = (u16)pir_name(f, name);
    return v;
}

// The product a * b (size s) does not fit in s bytes (`fits`: does fit): unsigned (mul) or signed (imul). NONE when not
// expressible.
static u32 mul_overflow(PirFunc* f, u32 oi, bool sign, bool fits, u32 a, u32 b) {
    const u32 s = vsz(f, a);
    if (s > 8 || vsz(f, b) != s) return NONE;
    if (is_c(f, a)) { const u32 t = a; a = b; b = t; }
    const u64 m = pir_mask(s);
    const u16 ne = fits ? P_EQ : P_NE;
    if (is_c(f, b)) {
        // multiplication by a constant k: a range check on a (C division truncates toward zero)
        if (!sign) {
            const u64 k = cv(f, b) & m;
            if (k <= 1) return pir_const(f, fits, 1);
            return mk(f, oi, fits ? P_ULE : P_UGT, 1, a, pir_const(f, m / k, (u8)s));
        }
        const i64 k = pir_sext(cv(f, b), s);
        const i64 max = (i64)(m >> 1), min = -max - 1;
        if (k == 0 || k == 1) return pir_const(f, fits, 1);
        if (k == -1) return mk(f, oi, ne, 1, a, pir_const(f, (u64)min, (u8)s));
        if (k > 1) {
            const u32 hi = mk(f, oi, fits ? P_SLE : P_SGT, 1, a, pir_const(f, (u64)(max / k), (u8)s));
            const u32 lo = mk(f, oi, fits ? P_SGE : P_SLT, 1, a, pir_const(f, (u64)(min / k), (u8)s));
            return mk(f, oi, fits ? P_LAND : P_LOR, 1, hi, lo);
        }
    }
    if (s == 8) {
        // the high half of the 128-bit product: nonzero (unsigned), or not the sign of the low half (signed)
        if (!sign) return mk(f, oi, ne, 1, mk_intrin(f, oi, "__umulh", 8, a, b), pir_const(f, 0, 8));
        const u32 lo = mk(f, oi, P_SAR, 8, mk(f, oi, P_MUL, 8, a, b), pir_const(f, 63, 1));
        return mk(f, oi, ne, 1, mk_intrin(f, oi, "__mulh", 8, a, b), lo);
    }
    // the double-width product against the range of s bytes
    const u16 ext = sign ? P_SEXT : P_ZEXT;
    const u32 w = 2 * s;
    const u32 p = mk(f, oi, P_MUL, (u8)w, mk(f, oi, ext, (u8)w, a), mk(f, oi, ext, (u8)w, b));
    if (!sign) return mk(f, oi, fits ? P_ULE : P_UGT, 1, p, pir_const(f, m, (u8)w));
    return mk(f, oi, ne, 1, p, mk(f, oi, P_SEXT, (u8)w, mk(f, oi, P_TRUNC, (u8)s, p)));
}

// A condition on flags merged by a phi (the flags of several predecessors, e.g. a loop rotated around its test):
// the condition in each predecessor instead, merged by a boolean phi. Only phis of flags producers (and itself).
static bool fold_cond_phi(PirFunc* f, u32 oi, u32 flags) {
    const u32 phi_op = f->vals.data[flags].def;
    const PirOp* ph = op_at(f, phi_op);         // not kept across mk_cond (ops grow)
    const PirBlock& B = f->blocks.data[ph->block];
    const u32 n = ph->nsrc;
    if (n < 2 || n != B.npred || n > 64) return false;
    const u32* s = pir_srcs(f, ph);
    for (u32 i = 0; i < n; ++i) {
        if (s[i] == flags) continue;
        const PirOp* d = pir_def(f, s[i]);
        if (!d || d->kind != P_FLAGS) return false;
        const PirBlock& P = f->blocks.data[f->preds.data[B.pred + i]];
        if (!P.count || !pir_is_terminator(f->ops.data[f->order.data[P.first + P.count - 1]].kind)) return false;
    }
    const u8 cc = op_at(f, oi)->aux;
    u32 args[64];
    for (u32 i = 0; i < n; ++i) {
        const u32 v = pir_srcs(f, &f->ops.data[phi_op])[i];
        if (v == flags) { args[i] = NONE; continue; }
        const PirBlock& P = f->blocks.data[f->preds.data[B.pred + i]];
        args[i] = mk_cond(f, f->order.data[P.first + P.count - 1], cc, v);
        if (args[i] == NONE) return false;
    }
    const u32 nb = pir_new_op_before(f, phi_op, P_PHI, 1, args, n);
    if (nb == NONE) return false;
    PirOp* np = &f->ops.data[f->vals.data[nb].def];
    u32* ns = pir_srcs_mut(f, np);
    for (u32 i = 0; i < n; ++i)
        if (ns[i] == NONE) ns[i] = nb;
    return to_copy(f, oi, nb);
}

static bool fold_cond(PirFunc* f, u32 oi) {
    PirOp* op = op_at(f, oi);
    const u8 cc = op->aux;
    const PirOp* fl = pir_def(f, op->src[0]);
    if (fl && fl->kind == P_PHI) return fold_cond_phi(f, oi, op->src[0]);
    if (!fl || fl->kind != P_FLAGS) return false;
    const u8 kind = fl->aux;
    const u32 a = fl->src[0], b = fl->src[1], prev = fl->src[2];
    const bool cf_cc = cc == CC_B || cc == CC_AE || cc == CC_BE || cc == CC_A;
    if (a == NONE && kind != FK_UNKNOWN) return false;
    auto zero = [&](u32 v) { return pir_const(f, 0, (u8)vsz(f, v)); };
    auto retarget = [&]() {
        if (prev == NONE) return false;
        op_at(f, oi)->src[0] = prev;
        return true;
    };
    switch (kind) {
        case FK_SUB:
            switch (cc) {
                case CC_E: return cmp_to(f, oi, P_EQ, a, b);
                case CC_NE: return cmp_to(f, oi, P_NE, a, b);
                case CC_B: return cmp_to(f, oi, P_ULT, a, b);
                case CC_AE: return cmp_to(f, oi, P_UGE, a, b);
                case CC_BE: return cmp_to(f, oi, P_ULE, a, b);
                case CC_A: return cmp_to(f, oi, P_UGT, a, b);
                case CC_L: return cmp_to(f, oi, P_SLT, a, b);
                case CC_GE: return cmp_to(f, oi, P_SGE, a, b);
                case CC_LE: return cmp_to(f, oi, P_SLE, a, b);
                case CC_G: return cmp_to(f, oi, P_SGT, a, b);
                case CC_S: case CC_NS: {
                    const u32 r = mk(f, oi, P_SUB, (u8)vsz(f, a), a, b);
                    return cmp_to(f, oi, cc == CC_S ? P_SLT : P_SGE, r, zero(a));
                }
                default: return false;
            }
        case FK_DEC: case FK_INC: {
            if (cf_cc) return cc == CC_B || cc == CC_AE ? retarget() : false;
            const u32 s = vsz(f, a);
            // inc / dec set ZF SF OF like add / sub with 1: compare a against the constant
            const u64 one = 1;
            const bool dec = kind == FK_DEC;
            switch (cc) {
                case CC_E: return cmp_to(f, oi, P_EQ, a, pir_const(f, dec ? one : (u64)-1, (u8)s));
                case CC_NE: return cmp_to(f, oi, P_NE, a, pir_const(f, dec ? one : (u64)-1, (u8)s));
                case CC_L: return cmp_to(f, oi, P_SLT, a, pir_const(f, dec ? one : (u64)-1, (u8)s));
                case CC_GE: return cmp_to(f, oi, P_SGE, a, pir_const(f, dec ? one : (u64)-1, (u8)s));
                case CC_LE: return cmp_to(f, oi, P_SLE, a, pir_const(f, dec ? one : (u64)-1, (u8)s));
                case CC_G: return cmp_to(f, oi, P_SGT, a, pir_const(f, dec ? one : (u64)-1, (u8)s));
                case CC_S: case CC_NS: {
                    const u32 r = mk(f, oi, dec ? P_SUB : P_ADD, (u8)s, a, pir_const(f, 1, (u8)s));
                    return cmp_to(f, oi, cc == CC_S ? P_SLT : P_SGE, r, zero(a));
                }
                default: return false;
            }
        }
        case FK_ADD: {
            const u32 s = vsz(f, a);
            if (cc == CC_E || cc == CC_NE || cc == CC_S || cc == CC_NS || cc == CC_B || cc == CC_AE) {
                const u32 r = mk(f, oi, P_ADD, (u8)s, a, b);
                switch (cc) {
                    case CC_E: return cmp_to(f, oi, P_EQ, r, zero(a));
                    case CC_NE: return cmp_to(f, oi, P_NE, r, zero(a));
                    case CC_S: return cmp_to(f, oi, P_SLT, r, zero(a));
                    case CC_NS: return cmp_to(f, oi, P_SGE, r, zero(a));
                    case CC_B: return cmp_to(f, oi, P_ULT, r, a);
                    default: return cmp_to(f, oi, P_UGE, r, a);
                }
            }
            if (b != NONE && is_c(f, b)) {
                const i64 c = pir_sext(cv(f, b), s);
                if (c == pir_sext(1ull << (s * 8 - 1), s)) return false;
                const u32 nc = pir_const(f, (u64)-c, (u8)s);
                switch (cc) {
                    case CC_L: return cmp_to(f, oi, P_SLT, a, nc);
                    case CC_GE: return cmp_to(f, oi, P_SGE, a, nc);
                    case CC_LE: return cmp_to(f, oi, P_SLE, a, nc);
                    case CC_G: return cmp_to(f, oi, P_SGT, a, nc);
                    default: return false;
                }
            }
            return false;
        }
        case FK_LOGIC: case FK_RESULT: {
            switch (cc) {
                case CC_E: return cmp_to(f, oi, P_EQ, a, zero(a));
                case CC_NE: return cmp_to(f, oi, P_NE, a, zero(a));
                case CC_S: return cmp_to(f, oi, P_SLT, a, zero(a));
                case CC_NS: return cmp_to(f, oi, P_SGE, a, zero(a));
                default: break;
            }
            if (kind == FK_RESULT) return false;
            switch (cc) {
                case CC_L: return cmp_to(f, oi, P_SLT, a, zero(a));
                case CC_GE: return cmp_to(f, oi, P_SGE, a, zero(a));
                case CC_LE: return cmp_to(f, oi, P_SLE, a, zero(a));
                case CC_G: return cmp_to(f, oi, P_SGT, a, zero(a));
                case CC_BE: return cmp_to(f, oi, P_EQ, a, zero(a));
                case CC_A: return cmp_to(f, oi, P_NE, a, zero(a));
                case CC_B: case CC_O: return to_const(f, oi, 0);
                case CC_AE: case CC_NO: return to_const(f, oi, 1);
                default: return false;
            }
        }
        case FK_NEG:
            switch (cc) {
                case CC_E: case CC_AE: return cmp_to(f, oi, P_EQ, a, zero(a));
                case CC_NE: case CC_B: return cmp_to(f, oi, P_NE, a, zero(a));
                case CC_S: case CC_NS: {
                    const u32 r = mk(f, oi, P_NEG, (u8)vsz(f, a), a);
                    return cmp_to(f, oi, cc == CC_S ? P_SLT : P_SGE, r, zero(a));
                }
                default: return false;
            }
        case FK_FCMP:
            switch (cc) {
                case CC_E: return cmp_to(f, oi, P_FEQ, a, b);
                case CC_NE: return cmp_to(f, oi, P_FNE, a, b);
                case CC_B: return cmp_to(f, oi, P_FLT, a, b);
                case CC_AE: return cmp_to(f, oi, P_FLE, b, a);
                case CC_BE: return cmp_to(f, oi, P_FLE, a, b);
                case CC_A: return cmp_to(f, oi, P_FLT, b, a);
                case CC_P: return cmp_to(f, oi, P_FUNORD, a, b);
                case CC_NP: {
                    const u32 r = mk(f, oi, P_FUNORD, 1, a, b);
                    return set2(f, oi, P_LNOT, r, NONE);
                }
                default: return false;
            }
        case FK_CF:
            if (cc == CC_B) return to_copy(f, oi, a);
            if (cc == CC_AE) return set2(f, oi, P_LNOT, a, NONE);
            return cf_cc ? false : retarget();
        case FK_UMUL: case FK_SMUL: {
            // CF = OF = the product does not fit; ZF / SF / PF are undefined
            if (cc != CC_B && cc != CC_AE && cc != CC_O && cc != CC_NO) return false;
            const u32 ov = b == NONE ? NONE : mul_overflow(f, oi, kind == FK_SMUL, cc == CC_AE || cc == CC_NO, a, b);
            return ov != NONE && to_copy(f, oi, ov);
        }
        case FK_ADC: case FK_SBB: {
            if (b == NONE || prev == NONE) return false;
            const bool sbb = kind == FK_SBB;
            const u32 s = vsz(f, a);
            if (cc == CC_B || cc == CC_AE) {
                if (sbb && same_value(f, a, b)) return retarget();  // sbb x, x: the borrow out is the borrow in
                const u32 c = mk_cond(f, oi, CC_B, prev);
                u32 v;
                if (sbb) {
                    // borrow: a < b, or a == b with a borrow in
                    v = mk(f, oi, P_LOR, 1, mk(f, oi, P_ULT, 1, a, b), mk(f, oi, P_LAND, 1, mk(f, oi, P_EQ, 1, a, b), c));
                } else {
                    // carry: r = a + b + c wrapped below a, or r == a with a carry in
                    const u32 r = mk(f, oi, P_ADD, (u8)s, mk(f, oi, P_ADD, (u8)s, a, b), s == 1 ? c : mk(f, oi, P_ZEXT, (u8)s, c));
                    v = mk(f, oi, P_LOR, 1, mk(f, oi, P_ULT, 1, r, a), mk(f, oi, P_LAND, 1, c, mk(f, oi, P_EQ, 1, r, a)));
                }
                return cc == CC_B ? to_copy(f, oi, v) : set2(f, oi, P_LNOT, v, NONE);
            }
            if (cc != CC_E && cc != CC_NE && cc != CC_S && cc != CC_NS) return false;
            const u32 c = mk_cond(f, oi, CC_B, prev);
            const u32 cz = s == 1 ? c : mk(f, oi, P_ZEXT, (u8)s, c);
            const u16 k = sbb ? P_SUB : P_ADD;
            const u32 r = mk(f, oi, k, (u8)s, mk(f, oi, k, (u8)s, a, b), cz);
            const u16 ck = cc == CC_E ? P_EQ : cc == CC_NE ? P_NE : cc == CC_S ? P_SLT : P_SGE;
            return cmp_to(f, oi, ck, r, zero(a));
        }
        case FK_ZERO:
            if (cc == CC_E) return cmp_to(f, oi, P_EQ, a, zero(a));
            if (cc == CC_NE) return cmp_to(f, oi, P_NE, a, zero(a));
            return false;
        case FK_CMPSTR: {
            // pcmpistri / pcmpistrm: CF = result nonzero, ZF / SF = a null in s1 / s0, OF = result bit 0
            const char* nm = nullptr;
            switch (cc) {
                case CC_B: case CC_AE: nm = "_mm_cmpistrc"; break;
                case CC_E: case CC_NE: nm = "_mm_cmpistrz"; break;
                case CC_S: case CC_NS: nm = "_mm_cmpistrs"; break;
                case CC_O: case CC_NO: nm = "_mm_cmpistro"; break;
                case CC_A: case CC_BE: nm = "_mm_cmpistra"; break;          // CF = 0 and ZF = 0
                default: return false;
            }
            if (b == NONE || prev == NONE) return false;
            const u32 v = mk_intrin(f, oi, nm, 4, a, b, prev);          // int
            if (v == NONE) return false;
            const bool neg = cc == CC_AE || cc == CC_NE || cc == CC_NS || cc == CC_NO || cc == CC_BE;
            return cmp_to(f, oi, neg ? P_EQ : P_NE, v, pir_const(f, 0, 4));
        }
        default: return false;
    }
}

// ---- memory ----

static bool disjoint(PirFunc* f, u32 a1, u32 s1, u32 a2, u32 s2) {
    const bool st1 = pir_is_stack_const(f, a1), st2 = pir_is_stack_const(f, a2);
    const bool c1 = is_c(f, a1), c2 = is_c(f, a2);
    if ((st1 && c2) || (c1 && st2)) return true;                    // stack vs global
    if ((st1 && st2) || (c1 && c2)) {
        const i64 x = (i64)cv(f, a1), y = (i64)cv(f, a2);
        return x + (i64)s1 <= y || y + (i64)s2 <= x;
    }
    // same base register + different constant offsets
    const PirOp* d1 = pir_def(f, a1);
    const PirOp* d2 = pir_def(f, a2);
    u32 b1 = a1, b2 = a2;
    i64 o1 = 0, o2 = 0;
    if (d1 && d1->kind == P_ADD && is_c(f, d1->src[1])) { b1 = d1->src[0]; o1 = pir_sext(cv(f, d1->src[1]), vsz(f, a1)); }
    if (d2 && d2->kind == P_ADD && is_c(f, d2->src[1])) { b2 = d2->src[0]; o2 = pir_sext(cv(f, d2->src[1]), vsz(f, a2)); }
    if (b1 == b2) return o1 + (i64)s1 <= o2 || o2 + (i64)s2 <= o1;
    return false;
}

bool pir_disjoint(PirFunc* f, u32 a1, u32 s1, u32 a2, u32 s2) { return disjoint(f, a1, s1, a2, s2); }

static bool readonly_addr(PirFunc* f, u64 va, u32 size);
bool pir_readonly(PirFunc* f, u32 addr, u32 size) { return is_c(f, addr) && readonly_addr(f, cv(f, addr), size); }

static bool same_addr(PirFunc* f, u32 a1, u32 a2) {
    if (a1 == a2) return true;
    if (pir_is_const(f, a1) && pir_is_const(f, a2))
        return cv(f, a1) == cv(f, a2) && f->vals.data[a1].vf == f->vals.data[a2].vf;
    return false;
}

static bool readonly_addr(PirFunc* f, u64 va, u32 size) {
    if (f->vm) return false;                        // bytecode: constant addresses are linear memory / object slots
    const Image* img = &f->prog->img;
    const Rva rva = image_rva(img, va);
    if (rva == RVA_NONE || rva + size > img->mem_size) return false;
    const Segment* s = image_segment_at(img, rva);
    if (!s || (s->flags & SEG_WRITE)) return false;
    for (u32 i = 0; i < img->import_count; ++i) {
        const Rva iat = img->imports[i].iat;
        if (rva < iat + 8 && iat < rva + size) return false;
    }
    // relocated pointer slots are fine to read (preferred base), but a load from inside code is suspicious
    return !(s->flags & SEG_EXEC);
}

static bool simplify_load(PirFunc* f, u32 oi) {
    PirOp* op = op_at(f, oi);
    const u32 addr = op->src[0], size = op->size;
    if (op->aux) return false;                                      // fs: / gs:
    if (is_c(f, addr) && size <= 8 && readonly_addr(f, cv(f, addr), size)) {
        u64 v = 0;
        memcpy(&v, f->prog->img.mem + image_rva(&f->prog->img, cv(f, addr)), size);
        return to_const(f, oi, v);
    }
    // store-to-load forwarding along the memory chain
    u32 m = op->src[1];
    for (u32 step = 0; step < 32 && m != NONE; ++step) {
        const PirOp* d = pir_def(f, m);
        if (!d) return false;
        if (d->kind == P_STORE) {
            const u32 sa = d->src[0], sv = d->src[1];
            if (same_addr(f, sa, addr) && vsz(f, sv) == size && !d->aux) {
                // CIL: a float stored and read back as an integer (or the reverse) is a reinterpretation (wasm: its own ops)
                auto isf = [&](u32 v) {                     // flagged by the front end, or a version of a float variable
                    const PirVal& x = f->vals.data[v];
                    return (x.vf & VF_FLOAT) || (x.loc != NONE && (f->vals.data[f->locs.data[x.loc].val].vf & VF_FLOAT));
                };
                const bool fs = isf(sv), fl = op->dst != NONE && isf(op->dst);
                if (f->vm && f->an->funcs[f->func].isa == ISA_CIL && fs != fl && (size == 4 || size == 8)) {
                    static const char* const RI[2][2] = { { "__int_as_float", "__float_as_int" }, { "__longlong_as_double", "__double_as_longlong" } };
                    const u16 nm = (u16)pir_name(f, RI[size == 8][fs]);
                    set2(f, oi, P_INTRIN, sv, NONE, nm);
                    return true;
                }
                return to_copy(f, oi, sv);
            }
            if (!disjoint(f, sa, vsz(f, sv), addr, size)) return false;
            m = d->src[2];
            continue;
        }
        return false;                                               // call, phi, intrinsic: stop
    }
    return false;
}

// ---- the rules ----

static bool simplify(PirFunc* f, u32 oi, const u32* uses, u32 nuses) {
    auto single = [&](u32 v) { return v < nuses && uses[v] == 1; };
    PirOp* op = op_at(f, oi);
    if (op->flags & OPF_DEAD) return false;
    bool changed = false;
    {
        u32* s = pir_srcs_mut(f, op);
        for (u32 k = 0; k < op->nsrc; ++k) {
            if (s[k] == NONE) continue;
            const u32 r = resolve(f, s[k]);
            if (r != s[k]) { s[k] = r; changed = true; }
        }
    }
    if (op->nsrc > 3 && op->kind != P_PHI) return changed;
    const u32 a = op->nsrc > 0 ? op->src[0] : NONE;
    const u32 b = op->nsrc > 1 ? op->src[1] : NONE;
    const u32 c = op->nsrc > 2 ? op->src[2] : NONE;
    const u32 sz = op->size;
    const u16 k = op->kind;

    switch (k) {
        case P_PHI: {
            const u32* s = pir_srcs(f, op);
            u32 uniq = NONE;
            for (u32 i = 0; i < op->nsrc; ++i) {
                if (s[i] == op->dst) continue;
                if (uniq == NONE) uniq = s[i];
                else if (s[i] != uniq && !(is_c(f, s[i]) && is_c(f, uniq) && cv(f, s[i]) == cv(f, uniq))) return changed;
            }
            op->src[0] = uniq;
            op->src[1] = op->src[2] = NONE;
            op->nsrc = uniq == NONE ? 0 : 1;
            op->kind = uniq == NONE ? P_UNDEF : P_COPY;      // only self references: undefined
            return true;
        }
        case P_COND: return fold_cond(f, oi) || changed;
        case P_LOAD: return simplify_load(f, oi) || changed;

        case P_ADD: case P_SUB: case P_MUL: case P_AND: case P_OR: case P_XOR: case P_SHL: case P_SHR: case P_SAR:
        case P_ROL: case P_ROR: case P_UDIV: case P_SDIV: case P_UREM: case P_SREM: {
            if (a == NONE || b == NONE) return changed;
            u64 r;
            if (is_c(f, a) && is_c(f, b) && sz <= 8 && fold_bin(k, cv(f, a), cv(f, b), sz, &r)) return to_const(f, oi, r);
            if (is_commutative(k) && is_c(f, a) && !is_c(f, b)) { set2(f, oi, k, b, a); return true; }
            // stack address arithmetic
            if ((k == P_ADD || k == P_SUB) && pir_is_stack_const(f, a) && is_c(f, b)) {
                const i64 d = pir_sext(cv(f, b), vsz(f, b));
                return to_copy(f, oi, pir_stack_const(f, (i64)cv(f, a) + (k == P_ADD ? d : -d), (u8)sz));
            }
            if (k == P_SUB && pir_is_stack_const(f, a) && pir_is_stack_const(f, b)) return to_const(f, oi, cv(f, a) - cv(f, b));
            const bool bc = is_c(f, b);
            const u64 y = bc ? cv(f, b) & pir_mask(sz) : 0;
            const PirOp* da = pir_def(f, a);
            switch (k) {
                case P_ADD:
                    if (bc && !y) return to_copy(f, oi, a);
                    if (bc && da && da->kind == P_ADD && is_c(f, da->src[1]))
                        return set2(f, oi, P_ADD, da->src[0], pir_const(f, cv(f, da->src[1]) + y, (u8)sz));
                    // (&stack[k] + x) + c  ->  &stack[k + c] + x
                    if (bc && da && da->kind == P_ADD && pir_is_stack_const(f, da->src[0])) {
                        const u32 nb = pir_stack_const(f, (i64)cv(f, da->src[0]) + pir_sext(y, sz), (u8)sz);
                        return set2(f, oi, P_ADD, nb, da->src[1]);
                    }
                    if (const PirOp* db = pir_def(f, b))
                        if (db->kind == P_NEG) return set2(f, oi, P_SUB, a, db->src[0]);
                    if (!bc) {
                        u32 xa, xb;
                        u64 ka, kb;
                        if (linear(f, a, &xa, &ka) && linear(f, b, &xb, &kb) && xa == xb)
                            return set2(f, oi, P_MUL, xa, pir_const(f, ka + kb, (u8)sz));
                    }
                    break;
                case P_SUB:
                    if (a == b) return to_const(f, oi, 0);
                    if (bc && !y) return to_copy(f, oi, a);
                    if (bc) return set2(f, oi, P_ADD, a, pir_const(f, (u64)0 - y, (u8)sz));
                    if (is_c(f, a) && cv(f, a) == 0) return set2(f, oi, P_NEG, b, NONE);
                    {
                        u32 xa, xb;
                        u64 ka, kb;
                        if (linear(f, a, &xa, &ka) && linear(f, b, &xb, &kb) && xa == xb) {
                            const u64 kk = (ka - kb) & pir_mask(sz);
                            if (!kk) return to_const(f, oi, 0);
                            if (kk == 1) return to_copy(f, oi, xa);
                            return set2(f, oi, P_MUL, xa, pir_const(f, kk, (u8)sz));
                        }
                    }
                    break;
                case P_MUL:
                    if (bc && y == 1) return to_copy(f, oi, a);
                    if (bc && !y) return to_const(f, oi, 0);
                    if (bc && da && da->kind == P_MUL && is_c(f, da->src[1]))
                        return set2(f, oi, P_MUL, da->src[0], pir_const(f, cv(f, da->src[1]) * y, (u8)sz));
                    break;
                case P_AND:
                    if (a == b) return to_copy(f, oi, a);
                    if (bc && !y) return to_const(f, oi, 0);
                    if (bc && y == pir_mask(sz)) return to_copy(f, oi, a);
                    if (bc && da && da->kind == P_AND && is_c(f, da->src[1]))
                        return set2(f, oi, P_AND, da->src[0], pir_const(f, cv(f, da->src[1]) & y, (u8)sz));
                    if (bc && da && da->kind == P_ZEXT && (y & pir_mask(vsz(f, da->src[0]))) == pir_mask(vsz(f, da->src[0])))
                        return to_copy(f, oi, a);
                    if (bc && y == 1 && is_bool(f, a)) return to_copy(f, oi, a);
                    break;
                case P_OR:
                    if (a == b) return to_copy(f, oi, a);
                    if (bc && !y) return to_copy(f, oi, a);
                    break;
                case P_XOR:
                    if (a == b) return to_const(f, oi, 0);
                    if (bc && !y) return to_copy(f, oi, a);
                    if (bc && y == 1 && is_bool(f, a)) return set2(f, oi, P_LNOT, a, NONE);
                    break;
                case P_SHL: case P_SHR: case P_SAR: case P_ROL: case P_ROR:
                    if (bc && !y) return to_copy(f, oi, a);
                    if (k == P_SHR && bc && da && da->kind == P_ZEXT && y >= vsz(f, da->src[0]) * 8ull) return to_const(f, oi, 0);
                    break;
                case P_UDIV: case P_SDIV:
                    if (bc && y == 1) return to_copy(f, oi, a);
                    break;
                case P_UREM: case P_SREM:
                    if (bc && y == 1) return to_const(f, oi, 0);
                    break;
                default: break;
            }
            return changed;
        }
        case P_NEG: case P_NOT: {
            if (is_c(f, a)) return to_const(f, oi, k == P_NEG ? (u64)0 - cv(f, a) : ~cv(f, a));
            const PirOp* d = pir_def(f, a);
            if (d && d->kind == k) return to_copy(f, oi, d->src[0]);
            return changed;
        }
        case P_ZEXT: case P_SEXT: {
            if (vsz(f, a) == sz) return to_copy(f, oi, a);
            if (is_c(f, a) && !(op->flags & OPF_KEEP))
                return to_const(f, oi, k == P_ZEXT ? cv(f, a) : (u64)pir_sext(cv(f, a), vsz(f, a)));
            const PirOp* d = pir_def(f, a);
            if (d && (d->kind == k || (k == P_ZEXT && is_bool(f, a) && false))) return set2(f, oi, k, d->src[0], NONE);
            if (d && k == P_SEXT && d->kind == P_ZEXT) return set2(f, oi, P_ZEXT, d->src[0], NONE);
            return changed;
        }
        case P_TRUNC: {
            const u32 off = op->aux2;
            if (vsz(f, a) == sz && !off) return to_copy(f, oi, a);
            if (is_c(f, a)) return to_const(f, oi, off >= 8 ? 0 : cv(f, a) >> (off * 8));
            const PirOp* d = pir_def(f, a);
            if (!d) return changed;
            const u32 d0 = d->src[0], d1 = d->nsrc > 1 ? d->src[1] : NONE;
            switch (d->kind) {
                case P_TRUNC: return set2(f, oi, P_TRUNC, d0, NONE, (u16)(off + d->aux2));
                case P_ZEXT: case P_SEXT: {
                    const u32 ys = vsz(f, d0);
                    if (!off) {
                        if (sz == ys) return to_copy(f, oi, d0);
                        if (sz < ys) return set2(f, oi, P_TRUNC, d0, NONE, 0);
                        return set2(f, oi, d->kind, d0, NONE);
                    }
                    if (d->kind == P_ZEXT && off >= ys) return to_const(f, oi, 0);
                    if (off + sz <= ys) return set2(f, oi, P_TRUNC, d0, NONE, (u16)off);
                    return changed;
                }
                case P_INSERT: {
                    const u32 io = d->aux2, vs = vsz(f, d1);
                    if (off == io && sz == vs) return to_copy(f, oi, d1);
                    if (off >= io && off + sz <= io + vs) return set2(f, oi, P_TRUNC, d1, NONE, (u16)(off - io));
                    if (off + sz <= io || off >= io + vs) return set2(f, oi, P_TRUNC, d0, NONE, (u16)off);
                    return changed;
                }
                case P_CONCAT: {
                    const u32 L = vsz(f, d1);
                    if (off + sz <= L) return set2(f, oi, P_TRUNC, d1, NONE, (u16)off);
                    if (off >= L) return set2(f, oi, P_TRUNC, d0, NONE, (u16)(off - L));
                    return changed;
                }
                case P_SHR: case P_SAR:
                    if (!off && is_c(f, d1) && cv(f, d1) % 8 == 0 && cv(f, d1) / 8 + sz <= vsz(f, d0))
                        return set2(f, oi, P_TRUNC, d0, NONE, (u16)(cv(f, d1) / 8));
                    return changed;
                case P_ADD: case P_SUB: case P_MUL: case P_AND: case P_OR: case P_XOR: {
                    if (off || !single(a)) return changed;
                    const u16 dk = d->kind;
                    const u32 na = narrow(f, oi, d0, sz);
                    const u32 nb = narrow(f, oi, d1, sz);
                    if (na == NONE || nb == NONE) return changed;
                    return set2(f, oi, dk, na, nb);
                }
                case P_SHL: {
                    if (off || !single(a) || !is_c(f, d1)) return changed;
                    const u32 na = narrow(f, oi, d0, sz);
                    return na != NONE && set2(f, oi, P_SHL, na, d1);
                }
                case P_NEG: case P_NOT: {
                    if (off || !single(a)) return changed;
                    const u16 dk = d->kind;
                    const u32 na = narrow(f, oi, d0, sz);
                    return na != NONE && set2(f, oi, dk, na, NONE);
                }
                case P_UDIV: case P_SDIV: case P_UREM: case P_SREM: {
                    if (off) return changed;
                    const bool sgn = d->kind == P_SDIV || d->kind == P_SREM;
                    const u16 dk = d->kind;
                    const PirOp* e0 = pir_def(f, d0);
                    if (!e0 || e0->kind != (sgn ? P_SEXT : P_ZEXT) || vsz(f, e0->src[0]) != sz) return changed;
                    u32 nb = NONE;
                    if (is_c(f, d1)) {
                        const u64 cval = cv(f, d1);
                        const bool fits = sgn ? pir_sext(cval, sz) == pir_sext(cval, vsz(f, d1)) : (cval & ~pir_mask(sz)) == 0;
                        if (fits) nb = pir_const(f, cval, (u8)sz);
                    } else if (const PirOp* e1 = pir_def(f, d1)) {
                        if (e1->kind == (sgn ? P_SEXT : P_ZEXT) && vsz(f, e1->src[0]) == sz) nb = e1->src[0];
                    }
                    if (nb == NONE) return changed;
                    return set2(f, oi, dk, e0->src[0], nb);
                }
                case P_LOAD:
                    if (off || !single(a) || d->aux) return changed;
                    {
                        const u32 addr = d0, mem = d1;
                        PirOp* o = op_at(f, oi);
                        o->kind = P_LOAD;
                        o->nsrc = 2;
                        o->src[0] = addr;
                        o->src[1] = mem;
                        o->aux2 = 0;
                        o->aux = 0;
                        return true;
                    }
                case P_CALLOUT:
                    if (off || !single(a)) return changed;
                    {
                        const u8 aux = d->aux;
                        PirOp* o = op_at(f, oi);
                        o->kind = P_CALLOUT;
                        o->nsrc = 1;
                        o->src[0] = d0;
                        o->aux = aux;
                        o->aux2 = 0;
                        return true;
                    }
                case P_UNDEF: {
                    PirOp* o = op_at(f, oi);
                    o->kind = P_UNDEF;
                    o->nsrc = 0;
                    return true;
                }
                case P_SELECT: {
                    if (off || !single(a)) return changed;
                    const u32 cnd = d0, x = d1, y2 = d->src[2];
                    const u32 nx = narrow(f, oi, x, sz), ny = narrow(f, oi, y2, sz);
                    PirOp* o = op_at(f, oi);
                    o->kind = P_SELECT;
                    o->nsrc = 3;
                    o->src[0] = cnd;
                    o->src[1] = nx;
                    o->src[2] = ny;
                    o->aux2 = 0;
                    return true;
                }
                default: return changed;
            }
        }
        case P_INSERT: {
            const u32 off = op->aux2;
            if (!off && vsz(f, b) == sz) return to_copy(f, oi, b);
            if (is_c(f, a) && is_c(f, b) && sz <= 8 && off + vsz(f, b) <= 8) {
                const u64 m = pir_mask(vsz(f, b)) << (off * 8);
                return to_const(f, oi, (cv(f, a) & ~m) | ((cv(f, b) << (off * 8)) & m));
            }
            if (!off && is_c(f, a) && cv(f, a) == 0 && sz <= 8) return set2(f, oi, P_ZEXT, b, NONE);
            if (!off && is_c(f, a) && cv(f, a) == 0 && sz > 8) return set2(f, oi, P_ZEXT, b, NONE);
            const PirOp* da = pir_def(f, a);
            if (!off && da && da->kind == P_ZEXT && vsz(f, b) >= vsz(f, da->src[0])) return set2(f, oi, P_ZEXT, b, NONE);
            const PirOp* db = pir_def(f, b);
            if (db && db->kind == P_TRUNC && db->src[0] == a && db->aux2 == off) return to_copy(f, oi, a);
            if (da && da->kind == P_INSERT && da->aux2 == off && vsz(f, da->src[1]) == vsz(f, b))
                return set2(f, oi, P_INSERT, da->src[0], b, (u16)off);
            return changed;
        }
        case P_CONCAT: {
            const u32 L = vsz(f, b);
            if (is_c(f, a) && cv(f, a) == 0) return set2(f, oi, P_ZEXT, b, NONE);
            const PirOp* da = pir_def(f, a);
            if (da && da->kind == P_SAR && da->src[0] == b && is_c(f, da->src[1]) && cv(f, da->src[1]) == L * 8 - 1)
                return set2(f, oi, P_SEXT, b, NONE);
            if (is_c(f, a) && is_c(f, b) && sz <= 8) return to_const(f, oi, (cv(f, a) << (L * 8)) | cv(f, b));
            return changed;
        }
        case P_EQ: case P_NE: case P_ULT: case P_ULE: case P_UGT: case P_UGE: case P_SLT: case P_SLE: case P_SGT: case P_SGE: {
            const u32 s = vsz(f, a);
            u64 r;
            if (is_c(f, a) && is_c(f, b) && fold_cmp(k, cv(f, a), cv(f, b), s, &r)) return to_const(f, oi, r);
            if (a == b) return to_const(f, oi, k == P_EQ || k == P_ULE || k == P_UGE || k == P_SLE || k == P_SGE);
            if (is_c(f, a) && !is_c(f, b)) return set2(f, oi, swap_cmp(k), b, a);
            if ((k == P_EQ || k == P_NE) && !is_c(f, b)) {
                // x == x / c * c  ->  x % c == 0
                const PirOp* m = pir_def(f, b);
                if (m && m->kind == P_MUL && is_c(f, m->src[1])) {
                    const PirOp* dv = pir_def(f, m->src[0]);
                    if (dv && (dv->kind == P_SDIV || dv->kind == P_UDIV) && dv->src[0] == a && is_c(f, dv->src[1]) &&
                        cv(f, dv->src[1]) == cv(f, m->src[1])) {
                        const u32 r = mk(f, oi, dv->kind == P_SDIV ? P_SREM : P_UREM, (u8)s, a, dv->src[1]);
                        return set2(f, oi, k, r, pir_const(f, 0, (u8)s));
                    }
                }
            }
            if (!is_c(f, b)) return changed;
            const u64 y = cv(f, b);
            const PirOp* da = pir_def(f, a);
            u32 gt, lt, cx, cy;
            bool cfl;
            if (!y && (k == P_EQ || k == P_NE || k >= P_SLT) && cmp3_parts(f, a, &gt, &lt, &cx, &cy, &cfl)) {
                // three-way compare against 0: the one relation it stands for (NaN follows the cmpl / cmpg choice)
                switch (k) {
                    case P_EQ: return set2(f, oi, cfl ? P_FEQ : P_EQ, cx, cy);
                    case P_NE: return set2(f, oi, cfl ? P_FNE : P_NE, cx, cy);
                    case P_SGT: return to_copy(f, oi, gt);
                    case P_SLT: return to_copy(f, oi, lt);
                    case P_SLE: return set2(f, oi, P_LNOT, gt, NONE);
                    default: return set2(f, oi, P_LNOT, lt, NONE);
                }
            }
            if ((k == P_EQ || k == P_NE) && !y && da && da->kind == P_SUB) return set2(f, oi, k, da->src[0], da->src[1]);
            if ((k == P_EQ || k == P_NE) && !y && da && da->kind == P_ADD && is_c(f, da->src[1]))
                return set2(f, oi, k, da->src[0], pir_const(f, (u64)0 - cv(f, da->src[1]), (u8)s));
            if (is_bool(f, a) && (k == P_EQ || k == P_NE) && y <= 1) {
                const bool same = (k == P_NE) == (y == 0);
                return same ? to_copy(f, oi, a) : set2(f, oi, P_LNOT, a, NONE);
            }
            if (da && (da->kind == P_ZEXT || da->kind == P_SEXT)) {
                const u32 is = vsz(f, da->src[0]);
                const bool sgn_cmp = k >= P_SLT;
                const bool fits = da->kind == P_ZEXT ? (y & ~pir_mask(is)) == 0 : pir_sext(y, s) == pir_sext(y, is);
                const bool ok = k == P_EQ || k == P_NE || (da->kind == P_ZEXT ? !sgn_cmp : sgn_cmp);
                if (fits && ok) return set2(f, oi, k, da->src[0], pir_const(f, y, (u8)is));
            }
            return changed;
        }
        case P_LNOT: {
            if (is_c(f, a)) return to_const(f, oi, !cv(f, a));
            const PirOp* d = pir_def(f, a);
            if (!d) return changed;
            if (d->kind == P_LNOT) return to_copy(f, oi, d->src[0]);
            const u16 n = negate_cmp(d->kind);
            if (n) return set2(f, oi, n, d->src[0], d->src[1]);
            return changed;
        }
        case P_LAND: case P_LOR:
            if (is_c(f, a) && is_c(f, b)) return to_const(f, oi, k == P_LAND ? (cv(f, a) && cv(f, b)) : (cv(f, a) || cv(f, b)));
            if (is_c(f, a) != is_c(f, b) && is_bool(f, is_c(f, a) ? b : a)) {
                // x && 1 = x, x || 0 = x; x && 0 = 0, x || 1 = 1 (x a truth value)
                const bool one = cv(f, is_c(f, a) ? a : b) != 0;
                if (one == (k == P_LAND)) return to_copy(f, oi, is_c(f, a) ? b : a);
                return to_const(f, oi, one);
            }
            return changed;
        case P_SELECT:
            if (is_c(f, a)) return to_copy(f, oi, cv(f, a) ? b : c);
            if (b == c) return to_copy(f, oi, b);
            return changed;
        case P_F2F: {
            const PirOp* d = pir_def(f, a);
            if (d && d->kind == P_F2F && vsz(f, d->src[0]) == sz) return to_copy(f, oi, d->src[0]);
            if (vsz(f, a) == sz) return to_copy(f, oi, a);
            return changed;
        }
        case P_FNEG: {
            const PirOp* d = pir_def(f, a);
            if (d && d->kind == P_FNEG) return to_copy(f, oi, d->src[0]);
            return changed;
        }
        default: return changed;
    }
}

void pir_count_uses(PirFunc* f) {
    for (u32 v = 0; v < f->vals.count; ++v) f->vals.data[v].uses = 0;
    for (u32 i = 0; i < f->ops.count; ++i) {
        const PirOp* op = &f->ops.data[i];
        if (op->flags & OPF_DEAD) continue;
        const u32* s = pir_srcs(f, op);
        for (u32 k = 0; k < op->nsrc; ++k)
            if (s[k] != NONE && s[k] < f->vals.count) ++f->vals.data[s[k]].uses;
    }
}

// ---- common subexpressions (value numbering over the dominator order) ----

static bool cse_pure(const PirOp& op) {
    if (op.nsrc > 3 || op.dst == NONE || (op.flags & OPF_KEEP)) return false;
    switch (op.kind) {
        case P_STORE: case P_CALL: case P_UNDEF: case P_PHI: case P_NOP: return false;
        case P_MCALL: case P_NEW: case P_FSTORE: case P_ASTORE: case P_THROW: case P_MONITOR: case P_BOX: return false;
        case P_INTRIN: return !(op.flags & OPF_SIDE);
        default: return !pir_is_terminator(op.kind) && op.nsrc <= 3 && op.dst != NONE;
    }
}

static u64 val_key(const PirFunc* f, u32 v) {
    if (v == NONE) return 0x9E3779B97F4A7C15ull;
    const PirVal& x = f->vals.data[v];
    if (x.kind == V_CONST) return (x.c * 0x100000001B3ull) ^ ((u64)x.size << 56) ^ ((u64)x.vf << 48) ^ 0xC0FFEEull;
    return (u64)v * 0x9E3779B97F4A7C15ull;
}

static bool same_val(const PirFunc* f, u32 a, u32 b) {
    if (a == b) return true;
    if (a == NONE || b == NONE) return false;
    const PirVal& x = f->vals.data[a];
    const PirVal& y = f->vals.data[b];
    return x.kind == V_CONST && y.kind == V_CONST && x.c == y.c && x.size == y.size && x.vf == y.vf;
}

static u64 op_key(const PirFunc* f, const PirOp& op) {
    u64 h = ((u64)op.kind << 40) ^ ((u64)op.size << 32) ^ ((u64)op.aux << 24) ^ op.aux2;
    for (u32 i = 0; i < op.nsrc; ++i) h = (h ^ val_key(f, op.src[i])) * 0x100000001B3ull;
    return h ^ (h >> 29);
}

static bool same_op(const PirFunc* f, const PirOp& a, const PirOp& b) {
    if (a.kind != b.kind || a.size != b.size || a.aux != b.aux || a.aux2 != b.aux2 || a.nsrc != b.nsrc) return false;
    for (u32 i = 0; i < a.nsrc; ++i)
        if (!same_val(f, a.src[i], b.src[i])) return false;
    return true;
}

static bool cse(PirFunc* f) {
    u32 cap = 64;
    while (cap < f->ops.count * 2) cap *= 2;
    Arena* A = scratch(f);
    const u64 mark = A->used;
    u32* table = arena_push_array<u32>(A, cap);
    if (!table) return false;
    memset(table, 0xFF, sizeof(u32) * cap);
    bool changed = false;
    for (u32 r = 0; r < f->rpo.count; ++r) {
        const u32 b = f->rpo.data[r];
        const PirBlock& B = f->blocks.data[b];
        for (u32 k = 0; k < B.count; ++k) {
            const u32 oi = f->order.data[B.first + k];
            const PirOp& op = f->ops.data[oi];
            if ((op.flags & OPF_DEAD) || !cse_pure(op)) continue;
            u32 slot = (u32)op_key(f, op) & (cap - 1);
            for (;;) {
                const u32 e = table[slot];
                if (e == NONE) { table[slot] = oi; break; }
                const PirOp& eo = f->ops.data[e];
                if (!(eo.flags & OPF_DEAD) && same_op(f, eo, op) && f->vals.data[eo.dst].size == f->vals.data[op.dst].size &&
                    pir_dominates(f, eo.block, b)) {
                    to_copy(f, oi, eo.dst);
                    changed = true;
                    break;
                }
                slot = (slot + 1) & (cap - 1);
            }
        }
    }
    A->used = mark;
    return changed;
}

// Phis of one block with the same arguments are one value (a register and the stack slot it was spilled to, both
// merged at a loop exit): the later one becomes a copy, so out-of-SSA does not keep two variables in step.
static bool phi_cse(PirFunc* f) {
    bool changed = false;
    for (u32 b = 0; b < f->blocks.count; ++b) {
        const PirBlock& B = f->blocks.data[b];
        if (B.rpo == NONE) continue;
        for (u32 k = 0; k < B.count; ++k) {
            const u32 oi = f->order.data[B.first + k];
            const PirOp& op = f->ops.data[oi];
            if ((op.flags & OPF_DEAD) || op.kind != P_PHI) continue;
            const u32* s = pir_srcs(f, &op);
            for (u32 j = 0; j < k; ++j) {
                const u32 ei = f->order.data[B.first + j];
                const PirOp& eo = f->ops.data[ei];
                if ((eo.flags & OPF_DEAD) || eo.kind != P_PHI || eo.nsrc != op.nsrc || eo.size != op.size ||
                    eo.dst == NONE || f->vals.data[eo.dst].size != f->vals.data[op.dst].size)
                    continue;
                const u32* es = pir_srcs(f, &eo);
                bool same = true;
                for (u32 i = 0; i < op.nsrc && same; ++i) same = same_val(f, s[i], es[i]);
                if (!same) continue;
                to_copy(f, oi, eo.dst);
                changed = true;
                break;
            }
        }
    }
    return changed;
}

// PirVal.uses is not read by the rules (they get `uses` below); pir_optimize counts once at the end.
bool pir_simplify_all(PirFunc* f) {
    Arena* A = scratch(f);
    const u64 mark = A->used;
    u32* uses = arena_push_array<u32>(A, f->vals.count + 1);
    if (!uses) return false;
    // Uses as simplify sees them: every source is resolved through same-size copies first, so a value read through
    // a copy counts each reader of the copy (a call output copied to rax, then returned and truncated, has two uses;
    // counting the copy once let `trunc` narrow into a second, orphaned call output).
    for (u32 i = 0; i < f->ops.count; ++i) {
        const PirOp* op = &f->ops.data[i];
        if (op->flags & OPF_DEAD) continue;
        if (op->kind == P_COPY && op->src[0] != NONE && op->src[0] != op->dst && op->dst != NONE &&
            vsz(f, op->src[0]) == vsz(f, op->dst))
            continue;                                   // see-through: its readers count for the source
        const u32* s = pir_srcs(f, op);
        for (u32 k = 0; k < op->nsrc; ++k)
            if (s[k] != NONE && s[k] < f->vals.count) ++uses[resolve(f, s[k])];
    }
    const u32 nvals = f->vals.count;
    bool changed = false;
    for (u32 r = 0; r < f->rpo.count; ++r) {
        const PirBlock& B = f->blocks.data[f->rpo.data[r]];
        for (u32 k = 0; k < B.count; ++k) {
            const u32 oi = f->order.data[B.first + k];
            // values created during this sweep have no use count yet: treat as multi-use
            if (simplify(f, oi, uses, nvals)) changed = true;
            (void)nvals;
        }
    }
    A->used = mark;
    pir_apply_inserts(f);
    const bool phis = phi_cse(f);
    return cse(f) || phis || changed;
}

void pir_dce(PirFunc* f) {
    const u32 n = f->ops.count;
    Arena* A = scratch(f);
    const u64 mark = A->used;
    u8* live = (u8*)arena_push(A, n + 1, 1);
    u32* work = arena_push_array<u32>(A, n + 1);
    if (!live || !work) { A->used = mark; return; }
    u32 nw = 0;
    for (u32 i = 0; i < n; ++i) {
        const PirOp* op = &f->ops.data[i];
        if (!(op->flags & OPF_DEAD) && op->block != NONE && pir_has_side_effects(op) && !(op->flags & OPF_HIDE)) {
            live[i] = 1;
            work[nw++] = i;
        }
    }
    while (nw) {
        const PirOp* op = &f->ops.data[work[--nw]];
        const u32* s = pir_srcs(f, op);
        for (u32 k = 0; k < op->nsrc; ++k) {
            if (s[k] == NONE) continue;
            const PirVal& v = f->vals.data[s[k]];
            if (v.kind != V_SSA || v.def == NONE || v.def >= n) continue;
            if (live[v.def] || (f->ops.data[v.def].flags & OPF_DEAD)) continue;
            live[v.def] = 1;
            work[nw++] = v.def;
        }
    }
    for (u32 i = 0; i < n; ++i)
        if (!live[i]) f->ops.data[i].flags |= OPF_DEAD;
    A->used = mark;
}

void pir_optimize(PirFunc* f) {
    for (u32 iter = 0; iter < 24; ++iter) {
        const bool changed = pir_simplify_all(f);
        pir_dce(f);
        if (changed) continue;
        // at a fixpoint, once the returns are fixed (until then every return reads the whole of rax)
        if (!f->ret_kind || !pir_demand_narrow(f)) break;
        pir_dce(f);
    }
    pir_count_uses(f);
}

u32 pir_find_escapes(PirFunc* f) {
    u32 added = 0;
    for (u32 i = 0; i < f->ops.count; ++i) {
        const PirOp* op = &f->ops.data[i];
        if (op->flags & OPF_DEAD) continue;
        const u32* s = pir_srcs(f, op);
        for (u32 k = 0; k < op->nsrc; ++k) {
            if (!pir_is_stack_const(f, s[k])) continue;
            const i64 off = (i64)f->vals.data[s[k]].c;
            if (off < -0x1000000 || off > 0x1000000) continue;
            bool known = false;
            for (u32 r = 0; r + 1 < f->esc_ranges.count && !known; r += 2)
                known = off >= f->esc_ranges.data[r] && off <= f->esc_ranges.data[r + 1];
            for (u32 e = 0; e < f->escapes.count && !known; ++e) known = f->escapes.data[e] == (i32)off;
            if (known) continue;
            vec_push(&f->escapes, (i32)off);
            ++added;
        }
    }
    return added;
}
