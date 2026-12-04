// Data-flow passes on SSA (DESIGN.md §6.6 step 3), iterated to a fixpoint: copy / constant propagation, constant
// folding and algebraic rules, sub-register narrowing (TRUNC / INSERT / ZEXT), flag folding (a flags producer +
// condition become one comparison), store-to-load forwarding, loads from read-only data, dead code elimination.
#include "ir/pir.h"
#include "ir/x86_code.h"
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
    u32* head = arena_push_array_raw<u32>(A, nops ? nops : 1);
    u32* tail = arena_push_array_raw<u32>(A, nops ? nops : 1);
    u32* next = arena_push_array_raw<u32>(A, npairs + 1);
    const u32 old_n = f->order.count;
    u32* old_order = arena_push_array_raw<u32>(A, old_n + 1);
    if (!head || !tail || !next || !old_order || !vec_reserve(&f->order, old_n + npairs)) { A->used = mark; return; }
    if (old_n) memcpy(old_order, f->order.data, (size_t)old_n * sizeof(u32));
    memset(head, 0xFF, (size_t)nops * sizeof(u32));
    for (u32 p = 0; p < npairs; ++p) {
        const u32 anchor = f->pending.data[2 * p];
        next[p] = NONE;
        if (head[anchor] == NONE) head[anchor] = p;
        else next[tail[anchor]] = p;
        tail[anchor] = p;
    }
    u32* dst = f->order.data;
    u32 out_n = 0;
    // An inserted op may itself be an anchor (inserted before an inserted op): emit recursively, depth-first.
    u32 stack[64];
    for (u32 b = 0; b < f->blocks.count; ++b) {
        PirBlock& B = f->blocks.data[b];
        const u32 first = out_n;
        const u32 bend = B.first + B.count;
        for (u32 idx = B.first; idx < bend; ++idx) {
            const u32 oi = old_order[idx];
            if (oi >= nops || head[oi] == NONE) {
                dst[out_n++] = oi;
                continue;
            }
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
            for (u32 i = nout; i-- > 0;) dst[out_n++] = out[i];
        }
        B.first = first;
        B.count = out_n - first;
    }
    f->order.count = out_n;
    f->pending.count = 0;
    ++f->opt.order_ver;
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
    if (!size || size > 8) return false;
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
            if (!s || s > 8) return false;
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
        case FK_ARM_SBC: {
            if (b == NONE || prev == NONE) return false;
            const u32 s = vsz(f, a);
            // ARM sbc/sbcs computes a - b - (1 - C), where C=1 means no borrow.
            // In PIR, FK_SUB/FK_SBB/FK_ARM_SBC encode borrow in CC_B (!C), whereas FK_ADD/FK_ADC/FK_CF encode carry in CC_B (C).
            const PirOp* pfl = pir_def(f, prev);
            const bool prev_carry_is_cc_b = pfl && pfl->kind == P_FLAGS &&
                                            (pfl->aux == FK_ADD || pfl->aux == FK_ADC || pfl->aux == FK_CF);
            if (cc == CC_B || cc == CC_AE) {
                if (!prev_carry_is_cc_b && same_value(f, a, b)) return retarget();
                const u32 borrow_in = mk_cond(f, oi, prev_carry_is_cc_b ? CC_AE : CC_B, prev);
                // borrow out: a < b, or a == b with a borrow in
                const u32 v = mk(f, oi, P_LOR, 1, mk(f, oi, P_ULT, 1, a, b),
                                 mk(f, oi, P_LAND, 1, mk(f, oi, P_EQ, 1, a, b), borrow_in));
                return cc == CC_B ? to_copy(f, oi, v) : set2(f, oi, P_LNOT, v, NONE);
            }
            if (cc != CC_E && cc != CC_NE && cc != CC_S && cc != CC_NS) return false;
            const u32 borrow_in = mk_cond(f, oi, prev_carry_is_cc_b ? CC_AE : CC_B, prev);
            const u32 bz = s == 1 ? borrow_in : mk(f, oi, P_ZEXT, (u8)s, borrow_in);
            const u32 r = mk(f, oi, P_SUB, (u8)s, mk(f, oi, P_SUB, (u8)s, a, b), bz);
            const u16 ck = cc == CC_E ? P_EQ : cc == CC_NE ? P_NE : cc == CC_S ? P_SLT : P_SGE;
            return cmp_to(f, oi, ck, r, zero(a));
        }
        case FK_ZERO:
            if (cc == CC_E) return cmp_to(f, oi, P_EQ, a, zero(a));
            if (cc == CC_NE) return cmp_to(f, oi, P_NE, a, zero(a));
            return false;
        case FK_ZF:
            if (cc == CC_E) return to_copy(f, oi, a);
            if (cc == CC_NE) return set2(f, oi, P_LNOT, a, NONE);
            return (cc == CC_BE || cc == CC_A || cc == CC_LE || cc == CC_G) ? false : retarget();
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
    if (f->dc) {
        if (import_overlaps(f->dc, rva, size)) return false;
    } else {
        for (u32 i = 0; i < img->import_count; ++i) {
            const Rva iat = img->imports[i].iat;
            if (rva < iat + 8 && iat < rva + size) return false;
        }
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
                    return (x.vf & VF_FLOAT) || (x.kind != V_CONST && x.loc != NONE && (f->vals.data[f->locs.data[x.loc].val].vf & VF_FLOAT));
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
            if (is_c(f, a) && is_c(f, b) && sz > 0 && sz <= 8 && fold_bin(k, cv(f, a), cv(f, b), sz, &r)) return to_const(f, oi, r);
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
            if (is_c(f, a) && is_c(f, b) && sz <= 8 && off < 8 && vsz(f, b) > 0 && off + vsz(f, b) <= 8) {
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
            // Full-coverage insert chains (e.g. 16-byte stack struct values written as two 8-byte halves):
            // P_INSERT(P_ZEXT(lo, 16), hi, 8) / P_INSERT(P_INSERT(_, lo, 0), hi, 8) -> P_CONCAT(hi, lo).
            if (sz <= 16 && da) {
                if (off > 0 && off + vsz(f, b) == sz) {
                    if (da->kind == P_ZEXT && vsz(f, da->src[0]) == off) return set2(f, oi, P_CONCAT, b, da->src[0]);
                    if (da->kind == P_ZEXT && vsz(f, da->src[0]) < off && off <= 8) {
                        const u32 lo = mk(f, oi, P_ZEXT, (u8)off, da->src[0]);
                        if (lo != NONE) return set2(f, oi, P_CONCAT, b, lo);
                    }
                    if (da->kind == P_INSERT && da->aux2 == 0 && vsz(f, da->src[1]) == off)
                        return set2(f, oi, P_CONCAT, b, da->src[1]);
                }
                if (!off && da->kind == P_INSERT && da->aux2 == vsz(f, b) && da->aux2 + vsz(f, da->src[1]) == sz)
                    return set2(f, oi, P_CONCAT, da->src[1], b);
            }
            return changed;
        }
        case P_CONCAT: {
            const u32 L = vsz(f, b);
            if (is_c(f, a) && cv(f, a) == 0) return set2(f, oi, P_ZEXT, b, NONE);
            const PirOp* da = pir_def(f, a);
            if (L > 0 && da && da->kind == P_SAR && da->src[0] == b && is_c(f, da->src[1]) && cv(f, da->src[1]) == L * 8 - 1)
                return set2(f, oi, P_SEXT, b, NONE);
            const PirOp* db = pir_def(f, b);
            if (da && db && da->kind == P_TRUNC && db->kind == P_TRUNC && da->src[0] == db->src[0] &&
                db->aux2 == 0 && da->aux2 == L && vsz(f, da->src[0]) == sz)
                return to_copy(f, oi, da->src[0]);
            if (is_c(f, a) && is_c(f, b) && sz <= 8 && L < 8) return to_const(f, oi, (cv(f, a) << (L * 8)) | cv(f, b));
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

// ---- incremental state (PirOptState) ----

void pir_opt_reset(PirFunc* f) {
    PirOptState& S = f->opt;
    S.snap.count = S.snap_ext.count = S.meta.count = S.unode.count = 0;
    S.ckey.count = S.clog.count = 0;
    S.seq.count = S.seq_blk.count = 0;
    S.dce.count = S.rcval.count = S.susp.count = S.copies.count = S.dstack.count = S.dmet.count = 0;
    S.in_copies.count = 0;
    S.rc_ok = false;
    S.note_op = NONE;
    S.sweep = 1;
    S.cse_ep = 1;
    S.cur = NONE;
    S.nchg = S.nkill = 0;
    ++S.order_ver;
    S.seq_ver = S.order_ver - 1;
    S.demand_clean = S.dce_chg = S.count_chg = S.count_kill = S.quiet_chg = S.quiet_kill = S.snap_chg = S.snap_kill = NONE;
    S.valid = false;
    S.has_trunc = false;
}

// Kinds whose rules look further than the defining ops of their sources: loads (the memory chain), conditions (flags
// through phis), truncations (use counts), == / != (x == x / c * c). They are simplified in every sweep.
FORCE_INLINE bool always_kind(u16 k) { return k < P_KIND_COUNT && (g_pir_kind_flags[k] & PKF_ALWAYS) != 0; }

// Records `oi` as a reader of the ops defining its sources (unless it already is the newest one).
// When `fresh` is true (initial bulk grow with oi strictly increasing), k == 0 cannot already be head of meta[x.def].uhead.
static void link_srcs(PirFunc* f, u32 oi, bool fresh = false) {
    PirOptState& S = f->opt;
    const PirOp& op = f->ops.data[oi];
    const u32* s = pir_srcs(f, &op);
    const u32 nvals = f->vals.count;
    const u32 nmeta = S.meta.count;
    const PirVal* vals = f->vals.data;
    PirOpMeta* meta = S.meta.data;
    const u32 nsrc = op.nsrc;
    if (S.unode.count + nsrc * 2 > S.unode.cap && !vec_reserve(&S.unode, S.unode.count + nsrc * 2)) return;
    u32* unode = S.unode.data;
    u32 ucnt = S.unode.count;
    for (u32 k = 0; k < nsrc; ++k) {
        const u32 v = s[k];
        if (v >= nvals) continue;
        const PirVal& x = vals[v];
        if (x.kind != V_SSA || x.def >= nmeta) continue;
        const u32 h = meta[x.def].uhead;
        if ((!fresh || k > 0) && h != NONE && unode[2 * h] == oi) continue;
        meta[x.def].uhead = ucnt >> 1;
        unode[ucnt++] = oi;
        unode[ucnt++] = h;
    }
    S.unode.count = ucnt;
}

// ---- reference counts: DCE and use counts without full passes ----

FORCE_INLINE bool is_root(const PirOp& op) {
    return !(op.flags & (OPF_DEAD | OPF_HIDE)) && op.block != NONE && pir_has_side_effects(&op);
}

static bool see_through(const PirFunc* f, const PirOp& op) {
    return op.kind == P_COPY && op.src[0] != NONE && op.src[0] != op.dst && op.dst != NONE && vsz(f, op.src[0]) == vsz(f, op.dst);
}

static void add_copy(PirOptState& S, u32 oi, const PirOp& op) {
    if (op.kind != P_COPY || S.in_copies.data[oi]) return;
    S.in_copies.data[oi] = 1;
    vec_push(&S.copies, oi);
}

// The sources s[0, n) of a live op gain (add) or lose a reader: rcval per value, rcop per defining op (the DCE
// edges). An op that lost a reader may be dead now (S.susp).
static void rc_srcs(PirFunc* f, const u32* s, u32 n, bool add) {
    PirOptState& S = f->opt;
    if (S.rcval.count < f->vals.count) {
        const u32 old = S.rcval.count;
        if (!vec_reserve(&S.rcval, f->vals.count)) { S.rc_ok = false; return; }
        memset(S.rcval.data + old, 0, (f->vals.count - old) * sizeof(u32));
        S.rcval.count = f->vals.count;
    }
    const u32 nvals = f->vals.count;
    const u32 ndce = S.dce.count;
    const PirVal* vals = f->vals.data;
    u32* rcval = S.rcval.data;
    PirOpDce* dce = S.dce.data;
    for (u32 k = 0; k < n; ++k) {
        const u32 v = s[k];
        if (v >= nvals) continue;
        const PirVal& x = vals[v];
        const u32 d = x.kind == V_SSA && x.def < ndce ? x.def : NONE;
        if (add) {
            ++rcval[v];
            if (d != NONE) ++dce[d].rcop;
        } else {
            if (rcval[v]) --rcval[v];
            if (d == NONE) continue;
            if (dce[d].rcop) --dce[d].rcop;
            vec_push(&S.susp, d);
        }
    }
}

static void mark_changed(PirFunc* f, u32 oi);

// Changed since the last common-subexpression run (phi_cse and cse look only at what these ops can affect).
FORCE_INLINE void log_change(PirOptState& S, u32 oi) {
    PirOpMeta& m = S.meta.data[oi];
    if (m.logep == S.cse_ep) return;
    if (!vec_reserve(&S.clog, S.clog.count + 1)) { m.logep = 0; return; }
    m.logep = S.cse_ep;
    S.clog.data[S.clog.count++] = oi;
}

// Ops appended since the last call are new: changed now.
static bool grow(PirFunc* f) {
    PirOptState& S = f->opt;
    const u32 n = f->ops.count, old = S.meta.count;
    if (old >= n) return true;
    const u32 add = n - old;
    if (!vec_reserve(&S.meta, n) || !vec_reserve(&S.ckey, n) || !vec_reserve(&S.dce, n) || !vec_reserve(&S.in_copies, n))
        return false;
    PirOpMeta* meta = S.meta.data;
    const PirOp* ops = f->ops.data;
    const u32 sweep = S.sweep;
    bool has_trunc = S.has_trunc;
    for (u32 i = old; i < n; ++i) {
        const u16 k = ops[i].kind;
        meta[i] = PirOpMeta{ always_kind(k) ? NONE : sweep, NONE, NONE, 0 };
        has_trunc |= (k == P_TRUNC);
    }
    memset(S.ckey.data + old, 0, (size_t)add * sizeof(u64));
    memset(S.dce.data + old, 0, (size_t)add * sizeof(PirOpDce));
    memset(S.in_copies.data + old, 0, (size_t)add);
    S.has_trunc = has_trunc;
    S.meta.count = S.ckey.count = S.dce.count = S.in_copies.count = n;

    // Pre-reserve rcval, clog, susp, and unode once, then fuse link_srcs + rc_srcs + log_change + susp into a single
    // pass over each op's sources (1 PirVal load per source instead of 2).
    const u32 nvals = f->vals.count;
    if (S.rc_ok && S.rcval.count < nvals) {
        const u32 old_rc = S.rcval.count;
        if (!vec_reserve(&S.rcval, nvals)) S.rc_ok = false;
        else {
            memset(S.rcval.data + old_rc, 0, (size_t)(nvals - old_rc) * sizeof(u32));
            S.rcval.count = nvals;
        }
    }
    const bool fresh = (old == 0);
    const bool rc_ok = S.rc_ok;
    const bool clog_ok = vec_reserve(&S.clog, S.clog.count + add);
    const bool susp_ok = rc_ok && vec_reserve(&S.susp, S.susp.count + add);
    vec_reserve(&S.unode, S.unode.count + add * 4);
    const PirVal* vals = f->vals.data;
    const u32* ext = f->ext.data;
    u32* unode = S.unode.data;
    u32 ucnt = S.unode.count;
    u32 ucap = S.unode.cap;
    u32* rcval = rc_ok ? S.rcval.data : nullptr;
    PirOpDce* dce = rc_ok ? S.dce.data : nullptr;
    u32* clog = clog_ok ? S.clog.data : nullptr;
    u32 clog_cnt = S.clog.count;
    const u32 cse_ep = S.cse_ep;
    u32* susp = susp_ok ? S.susp.data : nullptr;
    u32 susp_cnt = S.susp.count;
    for (u32 i = old; i < n; ++i) {
        const PirOp& op = ops[i];
        if (op.flags & OPF_DEAD) continue;
        const u32 nsrc = op.nsrc;
        if (nsrc) {
            if (ucnt + nsrc * 2 > ucap) {
                S.unode.count = ucnt;
                if (vec_reserve(&S.unode, ucnt + nsrc * 2 + 64)) {
                    unode = S.unode.data;
                    ucap = S.unode.cap;
                }
            }
            const bool can_link = ucnt + nsrc * 2 <= ucap;
            const u32* s = nsrc <= 3 ? op.src : ext + op.src[0];
            for (u32 k = 0; k < nsrc; ++k) {
                const u32 v = s[k];
                if (v >= nvals) continue;
                const PirVal& x = vals[v];
                if (rcval) ++rcval[v];
                if (x.kind != V_SSA || x.def >= n) continue;
                const u32 d = x.def;
                if (dce) ++dce[d].rcop;
                if (can_link) {
                    const u32 h = meta[d].uhead;
                    if ((!fresh || k > 0) && h != NONE && unode[2 * h] == i) continue;
                    meta[d].uhead = ucnt >> 1;
                    unode[ucnt++] = i;
                    unode[ucnt++] = h;
                }
            }
        }
        if (clog && meta[i].logep != cse_ep) {
            meta[i].logep = cse_ep;
            clog[clog_cnt++] = i;
        }
        if (rc_ok) {
            if (op.kind == P_COPY && !S.in_copies.data[i]) {
                S.in_copies.data[i] = 1;
                vec_push(&S.copies, i);
            }
            if (susp) susp[susp_cnt++] = i;
        }
    }
    S.unode.count = ucnt;
    S.clog.count = clog_cnt;
    if (susp) S.susp.count = susp_cnt;
    S.nchg += add;
    return true;
}

void pir_opt_note(PirFunc* f, u32 oi) {
    PirOptState& S = f->opt;
    S.note_op = NONE;
    if (!S.rc_ok || oi >= f->ops.count) return;
    const PirOp& op = f->ops.data[oi];
    S.note = op;
    if (op.nsrc > 3) {
        if (!vec_reserve(&S.note_srcs, op.nsrc)) return;
        memcpy(S.note_srcs.data, f->ext.data + op.src[0], op.nsrc * sizeof(u32));
    }
    S.note_op = oi;
}

// Reference counts after `oi` changed from sources old[0, nold) (a live op: old_live; a DCE root: old_root).
static void rc_change(PirFunc* f, u32 oi, const u32* old, u32 nold, bool old_live, bool old_root) {
    PirOptState& S = f->opt;
    if (!grow(f)) { S.rc_ok = false; return; }          // (the ops it now reads may be new)
    const PirOp& op = f->ops.data[oi];
    if (old_live) rc_srcs(f, old, nold, false);
    if (op.flags & OPF_DEAD) return;
    if (!old_live) { S.rc_ok = false; return; }         // revived: the next DCE counts again
    rc_srcs(f, pir_srcs(f, &op), op.nsrc, true);
    if (old_root && !is_root(op)) vec_push(&S.susp, oi);
    add_copy(S, oi, op);
}

// `oi` changed (pir_opt_note saved its sources before): its reference counts follow.
void pir_opt_touch(PirFunc* f, u32 oi) {
    PirOptState& S = f->opt;
    if (S.rc_ok) {
        if (S.note_op == oi) {
            const PirOp& b = S.note;
            rc_change(f, oi, b.nsrc > 3 ? S.note_srcs.data : b.src, b.nsrc, !(b.flags & OPF_DEAD), is_root(b));
        } else {
            S.rc_ok = false;                            // sources unknown: the next DCE counts again
        }
    }
    S.note_op = NONE;
    mark_changed(f, oi);
}

// `oi` changed: simplify it and the ops reading its value again. A reader further on in the sweep under way sees the
// change in this sweep; the others (and the op itself: one rule per visit) in the next one.
static void mark_changed(PirFunc* f, u32 oi) {
    PirOptState& S = f->opt;
    ++S.nchg;
    if (!grow(f) || oi >= S.meta.count) return;         // (grow: the ops it now reads may be new)
    const u16 kind = f->ops.data[oi].kind;
    S.has_trunc |= kind == P_TRUNC;
    PirOpMeta* meta = S.meta.data;
    meta[oi].mark = always_kind(kind) ? NONE : S.sweep;
    const u32 here = S.cur;
    const u32 sweep = S.sweep;
    const u32* unode = S.unode.data;
    for (u32 nd = meta[oi].uhead; nd != NONE; nd = unode[2 * nd + 1]) {
        const u32 u = unode[2 * nd];
        PirOpMeta& um = meta[u];
        if (um.mark == NONE) continue;
        if (here != NONE && um.pos != NONE && um.pos > here) { if (um.mark < sweep - 1) um.mark = sweep - 1; }
        else um.mark = sweep;
    }
    link_srcs(f, oi);
    log_change(S, oi);
}

// Start of pir_optimize: what changed since the previous call ended (other passes rewrote, added or removed ops).
static void opt_begin(PirFunc* f) {
    PirOptState& S = f->opt;
    const u32 n = f->ops.count;
    if (S.meta.count > n) pir_opt_reset(f);                                  // op table rebuilt without a reset
    ++S.sweep;
    S.cur = NONE;
    if (!S.valid) {
        // no snapshot: every op counts as changed
        S.meta.count = S.unode.count = S.ckey.count = S.clog.count = 0;
        S.dce.count = S.in_copies.count = 0;
        S.rc_ok = false;
        S.seq_ver = S.order_ver - 1;
        grow(f);
        ++S.nchg;
        return;
    }
    const u32 m = S.snap.count < S.meta.count ? S.snap.count : S.meta.count;
    const bool ext_same = (f->ext.count == S.snap_ext.count) &&
                          (!f->ext.count || !memcmp(f->ext.data, S.snap_ext.data, (size_t)f->ext.count * sizeof(u32)));
    const PirOp* ops = f->ops.data;
    const PirOp* snap = S.snap.data;
    for (u32 blk = 0; blk < m; blk += 16) {
        const u32 end = blk + 16 < m ? blk + 16 : m;
        if (ext_same && !memcmp(ops + blk, snap + blk, (size_t)(end - blk) * sizeof(PirOp))) continue;
        for (u32 i = blk; i < end; ++i) {
            const PirOp& a = ops[i];
            const PirOp& b = snap[i];
            bool diff = memcmp(&a, &b, sizeof(PirOp)) != 0;
            if (!diff && !ext_same && a.nsrc > 3) {
                const u32 first = a.src[0];
                diff = first + a.nsrc > S.snap_ext.count || first + a.nsrc > f->ext.count ||
                       memcmp(f->ext.data + first, S.snap_ext.data + first, a.nsrc * sizeof(u32)) != 0;
            }
            if (!diff) continue;
            if (S.rc_ok) {
                const u32* old = b.nsrc <= 3 ? b.src : b.src[0] + b.nsrc <= S.snap_ext.count ? S.snap_ext.data + b.src[0] : nullptr;
                if (old) rc_change(f, i, old, b.nsrc, !(b.flags & OPF_DEAD), is_root(b));
                else S.rc_ok = false;
            }
            mark_changed(f, i);
            ops = f->ops.data;
            snap = S.snap.data;
        }
    }
    for (u32 i = m; i < S.meta.count; ++i) {
        S.rc_ok = false;
        mark_changed(f, i);
    }
    grow(f);
}

// End of pir_optimize: remember the ops to find what other passes change before the next call.
static void opt_end(PirFunc* f) {
    PirOptState& S = f->opt;
    if (S.valid && S.snap_chg == S.nchg && S.snap_kill == S.nkill && S.snap.count == f->ops.count && S.snap_ext.count == f->ext.count)
        return;                                         // the ops are as the snapshot has them
    S.snap_chg = S.nchg;
    S.snap_kill = S.nkill;
    S.valid = vec_reserve(&S.snap, f->ops.count + 1) && vec_reserve(&S.snap_ext, f->ext.count + 1);
    if (!S.valid) return;
    memcpy(S.snap.data, f->ops.data, f->ops.count * sizeof(PirOp));
    S.snap.count = f->ops.count;
    if (f->ext.count) memcpy(S.snap_ext.data, f->ext.data, f->ext.count * sizeof(u32));
    S.snap_ext.count = f->ext.count;
}

// seq: the live ops in sweep order, rebuilt from PirFunc.order when that changed, else filtered after removals.
// meta[oi].pos: each op's index in seq (NONE: not in it).
static void build_seq(PirFunc* f) {
    PirOptState& S = f->opt;
    if (S.seq_ver == S.order_ver && S.seq_kill == S.nkill) return;
    const u32 nr = f->rpo.count;
    S.has_trunc = false;
    PirOpMeta* meta = S.meta.data;
    const u32 nmeta = S.meta.count;
    const PirOp* ops = f->ops.data;
    if (S.seq_ver != S.order_ver) {
        if (!vec_reserve(&S.seq, f->order.count + 1) || !vec_reserve(&S.seq_key, f->order.count + 1) ||
            !vec_reserve(&S.seq_blk, nr + 1))
            return;
        for (u32 j = 0; j < S.seq.count; ++j) {
            const u32 oi = S.seq.data[j];
            if (oi < nmeta) meta[oi].pos = NONE;
        }
        u32 w = 0;
        const u32* order = f->order.data;
        const u32* rpo = f->rpo.data;
        const PirBlock* blocks = f->blocks.data;
        const u64* ckey = S.ckey.data;
        const u32 nckey = S.ckey.count;
        u32* seq = S.seq.data;
        u64* seq_key = S.seq_key.data;
        u32* seq_blk = S.seq_blk.data;
        for (u32 r = 0; r < nr; ++r) {
            const PirBlock& B = blocks[rpo[r]];
            seq_blk[r] = w;
            const u32 bend = B.first + B.count;
            for (u32 idx = B.first; idx < bend; ++idx) {
                const u32 oi = order[idx];
                const PirOp& op = ops[oi];
                if (op.flags & OPF_DEAD) continue;
                S.has_trunc |= op.kind == P_TRUNC;
                if (oi < nmeta) meta[oi].pos = w;
                seq_key[w] = oi < nckey ? ckey[oi] : 0;
                seq[w++] = oi;
            }
        }
        seq_blk[nr] = w;
        S.seq_blk.count = nr + 1;
        S.seq.count = w;
    } else {
        u32 w = 0, from = 0;
        u32* seq = S.seq.data;
        u64* seq_key = S.seq_key.data;
        u32* seq_blk = S.seq_blk.data;
        for (u32 r = 0; r < nr; ++r) {
            const u32 to = seq_blk[r + 1];
            seq_blk[r] = w;
            for (u32 j = from; j < to; ++j) {
                const u32 oi = seq[j];
                const PirOp& op = ops[oi];
                if (op.flags & OPF_DEAD) {
                    if (oi < nmeta) meta[oi].pos = NONE;
                    continue;
                }
                S.has_trunc |= op.kind == P_TRUNC;
                if (oi < nmeta) meta[oi].pos = w;
                seq_key[w] = seq_key[j];
                seq[w++] = oi;
            }
            from = to;
        }
        seq_blk[nr] = w;
        S.seq.count = w;
    }
    S.seq_ver = S.order_ver;
    S.seq_kill = S.nkill;
}

void pir_count_uses(PirFunc* f) {
    PirVal* vals = f->vals.data;
    const u32 nv = f->vals.count;
    for (u32 v = 0; v < nv; ++v)
        if (vals[v].kind != V_CONST) vals[v].uses = 0;
    const PirOp* ops = f->ops.data;
    const u32 no = f->ops.count;
    const u32* ext = f->ext.data;
    for (u32 i = 0; i < no; ++i) {
        const PirOp& op = ops[i];
        if (op.flags & OPF_DEAD) continue;
        const u32 nsrc = op.nsrc;
        const u32* s = nsrc <= 3 ? op.src : ext + op.src[0];
        for (u32 k = 0; k < nsrc; ++k) {
            const u32 sv = s[k];
            if (sv < nv && vals[sv].kind != V_CONST) ++vals[sv].uses;
        }
    }
    f->opt.count_chg = f->opt.nchg;
    f->opt.count_kill = f->opt.nkill;
}

// ---- common subexpressions (value numbering over the dominator order) ----

FORCE_INLINE bool cse_pure(const PirOp& op) {
    if (op.nsrc > 3 || op.dst == NONE || (op.flags & OPF_KEEP)) return false;
    if (op.kind >= P_KIND_COUNT || (g_pir_kind_flags[op.kind] & PKF_NO_CSE)) return false;
    return op.kind != P_INTRIN || !(op.flags & OPF_SIDE);
}

FORCE_INLINE u64 val_key(const PirFunc* f, u32 v) {
    if (v == NONE) return 0x9E3779B97F4A7C15ull;
    const PirVal& x = f->vals.data[v];
    if (x.kind == V_CONST) return (x.c * 0x100000001B3ull) ^ ((u64)x.size << 56) ^ ((u64)x.vf << 48) ^ 0xC0FFEEull;
    return (u64)v * 0x9E3779B97F4A7C15ull;
}

FORCE_INLINE bool same_val(const PirFunc* f, u32 a, u32 b) {
    if (a == b) return true;
    if (a == NONE || b == NONE) return false;
    const PirVal& x = f->vals.data[a];
    const PirVal& y = f->vals.data[b];
    return x.kind == V_CONST && y.kind == V_CONST && x.c == y.c && x.size == y.size && x.vf == y.vf;
}

static u64 op_key(const PirFunc* f, const PirOp& op) {
    u64 h = ((u64)op.kind << 40) ^ ((u64)op.size << 32) ^ ((u64)op.aux << 24) ^ op.aux2;
    for (u32 i = 0; i < op.nsrc; ++i) h = (h ^ val_key(f, op.src[i])) * 0x100000001B3ull;
    h ^= h >> 29;
    return h ? h : 1;                               // 0 is reserved for empty / non-pure entries in seq_key & kset
}

static bool same_op(const PirFunc* f, const PirOp& a, const PirOp& b) {
    if (a.kind != b.kind || a.size != b.size || a.aux != b.aux || a.aux2 != b.aux2 || a.nsrc != b.nsrc) return false;
    for (u32 i = 0; i < a.nsrc; ++i)
        if (!same_val(f, a.src[i], b.src[i])) return false;
    return true;
}

// Phis of one block with the same arguments are one value (a register and the stack slot it was spilled to, both
// merged at a loop exit): the later one becomes a copy, so out-of-SSA does not keep two variables in step. Only blocks
// with a phi changed since the last run can have a new pair (a phi that stopped being one frees none).
static bool phi_cse(PirFunc* f) {
    PirOptState& S = f->opt;
    const u32 nr = f->rpo.count;
    if (!vec_reserve(&S.flag, nr + 1)) return false;
    u8* todo = S.flag.data;
    memset(todo, 0, nr);
    bool any = false;
    const PirOpMeta* meta = S.meta.data;
    for (u32 i = 0; i < S.clog.count; ++i) {
        const u32 oi = S.clog.data[i];
        const PirOp& op = f->ops.data[oi];
        if ((op.flags & OPF_DEAD) || op.kind != P_PHI || meta[oi].pos == NONE) continue;
        const u32 r = op.block < f->blocks.count ? f->blocks.data[op.block].rpo : NONE;
        if (r < nr) {
            todo[r] = 1;
            any = true;
        }
    }
    if (!any) return false;
    bool changed = false;
    for (u32 r = 0; r < nr; ++r) {
        if (!todo[r]) continue;
        u32 nphi = 0;                                   // the block's phis so far, in S.tmp
        for (u32 j = S.seq_blk.data[r]; j < S.seq_blk.data[r + 1]; ++j) {
            const u32 oi = S.seq.data[j];
            const PirOp& op = f->ops.data[oi];
            if ((op.flags & OPF_DEAD) || op.kind != P_PHI) continue;
            const u32* s = pir_srcs(f, &op);
            bool merged = false;
            for (u32 i = 0; i < nphi && !merged; ++i) {
                const PirOp& eo = f->ops.data[S.tmp.data[i]];
                if (eo.nsrc != op.nsrc || eo.size != op.size || eo.dst == NONE || f->vals.data[eo.dst].size != f->vals.data[op.dst].size)
                    continue;
                const u32* es = pir_srcs(f, &eo);
                bool same = true;
                for (u32 a = 0; a < op.nsrc && same; ++a) same = same_val(f, s[a], es[a]);
                if (!same) continue;
                pir_opt_note(f, oi);
                to_copy(f, oi, eo.dst);
                pir_opt_touch(f, oi);
                changed = merged = true;
            }
            if (merged) continue;
            if (!vec_reserve(&S.tmp, nphi + 1)) break;
            S.tmp.data[nphi++] = oi;
        }
    }
    return changed;
}

// Each op becomes a copy of the first earlier equal op that dominates it. Equal ops share a key; a group of equal
// ops none of which changed since the last run has nothing new (removed ops free nothing either), so only the groups
// of the changed ops' keys are numbered. Keys are kept per op (S.ckey) and recomputed when the op changes.
static bool cse(PirFunc* f) {
    PirOptState& S = f->opt;
    const u32 nlog = S.clog.count;
    ++S.cse_ep;                                         // changes from here on go to the next run
    if (!nlog) return false;
    const u32 nseq = S.seq.count;
    if (!vec_reserve(&S.tmp, nseq + 2)) { S.clog.count = 0; return false; }
    u64* ckey = S.ckey.data;
    const PirOpMeta* meta = S.meta.data;
    u64* seq_key = S.seq_key.data;
    const PirOp* ops = f->ops.data;
    u64 uk[4] = {};
    u32 nuniq = 0;
    u64 bloom1 = 0, bloom2 = 0;                         // 2-hash 64-bit bloom filter in registers
    u64* keys = nullptr;
    u32 kmask = 0;
    for (u32 i = 0; i < nlog; ++i) {
        const u32 c = S.clog.data[i];
        const PirOp& op = ops[c];
        const u32 p = meta[c].pos;
        if ((op.flags & OPF_DEAD) || !cse_pure(op)) {
            ckey[c] = 0;
            if (p != NONE) seq_key[p] = 0;
            continue;
        }
        const u64 k = op_key(f, op);
        ckey[c] = k;
        if (p != NONE) seq_key[p] = k;
        if (!keys) {
            bool dup = false;
            for (u32 u = 0; u < nuniq; ++u) if (uk[u] == k) { dup = true; break; }
            if (dup) continue;
            if (nuniq < 4) { uk[nuniq++] = k; continue; }
            u32 cap = 16;
            while (cap < nlog * 2) cap *= 2;
            if (!vec_reserve(&S.kset, cap)) { S.clog.count = 0; return false; }
            keys = S.kset.data;
            memset(keys, 0, sizeof(u64) * cap);
            kmask = cap - 1;
            for (u32 u = 0; u < 4; ++u) {
                const u64 pu = uk[u];
                bloom1 |= 1ull << (pu >> 58);
                bloom2 |= 1ull << ((pu >> 52) & 63);
                u32 slot = (u32)(pu ^ (pu >> 32)) & kmask;
                while (keys[slot]) slot = (slot + 1) & kmask;
                keys[slot] = pu;
            }
        }
        bloom1 |= 1ull << (k >> 58);
        bloom2 |= 1ull << ((k >> 52) & 63);
        u32 slot = (u32)(k ^ (k >> 32)) & kmask;
        while (keys[slot] && keys[slot] != k) slot = (slot + 1) & kmask;
        if (!keys[slot]) { keys[slot] = k; ++nuniq; }
    }
    // ops logged during this run (copies made below) start the next log
    S.clog.count = 0;
    if (!nuniq) return false;
    // members of those groups in sweep order (op.block is read from f->ops[oi] in the dedup loop below)
    u32* cand = S.tmp.data;
    u32 nc = 0;
    const u32* seq = S.seq.data;
    if (!keys) {
        if (nuniq == 1) {
            const u64 k0 = uk[0];
            for (u32 j = 0; j < nseq; ++j)
                if (seq_key[j] == k0) cand[nc++] = seq[j];
        } else if (nuniq == 2) {
            const u64 k0 = uk[0], k1 = uk[1];
            for (u32 j = 0; j < nseq; ++j) {
                const u64 k = seq_key[j];
                if (k == k0 || k == k1) cand[nc++] = seq[j];
            }
        } else {
            const u64 k0 = uk[0], k1 = uk[1], k2 = uk[2], k3 = nuniq == 4 ? uk[3] : uk[0];
            for (u32 j = 0; j < nseq; ++j) {
                const u64 k = seq_key[j];
                if (k == k0 || k == k1 || k == k2 || k == k3) cand[nc++] = seq[j];
            }
        }
    } else if (nuniq < 48) {
        for (u32 j = 0; j < nseq; ++j) {
            const u64 k = seq_key[j];
            if (!k) continue;
            if (!((bloom1 >> (k >> 58)) & 1) || !((bloom2 >> ((k >> 52) & 63)) & 1)) continue;
            u32 slot = (u32)(k ^ (k >> 32)) & kmask;
            while (keys[slot]) {
                if (keys[slot] == k) { cand[nc++] = seq[j]; break; }
                slot = (slot + 1) & kmask;
            }
        }
    } else {
        for (u32 j = 0; j < nseq; ++j) {
            const u64 k = seq_key[j];
            if (!k) continue;
            u32 slot = (u32)(k ^ (k >> 32)) & kmask;
            while (keys[slot]) {
                if (keys[slot] == k) { cand[nc++] = seq[j]; break; }
                slot = (slot + 1) & kmask;
            }
        }
    }
    if (nc < 2) return false;
    u32 tcap = 16;
    while (tcap < nc * 2) tcap *= 2;
    struct CseSlot { u32 op; u32 key_hi; };
    if (!vec_reserve(&S.flag, tcap * (u32)sizeof(CseSlot))) return false;
    CseSlot* table = (CseSlot*)(void*)S.flag.data;
    memset(table, 0xFF, sizeof(CseSlot) * tcap);
    const u32 tmask = tcap - 1;
    bool changed = false;
    for (u32 i = 0; i < nc; ++i) {
        const u32 oi = cand[i];
        const PirOp& op = f->ops.data[oi];
        if ((op.flags & OPF_DEAD) || !cse_pure(op)) continue;
        const u32 b = op.block;
        const u64 k = S.ckey.data[oi];
        const u32 khi = (u32)(k >> 32);
        u32 slot = (u32)k & tmask;
        for (;;) {
            const u32 e = table[slot].op;
            if (e == NONE) { table[slot] = CseSlot{ oi, khi }; break; }
            if (table[slot].key_hi == khi) {
                const PirOp& eo = f->ops.data[e];
                if (!(eo.flags & OPF_DEAD) && same_op(f, eo, op) && f->vals.data[eo.dst].size == f->vals.data[op.dst].size &&
                    pir_dominates(f, eo.block, b)) {
                    pir_opt_note(f, oi);
                    to_copy(f, oi, eo.dst);
                    pir_opt_touch(f, oi);
                    changed = true;
                    break;
                }
            }
            slot = (slot + 1) & tmask;
        }
    }
    return changed;
}

// One sweep over the live ops in reverse post order. An op is simplified again only when it or the defining op of one
// of its sources changed since it was last simplified (pir_opt_touch marks the readers; the rules of the other kinds
// look no deeper, see always_kind). Any other op would find nothing to do, exactly as when it was last simplified: no
// rewrite, no new value.
bool pir_simplify_all(PirFunc* f) {
    PirOptState& S = f->opt;
    grow(f);
    build_seq(f);
    const u32 recent = ++S.sweep - 1;
    // Nothing changed since a sweep that changed nothing: only conditions are looked at again (one rule may create a
    // constant without rewriting anything); every other op would find nothing, exactly as then.
    const bool quiet = S.quiet_chg == S.nchg && S.quiet_kill == S.nkill;
    Arena* A = scratch(f);
    const u64 mark = A->used;
    const u32 nvals = f->vals.count;
    u32* uses = nullptr;
    if (S.has_trunc && !quiet) {
        // Uses as simplify sees them: every source is resolved through same-size copies first, so a value read through
        // a copy counts each reader of the copy (a call output copied to rax, then returned and truncated, has two
        // uses; counting the copy once let `trunc` narrow into a second, orphaned call output).
        if (S.rc_ok && S.rcval.count <= nvals) {
            uses = arena_push_array_raw<u32>(A, nvals + 1);
            if (!uses) return false;
            // from the reference counts: the see-through copies' readers move to their sources
            memcpy(uses, S.rcval.data, S.rcval.count * sizeof(u32));
            if (S.rcval.count < nvals) memset(uses + S.rcval.count, 0, (nvals - S.rcval.count) * sizeof(u32));
            u32 nc = 0;
            for (u32 i = 0; i < S.copies.count; ++i) {
                const u32 c = S.copies.data[i];
                const PirOp& op = f->ops.data[c];
                if ((op.flags & OPF_DEAD) || op.kind != P_COPY) { S.in_copies.data[c] = 0; continue; }
                S.copies.data[nc++] = c;
            }
            S.copies.count = nc;
            u32* moved = arena_push_array_raw<u32>(A, nc + 1);
            if (!moved) return false;
            for (u32 i = 0; i < nc; ++i) {
                const PirOp& op = f->ops.data[S.copies.data[i]];
                if (see_through(f, op) && op.src[0] < nvals) --uses[op.src[0]];
            }
            for (u32 i = 0; i < nc; ++i) {
                const PirOp& op = f->ops.data[S.copies.data[i]];
                moved[i] = see_through(f, op) && op.dst < nvals ? uses[op.dst] : 0;
            }
            for (u32 i = 0; i < nc; ++i) {
                const PirOp& op = f->ops.data[S.copies.data[i]];
                if (!moved[i]) continue;
                uses[resolve(f, op.dst)] += moved[i];
                uses[op.dst] -= moved[i];
            }
        } else {
            uses = arena_push_array<u32>(A, nvals + 1);
            if (!uses) return false;
            for (u32 i = 0; i < f->ops.count; ++i) {
                const PirOp* op = &f->ops.data[i];
                if (op->flags & OPF_DEAD) continue;
                if (see_through(f, *op)) continue;      // its readers count for the source
                const u32* s = pir_srcs(f, op);
                for (u32 k = 0; k < op->nsrc; ++k)
                    if (s[k] != NONE && s[k] < nvals) ++uses[resolve(f, s[k])];
            }
        }
    }
    bool changed = false;
    const u32 nseq = S.seq.count;
    for (u32 j = 0; j < nseq; ++j) {
        const u32 oi = S.seq.data[j];
        if (oi < S.meta.count && S.meta.data[oi].mark < recent) continue;
        if (quiet && f->ops.data[oi].kind != P_COND) continue;
        S.cur = j;
        pir_opt_note(f, oi);
        // values created during this sweep have no use count yet: treat as multi-use
        if (simplify(f, oi, uses, uses ? nvals : 0)) {
            changed = true;
            pir_opt_touch(f, oi);
        }
    }
    S.cur = NONE;
    A->used = mark;
    if (!changed && !f->pending.count) {
        S.quiet_chg = S.nchg;
        S.quiet_kill = S.nkill;
    }
    pir_apply_inserts(f);
    grow(f);
    build_seq(f);
    const bool phis = phi_cse(f);
    return cse(f) || phis || changed;
}

// Full mark from the roots (no reference counts yet), then the counts.
static void dce_full(PirFunc* f) {
    PirOptState& S = f->opt;
    const u32 n = f->ops.count;
    if (!vec_reserve(&S.flag, n + 1) || !vec_reserve(&S.tmp, n + 1)) return;
    u8* live = S.flag.data;
    u32* work = S.tmp.data;
    memset(live, 0, n);
    // reference counts of the live ops, counted while marking them
    S.rc_ok = S.dce.count == n && S.in_copies.count == n && vec_reserve(&S.rcval, f->vals.count + 1);
    S.susp.count = S.copies.count = 0;
    S.note_op = NONE;
    if (S.rc_ok) {
        PirOpDce* dce = S.dce.data;
        for (u32 i = 0; i < n; ++i) dce[i].rcop = 0;
        memset(S.in_copies.data, 0, n);
        memset(S.rcval.data, 0, f->vals.count * sizeof(u32));
        S.rcval.count = f->vals.count;
    }
    u32 nw = 0;
    const PirOp* ops = f->ops.data;
    for (u32 i = 0; i < n; ++i) {
        const PirOp& op = ops[i];
        if (is_root(op)) {
            live[i] = 1;
            work[nw++] = i;
        }
    }
    const PirVal* vals = f->vals.data;
    const u32 nvals = f->vals.count;
    const u32* ext = f->ext.data;
    u32* rcval = S.rc_ok ? S.rcval.data : nullptr;
    PirOpDce* dce = S.rc_ok ? S.dce.data : nullptr;
    while (nw) {
        const u32 oi = work[--nw];
        const PirOp& op = ops[oi];
        const u32 nsrc = op.nsrc;
        const u32* s = nsrc <= 3 ? op.src : ext + op.src[0];
        if (rcval) add_copy(S, oi, op);
        for (u32 k = 0; k < nsrc; ++k) {
            const u32 sv = s[k];
            if (sv >= nvals) continue;
            if (rcval) ++rcval[sv];
            const PirVal& v = vals[sv];
            if (v.kind != V_SSA || v.def >= n) continue;
            const u32 d = v.def;
            if (dce) ++dce[d].rcop;
            if (live[d] || (ops[d].flags & OPF_DEAD)) continue;
            live[d] = 1;
            work[nw++] = d;
        }
    }
    PirOp* ops_m = f->ops.data;
    for (u32 i = 0; i < n; ++i) {
        if (live[i] || (ops_m[i].flags & OPF_DEAD)) continue;
        ops_m[i].flags |= OPF_DEAD;
        ++S.nkill;
    }
}

static void kill(PirFunc* f, u32 oi) {
    PirOp& op = f->ops.data[oi];
    op.flags |= OPF_DEAD;
    ++f->opt.nkill;
    rc_srcs(f, pir_srcs(f, &op), op.nsrc, false);
}

// `u` (live) reads the value of op `d`.
static bool reads(const PirFunc* f, u32 u, u32 d) {
    const PirOp& op = f->ops.data[u];
    const u32* s = pir_srcs(f, &op);
    for (u32 k = 0; k < op.nsrc; ++k) {
        const u32 v = s[k];
        if (v != NONE && v < f->vals.count && f->vals.data[v].kind == V_SSA && f->vals.data[v].def == d) return true;
    }
    return false;
}

// Is op `d` (live, read, no root) still read on a path to a root? Searches its readers; without a root the ops met
// read only each other (a dead loop of phis) and are removed.
static void dce_check(PirFunc* f, u32 d, u32 live_ep) {
    PirOptState& S = f->opt;
    const u32 sid = ++S.dvis_ep;
    const u32 base = S.dstack.count;
    if (!vec_reserve(&S.dstack, base + 2)) { S.rc_ok = false; return; }
    S.dstack.data[S.dstack.count++] = d;                 // (op, next reader node) pairs
    S.dstack.data[S.dstack.count++] = S.meta.data[d].uhead;
    S.dce.data[d].dvis = sid;
    const u32 mbase = S.dmet.count;
    vec_push(&S.dmet, d);
    while (S.dstack.count > base) {
        const u32 x = S.dstack.data[S.dstack.count - 2];
        u32& nd = S.dstack.data[S.dstack.count - 1];
        if (nd == NONE) { S.dstack.count -= 2; continue; }
        const u32 u = S.unode.data[2 * nd];
        nd = S.unode.data[2 * nd + 1];
        const PirOp& uo = f->ops.data[u];
        if ((uo.flags & OPF_DEAD) || S.dce.data[u].dvis == sid || !reads(f, u, x)) continue;
        if (is_root(uo) || S.dce.data[u].dvis == live_ep) {
            // a path to a root: every op on the stack is live
            for (u32 k = base; k < S.dstack.count; k += 2) S.dce.data[S.dstack.data[k]].dvis = live_ep;
            S.dstack.count = base;
            S.dmet.count = mbase;
            return;
        }
        S.dce.data[u].dvis = sid;
        vec_push(&S.dmet, u);
        if (!vec_reserve(&S.dstack, S.dstack.count + 2)) { S.rc_ok = false; S.dstack.count = base; S.dmet.count = mbase; return; }
        S.dstack.data[S.dstack.count++] = u;
        S.dstack.data[S.dstack.count++] = S.meta.data[u].uhead;
    }
    for (u32 k = mbase; k < S.dmet.count; ++k)
        if (!(f->ops.data[S.dmet.data[k]].flags & OPF_DEAD)) kill(f, S.dmet.data[k]);
    S.dmet.count = mbase;
}

// Dead code: ops no root reads, directly or through other ops. With reference counts only the ops that lost a reader
// since the last run are looked at (S.susp); an op nothing reads is removed, one still read is checked for a path to
// a root. Removing an op makes its sources' ops suspects in turn. Same result as marking from the roots.
void pir_dce(PirFunc* f) {
    PirOptState& S = f->opt;
    if (!grow(f)) S.rc_ok = false;
    if (!S.rc_ok) {
        if (S.dce_chg == S.nchg) return;                // nothing rewritten since the last full run
        dce_full(f);
        S.dce_chg = S.nchg;
        return;
    }
    if (!S.susp.count) return;
    const u32 live_ep = ++S.dvis_ep;                    // ops found live in this run
    while (S.susp.count && S.rc_ok) {
        const u32 d = S.susp.data[--S.susp.count];
        if (d >= f->ops.count) continue;
        const PirOp& op = f->ops.data[d];
        if ((op.flags & OPF_DEAD) || is_root(op) || S.dce.data[d].dvis == live_ep) continue;
        if (!S.dce.data[d].rcop) kill(f, d);
        else dce_check(f, d, live_ep);
    }
    if (!S.rc_ok) {                                     // out of memory on the way: mark from the roots
        dce_full(f);
        S.dce_chg = S.nchg;
    }
}

bool pir_optimize(PirFunc* f, bool keep_snap) {
    PirOptState& S = f->opt;
    const u32 n = f->ops.count;
    // Fast-path: nothing changed since the previous fixpoint (common after no-op pir_prune_calls / pir_idioms).
    if (S.valid && S.meta.count == n && S.snap.count == n && S.snap_ext.count == f->ext.count &&
        !f->pending.count && !S.clog.count &&
        S.seq_ver == S.order_ver && S.seq_kill == S.nkill &&
        S.quiet_chg == S.nchg && S.quiet_kill == S.nkill &&
        S.count_chg == S.nchg && S.count_kill == S.nkill &&
        (S.rc_ok ? S.susp.count == 0 : S.dce_chg == S.nchg) &&
        (!f->ret_kind || S.demand_clean == S.nchg) &&
        (!n || !memcmp(f->ops.data, S.snap.data, (size_t)n * sizeof(PirOp))) &&
        (!f->ext.count || !memcmp(f->ext.data, S.snap_ext.data, (size_t)f->ext.count * sizeof(u32)))) {
        return false;
    }
    opt_begin(f);
    const u32 chg0 = S.nchg, kill0 = S.nkill;
    for (u32 iter = 0; iter < 24; ++iter) {
        const bool changed = pir_simplify_all(f);
        pir_dce(f);
        if (changed) continue;
        // at a fixpoint, once the returns are fixed (until then every return reads the whole of rax)
        if (!f->ret_kind || S.demand_clean == S.nchg) break;
        if (!pir_demand_narrow(f)) { S.demand_clean = S.nchg; break; }
        pir_dce(f);
    }
    if (S.count_chg != S.nchg || S.count_kill != S.nkill) {
        if (S.rc_ok && S.rcval.count <= f->vals.count) {
            PirVal* vals = f->vals.data;
            const u32* rc = S.rcval.data;
            const u32 n0 = S.rcval.count, nv = f->vals.count;
            for (u32 v = 0; v < n0; ++v)
                if (vals[v].kind != V_CONST) vals[v].uses = rc[v];
            for (u32 v = n0; v < nv; ++v)
                if (vals[v].kind != V_CONST) vals[v].uses = 0;
            S.count_chg = S.nchg;
            S.count_kill = S.nkill;
        } else {
            pir_count_uses(f);
        }
    }
    if (keep_snap) opt_end(f);
    else S.valid = false;
    return S.nchg != chg0 || S.nkill != kill0;
}

u32 pir_find_escapes(PirFunc* f) {
    u32 added = 0;
    const PirOp* ops = f->ops.data;
    const u32 nops = f->ops.count;
    const PirVal* vals = f->vals.data;
    const u32 nvals = f->vals.count;
    const u32* ext = f->ext.data;
    auto record_esc_obj = [&](u32 sv, u32 obj_sz) {
        if (!obj_sz || sv >= nvals || !pir_is_stack_const(f, sv)) return;
        const i64 off = (i64)vals[sv].c;
        if (off < -0x1000000 || off > 0x1000000) return;
        if (arch_is_x86(f->arch) && off >= 0 && off < (i64)f->ptr) return;
        const i32 o32 = (i32)off;
        for (u32 e = 0; e < f->end_addrs.count; ++e)
            if (f->end_addrs.data[e] == o32) return;
        u32 sz = obj_sz;
        if (off < 0) {
            const u32 z = sp_zone_of(off);
            const i64 lim = z ? sp_zone_base(z) + SP_ZONE_GAP / 2 : 0;
            if (off >= lim) return;
            if ((i64)sz > lim - off) sz = (u32)(lim - off);
        } else if (off + (i64)sz > 0x1000000) {
            sz = (u32)(0x1000000 - off);
        }
        if (!sz) return;
        for (u32 e = 0; e < f->esc_objs.count; ++e) {
            PirEscObj& cur = f->esc_objs.data[e];
            if (cur.off <= o32 && (i64)o32 + (i64)sz <= (i64)cur.off + (i64)cur.size) return;
            if (cur.off == o32) {
                if (sz > cur.size) { cur.size = sz; ++added; }
                return;
            }
        }
        vec_push(&f->esc_objs, PirEscObj{ o32, sz });
        ++added;
    };
    for (u32 i = 0; i < nops; ++i) {
        const PirOp* op = &ops[i];
        if (op->flags & OPF_DEAD) continue;
        const u32 nsrc = op->nsrc;
        const u32* s = nsrc <= 3 ? op->src : ext + op->src[0];
        for (u32 k = 0; k < nsrc; ++k) {
            const u32 sv = s[k];
            if (sv >= nvals) continue;
            const PirVal& v = vals[sv];
            if (v.kind != V_CONST || !(v.vf & VF_STACK)) continue;
            const i64 off = (i64)v.c;
            if (off < -0x1000000 || off > 0x1000000) continue;
            bool known = false;
            for (u32 r = 0; r + 1 < f->esc_ranges.count && !known; r += 2)
                known = off >= f->esc_ranges.data[r] && off <= f->esc_ranges.data[r + 1];
            for (u32 e = 0; e < f->escapes.count && !known; ++e) known = f->escapes.data[e] == (i32)off;
            if (known) continue;
            vec_push(&f->escapes, (i32)off);
            ++added;
        }
        if (op->kind != P_CALL || !f->dc || f->vm || !f->cc || nsrc < 2 || !pir_is_int(f, s[0])) continue;
        const Rva target = image_rva(&f->prog->img, cv(f, s[0]));
        const u32 fn = target != RVA_NONE ? an_func_at(f->an, target) : NONE;
        const FuncSummary* sum = fn != NONE ? decomp_summary(f->dc, fn) : nullptr;
        if (!sum || sum->state != 2) continue;
        bool has_ext = false;
        for (u32 k = 0; k < 8; ++k)
            if (sum->arg_extent[k]) { has_ext = true; break; }
        if (!has_ext) continue;
        const DecompProto* proto = decomp_proto_ref(f->dc, target);
        const bool has_proto = proto && proto->nargs != 0xFF && !proto->variadic;
        const CallConvDesc* ccc = has_proto && proto->cc != ACC_DEFAULT ? abi_cc((AbiCc)proto->cc) : f->cc;
        static const u8 fast[2] = { AR_CX, AR_DX };
        const bool is_x86 = arch_is_x86(f->arch);
        const u8* iregs = ccc->int_args;
        u32 niregs = ccc->int_arg_count;
        if (!niregs && sum->int_args && is_x86) { iregs = fast; niregs = 2; }
        const u8* sum_regs = f->cc->int_arg_count ? f->cc->int_args : (is_x86 ? fast : nullptr);
        const u32 nsum_regs = f->cc->int_arg_count ? f->cc->int_arg_count : (is_x86 ? 2u : 0u);
        if (has_proto) {
            u32 regi = 0, flti = 0;
            for (u32 a = 0; a < proto->nargs && 2 + a < nsrc; ++a) {
                const bool fl = proto->arg_kind[a] == ARGK_FLOAT;
                const u32 pos = ccc->positional ? a : (fl ? flti : regi);
                if (fl && pos < ccc->float_arg_count) {
                    ++flti;
                } else if (!fl && pos < niregs) {
                    if (pos < 8 && pos < nsum_regs && iregs[pos] == sum_regs[pos] && sum->arg_extent[pos])
                        record_esc_obj(s[2 + a], sum->arg_extent[pos]);
                    ++regi;
                }
            }
        } else {
            const u32 sum_nr = ccc->positional && sum->stack_args ? niregs : sum->int_args < niregs ? sum->int_args : niregs;
            for (u32 k = 0; k < sum_nr && k < 8 && 2 + k < nsrc; ++k) {
                if (ccc->positional && ((sum->float_mask >> k) & 1)) continue;
                if (sum->arg_extent[k]) record_esc_obj(s[2 + k], sum->arg_extent[k]);
            }
        }
    }
    return added;
}

// ---- IR CFG passes: dominating branch-condition propagation and reverse jump threading ----

namespace {
struct CondFact {
    u32 val;
    u64 c;
    u8 size;
    u8 is_stack;
    u32 prev;                       // previous fact index for `val`, NONE if none
};

struct CmpFact {
    u16 kind;
    u8 truth;
    u32 a, b;
};

struct PropFrame {
    u32 b;
    u32 ci;
    u32 fmark;
    u32 cmark;
};
}  // namespace

// Finds the last live op of block `b`, or NONE.
static u32 block_term_op(const PirFunc* f, u32 b) {
    const PirBlock& B = f->blocks.data[b];
    for (u32 k = B.count; k-- > 0;) {
        const u32 oi = f->order.data[B.first + k];
        if (!(f->ops.data[oi].flags & OPF_DEAD)) return oi;
    }
    return NONE;
}

// Evaluates a boolean expression when all its leaves are constants (after substitution). Returns -1 if not constant.
static int eval_const_bool(PirFunc* f, u32 v, u32 depth = 0) {
    if (v == NONE || depth > 8) return -1;
    v = resolve(f, v);
    if (is_c(f, v)) return cv(f, v) != 0 ? 1 : 0;
    const PirOp* d = pir_def(f, v);
    if (!d) return -1;
    if (d->kind == P_LNOT) {
        const int r = eval_const_bool(f, d->src[0], depth + 1);
        return r < 0 ? -1 : !r;
    }
    if (d->kind == P_LAND) {
        const int a = eval_const_bool(f, d->src[0], depth + 1);
        if (a == 0) return 0;
        const int b = eval_const_bool(f, d->src[1], depth + 1);
        if (b == 0) return 0;
        return (a == 1 && b == 1) ? 1 : -1;
    }
    if (d->kind == P_LOR) {
        const int a = eval_const_bool(f, d->src[0], depth + 1);
        if (a == 1) return 1;
        const int b = eval_const_bool(f, d->src[1], depth + 1);
        if (b == 1) return 1;
        return (a == 0 && b == 0) ? 0 : -1;
    }
    if (d->kind >= P_EQ && d->kind <= P_SGE) {
        const u32 a = resolve(f, d->src[0]), b = resolve(f, d->src[1]);
        u64 r = 0;
        if (is_c(f, a) && is_c(f, b) && fold_cmp(d->kind, cv(f, a), cv(f, b), vsz(f, a), &r)) return r ? 1 : 0;
        if (a == b)
            return (d->kind == P_EQ || d->kind == P_ULE || d->kind == P_UGE || d->kind == P_SLE || d->kind == P_SGE) ? 1 : 0;
    }
    return -1;
}

// Rewrites a P_PHI op after its incoming arms have been compacted into `buf[0..nw)`.
static void set_phi_arms(PirFunc* f, u32 oi, const u32* buf, u32 nw) {
    if (nw == 0) {
        PirOp* op = &f->ops.data[oi];
        op->kind = P_UNDEF;
        op->nsrc = 0;
        op->src[0] = op->src[1] = op->src[2] = NONE;
        return;
    }
    if (nw == 1) {
        PirOp* op = &f->ops.data[oi];
        if (buf[0] == op->dst || buf[0] == NONE) {
            op->kind = P_UNDEF;
            op->nsrc = 0;
            op->src[0] = op->src[1] = op->src[2] = NONE;
        } else {
            op->kind = P_COPY;
            op->nsrc = 1;
            op->src[0] = buf[0];
            op->src[1] = op->src[2] = NONE;
        }
        return;
    }
    pir_set_srcs(f, oi, buf, nw);
}

// Removes ops and outgoing edges from blocks made unreachable after a CFG edit, compacting successor phis and
// rebuilding CFG/dominator tables so phis and preds stay in lockstep.
static void prune_unreachable_cfg(PirFunc* f) {
    const u32 nb = f->blocks.count;
    for (u32 iter = 0; iter < 8; ++iter) {
        bool removed_edge = false;
        for (u32 b = 0; b < nb; ++b) {
            PirBlock& B = f->blocks.data[b];
            if (B.rpo != NONE) continue;
            for (u32 k = 0; k < B.count; ++k) f->ops.data[f->order.data[B.first + k]].flags |= OPF_DEAD;
            if (B.nsucc) removed_edge = true;
        }
        if (!removed_edge) break;
        u32 buf[256];
        for (u32 b = 0; b < nb; ++b) {
            const PirBlock& B = f->blocks.data[b];
            if (B.rpo == NONE || !B.npred) continue;
            bool any_dead = false;
            for (u32 p = 0; p < B.npred && !any_dead; ++p)
                if (f->blocks.data[f->preds.data[B.pred + p]].rpo == NONE) any_dead = true;
            if (!any_dead) continue;
            for (u32 k = 0; k < B.count; ++k) {
                const u32 oi = f->order.data[B.first + k];
                const PirOp& op = f->ops.data[oi];
                if ((op.flags & OPF_DEAD) || op.kind != P_PHI) continue;
                if (op.nsrc != B.npred) continue;
                const u32* s = pir_srcs(f, &op);
                u32 nw = 0;
                for (u32 p = 0; p < op.nsrc && nw < 256; ++p)
                    if (f->blocks.data[f->preds.data[B.pred + p]].rpo != NONE) buf[nw++] = s[p];
                set_phi_arms(f, oi, buf, nw);
            }
        }
        for (u32 b = 0; b < nb; ++b)
            if (f->blocks.data[b].rpo == NONE) f->blocks.data[b].nsucc = 0;
        pir_build_cfg_info(f);
    }
}

bool pir_prop_conds(PirFunc* f) {
    if (!f || !f->ssa || !f->dc || f->blocks.count < 2 || f->rpo.count < 2) return false;
    bool any_changed = false;
    bool any_cfg = false;
    for (u32 round = 0; round < 4; ++round) {
        const u32 nb = f->blocks.count;
        const u32 nv0 = f->vals.count;
        if (nb < 2 || f->rpo.count < 2) break;
        Arena* A = scratch(f);
        const u64 mark = A->used;
        u32* cfirst = arena_push_array<u32>(A, nb + 2);
        u32* child = arena_push_array_raw<u32>(A, nb + 1);
        u32* fill = arena_push_array_raw<u32>(A, nb + 1);
        u32* val_fact = arena_push_array_raw<u32>(A, nv0 + 1);
        u8* drop_succ = arena_push_array_raw<u8>(A, nb + 1);
        constexpr u32 FACT_CAP = 1024;
        CondFact* facts = arena_push_array_raw<CondFact>(A, FACT_CAP);
        CmpFact* cfacts = arena_push_array_raw<CmpFact>(A, FACT_CAP);
        PropFrame* st = arena_push_array_raw<PropFrame>(A, nb + 1);
        if (!cfirst || !child || !fill || !val_fact || !drop_succ || !facts || !cfacts || !st) { A->used = mark; break; }
        memset(val_fact, 0xFF, (size_t)nv0 * sizeof(u32));
        memset(drop_succ, 0xFF, nb);
        const PirBlock* B = f->blocks.data;
        for (u32 b = 0; b < nb; ++b)
            if (B[b].rpo != NONE && B[b].idom != NONE && B[b].idom < nb) ++cfirst[B[b].idom + 1];
        for (u32 b = 0; b < nb; ++b) cfirst[b + 1] += cfirst[b];
        memcpy(fill, cfirst, (size_t)(nb + 1) * sizeof(u32));
        for (u32 b = 0; b < nb; ++b)
            if (B[b].rpo != NONE && B[b].idom != NONE && B[b].idom < nb) child[fill[B[b].idom]++] = b;

        u32 nfacts = 0, ncfacts = 0;
        bool round_chg = false, round_cfg = false;

        auto push_val = [&](u32 v, u64 c, u8 sz, u8 is_stk) {
            if (v >= nv0 || nfacts >= FACT_CAP) return;
            facts[nfacts] = CondFact{ v, c, sz, is_stk, val_fact[v] };
            val_fact[v] = nfacts++;
        };
        auto push_cmp = [&](u16 kind, u32 a, u32 b, bool truth) {
            if (ncfacts >= FACT_CAP) return;
            cfacts[ncfacts++] = CmpFact{ kind, truth ? (u8)1 : (u8)0, a, b };
            if (const u16 neg = negate_cmp(kind); neg && ncfacts < FACT_CAP)
                cfacts[ncfacts++] = CmpFact{ neg, truth ? (u8)0 : (u8)1, a, b };
        };

        auto record_cond = [&](auto&& self, u32 cond, bool truth, u32 depth) -> void {
            if (cond == NONE || depth > 8) return;
            cond = resolve(f, cond);
            if (cond >= nv0 || pir_is_const(f, cond)) return;
            if (vsz(f, cond) == 1) push_val(cond, truth ? 1ull : 0ull, 1, 0);
            const PirOp* d = pir_def(f, cond);
            if (!d) return;
            if (d->kind == P_LNOT) { self(self, d->src[0], !truth, depth + 1); return; }
            if (d->kind == P_LAND && truth) {
                self(self, d->src[0], true, depth + 1);
                self(self, d->src[1], true, depth + 1);
                return;
            }
            if (d->kind == P_LOR && !truth) {
                self(self, d->src[0], false, depth + 1);
                self(self, d->src[1], false, depth + 1);
                return;
            }
            if (d->kind >= P_EQ && d->kind <= P_SGE && d->nsrc == 2) {
                const u32 a = resolve(f, d->src[0]), b = resolve(f, d->src[1]);
                push_cmp(d->kind, a, b, truth);
                const bool eq_true = (d->kind == P_EQ && truth) || (d->kind == P_NE && !truth);
                if (eq_true) {
                    const bool ca = pir_is_const(f, a), cb = pir_is_const(f, b);
                    if (ca != cb) {
                        const u32 v = ca ? b : a;
                        const u32 k = ca ? a : b;
                        const u64 kv = cv(f, k);
                        const u8 stk = pir_is_stack_const(f, k) ? 1 : 0;
                        push_val(v, kv, (u8)vsz(f, v), stk);
                        if (!stk) {
                            const PirOp* dv = pir_def(f, v);
                            if (dv && (dv->kind == P_ZEXT || dv->kind == P_SEXT)) {
                                const u32 x = resolve(f, dv->src[0]);
                                const u32 xs = vsz(f, x);
                                const bool fits = dv->kind == P_ZEXT ? (kv & ~pir_mask(xs)) == 0
                                                                     : pir_sext(kv, vsz(f, v)) == pir_sext(kv, xs);
                                if (fits) push_val(x, kv & pir_mask(xs), (u8)xs, 0);
                            }
                        }
                    }
                } else if ((d->kind == P_NE && truth) || (d->kind == P_EQ && !truth)) {
                    const bool ca = is_c(f, a), cb = is_c(f, b);
                    if (ca != cb) {
                        const u32 v = ca ? b : a;
                        const u64 kv = cv(f, ca ? a : b);
                        if (is_bool(f, v) && kv <= 1) self(self, v, kv == 0, depth + 1);
                    }
                }
            }
        };

        // True when every path from entry to `c` must traverse the single branch edge `p -> c`.
        auto edge_dominates = [&](u32 p, u32 c, u32* out_cond, bool* out_truth) -> bool {
            if (B[p].nsucc != 2 || drop_succ[p] != 0xFF) return false;
            const u32 s0 = f->succs.data[B[p].succ], s1 = f->succs.data[B[p].succ + 1];
            if (s0 == s1 || (c != s0 && c != s1)) return false;
            const u32 term = block_term_op(f, p);
            if (term == NONE || f->ops.data[term].kind != P_CBRANCH || f->ops.data[term].nsrc != 1) return false;
            for (u32 k = 0; k < B[c].npred; ++k) {
                const u32 q = f->preds.data[B[c].pred + k];
                if (q >= nb || B[q].rpo == NONE || q == p) continue;
                if (!pir_dominates(f, c, q)) return false;
            }
            *out_cond = f->ops.data[term].src[0];
            *out_truth = (c == s0);
            return true;
        };

        u32 sp = 0;
        st[sp++] = PropFrame{ f->entry, NONE, 0, 0 };
        while (sp) {
            PropFrame& fr = st[sp - 1];
            const u32 b = fr.b;
            if (fr.ci == NONE) {
                fr.ci = 0;
                fr.fmark = nfacts;
                fr.cmark = ncfacts;
                const u32 par = B[b].idom;
                if (par != NONE && par < nb) {
                    u32 cond = NONE;
                    bool truth = false;
                    if (edge_dominates(par, b, &cond, &truth)) record_cond(record_cond, cond, truth, 0);
                }
                if (nfacts || ncfacts) {
                    const u32 bend = B[b].first + B[b].count;
                    for (u32 idx = B[b].first; idx < bend; ++idx) {
                        const u32 oi = f->order.data[idx];
                        PirOp* op = &f->ops.data[oi];
                        if (op->flags & OPF_DEAD) continue;
                        if (op->kind != P_PHI) {
                            const u32 nsrc = op->nsrc;
                            for (u32 k = 0; k < nsrc; ++k) {
                                const u32 sv = pir_srcs(f, &f->ops.data[oi])[k];
                                if (sv >= nv0 || val_fact[sv] == NONE) continue;
                                const CondFact& cf = facts[val_fact[sv]];
                                const u32 cval = cf.is_stack ? pir_stack_const(f, (i64)cf.c, cf.size) : pir_const(f, cf.c, cf.size);
                                pir_srcs_mut(f, &f->ops.data[oi])[k] = cval;
                                round_chg = true;
                            }
                            op = &f->ops.data[oi];
                        }
                        if (op->kind >= P_EQ && op->kind <= P_SGE && op->nsrc == 2 && ncfacts) {
                            const u32 a = resolve(f, op->src[0]), bv = resolve(f, op->src[1]);
                            for (u32 ci = ncfacts; ci-- > 0;) {
                                const CmpFact& cf = cfacts[ci];
                                if (cf.kind == op->kind && cf.a == a && cf.b == bv) {
                                    const u32 cval = pir_const(f, cf.truth, 1);
                                    to_copy(f, oi, cval);
                                    round_chg = true;
                                    break;
                                }
                            }
                        }
                    }
                }
                if (B[b].nsucc == 2) {
                    const u32 term = block_term_op(f, b);
                    if (term != NONE && f->ops.data[term].kind == P_CBRANCH && f->ops.data[term].nsrc == 1) {
                        const int ev = eval_const_bool(f, f->ops.data[term].src[0]);
                        if (ev >= 0) {
                            drop_succ[b] = ev ? 1 : 0;
                            round_cfg = true;
                        }
                    }
                }
            }
            if (cfirst[b] + fr.ci < cfirst[b + 1]) {
                const u32 c = child[cfirst[b] + fr.ci++];
                // Don't descend into a child whose only entry edge from `b` was just folded away.
                if (drop_succ[b] != 0xFF && B[b].nsucc == 2) {
                    const u32 dropped = f->succs.data[B[b].succ + drop_succ[b]];
                    const u32 kept = f->succs.data[B[b].succ + (1 - drop_succ[b])];
                    if (c == dropped && c != kept && B[c].npred == 1) continue;
                }
                st[sp++] = PropFrame{ c, NONE, 0, 0 };
                continue;
            }
            while (nfacts > fr.fmark) {
                --nfacts;
                val_fact[facts[nfacts].val] = facts[nfacts].prev;
            }
            ncfacts = fr.cmark;
            --sp;
        }

        if (round_cfg) {
            u32* arm_cur = arena_push_array<u32>(A, nb + 1);
            u8* arm_drop = arena_push_array<u8>(A, f->preds.count + 1);
            u8* blk_drop = arena_push_array<u8>(A, nb + 1);
            if (arm_cur && arm_drop && blk_drop) {
                for (u32 u = 0; u < nb; ++u) {
                    const PirBlock& U = f->blocks.data[u];
                    for (u32 j = 0; j < U.nsucc; ++j) {
                        const u32 t = f->succs.data[U.succ + j];
                        if (t >= nb) continue;
                        const u32 arm = arm_cur[t]++;
                        if (drop_succ[u] == j) {
                            arm_drop[f->blocks.data[t].pred + arm] = 1;
                            blk_drop[t] = 1;
                        }
                    }
                }
                u32 buf[256];
                for (u32 t = 0; t < nb; ++t) {
                    if (!blk_drop[t]) continue;
                    const PirBlock& T = f->blocks.data[t];
                    for (u32 k = 0; k < T.count; ++k) {
                        const u32 oi = f->order.data[T.first + k];
                        const PirOp& op = f->ops.data[oi];
                        if ((op.flags & OPF_DEAD) || op.kind != P_PHI) continue;
                        if (op.nsrc != T.npred) continue;
                        const u32* s = pir_srcs(f, &op);
                        u32 nw = 0;
                        for (u32 p = 0; p < op.nsrc && nw < 256; ++p)
                            if (!arm_drop[T.pred + p]) buf[nw++] = s[p];
                        set_phi_arms(f, oi, buf, nw);
                    }
                }
                for (u32 b = 0; b < nb; ++b) {
                    if (drop_succ[b] == 0xFF) continue;
                    const u32 keep = f->succs.data[f->blocks.data[b].succ + (1 - drop_succ[b])];
                    f->blocks.data[b].nsucc = 1;
                    f->succs.data[f->blocks.data[b].succ] = keep;
                    const u32 term = block_term_op(f, b);
                    if (term != NONE) {
                        PirOp* to = &f->ops.data[term];
                        to->kind = P_BRANCH;
                        to->nsrc = 0;
                        to->src[0] = to->src[1] = to->src[2] = NONE;
                    }
                }
                A->used = mark;
                pir_build_cfg_info(f);
                prune_unreachable_cfg(f);
            } else {
                A->used = mark;
            }
        } else {
            A->used = mark;
        }
        any_changed |= round_chg;
        any_cfg |= round_cfg;
        if (!round_cfg) break;
    }
    if (any_cfg) {
        pir_opt_reset(f);
        pir_dce(f);
    }
    return any_changed || any_cfg;
}

// Evaluates `v` (inside join block `J`) assuming control arrived along predecessor arm `pi`.
static bool eval_for_pred(PirFunc* f, u32 J, u32 pi, u32 v, u64* out, u32 depth) {
    if (v == NONE || depth > 8) return false;
    v = resolve(f, v);
    if (is_c(f, v)) { *out = cv(f, v); return true; }
    const PirOp* d = pir_def(f, v);
    if (!d || d->block != J) return false;
    if (d->kind == P_PHI) {
        if (pi >= d->nsrc) return false;
        const u32 inc = resolve(f, pir_srcs(f, d)[pi]);
        if (is_c(f, inc)) { *out = cv(f, inc); return true; }
        return false;
    }
    if (d->kind == P_COPY) return eval_for_pred(f, J, pi, d->src[0], out, depth + 1);
    if (d->kind == P_LNOT) {
        u64 a = 0;
        if (!eval_for_pred(f, J, pi, d->src[0], &a, depth + 1)) return false;
        *out = a == 0 ? 1 : 0;
        return true;
    }
    if (d->kind == P_LAND) {
        u64 a = 0, b = 0;
        const bool ha = eval_for_pred(f, J, pi, d->src[0], &a, depth + 1);
        if (ha && !a) { *out = 0; return true; }
        const bool hb = eval_for_pred(f, J, pi, d->src[1], &b, depth + 1);
        if (hb && !b) { *out = 0; return true; }
        if (ha && hb) { *out = (a && b) ? 1 : 0; return true; }
        return false;
    }
    if (d->kind == P_LOR) {
        u64 a = 0, b = 0;
        const bool ha = eval_for_pred(f, J, pi, d->src[0], &a, depth + 1);
        if (ha && a) { *out = 1; return true; }
        const bool hb = eval_for_pred(f, J, pi, d->src[1], &b, depth + 1);
        if (hb && b) { *out = 1; return true; }
        if (ha && hb) { *out = (a || b) ? 1 : 0; return true; }
        return false;
    }
    if (d->kind == P_ZEXT || d->kind == P_SEXT) {
        u64 a = 0;
        if (!eval_for_pred(f, J, pi, d->src[0], &a, depth + 1) || d->size > 8) return false;
        const u32 ss = vsz(f, d->src[0]);
        *out = (d->kind == P_ZEXT ? (a & pir_mask(ss)) : (u64)pir_sext(a, ss)) & pir_mask(d->size);
        return true;
    }
    if (d->kind == P_TRUNC) {
        u64 a = 0;
        if (!eval_for_pred(f, J, pi, d->src[0], &a, depth + 1) || d->size > 8 || d->aux2 >= 8) return false;
        *out = (a >> (d->aux2 * 8)) & pir_mask(d->size);
        return true;
    }
    if (d->kind == P_NEG || d->kind == P_NOT) {
        u64 a = 0;
        if (!eval_for_pred(f, J, pi, d->src[0], &a, depth + 1) || d->size > 8) return false;
        *out = (d->kind == P_NEG ? (0ull - a) : ~a) & pir_mask(d->size);
        return true;
    }
    if (d->kind == P_SELECT && d->nsrc == 3) {
        u64 c = 0;
        if (!eval_for_pred(f, J, pi, d->src[0], &c, depth + 1)) return false;
        return eval_for_pred(f, J, pi, c ? d->src[1] : d->src[2], out, depth + 1);
    }
    if (d->kind >= P_EQ && d->kind <= P_SGE && d->nsrc == 2) {
        u64 a = 0, b = 0;
        if (!eval_for_pred(f, J, pi, d->src[0], &a, depth + 1) || !eval_for_pred(f, J, pi, d->src[1], &b, depth + 1))
            return false;
        return fold_cmp(d->kind, a, b, vsz(f, d->src[0]), out);
    }
    if (d->kind >= P_ADD && d->kind <= P_SREM && d->nsrc == 2) {
        u64 a = 0, b = 0;
        if (!eval_for_pred(f, J, pi, d->src[0], &a, depth + 1) || !eval_for_pred(f, J, pi, d->src[1], &b, depth + 1))
            return false;
        return fold_bin(d->kind, a, b, d->size, out);
    }
    return false;
}

static bool is_threadable_pure(const PirOp& op) {
    if (pir_has_side_effects(&op)) return false;
    switch (op.kind) {
        case P_COPY: case P_ADD: case P_SUB: case P_MUL: case P_UDIV: case P_SDIV: case P_UREM: case P_SREM:
        case P_AND: case P_OR: case P_XOR: case P_SHL: case P_SHR: case P_SAR: case P_ROL: case P_ROR:
        case P_NEG: case P_NOT: case P_ZEXT: case P_SEXT: case P_TRUNC: case P_INSERT: case P_CONCAT:
        case P_EQ: case P_NE: case P_ULT: case P_ULE: case P_UGT: case P_UGE:
        case P_SLT: case P_SLE: case P_SGT: case P_SGE: case P_LNOT: case P_LAND: case P_LOR: case P_SELECT:
            return true;
        default: return false;
    }
}

bool pir_thread_jumps(PirFunc* f) {
    if (!f || !f->ssa || !f->dc || f->blocks.count < 3) return false;
    constexpr u32 MAX_THREADED = 32;
    u32 threaded = 0;
    while (threaded < MAX_THREADED) {
        const u32 nb = f->blocks.count;
        bool did_one = false;
        for (u32 ri = 0; ri < f->rpo.count && !did_one; ++ri) {
            const u32 J = f->rpo.data[ri];
            if (J == f->entry || J >= nb) continue;
            const PirBlock& BJ = f->blocks.data[J];
            if (BJ.rpo == NONE || BJ.npred < 2 || BJ.nsucc != 2 || BJ.neh) continue;
            const u32 s0 = f->succs.data[BJ.succ], s1 = f->succs.data[BJ.succ + 1];
            if (s0 >= nb || s1 >= nb || s0 == s1 || s0 == J || s1 == J) continue;
            // Verify J is a small join block: phis (<= 32) + <= 6 pure ops + P_CBRANCH.
            u32 term = NONE, nphi = 0, npure = 0;
            bool ok_j = true;
            for (u32 k = 0; k < BJ.count && ok_j; ++k) {
                const u32 oi = f->order.data[BJ.first + k];
                const PirOp& op = f->ops.data[oi];
                if (op.flags & OPF_DEAD) continue;
                if (term != NONE) { ok_j = false; break; }
                if (op.kind == P_PHI) {
                    if (++nphi > 32 || op.nsrc != BJ.npred) ok_j = false;
                } else if (op.kind == P_CBRANCH) {
                    if (op.nsrc != 1) ok_j = false;
                    term = oi;
                } else if (is_threadable_pure(op)) {
                    if (++npure > 6) ok_j = false;
                } else {
                    ok_j = false;
                }
            }
            if (!ok_j || !nphi || term == NONE) continue;
            const u32 cond = f->ops.data[term].src[0];

            for (u32 pi = 0; pi < BJ.npred && !did_one; ++pi) {
                const u32 P = f->preds.data[BJ.pred + pi];
                if (P >= nb || f->blocks.data[P].rpo == NONE || P == J) continue;
                u64 cval = 0;
                if (!eval_for_pred(f, J, pi, cond, &cval, 0)) continue;
                const u32 T = cval ? s0 : s1;
                if (T == P || T == J) continue;
                const PirBlock& BP = f->blocks.data[P];
                const u32 pterm = block_term_op(f, P);
                if (pterm == NONE) continue;
                const u16 pk = f->ops.data[pterm].kind;
                if (pk != P_BRANCH && pk != P_CBRANCH) continue;
                // Find the unique edge P -> J, and check if P already goes to T.
                u32 ei = NONE, to_j_cnt = 0;
                bool already_to_T = false;
                for (u32 e = 0; e < BP.nsucc; ++e) {
                    const u32 sc = f->succs.data[BP.succ + e];
                    if (sc == J) { ei = e; ++to_j_cnt; }
                    if (sc == T) already_to_T = true;
                }
                if (to_j_cnt != 1) continue;
                const PirBlock& BT = f->blocks.data[T];
                if (!already_to_T && BT.npred >= 255) continue;
                // If P already branches to T and T has phis, skip to avoid parallel edges into phis.
                bool t_has_phi = false;
                u32 j_arm = NONE;
                for (u32 k = 0; k < BT.npred; ++k)
                    if (f->preds.data[BT.pred + k] == J) { j_arm = k; break; }
                if (j_arm == NONE) continue;
                for (u32 k = 0; k < BT.count; ++k) {
                    const PirOp& to = f->ops.data[f->order.data[BT.first + k]];
                    if ((to.flags & OPF_DEAD) || to.kind != P_PHI) continue;
                    t_has_phi = true;
                    if (to.nsrc != BT.npred) { j_arm = NONE; break; }
                }
                if (j_arm == NONE || (already_to_T && t_has_phi)) continue;

                // Ensure no non-phi op in J is used outside J, and any phi in J used outside J is only read
                // as a P_PHI arm on edge J -> s0 or J -> s1 (preserving SSA dominance).
                bool safe = true;
                const PirOp* ops = f->ops.data;
                const u32 nops = f->ops.count;
                for (u32 oi = 0; oi < nops && safe; ++oi) {
                    const PirOp& uo = ops[oi];
                    if ((uo.flags & OPF_DEAD) || uo.block == NONE || uo.block == J) continue;
                    const u32* us = pir_srcs(f, &uo);
                    for (u32 k = 0; k < uo.nsrc; ++k) {
                        const PirOp* def = pir_def(f, us[k]);
                        if (!def || def->block != J) continue;
                        if (def->kind != P_PHI) { safe = false; break; }
                        if (uo.kind != P_PHI || (uo.block != s0 && uo.block != s1) ||
                            k >= f->blocks.data[uo.block].npred ||
                            f->preds.data[f->blocks.data[uo.block].pred + k] != J) {
                            safe = false;
                            break;
                        }
                    }
                }
                if (!safe) continue;

                // 1. Update T's phis FIRST (while J's phis still hold arm `pi`).
                u32 buf[256];
                if (!already_to_T && t_has_phi) {
                    u32 ins_pos = 0;
                    while (ins_pos < BT.npred && f->preds.data[BT.pred + ins_pos] < P) ++ins_pos;
                    for (u32 k = 0; k < BT.count; ++k) {
                        const u32 toi = f->order.data[BT.first + k];
                        const PirOp& top = f->ops.data[toi];
                        if ((top.flags & OPF_DEAD) || top.kind != P_PHI) continue;
                        const u32* ts = pir_srcs(f, &top);
                        u32 nv = ts[j_arm];
                        if (const PirOp* d = pir_def(f, nv); d && d->block == J && d->kind == P_PHI && pi < d->nsrc)
                            nv = pir_srcs(f, d)[pi];
                        u32 nw = 0;
                        for (u32 q = 0; q < ins_pos && nw < 256; ++q) buf[nw++] = ts[q];
                        if (nw < 256) buf[nw++] = nv;
                        for (u32 q = ins_pos; q < top.nsrc && nw < 256; ++q) buf[nw++] = ts[q];
                        pir_set_srcs(f, toi, buf, nw);
                    }
                }
                // 2. Remove arm `pi` from J's phis.
                for (u32 k = 0; k < BJ.count; ++k) {
                    const u32 joi = f->order.data[BJ.first + k];
                    const PirOp& jop = f->ops.data[joi];
                    if ((jop.flags & OPF_DEAD) || jop.kind != P_PHI) continue;
                    const u32* js = pir_srcs(f, &jop);
                    u32 nw = 0;
                    for (u32 q = 0; q < jop.nsrc && nw < 256; ++q)
                        if (q != pi) buf[nw++] = js[q];
                    set_phi_arms(f, joi, buf, nw);
                }
                // 3. Retarget P -> J directly to P -> T.
                if (already_to_T) {
                    f->blocks.data[P].nsucc = 1;
                    f->succs.data[f->blocks.data[P].succ] = T;
                    PirOp* po = &f->ops.data[pterm];
                    po->kind = P_BRANCH;
                    po->nsrc = 0;
                    po->src[0] = po->src[1] = po->src[2] = NONE;
                } else {
                    f->succs.data[f->blocks.data[P].succ + ei] = T;
                }
                // 4. Rebuild CFG / dominators and prune any blocks that became unreachable.
                pir_build_cfg_info(f);
                prune_unreachable_cfg(f);
                ++threaded;
                did_one = true;
            }
        }
        if (!did_one) break;
    }
    if (!threaded) return false;
    pir_opt_reset(f);
    pir_dce(f);
    return true;
}
