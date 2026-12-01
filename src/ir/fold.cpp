// Readability folds on top of the data-flow passes (DecompFold DFO_CONST / DFO_BOOL): rewrites that pir_optimize has
// no reason to make but that read better in C, all exact (two's complement, no assumptions about overflow):
//   x u< 1 -> x == 0, x u>= 1 / x u> 0 -> x != 0, x s> -1 -> x s>= 0, x s< 1 -> x s<= 0 (and the mirrored forms)
//   (x + c1) == c2 -> x == c2 - c1, (x ^ c1) == c2 -> x == c1 ^ c2
//   x * -1 -> -x, x ^ -1 -> ~x, x | -1 -> -1, (x ^ c1) ^ c2 -> x ^ (c1 ^ c2), (x | c1) | c2 -> x | (c1 | c2),
//   x - -y -> x + y
//   b && b -> b, b || b -> b, b && 1 / b || 0 -> b, b && 0 -> 0, b || 1 -> 1, c ? 1 : 0 -> c, c ? 0 : 1 -> !c
//   -b + k - b -> b ? k - 2 : k, -b | 1 -> b ? -1 : 1 (sbb idioms of a truth value b)
#include "ir/pir.h"

static bool is_k(const PirFunc* f, u32 v) { return pir_is_int(f, v); }
static u64 kv(const PirFunc* f, u32 v) { return f->vals.data[v].c; }

static bool truth(PirFunc* f, u32 v) {
    if (v == NONE || f->vals.data[v].size != 1) return false;
    if (is_k(f, v)) return kv(f, v) <= 1;
    const PirOp* d = pir_def(f, v);
    return d && (pir_is_compare(d->kind) || d->kind == P_LNOT || d->kind == P_LAND || d->kind == P_LOR || d->kind == P_COND);
}

static bool set(PirFunc* f, u32 oi, u16 kind, u32 a, u32 b) {
    PirOp& op = f->ops.data[oi];
    op.kind = kind;
    op.src[0] = a;
    op.src[1] = b;
    op.src[2] = NONE;
    op.nsrc = b == NONE ? (a == NONE ? 0 : 1) : 2;
    op.aux = 0;
    op.aux2 = 0;
    return true;
}

static bool set_select(PirFunc* f, u32 oi, u32 c, u64 x, u64 y) {
    PirOp& op = f->ops.data[oi];
    const u8 sz = op.size;
    set(f, oi, P_SELECT, c, pir_const(f, x & pir_mask(sz), sz));
    op.src[2] = pir_const(f, y & pir_mask(sz), sz);
    op.nsrc = 3;
    return true;
}

// A truth value that is not a constant: a comparison / && / || / !, or a phi of such values.
static bool truth_var(PirFunc* f, u32 v) {
    if (is_k(f, v)) return false;
    if (truth(f, v)) return true;
    const PirOp* d = pir_def(f, v);
    if (!d || d->kind != P_PHI || f->vals.data[v].size != 1) return false;
    const u32* s = pir_srcs(f, d);
    for (u32 i = 0; i < d->nsrc; ++i)
        if (!truth(f, s[i])) return false;
    return true;
}

// The truth value b of z = zext(b) (or z itself when it is one), NONE otherwise.
static u32 bool_of(PirFunc* f, u32 z) {
    if (truth_var(f, z)) return z;
    const PirOp* d = pir_def(f, z);
    return d && d->kind == P_ZEXT && truth_var(f, d->src[0]) ? d->src[0] : NONE;
}

// The same truth value: one value, or two phis of one block with the same inputs (each flags read of a rotated loop
// test gets its own phi).
static bool same_bool(PirFunc* f, u32 x, u32 y) {
    if (x == y) return true;
    const PirOp* dx = pir_def(f, x);
    const PirOp* dy = pir_def(f, y);
    if (!dx || !dy || dx->kind != P_PHI || dy->kind != P_PHI || dx->block != dy->block || dx->nsrc != dy->nsrc) return false;
    const u32* sx = pir_srcs(f, dx);
    const u32* sy = pir_srcs(f, dy);
    for (u32 i = 0; i < dx->nsrc; ++i)
        if (sx[i] != sy[i]) return false;
    return true;
}

// sbb-style results of a truth value b (z = zext(b)): -z + k - z -> b ? k - 2 : k (memcmp's `sbb eax, eax;
// sbb eax, -1`), -z | 1 -> b ? -1 : 1.
static bool fold_sbb(PirFunc* f, u32 oi) {
    const PirOp& op = f->ops.data[oi];
    if (op.nsrc != 2 || op.size > 8) return false;
    const u32 a = op.src[0], b = op.src[1];
    const PirOp* da = pir_def(f, a);
    if (op.kind == P_SUB && da && da->kind == P_ADD && da->nsrc == 2 && is_k(f, da->src[1])) {
        const PirOp* dn = pir_def(f, da->src[0]);
        const u32 c = bool_of(f, b);
        if (c != NONE && dn && dn->kind == P_NEG && (dn->src[0] == b || (bool_of(f, dn->src[0]) != NONE && same_bool(f, bool_of(f, dn->src[0]), c)))) {
            const u64 k = kv(f, da->src[1]);
            return set_select(f, oi, c, k - 2, k);
        }
    }
    if (op.kind == P_OR && is_k(f, b) && kv(f, b) == 1 && da && da->kind == P_NEG) {
        const u32 c = bool_of(f, da->src[0]);
        if (c != NONE) return set_select(f, oi, c, ~0ull, 1);
    }
    return false;
}

static bool fold_op(PirFunc* f, u32 oi, bool consts, bool bools) {
    const PirOp& op = f->ops.data[oi];
    if (op.nsrc > 3 || op.dst == NONE) return false;
    const u32 a = op.nsrc > 0 ? op.src[0] : NONE, b = op.nsrc > 1 ? op.src[1] : NONE;
    const u32 sz = op.size;
    if (bools && fold_sbb(f, oi)) return true;
    if (consts && b != NONE && is_k(f, b) && !is_k(f, a)) {
        const u32 bs = f->vals.data[b].size;
        const u64 m = pir_mask(bs), y = kv(f, b) & m;
        const i64 sy = pir_sext(y, bs);
        const PirOp* da = pir_def(f, a);
        switch (op.kind) {
            case P_ULT: if (y == 1) return set(f, oi, P_EQ, a, pir_const(f, 0, (u8)bs)); break;
            case P_UGE: if (y == 1) return set(f, oi, P_NE, a, pir_const(f, 0, (u8)bs)); break;
            case P_UGT: if (y == 0) return set(f, oi, P_NE, a, b); break;
            case P_ULE: if (y == 0) return set(f, oi, P_EQ, a, b); break;
            case P_SGT: if (sy == -1) return set(f, oi, P_SGE, a, pir_const(f, 0, (u8)bs)); break;
            case P_SLE: if (sy == -1) return set(f, oi, P_SLT, a, pir_const(f, 0, (u8)bs)); break;
            case P_SLT: if (sy == 1) return set(f, oi, P_SLE, a, pir_const(f, 0, (u8)bs)); break;
            case P_SGE: if (sy == 1) return set(f, oi, P_SGT, a, pir_const(f, 0, (u8)bs)); break;
            case P_EQ: case P_NE:
                if (da && da->kind == P_ADD && da->nsrc == 2 && is_k(f, da->src[1]) && f->vals.data[da->src[1]].size == bs)
                    return set(f, oi, op.kind, da->src[0], pir_const(f, (y - kv(f, da->src[1])) & m, (u8)bs));
                if (da && da->kind == P_XOR && da->nsrc == 2 && is_k(f, da->src[1]) && f->vals.data[da->src[1]].size == bs)
                    return set(f, oi, op.kind, da->src[0], pir_const(f, (y ^ kv(f, da->src[1])) & m, (u8)bs));
                break;
            case P_MUL: if (y == m && sz <= 8) return set(f, oi, P_NEG, a, NONE); break;
            case P_XOR:
                if (y == m && sz <= 8) return set(f, oi, P_NOT, a, NONE);
                if (da && da->kind == P_XOR && da->nsrc == 2 && is_k(f, da->src[1]))
                    return set(f, oi, P_XOR, da->src[0], pir_const(f, (y ^ kv(f, da->src[1])) & m, (u8)sz));
                break;
            case P_OR:
                if (y == m && sz <= 8) return set(f, oi, P_COPY, b, NONE);
                if (da && da->kind == P_OR && da->nsrc == 2 && is_k(f, da->src[1]))
                    return set(f, oi, P_OR, da->src[0], pir_const(f, (y | kv(f, da->src[1])) & m, (u8)sz));
                break;
            default: break;
        }
    }
    if (consts && op.kind == P_SUB && b != NONE) {
        const PirOp* db = pir_def(f, b);
        if (db && db->kind == P_NEG) return set(f, oi, P_ADD, a, db->src[0]);
    }
    if (bools) {
        switch (op.kind) {
            case P_LAND: case P_LOR: {
                if (a == b && truth(f, a)) return set(f, oi, P_COPY, a, NONE);
                const bool land = op.kind == P_LAND;
                for (u32 k = 0; k < 2; ++k) {
                    const u32 x = k ? a : b, other = k ? b : a;
                    if (!is_k(f, x) || !truth(f, other)) continue;
                    const u64 c = kv(f, x) & 1;
                    if (land == (c == 1)) return set(f, oi, P_COPY, other, NONE);       // b && 1, b || 0
                    return set(f, oi, P_COPY, pir_const(f, c, (u8)sz), NONE);           // b && 0 = 0, b || 1 = 1
                }
                break;
            }
            case P_SELECT: {
                const u32 c = op.nsrc == 3 ? op.src[2] : NONE;
                if (!truth(f, a) || !is_k(f, b) || !is_k(f, c)) break;
                const u64 x = kv(f, b), y = kv(f, c);
                if (x == 1 && y == 0) return set(f, oi, sz == 1 ? P_COPY : P_ZEXT, a, NONE);
                if (x == 0 && y == 1 && sz == 1) return set(f, oi, P_LNOT, a, NONE);
                break;
            }
            default: break;
        }
    }
    return false;
}

bool pir_fold_readable(PirFunc* f, bool consts, bool bools) {
    if (!consts && !bools) return false;
    bool any = false;
    for (u32 round = 0; round < 4; ++round) {
        bool changed = false;
        for (u32 oi = 0; oi < f->ops.count; ++oi) {
            const PirOp& op = f->ops.data[oi];
            if (op.flags & (OPF_DEAD | OPF_HIDE) || op.block == NONE) continue;
            changed |= fold_op(f, oi, consts, bools);
        }
        any |= changed;
        if (!changed) break;
    }
    return any;
}
