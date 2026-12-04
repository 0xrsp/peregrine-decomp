// Compiler idioms on SSA (DESIGN.md §6.6 step 3): division / modulo by magic constants and by powers of two, abs,
// min / max, rotates, and the /GS security cookie.
//
// Division is recognized semantically instead of matching each compiler's instruction sequence: an expression whose
// only variable leaf is `x` is evaluated on a set of test inputs and compared with x / d (or x % d, abs(x)) for
// the divisor estimated from one large input. Any sequence that computes the same function (MSVC, clang, GCC,
// 32-bit via 64-bit multiplies, shifts by 32 or high-half TRUNCs) folds the same way.
#include "ir/pir.h"
#include "decomp/decomp.h"
#include <stdlib.h>
#include <string.h>

typedef unsigned __int128 u128;

static u32 vsz(const PirFunc* f, u32 v) { return f->vals.data[v].size; }
static u128 mask128(u32 size) { return size >= 16 ? ~(u128)0 : (((u128)1) << (size * 8)) - 1; }

namespace {
struct Eval {
    PirFunc* f;
    u32 x;
    u128 xv;
    u32 steps;
};
}  // namespace

static bool eval(Eval* e, u32 v, u128* out, u32 depth) {
    PirFunc* f = e->f;
    if (v == NONE) return false;
    const u32 size = vsz(f, v);
    if (size == 0 || size > 16) return false;
    if (v == e->x) { *out = e->xv & mask128(size); return true; }
    if (pir_is_int(f, v)) { *out = f->vals.data[v].c; return true; }
    const PirOp* d = pir_def(f, v);
    if (!d || depth > 24 || ++e->steps > 400) return false;
    u128 a = 0, b = 0;
    if (d->nsrc > 3) return false;
    if (d->nsrc >= 1 && d->kind != P_TRUNC && d->kind != P_ZEXT && d->kind != P_SEXT && d->kind != P_COPY && d->kind != P_NEG &&
        d->kind != P_NOT && !eval(e, d->src[0], &a, depth + 1))
        return false;
    const u128 m = mask128(size);
    auto sx = [&](u128 x, u32 s) -> __int128 {
        if (s == 0) return 0;
        if (s >= 16) return (__int128)x;
        const u32 sh = 128 - s * 8;
        return (__int128)(x << sh) >> sh;
    };
    switch (d->kind) {
        case P_COPY: return eval(e, d->src[0], out, depth + 1);
        case P_ZEXT: if (!eval(e, d->src[0], &a, depth + 1)) return false; *out = a & m; return true;
        case P_SEXT: if (!eval(e, d->src[0], &a, depth + 1)) return false; *out = (u128)sx(a, vsz(f, d->src[0])) & m; return true;
        case P_TRUNC: if (d->aux2 >= 16 || !eval(e, d->src[0], &a, depth + 1)) return false; *out = (a >> (d->aux2 * 8)) & m; return true;
        case P_NEG: if (!eval(e, d->src[0], &a, depth + 1)) return false; *out = (0 - a) & m; return true;
        case P_NOT: if (!eval(e, d->src[0], &a, depth + 1)) return false; *out = ~a & m; return true;
        case P_LNOT: *out = (a & mask128(vsz(f, d->src[0]))) == 0; return true;
        case P_SELECT: {
            u128 r;
            if (!eval(e, (a & 0xFF) ? d->src[1] : d->src[2], &r, depth + 1)) return false;
            *out = r & m;
            return true;
        }
        default: break;
    }
    if (d->nsrc < 2 || !eval(e, d->src[1], &b, depth + 1)) return false;
    const u32 bits = size * 8;
    if (pir_is_compare(d->kind) && d->kind < P_FEQ) {
        const u32 os = vsz(f, d->src[0]);
        const u128 om = mask128(os);
        const u128 ua = a & om, ub = b & om;
        const __int128 sa = sx(a, os), sb = sx(b, os);
        switch (d->kind) {
            case P_EQ: *out = ua == ub; return true;
            case P_NE: *out = ua != ub; return true;
            case P_ULT: *out = ua < ub; return true;
            case P_ULE: *out = ua <= ub; return true;
            case P_UGT: *out = ua > ub; return true;
            case P_UGE: *out = ua >= ub; return true;
            case P_SLT: *out = sa < sb; return true;
            case P_SLE: *out = sa <= sb; return true;
            case P_SGT: *out = sa > sb; return true;
            default: *out = sa >= sb; return true;
        }
    }
    switch (d->kind) {
        case P_ADD: *out = (a + b) & m; return true;
        case P_SUB: *out = (a - b) & m; return true;
        case P_MUL: *out = (a * b) & m; return true;
        case P_AND: *out = a & b & m; return true;
        case P_OR: *out = (a | b) & m; return true;
        case P_XOR: *out = (a ^ b) & m; return true;
        case P_SHL: *out = b >= bits ? 0 : (a << (u32)b) & m; return true;
        case P_SHR: *out = b >= bits ? 0 : (a & m) >> (u32)b; return true;
        case P_SAR: { const u32 n = b >= bits ? bits - 1 : (u32)b; *out = (u128)(sx(a, size) >> n) & m; return true; }
        case P_CONCAT: {
            const u32 lo_sz = vsz(f, d->src[1]);
            if (lo_sz >= 16) return false;
            *out = ((a << (lo_sz * 8)) | b) & m;
            return true;
        }
        case P_UDIV: case P_UREM: {          // 64-bit at most (no 128-bit division helpers in the MSVC runtime)
            if (size > 8) return false;
            const u64 p = (u64)(a & m), q = (u64)(b & m);
            if (!q) return false;
            *out = d->kind == P_UDIV ? p / q : p % q;
            return true;
        }
        case P_SDIV: case P_SREM: {
            if (size > 8) return false;
            const i64 p = pir_sext((u64)a, size), q = pir_sext((u64)b, size);
            if (!q || (q == -1 && p == INT64_MIN)) return false;
            *out = (u128)(u64)(d->kind == P_SDIV ? p / q : p % q) & m;
            return true;
        }
        default: return false;
    }
}

enum Hyp : u8 { H_UDIV, H_SDIV, H_UREM, H_SREM, H_ABS };

static u64 rng_next(u64* s) {
    *s ^= *s << 13;
    *s ^= *s >> 7;
    *s ^= *s << 17;
    return *s;
}

// Does root(x) equal the hypothesis for every test input? x has size xs, the root has size rs.
static bool check(PirFunc* f, u32 root, u32 x, u8 h, u64 d) {
    const u32 xs = vsz(f, x), rs = vsz(f, root);
    if (!xs || !rs || xs > 8 || rs > 8) return false;
    const u64 xm = pir_mask(xs), rm = pir_mask(rs);
    u64 tests[96];
    u32 n = 0;
    const u64 top = 1ull << (xs * 8 - 1);
    const u64 fixed[] = { 0, 1, 2, 3, 5, 7, d - 1, d, d + 1, 2 * d - 1, 2 * d, 3 * d + 1, top - 1, top, top + 1, xm, xm - 1,
                          xm - d, xm - d + 1, top - d, top + d, (u64)0 - d, (u64)0 - d - 1, 100, 1000, 0x7FFF, 0x8000 };
    for (u64 t : fixed) tests[n++] = t & xm;
    u64 seed = 0x243F6A8885A308D3ull ^ d;
    while (n < ARRAY_COUNT(tests)) tests[n++] = rng_next(&seed) & xm;
    for (u32 i = 0; i < n; ++i) {
        const u64 xv = tests[i];
        u64 want;
        const i64 sxv = pir_sext(xv, xs), sd = (i64)d;
        switch (h) {
            case H_UDIV: if (!d) return false; want = xv / d; break;
            case H_UREM: if (!d) return false; want = xv % d; break;
            case H_SDIV: if (!sd || (sxv == pir_sext(top, xs) && sd == -1)) return false; want = (u64)(sxv / sd); break;
            case H_SREM: if (!sd || (sxv == pir_sext(top, xs) && sd == -1)) return false; want = (u64)(sxv % sd); break;
            default: want = sxv < 0 ? 0ull - (u64)sxv : (u64)sxv; break;
        }
        Eval e = { f, x, xv, 0 };
        u128 got;
        if (!eval(&e, root, &got, 0)) return false;
        if (((u64)got & rm) != (want & rm)) return false;
    }
    return true;
}

// Values in root's expression tree (candidates for the variable leaf).
static void tree_values(PirFunc* f, u32 v, u32* out, u32* n, u32 cap, u32 depth) {
    if (v == NONE || pir_is_const(f, v) || depth > 24 || *n >= cap) return;
    for (u32 i = 0; i < *n; ++i)
        if (out[i] == v) return;
    out[(*n)++] = v;
    const PirOp* d = pir_def(f, v);
    if (!d || d->nsrc > 3) return;
    switch (d->kind) {
        case P_ADD: case P_SUB: case P_MUL: case P_AND: case P_OR: case P_XOR: case P_SHL: case P_SHR: case P_SAR:
        case P_ZEXT: case P_SEXT: case P_TRUNC: case P_NEG: case P_NOT: case P_CONCAT: case P_COPY:
        case P_UDIV: case P_SDIV: case P_UREM: case P_SREM: case P_SELECT: case P_LNOT:
        case P_EQ: case P_NE: case P_ULT: case P_ULE: case P_UGT: case P_UGE: case P_SLT: case P_SLE: case P_SGT: case P_SGE:
            for (u32 i = 0; i < d->nsrc; ++i) tree_values(f, d->src[i], out, n, cap, depth + 1);
            break;
        default: break;
    }
}

// Tries to rewrite op `oi` (its value) as x / d, x % d or abs(x).
static bool try_fold(PirFunc* f, u32 oi) {
    PirOp* op = &f->ops.data[oi];
    const u32 root = op->dst;
    if (root == NONE || op->size > 8 || op->size < 1 || op->nsrc > 3) return false;
    u32 vals[32];
    u32 n = 0;
    tree_values(f, root, vals, &n, ARRAY_COUNT(vals), 0);
    u64 divs[8];
    u32 nd = 0;
    for (u32 i = 0; i < n && nd < 8; ++i) {
        const PirOp* d = pir_def(f, vals[i]);
        if (d && (d->kind == P_UDIV || d->kind == P_SDIV) && pir_is_int(f, d->src[1])) divs[nd++] = f->vals.data[d->src[1]].c;
        // power-of-two remainders: x & (d - 1) or x & -d
        if (d && d->kind == P_AND && pir_is_int(f, d->src[1])) {
            const u64 m = pir_mask(d->size), c = f->vals.data[d->src[1]].c & m;
            const u64 neg = (0 - c) & m;
            if (c + 1 > 1 && ((c + 1) & c) == 0) divs[nd++] = c + 1;
            else if (neg > 1 && (neg & (neg - 1)) == 0) divs[nd++] = neg;
        }
    }
    for (u32 i = 1; i < n; ++i) {
        const u32 x = vals[i];
        const u32 xs = vsz(f, x);
        if (!xs || xs > 8 || xs > op->size) continue;
        // x >> k, x & m themselves are not worth rewriting
        if (x == op->src[0] && (op->kind == P_SHR || op->kind == P_SAR || op->kind == P_AND)) continue;
        Eval e = { f, x, 0, 0 };
        u128 r0;
        if (!eval(&e, root, &r0, 0)) continue;              // another variable leaf: not this x
        // divisor estimate from one large positive input
        const u64 big = 1ull << (xs * 8 - 2);
        e = { f, x, big, 0 };
        u128 q;
        if (!eval(&e, root, &q, 0)) continue;
        u16 kind = 0;
        u64 dv = 0;
        if ((u64)q) {
            const u64 est = big / (u64)q;
            for (u64 dd = est > 2 ? est - 1 : 2; dd <= est + 1 && !kind; ++dd) {
                if (dd < 2) continue;
                if (check(f, root, x, H_SDIV, dd)) { kind = P_SDIV; dv = dd; }
                else if (check(f, root, x, H_UDIV, dd)) { kind = P_UDIV; dv = dd; }
            }
        }
        for (u32 k = 0; k < nd && !kind; ++k) {
            if (divs[k] < 2) continue;
            if (divs[k] <= (u64)0x7FFFFFFFFFFFFFFFull && check(f, root, x, H_SREM, divs[k])) { kind = P_SREM; dv = divs[k]; }
            else if (check(f, root, x, H_UREM, divs[k])) { kind = P_UREM; dv = divs[k]; }
        }
        bool is_abs = false;
        if (!kind && (u64)q == big && check(f, root, x, H_ABS, 0)) { kind = P_INTRIN; is_abs = true; }
        if (!kind) continue;
        const bool sgn = is_abs || kind == P_SDIV || kind == P_SREM;
        // x narrower than the result (e.g. a 32-bit quotient returned in rax): compute at x's width, extend
        u32 r = NONE;
        if (xs < op->size) {
            const u32 s2[2] = { x, pir_const(f, dv, (u8)xs) };
            r = pir_new_op_before(f, oi, kind, (u8)xs, s2, is_abs ? 1 : 2);
            if (r == NONE) return false;
            if (is_abs) f->ops.data[f->vals.data[r].def].aux2 = (u16)pir_name(f, xs == 8 ? "llabs" : "abs");
        }
        op = &f->ops.data[oi];
        if (r != NONE) {
            op->kind = sgn ? P_SEXT : P_ZEXT;
            op->nsrc = 1;
            op->src[0] = r;
            op->src[1] = op->src[2] = NONE;
        } else {
            op->kind = kind;
            op->nsrc = is_abs ? 1 : 2;
            op->src[0] = x;
            op->src[1] = is_abs ? NONE : pir_const(f, dv, (u8)xs);
            op = &f->ops.data[oi];
            op->src[2] = NONE;
            if (is_abs) op->aux2 = (u16)pir_name(f, xs == 8 ? "llabs" : "abs");
        }
        op->aux = 0;
        if (!is_abs || r != NONE) op->aux2 = 0;
        op->flags &= (u8)~OPF_SIDE;
        return true;
    }
    return false;
}

static bool is_magic_mul(PirFunc* f, const PirOp& op) {
    if (op.kind != P_MUL || op.nsrc != 2) return false;
    for (u32 i = 0; i < 2; ++i) {
        const u32 v = op.src[i];
        if (pir_is_int(f, v) && f->vals.data[v].c >= 0x100 && f->vals.data[v].c != 0x100) return true;
        // widening multiply of two extended values where one side is a (sign / zero extended) constant
        if (const PirOp* d = pir_def(f, v))
            if ((d->kind == P_ZEXT || d->kind == P_SEXT) && pir_is_int(f, d->src[0])) return true;
    }
    return false;
}

// Memoized check: does `v` have a sign-extracting shift within `depth` steps (<= 6)?
// Memo table `se[oi]` stores min distance+1 (1 = op itself is a sign shift, 2..7 = via src, 0xFF = none within 6, 0 = unknown).
static u8 sign_extract_memo(PirFunc* f, u32 v, u32 depth, u8* se, u32 no) {
    const PirOp* d = pir_def(f, v);
    if (!d || depth > 6) return 0xFF;
    const u32 oi = (u32)(d - f->ops.data);
    if (oi < no && se[oi]) return se[oi] <= 7 && (u32)(se[oi] - 1) + depth <= 6 ? se[oi] : 0xFF;
    if ((d->kind == P_SAR || d->kind == P_SHR) && pir_is_int(f, d->src[1]) &&
        f->vals.data[d->src[1]].c >= vsz(f, d->src[0]) * 8ull - 1) {
        if (oi < no) se[oi] = 1;
        return 1;
    }
    u8 best = 0xFF;
    if (depth < 6) {
        for (u32 i = 0; i < d->nsrc && i < 3; ++i) {
            const u8 sub = sign_extract_memo(f, d->src[i], depth + 1, se, no);
            if (sub < 7 && sub + 1 < best) best = (u8)(sub + 1);
        }
    }
    if (oi < no && depth == 0) se[oi] = best;
    return best;
}

// Returns true when anything was rewritten.
static bool fold_divisions(PirFunc* f) {
    const u32 nv = f->vals.count, no = f->ops.count;
    if (!no) return false;
    // Quick check for sign-extracting shifts so we skip sign_extract walks on functions without one.
    bool has_sign_shift = false;
    const PirOp* ops0 = f->ops.data;
    const PirVal* vals0 = f->vals.data;
    for (u32 i = 0; i < no; ++i) {
        const PirOp& op = ops0[i];
        if (op.flags & OPF_DEAD) continue;
        if ((op.kind == P_SAR || op.kind == P_SHR) && pir_is_int(f, op.src[1]) &&
            vals0[op.src[1]].c >= (u64)vals0[op.src[0]].size * 8ull - 1) {
            has_sign_shift = true;
            break;
        }
    }
    Arena* A = f->dc ? &f->dc->arena : nullptr;
    const u64 mark = A ? A->used : 0;
    u32* trig = A ? arena_push_array_raw<u32>(A, no + 1) : (u32*)malloc(sizeof(u32) * (no + 1));
    u8* se = has_sign_shift ? (A ? arena_push_array<u8>(A, no + 1) : (u8*)calloc(no + 1, 1)) : nullptr;
    if (!trig || (has_sign_shift && !se)) { if (A) A->used = mark; else { free(trig); free(se); } return false; }
    u32 nt = 0;
    for (u32 i = 0; i < no; ++i) {
        const PirOp& op = ops0[i];
        if (op.flags & OPF_DEAD) continue;
        if (op.kind == P_SELECT || is_magic_mul(f, op) ||
            ((op.kind == P_UDIV || op.kind == P_SDIV) && pir_is_int(f, op.src[1])) ||
            (has_sign_shift && (op.kind == P_SAR || op.kind == P_SHR || op.kind == P_SUB || op.kind == P_AND || op.kind == P_XOR) &&
             sign_extract_memo(f, op.dst, 0, se, no) <= 7))
            trig[nt++] = i;
    }
    if (!nt) {
        if (A) A->used = mark; else { free(trig); free(se); }
        return false;
    }
    // users (CSR)
    u32* first = A ? arena_push_array<u32>(A, nv + 2) : (u32*)calloc(nv + 2, sizeof(u32));
    u8* seen = A ? arena_push_array<u8>(A, no + 1) : (u8*)calloc(no + 1, 1);
    u32* work = A ? arena_push_array_raw<u32>(A, 2 * no + 2) : (u32*)malloc(sizeof(u32) * (2 * no + 2));
    u32* cand = A ? arena_push_array_raw<u32>(A, no + 1) : (u32*)malloc(sizeof(u32) * (no + 1));
    if (!first || !seen || !work || !cand) {
        if (A) A->used = mark;
        else { free(trig); free(se); free(first); free(seen); free(work); free(cand); }
        return false;
    }
    for (u32 i = 0; i < no; ++i) {
        const PirOp& op = ops0[i];
        if (op.flags & OPF_DEAD) continue;
        const u32* s = pir_srcs(f, &op);
        for (u32 k = 0; k < op.nsrc; ++k)
            if (s[k] != NONE && s[k] < nv) ++first[s[k] + 1];
    }
    for (u32 v = 0; v < nv; ++v) first[v + 1] += first[v];
    u32* list = A ? arena_push_array_raw<u32>(A, first[nv] + 1) : (u32*)malloc(sizeof(u32) * (first[nv] + 1));
    u32* fill = A ? arena_push_array_raw<u32>(A, nv + 1) : (u32*)malloc(sizeof(u32) * (nv + 1));
    if (!list || !fill) {
        if (A) A->used = mark;
        else { free(trig); free(se); free(first); free(seen); free(work); free(cand); free(list); free(fill); }
        return false;
    }
    memcpy(fill, first, sizeof(u32) * nv);
    for (u32 i = 0; i < no; ++i) {
        const PirOp& op = ops0[i];
        if (op.flags & OPF_DEAD) continue;
        const u32* s = pir_srcs(f, &op);
        for (u32 k = 0; k < op.nsrc; ++k)
            if (s[k] != NONE && s[k] < nv) list[fill[s[k]]++] = i;
    }
    // candidate roots: users (a few levels up) of the triggers
    u32 nc = 0;
    for (u32 t = 0; t < nt; ++t) {
        u32 nw = 0;
        work[nw++] = trig[t];
        for (u32 level = 0; level < 7 && nw; ++level) {
            u32 next = 0;
            for (u32 w = 0; w < nw; ++w) {
                const u32 oi = work[w];
                if (!seen[oi]) { seen[oi] = 1; cand[nc++] = oi; }
                const u32 v = ops0[oi].dst;
                if (v == NONE || v >= nv) continue;
                for (u32 u = first[v]; u < first[v + 1] && next < no; ++u) {
                    const PirOp& uo = ops0[list[u]];
                    if (uo.kind == P_PHI || uo.kind == P_CALL || uo.kind == P_STORE || pir_is_terminator(uo.kind) || pir_is_compare(uo.kind)) continue;
                    work[nw + next++] = list[u];
                }
            }
            memmove(work, work + nw, sizeof(u32) * next);
            nw = next;
        }
    }
    // largest expressions first: a later (outer) op that folds makes the inner partial results dead
    bool any = false;
    for (u32 i = nc; i-- > 0;) {
        const u32 oi = cand[i];
        const PirOp& op = f->ops.data[oi];
        if (op.flags & OPF_DEAD) continue;
        switch (op.kind) {
            case P_ADD: case P_SUB: case P_SHR: case P_SAR: case P_TRUNC: case P_MUL: case P_AND: case P_XOR: case P_SHL:
            case P_SELECT: case P_ZEXT: case P_SEXT:
                any |= try_fold(f, oi);
                break;
            default: break;
        }
    }
    if (A) A->used = mark;
    else { free(trig); free(se); free(first); free(list); free(fill); free(seen); free(work); free(cand); }
    pir_apply_inserts(f);
    return any;
}

// min / max from select, rotates from shift pairs
static bool fold_select_rot(PirFunc* f) {
    bool changed = false;
    for (u32 i = 0; i < f->ops.count; ++i) {
        PirOp* op = &f->ops.data[i];
        if (op->flags & OPF_DEAD) continue;
        if (op->kind == P_SELECT) {
            const PirOp* c = pir_def(f, op->src[0]);
            if (!c || !pir_is_compare(c->kind) || c->kind == P_EQ || c->kind == P_NE || c->kind >= P_FEQ) continue;
            const u32 a = c->src[0], b = c->src[1], x = op->src[1], y = op->src[2];
            const bool lt = c->kind == P_SLT || c->kind == P_SLE || c->kind == P_ULT || c->kind == P_ULE;
            const bool uns = c->kind <= P_UGE;
            const char* name = nullptr;
            if (x == a && y == b) name = lt ? "min" : "max";
            else if (x == b && y == a) name = lt ? "max" : "min";
            if (!name || vsz(f, a) != op->size) continue;
            if (uns) name = name[1] == 'i' ? "umin" : "umax";
            op->kind = P_INTRIN;
            op->nsrc = 2;
            op->src[0] = a;
            op->src[1] = b;
            op->src[2] = NONE;
            op->aux2 = (u16)pir_name(f, name);
            changed = true;
            continue;
        }
        if (op->kind == P_OR || op->kind == P_ADD) {
            const PirOp* l = pir_def(f, op->src[0]);
            const PirOp* r = pir_def(f, op->src[1]);
            if (!l || !r) continue;
            if (l->kind == P_SHR) { const PirOp* t = l; l = r; r = t; }
            if (l->kind != P_SHL || r->kind != P_SHR || l->src[0] != r->src[0]) continue;
            if (!pir_is_int(f, l->src[1]) || !pir_is_int(f, r->src[1])) continue;
            const u64 bits = op->size * 8ull;
            if (f->vals.data[l->src[1]].c + f->vals.data[r->src[1]].c != bits) continue;
            const u32 x = l->src[0], n = l->src[1];
            op->kind = P_ROL;
            op->src[0] = x;
            op->src[1] = n;
            changed = true;
        }
    }
    return changed;
}

// /GS: the cookie stored in the prologue (cookie ^ stack pointer) is never read once the check call is gone.
static bool drop_cookie(PirFunc* f) {
    const Image* img = &f->prog->img;
    if (img->security_cookie == RVA_NONE) return false;
    const u64 cookie = img->base + img->security_cookie;
    // Fast-skip: cookie can only match when a V_CONST holds `cookie`.
    bool has_cookie = false;
    const PirVal* vals = f->vals.data;
    const u32 nv = f->vals.count;
    for (u32 i = 0; i < nv; ++i)
        if (vals[i].kind == V_CONST && !vals[i].vf && vals[i].c == cookie) { has_cookie = true; break; }
    if (!has_cookie) return false;
    bool changed = false;
    auto strip_copy = [&](u32 v) {
        for (u32 step = 0; step < 8 && v != NONE; ++step) {
            const PirOp* d = pir_def(f, v);
            if (!d || d->kind != P_COPY || d->src[0] == NONE || d->src[0] == v) break;
            v = d->src[0];
        }
        return v;
    };
    auto is_cookie_load = [&](u32 v) {
        const PirOp* d = pir_def(f, strip_copy(v));
        return d && d->kind == P_LOAD && pir_is_int(f, d->src[0]) && f->vals.data[d->src[0]].c == cookie;
    };
    auto xor_sp = [&](u32 v, u32* other = nullptr) {
        const PirOp* d = pir_def(f, strip_copy(v));
        if (!d || d->kind != P_XOR) return false;
        const bool s0 = pir_is_stack_const(f, strip_copy(d->src[0]));
        const bool s1 = pir_is_stack_const(f, strip_copy(d->src[1]));
        if (!s0 && !s1) return false;
        if (other) *other = s0 ? d->src[1] : d->src[0];
        return true;
    };
    auto xor_cookie = [&](u32 v, u32* other = nullptr) {
        const PirOp* d = pir_def(f, strip_copy(v));
        if (!d || d->kind != P_XOR) return false;
        const bool c0 = is_cookie_load(d->src[0]), c1 = is_cookie_load(d->src[1]);
        if (!c0 && !c1) return false;
        if (other) *other = c0 ? d->src[1] : d->src[0];
        return true;
    };
    // Inlined checks (clang / MSVC x86): `(saved ^ frame_ptr) == load(cookie)` or `(saved ^ load(cookie)) == frame_ptr`
    // (or `((saved ^ frame_ptr) ^ load(cookie)) == 0`) always holds; the failure path becomes unreachable. Only matches
    // when combined with a stack frame pointer (`pir_is_stack_const`, e.g. sp or ebp == sp - 4): the CRT also uses the
    // cookie as its pointer-encoding key (`_rotr64(p ^ cookie, cookie & 63)`), and comparing against encoded null is real.
    for (u32 i = 0; i < f->ops.count; ++i) {
        PirOp* op = &f->ops.data[i];
        if (op->flags & OPF_DEAD || (op->kind != P_EQ && op->kind != P_NE)) continue;
        bool hit = false;
        for (u32 k = 0; k < 2 && !hit; ++k) {
            const u32 a = op->src[k], b = op->src[1 - k];
            if (is_cookie_load(a) && xor_sp(b)) hit = true;
            else if (pir_is_stack_const(f, strip_copy(a)) && xor_cookie(b)) hit = true;
            else if (pir_is_int(f, a) && f->vals.data[a].c == 0) {
                const PirOp* db = pir_def(f, strip_copy(b));
                if (db && db->kind == P_XOR) {
                    const u32 x = db->src[0], y = db->src[1];
                    hit = (is_cookie_load(x) && xor_sp(y)) || (is_cookie_load(y) && xor_sp(x)) ||
                          (pir_is_stack_const(f, strip_copy(x)) && xor_cookie(y)) ||
                          (pir_is_stack_const(f, strip_copy(y)) && xor_cookie(x));
                }
            }
        }
        if (!hit) continue;
        const u32 c = pir_const(f, op->kind == P_EQ ? 1 : 0, 1);
        op = &f->ops.data[i];
        op->kind = P_COPY;
        op->nsrc = 1;
        op->src[0] = c;
        op->src[1] = NONE;
        changed = true;
    }
    // Drop prologue cookie stores (both escaped P_STORE and non-escaped stack-slot P_COPY such as `push eax`).
    for (u32 i = 0; i < f->ops.count; ++i) {
        PirOp* op = &f->ops.data[i];
        if (op->flags & OPF_DEAD) continue;
        if (op->kind == P_STORE && pir_is_stack_const(f, op->src[0])) {
            u32 v = op->src[1], inner = v;
            if (xor_sp(v, &inner)) v = inner;
            if (!is_cookie_load(v)) continue;
            op->kind = P_COPY;                              // memory out = memory in
            op->src[0] = op->src[2];
            op->src[1] = op->src[2] = NONE;
            op->nsrc = 1;
            op->size = 0;
            changed = true;
        } else if (op->kind == P_COPY && op->dst != NONE && op->nsrc == 1) {
            const u32 loc = f->vals.data[op->dst].loc;
            if (loc == NONE || f->locs.data[loc].space != LS_STACK) continue;
            u32 inner = NONE;
            if (!xor_sp(op->src[0], &inner) || !is_cookie_load(inner)) continue;
            const u32 z = pir_const(f, 0, op->size);
            op = &f->ops.data[i];
            op->src[0] = z;
            changed = true;
        }
    }
    return changed;
}

bool pir_idioms(PirFunc* f) {
    const bool dropped = drop_cookie(f);
    const bool folded = fold_divisions(f);
    bool folded2 = false;
    if (dropped || folded) {
        const bool optimized = pir_optimize(f);
        // remainders of the divisions found above
        if (folded || optimized) folded2 = fold_divisions(f);
    }
    const bool rot = fold_select_rot(f);
    return dropped || folded || folded2 || rot;
}
