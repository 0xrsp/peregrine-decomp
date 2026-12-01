// Calls on SSA (PLAN.md §6.6 step 4): unknown callees were lifted with every ABI argument register as a candidate;
// here the candidates that were really set up for the call (defined since the previous call) are kept. Also decides
// what the function itself returns (rax / xmm0 / st0 or nothing).
#include "decomp/decomp.h"
#include <stdlib.h>

static u32 vsz(const PirFunc* f, u32 v) { return f->vals.data[v].size; }

namespace {
struct CallCtx {
    PirFunc* f;
    u32* pos;                       // op -> index in its block
    u32* prev_call;                 // op -> index of the previous call in its block, NONE if none
};
}  // namespace

static bool real_def(PirFunc* f, u32 v) {
    const PirOp* d = pir_def(f, v);
    return d && d->kind != P_CALLOUT && d->kind != P_UNDEF;
}

static bool fresh(CallCtx* x, u32 v, u32 call) {
    PirFunc* f = x->f;
    const PirOp* d = pir_def(f, v);
    if (!d || d->kind == P_CALLOUT || d->kind == P_UNDEF) return false;
    const PirOp& c = f->ops.data[call];
    if (d->kind == P_PHI) {
        if (d->block == c.block && x->prev_call[call] != NONE) return false;
        const u32* s = pir_srcs(f, d);
        for (u32 i = 0; i < d->nsrc; ++i)
            if (s[i] != v && !real_def(f, s[i]) && !pir_is_const(f, s[i])) return false;
        return true;
    }
    // same block: the lifter's write mask already said no; earlier blocks count when no call came in between
    if (d->block == c.block || x->prev_call[call] != NONE) return false;
    // a call output forwarded from an earlier block (xmm0 = zext(callout)) is no argument set up for this call
    if ((d->kind == P_ZEXT || d->kind == P_INSERT) && !real_def(f, d->src[d->kind == P_INSERT ? 1 : 0])) return false;
    return true;
}

static u32 scalar_arg(PirFunc* f, u32 call, u32 v, bool flt) {
    u32 p = pir_peel_low(f, v, 8);
    if (vsz(f, p) > 8 || (flt && vsz(f, p) > 8)) {
        const u32 s[1] = { v };
        p = pir_new_op_before(f, call, P_TRUNC, 8, s, 1);
    }
    return p;
}

void pir_prune_calls(PirFunc* f) {
    const u32 n = f->ops.count;
    CallCtx x = { f, (u32*)malloc(sizeof(u32) * (n + 1)), (u32*)malloc(sizeof(u32) * (n + 1)) };
    if (!x.pos || !x.prev_call) { free(x.pos); free(x.prev_call); return; }
    for (u32 b = 0; b < f->blocks.count; ++b) {
        const PirBlock& B = f->blocks.data[b];
        u32 last = NONE;
        for (u32 k = 0; k < B.count; ++k) {
            const u32 oi = f->order.data[B.first + k];
            x.pos[oi] = k;
            x.prev_call[oi] = last;
            const PirOp& op = f->ops.data[oi];
            if (op.kind == P_CALL && !(op.flags & OPF_DEAD)) last = k;
        }
    }
    const CallConvDesc* cc = f->cc;
    u32 nargs[48];
    for (u32 oi = 0; oi < n; ++oi) {
        PirOp* op = &f->ops.data[oi];
        if (op->kind != P_CALL || (op->flags & OPF_DEAD) || op->aux == 0x80) continue;
        if (op->aux == 0x81) {
            // argument count known from the callee's summary: only narrow the register arguments
            const u32 nr = op->aux2;
            u32 src[48];
            const u32 total = op->nsrc < 48 ? op->nsrc : 48;
            const u32* s = pir_srcs(f, op);
            for (u32 i = 0; i < total; ++i) src[i] = s[i];
            for (u32 i = 2; i < total; ++i) src[i] = scalar_arg(f, oi, src[i], false);
            // variadic callees read every register: trailing registers still clobbered by an earlier call are no arguments
            u32 m = total;
            if (m == 2 + nr)
                while (m > 2) {
                    const PirOp* d = pir_def(f, src[m - 1]);
                    if (!d || d->kind != P_UNDEF) break;
                    --m;
                }
            pir_set_srcs(f, oi, src, m);
            f->ops.data[oi].aux = 0x80;
            f->ops.data[oi].aux2 = 0;
            continue;
        }
        const u32 nint = op->aux, nflt = op->aux2 & 0xFF, nstk = op->aux2 >> 8;
        if (op->nsrc < 2 + nint + nflt + nstk) continue;
        u32 src[48];
        const u32 total = op->nsrc < 48 ? op->nsrc : 48;
        const u32* s = pir_srcs(f, op);
        for (u32 i = 0; i < total; ++i) src[i] = s[i];
        bool fi[8] = {}, ff[8] = {};
        // set up for this call: written in the block since the previous call (lifter mask; copy propagation would
        // hide `mov rcx, rax`), else defined in an earlier block when this is the block's first call
        u64 mask = 0;
        for (u32 m = 0; m + 1 < f->call_masks.count; m += 2)
            if (f->call_masks.data[m] == oi) mask = f->call_masks.data[m + 1];
        for (u32 i = 0; i < nint && i < 8; ++i) fi[i] = ((mask >> cc->int_args[i]) & 1) || fresh(&x, src[2 + i], oi);
        for (u32 i = 0; i < nflt && i < 8; ++i) ff[i] = ((mask >> cc->float_args[i]) & 1) || fresh(&x, src[2 + nint + i], oi);
        u32 m = 0;
        nargs[m++] = src[0];
        nargs[m++] = src[1];
        if (cc->positional) {
            u32 count = 0;
            for (u32 p = 0; p < 8; ++p)
                if (fi[p] || ff[p]) count = p + 1;
            for (u32 p = 0; p < count; ++p) {
                const bool flt = ff[p] && !fi[p] && p < nflt;
                nargs[m++] = flt ? scalar_arg(f, oi, src[2 + nint + p], true)
                                 : p < nint ? scalar_arg(f, oi, src[2 + p], false) : scalar_arg(f, oi, src[2 + nint + p], true);
            }
        } else {
            u32 ci = 0, cf = 0;
            for (u32 p = 0; p < nint && p < 8; ++p)
                if (fi[p]) ci = p + 1;
            for (u32 p = 0; p < nflt && p < 8; ++p)
                if (ff[p]) cf = p + 1;
            for (u32 p = 0; p < ci; ++p) nargs[m++] = scalar_arg(f, oi, src[2 + p], false);
            for (u32 p = 0; p < cf; ++p) nargs[m++] = scalar_arg(f, oi, src[2 + nint + p], true);
        }
        for (u32 i = 0; i < nstk && m < 46; ++i) nargs[m++] = src[2 + nint + nflt + i];
        pir_set_srcs(f, oi, nargs, m);
        f->ops.data[oi].aux = 0x80;
        f->ops.data[oi].aux2 = 0;
    }
    free(x.pos);
    free(x.prev_call);
    pir_apply_inserts(f);
}

// Does `v` hold a value computed by this function (not the return register's own input, not garbage after a call)?
// Another input moved into the return register (`mov rax, rcx`: returns an argument) counts as computed.
static bool computed(PirFunc* f, u32 v, u32 depth, u32 self_loc) {
    if (v == NONE) return false;
    if (pir_is_const(f, v)) return true;
    const PirOp* d = pir_def(f, v);
    if (!d) {
        const PirVal& x = f->vals.data[v];
        return x.kind == V_SSA && x.def == NONE && x.loc != NONE && x.loc != self_loc && f->locs.data[x.loc].space != LS_MEM;
    }
    if (d->kind == P_UNDEF) return false;
    if (d->kind == P_ZEXT || d->kind == P_COPY) return computed(f, d->src[0], depth + 1, self_loc);
    if (d->kind == P_CALLOUT) {
        const PirOp* call = pir_def(f, d->src[0]);
        if (!call || call->kind != P_CALL || !(call->nsrc)) return false;
        const u32 t = pir_srcs(f, call)[0];
        if (!pir_is_int(f, t) || !f->dc) return false;
        const Rva rva = image_rva(&f->prog->img, f->vals.data[t].c);
        DecompProto p;
        if (decomp_proto(f->dc, rva, &p) && p.ret != RET_UNKNOWN) return p.ret != RET_VOID;
        const u32 fn = rva != RVA_NONE ? an_func_at(f->an, rva) : NONE;
        if (fn == NONE) return false;
        const FuncSummary* s = decomp_summary(f->dc, fn);
        return s && s->ret == RET_INT && d->aux == CO_INT;
    }
    if (d->kind == P_PHI) {
        if (depth > 6) return false;
        const u32* s = pir_srcs(f, d);
        for (u32 i = 0; i < d->nsrc; ++i)
            if (s[i] != v && computed(f, s[i], depth + 1, self_loc)) return true;
        return false;
    }
    return true;
}

// Width of the meaningful low part of a register value (through extensions and phis); 0 = no information.
static u32 low_size(PirFunc* f, u32 v, u32 depth) {
    if (v == NONE) return 0;
    if (pir_is_const(f, v)) {
        // an address in the image (lea rax, [global]) or a constant wider than 32 bits needs the whole register
        const u64 c = pir_cval(f, v);
        if (vsz(f, v) > 4 && (c > 0xFFFFFFFFull || image_rva(&f->prog->img, c) != RVA_NONE)) return vsz(f, v);
        return 0;
    }
    const PirOp* d = pir_def(f, v);
    if (!d) {
        // another input returned whole (`mov rax, rcx`); the return registers' own inputs say nothing
        const PirVal& x = f->vals.data[v];
        if (x.kind != V_SSA || x.def != NONE || x.loc == NONE) return 0;
        const PirLoc& l = f->locs.data[x.loc];
        if (l.space == LS_REG && (l.reg == f->cc->ret_int || l.reg == f->cc->ret_float)) return 0;
        return l.space == LS_REG || l.space == LS_STACK ? vsz(f, v) : 0;
    }
    switch (d->kind) {
        case P_ZEXT: case P_SEXT: {
            // a 32-bit result zero-extended to rax is an int; a byte extended to eax is still an int
            const u32 in = vsz(f, d->src[0]);
            return in >= 4 ? in : (vsz(f, v) < 4 ? vsz(f, v) : 4);
        }
        case P_INSERT: {
            if (d->aux2) return vsz(f, v);
            const u32 in = depth < 8 ? low_size(f, d->src[1], depth + 1) : 0;
            return in ? in : vsz(f, d->src[1]);
        }
        case P_COPY: return depth < 8 ? low_size(f, d->src[0], depth + 1) : vsz(f, v);
        case P_UNDEF: return 0;
        case P_PHI: {
            if (depth > 4) return vsz(f, v);
            u32 m = 0;
            const u32* s = pir_srcs(f, d);
            for (u32 i = 0; i < d->nsrc; ++i) {
                if (s[i] == v) continue;
                const u32 x = low_size(f, s[i], depth + 1);
                if (x > m) m = x;
            }
            return m;
        }
        default: return vsz(f, v);
    }
}

// Widest sub-register write narrower than 4 bytes (`mov al, 1`, `xor al, al`) a return value ends with, through
// copies and phis; 0 = none. A compiler only writes al before returning when the function returns a byte: the
// rest of rax is whatever was there, on every path.
static u32 partial_size(PirFunc* f, u32 v, u32 depth) {
    const PirOp* d = pir_def(f, v);
    if (!d || depth > 6) return 0;
    if (d->kind == P_INSERT && !d->aux2 && d->nsrc == 2 && vsz(f, d->src[1]) < 4) return vsz(f, d->src[1]);
    if (d->kind == P_COPY) return partial_size(f, d->src[0], depth + 1);
    if (d->kind != P_PHI) return 0;
    u32 m = 0;
    const u32* s = pir_srcs(f, d);
    for (u32 i = 0; i < d->nsrc; ++i) {
        const u32 x = s[i] == v ? 0 : partial_size(f, s[i], depth + 1);
        if (x > m) m = x;
    }
    return m;
}

void pir_fix_returns(PirFunc* f, u8 proto_ret, u8 proto_size) {
    u8 kind = proto_ret;
    if (kind == RET_UNKNOWN) {
        bool ic = false, fc = false, xc = false;
        const u32 iloc = f->reg_loc[f->cc->ret_int];
        const u32 floc = f->cc->ret_float < PR_COUNT ? f->reg_loc[f->cc->ret_float] : NONE;
        for (u32 i = 0; i < f->ops.count; ++i) {
            const PirOp& op = f->ops.data[i];
            if (op.kind != P_RET || (op.flags & OPF_DEAD) || op.nsrc < 3) continue;
            ic |= computed(f, op.src[0], 0, iloc);
            fc |= op.src[1] != NONE && computed(f, op.src[1], 0, floc);
            xc |= op.src[2] != NONE;
        }
        kind = xc ? RET_X87 : ic ? RET_INT : fc ? RET_FLOAT : RET_VOID;
    }
    u32 size = 0, partial = 0;
    for (u32 pass = 0; pass < 2; ++pass) {
        for (u32 i = 0; i < f->ops.count; ++i) {
            PirOp* op = &f->ops.data[i];
            if (op->kind != P_RET || (op->flags & OPF_DEAD) || op->nsrc < 3) continue;
            const u32 slot = kind == RET_INT ? 0 : kind == RET_FLOAT ? 1 : kind == RET_X87 ? 2 : NONE;
            u32 v = slot == NONE ? NONE : op->src[slot];
            if (v == NONE) {
                if (pass == 1) { op->nsrc = 0; op->src[0] = op->src[1] = op->src[2] = NONE; }
                continue;
            }
            const u32 lim = kind == RET_INT ? f->ptr : 8u;
            if (pass == 0) {
                u32 ps = low_size(f, v, 0);
                if (ps > lim) ps = lim;
                if (ps > size) size = ps;
                if (kind == RET_INT) {
                    const u32 pw = partial_size(f, v, 0);
                    if (pw > partial) partial = pw;
                }
                continue;
            }
            if (partial && partial < size) size = partial;
            if (!size) size = kind == RET_INT ? 4 : 8;
            if (proto_size && kind == RET_INT) size = proto_size;
            const u32 p = pir_peel_low(f, v, size);
            if (vsz(f, p) != size) {
                const u32 s[1] = { v };
                v = pir_new_op_before(f, i, vsz(f, v) > size ? P_TRUNC : P_ZEXT, (u8)size, s, 1);
            } else {
                v = p;
            }
            op = &f->ops.data[i];
            op->nsrc = 1;
            op->src[0] = v;
            op->src[1] = op->src[2] = NONE;
        }
    }
    f->ret_kind = kind;
    f->ret_size = (u8)size;
    pir_apply_inserts(f);
}
