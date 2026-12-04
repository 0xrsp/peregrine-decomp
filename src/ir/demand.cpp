// Demanded bytes (DESIGN.md §6.6 step 3): which bytes of each SSA value are ever read, propagated backwards from the
// ops with side effects through copies, phis, sub-register reads / writes, extensions and byte-wise logic. A
// sub-register write (`mov al, x` = INSERT) whose kept bytes nobody reads only defines its low part: it becomes a zero
// extension, so the old register value (often an uninitialized callee-saved register) is no longer read. A write
// whose new bytes nobody reads is a copy of the old value. The bytes that change are never observed. A constant
// written this way into a phi (`xor bl, bl` ... `mov bl, 1`) stays a variable assigned where the write was
// (OPF_KEEP); its other readers see the constant.
#include "ir/pir.h"
#include "decomp/decomp.h"
#include <stdlib.h>

static u32 vsz(const PirFunc* f, u32 v) { return f->vals.data[v].size; }

static u64 bytes(u32 n) { return n >= 64 ? ~0ull : (1ull << n) - 1; }

// Every byte up to the highest demanded one (carries move upwards: add / sub / mul / shl / neg).
static u64 prefix(u64 m) {
    u32 hi = 0;
    while (hi < 64 && (m >> hi)) ++hi;
    return bytes(hi);
}

static u64 shl_bytes(u64 m, u32 off) { return off >= 64 ? 0 : m << off; }
static u64 shr_bytes(u64 m, u32 off) { return off >= 64 ? 0 : m >> off; }

// Bytes of source `k` that op `op` reads when the bytes `d` of its result are read.
static u64 src_demand(const PirFunc* f, const PirOp* op, u32 k, u32 s, u64 d) {
    const u64 all = vsz(f, s) ? bytes(vsz(f, s)) : 1;
    if (op->kind == P_CALL && k >= 2 && f->dc && !f->vm && f->cc) {
        const u32* srcs = pir_srcs(f, op);
        Rva target = RVA_NONE;
        if (pir_is_int(f, srcs[0])) target = image_rva(&f->prog->img, f->vals.data[srcs[0]].c);
        else if (const PirOp* ld = pir_def((PirFunc*)f, srcs[0]); ld && ld->kind == P_LOAD && !ld->aux && pir_is_int(f, ld->src[0]))
            target = image_rva(&f->prog->img, f->vals.data[ld->src[0]].c);
        if (target != RVA_NONE) {
            const u32 arg = k - 2;
            const DecompProto* proto = decomp_proto_ref(f->dc, target);
            if (proto && proto->nargs != 0xFF && arg < proto->nargs && arg < 16) {
                const u32 w = proto->arg_size[arg] ? proto->arg_size[arg] : f->ptr;
                return w && w < vsz(f, s) ? bytes(w) : all;
            }
            const u32 fn = an_func_at(f->an, target);
            const FuncSummary* sum = (fn != NONE && fn < f->an->func_count && f->dc->sums && f->dc->sums[fn].state == 2)
                                         ? &f->dc->sums[fn]
                                         : nullptr;
            if (sum) {
                const CallConvDesc* cc = f->cc;
                const u32 nr = cc->int_arg_count ? cc->int_arg_count : (sum->int_args ? 2u : 0u);
                if (op->aux == 0x80 || op->aux == 0x81) {
                    const u32 reg_cnt = op->aux == 0x81 ? (u32)op->aux2
                                      : (cc->positional && sum->stack_args ? nr : sum->int_args < nr ? sum->int_args : nr);
                    if (arg < reg_cnt && arg < 6) {
                        if (!(cc->positional && ((sum->float_mask >> arg) & 1)) && sum->int_width[arg]) {
                            const u32 w = sum->int_width[arg];
                            return w < vsz(f, s) ? bytes(w) : all;
                        }
                    } else if (arg >= reg_cnt) {
                        u32 nflt_extra = 0;
                        if (!cc->positional)
                            for (u32 i = 0; i < cc->float_arg_count && i < 8; ++i) nflt_extra += (sum->float_mask >> i) & 1;
                        if (arg >= reg_cnt + nflt_extra) {
                            const u32 sk = arg - reg_cnt - nflt_extra;
                            if (sk < 16 && sum->stack_width[sk]) {
                                const u32 w = sum->stack_width[sk];
                                return w < vsz(f, s) ? bytes(w) : all;
                            }
                        }
                    }
                } else {
                    const u32 nint = op->aux, nflt = op->aux2 & 0xFF;
                    if (arg < nint && arg < 6 && sum->int_width[arg]) {
                        const u32 w = sum->int_width[arg];
                        return w < vsz(f, s) ? bytes(w) : all;
                    }
                    if (arg >= nint + nflt) {
                        const u32 sk = arg - nint - nflt;
                        if (sk < 16 && sum->stack_width[sk]) {
                            const u32 w = sum->stack_width[sk];
                            return w < vsz(f, s) ? bytes(w) : all;
                        }
                    }
                }
            }
        }
        return all;
    }
    if (pir_has_side_effects(op) || op->dst == NONE) return all;
    switch (op->kind) {
        case P_AND: {
            // x & c reads only the bytes of x where c has bits set (bt / shift counts: `and rax, 0x3F`)
            if (k > 1 || op->nsrc != 2 || !pir_is_int(f, op->src[k ^ 1])) return d & all;
            const u32 o = op->src[k ^ 1];
            const u64 c = f->vals.data[o].c;
            u64 m = 0;
            for (u32 i = 0; i < 8; ++i)
                if ((c >> (i * 8)) & 0xFF) m |= 1ull << i;
            return d & all & (vsz(f, s) > 8 ? ~0ull << 8 | m : m);
        }
        case P_COPY: case P_PHI: case P_OR: case P_XOR: case P_NOT: return d & all;
        case P_TRUNC: return shl_bytes(d & bytes(op->size), op->aux2) & all;
        case P_ZEXT: return d & all;
        case P_SEXT: {
            const u32 n = vsz(f, s);
            return (d & all) | ((d & ~all) && n ? 1ull << (n - 1) : 0);
        }
        case P_INSERT: {
            const u32 w = vsz(f, op->src[1]);
            const u64 m = shl_bytes(bytes(w), op->aux2);
            return k == 0 ? d & ~m & all : shr_bytes(d, op->aux2) & all;
        }
        case P_CONCAT: {
            const u32 lo = vsz(f, op->src[1]);
            return k == 1 ? d & all : shr_bytes(d, lo) & all;
        }
        case P_ADD: case P_SUB: case P_MUL: case P_NEG: return prefix(d) & all;
        case P_SHL: return k == 0 ? prefix(d) & all : all;
        case P_SELECT: return k == 0 ? all : d & all;
        default: return all;
    }
}

bool pir_demand_narrow(PirFunc* f) {
    const u32 nv = f->vals.count, no = f->ops.count;
    u32 ninsert = 0;
    for (u32 i = 0; i < no; ++i) ninsert += f->ops.data[i].kind == P_INSERT && !(f->ops.data[i].flags & OPF_DEAD);
    if (!ninsert) return false;
    u64* dem = (u64*)calloc(nv + 1, sizeof(u64));
    u32* work = (u32*)malloc(sizeof(u32) * (no + 1));
    u8* queued = (u8*)calloc(no + 1, 1);
    u8* phi_use = (u8*)calloc(nv + 1, 1);                       // a phi reads the value
    if (!dem || !work || !queued || !phi_use) { free(dem); free(work); free(queued); free(phi_use); return false; }
    u32 nw = 0;
    for (u32 i = 0; i < no; ++i) {
        const PirOp* op = &f->ops.data[i];
        if ((op->flags & OPF_DEAD) || op->block == NONE) continue;
        if (pir_has_side_effects(op) || op->dst == NONE) { work[nw++] = i; queued[i] = 1; }
        if (op->kind != P_PHI) continue;
        const u32* s = pir_srcs(f, op);
        for (u32 k = 0; k < op->nsrc; ++k)
            if (s[k] < nv) phi_use[s[k]] = 1;
    }
    while (nw) {
        const u32 oi = work[--nw];
        queued[oi] = 0;
        const PirOp* op = &f->ops.data[oi];
        const u64 d = op->dst != NONE && op->dst < nv ? dem[op->dst] : 0;
        if (!d && !pir_has_side_effects(op) && op->dst != NONE) continue;
        const u32* s = pir_srcs(f, op);
        for (u32 k = 0; k < op->nsrc; ++k) {
            const u32 v = s[k];
            if (v == NONE || v >= nv || f->vals.data[v].kind != V_SSA) continue;
            const u64 m = dem[v] | src_demand(f, op, k, v, d);
            if (m == dem[v]) continue;
            dem[v] = m;
            const u32 def = f->vals.data[v].def;
            if (def == NONE || def >= no || queued[def] || (f->ops.data[def].flags & OPF_DEAD)) continue;
            queued[def] = 1;
            work[nw++] = def;
        }
    }
    bool changed = false;
    u32* keep = nullptr;                // kept value -> its constant
    for (u32 i = 0; i < no; ++i) {
        PirOp* op = &f->ops.data[i];
        if (op->kind != P_INSERT || (op->flags & OPF_DEAD) || op->dst == NONE || op->nsrc != 2) continue;
        const u64 d = dem[op->dst];
        const u32 b = op->src[1], off = op->aux2, sz = op->size;
        if (!d) continue;
        const u64 m = shl_bytes(bytes(vsz(f, b)), off);
        if (!(d & m)) {
            pir_opt_note(f, i);
            op->kind = P_COPY;
            op->nsrc = 1;
            op->src[1] = NONE;
            op->aux2 = 0;
            changed = true;
            pir_opt_touch(f, i);
        } else if (!(d & bytes(sz) & ~m) && (!off || sz <= 8)) {
            pir_opt_note(f, i);
            if (off) {
                // only the inserted bytes are read: (zext b) << off * 8
                const u32 z = pir_new_op_before(f, i, P_ZEXT, (u8)sz, &b, 1);
                if (z == NONE) continue;
                op = &f->ops.data[i];
                op->kind = P_SHL;
                op->src[0] = z;
                op->src[1] = pir_const(f, off * 8, (u8)sz);
            } else if (pir_is_int(f, b) && phi_use[op->dst]) {
                // `xor bl, bl` before a branch that may set bl: the constant stays a variable assigned here (as the
                // write did), not a copy on every edge into the phi
                const u32 c = pir_const(f, pir_cval(f, b) & pir_mask(vsz(f, b)), (u8)sz);
                op = &f->ops.data[i];
                op->kind = P_ZEXT;
                op->nsrc = 1;
                op->src[0] = b;
                op->src[1] = NONE;
                op->flags |= OPF_KEEP;
                if (!keep) {
                    keep = (u32*)malloc(sizeof(u32) * (nv + 1));
                    if (keep)
                        for (u32 v = 0; v < nv; ++v) keep[v] = NONE;
                }
                if (keep && op->dst < nv) keep[op->dst] = c;
            } else {
                op->kind = P_ZEXT;
                op->nsrc = 1;
                op->src[0] = b;
                op->src[1] = NONE;
            }
            op->aux2 = 0;
            changed = true;
            pir_opt_touch(f, i);
        }
    }
    // everything but the phis reads the kept constants as constants
    for (u32 i = 0; keep && i < f->ops.count; ++i) {
        PirOp* op = &f->ops.data[i];
        if (op->kind == P_PHI || (op->flags & OPF_DEAD)) continue;
        u32* s = pir_srcs_mut(f, op);
        bool hit = false;
        for (u32 k = 0; k < op->nsrc && !hit; ++k) hit = s[k] < nv && keep[s[k]] != NONE;
        if (!hit) continue;
        pir_opt_note(f, i);
        for (u32 k = 0; k < op->nsrc; ++k)
            if (s[k] < nv && keep[s[k]] != NONE) s[k] = keep[s[k]];
        pir_opt_touch(f, i);
    }
    free(keep);
    free(dem);
    free(work);
    free(queued);
    free(phi_use);
    pir_apply_inserts(f);
    return changed;
}
