// Calls on SSA (DESIGN.md §6.6 step 4): unknown callees were lifted with every ABI argument register as a candidate;
// here the candidates that were really set up for the call (defined since the previous call) are kept. Also decides
// what the function itself returns (rax / xmm0 / st0 or nothing).
#include "decomp/decomp.h"
#include <stdlib.h>
#include <string.h>

static u32 vsz(const PirFunc* f, u32 v) { return f->vals.data[v].size; }

namespace {
struct CallCtx {
    PirFunc* f;
    u32* pos;                       // op -> index in its block
    u32* prev_call;                 // op -> index of the previous call in its block, NONE if none
    u32 nops;                       // ops when the pass began (ops added later have no position)
};
}  // namespace

static bool real_def(PirFunc* f, u32 v) {
    const PirOp* d = pir_def(f, v);
    return d && d->kind != P_CALLOUT && d->kind != P_UNDEF;
}

// A call output (or input) forwarded from an earlier block (xmm0 = zext(callout)): no argument set up for this call.
static bool forwarded(PirFunc* f, const PirOp* d) {
    return (d->kind == P_ZEXT || d->kind == P_INSERT) && !real_def(f, d->src[d->kind == P_INSERT ? 1 : 0]);
}

// Every path defines `v` (a phi's sources through further phis): no function input, no value clobbered by a call.
static bool defined_on_all_paths(PirFunc* f, u32 v, u32* seen, u32* nseen) {
    if (pir_is_const(f, v)) return true;
    const PirOp* d = pir_def(f, v);
    if (!d || !real_def(f, v) || forwarded(f, d)) return false;
    if (d->kind != P_PHI) return true;
    for (u32 i = 0; i < *nseen; ++i)
        if (seen[i] == v) return true;      // around a loop: the other sources decide
    if (*nseen >= 16) return false;
    seen[(*nseen)++] = v;
    const u32* s = pir_srcs(f, d);
    for (u32 i = 0; i < d->nsrc; ++i)
        if (!defined_on_all_paths(f, s[i], seen, nseen)) return false;
    return true;
}

static bool fresh(CallCtx* x, u32 v, u32 call) {
    PirFunc* f = x->f;
    const PirOp* d = pir_def(f, v);
    if (!d || d->kind == P_CALLOUT || d->kind == P_UNDEF) return false;
    const PirOp& c = f->ops.data[call];
    if (d->kind == P_PHI) {
        if (d->block == c.block && x->prev_call[call] != NONE) return false;
        u32 seen[16], nseen = 0;
        return defined_on_all_paths(f, v, seen, &nseen);
    }
    // same block: the lifter's write mask already said no; earlier blocks count when no call came in between
    if (d->block == c.block || x->prev_call[call] != NONE) return false;
    return !forwarded(f, d);
}

// `v` (or its low part) is an operand of arithmetic in the call's block before the call: a shift count, a key.
static bool consumed_before(CallCtx* x, u32 v, u32 call) {
    PirFunc* f = x->f;
    u32 set[8], n = 0;
    set[n++] = v;
    if (const PirOp* d = pir_def(f, v))
        if (d->kind == P_ZEXT || d->kind == P_COPY) set[n++] = d->src[0];
    const PirOp& c = f->ops.data[call];
    const PirBlock& B = f->blocks.data[c.block];
    for (u32 k = 0; k < x->pos[call]; ++k) {
        const PirOp& o = f->ops.data[f->order.data[B.first + k]];
        if (o.flags & OPF_DEAD) continue;
        const u32* s = pir_srcs(f, &o);
        bool uses = false;
        for (u32 i = 0; i < o.nsrc && !uses; ++i)
            for (u32 j = 0; j < n; ++j)
                if (s[i] == set[j]) uses = true;
        if (!uses) continue;
        if (o.kind == P_TRUNC || o.kind == P_ZEXT || o.kind == P_COPY) {
            if (n < 8 && o.dst != NONE) set[n++] = o.dst;
        } else if (o.kind >= P_SUB && o.kind <= P_ROR) {
            return true;
        }
    }
    return false;
}

// `v` or a phi source of it is computed in the call's block after the call (reaching the call around a loop).
static bool defined_after(CallCtx* x, u32 v, u32 call, u32* seen, u32* nseen) {
    PirFunc* f = x->f;
    const u32 di = v < f->vals.count && f->vals.data[v].kind == V_SSA ? f->vals.data[v].def : NONE;
    if (di == NONE || di >= x->nops) return false;
    const PirOp& d = f->ops.data[di];
    if (d.block == f->ops.data[call].block && x->pos[di] > x->pos[call]) return true;
    if (d.kind != P_PHI) return false;
    for (u32 i = 0; i < *nseen; ++i)
        if (seen[i] == v) return false;
    if (*nseen >= 16) return false;
    seen[(*nseen)++] = v;
    const u32* s = pir_srcs(f, &d);
    for (u32 i = 0; i < d.nsrc; ++i)
        if (defined_after(x, s[i], call, seen, nseen)) return true;
    return false;
}

static u32 strip_copies(PirFunc* f, u32 v) {
    for (u32 k = 0; k < 8; ++k) {
        const PirOp* d = pir_def(f, v);
        if (!d || !(d->kind == P_COPY || (d->kind == P_ZEXT && vsz(f, d->src[0]) == vsz(f, v)))) break;
        v = d->src[0];
    }
    return v;
}

static bool same_value(PirFunc* f, u32 a, u32 b) {
    return a != NONE && b != NONE && !pir_is_const(f, a) && strip_copies(f, a) == strip_copies(f, b);
}

static Rva target_rva(PirFunc* f, u32 target) {
    if (!f->dc) return RVA_NONE;
    if (pir_is_int(f, target)) return image_rva(&f->prog->img, pir_cval(f, target));
    if (const PirOp* ld = pir_def(f, target); ld && ld->kind == P_LOAD && !ld->aux && pir_is_int(f, ld->src[0]))
        return image_rva(&f->prog->img, pir_cval(f, ld->src[0]));
    return RVA_NONE;
}

static const FuncSummary* target_summary(PirFunc* f, u32 target) {
    const Rva rva = target_rva(f, target);
    const u32 fn = rva != RVA_NONE ? an_func_at(f->an, rva) : NONE;
    const FuncSummary* s = fn != NONE ? decomp_summary(f->dc, fn) : nullptr;
    return s && s->state == 2 ? s : nullptr;
}

// Undefined on some path: clobbered by a call (or a call output forwarded through an extension).
static bool maybe_clobbered(PirFunc* f, u32 v, u32 depth) {
    const PirOp* d = pir_def(f, v);
    if (!d) return false;
    if (d->kind == P_UNDEF || forwarded(f, d)) return true;
    if (d->kind != P_PHI || depth >= 6) return false;
    const u32* s = pir_srcs(f, d);
    for (u32 i = 0; i < d->nsrc; ++i)
        if (s[i] != v && maybe_clobbered(f, s[i], depth + 1)) return true;
    return false;
}

// Variadic callee of a call (target = the call's first source): *fixed = its named arguments (prototype, else where
// its va_start points, else 1).
static bool variadic_callee(PirFunc* f, u32 target, u32* fixed) {
    const Rva rva = target_rva(f, target);
    if (rva == RVA_NONE) return false;
    const DecompProto* p = decomp_proto_ref(f->dc, rva);
    if (p && p->nargs != 0xFF && p->variadic) { *fixed = p->nargs; return true; }
    const FuncSummary* s = target_summary(f, target);
    if (!s || !s->variadic) return false;
    *fixed = s->va_fixed ? s->va_fixed : 1;
    return true;
}

// The function's own input of a callee-saved register (x64; x86 custom conventions may pass arguments in esi / edi).
// Stored to the outgoing argument area it is a register save (`mov [rsp+20h], rdi` in a shrink-wrapped prologue), never
// an argument.
static bool saved_input(PirFunc* f, u32 v) {
    if (!arch_is_64(f->arch) || v == NONE || v >= f->vals.count) return false;
    const PirVal& x = f->vals.data[v];
    if (x.kind != V_SSA || x.def != NONE || x.loc == NONE) return false;
    const PirLoc& l = f->locs.data[x.loc];
    const u32 max_abi = arch_is_arm(f->arch) ? 64u : 48u;
    return l.space == LS_REG && l.reg < max_abi && l.reg != f->cc->sp_reg && !abi_is_volatile(f->cc, (u8)l.reg);
}

// Stack arguments [first, first + n) past the `min` the callee reads: drop trailing register saves.
static u32 trim_saved(PirFunc* f, const u32* src, u32 first, u32 n, u32 min) {
    while (n > min && saved_input(f, src[first + n - 1])) --n;
    return n;
}

// Arguments a printf-style format string literal at `v` consumes; NONE when `v` is no such literal or the count is
// ambiguous (`*` means an extra argument for printf but none for scanf).
static u32 format_args(PirFunc* f, u32 v) {
    if (!pir_is_int(f, v) || vsz(f, v) != f->ptr) return NONE;
    const Rva rva = image_rva(&f->prog->img, pir_cval(f, v));
    const u32 str = rva != RVA_NONE ? an_string_at(f->an, rva) : NONE;
    if (str == NONE || f->an->strings[str].len > 400) return NONE;
    char buf[1024];
    an_string_text(f->an, str, buf, sizeof(buf));
    u32 n = 0;
    for (const char* q = buf; *q; ++q) {
        if (*q != '%') continue;
        if (*++q == '%') continue;
        while (*q && strchr("-+ #0'123456789.hlLqjztwI", *q)) ++q;
        if (!*q || *q == '*') return NONE;
        if (*q == '[') {
            while (*q && *q != ']') ++q;
            if (!*q) return NONE;
        } else if (!strchr("diouxXeEfFgGaAcCsSpnZ", *q)) {
            return NONE;
        }
        ++n;
    }
    return n;
}

static u32 scalar_arg(PirFunc* f, u32 call, u32 v, bool flt) {
    u32 p = pir_peel_low(f, v, 8);
    if (vsz(f, p) > 8 || (flt && vsz(f, p) > 8)) {
        const u32 s[1] = { v };
        p = pir_new_op_before(f, call, P_TRUNC, 8, s, 1);
    }
    return p;
}

bool pir_prune_calls(PirFunc* f) {
    const u32 n = f->ops.count;
    bool has_call = false;
    for (u32 oi = 0; oi < n; ++oi) {
        const PirOp& op = f->ops.data[oi];
        if (op.kind == P_CALL && !(op.flags & OPF_DEAD) && op.aux != 0x80) { has_call = true; break; }
    }
    if (!has_call) return false;
    Arena* A = f->dc ? &f->dc->arena : nullptr;
    const u64 mark = A ? A->used : 0;
    u32* pos = A ? arena_push_array_raw<u32>(A, n + 1) : (u32*)malloc(sizeof(u32) * (n + 1));
    u32* prev_call = A ? arena_push_array_raw<u32>(A, n + 1) : (u32*)malloc(sizeof(u32) * (n + 1));
    CallCtx x = { f, pos, prev_call, n };
    if (!x.pos || !x.prev_call) {
        if (A) A->used = mark; else { free(x.pos); free(x.prev_call); }
        return false;
    }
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
    // Registers set up for each call: written in its block since the previous call (lifter), and for a block's first
    // call also those written since the last call on a path into the block (`mov r9, rsi` in a predecessor; the
    // other path may pass the register through untouched).
    const u32 nb = f->blocks.count;
    u64* blk_in = A ? arena_push_array<u64>(A, nb + 1) : (u64*)calloc(nb + 1, sizeof(u64));
    u64* call_mask = A ? arena_push_array<u64>(A, n + 1) : (u64*)calloc(n + 1, sizeof(u64));
    if (!blk_in || !call_mask) {
        if (A) A->used = mark; else { free(blk_in); free(call_mask); free(x.pos); free(x.prev_call); }
        return false;
    }
    for (u32 k = 0; k + 1 < f->call_masks.count; k += 2)
        if (f->call_masks.data[k] < n) call_mask[f->call_masks.data[k]] = f->call_masks.data[k + 1];
    if (f->blk_wmask.count == nb) {
        for (u32 iter = 0; iter < 32; ++iter) {
            bool changed = false;
            for (u32 r = 0; r < f->rpo.count; ++r) {
                const u32 b = f->rpo.data[r];
                if (b == f->entry || b >= nb) continue;
                const PirBlock& B = f->blocks.data[b];
                u64 m = 0;
                for (u32 i = 0; i < B.npred; ++i) {
                    const u32 p = f->preds.data[B.pred + i];
                    if (p >= nb || f->blocks.data[p].rpo == NONE) continue;
                    const PirBlkMask w = f->blk_wmask.data[p];
                    m |= w.has_call ? w.regs : blk_in[p] | w.regs;
                }
                if (m != blk_in[b]) { blk_in[b] = m; changed = true; }
            }
            if (!changed) break;
        }
    }
    u32 nargs[48];
    for (u32 oi = 0; oi < n; ++oi) {
        PirOp* op = &f->ops.data[oi];
        if (op->kind != P_CALL || (op->flags & OPF_DEAD) || op->aux == 0x80) continue;
        // set up for this call: written in its block since the previous call (copy propagation would hide
        // `mov rcx, rax`), written on a path into the block while no path leaves it clobbered by a call (`mov r9, rsi`;
        // not a constant: a base address loaded before a branch is a temporary as often as an argument), or defined
        // in an earlier block when this is the block's first call
        const u64 mask = call_mask[oi];
        const u64 cross = x.prev_call[oi] == NONE && op->block < nb ? blk_in[op->block] : 0;
        // Unknown callees need more: a value from an earlier block that this block consumes before the call was computed
        // for that (the rotate count and key of a CRT pointer decode in front of the indirect call), and one computed
        // after this very call that reaches it again around a loop belongs to the code after the call.
        // The call target itself (`call r8`) is no argument either.
        auto other_use = [&](u32 reg, u32 v) {
            if (same_value(f, v, pir_srcs(f, &f->ops.data[oi])[0])) return true;
            if ((mask >> reg) & 1) return false;
            u32 seen[16], nseen = 0;
            return consumed_before(&x, v, oi) || defined_after(&x, v, oi, seen, &nseen);
        };
        auto set_up = [&](u32 reg, u32 v, bool unknown = false) {
            if (unknown && other_use(reg, v)) return false;
            if ((mask >> reg) & 1) return true;
            if (((cross >> reg) & 1) && !pir_is_const(f, v) && !maybe_clobbered(f, v, 0)) return true;
            return fresh(&x, v, oi);
        };
        if (op->aux == 0x81) {
            // argument count known from the callee's summary: only narrow the register arguments
            const u32 nr = op->aux2;
            u32 src[48], orig[48];
            const u32 total = op->nsrc < 48 ? op->nsrc : 48;
            const u32* s = pir_srcs(f, op);
            for (u32 i = 0; i < total; ++i) orig[i] = src[i] = s[i];
            const FuncSummary* sum = target_summary(f, src[0]);
            // Unread gap positions in the summary (int_mask bit == 0): if the caller didn't set up that register
            // (and it is not a forwarded parameter of a tail call or a live caller parameter used elsewhere),
            // substitute 0 rather than inventing a stale register value.
            if (sum && sum->state == 2 && sum->int_mask) {
                if (f->opt.count_chg != f->opt.nchg || f->opt.count_kill != f->opt.nkill) pir_count_uses(f);
                static const u8 fast[2] = { AR_CX, AR_DX };
                const u8* iregs = cc->int_arg_count ? cc->int_args : (arch_is_x86(f->arch) ? fast : nullptr);
                const u32 niregs = cc->int_arg_count ? cc->int_arg_count : (arch_is_x86(f->arch) ? 2u : 0u);
                const bool is_tail = (op->flags & OPF_TAIL) != 0;
                for (u32 pos = 0; pos < nr && pos < niregs && 2 + pos < total; ++pos) {
                    const bool fl = cc->positional && ((sum->float_mask >> pos) & 1);
                    if (fl || ((sum->int_mask >> pos) & 1)) continue;
                    const u32 av = orig[2 + pos];
                    const bool keep_param = av != NONE && f->vals.data[av].kind == V_SSA && f->vals.data[av].def == NONE &&
                                            (is_tail || f->vals.data[av].uses > 1);
                    if (!keep_param && !set_up(iregs[pos], av))
                        src[2 + pos] = pir_const(f, 0, (u8)vsz(f, av));
                }
            }
            for (u32 i = 2; i < total; ++i) src[i] = scalar_arg(f, oi, src[i], false);
            u32 m = total;
            // stack slots stored for a variadic callee past those it reads: register saves are no arguments
            if (cc->positional && m > 2 + nr) {
                m = 2 + nr + trim_saved(f, orig, 2 + nr, m - 2 - nr, sum ? sum->stack_args : m);
            }
            // Prune trailing unread register positions when no stack arguments follow.
            if (sum && sum->state == 2 && sum->int_mask && m == 2 + nr) {
                static const u8 fast[2] = { AR_CX, AR_DX };
                const u8* iregs = cc->int_arg_count ? cc->int_args : (arch_is_x86(f->arch) ? fast : nullptr);
                const u32 niregs = cc->int_arg_count ? cc->int_arg_count : (arch_is_x86(f->arch) ? 2u : 0u);
                while (m > 2) {
                    const u32 pos = m - 3;
                    const bool fl = cc->positional && ((sum->float_mask >> pos) & 1);
                    if (fl || ((sum->int_mask >> pos) & 1)) break;
                    if (pos < niregs && set_up(iregs[pos], orig[m - 1])) break;
                    --m;
                }
            }
            // variadic callees read every register: trailing registers still clobbered by an earlier call are no arguments
            if (m == 2 + nr)
                while (m > 2) {
                    const PirOp* d = pir_def(f, src[m - 1]);
                    if (!d || d->kind != P_UNDEF) break;
                    --m;
                }
            // ... and past the named arguments only registers set up for this call are (the function's own untouched
            // inputs are not), unless a format string literal asks for them
            u32 fixed;
            if (m == 2 + nr && nr <= cc->int_arg_count && variadic_callee(f, src[0], &fixed) && 2 + fixed < m) {
                u32 keep = 2 + fixed;
                for (u32 i = keep; i < m; ++i)
                    if (set_up(cc->int_args[i - 2], orig[i])) keep = i + 1;
                const u32 need = fixed ? format_args(f, src[2 + fixed - 1]) : NONE;
                if (need != NONE && 2 + fixed + need > keep) keep = 2 + fixed + need;
                if (keep < m) m = keep;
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
        const FuncSummary* sum = target_summary(f, src[0]);
        const u8 imask = sum && sum->state == 2 ? sum->int_mask : 0;
        bool fi[8] = {}, ff[8] = {};
        for (u32 i = 0; i < nint && i < 8; ++i) fi[i] = set_up(cc->int_args[i], src[2 + i], true);
        for (u32 i = 0; i < nflt && i < 8; ++i) ff[i] = set_up(cc->float_args[i], src[2 + nint + i]);
        // arguments are set up in order: a register shown to hold something else ends them (a later one set up is a
        // temporary too, the gap would print the target or a shift count as an argument)
        for (u32 i = 0; i < nint && i < 8; ++i) {
            if (!other_use(cc->int_args[i], src[2 + i])) continue;
            for (u32 k = i; k < 8; ++k) {
                fi[k] = false;
                if (cc->positional) ff[k] = false;
            }
            break;
        }
        u32 kstk = trim_saved(f, src, 2 + nint + nflt, nstk, 0);
        u32 m = 0;
        nargs[m++] = src[0];
        nargs[m++] = src[1];
        if (cc->positional) {
            u32 count = 0;
            for (u32 p = 0; p < 8; ++p)
                if (fi[p] || ff[p]) count = p + 1;
            // stack arguments follow every register argument: with some but not the last one set up, the stored slots
            // are locals in the outgoing area (an EH state, a spill), not arguments (none set up: no evidence either way)
            if (kstk && nint && nint <= 8 && count && count < nint) kstk = 0;
            for (u32 p = 0; p < count; ++p) {
                const bool flt = ff[p] && !fi[p] && p < nflt;
                const u32 av = p < nint ? src[2 + p] : NONE;
                const bool keep_param = av != NONE && f->vals.data[av].kind == V_SSA && f->vals.data[av].def == NONE &&
                                        ((op->flags & OPF_TAIL) || f->vals.data[av].uses > 1);
                if (!flt && !fi[p] && imask && !((imask >> p) & 1) && p < nint && !keep_param)
                    nargs[m++] = pir_const(f, 0, (u8)vsz(f, av));
                else
                    nargs[m++] = flt ? scalar_arg(f, oi, src[2 + nint + p], true)
                                     : p < nint ? scalar_arg(f, oi, src[2 + p], false) : scalar_arg(f, oi, src[2 + nint + p], true);
            }
        } else {
            u32 ci = 0, cf = 0;
            for (u32 p = 0; p < nint && p < 8; ++p)
                if (fi[p]) ci = p + 1;
            for (u32 p = 0; p < nflt && p < 8; ++p)
                if (ff[p]) cf = p + 1;
            for (u32 p = 0; p < ci; ++p)
                nargs[m++] = (!fi[p] && imask && !((imask >> p) & 1)) ? pir_const(f, 0, (u8)vsz(f, src[2 + p]))
                                                                      : scalar_arg(f, oi, src[2 + p], false);
            for (u32 p = 0; p < cf; ++p) nargs[m++] = scalar_arg(f, oi, src[2 + nint + p], true);
        }
        for (u32 i = 0; i < kstk && m < 46; ++i) nargs[m++] = src[2 + nint + nflt + i];
        pir_set_srcs(f, oi, nargs, m);
        f->ops.data[oi].aux = 0x80;
        f->ops.data[oi].aux2 = 0;
    }
    if (A) A->used = mark;
    else {
        free(blk_in);
        free(call_mask);
        free(x.pos);
        free(x.prev_call);
    }
    pir_apply_inserts(f);
    return true;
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
        const Rva rva = target_rva(f, pir_srcs(f, call)[0]);
        if (rva == RVA_NONE) return false;
        const DecompProto* p = decomp_proto_ref(f->dc, rva);
        // the output of the register the prototype returns in (an int result leaves xmm0 clobbered)
        if (p && p->ret != RET_UNKNOWN)
            return d->aux == CO_FLOAT   ? p->ret == RET_FLOAT
                 : d->aux == CO_X87     ? p->ret == RET_X87
                 : d->aux == CO_INT_HI  ? (p->ret == RET_INT && p->ret_size == 8)
                                        : p->ret == RET_INT;
        const u32 fn = an_func_at(f->an, rva);
        if (fn == NONE) return false;
        const FuncSummary* s = decomp_summary(f->dc, fn);
        return s && s->ret == RET_INT && (d->aux == CO_INT || (d->aux == CO_INT_HI && s->ret_size == 8));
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

// A stack frame address (through copies).
static bool frame_addr(PirFunc* f, u32 v) {
    for (u32 depth = 0; v != NONE && depth < 8; ++depth) {
        if (pir_is_stack_const(f, v)) return true;
        const PirOp* d = pir_def(f, v);
        if (!d || (d->kind != P_COPY && d->kind != P_ZEXT)) return false;
        v = d->src[0];
    }
    return false;
}

// Computed on every path into the return (computed() needs only one): a frame address or stale value on some path
// through a phi is not.
static bool computed_all(PirFunc* f, u32 v, u32 depth, u32 self_loc) {
    if (v == NONE || frame_addr(f, v)) return false;
    const PirOp* d = pir_def(f, v);
    if (d && (d->kind == P_COPY || d->kind == P_ZEXT) && depth < 8) return computed_all(f, d->src[0], depth + 1, self_loc);
    if (!d || d->kind != P_PHI) return computed(f, v, 0, self_loc);
    if (depth > 6) return false;
    const u32* s = pir_srcs(f, d);
    for (u32 i = 0; i < d->nsrc; ++i)
        if (s[i] != v && !computed_all(f, s[i], depth + 1, self_loc)) return false;
    return true;
}

// The values a return reads through copies / extensions / phis (each read only on the way to the return): `garbage`
// when one is the register's entry value (nothing set it on that path), `made` when one was computed only to be
// returned (a constant, a call result, an expression nothing else reads). A value the function also uses for
// something else (a loop pointer, an index) or one carried around a loop (the last iteration's leftover) is neither:
// it is just left in the register.
static void ret_sources(PirFunc* f, u32 v, u32 depth, u32 self_loc, bool* garbage, bool* made, bool looped = false) {
    if (v == NONE || depth > 8) { *made = true; return; }
    if (pir_is_const(f, v)) { *made |= !looped; return; }
    const PirVal& x = f->vals.data[v];
    const PirOp* d = pir_def(f, v);
    if (!d) {
        if (x.kind == V_SSA && x.def == NONE && x.loc == self_loc) *garbage = true;
        else *made |= !looped;
        return;
    }
    if (d->kind == P_UNDEF) { *garbage = true; return; }
    if (x.uses > 1) return;
    if (d->kind == P_COPY || d->kind == P_ZEXT) { ret_sources(f, d->src[0], depth + 1, self_loc, garbage, made, looped); return; }
    if (d->kind == P_CALLOUT) { *made |= !looped && computed(f, v, 0, self_loc); return; }    // a callee with a result
    if (d->kind != P_PHI) { *made |= !looped; return; }
    const u32* s = pir_srcs(f, d);
    const PirBlock& B = f->blocks.data[d->block];
    for (u32 i = 0; i < d->nsrc; ++i) {
        if (s[i] == v) continue;
        const bool back = i < B.npred && pir_dominates(f, d->block, f->preds.data[B.pred + i]);
        ret_sources(f, s[i], depth + 1, self_loc, garbage, made, looped || back);
    }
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

static bool is_div_rem(PirFunc* f, u32 v, u32 depth = 0) {
    if (v == NONE || depth > 4) return false;
    const PirOp* d = pir_def(f, v);
    if (!d) return false;
    if (d->kind == P_UREM || d->kind == P_SREM) return true;
    if (d->kind == P_TRUNC || d->kind == P_COPY || d->kind == P_ZEXT) return is_div_rem(f, d->src[0], depth + 1);
    return false;
}

bool pir_fix_returns(PirFunc* f, u8 proto_ret, u8 proto_size) {
    if (f->opt.count_chg != f->opt.nchg || f->opt.count_kill != f->opt.nkill) pir_count_uses(f);
    u8 kind = proto_ret;
    if (kind == RET_UNKNOWN) {
        bool ic = false, fc = false, xc = false, ic_frame = false, ic_all = true, fc_all = true;
        const u32 iloc = f->reg_loc[f->cc->ret_int];
        const u32 floc = f->cc->ret_float < PR_COUNT ? f->reg_loc[f->cc->ret_float] : NONE;
        for (u32 i = 0; i < f->ops.count; ++i) {
            const PirOp& op = f->ops.data[i];
            if (op.kind != P_RET || (op.flags & OPF_DEAD) || op.nsrc < 3) continue;
            const u32* rs = pir_srcs(f, &op);
            // the address of the own frame left in rax (`mov rax, rsp` as the base of register saves) is no result
            const bool fa = frame_addr(f, rs[0]);
            // (aux: the register only kept its value through a call that never writes it, see lift_ret)
            const bool ci = !fa && !(op.aux & 1) && computed(f, rs[0], 0, iloc);
            const bool cf = !(op.aux & 2) && rs[1] != NONE && computed(f, rs[1], 0, floc);
            ic_frame |= fa;
            ic |= ci;
            fc |= cf;
            ic_all &= ci && computed_all(f, rs[0], 0, iloc);
            fc_all &= cf && computed_all(f, rs[1], 0, floc);
            xc |= rs[2] != NONE;
        }
        // a float computed on every path wins over an integer register some path leaves stale
        kind = xc ? RET_X87 : fc && fc_all && !ic_all ? RET_FLOAT : ic ? RET_INT : fc ? RET_FLOAT : ic_frame ? RET_INT : RET_VOID;
        if (kind == RET_INT && !ic_all) {
            // a path returning rax as it came in, the others only what was left there: a void function
            bool garbage = false, made = false;
            for (u32 i = 0; i < f->ops.count && !made; ++i) {
                const PirOp& op = f->ops.data[i];
                if (op.kind == P_RET && !(op.flags & OPF_DEAD) && op.nsrc >= 3)
                    ret_sources(f, pir_srcs(f, &op)[0], 0, iloc, &garbage, &made);
            }
            if (garbage && !made) kind = fc ? RET_FLOAT : RET_VOID;
        }
    }
    // x86-32 64-bit returns in edx:eax: prototype says 8 bytes, or edx is cleanly computed on every return path.
    bool ret64 = false;
    if (f->ptr == 4 && kind == RET_INT) {
        if (proto_size == 8) {
            ret64 = true;
        } else if (!proto_size) {
            const u32 dxloc = f->cc->ret_int_hi < PR_COUNT ? f->reg_loc[f->cc->ret_int_hi] : NONE;
            bool any_ret = false, dx_all = true;
            for (u32 i = 0; i < f->ops.count && dx_all; ++i) {
                const PirOp& op = f->ops.data[i];
                if (op.kind != P_RET || (op.flags & OPF_DEAD) || op.nsrc < 3) continue;
                any_ret = true;
                if (op.nsrc < 4) { dx_all = false; break; }
                const u32 dx = pir_srcs(f, &op)[3];
                if (dx == NONE || (op.aux & (4 | 8)) || is_div_rem(f, dx)) { dx_all = false; break; }
                if (pir_is_const(f, dx)) {
                    if (!pir_is_int(f, dx) || !(op.aux & 16)) dx_all = false;
                } else {
                    bool garbage = false, made = false;
                    ret_sources(f, dx, 0, dxloc, &garbage, &made);
                    if (!computed_all(f, dx, 0, dxloc) || garbage || !made) dx_all = false;
                }
            }
            ret64 = any_ret && dx_all;
        }
    }
    u32 size = ret64 ? 8u : 0u, partial = 0;
    bool changed = false;
    const u32 nops = f->ops.count;
    for (u32 pass = 0; pass < 2; ++pass) {
        for (u32 i = 0; i < nops; ++i) {
            PirOp* op = &f->ops.data[i];
            if (op->kind != P_RET || (op->flags & OPF_DEAD) || op->nsrc < 3) continue;
            const u32* rs = pir_srcs(f, op);
            const u32 slot = kind == RET_INT ? 0 : kind == RET_FLOAT ? 1 : kind == RET_X87 ? 2 : NONE;
            u32 v = slot == NONE ? NONE : rs[slot];
            if (v == NONE) {
                if (pass == 1) { op->nsrc = 0; op->src[0] = op->src[1] = op->src[2] = NONE; changed = true; }
                continue;
            }
            const u32 lim = ret64 ? 8u : (kind == RET_INT ? f->ptr : 8u);
            if (pass == 0) {
                if (ret64) continue;
                u32 ps = low_size(f, v, 0);
                if (ps > lim) ps = lim;
                if (ps > size) size = ps;
                if (kind == RET_INT) {
                    const u32 pw = partial_size(f, v, 0);
                    if (pw > partial) partial = pw;
                }
                continue;
            }
            if (ret64 && op->nsrc >= 4 && rs[3] != NONE) {
                u32 lo = rs[0], hi = rs[3];
                if (vsz(f, lo) != 4) lo = pir_new_op_before(f, i, vsz(f, lo) > 4 ? P_TRUNC : P_ZEXT, 4, &lo, 1);
                if (vsz(f, hi) != 4) hi = pir_new_op_before(f, i, vsz(f, hi) > 4 ? P_TRUNC : P_ZEXT, 4, &hi, 1);
                const u32 cs[2] = { hi, lo };
                v = pir_new_op_before(f, i, P_CONCAT, 8, cs, 2);
                op = &f->ops.data[i];
                op->nsrc = 1;
                op->src[0] = v;
                op->src[1] = op->src[2] = NONE;
                changed = true;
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
            changed = true;
        }
    }
    f->ret_kind = kind;
    f->ret_size = (u8)size;
    pir_apply_inserts(f);
    return changed;
}

// x86: a call whose edx output is read returns edx:eax (a 64-bit result). The call gets one 64-bit output and both
// registers read its halves, so the output stays tied to its call statement (instead of a second, orphan output).
bool pir_join_call_outputs(PirFunc* f) {
    if (f->ptr != 4) return false;
    const u32 n = f->ops.count, nv = f->vals.count;
    bool has_hi = false;
    for (u32 i = 0; i < n; ++i) {
        const PirOp& o = f->ops.data[i];
        if (o.kind == P_CALLOUT && !(o.flags & OPF_DEAD) && o.aux == CO_INT_HI) { has_hi = true; break; }
    }
    if (!has_hi) return false;
    if (f->opt.count_chg != f->opt.nchg || f->opt.count_kill != f->opt.nkill) pir_count_uses(f);
    Arena* A = f->dc ? &f->dc->arena : nullptr;
    const u64 mark = A ? A->used : 0;
    u32* lo_of = A ? arena_push_array_raw<u32>(A, nv + 1) : (u32*)malloc(sizeof(u32) * (nv + 1));
    if (!lo_of) { if (A) A->used = mark; return false; }
    memset(lo_of, 0xFF, sizeof(u32) * nv);
    for (u32 i = 0; i < n; ++i) {
        const PirOp& o = f->ops.data[i];
        if (o.kind == P_CALLOUT && !(o.flags & OPF_DEAD) && o.aux == CO_INT && o.size <= 4 && o.src[0] < nv) lo_of[o.src[0]] = i;
    }
    bool changed = false;
    for (u32 hi = 0; hi < n; ++hi) {
        const PirOp h = f->ops.data[hi];
        if (h.kind != P_CALLOUT || (h.flags & OPF_DEAD) || h.aux != CO_INT_HI || h.src[0] >= nv || !f->vals.data[h.dst].uses)
            continue;
        const u32 lo = lo_of[h.src[0]];
        const u32 mem[1] = { h.src[0] };
        const u32 w = pir_new_op_before(f, lo != NONE ? lo : hi, P_CALLOUT, 8, mem, 1);
        if (w == NONE) break;
        f->ops.data[f->vals.data[w].def].aux = CO_INT;
        auto to_half = [&](u32 oi, u16 off) {
            PirOp* o = &f->ops.data[oi];
            o->kind = P_TRUNC;
            o->nsrc = 1;
            o->src[0] = w;
            o->src[1] = o->src[2] = NONE;
            o->aux = 0;
            o->aux2 = off;
        };
        to_half(hi, 4);
        if (lo != NONE) to_half(lo, 0);
        changed = true;
    }
    if (A) A->used = mark;
    else free(lo_of);
    pir_apply_inserts(f);
    return changed;
}
