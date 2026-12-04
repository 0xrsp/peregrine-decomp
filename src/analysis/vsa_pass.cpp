// PIR value-set analysis feedback pass: lifts candidate functions with unresolved indirect jumps / calls, runs
// SSA + optimize + pir_vsa on a read-only Analysis view of the Builder's current tables, and feeds resolved jump
// tables, constant indirect jumps and constant indirect call targets back into discovery / CFG / xrefs.
#include "analysis/internal.h"
#include "decomp/decomp.h"
#include "ir/pir.h"

static constexpr u32 VSA_MAX_INSNS = 4096;
static constexpr u32 VSA_MAX_BLOCKS = 512;
static constexpr u32 VSA_MAX_CANDS = 256;

namespace {
struct VsaItem {
    Rva site;
    u32 first;
    u32 count;
    u8 is_call;
    u8 is_table;
};
}  // namespace

static bool has_vsa_call_site(const Builder* b, Rva site) {
    for (u32 i = 0; i < b->vsa_xrefs.count; ++i)
        if (b->vsa_xrefs.data[i].from == site) return true;
    return false;
}

static bool has_vsa_xref(const Builder* b, Rva from, Rva to) {
    for (u32 i = 0; i < b->vsa_xrefs.count; ++i)
        if (b->vsa_xrefs.data[i].from == from && b->vsa_xrefs.data[i].to == to) return true;
    return false;
}

static bool has_switch_at(const Builder* b, Rva site) {
    for (u32 i = 0; i < b->d.switches.count; ++i)
        if (b->d.switches.data[i].jmp == site) return true;
    return false;
}

static bool remove_ind_jump(Builder* b, Rva site) {
    Vec<u32>* pending = &b->d.ind_jumps;
    u32 keep = 0;
    bool removed = false;
    for (u32 i = 0; i < pending->count; ++i) {
        const u32 ii = pending->data[i];
        if (ii < b->insns.count && b->insns.data[ii].rva == site) {
            removed = true;
            continue;
        }
        pending->data[keep++] = ii;
    }
    pending->count = keep;
    return removed;
}

static u32 func_index_of(const Builder* b, Rva start) {
    u32 lo = 0, hi = b->funcs.count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (b->funcs.data[mid].start < start) lo = mid + 1;
        else hi = mid;
    }
    return lo < b->funcs.count && b->funcs.data[lo].start == start ? lo : NONE;
}

static bool valid_vsa_target(const Builder* b, ExecRange* ex, const RtFunc* jrt, Rva t, bool check_pdata) {
    const Image* img = b->img;
    if (t == RVA_NONE || t >= img->mem_size || !in_exec(img, ex, t)) return false;
    if (b->bytes[t] & (BF_CODE_TAIL | BF_DATA)) return false;
    if (check_pdata && img->rtfunc_count) {
        const RtFunc* trt = image_rtfunc_at(img, t);
        if (jrt) return trt && trt->root == jrt->root;
        return !trt;
    }
    return true;
}

bool resolve_vsa(Builder* b) {
    const Image* img = b->img;
    if (img->arch != ARCH_X64 && img->arch != ARCH_X86) return false;
    if (!b->funcs.count || !b->blocks.count || !b->insns.count) return false;

    // Collect candidate functions containing unresolved indirect jumps or indirect calls. Prioritize indirect jumps
    // over indirect calls so unresolved switches are never starved on large binaries with many virtual calls.
    Vec<u32> jmp_cands = {};
    Vec<u32> call_cands = {};
    const Func* funcs = b->funcs.data;
    const Block* blocks = b->blocks.data;
    const Insn* insns = b->insns.data;
    for (u32 fi = 0; fi < b->funcs.count; ++fi) {
        const Func& fn = funcs[fi];
        if (!isa_is_x86(fn.isa) || !fn.insn_count || !fn.block_count) continue;
        if (fn.insn_count > VSA_MAX_INSNS || fn.block_count > VSA_MAX_BLOCKS) continue;
        bool has_jmp = false, has_call = false;
        const u32 bend = fn.first_block + fn.block_count;
        for (u32 bi = fn.first_block; bi < bend && !has_jmp; ++bi) {
            const Block& blk = blocks[bi];
            const u32 iend = blk.first_insn + blk.insn_count;
            for (u32 ii = blk.first_insn; ii < iend; ++ii) {
                const Insn& in = insns[ii];
                if (in.target != RVA_NONE) continue;
                if (in.flow == FLOW_JMP_IND) {
                    has_jmp = true;
                    break;
                }
                if (!has_call && in.flow == FLOW_CALL_IND && !has_vsa_call_site(b, in.rva)) has_call = true;
            }
        }
        if (has_jmp) {
            if (jmp_cands.count < VSA_MAX_CANDS) vec_push(&jmp_cands, fi);
        } else if (has_call) {
            if (call_cands.count < VSA_MAX_CANDS) vec_push(&call_cands, fi);
        }
    }

    if (!jmp_cands.count && !call_cands.count) {
        vec_free(&jmp_cands);
        vec_free(&call_cands);
        return false;
    }

    Vec<u32> cands = {};
    for (u32 i = 0; i < jmp_cands.count && cands.count < VSA_MAX_CANDS; ++i) vec_push(&cands, jmp_cands.data[i]);
    for (u32 i = 0; i < call_cands.count && cands.count < VSA_MAX_CANDS; ++i) vec_push(&cands, call_cands.data[i]);
    vec_free(&jmp_cands);
    vec_free(&call_cands);

    // Lightweight non-owning read-only Analysis view backed by Builder's current sorted arrays.
    Analysis view = {};
    view.prog = b->prog;
    view.bytes = b->bytes;
    view.insns = b->insns.data;
    view.insn_count = b->insns.count;
    view.blocks = b->blocks.data;
    view.block_count = b->blocks.count;
    view.edges = b->edges.data;
    view.edge_count = b->edges.count;
    view.funcs = b->funcs.data;
    view.func_count = b->funcs.count;
    view.seg_runs = b->seg_runs.data;
    view.seg_run_count = b->seg_runs.count;

    Decompiler dc;
    DecompOptions opt = {};
    opt.frozen = true;
    opt.no_debug_vars = true;
    opt.no_idioms = true;
    if (!decomp_init(&dc, &view, &opt)) {
        vec_free(&cands);
        return false;
    }

    Vec<VsaItem> items = {};
    Vec<Rva> targets = {};
    for (u32 ci = 0; ci < cands.count; ++ci) {
        if (cancelled(b)) break;
        const u32 fi = cands.data[ci];
        arena_reset(&dc.arena);
        PirFunc* f = &dc.f;
        f->escapes.count = 0;
        f->esc_objs.count = 0;
        if (!pir_lift(f, &dc, fi)) continue;
        if (!pir_build_ssa(f)) continue;
        pir_optimize(f);
        pir_vsa(f);
        for (u32 ri = 0; ri < f->indirect.count; ++ri) {
            const PirIndirect& r = f->indirect.data[ri];
            if (!r.count || r.first + r.count > f->ind_targets.count) continue;
            const u32 dst_first = targets.count;
            bool ok = true;
            for (u32 k = 0; k < r.count; ++k) {
                if (!vec_push(&targets, f->ind_targets.data[r.first + k])) { ok = false; break; }
            }
            if (!ok) { targets.count = dst_first; continue; }
            vec_push(&items, VsaItem{ r.site, dst_first, r.count, r.is_call, r.is_table });
        }
    }
    decomp_free(&dc);
    vec_free(&cands);

    if (!items.count) {
        vec_free(&items);
        vec_free(&targets);
        return false;
    }

    bool changed = false;
    ExecRange ex = {};
    const u8 ptr_size = (u8)image_ptr_size(img);
    for (u32 i = 0; i < items.count; ++i) {
        const VsaItem& it = items.data[i];
        const u32 ii = insn_index_of(b, it.site);
        if (ii == NONE) continue;
        Insn& in = b->insns.data[ii];

        if (!it.is_call && it.is_table) {
            if (in.flow != FLOW_JMP_IND || in.target != RVA_NONE) continue;
            const RtFunc* jrt = img->rtfunc_count ? image_rtfunc_at(img, it.site) : nullptr;
            bool all_ok = true;
            for (u32 k = 0; k < it.count; ++k) {
                if (!valid_vsa_target(b, &ex, jrt, targets.data[it.first + k], true)) {
                    all_ok = false;
                    break;
                }
            }
            if (!all_ok) continue;
            const u32 first_case = b->cases.count;
            bool push_ok = true;
            for (u32 k = 0; k < it.count; ++k) {
                const Rva t = targets.data[it.first + k];
                if (!vec_push(&b->cases, SwitchCase{ it.site, t })) { push_ok = false; break; }
            }
            if (!push_ok) { b->cases.count = first_case; continue; }
            for (u32 k = 0; k < it.count; ++k) push_work(b, targets.data[it.first + k]);
            in.flow = FLOW_JMP_TABLE;
            ++b->switches;
            if (remove_ind_jump(b, it.site)) {
                if (b->indirect_jumps) --b->indirect_jumps;
            } else if (b->d.computed_jumps) {
                --b->d.computed_jumps;
            }
            if (!has_switch_at(b, it.site)) {
                SwitchTable st = {};
                st.jmp = it.site;
                st.table = RVA_NONE;
                st.index_table = RVA_NONE;
                st.base = RVA_NONE;
                st.count = it.count;
                st.kind = SWK_ABS;
                st.entry_size = ptr_size;
                st.bounded = 1;
                vec_push(&b->d.switches, st);
            }
            changed = true;
        } else if (!it.is_call && !it.is_table && it.count == 1) {
            if (in.flow != FLOW_JMP_IND || in.target != RVA_NONE) continue;
            const Rva t = targets.data[it.first];
            if (!valid_vsa_target(b, &ex, nullptr, t, false)) continue;
            in.flow = FLOW_JMP;
            in.target = t;
            if (after_padding(img, t)) add_seed(b, t, FN_JUMP);
            push_work(b, t);
            if (remove_ind_jump(b, it.site)) {
                if (b->indirect_jumps) --b->indirect_jumps;
            } else if (b->d.computed_jumps) {
                --b->d.computed_jumps;
            }
            changed = true;
        } else if (it.is_call && it.count == 1) {
            if (in.flow != FLOW_CALL_IND || in.target != RVA_NONE) continue;
            const Rva t = targets.data[it.first];
            if (!valid_vsa_target(b, &ex, nullptr, t, false)) continue;
            if (has_vsa_xref(b, it.site, t)) continue;
            // Never overwrite Insn::target on register FLOW_CALL_IND (lift.cpp / dynimports.cpp treat non-NONE
            // FLOW_CALL_IND.target as a memory-slot pointer). Record via vsa_xrefs + FN_CALL seed instead.
            Xref xr = {};
            xr.from = it.site;
            xr.to = t;
            xr.kind = XREF_CALL;
            vec_push(&b->vsa_xrefs, xr);
            const bool need_decode = !(b->bytes[t] & BF_CODE);
            const u32 tf = (b->bytes[t] & BF_FUNC_START) ? func_index_of(b, t) : NONE;
            const RtFunc* trt = img->rtfunc_count ? image_rtfunc_at(img, t) : nullptr;
            const bool rt_int = trt && trt->root != t;
            add_seed(b, t, FN_CALL);
            push_work(b, t);
            if (need_decode || (!rt_int && !is_user_deleted(b, t) && (tf == NONE || !(b->funcs.data[tf].flags & FN_CALL))))
                changed = true;
        }
    }

    vec_free(&items);
    vec_free(&targets);
    return changed;
}
