// Decompiling bytecode functions (docs/MANAGED.md §2.8): the ISA's front end (ir/vl.h)
// builds pre-SSA PIR with exact call arguments and return values, then the shared pipeline runs without the native
// call / return recovery (pruning, return-register guessing, register joins, value-set analysis): SSA, the data-flow
// passes, idioms (magic divisions in wasm), readability folds and the C emitter.
#include "decomp/internal.h"
#include "ir/vl.h"
#include "core/timer.h"
#include <stdio.h>

bool decomp_function_vm(Decompiler* d, u32 func, u32 flags, DecompOut* out) {
    const Analysis* a = d->an;
    if (func >= a->func_count || !vl_lifter(a->funcs[func].isa)) {
        snprintf(out->warn, sizeof(out->warn), "no decompiler front end for this bytecode");
        return false;
    }
    const f64 t0 = timer_now();
    arena_reset(&d->arena);
    if (!d->root) decomp_calls_begin(d);
    decomp_types_begin(d, func);
    PirFunc* f = &d->f;
    f->escapes.count = 0;
    f64 t = timer_now();
    if (!vl_lift(f, d, func)) {
        snprintf(out->warn, sizeof(out->warn), "%s", f->warn[0] ? f->warn : "lifting failed");
        return false;
    }
    const f64 t_lift = timer_now() - t;
    if (flags & DF_IL_LIFTED) decomp_il_text(f, &out->il[0]);
    t = timer_now();
    pir_build_ssa(f);
    const f64 t_ssa = timer_now() - t;
    t = timer_now();
    vl_fix_switches(f);
    pir_optimize(f);
    if (!d->opt.no_idioms) {
        pir_idioms(f);
        pir_optimize(f);
    }
    const VlLifterDesc* row = vl_lifter(a->funcs[func].isa);
    if (row && row->post_ssa) {
        row->post_ssa(f);
        pir_optimize(f);
    }
    const u32 fold = DFO_ALL & ~d->opt.fold_off;
    if (pir_fold_readable(f, (fold & DFO_CONST) != 0, (fold & DFO_BOOL) != 0)) pir_optimize(f);
    vl_fix_switches(f);
    for (u32 i = 0; i < f->indirect.count; ++i) {
        const PirIndirect& r = f->indirect.data[i];
        DecompIndirect* o = vec_push(&out->indirect);
        if (!o) break;
        o->site = r.site;
        o->is_call = r.is_call;
        o->first = out->targets.count;
        o->count = r.count;
        for (u32 k = 0; k < r.count; ++k) vec_push(&out->targets, f->ind_targets.data[r.first + k]);
    }
    const f64 t_opt = timer_now() - t;
    if (flags & DF_IL_SSA) decomp_il_text(f, &out->il[1]);
    t = timer_now();
    if (flags & DF_IL_FINAL) emit_function(d, out, true, &out->il[2]);
    if (!(flags & DF_NO_C)) emit_function(d, out, false, nullptr, (flags & DF_TYPES_ONLY) != 0);
    const f64 t_emit = timer_now() - t;
    out->stats.ms_lift = t_lift * 1000.0;
    out->stats.ms_ssa = t_ssa * 1000.0;
    out->stats.ms_opt = t_opt * 1000.0;
    out->stats.ms_emit = t_emit * 1000.0;
    out->stats.ms_total = (timer_now() - t0) * 1000.0;
    out->stats.insns = a->funcs[func].insn_count;
    out->stats.blocks = f->blocks.count;
    u32 live = 0;
    for (u32 i = 0; i < f->ops.count; ++i) live += !(f->ops.data[i].flags & OPF_DEAD);
    out->stats.ops = live;
    out->stats.values = f->vals.count;
    snprintf(out->warn, sizeof(out->warn), "%s", f->warn);
    return true;
}
