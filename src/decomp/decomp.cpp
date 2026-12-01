// Decompiler driver: runs the PIR pipeline for one function and produces C tokens + IL text.
#include "decomp/internal.h"
#include "core/timer.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

bool decomp_init(Decompiler* d, const Analysis* a, const DecompOptions* opt) {
    memset(d, 0, sizeof(*d));
    d->an = a;
    if (opt) d->opt = *opt;
    if (!arena_init(&d->arena, 16 * GiB)) return false;
    d->sums = (FuncSummary*)calloc(a->func_count ? a->func_count : 1, sizeof(FuncSummary));
    d->cc = abi_default_cc(a->prog->img.abi, a->prog->img.arch);
    d->cookie_check = RVA_NONE;
    d->out = out_new();
    return d->sums && d->out;
}

u32 decomp_debug_vars(Decompiler* d, Rva func, DebugVar* out, u32 cap) {
    if (d->opt.no_debug_vars) return 0;
    if (d->opt.vars) return d->opt.vars(d->opt.user, func, out, cap);
    return program_debug_vars(d->an->prog, func, out, cap);
}

void decomp_free(Decompiler* d) {
    pir_free(&d->f);
    arena_free(&d->arena);
    free(d->sums);
    out_free(d->out);
    memset(d, 0, sizeof(*d));
}

void decomp_out_reset(DecompOut* o) {
    o->toks.count = o->pool.count = o->lines.count = 0;
    for (u32 i = 0; i < 3; ++i) o->il[i].count = 0;
    o->indirect.count = o->targets.count = o->structs.count = o->var_keys.count = 0;
    memset(&o->stats, 0, sizeof(o->stats));
    o->nparams = 0;
    o->ret = RET_UNKNOWN;
    o->warn[0] = 0;
}

void decomp_out_free(DecompOut* o) {
    vec_free(&o->toks);
    vec_free(&o->lines);
    vec_free(&o->pool);
    for (u32 i = 0; i < 3; ++i) vec_free(&o->il[i]);
    vec_free(&o->indirect);
    vec_free(&o->targets);
    vec_free(&o->structs);
    vec_free(&o->var_keys);
}

void decomp_join(const DecompOut* o, Vec<char>* text) {
    text->count = 0;
    for (u32 i = 0; i < o->toks.count; ++i) {
        const char* s = o->pool.data + o->toks.data[i].text;
        const u32 n = (u32)strlen(s);
        if (!vec_reserve(text, text->count + n + 1)) return;
        memcpy(text->data + text->count, s, n);
        text->count += n;
    }
    if (vec_reserve(text, text->count + 1)) text->data[text->count] = 0;
}

static void il_text(const PirFunc* f, Vec<char>* dst) {
    PirText t;
    t.buf = *dst;
    t.buf.count = 0;
    pir_print(f, &t);
    if (vec_reserve(&t.buf, t.buf.count + 1)) t.buf.data[t.buf.count] = 0;
    *dst = t.buf;
}

bool decomp_function(Decompiler* d, u32 func, u32 flags, DecompOut* out) {
    decomp_out_reset(out);
    const Analysis* a = d->an;
    if (func >= a->func_count) return false;
    const f64 t0 = timer_now();
    arena_reset(&d->arena);
    decomp_types_begin(d, func);
    PirFunc* f = &d->f;
    f->escapes.count = 0;
    f64 t_lift = 0, t_ssa = 0, t_opt = 0;
    for (u32 relift = 0;; ++relift) {
        f64 t = timer_now();
        if (!pir_lift(f, d, func)) return false;
        t_lift += timer_now() - t;
        if (flags & DF_IL_LIFTED) il_text(f, &out->il[0]);
        t = timer_now();
        pir_build_ssa(f);
        t_ssa += timer_now() - t;
        t = timer_now();
        pir_optimize(f);
        pir_prune_calls(f);
        pir_optimize(f);
        if (!d->opt.no_idioms) {
            pir_idioms(f);
            pir_optimize(f);
        }
        t_opt += timer_now() - t;
        out->stats.relifts = relift;
        if (relift < 2 && pir_find_escapes(f)) continue;
        break;
    }
    f64 t = timer_now();
    DecompProto proto;
    if (decomp_proto(d, a->funcs[func].start, &proto)) pir_fix_returns(f, proto.ret, proto.ret_size);
    else pir_fix_returns(f, RET_UNKNOWN, 0);
    pir_optimize(f);
    pir_vsa(f);
    t_opt += timer_now() - t;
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
    if (flags & DF_IL_SSA) il_text(f, &out->il[1]);
    t = timer_now();
    if (flags & DF_IL_FINAL) emit_function(d, out, true, &out->il[2]);
    if (!(flags & DF_NO_C)) emit_function(d, out, false, nullptr);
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
