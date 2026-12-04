// Interprocedural type propagation (DESIGN.md §6.6 "Interprocedural"): parameter / return types flow between callers
// and callees through a cache shared per analysis generation. Missing entries are filled by nested decompilations
// of the callee (its own calls and returns fix its parameter / return types) and of a few callers (the types of the
// arguments they pass); depth and size are bounded so one decompile stays fast, and the cache converges over calls.
// Speculative workers (trace.h) see the cache through a view: entries copied from the main thread's cache on first
// use, their own writes kept in the view; answers and writes go into the worker's trace.
#include "decomp/trace.h"
#include <stdlib.h>
#include <string.h>

namespace {
constexpr u32 IPT_PARAMS = 8;
constexpr u32 IPT_TEXT = 40;
constexpr u32 IPT_MAX_NEST = 2;         // callee of a callee

struct IptFunc {
    u8 state;                           // 0 unknown, 1 in progress, 2 decompiled (own types recorded)
    u8 callers_done;
    u32 text_claim;                     // atomic bitmask for write-once text fields (0..7 ptype, 8..15 arg, 16 rtype)
    char ptype[IPT_PARAMS][IPT_TEXT];   // from the function's own decompilation (callees / prototypes)
    char arg_from_callers[IPT_PARAMS][IPT_TEXT];
    char rtype[IPT_TEXT];
};
}  // namespace

struct DecompTypeCache {
    const Analysis* an;
    IptFunc* f;                         // per function (null in a view)
    u32 count;
    bool shared;                        // true: shared across concurrent pool workers (write-once inl[] via CAS)
    DcInlineBody** inl;                 // callees prepared for inlining (inline.cpp), per function
    u32* wtick;                         // speculation: per function, the tick of the last write (decomp_types_track)
    u32 tick;
    // a worker's view (decomp_types_view_new): its own entries for the current function, in `arena`
    DecompTypeCache* base;
    DecompTypeCache* spec;              // inlining bodies made by any worker (published like the base's)
    IptFunc** own;                      // per function: the view's copy (valid when over bit 0 is set)
    u8* over;                           // per function: bit 0 = own types entry, bit 1 = own body slot
    Vec<u32> touched;
    Vec<DcTypeRead> reads;              // entries copied from the base (and what they held then)
    Arena arena;
    IptFunc none;                       // out of memory: an entry of no function
};

DecompTypeCache* decomp_types_new(const Analysis* a) {
    DecompTypeCache* c = (DecompTypeCache*)calloc(1, sizeof(DecompTypeCache));
    if (!c) return nullptr;
    c->an = a;
    c->count = a->func_count;
    c->f = (IptFunc*)calloc(c->count ? c->count : 1, sizeof(IptFunc));
    c->inl = (DcInlineBody**)calloc(c->count ? c->count : 1, sizeof(DcInlineBody*));
    if (!c->f || !c->inl) { free(c->f); free(c->inl); free(c); return nullptr; }
    return c;
}

DecompTypeCache* decomp_types_new_shared(const Analysis* a) {
    DecompTypeCache* c = decomp_types_new(a);
    if (c) c->shared = true;
    return c;
}

DecompTypeCache* decomp_types_view_new(DecompTypeCache* base, DecompTypeCache* spec) {
    DecompTypeCache* c = (DecompTypeCache*)calloc(1, sizeof(DecompTypeCache));
    if (!c) return nullptr;
    c->an = base->an;
    c->count = base->count;
    c->base = base;
    c->spec = spec;
    const u32 n = c->count ? c->count : 1;
    c->inl = (DcInlineBody**)calloc(n, sizeof(DcInlineBody*));
    c->own = (IptFunc**)calloc(n, sizeof(IptFunc*));
    c->over = (u8*)calloc(n, 1);
    if (!c->inl || !c->own || !c->over || !arena_init(&c->arena, 4 * GiB)) {
        decomp_types_free(c);
        return nullptr;
    }
    return c;
}

// The main thread's cache: entry `func` is written now (decomp_types_track).
static void wrote(DecompTypeCache* c, u32 func) {
    if (c->wtick) __atomic_store_n(&c->wtick[func], c->tick, __ATOMIC_RELEASE);
}

// First non-empty answer stays. Published with its first byte last: a view or peer worker copies/reads once that byte
// is set. Atomic claim bit guarantees at most one writer in shared mode.
static bool set_text(IptFunc* e, u32 bit, char* dst, const char* s) {
    if (dc_observe(&dst[0]) || !s || !s[0]) return false;
    const size_t len = strlen(s);
    if (len >= IPT_TEXT) return false;
    const u32 mask = 1u << bit;
    if (__atomic_fetch_or(&e->text_claim, mask, __ATOMIC_ACQ_REL) & mask) return false;
    memcpy(dst + 1, s + 1, len);
    dc_publish(&dst[0], s[0]);
    return true;
}

bool decomp_types_track(DecompTypeCache* c, u32 tick) {
    if (!c->wtick && !(c->wtick = (u32*)calloc(c->count ? c->count : 1, sizeof(u32)))) return false;
    if (!tick) memset(c->wtick, 0, (size_t)(c->count ? c->count : 1) * sizeof(u32));       // a new run
    c->tick = tick;
    return true;
}

// What a view takes from an entry of the base cache (a text counts once its first byte is set).
static u64 entry_hash(const IptFunc* b) {
    u64 h = 1469598103934665603ull;
    auto mix = [&](u8 x) { h = (h ^ x) * 1099511628211ull; };
    mix(dc_observe(&b->state) == 2 ? 2 : 0);
    mix(dc_observe(&b->callers_done));
    auto text = [&](const char* s) {
        if (!dc_observe(&s[0])) { mix(0); return; }
        for (u32 i = 0; i < IPT_TEXT && s[i]; ++i) mix((u8)s[i]);
        mix(0);
    };
    for (u32 k = 0; k < IPT_PARAMS; ++k) {
        text(b->ptype[k]);
        text(b->arg_from_callers[k]);
    }
    text(b->rtype);
    return h;
}

bool decomp_types_view_stale(const DecompTypeCache* base, const DcTypeRead* reads, u32 n, u32 since) {
    if (!base->wtick) return false;
    for (u32 i = 0; i < n; ++i)
        if (__atomic_load_n(&base->wtick[reads[i].func], __ATOMIC_ACQUIRE) >= since &&
            entry_hash(&base->f[reads[i].func]) != reads[i].hash)
            return true;
    return false;
}

const DcTypeRead* decomp_types_view_reads(const DecompTypeCache* v, u32* n) {
    *n = v->reads.count;
    return v->reads.data;
}

void decomp_types_view_reset(DecompTypeCache* c) {
    for (u32 i = 0; i < c->touched.count; ++i) {
        const u32 fn = c->touched.data[i];
        c->over[fn] = 0;
        c->inl[fn] = nullptr;                   // the trace owns the view's own bodies
    }
    c->touched.count = c->reads.count = 0;
    arena_reset(&c->arena);
}

void decomp_types_free(DecompTypeCache* c) {
    if (!c) return;
    if (c->base) decomp_types_view_reset(c);
    else decomp_inline_free_all(c->inl, c->count);
    free(c->inl);
    free(c->f);
    free(c->wtick);
    free(c->own);
    free(c->over);
    vec_free(&c->touched);
    vec_free(&c->reads);
    arena_free(&c->arena);
    free(c);
}

DcInlineBody** decomp_types_inline_slots(DecompTypeCache* c) { return c ? c->inl : nullptr; }

static bool touch(DecompTypeCache* c, u32 func, u8 bit) {
    if (!c->over[func] && !vec_push(&c->touched, func)) return false;
    c->over[func] |= bit;
    return true;
}

// The entry of `func`. In a view: copied from the main thread's cache on first use (an entry in progress there counts
// as unknown: it is done by the time the main thread gets to this function). What other workers inferred is not
// used: the main thread needs a run of its own for whatever it doesn't know yet (from this trace or a memo).
static IptFunc* ent(DecompTypeCache* c, u32 func) {
    if (!c->base) return &c->f[func];
    if (c->over[func] & 1) return c->own[func];
    IptFunc* e = arena_push_array<IptFunc>(&c->arena, 1);
    if (!e || !touch(c, func, 1)) return &c->none;
    c->own[func] = e;
    const IptFunc* b = &c->base->f[func];
    e->state = dc_observe(&b->state) == 2 ? 2 : 0;
    e->callers_done = dc_observe(&b->callers_done);
    auto copy = [](char* dst, const char* src) {
        if (!dst[0] && dc_observe(&src[0])) memcpy(dst, src, IPT_TEXT);
    };
    for (u32 k = 0; k < IPT_PARAMS; ++k) {
        copy(e->ptype[k], b->ptype[k]);
        copy(e->arg_from_callers[k], b->arg_from_callers[k]);
    }
    copy(e->rtype, b->rtype);
    vec_push(&c->reads, DcTypeRead{ func, entry_hash(e) });
    return e;
}

const DcInlineBody* dc_types_body(DecompTypeCache* c, u32 func, u32 key) {
    const DcInlineBody* b = dc_observe(&c->inl[func]);
    if (c->base && !(c->over[func] & 2)) {
        b = dc_observe(&c->base->inl[func]);
        if (!b && c->spec) b = dc_observe(&c->spec->inl[func]);
    }
    return b && b->key == key ? b : nullptr;
}

bool dc_types_body_put(DecompTypeCache* c, u32 func, DcInlineBody** bp) {
    DcInlineBody* b = *bp;
    if (c->base) {
        DcInlineBody* none = nullptr;
        if (c->spec && __atomic_compare_exchange_n(&c->spec->inl[func], &none, b, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED))
            return true;                        // the guesses keep it
        if (touch(c, func, 2)) c->inl[func] = b;
        return false;
    }
    if (c->shared) {
        DcInlineBody* none = nullptr;
        if (!__atomic_compare_exchange_n(&c->inl[func], &none, b, false, __ATOMIC_RELEASE, __ATOMIC_ACQUIRE)) {
            decomp_out_free(&b->out);
            free(b);
            *bp = none;
        }
        return true;
    }
    DcInlineBody* old = c->inl[func];
    dc_publish(&c->inl[func], b);
    if (old) {
        decomp_out_free(&old->out);
        free(old);
    }
    return true;
}

void dc_types_body_purge(DecompTypeCache* c, u32 key) {
    for (u32 i = 0; i < c->count; ++i)
        if (c->inl[i] && c->inl[i]->key != key) {
            decomp_out_free(&c->inl[i]->out);
            free(c->inl[i]);
            c->inl[i] = nullptr;
        }
}

bool decomp_types_is_done(const DecompTypeCache* c, u32 func) {
    return c && !c->base && func < c->count && dc_observe(&c->f[func].state) == 2;
}

bool decomp_types_is_shared(const DecompTypeCache* c) { return c && c->shared; }

// Decompiles `func` with a nested decompiler; its emitter records the types into the cache.
static void infer(Decompiler* d, u32 func) {
    DecompTypeCache* c = d->opt.types;
    if (!c || func >= c->count || d->nest >= IPT_MAX_NEST) return;
    if (d->an->funcs[func].insn_count > IPT_MAX_INSNS) return;
    IptFunc* e = ent(c, func);
    if (dc_observe(&e->state)) return;
    u8 expected = 0;
    if (!__atomic_compare_exchange_n(&e->state, &expected, 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) return;
    Decompiler nd;
    if (decomp_init_nested(&nd, d, &d->opt)) {
        nd.tr_kind = DRK_INFER;
        if (nd.tr_mode == DTM_RECORD && nd.spec && nd.spec->infer_claim && func < nd.spec->count && nd.nest >= 1 && nd.nest <= 2)
            nd.spec->infer_claim[(size_t)func * 2 + nd.nest - 1].store(1, std::memory_order_relaxed);
        decomp_function(&nd, func, DF_TYPES_ONLY, nd.tmp_out);
        decomp_free(&nd);
    }
    if (dc_observe(&e->state) != 2) {
        dc_publish(&e->state, (u8)2);
        wrote(c, func);
    }
}

// A few direct callers: the argument types they pass.
static void infer_callers(Decompiler* d, u32 func) {
    DecompTypeCache* c = d->opt.types;
    if (!c || func >= c->count || d->nest >= IPT_MAX_NEST) return;
    IptFunc* e = ent(c, func);
    if (dc_observe(&e->callers_done)) return;
    u8 expected = 0;
    if (!__atomic_compare_exchange_n(&e->callers_done, &expected, 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) return;
    wrote(c, func);
    const Analysis* a = d->an;
    u32 first;
    const u32 n = an_xrefs_to(a, a->funcs[func].start, &first);
    u32 done = 0;
    for (u32 i = 0; i < n && done < IPT_MAX_CALLERS; ++i) {
        const Xref& x = a->xrefs[first + i];
        if (x.kind != XREF_CALL) continue;
        const u32 caller = an_func_containing(a, x.from);
        if (caller == NONE || caller == func) continue;
        infer(d, caller);
        ++done;
    }
}

void decomp_types_begin(Decompiler* d, u32 func) {
    DecompTypeCache* c = d->opt.types;
    if (c && func < c->count) {
        IptFunc* e = ent(c, func);
        if (!dc_observe(&e->state)) {          // no nested decompile of itself
            u8 expected = 0;
            __atomic_compare_exchange_n(&e->state, &expected, 1, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
        }
    }
}

static const char* inferred_param(Decompiler* d, u32 func, u32 k) {
    DecompTypeCache* c = d->opt.types;
    infer(d, func);
    const IptFunc* e = ent(c, func);
    if (dc_observe(&e->ptype[k][0])) return e->ptype[k];
    infer_callers(d, func);
    return dc_observe(&e->arg_from_callers[k][0]) ? e->arg_from_callers[k] : "";
}

const char* decomp_inferred_param(Decompiler* d, u32 func, u32 k) {
    DecompTypeCache* c = d->opt.types;
    if (!c || func >= c->count || k >= IPT_PARAMS) return "";
    if (!d->tr) return inferred_param(d, func, k);
    if (const char* t = dc_trace_fed_text(d, DEV_PARAM, func, k)) return t;
    const char* t = inferred_param(d, func, k);
    dc_trace_text(d, DEV_PARAM, func, k, t);
    return t;
}

const char* decomp_inferred_ret(Decompiler* d, u32 func) {
    DecompTypeCache* c = d->opt.types;
    if (!c || func >= c->count) return "";
    if (d->tr)
        if (const char* t = dc_trace_fed_text(d, DEV_RET, func, 0)) return t;
    infer(d, func);
    const IptFunc* e = ent(c, func);
    const char* t = dc_observe(&e->rtype[0]) ? e->rtype : "";
    if (d->tr) dc_trace_text(d, DEV_RET, func, 0, t);
    return t;
}

void decomp_types_record(Decompiler* d, u32 func, u32 nparams, const char* const* ptypes, const char* rtype) {
    DecompTypeCache* c = d->opt.types;
    if (!c || func >= c->count) return;
    IptFunc& e = *ent(c, func);
    bool changed = false;
    for (u32 k = 0; k < nparams && k < IPT_PARAMS; ++k) {
        if (set_text(&e, k, e.ptype[k], ptypes[k])) changed = true;
        if (d->tr && ptypes[k] && ptypes[k][0]) dc_trace_text(d, DEV_REC_PARAM, func, k, ptypes[k]);
    }
    if (set_text(&e, 16, e.rtype, rtype)) changed = true;
    if (d->tr && rtype && rtype[0]) dc_trace_text(d, DEV_REC_RET, func, 0, rtype);
    if (dc_observe(&e.state) != 2) {
        dc_publish(&e.state, (u8)2);
        changed = true;
    }
    if (changed) wrote(c, func);
    if (d->tr) dc_trace_text(d, DEV_REC_DONE, func, 0, "");
}

void decomp_types_record_arg(Decompiler* d, u32 callee, u32 k, const char* type) {
    DecompTypeCache* c = d->opt.types;
    if (!c || callee >= c->count || k >= IPT_PARAMS) return;
    IptFunc* e = ent(c, callee);
    if (set_text(e, 8 + k, e->arg_from_callers[k], type)) wrote(c, callee);
    if (d->tr && type && type[0]) dc_trace_text(d, DEV_REC_ARG, callee, k, type);
}

// A recorded write, made again on the main thread (replay).
void dc_types_apply(Decompiler* d, const DcEvent* e, const char* text) {
    DecompTypeCache* c = d->opt.types;
    if (!c || e->func >= c->count || e->k >= IPT_PARAMS) return;
    IptFunc& f = *ent(c, e->func);
    bool changed = false;
    switch (e->kind) {
        case DEV_REC_PARAM: changed = set_text(&f, e->k, f.ptype[e->k], text); break;
        case DEV_REC_RET: changed = set_text(&f, 16, f.rtype, text); break;
        case DEV_REC_DONE:
            if (dc_observe(&f.state) != 2) { dc_publish(&f.state, (u8)2); changed = true; }
            break;
        case DEV_REC_ARG: changed = set_text(&f, 8 + e->k, f.arg_from_callers[e->k], text); break;
        default: break;
    }
    if (changed) wrote(c, e->func);
}
