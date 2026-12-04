// Traces of speculated decompilations and their replay (trace.h).
#include "decomp/trace.h"
#include "core/profile.h"
#include <stdlib.h>
#include <string.h>

namespace {
constexpr u32 MEMO_PIR_MIN_OPS = 64;    // avoid arena bloat snapshotting PIR for tiny getters
}  // namespace

void dc_trace_clear(DcTrace* t) {
    for (u32 i = 0; i < t->nodes.count; ++i) decomp_out_free(&t->nodes.data[i].out);
    decomp_inline_free_all(t->owned.data, t->owned.count);
    t->func = NONE;
    t->bad = false;
    t->nodes.count = t->ev.count = t->sums.count = t->bodies.count = t->owned.count = t->text.count = 0;
    t->pool.count = 0;
    vec_push(&t->pool, '\0');               // offset 0 = ""
    t->replayed = t->refed = t->memo_taken = 0;
    t->has_pir = false;
    t->pir_names.count = 0;
    if (t->infer_pir) {
        for (u32 i = 0; i < 2; ++i) {
            t->infer_pir[i].has_pir = false;
            t->infer_pir[i].node = NONE;
            t->infer_pir[i].pir_ev = NONE;
            t->infer_pir[i].pir_names.count = 0;
        }
    }
}

void dc_trace_free(DcTrace* t) {
    dc_trace_clear(t);
    vec_free(&t->nodes);
    vec_free(&t->ev);
    vec_free(&t->pool);
    vec_free(&t->sums);
    vec_free(&t->bodies);
    vec_free(&t->owned);
    vec_free(&t->text);
    pir_free(&t->pir);
    vec_free(&t->pir_names);
    vec_free(&t->reads);
    if (t->infer_pir) {
        for (u32 i = 0; i < 2; ++i) {
            pir_free(&t->infer_pir[i].pir);
            vec_free(&t->infer_pir[i].pir_names);
        }
        free(t->infer_pir);
        t->infer_pir = nullptr;
    }
}

// ---- comparisons and copies ----

static bool tok_equal(const DcTok& a, const DcTok& b) { return a.kind == b.kind && a.text == b.text && a.ref == b.ref && a.site == b.site; }

template <class T> static bool vec_equal(const Vec<T>& a, const Vec<T>& b) {
    return a.count == b.count && (!a.count || !memcmp(a.data, b.data, (size_t)a.count * sizeof(T)));
}

template <class T> static bool vec_copy(Vec<T>* dst, const Vec<T>& src) {
    dst->count = 0;
    if (!vec_reserve(dst, src.count)) return false;
    if (src.count) memcpy(dst->data, src.data, (size_t)src.count * sizeof(T));
    dst->count = src.count;
    return true;
}

// The parts of an output a caller reads (funclets: lines, tokens; inlining: also parameters and variable keys).
bool dc_out_equal(const DecompOut* a, const DecompOut* b) {
    if (a->toks.count != b->toks.count || a->lines.count != b->lines.count || a->nparams != b->nparams || a->ret != b->ret)
        return false;
    for (u32 i = 0; i < a->toks.count; ++i)
        if (!tok_equal(a->toks.data[i], b->toks.data[i])) return false;
    for (u32 i = 0; i < a->lines.count; ++i) {
        const DecompLine &x = a->lines.data[i], &y = b->lines.data[i];
        if (x.first_tok != y.first_tok || x.tok_count != y.tok_count || x.lo != y.lo || x.hi != y.hi) return false;
    }
    if (!vec_equal(a->pool, b->pool) || !vec_equal(a->var_keys, b->var_keys) || !vec_equal(a->structs, b->structs)) return false;
    if (!vec_equal(a->targets, b->targets) || a->indirect.count != b->indirect.count || a->stats.inlined != b->stats.inlined) return false;
    for (u32 i = 0; i < a->indirect.count; ++i) {
        const DecompIndirect &x = a->indirect.data[i], &y = b->indirect.data[i];
        if (x.site != y.site || x.is_call != y.is_call || x.count != y.count || x.first != y.first) return false;
    }
    return !strcmp(a->warn, b->warn);
}

bool dc_out_copy(DecompOut* dst, const DecompOut* src) {
    decomp_out_reset(dst);
    bool ok = vec_copy(&dst->lines, src->lines) && vec_copy(&dst->toks, src->toks) && vec_copy(&dst->pool, src->pool) &&
              vec_copy(&dst->indirect, src->indirect) && vec_copy(&dst->targets, src->targets) &&
              vec_copy(&dst->structs, src->structs) && vec_copy(&dst->var_keys, src->var_keys);
    for (u32 i = 0; i < 3 && ok; ++i) ok = vec_copy(&dst->il[i], src->il[i]);
    dst->stats = src->stats;
    dst->nparams = src->nparams;
    dst->ret = src->ret;
    memcpy(dst->warn, src->warn, sizeof(dst->warn));
    return ok;
}

// Same classification and the same text (the fields around `out` are plain data, zeroed when made).
bool dc_body_equal(const DcInlineBody* a, const DcInlineBody* b) {
    if (a == b) return true;
    if (!a || !b) return false;
    const size_t o0 = offsetof(DcInlineBody, out), o1 = o0 + sizeof(DecompOut);
    return !memcmp(a, b, o0) && !memcmp((const u8*)a + o1, (const u8*)b + o1, sizeof(DcInlineBody) - o1) &&
           dc_out_equal(&a->out, &b->out);
}

static bool sum_equal(const FuncSummary* a, const FuncSummary* b) {
    if (!a || !b) return a == b;
    return a->state == b->state && a->int_args == b->int_args && a->int_mask == b->int_mask &&
           a->float_mask == b->float_mask && a->stack_args == b->stack_args &&
           a->ret_pop == b->ret_pop && a->ret == b->ret && a->ret_size == b->ret_size &&
           a->noreturn == b->noreturn && a->variadic == b->variadic &&
           a->va_fixed == b->va_fixed && a->written == b->written && !memcmp(a->int_width, b->int_width, sizeof(a->int_width)) &&
           !memcmp(a->stack_width, b->stack_width, sizeof(a->stack_width)) &&
           !memcmp(a->arg_extent, b->arg_extent, sizeof(a->arg_extent));
}

// ---- recording ----

static DcEvent* add_event(Decompiler* d, u8 kind, u32 func, u32 k, u32 a) {
    DcTrace* t = d->tr;
    if (d->tr_node == NONE) { t->bad = true; return nullptr; }
    DcEvent* e = vec_push(&t->ev);
    if (!e) { t->bad = true; return nullptr; }
    e->kind = kind;
    e->k = (u8)k;
    e->func = func;
    e->a = a;
    e->next = NONE;
    const u32 id = t->ev.count - 1;
    DcNode& n = t->nodes.data[d->tr_node];
    if (n.last == NONE) n.first = id;
    else t->ev.data[n.last].next = id;
    n.last = id;
    return e;
}

static u32 add_text(DcTrace* t, const char* s) {
    if (!s || !s[0]) return 0;
    const u32 at = t->pool.count, n = (u32)strlen(s) + 1;
    if (!vec_reserve(&t->pool, at + n)) { t->bad = true; return 0; }
    memcpy(t->pool.data + at, s, n);
    t->pool.count += n;
    return at;
}

void dc_trace_text(Decompiler* d, u8 kind, u32 func, u32 k, const char* text) {
    if (d->tr_mode == DTM_RECORD) add_event(d, kind, func, k, add_text(d->tr, text));
}

const FuncSummary* dc_trace_summary(Decompiler* d, const FuncSummary* s, u32 func) {
    DcTrace* t = d->tr;
    if (d->tr_mode != DTM_RECORD || d->tr_node == NONE || func >= d->an->func_count) return s;
    const u32 gen = t->nodes.data[d->tr_node].gen;
    if (t->seen[func] == gen) return s;         // the same answer as before in this run
    t->seen[func] = gen;
    u32 a = NONE;
    if (s) {
        a = t->sums.count;
        if (!vec_push(&t->sums, *s)) t->bad = true;
    }
    add_event(d, DEV_SUM, func, 0, a);
    return s;
}

void dc_trace_body(Decompiler* d, u32 func, const DcInlineBody* b, bool made_here) {
    DcTrace* t = d->tr;
    if (d->tr_mode != DTM_RECORD) return;
    u32 a = NONE;
    if (b) {
        a = t->bodies.count;
        if (!vec_push(&t->bodies, b)) t->bad = true;
        if (made_here && !vec_push(&t->owned, (DcInlineBody*)b)) t->bad = true;
    }
    add_event(d, DEV_BODY, func, 0, a);
}

// ---- replay ----

static void publish_memo(DcSumSpec* sp, const DcTrace* t, u32 node);

static u32 fed_event(Decompiler* d, u8 kind, u32 func, u32 k);

static bool node_match(const Decompiler* d, const DcNode& n, u32 func, u32 flags) {
    return n.done && n.func == func && n.flags == flags && n.kind == d->tr_kind && n.nest == d->nest &&
           n.no_structs == (u8)d->no_structs && n.inline_mode == d->opt.inline_mode;
}

// The node of a speculated run with the same key, first the one the caller names (DEV_RUN), else the first unused.
static u32 find_node(Decompiler* d, u32 func, u32 flags) {
    DcTrace* t = d->tr;
    Decompiler* p = d->parent;
    const u32 hint = p ? p->tr_hint : NONE;
    if (p) p->tr_hint = NONE;
    if (hint < t->nodes.count && !t->nodes.data[hint].used && node_match(d, t->nodes.data[hint], func, flags)) return hint;
    for (u32 i = 0; i < t->nodes.count; ++i)
        if (!t->nodes.data[i].used && node_match(d, t->nodes.data[i], func, flags)) return i;
    return NONE;
}

// A run of the same key some worker made earlier (types inference only, trace.h DcSumSpec.memo).
static const DcTrace* find_memo(Decompiler* d, u32 func, u32 flags) {
    if (!d->spec || !d->spec->memo || d->tr_kind != DRK_INFER || d->nest < 1 || d->nest > 2 || func >= d->spec->count) return nullptr;
    const DcTrace* m = dc_observe(&d->spec->memo[func * 2 + d->nest - 1]);
    return m && node_match(d, m->nodes.data[0], func, flags) ? m : nullptr;
}

// Runs the node's queries and writes against the live state in order (recording them again when `d` records). NONE
// when every answer was the same, else the event whose answer differed: its live answer is kept for the re-run
// (d->tr_live; a funclet's output in the node, which then belongs to the current trace).
static u32 replay(Decompiler* d, const DcTrace* t, u32 node) {
    for (u32 i = t->nodes.data[node].first; i != NONE; i = t->ev.data[i].next) {
        const DcEvent* e = &t->ev.data[i];
        switch (e->kind) {
            case DEV_SUM: {
                const FuncSummary* s = (d->tr_mode == DTM_REPLAY && d->sums && e->func < d->an->func_count &&
                                        d->sums[e->func].state == 2)
                                           ? &d->sums[e->func]
                                           : decomp_summary(d, e->func);
                if (!sum_equal(s, e->a == NONE ? nullptr : &t->sums.data[e->a])) return i;
                break;
            }
            case DEV_PARAM: case DEV_RET: {
                const char* s = e->kind == DEV_PARAM ? decomp_inferred_param(d, e->func, e->k) : decomp_inferred_ret(d, e->func);
                e = &t->ev.data[i];
                if (strcmp(s, t->pool.data + e->a)) { d->tr_live = s; return i; }
                break;
            }
            case DEV_BODY: {
                const DcInlineBody* b = decomp_inline_body(d, e->func);
                e = &t->ev.data[i];
                if (!dc_body_equal(b, e->a == NONE ? nullptr : t->bodies.data[e->a])) return i;
                break;
            }
            case DEV_RUN: {
                if (t != d->tr || d->tr_mode != DTM_REPLAY) return i;      // not in a memo (dc_trace_publish)
                DcNode* n = &d->tr->nodes.data[e->a];
                Decompiler nd;
                DecompOut fo = {};
                bool ok = false, same = false;
                if (decomp_init_nested(&nd, d, &d->opt)) {
                    d->tr_hint = e->a;
                    ok = decomp_function(&nd, e->func, n->flags, &fo);
                    n = &d->tr->nodes.data[t->ev.data[i].a];
                    same = ok && (nd.tr_adopted || dc_out_equal(&fo, &n->out));
                    decomp_free(&nd);
                }
                if (!same) {                        // the re-run gets the live outcome
                    decomp_out_free(&n->out);
                    n->out = fo;
                    n->failed = !ok;
                    return i;
                }
                decomp_out_free(&fo);
                break;
            }
            default:
                dc_types_apply(d, e, t->pool.data + e->a);
                if (d->tr_mode == DTM_RECORD) add_event(d, e->kind, e->func, e->k, add_text(d->tr, t->pool.data + e->a));
                break;
        }
        if (d->tr_mode == DTM_RECORD && d->tr_node != NONE && t->has_pir && t->pir_ev != NONE && i == t->pir_ev)
            d->tr->nodes.data[d->tr_node].pir_ev_remade = d->tr->nodes.data[d->tr_node].last;
    }
    return NONE;
}

// Replays node `node` of `src`: 1 when taken as is, else 0 with the re-run fed from it.
static int take_node(Decompiler* d, const DcTrace* src, u32 node, DecompOut* out) {
    const u32 stop = replay(d, src, node);
    const DcNode& n = src->nodes.data[node];
    if (stop == NONE) {
        if (d->tr_mode == DTM_RECORD) {
            if (d->tr_node != NONE) d->tr->nodes.data[d->tr_node].done = 1;
        } else if ((n.kind == DRK_FUNCLET || n.kind == DRK_BODY) && !dc_out_copy(out, &n.out)) {
            return 0;
        }
        if (src == d->tr) ++d->tr->replayed;
        else ++d->tr->memo_taken;
        d->tr_adopted = 1;
        return 1;
    }
    if (d->tr_mode == DTM_REPLAY) {
        ++d->tr->refed;
        d->tr_node = node;
    }
    d->tr_src = src;
    d->tr_feed = n.first;
    d->tr_stop = stop;
    return 0;
}

int dc_trace_enter(Decompiler* d, u32 func, u32 flags, DecompOut* out) {
    DcTrace* t = d->tr;
    Decompiler* p = d->parent;
    d->tr_node = d->tr_feed = d->tr_stop = d->tr_hint = NONE;
    d->tr_src = nullptr;
    d->tr_live = nullptr;
    d->tr_adopted = 0;
    if (d->tr_mode == DTM_RECORD) {
        DcNode* n = vec_push(&t->nodes);
        if (!n) { t->bad = true; return 0; }
        n->func = func;
        n->flags = flags;
        n->kind = d->tr_kind;
        n->nest = (u8)d->nest;
        n->no_structs = d->no_structs;
        n->inline_mode = d->opt.inline_mode;
        n->first = n->last = NONE;
        n->gen = ++*t->gen;
        n->pir_ev_remade = NONE;
        d->tr_node = t->nodes.count - 1;
        if (p && d->tr_kind == DRK_FUNCLET) add_event(p, DEV_RUN, func, 0, d->tr_node);
        if (const DcTrace* m = find_memo(d, func, flags)) {
            const int r = take_node(d, m, 0, out);
            if (!r) t->nodes.data[d->tr_node].remade = 1;
            return r;
        }
        return 0;
    }
    if (d->tr_mode != DTM_REPLAY) return 0;
    if (p && d->tr_kind == DRK_FUNCLET && p->tr_feed != NONE) {
        // a re-run of the parent before its first different answer: this run's outcome as the parent got it
        const u32 i = fed_event(p, DEV_RUN, func, 0);
        if (i != NONE) {
            const DcNode& n = p->tr_src->nodes.data[p->tr_src->ev.data[i].a];
            if (!dc_out_copy(out, &n.out)) return 0;
            d->tr_adopted = 1;
            return n.failed ? -1 : 1;
        }
    }
    const u32 node = find_node(d, func, flags);
    if (node != NONE) {
        t->nodes.data[node].used = 1;
        return take_node(d, t, node, out);
    }
    if (const DcTrace* m = find_memo(d, func, flags)) return take_node(d, m, 0, out);
    return 0;
}

void dc_trace_leave(Decompiler* d, const DecompOut* out) {
    d->tr_feed = NONE;
    if (d->tr_mode != DTM_RECORD || d->tr_node == NONE) return;
    DcNode& n = d->tr->nodes.data[d->tr_node];
    n.done = 1;
    if ((n.kind == DRK_FUNCLET || n.kind == DRK_BODY) && !dc_out_copy(&n.out, out)) d->tr->bad = true;
    if (n.kind == DRK_INFER && d->spec && d->spec->memo && !d->tr->bad && n.nest >= 1 && n.nest <= 2 && n.func < d->spec->count)
        publish_memo(d->spec, d->tr, d->tr_node);       // right away: functions in flight next to this one want it too
    if (n.kind == DRK_INFER && d->tr->infer_pir && n.nest >= 1 && n.nest <= 2) {
        DcPirSnap& sn = d->tr->infer_pir[n.nest - 1];
        if (sn.node == d->tr_node) { sn.has_pir = false; sn.node = NONE; }
    }
}

void dc_trace_drop(Decompiler* d) {
    if (d->tr && d->tr_mode == DTM_RECORD && d->tr_node != NONE && !d->tr->nodes.data[d->tr_node].done) d->tr->bad = true;
}

// The next answer of a re-run when it comes from the trace (events up to the one that differed): the event, else
// NONE. Summaries and bodies are asked live (the table already holds the same answer), writes are made again (no-ops
// by then).
static u32 fed_event(Decompiler* d, u8 kind, u32 func, u32 k) {
    const DcTrace* t = d->tr_src;
    while (d->tr_feed != NONE) {
        const u32 i = d->tr_feed;
        const DcEvent& e = t->ev.data[i];
        d->tr_feed = i == d->tr_stop ? NONE : e.next;
        if (e.kind != DEV_PARAM && e.kind != DEV_RET && e.kind != DEV_RUN) continue;
        if (e.kind != kind || e.func != func || e.k != k) {         // cannot happen: the run diverged; go live
            d->tr_feed = NONE;
            return NONE;
        }
        return i;
    }
    return NONE;
}

const char* dc_trace_fed_text(Decompiler* d, u8 kind, u32 func, u32 k) {
    if (d->tr_feed == NONE) return nullptr;
    const u32 i = fed_event(d, kind, func, k);
    if (i == NONE) return nullptr;
    return i == d->tr_stop && d->tr_live ? d->tr_live : d->tr_src->pool.data + d->tr_src->ev.data[i].a;
}

// ---- the PIR before the emitter ----

static_assert(sizeof(PirFunc) - sizeof(PirOptState) == 952, "PirFunc changed: copy the new fields in pir_copy");

static void pir_copy_scalars(PirFunc* dst, const PirFunc* src) {
    dst->an = src->an;
    dst->prog = src->prog;
    dst->dc = src->dc;
    dst->func = src->func;
    dst->arch = src->arch;
    dst->ptr = src->ptr;
    dst->cc = src->cc;
    dst->vm = src->vm;
    dst->ret_kind = src->ret_kind;
    dst->ret_size = src->ret_size;
    memcpy(dst->reg_loc, src->reg_loc, sizeof(dst->reg_loc));
    dst->flags_loc = src->flags_loc;
    dst->mem_loc = src->mem_loc;
    dst->entry = src->entry;
    dst->ssa = src->ssa;
    dst->warnings = src->warnings;
    memcpy(dst->warn, src->warn, sizeof(dst->warn));
}

// Copies the tables (keeping dst's buffers) and the scalars of `src`. The incremental optimizer state is not copied:
// dst's is reset (the emitter doesn't optimize; a later pir_optimize starts from scratch).
static bool pir_copy(PirFunc* dst, const PirFunc* src) {
    bool ok = vec_copy(&dst->blocks, src->blocks) && vec_copy(&dst->succs, src->succs) && vec_copy(&dst->preds, src->preds) &&
              vec_copy(&dst->order, src->order) && vec_copy(&dst->rpo, src->rpo) && vec_copy(&dst->ops, src->ops) &&
              vec_copy(&dst->vals, src->vals) && vec_copy(&dst->locs, src->locs) && vec_copy(&dst->ext, src->ext) &&
              vec_copy(&dst->names, src->names) && vec_copy(&dst->indirect, src->indirect) &&
              vec_copy(&dst->ind_targets, src->ind_targets) && vec_copy(&dst->escapes, src->escapes) &&
              vec_copy(&dst->esc_objs, src->esc_objs) &&
              vec_copy(&dst->esc_ranges, src->esc_ranges) && vec_copy(&dst->end_addrs, src->end_addrs) &&
              vec_copy(&dst->pending, src->pending) && vec_copy(&dst->call_masks, src->call_masks) &&
              vec_copy(&dst->blk_wmask, src->blk_wmask);
    pir_copy_scalars(dst, src);
    pir_opt_reset(dst);
    return ok;
}

template <class T> static bool vec_arena_copy(Arena* ar, Vec<T>* dst, const Vec<T>& src) {
    if (!src.count) { *dst = {}; return true; }
    T* p = arena_push_array_raw<T>(ar, src.count);
    if (!p) return false;
    memcpy(p, src.data, (size_t)src.count * sizeof(T));
    *dst = Vec<T>{ p, src.count, src.count };
    return true;
}

// Arena-backed immutable PIR copy for published memos (NEVER pass dst to pir_free!).
static bool pir_arena_copy(Arena* ar, PirFunc* dst, const PirFunc* src) {
    bool ok = vec_arena_copy(ar, &dst->blocks, src->blocks) && vec_arena_copy(ar, &dst->succs, src->succs) &&
              vec_arena_copy(ar, &dst->preds, src->preds) && vec_arena_copy(ar, &dst->order, src->order) &&
              vec_arena_copy(ar, &dst->rpo, src->rpo) && vec_arena_copy(ar, &dst->ops, src->ops) &&
              vec_arena_copy(ar, &dst->vals, src->vals) && vec_arena_copy(ar, &dst->locs, src->locs) &&
              vec_arena_copy(ar, &dst->ext, src->ext) && vec_arena_copy(ar, &dst->names, src->names) &&
              vec_arena_copy(ar, &dst->indirect, src->indirect) && vec_arena_copy(ar, &dst->ind_targets, src->ind_targets) &&
              vec_arena_copy(ar, &dst->escapes, src->escapes) && vec_arena_copy(ar, &dst->esc_objs, src->esc_objs) &&
              vec_arena_copy(ar, &dst->esc_ranges, src->esc_ranges) && vec_arena_copy(ar, &dst->end_addrs, src->end_addrs) &&
              vec_arena_copy(ar, &dst->pending, src->pending) && vec_arena_copy(ar, &dst->call_masks, src->call_masks) &&
              vec_arena_copy(ar, &dst->blk_wmask, src->blk_wmask);
    pir_copy_scalars(dst, src);
    return ok;
}

// ---- memos: nested type inference runs for everyone (DcSumSpec.memo) ----

// Copies node `node` of `t` into a trace of its own and publishes it, unless one is there (or it can't stand alone:
// funclets inside, bodies only this trace has).
static void publish_memo(DcSumSpec* sp, const DcTrace* t, u32 node) {
    const DcNode& n = t->nodes.data[node];
    DcTrace** slot = &sp->memo[n.func * 2 + n.nest - 1];
    if (!sp->arena || (!n.remade && dc_observe(slot))) return;
    const DcPirSnap* snap = (t->infer_pir && n.nest >= 1 && n.nest <= 2 &&
                             t->infer_pir[n.nest - 1].has_pir && t->infer_pir[n.nest - 1].node == node &&
                             t->infer_pir[n.nest - 1].pir_names.count == t->infer_pir[n.nest - 1].pir.names.count)
                                ? &t->infer_pir[n.nest - 1]
                                : nullptr;
    u32 nev = 0, nsum = 0, nbody = 0, ntext = 1;
    for (u32 i = n.first; i != NONE; i = t->ev.data[i].next) {
        const DcEvent& e = t->ev.data[i];
        if (e.kind == DEV_RUN) return;
        ++nev;
        if (e.kind == DEV_SUM) nsum += e.a != NONE;
        else if (e.kind != DEV_BODY) ntext += (u32)strlen(t->pool.data + e.a) + 1;
        else if (e.a != NONE) {
            ++nbody;
            for (u32 k = 0; k < t->owned.count; ++k)
                if (t->owned.data[k] == t->bodies.data[e.a]) return;
        }
    }
    if (snap) {
        for (u32 k = 0; k < snap->pir_names.count; ++k)
            ntext += (u32)strlen(t->pool.data + snap->pir_names.data[k]) + 1;
    }
    // one block of the worker's arena (fixed-size tables over it; never grown or freed one by one)
    Arena* ar = sp->arena;
    const u64 mark = ar->used;
    DcTrace* m = arena_push_array<DcTrace>(ar, 1);
    DcNode* c = arena_push_array<DcNode>(ar, 1);
    DcEvent* ev = arena_push_array<DcEvent>(ar, nev ? nev : 1);
    FuncSummary* sums = arena_push_array<FuncSummary>(ar, nsum ? nsum : 1);
    const DcInlineBody** bodies = arena_push_array<const DcInlineBody*>(ar, nbody ? nbody : 1);
    char* pool = (char*)arena_push(ar, ntext, 1);
    if (!m || !c || !ev || !sums || !bodies || !pool) {
        ar->used = mark;
        return;
    }
    *c = n;
    c->out = {};
    c->first = c->last = NONE;
    c->used = 0;
    m->func = n.func;
    m->nodes = Vec<DcNode>{ c, 1, 1 };
    m->ev = Vec<DcEvent>{ ev, 0, nev };
    m->sums = Vec<FuncSummary>{ sums, 0, nsum };
    m->bodies = Vec<const DcInlineBody*>{ bodies, 0, nbody };
    m->pool = Vec<char>{ pool, 1, ntext };
    m->pir_ev = NONE;
    pool[0] = 0;
    u32 mapped_pir_ev = NONE;
    for (u32 i = n.first; i != NONE; i = t->ev.data[i].next) {
        DcEvent e = t->ev.data[i];
        if (e.kind == DEV_SUM && e.a != NONE) {
            sums[m->sums.count] = t->sums.data[e.a];
            e.a = m->sums.count++;
        } else if (e.kind == DEV_BODY && e.a != NONE) {
            bodies[m->bodies.count] = t->bodies.data[e.a];
            e.a = m->bodies.count++;
        } else if (e.kind != DEV_SUM && e.kind != DEV_BODY) {
            const char* x = t->pool.data + e.a;
            const u32 len = (u32)strlen(x);
            if (len) {
                memcpy(pool + m->pool.count, x, len + 1);
                e.a = m->pool.count;
                m->pool.count += len + 1;
            } else {
                e.a = 0;
            }
        }
        e.next = NONE;
        const u32 id = m->ev.count++;
        if (snap && i == snap->pir_ev) mapped_pir_ev = id;
        ev[id] = e;
        if (c->last == NONE) c->first = id;
        else ev[c->last].next = id;
        c->last = id;
    }
    if (snap && (snap->pir_ev == NONE || mapped_pir_ev != NONE)) {
        const u64 pir_mark = ar->used;
        const u32 nnames = snap->pir_names.count;
        u32* pnames = nnames ? arena_push_array_raw<u32>(ar, nnames) : nullptr;
        if ((!nnames || pnames) && pir_arena_copy(ar, &m->pir, &snap->pir)) {
            for (u32 k = 0; k < nnames; ++k) {
                const char* x = t->pool.data + snap->pir_names.data[k];
                const u32 len = (u32)strlen(x);
                if (len) {
                    memcpy(pool + m->pool.count, x, len + 1);
                    pnames[k] = m->pool.count;
                    m->pool.count += len + 1;
                } else {
                    pnames[k] = 0;
                }
            }
            m->pir_names = Vec<u32>{ pnames, nnames, nnames };
            m->pir_ev = mapped_pir_ev;
            m->has_pir = true;
            prof_count("par:memo_pir_saved", 1);
        } else {
            ar->used = pir_mark;
            m->pir = {};
            m->pir_names = {};
            m->pir_ev = NONE;
            m->has_pir = false;
        }
    }
    // a replaced memo stays in its arena (another thread may be replaying it)
    dc_publish(slot, m);
}

void dc_memo_free_all(DcSumSpec* sp) {
    free(sp->memo);                         // the memos themselves live in the workers' arenas
    sp->memo = nullptr;
}

static void save_infer_pir(DcTrace* t, u32 node, u8 nest, const PirFunc* f, u32 pir_ev) {
    if (nest < 1 || nest > 2 || f->ops.count < MEMO_PIR_MIN_OPS || t->bad) return;
    if (!t->infer_pir) {
        t->infer_pir = (DcPirSnap*)calloc(2, sizeof(DcPirSnap));
        if (!t->infer_pir) return;
        t->infer_pir[0].node = t->infer_pir[1].node = NONE;
        t->infer_pir[0].pir_ev = t->infer_pir[1].pir_ev = NONE;
    }
    DcPirSnap& sn = t->infer_pir[nest - 1];
    sn.has_pir = false;
    sn.node = NONE;
    if (!pir_copy(&sn.pir, f)) return;
    sn.pir_names.count = 0;
    for (u32 i = 0; i < f->names.count; ++i)
        if (!vec_push(&sn.pir_names, add_text(t, f->names.data[i]))) return;
    if (t->bad) return;
    sn.node = node;
    sn.pir_ev = pir_ev;
    sn.has_pir = true;
}

void dc_trace_pir_save(Decompiler* d, const PirFunc* f, u32 flags) {
    DcTrace* t = d->tr;
    if (d->tr_mode != DTM_RECORD || d->tr_node == NONE || f->vm || t->bad) return;
    const DcNode& n = t->nodes.data[d->tr_node];
    if (n.kind == DRK_TOP) {
        if (flags || t->has_pir) return;
        if (!pir_copy(&t->pir, f)) return;
        t->pir_names.count = 0;
        for (u32 i = 0; i < f->names.count; ++i)             // the lifter's own strings live in the worker's arena
            if (!vec_push(&t->pir_names, add_text(t, f->names.data[i]))) return;
        t->pir_ev = n.last;
        t->has_pir = !t->bad;
        if (t->has_pir) prof_count("par:pir_saved", 1);
        return;
    }
    if (n.kind == DRK_INFER) {
        if (flags != DF_TYPES_ONLY || !d->spec || !d->spec->memo || !d->spec->arena) return;
        save_infer_pir(t, d->tr_node, n.nest, f, n.last);
    }
}

bool dc_trace_pir_load(Decompiler* d, PirFunc* f) {
    DcTrace* t = d->tr;
    if (d->tr_mode == DTM_RECORD && d->tr_redo_pir) {
        // Worker redo: reuse immutable previous trace's saved PIR when all pre-PIR summaries still match.
        const DcTrace* prev = d->tr_redo_pir;
        d->tr_redo_pir = nullptr;
        if (!prev->has_pir || prev->bad || d->tr_node != 0 || t->nodes.data[0].kind != DRK_TOP) return false;
        if (!prev->nodes.count || prev->nodes.data[0].func != t->nodes.data[0].func || prev->nodes.data[0].flags != t->nodes.data[0].flags)
            return false;
        bool ok = true;
        if (prev->pir_ev != NONE) {
            for (u32 i = prev->nodes.data[0].first; i != NONE; i = prev->ev.data[i].next) {
                const DcEvent& e = prev->ev.data[i];
                if (e.kind != DEV_SUM) { ok = false; break; }
                const FuncSummary* s = decomp_summary(d, e.func);
                if (!sum_equal(s, e.a == NONE ? nullptr : &prev->sums.data[e.a])) { ok = false; break; }
                if (i == prev->pir_ev) break;
            }
        }
        if (ok && pir_copy(f, &prev->pir) && pir_copy(&t->pir, &prev->pir)) {
            f->dc = d;
            t->pir_names.count = 0;
            for (u32 i = 0; i < f->names.count; ++i) {
                const char* nm = prev->pool.data + prev->pir_names.data[i];
                f->names.data[i] = nm;                      // prev is pinned immutable for the duration of this redo
                if (!vec_push(&t->pir_names, add_text(t, nm))) { ok = false; break; }
            }
            if (ok && !t->bad) {
                t->pir_ev = t->nodes.data[0].last;
                t->has_pir = true;
                prof_count("par:pir_redo_hit", 1);
                return true;
            }
        }
        // Fallback: roll back any pre-PIR events recorded into node 0 and lift from scratch.
        t->nodes.data[0].first = t->nodes.data[0].last = NONE;
        t->ev.count = t->sums.count = 0;
        t->nodes.data[0].gen = ++*t->gen;
        t->has_pir = false;
        t->pir_names.count = 0;
        return false;
    }
    const DcTrace* src = d->tr_src;
    if (!src || !src->has_pir || d->tr_stop == NONE) return false;
    if (src == t) {
        if (d->tr_mode != DTM_REPLAY || d->tr_node == NONE || src->nodes.data[d->tr_node].kind != DRK_TOP) return false;
    } else {
        if (!src->nodes.count || src->nodes.data[0].kind != DRK_INFER) return false;
    }
    if (src->pir_ev != NONE && d->tr_stop <= src->pir_ev) return false;     // an answer before differed
    if (!pir_copy(f, &src->pir)) return false;
    prof_count(src == t ? "par:pir_loaded" : "par:memo_pir_loaded", 1);
    f->dc = d;
    for (u32 i = 0; i < f->names.count; ++i) f->names.data[i] = src->pool.data + src->pir_names.data[i];
    if (d->tr_mode == DTM_RECORD && src != t && d->tr_node != NONE && d->spec && d->spec->memo && d->spec->arena) {
        const DcNode& n = t->nodes.data[d->tr_node];
        if (n.kind == DRK_INFER) save_infer_pir(t, d->tr_node, n.nest, f, n.pir_ev_remade);
    }
    return true;
}
