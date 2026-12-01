// Interprocedural type propagation (PLAN.md §6.6 "Interprocedural"): parameter / return types flow between callers
// and callees through a cache shared per analysis generation. Missing entries are filled by nested decompilations
// of the callee (its own calls and returns fix its parameter / return types) and of a few callers (the types of the
// arguments they pass); depth and size are bounded so one decompile stays fast, and the cache converges over calls.
#include "decomp/internal.h"
#include <stdlib.h>
#include <string.h>

namespace {
constexpr u32 IPT_PARAMS = 8;
constexpr u32 IPT_TEXT = 40;
constexpr u32 IPT_MAX_NEST = 2;         // callee of a callee
constexpr u32 IPT_MAX_INSNS = 600;      // larger functions are not decompiled just for their types
constexpr u32 IPT_MAX_CALLERS = 3;

struct IptFunc {
    u8 state;                           // 0 unknown, 1 in progress, 2 decompiled (own types recorded)
    u8 callers_done;
    char ptype[IPT_PARAMS][IPT_TEXT];   // from the function's own decompilation (callees / prototypes)
    char arg_from_callers[IPT_PARAMS][IPT_TEXT];
    char rtype[IPT_TEXT];
};
}  // namespace

struct DecompTypeCache {
    const Analysis* an;
    IptFunc* f;
    u32 count;
    DcInlineBody** inl;                 // callees prepared for inlining (inline.cpp), per function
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

void decomp_types_free(DecompTypeCache* c) {
    if (!c) return;
    decomp_inline_free_all(c->inl, c->count);
    free(c->inl);
    free(c->f);
    free(c);
}

DcInlineBody** decomp_types_inline_slots(DecompTypeCache* c) { return c ? c->inl : nullptr; }

static void set_text(char* dst, const char* s) {
    if (!s || !s[0] || strlen(s) >= IPT_TEXT || dst[0]) return;     // first non-empty answer stays
    memcpy(dst, s, strlen(s) + 1);
}

// Decompiles `func` with a nested decompiler; its emitter records the types into the cache.
static void infer(Decompiler* d, u32 func) {
    DecompTypeCache* c = d->opt.types;
    if (!c || func >= c->count || c->f[func].state || d->nest >= IPT_MAX_NEST) return;
    if (d->an->funcs[func].insn_count > IPT_MAX_INSNS) return;
    c->f[func].state = 1;
    Decompiler* nd = (Decompiler*)calloc(1, sizeof(Decompiler));
    if (nd && decomp_init(nd, d->an, &d->opt)) {
        nd->nest = d->nest + 1;
        decomp_borrow_summaries(nd, d);
        DecompOut out = {};
        decomp_function(nd, func, 0, &out);
        decomp_out_free(&out);
        decomp_free(nd);
    }
    free(nd);
    c->f[func].state = 2;
}

// A few direct callers: the argument types they pass.
static void infer_callers(Decompiler* d, u32 func) {
    DecompTypeCache* c = d->opt.types;
    if (!c || func >= c->count || c->f[func].callers_done || d->nest >= IPT_MAX_NEST) return;
    c->f[func].callers_done = 1;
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
    if (c && func < c->count && !c->f[func].state) c->f[func].state = 1;     // no nested decompile of itself
}

const char* decomp_inferred_param(Decompiler* d, u32 func, u32 k) {
    DecompTypeCache* c = d->opt.types;
    if (!c || func >= c->count || k >= IPT_PARAMS) return "";
    infer(d, func);
    if (c->f[func].ptype[k][0]) return c->f[func].ptype[k];
    infer_callers(d, func);
    return c->f[func].arg_from_callers[k];
}

const char* decomp_inferred_ret(Decompiler* d, u32 func) {
    DecompTypeCache* c = d->opt.types;
    if (!c || func >= c->count) return "";
    infer(d, func);
    return c->f[func].rtype;
}

void decomp_types_record(Decompiler* d, u32 func, u32 nparams, const char* const* ptypes, const char* rtype) {
    DecompTypeCache* c = d->opt.types;
    if (!c || func >= c->count) return;
    IptFunc& e = c->f[func];
    for (u32 k = 0; k < nparams && k < IPT_PARAMS; ++k) set_text(e.ptype[k], ptypes[k]);
    set_text(e.rtype, rtype);
    e.state = 2;
}

void decomp_types_record_arg(Decompiler* d, u32 callee, u32 k, const char* type) {
    DecompTypeCache* c = d->opt.types;
    if (!c || callee >= c->count || k >= IPT_PARAMS) return;
    set_text(c->f[callee].arg_from_callers[k], type);
}
