// Function inlining, the callee side (DESIGN.md §6.6 "Inlining"): a callee is decompiled once per generation (without
// inlining of its own) and its C is classified: a single `return E;`, a single call statement, or single-exit
// statements ending in one `return`. emit.cpp substitutes the arguments into that text at a call site. Never inlinable:
// recursive, varargs, EH-bearing callees, bodies with gotos / labels / several returns / struct proposals.
#include "decomp/trace.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {
constexpr u32 INL_MAX_INSNS = 400;          // never prepared above this (manual inlining's limit too)
}  // namespace

void decomp_inline_free_all(DcInlineBody** slots, u32 count) {
    if (!slots) return;
    for (u32 i = 0; i < count; ++i) {
        if (!slots[i]) continue;
        decomp_out_free(&slots[i]->out);
        free(slots[i]);
        slots[i] = nullptr;
    }
}

static const char* text(const DecompOut* o, const DcTok& t) { return o->pool.data + t.text; }

static bool is(const DecompOut* o, const DcTok& t, const char* s) { return !strcmp(text(o, t), s); }

// First / one-past-last meaningful token of a line (indentation and the newline left out).
static void line_span(const DecompOut* o, u32 line, u32* a, u32* b, u32* depth) {
    const DecompLine& ln = o->lines.data[line];
    u32 i = ln.first_tok, e = ln.first_tok + ln.tok_count;
    *depth = 0;
    while (i < e && o->toks.data[i].kind == DTK_SPACE) { ++i; ++*depth; }
    while (e > i && (o->toks.data[e - 1].kind == DTK_NEWLINE || o->toks.data[e - 1].kind == DTK_SPACE)) --e;
    *a = i;
    *b = e;
}

// Parameter types from the header line: the tokens before each parameter's name.
static void param_types(DcInlineBody* b, u32 header) {
    const DecompOut* o = &b->out;
    u32 a, e, depth;
    line_span(o, header, &a, &e, &depth);
    u32 open = e;
    for (u32 i = a; i < e && open == e; ++i)
        if (o->toks.data[i].kind == DTK_PUNCT && is(o, o->toks.data[i], "(")) open = i;
    u32 from = open + 1;
    for (u32 i = open + 1; i < e; ++i) {
        const DcTok& t = o->toks.data[i];
        if (t.kind == DTK_PUNCT && is(o, t, ",")) { from = i + 1; continue; }
        if (t.kind != DTK_PARAM || t.ref >= 16) continue;
        char* out = b->ptype[t.ref];
        u32 n = 0;
        for (u32 k = from; k < i; ++k) {
            const char* s = text(o, o->toks.data[k]);
            const u32 len = (u32)strlen(s);
            if (n + len + 1 >= sizeof(b->ptype[0])) { n = 0; break; }
            memcpy(out + n, s, len);
            n += len;
        }
        while (n && out[n - 1] == ' ') --n;
        u32 s0 = 0;
        while (s0 < n && out[s0] == ' ') ++s0;
        memmove(out, out + s0, n - s0);
        out[n - s0] = 0;
    }
}

// Classifies the callee's C. Leaves shape IB_NONE when it cannot be inlined.
static void classify(Decompiler* d, u32 func, DcInlineBody* b) {
    const DecompOut* o = &b->out;
    const Rva start = d->an->funcs[func].start;
    if (o->structs.count || an_eh_of(d->an, start)) return;
    if (const DecompProto* p = decomp_proto_ref(d, start); p && p->variadic) return;
    const FuncSummary* s = decomp_summary(d, func);
    if (s && s->variadic) return;
    // the body: between the first line that is only "{" and the last line that is only "}"
    u32 open = NONE, close = NONE;
    for (u32 i = 0; i < o->lines.count; ++i) {
        u32 a, e, depth;
        line_span(o, i, &a, &e, &depth);
        if (e == a + 1 && is(o, o->toks.data[a], "{") && open == NONE) open = i;
        if (e == a + 1 && is(o, o->toks.data[a], "}") && depth == 0) close = i;
    }
    if (open == NONE || close == NONE || close <= open || !open) return;
    param_types(b, open - 1);
    b->nparams = (u8)(o->nparams < 16 ? o->nparams : 16);
    if (o->nparams > 16) return;
    b->body_lo = open + 1;
    b->body_hi = close;
    u32 returns = 0, last_ret = NONE, lines = 0;
    for (u32 i = b->body_lo; i < b->body_hi; ++i) {
        u32 a, e, depth;
        line_span(o, i, &a, &e, &depth);
        if (a == e) continue;
        ++lines;
        for (u32 k = a; k < e; ++k) {
            const DcTok& t = o->toks.data[k];
            if (t.kind == DTK_LABEL && k + 1 < e && is(o, o->toks.data[k + 1], ":")) return;     // a label
            if (t.kind == DTK_KEYWORD && (is(o, t, "goto") || is(o, t, "try") || is(o, t, "__try"))) return;
            if (t.kind == DTK_KEYWORD && is(o, t, "return")) { ++returns; last_ret = i; }
            if (t.kind == DTK_FUNC && t.ref == start) return;                                // recursive
            if (t.kind == DTK_FUNC && k + 1 < e && is(o, o->toks.data[k + 1], "(")) b->has_calls = 1;
            if (t.kind == DTK_PARAM && t.ref < 16) {
                ++b->param_uses[t.ref];
                // an lvalue: assigned (x = / x += / x++), incremented first (++x) or its address taken (&x)
                u32 n = k + 1;
                while (n < e && o->toks.data[n].kind == DTK_SPACE) ++n;
                const char* nx = n < e && o->toks.data[n].kind == DTK_PUNCT ? text(o, o->toks.data[n]) : "";
                const char* pv = k > a && o->toks.data[k - 1].kind == DTK_PUNCT ? text(o, o->toks.data[k - 1]) : "";
                const u32 nl = (u32)strlen(nx);
                const bool assign = (nl && nx[nl - 1] == '=' && strcmp(nx, "==") && strcmp(nx, "!=") && strcmp(nx, "<=") && strcmp(nx, ">=")) ||
                                    !strcmp(nx, "++") || !strcmp(nx, "--");
                if (assign || !strcmp(pv, "++") || !strcmp(pv, "--") || !strcmp(pv, "&")) b->param_written[t.ref] = 1;
            }
            if (t.kind == DTK_COMMENT && strstr(text(o, t), "does not return")) return;
        }
    }
    b->lines = lines;
    if (returns > 1) return;
    // the last body line is the return (or there is none: falls off the end)
    u32 last = NONE;
    for (u32 i = b->body_lo; i < b->body_hi; ++i) {
        u32 a, e, depth;
        line_span(o, i, &a, &e, &depth);
        if (a != e) last = i;
    }
    if (returns == 1 && last != last_ret) return;
    b->ret_line = NONE;
    b->ret_t0 = b->ret_t1 = 0;
    if (last_ret != NONE) {
        u32 a, e, depth;
        line_span(o, last_ret, &a, &e, &depth);
        if (depth != 1 || !is(o, o->toks.data[a], "return") || !is(o, o->toks.data[e - 1], ";")) return;
        b->ret_line = last_ret;
        b->ret_t0 = a + 1;
        while (b->ret_t0 < e - 1 && o->toks.data[b->ret_t0].kind == DTK_SPACE) ++b->ret_t0;
        b->ret_t1 = e - 1;
    }
    // one line `return E;` / one call statement (and `return;`)
    u32 first = NONE;
    for (u32 i = b->body_lo; i < b->body_hi && first == NONE; ++i) {
        u32 a, e, depth;
        line_span(o, i, &a, &e, &depth);
        if (a != e) first = i;
    }
    auto single_call = [&](u32 a, u32 e) {         // name ( ... ) spanning the range
        if (e <= a + 2 || o->toks.data[a].kind != DTK_FUNC || !is(o, o->toks.data[a + 1], "(") || !is(o, o->toks.data[e - 1], ")")) return false;
        int depth = 0;
        for (u32 k = a + 1; k < e; ++k) {
            const char* s = text(o, o->toks.data[k]);
            if (o->toks.data[k].kind != DTK_PUNCT) continue;
            for (const char* c = s; *c; ++c) depth += *c == '(' ? 1 : *c == ')' ? -1 : 0;
            if (!depth && k + 1 < e) return false;
        }
        return true;
    };
    if (lines == 1 && b->ret_line != NONE && b->ret_t1 > b->ret_t0) {
        b->shape = IB_EXPR;
        b->expr_t0 = b->ret_t0;
        b->expr_t1 = b->ret_t1;
        b->forward = single_call(b->expr_t0, b->expr_t1);
    } else if (first != NONE && (lines == 1 || (lines == 2 && b->ret_line != NONE && b->ret_t1 == b->ret_t0)) && first != b->ret_line) {
        u32 a, e, depth;
        line_span(o, first, &a, &e, &depth);
        if (depth == 1 && e > a + 1 && is(o, o->toks.data[e - 1], ";") && single_call(a, e - 1)) {
            b->shape = IB_CALL;
            b->expr_t0 = a;
            b->expr_t1 = e - 1;
            b->forward = 1;
        }
    }
    if (b->shape == IB_NONE) b->shape = IB_STMTS;
    // callee locals in a one-line form would need declarations: not that shape
    if (b->shape == IB_EXPR || b->shape == IB_CALL)
        for (u32 k = b->expr_t0; k < b->expr_t1; ++k)
            if (o->toks.data[k].kind == DTK_VAR && o->toks.data[k].ref != NONE) b->shape = IB_STMTS;
}

const DcInlineBody* decomp_inline_body(Decompiler* d, u32 func) {
    const Analysis* a = d->an;
    if (func >= a->func_count || a->funcs[func].insn_count > INL_MAX_INSNS) return nullptr;
    DecompTypeCache* types = d->opt.types;
    if (!types && !d->inl && !(d->inl = (DcInlineBody**)calloc(a->func_count ? a->func_count : 1, sizeof(DcInlineBody*))))
        return nullptr;
    const u32 key = decomp_options_key(&d->opt);
    if (types) {
        if (const DcInlineBody* b = dc_types_body(types, func, key)) {
            if (d->tr) dc_trace_body(d, func, b, false);
            return b;
        }
    } else if (DcInlineBody* b = d->inl[func]) {
        if (b->key == key) return b;
        decomp_out_free(&b->out);
        free(b);
        d->inl[func] = nullptr;
    }
    DcInlineBody* b = (DcInlineBody*)calloc(1, sizeof(DcInlineBody));
    Decompiler* nd = (Decompiler*)calloc(1, sizeof(Decompiler));
    if (!b || !nd) { free(b); free(nd); return nullptr; }
    b->key = key;
    b->insns = a->funcs[func].insn_count;
    b->ret_line = NONE;
    DecompOptions opt = d->opt;
    opt.inline_mode = DINL_NONE;            // a callee's own calls stay calls
    opt.inline_choice = nullptr;
    if (decomp_init_nested(nd, d, &opt)) {
        nd->no_structs = true;
        nd->tr_kind = DRK_BODY;
        if (decomp_function(nd, func, 0, &b->out)) {
            DcTrace* t = d->tr;             // the classification is made again where a trace is replayed
            d->tr = nullptr;
            classify(d, func, b);
            d->tr = t;
        }
    }
    decomp_free(nd);
    free(nd);
    bool kept = true;
    if (types) kept = dc_types_body_put(types, func, &b);
    else d->inl[func] = b;
    if (d->tr) dc_trace_body(d, func, b, !kept);
    return b;
}
