// CTree pass recovering high-level C# idioms from compiler-lowered CIL try/finally patterns:
//   - lock (obj) { BODY }
//       Roslyn / C# 4+: [obj_tmp = expr;] [lockTaken = false;] try { __monitor_enter(obj, &lockTaken); BODY }
//                       finally { if (lockTaken) __monitor_exit(obj); }
//       Pre-try 2-arg:  [lockTaken = false;] __monitor_enter(obj, &lockTaken); try { BODY }
//                       finally { if (lockTaken) __monitor_exit(obj); }
//       Legacy 1-arg:   __monitor_enter(obj); try { BODY } finally { __monitor_exit(obj); }
//   - foreach (T x in col) { BODY }
//       e = col.GetEnumerator(); try { while (e.MoveNext()) { x = e.Current; BODY } }
//       finally { [if (e != null)] e.Dispose(); }   (plus non-generic `d = e as IDisposable; if (d != null) d.Dispose();`)
//   - using (T x = expr) { BODY }
//       x = expr; try { BODY } finally { [if (x != null)] x.Dispose(); }
//
// Rewritten nodes stay CS_TRY with no CS_HANDLER sibling and e[0] holding the formatted header (`lock (...)`,
// `foreach (...)`, `using (...)`), which ctree.cpp prints verbatim as `<header> { BODY }`.
#include "decomp/cil_idioms.h"
#include <string.h>

namespace {

constexpr u32 IDIOM_MAX_DEPTH = 256;

struct TokSlice {
    u32 t0, t1;
};

inline bool slice_empty(TokSlice s) { return s.t0 >= s.t1; }

inline const char* tok_str(const CTree* t, u32 i) {
    return t->pool->data + t->toks.data[i].text;
}

inline TokSlice run_slice(const CTree* t, u32 run) {
    if (run == NONE || run >= t->runs.count) return { 0, 0 };
    const CRun& r = t->runs.data[run];
    return { r.t0, r.t1 };
}

TokSlice trim_slice(const CTree* t, TokSlice s) {
    while (s.t0 < s.t1 && t->toks.data[s.t0].kind == DTK_SPACE) ++s.t0;
    while (s.t1 > s.t0 && t->toks.data[s.t1 - 1].kind == DTK_SPACE) --s.t1;
    return s;
}

// Finds the matching ')' for '(' at `open_idx` inside `[open_idx, t1)`, or NONE.
u32 match_close_paren(const CTree* t, u32 open_idx, u32 t1) {
    int depth = 0;
    for (u32 i = open_idx; i < t1; ++i) {
        if (t->toks.data[i].kind != DTK_PUNCT) continue;
        const char* s = tok_str(t, i);
        for (const char* c = s; *c; ++c) {
            if (*c == '(') ++depth;
            else if (*c == ')') {
                --depth;
                if (depth == 0) return i;
                if (depth < 0) return NONE;
            }
        }
    }
    return NONE;
}

TokSlice strip_parens(const CTree* t, TokSlice s) {
    s = trim_slice(t, s);
    for (u32 guard = 0; guard < 8 && s.t1 - s.t0 >= 2; ++guard) {
        const DcTok& first = t->toks.data[s.t0];
        const DcTok& last = t->toks.data[s.t1 - 1];
        if (first.kind != DTK_PUNCT || strcmp(tok_str(t, s.t0), "(")) break;
        if (last.kind != DTK_PUNCT || strcmp(tok_str(t, s.t1 - 1), ")")) break;
        if (match_close_paren(t, s.t0, s.t1) != s.t1 - 1) break;
        s = trim_slice(t, { s.t0 + 1, s.t1 - 1 });
    }
    return s;
}

bool slice_eq_kw(const CTree* t, TokSlice s, const char* kw) {
    s = trim_slice(t, s);
    return s.t1 == s.t0 + 1 && t->toks.data[s.t0].kind == DTK_KEYWORD && !strcmp(tok_str(t, s.t0), kw);
}

bool slice_eq_text(const CTree* t, TokSlice s, const char* txt) {
    s = trim_slice(t, s);
    return s.t1 == s.t0 + 1 && !strcmp(tok_str(t, s.t0), txt);
}

bool slices_equal(const CTree* t, TokSlice a, TokSlice b) {
    a = trim_slice(t, a);
    b = trim_slice(t, b);
    const u32 n = a.t1 - a.t0;
    if (n != b.t1 - b.t0) return false;
    for (u32 i = 0; i < n; ++i) {
        const DcTok& p = t->toks.data[a.t0 + i];
        const DcTok& q = t->toks.data[b.t0 + i];
        if (p.kind != q.kind) return false;
        if (p.text != q.text && strcmp(t->pool->data + p.text, t->pool->data + q.text)) return false;
        if ((p.kind == DTK_VAR || p.kind == DTK_PARAM) && p.ref != q.ref) return false;
    }
    return true;
}

bool slice_has_var(const CTree* t, TokSlice s, u32 var) {
    for (u32 i = s.t0; i < s.t1; ++i) {
        const DcTok& k = t->toks.data[i];
        if ((k.kind == DTK_VAR || k.kind == DTK_PARAM) && k.ref == var) return true;
    }
    return false;
}

// Matches a single DTK_VAR token (with valid var id).
bool slice_single_var(const CTree* t, TokSlice s, u32* var) {
    s = strip_parens(t, s);
    if (s.t1 != s.t0 + 1) return false;
    const DcTok& k = t->toks.data[s.t0];
    if (k.kind != DTK_VAR || k.ref >= t->vars.count) return false;
    *var = k.ref;
    return true;
}

// Strips a single leading C-style cast `(TypeName)expr` if present; returns inner slice.
TokSlice strip_leading_cast(const CTree* t, TokSlice s, bool* stripped = nullptr) {
    if (stripped) *stripped = false;
    s = strip_parens(t, s);
    if (s.t1 - s.t0 < 4) return s;
    if (t->toks.data[s.t0].kind != DTK_PUNCT || strcmp(tok_str(t, s.t0), "(")) return s;
    const u32 close = match_close_paren(t, s.t0, s.t1);
    if (close == NONE || close + 1 >= s.t1) return s;
    // Require a DTK_TYPE inside the cast parens so `(a + b) * c` isn't mistaken for a cast.
    bool has_type = false;
    for (u32 i = s.t0 + 1; i < close; ++i)
        if (t->toks.data[i].kind == DTK_TYPE) { has_type = true; break; }
    if (!has_type) return s;
    if (stripped) *stripped = true;
    return trim_slice(t, { close + 1, s.t1 });
}

// Matches `var`, `&var`, `(&var)`, or `((T)var)` / `(T)var` (e.g. `((IDisposable)x)` or `(&e)`).
bool slice_is_var_recv(const CTree* t, TokSlice s, u32* var) {
    s = strip_parens(t, s);
    bool did_cast = false;
    TokSlice inner = strip_leading_cast(t, s, &did_cast);
    if (did_cast) s = strip_parens(t, inner);
    if (s.t1 - s.t0 == 2 && t->toks.data[s.t0].kind == DTK_PUNCT && !strcmp(tok_str(t, s.t0), "&"))
        s = { s.t0 + 1, s.t1 };
    return slice_single_var(t, s, var);
}

// Matches `&var` (or `var`) as the 2nd argument of `__monitor_enter(obj, &lockTaken)`.
bool slice_is_addr_of_var(const CTree* t, TokSlice s, u32* var) {
    s = strip_parens(t, s);
    if (s.t1 - s.t0 == 2 && t->toks.data[s.t0].kind == DTK_PUNCT && !strcmp(tok_str(t, s.t0), "&"))
        s = { s.t0 + 1, s.t1 };
    return slice_single_var(t, s, var);
}

bool slice_is_zero_or_false(const CTree* t, TokSlice s) {
    s = strip_parens(t, s);
    if (s.t1 != s.t0 + 1) return false;
    const char* txt = tok_str(t, s.t0);
    return !strcmp(txt, "false") || !strcmp(txt, "0");
}

bool slice_is_zero_false_null(const CTree* t, TokSlice s) {
    s = strip_parens(t, s);
    if (s.t1 != s.t0 + 1) return false;
    const char* txt = tok_str(t, s.t0);
    return !strcmp(txt, "false") || !strcmp(txt, "0") || !strcmp(txt, "null") || !strcmp(txt, "NULL");
}

// Finds a top-level binary operator token matching `op` inside `s`, or NONE.
u32 find_top_binop(const CTree* t, TokSlice s, const char* op) {
    int depth = 0;
    for (u32 i = s.t0; i < s.t1; ++i) {
        const DcTok& k = t->toks.data[i];
        if (k.kind == DTK_PUNCT) {
            const char* str = tok_str(t, i);
            if (!depth && !strcmp(str, op)) return i;
            for (const char* c = str; *c; ++c) {
                if (*c == '(' || *c == '[') ++depth;
                else if (*c == ')' || *c == ']') --depth;
            }
        } else if (!depth && k.kind == DTK_KEYWORD && !strcmp(tok_str(t, i), op)) {
            return i;
        }
    }
    return NONE;
}

// Matches `var`, `var != 0`, `var != false`, `var != null` (or reversed).
bool slice_is_truthy_var(const CTree* t, TokSlice s, u32* var) {
    s = strip_parens(t, s);
    if (slice_single_var(t, s, var)) return true;
    const u32 ne = find_top_binop(t, s, "!=");
    if (ne == NONE) return false;
    const TokSlice lhs = { s.t0, ne }, rhs = { ne + 1, s.t1 };
    if (slice_single_var(t, lhs, var) && slice_is_zero_false_null(t, rhs)) return true;
    if (slice_single_var(t, rhs, var) && slice_is_zero_false_null(t, lhs)) return true;
    return false;
}

// Matches `fn(arg0[, arg1])` with 1 or 2 arguments.
bool slice_is_func_call(const CTree* t, TokSlice s, const char* fn, TokSlice* args, u32* nargs, u32 max_args) {
    s = strip_parens(t, s);
    if (s.t1 - s.t0 < 3) return false;
    if (t->toks.data[s.t0].kind != DTK_FUNC || strcmp(tok_str(t, s.t0), fn)) return false;
    if (t->toks.data[s.t0 + 1].kind != DTK_PUNCT || strcmp(tok_str(t, s.t0 + 1), "(")) return false;
    if (match_close_paren(t, s.t0 + 1, s.t1) != s.t1 - 1) return false;
    const TokSlice inside = trim_slice(t, { s.t0 + 2, s.t1 - 1 });
    *nargs = 0;
    if (slice_empty(inside)) return true;
    int depth = 0;
    u32 cur = inside.t0;
    for (u32 i = inside.t0; i < inside.t1; ++i) {
        if (t->toks.data[i].kind == DTK_PUNCT) {
            const char* str = tok_str(t, i);
            if (!depth && !strcmp(str, ",")) {
                if (*nargs >= max_args) return false;
                args[(*nargs)++] = trim_slice(t, { cur, i });
                cur = i + 1;
                continue;
            }
            for (const char* c = str; *c; ++c) {
                if (*c == '(' || *c == '[') ++depth;
                else if (*c == ')' || *c == ']') --depth;
            }
        }
    }
    if (*nargs >= max_args) return false;
    args[(*nargs)++] = trim_slice(t, { cur, inside.t1 });
    return true;
}

// Matches `<recv>.method()` (0 arguments). Accepts separate `(` + `)` or combined `()`.
bool slice_is_method_call0(const CTree* t, TokSlice s, const char* method, TokSlice* recv) {
    s = strip_parens(t, s);
    if (s.t1 - s.t0 < 4) return false;
    u32 name_idx = NONE;
    if (s.t1 - s.t0 >= 4 &&
        t->toks.data[s.t1 - 1].kind == DTK_PUNCT && !strcmp(tok_str(t, s.t1 - 1), ")") &&
        t->toks.data[s.t1 - 2].kind == DTK_PUNCT && !strcmp(tok_str(t, s.t1 - 2), "(")) {
        name_idx = s.t1 - 3;
    } else if (t->toks.data[s.t1 - 1].kind == DTK_PUNCT && !strcmp(tok_str(t, s.t1 - 1), "()")) {
        name_idx = s.t1 - 2;
    } else {
        return false;
    }
    if (name_idx < s.t0 + 2) return false;
    if (t->toks.data[name_idx].kind != DTK_FUNC || strcmp(tok_str(t, name_idx), method)) return false;
    if (t->toks.data[name_idx - 1].kind != DTK_PUNCT || strcmp(tok_str(t, name_idx - 1), ".")) return false;
    *recv = trim_slice(t, { s.t0, name_idx - 1 });
    return !slice_empty(*recv);
}

// Matches `<recv>.Prop`, `<recv>.get_Prop()`, or `(T)<recv>.Prop` / `(T)<recv>.get_Prop()`.
bool slice_is_current_read(const CTree* t, TokSlice s, u32 e_var) {
    s = strip_parens(t, s);
    bool did_cast = false;
    TokSlice inner = strip_leading_cast(t, s, &did_cast);
    if (did_cast) s = strip_parens(t, inner);
    TokSlice recv = {};
    if (slice_is_method_call0(t, s, "get_Current", &recv)) {
        u32 rv = NONE;
        return slice_is_var_recv(t, recv, &rv) && rv == e_var;
    }
    // Property form: `<recv>.Current`
    if (s.t1 - s.t0 < 3) return false;
    if (t->toks.data[s.t1 - 1].kind != DTK_FUNC || strcmp(tok_str(t, s.t1 - 1), "Current")) return false;
    if (t->toks.data[s.t1 - 2].kind != DTK_PUNCT || strcmp(tok_str(t, s.t1 - 2), ".")) return false;
    recv = trim_slice(t, { s.t0, s.t1 - 2 });
    u32 rv = NONE;
    return slice_is_var_recv(t, recv, &rv) && rv == e_var;
}

// Matches `var = rhs;` (handles both CSF_SET SSA variables and P_STORE assignments to escaped stack locals).
bool match_assign_var(const CTree* t, u32 node, u32* var, TokSlice* rhs) {
    if (node == NONE) return false;
    const CNode& c = t->nodes.data[node];
    if (c.kind != CS_STMT || c.e[0] == NONE || c.e[1] == NONE || c.e[2] == NONE) return false;
    if (!slice_eq_text(t, run_slice(t, c.e[1]), "=")) return false;
    if (!slice_single_var(t, run_slice(t, c.e[0]), var)) return false;
    *rhs = trim_slice(t, run_slice(t, c.e[2]));
    return !slice_empty(*rhs);
}

bool match_expr_stmt(const CTree* t, u32 node, TokSlice* expr) {
    if (node == NONE) return false;
    const CNode& c = t->nodes.data[node];
    if (c.kind != CS_STMT || c.e[0] != NONE || c.e[1] != NONE || c.e[2] == NONE) return false;
    *expr = trim_slice(t, run_slice(t, c.e[2]));
    return !slice_empty(*expr);
}

// True if `var` occurs in any live node of `node`'s subtree, excluding subtrees rooted at skip1/skip2/skip3.
bool subtree_has_var(const CTree* t, u32 node, u32 var, u32 skip1, u32 skip2, u32 skip3, u32 depth = 0) {
    if (node == NONE || depth > IDIOM_MAX_DEPTH) return false;
    if (node == skip1 || node == skip2 || node == skip3) return false;
    const CNode& c = t->nodes.data[node];
    for (u32 i = 0; i < 3; ++i)
        if (ct_run_has_var(t, c.e[i], var)) return true;
    for (u32 ch = ct_first_live(t, node); ch != NONE; ch = ct_next_live(t, ch))
        if (subtree_has_var(t, ch, var, skip1, skip2, skip3, depth + 1)) return true;
    return false;
}

bool subtree_assigns_var(const CTree* t, u32 node, u32 var, u32 depth = 0) {
    if (node == NONE || depth > IDIOM_MAX_DEPTH) return false;
    const CNode& c = t->nodes.data[node];
    if (c.kind == CS_STMT) {
        if ((c.flags & (CSF_SET | CSF_STEP)) && c.var == var) return true;
        u32 av = NONE;
        TokSlice rhs = {};
        if (match_assign_var(t, node, &av, &rhs) && av == var) return true;
    }
    for (u32 ch = ct_first_live(t, node); ch != NONE; ch = ct_next_live(t, ch))
        if (subtree_assigns_var(t, ch, var, depth + 1)) return true;
    return false;
}

// Safely appends tokens from `s` into `t->toks` (index-based so realloc cannot invalidate pointers).
void append_slice_toks(CTree* t, TokSlice s) {
    if (slice_empty(s)) return;
    const u32 n = s.t1 - s.t0;
    if (!vec_reserve(&t->toks, t->toks.count + n + 1)) return;
    for (u32 i = 0; i < n; ++i) t->toks.data[t->toks.count++] = t->toks.data[s.t0 + i];
}

void append_run_toks(CTree* t, u32 run) {
    if (run == NONE || run >= t->runs.count) return;
    append_slice_toks(t, run_slice(t, run));
}

// Matches `try { ... } finally { ... }` with no other catch/finally handlers.
bool is_plain_try_finally(const CTree* t, u32 tn, u32* hn_out) {
    const CNode& n = t->nodes.data[tn];
    if (n.kind != CS_TRY || !slice_eq_kw(t, run_slice(t, n.e[0]), "try")) return false;
    const u32 hn = ct_next_live(t, tn);
    if (hn == NONE || t->nodes.data[hn].kind != CS_HANDLER) return false;
    if (!slice_eq_kw(t, run_slice(t, t->nodes.data[hn].e[0]), "finally")) return false;
    const u32 after = ct_next_live(t, hn);
    if (after != NONE && t->nodes.data[after].kind == CS_HANDLER) return false;
    *hn_out = hn;
    return true;
}

// Matches a single `x.Dispose()` statement (also `(&x).Dispose()`, `((IDisposable)x).Dispose()`).
bool is_dispose_stmt(const CTree* t, u32 stmt, u32 var) {
    TokSlice expr = {};
    TokSlice recv = {};
    if (!match_expr_stmt(t, stmt, &expr)) return false;
    if (!slice_is_method_call0(t, expr, "Dispose", &recv)) return false;
    u32 rv = NONE;
    return slice_is_var_recv(t, recv, &rv) && rv == var;
}

// Matches `if (v != null) { v.Dispose(); }` (or `if (v)` / `if (v != 0)`).
bool is_guarded_dispose_if(const CTree* t, u32 if_node, u32 var) {
    if (if_node == NONE || t->nodes.data[if_node].kind != CS_IF) return false;
    const u32 nx = ct_next_live(t, if_node);
    if (nx != NONE && t->nodes.data[nx].kind == CS_ELSE) return false;
    u32 tv = NONE;
    if (!slice_is_truthy_var(t, run_slice(t, t->nodes.data[if_node].e[0]), &tv) || tv != var) return false;
    const u32 only = ct_first_live(t, if_node);
    return only != NONE && ct_next_live(t, only) == NONE && is_dispose_stmt(t, only, var);
}

// Matches all 3 C# `finally` disposal shapes for `target_var`:
//   1. `target.Dispose();`
//   2. `if (target != null) { target.Dispose(); }`
//   3. `d = target as IDisposable; if (d != null) { d.Dispose(); }`  (returns `d` via `*disp_tmp`)
bool match_dispose_finally(const CTree* t, u32 hn, u32 target_var, u32* disp_tmp) {
    *disp_tmp = NONE;
    const u32 c0 = ct_first_live(t, hn);
    if (c0 == NONE) return false;
    const u32 c1 = ct_next_live(t, c0);
    if (c1 == NONE) return is_dispose_stmt(t, c0, target_var) || is_guarded_dispose_if(t, c0, target_var);
    if (ct_next_live(t, c1) != NONE) return false;
    // Form 3: `d = target as IDisposable; if (d != null) { d.Dispose(); }`
    u32 dvar = NONE;
    TokSlice rhs = {};
    if (!match_assign_var(t, c0, &dvar, &rhs) || dvar == target_var) return false;
    const u32 as_idx = find_top_binop(t, rhs, "as");
    if (as_idx == NONE) return false;
    u32 lhs_var = NONE;
    if (!slice_is_var_recv(t, { rhs.t0, as_idx }, &lhs_var) || lhs_var != target_var) return false;
    if (!slice_eq_text(t, { as_idx + 1, rhs.t1 }, "IDisposable")) return false;
    if (!is_guarded_dispose_if(t, c1, dvar)) return false;
    *disp_tmp = dvar;
    return true;
}

// Matches `e.MoveNext()`, `(&e).MoveNext()`, or `e.MoveNext() != 0` / `!= false`.
bool slice_is_movenext(const CTree* t, TokSlice s, u32 e_var, bool negated) {
    s = strip_parens(t, s);
    if (negated) {
        if (s.t1 - s.t0 >= 2 && t->toks.data[s.t0].kind == DTK_PUNCT && !strcmp(tok_str(t, s.t0), "!")) {
            return slice_is_movenext(t, { s.t0 + 1, s.t1 }, e_var, false);
        }
        const u32 eq = find_top_binop(t, s, "==");
        if (eq != NONE) {
            const TokSlice l = { s.t0, eq }, r = { eq + 1, s.t1 };
            if (slice_is_zero_or_false(t, r)) return slice_is_movenext(t, l, e_var, false);
            if (slice_is_zero_or_false(t, l)) return slice_is_movenext(t, r, e_var, false);
        }
        return false;
    }
    const u32 ne = find_top_binop(t, s, "!=");
    if (ne != NONE) {
        const TokSlice l = { s.t0, ne }, r = { ne + 1, s.t1 };
        if (slice_is_zero_or_false(t, r)) s = strip_parens(t, l);
        else if (slice_is_zero_or_false(t, l)) s = strip_parens(t, r);
    }
    TokSlice recv = {};
    if (!slice_is_method_call0(t, s, "MoveNext", &recv)) return false;
    u32 rv = NONE;
    return slice_is_var_recv(t, recv, &rv) && rv == e_var;
}

// ---- Idiom 1: lock (obj) { BODY } ----

bool try_rewrite_lock(CTree* t, u32 tn, u32 hn) {
    const u32 fin0 = ct_first_live(t, hn);
    if (fin0 == NONE || ct_next_live(t, fin0) != NONE) return false;

    u32 taken_var = NONE;
    TokSlice exit_obj = {};
    if (t->nodes.data[fin0].kind == CS_IF) {
        const u32 nx = ct_next_live(t, fin0);
        if (nx != NONE && t->nodes.data[nx].kind == CS_ELSE) return false;
        if (!slice_is_truthy_var(t, run_slice(t, t->nodes.data[fin0].e[0]), &taken_var)) return false;
        const u32 exit_stmt = ct_first_live(t, fin0);
        if (exit_stmt == NONE || ct_next_live(t, exit_stmt) != NONE) return false;
        TokSlice ex = {}, args[2] = {};
        u32 na = 0;
        if (!match_expr_stmt(t, exit_stmt, &ex) || !slice_is_func_call(t, ex, "__monitor_exit", args, &na, 2) || na != 1)
            return false;
        exit_obj = args[0];
    } else {
        TokSlice ex = {}, args[2] = {};
        u32 na = 0;
        if (!match_expr_stmt(t, fin0, &ex) || !slice_is_func_call(t, ex, "__monitor_exit", args, &na, 2) || na != 1)
            return false;
        exit_obj = args[0];
    }

    // Locate `__monitor_enter(obj[, &lockTaken])`: either first child of `try` (Roslyn / C# 4+) or right before `try`.
    u32 enter_node = NONE;
    bool in_try = false;
    TokSlice enter_obj = {};
    auto check_enter = [&](u32 cand) -> bool {
        TokSlice ex = {}, args[2] = {};
        u32 na = 0;
        if (!match_expr_stmt(t, cand, &ex) || !slice_is_func_call(t, ex, "__monitor_enter", args, &na, 2)) return false;
        if (na != 1 && na != 2) return false;
        if (!slices_equal(t, args[0], exit_obj)) return false;
        if (taken_var != NONE && na == 2) {
            u32 av = NONE;
            if (!slice_is_addr_of_var(t, args[1], &av) || av != taken_var) return false;
        }
        if (taken_var == NONE && na != 1) return false;
        enter_obj = args[0];
        return true;
    };

    const u32 try_first = ct_first_live(t, tn);
    const u32 prev_tn = ct_prev_live(t, tn);
    if (try_first != NONE && check_enter(try_first)) {
        enter_node = try_first;
        in_try = true;
    } else if (prev_tn != NONE && check_enter(prev_tn)) {
        enter_node = prev_tn;
        in_try = false;
    } else {
        return false;
    }

    // Optional `lockTaken = false;` immediately preceding the try (or preceding pre-try __monitor_enter).
    u32 taken_init = NONE;
    u32 cursor = in_try ? ct_prev_live(t, tn) : ct_prev_live(t, enter_node);
    if (taken_var != NONE) {
        if (t->vars.data[taken_var].flags & CVF_PARAM) return false;
        if (cursor != NONE) {
            u32 iv = NONE;
            TokSlice irhs = {};
            if (match_assign_var(t, cursor, &iv, &irhs) && iv == taken_var && slice_is_zero_or_false(t, irhs)) {
                taken_init = cursor;
                cursor = ct_prev_live(t, cursor);
            }
        }
        // If __monitor_enter had only 1 arg (e.g. legacy emission), require `lockTaken = false;` to confirm the idiom.
        {
            TokSlice ex = {}, args[2] = {};
            u32 na = 0;
            match_expr_stmt(t, enter_node, &ex);
            slice_is_func_call(t, ex, "__monitor_enter", args, &na, 2);
            if (na == 1 && taken_init == NONE) return false;
        }
        // `lockTaken` must not be used anywhere else in the function (including inside BODY).
        if (subtree_has_var(t, t->root, taken_var, taken_init, enter_node, hn)) return false;
    }

    // Optional compiler temp `obj_tmp = expr;` right before lockTaken/try: fold `expr` directly into `lock (expr)`
    // if `obj_tmp` is used ONLY in `__monitor_enter` and `__monitor_exit`.
    u32 obj_init = NONE;
    TokSlice lock_expr = enter_obj;
    u32 obj_var = NONE;
    if (cursor != NONE && slice_single_var(t, enter_obj, &obj_var) && !(t->vars.data[obj_var].flags & CVF_PARAM)) {
        u32 iv = NONE;
        TokSlice irhs = {};
        if (match_assign_var(t, cursor, &iv, &irhs) && iv == obj_var && !slice_has_var(t, irhs, obj_var) &&
            !subtree_has_var(t, t->root, obj_var, cursor, enter_node, hn)) {
            obj_init = cursor;
            lock_expr = irhs;
        }
    }

    // Rewrite `tn` header to `lock (<lock_expr>)`.
    const u32 mark = ct_mark(t);
    ct_tok(t, DTK_KEYWORD, "lock");
    ct_tok(t, DTK_SPACE, " ");
    ct_tok(t, DTK_PUNCT, "(");
    append_slice_toks(t, lock_expr);
    ct_tok(t, DTK_PUNCT, ")");
    const u32 hdr = ct_run(t, mark);
    if (hdr == NONE) return false;

    t->nodes.data[tn].e[0] = hdr;
    ct_unlink(t, enter_node);
    if (taken_init != NONE) ct_unlink(t, taken_init);
    if (obj_init != NONE) ct_unlink(t, obj_init);
    ct_unlink(t, hn);
    return true;
}

// ---- Idiom 2: foreach (T x in col) { BODY } ----

bool try_rewrite_foreach(CTree* t, u32 tn, u32 hn) {
    const u32 init = ct_prev_live(t, tn);
    u32 e_var = NONE;
    TokSlice init_rhs = {};
    if (!match_assign_var(t, init, &e_var, &init_rhs)) return false;
    if (t->vars.data[e_var].flags & CVF_PARAM) return false;
    TokSlice col_expr = {};
    if (!slice_is_method_call0(t, init_rhs, "GetEnumerator", &col_expr)) return false;

    u32 disp_tmp = NONE;
    if (!match_dispose_finally(t, hn, e_var, &disp_tmp)) return false;
    if (disp_tmp != NONE) {
        if (t->vars.data[disp_tmp].flags & CVF_PARAM) return false;
        if (subtree_has_var(t, t->root, disp_tmp, hn, NONE, NONE)) return false;
    }

    // `try` body must contain a single loop: `while (e.MoveNext())` or `for (;;) { if (!e.MoveNext()) break; ... }`.
    const u32 lp = ct_first_live(t, tn);
    if (lp == NONE || ct_next_live(t, lp) != NONE) return false;
    u32 break_if = NONE;
    u32 cur_stmt = NONE;
    const CNode& ln = t->nodes.data[lp];
    if (ln.kind == CS_WHILE) {
        if (!slice_is_movenext(t, run_slice(t, ln.e[0]), e_var, false)) return false;
        cur_stmt = ct_first_live(t, lp);
    } else if (ln.kind == CS_FOR && ln.e[0] == NONE && ln.e[1] == NONE && ln.e[2] == NONE) {
        break_if = ct_first_live(t, lp);
        if (break_if == NONE || t->nodes.data[break_if].kind != CS_IF) return false;
        const u32 nx = ct_next_live(t, break_if);
        if (nx != NONE && t->nodes.data[nx].kind == CS_ELSE) return false;
        const u32 brk = ct_first_live(t, break_if);
        if (brk == NONE || ct_next_live(t, brk) != NONE || t->nodes.data[brk].kind != CS_BREAK) return false;
        if (!slice_is_movenext(t, run_slice(t, t->nodes.data[break_if].e[0]), e_var, true)) return false;
        cur_stmt = ct_next_live(t, break_if);
    } else {
        return false;
    }

    // First body statement must be `x = e.Current;` (or `e.get_Current()` / `(T)e.Current`).
    u32 x_var = NONE;
    TokSlice cur_rhs = {};
    if (!match_assign_var(t, cur_stmt, &x_var, &cur_rhs)) return false;
    if (x_var == e_var || !slice_is_current_read(t, cur_rhs, e_var)) return false;
    const CVar& xv = t->vars.data[x_var];
    if ((xv.flags & (CVF_PARAM | CVF_FNPTR)) || xv.suffix != NONE || xv.type == NONE || xv.name == NONE) return false;

    // `e_var` must not be used anywhere outside init / loop condition / cur_stmt / finally.
    if (subtree_has_var(t, t->root, e_var, init, tn, hn)) return false;
    for (u32 ch = ct_next_live(t, cur_stmt); ch != NONE; ch = ct_next_live(t, ch))
        if (subtree_has_var(t, ch, e_var, NONE, NONE, NONE)) return false;
    // `x_var` must not escape outside the foreach loop (so `T x` declared in the foreach header is valid).
    if (subtree_has_var(t, t->root, x_var, tn, NONE, NONE)) return false;

    // Strip compiler-inserted `((IEnumerable...)col)` cast on the collection expression if present.
    {
        bool stripped = false;
        const TokSlice inner = strip_leading_cast(t, col_expr, &stripped);
        if (stripped) {
            const TokSlice s0 = strip_parens(t, col_expr);
            const u32 close = match_close_paren(t, s0.t0, s0.t1);
            bool is_ienum = false;
            for (u32 i = s0.t0 + 1; close != NONE && i < close; ++i)
                if (t->toks.data[i].kind == DTK_TYPE && !strncmp(tok_str(t, i), "IEnumerable", 11)) { is_ienum = true; break; }
            if (is_ienum && !slice_empty(inner)) col_expr = inner;
        }
    }

    // Build `foreach (<type> <x_var> in <col_expr>)`.
    const u32 mark = ct_mark(t);
    ct_tok(t, DTK_KEYWORD, "foreach");
    ct_tok(t, DTK_SPACE, " ");
    ct_tok(t, DTK_PUNCT, "(");
    append_run_toks(t, t->vars.data[x_var].type);
    ct_tok(t, DTK_SPACE, " ");
    append_run_toks(t, t->vars.data[x_var].name);
    ct_tok(t, DTK_SPACE, " ");
    ct_tok(t, DTK_KEYWORD, "in");
    ct_tok(t, DTK_SPACE, " ");
    append_slice_toks(t, col_expr);
    ct_tok(t, DTK_PUNCT, ")");
    const u32 hdr = ct_run(t, mark);
    if (hdr == NONE) return false;

    t->nodes.data[tn].e[0] = hdr;
    t->vars.data[x_var].flags |= CVF_PREDECL;
    if (break_if != NONE) ct_unlink(t, break_if);
    ct_unlink(t, cur_stmt);
    ct_unlink(t, lp);
    ct_move_children(t, lp, tn, NONE);
    ct_unlink(t, init);
    ct_unlink(t, hn);
    return true;
}

// ---- Idiom 3: using (T x = expr) { BODY } ----

bool try_rewrite_using(CTree* t, u32 tn, u32 hn) {
    const u32 init = ct_prev_live(t, tn);
    u32 x_var = NONE;
    TokSlice init_rhs = {};
    if (!match_assign_var(t, init, &x_var, &init_rhs)) return false;
    const CVar& xv = t->vars.data[x_var];
    if ((xv.flags & (CVF_PARAM | CVF_FNPTR)) || xv.suffix != NONE || xv.type == NONE || xv.name == NONE) return false;
    if (slice_has_var(t, init_rhs, x_var)) return false;

    u32 disp_tmp = NONE;
    if (!match_dispose_finally(t, hn, x_var, &disp_tmp)) return false;
    if (disp_tmp != NONE) {
        if (t->vars.data[disp_tmp].flags & CVF_PARAM) return false;
        if (subtree_has_var(t, t->root, disp_tmp, hn, NONE, NONE)) return false;
    }

    // `x_var` must stay scoped to the using block and must not be reassigned inside BODY.
    if (subtree_has_var(t, t->root, x_var, init, tn, hn)) return false;
    if (subtree_assigns_var(t, tn, x_var)) return false;

    // Build `using (<type> <x_var> = <init_rhs>)`.
    const u32 mark = ct_mark(t);
    ct_tok(t, DTK_KEYWORD, "using");
    ct_tok(t, DTK_SPACE, " ");
    ct_tok(t, DTK_PUNCT, "(");
    append_run_toks(t, t->vars.data[x_var].type);
    ct_tok(t, DTK_SPACE, " ");
    append_run_toks(t, t->vars.data[x_var].name);
    ct_tok(t, DTK_SPACE, " ");
    ct_tok(t, DTK_PUNCT, "=");
    ct_tok(t, DTK_SPACE, " ");
    append_slice_toks(t, init_rhs);
    ct_tok(t, DTK_PUNCT, ")");
    const u32 hdr = ct_run(t, mark);
    if (hdr == NONE) return false;

    t->nodes.data[tn].e[0] = hdr;
    t->vars.data[x_var].flags |= CVF_PREDECL;
    ct_unlink(t, init);
    ct_unlink(t, hn);
    return true;
}

bool rewrite_block(CTree* t, u32 parent, u32 depth = 0) {
    if (parent == NONE || depth > IDIOM_MAX_DEPTH) return false;
    bool changed = false;
    for (u32 n = ct_first_live(t, parent); n != NONE;) {
        changed |= rewrite_block(t, n, depth + 1);
        u32 hn = NONE;
        if (is_plain_try_finally(t, n, &hn)) {
            if (try_rewrite_lock(t, n, hn) || try_rewrite_foreach(t, n, hn) || try_rewrite_using(t, n, hn)) {
                changed = true;
                n = ct_next_live(t, n);                 // `hn` was unlinked; advance past the rewritten node
                continue;
            }
        }
        n = ct_next_live(t, n);
    }
    return changed;
}

}  // namespace

bool cpass_cil_idioms(CTree* t, u32 parent) {
    if (!t || t->il) return false;
    if (parent == NONE) parent = t->body;
    if (parent == NONE) return false;
    return rewrite_block(t, parent, 0);
}
