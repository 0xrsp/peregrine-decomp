// Java / Dalvik CTree idiom passes (java_idioms.h).
// All transformations operate cleanly on existing CTree node kinds (CS_TRY / CS_HANDLER / CS_SWITCH / CS_CASE /
// CS_STMT / ...) without requiring any changes to ctree.h or ctree.cpp.
#include "decomp/java_idioms.h"
#include "analysis/program.h"
#include "fmt/java/jvm_module.h"
#include "fmt/vm/dex.h"
#include "fmt/vm/module.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

constexpr u32 JI_MAX_DEPTH = 64;

inline CNode& JN(CTree* t, u32 n) { return t->nodes.data[n]; }
inline const CNode& JN(const CTree* t, u32 n) { return t->nodes.data[n]; }
inline const char* jtok_str(const CTree* t, const DcTok& k) { return t->pool->data + k.text; }

bool jtok_is(const CTree* t, const DcTok& k, u8 kind, const char* s) {
    return k.kind == kind && !strcmp(jtok_str(t, k), s);
}

bool jtok_text_eq(const CTree* t, const DcTok& a, const DcTok& b) {
    if (a.kind != b.kind) return false;
    if (a.text != b.text && strcmp(jtok_str(t, a), jtok_str(t, b))) return false;
    if ((a.kind == DTK_VAR || a.kind == DTK_PARAM) && a.ref != b.ref) return false;
    return true;
}

bool slice_equal(const CTree* t, u32 a0, u32 a1, u32 b0, u32 b1) {
    if (a1 - a0 != b1 - b0) return false;
    for (u32 i = 0; i < a1 - a0; ++i)
        if (!jtok_text_eq(t, t->toks.data[a0 + i], t->toks.data[b0 + i])) return false;
    return true;
}

void trim_spaces(const CTree* t, u32* a, u32* b) {
    while (*a < *b && t->toks.data[*a].kind == DTK_SPACE) ++*a;
    while (*b > *a && t->toks.data[*b - 1].kind == DTK_SPACE) --*b;
}

void append_slice(CTree* t, u32 t0, u32 t1) {
    if (t1 <= t0) return;
    const u32 n = t1 - t0;
    if (!vec_reserve(&t->toks, t->toks.count + n + 1)) return;
    memcpy(t->toks.data + t->toks.count, t->toks.data + t0, (size_t)n * sizeof(DcTok));
    t->toks.count += n;
}

// Finds the matching ')' for '(' at open_idx within [open_idx, end). Returns end if unmatched.
u32 find_close_paren(const CTree* t, u32 open_idx, u32 end) {
    int depth = 0;
    for (u32 i = open_idx; i < end; ++i) {
        const DcTok& k = t->toks.data[i];
        if (k.kind != DTK_PUNCT) continue;
        const char* s = jtok_str(t, k);
        for (const char* p = s; *p; ++p) {
            if (*p == '(') ++depth;
            else if (*p == ')') {
                --depth;
                if (depth == 0) return i;
            }
        }
    }
    return end;
}

// Finds the matching ']' for '[' at open_idx within [open_idx, end). Returns end if unmatched.
u32 find_close_bracket(const CTree* t, u32 open_idx, u32 end) {
    int depth = 0;
    for (u32 i = open_idx; i < end; ++i) {
        const DcTok& k = t->toks.data[i];
        if (k.kind != DTK_PUNCT) continue;
        const char* s = jtok_str(t, k);
        for (const char* p = s; *p; ++p) {
            if (*p == '[') ++depth;
            else if (*p == ']') {
                --depth;
                if (depth == 0) return i;
            }
        }
    }
    return end;
}

struct TokSlice { u32 t0, t1; };

// Splits arguments inside (...) [t0, t1) at depth-0 commas. Returns argument count (capped at cap).
u32 split_args(const CTree* t, u32 t0, u32 t1, TokSlice* out, u32 cap) {
    trim_spaces(t, &t0, &t1);
    if (t0 >= t1) return 0;
    u32 n = 0;
    u32 cur = t0;
    int depth = 0;
    for (u32 i = t0; i < t1; ++i) {
        const DcTok& k = t->toks.data[i];
        if (k.kind == DTK_PUNCT) {
            const char* s = jtok_str(t, k);
            if (depth == 0 && !strcmp(s, ",")) {
                u32 a = cur, b = i;
                trim_spaces(t, &a, &b);
                if (n < cap) out[n] = TokSlice{ a, b };
                ++n;
                cur = i + 1;
                continue;
            }
            for (const char* p = s; *p; ++p) {
                if (*p == '(' || *p == '[' || *p == '{') ++depth;
                else if (*p == ')' || *p == ']' || *p == '}') --depth;
            }
        }
    }
    u32 a = cur, b = t1;
    trim_spaces(t, &a, &b);
    if (n < cap) out[n] = TokSlice{ a, b };
    return n + 1;
}

bool parse_int_tok(const CTree* t, const DcTok& k, i64* out) {
    if (k.kind != DTK_NUMBER) return false;
    const char* s = jtok_str(t, k);
    char* end = nullptr;
    const long long v = strtoll(s, &end, 0);
    if (!end || end == s) return false;
    *out = (i64)v;
    return true;
}

bool parse_int_slice(const CTree* t, u32 t0, u32 t1, i64* out) {
    trim_spaces(t, &t0, &t1);
    if (t1 - t0 == 1) return parse_int_tok(t, t->toks.data[t0], out);
    if (t1 - t0 == 2 && jtok_is(t, t->toks.data[t0], DTK_PUNCT, "-")) {
        i64 v = 0;
        if (parse_int_tok(t, t->toks.data[t0 + 1], &v)) { *out = -v; return true; }
    }
    return false;
}

bool run_is_keyword(const CTree* t, u32 run, const char* kw) {
    if (run == NONE) return false;
    const CRun& r = t->runs.data[run];
    return r.t1 - r.t0 == 1 && jtok_is(t, t->toks.data[r.t0], DTK_KEYWORD, kw);
}

// Structural equality of two CTree nodes (recursive, depth-capped).
bool nodes_equal(const CTree* t, u32 a, u32 b, u32 depth = 0) {
    if (depth > JI_MAX_DEPTH) return false;
    if (a == NONE || b == NONE) return a == b;
    const CNode& x = JN(t, a);
    const CNode& y = JN(t, b);
    if (x.kind != y.kind) return false;
    for (u32 i = 0; i < 3; ++i)
        if (!ct_runs_equal(t, x.e[i], y.e[i])) return false;
    u32 ca = ct_first_live(t, a), cb = ct_first_live(t, b);
    while (ca != NONE && cb != NONE) {
        if (!nodes_equal(t, ca, cb, depth + 1)) return false;
        ca = ct_next_live(t, ca);
        cb = ct_next_live(t, cb);
    }
    return ca == NONE && cb == NONE;
}

bool subtree_has_var(const CTree* t, u32 n, u32 var, u32 depth = 0) {
    if (depth > JI_MAX_DEPTH || n == NONE || var == NONE) return false;
    if (ct_node_has_var(t, n, var)) return true;
    for (u32 c = ct_first_live(t, n); c != NONE; c = ct_next_live(t, c))
        if (subtree_has_var(t, c, var, depth + 1)) return true;
    return false;
}

bool subtree_has_kind(const CTree* t, u32 n, u8 kind, u32 depth = 0) {
    if (depth > JI_MAX_DEPTH || n == NONE) return false;
    if (JN(t, n).kind == kind) return true;
    for (u32 c = ct_first_live(t, n); c != NONE; c = ct_next_live(t, c))
        if (subtree_has_kind(t, c, kind, depth + 1)) return true;
    return false;
}

bool subtree_has_text(const CTree* t, u32 n, u8 kind, const char* text, u32 depth = 0) {
    if (depth > JI_MAX_DEPTH || n == NONE) return false;
    const CNode& cn = JN(t, n);
    for (u32 i = 0; i < 3; ++i) {
        if (cn.e[i] == NONE) continue;
        const CRun& r = t->runs.data[cn.e[i]];
        for (u32 k = r.t0; k < r.t1; ++k)
            if (jtok_is(t, t->toks.data[k], kind, text)) return true;
    }
    for (u32 c = ct_first_live(t, n); c != NONE; c = ct_next_live(t, c))
        if (subtree_has_text(t, c, kind, text, depth + 1)) return true;
    return false;
}

u32 count_var_uses_outside(const CTree* t, u32 root, u32 skip_node, u32 var, u32 depth = 0) {
    if (depth > JI_MAX_DEPTH || root == NONE || root == skip_node || var == NONE) return 0;
    u32 cnt = 0;
    const CNode& cn = JN(t, root);
    for (u32 i = 0; i < 3; ++i) {
        if (cn.e[i] == NONE) continue;
        const CRun& r = t->runs.data[cn.e[i]];
        for (u32 k = r.t0; k < r.t1; ++k) {
            const DcTok& tk = t->toks.data[k];
            if ((tk.kind == DTK_VAR || tk.kind == DTK_PARAM) && tk.ref == var) ++cnt;
        }
    }
    for (u32 c = ct_first_live(t, root); c != NONE; c = ct_next_live(t, c))
        cnt += count_var_uses_outside(t, c, skip_node, var, depth + 1);
    return cnt;
}

bool subtree_has_goto_to(const CTree* t, u32 root, u32 skip_a, u32 skip_b, u32 target, u32 depth = 0) {
    if (depth > JI_MAX_DEPTH || root == NONE || root == skip_a || root == skip_b) return false;
    const CNode& cn = JN(t, root);
    if (cn.kind == CS_GOTO && cn.target == target) return true;
    for (u32 c = ct_first_live(t, root); c != NONE; c = ct_next_live(t, c))
        if (subtree_has_goto_to(t, c, skip_a, skip_b, target, depth + 1)) return true;
    return false;
}

// True when `sub` contains a CS_LABEL targeted by a CS_GOTO outside `skip_a` and `skip_b` (so removing or rewriting
// `sub` would leave a dangling goto).
bool subtree_has_external_label(const CTree* t, u32 sub, u32 skip_a, u32 skip_b, u32 depth = 0) {
    if (depth > JI_MAX_DEPTH || sub == NONE) return false;
    if (JN(t, sub).kind == CS_LABEL)
        if (subtree_has_goto_to(t, t->body, skip_a, skip_b, JN(t, sub).target)) return true;
    for (u32 c = ct_first_live(t, sub); c != NONE; c = ct_next_live(t, c))
        if (subtree_has_external_label(t, c, skip_a, skip_b, depth + 1)) return true;
    return false;
}

// Matches a catch-all CS_HANDLER (`catch` or `catch (Throwable ex)` / `catch (Object ex)`).
// Writes catch var id (or NONE) and var token slice (if named).
bool match_catch_all(const CTree* t, u32 h, u32* var_out, TokSlice* var_tok_out) {
    if (var_out) *var_out = NONE;
    if (var_tok_out) *var_tok_out = TokSlice{ 0, 0 };
    if (h == NONE || JN(t, h).kind != CS_HANDLER || JN(t, h).e[0] == NONE) return false;
    const CRun& r = t->runs.data[JN(t, h).e[0]];
    if (r.t0 >= r.t1 || !jtok_is(t, t->toks.data[r.t0], DTK_KEYWORD, "catch")) return false;
    if (r.t1 - r.t0 == 1) return true;                          // bare `catch`
    u32 p = r.t0 + 1;
    while (p < r.t1 && t->toks.data[p].kind == DTK_SPACE) ++p;
    if (p >= r.t1 || !jtok_is(t, t->toks.data[p], DTK_PUNCT, "(")) return false;
    const u32 close = find_close_paren(t, p, r.t1);
    if (close >= r.t1) return false;
    // Reject `catch (...) when (...)`
    for (u32 k = close + 1; k < r.t1; ++k)
        if (t->toks.data[k].kind != DTK_SPACE) return false;
    u32 a = p + 1, b = close;
    trim_spaces(t, &a, &b);
    if (a >= b || t->toks.data[a].kind != DTK_TYPE) return false;
    const char* ty = jtok_str(t, t->toks.data[a]);
    if (strcmp(ty, "Throwable") && strcmp(ty, "Object") && strcmp(ty, "java.lang.Throwable")) return false;
    ++a;
    while (a < b && t->toks.data[a].kind == DTK_SPACE) ++a;
    if (a < b) {
        const DcTok& vt = t->toks.data[a];
        if (vt.kind == DTK_VAR || vt.kind == DTK_PARAM) {
            if (var_out) *var_out = vt.ref;
            if (var_tok_out) *var_tok_out = TokSlice{ a, a + 1 };
        }
    }
    return true;
}

// Matches `throw <expr>;` (or bare `throw;`).
bool match_throw(const CTree* t, u32 n, TokSlice* ex_out) {
    if (ex_out) *ex_out = TokSlice{ 0, 0 };
    if (n == NONE || JN(t, n).kind != CS_STMT) return false;
    const CNode& cn = JN(t, n);
    if (cn.e[0] != NONE || cn.e[1] != NONE || cn.e[2] == NONE) return false;
    const CRun& r = t->runs.data[cn.e[2]];
    if (r.t0 >= r.t1 || !jtok_is(t, t->toks.data[r.t0], DTK_KEYWORD, "throw")) return false;
    u32 a = r.t0 + 1, b = r.t1;
    trim_spaces(t, &a, &b);
    if (ex_out) *ex_out = TokSlice{ a, b };
    return true;
}

// Matches `__monitor_enter(arg);` or `__monitor_exit(arg);`.
bool match_monitor(const CTree* t, u32 n, bool* is_exit, TokSlice* arg_out) {
    if (n == NONE || JN(t, n).kind != CS_STMT) return false;
    const CNode& cn = JN(t, n);
    if (cn.e[0] != NONE || cn.e[1] != NONE || cn.e[2] == NONE) return false;
    const CRun& r = t->runs.data[cn.e[2]];
    if (r.t1 - r.t0 < 4) return false;
    const DcTok& fn = t->toks.data[r.t0];
    if (fn.kind != DTK_FUNC) return false;
    const char* s = jtok_str(t, fn);
    const bool enter = !strcmp(s, "__monitor_enter");
    const bool exit = !strcmp(s, "__monitor_exit");
    if (!enter && !exit) return false;
    if (!jtok_is(t, t->toks.data[r.t0 + 1], DTK_PUNCT, "(")) return false;
    const u32 close = find_close_paren(t, r.t0 + 1, r.t1);
    if (close != r.t1 - 1) return false;
    u32 a = r.t0 + 2, b = close;
    trim_spaces(t, &a, &b);
    if (a >= b) return false;
    if (is_exit) *is_exit = exit;
    if (arg_out) *arg_out = TokSlice{ a, b };
    return true;
}

// Matches a plain variable assignment `v = rhs;` (CS_STMT with CSF_SET).
bool match_var_assign(const CTree* t, u32 n, u32* var_out, TokSlice* rhs_out) {
    if (n == NONE || JN(t, n).kind != CS_STMT) return false;
    const CNode& cn = JN(t, n);
    if (!(cn.flags & CSF_SET) || cn.var == NONE || cn.e[2] == NONE) return false;
    if (var_out) *var_out = cn.var;
    if (rhs_out) {
        const CRun& r = t->runs.data[cn.e[2]];
        *rhs_out = TokSlice{ r.t0, r.t1 };
    }
    return true;
}

// =================================================================================================
// 1. synchronized (lock) { BODY }   (A.4.2)
// =================================================================================================

bool match_sync_handler(const CTree* t, u32 h, TokSlice* lock_out) {
    u32 ex_var = NONE;
    TokSlice ex_tok = {};
    if (!match_catch_all(t, h, &ex_var, &ex_tok)) return false;

    // Collect non-label statements in handler body.
    u32 st[8];
    u32 ns = 0;
    for (u32 c = ct_first_live(t, h); c != NONE; c = ct_next_live(t, c)) {
        if (JN(t, c).kind == CS_LABEL) continue;
        if (ns >= 8) return false;
        st[ns++] = c;
    }
    if (ns < 2 || ns > 4) return false;

    // Last statement must be `throw ex;`
    TokSlice th_ex = {};
    if (!match_throw(t, st[ns - 1], &th_ex)) return false;

    // Optional `ex2 = ex;` copy before `__monitor_exit`
    u32 idx = 0;
    TokSlice active_ex = ex_tok;
    if (ns >= 3) {
        u32 lhs = NONE;
        TokSlice rhs = {};
        if (match_var_assign(t, st[0], &lhs, &rhs) && ex_tok.t1 > ex_tok.t0 && slice_equal(t, rhs.t0, rhs.t1, ex_tok.t0, ex_tok.t1)) {
            const CRun& lr = t->runs.data[JN(t, st[0]).e[0]];
            active_ex = TokSlice{ lr.t0, lr.t1 };
            idx = 1;
        }
    }
    if (active_ex.t1 > active_ex.t0 && th_ex.t1 > th_ex.t0 && !slice_equal(t, active_ex.t0, active_ex.t1, th_ex.t0, th_ex.t1))
        return false;

    // Check remaining statement(s) between idx and ns - 1: either `__monitor_exit(lock);` directly,
    // or javac's self-protecting `try { __monitor_exit(lock); } catch (Throwable e2) { ... }`
    if (idx + 1 == ns - 1) {
        bool is_exit = false;
        if (match_monitor(t, st[idx], &is_exit, lock_out) && is_exit) return true;
        // Self-protecting nested try around __monitor_exit(lock)
        if (JN(t, st[idx]).kind == CS_TRY) {
            const u32 only = ct_first_live(t, st[idx]);
            if (only != NONE && ct_next_live(t, only) == NONE && match_monitor(t, only, &is_exit, lock_out) && is_exit)
                return true;
        }
    } else if (idx + 2 == ns - 1 && JN(t, st[idx]).kind == CS_TRY && JN(t, st[idx + 1]).kind == CS_HANDLER) {
        bool is_exit = false;
        const u32 only = ct_first_live(t, st[idx]);
        if (only != NONE && ct_next_live(t, only) == NONE && match_monitor(t, only, &is_exit, lock_out) && is_exit)
            return true;
    }
    return false;
}

// Strips `__monitor_exit(lock)` statements inside a synchronized body (at block ends or before early exits).
u32 strip_monitor_exits(CTree* t, u32 parent, TokSlice lock, u32 depth = 0) {
    if (depth > JI_MAX_DEPTH) return 0;
    u32 removed = 0;
    for (u32 c = ct_first_live(t, parent); c != NONE;) {
        const u32 nx = ct_next_live(t, c);
        bool is_exit = false;
        TokSlice arg = {};
        if (match_monitor(t, c, &is_exit, &arg) && is_exit && slice_equal(t, arg.t0, arg.t1, lock.t0, lock.t1)) {
            // Remove if at end of block or immediately before return / break / continue / goto / label-at-end.
            bool ok = (nx == NONE);
            if (!ok) {
                const u8 nk = JN(t, nx).kind;
                ok = nk == CS_RETURN || nk == CS_BREAK || nk == CS_CONTINUE || nk == CS_GOTO ||
                     (nk == CS_STMT && (JN(t, nx).flags & CSF_NORET));
            }
            if (ok) {
                ct_unlink(t, c);
                ++removed;
                c = nx;
                continue;
            }
        }
        // Do not descend into a nested synchronized block on the same lock.
        if (JN(t, c).kind == CS_TRY && JN(t, c).e[0] != NONE) {
            const CRun& r = t->runs.data[JN(t, c).e[0]];
            if (r.t0 < r.t1 && jtok_is(t, t->toks.data[r.t0], DTK_KEYWORD, "synchronized")) {
                c = nx;
                continue;
            }
        }
        removed += strip_monitor_exits(t, c, lock, depth + 1);
        c = nx;
    }
    return removed;
}

bool sync_walk(CTree* t, u32 parent, u32 depth = 0) {
    if (depth > JI_MAX_DEPTH) return false;
    bool changed = false;
    for (u32 c = ct_first_live(t, parent); c != NONE;) {
        const u32 nx = ct_next_live(t, c);
        changed |= sync_walk(t, c, depth + 1);
        if (JN(t, c).kind != CS_TRY || !run_is_keyword(t, JN(t, c).e[0], "try")) {
            c = nx;
            continue;
        }
        const u32 h = ct_next_live(t, c);
        if (h == NONE || JN(t, h).kind != CS_HANDLER) { c = nx; continue; }
        const u32 after_h = ct_next_live(t, h);
        if (after_h != NONE && JN(t, after_h).kind == CS_HANDLER) { c = nx; continue; }

        TokSlice h_lock = {};
        if (!match_sync_handler(t, h, &h_lock) || subtree_has_external_label(t, h, h, NONE)) { c = nx; continue; }

        const u32 prev = ct_prev_live(t, c);
        bool enter_exit = false;
        TokSlice e_lock = {};
        if (!match_monitor(t, prev, &enter_exit, &e_lock) || enter_exit) { c = nx; continue; }
        if (!slice_equal(t, e_lock.t0, e_lock.t1, h_lock.t0, h_lock.t1)) { c = nx; continue; }

        // Strip matching __monitor_exit(lock) inside try body and/or immediately after the try/catch (d8 pattern).
        u32 removed = strip_monitor_exits(t, c, h_lock);
        bool post_exit = false;
        TokSlice p_lock = {};
        if (after_h != NONE && match_monitor(t, after_h, &post_exit, &p_lock) && post_exit &&
            slice_equal(t, p_lock.t0, p_lock.t1, h_lock.t0, h_lock.t1)) {
            ct_unlink(t, after_h);
            ++removed;
        }
        (void)removed;

        // If `lockVar = expr; __monitor_enter(lockVar);` and lockVar is dead after stripping, inline `expr`.
        TokSlice final_lock = e_lock;
        u32 dead_assign = NONE;
        if (e_lock.t1 - e_lock.t0 == 1 && t->toks.data[e_lock.t0].kind == DTK_VAR && t->toks.data[e_lock.t0].ref != NONE) {
            const u32 lvar = t->toks.data[e_lock.t0].ref;
            const u32 prev2 = ct_prev_live(t, prev);
            u32 avar = NONE;
            TokSlice arhs = {};
            if (match_var_assign(t, prev2, &avar, &arhs) && avar == lvar && !ct_run_has_call(t, JN(t, prev2).e[2])) {
                // Temporarily unlink prev & h to check whether lvar is still referenced anywhere else.
                ct_unlink(t, prev);
                ct_unlink(t, h);
                if (count_var_uses_outside(t, t->body, prev2, lvar) == 0) {
                    final_lock = arhs;
                    dead_assign = prev2;
                }
                // Re-anchor: prev and h are already unlinked; build `synchronized (final_lock)` header now.
                const u32 from = ct_mark(t);
                ct_tok(t, DTK_KEYWORD, "synchronized");
                ct_tok(t, DTK_SPACE, " ");
                ct_tok(t, DTK_PUNCT, "(");
                append_slice(t, final_lock.t0, final_lock.t1);
                ct_tok(t, DTK_PUNCT, ")");
                JN(t, c).e[0] = ct_run(t, from);
                if (dead_assign != NONE) ct_unlink(t, dead_assign);
                changed = true;
                c = ct_next_live(t, c);
                continue;
            }
        }

        const u32 from = ct_mark(t);
        ct_tok(t, DTK_KEYWORD, "synchronized");
        ct_tok(t, DTK_SPACE, " ");
        ct_tok(t, DTK_PUNCT, "(");
        append_slice(t, final_lock.t0, final_lock.t1);
        ct_tok(t, DTK_PUNCT, ")");
        JN(t, c).e[0] = ct_run(t, from);
        ct_unlink(t, prev);
        ct_unlink(t, h);
        changed = true;
        c = ct_next_live(t, c);
    }
    return changed;
}

// =================================================================================================
// 2. Duplicated `finally` factoring   (A.4.5)
// =================================================================================================

// Checks whether the last `k` non-label statements before `end_before` (NONE = end of `parent`) equal `clean[0..k-1]`.
bool suffix_matches(const CTree* t, u32 parent, u32 end_before, const u32* clean, u32 k, u32* matched_out) {
    u32 cur = end_before == NONE ? ct_last_live(t, parent) : ct_prev_live(t, end_before);
    for (u32 i = k; i-- > 0;) {
        while (cur != NONE && JN(t, cur).kind == CS_LABEL) cur = ct_prev_live(t, cur);
        if (cur == NONE || !nodes_equal(t, cur, clean[i])) return false;
        if (matched_out) matched_out[i] = cur;
        cur = ct_prev_live(t, cur);
    }
    return true;
}

// Checks & collects all early exit sites (return / break / continue) inside `parent` (not entering nested tries/loops
// that own break/continue) and verifies every one has the `clean[0..k-1]` prefix immediately before it.
bool check_early_exits(const CTree* t, u32 parent, const u32* clean, u32 k, Vec<u32>* to_strip, bool in_loop, u32 depth = 0) {
    if (depth > JI_MAX_DEPTH) return false;
    for (u32 c = ct_first_live(t, parent); c != NONE; c = ct_next_live(t, c)) {
        const u8 kind = JN(t, c).kind;
        const bool is_exit = kind == CS_RETURN || (!in_loop && (kind == CS_BREAK || kind == CS_CONTINUE));
        if (is_exit) {
            u32 matched[32];
            if (!suffix_matches(t, parent, c, clean, k, matched)) return false;
            for (u32 i = 0; i < k; ++i) vec_push(to_strip, matched[i]);
            continue;
        }
        const bool child_loop = in_loop || kind == CS_WHILE || kind == CS_DO || kind == CS_FOR || kind == CS_SWITCH;
        if (!check_early_exits(t, c, clean, k, to_strip, child_loop, depth + 1)) return false;
    }
    return true;
}

bool block_always_exits(const CTree* t, u32 parent, u32 depth = 0) {
    if (depth > JI_MAX_DEPTH) return false;
    const u32 last = ct_last_live(t, parent);
    if (last == NONE) return false;
    const u8 k = JN(t, last).kind;
    if (k == CS_RETURN || k == CS_GOTO || k == CS_BREAK || k == CS_CONTINUE) return true;
    if (k == CS_STMT && (JN(t, last).flags & CSF_NORET)) return true;
    if (k == CS_ELSE) {
        const u32 i = ct_prev_live(t, last);
        return i != NONE && JN(t, i).kind == CS_IF && block_always_exits(t, i, depth + 1) && block_always_exits(t, last, depth + 1);
    }
    return false;
}

bool finally_walk(CTree* t, u32 parent, u32 depth = 0) {
    if (depth > JI_MAX_DEPTH) return false;
    bool changed = false;
    for (u32 c = ct_first_live(t, parent); c != NONE;) {
        const u32 nx = ct_next_live(t, c);
        changed |= finally_walk(t, c, depth + 1);
        if (JN(t, c).kind != CS_TRY || !run_is_keyword(t, JN(t, c).e[0], "try")) {
            c = nx;
            continue;
        }
        // Collect all consecutive CS_HANDLER siblings.
        u32 hs[32];
        u32 nh = 0;
        u32 h = ct_next_live(t, c);
        while (h != NONE && JN(t, h).kind == CS_HANDLER && nh < 32) {
            hs[nh++] = h;
            h = ct_next_live(t, h);
        }
        if (!nh) { c = nx; continue; }
        const u32 last_h = hs[nh - 1];
        u32 ex_var = NONE;
        TokSlice ex_tok = {};
        if (!match_catch_all(t, last_h, &ex_var, &ex_tok) || subtree_has_external_label(t, last_h, last_h, NONE)) { c = h; continue; }

        // Handler statements: [clean_0 .. clean_{k-1}, throw ex;]
        u32 hst[34];
        u32 nhst = 0;
        bool bad_h = false;
        for (u32 s = ct_first_live(t, last_h); s != NONE; s = ct_next_live(t, s)) {
            if (JN(t, s).kind == CS_LABEL) continue;
            if (nhst >= 33) { bad_h = true; break; }
            hst[nhst++] = s;
        }
        if (bad_h || nhst < 2) { c = h; continue; }
        TokSlice th_ex = {};
        if (!match_throw(t, hst[nhst - 1], &th_ex)) { c = h; continue; }
        if (ex_tok.t1 > ex_tok.t0 && th_ex.t1 > th_ex.t0 && !slice_equal(t, ex_tok.t0, ex_tok.t1, th_ex.t0, th_ex.t1)) {
            c = h;
            continue;
        }
        const u32 k = nhst - 1;
        // Reject if cleanup references the catch-all exception variable or contains gotos/labels.
        bool clean_ok = true;
        for (u32 i = 0; i < k && clean_ok; ++i) {
            if (ex_var != NONE && subtree_has_var(t, hst[i], ex_var)) clean_ok = false;
            if (subtree_has_kind(t, hst[i], CS_GOTO) || subtree_has_kind(t, hst[i], CS_LABEL)) clean_ok = false;
        }
        if (!clean_ok) { c = h; continue; }

        // Check normal-exit copies:
        // Mode A: post-try sibling statements right after last_h (common javac fallthrough layout).
        // Mode B: suffix at the end of `try` and every non-exiting earlier handler.
        Vec<u32> to_strip = {};
        bool ok = check_early_exits(t, c, hst, k, &to_strip, false);
        for (u32 i = 0; i + 1 < nh && ok; ++i)
            ok = check_early_exits(t, hs[i], hst, k, &to_strip, false);

        if (ok) {
            // Check whether try or any earlier handler falls through.
            bool any_fall = !block_always_exits(t, c);
            for (u32 i = 0; i + 1 < nh && !any_fall; ++i) any_fall = !block_always_exits(t, hs[i]);

            if (any_fall) {
                // First try Mode A: identical `clean[0..k-1]` immediately after `last_h`.
                u32 post[32];
                u32 cur_p = h;
                bool post_ok = true;
                for (u32 i = 0; i < k; ++i) {
                    if (cur_p == NONE || !nodes_equal(t, cur_p, hst[i])) { post_ok = false; break; }
                    post[i] = cur_p;
                    cur_p = ct_next_live(t, cur_p);
                }
                if (post_ok) {
                    for (u32 i = 0; i < k; ++i) vec_push(&to_strip, post[i]);
                } else {
                    // Mode B: identical suffix at the end of `try` and every falling-through earlier handler.
                    u32 matched[32];
                    if (!block_always_exits(t, c)) {
                        if (!suffix_matches(t, c, NONE, hst, k, matched)) ok = false;
                        else for (u32 i = 0; i < k; ++i) vec_push(&to_strip, matched[i]);
                    }
                    for (u32 i = 0; i + 1 < nh && ok; ++i) {
                        if (block_always_exits(t, hs[i])) continue;
                        if (!suffix_matches(t, hs[i], NONE, hst, k, matched)) ok = false;
                        else for (u32 j = 0; j < k; ++j) vec_push(&to_strip, matched[j]);
                    }
                }
            }
        }

        if (ok && to_strip.count > 0) {
            for (u32 i = 0; i < to_strip.count; ++i) ct_unlink(t, to_strip.data[i]);
            ct_unlink(t, hst[nhst - 1]);                // remove trailing `throw ex;`
            const u32 from = ct_mark(t);
            ct_tok(t, DTK_KEYWORD, "finally");
            JN(t, last_h).e[0] = ct_run(t, from);
            changed = true;
            vec_free(&to_strip);
            c = ct_next_live(t, last_h);
            continue;
        }
        vec_free(&to_strip);
        c = h;
    }
    return changed;
}

// =================================================================================================
// 3. Try-with-resources   (A.4.5)
// =================================================================================================

// Matches `<res>.close();` (directly or wrapped in `if (<res> != null) { <res>.close(); }`).
bool match_close_stmt(const CTree* t, u32 n, u32* res_var_out, bool* has_null_guard = nullptr) {
    if (n == NONE) return false;
    if (JN(t, n).kind == CS_IF && ct_live_count(t, n) == 1) {
        const u32 nx = ct_next_live(t, n);
        if (nx != NONE && JN(t, nx).kind == CS_ELSE) return false;
        const u32 inner = ct_first_live(t, n);
        u32 rv = NONE;
        if (match_close_stmt(t, inner, &rv) && rv != NONE && ct_run_has_var(t, JN(t, n).e[0], rv)) {
            if (res_var_out) *res_var_out = rv;
            if (has_null_guard) *has_null_guard = true;
            return true;
        }
        return false;
    }
    if (JN(t, n).kind != CS_STMT) return false;
    const CNode& cn = JN(t, n);
    if (cn.e[0] != NONE || cn.e[1] != NONE || cn.e[2] == NONE) return false;
    const CRun& r = t->runs.data[cn.e[2]];
    // `r.close()` -> [DTK_VAR r, DTK_PUNCT ".", DTK_FUNC "close", DTK_PUNCT "(", DTK_PUNCT ")"]
    if (r.t1 - r.t0 < 4) return false;
    const DcTok& v = t->toks.data[r.t0];
    if (v.kind != DTK_VAR || v.ref == NONE) return false;
    if (!jtok_is(t, t->toks.data[r.t0 + 1], DTK_PUNCT, ".")) return false;
    if (!jtok_is(t, t->toks.data[r.t0 + 2], DTK_FUNC, "close")) return false;
    if (r.t1 - r.t0 == 4 && jtok_is(t, t->toks.data[r.t0 + 3], DTK_PUNCT, "()")) {
        if (res_var_out) *res_var_out = v.ref;
        return true;
    }
    if (r.t1 - r.t0 == 5 && jtok_is(t, t->toks.data[r.t0 + 3], DTK_PUNCT, "(") &&
        jtok_is(t, t->toks.data[r.t0 + 4], DTK_PUNCT, ")")) {
        if (res_var_out) *res_var_out = v.ref;
        return true;
    }
    return false;
}

// Matches `$closeResource(primary, r);` (javac 8 / d8 helper call).
bool match_close_helper(const CTree* t, u32 n, u32* pri_var, u32* res_var) {
    if (n == NONE || JN(t, n).kind != CS_STMT) return false;
    const CNode& cn = JN(t, n);
    if (cn.e[0] != NONE || cn.e[1] != NONE || cn.e[2] == NONE) return false;
    const CRun& r = t->runs.data[cn.e[2]];
    for (u32 i = r.t0; i + 2 < r.t1; ++i) {
        if (t->toks.data[i].kind == DTK_FUNC && strstr(jtok_str(t, t->toks.data[i]), "$closeResource") &&
            jtok_is(t, t->toks.data[i + 1], DTK_PUNCT, "(")) {
            const u32 cl = find_close_paren(t, i + 1, r.t1);
            TokSlice args[4];
            if (split_args(t, i + 2, cl, args, 4) == 2 && args[1].t1 - args[1].t0 == 1 &&
                t->toks.data[args[1].t0].kind == DTK_VAR && t->toks.data[args[1].t0].ref != NONE) {
                if (res_var) *res_var = t->toks.data[args[1].t0].ref;
                if (pri_var) {
                    *pri_var = args[0].t1 - args[0].t0 == 1 && t->toks.data[args[0].t0].kind == DTK_VAR
                                   ? t->toks.data[args[0].t0].ref
                                   : NONE;
                }
                return true;
            }
        }
    }
    return false;
}

// Checks whether subtree `n` is a try-with-resources close+addSuppressed block on resource variable `res_var`.
bool find_suppressed_close(const CTree* t, u32 n, u32* res_var_out, u32 depth = 0) {
    if (depth > JI_MAX_DEPTH || n == NONE) return false;
    u32 pri = NONE, res = NONE;
    if (match_close_helper(t, n, &pri, &res)) {
        if (res_var_out) *res_var_out = res;
        return true;
    }
    if (JN(t, n).kind == CS_TRY && run_is_keyword(t, JN(t, n).e[0], "try")) {
        const u32 only = ct_first_live(t, n);
        const u32 h = ct_next_live(t, n);
        u32 rv = NONE;
        if (only != NONE && ct_next_live(t, only) == NONE && match_close_stmt(t, only, &rv) &&
            h != NONE && JN(t, h).kind == CS_HANDLER && subtree_has_text(t, h, DTK_FUNC, "addSuppressed")) {
            if (res_var_out) *res_var_out = rv;
            return true;
        }
    }
    for (u32 c = ct_first_live(t, n); c != NONE; c = ct_next_live(t, c))
        if (find_suppressed_close(t, c, res_var_out, depth + 1)) return true;
    return false;
}

void strip_resource_closes(CTree* t, u32 parent, u32 res_var, u32 depth = 0) {
    if (depth > JI_MAX_DEPTH) return;
    for (u32 c = ct_first_live(t, parent); c != NONE;) {
        const u32 nx = ct_next_live(t, c);
        u32 rv = NONE;
        if (match_close_stmt(t, c, &rv) && rv == res_var) {
            bool ok = (nx == NONE);
            if (!ok) {
                const u8 nk = JN(t, nx).kind;
                ok = nk == CS_RETURN || nk == CS_BREAK || nk == CS_CONTINUE || nk == CS_GOTO;
            }
            if (ok) { ct_unlink(t, c); c = nx; continue; }
        }
        strip_resource_closes(t, c, res_var, depth + 1);
        c = nx;
    }
}

void build_twr_header(CTree* t, u32 try_n, u32 res_var, TokSlice init_rhs, bool predecl) {
    const u32 from = ct_mark(t);
    ct_tok(t, DTK_KEYWORD, "try");
    ct_tok(t, DTK_SPACE, " ");
    ct_tok(t, DTK_PUNCT, "(");
    if (predecl && res_var < t->vars.count) {
        const CVar& cv = t->vars.data[res_var];
        if (cv.type != NONE) {
            const CRun& tr = t->runs.data[cv.type];
            append_slice(t, tr.t0, tr.t1);
            ct_tok(t, DTK_SPACE, " ");
        }
        if (cv.name != NONE) {
            const CRun& nr = t->runs.data[cv.name];
            append_slice(t, nr.t0, nr.t1);
        }
        t->vars.data[res_var].flags |= CVF_PREDECL;
    } else if (res_var < t->vars.count && t->vars.data[res_var].name != NONE) {
        const CRun& nr = t->runs.data[t->vars.data[res_var].name];
        append_slice(t, nr.t0, nr.t1);
    }
    ct_tok(t, DTK_SPACE, " ");
    ct_tok(t, DTK_PUNCT, "=");
    ct_tok(t, DTK_SPACE, " ");
    append_slice(t, init_rhs.t0, init_rhs.t1);
    ct_tok(t, DTK_PUNCT, ")");
    JN(t, try_n).e[0] = ct_run(t, from);
}

bool twr_walk(CTree* t, u32 parent, u32 depth = 0) {
    if (depth > JI_MAX_DEPTH) return false;
    bool changed = false;
    for (u32 c = ct_first_live(t, parent); c != NONE;) {
        const u32 nx = ct_next_live(t, c);
        changed |= twr_walk(t, c, depth + 1);
        if (JN(t, c).kind != CS_TRY || !run_is_keyword(t, JN(t, c).e[0], "try")) {
            c = nx;
            continue;
        }
        u32 hs[16];
        u32 nh = 0;
        u32 h = ct_next_live(t, c);
        while (h != NONE && JN(t, h).kind == CS_HANDLER && nh < 16) {
            hs[nh++] = h;
            h = ct_next_live(t, h);
        }
        if (!nh) { c = nx; continue; }

        u32 res_var = NONE;
        u32 pri_init = NONE;
        u32 remove_h[2] = { NONE, NONE };
        u32 nrem_h = 0;

        // Pattern 1 (Java 7/8): `primary = null; try { ... } catch (Throwable t) { primary = t; throw t; } finally { ... addSuppressed / $closeResource ... }`
        if (nh >= 2 && run_is_keyword(t, JN(t, hs[nh - 1]).e[0], "finally")) {
            const u32 ch = hs[nh - 2], fh = hs[nh - 1];
            u32 ex_var = NONE;
            TokSlice ex_tok = {};
            if (match_catch_all(t, ch, &ex_var, &ex_tok) && ct_live_count(t, ch) == 2) {
                const u32 s0 = ct_first_live(t, ch), s1 = ct_next_live(t, s0);
                u32 pvar = NONE;
                TokSlice prhs = {}, thex = {};
                if (match_var_assign(t, s0, &pvar, &prhs) && match_throw(t, s1, &thex) &&
                    ex_tok.t1 > ex_tok.t0 && slice_equal(t, prhs.t0, prhs.t1, ex_tok.t0, ex_tok.t1) &&
                    find_suppressed_close(t, fh, &res_var) && res_var != NONE) {
                    const u32 prev = ct_prev_live(t, c);
                    u32 ivar = NONE;
                    TokSlice irhs = {};
                    if (match_var_assign(t, prev, &ivar, &irhs) && ivar == pvar &&
                        irhs.t1 - irhs.t0 == 1 && jtok_is(t, t->toks.data[irhs.t0], DTK_KEYWORD, "null")) {
                        pri_init = prev;
                        remove_h[nrem_h++] = ch;
                        remove_h[nrem_h++] = fh;
                    }
                }
            }
        }

        // Pattern 2 (Java 9+ / d8): `r = expr; try { ... [r.close()] } catch (Throwable t) { [if (r!=null)] try { r.close(); } catch (Throwable s) { t.addSuppressed(s); } throw t; }`
        if (!nrem_h) {
            const u32 ch = hs[nh - 1];
            u32 ex_var = NONE;
            TokSlice ex_tok = {};
            if (match_catch_all(t, ch, &ex_var, &ex_tok)) {
                const u32 last = ct_last_live(t, ch);
                TokSlice thex = {};
                if (match_throw(t, last, &thex) && find_suppressed_close(t, ch, &res_var) && res_var != NONE) {
                    remove_h[nrem_h++] = ch;
                }
            }
        }

        if (!nrem_h || res_var == NONE) { c = h; continue; }
        bool ext_label = false;
        for (u32 i = 0; i < nrem_h && !ext_label; ++i)
            ext_label = subtree_has_external_label(t, remove_h[i], remove_h[0], nrem_h > 1 ? remove_h[1] : NONE);
        if (ext_label) { c = h; continue; }

        // Look for `res_var = expr;` right before `c` (or right before `pri_init`).
        const u32 before = pri_init != NONE ? ct_prev_live(t, pri_init) : ct_prev_live(t, c);
        u32 avar = NONE;
        TokSlice init_rhs = {};
        if (!match_var_assign(t, before, &avar, &init_rhs) || avar != res_var) { c = h; continue; }

        // Strip close() inside try body and immediately after the try/catch.
        strip_resource_closes(t, c, res_var);
        u32 post_rv = NONE;
        if (h != NONE && match_close_stmt(t, h, &post_rv) && post_rv == res_var) ct_unlink(t, h);
        else if (h != NONE) {
            u32 hp = NONE, hr = NONE;
            if (match_close_helper(t, h, &hp, &hr) && hr == res_var) ct_unlink(t, h);
        }

        if (pri_init != NONE) ct_unlink(t, pri_init);
        for (u32 i = 0; i < nrem_h; ++i) ct_unlink(t, remove_h[i]);
        ct_unlink(t, before);

        // Only embed type declaration `T r = expr` when `r` is not used outside `c`.
        const bool scoped = count_var_uses_outside(t, t->body, c, res_var) == 0;
        build_twr_header(t, c, res_var, init_rhs, scoped);
        changed = true;
        c = ct_next_live(t, c);
    }
    return changed;
}

// =================================================================================================
// 4. String switches   (A.4.5)
// =================================================================================================

// Matches `<expr>.hashCode()` in `run`; writes `<expr>` slice.
bool match_hashcode_call(const CTree* t, u32 run, TokSlice* expr_out) {
    if (run == NONE) return false;
    const CRun& r = t->runs.data[run];
    if (r.t1 - r.t0 < 4) return false;
    // Ends with `.` `hashCode` `()` or `.` `hashCode` `(` `)`
    u32 end = r.t1;
    if (jtok_is(t, t->toks.data[end - 1], DTK_PUNCT, "()")) end -= 1;
    else if (end >= r.t0 + 2 && jtok_is(t, t->toks.data[end - 1], DTK_PUNCT, ")") &&
             jtok_is(t, t->toks.data[end - 2], DTK_PUNCT, "(")) end -= 2;
    else return false;
    if (end < r.t0 + 3) return false;
    if (!jtok_is(t, t->toks.data[end - 1], DTK_FUNC, "hashCode")) return false;
    if (!jtok_is(t, t->toks.data[end - 2], DTK_PUNCT, ".")) return false;
    u32 a = r.t0, b = end - 2;
    trim_spaces(t, &a, &b);
    if (a >= b) return false;
    *expr_out = TokSlice{ a, b };
    return true;
}

// Matches `[!]<str>.equals("literal")` in `run`; sets `*negated` and `*str_tok_idx` (DTK_STRING token index).
bool match_equals_lit(const CTree* t, u32 run, TokSlice str_expr, bool* negated, u32* str_tok_idx) {
    if (run == NONE) return false;
    const CRun& r = t->runs.data[run];
    u32 a = r.t0, b = r.t1;
    trim_spaces(t, &a, &b);
    bool neg = false;
    if (a < b && jtok_is(t, t->toks.data[a], DTK_PUNCT, "!")) { neg = true; ++a; }
    // Also tolerate `(...)` wrapping or `== 0` / `!= 0`
    if (b - a >= 3 && jtok_is(t, t->toks.data[b - 1], DTK_NUMBER, "0")) {
        u32 op_i = b - 2;
        while (op_i > a && t->toks.data[op_i].kind == DTK_SPACE) --op_i;
        if (jtok_is(t, t->toks.data[op_i], DTK_PUNCT, "==")) { neg = !neg; b = op_i; trim_spaces(t, &a, &b); }
        else if (jtok_is(t, t->toks.data[op_i], DTK_PUNCT, "!=")) { b = op_i; trim_spaces(t, &a, &b); }
    }
    const u32 slen = str_expr.t1 - str_expr.t0;
    if (b - a < slen + 5) return false;
    if (!slice_equal(t, a, a + slen, str_expr.t0, str_expr.t1)) return false;
    u32 p = a + slen;
    if (!jtok_is(t, t->toks.data[p], DTK_PUNCT, ".") || !jtok_is(t, t->toks.data[p + 1], DTK_FUNC, "equals") ||
        !jtok_is(t, t->toks.data[p + 2], DTK_PUNCT, "("))
        return false;
    const u32 cl = find_close_paren(t, p + 2, b);
    if (cl != b - 1 || cl != p + 4) return false;
    if (t->toks.data[p + 3].kind != DTK_STRING) return false;
    *negated = neg;
    *str_tok_idx = p + 3;
    return true;
}

struct StrCaseMap {
    i64 key;
    u32 str_tok;
};

// Extracts `tmp = K` from a `if (s.equals("lit")) { tmp = K; } [else if ...]` chain or guard `if (!s.equals("lit")) break; tmp = K;`.
bool collect_hash_case(const CTree* t, u32 cs, TokSlice str_expr, u32 tmp_var, Vec<StrCaseMap>* map) {
    // Allow default case with just `break;`
    if (JN(t, cs).e[0] != NONE) {
        const CRun& r = t->runs.data[JN(t, cs).e[0]];
        if (r.t0 < r.t1 && jtok_is(t, t->toks.data[r.t0], DTK_KEYWORD, "default")) return true;
    }
    u32 c = ct_first_live(t, cs);
    if (c == NONE) return true;                     // fallthrough empty case
    // Guard form: `if (!s.equals("lit")) break; tmp = K; [break;]`
    if (JN(t, c).kind == CS_IF && ct_live_count(t, c) == 1 && JN(t, ct_first_live(t, c)).kind == CS_BREAK) {
        bool neg = false;
        u32 stok = NONE;
        const u32 nx = ct_next_live(t, c);
        if (match_equals_lit(t, JN(t, c).e[0], str_expr, &neg, &stok) && neg && nx != NONE) {
            u32 av = NONE;
            TokSlice rhs = {};
            i64 kv = 0;
            if (match_var_assign(t, nx, &av, &rhs) && av == tmp_var && parse_int_slice(t, rhs.t0, rhs.t1, &kv)) {
                const u32 nx2 = ct_next_live(t, nx);
                if (nx2 == NONE || (JN(t, nx2).kind == CS_BREAK && ct_next_live(t, nx2) == NONE)) {
                    vec_push(map, StrCaseMap{ kv, stok });
                    return true;
                }
            }
        }
    }
    // Standard / hash-collision form: `if (s.equals("a")) { tmp = 0; } [else { if (s.equals("b")) { tmp = 1; } }] [break;]`
    auto walk_if = [&](auto&& self, u32 ifn, u32 depth) -> bool {
        if (depth > 32 || ifn == NONE || JN(t, ifn).kind != CS_IF) return false;
        bool neg = false;
        u32 stok = NONE;
        if (!match_equals_lit(t, JN(t, ifn).e[0], str_expr, &neg, &stok) || neg) return false;
        // Body of if: `tmp = K;` (plus optional `break;`)
        u32 b0 = ct_first_live(t, ifn);
        u32 av = NONE;
        TokSlice rhs = {};
        i64 kv = 0;
        if (!match_var_assign(t, b0, &av, &rhs) || av != tmp_var || !parse_int_slice(t, rhs.t0, rhs.t1, &kv)) return false;
        const u32 b1 = ct_next_live(t, b0);
        if (b1 != NONE && (JN(t, b1).kind != CS_BREAK || ct_next_live(t, b1) != NONE)) return false;
        vec_push(map, StrCaseMap{ kv, stok });
        const u32 els = ct_next_live(t, ifn);
        if (els != NONE && JN(t, els).kind == CS_ELSE) {
            const u32 e0 = ct_first_live(t, els);
            if (e0 == NONE || ct_next_live(t, e0) != NONE) return false;
            return self(self, e0, depth + 1);
        }
        return true;
    };
    if (!walk_if(walk_if, c, 0)) return false;
    u32 after = ct_next_live(t, c);
    if (after != NONE && JN(t, after).kind == CS_ELSE) after = ct_next_live(t, after);
    return after == NONE || (JN(t, after).kind == CS_BREAK && ct_next_live(t, after) == NONE);
}

// Parses `case K:` from a CS_CASE node's e[0]. Returns false for `default:` or non-integer case.
bool match_int_case(const CTree* t, u32 cs, i64* val_out) {
    if (cs == NONE || JN(t, cs).kind != CS_CASE || JN(t, cs).e[0] == NONE) return false;
    const CRun& r = t->runs.data[JN(t, cs).e[0]];
    if (r.t1 - r.t0 < 4 || !jtok_is(t, t->toks.data[r.t0], DTK_KEYWORD, "case")) return false;
    if (!jtok_is(t, t->toks.data[r.t1 - 1], DTK_PUNCT, ":")) return false;
    return parse_int_slice(t, r.t0 + 1, r.t1 - 1, val_out);
}

bool str_switch_walk(CTree* t, u32 parent, u32 depth = 0) {
    if (depth > JI_MAX_DEPTH) return false;
    bool changed = false;
    for (u32 c = ct_first_live(t, parent); c != NONE;) {
        const u32 nx = ct_next_live(t, c);
        changed |= str_switch_walk(t, c, depth + 1);
        if (JN(t, c).kind != CS_SWITCH || nx == NONE || JN(t, nx).kind != CS_SWITCH) {
            c = nx;
            continue;
        }
        TokSlice str_expr = {};
        if (!match_hashcode_call(t, JN(t, c).e[0], &str_expr)) { c = nx; continue; }
        // Switch 2 selector must be a plain variable `tmp`.
        if (JN(t, nx).e[0] == NONE) { c = nx; continue; }
        const CRun& r2 = t->runs.data[JN(t, nx).e[0]];
        if (r2.t1 - r2.t0 != 1 || t->toks.data[r2.t0].kind != DTK_VAR || t->toks.data[r2.t0].ref == NONE) {
            c = nx;
            continue;
        }
        const u32 tmp_var = t->toks.data[r2.t0].ref;
        Vec<StrCaseMap> map = {};
        bool ok = true;
        for (u32 cs = ct_first_live(t, c); cs != NONE && ok; cs = ct_next_live(t, cs)) {
            if (JN(t, cs).kind != CS_CASE) { ok = false; break; }
            ok = collect_hash_case(t, cs, str_expr, tmp_var, &map);
        }
        if (!ok || !map.count) { vec_free(&map); c = nx; continue; }

        // Check every non-default case of switch 2 maps to a string literal.
        bool all_mapped = true;
        for (u32 cs = ct_first_live(t, nx); cs != NONE && all_mapped; cs = ct_next_live(t, cs)) {
            if (JN(t, cs).kind != CS_CASE) continue;
            if (JN(t, cs).e[0] != NONE && jtok_is(t, t->toks.data[t->runs.data[JN(t, cs).e[0]].t0], DTK_KEYWORD, "default"))
                continue;
            i64 kv = 0;
            if (!match_int_case(t, cs, &kv)) { all_mapped = false; break; }
            bool found = false;
            for (u32 m = 0; m < map.count && !found; ++m) found = map.data[m].key == kv;
            if (!found) all_mapped = false;
        }
        if (!all_mapped || subtree_has_external_label(t, c, c, NONE)) { vec_free(&map); c = nx; continue; }

        // Rewrite switch 2 selector to `<str_expr>` and rewrite each case label.
        {
            const u32 from = ct_mark(t);
            append_slice(t, str_expr.t0, str_expr.t1);
            JN(t, nx).e[0] = ct_run(t, from);
        }
        for (u32 cs = ct_first_live(t, nx); cs != NONE; cs = ct_next_live(t, cs)) {
            i64 kv = 0;
            if (!match_int_case(t, cs, &kv)) continue;
            u32 first_tok = NONE;
            for (u32 m = 0; m < map.count; ++m) {
                if (map.data[m].key != kv) continue;
                if (first_tok == NONE) {
                    first_tok = map.data[m].str_tok;
                } else {
                    // Multiple string literals sharing the same target case: stack an empty case node before `cs`.
                    const u32 extra = ct_new(t, CS_CASE);
                    const u32 from = ct_mark(t);
                    ct_tok(t, DTK_KEYWORD, "case");
                    ct_tok(t, DTK_SPACE, " ");
                    append_slice(t, map.data[m].str_tok, map.data[m].str_tok + 1);
                    ct_tok(t, DTK_PUNCT, ":");
                    JN(t, extra).e[0] = ct_run(t, from);
                    ct_insert_before(t, cs, extra);
                }
            }
            if (first_tok != NONE) {
                const u32 from = ct_mark(t);
                ct_tok(t, DTK_KEYWORD, "case");
                ct_tok(t, DTK_SPACE, " ");
                append_slice(t, first_tok, first_tok + 1);
                ct_tok(t, DTK_PUNCT, ":");
                JN(t, cs).e[0] = ct_run(t, from);
            }
        }

        // Remove `tmp = -1;` right before switch 1 (if tmp is unused elsewhere), and remove switch 1.
        const u32 prev = ct_prev_live(t, c);
        ct_unlink(t, c);
        if (prev != NONE) {
            u32 av = NONE;
            TokSlice rhs = {};
            i64 iv = 0;
            if (match_var_assign(t, prev, &av, &rhs) && av == tmp_var && parse_int_slice(t, rhs.t0, rhs.t1, &iv) &&
                count_var_uses_outside(t, t->body, prev, tmp_var) == 0)
                ct_unlink(t, prev);
        }
        vec_free(&map);
        changed = true;
        c = ct_next_live(t, nx);
    }
    return changed;
}

// =================================================================================================
// 5. Enum switches ($SwitchMap$... / $EnumSwitchMapping$0 <clinit>)   (A.4.5)
// =================================================================================================

struct EnumCaseEntry {
    i32 val;
    char name[96];
};

// Extracts JVM constant int value from an instruction at `code[pc]`, advancing `*next_pc`.
bool jvm_read_int_const(const JvmClassFile* cf, const u8* d, const u8* code, u32 code_len, u32 pc, i32* val, u32* next_pc) {
    if (pc >= code_len) return false;
    const u8 op = code[pc];
    if (op >= 0x02 && op <= 0x08) { *val = (i32)op - 3; *next_pc = pc + 1; return true; }
    if (op == 0x10 && pc + 2 <= code_len) { *val = (i8)code[pc + 1]; *next_pc = pc + 2; return true; }
    if (op == 0x11 && pc + 3 <= code_len) { *val = (i16)jvm_be16(code + pc + 1); *next_pc = pc + 3; return true; }
    if (op == 0x12 && pc + 2 <= code_len) {
        if (jvm_cp_tag(cf, code[pc + 1]) == JCP_INTEGER) { *val = (i32)jvm_cp_u32(cf, d, code[pc + 1]); *next_pc = pc + 2; return true; }
    }
    if (op == 0x13 && pc + 3 <= code_len) {
        const u16 idx = jvm_be16(code + pc + 1);
        if (jvm_cp_tag(cf, idx) == JCP_INTEGER) { *val = (i32)jvm_cp_u32(cf, d, idx); *next_pc = pc + 3; return true; }
    }
    return false;
}

// Scans a JVM or Dalvik <clinit> method for `$SwitchMap$...` / `$EnumSwitchMapping$0` entries.
u32 scan_enum_switch_map(const Program* prog, const char* map_cls, const char* map_fld, EnumCaseEntry* out, u32 cap) {
    if (!prog || !prog->img.vm || !map_cls || !map_fld) return 0;
    const VmModule* mod = prog->img.vm;
    // Locate the VmType whose short name matches `map_cls`, then find its <clinit>.
    u32 clinit_m = VM_NONE;
    for (u32 ti = 0; ti < mod->type_count && clinit_m == VM_NONE; ++ti) {
        char disp[256];
        vm_type_display(mod, ti, disp, sizeof(disp));
        const char* last = strrchr(disp, '.');
        const char* simp = last ? last + 1 : disp;
        if (strcmp(simp, map_cls) != 0) continue;
        const VmType& vt = mod->types[ti];
        for (u32 m = vt.first_method; m < vt.first_method + vt.method_count && m < mod->method_count; ++m) {
            if (!strcmp(vm_str(mod, mod->methods[m].name), "<clinit>") && mod->methods[m].code != RVA_NONE) {
                clinit_m = m;
                break;
            }
        }
    }
    if (clinit_m == VM_NONE) return 0;
    const VmMethod& vm = mod->methods[clinit_m];
    u32 count = 0;

    if (vm.isa == ISA_JVM) {
        const JvmClassInfo* ci = jvm_class_of_method(mod, clinit_m);
        if (!ci) return 0;
        const u32 mi = jvm_method_index(ci, clinit_m);
        if (mi >= ci->cf.method_count) return 0;
        const JvmMember& jm = ci->cf.methods[mi];
        const u8* d = prog->img.mem + ci->base;
        const u8* code = d + jm.code_off;
        const u32 clen = jm.code_len;
        // Pattern: getstatic <map_fld> (3B), getstatic <Enum>.<CONST> (3B), invokevirtual ordinal() (3B), <int K>, iastore (1B)
        for (u32 pc = 0; pc + 10 < clen && count < cap; ++pc) {
            if (code[pc] != 0xB2) continue;
            u16 c1, n1, d1;
            if (!jvm_cp_member(&ci->cf, d, jvm_be16(code + pc + 1), &c1, &n1, &d1)) continue;
            char f1[128];
            jvm_cp_str(&ci->cf, d, n1, f1, sizeof(f1));
            if (strcmp(f1, map_fld) != 0) continue;
            if (code[pc + 3] != 0xB2) continue;
            u16 c2, n2, d2;
            if (!jvm_cp_member(&ci->cf, d, jvm_be16(code + pc + 4), &c2, &n2, &d2)) continue;
            if (code[pc + 6] != 0xB6) continue;
            u16 c3, n3, d3;
            if (!jvm_cp_member(&ci->cf, d, jvm_be16(code + pc + 7), &c3, &n3, &d3)) continue;
            char m3[32];
            jvm_cp_str(&ci->cf, d, n3, m3, sizeof(m3));
            if (strcmp(m3, "ordinal") != 0) continue;
            i32 val = 0;
            u32 npc = 0;
            if (!jvm_read_int_const(&ci->cf, d, code, clen, pc + 9, &val, &npc)) continue;
            if (npc >= clen || code[npc] != 0x4F) continue;     // iastore
            out[count].val = val;
            jvm_cp_str(&ci->cf, d, n2, out[count].name, sizeof(out[count].name));
            if (out[count].name[0]) ++count;
            pc = npc;
        }
    } else if (vm.isa == ISA_DALVIK) {
        const DexModule* dm = dex_module(mod);
        const DexFile* df = dm ? dex_file_at(dm, mod, clinit_m, vm.code) : nullptr;
        if (!df || vm.code >= prog->img.mem_size || vm.code_size > prog->img.mem_size - vm.code) return 0;
        const u8* p = prog->img.mem + vm.code;
        const u32 bytes = vm.code_size;
        // Track lightweight register provenance across <clinit>:
        //   reg_arr: holds map_fld array; reg_enum_name[r]: enum constant name; reg_ord[r]: ordinal of enum; reg_int[r]: const int
        bool is_arr[32] = {};
        char ename[32][96] = {};
        char ord_name[32][96] = {};
        bool has_int[32] = {};
        i32 ival[32] = {};
        char pend_ord[96] = "";
        for (u32 off = 0; off < bytes && count < cap;) {
            DexInsn in;
            if (!dex_insn_parse(p + off, bytes - off, &in) || !in.units) break;
            const u16 op = in.op;
            const u32 A = in.nregs > 0 ? in.regs[0] : 0;
            const u32 B = in.nregs > 1 ? in.regs[1] : 0;
            const u32 C = in.nregs > 2 ? in.regs[2] : 0;
            if (op == 0x62 && A < 32) {                         // sget-object
                DexFieldId fid;
                if (dex_field_id(prog->img.mem, df, in.index, &fid)) {
                    char fnm[128];
                    dex_string_text(prog->img.mem, df, fid.name_idx, fnm, sizeof(fnm));
                    is_arr[A] = !strcmp(fnm, map_fld);
                    if (!is_arr[A]) snprintf(ename[A], sizeof(ename[A]), "%s", fnm);
                    else ename[A][0] = 0;
                    ord_name[A][0] = 0;
                    has_int[A] = false;
                }
            } else if ((op == 0x6E || op == 0x74) && in.nregs >= 1) {       // invoke-virtual
                const u32 r0 = in.range ? in.range_first : in.regs[0];
                DexMethodId mid;
                if (r0 < 32 && ename[r0][0] && dex_method_id(prog->img.mem, df, in.index, &mid)) {
                    char mnm[32];
                    dex_string_text(prog->img.mem, df, mid.name_idx, mnm, sizeof(mnm));
                    if (!strcmp(mnm, "ordinal")) snprintf(pend_ord, sizeof(pend_ord), "%s", ename[r0]);
                    else pend_ord[0] = 0;
                } else {
                    pend_ord[0] = 0;
                }
            } else if (op == 0x0A && A < 32) {                  // move-result
                snprintf(ord_name[A], sizeof(ord_name[A]), "%s", pend_ord);
                pend_ord[0] = 0;
                is_arr[A] = false;
                has_int[A] = false;
            } else if ((op >= 0x12 && op <= 0x15) && A < 32) {  // const*
                has_int[A] = true;
                ival[A] = (i32)in.lit;
                is_arr[A] = false;
                ord_name[A][0] = 0;
            } else if (op == 0x4B && A < 32 && B < 32 && C < 32) {          // aput vA, vB, vC
                if (has_int[A] && is_arr[B] && ord_name[C][0]) {
                    out[count].val = ival[A];
                    snprintf(out[count].name, sizeof(out[count].name), "%s", ord_name[C]);
                    ++count;
                }
            } else if (op == 0x69 && A < 32) {                  // sput-object (e.g. Kotlin stores into field)
                DexFieldId fid;
                if (dex_field_id(prog->img.mem, df, in.index, &fid)) {
                    char fnm[128];
                    dex_string_text(prog->img.mem, df, fid.name_idx, fnm, sizeof(fnm));
                    if (!strcmp(fnm, map_fld)) is_arr[A] = true;
                }
            } else if (op == 0x23 && A < 32) {                  // new-array (Kotlin creates array, fills it, then sput)
                is_arr[A] = true;
            }
            off += in.units * 2;
        }
    }
    return count;
}

// Matches `<MapClass>.<MapField>[<enum_expr>.ordinal()]` in a switch selector run.
bool match_enum_switch_sel(const CTree* t, u32 run, char* cls_out, u32 cls_cap, char* fld_out, u32 fld_cap, TokSlice* enum_out) {
    if (run == NONE) return false;
    const CRun& r = t->runs.data[run];
    // Find `[` ... `]` at the end of the run
    if (r.t1 - r.t0 < 8 || !jtok_is(t, t->toks.data[r.t1 - 1], DTK_PUNCT, "]")) return false;
    u32 lb = r.t0;
    while (lb < r.t1 && !jtok_is(t, t->toks.data[lb], DTK_PUNCT, "[")) ++lb;
    if (lb >= r.t1 || find_close_bracket(t, lb, r.t1) != r.t1 - 1) return false;
    // Before `[`: `<MapClass>.<MapField>` (last token before `[` is `$SwitchMap$...` or `$EnumSwitchMapping$...`)
    if (lb < r.t0 + 3) return false;
    const char* fld = jtok_str(t, t->toks.data[lb - 1]);
    if (strncmp(fld, "$SwitchMap$", 11) && strncmp(fld, "$EnumSwitchMapping$", 19)) return false;
    if (!jtok_is(t, t->toks.data[lb - 2], DTK_PUNCT, ".")) return false;
    const char* cls = jtok_str(t, t->toks.data[lb - 3]);
    // Inside `[...]`: `<enum_expr>.ordinal()`
    u32 ia = lb + 1, ib = r.t1 - 1;
    trim_spaces(t, &ia, &ib);
    if (ib - ia < 4) return false;
    if (jtok_is(t, t->toks.data[ib - 1], DTK_PUNCT, "()")) ib -= 1;
    else if (ib >= ia + 2 && jtok_is(t, t->toks.data[ib - 1], DTK_PUNCT, ")") &&
             jtok_is(t, t->toks.data[ib - 2], DTK_PUNCT, "(")) ib -= 2;
    else return false;
    if (ib < ia + 3 || !jtok_is(t, t->toks.data[ib - 1], DTK_FUNC, "ordinal") ||
        !jtok_is(t, t->toks.data[ib - 2], DTK_PUNCT, "."))
        return false;
    u32 ea = ia, eb = ib - 2;
    trim_spaces(t, &ea, &eb);
    if (ea >= eb) return false;
    snprintf(cls_out, cls_cap, "%s", cls);
    snprintf(fld_out, fld_cap, "%s", fld);
    *enum_out = TokSlice{ ea, eb };
    return true;
}

// Rewrites one CS_SWITCH node `c` if it matches. Kept out of the recursive walk: the case map is ~25 KB and would
// otherwise sit in every recursion frame (64 levels overflowed the 1 MB decomp-worker stack).
__declspec(noinline) bool rewrite_enum_switch(CTree* t, const JavaIdiomCtx* ctx, u32 c) {
    char cls[128], fld[128];
    TokSlice enum_expr = {};
    if (!match_enum_switch_sel(t, JN(t, c).e[0], cls, sizeof(cls), fld, sizeof(fld), &enum_expr)) return false;
    EnumCaseEntry map[256];
    const u32 nm = scan_enum_switch_map(ctx->prog, cls, fld, map, ARRAY_COUNT(map));
    if (!nm) return false;
    // Verify every integer case in this switch has a mapping.
    u32 mapped_cases = 0;
    for (u32 cs = ct_first_live(t, c); cs != NONE; cs = ct_next_live(t, cs)) {
        if (JN(t, cs).kind != CS_CASE) continue;
        if (JN(t, cs).e[0] != NONE && jtok_is(t, t->toks.data[t->runs.data[JN(t, cs).e[0]].t0], DTK_KEYWORD, "default"))
            continue;
        i64 kv = 0;
        if (!match_int_case(t, cs, &kv)) return false;
        bool hit = false;
        for (u32 m = 0; m < nm && !hit; ++m) hit = map[m].val == kv;
        if (!hit) return false;
        ++mapped_cases;
    }
    if (!mapped_cases) return false;

    const u32 sfrom = ct_mark(t);
    append_slice(t, enum_expr.t0, enum_expr.t1);
    JN(t, c).e[0] = ct_run(t, sfrom);
    for (u32 cs = ct_first_live(t, c); cs != NONE; cs = ct_next_live(t, cs)) {
        i64 kv = 0;
        if (!match_int_case(t, cs, &kv)) continue;
        for (u32 m = 0; m < nm; ++m) {
            if (map[m].val != kv) continue;
            const u32 from = ct_mark(t);
            ct_tok(t, DTK_KEYWORD, "case");
            ct_tok(t, DTK_SPACE, " ");
            ct_tok(t, DTK_GLOBAL, map[m].name);
            ct_tok(t, DTK_PUNCT, ":");
            JN(t, cs).e[0] = ct_run(t, from);
            break;
        }
    }
    return true;
}

bool enum_switch_walk(CTree* t, const JavaIdiomCtx* ctx, u32 parent, u32 depth = 0) {
    if (depth > JI_MAX_DEPTH) return false;
    bool changed = false;
    for (u32 c = ct_first_live(t, parent); c != NONE; c = ct_next_live(t, c)) {
        changed |= enum_switch_walk(t, ctx, c, depth + 1);
        if (JN(t, c).kind == CS_SWITCH) changed |= rewrite_enum_switch(t, ctx, c);
    }
    return changed;
}

// =================================================================================================
// 6. Synthetic accessors (access$NNN)   (A.4.5)
// =================================================================================================

enum AccessorKind : u8 { ACC_NONE, ACC_GET_INST, ACC_GET_STAT, ACC_SET_INST, ACC_SET_STAT, ACC_CALL_INST, ACC_CALL_STAT };

struct AccessorInfo {
    u8 kind;
    char owner[96];
    char member[96];
};

void short_class_name(const char* raw, char* out, u32 cap) {
    if (!cap) return;
    out[0] = 0;
    if (!raw || !raw[0]) return;
    const char* s = raw;
    u32 len = (u32)strlen(raw);
    if (len >= 2 && s[0] == 'L' && s[len - 1] == ';') { ++s; len -= 2; }
    const char* last = s;
    for (u32 i = 0; i < len; ++i)
        if (s[i] == '/' || s[i] == '.') last = s + i + 1;
    snprintf(out, cap, "%.*s", (int)(s + len - last), last);
}

// Inspects a small synthetic static accessor method (`access$NNN`) in JVM or Dalvik bytecode.
bool inspect_accessor(const Program* prog, Rva target, AccessorInfo* out) {
    *out = {};
    if (!prog || !prog->img.vm || target == RVA_NONE) return false;
    const VmModule* mod = prog->img.vm;
    const u32 m = vm_method_starting(mod, target);
    if (m == VM_NONE || m >= mod->method_count) return false;
    const VmMethod& vm = mod->methods[m];
    if (!(vm.flags & 0x0008)) return false;                     // must be static
    const char* mname = vm_str(mod, vm.name);
    if (strncmp(mname, "access$", 7) != 0) return false;

    if (vm.isa == ISA_JVM) {
        const JvmClassInfo* ci = jvm_class_of_method(mod, m);
        if (!ci) return false;
        const u32 mi = jvm_method_index(ci, m);
        if (mi >= ci->cf.method_count) return false;
        const JvmMember& jm = ci->cf.methods[mi];
        if (!jm.code_len || jm.code_len > 32) return false;
        const u8* d = prog->img.mem + ci->base;
        const u8* code = d + jm.code_off;
        // Walk linear bytecode (no branches): find single field/method op.
        u8 main_op = 0;
        u16 main_idx = 0;
        u32 main_count = 0;
        for (u32 pc = 0; pc < jm.code_len;) {
            const u8 op = code[pc];
            if ((op >= 0x99 && op <= 0xAB) || op == 0xBF || (op >= 0xC6 && op <= 0xC9)) return false;
            u32 len = 1;
            if (op == 0x10 || op == 0x12 || (op >= 0x15 && op <= 0x19) || (op >= 0x36 && op <= 0x3A) || op == 0xBC) len = 2;
            else if (op == 0x11 || op == 0x13 || op == 0x14 || op == 0x84 || (op >= 0xB2 && op <= 0xB8) ||
                     op == 0xBB || op == 0xBD || op == 0xC0 || op == 0xC1) len = 3;
            else if (op == 0xB9 || op == 0xBA) len = 5;
            else if (op == 0xC4) return false;
            if (pc + len > jm.code_len) return false;
            if (op >= 0xB2 && op <= 0xB9) {
                main_op = op;
                main_idx = jvm_be16(code + pc + 1);
                ++main_count;
            }
            pc += len;
        }
        if (main_count != 1) return false;
        u16 cls, nm, ds;
        if (!jvm_cp_member(&ci->cf, d, main_idx, &cls, &nm, &ds)) return false;
        char craw[256];
        jvm_cp_str(&ci->cf, d, cls, craw, sizeof(craw));
        short_class_name(craw, out->owner, sizeof(out->owner));
        jvm_cp_str(&ci->cf, d, nm, out->member, sizeof(out->member));
        if (!out->member[0] || out->member[0] == '<') return false;
        if (main_op == 0xB4) out->kind = ACC_GET_INST;
        else if (main_op == 0xB2) out->kind = ACC_GET_STAT;
        else if (main_op == 0xB5) out->kind = ACC_SET_INST;
        else if (main_op == 0xB3) out->kind = ACC_SET_STAT;
        else if (main_op == 0xB8) out->kind = ACC_CALL_STAT;
        else out->kind = ACC_CALL_INST;
        return true;
    }

    if (vm.isa == ISA_DALVIK) {
        const DexModule* dm = dex_module(mod);
        const DexFile* df = dm ? dex_file_at(dm, mod, m, vm.code) : nullptr;
        if (!df || vm.code >= prog->img.mem_size || vm.code_size > prog->img.mem_size - vm.code || vm.code_size > 48)
            return false;
        const u8* p = prog->img.mem + vm.code;
        u16 main_op = 0;
        u32 main_idx = 0, main_count = 0;
        for (u32 off = 0; off < vm.code_size;) {
            DexInsn in;
            if (!dex_insn_parse(p + off, vm.code_size - off, &in) || !in.units) return false;
            const u16 op = in.op;
            if ((op >= 0x22 && op <= 0x3D) || (op >= 0x44 && op <= 0x51)) return false;
            if ((op >= 0x52 && op <= 0x72) || (op >= 0x74 && op <= 0x78)) {
                main_op = op;
                main_idx = in.index;
                ++main_count;
            }
            off += in.units * 2;
        }
        if (main_count != 1) return false;
        if (main_op >= 0x52 && main_op <= 0x6D) {
            DexFieldId fid;
            if (!dex_field_id(prog->img.mem, df, main_idx, &fid)) return false;
            char craw[256];
            dex_type_text(prog->img.mem, df, fid.class_idx, craw, sizeof(craw));
            short_class_name(craw, out->owner, sizeof(out->owner));
            dex_string_text(prog->img.mem, df, fid.name_idx, out->member, sizeof(out->member));
            if (main_op <= 0x58) out->kind = ACC_GET_INST;
            else if (main_op <= 0x5F) out->kind = ACC_SET_INST;
            else if (main_op <= 0x66) out->kind = ACC_GET_STAT;
            else out->kind = ACC_SET_STAT;
            return out->member[0] != 0;
        }
        DexMethodId mid;
        if (!dex_method_id(prog->img.mem, df, main_idx, &mid)) return false;
        char craw[256];
        dex_type_text(prog->img.mem, df, mid.class_idx, craw, sizeof(craw));
        short_class_name(craw, out->owner, sizeof(out->owner));
        dex_string_text(prog->img.mem, df, mid.name_idx, out->member, sizeof(out->member));
        if (!out->member[0] || out->member[0] == '<') return false;
        out->kind = (main_op == 0x71 || main_op == 0x77) ? ACC_CALL_STAT : ACC_CALL_INST;
        return true;
    }
    return false;
}

bool rewrite_accessors_in_run(CTree* t, const JavaIdiomCtx* ctx, u32* run_ptr) {
    if (*run_ptr == NONE) return false;
    const CRun orig = t->runs.data[*run_ptr];
    // Quick scan: does this run contain any DTK_FUNC with "access$"?
    bool has = false;
    for (u32 i = orig.t0; i < orig.t1; ++i) {
        if (t->toks.data[i].kind == DTK_FUNC && strstr(jtok_str(t, t->toks.data[i]), "access$")) { has = true; break; }
    }
    if (!has) return false;

    const u32 from = ct_mark(t);
    bool changed = false;
    for (u32 i = orig.t0; i < orig.t1;) {
        // Look for `[Owner .] access$NNN(...)`
        u32 fn_i = i;
        u32 span_start = i;
        if (i + 2 < orig.t1 && (t->toks.data[i].kind == DTK_TYPE || t->toks.data[i].kind == DTK_GLOBAL) &&
            jtok_is(t, t->toks.data[i + 1], DTK_PUNCT, ".") && t->toks.data[i + 2].kind == DTK_FUNC) {
            fn_i = i + 2;
        }
        const DcTok ft = t->toks.data[fn_i];
        if (ft.kind == DTK_FUNC && strstr(jtok_str(t, ft), "access$") && ft.ref != NONE && ft.ref != RVA_NONE &&
            fn_i + 1 < orig.t1 && jtok_is(t, t->toks.data[fn_i + 1], DTK_PUNCT, "(")) {
            const u32 cl = find_close_paren(t, fn_i + 1, orig.t1);
            AccessorInfo acc;
            if (cl < orig.t1 && inspect_accessor(ctx->prog, ft.ref, &acc)) {
                TokSlice args[16];
                const u32 na = split_args(t, fn_i + 2, cl, args, 16);
                bool ok = false;
                if (acc.kind == ACC_GET_INST && na == 1) {
                    append_slice(t, args[0].t0, args[0].t1);
                    ct_tok(t, DTK_PUNCT, ".");
                    ct_tok(t, DTK_GLOBAL, acc.member);
                    ok = true;
                } else if (acc.kind == ACC_GET_STAT && na == 0) {
                    ct_tok(t, DTK_TYPE, acc.owner);
                    ct_tok(t, DTK_PUNCT, ".");
                    ct_tok(t, DTK_GLOBAL, acc.member);
                    ok = true;
                } else if (acc.kind == ACC_SET_INST && na == 2) {
                    append_slice(t, args[0].t0, args[0].t1);
                    ct_tok(t, DTK_PUNCT, ".");
                    ct_tok(t, DTK_GLOBAL, acc.member);
                    ct_tok(t, DTK_SPACE, " ");
                    ct_tok(t, DTK_PUNCT, "=");
                    ct_tok(t, DTK_SPACE, " ");
                    append_slice(t, args[1].t0, args[1].t1);
                    ok = true;
                } else if (acc.kind == ACC_SET_STAT && na == 1) {
                    ct_tok(t, DTK_TYPE, acc.owner);
                    ct_tok(t, DTK_PUNCT, ".");
                    ct_tok(t, DTK_GLOBAL, acc.member);
                    ct_tok(t, DTK_SPACE, " ");
                    ct_tok(t, DTK_PUNCT, "=");
                    ct_tok(t, DTK_SPACE, " ");
                    append_slice(t, args[0].t0, args[0].t1);
                    ok = true;
                } else if (acc.kind == ACC_CALL_INST && na >= 1) {
                    append_slice(t, args[0].t0, args[0].t1);
                    ct_tok(t, DTK_PUNCT, ".");
                    ct_tok(t, DTK_FUNC, acc.member);
                    ct_tok(t, DTK_PUNCT, "(");
                    for (u32 a = 1; a < na; ++a) {
                        if (a > 1) { ct_tok(t, DTK_PUNCT, ","); ct_tok(t, DTK_SPACE, " "); }
                        append_slice(t, args[a].t0, args[a].t1);
                    }
                    ct_tok(t, DTK_PUNCT, ")");
                    ok = true;
                } else if (acc.kind == ACC_CALL_STAT) {
                    ct_tok(t, DTK_TYPE, acc.owner);
                    ct_tok(t, DTK_PUNCT, ".");
                    ct_tok(t, DTK_FUNC, acc.member);
                    ct_tok(t, DTK_PUNCT, "(");
                    for (u32 a = 0; a < na; ++a) {
                        if (a > 0) { ct_tok(t, DTK_PUNCT, ","); ct_tok(t, DTK_SPACE, " "); }
                        append_slice(t, args[a].t0, args[a].t1);
                    }
                    ct_tok(t, DTK_PUNCT, ")");
                    ok = true;
                }
                if (ok) {
                    changed = true;
                    i = cl + 1;
                    continue;
                }
            }
        }
        append_slice(t, span_start, span_start + 1);
        ++i;
    }
    if (changed) {
        *run_ptr = ct_run(t, from);
        return true;
    }
    t->toks.count = from;
    return false;
}

bool accessors_walk(CTree* t, const JavaIdiomCtx* ctx, u32 n, u32 depth = 0) {
    if (depth > JI_MAX_DEPTH || n == NONE) return false;
    bool changed = false;
    for (u32 i = 0; i < 3; ++i)
        changed |= rewrite_accessors_in_run(t, ctx, &JN(t, n).e[i]);
    for (u32 c = ct_first_live(t, n); c != NONE; c = ct_next_live(t, c))
        changed |= accessors_walk(t, ctx, c, depth + 1);
    return changed;
}

// =================================================================================================
// 7. Lambdas (__lambda(impl, captures...) -> (p0, p1) -> expr / Owner::method)   (A.4.5)
// =================================================================================================

// Counts parameters in a JVM/DEX method descriptor "(II)I".
u32 count_desc_params(const char* d, u8* wide_out, u32 cap) {
    if (!d || *d != '(') return 0;
    ++d;
    u32 n = 0;
    while (*d && *d != ')') {
        const char c = *d;
        while (*d == '[') ++d;
        if (*d == 'L') { while (*d && *d != ';') ++d; if (*d) ++d; }
        else if (*d) ++d;
        if (wide_out && n < cap) wide_out[n] = (c == 'J' || c == 'D') ? 1 : 0;
        ++n;
    }
    return n;
}

// Lightweight 1-block expression-only formatter for simple JVM `lambda$...` methods (returns true & fills `expr`).
bool inline_jvm_lambda_expr(const Program* prog, u32 vmm, const char* const* pnames, u32 np, char* expr, u32 cap) {
    const VmModule* mod = prog->img.vm;
    const JvmClassInfo* ci = jvm_class_of_method(mod, vmm);
    if (!ci) return false;
    const u32 mi = jvm_method_index(ci, vmm);
    if (mi >= ci->cf.method_count) return false;
    const JvmMember& jm = ci->cf.methods[mi];
    if (!jm.code_len || jm.code_len > 48 || jm.exc_count) return false;
    const u8* d = prog->img.mem + ci->base;
    const u8* code = d + jm.code_off;

    // Map local slot -> parameter name (accounting for category-2 slots).
    char slot_name[32][64] = {};
    u8 pwide[32] = {};
    const bool is_static = (jm.flags & JACC_STATIC) != 0;
    const u32 dnp = count_desc_params(vm_str(mod, mod->methods[vmm].sig), pwide, 32);
    u32 s = 0, pi = 0;
    if (!is_static && s < 32 && pi < np) { snprintf(slot_name[s++], 64, "%s", pnames[pi++]); }
    for (u32 i = 0; i < dnp && pi < np && s < 32; ++i, ++pi) {
        snprintf(slot_name[s], 64, "%s", pnames[pi]);
        s += pwide[i] ? 2 : 1;
    }

    char stk[16][256];
    u32 sp = 0;
    auto push = [&](const char* v) -> bool {
        if (sp >= 16) return false;
        snprintf(stk[sp++], 256, "%s", v);
        return true;
    };

    for (u32 pc = 0; pc < jm.code_len;) {
        const u8 op = code[pc];
        if (op == 0x00) { ++pc; continue; }
        if (op == 0x01) { if (!push("null")) return false; ++pc; continue; }
        if (op >= 0x02 && op <= 0x08) { char t[16]; snprintf(t, sizeof(t), "%d", (int)op - 3); if (!push(t)) return false; ++pc; continue; }
        if (op == 0x09 || op == 0x0A) { char t[16]; snprintf(t, sizeof(t), "%dL", (int)(op - 0x09)); if (!push(t)) return false; ++pc; continue; }
        if (op == 0x10 && pc + 2 <= jm.code_len) { char t[16]; snprintf(t, sizeof(t), "%d", (int)(i8)code[pc + 1]); if (!push(t)) return false; pc += 2; continue; }
        if (op == 0x11 && pc + 3 <= jm.code_len) { char t[16]; snprintf(t, sizeof(t), "%d", (int)(i16)jvm_be16(code + pc + 1)); if (!push(t)) return false; pc += 3; continue; }
        if (op >= 0x1A && op <= 0x2D) {
            const u32 sl = (op - 0x1A) % 4;
            if (!slot_name[sl][0] || !push(slot_name[sl])) return false;
            ++pc;
            continue;
        }
        if (op >= 0x15 && op <= 0x19 && pc + 2 <= jm.code_len) {
            const u32 sl = code[pc + 1];
            if (sl >= 32 || !slot_name[sl][0] || !push(slot_name[sl])) return false;
            pc += 2;
            continue;
        }
        if (op >= 0x60 && op <= 0x83) {
            if (op >= 0x74 && op <= 0x77) {                     // neg
                if (sp < 1) return false;
                char t[256];
                snprintf(t, sizeof(t), "-%s", stk[sp - 1]);
                snprintf(stk[sp - 1], 256, "%s", t);
                ++pc;
                continue;
            }
            static const char* const BIN_OPS[11] = { "+", "-", "*", "/", "%", nullptr, "<<", ">>", ">>>", "&", "|" };
            const char* sym = nullptr;
            if (op <= 0x73) sym = BIN_OPS[(op - 0x60) / 4];
            else if (op >= 0x78 && op <= 0x81) sym = BIN_OPS[6 + (op - 0x78) / 2];
            else if (op == 0x82 || op == 0x83) sym = "^";
            if (!sym || sp < 2) return false;
            char t[256];
            snprintf(t, sizeof(t), "%s %s %s", stk[sp - 2], sym, stk[sp - 1]);
            sp -= 2;
            if (!push(t)) return false;
            ++pc;
            continue;
        }
        if ((op == 0xB2 || op == 0xB4) && pc + 3 <= jm.code_len) {
            u16 c, nm, ds;
            if (!jvm_cp_member(&ci->cf, d, jvm_be16(code + pc + 1), &c, &nm, &ds)) return false;
            char fnm[64], own[64], craw[128], t[256];
            jvm_cp_str(&ci->cf, d, nm, fnm, sizeof(fnm));
            jvm_cp_str(&ci->cf, d, c, craw, sizeof(craw));
            short_class_name(craw, own, sizeof(own));
            if (op == 0xB2) snprintf(t, sizeof(t), "%s.%s", own, fnm);
            else { if (sp < 1) return false; snprintf(t, sizeof(t), "%s.%s", stk[--sp], fnm); }
            if (!push(t)) return false;
            pc += 3;
            continue;
        }
        if ((op == 0xB6 || op == 0xB7 || op == 0xB8 || op == 0xB9) && pc + (op == 0xB9 ? 5u : 3u) <= jm.code_len) {
            u16 c, nm, ds;
            if (!jvm_cp_member(&ci->cf, d, jvm_be16(code + pc + 1), &c, &nm, &ds)) return false;
            char mnm[64], dsc[256], craw[128], own[64];
            jvm_cp_str(&ci->cf, d, nm, mnm, sizeof(mnm));
            jvm_cp_str(&ci->cf, d, ds, dsc, sizeof(dsc));
            jvm_cp_str(&ci->cf, d, c, craw, sizeof(craw));
            short_class_name(craw, own, sizeof(own));
            if (mnm[0] == '<') return false;
            const u32 cnp = count_desc_params(dsc, nullptr, 0);
            const u32 need = cnp + (op == 0xB8 ? 0u : 1u);
            if (sp < need || cnp > 8) return false;
            char call[256];
            const u32 base = sp - need;
            u32 o = (u32)snprintf(call, sizeof(call), "%s.%s(", op == 0xB8 ? own : stk[base], mnm);
            if (o >= sizeof(call)) o = sizeof(call) - 1;
            for (u32 a = 0; a < cnp && o + 4 < sizeof(call); ++a) {
                const int w = snprintf(call + o, sizeof(call) - o, "%s%s", a ? ", " : "", stk[base + (op == 0xB8 ? 0 : 1) + a]);
                if (w > 0) o = o + (u32)w < sizeof(call) ? o + (u32)w : (u32)sizeof(call) - 1;
            }
            snprintf(call + o, sizeof(call) - o, ")");
            sp = base;
            const char* r = strchr(dsc, ')');
            const bool is_void = !r || r[1] == 'V';
            pc += (op == 0xB9 ? 5u : 3u);
            if (is_void) {
                if (pc < jm.code_len && code[pc] == 0xB1 && pc + 1 == jm.code_len) {
                    snprintf(expr, cap, "%s", call);
                    return true;
                }
                return false;
            }
            if (!push(call)) return false;
            continue;
        }
        if (op == 0xBE) {                                       // arraylength
            if (sp < 1) return false;
            char t[256];
            snprintf(t, sizeof(t), "%s.length", stk[sp - 1]);
            snprintf(stk[sp - 1], 256, "%s", t);
            ++pc;
            continue;
        }
        if (op >= 0xAC && op <= 0xB0 && pc + 1 == jm.code_len && sp == 1) {
            snprintf(expr, cap, "%s", stk[0]);
            return true;
        }
        return false;
    }
    return false;
}

bool rewrite_lambdas_in_run(CTree* t, const JavaIdiomCtx* ctx, u32* run_ptr) {
    if (*run_ptr == NONE) return false;
    const CRun orig = t->runs.data[*run_ptr];
    bool has = false;
    for (u32 i = orig.t0; i < orig.t1; ++i) {
        if (jtok_is(t, t->toks.data[i], DTK_FUNC, "__lambda")) { has = true; break; }
    }
    if (!has) return false;

    const u32 from = ct_mark(t);
    bool changed = false;
    for (u32 i = orig.t0; i < orig.t1;) {
        if (jtok_is(t, t->toks.data[i], DTK_FUNC, "__lambda") && i + 1 < orig.t1 &&
            jtok_is(t, t->toks.data[i + 1], DTK_PUNCT, "(")) {
            const u32 cl = find_close_paren(t, i + 1, orig.t1);
            if (cl < orig.t1) {
                TokSlice args[16];
                const u32 na = split_args(t, i + 2, cl, args, 16);
                if (na >= 1 && args[0].t0 < args[0].t1) {
                    // Find impl target token (skip optional leading '&').
                    u32 impl_i = args[0].t0;
                    if (jtok_is(t, t->toks.data[impl_i], DTK_PUNCT, "&") && impl_i + 1 < args[0].t1) ++impl_i;
                    const DcTok impl_tok = t->toks.data[impl_i];
                    const Rva target = impl_tok.ref;
                    const u32 ncap = na - 1;
                    char impl_raw[128];
                    snprintf(impl_raw, sizeof(impl_raw), "%s", jtok_str(t, impl_tok));

                    char owner[128] = "", mname[128] = "";
                    bool is_static = true, is_lambda = false, known = false;
                    u32 total_params = ncap;
                    u32 vmm = VM_NONE;

                    const VmModule* mod = ctx && ctx->prog ? ctx->prog->img.vm : nullptr;
                    if (mod && target != NONE && target != RVA_NONE) {
                        vmm = vm_method_starting(mod, target);
                        if (vmm != VM_NONE && vmm < mod->method_count) {
                            const VmMethod& vm = mod->methods[vmm];
                            is_static = (vm.flags & 0x0008) != 0;
                            snprintf(mname, sizeof(mname), "%s", vm_str(mod, vm.name));
                            if (vm.type < mod->type_count) {
                                char td[256];
                                vm_type_display(mod, vm.type, td, sizeof(td));
                                short_class_name(td, owner, sizeof(owner));
                            }
                            total_params = count_desc_params(vm_str(mod, vm.sig), nullptr, 0) + (is_static ? 0u : 1u);
                            known = true;
                        } else {
                            for (u32 r = 0; r < mod->ref_count; ++r) {
                                if (mod->refs[r].slot == target && mod->refs[r].kind == VREF_METHOD) {
                                    short_class_name(vm_str(mod, mod->refs[r].owner), owner, sizeof(owner));
                                    snprintf(mname, sizeof(mname), "%s", vm_str(mod, mod->refs[r].name));
                                    total_params = count_desc_params(vm_str(mod, mod->refs[r].sig), nullptr, 0);
                                    known = true;
                                    break;
                                }
                            }
                        }
                    }
                    if (!known) {
                        // Fallback: parse `Owner.method` from token text.
                        const char* txt = jtok_str(t, impl_tok);
                        const char* paren = strchr(txt, '(');
                        char clean[256];
                        snprintf(clean, sizeof(clean), "%.*s", paren ? (int)(paren - txt) : (int)strlen(txt), txt);
                        if (char* dot = strrchr(clean, '.')) {
                            *dot = 0;
                            short_class_name(clean, owner, sizeof(owner));
                            snprintf(mname, sizeof(mname), "%s", dot + 1);
                        } else {
                            snprintf(mname, sizeof(mname), "%s", clean);
                        }
                    }
                    is_lambda = strstr(mname, "lambda$") != nullptr || strstr(mname, "$lambda") != nullptr;

                    // Case 1: Method reference (`Owner::method`, `Owner::new`, or bound `cap0::method`).
                    if (!is_lambda && mname[0] && (ncap == 0 || (!is_static && ncap == 1))) {
                        const bool is_ctor = !strcmp(mname, "<init>") || !strcmp(mname, "init");
                        if (ncap == 1) {
                            append_slice(t, args[1].t0, args[1].t1);
                        } else if (owner[0]) {
                            ct_tok(t, DTK_TYPE, owner);
                        } else {
                            ct_tok(t, DTK_TYPE, "this");
                        }
                        ct_tok(t, DTK_PUNCT, "::");
                        ct_tok(t, is_ctor ? DTK_KEYWORD : DTK_FUNC, is_ctor ? "new" : mname, target);
                        changed = true;
                        i = cl + 1;
                        continue;
                    }

                    // Case 2: Lambda expression `(p0, p1) -> body` (inline simple JVM body, else call impl).
                    const u32 nlp = total_params > ncap ? total_params - ncap : 0;
                    const u32 emit_p = nlp < 8 ? nlp : 8;
                    char pbuf[16][32];
                    const char* pnames[16];
                    u32 all_p = 0;
                    for (u32 c = 0; c < ncap && all_p < 16; ++c) {
                        // Render capture text for inline substitution when simple (single token).
                        if (args[1 + c].t1 - args[1 + c].t0 == 1) {
                            snprintf(pbuf[all_p], sizeof(pbuf[all_p]), "%s", jtok_str(t, t->toks.data[args[1 + c].t0]));
                        } else {
                            snprintf(pbuf[all_p], sizeof(pbuf[all_p]), "cap%u", c);
                        }
                        pnames[all_p] = pbuf[all_p];
                        ++all_p;
                    }
                    for (u32 p = 0; p < emit_p && all_p < 16; ++p) {
                        snprintf(pbuf[all_p], sizeof(pbuf[all_p]), "p%u", p);
                        pnames[all_p] = pbuf[all_p];
                        ++all_p;
                    }

                    // Parameter list: `()`, `p0`, or `(p0, p1)`
                    if (emit_p == 1) {
                        ct_tok(t, DTK_PARAM, pnames[ncap]);
                    } else {
                        ct_tok(t, DTK_PUNCT, "(");
                        for (u32 p = 0; p < emit_p; ++p) {
                            if (p) { ct_tok(t, DTK_PUNCT, ","); ct_tok(t, DTK_SPACE, " "); }
                            ct_tok(t, DTK_PARAM, pnames[ncap + p]);
                        }
                        ct_tok(t, DTK_PUNCT, ")");
                    }
                    ct_tok(t, DTK_SPACE, " ");
                    ct_tok(t, DTK_PUNCT, "->");
                    ct_tok(t, DTK_SPACE, " ");

                    // Try single-expression inlining for simple JVM lambda$ methods (when all captures are single tokens).
                    bool caps_simple = true;
                    for (u32 c = 0; c < ncap; ++c)
                        if (args[1 + c].t1 - args[1 + c].t0 != 1) caps_simple = false;
                    char inl_expr[256];
                    if (is_lambda && caps_simple && ctx && ctx->prog && vmm != VM_NONE &&
                        mod->methods[vmm].isa == ISA_JVM &&
                        inline_jvm_lambda_expr(ctx->prog, vmm, pnames, all_p, inl_expr, sizeof(inl_expr))) {
                        ct_tok(t, DTK_VAR, inl_expr);
                    } else {
                        if (owner[0] && is_static) {
                            ct_tok(t, DTK_TYPE, owner);
                            ct_tok(t, DTK_PUNCT, ".");
                            ct_tok(t, DTK_FUNC, mname[0] ? mname : impl_raw, target);
                        } else if (!is_static && ncap >= 1) {
                            append_slice(t, args[1].t0, args[1].t1);
                            ct_tok(t, DTK_PUNCT, ".");
                            ct_tok(t, DTK_FUNC, mname[0] ? mname : impl_raw, target);
                        } else {
                            append_slice(t, impl_i, args[0].t1);
                        }
                        ct_tok(t, DTK_PUNCT, "(");
                        const u32 c0 = (!is_static && ncap >= 1) ? 1u : 0u;
                        u32 out_a = 0;
                        for (u32 c = c0; c < ncap; ++c) {
                            if (out_a++) { ct_tok(t, DTK_PUNCT, ","); ct_tok(t, DTK_SPACE, " "); }
                            append_slice(t, args[1 + c].t0, args[1 + c].t1);
                        }
                        for (u32 p = 0; p < emit_p; ++p) {
                            if (out_a++) { ct_tok(t, DTK_PUNCT, ","); ct_tok(t, DTK_SPACE, " "); }
                            ct_tok(t, DTK_PARAM, pnames[ncap + p]);
                        }
                        ct_tok(t, DTK_PUNCT, ")");
                    }
                    changed = true;
                    i = cl + 1;
                    continue;
                }
            }
        }
        append_slice(t, i, i + 1);
        ++i;
    }
    if (changed) {
        *run_ptr = ct_run(t, from);
        return true;
    }
    t->toks.count = from;
    return false;
}

bool lambdas_walk(CTree* t, const JavaIdiomCtx* ctx, u32 n, u32 depth = 0) {
    if (depth > JI_MAX_DEPTH || n == NONE) return false;
    bool changed = false;
    for (u32 i = 0; i < 3; ++i)
        changed |= rewrite_lambdas_in_run(t, ctx, &JN(t, n).e[i]);
    for (u32 c = ct_first_live(t, n); c != NONE; c = ct_next_live(t, c))
        changed |= lambdas_walk(t, ctx, c, depth + 1);
    return changed;
}

}  // namespace

bool ct_java_synchronized(CTree* t) {
    if (!t || t->il || t->body == NONE) return false;
    return sync_walk(t, t->body);
}

bool ct_java_finally(CTree* t) {
    if (!t || t->il || t->body == NONE) return false;
    return finally_walk(t, t->body);
}

bool ct_java_try_with_resources(CTree* t) {
    if (!t || t->il || t->body == NONE) return false;
    return twr_walk(t, t->body);
}

bool ct_java_string_switch(CTree* t) {
    if (!t || t->il || t->body == NONE) return false;
    return str_switch_walk(t, t->body);
}

bool ct_java_enum_switch(CTree* t, const JavaIdiomCtx* ctx) {
    if (!t || t->il || t->body == NONE || !ctx || !ctx->prog || !ctx->prog->img.vm) return false;
    return enum_switch_walk(t, ctx, t->body);
}

bool ct_java_accessors(CTree* t, const JavaIdiomCtx* ctx) {
    if (!t || t->il || t->body == NONE || !ctx || !ctx->prog || !ctx->prog->img.vm) return false;
    return accessors_walk(t, ctx, t->body);
}

bool ct_java_lambdas(CTree* t, const JavaIdiomCtx* ctx) {
    if (!t || t->il || t->body == NONE) return false;
    return lambdas_walk(t, ctx, t->body);
}

bool ct_java_idioms(CTree* t, const JavaIdiomCtx* ctx) {
    if (!t || t->il || t->body == NONE) return false;
    bool any = false;
    if (ctx && ctx->prog && ctx->prog->img.vm) any |= ct_java_accessors(t, ctx);
    for (u32 round = 0; round < 4; ++round) {
        bool step = false;
        step |= ct_java_synchronized(t);
        step |= ct_java_finally(t);
        step |= ct_java_try_with_resources(t);
        any |= step;
        if (!step) break;
    }
    any |= ct_java_string_switch(t);
    if (ctx && ctx->prog && ctx->prog->img.vm) any |= ct_java_enum_switch(t, ctx);
    any |= ct_java_lambdas(t, ctx);
    return any;
}
