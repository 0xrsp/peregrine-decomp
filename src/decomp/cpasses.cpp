// Readability passes over the statement tree (PLAN.md §6.6 "Output passes"). Each one only restructures what the
// structurer produced; none reorders or drops side effects:
//   gotos    - a goto to the next statement goes; a goto to a short path end (`return x`, a call that does not
//              return) becomes that statement; the only goto to code nothing falls into gets that code (a few
//              statements ending the path); `if (c) goto L; A; L:` becomes `if (!c) { A }` when nothing else jumps
//              into A; code after a jump that no label makes reachable is dropped. Never across a try boundary.
//   temps    - v = x; return v;  ->  return x;
//   dead     - assignments (without calls) to variables nothing else in the output reads
//   loops    - for (;;) { if (c) break; ... } -> while (!c), `i = a; while (c) { ...; i += k; }` -> for (i = a; c; i += k)
//              (no `continue` of that loop: in a for it would run the step)
//   ternary  - if (c) v = a; else v = b;  ->  v = c ? a : b  (also returns), short and not nested
//   guard    - if (c) { ...; return; } else { B }  ->  if (c) { ...; return; } B; the mirrored early exit; and
//              if (c) { BIG; return x; } return y;  ->  if (!c) return y; BIG; return x;
//   else-if  - else { if ... } printed as `else if`
#include "decomp/ctree.h"
#include <string.h>

namespace {
constexpr u32 TERNARY_MAX_CHARS = 90;
}  // namespace

static CNode& N(CTree* t, u32 n) { return t->nodes.data[n]; }

static bool ends_path(const CTree* t, u32 n);

// The block's last statement leaves it (return / goto / break / continue / a call that does not return, or an
// if / else whose both arms do).
static bool block_ends(const CTree* t, u32 parent) {
    const u32 last = ct_last_live(t, parent);
    if (last == NONE) return false;
    const CNode& c = t->nodes.data[last];
    if (c.kind == CS_ELSE) {
        const u32 i = ct_prev_live(t, last);
        return i != NONE && t->nodes.data[i].kind == CS_IF && block_ends(t, i) && block_ends(t, last);
    }
    if (c.kind == CS_BLOCK) return block_ends(t, last);
    return ends_path(t, last);
}

static bool ends_path(const CTree* t, u32 n) {
    const CNode& c = t->nodes.data[n];
    if (c.kind == CS_RETURN || c.kind == CS_GOTO || c.kind == CS_BREAK || c.kind == CS_CONTINUE) return true;
    return c.kind == CS_STMT && (c.flags & CSF_NORET);
}

static u32 tree_size(const CTree* t, u32 n) {
    u32 s = 1;
    for (u32 c = ct_first_live(t, n); c != NONE; c = ct_next_live(t, c)) s += tree_size(t, c);
    return s;
}

// ---- labels / gotos ----

namespace {
struct Labels {
    Vec<u32> refs;                  // per block: live gotos targeting it
    Vec<u32> label;                 // per block: its label node, NONE
    Vec<u32> gotos;                 // goto nodes
    Vec<u32> pre, post;             // preorder numbering of live nodes
    u32 counter;
};
}  // namespace

static void grow(Vec<u32>* v, u32 n, u8 fill) {
    if (n <= v->count) return;
    const u32 old = v->count;
    vec_reserve(v, n);
    memset(v->data + old, fill, (n - old) * sizeof(u32));
    v->count = n;
}

static void count_refs(CTree* t, Labels* L, u32 n) {
    L->pre.data[n] = L->counter++;
    for (u32 c = ct_first_live(t, n); c != NONE; c = ct_next_live(t, c)) {
        const CNode& cn = t->nodes.data[c];
        if (cn.kind == CS_GOTO && cn.target != NONE) {
            grow(&L->refs, cn.target + 1, 0);
            ++L->refs.data[cn.target];
            vec_push(&L->gotos, c);
        }
        if (cn.kind == CS_LABEL && cn.target != NONE) {
            grow(&L->label, cn.target + 1, 0xFF);
            L->label.data[cn.target] = c;
        }
        count_refs(t, L, c);
    }
    L->post.data[n] = L->counter;
}

static void labels_build(CTree* t, Labels* L) {
    L->refs.count = L->label.count = L->gotos.count = 0;
    const u32 nn = t->nodes.count;
    vec_reserve(&L->pre, nn + 1);
    vec_reserve(&L->post, nn + 1);
    L->pre.count = L->post.count = nn;
    memset(L->pre.data, 0xFF, nn * sizeof(u32));
    memset(L->post.data, 0xFF, nn * sizeof(u32));
    L->counter = 0;
    count_refs(t, L, t->root);
}

static bool attached(const CTree* t, u32 n) {
    while (n != NONE && n != t->root) n = t->nodes.data[n].parent;
    return n == t->root;
}

static u32 label_of(const CTree* t, const Labels* L, u32 block) {
    if (block >= L->label.count) return NONE;
    const u32 n = L->label.data[block];
    return n != NONE && attached(t, n) ? n : NONE;
}

static u32 refs_of(const Labels* L, u32 block) { return block < L->refs.count ? L->refs.data[block] : 0; }

static bool targeted(const CTree* t, const Labels* L, u32 n) {
    const CNode& c = t->nodes.data[n];
    return c.kind == CS_LABEL && refs_of(L, c.target) > 0;
}

// Drops statements after a path end up to the next label some goto still targets. Returns true when anything went.
static bool drop_unreachable(CTree* t, const Labels* L, u32 parent) {
    bool changed = false;
    bool dead = false;
    for (u32 c = t->nodes.data[parent].first; c != NONE;) {
        const u32 nx = t->nodes.data[c].next;
        const CNode& cn = t->nodes.data[c];
        if (dead && targeted(t, L, c)) dead = false;
        // a label / case entry keeps what follows reachable; else / handler belong to their if / try
        if (dead && (cn.kind == CS_CASE || cn.kind == CS_ELSE || cn.kind == CS_HANDLER)) dead = false;
        if (dead) {
            ct_unlink(t, c);
            changed = true;
        } else {
            changed |= drop_unreachable(t, L, c);
            if (ends_path(t, c)) dead = true;
            else if (cn.kind == CS_ELSE && block_ends(t, c)) {
                const u32 i = ct_prev_live(t, c);
                if (i != NONE && block_ends(t, i)) dead = true;
            }
        }
        c = nx;
    }
    return changed;
}

// Label nodes that no goto targets any more.
static void drop_labels(CTree* t, const Labels* L, u32 parent) {
    for (u32 c = t->nodes.data[parent].first; c != NONE;) {
        const u32 nx = t->nodes.data[c].next;
        if (t->nodes.data[c].kind == CS_LABEL && !targeted(t, L, c)) ct_unlink(t, c);
        else drop_labels(t, L, c);
        c = nx;
    }
}

// The live node a label leads to (skipping further labels).
static u32 after_label(const CTree* t, u32 label) {
    u32 n = ct_next_live(t, label);
    while (n != NONE && t->nodes.data[n].kind == CS_LABEL) n = ct_next_live(t, n);
    return n;
}

static u32 copy_node(CTree* t, u32 n) {
    const u32 c = ct_new(t, t->nodes.data[n].kind);
    CNode& d = t->nodes.data[c];
    const CNode& s = t->nodes.data[n];
    d.flags = s.flags & ~CSF_DECL;
    for (u32 i = 0; i < 3; ++i) d.e[i] = s.e[i];
    d.tail = s.tail;
    d.var = s.var;
    d.target = s.target;
    d.lo = s.lo;
    d.hi = s.hi;
    return c;
}

// No goto from outside the siblings [lo, hi) of `parent` (hi NONE: to the end) jumps to a label inside them.
static bool closed_range(const CTree* t, const Labels* L, u32 lo, u32 hi, u32 parent) {
    const u32 a = L->pre.data[lo];
    const u32 b = hi != NONE ? L->pre.data[hi] : L->post.data[parent];
    if (a == NONE || b == NONE) return false;
    for (u32 i = 0; i < L->gotos.count; ++i) {
        const u32 g = L->gotos.data[i];
        if (L->pre.data[g] >= a && L->pre.data[g] < b) continue;
        if (!attached(t, g)) continue;
        const u32 lab = label_of(t, L, t->nodes.data[g].target);
        if (lab != NONE && L->pre.data[lab] != NONE && L->pre.data[lab] >= a && L->pre.data[lab] < b) return false;
    }
    return true;
}

// The innermost try / handler body holding node n (NONE: none). Code only moves between places with the same one.
static u32 eh_owner(const CTree* t, u32 n) {
    for (u32 p = t->nodes.data[n].parent; p != NONE; p = t->nodes.data[p].parent)
        if (t->nodes.data[p].kind == CS_TRY || t->nodes.data[p].kind == CS_HANDLER) return p;
    return NONE;
}

// A short statement that ends the path (a return, a call that does not return): a goto to it can be the statement
// itself (the jump would run exactly that).
static bool copyable_end(const CTree* t, u32 n) {
    const CNode& c = t->nodes.data[n];
    if (c.kind == CS_RETURN) return ct_run_chars(t, c.e[0]) <= 60;
    return c.kind == CS_STMT && (c.flags & CSF_NORET) && ct_run_chars(t, c.e[0]) + ct_run_chars(t, c.e[2]) <= 60;
}

static bool gotos(CTree* t, Labels* L, u32 parent) {
    bool changed = false;
    for (u32 c = ct_first_live(t, parent); c != NONE;) {
        u32 nx = ct_next_live(t, c);
        changed |= gotos(t, L, c);
        CNode& cn = N(t, c);
        if (cn.kind == CS_GOTO && cn.target != NONE) {
            // goto the very next statement
            if (nx != NONE && N(t, nx).kind == CS_LABEL && N(t, nx).target == cn.target) {
                ct_unlink(t, c);
                changed = true;
                c = nx;
                continue;
            }
            // the only goto to code nothing falls into, that ends the path in a few statements: that code moves here
            u32 lab = label_of(t, L, cn.target);
            if (lab != NONE && eh_owner(t, lab) != eh_owner(t, c)) lab = NONE;          // across a try boundary
            const u32 before = lab != NONE ? ct_prev_live(t, lab) : NONE;
            if (lab != NONE && refs_of(L, cn.target) == 1 && before != NONE && ends_path(t, before)) {
                u32 seq[4], n = 0;
                bool ok = false;
                for (u32 x = ct_next_live(t, lab); x != NONE && n < 4; x = ct_next_live(t, x)) {
                    const u8 k = N(t, x).kind;
                    if (x == c || (k != CS_STMT && k != CS_RETURN && k != CS_GOTO)) break;
                    seq[n++] = x;
                    if (ends_path(t, x)) { ok = true; break; }
                }
                if (ok) {
                    for (u32 i = 0; i < n; ++i) {
                        ct_unlink(t, seq[i]);
                        ct_insert_before(t, c, seq[i]);
                    }
                    ct_unlink(t, c);
                    changed = true;
                    c = nx;
                    continue;
                }
            }
            // goto a `return x;`: the return itself
            const u32 dst = lab != NONE ? after_label(t, lab) : NONE;
            if (dst != NONE && copyable_end(t, dst)) {
                const u32 r = copy_node(t, dst);
                ct_insert_before(t, c, r);
                ct_unlink(t, c);
                changed = true;
                c = nx;
                continue;
            }
        }
        // if (c) goto L; A...; L:   ->   if (!c) { A... }
        if (cn.kind == CS_IF && cn.e[1] != NONE && ct_live_count(t, c) == 1) {
            const u32 g = ct_first_live(t, c);
            const bool has_else = nx != NONE && N(t, nx).kind == CS_ELSE;
            if (!has_else && N(t, g).kind == CS_GOTO && N(t, g).target != NONE) {
                u32 lab = NONE;
                for (u32 x = nx; x != NONE && lab == NONE; x = ct_next_live(t, x))
                    if (N(t, x).kind == CS_LABEL && N(t, x).target == N(t, g).target) lab = x;
                if (lab != NONE && nx != lab && closed_range(t, L, nx, lab, parent)) {
                    ct_unlink(t, g);
                    const u32 e0 = cn.e[0];
                    N(t, c).e[0] = N(t, c).e[1];
                    N(t, c).e[1] = e0;
                    for (u32 x = nx; x != lab;) {
                        const u32 xn = ct_next_live(t, x);
                        ct_unlink(t, x);
                        ct_append(t, c, x);
                        x = xn;
                    }
                    changed = true;
                    nx = lab;
                } else if (lab != NONE && nx == lab && !ct_run_has_call(t, cn.e[0])) {
                    ct_unlink(t, c);            // if (c) goto L; L:
                    changed = true;
                }
            }
        }
        c = nx;
    }
    return changed;
}

// ---- loops ----

// A continue that belongs to loop `loop` (not to a nested loop).
static bool has_own_continue(const CTree* t, u32 n) {
    for (u32 c = ct_first_live(t, n); c != NONE; c = ct_next_live(t, c)) {
        const u8 k = t->nodes.data[c].kind;
        if (k == CS_CONTINUE) return true;
        if (k == CS_WHILE || k == CS_DO || k == CS_FOR) continue;
        if (has_own_continue(t, c)) return true;
    }
    return false;
}

// Numbers and operators only (no variables, names, calls or memory).
static bool const_run(const CTree* t, u32 run) {
    if (run == NONE) return false;
    const CRun& r = t->runs.data[run];
    for (u32 i = r.t0; i < r.t1; ++i) {
        const u8 k = t->toks.data[i].kind;
        if (k != DTK_NUMBER && k != DTK_PUNCT && k != DTK_SPACE && k != DTK_TYPE) return false;
    }
    return !ct_run_reads_memory(t, run);
}

static u32 cat_runs(CTree* t, const u32* runs, u32 n) {
    const u32 from = ct_mark(t);
    for (u32 i = 0; i < n; ++i) {
        if (runs[i] == NONE) continue;
        const CRun r = t->runs.data[runs[i]];
        if (!vec_reserve(&t->toks, t->toks.count + (r.t1 - r.t0) + 1)) return NONE;
        for (u32 k = r.t0; k < r.t1; ++k) t->toks.data[t->toks.count++] = t->toks.data[k];
    }
    return ct_run(t, from);
}

static void widen(CNode& d, Rva lo, Rva hi) {
    if (lo == RVA_NONE) return;
    if (d.lo == RVA_NONE || lo < d.lo) d.lo = lo;
    if (hi > d.hi) d.hi = hi;
}

static bool loops(CTree* t, u32 parent) {
    bool changed = false;
    for (u32 c = ct_first_live(t, parent); c != NONE; c = ct_next_live(t, c)) {
        changed |= loops(t, c);
        CNode& cn = N(t, c);
        // for (;;) { if (c) break; ... }  ->  while (!c) { ... }
        if (cn.kind == CS_FOR && cn.e[0] == NONE && cn.e[1] == NONE && cn.e[2] == NONE) {
            const u32 i = ct_first_live(t, c);
            if (i != NONE && N(t, i).kind == CS_IF && N(t, i).e[1] != NONE && ct_live_count(t, i) == 1 &&
                N(t, ct_first_live(t, i)).kind == CS_BREAK) {
                const u32 nx = ct_next_live(t, i);
                if (nx == NONE || N(t, nx).kind != CS_ELSE) {
                    N(t, c).kind = CS_WHILE;
                    N(t, c).e[0] = N(t, i).e[1];
                    N(t, c).e[1] = N(t, i).e[0];
                    N(t, c).lo = N(t, i).lo;
                    N(t, c).hi = N(t, i).hi;
                    ct_unlink(t, i);
                    changed = true;
                }
            }
        }
        // i = a; while (cond(i)) { ...; i += k; }  ->  for (i = a; cond(i); i += k)
        if (cn.kind == CS_WHILE && cn.e[0] != NONE) {
            const u32 step = ct_last_live(t, c);
            if (step == NONE || step == ct_first_live(t, c)) continue;
            const CNode& st = N(t, step);
            const u32 v = st.var;
            if (st.kind != CS_STMT || !(st.flags & CSF_STEP) || v == NONE || st.tail != NONE) continue;
            // the init: an assignment of the step's variable shortly before, the statements in between leave it alone
            u32 init = ct_prev_live(t, c);
            for (u32 k = 0; k < 3 && init != NONE; ++k) {
                const CNode& x = N(t, init);
                if (x.kind == CS_STMT && (x.flags & CSF_SET) && x.var == v) break;
                if (x.kind != CS_STMT || ct_node_has_var(t, init, v) || x.tail != NONE) { init = NONE; break; }
                init = ct_prev_live(t, init);
                if (k == 2) init = NONE;
            }
            if (init == NONE) continue;
            const CNode& in = N(t, init);
            if (in.kind != CS_STMT || !(in.flags & CSF_SET) || in.var != v || in.tail != NONE) continue;
            // moved past other statements, the initializer must not depend on what they do: a constant only
            if (ct_next_live(t, init) != c && !const_run(t, in.e[2])) continue;
            if (!ct_run_has_var(t, cn.e[0], v) || has_own_continue(t, c)) continue;
            const u32 before_step = ct_prev_live(t, step);
            if (before_step != NONE && N(t, before_step).kind == CS_LABEL) continue;
            const u32 ir[3] = { in.e[0], in.e[1], in.e[2] };
            const u32 sr[3] = { st.e[0], st.e[1], st.e[2] };
            const u32 e0 = cat_runs(t, ir, 3), e2 = cat_runs(t, sr, 3);
            CNode& w = N(t, c);
            w.kind = CS_FOR;
            w.e[1] = w.e[0];
            w.e[0] = e0;
            w.e[2] = e2;
            w.var = ct_run_has_var(t, N(t, init).e[2], v) ? NONE : v;
            widen(w, N(t, init).lo, N(t, init).hi);
            widen(w, N(t, step).lo, N(t, step).hi);
            ct_unlink(t, init);
            ct_unlink(t, step);
            changed = true;
        }
    }
    return changed;
}

// ---- ternaries ----

// `x` parenthesized when its outermost operator binds looser than `max`.
static void put_operand(CTree* t, u32 run, int max) {
    const bool p = ct_run_prec(t, run) > max;
    if (p) ct_tok(t, DTK_PUNCT, "(");
    const CRun r = t->runs.data[run];
    if (!vec_reserve(&t->toks, t->toks.count + (r.t1 - r.t0) + 1)) return;
    for (u32 k = r.t0; k < r.t1; ++k) t->toks.data[t->toks.count++] = t->toks.data[k];
    if (p) ct_tok(t, DTK_PUNCT, ")");
}

static u32 ternary_run(CTree* t, u32 cond, u32 a, u32 b) {
    const u32 from = ct_mark(t);
    put_operand(t, cond, 12);
    ct_tok(t, DTK_SPACE, " ");
    ct_tok(t, DTK_PUNCT, "?");
    ct_tok(t, DTK_SPACE, " ");
    put_operand(t, a, 12);
    ct_tok(t, DTK_SPACE, " ");
    ct_tok(t, DTK_PUNCT, ":");
    ct_tok(t, DTK_SPACE, " ");
    put_operand(t, b, 12);
    return ct_run(t, from);
}

static bool short_enough(const CTree* t, u32 cond, u32 a, u32 b) {
    if (ct_run_prec(t, a) >= 13 || ct_run_prec(t, b) >= 13 || ct_run_prec(t, cond) >= 13) return false;   // no nesting
    return ct_run_chars(t, cond) + ct_run_chars(t, a) + ct_run_chars(t, b) <= TERNARY_MAX_CHARS;
}

static bool ternaries(CTree* t, u32 parent) {
    bool changed = false;
    for (u32 c = ct_first_live(t, parent); c != NONE; c = ct_next_live(t, c)) {
        changed |= ternaries(t, c);
        if (N(t, c).kind != CS_IF || ct_live_count(t, c) != 1) continue;
        const u32 els = ct_next_live(t, c);
        const u32 a = ct_first_live(t, c);
        const CNode& an = N(t, a);
        if (els != NONE && N(t, els).kind == CS_ELSE && ct_live_count(t, els) == 1) {
            const u32 b = ct_first_live(t, els);
            const CNode& bn = N(t, b);
            // if (c) v = a; else v = b;
            if (an.kind == CS_STMT && bn.kind == CS_STMT && (an.flags & CSF_SET) && (bn.flags & CSF_SET) && an.var == bn.var &&
                an.var != NONE && an.tail == NONE && bn.tail == NONE && an.e[2] != NONE && bn.e[2] != NONE &&
                short_enough(t, N(t, c).e[0], an.e[2], bn.e[2])) {
                const u32 r = ternary_run(t, N(t, c).e[0], N(t, a).e[2], N(t, b).e[2]);
                const u32 s = copy_node(t, a);
                N(t, s).e[2] = r;
                N(t, s).flags &= ~(CSF_STEP);
                widen(N(t, s), N(t, c).lo, N(t, c).hi);
                widen(N(t, s), N(t, b).lo, N(t, b).hi);
                if (ct_run_has_call(t, r)) N(t, s).flags |= CSF_IMPURE;
                ct_insert_before(t, c, s);
                ct_unlink(t, els);
                ct_unlink(t, c);
                changed = true;
                c = s;
                continue;
            }
            // if (c) return a; else return b;
            if (an.kind == CS_RETURN && bn.kind == CS_RETURN && an.e[0] != NONE && bn.e[0] != NONE &&
                short_enough(t, N(t, c).e[0], an.e[0], bn.e[0])) {
                const u32 r = ternary_run(t, N(t, c).e[0], N(t, a).e[0], N(t, b).e[0]);
                const u32 s = copy_node(t, a);
                N(t, s).e[0] = r;
                widen(N(t, s), N(t, c).lo, N(t, c).hi);
                widen(N(t, s), N(t, b).lo, N(t, b).hi);
                ct_insert_before(t, c, s);
                ct_unlink(t, els);
                ct_unlink(t, c);
                changed = true;
                c = s;
                continue;
            }
        }
        // if (c) return a; return b;
        if (els != NONE && an.kind == CS_RETURN && N(t, els).kind == CS_RETURN && an.e[0] != NONE && N(t, els).e[0] != NONE &&
            !ct_run_has_call(t, an.e[0]) && !ct_run_has_call(t, N(t, els).e[0]) &&
            short_enough(t, N(t, c).e[0], an.e[0], N(t, els).e[0])) {
            const u32 r = ternary_run(t, N(t, c).e[0], N(t, a).e[0], N(t, els).e[0]);
            const u32 s = copy_node(t, els);
            N(t, s).e[0] = r;
            widen(N(t, s), N(t, c).lo, N(t, c).hi);
            widen(N(t, s), N(t, a).lo, N(t, a).hi);
            ct_insert_before(t, c, s);
            ct_unlink(t, els);
            ct_unlink(t, c);
            changed = true;
            c = s;
        }
    }
    return changed;
}

// ---- guard clauses / else after a jump ----

static void swap_arms(CTree* t, u32 i, u32 e) {
    // the then- and else-children trade places, the condition is negated
    const u32 tmp = ct_new(t, CS_BLOCK);
    ct_move_children(t, i, tmp, NONE);
    ct_move_children(t, e, i, NONE);
    ct_move_children(t, tmp, e, NONE);
    const u32 e0 = N(t, i).e[0];
    N(t, i).e[0] = N(t, i).e[1];
    N(t, i).e[1] = e0;
}

static bool guards(CTree* t, u32 parent) {
    bool changed = false;
    for (u32 c = ct_first_live(t, parent); c != NONE; c = ct_next_live(t, c)) {
        changed |= guards(t, c);
        if (N(t, c).kind != CS_IF) continue;
        const u32 els = ct_next_live(t, c);
        // if (c) { ...; return x; } return y;  ->  if (!c) return y; ...; return x;   (return early)
        if (els != NONE && N(t, els).kind != CS_ELSE && N(t, c).e[1] != NONE && ends_path(t, els) && copyable_end(t, els) &&
            block_ends(t, c) && tree_size(t, c) > 3) {
            ct_unlink(t, els);
            ct_move_children(t, c, parent, c);
            ct_append(t, c, els);
            const u32 e0 = N(t, c).e[0];
            N(t, c).e[0] = N(t, c).e[1];
            N(t, c).e[1] = e0;
            changed = true;
            continue;
        }
        if (els == NONE || N(t, els).kind != CS_ELSE) continue;
        const bool te = block_ends(t, c), ee = block_ends(t, els);
        // the early exit first: the shorter arm when only the else arm leaves
        if (!te && ee && N(t, c).e[1] != NONE && tree_size(t, els) <= tree_size(t, c)) {
            swap_arms(t, c, els);
            changed = true;
        } else if (!te) {
            continue;
        }
        if (!block_ends(t, c)) continue;
        // if (c) { ...; return; } else { B }  ->  if (c) { ...; return; } B
        ct_move_children(t, els, parent, els);
        ct_unlink(t, els);
        changed = true;
    }
    return changed;
}

// ---- temporaries / dead assignments ----

// v = x; return v;  ->  return x;  (the return ends the path: nothing else reads that v)
static bool return_temps(CTree* t, u32 parent) {
    bool changed = false;
    for (u32 c = ct_first_live(t, parent); c != NONE;) {
        const u32 nx = ct_next_live(t, c);
        changed |= return_temps(t, c);
        const CNode& s = N(t, c);
        if (nx != NONE && s.kind == CS_STMT && (s.flags & CSF_SET) && !(s.flags & CSF_STEP) && s.var != NONE &&
            s.var < t->vars.count && !(t->vars.data[s.var].flags & CVF_TOP) && (s.tail == NONE || N(t, nx).tail == NONE) &&
            N(t, nx).kind == CS_RETURN) {
            const u32 r = N(t, nx).e[0];
            if (r != NONE && ct_run_len(t, r) == 1 && ct_run_has_var(t, r, s.var)) {
                N(t, nx).e[0] = N(t, c).e[2];
                if (N(t, nx).tail == NONE) N(t, nx).tail = N(t, c).tail;      // an "inlined from" marker
                widen(N(t, nx), N(t, c).lo, N(t, c).hi);
                ct_unlink(t, c);
                changed = true;
            }
        }
        c = nx;
    }
    return changed;
}

static void count_occ(const CTree* t, u32 n, Vec<u32>* occ) {
    for (u32 c = ct_first_live(t, n); c != NONE; c = ct_next_live(t, c)) {
        const CNode& cn = t->nodes.data[c];
        const u32 runs[4] = { cn.e[0], cn.e[1], cn.e[2], cn.tail };
        for (u32 r : runs) {
            if (r == NONE) continue;
            const CRun& rr = t->runs.data[r];
            for (u32 k = rr.t0; k < rr.t1; ++k) {
                const DcTok& tk = t->toks.data[k];
                if ((tk.kind == DTK_VAR || tk.kind == DTK_PARAM) && tk.ref < occ->count) ++occ->data[tk.ref];
            }
        }
        count_occ(t, c, occ);
    }
}

// Assignments to a variable that occurs nowhere else in the output (its value is never read), without calls.
static bool dead_assigns(CTree* t, u32 parent, Vec<u32>* occ) {
    bool changed = false;
    for (u32 c = ct_first_live(t, parent); c != NONE;) {
        const u32 nx = ct_next_live(t, c);
        changed |= dead_assigns(t, c, occ);
        const CNode& s = N(t, c);
        if (s.kind == CS_STMT && (s.flags & (CSF_SET | CSF_STEP)) && s.var < occ->count && s.tail == NONE &&
            !(t->vars.data[s.var].flags & CVF_TOP) && !(s.flags & CSF_IMPURE) && !ct_run_has_call(t, s.e[2])) {
            u32 own = 0;
            for (u32 i = 0; i < 3; ++i) {
                if (s.e[i] == NONE) continue;
                const CRun& rr = t->runs.data[s.e[i]];
                for (u32 k = rr.t0; k < rr.t1; ++k) {
                    const DcTok& tk = t->toks.data[k];
                    own += (tk.kind == DTK_VAR || tk.kind == DTK_PARAM) && tk.ref == s.var;
                }
            }
            if (own == occ->data[s.var]) {
                ct_unlink(t, c);
                occ->data[s.var] = 0;
                changed = true;
            }
        }
        c = nx;
    }
    return changed;
}

static void else_ifs(CTree* t, u32 parent) {
    for (u32 c = ct_first_live(t, parent); c != NONE; c = ct_next_live(t, c)) {
        if (N(t, c).kind == CS_ELSE) N(t, c).flags |= CSF_CHAIN;
        else_ifs(t, c);
    }
}

void ct_passes(CTree* t, u32 fold) {
    if (t->il || t->body == NONE) return;
    Labels L = {};
    for (u32 round = 0; round < 3; ++round) {
        bool changed = false;
        if (fold & DFO_GOTO) {
            labels_build(t, &L);
            changed |= gotos(t, &L, t->body);
            labels_build(t, &L);
            changed |= drop_unreachable(t, &L, t->body);
            labels_build(t, &L);
            drop_labels(t, &L, t->body);
        }
        if (fold & DFO_TEMPS) changed |= return_temps(t, t->body);
        if (fold & DFO_DEAD) {
            Vec<u32> occ = {};
            vec_reserve(&occ, t->vars.count + 1);
            occ.count = t->vars.count;
            memset(occ.data, 0, occ.count * sizeof(u32));
            count_occ(t, t->root, &occ);
            changed |= dead_assigns(t, t->body, &occ);
            vec_free(&occ);
        }
        if (fold & DFO_FOR) changed |= loops(t, t->body);
        if (fold & DFO_TERNARY) changed |= ternaries(t, t->body);
        if (fold & DFO_GUARD) changed |= guards(t, t->body);
        if (!changed) break;
    }
    if (fold & DFO_ELSEIF) else_ifs(t, t->body);
    vec_free(&L.refs);
    vec_free(&L.label);
    vec_free(&L.gotos);
    vec_free(&L.pre);
    vec_free(&L.post);
}
