// Readability passes over the statement tree (PLAN.md §6.6 "Output passes"). Each one only restructures what the
// structurer produced; none reorders or drops side effects:
//   gotos    - a goto to where control goes anyway (through labels, out of if / else arms) goes; one that leaves the
//              innermost loop / switch to right after it is a break, one to the end of the loop body a continue; a
//              goto to a short path end (`return x`, `f(); return x`, a call that does not return) becomes that
//              statement; the only goto to code nothing falls into gets that code (a few statements ending the path,
//              or falling into a label it then reaches as a break / continue / by itself), one short statement is
//              copied likewise when other jumps share it; `if (c) goto L; A; L:` becomes `if (!c) { A }`,
//              `if (c) { B; goto L; } A; L:` becomes if / else, both arms ending in `goto L` share one after the else
//              (L: also `goto L;` or falling into L) when nothing else jumps into A; code after a jump that no label
//              makes reachable is dropped (a loop or block holding a label stays). Never across a try boundary.
//   nested   - if (a) { if (b) { X } }  ->  if (a && b) { X }  (DFO_BOOL)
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
}

// Label tokens in the comment of an unresolved `goto *(...)` (its possible targets): those labels stay put.
static void table_targets(const CTree* t, u32 n, Vec<u32>* rvas) {
    for (u32 c = ct_first_live(t, n); c != NONE; c = ct_next_live(t, c)) {
        const CNode& cn = t->nodes.data[c];
        if (cn.kind == CS_STMT && (cn.flags & CSF_NORET) && cn.tail != NONE) {
            const CRun& r = t->runs.data[cn.tail];
            for (u32 k = r.t0; k < r.t1; ++k)
                if (t->toks.data[k].kind == DTK_LABEL && t->toks.data[k].ref != NONE) vec_push(rvas, t->toks.data[k].ref);
        }
        table_targets(t, c, rvas);
    }
}

static void labels_build(CTree* t, Labels* L) {
    L->refs.count = L->label.count = L->gotos.count = 0;
    count_refs(t, L, t->root);
    // an indirect jump reaches its targets without a goto node: count it twice (never "the only goto")
    Vec<u32> rvas = {};
    table_targets(t, t->root, &rvas);
    for (u32 b = 0; rvas.count && b < L->label.count; ++b) {
        const u32 n = L->label.data[b];
        if (n == NONE || t->nodes.data[n].e[0] == NONE) continue;
        const CRun& r = t->runs.data[t->nodes.data[n].e[0]];
        const u32 rva = r.t1 > r.t0 ? t->toks.data[r.t0].ref : NONE;
        for (u32 i = 0; i < rvas.count; ++i)
            if (rvas.data[i] == rva && rva != NONE) {
                grow(&L->refs, b + 1, 0);
                L->refs.data[b] += 2;
                break;
            }
    }
    vec_free(&rvas);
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

// A label some goto targets inside the subtree of n (n included).
static bool holds_target(const CTree* t, const Labels* L, u32 n) {
    if (targeted(t, L, n)) return true;
    for (u32 c = ct_first_live(t, n); c != NONE; c = ct_next_live(t, c))
        if (holds_target(t, L, c)) return true;
    return false;
}

// Drops statements after a path end up to the next label some goto still targets. Returns true when anything went.
static bool drop_unreachable(CTree* t, const Labels* L, u32 parent) {
    bool changed = false;
    bool dead = false;
    for (u32 c = t->nodes.data[parent].first; c != NONE;) {
        const u32 nx = t->nodes.data[c].next;
        const CNode& cn = t->nodes.data[c];
        if (dead && holds_target(t, L, c)) dead = false;     // (a loop or block entered at a label inside)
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

// Else arms left empty go; so do empty ifs without an else whose condition has no effects.
static bool empty_arms(CTree* t, u32 parent) {
    bool changed = false;
    for (u32 c = ct_first_live(t, parent); c != NONE;) {
        const u32 nx = ct_next_live(t, c);
        changed |= empty_arms(t, c);
        const CNode& cn = t->nodes.data[c];
        if (cn.kind == CS_ELSE && ct_live_count(t, c) == 0) {
            ct_unlink(t, c);
            changed = true;
        } else if (cn.kind == CS_IF && ct_live_count(t, c) == 0 && (nx == NONE || t->nodes.data[nx].kind != CS_ELSE) &&
                   !ct_run_has_call(t, cn.e[0])) {
            ct_unlink(t, c);
            changed = true;
        }
        c = nx;
    }
    return changed;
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

static bool is_loop(u8 k) { return k == CS_WHILE || k == CS_DO || k == CS_FOR; }

// Nodes that run nothing where they stand: labels, comments, and the else arm of the if before (skipped when the
// then arm is left).
static bool passive(u8 k) { return k == CS_LABEL || k == CS_COMMENT || k == CS_ELSE; }

// Falling off the end of node n reaches the label of block `target` without running anything (only passive nodes on
// the way, or a goto to that label). Leaving an if / else / block / the last case continues after it.
static bool falls_to(const CTree* t, u32 n, u32 target) {
    for (u32 x = ct_next_live(t, n); x != NONE; x = ct_next_live(t, x)) {
        const CNode& c = t->nodes.data[x];
        if (c.kind == CS_LABEL && c.target == target) return true;
        if (passive(c.kind)) continue;
        return c.kind == CS_GOTO && c.target == target;
    }
    const u32 p = t->nodes.data[n].parent;
    if (p == NONE || p == t->body) return false;
    const u8 k = t->nodes.data[p].kind;
    if (k == CS_IF || k == CS_ELSE || k == CS_BLOCK) return falls_to(t, p, target);
    if (k == CS_CASE && ct_next_live(t, p) == NONE) return falls_to(t, t->nodes.data[p].parent, target);
    return false;
}

// Falling off the end of node n ends the current iteration of loop w (n in w's body, outside nested loops).
static bool falls_to_loop_end(const CTree* t, u32 n, u32 w) {
    for (u32 x = ct_next_live(t, n); x != NONE; x = ct_next_live(t, x))
        if (!passive(t->nodes.data[x].kind)) return false;
    const u32 p = t->nodes.data[n].parent;
    if (p == w) return true;
    if (p == NONE || p == t->body) return false;
    const u8 k = t->nodes.data[p].kind;
    if (k == CS_IF || k == CS_ELSE || k == CS_BLOCK) return falls_to_loop_end(t, p, w);
    if (k == CS_CASE && ct_next_live(t, p) == NONE) return falls_to_loop_end(t, t->nodes.data[p].parent, w);
    return false;
}

// The loop (for a break also a switch) that a break / continue at node n leaves; NONE with a try in between.
static u32 jump_scope(const CTree* t, u32 n, bool brk) {
    for (u32 p = t->nodes.data[n].parent; p != NONE; p = t->nodes.data[p].parent) {
        const u8 k = t->nodes.data[p].kind;
        if (is_loop(k) || (brk && k == CS_SWITCH)) return p;
        if (k == CS_TRY || k == CS_HANDLER) return NONE;
    }
    return NONE;
}

static void swap_arms(CTree* t, u32 i, u32 e);

// The block whose label falling off the end of n reaches first (through passive nodes, or a goto there), NONE.
static u32 fall_target(const CTree* t, u32 n) {
    for (u32 x = ct_next_live(t, n); x != NONE; x = ct_next_live(t, x)) {
        const CNode& c = t->nodes.data[x];
        if (c.kind == CS_LABEL || c.kind == CS_GOTO) return c.target;
        if (!passive(c.kind)) return NONE;
    }
    const u32 p = t->nodes.data[n].parent;
    if (p == NONE || p == t->body) return NONE;
    const u8 k = t->nodes.data[p].kind;
    if (k == CS_IF || k == CS_ELSE || k == CS_BLOCK) return fall_target(t, p);
    if (k == CS_CASE && ct_next_live(t, p) == NONE) return fall_target(t, t->nodes.data[p].parent);
    return NONE;
}

// Removes the jump g; an if left empty goes too when its condition has no effects (with an else, the arms swap).
static bool drop_jump(CTree* t, u32 g) {
    const u32 p = N(t, g).parent;
    if (p != NONE && N(t, p).kind == CS_IF && ct_live_count(t, p) == 1) {
        const u32 els = ct_next_live(t, p);
        if (els != NONE && N(t, els).kind == CS_ELSE) {
            if (N(t, p).e[1] == NONE) return false;
            ct_unlink(t, g);
            swap_arms(t, p, els);
            ct_unlink(t, els);
            return true;
        }
        if (ct_run_has_call(t, N(t, p).e[0])) return false;
        ct_unlink(t, p);
        return true;
    }
    ct_unlink(t, g);
    if (p != NONE && N(t, p).kind == CS_ELSE && ct_live_count(t, p) == 0) ct_unlink(t, p);
    return true;
}

static void make_jump(CTree* t, u32 g, u8 kind) {
    CNode& c = N(t, g);
    c.kind = kind;
    c.target = NONE;
    c.e[0] = NONE;
}

// The goto at g as plainer code: dropped when it jumps to where control goes anyway, a break / continue, the few
// statements its label leads to when no other goto and no fall-through reaches them, or a copy of a short path end.
static bool goto_one(CTree* t, Labels* L, u32 g) {
    const u32 target = N(t, g).target;
    if (falls_to(t, g, target)) return drop_jump(t, g);
    const u32 bw = jump_scope(t, g, true), cw = jump_scope(t, g, false);
    if (bw != NONE && falls_to(t, bw, target)) { make_jump(t, g, CS_BREAK); return true; }
    u32 lab = label_of(t, L, target);
    if (lab != NONE && cw != NONE && falls_to_loop_end(t, lab, cw)) { make_jump(t, g, CS_CONTINUE); return true; }
    if (lab != NONE && eh_owner(t, lab) != eh_owner(t, g)) lab = NONE;          // across a try boundary
    // the few statements the label leads to, up to a path end or a fall into another label the jump then reaches by
    // itself (as a break / continue / nothing): moved here when this goto is the only way into them, else copied when
    // they are one short statement
    if (lab != NONE) {
        const u32 before = ct_prev_live(t, lab);
        const bool only = refs_of(L, target) == 1 && before != NONE && ends_path(t, before);
        u32 seq[6], n = 0, fall = NONE;
        bool ends = false;
        u32 x = ct_next_live(t, lab);
        for (; x != NONE; x = ct_next_live(t, x)) {
            const u8 k = N(t, x).kind;
            if (k == CS_LABEL) {
                if (n) fall = N(t, x).target;
                break;
            }
            if (n == ARRAY_COUNT(seq) || x == g || (k != CS_STMT && k != CS_RETURN && k != CS_GOTO)) break;
            seq[n++] = x;
            if (ends_path(t, x)) { ends = true; break; }
        }
        if (!ends && fall == NONE && n && x == NONE) fall = fall_target(t, seq[n - 1]);
        bool ok = ends;
        const u32 fl = fall != NONE ? label_of(t, L, fall) : NONE;
        // the jump on becomes a break / continue / nothing, or (moved) the goto before the code falls into it then
        if (!ends && fl != NONE)
            ok = falls_to(t, g, fall) || (bw != NONE && falls_to(t, bw, fall)) || (cw != NONE && falls_to_loop_end(t, fl, cw)) ||
                 (only && N(t, before).kind == CS_GOTO && N(t, before).target == fall);
        const bool copy = !only && !ends && n == 1 && N(t, seq[0]).kind == CS_STMT && N(t, seq[0]).tail == NONE &&
                          ct_run_chars(t, N(t, seq[0]).e[0]) + ct_run_chars(t, N(t, seq[0]).e[2]) <= 40;
        if (ok && (only || copy)) {
            for (u32 i = 0; i < n; ++i) {
                if (copy) {
                    ct_insert_before(t, g, copy_node(t, seq[i]));
                } else {
                    ct_unlink(t, seq[i]);
                    ct_insert_before(t, g, seq[i]);
                }
            }
            if (ends) {
                ct_unlink(t, g);
            } else {
                N(t, g).target = fall;                              // then jumps on to where the code fell
                N(t, g).e[0] = N(t, fl).e[0];
            }
            return true;
        }
    }
    // goto a `return x;` (or `f(); return x;`): the statements themselves
    const u32 dst = lab != NONE ? after_label(t, lab) : NONE;
    if (dst != NONE && copyable_end(t, dst)) {
        ct_insert_before(t, g, copy_node(t, dst));
        ct_unlink(t, g);
        return true;
    }
    if (dst != NONE && N(t, dst).kind == CS_STMT && !(N(t, dst).flags & CSF_NORET) && N(t, dst).tail == NONE &&
        ct_run_chars(t, N(t, dst).e[0]) + ct_run_chars(t, N(t, dst).e[2]) <= 40) {
        u32 d2 = ct_next_live(t, dst);
        while (d2 != NONE && (N(t, d2).kind == CS_LABEL || N(t, d2).kind == CS_COMMENT)) d2 = ct_next_live(t, d2);
        if (d2 != NONE && copyable_end(t, d2)) {
            const u32 a = copy_node(t, dst), b = copy_node(t, d2);
            ct_insert_before(t, g, a);
            ct_insert_before(t, g, b);
            ct_unlink(t, g);
            return true;
        }
    }
    return false;
}

static bool goto_jumps(CTree* t, Labels* L) {
    bool changed = false;
    Vec<u32> list = {};
    for (u32 i = 0; i < L->gotos.count; ++i) vec_push(&list, L->gotos.data[i]);
    for (u32 i = 0; i < list.count; ++i) {
        const u32 g = list.data[i];
        // a goto may simplify again (moved code ending in a goto that becomes a break)
        for (u32 k = 0; k < 3 && attached(t, g) && N(t, g).kind == CS_GOTO && N(t, g).target != NONE; ++k) {
            const u32 was = N(t, g).target;
            if (!goto_one(t, L, g)) break;
            changed = true;
            // goto counts kept up to date (labels and the moved code stay where the numbering has them)
            --L->refs.data[was];
            if (attached(t, g) && N(t, g).kind == CS_GOTO && N(t, g).target != NONE) {
                grow(&L->refs, N(t, g).target + 1, 0);
                ++L->refs.data[N(t, g).target];
            }
        }
    }
    vec_free(&list);
    return changed;
}

static void range_jumps(const CTree* t, u32 n, Vec<u32>* labels, Vec<u32>* gotos) {
    const CNode& c = t->nodes.data[n];
    if (c.kind == CS_LABEL && c.target != NONE) vec_push(labels, c.target);
    if (c.kind == CS_GOTO && c.target != NONE) vec_push(gotos, c.target);
    for (u32 x = ct_first_live(t, n); x != NONE; x = ct_next_live(t, x)) range_jumps(t, x, labels, gotos);
}

// No goto from outside the siblings [lo, hi) (hi NONE: to the end) jumps to a label inside them: every goto to such a
// label (L->refs, kept up to date) is inside.
static bool no_jump_in(const CTree* t, const Labels* L, u32 lo, u32 hi) {
    Vec<u32> labels = {}, gotos = {};
    for (u32 x = lo; x != hi && x != NONE; x = ct_next_live(t, x)) range_jumps(t, x, &labels, &gotos);
    bool ok = true;
    for (u32 i = 0; i < labels.count && ok; ++i) {
        u32 inside = 0;
        for (u32 k = 0; k < gotos.count; ++k) inside += gotos.data[k] == labels.data[i];
        ok = inside == refs_of(L, labels.data[i]);
    }
    vec_free(&labels);
    vec_free(&gotos);
    return ok;
}

// The siblings from `from` on run into the label of block `target`: *end is the label or a goto to it (NONE: falling
// off the end of the parent gets there). `prev` is the node before `from`.
static bool runs_to(const CTree* t, u32 from, u32 prev, u32 target, u32* end) {
    u32 last = prev;
    for (u32 x = from; x != NONE; x = ct_next_live(t, x)) {
        const CNode& c = t->nodes.data[x];
        if ((c.kind == CS_LABEL || c.kind == CS_GOTO) && c.target == target) { *end = x; return true; }
        if (c.kind == CS_CASE || c.kind == CS_HANDLER) return false;
        last = x;
    }
    *end = NONE;
    return falls_to(t, last, target);
}

// if (c) goto L; A...; L:          ->  if (!c) { A... }
// if (c) { B; goto L; } A...; L:   ->  if (c) { B } else { A... }     (L: also `goto L;` or falling into L)
// if (c) { B; goto L; } else { A; goto L; }  ->  if (c) { B } else { A } goto L;
static bool if_gotos(CTree* t, Labels* L, u32 parent) {
    bool changed = false;
    for (u32 c = ct_first_live(t, parent); c != NONE; c = ct_next_live(t, c)) {
        changed |= if_gotos(t, L, c);
        if (N(t, c).kind != CS_IF) continue;
        const u32 nx = ct_next_live(t, c);
        const u32 g = ct_last_live(t, c);
        if (g == NONE || N(t, g).kind != CS_GOTO || N(t, g).target == NONE) continue;
        const u32 target = N(t, g).target;
        if (nx != NONE && N(t, nx).kind == CS_ELSE) {
            const u32 g2 = ct_last_live(t, nx);
            if (g2 != NONE && N(t, g2).kind == CS_GOTO && N(t, g2).target == target && ct_live_count(t, c) > 1 &&
                ct_live_count(t, nx) > 1) {
                ct_unlink(t, g);
                ct_unlink(t, g2);
                ct_insert_after(t, nx, g);
                --L->refs.data[target];
                changed = true;
            }
            continue;
        }
        u32 end = NONE;
        if (nx == NONE || !runs_to(t, nx, c, target, &end) || nx == end || !no_jump_in(t, L, nx, end)) continue;
        u32 into = c;
        if (ct_live_count(t, c) == 1) {
            if (N(t, c).e[1] == NONE) continue;
            const u32 e0 = N(t, c).e[0];
            N(t, c).e[0] = N(t, c).e[1];
            N(t, c).e[1] = e0;
        } else {
            into = ct_new(t, CS_ELSE);
            ct_insert_after(t, c, into);
        }
        ct_unlink(t, g);
        --L->refs.data[target];
        for (u32 x = nx; x != end;) {
            const u32 xn = ct_next_live(t, x);
            ct_unlink(t, x);
            ct_append(t, into, x);
            x = xn;
        }
        changed = true;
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
            !(t->vars.data[s.var].flags & (CVF_TOP | CVF_SLOT)) && !(s.flags & CSF_IMPURE) && !ct_run_has_call(t, s.e[2])) {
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

// ---- nested conditions ----

// `a && b` / `a || b`, an operand in parentheses when it binds looser or is the other logical operator.
static u32 logic_run(CTree* t, u32 a, u32 b, bool is_and) {
    const int op = is_and ? 11 : 12;
    const u32 from = ct_mark(t);
    for (u32 k = 0; k < 2; ++k) {
        const u32 r = k ? b : a;
        const int p = ct_run_prec(t, r);
        const bool paren = p > op || (p >= 11 && p != op);
        if (k) {
            ct_tok(t, DTK_SPACE, " ");
            ct_tok(t, DTK_PUNCT, is_and ? "&&" : "||");
            ct_tok(t, DTK_SPACE, " ");
        }
        if (paren) ct_tok(t, DTK_PUNCT, "(");
        const CRun rr = t->runs.data[r];
        if (!vec_reserve(&t->toks, t->toks.count + (rr.t1 - rr.t0) + 1)) return NONE;
        for (u32 i = rr.t0; i < rr.t1; ++i) t->toks.data[t->toks.count++] = t->toks.data[i];
        if (paren) ct_tok(t, DTK_PUNCT, ")");
    }
    return ct_run(t, from);
}

// if (a) { if (b) { X } }  ->  if (a && b) { X }   (neither with an else)
static bool nested_ifs(CTree* t, u32 parent) {
    bool changed = false;
    for (u32 c = ct_first_live(t, parent); c != NONE; c = ct_next_live(t, c)) {
        changed |= nested_ifs(t, c);
        if (N(t, c).kind != CS_IF || ct_live_count(t, c) != 1) continue;
        const u32 nx = ct_next_live(t, c), d = ct_first_live(t, c);
        if ((nx != NONE && N(t, nx).kind == CS_ELSE) || N(t, d).kind != CS_IF) continue;
        const CNode& a = N(t, c);
        const CNode& b = N(t, d);
        if (a.e[0] == NONE || a.e[1] == NONE || b.e[0] == NONE || b.e[1] == NONE || a.tail != NONE || b.tail != NONE) continue;
        if (ct_run_chars(t, a.e[0]) + ct_run_chars(t, b.e[0]) > 160) continue;
        const u32 e0 = logic_run(t, N(t, c).e[0], N(t, d).e[0], true);
        const u32 e1 = logic_run(t, N(t, c).e[1], N(t, d).e[1], false);
        if (e0 == NONE || e1 == NONE) continue;
        N(t, c).e[0] = e0;
        N(t, c).e[1] = e1;
        widen(N(t, c), N(t, d).lo, N(t, d).hi);
        ct_unlink(t, d);
        ct_move_children(t, d, c, NONE);
        changed = true;
    }
    return changed;
}

void ct_passes(CTree* t, u32 fold) {
    if (t->il || t->body == NONE) return;
    Labels L = {};
    for (u32 round = 0; round < 6; ++round) {
        bool changed = false;
        if (fold & DFO_BOOL) changed |= nested_ifs(t, t->body);
        if (fold & DFO_GOTO) {
            labels_build(t, &L);
            changed |= goto_jumps(t, &L);
            labels_build(t, &L);
            changed |= if_gotos(t, &L, t->body);
            labels_build(t, &L);
            changed |= drop_unreachable(t, &L, t->body);
            labels_build(t, &L);
            drop_labels(t, &L, t->body);
            changed |= empty_arms(t, t->body);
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
}
