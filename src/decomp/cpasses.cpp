// Readability passes over the statement tree (DESIGN.md §6.6 "Output passes"). Each one only restructures what the
// structurer produced; none reorders or drops side effects:
//   gotos    - a goto to where control goes anyway (through labels, out of if / else arms) goes; one that leaves the
//              innermost loop / switch to right after it is a break, one to the end of the loop body a continue; a
//              goto to a short path end (`return x`, `f(); return x`, a call that does not return) becomes that
//              statement; the only goto to code nothing falls into gets that code (a few statements ending the path,
//              or falling into a label it then reaches as a break / continue / by itself), one short statement is
//              copied likewise when other jumps share it; `if (c) goto L; A; L:` becomes `if (!c) { A }`,
//              `if (c) { B; goto L; } A; L:` becomes if / else, both arms ending in `goto L` share one after the else
//              (L: also `goto L;` or falling into L) when nothing else jumps into A, also with an else arm (A joins
//              it); code after a jump that no label makes reachable is dropped (a loop or block holding a label
//              stays); a continue ending an iteration goes. Never across a try boundary (falling out of one counts).
//              Last resorts, when nothing else changes: a constant default hoisted before the if / loop whose jumps
//              set it themselves, the code after a `for (;;)` moved into its only break, longer return tails copied,
//              a few statements sunk into the falling arms of the if their gotos skip (copies: budget per function).
//   nested   - if (a) { if (b) { X } }  ->  if (a && b) { X }  (DFO_BOOL)
//   temps    - v = x; return v;  ->  return x;
//   dead     - assignments (without calls) to variables nothing else in the output reads
//   loops    - for (;;) { if (c) break; ... } -> while (!c), `i = a; while (c) { ...; i += k; }` -> for (i = a; c; i += k)
//              (no `continue` of that loop: in a for it would run the step); for (;;) { ...; if (c) break; } ->
//              do-while; the count loop `if (v == 1) break; v--;` at the end -> `while (--v != 0)` (v dead after it)
//   ternary  - if (c) v = a; else v = b;  ->  v = c ? a : b  (also returns), short and not nested
//   guard    - if (c) { ...; return; } else { B }  ->  if (c) { ...; return; } B; the mirrored early exit; and
//              if (c) { BIG; return x; } return y;  ->  if (!c) return y; BIG; return x;  generally
//              if (c) { X; jump; } Y; jump2;  ->  if (!c) { Y; jump2; } X; jump;  for the shorter Y
//   else-if  - else { if ... } printed as `else if`
#include "decomp/ctree.h"
#include "decomp/runtime_idioms.h"
#include <string.h>

namespace {
constexpr u32 TERNARY_MAX_CHARS = 90;
constexpr u32 PATH_END_MAX = 5;                 // statements before a path end a goto may be replaced by
constexpr u32 PATH_END_CHARS = 200;             // ... and their total length
constexpr u32 SINK_MAX = 4;                     // statements between an if and a label that sink into its arms
constexpr u32 SINK_CHARS = 180;                 // ... and their total length
constexpr u32 CT_PASS_MAX_DEPTH = 256;          // defense-in-depth recursion cap for CTree walkers
}  // namespace

static CNode& N(CTree* t, u32 n) { return t->nodes.data[n]; }
static const CNode& N(const CTree* t, u32 n) { return t->nodes.data[n]; }

static bool ends_path(const CTree* t, u32 n);

// The block's last statement leaves it (return / goto / break / continue / a call that does not return, or an
// if / else whose both arms do).
static bool block_ends(const CTree* t, u32 parent, u32 depth = 0) {
    if (depth > CT_PASS_MAX_DEPTH) return false;
    const u32 last = ct_last_live(t, parent);
    if (last == NONE) return false;
    const CNode& c = t->nodes.data[last];
    if (c.kind == CS_ELSE) {
        const u32 i = ct_prev_live(t, last);
        return i != NONE && t->nodes.data[i].kind == CS_IF && block_ends(t, i, depth + 1) && block_ends(t, last, depth + 1);
    }
    if (c.kind == CS_BLOCK) return block_ends(t, last, depth + 1);
    return ends_path(t, last);
}

static bool ends_path(const CTree* t, u32 n) {
    const CNode& c = t->nodes.data[n];
    if (c.kind == CS_RETURN || c.kind == CS_GOTO || c.kind == CS_BREAK || c.kind == CS_CONTINUE) return true;
    return c.kind == CS_STMT && (c.flags & CSF_NORET);
}

static u32 tree_size(const CTree* t, u32 n, u32 depth = 0) {
    if (depth > CT_PASS_MAX_DEPTH) return 1;
    u32 s = 1;
    for (u32 c = ct_first_live(t, n); c != NONE; c = ct_next_live(t, c)) s += tree_size(t, c, depth + 1);
    return s;
}

// ---- labels / gotos ----

namespace {
struct Labels {
    Vec<u32> refs;                  // per block: live gotos targeting it
    Vec<u32> label;                 // per block: its label node, NONE
    Vec<u32> gotos;                 // goto nodes
    Vec<u32> rvas;                  // labels named in the comments of unresolved indirect jumps (their possible targets)
    u32 budget;                     // statements the goto passes may still copy (bounded code growth)
    u32 ret_budget;                 // extra headroom for pure cleanup + return tail copies (doesn't starve sink_tails)
    // Reusable scratch vectors (avoid per-call malloc/free in hot goto passes).
    Vec<u32> sc_list;
    Vec<u32> sc_labels;
    Vec<u32> sc_gotos;
    Vec<u32> sc_gs;
    Vec<u32> sc_occ;
};
}  // namespace

static void grow(Vec<u32>* v, u32 n, u8 fill) {
    if (n <= v->count) return;
    const u32 old = v->count;
    vec_reserve(v, n);
    memset(v->data + old, fill, (n - old) * sizeof(u32));
    v->count = n;
}

static bool count_refs(CTree* t, Labels* L, u32 n, u32 depth = 0) {
    if (depth > CT_PASS_MAX_DEPTH) return false;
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
        if (cn.kind == CS_STMT && (cn.flags & CSF_NORET) && cn.tail != NONE) {      // `goto *(...)` and its targets
            const CRun& r = t->runs.data[cn.tail];
            for (u32 k = r.t0; k < r.t1; ++k)
                if (t->toks.data[k].kind == DTK_LABEL && t->toks.data[k].ref != NONE) vec_push(&L->rvas, t->toks.data[k].ref);
        }
        if (!count_refs(t, L, c, depth + 1)) return false;
    }
    return true;
}

static bool labels_build(CTree* t, Labels* L) {
    L->refs.count = L->label.count = L->gotos.count = L->rvas.count = 0;
    if (!count_refs(t, L, t->root)) return false;
    // an indirect jump reaches its targets without a goto node: count it twice (never "the only goto")
    const Vec<u32>& rvas = L->rvas;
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
    return true;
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
static bool holds_target(const CTree* t, const Labels* L, u32 n, u32 depth = 0) {
    if (depth > CT_PASS_MAX_DEPTH) return true;
    if (targeted(t, L, n)) return true;
    for (u32 c = ct_first_live(t, n); c != NONE; c = ct_next_live(t, c))
        if (holds_target(t, L, c, depth + 1)) return true;
    return false;
}

// Drops statements after a path end up to the next label some goto still targets. Returns true when anything went.
static bool drop_unreachable(CTree* t, const Labels* L, u32 parent, u32 depth = 0) {
    if (depth > CT_PASS_MAX_DEPTH) return false;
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
            changed |= drop_unreachable(t, L, c, depth + 1);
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
static void drop_labels(CTree* t, const Labels* L, u32 parent, u32 depth = 0) {
    if (depth > CT_PASS_MAX_DEPTH) return;
    for (u32 c = t->nodes.data[parent].first; c != NONE;) {
        const u32 nx = t->nodes.data[c].next;
        if (t->nodes.data[c].kind == CS_LABEL && !targeted(t, L, c)) ct_unlink(t, c);
        else drop_labels(t, L, c, depth + 1);
        c = nx;
    }
}

// Else arms left empty go; so do empty ifs without an else whose condition has no effects.
static bool empty_arms(CTree* t, u32 parent, u32 depth = 0) {
    if (depth > CT_PASS_MAX_DEPTH) return false;
    bool changed = false;
    for (u32 c = ct_first_live(t, parent); c != NONE;) {
        const u32 nx = ct_next_live(t, c);
        changed |= empty_arms(t, c, depth + 1);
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

// Nodes that run nothing where they stand: labels, comments, the else arm of the if before (skipped when the then arm
// is left) and the handlers of the try before (skipped when its body is left normally).
static bool passive(u8 k) { return k == CS_LABEL || k == CS_COMMENT || k == CS_ELSE || k == CS_HANDLER; }

// Entering node n runs its body from the label of block `target` (n a try / block / do / for (;;) whose first statement
// is that label): falling into n is the same as jumping to the label.
static bool starts_with_label(const CTree* t, u32 n, u32 target) {
    const CNode& c = t->nodes.data[n];
    const bool endless = c.kind == CS_FOR && c.e[0] == NONE && c.e[1] == NONE && c.e[2] == NONE;
    if (c.kind != CS_TRY && c.kind != CS_BLOCK && c.kind != CS_DO && !endless) return false;
    for (u32 x = ct_first_live(t, n); x != NONE; x = ct_next_live(t, x)) {
        const CNode& k = t->nodes.data[x];
        if (k.kind == CS_LABEL && k.target == target) return true;
        if (k.kind != CS_LABEL && k.kind != CS_COMMENT) return false;
    }
    return false;
}

// Falling off the end of node n reaches the label of block `target` without running anything (only passive nodes on
// the way, or a goto to that label). Leaving an if / else / block / the last case continues after it, leaving a try
// body or handler after the try (a jump out of a try runs its __finally like falling out of it).
static bool falls_to(const CTree* t, u32 n, u32 target, u32 depth = 0) {
    if (depth > CT_PASS_MAX_DEPTH) return false;
    for (u32 x = ct_next_live(t, n); x != NONE; x = ct_next_live(t, x)) {
        const CNode& c = t->nodes.data[x];
        if (c.kind == CS_LABEL && c.target == target) return true;
        if (passive(c.kind)) continue;
        if (starts_with_label(t, x, target)) return true;
        return c.kind == CS_GOTO && c.target == target;
    }
    const u32 p = t->nodes.data[n].parent;
    if (p == NONE || p == t->body) return false;
    const u8 k = t->nodes.data[p].kind;
    if (k == CS_IF || k == CS_ELSE || k == CS_BLOCK || k == CS_TRY || k == CS_HANDLER) return falls_to(t, p, target, depth + 1);
    if (k == CS_CASE && ct_next_live(t, p) == NONE) return falls_to(t, t->nodes.data[p].parent, target, depth + 1);
    return false;
}

// Falling off the end of node n ends the current iteration of loop w (n in w's body, outside nested loops).
static bool falls_to_loop_end(const CTree* t, u32 n, u32 w, u32 depth = 0) {
    if (depth > CT_PASS_MAX_DEPTH) return false;
    for (u32 x = ct_next_live(t, n); x != NONE; x = ct_next_live(t, x))
        if (!passive(t->nodes.data[x].kind)) return false;
    const u32 p = t->nodes.data[n].parent;
    if (p == w) return true;
    if (p == NONE || p == t->body) return false;
    const u8 k = t->nodes.data[p].kind;
    if (k == CS_IF || k == CS_ELSE || k == CS_BLOCK) return falls_to_loop_end(t, p, w, depth + 1);
    if (k == CS_CASE && ct_next_live(t, p) == NONE) return falls_to_loop_end(t, t->nodes.data[p].parent, w, depth + 1);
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
static u32 fall_target(const CTree* t, u32 n, u32 depth = 0) {
    if (depth > CT_PASS_MAX_DEPTH) return NONE;
    for (u32 x = ct_next_live(t, n); x != NONE; x = ct_next_live(t, x)) {
        const CNode& c = t->nodes.data[x];
        if (c.kind == CS_LABEL || c.kind == CS_GOTO) return c.target;
        if (!passive(c.kind)) return NONE;
    }
    const u32 p = t->nodes.data[n].parent;
    if (p == NONE || p == t->body) return NONE;
    const u8 k = t->nodes.data[p].kind;
    if (k == CS_IF || k == CS_ELSE || k == CS_BLOCK || k == CS_TRY || k == CS_HANDLER) return fall_target(t, p, depth + 1);
    if (k == CS_CASE && ct_next_live(t, p) == NONE) return fall_target(t, t->nodes.data[p].parent, depth + 1);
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

static bool endless(const CTree* t, u32 n);

// The node immediately before a label ends control flow so nothing falls through into the label.
static bool prev_ends_path(const CTree* t, u32 before) {
    if (before == NONE) return false;
    if (ends_path(t, before)) return true;
    const CNode& c = N(t, before);
    if (c.kind == CS_ELSE) {
        const u32 i = ct_prev_live(t, before);
        return i != NONE && N(t, i).kind == CS_IF && block_ends(t, i) && block_ends(t, before);
    }
    if (c.kind == CS_BLOCK) return block_ends(t, before);
    return endless(t, before);
}

// The goto g to label `lab` replaced by the statements there when they end the path: up to `max` statements (each at
// most `width` characters) before a short return / call that does not return. Pure cleanup + return tails use their
// own headroom (`L->ret_budget`) so they do not starve `sink_tails`.
static bool copy_path_end(CTree* t, Labels* L, u32 g, u32 lab, u32 max, u32 width) {
    u32 seq[PATH_END_MAX + 1], n = 0, chars = 0;
    for (u32 x = after_label(t, lab); x != NONE; x = ct_next_live(t, x)) {
        const CNode& c = N(t, x);
        if (c.kind == CS_LABEL || c.kind == CS_COMMENT) continue;
        if (x == g) return false;
        if (copyable_end(t, x)) {
            seq[n++] = x;
            break;
        }
        if (n == max || n == PATH_END_MAX || c.kind != CS_STMT || (c.flags & CSF_NORET) || c.tail != NONE) return false;
        const u32 w = ct_run_chars(t, c.e[0]) + ct_run_chars(t, c.e[2]);
        chars += w;
        if (w > width || chars > PATH_END_CHARS) return false;
        seq[n++] = x;
    }
    if (!n || !copyable_end(t, seq[n - 1])) return false;
    const bool is_ret = N(t, seq[n - 1]).kind == CS_RETURN;
    if (!is_ret && n > 5) return false;
    const bool short_form = n == 1 || (n == 2 && chars <= 40);
    const u32 max_refs = (is_ret && n <= 2 && chars <= 80) ? 5u
                       : (is_ret && n <= 3)                 ? 4u
                       : (is_ret && n <= 5)                 ? 3u
                       : (n > 2 ? 2u : 3u);
    if (!short_form && refs_of(L, N(t, g).target) > max_refs) return false;
    if (n > 2) {
        u32& bgt = is_ret ? L->ret_budget : L->budget;
        if (bgt < n) return false;
        bgt -= n;
    }
    for (u32 i = 0; i < n; ++i) ct_insert_before(t, g, copy_node(t, seq[i]));
    ct_unlink(t, g);
    return true;
}

// Longer path ends (after if_gotos had its chance at the same gotos): `goto L; ... L: f(); v = 0; return v;`.
static bool tail_copies(CTree* t, Labels* L) {
    bool changed = false;
    for (u32 i = 0; i < L->gotos.count; ++i) {
        const u32 g = L->gotos.data[i];
        if (!attached(t, g) || N(t, g).kind != CS_GOTO || N(t, g).target == NONE) continue;
        const u32 was = N(t, g).target, lab = label_of(t, L, was);
        if (lab == NONE || eh_owner(t, lab) != eh_owner(t, g)) continue;
        if (copy_path_end(t, L, g, lab, PATH_END_MAX, 72)) {
            --L->refs.data[was];
            changed = true;
        }
    }
    return changed;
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
        u32 before = ct_prev_live(t, lab);
        while (before != NONE && (N(t, before).kind == CS_COMMENT || (N(t, before).kind == CS_LABEL && !targeted(t, L, before))))
            before = ct_prev_live(t, before);
        const bool only = refs_of(L, target) == 1 && prev_ends_path(t, before);
        u32 seq[8], n = 0, fall = NONE;
        bool ends = false;
        u32 x = ct_next_live(t, lab);
        for (; x != NONE; x = ct_next_live(t, x)) {
            const u8 k = N(t, x).kind;
            if (k == CS_LABEL) {
                if (!targeted(t, L, x)) continue;
                if (n) fall = N(t, x).target;
                break;
            }
            const bool same_brk = k == CS_BREAK && bw != NONE && jump_scope(t, x, true) == bw;
            const bool same_cont = k == CS_CONTINUE && cw != NONE && jump_scope(t, x, false) == cw;
            if (n == ARRAY_COUNT(seq) || x == g ||
                (k != CS_STMT && k != CS_RETURN && k != CS_GOTO && !same_brk && !same_cont))
                break;
            seq[n++] = x;
            if (ends_path(t, x)) { ends = true; break; }
        }
        if (!ends && fall == NONE && n && x == NONE) fall = fall_target(t, seq[n - 1]);
        bool ok = ends;
        const u32 fl = fall != NONE ? label_of(t, L, fall) : NONE;
        // the jump on becomes a break / continue / nothing, or (moved) the goto before the code falls into it then
        if (!ends && fl != NONE)
            ok = falls_to(t, g, fall) || (bw != NONE && falls_to(t, bw, fall)) || (cw != NONE && falls_to_loop_end(t, fl, cw)) ||
                 (only && before != NONE && N(t, before).kind == CS_GOTO && N(t, before).target == fall);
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
    return lab != NONE && copy_path_end(t, L, g, lab, 1, 40);
}

// A continue where falling through ends the iteration anyway goes.
static bool trailing_continues(CTree* t, u32 parent, u32 depth = 0) {
    if (depth > CT_PASS_MAX_DEPTH) return false;
    bool changed = false;
    for (u32 c = ct_first_live(t, parent); c != NONE;) {
        const u32 nx = ct_next_live(t, c);
        changed |= trailing_continues(t, c, depth + 1);
        if (N(t, c).kind == CS_CONTINUE) {
            const u32 w = jump_scope(t, c, false);
            if (w != NONE && falls_to_loop_end(t, c, w)) changed |= drop_jump(t, c);
        }
        c = nx;
    }
    return changed;
}

static bool goto_jumps(CTree* t, Labels* L) {
    bool changed = false;
    Vec<u32>& list = L->sc_list;
    list.count = 0;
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
    return changed;
}

static bool range_jumps(const CTree* t, u32 n, Vec<u32>* labels, Vec<u32>* gotos, u32 depth = 0) {
    if (depth > CT_PASS_MAX_DEPTH) return false;
    const CNode& c = t->nodes.data[n];
    if (c.kind == CS_LABEL && c.target != NONE) vec_push(labels, c.target);
    if (c.kind == CS_GOTO && c.target != NONE) vec_push(gotos, c.target);
    for (u32 x = ct_first_live(t, n); x != NONE; x = ct_next_live(t, x))
        if (!range_jumps(t, x, labels, gotos, depth + 1)) return false;
    return true;
}

static bool collect_gotos(const CTree* t, u32 n, Vec<u32>* gotos, u32 depth = 0) {
    if (depth > CT_PASS_MAX_DEPTH) return false;
    const CNode& c = t->nodes.data[n];
    if (c.kind == CS_GOTO && c.target != NONE) vec_push(gotos, c.target);
    for (u32 x = ct_first_live(t, n); x != NONE; x = ct_next_live(t, x))
        if (!collect_gotos(t, x, gotos, depth + 1)) return false;
    return true;
}

// No goto from outside the siblings [lo, hi) (hi NONE: to the end) jumps to a label inside them: every goto to such a
// label (L->refs, kept up to date) is inside, or (when `chain_if != NONE`) in an earlier arm of the same if-chain
// (where jumping across arms into the trailing else preserves control flow).
static bool no_jump_in(const CTree* t, Labels* L, u32 lo, u32 hi, u32 chain_if = NONE, u32 extra_arm = NONE) {
    Vec<u32>& labels = L->sc_labels;
    Vec<u32>& gotos = L->sc_gotos;
    labels.count = gotos.count = 0;
    bool ok = true;
    for (u32 x = lo; x != hi && x != NONE && ok; x = ct_next_live(t, x)) ok = range_jumps(t, x, &labels, &gotos);
    if (ok && extra_arm != NONE) ok = collect_gotos(t, extra_arm, &gotos);
    if (ok && chain_if != NONE) {
        for (u32 p = N(t, chain_if).parent, steps = 0; ok && p != NONE && N(t, p).kind == CS_ELSE && steps < 32; ++steps) {
            const u32 prev_if = ct_prev_live(t, p);
            if (prev_if == NONE || N(t, prev_if).kind != CS_IF) break;
            ok = collect_gotos(t, prev_if, &gotos);
            p = N(t, prev_if).parent;
        }
    }
    for (u32 i = 0; i < labels.count && ok; ++i) {
        u32 inside = 0;
        for (u32 k = 0; k < gotos.count; ++k) inside += gotos.data[k] == labels.data[i];
        ok = inside == refs_of(L, labels.data[i]);
    }
    return ok;
}

// The siblings from `from` on run into the label of block `target`: *end is the label or a goto to it (NONE: falling
// off the end of the parent gets there). `prev` is the node before `from`.
static bool runs_to(const CTree* t, u32 from, u32 prev, u32 target, u32* end) {
    u32 last = prev;
    for (u32 x = from; x != NONE; x = ct_next_live(t, x)) {
        const CNode& c = t->nodes.data[x];
        if (((c.kind == CS_LABEL || c.kind == CS_GOTO) && c.target == target) || starts_with_label(t, x, target)) {
            *end = x;
            return true;
        }
        if (c.kind == CS_CASE || c.kind == CS_HANDLER) return false;
        last = x;
    }
    *end = NONE;
    return falls_to(t, last, target);
}

// if (c) goto L; A...; L:          ->  if (!c) { A... }
// if (c) { B; goto L; } A...; L:   ->  if (c) { B } else { A... }     (L: also `goto L;` or falling into L)
// if (c) { B; goto L; } else { A; goto L; }  ->  if (c) { B } else { A } goto L;
static bool if_gotos(CTree* t, Labels* L, u32 parent, u32 depth = 0) {
    if (depth > CT_PASS_MAX_DEPTH) return false;
    bool changed = false;
    for (u32 c = ct_first_live(t, parent); c != NONE; c = ct_next_live(t, c)) {
        changed |= if_gotos(t, L, c, depth + 1);
        if (N(t, c).kind != CS_IF) continue;
        const u32 nx = ct_next_live(t, c);
        u32 g = ct_last_live(t, c);
        if (nx != NONE && N(t, nx).kind == CS_ELSE) {
            const u32 g2 = ct_last_live(t, nx);
            const bool j1 = g != NONE && N(t, g).kind == CS_GOTO && N(t, g).target != NONE;
            const bool j2 = g2 != NONE && N(t, g2).kind == CS_GOTO && N(t, g2).target != NONE;
            if (j1 && j2 && N(t, g2).target == N(t, g).target && ct_live_count(t, c) > 1 && ct_live_count(t, nx) > 1) {
                ct_unlink(t, g);
                ct_unlink(t, g2);
                ct_insert_after(t, nx, g);
                --L->refs.data[N(t, g).target];
                changed = true;
                continue;
            }
            // if (c) { B; goto L; } else { E } A...; L:  ->  if (c) { B } else { E; A... }   (and mirrored)
            if (j1 == j2) continue;
            const u32 jg = j1 ? g : g2, other = j1 ? nx : c;
            const u32 target = N(t, jg).target;
            const u32 an = ct_next_live(t, nx);
            u32 end = NONE;
            if (an == NONE || block_ends(t, other) || (j1 && ct_live_count(t, c) < 2 && N(t, c).e[1] == NONE) ||
                !runs_to(t, an, nx, target, &end) || an == end || !no_jump_in(t, L, an, end, c, j1 ? c : nx))
                continue;
            ct_unlink(t, jg);
            --L->refs.data[target];
            for (u32 x = an; x != end;) {
                const u32 xn = ct_next_live(t, x);
                ct_unlink(t, x);
                ct_append(t, other, x);
                x = xn;
            }
            if (ct_live_count(t, c) == 0) swap_arms(t, c, nx);         // (the else arm left empty goes)
            changed = true;
            continue;
        }
        if (g == NONE || N(t, g).kind != CS_GOTO || N(t, g).target == NONE) continue;
        const u32 target = N(t, g).target;
        u32 end = NONE;
        if (nx == NONE || !runs_to(t, nx, c, target, &end) || nx == end ||
            !no_jump_in(t, L, nx, end, c, ct_live_count(t, c) > 1 ? c : NONE))
            continue;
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

// The first node after n that runs something (else arms and labels no goto targets are passed over), NONE.
static u32 next_active(const CTree* t, const Labels* L, u32 n) {
    u32 x = ct_next_live(t, n);
    while (x != NONE && (N(t, x).kind == CS_ELSE || N(t, x).kind == CS_COMMENT || (N(t, x).kind == CS_LABEL && !targeted(t, L, x))))
        x = ct_next_live(t, x);
    return x;
}

// The last node of `arm` that runs something (trailing comments / labels no goto targets passed over), NONE.
static u32 last_active(const CTree* t, const Labels* L, u32 arm) {
    u32 x = ct_last_live(t, arm);
    while (x != NONE && (N(t, x).kind == CS_COMMENT || (N(t, x).kind == CS_LABEL && !targeted(t, L, x)))) x = ct_prev_live(t, x);
    return x;
}

static bool holds_goto(const CTree* t, u32 n, u32 target, u32 depth = 0) {
    if (depth > CT_PASS_MAX_DEPTH) return false;
    for (u32 c = ct_first_live(t, n); c != NONE; c = ct_next_live(t, c))
        if ((N(t, c).kind == CS_GOTO && N(t, c).target == target) || holds_goto(t, c, target, depth + 1)) return true;
    return false;
}

static bool pair_holds_goto(const CTree* t, u32 i, u32 target) {
    const u32 e = ct_next_live(t, i);
    return holds_goto(t, i, target) || (e != NONE && N(t, e).kind == CS_ELSE && holds_goto(t, e, target));
}

static bool gotos_to(const CTree* t, u32 n, u32 target, Vec<u32>* out, u32 depth = 0) {
    if (depth > CT_PASS_MAX_DEPTH) return false;
    for (u32 c = ct_first_live(t, n); c != NONE; c = ct_next_live(t, c)) {
        if (N(t, c).kind == CS_GOTO && N(t, c).target == target) vec_push(out, c);
        if (!gotos_to(t, c, target, out, depth + 1)) return false;
    }
    return true;
}

namespace {
constexpr u32 NEW_ELSE = 0x80000000u;   // SinkPlan.recv: the else arm of this if, to be created
struct SinkPlan {
    u32 recv[8];                    // arms that get the statements (copies: bounded)
    u32 nrecv;
    u32 spine[32];                  // every arm on the way down (receiving or passed through)
    u32 nspine;
    u32 loops[8];                   // for (;;) loops without a break ending an arm: their gotos become breaks
    u32 nloops;
    bool ok;
};
}  // namespace

// A break that belongs to n (not to a nested loop / switch).
static bool has_own_break(const CTree* t, u32 n, u32 depth = 0) {
    if (depth > CT_PASS_MAX_DEPTH) return true;
    for (u32 c = ct_first_live(t, n); c != NONE; c = ct_next_live(t, c)) {
        const u8 k = N(t, c).kind;
        if (k == CS_BREAK) return true;
        if (k == CS_WHILE || k == CS_DO || k == CS_FOR || k == CS_SWITCH) continue;
        if (has_own_break(t, c, depth + 1)) return true;
    }
    return false;
}

static bool endless(const CTree* t, u32 n) {
    const CNode& c = N(t, n);
    return c.kind == CS_FOR && c.e[0] == NONE && c.e[1] == NONE && c.e[2] == NONE && !has_own_break(t, n);
}

static bool in_list(const u32* a, u32 n, u32 x) {
    for (u32 i = 0; i < n; ++i)
        if (a[i] == x) return true;
    return false;
}

// Where the statements before the label of `target` go when they sink into the if `i`: the end of each arm that falls
// out of it, or further down when an arm ends in an if holding gotos to the label (its gotos then end their arms).
static void sink_plan(const CTree* t, const Labels* L, u32 i, u32 target, SinkPlan* s, u32 depth) {
    const u32 e = ct_next_live(t, i);
    const u32 arms[2] = { i, e != NONE && N(t, e).kind == CS_ELSE ? e : NONE };
    for (u32 a = 0; a < 2 && s->ok; ++a) {
        if (arms[a] != NONE) {
            if (s->nspine == ARRAY_COUNT(s->spine)) { s->ok = false; return; }
            s->spine[s->nspine++] = arms[a];
            u32 last = last_active(t, L, arms[a]);
            if (last != NONE && N(t, last).kind == CS_ELSE) last = ct_prev_live(t, last);
            if (last != NONE && N(t, last).kind == CS_IF && depth < 12 && pair_holds_goto(t, last, target)) {
                sink_plan(t, L, last, target, s, depth + 1);
                continue;
            }
            // an endless loop is only left by jumps: the arm needs no copy, its gotos to the label become breaks
            if (last != NONE && endless(t, last) && holds_goto(t, last, target)) {
                if (s->nloops == ARRAY_COUNT(s->loops)) { s->ok = false; return; }
                s->loops[s->nloops++] = last;
                continue;
            }
            if (block_ends(t, arms[a])) continue;
        }
        if (s->nrecv == ARRAY_COUNT(s->recv)) { s->ok = false; return; }
        s->recv[s->nrecv++] = arms[a] != NONE ? arms[a] : i | NEW_ELSE;
    }
}

// After the sink, the goto g to the label is plain to take: it ends an arm on the way down (and falls into the label),
// or it ends an arm of an if in an arm on the way (if_gotos puts the code after that if under it: that code then
// falls into the label).
static bool sink_resolves(const CTree* t, Labels* L, const SinkPlan* s, u32 g) {
    const u32 bw = jump_scope(t, g, true);
    if (bw != NONE && in_list(s->loops, s->nloops, bw)) return true;
    const u32 p = N(t, g).parent;
    if (p == NONE || last_active(t, L, p) != g) return false;
    if (in_list(s->spine, s->nspine, p)) return true;
    if (N(t, p).kind != CS_IF && N(t, p).kind != CS_ELSE) return false;
    const u32 pair = N(t, p).kind == CS_ELSE ? ct_prev_live(t, p) : p;
    if (pair == NONE || !in_list(s->spine, s->nspine, N(t, pair).parent)) return false;
    const u32 r = next_active(t, L, pair);
    return r == NONE || no_jump_in(t, L, r, NONE, pair, p);
}

static u32 copy_deep(CTree* t, u32 n, u32 depth = 0) {
    const u32 c = copy_node(t, n);
    if (depth < CT_PASS_MAX_DEPTH)
        for (u32 x = ct_first_live(t, n); x != NONE; x = ct_next_live(t, x)) ct_append(t, c, copy_deep(t, x, depth + 1));
    return c;
}

// Statements a sink may move / copy: a statement (weight 1) or a small if of simple statements without an else
// (weight: its size); 0 = no.
static u32 sink_weight(const CTree* t, u32 n) {
    const CNode& c = N(t, n);
    if (c.kind == CS_STMT) return (c.flags & CSF_NORET) ? 0 : 1;
    if (c.kind != CS_IF || ct_live_count(t, n) > 2) return 0;
    const u32 nx = ct_next_live(t, n);
    if (nx != NONE && N(t, nx).kind == CS_ELSE) return 0;
    for (u32 x = ct_first_live(t, n); x != NONE; x = ct_next_live(t, x)) {
        const u8 k = N(t, x).kind;
        if (k != CS_STMT && k != CS_RETURN && k != CS_BREAK && k != CS_CONTINUE && k != CS_GOTO) return 0;
    }
    return 1 + ct_live_count(t, n);
}

static u32 sink_chars(const CTree* t, u32 n, u32 depth = 0) {
    if (depth > CT_PASS_MAX_DEPTH) return SINK_CHARS + 1;
    const CNode& c = N(t, n);
    u32 s = ct_run_chars(t, c.e[0]) + ct_run_chars(t, c.e[2]);
    for (u32 x = ct_first_live(t, n); x != NONE; x = ct_next_live(t, x)) s += sink_chars(t, x, depth + 1);
    return s;
}

// if (a) { ... goto L; ... } T; L:  ->  T at the end of each arm that falls out of the if (an else made for it), so
// the gotos to L end their arms and go. T is a few short statements; copies come out of the budget.
static bool sink_tails(CTree* t, Labels* L, u32 parent, u32 depth = 0) {
    if (depth > CT_PASS_MAX_DEPTH) return false;
    bool changed = false;
    for (u32 c = ct_first_live(t, parent); c != NONE; c = ct_next_live(t, c)) {
        changed |= sink_tails(t, L, c, depth + 1);
        if (N(t, c).kind != CS_IF) continue;
        const u32 a = c;
        // T: the statements after the if (and its else), up to a label or the end of the block falling into one; short
        // ones or small ifs of them (`if (x) return 0;`)
        u32 tseq[SINK_MAX], k = 0, chars = 0, weight = 0;
        u32 x = ct_next_live(t, a);
        if (x != NONE && N(t, x).kind == CS_ELSE) x = ct_next_live(t, x);
        for (; x != NONE && k < SINK_MAX; x = ct_next_live(t, x)) {
            const u32 w = sink_weight(t, x);
            if (!w) break;
            chars += sink_chars(t, x);
            weight += w;
            tseq[k++] = x;
        }
        if (!k || chars > SINK_CHARS || weight > SINK_MAX) continue;
        u32 target = NONE;
        if (x != NONE && targeted(t, L, x)) target = N(t, x).target;
        else if (x != NONE && N(t, x).kind == CS_GOTO && N(t, x).target != NONE) target = N(t, x).target;
        else if (x == NONE) target = fall_target(t, tseq[k - 1]);
        if (target == NONE || label_of(t, L, target) == NONE || !pair_holds_goto(t, a, target)) continue;
        SinkPlan s = {};
        s.ok = true;
        sink_plan(t, L, a, target, &s, 0);
        if (!s.ok || !s.nrecv || (s.nrecv - 1) * weight > L->budget) continue;
        Vec<u32>& gs = L->sc_gs;
        gs.count = 0;
        bool ok = gotos_to(t, a, target, &gs);
        if (ok && ct_next_live(t, a) != NONE && N(t, ct_next_live(t, a)).kind == CS_ELSE) ok = gotos_to(t, ct_next_live(t, a), target, &gs);
        for (u32 i = 0; i < gs.count && ok; ++i) ok = sink_resolves(t, L, &s, gs.data[i]);
        if (!ok) continue;
        L->budget -= (s.nrecv - 1) * weight;
        for (u32 r = 0; r < s.nrecv; ++r) {
            u32 arm = s.recv[r];
            if (arm & NEW_ELSE) {
                const u32 i = arm & ~NEW_ELSE;
                arm = ct_new(t, CS_ELSE);
                ct_insert_after(t, i, arm);
            }
            for (u32 j = 0; j < k; ++j) {
                if (r + 1 < s.nrecv) {
                    ct_append(t, arm, copy_deep(t, tseq[j]));
                } else {
                    ct_unlink(t, tseq[j]);
                    ct_append(t, arm, tseq[j]);
                }
            }
        }
        changed = true;
    }
    return changed;
}

static bool const_run(const CTree* t, u32 run);

// a is n or one of its ancestors.
static bool within(const CTree* t, u32 n, u32 a) {
    for (; n != NONE; n = N(t, n).parent)
        if (n == a) return true;
    return false;
}

// With the label right after A (an if / else pair, a loop or a switch; a_else its else arm or NONE), the goto g inside
// A is plain to take: a break of the loop / switch around it that ends A's chain of last statements, or it ends its
// arm and that chain (the if around it may have code after it: if_gotos puts it into an else).
static bool exits_to_end(const CTree* t, Labels* L, u32 g, u32 a, u32 a_else) {
    u32 x = g;
    const u32 w = jump_scope(t, g, true);
    if (w != NONE && within(t, w, a)) {
        if (w == a) return true;
        x = w;
    } else {
        const u32 p = N(t, g).parent;
        if (p == NONE || next_active(t, L, g) != NONE) return false;
        if (p == a || p == a_else) return true;
        if (N(t, p).kind != CS_IF && N(t, p).kind != CS_ELSE) return false;
        x = N(t, p).kind == CS_ELSE ? ct_prev_live(t, p) : p;
        if (x == NONE) return false;
        const u32 r = next_active(t, L, x);
        if (r != NONE) {
            if (!no_jump_in(t, L, r, NONE) || block_ends(t, N(t, x).parent)) return false;
            if (N(t, x).parent == a || N(t, x).parent == a_else) return true;
            x = N(t, x).parent;
        }
    }
    for (;;) {
        const u32 p = N(t, x).parent;
        if (p == NONE || next_active(t, L, x) != NONE) return false;
        if (p == a || p == a_else) return true;
        const u8 k = N(t, p).kind;
        if (k != CS_IF && k != CS_ELSE && k != CS_BLOCK) return false;
        x = p;
    }
}

// Inside A, var only occurs as `var = ...;` right before a goto to `target`; A is left only by those gotos, returns,
// calls that do not return, and jumps that stay inside it (so a value set before A reaches every other exit unchanged).
static bool hoist_ok(const CTree* t, u32 n, u32 a, const u32* vars, u32 nv, u32 target, u32 depth = 0) {
    if (depth > CT_PASS_MAX_DEPTH) return false;
    for (u32 c = ct_first_live(t, n); c != NONE; c = ct_next_live(t, c)) {
        const CNode& cn = N(t, c);
        bool set_before_jump = false;
        if (cn.kind == CS_STMT && (cn.flags & CSF_SET) && in_list(vars, nv, cn.var)) {
            // (several values set before one jump: the run of assignments up to the goto)
            u32 y = ct_next_live(t, c);
            while (y != NONE && N(t, y).kind == CS_STMT && (N(t, y).flags & CSF_SET) && in_list(vars, nv, N(t, y).var))
                y = ct_next_live(t, y);
            set_before_jump = y != NONE && N(t, y).kind == CS_GOTO && N(t, y).target == target;
            for (u32 i = 0; i < nv && set_before_jump; ++i) set_before_jump = !ct_run_has_var(t, cn.e[2], vars[i]);
        }
        if (!set_before_jump) {
            for (u32 i = 0; i < nv; ++i)
                if (ct_node_has_var(t, c, vars[i]) || ct_run_has_var(t, cn.tail, vars[i])) return false;
        }
        if (cn.kind == CS_GOTO && cn.target != target) return false;          // (even one staying inside: kept simple)
        if (cn.kind == CS_LABEL && cn.target != NONE) return false;
        if ((cn.kind == CS_BREAK || cn.kind == CS_CONTINUE)) {
            const u32 w = jump_scope(t, c, cn.kind == CS_BREAK);
            if (w == NONE || !within(t, w, a)) return false;
        }
        if (!hoist_ok(t, c, a, vars, nv, target, depth + 1)) return false;
    }
    return true;
}

// Pure rhs that can be hoisted before a loop/if: either a constant, or a simple expression reading at most one
// non-escaped variable/param (recorded in *dep) with no calls, memory reads, or address-of/inc/dec ops.
static bool simple_hoist_rhs(const CTree* t, u32 run, u32* dep) {
    *dep = NONE;
    if (const_run(t, run)) return true;
    if (run == NONE || ct_run_has_call(t, run) || ct_run_reads_memory(t, run)) return false;
    const CRun& r = t->runs.data[run];
    u32 v = NONE;
    for (u32 i = r.t0; i < r.t1; ++i) {
        const DcTok& tk = t->toks.data[i];
        if (tk.kind == DTK_VAR || tk.kind == DTK_PARAM) {
            if (tk.ref >= t->vars.count || (t->vars.data[tk.ref].flags & (CVF_TOP | CVF_SLOT))) return false;
            if (v != NONE && v != tk.ref) return false;
            v = tk.ref;
        } else if (tk.kind == DTK_PUNCT) {
            const char* s = t->pool->data + tk.text;
            if (strchr(s, '&') || strchr(s, '*') || !strcmp(s, "++") || !strcmp(s, "--") || strchr(s, '=')) return false;
        } else if (tk.kind != DTK_NUMBER && tk.kind != DTK_SPACE && tk.kind != DTK_TYPE) {
            return false;
        }
    }
    if (v == NONE) return false;
    *dep = v;
    return true;
}

// Subtree n never modifies `var` (no assignments, steps, for-inits, raw spliced text, or `&var`).
static bool var_unmodified(const CTree* t, u32 n, u32 var, u32 depth = 0) {
    if (depth > CT_PASS_MAX_DEPTH) return false;
    const CNode& cn = N(t, n);
    if (cn.kind == CS_RAW) return false;
    if (cn.kind == CS_STMT && ((cn.flags & (CSF_SET | CSF_STEP)) && cn.var == var)) return false;
    if (cn.kind == CS_STMT && cn.e[0] != NONE && cn.e[1] != NONE && ct_run_has_var(t, cn.e[0], var)) return false;
    if (cn.kind == CS_FOR && cn.var == var) return false;
    for (u32 c = ct_first_live(t, n); c != NONE; c = ct_next_live(t, c))
        if (!var_unmodified(t, c, var, depth + 1)) return false;
    return true;
}

// A; v = def; L:  ->  v = def; A; L:   when A (an if, loop or switch) jumps to L only after setting v itself (`v = x;
// goto L;`) and otherwise leaves v alone: the default goes first and the jumps to L become breaks / fall into L
// (a search loop's "not found" value). Handles constants and simple unmodified variables (`res = ptr`), no copies.
static bool hoist_defaults(CTree* t, Labels* L, u32 parent, u32 depth = 0) {
    if (depth > CT_PASS_MAX_DEPTH) return false;
    bool changed = false;
    for (u32 c = ct_first_live(t, parent); c != NONE; c = ct_next_live(t, c)) {
        changed |= hoist_defaults(t, L, c, depth + 1);
        const u8 k = N(t, c).kind;
        if (k != CS_IF && !is_loop(k) && k != CS_SWITCH) continue;
        const u32 a = c;
        u32 a_else = NONE, x = ct_next_live(t, a);
        if (k == CS_IF && x != NONE && N(t, x).kind == CS_ELSE) {
            a_else = x;
            x = ct_next_live(t, x);
        }
        u32 tseq[SINK_MAX], vars[SINK_MAX], deps[SINK_MAX], n = 0;
        for (; x != NONE && n < SINK_MAX && N(t, x).kind == CS_STMT; x = ct_next_live(t, x)) {
            const CNode& s = N(t, x);
            u32 dep = NONE;
            if (!(s.flags & CSF_SET) || (s.flags & (CSF_NORET | CSF_IMPURE)) || s.tail != NONE || s.var == NONE ||
                s.var >= t->vars.count || (t->vars.data[s.var].flags & (CVF_TOP | CVF_SLOT)) ||
                !simple_hoist_rhs(t, s.e[2], &dep) || dep == s.var || in_list(vars, n, s.var) ||
                (dep != NONE && in_list(vars, n, dep)))
                break;
            tseq[n] = x;
            deps[n] = dep;
            vars[n++] = s.var;
        }
        if (!n) continue;
        u32 target = NONE;
        if (x != NONE && targeted(t, L, x)) target = N(t, x).target;
        else if (x == NONE) target = fall_target(t, tseq[n - 1]);
        else continue;
        if (target == NONE || label_of(t, L, target) == NONE) continue;
        Vec<u32>& gs = L->sc_gs;
        gs.count = 0;
        bool ok = gotos_to(t, a, target, &gs);
        if (ok && a_else != NONE) ok = gotos_to(t, a_else, target, &gs);
        ok = ok && gs.count > 0 && hoist_ok(t, a, a, vars, n, target) && (a_else == NONE || hoist_ok(t, a_else, a, vars, n, target));
        for (u32 i = 0; i < n && ok; ++i) {
            ok = !ct_node_has_var(t, a, vars[i]) && !ct_run_has_var(t, N(t, a).tail, vars[i]);
            if (ok && deps[i] != NONE)
                ok = var_unmodified(t, a, deps[i]) && (a_else == NONE || var_unmodified(t, a_else, deps[i]));
        }
        // every jump sets each variable itself (a variable it left alone would now hold the default)
        for (u32 i = 0; i < gs.count && ok; ++i) {
            ok = exits_to_end(t, L, gs.data[i], a, a_else);
            for (u32 v = 0; v < n && ok; ++v) {
                bool set = false;
                for (u32 y = ct_prev_live(t, gs.data[i]); y != NONE && !set && N(t, y).kind == CS_STMT && (N(t, y).flags & CSF_SET) &&
                                                          in_list(vars, n, N(t, y).var);
                     y = ct_prev_live(t, y))
                    set = N(t, y).var == vars[v];
                ok = set;
            }
        }
        if (!ok) continue;
        for (u32 i = 0; i < n; ++i) {
            ct_unlink(t, tseq[i]);
            ct_insert_before(t, a, tseq[i]);
        }
        changed = true;
    }
    return changed;
}

static bool has_own_continue(const CTree* t, u32 n, u32 depth = 0);

// The break nodes that leave loop n (not nested loops / switches), up to `cap` of them; returns how many there are.
static u32 own_breaks(const CTree* t, u32 n, u32* out, u32 cap, u32 count, u32 depth = 0) {
    if (depth > CT_PASS_MAX_DEPTH) return cap + 1;
    for (u32 c = ct_first_live(t, n); c != NONE; c = ct_next_live(t, c)) {
        const u8 k = N(t, c).kind;
        if (k == CS_BREAK) {
            if (count < cap) out[count] = c;
            ++count;
        }
        if (k == CS_WHILE || k == CS_DO || k == CS_FOR || k == CS_SWITCH) continue;
        count = own_breaks(t, c, out, cap, count, depth + 1);
    }
    return count;
}

// for (;;) { ...; if (a) goto L; ...; if (b) break; ... } F; L:  ->  for (;;) { ...; if (a) goto L; ...; if (b) { F;
// break; } ... } L:   (the loop's only break gets the code it led to; the gotos to L then become breaks). F is moved,
// not copied, and kept short.
static bool break_tails(CTree* t, Labels* L, u32 parent, u32 depth = 0) {
    if (depth > CT_PASS_MAX_DEPTH) return false;
    bool changed = false;
    for (u32 c = ct_first_live(t, parent); c != NONE; c = ct_next_live(t, c)) {
        changed |= break_tails(t, L, c, depth + 1);
        if (N(t, c).kind != CS_FOR || N(t, c).e[0] != NONE || N(t, c).e[1] != NONE || N(t, c).e[2] != NONE) continue;
        u32 brk[2];
        if (own_breaks(t, c, brk, 2, 0) != 1) continue;
        // F: the statements after the loop, up to a label some goto in the loop targets (or the end falling into it);
        // no break / continue of an outer loop in it (inside this loop it would leave this one)
        const u32 first = ct_next_live(t, c);
        u32 x = first, size = 0;
        bool jumps = false;
        for (; x != NONE && N(t, x).kind != CS_LABEL && N(t, x).kind != CS_CASE && N(t, x).kind != CS_HANDLER &&
               N(t, x).kind != CS_ELSE && size <= 12;
             x = ct_next_live(t, x)) {
            size += tree_size(t, x);
            const u8 k = N(t, x).kind;
            jumps |= k == CS_BREAK || k == CS_CONTINUE ||
                     (!is_loop(k) && k != CS_SWITCH && (has_own_break(t, x) || has_own_continue(t, x))) ||
                     (k == CS_SWITCH && has_own_continue(t, x));
        }
        if (x == first || size > 12 || jumps) continue;
        u32 target = NONE;
        if (x != NONE && targeted(t, L, x)) target = N(t, x).target;
        else if (x == NONE) {
            u32 last = first;
            while (ct_next_live(t, last) != NONE) last = ct_next_live(t, last);
            if (!block_ends(t, parent) && !ends_path(t, last)) target = fall_target(t, last);
        }
        if (target == NONE || label_of(t, L, target) == NONE || !holds_goto(t, c, target) || !no_jump_in(t, L, first, x) ||
            eh_owner(t, brk[0]) != eh_owner(t, first))
            continue;
        for (u32 y = first; y != x;) {
            const u32 yn = ct_next_live(t, y);
            ct_unlink(t, y);
            ct_insert_before(t, brk[0], y);
            y = yn;
        }
        changed = true;
    }
    return changed;
}

// ---- loops ----

// A continue that belongs to loop `loop` (not to a nested loop).
static bool has_own_continue(const CTree* t, u32 n, u32 depth) {
    if (depth > CT_PASS_MAX_DEPTH) return true;
    for (u32 c = ct_first_live(t, n); c != NONE; c = ct_next_live(t, c)) {
        const u8 k = t->nodes.data[c].kind;
        if (k == CS_CONTINUE) return true;
        if (k == CS_WHILE || k == CS_DO || k == CS_FOR) continue;
        if (has_own_continue(t, c, depth + 1)) return true;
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

// Run is exactly `<var> <op> <number>` / `<var><op>` with the given texts (num / op2 NULL: not there).
static bool run_is(const CTree* t, u32 run, u32 var, const char* op, const char* num) {
    if (run == NONE) return false;
    const CRun& r = t->runs.data[run];
    u32 k = r.t0;
    auto text = [&](u32 i) { return t->pool->data + t->toks.data[i].text; };
    if (k >= r.t1 || (t->toks.data[k].kind != DTK_VAR && t->toks.data[k].kind != DTK_PARAM) || t->toks.data[k].ref != var) return false;
    ++k;
    while (k < r.t1 && t->toks.data[k].kind == DTK_SPACE) ++k;
    if (k >= r.t1 || strcmp(text(k), op)) return false;
    ++k;
    while (k < r.t1 && t->toks.data[k].kind == DTK_SPACE) ++k;
    if (!num) return k == r.t1;
    return k + 1 == r.t1 && t->toks.data[k].kind == DTK_NUMBER && !strcmp(text(k), num);
}

namespace {
// Whether the value a loop leaves in `var` can be read: an occurrence after the loop, or before it inside a loop
// around it (the next iteration), other than the initializing assignment; labels inside the loop and backward gotos
// make it give up.
struct DeadWalk {
    u32 var, loop, init;            // the variable, the loop, its initializing statement (or NONE)
    u32 around[8], naround;         // loops holding the loop
    u32 state;                      // 0 before the loop, 1 inside, 2 after
    bool bad;
    Vec<u32> label_seen;            // per block: its label was passed (a goto to it is a backward jump)
};
}  // namespace

static void dead_walk(const CTree* t, DeadWalk* w, u32 n, bool in_around, u32 depth = 0) {
    if (depth > CT_PASS_MAX_DEPTH) { w->bad = true; return; }
    const CNode& c = N(t, n);
    if (n == w->loop) w->state = 1;
    if (c.kind == CS_LABEL && c.target != NONE) {
        if (w->state == 1) w->bad = true;
        grow(&w->label_seen, c.target + 1, 0);
        w->label_seen.data[c.target] = 1;
    }
    if (c.kind == CS_GOTO && c.target < w->label_seen.count && w->label_seen.data[c.target]) w->bad = true;
    if (w->state != 1 && n != w->init && (ct_node_has_var(t, n, w->var) || ct_run_has_var(t, c.tail, w->var)) &&
        (w->state == 2 || in_around))
        w->bad = true;
    const bool ar = in_around || in_list(w->around, w->naround, n);
    for (u32 x = ct_first_live(t, n); x != NONE && !w->bad; x = ct_next_live(t, x)) dead_walk(t, w, x, ar, depth + 1);
    if (n == w->loop) w->state = 2;
}

// for (;;) { B; if (v == 1) break; v--; }  ->  do { B } while (--v != 0);   when nothing reads v after the loop (the
// do-while leaves 0 in it, not 1) and no continue skips the test.
static bool count_loop(CTree* t, u32 c) {
    const CNode& cn = N(t, c);
    if (cn.kind != CS_FOR || cn.e[0] != NONE || cn.e[1] != NONE || cn.e[2] != NONE) return false;
    const u32 step = ct_last_live(t, c), i = step != NONE ? ct_prev_live(t, step) : NONE;
    if (i == NONE || i == ct_first_live(t, c) || N(t, i).kind != CS_IF || ct_live_count(t, i) != 1 ||
        N(t, ct_first_live(t, i)).kind != CS_BREAK)
        return false;
    const CNode& st = N(t, step);
    const u32 v = st.var;
    if (st.kind != CS_STMT || !(st.flags & CSF_STEP) || v == NONE || st.tail != NONE || st.e[2] != NONE ||
        ct_run_len(t, st.e[1]) != 1 || strcmp(t->pool->data + t->toks.data[t->runs.data[st.e[1]].t0].text, "--"))
        return false;
    if (!run_is(t, N(t, i).e[0], v, "==", "1") || has_own_continue(t, c)) return false;
    if (v < t->vars.count && (t->vars.data[v].flags & (CVF_TOP | CVF_SLOT))) return false;      // (read through memory)
    // the initializing assignment right before the loop (a loop around this one runs it before every entry)
    u32 init = ct_prev_live(t, c);
    if (init != NONE && !(N(t, init).kind == CS_STMT && (N(t, init).flags & CSF_SET) && N(t, init).var == v &&
                          !ct_run_has_var(t, N(t, init).e[2], v)))
        init = NONE;
    DeadWalk w = {};
    w.var = v;
    w.loop = c;
    w.init = init;
    for (u32 p = N(t, c).parent; p != NONE && !w.bad; p = N(t, p).parent) {
        if (!is_loop(N(t, p).kind)) continue;
        if (w.naround == ARRAY_COUNT(w.around)) w.bad = true;
        else w.around[w.naround++] = p;
    }
    if (!w.bad) dead_walk(t, &w, t->body, false);
    vec_free(&w.label_seen);
    if (w.bad) return false;
    const u32 from = ct_mark(t);
    ct_tok(t, DTK_PUNCT, "--");
    const CRun vr = t->runs.data[st.e[0]];
    if (!vec_reserve(&t->toks, t->toks.count + (vr.t1 - vr.t0) + 1)) return false;
    for (u32 k = vr.t0; k < vr.t1; ++k) t->toks.data[t->toks.count++] = t->toks.data[k];
    ct_tok(t, DTK_SPACE, " ");
    ct_tok(t, DTK_PUNCT, "!=");
    ct_tok(t, DTK_SPACE, " ");
    ct_tok(t, DTK_NUMBER, "0");
    const u32 cond = ct_run(t, from);
    CNode& d = N(t, c);
    d.kind = CS_DO;
    d.e[0] = cond;
    d.tlo = N(t, i).lo;
    d.thi = N(t, i).hi;
    widen(d, N(t, step).lo, N(t, step).hi);
    ct_unlink(t, i);
    ct_unlink(t, step);
    return true;
}

static bool loops(CTree* t, u32 parent, u32 depth = 0) {
    if (depth > CT_PASS_MAX_DEPTH) return false;
    bool changed = false;
    for (u32 c = ct_first_live(t, parent); c != NONE; c = ct_next_live(t, c)) {
        changed |= loops(t, c, depth + 1);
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
        // for (;;) { ...; if (c) break; }  ->  do { ... } while (!c);   (no continue: in a do-while it would test c)
        if (cn.kind == CS_FOR && cn.e[0] == NONE && cn.e[1] == NONE && cn.e[2] == NONE) {
            const u32 i = ct_last_live(t, c);
            if (i != NONE && i != ct_first_live(t, c) && N(t, i).kind == CS_IF && N(t, i).e[1] != NONE &&
                ct_live_count(t, i) == 1 && N(t, ct_first_live(t, i)).kind == CS_BREAK && !has_own_continue(t, c)) {
                N(t, c).kind = CS_DO;
                N(t, c).e[0] = N(t, i).e[1];
                N(t, c).tlo = N(t, i).lo;
                N(t, c).thi = N(t, i).hi;
                ct_unlink(t, i);
                changed = true;
            }
        }
        changed |= count_loop(t, c);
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

static bool run_is_word(const CTree* t, u32 r, const char* w) {
    if (r == NONE) return false;
    const CRun& x = t->runs.data[r];
    return x.t1 == x.t0 + 1 && !strcmp(t->pool->data + t->toks.data[x.t0].text, w);
}

static bool cond_is_bool(const CTree* t, u32 r) {
    if (r == NONE) return false;
    const int p = ct_run_prec(t, r);
    if (p == 5 || p == 6 || p == 10 || p == 11) return true;
    return p == 1 && !strcmp(t->pool->data + t->toks.data[t->runs.data[r].t0].text, "!");
}

static u32 ternary_run(CTree* t, u32 cond, u32 a, u32 b) {
    if (run_is_word(t, a, "true") && run_is_word(t, b, "false") && cond_is_bool(t, cond)) return cond;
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

static bool ternaries(CTree* t, u32 parent, u32 depth = 0) {
    if (depth > CT_PASS_MAX_DEPTH) return false;
    bool changed = false;
    for (u32 c = ct_first_live(t, parent); c != NONE; c = ct_next_live(t, c)) {
        changed |= ternaries(t, c, depth + 1);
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

static bool guards(CTree* t, u32 parent, u32 depth = 0) {
    if (depth > CT_PASS_MAX_DEPTH) return false;
    bool changed = false;
    for (u32 c = ct_first_live(t, parent); c != NONE; c = ct_next_live(t, c)) {
        changed |= guards(t, c, depth + 1);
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

// if (c) { X; jump; } Y; jump2;  ->  if (!c) { Y; jump2; } X; jump;   (jump2 ends the block, Y is the shorter part:
// `if (c) { v--; continue; } break;` becomes `if (!c) break; v--;`)
static bool jump_guards(CTree* t, u32 parent, u32 depth = 0) {
    if (depth > CT_PASS_MAX_DEPTH) return false;
    bool changed = false;
    for (u32 c = ct_first_live(t, parent); c != NONE; c = ct_next_live(t, c)) {
        changed |= jump_guards(t, c, depth + 1);
        if (N(t, c).kind != CS_IF || N(t, c).e[1] == NONE) continue;
        const u32 nx = ct_next_live(t, c), last = ct_last_live(t, parent);
        if (nx == NONE || N(t, nx).kind == CS_ELSE || !ends_path(t, last) || !block_ends(t, c)) continue;
        u32 ysize = 0;
        bool ok = true;
        for (u32 x = nx; x != NONE && ok; x = ct_next_live(t, x)) {
            const u8 k = N(t, x).kind;
            ok = k != CS_LABEL && k != CS_CASE && k != CS_HANDLER && k != CS_ELSE;
            ysize += tree_size(t, x);
        }
        // (equal sizes: `if (c) continue; break;` becomes `if (!c) break;` and the continue at the loop end goes)
        const u32 xsize = tree_size(t, c) - 1, j1 = ct_last_live(t, c);
        if (!ok || ysize > xsize ||
            (ysize == xsize && (N(t, j1).kind != CS_CONTINUE || N(t, last).kind == CS_CONTINUE)))
            continue;
        const u32 tmp = ct_new(t, CS_BLOCK);
        ct_move_children(t, c, tmp, NONE);
        for (u32 x = nx; x != NONE;) {
            const u32 xn = ct_next_live(t, x);
            ct_unlink(t, x);
            ct_append(t, c, x);
            x = xn;
        }
        ct_move_children(t, tmp, parent, c);
        const u32 e0 = N(t, c).e[0];
        N(t, c).e[0] = N(t, c).e[1];
        N(t, c).e[1] = e0;
        changed = true;
    }
    return changed;
}

// ---- temporaries / dead assignments ----

// v = x; return v;  ->  return x;  (the return ends the path: nothing else reads that v)
static bool return_temps(CTree* t, u32 parent, u32 depth = 0) {
    if (depth > CT_PASS_MAX_DEPTH) return false;
    bool changed = false;
    for (u32 c = ct_first_live(t, parent); c != NONE;) {
        const u32 nx = ct_next_live(t, c);
        changed |= return_temps(t, c, depth + 1);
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

static bool count_occ(const CTree* t, u32 n, Vec<u32>* occ, u32 depth = 0) {
    if (depth > CT_PASS_MAX_DEPTH) return false;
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
        if (!count_occ(t, c, occ, depth + 1)) return false;
    }
    return true;
}

// Assignments to a variable that occurs nowhere else in the output (its value is never read), without calls.
static bool dead_assigns(CTree* t, u32 parent, Vec<u32>* occ, u32 depth = 0) {
    if (depth > CT_PASS_MAX_DEPTH) return false;
    bool changed = false;
    for (u32 c = ct_first_live(t, parent); c != NONE;) {
        const u32 nx = ct_next_live(t, c);
        changed |= dead_assigns(t, c, occ, depth + 1);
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

static void else_ifs(CTree* t, u32 parent, u32 depth = 0) {
    if (depth > CT_PASS_MAX_DEPTH) return;
    for (u32 c = ct_first_live(t, parent); c != NONE; c = ct_next_live(t, c)) {
        if (N(t, c).kind == CS_ELSE) N(t, c).flags |= CSF_CHAIN;
        else_ifs(t, c, depth + 1);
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
static bool nested_ifs(CTree* t, u32 parent, u32 depth = 0) {
    if (depth > CT_PASS_MAX_DEPTH) return false;
    bool changed = false;
    for (u32 c = ct_first_live(t, parent); c != NONE; c = ct_next_live(t, c)) {
        changed |= nested_ifs(t, c, depth + 1);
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
    const u32 sz = tree_size(t, t->body);
    L.budget = 12 + sz / 8;
    L.ret_budget = 16 + sz / 6;
    for (u32 round = 0; round < 6; ++round) {
        bool changed = false;
        if (fold & DFO_BOOL) changed |= nested_ifs(t, t->body);
        if (fold & DFO_GOTO) {
            // (the goto / label tables are rebuilt only after a step changed the tree)
            bool ok = labels_build(t, &L);
            if (ok) {
                bool step = goto_jumps(t, &L);
                if (step) ok = labels_build(t, &L);
                changed |= step;
            }
            if (ok) {
                bool step = if_gotos(t, &L, t->body);
                if (step) ok = labels_build(t, &L);
                changed |= step;
            }
            if (ok) {
                bool step = drop_unreachable(t, &L, t->body);
                if (step) ok = labels_build(t, &L);
                changed |= step;
            }
            if (ok) drop_labels(t, &L, t->body);
            changed |= empty_arms(t, t->body);
        }
        if (fold & DFO_RUNTIME) changed |= cpass_runtime_idioms(t, t->body);
        if (fold & DFO_TEMPS) changed |= return_temps(t, t->body);
        if (fold & DFO_DEAD) {
            Vec<u32>& occ = L.sc_occ;
            vec_reserve(&occ, t->vars.count + 1);
            occ.count = t->vars.count;
            memset(occ.data, 0, occ.count * sizeof(u32));
            if (count_occ(t, t->root, &occ)) changed |= dead_assigns(t, t->body, &occ);
        }
        if (fold & DFO_FOR) changed |= loops(t, t->body);
        if (fold & DFO_TERNARY) changed |= ternaries(t, t->body);
        if (fold & DFO_GUARD) {
            changed |= guards(t, t->body);
            changed |= jump_guards(t, t->body);
        }
        if (fold & DFO_GOTO) changed |= trailing_continues(t, t->body);
        // last resorts when nothing else applies any more: copies of longer path ends, statements sunk into if arms
        if (!changed && (fold & DFO_GOTO) && labels_build(t, &L)) {
            changed = hoist_defaults(t, &L, t->body);
            changed |= break_tails(t, &L, t->body);
            if (!changed) changed = tail_copies(t, &L);
            if (!changed) changed = sink_tails(t, &L, t->body);
        }
        if (!changed) break;
    }
    if (fold & DFO_ELSEIF) else_ifs(t, t->body);
    vec_free(&L.refs);
    vec_free(&L.label);
    vec_free(&L.gotos);
    vec_free(&L.rvas);
    vec_free(&L.sc_list);
    vec_free(&L.sc_labels);
    vec_free(&L.sc_gotos);
    vec_free(&L.sc_gs);
    vec_free(&L.sc_occ);
}
