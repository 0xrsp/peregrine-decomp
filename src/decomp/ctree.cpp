// Statement tree (ctree.h): building helpers, token-run queries, declaration placement and the printer that turns the
// tree into DecompOut tokens + the line map.
#include "decomp/ctree.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void ct_reset(CTree* t, Vec<char>* pool, bool il) {
    t->nodes.count = t->runs.count = t->toks.count = t->vars.count = t->phi_blocks.count = 0;
    t->pool = pool;
    t->il = il;
    if (++t->gen == 0) {                        // (wrapped: entries of generation 0 must not look current)
        memset(t->intern, 0, sizeof(t->intern));
        t->gen = 1;
    }
    t->root = ct_new(t, CS_ROOT);
    t->cur = t->root;
    t->body = NONE;
}

void ct_free(CTree* t) {
    vec_free(&t->nodes);
    vec_free(&t->runs);
    vec_free(&t->toks);
    vec_free(&t->vars);
    vec_free(&t->phi_blocks);
    CtDeclScratch& d = t->ds;
    Vec<u32>* u[] = { &d.pre, &d.post, &d.order, &d.first, &d.scope, &d.occ, &d.occ_first, &d.occ_count, &d.pairs, &d.gotos,
                      &d.label_node, &d.top_vars };
    for (Vec<u32>* v : u) vec_free(v);
    vec_free(&d.in_try);
    vec_free(&d.in_handler);
    vec_free(&d.eh);
}

// ---- building ----

static inline u32 pool_add(CTree* t, const char* s, u32 n) {
    Vec<char>* p = t->pool;
    const u32 at = p->count;
    if (at + n + 1 > p->cap && !vec_reserve(p, at + n + 1)) return 0;
    memcpy(p->data + at, s, n);
    p->data[at + n] = 0;
    p->count = at + n + 1;
    return at;
}

u32 ct_text_n(CTree* t, const char* s, u32 n) {
    if (n > 7) return pool_add(t, s, n);
    u64 key = 0;
    switch (n) {
        case 7: key |= (u64)(u8)s[6] << 48; [[fallthrough]];
        case 6: key |= (u64)(u8)s[5] << 40; [[fallthrough]];
        case 5: key |= (u64)(u8)s[4] << 32; [[fallthrough]];
        case 4: key |= (u64)(u8)s[3] << 24; [[fallthrough]];
        case 3: key |= (u64)(u8)s[2] << 16; [[fallthrough]];
        case 2: key |= (u64)(u8)s[1] << 8;  [[fallthrough]];
        case 1: key |= (u64)(u8)s[0];       break;
        default: break;
    }
    CtIntern& e = t->intern[(key * 0x9E3779B97F4A7C15ull) >> 56];
    if (e.gen == t->gen && e.key == key) return e.off;
    const u32 at = pool_add(t, s, n);
    e.key = key;
    e.off = at;
    e.gen = t->gen;
    return at;
}

void ct_tok_n(CTree* t, u8 kind, const char* s, u32 n, u32 ref, Rva site) {
    const u32 text = ct_text_n(t, s, n);
    DcTok* k = vec_push(&t->toks);
    if (k) { k->kind = kind; k->len = n < 0xFFFFu ? (u16)n : 0xFFFFu; k->text = text; k->ref = ref; k->site = site; }
}

u32 ct_new(CTree* t, u8 kind) {
    CNode* n = vec_push(&t->nodes);
    if (!n) return NONE;
    memset(n, 0, sizeof(*n));
    n->kind = kind;
    n->parent = n->first = n->last = n->next = n->prev = NONE;
    n->e[0] = n->e[1] = n->e[2] = n->tail = n->var = n->target = NONE;
    n->lo = n->tlo = n->il_addr = RVA_NONE;
    n->hi = n->thi = 0;
    return t->nodes.count - 1;
}

void ct_append(CTree* t, u32 parent, u32 n) {
    if (n == NONE || parent == NONE) return;
    CNode& p = t->nodes.data[parent];
    CNode& c = t->nodes.data[n];
    c.parent = parent;
    c.prev = p.last;
    c.next = NONE;
    if (p.last != NONE) t->nodes.data[p.last].next = n;
    else p.first = n;
    p.last = n;
}

u32 ct_add(CTree* t, u8 kind) {
    const u32 n = ct_new(t, kind);
    ct_append(t, t->cur, n);
    return n;
}

void ct_push(CTree* t, u32 node) { if (node != NONE) t->cur = node; }
void ct_pop(CTree* t) {
    if (t->cur != NONE && t->nodes.data[t->cur].parent != NONE) t->cur = t->nodes.data[t->cur].parent;
}

u32 ct_run(CTree* t, u32 from) {
    if (t->toks.count <= from) return NONE;
    CRun* r = vec_push(&t->runs);
    if (!r) return NONE;
    r->t0 = from;
    r->t1 = t->toks.count;
    return t->runs.count - 1;
}

u32 ct_run_copy(CTree* t, u32 run) {
    if (run == NONE) return NONE;
    const u32 from = t->toks.count;
    const CRun r = t->runs.data[run];
    const u32 n = r.t1 - r.t0;
    if (!vec_reserve(&t->toks, from + n + 1)) return NONE;
    if (n) memcpy(t->toks.data + from, t->toks.data + r.t0, (size_t)n * sizeof(DcTok));
    t->toks.count = from + n;
    return ct_run(t, from);
}

void ct_unlink(CTree* t, u32 n) {
    CNode& c = t->nodes.data[n];
    if (c.parent == NONE) return;
    CNode& p = t->nodes.data[c.parent];
    if (c.prev != NONE) t->nodes.data[c.prev].next = c.next;
    else p.first = c.next;
    if (c.next != NONE) t->nodes.data[c.next].prev = c.prev;
    else p.last = c.prev;
    c.parent = c.prev = c.next = NONE;
}

void ct_insert_before(CTree* t, u32 at, u32 n) {
    CNode& a = t->nodes.data[at];
    CNode& c = t->nodes.data[n];
    c.parent = a.parent;
    c.next = at;
    c.prev = a.prev;
    if (a.prev != NONE) t->nodes.data[a.prev].next = n;
    else t->nodes.data[a.parent].first = n;
    t->nodes.data[at].prev = n;
}

void ct_insert_after(CTree* t, u32 at, u32 n) {
    CNode& a = t->nodes.data[at];
    CNode& c = t->nodes.data[n];
    c.parent = a.parent;
    c.prev = at;
    c.next = a.next;
    if (a.next != NONE) t->nodes.data[a.next].prev = n;
    else t->nodes.data[a.parent].last = n;
    t->nodes.data[at].next = n;
}

void ct_move_children(CTree* t, u32 from, u32 to_parent, u32 after) {
    u32 at = after;
    for (u32 c = t->nodes.data[from].first; c != NONE;) {
        const u32 nx = t->nodes.data[c].next;
        ct_unlink(t, c);
        if (at == NONE) {
            const u32 f = t->nodes.data[to_parent].first;
            if (f == NONE) ct_append(t, to_parent, c);
            else ct_insert_before(t, f, c);
        } else {
            ct_insert_after(t, at, c);
        }
        at = c;
        c = nx;
    }
}

u32 ct_live_count(const CTree* t, u32 parent) {
    u32 n = 0;
    for (u32 c = ct_first_live(t, parent); c != NONE; c = ct_next_live(t, c)) ++n;
    return n;
}

// ---- run queries ----

static const char* tk_text(const CTree* t, const DcTok& k) { return t->pool->data + k.text; }

bool ct_run_has_var(const CTree* t, u32 run, u32 var) {
    if (run == NONE) return false;
    const CRun& r = t->runs.data[run];
    for (u32 i = r.t0; i < r.t1; ++i) {
        const DcTok& k = t->toks.data[i];
        if ((k.kind == DTK_VAR || k.kind == DTK_PARAM) && k.ref == var) return true;
    }
    return false;
}

bool ct_node_has_var(const CTree* t, u32 n, u32 var) {
    const CNode& c = t->nodes.data[n];
    for (u32 i = 0; i < 3; ++i)
        if (ct_run_has_var(t, c.e[i], var)) return true;
    return false;
}

// A function name followed by "(": a call (intrinsics included: conservative).
bool ct_run_has_call(const CTree* t, u32 run) {
    if (run == NONE) return false;
    const CRun& r = t->runs.data[run];
    const DcTok* toks = t->toks.data;
    const char* pool = t->pool->data;
    for (u32 i = r.t0; i + 1 < r.t1; ++i) {
        const char* nx = pool + toks[i + 1].text;
        if (nx[0] != '(' || nx[1] != 0) continue;
        const DcTok& k = toks[i];
        if (k.kind == DTK_FUNC) return true;
        // (expr)(args), obj->__vftable[n](args): indirect calls; not a cast `(T)(x)` / `*(T *)(p + 4)`
        if (k.kind != DTK_PUNCT) continue;
        const char* s = pool + k.text;
        const size_t n = strlen(s);
        const bool cast = (i > r.t0 && toks[i - 1].kind == DTK_TYPE) || (n == 3 && s[0] == ' ' && s[1] == '*' && s[2] == ')');
        if (n && (s[n - 1] == ')' || s[n - 1] == ']') && !cast) return true;
    }
    return false;
}

// A unary `*` (dereference), `->`, `[`, or a global name read: the value depends on memory.
bool ct_run_reads_memory(const CTree* t, u32 run) {
    if (run == NONE) return false;
    const CRun& r = t->runs.data[run];
    const DcTok* toks = t->toks.data;
    const char* pool = t->pool->data;
    for (u32 i = r.t0; i < r.t1; ++i) {
        const DcTok& k = toks[i];
        if (k.kind == DTK_GLOBAL) return true;
        if (k.kind != DTK_PUNCT) continue;
        const char* s = pool + k.text;
        if ((s[0] == '-' && s[1] == '>' && s[2] == 0) || strchr(s, '[')) return true;
        if (s[0] == '*' && s[1] == 0 && (i == r.t0 || toks[i - 1].kind != DTK_SPACE)) return true;
    }
    return false;
}

bool ct_runs_equal(const CTree* t, u32 a, u32 b) {
    if (a == NONE || b == NONE) return a == b;
    const CRun& x = t->runs.data[a];
    const CRun& y = t->runs.data[b];
    const u32 n = x.t1 - x.t0;
    if (n != y.t1 - y.t0) return false;
    const DcTok* toks = t->toks.data;
    const char* pool = t->pool->data;
    for (u32 i = 0; i < n; ++i) {
        const DcTok& p = toks[x.t0 + i];
        const DcTok& q = toks[y.t0 + i];
        if (p.kind != q.kind) return false;
        if (p.text != q.text && strcmp(pool + p.text, pool + q.text)) return false;
        if ((p.kind == DTK_VAR || p.kind == DTK_PARAM) && p.ref != q.ref) return false;
    }
    return true;
}

u32 ct_run_chars(const CTree* t, u32 run) {
    if (run == NONE) return 0;
    u32 n = 0;
    const CRun& r = t->runs.data[run];
    const DcTok* toks = t->toks.data;
    const char* pool = t->pool->data;
    for (u32 i = r.t0; i < r.t1; ++i)
        n += toks[i].len != 0xFFFFu ? (u32)toks[i].len : (u32)strlen(pool + toks[i].text);
    return n;
}

// Precedence levels as in emit.cpp: 0 primary, 2 unary, 3 * / %, 4 + -, 5 shifts, 6 relational, 7 equality, 8 &,
// 9 ^, 10 |, 11 &&, 12 ||, 13 ?:, 14 assignment. Binary operators are the punctuation tokens with a space before them.
int ct_run_prec(const CTree* t, u32 run) {
    if (run == NONE) return 0;
    const CRun& r = t->runs.data[run];
    int depth = 0, prec = 0;
    for (u32 i = r.t0; i < r.t1; ++i) {
        const DcTok& k = t->toks.data[i];
        if (k.kind != DTK_PUNCT) continue;
        const char* s = tk_text(t, k);
        const int d0 = depth;
        for (const char* c = s; *c; ++c) {
            if (*c == '(' || *c == '[') ++depth;
            else if (*c == ')' || *c == ']') --depth;
        }
        if (d0 || depth || strpbrk(s, "()[]")) continue;     // inside / around parentheses and brackets
        const bool binary = i > r.t0 && t->toks.data[i - 1].kind == DTK_SPACE;
        int p = 0;
        if (binary) {
            if (!strcmp(s, "*") || !strcmp(s, "/") || !strcmp(s, "%")) p = 3;
            else if (!strcmp(s, "+") || !strcmp(s, "-")) p = 4;
            else if (!strcmp(s, "<<") || !strcmp(s, ">>")) p = 5;
            else if (!strcmp(s, "<") || !strcmp(s, ">") || !strcmp(s, "<=") || !strcmp(s, ">=")) p = 6;
            else if (!strcmp(s, "==") || !strcmp(s, "!=")) p = 7;
            else if (!strcmp(s, "&")) p = 8;
            else if (!strcmp(s, "^")) p = 9;
            else if (!strcmp(s, "|")) p = 10;
            else if (!strcmp(s, "&&")) p = 11;
            else if (!strcmp(s, "||")) p = 12;
            else if (!strcmp(s, "?") || !strcmp(s, ":")) p = 13;
            else if (strchr(s, '=')) p = 14;
        } else if (strcmp(s, ".") && strcmp(s, "->")) {
            p = 2;                                  // prefix operator (- ! ~ * &) or a postfix ++ / --
        }
        if (p > prec) prec = p;
    }
    // a parenthesized / cast leading part followed by more tokens is unary at most (casts) unless operators followed
    if (!prec) {
        const DcTok& f = t->toks.data[r.t0];
        if (f.kind == DTK_PUNCT && !strcmp(tk_text(t, f), "(")) {
            // "(T)x" is a cast (unary); "(a + b)" alone is primary
            int d = 0;
            u32 close = r.t1;
            for (u32 i = r.t0; i < r.t1; ++i) {
                const char* s = tk_text(t, t->toks.data[i]);
                if (t->toks.data[i].kind != DTK_PUNCT) continue;
                for (const char* c = s; *c; ++c) {
                    if (*c == '(' || *c == '[') ++d;
                    else if (*c == ')' || *c == ']') --d;
                }
                if (!d) { close = i; break; }
            }
            if (close + 1 < r.t1) {
                // "(f)(args)" stays primary; "(T)x" is unary
                const char* nx = tk_text(t, t->toks.data[close + 1]);
                if (strcmp(nx, "(") && strcmp(nx, "[") && strcmp(nx, "->")) prec = 2;
            }
        }
    }
    return prec;
}

// ---- declaration placement ----

namespace {
constexpr u32 CT_MAX_DEPTH = 256;

struct DeclWalk {
    CTree* t;
    Vec<u32> pre, post;             // per node: preorder number, end of its subtree
    Vec<u32> order;                 // preorder -> node
    Vec<u8> eh;                     // per node: inside a try body (1) / a handler (2) of an ancestor
};
}  // namespace

static void number(DeclWalk* w, u32 n, u8 eh, u32 depth = 0) {
    w->pre.data[n] = w->order.count;
    w->eh.data[n] = eh;
    vec_push(&w->order, n);
    const u8 k = w->t->nodes.data[n].kind;
    const u8 inner = eh | (k == CS_TRY ? 1 : 0) | (k == CS_HANDLER ? 2 : 0);
    if (depth < CT_MAX_DEPTH)
        for (u32 c = w->t->nodes.data[n].first; c != NONE; c = w->t->nodes.data[c].next) number(w, c, inner, depth + 1);
    w->post.data[n] = w->order.count;
}

// The scope an occurrence in node n's own runs belongs to: a for header its loop, everything else the parent block.
static u32 occ_scope(const CTree* t, u32 n) {
    const CNode& c = t->nodes.data[n];
    return c.kind == CS_FOR ? n : c.parent;
}

static bool is_loop(u8 k) { return k == CS_WHILE || k == CS_DO || k == CS_FOR; }

static u32 lca(const DeclWalk* w, u32 a, u32 b) {
    const CTree* t = w->t;
    if (a == NONE) return b;
    if (b == NONE) return a;
    while (a != NONE && !(w->pre.data[a] <= w->pre.data[b] && w->post.data[b] <= w->post.data[a])) a = t->nodes.data[a].parent;
    return a;
}

static bool has_phi(const CTree* t, u32 var, u32 block) {
    const CVar& v = t->vars.data[var];
    for (u32 i = 0; i < v.phi_count; ++i)
        if (t->phi_blocks.data[v.phi_first + i] == block) return true;
    return false;
}

// The direct child of `scope` whose subtree holds node n.
static u32 child_towards(const CTree* t, u32 scope, u32 n) {
    u32 c = n;
    while (c != NONE && t->nodes.data[c].parent != scope) c = t->nodes.data[c].parent;
    return c;
}

void ct_place_decls(CTree* t, bool top, bool keep_unused) {
    const u32 nn = t->nodes.count, nv = t->vars.count;
    if (t->body == NONE) return;
    CtDeclScratch& ds = t->ds;
    DeclWalk w = { t, ds.pre, ds.post, ds.order, ds.eh };
    w.order.count = 0;
    vec_reserve(&w.pre, nn + 1);
    vec_reserve(&w.post, nn + 1);
    vec_reserve(&w.eh, nn + 1);
    w.pre.count = w.post.count = w.eh.count = nn;
    for (u32 i = 0; i < nn; ++i) w.pre.data[i] = w.post.data[i] = NONE;
    number(&w, t->root, 0);
    // occurrences per variable: first node (preorder), scope LCA, inside try / handler bodies, preorder positions
    Vec<u32>& first = ds.first;
    Vec<u32>& scope = ds.scope;
    Vec<u32>& occ = ds.occ;
    Vec<u32>& occ_first = ds.occ_first;
    Vec<u32>& occ_count = ds.occ_count;
    Vec<u8>& in_try = ds.in_try;
    Vec<u8>& in_handler = ds.in_handler;
    vec_reserve(&first, nv + 1);
    vec_reserve(&scope, nv + 1);
    vec_reserve(&in_try, nv + 1);
    vec_reserve(&in_handler, nv + 1);
    vec_reserve(&occ_first, nv + 1);
    vec_reserve(&occ_count, nv + 1);
    first.count = scope.count = in_try.count = in_handler.count = occ_first.count = occ_count.count = nv;
    for (u32 v = 0; v < nv; ++v) {
        first.data[v] = scope.data[v] = NONE;
        in_try.data[v] = in_handler.data[v] = 0;
        occ_count.data[v] = 0;
    }
    Vec<u32>& pairs = ds.pairs;                     // (var, preorder) in preorder
    Vec<u32>& gotos = ds.gotos;
    Vec<u32>& label_node = ds.label_node;
    pairs.count = gotos.count = label_node.count = 0;
    for (u32 i = 0; i < w.order.count; ++i) {
        const u32 n = w.order.data[i];
        const CNode& c = t->nodes.data[n];
        if (c.kind == CS_GOTO && c.target != NONE) vec_push(&gotos, n);
        if (c.kind == CS_LABEL && c.target != NONE) {
            while (label_node.count <= c.target) vec_push(&label_node, NONE);
            label_node.data[c.target] = n;
        }
        const u32 runs[4] = { c.e[0], c.e[1], c.e[2], c.tail };
        for (u32 r : runs) {
            if (r == NONE) continue;
            const CRun& rr = t->runs.data[r];
            for (u32 k = rr.t0; k < rr.t1; ++k) {
                const DcTok& tk = t->toks.data[k];
                if (tk.kind != DTK_VAR || tk.ref >= nv) continue;
                const u32 v = tk.ref;
                t->vars.data[v].flags |= CVF_USED;
                if (first.data[v] == NONE) first.data[v] = n;
                scope.data[v] = lca(&w, scope.data[v], occ_scope(t, n));
                if (!occ_count.data[v] || pairs.data[pairs.count - 1] != i || pairs.data[pairs.count - 2] != v) {
                    vec_push(&pairs, v);
                    vec_push(&pairs, i);
                    ++occ_count.data[v];
                }
                if (w.eh.data[n] & 1) in_try.data[v] = 1;
                if (w.eh.data[n] & 2) in_handler.data[v] = 1;
            }
        }
    }
    {
        u32 at = 0;
        for (u32 v = 0; v < nv; ++v) { occ_first.data[v] = at; at += occ_count.data[v]; occ_count.data[v] = 0; }
        vec_reserve(&occ, at + 1);
        occ.count = at;
        for (u32 i = 0; i < pairs.count; i += 2) {
            const u32 v = pairs.data[i];
            occ.data[occ_first.data[v] + occ_count.data[v]++] = pairs.data[i + 1];      // sorted: pairs are in preorder
        }
    }
    // any occurrence of v in preorder range [lo, hi)
    auto occurs_in = [&](u32 v, u32 lo, u32 hi) {
        const u32* o = occ.data + occ_first.data[v];
        u32 a = 0, b = occ_count.data[v];
        while (a < b) {
            const u32 m = (a + b) / 2;
            if (o[m] < lo) a = m + 1;
            else b = m;
        }
        return a < occ_count.data[v] && o[a] < hi;
    };
    // A goto from outside preorder range [lo, hi) lands on a label inside it after which v's value still matters
    // (an occurrence from the label on, or anywhere in a loop around the label): v must outlive the range.
    auto jumped_into = [&](u32 v, u32 lo, u32 hi) {
        for (u32 g = 0; g < gotos.count; ++g) {
            const u32 gn = gotos.data[g];
            const u32 tg = t->nodes.data[gn].target;
            const u32 L = tg < label_node.count ? label_node.data[tg] : NONE;
            if (L == NONE || w.pre.data[L] < lo || w.pre.data[L] >= hi) continue;
            if (w.pre.data[gn] >= lo && w.pre.data[gn] < hi) continue;
            if (occurs_in(v, w.pre.data[L], hi)) return true;
            for (u32 x = t->nodes.data[L].parent; x != NONE && w.pre.data[x] >= lo; x = t->nodes.data[x].parent)
                if (is_loop(t->nodes.data[x].kind) && occurs_in(v, w.pre.data[x], w.post.data[x])) return true;
        }
        return false;
    };
    Vec<u32>& top_vars = ds.top_vars;
    top_vars.count = 0;
    for (u32 v = 0; v < nv; ++v) {
        CVar& cv = t->vars.data[v];
        if (cv.flags & (CVF_PARAM | CVF_PREDECL)) continue;
        if (!(cv.flags & CVF_USED)) {
            if (keep_unused) vec_push(&top_vars, v);
            continue;
        }
        bool at_top = top || (cv.flags & CVF_TOP) || (in_try.data[v] && in_handler.data[v]);
        u32 s = scope.data[v];
        while (!at_top && s != NONE && (t->nodes.data[s].kind == CS_SWITCH || t->nodes.data[s].kind == CS_CASE)) s = t->nodes.data[s].parent;
        if (s == NONE || s == t->root) s = t->body;
        u32 at = NONE, lead = NONE;                 // the child of s the declaration goes before, labels in front of it
        bool with_def = false, in_for = false;
        while (!at_top) {
            const CNode& sn = t->nodes.data[s];
            if (sn.kind == CS_FOR && ct_node_has_var(t, s, v)) {
                // `for (int i = 0; ...)`: the init assigns the variable without reading it
                if (sn.var == v && !(sn.flags & CSF_DECL) && !(cv.flags & CVF_FNPTR) && sn.e[0] != NONE &&
                    !jumped_into(v, w.pre.data[s], w.post.data[s])) {
                    in_for = true;
                    break;
                }
                s = sn.parent;
                while (s != NONE && (t->nodes.data[s].kind == CS_SWITCH || t->nodes.data[s].kind == CS_CASE)) s = t->nodes.data[s].parent;
                if (s == NONE) { at_top = true; break; }
                continue;
            }
            at = child_towards(t, s, first.data[v]);
            // an else / handler stays right after its if / try: the declaration goes before those
            while (at != NONE && (t->nodes.data[at].kind == CS_ELSE || t->nodes.data[at].kind == CS_HANDLER)) at = ct_prev_live(t, at);
            if (at == NONE) { at_top = true; break; }
            const CNode& an = t->nodes.data[at];
            with_def = an.kind == CS_STMT && (an.flags & CSF_SET) && an.var == v && !(an.flags & CSF_DECL) &&
                       !ct_run_has_var(t, an.e[2], v) && first.data[v] == at;
            // a label is followed by a statement, not a declaration: declare before the labels (a jump to them then
            // enters the variable's scope, fine for its definition right after; a read there needs it from outside)
            lead = at;
            while (ct_prev_live(t, lead) != NONE && t->nodes.data[ct_prev_live(t, lead)].kind == CS_LABEL) lead = ct_prev_live(t, lead);
            if (lead != at && !with_def) {
                if (jumped_into(v, w.pre.data[lead], w.post.data[s])) { at_top = true; break; }
            }
            // an inlined body's marker comment stays right above its code
            const u32 pc = ct_prev_live(t, lead);
            if (!with_def && pc != NONE && t->nodes.data[pc].kind == CS_COMMENT && (t->nodes.data[pc].flags & CSF_INLINED)) lead = pc;
            if (lead != at || !with_def) {
                // not in dead space right after a return / goto: at the top instead
                const u32 pv = ct_prev_live(t, lead);
                const u8 pk = pv != NONE ? t->nodes.data[pv].kind : (u8)CS_ROOT;
                if (pk == CS_RETURN || pk == CS_GOTO || pk == CS_BREAK || pk == CS_CONTINUE ||
                    (pk == CS_STMT && (t->nodes.data[pv].flags & CSF_NORET))) { at_top = true; break; }
            }
            if (!with_def) {
                // a value carried around an enclosing loop (live phi at its header) is declared outside the loop
                u32 moved = NONE;
                for (u32 p = s; p != NONE && p != t->body; p = t->nodes.data[p].parent)
                    if (is_loop(t->nodes.data[p].kind) && t->nodes.data[p].target != NONE && has_phi(t, v, t->nodes.data[p].target)) moved = p;
                if (moved != NONE) {
                    s = t->nodes.data[moved].parent;
                    while (s != NONE && (t->nodes.data[s].kind == CS_SWITCH || t->nodes.data[s].kind == CS_CASE)) s = t->nodes.data[s].parent;
                    if (s == NONE) { at_top = true; break; }
                    continue;
                }
            }
            if (jumped_into(v, w.pre.data[at], w.post.data[s])) { at_top = true; break; }
            break;
        }
        if (at_top) { vec_push(&top_vars, v); continue; }
        if (in_for) { t->nodes.data[s].flags |= CSF_DECL; continue; }
        if (with_def && lead == at) { t->nodes.data[at].flags |= CSF_DECL; continue; }
        at = lead;
        const u32 d = ct_new(t, CS_DECL);
        t->nodes.data[d].var = v;
        ct_insert_before(t, at, d);
        // the blank line before a loop goes before its declarations
        if (t->nodes.data[at].flags & CSF_BLANK) {
            t->nodes.data[at].flags &= ~CSF_BLANK;
            t->nodes.data[d].flags |= CSF_BLANK;
        }
        u32 p = t->nodes.data[d].prev;              // declarations before one statement: in variable order
        while (p != NONE && t->nodes.data[p].kind == CS_DECL && t->nodes.data[p].var > v) {
            const u16 bl = t->nodes.data[p].flags & CSF_BLANK;
            ct_unlink(t, d);
            ct_insert_before(t, p, d);
            t->nodes.data[p].flags &= ~CSF_BLANK;
            t->nodes.data[d].flags |= bl;
            p = t->nodes.data[d].prev;
        }
    }
    // the rest at the top of the body, in variable order (with the ones placed before the first statement), then a
    // blank line
    u32 after = NONE;
    for (u32 i = 0; i < top_vars.count; ++i) {
        const u32 d = ct_new(t, CS_DECL);
        t->nodes.data[d].var = top_vars.data[i];
        t->nodes.data[d].tail = t->vars.data[top_vars.data[i]].cmt;
        if (after == NONE) {
            const u32 f = t->nodes.data[t->body].first;
            if (f == NONE) ct_append(t, t->body, d);
            else ct_insert_before(t, f, d);
        } else {
            ct_insert_after(t, after, d);
        }
        after = d;
    }
    // a blank line after the declarations the body starts with
    {
        u32 nx = ct_first_live(t, t->body);
        const bool decls = nx != NONE && t->nodes.data[nx].kind == CS_DECL;
        while (nx != NONE && t->nodes.data[nx].kind == CS_DECL) nx = ct_next_live(t, nx);
        if (decls && nx != NONE) t->nodes.data[nx].flags |= CSF_BLANK;
    }
    ds.pre = w.pre;                                 // (kept for the next function)
    ds.post = w.post;
    ds.order = w.order;
    ds.eh = w.eh;
}

// ---- printing ----

namespace {
struct Printer {
    CTree* t;
    DecompOut* out;
    u32 s_ind, s_sp, s_open, s_close, s_nl, s_semi;
    u32 line_start;
    Rva lo, hi;
    Vec<u8> label_used;             // per block
};
}  // namespace

static void p_tok(Printer* p, u8 kind, u32 text, u16 len = 1, u32 ref = NONE, Rva site = RVA_NONE) {
    DcTok* k = vec_push(&p->out->toks);
    if (k) { k->kind = kind; k->len = len; k->text = text; k->ref = ref; k->site = site; }
}

static void p_str(Printer* p, u8 kind, const char* s) {
    const u32 n = (u32)strlen(s);
    p_tok(p, kind, ct_text_n(p->t, s, n), n < 0xFFFFu ? (u16)n : 0xFFFFu);
}

static void p_run(Printer* p, u32 run) {
    if (run == NONE) return;
    const CRun& r = p->t->runs.data[run];
    const u32 n = r.t1 - r.t0;
    if (!n) return;
    const u32 at = p->out->toks.count;
    if (!vec_reserve(&p->out->toks, at + n + 1)) return;
    memcpy(p->out->toks.data + at, p->t->toks.data + r.t0, (size_t)n * sizeof(DcTok));
    p->out->toks.count = at + n;
}

static void p_range(Printer* p, Rva lo, Rva hi) {
    if (lo == RVA_NONE) return;
    if (p->lo == RVA_NONE || lo < p->lo) p->lo = lo;
    if (hi > p->hi) p->hi = hi;
}

static void p_nl(Printer* p) {
    const u32 idx = p->out->lines.count;
    p_tok(p, DTK_NEWLINE, p->s_nl, 1, idx);
    DecompLine* ln = vec_push(&p->out->lines);
    if (ln) {
        ln->first_tok = p->line_start;
        ln->tok_count = p->out->toks.count - p->line_start;
        ln->lo = p->lo;
        ln->hi = p->lo == RVA_NONE ? RVA_NONE : p->hi;
    }
    p->line_start = p->out->toks.count;
    p->lo = RVA_NONE;
    p->hi = 0;
}

static void p_ind(Printer* p, u32 depth) {
    for (u32 i = 0; i < depth; ++i) p_tok(p, DTK_SPACE, p->s_ind, 4);
}

static void p_il_addr(Printer* p, const CNode& c) {
    if (!p->t->il) return;
    char buf[24];
    if (c.il_addr == RVA_NONE) return;
    const u32 n = (u32)snprintf(buf, sizeof(buf), "%08X  ", c.il_addr);
    p_tok(p, DTK_COMMENT, ct_text_n(p->t, buf, n), (u16)n, c.il_addr);
}

static bool is_jump(const CNode& c) {
    return c.kind == CS_RETURN || c.kind == CS_GOTO || c.kind == CS_BREAK || c.kind == CS_CONTINUE;
}

static void p_node(Printer* p, u32 n, u32 depth, bool first);

static void p_children(Printer* p, u32 n, u32 depth) {
    if (depth > CT_MAX_DEPTH) return;
    bool first = true;
    for (u32 c = ct_first_live(p->t, n); c != NONE; c = ct_next_live(p->t, c)) {
        const CNode& cn = p->t->nodes.data[c];
        if (cn.kind == CS_LABEL && !p->t->il && (cn.target >= p->label_used.count || !p->label_used.data[cn.target])) continue;
        p_node(p, c, depth, first);
        first = false;
    }
}

static void p_decl_prefix(Printer* p, u32 var) {
    if (var >= p->t->vars.count) return;
    const CVar& v = p->t->vars.data[var];
    p_run(p, v.type);
    if (!(v.flags & CVF_FNPTR)) p_tok(p, DTK_SPACE, p->s_sp);
}

// The body of a statement-like node on the current line (no indentation, no newline).
static void p_simple(Printer* p, u32 n) {
    const CNode& c = p->t->nodes.data[n];
    p_range(p, c.lo, c.hi);
    switch (c.kind) {
        case CS_STMT:
            if (c.flags & CSF_DECL) p_decl_prefix(p, c.var);
            p_run(p, c.e[0]);
            if ((c.flags & CSF_DECL) && c.var < p->t->vars.count && (p->t->vars.data[c.var].flags & CVF_FNPTR))
                p_run(p, p->t->vars.data[c.var].suffix);
            p_run(p, c.e[1]);
            p_run(p, c.e[2]);
            p_tok(p, DTK_PUNCT, p->s_semi);
            if (c.tail != NONE) { p_tok(p, DTK_SPACE, p->s_sp); p_run(p, c.tail); }
            return;
        case CS_RETURN:
            p_str(p, DTK_KEYWORD, "return");
            if (c.e[0] != NONE) { p_tok(p, DTK_SPACE, p->s_sp); p_run(p, c.e[0]); }
            p_tok(p, DTK_PUNCT, p->s_semi);
            if (c.tail != NONE) { p_tok(p, DTK_SPACE, p->s_sp); p_run(p, c.tail); }
            return;
        case CS_GOTO:
            p_str(p, DTK_KEYWORD, "goto");
            p_tok(p, DTK_SPACE, p->s_sp);
            p_run(p, c.e[0]);
            p_tok(p, DTK_PUNCT, p->s_semi);
            return;
        case CS_BREAK: p_str(p, DTK_KEYWORD, "break"); p_tok(p, DTK_PUNCT, p->s_semi); return;
        case CS_CONTINUE: p_str(p, DTK_KEYWORD, "continue"); p_tok(p, DTK_PUNCT, p->s_semi); return;
        case CS_COMMENT: case CS_RAW: p_run(p, c.e[0]); return;
        case CS_DECL: {
            const CVar& v = p->t->vars.data[c.var];
            p_run(p, v.type);
            if (!(v.flags & CVF_FNPTR)) p_tok(p, DTK_SPACE, p->s_sp);
            p_run(p, v.name);
            p_run(p, v.suffix);
            p_tok(p, DTK_PUNCT, p->s_semi);
            if (c.tail != NONE) { p_tok(p, DTK_SPACE, p->s_sp); p_run(p, c.tail); }
            return;
        }
        default: return;
    }
}

static void p_open(Printer* p) { p_tok(p, DTK_SPACE, p->s_sp); p_tok(p, DTK_PUNCT, p->s_open); p_nl(p); }

// if (c) ... with its else chain; `depth` is the indentation of the `if` line, already printed up to "if".
static void p_if_chain(Printer* p, u32 n, u32 depth) {
    if (depth > CT_MAX_DEPTH) return;
    CTree* t = p->t;
    for (;;) {
        const CNode& c = t->nodes.data[n];
        p_str(p, DTK_KEYWORD, "if");
        p_tok(p, DTK_SPACE, p->s_sp);
        p_str(p, DTK_PUNCT, "(");
        p_run(p, c.e[0]);
        p_str(p, DTK_PUNCT, ")");
        p_range(p, c.lo, c.hi);
        const u32 els = ct_next_live(t, n);
        const bool has_else = els != NONE && t->nodes.data[els].kind == CS_ELSE;
        const u32 only = ct_live_count(t, n) == 1 ? ct_first_live(t, n) : NONE;
        if (!has_else && only != NONE && is_jump(t->nodes.data[only]) && !(c.flags & CSF_BRACES) && !t->il) {
            p_tok(p, DTK_SPACE, p->s_sp);
            p_simple(p, only);
            p_nl(p);
            return;
        }
        if (t->il && !has_else && only != NONE && t->nodes.data[only].kind == CS_GOTO) {
            p_tok(p, DTK_SPACE, p->s_sp);
            p_simple(p, only);
            p_nl(p);
            return;
        }
        p_open(p);
        p_children(p, n, depth + 1);
        p_ind(p, depth);
        p_tok(p, DTK_PUNCT, p->s_close);
        if (has_else) {
            p_tok(p, DTK_SPACE, p->s_sp);
            p_str(p, DTK_KEYWORD, "else");
            // else { if ... [else ...] } -> else if
            const u32 e0 = ct_first_live(t, els);
            const u32 e1 = e0 != NONE ? ct_next_live(t, e0) : NONE;
            const bool chain = (t->nodes.data[els].flags & CSF_CHAIN) && e0 != NONE && t->nodes.data[e0].kind == CS_IF &&
                               (e1 == NONE || (t->nodes.data[e1].kind == CS_ELSE && ct_next_live(t, e1) == NONE));
            if (chain) {
                p_tok(p, DTK_SPACE, p->s_sp);
                t->nodes.data[e0].flags |= CSF_BRACES;
                n = e0;
                continue;
            }
            p_open(p);
            p_children(p, els, depth + 1);
            p_ind(p, depth);
            p_tok(p, DTK_PUNCT, p->s_close);
        }
        p_nl(p);
        return;
    }
}

static void p_node(Printer* p, u32 n, u32 depth, bool first) {
    if (depth > CT_MAX_DEPTH) return;
    CTree* t = p->t;
    const CNode& c = t->nodes.data[n];
    if ((c.flags & CSF_BLANK) && !first && !t->il) p_nl(p);
    switch (c.kind) {
        case CS_ROOT:
            p_children(p, n, depth);
            return;
        case CS_BLOCK:
            p_ind(p, depth);
            p_tok(p, DTK_PUNCT, p->s_open);
            p_nl(p);
            p_children(p, n, depth + 1);
            p_ind(p, depth);
            p_tok(p, DTK_PUNCT, p->s_close);
            p_nl(p);
            return;
        case CS_LABEL:
            if (!first && !t->il) p_nl(p);
            p_run(p, c.e[0]);
            p_str(p, DTK_PUNCT, ":");
            p_nl(p);
            return;
        case CS_RAW:
            p_ind(p, depth + c.indent);
            p_simple(p, n);
            p_nl(p);
            return;
        case CS_STMT: case CS_RETURN: case CS_GOTO: case CS_BREAK: case CS_CONTINUE: case CS_COMMENT: case CS_DECL:
            p_il_addr(p, c);
            p_ind(p, depth);
            p_simple(p, n);
            p_nl(p);
            return;
        case CS_IF:
            p_il_addr(p, c);
            p_ind(p, depth);
            p_if_chain(p, n, depth);
            return;
        case CS_ELSE: return;                   // printed with its if
        case CS_WHILE:
            p_ind(p, depth);
            p_str(p, DTK_KEYWORD, "while");
            p_tok(p, DTK_SPACE, p->s_sp);
            p_str(p, DTK_PUNCT, "(");
            p_run(p, c.e[0]);
            p_str(p, DTK_PUNCT, ")");
            p_range(p, c.lo, c.hi);
            p_open(p);
            p_children(p, n, depth + 1);
            p_ind(p, depth);
            p_tok(p, DTK_PUNCT, p->s_close);
            p_nl(p);
            return;
        case CS_FOR:
            p_ind(p, depth);
            p_str(p, DTK_KEYWORD, "for");
            p_tok(p, DTK_SPACE, p->s_sp);
            p_str(p, DTK_PUNCT, "(");
            if (c.e[0] == NONE && c.e[1] == NONE && c.e[2] == NONE) {
                p_str(p, DTK_PUNCT, ";;");
            } else {
                if (c.flags & CSF_DECL) p_decl_prefix(p, c.var);
                p_run(p, c.e[0]);
                p_tok(p, DTK_PUNCT, p->s_semi);
                if (c.e[1] != NONE) { p_tok(p, DTK_SPACE, p->s_sp); p_run(p, c.e[1]); }
                p_tok(p, DTK_PUNCT, p->s_semi);
                if (c.e[2] != NONE) { p_tok(p, DTK_SPACE, p->s_sp); p_run(p, c.e[2]); }
            }
            p_str(p, DTK_PUNCT, ")");
            p_range(p, c.lo, c.hi);
            p_open(p);
            p_children(p, n, depth + 1);
            p_ind(p, depth);
            p_tok(p, DTK_PUNCT, p->s_close);
            p_nl(p);
            return;
        case CS_DO:
            p_ind(p, depth);
            p_str(p, DTK_KEYWORD, "do");
            p_open(p);
            p_children(p, n, depth + 1);
            p_ind(p, depth);
            p_tok(p, DTK_PUNCT, p->s_close);
            p_tok(p, DTK_SPACE, p->s_sp);
            p_str(p, DTK_KEYWORD, "while");
            p_tok(p, DTK_SPACE, p->s_sp);
            p_str(p, DTK_PUNCT, "(");
            p_run(p, c.e[0]);
            p_str(p, DTK_PUNCT, ");");
            p_range(p, c.tlo, c.thi);
            p_nl(p);
            return;
        case CS_SWITCH:
            p_il_addr(p, c);
            p_ind(p, depth);
            p_str(p, DTK_KEYWORD, "switch");
            p_tok(p, DTK_SPACE, p->s_sp);
            p_str(p, DTK_PUNCT, "(");
            p_run(p, c.e[0]);
            p_str(p, DTK_PUNCT, ")");
            p_range(p, c.lo, c.hi);
            p_open(p);
            p_children(p, n, depth + 1);
            p_ind(p, depth);
            p_tok(p, DTK_PUNCT, p->s_close);
            p_nl(p);
            return;
        case CS_CASE: {
            p_ind(p, depth);
            p_run(p, c.e[0]);
            const u32 only = ct_first_live(t, n);
            const u8 ok = only != NONE ? t->nodes.data[only].kind : (u8)CS_ROOT;
            const bool simple = ok == CS_STMT || ok == CS_RETURN || ok == CS_GOTO || ok == CS_BREAK || ok == CS_CONTINUE;
            if ((c.flags & CSF_ONELINE) && simple && ct_next_live(t, only) == NONE) {
                p_tok(p, DTK_SPACE, p->s_sp);
                p_simple(p, only);
                p_nl(p);
                return;
            }
            p_nl(p);
            p_children(p, n, depth + 1);
            return;
        }
        case CS_TRY: {
            p_ind(p, depth);
            p_run(p, c.e[0]);
            p_open(p);
            p_children(p, n, depth + 1);
            p_ind(p, depth);
            p_tok(p, DTK_PUNCT, p->s_close);
            u32 h = ct_next_live(t, n);
            while (h != NONE && t->nodes.data[h].kind == CS_HANDLER) {
                p_tok(p, DTK_SPACE, p->s_sp);
                p_run(p, t->nodes.data[h].e[0]);
                p_open(p);
                p_children(p, h, depth + 1);
                p_ind(p, depth);
                p_tok(p, DTK_PUNCT, p->s_close);
                h = ct_next_live(t, h);
            }
            p_nl(p);
            return;
        }
        case CS_HANDLER: return;                // printed with its try
        default: return;
    }
}

static void mark_labels(Printer* p, u32 n, u32 depth = 0) {
    if (depth > CT_MAX_DEPTH) return;
    const CTree* t = p->t;
    for (u32 c = t->nodes.data[n].first; c != NONE; c = t->nodes.data[c].next) {
        const CNode& cn = t->nodes.data[c];
        if (cn.kind == CS_GOTO && cn.target != NONE) {
            if (cn.target >= p->label_used.count) {
                const u32 old = p->label_used.count;
                if (!vec_reserve(&p->label_used, cn.target + 1)) continue;
                memset(p->label_used.data + old, 0, cn.target + 1 - old);
                p->label_used.count = cn.target + 1;
            }
            p->label_used.data[cn.target] = 1;
        }
        mark_labels(p, c, depth + 1);
    }
}

void ct_print(CTree* t, DecompOut* out) {
    Printer p = {};
    p.t = t;
    p.out = out;
    p.s_ind = ct_text(t, "    ");
    p.s_sp = ct_text(t, " ");
    p.s_open = ct_text(t, "{");
    p.s_close = ct_text(t, "}");
    p.s_nl = ct_text(t, "\n");
    p.s_semi = ct_text(t, ";");
    p.lo = RVA_NONE;
    p.line_start = out->toks.count;
    mark_labels(&p, t->root);
    p_node(&p, t->root, 0, true);
    vec_free(&p.label_used);
}
