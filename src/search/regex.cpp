// Small regex engine: recursive-descent parser → AST → Thompson NFA program → Pike VM (one pass over the input,
// threads deduplicated per position, leftmost-first priority like RE2 / Perl without backreferences).
#include "search/internal.h"
#include <stdio.h>
#include <string.h>

namespace { enum ReOp : u8 { OP_CHAR, OP_CLASS, OP_ANY, OP_ANYNL, OP_SPLIT, OP_JMP, OP_MATCH, OP_BOL, OP_EOL, OP_WORDB, OP_NWORDB }; }

namespace { enum NodeKind : u8 { N_EMPTY, N_CHAR, N_CLASS, N_ANY, N_CAT, N_ALT, N_REPEAT, N_BOL, N_EOL, N_WORDB, N_NWORDB }; }

constexpr u32 RE_INF = 0xFFFFFFFFu;
constexpr u32 RE_MAX_PROG = 1u << 16;
constexpr u32 RE_MAX_REPEAT = 1000;
constexpr u32 RE_MAX_DEPTH = 200;

namespace {
struct Node {
    u8 kind;
    u8 c;
    u8 greedy;
    u16 cls;
    u32 first, last, next;      // children (CAT / ALT / REPEAT) as a sibling list
    u32 min, max;
};
}  // namespace

namespace {
struct Parser {
    const char* s;
    const char* start;
    Regex* re;
    Vec<Node> nodes;
    u8 flags;
    u32 depth;
    char* err;
    u32 err_cap;
    bool failed;
};
}  // namespace

static bool fail(Parser* p, const char* msg) {
    if (!p->failed) snprintf(p->err, p->err_cap, "%s at offset %u", msg, (u32)(p->s - p->start));
    p->failed = true;
    return false;
}

static u32 node_new(Parser* p, u8 kind) {
    Node* n = vec_push(&p->nodes);
    if (!n) { fail(p, "out of memory"); return 0; }
    n->kind = kind;
    n->first = n->last = n->next = RE_INF;
    n->greedy = 1;
    return p->nodes.count - 1;
}

static void node_add_child(Parser* p, u32 parent, u32 child) {
    Node* n = &p->nodes.data[parent];
    if (n->first == RE_INF) n->first = child;
    else p->nodes.data[n->last].next = child;
    p->nodes.data[parent].last = child;
}

static u32 class_new(Parser* p, u8** bits) {
    const u32 id = p->re->classes.count / 32;
    if (id > 0xFFFF || !vec_reserve(&p->re->classes, p->re->classes.count + 32)) {
        fail(p, "too many classes");
        *bits = nullptr;
        return 0;
    }
    *bits = p->re->classes.data + p->re->classes.count;
    memset(*bits, 0, 32);
    p->re->classes.count += 32;
    return id;
}

static inline void bit_set(u8* bits, u32 c) { bits[c >> 3] |= (u8)(1u << (c & 7)); }
static inline bool bit_get(const u8* bits, u32 c) { return (bits[c >> 3] >> (c & 7)) & 1; }
static inline bool is_word(u32 c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'; }
static inline bool is_space(u32 c) { return c == ' ' || (c >= 9 && c <= 13); }

static void class_fold(u8* bits) {
    for (u32 c = 'a'; c <= 'z'; ++c) {
        if (bit_get(bits, c)) bit_set(bits, c - 32);
        if (bit_get(bits, c - 32)) bit_set(bits, c);
    }
}

// Shorthand classes \d \w \s (upper case negates). Returns false if `e` isn't one.
static bool shorthand(char e, u8* bits) {
    const char l = e | 0x20;
    if (l != 'd' && l != 'w' && l != 's') return false;
    for (u32 c = 0; c < 256; ++c) {
        const bool in = l == 'd' ? (c >= '0' && c <= '9') : l == 'w' ? is_word(c) : is_space(c);
        if (in != (e != l)) bit_set(bits, c);       // upper case: e != l
    }
    return true;
}

static int hexv(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if ((c | 0x20) >= 'a' && (c | 0x20) <= 'f') return (c | 0x20) - 'a' + 10;
    return -1;
}

// Literal escape (after the backslash). Returns the byte or -1.
static int escape_byte(Parser* p) {
    const char e = *p->s++;
    switch (e) {
        case 'n': return '\n';
        case 'r': return '\r';
        case 't': return '\t';
        case 'f': return '\f';
        case 'v': return '\v';
        case '0': return 0;
        case 'x': {
            const int a = hexv(p->s[0]), b = a >= 0 ? hexv(p->s[1]) : -1;
            if (b < 0) { fail(p, "bad \\x escape"); return -1; }
            p->s += 2;
            return a * 16 + b;
        }
        case 0: --p->s; fail(p, "trailing backslash"); return -1;
        default:
            if (is_word((u8)e)) { fail(p, "unknown escape"); return -1; }
            return (u8)e;
    }
}

static u32 parse_class(Parser* p) {
    u8* bits;
    const u32 id = class_new(p, &bits);
    if (!bits) return 0;
    bool neg = false;
    if (*p->s == '^') { neg = true; ++p->s; }
    bool first = true;
    while (*p->s && (*p->s != ']' || first)) {
        first = false;
        int lo;
        if (*p->s == '\\') {
            ++p->s;
            if (shorthand(*p->s, bits)) { ++p->s; continue; }
            lo = escape_byte(p);
            if (lo < 0) return 0;
        } else {
            lo = (u8)*p->s++;
        }
        int hi = lo;
        if (p->s[0] == '-' && p->s[1] && p->s[1] != ']') {
            ++p->s;
            if (*p->s == '\\') { ++p->s; hi = escape_byte(p); if (hi < 0) return 0; }
            else hi = (u8)*p->s++;
            if (hi < lo) { fail(p, "bad class range"); return 0; }
        }
        for (int c = lo; c <= hi; ++c) bit_set(bits, (u32)c);
    }
    if (*p->s != ']') { fail(p, "unterminated class"); return 0; }
    ++p->s;
    if (p->flags & RE_ICASE) class_fold(bits);
    if (neg)
        for (u32 i = 0; i < 32; ++i) bits[i] = (u8)~bits[i];
    const u32 n = node_new(p, N_CLASS);
    p->nodes.data[n].cls = (u16)id;
    return n;
}

static u32 char_node(Parser* p, u8 c) {
    const bool letter = (c | 0x20) >= 'a' && (c | 0x20) <= 'z';
    if ((p->flags & RE_ICASE) && letter) {
        u8* bits;
        const u32 id = class_new(p, &bits);
        if (!bits) return 0;
        bit_set(bits, c | 0x20);
        bit_set(bits, c & ~0x20);
        const u32 n = node_new(p, N_CLASS);
        p->nodes.data[n].cls = (u16)id;
        return n;
    }
    const u32 n = node_new(p, N_CHAR);
    p->nodes.data[n].c = c;
    return n;
}

static u32 parse_alt(Parser* p);

static u32 parse_atom(Parser* p) {
    const char c = *p->s;
    switch (c) {
        case '(': {
            ++p->s;
            if (p->s[0] == '?' && p->s[1] == ':') p->s += 2;
            else if (p->s[0] == '?') { fail(p, "unsupported group kind"); return 0; }
            if (++p->depth > RE_MAX_DEPTH) { fail(p, "nesting too deep"); return 0; }
            const u32 n = parse_alt(p);
            --p->depth;
            if (p->failed) return 0;
            if (*p->s != ')') { fail(p, "missing ')'"); return 0; }
            ++p->s;
            return n;
        }
        case '[': ++p->s; return parse_class(p);
        case '.': ++p->s; return node_new(p, N_ANY);
        case '^': ++p->s; return node_new(p, N_BOL);
        case '$': ++p->s; return node_new(p, N_EOL);
        case '\\': {
            ++p->s;
            const char e = *p->s;
            if (e == 'b' || e == 'B') { ++p->s; return node_new(p, e == 'b' ? N_WORDB : N_NWORDB); }
            u8 tmp[32] = {};
            if (shorthand(e, tmp)) {
                ++p->s;
                u8* bits;
                const u32 id = class_new(p, &bits);
                if (!bits) return 0;
                memcpy(bits, tmp, 32);
                const u32 n = node_new(p, N_CLASS);
                p->nodes.data[n].cls = (u16)id;
                return n;
            }
            const int b = escape_byte(p);
            if (b < 0) return 0;
            return char_node(p, (u8)b);
        }
        case '*': case '+': case '?': case '{': fail(p, "nothing to repeat"); return 0;
        default: ++p->s; return char_node(p, (u8)c);
    }
}

static bool parse_uint(Parser* p, u32* out) {
    if (*p->s < '0' || *p->s > '9') return false;
    u32 v = 0;
    while (*p->s >= '0' && *p->s <= '9') {
        v = v * 10 + (u32)(*p->s++ - '0');
        if (v > RE_MAX_REPEAT) { fail(p, "repeat count too large"); return false; }
    }
    *out = v;
    return true;
}

static u32 parse_repeat(Parser* p) {
    u32 atom = parse_atom(p);
    if (p->failed) return 0;
    for (;;) {
        u32 mn, mx;
        const char c = *p->s;
        if (c == '*') { mn = 0; mx = RE_INF; ++p->s; }
        else if (c == '+') { mn = 1; mx = RE_INF; ++p->s; }
        else if (c == '?') { mn = 0; mx = 1; ++p->s; }
        else if (c == '{' && p->s[1] >= '0' && p->s[1] <= '9') {
            ++p->s;
            if (!parse_uint(p, &mn)) return 0;
            mx = mn;
            if (*p->s == ',') {
                ++p->s;
                mx = RE_INF;
                if (*p->s != '}' && !parse_uint(p, &mx)) return fail(p, "bad repeat"), 0;
            }
            if (*p->s != '}') { fail(p, "missing '}'"); return 0; }
            ++p->s;
            if (mx < mn) { fail(p, "bad repeat range"); return 0; }
        } else {
            return atom;
        }
        const u8 k = p->nodes.data[atom].kind;
        if (k == N_BOL || k == N_EOL || k == N_WORDB || k == N_NWORDB) { fail(p, "can't repeat an anchor"); return 0; }
        if (k == N_REPEAT) { fail(p, "can't repeat a quantifier"); return 0; }
        const u32 r = node_new(p, N_REPEAT);
        if (p->failed) return 0;
        p->nodes.data[r].min = mn;
        p->nodes.data[r].max = mx;
        if (*p->s == '?') { p->nodes.data[r].greedy = 0; ++p->s; }
        node_add_child(p, r, atom);
        atom = r;
    }
}

static u32 parse_cat(Parser* p) {
    const u32 cat = node_new(p, N_CAT);
    while (!p->failed && *p->s && *p->s != '|' && *p->s != ')') {
        const u32 n = parse_repeat(p);
        if (p->failed) return 0;
        node_add_child(p, cat, n);
    }
    return cat;
}

static u32 parse_alt(Parser* p) {
    const u32 first = parse_cat(p);
    if (p->failed || *p->s != '|') return first;
    const u32 alt = node_new(p, N_ALT);
    node_add_child(p, alt, first);
    while (!p->failed && *p->s == '|') {
        ++p->s;
        node_add_child(p, alt, parse_cat(p));
    }
    return alt;
}

// ---- code generation ----

namespace {
struct Gen {
    Regex* re;
    const Node* nodes;
    u32 steps;
    bool failed;
};
}  // namespace

static u32 emit(Gen* g, u8 op, u32 x = 0, u32 y = 0) {
    if (g->re->prog.count >= RE_MAX_PROG) { g->failed = true; return 0; }
    ReInst* in = vec_push(&g->re->prog);
    if (!in) { g->failed = true; return 0; }
    in->op = op;
    in->x = x;
    in->y = y;
    return g->re->prog.count - 1;
}

static inline u32 pc(Gen* g) { return g->re->prog.count; }

static void gen(Gen* g, u32 id, u32 depth) {
    if (g->failed) return;
    if (depth > RE_MAX_DEPTH * 2 || ++g->steps > RE_MAX_PROG * 4) { g->failed = true; return; }
    const Node& n = g->nodes[id];
    switch (n.kind) {
        case N_EMPTY: break;
        case N_CHAR: { const u32 i = emit(g, OP_CHAR); if (!g->failed) g->re->prog.data[i].c = n.c; break; }
        case N_CLASS: { const u32 i = emit(g, OP_CLASS); if (!g->failed) g->re->prog.data[i].cls = n.cls; break; }
        case N_ANY: emit(g, OP_ANYNL); break;
        case N_BOL: emit(g, OP_BOL); break;
        case N_EOL: emit(g, OP_EOL); break;
        case N_WORDB: emit(g, OP_WORDB); break;
        case N_NWORDB: emit(g, OP_NWORDB); break;
        case N_CAT:
            for (u32 c = n.first; c != RE_INF && !g->failed; c = g->nodes[c].next) gen(g, c, depth + 1);
            break;
        case N_ALT: {
            // split L1, next; L1: a; jmp end; next: split L2, next2; ... last. The jumps to `end` are chained
            // through their x field until `end` is known (no per-level arrays: the recursion can be deep).
            u32 chain = RE_INF;
            for (u32 c = n.first; c != RE_INF && !g->failed; c = g->nodes[c].next) {
                if (g->nodes[c].next == RE_INF) { gen(g, c, depth + 1); break; }
                const u32 sp = emit(g, OP_SPLIT);
                if (g->failed) return;
                g->re->prog.data[sp].x = pc(g);
                gen(g, c, depth + 1);
                const u32 j = emit(g, OP_JMP, chain);
                if (g->failed) return;
                chain = j;
                g->re->prog.data[sp].y = pc(g);
            }
            if (g->failed) return;
            while (chain != RE_INF) {
                const u32 prev = g->re->prog.data[chain].x;
                g->re->prog.data[chain].x = pc(g);
                chain = prev;
            }
            break;
        }
        case N_REPEAT: {
            const u32 child = n.first;
            for (u32 i = 0; i < n.min && !g->failed; ++i) {
                const u32 start_pc = pc(g);
                gen(g, child, depth + 1);
                if (pc(g) == start_pc) break;
            }
            if (n.max == RE_INF) {
                // L: split body, end; body; jmp L
                const u32 sp = emit(g, OP_SPLIT);
                gen(g, child, depth + 1);
                emit(g, OP_JMP, sp);
                if (g->failed) return;
                ReInst& s = g->re->prog.data[sp];
                if (n.greedy) { s.x = sp + 1; s.y = pc(g); }
                else { s.x = pc(g); s.y = sp + 1; }
            } else {
                // (x(x(x)?)?)? : every optional copy jumps to the common end when skipped. The splits are
                // chained through their y field until the end is known.
                u32 chain = RE_INF;
                for (u32 i = n.min; i < n.max && !g->failed; ++i) {
                    const u32 sp = emit(g, OP_SPLIT, 0, chain);
                    chain = sp;
                    const u32 start_pc = pc(g);
                    gen(g, child, depth + 1);
                    if (pc(g) == start_pc) break;
                }
                if (g->failed) return;
                while (chain != RE_INF) {
                    ReInst& s = g->re->prog.data[chain];
                    const u32 prev = s.y;
                    if (n.greedy) { s.x = chain + 1; s.y = pc(g); }
                    else { s.x = pc(g); s.y = chain + 1; }
                    chain = prev;
                }
            }
            break;
        }
    }
}

// Bytes that can be consumed first (assertions are passed through: an over-approximation is fine for a filter).
static void first_set(Regex* re) {
    memset(re->first, 0, sizeof(re->first));
    re->nullable = false;
    const u32 n = re->prog.count;
    Vec<u8> seen = {};
    Vec<u32> stack = {};
    if (!vec_reserve(&seen, n) || !vec_reserve(&stack, 2 * n + 2)) {
        re->nullable = true;
        vec_free(&seen); vec_free(&stack);
        return;
    }
    memset(seen.data, 0, n);
    stack.data[stack.count++] = 0;
    while (stack.count) {
        const u32 at = stack.data[--stack.count];
        if (at >= n || seen.data[at]) continue;
        seen.data[at] = 1;
        const ReInst& in = re->prog.data[at];
        switch (in.op) {
            case OP_CHAR: bit_set(re->first, in.c); break;
            case OP_CLASS: for (u32 i = 0; i < 32; ++i) re->first[i] |= re->classes.data[in.cls * 32 + i]; break;
            case OP_ANY: memset(re->first, 0xFF, 32); break;
            case OP_ANYNL: memset(re->first, 0xFF, 32); re->first['\n' >> 3] &= (u8)~(1u << ('\n' & 7)); break;
            case OP_MATCH: re->nullable = true; break;
            case OP_JMP: stack.data[stack.count++] = in.x; break;
            case OP_SPLIT: stack.data[stack.count++] = in.y; stack.data[stack.count++] = in.x; break;
            default: stack.data[stack.count++] = at + 1; break;     // assertions
        }
    }
    vec_free(&seen);
    vec_free(&stack);

    // Extract a single-byte fast skip or literal/case-folded BytePattern prefix for AVX2 prefiltering.
    re->prefix = {};
    re->single_first = -1;
    if (!re->nullable) {
        u32 bits = 0, only = 0;
        for (u32 b = 0; b < 256; ++b)
            if (bit_get(re->first, b)) { ++bits; only = b; }
        if (bits == 1) re->single_first = (i16)only;

        u32 cur = 0, steps = 0;
        while (cur < n && re->prefix.len < PATTERN_MAX && steps < n) {
            ++steps;
            const ReInst& in = re->prog.data[cur];
            if (in.op == OP_JMP) { cur = in.x; continue; }
            if (in.op == OP_BOL || in.op == OP_WORDB || in.op == OP_NWORDB) { ++cur; continue; }
            if (in.op == OP_CHAR) {
                re->prefix.value[re->prefix.len] = in.c;
                re->prefix.mask[re->prefix.len] = 0xFF;
                ++re->prefix.len;
                ++cur;
                continue;
            }
            if (in.op == OP_CLASS) {
                const u8* bm = re->classes.data + in.cls * 32;
                u32 cnt = 0, c0 = 0, c1 = 0;
                for (u32 b = 0; b < 256; ++b) {
                    if (!bit_get(bm, b)) continue;
                    if (cnt == 0) c0 = b;
                    else if (cnt == 1) c1 = b;
                    if (++cnt > 2) break;
                }
                if (cnt == 1) {
                    re->prefix.value[re->prefix.len] = (u8)c0;
                    re->prefix.mask[re->prefix.len] = 0xFF;
                    ++re->prefix.len;
                    ++cur;
                    continue;
                }
                if (cnt == 2 && (c0 ^ c1) == 0x20 && ((c0 | 0x20) >= 'a' && (c0 | 0x20) <= 'z')) {
                    re->prefix.value[re->prefix.len] = (u8)(c0 & 0xDF);
                    re->prefix.mask[re->prefix.len] = 0xDF;
                    ++re->prefix.len;
                    ++cur;
                    continue;
                }
            }
            break;
        }
    }
}

bool regex_compile(Regex* re, const char* pattern, u8 flags, char* err, u32 err_cap) {
    *re = {};
    Parser p = {};
    p.s = p.start = pattern;
    p.re = re;
    p.flags = flags;
    p.err = err;
    p.err_cap = err_cap;
    const u32 root = parse_alt(&p);
    if (!p.failed && *p.s) fail(&p, "unbalanced ')'");
    bool ok = !p.failed;
    if (ok) {
        Gen g = { re, p.nodes.data, 0, false };
        gen(&g, root, 0);
        emit(&g, OP_MATCH);
        if (g.failed) {
            snprintf(err, err_cap, "expression too large");
            ok = false;
        }
    }
    vec_free(&p.nodes);
    if (!ok) { regex_free(re); return false; }
    first_set(re);
    return true;
}

void regex_free(Regex* re) {
    vec_free(&re->prog);
    vec_free(&re->classes);
}

void regex_scratch_free(RegexScratch* s) {
    vec_free(&s->a);
    vec_free(&s->b);
    vec_free(&s->mark);
    vec_free(&s->stack);
    s->gen = 0;
}

// ---- Pike VM ----

namespace {
struct VmCtx {
    const Regex* re;
    RegexScratch* s;
    const u8* data;
    u64 size;
};
}  // namespace

// Adds the epsilon closure of `pc0` to `list` as (pc, start) pairs, in priority order.
static void add_thread(VmCtx* v, Vec<u32>* list, u32 pc0, u32 start, u64 pos) {
    RegexScratch* s = v->s;
    const ReInst* prog = v->re->prog.data;
    u32* stack = s->stack.data;
    u32 sp = 0;
    stack[sp++] = pc0;
    while (sp) {
        const u32 at = stack[--sp];
        if (s->mark.data[at] == s->gen) continue;
        s->mark.data[at] = s->gen;
        const ReInst& in = prog[at];
        switch (in.op) {
            case OP_JMP: stack[sp++] = in.x; break;
            case OP_SPLIT: stack[sp++] = in.y; stack[sp++] = in.x; break;
            case OP_BOL: if (pos == 0) stack[sp++] = at + 1; break;
            case OP_EOL: if (pos == v->size) stack[sp++] = at + 1; break;
            case OP_WORDB:
            case OP_NWORDB: {
                const bool a = pos > 0 && is_word(v->data[pos - 1]);
                const bool b = pos < v->size && is_word(v->data[pos]);
                if ((a != b) == (in.op == OP_WORDB)) stack[sp++] = at + 1;
                break;
            }
            default:
                list->data[list->count++] = at;
                list->data[list->count++] = start;
                break;
        }
    }
}

bool regex_search(const Regex* re, RegexScratch* s, const u8* data, u64 size, u64 start, u64* mbeg, u64* mend) {
    const u32 n = re->prog.count;
    if (!n || start > size) return false;
    if (size > 0xFFFFFFFFull) size = 0xFFFFFFFFull;     // thread start positions are u32
    if (!vec_reserve(&s->a, 2 * n) || !vec_reserve(&s->b, 2 * n) || !vec_reserve(&s->mark, n) ||
        !vec_reserve(&s->stack, 2 * n + 2))
        return false;
    if (s->mark.count < n) {
        memset(s->mark.data, 0, (size_t)n * sizeof(u32));
        s->mark.count = n;
        s->gen = 0;
    }
    VmCtx v = { re, s, data, size };
    Vec<u32>* clist = &s->a;
    Vec<u32>* nlist = &s->b;
    clist->count = 0;
    bool matched = false;
    u64 mb = 0, me = 0;
    if (++s->gen == 0) { memset(s->mark.data, 0, (size_t)n * sizeof(u32)); s->gen = 1; }
    for (u64 pos = start;; ++pos) {
        if (!matched) {
            if (!clist->count && !re->nullable) {
                if (re->prefix.len) {
                    u64 cand;
                    if (!pattern_scan(&re->prefix, data, size, pos, &cand, 1)) break;
                    pos = cand;
                } else if (re->single_first >= 0) {
                    const u8* p = (const u8*)memchr(data + pos, re->single_first, (size_t)(size - pos));
                    if (!p) break;
                    pos = (u64)(p - data);
                } else {
                    while (pos < size && !bit_get(re->first, data[pos])) ++pos;
                    if (pos >= size) break;
                }
            }
            add_thread(&v, clist, 0, (u32)pos, pos);
        }
        if (++s->gen == 0) { memset(s->mark.data, 0, (size_t)n * sizeof(u32)); s->gen = 1; }
        if (!clist->count) {            // the start thread died on an assertion: try the next position
            if (matched || pos >= size) break;
            continue;
        }
        const int c = pos < size ? data[pos] : -1;
        nlist->count = 0;
        for (u32 i = 0; i < clist->count; i += 2) {
            const u32 at = clist->data[i], st = clist->data[i + 1];
            const ReInst& in = re->prog.data[at];
            bool ok = false;
            switch (in.op) {
                case OP_MATCH: matched = true; mb = st; me = pos; i = clist->count; continue;   // cut lower priorities
                case OP_CHAR: ok = c == in.c; break;
                case OP_CLASS: ok = c >= 0 && bit_get(re->classes.data + in.cls * 32, (u32)c); break;
                case OP_ANY: ok = c >= 0; break;
                case OP_ANYNL: ok = c >= 0 && c != '\n'; break;
                default: break;
            }
            if (ok) add_thread(&v, nlist, at + 1, st, pos + 1);
        }
        Vec<u32>* t = clist; clist = nlist; nlist = t;
        if (pos >= size) break;
    }
    // The lists may have been swapped: keep both allocations owned by the scratch.
    if (clist != &s->a) { Vec<u32> t = s->a; s->a = s->b; s->b = t; }
    if (!matched) return false;
    *mbeg = mb;
    *mend = me;
    return true;
}

bool regex_find(const Regex* re, RegexScratch* s, const char* text, u64 len) {
    u64 b, e;
    return regex_search(re, s, (const u8*)text, len, 0, &b, &e);
}

bool search_regex(const Program* prog, const Regex* re, const SearchOpts* o, SearchResult* r) {
    HitSink sink = sink_begin(r, o);
    Vec<ByteRange> ranges = {};
    search_ranges(&prog->img, o, &ranges);
    RegexScratch s = {};
    for (u32 ri = 0; ri < ranges.count && !sink.full; ++ri) {
        const ByteRange br = ranges.data[ri];
        const u8* base = prog->img.mem + br.begin;
        const u64 size = br.end - br.begin;
        u64 at = 0, mb, me;
        while (at <= size && regex_search(re, &s, base, size, at, &mb, &me)) {
            if (me == mb) { at = mb + 1; continue; }           // empty matches are not reported
            const Rva rva = br.begin + (Rva)mb;
            if (!sink_add(&sink, rva, (u32)(me - mb), 0, HIT_REGEX, rva)) break;
            at = me;
        }
    }
    regex_scratch_free(&s);
    vec_free(&ranges);
    return true;
}
