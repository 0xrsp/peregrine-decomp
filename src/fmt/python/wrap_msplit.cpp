// Splitting a marshal'd sequence into standalone streams (fmt/python/wrap.h, pyi_marshal_split). marshal shares
// objects across the whole stream: an object written with FLAG_REF gets the next reference index, later 'r <index>'
// records point back at it (Python 2: 't' interned strings and 'R <index>'). One item of a list can't simply be cut
// out, so it is re-serialized: objects are copied in order, flagged objects get new indices, and a reference to an
// object outside the copied range is replaced by a copy of that object.
#include "fmt/python/wrap.h"
#include "core/arena.h"
#include <string.h>

namespace {
constexpr u32 SPLIT_MAX_DEPTH = 200;
constexpr u32 SPLIT_MAX_STEPS = 1u << 23;
constexpr u32 NONE32 = 0xFFFFFFFFu;

struct U64Vec {
    u64* v; u32 n, cap;
};

struct SplitCtx {
    const u8* p; u64 n;
    PyiVer ver;
    Arena* arena;
    U64Vec refs, interned;      // positions of flagged objects / Python 2 interned strings, in stream order
    bool copy;                  // second pass: write the object
    u8* out; u64 olen, ocap;
    u32* refmap; u32* intmap;   // global index -> index in the output (NONE32: not written yet)
    u32 nlocal, nlocal_int;
    u32 steps;
    bool bad;
};

bool vpush(Arena* a, U64Vec* v, u64 x) {
    if (v->n == v->cap) {
        const u32 nc = v->cap ? v->cap * 2 : 256;
        u64* nv = arena_push_array<u64>(a, nc);
        if (!nv) return false;
        if (v->n) memcpy(nv, v->v, v->n * sizeof(u64));
        v->v = nv;
        v->cap = nc;
    }
    v->v[v->n++] = x;
    return true;
}

u32 vfind(const U64Vec* v, u64 x) {             // positions are increasing: binary search
    u32 lo = 0, hi = v->n;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (v->v[mid] < x) lo = mid + 1;
        else hi = mid;
    }
    return lo < v->n && v->v[lo] == x ? lo : NONE32;
}

bool emit(SplitCtx* c, const void* src, u64 len) {
    if (!c->copy) return true;
    if (c->olen + len > c->ocap) {
        u64 nc = c->ocap ? c->ocap * 2 : 4096;
        while (nc < c->olen + len) nc *= 2;
        if (nc > 0x7FFFFFFFull) { c->bad = true; return false; }
        u8* no = (u8*)arena_push(c->arena, nc, 16);
        if (!no) { c->bad = true; return false; }
        if (c->olen) memcpy(no, c->out, c->olen);
        c->out = no;
        c->ocap = nc;
    }
    memcpy(c->out + c->olen, src, len);
    c->olen += len;
    return true;
}

bool emit_u8(SplitCtx* c, u8 b) { return emit(c, &b, 1); }
bool emit_u32(SplitCtx* c, u32 v) { return emit(c, &v, 4); }

bool have(SplitCtx* c, u64 pos, u64 k) {
    if (pos > c->n || c->n - pos < k) { c->bad = true; return false; }
    return true;
}
u32 rd32(const SplitCtx* c, u64 pos) {
    u32 v;
    memcpy(&v, c->p + pos, 4);
    return v;
}

bool walk(SplitCtx* c, u64 pos, u64* end, u32 depth);

// `count` objects starting at pos.
bool walk_n(SplitCtx* c, u64 pos, u64 count, u64* end, u32 depth) {
    for (u64 i = 0; i < count; ++i)
        if (!walk(c, pos, &pos, depth + 1)) return false;
    *end = pos;
    return true;
}

// Bytes [pos, pos + len) copied verbatim (after the type byte, which the caller wrote).
bool raw(SplitCtx* c, u64 pos, u64 len, u64* end) {
    if (!have(c, pos, len)) return false;
    emit(c, c->p + pos, len);
    *end = pos + len;
    return !c->bad;
}

bool walk(SplitCtx* c, u64 pos, u64* end, u32 depth) {
    if (depth > SPLIT_MAX_DEPTH || ++c->steps > SPLIT_MAX_STEPS || !have(c, pos, 1)) { c->bad = true; return false; }
    const u8 code = c->p[pos];
    const u8 t = code & 0x7F;
    const bool flag = (code & 0x80) != 0;
    const bool py2 = c->ver.major == 2;
    // References: point at earlier objects; copied as a reference when that object is in the output already.
    if (t == 'r' || t == 'R') {
        if (!have(c, pos + 1, 4)) return false;
        const u32 idx = rd32(c, pos + 1);
        *end = pos + 5;
        const U64Vec* tab = t == 'r' ? &c->refs : &c->interned;
        if (idx >= tab->n) { c->bad = true; return false; }
        if (!c->copy) return true;
        const u32 local = t == 'r' ? c->refmap[idx] : c->intmap[idx];
        if (local != NONE32) return emit_u8(c, t) && emit_u32(c, local);
        u64 ignore;
        return walk(c, tab->v[idx], &ignore, depth + 1);    // inline the object (it registers itself)
    }
    if (flag) {
        if (!c->copy) {
            if (!vpush(c->arena, &c->refs, pos)) { c->bad = true; return false; }
        } else {
            const u32 g = vfind(&c->refs, pos);
            if (g == NONE32) { c->bad = true; return false; }
            c->refmap[g] = c->nlocal++;
        }
    }
    const bool has_intern = py2 || (c->ver.major == 3 && c->ver.minor < 4);
    if (t == 't' && has_intern) {
        if (!c->copy) {
            if (!vpush(c->arena, &c->interned, pos)) { c->bad = true; return false; }
        } else {
            const u32 g = vfind(&c->interned, pos);
            if (g == NONE32) { c->bad = true; return false; }
            c->intmap[g] = c->nlocal_int++;
        }
    }
    emit_u8(c, code);
    const u64 q = pos + 1;
    switch (t) {
        case '0': case 'N': case 'F': case 'T': case 'S': case '.': *end = q; return true;
        case 'i': return raw(c, q, 4, end);
        case 'I': case 'g': return raw(c, q, 8, end);
        case 'y': return raw(c, q, 16, end);
        case 'l': {
            if (!have(c, q, 4)) return false;
            const i32 nd = (i32)rd32(c, q);
            const u64 ad = nd < 0 ? (u64)(-(i64)nd) : (u64)nd;
            return raw(c, q, 4 + 2 * ad, end);
        }
        case 'f': {
            if (!have(c, q, 1)) return false;
            return raw(c, q, 1 + (u64)c->p[q], end);
        }
        case 'x': {
            if (!have(c, q, 1)) return false;
            const u64 l1 = c->p[q];
            if (!have(c, q + 1 + l1, 1)) return false;
            return raw(c, q, 2 + l1 + c->p[q + 1 + l1], end);
        }
        case 's': case 't': case 'u': case 'a': case 'A': {
            if (!have(c, q, 4)) return false;
            return raw(c, q, 4 + (u64)rd32(c, q), end);
        }
        case 'z': case 'Z': {
            if (!have(c, q, 1)) return false;
            return raw(c, q, 1 + (u64)c->p[q], end);
        }
        case '(': case '[': case '<': case '>': {
            if (!have(c, q, 4)) return false;
            const u32 count = rd32(c, q);
            emit_u32(c, count);
            return walk_n(c, q + 4, count, end, depth);
        }
        case ')': {
            if (!have(c, q, 1)) return false;
            emit_u8(c, c->p[q]);
            return walk_n(c, q + 1, c->p[q], end, depth);
        }
        case '{': {
            u64 at = q;
            for (;;) {
                if (!have(c, at, 1)) return false;
                if ((c->p[at] & 0x7F) == '0') {
                    emit_u8(c, c->p[at]);
                    *end = at + 1;
                    return !c->bad;
                }
                if (!walk(c, at, &at, depth + 1) || !walk(c, at, &at, depth + 1)) return false;
            }
        }
        case ':': return walk_n(c, q, 3, end, depth);
        case 'c': {
            const PyiVer v = c->ver;
            const bool v311 = v.major > 3 || (v.major == 3 && v.minor >= 11);
            const bool v38 = !v311 && v.major == 3 && v.minor >= 8;
            const u32 nints = py2 ? 4 : v38 ? 6 : 5;
            u64 at;
            if (!raw(c, q, 4ull * nints, &at)) return false;
            if (!walk_n(c, at, 8, &at, depth)) return false;            // code ... name / qualname
            if (!raw(c, at, 4, &at)) return false;                      // firstlineno
            return walk_n(c, at, v311 ? 2 : 1, end, depth);             // line table (+ exception table)
        }
        default: c->bad = true; return false;
    }
}

// Top-level sequence header: count and first item position.
bool seq_header(const u8* p, u64 n, u32* count, u64* first) {
    if (n < 2) return false;
    const u8 t = p[0] & 0x7F;
    if (t == ')') { *count = p[1]; *first = 2; return true; }
    if ((t == '(' || t == '[') && n >= 5) {
        memcpy(count, p + 1, 4);
        *first = 5;
        return *count <= n;
    }
    return false;
}
}  // namespace

bool pyi_marshal_count(const u8* p, u64 n, u32* count) {
    u64 first;
    return seq_header(p, n, count, &first);
}

bool pyi_marshal_split(const u8* p, u64 n, PyiVer ver, u32 index, Arena* arena, const u8** out, u64* out_size) {
    u32 count;
    u64 first;
    if (!seq_header(p, n, &count, &first) || index >= count) return false;
    SplitCtx c = {};
    c.p = p;
    c.n = n;
    c.ver = ver;
    c.arena = arena;
    if (p[0] & 0x80 && !vpush(arena, &c.refs, 0)) return false;    // the sequence itself is reference 0
    // Pass 1: every reference position up to the end of the wanted item.
    u64 pos = first, item = 0;
    for (u32 i = 0; i <= index; ++i) {
        item = pos;
        if (!walk(&c, pos, &pos, 1)) return false;
    }
    // Pass 2: copy the item.
    c.copy = true;
    c.steps = 0;
    c.refmap = arena_push_array<u32>(arena, c.refs.n ? c.refs.n : 1);
    c.intmap = arena_push_array<u32>(arena, c.interned.n ? c.interned.n : 1);
    if (!c.refmap || !c.intmap) return false;
    memset(c.refmap, 0xFF, (c.refs.n ? c.refs.n : 1) * sizeof(u32));
    memset(c.intmap, 0xFF, (c.interned.n ? c.interned.n : 1) * sizeof(u32));
    u64 end;
    if (!walk(&c, item, &end, 1) || c.bad) return false;
    *out = c.out;
    *out_size = c.olen;
    return true;
}
