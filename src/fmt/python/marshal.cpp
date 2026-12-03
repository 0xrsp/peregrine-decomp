// CPython marshal reader (marshal.h). Written from the format description in CPython's Python/marshal.c
// (type codes, FLAG_REF, reference order) and the code object layouts of Objects/codeobject.c per version.
#include "fmt/python/marshal.h"
#include "core/vec.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

constexpr u8 FLAG_REF = 0x80;
constexpr u32 MAX_ITEMS = 1u << 24;

struct Rd {
    const u8* d;
    u32 size;
    u32 pos;
    u32 ver;
    bool py2;
    u32 depth;
    u32 max_objs;
    bool failed;
    char err[160];
    Vec<PyObj> objs;
    Vec<u32> items;         // final item lists (contiguous per container)
    Vec<u32> stack;         // children being collected
    Vec<u32> refs;          // FLAG_REF table: object ids
    Vec<u32> strrefs;       // Python 2 interned strings ('R')
    Vec<PyCode> codes;
    Vec<u32> code_stack;    // enclosing code indices while reading
    u32 single[8];          // shared None / True / False / Ellipsis / StopIteration objects
};

void fail(Rd* r, const char* msg) {
    if (r->failed) return;
    r->failed = true;
    snprintf(r->err, sizeof(r->err), "marshal: %s at offset %u", msg, r->pos);
}

bool need(Rd* r, u32 n) {
    if (r->failed) return false;
    if (n > r->size - r->pos) { fail(r, "truncated data"); return false; }
    return true;
}

u8 rbyte(Rd* r) {
    if (!need(r, 1)) return 0;
    return r->d[r->pos++];
}

i32 rlong(Rd* r) {
    if (!need(r, 4)) return 0;
    const u8* p = r->d + r->pos;
    r->pos += 4;
    return (i32)((u32)p[0] | (u32)p[1] << 8 | (u32)p[2] << 16 | (u32)p[3] << 24);
}

u32 new_obj(Rd* r, u8 kind, bool ref) {
    if (r->failed) return PY_NO_OBJ;
    if (r->objs.count >= r->max_objs) { fail(r, "too many objects"); return PY_NO_OBJ; }
    PyObj* o = vec_push(&r->objs);
    if (!o) { fail(r, "out of memory"); return PY_NO_OBJ; }
    o->kind = kind;
    if (r->py2) o->flags |= PYF_PY2;
    const u32 id = r->objs.count - 1;
    if (ref && !vec_push(&r->refs, id)) { fail(r, "out of memory"); return PY_NO_OBJ; }
    return id;
}

// Singletons share one object each (CPython ignores FLAG_REF on them: they never enter the reference table).
u32 singleton(Rd* r, u8 kind) {
    static_assert(PYT_STOPITER < 8, "singleton slots");
    if (r->single[kind] != PY_NO_OBJ) return r->single[kind];
    const u32 id = new_obj(r, kind, false);
    r->single[kind] = id;
    return id;
}

bool parse_float_text(Rd* r, double* out) {
    const u32 n = rbyte(r);
    if (!need(r, n)) return false;
    char buf[260];
    memcpy(buf, r->d + r->pos, n);
    buf[n] = 0;
    r->pos += n;
    char* end = nullptr;
    *out = strtod(buf, &end);
    if (end == buf) { fail(r, "bad float text"); return false; }
    return true;
}

double rdouble(Rd* r) {
    if (!need(r, 8)) return 0;
    double v;
    memcpy(&v, r->d + r->pos, 8);
    r->pos += 8;
    return v;
}

u32 read_obj(Rd* r);

// Reads `n` objects (n pairs when dict-like is handled by the caller) into r->stack, then moves them to items.
bool finish_items(Rd* r, u32 id, u32 base) {
    const u32 n = r->stack.count - base;
    if (n > MAX_ITEMS || r->items.count > MAX_ITEMS - n) {
        r->stack.count = base;
        fail(r, "too many items");
        return false;
    }
    const u32 at = r->items.count;
    if (!vec_reserve(&r->items, r->items.count + n)) { r->stack.count = base; fail(r, "out of memory"); return false; }
    if (n) memcpy(r->items.data + at, r->stack.data + base, (size_t)n * sizeof(u32));
    r->items.count += n;
    r->stack.count = base;
    PyObj* o = &r->objs.data[id];
    o->at = at;
    o->n = o->kind == PYT_DICT ? n / 2 : n;
    o->flags &= (u8)~PYF_BUSY;
    return !r->failed;
}

u32 read_seq(Rd* r, u8 kind, u32 n, bool ref) {
    if (n > r->size - r->pos) { fail(r, "sequence longer than the data"); return PY_NO_OBJ; }   // each item >= 1 byte
    if (n > MAX_ITEMS || r->items.count > MAX_ITEMS - n) { fail(r, "too many items"); return PY_NO_OBJ; }
    const u32 id = new_obj(r, kind, ref);
    if (id == PY_NO_OBJ) return id;
    r->objs.data[id].flags |= PYF_BUSY;
    const u32 base = r->stack.count;
    for (u32 i = 0; i < n && !r->failed; ++i) {
        const u32 c = read_obj(r);
        if (c == PY_NO_OBJ) { fail(r, "NULL object in a sequence"); break; }
        if (!vec_push(&r->stack, c)) { fail(r, "out of memory"); break; }
    }
    if (r->failed) { r->stack.count = base; return PY_NO_OBJ; }
    if (!finish_items(r, id, base)) return PY_NO_OBJ;
    return id;
}

u32 read_str(Rd* r, u8 kind, u32 n, u8 flags, bool ref) {
    if (!need(r, n)) return PY_NO_OBJ;
    const u32 id = new_obj(r, kind, ref);
    if (id == PY_NO_OBJ) return id;
    PyObj* o = &r->objs.data[id];
    o->n = n;
    o->at = r->pos;
    o->flags |= flags;
    r->pos += n;
    return id;
}

i32 rshort(Rd* r) {
    if (!need(r, 2)) return 0;
    const u8* p = r->d + r->pos;
    r->pos += 2;
    return (i32)(u16)((u16)p[0] | (u16)p[1] << 8);
}

i32 code_long(Rd* r) { return r->ver < 0x0203 ? rshort(r) : rlong(r); }

u32 code_field(Rd* r) {
    const u32 id = read_obj(r);
    if (id == PY_NO_OBJ && !r->failed) fail(r, "NULL field in a code object");
    return id;
}

// Synthesized tuple of the localsplus names whose kind has `mask` (3.11+ co_varnames / co_cellvars / co_freevars).
u32 localsplus_tuple(Rd* r, const PyCode& c, u8 mask, i32* count) {
    const u32 id = new_obj(r, PYT_TUPLE, false);
    if (id == PY_NO_OBJ) return id;
    const u32 base = r->stack.count;
    const PyObj* names = c.localsplusnames < r->objs.count ? &r->objs.data[c.localsplusnames] : nullptr;
    const PyObj* kinds = c.localspluskinds < r->objs.count ? &r->objs.data[c.localspluskinds] : nullptr;
    i32 n = 0;
    if (names && kinds && names->kind == PYT_TUPLE && kinds->kind == PYT_BYTES) {
        const u32 limit = names->n < kinds->n ? names->n : kinds->n;
        for (u32 i = 0; i < limit; ++i) {
            if ((u64)kinds->at + i >= r->size || (u64)names->at + i >= r->items.count) break;
            const u8 k = r->d[kinds->at + i];
            if (!(k & mask)) continue;
            if (r->stack.count - base >= MAX_ITEMS - r->items.count) { fail(r, "too many items"); break; }
            if (!vec_push(&r->stack, r->items.data[names->at + i])) { fail(r, "out of memory"); break; }
            ++n;
        }
    }
    if (r->failed) { r->stack.count = base; return PY_NO_OBJ; }
    if (count) *count = n;
    if (!finish_items(r, id, base)) return PY_NO_OBJ;
    return id;
}

u32 read_code(Rd* r, bool ref) {
    const u32 id = new_obj(r, PYT_CODE, ref);
    if (id == PY_NO_OBJ) return id;
    const u32 ci = r->codes.count;
    PyCode* pc = vec_push(&r->codes);
    if (!pc) { fail(r, "out of memory"); return PY_NO_OBJ; }
    memset(pc, 0xFF, sizeof(*pc));          // obj = PY_NO_OBJ until the object is complete
    r->objs.data[id].at = ci;
    r->objs.data[id].flags |= PYF_BUSY;
    PyCode c;
    memset(&c, 0xFF, sizeof(c));            // PY_NO_OBJ everywhere
    c.obj = id;
    c.parent = r->code_stack.count ? r->code_stack.data[r->code_stack.count - 1] : PY_NO_OBJ;
    c.depth = r->code_stack.count;
    c.argcount = c.posonlyargcount = c.kwonlyargcount = c.nlocals = c.stacksize = c.firstlineno = 0;
    c.flags = 0;
    if (!vec_push(&r->code_stack, ci)) { fail(r, "out of memory"); return PY_NO_OBJ; }
    const u32 v = r->ver;
    c.argcount = code_long(r);
    if (v >= 0x0308) c.posonlyargcount = code_long(r);
    if (v >= 0x0300) c.kwonlyargcount = code_long(r);
    if (v < 0x030B) c.nlocals = code_long(r);
    c.stacksize = code_long(r);
    c.flags = (u32)code_long(r);
    c.code = code_field(r);
    c.consts = code_field(r);
    c.names = code_field(r);
    if (v >= 0x030B) {
        c.localsplusnames = code_field(r);
        c.localspluskinds = code_field(r);
    } else {
        c.varnames = code_field(r);
        if (v >= 0x0201) {
            c.freevars = code_field(r);
            c.cellvars = code_field(r);
        }
    }
    c.filename = code_field(r);
    c.name = code_field(r);
    if (v >= 0x030B) c.qualname = code_field(r);
    c.firstlineno = code_long(r);
    c.linetable = code_field(r);
    if (v >= 0x030B) c.exceptiontable = code_field(r);
    --r->code_stack.count;
    if (r->failed) return PY_NO_OBJ;
    if (v >= 0x030B) {
        c.varnames = localsplus_tuple(r, c, 0x20, &c.nlocals);
        c.cellvars = localsplus_tuple(r, c, 0x40, nullptr);
        c.freevars = localsplus_tuple(r, c, 0x80, nullptr);
        if (r->failed) return PY_NO_OBJ;
    }
    const PyObj* code = c.code < r->objs.count ? &r->objs.data[c.code] : nullptr;
    if (!code || code->kind != PYT_BYTES) { fail(r, "co_code is not bytes"); return PY_NO_OBJ; }
    r->codes.data[ci] = c;
    r->objs.data[id].flags &= (u8)~PYF_BUSY;
    return id;
}

u32 read_obj(Rd* r) {
    if (r->failed) return PY_NO_OBJ;
    if (r->depth >= PY_MARSHAL_MAX_DEPTH) { fail(r, "nesting too deep"); return PY_NO_OBJ; }
    const u8 code = rbyte(r);
    if (r->failed) return PY_NO_OBJ;
    const bool ref = (code & FLAG_REF) != 0 && !r->py2;
    const u8 t = r->py2 ? code : (u8)(code & ~FLAG_REF);
    ++r->depth;
    u32 id = PY_NO_OBJ;
    switch (t) {
        case '0': break;                                    // NULL
        case 'N': id = singleton(r, PYT_NONE); break;
        case 'T': id = singleton(r, PYT_TRUE); break;
        case 'F': id = singleton(r, PYT_FALSE); break;
        case '.': id = singleton(r, PYT_ELLIPSIS); break;
        case 'S': id = singleton(r, PYT_STOPITER); break;
        case 'i': {
            const i32 v = rlong(r);
            if ((id = new_obj(r, PYT_INT, ref)) != PY_NO_OBJ) r->objs.data[id].i = v;
            break;
        }
        case 'I': {
            if (!need(r, 8)) break;
            u64 v = 0;
            for (u32 k = 0; k < 8; ++k) v |= (u64)r->d[r->pos + k] << (8 * k);
            r->pos += 8;
            if ((id = new_obj(r, PYT_INT, ref)) != PY_NO_OBJ) r->objs.data[id].i = (i64)v;
            break;
        }
        case 'l': {
            const i32 n = rlong(r);
            const u32 an = n < 0 ? (u32)(-(i64)n) : (u32)n;
            if (r->failed) break;
            if (an > (r->size - r->pos) / 2) { fail(r, "long longer than the data"); break; }
            if ((id = new_obj(r, PYT_LONG, ref)) == PY_NO_OBJ) break;
            PyObj* o = &r->objs.data[id];
            o->n = an;
            o->at = r->pos;
            if (n < 0) o->flags |= PYF_NEG;
            for (u32 k = 0; k < an; ++k)
                if ((r->d[r->pos + 2 * k] | r->d[r->pos + 2 * k + 1] << 8) > 0x7FFF) { fail(r, "bad long digit"); break; }
            r->pos += 2 * an;
            break;
        }
        case 'f': case 'g': {
            double v = 0;
            if (t == 'f') { if (!parse_float_text(r, &v)) break; }
            else v = rdouble(r);
            if (r->failed) break;
            if ((id = new_obj(r, PYT_FLOAT, ref)) != PY_NO_OBJ) r->objs.data[id].f[0] = v;
            break;
        }
        case 'x': case 'y': {
            double re = 0, im = 0;
            if (t == 'x') { if (!parse_float_text(r, &re) || !parse_float_text(r, &im)) break; }
            else { re = rdouble(r); im = rdouble(r); }
            if (r->failed) break;
            if ((id = new_obj(r, PYT_COMPLEX, ref)) != PY_NO_OBJ) { r->objs.data[id].f[0] = re; r->objs.data[id].f[1] = im; }
            break;
        }
        case 's': {
            const i32 n = rlong(r);
            if (n < 0) { fail(r, "negative size"); break; }
            id = read_str(r, PYT_BYTES, (u32)n, 0, ref);
            break;
        }
        case 't': {                                         // 2.x - 3.3 interned string (str in 3.x, bytes in 2.x)
            const i32 n = rlong(r);
            if (n < 0) { fail(r, "negative size"); break; }
            id = read_str(r, r->py2 ? PYT_BYTES : PYT_STR, (u32)n, PYF_INTERNED, ref);
            if (id != PY_NO_OBJ && r->ver < 0x0304 && !vec_push(&r->strrefs, id)) fail(r, "out of memory");
            break;
        }
        case 'R': {                                         // 2.x - 3.3 reference to an interned string
            if (r->ver >= 0x0304) { fail(r, "unknown type code"); break; }
            const i32 n = rlong(r);
            if (n < 0 || (u32)n >= r->strrefs.count) { fail(r, "invalid string reference"); break; }
            id = r->strrefs.data[n];
            break;
        }
        case 'u': {
            const i32 n = rlong(r);
            if (n < 0) { fail(r, "negative size"); break; }
            id = read_str(r, PYT_STR, (u32)n, 0, ref);
            break;
        }
        case 'a': case 'A': case 'z': case 'Z': {
            if (r->py2) { fail(r, "unknown type code"); break; }
            u32 n;
            if (t == 'a' || t == 'A') {
                const i32 s = rlong(r);
                if (s < 0) { fail(r, "negative size"); break; }
                n = (u32)s;
            } else {
                n = rbyte(r);
            }
            if (r->failed) break;
            id = read_str(r, PYT_STR, n, (u8)(PYF_ASCII | (t == 'A' || t == 'Z' ? PYF_INTERNED : 0)), ref);
            break;
        }
        case ')': { const u32 n = rbyte(r); if (!r->failed) id = read_seq(r, PYT_TUPLE, n, ref); break; }
        case '(': case '[': case '<': case '>': {
            const i32 n = rlong(r);
            if (r->failed) break;
            if (n < 0) { fail(r, "negative size"); break; }
            const u8 kind = t == '(' ? PYT_TUPLE : t == '[' ? PYT_LIST : t == '<' ? PYT_SET : PYT_FROZENSET;
            id = read_seq(r, kind, (u32)n, ref);
            break;
        }
        case '{': {
            if ((id = new_obj(r, PYT_DICT, ref)) == PY_NO_OBJ) break;
            r->objs.data[id].flags |= PYF_BUSY;
            const u32 base = r->stack.count;
            for (;;) {
                const u32 k = read_obj(r);
                if (k == PY_NO_OBJ) break;                  // TYPE_NULL ends the dict (or an error)
                const u32 v = read_obj(r);
                if (v == PY_NO_OBJ) { if (!r->failed) fail(r, "NULL dict value"); break; }
                if (!vec_push(&r->stack, k) || !vec_push(&r->stack, v)) { fail(r, "out of memory"); break; }
            }
            if (r->failed) { r->stack.count = base; id = PY_NO_OBJ; break; }
            if (!finish_items(r, id, base)) id = PY_NO_OBJ;
            break;
        }
        case 'c': id = read_code(r, ref); break;
        case ':': {                                         // 3.14 slice
            if ((id = new_obj(r, PYT_SLICE, ref)) == PY_NO_OBJ) break;
            r->objs.data[id].flags |= PYF_BUSY;
            const u32 base = r->stack.count;
            for (u32 k = 0; k < 3 && !r->failed; ++k) {
                const u32 c = read_obj(r);
                if (c == PY_NO_OBJ) { fail(r, "NULL slice field"); break; }
                if (!vec_push(&r->stack, c)) fail(r, "out of memory");
            }
            if (r->failed) { r->stack.count = base; id = PY_NO_OBJ; break; }
            if (!finish_items(r, id, base)) { id = PY_NO_OBJ; break; }
            r->objs.data[id].n = 3;
            break;
        }
        case 'r': {
            const i32 n = rlong(r);
            if (r->failed) break;
            if (n < 0 || (u32)n >= r->refs.count) { fail(r, "invalid reference"); break; }
            id = r->refs.data[n];
            const PyObj& o = r->objs.data[id];
            // CPython reserves code / frozenset / slice slots with a placeholder: a reference to one still being read
            // is invalid there. Tuples / lists / dicts / sets exist before their items (cycles are possible).
            if ((o.flags & PYF_BUSY) && (o.kind == PYT_CODE || o.kind == PYT_FROZENSET || o.kind == PYT_SLICE)) {
                fail(r, "invalid reference");
                id = PY_NO_OBJ;
            }
            break;
        }
        case '?': id = new_obj(r, PYT_UNKNOWN, ref); break;
        default: fail(r, "unknown type code"); break;
    }
    --r->depth;
    return r->failed ? PY_NO_OBJ : id;
}

template <class T> T* to_arena(Arena* a, const Vec<T>& v) {
    T* p = arena_push_array<T>(a, v.count ? v.count : 1);
    if (p && v.count) memcpy(p, v.data, (size_t)v.count * sizeof(T));
    return p;
}

}  // namespace

bool py_marshal_read(const u8* data, u32 size, u32 start, u32 ver, Arena* arena, PyMarshal* out, u32 max_objs) {
    *out = {};
    out->data = data;
    out->size = size;
    out->start = start;
    out->ver = ver;
    out->root = PY_NO_OBJ;
    Rd r = {};
    r.d = data;
    r.size = size;
    r.pos = start <= size ? start : size;
    r.ver = ver;
    r.py2 = ver < 0x0300;
    r.max_objs = max_objs ? max_objs : size + 16;
    memset(r.single, 0xFF, sizeof(r.single));
    const u32 root = read_obj(&r);
    out->end = r.pos;
    out->root = root;
    out->truncated = r.failed;
    if (r.failed) memcpy(out->err, r.err, sizeof(out->err));
    if (root == PY_NO_OBJ && !r.failed) snprintf(out->err, sizeof(out->err), "marshal: NULL object at offset %u", start);
    bool ok = true;
    out->objs = to_arena(arena, r.objs);
    out->items = to_arena(arena, r.items);
    out->codes = to_arena(arena, r.codes);
    if (!out->objs || !out->items || !out->codes) {
        ok = false;
        snprintf(out->err, sizeof(out->err), "marshal: out of memory");
        out->objs = nullptr;
        out->items = nullptr;
        out->codes = nullptr;
    } else {
        out->obj_count = r.objs.count;
        out->item_count = r.items.count;
        out->code_count = r.codes.count;
    }
    vec_free(&r.objs); vec_free(&r.items); vec_free(&r.stack); vec_free(&r.refs); vec_free(&r.strrefs);
    vec_free(&r.codes); vec_free(&r.code_stack);
    return ok && root != PY_NO_OBJ;
}

u32 py_len(const PyMarshal* m, u32 seq) {
    const PyObj* o = py_obj(m, seq);
    if (!o) return 0;
    switch (o->kind) {
        case PYT_TUPLE: case PYT_LIST: case PYT_SET: case PYT_FROZENSET: return o->n;
        default: return 0;
    }
}

u32 py_item(const PyMarshal* m, u32 seq, u32 k) {
    const PyObj* o = py_obj(m, seq);
    if (!o || k >= py_len(m, seq) || (u64)o->at + k >= m->item_count) return PY_NO_OBJ;
    return m->items[o->at + k];
}

bool py_is_str(const PyMarshal* m, u32 id) {
    const PyObj* o = py_obj(m, id);
    return o && (o->kind == PYT_STR || (o->kind == PYT_BYTES && (o->flags & PYF_PY2)));
}

const char* py_str(const PyMarshal* m, u32 id, u32* len) {
    const PyObj* o = py_obj(m, id);
    if (!o || (o->kind != PYT_STR && o->kind != PYT_BYTES) || (u64)o->at + o->n > m->size) { *len = 0; return ""; }
    *len = o->n;
    return (const char*)m->data + o->at;
}

u32 py_str_copy(const PyMarshal* m, u32 id, char* buf, u32 cap) {
    if (!cap) return 0;
    u32 n;
    const char* s = py_str(m, id, &n);
    if (n > cap - 1) n = cap - 1;
    memcpy(buf, s, n);
    buf[n] = 0;
    return n;
}

bool py_str_eq(const PyMarshal* m, u32 id, const char* s) {
    u32 n;
    const char* p = py_str(m, id, &n);
    return strlen(s) == n && !memcmp(p, s, n);
}
