// Applying a type to data: the flattened field list a listing renders for a typed data item, and the field at an
// offset (for naming `[reg+off]` accesses and decompiler member expressions).
#include "types/types.h"
#include <stdio.h>
#include <string.h>

namespace {
struct LayoutCtx {
    const TypeTable* t;
    DataField* out;
    u32 max;
    u32 n;
    u32 max_elems;
    u32 steps;
    u32 max_steps;
};
}   // namespace

static void walk(LayoutCtx* c, u32 type, u32 off, u32 name, u32 index, u16 depth, u8 bo, u8 bw) {
    if (c->steps >= c->max_steps || (c->max && c->n >= c->max)) return;
    ++c->steps;
    const TypeTable* t = c->t;
    const u32 r = types_resolve(t, type);
    const Type* x = type_get(t, r);
    const u32 at = c->n++;
    bool expand = false;
    const Type* elem = nullptr;
    if (depth < 32) {
        if (x->kind == TK_STRUCT || x->kind == TK_UNION) expand = !(x->flags & TF_FORWARD);
        if (x->kind == TK_ARRAY) {
            elem = type_get(t, types_resolve(t, x->base));
            expand = elem->kind == TK_STRUCT || elem->kind == TK_UNION || elem->kind == TK_ARRAY;
        }
    }
    if (at < c->max && c->out) {
        DataField& f = c->out[at];
        f = {};
        f.offset = off;
        f.size = type_size(t, type);
        f.type = type;
        f.name = name;
        f.index = index;
        f.depth = depth;
        f.bit_offset = bo;
        f.bit_width = bw;
        f.kind = x->kind;
        f.expanded = expand;
    }
    if (!expand || (c->max && c->n >= c->max)) return;
    if (x->kind == TK_ARRAY) {
        const u32 es = type_size(t, x->base);
        const u32 n = x->count < c->max_elems ? x->count : c->max_elems;
        for (u32 i = 0; i < n; ++i) {
            if (c->steps >= c->max_steps || (c->max && c->n >= c->max)) return;
            walk(c, x->base, off + i * es, 0, i, (u16)(depth + 1), 0, 0);
        }
        return;
    }
    if ((u64)x->first + x->count > t->members.count) return;
    const Member* ms = type_members(t, x);
    for (u32 i = 0; i < x->count; ++i) {
        if (c->steps >= c->max_steps || (c->max && c->n >= c->max)) return;
        const Member& m = ms[i];
        walk(c, m.type, off + m.offset, m.name, ~0u, (u16)(depth + 1), m.bit_offset,
             (m.flags & MF_BITFIELD) ? m.bit_width : 0);
    }
}

u32 types_data_layout(const TypeTable* t, u32 type, DataField* out, u32 max, u32 max_elems) {
    if (!type || type >= t->types.count) return 0;
    const u64 budget = (u64)max * 16 + 1024;
    const u32 max_steps = budget > 0xFFFFFFFFull ? 0xFFFFFFFFu : (u32)budget;
    LayoutCtx c = { t, out, max, 0, max_elems ? max_elems : 1, 0, max_steps };
    walk(&c, type, 0, 0, ~0u, 0, 0, 0);
    return c.n;
}

static void path_add(char* path, u32 cap, u32* len, const char* text) {
    const u32 n = (u32)strlen(text);
    if (!cap || *len + n + 1 > cap) return;
    memcpy(path + *len, text, n + 1);
    *len += n;
}

u32 types_field_at(const TypeTable* t, u32 type, u32 offset, u32 size, char* path, u32 path_cap, u32* field_off) {
    u32 len = 0;
    if (path && path_cap) path[0] = 0;
    if (!type || type >= t->types.count) return 0;
    const u32 total = type_size(t, type);
    if (offset >= total && !(offset == 0 && total == 0)) return 0;
    u32 cur = type, base = 0;
    if (!size) size = 1;
    for (u32 depth = 0; depth < 32; ++depth) {
        const u32 csize = type_size(t, cur);
        if (offset == base && size >= csize) break;             // the access covers the whole field
        const Type* x = type_get(t, types_resolve(t, cur));
        const u32 rel = offset - base;
        if (x->kind == TK_STRUCT || x->kind == TK_UNION) {
            if ((u64)x->first + x->count > t->members.count) break;
            const Member* ms = type_members(t, x);
            const Member* best = nullptr;
            for (u32 i = 0; i < x->count; ++i) {
                const Member& m = ms[i];
                const u32 ms_size = type_size(t, m.type);
                if (rel < m.offset || rel >= m.offset + (ms_size ? ms_size : 1)) continue;
                if (m.flags & MF_BITFIELD) {
                    const u32 first = m.offset * 8 + m.bit_offset, last = first + m.bit_width;
                    if (rel * 8 >= last || (rel + size) * 8 <= first) continue;
                }
                // Union: prefer a member of exactly the accessed size at that offset.
                if (!best || (rel == m.offset && ms_size == size && !(best->offset == rel && type_size(t, best->type) == size))) best = &m;
                if (x->kind == TK_STRUCT) break;
            }
            if (!best) break;
            if (best->name && path) {
                if (len) path_add(path, path_cap, &len, ".");
                path_add(path, path_cap, &len, types_str(t, best->name));
            }
            base += best->offset;
            cur = best->type;
            if (best->flags & MF_BITFIELD) break;
            continue;
        }
        if (x->kind == TK_ARRAY) {
            const u32 es = type_size(t, x->base);
            if (!es) break;
            const u32 i = rel / es;
            if (i >= x->count && !(x->flags & TF_UNSIZED)) break;
            char buf[16];
            snprintf(buf, sizeof(buf), "[%u]", i);
            if (path) path_add(path, path_cap, &len, buf);
            base += i * es;
            cur = x->base;
            continue;
        }
        break;
    }
    if (field_off) *field_off = base;
    return cur;
}
