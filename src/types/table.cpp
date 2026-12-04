// Type table: creation, interning, hash-consing, name indices and lookups.
#include "types/types.h"
#include "types/internal.h"
#include "core/sort.h"
#include <stdlib.h>
#include <string.h>

static const char* const k_builtin_names[T_BUILTIN_COUNT] = {
    "", "void", "bool", "char", "signed char", "unsigned char", "short", "unsigned short", "int", "unsigned int",
    "long", "unsigned long", "long long", "unsigned long long", "__int128", "unsigned __int128", "wchar_t",
    "char8_t", "char16_t", "char32_t", "float", "double", "long double", "__float128", "_Float16", "__bf16",
};

static const u8 k_builtin_kinds[T_BUILTIN_COUNT] = {
    TK_NONE, TK_VOID, TK_BOOL, TK_CHAR, TK_CHAR, TK_CHAR, TK_INT, TK_INT, TK_INT, TK_INT, TK_INT, TK_INT, TK_INT,
    TK_INT, TK_INT, TK_INT, TK_CHAR, TK_CHAR, TK_CHAR, TK_CHAR, TK_FLOAT, TK_FLOAT, TK_FLOAT, TK_FLOAT, TK_FLOAT, TK_FLOAT,
};

static const u8 k_builtin_signed[T_BUILTIN_COUNT] = {
    0, 0, 0, 1, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 0, 0, 0, 0, 1, 1, 1, 1,
};

// ---- hashing / indices ----

u32 tt_hash_str(const char* s, u32 len) {
    u32 h = 2166136261u;
    for (u32 i = 0; i < len; ++i) { h ^= (u8)s[i]; h *= 16777619u; }
    return h;
}

u32 tt_hash_u32(u32 x) {
    x ^= x >> 16; x *= 0x7feb352du;
    x ^= x >> 15; x *= 0x846ca68bu;
    x ^= x >> 16;
    return x;
}

void tt_hidx_free(HIdx* h) {
    if (!h->borrowed) free(h->slots);
    *h = {};
}

static bool hidx_own(HIdx* h) {
    if (!h->borrowed) return true;
    u32* s = (u32*)malloc((size_t)(h->cap ? h->cap : 1) * sizeof(u32));
    if (!s) return false;
    if (h->cap) memcpy(s, h->slots, (size_t)h->cap * sizeof(u32));
    h->slots = s;
    h->borrowed = false;
    return true;
}

// Name keys of the keyed indices: 0 = types (tags / typedef names), 1 = decls, 2 = consts.
static u32 key_name(const TypeTable* t, u32 id, u8 which) {
    switch (which) {
    case 0: return id < t->types.count ? t->types.data[id].name : 0;
    case 1: return id < t->decls.count ? t->decls.data[id].name : 0;
    default: return id < t->consts.count ? t->consts.data[id].name : 0;
    }
}

// Entity stored under a pool-offset key (tags / names / decl_names / const_names), or 0.
static u32 key_lookup(const TypeTable* t, const HIdx* h, u32 name, u8 which) {
    if (!name) return 0;
    const u32 id = tt_hidx_find(h, tt_hash_u32(name), [&](u32 e) { return key_name(t, e, which) == name; });
    return id == ~0u ? 0 : id;
}

static void key_add(TypeTable* t, HIdx* h, u32 name, u32 id, u8 which) {
    tt_hidx_add(h, tt_hash_u32(name), id, [t, which](u32 e) { return tt_hash_u32(key_name(t, e, which)); });
}

static u32 str_hash_of(const TypeTable* t, u32 off) {
    const char* s = t->pool.data + off;
    return tt_hash_str(s, (u32)strlen(s));
}

bool tt_rebuild_indices(TypeTable* t) {
    tt_hidx_free(&t->strs);
    tt_hidx_free(&t->tags);
    tt_hidx_free(&t->names);
    tt_hidx_free(&t->decl_names);
    tt_hidx_free(&t->const_names);
    for (u32 off = 1; off < t->pool.count;) {
        const u32 len = (u32)strlen(t->pool.data + off);
        if (!tt_hidx_add(&t->strs, tt_hash_str(t->pool.data + off, len), off, [t](u32 e) { return str_hash_of(t, e); }))
            return false;
        off += len + 1;
    }
    for (u32 id = 1; id < t->types.count; ++id) {
        const Type& x = t->types.data[id];
        if (!x.name || (x.flags & TF_DELETED)) continue;
        if (x.kind == TK_STRUCT || x.kind == TK_UNION || x.kind == TK_ENUM) {
            if (!key_lookup(t, &t->tags, x.name, 0)) key_add(t, &t->tags, x.name, id, 0);
        } else if (x.kind == TK_TYPEDEF) {
            if (!key_lookup(t, &t->names, x.name, 0)) key_add(t, &t->names, x.name, id, 0);
        }
    }
    for (u32 i = 1; i < t->decls.count; ++i) {
        const u32 n = t->decls.data[i].name;
        if (n && !key_lookup(t, &t->decl_names, n, 1)) key_add(t, &t->decl_names, n, i, 1);
    }
    for (u32 i = 1; i < t->consts.count; ++i) {
        const u32 n = t->consts.data[i].name;
        if (n && !key_lookup(t, &t->const_names, n, 2)) key_add(t, &t->const_names, n, i, 2);
    }
    vec_free(&t->by_value);
    t->by_value_dirty = true;
    return true;
}

// ---- arrays ----

template <class T> static bool vec_own(Vec<T>* v) {
    if (v->cap || !v->data) return true;
    T* p = (T*)malloc((size_t)(v->count ? v->count : 1) * sizeof(T));
    if (!p) return false;
    if (v->count) memcpy(p, v->data, (size_t)v->count * sizeof(T));
    v->data = p;
    v->cap = v->count ? v->count : 1;
    return true;
}

static u32 shape_hash(const TypeTable* t, const Type& ty, const Param* params) {
    u32 h = tt_hash_u32(ty.kind | (u32)ty.flags << 8 | (u32)ty.extra << 16);
    h = tt_hash_u32(h ^ ty.base) + ty.count * 0x9E3779B1u;
    if (ty.kind == TK_FUNC)
        for (u32 i = 0; i < ty.count; ++i) h = tt_hash_u32(h ^ params[i].type) ^ params[i].name * 0x85EBCA77u;
    (void)t;
    return h;
}

static bool shape_equal(const TypeTable* t, const Type& a, const Type& b, const Param* bparams) {
    if (a.kind != b.kind || a.flags != b.flags || a.extra != b.extra || a.base != b.base || a.count != b.count)
        return false;
    if (a.kind == TK_FUNC) {
        const Param* ap = t->params.data + a.first;
        for (u32 i = 0; i < a.count; ++i)
            if (ap[i].type != bparams[i].type || ap[i].name != bparams[i].name) return false;
    }
    return true;
}

static bool is_shape(u8 kind) { return kind == TK_POINTER || kind == TK_ARRAY || kind == TK_QUAL || kind == TK_FUNC; }

static u32 shape_hash_of(const TypeTable* t, u32 id) {
    const Type& ty = t->types.data[id];
    return shape_hash(t, ty, t->params.data + ty.first);
}

static void rebuild_shapes(TypeTable* t) {
    tt_hidx_free(&t->shapes);
    for (u32 id = 1; id < t->types.count; ++id) {
        const Type& ty = t->types.data[id];
        if (!is_shape(ty.kind) || (ty.flags & TF_DELETED)) continue;
        tt_hidx_add(&t->shapes, shape_hash_of(t, id), id, [t](u32 e) { return shape_hash_of(t, e); });
    }
}

bool types_make_writable(TypeTable* t) {
    if (!t->mapped) return true;
    bool ok = vec_own(&t->types) && vec_own(&t->members) && vec_own(&t->params) && vec_own(&t->consts) &&
              vec_own(&t->decls) && vec_own(&t->pool);
    ok = ok && hidx_own(&t->strs) && hidx_own(&t->tags) && hidx_own(&t->names) && hidx_own(&t->decl_names) &&
         hidx_own(&t->const_names);
    if (!ok) return false;
    t->mapped = false;
    tt_unmap(t);
    rebuild_shapes(t);
    return true;
}

// ---- strings ----

u32 types_find_str(const TypeTable* t, const char* s, u32 len) {
    if (!len) return 0;
    const u32 off = tt_hidx_find(&t->strs, tt_hash_str(s, len), [&](u32 o) {
        return o + len < t->pool.count && !memcmp(t->pool.data + o, s, len) && t->pool.data[o + len] == 0;
    });
    return off == ~0u ? 0 : off;
}

u32 types_intern(TypeTable* t, const char* s, u32 len) {
    if (!len) return 0;
    const u32 found = types_find_str(t, s, len);
    if (found) return found;
    if (!types_make_writable(t) || !vec_reserve(&t->pool, t->pool.count + len + 1)) return 0;
    const u32 off = t->pool.count;
    memcpy(t->pool.data + off, s, len);
    t->pool.data[off + len] = 0;
    t->pool.count += len + 1;
    tt_hidx_add(&t->strs, tt_hash_str(s, len), off, [t](u32 e) { return str_hash_of(t, e); });
    return off;
}

static u32 find_name_off(const TypeTable* t, const char* name) {
    return name ? types_find_str(t, name, (u32)strlen(name)) : 0;
}

// ---- init / free ----

void types_init(TypeTable* t, Abi abi) {
    *t = {};
    t->abi = abi == ABI_NONE ? ABI_WIN64 : abi;
    vec_push(&t->types);
    vec_push(&t->members);
    vec_push(&t->params);
    vec_push(&t->consts);
    vec_push(&t->decls);
    vec_push(&t->pool, '\0');
    for (u32 b = 1; b < T_BUILTIN_COUNT; ++b) {
        Type* ty = vec_push(&t->types);
        if (!ty) return;
        ty->kind = k_builtin_kinds[b];
        ty->flags = k_builtin_signed[b] && ty->kind != TK_FLOAT ? TF_SIGNED : 0;
        const char* n = k_builtin_names[b];
        ty->name = types_intern(t, n, (u32)strlen(n));
        u32 size, align;
        types_builtin_layout(t->abi, b, &size, &align);
        ty->size = size;
        ty->align_log2 = tt_log2(align);
    }
}

void types_free(TypeTable* t) {
    if (t->mapped) {
        tt_unmap(t);                // the arrays point into the mapping
    } else {
        vec_free(&t->types);
        vec_free(&t->members);
        vec_free(&t->params);
        vec_free(&t->consts);
        vec_free(&t->decls);
        vec_free(&t->pool);
    }
    vec_free(&t->by_value);         // always owned
    tt_hidx_free(&t->strs);
    tt_hidx_free(&t->tags);
    tt_hidx_free(&t->names);
    tt_hidx_free(&t->decl_names);
    tt_hidx_free(&t->const_names);
    tt_hidx_free(&t->shapes);
    *t = {};
}

// ---- type construction ----

u32 tt_push_type(TypeTable* t, const Type& ty) {
    if (!types_make_writable(t)) return 0;
    Type* p = vec_push(&t->types);
    if (!p) return 0;
    *p = ty;
    return t->types.count - 1;
}

static u32 intern_shape(TypeTable* t, Type ty, const Param* params) {
    if (!types_make_writable(t)) return 0;
    const u32 hash = shape_hash(t, ty, params);
    const u32 found = tt_hidx_find(&t->shapes, hash, [&](u32 e) { return shape_equal(t, t->types.data[e], ty, params); });
    if (found != ~0u) return found;
    if (ty.kind == TK_FUNC) {
        if (!vec_reserve(&t->params, t->params.count + ty.count)) return 0;
        ty.first = t->params.count;
        if (ty.count) memcpy(t->params.data + ty.first, params, (size_t)ty.count * sizeof(Param));
        t->params.count += ty.count;
    }
    const u32 id = tt_push_type(t, ty);
    if (id) tt_hidx_add(&t->shapes, hash, id, [t](u32 e) { return shape_hash_of(t, e); });
    return id;
}

static bool valid_id(const TypeTable* t, u32 id) { return id && id < t->types.count; }

u32 types_pointer_size(Abi abi) {
    switch (abi) {
    case ABI_WIN32: case ABI_SYSV32: case ABI_DARWIN32:
    case ABI_WIN32_ARM: case ABI_AAPCS32: case ABI_DARWIN_ARM32: case ABI_UEFI_ARM32:
        return 4;
    default:
        return 8;
    }
}

u32 types_pointer(TypeTable* t, u32 base, u8 flags) {
    if (!valid_id(t, base)) return 0;
    Type ty = {};
    ty.kind = TK_POINTER;
    ty.base = base;
    ty.flags = flags & (TF_PTR32 | TF_PTR64);
    ty.size = (ty.flags & TF_PTR32) ? 4 : (ty.flags & TF_PTR64) ? 8 : types_pointer_size(t->abi);
    ty.align_log2 = tt_log2(ty.size);
    return intern_shape(t, ty, nullptr);
}

u32 types_array(TypeTable* t, u32 elem, u32 count, bool unsized) {
    if (!valid_id(t, elem)) return 0;
    Type ty = {};
    ty.kind = TK_ARRAY;
    ty.base = elem;
    ty.count = count;
    ty.flags = unsized ? TF_UNSIZED : 0;
    const u64 size = (u64)type_size(t, elem) * count;
    ty.size = size > 0xFFFFFFFFull ? 0xFFFFFFFFu : (u32)size;
    ty.align_log2 = tt_log2(type_align(t, elem));
    return intern_shape(t, ty, nullptr);
}

u32 types_qual(TypeTable* t, u32 base, u8 quals) {
    if (!valid_id(t, base)) return 0;
    const Type* b = &t->types.data[base];
    if (b->kind == TK_QUAL) {
        quals |= b->extra;
        base = b->base;
    }
    if (!quals) return base;
    Type ty = {};
    ty.kind = TK_QUAL;
    ty.base = base;
    ty.extra = quals;
    ty.size = type_size(t, base);
    ty.align_log2 = tt_log2(type_align(t, base));
    return intern_shape(t, ty, nullptr);
}

u32 types_func(TypeTable* t, u32 ret, const Param* params, u32 count, u8 cc, u8 flags) {
    if (!valid_id(t, ret)) return 0;
    for (u32 i = 0; i < count; ++i)
        if (!valid_id(t, params[i].type)) return 0;
    Type ty = {};
    ty.kind = TK_FUNC;
    ty.base = ret;
    ty.count = count;
    ty.extra = cc < CC_COUNT ? cc : CC_DEFAULT;
    ty.flags = flags & (TF_VARARGS | TF_NORETURN);
    return intern_shape(t, ty, params);
}

u32 types_func_with_cc(TypeTable* t, u32 func, u8 cc) {
    if (!valid_id(t, func) || t->types.data[func].kind != TK_FUNC) return func;
    const Type f = t->types.data[func];
    if (f.extra == cc) return func;
    // Copy the params: intern_shape may grow the params table.
    Param tmp[64];
    Param* ps = f.count <= 64 ? tmp : (Param*)malloc((size_t)f.count * sizeof(Param));
    if (!ps) return func;
    memcpy(ps, t->params.data + f.first, (size_t)f.count * sizeof(Param));
    const u32 id = types_func(t, f.base, ps, f.count, cc, f.flags);
    if (ps != tmp) free(ps);
    return id ? id : func;
}

u32 types_new_record(TypeTable* t, u8 kind, u32 name) {
    Type ty = {};
    ty.kind = kind;
    ty.flags = TF_FORWARD;
    ty.name = name;
    if (kind == TK_ENUM) {
        ty.base = T_INT;
        ty.size = 4;
        ty.align_log2 = 2;
    }
    const u32 id = tt_push_type(t, ty);
    if (id && name) key_add(t, &t->tags, name, id, 0);
    return id;
}

u32 types_tag(TypeTable* t, u8 kind, const char* name) {
    if (kind != TK_STRUCT && kind != TK_UNION && kind != TK_ENUM) return 0;
    if (!name || !name[0]) return types_new_record(t, kind, 0);
    const u32 off = find_name_off(t, name);
    const u32 found = key_lookup(t, &t->tags, off, 0);
    if (found) return found;
    return types_new_record(t, kind, types_intern(t, name, (u32)strlen(name)));
}

static bool contains_record_by_value(const TypeTable* t, u32 target, const Member* ms, u32 count) {
    static constexpr u32 VIS_CAP = 512;
    u32 vis[VIS_CAP] = {};
    u32 vis_n = 0;
    Vec<u32> stack = {};
    auto push_ty = [&](u32 id) {
        for (u32 guard = 0; guard < 64 && valid_id(t, id); ++guard) {
            const Type& ty = t->types.data[id];
            if (ty.kind == TK_TYPEDEF || ty.kind == TK_QUAL || ty.kind == TK_ARRAY) { id = ty.base; continue; }
            if (ty.kind == TK_STRUCT || ty.kind == TK_UNION) vec_push(&stack, id);
            return;
        }
    };
    for (u32 i = 0; i < count; ++i) push_ty(ms[i].type);
    bool cyclic = false;
    u32 steps = 0;
    while (stack.count && !cyclic && steps < 4096) {
        const u32 cur = stack.data[--stack.count];
        ++steps;
        if (cur == target) { cyclic = true; break; }
        if (vis_n < VIS_CAP * 3 / 4) {
            u32 h = tt_hash_u32(cur) & (VIS_CAP - 1);
            bool seen = false;
            while (vis[h]) {
                if (vis[h] == cur) { seen = true; break; }
                h = (h + 1) & (VIS_CAP - 1);
            }
            if (seen) continue;
            vis[h] = cur;
            ++vis_n;
        }
        const Type& ty = t->types.data[cur];
        if ((ty.flags & TF_FORWARD) || ty.first + ty.count > t->members.count) continue;
        const Member* cm = t->members.data + ty.first;
        for (u32 i = 0; i < ty.count; ++i) push_ty(cm[i].type);
    }
    vec_free(&stack);
    return cyclic;
}

bool types_define_record(TypeTable* t, u32 id, const Member* m, u32 count, u32 pack, u32 align, u8 flags) {
    if (!valid_id(t, id) || !types_make_writable(t)) return false;
    if (t->types.data[id].kind != TK_STRUCT && t->types.data[id].kind != TK_UNION) return false;
    if (contains_record_by_value(t, id, m, count)) return false;
    if (!vec_reserve(&t->members, t->members.count + count)) return false;
    const u32 first = t->members.count;
    if (count) memcpy(t->members.data + first, m, (size_t)count * sizeof(Member));
    t->members.count += count;
    Type* ty = &t->types.data[id];
    ty->first = first;
    ty->count = count;
    ty->flags = (u8)((ty->flags & ~(TF_FORWARD | TF_PACKED | TF_REQALIGN | TF_EXPLICIT)) | (flags & TF_PACKED));
    ty->extra = pack ? (u8)(tt_log2(pack) + 1) : 0;
    ty->base = align;
    return types_layout_record(t, id);
}

bool types_define_record_explicit(TypeTable* t, u32 id, const Member* m, u32 count, u32 size, u32 align) {
    if (!valid_id(t, id) || !types_make_writable(t)) return false;
    if (t->types.data[id].kind != TK_STRUCT && t->types.data[id].kind != TK_UNION) return false;
    if (!vec_reserve(&t->members, t->members.count + count)) return false;
    const u32 first = t->members.count;
    if (count) memcpy(t->members.data + first, m, (size_t)count * sizeof(Member));
    t->members.count += count;
    Type* ty = &t->types.data[id];
    ty->first = first;
    ty->count = count;
    ty->flags = (u8)((ty->flags & ~(TF_FORWARD | TF_PACKED | TF_REQALIGN)) | TF_EXPLICIT);
    ty->extra = 0;
    ty->base = 0;
    ty->size = size;
    ty->align_log2 = tt_log2(align ? align : 1);
    return true;
}

static void enum_underlying(const TypeTable* t, const Const* c, u32 count, u32* out) {
    if (tt_is_msvc(t->abi)) { *out = T_INT; return; }
    i64 lo = 0, hi = 0;
    for (u32 i = 0; i < count; ++i) {
        const i64 v = (const_flags(c[i]) & CF_SIGNED) ? (i64)c[i].value : (c[i].value > 0x7FFFFFFFFFFFFFFFull ? -1 : (i64)c[i].value);
        if ((const_flags(c[i]) & CF_SIGNED) == 0 && c[i].value > 0x7FFFFFFFFFFFFFFFull) { *out = T_ULLONG; return; }
        if (v < lo) lo = v;
        if (v > hi) hi = v;
    }
    if (lo < 0) *out = lo >= -0x80000000ll && hi <= 0x7FFFFFFF ? T_INT : T_LLONG;
    else *out = hi <= 0xFFFFFFFFll ? T_UINT : T_ULLONG;
}

bool types_define_enum(TypeTable* t, u32 id, const Const* c, u32 count, u32 underlying) {
    if (!valid_id(t, id) || id > CONST_MAX_OWNER || !types_make_writable(t) || t->types.data[id].kind != TK_ENUM) return false;
    const bool fixed = underlying != 0;
    if (!underlying) {
        enum_underlying(t, c, count, &underlying);
    } else {
        u32 cur = underlying;
        bool ok = false;
        for (u32 guard = 0; guard < 64 && valid_id(t, cur); ++guard) {
            cur = types_resolve(t, cur);
            if (!cur || cur == id) break;
            const u8 k = t->types.data[cur].kind;
            if (k == TK_ENUM) { cur = t->types.data[cur].base; continue; }
            ok = (k == TK_INT || k == TK_CHAR || k == TK_BOOL);
            break;
        }
        if (!ok) return false;
    }
    const u32 size = type_size(t, underlying);
    const bool sgn = type_is_signed(t, underlying);
    if (!vec_reserve(&t->consts, t->consts.count + count)) return false;
    const u32 first = t->consts.count;
    for (u32 i = 0; i < count; ++i) {
        Const k = c[i];
        k.info = const_info(id, size ? size : 4, (const_flags(k) & ~CF_SIGNED) | (sgn ? CF_SIGNED : 0));
        t->consts.data[first + i] = k;
    }
    t->consts.count += count;
    for (u32 i = 0; i < count; ++i) {
        const u32 n = t->consts.data[first + i].name;
        if (n && !key_lookup(t, &t->const_names, n, 2)) key_add(t, &t->const_names, n, first + i, 2);
    }
    Type* ty = &t->types.data[id];
    ty->first = first;
    ty->count = count;
    ty->base = underlying;
    ty->flags = (u8)((ty->flags & ~(TF_FORWARD | TF_FIXED)) | (fixed ? TF_FIXED : 0));
    ty->size = size;
    ty->align_log2 = tt_log2(type_align(t, underlying));
    t->by_value_dirty = true;
    return true;
}

u32 types_typedef(TypeTable* t, const char* name, u32 base, u32 align, bool replace) {
    if (!name || !name[0] || !valid_id(t, base)) return 0;
    const u32 found = key_lookup(t, &t->names, find_name_off(t, name), 0);
    if (found) {
        if (replace && types_make_writable(t)) {
            Type* ty = &t->types.data[found];
            ty->base = base;
            ty->count = align;
            ty->size = type_size(t, base);
            ty->align_log2 = tt_log2(type_align(t, found));
        }
        return found;
    }
    Type ty = {};
    ty.kind = TK_TYPEDEF;
    ty.name = types_intern(t, name, (u32)strlen(name));
    ty.base = base;
    ty.count = align;
    ty.size = type_size(t, base);
    const u32 a = type_align(t, base);
    ty.align_log2 = tt_log2(align > a ? align : a);
    const u32 id = tt_push_type(t, ty);
    if (id) key_add(t, &t->names, ty.name, id, 0);
    return id;
}

u32 types_add_decl(TypeTable* t, const char* name, u32 type, u8 kind, u8 flags, bool replace) {
    if (!name || !name[0] || !valid_id(t, type)) return 0;
    const u32 found = key_lookup(t, &t->decl_names, find_name_off(t, name), 1);
    if (found) {
        if (replace && types_make_writable(t)) {
            t->decls.data[found].type = type;
            t->decls.data[found].kind = kind;
            t->decls.data[found].flags = flags;
        }
        return found;
    }
    if (!types_make_writable(t)) return 0;
    const u32 n = types_intern(t, name, (u32)strlen(name));
    Decl* d = vec_push(&t->decls);
    if (!d) return 0;
    d->name = n;
    d->type = type;
    d->kind = kind;
    d->flags = flags;
    const u32 idx = t->decls.count - 1;
    key_add(t, &t->decl_names, n, idx, 1);
    return idx;
}

u32 types_add_const(TypeTable* t, const char* name, u64 value, u8 size, u8 flags) {
    if (!name || !name[0]) return 0;
    const u32 found = key_lookup(t, &t->const_names, find_name_off(t, name), 2);
    if (found) return found;
    if (!types_make_writable(t)) return 0;
    const u32 n = types_intern(t, name, (u32)strlen(name));
    Const* c = vec_push(&t->consts);
    if (!c) return 0;
    c->name = n;
    c->value = value;
    c->info = const_info(0, size, flags);
    const u32 idx = t->consts.count - 1;
    key_add(t, &t->const_names, n, idx, 2);
    t->by_value_dirty = true;
    return idx;
}

// ---- lookups ----

u32 types_find_tag(const TypeTable* t, const char* name) { return key_lookup(t, &t->tags, find_name_off(t, name), 0); }
u32 types_find_typedef(const TypeTable* t, const char* name) { return key_lookup(t, &t->names, find_name_off(t, name), 0); }
u32 types_find_decl(const TypeTable* t, const char* name) { return key_lookup(t, &t->decl_names, find_name_off(t, name), 1); }
u32 types_find_const(const TypeTable* t, const char* name) { return key_lookup(t, &t->const_names, find_name_off(t, name), 2); }

u32 tt_find_typedef_n(const TypeTable* t, const char* s, u32 len) { return key_lookup(t, &t->names, types_find_str(t, s, len), 0); }
u32 tt_find_tag_n(const TypeTable* t, const char* s, u32 len) { return key_lookup(t, &t->tags, types_find_str(t, s, len), 0); }
u32 tt_find_const_n(const TypeTable* t, const char* s, u32 len) { return key_lookup(t, &t->const_names, types_find_str(t, s, len), 2); }

u32 types_find(const TypeTable* t, const char* name) {
    if (!name) return 0;
    while (*name == ' ') ++name;
    static const struct { const char* kw; u8 kind; } k_tags[] = {
        { "struct ", TK_STRUCT }, { "union ", TK_UNION }, { "enum ", TK_ENUM } };
    for (u32 i = 0; i < 3; ++i) {
        const u32 n = (u32)strlen(k_tags[i].kw);
        if (!strncmp(name, k_tags[i].kw, n)) {
            const u32 id = types_find_tag(t, name + n);
            return id && t->types.data[id].kind == k_tags[i].kind ? id : 0;
        }
    }
    for (u32 b = 1; b < T_BUILTIN_COUNT; ++b)
        if (!strcmp(name, k_builtin_names[b])) return b;
    const u32 td = types_find_typedef(t, name);
    return td ? td : types_find_tag(t, name);
}

u32 types_find_proto(const TypeTable* t, const char* symbol) {
    if (!symbol || !symbol[0]) return 0;
    char buf[512];
    const char* s = symbol;
    if (!strncmp(s, "__imp_", 6)) s += 6;
    u32 len = (u32)strlen(s);
    if (len >= sizeof(buf)) return 0;
    memcpy(buf, s, len + 1);
    auto try_name = [&](const char* n) -> u32 {
        const u32 d = types_find_decl(t, n);
        return d && t->decls.data[d].kind == DECL_FUNC ? d : 0;
    };
    u32 d = try_name(buf);
    if (d) return d;
    // Darwin symbol variants: _stat$INODE64, _fopen$DARWIN_EXTSN, _open$NOCANCEL.
    if (char* dollar = strchr(buf + 1, '$')) {
        *dollar = 0;
        if ((d = try_name(buf))) return d;
        if (buf[0] == '_' && (d = try_name(buf + 1))) return d;
    }
    // ELF symbol versions: name@VER / name@@VER; stdcall / fastcall decoration: _name@N, @name@N.
    char* at = strchr(buf + 1, '@');
    if (at) {
        *at = 0;
        if ((d = try_name(buf))) return d;
        if ((buf[0] == '_' || buf[0] == '@') && (d = try_name(buf + 1))) return d;
    }
    if (buf[0] == '_' && (d = try_name(buf + 1))) return d;     // Mach-O / x86 cdecl leading underscore
    return 0;
}

static u64 size_mask(u8 size) { return size >= 8 ? ~0ull : (1ull << (size * 8)) - 1; }

u32 types_consts_by_value(TypeTable* t, u64 value, u8 size, u32* out, u32 max) {
    if (t->by_value_dirty || (!t->by_value.count && t->consts.count > 1)) {
        t->by_value.count = 0;
        if (!vec_reserve(&t->by_value, t->consts.count)) return 0;
        for (u32 i = 1; i < t->consts.count; ++i) {
            const Const& c = t->consts.data[i];
            const u32 owner = const_owner(c);
            if (owner && (t->types.data[owner].flags & TF_DELETED)) continue;
            if (owner && t->types.data[owner].first > i) continue;      // replaced enum slice
            if (owner && i >= t->types.data[owner].first + t->types.data[owner].count) continue;
            t->by_value.data[t->by_value.count++] = i;
        }
        u32* tmp = (u32*)malloc((size_t)(t->by_value.count ? t->by_value.count : 1) * sizeof(u32));
        if (!tmp) return 0;
        const Const* cs = t->consts.data;
        radix_sort(t->by_value.data, tmp, t->by_value.count, [cs](u32 i) { return (u32)cs[i].value; });
        free(tmp);
        t->by_value_dirty = false;
    }
    const u64 m = size_mask(size ? size : 8);
    const u32 key = (u32)(value & m);
    u32 lo = 0, hi = t->by_value.count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if ((u32)t->consts.data[t->by_value.data[mid]].value < key) lo = mid + 1;
        else hi = mid;
    }
    u32 n = 0;
    for (u32 i = lo; i < t->by_value.count; ++i) {
        const Const& c = t->consts.data[t->by_value.data[i]];
        if ((u32)c.value != key) break;
        if ((c.value & m) != (value & m)) continue;
        if (n < max) out[n] = t->by_value.data[i];
        ++n;
    }
    return n;
}

u32 types_resolve(const TypeTable* t, u32 id) {
    for (u32 guard = 0; guard < 64 && valid_id(t, id); ++guard) {
        const Type& ty = t->types.data[id];
        if (ty.kind != TK_TYPEDEF && ty.kind != TK_QUAL) return id;
        id = ty.base;
    }
    return valid_id(t, id) ? id : 0;
}

u32 type_size(const TypeTable* t, u32 id) {
    const u32 r = types_resolve(t, id);
    return r ? t->types.data[r].size : 0;
}

u32 type_align(const TypeTable* t, u32 id) {
    u32 explicit_align = 0;
    for (u32 guard = 0; guard < 64 && valid_id(t, id); ++guard) {
        const Type& ty = t->types.data[id];
        if (ty.kind == TK_TYPEDEF) {
            if (ty.count > explicit_align) explicit_align = ty.count;
        } else if (ty.kind != TK_QUAL) {
            const u32 a = 1u << ty.align_log2;
            return a > explicit_align ? a : explicit_align;
        }
        id = ty.base;
    }
    return explicit_align ? explicit_align : 1;
}

bool type_is_integer(const TypeTable* t, u32 id) {
    const u8 k = t->types.data[types_resolve(t, id)].kind;
    return k == TK_INT || k == TK_CHAR || k == TK_BOOL || k == TK_ENUM;
}

bool type_is_signed(const TypeTable* t, u32 id) {
    for (u32 guard = 0; guard < 64; ++guard) {
        const u32 r = types_resolve(t, id);
        if (!r) return false;
        const Type& ty = t->types.data[r];
        if (ty.kind == TK_ENUM) { id = ty.base; continue; }
        return (ty.flags & TF_SIGNED) != 0 || ty.kind == TK_FLOAT;
    }
    return false;
}

u8 types_effective_cc(const TypeTable* t, u32 func) {
    const Type& f = t->types.data[types_resolve(t, func)];
    if (f.kind != TK_FUNC) return CC_DEFAULT;
    const u8 cc = f.extra;
    switch (t->abi) {
    case ABI_WIN64: case ABI_UEFI: case ABI_WIN64_ARM64: case ABI_UEFI_ARM64:
        return cc == CC_VECTORCALL || cc == CC_SYSV ? cc : CC_WIN64;
    case ABI_SYSV64: case ABI_DARWIN64: case ABI_AAPCS64: case ABI_DARWIN_ARM64:
        return cc == CC_WIN64 ? cc : CC_SYSV;
    default:
        return cc == CC_DEFAULT ? CC_CDECL : cc;
    }
}
