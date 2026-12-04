// IL2CPP classes as C types (il2.h il2_types_build), the shape the usual IL2CPP headers use so decompiled code reads
// `__this->fields.hp`:
//   struct X_Fields       { instance fields of X and its bases (flattened), at the image's field offsets - header }
//   struct X_StaticFields { static fields at their offsets in the static block }
//   struct X_o            { X_c* klass; void* monitor; X_Fields fields; }     (value types: { X_Fields fields; })
//   struct X_c            { Il2CppClass_1 _1; X_StaticFields* static_fields; void* rgctx_data; }
//   method bodies         ret X__M(X_o* __this, params..., const MethodInfo* method)   (static: no __this)
// Every layout is explicit (the offsets come from the image), so the ABI rules never move a field.
#include "fmt/il2cpp/il2.h"
#include "core/hashmap.h"
#include "fmt/image.h"
#include "types/convert.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

constexpr u32 FIELD_STATIC = 0x10, FIELD_LITERAL = 0x40;
constexpr u32 METHOD_STATIC = 0x10;
constexpr u32 MAX_MEMBERS = 4096;

struct Ctx {
    TypeTable* t;
    const Il2Info* info;
    u32 ps;
    u32* fields_id;                 // per typedef: X_Fields / X_StaticFields / X_o / X_c / X (enum) tag ids
    u32* statics_id;
    u32* obj_id;
    u32* class_id;
    u32* enum_id;
    u32* memo;                      // per Il2CppType index: C type id + 1
    HashMap arrays;                 // element type id -> array struct id
    u32 object, il2type, method_info, field_info, class1, string_o, intptr, uintptr, array_size;
    Vec<Member> members;
};

u32 str(Ctx* c, const char* s) { return types_intern(c->t, s, (u32)strlen(s)); }

u32 record(Ctx* c, const char* name, const Member* m, u32 n, u32 size, u32 align) {
    const u32 id = types_tag(c->t, TK_STRUCT, name);
    if (id) types_define_record_explicit(c->t, id, m, n, size, align);
    return id;
}

Member mem(Ctx* c, const char* name, u32 type, u32 off) {
    Member m = {};
    m.name = str(c, name);
    m.type = type;
    m.offset = off;
    return m;
}

u32 align_of_size(u32 size, u32 ps) {
    for (u32 a = ps; a > 1; a >>= 1)
        if (size % a == 0) return a;
    return 1;
}

bool is_valuetype(const Il2Info* info, u32 td) { return td < info->meta.type_count && (info->meta.types[td].bitfield & 1); }
bool is_enum(const Il2Info* info, u32 td) { return td < info->meta.type_count && (info->meta.types[td].bitfield & 2); }

u32 ctype_ty(Ctx* c, const Il2Ty* ty, u32 depth);

// The instance field type of an enum's value__ (its underlying integer type).
u8 enum_elem_type(const Il2Info* info, u32 td) {
    const Il2Meta& m = info->meta;
    if (td >= m.type_count) return IL2T_I4;
    const Il2TypeDef& d = m.types[td];
    for (u32 i = 0; i < d.field_count; ++i) {
        if (d.field_start < 0 || (u64)(u32)d.field_start + i >= m.field_count) continue;
        const u32 fi = (u32)d.field_start + i;
        if (m.fields[fi].type < 0) continue;
        Il2Ty ft;
        if (il2_read_type(info, (u32)m.fields[fi].type, &ft) && !(ft.attrs & FIELD_STATIC)) return ft.type;
    }
    return IL2T_I4;
}

u32 enum_base(Ctx* c, u32 td, u32 depth) {
    const Il2Meta& m = c->info->meta;
    const Il2TypeDef& d = m.types[td];
    for (u32 i = 0; i < d.field_count && depth < 8; ++i) {
        if (d.field_start < 0 || (u64)(u32)d.field_start + i >= m.field_count) continue;
        const u32 fi = (u32)d.field_start + i;
        if (m.fields[fi].type < 0) continue;
        Il2Ty ft;
        if (il2_read_type(c->info, (u32)m.fields[fi].type, &ft) && !(ft.attrs & FIELD_STATIC)) return ctype_ty(c, &ft, depth + 1);
    }
    return T_INT;
}

void define_enum(Ctx* c, u32 td, const char* enum_cname, DebugTypes* out) {
    if (!c->enum_id[td]) return;
    const Il2Info* info = c->info;
    const Il2Meta& m = info->meta;
    const Il2TypeDef& d = m.types[td];
    const u8 et = enum_elem_type(info, td);
    const u32 under = enum_base(c, td, 0);
    Vec<Const> consts = {};
    for (u32 i = 0; i < d.field_count && consts.count < MAX_MEMBERS; ++i) {
        if (d.field_start < 0 || (u64)(u32)d.field_start + i >= m.field_count) continue;
        const u32 fi = (u32)d.field_start + i;
        if (m.fields[fi].type < 0) continue;
        Il2Ty ft;
        if (!il2_read_type(info, (u32)m.fields[fi].type, &ft)) continue;
        if (!(ft.attrs & FIELD_STATIC) || !(ft.attrs & FIELD_LITERAL)) continue;
        i64 val = 0;
        if (!il2_field_defval_int(&m, fi, et, &val)) continue;
        const char* fn = il2_meta_str(&m, m.fields[fi].name);
        if (!fn[0]) continue;
        char cname[640];
        snprintf(cname, sizeof(cname), "%s_%s", enum_cname, fn);
        for (char* p = cname; *p; ++p)
            if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') || (*p >= '0' && *p <= '9') || *p == '_')) *p = '_';
        Const k = {};
        k.value = (u64)val;
        k.name = str(c, cname);
        vec_push(&consts, k);
    }
    types_define_enum(c->t, c->enum_id[td], consts.data, consts.count, under);
    if (out) {
        ++out->stats.enums;
        out->stats.consts += consts.count;
    }
    vec_free(&consts);
}

u32 array_of(Ctx* c, u32 elem) {
    u32 id;
    if (hm_get(&c->arrays, elem, &id)) return id;
    char name[600], en[512];
    types_print(c->t, elem, nullptr, en, sizeof(en));
    u32 k = 0;
    for (const char* p = en; *p && k + 8 < sizeof(name); ++p) {
        const char ch = *p;
        name[k++] = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_' ? ch : '_';
    }
    while (k && name[k - 1] == '_') --k;
    snprintf(name + k, sizeof(name) - k, "_array");
    const u32 ps = c->ps;
    Member ms[4] = { mem(c, "obj", c->object, 0), mem(c, "bounds", types_pointer(c->t, types_tag(c->t, TK_STRUCT, "Il2CppArrayBounds")), 2 * ps),
                     mem(c, "max_length", c->array_size, 3 * ps), mem(c, "m_Items", types_array(c->t, elem, 0, true), 4 * ps) };
    id = record(c, name, ms, 4, 4 * ps, ps);
    hm_put(&c->arrays, elem, id);
    return id;
}

u32 class_ref(Ctx* c, u32 td, u32 depth) {
    if (td >= c->info->meta.type_count) return types_pointer(c->t, c->object);
    if (is_enum(c->info, td)) return c->enum_id[td] ? c->enum_id[td] : enum_base(c, td, depth);
    if (is_valuetype(c->info, td)) return c->obj_id[td];
    return types_pointer(c->t, c->obj_id[td]);
}

u32 ctype_ty(Ctx* c, const Il2Ty* ty, u32 depth) {
    u32 r;
    if (depth > 8) return types_pointer(c->t, T_VOID);
    switch (ty->type) {
    case IL2T_VOID: r = T_VOID; break;
    case IL2T_BOOLEAN: r = T_BOOL; break;
    case IL2T_CHAR: r = T_CHAR16; break;
    case IL2T_I1: r = T_SCHAR; break;
    case IL2T_U1: r = T_UCHAR; break;
    case IL2T_I2: r = T_SHORT; break;
    case IL2T_U2: r = T_USHORT; break;
    case IL2T_I4: r = T_INT; break;
    case IL2T_U4: r = T_UINT; break;
    case IL2T_I8: r = T_LLONG; break;
    case IL2T_U8: r = T_ULLONG; break;
    case IL2T_R4: r = T_FLOAT; break;
    case IL2T_R8: r = T_DOUBLE; break;
    case IL2T_I: r = c->intptr; break;
    case IL2T_U: r = c->uintptr; break;
    case IL2T_STRING: r = types_pointer(c->t, c->string_o ? c->string_o : c->object); break;
    case IL2T_OBJECT: case IL2T_VAR: case IL2T_MVAR: r = types_pointer(c->t, c->object); break;
    case IL2T_CLASS: case IL2T_VALUETYPE: case IL2T_GENERICINST: r = class_ref(c, il2_type_typedef(c->info, ty), depth); break;
    case IL2T_PTR: case IL2T_SZARRAY: case IL2T_ARRAY: {
        u64 ev = ty->data;
        if (ty->type == IL2T_ARRAY) {
            ev = 0;
            const Rva rr = image_rva(c->info->img, ty->data);
            if (rr != RVA_NONE && rr + (u64)c->ps <= c->info->img->mem_size) memcpy(&ev, c->info->img->mem + rr, c->ps);
        }
        Il2Ty e;
        const u32 elem = ev && il2_read_type_at(c->info, ev, &e) ? ctype_ty(c, &e, depth + 1) : (u32)T_VOID;
        r = ty->type == IL2T_PTR ? types_pointer(c->t, elem) : types_pointer(c->t, array_of(c, elem));
        break;
    }
    default: r = types_pointer(c->t, T_VOID); break;
    }
    return ty->byref ? types_pointer(c->t, r) : r;
}

u32 ctype(Ctx* c, i32 type_index) {
    if (type_index < 0 || (u32)type_index >= c->info->bin_type_count) return types_pointer(c->t, T_VOID);
    if (c->memo[type_index]) return c->memo[type_index] - 1;
    Il2Ty ty;
    const u32 r = il2_read_type(c->info, (u32)type_index, &ty) ? ctype_ty(c, &ty, 0) : types_pointer(c->t, T_VOID);
    c->memo[type_index] = r + 1;
    return r;
}

// Parent typedef through the Il2CppType table, ~0u for none.
u32 parent_of(const Il2Info* info, u32 td) {
    const i32 p = info->meta.types[td].parent;
    Il2Ty t;
    if (p < 0 || !il2_read_type(info, (u32)p, &t)) return ~0u;
    const u32 r = il2_type_typedef(info, &t);
    return r == td ? ~0u : r;
}

// Adds X's fields (static or instance) at their offsets minus `bias`; skips overlaps and duplicates names.
void add_fields(Ctx* c, u32 td, bool statics, u32 bias, HashMap* names) {
    const Il2Meta& m = c->info->meta;
    const Il2TypeDef& d = m.types[td];
    for (u32 i = 0; i < d.field_count && c->members.count < MAX_MEMBERS; ++i) {
        if (d.field_start < 0 || (u64)(u32)d.field_start + i >= m.field_count) continue;
        const u32 fi = (u32)d.field_start + i;
        if (m.fields[fi].type < 0) continue;
        Il2Ty ft;
        if (!il2_read_type(c->info, (u32)m.fields[fi].type, &ft)) continue;
        if (((ft.attrs & FIELD_STATIC) != 0) != statics || (ft.attrs & FIELD_LITERAL)) continue;
        const i32 off = il2_field_offset(c->info, td, i);
        if (off == IL2_NO_OFFSET || off < (i32)bias) continue;
        char name[300];
        snprintf(name, sizeof(name), "%s", il2_meta_str(&m, m.fields[fi].name));
        for (char* p = name; *p; ++p)
            if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') || (*p >= '0' && *p <= '9') || *p == '_')) *p = '_';
        if (!name[0]) snprintf(name, sizeof(name), "field_%u", i);
        u32 seen = 0;
        if (hm_get(names, hash64_str(name), &seen)) {
            const size_t n = strlen(name);
            snprintf(name + n, sizeof(name) - n, "_%u", seen + 1);
        }
        hm_put(names, hash64_str(name), seen + 1);
        vec_push(&c->members, mem(c, name, ctype(c, m.fields[fi].type), (u32)off - bias));
    }
}

// Sorts members by offset and drops ones that overlap an earlier member (explicit-layout unions); returns the end.
u32 tidy(Ctx* c, u32 first) {
    Member* m = c->members.data + first;
    const u32 n = c->members.count - first;
    for (u32 i = 1; i < n; ++i)
        for (u32 j = i; j > 0 && m[j].offset < m[j - 1].offset; --j) { const Member x = m[j]; m[j] = m[j - 1]; m[j - 1] = x; }
    u32 k = 0, end = 0;
    for (u32 i = 0; i < n; ++i) {
        const u32 sz = type_size(c->t, m[i].type);
        if (k && m[i].offset < end) continue;
        m[k++] = m[i];
        if (m[i].offset + (sz ? sz : 1) > end) end = m[i].offset + (sz ? sz : 1);
    }
    c->members.count = first + k;
    return end;
}

void define_class(Ctx* c, u32 td) {
    const Il2Info* info = c->info;
    const u32 ps = c->ps, header = 2 * ps;
    const bool vt = is_valuetype(info, td);
    // X_Fields: own fields after the bases' (flattened, base first)
    u32 chain[32], depth = 0;
    for (u32 x = td; x != ~0u && depth < 32; x = parent_of(info, x)) {
        bool loop = false;
        for (u32 k = 0; k < depth; ++k) loop |= chain[k] == x;
        if (loop) break;
        chain[depth++] = x;
    }
    HashMap names = {};
    c->members.count = 0;
    for (u32 k = depth; k-- > 0;) add_fields(c, chain[k], false, header, &names);
    hm_clear(&names);
    u32 end = tidy(c, 0);
    const u32 inst = il2_instance_size(info, td);
    u32 fsize = inst > header ? inst - header : end;
    if (fsize < end) fsize = end;
    types_define_record_explicit(c->t, c->fields_id[td], c->members.data, c->members.count, fsize, align_of_size(fsize, ps));
    // X_StaticFields
    c->members.count = 0;
    add_fields(c, td, true, 0, &names);
    hm_free(&names);
    end = tidy(c, 0);
    types_define_record_explicit(c->t, c->statics_id[td], c->members.data, c->members.count, end, align_of_size(end, ps));
    // X_o
    if (vt) {
        const Member f = mem(c, "fields", c->fields_id[td], 0);
        types_define_record_explicit(c->t, c->obj_id[td], &f, 1, fsize, align_of_size(fsize, ps));
    } else {
        const Member ms[3] = { mem(c, "klass", types_pointer(c->t, c->class_id[td]), 0), mem(c, "monitor", types_pointer(c->t, T_VOID), ps),
                               mem(c, "fields", c->fields_id[td], header) };
        types_define_record_explicit(c->t, c->obj_id[td], ms, 3, header + fsize, ps);
    }
    // X_c
    const Member cs[3] = { mem(c, "_1", c->class1, 0), mem(c, "static_fields", types_pointer(c->t, c->statics_id[td]), 23 * ps),
                           mem(c, "rgctx_data", types_pointer(c->t, T_VOID), 24 * ps) };
    types_define_record_explicit(c->t, c->class_id[td], cs, 3, 25 * ps, ps);
}

void base_types(Ctx* c) {
    const u32 ps = c->ps;
    TypeTable* t = c->t;
    const u32 vp = types_pointer(t, T_VOID);
    c->intptr = types_typedef(t, "intptr_t", ps == 8 ? T_LLONG : T_INT);
    c->uintptr = types_typedef(t, "uintptr_t", ps == 8 ? T_ULLONG : T_UINT);
    c->array_size = types_typedef(t, "il2cpp_array_size_t", c->uintptr);
    c->method_info = types_tag(t, TK_STRUCT, "MethodInfo");
    c->field_info = types_tag(t, TK_STRUCT, "FieldInfo");
    const u32 klass = types_tag(t, TK_STRUCT, "Il2CppClass");
    const Member ty[2] = { mem(c, "data", vp, 0), mem(c, "bits", T_UINT, ps) };
    c->il2type = record(c, "Il2CppType", ty, 2, 2 * ps, ps);
    const Member ob[2] = { mem(c, "klass", types_pointer(t, klass), 0), mem(c, "monitor", vp, ps) };
    c->object = record(c, "Il2CppObject", ob, 2, 2 * ps, ps);
    static const char* const slots[] = { "image", "gc_desc", "name", "namespaze", "byval_arg", "this_arg", "element_class",
                                         "castClass", "declaringType", "parent", "generic_class", "typeMetadataHandle",
                                         "interopData", "klass", "fields", "events", "properties", "methods", "nestedTypes",
                                         "implementedInterfaces", "interfaceOffsets" };
    Member ms[ARRAY_COUNT(slots)];
    u32 off = 0;
    for (u32 i = 0; i < ARRAY_COUNT(slots); ++i) {
        const bool is_type = i == 4 || i == 5;
        const bool is_class = (i >= 6 && i <= 9) || i == 13;
        ms[i] = mem(c, slots[i], is_type ? c->il2type : is_class ? types_pointer(t, klass) : vp, off);
        off += is_type ? 2 * ps : ps;
    }
    c->class1 = record(c, "Il2CppClass_1", ms, ARRAY_COUNT(slots), off, ps);
}

}  // namespace

bool il2_types_build(TypeTable* t, const Il2Info* info, DebugTypes* out) {
    const Il2Meta& m = info->meta;
    if (!info->img || !m.type_count) return false;
    Ctx c = {};
    c.t = t;
    c.info = info;
    c.ps = image_ptr_size(info->img);
    const u32 n = m.type_count;
    c.fields_id = (u32*)calloc((size_t)n * 5, sizeof(u32));
    c.memo = (u32*)calloc(info->bin_type_count ? info->bin_type_count : 1, sizeof(u32));
    if (!c.fields_id || !c.memo) { free(c.fields_id); free(c.memo); return false; }
    c.statics_id = c.fields_id + n;
    c.obj_id = c.statics_id + n;
    c.class_id = c.obj_id + n;
    c.enum_id = c.class_id + n;
    base_types(&c);
    // Tags first (members point at each other), then the definitions.
    HashMap used = {};
    char cn[512], name[600];
    Vec<u32> enum_tds = {};
    for (u32 td = 0; td < n; ++td) {
        il2_c_name(info, td, cn, sizeof(cn) - 16);
        u32 dummy;
        if (hm_get(&used, hash64_str(cn), &dummy)) {
            const size_t k = strlen(cn);
            snprintf(cn + k, sizeof(cn) - k, "_%u", td);
        }
        hm_put(&used, hash64_str(cn), td);
        snprintf(name, sizeof(name), "%s_Fields", cn);
        c.fields_id[td] = types_tag(t, TK_STRUCT, name);
        snprintf(name, sizeof(name), "%s_StaticFields", cn);
        c.statics_id[td] = types_tag(t, TK_STRUCT, name);
        snprintf(name, sizeof(name), "%s_o", cn);
        c.obj_id[td] = types_tag(t, TK_STRUCT, name);
        snprintf(name, sizeof(name), "%s_c", cn);
        c.class_id[td] = types_tag(t, TK_STRUCT, name);
        if (is_enum(info, td)) {
            c.enum_id[td] = types_tag(t, TK_ENUM, cn);
            vec_push(&enum_tds, td);
        }
        if (!strcmp(cn, "System_String")) c.string_o = c.obj_id[td];
    }
    hm_free(&used);
    for (u32 i = 0; i < enum_tds.count; ++i) {
        const u32 td = enum_tds.data[i];
        define_enum(&c, td, type_name(t, c.enum_id[td]), out);
    }
    vec_free(&enum_tds);
    for (u32 td = 0; td < n; ++td) define_class(&c, td);
    // Method prototypes
    const u32 mi_ptr = types_pointer(t, types_qual(t, c.method_info, Q_CONST));
    Vec<Param> ps = {};
    for (u32 i = 0; i < m.method_count; ++i) {
        if (!info->method_rva || info->method_rva[i] == RVA_NONE) continue;
        const Il2Method& md = m.methods[i];
        ps.count = 0;
        if (!(md.flags & METHOD_STATIC) && md.declaring >= 0 && (u32)md.declaring < n)
            vec_push(&ps, Param{ str(&c, "__this"), types_pointer(t, c.obj_id[md.declaring]) });
        for (u32 k = 0; k < md.param_count && k < 64; ++k) {
            const u64 pi = (u64)(u32)md.param_start + k;
            if (md.param_start < 0 || pi >= m.param_count) break;
            const Il2Param& pd = m.params[pi];
            const char* pn = il2_meta_str(&m, pd.name);
            char pname[128];
            snprintf(pname, sizeof(pname), "%s", pn[0] ? pn : "arg");
            for (char* q = pname; *q; ++q)
                if (!((*q >= 'a' && *q <= 'z') || (*q >= 'A' && *q <= 'Z') || (*q >= '0' && *q <= '9') || *q == '_')) *q = '_';
            vec_push(&ps, Param{ str(&c, pname), ctype(&c, pd.type) });
        }
        vec_push(&ps, Param{ str(&c, "method"), mi_ptr });
        const u32 ret = md.ret_type >= 0 ? ctype(&c, md.ret_type) : (u32)T_VOID;
        const u32 fn = types_func(t, ret, ps.data, ps.count, CC_DEFAULT, 0);
        if (fn) vec_push(&out->funcs, DebugTyped{ info->method_rva[i], fn });
    }
    vec_free(&ps);
    // Usage globals
    for (u32 i = 0; i < info->usage_count; ++i) {
        const Il2Usage& u = info->usages[i];
        u32 ty = 0;
        switch (u.kind) {
        case IL2U_TYPEINFO: {
            Il2Ty x;
            const u32 td = il2_read_type(info, u.index, &x) ? il2_type_typedef(info, &x) : ~0u;
            ty = types_pointer(t, td < n ? c.class_id[td] : types_tag(t, TK_STRUCT, "Il2CppClass"));
            break;
        }
        case IL2U_TYPE: ty = types_pointer(t, types_qual(t, c.il2type, Q_CONST)); break;
        case IL2U_METHODDEF: case IL2U_METHODREF: ty = mi_ptr; break;
        case IL2U_FIELDINFO: ty = types_pointer(t, c.field_info); break;
        case IL2U_STRING: ty = types_pointer(t, c.string_o ? c.string_o : c.object); break;
        default: break;
        }
        if (ty) vec_push(&out->data, DebugTyped{ u.slot, ty });
    }
    hm_free(&c.arrays);
    vec_free(&c.members);
    free(c.fields_id);
    free(c.memo);
    debug_typed_sort(&out->funcs);
    debug_typed_sort(&out->data);
    out->stats.records += 4 * n;
    out->stats.funcs += info->named_methods;
    return true;
}

const char* il2_enum_const_name(const Il2Info* info, u32 td, i64 value) {
    if (!info || !is_enum(info, td)) return nullptr;
    const Il2Meta& m = info->meta;
    const Il2TypeDef& d = m.types[td];
    const u8 et = enum_elem_type(info, td);
    for (u32 i = 0; i < d.field_count; ++i) {
        if (d.field_start < 0 || (u64)(u32)d.field_start + i >= m.field_count) continue;
        const u32 fi = (u32)d.field_start + i;
        if (m.fields[fi].type < 0) continue;
        Il2Ty ft;
        if (!il2_read_type(info, (u32)m.fields[fi].type, &ft)) continue;
        if (!(ft.attrs & FIELD_STATIC) || !(ft.attrs & FIELD_LITERAL)) continue;
        i64 v = 0;
        if (il2_field_defval_int(&m, fi, et, &v) && v == value) {
            const char* fn = il2_meta_str(&m, m.fields[fi].name);
            return fn[0] ? fn : nullptr;
        }
    }
    return nullptr;
}

u64 il2_types_key(const Il2Info* info) {
    u64 k[4] = { hash64(info->meta.data, info->meta.size), info->code_reg, info->meta_reg, info->ver };
    return hash64(k, sizeof(k));
}
