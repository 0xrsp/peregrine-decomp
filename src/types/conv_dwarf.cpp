// DWARF type DIEs -> types. Same scheme as the PDB converter: named records as shells, filled from a work list.
// The same struct appears once per compile unit: a name that is already defined is reused (one definition rule).
#include "types/convert.h"
#include "types/internal.h"
#include "dbg/dwarf/dwarf.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {
struct DwConv {
    TypeTable* t;
    const Dwarf* d;
    u32* map;               // dwarf type id -> type id (0 = not converted)
    u8* filled;
    Vec<u32> queue;
    TypeConvStats* st;
};
}   // namespace

static u32 conv(DwConv* c, u32 id, bool complete, u32 depth);

static u32 base_type(DwConv* c, const DwType& x) {
    const char* name = dwarf_str(c->d, x.name);
    const u64 s = x.size;
    const bool long8 = type_size(c->t, T_LONG) == 8;
    const bool is_long = strstr(name, "long") && !strstr(name, "long long");
    switch (x.encoding) {
    case 0x02: return T_BOOL;                                           // DW_ATE_boolean
    case 0x04:                                                          // DW_ATE_float
        return s == 2 ? T_FLOAT16 : s == 4 ? T_FLOAT : s == 8 ? T_DOUBLE : s == 16 && strstr(name, "128") ? T_FLOAT128 : T_LDOUBLE;
    case 0x06: return !strcmp(name, "char") ? T_CHAR : T_SCHAR;          // DW_ATE_signed_char
    case 0x08: return !strcmp(name, "char") ? T_CHAR : T_UCHAR;          // DW_ATE_unsigned_char
    case 0x10: return s == 1 ? T_CHAR8 : s == 2 ? T_CHAR16 : T_CHAR32;   // DW_ATE_UTF
    case 0x05: case 0x0D:                                               // DW_ATE_signed (/ signed_fixed)
        if (!strcmp(name, "wchar_t") && type_size(c->t, T_WCHAR) == s) return T_WCHAR;
        return s == 1 ? T_SCHAR : s == 2 ? T_SHORT : s == 4 ? (is_long && !long8 ? T_LONG : T_INT)
             : s == 8 ? (is_long && long8 ? T_LONG : T_LLONG) : T_INT128;
    case 0x07: case 0x0E:                                               // DW_ATE_unsigned
        if (!strcmp(name, "wchar_t") && type_size(c->t, T_WCHAR) == s) return T_WCHAR;
        return s == 1 ? T_UCHAR : s == 2 ? T_USHORT : s == 4 ? (is_long && !long8 ? T_ULONG : T_UINT)
             : s == 8 ? (is_long && long8 ? T_ULONG : T_ULLONG) : T_UINT128;
    case 0x03: {                                                        // DW_ATE_complex_float: two parts
        const u32 part = s == 8 ? T_FLOAT : s == 16 ? T_DOUBLE : T_LDOUBLE;
        return types_array(c->t, part, 2);
    }
    default:
        return s == 1 ? T_UCHAR : s == 2 ? T_USHORT : s == 4 ? T_UINT : s == 8 ? T_ULLONG : types_array(c->t, T_UCHAR, (u32)s);
    }
}

static void fill_record(DwConv* c, u32 id, u32 depth) {
    if (depth > 200 || c->filled[id]) return;
    c->filled[id] = 1;
    const DwType& x = c->d->types[id];
    const u32 tid = c->map[id];
    if (!tid || (x.flags & DWTF_DECLARATION)) return;
    if (x.kind == DWT_ENUM) {
        Vec<Const> cs = {};
        for (u32 i = 0; i < x.count && x.first + i < c->d->enumerator_count; ++i) {
            const DwEnumerator& e = c->d->enumerators[x.first + i];
            Const k = {};
            k.value = (u64)e.value;
            const char* n = dwarf_str(c->d, e.name);
            k.name = types_intern(c->t, n, (u32)strlen(n));
            k.info = const_info(0, 8, CF_SIGNED);
            vec_push(&cs, k);
        }
        u32 under = 0;
        if (x.target != DW_NONE) {
            under = conv(c, x.target, true, depth + 1);
            if (under == tid || !type_is_integer(c->t, under)) under = 0;
        }
        if (!under && x.size && x.size != 4) under = x.size == 1 ? T_UCHAR : x.size == 2 ? T_USHORT : T_ULLONG;
        if (types_define_enum(c->t, tid, cs.data, cs.count, under)) ++c->st->enums;
        vec_free(&cs);
        return;
    }
    Vec<Member> ms = {};
    for (u32 i = 0; i < x.count && x.first + i < c->d->member_count; ++i) {
        const DwMember& m = c->d->members[x.first + i];
        if (m.flags & DWM_STATIC) continue;
        Member mm = {};
        mm.type = conv(c, m.type, true, depth + 1);
        if (!mm.type) mm.type = T_UCHAR;
        const char* n = dwarf_str(c->d, m.name);
        if (m.flags & DWM_BASE) {
            char b[300];
            u32 k = 0;
            const char* tn = type_name(c->t, mm.type);
            k = (u32)snprintf(b, sizeof(b), "__base_%s", tn);
            for (u32 j = 7; j < k && j < sizeof(b); ++j)
                if (!((b[j] >= 'a' && b[j] <= 'z') || (b[j] >= 'A' && b[j] <= 'Z') || (b[j] >= '0' && b[j] <= '9'))) b[j] = '_';
            mm.name = types_intern(c->t, b, (u32)strlen(b));
        } else {
            mm.name = types_intern(c->t, n, (u32)strlen(n));
        }
        if (!n[0] && !(m.flags & DWM_BASE) && !m.bit_size) mm.flags |= MF_ANON;
        if (m.bit_size) {
            mm.flags |= MF_BITFIELD;
            mm.bit_width = (u8)(m.bit_size > 255 ? 255 : m.bit_size);
        }
        mm.offset = (u32)(m.bit_offset / 8);
        mm.bit_offset = (u8)(m.bit_offset % 8);
        vec_push(&ms, mm);
    }
    tt_define_checked(c->t, tid, ms.data, ms.count, (u32)x.size, c->st);
    vec_free(&ms);
}

static u32 conv(DwConv* c, u32 id, bool complete, u32 depth) {
    if (id == DW_NONE || id >= c->d->type_count) return T_VOID;
    if (depth > 200) return T_VOID;
    id = dwarf_type_complete(c->d, id);
    if (id >= c->d->type_count) return T_VOID;
    const DwType& x = c->d->types[id];
    const bool record = x.kind == DWT_STRUCT || x.kind == DWT_CLASS || x.kind == DWT_UNION || x.kind == DWT_ENUM;
    if (c->map[id]) {
        if (complete && record) fill_record(c, id, depth);
        return c->map[id];
    }
    u32 r = T_VOID;
    switch (x.kind) {
    case DWT_BASE: r = base_type(c, x); break;
    case DWT_UNSPECIFIED: r = T_VOID; break;
    case DWT_POINTER: case DWT_REFERENCE: case DWT_RVALUE_REF: {
        c->map[id] = T_VOID;                            // recursion guard
        const u32 b = conv(c, x.target, false, depth + 1);
        const u32 ps = types_pointer_size(c->t->abi);
        u8 flags = 0;
        if (x.size == 4 && ps == 8) flags = TF_PTR32;
        if (x.size == 8 && ps == 4) flags = TF_PTR64;
        r = types_pointer(c->t, b ? b : T_VOID, flags);
        break;
    }
    case DWT_CONST: case DWT_VOLATILE: case DWT_RESTRICT: case DWT_ATOMIC: {
        const u32 b = conv(c, x.target, complete, depth + 1);
        const u8 q = x.kind == DWT_CONST ? Q_CONST : x.kind == DWT_VOLATILE ? Q_VOLATILE : x.kind == DWT_RESTRICT ? Q_RESTRICT : 0;
        r = q ? types_qual(c->t, b ? b : T_VOID, q) : b;
        break;
    }
    case DWT_TYPEDEF: {
        const char* n = dwarf_str(c->d, x.name);
        const u32 existing = n[0] ? types_find_typedef(c->t, n) : 0;
        if (existing) {
            if (complete) conv(c, x.target, true, depth + 1);
            r = existing;
            break;
        }
        c->map[id] = T_VOID;
        const u32 b = conv(c, x.target, complete, depth + 1);
        r = n[0] ? types_typedef(c->t, n, b ? b : T_VOID) : b;
        if (n[0] && r) ++c->st->typedefs;
        break;
    }
    case DWT_ARRAY: {
        u32 e = conv(c, x.target, true, depth + 1);
        for (u32 i = x.count; i-- > 0;) {
            if (x.first + i >= c->d->dim_count) continue;
            const DwDim& dm = c->d->dims[x.first + i];
            const bool unknown = dm.count == ~0ull;
            e = types_array(c->t, e, unknown ? 0 : (u32)(dm.count > 0xFFFFFFFFull ? 0xFFFFFFFFu : dm.count), unknown);
        }
        r = x.count ? e : types_array(c->t, e, 0, true);
        break;
    }
    case DWT_FUNCTION: {
        c->map[id] = T_VOID;
        Vec<Param> ps = {};
        for (u32 i = 0; i < x.count && x.first + i < c->d->type_param_count; ++i) {
            Param p = {};
            p.type = conv(c, c->d->type_params[x.first + i], false, depth + 1);
            vec_push(&ps, p);
        }
        const u32 ret = conv(c, x.target, false, depth + 1);
        r = types_func(c->t, ret ? ret : T_VOID, ps.data, ps.count, CC_DEFAULT, (x.flags & DWTF_VARARGS) ? TF_VARARGS : 0);
        vec_free(&ps);
        break;
    }
    case DWT_PTR_TO_MEMBER:
        r = x.size == 4 ? T_UINT : x.size == 8 ? T_ULLONG : types_array(c->t, T_UCHAR, (u32)(x.size ? x.size : 8));
        break;
    case DWT_SUBRANGE:
        r = conv(c, x.target, complete, depth + 1);
        break;
    case DWT_STRUCT: case DWT_CLASS: case DWT_UNION: case DWT_ENUM: {
        const u8 kind = x.kind == DWT_UNION ? TK_UNION : x.kind == DWT_ENUM ? TK_ENUM : TK_STRUCT;
        const char* n = dwarf_str(c->d, x.name);
        u32 tid = 0;
        if (n[0]) {
            tid = types_find_tag(c->t, n);
            if (tid && type_get(c->t, tid)->kind != kind) tid = 0;
            if (tid && !(type_get(c->t, tid)->flags & TF_FORWARD)) c->filled[id] = 1;
            if (!tid) tid = types_tag(c->t, kind, n);
        } else {
            tid = types_new_record(c->t, kind, 0);
        }
        c->map[id] = tid;
        if (complete || kind == TK_ENUM || !n[0]) fill_record(c, id, depth);
        else vec_push(&c->queue, id);
        return tid;
    }
    default: break;
    }
    c->map[id] = r;
    return r;
}

static void drain(DwConv* c) {
    while (c->queue.count) fill_record(c, c->queue.data[--c->queue.count], 0);
}

bool types_from_dwarf(TypeTable* t, const Dwarf* d, u64 image_base, u32 image_size, DebugTypes* out) {
    *out = {};
    DwConv c = {};
    c.t = t;
    c.d = d;
    c.st = &out->stats;
    c.map = (u32*)calloc(d->type_count ? d->type_count : 1, sizeof(u32));
    c.filled = (u8*)calloc(d->type_count ? d->type_count : 1, 1);
    if (!c.map || !c.filled) { free(c.map); free(c.filled); return false; }
    for (u32 i = 0; i < d->type_count; ++i) {
        const DwType& x = d->types[i];
        const bool named_typedef = x.kind == DWT_TYPEDEF && x.name;
        const bool record = (x.kind == DWT_STRUCT || x.kind == DWT_CLASS || x.kind == DWT_UNION || x.kind == DWT_ENUM) &&
                            !(x.flags & DWTF_DECLARATION);
        if (!record && !named_typedef) continue;
        conv(&c, i, true, 0);
        drain(&c);
    }
    auto to_rva = [&](u64 va, Rva* rva) {
        if (va < image_base || va - image_base >= image_size) return false;
        *rva = (Rva)(va - image_base);
        return true;
    };
    for (u32 fi = 0; fi < d->func_count; ++fi) {
        const DwFunc& f = d->funcs[fi];
        if (f.flags & DWF_INLINED) continue;
        const char* name = dwarf_str(d, f.name);
        if (!name[0]) name = dwarf_str(d, f.linkage);
        if (!name[0]) continue;
        // Parameters: this function's DWV_PARAM vars (inlined instances' vars belong to other functions).
        Vec<Param> ps = {};
        for (u32 i = 0; i < f.var_count && f.first_var + i < d->var_count; ++i) {
            const DwVar& v = d->vars[f.first_var + i];
            if (v.kind != DWV_PARAM || v.func != fi) continue;
            Param p = {};
            const char* pn = dwarf_str(d, v.name);
            p.name = types_intern(t, pn, (u32)strlen(pn));
            p.type = conv(&c, v.type, false, 0);
            vec_push(&ps, p);
        }
        const u32 ret = conv(&c, f.type, false, 0);
        drain(&c);
        const u8 flags = (u8)(((f.flags & DWF_VARARGS) ? TF_VARARGS : 0) | ((f.flags & DWF_NORETURN) ? TF_NORETURN : 0));
        const u32 ft = types_func(t, ret ? ret : T_VOID, ps.data, ps.count, CC_DEFAULT, flags);
        vec_free(&ps);
        if (!ft) continue;
        Rva rva;
        if ((f.flags & DWF_HAS_PC) && to_rva(f.low, &rva)) {
            vec_push(&out->funcs, DebugTyped{ rva, ft });
            ++out->stats.funcs;
        }
        if (!types_find_decl(t, name) || (f.flags & DWF_HAS_PC)) types_add_decl(t, name, ft, DECL_FUNC, 0, (f.flags & DWF_HAS_PC) != 0);
    }
    for (u32 i = 0; i < d->var_count; ++i) {
        const DwVar& v = d->vars[i];
        if ((v.kind != DWV_GLOBAL && v.kind != DWV_STATIC) || !v.loc_count || v.first_loc >= d->loc_count) continue;
        const DwLoc& l = d->locs[v.first_loc];
        Rva rva;
        if (l.kind != DWL_ADDR || !to_rva((u64)l.value, &rva)) continue;
        const u32 ty = conv(&c, v.type, true, 0);
        drain(&c);
        if (!ty || ty == T_VOID) continue;
        vec_push(&out->data, DebugTyped{ rva, ty });
        const char* n = dwarf_str(d, v.name);
        if (n[0] && v.kind == DWV_GLOBAL) types_add_decl(t, n, ty, DECL_VAR, 0);
        ++out->stats.data;
    }
    tt_sort_typed(&out->funcs);
    tt_sort_typed(&out->data);
    vec_free(&c.queue);
    free(c.map);
    free(c.filled);
    return true;
}
