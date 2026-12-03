// PDB TPI -> types. Named records are created as shells first and filled from a work list, so pointer cycles and
// deep graphs need no deep recursion; by-value members are completed on demand (a record's layout needs them).
#include "types/convert.h"
#include "types/internal.h"
#include "dbg/pdb/pdb.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {
struct PdbConv {
    TypeTable* t;
    const Pdb* pdb;
    const PdbTypeTable* tpi;
    u32* map;               // ti - tpi.begin -> type id (0 = not converted yet)
    u8* filled;             // record filled (or being filled)
    Vec<u32> queue;         // record tis whose shell still needs members
    bool x64;
    TypeConvStats* st;
};
}   // namespace

static u32 conv(PdbConv* c, u32 ti, bool complete, u32 depth);

static u32 simple(PdbConv* c, u32 ti) {
    u32 b;
    switch (ti & 0xFF) {
    case 0x00: case 0x03: b = T_VOID; break;
    case 0x08: {                                        // HRESULT
        b = types_find_typedef(c->t, "HRESULT");
        if (!b) b = types_typedef(c->t, "HRESULT", T_LONG);
        break;
    }
    case 0x10: case 0x68: b = T_SCHAR; break;
    case 0x20: case 0x69: b = T_UCHAR; break;
    case 0x70: b = T_CHAR; break;
    case 0x71: b = T_WCHAR; break;
    case 0x7A: b = T_CHAR16; break;
    case 0x7B: b = T_CHAR32; break;
    case 0x7C: b = T_CHAR8; break;
    case 0x11: case 0x72: b = T_SHORT; break;
    case 0x21: case 0x73: b = T_USHORT; break;
    case 0x12: b = T_LONG; break;
    case 0x22: b = T_ULONG; break;
    case 0x74: b = T_INT; break;
    case 0x75: b = T_UINT; break;
    case 0x13: case 0x76: b = T_LLONG; break;
    case 0x23: case 0x77: b = T_ULLONG; break;
    case 0x14: case 0x78: b = T_INT128; break;
    case 0x24: case 0x79: b = T_UINT128; break;
    case 0x40: b = T_FLOAT; break;
    case 0x41: b = T_DOUBLE; break;
    case 0x42: b = T_LDOUBLE; break;
    case 0x43: b = T_FLOAT128; break;
    case 0x46: b = T_FLOAT16; break;
    case 0x30: b = T_BOOL; break;
    case 0x31: b = T_USHORT; break;
    case 0x32: b = T_UINT; break;
    case 0x33: b = T_ULLONG; break;
    default: b = T_UCHAR; break;
    }
    const u32 mode = (ti >> 8) & 0xF;
    if (!mode) return b;
    u8 flags = 0;
    if ((mode == 4 || mode == 5) && c->x64) flags = TF_PTR32;
    if (mode == 6 && !c->x64) flags = TF_PTR64;
    return types_pointer(c->t, b, flags);
}

static bool anonymous_name(const char* n) {
    return !n || !n[0] || !strncmp(n, "<unnamed", 8) || !strncmp(n, "__unnamed", 9) || !strncmp(n, "<anonymous", 10) ||
           strstr(n, "::<unnamed") || strstr(n, "::<anonymous");
}

static u8 cc_of(u32 cv, bool x64) {
    switch (cv & 0xFF) {
    case 0x00: return x64 ? CC_DEFAULT : CC_CDECL;      // CV_CALL_NEAR_C
    case 0x04: return CC_FASTCALL;
    case 0x07: return CC_STDCALL;
    case 0x0B: return CC_THISCALL;
    case 0x18: return CC_VECTORCALL;
    default: return CC_DEFAULT;
    }
}

// Function type of LF_PROCEDURE / LF_MFUNCTION; `names` (may be null) gives parameter names (procedure locals).
static u32 func_type(PdbConv* c, const PdbType* x, const char* const* names, u32 name_count, bool noreturn, u32 depth) {
    Vec<Param> ps = {};
    u8 flags = noreturn ? TF_NORETURN : 0;
    if (x->leaf == LF_MFUNCTION && x->this_type && x->this_type != 0x0003) {
        Param p = {};
        p.name = types_intern(c->t, "this", 4);
        p.type = conv(c, x->this_type, false, depth + 1);
        vec_push(&ps, p);
    }
    const PdbType* args = pdb_type(c->tpi, x->ref3);
    if (args && args->leaf == LF_ARGLIST) {
        for (u32 i = 0; i < args->count && args->first + i < c->tpi->ref_count; ++i) {
            const u32 a = c->tpi->refs[args->first + i];
            if (a == 0 && i + 1 == args->count) { flags |= TF_VARARGS; break; }
            Param p = {};
            p.type = conv(c, a, false, depth + 1);
            vec_push(&ps, p);
        }
    }
    // Locals start with the parameters (`this` included): take their names when they line up.
    if (names && name_count >= ps.count)
        for (u32 i = 0; i < ps.count; ++i)
            if (names[i] && names[i][0]) ps.data[i].name = types_intern(c->t, names[i], (u32)strlen(names[i]));
    const u32 ret = conv(c, x->ref, false, depth + 1);
    const u32 f = types_func(c->t, ret ? ret : T_VOID, ps.data, ps.count, cc_of(x->attr, c->x64), flags);
    vec_free(&ps);
    return f;
}

static void add_method_decl(PdbConv* c, const char* cls, const char* name, u32 mtype, u32 depth) {
    if (depth > 200 || !cls || !name || !name[0]) return;
    const PdbType* mt = pdb_type(c->tpi, mtype);
    if (!mt || (mt->leaf != LF_PROCEDURE && mt->leaf != LF_MFUNCTION)) return;
    char full[512];
    snprintf(full, sizeof(full), "%s::%s", cls, name);
    if (types_find_decl(c->t, full)) return;
    const u32 f = conv(c, mtype, false, depth + 1);
    if (type_get(c->t, f)->kind == TK_FUNC) types_add_decl(c->t, full, f, DECL_FUNC, 0);
}

static void fill_record(PdbConv* c, u32 ti, u32 depth) {
    const u32 idx = ti - c->tpi->begin;
    if (depth > 200 || c->filled[idx]) return;
    c->filled[idx] = 1;
    const PdbType* x = pdb_type(c->tpi, ti);
    const u32 id = c->map[idx];
    if (!x || !id || !x->ref) return;                   // no field list: stays a forward declaration
    if (x->leaf == LF_ENUM) {
        Vec<Const> cs = {};
        PdbMemberIter it;
        pdb_members_begin(&it, c->tpi, x->ref);
        while (const PdbMember* m = pdb_members_next(&it)) {
            if (m->leaf != LF_ENUMERATE) continue;
            Const k = {};
            k.value = m->value;
            k.name = types_intern(c->t, m->name, (u32)strlen(m->name));
            vec_push(&cs, k);
        }
        types_define_enum(c->t, id, cs.data, cs.count, x->ref2 && x->ref2 < 0x1000 ? simple(c, x->ref2) : T_INT);
        ++c->st->enums;
        vec_free(&cs);
        return;
    }
    Vec<Member> ms = {};
    PdbMemberIter it;
    pdb_members_begin(&it, c->tpi, x->ref);
    bool vbptr = false;
    while (const PdbMember* m = pdb_members_next(&it)) {
        Member mm = {};
        switch (m->leaf) {
        case LF_MEMBER: {
            const PdbType* bt = m->type >= 0x1000 ? pdb_type(c->tpi, m->type) : nullptr;
            mm.name = types_intern(c->t, m->name, (u32)strlen(m->name));
            mm.offset = (u32)m->value;
            if (bt && bt->leaf == LF_BITFIELD) {
                mm.type = conv(c, bt->ref, true, depth + 1);
                mm.flags = MF_BITFIELD;
                mm.bit_offset = (u8)(bt->attr & 0xFF);
                mm.bit_width = (u8)((bt->attr >> 8) & 0xFF);
            } else {
                mm.type = conv(c, m->type, true, depth + 1);
            }
            break;
        }
        case LF_BCLASS: {
            const u32 bt = conv(c, m->type, true, depth + 1);
            char n[300];
            snprintf(n, sizeof(n), "__base_%s", type_name(c->t, bt));
            for (char* p = n; *p; ++p)
                if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') || (*p >= '0' && *p <= '9'))) *p = '_';
            mm.name = types_intern(c->t, n, (u32)strlen(n));
            mm.type = bt;
            mm.offset = (u32)m->value;
            break;
        }
        case LF_VBCLASS:
            if (vbptr) continue;
            vbptr = true;
            mm.name = types_intern(c->t, "__vbptr", 7);
            mm.type = types_pointer(c->t, T_INT);
            mm.offset = (u32)m->value;
            break;
        case LF_VFUNCTAB:
            mm.name = types_intern(c->t, "__vfptr", 7);
            mm.type = conv(c, m->type, false, depth + 1);
            mm.offset = 0;
            break;
        case LF_ONEMETHOD:
            add_method_decl(c, x->name, m->name, m->type, depth + 1);
            continue;
        case LF_METHOD: {
            const PdbType* ml = pdb_type(c->tpi, m->type);
            if (ml && ml->leaf == LF_METHODLIST && ml->count && ml->first < c->tpi->member_count)
                add_method_decl(c, x->name, m->name, c->tpi->members[ml->first].type, depth + 1);
            continue;
        }
        default:
            continue;
        }
        if (!mm.type) mm.type = T_UCHAR;
        vec_push(&ms, mm);
    }
    tt_define_checked(c->t, id, ms.data, ms.count, (u32)x->size, c->st);
    vec_free(&ms);
}

static u32 conv(PdbConv* c, u32 ti, bool complete, u32 depth) {
    if (ti < 0x1000) return simple(c, ti);
    const PdbType* x = pdb_type(c->tpi, ti);
    if (!x || depth > 200) return T_VOID;
    const u32 idx = ti - c->tpi->begin;
    if (c->map[idx]) {
        if (complete && (x->leaf == LF_CLASS || x->leaf == LF_STRUCTURE || x->leaf == LF_INTERFACE || x->leaf == LF_UNION ||
                         x->leaf == LF_ENUM))
            fill_record(c, ti, depth);
        return c->map[idx];
    }
    u32 r = T_VOID;
    switch (x->leaf) {
    case LF_MODIFIER: {
        const u32 b = conv(c, x->ref, complete, depth + 1);
        const u8 q = (u8)(((x->props & 1) ? Q_CONST : 0) | ((x->props & 2) ? Q_VOLATILE : 0) | ((x->props & 4) ? Q_UNALIGNED : 0));
        r = types_qual(c->t, b, q);
        break;
    }
    case LF_POINTER: {
        const u32 mode = (x->attr >> 5) & 7;
        const u32 size = x->size ? (u32)x->size : (c->x64 ? 8 : 4);
        if (mode == 2 || mode == 3) {                   // pointer to member: an offset / a (fat) code pointer
            r = size == 4 ? T_UINT : size == 8 ? T_ULLONG : types_array(c->t, T_UCHAR, size);
            break;
        }
        const u32 b = conv(c, x->ref, false, depth + 1);
        u8 flags = 0;
        if (size == 4 && c->x64) flags = TF_PTR32;
        if (size == 8 && !c->x64) flags = TF_PTR64;
        r = types_pointer(c->t, b ? b : T_VOID, flags);
        const u8 q = (u8)(((x->attr >> 10) & 1 ? Q_CONST : 0) | ((x->attr >> 9) & 1 ? Q_VOLATILE : 0));
        if (q) r = types_qual(c->t, r, q);
        break;
    }
    case LF_PROCEDURE: case LF_MFUNCTION:
        c->map[idx] = T_VOID;                           // recursion guard (a function type taking itself)
        r = func_type(c, x, nullptr, 0, false, depth);
        break;
    case LF_ARRAY: {
        const u32 e = conv(c, x->ref, true, depth + 1);
        const u32 es = type_size(c->t, e);
        r = types_array(c->t, e, es ? (u32)(x->size / es) : 0, x->size == 0);
        break;
    }
    case LF_BITFIELD:
        r = conv(c, x->ref, complete, depth + 1);
        break;
    case LF_VTSHAPE: {
        const u32 fn = types_pointer(c->t, types_func(c->t, T_VOID, nullptr, 0, CC_DEFAULT, 0));
        r = types_array(c->t, fn, x->count);
        break;
    }
    case LF_CLASS: case LF_STRUCTURE: case LF_INTERFACE: case LF_UNION: case LF_ENUM: {
        const u32 def = pdb_type_resolve(c->pdb, ti);
        if (def != ti && pdb_type(c->tpi, def)) {
            r = conv(c, def, complete, depth + 1);
            break;
        }
        const u8 kind = x->leaf == LF_UNION ? TK_UNION : x->leaf == LF_ENUM ? TK_ENUM : TK_STRUCT;
        u32 id = 0;
        if (!anonymous_name(x->name)) {
            id = types_find_tag(c->t, x->name);
            if (id && type_get(c->t, id)->kind != kind) id = 0;
            if (id && !(type_get(c->t, id)->flags & TF_FORWARD)) c->filled[idx] = 1;     // same name already defined
            if (!id) id = types_tag(c->t, kind, x->name);
        } else {
            id = types_new_record(c->t, kind, 0);
        }
        c->map[idx] = id;
        if (complete || kind == TK_ENUM || anonymous_name(x->name)) fill_record(c, ti, depth);
        else vec_push(&c->queue, ti);
        return id;
    }
    default:
        r = T_VOID;
        break;
    }
    c->map[idx] = r;
    return r;
}

static void drain(PdbConv* c) {
    while (c->queue.count) fill_record(c, c->queue.data[--c->queue.count], 0);
}

// Function type id of a procedure (S_*PROC32: TPI type; S_*PROC32_ID: an IPI id naming it), with parameter names.
static u32 proc_type(PdbConv* c, const PdbProc& pr) {
    u32 ti = pr.type;
    if (pr.kind == S_GPROC32_ID || pr.kind == S_LPROC32_ID || pr.kind == S_LPROC32_DPC_ID) {
        const PdbType* id = pdb_type(&c->pdb->ipi, ti);
        if (!id || (id->leaf != LF_FUNC_ID && id->leaf != LF_MFUNC_ID)) return 0;
        ti = id->ref;
    }
    const PdbType* x = pdb_type(c->tpi, ti);
    if (!x || (x->leaf != LF_PROCEDURE && x->leaf != LF_MFUNCTION)) return 0;
    const char* names[64];
    u32 n = 0;
    for (u32 i = 0; i < pr.local_count && n < 64 && pr.first_local + i < c->pdb->local_count; ++i) {
        const PdbLocal& l = c->pdb->locals[pr.first_local + i];
        if (l.kind == PLOC_LOCAL && !(l.flags & LOCAL_PARAM)) break;
        names[n++] = l.name;
    }
    return func_type(c, x, names, n, (pr.flags & PROC_NEVER_RETURNS) != 0, 0);
}

bool types_from_pdb(TypeTable* t, const Pdb* pdb, DebugTypes* out) {
    *out = {};
    PdbConv c = {};
    c.t = t;
    c.pdb = pdb;
    c.tpi = &pdb->tpi;
    c.x64 = pdb->machine == 0x8664;
    c.st = &out->stats;
    const u32 n = c.tpi->end > c.tpi->begin ? c.tpi->end - c.tpi->begin : 0;
    c.map = (u32*)calloc(n ? n : 1, sizeof(u32));
    c.filled = (u8*)calloc(n ? n : 1, 1);
    if (!c.map || !c.filled) { free(c.map); free(c.filled); return false; }
    // Every defined record and enum, then typedefs, constants, procedures and globals.
    for (u32 ti = c.tpi->begin; ti < c.tpi->end; ++ti) {
        const PdbType* x = pdb_type(c.tpi, ti);
        if (!x || !(x->leaf == LF_CLASS || x->leaf == LF_STRUCTURE || x->leaf == LF_UNION || x->leaf == LF_INTERFACE ||
                    x->leaf == LF_ENUM))
            continue;
        if (x->props & PROP_FWDREF) continue;
        conv(&c, ti, true, 0);
        drain(&c);
    }
    for (u32 i = 0; i < pdb->udt_count; ++i) {
        const PdbUdt& u = pdb->udts[i];
        if (!u.name || !u.name[0] || types_find_typedef(t, u.name)) continue;
        const u32 ty = conv(&c, u.type, false, 0);
        drain(&c);
        if (!ty || !strcmp(type_name(t, ty), u.name)) continue;      // `typedef struct X X`: the tag already names it
        if (types_typedef(t, u.name, ty)) ++out->stats.typedefs;
    }
    for (u32 i = 0; i < pdb->const_count; ++i) {
        const PdbConst& k = pdb->consts[i];
        if (!k.name || !k.name[0]) continue;
        u64 size = pdb_type_size(pdb, k.type);
        if (size != 1 && size != 2 && size != 8) size = 4;
        const u32 r = types_resolve(t, k.type < 0x1000 ? simple(&c, k.type) : T_INT);
        const bool sgn = k.type < 0x1000 ? (type_get(t, r)->flags & TF_SIGNED) != 0 : true;
        if (types_add_const(t, k.name, k.value, (u8)size, sgn ? CF_SIGNED : 0)) ++out->stats.consts;
    }
    for (u32 i = 0; i < pdb->proc_count; ++i) {
        const PdbProc& pr = pdb->procs[i];
        if (pr.rva == RVA_NONE || !pr.name || !pr.name[0]) continue;
        // Assembly procedures (CV_CFL_MASM modules: CRT strlen, memcpy, ...) carry a placeholder `void ()` type, not a
        // prototype: leave them to the type libraries.
        if (pr.module < pdb->module_count && pdb->modules[pr.module].language == 0x03) continue;
        const u32 f = proc_type(&c, pr);
        drain(&c);
        if (!f) continue;
        vec_push(&out->funcs, DebugTyped{ pr.rva, f });
        types_add_decl(t, pr.name, f, DECL_FUNC, 0);
        ++out->stats.funcs;
    }
    for (u32 i = 0; i < pdb->data_count; ++i) {
        const PdbData& d = pdb->data[i];
        if ((d.kind != S_GDATA32 && d.kind != S_LDATA32) || d.rva == RVA_NONE || !d.name || !d.name[0]) continue;
        const u32 ty = conv(&c, d.type, true, 0);
        drain(&c);
        if (!ty || ty == T_VOID) continue;
        vec_push(&out->data, DebugTyped{ d.rva, ty });
        types_add_decl(t, d.name, ty, DECL_VAR, 0);
        ++out->stats.data;
    }
    tt_sort_typed(&out->funcs);
    tt_sort_typed(&out->data);
    vec_free(&c.queue);
    free(c.map);
    free(c.filled);
    return true;
}
