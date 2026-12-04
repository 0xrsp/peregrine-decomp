// ObjC runtime metadata (objc2 ABI, DESIGN.md §6.10): classes and categories from __objc_classlist /
// __objc_catlist, class_ro_t, method lists (pointer and relative forms), ivars, properties, selector / class
// references, __cfstring literals and objc_msgSend selector stubs. Method implementations become function
// symbols named "-[Class sel]" / "+[Class sel]" (analysis seeds); references get selRef_ / classRef_ names.
// Runs after fixups, so every pointer read here is already a plain address in Image.mem.
#include "fmt/macho_internal.h"
#include <stdio.h>
#include <stdlib.h>

static constexpr u32 MAX_LIST = 1u << 16;          // entries per method / ivar / property list
static constexpr u32 MAX_RECORDS = 1u << 20;       // methods + ivars + properties in total (hostile lists repeat)
static constexpr u32 NONE_U32 = 0xFFFFFFFFu;

namespace {
struct ObjcCtx {
    MachoLoader* L;
    Vec<ObjcClass> classes;
    Vec<ObjcMethod> methods;
    Vec<ObjcIvar> ivars;
    Vec<ObjcProp> props;
    Vec<ObjcRef> refs;
    u32* imp_by_slot;              // indices into L->imports sorted by slot
    u32 bad;
};
}  // namespace

static const char* fmt_name(ObjcCtx* c, const char* fmt, const char* a, const char* b = "") {
    char buf[1024];
    int n = snprintf(buf, sizeof(buf), fmt, a, b);
    if (n < 0) return nullptr;
    if (n >= (int)sizeof(buf)) n = (int)sizeof(buf) - 1;
    return arena_strdup(c->L->arena, buf, (u64)n);
}

static const char* str_va(const ObjcCtx* c, u64 va) {
    const Rva r = va ? va_rva(c->L, va) : RVA_NONE;        // 0: null (objects have base 0)
    return r == RVA_NONE ? nullptr : mem_cstr(c->L->img, r, 4096);
}

static u64 ptr_at(const ObjcCtx* c, Rva r) { return r == RVA_NONE ? 0 : mem_ptr(c->L, r); }
static Rva rva_at(const ObjcCtx* c, Rva r) {
    const u64 v = ptr_at(c, r);
    return v ? va_rva(c->L, v) : RVA_NONE;
}

// Import bound at `slot` (dyld bind / chained fixup), or null.
static const char* import_at(const ObjcCtx* c, Rva slot) {
    const Vec<Import>& im = c->L->imports;
    if (!c->imp_by_slot) return nullptr;
    u32 lo = 0, hi = im.count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (im.data[c->imp_by_slot[mid]].iat < slot) lo = mid + 1;
        else hi = mid;
    }
    return lo < im.count && im.data[c->imp_by_slot[lo]].iat == slot ? im.data[c->imp_by_slot[lo]].name : nullptr;
}

// "OBJC_CLASS_$_NSObject" -> "NSObject".
static const char* class_from_symbol(const char* s) {
    if (!s) return nullptr;
    static const char* const prefixes[] = { "OBJC_CLASS_$_", "_OBJC_CLASS_$_", "OBJC_METACLASS_$_", "_OBJC_METACLASS_$_" };
    for (u32 i = 0; i < ARRAY_COUNT(prefixes); ++i) {
        const size_t n = strlen(prefixes[i]);
        if (!strncmp(s, prefixes[i], n)) return s + n;
    }
    return s;
}

static u32 ro_name_off(const ObjcCtx* c) { return c->L->is64 ? 24 : 16; }

// class_ro_t of a class_t (the data pointer's low bits are flags).
static Rva class_ro(const ObjcCtx* c, Rva cls) {
    const u32 p = c->L->ptr;
    const u64 data = ptr_at(c, cls + 4 * p) & ~(u64)(c->L->is64 ? 7 : 3);
    return va_rva(c->L, data);
}

// Name of the class whose class_t pointer is stored at `slot` (local class or a bound import).
static const char* class_name_at_slot(const ObjcCtx* c, Rva slot) {
    const Rva cls = rva_at(c, slot);
    if (cls != RVA_NONE) {
        const Rva ro = class_ro(c, cls);
        if (ro != RVA_NONE) if (const char* n = str_va(c, ptr_at(c, ro + ro_name_off(c)))) return n;
    }
    return class_from_symbol(import_at(c, slot));
}

static u64 total_records(const ObjcCtx* c) {
    return (u64)c->methods.count + c->ivars.count + c->props.count;
}

static bool list_header(ObjcCtx* c, Rva list, u32 min_entsize, u32* entsize, u32* count, u32* flags) {
    if (list == RVA_NONE || !in_mem(c->L->img, list, 8)) return false;
    if (total_records(c) >= MAX_RECORDS) { ++c->bad; return false; }
    const u32 ef = rd32(c->L->img->mem + list);
    *flags = ef & 0xFFFF0003u;
    *entsize = ef & 0xFFFC;
    *count = rd32(c->L->img->mem + list + 4);
    if (*entsize < min_entsize || *count > MAX_LIST || !in_mem(c->L->img, list + 8, (u64)*entsize * *count)) {
        ++c->bad;
        return false;
    }
    return true;
}

static void method_list(ObjcCtx* c, Rva list, u32 cls, bool is_class) {
    MachoLoader* L = c->L;
    const u32 p = L->ptr;
    u32 entsize, count, flags;
    const bool relative = list != RVA_NONE && in_mem(L->img, list, 4) && (rd32(L->img->mem + list) & 0x80000000u);
    if (!list_header(c, list, relative ? 12 : 3 * p, &entsize, &count, &flags)) return;
    const char* cname = c->classes.data[cls].name;
    for (u32 k = 0; k < count; ++k) {
        if (total_records(c) >= MAX_RECORDS) { ++c->bad; break; }
        const Rva e = list + 8 + k * entsize;
        const u8* m = L->img->mem + e;
        const char* sel;
        const char* types;
        Rva imp;
        if (relative) {              // offsets from each field: name -> selector (direct or ref), types, imp
            const i32 no = (i32)rd32(m), to = (i32)rd32(m + 4), io = (i32)rd32(m + 8);
            const i64 n_target = (i64)e + no;
            const bool direct_sel = (flags & 0x40000000u) != 0;      // METHOD_LIST_IS_DIRECT_SELECTOR (macOS 12+)
            if (direct_sel)
                sel = n_target >= 0 ? str_va(c, L->img->base + (u64)n_target) : nullptr;
            else
                sel = n_target >= 0 && (u64)n_target < L->img->mem_size ? str_va(c, ptr_at(c, (Rva)n_target)) : nullptr;
            const i64 t_target = (i64)e + 4 + to;
            types = t_target >= 0 ? str_va(c, L->img->base + (u64)t_target) : nullptr;
            const i64 i_target = (i64)e + 8 + io;
            imp = io && i_target >= 0 && (u64)i_target < L->img->mem_size ? (Rva)i_target : RVA_NONE;
        } else {
            sel = str_va(c, L->is64 ? rd64(m) : rd32(m));
            types = str_va(c, L->is64 ? rd64(m + p) : rd32(m + p));
            imp = va_rva(L, L->is64 ? rd64(m + 2 * p) : rd32(m + 2 * p));
        }
        if (!sel) { ++c->bad; continue; }
        ObjcMethod* om = vec_push(&c->methods);
        if (!om) return;
        om->imp = imp;
        om->sel = sel;
        om->types = types;
        om->cls = cls;
        om->is_class = is_class;
        om->name = fmt_name(c, is_class ? "+[%s %s]" : "-[%s %s]", cname ? cname : "?", sel);
        if (imp != RVA_NONE) add_sym(L, imp, om->name, ISYM_FUNC, 0, false);
    }
    c->classes.data[cls].method_count = c->methods.count - c->classes.data[cls].first_method;
}

static void ivar_list(ObjcCtx* c, Rva list, u32 cls) {
    MachoLoader* L = c->L;
    const u32 p = L->ptr;
    u32 entsize, count, flags;
    if (list == RVA_NONE || !list_header(c, list, 3 * p + 8, &entsize, &count, &flags)) return;
    for (u32 k = 0; k < count; ++k) {
        if (total_records(c) >= MAX_RECORDS) { ++c->bad; break; }
        const Rva e = list + 8 + k * entsize;
        ObjcIvar* iv = vec_push(&c->ivars);
        if (!iv) return;
        const Rva off_var = rva_at(c, e);
        iv->offset = off_var != RVA_NONE && in_mem(L->img, off_var, 4) ? rd32(L->img->mem + off_var) : 0;
        iv->name = str_va(c, ptr_at(c, e + p));
        iv->type = str_va(c, ptr_at(c, e + 2 * p));
        iv->size = rd32(L->img->mem + e + 3 * p + 4);
        iv->cls = cls;
    }
}

static void prop_list(ObjcCtx* c, Rva list, u32 cls) {
    const u32 p = c->L->ptr;
    u32 entsize, count, flags;
    if (list == RVA_NONE || !list_header(c, list, 2 * p, &entsize, &count, &flags)) return;
    for (u32 k = 0; k < count; ++k) {
        if (total_records(c) >= MAX_RECORDS) { ++c->bad; break; }
        const Rva e = list + 8 + k * entsize;
        ObjcProp* pr = vec_push(&c->props);
        if (!pr) return;
        pr->name = str_va(c, ptr_at(c, e));
        pr->attrs = str_va(c, ptr_at(c, e + p));
        pr->cls = cls;
    }
}

static u32 new_class(ObjcCtx* c, const char* name, Rva rva, u8 flags) {
    if (c->classes.count >= MAX_RECORDS) { ++c->bad; return NONE_U32; }
    ObjcClass* k = vec_push(&c->classes);
    if (!k) return NONE_U32;
    k->name = name ? name : "?";
    k->rva = rva;
    k->flags = flags;
    k->first_method = c->methods.count;
    return c->classes.count - 1;
}

static void parse_class(ObjcCtx* c, Rva cls) {
    MachoLoader* L = c->L;
    const u32 p = L->ptr;
    const Rva ro = class_ro(c, cls);
    if (ro == RVA_NONE || !in_mem(L->img, ro, ro_name_off(c) + 6 * p)) { ++c->bad; return; }
    const u32 no = ro_name_off(c);
    const u32 ci = new_class(c, str_va(c, ptr_at(c, ro + no)), cls, 0);
    if (ci == NONE_U32) return;
    const Rva super = rva_at(c, cls + p);
    if (super != RVA_NONE) {
        const Rva sro = class_ro(c, super);
        if (sro != RVA_NONE) c->classes.data[ci].super_name = str_va(c, ptr_at(c, sro + no));
    } else {
        c->classes.data[ci].super_name = class_from_symbol(import_at(c, cls + p));
    }
    method_list(c, rva_at(c, ro + no + p), ci, false);
    const Rva meta = rva_at(c, cls);                    // isa: the metaclass holds the class methods
    if (meta != RVA_NONE) {
        const Rva mro = class_ro(c, meta);
        if (mro != RVA_NONE && in_mem(L->img, mro, no + 2 * p)) method_list(c, rva_at(c, mro + no + p), ci, true);
    }
    c->classes.data[ci].method_count = c->methods.count - c->classes.data[ci].first_method;
    c->classes.data[ci].first_ivar = c->ivars.count;
    ivar_list(c, rva_at(c, ro + no + 3 * p), ci);
    c->classes.data[ci].ivar_count = c->ivars.count - c->classes.data[ci].first_ivar;
    c->classes.data[ci].first_prop = c->props.count;
    prop_list(c, rva_at(c, ro + no + 5 * p), ci);
    c->classes.data[ci].prop_count = c->props.count - c->classes.data[ci].first_prop;
}

static void parse_category(ObjcCtx* c, Rva cat) {
    MachoLoader* L = c->L;
    const u32 p = L->ptr;
    if (!in_mem(L->img, cat, 6 * p)) { ++c->bad; return; }
    const char* cat_name = str_va(c, ptr_at(c, cat));
    const Rva cls = rva_at(c, cat + p);
    const char* cls_name = cls != RVA_NONE ? class_name_at_slot(c, cat + p) : class_from_symbol(import_at(c, cat + p));
    const u32 ci = new_class(c, fmt_name(c, "%s(%s)", cls_name ? cls_name : "?", cat_name ? cat_name : "?"), cat,
                             OBJC_CATEGORY | (cls == RVA_NONE ? OBJC_EXTERNAL : 0));
    if (ci == NONE_U32) return;
    method_list(c, rva_at(c, cat + 2 * p), ci, false);
    method_list(c, rva_at(c, cat + 3 * p), ci, true);
    c->classes.data[ci].method_count = c->methods.count - c->classes.data[ci].first_method;
    c->classes.data[ci].first_ivar = c->ivars.count;
    c->classes.data[ci].first_prop = c->props.count;
    prop_list(c, rva_at(c, cat + 5 * p), ci);
    c->classes.data[ci].prop_count = c->props.count - c->classes.data[ci].first_prop;
}

// Every pointer-sized slot of the sections named `sect`.
// ---- objc1: the fragile i386 runtime (__OBJC segment; 32-bit structures, class names as strings) ----

// objc_method_list { obsolete, count, { name, types, imp }[count] }
static void method_list1(ObjcCtx* c, Rva list, u32 cls, bool is_class) {
    MachoLoader* L = c->L;
    if (list == RVA_NONE || !in_mem(L->img, list, 8)) return;
    if (total_records(c) >= MAX_RECORDS) { ++c->bad; return; }
    const u32 count = rd32(L->img->mem + list + 4);
    if (count > MAX_LIST || !in_mem(L->img, list + 8, (u64)count * 12)) { ++c->bad; return; }
    const char* cname = c->classes.data[cls].name;
    for (u32 k = 0; k < count; ++k) {
        if (total_records(c) >= MAX_RECORDS) { ++c->bad; break; }
        const u8* e = L->img->mem + list + 8 + k * 12;
        const char* sel = str_va(c, rd32(e));
        if (!sel) { ++c->bad; continue; }
        ObjcMethod* om = vec_push(&c->methods);
        if (!om) return;
        om->sel = sel;
        om->types = str_va(c, rd32(e + 4));
        om->imp = va_rva(L, rd32(e + 8));                // objects: address 0 is the first function
        om->cls = cls;
        om->is_class = is_class;
        om->name = fmt_name(c, is_class ? "+[%s %s]" : "-[%s %s]", cname ? cname : "?", sel);
        if (om->imp != RVA_NONE) add_sym(L, om->imp, om->name, ISYM_FUNC, 0, false);
    }
}

// objc_ivar_list { count, { name, type, offset }[count] }
static void ivar_list1(ObjcCtx* c, Rva list, u32 cls) {
    MachoLoader* L = c->L;
    if (list == RVA_NONE || !in_mem(L->img, list, 4)) return;
    if (total_records(c) >= MAX_RECORDS) { ++c->bad; return; }
    const u32 count = rd32(L->img->mem + list);
    if (count > MAX_LIST || !in_mem(L->img, list + 4, (u64)count * 12)) { ++c->bad; return; }
    for (u32 k = 0; k < count; ++k) {
        if (total_records(c) >= MAX_RECORDS) { ++c->bad; break; }
        const u8* e = L->img->mem + list + 4 + k * 12;
        ObjcIvar* iv = vec_push(&c->ivars);
        if (!iv) return;
        iv->name = str_va(c, rd32(e));
        iv->type = str_va(c, rd32(e + 4));
        iv->offset = rd32(e + 8);
        iv->cls = cls;
    }
}

// objc_class { isa, super_class (name), name, version, info, instance_size, ivars, methods, cache, protocols };
// isa of a class is its metaclass (class methods).
static void parse_class1(ObjcCtx* c, Rva cls) {
    if (!in_mem(c->L->img, cls, 40)) { ++c->bad; return; }
    const u32 ci = new_class(c, str_va(c, ptr_at(c, cls + 8)), cls, 0);
    if (ci == NONE_U32) return;
    c->classes.data[ci].super_name = str_va(c, ptr_at(c, cls + 4));
    method_list1(c, rva_at(c, cls + 28), ci, false);
    const Rva meta = rva_at(c, cls);
    if (meta != RVA_NONE && in_mem(c->L->img, meta, 40)) method_list1(c, rva_at(c, meta + 28), ci, true);
    c->classes.data[ci].method_count = c->methods.count - c->classes.data[ci].first_method;
    c->classes.data[ci].first_ivar = c->ivars.count;
    ivar_list1(c, rva_at(c, cls + 24), ci);
    c->classes.data[ci].ivar_count = c->ivars.count - c->classes.data[ci].first_ivar;
    c->classes.data[ci].first_prop = c->props.count;
}

// objc_category { category_name, class_name, instance_methods, class_methods, protocols }
static void parse_category1(ObjcCtx* c, Rva cat) {
    if (!in_mem(c->L->img, cat, 20)) { ++c->bad; return; }
    const char* name = str_va(c, ptr_at(c, cat));
    const char* cls = str_va(c, ptr_at(c, cat + 4));
    const u32 ci = new_class(c, fmt_name(c, "%s(%s)", cls ? cls : "?", name ? name : "?"), cat, OBJC_CATEGORY);
    if (ci == NONE_U32) return;
    method_list1(c, rva_at(c, cat + 8), ci, false);
    method_list1(c, rva_at(c, cat + 12), ci, true);
    c->classes.data[ci].method_count = c->methods.count - c->classes.data[ci].first_method;
    c->classes.data[ci].first_ivar = c->ivars.count;
    c->classes.data[ci].first_prop = c->props.count;
}

// __module_info: { version, size, name, symtab }[]; objc_symtab { sel_ref_cnt, refs, cls_def_cnt (u16),
// cat_def_cnt (u16), defs[cls_def_cnt + cat_def_cnt] }.
static void objc1(ObjcCtx* c) {
    MachoLoader* L = c->L;
    const MachoInfo* mi = L->mi;
    u64 seen = 0;
    for (u32 i = 0; i < mi->sect_count && c->classes.count < MAX_RECORDS && seen < MAX_RECORDS; ++i) {
        const MachoSection* s = &mi->sects[i];
        if (s->rva == RVA_NONE || strcmp(s->sectname, "__module_info") || strcmp(s->segname, "__OBJC")) continue;
        for (u64 k = 0; k + 16 <= s->size && c->classes.count < MAX_RECORDS && seen < MAX_RECORDS; k += 16) {
            const Rva st = rva_at(c, s->rva + (Rva)k + 12);
            if (st == RVA_NONE || !in_mem(L->img, st, 12)) continue;
            const u32 ncls = rd16(L->img->mem + st + 8), ncat = rd16(L->img->mem + st + 10);
            if (!in_mem(L->img, st + 12, (u64)(ncls + ncat) * 4)) { ++c->bad; continue; }
            for (u32 d = 0; d < ncls + ncat && c->classes.count < MAX_RECORDS && seen < MAX_RECORDS; ++d, ++seen) {
                const Rva def = rva_at(c, st + 12 + d * 4);
                if (def == RVA_NONE) { ++c->bad; continue; }
                if (d < ncls) parse_class1(c, def);
                else parse_category1(c, def);
            }
        }
    }
}

template <class F> static void each_slot(ObjcCtx* c, const char* sect, F fn) {
    const MachoInfo* mi = c->L->mi;
    const u32 p = c->L->ptr;
    u32 visited = 0;
    for (u32 i = 0; i < mi->sect_count && visited < MAX_RECORDS; ++i) {
        const MachoSection* s = &mi->sects[i];
        if (s->rva == RVA_NONE || strcmp(s->sectname, sect) || !in_mem(c->L->img, s->rva, s->size)) continue;
        for (u64 k = 0; k + p <= s->size && visited < MAX_RECORDS; k += p, ++visited) fn(s->rva + (Rva)k);
    }
}

static void add_ref(ObjcCtx* c, Rva slot, const char* name, u8 kind, const char* prefix) {
    if (!name) return;
    if (c->refs.count >= MAX_RECORDS) { ++c->bad; return; }
    vec_push(&c->refs, ObjcRef{ slot, name, kind });
    add_sym(c->L, slot, fmt_name(c, "%s%s", prefix, name), ISYM_DATA, 0, false);
}

// "cfstr_" + the literal's letters and digits (IDA style), max 40 characters.
static void cfstrings(ObjcCtx* c) {
    MachoLoader* L = c->L;
    const u32 p = L->ptr;
    const u32 esz = 4 * p;                             // isa, flags (padded), data, length
    for (u32 i = 0; i < L->mi->sect_count; ++i) {
        const MachoSection* s = &L->mi->sects[i];
        if (s->rva == RVA_NONE || strcmp(s->sectname, "__cfstring") || !in_mem(L->img, s->rva, s->size)) continue;
        for (u64 k = 0; k + esz <= s->size; k += esz) {
            const Rva e = s->rva + (Rva)k;
            const u64 flg = ptr_at(c, e + p);
            const u64 data_va = ptr_at(c, e + 2 * p);
            const u64 slen = ptr_at(c, e + 3 * p);
            char buf[48] = "cfstr_";
            u32 n = 6;
            bool up = true;
            if (flg & 0x0010) {                         // UTF-16 CFString
                const Rva dr = va_rva(L, data_va);
                if (dr == RVA_NONE) continue;
                const u64 max_u = (L->img->mem_size - dr) / 2;
                const u64 cnt = slen < max_u ? slen : max_u;
                for (u64 j = 0; j < cnt && n < 46; ++j) {
                    const u16 w = rd16(L->img->mem + dr + j * 2);
                    if (!w) break;
                    const bool alnum = (w >= '0' && w <= '9') || (w >= 'a' && w <= 'z') || (w >= 'A' && w <= 'Z');
                    if (!alnum) { up = true; continue; }
                    buf[n++] = up && w >= 'a' && w <= 'z' ? (char)(w - 32) : (char)w;
                    up = false;
                }
            } else {
                const char* text = str_va(c, data_va);
                if (!text) continue;
                for (const char* t = text; *t && n < 46; ++t) {
                    const char ch = *t;
                    const bool alnum = (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z');
                    if (!alnum) { up = true; continue; }
                    buf[n++] = up && ch >= 'a' && ch <= 'z' ? (char)(ch - 32) : ch;
                    up = false;
                }
            }
            buf[n] = 0;
            add_sym(L, e, arena_strdup(L->arena, buf, n), ISYM_DATA, 0, false);
        }
    }
}

static u64 decode_arm64_adrp(u64 pc, u32 insn) {
    const u32 imm21 = ((insn >> 29) & 3u) | (((insn >> 5) & 0x7FFFFu) << 2);
    const i64 sext = (i64)((i32)(imm21 << 11) >> 11);
    return (pc & ~0xFFFull) + (u64)(sext << 12);
}

// lld's / ld64's objc_msgSend selector stubs (__objc_stubs):
// x86-64: mov rsi, [rip + selref]; jmp [rip + objc_msgSend GOT]
// arm64:  adrp x1, selref@PAGE; ldr x1, [x1, selref@PAGEOFF] (or add x1, x1, #off); adrp/ldr/br x16 (or b _objc_msgSend)
static void selector_stubs(ObjcCtx* c, const ObjcRef* refs, u32 nrefs, MachoInfo* mi) {
    MachoLoader* L = c->L;
    if (!L->is64) return;
    auto find_selref = [&](Rva selref) -> const char* {
        if (selref == RVA_NONE) return nullptr;
        u32 lo = 0, hi = nrefs;
        while (lo < hi) { const u32 mid = (lo + hi) / 2; if (refs[mid].slot < selref) lo = mid + 1; else hi = mid; }
        if (lo < nrefs && refs[lo].slot == selref && refs[lo].kind == OBJC_SELREF) return refs[lo].name;
        return nullptr;
    };
    for (u32 i = 0; i < mi->sect_count; ++i) {
        const MachoSection* s = &mi->sects[i];
        if (s->rva == RVA_NONE || strcmp(s->sectname, "__objc_stubs") || !in_mem(L->img, s->rva, s->size)) continue;
        const u8* b = L->img->mem + s->rva;
        if (L->img->arch == ARCH_ARM64) {
            for (u64 k = 0; k + 12 <= s->size; k += 4) {
                const u32 w0 = rd32(b + k), w1 = rd32(b + k + 4), w2 = rd32(b + k + 8);
                if ((w0 & 0x9F00001Fu) != 0x90000001u) continue;        // ADRP X1, page
                const bool tail_ok = (w2 & 0x9F00001Fu) == 0x90000010u || (w2 & 0x9F00001Fu) == 0x90000011u ||
                                     (w2 & 0xFC000000u) == 0x14000000u; // ADRP X16/X17 or B _objc_msgSend
                if (!tail_ok) continue;
                const Rva at = s->rva + (Rva)k;
                const u64 page = decode_arm64_adrp(L->img->base + at, w0);
                const char* sel = nullptr;
                if ((w1 & 0xFFC003FFu) == 0xF9400021u) {                // LDR X1, [X1, #uimm12*8]
                    const u64 off = ((u64)(w1 >> 10) & 0xFFFu) << 3;
                    const Rva selref = va_rva(L, page + off);
                    sel = find_selref(selref);
                    if (!sel && selref != RVA_NONE) sel = str_va(c, ptr_at(c, selref));
                } else if ((w1 & 0xFF8003FFu) == 0x91000021u) {         // ADD X1, X1, #imm12
                    const u64 off = ((u64)(w1 >> 10) & 0xFFFu) << (((w1 >> 22) & 1u) ? 12 : 0);
                    sel = str_va(c, page + off);
                }
                if (sel) {
                    add_sym(L, at, fmt_name(c, "objc_msgSend$%s", sel), ISYM_FUNC, 0, false);
                    k += 8;     // loop adds 4
                }
            }
            continue;
        }
        for (u64 k = 0; k + 13 <= s->size; k += 4) {
            if (b[k] != 0x48 || b[k + 1] != 0x8B || b[k + 2] != 0x35 || b[k + 7] != 0xFF || b[k + 8] != 0x25) continue;
            const Rva at = s->rva + (Rva)k;
            const Rva selref = at + 7 + (Rva)(i32)rd32(b + k + 3);
            if (const char* sel = find_selref(selref))
                add_sym(L, at, fmt_name(c, "objc_msgSend$%s", sel), ISYM_FUNC, 0, false);
        }
    }
}

static int cmp_ref(const void* a, const void* b) {
    const Rva x = ((const ObjcRef*)a)->slot, y = ((const ObjcRef*)b)->slot;
    return x < y ? -1 : x > y;
}

static thread_local const Vec<Import>* t_sort_imports;      // qsort has no context argument
static int cmp_imp_index(const void* a, const void* b) {
    const Rva x = t_sort_imports->data[*(const u32*)a].iat, y = t_sort_imports->data[*(const u32*)b].iat;
    return x < y ? -1 : x > y;
}

static int cmp_rva(const void* a, const void* b) {
    const Rva x = *(const Rva*)a, y = *(const Rva*)b;
    return x < y ? -1 : x > y;
}

template <class T> static void out_table(Arena* a, const Vec<T>& v, T** dst, u32* n) {
    *n = 0;
    if (!v.count) return;
    *dst = arena_push_array<T>(a, v.count);
    if (*dst) { memcpy(*dst, v.data, (size_t)v.count * sizeof(T)); *n = v.count; }
}

static bool is_msgsend(const char* n) { return n && !strncmp(n, "objc_msgSend", 12) && n[12] != '$'; }

void macho_objc(MachoLoader* L) {
    MachoInfo* mi = L->mi;
    ObjcCtx c = {};
    c.L = L;
    if (L->imports.count) {
        c.imp_by_slot = (u32*)malloc((size_t)L->imports.count * sizeof(u32));
        if (c.imp_by_slot) {
            for (u32 i = 0; i < L->imports.count; ++i) c.imp_by_slot[i] = i;
            t_sort_imports = &L->imports;
            qsort(c.imp_by_slot, L->imports.count, sizeof(u32), cmp_imp_index);
        }
    }
    each_slot(&c, "__objc_classlist", [&](Rva slot) {
        const Rva cls = rva_at(&c, slot);
        if (cls != RVA_NONE) parse_class(&c, cls); else ++c.bad;
    });
    each_slot(&c, "__objc_catlist", [&](Rva slot) {
        const Rva cat = rva_at(&c, slot);
        if (cat != RVA_NONE) parse_category(&c, cat); else ++c.bad;
    });
    each_slot(&c, "__objc_catlist2", [&](Rva slot) {
        const Rva cat = rva_at(&c, slot);
        if (cat != RVA_NONE) parse_category(&c, cat); else ++c.bad;
    });
    if (!L->is64) {                                 // objc1: modules, selector and class-name references
        objc1(&c);
        each_slot(&c, "__message_refs", [&](Rva slot) { add_ref(&c, slot, str_va(&c, ptr_at(&c, slot)), OBJC_SELREF, "selRef_"); });
        each_slot(&c, "__cls_refs", [&](Rva slot) { add_ref(&c, slot, str_va(&c, ptr_at(&c, slot)), OBJC_CLASSREF, "classRef_"); });
    }
    each_slot(&c, "__objc_selrefs", [&](Rva slot) { add_ref(&c, slot, str_va(&c, ptr_at(&c, slot)), OBJC_SELREF, "selRef_"); });
    each_slot(&c, "__objc_classrefs", [&](Rva slot) { add_ref(&c, slot, class_name_at_slot(&c, slot), OBJC_CLASSREF, "classRef_"); });
    each_slot(&c, "__objc_superrefs", [&](Rva slot) { add_ref(&c, slot, class_name_at_slot(&c, slot), OBJC_SUPERREF, "superRef_"); });
    cfstrings(&c);
    if (c.refs.count > 1) qsort(c.refs.data, c.refs.count, sizeof(ObjcRef), cmp_ref);
    selector_stubs(&c, c.refs.data, c.refs.count, mi);

    // objc_msgSend call targets: import slots and stubs named objc_msgSend*.
    Vec<Rva> sends = {};
    for (u32 i = 0; i < L->imports.count; ++i)
        if (is_msgsend(L->imports.data[i].name)) vec_push(&sends, L->imports.data[i].iat);
    for (u32 i = 0; i < L->syms.count; ++i)
        if (L->syms.data[i].s.kind == ISYM_FUNC && is_msgsend(L->syms.data[i].s.name)) vec_push(&sends, L->syms.data[i].s.rva);
    if (sends.count > 1) qsort(sends.data, sends.count, sizeof(Rva), cmp_rva);
    vec_unique(&sends);

    Arena* a = L->arena;
    out_table(a, c.classes, &mi->objc_classes, &mi->objc_class_count);
    out_table(a, c.methods, &mi->objc_methods, &mi->objc_method_count);
    out_table(a, c.ivars, &mi->objc_ivars, &mi->objc_ivar_count);
    out_table(a, c.props, &mi->objc_props, &mi->objc_prop_count);
    out_table(a, c.refs, &mi->objc_refs, &mi->objc_ref_count);
    out_table(a, sends, &mi->objc_msgsend, &mi->objc_msgsend_count);
    if (c.bad) mwarn(L->img, "%u bad ObjC metadata records", c.bad);
    vec_free(&c.classes);
    vec_free(&c.methods);
    vec_free(&c.ivars);
    vec_free(&c.props);
    vec_free(&c.refs);
    vec_free(&sends);
    free(c.imp_by_slot);
}
