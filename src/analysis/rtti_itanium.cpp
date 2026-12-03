// Itanium C++ ABI RTTI (ELF / Mach-O / objects), into the same classes / bases / vtables tables as the MSVC pass:
//   typeinfo object  [vptr -> __cxxabiv1::__{,si_,vmi_}class_type_info vtable + 2 words][name -> "8FxCircle"]
//                    si: [base typeinfo]   vmi: [u32 flags][u32 count]{[base typeinfo][long offset_flags]}*
//   vtable group     [vbase / vcall offsets][offset-to-top][typeinfo][slots...] (+ secondary groups, offset < 0)
// Typeinfo objects are found from their name pointer (relocation sites, or every aligned data word in images without
// relocations); their kind comes from the vptr's symbol (an import / extern slot of the cxxabi vtables, or the
// defined _ZTVN10__cxxabiv1 symbols), else from the layout (stripped static binaries: several typeinfos sharing one
// vptr). Vtables are the words pointing at a known typeinfo after a small non-positive offset-to-top and before code
// pointers. Bases that live in another library (an import "_ZTISt9exception") become external classes whose
// type_desc is the import slot. Names: RttiClass.name "_ZTI<type>", display "FxCircle"; Vtable.display
// "FxCircle::vtable" (secondary: "FxBoth::vtable{for FxMixin}").
#include "analysis/internal.h"
#include "core/sort.h"
#include "demangle/demangle.h"
#include <stdio.h>
#include <stdlib.h>

namespace {

constexpr u32 MAX_TYPE_NAME = 1024;
constexpr u32 MAX_VMI_BASES = 64;
constexpr u32 MAX_VSLOTS = 4096;

enum TiKind : u8 { TIK_CLASS, TIK_SI, TIK_VMI, TIK_UNKNOWN };

struct TypeInfoCand {
    Rva ti;                         // typeinfo object (or the import slot of an external one)
    Rva vptr;                       // word 0 target (RVA_NONE: import / unknown)
    Rva name;                       // type name string, RVA_NONE for external classes
    const char* ext_name;           // external: "_ZTI..." from the import
    u8 kind;                        // TiKind
};

struct ItaniumRtti {
    Builder* b;
    const Image* img;
    u32 ptr;
    Vec<TypeInfoCand> cands;        // sorted by ti once collected
};

bool read_word(const Image* img, Rva site, u64* out) {
    *out = 0;
    if (site == RVA_NONE || site >= img->mem_size || img->mem_size - site < (img->arch == ARCH_X64 ? 8u : 4u)) return false;
    return image_read_ptr(img, site, out);
}

Rva word_rva(const Image* img, Rva site) {
    u64 v;
    return read_word(img, site, &v) && v ? image_rva(img, v) : RVA_NONE;
}

bool in_data(const Image* img, Rva rva, u32 size) {
    const Segment* s = rva == RVA_NONE ? nullptr : image_segment_at(img, rva);
    return s && !(s->flags & (SEG_EXEC | SEG_CODE)) && (u64)rva + size <= (u64)s->rva + s->vsize && (u64)rva + size <= img->mem_size;
}

// Name of the import (or extern slot) at `rva`, null if it isn't one.
const char* import_at(const Program* p, Rva rva) {
    const Symbol* s = rva == RVA_NONE ? nullptr : program_symbol_at(p, rva);
    for (const Symbol* e = p->syms + p->sym_count; s && s < e && s->rva == rva; ++s)     // exports sort first
        if (s->kind == SYM_IMPORT) return s->name;
    return nullptr;
}

// Any program symbol name at `rva` (imports, file symbols), or null.
const char* symbol_at(const Program* p, Rva rva) {
    const Symbol* s = rva == RVA_NONE ? nullptr : program_symbol_at(p, rva);
    return s ? s->name : nullptr;
}

// Itanium <type> mangling of a class type name stored in a typeinfo name string.
bool type_name_ok(const Image* img, Rva rva) {
    if (rva == RVA_NONE || !in_data(img, rva, 2)) return false;
    const char* s = (const char*)img->mem + rva;
    const char c = s[0];
    if (!((c >= '1' && c <= '9') || c == 'N' || c == 'S' || c == 'Z')) return false;
    const u64 avail = img->mem_size - rva;
    for (u32 i = 0; i < MAX_TYPE_NAME && i < avail; ++i) {
        if (!s[i]) return i >= 2;
        if (s[i] < 0x20 || s[i] > 0x7E) return false;
    }
    return false;
}

u8 kind_from_symbol(const char* name) {
    if (!name) return TIK_UNKNOWN;
    if (strstr(name, "17__class_type_info")) return TIK_CLASS;
    if (strstr(name, "20__si_class_type_info")) return TIK_SI;
    if (strstr(name, "21__vmi_class_type_info")) return TIK_VMI;
    return TIK_UNKNOWN;
}

u32 cand_index(const ItaniumRtti* c, Rva ti) {
    u32 lo = 0, hi = c->cands.count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (c->cands.data[mid].ti < ti) lo = mid + 1;
        else hi = mid;
    }
    return lo < c->cands.count && c->cands.data[lo].ti == ti ? lo : NONE;
}

void sort_cands(ItaniumRtti* c) {
    Vec<TypeInfoCand>* v = &c->cands;
    if (v->count > 1) {
        TypeInfoCand* tmp = (TypeInfoCand*)malloc((size_t)v->count * sizeof(TypeInfoCand));
        if (tmp) radix_sort(v->data, tmp, v->count, [](const TypeInfoCand& x) { return x.ti; });
        free(tmp);
    }
    u32 n = 0;
    for (u32 i = 0; i < v->count; ++i)
        if (!n || v->data[n - 1].ti != v->data[i].ti) v->data[n++] = v->data[i];
    v->count = n;
}

// Typeinfo candidate whose name pointer is the word at `name_site`.
void try_typeinfo(ItaniumRtti* c, Rva name_site) {
    const Image* img = c->img;
    if (name_site < c->ptr || name_site % c->ptr) return;
    const Rva ti = name_site - c->ptr;
    const Rva name = word_rva(img, name_site);
    if (!in_data(img, ti, 2 * c->ptr) || !type_name_ok(img, name)) return;
    TypeInfoCand t = { ti, RVA_NONE, name, nullptr, TIK_UNKNOWN };
    if (const char* imp = import_at(c->b->prog, ti)) {
        t.kind = kind_from_symbol(imp);                 // vptr relocated against an undefined cxxabi vtable
        if (t.kind == TIK_UNKNOWN) return;
    } else {
        t.vptr = word_rva(img, ti);
        if (t.vptr == RVA_NONE || t.vptr < 2 * c->ptr) return;
        t.kind = kind_from_symbol(symbol_at(c->b->prog, t.vptr - 2 * c->ptr));
        if (t.kind == TIK_UNKNOWN && !in_data(img, t.vptr, c->ptr) && !import_at(c->b->prog, t.vptr - 2 * c->ptr)) return;
    }
    vec_push(&c->cands, t);
}

// Calls fn(site) for every word that can hold a pointer: relocation sites, or all aligned data words.
template <class Fn> void for_pointer_sites(const ItaniumRtti* c, Fn fn) {
    const Image* img = c->img;
    if (img->reloc_count) {
        for (u32 i = 0; i < img->reloc_count; ++i) fn(img->relocs[i]);
        return;
    }
    for (u32 si = 0; si < img->seg_count; ++si) {
        const Segment& s = img->segs[si];
        if (s.flags & (SEG_EXEC | SEG_CODE)) continue;
        if (s.file_size == 0 && (s.flags & SEG_UDATA)) continue;
        const u64 first = ((u64)s.rva + c->ptr - 1) / c->ptr * c->ptr;
        for (u64 at = first; at + c->ptr <= (u64)s.rva + s.vsize && at + c->ptr <= img->mem_size; at += c->ptr) fn((Rva)at);
    }
}

// Kinds of typeinfos without a known vptr symbol (stripped static binaries): the layout decides; a vptr shared by
// fewer than two typeinfos only counts with a verified si / vmi base.
void classify_unknown(ItaniumRtti* c) {
    const Image* img = c->img;
    Vec<TypeInfoCand>* v = &c->cands;
    u32 n = 0;
    for (u32 i = 0; i < v->count; ++i) {
        TypeInfoCand t = v->data[i];
        if (t.kind == TIK_UNKNOWN) {
            u32 shared = 0;
            for (u32 k = 0; k < v->count && shared < 2; ++k) shared += v->data[k].vptr == t.vptr;
            const Rva base = word_rva(img, t.ti + 2 * c->ptr);
            u32 flags = 0, count = 0;
            if ((u64)t.ti + 2 * c->ptr + 8 <= img->mem_size) {
                memcpy(&flags, img->mem + t.ti + 2 * c->ptr, 4);
                memcpy(&count, img->mem + t.ti + 2 * c->ptr + 4, 4);
            }
            if (base != RVA_NONE && cand_index(c, base) != NONE) t.kind = TIK_SI;
            else if (flags <= 3 && count >= 1 && count <= MAX_VMI_BASES && cand_index(c, word_rva(img, t.ti + 2 * c->ptr + 8)) != NONE)
                t.kind = TIK_VMI;
            else if (shared >= 2) t.kind = TIK_CLASS;
            else continue;
        }
        v->data[n++] = t;
    }
    v->count = n;
}

// External bases (another library's typeinfo through an import slot) become classes of their own.
void add_external_bases(ItaniumRtti* c) {
    const Image* img = c->img;
    const u32 n = c->cands.count;
    auto ext = [&](Rva site) {
        if (word_rva(img, site) != RVA_NONE) return;
        const char* imp = import_at(c->b->prog, site);
        if (imp && !strncmp(imp, "_ZTI", 4)) vec_push(&c->cands, TypeInfoCand{ site, RVA_NONE, RVA_NONE, imp, TIK_CLASS });
    };
    for (u32 i = 0; i < n; ++i) {
        const TypeInfoCand t = c->cands.data[i];
        if ((u64)t.ti + 2 * c->ptr > img->mem_size) continue;
        const Rva p = t.ti + 2 * c->ptr;
        if (t.kind == TIK_SI) ext(p);
        if (t.kind != TIK_VMI) continue;
        u32 count = 0;
        if ((u64)p + 8 <= img->mem_size) memcpy(&count, img->mem + p + 4, 4);
        for (u32 k = 0; k < count && k < MAX_VMI_BASES; ++k) {
            const u64 e64 = (u64)p + 8 + (u64)k * 2 * c->ptr;
            if (e64 >= img->mem_size) break;
            ext((Rva)e64);
        }
    }
    sort_cands(c);
}

const char* keep(Builder* b, const char* s) { return arena_strdup(&b->a->arena, s, strlen(s)); }

// "typeinfo for FxCircle" -> "FxCircle".
const char* class_display(Builder* b, const char* zti) {
    char out[MAX_TYPE_NAME + 64];
    if (!demangle(zti, out, sizeof(out), DEM_NAME_ONLY) || !out[0]) return keep(b, zti);
    const char* s = out;
    if (!strncmp(s, "typeinfo for ", 13)) s += 13;
    return keep(b, s);
}

void label(Builder* b, Rva rva, const char* fmt, const char* a) {
    char tmp[MAX_TYPE_NAME + 64];
    const int len = snprintf(tmp, sizeof(tmp), fmt, a);
    if (len > 0 && len < (int)sizeof(tmp)) vec_push(&b->d.labels, MetaLabel{ rva, keep(b, tmp) });
}

void build_classes(ItaniumRtti* c) {
    Builder* b = c->b;
    DepthState* d = &b->d;
    const Image* img = c->img;
    for (u32 i = 0; i < c->cands.count; ++i) {
        const TypeInfoCand& t = c->cands.data[i];
        RttiClass k = {};
        k.type_desc = t.ti;
        k.hierarchy = RVA_NONE;
        if (t.ext_name) {
            k.name = t.ext_name;
        } else {
            char tmp[MAX_TYPE_NAME + 8];
            snprintf(tmp, sizeof(tmp), "_ZTI%s", (const char*)img->mem + t.name);
            k.name = keep(b, tmp);
        }
        k.display = class_display(b, k.name);
        vec_push(&d->classes, k);
        if (t.ext_name) continue;
        label(b, t.ti, "typeinfo for %s", k.display);
        label(b, t.name, "typeinfo name for %s", k.display);
    }
    // Bases: the class itself first (contained = number of direct bases, like MSVC's BaseClassArray), then its
    // direct bases with their offsets (pdisp -1 = non-virtual; virtual bases: pdisp = the vbase-offset slot).
    for (u32 i = 0; i < c->cands.count; ++i) {
        const TypeInfoCand& t = c->cands.data[i];
        RttiClass* k = &d->classes.data[i];
        if (t.kind != TIK_SI && t.kind != TIK_VMI) continue;
        if ((u64)t.ti + 2 * c->ptr > img->mem_size) continue;
        const Rva p = t.ti + 2 * c->ptr;
        if (t.kind == TIK_VMI && (u64)p + 8 > img->mem_size) continue;
        k->hierarchy = t.ti;
        k->first_base = d->bases.count;
        vec_push(&d->bases, RttiBase{ i, 0, 0, -1, 0, 0 });
        if (t.kind == TIK_SI) {
            const u32 bc = cand_index(c, word_rva(img, p) != RVA_NONE ? word_rva(img, p) : p);
            if (bc != NONE) vec_push(&d->bases, RttiBase{ bc, 0, 0, -1, 0, 2 });
        } else {
            u32 flags = 0, count = 0;
            memcpy(&flags, img->mem + p, 4);
            memcpy(&count, img->mem + p + 4, 4);
            k->attributes = flags;
            for (u32 n = 0; n < count && n < MAX_VMI_BASES; ++n) {
                const u64 e64 = (u64)p + 8 + (u64)n * 2 * c->ptr;
                if (e64 + 2 * c->ptr > img->mem_size) break;
                const Rva e = (Rva)e64;
                const Rva target = word_rva(img, e);
                const u32 bc = cand_index(c, target != RVA_NONE ? target : e);
                u64 of = 0;
                if (bc == NONE || !read_word(img, e + c->ptr, &of)) break;
                const i64 off = c->ptr == 8 ? (i64)of >> 8 : (i64)(i32)(u32)of >> 8;
                const bool virt = (of & 1) != 0;
                vec_push(&d->bases, RttiBase{ bc, 0, virt ? 0 : (i32)off, virt ? (i32)off : -1, 0, (u32)(of & 0xFF) });
            }
        }
        d->bases.data[k->first_base].contained = d->bases.count - k->first_base - 1;
        k->base_count = d->bases.count - k->first_base;
    }
}

bool slot_target(const ItaniumRtti* c, Rva site, Rva* target) {
    *target = RVA_NONE;
    const Image* img = c->img;
    const Rva t = word_rva(img, site);
    if (t != RVA_NONE) {
        if (!image_is_exec(img, t)) return false;
        *target = t;
        return true;
    }
    const char* imp = import_at(c->b->prog, site);      // pure / deleted virtual through an import
    return imp && (!strcmp(imp, "__cxa_pure_virtual") || !strcmp(imp, "__cxa_deleted_virtual"));
}

void try_vtable(ItaniumRtti* c, Rva ti_site) {
    Builder* b = c->b;
    DepthState* d = &b->d;
    const Image* img = c->img;
    if (ti_site < c->ptr || ti_site % c->ptr || !in_data(img, ti_site - c->ptr, 2 * c->ptr)) return;
    const u32 cls = cand_index(c, word_rva(img, ti_site));
    if (cls == NONE || c->cands.data[cls].ext_name) return;
    // offset-to-top: a plain small non-positive number (not a relocated pointer, not an import / GOT neighbour)
    const Rva ott = ti_site - c->ptr;
    if (has_reloc(img, ott) || import_at(b->prog, ott)) return;
    u64 raw = 0;
    read_word(img, ott, &raw);
    const i64 off = c->ptr == 8 ? (i64)raw : (i64)(i32)(u32)raw;
    if (off > 0 || off <= -(1ll << 24)) return;
    const Rva point = ti_site + c->ptr;
    u32 n = 0;
    for (; n < MAX_VSLOTS; ++n) {
        Rva t;
        if (!slot_target(c, point + n * c->ptr, &t)) break;
        if (t != RVA_NONE) vec_push(&d->vslots, t);
    }
    if (!n) return;
    const RttiClass& k = d->classes.data[cls];
    Vtable v = {};
    v.rva = point;
    v.col = k.type_desc;
    v.cls = cls;
    v.offset = (u32)-off;
    v.slot_count = n;
    char tmp[MAX_TYPE_NAME + 64];
    snprintf(tmp, sizeof(tmp), "_ZTV%s", k.name + 4);
    v.name = keep(b, tmp);
    const char* base = nullptr;
    for (u32 j = 1; v.offset && j < k.base_count; ++j) {
        const RttiBase& rb = d->bases.data[k.first_base + j];
        if (rb.pdisp == -1 && (u32)rb.mdisp == v.offset) { base = d->classes.data[rb.cls].display; break; }
    }
    if (base) snprintf(tmp, sizeof(tmp), "%s::vtable{for %s}", k.display, base);
    else if (v.offset) snprintf(tmp, sizeof(tmp), "%s::vtable{+0x%X}", k.display, v.offset);
    else snprintf(tmp, sizeof(tmp), "%s::vtable", k.display);
    v.display = keep(b, tmp);
    vec_push(&d->labels, MetaLabel{ point, v.display });
    vec_push(&d->vtables, v);
}

}  // namespace

bool itanium_rtti_scan(Builder* b) {
    ItaniumRtti c = {};
    c.b = b;
    c.img = b->img;
    c.ptr = b->img->arch == ARCH_X64 ? 8 : 4;
    for_pointer_sites(&c, [&](Rva site) { try_typeinfo(&c, site); });
    sort_cands(&c);
    classify_unknown(&c);
    add_external_bases(&c);
    if (!c.cands.count) { vec_free(&c.cands); return true; }
    build_classes(&c);
    for_pointer_sites(&c, [&](Rva site) { try_vtable(&c, site); });
    DepthState* d = &b->d;
    if (d->vtables.count > 1) {
        Vtable* tmp = (Vtable*)malloc((size_t)d->vtables.count * sizeof(Vtable));
        if (tmp) radix_sort(d->vtables.data, tmp, d->vtables.count, [](const Vtable& v) { return v.rva; });
        free(tmp);
    }
    if (d->vslots.count > 1) {
        Rva* tmp = (Rva*)malloc((size_t)d->vslots.count * sizeof(Rva));
        if (tmp) radix_sort_u32(d->vslots.data, tmp, d->vslots.count);
        free(tmp);
        vec_unique(&d->vslots);
    }
    vec_free(&c.cands);
    return true;
}
