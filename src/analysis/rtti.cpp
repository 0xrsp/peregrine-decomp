// MSVC RTTI (DESIGN.md §6.5 step 10): every relocated pointer in data that points at a Complete Object Locator
// (x64: signature 1 + self RVA; x86: signature 0 + relocated pointers) marks a vftable right after it. The COL
// leads to the TypeDescriptor (decorated name ".?AVName@@") and the ClassHierarchyDescriptor (base class array
// with PMD offsets). Vftable slots are seeded as functions every round. Raw names are decorated: vftables
// "??_7Name@@6B@" (or "6BBase@@@" for secondary vftables), COLs "??_R4", type descriptors "??_R0", hierarchies
// "??_R3", base class arrays "??_R2"; labels and `display` fields hold the demangled form ("Name::`vftable'").
#include "analysis/internal.h"
#include "arch/x86.h"
#include "core/sort.h"
#include "demangle/demangle.h"
#include <stdio.h>

static constexpr u32 MAX_NAME = 1024;
static constexpr u32 MAX_BASES = 256;
static constexpr u32 MAX_SLOTS = 4096;

namespace {
struct RttiCtx {
    Builder* b;
    const Image* img;
    bool x64;
    u32 ptr;
};
}  // namespace

static bool rd32(const Image* img, u64 rva, u32* out) {
    if (rva + 4 > img->mem_size) return false;
    memcpy(out, img->mem + rva, 4);
    return true;
}

// A pointer field of an RTTI structure: x64 a 32-bit RVA, x86 a relocated absolute address.
static Rva field(const RttiCtx* c, Rva site) {
    u32 v;
    if (!rd32(c->img, site, &v)) return RVA_NONE;
    if (c->x64) return v && v < c->img->mem_size ? v : RVA_NONE;
    if (c->img->reloc_count && !has_reloc(c->img, site)) return RVA_NONE;
    return image_rva(c->img, v);
}

static bool in_data(const Image* img, Rva rva, u32 size) {
    const Segment* s = image_segment_at(img, rva);
    return s && !(s->flags & (SEG_EXEC | SEG_CODE)) && (u64)rva + size <= (u64)s->rva + s->vsize;
}

// Decorated type name of the TypeDescriptor at `td` (".?AV...@@" / ".?AU...@@"), or null.
static const char* td_name(const RttiCtx* c, Rva td) {
    const Image* img = c->img;
    const Rva name = td + (c->x64 ? 16 : 8);
    if (!in_data(img, td, c->x64 ? 20 : 12)) return nullptr;
    const u8* p = img->mem + name;
    const u64 avail = img->mem_size - name;
    if (avail < 4 || p[0] != '.' || p[1] != '?' || p[2] != 'A') return nullptr;
    for (u32 i = 3; i < MAX_NAME && i < avail; ++i) {
        if (!p[i]) return i > 4 ? (const char*)p : nullptr;
        if (p[i] < 0x20 || p[i] > 0x7E) return nullptr;
    }
    return nullptr;
}

static bool is_col(const RttiCtx* c, Rva col, Rva* td, Rva* chd, u32* offset) {
    const Image* img = c->img;
    if (!in_data(img, col, c->x64 ? 24 : 20)) return false;
    u32 sig, self;
    if (!rd32(img, col, &sig) || sig != (c->x64 ? 1u : 0u)) return false;
    if (c->x64 && (!rd32(img, col + 20, &self) || self != col)) return false;
    *td = field(c, col + 12);
    *chd = field(c, col + 16);
    rd32(img, col + 4, offset);
    return *td != RVA_NONE && td_name(c, *td) != nullptr;
}

// Class id of a TypeDescriptor (classes kept unsorted while scanning; small linear index by hash bucket).
namespace {
struct ClassIndex {
    u32* slots;             // open addressing: class id + 1, 0 = empty
    u32 cap;
};
}  // namespace

static u32 class_of(RttiCtx* c, ClassIndex* ix, Rva td) {
    DepthState* d = &c->b->d;
    u32 h = (td * 2654435761u) & (ix->cap - 1);
    for (;;) {
        const u32 s = ix->slots[h];
        if (!s) break;
        if (d->classes.data[s - 1].type_desc == td) return s - 1;
        h = (h + 1) & (ix->cap - 1);
    }
    if (d->classes.count * 2 + 2 > ix->cap) return NONE;     // index full (bounded by the reloc count)
    RttiClass* k = vec_push(&d->classes);
    if (!k) return NONE;
    k->type_desc = td;
    k->name = td_name(c, td);
    k->hierarchy = RVA_NONE;
    k->first_base = 0;
    k->base_count = 0;
    ix->slots[h] = d->classes.count;
    return d->classes.count - 1;
}

static const char* keep(Builder* b, const char* s) {
    return arena_strdup(&b->a->arena, s, strlen(s));
}

// Demangled form of a decorated name (arena copy), or the decorated name itself when it doesn't demangle.
static const char* pretty(Builder* b, const char* raw) {
    char out[MAX_NAME + 64];
    return demangle(raw, out, sizeof(out), DEM_NAME_ONLY) && out[0] ? keep(b, out) : keep(b, raw);
}

static void add_label(Builder* b, Rva rva, const char* fmt, const char* a) {
    char tmp[MAX_NAME + 64];
    const int len = snprintf(tmp, sizeof(tmp), fmt, a);
    if (len <= 0 || len >= (int)sizeof(tmp)) return;
    if (const char* s = pretty(b, tmp)) vec_push(&b->d.labels, MetaLabel{ rva, s });
}

// "Name@@" part of ".?AVName@@".
static const char* bare(const char* td_name) { return td_name + 4; }

static void read_hierarchy(RttiCtx* c, ClassIndex* ix, u32 cls, Rva chd) {
    Builder* b = c->b;
    DepthState* d = &b->d;
    const Image* img = c->img;
    if (chd == RVA_NONE || d->classes.data[cls].hierarchy != RVA_NONE || !in_data(img, chd, 16)) return;
    u32 sig, attr, n;
    if (!rd32(img, chd, &sig) || sig != 0 || !rd32(img, chd + 4, &attr) || !rd32(img, chd + 8, &n) || !n || n > MAX_BASES) return;
    const Rva bca = field(c, chd + 12);
    if (bca == RVA_NONE || !in_data(img, bca, n * 4)) return;
    const u32 first = d->bases.count;
    for (u32 i = 0; i < n; ++i) {
        const Rva bcd = field(c, bca + i * 4);
        if (bcd == RVA_NONE || !in_data(img, bcd, 24)) break;
        const Rva btd = field(c, bcd);
        if (btd == RVA_NONE || !td_name(c, btd)) break;
        u32 w[5];
        bool ok = true;
        for (u32 k = 0; k < 5; ++k) ok &= rd32(img, bcd + 4 + k * 4, &w[k]);
        if (!ok) break;
        const u32 bc = class_of(c, ix, btd);
        if (bc == NONE) break;
        vec_push(&d->bases, RttiBase{ bc, w[0], (i32)w[1], (i32)w[2], (i32)w[3], w[4] });
    }
    RttiClass* k = &d->classes.data[cls];       // (re-fetch: class_of may have grown the vector)
    k->hierarchy = chd;
    k->attributes = attr;
    k->first_base = first;
    k->base_count = d->bases.count - first;
    add_label(b, chd, "??_R3%s8", bare(k->name));
    add_label(b, bca, "??_R2%s8", bare(k->name));
}

static bool vslot_ok(const RttiCtx* c, Rva site, Rva* target) {
    const Image* img = c->img;
    u64 va = 0;
    if (!image_read_ptr(img, site, &va)) return false;
    if (img->reloc_count && !has_reloc(img, site)) return false;
    const Rva t = image_rva(img, va);
    if (t == RVA_NONE || !image_is_exec(img, t)) return false;
    if (c->x64) {
        const RtFunc* rt = image_rtfunc_at(img, t);
        if (rt && rt->begin != t) return false;
    }
    *target = t;
    return true;
}

bool rtti_scan(Builder* b) {
    const Image* img = b->img;
    if (img->arch != ARCH_X64 && img->arch != ARCH_X86 && img->arch != ARCH_ARM64 && img->arch != ARCH_ARM32) return true;
    if (!image_is_pe(img)) return itanium_rtti_scan(b);    // ELF / Mach-O: Itanium C++ ABI (rtti_itanium.cpp)
    RttiCtx c = { b, img, arch_is_64(img->arch), image_ptr_size(img) };
    DepthState* d = &b->d;
    ClassIndex ix = {};
    ix.cap = 64;
    while (ix.cap < img->reloc_count * 2 + 64) ix.cap *= 2;
    ix.slots = (u32*)calloc(ix.cap, sizeof(u32));
    if (!ix.slots) return false;

    // Pass 1: COL pointers (vftable meta slots).
    for (u32 i = 0; i < img->reloc_count; ++i) {
        const Rva site = img->relocs[i];
        if (!in_data(img, site, c.ptr)) continue;
        u64 va = 0;
        if (!image_read_ptr(img, site, &va)) continue;
        const Rva col = image_rva(img, va);
        Rva td, chd;
        u32 offset = 0;
        if (col == RVA_NONE || !is_col(&c, col, &td, &chd, &offset)) continue;
        const u32 cls = class_of(&c, &ix, td);
        if (cls == NONE) continue;
        Vtable* v = vec_push(&d->vtables);
        if (!v) break;
        v->rva = site + c.ptr;
        v->col = col;
        v->cls = cls;
        v->offset = offset;
        read_hierarchy(&c, &ix, cls, chd);
    }
    // Slots: relocated code pointers up to the next vftable's COL pointer.
    Vec<Rva> meta = {};
    for (u32 i = 0; i < d->vtables.count; ++i) vec_push(&meta, d->vtables.data[i].rva - c.ptr);
    if (meta.count > 1) {
        Rva* tmp = (Rva*)malloc((size_t)meta.count * sizeof(Rva));
        if (tmp) radix_sort_u32(meta.data, tmp, meta.count);
        free(tmp);
    }
    auto is_meta = [&](Rva site) {
        u32 lo = 0, hi = meta.count;
        while (lo < hi) {
            const u32 mid = (lo + hi) / 2;
            if (meta.data[mid] < site) lo = mid + 1;
            else hi = mid;
        }
        return lo < meta.count && meta.data[lo] == site;
    };
    for (u32 i = 0; i < d->vtables.count; ++i) {
        Vtable* v = &d->vtables.data[i];
        u32 n = 0;
        for (; n < MAX_SLOTS; ++n) {
            const Rva site = v->rva + n * c.ptr;
            Rva t;
            if ((n && is_meta(site)) || !vslot_ok(&c, site, &t)) break;
            vec_push(&d->vslots, t);
        }
        v->slot_count = n;
        // Names: the secondary vftable of a multiply-inherited class names the base at its offset.
        const RttiClass& k = d->classes.data[v->cls];
        const char* base = nullptr;
        for (u32 j = 1; j < k.base_count && v->offset; ++j) {
            const RttiBase& rb = d->bases.data[k.first_base + j];
            if ((u32)rb.mdisp == v->offset && rb.pdisp == -1) { base = d->classes.data[rb.cls].name; break; }
        }
        if (!base && v->offset) {
            for (u32 j = 1; j < k.base_count; ++j) {
                const RttiBase& rb = d->bases.data[k.first_base + j];
                if (rb.pdisp != -1) { base = d->classes.data[rb.cls].name; break; }
            }
        }
        char tmp[MAX_NAME + 64];
        int len = base ? snprintf(tmp, sizeof(tmp), "??_7%s6B%s@", bare(k.name), bare(base)) : snprintf(tmp, sizeof(tmp), "??_7%s6B@", bare(k.name));
        if (len <= 0 || len >= (int)sizeof(tmp)) continue;
        v->name = keep(b, tmp);
        v->display = pretty(b, tmp);
        if (v->display) vec_push(&d->labels, MetaLabel{ v->rva, v->display });
        len = base ? snprintf(tmp, sizeof(tmp), "??_R4%s6B%s@", bare(k.name), bare(base)) : snprintf(tmp, sizeof(tmp), "??_R4%s6B@", bare(k.name));
        if (len > 0 && len < (int)sizeof(tmp))
            if (const char* s = pretty(b, tmp)) vec_push(&d->labels, MetaLabel{ v->col, s });
    }
    for (u32 i = 0; i < d->classes.count; ++i) {
        RttiClass& k = d->classes.data[i];
        // ".?AUName@@" demangles to "struct Name `RTTI Type Descriptor Name'": keep just the qualified name.
        char out[MAX_NAME + 64];
        if (demangle(k.name, out, sizeof(out), DEM_NAME_ONLY) && out[0]) {
            char* s = out;
            static const char* const KEYWORDS[] = { "struct ", "class ", "union ", "enum " };
            for (const char* kw : KEYWORDS)
                if (!strncmp(s, kw, strlen(kw))) { s += strlen(kw); break; }
            if (char* tail = strstr(s, " `RTTI")) *tail = 0;
            k.display = keep(b, s);
        } else {
            k.display = keep(b, k.name);
        }
        add_label(b, k.type_desc, "??_R0%s@8", k.name + 1);
    }
    vec_free(&meta);
    free(ix.slots);

    // Classes sorted by TypeDescriptor (ids remapped in bases / vtables), vtables by address, slots unique.
    const u32 nc = d->classes.count;
    if (nc) {
        RttiClass* sorted = (RttiClass*)malloc((size_t)nc * 2 * sizeof(RttiClass));
        u32* remap = (u32*)malloc((size_t)nc * sizeof(u32));
        struct Key { u32 td, id; };
        Key* keys = (Key*)malloc((size_t)nc * 2 * sizeof(Key));
        if (!sorted || !remap || !keys) { free(sorted); free(remap); free(keys); return false; }
        for (u32 i = 0; i < nc; ++i) keys[i] = { d->classes.data[i].type_desc, i };
        radix_sort(keys, keys + nc, nc, [](const Key& k) { return k.td; });
        for (u32 i = 0; i < nc; ++i) { remap[keys[i].id] = i; sorted[i] = d->classes.data[keys[i].id]; }
        memcpy(d->classes.data, sorted, (size_t)nc * sizeof(RttiClass));
        for (u32 i = 0; i < d->bases.count; ++i) d->bases.data[i].cls = remap[d->bases.data[i].cls];
        for (u32 i = 0; i < d->vtables.count; ++i) d->vtables.data[i].cls = remap[d->vtables.data[i].cls];
        free(sorted);
        free(remap);
        free(keys);
    }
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
    return true;
}

u32 rtti_seed(Builder* b) {
    u32 added = 0;
    for (u32 i = 0; i < b->d.vslots.count; ++i) {
        const Rva t = b->d.vslots.data[i];
        if (b->bytes[t] & (BF_CODE_TAIL | BF_DATA)) continue;
        add_seed(b, t, FN_VTABLE);
        if (!(b->bytes[t] & BF_CODE)) { push_work(b, t); ++added; }
    }
    return added;
}

// Non-RTTI vtables (binaries compiled with /GR- / -fno-rtti, e.g. Chromium): read-only data addresses holding
// relocated function pointers that code stores into an object's vptr slot (`lea reg, [vft]; mov [obj], reg`).
// Accepted when a slot of the table itself writes the table back into `[obj]` (deleting destructor), or when
// it is written to `[obj]` (offset 0) in multiple functions or has multiple consecutive function slots.
void rtti_scan_no_rtti(Builder* b) {
    const Image* img = b->img;
    if (!image_is_pe(img) || (img->arch != ARCH_X64 && img->arch != ARCH_X86)) return;
    if (!b->xrefs.count || !b->insns.count) return;
    const RttiCtx c = { b, img, img->arch == ARCH_X64, img->arch == ARCH_X64 ? 8u : 4u };
    DepthState* d = &b->d;
    const u32 orig_vtables = d->vtables.count;

    auto covered_by_rtti = [&](Rva rva) {
        if (!orig_vtables) return false;
        u32 lo = 0, hi = orig_vtables;
        while (lo < hi) {
            const u32 mid = (lo + hi) / 2;
            if (d->vtables.data[mid].rva <= rva) lo = mid + 1;
            else hi = mid;
        }
        if (lo > 0) {
            const Vtable& prev = d->vtables.data[lo - 1];
            const u64 end = (u64)prev.rva + (u64)prev.slot_count * c.ptr;
            if (rva >= prev.rva && rva < end) return true;
        }
        if (lo < orig_vtables && d->vtables.data[lo].rva >= c.ptr && rva == d->vtables.data[lo].rva - c.ptr) return true;
        return false;
    };

    auto in_rodata = [&](Rva rva) {
        const Segment* s = image_segment_at(img, rva);
        return s && !(s->flags & (SEG_EXEC | SEG_CODE | SEG_WRITE)) && (u64)rva + c.ptr <= (u64)s->rva + s->vsize;
    };

    auto slot_func = [&](Rva site, Rva* target) {
        return vslot_ok(&c, site, target) && *target < img->mem_size && (b->bytes[*target] & BF_FUNC_START) != 0;
    };

    const u32 nx = b->xrefs.count;
    const Xref* xrs = b->xrefs.data;
    bool added = false;
    for (u32 xi = 0; xi < nx;) {
        const Rva rva = xrs[xi].to;
        u32 xend = xi + 1;
        while (xend < nx && xrs[xend].to == rva) ++xend;
        const u32 xstart = xi;
        xi = xend;

        if ((rva & (c.ptr - 1)) != 0 || rva >= img->mem_size) continue;
        if (b->bytes[rva] & (BF_CODE | BF_STRING)) continue;
        if (!in_rodata(rva) || program_symbol_at(b->prog, rva) || covered_by_rtti(rva)) continue;
        bool has_offset = false;
        for (u32 k = xstart; k < xend; ++k)
            if (xrs[k].kind == XREF_OFFSET) { has_offset = true; break; }
        if (!has_offset) continue;

        Rva first_slot = RVA_NONE;
        if (!slot_func(rva, &first_slot)) continue;

        Rva slots[64];
        u32 n = 0;
        for (; n < MAX_SLOTS; ++n) {
            const Rva site = rva + n * c.ptr;
            Rva t;
            if (n && (covered_by_rtti(site) || (site < img->mem_size && (b->bytes[site] & BF_XREF_TO)))) break;
            if (!slot_func(site, &t)) break;
            if (n < ARRAY_COUNT(slots)) slots[n] = t;
        }
        if (!n) continue;

        bool stored_zero = false, self_store = false;
        u32 store_funcs[8];
        u32 nfuncs = 0;
        auto record_store = [&](u32 fn, i64 disp) {
            if (disp == 0) stored_zero = true;
            if (fn < b->funcs.count) {
                const Rva fstart = b->funcs.data[fn].start;
                for (u32 s = 0; s < n && s < ARRAY_COUNT(slots); ++s)
                    if (slots[s] == fstart) { self_store = true; break; }
                bool dup = false;
                for (u32 k = 0; k < nfuncs; ++k) dup |= store_funcs[k] == fn;
                if (!dup && nfuncs < ARRAY_COUNT(store_funcs)) store_funcs[nfuncs++] = fn;
            }
        };

        u32 checked = 0;
        for (u32 k = xstart; k < xend && checked < 32; ++k) {
            if (xrs[k].kind != XREF_OFFSET) continue;
            ++checked;
            const u32 ii = insn_index_of(b, xrs[k].from);
            if (ii >= b->insns.count) continue;
            const Insn& in0 = b->insns.data[ii];
            if (in0.block >= b->blocks.count) continue;
            const Block& blk = b->blocks.data[in0.block];
            const u32 avail0 = img->mem_size - in0.rva < 15 ? img->mem_size - in0.rva : 15;
            X86RegOps ops0;
            if (!x86_reg_ops(img->arch, img->mem + in0.rva, avail0, &ops0)) continue;
            // x86 direct immediate store `mov dword ptr [obj + disp], imm32`
            if (!c.x64 && ops0.mem_base < 16 && ops0.mem_base != 4 && ops0.mem_base != 5 &&
                ops0.mem_index == 0xFF && ops0.dst == 0xFF && ops0.mem_disp >= 0 && ops0.mem_disp <= 0x200) {
                record_store(blk.func, ops0.mem_disp);
                continue;
            }
            if (ops0.dst == 0xFF || ops0.store_src != 0xFF) continue;
            const u8 vreg = ops0.dst;
            const u32 lim = blk.first_insn + blk.insn_count;
            for (u32 j = ii + 1, steps = 0; j < lim && steps < 6; ++j, ++steps) {
                const Insn& in = b->insns.data[j];
                if (in.flow != FLOW_NONE) break;
                const u32 avail = img->mem_size - in.rva < 15 ? img->mem_size - in.rva : 15;
                X86RegOps ops;
                if (!x86_reg_ops(img->arch, img->mem + in.rva, avail, &ops)) break;
                if (ops.store_src == vreg && ops.mem_base < 16 && ops.mem_base != 4 && ops.mem_base != 5 &&
                    ops.mem_index == 0xFF && ops.mem_disp >= 0 && ops.mem_disp <= 0x200) {
                    record_store(blk.func, ops.mem_disp);
                    break;
                }
                if (ops.written & (1u << vreg)) break;
            }
        }
        if (!self_store && !(stored_zero && (n >= 2 || nfuncs >= 2))) continue;

        char tmp[48];
        snprintf(tmp, sizeof(tmp), "vftable_%llX", (unsigned long long)(img->base + rva));
        const char* label = keep(b, tmp);
        if (!label) continue;
        Vtable* v = vec_push(&d->vtables);
        if (!v) break;
        *v = Vtable{ rva, RVA_NONE, NONE, 0, n, label, label };
        vec_push(&d->labels, MetaLabel{ rva, label });
        added = true;
    }

    if (added && d->vtables.count > 1) {
        Vtable* tmp = (Vtable*)malloc((size_t)d->vtables.count * sizeof(Vtable));
        if (tmp) radix_sort(d->vtables.data, tmp, d->vtables.count, [](const Vtable& v) { return v.rva; });
        free(tmp);
    }
}

namespace {
struct RttiSlotOwner {
    u32 cls;
    u32 voff;
    u32 slot;
    u8 state;           // 0 = none, 1 = owned, 2 = ambiguous (shared across unrelated classes)
};
}  // namespace

// True when `base` is a direct or transitive base of `derived` in the builder's RTTI tables.
static bool rtti_is_base_rec_builder(const DepthState* d, u32 derived, u32 base, u32 depth, u32* budget, u32* visited, u32* nvisited) {
    if (derived == base || depth > 16 || derived >= d->classes.count || base >= d->classes.count) return false;
    if (!*budget) return false;
    for (u32 v = 0; v < *nvisited; ++v)
        if (visited[v] == derived) return false;
    --(*budget);
    if (*nvisited < 512) visited[(*nvisited)++] = derived;
    const RttiClass& k = d->classes.data[derived];
    for (u32 i = 1; i < k.base_count && (u64)k.first_base + i < d->bases.count && *budget; ++i) {
        const u32 bc = d->bases.data[k.first_base + i].cls;
        if (bc == base) return true;
        if (bc == derived) continue;
        if (rtti_is_base_rec_builder(d, bc, base, depth + 1, budget, visited, nvisited)) return true;
    }
    return false;
}

static bool rtti_is_base_builder(const DepthState* d, u32 derived, u32 base) {
    u32 budget = 512, nvisited = 0;
    u32 visited[512];
    return rtti_is_base_rec_builder(d, derived, base, 0, &budget, visited, &nvisited);
}

// Nearest shared base of `a` and `b` at subobject offset `voff` (e.g., abstract FxShape shared by FxCircle and FxRect),
// or NONE when no unique base matches.
static u32 rtti_common_base_builder(const DepthState* d, u32 a, u32 b, u32 voff) {
    if (a >= d->classes.count || b >= d->classes.count) return NONE;
    const RttiClass& ka = d->classes.data[a];
    for (u32 i = 1; i < ka.base_count && ka.first_base + i < d->bases.count; ++i) {
        const RttiBase& rb = d->bases.data[ka.first_base + i];
        if (rb.pdisp != -1 || (u32)rb.mdisp != voff) continue;
        if (rtti_is_base_builder(d, b, rb.cls)) return rb.cls;
    }
    return NONE;
}

static u32 builder_func_at(const Builder* b, Rva rva) {
    u32 lo = 0, hi = b->funcs.count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (b->funcs.data[mid].start < rva) lo = mid + 1;
        else hi = mid;
    }
    return lo < b->funcs.count && b->funcs.data[lo].start == rva ? lo : NONE;
}

// Automatic names for unnamed vtable slot functions in stripped binaries (both MSVC and Itanium RTTI):
// attributes shared slots to the defining base class via RttiBase and skips unrelated COMDAT-folded shares.
void rtti_name_functions(Builder* b) {
    const Image* img = b->img;
    const DepthState* d = &b->d;
    if (!d->vtables.count || !d->classes.count || !b->funcs.count) return;
    const u32 ptr = image_ptr_size(img);
    RttiSlotOwner* owners = (RttiSlotOwner*)calloc(b->funcs.count, sizeof(RttiSlotOwner));
    if (!owners) return;

    for (u32 vi = 0; vi < d->vtables.count; ++vi) {
        const Vtable& v = d->vtables.data[vi];
        if (v.cls == NONE || v.cls >= d->classes.count) continue;
        for (u32 s = 0; s < v.slot_count; ++s) {
            u64 va = 0;
            if (!image_read_ptr(img, v.rva + s * ptr, &va)) break;
            const Rva t = image_rva(img, va);
            if (t == RVA_NONE) continue;
            const u32 fn = builder_func_at(b, t);
            if (fn == NONE || b->funcs.data[fn].name || (b->funcs.data[fn].flags & FN_THUNK)) continue;
            RttiSlotOwner& o = owners[fn];
            if (o.state == 2) continue;
            if (o.state == 0) {
                o = { v.cls, v.offset, s, 1 };
                continue;
            }
            if (o.cls == v.cls) {
                if (v.offset < o.voff || (v.offset == o.voff && s < o.slot)) { o.voff = v.offset; o.slot = s; }
                continue;
            }
            if (rtti_is_base_builder(d, v.cls, o.cls)) continue;
            if (rtti_is_base_builder(d, o.cls, v.cls)) {
                o = { v.cls, v.offset, s, 1 };
                continue;
            }
            if (o.voff == v.offset && o.slot == s) {
                const u32 cb = rtti_common_base_builder(d, o.cls, v.cls, v.offset);
                if (cb != NONE) { o.cls = cb; continue; }
            }
            o.state = 2;
        }
    }

    for (u32 fn = 0; fn < b->funcs.count; ++fn) {
        const RttiSlotOwner& o = owners[fn];
        if (o.state != 1 || b->funcs.data[fn].name) continue;
        const RttiClass& k = d->classes.data[o.cls];
        const char* cname = k.display && k.display[0] ? k.display : k.name;
        if (!cname || !cname[0]) continue;
        char tmp[320];
        const int len = o.voff ? snprintf(tmp, sizeof(tmp), "%s::vfunc_%X_%u", cname, o.voff, o.slot)
                               : snprintf(tmp, sizeof(tmp), "%s::vfunc_%u", cname, o.slot);
        if (len > 0 && len < (int)sizeof(tmp)) b->funcs.data[fn].name = keep(b, tmp);
    }
    free(owners);
}
