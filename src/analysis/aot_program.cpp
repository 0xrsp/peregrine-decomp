// Native-runtime metadata in the program and the analysis (aot.h): NativeAOT and GraalVM native-image results
// mapped onto the existing tables (symbols, seeds, relocation sites, strings, xrefs, labels).
#include "analysis/aot.h"
#include "analysis/graalvm.h"
#include "analysis/internal.h"
#include "analysis/nativeaot.h"
#include "arch/zyd.h"
#include "core/sort.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

struct AotName {
    Rva rva;
    const char* name;
};

// Adds SYM_DEBUG symbols (first per address) to the (rva, kind)-sorted program symbols.
void merge_symbols(Program* p, Vec<AotName>* v) {
    if (!v->count) return;
    AotName* tmp = (AotName*)malloc((size_t)v->count * sizeof(AotName));
    if (!tmp) return;
    radix_sort(v->data, tmp, v->count, [](const AotName& x) { return x.rva; });
    free(tmp);
    u32 unique = 0;
    for (u32 i = 0; i < v->count; ++i)
        if (!unique || v->data[unique - 1].rva != v->data[i].rva) v->data[unique++] = v->data[i];
    Symbol* syms = arena_push_array<Symbol>(&p->arena, (u64)p->sym_count + unique + 1);
    if (!syms) return;
    u32 a = 0, b = 0, k = 0;
    while (a < p->sym_count || b < unique) {
        if (b == unique || (a < p->sym_count && p->syms[a].rva <= v->data[b].rva)) syms[k++] = p->syms[a++];
        else { syms[k++] = { v->data[b].rva, SYM_DEBUG, v->data[b].name, nullptr }; ++b; }
    }
    p->syms = syms;
    p->sym_count = k;
    program_demangle_symbols(p);
}

// Sorted union of an arena array and new values (into a fresh arena array).
Rva* merge_rvas(Program* p, const Rva* old, u32 old_count, Vec<Rva>* add, u32* count) {
    for (u32 i = 0; i < old_count; ++i) vec_push(add, old[i]);
    if (add->count > 1) {
        Rva* tmp = (Rva*)malloc((size_t)add->count * sizeof(Rva));
        if (tmp) radix_sort_u32(add->data, tmp, add->count);
        free(tmp);
        vec_unique(add);
    }
    Rva* out = add->count ? arena_push_array<Rva>(&p->arena, add->count) : nullptr;
    if (!out) { *count = old_count; return (Rva*)old; }
    memcpy(out, add->data, (size_t)add->count * sizeof(Rva));
    *count = add->count;
    return out;
}

// Virtual methods without a stack-trace name (trimmed builds, hidden entries) get one from the MethodTable that
// introduces or overrides them: Type::ToString / Equals / GetHashCode for System.Object's three slots, else
// Type::vslot_N. Base types first, so an inherited slot keeps the name of the type that defined it.
void name_vtable_slots(Program* p, const NaoInfo* n, Vec<AotName>* names, Vec<Rva>* seeds) {
    const Image* img = &p->img;
    const u32 ptr = image_ptr_size(img);
    Vec<Rva> named = {};
    for (u32 i = 0; i < names->count; ++i) vec_push(&named, names->data[i].rva);
    for (u32 i = 0; i < p->sym_count; ++i) vec_push(&named, p->syms[i].rva);
    if (named.count > 1) {
        Rva* tmp = (Rva*)malloc((size_t)named.count * sizeof(Rva));
        if (tmp) radix_sort_u32(named.data, tmp, named.count);
        free(tmp);
        vec_unique(&named);
    }
    auto is_named = [&](Rva r) {
        u32 lo = 0, hi = named.count;
        while (lo < hi) {
            const u32 mid = (lo + hi) / 2;
            if (named.data[mid] < r) lo = mid + 1;
            else hi = mid;
        }
        return lo < named.count && named.data[lo] == r;
    };
    auto slot = [&](const NaoMethodTable* mt, u32 i) -> Rva {
        u64 va = 0;
        const u64 at = (u64)mt->rva + 16 + ptr + (u64)i * ptr;
        if (i >= mt->slots || at + ptr > img->mem_size) return RVA_NONE;
        memcpy(&va, img->mem + at, ptr);
        return image_rva(img, va);
    };
    // Depth of each MethodTable in its base chain (capped: crafted cycles).
    Vec<u32> order = {};
    for (u32 i = 0; i < n->mt_count; ++i) {
        u32 depth = 0;
        for (const NaoMethodTable* m = &n->mts[i]; m && depth < 64; ++depth)
            m = m->related != RVA_NONE && (m->flags & NAO_MT_KIND_MASK) == 0 ? nao_mt_at(n, m->related) : nullptr;
        vec_push(&order, depth << 20 | i);
    }
    if (order.count > 1) {
        u32* tmp = (u32*)malloc((size_t)order.count * sizeof(u32));
        if (tmp) radix_sort_u32(order.data, tmp, order.count);
        free(tmp);
    }
    static const char* const object_slots[] = { "ToString", "Equals", "GetHashCode" };
    char buf[600];
    for (u32 k = 0; k < order.count; ++k) {
        const NaoMethodTable* mt = &n->mts[order.data[k] & 0xFFFFF];
        if (!mt->name || (mt->flags & NAO_MT_KIND_MASK)) continue;
        const NaoMethodTable* base = mt->related != RVA_NONE ? nao_mt_at(n, mt->related) : nullptr;
        for (u32 i = 0; i < mt->slots && i < 4096; ++i) {
            const Rva t = slot(mt, i);
            if (t == RVA_NONE || !image_is_exec(img, t) || is_named(t)) continue;
            if (base && slot(base, i) == t) continue;
            const char* vs = nullptr;
            u32 depth = 0;
            for (const NaoMethodTable* cur = mt; cur && !vs && depth < 64; ++depth) {
                vs = nao_vslot_name(n, cur->rva, (u16)i);
                if (vs) break;
                cur = cur->related != RVA_NONE && (cur->flags & NAO_MT_KIND_MASK) == 0 ? nao_mt_at(n, cur->related) : nullptr;
            }
            if (vs && vs[0]) snprintf(buf, sizeof(buf), "%s::%s", mt->name, vs);
            else if (i < 3) snprintf(buf, sizeof(buf), "%s::%s", mt->name, object_slots[i]);
            else snprintf(buf, sizeof(buf), "%s::vslot_%u", mt->name, i);
            vec_push(names, AotName{ t, arena_strdup(&p->arena, buf, strlen(buf)) });
            vec_push(seeds, t);     // a target reached from several types keeps the first (base-most) name
        }
    }
    vec_free(&order);
    vec_free(&named);
}

void attach_nao(Program* p) {
    NaoInfo* n = arena_push_array<NaoInfo>(&p->arena, 1);
    if (!n || !nao_open(n, &p->arena, &p->img)) return;
    p->nao = n;
    Image* img = &p->img;
    // Pointer fields the rehydration wrote are absolute pointers like the base-relocated ones: vtable slots become
    // data -> code xrefs and seeds, MethodTable fields show as pointers in the listing.
    if (n->hydrated_written && n->ptr_site_count) {
        Vec<Rva> add = {};
        for (u32 i = 0; i < n->ptr_site_count; ++i) vec_push(&add, n->ptr_sites[i]);
        img->relocs = merge_rvas(p, img->relocs, img->reloc_count, &add, &img->reloc_count);
        vec_free(&add);
    }
    Vec<AotName> names = {};
    Vec<Rva> seeds = {};
    for (u32 i = 0; i < n->method_count; ++i) {
        if (!image_is_exec(img, n->methods[i].rva)) continue;
        vec_push(&names, AotName{ n->methods[i].rva, n->methods[i].name });
        vec_push(&seeds, n->methods[i].rva);
    }
    for (u32 i = 0; i < n->invoke_method_count; ++i) {
        if (!image_is_exec(img, n->invoke_methods[i].rva)) continue;
        vec_push(&names, AotName{ n->invoke_methods[i].rva, n->invoke_methods[i].name });
        vec_push(&seeds, n->invoke_methods[i].rva);
    }
    name_vtable_slots(p, n, &names, &seeds);
    merge_symbols(p, &names);
    p->dbg_funcs = merge_rvas(p, p->dbg_funcs, p->dbg_func_count, &seeds, &p->dbg_func_count);
    vec_free(&names);
    vec_free(&seeds);
}

void attach_gvm(Program* p) {
    GvmInfo* g = arena_push_array<GvmInfo>(&p->arena, 1);
    if (!g || !gvm_open(g, &p->arena, &p->img)) return;
    p->gvm = g;
    const Image* img = &p->img;
    if (!g->method_count && (!g->hub_vtable_off || !g->vtable_entry_size)) return;

    Vec<AotName> names = {};
    Vec<Rva> seeds = {};
    Vec<Rva> named = {};
    for (u32 i = 0; i < p->sym_count; ++i) vec_push(&named, p->syms[i].rva);
    for (u32 i = 0; i < g->method_count; ++i) {
        const Rva r = g->methods[i].rva;
        if (!image_is_exec(img, r)) continue;
        if (!program_symbol_at(p, r)) vec_push(&names, AotName{ r, g->methods[i].name });
        vec_push(&seeds, r);
        vec_push(&named, r);
    }
    if (named.count > 1) {
        Rva* tmp = (Rva*)malloc((size_t)named.count * sizeof(Rva));
        if (tmp) radix_sort_u32(named.data, tmp, named.count);
        free(tmp);
        vec_unique(&named);
    }
    auto is_named = [&](Rva r) {
        u32 lo = 0, hi = named.count;
        while (lo < hi) {
            const u32 mid = (lo + hi) / 2;
            if (named.data[mid] < r) lo = mid + 1;
            else hi = mid;
        }
        return lo < named.count && named.data[lo] == r;
    };
    if (g->hub_vtable_off && g->vtable_entry_size) {
        // Seed unnamed vtable slots (java.lang.Object first so inherited Object slots keep its name).
        char buf[600];
        for (u32 pass = 0; pass < 2; ++pass) {
            for (u32 i = 0; i < g->hub_count; ++i) {
                const GvmHub& h = g->hubs[i];
                if (!h.name || !h.vtable_count || h.name[0] == '[') continue;
                const bool is_obj = !strcmp(h.name, "java.lang.Object");
                if ((pass == 0) != is_obj) continue;
                for (u32 s = 0; s < h.vtable_count && s < 1024; ++s) {
                    const Rva t = gvm_vtable_slot(g, img, &h, s);
                    if (t == RVA_NONE || !image_is_exec(img, t) || is_named(t)) continue;
                    snprintf(buf, sizeof(buf), "%s::vslot_%u", h.name, s);
                    vec_push(&names, AotName{ t, arena_strdup(&p->arena, buf, strlen(buf)) });
                    vec_push(&seeds, t);
                }
            }
        }
    }
    merge_symbols(p, &names);
    p->dbg_funcs = merge_rvas(p, p->dbg_funcs, p->dbg_func_count, &seeds, &p->dbg_func_count);
    vec_free(&names);
    vec_free(&seeds);
    vec_free(&named);
}

// IDA-style label of a string: "a" + its words capitalized, from Latin-1 / UTF-16 contents.
const char* string_label(Builder* b, const u8* data, u32 len, bool utf16, Rva at) {
    char buf[32];
    u32 n = 0;
    buf[n++] = 'a';
    bool word_start = true;
    for (u32 i = 0; i < len && n < 25; ++i) {
        const u32 c = utf16 ? (u32)(data[2 * i] | data[2 * i + 1] << 8) : data[i];
        const bool alnum = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
        if (!alnum) { word_start = true; continue; }
        buf[n++] = (char)(word_start && c >= 'a' && c <= 'z' ? c - 32 : c);
        word_start = false;
    }
    if (n == 1) n = (u32)snprintf(buf, sizeof(buf), "str_%llX", (unsigned long long)(b->img->base + at));
    buf[n] = 0;
    return arena_strdup(&b->a->arena, buf, n);
}

const NaoString* nao_string_at(const NaoInfo* n, Rva obj) {
    u32 lo = 0, hi = n->str_count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (n->strs[mid].obj < obj) lo = mid + 1;
        else hi = mid;
    }
    return lo < n->str_count && n->strs[lo].obj == obj ? &n->strs[lo] : nullptr;
}

// GraalVM code addresses image-heap objects relative to the heap base register (r14): [r14 + disp32].
bool add_heap_base_xrefs(Builder* b, const GvmInfo* g) {
    const Image* img = b->img;
    if (img->arch != ARCH_X64 || g->uncompressed_refs || g->heap_base < 0) return true;
    ZydisDecoder dec;
    zyd_decoder(&dec, img->arch);
    const u32 n = b->insns.count;
    for (u32 i = 0; i < n; ++i) {
        const Insn& in = b->insns.data[i];
        const u8* code = img->mem + in.rva;
        // Cheap filter: a REX prefix with the B bit (r14 as base), or mov reg, imm (B8+r / C7) for the heap
        // offsets older releases materialize as constants (movabs r8, off; then added to r14).
        bool want = false;
        for (u32 k = 0; k < 4 && k < in.len && !want; ++k) want = (code[k] & 0xF1) == 0x41;
        for (u32 k = 0; k < 2 && k < in.len && !want; ++k) want = (code[k] & 0xF8) == 0xB8 || code[k] == 0xC7;
        if (!want) continue;
        ZydisDecodedInstruction zi;
        ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
        if (ZYAN_FAILED(ZydisDecoderDecodeFull(&dec, code, in.len, &zi, ops))) continue;
        if (zi.mnemonic == ZYDIS_MNEMONIC_MOV && zi.operand_count_visible == 2 && ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
            ops[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
            const u64 imm = ops[1].imm.value.u & (zi.operand_width == 64 ? ~0ull : 0xFFFFFFFFull);
            const i64 t = g->heap_base + (i64)(imm << g->ref_shift);
            if (imm && imm < g->heap_size + 0x200000ull && t >= (i64)g->heap && t < (i64)g->heap + g->heap_size &&
                (gvm_string_at(g, (Rva)t) || gvm_hub_at(g, (Rva)t)) && !vec_push(&b->xrefs, Xref{ in.rva, (Rva)t, XREF_OFFSET }))
                return false;
            continue;
        }
        for (u32 k = 0; k < zi.operand_count_visible; ++k) {
            const ZydisDecodedOperand& op = ops[k];
            if (op.type != ZYDIS_OPERAND_TYPE_MEMORY || op.mem.base != ZYDIS_REGISTER_R14 ||
                op.mem.index != ZYDIS_REGISTER_NONE || !op.mem.disp.has_displacement)
                continue;
            const i64 t = g->heap_base + op.mem.disp.value;
            if (t < (i64)g->heap || t >= (i64)g->heap + g->heap_size) continue;
            const Rva to = (Rva)t;
            if (!gvm_string_at(g, to) && !gvm_hub_at(g, to)) continue;
            const u8 kind = zi.mnemonic == ZYDIS_MNEMONIC_LEA ? XREF_OFFSET : XREF_READ;
            if (!vec_push(&b->xrefs, Xref{ in.rva, to, kind })) return false;
        }
        if ((i & 0xFFFF) == 0 && cancelled(b)) return false;
    }
    return true;
}

// Populates Analysis.rtti (classes, base hierarchies, vtables) from NativeAOT MethodTables and GraalVM DynamicHubs,
// preserving any existing MSVC / Itanium RTTI entries and keeping classes sorted by type_desc and vtables by rva.
void aot_add_rtti(Builder* b) {
    const Program* p = b->prog;
    const Image* img = b->img;
    DepthState* d = &b->d;
    const NaoInfo* n = p->nao;
    const GvmInfo* g = p->gvm;
    if (!n && !(g && g->hub_vtable_off && g->vtable_entry_size)) return;

    HashMap seen_cls = {};
    HashMap seen_vt = {};
    for (u32 i = 0; i < d->classes.count; ++i) hm_put(&seen_cls, d->classes.data[i].type_desc, i + 1);
    for (u32 i = 0; i < d->vtables.count; ++i) hm_put(&seen_vt, d->vtables.data[i].rva, 1);

    const u32 orig_cls = d->classes.count;
    const u32 orig_vt = d->vtables.count;
    const u32 ptr = image_ptr_size(img);
    char buf[640];

    if (n && n->mt_count) {
        Vec<u32> added_mt_idx = {};
        Vec<u32> added_cls_id = {};
        for (u32 i = 0; i < n->mt_count; ++i) {
            const NaoMethodTable& mt = n->mts[i];
            if (!mt.slots || (mt.flags & NAO_MT_KIND_MASK) != 0) continue;
            const Rva vt_rva = mt.rva + 16 + ptr;
            u32 dummy = 0;
            if (vt_rva >= img->mem_size || hm_get(&seen_vt, vt_rva, &dummy)) continue;
            u32 cls_id = 0;
            if (hm_get(&seen_cls, mt.rva, &cls_id)) {
                --cls_id;
            } else {
                const char* cname = nullptr;
                if (mt.name) {
                    cname = arena_strdup(&b->a->arena, mt.name, strlen(mt.name));
                } else {
                    snprintf(buf, sizeof(buf), "MethodTable_%llX", (unsigned long long)(img->base + mt.rva));
                    cname = arena_strdup(&b->a->arena, buf, strlen(buf));
                }
                cls_id = d->classes.count;
                vec_push(&d->classes, RttiClass{ mt.rva, cname, cname, RVA_NONE, 0, 0, 0 });
                hm_put(&seen_cls, mt.rva, cls_id + 1);
                vec_push(&added_mt_idx, i);
                vec_push(&added_cls_id, cls_id);
            }
            const char* disp = d->classes.data[cls_id].display;
            snprintf(buf, sizeof(buf), "%s::`vftable'", disp ? disp : "MethodTable");
            const char* vname = arena_strdup(&b->a->arena, buf, strlen(buf));
            vec_push(&d->vtables, Vtable{ vt_rva, mt.rva, cls_id, 0, mt.slots, vname, vname });
            hm_put(&seen_vt, vt_rva, 1);
        }
        // Populate RttiBase chains (self first, then base MethodTables).
        for (u32 k = 0; k < added_cls_id.count; ++k) {
            const u32 cid = added_cls_id.data[k];
            const NaoMethodTable* cur = &n->mts[added_mt_idx.data[k]];
            const u32 first = d->bases.count;
            u32 cnt = 0;
            for (u32 depth = 0; cur && depth < 32; ++depth) {
                u32 bcid = 0;
                if (hm_get(&seen_cls, cur->rva, &bcid)) {
                    vec_push(&d->bases, RttiBase{ bcid - 1, 0, 0, -1, 0, 0 });
                    ++cnt;
                }
                cur = cur->related != RVA_NONE && (cur->flags & NAO_MT_KIND_MASK) == 0 ? nao_mt_at(n, cur->related) : nullptr;
            }
            d->classes.data[cid].first_base = first;
            d->classes.data[cid].base_count = cnt;
        }
        vec_free(&added_mt_idx);
        vec_free(&added_cls_id);
    }

    if (g && g->hub_count && g->hub_vtable_off && g->vtable_entry_size) {
        for (u32 i = 0; i < g->hub_count; ++i) {
            const GvmHub& h = g->hubs[i];
            if (!h.name || !h.vtable_count || h.name[0] == '[') continue;
            const Rva vt_rva = h.rva + g->hub_vtable_off;
            u32 dummy = 0;
            if (vt_rva >= img->mem_size || hm_get(&seen_vt, vt_rva, &dummy)) continue;
            u32 cls_id = 0;
            if (hm_get(&seen_cls, h.rva, &cls_id)) {
                --cls_id;
            } else {
                const char* cname = arena_strdup(&b->a->arena, h.name, strlen(h.name));
                cls_id = d->classes.count;
                const u32 first = d->bases.count;
                vec_push(&d->bases, RttiBase{ cls_id, 0, 0, -1, 0, 0 });
                vec_push(&d->classes, RttiClass{ h.rva, cname, cname, RVA_NONE, 0, first, 1 });
                hm_put(&seen_cls, h.rva, cls_id + 1);
            }
            const char* disp = d->classes.data[cls_id].display;
            snprintf(buf, sizeof(buf), "%s::`vftable'", disp ? disp : "DynamicHub");
            const char* vname = arena_strdup(&b->a->arena, buf, strlen(buf));
            vec_push(&d->vtables, Vtable{ vt_rva, h.rva, cls_id, 0, h.vtable_count, vname, vname });
            hm_put(&seen_vt, vt_rva, 1);
        }
    }

    hm_free(&seen_cls);
    hm_free(&seen_vt);

    // Re-sort classes by type_desc (remapping cls indices in bases and vtables) and vtables by rva.
    if (d->classes.count > orig_cls && d->classes.count > 1) {
        struct ClsIdx { RttiClass c; u32 old_id; };
        const u32 nc = d->classes.count;
        ClsIdx* arr = (ClsIdx*)malloc((size_t)nc * sizeof(ClsIdx));
        ClsIdx* tmp = (ClsIdx*)malloc((size_t)nc * sizeof(ClsIdx));
        u32* remap = (u32*)malloc((size_t)nc * sizeof(u32));
        if (arr && tmp && remap) {
            for (u32 i = 0; i < nc; ++i) arr[i] = { d->classes.data[i], i };
            radix_sort(arr, tmp, nc, [](const ClsIdx& x) { return x.c.type_desc; });
            for (u32 i = 0; i < nc; ++i) {
                d->classes.data[i] = arr[i].c;
                remap[arr[i].old_id] = i;
            }
            for (u32 i = 0; i < d->bases.count; ++i)
                if (d->bases.data[i].cls < nc) d->bases.data[i].cls = remap[d->bases.data[i].cls];
            for (u32 i = 0; i < d->vtables.count; ++i)
                if (d->vtables.data[i].cls < nc) d->vtables.data[i].cls = remap[d->vtables.data[i].cls];
        }
        free(arr);
        free(tmp);
        free(remap);
    }
    if (d->vtables.count > orig_vt && d->vtables.count > 1) {
        Vtable* tmp = (Vtable*)malloc((size_t)d->vtables.count * sizeof(Vtable));
        if (tmp) radix_sort(d->vtables.data, tmp, d->vtables.count, [](const Vtable& v) { return v.rva; });
        free(tmp);
    }
}

}  // namespace

void program_attach_aot(Program* p) {
    if (p->img.format != FMT_PE && p->img.format != FMT_ELF && p->img.format != FMT_MACHO) return;
    attach_nao(p);
    if (!p->nao) attach_gvm(p);
}

void program_detach_aot(Program* p) {
    p->nao = nullptr;       // arena data
    p->gvm = nullptr;
}

// The NativeAOT runtime (Rhp* helpers, GC, write barriers) is static library code: a signature set made from the
// runtime libraries of .NET 8 / 9 / 10 (tools/gen_aot_fixtures.ps1 -Only sigs) names it. It lives outside the
// default sets (data/sigs/runtime/) so other x64 images don't pay for it.
const SigSet* aot_signature_set(const Program* p) {
    if (!p->nao || p->img.arch != ARCH_X64) return nullptr;
    const SigSet* s = nullptr;
    char err[300];
    const char* dir = sig_default_dir();
    if (dir && dir[0]) {
        char path[1100];
        snprintf(path, sizeof(path), "%s/runtime/nativeaot_x64.pgsig", dir);
        s = sig_cache_open(path, err, sizeof(err));
    }
    if (!s) s = sig_cache_open_embedded("PGDATA_SIG_NATIVEAOT_X64", err, sizeof(err));
    return s && s->hdr->arch == p->img.arch && s->hdr->family == sig_family_of(p->img.format) ? s : nullptr;
}

void aot_add_signature_sets(Builder* b) {
    const SigSet* s = b->sig_count < ARRAY_COUNT(b->sigs) ? aot_signature_set(b->prog) : nullptr;
    if (!s) return;
    for (u32 k = 0; k < b->sig_count; ++k)
        if (b->sigs[k] == s) return;
    b->sigs[b->sig_count++] = s;
}

bool aot_add_xrefs(Builder* b) {
    const NaoInfo* n = b->prog->nao;
    const GvmInfo* g = b->prog->gvm;
    if (g && g->str_count && !add_heap_base_xrefs(b, g)) return false;
    if ((!n || !n->str_count) && (!g || !g->str_count)) return true;
    // Code references the string object; its text starts a few bytes later. Give the text the same xrefs so the
    // Strings view lists the code using each literal.
    const u32 count = b->xrefs.count;
    for (u32 i = 0; i < count; ++i) {
        const Xref x = b->xrefs.data[i];
        Rva text = RVA_NONE;
        if (n)
            if (const NaoString* s = nao_string_at(n, x.to)) text = s->len ? s->chars : RVA_NONE;
        if (g && text == RVA_NONE)
            if (const GvmString* s = gvm_string_at(g, x.to)) text = s->len ? s->data : RVA_NONE;
        if (text != RVA_NONE && !vec_push(&b->xrefs, Xref{ x.from, text, x.kind })) return false;
    }
    return true;
}

bool aot_add_strings(Builder* b) {
    const NaoInfo* n = b->prog->nao;
    const GvmInfo* g = b->prog->gvm;
    if ((!n || !n->str_count) && (!g || !g->str_count)) return true;
    const Image* img = b->img;
    const u32 before = b->strings.count;
    auto add = [&](Rva at, u32 len, u8 enc) -> bool {
        const u64 bytes = (u64)(len + 1) * (enc == STR_UTF16 ? 2 : 1);
        if (!len || at + bytes > img->mem_size) return true;
        for (u64 k = 0; k < bytes - 1; ++k)
            if (b->bytes[at + k] & (BF_STRING | BF_CODE | BF_CODE_TAIL)) return true;
        for (u64 k = 0; k < bytes; ++k) b->bytes[at + k] |= BF_STRING;
        return vec_push(&b->strings, StrLit{ at, len, enc });
    };
    if (n)
        for (u32 i = 0; i < n->str_count; ++i)
            if (!add(n->strs[i].chars, n->strs[i].len, STR_UTF16)) return false;
    if (g)
        for (u32 i = 0; i < g->str_count; ++i)
            if (!add(g->strs[i].data, g->strs[i].len, g->strs[i].utf16 ? STR_UTF16 : STR_ASCII)) return false;
    if (b->strings.count == before) return true;
    StrLit* tmp = (StrLit*)malloc((size_t)b->strings.count * sizeof(StrLit));
    if (!tmp) return false;
    radix_sort(b->strings.data, tmp, b->strings.count, [](const StrLit& s) { return s.rva; });
    free(tmp);
    return true;
}

void aot_add_labels(Builder* b) {
    const Program* p = b->prog;
    const Image* img = b->img;
    Vec<MetaLabel>* labels = &b->d.labels;
    char buf[600];
    if (const NaoInfo* n = p->nao) {
        if (n->rtr != RVA_NONE) vec_push(labels, MetaLabel{ n->rtr, "__ReadyToRunHeader" });
        for (u32 i = 0; i < n->sec_count; ++i) {
            const char* sn = nao_section_name(n->secs[i].id);
            if (!sn || n->secs[i].start == RVA_NONE) continue;
            snprintf(buf, sizeof(buf), "__nativeaot_%s", sn);
            vec_push(labels, MetaLabel{ n->secs[i].start, arena_strdup(&b->a->arena, buf, strlen(buf)) });
        }
        for (u32 i = 0; i < n->mt_count; ++i) {
            const NaoMethodTable& mt = n->mts[i];
            if (mt.name) snprintf(buf, sizeof(buf), "%s::MethodTable", mt.name);
            else snprintf(buf, sizeof(buf), "MethodTable_%llX", (unsigned long long)(img->base + mt.rva));
            vec_push(labels, MetaLabel{ mt.rva, arena_strdup(&b->a->arena, buf, strlen(buf)) });
        }
        for (u32 i = 0; i < n->str_count; ++i) {
            const NaoString& s = n->strs[i];
            vec_push(labels, MetaLabel{ s.obj, string_label(b, img->mem + s.chars, s.len, true, s.obj) });
        }
    }
    if (const GvmInfo* g = p->gvm) {
        for (u32 i = 0; i < g->hub_count; ++i) {
            const GvmHub& h = g->hubs[i];
            if (h.name) snprintf(buf, sizeof(buf), "%s::class", h.name);
            else snprintf(buf, sizeof(buf), "hub_%llX", (unsigned long long)(img->base + h.rva));
            vec_push(labels, MetaLabel{ h.rva, arena_strdup(&b->a->arena, buf, strlen(buf)) });
        }
        for (u32 i = 0; i < g->str_count; ++i) {
            const GvmString& s = g->strs[i];
            vec_push(labels, MetaLabel{ s.obj, string_label(b, img->mem + s.data, s.len, s.utf16, s.obj) });
        }
    }
    aot_add_rtti(b);
}

const char* aot_summary(const Program* p, char* buf, u32 cap) {
    if (const NaoInfo* n = p->nao) {
        char ver[64];
        if (n->version[0]) snprintf(ver, sizeof(ver), ".NET %s", n->version);
        else if (n->dotnet) snprintf(ver, sizeof(ver), ".NET %u", n->dotnet);
        else snprintf(ver, sizeof(ver), ".NET (module header %u.%u)", n->rtr_major, n->rtr_minor);
        snprintf(buf, cap, "%s NativeAOT, %u MethodTables (%u named), %u string literals, %u methods named%s", ver, n->mt_count,
                 n->named_types, n->str_count, n->method_count, n->method_count ? "" : " (no stack-trace metadata)");
        return buf;
    }
    if (const GvmInfo* g = p->gvm) {
        if (g->method_count) {
            snprintf(buf, cap, "GraalVM native-image%s%s%s%s, %u classes, %u methods, %u string literals",
                     g->vm_version[0] ? ", Java " : "", g->vm_version, g->is_dll ? ", shared library" : "",
                     g->heap_size ? "" : " (no image heap)", g->hub_count, g->method_count, g->str_count);
        } else {
            snprintf(buf, cap, "GraalVM native-image%s%s%s%s, %u classes, %u string literals",
                     g->vm_version[0] ? ", Java " : "", g->vm_version, g->is_dll ? ", shared library" : "",
                     g->heap_size ? "" : " (no image heap)", g->hub_count, g->str_count);
        }
        return buf;
    }
    return nullptr;
}
