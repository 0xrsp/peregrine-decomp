// Itanium C++ ABI exception tables (ELF / Mach-O): .eh_frame FDEs with an LSDA (.gcc_except_table) through the
// dbg/dwarf CFI parser. Landing pads are reached only by the unwinder: every round they are seeded as code linked to
// the function of their FDE (ChunkLink), so they are claimed by it instead of becoming orphans. eh_build turns the
// call sites into EhFunc (kind EHK_ITANIUM) + EhCallSite + EhCatch records; catch types are typeinfo addresses
// (import slots for types of other libraries: the type pointer is indirect through the GOT).
#include "analysis/internal.h"
#include "core/sort.h"
#include "dbg/dwarf/cfi.h"
#include "fmt/elf.h"
#include "fmt/macho.h"
#include <stdlib.h>

struct ItaniumEh {                  // DepthState.itanium (declared in depth_internal.h)
    DwarfSections secs;
    Cfi cfi;
    bool ok;
};

namespace {

// Indirect pointers (personality, catch types through the GOT): the slot's value, or false for an import slot so
// the parser keeps the slot address (named after the import).
bool read_image(void* user, u64 va, u8* out, u32 size) {
    const Builder* b = (const Builder*)user;
    const Rva rva = image_rva(b->img, va);
    if (rva == RVA_NONE || rva >= b->img->mem_size || b->img->mem_size - rva < size) return false;
    const Symbol* s = program_symbol_at(b->prog, rva);
    if (s && s->kind == SYM_IMPORT) return false;
    memcpy(out, b->img->mem + rva, size);
    return true;
}

void set_section(DwSection* s, const Image* img, Rva rva, u64 size) {
    if (rva == RVA_NONE || rva >= img->mem_size || !size) return;
    if (size > img->mem_size - rva) size = img->mem_size - rva;
    s->data = img->mem + rva;
    s->size = size;
    s->addr = img->base + rva;
}

ItaniumEh* tables(Builder* b) {
    DepthState* d = &b->d;
    if (d->itanium) return d->itanium->ok ? d->itanium : nullptr;
    ItaniumEh* it = (ItaniumEh*)calloc(1, sizeof(ItaniumEh));
    if (!it) return nullptr;
    d->itanium = it;
    const Image* img = b->img;
    DwarfSections* s = &it->secs;
    s->container = img->macho ? DWC_MACHO : DWC_ELF;
    s->addr_size = img->arch == ARCH_X64 ? 8 : 4;
    s->image_base = img->base;
    if (const ElfInfo* e = img->elf) {
        for (u32 i = 0; i < e->section_count; ++i) {
            const ElfSection& sec = e->sections[i];
            if (sec.rva == RVA_NONE) continue;
            if (!strcmp(sec.name, ".eh_frame")) set_section(&s->sec[DWS_EH_FRAME], img, sec.rva, sec.size);
            else if (!strcmp(sec.name, ".gcc_except_table")) set_section(&s->sec[DWS_EXCEPT_TABLE], img, sec.rva, sec.size);
        }
    } else if (const MachoInfo* m = img->macho) {
        if (m->eh_frame != RVA_NONE) set_section(&s->sec[DWS_EH_FRAME], img, m->eh_frame, m->eh_frame_size);
        for (u32 i = 0; i < m->sect_count; ++i)
            if (!strcmp(m->sects[i].sectname, "__gcc_except_tab")) set_section(&s->sec[DWS_EXCEPT_TABLE], img, m->sects[i].rva, m->sects[i].size);
    }
    if (!s->sec[DWS_EH_FRAME].data || !s->sec[DWS_EXCEPT_TABLE].data) return nullptr;      // no LSDAs to read
    it->ok = cfi_parse(&it->cfi, s, read_image, b);
    return it->ok ? it : nullptr;
}

u32 func_starting(const Builder* b, Rva start) {
    u32 lo = 0, hi = b->funcs.count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (b->funcs.data[mid].start < start) lo = mid + 1;
        else hi = mid;
    }
    return lo < b->funcs.count && b->funcs.data[lo].start == start ? lo : NONE;
}

u32 func_owning(const Builder* b, Rva rva) {
    u32 lo = 0, hi = b->insns.count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (b->insns.data[mid].rva < rva) lo = mid + 1;
        else hi = mid;
    }
    if (lo >= b->insns.count || b->insns.data[lo].rva != rva) return NONE;
    return b->blocks.data[b->insns.data[lo].block].func;
}

}  // namespace

u32 itanium_eh_seed(Builder* b) {
    DepthState* d = &b->d;
    if (d->eh_x64_seeded) return 0;             // once per round (the flag is reset by discover)
    d->eh_x64_seeded = true;
    const ItaniumEh* it = tables(b);
    if (!it) return 0;
    const Image* img = b->img;
    const Cfi& c = it->cfi;
    const u32 before = b->work.count;
    for (u32 i = 0; i < c.fde_count; ++i) {
        const CfiFde& f = c.fdes[i];
        if (f.lsda_id == CFI_NONE) continue;
        const Rva parent = image_rva(img, f.lo);
        if (parent == RVA_NONE) continue;
        const Lsda& l = c.lsdas[f.lsda_id];
        for (u32 s = 0; s < l.site_count; ++s) {
            const LsdaSite& site = c.lsda_sites[l.first_site + s];
            const Rva lp = site.landing_pad ? image_rva(img, site.landing_pad) : RVA_NONE;
            if (lp == RVA_NONE || !image_is_exec(img, lp)) continue;
            vec_push(&d->links, ChunkLink{ lp, parent });
            vec_push(&d->not_funcs, lp);
            if (!(b->bytes[lp] & (BF_CODE | BF_CODE_TAIL | BF_DATA))) push_work(b, lp);
        }
    }
    Vec<Rva>* nf = &d->not_funcs;
    if (nf->count > 1) {
        Rva* tmp = (Rva*)malloc((size_t)nf->count * sizeof(Rva));
        if (tmp) radix_sort_u32(nf->data, tmp, nf->count);
        free(tmp);
        vec_unique(nf);
    }
    return b->work.count - before;
}

bool itanium_eh_build(Builder* b) {
    const ItaniumEh* it = tables(b);
    if (!it) return true;
    DepthState* d = &b->d;
    const Image* img = b->img;
    const Cfi& c = it->cfi;
    for (u32 i = 0; i < c.fde_count; ++i) {
        const CfiFde& fde = c.fdes[i];
        if (fde.lsda_id == CFI_NONE) continue;
        const Rva lo = image_rva(img, fde.lo);
        u32 fi = lo == RVA_NONE ? NONE : func_starting(b, lo);
        if (fi == NONE && lo != RVA_NONE) fi = func_owning(b, lo);
        if (fi == NONE) continue;
        const Lsda& l = c.lsdas[fde.lsda_id];
        EhFunc f = {};
        f.func = b->funcs.data[fi].start;
        const CfiCie& cie = c.cies[fde.cie];
        f.handler = cie.personality ? image_rva(img, cie.personality) : RVA_NONE;
        f.data = image_rva(img, l.addr);
        f.kind = EHK_ITANIUM;
        f.first_site = d->eh_sites_it.count;
        for (u32 s = 0; s < l.site_count; ++s) {
            const LsdaSite& ls = c.lsda_sites[l.first_site + s];
            EhCallSite cs = {};
            cs.begin = image_rva(img, ls.start);
            cs.end = image_rva(img, ls.end);
            cs.landing_pad = ls.landing_pad ? image_rva(img, ls.landing_pad) : RVA_NONE;
            cs.first_catch = d->eh_catches.count;
            cs.cleanup = ls.action == CFI_NONE && cs.landing_pad != RVA_NONE;
            for (u32 a = ls.action, guard = 0; a != CFI_NONE && a < c.lsda_action_count && guard < 64; a = c.lsda_actions[a].next, ++guard) {
                const LsdaAction& act = c.lsda_actions[a];
                if (act.filter == 0) { cs.cleanup = 1; continue; }
                if (act.filter < 0) continue;                  // exception specification
                const u64 type = act.type < c.lsda_type_count ? c.lsda_types[act.type] : 0;
                EhCatch ca = {};
                ca.type_desc = type ? image_rva(img, type) : RVA_NONE;
                ca.catch_obj = (i32)act.filter;
                ca.handler = cs.landing_pad;
                ca.continuation = RVA_NONE;
                vec_push(&d->eh_catches, ca);
            }
            cs.catch_count = d->eh_catches.count - cs.first_catch;
            vec_push(&d->eh_sites_it, cs);
            if (cs.landing_pad != RVA_NONE && cs.landing_pad != f.func)
                vec_push(&d->eh_funclets, EhFunclet{ cs.landing_pad, f.func, (u8)(cs.catch_count ? EHF_CATCH : EHF_UNWIND) });
        }
        f.site_count = d->eh_sites_it.count - f.first_site;
        vec_push(&d->eh_funcs, f);
    }
    return true;
}

void itanium_eh_free(DepthState* d) {
    if (!d->itanium) return;
    if (d->itanium->ok) cfi_free(&d->itanium->cfi);
    free(d->itanium);
    d->itanium = nullptr;
}
