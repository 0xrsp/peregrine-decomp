// Itanium C++ ABI passes (ELF): RTTI classes / hierarchies / vtables (with and without symbols, static and through
// imports of the C++ runtime) and LSDA exception tables with landing pads claimed by their functions.
#include "test.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

// Address of a symbol in an llvm-nm dump of the unstripped build, ~0 if missing.
u64 nm_addr(const char* nm_file, const char* name) {
    char path[1024], line[1024];
    FILE* f = fopen(fixture_path(nm_file, path, sizeof(path)), "rb");
    if (!f) return ~0ull;
    u64 found = ~0ull;
    while (fgets(line, sizeof(line), f)) {
        char* tok[4];
        u32 n = 0;
        for (char* p = strtok(line, " \r\n"); p && n < 4; p = strtok(nullptr, " \r\n")) tok[n++] = p;
        if (n >= 3 && !strcmp(tok[n - 1], name)) { found = _strtoui64(tok[0], nullptr, 16); break; }
    }
    fclose(f);
    return found;
}

const RttiClass* class_named(const Analysis* a, const char* display) {
    for (u32 i = 0; i < a->rtti.class_count; ++i)
        if (a->rtti.classes[i].display && !strcmp(a->rtti.classes[i].display, display)) return &a->rtti.classes[i];
    return nullptr;
}

const Vtable* vtable_named(const Analysis* a, const char* display) {
    for (u32 i = 0; i < a->rtti.vtable_count; ++i)
        if (a->rtti.vtables[i].display && !strcmp(a->rtti.vtables[i].display, display)) return &a->rtti.vtables[i];
    return nullptr;
}

struct CppFixture {
    const char* file;
    const char* nm;             // unstripped build (symbol addresses)
    bool x64;
};

const CppFixture CPP_FIXTURES[] = {
    { "elf_cpp_x64.elf", "elf_cpp_x64.elf.nm.txt", true },
    { "elf_cpp_x64_strip.elf", "elf_cpp_x64.elf.nm.txt", true },
    { "elf_cpp_x86_strip.elf", "elf_cpp_x86.elf.nm.txt", false },
    { "libfxcpp_x64.so", "libfxcpp_x64.so.nm.txt", true },
    { "libfxcpp_x86.so", "libfxcpp_x86.so.nm.txt", false },
};

}  // namespace

TEST(test_itanium_rtti_eh, "itanium rtti / eh") {
    for (const CppFixture& fx : CPP_FIXTURES) {
        char path[1024], err[256];
        wchar_t w[1024];
        wide_from_utf8(w, 1024, fixture_path(fx.file, path, sizeof(path)));
        Program p;
        if (!program_open(&p, w, err, sizeof(err))) { CHECKF(false, "%s: %s", fx.file, err); continue; }
        Analysis a;
        if (!analysis_run(&p, &a, nullptr)) { CHECKF(false, "%s: analysis failed", fx.file); program_close(&p); continue; }
        const char* f = fx.file;
        CHECKF(a.rtti.class_count == 6 && a.rtti.vtable_count == 4, "%s: %u classes, %u vtables", f, a.rtti.class_count,
               a.rtti.vtable_count);
        const RttiClass* both = class_named(&a, "FxBoth");
        CHECKF(both && both->base_count == 3 && a.rtti.classes[a.rtti.bases[both->first_base + 2].cls].display &&
               !strcmp(a.rtti.classes[a.rtti.bases[both->first_base + 2].cls].display, "FxMixin") &&
               a.rtti.bases[both->first_base + 2].mdisp == (fx.x64 ? 16 : 12), "%s: FxBoth bases", f);
        const Vtable* sec = vtable_named(&a, "FxBoth::vtable{for FxMixin}");
        CHECKF(sec && sec->slot_count == 3 && sec->offset == (fx.x64 ? 16u : 12u), "%s: secondary vtable", f);
        const Vtable* circle = vtable_named(&a, "FxCircle::vtable");
        if (circle) {
            const u32 ptr = fx.x64 ? 8 : 4;
            u64 va = 0;
            image_read_ptr(&p.img, circle->rva + 2 * ptr, &va);           // slot 2: FxCircle::area
            const Rva area = image_rva(&p.img, va);
            CHECKF(area == image_rva(&p.img, nm_addr(fx.nm, "_ZNK8FxCircle4areaEv")) && an_func_at(&a, area) != NONE,
                   "%s: vtable slot not a function", f);
        } else {
            CHECKF(false, "%s: FxCircle::vtable missing", f);
        }
        // EH: fx_catches catches FxError and (...); fx_cleanup has a cleanup pad; pads belong to their function.
        const Rva catches = image_rva(&p.img, nm_addr(fx.nm, "_Z10fx_catchesi"));
        const Rva cleanup = image_rva(&p.img, nm_addr(fx.nm, "_Z10fx_cleanupiPi"));
        const EhFunc* e = catches == RVA_NONE ? nullptr : an_eh_of(&a, catches);
        bool typed = false, any = false, pad_owned = false;
        for (u32 s = 0; e && s < e->site_count; ++s) {
            const EhCallSite& cs = a.eh.sites[e->first_site + s];
            for (u32 c = 0; c < cs.catch_count; ++c) {
                const EhCatch& ca = a.eh.catches[cs.first_catch + c];
                if (ca.type_desc == RVA_NONE) any = true;
                for (u32 k = 0; k < a.rtti.class_count; ++k)
                    typed |= a.rtti.classes[k].type_desc == ca.type_desc && !strcmp(a.rtti.classes[k].display, "FxError");
            }
            if (cs.landing_pad != RVA_NONE) {
                const u32 fi = an_func_containing(&a, cs.landing_pad);
                pad_owned = fi != NONE && a.funcs[fi].start == catches;
            }
        }
        CHECKF(e && e->kind == EHK_ITANIUM && typed && any && pad_owned, "%s: fx_catches EH (eh %d typed %d any %d pad %d)", f,
               e != nullptr, typed, any, pad_owned);
        const EhFunc* g = cleanup == RVA_NONE ? nullptr : an_eh_of(&a, cleanup);
        bool clean = false;
        for (u32 s = 0; g && s < g->site_count; ++s) clean |= a.eh.sites[g->first_site + s].cleanup != 0;
        CHECKF(clean, "%s: fx_cleanup cleanup landing pad", f);
        if (fx.x64 && strstr(f, ".elf")) {          // unbounded absolute table, no relocations (elf_cppabi.c)
            bool table = false;
            for (u32 i = 0; i < a.switch_count; ++i) table |= a.switches[i].count == 3 && !a.switches[i].bounded && a.switches[i].kind == SWK_ABS;
            CHECKF(table, "%s: unbounded absolute jump table not recovered", f);
        }
        analysis_free(&a);
        program_close(&p);
    }
}
