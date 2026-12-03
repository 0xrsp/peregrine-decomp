// ELF relocatable objects (.o, Linux .ko): SHF_ALLOC sections are laid out in section order (aligned) at a base
// (0x10000 unless overridden), followed by a synthetic GOT, COMMON symbols and an "extern" area with one slot per
// undefined symbol. Relocations are applied against that layout so branches and data references resolve; absolute
// pointer-sized ones become pointer sites, undefined symbols become imports at their extern slots (calls to them
// read like calls through an import table).
#include "fmt/elf_internal.h"
#include <windows.h>
#include <stdio.h>

static constexpr u64 DEFAULT_BASE = 0x10000;
static constexpr u64 MAX_OBJ_SIZE = 1 * GiB;
static constexpr u32 MAX_SYMS = 1u << 24;
static constexpr u32 MAX_RELOCS = 1u << 22;

namespace {
struct RelLayout {
    Rva* sec_rva;                   // per section, RVA_NONE when not laid out
    u64* sym_va;                    // per symbol
    u32* got_slot;                  // per symbol: GOT / extern slot RVA used by GOT relocations, RVA_NONE if none
    u8* sym_mapped;
    u32 nsyms;
    View symtab, strtab, shndx;
    u32 symtab_idx;
    Rva got, common, ext;           // area starts
    u32 got_n, common_size, ext_n;
};
}  // namespace

static bool is_got_reloc(Arch arch, u32 type) {
    if (arch == ARCH_X64) return type == 3 || type == 9 || type == 41 || type == 42 || type == 27 || type == 28;
    return type == 3 || type == 43;
}

static bool needs_got_base(Arch arch, u32 type) {
    if (arch == ARCH_X64) return type == 25 || type == 26 || type == 29 || is_got_reloc(arch, type);
    return type == 9 || type == 10 || is_got_reloc(arch, type);
}

static u32 sym_shndx(const RelLayout* L, u32 i, const ElfSym& s) {
    if (s.shndx != SHN_XINDEX) return s.shndx;
    return L->shndx.p ? rd_u32(L->shndx, (u64)i * 4) : SHN_UNDEF;
}

// Calls fn(rel_section_index, target_section_index, rela) for every relocation section of a laid-out section.
template <class Fn> static void for_rel_sections(const ElfCtx* c, const RelLayout* L, Fn fn) {
    for (u32 i = 1; i < c->shnum; ++i) {
        const ElfSh& s = c->sh[i];
        if (s.type != SHT_RELA && s.type != SHT_REL) continue;
        if (s.info >= c->shnum || L->sec_rva[s.info] == RVA_NONE || s.link != L->symtab_idx) continue;
        fn(i, s.info, s.type == SHT_RELA);
    }
}

static u32 pow2_align(u64 a) {
    if (a <= 1 || (a & (a - 1))) return 1;
    return a > 4096 ? 4096 : (u32)a;
}

static bool layout(ElfCtx* c, RelLayout* L, char* err, u32 err_cap) {
    Image* img = c->img;
    u64 cur = 0;
    const u64 limit = ld_span_limit(c->file.n), max_size = limit < MAX_OBJ_SIZE ? limit : MAX_OBJ_SIZE;
    u32 dropped = 0;
    for (u32 i = 1; i < c->shnum; ++i) {
        const ElfSh& s = c->sh[i];
        if (!(s.flags & SHF_ALLOC) || !s.size || s.type == SHT_NULL || s.type == SHT_GROUP) continue;
        const u64 at = ((cur + pow2_align(s.align) - 1) & ~(u64)(pow2_align(s.align) - 1));
        if (s.size > max_size || at + s.size > max_size) { ++dropped; continue; }
        L->sec_rva[i] = (Rva)at;
        cur = at + s.size;
    }
    if (dropped) img_warn(img, "%u sections beyond 0x%llX bytes not laid out", dropped, (unsigned long long)max_size);

    // Symbols: undefined -> extern slots, COMMON -> common area, GOT relocations -> GOT slots.
    bool got_base = false;
    u32 rel_scanned = 0;
    for_rel_sections(c, L, [&](u32 r, u32, bool rela) {
        if (rel_scanned >= MAX_RELOCS) return;
        const View tab = elf_section_view(c, r);
        const u64 n = tab.n / elf_rel_size(c, rela);
        for (u64 k = 0; k < n && rel_scanned < MAX_RELOCS; ++k, ++rel_scanned) {
            ElfRel rel;
            if (!elf_read_rel(c, tab, k, rela, &rel)) break;
            if (needs_got_base(img->arch, rel.type)) got_base = true;
            if (is_got_reloc(img->arch, rel.type) && rel.sym < L->nsyms) L->got_slot[rel.sym] = 0;     // mark
        }
    });
    u32 common_align = 16;
    u64 common = 0;
    for (u32 i = 1; i < L->nsyms; ++i) {
        ElfSym s;
        if (!elf_read_sym(c, L->symtab, i, &s)) break;
        const u32 shndx = sym_shndx(L, i, s);
        const char* name = view_str(L->strtab, s.name, 4096);
        if (shndx == SHN_UNDEF && name && name[0]) {
            ++L->ext_n;
            L->got_slot[i] = RVA_NONE;               // undefined: the extern slot doubles as its GOT entry
        } else if (shndx == SHN_COMMON) {
            const u32 a = pow2_align(s.value);
            if (a > common_align) common_align = a;
            const u64 size = s.size < (1u << 26) ? s.size : (1u << 26);
            common = ((common + a - 1) & ~(u64)(a - 1)) + size;
        }
        if (L->got_slot[i] == 0) ++L->got_n;
    }
    if (got_base && !L->got_n) L->got_n = 1;
    cur = (cur + 15) & ~15ull;
    L->got = (Rva)cur;
    cur += (u64)L->got_n * c->ptr;
    cur = (cur + common_align - 1) & ~(u64)(common_align - 1);
    L->common = (Rva)cur;
    L->common_size = (u32)common;
    cur += common;
    cur = (cur + 15) & ~15ull;
    L->ext = (Rva)cur;
    cur += (u64)L->ext_n * c->ptr;
    if (cur > max_size) {
        snprintf(err, err_cap, "object too large to lay out");
        return false;
    }

    const u64 base = c->opts && c->opts->has_base ? c->opts->base : DEFAULT_BASE;
    if (img->arch == ARCH_X86 && base + cur > 0xFFFFFFFFull) {
        snprintf(err, err_cap, "base 0x%llX leaves no room for the object", (unsigned long long)base);
        return false;
    }
    img->base = base;
    img->mem_size = ld_align_up((u32)cur, 4096);
    if (!img->mem_size) img->mem_size = 4096;
    img->mem = (u8*)VirtualAlloc(nullptr, img->mem_size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!img->mem) {
        snprintf(err, err_cap, "out of memory for a 0x%X byte object", img->mem_size);
        return false;
    }

    Vec<Segment> segs = {};
    for (u32 i = 1; i < c->shnum; ++i) {
        if (L->sec_rva[i] == RVA_NONE) continue;
        const ElfSh& s = c->sh[i];
        const View d = elf_section_view(c, i);
        if (d.p) memcpy(img->mem + L->sec_rva[i], d.p, d.n);
        else if (s.type != SHT_NOBITS) img_warn(img, "section %s outside the file", elf_sec_name(c, i));
        if (c->info->sections) c->info->sections[i].rva = L->sec_rva[i];
        Segment* g = vec_push(&segs);
        if (!g) break;
        g->rva = L->sec_rva[i];
        g->vsize = (u32)s.size;
        g->file_off = d.p ? (u32)s.offset : 0;
        g->file_size = (u32)d.n;
        g->flags = SEG_READ | ((s.flags & SHF_WRITE) ? SEG_WRITE : 0) |
                   ((s.flags & SHF_EXECINSTR) && d.p ? SEG_EXEC | SEG_CODE : s.type == SHT_NOBITS ? SEG_UDATA : SEG_IDATA);
        seg_set_name(g, elf_sec_name(c, i));
    }
    auto synth = [&](Rva rva, u64 size, u32 flags, const char* name) {
        if (!size) return;
        Segment* g = vec_push(&segs);
        if (!g) return;
        g->rva = rva;
        g->vsize = (u32)size;
        g->flags = flags;
        seg_set_name(g, name);
    };
    synth(L->got, (u64)L->got_n * c->ptr, SEG_READ | SEG_IDATA, ".got");
    synth(L->common, L->common_size, SEG_READ | SEG_WRITE | SEG_UDATA, "COMMON");
    synth(L->ext, (u64)L->ext_n * c->ptr, SEG_READ | SEG_IDATA, "extern");
    img->segs = arena_push_array<Segment>(c->arena, segs.count ? segs.count : 1);
    if (img->segs && segs.count) {
        memcpy(img->segs, segs.data, (size_t)segs.count * sizeof(Segment));
        img->seg_count = segs.count;
    }
    vec_free(&segs);
    return true;
}

// Symbol addresses, GOT slot contents, imports and image symbols.
static void resolve_symbols(ElfCtx* c, RelLayout* L) {
    Image* img = c->img;
    u32 ext_i = 0, got_i = 0;
    u64 common = 0;
    for (u32 i = 1; i < L->nsyms; ++i) {
        ElfSym s;
        if (!elf_read_sym(c, L->symtab, i, &s)) break;
        const u32 shndx = sym_shndx(L, i, s);
        const char* name = view_str(L->strtab, s.name, 4096);
        const u8 type = s.info & 15, bind = s.info >> 4;
        u64 va = 0;
        bool mapped = false;
        if (shndx == SHN_UNDEF) {
            if (name && name[0]) {
                const Rva slot = L->ext + ext_i++ * c->ptr;
                va = img->base + slot;
                L->got_slot[i] = slot;
                Import im = {};
                im.iat = slot;
                im.dll = "";
                im.name = name;
                vec_push(&c->imports, im);
            }
        } else if (shndx == SHN_COMMON) {
            const u32 a = pow2_align(s.value);
            common = (common + a - 1) & ~(u64)(a - 1);
            va = img->base + L->common + common;
            common += s.size < (1u << 26) ? s.size : (1u << 26);
            mapped = true;
        } else if (shndx == SHN_ABS) {
            va = s.value;
        } else if (shndx < c->shnum && L->sec_rva[shndx] != RVA_NONE) {
            va = img->base + L->sec_rva[shndx] + s.value;
            mapped = s.value <= c->sh[shndx].size;
        }
        L->sym_va[i] = va;
        L->sym_mapped[i] = mapped;
        if (L->got_slot[i] == 0 && shndx != SHN_UNDEF) {          // GOT entry of a defined symbol
            const Rva slot = L->got + got_i++ * c->ptr;
            L->got_slot[i] = slot;
            elf_write(img, slot, va, c->ptr);
            vec_push(&c->relocs, slot);
        }
        if (!mapped || type == STT_SECTION || type == STT_FILE || type == STT_TLS) continue;
        const Rva rva = (Rva)(va - img->base);
        const bool global = bind != STB_LOCAL;
        u8 kind = ISYM_LABEL;
        if (type == STT_FUNC || type == STT_GNU_IFUNC) kind = ISYM_FUNC;
        else if (type == STT_OBJECT || type == STT_COMMON || shndx == SHN_COMMON) kind = ISYM_DATA;
        else if (global && image_is_exec(img, rva)) kind = ISYM_FUNC;
        elf_add_sym(c, rva, (u32)s.size, name, kind, global);
    }
    if (L->got_n && img->arch == ARCH_X86) elf_add_sym(c, L->got, 0, "_GLOBAL_OFFSET_TABLE_", ISYM_DATA, false);
    if (L->got_n) c->info->got = L->got;
}

static bool write_sized(Image* img, Rva at, u64 v, u32 width) { return elf_write(img, at, v, width); }

static void apply_relocs(ElfCtx* c, RelLayout* L) {
    Image* img = c->img;
    const bool x64 = img->arch == ARCH_X64;
    const u64 GOT = img->base + L->got;
    u32 bad = 0, total = 0;
    bool truncated = false;
    Vec<ObjFixup> fixups = {};
    for_rel_sections(c, L, [&](u32 r, u32 t, bool rela) {
        if (total >= MAX_RELOCS) { truncated = true; return; }
        const View tab = elf_section_view(c, r);
        const u64 n = tab.n / elf_rel_size(c, rela);
        const ElfSh& ts = c->sh[t];
        for (u64 k = 0; k < n; ++k) {
            if (total >= MAX_RELOCS) { truncated = true; break; }
            ++total;
            ElfRel rel;
            if (!elf_read_rel(c, tab, k, rela, &rel)) break;
            ++c->info->reloc_count;
            u32 width = 0;
            bool pc = false, ptr_site = false;
            u8 what = 0;                // 0: S, 1: GOT slot, 2: GOT base, 3: S - GOT, 4: slot - GOT, 5: size
            if (x64) {
                switch (rel.type) {
                    case 0: continue;
                    case 1: width = 8; ptr_site = true; break;
                    case 2: case 4: width = 4; pc = true; break;
                    case 10: case 11: width = 4; break;
                    case 24: width = 8; pc = true; break;
                    case 9: case 41: case 42: width = 4; pc = true; what = 1; break;
                    case 28: width = 8; pc = true; what = 1; break;
                    case 3: width = 4; what = 4; break;
                    case 27: width = 8; what = 4; break;
                    case 26: width = 4; pc = true; what = 2; break;
                    case 29: width = 8; pc = true; what = 2; break;
                    case 25: width = 8; what = 3; break;
                    case 12: width = 2; break;
                    case 13: width = 2; pc = true; break;
                    case 14: width = 1; break;
                    case 15: width = 1; pc = true; break;
                    case 32: width = 4; what = 5; break;
                    case 33: width = 8; what = 5; break;
                    case 16: case 17: case 18: case 19: case 20: case 21: case 22: case 23: case 34: case 35: continue;  // TLS
                    default: ++c->info->reloc_unsupported; continue;
                }
            } else {
                switch (rel.type) {
                    case 0: continue;
                    case 1: width = 4; ptr_site = true; break;
                    case 2: case 4: width = 4; pc = true; break;
                    case 3: case 43: width = 4; what = 4; break;
                    case 9: width = 4; what = 3; break;
                    case 10: width = 4; pc = true; what = 2; break;
                    case 20: width = 2; break;
                    case 21: width = 2; pc = true; break;
                    case 22: width = 1; break;
                    case 23: width = 1; pc = true; break;
                    case 14: case 15: case 16: case 17: case 18: case 19: case 24: case 25: case 26: case 27: case 28:
                    case 29: case 30: case 31: case 32: case 33: case 34: case 35: case 36: case 37: case 39: case 40: case 41:
                        continue;                                           // TLS
                    default: ++c->info->reloc_unsupported; continue;
                }
            }
            if (rel.offset > ts.size || width > ts.size - rel.offset || rel.sym >= L->nsyms) { ++bad; continue; }
            const Rva P = L->sec_rva[t] + (Rva)rel.offset;
            i64 A = rel.addend;
            if (!rela) {                                // implicit addend, sign-extended
                if (width == 4) { i32 v; memcpy(&v, img->mem + P, 4); A = v; }
                else if (width == 8) { i64 v; memcpy(&v, img->mem + P, 8); A = v; }
                else if (width == 2) { i16 v; memcpy(&v, img->mem + P, 2); A = v; }
                else { A = (i8)img->mem[P]; }
            }
            u64 S = L->sym_va[rel.sym];
            switch (what) {
                case 1: case 4:
                    if (L->got_slot[rel.sym] == RVA_NONE) { ++bad; continue; }
                    S = img->base + L->got_slot[rel.sym];
                    if (what == 4) S -= GOT;
                    break;
                case 2: S = GOT; break;
                case 3: S -= GOT; break;
                case 5: {
                    ElfSym s;
                    S = elf_read_sym(c, L->symtab, rel.sym, &s) ? s.size : 0;
                    break;
                }
                default: break;
            }
            u64 v = S + (u64)A;
            if (pc) v -= img->base + P;
            write_sized(img, P, v, width);
            if (ptr_site && (L->sym_mapped[rel.sym] || (L->sym_va[rel.sym] >= img->base && L->sym_va[rel.sym] - img->base < img->mem_size)))
                vec_push(&c->relocs, P);
            const u64 T = L->sym_va[rel.sym];
            vec_push(&fixups, ObjFixup{ P, what == 0 && L->sym_mapped[rel.sym] && T >= img->base && T - img->base < img->mem_size
                                               ? (Rva)(T - img->base) : RVA_NONE, (u8)width, (u8)pc });
        }
    });
    ld_set_fixups(img, c->arena, &fixups);
    if (truncated) img_warn(img, "relocations truncated at %u", MAX_RELOCS);
    if (bad) img_warn(img, "%u malformed relocations", bad);
    if (c->info->reloc_unsupported) img_warn(img, "%u relocations of unsupported types", c->info->reloc_unsupported);
}

bool elf_load_rel(ElfCtx* c, char* err, u32 err_cap) {
    Image* img = c->img;
    RelLayout L = {};
    for (u32 i = 1; i < c->shnum; ++i)
        if (c->sh[i].type == SHT_SYMTAB) { L.symtab_idx = i; break; }
    if (L.symtab_idx) {
        L.symtab = elf_section_view(c, L.symtab_idx);
        const u32 link = c->sh[L.symtab_idx].link;
        if (link < c->shnum) L.strtab = elf_section_view(c, link);
        const u64 n = L.symtab.n / elf_sym_size(c);
        L.nsyms = n > MAX_SYMS ? MAX_SYMS : (u32)n;
        c->info->symtab_count = L.nsyms;
        for (u32 i = 1; i < c->shnum; ++i)
            if (c->sh[i].type == SHT_SYMTAB_SHNDX && c->sh[i].link == L.symtab_idx) L.shndx = elf_section_view(c, i);
    }
    L.sec_rva = arena_push_array<Rva>(c->arena, c->shnum ? c->shnum : 1);
    L.sym_va = arena_push_array<u64>(c->arena, L.nsyms ? L.nsyms : 1);
    L.got_slot = arena_push_array<u32>(c->arena, L.nsyms ? L.nsyms : 1);
    L.sym_mapped = arena_push_array<u8>(c->arena, L.nsyms ? L.nsyms : 1);
    if (!L.sec_rva || !L.sym_va || !L.got_slot || !L.sym_mapped) {
        snprintf(err, err_cap, "out of memory");
        return false;
    }
    memset(L.sec_rva, 0xFF, (size_t)(c->shnum ? c->shnum : 1) * sizeof(Rva));
    memset(L.got_slot, 0xFF, (size_t)(L.nsyms ? L.nsyms : 1) * sizeof(u32));
    if (!layout(c, &L, err, err_cap)) return false;
    resolve_symbols(c, &L);
    apply_relocs(c, &L);

    for (u32 i = 1; i < c->shnum; ++i) {
        if (L.sec_rva[i] == RVA_NONE) continue;
        const ElfSh& s = c->sh[i];
        if (!strcmp(elf_sec_name(c, i), ".eh_frame")) elf_eh_frame_starts(c, L.sec_rva[i], s.size);
        if (s.type == SHT_INIT_ARRAY || s.type == SHT_FINI_ARRAY || s.type == SHT_PREINIT_ARRAY) {
            for (u64 off = 0; off + c->ptr <= s.size && off < (1u << 20) && c->starts.count < MAX_RELOCS; off += c->ptr) {
                if (L.sec_rva[i] + off + c->ptr > img->mem_size) break;
                u64 va = 0;
                memcpy(&va, img->mem + L.sec_rva[i] + off, c->ptr);
                const Rva r = image_rva(img, va);
                if (r != RVA_NONE && image_is_exec(img, r)) vec_push(&c->starts, r);
            }
        }
    }
    return true;
}
