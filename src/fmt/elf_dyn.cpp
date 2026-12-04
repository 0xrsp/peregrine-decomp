// ELF executables / shared objects after layout: PT_DYNAMIC (needed libraries, init / fini seeds, symbol
// versions), dynamic symbols (exports), dynamic relocations (pointer sites, imports, ifunc resolvers), PLT stubs
// named name@plt, .symtab symbols, and main() found through the _start -> __libc_start_main call.
#include "fmt/elf_internal.h"
#include "arch/x86.h"
#include <stdio.h>
#include <stdlib.h>

enum : u64 {
    DT_NULL = 0, DT_NEEDED = 1, DT_PLTRELSZ = 2, DT_PLTGOT = 3, DT_HASH = 4, DT_STRTAB = 5, DT_SYMTAB = 6, DT_RELA = 7,
    DT_RELASZ = 8, DT_STRSZ = 10, DT_INIT = 12, DT_FINI = 13, DT_SONAME = 14, DT_RPATH = 15, DT_REL = 17,
    DT_RELSZ = 18, DT_PLTREL = 20, DT_JMPREL = 23, DT_INIT_ARRAY = 25, DT_FINI_ARRAY = 26, DT_INIT_ARRAYSZ = 27,
    DT_FINI_ARRAYSZ = 28, DT_RUNPATH = 29, DT_PREINIT_ARRAY = 32, DT_PREINIT_ARRAYSZ = 33, DT_RELRSZ = 35, DT_RELR = 36,
    DT_STD_COUNT = 38,
    DT_GNU_HASH = 0x6FFFFEF5, DT_VERSYM = 0x6FFFFFF0, DT_FLAGS_1 = 0x6FFFFFFB, DT_VERDEF = 0x6FFFFFFC,
    DT_VERDEFNUM = 0x6FFFFFFD, DT_VERNEED = 0x6FFFFFFE, DT_VERNEEDNUM = 0x6FFFFFFF,
};

static constexpr u32 MAX_DYNSYMS = 1u << 24;
static constexpr u32 MAX_RELOCS = 1u << 22;
static constexpr u32 MAX_SYMTAB_SYMS = 1u << 22;
static constexpr u32 MAX_STARTS = 1u << 22;
static constexpr u32 MAX_NEEDED = 4096;

namespace {
struct Dyn {
    u64 v[DT_STD_COUNT];
    bool has[DT_STD_COUNT];
    u64 gnu_hash, versym, verdef, verdefnum, verneed, verneednum, flags_1;
    Vec<u64> needed;
};
}  // namespace

static View mem_va(const ElfCtx* c, u64 va, u64 size) {
    const Rva r = image_rva(c->img, va);
    return r == RVA_NONE ? View{ nullptr, 0 } : view_sub(img_view(c->img), r, size);
}

static View mem_va_open(const ElfCtx* c, u64 va) {     // up to the end of the image
    const Rva r = image_rva(c->img, va);
    return r == RVA_NONE ? View{ nullptr, 0 } : view_from(img_view(c->img), r);
}

static u32 find_section(const ElfCtx* c, u32 type) {
    for (u32 i = 1; i < c->shnum; ++i)
        if (c->sh[i].type == type) return i;
    return 0;
}

static bool read_dynamic(ElfCtx* c, Dyn* d) {
    View tab = {};
    for (u32 i = 0; i < c->phnum; ++i) {
        if (c->ph[i].type != PT_DYNAMIC) continue;
        tab = mem_va(c, c->ph[i].vaddr, c->ph[i].memsz ? c->ph[i].memsz : c->ph[i].filesz);
        if (!tab.p && c->ph[i].filesz) tab = view_sub(c->file, c->ph[i].offset, c->ph[i].filesz);
    }
    if (!tab.p) {
        const u32 s = find_section(c, SHT_DYNAMIC);
        if (s) tab = elf_section_view(c, s);
    }
    if (!tab.p) return false;
    const u32 esz = c->is64 ? 16 : 8;
    for (u64 off = 0; off + esz <= tab.n; off += esz) {
        const u64 tag = c->is64 ? rd_u64(tab, off) : rd_u32(tab, off);
        const u64 val = c->is64 ? rd_u64(tab, off + 8) : rd_u32(tab, off + 4);
        if (tag == DT_NULL) break;
        if (tag == DT_NEEDED) { if (d->needed.count < MAX_NEEDED) vec_push(&d->needed, val); }
        else if (tag < DT_STD_COUNT) { d->v[tag] = val; d->has[tag] = true; }
        else if (tag == DT_GNU_HASH) d->gnu_hash = val;
        else if (tag == DT_VERSYM) d->versym = val;
        else if (tag == DT_VERDEF) d->verdef = val;
        else if (tag == DT_VERDEFNUM) d->verdefnum = val;
        else if (tag == DT_VERNEED) d->verneed = val;
        else if (tag == DT_VERNEEDNUM) d->verneednum = val;
        else if (tag == DT_FLAGS_1) d->flags_1 = val;
    }
    return true;
}

// Number of dynamic symbols from DT_HASH (nchain) or DT_GNU_HASH (highest chain end): needed when the section
// headers are gone.
static u32 dynsym_count_from_hash(const ElfCtx* c, const Dyn* d) {
    if (d->has[DT_HASH]) {
        const View h = mem_va(c, d->v[DT_HASH], 8);
        if (h.p) {
            const u32 nchain = rd_u32(h, 4);
            if (nchain) return nchain;
        }
    }
    if (!d->gnu_hash) return 0;
    const View h = mem_va_open(c, d->gnu_hash);
    if (!view_ok(h, 0, 16)) return 0;
    const u32 nbuckets = rd_u32(h, 0), symoffset = rd_u32(h, 4), bloom = rd_u32(h, 8);
    const u64 buckets = 16 + (u64)bloom * c->ptr;
    const u64 chains = buckets + (u64)nbuckets * 4;
    if (!view_ok(h, buckets, (u64)nbuckets * 4)) return 0;
    u64 last = 0;
    for (u32 b = 0; b < nbuckets; ++b) {
        const u32 s = rd_u32(h, buckets + (u64)b * 4);
        if (s > last) last = s;
    }
    if (last < symoffset) return symoffset;
    for (u32 guard = 0; guard < MAX_DYNSYMS && last < MAX_DYNSYMS; ++guard, ++last) {
        const u64 at = chains + (last - symoffset) * 4;
        if (!view_ok(h, at, 4)) return (u32)last;
        if (rd_u32(h, at) & 1) return (u32)(last + 1);
    }
    return (u32)(last < MAX_DYNSYMS ? last : MAX_DYNSYMS);
}

// Version index -> name / library tables from verneed and verdef.
static void load_versions(ElfCtx* c, const Dyn* d) {
    View need = {}, def = {}, need_str = c->dynstr, def_str = c->dynstr;
    u32 need_n = 0, def_n = 0;
    if (const u32 s = find_section(c, SHT_GNU_VERNEED)) {
        need = elf_section_view(c, s);
        need_n = c->sh[s].info;
        if (c->sh[s].link < c->shnum) need_str = elf_section_view(c, c->sh[s].link);
    } else if (d->verneed) {
        need = mem_va_open(c, d->verneed);
        need_n = (u32)d->verneednum;
    }
    if (const u32 s = find_section(c, SHT_GNU_VERDEF)) {
        def = elf_section_view(c, s);
        def_n = c->sh[s].info;
        if (c->sh[s].link < c->shnum) def_str = elf_section_view(c, c->sh[s].link);
    } else if (d->verdef) {
        def = mem_va_open(c, d->verdef);
        def_n = (u32)d->verdefnum;
    }
    if (need_n > 4096) need_n = 4096;
    if (def_n > 4096) def_n = 4096;
    if (!need.p && !def.p) return;
    c->ver_count = 0x8000;
    c->ver_names = arena_push_array<const char*>(c->arena, c->ver_count);
    c->ver_files = arena_push_array<const char*>(c->arena, c->ver_count);
    if (!c->ver_names || !c->ver_files) { c->ver_count = 0; return; }
    u64 off = 0;
    for (u32 i = 0; i < need_n && view_ok(need, off, 16); ++i) {
        const u16 cnt = rd_u16(need, off + 2);
        const char* file = view_str(need_str, rd_u32(need, off + 4), 4096);
        u64 aux = off + rd_u32(need, off + 8);
        for (u32 k = 0; k < cnt && k < 4096 && view_ok(need, aux, 16); ++k) {
            const u16 idx = rd_u16(need, aux + 6) & 0x7FFF;
            c->ver_names[idx] = view_str(need_str, rd_u32(need, aux + 8), 4096);
            c->ver_files[idx] = file;
            const u32 next = rd_u32(need, aux + 12);
            if (!next) break;
            aux += next;
        }
        const u32 next = rd_u32(need, off + 12);
        if (!next) break;
        off += next;
    }
    off = 0;
    for (u32 i = 0; i < def_n && view_ok(def, off, 20); ++i) {
        const u16 flags = rd_u16(def, off + 2), idx = rd_u16(def, off + 4) & 0x7FFF;
        if (!(flags & 1) && rd_u16(def, off + 6))                   // VER_FLG_BASE names the file itself
            c->ver_names[idx] = view_str(def_str, rd_u32(def, off + rd_u32(def, off + 12)), 4096);
        const u32 next = rd_u32(def, off + 16);
        if (!next) break;
        off += next;
    }
}

static const char* dyn_name(const ElfCtx* c, const ElfSym& s) {
    return view_str(c->dynstr, s.name, 4096);
}

static u16 sym_version(const ElfCtx* c, u32 idx) {
    return c->versym.p ? rd_u16(c->versym, (u64)idx * 2) : 1;
}

static const char* make_name(ElfCtx* c, const char* a, const char* sep, const char* b) {
    char tmp[512];
    const int n = snprintf(tmp, sizeof(tmp), "%s%s%s", a, sep, b);
    return arena_strdup(c->arena, tmp, (u64)(n < (int)sizeof(tmp) ? n : (int)sizeof(tmp) - 1));
}

static void load_dynsyms(ElfCtx* c, const Dyn* d) {
    if (const u32 s = find_section(c, SHT_DYNSYM)) {
        c->dynsym = elf_section_view(c, s);
        c->dynsym_count = (u32)(c->dynsym.n / elf_sym_size(c));
        if (c->sh[s].link < c->shnum) c->dynstr = elf_section_view(c, c->sh[s].link);
        if (const u32 v = find_section(c, SHT_GNU_VERSYM)) c->versym = elf_section_view(c, v);
    }
    if (!c->dynsym_count && d->has[DT_SYMTAB]) {
        c->dynsym = mem_va_open(c, d->v[DT_SYMTAB]);
        u32 n = dynsym_count_from_hash(c, d);
        const u64 fit = c->dynsym.n / elf_sym_size(c);
        if (n > fit) n = (u32)fit;
        c->dynsym_count = n;
        if (!c->versym.p && d->versym) c->versym = mem_va(c, d->versym, (u64)n * 2);
    }
    if (!c->dynstr.p && d->has[DT_STRTAB]) c->dynstr = mem_va(c, d->v[DT_STRTAB], d->v[DT_STRSZ]);
    if (!c->dynstr.p && d->has[DT_STRTAB]) c->dynstr = mem_va_open(c, d->v[DT_STRTAB]);
    if (c->dynsym_count > MAX_DYNSYMS) c->dynsym_count = MAX_DYNSYMS;
    c->info->dynsym_count = c->dynsym_count;
    load_versions(c, d);

    // Defined global dynamic symbols are the exports. Non-default versions keep their version in the name.
    for (u32 i = 1; i < c->dynsym_count; ++i) {
        ElfSym s;
        if (!elf_read_sym(c, c->dynsym, i, &s)) break;
        const u8 bind = s.info >> 4, type = s.info & 15, vis = s.other & 3;
        if (s.shndx == SHN_UNDEF || s.shndx == SHN_ABS || (bind != STB_GLOBAL && bind != STB_WEAK && bind != STB_GNU_UNIQUE)) continue;
        if (vis == 1 || vis == 2 || type == STT_TLS || type == STT_SECTION || type == STT_FILE) continue;
        const Rva rva = image_rva(c->img, s.value);
        const char* name = dyn_name(c, s);
        if (rva == RVA_NONE || !name || !name[0]) continue;
        const u16 ver = sym_version(c, i);
        if ((ver & 0x8000) && (ver & 0x7FFF) < c->ver_count && c->ver_names[ver & 0x7FFF])
            name = make_name(c, name, "@", c->ver_names[ver & 0x7FFF]);
        vec_push(&c->exports, Export{ rva, name, nullptr, 0 });
    }
}

// ---- relocations ------------------------------------------------------------------------------------------

namespace {
enum RelKind : u8 { RK_NONE, RK_ABS, RK_ABS32, RK_PC32, RK_RELATIVE, RK_GOT, RK_IRELATIVE, RK_COPY, RK_SKIP, RK_UNKNOWN };
}  // namespace

static u8 rel_kind(const ElfCtx* c, u32 type) {
    if (c->img->arch == ARCH_X64) {
        switch (type) {
            case 0: return RK_NONE;
            case 1: return RK_ABS;              // R_X86_64_64
            case 2: return RK_PC32;
            case 5: return RK_COPY;
            case 6: case 7: return RK_GOT;      // GLOB_DAT, JUMP_SLOT
            case 8: return RK_RELATIVE;
            case 10: case 11: return RK_ABS32;  // 32, 32S
            case 37: return RK_IRELATIVE;
            case 16: case 17: case 18: case 36: return RK_SKIP;    // TLS
            default: return RK_UNKNOWN;
        }
    }
    switch (type) {
        case 0: return RK_NONE;
        case 1: return RK_ABS;                  // R_386_32
        case 2: return RK_PC32;
        case 5: return RK_COPY;
        case 6: case 7: return RK_GOT;          // GLOB_DAT, JMP_SLOT
        case 8: return RK_RELATIVE;
        case 42: return RK_IRELATIVE;
        case 14: case 15: case 35: case 36: case 37: case 41: return RK_SKIP;    // TLS
        default: return RK_UNKNOWN;
    }
}

static void add_import(ElfCtx* c, Rva slot, u32 sym_index, const char* name) {
    Import im = {};
    im.iat = slot;
    im.name = name;
    im.dll = "";
    if (c->info->needed_count == 1) im.dll = c->info->needed[0];
    const u16 ver = sym_version(c, sym_index) & 0x7FFF;
    if (ver >= 2 && ver < c->ver_count) {
        im.version = c->ver_names[ver];
        if (c->ver_files[ver]) im.dll = c->ver_files[ver];
    }
    vec_push(&c->imports, im);
}

// One dynamic relocation. `syms` / `strs` is the symbol table it refers to.
static void apply_dyn_rel(ElfCtx* c, const ElfRel& r, bool rela, View syms, View strs) {
    Image* img = c->img;
    const u8 kind = rel_kind(c, r.type);
    if (kind == RK_NONE) return;
    ++c->info->reloc_count;
    if (kind == RK_SKIP) return;
    if (kind == RK_UNKNOWN) { ++c->info->reloc_unsupported; return; }
    const Rva site = image_rva(img, r.offset);
    const u32 width = kind == RK_ABS32 || kind == RK_PC32 ? 4 : c->ptr;
    if (site == RVA_NONE || width > img->mem_size - site) { ++c->info->reloc_unsupported; return; }
    u64 inplace = 0;
    memcpy(&inplace, img->mem + site, width);
    const u64 A = rela ? (u64)r.addend : inplace;

    ElfSym s = {};
    const char* name = nullptr;
    bool defined = false;
    if (r.sym) {
        if (!elf_read_sym(c, syms, r.sym, &s)) { ++c->info->reloc_unsupported; return; }
        name = view_str(strs, s.name, 4096);
        defined = s.shndx != SHN_UNDEF;
    }
    switch (kind) {
        case RK_RELATIVE:
            if (rela) elf_write(img, site, A, c->ptr);      // loaded at the link address: B = 0
            vec_push(&c->relocs, site);
            break;
        case RK_IRELATIVE: {
            if (rela) elf_write(img, site, A, c->ptr);
            const Rva resolver = image_rva(img, A);
            if (resolver != RVA_NONE) {
                vec_push(&c->starts, resolver);
                vec_push(&c->irelative, (u64)site << 32 | resolver);
            }
            vec_push(&c->relocs, site);
            break;
        }
        case RK_ABS:
        case RK_GOT:
            if (!r.sym || (!defined && name && name[0])) {
                if (name && name[0]) add_import(c, site, r.sym, name);
                break;
            }
            elf_write(img, site, s.value + (kind == RK_ABS ? A : 0), c->ptr);
            vec_push(&c->relocs, site);
            break;
        case RK_COPY:
            if (name && name[0]) elf_add_sym(c, site, (u32)s.size, name, ISYM_DATA, true);
            break;
        case RK_ABS32:
            if (defined) elf_write(img, site, s.value + A, 4);
            break;
        case RK_PC32:
            if (defined) elf_write(img, site, s.value + A - (img->base + site), 4);
            break;
        default: break;
    }
}

static void apply_rel_table(ElfCtx* c, View tab, bool rela, View syms, View strs, u32* total) {
    const u64 esz = elf_rel_size(c, rela), n = tab.n / esz;
    for (u64 i = 0; i < n && *total < MAX_RELOCS; ++i, ++*total) {
        ElfRel r;
        if (!elf_read_rel(c, tab, i, rela, &r)) break;
        apply_dyn_rel(c, r, rela, syms, strs);
    }
}

// DT_RELR / SHT_RELR: packed relative relocations (addresses and bitmaps of following words).
static void apply_relr(ElfCtx* c, View tab, u32* total) {
    const u32 w = c->ptr;
    u64 where = 0;
    bool have_where = false;
    for (u64 off = 0; off + w <= tab.n && *total < MAX_RELOCS; off += w) {
        const u64 e = w == 8 ? rd_u64(tab, off) : rd_u32(tab, off);
        if (!(e & 1)) {
            const Rva r = image_rva(c->img, e);
            if (r != RVA_NONE && w <= c->img->mem_size - r) vec_push(&c->relocs, r);
            ++*total;
            where = e + w;
            have_where = true;
            continue;
        }
        if (!have_where) continue;
        for (u32 bit = 1; bit < w * 8 && *total < MAX_RELOCS; ++bit)
            if ((e >> bit) & 1) {
                const Rva r = image_rva(c->img, where + (u64)(bit - 1) * w);
                if (r != RVA_NONE && w <= c->img->mem_size - r) vec_push(&c->relocs, r);
                ++*total;
            }
        where += (u64)(w * 8 - 1) * w;
    }
}

static void load_relocs(ElfCtx* c, const Dyn* d, bool have_dyn) {
    u32 total = 0;
    if (have_dyn) {
        if (d->has[DT_RELA]) apply_rel_table(c, mem_va(c, d->v[DT_RELA], d->v[DT_RELASZ]), true, c->dynsym, c->dynstr, &total);
        if (d->has[DT_REL]) apply_rel_table(c, mem_va(c, d->v[DT_REL], d->v[DT_RELSZ]), false, c->dynsym, c->dynstr, &total);
        if (d->has[DT_JMPREL]) {
            const bool plt_rela = d->has[DT_PLTREL] ? (d->v[DT_PLTREL] == DT_RELA) : c->is64;
            apply_rel_table(c, mem_va(c, d->v[DT_JMPREL], d->v[DT_PLTRELSZ]), plt_rela, c->dynsym, c->dynstr, &total);
        }
        if (d->has[DT_RELR]) apply_relr(c, mem_va(c, d->v[DT_RELR], d->v[DT_RELRSZ]), &total);
        if (total >= MAX_RELOCS) img_warn(c->img, "relocations truncated at %u", MAX_RELOCS);
        return;
    }
    // No dynamic section (static executables / static PIE): allocated relocation sections.
    for (u32 i = 1; i < c->shnum && total < MAX_RELOCS; ++i) {
        const ElfSh& s = c->sh[i];
        if (!(s.flags & SHF_ALLOC)) continue;
        if (s.type == SHT_RELR) {
            apply_relr(c, elf_section_view(c, i), &total);
            continue;
        }
        if (s.type != SHT_RELA && s.type != SHT_REL) continue;
        View syms = {}, strs = {};
        if (s.link && s.link < c->shnum) {
            syms = elf_section_view(c, s.link);
            if (c->sh[s.link].link < c->shnum) strs = elf_section_view(c, c->sh[s.link].link);
        }
        apply_rel_table(c, elf_section_view(c, i), s.type == SHT_RELA, syms, strs, &total);
    }
    if (total >= MAX_RELOCS) img_warn(c->img, "relocations truncated at %u", MAX_RELOCS);
}

// ---- PLT stubs ------------------------------------------------------------------------------------------------

static int cmp_import(const void* a, const void* b) {
    const Import* x = (const Import*)a;
    const Import* y = (const Import*)b;
    return x->iat < y->iat ? -1 : x->iat > y->iat;
}

static const Import* import_at(const ElfCtx* c, Rva slot) {
    u32 lo = 0, hi = c->imports.count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (c->imports.data[mid].iat < slot) lo = mid + 1;
        else hi = mid;
    }
    return lo < c->imports.count && c->imports.data[lo].iat == slot ? &c->imports.data[lo] : nullptr;
}

// Entries start 8-byte aligned: [endbr64 / endbr32] [bnd] jmp [rip+X] (x64), jmp [X] / jmp [ebx+X] (x86).
static void scan_plt(ElfCtx* c, Rva start, u64 size) {
    Image* img = c->img;
    if (start >= img->mem_size) return;
    if (size > img->mem_size - start) size = img->mem_size - start;
    const u8* m = img->mem;
    const Rva got = c->info->got;
    for (u64 e = start + ((8 - (start & 7)) & 7); e + 6 <= (u64)start + size; e += 8) {
        u64 p = e;
        if (p + 4 <= img->mem_size && m[p] == 0xF3 && m[p + 1] == 0x0F && m[p + 2] == 0x1E && (m[p + 3] == 0xFA || m[p + 3] == 0xFB)) p += 4;
        if (p < img->mem_size && m[p] == 0xF2) ++p;
        if (p + 6 > img->mem_size || m[p] != 0xFF) continue;
        i32 disp;
        memcpy(&disp, m + p + 2, 4);
        u64 slot_va;
        if (m[p + 1] == 0x25) slot_va = img->arch == ARCH_X64 ? img->base + p + 6 + (u64)(i64)disp : (u64)(u32)disp;
        else if (m[p + 1] == 0xA3 && img->arch == ARCH_X86 && got != RVA_NONE) slot_va = img->base + got + (u64)(i64)disp;
        else continue;
        const Rva slot = image_rva(img, slot_va & (img->arch == ARCH_X64 ? ~0ull : 0xFFFFFFFFull));
        const Import* im = slot == RVA_NONE ? nullptr : import_at(c, slot);
        const char* name = im ? im->name : nullptr;
        char abs[40];
        for (u32 k = 0; !im && slot != RVA_NONE && k < c->irelative.count; ++k)
            if ((Rva)(c->irelative.data[k] >> 32) == slot) {        // ifunc stub: named like objdump, *ABS*+0x<resolver>
                snprintf(abs, sizeof(abs), "*ABS*+0x%llX", (unsigned long long)(img->base + (u32)c->irelative.data[k]));
                name = abs;
            }
        if (!name) continue;
        elf_add_sym(c, (Rva)e, p + 6 - e <= 8 ? 8 : 16, make_name(c, name, "@", "plt"), ISYM_FUNC, false);
        ++c->info->plt_count;
    }
}

static void name_plt(ElfCtx* c) {
    if (!c->imports.count) return;
    if (c->imports.count > 1) qsort(c->imports.data, c->imports.count, sizeof(Import), cmp_import);
    bool any = false;
    for (u32 i = 1; i < c->shnum; ++i) {
        const ElfSh& s = c->sh[i];
        if (!(s.flags & SHF_EXECINSTR) || s.type == SHT_NOBITS) continue;
        const char* n = elf_sec_name(c, i);
        if (strcmp(n, ".plt") && strcmp(n, ".plt.sec") && strcmp(n, ".plt.got") && strcmp(n, ".iplt") && strcmp(n, ".plt.bnd")) continue;
        const Rva r = image_rva(c->img, s.addr);
        if (r != RVA_NONE) scan_plt(c, r, s.size);
        any = true;
    }
    if (any || c->shnum > 1) return;
    for (u32 i = 0; i < c->phnum; ++i) {            // no section headers: every executable segment
        const ElfPh& p = c->ph[i];
        if (p.type != PT_LOAD || !(p.flags & PF_X) || !p.memsz) continue;
        const Rva r = image_rva(c->img, p.vaddr);
        if (r != RVA_NONE) scan_plt(c, r, p.memsz);
    }
}

// ---- init / fini seeds ------------------------------------------------------------------------------------------

static void add_start_va(ElfCtx* c, u64 va) {
    const Rva r = image_rva(c->img, va);
    if (va && r != RVA_NONE && image_is_exec(c->img, r)) vec_push(&c->starts, r);
}

static void add_ptr_array(ElfCtx* c, Rva at, u64 size, u32* total) {
    for (u64 off = 0; off + c->ptr <= size && *total < MAX_STARTS; off += c->ptr, ++*total) {
        if (at + off + c->ptr > c->img->mem_size) break;
        u64 va = 0;
        memcpy(&va, c->img->mem + at + off, c->ptr);
        if (va != (c->ptr == 8 ? ~0ull : 0xFFFFFFFFull)) add_start_va(c, va);
    }
}

static void load_init_fini(ElfCtx* c, const Dyn* d) {
    u32 total = 0;
    if (d->has[DT_INIT]) add_start_va(c, d->v[DT_INIT]);
    if (d->has[DT_FINI]) add_start_va(c, d->v[DT_FINI]);
    const u64 arrays[3][2] = { { DT_INIT_ARRAY, DT_INIT_ARRAYSZ }, { DT_FINI_ARRAY, DT_FINI_ARRAYSZ }, { DT_PREINIT_ARRAY, DT_PREINIT_ARRAYSZ } };
    for (const auto& a : arrays) {
        if (!d->has[a[0]] || total >= MAX_STARTS) continue;
        const Rva r = image_rva(c->img, d->v[a[0]]);
        if (r != RVA_NONE) add_ptr_array(c, r, d->v[a[1]], &total);
    }
    for (u32 i = 1; i < c->shnum && total < MAX_STARTS; ++i) {
        const ElfSh& s = c->sh[i];
        if (s.type != SHT_INIT_ARRAY && s.type != SHT_FINI_ARRAY && s.type != SHT_PREINIT_ARRAY) continue;
        const Rva r = image_rva(c->img, s.addr);
        if (r != RVA_NONE) add_ptr_array(c, r, s.size, &total);
    }
}

void elf_load_dynamic(ElfCtx* c) {
    Dyn* d = (Dyn*)calloc(1, sizeof(Dyn));
    if (!d) return;
    const bool have_dyn = read_dynamic(c, d);
    ElfInfo* info = c->info;
    if (d->has[DT_PLTGOT]) {
        info->got = image_rva(c->img, d->v[DT_PLTGOT]);
        if (info->got != RVA_NONE && c->img->arch == ARCH_X86) elf_add_sym(c, info->got, 0, "_GLOBAL_OFFSET_TABLE_", ISYM_DATA, false);
    }
    if (d->flags_1 & 0x08000000) info->pie = true;         // DF_1_PIE
    load_dynsyms(c, d);
    if (d->needed.count) {
        info->needed = arena_push_array<const char*>(c->arena, d->needed.count);
        for (u32 i = 0; info->needed && i < d->needed.count; ++i) {
            const char* s = view_str(c->dynstr, d->needed.data[i], 4096);
            if (s) info->needed[info->needed_count++] = s;
        }
    }
    if (d->has[DT_SONAME]) info->soname = view_str(c->dynstr, d->v[DT_SONAME], 4096);
    if (d->has[DT_RUNPATH]) info->runpath = view_str(c->dynstr, d->v[DT_RUNPATH], 4096);
    else if (d->has[DT_RPATH]) info->runpath = view_str(c->dynstr, d->v[DT_RPATH], 4096);
    load_relocs(c, d, have_dyn);
    if (info->reloc_unsupported) img_warn(c->img, "%u relocations not applied", info->reloc_unsupported);
    name_plt(c);
    load_init_fini(c, d);
    vec_free(&d->needed);
    free(d);
}

// ---- .symtab --------------------------------------------------------------------------------------------------

void elf_load_symtabs(ElfCtx* c) {
    u32 total = 0;
    for (u32 t = 1; t < c->shnum && total < MAX_SYMTAB_SYMS; ++t) {
        if (c->sh[t].type != SHT_SYMTAB) continue;
        const View tab = elf_section_view(c, t);
        const View strs = c->sh[t].link < c->shnum ? elf_section_view(c, c->sh[t].link) : View{};
        const u64 n = tab.n / elf_sym_size(c);
        const u64 add = n < MAX_SYMTAB_SYMS ? n : MAX_SYMTAB_SYMS;
        c->info->symtab_count += (u32)(add < (0xFFFFFFFFu - c->info->symtab_count) ? add : (0xFFFFFFFFu - c->info->symtab_count));
        for (u64 i = 1; i < n && total < MAX_SYMTAB_SYMS; ++i, ++total) {
            ElfSym s;
            if (!elf_read_sym(c, tab, i, &s)) break;
            const u8 type = s.info & 15, bind = s.info >> 4;
            if (s.shndx == SHN_UNDEF || s.shndx == SHN_ABS || s.shndx == SHN_COMMON) continue;
            if (type != STT_FUNC && type != STT_GNU_IFUNC && type != STT_OBJECT && type != STT_NOTYPE) continue;
            const Rva rva = image_rva(c->img, s.value);
            if (rva == RVA_NONE) continue;
            const bool global = bind != STB_LOCAL;
            u8 kind = ISYM_LABEL;
            if (type == STT_FUNC || type == STT_GNU_IFUNC) kind = ISYM_FUNC;
            else if (type == STT_OBJECT) kind = ISYM_DATA;
            else if (global && image_is_exec(c->img, rva)) kind = ISYM_FUNC;      // asm entry points
            elf_add_sym(c, rva, (u32)s.size, view_str(strs, s.name, 4096), kind, global);
        }
    }
    if (total >= MAX_SYMTAB_SYMS) img_warn(c->img, "symbol table truncated at %u entries", MAX_SYMTAB_SYMS);
}

// ---- main from _start ------------------------------------------------------------------------------------------

static bool sym_named_at(const ElfCtx* c, Rva rva, const char* name) {
    for (u32 i = 0; i < c->syms.count; ++i)
        if (c->syms.data[i].rva == rva && !strcmp(c->syms.data[i].name, name)) return true;
    return false;
}

static bool is_start_main(const ElfCtx* c, Rva target, bool slot) {
    if (target == RVA_NONE) return false;
    if (slot) {
        const Import* im = import_at(c, target);
        return im && im->name && (!strcmp(im->name, "__libc_start_main") || !strcmp(im->name, "__uClibc_main"));
    }
    return sym_named_at(c, target, "__libc_start_main@plt") || sym_named_at(c, target, "__libc_start_main") ||
           sym_named_at(c, target, "__uClibc_main@plt") || sym_named_at(c, target, "__uClibc_main");
}

static bool exec_va(const Image* img, u64 va) {
    const Rva r = image_rva(img, va);
    return va && r != RVA_NONE && image_is_exec(img, r);
}

// Register loaded by an x86 get_pc_thunk (`mov reg, [esp]; ret`), or 0xFF.
static u8 elf_get_pc_thunk_reg(const Image* img, Rva t) {
    if (t == RVA_NONE || t >= img->mem_size || img->mem_size - t < 4) return 0xFF;
    const u8* p = img->mem + t;
    if (p[0] != 0x8B || (p[1] & 0xC7) != 0x04 || p[2] != 0x24 || p[3] != 0xC3) return 0xFF;
    const u8 reg = (p[1] >> 3) & 7;
    return reg == 4 ? 0xFF : reg;
}

// Reads a 32-bit x86 GOT slot at `slot_rva`: accepts a full VA, an unrelocated RVA in executable memory, or a
// dynamic reloc / symbol at `slot_rva` matching a defined function.
static Rva elf_read_got_code(const ElfCtx* c, Rva slot_rva) {
    const Image* img = c->img;
    if (slot_rva == RVA_NONE || (u64)slot_rva + 4 > img->mem_size) return RVA_NONE;
    u32 p = 0;
    memcpy(&p, img->mem + slot_rva, 4);
    const Rva r = image_rva(img, (u64)p);
    if (r != RVA_NONE && image_is_exec(img, r)) return r;
    if (p > 0 && p < img->mem_size && image_is_exec(img, (Rva)p)) return (Rva)p;
    if (const Import* im = import_at(c, slot_rva)) {
        if (im->name) {
            for (u32 i = 0; i < c->syms.count; ++i) {
                const ImgSym& s = c->syms.data[i];
                if (s.kind == ISYM_FUNC && s.name && !strcmp(s.name, im->name) && image_is_exec(img, s.rva)) return s.rva;
            }
        }
    }
    for (u32 i = 0; i < c->syms.count; ++i) {
        const ImgSym& s = c->syms.data[i];
        if (s.rva == slot_rva && s.name) {
            for (u32 k = 0; k < c->syms.count; ++k) {
                const ImgSym& t = c->syms.data[k];
                if (t.kind == ISYM_FUNC && t.rva != slot_rva && t.name && !strcmp(t.name, s.name) && image_is_exec(img, t.rva))
                    return t.rva;
            }
        }
    }
    return RVA_NONE;
}

// glibc / musl _start passes main (and on old glibc __libc_csu_init / fini) to __libc_start_main: x86-64 in
// rdi / rcx / r8 (lea reg, [rip+X] or mov reg, imm32), i386 as the last push before the call (including PIE
// PIC-base GOT / GOTOFF sequences with `call $+5; pop r; add r, imm` or `call __x86.get_pc_thunk.*`).
void elf_find_main(ElfCtx* c) {
    Image* img = c->img;
    if (img->entry == RVA_NONE) return;
    if (c->imports.count > 1) qsort(c->imports.data, c->imports.count, sizeof(Import), cmp_import);
    const Segment* seg = image_segment_at(img, img->entry);
    if (!seg) return;
    u64 avail = (u64)seg->rva + seg->vsize - img->entry;
    if (avail > 128) avail = 128;
    const u8* m = img->mem + img->entry;
    const u64 va0 = img->base + img->entry;
    u64 rdi = 0, rcx = 0, r8 = 0, last_push = 0;
    u32 reg_val[8] = {};
    bool reg_valid[8] = {};
    if (img->arch == ARCH_X86 && c->info->got != RVA_NONE) {
        reg_val[3] = (u32)(img->base + c->info->got);
        reg_valid[3] = true;
    }
    bool pending_call5 = false;
    u32 call5_va = 0;
    Insn in;
    for (u64 i = 0, len = 0; i < avail; i += len) {
        const u32 rem = (u32)(avail - i);
        len = x86_decode(img->arch, m + i, rem, img->base, (Rva)(img->entry + i), &in);
        if (!len || in.flow == FLOW_RET || in.flow == FLOW_TRAP || in.flow == FLOW_JMP_IND) return;
        i32 d = 0;
        if (i + 7 <= avail) memcpy(&d, m + i + 3, 4);
        const u64 next7 = va0 + i + 7;
        bool call = false;
        Rva target = RVA_NONE;
        bool slot = false;
        if (img->arch == ARCH_X64) {
            if (i + 7 <= avail && m[i] == 0x48 && m[i + 1] == 0x8D && m[i + 2] == 0x3D) rdi = next7 + (u64)(i64)d;
            else if (i + 7 <= avail && m[i] == 0x48 && m[i + 1] == 0xC7 && m[i + 2] == 0xC7) rdi = (u64)(i64)d;
            else if (i + 7 <= avail && m[i] == 0x48 && m[i + 1] == 0x8D && m[i + 2] == 0x0D) rcx = next7 + (u64)(i64)d;
            else if (i + 7 <= avail && m[i] == 0x48 && m[i + 1] == 0xC7 && m[i + 2] == 0xC1) rcx = (u64)(i64)d;
            else if (i + 7 <= avail && m[i] == 0x4C && m[i + 1] == 0x8D && m[i + 2] == 0x05) r8 = next7 + (u64)(i64)d;
            else if (i + 7 <= avail && m[i] == 0x49 && m[i + 1] == 0xC7 && m[i + 2] == 0xC0) r8 = (u64)(i64)d;
            else if (i + 5 <= avail && m[i] == 0xBF) { u32 v; memcpy(&v, m + i + 1, 4); rdi = v; }
        } else {
            if (len == 5 && m[i] == 0xE8 && !m[i + 1] && !m[i + 2] && !m[i + 3] && !m[i + 4]) {
                pending_call5 = true;
                call5_va = (u32)(va0 + i + 5);
                continue;
            }
            X86RegUse u;
            X86RegOps ops;
            const bool has_u = x86_reg_use(ARCH_X86, m + i, rem, &u);
            const bool has_o = x86_reg_ops(ARCH_X86, m + i, rem, &ops);
            if (pending_call5) {
                pending_call5 = false;
                if (has_u && u.pop_reg < 8 && u.pop_reg != 4) {
                    reg_val[u.pop_reg] = call5_va;
                    reg_valid[u.pop_reg] = true;
                    continue;
                }
            }
            if (len == 5 && m[i] == 0xE8) {
                i32 disp;
                memcpy(&disp, m + i + 1, 4);
                const Rva ct = image_rva(img, va0 + i + 5 + (u64)(i64)disp);
                const u8 tr = elf_get_pc_thunk_reg(img, ct);
                if (tr < 8) {
                    reg_val[tr] = (u32)(va0 + i + 5);
                    reg_valid[tr] = true;
                    continue;
                }
            }
            if (has_u && u.add_reg < 8 && reg_valid[u.add_reg]) {
                reg_val[u.add_reg] = (u32)(reg_val[u.add_reg] + (u32)u.add_imm);
            } else if (has_u && has_o && u.mem_access == MEM_OFFSET && ops.dst < 8 && u.mem_base < 8 && reg_valid[u.mem_base]) {
                reg_val[ops.dst] = (u32)(reg_val[u.mem_base] + (u32)u.mem_disp);
                reg_valid[ops.dst] = true;
            } else if (has_u && has_o && u.mem_access == MEM_READ && ops.dst < 8 && u.mem_base < 8 && reg_valid[u.mem_base]) {
                const Rva slot_rva = image_rva(img, (u64)(u32)(reg_val[u.mem_base] + (u32)u.mem_disp));
                const Rva code = elf_read_got_code(c, slot_rva);
                if (code != RVA_NONE) {
                    reg_val[ops.dst] = (u32)(img->base + code);
                    reg_valid[ops.dst] = true;
                } else {
                    reg_valid[ops.dst] = false;
                }
            } else if (has_o && ops.dst < 8 && ops.src < 8) {
                reg_val[ops.dst] = reg_val[ops.src];
                reg_valid[ops.dst] = reg_valid[ops.src];
            } else if (has_o && ops.dst < 8) {
                u64 imm = 0;
                if (x86_imm_operand(ARCH_X86, m + i, rem, &imm)) {
                    reg_val[ops.dst] = (u32)imm;
                    reg_valid[ops.dst] = true;
                } else {
                    reg_valid[ops.dst] = false;
                }
            } else if (has_o && ops.push) {
                if (ops.push == 3) {
                    u64 imm = 0;
                    last_push = x86_imm_operand(ARCH_X86, m + i, rem, &imm) ? (u32)imm : 0;
                } else if (ops.push == 1) {
                    last_push = (ops.src < 8 && reg_valid[ops.src]) ? (u64)reg_val[ops.src] : 0;
                } else {
                    Rva slot_rva = RVA_NONE;
                    if (has_u && u.mem_base < 8 && reg_valid[u.mem_base])
                        slot_rva = image_rva(img, (u64)(u32)(reg_val[u.mem_base] + (u32)u.mem_disp));
                    else if (in.target != RVA_NONE)
                        slot_rva = in.target;
                    const Rva code = elf_read_got_code(c, slot_rva);
                    last_push = code != RVA_NONE ? img->base + code : 0;
                }
            } else if (has_u) {
                for (u8 r = 0; r < 8; ++r)
                    if (u.written & (1u << r)) reg_valid[r] = false;
            }
            if (in.flow == FLOW_CALL_IND && has_u && u.mem_base < 8 && reg_valid[u.mem_base]) {
                call = true;
                slot = true;
                target = image_rva(img, (u64)(u32)(reg_val[u.mem_base] + (u32)u.mem_disp));
            }
        }
        if (!call && i + 6 <= avail && m[i] == 0xFF && m[i + 1] == 0x15) {         // call [rip+X] / call [X]
            i32 disp;
            memcpy(&disp, m + i + 2, 4);
            const u64 va = img->arch == ARCH_X64 ? va0 + i + 6 + (u64)(i64)disp : (u64)(u32)disp;
            call = true; slot = true; target = image_rva(img, va);
        } else if (!call && i + 5 <= avail && (m[i] == 0xE8 || m[i] == 0xE9)) {
            i32 disp;
            memcpy(&disp, m + i + 1, 4);
            call = true; target = image_rva(img, va0 + i + 5 + (u64)(i64)disp);
        }
        // Stripped static binaries (musl: mov rdi, main / mov rcx, _init / mov r8, _fini / jmp __libc_start_main):
        // accepted without the callee's name when init and fini point at code too.
        const bool confirmed = call && is_start_main(c, target, slot);
        if (call && !confirmed && img->arch == ARCH_X64 && exec_va(img, rdi) && exec_va(img, rcx) && exec_va(img, r8)) {
            elf_add_sym(c, image_rva(img, rdi), 0, "main", ISYM_FUNC, true);
            return;
        }
        if (in.flow == FLOW_JMP && !confirmed) return;
        if (confirmed) {
            const u64 main_va = img->arch == ARCH_X64 ? rdi : last_push;
            Rva r = image_rva(img, main_va);
            if (r == RVA_NONE && img->arch == ARCH_X86 && main_va > 0 && main_va < img->mem_size) r = (Rva)main_va;
            if (r != RVA_NONE && image_is_exec(img, r)) {
                elf_add_sym(c, r, 0, "main", ISYM_FUNC, true);
                const Rva init = image_rva(img, rcx), fini = image_rva(img, r8);
                if (rcx && init != RVA_NONE && image_is_exec(img, init)) elf_add_sym(c, init, 0, "__libc_csu_init", ISYM_FUNC, true);
                if (r8 && fini != RVA_NONE && image_is_exec(img, fini)) elf_add_sym(c, fini, 0, "__libc_csu_fini", ISYM_FUNC, true);
            }
            return;
        }
    }
}
