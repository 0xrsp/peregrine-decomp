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
    if (arch == ARCH_ARM64) return type == 311 || type == 312 || type == 313 || type == 314;
    if (arch == ARCH_ARM32) return type == 26 || type == 96;
    return type == 3 || type == 43;
}

static bool needs_got_base(Arch arch, u32 type) {
    if (arch == ARCH_X64) return type == 25 || type == 26 || type == 29 || is_got_reloc(arch, type);
    if (arch == ARCH_ARM64) return is_got_reloc(arch, type);
    if (arch == ARCH_ARM32) return type == 24 || type == 25 || is_got_reloc(arch, type);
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
    if (!arch_is_64(img->arch) && base + cur > 0xFFFFFFFFull) {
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
    if (arch_is_arm(img->arch)) elf_parse_arm_mapping_syms(c, L->symtab, L->strtab, L->shndx, L->sec_rva);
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
            const u64 clean_off = (img->arch == ARCH_ARM32 && (type == STT_FUNC || type == STT_GNU_IFUNC)) ? (s.value & ~1ull) : s.value;
            mapped = clean_off <= c->sh[shndx].size;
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
        if (elf_is_arm_mapping_sym(img->arch, name, nullptr)) continue;
        bool is_thumb = false;
        const bool maybe_code = type == STT_FUNC || type == STT_GNU_IFUNC ||
                                (type == STT_NOTYPE && img->arch == ARCH_ARM32 && (va & 1));
        const Rva rva = maybe_code ? elf_code_rva(c, va, &is_thumb) : (Rva)(va - img->base);
        if (rva == RVA_NONE) continue;
        if (is_thumb && s.size > 0 && image_is_exec(img, rva))
            vec_push(&c->thumb_hints, IsaRange{ rva, (u32)s.size, ISA_THUMB });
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

static u32 rd32_at(const Image* img, Rva at) { u32 v = 0; memcpy(&v, img->mem + at, 4); return v; }
static u16 rd16_at(const Image* img, Rva at) { u16 v = 0; memcpy(&v, img->mem + at, 2); return v; }

static void record_fixup(const Image* img, const RelLayout* L, Vec<ObjFixup>* fixups, Rva P, u32 sym, u8 width, bool pc, bool via_got) {
    const u64 T = L->sym_va[sym] & (img->arch == ARCH_ARM32 ? ~1ull : ~0ull);
    const Rva target = !via_got && L->sym_mapped[sym] && T >= img->base && T - img->base < img->mem_size ? (Rva)(T - img->base) : RVA_NONE;
    vec_push(fixups, ObjFixup{ P, target, width, (u8)pc });
}

static void apply_reloc_arm64(ElfCtx* c, const RelLayout* L, const ElfSh& ts, u32 t, const ElfRel& rel, Vec<ObjFixup>* fixups, u32* bad) {
    Image* img = c->img;
    if (rel.type == 0) return;
    if (rel.type >= 512 && rel.type <= 575) return;     // TLS relocations
    const u32 width = (rel.type == 257 || rel.type == 260) ? 8 : (rel.type == 259 || rel.type == 262) ? 2 : 4;
    if (rel.offset > ts.size || width > ts.size - rel.offset || rel.sym >= L->nsyms) { ++*bad; return; }
    const Rva P = L->sec_rva[t] + (Rva)rel.offset;
    const u64 P_va = img->base + P;
    const u64 S = L->sym_va[rel.sym];
    const i64 A = rel.addend;
    const u64 SA = S + (u64)A;
    auto page = [](u64 x) { return x & ~0xFFFull; };
    switch (rel.type) {
        case 257:   // R_AARCH64_ABS64
            write_sized(img, P, SA, 8);
            if (L->sym_mapped[rel.sym] || (S >= img->base && S - img->base < img->mem_size)) vec_push(&c->relocs, P);
            record_fixup(img, L, fixups, P, rel.sym, 8, false, false);
            return;
        case 258:   // R_AARCH64_ABS32
            write_sized(img, P, SA, 4);
            record_fixup(img, L, fixups, P, rel.sym, 4, false, false);
            return;
        case 259:   // R_AARCH64_ABS16
            write_sized(img, P, SA, 2);
            record_fixup(img, L, fixups, P, rel.sym, 2, false, false);
            return;
        case 260:   // R_AARCH64_PREL64
            write_sized(img, P, SA - P_va, 8);
            record_fixup(img, L, fixups, P, rel.sym, 8, true, false);
            return;
        case 261:   // R_AARCH64_PREL32
            write_sized(img, P, SA - P_va, 4);
            record_fixup(img, L, fixups, P, rel.sym, 4, true, false);
            return;
        case 262:   // R_AARCH64_PREL16
            write_sized(img, P, SA - P_va, 2);
            record_fixup(img, L, fixups, P, rel.sym, 2, true, false);
            return;
        case 263: case 264: case 265: case 266: case 267: case 268: case 269: case 270: { // MOVW_UABS/SABS_G0..G3
            const u32 shift = (rel.type == 263 || rel.type == 264) ? 0 : (rel.type == 265 || rel.type == 266) ? 16
                            : (rel.type == 267 || rel.type == 268) ? 32 : 48;
            u32 insn = rd32_at(img, P);
            insn = (insn & ~(0xFFFFu << 5)) | (((u32)(SA >> shift) & 0xFFFFu) << 5);
            write_sized(img, P, insn, 4);
            record_fixup(img, L, fixups, P, rel.sym, 4, false, false);
            return;
        }
        case 273: case 280: {   // LD_PREL_LO19, CONDBR19
            u32 insn = rd32_at(img, P);
            const u32 imm19 = (u32)((SA - P_va) >> 2) & 0x7FFFFu;
            insn = (insn & ~(0x7FFFFu << 5)) | (imm19 << 5);
            write_sized(img, P, insn, 4);
            record_fixup(img, L, fixups, P, rel.sym, 4, true, false);
            return;
        }
        case 274: {             // R_AARCH64_ADR_PREL_LO21
            u32 insn = rd32_at(img, P);
            const u32 imm = (u32)(SA - P_va);
            insn = (insn & ~0x60FFFFE0u) | ((imm & 3u) << 29) | (((imm >> 2) & 0x7FFFFu) << 5);
            write_sized(img, P, insn, 4);
            record_fixup(img, L, fixups, P, rel.sym, 4, true, false);
            return;
        }
        case 275: case 276: {   // R_AARCH64_ADR_PREL_PG_HI21(_NC)
            u32 insn = rd32_at(img, P);
            const u32 imm = (u32)((i64)(page(SA) - page(P_va)) >> 12);
            insn = (insn & ~0x60FFFFE0u) | ((imm & 3u) << 29) | (((imm >> 2) & 0x7FFFFu) << 5);
            write_sized(img, P, insn, 4);
            record_fixup(img, L, fixups, P, rel.sym, 4, true, false);
            return;
        }
        case 277: case 278: case 284: case 285: case 286: case 299: {   // ADD_ABS_LO12_NC, LDST{8,16,32,64,128}_ABS_LO12_NC
            const u32 shift = rel.type == 284 ? 1 : rel.type == 285 ? 2 : rel.type == 286 ? 3 : rel.type == 299 ? 4 : 0;
            u32 insn = rd32_at(img, P);
            const u32 imm12 = (((u32)SA & 0xFFFu) >> shift) & 0xFFFu;
            insn = (insn & ~(0xFFFu << 10)) | (imm12 << 10);
            write_sized(img, P, insn, 4);
            record_fixup(img, L, fixups, P, rel.sym, 4, false, false);
            return;
        }
        case 279: {             // R_AARCH64_TSTBR14
            u32 insn = rd32_at(img, P);
            const u32 imm14 = (u32)((SA - P_va) >> 2) & 0x3FFFu;
            insn = (insn & ~(0x3FFFu << 5)) | (imm14 << 5);
            write_sized(img, P, insn, 4);
            record_fixup(img, L, fixups, P, rel.sym, 4, true, false);
            return;
        }
        case 282: case 283: {   // R_AARCH64_JUMP26, R_AARCH64_CALL26
            u32 insn = rd32_at(img, P);
            const u32 imm26 = (u32)((SA - P_va) >> 2) & 0x03FFFFFFu;
            insn = (insn & ~0x03FFFFFFu) | imm26;
            write_sized(img, P, insn, 4);
            record_fixup(img, L, fixups, P, rel.sym, 4, true, false);
            return;
        }
        case 311: {             // R_AARCH64_ADR_GOT_PAGE
            if (L->got_slot[rel.sym] == RVA_NONE) { ++*bad; return; }
            const u64 G = img->base + L->got_slot[rel.sym];
            u32 insn = rd32_at(img, P);
            const u32 imm = (u32)((i64)(page(G) - page(P_va)) >> 12);
            insn = (insn & ~0x60FFFFE0u) | ((imm & 3u) << 29) | (((imm >> 2) & 0x7FFFFu) << 5);
            write_sized(img, P, insn, 4);
            record_fixup(img, L, fixups, P, rel.sym, 4, true, true);
            return;
        }
        case 312: {             // R_AARCH64_LD64_GOT_LO12_NC
            if (L->got_slot[rel.sym] == RVA_NONE) { ++*bad; return; }
            const u64 G = img->base + L->got_slot[rel.sym];
            u32 insn = rd32_at(img, P);
            const u32 imm12 = (((u32)G & 0xFFFu) >> 3) & 0xFFFu;
            insn = (insn & ~(0xFFFu << 10)) | (imm12 << 10);
            write_sized(img, P, insn, 4);
            record_fixup(img, L, fixups, P, rel.sym, 4, false, true);
            return;
        }
        default:
            ++c->info->reloc_unsupported;
            return;
    }
}

static void apply_reloc_arm32(ElfCtx* c, const RelLayout* L, const ElfSh& ts, u32 t, const ElfRel& rel, bool rela, u64 GOT,
                              Vec<ObjFixup>* fixups, u32* bad) {
    Image* img = c->img;
    if (rel.type == 0 || rel.type == 40) return;        // R_ARM_NONE, R_ARM_V4BX
    if ((rel.type >= 17 && rel.type <= 19) || (rel.type >= 103 && rel.type <= 108)) return; // TLS
    if (rel.offset > ts.size || 4 > ts.size - rel.offset || rel.sym >= L->nsyms) { ++*bad; return; }
    const Rva P = L->sec_rva[t] + (Rva)rel.offset;
    const u64 P_va = img->base + P;
    const u64 S = L->sym_va[rel.sym];
    const u32 T = (u32)(S & 1u);
    const u64 S_clean = S & ~1ull;
    switch (rel.type) {
        case 2: case 38: {      // R_ARM_ABS32, R_ARM_TARGET1
            const i64 A = rela ? rel.addend : (i64)(i32)rd32_at(img, P);
            write_sized(img, P, S + (u64)A, 4);
            if (L->sym_mapped[rel.sym] || (S_clean >= img->base && S_clean - img->base < img->mem_size)) vec_push(&c->relocs, P);
            record_fixup(img, L, fixups, P, rel.sym, 4, false, false);
            return;
        }
        case 3: {               // R_ARM_REL32
            const i64 A = rela ? rel.addend : (i64)(i32)rd32_at(img, P);
            write_sized(img, P, S + (u64)A - P_va, 4);
            record_fixup(img, L, fixups, P, rel.sym, 4, true, false);
            return;
        }
        case 42: {              // R_ARM_PREL31
            const u32 orig = rd32_at(img, P);
            const i32 imp = (i32)((orig & 0x7FFFFFFFu) | ((orig & 0x40000000u) ? 0x80000000u : 0u));
            const i64 A = rela ? rel.addend : (i64)imp;
            const u32 val = (u32)((i64)(S + (u64)A) - (i64)P_va);
            write_sized(img, P, (orig & 0x80000000u) | (val & 0x7FFFFFFFu), 4);
            record_fixup(img, L, fixups, P, rel.sym, 4, true, false);
            return;
        }
        case 1: case 28: case 29: { // R_ARM_PC24, R_ARM_CALL, R_ARM_JUMP24
            u32 insn = rd32_at(img, P);
            const i64 A = rela ? rel.addend : (i64)((i32)((insn & 0x00FFFFFFu) << 8) >> 6);
            const i64 delta = rela ? ((i64)(S_clean + (u64)A) - (i64)(P_va + 8)) : ((i64)(S_clean + (u64)A) - (i64)P_va);
            if (rel.type == 28 && T) {
                const u32 h = ((u32)delta >> 1) & 1u;
                insn = 0xFA000000u | (h << 24) | (((u32)delta >> 2) & 0x00FFFFFFu);
            } else {
                insn = (insn & 0xFF000000u) | (((u32)delta >> 2) & 0x00FFFFFFu);
            }
            write_sized(img, P, insn, 4);
            record_fixup(img, L, fixups, P, rel.sym, 4, true, false);
            return;
        }
        case 10: case 30: {     // R_ARM_THM_CALL, R_ARM_THM_JUMP24
            u16 hw1 = rd16_at(img, P), hw2 = rd16_at(img, P + 2);
            i64 A = rel.addend;
            if (!rela) {
                const u32 sb = (hw1 >> 10) & 1u;
                const u32 j1 = (hw2 >> 13) & 1u, j2 = (hw2 >> 11) & 1u;
                const u32 i1 = (~(j1 ^ sb)) & 1u, i2 = (~(j2 ^ sb)) & 1u;
                const u32 imm25 = (sb << 24) | (i1 << 23) | (i2 << 22) | (((u32)hw1 & 0x3FFu) << 12) | (((u32)hw2 & 0x7FFu) << 1);
                A = (i64)((i32)(imm25 << 7) >> 7);
            }
            i64 delta;
            if (rel.type == 10 && !T) {     // Thumb BL -> BLX (ARM target)
                const u64 base_p = (P_va + 4) & ~3ull;
                delta = rela ? ((i64)(S_clean + (u64)A) - (i64)base_p) : ((i64)(S_clean + (u64)A + 4) - (i64)base_p);
                hw2 &= ~0x1001u;
            } else {
                delta = rela ? ((i64)(S_clean + (u64)A) - (i64)(P_va + 4)) : ((i64)(S_clean + (u64)A) - (i64)P_va);
                if (rel.type == 10) hw2 |= 0x1000u;
            }
            const u32 u = (u32)delta;
            const u32 sb = (u >> 24) & 1u, i1 = (u >> 23) & 1u, i2 = (u >> 22) & 1u;
            const u32 j1 = (~i1 ^ sb) & 1u, j2 = (~i2 ^ sb) & 1u;
            hw1 = (u16)((hw1 & 0xF800u) | (sb << 10) | ((u >> 12) & 0x3FFu));
            hw2 = (u16)((hw2 & 0xD000u) | (j1 << 13) | (j2 << 11) | ((u >> 1) & 0x7FFu));
            if (rel.type == 10 && !T) hw2 &= ~1u;
            write_sized(img, P, hw1, 2);
            write_sized(img, P + 2, hw2, 2);
            record_fixup(img, L, fixups, P, rel.sym, 4, true, false);
            return;
        }
        case 43: case 44: case 45: case 46: {   // R_ARM_MOVW_ABS_NC, MOVT_ABS, MOVW_PREL_NC, MOVT_PREL
            u32 insn = rd32_at(img, P);
            const u16 imp = (u16)(((insn & 0x000F0000u) >> 4) | (insn & 0x0FFFu));
            const i64 A = rela ? rel.addend : (i64)(i16)imp;
            const bool pcrel = rel.type == 45 || rel.type == 46;
            u32 val = (u32)(S + (u64)A - (pcrel ? P_va : 0));
            if (rel.type == 44 || rel.type == 46) val >>= 16;
            const u32 imm = val & 0xFFFFu;
            insn = (insn & ~0x000F0FFFu) | ((imm & 0xF000u) << 4) | (imm & 0x0FFFu);
            write_sized(img, P, insn, 4);
            record_fixup(img, L, fixups, P, rel.sym, 4, pcrel, false);
            return;
        }
        case 47: case 48: case 49: case 50: {   // R_ARM_THM_MOVW_ABS_NC, THM_MOVT_ABS, THM_MOVW_PREL_NC, THM_MOVT_PREL
            u16 hw1 = rd16_at(img, P), hw2 = rd16_at(img, P + 2);
            const u16 imp = (u16)((((u32)hw1 & 0x000Fu) << 12) | (((u32)hw1 & 0x0400u) << 1) |
                                  (((u32)hw2 & 0x7000u) >> 4) | ((u32)hw2 & 0x00FFu));
            const i64 A = rela ? rel.addend : (i64)(i16)imp;
            const bool pcrel = rel.type == 49 || rel.type == 50;
            u32 val = (u32)(S + (u64)A - (pcrel ? P_va : 0));
            if (rel.type == 48 || rel.type == 50) val >>= 16;
            const u32 imm = val & 0xFFFFu;
            hw1 = (u16)((hw1 & 0xFBF0u) | ((imm >> 12) & 0xFu) | (((imm >> 11) & 1u) << 10));
            hw2 = (u16)((hw2 & 0x8F00u) | (((imm >> 8) & 0x7u) << 12) | (imm & 0xFFu));
            write_sized(img, P, hw1, 2);
            write_sized(img, P + 2, hw2, 2);
            record_fixup(img, L, fixups, P, rel.sym, 4, pcrel, false);
            return;
        }
        case 24: case 25: case 26: case 96: {   // GOTOFF32, BASE_PREL, GOT_BREL, GOT_PREL
            const i64 A = rela ? rel.addend : (i64)(i32)rd32_at(img, P);
            u64 v = 0;
            if (rel.type == 24) v = S + (u64)A - GOT;
            else if (rel.type == 25) v = GOT + (u64)A - P_va;
            else {
                if (L->got_slot[rel.sym] == RVA_NONE) { ++*bad; return; }
                const u64 G = img->base + L->got_slot[rel.sym];
                v = rel.type == 26 ? (G + (u64)A - GOT) : (G + (u64)A - P_va);
            }
            write_sized(img, P, v, 4);
            record_fixup(img, L, fixups, P, rel.sym, 4, rel.type == 25 || rel.type == 96, rel.type == 26 || rel.type == 96);
            return;
        }
        default:
            ++c->info->reloc_unsupported;
            return;
    }
}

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
            if (img->arch == ARCH_ARM64) { apply_reloc_arm64(c, L, ts, t, rel, &fixups, &bad); continue; }
            if (img->arch == ARCH_ARM32) { apply_reloc_arm32(c, L, ts, t, rel, rela, GOT, &fixups, &bad); continue; }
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

    elf_load_arm_exidx(c, L.sec_rva);
    for (u32 i = 1; i < c->shnum; ++i) {
        if (L.sec_rva[i] == RVA_NONE) continue;
        const ElfSh& s = c->sh[i];
        if (!strcmp(elf_sec_name(c, i), ".eh_frame")) elf_eh_frame_starts(c, L.sec_rva[i], s.size);
        if (s.type == SHT_INIT_ARRAY || s.type == SHT_FINI_ARRAY || s.type == SHT_PREINIT_ARRAY) {
            for (u64 off = 0; off + c->ptr <= s.size && off < (1u << 20) && c->starts.count < MAX_RELOCS; off += c->ptr) {
                if (L.sec_rva[i] + off + c->ptr > img->mem_size) break;
                u64 va = 0;
                memcpy(&va, img->mem + L.sec_rva[i] + off, c->ptr);
                const Rva r = elf_code_rva(c, va);
                if (r != RVA_NONE && image_is_exec(img, r)) vec_push(&c->starts, r);
            }
        }
    }
    return true;
}
