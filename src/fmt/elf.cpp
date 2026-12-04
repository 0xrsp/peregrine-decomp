// ELF loader (DESIGN.md §6.10): ELF32 / ELF64 little-endian x86 / x86-64, ET_EXEC / ET_DYN / ET_REL. This file:
// headers, program / section headers, image layout from PT_LOAD, segments, notes, .eh_frame seeds, the section
// table and the final copy into the arena. Every offset and size is untrusted: reads go through bounds-checked
// views, malformed parts are skipped with a warning.
#include "fmt/elf_internal.h"
#include "fmt/ct.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>

ElfDecompressFn g_elf_decompress = nullptr;

static constexpr u32 MAX_SECTIONS = 1u << 20;
static constexpr u32 MAX_PHDRS = 1u << 12;

// ---- record readers -------------------------------------------------------------------------------------

u64 elf_sym_size(const ElfCtx* c) { return c->is64 ? 24 : 16; }
u64 elf_rel_size(const ElfCtx* c, bool rela) { return c->is64 ? (rela ? 24 : 16) : (rela ? 12 : 8); }

bool elf_read_sym(const ElfCtx* c, View tab, u64 i, ElfSym* out) {
    const u64 sz = elf_sym_size(c), off = i * sz;
    if (!view_ok(tab, off, sz)) return false;
    View v = view_sub(tab, off, sz);
    out->name = rd_u32(v, 0);
    if (c->is64) {
        out->info = rd_u8(v, 4); out->other = rd_u8(v, 5); out->shndx = rd_u16(v, 6);
        out->value = rd_u64(v, 8); out->size = rd_u64(v, 16);
    } else {
        out->value = rd_u32(v, 4); out->size = rd_u32(v, 8);
        out->info = rd_u8(v, 12); out->other = rd_u8(v, 13); out->shndx = rd_u16(v, 14);
    }
    return true;
}

bool elf_read_rel(const ElfCtx* c, View tab, u64 i, bool rela, ElfRel* out) {
    const u64 sz = elf_rel_size(c, rela), off = i * sz;
    if (!view_ok(tab, off, sz)) return false;
    View v = view_sub(tab, off, sz);
    if (c->is64) {
        const u64 info = rd_u64(v, 8);
        out->offset = rd_u64(v, 0);
        out->sym = (u32)(info >> 32);
        out->type = (u32)info;
        out->addend = rela ? (i64)rd_u64(v, 16) : 0;
    } else {
        const u32 info = rd_u32(v, 4);
        out->offset = rd_u32(v, 0);
        out->sym = info >> 8;
        out->type = info & 0xFF;
        out->addend = rela ? (i64)(i32)rd_u32(v, 8) : 0;
    }
    return true;
}

static bool read_phdr(const ElfCtx* c, View v, ElfPh* p) {
    if (c->is64) {
        if (v.n < 56) return false;
        *p = { rd_u32(v, 0), rd_u32(v, 4), rd_u64(v, 8), rd_u64(v, 16), rd_u64(v, 32), rd_u64(v, 40), rd_u64(v, 48) };
    } else {
        if (v.n < 32) return false;
        *p = { rd_u32(v, 0), rd_u32(v, 24), rd_u32(v, 4), rd_u32(v, 8), rd_u32(v, 16), rd_u32(v, 20), rd_u32(v, 28) };
    }
    return true;
}

static bool read_shdr(const ElfCtx* c, View v, ElfSh* s) {
    if (c->is64) {
        if (v.n < 64) return false;
        *s = { rd_u32(v, 0), rd_u32(v, 4), rd_u64(v, 8), rd_u64(v, 16), rd_u64(v, 24), rd_u64(v, 32), rd_u32(v, 40),
               rd_u32(v, 44), rd_u64(v, 48), rd_u64(v, 56) };
    } else {
        if (v.n < 40) return false;
        *s = { rd_u32(v, 0), rd_u32(v, 4), rd_u32(v, 8), rd_u32(v, 12), rd_u32(v, 16), rd_u32(v, 20), rd_u32(v, 24),
               rd_u32(v, 28), rd_u32(v, 32), rd_u32(v, 36) };
    }
    return true;
}

View elf_section_view(const ElfCtx* c, u32 idx) {
    if (idx >= c->shnum || c->sh[idx].type == SHT_NOBITS) return View{ nullptr, 0 };
    return view_sub(c->file, c->sh[idx].offset, c->sh[idx].size);
}

const char* elf_sec_name(const ElfCtx* c, u32 idx) {
    if (idx >= c->shnum) return "";
    const char* s = view_str(c->shstr, c->sh[idx].name, 256);
    return s ? s : "";
}

void elf_add_sym(ElfCtx* c, Rva rva, u32 size, const char* name, u8 kind, bool global) {
    if (!name || !name[0] || rva >= c->img->mem_size) return;
    vec_push(&c->syms, ImgSym{ rva, size, name, kind, (u8)global });
}

bool elf_write(Image* img, u64 rva, u64 value, u32 size) {
    if (rva > img->mem_size || size > img->mem_size - rva) return false;
    memcpy(img->mem + rva, &value, size);      // little-endian host
    return true;
}

// ---- .eh_frame & ARM metadata ------------------------------------------------------------------------------

Rva elf_code_rva(const ElfCtx* c, u64 va, bool* is_thumb) {
    if (is_thumb) *is_thumb = false;
    if (c->img->arch == ARCH_ARM32 && (va & 1)) {
        if (is_thumb) *is_thumb = true;
        va &= ~1ull;
    }
    return image_rva(c->img, va);
}

bool elf_is_arm_mapping_sym(Arch arch, const char* name, u8* out_kind) {
    if (out_kind) *out_kind = ELF_MAP_NONE;
    if (!arch_is_arm(arch) || !name || name[0] != '$' || !name[1]) return false;
    if (name[2] != '\0' && name[2] != '.') return false;
    u8 kind = ELF_MAP_NONE;
    if (name[1] == 'd') kind = ELF_MAP_DATA;
    else if (arch == ARCH_ARM32 && name[1] == 'a') kind = ELF_MAP_ARM32;
    else if (arch == ARCH_ARM32 && name[1] == 't') kind = ELF_MAP_THUMB;
    else if (arch == ARCH_ARM64 && name[1] == 'x') kind = ELF_MAP_ARM64;
    else return false;
    if (out_kind) *out_kind = kind;
    return true;
}

namespace {
struct ArmMapEntry {
    u32 sec;
    Rva rva;
    u32 order;
    u8 kind;
};
}  // namespace

static int cmp_arm_map(const void* a, const void* b) {
    const ArmMapEntry* x = (const ArmMapEntry*)a;
    const ArmMapEntry* y = (const ArmMapEntry*)b;
    if (x->sec != y->sec) return x->sec < y->sec ? -1 : 1;
    if (x->rva != y->rva) return x->rva < y->rva ? -1 : 1;
    return x->order < y->order ? -1 : x->order > y->order;
}

void elf_parse_arm_mapping_syms(ElfCtx* c, View symtab, View strtab, View shndx_tab, const Rva* sec_rva) {
    if (!arch_is_arm(c->img->arch) || !symtab.p || !strtab.p) return;
    const u64 n = symtab.n / elf_sym_size(c);
    const u64 cap = n < (1u << 22) ? n : (1u << 22);
    Vec<ArmMapEntry> entries = {};
    for (u64 i = 1; i < cap; ++i) {
        ElfSym s;
        if (!elf_read_sym(c, symtab, i, &s)) break;
        const char* name = view_str(strtab, s.name, 4096);
        u8 kind = ELF_MAP_NONE;
        if (!elf_is_arm_mapping_sym(c->img->arch, name, &kind)) continue;
        u32 shndx = s.shndx;
        if (shndx == SHN_XINDEX) shndx = shndx_tab.p ? rd_u32(shndx_tab, i * 4) : SHN_UNDEF;
        if (shndx == 0 || shndx >= c->shnum) continue;
        const ElfSh& sh = c->sh[shndx];
        if (!(sh.flags & SHF_EXECINSTR) || sh.type == SHT_NOBITS || !sh.size) continue;
        Rva sec_start = RVA_NONE;
        Rva rva = RVA_NONE;
        if (sec_rva) {
            sec_start = sec_rva[shndx];
            if (sec_start == RVA_NONE || s.value > sh.size) continue;
            rva = sec_start + (Rva)(s.value & ~1ull);
        } else {
            sec_start = image_rva(c->img, sh.addr);
            if (sec_start == RVA_NONE) continue;
            rva = image_rva(c->img, s.value & ~1ull);
        }
        const u64 raw_end = (u64)sec_start + sh.size;
        const Rva sec_end = raw_end > c->img->mem_size ? c->img->mem_size : (Rva)raw_end;
        if (rva == RVA_NONE || rva < sec_start || rva > sec_end) continue;
        vec_push(&entries, ArmMapEntry{ shndx, rva, (u32)i, kind });
    }
    if (entries.count > 1) qsort(entries.data, entries.count, sizeof(ArmMapEntry), cmp_arm_map);
    for (u32 k = 0; k < entries.count; ++k) {
        const ArmMapEntry& e = entries.data[k];
        const ElfSh& sh = c->sh[e.sec];
        const Rva sec_start = sec_rva ? sec_rva[e.sec] : image_rva(c->img, sh.addr);
        if (sec_start == RVA_NONE) continue;
        const u64 raw_end = (u64)sec_start + sh.size;
        const Rva sec_end = raw_end > c->img->mem_size ? c->img->mem_size : (Rva)raw_end;
        Rva end = (k + 1 < entries.count && entries.data[k + 1].sec == e.sec) ? entries.data[k + 1].rva : sec_end;
        if (end > sec_end) end = sec_end;
        if (end <= e.rva) continue;
        const u32 sz = end - e.rva;
        if (e.kind == ELF_MAP_DATA) {
            vec_push(&c->data_ranges, DataRange{ e.rva, sz });
        } else {
            const u8 isa = e.kind == ELF_MAP_THUMB ? ISA_THUMB : e.kind == ELF_MAP_ARM64 ? ISA_ARM64 : ISA_ARM32;
            vec_push(&c->isa_ranges, IsaRange{ e.rva, sz, isa });
        }
    }
    vec_free(&entries);
}

static i32 sext31(u32 w) {
    return (i32)((w & 0x7FFFFFFFu) | ((w & 0x40000000u) ? 0x80000000u : 0u));
}

static void parse_arm_exidx_range(ElfCtx* c, Rva rva, u64 size) {
    Image* img = c->img;
    if (rva >= img->mem_size || size < 8) return;
    if (size > img->mem_size - rva) size = img->mem_size - rva;
    const u64 n = size / 8;
    const u64 lim = n < (1u << 22) ? n : (1u << 22);
    for (u64 i = 0; i < lim; ++i) {
        const Rva entry_rva = rva + (Rva)(i * 8);
        u32 w0 = 0;
        memcpy(&w0, img->mem + entry_rva, 4);
        const i64 target = (i64)entry_rva + (i64)sext31(w0);
        if (target < 0 || (u64)target >= img->mem_size) continue;
        const Rva fn = (Rva)target & ~1u;
        if (image_is_exec(img, fn)) vec_push(&c->starts, fn);
    }
}

void elf_load_arm_exidx(ElfCtx* c, const Rva* sec_rva) {
    if (c->img->arch != ARCH_ARM32) return;
    bool found = false;
    for (u32 i = 1; i < c->shnum; ++i) {
        const ElfSh& s = c->sh[i];
        if (s.type != SHT_ARM_EXIDX && strcmp(elf_sec_name(c, i), ".ARM.exidx")) continue;
        if (s.type == SHT_NOBITS || !s.size) continue;
        const Rva r = sec_rva ? sec_rva[i] : image_rva(c->img, s.addr);
        if (r != RVA_NONE) {
            parse_arm_exidx_range(c, r, s.size);
            found = true;
        }
    }
    if (found || sec_rva) return;
    for (u32 i = 0; i < c->phnum; ++i) {
        const ElfPh& p = c->ph[i];
        if (p.type != PT_ARM_EXIDX || !p.memsz) continue;
        const Rva r = image_rva(c->img, p.vaddr);
        if (r != RVA_NONE) parse_arm_exidx_range(c, r, p.memsz);
    }
}

// FDE starts through the shared CFI parser (fmt/ld_cfi.cpp -> dbg/dwarf/cfi.cpp).
void elf_eh_frame_starts(ElfCtx* c, Rva start, u64 size) {
    const u32 before = c->starts.count;
    ld_eh_frame_starts(c->img, start, size, &c->starts);
    if (c->img->arch == ARCH_ARM32) {
        for (u32 i = before; i < c->starts.count; ++i)
            c->starts.data[i] &= ~1u;
    }
}

// eh_frame_ptr of .eh_frame_hdr: absptr / udata4 / sdata4 / udata8, absolute or pc-relative (all linkers use 0x1B).
static bool hdr_eh_frame_ptr(View v, u8 enc, u64 field_va, u32 ptr, u64* out) {
    u64 val;
    switch (enc & 0x0F) {
        case 0x00: val = ptr == 8 ? rd_u64(v, 4) : rd_u32(v, 4); break;
        case 0x03: val = rd_u32(v, 4); break;
        case 0x0B: val = (u64)(i64)(i32)rd_u32(v, 4); break;
        case 0x04: case 0x0C: val = rd_u64(v, 4); break;
        default: return false;
    }
    if ((enc & 0x70) == 0x10) val += field_va;
    else if (enc & 0x70) return false;
    *out = ptr == 4 ? val & 0xFFFFFFFFull : val;
    return true;
}

// ---- notes ------------------------------------------------------------------------------------------------

static void parse_notes(ElfCtx* c, View v, u32 align) {
    Image* img = c->img;
    if (align != 8) align = 4;
    u64 off = 0;
    for (u32 guard = 0; off + 12 <= v.n && guard < 4096; ++guard) {
        const u32 namesz = rd_u32(v, off), descsz = rd_u32(v, off + 4), type = rd_u32(v, off + 8);
        const u64 name_off = off + 12;
        const u64 desc_off = name_off + (((u64)namesz + align - 1) & ~(u64)(align - 1));
        const u64 next = desc_off + (((u64)descsz + align - 1) & ~(u64)(align - 1));
        if (!view_ok(v, name_off, namesz) || !view_ok(v, desc_off, descsz)) break;
        const bool gnu = namesz == 4 && !memcmp(v.p + name_off, "GNU", 4);
        if (gnu && type == 3 && descsz && !img->build_id_len) {             // NT_GNU_BUILD_ID
            const u32 n = descsz < sizeof(img->build_id) ? descsz : (u32)sizeof(img->build_id);
            memcpy(img->build_id, v.p + desc_off, n);
            img->build_id_len = n;
        } else if (gnu && type == 1 && descsz >= 16) {                       // NT_GNU_ABI_TAG
            for (u32 k = 0; k < 4; ++k) c->info->abi_tag[k] = rd_u32(v, desc_off + k * 4);
        }
        off = next;
    }
}

static void load_notes(ElfCtx* c) {
    for (u32 i = 0; i < c->phnum; ++i) {
        const ElfPh& p = c->ph[i];
        if (p.type != PT_NOTE || !p.filesz) continue;
        parse_notes(c, view_sub(c->file, p.offset, p.filesz), (u32)p.align);
    }
    if (c->img->build_id_len && c->info->abi_tag[0]) return;
    for (u32 i = 0; i < c->shnum; ++i)
        if (c->sh[i].type == SHT_NOTE) parse_notes(c, elf_section_view(c, i), (u32)c->sh[i].align);
}

// ---- section table (ElfInfo) ------------------------------------------------------------------------------

static void build_section_table(ElfCtx* c) {
    ElfInfo* info = c->info;
    if (!c->shnum) return;
    info->sections = arena_push_array<ElfSection>(c->arena, c->shnum);
    if (!info->sections) return;
    info->section_count = c->shnum;
    for (u32 i = 0; i < c->shnum; ++i) {
        const ElfSh& s = c->sh[i];
        ElfSection* o = &info->sections[i];
        o->name = elf_sec_name(c, i);
        o->type = s.type; o->flags = s.flags; o->addr = s.addr; o->offset = s.offset; o->size = s.size;
        o->entsize = s.entsize; o->link = s.link; o->info = s.info;
        o->rva = RVA_NONE;
        o->raw_size = s.size;
        if (s.type == SHT_NOBITS) continue;
        const View d = elf_section_view(c, i);
        if (s.flags & SHF_COMPRESSED) {
            const u64 hdr = c->is64 ? 24 : 12;
            if (d.n >= hdr) {
                const u32 ct = rd_u32(d, 0);
                o->compress = ct == 1 ? ELF_ZLIB : ct == 2 ? ELF_ZSTD : ELF_UNKNOWN_COMP;
                o->raw_size = c->is64 ? rd_u64(d, 8) : rd_u32(d, 4);
                ++info->compressed_count;
            } else {
                o->compress = ELF_UNKNOWN_COMP;
                o->raw_size = 0;
            }
        } else if (!strncmp(o->name, ".zdebug", 7) && d.n >= 12 && !memcmp(d.p, "ZLIB", 4)) {
            u64 n = 0;
            for (u32 k = 0; k < 8; ++k) n = (n << 8) | d.p[4 + k];      // big-endian size
            o->compress = ELF_ZDEBUG;
            o->raw_size = n;
            ++info->compressed_count;
        }
        if (!strcmp(o->name, ".gnu_debuglink") && d.n >= 8) {
            const char* name = view_str(d, 0, d.n);
            if (name) {
                info->debuglink = name;
                const u64 crc_off = (strlen(name) + 1 + 3) & ~3ull;
                info->debuglink_crc = rd_u32(d, crc_off);
            }
        }
    }
    if (info->compressed_count && !g_elf_decompress)
        img_warn(c->img, "%u compressed sections (no decompressor)", info->compressed_count);
}

const ElfSection* elf_find_section(const ElfInfo* elf, const char* name) {
    if (!elf) return nullptr;
    for (u32 i = 0; i < elf->section_count; ++i)
        if (!strcmp(elf->sections[i].name, name)) return &elf->sections[i];
    return nullptr;
}

const u8* elf_section_data(const Image* img, const ElfSection* s, Arena* arena, u64* size) {
    *size = 0;
    if (!s || s->type == SHT_NOBITS || s->offset > img->file_size || s->size > img->file_size - s->offset) return nullptr;
    const u8* src = img->file + s->offset;
    if (s->compress == ELF_RAW) { *size = s->size; return src; }
    if (s->compress == ELF_UNKNOWN_COMP) return nullptr;
    const u64 hdr = s->compress == ELF_ZDEBUG ? 12 : (img->elf && img->elf->elf_class == 2 ? 24 : 12);
    if (!g_elf_decompress || !arena || s->size < hdr || s->raw_size > 1 * GiB) return nullptr;
    if (ct_budget_cap(s->raw_size) < s->raw_size) return nullptr;
    u8* dst = g_elf_decompress(s->compress, src + hdr, s->size - hdr, s->raw_size, arena);
    if (!dst) return nullptr;
    *size = s->raw_size;
    return dst;
}

// ---- executable / shared object layout ----------------------------------------------------------------------

static int cmp_seg(const void* a, const void* b) {
    const Segment* x = (const Segment*)a;
    const Segment* y = (const Segment*)b;
    return x->rva < y->rva ? -1 : x->rva > y->rva;
}

static u32 load_seg_flags(u32 pf) {
    u32 f = 0;
    if (pf & PF_R) f |= SEG_READ;
    if (pf & PF_W) f |= SEG_WRITE;
    if (pf & PF_X) f |= SEG_EXEC | SEG_CODE;
    else f |= SEG_IDATA;
    return f;
}

static bool layout_exec(ElfCtx* c, char* err, u32 err_cap) {
    Image* img = c->img;
    u64 lo = ~0ull;
    for (u32 i = 0; i < c->phnum; ++i)
        if (c->ph[i].type == PT_LOAD && c->ph[i].memsz && c->ph[i].vaddr < lo) lo = c->ph[i].vaddr;
    if (lo == ~0ull) {
        snprintf(err, err_cap, "ELF file without loadable segments");
        return false;
    }
    if (c->opts && c->opts->has_base) img_warn(img, "base override ignored for linked ELF images");
    const u64 base = lo & ~0xFFFull;
    const u64 limit = ld_span_limit(c->file.n);
    u64 hi = 0;
    u32 dropped = 0, clipped_tail = 0;
    for (u32 i = 0; i < c->phnum; ++i) {
        ElfPh& p = c->ph[i];
        if (p.type != PT_LOAD || !p.memsz) continue;
        const u64 start = p.vaddr - base, end = p.vaddr + p.memsz;
        if (end < p.vaddr || start >= limit || (p.filesz < p.memsz ? p.filesz : p.memsz) > limit - start) {
            p.memsz = 0;
            ++dropped;
            continue;
        }
        if (end - base > limit) { p.memsz = limit - start; ++clipped_tail; }     // huge zero-filled tail
        if (start + p.memsz > hi) hi = start + p.memsz;
    }
    if (dropped) img_warn(img, "%u segments beyond the 0x%llX byte span dropped", dropped, (unsigned long long)limit);
    if (clipped_tail) img_warn(img, "%u zero-filled segment tails clipped at 0x%llX bytes", clipped_tail, (unsigned long long)limit);
    img->base = base;
    img->mem_size = ld_align_up((u32)hi, 4096);
    if (!img->mem_size) img->mem_size = 4096;
    img->mem = (u8*)VirtualAlloc(nullptr, img->mem_size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!img->mem) {
        snprintf(err, err_cap, "out of memory for a 0x%X byte image", img->mem_size);
        return false;
    }
    u32 clipped = 0;
    for (u32 i = 0; i < c->phnum; ++i) {
        const ElfPh& p = c->ph[i];
        if (p.type != PT_LOAD || !p.memsz) continue;
        u64 n = p.filesz < p.memsz ? p.filesz : p.memsz;
        if (p.offset > c->file.n) n = 0;
        else if (n > c->file.n - p.offset) { n = c->file.n - p.offset; ++clipped; }
        if (n) memcpy(img->mem + (p.vaddr - base), c->file.p + p.offset, n);
    }
    if (clipped) img_warn(img, "%u segments run past the end of the file", clipped);

    // Sections give names; parts of PT_LOAD segments no section covers (headers, stripped files) keep the
    // segment's name and permissions.
    Vec<Segment> segs = {};
    for (u32 i = 1; i < c->shnum; ++i) {
        const ElfSh& s = c->sh[i];
        if (!(s.flags & SHF_ALLOC) || !s.size || s.addr < base || s.addr - base >= img->mem_size ||
            s.size > img->mem_size - (s.addr - base))
            continue;
        const Rva rva = (Rva)(s.addr - base);
        if (c->info->sections) c->info->sections[i].rva = rva;
        if ((s.flags & SHF_TLS) && s.type == SHT_NOBITS) continue;          // .tbss takes no address space
        Segment* g = vec_push(&segs);
        if (!g) break;
        g->rva = rva;
        g->vsize = (u32)s.size;
        const u64 in_file = s.type == SHT_NOBITS || s.offset >= c->file.n ? 0 : c->file.n - s.offset;
        g->file_off = in_file ? (u32)s.offset : 0;
        g->file_size = (u32)(in_file < s.size ? in_file : s.size);
        g->flags = SEG_READ | ((s.flags & SHF_WRITE) ? SEG_WRITE : 0) |
                   ((s.flags & SHF_EXECINSTR) && s.type != SHT_NOBITS ? SEG_EXEC | SEG_CODE : s.type == SHT_NOBITS ? SEG_UDATA : SEG_IDATA);
        seg_set_name(g, elf_sec_name(c, i));
    }
    const u32 nsec = segs.count;
    if (nsec > 1) qsort(segs.data, nsec, sizeof(Segment), cmp_seg);
    u32 load_index = 0;
    for (u32 i = 0; i < c->phnum; ++i) {
        const ElfPh& p = c->ph[i];
        if (p.type != PT_LOAD || !p.memsz) continue;
        const u64 a = p.vaddr - base, b = a + p.memsz;
        u64 cur = a;
        char name[12];
        snprintf(name, sizeof(name), "LOAD%u", load_index++);
        auto gap = [&](u64 from, u64 to) {
            if (to <= from || (nsec && to - from < 16)) return;
            Segment* g = vec_push(&segs);
            if (!g) return;
            g->rva = (Rva)from;
            g->vsize = (u32)(to - from);
            const u64 in_file = from - a;
            u64 at = 0, n = 0;
            if (in_file < p.filesz && p.offset < c->file.n && in_file < c->file.n - p.offset) {
                at = p.offset + in_file;
                n = p.filesz - in_file;
                if (n > to - from) n = to - from;
                if (n > c->file.n - at) n = c->file.n - at;
            }
            g->file_off = n ? (u32)at : 0;
            g->file_size = (u32)n;
            g->flags = load_seg_flags(p.flags);
            seg_set_name(g, name);
        };
        for (u32 k = 0; k < nsec; ++k) {
            const Segment& s = segs.data[k];
            const u64 sa = s.rva, sb = sa + s.vsize;
            if (sb <= cur || sa >= b) continue;
            if (sa > cur) gap(cur, sa < b ? sa : b);
            if (sb > cur) cur = sb;
        }
        gap(cur, b);
    }
    // Zero-filled parts of executable segments (past their file bytes) are never code: split them off as data so
    // flows running off the end don't decode megabytes of zeros.
    for (u32 i = 0, n = segs.count; i < n; ++i) {
        Segment s = segs.data[i];
        if (!(s.flags & SEG_EXEC) || s.file_size >= s.vsize) continue;
        const u32 data_flags = (s.flags & ~(SEG_EXEC | SEG_CODE | SEG_IDATA)) | SEG_UDATA;
        if (!s.file_size) { segs.data[i].flags = data_flags; continue; }
        segs.data[i].vsize = s.file_size;
        Segment* t = vec_push(&segs);
        if (!t) break;
        *t = s;
        t->rva = s.rva + s.file_size;
        t->vsize = s.vsize - s.file_size;
        t->file_off = 0;
        t->file_size = 0;
        t->flags = data_flags;
    }
    if (segs.count > nsec) qsort(segs.data, segs.count, sizeof(Segment), cmp_seg);
    img->segs = arena_push_array<Segment>(c->arena, segs.count ? segs.count : 1);
    if (img->segs && segs.count) {
        memcpy(img->segs, segs.data, (size_t)segs.count * sizeof(Segment));
        img->seg_count = segs.count;
    }
    vec_free(&segs);
    return true;
}

static void load_eh_frame(ElfCtx* c) {
    for (u32 i = 1; i < c->shnum; ++i) {
        const ElfSh& s = c->sh[i];
        if (s.type == SHT_NOBITS || !(s.flags & SHF_ALLOC) || strcmp(elf_sec_name(c, i), ".eh_frame")) continue;
        const Rva r = image_rva(c->img, s.addr);
        if (r != RVA_NONE) { elf_eh_frame_starts(c, r, s.size); return; }
    }
    // Stripped section headers: PT_GNU_EH_FRAME points at .eh_frame_hdr, which points at .eh_frame.
    for (u32 i = 0; i < c->phnum; ++i) {
        const ElfPh& p = c->ph[i];
        if (p.type != PT_GNU_EH_FRAME) continue;
        const Rva hdr = image_rva(c->img, p.vaddr);
        if (hdr == RVA_NONE) return;
        const View v = view_from(img_view(c->img), hdr);
        if (rd_u8(v, 0) != 1) return;
        u64 eh = 0;
        if (!hdr_eh_frame_ptr(v, rd_u8(v, 1), c->img->base + hdr + 4, c->ptr, &eh)) return;
        const Rva r = image_rva(c->img, eh);
        if (r != RVA_NONE) elf_eh_frame_starts(c, r, c->img->mem_size - r);
        return;
    }
}

// ---- entry ------------------------------------------------------------------------------------------------

template <class T> static T* copy_vec(Arena* arena, Vec<T>* v, u32* count) {
    *count = 0;
    if (!v->count) { vec_free(v); return nullptr; }
    T* p = arena_push_array<T>(arena, v->count);
    if (p) {
        memcpy(p, v->data, (size_t)v->count * sizeof(T));
        *count = v->count;
    }
    vec_free(v);
    return p;
}

static int cmp_import(const void* a, const void* b) {
    const Import* x = (const Import*)a;
    const Import* y = (const Import*)b;
    return x->iat < y->iat ? -1 : x->iat > y->iat;
}

static int cmp_isa_range(const void* a, const void* b) {
    const IsaRange* x = (const IsaRange*)a;
    const IsaRange* y = (const IsaRange*)b;
    if (x->rva != y->rva) return x->rva < y->rva ? -1 : 1;
    return x->size > y->size ? -1 : x->size < y->size;
}

static int cmp_data_range(const void* a, const void* b) {
    const DataRange* x = (const DataRange*)a;
    const DataRange* y = (const DataRange*)b;
    if (x->rva != y->rva) return x->rva < y->rva ? -1 : 1;
    return x->size > y->size ? -1 : x->size < y->size;
}

static void finalize_isa_ranges(ElfCtx* c) {
    // Only use thumb_hints for ranges not already covered by explicit ARM mapping symbols.
    if (c->thumb_hints.count && !c->isa_ranges.count) {
        for (u32 i = 0; i < c->thumb_hints.count; ++i) vec_push(&c->isa_ranges, c->thumb_hints.data[i]);
    }
    if (!c->isa_ranges.count) return;
    if (c->isa_ranges.count > 1) qsort(c->isa_ranges.data, c->isa_ranges.count, sizeof(IsaRange), cmp_isa_range);
    u32 out = 0;
    for (u32 i = 0; i < c->isa_ranges.count; ++i) {
        IsaRange cur = c->isa_ranges.data[i];
        if (!cur.size) continue;
        if (out) {
            IsaRange& prev = c->isa_ranges.data[out - 1];
            const u64 prev_end = (u64)prev.rva + prev.size;
            const u64 cur_end = (u64)cur.rva + cur.size;
            if (cur_end <= prev_end) continue;
            if (cur.rva < prev_end) {
                cur.size = (u32)(cur_end - prev_end);
                cur.rva = (Rva)prev_end;
            }
            if (cur.rva == prev_end && cur.isa == prev.isa) {
                prev.size = (u32)(cur_end - prev.rva);
                continue;
            }
        }
        c->isa_ranges.data[out++] = cur;
    }
    c->isa_ranges.count = out;
}

static void finalize_data_ranges(ElfCtx* c) {
    if (!c->data_ranges.count) return;
    if (c->data_ranges.count > 1) qsort(c->data_ranges.data, c->data_ranges.count, sizeof(DataRange), cmp_data_range);
    u32 out = 0;
    for (u32 i = 0; i < c->data_ranges.count; ++i) {
        const DataRange cur = c->data_ranges.data[i];
        if (!cur.size) continue;
        if (out) {
            DataRange& prev = c->data_ranges.data[out - 1];
            const u64 prev_end = (u64)prev.rva + prev.size;
            const u64 cur_end = (u64)cur.rva + cur.size;
            if (cur.rva <= prev_end) {
                if (cur_end > prev_end) prev.size = (u32)(cur_end - prev.rva);
                continue;
            }
        }
        c->data_ranges.data[out++] = cur;
    }
    c->data_ranges.count = out;
}

static void finish(ElfCtx* c) {
    Image* img = c->img;
    c->relocs.count = ld_sort_unique(c->relocs.data, c->relocs.count);
    c->starts.count = ld_sort_unique(c->starts.data, c->starts.count);
    if (c->imports.count > 1) qsort(c->imports.data, c->imports.count, sizeof(Import), cmp_import);
    finalize_isa_ranges(c);
    finalize_data_ranges(c);
    img->relocs = copy_vec(c->arena, &c->relocs, &img->reloc_count);
    img->func_starts = copy_vec(c->arena, &c->starts, &img->func_start_count);
    img->imports = copy_vec(c->arena, &c->imports, &img->import_count);
    img->syms = copy_vec(c->arena, &c->syms, &img->sym_count);
    img->exports = copy_vec(c->arena, &c->exports, &img->export_count);
    img->isa_ranges = copy_vec(c->arena, &c->isa_ranges, &img->isa_range_count);
    img->data_ranges = copy_vec(c->arena, &c->data_ranges, &img->data_range_count);
}

static void free_ctx(ElfCtx* c) {
    vec_free(&c->relocs);
    vec_free(&c->starts);
    vec_free(&c->imports);
    vec_free(&c->syms);
    vec_free(&c->exports);
    vec_free(&c->irelative);
    vec_free(&c->isa_ranges);
    vec_free(&c->thumb_hints);
    vec_free(&c->data_ranges);
}

bool elf_load(Image* img, Arena* arena, const u8* data, u64 size, const LoadOptions* opts, char* err, u32 err_cap) {
    *img = {};
    img->file = data;
    img->file_size = size;
    img->entry = RVA_NONE;
    img->security_cookie = RVA_NONE;
    const View file = { data, size };
    if (size < 52 || memcmp(data, "\x7F" "ELF", 4)) {
        snprintf(err, err_cap, "not an ELF file");
        return false;
    }
    const u8 cls = data[4], enc = data[5];
    if (cls != 1 && cls != 2) { snprintf(err, err_cap, "bad ELF class %u", cls); return false; }
    if (enc != 1) { snprintf(err, err_cap, "big-endian ELF files are not supported"); return false; }
    ElfCtx c = {};
    c.img = img;
    c.arena = arena;
    c.opts = opts;
    c.file = file;
    c.is64 = cls == 2;
    if (c.is64 && size < 64) { snprintf(err, err_cap, "truncated ELF header"); return false; }
    c.type = rd_u16(file, 16);
    c.machine = rd_u16(file, 18);
    const u64 entry = c.is64 ? rd_u64(file, 24) : rd_u32(file, 24);
    const u64 phoff = c.is64 ? rd_u64(file, 32) : rd_u32(file, 28);
    const u64 shoff = c.is64 ? rd_u64(file, 40) : rd_u32(file, 32);
    const u32 hb = c.is64 ? 54 : 42;                  // e_phentsize
    const u16 phentsize = rd_u16(file, hb), shentsize = rd_u16(file, hb + 4);
    u32 phnum = rd_u16(file, hb + 2), shnum = rd_u16(file, hb + 6), shstrndx = rd_u16(file, hb + 8);

    if (c.machine == EM_X86_64) { img->arch = ARCH_X64; img->abi = ABI_SYSV64; img->isa = ISA_X64; }
    else if (c.machine == EM_386) { img->arch = ARCH_X86; img->abi = ABI_SYSV32; img->isa = ISA_X86; }
    else if (c.machine == EM_AARCH64) { img->arch = ARCH_ARM64; img->abi = ABI_AAPCS64; img->isa = ISA_ARM64; }
    else if (c.machine == EM_ARM) { img->arch = ARCH_ARM32; img->abi = ABI_AAPCS32; img->isa = (entry & 1) ? ISA_THUMB : ISA_ARM32; }
    else { snprintf(err, err_cap, "unsupported ELF machine %u (only x86 / x86-64 / ARM / AArch64)", c.machine); return false; }
    if (img->arch == ARCH_X64 && !c.is64) img_warn(img, "x32 ABI (ELF32 x86-64): pointers are read as 64-bit");
    if (img->arch == ARCH_ARM64 && !c.is64) img_warn(img, "ELF32 AArch64 (ILP32): pointers are read as 64-bit");
    if (img->arch == ARCH_ARM32 && c.is64) img_warn(img, "ELF64 EM_ARM header mismatch");
    c.ptr = c.is64 ? 8 : 4;
    if (c.type == ET_CORE) { snprintf(err, err_cap, "ELF core dumps are not supported"); return false; }
    if (c.type != ET_REL && c.type != ET_EXEC && c.type != ET_DYN) {
        snprintf(err, err_cap, "unsupported ELF type %u", c.type);
        return false;
    }
    img->format = c.type == ET_REL ? FMT_ELF_REL : FMT_ELF;

    // Section headers (extended counts live in section 0).
    const u32 sh_need = c.is64 ? 64 : 40;
    if (shoff && shentsize >= sh_need) {
        ElfSh s0 = {};
        if (read_shdr(&c, view_sub(file, shoff, shentsize), &s0)) {
            if (shnum == 0) shnum = s0.size > MAX_SECTIONS ? MAX_SECTIONS : (u32)s0.size;
            if (shstrndx == SHN_XINDEX) shstrndx = s0.link;
            if (phnum == 0xFFFF) phnum = s0.info;
        }
        if (shnum > MAX_SECTIONS) { img_warn(img, "%u sections, only %u read", shnum, MAX_SECTIONS); shnum = MAX_SECTIONS; }
        const u64 max_fit = shoff < size ? (size - shoff) / shentsize : 0;
        if (shnum > max_fit) shnum = (u32)max_fit;
        c.sh = arena_push_array<ElfSh>(arena, shnum ? shnum : 1);
        for (u32 i = 0; c.sh && i < shnum; ++i) {
            if (!read_shdr(&c, view_sub(file, shoff + (u64)i * shentsize, shentsize), &c.sh[i])) {
                img_warn(img, "section header table truncated after %u entries", i);
                break;
            }
            c.shnum = i + 1;
        }
    } else if (shoff) {
        img_warn(img, "bad section header entry size %u", shentsize);
    }
    if (shstrndx < c.shnum) c.shstr = elf_section_view(&c, shstrndx);

    const u32 ph_need = c.is64 ? 56 : 32;
    if (phoff && phnum && phentsize >= ph_need) {
        if (phnum > MAX_PHDRS) { img_warn(img, "%u program headers, only %u read", phnum, MAX_PHDRS); phnum = MAX_PHDRS; }
        c.ph = arena_push_array<ElfPh>(arena, phnum);
        for (u32 i = 0; c.ph && i < phnum; ++i) {
            if (!read_phdr(&c, view_sub(file, phoff + (u64)i * phentsize, phentsize), &c.ph[i])) {
                img_warn(img, "program header table truncated after %u entries", i);
                break;
            }
            c.phnum = i + 1;
        }
    } else if (phnum && c.type != ET_REL) {
        img_warn(img, "bad program header table");
    }

    c.info = arena_push_array<ElfInfo>(arena, 1);
    if (!c.info) { snprintf(err, err_cap, "out of memory"); return false; }
    c.info->elf_class = cls;
    c.info->osabi = data[7];
    c.info->type = c.type;
    c.info->machine = c.machine;
    c.info->got = RVA_NONE;
    img->elf = c.info;
    build_section_table(&c);

    bool ok;
    if (c.type == ET_REL) {
        ok = elf_load_rel(&c, err, err_cap);
    } else {
        ok = layout_exec(&c, err, err_cap);
        if (ok) {
            for (u32 i = 0; i < c.phnum; ++i)
                if (c.ph[i].type == PT_INTERP) c.info->interp = view_str(view_sub(file, c.ph[i].offset, c.ph[i].filesz), 0, 4096);
            if (entry) {
                bool thumb_entry = false;
                img->entry = elf_code_rva(&c, entry, &thumb_entry);
                if (thumb_entry) img->isa = ISA_THUMB;
                if (img->entry == RVA_NONE) img_warn(img, "entry point 0x%llX outside the image", (unsigned long long)entry);
            }
            elf_load_dynamic(&c);
            elf_load_symtabs(&c);
            load_eh_frame(&c);
            elf_load_arm_exidx(&c, nullptr);
            elf_find_main(&c);
            c.info->pie = c.type == ET_DYN && (c.info->pie || c.info->interp);
            img->is_dll = c.type == ET_DYN && !c.info->pie;
        }
    }
    if (ok) {
        load_notes(&c);
        finish(&c);
    }
    free_ctx(&c);
    if (!ok && img->mem) {
        VirtualFree(img->mem, 0, MEM_RELEASE);
        img->mem = nullptr;
    }
    return ok;
}
