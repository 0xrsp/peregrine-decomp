// ELF loader (PLAN.md §6.10): ELF32 / ELF64 little-endian x86 / x86-64, ET_EXEC / ET_DYN / ET_REL. This file:
// headers, program / section headers, image layout from PT_LOAD, segments, notes, .eh_frame seeds, the section
// table and the final copy into the arena. Every offset and size is untrusted: reads go through bounds-checked
// views, malformed parts are skipped with a warning.
#include "fmt/elf_internal.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>

ElfDecompressFn g_elf_decompress = nullptr;

static constexpr u32 MAX_SECTIONS = 1u << 16;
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

static bool read_phdr(const ElfCtx* c, View v, ElfPhdr* p) {
    if (c->is64) {
        if (v.n < 56) return false;
        *p = { rd_u32(v, 0), rd_u32(v, 4), rd_u64(v, 8), rd_u64(v, 16), rd_u64(v, 32), rd_u64(v, 40), rd_u64(v, 48) };
    } else {
        if (v.n < 32) return false;
        *p = { rd_u32(v, 0), rd_u32(v, 24), rd_u32(v, 4), rd_u32(v, 8), rd_u32(v, 16), rd_u32(v, 20), rd_u32(v, 28) };
    }
    return true;
}

static bool read_shdr(const ElfCtx* c, View v, ElfShdr* s) {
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

// ---- .eh_frame ----------------------------------------------------------------------------------------------

static bool read_uleb(View v, u64* off, u64* out) {
    u64 r = 0;
    for (u32 shift = 0; shift < 64; shift += 7) {
        if (*off >= v.n) return false;
        const u8 b = v.p[(*off)++];
        r |= (u64)(b & 0x7F) << shift;
        if (!(b & 0x80)) { *out = r; return true; }
    }
    return false;
}

static bool read_sleb(View v, u64* off, i64* out) {
    u64 r = 0;
    u32 shift = 0;
    u8 b = 0;
    do {
        if (*off >= v.n || shift >= 64) return false;
        b = v.p[(*off)++];
        r |= (u64)(b & 0x7F) << shift;
        shift += 7;
    } while (b & 0x80);
    if (shift < 64 && (b & 0x40)) r |= ~0ull << shift;
    *out = (i64)r;
    return true;
}

// DW_EH_PE-encoded pointer at `*off` of v (image view; `va0` = VA of v.p[0]). Advances *off.
static bool read_encoded(View v, u64* off, u8 enc, u64 va0, u32 ptr, u64* out) {
    if (enc == 0xFF) { *out = 0; return true; }      // DW_EH_PE_omit
    const u64 field_va = va0 + *off;
    u64 val = 0;
    switch (enc & 0x0F) {
        case 0x00: val = ptr == 8 ? rd_u64(v, *off) : rd_u32(v, *off); if (!view_ok(v, *off, ptr)) return false; *off += ptr; break;
        case 0x01: if (!read_uleb(v, off, &val)) return false; break;
        case 0x02: if (!view_ok(v, *off, 2)) return false; val = rd_u16(v, *off); *off += 2; break;
        case 0x03: if (!view_ok(v, *off, 4)) return false; val = rd_u32(v, *off); *off += 4; break;
        case 0x04: if (!view_ok(v, *off, 8)) return false; val = rd_u64(v, *off); *off += 8; break;
        case 0x09: { i64 s; if (!read_sleb(v, off, &s)) return false; val = (u64)s; break; }
        case 0x0A: if (!view_ok(v, *off, 2)) return false; val = (u64)(i64)(i16)rd_u16(v, *off); *off += 2; break;
        case 0x0B: if (!view_ok(v, *off, 4)) return false; val = (u64)(i64)(i32)rd_u32(v, *off); *off += 4; break;
        case 0x0C: if (!view_ok(v, *off, 8)) return false; val = rd_u64(v, *off); *off += 8; break;
        default: return false;
    }
    switch (enc & 0x70) {
        case 0x00: break;
        case 0x10: val += field_va; break;           // pcrel
        default: return false;                        // textrel / datarel / funcrel / aligned: not used in .eh_frame
    }
    if (ptr == 4) val &= 0xFFFFFFFFull;
    *out = val;
    return true;
}

// FDE pointer encoding of the CIE starting (length field) at `cie` in v, from its "zR" augmentation. 0xFF on error.
static u8 cie_fde_encoding(View v, u64 cie, u64 va0, u32 ptr) {
    u64 len = rd_u32(v, cie), off = cie + 4;
    if (len == 0xFFFFFFFFu) { len = rd_u64(v, cie + 4); off = cie + 12; }
    if (len > v.n || off > v.n - len || rd_u32(v, off) != 0) return 0xFF;
    const View r = view_sub(v, 0, off + len);
    off += 4;                                         // past the CIE id
    const u8 version = rd_u8(r, off++);
    const char* aug = view_str(r, off, 32);
    if (!aug) return 0xFF;
    off += strlen(aug) + 1;
    if (aug[0] == 'e' && aug[1] == 'h') off += ptr;  // ancient GCC "eh" augmentation
    if (version >= 4) off += 2;                       // address_size, segment_size
    u64 tmp;
    i64 stmp;
    if (!read_uleb(r, &off, &tmp) || !read_sleb(r, &off, &stmp)) return 0xFF;
    if (version == 1) ++off;
    else if (!read_uleb(r, &off, &tmp)) return 0xFF;
    if (aug[0] != 'z') return 0x00;                   // absptr
    if (!read_uleb(r, &off, &tmp)) return 0xFF;
    u8 fde_enc = 0x00;
    for (const char* a = aug + 1; *a; ++a) {
        if (*a == 'R') fde_enc = rd_u8(r, off++);
        else if (*a == 'L') ++off;
        else if (*a == 'P') {
            const u8 enc = rd_u8(r, off++);
            u64 dummy;
            if (!read_encoded(r, &off, enc & 0x7F, va0, ptr, &dummy)) return 0xFF;
        } else if (*a != 'S' && *a != 'B' && *a != 'G') {
            break;                                    // unknown: the rest can't be parsed, R usually came first
        }
    }
    return fde_enc;
}

void elf_eh_frame_starts(ElfCtx* c, Rva start, u64 size) {
    Image* img = c->img;
    if (start >= img->mem_size) return;
    if (size > img->mem_size - start) size = img->mem_size - start;
    const View v = { img->mem + start, size };
    const u64 va0 = img->base + start;
    struct CieCache { u64 off; u8 enc; } cache[16] = {};
    u32 cached = 0, bad = 0;
    u64 off = 0;
    for (u32 guard = 0; off + 4 <= v.n && guard < (1u << 24); ++guard) {
        u64 len = rd_u32(v, off);
        u64 hdr = 4;
        if (len == 0) break;                          // terminator
        if (len == 0xFFFFFFFFu) { len = rd_u64(v, off + 4); hdr = 12; }
        const u64 rec = off + hdr;
        if (len > v.n || rec > v.n - len || len < 4) { ++bad; break; }
        const u64 end = rec + len;
        const u32 id = rd_u32(v, rec);
        if (id != 0 && hdr == 4) {                    // FDE: id = distance back to its CIE
            const u64 cie = (u64)id <= rec ? rec - id : ~0ull;
            u8 enc = 0xFF;
            for (u32 k = 0; k < cached; ++k)
                if (cache[k].off == cie) enc = cache[k].enc;
            if (enc == 0xFF && cie < rec) {
                enc = cie_fde_encoding(v, cie, va0, c->ptr);
                cache[cached < 16 ? cached++ : (cie & 15)] = { cie, enc };
            }
            u64 p = rec + 4, pc = 0, range = 0;
            const View fv = view_sub(v, 0, end);
            if (enc != 0xFF && read_encoded(fv, &p, enc, va0, c->ptr, &pc) && read_encoded(fv, &p, enc & 0x0F, va0, c->ptr, &range)) {
                const Rva r = image_rva(img, pc);
                if (range && r != RVA_NONE && image_is_exec(img, r)) vec_push(&c->starts, r);
            } else {
                ++bad;
            }
        }
        off = end;
    }
    if (bad) img_warn(img, "%u malformed .eh_frame records", bad);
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
    bool any = false;
    for (u32 i = 0; i < c->phnum; ++i) {
        const ElfPhdr& p = c->ph[i];
        if (p.type != PT_NOTE) continue;
        parse_notes(c, view_sub(c->file, p.offset, p.filesz), (u32)p.align);
        any = true;
    }
    if (any) return;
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
        const ElfShdr& s = c->sh[i];
        ElfSection* o = &info->sections[i];
        o->name = elf_sec_name(c, i);
        o->type = s.type; o->flags = s.flags; o->addr = s.addr; o->offset = s.offset; o->size = s.size;
        o->entsize = s.entsize; o->link = s.link; o->info = s.info;
        o->rva = RVA_NONE;
        o->raw_size = s.size;
        if (s.type == SHT_NOBITS) continue;
        const View d = elf_section_view(c, i);
        if (s.flags & SHF_COMPRESSED) {
            const u32 ct = rd_u32(d, 0);
            o->compress = ct == 1 ? ELF_ZLIB : ct == 2 ? ELF_ZSTD : ELF_RAW;
            o->raw_size = c->is64 ? rd_u64(d, 8) : rd_u32(d, 4);
            if (o->compress != ELF_RAW) ++info->compressed_count;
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
    if (info->compressed_count)
        img_warn(c->img, "%u compressed sections (zlib / zstd decompression not available yet)", info->compressed_count);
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
    const u64 hdr = s->compress == ELF_ZDEBUG ? 12 : (img->elf && img->elf->elf_class == 2 ? 24 : 12);
    if (!g_elf_decompress || !arena || s->size < hdr || s->raw_size > 1 * GiB) return nullptr;
    u8* dst = (u8*)arena_push(arena, s->raw_size ? s->raw_size : 1, 16);
    if (!dst || !g_elf_decompress(s->compress, src + hdr, s->size - hdr, dst, s->raw_size)) return nullptr;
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
        ElfPhdr& p = c->ph[i];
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
        const ElfPhdr& p = c->ph[i];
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
        const ElfShdr& s = c->sh[i];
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
        const ElfPhdr& p = c->ph[i];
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
            const u64 at = p.offset + in_file;
            u64 n = in_file < p.filesz && at < c->file.n ? p.filesz - in_file : 0;
            if (n > to - from) n = to - from;
            if (n > c->file.n - at) n = c->file.n - at;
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
        const ElfShdr& s = c->sh[i];
        if (s.type == SHT_NOBITS || !(s.flags & SHF_ALLOC) || strcmp(elf_sec_name(c, i), ".eh_frame")) continue;
        const Rva r = image_rva(c->img, s.addr);
        if (r != RVA_NONE) { elf_eh_frame_starts(c, r, s.size); return; }
    }
    // Stripped section headers: PT_GNU_EH_FRAME points at .eh_frame_hdr, which points at .eh_frame.
    for (u32 i = 0; i < c->phnum; ++i) {
        const ElfPhdr& p = c->ph[i];
        if (p.type != PT_GNU_EH_FRAME) continue;
        const Rva hdr = image_rva(c->img, p.vaddr);
        if (hdr == RVA_NONE) return;
        const View v = view_from(img_view(c->img), hdr);
        if (rd_u8(v, 0) != 1) return;
        u64 off = 4, eh = 0;
        if (!read_encoded(v, &off, rd_u8(v, 1), c->img->base + hdr, c->ptr, &eh)) return;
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

static void finish(ElfCtx* c) {
    Image* img = c->img;
    c->relocs.count = ld_sort_unique(c->relocs.data, c->relocs.count);
    c->starts.count = ld_sort_unique(c->starts.data, c->starts.count);
    if (c->imports.count > 1) qsort(c->imports.data, c->imports.count, sizeof(Import), cmp_import);
    img->relocs = copy_vec(c->arena, &c->relocs, &img->reloc_count);
    img->func_starts = copy_vec(c->arena, &c->starts, &img->func_start_count);
    img->imports = copy_vec(c->arena, &c->imports, &img->import_count);
    img->syms = copy_vec(c->arena, &c->syms, &img->sym_count);
    img->exports = copy_vec(c->arena, &c->exports, &img->export_count);
}

static void free_ctx(ElfCtx* c) {
    vec_free(&c->relocs);
    vec_free(&c->starts);
    vec_free(&c->imports);
    vec_free(&c->syms);
    vec_free(&c->exports);
    vec_free(&c->irelative);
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

    if (c.machine == EM_X86_64) img->arch = ARCH_X64;
    else if (c.machine == EM_386) img->arch = ARCH_X86;
    else { snprintf(err, err_cap, "unsupported ELF machine %u (only x86 / x86-64)", c.machine); return false; }
    if (img->arch == ARCH_X64 && !c.is64) img_warn(img, "x32 ABI (ELF32 x86-64): pointers are read as 64-bit");
    c.ptr = c.is64 ? 8 : 4;
    if (c.type == ET_CORE) { snprintf(err, err_cap, "ELF core dumps are not supported"); return false; }
    if (c.type != ET_REL && c.type != ET_EXEC && c.type != ET_DYN) {
        snprintf(err, err_cap, "unsupported ELF type %u", c.type);
        return false;
    }
    img->format = c.type == ET_REL ? FMT_ELF_REL : FMT_ELF;
    img->abi = img->arch == ARCH_X64 ? ABI_SYSV64 : ABI_SYSV32;

    // Section headers (extended counts live in section 0).
    const u32 sh_need = c.is64 ? 64 : 40;
    if (shoff && shentsize >= sh_need) {
        ElfShdr s0 = {};
        if (read_shdr(&c, view_sub(file, shoff, shentsize), &s0)) {
            if (shnum == 0) shnum = s0.size > MAX_SECTIONS ? MAX_SECTIONS : (u32)s0.size;
            if (shstrndx == SHN_XINDEX) shstrndx = s0.link;
            if (phnum == 0xFFFF) phnum = s0.info;
        }
        if (shnum > MAX_SECTIONS) { img_warn(img, "%u sections, only %u read", shnum, MAX_SECTIONS); shnum = MAX_SECTIONS; }
        c.sh = arena_push_array<ElfShdr>(arena, shnum ? shnum : 1);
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
        c.ph = arena_push_array<ElfPhdr>(arena, phnum);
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
                img->entry = image_rva(img, entry);
                if (img->entry == RVA_NONE) img_warn(img, "entry point 0x%llX outside the image", (unsigned long long)entry);
            }
            elf_load_dynamic(&c);
            elf_load_symtabs(&c);
            load_eh_frame(&c);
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
