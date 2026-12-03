// Debug-section lookup in ELF / Mach-O / PE files (see elf_sections.h). Standalone: no dependency on fmt/.
#include "dbg/dwarf/elf_sections.h"
#include "core/arena.h"
#include <stdio.h>
#include <string.h>

static DwDecompressFn s_decompress;

void dwarf_set_decompressor(DwDecompressFn fn) { s_decompress = fn; }
DwDecompressFn dwarf_get_decompressor() { return s_decompress; }

namespace {
struct SecName {
    u8 id;
    const char* elf;            // ELF / PE name (also matched with ".dwo" suffix and as ".zdebug_*")
    const char* macho;          // Mach-O section name (16 chars max), null = none
};
}  // namespace

static const SecName SEC_NAMES[] = {
    { DWS_INFO, ".debug_info", "__debug_info" },
    { DWS_ABBREV, ".debug_abbrev", "__debug_abbrev" },
    { DWS_STR, ".debug_str", "__debug_str" },
    { DWS_LINE_STR, ".debug_line_str", "__debug_line_str" },
    { DWS_STR_OFFSETS, ".debug_str_offsets", "__debug_str_offs" },
    { DWS_ADDR, ".debug_addr", "__debug_addr" },
    { DWS_RANGES, ".debug_ranges", "__debug_ranges" },
    { DWS_RNGLISTS, ".debug_rnglists", "__debug_rnglists" },
    { DWS_LOC, ".debug_loc", "__debug_loc" },
    { DWS_LOCLISTS, ".debug_loclists", "__debug_loclists" },
    { DWS_LINE, ".debug_line", "__debug_line" },
    { DWS_TYPES, ".debug_types", "__debug_types" },
    { DWS_FRAME, ".debug_frame", "__debug_frame" },
    { DWS_EH_FRAME, ".eh_frame", "__eh_frame" },
    { DWS_EH_FRAME_HDR, ".eh_frame_hdr", nullptr },
    { DWS_EXCEPT_TABLE, ".gcc_except_table", "__gcc_except_tab" },
    { DWS_CU_INDEX, ".debug_cu_index", nullptr },
    { DWS_TU_INDEX, ".debug_tu_index", nullptr },
    { DWS_DEBUGLINK, ".gnu_debuglink", nullptr },
    { DWS_BUILD_ID, ".note.gnu.build-id", nullptr },
    { DWS_GOPCLNTAB, ".gopclntab", "__gopclntab" },
    { DWS_TEXT, ".text", "__text" },
};

const char* dwarf_section_name(u32 sec) {
    for (const SecName& s : SEC_NAMES)
        if (s.id == sec) return s.elf;
    return "?";
}

static u16 rd16(const u8* p) { u16 v; memcpy(&v, p, 2); return v; }
static u32 rd32(const u8* p) { u32 v; memcpy(&v, p, 4); return v; }
static u64 rd64(const u8* p) { u64 v; memcpy(&v, p, 8); return v; }
static u32 rd32be(const u8* p) { return (u32)p[0] << 24 | (u32)p[1] << 16 | (u32)p[2] << 8 | p[3]; }
static u64 rd64be(const u8* p) { return (u64)rd32be(p) << 32 | rd32be(p + 4); }

static bool in_file(u64 size, u64 off, u64 len) { return off <= size && len <= size - off; }

static void warn(DwarfSections* out, const char* msg) {
    const size_t n = strlen(out->warnings);
    if (n + 3 >= sizeof(out->warnings)) return;
    snprintf(out->warnings + n, sizeof(out->warnings) - n, "%s%s", n ? "; " : "", msg);
}

// Maps an ELF / PE section name to a slot; sets *dwo / *zdebug for ".dwo" and ".zdebug_" variants.
static int slot_for_name(const char* name, u32 len, bool* dwo, bool* zdebug) {
    *dwo = false;
    *zdebug = false;
    char buf[64];
    if (len == 0 || len >= sizeof(buf)) return -1;
    memcpy(buf, name, len);
    buf[len] = 0;
    if (len > 4 && memcmp(buf + len - 4, ".dwo", 4) == 0) { buf[len - 4] = 0; *dwo = true; }
    if (strncmp(buf, ".zdebug_", 8) == 0) {             // ".zdebug_info" -> ".debug_info"
        memmove(buf + 1, buf + 2, strlen(buf + 2) + 1);
        *zdebug = true;
    }
    for (const SecName& s : SEC_NAMES)
        if (strcmp(buf, s.elf) == 0) return s.id;
    return -1;
}

static constexpr u64 MAX_DECOMP_SECTION = 256 * MiB;
static constexpr u64 MAX_DECOMP_TOTAL = 512 * MiB;

// Stores a section, decompressing it through the hook when needed. `src` / `src_size` are the stored bytes.
static void set_section(DwarfSections* out, int slot, const u8* src, u64 src_size, u64 file_off, u64 addr,
                        u32 ztype, u64 zsize, bool compressed, Arena* arena, u64* decomp_used) {
    DwSection* s = &out->sec[slot];
    if (s->data || (s->flags & DSF_UNAVAILABLE)) return;    // first one wins
    s->addr = addr;
    s->file_off = file_off;
    if (!compressed) {
        s->data = src;
        s->size = src_size;
        return;
    }
    s->flags = DSF_COMPRESSED;
    s->size = zsize;
    u8* dst = nullptr;
    const u64 ratio_cap = src_size <= (MAX_DECOMP_SECTION / 100) ? src_size * 100 + 1 * MiB : MAX_DECOMP_SECTION;
    const u64 sec_cap = ratio_cap < MAX_DECOMP_SECTION ? ratio_cap : MAX_DECOMP_SECTION;
    const u64 used = decomp_used ? *decomp_used : 0;
    const bool within_budget = zsize > 0 && zsize <= sec_cap && used <= MAX_DECOMP_TOTAL && zsize <= MAX_DECOMP_TOTAL - used;
    if (s_decompress && arena && within_budget) {
        dst = (u8*)arena_push(arena, zsize, 16);
        if (dst && decomp_used) *decomp_used += zsize;
    }
    if (dst && s_decompress(ztype, src, src_size, dst, zsize)) {
        s->data = dst;
        return;
    }
    s->flags |= DSF_UNAVAILABLE;
    s->size = 0;
    char msg[96];
    snprintf(msg, sizeof(msg), "%s is compressed and could not be decompressed", dwarf_section_name((u32)slot));
    warn(out, msg);
}

// ---- ELF ---------------------------------------------------------------------------------------------------

struct ElfShdr { u32 name, type; u64 flags, addr, offset, size; u32 link; };

static bool elf_shdr(const u8* f, u64 size, bool is64, u64 shoff, u32 entsize, u32 i, ElfShdr* sh) {
    const u64 delta = (u64)i * entsize;
    if (shoff > size || delta > size - shoff) return false;
    const u64 off = shoff + delta;
    if (!in_file(size, off, is64 ? 64 : 40)) return false;
    const u8* p = f + off;
    sh->name = rd32(p);
    sh->type = rd32(p + 4);
    if (is64) {
        sh->flags = rd64(p + 8); sh->addr = rd64(p + 16); sh->offset = rd64(p + 24); sh->size = rd64(p + 32);
        sh->link = rd32(p + 40);
    } else {
        sh->flags = rd32(p + 8); sh->addr = rd32(p + 12); sh->offset = rd32(p + 16); sh->size = rd32(p + 20);
        sh->link = rd32(p + 24);
    }
    return true;
}

struct ElfPhdr { u32 type; u64 offset, vaddr, filesz, memsz; };

static bool elf_phdr(const u8* f, u64 size, bool is64, u64 phoff, u32 entsize, u32 i, ElfPhdr* ph) {
    const u64 delta = (u64)i * entsize;
    if (phoff > size || delta > size - phoff) return false;
    const u64 off = phoff + delta;
    if (!in_file(size, off, is64 ? 56 : 32)) return false;
    const u8* p = f + off;
    ph->type = rd32(p);
    if (is64) {
        ph->offset = rd64(p + 8); ph->vaddr = rd64(p + 16); ph->filesz = rd64(p + 32); ph->memsz = rd64(p + 40);
    } else {
        ph->offset = rd32(p + 4); ph->vaddr = rd32(p + 8); ph->filesz = rd32(p + 16); ph->memsz = rd32(p + 20);
    }
    return true;
}

namespace {
struct ElfSecFile {
    bool is64;
    u64 shoff, phoff;
    u32 shentsize, shnum, shstrndx, phentsize, phnum;
};
}  // namespace

static bool elf_header(const u8* f, u64 size, ElfSecFile* e) {
    if (size < 52 || memcmp(f, "\x7F" "ELF", 4) != 0) return false;
    if (f[5] != 1) return false;                        // little-endian only (x86)
    e->is64 = f[4] == 2;
    if (!e->is64 && f[4] != 1) return false;
    if (e->is64 && size < 64) return false;
    if (e->is64) {
        e->phoff = rd64(f + 0x20); e->shoff = rd64(f + 0x28);
        e->phentsize = rd16(f + 0x36); e->phnum = rd16(f + 0x38);
        e->shentsize = rd16(f + 0x3A); e->shnum = rd16(f + 0x3C); e->shstrndx = rd16(f + 0x3E);
    } else {
        e->phoff = rd32(f + 0x1C); e->shoff = rd32(f + 0x20);
        e->phentsize = rd16(f + 0x2A); e->phnum = rd16(f + 0x2C);
        e->shentsize = rd16(f + 0x2E); e->shnum = rd16(f + 0x30); e->shstrndx = rd16(f + 0x32);
    }
    if (e->shentsize < (e->is64 ? 64u : 40u)) e->shnum = 0;
    if (e->phentsize < (e->is64 ? 56u : 32u)) e->phnum = 0;
    if (e->shoff && e->shentsize >= (e->is64 ? 64u : 40u)) {      // extended numbering lives in section 0
        ElfShdr s0;
        if ((e->shnum == 0 || e->shstrndx == 0xFFFF) && elf_shdr(f, size, e->is64, e->shoff, e->shentsize, 0, &s0)) {
            if (e->shnum == 0) e->shnum = (u32)(s0.size < 0x100000 ? s0.size : 0x100000);
            if (e->shstrndx == 0xFFFF) e->shstrndx = s0.link;
        }
    }
    if (!e->shoff) e->shnum = 0;
    if (e->shnum > 0x100000) e->shnum = 0x100000;
    return true;
}

// Section name (NUL-terminated inside shstrtab) or null.
static const char* elf_name(const u8* f, const ElfShdr* strtab, u32 off, u32* len) {
    if (off >= strtab->size) return nullptr;
    const u8* s = f + strtab->offset + off;
    const u8* nul = (const u8*)memchr(s, 0, (size_t)(strtab->size - off));
    if (!nul) return nullptr;
    *len = (u32)(nul - s);
    return (const char*)s;
}

static bool elf_file_off_of_va(const u8* f, u64 size, const ElfSecFile* e, u64 va, u64* off, u64* avail) {
    for (u32 i = 0; i < e->phnum && i < 4096; ++i) {
        ElfPhdr ph;
        if (!elf_phdr(f, size, e->is64, e->phoff, e->phentsize, i, &ph) || ph.type != 1) continue;
        if (va >= ph.vaddr && va - ph.vaddr < ph.filesz && in_file(size, ph.offset, ph.filesz)) {
            *off = ph.offset + (va - ph.vaddr);
            *avail = ph.filesz - (va - ph.vaddr);
            return true;
        }
    }
    return false;
}

static bool sections_elf(DwarfSections* out, const u8* f, u64 size, Arena* arena) {
    ElfSecFile e;
    if (!elf_header(f, size, &e)) return false;
    out->container = DWC_ELF;
    out->addr_size = e.is64 ? 8 : 4;

    u64 lowest = ~0ull;
    for (u32 i = 0; i < e.phnum && i < 4096; ++i) {
        ElfPhdr ph;
        if (!elf_phdr(f, size, e.is64, e.phoff, e.phentsize, i, &ph)) break;
        if (ph.type == 1 && ph.vaddr < lowest) lowest = ph.vaddr;
    }
    out->image_base = lowest == ~0ull ? 0 : lowest;

    ElfShdr strtab = {};
    const bool have_names = e.shnum && e.shstrndx < e.shnum &&
                            elf_shdr(f, size, e.is64, e.shoff, e.shentsize, e.shstrndx, &strtab) &&
                            strtab.type != 8 && in_file(size, strtab.offset, strtab.size);
    if (e.shnum && !have_names) warn(out, "ELF section names unreadable");
    u64 decomp_used = 0;
    for (u32 i = 1; have_names && i < e.shnum; ++i) {
        ElfShdr sh;
        if (!elf_shdr(f, size, e.is64, e.shoff, e.shentsize, i, &sh)) { warn(out, "ELF section table truncated"); break; }
        u32 len = 0;
        const char* name = elf_name(f, &strtab, sh.name, &len);
        if (!name) continue;
        bool dwo, zdebug;
        const int slot = slot_for_name(name, len, &dwo, &zdebug);
        if (slot < 0 || sh.type == 8 /* NOBITS */) continue;
        if (!in_file(size, sh.offset, sh.size)) { warn(out, "ELF section outside the file"); continue; }
        if (dwo) out->dwo = true;
        const u8* src = f + sh.offset;
        u64 src_size = sh.size;
        if (sh.flags & 0x800) {                         // SHF_COMPRESSED: Elf32_Chdr / Elf64_Chdr
            const u32 hdr = e.is64 ? 24 : 12;
            if (src_size < hdr) { warn(out, "bad compression header"); continue; }
            const u32 type = rd32(src);
            const u64 zsize = e.is64 ? rd64(src + 8) : rd32(src + 4);
            set_section(out, slot, src + hdr, src_size - hdr, sh.offset, sh.addr, type, zsize, true, arena, &decomp_used);
        } else if (zdebug) {                            // "ZLIB" + big-endian u64 size
            if (src_size < 12 || memcmp(src, "ZLIB", 4) != 0) {
                set_section(out, slot, src, src_size, sh.offset, sh.addr, 0, 0, false, arena, &decomp_used);
                continue;
            }
            set_section(out, slot, src + 12, src_size - 12, sh.offset, sh.addr, DWZ_ZLIB, rd64be(src + 4), true, arena, &decomp_used);
        } else {
            set_section(out, slot, src, src_size, sh.offset, sh.addr, 0, 0, false, arena, &decomp_used);
        }
    }

    // Without section headers (or a stripped table): build-id from PT_NOTE, eh_frame_hdr from PT_GNU_EH_FRAME.
    for (u32 i = 0; i < e.phnum && i < 4096; ++i) {
        ElfPhdr ph;
        if (!elf_phdr(f, size, e.is64, e.phoff, e.phentsize, i, &ph) || !in_file(size, ph.offset, ph.filesz)) continue;
        if (ph.type == 4 && !out->sec[DWS_BUILD_ID].data) {
            // Only take a note segment that holds an NT_GNU_BUILD_ID note (debugfile.cpp parses it).
            const u8* p = f + ph.offset;
            u64 o = 0;
            while (o + 12 <= ph.filesz) {
                const u32 nsz = rd32(p + o), dsz = rd32(p + o + 4), type = rd32(p + o + 8);
                const u64 next = o + 12 + (((u64)nsz + 3) & ~3ull) + (((u64)dsz + 3) & ~3ull);
                if (next > ph.filesz) break;
                if (type == 3 && nsz == 4 && memcmp(p + o + 12, "GNU", 4) == 0) {
                    out->sec[DWS_BUILD_ID] = { p + o, next - o, ph.vaddr + o, ph.offset + o, 0 };
                    break;
                }
                o = next;
            }
        }
        if (ph.type == 0x6474E550 && !out->sec[DWS_EH_FRAME_HDR].data)
            out->sec[DWS_EH_FRAME_HDR] = { f + ph.offset, ph.filesz, ph.vaddr, ph.offset, 0 };
    }
    // .eh_frame located through the header's eh_frame_ptr (absolute or pcrel sdata4 / udata4 / sdata8).
    DwSection* hdr = &out->sec[DWS_EH_FRAME_HDR];
    if (!out->sec[DWS_EH_FRAME].data && hdr->data && hdr->size >= 8 && hdr->data[0] == 1) {
        const u8 enc = hdr->data[1];
        i64 v = 0;
        bool ok = !(enc & 0x80);                        // DW_EH_PE_indirect: needs runtime dereference
        switch (enc & 0x0F) {
        case 0x00:
            if (e.is64) { if (hdr->size >= 12) v = (i64)rd64(hdr->data + 4); else ok = false; }
            else v = (i64)rd32(hdr->data + 4);
            break;
        case 0x03: v = (i64)rd32(hdr->data + 4); break;
        case 0x04: if (hdr->size >= 12) v = (i64)rd64(hdr->data + 4); else ok = false; break;
        case 0x0B: v = (i32)rd32(hdr->data + 4); break;
        case 0x0C: if (hdr->size >= 12) v = (i64)rd64(hdr->data + 4); else ok = false; break;
        default: ok = false;
        }
        if ((enc & 0x70) == 0x10) v += (i64)(hdr->addr + 4);
        else if ((enc & 0x70) == 0x30) v += (i64)hdr->addr;
        else if ((enc & 0x70) != 0) ok = false;
        u64 off, avail;
        if (ok && elf_file_off_of_va(f, size, &e, (u64)v, &off, &avail))
            out->sec[DWS_EH_FRAME] = { f + off, avail, (u64)v, off, 0 };
    }
    return true;
}

// ---- Mach-O -------------------------------------------------------------------------------------------------

// Picks the x86-64 (else i386) slice of a fat file; returns the thin image.
static bool macho_slice(const u8* f, u64 size, const u8** img, u64* img_size) {
    if (size < 8) return false;
    const u32 magic = rd32be(f);
    if (magic != 0xCAFEBABE && magic != 0xCAFEBABF) {
        *img = f;
        *img_size = size;
        return true;
    }
    const bool fat64 = magic == 0xCAFEBABF;
    const u32 n = rd32be(f + 4);
    if (n > 64) return false;                           // also rejects Java class files (n = version >= 45)
    const u32 esz = fat64 ? 32 : 20;
    u64 best_off = 0, best_size = 0;
    int best_rank = 0;
    for (u32 i = 0; i < n; ++i) {
        const u64 o = 8 + (u64)i * esz;
        if (!in_file(size, o, esz)) return false;
        const u32 cpu = rd32be(f + o);
        const u64 off = fat64 ? rd64be(f + o + 8) : rd32be(f + o + 8);
        const u64 sz = fat64 ? rd64be(f + o + 16) : rd32be(f + o + 12);
        const int rank = cpu == 0x01000007 ? 2 : cpu == 7 ? 1 : 0;
        if (rank > best_rank && in_file(size, off, sz)) { best_rank = rank; best_off = off; best_size = sz; }
    }
    if (!best_rank) return false;
    *img = f + best_off;
    *img_size = best_size;
    return true;
}

// Calls fn(sectname16, segname16, addr, size, offset, type) for each section; returns false if not Mach-O.
template <class Fn> static bool macho_each_section(const u8* f, u64 size, u8* addr_size, u64* text_base, Fn fn) {
    if (size < 28) return false;
    const u32 magic = rd32(f);
    if (magic != 0xFEEDFACE && magic != 0xFEEDFACF) return false;
    const bool is64 = magic == 0xFEEDFACF;
    if (addr_size) *addr_size = is64 ? 8 : 4;
    const u32 ncmds = rd32(f + 16);
    u64 off = is64 ? 32 : 28;
    for (u32 i = 0; i < ncmds && i < 0x10000; ++i) {
        if (!in_file(size, off, 8)) break;
        const u32 cmd = rd32(f + off), cmdsize = rd32(f + off + 4);
        if (cmdsize < 8 || !in_file(size, off, cmdsize)) break;
        const u8* c = f + off;
        if ((cmd == 0x19 && is64 && cmdsize >= 72) || (cmd == 0x1 && !is64 && cmdsize >= 56)) {
            const u32 nsects = rd32(c + (is64 ? 64 : 48));
            const u64 vmaddr = is64 ? rd64(c + 24) : rd32(c + 24);
            if (text_base && memcmp(c + 8, "__TEXT\0", 7) == 0) *text_base = vmaddr;
            const u32 hsz = is64 ? 72 : 56, ssz = is64 ? 80 : 68;
            for (u32 s = 0; s < nsects && hsz + (u64)(s + 1) * ssz <= cmdsize; ++s) {
                const u8* p = c + hsz + (u64)s * ssz;
                const u64 a = is64 ? rd64(p + 32) : rd32(p + 32);
                const u64 sz = is64 ? rd64(p + 40) : rd32(p + 36);
                const u32 fo = rd32(p + (is64 ? 48 : 40));
                const u32 flags = rd32(p + (is64 ? 64 : 56));
                fn((const char*)p, (const char*)(p + 16), a, sz, (u64)fo, flags & 0xFF);
            }
        }
        off += cmdsize;
    }
    return true;
}

static bool macho_zerofill(u32 type) { return type == 1 || type == 0x0C || type == 0x12; }

static bool sections_macho(DwarfSections* out, const u8* file, u64 fsize, Arena* arena) {
    const u8* f;
    u64 size;
    if (!macho_slice(file, fsize, &f, &size)) return false;
    u64 text = 0;
    const bool ok = macho_each_section(f, size, &out->addr_size, &text,
        [&](const char* sect, const char* seg, u64 addr, u64 sz, u64 off, u32 type) {
            if (macho_zerofill(type)) return;
            for (const SecName& s : SEC_NAMES) {
                if (!s.macho || strncmp(sect, s.macho, 16) != 0) continue;
                if (s.id == DWS_TEXT && strncmp(seg, "__TEXT", 16) != 0) continue;
                if (!in_file(size, off, sz)) { warn(out, "Mach-O section outside the file"); return; }
                set_section(out, s.id, f + off, sz, (u64)(f - file) + off, addr, 0, 0, false, arena, nullptr);
                return;
            }
        });
    if (!ok) return false;
    out->container = DWC_MACHO;
    out->image_base = text;
    return true;
}

// ---- PE (MinGW / clang GNU-style DWARF in long-named sections) -----------------------------------------------

template <class Fn> static bool pe_each_section(const u8* f, u64 size, u8* addr_size, u64* image_base, Fn fn) {
    if (size < 0x40 || f[0] != 'M' || f[1] != 'Z') return false;
    const u32 pe = rd32(f + 0x3C);
    if (!in_file(size, pe, 24) || memcmp(f + pe, "PE\0\0", 4) != 0) return false;
    const u8* coff = f + pe + 4;
    const u32 nsec = rd16(coff + 2);
    const u32 symtab = rd32(coff + 8), nsyms = rd32(coff + 12);
    const u32 opt_size = rd16(coff + 16);
    const u64 opt = (u64)pe + 24;
    if (in_file(size, opt, 2)) {
        const u16 magic = rd16(f + opt);
        if (magic == 0x20B && in_file(size, opt + 24, 8)) { *addr_size = 8; *image_base = rd64(f + opt + 24); }
        else if (magic == 0x10B && in_file(size, opt + 28, 4)) { *addr_size = 4; *image_base = rd32(f + opt + 28); }
    }
    const u64 strtab = (u64)symtab + (u64)nsyms * 18;
    const u64 sec0 = opt + opt_size;
    for (u32 i = 0; i < nsec; ++i) {
        const u64 o = sec0 + (u64)i * 40;
        if (!in_file(size, o, 40)) break;
        const u8* s = f + o;
        char name[64];
        u32 len = 0;
        if (s[0] == '/' && symtab) {                    // "/123": offset into the COFF string table
            u32 n = 0;
            for (u32 k = 1; k < 8 && s[k] >= '0' && s[k] <= '9'; ++k) n = n * 10 + (u32)(s[k] - '0');
            const u64 at = strtab + n;
            if (!in_file(size, at, 1)) continue;
            const u64 avail = size - at;
            const u8* nul = (const u8*)memchr(f + at, 0, (size_t)(avail < 63 ? avail : 63));
            if (!nul) continue;
            len = (u32)(nul - (f + at));
            memcpy(name, f + at, len);
        } else {
            while (len < 8 && s[len]) { name[len] = (char)s[len]; ++len; }
        }
        name[len] = 0;
        const u32 vsize = rd32(s + 8), va = rd32(s + 12), raw = rd32(s + 16), ptr = rd32(s + 20);
        const u32 sz = vsize && vsize < raw ? vsize : raw;
        fn(name, len, *image_base + va, (u64)sz, (u64)ptr);
    }
    return true;
}

static bool sections_pe(DwarfSections* out, const u8* f, u64 size, Arena* arena) {
    u8 asz = 0;
    u64 base = 0;
    const bool ok = pe_each_section(f, size, &asz, &base, [&](const char* name, u32 len, u64 addr, u64 sz, u64 off) {
        bool dwo, zdebug;
        const int slot = slot_for_name(name, len, &dwo, &zdebug);
        if (slot < 0 || sz == 0) return;
        if (!in_file(size, off, sz)) { warn(out, "PE section outside the file"); return; }
        if (dwo) out->dwo = true;
        const u8* src = f + off;
        if (zdebug && sz >= 12 && memcmp(src, "ZLIB", 4) == 0)
            set_section(out, slot, src + 12, sz - 12, off, addr, DWZ_ZLIB, rd64be(src + 4), true, arena, nullptr);
        else
            set_section(out, slot, src, sz, off, addr, 0, 0, false, arena, nullptr);
    });
    if (!ok) return false;
    out->container = DWC_PE;
    out->addr_size = asz;
    out->image_base = base;
    return true;
}

bool dwarf_sections_from_file(DwarfSections* out, const u8* file, u64 size, Arena* arena) {
    *out = {};
    if (!file || size < 8) return false;
    if (sections_elf(out, file, size, arena)) return true;
    *out = {};
    if (sections_macho(out, file, size, arena)) return true;
    *out = {};
    if (sections_pe(out, file, size, arena)) return true;
    *out = {};
    return false;
}

bool dwarf_file_read_va(const u8* f, u64 size, u64 va, u8* out, u32 n) {
    if (!f || !out) return false;
    ElfSecFile e;
    if (elf_header(f, size, &e)) {
        u64 off, avail;
        if (elf_file_off_of_va(f, size, &e, va, &off, &avail)) {
            if (avail < n) return false;
            memcpy(out, f + off, n);
            return true;
        }
        if (e.phnum) return false;
        // Relocatable objects: section addresses.
        for (u32 i = 1; i < e.shnum; ++i) {
            ElfShdr sh;
            if (!elf_shdr(f, size, e.is64, e.shoff, e.shentsize, i, &sh)) return false;
            if (sh.type == 8 || !(sh.flags & 2) || va < sh.addr || va - sh.addr >= sh.size) continue;
            if (sh.size - (va - sh.addr) < n || !in_file(size, sh.offset + (va - sh.addr), n)) return false;
            memcpy(out, f + sh.offset + (va - sh.addr), n);
            return true;
        }
        return false;
    }
    const u8* img;
    u64 img_size;
    bool found = false;
    if (macho_slice(f, size, &img, &img_size) &&
        macho_each_section(img, img_size, nullptr, nullptr, [&](const char*, const char*, u64 addr, u64 sz, u64 off, u32 type) {
            if (found || macho_zerofill(type) || va < addr || va - addr >= sz || sz - (va - addr) < n) return;
            if (!in_file(img_size, off + (va - addr), n)) return;
            memcpy(out, img + off + (va - addr), n);
            found = true;
        }))
        return found;
    u8 asz = 0;
    u64 base = 0;
    pe_each_section(f, size, &asz, &base, [&](const char*, u32, u64 addr, u64 sz, u64 off) {
        if (found || va < addr || va - addr >= sz || sz - (va - addr) < n || !in_file(size, off + (va - addr), n)) return;
        memcpy(out, f + off + (va - addr), n);
        found = true;
    });
    return found;
}

bool dwarf_find_section(const u8* f, u64 size, const char* name, DwSection* out) {
    *out = {};
    if (!f || !name || !*name) return false;
    ElfSecFile e;
    if (elf_header(f, size, &e)) {
        ElfShdr strtab = {};
        if (!e.shnum || e.shstrndx >= e.shnum || !elf_shdr(f, size, e.is64, e.shoff, e.shentsize, e.shstrndx, &strtab) ||
            !in_file(size, strtab.offset, strtab.size))
            return false;
        const size_t want = strlen(name);
        for (u32 i = 1; i < e.shnum; ++i) {
            ElfShdr sh;
            if (!elf_shdr(f, size, e.is64, e.shoff, e.shentsize, i, &sh)) return false;
            u32 len = 0;
            const char* n = elf_name(f, &strtab, sh.name, &len);
            if (!n || len != want || memcmp(n, name, len) != 0) continue;
            if (sh.type == 8 || (sh.flags & 0x800) || !in_file(size, sh.offset, sh.size)) return false;
            *out = { f + sh.offset, sh.size, sh.addr, sh.offset, 0 };
            return true;
        }
        return false;
    }
    const u8* img;
    u64 img_size;
    char mname[17] = {};
    if (name[0] == '.') snprintf(mname, sizeof(mname), "__%s", name + 1);
    bool found = false;
    if (macho_slice(f, size, &img, &img_size) &&
        macho_each_section(img, img_size, nullptr, nullptr, [&](const char* sect, const char*, u64 addr, u64 sz, u64 off, u32 type) {
            if (found || macho_zerofill(type) || strncmp(sect, mname, 16) != 0 || !in_file(img_size, off, sz)) return;
            *out = { img + off, sz, addr, (u64)(img - f) + off, 0 };
            found = true;
        }))
        return found;
    u8 asz = 0;
    u64 base = 0;
    pe_each_section(f, size, &asz, &base, [&](const char* n, u32, u64 addr, u64 sz, u64 off) {
        if (found || strcmp(n, name) != 0 || !in_file(size, off, sz)) return;
        *out = { f + off, sz, addr, off, 0 };
        found = true;
    });
    return found;
}
