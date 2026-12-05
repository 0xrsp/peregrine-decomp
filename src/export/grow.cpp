// Binary growth for PE (x64 / x86) and ELF (x64 / x86): appends the grown area as R-X `.pgpatch` and RW-
// `.pgdata` sections / PT_LOAD segments so patched or recompiled code and its data can live in the binary.
#include "export/grow.h"
#include "core/arena.h"
#include <windows.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

constexpr u32 PE_MAX_IMAGE_SIZE = 1u << 31;
constexpr u32 PE_MAX_SECTIONS = 1024;
constexpr u64 IMAGE_MAX_SPAN = 0xFFFFF000ull;
constexpr u32 PE_SCN_PGPATCH = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;          // 0x60000020
constexpr u32 PE_SCN_PGDATA = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE; // 0xC0000040
constexpr u32 GROW_MAX_RUNS = 256;

constexpr u32 ELF_PT_LOAD = 1;
constexpr u32 ELF_PT_PHDR = 6;
constexpr u32 ELF_PF_X = 1;
constexpr u32 ELF_PF_W = 2;
constexpr u32 ELF_PF_R = 4;
constexpr u16 ELF_ET_EXEC = 2;
constexpr u16 ELF_ET_DYN = 3;
constexpr u32 ELF_SHT_PROGBITS = 1;
constexpr u32 ELF_SHT_STRTAB = 3;
constexpr u64 ELF_SHF_WRITE = 1;
constexpr u64 ELF_SHF_ALLOC = 2;
constexpr u64 ELF_SHF_EXECINSTR = 4;
constexpr u32 ELF_MAX_PHDRS = 4096;

struct PeHdr {
    u64 nt_off;
    u64 opt_off;
    u64 sec_table_off;
    u64 dirs_off;
    u16 num_sections;
    u16 size_of_opt;
    bool pe64;
    u32 sect_align;
    u32 file_align;
    u32 size_of_image;
    u32 size_of_headers;
    u16 dll_chars;
    u32 num_rva;
};

void set_err(char* err, u32 cap, const char* fmt, ...) {
    if (!err || !cap) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, cap, fmt, ap);
    va_end(ap);
}

void add_warn(char* warn, u32 cap, const char* text) {
    if (!warn || !cap || !text || !text[0]) return;
    const size_t n = strlen(warn);
    if (n + 1 >= cap) return;
    snprintf(warn + n, cap - n, "%s%s", n ? "; " : "", text);
}

u16 rd16(const u8* p) { u16 v; memcpy(&v, p, 2); return v; }
u32 rd32(const u8* p) { u32 v; memcpy(&v, p, 4); return v; }
u64 rd64(const u8* p) { u64 v; memcpy(&v, p, 8); return v; }
void wr16(u8* p, u16 v) { memcpy(p, &v, 2); }
void wr32(u8* p, u32 v) { memcpy(p, &v, 4); }
void wr64(u8* p, u64 v) { memcpy(p, &v, 8); }

u64 align_up_u64(u64 v, u64 a) {
    if (a <= 1) return v;
    const u64 rem = v % a;
    if (!rem) return v;
    const u64 add = a - rem;
    if (v > UINT64_MAX - add) return UINT64_MAX;
    return v + add;
}

bool parse_pe_hdr(const u8* file, u64 size, PeHdr* out) {
    *out = {};
    if (!file || size < 0x40 || file[0] != 'M' || file[1] != 'Z') return false;
    const u64 nt_off = rd32(file + 0x3C);
    if (nt_off > size || size - nt_off < 24) return false;
    if (memcmp(file + nt_off, "PE\0\0", 4) != 0) return false;
    const u16 num_sections = rd16(file + nt_off + 6);
    const u16 size_of_opt = rd16(file + nt_off + 20);
    const u64 opt_off = nt_off + 24;
    if (size_of_opt < 72 || opt_off > size || size_of_opt > size - opt_off) return false;
    const u16 magic = rd16(file + opt_off);
    if (magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC && magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return false;
    const bool pe64 = magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    const u32 min_opt = pe64 ? 112u : 96u;
    if (size_of_opt < min_opt) return false;
    const u64 nrva_off = opt_off + (pe64 ? 108u : 92u);
    const u64 dirs_off = opt_off + (pe64 ? 112u : 96u);
    u32 num_rva = rd32(file + nrva_off);
    const u32 max_dirs = (u32)((opt_off + size_of_opt - dirs_off) / 8u);
    if (num_rva > max_dirs) num_rva = max_dirs;
    if (num_rva > IMAGE_NUMBEROF_DIRECTORY_ENTRIES) num_rva = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;

    out->nt_off = nt_off;
    out->opt_off = opt_off;
    out->sec_table_off = opt_off + size_of_opt;
    out->dirs_off = dirs_off;
    out->num_sections = num_sections;
    out->size_of_opt = size_of_opt;
    out->pe64 = pe64;
    out->sect_align = rd32(file + opt_off + 32);
    out->file_align = rd32(file + opt_off + 36);
    out->size_of_image = rd32(file + opt_off + 56);
    out->size_of_headers = rd32(file + opt_off + 60);
    out->dll_chars = rd16(file + opt_off + 70);
    out->num_rva = num_rva;
    return true;
}

int cmp_grow_reloc(const void* a, const void* b) {
    const GrowReloc* x = (const GrowReloc*)a;
    const GrowReloc* y = (const GrowReloc*)b;
    return x->rva < y->rva ? -1 : x->rva > y->rva;
}

bool append_zeroed(Vec<u8>* v, u32 n) {
    if (!n) return true;
    if (v->count > UINT32_MAX - n) return false;
    const u32 want = v->count + n;
    if (!vec_reserve(v, want)) return false;
    memset(v->data + v->count, 0, n);
    v->count = want;
    return true;
}

u32 align_or_page(u32 align) { return align && (align & (align - 1)) == 0 ? align : 0x1000u; }

struct GrowRun {        // one section / segment of the grown area
    u32 off;
    u32 size;
    bool rw;
};

// `rw` must be sorted, disjoint, aligned to `align` and inside [0, size).
bool check_spans(u32 size, const GrowSpan* rw, u32 n, u32 align, char* err, u32 err_cap) {
    if (n && !rw) {
        set_err(err, err_cap, "null writable span array");
        return false;
    }
    u64 prev_end = 0;
    for (u32 i = 0; i < n; ++i) {
        const GrowSpan& s = rw[i];
        if (!s.size || s.off % align || s.size % align || s.off < prev_end || (u64)s.off + s.size > size) {
            set_err(err, err_cap, "invalid writable span 0x%X+0x%X in a 0x%X byte patch area", s.off, s.size, size);
            return false;
        }
        prev_end = (u64)s.off + s.size;
    }
    return true;
}

// Splits [0, size) into alternating R-X / RW- runs (adjacent writable spans merge).
bool build_runs(u32 size, const GrowSpan* rw, u32 n, Vec<GrowRun>* out, char* err, u32 err_cap) {
    out->count = 0;
    u32 at = 0;
    bool ok = true;
    for (u32 i = 0; i < n && ok; ++i) {
        if (rw[i].off > at) ok = vec_push(out, GrowRun{ at, rw[i].off - at, false });
        else if (out->count && out->data[out->count - 1].rw) {
            out->data[out->count - 1].size += rw[i].size;
            at = rw[i].off + rw[i].size;
            continue;
        }
        if (ok) ok = vec_push(out, GrowRun{ rw[i].off, rw[i].size, true });
        at = rw[i].off + rw[i].size;
    }
    if (ok && at < size) ok = vec_push(out, GrowRun{ at, size - at, false });
    if (!ok) set_err(err, err_cap, "out of memory");
    else if (out->count > GROW_MAX_RUNS) {
        set_err(err, err_cap, "patch area has too many code / data runs (%u)", out->count);
        ok = false;
    }
    return ok;
}

// Places `tail_size` bytes of loader metadata (PE relocations, ELF program headers) after the payload in an R-X
// run: appended to the last run when it is R-X, else a run of its own. Returns the tail's offset.
u64 add_tail_run(u32 size, u64 tail_size, Vec<GrowRun>* runs, bool* ok) {
    const bool last_rw = runs->count && runs->data[runs->count - 1].rw;
    const u64 off = last_rw ? size : align_up_u64(size, 16);
    const u64 end = off + tail_size;
    *ok = end <= UINT32_MAX;
    if (!*ok) return off;
    if (!runs->count || last_rw) *ok = vec_push(runs, GrowRun{ (u32)off, (u32)tail_size, false });
    else runs->data[runs->count - 1].size = (u32)(end - runs->data[runs->count - 1].off);
    return off;
}

bool build_pe_relocs(const Image* img, Rva old_rva, u32 old_size, const GrowReloc* relocs, u32 reloc_count,
                     Vec<u8>* out_blob, char* err, u32 err_cap) {
    // 1. Copy any existing valid IMAGE_BASE_RELOCATION blocks.
    if (old_rva && old_size >= 8 && img->mem && old_rva <= img->mem_size && old_size <= img->mem_size - old_rva) {
        const u8* base = img->mem + old_rva;
        u64 at = 0;
        while (at + 8 <= old_size) {
            const u32 blk_size = rd32(base + at + 4);
            if (blk_size < 8 || at + blk_size > old_size) break;
            const u32 aligned = (blk_size + 3u) & ~3u;
            const u32 dst_off = out_blob->count;
            if (!append_zeroed(out_blob, aligned)) {
                set_err(err, err_cap, "out of memory building base relocation table");
                return false;
            }
            memcpy(out_blob->data + dst_off, base + at, blk_size);
            wr32(out_blob->data + dst_off + 4, aligned);
            at += aligned;
        }
    }

    // 2. Validate, sort and deduplicate new relocations by RVA.
    Vec<GrowReloc> sorted = {};
    if (!vec_reserve(&sorted, reloc_count)) {
        set_err(err, err_cap, "out of memory sorting relocations");
        return false;
    }
    for (u32 i = 0; i < reloc_count; ++i) {
        if (relocs[i].width != 4 && relocs[i].width != 8) {
            vec_free(&sorted);
            set_err(err, err_cap, "invalid PE relocation width %u", (unsigned)relocs[i].width);
            return false;
        }
        sorted.data[sorted.count++] = relocs[i];
    }
    if (sorted.count > 1) qsort(sorted.data, sorted.count, sizeof(GrowReloc), cmp_grow_reloc);
    u32 unique = 0;
    for (u32 i = 0; i < sorted.count; ++i) {
        if (unique == 0 || sorted.data[i].rva != sorted.data[unique - 1].rva) {
            sorted.data[unique++] = sorted.data[i];
        }
    }
    sorted.count = unique;

    // 3. Emit 4KB page blocks padded to 4-byte alignment.
    u32 i = 0;
    while (i < sorted.count) {
        const Rva page = sorted.data[i].rva & ~0xFFFu;
        u32 j = i + 1;
        while (j < sorted.count && (sorted.data[j].rva & ~0xFFFu) == page) ++j;
        const u32 cnt = j - i;
        const u32 padded_cnt = (cnt + 1u) & ~1u;
        const u32 blk_size = 8u + padded_cnt * 2u;
        const u32 dst_off = out_blob->count;
        if (!append_zeroed(out_blob, blk_size)) {
            vec_free(&sorted);
            set_err(err, err_cap, "out of memory writing relocation blocks");
            return false;
        }
        u8* dst = out_blob->data + dst_off;
        wr32(dst + 0, page);
        wr32(dst + 4, blk_size);
        for (u32 k = 0; k < cnt; ++k) {
            const GrowReloc& r = sorted.data[i + k];
            const u16 type = r.width == 8 ? (u16)IMAGE_REL_BASED_DIR64 : (u16)IMAGE_REL_BASED_HIGHLOW;
            wr16(dst + 8u + k * 2u, (u16)((type << 12) | (r.rva & 0xFFFu)));
        }
        if (padded_cnt > cnt) wr16(dst + 8u + cnt * 2u, 0);
        i = j;
    }

    vec_free(&sorted);
    return true;
}

bool grow_pe(const Image* img, Rva sec_rva, const u8* sec_data, u32 sec_size, Vec<GrowRun>* runs,
             const GrowReloc* relocs, u32 reloc_count, Vec<u8>* out_file, char* err, u32 err_cap, char* warn, u32 warn_cap) {
    const u64 orig_size = out_file->count;
    PeHdr hdr = {};
    if (!parse_pe_hdr(out_file->data, orig_size, &hdr)) {
        set_err(err, err_cap, "invalid PE header");
        return false;
    }
    if (!hdr.sect_align || !hdr.file_align) {
        set_err(err, err_cap, "invalid PE alignment (SectionAlignment=0x%X, FileAlignment=0x%X)", hdr.sect_align, hdr.file_align);
        return false;
    }

    // Check Security directory (DataDirectory[4]) and strip/invalidate if present.
    bool stripped_sig = false;
    if (hdr.num_rva > IMAGE_DIRECTORY_ENTRY_SECURITY) {
        const u64 sec_dir_off = hdr.dirs_off + (u64)IMAGE_DIRECTORY_ENTRY_SECURITY * 8u;
        if (rd32(out_file->data + sec_dir_off) || rd32(out_file->data + sec_dir_off + 4)) {
            wr32(out_file->data + sec_dir_off, 0);
            wr32(out_file->data + sec_dir_off + 4, 0);
            add_warn(warn, warn_cap, "Authenticode signature stripped/invalidated");
            stripped_sig = true;
        }
    }

    // ASLR base relocation merging (when DYNAMIC_BASE is set and caller supplied relocs).
    Vec<u8> reloc_blob = {};
    const bool want_reloc = (hdr.dll_chars & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE) != 0 && reloc_count > 0;
    if (want_reloc) {
        if (hdr.num_rva <= IMAGE_DIRECTORY_ENTRY_BASERELOC) {
            set_err(err, err_cap, "PE optional header has no Base Relocation directory entry");
            return false;
        }
        const u64 rel_dir_off = hdr.dirs_off + (u64)IMAGE_DIRECTORY_ENTRY_BASERELOC * 8u;
        const Rva old_rel_rva = rd32(out_file->data + rel_dir_off);
        const u32 old_rel_size = rd32(out_file->data + rel_dir_off + 4);
        if (!build_pe_relocs(img, old_rel_rva, old_rel_size, relocs, reloc_count, &reloc_blob, err, err_cap)) {
            vec_free(&reloc_blob);
            return false;
        }
    }

    u64 reloc_off_in_sec = 0;
    if (reloc_blob.count) {
        bool ok = false;
        reloc_off_in_sec = add_tail_run(sec_size, reloc_blob.count, runs, &ok);
        if (!ok) {
            vec_free(&reloc_blob);
            set_err(err, err_cap, "grown PE exceeds size limits");
            return false;
        }
    }
    const u64 total_sec_size = reloc_blob.count ? reloc_off_in_sec + reloc_blob.count : (u64)sec_size;
    if (total_sec_size == 0) {
        if (stripped_sig) {
            const u64 ck = hdr.opt_off + 64u;
            wr32(out_file->data + ck, pe_checksum(out_file->data, out_file->count, ck));
        }
        vec_free(&reloc_blob);
        return true;
    }
    const u32 nrun = runs->count;
    if (hdr.num_sections + nrun > PE_MAX_SECTIONS) {
        vec_free(&reloc_blob);
        set_err(err, err_cap, "PE section limit reached (%u sections + %u new)", (unsigned)hdr.num_sections, nrun);
        return false;
    }

    // Verify room for the new IMAGE_SECTION_HEADERs without overlapping section data.
    const u64 new_hdr_off = hdr.sec_table_off + (u64)hdr.num_sections * sizeof(IMAGE_SECTION_HEADER);
    const u64 new_hdr_end = new_hdr_off + (u64)nrun * sizeof(IMAGE_SECTION_HEADER);
    if (new_hdr_end > orig_size || new_hdr_end > hdr.size_of_headers) {
        vec_free(&reloc_blob);
        set_err(err, err_cap, "not enough PE header space for %u new section header%s", nrun, nrun == 1 ? "" : "s");
        return false;
    }
    if (sec_rva < hdr.size_of_headers || (sec_rva % hdr.sect_align) != 0) {
        vec_free(&reloc_blob);
        set_err(err, err_cap, "invalid PE section RVA 0x%X (alignment 0x%X, SizeOfHeaders 0x%X)",
                sec_rva, hdr.sect_align, hdr.size_of_headers);
        return false;
    }
    for (u32 i = 0; i < hdr.num_sections; ++i) {
        const u64 sh_off = hdr.sec_table_off + (u64)i * sizeof(IMAGE_SECTION_HEADER);
        if (sh_off + sizeof(IMAGE_SECTION_HEADER) > orig_size) {
            vec_free(&reloc_blob);
            set_err(err, err_cap, "truncated PE section table");
            return false;
        }
        IMAGE_SECTION_HEADER sh;
        memcpy(&sh, out_file->data + sh_off, sizeof(sh));
        if (sh.SizeOfRawData && sh.PointerToRawData && new_hdr_end > sh.PointerToRawData) {
            vec_free(&reloc_blob);
            set_err(err, err_cap, "new PE section headers would overlap first section raw data at 0x%X", sh.PointerToRawData);
            return false;
        }
        const u64 sh_vs = sh.Misc.VirtualSize ? sh.Misc.VirtualSize : sh.SizeOfRawData;
        const u64 sh_end = (u64)sh.VirtualAddress + sh_vs;
        if (sh_vs && (u64)sec_rva < sh_end && (u64)sec_rva + total_sec_size > sh.VirtualAddress) {
            vec_free(&reloc_blob);
            set_err(err, err_cap, "new section RVA 0x%X overlaps existing PE section", sec_rva);
            return false;
        }
    }
    // Runs after the first start on section-aligned RVAs; their raw data must be file-aligned too.
    for (u32 i = 1; i < nrun; ++i) {
        if (runs->data[i].off % hdr.sect_align || runs->data[i].off % hdr.file_align) {
            vec_free(&reloc_blob);
            set_err(err, err_cap, "patch area run at +0x%X is not section / file aligned", runs->data[i].off);
            return false;
        }
    }

    // If a Bound Import table sits right after the existing section headers, clear it so we don't leave a corrupt entry.
    if (hdr.num_rva > IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT) {
        const u64 b_dir_off = hdr.dirs_off + (u64)IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT * 8u;
        const u32 b_off = rd32(out_file->data + b_dir_off);
        const u32 b_sz = rd32(out_file->data + b_dir_off + 4);
        if (b_off && b_sz && new_hdr_off < (u64)b_off + b_sz && new_hdr_end > b_off) {
            wr32(out_file->data + b_dir_off, 0);
            wr32(out_file->data + b_dir_off + 4, 0);
        }
    }

    const u64 raw_off = align_up_u64(orig_size, hdr.file_align);
    const u64 raw_size = align_up_u64(total_sec_size, hdr.file_align);
    const u64 new_size_of_image = align_up_u64((u64)sec_rva + total_sec_size, hdr.sect_align);
    if (raw_off == UINT64_MAX || raw_size == UINT64_MAX || new_size_of_image == UINT64_MAX ||
        total_sec_size > PE_MAX_IMAGE_SIZE || new_size_of_image > PE_MAX_IMAGE_SIZE ||
        raw_off > UINT32_MAX || raw_size > UINT32_MAX || raw_off + raw_size > UINT32_MAX) {
        vec_free(&reloc_blob);
        set_err(err, err_cap, "grown PE exceeds size limits");
        return false;
    }

    const u32 new_file_size = (u32)(raw_off + raw_size);
    if (!vec_reserve(out_file, new_file_size)) {
        vec_free(&reloc_blob);
        set_err(err, err_cap, "out of memory resizing PE output");
        return false;
    }
    memset(out_file->data + orig_size, 0, (size_t)(new_file_size - orig_size));
    out_file->count = new_file_size;

    // One IMAGE_SECTION_HEADER per run: R-X `.pgpatch` or RW- `.pgdata`, contiguous in memory and on disk.
    for (u32 i = 0; i < nrun; ++i) {
        const GrowRun& run = runs->data[i];
        const bool last = i + 1 == nrun;
        IMAGE_SECTION_HEADER pg = {};
        memcpy(pg.Name, run.rw ? ".pgdata" : ".pgpatch", run.rw ? 7 : 8);
        pg.Misc.VirtualSize = run.size;
        pg.VirtualAddress = sec_rva + run.off;
        pg.SizeOfRawData = last ? (u32)(raw_size - run.off) : run.size;
        pg.PointerToRawData = (u32)(raw_off + run.off);
        pg.Characteristics = run.rw ? PE_SCN_PGDATA : PE_SCN_PGPATCH;
        memcpy(out_file->data + new_hdr_off + (u64)i * sizeof(IMAGE_SECTION_HEADER), &pg, sizeof(pg));
    }

    // Update PE FileHeader / OptionalHeader fields.
    wr16(out_file->data + hdr.nt_off + 6, (u16)(hdr.num_sections + nrun));
    wr32(out_file->data + hdr.opt_off + 56, (u32)new_size_of_image);
    if (reloc_blob.count) {
        const u64 rel_dir_off = hdr.dirs_off + (u64)IMAGE_DIRECTORY_ENTRY_BASERELOC * 8u;
        wr32(out_file->data + rel_dir_off, (u32)((u64)sec_rva + reloc_off_in_sec));
        wr32(out_file->data + rel_dir_off + 4, reloc_blob.count);
    }

    // Copy section payload + merged base relocation blob.
    if (sec_size) memcpy(out_file->data + raw_off, sec_data, sec_size);
    if (reloc_blob.count) memcpy(out_file->data + raw_off + reloc_off_in_sec, reloc_blob.data, reloc_blob.count);
    vec_free(&reloc_blob);

    // Recompute PE CheckSum.
    const u64 ck = hdr.opt_off + 64u;
    wr32(out_file->data + ck, pe_checksum(out_file->data, out_file->count, ck));
    return true;
}

void write_elf_phdr(u8* dst, bool is64, u32 type, u32 flags, u64 offset, u64 vaddr, u64 paddr,
                    u64 filesz, u64 memsz, u64 align) {
    if (is64) {
        wr32(dst + 0, type);
        wr32(dst + 4, flags);
        wr64(dst + 8, offset);
        wr64(dst + 16, vaddr);
        wr64(dst + 24, paddr);
        wr64(dst + 32, filesz);
        wr64(dst + 40, memsz);
        wr64(dst + 48, align);
    } else {
        wr32(dst + 0, type);
        wr32(dst + 4, (u32)offset);
        wr32(dst + 8, (u32)vaddr);
        wr32(dst + 12, (u32)paddr);
        wr32(dst + 16, (u32)filesz);
        wr32(dst + 20, (u32)memsz);
        wr32(dst + 24, flags);
        wr32(dst + 28, (u32)align);
    }
}

void write_elf_shdr(u8* dst, bool is64, u32 name, u32 type, u64 flags, u64 addr, u64 offset,
                    u64 size, u32 link, u32 info, u64 addralign, u64 entsize) {
    if (is64) {
        wr32(dst + 0, name);
        wr32(dst + 4, type);
        wr64(dst + 8, flags);
        wr64(dst + 16, addr);
        wr64(dst + 24, offset);
        wr64(dst + 32, size);
        wr32(dst + 40, link);
        wr32(dst + 44, info);
        wr64(dst + 48, addralign);
        wr64(dst + 56, entsize);
    } else {
        wr32(dst + 0, name);
        wr32(dst + 4, type);
        wr32(dst + 8, (u32)flags);
        wr32(dst + 12, (u32)addr);
        wr32(dst + 16, (u32)offset);
        wr32(dst + 20, (u32)size);
        wr32(dst + 24, link);
        wr32(dst + 28, info);
        wr32(dst + 32, (u32)addralign);
        wr32(dst + 36, (u32)entsize);
    }
}

bool grow_elf(const Image* img, Rva sec_rva, const u8* sec_data, u32 sec_size, Vec<GrowRun>* runs,
              Vec<u8>* out_file, char* err, u32 err_cap) {
    if (sec_size == 0) return true;
    const u64 orig_size = out_file->count;
    if (orig_size < 52 || memcmp(out_file->data, "\x7F" "ELF", 4) != 0) {
        set_err(err, err_cap, "not an ELF file");
        return false;
    }
    const u8 cls = out_file->data[4];
    const u8 enc = out_file->data[5];
    if ((cls != 1 && cls != 2) || enc != 1) {
        set_err(err, err_cap, "only little-endian ELF32/ELF64 is supported for growth");
        return false;
    }
    const bool is64 = cls == 2;
    if (is64 && orig_size < 64) {
        set_err(err, err_cap, "truncated ELF64 header");
        return false;
    }
    const u16 e_type = rd16(out_file->data + 16);
    if (e_type != ELF_ET_EXEC && e_type != ELF_ET_DYN) {
        set_err(err, err_cap, "ELF binary growth requires ET_EXEC or ET_DYN (got type %u)", (unsigned)e_type);
        return false;
    }

    const u64 e_phoff = is64 ? rd64(out_file->data + 32) : (u64)rd32(out_file->data + 28);
    const u64 e_shoff = is64 ? rd64(out_file->data + 40) : (u64)rd32(out_file->data + 32);
    const u32 hb = is64 ? 54u : 42u;
    const u16 e_phentsize = rd16(out_file->data + hb);
    const u16 e_phnum = rd16(out_file->data + hb + 2);
    const u16 e_shentsize = rd16(out_file->data + hb + 4);
    const u16 e_shnum = rd16(out_file->data + hb + 6);
    const u16 e_shstrndx = rd16(out_file->data + hb + 8);

    const u32 ph_min = is64 ? 56u : 32u;
    if (!e_phoff || !e_phnum || e_phentsize < ph_min || e_phnum >= ELF_MAX_PHDRS) {
        set_err(err, err_cap, "invalid ELF program header table");
        return false;
    }
    const u64 old_ph_bytes = (u64)e_phnum * e_phentsize;
    if (e_phoff > orig_size || old_ph_bytes > orig_size - e_phoff) {
        set_err(err, err_cap, "truncated ELF program header table");
        return false;
    }

    const u64 seg_vaddr = img->base + sec_rva;
    if (seg_vaddr < img->base) {
        set_err(err, err_cap, "ELF segment virtual address overflow");
        return false;
    }
    // Keep p_offset % 0x1000 == p_vaddr % 0x1000 (for page-aligned sec_rva, both are 0).
    const u64 page_base = align_up_u64(orig_size, 0x1000);
    if (page_base == UINT64_MAX) {
        set_err(err, err_cap, "ELF file offset overflow");
        return false;
    }
    const u64 seg_file_off = page_base + (seg_vaddr & 0xFFFull);

    // The section headers describe the payload runs; the program header table moves to the end of the grown area
    // (a PT_LOAD of its own after a writable run, so the R-X / RW- split is kept) and lists one PT_LOAD per run.
    const u32 nsec = runs->count;
    const bool tail_own_run = runs->data[nsec - 1].rw;
    const u32 nseg = nsec + (tail_own_run ? 1u : 0u);
    const u32 new_phnum = (u32)e_phnum + nseg;
    if (new_phnum >= ELF_MAX_PHDRS) {
        set_err(err, err_cap, "ELF program header limit reached");
        return false;
    }
    const u64 new_ph_bytes = (u64)new_phnum * e_phentsize;
    bool tail_ok = false;
    const u64 ph_off_in_seg = add_tail_run(sec_size, new_ph_bytes, runs, &tail_ok);
    if (!tail_ok || runs->count != nseg) {
        set_err(err, err_cap, "grown ELF segment overflows virtual address space");
        return false;
    }
    const u64 new_load_size = ph_off_in_seg + new_ph_bytes;
    const u64 new_ph_file_off = seg_file_off + ph_off_in_seg;
    const u64 new_ph_vaddr = seg_vaddr + ph_off_in_seg;

    if (seg_vaddr + new_load_size < seg_vaddr || (!is64 && seg_vaddr + new_load_size > UINT32_MAX)) {
        set_err(err, err_cap, "grown ELF segment overflows virtual address space");
        return false;
    }

    // Check if we can cleanly extend the section header table with `.pgpatch` / `.pgdata` entries.
    static const char PG_NAMES[] = ".pgpatch\0.pgdata";   // name offsets 0 and 9
    const u32 sh_min = is64 ? 64u : 40u;
    bool extend_shdrs = false;
    u64 old_shstr_off = 0, old_shstr_size = 0;
    u64 new_shstr_off = 0, new_shstr_size = 0, pg_name_off = 0;
    u64 new_sh_off = 0;
    u64 final_size = seg_file_off + new_load_size;

    if (e_shoff && e_shnum > 0 && (u32)e_shnum + nsec < 0xFF00u && e_shentsize >= sh_min &&
        e_shstrndx > 0 && e_shstrndx < e_shnum) {
        const u64 old_sh_bytes = (u64)e_shnum * e_shentsize;
        if (e_shoff <= orig_size && old_sh_bytes <= orig_size - e_shoff) {
            const u8* shstr_hdr = out_file->data + e_shoff + (u64)e_shstrndx * e_shentsize;
            const u32 shstr_type = rd32(shstr_hdr + 4);
            const u64 shstr_flags = is64 ? rd64(shstr_hdr + 8) : (u64)rd32(shstr_hdr + 8);
            const u64 shstr_off = is64 ? rd64(shstr_hdr + 24) : (u64)rd32(shstr_hdr + 16);
            const u64 shstr_sz = is64 ? rd64(shstr_hdr + 32) : (u64)rd32(shstr_hdr + 20);
            if (shstr_type == ELF_SHT_STRTAB && (shstr_flags & ELF_SHF_ALLOC) == 0 &&
                shstr_off <= orig_size && shstr_sz <= orig_size - shstr_off && shstr_sz <= UINT32_MAX - 32u) {
                const u64 pad_nul = (shstr_sz > 0 && out_file->data[shstr_off + shstr_sz - 1] != 0) ? 1u : 0u;
                const u64 tail_off = align_up_u64(seg_file_off + new_load_size, 16);
                const u64 shstr_end = tail_off + shstr_sz + pad_nul + sizeof(PG_NAMES);
                const u64 sh_off = align_up_u64(shstr_end, 8);
                const u64 sh_total = (u64)(e_shnum + nsec) * e_shentsize;
                if (tail_off != UINT64_MAX && sh_off != UINT64_MAX && sh_off <= UINT32_MAX &&
                    sh_total <= UINT32_MAX - sh_off) {
                    extend_shdrs = true;
                    old_shstr_off = shstr_off;
                    old_shstr_size = shstr_sz;
                    new_shstr_off = tail_off;
                    pg_name_off = shstr_sz + pad_nul;
                    new_shstr_size = pg_name_off + sizeof(PG_NAMES);
                    new_sh_off = sh_off;
                    final_size = sh_off + sh_total;
                }
            }
        }
    }

    if (final_size > UINT32_MAX) {
        set_err(err, err_cap, "grown ELF exceeds 4 GiB file size limit");
        return false;
    }

    if (!vec_reserve(out_file, (u32)final_size)) {
        set_err(err, err_cap, "out of memory resizing ELF output");
        return false;
    }
    memset(out_file->data + orig_size, 0, (size_t)(final_size - orig_size));
    out_file->count = (u32)final_size;

    // 1. Write the payload at the start of the grown area.
    memcpy(out_file->data + seg_file_off, sec_data, sec_size);

    // 2. Relocate the program header table to the end of the grown area, updating PT_PHDR if present.
    memcpy(out_file->data + new_ph_file_off, out_file->data + e_phoff, (size_t)old_ph_bytes);
    for (u32 i = 0; i < e_phnum; ++i) {
        u8* ph = out_file->data + new_ph_file_off + (u64)i * e_phentsize;
        if (rd32(ph) == ELF_PT_PHDR) {
            const u32 pflags = is64 ? rd32(ph + 4) : rd32(ph + 24);
            const u64 palign = is64 ? rd64(ph + 48) : (u64)rd32(ph + 28);
            write_elf_phdr(ph, is64, ELF_PT_PHDR, pflags, new_ph_file_off, new_ph_vaddr, new_ph_vaddr,
                           new_ph_bytes, new_ph_bytes, palign ? palign : (is64 ? 8u : 4u));
        }
    }

    // 3. Append one PT_LOAD per run (R-X or RW-).
    for (u32 i = 0; i < nseg; ++i) {
        const GrowRun& run = runs->data[i];
        u8* load = out_file->data + new_ph_file_off + (u64)(e_phnum + i) * e_phentsize;
        write_elf_phdr(load, is64, ELF_PT_LOAD, run.rw ? (ELF_PF_R | ELF_PF_W) : (ELF_PF_R | ELF_PF_X),
                       seg_file_off + run.off, seg_vaddr + run.off, seg_vaddr + run.off, run.size, run.size, 0x1000);
    }

    // 4. Update ELF header e_phoff / e_phnum.
    if (is64) wr64(out_file->data + 32, new_ph_file_off);
    else wr32(out_file->data + 28, (u32)new_ph_file_off);
    wr16(out_file->data + hb + 2, (u16)new_phnum);

    // 5. Optionally relocate and extend the section header table with one `.pgpatch` / `.pgdata` per payload run.
    if (extend_shdrs) {
        if (old_shstr_size) memcpy(out_file->data + new_shstr_off, out_file->data + old_shstr_off, (size_t)old_shstr_size);
        memcpy(out_file->data + new_shstr_off + pg_name_off, PG_NAMES, sizeof(PG_NAMES));

        const u64 old_sh_bytes = (u64)e_shnum * e_shentsize;
        memcpy(out_file->data + new_sh_off, out_file->data + e_shoff, (size_t)old_sh_bytes);

        u8* shstr_hdr = out_file->data + new_sh_off + (u64)e_shstrndx * e_shentsize;
        if (is64) {
            wr64(shstr_hdr + 24, new_shstr_off);
            wr64(shstr_hdr + 32, new_shstr_size);
        } else {
            wr32(shstr_hdr + 16, (u32)new_shstr_off);
            wr32(shstr_hdr + 20, (u32)new_shstr_size);
        }

        for (u32 i = 0; i < nsec; ++i) {
            const GrowRun& run = runs->data[i];
            const u32 size = run.off + run.size <= sec_size ? run.size : sec_size - run.off;
            u8* pg_shdr = out_file->data + new_sh_off + (u64)(e_shnum + i) * e_shentsize;
            write_elf_shdr(pg_shdr, is64, (u32)pg_name_off + (run.rw ? 9u : 0u), ELF_SHT_PROGBITS,
                           ELF_SHF_ALLOC | (run.rw ? ELF_SHF_WRITE : ELF_SHF_EXECINSTR),
                           seg_vaddr + run.off, seg_file_off + run.off, size, 0, 0, 16, 0);
        }

        if (is64) wr64(out_file->data + 40, new_sh_off);
        else wr32(out_file->data + 32, (u32)new_sh_off);
        wr16(out_file->data + hb + 6, (u16)(e_shnum + nsec));
    }

    return true;
}

}  // namespace

bool grow_supported(Format format, Arch arch) {
    return (format == FMT_PE || format == FMT_ELF) && (arch == ARCH_X64 || arch == ARCH_X86);
}

Rva grow_section_rva(const Image* img, const u8* file, u64 file_size) {
    if (!img || !grow_supported(img->format, img->arch)) return RVA_NONE;

    u64 end = img->mem_size;
    for (u32 i = 0; i < img->seg_count; ++i) {
        const u64 se = (u64)img->segs[i].rva + img->segs[i].vsize;
        if (se > end) end = se;
    }

    if (img->format == FMT_PE) {
        u32 sect_align = 0x1000;
        PeHdr hdr = {};
        if (file && file_size && parse_pe_hdr(file, file_size, &hdr)) {
            if (hdr.sect_align) sect_align = hdr.sect_align;
            if (hdr.size_of_image > end) end = hdr.size_of_image;
        }
        const u32 align = sect_align > 0x1000u ? sect_align : 0x1000u;
        if (end == 0) end = align;
        const u64 rva = align_up_u64(end, align);
        if (rva == UINT64_MAX || rva >= PE_MAX_IMAGE_SIZE) return RVA_NONE;
        if (img->base + rva < img->base) return RVA_NONE;
        return (Rva)rva;
    }

    // ELF: page-aligned (0x1000).
    if (end == 0) end = 0x1000;
    const u64 rva = align_up_u64(end, 0x1000);
    if (rva == UINT64_MAX || rva >= IMAGE_MAX_SPAN) return RVA_NONE;
    if (img->base + rva < img->base) return RVA_NONE;
    if (img->arch == ARCH_X86 && img->base + rva > UINT32_MAX) return RVA_NONE;
    return (Rva)rva;
}

u32 grow_align(const Image* img, const u8* file, u64 file_size) {
    PeHdr hdr = {};
    if (img && img->format == FMT_PE && file && file_size && parse_pe_hdr(file, file_size, &hdr) &&
        hdr.sect_align > 0x1000u && hdr.sect_align <= 0x10000000u && (hdr.sect_align & (hdr.sect_align - 1)) == 0)
        return hdr.sect_align;
    return 0x1000u;
}

bool grow_place(const GrowCursor* g, u32 rx_size, u32 rw_size, GrowPlace* out) {
    *out = {};
    if (!g || g->base == RVA_NONE) return false;
    const u64 align = align_or_page(g->align);
    u64 at = g->cursor;
    if (rx_size) {
        at = align_up_u64(at, 16);
        out->rx_off = (u32)at;
        at += rx_size;
    }
    if (rw_size) {
        at = align_up_u64(at, align);
        if (at > 0x7FFFFFFFull) return false;
        out->rw_off = (u32)at;
        at = align_up_u64(at + rw_size, align);
    } else {
        at = align_up_u64(at, 16);
    }
    if (at > 0x7FFFFFFFull || (u64)g->base + at >= (u64)RVA_NONE) return false;
    out->end = (u32)at;
    return true;
}

static bool is_grown_seg(const Segment* s) {
    return strcmp(s->name, ".pgpatch") == 0 || strcmp(s->name, ".pgdata") == 0;
}

bool grow_apply_to_image(Image* img, Arena* arena, Rva sec_rva, const u8* sec_data, u32 sec_size,
                         const GrowSpan* rw, u32 rw_count, char* err, u32 err_cap) {
    if (err && err_cap) err[0] = 0;
    if (!img || !arena) {
        set_err(err, err_cap, "invalid image or arena");
        return false;
    }
    if (sec_size == 0) return true;
    if (!sec_data) {
        set_err(err, err_cap, "null section data");
        return false;
    }

    const u64 vsize = align_up_u64(sec_size, 0x1000);
    if (vsize == UINT64_MAX || vsize > IMAGE_MAX_SPAN) {
        set_err(err, err_cap, "section size too large (0x%X)", sec_size);
        return false;
    }
    const u64 end_v = (u64)sec_rva + vsize;
    const u64 new_mem_size = align_up_u64(end_v, 0x1000);
    const u64 max_span = img->format == FMT_PE ? (u64)PE_MAX_IMAGE_SIZE : IMAGE_MAX_SPAN;
    if (end_v < sec_rva || new_mem_size == UINT64_MAX || new_mem_size > max_span ||
        img->base + new_mem_size < img->base) {
        set_err(err, err_cap, "grown image span 0x%llX exceeds limits", (unsigned long long)new_mem_size);
        return false;
    }
    if (!check_spans(sec_size, rw, rw_count, 0x1000, err, err_cap)) return false;
    Vec<GrowRun> runs = {};
    if (!build_runs(sec_size, rw, rw_count, &runs, err, err_cap)) {
        vec_free(&runs);
        return false;
    }

    // Drop segments of an earlier growth (their bytes are cleared below), then insert one segment per run.
    u32 kept = 0;
    for (u32 i = 0; i < img->seg_count; ++i) if (!is_grown_seg(&img->segs[i])) ++kept;
    Segment* new_segs = arena_push_array<Segment>(arena, (u64)kept + runs.count);
    if (!new_segs) {
        vec_free(&runs);
        set_err(err, err_cap, "out of memory for segment table");
        return false;
    }

    // `img->mem` is always owned via VirtualAlloc / VirtualFree (see pe.cpp, elf.cpp, memmap.cpp, image_free).
    if (!img->mem || new_mem_size > img->mem_size) {
        u8* mem = (u8*)VirtualAlloc(nullptr, (SIZE_T)new_mem_size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (!mem) {
            vec_free(&runs);
            set_err(err, err_cap, "out of memory for a 0x%llX byte image", (unsigned long long)new_mem_size);
            return false;
        }
        if (img->mem) {
            if (img->mem_size) memcpy(mem, img->mem, img->mem_size);
            VirtualFree(img->mem, 0, MEM_RELEASE);
        }
        img->mem = mem;
        img->mem_size = (u32)new_mem_size;
    }

    u32 n = 0;
    bool inserted = false;
    auto insert_runs = [&]() {
        for (u32 r = 0; r < runs.count; ++r) {
            const GrowRun& run = runs.data[r];
            const bool last = r + 1 == runs.count;
            Segment s = {};
            s.rva = sec_rva + run.off;
            s.vsize = last ? (u32)(vsize - run.off) : run.size;
            s.file_size = run.size;
            s.flags = run.rw ? (SEG_READ | SEG_WRITE | SEG_IDATA) : (SEG_READ | SEG_EXEC | SEG_CODE);
            memcpy(s.name, run.rw ? ".pgdata" : ".pgpatch", run.rw ? 8 : 9);
            new_segs[n++] = s;
        }
        inserted = true;
    };
    for (u32 i = 0; i < img->seg_count; ++i) {
        const Segment& s = img->segs[i];
        if (is_grown_seg(&s)) {
            if (s.rva < img->mem_size) {
                const u32 clear_len = s.vsize <= img->mem_size - s.rva ? s.vsize : img->mem_size - s.rva;
                memset(img->mem + s.rva, 0, clear_len);
            }
            continue;
        }
        if (!inserted && s.rva > sec_rva) insert_runs();
        new_segs[n++] = s;
    }
    if (!inserted) insert_runs();
    img->segs = new_segs;
    img->seg_count = n;
    vec_free(&runs);

    memcpy(img->mem + sec_rva, sec_data, sec_size);
    return true;
}

bool grow_apply_file(const PatchSet* ps, const Image* img, const u8* file, u64 file_size, Rva sec_rva,
                     const u8* sec_data, u32 sec_size, const GrowSpan* rw, u32 rw_count,
                     const GrowReloc* relocs, u32 reloc_count,
                     Vec<u8>* out_file, char* err, u32 err_cap, char* warn, u32 warn_cap) {
    if (err && err_cap) err[0] = 0;
    if (warn && warn_cap) warn[0] = 0;
    if (!img || !file || !out_file) {
        set_err(err, err_cap, "invalid arguments to grow_apply_file");
        return false;
    }
    out_file->count = 0;
    if (file_size > UINT32_MAX) {
        set_err(err, err_cap, "input file too large");
        return false;
    }

    if (file_size && !vec_reserve(out_file, (u32)file_size)) {
        set_err(err, err_cap, "out of memory");
        return false;
    }
    const PatchSet empty_ps = {};
    const PatchSet* eff_ps = ps ? ps : &empty_ps;
    if (!patch_apply(eff_ps, img, file, file_size, out_file->data, err, err_cap, warn, warn_cap)) {
        return false;
    }
    out_file->count = (u32)file_size;

    if (sec_size == 0 && reloc_count == 0) return true;

    if (!grow_supported(img->format, img->arch)) {
        set_err(err, err_cap, "binary growth is not supported for %s %s",
                format_name(img->format), arch_name(img->arch));
        return false;
    }
    if (sec_size > 0 && !sec_data) {
        set_err(err, err_cap, "null section data");
        return false;
    }
    if (reloc_count > 0 && !relocs) {
        set_err(err, err_cap, "null relocation array");
        return false;
    }
    if (!check_spans(sec_size, rw, rw_count, grow_align(img, file, file_size), err, err_cap)) return false;
    Vec<GrowRun> runs = {};
    bool ok = build_runs(sec_size, rw, rw_count, &runs, err, err_cap);
    if (ok) {
        ok = img->format == FMT_PE
                 ? grow_pe(img, sec_rva, sec_data, sec_size, &runs, relocs, reloc_count, out_file, err, err_cap, warn, warn_cap)
                 : grow_elf(img, sec_rva, sec_data, sec_size, &runs, out_file, err, err_cap);
    }
    vec_free(&runs);
    return ok;
}

bool grow_write_file(const PatchSet* ps, const Image* img, const u8* file, u64 file_size, Rva sec_rva,
                     const u8* sec_data, u32 sec_size, const GrowSpan* rw, u32 rw_count,
                     const GrowReloc* relocs, u32 reloc_count,
                     const wchar_t* path, char* err, u32 err_cap, char* warn, u32 warn_cap) {
    if (err && err_cap) err[0] = 0;
    if (warn && warn_cap) warn[0] = 0;
    if (!path || wcslen(path) > 1024) {
        set_err(err, err_cap, "invalid or overly long output path");
        return false;
    }

    Vec<u8> out = {};
    bool ok = grow_apply_file(ps, img, file, file_size, sec_rva, sec_data, sec_size, rw, rw_count, relocs, reloc_count,
                              &out, err, err_cap, warn, warn_cap);
    if (ok) {
        wchar_t tmp[1100];
        swprintf(tmp, ARRAY_COUNT(tmp), L"%s.tmp", path);
        HANDLE h = CreateFileW(tmp, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h == INVALID_HANDLE_VALUE) {
            ok = false;
        } else {
            u32 total = 0;
            while (total < out.count) {
                DWORD written = 0;
                if (!WriteFile(h, out.data + total, out.count - total, &written, nullptr) || !written) {
                    ok = false;
                    break;
                }
                total += written;
            }
            CloseHandle(h);
        }
        if (ok) ok = MoveFileExW(tmp, path, MOVEFILE_REPLACE_EXISTING) != 0;
        if (!ok) {
            set_err(err, err_cap, "can't write the file (error %lu)", (unsigned long)GetLastError());
            DeleteFileW(tmp);
        }
    }
    vec_free(&out);
    return ok;
}
