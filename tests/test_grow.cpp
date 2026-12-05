// Binary growth tests: PE (x64 & x86, ASLR .reloc merging, checksum, Authenticode warning) and
// ELF (x64 & x86, static ET_EXEC, PIE ET_DYN with PT_PHDR, and sectionless ELF).
#include "export/grow.h"
#include "fmt/elf.h"
#include "test.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

bool open_fx(Program* p, const char* file) {
    char path[1024], err[256];
    wchar_t wpath[1024];
    wide_from_utf8(wpath, 1024, fixture_path(file, path, sizeof(path)));
    if (!program_open(p, wpath, err, sizeof(err))) {
        CHECKF(false, "%s: %s", file, err);
        return false;
    }
    return true;
}

void make_temp_path(wchar_t* out, u32 cap, const wchar_t* tag) {
    wchar_t dir[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);
    swprintf(out, cap, L"%speregrine_grow_%s_%lu.bin", dir, tag, (unsigned long)GetCurrentProcessId());
}

bool has_reloc(const Image* img, Rva rva) {
    u32 lo = 0, hi = img->reloc_count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (img->relocs[mid] < rva) lo = mid + 1;
        else if (img->relocs[mid] > rva) hi = mid;
        else return true;
    }
    return false;
}

u16 rd16(const u8* p) { u16 v; memcpy(&v, p, 2); return v; }
u32 rd32(const u8* p) { u32 v; memcpy(&v, p, 4); return v; }
u64 rd64(const u8* p) { u64 v; memcpy(&v, p, 8); return v; }

// Verifies that every reloc entry inside the PE Base Relocation directory targeting `page` has `want_type`.
bool check_pe_reloc_type(const Image* img, const u8* file, u64 file_size, Rva target_rva, u16 want_type) {
    if (file_size < 0x40) return false;
    const u64 nt = rd32(file + 0x3C);
    const u64 opt = nt + 24;
    if (opt + 112 > file_size) return false;
    const bool pe64 = rd16(file + opt) == IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    const u64 dirs = opt + (pe64 ? 112u : 96u);
    const Rva rel_rva = rd32(file + dirs + 5 * 8);
    const u32 rel_sz = rd32(file + dirs + 5 * 8 + 4);
    if (!rel_rva || !rel_sz || rel_rva + rel_sz > img->mem_size) return false;
    u64 at = rel_rva;
    const u64 end = (u64)rel_rva + rel_sz;
    while (at + 8 <= end) {
        const Rva page = rd32(img->mem + at);
        const u32 bsz = rd32(img->mem + at + 4);
        if (bsz < 8 || at + bsz > end) return false;
        const u32 n = (bsz - 8) / 2;
        for (u32 i = 0; i < n; ++i) {
            const u16 e = rd16(img->mem + at + 8 + (u64)i * 2);
            const u16 type = e >> 12;
            if (type == IMAGE_REL_BASED_ABSOLUTE) continue;
            if (page + (e & 0xFFFu) == target_rva) return type == want_type;
        }
        at += (bsz + 3u) & ~3u;
    }
    return false;
}

void verify_elf_phdr_consistency(const u8* file, u64 size, bool is64) {
    CHECK(size >= (is64 ? 64u : 52u));
    const u64 phoff = is64 ? rd64(file + 32) : (u64)rd32(file + 28);
    const u32 hb = is64 ? 54u : 42u;
    const u16 phent = rd16(file + hb);
    const u16 phnum = rd16(file + hb + 2);
    const u64 ph_bytes = (u64)phnum * phent;
    CHECK(phoff > 0 && phnum > 0 && phoff + ph_bytes <= size);

    bool phdr_covered_by_load = false;
    for (u32 i = 0; i < phnum; ++i) {
        const u8* ph = file + phoff + (u64)i * phent;
        const u32 ptype = rd32(ph);
        const u64 poff = is64 ? rd64(ph + 8) : (u64)rd32(ph + 4);
        const u64 pfilesz = is64 ? rd64(ph + 32) : (u64)rd32(ph + 16);
        if (ptype == 1 && phoff >= poff && phoff + ph_bytes <= poff + pfilesz) {
            phdr_covered_by_load = true;
        }
        if (ptype == 6) { // PT_PHDR
            CHECK(poff == phoff);
            CHECK(pfilesz == ph_bytes);
        }
    }
    CHECK(phdr_covered_by_load);
}

void run_elf_grow_test(const char* fixture, const wchar_t* tag, bool expect_named_section, bool is64) {
    Program p = {};
    if (!open_fx(&p, fixture)) return;

    const u64 orig_base = p.img.base;
    const Rva orig_entry = p.img.entry;
    CHECK(orig_entry != RVA_NONE);

    const Rva sec_rva = grow_section_rva(&p.img, p.file.data, p.file.size);
    CHECK(sec_rva != RVA_NONE);
    CHECK((sec_rva & 0xFFFu) == 0);
    CHECK(sec_rva >= p.img.mem_size);

    u8 payload[256];
    for (u32 i = 0; i < sizeof(payload); ++i) payload[i] = (u8)((i * 37u + 0x5Au) & 0xFFu);
    // Start with recognizable x86/x64 instructions: nop; mov eax, 0x12345678; ret
    const u8 prologue[] = { 0x90, 0xB8, 0x78, 0x56, 0x34, 0x12, 0xC3 };
    memcpy(payload, prologue, sizeof(prologue));

    // Also test in-memory grow_apply_to_image before file export.
    char err[256] = {}, warn[256] = {};
    CHECKF(grow_apply_to_image(&p.img, &p.arena, sec_rva, payload, sizeof(payload), nullptr, 0, err, sizeof(err)), "%s: %s", fixture, err);
    const Segment* inmem_seg = image_segment_at(&p.img, sec_rva);
    CHECK(inmem_seg != nullptr && strcmp(inmem_seg->name, ".pgpatch") == 0);
    CHECK(inmem_seg && (inmem_seg->flags & (SEG_READ | SEG_WRITE | SEG_EXEC)) == (SEG_READ | SEG_EXEC));
    CHECK(memcmp(p.img.mem + sec_rva, payload, sizeof(payload)) == 0);

    // Add an in-place patch at the entry point.
    PatchSet ps = {};
    const u8 tramp[5] = { 0xE9, 0x11, 0x22, 0x33, 0x00 };
    CHECKF(patch_write(&ps, &p.img, orig_entry, tramp, sizeof(tramp), err, sizeof(err)), "%s: %s", fixture, err);

    wchar_t out_path[MAX_PATH];
    make_temp_path(out_path, MAX_PATH, tag);
    CHECKF(grow_write_file(&ps, &p.img, p.file.data, p.file.size, sec_rva, payload, sizeof(payload), nullptr, 0,
                           nullptr, 0, out_path, err, sizeof(err), warn, sizeof(warn)),
           "%s: %s", fixture, err);

    Program q = {};
    const bool reopened = program_open(&q, out_path, err, sizeof(err));
    CHECKF(reopened, "%s reload failed: %s", fixture, err);
    if (reopened) {
        CHECKF(q.img.warnings[0] == 0, "%s reload warnings: %s", fixture, q.img.warnings);
        CHECK(q.img.format == FMT_ELF);
        CHECK(q.img.arch == (is64 ? ARCH_X64 : ARCH_X86));
        CHECK(q.img.base == orig_base);
        CHECK(q.img.entry == orig_entry);
        CHECK(q.img.mem_size >= sec_rva + sizeof(payload));
        CHECK(memcmp(q.img.mem + sec_rva, payload, sizeof(payload)) == 0);
        CHECK(memcmp(q.img.mem + orig_entry, tramp, sizeof(tramp)) == 0);

        const Segment* seg = image_segment_at(&q.img, sec_rva);
        CHECK(seg != nullptr);
        if (seg) {
            CHECK((seg->flags & SEG_EXEC) != 0);
            CHECK((seg->flags & SEG_READ) != 0);
            CHECK((seg->flags & SEG_WRITE) == 0);
            if (expect_named_section) {
                CHECKF(strcmp(seg->name, ".pgpatch") == 0, "%s: got seg name '%s'", fixture, seg->name);
                const ElfSection* es = elf_find_section(q.img.elf, ".pgpatch");
                CHECK(es != nullptr && es->rva == sec_rva && es->size == sizeof(payload));
            }
        }
        verify_elf_phdr_consistency(q.file.data, q.file.size, is64);
        program_close(&q);
    }

    DeleteFileW(out_path);
    patch_free(&ps);
    program_close(&p);
}

// Flags of the PT_LOAD covering `vaddr` (0 if none); counts loads with both W and X at or above `from`.
u32 elf_load_flags(const u8* file, u64 size, bool is64, u64 vaddr, u64 from, u32* rwx_count) {
    const u64 phoff = is64 ? rd64(file + 32) : (u64)rd32(file + 28);
    const u32 hb = is64 ? 54u : 42u;
    const u16 phent = rd16(file + hb);
    const u16 phnum = rd16(file + hb + 2);
    u32 flags = 0;
    *rwx_count = 0;
    for (u32 i = 0; i < phnum && phoff + (u64)(i + 1) * phent <= size; ++i) {
        const u8* ph = file + phoff + (u64)i * phent;
        if (rd32(ph) != 1) continue;
        const u32 pf = is64 ? rd32(ph + 4) : rd32(ph + 24);
        const u64 pv = is64 ? rd64(ph + 16) : (u64)rd32(ph + 8);
        const u64 pm = is64 ? rd64(ph + 40) : (u64)rd32(ph + 20);
        if (pv >= from && (pf & 3u) == 3u) ++*rwx_count;
        if (vaddr >= pv && vaddr < pv + pm) flags = pf;
    }
    return flags;
}

// Grown area with a writable run at the end: R-X `.pgpatch` + RW- `.pgdata` loads, program headers in an R-X load
// of their own after the data, never a load that is both writable and executable.
void run_elf_split_test(const char* fixture, const wchar_t* tag, bool expect_named_section, bool is64) {
    Program p = {};
    if (!open_fx(&p, fixture)) return;
    const Rva sec_rva = grow_section_rva(&p.img, p.file.data, p.file.size);
    CHECK(sec_rva != RVA_NONE && grow_align(&p.img, p.file.data, p.file.size) == 0x1000);

    const u32 size = 0x2000;
    u8* payload = (u8*)calloc(size, 1);
    const u8 code[] = { 0x90, 0xC3 };
    memcpy(payload, code, sizeof(code));
    for (u32 i = 0x1000; i < 0x1100; ++i) payload[i] = (u8)i;
    const GrowSpan rw[] = { { 0x1000, 0x1000 } };

    char err[256] = {}, warn[256] = {};
    const GrowSpan bad[] = { { 0x800, 0x1000 } };
    Vec<u8> out = {};
    CHECK(!grow_apply_file(nullptr, &p.img, p.file.data, p.file.size, sec_rva, payload, size, bad, 1, nullptr, 0,
                           &out, err, sizeof(err), warn, sizeof(warn)));
    vec_free(&out);

    wchar_t out_path[MAX_PATH];
    make_temp_path(out_path, MAX_PATH, tag);
    CHECKF(grow_write_file(nullptr, &p.img, p.file.data, p.file.size, sec_rva, payload, size, rw, 1, nullptr, 0,
                           out_path, err, sizeof(err), warn, sizeof(warn)), "%s: %s", fixture, err);
    Program q = {};
    const bool reopened = program_open(&q, out_path, err, sizeof(err));
    CHECKF(reopened, "%s reload failed: %s", fixture, err);
    if (reopened) {
        CHECKF(q.img.warnings[0] == 0, "%s reload warnings: %s", fixture, q.img.warnings);
        CHECK(memcmp(q.img.mem + sec_rva, payload, size) == 0);
        u32 rwx = 0;
        const u64 va = q.img.base + sec_rva;
        CHECK(elf_load_flags(q.file.data, q.file.size, is64, va, va, &rwx) == 5);           // R-X
        CHECK(elf_load_flags(q.file.data, q.file.size, is64, va + 0x1000, va, &rwx) == 6);  // RW-
        CHECK(elf_load_flags(q.file.data, q.file.size, is64, va + size, va, &rwx) == 5);    // phdrs, R-X
        CHECK(rwx == 0);
        const Segment* code_seg = image_segment_at(&q.img, sec_rva);
        const Segment* data_seg = image_segment_at(&q.img, sec_rva + 0x1000);
        CHECK(code_seg && (code_seg->flags & (SEG_WRITE | SEG_EXEC)) == SEG_EXEC);
        CHECK(data_seg && (data_seg->flags & (SEG_WRITE | SEG_EXEC)) == SEG_WRITE);
        if (expect_named_section) {
            const ElfSection* es = elf_find_section(q.img.elf, ".pgdata");
            CHECK(es != nullptr && es->rva == sec_rva + 0x1000 && es->size == 0x1000);
            CHECK(code_seg && strcmp(code_seg->name, ".pgpatch") == 0);
            CHECK(data_seg && strcmp(data_seg->name, ".pgdata") == 0);
        }
        verify_elf_phdr_consistency(q.file.data, q.file.size, is64);
        program_close(&q);
    }
    DeleteFileW(out_path);
    free(payload);
    program_close(&p);
}

// Characteristics of the PE section starting at `rva` (0 if none); `name` receives its name.
u32 pe_section_chars(const u8* file, u64 size, Rva rva, char* name) {
    const u64 nt = rd32(file + 0x3C);
    const u16 nsec = rd16(file + nt + 6);
    const u64 sec_tab = nt + 24 + rd16(file + nt + 20);
    for (u32 i = 0; i < nsec && sec_tab + (u64)(i + 1) * 40 <= size; ++i) {
        const u8* sh = file + sec_tab + (u64)i * 40;
        if (rd32(sh + 12) != rva) continue;
        memcpy(name, sh, 8);
        name[8] = 0;
        return rd32(sh + 36);
    }
    name[0] = 0;
    return 0;
}

}  // namespace

TEST(test_grow_supported, "grow: supported formats") {
    CHECK(grow_supported(FMT_PE, ARCH_X64));
    CHECK(grow_supported(FMT_PE, ARCH_X86));
    CHECK(grow_supported(FMT_ELF, ARCH_X64));
    CHECK(grow_supported(FMT_ELF, ARCH_X86));

    CHECK(!grow_supported(FMT_PE, ARCH_X86_16));
    CHECK(!grow_supported(FMT_PE, ARCH_NONE));
    CHECK(!grow_supported(FMT_ELF, ARCH_NONE));
    CHECK(!grow_supported(FMT_MACHO, ARCH_X64));
    CHECK(!grow_supported(FMT_MACHO, ARCH_X86));
    CHECK(!grow_supported(FMT_COFF_OBJ, ARCH_X64));
    CHECK(!grow_supported(FMT_ELF_REL, ARCH_X64));
    CHECK(!grow_supported(FMT_RAW, ARCH_X64));
    CHECK(!grow_supported(FMT_UNKNOWN, ARCH_X64));
}

// Growing the image reallocates img->mem: no loaded name may point into it (the GUI crashed re-analysing a DLL
// after a growing patch, reading export / symbol names from the freed block).
TEST(test_grow_names_survive, "grow: names survive the image reallocation") {
    Program p = {};
    if (!open_fx(&p, "dll_x64_o2.dll")) return;
    CHECK(p.img.export_count > 0 && p.img.import_count > 0 && p.sym_count > 0);
    const u8* lo = p.img.mem;
    const u8* hi = p.img.mem + p.img.mem_size;
    auto outside = [&](const char* s) { return !s || (const u8*)s < lo || (const u8*)s >= hi; };
    for (u32 i = 0; i < p.img.export_count; ++i)
        CHECKF(outside(p.img.exports[i].name) && outside(p.img.exports[i].forward) && outside(p.img.exports[i].display),
               "export %u points into img->mem", i);
    for (u32 i = 0; i < p.img.import_count; ++i)
        CHECKF(outside(p.img.imports[i].dll) && outside(p.img.imports[i].name) && outside(p.img.imports[i].display),
               "import %u points into img->mem", i);
    for (u32 i = 0; i < p.sym_count; ++i)
        CHECKF(outside(p.syms[i].name) && outside(p.syms[i].display), "symbol %u points into img->mem", i);

    const Rva sec_rva = grow_section_rva(&p.img, p.file.data, p.file.size);
    const u8 code[] = { 0x90, 0xC3 };
    char err[256] = {};
    CHECKF(grow_apply_to_image(&p.img, &p.arena, sec_rva, code, sizeof(code), nullptr, 0, err, sizeof(err)), "%s", err);
    CHECK(p.img.mem != lo);     // moved: the old block is released
    bool found = false;
    for (u32 i = 0; i < p.img.export_count; ++i)
        if (p.img.exports[i].name && !strcmp(p.img.exports[i].name, "fx_exported_add")) found = true;
    CHECK(found);
    for (u32 i = 0; i < p.sym_count; ++i) CHECK(p.syms[i].name && strlen(p.syms[i].name) < 4096);
    program_close(&p);
}

TEST(test_grow_pe_x64, "grow: PE x64 + relocs + checksum + image") {
    Program p = {};
    if (!open_fx(&p, "basic_x64_o2.exe")) return;

    const u32 orig_reloc_count = p.img.reloc_count;
    const u32 orig_seg_count = p.img.seg_count;
    const Rva orig_entry = p.img.entry;
    CHECK(orig_entry != RVA_NONE);

    // Save original relocs to verify preservation after merge.
    Vec<Rva> orig_relocs = {};
    for (u32 i = 0; i < orig_reloc_count; ++i) vec_push(&orig_relocs, p.img.relocs[i]);

    const Rva sec_rva = grow_section_rva(&p.img, p.file.data, p.file.size);
    CHECK(sec_rva != RVA_NONE);
    CHECK((sec_rva & 0xFFFu) == 0);
    CHECK(sec_rva >= p.img.mem_size);

    // Test grow_apply_to_image: initial add, then grow larger (same segment reused, no duplicate).
    char err[256] = {}, warn[256] = {};
    const u8 small_buf[32] = { 0x90, 0xC3 };
    CHECKF(grow_apply_to_image(&p.img, &p.arena, sec_rva, small_buf, sizeof(small_buf), nullptr, 0, err, sizeof(err)), "%s", err);
    CHECK(p.img.seg_count == orig_seg_count + 1);
    const Segment* s1 = image_segment_at(&p.img, sec_rva);
    CHECK(s1 != nullptr && strcmp(s1->name, ".pgpatch") == 0 && s1->vsize == 0x1000 && s1->file_size == sizeof(small_buf));

    // Larger payload spanning 2 pages (5000 bytes).
    const u32 payload_size = 5000;
    u8* payload = (u8*)malloc(payload_size);
    CHECK(payload != nullptr);
    for (u32 i = 0; i < payload_size; ++i) payload[i] = (u8)((i * 131u + 17u) & 0xFFu);
    CHECKF(grow_apply_to_image(&p.img, &p.arena, sec_rva, payload, payload_size, nullptr, 0, err, sizeof(err)), "%s", err);
    CHECK(p.img.seg_count == orig_seg_count + 1); // reused existing .pgpatch
    const Segment* s2 = image_segment_at(&p.img, sec_rva);
    CHECK(s2 != nullptr && strcmp(s2->name, ".pgpatch") == 0 && s2->vsize == 0x2000 && s2->file_size == payload_size);
    CHECK(memcmp(p.img.mem + sec_rva, payload, payload_size) == 0);
    for (u32 i = 1; i < p.img.seg_count; ++i) CHECK(p.img.segs[i - 1].rva <= p.img.segs[i].rva);

    // In-place patch at entry point (trampoline jump to sec_rva).
    PatchSet ps = {};
    u8 tramp[5] = { 0xE9, 0, 0, 0, 0 };
    const i32 rel32 = (i32)((i64)sec_rva - (i64)(orig_entry + 5));
    memcpy(tramp + 1, &rel32, 4);
    CHECKF(patch_write(&ps, &p.img, orig_entry, tramp, sizeof(tramp), err, sizeof(err)), "%s", err);

    // Empty growth must match patch_apply byte-for-byte.
    {
        Vec<u8> empty_grow = {};
        u8* plain_patch = (u8*)malloc((size_t)p.file.size);
        CHECKF(grow_apply_file(&ps, &p.img, p.file.data, p.file.size, sec_rva, nullptr, 0, nullptr, 0, nullptr, 0,
                               &empty_grow, err, sizeof(err), warn, sizeof(warn)), "%s", err);
        CHECK(patch_apply(&ps, &p.img, p.file.data, p.file.size, plain_patch, err, sizeof(err), warn, sizeof(warn)));
        CHECK(empty_grow.count == p.file.size && memcmp(empty_grow.data, plain_patch, (size_t)p.file.size) == 0);
        free(plain_patch);
        vec_free(&empty_grow);
    }

    // Relocations across 2 pages (out of order + one duplicate to verify sorting & deduplication).
    const GrowReloc relocs[] = {
        { sec_rva + 0x1020u, 8 },
        { sec_rva + 0x0010u, 8 },
        { sec_rva + 0x0008u, 8 },
        { sec_rva + 0x0010u, 8 }, // duplicate
    };

    wchar_t out_path[MAX_PATH];
    make_temp_path(out_path, MAX_PATH, L"pe64");
    CHECKF(grow_write_file(&ps, &p.img, p.file.data, p.file.size, sec_rva, payload, payload_size, nullptr, 0,
                           relocs, ARRAY_COUNT(relocs), out_path, err, sizeof(err), warn, sizeof(warn)),
           "%s", err);

    Program q = {};
    const bool reopened = program_open(&q, out_path, err, sizeof(err));
    CHECKF(reopened, "PE64 reload failed: %s", err);
    if (reopened) {
        CHECKF(q.img.warnings[0] == 0, "PE64 reload warnings: %s", q.img.warnings);
        CHECK(q.img.format == FMT_PE && q.img.arch == ARCH_X64);
        CHECK(q.img.seg_count == orig_seg_count + 1);
        const Segment* seg = image_segment_at(&q.img, sec_rva);
        CHECK(seg != nullptr && strcmp(seg->name, ".pgpatch") == 0);
        CHECK(seg && (seg->flags & (SEG_READ | SEG_WRITE | SEG_EXEC | SEG_CODE)) == (SEG_READ | SEG_EXEC | SEG_CODE));
        CHECK(memcmp(q.img.mem + sec_rva, payload, payload_size) == 0);
        CHECK(memcmp(q.img.mem + orig_entry, tramp, sizeof(tramp)) == 0);

        // Verify PE CheckSum.
        u64 ck = 0;
        CHECK(pe_checksum_offset(q.file.data, q.file.size, &ck));
        CHECK(rd32(q.file.data + ck) == pe_checksum(q.file.data, q.file.size, ck));
        CHECK(rd32(q.file.data + ck) != 0);

        // Verify ASLR base relocation merge (basic_x64_o2.exe has DYNAMIC_BASE set).
        const u64 nt = rd32(q.file.data + 0x3C);
        const u16 dll_chars = rd16(q.file.data + nt + 24 + 70);
        CHECK((dll_chars & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE) != 0);
        CHECKF(q.img.reloc_count == orig_reloc_count + 3, "reloc_count %u != %u", q.img.reloc_count, orig_reloc_count + 3);
        for (u32 i = 0; i < orig_relocs.count; ++i) CHECK(has_reloc(&q.img, orig_relocs.data[i]));
        CHECK(has_reloc(&q.img, sec_rva + 0x0008u));
        CHECK(has_reloc(&q.img, sec_rva + 0x0010u));
        CHECK(has_reloc(&q.img, sec_rva + 0x1020u));
        CHECK(check_pe_reloc_type(&q.img, q.file.data, q.file.size, sec_rva + 0x0008u, IMAGE_REL_BASED_DIR64));
        CHECK(check_pe_reloc_type(&q.img, q.file.data, q.file.size, sec_rva + 0x1020u, IMAGE_REL_BASED_DIR64));
        program_close(&q);
    }

    // Verify Authenticode signature stripping warning when Security DataDirectory[4] is non-zero.
    {
        u8* signed_copy = (u8*)malloc((size_t)p.file.size);
        memcpy(signed_copy, p.file.data, (size_t)p.file.size);
        const u64 nt = rd32(signed_copy + 0x3C);
        const u64 sec_dir = nt + 24 + 112 + 4 * 8;
        const u32 fake_off = 0x100, fake_sz = 0x40;
        memcpy(signed_copy + sec_dir, &fake_off, 4);
        memcpy(signed_copy + sec_dir + 4, &fake_sz, 4);
        Vec<u8> grown = {};
        char w2[256] = {};
        CHECKF(grow_apply_file(nullptr, &p.img, signed_copy, p.file.size, sec_rva, small_buf, sizeof(small_buf), nullptr, 0,
                               nullptr, 0, &grown, err, sizeof(err), w2, sizeof(w2)), "%s", err);
        CHECK(rd32(grown.data + sec_dir) == 0 && rd32(grown.data + sec_dir + 4) == 0);
        CHECKF(strstr(w2, "Authenticode signature stripped/invalidated") != nullptr, "warn='%s'", w2);
        vec_free(&grown);
        free(signed_copy);
    }

    DeleteFileW(out_path);
    free(payload);
    vec_free(&orig_relocs);
    patch_free(&ps);
    program_close(&p);
}

TEST(test_grow_pe_x86, "grow: PE x86 + HIGHLOW relocs + checksum") {
    Program p = {};
    if (!open_fx(&p, "basic_x86_o2.exe")) return;

    const u32 orig_reloc_count = p.img.reloc_count;
    const u32 orig_seg_count = p.img.seg_count;
    const Rva orig_entry = p.img.entry;
    CHECK(orig_entry != RVA_NONE);

    Vec<Rva> orig_relocs = {};
    for (u32 i = 0; i < orig_reloc_count; ++i) vec_push(&orig_relocs, p.img.relocs[i]);

    const Rva sec_rva = grow_section_rva(&p.img, p.file.data, p.file.size);
    CHECK(sec_rva != RVA_NONE);
    CHECK((sec_rva & 0xFFFu) == 0);

    u8 payload[128];
    for (u32 i = 0; i < sizeof(payload); ++i) payload[i] = (u8)(0xA0u ^ i);

    PatchSet ps = {};
    char err[256] = {}, warn[256] = {};
    const u8 patch_bytes[4] = { 0x90, 0x90, 0x90, 0xC3 };
    CHECKF(patch_write(&ps, &p.img, orig_entry, patch_bytes, sizeof(patch_bytes), err, sizeof(err)), "%s", err);

    // 32-bit IMAGE_REL_BASED_HIGHLOW relocs (odd count -> exercises 4-byte block padding).
    const GrowReloc relocs[] = {
        { sec_rva + 0x1Cu, 4 },
        { sec_rva + 0x04u, 4 },
        { sec_rva + 0x40u, 4 },
    };

    wchar_t out_path[MAX_PATH];
    make_temp_path(out_path, MAX_PATH, L"pe32");
    CHECKF(grow_write_file(&ps, &p.img, p.file.data, p.file.size, sec_rva, payload, sizeof(payload), nullptr, 0,
                           relocs, ARRAY_COUNT(relocs), out_path, err, sizeof(err), warn, sizeof(warn)),
           "%s", err);

    Program q = {};
    const bool reopened = program_open(&q, out_path, err, sizeof(err));
    CHECKF(reopened, "PE32 reload failed: %s", err);
    if (reopened) {
        CHECKF(q.img.warnings[0] == 0, "PE32 reload warnings: %s", q.img.warnings);
        CHECK(q.img.format == FMT_PE && q.img.arch == ARCH_X86);
        CHECK(q.img.seg_count == orig_seg_count + 1);
        const Segment* seg = image_segment_at(&q.img, sec_rva);
        CHECK(seg != nullptr && strcmp(seg->name, ".pgpatch") == 0);
        CHECK(memcmp(q.img.mem + sec_rva, payload, sizeof(payload)) == 0);
        CHECK(memcmp(q.img.mem + orig_entry, patch_bytes, sizeof(patch_bytes)) == 0);

        u64 ck = 0;
        CHECK(pe_checksum_offset(q.file.data, q.file.size, &ck));
        CHECK(rd32(q.file.data + ck) == pe_checksum(q.file.data, q.file.size, ck));

        const u64 nt = rd32(q.file.data + 0x3C);
        const u16 dll_chars = rd16(q.file.data + nt + 24 + 70);
        CHECK((dll_chars & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE) != 0);
        CHECKF(q.img.reloc_count == orig_reloc_count + 3, "reloc_count %u != %u", q.img.reloc_count, orig_reloc_count + 3);
        for (u32 i = 0; i < orig_relocs.count; ++i) CHECK(has_reloc(&q.img, orig_relocs.data[i]));
        CHECK(has_reloc(&q.img, sec_rva + 0x04u));
        CHECK(has_reloc(&q.img, sec_rva + 0x1Cu));
        CHECK(has_reloc(&q.img, sec_rva + 0x40u));
        CHECK(check_pe_reloc_type(&q.img, q.file.data, q.file.size, sec_rva + 0x04u, IMAGE_REL_BASED_HIGHLOW));
        CHECK(check_pe_reloc_type(&q.img, q.file.data, q.file.size, sec_rva + 0x40u, IMAGE_REL_BASED_HIGHLOW));
        program_close(&q);
    }

    DeleteFileW(out_path);
    vec_free(&orig_relocs);
    patch_free(&ps);
    program_close(&p);
}

TEST(test_grow_elf_x64, "grow: ELF x64 (static, PIE, stripped sections)") {
    run_elf_grow_test("elf_basic_x64.elf", L"elf64_static", true, true);
    run_elf_grow_test("elf_dyn_x64.elf", L"elf64_pie", true, true);
    run_elf_grow_test("elf_dyn_x64_nosec.elf", L"elf64_nosec", false, true);
    run_elf_split_test("elf_dyn_x64.elf", L"elf64_split", true, true);
    run_elf_split_test("elf_dyn_x64_nosec.elf", L"elf64_split_nosec", false, true);
}

TEST(test_grow_elf_x86, "grow: ELF x86 (static, PIE, stripped sections)") {
    run_elf_grow_test("elf_basic_x86.elf", L"elf32_static", true, false);
    run_elf_grow_test("elf_dyn_x86.elf", L"elf32_pie", true, false);
    run_elf_grow_test("elf_dyn_x86_nosec.elf", L"elf32_nosec", false, false);
    run_elf_split_test("elf_basic_x86.elf", L"elf32_split", true, false);
}

// Code / data / code runs: three sections (R-X, RW-, R-X), the relocation table appended to the last R-X one; with
// data last, the relocation table gets an R-X section of its own. The in-memory image gets the same segments.
TEST(test_grow_pe_split, "grow: PE split .pgpatch / .pgdata runs") {
    const char* fixtures[2] = { "basic_x64_o2.exe", "basic_x86_o2.exe" };
    for (u32 fi = 0; fi < 2; ++fi) {
        Program p = {};
        if (!open_fx(&p, fixtures[fi])) continue;
        const bool data_last = fi == 1;
        const u32 orig_seg_count = p.img.seg_count;
        const Rva sec_rva = grow_section_rva(&p.img, p.file.data, p.file.size);
        const u32 align = grow_align(&p.img, p.file.data, p.file.size);
        CHECK(sec_rva != RVA_NONE && align == 0x1000);

        const u32 size = data_last ? 0x2000 : 0x2800;
        u8* payload = (u8*)calloc(size, 1);
        for (u32 i = 0; i < size; ++i) payload[i] = (u8)(i * 7u + 1u);
        const GrowSpan rw[] = { { 0x1000, 0x1000 } };
        const u8 width = p.img.arch == ARCH_X64 ? 8 : 4;
        const GrowReloc relocs[] = { { sec_rva + 0x10u, width }, { sec_rva + 0x1008u, width } };

        char err[256] = {}, warn[256] = {}, name[9];
        CHECKF(grow_apply_to_image(&p.img, &p.arena, sec_rva, payload, size, rw, 1, err, sizeof(err)), "%s", err);
        CHECK(p.img.seg_count == orig_seg_count + (data_last ? 2u : 3u));
        const Segment* d = image_segment_at(&p.img, sec_rva + 0x1000);
        CHECK(d && !strcmp(d->name, ".pgdata") && d->vsize == 0x1000 && (d->flags & (SEG_WRITE | SEG_EXEC)) == SEG_WRITE);
        CHECK(memcmp(p.img.mem + sec_rva, payload, size) == 0);

        wchar_t out_path[MAX_PATH];
        make_temp_path(out_path, MAX_PATH, data_last ? L"pe_split_dl" : L"pe_split");
        CHECKF(grow_write_file(nullptr, &p.img, p.file.data, p.file.size, sec_rva, payload, size, rw, 1,
                               relocs, ARRAY_COUNT(relocs), out_path, err, sizeof(err), warn, sizeof(warn)), "%s", err);
        Program q = {};
        const bool reopened = program_open(&q, out_path, err, sizeof(err));
        CHECKF(reopened, "%s reload failed: %s", fixtures[fi], err);
        if (reopened) {
            CHECKF(q.img.warnings[0] == 0, "%s reload warnings: %s", fixtures[fi], q.img.warnings);
            CHECK(q.img.seg_count == orig_seg_count + 3u);
            CHECK(pe_section_chars(q.file.data, q.file.size, sec_rva, name) == 0x60000020u && !strcmp(name, ".pgpatch"));
            CHECK(pe_section_chars(q.file.data, q.file.size, sec_rva + 0x1000, name) == 0xC0000040u && !strcmp(name, ".pgdata"));
            CHECK(pe_section_chars(q.file.data, q.file.size, sec_rva + 0x2000, name) == 0x60000020u && !strcmp(name, ".pgpatch"));
            CHECK(memcmp(q.img.mem + sec_rva, payload, size) == 0);
            CHECK(has_reloc(&q.img, sec_rva + 0x10u) && has_reloc(&q.img, sec_rva + 0x1008u));
            u64 ck = 0;
            CHECK(pe_checksum_offset(q.file.data, q.file.size, &ck));
            CHECK(rd32(q.file.data + ck) == pe_checksum(q.file.data, q.file.size, ck));
            program_close(&q);
        }
        DeleteFileW(out_path);
        free(payload);
        program_close(&p);
    }
}
