// ARM32 / Thumb-2 / ARM64 loader tests (Wave 4A-3):
//   - Cross-compiled ARM64 ELF (static, PIE, stripped, shared + PLT/GOT, DWARF, .o)
//   - Cross-compiled ARM32 ARM / Thumb-2 / Interworking ELF (+ .ARM.exidx, $a/$t/$d mapping symbols, PLT/GOT)
//   - Cross-compiled ARM64 & ARMNT PE + PDB (.pdata / .xdata, DebugInfo)
//   - Cross-compiled ARM64 Mach-O (exec, -fixup_chains, ObjC __objc_stubs, .o, universal x86_64+arm64 fat)
//   - Synthetic unit tests: .ARM.exidx, AArch64 BTI PLT + _start->main, ARM64E chained fixups (formats 7 & 9),
//     ARM32 Mach-O N_ARM_THUMB_DEF + LC_UNIXTHREAD, ARM64E dyld shared cache slide info v3 & v5,
//     PE ARM64EC CHPE CodeMap, PE ARM64 8-byte packed/unpacked .pdata, and raw ARM base guessing.
#include "test.h"
#include "core/arena.h"
#include "fmt/elf.h"
#include "fmt/image.h"
#include "fmt/macho.h"
#include "fmt/raw.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {
struct LoadedImg {
    u8* data;
    u64 size;
    Arena arena;
    Image img;
    bool ok;
};
}  // namespace

static u8* read_fixture_file(const char* rel, u64* out_size) {
    char path[1024];
    fixture_path(rel, path, sizeof(path));
    FILE* f = fopen(path, "rb");
    if (!f) return nullptr;
    _fseeki64(f, 0, SEEK_END);
    const u64 sz = (u64)_ftelli64(f);
    _fseeki64(f, 0, SEEK_SET);
    u8* buf = (u8*)malloc(sz ? (size_t)sz : 1);
    if (buf && sz && fread(buf, 1, (size_t)sz, f) != sz) {
        free(buf);
        buf = nullptr;
    }
    fclose(f);
    *out_size = sz;
    return buf;
}

static bool load_arm_fixture(LoadedImg* out, const char* rel, const LoadOptions* opts = nullptr) {
    *out = {};
    out->data = read_fixture_file(rel, &out->size);
    CHECKF(out->data != nullptr, "cannot read fixture %s", rel);
    if (!out->data) return false;
    if (!arena_init(&out->arena, 64 * MiB)) {
        free(out->data);
        out->data = nullptr;
        return false;
    }
    char err[256] = "";
    out->ok = image_load(&out->img, &out->arena, out->data, out->size, opts, err, sizeof(err));
    CHECKF(out->ok, "image_load(%s) failed: %s", rel, err);
    if (!out->ok) {
        arena_free(&out->arena);
        free(out->data);
        out->data = nullptr;
    }
    return out->ok;
}

static void close_arm_fixture(LoadedImg* f) {
    if (f->ok) image_free(&f->img);
    if (f->arena.base) arena_free(&f->arena);
    free(f->data);
    *f = {};
}

static const ImgSym* find_img_sym(const Image* img, const char* name) {
    for (u32 i = 0; i < img->sym_count; ++i)
        if (img->syms[i].name && !strcmp(img->syms[i].name, name)) return &img->syms[i];
    return nullptr;
}

static const Import* find_img_import(const Image* img, const char* name) {
    for (u32 i = 0; i < img->import_count; ++i)
        if (img->imports[i].name && !strcmp(img->imports[i].name, name)) return &img->imports[i];
    return nullptr;
}

static const Export* find_img_export(const Image* img, const char* name) {
    for (u32 i = 0; i < img->export_count; ++i)
        if (img->exports[i].name && !strcmp(img->exports[i].name, name)) return &img->exports[i];
    return nullptr;
}

static void check_isa_ranges_sorted(const Image* img, const char* tag) {
    for (u32 i = 0; i < img->isa_range_count; ++i) {
        CHECKF(img->isa_ranges[i].size > 0, "%s: empty isa_range[%u]", tag, i);
        if (i > 0) {
            const u64 prev_end = (u64)img->isa_ranges[i - 1].rva + img->isa_ranges[i - 1].size;
            CHECKF(prev_end <= img->isa_ranges[i].rva, "%s: overlapping isa_ranges at %u", tag, i);
        }
    }
}

static bool has_no_mapping_syms(const Image* img) {
    for (u32 i = 0; i < img->sym_count; ++i) {
        const char* n = img->syms[i].name;
        if (!n || n[0] != '$') continue;
        if ((n[1] == 'a' || n[1] == 't' || n[1] == 'd' || n[1] == 'x') && (n[2] == '\0' || n[2] == '.'))
            return false;
    }
    return true;
}

// ---- 1. Cross-compiled ARM64 ELF fixtures ---------------------------------------------------------------

TEST(test_arm64_elf_fixtures, "arm64 elf loaders") {
    LoadedImg f;
    if (load_arm_fixture(&f, "arm/arm64_static.elf")) {
        const Image* img = &f.img;
        CHECK(img->format == FMT_ELF && img->arch == ARCH_ARM64 && img->abi == ABI_AAPCS64);
        CHECK(img->isa == ISA_ARM64 && !img->is_dll);
        CHECK(img->entry != RVA_NONE && image_is_exec(img, img->entry));
        CHECK(img->build_id_len == 20);
        CHECK(img->func_start_count >= 5);
        CHECK(find_img_sym(img, "_start") != nullptr);
        CHECK(find_img_sym(img, "arm_leaf_add") != nullptr);
        CHECK(find_img_sym(img, "arm_switch_dense") != nullptr);
        CHECK(find_img_sym(img, "arm_frame_heavy") != nullptr);
        CHECK(has_no_mapping_syms(img));
        CHECK(img->isa_range_count > 0);
        check_isa_ranges_sorted(img, "arm64_static.elf");
        CHECK(image_isa_at(img, img->entry) == ISA_ARM64);
        CHECKF(img->warnings[0] == 0, "arm64_static.elf warnings: %s", img->warnings);
        close_arm_fixture(&f);
    }
    if (load_arm_fixture(&f, "arm/arm64_pie.elf")) {
        const Image* img = &f.img;
        CHECK(img->format == FMT_ELF && img->arch == ARCH_ARM64 && img->abi == ABI_AAPCS64);
        CHECK(img->entry != RVA_NONE && img->reloc_count >= 4);
        CHECK(img->elf && img->elf->reloc_unsupported == 0);
        close_arm_fixture(&f);
    }
    if (load_arm_fixture(&f, "arm/arm64_stripped.elf")) {
        const Image* img = &f.img;
        CHECK(img->format == FMT_ELF && img->arch == ARCH_ARM64);
        CHECK(img->sym_count == 0 && img->func_start_count >= 5);
        close_arm_fixture(&f);
    }
    if (load_arm_fixture(&f, "arm/arm64_shared.so")) {
        const Image* img = &f.img;
        CHECK(img->format == FMT_ELF && img->arch == ARCH_ARM64 && img->is_dll);
        CHECK(find_img_export(img, "arm_lib_add") != nullptr);
        CHECK(find_img_export(img, "arm_lib_mul") != nullptr);
        CHECK(find_img_export(img, "arm_lib_bias") != nullptr);
        close_arm_fixture(&f);
    }
    if (load_arm_fixture(&f, "arm/arm64_dyn.elf")) {
        const Image* img = &f.img;
        CHECK(img->format == FMT_ELF && img->arch == ARCH_ARM64 && !img->is_dll);
        CHECK(find_img_import(img, "arm_lib_add") != nullptr);
        CHECK(find_img_import(img, "arm_lib_mul") != nullptr);
        CHECK(find_img_import(img, "arm_lib_bias") != nullptr);
        CHECK(find_img_sym(img, "arm_lib_add@plt") != nullptr);
        CHECK(find_img_sym(img, "arm_lib_mul@plt") != nullptr);
        CHECK(img->elf && img->elf->plt_count >= 2 && img->elf->reloc_unsupported == 0);
        close_arm_fixture(&f);
    }
    if (load_arm_fixture(&f, "arm/arm64_dwarf.elf")) {
        const Image* img = &f.img;
        CHECK(img->format == FMT_ELF && img->arch == ARCH_ARM64);
        CHECK(img->elf && elf_find_section(img->elf, ".debug_info") != nullptr);
        close_arm_fixture(&f);
    }
    if (load_arm_fixture(&f, "arm/arm64_obj.o")) {
        const Image* img = &f.img;
        CHECK(img->format == FMT_ELF_REL && img->arch == ARCH_ARM64 && img->abi == ABI_AAPCS64);
        CHECK(img->fixup_count > 0 && img->reloc_count > 0);
        CHECK(find_img_sym(img, "arm_frame_heavy") != nullptr);
        CHECK(has_no_mapping_syms(img));
        CHECK(img->elf && img->elf->reloc_unsupported == 0);
        CHECKF(img->warnings[0] == 0, "arm64_obj.o warnings: %s", img->warnings);
        close_arm_fixture(&f);
    }
}

// ---- 2. Cross-compiled ARM32 / Thumb-2 / Interworking ELF fixtures --------------------------------------

TEST(test_arm32_elf_fixtures, "arm32 & thumb elf loaders") {
    LoadedImg f;
    if (load_arm_fixture(&f, "arm/arm32_arm.elf")) {
        const Image* img = &f.img;
        CHECK(img->format == FMT_ELF && img->arch == ARCH_ARM32 && img->abi == ABI_AAPCS32);
        CHECK(img->entry != RVA_NONE && (img->entry & 1u) == 0);
        CHECK(image_isa_at(img, img->entry) == ISA_ARM32);
        CHECK(img->func_start_count >= 5);
        CHECK(has_no_mapping_syms(img));
        CHECK(img->isa_range_count > 0);
        check_isa_ranges_sorted(img, "arm32_arm.elf");
        CHECKF(img->warnings[0] == 0, "arm32_arm.elf warnings: %s", img->warnings);
        close_arm_fixture(&f);
    }
    if (load_arm_fixture(&f, "arm/arm32_thumb.elf")) {
        const Image* img = &f.img;
        CHECK(img->format == FMT_ELF && img->arch == ARCH_ARM32 && img->abi == ABI_AAPCS32);
        CHECK(img->entry != RVA_NONE && (img->entry & 1u) == 0);
        CHECK(image_isa_at(img, img->entry) == ISA_THUMB);
        CHECK(img->func_start_count >= 5);
        for (u32 i = 0; i < img->func_start_count; ++i) CHECK((img->func_starts[i] & 1u) == 0);
        const ImgSym* sw = find_img_sym(img, "arm_switch_dense");
        CHECK(sw != nullptr && (sw->rva & 1u) == 0 && image_isa_at(img, sw->rva) == ISA_THUMB);
        CHECK(img->data_range_count > 0);       // TBB jump tables ($d) inside .text
        CHECK(has_no_mapping_syms(img));
        check_isa_ranges_sorted(img, "arm32_thumb.elf");
        CHECKF(img->warnings[0] == 0, "arm32_thumb.elf warnings: %s", img->warnings);
        close_arm_fixture(&f);
    }
    if (load_arm_fixture(&f, "arm/arm32_interwork.elf")) {
        const Image* img = &f.img;
        CHECK(img->format == FMT_ELF && img->arch == ARCH_ARM32);
        bool has_arm = false, has_thumb = false;
        for (u32 i = 0; i < img->isa_range_count; ++i) {
            if (img->isa_ranges[i].isa == ISA_ARM32) has_arm = true;
            if (img->isa_ranges[i].isa == ISA_THUMB) has_thumb = true;
        }
        CHECK(has_arm && has_thumb);
        check_isa_ranges_sorted(img, "arm32_interwork.elf");
        const ImgSym* arm_fn = find_img_sym(img, "iw_arm_helper");
        const ImgSym* thm_fn = find_img_sym(img, "iw_thumb_leaf");
        const ImgSym* thm_call = find_img_sym(img, "iw_thumb_caller");
        CHECK(arm_fn && (arm_fn->rva & 1u) == 0 && image_isa_at(img, arm_fn->rva) == ISA_ARM32);
        CHECK(thm_fn && (thm_fn->rva & 1u) == 0 && image_isa_at(img, thm_fn->rva) == ISA_THUMB);
        CHECK(thm_call && (thm_call->rva & 1u) == 0 && image_isa_at(img, thm_call->rva) == ISA_THUMB);
        CHECK(img->data_range_count > 0);
        CHECK(has_no_mapping_syms(img));
        close_arm_fixture(&f);
    }
    if (load_arm_fixture(&f, "arm/arm32_interwork.o")) {
        const Image* img = &f.img;
        CHECK(img->format == FMT_ELF_REL && img->arch == ARCH_ARM32);
        CHECK(img->fixup_count > 0 && img->func_start_count > 0);
        CHECK(img->elf && img->elf->reloc_unsupported == 0);
        CHECK(has_no_mapping_syms(img));
        close_arm_fixture(&f);
    }
    if (load_arm_fixture(&f, "arm/arm32_dyn.elf")) {
        const Image* img = &f.img;
        CHECK(img->format == FMT_ELF && img->arch == ARCH_ARM32);
        CHECK(find_img_import(img, "arm_lib_add") != nullptr);
        CHECK(find_img_import(img, "arm_lib_mul") != nullptr);
        CHECK(find_img_sym(img, "arm_lib_add@plt") != nullptr);
        CHECK(find_img_sym(img, "arm_lib_mul@plt") != nullptr);
        CHECK(img->elf && img->elf->plt_count >= 2 && img->elf->reloc_unsupported == 0);
        close_arm_fixture(&f);
    }
}

// ---- 3. Cross-compiled ARM64 & ARMNT PE + PDB fixtures --------------------------------------------------

TEST(test_arm_pe_fixtures, "arm64 & armnt pe loaders") {
    LoadedImg f;
    if (load_arm_fixture(&f, "arm/arm64_pe.exe")) {
        const Image* img = &f.img;
        CHECK(img->format == FMT_PE && img->arch == ARCH_ARM64 && img->abi == ABI_WIN64_ARM64);
        CHECK(img->entry != RVA_NONE && image_is_exec(img, img->entry));
        CHECK(img->rtfunc_count >= 4);
        bool saw_packed = false, saw_unpacked = false;
        for (u32 i = 0; i < img->rtfunc_count; ++i) {
            CHECK(img->rtfuncs[i].begin < img->rtfuncs[i].end && img->rtfuncs[i].end <= img->mem_size);
            if ((img->rtfuncs[i].unwind & 3u) != 0) saw_packed = true;
            else saw_unpacked = true;
        }
        CHECK(saw_packed && saw_unpacked);
        CHECK(img->debug.present);
        CHECKF(img->warnings[0] == 0, "arm64_pe.exe warnings: %s", img->warnings);
        close_arm_fixture(&f);
    }
    if (load_arm_fixture(&f, "arm/armnt_pe.exe")) {
        const Image* img = &f.img;
        CHECK(img->format == FMT_PE && img->arch == ARCH_ARM32 && img->abi == ABI_WIN32_ARM);
        CHECK(img->entry != RVA_NONE && (img->entry & 1u) == 0 && image_is_exec(img, img->entry));
        CHECK(img->rtfunc_count >= 5);
        for (u32 i = 0; i < img->rtfunc_count; ++i)
            CHECK((img->rtfuncs[i].begin & 1u) == 0 && img->rtfuncs[i].begin < img->rtfuncs[i].end);
        CHECK(img->debug.present);
        CHECKF(img->warnings[0] == 0, "armnt_pe.exe warnings: %s", img->warnings);
        close_arm_fixture(&f);
    }
}

// ---- 4. Cross-compiled ARM64 Mach-O & Universal Fat fixtures --------------------------------------------

TEST(test_arm64_macho_fixtures, "arm64 macho & universal fat loaders") {
    LoadedImg f;
    if (load_arm_fixture(&f, "arm/arm64_macho")) {
        const Image* img = &f.img;
        CHECK(img->format == FMT_MACHO && img->arch == ARCH_ARM64 && img->abi == ABI_DARWIN_ARM64);
        CHECK(img->entry != RVA_NONE && img->func_start_count >= 5);
        CHECK(img->macho && img->macho->unwind_count > 0);
        CHECKF(img->warnings[0] == 0, "arm64_macho warnings: %s", img->warnings);
        close_arm_fixture(&f);
    }
    if (load_arm_fixture(&f, "arm/arm64_macho_cf")) {
        const Image* img = &f.img;
        CHECK(img->format == FMT_MACHO && img->arch == ARCH_ARM64);
        CHECK(img->macho && img->macho->chained_fixups && img->reloc_count > 0);
        CHECKF(img->warnings[0] == 0, "arm64_macho_cf warnings: %s", img->warnings);
        close_arm_fixture(&f);
    }
    if (load_arm_fixture(&f, "arm/arm64_macho_objc.stripped")) {
        const Image* img = &f.img;
        CHECK(img->format == FMT_MACHO && img->arch == ARCH_ARM64 && img->macho != nullptr);
        if (img->macho) {
            CHECK(img->macho->objc_class_count == 4 && img->macho->objc_method_count >= 9);
            CHECK(find_img_sym(img, "objc_msgSend$alloc") != nullptr);
            CHECK(find_img_sym(img, "objc_msgSend$bump:") != nullptr);
            CHECK(find_img_sym(img, "objc_msgSend$twice") != nullptr);
        }
        CHECKF(img->warnings[0] == 0, "arm64_macho_objc.stripped warnings: %s", img->warnings);
        close_arm_fixture(&f);
    }
    if (load_arm_fixture(&f, "arm/arm64_macho.o")) {
        const Image* img = &f.img;
        CHECK(img->format == FMT_MACHO_OBJ && img->arch == ARCH_ARM64 && img->fixup_count > 0);
        CHECKF(img->warnings[0] == 0, "arm64_macho.o warnings: %s", img->warnings);
        close_arm_fixture(&f);
    }
    // Universal x86_64 + arm64 fat binary: default preserves x86_64; opts.member selects arm64 / aarch64.
    u64 fat_sz = 0;
    u8* fat_data = read_fixture_file("arm/universal_x64_arm64.macho", &fat_sz);
    CHECK(fat_data != nullptr);
    if (fat_data) {
        MachoSlice sl[4];
        CHECK(macho_list_slices(fat_data, fat_sz, sl, 4) == 2);
        free(fat_data);
    }
    if (load_arm_fixture(&f, "arm/universal_x64_arm64.macho")) {
        CHECK(f.img.arch == ARCH_X64 && f.img.format == FMT_MACHO);
        close_arm_fixture(&f);
    }
    LoadOptions o_arm64 = {};
    o_arm64.member = "arm64";
    if (load_arm_fixture(&f, "arm/universal_x64_arm64.macho", &o_arm64)) {
        CHECK(f.img.arch == ARCH_ARM64 && f.img.abi == ABI_DARWIN_ARM64);
        CHECK(f.img.macho && f.img.macho->slice_offset > 0);
        close_arm_fixture(&f);
    }
    LoadOptions o_aarch64 = {};
    o_aarch64.member = "aarch64";
    if (load_arm_fixture(&f, "arm/universal_x64_arm64.macho", &o_aarch64)) {
        CHECK(f.img.arch == ARCH_ARM64);
        close_arm_fixture(&f);
    }
}

// ---- 5. Synthetic Unit Tests ----------------------------------------------------------------------------

static void put_u16(u8* p, u16 v) { memcpy(p, &v, 2); }
static void put_u32(u8* p, u32 v) { memcpy(p, &v, 4); }
static void put_u64(u8* p, u64 v) { memcpy(p, &v, 8); }

// Synthetic ELF32 EM_ARM with .ARM.exidx (SHT_ARM_EXIDX) containing negative prel31 offsets
// (including a Thumb function with bit 0 set).
TEST(test_arm_synth_exidx, "synthetic .ARM.exidx") {
    u8 buf[0x2000] = {};
    const u32 base = 0x10000;
    // ELF32 header (52 bytes)
    memcpy(buf, "\x7F" "ELF", 4);
    buf[4] = 1; buf[5] = 1; buf[6] = 1;         // ELFCLASS32, LSB, EV_CURRENT
    put_u16(buf + 16, 2);                       // ET_EXEC
    put_u16(buf + 18, 40);                      // EM_ARM
    put_u32(buf + 20, 1);
    put_u32(buf + 24, base + 0x201);            // e_entry = Thumb (bit 0 set!)
    put_u32(buf + 28, 52);                      // e_phoff
    put_u32(buf + 32, 0x1000);                  // e_shoff
    put_u16(buf + 40, 52); put_u16(buf + 42, 32); put_u16(buf + 44, 1);
    put_u16(buf + 46, 40); put_u16(buf + 48, 4); put_u16(buf + 50, 3);
    // 1 PT_LOAD covering [0x10000, 0x11000)
    u8* ph = buf + 52;
    put_u32(ph + 0, 1); put_u32(ph + 4, 0); put_u32(ph + 8, base); put_u32(ph + 12, base);
    put_u32(ph + 16, 0x1000); put_u32(ph + 20, 0x1000); put_u32(ph + 24, 5); put_u32(ph + 28, 0x1000);
    // Code at 0x200..0x280, .ARM.exidx at 0x400 (2 entries)
    // Entry 0 at 0x400 -> fn at 0x201 (Thumb): delta = 0x201 - 0x400 = -0x1FF
    // Entry 1 at 0x408 -> fn at 0x240 (ARM):   delta = 0x240 - 0x408 = -0x1C8
    put_u32(buf + 0x400, (u32)(-0x1FF) & 0x7FFFFFFFu);
    put_u32(buf + 0x404, 0x80B0B0B0u);
    put_u32(buf + 0x408, (u32)(-0x1C8) & 0x7FFFFFFFu);
    put_u32(buf + 0x40C, 0x00000001u);          // EXIDX_CANTUNWIND
    // shstrtab at 0x500
    const char shstr[] = "\0.text\0.ARM.exidx\0.shstrtab\0";
    memcpy(buf + 0x500, shstr, sizeof(shstr));
    // Section headers at 0x1000: 0=NULL, 1=.text, 2=.ARM.exidx, 3=.shstrtab
    u8* s1 = buf + 0x1000 + 40;
    put_u32(s1 + 0, 1); put_u32(s1 + 4, 1); put_u32(s1 + 8, 6);
    put_u32(s1 + 12, base + 0x200); put_u32(s1 + 16, 0x200); put_u32(s1 + 20, 0x100);
    u8* s2 = buf + 0x1000 + 80;
    put_u32(s2 + 0, 7); put_u32(s2 + 4, 0x70000001u); put_u32(s2 + 8, 2);
    put_u32(s2 + 12, base + 0x400); put_u32(s2 + 16, 0x400); put_u32(s2 + 20, 16);
    u8* s3 = buf + 0x1000 + 120;
    put_u32(s3 + 0, 18); put_u32(s3 + 4, 3); put_u32(s3 + 16, 0x500); put_u32(s3 + 20, sizeof(shstr));

    Arena a;
    CHECK(arena_init(&a, 16 * MiB));
    Image img = {};
    char err[256] = "";
    CHECKF(elf_load(&img, &a, buf, sizeof(buf), nullptr, err, sizeof(err)), "synth exidx: %s", err);
    CHECK(img.arch == ARCH_ARM32 && img.entry == 0x200 && img.isa == ISA_THUMB);
    bool got_200 = false, got_240 = false;
    for (u32 i = 0; i < img.func_start_count; ++i) {
        if (img.func_starts[i] == 0x200) got_200 = true;
        if (img.func_starts[i] == 0x240) got_240 = true;
    }
    CHECK(got_200 && got_240);
    image_free(&img);
    arena_free(&a);
}

// Synthetic ELF64 EM_AARCH64 with BTI-prefixed .plt stub for __libc_start_main + _start -> main recognizer.
TEST(test_arm64_synth_bti_plt_main, "synthetic aarch64 bti plt & _start->main") {
    u8 buf[0x3000] = {};
    const u64 base = 0x400000ull;
    // ELF64 header
    memcpy(buf, "\x7F" "ELF", 4);
    buf[4] = 2; buf[5] = 1; buf[6] = 1;         // ELFCLASS64, LSB
    put_u16(buf + 16, 2);                       // ET_EXEC
    put_u16(buf + 18, 183);                     // EM_AARCH64
    put_u32(buf + 20, 1);
    put_u64(buf + 24, base + 0x1000);           // e_entry = _start
    put_u64(buf + 32, 64);                      // e_phoff
    put_u64(buf + 40, 0x2800);                  // e_shoff
    put_u16(buf + 52, 64); put_u16(buf + 54, 56); put_u16(buf + 56, 2);
    put_u16(buf + 58, 64); put_u16(buf + 60, 4); put_u16(buf + 62, 3);
    // PHDR 0: PT_LOAD [0x400000, +0x2800), RWX
    u8* ph0 = buf + 64;
    put_u32(ph0 + 0, 1); put_u32(ph0 + 4, 7); put_u64(ph0 + 8, 0); put_u64(ph0 + 16, base);
    put_u64(ph0 + 24, base); put_u64(ph0 + 32, 0x2800); put_u64(ph0 + 40, 0x2800); put_u64(ph0 + 48, 0x1000);
    // PHDR 1: PT_DYNAMIC at 0x2000 (size 0x100)
    u8* ph1 = buf + 64 + 56;
    put_u32(ph1 + 0, 2); put_u32(ph1 + 4, 6); put_u64(ph1 + 8, 0x2000); put_u64(ph1 + 16, base + 0x2000);
    put_u64(ph1 + 24, base + 0x2000); put_u64(ph1 + 32, 0x100); put_u64(ph1 + 40, 0x100); put_u64(ph1 + 48, 8);

    // _start at 0x1000:
    //   adrp x0, 0x401000      (page delta 0 -> 0x90000000)
    //   add  x0, x0, #0x40     (main at 0x401040 -> 0x91010000)
    //   bl   0x401100          (__libc_start_main@plt, delta = +0xF8 = +62 insns -> 0x9400003E)
    put_u32(buf + 0x1000, 0x90000000u);
    put_u32(buf + 0x1004, 0x91010000u);
    put_u32(buf + 0x1008, 0x9400003Eu);
    put_u32(buf + 0x1040, 0xD65F03C0u);         // main: ret

    // BTI-prefixed .plt stub at 0x1100 targeting GOT slot at 0x402400 (page delta = +1 from 0x401000):
    //   bti c                  (0xD503245F)
    //   adrp x16, +1 page      (immlo=1<<29 -> 0xB0000010)
    //   ldr  x17, [x16, #0x400](imm12 = 0x400/8 = 0x80 << 10 -> 0xF9420211)
    //   add  x16, x16, #0x400  (0x91100210)
    //   br   x17               (0xD61F0220)
    put_u32(buf + 0x1100, 0xD503245Fu);
    put_u32(buf + 0x1104, 0xB0000010u);
    put_u32(buf + 0x1108, 0xF9420211u);
    put_u32(buf + 0x110C, 0x91100210u);
    put_u32(buf + 0x1110, 0xD61F0220u);

    // Dynamic table at 0x2000: DT_STRTAB=0x402100, DT_STRSZ=64, DT_SYMTAB=0x402180, DT_HASH=0x402140,
    // DT_JMPREL=0x402200, DT_PLTRELSZ=24, DT_PLTREL=7 (DT_RELA), DT_NULL
    u8* dyn = buf + 0x2000;
    auto wdyn = [&](u32 idx, u64 tag, u64 val) { put_u64(dyn + idx * 16, tag); put_u64(dyn + idx * 16 + 8, val); };
    wdyn(0, 5, base + 0x2100);  wdyn(1, 10, 64);
    wdyn(2, 6, base + 0x2180);  wdyn(3, 4, base + 0x2140);
    wdyn(4, 23, base + 0x2200); wdyn(5, 2, 24);
    wdyn(6, 20, 7);             wdyn(7, 0, 0);
    // dynstr at 0x2100
    memcpy(buf + 0x2100, "\0__libc_start_main\0", 20);
    // DT_HASH at 0x2140: nbucket=1, nchain=2
    put_u32(buf + 0x2140, 1); put_u32(buf + 0x2144, 2);
    // dynsym at 0x2180: sym 0 = null, sym 1 = __libc_start_main (UNDEF, GLOBAL FUNC)
    u8* ds1 = buf + 0x2180 + 24;
    put_u32(ds1 + 0, 1); ds1[4] = 0x12;         // STB_GLOBAL | STT_FUNC, shndx = 0 (SHN_UNDEF)
    // rela.plt at 0x2200: offset = base + 0x2400, info = (1<<32) | 1026 (R_AARCH64_JUMP_SLOT), addend = 0
    put_u64(buf + 0x2200, base + 0x2400);
    put_u64(buf + 0x2208, (1ull << 32) | 1026ull);
    // shstrtab at 0x2300
    const char shstr[] = "\0.text\0.plt\0.shstrtab\0";
    memcpy(buf + 0x2300, shstr, sizeof(shstr));
    // Section headers at 0x2800: 0=NULL, 1=.text, 2=.plt, 3=.shstrtab
    u8* s1 = buf + 0x2800 + 64;
    put_u32(s1 + 0, 1); put_u32(s1 + 4, 1); put_u64(s1 + 8, 6);
    put_u64(s1 + 16, base + 0x1000); put_u64(s1 + 24, 0x1000); put_u64(s1 + 32, 0x100);
    u8* s2 = buf + 0x2800 + 128;
    put_u32(s2 + 0, 7); put_u32(s2 + 4, 1); put_u64(s2 + 8, 6);
    put_u64(s2 + 16, base + 0x1100); put_u64(s2 + 24, 0x1100); put_u64(s2 + 32, 0x20);
    u8* s3 = buf + 0x2800 + 192;
    put_u32(s3 + 0, 12); put_u32(s3 + 4, 3); put_u64(s3 + 24, 0x2300); put_u64(s3 + 32, sizeof(shstr));

    Arena a;
    CHECK(arena_init(&a, 16 * MiB));
    Image img = {};
    char err[256] = "";
    CHECKF(elf_load(&img, &a, buf, sizeof(buf), nullptr, err, sizeof(err)), "synth bti plt: %s", err);
    CHECK(img.arch == ARCH_ARM64 && img.elf && img.elf->plt_count == 1);
    const ImgSym* plt = find_img_sym(&img, "__libc_start_main@plt");
    CHECK(plt != nullptr && plt->rva == 0x1100);
    const ImgSym* main_sym = find_img_sym(&img, "main");
    CHECK(main_sym != nullptr && main_sym->rva == 0x1040);
    image_free(&img);
    arena_free(&a);
}

// Synthetic ARM64E Mach-O with LC_UNIXTHREAD (ARM_THREAD_STATE64) + LC_DYLD_CHAINED_FIXUPS
// (PTR_ARM64E_USERLAND = 7: auth rebase, non-auth rebase, and bind).
TEST(test_arm64e_chained_fixups, "synthetic arm64e chained fixups & unixthread") {
    u8 buf[0x4000] = {};
    const u64 hdr_va = 0x100000000ull;
    const u64 data_va = hdr_va + 0x2000;
    u32 at = 32;
    auto w32 = [&](u32 v) { put_u32(buf + at, v); at += 4; };
    auto w64 = [&](u64 v) { put_u64(buf + at, v); at += 8; };
    auto n16 = [&](const char* s) { memset(buf + at, 0, 16); memcpy(buf + at, s, strlen(s)); at += 16; };

    // LC_SEGMENT_64 __TEXT [0x100000000, +0x2000), __text at +0x1000
    w32(0x19); w32(72 + 80); n16("__TEXT"); w64(hdr_va); w64(0x2000); w64(0); w64(0x2000); w32(5); w32(5); w32(1); w32(0);
    n16("__text"); n16("__TEXT"); w64(hdr_va + 0x1000); w64(0x100); w32(0x1000); w32(2); w32(0); w32(0);
    w32(0x80000400u); w32(0); w32(0); w32(0);
    // LC_SEGMENT_64 __DATA [0x100002000, +0x1000), fileoff 0x2000
    w32(0x19); w32(72 + 80); n16("__DATA"); w64(data_va); w64(0x1000); w64(0x2000); w64(0x1000); w32(3); w32(3); w32(1); w32(0);
    n16("__data"); n16("__DATA"); w64(data_va); w64(0x100); w32(0x2000); w32(3); w32(0); w32(0); w32(0); w32(0); w32(0); w32(0);
    // LC_UNIXTHREAD: ARM_THREAD_STATE64 (flavor=6, count=68, pc at word 64 / offset 256)
    w32(5); w32(16 + 68 * 4); w32(6); w32(68);
    for (u32 i = 0; i < 68; ++i) w32(0);
    put_u64(buf + at - 68 * 4 + 256, hdr_va + 0x1040);
    // LC_DYLD_CHAINED_FIXUPS at file offset 0x3000, size 0x200
    w32(0x80000034u); w32(16); w32(0x3000); w32(0x200);
    // Mach-O 64-bit header (CPU_TYPE_ARM64, subtype 2 = arm64e)
    const u32 hdr[8] = { 0xFEEDFACFu, 0x0100000Cu, 2, 2, 4, at - 32, 0, 0 };
    memcpy(buf, hdr, sizeof(hdr));

    // Populate chained fixup blob at 0x3000:
    // header (28 bytes): version=0, starts_off=32, imports_off=128, symbols_off=160, imports_count=1, fmt=1, sym_fmt=0
    u8* cf = buf + 0x3000;
    put_u32(cf + 0, 0); put_u32(cf + 4, 32); put_u32(cf + 8, 128); put_u32(cf + 12, 160);
    put_u32(cf + 16, 1); put_u32(cf + 20, 1); put_u32(cf + 24, 0);
    // starts_in_image at +32: seg_count=2, seg_info_offset[0]=0, seg_info_offset[1]=16
    put_u32(cf + 32, 2); put_u32(cf + 36, 0); put_u32(cf + 40, 16);
    // seg_info for __DATA at +32+16 = +48: size=24, page_size=0x1000, fmt=7 (ARM64E_USERLAND), seg_off=0x2000, max_valid=0, page_count=1, page_start[0]=0
    put_u32(cf + 48, 24); put_u16(cf + 52, 0x1000); put_u16(cf + 54, 7);
    put_u64(cf + 56, 0x2000); put_u32(cf + 64, 0); put_u16(cf + 68, 1); put_u16(cf + 70, 0);
    // import[0] at +128: lib_ordinal=0 (self), weak=0, name_offset=0 -> "_printf"
    put_u32(cf + 128, 0);
    strcpy((char*)(cf + 160), "_printf");

    // 3 chained pointers in __DATA at offset 0, +8, +16 (stride 8, next=1, 1, 0):
    // [0]: auth rebase (bit63=1, bit62=0, next=1 at bit51, target_off=0x1040)
    put_u64(buf + 0x2000, (1ull << 63) | (1ull << 51) | 0x1040ull);
    // [1]: plain rebase (bit63=0, bit62=0, next=1 at bit51, target_off=0x1080)
    put_u64(buf + 0x2008, (1ull << 51) | 0x1080ull);
    // [2]: auth bind (bit63=1, bit62=1, next=0, ordinal=0)
    put_u64(buf + 0x2010, (1ull << 63) | (1ull << 62) | 0ull);

    Arena a;
    CHECK(arena_init(&a, 16 * MiB));
    Image img = {};
    char err[256] = "";
    CHECKF(macho_load(&img, &a, buf, sizeof(buf), nullptr, err, sizeof(err)), "arm64e cf: %s", err);
    CHECK(img.arch == ARCH_ARM64 && img.abi == ABI_DARWIN_ARM64 && img.entry == 0x1040);
    u64 p0 = 0, p1 = 0, p2 = 0;
    CHECK(image_read_ptr(&img, 0x2000, &p0) && p0 == hdr_va + 0x1040);
    CHECK(image_read_ptr(&img, 0x2008, &p1) && p1 == hdr_va + 0x1080);
    CHECK(image_read_ptr(&img, 0x2010, &p2) && p2 == 0);
    CHECK(img.reloc_count == 2 && find_img_import(&img, "printf") != nullptr);
    CHECKF(img.warnings[0] == 0, "arm64e cf warnings: %s", img.warnings);
    image_free(&img);
    arena_free(&a);
}

// Synthetic ARM32 Mach-O with LC_UNIXTHREAD (ARM_THREAD_STATE flavor 1) + N_ARM_THUMB_DEF symbol.
TEST(test_arm32_macho_thumb_def, "synthetic arm32 macho N_ARM_THUMB_DEF") {
    u8 buf[0x2000] = {};
    const u32 text_va = 0x1000;
    u32 at = 28;
    auto w32 = [&](u32 v) { put_u32(buf + at, v); at += 4; };
    auto n16 = [&](const char* s) { memset(buf + at, 0, 16); memcpy(buf + at, s, strlen(s)); at += 16; };

    w32(1); w32(56 + 68); n16("__TEXT"); w32(text_va); w32(0x1000); w32(0); w32(0x1000); w32(5); w32(5); w32(1); w32(0);
    n16("__text"); n16("__TEXT"); w32(text_va + 0x400); w32(0x100); w32(0x400); w32(2); w32(0); w32(0); w32(0x80000400u); w32(0); w32(0);
    // LC_SYMTAB: 2 symbols at 0x1000, strtab at 0x1100
    w32(2); w32(24); w32(0x1000); w32(2); w32(0x1100); w32(64);
    // LC_UNIXTHREAD: ARM_THREAD_STATE (flavor=1, count=17, pc at word 15 = offset 60)
    w32(5); w32(16 + 17 * 4); w32(1); w32(17);
    for (u32 i = 0; i < 17; ++i) w32(i == 15 ? (text_va + 0x400) : 0);
    const u32 hdr[7] = { 0xFEEDFACEu, 12, 9, 2, 3, at - 28, 0 };
    memcpy(buf, hdr, sizeof(hdr));
    // sym 0: _arm_fn at 0x1400 (ARM); sym 1: _thumb_fn at 0x1440 (N_ARM_THUMB_DEF = 0x0008)
    put_u32(buf + 0x1000, 1); buf[0x1004] = 0x0F; buf[0x1005] = 1; put_u16(buf + 0x1006, 0); put_u32(buf + 0x1008, text_va + 0x400);
    put_u32(buf + 0x100C, 9); buf[0x1010] = 0x0F; buf[0x1011] = 1; put_u16(buf + 0x1012, 0x0008); put_u32(buf + 0x1014, text_va + 0x441);
    memcpy(buf + 0x1100, "\0_arm_fn\0_thumb_fn\0", 20);

    Arena a;
    CHECK(arena_init(&a, 16 * MiB));
    Image img = {};
    char err[256] = "";
    CHECKF(macho_load(&img, &a, buf, sizeof(buf), nullptr, err, sizeof(err)), "arm32 macho: %s", err);
    CHECK(img.arch == ARCH_ARM32 && img.abi == ABI_DARWIN_ARM32 && img.entry == 0x400);
    CHECK(image_isa_at(&img, 0x400) == ISA_ARM32);
    CHECK(image_isa_at(&img, 0x440) == ISA_THUMB);
    const ImgSym* tf = find_img_sym(&img, "thumb_fn");
    CHECK(tf != nullptr && tf->rva == 0x440);
    image_free(&img);
    arena_free(&a);
}

// Synthetic ARM64E dyld shared cache with slide info v3 and v5.
static void test_dyld_cache_slide(u32 slide_ver) {
    u8 buf[0x8000] = {};
    const u64 cache_va = 0x180000000ull;
    memcpy(buf, "dyld_v1  arm64e", 16);
    // mappingOffset=0x140 (enables mappingAndSlideInfo at 0x138/0x13C), mappingCount=2, imagesOffset=0x200, imagesCount=1
    put_u32(buf + 0x10, 0x140); put_u32(buf + 0x14, 2);
    put_u32(buf + 0x18, 0x200); put_u32(buf + 0x1C, 1);
    put_u32(buf + 0x138, 0x180); put_u32(buf + 0x13C, 2);
    // mapping 0 (__TEXT): va=cache_va, size=0x4000, off=0
    put_u64(buf + 0x140, cache_va); put_u64(buf + 0x148, 0x4000); put_u64(buf + 0x150, 0);
    // mapping 1 (__DATA): va=cache_va+0x4000, size=0x2000, off=0x4000
    put_u64(buf + 0x160, cache_va + 0x4000); put_u64(buf + 0x168, 0x2000); put_u64(buf + 0x170, 0x4000);
    // mapping_and_slide_info[0] at 0x180 (56B), [1] at 0x1B8 (56B) with slideInfo at fileoff 0x6000, size 0x100
    put_u64(buf + 0x1B8 + 24, 0x6000); put_u64(buf + 0x1B8 + 32, 0x100);
    // image[0] at 0x200: addr=cache_va+0x2000, path="/usr/lib/libarm.dylib" at 0x240
    put_u64(buf + 0x200, cache_va + 0x2000); put_u32(buf + 0x218, 0x240);
    strcpy((char*)(buf + 0x240), "/usr/lib/libarm.dylib");
    // Mach-O dylib header at fileoff 0x2000 (va = cache_va + 0x2000)
    u32 at = 0x2000 + 32;
    auto w32 = [&](u32 v) { put_u32(buf + at, v); at += 4; };
    auto w64 = [&](u64 v) { put_u64(buf + at, v); at += 8; };
    auto n16 = [&](const char* s) { memset(buf + at, 0, 16); memcpy(buf + at, s, strlen(s)); at += 16; };
    w32(0x19); w32(72 + 80); n16("__TEXT"); w64(cache_va + 0x2000); w64(0x1000); w64(0x2000); w64(0x1000); w32(5); w32(5); w32(1); w32(0);
    n16("__text"); n16("__TEXT"); w64(cache_va + 0x2400); w64(0x40); w32(0x2400); w32(2); w32(0); w32(0); w32(0x80000400u); w32(0); w32(0); w32(0);
    w32(0x19); w32(72 + 80); n16("__DATA"); w64(cache_va + 0x4000); w64(0x1000); w64(0x4000); w64(0x1000); w32(3); w32(3); w32(1); w32(0);
    n16("__data"); n16("__DATA"); w64(cache_va + 0x4000); w64(0x40); w32(0x4000); w32(3); w32(0); w32(0); w32(0); w32(0); w32(0); w32(0);
    const u32 hdr[8] = { 0xFEEDFACFu, 0x0100000Cu, 2, 6, 2, at - 0x2020, 0, 0 };
    memcpy(buf + 0x2000, hdr, sizeof(hdr));
    // Slide info header at 0x6000: version=3|5, page_size=0x1000, page_starts_count=1, value_add=cache_va, page_starts[0]=0
    put_u32(buf + 0x6000, slide_ver); put_u32(buf + 0x6004, 0x1000); put_u32(buf + 0x6008, 1);
    put_u64(buf + 0x6010, cache_va); put_u16(buf + 0x6018, 0);
    // Two chained pointers at __DATA +0 and +8 (fileoff 0x4000 and 0x4008)
    if (slide_ver == 3) {
        put_u64(buf + 0x4000, (1ull << 63) | (1ull << 51) | 0x2400ull);            // auth: cache_va + 0x2400, next=1
        put_u64(buf + 0x4008, (cache_va + 0x2420ull) & 0x7FFFFFFFFFFull);          // plain: cache_va + 0x2420, next=0
    } else {
        put_u64(buf + 0x4000, (1ull << 63) | (1ull << 52) | 0x2400ull);            // v5 auth: cache_va + 0x2400, next=1
        put_u64(buf + 0x4008, 0x2420ull);                                          // v5 plain: cache_va + 0x2420, next=0
    }

    Arena a;
    CHECK(arena_init(&a, 16 * MiB));
    Image img = {};
    LoadOptions o = {};
    o.member = "libarm.dylib";
    char err[256] = "";
    CHECKF(macho_load(&img, &a, buf, sizeof(buf), &o, err, sizeof(err)), "cache v%u: %s", slide_ver, err);
    CHECK(img.arch == ARCH_ARM64 && img.reloc_count == 2);
    u64 p0 = 0, p1 = 0;
    CHECK(image_read_ptr(&img, 0x2000, &p0) && p0 == cache_va + 0x2400);
    CHECK(image_read_ptr(&img, 0x2008, &p1) && p1 == cache_va + 0x2420);
    image_free(&img);
    arena_free(&a);
}

TEST(test_arm64e_dyld_cache_slide, "synthetic arm64e dyld cache slide v3 & v5") {
    test_dyld_cache_slide(3);
    test_dyld_cache_slide(5);
}

// Synthetic PE ARM64EC (Machine 0xA641) with Load Config CHPEMetadataPointer CodeMap + 8-byte .pdata (packed & unpacked).
TEST(test_pe_arm64ec_chpe_and_pdata, "synthetic pe arm64ec chpe codemap & 8-byte pdata") {
    u8 buf[0x4000] = {};
    const u64 img_base = 0x140000000ull;
    // DOS header
    buf[0] = 'M'; buf[1] = 'Z';
    put_u32(buf + 0x3C, 0x80);
    // PE signature + COFF header (Machine = 0xA641 ARM64EC, 2 sections, OptionalHeader = 240)
    u8* pe = buf + 0x80;
    memcpy(pe, "PE\0\0", 4);
    put_u16(pe + 4, 0xA641);                    // IMAGE_FILE_MACHINE_ARM64EC
    put_u16(pe + 6, 2);                         // NumberOfSections
    put_u16(pe + 20, 240);                      // SizeOfOptionalHeader
    put_u16(pe + 22, 0x0022);                   // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE
    // Optional Header PE32+ (240 bytes)
    u8* opt = pe + 24;
    put_u16(opt + 0, 0x20B);                    // PE32+
    put_u32(opt + 16, 0x1000);                  // AddressOfEntryPoint
    put_u64(opt + 24, img_base);                // ImageBase
    put_u32(opt + 32, 0x1000);                  // SectionAlignment
    put_u32(opt + 36, 0x1000);                  // FileAlignment
    put_u32(opt + 56, 0x4000);                  // SizeOfImage
    put_u32(opt + 60, 0x1000);                  // SizeOfHeaders
    put_u16(opt + 68, 3);                       // CUI
    put_u32(opt + 108, 16);                     // NumberOfRvaAndSizes
    // DataDirectory[3] = Exception (.pdata at 0x2000, size 16)
    put_u32(opt + 112 + 3 * 8, 0x2000); put_u32(opt + 112 + 3 * 8 + 4, 16);
    // DataDirectory[10] = LoadConfig (at 0x2100)
    put_u32(opt + 112 + 10 * 8, 0x2100); put_u32(opt + 112 + 10 * 8 + 4, (u32)sizeof(IMAGE_LOAD_CONFIG_DIRECTORY64));
    // Section headers: .text (RVA 0x1000) & .rdata (RVA 0x2000)
    u8* s0 = opt + 240;
    memcpy(s0, ".text", 5);
    put_u32(s0 + 8, 0x1000); put_u32(s0 + 12, 0x1000); put_u32(s0 + 16, 0x1000); put_u32(s0 + 20, 0x1000);
    put_u32(s0 + 36, 0x60000020u);
    u8* s1 = s0 + 40;
    memcpy(s1, ".rdata", 6);
    put_u32(s1 + 8, 0x1000); put_u32(s1 + 12, 0x2000); put_u32(s1 + 16, 0x1000); put_u32(s1 + 20, 0x2000);
    put_u32(s1 + 36, 0x40000040u);

    // .pdata at 0x2000:
    // Entry 0: packed (flag=1, func_len=16 words = 64 bytes -> [0x1000, 0x1040))
    put_u32(buf + 0x2000, 0x1000);
    put_u32(buf + 0x2004, (16u << 2) | 1u);
    // Entry 1: unpacked (flag=0, .xdata at 0x2040 with func_len=32 words = 128 bytes -> [0x1100, 0x1180))
    put_u32(buf + 0x2008, 0x1100);
    put_u32(buf + 0x200C, 0x2040);
    put_u32(buf + 0x2040, 32u);                 // .xdata header word: FunctionLength = 32 (*4 = 128)

    // LoadConfig64 at 0x2100 with CHPEMetadataPointer -> img_base + 0x2300
    IMAGE_LOAD_CONFIG_DIRECTORY64 lc = {};
    lc.Size = sizeof(lc);
    lc.CHPEMetadataPointer = img_base + 0x2300;
    memcpy(buf + 0x2100, &lc, sizeof(lc));
    // CHPE Metadata at 0x2300: Version=2, CodeMap=0x2340, CodeMapCount=3
    put_u32(buf + 0x2300, 2); put_u32(buf + 0x2304, 0x2340); put_u32(buf + 0x2308, 3);
    // CodeMap entries at 0x2340: [0x1000, +0x100) ARM64 (type 0), [0x1100, +0x100) X64 (type 2), [0x1200, +0x100) ARM64EC (type 1)
    put_u32(buf + 0x2340, 0x1000u | 0u); put_u32(buf + 0x2344, 0x100);
    put_u32(buf + 0x2348, 0x1100u | 2u); put_u32(buf + 0x234C, 0x100);
    put_u32(buf + 0x2350, 0x1200u | 1u); put_u32(buf + 0x2354, 0x100);

    Arena a;
    CHECK(arena_init(&a, 16 * MiB));
    Image img = {};
    char err[256] = "";
    CHECKF(pe_load(&img, &a, buf, sizeof(buf), err, sizeof(err)), "pe arm64ec: %s", err);
    CHECK(img.arch == ARCH_ARM64 && img.abi == ABI_WIN64_ARM64);
    CHECK(img.rtfunc_count == 2);
    if (img.rtfunc_count == 2) {
        CHECK(img.rtfuncs[0].begin == 0x1000 && img.rtfuncs[0].end == 0x1040);
        CHECK(img.rtfuncs[1].begin == 0x1100 && img.rtfuncs[1].end == 0x1180);
    }
    CHECK(img.isa_range_count == 3);
    check_isa_ranges_sorted(&img, "pe_arm64ec");
    CHECK(image_isa_at(&img, 0x1010) == ISA_ARM64);
    CHECK(image_isa_at(&img, 0x1110) == ISA_X64);
    CHECK(image_isa_at(&img, 0x1210) == ISA_ARM64);
    image_free(&img);
    arena_free(&a);
}

// Synthetic raw ARM64 & ARM32 base guessing via raw_guess_base.
TEST(test_raw_arm_guess_base, "synthetic raw arm64 & arm32 base guessing") {
    const u64 true_base = 0x00400000ull;
    u8 img64[0x1000] = {};
    // Place 6 ARM64 prologues (`stp x29, x30, [sp, #-0x10]!` = 0xA9BF7BFD) + pointer table referencing them.
    for (u32 i = 0; i < 6; ++i) {
        const u32 off = 0x100 + i * 0x40;
        put_u32(img64 + off, 0xA9BF7BFDu);
        put_u64(img64 + 0x800 + i * 8, true_base + off);
    }
    BaseCandidate c64[4] = {};
    const u32 n64 = raw_guess_base(img64, sizeof(img64), ARCH_ARM64, c64, 4);
    CHECK(n64 > 0 && c64[0].base == true_base && c64[0].code_hits >= 6);

    u8 img32[0x1000] = {};
    // Place 6 ARM32 prologues (`push {r4, lr}` = 0xE92D4010) + 32-bit pointer table referencing them.
    for (u32 i = 0; i < 6; ++i) {
        const u32 off = 0x100 + i * 0x40;
        put_u32(img32 + off, 0xE92D4010u);
        put_u32(img32 + 0x800 + i * 4, (u32)(true_base + off));
    }
    BaseCandidate c32[4] = {};
    const u32 n32 = raw_guess_base(img32, sizeof(img32), ARCH_ARM32, c32, 4);
    CHECK(n32 > 0 && c32[0].base == true_base && c32[0].code_hits >= 6);
}
