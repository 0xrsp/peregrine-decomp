// ELF / COFF object / ar archive loaders (M9): function recall / precision against llvm-nm of the unstripped
// builds, loader facts (imports, versions, PLT names, relocations, build-id, members), PIC and main() detection,
// and mutation fuzzing of every new loader.
#include "test.h"
#include "fmt/archive.h"
#include "fmt/elf.h"
#include "core/sort.h"
#include "core/vec.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// ---- llvm-nm dumps ("value [size] type name") ------------------------------------------------------------------

namespace {
struct NmSym {
    u64 value;
    char type;
    u32 name;                       // offset into NmFile.names
};
}  // namespace

namespace {
struct NmFile {
    Vec<NmSym> syms;
    Vec<char> names;
};
}  // namespace

static bool nm_load(NmFile* nm, const char* path) {
    *nm = {};
    FILE* f = fopen(path, "rb");
    if (!f) return false;
    char line[4096];
    while (fgets(line, sizeof(line), f)) {
        char* tok[4];
        u32 n = 0;
        for (char* p = strtok(line, " \r\n"); p && n < 4; p = strtok(nullptr, " \r\n")) tok[n++] = p;
        if (n < 3) continue;
        NmSym s = {};
        s.value = _strtoui64(tok[0], nullptr, 16);
        const u32 t = n == 4 ? 2 : 1;               // with or without the size column
        s.type = tok[t][0];
        s.name = nm->names.count;
        for (const char* c = tok[t + 1];; ++c) {
            vec_push(&nm->names, *c);
            if (!*c) break;
        }
        vec_push(&nm->syms, s);
    }
    fclose(f);
    return true;
}

static void nm_free(NmFile* nm) {
    vec_free(&nm->syms);
    vec_free(&nm->names);
}

static const char* nm_name(const NmFile* nm, const NmSym& s) { return nm->names.data + s.name; }

static u64 nm_find(const NmFile* nm, const char* name) {
    for (u32 i = 0; i < nm->syms.count; ++i)
        if (!strcmp(nm_name(nm, nm->syms.data[i]), name)) return nm->syms.data[i].value;
    return ~0ull;
}

static bool nm_is_func(char t) { return t == 'T' || t == 't' || t == 'W' || t == 'w' || t == 'i'; }

// ---- loading ------------------------------------------------------------------------------------------------

namespace {
struct Ex {
    const char* file;
    Program p;
    Analysis a;
    bool ok;
};
}  // namespace

static bool ex_open(Ex* e, const char* file, const char* member = nullptr) {
    *e = {};
    e->file = file;
    char path[1024];
    wchar_t wpath[1024];
    wide_from_utf8(wpath, 1024, fixture_path(file, path, sizeof(path)));
    LoadOptions o = {};
    o.member = member;
    char err[256];
    if (!program_open(&e->p, wpath, err, sizeof(err), &o)) {
        CHECKF(false, "%s: %s", file, err);
        return false;
    }
    e->ok = analysis_run(&e->p, &e->a, nullptr);
    CHECKF(e->ok, "%s: analysis failed", file);
    if (!e->ok) program_close(&e->p);
    return e->ok;
}

static void ex_close(Ex* e) {
    if (!e->ok) return;
    analysis_free(&e->a);
    program_close(&e->p);
}

static u32 func_flags_at(const Ex* e, Rva rva) {
    const u32 f = rva == RVA_NONE ? NONE : an_func_at(&e->a, rva);
    return f == NONE ? 0 : e->a.funcs[f].flags | 0x80000000u;      // high bit: exists
}

static Rva rva_of_name(const Ex* e, const char* name) {
    const Symbol* s = program_symbol_named(&e->p, name);
    return s ? s->rva : RVA_NONE;
}

static bool xref_from_func(const Ex* e, Rva to, Rva func) {
    u32 first;
    const u32 n = an_xrefs_to(&e->a, to, &first);
    for (u32 i = 0; i < n; ++i) {
        const u32 f = an_func_containing(&e->a, e->a.xrefs[first + i].from);
        if (f != NONE && e->a.funcs[f].start == func) return true;
    }
    return false;
}

static const Import* find_import(const Image* img, const char* name) {
    for (u32 i = 0; i < img->import_count; ++i)
        if (img->imports[i].name && !strcmp(img->imports[i].name, name)) return &img->imports[i];
    return nullptr;
}

// PLT stub: inside a .plt* / .iplt section, or named name@plt (no sections).
static bool in_plt(const Program* p, Rva rva) {
    const Segment* s = image_segment_at(&p->img, rva);
    if (s && (!strncmp(s->name, ".plt", 4) || !strcmp(s->name, ".iplt"))) return true;
    const Symbol* sym = program_symbol_at(p, rva);
    return sym && strstr(sym->name, "@plt");
}

// Function starts vs nm. Linked images compare addresses (truth = function symbols in executable segments);
// objects compare names (their nm values are section offsets). PLT stubs are "unknown" (nm doesn't list them).
static void accuracy(Ex* e, const char* nm_file, bool by_name, f32 min_recall, f32 min_precision) {
    NmFile nm;
    char path[1024];
    if (!nm_load(&nm, fixture_path(nm_file, path, sizeof(path)))) {
        CHECKF(false, "%s: %s missing", e->file, nm_file);
        return;
    }
    const Image* img = &e->p.img;
    Vec<Rva> truth = {};
    for (u32 i = 0; i < nm.syms.count; ++i) {
        const NmSym& s = nm.syms.data[i];
        if (!nm_is_func(s.type)) continue;
        const Rva r = by_name ? rva_of_name(e, nm_name(&nm, s)) : image_rva(img, s.value);
        if (r == RVA_NONE) {
            if (by_name) vec_push(&truth, RVA_NONE - 1 - i);      // unknown name: counts as missed
            continue;
        }
        if (image_is_exec(img, r)) vec_push(&truth, r);
    }
    Rva* tmp = (Rva*)malloc((size_t)(truth.count + 1) * sizeof(Rva));
    radix_sort_u32(truth.data, tmp, truth.count);
    free(tmp);
    vec_unique(&truth);
    u32 matched = 0, unknown = 0, missed = 0, extra = 0;
    for (u32 i = 0; i < truth.count; ++i) {
        if (an_func_at(&e->a, truth.data[i]) != NONE) ++matched;
        else if (missed++ < 4 || g_verbose) printf("      missed %llX\n", (unsigned long long)program_va(&e->p, truth.data[i]));
    }
    for (u32 f = 0; f < e->a.func_count; ++f) {
        const Rva r = e->a.funcs[f].start;
        u32 lo = 0, hi = truth.count;
        while (lo < hi) {
            const u32 mid = (lo + hi) / 2;
            if (truth.data[mid] < r) lo = mid + 1;
            else hi = mid;
        }
        if (lo < truth.count && truth.data[lo] == r) continue;
        if (in_plt(&e->p, r)) { ++unknown; continue; }
        if (extra++ < 4 || g_verbose) printf("      extra  %llX\n", (unsigned long long)program_va(&e->p, r));
    }
    const u32 judged = e->a.func_count - unknown;
    const f32 recall = truth.count ? (f32)matched / truth.count : 1.0f;
    const f32 precision = judged ? (f32)matched / judged : 1.0f;
    printf("  %-28s nm %3u  found %3u  matched %3u  unknown %2u  recall %5.1f%%  precision %5.1f%%  %.2f ms\n", e->file,
           truth.count, e->a.func_count, matched, unknown, recall * 100.0f, precision * 100.0f, e->p.load_ms + e->a.stats.ms_total);
    CHECKF(recall >= min_recall, "%s: recall %.3f < %.3f", e->file, recall, min_recall);
    CHECKF(precision >= min_precision, "%s: precision %.3f < %.3f", e->file, precision, min_precision);
    vec_free(&truth);
    nm_free(&nm);
}

// ---- accuracy table ------------------------------------------------------------------------------------------

namespace {
struct ElfFixture {
    const char* file;
    const char* nm;             // truth (the unstripped build for stripped files)
    bool by_name;
    f32 min_recall, min_precision;
};
}  // namespace

// Regression guards at the measured level (docs/DESIGN.md §14). Stripped builds without unwind tables lose the
// functions only reachable through data (fx_op_*: no relocations in a static executable) and the ifunc targets.
static const ElfFixture s_elf_fixtures[] = {
    { "elf_basic_x64.elf", "elf_basic_x64.elf.nm.txt", false, 1.0f, 1.0f },
    { "elf_basic_x86.elf", "elf_basic_x86.elf.nm.txt", false, 1.0f, 1.0f },
    { "elf_basic_x64_strip.elf", "elf_basic_x64.elf.nm.txt", false, 1.0f, 1.0f },
    { "elf_basic_x86_strip.elf", "elf_basic_x86.elf.nm.txt", false, 1.0f, 1.0f },
    { "elf_basic_x64_noeh_strip.elf", "elf_basic_x64_noeh.elf.nm.txt", false, 0.78f, 1.0f },
    { "elf_basic_x86_noeh_strip.elf", "elf_basic_x86_noeh.elf.nm.txt", false, 0.91f, 1.0f },
    { "elf_basic_x64_od.elf", "elf_basic_x64_od.elf.nm.txt", false, 1.0f, 1.0f },
    { "elf_basic_x86_od.elf", "elf_basic_x86_od.elf.nm.txt", false, 1.0f, 1.0f },
    { "elf_basic_x64_pie_strip.elf", "elf_basic_x64_pie.elf.nm.txt", false, 1.0f, 1.0f },
    { "elf_basic_x86_pie_strip.elf", "elf_basic_x86_pie.elf.nm.txt", false, 1.0f, 1.0f },
    { "elf_dyn_x64.elf", "elf_dyn_x64.elf.nm.txt", false, 1.0f, 1.0f },
    { "elf_dyn_x86.elf", "elf_dyn_x86.elf.nm.txt", false, 1.0f, 1.0f },
    { "elf_dyn_x64_strip.elf", "elf_dyn_x64.elf.nm.txt", false, 0.9f, 1.0f },
    { "elf_dyn_x86_strip.elf", "elf_dyn_x86.elf.nm.txt", false, 0.9f, 1.0f },
    { "elf_dyn_x64_nosec.elf", "elf_dyn_x64.elf.nm.txt", false, 0.9f, 1.0f },
    { "libfx_x64.so", "libfx_x64.so.nm.txt", false, 1.0f, 1.0f },
    { "libfx_x86.so", "libfx_x86.so.nm.txt", false, 1.0f, 1.0f },
    { "elf_cpp_x64_strip.elf", "elf_cpp_x64.elf.nm.txt", false, 0.97f, 1.0f },
    { "elf_cpp_x86_strip.elf", "elf_cpp_x86.elf.nm.txt", false, 0.97f, 1.0f },
    { "libfxcpp_x64.so", "libfxcpp_x64.so.nm.txt", false, 1.0f, 1.0f },
    { "elf_basic_x64_eh.o", "elf_basic_x64_eh.o.nm.txt", true, 1.0f, 1.0f },
    { "elf_basic_x86_eh.o", "elf_basic_x86_eh.o.nm.txt", true, 1.0f, 1.0f },
    { "coff_basic_x64.obj", "coff_basic_x64.obj.nm.txt", true, 1.0f, 1.0f },
    { "coff_basic_x86.obj", "coff_basic_x86.obj.nm.txt", true, 1.0f, 1.0f },
    { "coff_bigobj_x64.obj", "coff_bigobj_x64.obj.nm.txt", true, 1.0f, 1.0f },
    { "coff_extra_x64.obj", "coff_extra_x64.obj.nm.txt", true, 1.0f, 1.0f },
};

TEST(test_elf_accuracy, "elf / object accuracy") {
    for (u32 i = 0; i < ARRAY_COUNT(s_elf_fixtures); ++i) {
        const ElfFixture& f = s_elf_fixtures[i];
        Ex e;
        if (!ex_open(&e, f.file)) continue;
        accuracy(&e, f.nm, f.by_name, f.min_recall, f.min_precision);
        ex_close(&e);
    }
}

// ---- loader facts -----------------------------------------------------------------------------------------------

static void check_basic_exec(const char* file, bool x64) {
    Ex e;
    if (!ex_open(&e, file)) return;
    const Image* img = &e.p.img;
    CHECK(img->format == FMT_ELF);
    CHECK(img->abi == (x64 ? ABI_SYSV64 : ABI_SYSV32));
    CHECK(img->arch == (x64 ? ARCH_X64 : ARCH_X86));
    CHECKF(img->entry == rva_of_name(&e, "_start"), "%s: entry is not _start", file);
    CHECKF(img->build_id_len == 20, "%s: build-id length %u", file, img->build_id_len);
    CHECK(img->elf && img->elf->section_count > 5 && elf_find_section(img->elf, ".text"));
    for (const char* n : (const char* const[]){ "fx_exit", "fx_die", "fx_die_twice", "fx_fatal", "fx_start_c" })
        CHECKF(func_flags_at(&e, rva_of_name(&e, n)) & FN_NORETURN, "%s: %s should be noreturn", file, n);
    for (const char* n : (const char* const[]){ "fx_check", "fx_recursive", "main" }) {
        const u32 fl = func_flags_at(&e, rva_of_name(&e, n));
        CHECKF(fl && !(fl & FN_NORETURN), "%s: %s should be a returning function", file, n);
    }
    bool str = false;
    char buf[256];
    for (u32 i = 0; i < e.a.string_count; ++i) {
        an_string_text(&e.a, i, buf, sizeof(buf));
        if (!strcmp(buf, "peregrine elf string\\n")) str = xref_from_func(&e, e.a.strings[i].rva, rva_of_name(&e, "fx_strings"));
    }
    CHECKF(str, "%s: string not referenced from fx_strings", file);
    ex_close(&e);
}

TEST(test_elf_exec, "elf executables") {
    check_basic_exec("elf_basic_x64.elf", true);
    check_basic_exec("elf_basic_x86.elf", false);
}

// PIE built from PIC code: x86 reaches its data through the GOT base register (call thunk / pop + add).
TEST(test_elf_pic, "elf pic / pie") {
    for (const char* file : (const char* const[]){ "elf_basic_x86_pie.elf", "elf_basic_x64_pie.elf" }) {
        Ex e;
        if (!ex_open(&e, file)) continue;
        const Rva strings = rva_of_name(&e, "fx_strings"), msg = rva_of_name(&e, "fx_message");
        CHECKF(msg != RVA_NONE && xref_from_func(&e, msg, strings), "%s: fx_message not referenced from fx_strings", file);
        const Rva counter = rva_of_name(&e, "fx_global_counter");
        CHECKF(counter != RVA_NONE && xref_from_func(&e, counter, strings), "%s: fx_global_counter not written by fx_strings", file);
        for (const char* n : (const char* const[]){ "fx_op_add", "fx_op_mul", "fx_op_neg" })
            CHECKF(func_flags_at(&e, rva_of_name(&e, n)), "%s: %s (pointer table) not found", file, n);
        ex_close(&e);
    }
}

static void check_dyn(const char* file, bool x64, bool stripped) {
    Ex e;
    if (!ex_open(&e, file)) return;
    const Image* img = &e.p.img;
    const ElfInfo* elf = img->elf;
    CHECK(elf && elf->needed_count == 1 && !strcmp(elf->needed[0], "libfx.so"));
    CHECK(elf && elf->interp && strstr(elf->interp, "ld-linux"));
    CHECK(elf && elf->pie && !img->is_dll);
    CHECKF(img->import_count == 6, "%s: %u imports", file, img->import_count);
    const Import* ex = find_import(img, "exit");
    const Import* mul = find_import(img, "fx_lib_mul");
    CHECKF(ex && !strcmp(ex->dll, "libfx.so") && ex->version && !strcmp(ex->version, "FXLIB_1.0"), "%s: exit import", file);
    CHECKF(mul && mul->version && !strcmp(mul->version, "FXLIB_2.0"), "%s: fx_lib_mul version", file);
    CHECK(find_import(img, "__libc_start_main") && find_import(img, "fx_lib_counter"));
    const Rva exit_plt = rva_of_name(&e, "exit@plt");
    CHECKF(exit_plt != RVA_NONE && (func_flags_at(&e, exit_plt) & FN_NORETURN), "%s: exit@plt missing or returning", file);
    const Rva add_plt = rva_of_name(&e, "fx_lib_add@plt");
    CHECKF(func_flags_at(&e, add_plt) & FN_THUNK, "%s: fx_lib_add@plt is not an import thunk", file);
    // main from _start -> __libc_start_main, even without symbols.
    NmFile nm;
    char path[1024], nm_file[256];
    snprintf(nm_file, sizeof(nm_file), "elf_dyn_%s.elf.nm.txt", x64 ? "x64" : "x86");
    if (nm_load(&nm, fixture_path(nm_file, path, sizeof(path)))) {
        const Rva main_rva = image_rva(img, nm_find(&nm, "main"));
        CHECKF(rva_of_name(&e, "main") == main_rva, "%s: main not found from _start", file);
        CHECKF(func_flags_at(&e, image_rva(img, nm_find(&nm, "fx_dyn_fail"))) & FN_NORETURN, "%s: fx_dyn_fail should be noreturn", file);
        CHECKF(func_flags_at(&e, image_rva(img, nm_find(&nm, "fx_ctor"))), "%s: .init_array constructor not found", file);
        CHECKF(func_flags_at(&e, image_rva(img, nm_find(&nm, "fx_resolve_twice"))), "%s: ifunc resolver not found", file);
        const Rva counter_slot = find_import(img, "fx_lib_counter") ? find_import(img, "fx_lib_counter")->iat : RVA_NONE;
        CHECKF(xref_from_func(&e, counter_slot, main_rva), "%s: GOT slot of fx_lib_counter not read by main", file);
        nm_free(&nm);
    }
    (void)stripped;
    ex_close(&e);
}

TEST(test_elf_dynamic, "elf dynamic linking") {
    check_dyn("elf_dyn_x64.elf", true, false);
    check_dyn("elf_dyn_x86.elf", false, false);
    check_dyn("elf_dyn_x64_strip.elf", true, true);
    check_dyn("elf_dyn_x86_strip.elf", false, true);
    check_dyn("elf_dyn_x64_nosec.elf", true, true);
    check_dyn("elf_dyn_x86_nosec.elf", false, true);

    Ex e;
    if (ex_open(&e, "elf_dyn_x64_ibt.elf")) {                // endbr64 + bnd jmp stubs in .plt.sec
        const Rva r = rva_of_name(&e, "fx_lib_mul@plt");
        const Segment* s = r == RVA_NONE ? nullptr : image_segment_at(&e.p.img, r);
        CHECKF(s && !strcmp(s->name, ".plt.sec"), "ibt: fx_lib_mul@plt not in .plt.sec");
        CHECK(e.p.img.elf && e.p.img.elf->plt_count >= 4);
        ex_close(&e);
    }
    for (const char* file : (const char* const[]){ "libfx_x64.so", "libfx_x86.so" }) {
        if (!ex_open(&e, file)) continue;
        const Image* img = &e.p.img;
        CHECKF(img->is_dll && img->entry == RVA_NONE, "%s: should be a shared object without entry", file);
        CHECK(img->elf && img->elf->soname && !strcmp(img->elf->soname, "libfx.so"));
        bool add = false, old = false;
        for (u32 i = 0; i < img->export_count; ++i) {
            add |= img->exports[i].name && !strcmp(img->exports[i].name, "fx_lib_add");
            old |= img->exports[i].name && !strcmp(img->exports[i].name, "fx_lib_old");
        }
        CHECKF(add && old && img->export_count == 6, "%s: %u exports", file, img->export_count);
        CHECK(find_import(img, "fx_host_log") != nullptr);
        CHECKF(func_flags_at(&e, rva_of_name(&e, "exit")) & FN_NORETURN, "%s: exit should be noreturn", file);
        ex_close(&e);
    }
}

TEST(test_elf_objects, "elf objects / archives") {
    for (const char* file : (const char* const[]){ "elf_basic_x64_eh.o", "elf_basic_x86_eh.o" }) {
        Ex e;
        if (!ex_open(&e, file)) continue;
        const Image* img = &e.p.img;
        CHECK(img->format == FMT_ELF_REL && img->entry == RVA_NONE && img->reloc_count > 0);
        const Rva main_rva = rva_of_name(&e, "main");
        CHECKF(xref_from_func(&e, rva_of_name(&e, "fx_recursive"), main_rva), "%s: main -> fx_recursive call", file);
        CHECKF(xref_from_func(&e, rva_of_name(&e, "fx_message"), rva_of_name(&e, "fx_strings")), "%s: fx_message reference", file);
        CHECKF(func_flags_at(&e, rva_of_name(&e, "fx_op_neg")), "%s: fx_op_neg (pointer table) not found", file);
        CHECKF(func_flags_at(&e, rva_of_name(&e, "fx_die")) & FN_NORETURN, "%s: fx_die should be noreturn", file);
        ex_close(&e);
    }

    // Archives: GNU (long names) and BSD, default member, by name, by index, missing member.
    for (const char* file : (const char* const[]){ "libfx_x64.a", "libfx_x86_bsd.a" }) {
        char path[1024];
        HANDLE h = CreateFileA(fixture_path(file, path, sizeof(path)), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
        CHECKF(h != INVALID_HANDLE_VALUE, "%s: can't open", file);
        if (h == INVALID_HANDLE_VALUE) continue;
        u8 buf[65536];
        DWORD got = 0;
        ReadFile(h, buf, sizeof(buf), &got, nullptr);
        CloseHandle(h);
        Arena arena;
        arena_init(&arena, 64 * MiB);
        Archive ar;
        char err[128];
        CHECK(archive_list(buf, got, &arena, &ar, err, sizeof(err)));
        u32 objects = 0;
        for (u32 i = 0; i < ar.count; ++i) objects += ar.members[i].kind == ARM_ELF;
        CHECKF(objects == 2 && ar.symbol_count > 0, "%s: %u objects, %u symbols", file, objects, ar.symbol_count);
        CHECK(archive_find(&ar, "elf_lib_x64.o") != 0xFFFFFFFFu || archive_find(&ar, "elf_lib_x86.o") != 0xFFFFFFFFu);
        CHECK(archive_find(&ar, "nonexistent.o") == 0xFFFFFFFFu);
        arena_free(&arena);
    }
    Ex e;
    if (ex_open(&e, "libfx_x64.a")) {
        CHECK(e.p.img.member && !strcmp(e.p.img.member, "elf_basic_x64_eh.o"));
        CHECK(rva_of_name(&e, "fx_switch_dense") != RVA_NONE);
        ex_close(&e);
    }
    if (ex_open(&e, "libfx_x86_bsd.a", "elf_lib_x86.o")) {
        CHECK(func_flags_at(&e, rva_of_name(&e, "fx_lib_mul")) != 0);
        CHECK(find_import(&e.p.img, "fx_host_log") != nullptr);
        ex_close(&e);
    }
    Program p;
    char err[256], path[1024];
    wchar_t wpath[1024];
    wide_from_utf8(wpath, 1024, fixture_path("libfx_x64.a", path, sizeof(path)));
    LoadOptions o = {};
    o.member = "missing.o";
    CHECK(!program_open(&p, wpath, err, sizeof(err), &o) && strstr(err, "missing.o"));
}

TEST(test_coff_objects, "coff objects / libs") {
    for (const char* file : (const char* const[]){ "coff_basic_x64.obj", "coff_bigobj_x64.obj", "coff_basic_x86.obj", "coff_bigobj_x86.obj" }) {
        Ex e;
        if (!ex_open(&e, file)) continue;
        const bool x64 = strstr(file, "x64") != nullptr;
        const Image* img = &e.p.img;
        CHECK(img->format == FMT_COFF_OBJ && img->abi == (x64 ? ABI_WIN64 : ABI_WIN32));
        if (x64) CHECKF(img->rtfunc_count >= 10, "%s: %u .pdata entries", file, img->rtfunc_count);
        const char* pre = x64 ? "" : "_";
        char a[64], b[64];
        snprintf(a, sizeof(a), "%smain", pre);
        snprintf(b, sizeof(b), "%sfx_recursive", pre);
        CHECKF(xref_from_func(&e, rva_of_name(&e, b), rva_of_name(&e, a)), "%s: main -> fx_recursive", file);
        snprintf(a, sizeof(a), "%sfx_die", pre);
        CHECKF(func_flags_at(&e, rva_of_name(&e, a)) & FN_NORETURN, "%s: fx_die should be noreturn", file);
        ex_close(&e);
    }
    Ex e;
    if (ex_open(&e, "coff_extra_x86.obj")) {
        const Import* im = find_import(&e.p.img, "fx_imported_value");      // from __imp__fx_imported_value
        CHECK(im != nullptr);
        CHECK(find_import(&e.p.img, "_fx_external_helper") != nullptr);
        if (im) CHECKF(xref_from_func(&e, im->iat, rva_of_name(&e, "_fx_extra_entry")), "extra: __imp_ slot not used by fx_extra_entry");
        ex_close(&e);
    }
    if (ex_open(&e, "fxcoff_x64.lib", "coff_basic_x64.obj")) {
        CHECK(e.p.img.member && strstr(e.p.img.member, "coff_basic_x64.obj"));
        CHECK(rva_of_name(&e, "fx_switch_sparse") != RVA_NONE);
        ex_close(&e);
    }
    for (const char* file : (const char* const[]){ "fximp_x64.lib", "fximp_x86.lib" }) {
        if (!ex_open(&e, file)) continue;
        const Image* img = &e.p.img;
        CHECKF(img->import_count == 4, "%s: %u imports", file, img->import_count);
        const Import* first = find_import(img, "fx_import_first");
        CHECK(first && !strcmp(first->dll, "fxdll.dll"));
        bool by_ord = false;
        for (u32 i = 0; i < img->import_count; ++i) by_ord |= img->imports[i].by_ordinal && img->imports[i].ordinal == 7;
        CHECK(by_ord && find_import(img, "fx_import_data"));
        ex_close(&e);
    }
}

// ---- fuzzing ------------------------------------------------------------------------------------------------------

static const char* const ELF_FUZZ_FILES[] = {
    "elf_basic_x64.elf", "elf_basic_x86_pie.elf", "elf_dyn_x86.elf", "elf_dyn_x64_nosec.elf", "libfx_x64.so",
    "elf_basic_x64_eh.o", "elf_basic_x86_eh.o", "coff_basic_x64.obj", "coff_bigobj_x86.obj", "fxcoff_x86.lib",
    "fximp_x64.lib", "libfx_x64_bsd.a",
};

static u64 rnd(u64* s) {
    *s ^= *s >> 12;
    *s ^= *s << 25;
    *s ^= *s >> 27;
    return *s * 0x2545F4914F6CDD1Dull;
}

static u64 mutate_elf(u8* d, u64 size, u64* rng) {
    const u32 mode = (u32)(rnd(rng) % 5);
    const u64 head = size < 4096 ? size : 4096;
    if (mode == 0) {
        const u32 n = 1 + (u32)(rnd(rng) % 16);
        for (u32 i = 0; i < n; ++i) d[rnd(rng) % size] = (u8)rnd(rng);
    } else if (mode == 1 && head >= 8) {
        const u32 n = 1 + (u32)(rnd(rng) % 4);
        for (u32 i = 0; i < n; ++i) {
            const u64 v = rnd(rng);
            memcpy(d + rnd(rng) % (head - 7), &v, 8);
        }
    } else if (mode == 2 && head >= 4) {
        static const u32 vals[] = { 0, 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 0xFFFF, 0x1000, 0x10000000, 0xFFFFFFF0 };
        const u32 v = vals[rnd(rng) % ARRAY_COUNT(vals)];
        memcpy(d + rnd(rng) % (head - 3), &v, 4);
    } else if (mode == 3) {
        const u32 n = 1 + (u32)(rnd(rng) % 64);
        for (u32 i = 0; i < n; ++i) d[rnd(rng) % size] ^= (u8)(1u << (rnd(rng) & 7));
    } else {
        return 1 + rnd(rng) % size;
    }
    return size;
}

static bool fuzz_one(const u8* d, u64 size) {
    __try {
        Program p;
        char err[256];
        if (program_open_buffer(&p, d, size, "fuzz", err, sizeof(err))) {
            Analysis a;
            if (analysis_run(&p, &a, nullptr)) {
                char buf[256];
                for (u32 i = 0; i < a.insn_count; i += 61) an_format_insn(&a, a.insns[i].rva, buf, sizeof(buf));
                for (u32 i = 0; i < a.func_count; i += 7) an_func_name(&a, i, buf, sizeof(buf));
                analysis_free(&a);
            }
            if (p.img.elf) {
                Arena arena;
                if (arena_init(&arena, 64 * MiB)) {
                    u64 n;
                    for (u32 i = 0; i < p.img.elf->section_count; ++i) elf_section_data(&p.img, &p.img.elf->sections[i], &arena, &n);
                    arena_free(&arena);
                }
            }
            program_close(&p);
        }
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

static u32 fuzz_formats(u32 iterations, u64 seed) {
    u32 crashes = 0;
    for (u32 fi = 0; fi < ARRAY_COUNT(ELF_FUZZ_FILES); ++fi) {
        char path[1024];
        FILE* f = fopen(fixture_path(ELF_FUZZ_FILES[fi], path, sizeof(path)), "rb");
        if (!f) { CHECKF(false, "fuzz: can't read %s", ELF_FUZZ_FILES[fi]); continue; }
        _fseeki64(f, 0, SEEK_END);
        const u64 size = (u64)_ftelli64(f);
        _fseeki64(f, 0, SEEK_SET);
        u8* orig = (u8*)malloc(size ? size : 1);
        u8* buf = (u8*)malloc(size ? size : 1);
        const bool ok = orig && buf && fread(orig, 1, size, f) == size;
        fclose(f);
        u64 rng = seed * 0x9E3779B97F4A7C15ull + fi + 1;
        for (u32 it = 0; ok && it < iterations; ++it) {
            memcpy(buf, orig, size);
            const u64 rng_before = rng;
            const u64 len = mutate_elf(buf, size, &rng);
            const u64 t0 = GetTickCount64();
            const bool fine = fuzz_one(buf, len);
            if (GetTickCount64() - t0 > 1000) {           // saved like crashes: slow inputs are bugs too
                char out[1100];
                snprintf(out, sizeof(out), "%s/fuzz_slow_%s_%u.bin", PG_FIXTURE_DIR, ELF_FUZZ_FILES[fi], it);
                if (FILE* o = fopen(out, "wb")) { fwrite(buf, 1, len, o); fclose(o); }
                printf("  slow: %s iteration %u (rng %llu) %llu ms, saved %s\n", ELF_FUZZ_FILES[fi], it,
                       (unsigned long long)rng_before, (unsigned long long)(GetTickCount64() - t0), out);
            }
            if (fine) continue;
            ++crashes;
            char out[1100];
            snprintf(out, sizeof(out), "%s/fuzz_crash_%s_%u.bin", PG_FIXTURE_DIR, ELF_FUZZ_FILES[fi], it);
            if (FILE* o = fopen(out, "wb")) { fwrite(buf, 1, len, o); fclose(o); }
            printf("  CRASH %s iteration %u (rng %llu), saved %s\n", ELF_FUZZ_FILES[fi], it, (unsigned long long)rng_before, out);
        }
        free(orig);
        free(buf);
    }
    return crashes;
}

// Quick pass on every run; PG_FUZZ_ELF=<iterations per file> [PG_FUZZ_SEED] for a long one.
TEST(test_elf_fuzz, "elf / coff / ar fuzz") {
    u32 n = 150;
    u64 seed = 20261201;
    char env[32];
    if (GetEnvironmentVariableA("PG_FUZZ_ELF", env, sizeof(env))) n = (u32)strtoul(env, nullptr, 10);
    if (GetEnvironmentVariableA("PG_FUZZ_SEED", env, sizeof(env))) seed = strtoull(env, nullptr, 10);
    const f64 t0 = (f64)GetTickCount64();
    const u32 crashes = fuzz_formats(n, seed);
    printf("  %u iterations x %u files, %u crashes, %.0f ms\n", n, (u32)ARRAY_COUNT(ELF_FUZZ_FILES), crashes,
           (f64)GetTickCount64() - t0);
    CHECKF(crashes == 0, "%u fuzz crashes", crashes);
}

TEST(test_elf_detect, "elf / coff / ar detection") {
    u8 buf[64] = {};
    memcpy(buf, "!<arch>\n", 8);
    CHECK(archive_detect(buf, sizeof(buf)));
    memcpy(buf, "!<thin>\n", 8);
    CHECK(archive_detect(buf, sizeof(buf)));
    Arena arena;
    arena_init(&arena, 16 * MiB);
    Archive ar;
    char err[128];
    // Thin archive with one member: listed, not loadable.
    const char thin[] = "!<thin>\nfoo.o/          0           0     0     644     100       `\n";
    CHECK(archive_list((const u8*)thin, sizeof(thin) - 1, &arena, &ar, err, sizeof(err)) && ar.count == 1 && ar.thin);
    CHECK(ar.count == 1 && !strcmp(ar.members[0].name, "foo.o"));
    // Truncated member header.
    const char bad[] = "!<arch>\nfoo.o/          0           0     0     644     1";
    CHECK(archive_list((const u8*)bad, sizeof(bad) - 1, &arena, &ar, err, sizeof(err)) && ar.count == 0);
    arena_free(&arena);
    // Short import object on its own.
    u8 imp[64] = {};
    const u16 hdr[] = { 0, 0xFFFF, 0, 0x8664 };
    memcpy(imp, hdr, sizeof(hdr));
    const char body[] = "Foo\0bar.dll";
    const u32 len = sizeof(body);
    memcpy(imp + 12, &len, 4);
    const u16 type = 1 << 2;                         // code, IMPORT_OBJECT_NAME
    memcpy(imp + 18, &type, 2);
    memcpy(imp + 20, body, sizeof(body));
    ArMember m = {};
    CHECK(coff_parse_import(imp, 20 + sizeof(body), &m) && !strcmp(m.imp_name, "Foo") && !strcmp(m.imp_dll, "bar.dll"));
    Program p;
    CHECK(program_open_buffer(&p, imp, 20 + sizeof(body), "imp", err, sizeof(err)));
    if (p.img.mem) {
        CHECK(p.img.import_count == 1 && !strcmp(p.img.imports[0].name, "Foo"));
        program_close(&p);
    }
}
