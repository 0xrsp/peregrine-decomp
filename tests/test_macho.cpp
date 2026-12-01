// Mach-O loader + ObjC checks on the fixtures built by tests/fixtures/macho.cmake: headers, layout, symbols,
// imports / exports, dyld info vs chained fixups, objects (x86-64 + i386 relocations), fat slices, ObjC metadata
// and objc_msgSend selectors, function-start accuracy of stripped builds vs llvm-nm, and mutation fuzzing.
#include "test.h"
#include "analysis/objc.h"
#include "core/file.h"
#include "fmt/macho.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static u8* read_all(const char* file, u64* size) {
    char path[1024];
    fixture_path(file, path, sizeof(path));
    FILE* f = fopen(path, "rb");
    if (!f) return nullptr;
    _fseeki64(f, 0, SEEK_END);
    *size = (u64)_ftelli64(f);
    _fseeki64(f, 0, SEEK_SET);
    u8* d = (u8*)malloc(*size ? *size : 1);
    if (d && fread(d, 1, *size, f) != *size) { free(d); d = nullptr; }
    fclose(f);
    return d;
}

namespace {
struct Mo {
    u8* data; u64 size;
    Program p;
    Analysis a;
    bool loaded, analysed;
};
}  // namespace

static bool mo_open(Mo* m, const char* file, const char* member = nullptr, bool analyse = true) {
    *m = {};
    m->data = read_all(file, &m->size);
    CHECKF(m->data != nullptr, "can't read fixture %s", file);
    if (!m->data) return false;
    LoadOptions o = {};
    o.member = member;
    char err[256] = "";
    m->loaded = program_open_buffer(&m->p, m->data, m->size, file, err, sizeof(err), &o);
    CHECKF(m->loaded, "%s: %s", file, err);
    if (m->loaded && analyse) m->analysed = analysis_run(&m->p, &m->a, nullptr);
    return m->loaded;
}

static void mo_close(Mo* m) {
    if (m->analysed) analysis_free(&m->a);
    if (m->loaded) program_close(&m->p);
    free(m->data);
    *m = {};
}

// llvm-nm output: "<hex> <type> <name>" (undefined symbols have no address).
struct NmSym { u64 va; char type; char name[128]; };
static u32 nm_load(const char* file, NmSym* out, u32 cap) {
    char path[1024], line[512];
    fixture_path(file, path, sizeof(path));
    FILE* f = fopen(path, "r");
    CHECKF(f != nullptr, "can't read %s", path);
    if (!f) return 0;
    u32 n = 0;
    while (fgets(line, sizeof(line), f) && n < cap) {
        NmSym s = {};
        if (sscanf(line, "%llx %c %127s", &s.va, &s.type, s.name) == 3) out[n++] = s;
    }
    fclose(f);
    return n;
}

static const NmSym* nm_find(const NmSym* syms, u32 n, const char* name) {
    for (u32 i = 0; i < n; ++i)
        if (!strcmp(syms[i].name, name)) return &syms[i];
    return nullptr;
}

static Rva nm_rva(Mo* m, const NmSym* syms, u32 n, const char* name) {
    const NmSym* s = nm_find(syms, n, name);
    CHECKF(s != nullptr, "%s not in nm output", name);
    return s ? image_rva(&m->p.img, s->va) : RVA_NONE;
}

static const Import* find_import(const Image* img, const char* name) {
    for (u32 i = 0; i < img->import_count; ++i)
        if (img->imports[i].name && !strcmp(img->imports[i].name, name)) return &img->imports[i];
    return nullptr;
}

static bool has_export(const Image* img, const char* name) {
    for (u32 i = 0; i < img->export_count; ++i)
        if (img->exports[i].name && !strcmp(img->exports[i].name, name)) return true;
    return false;
}

static bool xref_between(const Analysis* a, Rva from_func, Rva to) {
    u32 first;
    const u32 n = an_xrefs_to(a, to, &first);
    for (u32 i = 0; i < n; ++i) {
        const u32 f = an_func_containing(a, a->xrefs[first + i].from);
        if (f != NONE && a->funcs[f].start == from_func) return true;
    }
    return false;
}

static const char* func_name(const Analysis* a, Rva rva, char* buf, u32 cap) {
    const u32 f = an_func_at(a, rva);
    return f == NONE ? "" : an_func_name(a, f, buf, cap);
}

TEST(test_macho_exec, "macho executable") {
    Mo m;
    if (!mo_open(&m, "macho_basic_x64_o2.macho")) return;
    NmSym nm[256];
    const u32 nn = nm_load("macho_basic_x64_o2.nm.txt", nm, 256);
    const Image* img = &m.p.img;
    const MachoInfo* mi = img->macho;
    CHECK(img->format == FMT_MACHO && img->arch == ARCH_X64 && img->abi == ABI_DARWIN64 && !img->is_dll);
    CHECK(mi && mi->is64 && mi->has_uuid && mi->dylinker && !strcmp(mi->dylinker, "/usr/lib/dyld"));
    CHECK(img->base == 0x100000000ull);
    CHECK(img->entry == nm_rva(&m, nm, nn, "_start"));
    CHECKF(img->warnings[0] == 0, "warnings: %s", img->warnings);
    const Segment* text = image_segment_at(img, nm_rva(&m, nm, nn, "_fx_loop"));
    CHECK(text && !strcmp(text->name, "__text") && (text->flags & SEG_EXEC));
    // Imports from the bind / lazy bind opcodes; stubs named after them.
    const char* imps[] = { "puts", "exit", "abort", "malloc", "strcmp" };
    for (const char* n : imps) {
        const Import* im = find_import(img, n);
        CHECKF(im && !strcmp(im->dll, "flat-namespace"), "import %s", n);
    }
    u32 stubs = 0;
    for (u32 i = 0; i < img->sym_count; ++i) {
        const Segment* s = image_segment_at(img, img->syms[i].rva);
        stubs += s && !strcmp(s->name, "__stubs") && img->syms[i].kind == ISYM_FUNC;
    }
    CHECKF(stubs == 5, "%u stubs named", stubs);
    // Exports trie, LC_FUNCTION_STARTS (one per __text function), unwind info, data in code, rebases.
    CHECK(has_export(img, "fx_exported_unused") && has_export(img, "g_counter") && !has_export(img, "fx_op_add"));
    u32 text_funcs = 0;
    for (u32 i = 0; i < nn; ++i) text_funcs += (nm[i].type == 'T' || nm[i].type == 't') && image_is_exec(img, image_rva(img, nm[i].va));
    CHECKF(img->func_start_count >= text_funcs, "%u function starts, nm has %u", img->func_start_count, text_funcs);
    CHECK(mi->unwind_count > 0 && img->data_range_count == 2 && mi->eh_frame != RVA_NONE);
    const Rva g_ops = nm_rva(&m, nm, nn, "_g_ops");
    u64 ptr = 0;
    CHECK(image_read_ptr(img, g_ops + 8, &ptr) && image_rva(img, ptr) == nm_rva(&m, nm, nn, "_fx_op_sub"));
    // Raw names keep the leading underscore.
    bool raw_ok = false;
    for (u32 i = 0; i < img->sym_count; ++i)
        if (!strcmp(img->syms[i].name, "fx_loop")) raw_ok = !strcmp(mi->raw_names[i], "_fx_loop");
    CHECK(raw_ok);
    if (m.analysed) {
        char buf[128];
        const Rva fatal = nm_rva(&m, nm, nn, "_fx_fatal");
        CHECK(an_func_at(&m.a, fatal) != NONE && (m.a.funcs[an_func_at(&m.a, fatal)].flags & FN_NORETURN));
        CHECK(!strcmp(func_name(&m.a, nm_rva(&m, nm, nn, "_fx_loop"), buf, sizeof(buf)), "fx_loop"));
        CHECK(xref_between(&m.a, nm_rva(&m, nm, nn, "_fx_check"), fatal));
    }
    mo_close(&m);
}

// The same object linked with dyld info and with chained fixups loads to the same pointers and imports.
TEST(test_macho_chained, "macho chained fixups") {
    Mo a, b;
    if (!mo_open(&a, "macho_basic_x64_o2.macho", nullptr, false)) return;
    if (!mo_open(&b, "macho_basic_x64_cf.macho", nullptr, false)) { mo_close(&a); return; }
    NmSym na[256], nb[256];
    const u32 nna = nm_load("macho_basic_x64_o2.nm.txt", na, 256), nnb = nm_load("macho_basic_x64_cf.nm.txt", nb, 256);
    const Image* ib = &b.p.img;
    CHECK(ib->macho->chained_fixups && ib->macho->chained_format == 2);      // DYLD_CHAINED_PTR_64
    CHECKF(ib->warnings[0] == 0, "warnings: %s", ib->warnings);
    const char* ptrs[][2] = { { "_g_ops", "_fx_op_add" }, { "_g_names", nullptr } };
    for (auto& pr : ptrs) {
        const Rva slot = nm_rva(&b, nb, nnb, pr[0]);
        u64 v = 0;
        CHECK(image_read_ptr(ib, slot, &v) && image_rva(ib, v) != RVA_NONE);
        if (pr[1]) CHECK(image_rva(ib, v) == nm_rva(&b, nb, nnb, pr[1]));
    }
    const char* imps[] = { "puts", "exit", "abort", "malloc", "strcmp" };
    for (const char* n : imps) CHECKF(find_import(ib, n) != nullptr, "chained import %s", n);
    CHECKF(ib->reloc_count + 1 >= a.p.img.reloc_count - 5, "rebases: %u vs %u", ib->reloc_count, a.p.img.reloc_count);
    (void)nna; (void)na;
    mo_close(&a);
    mo_close(&b);
}

struct Accuracy { u32 truth, found, extra; };

// Function starts in __text: nm T/t symbols of the unstripped build vs the analysis of the stripped one.
static Accuracy accuracy(const char* file, const char* nm_file, bool verbose) {
    Accuracy r = {};
    Mo m;
    if (!mo_open(&m, file) || !m.analysed) { mo_close(&m); return r; }
    NmSym nm[512];
    const u32 nn = nm_load(nm_file, nm, 512);
    const Image* img = &m.p.img;
    Rva truth[512];
    for (u32 i = 0; i < nn; ++i) {
        const Rva rva = image_rva(img, nm[i].va);
        const Segment* s = image_segment_at(img, rva);
        if ((nm[i].type != 'T' && nm[i].type != 't') || !s || strcmp(s->name, "__text")) continue;
        truth[r.truth++] = rva;
        if (an_func_at(&m.a, rva) != NONE) ++r.found;
        else if (verbose) printf("    %s: missed %s\n", file, nm[i].name);
    }
    for (u32 f = 0; f < m.a.func_count; ++f) {
        const Rva s = m.a.funcs[f].start;
        const Segment* seg = image_segment_at(img, s);
        if (!seg || strcmp(seg->name, "__text")) continue;
        bool known = false;
        for (u32 i = 0; i < r.truth && !known; ++i) known = truth[i] == s;
        if (!known) {
            ++r.extra;
            if (verbose) printf("    %s: extra %llX\n", file, (unsigned long long)program_va(&m.p, s));
        }
    }
    mo_close(&m);
    return r;
}

TEST(test_macho_accuracy, "macho accuracy") {
    struct Row { const char* file; const char* nm; f32 min_recall, min_precision; };
    static const Row rows[] = {
        { "macho_basic_x64_o2.stripped", "macho_basic_x64_o2.nm.txt", 1.0f, 1.0f },
        { "macho_basic_x64_o0.stripped", "macho_basic_x64_o0.nm.txt", 1.0f, 1.0f },
        { "macho_basic_x64_cf.stripped", "macho_basic_x64_cf.nm.txt", 1.0f, 1.0f },
        { "macho_basic_x64_nofs.stripped", "macho_basic_x64_nofs.nm.txt", 1.0f, 1.0f },
        { "macho_basic_x64_bare.stripped", "macho_basic_x64_bare.nm.txt", 0.83f, 1.0f },
        { "macho_dylib_x64.stripped", "macho_dylib_x64.nm.txt", 1.0f, 1.0f },
        { "macho_objc_x64.stripped", "macho_objc_x64.nm.txt", 1.0f, 1.0f },
        { "macho_objc_x64_cf.stripped", "macho_objc_x64_cf.nm.txt", 1.0f, 1.0f },
        { "macho_basic_x64_o2.o", "macho_basic_x64_o2.o.nm.txt", 1.0f, 1.0f },
        { "macho_basic_i386_o2.o", "macho_basic_i386_o2.o.nm.txt", 1.0f, 1.0f },
    };
    for (const Row& row : rows) {
        const Accuracy r = accuracy(row.file, row.nm, g_verbose);
        const f32 recall = r.truth ? (f32)r.found / r.truth : 0.0f;
        const f32 precision = r.found + r.extra ? (f32)r.found / (r.found + r.extra) : 0.0f;
        printf("  %-32s nm %3u  recall %5.1f %%  precision %5.1f %%\n", row.file, r.truth, recall * 100, precision * 100);
        CHECKF(recall >= row.min_recall, "%s: recall %.3f < %.3f", row.file, recall, row.min_recall);
        CHECKF(precision >= row.min_precision, "%s: precision %.3f < %.3f", row.file, precision, row.min_precision);
    }
}

TEST(test_macho_dylib, "macho dylib") {
    Mo m;
    if (!mo_open(&m, "macho_dylib_x64.dylib")) return;
    NmSym nm[64];
    const u32 nn = nm_load("macho_dylib_x64.nm.txt", nm, 64);
    const Image* img = &m.p.img;
    CHECK(img->is_dll && img->entry == RVA_NONE && img->base == 0);
    CHECK(img->macho->id_dylib && !strcmp(img->macho->id_dylib, "/usr/local/lib/libfx.dylib"));
    CHECK(has_export(img, "fx_lib_add") && has_export(img, "fx_lib_counter") && !has_export(img, "fx_lib_helper"));
    CHECK(find_import(img, "puts") && find_import(img, "memset"));
    // The constructor (S_MOD_INIT_FUNC_POINTERS) is a function start even when stripped.
    bool init = false;
    const Rva add = nm_rva(&m, nm, nn, "_fx_lib_add");
    for (u32 i = 0; i < img->func_start_count; ++i) init |= img->func_starts[i] == add;
    CHECK(init);
    mo_close(&m);
}

TEST(test_macho_object, "macho objects") {
    struct Obj { const char* file; const char* nm; Arch arch; };
    static const Obj objs[] = { { "macho_basic_x64_o2.o", "macho_basic_x64_o2.o.nm.txt", ARCH_X64 },
                                { "macho_basic_x64_o0.o", "macho_basic_x64_o0.o.nm.txt", ARCH_X64 },
                                { "macho_basic_i386_o2.o", "macho_basic_i386_o2.o.nm.txt", ARCH_X86 } };
    for (const Obj& o : objs) {
        Mo m;
        if (!mo_open(&m, o.file)) continue;
        NmSym nm[256];
        const u32 nn = nm_load(o.nm, nm, 256);
        const Image* img = &m.p.img;
        CHECK(img->format == FMT_MACHO_OBJ && img->arch == o.arch && img->entry == RVA_NONE);
        CHECKF(img->warnings[0] == 0, "%s warnings: %s", o.file, img->warnings);
        const Import* puts_imp = find_import(img, "puts");
        const Import* exit_imp = find_import(img, "exit");
        CHECKF(puts_imp && exit_imp, "%s: undefined symbols as imports", o.file);
        if (!m.analysed || !puts_imp || !exit_imp) { mo_close(&m); continue; }
        // Relocated calls: to a defined function, to an undefined one (its slot), noreturn through the slot.
        const Rva start = nm_rva(&m, nm, nn, "_start"), check = nm_rva(&m, nm, nn, "_fx_check");
        const Rva fatal = nm_rva(&m, nm, nn, "_fx_fatal");
        CHECKF(xref_between(&m.a, start, check), "%s: start -> fx_check", o.file);
        CHECKF(xref_between(&m.a, fatal, puts_imp->iat), "%s: fx_fatal -> puts", o.file);
        const u32 ff = an_func_at(&m.a, fatal);
        CHECKF(ff != NONE && (m.a.funcs[ff].flags & FN_NORETURN), "%s: fx_fatal noreturn", o.file);
        // Data relocations: the function-pointer table points at the right functions.
        const Rva g_ops = nm_rva(&m, nm, nn, "_g_ops");
        const u32 ps = o.arch == ARCH_X64 ? 8 : 4;
        u64 v = 0;
        CHECKF(image_read_ptr(img, g_ops + 2 * ps, &v) && image_rva(img, v) == nm_rva(&m, nm, nn, "_fx_op_mul"),
               "%s: g_ops[2]", o.file);
        // String reference from code (x86-64: rip-relative; i386: PIC base + difference).
        if (o.arch == ARCH_X64) {
            bool str = false;
            for (u32 i = 0; i < m.a.string_count && !str; ++i) {
                char buf[128];
                an_string_text(&m.a, i, buf, sizeof(buf));
                if (!strcmp(buf, "found beta")) str = xref_between(&m.a, nm_rva(&m, nm, nn, "_fx_strings"), m.a.strings[i].rva);
            }
            CHECKF(str, "%s: fx_strings -> \"found beta\"", o.file);
        }
        mo_close(&m);
    }
}

TEST(test_macho_fat, "macho fat") {
    u64 size = 0;
    u8* d = read_all("macho_fat.macho", &size);
    CHECK(d != nullptr);
    if (!d) return;
    MachoSlice sl[4];
    CHECK(macho_list_slices(d, size, sl, 4) == 2 && !strcmp(sl[0].name, "x86_64") && !strcmp(sl[1].name, "i386"));
    free(d);
    Mo m;
    if (mo_open(&m, "macho_fat.macho", nullptr, false)) CHECK(m.p.img.arch == ARCH_X64 && m.p.img.format == FMT_MACHO);
    mo_close(&m);
    if (mo_open(&m, "macho_fat.macho", "i386", false)) {
        CHECK(m.p.img.arch == ARCH_X86 && m.p.img.format == FMT_MACHO_OBJ && m.p.img.macho->filetype == 1);
        CHECK(m.p.img.macho->slice_offset > 0 && m.p.img.segs[0].file_off >= m.p.img.macho->slice_offset);
    }
    mo_close(&m);
    u8* d2 = read_all("macho_fat.macho", &size);
    Program p;
    char err[256];
    LoadOptions o = {};
    o.member = "arm64";
    CHECK(d2 && !program_open_buffer(&p, d2, size, "fat", err, sizeof(err), &o) && strstr(err, "x86_64, i386"));
    free(d2);
}

static const ObjcClass* find_class(const MachoInfo* mi, const char* name) {
    for (u32 i = 0; i < mi->objc_class_count; ++i)
        if (!strcmp(mi->objc_classes[i].name, name)) return &mi->objc_classes[i];
    return nullptr;
}

static void check_objc(const char* file) {
    Mo m;
    if (!mo_open(&m, file)) return;
    const MachoInfo* mi = m.p.img.macho;
    CHECKF(m.p.img.warnings[0] == 0, "%s warnings: %s", file, m.p.img.warnings);
    const ObjcClass* base = find_class(mi, "Base");
    const ObjcClass* counter = find_class(mi, "Counter");
    CHECKF(base && counter && find_class(mi, "Counter(Extra)") && find_class(mi, "Counter(Logging)"), "%s: classes", file);
    // clang's fragile-ABI output lists the synthesized step / setStep: twice in Counter's method list.
    const bool objc1 = m.p.img.arch == ARCH_X86;
    CHECKF(mi->objc_class_count == 4 && mi->objc_method_count == (objc1 ? 11u : 9u), "%s: %u classes, %u methods", file,
           mi->objc_class_count, mi->objc_method_count);
    if (base && counter) {
        CHECK(base->method_count == 3 && base->ivar_count == 1 && !base->super_name);
        CHECK(counter->super_name && !strcmp(counter->super_name, "Base"));
        CHECK(counter->method_count == (objc1 ? 5u : 3u) && counter->ivar_count == 1);
        CHECK(counter->prop_count == (m.p.img.arch == ARCH_X64 ? 1u : 0u));      // objc1 properties: not read
    }
    // Method implementations are named functions even in stripped builds.
    const char* methods[] = { "+[Base alloc]", "-[Base init]", "-[Counter bump:]", "-[Counter setStep:]",
                              "-[Counter(Extra) twice]", "-[Counter(Logging) log:]", "+[Counter(Logging) version]" };
    if (m.analysed) {
        for (const char* n : methods) {
            bool found = false;
            char buf[128];
            for (u32 f = 0; f < m.a.func_count && !found; ++f) found = !strcmp(an_func_name(&m.a, f, buf, sizeof(buf)), n);
            CHECKF(found, "%s: function %s", file, n);
        }
        // Sends: alloc, init, bump:, log:, twice, version in start (through r14), step, count, bump: (tail) in methods.
        const char* sels[] = { "alloc", "init", "bump:", "log:", "twice", "version", "count", "step" };
        for (const char* s : sels) {
            bool found = false;
            for (u32 i = 0; i < m.a.objc_send_count && !found; ++i) found = !strcmp(m.a.objc_sends[i].sel, s);
            CHECKF(found, "%s: send of %s", file, s);
        }
        CHECKF(m.a.objc_send_count == 9, "%s: %u sends", file, m.a.objc_send_count);
        if (m.a.objc_send_count) CHECK(an_objc_send_at(&m.a, m.a.objc_sends[0].call) == &m.a.objc_sends[0]);
    }
    u32 selrefs = 0;
    for (u32 i = 0; i < mi->objc_ref_count; ++i) selrefs += mi->objc_refs[i].kind == OBJC_SELREF;
    CHECKF(selrefs >= 8 && mi->objc_msgsend_count >= 1, "%s: %u selrefs, %u msgSend", file, selrefs, mi->objc_msgsend_count);
    mo_close(&m);
}

TEST(test_macho_objc, "macho objc") {
    check_objc("macho_objc_x64.stripped");
    check_objc("macho_objc_x64_cf.stripped");
    check_objc("macho_objc_x64.o");
    check_objc("macho_objc_i386.o");                    // objc1 (fragile runtime), i386 PIC sends
}

// i386 executables: ld64.lld can't link them, so build a minimal MH_EXECUTE by hand (__PAGEZERO, __TEXT with
// __text, LC_UNIXTHREAD).
TEST(test_macho_i386_exec, "macho i386 executable") {
    static const u8 code[] = {
        0x55, 0x89, 0xE5,                   // push ebp; mov ebp, esp
        0xE8, 0x02, 0x00, 0x00, 0x00,       // call f
        0x5D, 0xC3,                         // pop ebp; ret
        0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3, // f: mov eax, 1; ret
    };
    u8 buf[0x2000] = {};
    u32 at = 28;
    auto w32 = [&](u32 v) { memcpy(buf + at, &v, 4); at += 4; };
    auto name16 = [&](const char* s) { memset(buf + at, 0, 16); memcpy(buf + at, s, strlen(s)); at += 16; };
    const u32 text_off = 0x1000, text_va = 0x1000 + text_off;
    w32(1); w32(56); name16("__PAGEZERO"); w32(0); w32(0x1000); w32(0); w32(0); w32(0); w32(0); w32(0); w32(0);
    w32(1); w32(56 + 68); name16("__TEXT"); w32(0x1000); w32(0x2000); w32(0); w32(0x2000); w32(5); w32(5); w32(1); w32(0);
    name16("__text"); name16("__TEXT"); w32(text_va); w32(sizeof(code)); w32(text_off); w32(4); w32(0); w32(0);
    w32(0x80000400); w32(0); w32(0);
    w32(5); w32(16 + 16 * 4); w32(1); w32(16);                          // LC_UNIXTHREAD, x86_THREAD_STATE32
    for (u32 i = 0; i < 16; ++i) w32(i == 10 ? text_va : 0);            // eip
    const u32 sizeofcmds = at - 28;
    const u32 hdr[7] = { 0xFEEDFACE, 7, 3, 2, 3, sizeofcmds, 1 };
    memcpy(buf, hdr, sizeof(hdr));
    memcpy(buf + text_off, code, sizeof(code));
    Program p;
    char err[256];
    if (!program_open_buffer(&p, buf, sizeof(buf), "i386", err, sizeof(err))) { CHECKF(false, "i386: %s", err); return; }
    CHECK(p.img.arch == ARCH_X86 && p.img.abi == ABI_DARWIN32 && p.img.base == 0x1000 && p.img.entry == 0x1000);
    Analysis a;
    if (analysis_run(&p, &a, nullptr)) {
        CHECK(a.func_count == 2 && an_func_at(&a, 0x100A) != NONE);
        analysis_free(&a);
    }
    program_close(&p);
}

// No real dyld shared cache can be built here: a synthetic one with one mapping and two image entries, the
// second a minimal x86-64 dylib (one segment, LC_FUNCTION_STARTS) whose file offsets are cache offsets.
static u32 build_dyld_cache(u8* buf, u32 cap) {
    memset(buf, 0, cap);
    const u64 cache_va = 0x7FF800000000ull;
    memcpy(buf, "dyld_v1  x86_64", 16);
    const u32 hdr32[] = { 0x100, 1, 0x140, 2 };                     // mappings, images (old fields)
    memcpy(buf + 0x10, hdr32, sizeof(hdr32));
    const u64 mapping[] = { cache_va, cap, 0 };
    memcpy(buf + 0x100, mapping, sizeof(mapping));
    const u64 img0[] = { cache_va + 0x1000, 0, 0 }, img1[] = { cache_va + 0x2000, 0, 0 };
    memcpy(buf + 0x140, img0, sizeof(img0)); const u32 p0 = 0x180; memcpy(buf + 0x158, &p0, 4);
    memcpy(buf + 0x160, img1, sizeof(img1)); const u32 p1 = 0x1A0; memcpy(buf + 0x178, &p1, 4);
    strcpy((char*)buf + 0x180, "/usr/lib/libfoo.dylib");
    strcpy((char*)buf + 0x1A0, "/usr/lib/libbar.dylib");
    u32 at = 0x2000 + 32;
    auto w32 = [&](u32 v) { memcpy(buf + at, &v, 4); at += 4; };
    auto w64 = [&](u64 v) { memcpy(buf + at, &v, 8); at += 8; };
    auto name16 = [&](const char* s) { memcpy(buf + at, s, strlen(s)); at += 16; };
    w32(0x19); w32(72 + 80); name16("__TEXT"); w64(cache_va + 0x2000); w64(0x1000); w64(0x2000); w64(0x1000);
    w32(5); w32(5); w32(1); w32(0);
    name16("__text"); name16("__TEXT"); w64(cache_va + 0x2100); w64(0x20); w32(0x2100); w32(4); w32(0); w32(0);
    w32(0x80000400); w32(0); w32(0); w32(0);
    w32(0x26); w32(16); w32(0x3000); w32(8);                        // LC_FUNCTION_STARTS
    const u32 hdr[8] = { 0xFEEDFACF, 0x01000007, 3, 6, 2, at - 0x2020, 0, 0 };
    memcpy(buf + 0x2000, hdr, sizeof(hdr));
    static const u8 code[] = { 0x55, 0x48, 0x89, 0xE5, 0x5D, 0xC3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x31, 0xC0, 0xC3 };
    memcpy(buf + 0x2100, code, sizeof(code));
    static const u8 starts[] = { 0x80, 0x02, 0x10, 0 };             // +0x100, +0x10
    memcpy(buf + 0x3000, starts, sizeof(starts));
    return cap;
}

TEST(test_macho_dyld_cache, "macho dyld shared cache") {
    static u8 buf[0x4000];
    const u32 size = build_dyld_cache(buf, sizeof(buf));
    DyldCacheImage imgs[4];
    CHECK(macho_list_cache_images(buf, size, imgs, 4) == 2 && !strcmp(imgs[1].path, "/usr/lib/libbar.dylib") &&
          imgs[1].file_offset == 0x2000);
    CHECK(image_detect(buf, size) == FMT_MACHO);
    Program p;
    char err[256];
    CHECK(!program_open_buffer(&p, buf, size, "cache", err, sizeof(err)) && strstr(err, "2 images"));
    LoadOptions o = {};
    o.member = "libbar.dylib";
    if (!program_open_buffer(&p, buf, size, "cache", err, sizeof(err), &o)) { CHECKF(false, "cache: %s", err); return; }
    CHECK(p.img.base == 0x7FF800002000ull && p.img.is_dll && p.img.macho->cache_image && p.img.func_start_count == 2);
    CHECKF(p.img.warnings[0] == 0, "warnings: %s", p.img.warnings);
    Analysis a;
    if (analysis_run(&p, &a, nullptr)) {
        CHECK(a.func_count == 2 && an_func_at(&a, 0x110) != NONE);
        analysis_free(&a);
    }
    program_close(&p);
}

// Synthetic split cache: main file (libA / libB headers and text), sub-cache ".01" (libB's __DATA with slide info
// v2, the shared __LINKEDIT with libA's exports trie) and ".symbols" (libB's local symbols). libB has no symbol
// tables of its own: its GOT slot (a slid pointer to libA's a_func) and stub must be named from libA's exports.
struct SplitCache { u8 main[0x4000], sub[0x3000], syms[0x800]; };

static void build_split_cache(SplitCache* sc) {
    memset(sc, 0, sizeof(*sc));
    const u64 C = 0x7FF800000000ull;
    u8 main_uuid[16], sub_uuid[16], sym_uuid[16];
    for (u32 i = 0; i < 16; ++i) { main_uuid[i] = (u8)(0x10 + i); sub_uuid[i] = (u8)(0x40 + i); sym_uuid[i] = (u8)(0x80 + i); }
    auto p32 = [](u8* b, u32 at, u32 v) { memcpy(b + at, &v, 4); };
    auto p64 = [](u8* b, u32 at, u64 v) { memcpy(b + at, &v, 8); };
    // main header
    u8* m = sc->main;
    memcpy(m, "dyld_v1  x86_64", 16);
    p32(m, 0x10, 0x200); p32(m, 0x14, 1);                       // mappings
    memcpy(m + 0x58, main_uuid, 16);
    p32(m, 0x188, 0x300); p32(m, 0x18C, 1);                     // sub-caches (v2 entries: mappingOffset > 0x1C8)
    memcpy(m + 0x190, sym_uuid, 16);                            // symbolFileUUID
    p32(m, 0x1C0, 0x240); p32(m, 0x1C4, 2);                     // images
    p64(m, 0x200, C); p64(m, 0x208, 0x4000); p64(m, 0x210, 0);
    p64(m, 0x240, C + 0x1000); p32(m, 0x258, 0x280);
    p64(m, 0x260, C + 0x2000); p32(m, 0x278, 0x2A0);
    strcpy((char*)m + 0x280, "/usr/lib/libA.dylib");
    strcpy((char*)m + 0x2A0, "/usr/lib/libB.dylib");
    memcpy(m + 0x300, sub_uuid, 16); p64(m, 0x310, 0x10000); strcpy((char*)m + 0x318, ".01");
    // Mach-O writer for the two images
    u32 at = 0;
    u8* buf = m;
    auto w32 = [&](u32 v) { memcpy(buf + at, &v, 4); at += 4; };
    auto w64 = [&](u64 v) { memcpy(buf + at, &v, 8); at += 8; };
    auto name16 = [&](const char* s) { memcpy(buf + at, s, strlen(s)); at += 16; };
    auto seg = [&](const char* n, u64 vm, u64 vs, u64 fo, u64 fs, u32 nsect) {
        w32(0x19); w32(72 + 80 * nsect); name16(n); w64(vm); w64(vs); w64(fo); w64(fs); w32(7); w32(5); w32(nsect); w32(0);
    };
    auto sect = [&](const char* n, const char* sg, u64 addr, u64 size, u32 off, u32 flags, u32 r2) {
        name16(n); name16(sg); w64(addr); w64(size); w32(off); w32(0); w32(0); w32(0); w32(flags); w32(0); w32(r2); w32(0);
    };
    // libA: __TEXT + __text (a_func), __LINKEDIT, LC_DYLD_EXPORTS_TRIE
    at = 0x1000 + 32;
    seg("__TEXT", C + 0x1000, 0x1000, 0x1000, 0x1000, 1);
    sect("__text", "__TEXT", C + 0x1200, 0x10, 0x1200, 0x80000400, 0);
    seg("__LINKEDIT", C + 0x20000, 0x1000, 0x5000, 0x1000, 0);
    w32(0x80000033u); w32(16); w32(0x5000); w32(16);
    const u32 a_hdr[8] = { 0xFEEDFACF, 0x01000007, 3, 6, 3, at - 0x1020, 0, 0 };
    memcpy(m + 0x1000, a_hdr, 32);
    static const u8 a_code[] = { 0x31, 0xC0, 0xC3 };
    memcpy(m + 0x1200, a_code, sizeof(a_code));
    // libB: __TEXT (__text, __stubs), __DATA (__got, in the sub-cache), __LINKEDIT
    at = 0x2000 + 32;
    seg("__TEXT", C + 0x2000, 0x1000, 0x2000, 0x1000, 2);
    sect("__text", "__TEXT", C + 0x2400, 0x20, 0x2400, 0x80000400, 0);
    sect("__stubs", "__TEXT", C + 0x2500, 6, 0x2500, 0x80000408, 6);
    seg("__DATA", C + 0x10000, 0x1000, 0x1000, 0x1000, 1);
    sect("__got", "__DATA", C + 0x10000, 0x10, 0x1000, 6, 0);
    seg("__LINKEDIT", C + 0x20000, 0x1000, 0x5000, 0x1000, 0);
    const u32 b_hdr[8] = { 0xFEEDFACF, 0x01000007, 3, 6, 3, at - 0x2020, 0, 0 };
    memcpy(m + 0x2000, b_hdr, 32);
    static const u8 b_code[] = { 0xE8, 0xFB, 0x00, 0x00, 0x00, 0xC3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,     // b_main: call stub
                                 0xB8, 0x07, 0x00, 0x00, 0x00, 0xC3 };                                // b_local
    memcpy(m + 0x2400, b_code, sizeof(b_code));
    static const u8 stub[] = { 0xFF, 0x25, 0xFA, 0xDA, 0x00, 0x00 };   // jmp [rip + 0xDAFA] = __got slot 0
    memcpy(m + 0x2500, stub, sizeof(stub));
    // sub-cache .01: mappings (data with slide info v2, linkedit)
    u8* s = sc->sub;
    memcpy(s, "dyld_v1  x86_64", 16);
    p32(s, 0x10, 0x200); p32(s, 0x14, 2);
    memcpy(s + 0x58, sub_uuid, 16);
    p32(s, 0x138, 0x240); p32(s, 0x13C, 2);
    p64(s, 0x200, C + 0x10000); p64(s, 0x208, 0x1000); p64(s, 0x210, 0x1000);
    p64(s, 0x220, C + 0x20000); p64(s, 0x228, 0x1000); p64(s, 0x230, 0x2000);
    p64(s, 0x240, C + 0x10000); p64(s, 0x248, 0x1000); p64(s, 0x250, 0x1000); p64(s, 0x258, 0x300); p64(s, 0x260, 0x100);
    p64(s, 0x278, C + 0x20000); p64(s, 0x280, 0x1000); p64(s, 0x288, 0x2000);
    p32(s, 0x300, 2); p32(s, 0x304, 0x1000); p32(s, 0x308, 40); p32(s, 0x30C, 1); p32(s, 0x310, 42); p32(s, 0x314, 0);
    p64(s, 0x318, 0x00FFFF0000000000ull); p64(s, 0x320, C);   // delta mask, value add; page_starts[0] = 0
    p64(s, 0x1000, 0x1200 | (2ull << 40));                     // -> libA a_func (C + 0x1200), next pointer 8 bytes on
    p64(s, 0x1008, 0x2410);                                    // -> b_local, end of chain
    static const u8 trie[] = { 0, 1, '_', 'a', '_', 'f', 'u', 'n', 'c', 0, 11, 3, 0, 0x80, 0x04, 0 };   // +0x200
    memcpy(s + 0x2000, trie, sizeof(trie));
    // .symbols: local symbols of libB (split-cache entries: u64 dylib VM offset, first, count)
    u8* y = sc->syms;
    memcpy(y, "dyld_v1  x86_64", 16);
    p32(y, 0x10, 0x200);
    p64(y, 0x48, 0x400); p64(y, 0x50, 0x200);
    memcpy(y + 0x58, sym_uuid, 16);
    p32(y, 0x400, 0x40); p32(y, 0x404, 2); p32(y, 0x408, 0x80); p32(y, 0x40C, 0x40); p32(y, 0x410, 0x20); p32(y, 0x414, 1);
    p64(y, 0x420, 0x2000); p32(y, 0x428, 0); p32(y, 0x42C, 2);
    p32(y, 0x440, 1); y[0x444] = 0x0E; y[0x445] = 1; p64(y, 0x448, C + 0x2400);
    p32(y, 0x450, 9); y[0x454] = 0x0E; y[0x455] = 1; p64(y, 0x458, C + 0x2410);
    memcpy(y + 0x481, "_b_main\0_b_local", 17);
}

static void check_split_libB(Program* p) {
    const Image* img = &p->img;
    CHECKF(img->warnings[0] == 0, "split cache warnings: %s", img->warnings);
    CHECK(img->base == 0x7FF800002000ull && img->macho->cache_image && !strcmp(img->macho->cache_image, "/usr/lib/libB.dylib"));
    const Import* im = find_import(img, "a_func");
    CHECKF(im && im->iat == 0xE000 && !strcmp(im->dll, "libA.dylib"), "a_func import from libA");
    u64 v = 0;
    CHECK(image_read_ptr(img, 0xE000, &v) && v == 0x7FF800001200ull && image_read_ptr(img, 0xE008, &v) && v == 0x7FF800002410ull);
    bool r0 = false, r1 = false, stub = false, local = false;
    for (u32 i = 0; i < img->reloc_count; ++i) { r0 |= img->relocs[i] == 0xE000; r1 |= img->relocs[i] == 0xE008; }
    for (u32 i = 0; i < img->sym_count; ++i) {
        stub |= img->syms[i].rva == 0x500 && img->syms[i].kind == ISYM_FUNC && !strcmp(img->syms[i].name, "a_func");
        local |= img->syms[i].rva == 0x410 && !strcmp(img->syms[i].name, "b_local");
    }
    CHECK(r0 && r1);
    CHECKF(stub, "stub named after libA's export");
    CHECKF(local, "local symbol from .symbols");
}

static u64 xorshift_rng(u64* s) {
    *s ^= *s >> 12;
    *s ^= *s << 25;
    *s ^= *s >> 27;
    return *s * 0x2545F4914F6CDD1Dull;
}

static bool fuzz_cache_one(const u8* d, u64 size, const LoadOptions* o) {
    __try {
        Program p;
        char err[256];
        if (program_open_buffer(&p, d, size, "fuzz", err, sizeof(err), o)) {
            Analysis a;
            if (analysis_run(&p, &a, nullptr)) analysis_free(&a);
            program_close(&p);
        }
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

// Mutations of all three files (headers, mappings, slide info, image commands, local symbols).
static u32 fuzz_split_cache(u32 iterations) {
    static SplitCache orig, sc;
    build_split_cache(&orig);
    u64 rng = 0x5EED;
    u32 crashes = 0;
    for (u32 it = 0; it < iterations; ++it) {
        sc = orig;
        u8* files[3] = { sc.main, sc.sub, sc.syms };
        const u64 sizes[3] = { sizeof(sc.main), sizeof(sc.sub), sizeof(sc.syms) };
        for (u32 k = 0, n = 1 + (u32)(xorshift_rng(&rng) % 6); k < n; ++k) {
            const u32 f = (u32)(xorshift_rng(&rng) % 3);
            const u64 at = xorshift_rng(&rng) % (sizes[f] - 8);
            if (xorshift_rng(&rng) & 1) files[f][at] = (u8)xorshift_rng(&rng);
            else { const u32 v = (u32)xorshift_rng(&rng); memcpy(files[f] + at, &v, 4); }
        }
        const u8* subs[2] = { sc.sub, sc.syms };
        const u64 ss[2] = { sizeof(sc.sub), sizeof(sc.syms) };
        LoadOptions o = {};
        o.member = "libB.dylib";
        o.subfiles = subs;
        o.subfile_sizes = ss;
        o.subfile_count = 2;
        if (!fuzz_cache_one(sc.main, sizeof(sc.main), &o)) { ++crashes; printf("  CRASH split cache iteration %u\n", it); }
    }
    return crashes;
}

TEST(test_macho_split_cache, "macho split dyld cache") {
    static SplitCache sc;
    build_split_cache(&sc);
    char suffix[8][32];
    CHECK(macho_cache_subfile_suffixes(sc.main, sizeof(sc.main), suffix, 8) == 2 && !strcmp(suffix[0], ".01") &&
          !strcmp(suffix[1], ".symbols"));
    // In memory, the companion files passed through LoadOptions (any order).
    const u8* subs[2] = { sc.syms, sc.sub };
    const u64 sizes[2] = { sizeof(sc.syms), sizeof(sc.sub) };
    LoadOptions o = {};
    o.member = "/usr/lib/libB.dylib";
    o.subfiles = subs;
    o.subfile_sizes = sizes;
    o.subfile_count = 2;
    Program p;
    char err[256];
    if (program_open_buffer(&p, sc.main, sizeof(sc.main), "cache", err, sizeof(err), &o)) {
        check_split_libB(&p);
        program_close(&p);
    } else {
        CHECKF(false, "split cache: %s", err);
    }
    // Without the sub-caches the image still loads, with a warning about its data segment.
    o.subfile_count = 0;
    if (program_open_buffer(&p, sc.main, sizeof(sc.main), "cache", err, sizeof(err), &o)) {
        CHECK(strstr(p.img.warnings, "not in the cache files") != nullptr);
        program_close(&p);
    }
    // From disk: program_open maps <cache>.01 and <cache>.symbols itself.
    const char* names[3] = { "dyld_shared_cache_x86_64", "dyld_shared_cache_x86_64.01", "dyld_shared_cache_x86_64.symbols" };
    const u8* datas[3] = { sc.main, sc.sub, sc.syms };
    const size_t lens[3] = { sizeof(sc.main), sizeof(sc.sub), sizeof(sc.syms) };
    char path[1024];
    for (u32 i = 0; i < 3; ++i)
        if (FILE* f = fopen(fixture_path(names[i], path, sizeof(path)), "wb")) { fwrite(datas[i], 1, lens[i], f); fclose(f); }
    wchar_t w[1024];
    wide_from_utf8(w, 1024, fixture_path(names[0], path, sizeof(path)));
    LoadOptions o2 = {};
    o2.member = "libB.dylib";
    if (program_open(&p, w, err, sizeof(err), &o2)) {
        CHECK(p.subfile_count == 2);
        check_split_libB(&p);
        program_close(&p);
    } else {
        CHECKF(false, "split cache from disk: %s", err);
    }
    const char* env = getenv("PG_MACHO_FUZZ");
    const u32 crashes = fuzz_split_cache(env ? (u32)strtoul(env, nullptr, 10) : 300);
    CHECKF(crashes == 0, "%u split cache fuzz crashes", crashes);
}

// ---- mutation fuzzing of the Mach-O fixtures ----

static u64 xorshift(u64* s) {
    *s ^= *s >> 12;
    *s ^= *s << 25;
    *s ^= *s >> 27;
    return *s * 0x2545F4914F6CDD1Dull;
}

static bool fuzz_one(const u8* d, u64 size) {
    __try {
        Program p;
        char err[256];
        if (program_open_buffer(&p, d, size, "fuzz", err, sizeof(err))) {
            Analysis a;
            if (analysis_run(&p, &a, nullptr)) {
                char buf[256];
                for (u32 i = 0; i < a.insn_count; i += 31) an_format_insn(&a, a.insns[i].rva, buf, sizeof(buf));
                analysis_free(&a);
            }
            program_close(&p);
        }
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

static u32 macho_fuzz(u32 iterations, u64 seed) {
    static const char* const files[] = { "macho_basic_x64_o2.macho", "macho_basic_x64_cf.macho", "macho_dylib_x64.dylib",
                                         "macho_objc_x64.macho", "macho_objc_x64_cf.macho", "macho_basic_x64_o2.o",
                                         "macho_basic_i386_o2.o", "macho_fat.macho" };
    u32 crashes = 0;
    for (u32 fi = 0; fi < ARRAY_COUNT(files); ++fi) {
        u64 size = 0;
        u8* orig = read_all(files[fi], &size);
        if (!orig) { ++crashes; continue; }
        u8* buf = (u8*)malloc(size);
        u64 rng = seed * 0x9E3779B97F4A7C15ull + fi + 1;
        for (u32 it = 0; it < iterations; ++it) {
            memcpy(buf, orig, size);
            u64 len = size;
            const u32 mode = (u32)(xorshift(&rng) % 5);
            // Load commands and linkedit tables hold the structure: bias writes there.
            const u64 hot = size < 0x800 ? size : 0x800;
            if (mode == 0) {
                for (u32 i = 0, n = 1 + (u32)(xorshift(&rng) % 16); i < n; ++i) buf[xorshift(&rng) % size] = (u8)xorshift(&rng);
            } else if (mode == 1 || mode == 2) {
                static const u32 vals[] = { 0, 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 0xFFFF, 0x1000, 0x10000000, 0xFFFFFFF0 };
                for (u32 i = 0, n = 1 + (u32)(xorshift(&rng) % 4); i < n; ++i) {
                    const u32 v = mode == 1 ? (u32)xorshift(&rng) : vals[xorshift(&rng) % ARRAY_COUNT(vals)];
                    memcpy(buf + ((xorshift(&rng) % (hot - 3)) & ~3ull), &v, 4);
                }
            } else if (mode == 3) {                     // anywhere in the second half (linkedit: symbols, opcodes)
                for (u32 i = 0, n = 1 + (u32)(xorshift(&rng) % 8); i < n; ++i) buf[size / 2 + xorshift(&rng) % (size / 2)] = (u8)xorshift(&rng);
            } else {
                len = 1 + xorshift(&rng) % size;
            }
            if (!fuzz_one(buf, len)) {
                ++crashes;
                char out[1100], name[64];
                snprintf(name, sizeof(name), "fuzz_crash_%s_%u.bin", files[fi], it);
                fixture_path(name, out, sizeof(out));
                if (FILE* f = fopen(out, "wb")) { fwrite(buf, 1, len, f); fclose(f); }
                printf("  CRASH %s iteration %u, saved %s\n", files[fi], it, out);
            }
        }
        free(buf);
        free(orig);
    }
    return crashes;
}

TEST(test_macho_fuzz, "macho fuzz") {
    // PG_MACHO_FUZZ=<iterations per file> for a long run.
    const char* env = getenv("PG_MACHO_FUZZ");
    const u32 crashes = macho_fuzz(env ? (u32)strtoul(env, nullptr, 10) : 150, 20261201);
    CHECKF(crashes == 0, "%u Mach-O fuzz crashes", crashes);
}

// dSYM next to a stripped binary: attached when its LC_UUID matches (names of stripped static functions, line
// info), ignored when it belongs to another build.
TEST(test_macho_dsym, "macho dSYM") {
    char path[1024];
    wchar_t w[1024];
    Program p;
    char err[256];
    wide_from_utf8(w, 1024, fixture_path("macho_dsym_x64.stripped", path, sizeof(path)));
    if (!program_open(&p, w, err, sizeof(err))) { CHECKF(false, "dsym: %s", err); return; }
    NmSym nm[256];
    const u32 nn = nm_load("macho_dsym_x64.nm.txt", nm, 256);
    CHECKF(p.dwarf && strstr(p.debug_path, ".dSYM"), "dSYM not attached (%s)", p.debug_path);
    const NmSym* helper = nm_find(nm, nn, "_fx_static_helper");
    const NmSym* loop = nm_find(nm, nn, "_fx_loop");
    if (helper && loop) {
        const Symbol* s = program_symbol_at(&p, image_rva(&p.img, helper->va));
        CHECKF(s && !strcmp(s->name, "fx_static_helper"), "static function named from the dSYM (%s)", s ? s->name : "-");
        const char* file = nullptr;
        u32 line = 0;
        CHECK(program_line_at(&p, image_rva(&p.img, loop->va), &file, &line) && file && strstr(file, "macho_basic.c") && line > 0);
    }
    program_close(&p);
    wide_from_utf8(w, 1024, fixture_path("macho_dsym_x64_other.stripped", path, sizeof(path)));
    if (!program_open(&p, w, err, sizeof(err))) { CHECKF(false, "dsym other: %s", err); return; }
    CHECKF(!p.dwarf && !p.debug_path[0], "stale dSYM attached: %s", p.debug_path);
    program_close(&p);
}
