// Debug-info integration (program_attach_dwarf): DWARF names / seeds / noreturn / lines from the image, from
// zlib- and zstd-compressed sections and from a .gnu_debuglink file; Go pclntab names; container rows for ar archives and fat Mach-O files.
#include "test.h"
#include "fmt/archive.h"
#include "fmt/container.h"
#include "fmt/elf.h"
#include "api/api.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static bool open_fx(Program* p, const char* file, bool no_debug = false) {
    char path[1024], err[256];
    wchar_t w[1024];
    wide_from_utf8(w, 1024, fixture_path(file, path, sizeof(path)));
    LoadOptions o = {};
    o.no_debug_info = no_debug;
    const bool ok = program_open(p, w, err, sizeof(err), &o);
    CHECKF(ok, "%s: %s", file, err);
    return ok;
}

static Rva named(const Program* p, const char* name) {
    const Symbol* s = program_symbol_named(p, name);
    return s ? s->rva : RVA_NONE;
}

static u32 flags_of(const Analysis* a, Rva rva) {
    const u32 f = rva == RVA_NONE ? NONE : an_func_at(a, rva);
    return f == NONE ? 0 : a->funcs[f].flags | 0x80000000u;
}

TEST(test_elf_dwarf_attach, "elf dwarf attach") {
    const char* files[] = { "elf_dwarf_x64_nosym.elf", "elf_dwarf_x64_zlib.elf", "elf_dwarf_x64_zstd.elf", "elf_dwarf_x64_link.elf" };
    for (const char* file : files) {
        Program p;
        if (!open_fx(&p, file)) continue;
        CHECKF(p.dwarf != nullptr, "%s: no DWARF attached", file);
        const bool link = strstr(file, "_link") != nullptr;
        CHECKF(!link || strstr(p.debug_path, "elf_dwarf_x64.debug"), "%s: debug file '%s'", file, p.debug_path);
        Analysis a;
        if (analysis_run(&p, &a, nullptr)) {
            const Rva rec = named(&p, "fx_recursive");
            CHECKF(flags_of(&a, rec) & FN_DEBUG, "%s: fx_recursive not seeded from DWARF", file);
            CHECKF(flags_of(&a, named(&p, "fx_exit")) & FN_NORETURN, "%s: fx_exit should be noreturn", file);
            char buf[128];
            const u32 f = an_func_at(&a, rec);
            CHECKF(f != NONE && !strcmp(an_func_name(&a, f, buf, sizeof(buf)), "fx_recursive"), "%s: function name", file);
            const char* src = nullptr;
            u32 line = 0;
            CHECKF(rec != RVA_NONE && program_line_at(&p, rec, &src, &line) && strstr(src, "elf_basic.c") && line > 50,
                   "%s: line of fx_recursive %s:%u", file, src ? src : "-", line);
            analysis_free(&a);
        }
        program_close(&p);
    }
    Program p;
    if (open_fx(&p, "elf_dwarf_x64_link.elf", true)) {            // --no-debug-info: no separate file, no names
        CHECK(!p.dwarf && named(&p, "fx_recursive") == RVA_NONE);
        program_close(&p);
    }
    // The loader's own section access decompresses too (ElfInfo + g_elf_decompress).
    if (open_fx(&p, "elf_dwarf_x64_zstd.elf")) {
        const ElfSection* s = elf_find_section(p.img.elf, ".debug_info");
        u64 n = 0;
        CHECK(s && s->compress == ELF_ZSTD && elf_section_data(&p.img, s, &p.arena, &n) && n == s->raw_size && n > s->size);
        program_close(&p);
    }
}

TEST(test_go_attach, "go pclntab attach") {
    const char* files[] = { "go_linux_amd64.elf", "go_linux_386.elf", "go_windows_amd64.exe" };
    for (const char* file : files) {
        char path[1024];
        FILE* f = fopen(fixture_path(file, path, sizeof(path)), "rb");
        if (!f) { printf("  %s missing (no Go toolchain): skipped\n", file); continue; }
        fclose(f);
        Program p;
        if (!open_fx(&p, file, true)) continue;                    // Go names are image data: kept with --no-debug-info
        CHECKF(p.go != nullptr && p.dbg_func_count > 1000, "%s: %u Go functions", file, p.dbg_func_count);
        Analysis a;
        if (analysis_run(&p, &a, nullptr)) {
            CHECKF(flags_of(&a, named(&p, "main.fib")) & FN_DEBUG, "%s: main.fib not seeded", file);
            const char* src = nullptr;
            u32 line = 0;
            CHECKF(program_line_at(&p, named(&p, "main.fib"), &src, &line) && strstr(src, "go_hello.go"), "%s: line", file);
            analysis_free(&a);
        }
        program_close(&p);
    }
}

TEST(test_container_rows, "ar / fat container rows") {
    struct Case { const char* file; u8 kind; u32 min_images; const char* member; };
    const Case cases[] = {
        { "libfx_x64.a", CT_AR, 2, "elf_lib_x64.o" },
        { "libfx_x86_bsd.a", CT_AR, 2, "elf_basic_x86_eh.o" },
        { "fximp_x64.lib", CT_AR, 4, "#5" },
        { "macho_fat.macho", CT_FAT, 2, "x86_64" },
    };
    for (const Case& c : cases) {
        char path[1024];
        FILE* f = fopen(fixture_path(c.file, path, sizeof(path)), "rb");
        if (!f) { CHECKF(false, "%s missing", c.file); continue; }
        fseek(f, 0, SEEK_END);
        const long n = ftell(f);
        fseek(f, 0, SEEK_SET);
        u8* d = (u8*)malloc((size_t)n);
        const bool read = d && fread(d, 1, (size_t)n, f) == (size_t)n;
        fclose(f);
        Arena arena;
        arena_init(&arena, 256 * MiB);
        ContainerList list;
        char err[256];
        CHECKF(read && container_detect(d, (u64)n) == c.kind, "%s: detected as %u", c.file, read ? container_detect(d, (u64)n) : 0);
        if (read && container_list(d, (u64)n, &arena, &list, err, sizeof(err))) {
            u32 images = 0;
            for (u32 i = 0; i < list.count; ++i) images += (list.entries[i].flags & CE_IMAGE) != 0;
            CHECKF(images >= c.min_images, "%s: %u images", c.file, images);
            const u32 idx = container_find(&list, c.member);
            const u8* m = nullptr;
            u64 msize = 0;
            CHECKF(idx != CE_NONE && container_extract(&list, idx, &arena, ~0ull, &m, &msize, err, sizeof(err)) && msize > 16,
                   "%s: member %s", c.file, c.member);
        } else {
            CHECKF(false, "%s: %s", c.file, err);
        }
        arena_free(&arena);
        free(d);
    }
}

// ---- commands: load options, format-aware info, members, lines ----

static bool run_cmd(CmdCtx* ctx, const char* line, CmdOut* out, bool json = false) {
    out_init(out, json, 0);
    const bool ok = cmd_run_line(ctx, line, out);
    buf_append(&out->buf, "", 1);                         // NUL for strstr
    return ok;
}

TEST(test_format_commands, "format commands (info / members / lines / load options)") {
    char path[1024], err[512];
    CmdCtx ctx;
    ctx_init(&ctx, SRC_CLI);
    ctx.deterministic = true;
    char a0[] = "--member", a1[] = "elf_lib_x64.o", a2[] = "info", a3[] = "--no-debug-info";
    char* argv[] = { a0, a1, a2, a3 };
    const int argc = ctx_take_load_options(&ctx, 4, argv, err, sizeof(err));
    CHECK(argc == 1 && !strcmp(argv[0], "info") && ctx.load.no_debug_info && !strcmp(ctx.load.member, "elf_lib_x64.o"));
    CHECK(!ctx_load_option(&ctx, "format", "pdp11", err, sizeof(err)) && strstr(err, "pdp11"));
    CHECK(ctx_load_option(&ctx, "base", "0x400000", err, sizeof(err)) && ctx.load.has_base && ctx.load.base == 0x400000);
    ctx.load.has_base = false;
    if (ctx_open(&ctx, fixture_path("libfx_x64.a", path, sizeof(path)), nullptr, false, err, sizeof(err))) {
        ctx.db_path[0] = 0;
        CmdOut o;
        CHECK(run_cmd(&ctx, "info", &o) && strstr(o.buf.data, "member      elf_lib_x64.o") &&
              strstr(o.buf.data, "relocatable object") && !strstr(o.buf.data, "subsystem"));
        out_free(&o);
        CHECK(run_cmd(&ctx, "info", &o, true) && strstr(o.buf.data, "\"elf\"") && strstr(o.buf.data, "\"member\""));
        out_free(&o);
    } else {
        CHECKF(false, "open member: %s", err);
    }
    ctx_free(&ctx);

    ctx_init(&ctx, SRC_CLI);
    ctx.deterministic = true;
    if (ctx_open(&ctx, fixture_path("elf_dwarf_x64_link.elf", path, sizeof(path)), nullptr, false, err, sizeof(err))) {
        ctx.db_path[0] = 0;
        CmdOut o;
        CHECK(run_cmd(&ctx, "lines fx_recursive", &o) && strstr(o.buf.data, "elf_basic.c:"));
        out_free(&o);
        CHECK(run_cmd(&ctx, "info", &o) && strstr(o.buf.data, "dwarf       ") && strstr(o.buf.data, "elf_dwarf_x64.debug"));
        out_free(&o);
        char line[1200];
        snprintf(line, sizeof(line), "members \"%s\"", fixture_path("fximp_x64.lib", path, sizeof(path)));
        CHECK(run_cmd(&ctx, line, &o) && strstr(o.buf.data, "import fxdll.dll!fx_import_first") && strstr(o.buf.data, "9 of 9"));
        out_free(&o);
        snprintf(line, sizeof(line), "members \"%s\"", fixture_path("macho_fat.macho", path, sizeof(path)));
        CHECK(run_cmd(&ctx, line, &o, true) && strstr(o.buf.data, "\"x86_64\"") && strstr(o.buf.data, "\"i386\""));
        out_free(&o);
    } else {
        CHECKF(false, "open dwarf fixture: %s", err);
    }
    ctx_free(&ctx);
}
