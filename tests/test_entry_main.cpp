// Program main behind the startup code (analysis/entry_main.cpp): WinMain / wWinMain / wmain / main for the static and
// the DLL CRT on x64 / x86 (entrymain fixtures), every PE fixture against its map (found where the map has a main,
// never a wrong function), and glibc-style __libc_start_main in the dynamic ELF fixtures (also stripped).
#include "test.h"
#include "db/db_types.h"
#include "decomp/decomp.h"
#include "fmt/elf.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>

namespace {

bool open_em(Program* p, const char* file) {
    char path[1024], err[256];
    wchar_t w[1024];
    wide_from_utf8(w, 1024, fixture_path(file, path, sizeof(path)));
    LoadOptions o = {};
    o.no_debug_info = true;
    const bool ok = program_open(p, w, err, sizeof(err), &o);
    CHECKF(ok, "%s: %s", file, err);
    return ok;
}

Rva map_main(const char* exe, const char** name) {
    char map_name[256], path[1024];
    snprintf(map_name, sizeof(map_name), "%.*s.map", (int)(strlen(exe) - 4), exe);
    MapFile m;
    if (!map_load(&m, fixture_path(map_name, path, sizeof(path)))) return RVA_NONE;
    static const char* const names[] = { "main", "wmain", "WinMain", "wWinMain", "DllMain" };
    Rva r = RVA_NONE;
    for (const char* n : names)
        if ((r = map_find(&m, n)) != RVA_NONE) {
            *name = n;
            break;
        }
    map_free(&m);
    return r;
}

}  // namespace

TEST(entry_main_variants, "entry main: WinMain / wWinMain / wmain, static and DLL CRT") {
    struct Case { const char* file; u8 kind; };
    static const Case cases[] = {
        { "entrymain_win_x64.exe", EM_WINMAIN },      { "entrymain_win_x86.exe", EM_WINMAIN },
        { "entrymain_wwin_x64.exe", EM_WWINMAIN },    { "entrymain_wwin_x86.exe", EM_WWINMAIN },
        { "entrymain_wmain_x64.exe", EM_WMAIN },      { "entrymain_wmain_x86.exe", EM_WMAIN },
        { "entrymain_win_md_x64.exe", EM_WINMAIN },   { "entrymain_win_md_x86.exe", EM_WINMAIN },
        { "entrymain_wwin_md_x64.exe", EM_WWINMAIN }, { "entrymain_wwin_md_x86.exe", EM_WWINMAIN },
        { "entrymain_wmain_md_x64.exe", EM_WMAIN },   { "entrymain_wmain_md_x86.exe", EM_WMAIN },
        { "entrymain_win_od_x64.exe", EM_WINMAIN },
        { "entrymain_dll_x64.dll", EM_DLLMAIN },      { "entrymain_dll_x86.dll", EM_DLLMAIN },
        { "entrymain_dll_md_x64.dll", EM_DLLMAIN },   { "entrymain_dll_md_x86.dll", EM_DLLMAIN },
        { "entrymain_dll_od_x64.dll", EM_DLLMAIN },
        { "dll_x64_o2.dll", EM_DLLMAIN },             { "dll_x86_o2.dll", EM_DLLMAIN },
    };
    for (const Case& c : cases) {
        Program p;
        if (!open_em(&p, c.file)) continue;
        Analysis a;
        if (!analysis_run(&p, &a, nullptr)) {
            CHECKF(false, "%s: analysis failed", c.file);
            program_close(&p);
            continue;
        }
        const char* want_name = nullptr;
        const Rva want = map_main(c.file, &want_name);
        EntryMain m;
        const bool found = an_find_main(&a, &m);
        CHECKF(want != RVA_NONE, "%s: no main in the map", c.file);
        CHECKF(found && m.rva == want, "%s: main at %X, want %X", c.file, found ? m.rva : 0, want);
        CHECKF(found && m.kind == c.kind, "%s: %s, want %s", c.file, found ? entry_main_name(m.kind) : "-", entry_main_name(c.kind));
        const u32 f = an_func_at(&a, want);
        CHECKF(f != NONE && a.funcs[f].name && !strcmp(a.funcs[f].name, entry_main_name(c.kind)), "%s: function not named %s",
               c.file, entry_main_name(c.kind));
        if (c.kind == EM_DLLMAIN) {
            const u32 ef = an_func_at(&a, p.img.entry);
            CHECKF(ef != NONE && a.funcs[ef].name && !strcmp(a.funcs[ef].name, "_DllMainCRTStartup"),
                   "%s: entry not named _DllMainCRTStartup (got %s)", c.file,
                   ef != NONE && a.funcs[ef].name ? a.funcs[ef].name : "null");
        }
        analysis_free(&a);
        program_close(&p);
    }
}

static bool decomp_entry_text(const char* file, bool with_pdb, const char* func_name, Vec<char>* out) {
    char path[1024], err[256];
    wchar_t w[1024];
    wide_from_utf8(w, 1024, fixture_path(file, path, sizeof(path)));
    LoadOptions lo = {};
    lo.no_debug_info = !with_pdb;
    Program p;
    if (!program_open(&p, w, err, sizeof(err), &lo)) {
        CHECKF(false, "%s: %s", file, err);
        return false;
    }
    Analysis a;
    if (!analysis_run(&p, &a, nullptr)) {
        CHECKF(false, "%s: analysis failed", file);
        program_close(&p);
        return false;
    }
    Database db;
    db_init(&db);
    db_types_bind(&db, &p);
    const Rva rva = an_resolve(&a, func_name);
    const u32 fi = rva != RVA_NONE ? an_func_at(&a, rva) : NONE;
    CHECKF(fi != NONE, "%s: '%s' not found", file, func_name);
    bool ok = false;
    if (fi != NONE) {
        DecompOptions opt = {};
        opt.proto = db_decomp_proto;
        opt.user = &db;
        Decompiler dc;
        if (decomp_init(&dc, &a, &opt)) {
            DecompOut dout = {};
            if (decomp_function(&dc, fi, 0, &dout)) {
                out->count = 0;
                decomp_join(&dout, out);
                vec_push(out, '\0');
                ok = true;
            }
            decomp_out_free(&dout);
            decomp_free(&dc);
        }
    }
    db_free(&db);
    analysis_free(&a);
    program_close(&p);
    return ok;
}

TEST(entry_main_params_and_dll_reasons, "entry main: main / wmain / DllMain / _DllMainCRTStartup params and DLL_* reasons") {
    Vec<char> t = {};
    // DllMain (if == 1) and _DllMainCRTStartup without PDB (x64 & x86)
    static const char* const basic_dlls[] = { "dll_x64_o2.dll", "dll_x86_o2.dll" };
    for (const char* file : basic_dlls) {
        if (decomp_entry_text(file, false, "DllMain", &t)) {
            CHECKF(strstr(t.data, "hinstDLL") && strstr(t.data, "fdwReason") && strstr(t.data, "lpvReserved"),
                   "%s DllMain missing params:\n%s", file, t.data);
            CHECKF(strstr(t.data, "fdwReason == DLL_PROCESS_ATTACH"), "%s DllMain missing DLL_PROCESS_ATTACH:\n%s", file, t.data);
        }
        if (decomp_entry_text(file, false, "_DllMainCRTStartup", &t)) {
            CHECKF(strstr(t.data, "hinstDLL") && strstr(t.data, "fdwReason") && strstr(t.data, "lpvReserved"),
                   "%s _DllMainCRTStartup missing params:\n%s", file, t.data);
            CHECKF(strstr(t.data, "fdwReason == DLL_PROCESS_ATTACH"), "%s _DllMainCRTStartup missing DLL_PROCESS_ATTACH:\n%s",
                   file, t.data);
        }
    }
    // DllMain with PDB keeps PDB param names while still substituting DLL_PROCESS_ATTACH
    if (decomp_entry_text("dll_x64_o2.dll", true, "DllMain", &t)) {
        CHECKF(strstr(t.data, "module") && strstr(t.data, "reason") && strstr(t.data, "reserved"),
               "dll_x64_o2 DllMain with PDB lost PDB param names:\n%s", t.data);
        CHECKF(strstr(t.data, "reason == DLL_PROCESS_ATTACH"), "dll_x64_o2 DllMain with PDB missing DLL_PROCESS_ATTACH:\n%s",
               t.data);
    }
    // DllMain switch(fdwReason) covering all 4 Win32 reason values (O2 x64, Od x64, O2 x86)
    static const char* const switch_dlls[] = { "entrymain_dll_x64.dll", "entrymain_dll_od_x64.dll", "entrymain_dll_x86.dll" };
    for (const char* file : switch_dlls) {
        if (decomp_entry_text(file, false, "DllMain", &t)) {
            CHECKF(strstr(t.data, "hinstDLL") && strstr(t.data, "fdwReason") && strstr(t.data, "lpvReserved"),
                   "%s DllMain missing params:\n%s", file, t.data);
            CHECKF(strstr(t.data, "DLL_PROCESS_DETACH") && strstr(t.data, "DLL_PROCESS_ATTACH") &&
                   strstr(t.data, "DLL_THREAD_ATTACH") && strstr(t.data, "DLL_THREAD_DETACH"),
                   "%s DllMain missing DLL_* reason names:\n%s", file, t.data);
        }
    }
    // main & wmain get argc / argv without PDB (PE and stripped ELF)
    if (decomp_entry_text("basic_x64_o2.exe", false, "main", &t)) {
        CHECKF(strstr(t.data, "int argc") && strstr(t.data, "char ** argv"), "basic_x64_o2 main missing argc/argv:\n%s", t.data);
    }
    if (decomp_entry_text("entrymain_wmain_x64.exe", false, "wmain", &t)) {
        CHECKF(strstr(t.data, "argc") && strstr(t.data, "argv"), "entrymain_wmain_x64 wmain missing argc/argv:\n%s", t.data);
    }
    if (decomp_entry_text("elf_dyn_x64_strip.elf", false, "main", &t)) {
        CHECKF(strstr(t.data, "argc") && strstr(t.data, "argv"), "elf_dyn_x64_strip main missing argc/argv:\n%s", t.data);
    }
    vec_free(&t);
}

TEST(entry_main_fixtures, "entry main: every PE fixture vs its map") {
    char dir[1024];
    fixture_path("*.exe", dir, sizeof(dir));
    wchar_t pat[1024];
    wide_from_utf8(pat, 1024, dir);
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(pat, &fd);
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h == INVALID_HANDLE_VALUE) return;
    u32 with_main = 0, found = 0, wrong = 0, files = 0;
    do {
        char file[MAX_PATH];
        WideCharToMultiByte(CP_UTF8, 0, fd.cFileName, -1, file, sizeof(file), nullptr, nullptr);
        const char* want_name = nullptr;
        const Rva want = map_main(file, &want_name);
        if (want == RVA_NONE && !strstr(file, "nocrt")) continue;     // no map (managed, Go, ...)
        Program p;
        if (!open_em(&p, file)) continue;
        Analysis a;
        if (!analysis_run(&p, &a, nullptr)) {
            CHECKF(false, "%s: analysis failed", file);
            program_close(&p);
            continue;
        }
        ++files;
        EntryMain m;
        const bool ok = an_find_main(&a, &m);
        with_main += want != RVA_NONE;
        if (ok && m.rva == want && !strcmp(entry_main_name(m.kind), want_name)) ++found;
        else if (ok) {
            ++wrong;
            printf("      %s: %s found at %X, the map has %s at %X\n", file, entry_main_name(m.kind), m.rva,
                   want_name ? want_name : "none", want);
        } else if (want != RVA_NONE && g_verbose) {
            printf("      %s: %s at %X not found\n", file, want_name, want);
        }
        analysis_free(&a);
        program_close(&p);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    printf("    %u PE fixtures: main found in %u of %u, %u wrong\n", files, found, with_main, wrong);
    CHECK(wrong == 0);
    CHECKF(found == with_main, "%u of %u", found, with_main);
}

TEST(entry_main_elf, "entry main: __libc_start_main argument (ELF, stripped too)") {
    static const char* const files[] = { "elf_dyn_x64", "elf_dyn_x86", "elf_dyn_x64_ibt" };
    for (const char* base : files) {
        char name[128];
        snprintf(name, sizeof(name), "%s.elf", base);
        Program p;
        if (!open_em(&p, name)) continue;
        const Symbol* s = program_symbol_named(&p, "main");
        const Rva want = s ? s->rva : RVA_NONE;
        program_close(&p);
        CHECKF(want != RVA_NONE, "%s: no main symbol", name);
        for (u32 strip = 0; strip < 2; ++strip) {
            snprintf(name, sizeof(name), strip ? "%s_strip.elf" : "%s.elf", base);
            char path[1024];
            if (strip && GetFileAttributesA(fixture_path(name, path, sizeof(path))) == INVALID_FILE_ATTRIBUTES) continue;
            if (!open_em(&p, name)) continue;
            Analysis a;
            if (analysis_run(&p, &a, nullptr)) {
                EntryMain m;
                const bool ok = an_find_main(&a, &m);
                CHECKF(ok && m.rva == want && m.kind == EM_MAIN, "%s: main at %X, want %X", name, ok ? m.rva : 0, want);
                const u32 f = an_func_at(&a, want);
                CHECKF(f != NONE && a.funcs[f].name && !strcmp(a.funcs[f].name, "main"), "%s: function not named main", name);
                analysis_free(&a);
            } else {
                CHECKF(false, "%s: analysis failed", name);
            }
            program_close(&p);
        }
    }
}

namespace {

Rva map_sym_rva(const char* bin, const char* sym_name) {
    char map_name[256], path[1024];
    snprintf(map_name, sizeof(map_name), "%.*s.map", (int)(strlen(bin) - 4), bin);
    MapFile m;
    if (!map_load(&m, fixture_path(map_name, path, sizeof(path)))) return RVA_NONE;
    const Rva r = map_find(&m, sym_name);
    map_free(&m);
    return r;
}

void put_u16(u8* b, u32 off, u16 v) { memcpy(b + off, &v, 2); }
void put_u32(u8* b, u32 off, u32 v) { memcpy(b + off, &v, 4); }

// Builds a minimal 8 KiB ELF32 ET_DYN PIE image at base 0x10000 with PT_DYNAMIC, DT_PLTGOT (0x11000),
// an import slot for __libc_start_main at GOT+8 (RVA 0x1008), _start at RVA 0x200, get_pc_thunk.bx at 0x300,
// and main at RVA 0x400. `use_got_mov`: false = `lea eax, [ebx+off]; push eax`, true = `mov eax, [ebx+got]; push eax`
// with an unrelocated RVA (0x400) in GOT+0x0C.
void build_x86_pie_elf(u8* buf, u32 size, bool use_got_mov) {
    memset(buf, 0, size);
    const u32 BASE = 0x10000;
    // ELF32 header (52 bytes)
    buf[0] = 0x7F; buf[1] = 'E'; buf[2] = 'L'; buf[3] = 'F';
    buf[4] = 1; buf[5] = 1; buf[6] = 1;         // ELFCLASS32, LSB, EV_CURRENT
    put_u16(buf, 16, 3);                        // ET_DYN
    put_u16(buf, 18, 3);                        // EM_386
    put_u32(buf, 20, 1);                        // EV_CURRENT
    put_u32(buf, 24, BASE + 0x200);             // e_entry = _start
    put_u32(buf, 28, 0x40);                     // e_phoff
    put_u16(buf, 40, 52);                       // e_ehsize
    put_u16(buf, 42, 32);                       // e_phentsize
    put_u16(buf, 44, 3);                        // e_phnum

    // Phdr 0: PT_LOAD RX [0x10000, 0x11000)
    put_u32(buf, 0x40 + 0, 1);                  // PT_LOAD
    put_u32(buf, 0x40 + 4, 0x0000);             // p_offset
    put_u32(buf, 0x40 + 8, BASE);               // p_vaddr
    put_u32(buf, 0x40 + 12, BASE);              // p_paddr
    put_u32(buf, 0x40 + 16, 0x1000);            // p_filesz
    put_u32(buf, 0x40 + 20, 0x1000);            // p_memsz
    put_u32(buf, 0x40 + 24, 5);                 // PF_R | PF_X
    put_u32(buf, 0x40 + 28, 0x1000);

    // Phdr 1: PT_LOAD RW [0x11000, 0x12000)
    put_u32(buf, 0x60 + 0, 1);                  // PT_LOAD
    put_u32(buf, 0x60 + 4, 0x1000);             // p_offset
    put_u32(buf, 0x60 + 8, BASE + 0x1000);      // p_vaddr
    put_u32(buf, 0x60 + 12, BASE + 0x1000);
    put_u32(buf, 0x60 + 16, 0x1000);
    put_u32(buf, 0x60 + 20, 0x1000);
    put_u32(buf, 0x60 + 24, 6);                 // PF_R | PF_W
    put_u32(buf, 0x60 + 28, 0x1000);

    // Phdr 2: PT_DYNAMIC at RVA 0x1100
    put_u32(buf, 0x80 + 0, 2);                  // PT_DYNAMIC
    put_u32(buf, 0x80 + 4, 0x1100);
    put_u32(buf, 0x80 + 8, BASE + 0x1100);
    put_u32(buf, 0x80 + 12, BASE + 0x1100);
    put_u32(buf, 0x80 + 16, 0x80);
    put_u32(buf, 0x80 + 20, 0x80);
    put_u32(buf, 0x80 + 24, 6);
    put_u32(buf, 0x80 + 28, 4);

    // Dynamic entries at 0x1100
    u32 d = 0x1100;
    auto dyn = [&](u32 tag, u32 val) { put_u32(buf, d, tag); put_u32(buf, d + 4, val); d += 8; };
    dyn(0x6FFFFFFBu, 0x08000000u);              // DT_FLAGS_1 = DF_1_PIE
    dyn(3, BASE + 0x1000);                      // DT_PLTGOT
    dyn(6, BASE + 0x1200);                      // DT_SYMTAB
    dyn(5, BASE + 0x1280);                      // DT_STRTAB
    dyn(10, 32);                                // DT_STRSZ
    dyn(4, BASE + 0x1240);                      // DT_HASH
    dyn(17, BASE + 0x1260);                     // DT_REL
    dyn(18, 8);                                 // DT_RELSZ
    dyn(0, 0);                                  // DT_NULL

    // .dynsym at 0x1200: [0] = null, [1] = __libc_start_main (UNDEF, GLOBAL, FUNC)
    put_u32(buf, 0x1210 + 0, 1);                // st_name = 1
    buf[0x1210 + 12] = 0x12;                    // STB_GLOBAL | STT_FUNC
    // .hash at 0x1240: nbucket=1, nchain=2
    put_u32(buf, 0x1240, 1);
    put_u32(buf, 0x1244, 2);
    // .rel.dyn at 0x1260: R_386_GLOB_DAT at GOT+8 for sym 1 (__libc_start_main)
    put_u32(buf, 0x1260, BASE + 0x1008);
    put_u32(buf, 0x1264, (1u << 8) | 6u);
    // .dynstr at 0x1280
    memcpy(buf + 0x1281, "__libc_start_main", 18);

    // Code: _start at 0x200, get_pc_thunk.bx at 0x300, main at 0x400.
    if (!use_got_mov) {
        // call $+5; pop ebx; add ebx, 0xDFB (0x10205+0xDFB=0x11000); lea eax, [ebx-0xC00] (0x10400); push eax; call [ebx+8]; hlt
        static const u8 start[] = {
            0xE8, 0x00, 0x00, 0x00, 0x00,
            0x5B,
            0x81, 0xC3, 0xFB, 0x0D, 0x00, 0x00,
            0x8D, 0x83, 0x00, 0xF4, 0xFF, 0xFF,
            0x50,
            0xFF, 0x93, 0x08, 0x00, 0x00, 0x00,
            0xF4,
        };
        memcpy(buf + 0x200, start, sizeof(start));
    } else {
        // get_pc_thunk.bx at 0x300: mov ebx, [esp]; ret
        static const u8 thunk[] = { 0x8B, 0x1C, 0x24, 0xC3 };
        memcpy(buf + 0x300, thunk, sizeof(thunk));
        // call 0x300 (+0xFB from 0x205); add ebx, 0xDFB; mov eax, [ebx+0x0C]; push eax; call [ebx+8]; hlt
        static const u8 start[] = {
            0xE8, 0xFB, 0x00, 0x00, 0x00,
            0x81, 0xC3, 0xFB, 0x0D, 0x00, 0x00,
            0x8B, 0x83, 0x0C, 0x00, 0x00, 0x00,
            0x50,
            0xFF, 0x93, 0x08, 0x00, 0x00, 0x00,
            0xF4,
        };
        memcpy(buf + 0x200, start, sizeof(start));
        // GOT+0x0C holds an unrelocated RVA (0x400 instead of VA 0x10400).
        put_u32(buf, 0x100C, 0x400);
    }
    // main at 0x400: mov eax, 42; ret
    static const u8 main_code[] = { 0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3 };
    memcpy(buf + 0x400, main_code, sizeof(main_code));
}

}  // namespace

TEST(entry_main_dllmain, "entry main: DllMain behind _DllMainCRTStartup / dllmain_dispatch") {
    static const char* const dlls[] = { "dll_x64_o2.dll", "dll_x86_o2.dll" };
    for (const char* file : dlls) {
        const Rva want = map_sym_rva(file, "DllMain");
        CHECKF(want != RVA_NONE, "%s: no DllMain in map", file);
        for (u32 nosig = 0; nosig < 2; ++nosig) {
            Program p;
            if (!open_em(&p, file)) continue;
            Analysis a;
            AnalysisOptions opts = {};
            opts.no_default_sigs = nosig != 0;
            if (!analysis_run(&p, &a, nullptr, &opts)) {
                CHECKF(false, "%s (nosig=%u): analysis failed", file, nosig);
                program_close(&p);
                continue;
            }
            EntryMain m;
            const bool found = an_find_main(&a, &m);
            CHECKF(found && m.rva == want && m.kind == EM_DLLMAIN, "%s (nosig=%u): %s at %X, want DllMain at %X",
                   file, nosig, found ? entry_main_name(m.kind) : "-", found ? m.rva : 0, want);
            const u32 f = an_func_at(&a, want);
            CHECKF(f != NONE && a.funcs[f].name && !strcmp(a.funcs[f].name, "DllMain"),
                   "%s (nosig=%u): function not named DllMain", file, nosig);
            analysis_free(&a);
            program_close(&p);
        }
    }
}

TEST(entry_main_static_width_nosigs, "entry main: static-CRT wide vs narrow main without signature names") {
    struct Case { const char* file; u8 kind; };
    static const Case cases[] = {
        { "entrymain_wmain_x64.exe", EM_WMAIN },
        { "entrymain_wmain_x86.exe", EM_WMAIN },
        { "basic_x64_o2.exe", EM_MAIN },
        { "basic_x86_o2.exe", EM_MAIN },
    };
    for (const Case& c : cases) {
        Program p;
        if (!open_em(&p, c.file)) continue;
        Analysis a;
        AnalysisOptions opts = {};
        opts.no_default_sigs = true;
        if (!analysis_run(&p, &a, nullptr, &opts)) {
            CHECKF(false, "%s: analysis failed", c.file);
            program_close(&p);
            continue;
        }
        const char* want_name = nullptr;
        const Rva want = map_main(c.file, &want_name);
        EntryMain m;
        const bool found = an_find_main(&a, &m);
        CHECKF(want != RVA_NONE, "%s: no main in map", c.file);
        CHECKF(found && m.rva == want && m.kind == c.kind, "%s (nosigs): %s at %X, want %s at %X",
               c.file, found ? entry_main_name(m.kind) : "-", found ? m.rva : 0, entry_main_name(c.kind), want);
        analysis_free(&a);
        program_close(&p);
    }
}

TEST(entry_main_go, "entry main: Go main.main keeps its symbol name") {
    u8 img_buf[0x2000] = {};
    // _rt0_amd64 at 0x1000: xor eax, eax; ret
    img_buf[0x1000] = 0x31; img_buf[0x1001] = 0xC0; img_buf[0x1002] = 0xC3;
    // main.main at 0x1040: mov eax, 7; ret
    static const u8 go_main[] = { 0xB8, 0x07, 0x00, 0x00, 0x00, 0xC3 };
    memcpy(img_buf + 0x1040, go_main, sizeof(go_main));

    static const Format fmts[] = { FMT_ELF, FMT_PE, FMT_MACHO };
    for (Format fmt : fmts) {
        LoadOptions lo = {};
        lo.format = FMT_RAW;
        lo.arch = ARCH_X64;
        lo.has_base = true;
        lo.base = 0x400000;
        lo.has_entry = true;
        lo.entry = 0x401000;
        lo.no_debug_info = true;
        Program p = {};
        char err[256];
        CHECKF(program_open_buffer(&p, img_buf, sizeof(img_buf), "synth_go", err, sizeof(err), &lo), "open: %s", err);
        if (!p.img.mem) continue;
        p.img.format = fmt;
        p.img.abi = fmt == FMT_PE ? ABI_WIN64 : fmt == FMT_MACHO ? ABI_DARWIN64 : ABI_SYSV64;
        Segment* seg = arena_push_array<Segment>(&p.arena, 1);
        seg[0] = Segment{ 0x1000, 0x1000, 0x1000, 0x1000, SEG_READ | SEG_EXEC | SEG_CODE, ".text", nullptr };
        p.img.segs = seg;
        p.img.seg_count = 1;
        Symbol* syms = arena_push_array<Symbol>(&p.arena, 2);
        syms[0] = { 0x1000, SYM_ENTRY, "entry", "entry" };
        syms[1] = { 0x1040, SYM_DEBUG, "main.main", "main.main" };
        p.syms = syms;
        p.sym_count = 2;

        UserFuncHint hint = { 0x1040, RVA_NONE };
        AnalysisOptions opts = {};
        opts.funcs = &hint;
        opts.func_count = 1;
        opts.no_default_sigs = true;
        Analysis a;
        CHECK(analysis_run(&p, &a, nullptr, &opts));
        EntryMain m;
        CHECK(an_find_main(&a, &m));
        CHECKF(m.rva == 0x1040 && m.kind == EM_MAIN, "go (%s): rva=%X kind=%u", format_name(fmt), m.rva, m.kind);
        const u32 f = an_func_at(&a, 0x1040);
        CHECKF(f != NONE && a.funcs[f].name && !strcmp(a.funcs[f].name, "main.main"),
               "go (%s): main.main name overwritten to %s", format_name(fmt),
               (f != NONE && a.funcs[f].name) ? a.funcs[f].name : "(null)");
        analysis_free(&a);
        program_close(&p);
    }
}

TEST(entry_main_rust, "entry main: Rust std::rt::lang_start wrapper (Win64 + SysV64)") {
    // Win64 PE: `main` passes user fn main (0x1040) in rcx to `_ZN3std2rt10lang_start...` (0x1080).
    {
        u8 img_buf[0x2000] = {};
        static const u8 c_main[] = {
            0x48, 0x83, 0xEC, 0x28,                         // sub rsp, 0x28
            0x4C, 0x8B, 0xC2,                               // mov r8, rdx
            0x48, 0x63, 0xD1,                               // movsxd rdx, ecx
            0x48, 0x8D, 0x0D, 0x2F, 0x00, 0x00, 0x00,       // lea rcx, [rip+0x2F] -> 0x1040
            0xE8, 0x6A, 0x00, 0x00, 0x00,                   // call 0x1080
            0x48, 0x83, 0xC4, 0x28,                         // add rsp, 0x28
            0xC3,                                           // ret
        };
        memcpy(img_buf + 0x1000, c_main, sizeof(c_main));
        img_buf[0x1040] = 0x31; img_buf[0x1041] = 0xC0; img_buf[0x1042] = 0xC3;
        img_buf[0x1080] = 0x31; img_buf[0x1081] = 0xC0; img_buf[0x1082] = 0xC3;

        LoadOptions lo = {};
        lo.format = FMT_RAW; lo.arch = ARCH_X64;
        lo.has_base = true; lo.base = 0x140000000ull;
        lo.has_entry = true; lo.entry = 0x140001000ull;
        lo.no_debug_info = true;
        Program p = {};
        char err[256];
        CHECKF(program_open_buffer(&p, img_buf, sizeof(img_buf), "synth_rust_pe.exe", err, sizeof(err), &lo), "open: %s", err);
        if (p.img.mem) {
            p.img.format = FMT_PE;
            p.img.abi = ABI_WIN64;
            Segment* seg = arena_push_array<Segment>(&p.arena, 1);
            seg[0] = Segment{ 0x1000, 0x1000, 0x1000, 0x1000, SEG_READ | SEG_EXEC | SEG_CODE, ".text", nullptr };
            p.img.segs = seg; p.img.seg_count = 1;
            Symbol* syms = arena_push_array<Symbol>(&p.arena, 2);
            syms[0] = { 0x1000, SYM_FILE, "main", "main" };
            syms[1] = { 0x1080, SYM_FILE, "_ZN3std2rt10lang_start17h1234567890abcdefE", nullptr };
            p.syms = syms; p.sym_count = 2;
            program_demangle_symbols(&p);

            UserFuncHint hint = { 0x1040, RVA_NONE };
            AnalysisOptions opts = {};
            opts.funcs = &hint; opts.func_count = 1; opts.no_default_sigs = true;
            Analysis a;
            CHECK(analysis_run(&p, &a, nullptr, &opts));
            EntryMain m;
            CHECK(an_find_main(&a, &m));
            CHECKF(m.rva == 0x1040 && m.call == 0x1011 && m.kind == EM_MAIN,
                   "rust win64: rva=%X call=%X kind=%u", m.rva, m.call, m.kind);
            analysis_free(&a);
            program_close(&p);
        }
    }
    // SysV64 ELF: `_start` -> `__libc_start_main(c_main)` -> `lang_start(user_main)` in rdi.
    {
        u8 img_buf[0x2000] = {};
        static const u8 start[] = {
            0x48, 0x8D, 0x3D, 0x19, 0x00, 0x00, 0x00,       // lea rdi, [rip+0x19] -> 0x1020
            0xE8, 0x94, 0x00, 0x00, 0x00,                   // call 0x10A0 (__libc_start_main)
            0xF4,                                           // hlt
        };
        static const u8 c_main[] = {
            0x48, 0x8D, 0x3D, 0x39, 0x00, 0x00, 0x00,       // lea rdi, [rip+0x39] -> 0x1060
            0xE8, 0x54, 0x00, 0x00, 0x00,                   // call 0x1080 (lang_start)
            0xC3,
        };
        memcpy(img_buf + 0x1000, start, sizeof(start));
        memcpy(img_buf + 0x1020, c_main, sizeof(c_main));
        img_buf[0x1060] = 0x31; img_buf[0x1061] = 0xC0; img_buf[0x1062] = 0xC3;
        img_buf[0x1080] = 0x31; img_buf[0x1081] = 0xC0; img_buf[0x1082] = 0xC3;
        img_buf[0x10A0] = 0xC3;

        LoadOptions lo = {};
        lo.format = FMT_RAW; lo.arch = ARCH_X64;
        lo.has_base = true; lo.base = 0x400000;
        lo.has_entry = true; lo.entry = 0x401000;
        lo.no_debug_info = true;
        Program p = {};
        char err[256];
        CHECKF(program_open_buffer(&p, img_buf, sizeof(img_buf), "synth_rust.elf", err, sizeof(err), &lo), "open: %s", err);
        if (p.img.mem) {
            p.img.format = FMT_ELF;
            p.img.abi = ABI_SYSV64;
            Segment* seg = arena_push_array<Segment>(&p.arena, 1);
            seg[0] = Segment{ 0x1000, 0x1000, 0x1000, 0x1000, SEG_READ | SEG_EXEC | SEG_CODE, ".text", nullptr };
            p.img.segs = seg; p.img.seg_count = 1;
            Symbol* syms = arena_push_array<Symbol>(&p.arena, 3);
            syms[0] = { 0x1000, SYM_ENTRY, "entry", "entry" };
            syms[1] = { 0x1080, SYM_FILE, "_ZN3std2rt10lang_start17h0000000000000001E", nullptr };
            syms[2] = { 0x10A0, SYM_FILE, "__libc_start_main@plt", "__libc_start_main@plt" };
            p.syms = syms; p.sym_count = 3;
            program_demangle_symbols(&p);

            UserFuncHint hints[2] = { { 0x1020, RVA_NONE }, { 0x1060, RVA_NONE } };
            AnalysisOptions opts = {};
            opts.funcs = hints; opts.func_count = 2; opts.no_default_sigs = true;
            Analysis a;
            CHECK(analysis_run(&p, &a, nullptr, &opts));
            EntryMain m;
            CHECK(an_find_main(&a, &m));
            CHECKF(m.rva == 0x1060 && m.call == 0x1027 && m.kind == EM_MAIN,
                   "rust elf: rva=%X call=%X kind=%u", m.rva, m.call, m.kind);
            const u32 f = an_func_at(&a, 0x1060);
            CHECKF(f != NONE && a.funcs[f].name && !strcmp(a.funcs[f].name, "main"),
                   "rust elf: user main not named main");
            analysis_free(&a);
            program_close(&p);
        }
    }
}

TEST(entry_main_delphi, "entry main: Delphi entry stub (prologue and CODE/DATA sections)") {
    // Case 1: Classic x86 Delphi prologue (`push ebp; mov ebp, esp; add esp, -0x10; mov eax, imm; call InitExe`).
    {
        u8 img_buf[0x3000] = {};
        static const u8 entry[] = {
            0x55,                                           // push ebp
            0x8B, 0xEC,                                     // mov ebp, esp
            0x83, 0xC4, 0xF0,                               // add esp, -0x10
            0xB8, 0x00, 0x20, 0x40, 0x00,                   // mov eax, 0x00402000 (InitTable)
            0xE8, 0x30, 0x00, 0x00, 0x00,                   // call 0x1040 (InitExe)
            0xC9,                                           // leave
            0xC3,                                           // ret
        };
        memcpy(img_buf + 0x1000, entry, sizeof(entry));
        img_buf[0x1040] = 0x31; img_buf[0x1041] = 0xC0; img_buf[0x1042] = 0xC3;

        LoadOptions lo = {};
        lo.format = FMT_RAW; lo.arch = ARCH_X86;
        lo.has_base = true; lo.base = 0x400000;
        lo.has_entry = true; lo.entry = 0x401000;
        lo.no_debug_info = true;
        Program p = {};
        char err[256];
        CHECKF(program_open_buffer(&p, img_buf, sizeof(img_buf), "synth_delphi32.exe", err, sizeof(err), &lo), "open: %s", err);
        if (p.img.mem) {
            p.img.format = FMT_PE;
            p.img.abi = ABI_WIN32;
            Segment* segs = arena_push_array<Segment>(&p.arena, 2);
            segs[0] = Segment{ 0x1000, 0x1000, 0x1000, 0x1000, SEG_READ | SEG_EXEC | SEG_CODE, ".text", nullptr };
            segs[1] = Segment{ 0x2000, 0x1000, 0x2000, 0x1000, SEG_READ | SEG_WRITE | SEG_IDATA, ".data", nullptr };
            p.img.segs = segs; p.img.seg_count = 2;

            AnalysisOptions opts = {};
            opts.no_default_sigs = true;
            Analysis a;
            CHECK(analysis_run(&p, &a, nullptr, &opts));
            EntryMain m;
            CHECK(an_find_main(&a, &m));
            CHECKF(m.rva == 0x1000 && m.kind == EM_MAIN, "delphi prologue: rva=%X kind=%u", m.rva, m.kind);
            const u32 f = an_func_at(&a, 0x1000);
            CHECKF(f != NONE && a.funcs[f].name && !strcmp(a.funcs[f].name, "main"),
                   "delphi prologue: entry not named main");
            analysis_free(&a);
            program_close(&p);
        }
    }
    // Case 2: Delphi PE identified by CODE / DATA sections.
    {
        u8 img_buf[0x3000] = {};
        img_buf[0x1000] = 0x31; img_buf[0x1001] = 0xC0; img_buf[0x1002] = 0xC3;
        LoadOptions lo = {};
        lo.format = FMT_RAW; lo.arch = ARCH_X64;
        lo.has_base = true; lo.base = 0x140000000ull;
        lo.has_entry = true; lo.entry = 0x140001000ull;
        lo.no_debug_info = true;
        Program p = {};
        char err[256];
        CHECKF(program_open_buffer(&p, img_buf, sizeof(img_buf), "synth_delphi64.exe", err, sizeof(err), &lo), "open: %s", err);
        if (p.img.mem) {
            p.img.format = FMT_PE;
            p.img.abi = ABI_WIN64;
            Segment* segs = arena_push_array<Segment>(&p.arena, 2);
            segs[0] = Segment{ 0x1000, 0x1000, 0x1000, 0x1000, SEG_READ | SEG_EXEC | SEG_CODE, "CODE", nullptr };
            segs[1] = Segment{ 0x2000, 0x1000, 0x2000, 0x1000, SEG_READ | SEG_WRITE | SEG_IDATA, "DATA", nullptr };
            p.img.segs = segs; p.img.seg_count = 2;

            AnalysisOptions opts = {};
            opts.no_default_sigs = true;
            Analysis a;
            CHECK(analysis_run(&p, &a, nullptr, &opts));
            EntryMain m;
            CHECK(an_find_main(&a, &m));
            CHECKF(m.rva == 0x1000 && m.kind == EM_MAIN, "delphi CODE/DATA: rva=%X kind=%u", m.rva, m.kind);
            analysis_free(&a);
            program_close(&p);
        }
    }
}

TEST(entry_main_elf_pie_x86, "entry main: x86 ELF PIE _start (GOTOFF lea + unresolved GOT mov)") {
    u8 elf_buf[0x2000];
    for (u32 mode = 0; mode < 2; ++mode) {
        const bool use_got_mov = mode == 1;
        build_x86_pie_elf(elf_buf, sizeof(elf_buf), use_got_mov);
        LoadOptions lo = {};
        lo.no_debug_info = true;
        Program p = {};
        char err[256];
        CHECKF(program_open_buffer(&p, elf_buf, sizeof(elf_buf), use_got_mov ? "pie_got.elf" : "pie_gotoff.elf",
                                   err, sizeof(err), &lo), "open mode %u: %s", mode, err);
        if (!p.img.mem) continue;
        CHECK(p.img.format == FMT_ELF && p.img.arch == ARCH_X86 && !p.img.is_dll);
        CHECK(p.img.elf && p.img.elf->pie && p.img.elf->got == 0x1000);
        // 1. elf_find_main (src/fmt/elf_dyn.cpp) discovered main at RVA 0x400.
        const Symbol* s = program_symbol_named(&p, "main");
        CHECKF(s && s->rva == 0x400, "mode %u: elf_find_main main=%X, want 400", mode, s ? s->rva : 0);

        Analysis a;
        AnalysisOptions opts = {};
        opts.no_default_sigs = true;
        CHECK(analysis_run(&p, &a, nullptr, &opts));
        EntryMain m;
        CHECK(an_find_main(&a, &m));
        CHECKF(m.rva == 0x400 && m.kind == EM_MAIN, "mode %u: an_find_main rva=%X kind=%u", mode, m.rva, m.kind);

        // 2. Simulate unresolved PIC operands (in.target == RVA_NONE) inside _start and re-verify an_find_main.
        const u32 ef = an_func_at(&a, p.img.entry);
        CHECK(ef != NONE);
        if (ef != NONE) {
            const Func& fn = a.funcs[ef];
            for (u32 b = fn.first_block; b < fn.first_block + fn.block_count; ++b) {
                const Block& blk = a.blocks[b];
                for (u32 i = blk.first_insn; i < blk.first_insn + blk.insn_count; ++i)
                    if (a.insns[i].flow != FLOW_CALL) a.insns[i].target = RVA_NONE;
            }
            EntryMain m2;
            CHECK(an_find_main(&a, &m2));
            CHECKF(m2.rva == 0x400 && m2.kind == EM_MAIN, "mode %u (unresolved targets): rva=%X kind=%u",
                   mode, m2.rva, m2.kind);
        }
        analysis_free(&a);
        program_close(&p);
    }
}
