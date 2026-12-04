// Program main behind the startup code (analysis/entry_main.cpp): WinMain / wWinMain / wmain / main for the static and
// the DLL CRT on x64 / x86 (entrymain fixtures), every PE fixture against its map (found where the map has a main,
// never a wrong function), and glibc-style __libc_start_main in the dynamic ELF fixtures (also stripped).
#include "test.h"
#include "db/db_types.h"
#include "decomp/decomp.h"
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
