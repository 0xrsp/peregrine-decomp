// Program main behind the startup code (analysis/entry_main.cpp): WinMain / wWinMain / wmain / main for the static and
// the DLL CRT on x64 / x86 (entrymain fixtures), every PE fixture against its map (found where the map has a main,
// never a wrong function), and glibc-style __libc_start_main in the dynamic ELF fixtures (also stripped).
#include "test.h"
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
    static const char* const names[] = { "main", "wmain", "WinMain", "wWinMain" };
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
        analysis_free(&a);
        program_close(&p);
    }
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
