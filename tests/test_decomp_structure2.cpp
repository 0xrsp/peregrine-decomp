// Structuring checks, round two (tests/fixtures/structure2.c): shared return tails copied to their jumps, statements
// sunk into if arms (joins), an endless loop's exits as breaks, a count loop as do-while, a dense jump-table switch
// grouped by target with a default.
#include "test.h"
#include "decomp/decomp.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>

namespace {
struct S2File {
    Program p;
    Analysis a;
    MapFile map;
    bool ok, has_map;
};

bool s2_open(S2File* d, const char* path, const char* map_path) {
    memset(d, 0, sizeof(*d));
    wchar_t w[1024];
    MultiByteToWideChar(CP_UTF8, 0, path, -1, w, 1024);
    char err[256];
    if (!program_open(&d->p, w, err, sizeof(err))) return false;
    if (!analysis_run(&d->p, &d->a, nullptr)) { program_close(&d->p); return false; }
    d->has_map = map_path && map_load(&d->map, map_path);
    d->ok = true;
    return true;
}

void s2_close(S2File* d) {
    if (!d->ok) return;
    if (d->has_map) map_free(&d->map);
    analysis_free(&d->a);
    program_close(&d->p);
}

// C text of the function named `name` (map lookup) with the default options, or false.
bool s2_text(S2File* f, Decompiler* d, const char* name, Vec<char>* text) {
    const Rva rva = map_find(&f->map, name);
    const u32 fi = rva == RVA_NONE ? NONE : an_func_at(&f->a, rva);
    CHECKF(fi != NONE, "%s: %s not found", f->p.path, name);
    if (fi == NONE) return false;
    DecompOut out = {};
    const bool ok = decomp_function(d, fi, 0, &out);
    CHECKF(ok, "%s: %s failed to decompile", f->p.path, name);
    if (ok) decomp_join(&out, text);
    decomp_out_free(&out);
    if (ok && g_verbose) printf("---- %s\n%s", name, text->data);
    return ok;
}

bool s2_has(const Vec<char>& t, const char* s) { return t.count && strstr(t.data, s) != nullptr; }

u32 s2_count_of(const Vec<char>& t, const char* s) {
    u32 n = 0;
    for (const char* p = t.count ? t.data : nullptr; p && (p = strstr(p, s)) != nullptr; p += strlen(s)) ++n;
    return n;
}
}  // namespace

TEST(test_decomp_structure2, "decomp structuring: tails, joins, loop shapes, switch defaults") {
    static const char* const files[] = { "structure2_x64_o2", "structure2_x86_o2" };
    for (const char* base : files) {
        char exe[512], map[512], tmp[256];
        snprintf(tmp, sizeof(tmp), "%s.exe", base);
        fixture_path(tmp, exe, sizeof(exe));
        snprintf(tmp, sizeof(tmp), "%s.map", base);
        fixture_path(tmp, map, sizeof(map));
        S2File f;
        if (!s2_open(&f, exe, map) || !f.has_map) { CHECKF(false, "cannot open %s", exe); s2_close(&f); continue; }
        Decompiler d;
        CHECK(decomp_init(&d, &f.a, nullptr));
        Vec<char> t = {};
        static const char* const funcs[] = { "s2_retail", "s2_sink", "s2_endless", "s2_count", "s2_dense" };
        for (const char* fn : funcs)
            if (s2_text(&f, &d, fn, &t)) CHECKF(!s2_has(t, "goto ") && !s2_has(t, "\nloc_"), "%s %s: gotos left", base, fn);
        // the cleanup tail (three statements and a return) at each of its jumps
        if (s2_text(&f, &d, "s2_retail", &t)) CHECKF(s2_count_of(t, "g_s2 += b;") == 3, "%s s2_retail: tail not copied", base);
        // test before the decrement: do { } while (--n != 0)
        if (s2_text(&f, &d, "s2_count", &t))
            CHECKF(s2_has(t, "do {") && s2_has(t, "} while (--") && !s2_has(t, "for (;;)"), "%s s2_count: no count do-while", base);
        // a two-level byte table: the targets' indexes as case groups, the dominating one as the default
        if (s2_text(&f, &d, "s2_dense", &t)) {
            CHECKF(s2_has(t, "switch (") && s2_has(t, "default: // 1, 2, 4..7, 9..13, 15..18, 20..22"), "%s s2_dense: no default", base);
            CHECKF(s2_has(t, "case 14:") && s2_has(t, "case 23:") && !s2_has(t, "case 4:") && !s2_has(t, "case 22:"),
                   "%s s2_dense: case groups", base);
        }
        vec_free(&t);
        decomp_free(&d);
        s2_close(&f);
    }
}
