// Structuring checks on tests/fixtures/structure.c: control-flow shapes that used to print as gotos (multi-exit loops,
// conditions leaving a loop, compare-tree switches, shared cleanup tails, nested conditions) print without them.
#include "test.h"
#include "decomp/decomp.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>

namespace {
struct StFile {
    Program p;
    Analysis a;
    MapFile map;
    bool ok, has_map;
};

bool st_open(StFile* d, const char* path, const char* map_path) {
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

void st_close(StFile* d) {
    if (!d->ok) return;
    if (d->has_map) map_free(&d->map);
    analysis_free(&d->a);
    program_close(&d->p);
}

// C text of the function named `name` (map lookup) with the default options, or false.
bool st_text(StFile* f, Decompiler* d, const char* name, Vec<char>* text) {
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

bool st_has(const Vec<char>& t, const char* s) { return t.count && strstr(t.data, s) != nullptr; }
}  // namespace

TEST(test_decomp_structure, "decomp structuring (fewer gotos)") {
    static const char* const files[] = { "structure_x64_o2", "structure_x86_o2" };
    for (const char* base : files) {
        char exe[512], map[512], tmp[256];
        snprintf(tmp, sizeof(tmp), "%s.exe", base);
        fixture_path(tmp, exe, sizeof(exe));
        snprintf(tmp, sizeof(tmp), "%s.map", base);
        fixture_path(tmp, map, sizeof(map));
        StFile f;
        if (!st_open(&f, exe, map) || !f.has_map) { CHECKF(false, "cannot open %s", exe); st_close(&f); continue; }
        Decompiler d;
        CHECK(decomp_init(&d, &f.a, nullptr));
        Vec<char> t = {};
        // every shape: no goto left
        static const char* const funcs[] = { "st_find", "st_breaks", "st_scan", "st_kind", "st_cleanup", "st_nested", "st_mid" };
        for (const char* fn : funcs)
            if (st_text(&f, &d, fn, &t)) CHECKF(!st_has(t, "goto "), "%s %s: gotos left", base, fn);
        // a loop that the order puts in one piece, its exit tests inside: a loop statement, no label
        if (st_text(&f, &d, "st_scan", &t)) CHECKF((st_has(t, "for (") || st_has(t, "while (")) && !st_has(t, "\nloc_"), "%s st_scan: no loop", base);
        if (st_text(&f, &d, "st_mid", &t)) CHECKF(st_has(t, "for (;;)") && st_has(t, "break;"), "%s st_mid: no loop with break", base);
        // a sparse switch lowered to a compare tree prints as a switch with its shared cases and the fall-through
        if (st_text(&f, &d, "st_kind", &t)) {
            CHECKF(st_has(t, "switch (c)"), "%s st_kind: no switch", base);
            CHECKF(st_has(t, "case 3000:") && st_has(t, "case -5:") && st_has(t, "case 0x1D4C0:"), "%s st_kind: case values", base);
            CHECKF(st_has(t, "default:") && st_has(t, "g_st++"), "%s st_kind: default / fall-through", base);
        }
        // nested conditions with one action: one && condition
        if (st_text(&f, &d, "st_nested", &t)) CHECKF(st_has(t, "a > 0 && "), "%s st_nested: no && condition", base);
        // shared cleanup tails: nested ifs, no labels
        if (st_text(&f, &d, "st_cleanup", &t)) CHECKF(!st_has(t, "\nloc_"), "%s st_cleanup: labels left", base);
        vec_free(&t);
        decomp_free(&d);
        st_close(&f);
    }
}
