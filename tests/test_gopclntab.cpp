// Go pclntab: handcrafted tables for every layout (1.2 / 1.16 / 1.18 / 1.20+) and real Go binaries (built when a
// Go toolchain exists) checked against llvm-nm.
#include "test.h"
#include "dwarf_dump.h"
#include "analysis/gopclntab.h"
#include "dbg/dwarf/dwarf.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {
struct W {
    u8 b[2048];
    u32 n;
};
}  // namespace
static void put(W* w, const void* p, u32 len) { memcpy(w->b + w->n, p, len); w->n += len; }
static void put8(W* w, u8 v) { put(w, &v, 1); }
static void put32(W* w, u32 v) { put(w, &v, 4); }
static void putp(W* w, u64 v, u32 ps) { put(w, &v, ps); }
static void patchp(W* w, u32 at, u64 v, u32 ps) { memcpy(w->b + at, &v, ps); }
static void align(W* w, u32 a) { while (w->n % a) put8(w, 0); }

// Two functions: main.a [0x401000, 0x401020) a.go line 10 (11 from +0x10); main.b [0x401020, 0x401050) b.go line 20.
static const u64 TEXT = 0x401000;

static u32 build(W* w, u8 ver, u32 ps) {
    *w = {};
    const u32 magic = ver == GOPCLN_12 ? 0xFFFFFFFB : ver == GOPCLN_116 ? 0xFFFFFFFA : ver == GOPCLN_118 ? 0xFFFFFFF0 : 0xFFFFFFF1;
    put32(w, magic);
    put8(w, 0); put8(w, 0); put8(w, 1); put8(w, (u8)ps);
    const u8 pcln_a[] = { 22, 0x10, 2, 0x10, 0 }, pcfile_a12[] = { 4, 0x20, 0 }, pcfile_a[] = { 2, 0x20, 0 };
    const u8 pcln_b[] = { 42, 0x30, 0 }, pcfile_b12[] = { 6, 0x30, 0 }, pcfile_b[] = { 2, 0x30, 0 };
    if (ver == GOPCLN_12) {
        putp(w, 2, ps);
        const u32 ft = w->n;
        for (u32 i = 0; i < 5; ++i) putp(w, 0, ps);            // 2 x {entry, funcoff} + end
        const u32 filetab_at = w->n;
        put32(w, 0);
        // names, files, pc tables (offsets from the table start)
        const u32 na = w->n; put(w, "main.a", 7);
        const u32 nb = w->n; put(w, "main.b", 7);
        const u32 fa = w->n; put(w, "a.go", 5);
        const u32 fb = w->n; put(w, "b.go", 5);
        align(w, 4);
        const u32 filetab = w->n; put32(w, 3); put32(w, fa); put32(w, fb);
        const u32 la = w->n; put(w, pcln_a, 5);
        const u32 pa = w->n; put(w, pcfile_a12, 3);
        const u32 lb = w->n; put(w, pcln_b, 3);
        const u32 pb = w->n; put(w, pcfile_b12, 3);
        align(w, ps);
        const u32 fna = w->n;
        putp(w, TEXT, ps); put32(w, na); put32(w, 0); put32(w, 8); put32(w, 0); put32(w, pa); put32(w, la); put32(w, 0); put32(w, 0);
        align(w, ps);
        const u32 fnb = w->n;
        putp(w, TEXT + 0x20, ps); put32(w, nb); put32(w, 0); put32(w, 8); put32(w, 0); put32(w, pb); put32(w, lb); put32(w, 0); put32(w, 0);
        patchp(w, ft, TEXT, ps); patchp(w, ft + ps, fna, ps);
        patchp(w, ft + 2 * ps, TEXT + 0x20, ps); patchp(w, ft + 3 * ps, fnb, ps);
        patchp(w, ft + 4 * ps, TEXT + 0x50, ps);
        memcpy(w->b + filetab_at, &filetab, 4);
        return w->n;
    }
    putp(w, 2, ps);                                           // nfunc
    putp(w, 2, ps);                                           // nfiles
    if (ver >= GOPCLN_118) putp(w, TEXT, ps);                 // textStart
    const u32 offs = w->n;
    for (u32 i = 0; i < 5; ++i) putp(w, 0, ps);               // funcname, cu, filetab, pctab, pcln offsets
    const u32 funcname = w->n; put(w, "main.a", 7); put(w, "main.b", 7);
    align(w, 4);
    const u32 cu = w->n; put32(w, 0); put32(w, 5);
    const u32 filetab = w->n; put(w, "a.go", 5); put(w, "b.go", 5);
    const u32 pctab = w->n; put8(w, 0);
    const u32 la = w->n - pctab; put(w, pcln_a, 5);
    const u32 pa = w->n - pctab; put(w, pcfile_a, 3);
    const u32 lb = w->n - pctab; put(w, pcln_b, 3);
    const u32 pb = w->n - pctab; put(w, pcfile_b, 3);
    align(w, ps);
    const u32 pcln = w->n;
    const bool rel = ver >= GOPCLN_118;
    const u32 es = rel ? 4 : ps;
    for (u32 i = 0; i < 5; ++i) putp(w, 0, es);
    align(w, 4);
    u32 fo[2];
    for (u32 k = 0; k < 2; ++k) {
        fo[k] = w->n - pcln;
        if (rel) put32(w, k * 0x20); else putp(w, TEXT + k * 0x20, ps);
        put32(w, k * 7); put32(w, 0); put32(w, 0); put32(w, 0);
        put32(w, k ? pb : pa); put32(w, k ? lb : la); put32(w, 0);
        put32(w, k);                                           // cuOffset: one CU per function here
        if (ver >= GOPCLN_120) put32(w, k ? 19 : 9);           // startLine
        put32(w, 0);                                           // funcID, flag, pad, nfuncdata
    }
    patchp(w, pcln, rel ? 0 : TEXT, es); patchp(w, pcln + es, fo[0], es);
    patchp(w, pcln + 2 * es, rel ? 0x20 : TEXT + 0x20, es); patchp(w, pcln + 3 * es, fo[1], es);
    patchp(w, pcln + 4 * es, rel ? 0x50 : TEXT + 0x50, es);
    patchp(w, offs, funcname, ps); patchp(w, offs + ps, cu, ps); patchp(w, offs + 2 * ps, filetab, ps);
    patchp(w, offs + 3 * ps, pctab, ps); patchp(w, offs + 4 * ps, pcln, ps);
    return w->n;
}

TEST(test_gopclntab_layouts, "go pclntab layouts") {
    static const u8 vers[] = { GOPCLN_12, GOPCLN_116, GOPCLN_118, GOPCLN_120 };
    for (u8 ver : vers) {
        for (u32 ps = 4; ps <= 8; ps += 4) {
            W* w = (W*)calloc(1, sizeof(W));
            const u32 n = build(w, ver, ps);
            u8 big[4096] = {};
            memcpy(big + 100, w->b, n);                        // find it inside other bytes
            CHECKF(gopcln_find(big, sizeof(big)) == 100, "v%u/%u: find", ver, ps);
            GoPcln g;
            const bool ok = gopcln_parse(&g, w->b, n, 0x500000, TEXT);
            CHECKF(ok && g.version == ver && g.func_count == 2, "v%u/%u: parse", ver, ps);
            if (ok && g.func_count == 2) {
                const GoFunc* a = &g.funcs[0];
                const GoFunc* b = &g.funcs[1];
                CHECKF(a->entry == TEXT && a->end == TEXT + 0x20 && !strcmp(gopcln_str(&g, a->name), "main.a") &&
                       !strcmp(gopcln_str(&g, a->file), "a.go") && a->line == 10, "v%u/%u: main.a", ver, ps);
                CHECKF(b->entry == TEXT + 0x20 && b->end == TEXT + 0x50 && !strcmp(gopcln_str(&g, b->name), "main.b") &&
                       !strcmp(gopcln_str(&g, b->file), "b.go") && b->line == 20, "v%u/%u: main.b", ver, ps);
                const char* file = nullptr;
                u32 line = 0;
                CHECKF(gopcln_line_at(&g, TEXT + 0x18, &file, &line) && line == 11 && !strcmp(file, "a.go"), "v%u/%u: line", ver, ps);
                CHECKF(gopcln_func_at(&g, TEXT + 0x4F) == b && !gopcln_func_at(&g, TEXT + 0x50), "v%u/%u: func_at", ver, ps);
                CHECKF(ver != GOPCLN_120 || (a->start_line == 9 && b->start_line == 19), "v%u/%u: start line", ver, ps);
            }
            gopcln_free(&g);
            // Truncations never crash and never return garbage counts.
            for (u32 cut = 0; cut < n; cut += 3) {
                GoPcln t;
                if (gopcln_parse(&t, w->b, cut, 0, TEXT)) { CHECK(t.func_count <= 2); gopcln_free(&t); }
            }
            free(w);
        }
    }
}

static const char* const GO_FIXTURES[] = { "go_linux_amd64.elf", "go_linux_386.elf", "go_windows_amd64.exe" };

TEST(test_gopclntab_binaries, "go pclntab binaries") {
    u32 tested = 0;
    for (const char* name : GO_FIXTURES) {
        char path[512], npath[600];
        u64 size;
        u8* file = slurp(fixture_path(name, path, sizeof(path)), &size);
        if (!file) continue;                                   // no Go toolchain at build time
        ++tested;
        GoPcln g;
        if (!gopcln_open_file(&g, file, size)) { CHECKF(false, "%s: no pclntab", name); free(file); continue; }
        Dump nm = {};
        snprintf(npath, sizeof(npath), "%s.nm.txt", path);
        dump_nm(&nm, npath);
        u32 matched = 0;
        for (u32 i = 0; i < g.func_count; ++i) {
            char abi0[300];                                  // assembly functions: "name.abi0" in the symbol table
            snprintf(abi0, sizeof(abi0), "%s.abi0", gopcln_str(&g, g.funcs[i].name));
            const DumpSym* s = dump_sym(&nm, gopcln_str(&g, g.funcs[i].name));
            if (!s || s->addr != g.funcs[i].entry) s = dump_sym(&nm, abi0);
            if (s && s->addr == g.funcs[i].entry) ++matched;
            else if (g_verbose && i < 4000) printf("    %s: %s at 0x%llx not in nm\n", name, gopcln_str(&g, g.funcs[i].name), (unsigned long long)g.funcs[i].entry);
        }
        CHECKF(g.func_count > 500 && matched * 100 >= g.func_count * 99, "%s: %u of %u functions match nm", name, matched, g.func_count);
        u32 fib = ~0u;
        for (u32 i = 0; i < g.func_count; ++i)
            if (!strcmp(gopcln_str(&g, g.funcs[i].name), "main.fib")) fib = i;
        CHECKF(fib != ~0u && strstr(gopcln_str(&g, g.funcs[fib].file), "go_hello.go") && g.funcs[fib].line == 15,
               "%s: main.fib at go_hello.go:15", name);
        const char* f = nullptr;
        u32 line = 0;
        CHECKF(fib != ~0u && gopcln_line_at(&g, g.funcs[fib].entry + 4, &f, &line) && line >= 15 && line <= 19, "%s: line_at", name);
        GoModuledata md;
        CHECKF(go_find_moduledata(&g, file, size, &md) && md.text <= md.minpc && md.etext >= md.maxpc - 64, "%s: moduledata", name);
        const u32 nt = md.types ? go_type_names(&g, &md, file, size) : 0;
        bool has_counter = false;
        for (u32 i = 0; i < nt; ++i) has_counter |= strstr(gopcln_str(&g, g.type_names[i]), "main.counter") != nullptr;
        // Typelinks are empty since Go 1.26 (types are found through the .go.type range instead).
        CHECKF(md.ntypelinks == 0 || nt > 10, "%s: %u type names", name, nt);
        CHECKF(md.types && md.etypes > md.types, "%s: types range", name);
        if (g_verbose) printf("  %s: Go pclntab v%u, %u funcs, %u types (main.counter %d), %.2f ms\n", name, g.version,
                              g.func_count, nt, has_counter, g.parse_ms);
        dump_free(&nm);
        gopcln_free(&g);
        free(file);
    }
    if (!tested) printf("  (no Go fixtures: Go toolchain not found at build time)\n");
}

// Go's own DWARF (gc compiler output, decompressed copy) through the DWARF reader: every subprogram with code must
// match a pclntab function, and parsing a ~1 MB .debug_info must be fast.
TEST(test_go_dwarf, "go binary dwarf") {
    char path[512];
    u64 size;
    u8* file = slurp(fixture_path("go_linux_amd64_plain.elf", path, sizeof(path)), &size);
    if (!file) { printf("  (no Go fixture)\n"); return; }
    DwarfSections secs;
    Dwarf d;
    GoPcln g;
    CHECK(dwarf_sections_from_file(&secs, file, size, nullptr) && gopcln_open_file(&g, file, size));
    if (dwarf_open(&d, &secs)) {
        u32 with_pc = 0, matched = 0;
        for (u32 i = 0; i < d.func_count; ++i) {
            const DwFunc* f = &d.funcs[i];
            if (!(f->flags & DWF_HAS_PC) || (f->flags & DWF_INLINED)) continue;
            ++with_pc;
            const GoFunc* gf = gopcln_func_at(&g, f->low);
            matched += gf && gf->entry == f->low && !strcmp(gopcln_str(&g, gf->name), dwarf_str(&d, f->name));
        }
        CHECKF(with_pc > 1000 && matched * 100 >= with_pc * 99, "go dwarf: %u of %u functions match pclntab", matched, with_pc);
        CHECKF(d.line_count > 10000 && d.warnings[0] == 0, "go dwarf: %u rows, warnings: %s", d.line_count, d.warnings);
        printf("  go dwarf: %u units, %u DIEs, %u funcs, %u types, %u line rows in %.1f ms\n", d.stats.units, d.stats.dies,
               d.func_count, d.type_count, d.line_count, d.stats.parse_ms);
        dwarf_free(&d);
    } else {
        CHECKF(false, "go dwarf: not parsed");
    }
    gopcln_free(&g);
    free(file);
}