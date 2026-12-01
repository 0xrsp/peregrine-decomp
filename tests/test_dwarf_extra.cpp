// Separate debug files (debuglink / build-id / dSYM), compressed sections through the decompressor hook, and
// mutation fuzzing of the DWARF / CFI / Go readers.
#include "test.h"
#include "dwarf_dump.h"
#include "dbg/dwarf/dwarf.h"
#include "dbg/dwarf/cfi.h"
#include "dbg/dwarf/debugfile.h"
#include "analysis/gopclntab.h"
#include "core/timer.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

TEST(test_debug_files, "dwarf separate debug files") {
    char strip[512], dbg[512], root[512], found[1024];
    fixture_path("dwarf_c_x64_strip.elf", strip, sizeof(strip));
    fixture_path("dwarf_c_x64.debug", dbg, sizeof(dbg));
    fixture_path("debugroot", root, sizeof(root));
    u64 ssize, dsize;
    u8* s = slurp(strip, &ssize);
    u8* d = slurp(dbg, &dsize);
    if (!s || !d) { CHECKF(false, "debug file fixtures missing"); free(s); free(d); return; }
    DwarfSections secs;
    CHECK(dwarf_sections_from_file(&secs, s, ssize, nullptr) && !secs.sec[DWS_INFO].data);
    char link[256];
    u32 crc = 0;
    CHECKF(gnu_debuglink(&secs, link, sizeof(link), &crc) && !strcmp(link, "dwarf_c_x64.debug") &&
           crc == gnu_debuglink_crc32(d, dsize), "debuglink name / crc");
    CHECK(gnu_debuglink_crc32((const u8*)"123456789", 9) == 0xCBF43926u);         // standard check value
    u8 id[64];
    const u32 idlen = elf_build_id(&secs, id, sizeof(id));
    CHECKF(idlen == 20 && id[0] == 0x01 && id[1] == 0x23 && id[19] == 0x67, "build-id (%u bytes)", idlen);
    char p[512];
    CHECK(build_id_debug_path(id, idlen, "/usr/lib/debug", p, sizeof(p)) &&
          !strcmp(p, "/usr/lib/debug/.build-id/01/23456789abcdef0123456789abcdef01234567.debug"));
    CHECK(dsym_debug_path("/out/App", p, sizeof(p)) && !strcmp(p, "/out/App.dSYM/Contents/Resources/DWARF/App"));

    // Build-id tree first, then the debuglink next to the binary.
    CHECKF(debug_file_find(strip, s, ssize, root, found, sizeof(found)) && strstr(found, ".build-id"), "build-id lookup: %s", found);
    CHECKF(debug_file_find(strip, s, ssize, "Z:/nonexistent", found, sizeof(found)) && strstr(found, "dwarf_c_x64.debug") &&
           !strstr(found, ".build-id"), "debuglink lookup: %s", found);

    // The debug file carries the full DWARF (addresses of the stripped binary).
    DwarfSections ds;
    Dwarf dw;
    CHECK(dwarf_sections_from_file(&ds, d, dsize, nullptr) && dwarf_open(&dw, &ds));
    if (dw.cus) {
        CHECK(dw.func_count > 8 && dw.line_count > 50);
        dwarf_free(&dw);
    }
    free(s);
    free(d);
}

// ---- compressed sections ------------------------------------------------------------------------------------

static DwarfSections s_plain;           // the uncompressed original: the fake decompressor copies from it
static u32 s_calls, s_bad_kind;

static bool fake_decompress(u32 kind, const u8* src, u64 src_size, u8* dst, u64 dst_size) {
    ++s_calls;
    if (kind != DWZ_ZLIB || !src || src_size == 0) { ++s_bad_kind; return false; }
    for (const DwSection& sec : s_plain.sec)
        if (sec.data && sec.size == dst_size && sec.addr == 0) {
            memcpy(dst, sec.data, dst_size);
            return true;
        }
    return false;
}

TEST(test_dwarf_compressed, "dwarf compressed sections") {
    char zp[512], pp[512];
    u64 zsize, psize;
    u8* z = slurp(fixture_path("dwarf_c_x64_zlib.elf", zp, sizeof(zp)), &zsize);
    u8* plain = slurp(fixture_path("dwarf_c_x64_o2_d5.elf", pp, sizeof(pp)), &psize);
    if (!z || !plain) { CHECKF(false, "compressed fixtures missing"); free(z); free(plain); return; }
    DwarfSections secs;
    Arena a;
    arena_init(&a, 1 * GiB);
    const DwDecompressFn installed = dwarf_get_decompressor();     // the real zlib / zstd hook: restored at the end
    dwarf_set_decompressor(nullptr);
    CHECK(dwarf_sections_from_file(&secs, z, zsize, &a));
    CHECKF((secs.sec[DWS_INFO].flags & DSF_UNAVAILABLE) && !secs.sec[DWS_INFO].data && strstr(secs.warnings, "compressed"),
           "no decompressor: unavailable");
    CHECK(dwarf_sections_from_file(&s_plain, plain, psize, nullptr));
    dwarf_set_decompressor(fake_decompress);
    CHECK(dwarf_sections_from_file(&secs, z, zsize, &a));
    CHECKF(s_calls >= 5 && s_bad_kind == 0 && (secs.sec[DWS_INFO].flags & DSF_COMPRESSED) && secs.sec[DWS_INFO].data,
           "decompressor called %u times", s_calls);
    Dwarf d, ref;
    CHECK(dwarf_open(&d, &secs) && dwarf_open(&ref, &s_plain));
    CHECKF(d.func_count == ref.func_count && d.line_count == ref.line_count && d.var_count == ref.var_count,
           "decompressed DWARF matches: %u/%u funcs", d.func_count, ref.func_count);
    dwarf_free(&d);
    dwarf_free(&ref);
    dwarf_set_decompressor(installed);
    CHECK(installed != nullptr);
    CHECK(dwarf_sections_from_file(&secs, z, zsize, &a) && secs.sec[DWS_INFO].data &&
          secs.sec[DWS_INFO].size == s_plain.sec[DWS_INFO].size && !memcmp(secs.sec[DWS_INFO].data, s_plain.sec[DWS_INFO].data,
          s_plain.sec[DWS_INFO].size));                    // real zlib decoder: identical bytes
    arena_free(&a);
    free(z);
    free(plain);
}

// ---- fuzzing ------------------------------------------------------------------------------------------------

static u64 xrand(u64* s) {
    *s ^= *s >> 12;
    *s ^= *s << 25;
    *s ^= *s >> 27;
    return *s * 0x2545F4914F6CDD1Dull;
}

static bool read_va(void* user, u64 va, u8* out, u32 n) {
    const u64* f = (const u64*)user;
    return dwarf_file_read_va((const u8*)f[0], f[1], va, out, n);
}

// One full pass over a (mutated) file; false if it crashed.
static bool fuzz_one(const u8* f, u64 size, u32* work) {
    __try {
        DwarfSections secs;
        if (dwarf_sections_from_file(&secs, f, size, nullptr)) {
            Dwarf d;
            if (dwarf_open(&d, &secs)) {
                *work += d.func_count;
                char buf[256];
                for (u32 i = 0; i < d.type_count && i < 64; ++i) dwarf_type_name(&d, i, buf, sizeof(buf));
                DwLine row;
                for (u32 i = 0; i < d.func_count && i < 64; ++i) { dwarf_line_at(&d, d.funcs[i].low, &row); dwarf_func_at(&d, d.funcs[i].low); }
                dwarf_free(&d);
            }
            u64 ctx[2] = { (u64)f, size };
            Cfi c;
            if (cfi_parse(&c, &secs, read_va, ctx)) {
                CfiRow r;
                for (u32 i = 0; i < c.fde_count && i < 64; ++i) {
                    cfi_row_at(&c, c.fdes[i].lo, &r);
                    cfi_row_at(&c, c.fdes[i].hi - 1, &r);
                }
                *work += eh_frame_function_starts(&c, nullptr, 0);
                cfi_free(&c);
            }
        }
        GoPcln g;
        if (gopcln_open_file(&g, f, size)) {
            const char* file;
            u32 line;
            for (u32 i = 0; i < g.func_count && i < 256; ++i) gopcln_line_at(&g, g.funcs[i].entry + 1, &file, &line);
            GoModuledata md;
            if (go_find_moduledata(&g, f, size, &md)) go_type_names(&g, &md, f, size);
            *work += g.func_count;
            gopcln_free(&g);
        }
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

TEST(test_dwarf_fuzz, "dwarf / cfi / go fuzz") {
    static const char* const files[] = { "dwarf_c_x64_o2_d5.elf", "dwarf_c_x86_o1_d2.elf", "dwarf_cpp_x64_o2_d5.elf",
                                         "dwarf_cpp_x64_o0_d4_tu.elf", "dwarf_c_x64_o0_d5_dw64.elf", "dwarf_c_macho.o",
                                         "dwarf_c_pe64.exe", "go_linux_386.elf" };
    char senv[32] = {};
    u64 seed = GetEnvironmentVariableA("PG_DWARF_FUZZ_SEED", senv, sizeof(senv)) ? strtoull(senv, nullptr, 10) : 0x5EED1234ABCDull;
    u32 runs = 0, crashes = 0, work = 0;
    const f64 t0 = timer_now();
    for (const char* name : files) {
        char path[512];
        u64 size;
        u8* f = slurp(fixture_path(name, path, sizeof(path)), &size);
        if (!f) continue;
        // Mutations target the parsed sections (plus the container headers now and then).
        DwarfSections secs;
        dwarf_sections_from_file(&secs, f, size, nullptr);
        u64 lo[DWS_COUNT], len[DWS_COUNT];
        u32 nsec = 0;
        for (u32 i = 0; i < DWS_COUNT; ++i)
            if (secs.sec[i].data && secs.sec[i].size && i != DWS_TEXT) {
                lo[nsec] = (u64)(secs.sec[i].data - f);
                len[nsec++] = secs.sec[i].size;
            }
        const bool big = size > (1u << 20);
        // PG_DWARF_FUZZ=<n> sets the iterations per file for a long run.
        char env[32] = {};
        const u32 long_run = GetEnvironmentVariableA("PG_DWARF_FUZZ", env, sizeof(env)) ? (u32)strtoul(env, nullptr, 10) : 0;
        const u32 iters = long_run ? long_run : big ? 40 : 250;
        u8* m = (u8*)malloc(size);
        for (u32 it = 0; it < iters; ++it) {
            memcpy(m, f, size);
            const u32 nmut = 1 + (u32)(xrand(&seed) % 12);
            for (u32 k = 0; k < nmut; ++k) {
                u64 at;
                if (nsec && xrand(&seed) % 8) {
                    const u32 s = (u32)(xrand(&seed) % nsec);
                    at = lo[s] + xrand(&seed) % len[s];
                } else {
                    at = xrand(&seed) % (size < 512 ? size : 512);
                }
                static const u8 vals[] = { 0, 0xFF, 0x7F, 0x80, 1, 0x40 };
                m[at] = (xrand(&seed) & 1) ? (u8)xrand(&seed) : vals[xrand(&seed) % sizeof(vals)];
            }
            u64 msize = size;
            if (xrand(&seed) % 16 == 0) msize = 1 + xrand(&seed) % size;
            ++runs;
            if (!fuzz_one(m, msize, &work)) {
                ++crashes;
                char out[600];
                snprintf(out, sizeof(out), "%s.crash%u", path, it);
                FILE* cf = fopen(out, "wb");
                if (cf) { fwrite(m, 1, (size_t)msize, cf); fclose(cf); }
                printf("  crash: %s iteration %u (saved %s)\n", name, it, out);
            }
        }
        free(m);
        free(f);
    }
    CHECKF(runs > 1000 && crashes == 0, "%u crashes in %u runs", crashes, runs);
    if (g_verbose) printf("  %u mutated inputs, %.1f ms each\n", runs, (timer_now() - t0) * 1000.0 / (runs ? runs : 1));
}
