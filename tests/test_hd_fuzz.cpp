// More mutation-fuzz targets (docs/MANAGED.md §2.10 / §5, docs/notes/mg-harden.md): every parser that had no target
// seeded from a real fixture gets one here. Two run bodies:
//  - hd_run_all: the default body (open + analyse + format + every provider) plus every member of every container
//    extracted, and one level of nested containers listed and extracted (CFB chains, cabinets, solid blocks ...).
//  - focused targets (large seeds from the corpus: PyInstaller, Inno, Nuitka ...): the harness mutates mostly the first
//    pages, which on these is the native stub. The run also flips bytes derived from a hash of the input inside the
//    payload head and the file tail (cookies / trailers), so a saved failing input reproduces exactly.
// Raw decoders (bzip2, brotli) get targets of their own so long runs reach them too.
#include "test.h"
#include "managed_fixtures.h"
#include "managed_fixtures_b.h"
#include "core/brotli.h"
#include "core/bzip2.h"
#include "core/decompress.h"
#include "fmt/container.h"
#include "fmt/ct.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

u8* test_read_fixture(const char* name, u64* size);     // tests/test_decompress.cpp

namespace {

// Every container of the buffer: list, extract every member (budget 256 MiB), list + extract nested containers.
void hd_extract_all(const u8* d, u64 n) {
    Arena a;
    if (!arena_init(&a, 8 * GiB)) return;
    CtBudget b = {};
    b.cap = 256 * MiB;
    const bool mine = ct_budget_begin(&b);
    ContainerList lists[8];
    const u32 nl = ct_lists_of(d, n, &a, lists, ARRAY_COUNT(lists));
    u32 nested = 0;
    for (u32 i = 0; i < nl; ++i)
        for (u32 k = 0; k < lists[i].count && k < 600; ++k) {
            const u8* m = nullptr;
            u64 mn = 0;
            char err[256];
            if (!container_extract(&lists[i], k, &a, 64 * MiB, &m, &mn, err, sizeof(err))) continue;
            if (!(lists[i].entries[k].flags & CE_CONTAINER) || nested >= 4) continue;
            ++nested;
            ContainerList inner[4];
            const u32 ni = ct_lists_of(m, mn, &a, inner, ARRAY_COUNT(inner));
            for (u32 j = 0; j < ni; ++j)
                for (u32 e = 0; e < inner[j].count && e < 100; ++e) {
                    const u8* x = nullptr;
                    u64 xn = 0;
                    container_extract(&inner[j], e, &a, 16 * MiB, &x, &xn, err, sizeof(err));
                }
        }
    if (mine) ct_budget_end(&b);
    arena_free(&a);
}

void hd_run_all(const u8* d, u64 n) {
    fuzz_default_run(d, n);
    hd_extract_all(d, n);
}

// ---- seeds ----

u8* hd_mgfx(const char* rel, u64* size) {
    char path[1024];
    return mgfx_read(mgfx_path(rel, path, sizeof(path)), size);
}

u8* hd_mfb(const char* rel, u64* size) {
    char path[1024];
    if (!mfb_fixture_path(rel, path, sizeof(path))) return nullptr;
    return mgfx_read(path, size);
}

// ---- focused mutations for large seeds ----

struct HdFocus {
    u64 head;                   // payload start (first container's offset), ~0 = unknown
    bool init;
};

u64 hd_hash(const u8* d, u64 n) {
    u64 h = 0xCBF29CE484222325ull ^ n;
    u64 i = 0;
    for (; i + 8 <= n; i += 8) {
        u64 w;
        memcpy(&w, d + i, 8);
        h = (h ^ w) * 0x100000001B3ull;
        h ^= h >> 29;
    }
    for (; i < n; ++i) h = (h ^ d[i]) * 0x100000001B3ull;
    return h;
}

u64 hd_rand(u64* s) {
    *s ^= *s >> 12;
    *s ^= *s << 25;
    *s ^= *s >> 27;
    return *s * 0x2545F4914F6CDD1Dull;
}

void hd_focus_init(HdFocus* f, const u8* seed, u64 n) {
    if (f->init) return;
    f->init = true;
    f->head = ~0ull;
    Arena a;
    if (!arena_init(&a, 8 * GiB)) return;
    ContainerList l[4];
    if (ct_lists_of(seed, n, &a, l, ARRAY_COUNT(l))) f->head = l[0].offset;
    arena_free(&a);
}

// Copies the input, flips 1-8 bytes in the payload's first 64 KiB or the last 4 KiB, runs hd_run_all on the copy.
void hd_focus_run(HdFocus* f, const u8* d, u64 n) {
    u8* b = (u8*)malloc(n ? n : 1);
    if (!b) return;
    memcpy(b, d, n);
    u64 rng = hd_hash(d, n) | 1;
    const u32 k = 1 + (u32)(hd_rand(&rng) % 8);
    for (u32 i = 0; i < k && n; ++i) {
        u64 at;
        if (f->head != ~0ull && f->head < n && hd_rand(&rng) % 3) {
            const u64 win = n - f->head < 65536 ? n - f->head : 65536;
            at = f->head + hd_rand(&rng) % win;
        } else {
            const u64 win = n < 4096 ? n : 4096;
            at = n - 1 - hd_rand(&rng) % win;
        }
        b[at] = (u8)hd_rand(&rng);
    }
    // Replaying a saved input: HD_FOCUS_DUMP=<file> writes the bytes the body actually sees (for the CLI).
    char dump[1024];
    if (GetEnvironmentVariableA("HD_FOCUS_DUMP", dump, sizeof(dump)) - 1u < sizeof(dump) - 1) {
        if (FILE* f = fopen(dump, "wb")) { fwrite(b, 1, (size_t)n, f); fclose(f); }
        free(b);
        return;
    }
    hd_run_all(b, n);
    free(b);
}

#define HD_FOCUS_TARGET(var, label, rel)                                            \
    HdFocus var##_f;                                                                \
    u8* var##_seed(u64* size) {                                                     \
        u8* d = hd_mfb(rel, size);                                                  \
        if (d) hd_focus_init(&var##_f, d, *size);                                   \
        return d;                                                                   \
    }                                                                               \
    void var##_run(const u8* d, u64 n) { hd_focus_run(&var##_f, d, n); }            \
    FUZZ_TARGET_LONG(var, label, var##_seed, var##_run)

#define HD_TARGET(var, label, seed_expr, run)                                       \
    u8* var##_seed(u64* size) { return seed_expr; }                                 \
    FUZZ_TARGET(var, label, var##_seed, run)

// ---- raw decoders ----

u8* seed_bz2(u64* size) { return test_read_fixture("vec_mg_big.bz2", size); }
void run_bz2(const u8* d, u64 n) {
    DecBuf out = {};
    bzip2_decode(d, n, 64 * MiB, &out);
    dec_free(&out);
    u64 used = 0;
    bzip2_decode_nsis(d, n, 64 * MiB, &out, &used);
    dec_free(&out);
}
u8* seed_nsis_bz2(u64* size) { return test_read_fixture("vec_mg_nsis3_solid.bin", size); }
void run_nsis_bz2(const u8* d, u64 n) {
    DecBuf out = {};
    u64 used = 0;
    bzip2_decode_nsis(d, n, 64 * MiB, &out, &used);
    dec_free(&out);
}
u8* seed_brotli(u64* size) { return test_read_fixture("vec_mg_craft_dict.br", size); }
void run_brotli(const u8* d, u64 n) {
    DecBuf out = {};
    u64 used = 0;
    brotli_decode(d, n, 64 * MiB, &out, &used);
    dec_free(&out);
}

}  // namespace

FUZZ_TARGET(s_hd_bz2, "Hd bzip2 stream", seed_bz2, run_bz2);
FUZZ_TARGET(s_hd_nsis_bz2, "Hd bzip2 NSIS variant (solid)", seed_nsis_bz2, run_nsis_bz2);
FUZZ_TARGET(s_hd_brotli, "Hd brotli stream", seed_brotli, run_brotli);

namespace {

// ---- containers / installers from committed fixtures ----

HD_TARGET(s_hd_cab_lzx21, "Hd CAB LZX (21-bit window)", hd_mfb("cab/cab_lzx21.cab", size), hd_run_all);
HD_TARGET(s_hd_cab_lzx15, "Hd CAB LZX (15-bit window)", hd_mfb("cab/cab_lzx15.cab", size), hd_run_all);
HD_TARGET(s_hd_cab_mszip, "Hd CAB MSZIP", hd_mfb("cab/cab_mszip.cab", size), hd_run_all);
HD_TARGET(s_hd_msi_lzx, "Hd MSI (LZX cabinet)", hd_mfb("msi/msi_lzx.msi", size), hd_run_all);
HD_TARGET(s_hd_msm, "Hd MSM merge module", hd_mfb("msi/PgModule.msm", size), hd_run_all);
HD_TARGET(s_hd_msp, "Hd MSP patch (CFB storages)", hd_mfb("msi_mg/pg_patch.msp", size), hd_run_all);
HD_TARGET(s_hd_iexpress, "Hd IExpress (CAB in a PE resource)", hd_mfb("msi_mg/pg_iexpress.exe", size), hd_run_all);
HD_TARGET(s_hd_nsis_bz, "Hd NSIS 3.11 bzip2", hd_mfb("nsis/nsis311u_bzip2.exe", size), hd_run_all);
HD_TARGET(s_hd_nsis_bzs, "Hd NSIS 2.46 bzip2 solid", hd_mfb("nsis/nsis246_bzip2_solid.exe", size), hd_run_all);
HD_TARGET(s_hd_nsis_zs, "Hd NSIS 3.11 ANSI zlib solid", hd_mfb("nsis/nsis311a_zlib_solid.exe", size), hd_run_all);
HD_TARGET(s_hd_nsis_ls, "Hd NSIS 2.46 LZMA solid", hd_mfb("nsis/nsis246_lzma_solid.exe", size), hd_run_all);
HD_TARGET(s_hd_pyi6, "Hd PyInstaller 6 (synthetic exe)", hd_mfb("pyinstaller/pyi6_synthetic.exe", size), hd_run_all);
HD_TARGET(s_hd_pyi5, "Hd PyInstaller 5.13 (synthetic exe)", hd_mfb("pyinstaller/pyi513_synthetic.exe", size), hd_run_all);
HD_TARGET(s_hd_pyz, "Hd PYZ (compressed zipapp)", hd_mfb("pyz/app_compressed.pyz", size), hd_run_all);
HD_TARGET(s_hd_asar, "Hd asar (with unpacked)", hd_mfb("asar/app_unpacked.asar", size), hd_run_all);
HD_TARGET(s_hd_l4j, "Hd Launch4j-style jar exe (shifted)", hd_mfb("jar_exe/launch4j_style_shifted.exe", size), hd_run_all);

// ---- bytecode modules / bundles from committed fixtures ----

HD_TARGET(s_hd_dex36, "Hd dex 039 (api36)", hd_mgfx("android/dex/fx-api36.dex", size), nullptr);
HD_TARGET(s_hd_dex21, "Hd dex 035 (api21)", hd_mgfx("android/dex/fx-api21.dex", size), nullptr);
HD_TARGET(s_hd_apk, "Hd apk (signed, AXML, arsc, dex)", hd_mgfx("android/apk/fx.apk", size), hd_run_all);
HD_TARGET(s_hd_xapk, "Hd xapk (nested apks)", hd_mgfx("android/apk/fx.xapk", size), hd_run_all);
HD_TARGET(s_hd_axml, "Hd AndroidManifest.xml (AXML file)", hd_mgfx("android/apk/AndroidManifest.axml", size), hd_run_all);
HD_TARGET(s_hd_arsc, "Hd resources.arsc (file)", hd_mgfx("android/apk/resources.arsc", size), hd_run_all);
HD_TARGET(s_hd_boot, "Hd Spring-style boot jar (nested jars)", hd_mgfx("java/jars/boot.jar", size), hd_run_all);
HD_TARGET(s_hd_jar_signed, "Hd signed jar", hd_mgfx("java/jars/app-signed.jar", size), hd_run_all);
HD_TARGET(s_hd_jar_mr, "Hd multi-release jar", hd_mgfx("java/jars/mr.jar", size), hd_run_all);
HD_TARGET(s_hd_jar_mod, "Hd module jar (module-info)", hd_mgfx("java/jars/mod.jar", size), hd_run_all);
HD_TARGET(s_hd_class_lam, "Hd class (lambdas, indy)", hd_mgfx("java/classes/jdk17-g-none/com/peregrine/fx/Lambdas.class", size), nullptr);
HD_TARGET(s_hd_net_sf, "Hd .NET single-file bundle (fdd)", hd_mgfx("dotnet/sdk/sf-fdd/hello.exe", size), hd_run_all);
HD_TARGET(s_hd_net_r2r, "Hd .NET ReadyToRun", hd_mgfx("dotnet/sdk/r2r/hello.dll", size), nullptr);
HD_TARGET(s_hd_net_res, "Hd .NET .resources", hd_mgfx("dotnet/strings.resources", size), hd_run_all);
HD_TARGET(s_hd_net_cs, "Hd .NET C# (csc, generics / EH / P/Invoke)", test_read_fixture("dotnet_cs_basic.exe", size), nullptr);
HD_TARGET(s_hd_net_il64, "Hd .NET ilasm every opcode (x64)", test_read_fixture("dotnet_il_opcodes64.dll", size), nullptr);
HD_TARGET(s_hd_wasm_g, "Hd wasm with DWARF (-g)", test_read_fixture("wasm_basic_g.wasm", size), nullptr);
HD_TARGET(s_hd_wasm64, "Hd wasm64", test_read_fixture("wasm_basic64_o2.wasm", size), nullptr);
HD_TARGET(s_hd_wasm_obj, "Hd wasm object (relocs, linking)", test_read_fixture("wasm_basic_obj.o", size), nullptr);
HD_TARGET(s_hd_wasm_bulk, "Hd wasm bulk memory + reftypes", hd_mgfx("wasm/wat/bulk_reftypes.wasm", size), nullptr);
HD_TARGET(s_hd_wasm_thr, "Hd wasm threads", hd_mgfx("wasm/wat/threads.wasm", size), nullptr);
HD_TARGET(s_hd_wasm_comp, "Hd wasm component", hd_mgfx("wasm/wat/component.wasm", size), nullptr);
HD_TARGET(s_hd_pyc38, "Hd pyc 3.8", hd_mgfx("python/3.8/mg_py38.pyc", size), nullptr);
HD_TARGET(s_hd_pyc310, "Hd pyc 3.10 (linetable)", hd_mgfx("python/3.10/mg_py310.pyc", size), nullptr);
HD_TARGET(s_hd_pyc311, "Hd pyc 3.11 (caches, exception table)", hd_mgfx("python/3.11/mg_py311.pyc", size), nullptr);
HD_TARGET(s_hd_pyc313, "Hd pyc 3.13", hd_mgfx("python/3.13/mg_py313.pyc", size), nullptr);
HD_TARGET(s_hd_pyc36h, "Hd pyc 3.7 hash-based", hd_mgfx("python/3.7/mg_py36.hash.pyc", size), nullptr);

// ---- large seeds from the corpus (skipped without %PEREGRINE_CORPUS%) ----

HD_FOCUS_TARGET(s_hd_c_pyi6, "Hd corpus PyInstaller 6 onefile", "pyinstaller/pyi6_onefile.exe");
HD_FOCUS_TARGET(s_hd_c_pyi5k, "Hd corpus PyInstaller 5.13 --key", "pyinstaller/pyi513_onefile_key.exe");
HD_FOCUS_TARGET(s_hd_c_inno559, "Hd corpus Inno 5.5.9 LZMA2 solid", "inno/inno559_lzma2_solid.exe");
HD_FOCUS_TARGET(s_hd_c_inno561, "Hd corpus Inno 5.6.1 bzip2", "inno/inno561_bzip.exe");
HD_FOCUS_TARGET(s_hd_c_inno605, "Hd corpus Inno 6.0.5 zip", "inno/inno605_zip.exe");
HD_FOCUS_TARGET(s_hd_c_inno605l, "Hd corpus Inno 6.0.5 LZMA", "inno/inno605_lzma.exe");
HD_FOCUS_TARGET(s_hd_c_nuitka, "Hd corpus Nuitka onefile (zstd)", "nuitka/nuitka_onefile.exe");
HD_FOCUS_TARGET(s_hd_c_ocran, "Hd corpus OCRAN (LZMA)", "ocran/ocran_lzma.exe");
HD_FOCUS_TARGET(s_hd_c_par, "Hd corpus PAR::Packer", "par/par_app.exe");

}  // namespace
