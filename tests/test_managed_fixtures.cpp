// Managed / bytecode fixtures (tests/fixtures/managed, docs/MANAGED.md section 5): the committed files listed in each
// <format>/FILES.txt exist with the recorded size, and every fixture has the right magic / container shape. No format
// parser is involved: these checks only guard the fixture set the format tests are written against.
#include "test.h"
#include "managed_fixtures.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef PG_SOURCE_DIR
#define PG_SOURCE_DIR "."
#endif

const char* mgfx_path(const char* rel, char* buf, u32 cap) {
    snprintf(buf, cap, "%s/tests/fixtures/managed/%s", PG_SOURCE_DIR, rel);
    return buf;
}

const char* mgfx_corpus_path(const char* rel, char* buf, u32 cap) {
    const char* root = getenv("PEREGRINE_CORPUS");
    if (!root || !root[0]) return nullptr;
    snprintf(buf, cap, "%s/%s", root, rel);
    return buf;
}

u8* mgfx_read(const char* path, u64* size) {
    *size = 0;
    FILE* f = fopen(path, "rb");
    if (!f) return nullptr;
    _fseeki64(f, 0, SEEK_END);
    const i64 n = _ftelli64(f);
    _fseeki64(f, 0, SEEK_SET);
    u8* d = n >= 0 ? (u8*)malloc((size_t)n + 1) : nullptr;
    if (d && fread(d, 1, (size_t)n, f) != (size_t)n) {
        free(d);
        d = nullptr;
    }
    fclose(f);
    if (d) {
        d[n] = 0;
        *size = (u64)n;
    }
    return d;
}

namespace {

bool starts_with(const u8* d, u64 n, const void* magic, u32 len) { return n >= len && memcmp(d, magic, len) == 0; }

// Zip shape: local header at 0 and an end-of-central-directory record in the last 64 KiB + 22 bytes.
bool looks_like_zip(const u8* d, u64 n) {
    if (!starts_with(d, n, "PK\x03\x04", 4) || n < 22) return false;
    const u64 lo = n > 65557 ? n - 65557 : 0;
    for (u64 i = n - 22 + 1; i-- > lo;)
        if (d[i] == 'P' && d[i + 1] == 'K' && d[i + 2] == 5 && d[i + 3] == 6) return true;
    return false;
}

struct MgCheck {
    const char* rel;
    u8 kind;
    const char* arg;
};

enum : u8 { MK_PYC, MK_CLASS, MK_ZIP, MK_DEX, MK_AXML, MK_ARSC, MK_WASM, MK_COMPONENT, MK_RESOURCES, MK_PE, MK_IDSIG };

bool check_kind(const u8* d, u64 n, u8 kind, const char* arg) {
    switch (kind) {
    case MK_PYC: return n >= 16 && d[2] == '\r' && d[3] == '\n';
    case MK_CLASS: {
        if (!starts_with(d, n, "\xCA\xFE\xBA\xBE", 4) || n < 8) return false;
        const u32 major = (u32)d[6] << 8 | d[7];
        return major == (u32)atoi(arg);
    }
    case MK_ZIP: return looks_like_zip(d, n);
    case MK_DEX: return n >= 0x70 && memcmp(d, "dex\n", 4) == 0 && memcmp(d + 4, arg, 3) == 0 && d[7] == 0;
    case MK_AXML: return starts_with(d, n, "\x03\x00\x08\x00", 4);
    case MK_ARSC: return starts_with(d, n, "\x02\x00\x0C\x00", 4);
    case MK_WASM: return starts_with(d, n, "\0asm\x01\0\0\0", 8);
    case MK_COMPONENT: return starts_with(d, n, "\0asm\x0D\0\x01\0", 8);
    case MK_RESOURCES: return starts_with(d, n, "\xCE\xCA\xEF\xBE", 4);
    case MK_PE: return n >= 0x40 && d[0] == 'M' && d[1] == 'Z';
    case MK_IDSIG: return n > 8;
    }
    return false;
}

const MgCheck s_checks[] = {
    { "java/classes/jdk8/com/peregrine/fx/Main.class", MK_CLASS, "52" },
    { "java/classes/jdk17/com/peregrine/fx/Main.class", MK_CLASS, "61" },
    { "java/classes/jdk17-g-none/com/peregrine/fx/Flow.class", MK_CLASS, "61" },
    { "java/classes/jdk21/com/peregrine/fx21/Modern21.class", MK_CLASS, "65" },
    { "java/classes/jdk25/com/peregrine/fx25/Modern25.class", MK_CLASS, "69" },
    { "java/classes/jdk25/Compact.class", MK_CLASS, "69" },
    { "java/jars/mod.jar.module-info.class", MK_CLASS, "61" },
    { "java/jars/app.jar", MK_ZIP, nullptr },
    { "java/jars/app-signed.jar", MK_ZIP, nullptr },
    { "java/jars/mod.jar", MK_ZIP, nullptr },
    { "java/jars/mr.jar", MK_ZIP, nullptr },
    { "java/jars/boot.jar", MK_ZIP, nullptr },
    { "android/dex/fx-api21.dex", MK_DEX, "035" },
    { "android/dex/fx-api24.dex", MK_DEX, "037" },
    { "android/dex/fx-api26.dex", MK_DEX, "038" },
    { "android/dex/fx-api28.dex", MK_DEX, "039" },
    { "android/dex/multidex-classes2.dex", MK_DEX, "037" },
    { "android/apk/fx.apk", MK_ZIP, nullptr },
    { "android/apk/fx-config.fr.apk", MK_ZIP, nullptr },
    { "android/apk/fx.xapk", MK_ZIP, nullptr },
    { "android/apk/fx.apks", MK_ZIP, nullptr },
    { "android/apk/fx.apk.idsig", MK_IDSIG, nullptr },
    { "android/apk/AndroidManifest.axml", MK_AXML, nullptr },
    { "android/apk/layout_main.axml", MK_AXML, nullptr },
    { "android/apk/resources.arsc", MK_ARSC, nullptr },
    { "wasm/wat/mvp.wasm", MK_WASM, nullptr },
    { "wasm/wat/simd.wasm", MK_WASM, nullptr },
    { "wasm/wat/threads.wasm", MK_WASM, nullptr },
    { "wasm/wat/exceptions_exnref.wasm", MK_WASM, nullptr },
    { "wasm/wat/component.wasm", MK_COMPONENT, nullptr },
    { "dotnet/strings.resources", MK_RESOURCES, nullptr },
    { "python/3.5/mg_py35.pyc", MK_PYC, nullptr },
    { "python/3.14/mg_py314.pyc", MK_PYC, nullptr },
};

// <fmt>/FILES.txt: "<path>\t<size>\t<repo|corpus>" per generated file.
void check_files_list(const char* fmt, u32* repo_files, u32* corpus_files, u32* corpus_missing) {
    char rel[512], path[1024];
    snprintf(rel, sizeof(rel), "%s/FILES.txt", fmt);
    u64 n = 0;
    u8* list = mgfx_read(mgfx_path(rel, path, sizeof(path)), &n);
    CHECKF(list != nullptr, "missing %s", path);
    if (!list) return;
    char* save = nullptr;
    for (char* line = strtok_s((char*)list, "\n", &save); line; line = strtok_s(nullptr, "\n", &save)) {
        if (line[0] == '#') continue;
        char name[512] = {}, where[16] = {};
        unsigned long long size = 0;
        if (sscanf_s(line, "%511[^\t]\t%llu\t%15s", name, (unsigned)sizeof(name), &size, where, (unsigned)sizeof(where)) != 3) {
            CHECKF(false, "%s: bad line '%s'", rel, line);
            continue;
        }
        snprintf(rel, sizeof(rel), "%s/%s", fmt, name);
        if (!strcmp(where, "repo")) {
            ++*repo_files;
            u64 got = 0;
            u8* d = mgfx_read(mgfx_path(rel, path, sizeof(path)), &got);
            CHECKF(d && got == size, "%s: %s (size %llu, expected %llu)", d ? "size mismatch" : "missing", rel,
                   (unsigned long long)got, size);
            free(d);
        } else {
            ++*corpus_files;
            if (!mgfx_corpus_path(rel, path, sizeof(path))) continue;
            u64 got = 0;
            u8* d = mgfx_read(path, &got);
            if (!d) ++*corpus_missing;
            else CHECKF(got == size, "corpus size mismatch: %s", path);
            free(d);
        }
    }
    free(list);
}

}  // namespace

TEST(test_managed_fixture_files, "managed fixtures: committed files") {
    const char* fmts[] = { "python", "java", "android", "wasm", "dotnet" };
    u32 repo = 0, corpus = 0, corpus_missing = 0;
    for (const char* f : fmts) check_files_list(f, &repo, &corpus, &corpus_missing);
    CHECKF(repo > 500, "only %u committed managed fixture files listed", repo);
    char buf[16];
    if (!mgfx_corpus_path("", buf, sizeof(buf)))
        printf("  note: PEREGRINE_CORPUS not set: %u corpus fixtures not checked\n", corpus);
    else if (corpus_missing)
        printf("  note: %u of %u corpus fixtures missing (tools/gen_managed_fixtures.ps1 regenerates them)\n",
               corpus_missing, corpus);
}

TEST(test_managed_fixture_magic, "managed fixtures: magic / container shape") {
    char path[1024];
    for (const MgCheck& c : s_checks) {
        u64 n = 0;
        u8* d = mgfx_read(mgfx_path(c.rel, path, sizeof(path)), &n);
        CHECKF(d && check_kind(d, n, c.kind, c.arg), "%s: %s", d ? "wrong magic" : "missing", c.rel);
        free(d);
    }
    // .pyc magic must match the interpreter that wrote the dis ground truth ("magic 2b0e0d0a" in the header line).
    const char* versions[] = { "3.5", "3.6", "3.7", "3.8", "3.9", "3.10", "3.11", "3.12", "3.13", "3.14" };
    for (const char* v : versions) {
        char rel[128], magic_hex[16] = {};
        snprintf(rel, sizeof(rel), "python/%s/mg_py35.dis.txt", v);
        u64 n = 0;
        u8* dis = mgfx_read(mgfx_path(rel, path, sizeof(path)), &n);
        CHECKF(dis != nullptr, "missing %s", rel);
        if (!dis) continue;
        const char* m = strstr((const char*)dis, ", magic ");
        if (m) sscanf_s(m + 8, "%8s", magic_hex, (unsigned)sizeof(magic_hex));
        snprintf(rel, sizeof(rel), "python/%s/mg_py35.pyc", v);
        u8* pyc = mgfx_read(mgfx_path(rel, path, sizeof(path)), &n);
        char got[16] = {};
        if (pyc && n >= 4) snprintf(got, sizeof(got), "%02x%02x%02x%02x", pyc[0], pyc[1], pyc[2], pyc[3]);
        CHECKF(pyc && !strcmp(got, magic_hex), "python %s: pyc magic %s, dis header says %s", v, got, magic_hex);
        free(pyc);
        free(dis);
    }
}

TEST(test_managed_fixture_built, "managed fixtures: built by the build") {
    // tests/fixtures/dotnet.cmake and wasm.cmake; skipped (with a note) when the toolchain was missing at configure.
    struct Built {
        const char* file;
        u8 kind;
    };
    const Built built[] = {
        { "dotnet_cs_basic.exe", MK_PE }, { "dotnet_cs_basic_debug.exe", MK_PE }, { "dotnet_il_opcodes.dll", MK_PE },
        { "dotnet_il_opcodes64.dll", MK_PE }, { "wasm_basic_o2.wasm", MK_WASM }, { "wasm_basic64_o2.wasm", MK_WASM },
        { "wasm_simd_o2.wasm", MK_WASM }, { "wasm_atomics_o2.wasm", MK_WASM }, { "wasm_tail_mv_o2.wasm", MK_WASM },
        { "wasm_basic_obj.o", MK_WASM },
    };
    char path[1024];
    u32 missing = 0;
    for (const Built& b : built) {
        u64 n = 0;
        u8* d = mgfx_read(fixture_path(b.file, path, sizeof(path)), &n);
        if (!d) {
            ++missing;
            continue;
        }
        CHECKF(check_kind(d, n, b.kind, nullptr), "wrong magic: %s", b.file);
        if (b.kind == MK_PE) {
            // CLI metadata root signature "BSJB" somewhere in the image.
            bool bsjb = false;
            for (u64 i = 0; i + 4 <= n && !bsjb; ++i) bsjb = memcmp(d + i, "BSJB", 4) == 0;
            CHECKF(bsjb, "no CLI metadata in %s", b.file);
        }
        free(d);
    }
    if (missing) printf("  note: %u build-built managed fixtures missing (csc / ilasm / wasm-ld not found?)\n", missing);
}
