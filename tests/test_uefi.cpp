// UEFI firmware volumes / capsules / TE images (fmt/uefi.*) and containers (fmt/container.*) on the committed vectors:
// tests/data/uefi_test.fv holds an LZMA-compressed PE32 driver, an EFI-compressed TE PEIM, a nested FFS3 volume with a
// Tiano-compressed application and a CRC32 GUID-defined file, a large file, an LZMA + BCJ driver and a pad file (tools/gen_test_vectors.py).
// The modules are tests/fixtures/uefi_app.c: functions at 0x1000 / 0x1030 / 0x1050 / 0x1090 (x64), 0x1080 (x86 mix).
#include "test.h"
#include "core/decompress.h"
#include "fmt/container.h"
#include "fmt/uefi.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

u8* test_read_fixture(const char* name, u64* size);     // test_decompress.cpp
u32 test_gen_text(u8* out, u32 n, u32 seed);            // test_decompress.cpp

static const Rva APP64_FUNCS[] = { 0x1000, 0x1030, 0x1050, 0x1090 };
static const Rva APP32_FUNCS[] = { 0x1000, 0x1030, 0x1050, 0x1080 };

static bool has_funcs(const Analysis* a, const Rva* f, u32 n) {
    bool ok = true;
    for (u32 i = 0; i < n; ++i) {
        if (an_func_at(a, f[i]) != NONE) continue;
        printf("  missing function at rva 0x%X\n", f[i]);
        ok = false;
    }
    return ok;
}

static void check_module(const UefiModule* m, Format want_fmt, const Rva* funcs, u32 nfuncs) {
    Program p;
    char err[256];
    LoadOptions o = {};
    o.format = m->format;
    CHECKF(program_open_buffer(&p, m->data, m->size, m->name, err, sizeof(err), &o), "%s: %s", m->name, err);
    if (!p.img.mem) return;
    CHECK(p.img.format == want_fmt && p.img.abi == ABI_UEFI);
    Analysis a;
    CHECK(analysis_run(&p, &a, nullptr));
    CHECKF(has_funcs(&a, funcs, nfuncs), "%s functions", m->name);
    analysis_free(&a);
    program_close(&p);
}

static const UefiModule* find_module(const UefiTree* t, const char* name) {
    for (u32 i = 0; i < t->module_count; ++i)
        if (!strcmp(t->modules[i].name, name)) return &t->modules[i];
    return nullptr;
}

TEST(test_uefi_volume, "uefi volume") {
    u64 n = 0;
    u8* fv = test_read_fixture("uefi_test.fv", &n);
    CHECK(fv != nullptr);
    if (!fv) return;
    Arena arena;
    CHECK(arena_init(&arena, 1 * GiB));
    CHECK(uefi_is_volume(fv, n));
    UefiTree t;
    CHECK(uefi_parse(fv, n, &arena, &t));
    CHECKF(t.module_count == 4, "%u modules (%s)", t.module_count, t.warnings);
    const UefiModule* dxe = find_module(&t, "PeregrineDxe");
    const UefiModule* pei = find_module(&t, "PeregrinePei");
    const UefiModule* app = find_module(&t, "PeregrineTiano");
    const UefiModule* f86 = find_module(&t, "PeregrineF86");     // LZMA + x86 BCJ
    CHECK(dxe && dxe->format == FMT_PE && dxe->file_type == 0x07);
    CHECK(pei && pei->format == FMT_TE && pei->file_type == 0x06);
    CHECK(app && app->format == FMT_PE && app->file_type == 0x09);
    if (dxe) check_module(dxe, FMT_PE, APP64_FUNCS, 4);
    if (pei) check_module(pei, FMT_TE, APP32_FUNCS, 4);
    if (app) check_module(app, FMT_PE, APP64_FUNCS, 4);
    CHECK(f86 && dxe && f86->size == dxe->size && !memcmp(f86->data, dxe->data, dxe->size));

    // Tree: two volumes (outer FFS3 + nested), decoded sections flagged, no checksum problems, the large file.
    u32 volumes = 0, decoded = 0, bad = 0, large = 0, crc_ok = 0;
    for (u32 i = 0; i < t.count; ++i) {
        const UefiNode* nd = &t.nodes[i];
        volumes += nd->kind == UN_VOLUME;
        decoded += (nd->flags & UF_DECODED) != 0;
        bad += (nd->flags & (UF_BAD_HEADER_CHECKSUM | UF_BAD_DATA_CHECKSUM | UF_DECODE_FAILED | UF_UNSUPPORTED | UF_TRUNCATED)) != 0;
        large += nd->kind == UN_FILE && (nd->flags & UF_LARGE);
        if (nd->kind == UN_SECTION && nd->type == 0x19 && nd->body_size == 22 && !memcmp(nd->body, "crc-protected raw data", 22))
            ++crc_ok;
        if (nd->parent != 0xFFFFFFFFu) CHECK(nd->parent < i);
    }
    CHECK(volumes == 2 && decoded == 4 && bad == 0 && large == 1 && crc_ok == 1);
    CHECK(t.nodes[0].kind == UN_VOLUME && t.nodes[0].name && !strcmp(t.nodes[0].name, "88888888-9999-AAAA-BBBB-CCCCCCCCCCCC"));

    // A corrupted CRC32-protected section is flagged, a broken LZMA stream fails to decode, parsing carries on.
    u8* bad_fv = (u8*)malloc(n);
    memcpy(bad_fv, fv, n);
    for (u64 i = 0; i + 22 <= n; ++i)
        if (!memcmp(bad_fv + i, "crc-protected raw data", 22)) bad_fv[i] ^= 1;
    UefiTree t2;
    CHECK(uefi_parse(bad_fv, n, &arena, &t2));
    u32 crc_bad = 0;
    for (u32 i = 0; i < t2.count; ++i) crc_bad += (t2.nodes[i].flags & UF_BAD_DATA_CHECKSUM) != 0;
    CHECK(crc_bad == 1 && t2.module_count == 4);
    free(bad_fv);
    arena_free(&arena);
    free(fv);
}

TEST(test_uefi_capsule_guids, "uefi capsule + guids") {
    u64 n = 0;
    u8* cap = test_read_fixture("uefi_test.cap", &n);
    CHECK(cap != nullptr);
    if (!cap) return;
    Arena arena;
    CHECK(arena_init(&arena, 1 * GiB));
    CHECK(uefi_is_capsule(cap, n) && !uefi_is_volume(cap, n));
    UefiTree t;
    CHECK(uefi_parse(cap, n, &arena, &t));
    CHECK(t.count && t.nodes[0].kind == UN_CAPSULE && t.module_count == 4);
    UefiModule* mods = nullptr;
    CHECK(uefi_list_modules(cap, n, &arena, &mods) == 4 && mods);

    // GUID database: names, reverse lookup, text round trip.
    CHECK(uefi_guid_count() > 700);
    UefiGuid g;
    CHECK(uefi_guid_parse("EE4E5898-3914-4259-9D6E-DC7BD79403CF", &g));
    u8 kind = 0xFF;
    const char* name = uefi_guid_name(&g, &kind);
    CHECK(name && !strcmp(name, "gLzmaCustomDecompressGuid") && kind == UGK_GUID);
    CHECK(uefi_guid_lookup("gEfiLoadedImageProtocolGuid", &g));
    char text[37];
    uefi_guid_format(&g, text);
    CHECK(!strcmp(text, "5B1B31A1-9562-11D2-8E3F-00A0C969723B"));
    CHECK(uefi_guid_name(&g, &kind) && kind == UGK_PROTOCOL);
    CHECK(!uefi_guid_parse("5B1B31A1-9562-11D2-8E3F-00A0C969723", &g));
    CHECK(!strcmp(uefi_file_type_name(0x07), "driver") && !strcmp(uefi_section_type_name(0x12), "te"));
    arena_free(&arena);
    free(cap);
}

TEST(test_uefi_te, "TE image") {
    u64 n = 0;
    u8* te = test_read_fixture("app32.te", &n);
    CHECK(te != nullptr);
    if (!te) return;
    Program p;
    char err[256];
    CHECK(program_open_buffer(&p, te, n, "app32.te", err, sizeof(err)));   // detected by the VZ signature
    if (p.img.mem) {
        CHECK(p.img.format == FMT_TE && p.img.arch == ARCH_X86 && p.img.base == 0x400000 && p.img.entry == 0x1000);
        CHECK(p.img.reloc_count > 0 && p.img.seg_count >= 2 && !strcmp(p.img.segs[0].name, ".text"));
        Analysis a;
        CHECK(analysis_run(&p, &a, nullptr));
        CHECK(has_funcs(&a, APP32_FUNCS, 4));
        analysis_free(&a);
        program_close(&p);
    }
    free(te);
}

TEST(test_containers, "containers (zip, firmware)") {
    Arena arena;
    CHECK(arena_init(&arena, 1 * GiB));
    char err[256];
    static u8 text[6000], small[300];
    test_gen_text(text, 6000, 0x1234567);
    test_gen_text(small, 300, 99);

    u64 zn = 0;
    u8* zip = test_read_fixture("test.zip", &zn);
    CHECK(zip && container_detect(zip, zn) == CT_ZIP);
    ContainerList zl;
    if (zip && container_list(zip, zn, &arena, &zl, err, sizeof(err))) {
        CHECK(zl.kind == CT_ZIP && zl.count == 6);
        struct { const char* name; const u8* want; u32 len; } members[] = {
            { "dir/stored.txt", small, 300 }, { "dir/deflated.txt", text, 6000 }, { "lzma.txt", text, 6000 }, { "zstd.txt", text, 6000 },
        };
        for (const auto& m : members) {
            const u32 i = container_find(&zl, m.name);
            const u8* d = nullptr;
            u64 len = 0;
            CHECKF(i != CE_NONE && container_extract(&zl, i, &arena, DEC_DEFAULT_CAP, &d, &len, err, sizeof(err)), "%s: %s", m.name, err);
            CHECKF(d && len == m.len && !memcmp(d, m.want, m.len), "%s contents", m.name);
        }
        CHECK(container_find(&zl, "DEFLATED.TXT") == container_find(&zl, "dir/deflated.txt"));
        CHECK(container_find(&zl, "#0") == 0 && (zl.entries[0].flags & CE_DIR));
        CHECK(container_find(&zl, "nope") == CE_NONE && container_find(&zl, "#99") == CE_NONE);
        const u32 def = container_default_member(&zl);
        CHECK(def != CE_NONE && !strcmp(zl.entries[def].path, "app64.efi") && (zl.entries[def].flags & CE_IMAGE));
        // Opening the zip as a program loads its image member.
        Program p;
        CHECK(program_open_buffer(&p, zip, zn, "test.zip", err, sizeof(err)));
        if (p.img.mem) {
            CHECK(p.img.format == FMT_PE && p.img.arch == ARCH_X64 && strstr(p.img.warnings, "app64.efi"));
            program_close(&p);
        }
        LoadOptions o = {};
        o.member = "dir/stored.txt";
        o.arch = ARCH_X86;
        CHECK(program_open_buffer(&p, zip, zn, "test.zip", err, sizeof(err), &o));
        if (p.img.mem) {
            CHECK(p.img.format == FMT_RAW && p.img.mem_size >= 300 && !memcmp(p.img.mem, small, 300));
            program_close(&p);
        }
        // Corrupted member data: CRC-32 mismatch is an error.
        u8* bad = (u8*)malloc(zn);
        memcpy(bad, zip, zn);
        const ContainerEntry* st = &zl.entries[container_find(&zl, "dir/stored.txt")];
        ContainerList bl;
        bad[st->offset + 30 + strlen(st->path) + 5] ^= 0x20;
        if (container_list(bad, zn, &arena, &bl, err, sizeof(err))) {
            const u8* d = nullptr;
            u64 len = 0;
            CHECK(!container_extract(&bl, container_find(&bl, "dir/stored.txt"), &arena, DEC_DEFAULT_CAP, &d, &len, err, sizeof(err)));
            CHECK(strstr(err, "CRC") != nullptr);
        }
        free(bad);
    }

    // Firmware volume as a container: members by UI name / GUID, default = first module, --member through the loader.
    u64 fn = 0;
    u8* fv = test_read_fixture("uefi_test.fv", &fn);
    CHECK(fv && container_detect(fv, fn) == CT_UEFI);
    ContainerList fl;
    if (fv && container_list(fv, fn, &arena, &fl, err, sizeof(err))) {
        const u32 pei = container_find(&fl, "PeregrinePei");
        CHECK(pei != CE_NONE && (fl.entries[pei].flags & CE_IMAGE) && fl.entries[pei].method == 0x12);
        const u32 by_guid = container_find(&fl, "22222222-3333-4444-5555-666666666666");
        CHECK(by_guid == pei);
        const u8* d = nullptr;
        u64 len = 0;
        CHECK(container_extract(&fl, pei, &arena, DEC_DEFAULT_CAP, &d, &len, err, sizeof(err)) && len > 40 && d[0] == 'V' && d[1] == 'Z');
        Program p;
        LoadOptions o = {};
        o.member = "PeregrineTiano";
        CHECK(program_open_buffer(&p, fv, fn, "fv", err, sizeof(err), &o));
        if (p.img.mem) {
            CHECK(p.img.format == FMT_PE && p.img.arch == ARCH_X64);
            program_close(&p);
        }
        CHECK(program_open_buffer(&p, fv, fn, "fv", err, sizeof(err)));
        if (p.img.mem) {
            CHECK(p.img.format == FMT_PE && strstr(p.img.warnings, "PeregrineDxe"));
            program_close(&p);
        }
        o.member = "NoSuchModule";
        CHECK(!program_open_buffer(&p, fv, fn, "fv", err, sizeof(err), &o) && strstr(err, "NoSuchModule"));
    }
    free(fv);
    free(zip);
    arena_free(&arena);
}

static u64 next_rand(u64* s) {
    *s ^= *s >> 12;
    *s ^= *s << 25;
    *s ^= *s >> 27;
    return *s * 0x2545F4914F6CDD1Dull;
}

static bool parse_one(const u8* d, u64 n, u32* nodes) {
    __try {
        Arena arena;
        if (!arena_init(&arena, 4 * GiB)) return true;
        UefiTree t;
        if (uefi_parse(d, n, &arena, &t, 64 * MiB)) *nodes += t.count;
        ContainerList l;
        char err[256];
        if (container_list(d, n, &arena, &l, err, sizeof(err))) {
            for (u32 i = 0; i < l.count; ++i) {
                const u8* m = nullptr;
                u64 len = 0;
                container_extract(&l, i, &arena, 1 << 20, &m, &len, err, sizeof(err));
            }
            container_find(&l, "PeregrineDxe");
        }
        arena_free(&arena);
        Program p;
        if (program_open_buffer(&p, d, n, "fuzz", err, sizeof(err))) {
            Analysis a;
            if (analysis_run(&p, &a, nullptr)) analysis_free(&a);
            program_close(&p);
        }
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

// Mutated volumes, capsules, TE images and zips through the parsers, extraction and loading: no crashes, no hangs.
TEST(test_uefi_fuzz, "uefi / zip fuzz") {
    u32 crashes = 0, nodes = 0;
    u64 rng = 0xF1F1;
    static const char* const FILES[] = { "uefi_test.fv", "uefi_test.cap", "app32.te", "test.zip" };
    for (const char* file : FILES) {
        u64 n = 0;
        u8* src = test_read_fixture(file, &n);
        if (!src) { ++crashes; continue; }
        u8* buf = (u8*)malloc(n);
        for (u32 it = 0; it < 120; ++it) {
            memcpy(buf, src, n);
            u64 len = n;
            const u32 mode = (u32)(next_rand(&rng) % 4);
            if (mode == 0) {
                const u32 k = 1 + (u32)(next_rand(&rng) % 16);
                for (u32 i = 0; i < k; ++i) buf[next_rand(&rng) % n] = (u8)next_rand(&rng);
            } else if (mode == 1) {                 // size / offset fields: interesting values at random u32s
                static const u32 vals[] = { 0, 1, 0x18, 0xFFFFFF, 0xFFFFFFFF, 0x7FFFFFFF, 0x1000, 0x10000 };
                for (u32 i = 0; i < 4; ++i) {
                    const u32 v = vals[next_rand(&rng) % ARRAY_COUNT(vals)];
                    memcpy(buf + next_rand(&rng) % (n - 3), &v, 4);
                }
            } else if (mode == 2) {
                len = 1 + next_rand(&rng) % n;
            } else {
                buf[next_rand(&rng) % n] ^= (u8)(1u << (next_rand(&rng) % 8));
            }
            if (!parse_one(buf, len, &nodes)) {
                ++crashes;
                printf("  uefi fuzz crash: %s iteration %u\n", file, it);
            }
        }
        free(buf);
        free(src);
    }
    CHECKF(crashes == 0, "%u firmware / container crashes", crashes);
}
