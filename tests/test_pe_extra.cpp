// PE extras (fmt/pe_extra.*): resources of the res_x64.exe fixture (tests/fixtures/res.rc), overlay, and on system
// binaries (when present) the Rich header, Authenticode signer and the CLR header of a .NET assembly.
#include "test.h"
#include "fmt/pe_extra.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

u8* test_read_fixture(const char* name, u64* size);     // test_decompress.cpp

static const char* version_string(const PeExtra* x, const char* key) {
    for (u32 i = 0; i < x->version.string_count; ++i)
        if (!strcmp(x->version.strings[i].key, key)) return x->version.strings[i].value;
    return nullptr;
}

static const char* string_entry(const PeExtra* x, u32 id) {
    for (u32 i = 0; i < x->string_count; ++i)
        if (x->strings[i].id == id) return x->strings[i].text;
    return nullptr;
}

TEST(test_pe_resources, "pe resources") {
    u64 n = 0;
    u8* exe = test_read_fixture("res_x64.exe", &n);
    CHECK(exe != nullptr);
    if (!exe) return;
    Program p;
    char err[256];
    CHECK(program_open_buffer(&p, exe, n, "res_x64.exe", err, sizeof(err)));
    PeExtra x;
    CHECK(pe_extra_parse(&p.img, &p.arena, &x));
    CHECKF(!x.warnings[0], "warnings: %s", x.warnings);

    // Version info: fixed part, strings, translation.
    CHECK(x.version.present && x.version.file_ms == 0x00010002 && x.version.file_ls == 0x00030004);
    CHECK(x.version.product_ms == 0x00050006 && x.version.product_ls == 0x00070008 && x.version.file_os == 0x40004);
    const char* company = version_string(&x, "CompanyName");
    CHECK(company && !strcmp(company, "Peregrine Test"));
    const char* fv = version_string(&x, "FileVersion");
    CHECK(fv && !strcmp(fv, "1.2.3.4"));
    CHECK(x.version.string_count == 4 && !strcmp(x.version.strings[0].table, "040904B0"));
    CHECK(x.version.translation_count == 1 && x.version.translations[0] == (0x409u | 1200u << 16));

    // Manifest, string table, named RCDATA.
    CHECK(x.manifest && strstr(x.manifest, "Peregrine.ResFixture"));
    CHECK(x.string_count == 3);
    const char* s1 = string_entry(&x, 1);
    const char* s17 = string_entry(&x, 17);
    CHECK(s1 && !strcmp(s1, "first string") && s17 && !strcmp(s17, "string seventeen"));
    bool named = false;
    for (u32 i = 0; i < x.res_count; ++i)
        named |= x.res[i].type_id == PRES_RCDATA && x.res[i].name && !strcmp(x.res[i].name, "MYDATA") && x.res[i].size >= 18;
    CHECK(named);
    CHECK(!strcmp(pe_res_type_name(PRES_GROUP_ICON), "GROUP_ICON") && !pe_res_type_name(13));

    // Icon group -> .ico identical to the source icon.
    CHECK(x.icon_group_count == 1 && x.icon_count == 1 && x.icons[0].width == 16 && x.icons[0].bpp == 32);
    const u8* ico = nullptr;
    u64 ico_size = 0;
    u64 src_size = 0;
    u8* src = test_read_fixture("res.ico", &src_size);
    CHECK(pe_icon_file(&p.img, &x, 0, &p.arena, &ico, &ico_size));
    CHECK(src && ico && ico_size == src_size && !memcmp(ico, src, src_size));
    free(src);

    // Dialogs: DIALOGEX with font and three controls, classic DIALOG with one.
    CHECK(x.dialog_count == 2);
    for (u32 i = 0; i < x.dialog_count; ++i) {
        const PeDialog* d = &x.dialogs[i];
        if (d->id == 100) {
            CHECK(d->extended && d->title && !strcmp(d->title, "Peregrine Dialog") && d->font && !strcmp(d->font, "Segoe UI"));
            CHECK(d->font_size == 9 && d->count == 3 && d->cx == 200);
            if (d->count == 3) {
                const PeDlgControl* c = &x.controls[d->first];
                CHECK(c[0].id == 1 && !strcmp(c[0].cls, "Button") && c[0].text && !strcmp(c[0].text, "OK"));
                CHECK(c[1].id == 101 && !strcmp(c[1].cls, "Static") && c[1].text && !strcmp(c[1].text, "Hello resources"));
                CHECK(c[2].id == 102 && !strcmp(c[2].cls, "Edit"));
            }
        } else {
            CHECK(d->id == 101 && !d->extended && d->title && !strcmp(d->title, "Classic") && d->count == 1);
            if (d->count == 1) CHECK(x.controls[d->first].id == 2 && !strcmp(x.controls[d->first].text, "Cancel"));
        }
    }

    // lld writes no Rich header; no signature, no CLR header, no overlay.
    CHECK(!x.rich_present && !x.cert_count && !x.clr && !x.overlay_size);
    program_close(&p);

    // Appended bytes are the overlay.
    u8* big = (u8*)malloc(n + 100);
    memcpy(big, exe, n);
    memset(big + n, 0xAB, 100);
    CHECK(program_open_buffer(&p, big, n + 100, "overlay", err, sizeof(err)));
    CHECK(pe_extra_parse(&p.img, &p.arena, &x) && x.overlay_offset == n && x.overlay_size == 100 && !x.overlay_is_certs);
    program_close(&p);
    free(big);
    free(exe);
}

static bool open_system(Program* p, const wchar_t* path) {
    if (GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES) return false;
    char err[256];
    return program_open(p, path, err, sizeof(err));
}

// System binaries (present on every Windows install; skipped otherwise): MSVC Rich header, embedded Authenticode
// signature, a .NET Framework assembly.
TEST(test_pe_system_extras, "pe extras (system binaries)") {
    Program p;
    wchar_t sys[MAX_PATH];
    GetSystemDirectoryW(sys, MAX_PATH);
    wchar_t path[MAX_PATH + 64];
    swprintf(path, ARRAY_COUNT(path), L"%s\\kernel32.dll", sys);
    if (open_system(&p, path)) {
        PeExtra x;
        CHECK(pe_extra_parse(&p.img, &p.arena, &x));
        CHECK(x.rich_present && x.rich_checksum_ok && x.rich_count > 3);
        u32 named = 0;
        for (u32 i = 0; i < x.rich_count; ++i) named += x.rich[i].tool != nullptr;
        CHECK(named > 0);
        if (x.cert_count) {     // embedded signature (catalog-signed builds have none)
            CHECK(x.certs[0].type == 2 && strstr(x.certs[0].signer, "Microsoft") && strstr(x.certs[0].issuer, "Microsoft"));
            CHECK(x.overlay_is_certs);
        }
        CHECK(!x.clr && x.version.present && version_string(&x, "CompanyName"));
        program_close(&p);
    }
    GetWindowsDirectoryW(sys, MAX_PATH);
    swprintf(path, ARRAY_COUNT(path), L"%s\\Microsoft.NET\\Framework\\v4.0.30319\\System.dll", sys);
    if (open_system(&p, path)) {
        PeExtra x;
        CHECK(pe_extra_parse(&p.img, &p.arena, &x));
        CHECK(x.clr && x.clr_il_only && !x.clr_mixed && x.clr_major == 2 && !strncmp(x.clr_version, "v4.0", 4));
        program_close(&p);
    }
}

static u64 next_rand(u64* s) {
    *s ^= *s >> 12;
    *s ^= *s << 25;
    *s ^= *s >> 27;
    return *s * 0x2545F4914F6CDD1Dull;
}

static bool extra_one(const u8* d, u64 n, u32* res) {
    __try {
        Program p;
        char err[256];
        if (program_open_buffer(&p, d, n, "fuzz", err, sizeof(err))) {
            PeExtra x;
            if (pe_extra_parse(&p.img, &p.arena, &x)) {
                *res += x.res_count;
                for (u32 g = 0; g < x.icon_group_count; ++g) {
                    const u8* ico;
                    u64 size;
                    pe_icon_file(&p.img, &x, g, &p.arena, &ico, &size);
                }
            }
            program_close(&p);
        }
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

// Mutations aimed at the resource section and the headers of the fixture: no crashes, no hangs.
TEST(test_pe_extra_fuzz, "pe extras fuzz") {
    u64 n = 0;
    u8* exe = test_read_fixture("res_x64.exe", &n);
    if (!exe) { CHECK(false); return; }
    Program p;
    char err[256];
    u64 rsrc = 0, rsrc_size = 0;
    if (program_open_buffer(&p, exe, n, "res", err, sizeof(err))) {
        for (u32 i = 0; i < p.img.seg_count; ++i)
            if (!strcmp(p.img.segs[i].name, ".rsrc")) { rsrc = p.img.segs[i].file_off; rsrc_size = p.img.segs[i].file_size; }
        program_close(&p);
    }
    CHECK(rsrc_size > 0);
    u8* buf = (u8*)malloc(n);
    u64 rng = 0x5E5;
    u32 crashes = 0, res = 0;
    for (u32 it = 0; it < 400 && rsrc_size; ++it) {
        memcpy(buf, exe, n);
        const u32 k = 1 + (u32)(next_rand(&rng) % 8);
        for (u32 i = 0; i < k; ++i) {
            const u64 at = next_rand(&rng) % 4 ? rsrc + next_rand(&rng) % rsrc_size : next_rand(&rng) % 1024;
            if (next_rand(&rng) % 2) buf[at] = (u8)next_rand(&rng);
            else if (at + 4 <= n) { const u32 v = (u32)next_rand(&rng) % 3 ? (u32)next_rand(&rng) & 0xFFFF : 0x7FFFFFFF; memcpy(buf + at, &v, 4); }
        }
        if (!extra_one(buf, n, &res)) {
            ++crashes;
            printf("  pe extras fuzz crash, iteration %u\n", it);
        }
    }
    CHECKF(crashes == 0, "%u pe extras crashes", crashes);
    free(buf);
    free(exe);
}
