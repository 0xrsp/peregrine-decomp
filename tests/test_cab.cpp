// Cabinet reader (docs/MANAGED.md §3.11): makecab / WiX cabinets against their `expand` listings (names, sizes,
// SHA-256 of every file), folder methods, unsupported Quantum / spanned files, a cabinet appended to a PE (SFX probe),
// truncation, fuzz.
#include "test.h"
#include "test_msi_util.h"
#include "managed_fixtures_b.h"
#include "fmt/installer/cab.h"
#include "fmt/ct.h"
#include "core/arena.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

void check_cab(const char* fixture, const char* truth, const char* methods) {
    char path[1024], tpath[1024];
    if (!mfb_fixture_path(fixture, path, sizeof(path))) return;
    u64 n = 0;
    u8* f = tm_read_file(path, &n);
    TmLines t;
    const bool have = tm_lines_load(mfb_truth_path(truth, tpath, sizeof(tpath)), &t);
    CHECKF(f && have, "%s: fixture or truth missing", fixture);
    if (!f || !have) { free(f); return; }
    Arena a;
    arena_init(&a, 4 * GiB);
    CHECK(cab_detect(f, n));
    CHECK(container_detect(f, n) == CT_CAB);
    ContainerList l;
    char err[160];
    const bool ok = container_list(f, n, &a, &l, err, sizeof(err));
    CHECKF(ok, "%s: %s", fixture, err);
    if (ok) {
        CHECKF(!strcmp(l.version, methods), "%s: methods '%s', want '%s'", fixture, l.version, methods);
        CHECKF(!l.warnings[0], "%s: %s", fixture, l.warnings);
        u32 cnt = 0;
        const u32 s0 = tm_lines_section(&t, "[cab]", &cnt);
        CHECKF(l.count == cnt, "%s: %u files, listing %u", fixture, l.count, cnt);
        for (u32 i = 0; i < l.count; ++i) {
            const u8* m = nullptr;
            u64 mn = 0;
            const bool got = container_extract(&l, i, &a, ~0ull, &m, &mn, err, sizeof(err));
            CHECKF(got, "%s: %s: %s", fixture, l.entries[i].path, err);
            if (!got) continue;
            char hex[65], name[600], want[800];
            tm_sha256_hex(m, mn, hex);
            snprintf(name, sizeof(name), "%s", l.entries[i].path);
            for (char* p = name; *p; ++p)
                if (*p == '/') *p = '\\';
            snprintf(want, sizeof(want), "%s\t%llu\t%s", name, (unsigned long long)mn, hex);
            CHECKF(i < cnt && !strcmp(t.lines[s0 + i], want), "%s: #%u '%s' vs listing '%s'", fixture, i, want,
                   i < cnt ? t.lines[s0 + i] : "-");
        }
        // Extracting out of order and with a cap works (folder cache).
        if (l.count > 1) {
            const u8* m = nullptr;
            u64 mn = 0;
            CHECK(container_extract(&l, l.count - 1, &a, 10, &m, &mn, err, sizeof(err)) && mn <= 10);
            CHECK(container_extract(&l, 0, &a, ~0ull, &m, &mn, err, sizeof(err)) && mn == l.entries[0].size);
        }
    }
    // Truncations never crash; listed files that are cut off fail to extract.
    for (u64 cut = 36; cut < n; cut += n / 37 + 1) {
        ContainerList c;
        if (!container_list(f, cut, &a, &c, err, sizeof(err))) continue;
        for (u32 i = 0; i < c.count; ++i) {
            const u8* m = nullptr;
            u64 mn = 0;
            container_extract(&c, i, &a, ~0ull, &m, &mn, err, sizeof(err));
        }
    }
    arena_free(&a);
    free(f);
    tm_lines_free(&t);
}

}  // namespace

TEST(test_cab_fixtures, "cab: makecab / WiX cabinets vs expand listings") {
    check_cab("cab/cab_mszip.cab", "cab/cab_mszip.cab.txt", "MSZIP");
    check_cab("cab/cab_lzx15.cab", "cab/cab_lzx15.cab.txt", "LZX:15");
    check_cab("cab/cab_lzx21.cab", "cab/cab_lzx21.cab.txt", "LZX:21");
    check_cab("cab/cab_stored.cab", "cab/cab_stored.cab.txt", "none");
    check_cab("cab/cab_folders.cab", "cab/cab_folders.cab.txt", "MSZIP + LZX:18 + none");
    check_cab("msi/msi_external/cab1.cab", "msi/msi_external.cab.txt", "MSZIP");
}

TEST(test_cab_unsupported, "cab: Quantum folders and spanned files are listed, not extracted") {
    char path[1024];
    if (!mfb_fixture_path("cab/cab_stored.cab", path, sizeof(path))) return;
    u64 n = 0;
    u8* f = tm_read_file(path, &n);
    if (!f) return;
    Arena a;
    arena_init(&a, 1 * GiB);
    char err[160];
    // Folder 0 claims Quantum.
    u8* q = (u8*)malloc(n);
    memcpy(q, f, n);
    q[36 + 6] = 2;
    q[36 + 7] = 0x0F;
    ContainerList l;
    CHECK(container_list(q, n, &a, &l, err, sizeof(err)));
    CHECK(l.count == 4 && (l.entries[0].flags & CE_UNSUPPORTED));
    const u8* m = nullptr;
    u64 mn = 0;
    CHECK(!container_extract(&l, 0, &a, ~0ull, &m, &mn, err, sizeof(err)) && strstr(err, "Quantum"));
    CHECK(strstr(l.version, "Quantum") != nullptr);
    // File 0 continues from a previous cabinet (iFolder 0xFFFD).
    memcpy(q, f, n);
    const u32 files = q[16] | q[17] << 8;
    q[files + 8] = 0xFD;
    q[files + 9] = 0xFF;
    CHECK(container_list(q, n, &a, &l, err, sizeof(err)) && (l.entries[0].flags & CE_UNSUPPORTED) &&
          !(l.entries[1].flags & CE_UNSUPPORTED));
    free(q);
    arena_free(&a);
    free(f);
}

TEST(test_cab_sfx_probe, "cab: cabinet appended to a PE (SFX) is a payload") {
    char cab_path[1024], pe_path[1024];
    if (!mfb_fixture_path("cab/cab_mszip.cab", cab_path, sizeof(cab_path))) return;
    u64 cn = 0, pn = 0;
    u8* cab = tm_read_file(cab_path, &cn);
    u8* pe = tm_read_file(fixture_path("basic_x64_o2.exe", pe_path, sizeof(pe_path)), &pn);
    CHECK(cab && pe);
    if (cab && pe) {
        u8* both = (u8*)malloc(pn + cn);
        memcpy(both, pe, pn);
        memcpy(both + pn, cab, cn);
        Arena a;
        arena_init(&a, 1 * GiB);
        ContainerList lists[4];
        const u32 nl = ct_lists_of(both, pn + cn, &a, lists, 4);
        bool found = false;
        for (u32 i = 0; i < nl; ++i)
            if (lists[i].kind == CT_CAB) {
                found = true;
                CHECK(lists[i].offset == pn && lists[i].count == 4);
            }
        CHECK(found);
        // Nested member path through the payload.
        const u8* m = nullptr;
        u64 mn = 0;
        char err[160];
        CHECK(ct_open_member(both, pn + cn, "readme.txt", &a, &m, &mn, err, sizeof(err)) && mn == 233);
        arena_free(&a);
        free(both);
    }
    free(cab);
    free(pe);
}

TEST(test_cab_iexpress, "cab: IExpress package (RCDATA CABINET) is a payload") {
    char path[1024];
    if (!mfb_fixture_path("msi_mg/pg_iexpress.exe", path, sizeof(path))) return;
    u64 n = 0;
    u8* f = tm_read_file(path, &n);
    if (!f) return;
    Arena a;
    arena_init(&a, 1 * GiB);
    ContainerList lists[4];
    const u32 nl = ct_lists_of(f, n, &a, lists, 4);
    CHECK(nl == 1 && lists[0].kind == CT_CAB && lists[0].count == 2);
    const u8* m = nullptr;
    u64 mn = 0;
    char err[160];
    CHECK(ct_open_member(f, n, "readme.txt", &a, &m, &mn, err, sizeof(err)) && mn == 25 && !memcmp(m, "PG_IEXPRESS_MARKER_77b0", 23));
    arena_free(&a);
    free(f);
}

static u8* seed_cab(u64* size) {
    char path[1024];
    if (!mfb_fixture_path("cab/cab_folders.cab", path, sizeof(path))) return nullptr;
    return tm_read_file(path, size);
}

static void run_cab(const u8* d, u64 n) {
    fuzz_default_run(d, n);
    Arena a;
    if (!arena_init(&a, 4 * GiB)) return;
    CtBudget b = {};
    b.cap = 64 * MiB;
    const bool mine = ct_budget_begin(&b);
    ContainerList l;
    char err[160];
    if (container_list(d, n, &a, &l, err, sizeof(err)))
        for (u32 i = 0; i < l.count && i < 100; ++i) {
            const u8* m = nullptr;
            u64 mn = 0;
            container_extract(&l, i, &a, 16 * MiB, &m, &mn, err, sizeof(err));
        }
    if (mine) ct_budget_end(&b);
    arena_free(&a);
}

FUZZ_TARGET(s_fuzz_cab, "cab (3 folders)", seed_cab, run_cab);
