// NSIS installers (fmt/installer/nsis*): the 18 makensis fixtures (2.46 ANSI, 3.11 Unicode; zlib / bzip2 / LZMA;
// solid / per block) against their ground truth (tests/fixtures/managed/nsis/*.files.txt, written from demo.nsi):
// members with size + SHA-256, the rebuilt uninstaller, manifest sections / registry / INI / shortcuts / exec / plugin
// calls, metadata tables; plus a stored-header seed and fuzz targets.
#include "test.h"
#include "managed_fixtures_b.h"
#include "fmt/installer/nsis.h"
#include "fmt/ct.h"
#include "fmt/mf.h"
#include "core/arena.h"
#include "core/bcrypt_util.h"
#include "core/decompress.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

u8* ns_read(const char* path, u64* size) {
    FILE* f = fopen(path, "rb");
    if (!f) return nullptr;
    _fseeki64(f, 0, SEEK_END);
    *size = (u64)_ftelli64(f);
    _fseeki64(f, 0, SEEK_SET);
    u8* d = (u8*)malloc(*size ? *size : 1);
    if (d && fread(d, 1, *size, f) != *size) { free(d); d = nullptr; }
    fclose(f);
    return d;
}

// Ground-truth TSV: "[section]\tcol..." header lines, then rows until the next section.
struct NsTruthRow {
    char section[32];
    char* cols[8];
    u32 count;
};
struct NsTruth {
    char* text;
    NsTruthRow rows[128];
    u32 count;
};

bool ns_truth_load(const char* rel, NsTruth* t) {
    char path[1024];
    u64 n = 0;
    t->count = 0;
    t->text = (char*)ns_read(mfb_truth_path(rel, path, sizeof(path)), &n);
    if (!t->text) return false;
    t->text = (char*)realloc(t->text, n + 1);
    t->text[n] = 0;
    char section[32] = "";
    for (char* line = t->text; line && *line;) {
        char* nl = strchr(line, '\n');
        if (nl) *nl = 0;
        const u64 l = strlen(line);
        if (l && line[l - 1] == '\r') line[l - 1] = 0;
        if (line[0] == '[') {
            const char* e = strchr(line, ']');
            const u64 k = e ? (u64)(e - line - 1) : 0;
            snprintf(section, sizeof(section), "%.*s", (int)k, line + 1);
        } else if (line[0] && line[0] != '#' && t->count < 128) {
            NsTruthRow& r = t->rows[t->count++];
            snprintf(r.section, sizeof(r.section), "%s", section);
            r.count = 0;
            char* p = line;
            while (r.count < 8) {
                r.cols[r.count++] = p;
                char* tab = strchr(p, '\t');
                if (!tab) break;
                *tab = 0;
                p = tab + 1;
            }
        }
        line = nl ? nl + 1 : nullptr;
    }
    return true;
}

// Items of the manifest list `key` under section `sec`.
u32 ns_list_items(const MfDoc* d, const char* sec, const char* key, const char** out, u32 cap) {
    const u32 s = mf_find(d, MF_ROOT, sec);
    if (s == MF_NONE) return 0;
    const u32 l = mf_find(d, s, key);
    if (l == MF_NONE) return 0;
    u32 n = 0;
    for (u32 c = d->nodes.data[l].first_child; c != MF_NONE && n < cap; c = d->nodes.data[c].next) out[n++] = d->nodes.data[c].value;
    return n;
}
const char* ns_value(const MfDoc* d, const char* sec, const char* key) {
    const u32 s = mf_find(d, MF_ROOT, sec);
    const u32 v = s == MF_NONE ? MF_NONE : mf_find(d, s, key);
    return v == MF_NONE ? "" : d->nodes.data[v].value;
}
bool ns_has(const char* const* items, u32 n, const char* want) {
    for (u32 i = 0; i < n; ++i)
        if (items[i] && !strcmp(items[i], want)) return true;
    return false;
}

const char* s_fixtures[] = {
    "nsis246_bzip2", "nsis246_bzip2_solid", "nsis246_lzma", "nsis246_lzma_solid", "nsis246_zlib", "nsis246_zlib_solid",
    "nsis311a_bzip2", "nsis311a_bzip2_solid", "nsis311a_lzma", "nsis311a_lzma_solid", "nsis311a_zlib", "nsis311a_zlib_solid",
    "nsis311u_bzip2", "nsis311u_bzip2_solid", "nsis311u_lzma", "nsis311u_lzma_solid", "nsis311u_zlib", "nsis311u_zlib_solid",
};

void check_fixture(const char* name) {
    char rel[128], path[1024];
    snprintf(rel, sizeof(rel), "nsis/%s.exe", name);
    if (!mfb_fixture_path(rel, path, sizeof(path))) return;
    u64 n = 0;
    u8* d = ns_read(path, &n);
    CHECKF(d != nullptr, "%s: unreadable", name);
    if (!d) return;
    Arena arena;
    if (!arena_init(&arena, 4 * GiB)) { free(d); return; }
    const bool v2 = strstr(name, "246") != nullptr, solid = strstr(name, "solid") != nullptr;
    const u8 method = strstr(name, "lzma") ? NSM_LZMA : strstr(name, "bzip2") ? NSM_BZIP2 : NSM_DEFLATE;

    // Container: one NSIS payload, members = truth files + the uninstaller.
    ContainerList lists[4];
    const u32 nl = ct_lists_of(d, n, &arena, lists, 4);
    CHECKF(nl == 1 && lists[0].kind == CT_NSIS, "%s: %u payloads", name, nl);
    const NsisScript* s = nl ? nsis_of_list(&lists[0]) : nullptr;
    CHECKF(s != nullptr, "%s: no script", name);
    if (!s) { arena_free(&arena); free(d); return; }
    CHECKF(s->solid == solid && s->method == method, "%s: solid %d method %u", name, s->solid, s->method);
    CHECKF(s->str_style == (v2 ? NSS_ANSI2 : NSS_UNICODE3) && s->unicode == !v2, "%s: string style %u", name, s->str_style);
    CHECKF(s->variant == NSV_NSIS && s->variant_score[NSV_NSIS] >= s->variant_score[NSV_LOG] &&
               s->variant_score[NSV_NSIS] > s->variant_score[NSV_PARK], "%s: variant %u", name, s->variant);
    CHECK(s->std_layout && s->fh_off > 0 && !(s->fh_flags & 1) && !s->warnings[0]);
    CHECKF(s->entry_count == (v2 ? 64u : 69u), "%s: %u commands", name, s->entry_count);

    char trel[128];
    snprintf(trel, sizeof(trel), "nsis/%s.files.txt", name);
    NsTruth t;
    CHECKF(ns_truth_load(trel, &t), "%s: no truth", trel);
    u32 files = 0;
    for (u32 r = 0; r < t.count; ++r) {
        const NsTruthRow& row = t.rows[r];
        if (strcmp(row.section, "files") || row.count < 3) continue;
        ++files;
        char want[512];
        snprintf(want, sizeof(want), "%s", row.cols[0]);
        for (char* q = want; *q; ++q)
            if (*q == '\\') *q = '/';
        u32 li, ei;
        const bool found = ct_find_in(lists, nl, want, &li, &ei) && !strcmp(lists[li].entries[ei].path, want);
        CHECKF(found, "%s: member %s missing", name, want);
        if (!found) continue;
        const u8* b;
        u64 bn;
        char err[160];
        const bool ok = container_extract(&lists[li], ei, &arena, DEC_DEFAULT_CAP, &b, &bn, err, sizeof(err));
        CHECKF(ok, "%s: extract %s: %s", name, want, err);
        if (!ok) continue;
        u8 h[32];
        char hex[65];
        bcr_hash(BCR_SHA256, b, bn, h);
        bcr_hex(h, 32, hex);
        // The "311a" fixtures were built by makensis 3.11 without `Unicode false`, so they are x86-unicode installers
        // carrying the Unicode plugins, while their truth lists the x86-ansi plugin files (generator assumption).
        const bool ansi_truth_plugin = strstr(name, "311a") && strstr(want, "$PLUGINSDIR/") && !strstr(want, "pgplug");
        const bool same = bn == strtoull(row.cols[1], nullptr, 10) && !strcmp(hex, row.cols[2]);
        const bool unicode_plugin = !strcmp(hex, "b121689861b506dbc9c3797b49bc8a90d555cb7db58cb959165cc758391c00bb") ||
                                    !strcmp(hex, "8b4c47c4cf5e76ec57dd5a050d5acd832a0d532ee875d7b44f6cdaf68f90d37c");
        CHECKF(same || (ansi_truth_plugin && unicode_plugin), "%s: %s size %llu sha %s", name, want, (unsigned long long)bn, hex);
        const bool img = strstr(want, ".exe") || strstr(want, ".dll");
        CHECKF(((lists[li].entries[ei].flags & CE_IMAGE) != 0) == img, "%s: %s flags 0x%X", name, want, lists[li].entries[ei].flags);
    }
    CHECKF(files == 7 && lists[0].count == files + 1, "%s: %u members, %u truth files", name, lists[0].count, files);

    // The uninstaller: stub + icon + body, a PE whose payload is an NSIS uninstaller.
    {
        const u8* b;
        u64 bn;
        char err[160];
        const bool ok = ct_open_member(d, n, "$INSTDIR/uninstall.exe", &arena, &b, &bn, err, sizeof(err));
        CHECKF(ok && bn > s->fh_off && b[0] == 'M' && b[1] == 'Z', "%s: uninstaller %s", name, ok ? "" : err);
        if (ok) {
            ContainerList ul[2];
            const u32 un = ct_lists_of(b, bn, &arena, ul, 2);
            const NsisScript* u = un ? nsis_of_list(&ul[0]) : nullptr;
            CHECKF(u && (u->fh_flags & 1) && u->entry_count == 14 && u->file_count == 0, "%s: uninstaller script", name);
        }
        CHECK(s->uninst && s->uninst->entry_count == 14 && s->uninst->block_num[1] == 1);
    }

    // Manifest from the payload.
    Image img = {};
    LoadOptions o = {};
    o.no_debug_info = true;
    char err[160];
    if (image_load(&img, &arena, d, n, &o, err, sizeof(err))) {
        MfSource src = { &img, lists, nl, name, &arena };
        MfDoc doc;
        mf_init(&doc, &arena);
        mf_build_manifest(&src, &doc);
        const char* sec = "NSIS installer";
        CHECKF(!strcmp(ns_value(&doc, sec, "name"), "Peregrine NSIS fixture"), "%s: name '%s'", name, ns_value(&doc, sec, "name"));
        CHECK(!strcmp(ns_value(&doc, sec, "install dir"), "$PROGRAMFILES\\PeregrineFixture"));
        CHECK(!strcmp(ns_value(&doc, sec, "install dir regkey"), "HKCU\\Software\\PeregrineFixture\\InstallDir"));
        const char* it[64];
        u32 k = ns_list_items(&doc, sec, "install types", it, 64);
        CHECK(k == 2 && !strcmp(it[0], "Full") && !strcmp(it[1], "Minimal"));
        k = ns_list_items(&doc, sec, "pages", it, 64);
        CHECK(k == 4 && !strcmp(it[0], "license") && !strcmp(it[1], "components") && !strcmp(it[2], "directory") &&
              !strcmp(it[3], "instfiles"));
        k = ns_list_items(&doc, sec, "uninstall pages", it, 64);
        CHECK(k == 2 && !strcmp(it[0], "uninstConfirm") && !strcmp(it[1], "instfiles"));
        k = ns_list_items(&doc, sec, "sections", it, 64);
        CHECK(k == 4 && strstr(it[0], "0 Core files [selected, read-only] types: Full, Minimal") &&
              strstr(it[1], "1 Shortcuts [selected] types: Full") && strstr(it[3], "3 Optional extras [unselected] types: -"));
        k = ns_list_items(&doc, sec, "uninstall sections", it, 64);
        CHECK(k == 1 && strstr(it[0], "Uninstall [uninstaller"));
        // Actions vs the truth tables.
        const char* reg[16];
        const u32 nreg = ns_list_items(&doc, sec, "registry", reg, 16);
        const char* ureg[16];
        const u32 nureg = ns_list_items(&doc, sec, "uninstall registry", ureg, 16);
        const char* ini[8];
        const u32 nini = ns_list_items(&doc, sec, "ini", ini, 8);
        const char* sc[8];
        const u32 nsc = ns_list_items(&doc, sec, "shortcut", sc, 8);
        const char* ex[8];
        const u32 nex = ns_list_items(&doc, sec, "exec", ex, 8);
        const char* pl[8];
        const u32 npl = ns_list_items(&doc, sec, "plugin", pl, 8);
        CHECK(nreg == 4 && nureg == 2 && nini == 1 && nsc == 2 && nex == 3 && npl == 4);
        char want[1024];
        for (u32 r = 0; r < t.count; ++r) {
            const NsTruthRow& row = t.rows[r];
            if (!strcmp(row.section, "registry") && row.count >= 5) {
                if (!strncmp(row.cols[0], "Delete", 6)) {
                    snprintf(want, sizeof(want), "%s %s \"%s\"", row.cols[0], row.cols[1], row.cols[2]);
                    CHECKF(ns_has(ureg, nureg, want), "%s: missing %s", name, want);
                } else {
                    snprintf(want, sizeof(want), "%s %s \"%s\" \"%s\" \"%s\"", row.cols[0], row.cols[1], row.cols[2], row.cols[3], row.cols[4]);
                    CHECKF(ns_has(reg, nreg, want), "%s: missing %s", name, want);
                }
            } else if (!strcmp(row.section, "ini") && row.count >= 4) {
                snprintf(want, sizeof(want), "%s [%s] %s=%s", row.cols[0], row.cols[1], row.cols[2], row.cols[3]);
                CHECKF(ns_has(ini, nini, want), "%s: missing %s", name, want);
            } else if (!strcmp(row.section, "shortcuts") && row.count >= 2) {
                snprintf(want, sizeof(want), "%s -> %s%s%s", row.cols[0], row.cols[1], row.count > 2 && row.cols[2][0] ? " " : "",
                         row.count > 2 ? row.cols[2] : "");
                CHECKF(ns_has(sc, nsc, want), "%s: missing %s", name, want);
            } else if (!strcmp(row.section, "exec") && row.count >= 2) {
                snprintf(want, sizeof(want), "%s %s", row.cols[0], row.cols[1]);
                CHECKF(ns_has(ex, nex, want), "%s: missing %s", name, want);
            } else if (!strcmp(row.section, "plugins") && row.count >= 3) {
                snprintf(want, sizeof(want), "%s::%s %s", row.cols[0], row.cols[1], row.cols[2]);
                CHECKF(ns_has(pl, npl, want), "%s: missing %s", name, want);
            }
        }
        // Metadata tables: commands render, every file row has a path.
        for (u32 i = 0; i < mf_tables_count(); ++i) {
            const MfTableProvider* tp = mf_tables_at(i);
            if (strncmp(tp->name, "NSIS", 4) || !tp->applies(&src)) continue;
            void* st = tp->open ? tp->open(&src) : nullptr;
            for (u32 tb = 0; tb < tp->table_count; ++tb) {
                const MfTableDesc& td = tp->tables[tb];
                const u32 rows = td.rows(&src, st);
                if (!strcmp(td.name, "commands")) CHECK(rows == s->entry_count);
                if (!strcmp(td.name, "uninstall_commands")) CHECK(rows == 14);
                if (!strcmp(td.name, "sections")) CHECK(rows == 5);
                if (!strcmp(td.name, "files")) CHECK(rows == 8);
                if (!strcmp(td.name, "actions")) CHECK(rows == 16);
                for (u32 r = 0; r < rows; ++r)
                    for (u32 c = 0; c < td.col_count; ++c) {
                        MfCell cell = {};
                        char buf[1024];
                        td.cell(&src, st, r, c, &cell, buf, sizeof(buf));
                    }
            }
        }
        mf_free(&doc);
        image_free(&img);
    } else {
        CHECKF(false, "%s: %s", name, err);
    }
    free(t.text);
    arena_free(&arena);
    free(d);
}

}  // namespace

TEST(test_nsis_fixtures, "NSIS: makensis 2.46 / 3.11 fixtures vs demo.nsi") {
    for (const char* f : s_fixtures) check_fixture(f);
}

TEST(test_nsis_ansi3, "NSIS: 3.11 ANSI build (tools/installers/nsis3_ansi.nsi)") {
    char path[1024];
    if (!mfb_fixture_path("nsis_extra/nsis311ansi_lzma.exe", path, sizeof(path))) return;
    u64 n = 0;
    u8* d = ns_read(path, &n);
    Arena a;
    if (!d || !arena_init(&a, 1 * GiB)) { free(d); return; }
    ContainerList l[2];
    const u32 nl = ct_lists_of(d, n, &a, l, 2);
    const NsisScript* s = nl ? nsis_of_list(&l[0]) : nullptr;
    CHECK(s && s->str_style == NSS_ANSI3 && !s->unicode && s->variant == NSV_NSIS && s->method == NSM_LZMA && !s->solid);
    if (s) {
        char b[256];
        CHECK(!strcmp(nsis_string(s, -3, b, sizeof(b)), "Peregrine NSIS3 ANSI") &&
              !strcmp(nsis_string(s, s->install_dir, b, sizeof(b)), "$LOCALAPPDATA\\PeregrineAnsi"));
        CHECK(s->file_count == 3 && !strcmp(s->files[0].path, "$INSTDIR\\docs\\readme.txt") && s->files[1].plugin &&
              s->files[2].uninstaller && s->uninst && s->uninst->str_style == NSS_ANSI3);
        const u8* r;
        u64 rn;
        char err[128];
        u8 h[32];
        char hex[65];
        CHECK(ct_open_member(d, n, "$INSTDIR/docs/readme.txt", &a, &r, &rn, err, sizeof(err)) && rn == 233 &&
              bcr_hash(BCR_SHA256, r, rn, h));
        bcr_hex(h, 32, hex);
        CHECK(!strcmp(hex, "b7f1281a2194ab3cc33e64f2f6868b0a101e98395123e069bc973c668030ebae"));
        bool plugin = false, reg = false;
        for (u32 i = 0; i < s->entry_count; ++i) {
            nsis_format_entry(s, i, b, sizeof(b));
            plugin |= !strcmp(b, "CallPlugin System.dll::Call");
            reg |= !strcmp(b, "WriteRegStr HKCU \"Software\\PeregrineAnsi\" \"Path\" \"$INSTDIR\"");
        }
        CHECK(plugin && reg);
    }
    arena_free(&a);
    free(d);
}

TEST(test_nsis_strings, "NSIS: variables, commands, firstheader scan") {
    char b[64];
    CHECK(!strcmp(nsis_var_name(0, b, sizeof(b)), "$0") && !strcmp(nsis_var_name(13, b, sizeof(b)), "$R3") &&
          !strcmp(nsis_var_name(21, b, sizeof(b)), "$INSTDIR") && !strcmp(nsis_var_name(26, b, sizeof(b)), "$PLUGINSDIR") &&
          !strcmp(nsis_var_name(40, b, sizeof(b)), "$_40_"));
    CHECK(!strcmp(nsis_root_key_name((i32)0x80000002u), "HKLM") && !strcmp(nsis_op_name(NSO_EXTRACTFILE), "File"));
    // Firstheader only at 512-byte aligned offsets, with valid flags.
    u8 buf[2048] = {};
    const u32 sig = 0xDEADBEEF;
    memcpy(buf + 1024 + 4, &sig, 4);
    memcpy(buf + 1024 + 8, "NullsoftInst", 12);
    CHECK(nsis_find_firstheader(buf, sizeof(buf), 0) == 1024 && nsis_find_firstheader(buf, sizeof(buf), 1536) == ~0ull);
    memcpy(buf + 100 + 4, &sig, 4);
    memcpy(buf + 100 + 8, "NullsoftInst", 12);
    CHECK(nsis_find_firstheader(buf, sizeof(buf), 0) == 1024);
    buf[1024] = 0x40;   // unknown flag bits
    CHECK(nsis_find_firstheader(buf, sizeof(buf), 0) == ~0ull);
    // A firstheader with garbage after it fails cleanly.
    buf[1024] = 0;
    Arena a;
    if (arena_init(&a, 1 * GiB)) {
        NsisScript s;
        char err[128];
        CHECK(!nsis_parse(buf, sizeof(buf), 1024, &a, &s, err, sizeof(err)));
        CHECK(!nsis_parse(buf, 1030, 1024, &a, &s, err, sizeof(err)));
        arena_free(&a);
    }
}

// ---- fuzz seeds ----

namespace {

// nsis311u_zlib.exe's body with the header stored uncompressed (no stub, no CRC): mutations reach the header parser.
u8* seed_stored(u64* size) {
    char path[1024];
    if (!mfb_fixture_path("nsis/nsis246_zlib.exe", path, sizeof(path))) return nullptr;
    u64 n = 0;
    u8* d = ns_read(path, &n);
    if (!d) return nullptr;
    Arena a;
    u8* out = nullptr;
    if (arena_init(&a, 1 * GiB)) {
        NsisScript s;
        char err[128];
        const u64 fh = nsis_find_firstheader(d, n, 0);
        if (fh != ~0ull && nsis_parse(d, n, fh, &a, &s, err, sizeof(err)) && !s.solid) {
            const u64 data_n = fh + s.body_len - 4 - s.data_base;
            const u64 total = 28 + 4 + s.hdr_size + data_n;
            out = (u8*)malloc(total);
            if (out) {
                memcpy(out, d + fh, 28);
                const u32 flags = 4, all = (u32)total, hl = s.hdr_size;
                memcpy(out, &flags, 4);
                memcpy(out + 24, &all, 4);
                memcpy(out + 28, &hl, 4);
                memcpy(out + 32, s.hdr, s.hdr_size);
                memcpy(out + 32 + s.hdr_size, d + s.data_base, data_n);
                *size = total;
            }
        }
        arena_free(&a);
    }
    free(d);
    return out;
}

u8* seed_exe(u64* size) {
    char path[1024];
    if (!mfb_fixture_path("nsis/nsis311u_lzma.exe", path, sizeof(path))) return nullptr;
    return ns_read(path, size);
}

void run_nsis(const u8* d, u64 n) {
    Arena a;
    if (!arena_init(&a, 4 * GiB)) return;
    ContainerList lists[4];
    const u32 nl = ct_lists_of(d, n, &a, lists, 4);
    for (u32 i = 0; i < nl; ++i) {
        for (u32 k = 0; k < lists[i].count && k < 64; ++k) {
            const u8* out;
            u64 sz;
            char err[128];
            container_extract(&lists[i], k, &a, 1 << 20, &out, &sz, err, sizeof(err));
        }
        if (const NsisScript* s = nsis_of_list(&lists[i])) {
            char buf[2048];
            for (u32 e = 0; e < s->entry_count && e < 4096; ++e) nsis_format_entry(s, e, buf, sizeof(buf));
            for (i32 p = -70; p < 300; ++p) nsis_string(s, p, buf, sizeof(buf));
        }
    }
    arena_free(&a);
    fuzz_default_run(d, n);
}

}  // namespace

TEST(test_nsis_stored_seed, "NSIS: stored header body (no stub)") {
    u64 n = 0;
    u8* d = seed_stored(&n);
    if (!d) return;
    Arena a;
    if (arena_init(&a, 1 * GiB)) {
        ContainerList l[2];
        const u32 nl = ct_lists_of(d, n, &a, l, 2);
        const NsisScript* s = nl ? nsis_of_list(&l[0]) : nullptr;
        CHECK(s && s->method == NSM_STORED && s->fh_off == 0 && s->entry_count == 64 && l[0].count == 8);
        // No stub: the uninstaller is its body alone.
        const u8* b;
        u64 bn;
        char err[128];
        const bool ok = ct_open_member(d, n, "readme.txt", &a, &b, &bn, err, sizeof(err));
        CHECKF(ok && bn == 233, "%s", ok ? "size" : err);
        arena_free(&a);
    }
    free(d);
}

FUZZ_TARGET(s_fuzz_nsis_stored, "NSIS body (stored header)", seed_stored, run_nsis);
FUZZ_TARGET(s_fuzz_nsis_exe, "NSIS installer (LZMA)", seed_exe, run_nsis);
