// MSI / compound file reader (docs/MANAGED.md §3.11): synthetic compound files (512 / 4096-byte sectors, DIFAT,
// non-contiguous chains, broken chains / trees), synthetic databases (long string references, > 64 KiB strings), and
// the WiX fixtures of tools/managed_fixtures_b compared with their Windows Installer API dumps (every table, the
// summary information, the stream list, the installed files against the cabinet listing).
#include "test.h"
#include "test_msi_util.h"
#include "managed_fixtures_b.h"
#include "fmt/installer/cfb.h"
#include "fmt/installer/msi.h"
#include "fmt/ct.h"
#include "fmt/mf.h"
#include "core/arena.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

u8* pattern(u32 n, u32 seed) {
    u8* d = (u8*)malloc(n ? n : 1);
    u32 x = seed * 2654435761u + 1;
    for (u32 i = 0; i < n; ++i) { x = x * 1103515245u + 12345u; d[i] = (u8)(x >> 16); }
    return d;
}

bool stream_eq(const CfbFile* f, u32 e, Arena* a, const u8* want, u32 n) {
    const u8* p = nullptr;
    u64 got = 0;
    bool trunc = false;
    return cfb_stream(f, e, a, ~0ull, &p, &got, &trunc) && !trunc && got == n && (!n || !memcmp(p, want, n));
}

bool memmem_find(const u8* d, u64 n, const char* s) {
    const u64 k = strlen(s);
    for (u64 i = 0; i + k <= n; ++i)
        if (!memcmp(d + i, s, k)) return true;
    return false;
}

u32 find_ascii(const CfbFile* f, u32 parent, const char* name) {
    u16 w[32];
    u32 n = 0;
    for (; name[n] && n < 31; ++n) w[n] = (u8)name[n];
    return cfb_find_child(f, parent, w, n);
}

// Builds and checks a compound file with small (mini stream) and big streams in a storage.
void check_cfb_layout(u32 shift, bool reverse, bool left) {
    u8* small1 = pattern(100, 1);
    u8* small2 = pattern(4095, 2);
    u8* big1 = pattern(4096, 3);
    u8* big2 = pattern(70000, 4);
    const TmCfbNode nodes[] = {
        { "Alpha", nullptr, 0, CFB_STREAM, -1, small1, 100 },
        { "Store", nullptr, 0, CFB_STORAGE, -1, nullptr, 0 },
        { "Beta", nullptr, 0, CFB_STREAM, 1, small2, 4095 },
        { "Gamma", nullptr, 0, CFB_STREAM, 1, big1, 4096 },
        { "Delta", nullptr, 0, CFB_STREAM, -1, big2, 70000 },
        { "Empty", nullptr, 0, CFB_STREAM, -1, nullptr, 0 },
    };
    TmCfbOpts o = {};
    o.shift = shift;
    o.reverse_chains = reverse;
    o.left_chain = left;
    u64 n = 0;
    u8* f = tm_cfb_build(nodes, ARRAY_COUNT(nodes), o, &n);
    Arena a;
    arena_init(&a, 1 * GiB);
    CfbFile c;
    char err[128];
    CHECK(cfb_detect(f, n));
    const bool ok = cfb_open(f, n, &a, &c, err, sizeof(err));
    CHECKF(ok, "cfb_open (shift %u): %s", shift, err);
    if (ok) {
        CHECKF(!c.warnings[0], "cfb warnings (shift %u): %s", shift, c.warnings);
        CHECK(c.sector_size == (1u << shift));
        CHECK(c.order_count == 6);
        const u32 alpha = find_ascii(&c, 0, "Alpha"), store = find_ascii(&c, 0, "Store"), delta = find_ascii(&c, 0, "Delta");
        const u32 beta = store != CFB_NONE ? find_ascii(&c, store, "Beta") : CFB_NONE;
        const u32 gamma = store != CFB_NONE ? find_ascii(&c, store, "Gamma") : CFB_NONE;
        CHECK(alpha != CFB_NONE && store != CFB_NONE && delta != CFB_NONE && beta != CFB_NONE && gamma != CFB_NONE);
        CHECK(find_ascii(&c, 0, "Beta") == CFB_NONE);          // only inside the storage
        CHECKF(stream_eq(&c, alpha, &a, small1, 100), "mini stream (shift %u)", shift);
        CHECKF(stream_eq(&c, beta, &a, small2, 4095), "mini stream at the cutoff - 1 (shift %u)", shift);
        CHECKF(stream_eq(&c, gamma, &a, big1, 4096), "regular stream at the cutoff (shift %u)", shift);
        CHECKF(stream_eq(&c, delta, &a, big2, 70000), "big stream (shift %u reverse %d)", shift, reverse);
        CHECK(stream_eq(&c, find_ascii(&c, 0, "Empty"), &a, nullptr, 0));
        if (beta != CFB_NONE) CHECK(c.entries[beta].depth == 2 && c.entries[beta].parent == store);
        // Contiguous big streams point into the file, reversed chains are copied.
        const u8* p = nullptr;
        u64 got = 0;
        cfb_stream(&c, delta, &a, ~0ull, &p, &got, nullptr);
        CHECK((p >= f && p < f + n) == !reverse);
        // Partial read honours the cap.
        cfb_stream(&c, delta, &a, 1000, &p, &got, nullptr);
        CHECK(got == 1000 && !memcmp(p, big2, 1000));
        char name[64];
        cfb_name_utf8(&c.entries[delta], name, sizeof(name));
        CHECK(!strcmp(name, "Delta"));
    }
    arena_free(&a);
    free(f); free(small1); free(small2); free(big1); free(big2);
}

}  // namespace

TEST(test_cfb_layouts, "cfb: v3 / v4 sectors, mini stream, storages, chains") {
    check_cfb_layout(9, false, false);
    check_cfb_layout(12, false, false);
    check_cfb_layout(9, true, true);
    check_cfb_layout(12, true, false);
}

TEST(test_cfb_difat, "cfb: DIFAT beyond the 109 header entries") {
    // > 109 FAT sectors with 512-byte sectors needs > 13952 sectors (~7 MiB).
    const u32 big = 7600 * 1024;
    u8* data = pattern(big, 9);
    const TmCfbNode nodes[] = { { "Huge", nullptr, 0, CFB_STREAM, -1, data, big } };
    TmCfbOpts o = {};
    o.shift = 9;
    u64 n = 0;
    u8* f = tm_cfb_build(nodes, 1, o, &n);
    CHECK((f[0x48] | f[0x49] << 8) > 0);                      // DIFAT sectors used
    Arena a;
    arena_init(&a, 1 * GiB);
    CfbFile c;
    char err[128];
    const bool ok = cfb_open(f, n, &a, &c, err, sizeof(err));
    CHECKF(ok, "cfb_open: %s", err);
    if (ok) {
        CHECKF(!c.warnings[0], "warnings: %s", c.warnings);
        CHECK(stream_eq(&c, find_ascii(&c, 0, "Huge"), &a, data, big));
    }
    arena_free(&a);
    free(f);
    free(data);
}

TEST(test_cfb_damage, "cfb: cycles, bad links, truncation degrade") {
    u8* s1 = pattern(9000, 5);
    u8* s2 = pattern(300, 6);
    const TmCfbNode nodes[] = { { "One", nullptr, 0, CFB_STREAM, -1, s1, 9000 }, { "Two", nullptr, 0, CFB_STREAM, -1, s2, 300 } };
    TmCfbOpts o = {};
    o.shift = 9;
    u64 n = 0;
    u8* f = tm_cfb_build(nodes, 2, o, &n);
    Arena a;
    arena_init(&a, 1 * GiB);
    char err[128];
    // 1. FAT cycle: the big stream's second sector points back to its first.
    {
        u8* g = (u8*)malloc(n);
        memcpy(g, f, n);
        const u32 fat0 = g[0x4C] | g[0x4D] << 8 | g[0x4E] << 16 | (u32)g[0x4F] << 24;
        u8* fat = g + ((u64)fat0 + 1) * 512;
        fat[4] = 0; fat[5] = 0; fat[6] = 0; fat[7] = 0;    // sector 1 -> sector 0
        CfbFile c;
        if (cfb_open(g, n, &a, &c, err, sizeof(err))) {
            const u8* p = nullptr;
            u64 got = 0;
            bool trunc = false;
            const u32 one = find_ascii(&c, 0, "One");
            CHECK(one != CFB_NONE && cfb_stream(&c, one, &a, ~0ull, &p, &got, &trunc));
            CHECK(got <= 9000);
        }
        free(g);
    }
    // 2. Directory: the root's child points at itself / siblings form a loop.
    {
        u8* g = (u8*)malloc(n);
        memcpy(g, f, n);
        const u32 dir = g[0x30] | g[0x31] << 8;
        u8* root = g + ((u64)dir + 1) * 512;
        u8* e1 = root + 128;
        e1[0x48] = 1; e1[0x49] = 0; e1[0x4A] = 0; e1[0x4B] = 0;    // One.right = One
        CfbFile c;
        CHECK(cfb_open(g, n, &a, &c, err, sizeof(err)));
        CHECK(c.warnings[0] != 0);
        CHECK(c.order_count <= 2);
        root[0x4C] = 0;                                             // root.child = root
        CHECK(cfb_open(g, n, &a, &c, err, sizeof(err)) && c.order_count == 0);
        free(g);
    }
    // 3. Every truncation: never fails badly.
    for (u64 cut = 0; cut < n; cut += 97) {
        CfbFile c;
        if (!cfb_open(f, cut, &a, &c, err, sizeof(err))) continue;
        for (u32 i = 0; i < c.order_count; ++i) {
            const u8* p = nullptr;
            u64 got = 0;
            cfb_stream(&c, c.order[i], &a, ~0ull, &p, &got, nullptr);
        }
    }
    arena_free(&a);
    free(f); free(s1); free(s2);
}

TEST(test_msi_names, "msi: stream-name packing") {
    const char* names[] = { "_StringPool", "Binary.CaDll", "cab1.cab", "A", "x_y.z9", "Icon.app_ico" };
    for (const char* nm : names) {
        for (int table = 0; table < 2; ++table) {
            u16 w[64];
            const u32 wn = tm_msi_encode(nm, table != 0, w, 64);
            char out[128];
            bool is_table = false;
            msi_decode_name(w, wn, out, sizeof(out), &is_table);
            CHECKF(!strcmp(out, nm) && is_table == (table != 0), "decode(%s) = %s", nm, out);
        }
    }
    const u16 raw[] = { 5, 'S', 'u', 'm' };                   // control characters are dropped
    char out[32];
    msi_decode_name(raw, 4, out, sizeof(out), nullptr);
    CHECK(!strcmp(out, "Sum"));
}

namespace {

// A small database: Property (string key) + CustomAction (i2, nullable strings) + Binary (stream column).
void check_synthetic_db(bool long_refs, u32 shift) {
    static const TmMsiCol prop_cols[] = { { "Property", 0x2D48 }, { "Value", 0x0F00 } };      // s72 key, l0
    static const TmMsiCol ca_cols[] = { { "Action", 0x2D48 }, { "Type", 0x0502 }, { "Source", 0x1D48 }, { "Target", 0x1DFF },
                                        { "ExtendedType", 0x1104 } };
    static const TmMsiCol bin_cols[] = { { "Name", 0x2D48 }, { "Data", 0x0900 } };
    char* longval = (char*)malloc(70001);
    for (u32 i = 0; i < 70000; ++i) longval[i] = (char)('a' + i % 26);
    longval[70000] = 0;
    const char* prop_cells[] = { "ProductName", "Synthetic", "ProductCode", "{11111111-2222-3333-4444-555555555555}",
                                 "Long", longval };
    const char* ca_cells[] = { "CaA", "3137", "Bin1", "Entry", "",
                               "CaB", "-5", "", "", "70000" };
    const char* bin_cells[] = { "Bin1", "" };
    const TmMsiTable tables[] = {
        { "Property", prop_cols, 2, prop_cells, 3 },
        { "CustomAction", ca_cols, 5, ca_cells, 2 },
        { "Binary", bin_cols, 2, bin_cells, 1 },
    };
    u8* dll = pattern(5000, 7);
    dll[0] = 'M'; dll[1] = 'Z';
    const TmMsiStream streams[] = { { "Binary.Bin1", dll, 5000 } };
    u64 n = 0;
    u8* f = tm_msi_build(tables, 3, streams, 1, long_refs, shift, &n);
    free(longval);
    Arena a;
    arena_init(&a, 1 * GiB);
    MsiDb db;
    char err[128];
    CHECK(msi_detect(f, n));
    const bool ok = msi_open(f, n, &a, &db, err, sizeof(err));
    CHECKF(ok, "msi_open: %s", err);
    if (ok) {
        CHECKF(!db.warnings[0] && !db.cfb.warnings[0], "warnings: %s / %s", db.warnings, db.cfb.warnings);
        CHECK(db.kind == MSIK_PACKAGE);
        CHECK(db.ref_size == (long_refs ? 3 : 2));
        CHECK(db.codepage == 1252);
        CHECK(db.table_count == 3);
        const MsiTable* p = msi_table(&db, "Property");
        const MsiTable* c = msi_table(&db, "CustomAction");
        CHECK(p && p->rows == 3 && p->key_count == 1 && c && c->rows == 2);
        if (p && c) {
            const u32 r = msi_find_row(&db, p, "Long");
            const char* v = r != 0xFFFFFFFFu ? msi_str(&db, p, r, 1) : nullptr;
            CHECK(v && strlen(v) == 70000 && v[69999] == 'a' + 69999 % 26);
            i32 x = 0;
            CHECK(msi_int(&db, c, 0, 1, &x) && x == 3137);
            CHECK(msi_int(&db, c, 1, 1, &x) && x == -5);
            CHECK(!msi_int(&db, c, 0, 4, &x));                    // null i4
            CHECK(msi_int(&db, c, 1, 4, &x) && x == 70000);
            CHECK(!msi_str(&db, c, 1, 2));                         // null string
            char buf[64], ty[8];
            CHECK(!strcmp(msi_cell_text(&db, c, 0, 2, buf, sizeof(buf)), "Bin1"));
            CHECK(!strcmp(msi_type_text(c->cols[3].type, ty, sizeof(ty)), "S255"));
            CHECK(!strcmp(msi_type_text(p->cols[1].type, ty, sizeof(ty)), "l0"));
            const MsiTable* b = msi_table(&db, "Binary");
            CHECK(b && !strcmp(msi_cell_text(&db, b, 0, 1, buf, sizeof(buf)), "<stream 5000 bytes>"));
            CHECK(!strcmp(msi_type_text(b->cols[1].type, ty, sizeof(ty)), "v0"));
        }
    }
    // Container view: the PE stream is an image member, tables are listed under tables/.
    ContainerList l;
    CHECK(container_detect(f, n) == CT_CFB);
    if (container_list(f, n, &a, &l, err, sizeof(err))) {
        const u32 bi = container_find(&l, "Binary.Bin1");
        CHECK(bi != CE_NONE && (l.entries[bi].flags & CE_IMAGE));
        CHECK(container_find(&l, "tables/Property") != CE_NONE);
        const u8* m = nullptr;
        u64 mn = 0;
        CHECK(bi != CE_NONE && container_extract(&l, bi, &a, ~0ull, &m, &mn, err, sizeof(err)) && mn == 5000 && !memcmp(m, dll, 5000));
        CHECK(!strncmp(l.version, "MSI package", 11));
    }
    arena_free(&a);
    free(f);
    free(dll);
}

}  // namespace

TEST(test_msi_synthetic, "msi: synthetic databases (2 / 3-byte string refs, long strings, 512 / 4096 sectors)") {
    check_synthetic_db(false, 9);
    check_synthetic_db(true, 9);
    check_synthetic_db(false, 12);
    check_synthetic_db(true, 12);
}

TEST(test_msi_ca_types, "msi: custom action type bits") {
    struct Case { u32 type; const char* what; const char* source; bool deferred, system, async, ignore; const char* flag; };
    const Case cases[] = {
        { 1, "DLL", "Binary", false, false, false, false, "immediate" },
        { 3137, "DLL", "Binary", true, true, false, true, "no-impersonate (runs as SYSTEM)" },
        { 3266, "EXE", "Binary", true, true, true, true, "async no-wait" },
        { 7174, "VBScript", "Binary", true, true, false, false, "64-bit script" },
        { 4165, "JScript", "Binary", false, false, false, true, "ignore return" },
        { 7269, "JScript", "-", true, true, false, true, "deferred" },
        { 4198, "VBScript", "-", false, false, false, true, "immediate" },
        { 1618, "EXE", "File", true, false, false, true, "commit" },
        { 3170, "EXE", "Directory (working dir)", true, true, false, true, "deferred" },
        { 51, "set property", "Property", false, false, false, false, "immediate" },
        { 35, "set directory", "Directory", false, false, false, false, "immediate" },
        { 19, "error message", "-", false, false, false, false, "immediate" },
        { 50, "EXE", "Property (path)", false, false, false, false, "immediate" },
        { 0x500 | 1, "DLL", "Binary", true, false, false, false, "rollback" },
        { 0x80 | 2, "EXE", "Binary", false, false, true, false, "async wait" },
        { 7, "nested install", "substorage", false, false, false, false, "immediate" },
    };
    for (const Case& c : cases) {
        MsiCaInfo ci;
        char flags[200];
        msi_ca_decode(c.type, &ci, flags, sizeof(flags));
        CHECKF(!strcmp(ci.what, c.what) && !strcmp(ci.source, c.source), "type %u: %s / %s", c.type, ci.what, ci.source);
        CHECKF(ci.deferred == c.deferred && ci.system == c.system && ci.async == c.async && ci.ignore_return == c.ignore,
               "type %u flags: %s", c.type, flags);
        CHECKF(strstr(flags, c.flag) != nullptr, "type %u: '%s' lacks '%s'", c.type, flags, c.flag);
    }
}

// ---- WiX fixtures vs the Windows Installer API dumps ----

namespace {

// "a\tb" with control characters escaped like msi_dump.ps1 does.
void row_text(const MsiDb* db, const MsiTable* t, u32 r, char* out, u32 cap) {
    u32 o = 0;
    out[0] = 0;
    for (u32 c = 0; c < t->col_count && o + 2 < cap; ++c) {
        char buf[1024];
        const char* v = msi_cell_text(db, t, r, c, buf, sizeof(buf));
        if (c) out[o++] = '\t';
        for (; *v && o + 3 < cap; ++v) {
            if (*v == '\r' && v[1] == '\n') continue;
            if (*v == '\n' || *v == '\r') { out[o++] = '\\'; out[o++] = 'n'; }
            else if (*v == '\t') { out[o++] = '\\'; out[o++] = 't'; }
            else out[o++] = *v;
        }
    }
    out[o] = 0;
}

int str_cmp(const void* a, const void* b) { return strcmp(*(const char* const*)a, *(const char* const*)b); }

void check_against_dump(const char* fixture, const char* tables_txt, const char* cab_txt) {
    char path[1024], tpath[1024];
    if (!mfb_fixture_path(fixture, path, sizeof(path))) return;
    u64 n = 0;
    u8* f = tm_read_file(path, &n);
    TmLines truth;
    const bool have_truth = tm_lines_load(mfb_truth_path(tables_txt, tpath, sizeof(tpath)), &truth);
    CHECKF(f && have_truth, "%s: fixture or %s missing", fixture, tables_txt);
    if (!f || !have_truth) { free(f); return; }
    Arena a;
    arena_init(&a, 4 * GiB);
    MsiDb db;
    char err[160];
    const bool ok = msi_open(f, n, &a, &db, err, sizeof(err));
    CHECKF(ok, "%s: %s", fixture, err);
    if (!ok) { arena_free(&a); free(f); tm_lines_free(&truth); return; }
    CHECKF(!db.warnings[0] && !db.cfb.warnings[0], "%s warnings: %s / %s", fixture, db.warnings, db.cfb.warnings);
    // Tables: same names, columns, types and rows (as sorted multisets).
    u32 tables_seen = 0;
    char** mine = (char**)malloc(65536 * sizeof(char*));
    for (u32 i = 0; i < truth.count; ++i) {
        if (strncmp(truth.lines[i], "[table ", 7)) continue;
        char name[128];
        const char* close = strchr(truth.lines[i], ']');
        if (!close) continue;
        snprintf(name, sizeof(name), "%.*s", (int)(close - truth.lines[i] - 7), truth.lines[i] + 7);
        ++tables_seen;
        const MsiTable* t = msi_table(&db, name);
        CHECKF(t != nullptr, "%s: table %s missing", fixture, name);
        if (!t) continue;
        // Columns: "[table X]\tA\tB" and "#types\ts72\ti2".
        char cols[2048] = {}, types[512] = {};
        u32 o = 0, to = 0;
        for (u32 c = 0; c < t->col_count; ++c) {
            char ty[16];
            o += (u32)snprintf(cols + o, sizeof(cols) - o, "\t%s", t->cols[c].name);
            to += (u32)snprintf(types + to, sizeof(types) - to, "\t%s", msi_type_text(t->cols[c].type, ty, sizeof(ty)));
        }
        CHECKF(!strcmp(close + 1, cols), "%s: %s columns '%s' vs '%s'", fixture, name, cols, close + 1);
        CHECKF(i + 1 < truth.count && !strncmp(truth.lines[i + 1], "#types", 6) && !strcmp(truth.lines[i + 1] + 6, types),
               "%s: %s types '%s'", fixture, name, types);
        u32 k = i + 2, rows = 0;
        while (k + rows < truth.count && truth.lines[k + rows][0] != '[') ++rows;
        CHECKF(rows == t->rows, "%s: %s has %u rows, dump %u", fixture, name, t->rows, rows);
        if (rows != t->rows || rows > 65536) continue;
        for (u32 r = 0; r < rows; ++r) {
            char text[8192];
            row_text(&db, t, r, text, sizeof(text));
            mine[r] = _strdup(text);
        }
        char** theirs = truth.lines + k;
        char** sorted = (char**)malloc(rows * sizeof(char*) + 1);
        memcpy(sorted, theirs, rows * sizeof(char*));
        qsort(mine, rows, sizeof(char*), str_cmp);
        qsort(sorted, rows, sizeof(char*), str_cmp);
        for (u32 r = 0; r < rows; ++r) CHECKF(!strcmp(mine[r], sorted[r]), "%s: %s row\n  mine: %s\n  dump: %s", fixture, name, mine[r], sorted[r]);
        for (u32 r = 0; r < rows; ++r) free(mine[r]);
        free(sorted);
    }
    free(mine);
    CHECKF(tables_seen == db.table_count, "%s: %u tables, dump %u", fixture, db.table_count, tables_seen);
    // Summary information (strings and numbers; the times are local time in the dump).
    MsiSummary sum;
    CHECK(msi_summary(&db, &a, &sum));
    u32 cnt = 0;
    const u32 s0 = tm_lines_section(&truth, "[summary]", &cnt);
    for (u32 i = 0; i < cnt; ++i) {
        char* c[3] = {};
        char line[1024];
        snprintf(line, sizeof(line), "%s", truth.lines[s0 + i]);
        c[0] = line;
        c[1] = strchr(c[0], '\t');
        if (c[1]) { *c[1]++ = 0; c[2] = strchr(c[1], '\t'); }
        if (!c[2]) continue;
        *c[2]++ = 0;
        const u32 pid = (u32)atoi(c[0]);
        if (pid == 12 || pid == 13) continue;
        const MsiSummaryProp* p = msi_summary_get(&sum, pid);
        char buf[512];
        CHECKF(p && !strcmp(msi_summary_text(p, buf, sizeof(buf)), c[2]), "%s: summary %u '%s' vs '%s'", fixture, pid,
               p ? msi_summary_text(p, buf, sizeof(buf)) : "-", c[2]);
        CHECK(!strcmp(msi_summary_name(pid), c[1]));
    }
    // Streams (root, not tables).
    const u32 st0 = tm_lines_section(&truth, "[streams]", &cnt);
    u32 mine_streams = 0;
    for (u32 i = 0; i < db.cfb.order_count; ++i) {
        const u32 e = db.cfb.order[i];
        if (db.cfb.entries[e].parent || db.cfb.entries[e].type != CFB_STREAM || db.is_table[e]) continue;
        ++mine_streams;
        char line[300];
        snprintf(line, sizeof(line), "%s\t<stream %llu bytes>", db.names[e], (unsigned long long)db.cfb.entries[e].size);
        bool found = false;
        for (u32 k = 0; k < cnt && !found; ++k) {
            char clean[300];                                  // the dump keeps "\005SummaryInformation"
            u32 o = 0;
            for (const char* q = truth.lines[st0 + k]; *q && o + 1 < sizeof(clean); ++q)
                if ((u8)*q >= 0x20 || *q == '\t') clean[o++] = *q;
            clean[o] = 0;
            found = !strcmp(clean, line);
        }
        CHECKF(found, "%s: stream '%s' not in the dump", fixture, line);
    }
    CHECKF(mine_streams == cnt, "%s: %u streams, dump %u", fixture, mine_streams, cnt);
    // Installed files: extracted through the container row, hashed like the cabinet listing (File key -> sha256).
    TmLines cab;
    if (cab_txt && tm_lines_load(mfb_truth_path(cab_txt, tpath, sizeof(tpath)), &cab)) {
        ContainerList l;
        CHECK(container_list(f, n, &a, &l, err, sizeof(err)));
        const u32 c0 = tm_lines_section(&cab, "[cab]", &cnt);
        u32 checked = 0;
        for (u32 i = 0; i < l.count; ++i) {
            const ContainerEntry& e = l.entries[i];
            if (strncmp(e.path, "files/", 6) || !e.label) continue;
            const u8* m = nullptr;
            u64 mn = 0;
            const bool got = container_extract(&l, i, &a, ~0ull, &m, &mn, err, sizeof(err));
            if (!got) { CHECKF(e.flags & CE_UNSUPPORTED, "%s: %s: %s", fixture, e.path, err); continue; }
            char hex[65];
            tm_sha256_hex(m, mn, hex);
            char want[200];
            snprintf(want, sizeof(want), "%s\t%llu\t%s", e.label, (unsigned long long)mn, hex);
            bool found = false;
            for (u32 k = 0; k < cnt && !found; ++k) found = !strcmp(cab.lines[c0 + k], want);
            CHECKF(found, "%s: %s (%s) does not match the cabinet listing", fixture, e.path, want);
            ++checked;
        }
        CHECKF(checked == cnt || strstr(fixture, "external"), "%s: %u files checked, cabinet has %u", fixture, checked, cnt);
        tm_lines_free(&cab);
    }
    arena_free(&a);
    free(f);
    tm_lines_free(&truth);
}

}  // namespace

TEST(test_msi_fixtures, "msi: WiX fixtures vs Windows Installer dumps") {
    check_against_dump("msi/msi_lzx.msi", "msi/msi_lzx.tables.txt", "msi/msi_lzx.cab.txt");
    check_against_dump("msi/msi_mszip.msi", "msi/msi_mszip.tables.txt", "msi/msi_mszip.cab.txt");
    check_against_dump("msi/msi_stored.msi", "msi/msi_stored.tables.txt", "msi/msi_stored.cab.txt");
    check_against_dump("msi/msi_external/msi_external.msi", "msi/msi_external.tables.txt", "msi/msi_external.cab.txt");
    check_against_dump("msi/PgModule.msm", "msi/PgModule.tables.txt", nullptr);
    check_against_dump("msi_mg/pg_patch.msp", "msi_mg/pg_patch.tables.txt", nullptr);
}

TEST(test_msi_patch_transform, "msi: patch (.msp) and transform (.mst) kinds, storages, changed tables") {
    char path[1024];
    u64 n = 0;
    Arena a;
    arena_init(&a, 1 * GiB);
    char err[160];
    if (mfb_fixture_path("msi_mg/pg_patch.msp", path, sizeof(path))) {
        u8* f = tm_read_file(path, &n);
        MsiDb db;
        CHECK(f && msi_open(f, n, &a, &db, err, sizeof(err)) && db.kind == MSIK_PATCH);
        ContainerList l;
        if (f && container_list(f, n, &a, &l, err, sizeof(err))) {
            CHECK(!strcmp(l.version, "patch"));
            const u32 cab = container_find(&l, "RTM.cab");
            const u32 st = container_find(&l, "RTM.1");     // "#..." names are index syntax for container_find
            CHECK(cab != CE_NONE && (l.entries[cab].flags & CE_CONTAINER));
            CHECK(st != CE_NONE && (l.entries[st].flags & CE_CONTAINER));
            // An embedded transform extracts as a standalone compound file (.mst) and opens as one.
            const u8* m = nullptr;
            u64 mn = 0;
            CHECK(st != CE_NONE && container_extract(&l, st, &a, ~0ull, &m, &mn, err, sizeof(err)));
            MsiDb t;
            CHECK(m && msi_open(m, mn, &a, &t, err, sizeof(err)) && t.kind == MSIK_TRANSFORM && !t.cfb.warnings[0]);
            CHECK(ct_open_member(f, n, "RTM.1!tables/MsiFileHash", &a, &m, &mn, err, sizeof(err)) && mn == 20);
            // The patched file inside the patch's cabinet.
            CHECK(ct_open_member(f, n, "RTM.cab!ATxt", &a, &m, &mn, err, sizeof(err)) && mn >= 20 &&
                  memmem_find(m, mn, "PG_MSP_PAYLOAD_MARKER_41c7"));
        }
        free(f);
    }
    if (mfb_fixture_path("msi_mg/msi_lzx_change.mst", path, sizeof(path))) {
        u8* f = tm_read_file(path, &n);
        MsiDb db;
        CHECK(f && msi_open(f, n, &a, &db, err, sizeof(err)) && db.kind == MSIK_TRANSFORM && !db.table_count);
        bool marker = false;
        for (u32 i = 1; f && i < db.string_count; ++i) marker |= db.strings[i] && !strcmp(db.strings[i], "PG_MST_MARKER_5d2a");
        CHECK(marker);
        ContainerList l;
        CHECK(f && container_list(f, n, &a, &l, err, sizeof(err)) && container_find(&l, "tables/Property") != CE_NONE &&
              container_find(&l, "tables/CustomAction") != CE_NONE);
        free(f);
    }
    arena_free(&a);
}

namespace {

// All text of a manifest (keys and values), for substring checks.
void doc_text(const MfDoc* d, char* out, u32 cap) {
    u32 o = 0;
    for (u32 i = 0; i < d->nodes.count && o + 2 < cap; ++i) {
        const MfNode& nd = d->nodes.data[i];
        o += (u32)snprintf(out + o, cap - o, "%s=%s\n", nd.key ? nd.key : "", nd.value ? nd.value : "");
    }
}

}  // namespace

TEST(test_msi_program, "msi: opened as a program (data image, manifest, metadata, members)") {
    char path[1024];
    if (!mfb_fixture_path("msi/msi_lzx.msi", path, sizeof(path))) return;
    u64 n = 0;
    u8* f = tm_read_file(path, &n);
    if (!f) return;
    Program p;
    char err[256];
    const bool ok = program_open_buffer(&p, f, n, "msi_lzx.msi", err, sizeof(err));
    CHECKF(ok, "open: %s", err);
    if (ok) {
        CHECK(p.img.format == FMT_RAW && p.img.entry == RVA_NONE && p.img.seg_count == 1 && !(p.img.segs[0].flags & SEG_EXEC));
        CHECK(p.payload_count == 1 && p.payloads[0].kind == CT_CFB);
        Arena a;
        arena_init(&a, 4 * GiB);
        MfSource src = { &p.img, p.payloads, p.payload_count, "msi_lzx.msi", &a };
        MfDoc doc;
        mf_init(&doc, &a);
        mf_build_manifest(&src, &doc);
        char* text = (char*)malloc(1 << 20);
        doc_text(&doc, text, 1 << 20);
        const char* want[] = {
            "kind=MSI package", "platform=x64", "package code={49464136-ABB5-4605-9E66-B559BE691BD5}",
            "ProductCode={BC3A5789-A582-4160-A125-539E7275223D}", "ProductName=Peregrine MSI fixture",
            "CaDllSystem=DLL from Binary 'CaDll' (PE DLL x64, 2048 bytes); entry point 'CaDeferredSystem'; deferred, no-impersonate (runs as SYSTEM), ignore return; type 3137; InstallExecuteSequence 4001 if NOT Installed",
            "CaJsImmediate=JScript from Binary 'CaJs'", "InstallUISequence 1001",
            "=[ProgramFiles64Folder]\\PeregrineMsiFixture\\bin\\pgsvc.exe (2048 bytes)",
            "PG_MSI_INLINE_JS_MARKER_e3c5", "PG_MSI_VBSCRIPT_MARKER_c71d", "PG_MSI_JSCRIPT_MARKER_0a9e",
            "embedded cabinet cab1.cab (14403 bytes, LZX:21, 6 files)",
            "HKLM\\Software\\PeregrineMsiFixture : InstallDir = [INSTALLFOLDER]",
            "PgFixtureSvc=Peregrine fixture service; own process, demand start, account LocalSystem; [ProgramFiles64Folder]\\PeregrineMsiFixture\\bin\\pgsvc.exe --service",
            "custom actions=11 (10 run code, 5 as SYSTEM)",
        };
        for (const char* w : want) CHECKF(strstr(text, w) != nullptr, "manifest lacks '%s'", w);
        free(text);
        mf_free(&doc);
        // metadata: the MSI provider's dynamic tables.
        bool seen = false;
        for (u32 i = 0; i < mf_tables_count(); ++i) {
            const MfTableProvider* tp = mf_tables_at(i);
            if (strcmp(tp->name, "MSI") || (tp->applies && !tp->applies(&src))) continue;
            void* st = tp->open(&src);
            const MfDynTable* dyn = nullptr;
            const u32 nd = tp->dyn_tables(&src, st, &dyn);
            CHECK(nd == 24);
            for (u32 k = 0; k < nd; ++k) {
                if (strcmp(dyn[k].desc.name, "CustomAction")) continue;
                seen = true;
                CHECK(dyn[k].desc.rows(&src, dyn[k].state) == 11 && dyn[k].desc.col_count == 5);
                MfCell c = {};
                char buf[512];
                CHECK(dyn[k].desc.cell(&src, dyn[k].state, 5, 3, &c, buf, sizeof(buf)) &&
                      !strcmp(c.str, "Session.Property(\"PG_INLINE_VBS\") = \"PG_MSI_INLINE_VBS_MARKER_4b18\"\\n"));
            }
            MfCell c = {};
            char buf[512];
            const MfTableDesc* files = nullptr;
            for (u32 k = 0; k < tp->table_count; ++k)
                if (!strcmp(tp->tables[k].name, "files")) files = &tp->tables[k];
            CHECK(files && files->rows(&src, st) == 6 && files->cell(&src, st, 0, 3, &c, buf, sizeof(buf)) && !strcmp(c.str, "#cab1.cab"));
        }
        CHECK(seen);
        arena_free(&a);
        program_close(&p);
    }
    // Members open as programs: custom-action DLL stream, a cabinet member, an installed file by name.
    const char* members[] = { "Binary.CaDll", "cab1.cab!AppExe", "app.exe", "files/ProgramFiles64Folder/PeregrineMsiFixture/mmhelper.dll" };
    for (const char* m : members) {
        LoadOptions o = {};
        o.member = m;
        Program q;
        const bool mok = program_open_buffer(&q, f, n, "msi_lzx.msi", err, sizeof(err), &o);
        CHECKF(mok && q.img.format == FMT_PE && q.img.arch == ARCH_X64, "member %s: %s", m, mok ? "not PE" : err);
        if (mok) program_close(&q);
    }
    free(f);
}

// ---- fuzz targets ----

static u8* seed_msi(u64* size) {
    char path[1024];
    if (!mfb_fixture_path("msi/msi_mszip.msi", path, sizeof(path))) return nullptr;
    return tm_read_file(path, size);
}

static u8* seed_msi_v3(u64* size) {
    static const TmMsiCol cols[] = { { "Property", 0x2D48 }, { "Value", 0x0F00 } };
    const char* cells[] = { "ProductName", "Fuzz", "ProductCode", "{1}" };
    const TmMsiTable t = { "Property", cols, 2, cells, 2 };
    u8 pe[600] = { 'M', 'Z' };
    const TmMsiStream s = { "Binary.X", pe, sizeof(pe) };
    return tm_msi_build(&t, 1, &s, 1, false, 9, size);
}

// Default run + every member extracted (CFB chains, MSI tables, nested cabinets).
static void run_msi(const u8* d, u64 n) {
    fuzz_default_run(d, n);
    Arena a;
    if (!arena_init(&a, 4 * GiB)) return;
    CtBudget b = {};
    b.cap = 64 * MiB;
    b.ratio = CT_RATIO_DEFAULT;
    const bool mine = ct_budget_begin(&b);
    ContainerList l;
    char err[160];
    if (container_list(d, n, &a, &l, err, sizeof(err)))
        for (u32 i = 0; i < l.count && i < 200; ++i) {
            const u8* m = nullptr;
            u64 mn = 0;
            container_extract(&l, i, &a, 16 * MiB, &m, &mn, err, sizeof(err));
        }
    if (mine) ct_budget_end(&b);
    arena_free(&a);
}

FUZZ_TARGET(s_fuzz_msi, "msi (WiX, v4 sectors)", seed_msi, run_msi);
FUZZ_TARGET(s_fuzz_msi_v3, "msi (synthetic, v3 sectors)", seed_msi_v3, run_msi);
