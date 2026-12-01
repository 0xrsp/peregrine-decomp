// Core containers (string pool, hash map, JSON), the database (user tables, undo log, .pgdb files, re-analysis
// with user edits) and project files.
#include "test.h"
#include "core/hashmap.h"
#include "core/json.h"
#include "core/strpool.h"
#include "db/db.h"
#include "db/project.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// A fresh directory under %TEMP% for files written by the tests.
static const char* temp_dir() {
    static char dir[MAX_PATH];
    if (!dir[0]) {
        wchar_t w[MAX_PATH];
        GetTempPathW(MAX_PATH, w);
        char base[MAX_PATH];
        utf8_from_wide(base, sizeof(base), w);
        snprintf(dir, sizeof(dir), "%speregrine-tests-%lu", base, GetCurrentProcessId());
        wchar_t wd[MAX_PATH];
        wide_from_utf8(wd, MAX_PATH, dir);
        CreateDirectoryW(wd, nullptr);
    }
    return dir;
}

static const char* temp_file(const char* name, char* buf, u32 cap) {
    snprintf(buf, cap, "%s\\%s", temp_dir(), name);
    return buf;
}

TEST(test_strpool, "strpool") {
    StrPool p;
    CHECK(strpool_init(&p));
    CHECK(strpool_add(&p, "") == 0 && strpool_get(&p, 0)[0] == 0);
    const u32 a = strpool_add(&p, "hello");
    const u32 b = strpool_add(&p, "hello");
    CHECK(a && b && a != b && !strcmp(strpool_get(&p, a), "hello"));
    const u32 c = strpool_intern(&p, "tag");
    const u32 d = strpool_intern(&p, "tag");
    const u32 e = strpool_intern(&p, "tag2", 3);       // "tag" by length
    CHECK(c && c == d && e == c);
    CHECK(!strcmp(strpool_get(&p, 0xFFFFFFF0u), ""));   // out of range reads as empty
    for (u32 i = 0; i < 10000; ++i) strpool_add(&p, "growing the pool past its first block");
    CHECK(!strcmp(strpool_get(&p, a), "hello"));
    CHECK(!strpool_assign(&p, "x", 1));                 // must start and end with NUL
    strpool_free(&p);
}

TEST(test_hashmap, "hashmap") {
    HashMap m = {};
    const u32 N = 20000;
    u64 x = 88172645463325252ull;
    u64* keys = (u64*)malloc(N * sizeof(u64));
    for (u32 i = 0; i < N; ++i) {
        x ^= x << 13; x ^= x >> 7; x ^= x << 17;
        keys[i] = x == HM_EMPTY ? 1 : x;
        CHECK(hm_put(&m, keys[i], i));
    }
    bool all = true;
    for (u32 i = 0; i < N; ++i) {
        u32 v;
        all &= hm_get(&m, keys[i], &v) && v == i;
    }
    CHECK(all);
    for (u32 i = 0; i < N; i += 2) CHECK(hm_remove(&m, keys[i]));
    all = true;
    for (u32 i = 0; i < N; ++i) {
        u32 v;
        const bool found = hm_get(&m, keys[i], &v);
        all &= (i & 1) ? found && v == i : !found;
    }
    CHECK(all);
    CHECK(m.count == N / 2);
    CHECK(!hm_put(&m, HM_EMPTY, 1));
    CHECK(hash64_str("abc") == hash64("abc", 3) && hash64_str("abc") != hash64_str("abd"));
    free(keys);
    hm_free(&m);
}

TEST(test_json_reader, "json reader") {
    JsonDoc d = {};
    const char* text = " {\"a\": [1, -2.5e3, true, false, null], \"s\": \"x\\n\\u00e9\\ud83d\\ude00\\\"\", \"o\": {}, \"n\": 18446744073709551615} ";
    CHECK(json_parse(&d, text, (u32)strlen(text)));
    const u32 arr = json_get(&d, 0, "a");
    CHECK(json_kind(&d, arr) == JSON_ARRAY && d.nodes.data[arr].count == 5);
    const u32 first = d.nodes.data[arr].first;
    u64 v = 0;
    CHECK(json_u64(&d, first, &v) && v == 1);
    CHECK(d.nodes.data[d.nodes.data[first].next].num == -2500.0);
    CHECK(!strcmp(json_str(&d, json_get(&d, 0, "s")), "x\n\xC3\xA9\xF0\x9F\x98\x80\""));
    CHECK(json_kind(&d, json_get(&d, 0, "o")) == JSON_OBJECT && json_get(&d, 0, "missing") == JSON_NONE);
    CHECK(json_u64(&d, json_get(&d, 0, "n"), &v) && v == 0xFFFFFFFFFFFFFFFFull);
    CHECK(!strcmp(json_str(&d, json_get(&d, 0, "n")), "18446744073709551615"));   // numbers keep their text

    const char* bad[] = { "", "{", "[1,]", "{\"a\" 1}", "\"abc", "tru", "01x", "[1] 2", "{\"a\":\"\x01\"}", "\"\\x\"", "-", "1.", "[" };
    for (u32 i = 0; i < ARRAY_COUNT(bad); ++i) CHECKF(!json_parse(&d, bad[i], (u32)strlen(bad[i])), "accepted %s", bad[i]);
    char deep[200];
    for (u32 i = 0; i < 100; ++i) { deep[i] = '['; deep[199 - i] = ']'; }
    CHECK(!json_parse(&d, deep, 200));                  // nesting limit, no stack overflow
    CHECK(json_parse(&d, deep + 40, 120));              // 60 deep is fine
    json_free(&d);
}

TEST(test_json_writer, "json writer") {
    Vec<char> out = {};
    JsonWriter w;
    jw_init(&w, &out);
    jw_obj_begin(&w);
    jw_key(&w, "s");
    jw_str(&w, "q\"b\\\n\x01 \xC3\xA9 \xFF end");           // invalid UTF-8 byte -> U+FFFD
    jw_key(&w, "a");
    jw_arr_begin(&w);
    jw_u64(&w, 1);
    jw_i64(&w, -2);
    jw_bool(&w, true);
    jw_null(&w);
    jw_hex(&w, 0x140001000ull);
    jw_obj_begin(&w);
    jw_obj_end(&w);
    jw_arr_end(&w);
    jw_obj_end(&w);
    const char* want = "{\"s\":\"q\\\"b\\\\\\n\\u0001 \xC3\xA9 \xEF\xBF\xBD end\",\"a\":[1,-2,true,null,\"0x140001000\",{}]}";
    CHECKF(!strcmp(out.data, want), "got %s", out.data);
    JsonDoc d = {};
    CHECK(json_parse(&d, out.data, out.count));        // round trip
    json_free(&d);
    vec_free(&out);
}

TEST(test_db_edits, "db edits + undo") {
    Database db;
    CHECK(db_init(&db));
    CHECK(db_set_name(&db, 0x1000, "main", SRC_CLI));
    CHECK(!db_set_name(&db, 0x1000, "bad name", SRC_CLI));         // spaces are rejected, nothing logged
    CHECK(db_set_name(&db, 0x1000, "main2", SRC_AGENT));
    CHECK(db_set_comment(&db, 0x1004, CMT_EOL, "line\ncomment", SRC_GUI));
    CHECK(db_set_comment(&db, 0x1004, CMT_PRE, "before", SRC_GUI));
    CHECK(db_add_tag(&db, 0x1000, "crypto", SRC_AGENT) && db_add_tag(&db, 0x2000, "crypto", SRC_AGENT));
    CHECK(db.tables[UT_TAG].data[0].sub == db.tables[UT_TAG].data[1].sub);   // interned
    CHECK(!strcmp(db_user_name(&db, 0x1000), "main2"));
    CHECK(!strcmp(db_comment_at(&db, 0x1004, CMT_PRE), "before"));
    CHECK(db.ops.count == 6 && db.undo_pos == 6);
    CHECK(db.ops.data[1].source == SRC_AGENT && (db.ops.data[1].flags & OP_HAD_OLD));

    CHECK(db_undo(&db) == 1 && db_undo(&db) == 1);                 // both tags
    CHECK(db.tables[UT_TAG].count == 0);
    CHECK(db_undo(&db) == 1 && !db_comment_at(&db, 0x1004, CMT_PRE));
    CHECK(db_redo(&db) == 1 && db_comment_at(&db, 0x1004, CMT_PRE));
    CHECK(db_undo(&db) == 1);
    CHECK(db_undo(&db) == 1 && db_undo(&db) == 1);                 // comment, rename to main2
    CHECK(!strcmp(db_user_name(&db, 0x1000), "main"));
    CHECK(db_undo(&db) == 1 && !db_user_name(&db, 0x1000) && db_undo(&db) == 0);
    CHECK(db_redo(&db) == 1 && !strcmp(db_user_name(&db, 0x1000), "main"));
    CHECK(db_set_name(&db, 0x3000, "other", SRC_CLI));             // a new edit drops the redo tail
    CHECK(db_redo(&db) == 0 && db.ops.count == 2);
    CHECK(db_set_name(&db, 0x3000, "other", SRC_CLI) && db.ops.count == 2);   // no-op edits aren't logged

    // Defines replace overlapping ones in one undo group; undefine drops user functions in the range.
    CHECK(db_create_function(&db, 0x5008, RVA_NONE, SRC_CLI));
    CHECK(db_define(&db, 0x5000, 16, DEF_DATA, 4, SRC_CLI));
    CHECK(db_define(&db, 0x5004, 4, DEF_STRING, 1, SRC_CLI));       // overlaps the data define
    CHECK(db.tables[UT_DEFINE].count == 1 && db.tables[UT_DEFINE].data[0].rva == 0x5004);
    CHECK(db_undo(&db) == 2 && db.tables[UT_DEFINE].count == 1 && db.tables[UT_DEFINE].data[0].rva == 0x5000);
    CHECK(db_define(&db, 0x5000, 16, DEF_UNDEFINE, 1, SRC_CLI));
    CHECK(db.tables[UT_FUNC].count == 0 && db.analysis_dirty);
    CHECK(db_delete_function(&db, 0x6000, SRC_CLI) && db_find(&db, UT_FUNC, 0x6000)->v0 == UF_DELETE);
    DbAnalysisOpts o = {};
    db_analysis_options(&db, &o);
    CHECK(o.opts.deleted_count == 1 && o.opts.data_count == 1 && o.opts.func_count == 0);
    db_analysis_options_free(&o);
    db_free(&db);
}

TEST(test_pgdb_roundtrip, "pgdb save / load") {
    char fx[512];
    Program p;
    char err[256];
    wchar_t w[512];
    wide_from_utf8(w, 512, fixture_path("dll_x64_o2.dll", fx, sizeof(fx)));
    CHECK(program_open(&p, w, err, sizeof(err)));
    Database db;
    db_init(&db);
    db_bind(&db, &p);
    db_set_name(&db, 0x1000, "renamed_add", SRC_AGENT);
    db_set_comment(&db, 0x1000, CMT_FUNC, "adds", SRC_CLI);
    db_add_tag(&db, 0x1010, "math", SRC_GUI);
    db_set_bookmark(&db, 0x1010, "here", SRC_GUI);
    db_set_proto(&db, 0x1000, "int f(int, int)", SRC_CLI);
    db_undo(&db);                                                   // the undo position is saved too
    char path[512];
    temp_file("roundtrip.pgdb", path, sizeof(path));
    CHECK(db_save(&db, path, err, sizeof(err)));
    CHECK(!db.dirty);
    char input[1024];
    CHECK(db_peek_input(path, input, sizeof(input)) && strstr(input, "dll_x64_o2.dll"));

    Database back;
    db_init(&back);
    CHECK(db_load(&back, &p, path, err, sizeof(err)));
    CHECK(!back.warning[0]);
    for (u32 t = 0; t < UT_COUNT; ++t) {
        CHECK(back.tables[t].count == db.tables[t].count);
        for (u32 i = 0; i < back.tables[t].count && i < db.tables[t].count; ++i) {
            const UserRec& x = back.tables[t].data[i];
            const UserRec& y = db.tables[t].data[i];
            CHECK(x.rva == y.rva && x.sub == y.sub && x.v1 == y.v1);
            if (t != UT_TAG && t != UT_FUNC && t != UT_DEFINE) CHECK(!strcmp(db_str(&back, x.v0), db_str(&db, y.v0)));
        }
    }
    CHECK(back.ops.count == 5 && back.undo_pos == 4 && !memcmp(back.ops.data, db.ops.data, 5 * sizeof(Op)));
    CHECK(db_redo(&back) == 1 && db_find(&back, UT_PROTO, 0x1000));
    CHECK(db_add_tag(&back, 0x2000, "math", SRC_CLI));            // interning survives the load
    CHECK(back.tables[UT_TAG].data[0].sub == back.tables[UT_TAG].data[1].sub);

    // A different input is detected (loads with a warning).
    Program other;
    wide_from_utf8(w, 512, fixture_path("dll_x86_o2.dll", fx, sizeof(fx)));
    CHECK(program_open(&other, w, err, sizeof(err)));
    CHECK(db_load(&back, &other, path, err, sizeof(err)) && strstr(back.warning, "changed"));
    program_close(&other);

    // Corrupt files: never crash, never accept garbage headers.
    HANDLE h = CreateFileA(path, GENERIC_READ, 0, nullptr, OPEN_EXISTING, 0, nullptr);
    u8* good = (u8*)malloc(1 << 16);
    DWORD size = 0;
    ReadFile(h, good, 1 << 16, &size, nullptr);
    CloseHandle(h);
    char bad[512];
    temp_file("bad.pgdb", bad, sizeof(bad));
    u64 x = 0x9E3779B97F4A7C15ull;
    u32 loaded = 0;
    for (u32 iter = 0; iter < 300; ++iter) {
        u8* m = (u8*)malloc(size);
        memcpy(m, good, size);
        u32 len = size;
        const u32 edits = 1 + iter % 8;
        for (u32 e = 0; e < edits; ++e) {
            x ^= x << 13; x ^= x >> 7; x ^= x << 17;
            const u32 at = (u32)(x % size);
            if (iter % 5 == 0) m[at] = (u8)(x >> 32);
            else if (iter % 5 == 1) { if (at + 4 <= size) memcpy(m + at, "\xFF\xFF\xFF\x7F", 4); }
            else if (iter % 5 == 2) len = at;
            else m[at] ^= (u8)(1u << ((x >> 40) & 7));
        }
        HANDLE f = CreateFileA(bad, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
        DWORD wr;
        WriteFile(f, m, len, &wr, nullptr);
        CloseHandle(f);
        Database t;
        db_init(&t);
        loaded += db_load(&t, nullptr, bad, err, sizeof(err));
        // Whatever loaded must be usable.
        for (u32 k = 0; k < t.tables[UT_NAME].count; ++k) (void)strlen(db_str(&t, t.tables[UT_NAME].data[k].v0));
        while (db_undo(&t)) {}
        db_free(&t);
        free(m);
    }
    CHECK(loaded > 0 && loaded < 300);
    free(good);
    db_free(&back);
    db_free(&db);
    program_close(&p);
}

// Re-analysis honours user function creates / deletes and define code / data.
TEST(test_user_reanalysis, "reanalysis with user edits") {
    char fx[512], err[256];
    wchar_t w[512];
    wide_from_utf8(w, 512, fixture_path("dll_x64_o2.dll", fx, sizeof(fx)));
    Program p;
    CHECK(program_open(&p, w, err, sizeof(err)));
    Analysis base = {};
    CHECK(analysis_run(&p, &base, nullptr));
    const Rva add = 0x1000, mul = 0x1010;           // fx_exported_add / fx_exported_mul
    CHECK(an_func_at(&base, add) != NONE && an_func_at(&base, mul) != NONE);

    Database db;
    db_init(&db);
    DbAnalysisOpts o = {};
    // Delete fx_exported_mul: no longer a function start.
    db_delete_function(&db, mul, SRC_CLI);
    db_analysis_options(&db, &o);
    Analysis a = {};
    CHECK(analysis_run(&p, &a, nullptr, &o.opts));
    CHECK(an_func_at(&a, mul) == NONE && a.func_count == base.func_count - 1);
    CHECKF(an_func_containing(&a, mul) != NONE, "deleted function's code has no owner");
    analysis_free(&a);
    // Define data over fx_exported_add: never decoded.
    db_undo(&db);
    db_define(&db, add, 4, DEF_DATA, 4, SRC_CLI);
    db_analysis_options(&db, &o);
    CHECK(analysis_run(&p, &a, nullptr, &o.opts));
    CHECK(an_func_at(&a, add) == NONE && an_insn_at(&a, add) == NONE && (a.bytes[add] & BF_DATA));
    analysis_free(&a);
    // Create a function in the middle of code that isn't one: second instruction of fx_exported_mul.
    db_undo(&db);
    const u32 i = an_insn_at(&base, mul);
    const Rva second = base.insns[i + 1].rva;
    db_create_function(&db, second, RVA_NONE, SRC_CLI);
    db_analysis_options(&db, &o);
    CHECK(analysis_run(&p, &a, nullptr, &o.opts));
    const u32 f = an_func_at(&a, second);
    CHECK(f != NONE && (a.funcs[f].flags & FN_USER));
    analysis_free(&a);
    // Define string in the middle of an automatic one: the user string wins.
    db_undo(&db);
    u32 s0 = 0;
    while (s0 < base.string_count && (base.strings[s0].len < 8 || base.strings[s0].enc != STR_ASCII)) ++s0;
    CHECK(s0 < base.string_count);
    if (s0 < base.string_count) {
        const Rva mid = base.strings[s0].rva + 3;
        db_define(&db, mid, 0, DEF_STRING, 1, SRC_CLI);
        db_analysis_options(&db, &o);
        CHECK(analysis_run(&p, &a, nullptr, &o.opts));
        const u32 s = an_string_at(&a, mid);
        CHECK(s != NONE && a.strings[s].len == base.strings[s0].len - 3);
        CHECK(an_string_at(&a, base.strings[s0].rva) == NONE);
        analysis_free(&a);
    }
    db_analysis_options_free(&o);
    db_free(&db);
    analysis_free(&base);
    program_close(&p);
}

TEST(test_project_file, "project files") {
    char path[512], err[256], fx[512];
    temp_file("test.pgproj", path, sizeof(path));
    Project pr;
    CHECK(project_init(&pr, path));
    u32 existing = NONE;
    CHECK(project_add(&pr, fixture_path("dll_x64_o2.dll", fx, sizeof(fx)), &existing) == 0);
    CHECK(project_add(&pr, fixture_path("basic_x64_o2.exe", fx, sizeof(fx)), &existing) == 1);
    CHECK(project_add(&pr, fixture_path("dll_x64_o2.dll", fx, sizeof(fx)), &existing) == NONE && existing == 0);
    CHECK(project_save(&pr, err, sizeof(err)));
    project_free(&pr);
    CHECK(project_load(&pr, path, err, sizeof(err)));
    CHECK(pr.programs.count == 2);
    CHECK(project_find(&pr, "basic_x64_o2.exe") == 1 && project_find(&pr, "0") == 0 && project_find(&pr, "nope") == NONE);
    char prog[1024], db[1024];
    project_program_path(&pr, 1, prog, sizeof(prog));
    project_db_path(&pr, 1, db, sizeof(db));
    CHECK(strstr(prog, "basic_x64_o2.exe") && strstr(db, "basic_x64_o2.exe.pgdb"));
    CHECK(project_remove(&pr, 0) && pr.programs.count == 1);
    project_free(&pr);
    CHECK(is_project_file("a.PGPROJ") && !is_project_file("a.pgdb"));
    temp_file("missing.pgproj", path, sizeof(path));
    CHECK(!project_load(&pr, path, err, sizeof(err)));
}
