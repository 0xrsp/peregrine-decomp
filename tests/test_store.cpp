// Where databases and caches go (db/store.h): central names, existing files found wherever they are, projects.
#include "test.h"
#include "core/file.h"
#include "db/an_cache.h"
#include "db/db.h"
#include "db/project.h"
#include "db/store.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>

static void touch(const char* path) {
    wchar_t w[1100];
    wide_from_utf8(w, ARRAY_COUNT(w), path);
    store_make_dir(w);
    HANDLE h = CreateFileW(w, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    CHECKF(h != INVALID_HANDLE_VALUE, "can't create %s", path);
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
}

static void remove_file(const char* path) {
    wchar_t w[1100];
    wide_from_utf8(w, ARRAY_COUNT(w), path);
    DeleteFileW(w);
}

static bool starts(const char* s, const char* prefix) { return !_strnicmp(s, prefix, strlen(prefix)); }

TEST(test_store_paths, "central database storage") {
    // A non-ASCII folder: user names can be anything.
    wchar_t tmp[MAX_PATH + 1], root[MAX_PATH + 64], sub[MAX_PATH + 80];
    GetTempPathW(ARRAY_COUNT(tmp), tmp);
    swprintf(root, ARRAY_COUNT(root), L"%speregrine-store-\x00E9-%lu", tmp, GetCurrentProcessId());
    CreateDirectoryW(root, nullptr);
    SetEnvironmentVariableW(L"PEREGRINE_DATA_DIR", root);
    char dir[1024], bin[1100], other[1100], beside[1100], db[1100], db2[1100], cache[1100], prefix[1100];
    utf8_from_wide(dir, sizeof(dir), root);
    snprintf(bin, sizeof(bin), "%s\\App.exe", dir);
    snprintf(other, sizeof(other), "%s\\x\\App.exe", dir);
    snprintf(beside, sizeof(beside), "%s.pgdb", bin);

    // Before store_init everything is next to the binary.
    store_db_path(bin, nullptr, db, sizeof(db));
    CHECK(!strcmp(db, beside));
    CHECK(!store_cache_path(db, cache, sizeof(cache)));

    store_init(true);
    store_db_path(bin, nullptr, db, sizeof(db));
    snprintf(prefix, sizeof(prefix), "%s\\db\\App.exe-", dir);
    CHECKF(starts(db, prefix) && strstr(db, ".pgdb"), "%s", db);
    // Same file in another case: same database. Same name in another folder, or a member: another one.
    char upper[1100];
    snprintf(upper, sizeof(upper), "%s\\APP.EXE", dir);
    store_db_path(upper, nullptr, db2, sizeof(db2));
    CHECK(!_stricmp(db, db2));
    store_db_path(other, nullptr, db2, sizeof(db2));
    CHECK(_stricmp(db, db2) != 0);
    store_db_path(bin, "a/b.o", db2, sizeof(db2));
    CHECK(_stricmp(db, db2) != 0 && strstr(db2, "App.exe#a_b.o-"));
    an_cache_path(db, cache, sizeof(cache));
    snprintf(prefix, sizeof(prefix), "%s\\cache\\", dir);
    CHECKF(starts(cache, prefix) && strstr(cache, ".pgcache"), "%s", cache);

    // A project entry with the default database name follows the option; one of its own stays.
    Project pr;
    char pj[1100];
    snprintf(pj, sizeof(pj), "%s\\p.pgproj", dir);
    CHECK(project_init(&pr, pj));
    CHECK(project_add(&pr, bin, nullptr) == 0);
    project_db_path(&pr, 0, db2, sizeof(db2));
    CHECK(!_stricmp(db, db2));
    pr.programs.data[0].db = strpool_add(&pr.pool, "mine.pgdb");
    project_db_path(&pr, 0, db2, sizeof(db2));
    CHECK(strstr(db2, "\\mine.pgdb") != nullptr);
    project_free(&pr);

    // An existing central database is still found with the option off; one next to the binary always wins.
    touch(db);
    store_set_central(false);
    store_db_path(bin, nullptr, db2, sizeof(db2));
    CHECK(!strcmp(db, db2));
    store_db_path(other, nullptr, db2, sizeof(db2));
    CHECK(strstr(db2, "\\x\\App.exe.pgdb") != nullptr);
    store_set_central(true);
    touch(beside);
    store_db_path(bin, nullptr, db2, sizeof(db2));
    CHECK(!strcmp(db2, beside));

    store_reset();
    SetEnvironmentVariableW(L"PEREGRINE_DATA_DIR", nullptr);
    remove_file(db);
    remove_file(beside);
    static const wchar_t* const dirs[] = { L"db", L"cache" };
    for (const wchar_t* d : dirs) {
        swprintf(sub, ARRAY_COUNT(sub), L"%s\\%s", root, d);
        RemoveDirectoryW(sub);
    }
    RemoveDirectoryW(root);
}
