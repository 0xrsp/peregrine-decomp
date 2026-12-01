// Database byte patches (UT_PATCH) and batch renames: records, undo / redo, revert, .pgdb round trip.
#include "test.h"
#include "db/db.h"
#include <stdio.h>
#include <string.h>
#include <windows.h>

TEST(test_db_patches, "database patches + batch names") {
    Database db;
    CHECK(db_init(&db));
    const u8 orig[4] = { 0x48, 0x83, 0xEC, 0x28 };
    const u8 neu[4] = { 0x31, 0xC0, 0xEC, 0xC3 };      // byte 2 unchanged: no record
    CHECK(db_patch_bytes(&db, 0x1000, neu, orig, 4, SRC_GUI));
    CHECK(db.tables[UT_PATCH].count == 3);
    u8 o = 0;
    CHECK(db_patch_original(&db, 0x1000, &o) && o == 0x48);
    CHECK(!db_patch_original(&db, 0x1002, &o));
    // A second patch over a patched byte keeps the file's original.
    const u8 again = 0x90, wrong_orig = 0x31;
    CHECK(db_patch_bytes(&db, 0x1000, &again, &wrong_orig, 1, SRC_GUI));
    CHECK(db_patch_original(&db, 0x1000, &o) && o == 0x48);
    CHECK(db.tables[UT_PATCH].data[0].v0 == 0x90);
    // Writing the original back drops the record.
    const u8 back = 0x48;
    CHECK(db_patch_bytes(&db, 0x1000, &back, &back, 1, SRC_GUI));
    CHECK(db.tables[UT_PATCH].count == 2);
    // Undo restores, revert removes everything in the range as one step.
    CHECK(db_undo(&db) == 1 && db.tables[UT_PATCH].count == 3);
    CHECK(db_revert_patch(&db, 0x1000, 4, SRC_AGENT));
    CHECK(db.tables[UT_PATCH].count == 0);
    CHECK(db_undo(&db) == 3 && db.tables[UT_PATCH].count == 3);

    const Rva rvas[3] = { 0x2000, 0x2010, 0x2020 };
    const char* names[3] = { "alpha", "bad name", "gamma" };
    CHECK(db_set_names(&db, rvas, names, 3, SRC_GUI) == 2);
    CHECK(db_user_name(&db, 0x2000) && !strcmp(db_user_name(&db, 0x2000), "alpha"));
    CHECK(db_undo(&db) == 2 && !db_user_name(&db, 0x2000));     // one undo step for the batch
    CHECK(db_redo(&db) == 2);

    // .pgdb round trip keeps the patch table.
    char dir[MAX_PATH], path[MAX_PATH + 32], err[256];
    GetTempPathA(MAX_PATH, dir);
    snprintf(path, sizeof(path), "%speregrine-patchdb-%lu.pgdb", dir, GetCurrentProcessId());
    CHECK(db_save(&db, path, err, sizeof(err)));
    Database back_db;
    CHECK(db_init(&back_db));
    CHECK(db_load(&back_db, nullptr, path, err, sizeof(err)));
    CHECK(back_db.tables[UT_PATCH].count == 3);
    CHECK(db_patch_original(&back_db, 0x1001, &o) && o == 0x83);
    DeleteFileA(path);
    db_free(&back_db);
    db_free(&db);
}
