// Database byte patches (UT_PATCH) and batch renames: records, undo / redo, revert, .pgdb round trip.
#include "test.h"
#include "db/db.h"
#include <stdio.h>
#include <string.h>
#include <windows.h>

// Memory map edits + patches replayed into a freshly opened program (what the GUI, CLI and MCP do on open).
TEST(test_db_image_edits, "database image edits replay") {
    char path8[512];
    wchar_t path[512];
    fixture_path("basic_x64_o2.exe", path8, sizeof(path8));
    for (u32 i = 0; i < 512; ++i) { path[i] = (wchar_t)(u8)path8[i]; if (!path8[i]) break; }
    Program p;
    char err[256];
    if (!program_open(&p, path, err, sizeof(err))) { CHECK(false); return; }
    Database db;
    CHECK(db_init(&db));
    const u32 segs = p.img.seg_count;
    CHECK(db_add_memmap_edit(&db, "rebase 10000", SRC_CLI));
    CHECK(db_add_memmap_edit(&db, "rename 0 code", SRC_CLI));
    CHECK(db_add_memmap_edit(&db, "add 20000000 1000 3 extra", SRC_CLI));
    CHECK(!db_add_memmap_edit(&db, "", SRC_CLI));
    const u8 orig = p.img.mem[p.img.entry], nop = 0x90;
    CHECK(db_patch_bytes(&db, p.img.entry, &nop, &orig, 1, SRC_CLI));
    char warn[200];
    CHECK(db_apply_image_edits(&db, &p, warn, sizeof(warn)) == 0);
    CHECK(p.img.base == 0x10000);
    CHECK(!strcmp(p.img.segs[0].name, "code"));
    CHECK(p.img.seg_count == segs + 1);
    CHECK(p.img.mem[p.img.entry] == 0x90);
    CHECK(db.tables[UT_MEMMAP].count == 3 && db_undo(&db) == 1 && db.tables[UT_MEMMAP].count == 3);   // undid the patch
    CHECK(db_undo(&db) == 1 && db.tables[UT_MEMMAP].count == 2);
    db_free(&db);
    program_close(&p);
}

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
