// Unit tests for PatchVcs (structured patch history, effective patch/section synthesis, .pgdb persistence).
#include "test.h"
#include "db/db.h"
#include "db/patch_vcs.h"
#include "export/grow.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

const char* vcs_temp_dir() {
    static char dir[MAX_PATH];
    if (!dir[0]) {
        wchar_t w[MAX_PATH];
        GetTempPathW(MAX_PATH, w);
        char base[MAX_PATH];
        utf8_from_wide(base, sizeof(base), w);
        snprintf(dir, sizeof(dir), "%speregrine-vcs-tests-%lu", base, GetCurrentProcessId());
        wchar_t wd[MAX_PATH];
        wide_from_utf8(wd, MAX_PATH, dir);
        CreateDirectoryW(wd, nullptr);
    }
    return dir;
}

const char* vcs_temp_file(const char* name, char* buf, u32 cap) {
    snprintf(buf, cap, "%s\\%s", vcs_temp_dir(), name);
    return buf;
}

}  // namespace

TEST(test_patch_vcs_ops, "patch vcs: ops / effective / revert") {
    // Kind names and badges.
    for (u8 k = 0; k < PCHG_KIND_COUNT; ++k) {
        CHECK(patch_change_kind_name(k)[0] != 0 && strcmp(patch_change_kind_name(k), "?") != 0);
        CHECK(patch_change_kind_badge(k)[0] != 0 && strcmp(patch_change_kind_badge(k), "?") != 0);
    }
    CHECK(!strcmp(patch_change_kind_name(PCHG_CRECOMPILE), "C Recompile"));
    CHECK(!strcmp(patch_change_kind_badge(PCHG_CRECOMPILE), "C"));
    CHECK(!strcmp(patch_change_kind_name(99), "?"));
    CHECK(!strcmp(patch_change_kind_badge(99), "?"));

    PatchVcs v;
    vcs_init(&v);
    CHECK(v.grow_base == RVA_NONE && v.grow_cursor == 0 && v.next_id == 1);
    CHECK(v.blobs.count == 1 && v.blobs.data[0] == 0);
    CHECK(!strcmp(vcs_str(&v, 0), "") && !strcmp(vcs_str(&v, 12345), ""));
    CHECK(vcs_bytes(&v, 0, 10) == nullptr && vcs_bytes(&v, 1, 0) == nullptr);
    CHECK(!v.binary_dirty);

    // Output path management.
    const u32 v0 = v.version;
    vcs_set_output_path(&v, "C:\\out\\patched.exe");
    CHECK(!strcmp(v.output_path, "C:\\out\\patched.exe") && v.version == v0 + 1);

    // Synthetic original image (8 KiB).
    u8 img_mem[8192];
    for (u32 i = 0; i < sizeof(img_mem); ++i) img_mem[i] = (u8)((i * 37u + 11u) & 0xFFu);
    Image img = {};
    img.format = FMT_PE;
    img.arch = ARCH_X64;
    img.base = 0x140000000ull;
    img.mem = img_mem;
    img.mem_size = sizeof(img_mem);

    // 1) NOP change at 0x1000 (4 bytes).
    const u8 nop_new[4] = { 0x90, 0x90, 0x90, 0x90 };
    PatchChangeInput in_nop = {};
    in_nop.kind = PCHG_NOP;
    in_nop.rva = 0x1000;
    in_nop.alloc_rva = RVA_NONE;
    in_nop.title = "NOP check";
    in_nop.orig_bytes = img_mem + 0x1000;
    in_nop.orig_bytes_len = 4;
    in_nop.new_bytes = nop_new;
    in_nop.new_bytes_len = 4;
    const u32 id_nop = vcs_add_change(&v, &in_nop);
    CHECK(id_nop == 1 && v.binary_dirty);

    // 2) Assemble change at 0x1020 (6 bytes).
    const u8 asm_new[6] = { 0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3 };
    PatchChangeInput in_asm = {};
    in_asm.kind = PCHG_ASSEMBLE;
    in_asm.rva = 0x1020;
    in_asm.alloc_rva = RVA_NONE;
    in_asm.title = "Return 42";
    in_asm.orig_bytes = img_mem + 0x1020;
    in_asm.orig_bytes_len = 6;
    in_asm.new_bytes = asm_new;
    in_asm.new_bytes_len = 6;
    in_asm.src_new = "mov eax, 42\nret";
    const u32 id_asm = vcs_add_change(&v, &in_asm);
    CHECK(id_asm == 2);

    // 3) Growth RVA allocation + C Recompile change at 0x1100.
    Rva rva1 = RVA_NONE, rva2 = RVA_NONE;
    CHECK(!vcs_alloc(&v, RVA_NONE, 0x1000, 32, 0, &rva1, nullptr) && rva1 == RVA_NONE);
    CHECK(vcs_alloc(&v, 0x3000, 0x1000, 35, 0, &rva1, nullptr));
    CHECK(rva1 == 0x3000 && v.grow_base == 0x3000 && v.grow_cursor == 48);
    CHECK(vcs_alloc(&v, 0x9000, 0x1000, 20, 0, &rva2, nullptr));      // ignores suggested_base once initialized
    CHECK(rva2 == 0x3030 && v.grow_cursor == 80);

    const u8 tramp1[5] = { 0xE9, 0xFB, 0x1E, 0x00, 0x00 };
    const u8 body1[35] = { 0x48, 0x83, 0xEC, 0x28, 0xB8, 0x01, 0x00, 0x00, 0x00, 0x48, 0x83, 0xC4, 0x28, 0xC3 };
    const PatchRelocRec rel1[2] = { { 0x3008, 8, {} }, { 0x3014, 4, {} } };
    PatchChangeInput in_c1 = {};
    in_c1.kind = PCHG_CRECOMPILE;
    in_c1.rva = 0x1100;
    in_c1.alloc_rva = rva1;
    in_c1.grew = true;
    in_c1.title = "Recompile foo v1";
    in_c1.orig_bytes = img_mem + 0x1100;
    in_c1.orig_bytes_len = 5;
    in_c1.new_bytes = tramp1;
    in_c1.new_bytes_len = 5;
    in_c1.alloc_bytes = body1;
    in_c1.alloc_bytes_len = sizeof(body1);
    in_c1.src_orig = "int foo(int x) { return x; }";
    in_c1.src_new = "int foo(int x) { return x + 1; }";
    in_c1.relocs = rel1;
    in_c1.reloc_count = 2;
    const u32 id_c1 = vcs_add_change(&v, &in_c1, true);
    CHECK(id_c1 == 3);

    // 4) Re-edit same C function with replace_same_func = true; pass fake modified orig_bytes to prove preservation.
    const u8 tramp2[5] = { 0xE9, 0x2B, 0x1F, 0x00, 0x00 };
    const u8 body2[20] = { 0xB8, 0x07, 0x00, 0x00, 0x00, 0xC3, 0x90, 0x90 };
    const PatchRelocRec rel2[1] = { { 0x3038, 8, {} } };
    PatchChangeInput in_c2 = {};
    in_c2.kind = PCHG_CRECOMPILE;
    in_c2.rva = 0x1100;
    in_c2.alloc_rva = rva2;
    in_c2.grew = true;
    in_c2.title = "Recompile foo v2";
    in_c2.orig_bytes = tramp1;           // polluted bytes from live image — must be replaced by original binary bytes
    in_c2.orig_bytes_len = 5;
    in_c2.new_bytes = tramp2;
    in_c2.new_bytes_len = 5;
    in_c2.alloc_bytes = body2;
    in_c2.alloc_bytes_len = sizeof(body2);
    in_c2.src_orig = nullptr;            // should inherit original C source from v1
    in_c2.src_new = "int foo(int x) { return 7; }";
    in_c2.relocs = rel2;
    in_c2.reloc_count = 1;
    const u32 id_c2 = vcs_add_change(&v, &in_c2, true);
    CHECK(id_c2 == 4);

    // Verify v1 was disabled and v2 preserved true original bytes and src_orig.
    const u32 idx_c1 = vcs_find_id(&v, id_c1);
    const u32 idx_c2 = vcs_find_id(&v, id_c2);
    CHECK(idx_c1 != NONE && idx_c2 != NONE);
    CHECK(v.changes.data[idx_c1].enabled == 0);
    CHECK(v.changes.data[idx_c2].enabled == 1);
    const u8* saved_orig = vcs_bytes(&v, v.changes.data[idx_c2].orig_bytes_off, v.changes.data[idx_c2].orig_bytes_len);
    CHECK(saved_orig && !memcmp(saved_orig, img_mem + 0x1100, 5));
    CHECK(!strcmp(vcs_str(&v, v.changes.data[idx_c2].src_orig_off), "int foo(int x) { return x; }"));
    CHECK(!strcmp(vcs_str(&v, v.changes.data[idx_c2].src_new_off), "int foo(int x) { return 7; }"));
    CHECK(vcs_find_crecompile(&v, 0x1100) == idx_c2);
    CHECK(vcs_find_at(&v, 0x1100) == idx_c2);
    CHECK(vcs_find_at(&v, 0x1020) == vcs_find_id(&v, id_asm));
    CHECK(vcs_find_at(&v, 0x1999) == NONE);

    // Stats: 3 enabled (NOP=4, ASM=6, C2=5 in-place + 20 grown).
    u32 active = 0, inplace = 0, grow = 0;
    vcs_stats(&v, &active, &inplace, &grow);
    CHECK(active == 3 && inplace == 15 && grow == 20);

    // Build effective PatchSet + grow section + relocs.
    PatchSet ps = {};
    Rva grow_rva = RVA_NONE;
    Vec<u8> grow_sec = {};
    Vec<GrowReloc> relocs = {};
    char err[256] = {};
    CHECK(vcs_build_effective(&v, &img, &ps, &grow_rva, &grow_sec, nullptr, &relocs, err, sizeof(err)));
    CHECK(grow_rva == 0x3000);
    CHECK(grow_sec.count == (rva2 - 0x3000) + sizeof(body2));
    // Gap before rva2 must be zero-filled (v1 is disabled).
    bool gap_zero = true;
    for (u32 i = 0; i < rva2 - 0x3000; ++i)
        if (grow_sec.data[i] != 0) gap_zero = false;
    CHECK(gap_zero);
    CHECK(!memcmp(grow_sec.data + (rva2 - 0x3000), body2, sizeof(body2)));
    CHECK(relocs.count == 1 && relocs.data[0].rva == 0x3038 && relocs.data[0].width == 8);

    u8 read_buf[16] = {};
    CHECK(patch_read(&ps, &img, 0x1000, read_buf, 4) && !memcmp(read_buf, nop_new, 4));
    CHECK(patch_read(&ps, &img, 0x1020, read_buf, 6) && !memcmp(read_buf, asm_new, 6));
    CHECK(patch_read(&ps, &img, 0x1100, read_buf, 5) && !memcmp(read_buf, tramp2, 5));

    // Toggle NOP off -> no longer in effective PatchSet.
    CHECK(vcs_set_enabled(&v, id_nop, false));
    CHECK(!vcs_set_enabled(&v, 9999, false));
    CHECK(vcs_build_effective(&v, &img, &ps, &grow_rva, &grow_sec, nullptr, &relocs, err, sizeof(err)));
    CHECK(patch_read(&ps, &img, 0x1000, read_buf, 4) && !memcmp(read_buf, img_mem + 0x1000, 4));
    CHECK(vcs_set_enabled(&v, id_nop, true));

    // Toggle active grown change off -> grow_sec empty, grow_rva == RVA_NONE, relocs empty.
    CHECK(vcs_set_enabled(&v, id_c2, false));
    CHECK(vcs_build_effective(&v, &img, &ps, &grow_rva, &grow_sec, nullptr, &relocs, err, sizeof(err)));
    CHECK(grow_rva == RVA_NONE && grow_sec.count == 0 && relocs.count == 0);
    CHECK(vcs_set_enabled(&v, id_c2, true));

    // Remove by ID and by range.
    CHECK(vcs_remove_change(&v, id_asm) && !vcs_remove_change(&v, id_asm));
    CHECK(vcs_find_id(&v, id_asm) == NONE);
    CHECK(vcs_remove_range(&v, 0x1001, 2) == 1);         // overlaps [0x1000, 0x1004)
    CHECK(vcs_find_id(&v, id_nop) == NONE);
    CHECK(vcs_remove_range(&v, 0x1000, 16) == 0);

    // Revert all: clears changes, resets grow cursor & base, preserves output_path.
    vcs_revert_all(&v);
    CHECK(v.changes.count == 0 && v.relocs.count == 0 && v.blobs.count == 1);
    CHECK(v.grow_base == RVA_NONE && v.grow_cursor == 0);
    CHECK(!strcmp(v.output_path, "C:\\out\\patched.exe"));
    vcs_stats(&v, &active, &inplace, &grow);
    CHECK(active == 0 && inplace == 0 && grow == 0);

    patch_free(&ps);
    vec_free(&grow_sec);
    vec_free(&relocs);
    vcs_free(&v);
}

TEST(test_patch_vcs_pgdb, "patch vcs: pgdb roundtrip + fuzz") {
    char fx[512], err[256];
    wchar_t w[512];
    wide_from_utf8(w, ARRAY_COUNT(w), fixture_path("dll_x64_o2.dll", fx, sizeof(fx)));
    Program p;
    CHECK(program_open(&p, w, err, sizeof(err)));

    Database db;
    CHECK(db_init(&db));
    db_bind(&db, &p);

    // Empty VCS round-trip (backwards-compatible: no VCS tables needed).
    char empty_path[512];
    vcs_temp_file("patch_vcs_empty.pgdb", empty_path, sizeof(empty_path));
    CHECK(db_save(&db, empty_path, err, sizeof(err)));
    Database empty_back;
    CHECK(db_init(&empty_back));
    CHECK(db_load(&empty_back, &p, empty_path, err, sizeof(err)));
    CHECK(!empty_back.warning[0] && empty_back.vcs.changes.count == 0 && empty_back.vcs.output_path[0] == 0);
    CHECK(empty_back.vcs.grow_base == RVA_NONE && !empty_back.vcs.binary_dirty);
    db_free(&empty_back);

    // Populate VCS with output_path, in-place patches, and grown C recompile + relocs.
    vcs_set_output_path(&db.vcs, "C:\\patched\\dll_x64_o2_mod.dll");
    const Rva suggested_grow = grow_section_rva(&p.img, p.file.data, p.file.size);
    const Rva grow_base = suggested_grow != RVA_NONE ? suggested_grow : ((p.img.mem_size + 0xFFFu) & ~0xFFFu);

    const u8 inv_new[2] = { 0x75, 0x04 };
    PatchChangeInput in_inv = {};
    in_inv.kind = PCHG_INVERT;
    in_inv.rva = 0x1004;
    in_inv.alloc_rva = RVA_NONE;
    in_inv.title = "Invert branch";
    in_inv.orig_bytes = p.img.mem + 0x1004;
    in_inv.orig_bytes_len = 2;
    in_inv.new_bytes = inv_new;
    in_inv.new_bytes_len = 2;
    CHECK(vcs_add_change(&db.vcs, &in_inv) == 1);

    const u8 hex_new[3] = { 0x90, 0x90, 0xC3 };
    PatchChangeInput in_hex = {};
    in_hex.kind = PCHG_HEX;
    in_hex.rva = 0x1010;
    in_hex.alloc_rva = RVA_NONE;
    in_hex.title = "Hex stub";
    in_hex.orig_bytes = p.img.mem + 0x1010;
    in_hex.orig_bytes_len = 3;
    in_hex.new_bytes = hex_new;
    in_hex.new_bytes_len = 3;
    CHECK(vcs_add_change(&db.vcs, &in_hex) == 2);

    Rva alloc1 = RVA_NONE, alloc2 = RVA_NONE;
    CHECK(vcs_alloc(&db.vcs, grow_base, 0x1000, 24, 0, &alloc1, nullptr));
    CHECK(vcs_alloc(&db.vcs, grow_base, 0x1000, 28, 0, &alloc2, nullptr));
    CHECK(alloc1 == grow_base && alloc2 == grow_base + 32);

    const u8 tr1[5] = { 0xE9, 0x11, 0x22, 0x33, 0x00 };
    const u8 pl1[24] = { 0x55, 0x48, 0x89, 0xE5, 0xB8, 0x01, 0x00, 0x00, 0x00, 0x5D, 0xC3 };
    const PatchRelocRec r1[1] = { { alloc1 + 8, 8, {} } };
    PatchChangeInput in_c1 = {};
    in_c1.kind = PCHG_CRECOMPILE;
    in_c1.rva = 0x1000;
    in_c1.alloc_rva = alloc1;
    in_c1.grew = true;
    in_c1.title = "fx_exported_add v1";
    in_c1.orig_bytes = p.img.mem + 0x1000;
    in_c1.orig_bytes_len = 5;
    in_c1.new_bytes = tr1;
    in_c1.new_bytes_len = 5;
    in_c1.alloc_bytes = pl1;
    in_c1.alloc_bytes_len = sizeof(pl1);
    in_c1.src_orig = "int fx_exported_add(int a, int b) { return a + b; }";
    in_c1.src_new = "int fx_exported_add(int a, int b) { return a + b + 1; }";
    in_c1.relocs = r1;
    in_c1.reloc_count = 1;
    CHECK(vcs_add_change(&db.vcs, &in_c1, true) == 3);

    const u8 tr2[5] = { 0xE9, 0x44, 0x55, 0x66, 0x00 };
    const u8 pl2[28] = { 0x8D, 0x04, 0x11, 0x83, 0xC0, 0x0A, 0xC3 };
    const PatchRelocRec r2[2] = { { alloc2 + 4, 8, {} }, { alloc2 + 12, 4, {} } };
    PatchChangeInput in_c2 = {};
    in_c2.kind = PCHG_CRECOMPILE;
    in_c2.rva = 0x1000;
    in_c2.alloc_rva = alloc2;
    in_c2.grew = true;
    in_c2.title = "fx_exported_add v2";
    in_c2.orig_bytes = tr1;
    in_c2.orig_bytes_len = 5;
    in_c2.new_bytes = tr2;
    in_c2.new_bytes_len = 5;
    in_c2.alloc_bytes = pl2;
    in_c2.alloc_bytes_len = sizeof(pl2);
    in_c2.src_new = "int fx_exported_add(int a, int b) { return a + b + 10; }";
    in_c2.relocs = r2;
    in_c2.reloc_count = 2;
    CHECK(vcs_add_change(&db.vcs, &in_c2, true) == 4);

    // Writable data parts: an in-place recompile with only data in .pgdata, and a grown one with code + data.
    Rva rx3 = RVA_NONE, rw3 = RVA_NONE, rx4 = RVA_NONE, rw4 = RVA_NONE;
    CHECK(vcs_alloc(&db.vcs, grow_base, 0x1000, 0, 12, &rx3, &rw3));
    CHECK(rx3 == RVA_NONE && rw3 == grow_base + 0x1000 && db.vcs.grow_cursor == 0x2000);
    CHECK(vcs_alloc(&db.vcs, grow_base, 0x1000, 20, 8, &rx4, &rw4));
    CHECK(rx4 == grow_base + 0x2000 && rw4 == grow_base + 0x3000 && db.vcs.grow_cursor == 0x4000);
    const u8 data3[12] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };
    const u8 inplace3[4] = { 0x31, 0xC0, 0xC3, 0x90 };
    PatchChangeInput in_d3 = {};
    in_d3.kind = PCHG_CRECOMPILE;
    in_d3.rva = 0x1020;
    in_d3.alloc_rva = rw3;
    in_d3.has_rw = true;
    in_d3.rw_off = 0;
    in_d3.title = "in-place + data";
    in_d3.orig_bytes = p.img.mem + 0x1020;
    in_d3.orig_bytes_len = 4;
    in_d3.new_bytes = inplace3;
    in_d3.new_bytes_len = 4;
    in_d3.alloc_bytes = data3;
    in_d3.alloc_bytes_len = sizeof(data3);
    CHECK(vcs_add_change(&db.vcs, &in_d3, true) == 5);
    u8* alloc4 = (u8*)calloc(0x1008, 1);
    alloc4[0] = 0xC3;
    alloc4[0x1000] = 0xAB;
    PatchChangeInput in_d4 = in_d3;
    in_d4.rva = 0x1030;
    in_d4.alloc_rva = rx4;
    in_d4.grew = true;
    in_d4.rw_off = rw4 - rx4;
    in_d4.title = "grown + data";
    in_d4.orig_bytes = p.img.mem + 0x1030;
    in_d4.new_bytes = tr2;
    in_d4.orig_bytes_len = in_d4.new_bytes_len = 5;
    in_d4.alloc_bytes = alloc4;
    in_d4.alloc_bytes_len = 0x1008;
    CHECK(vcs_add_change(&db.vcs, &in_d4, true) == 6);
    free(alloc4);
    {
        PatchSet ps = {};
        Rva gr = RVA_NONE;
        Vec<u8> gs = {};
        Vec<GrowSpan> rw = {};
        CHECK(vcs_build_effective(&db.vcs, &p.img, &ps, &gr, &gs, &rw, nullptr, err, sizeof(err)));
        CHECK(gr == grow_base && gs.count == 0x4000);
        CHECK(rw.count == 2 && rw.data[0].off == 0x1000 && rw.data[0].size == 0x1000 &&
              rw.data[1].off == 0x3000 && rw.data[1].size == 0x1000);
        CHECK(gs.count == 0x4000 && !memcmp(gs.data + 0x1000, data3, sizeof(data3)) && gs.data[0x2000] == 0xC3 &&
              gs.data[0x3000] == 0xAB);
        CHECK(vcs_set_enabled(&db.vcs, 6, false));
        CHECK(vcs_build_effective(&db.vcs, &p.img, &ps, &gr, &gs, &rw, nullptr, err, sizeof(err)));
        CHECK(rw.count == 1 && gs.count == 0x2000);
        CHECK(vcs_set_enabled(&db.vcs, 6, true));
        patch_free(&ps);
        vec_free(&gs);
        vec_free(&rw);
    }

    // Save and reload.
    char path[512];
    vcs_temp_file("patch_vcs_roundtrip.pgdb", path, sizeof(path));
    CHECK(db_save(&db, path, err, sizeof(err)));

    Database back;
    CHECK(db_init(&back));
    CHECK(db_load(&back, &p, path, err, sizeof(err)));
    CHECKF(!back.warning[0], "unexpected warning: %s", back.warning);
    CHECK(!back.vcs.binary_dirty);
    CHECK(!strcmp(back.vcs.output_path, db.vcs.output_path));
    CHECK(back.vcs.grow_base == db.vcs.grow_base);
    CHECK(back.vcs.grow_cursor == db.vcs.grow_cursor);
    CHECK(back.vcs.grow_align == 0x1000 && db.vcs.grow_align == 0x1000);
    CHECK(back.vcs.next_id == db.vcs.next_id);
    CHECK(back.vcs.changes.count == db.vcs.changes.count);
    CHECK(back.vcs.relocs.count == db.vcs.relocs.count);
    for (u32 i = 0; i < back.vcs.changes.count && i < db.vcs.changes.count; ++i) {
        const PatchChange& a = db.vcs.changes.data[i];
        const PatchChange& b = back.vcs.changes.data[i];
        CHECK(a.id == b.id && a.time == b.time && a.rva == b.rva && a.orig_size == b.orig_size);
        CHECK(a.alloc_rva == b.alloc_rva && a.alloc_size == b.alloc_size);
        CHECK(a.kind == b.kind && a.enabled == b.enabled && a.grew == b.grew);
        CHECK(a.flags == b.flags && a.rw_off == b.rw_off);
        CHECK(!strcmp(vcs_str(&db.vcs, a.title_off), vcs_str(&back.vcs, b.title_off)));
        CHECK(!strcmp(vcs_str(&db.vcs, a.src_orig_off), vcs_str(&back.vcs, b.src_orig_off)));
        CHECK(!strcmp(vcs_str(&db.vcs, a.src_new_off), vcs_str(&back.vcs, b.src_new_off)));
        CHECK(a.orig_bytes_len == b.orig_bytes_len && a.new_bytes_len == b.new_bytes_len && a.alloc_bytes_len == b.alloc_bytes_len);
        if (a.orig_bytes_len) CHECK(!memcmp(vcs_bytes(&db.vcs, a.orig_bytes_off, a.orig_bytes_len), vcs_bytes(&back.vcs, b.orig_bytes_off, b.orig_bytes_len), a.orig_bytes_len));
        if (a.new_bytes_len) CHECK(!memcmp(vcs_bytes(&db.vcs, a.new_bytes_off, a.new_bytes_len), vcs_bytes(&back.vcs, b.new_bytes_off, b.new_bytes_len), a.new_bytes_len));
        if (a.alloc_bytes_len) CHECK(!memcmp(vcs_bytes(&db.vcs, a.alloc_bytes_off, a.alloc_bytes_len), vcs_bytes(&back.vcs, b.alloc_bytes_off, b.alloc_bytes_len), a.alloc_bytes_len));
        CHECK(a.reloc_count == b.reloc_count);
    }

    // Verify effective outputs match before and after round-trip.
    PatchSet ps1 = {}, ps2 = {};
    Rva gr1 = RVA_NONE, gr2 = RVA_NONE;
    Vec<u8> gs1 = {}, gs2 = {};
    Vec<GrowReloc> rl1 = {}, rl2 = {};
    Vec<GrowSpan> sp1 = {}, sp2 = {};
    CHECK(vcs_build_effective(&db.vcs, &p.img, &ps1, &gr1, &gs1, &sp1, &rl1, err, sizeof(err)));
    CHECK(vcs_build_effective(&back.vcs, &p.img, &ps2, &gr2, &gs2, &sp2, &rl2, err, sizeof(err)));
    CHECK(gr1 == gr2 && gs1.count == gs2.count && !memcmp(gs1.data, gs2.data, gs1.count));
    CHECK(sp1.count == 2 && sp1.count == sp2.count && !memcmp(sp1.data, sp2.data, sp1.count * sizeof(GrowSpan)));
    vec_free(&sp1);
    vec_free(&sp2);
    CHECK(rl1.count == rl2.count && !memcmp(rl1.data, rl2.data, rl1.count * sizeof(GrowReloc)));
    CHECK(ps1.patches.count == ps2.patches.count);
    patch_free(&ps1);
    patch_free(&ps2);
    vec_free(&gs1);
    vec_free(&gs2);
    vec_free(&rl1);
    vec_free(&rl2);

    // Second save + load cycle must not bloat blobs with repeated output_path copies.
    const u32 blobs_after_first = back.vcs.blobs.count;
    CHECK(db_save(&back, path, err, sizeof(err)));
    Database back2;
    CHECK(db_init(&back2));
    CHECK(db_load(&back2, &p, path, err, sizeof(err)));
    CHECK(back2.vcs.blobs.count == blobs_after_first);
    CHECK(!strcmp(back2.vcs.output_path, db.vcs.output_path));
    db_free(&back2);

    // Verify db_apply_image_edits replays in-place + grown VCS changes onto a freshly opened program.
    Program p_replayed;
    CHECK(program_open(&p_replayed, w, err, sizeof(err)));
    char warn[256] = {};
    const u32 edit_fails = db_apply_image_edits(&back, &p_replayed, warn, sizeof(warn));
    CHECKF(edit_fails == 0, "db_apply_image_edits failed: %s", warn);
    CHECK(!memcmp(p_replayed.img.mem + 0x1000, tr2, 5));
    CHECK(!memcmp(p_replayed.img.mem + 0x1010, hex_new, 3));
    CHECK(p_replayed.img.mem_size >= alloc2 + sizeof(pl2));
    if (p_replayed.img.mem_size >= alloc2 + sizeof(pl2))
        CHECK(!memcmp(p_replayed.img.mem + alloc2, pl2, sizeof(pl2)));
    program_close(&p_replayed);

    // Mutation fuzz of the saved .pgdb with VCS tables: never crash on corrupt offsets/sizes.
    HANDLE h = CreateFileA(path, GENERIC_READ, 0, nullptr, OPEN_EXISTING, 0, nullptr);
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h != INVALID_HANDLE_VALUE) {
        const DWORD fsize = GetFileSize(h, nullptr);
        u8* good = (u8*)malloc(fsize ? fsize : 1);
        DWORD rd = 0;
        CHECK(ReadFile(h, good, fsize, &rd, nullptr) && rd == fsize);
        CloseHandle(h);
        char bad[512];
        vcs_temp_file("patch_vcs_corrupt.pgdb", bad, sizeof(bad));
        u64 rng = 0xD1B54A32D192ED03ull;
        for (u32 iter = 0; iter < 120; ++iter) {
            u8* m = (u8*)malloc(fsize ? fsize : 1);
            memcpy(m, good, fsize);
            u32 len = fsize;
            const u32 edits = 1 + iter % 6;
            for (u32 e = 0; e < edits && fsize > 0; ++e) {
                rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
                const u32 at = (u32)(rng % fsize);
                if (iter % 4 == 0) m[at] = (u8)(rng >> 32);
                else if (iter % 4 == 1) { if (at + 4 <= fsize) memcpy(m + at, "\xFF\xFF\xFF\x7F", 4); }
                else if (iter % 4 == 2) len = at;
                else m[at] ^= (u8)(1u << ((rng >> 40) & 7));
            }
            HANDLE fh = CreateFileA(bad, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
            if (fh != INVALID_HANDLE_VALUE) {
                DWORD wr = 0;
                WriteFile(fh, m, len, &wr, nullptr);
                CloseHandle(fh);
            }
            Database t;
            db_init(&t);
            if (db_load(&t, nullptr, bad, err, sizeof(err))) {
                u32 ac = 0, ip = 0, gr = 0;
                vcs_stats(&t.vcs, &ac, &ip, &gr);
                for (u32 k = 0; k < t.vcs.changes.count; ++k) {
                    const PatchChange& c = t.vcs.changes.data[k];
                    (void)strlen(vcs_str(&t.vcs, c.title_off));
                    (void)strlen(vcs_str(&t.vcs, c.src_orig_off));
                    (void)strlen(vcs_str(&t.vcs, c.src_new_off));
                    (void)vcs_bytes(&t.vcs, c.orig_bytes_off, c.orig_bytes_len);
                    (void)vcs_bytes(&t.vcs, c.new_bytes_off, c.new_bytes_len);
                    (void)vcs_bytes(&t.vcs, c.alloc_bytes_off, c.alloc_bytes_len);
                }
                PatchSet tps = {};
                Rva tgr = RVA_NONE;
                Vec<u8> tgs = {};
                Vec<GrowReloc> trl = {};
                (void)vcs_build_effective(&t.vcs, &p.img, &tps, &tgr, &tgs, nullptr, &trl, err, sizeof(err));
                patch_free(&tps);
                vec_free(&tgs);
                vec_free(&trl);
            }
            db_free(&t);
            free(m);
        }
        free(good);
    }

    db_free(&back);
    db_free(&db);
    program_close(&p);
}
