// Patching: model (merge / revert / read), quick patches, apply + PE checksum, patched file written and reloaded.
#include "export/patch.h"
#include "test.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>

static bool open_fixture(Program* p, Analysis* a, const char* file) {
    char path[1024], err[256];
    wchar_t wpath[1024];
    wide_from_utf8(wpath, 1024, fixture_path(file, path, sizeof(path)));
    if (!program_open(p, wpath, err, sizeof(err))) { CHECKF(false, "%s: %s", file, err); return false; }
    if (a && !analysis_run(p, a, nullptr)) { CHECKF(false, "%s: analysis failed", file); program_close(p); return false; }
    return true;
}

TEST(test_patch_model, "patch: model") {
    Program p = {};
    if (!open_fixture(&p, nullptr, "basic_x64_o2.exe")) return;
    const Image* img = &p.img;
    const Rva e = img->entry;
    PatchSet ps = {};
    char err[256];
    u8 buf[64], orig[64];
    memcpy(orig, img->mem + e, sizeof(orig));

    const u8 a[4] = { 0x11, 0x22, 0x33, 0x44 };
    CHECK(patch_write(&ps, img, e + 4, a, 4, err, sizeof(err)) && ps.patches.count == 1);
    CHECK(patch_read(&ps, img, e, buf, 16) && !memcmp(buf, orig, 4) && !memcmp(buf + 4, a, 4) && !memcmp(buf + 8, orig + 8, 8));
    CHECK(!memcmp(patch_old(&ps, ps.patches.data[0]), orig + 4, 4));
    // Overlapping and adjacent writes merge into one patch.
    CHECK(patch_write(&ps, img, e + 6, a, 4, err, sizeof(err)) && ps.patches.count == 1);
    CHECK(patch_write(&ps, img, e + 10, a, 2, err, sizeof(err)) && ps.patches.count == 1);
    CHECK(ps.patches.data[0].rva == e + 4 && ps.patches.data[0].len == 8);
    CHECK(patch_read(&ps, img, e + 4, buf, 8) && !memcmp(buf, "\x11\x22\x11\x22\x33\x44\x11\x22", 8));
    // A separate one, then one bridging both.
    CHECK(patch_write(&ps, img, e + 20, a, 2, err, sizeof(err)) && ps.patches.count == 2);
    CHECK(patch_find(&ps, e + 21) == 1 && patch_find(&ps, e + 19) == 0xFFFFFFFFu);
    CHECK(patch_write(&ps, img, e + 11, a, 4, err, sizeof(err)) && ps.patches.count == 2);
    u8 fill[8];
    memset(fill, 0xAA, sizeof(fill));
    CHECK(patch_write(&ps, img, e + 14, fill, 6, err, sizeof(err)) && ps.patches.count == 1);
    CHECK(ps.patches.data[0].rva == e + 4 && ps.patches.data[0].len == 18);
    // Revert the middle: split in two.
    patch_revert(&ps, img, e + 8, 4);
    CHECK(ps.patches.count == 2 && ps.patches.data[0].len == 4 && ps.patches.data[1].rva == e + 12);
    CHECK(patch_read(&ps, img, e + 8, buf, 4) && !memcmp(buf, orig + 8, 4));
    // Writing the original bytes back drops the patch.
    CHECK(patch_write(&ps, img, e + 4, orig + 4, 4, err, sizeof(err)) && ps.patches.count == 1);
    patch_revert(&ps, img, 0, img->mem_size);
    CHECK(ps.patches.count == 0);
    CHECK(!patch_write(&ps, img, img->mem_size - 2, a, 4, err, sizeof(err)));
    // Many writes stay consistent with a flat reference copy (and compaction kicks in).
    u8* ref = (u8*)malloc(4096);
    memcpy(ref, img->mem + e, 4096);
    u64 seed = 7;
    auto rnd = [&]() { seed = seed * 6364136223846793005ull + 1442695040888963407ull; return (u32)(seed >> 33); };
    for (u32 it = 0; it < 3000; ++it) {
        const u32 off = rnd() % 4000, len = 1 + rnd() % 64;
        if (rnd() % 4 == 0) {
            patch_revert(&ps, img, e + off, len);
            memcpy(ref + off, img->mem + e + off, len);
        } else {
            u8 data[64];
            for (u32 k = 0; k < len; ++k) data[k] = (u8)rnd();
            patch_write(&ps, img, e + off, data, len, err, sizeof(err));
            memcpy(ref + off, data, len);
        }
    }
    u8* now = (u8*)malloc(4096);
    patch_read(&ps, img, e, now, 4096);
    CHECK(!memcmp(now, ref, 4096));
    for (u32 i = 1; i < ps.patches.count; ++i)
        CHECK(ps.patches.data[i - 1].rva + ps.patches.data[i - 1].len < ps.patches.data[i].rva);
    free(ref);
    free(now);
    patch_free(&ps);
    program_close(&p);
}

TEST(test_patch_quick, "patch: quick patches") {
    Program p = {};
    Analysis an = {};
    if (!open_fixture(&p, &an, "basic_x64_o2.exe")) return;
    const Image* img = &p.img;
    PatchSet ps = {};
    char err[256];
    u32 shorts = 0, nears = 0;
    for (u32 i = 0; i < an.insn_count && (shorts < 5 || nears < 5); ++i) {
        const Insn& in = an.insns[i];
        if (in.flow != FLOW_JCC || in.target == RVA_NONE) continue;
        const bool is_short = in.len == 2 && img->mem[in.rva] >= 0x70 && img->mem[in.rva] <= 0x7F;
        const bool is_near = in.len == 6 && img->mem[in.rva] == 0x0F;
        if ((is_short && shorts >= 5) || (is_near && nears >= 5) || (!is_short && !is_near)) continue;
        (is_short ? shorts : nears)++;
        u8 code[16];
        Insn d;
        // invert: same length, same target, other mnemonic
        CHECK(quick_patch(&ps, img, in.rva, QP_INVERT, err, sizeof(err)));
        patch_read(&ps, img, in.rva, code, 16);
        CHECK(x86_decode(img->arch, code, 16, img->base, in.rva, &d) == in.len && d.flow == FLOW_JCC && d.target == in.target && d.mnemonic != in.mnemonic);
        CHECK(quick_patch(&ps, img, in.rva, QP_INVERT, err, sizeof(err)));     // twice = original
        CHECK(patch_find(&ps, in.rva) == 0xFFFFFFFFu);
        // always: a jmp to the same target, then NOPs up to the old length
        CHECK(quick_patch(&ps, img, in.rva, QP_ALWAYS, err, sizeof(err)));
        patch_read(&ps, img, in.rva, code, 16);
        const u32 jl = x86_decode(img->arch, code, 16, img->base, in.rva, &d);
        CHECK(d.flow == FLOW_JMP && d.target == in.target);
        u32 pos = jl;
        while (pos < in.len) {
            Insn n;
            const u32 l = x86_decode(img->arch, code + pos, 16 - pos, img->base, in.rva + pos, &n);
            CHECK(l && !strncmp(x86_mnemonic_name(n.mnemonic), "nop", 3));
            pos += l ? l : 1;
        }
        CHECK(pos == in.len);
        // never: NOPs
        patch_revert(&ps, img, in.rva, in.len);
        CHECK(quick_patch(&ps, img, in.rva, QP_NEVER, err, sizeof(err)));
        patch_read(&ps, img, in.rva, code, 16);
        CHECK(x86_decode(img->arch, code, 16, img->base, in.rva, &d) == in.len && !strcmp(x86_mnemonic_name(d.mnemonic), "nop"));
        patch_revert(&ps, img, in.rva, in.len);
    }
    CHECK(shorts == 5 && nears == 5);
    // nop on a call; invert on a non-branch fails.
    for (u32 i = 0; i < an.insn_count; ++i) {
        if (an.insns[i].flow != FLOW_CALL) continue;
        CHECK(quick_patch(&ps, img, an.insns[i].rva, QP_NOP, err, sizeof(err)));
        const Patch& pt = ps.patches.data[0];
        CHECK(pt.rva == an.insns[i].rva && pt.len == 5);
        CHECK(!quick_patch(&ps, img, an.insns[i].rva, QP_INVERT, err, sizeof(err)));
        break;
    }
    patch_free(&ps);
    analysis_free(&an);
    program_close(&p);
}

TEST(test_patch_export, "patch: apply + PE checksum + write") {
    // Checksum ground truth: Windows system DLLs carry a correct CheckSum.
    MappedFile nt = {};
    if (file_map(&nt, L"C:\\Windows\\System32\\ntdll.dll")) {
        u64 ck;
        CHECK(pe_checksum_offset(nt.data, nt.size, &ck));
        u32 stored;
        memcpy(&stored, nt.data + ck, 4);
        CHECKF(pe_checksum(nt.data, nt.size, ck) == stored, "ntdll checksum %08X, stored %08X", pe_checksum(nt.data, nt.size, ck), stored);
        file_unmap(&nt);
    }

    Program p = {};
    if (!open_fixture(&p, nullptr, "basic_x64_o2.exe")) return;
    const Image* img = &p.img;
    PatchSet ps = {};
    char err[256], warn[256];
    const u8 bytes[3] = { 0xCC, 0x90, 0xC3 };
    CHECK(patch_write(&ps, img, img->entry, bytes, 3, err, sizeof(err)));
    const u8 hdr[2] = { 'X', 'Y' };
    CHECK(patch_write(&ps, img, 0x4E, hdr, 2, err, sizeof(err)));       // DOS stub text: headers map 1:1
    u64 off;
    CHECK(patch_file_offset(img, 0x4E, &off) && off == 0x4E);
    CHECK(patch_file_offset(img, img->entry, &off) && off != img->entry);
    u8* out = (u8*)malloc(p.file.size);
    CHECK(patch_apply(&ps, img, p.file.data, p.file.size, out, err, sizeof(err), warn, sizeof(warn)));
    CHECK(patch_file_offset(img, img->entry, &off) && !memcmp(out + off, bytes, 3) && out[0x4E] == 'X');
    u64 ck;
    CHECK(pe_checksum_offset(out, p.file.size, &ck));
    u32 stored;
    memcpy(&stored, out + ck, 4);
    CHECK(stored == pe_checksum(out, p.file.size, ck) && stored != 0);

    // Zero-filled memory (a section tail beyond its raw data) can't be exported.
    for (u32 s = 0; s < img->seg_count; ++s) {
        const Segment& sg = img->segs[s];
        if (sg.vsize <= sg.file_size + 16) continue;
        PatchSet bad = {};
        CHECK(patch_write(&bad, img, sg.rva + sg.vsize - 4, bytes, 3, err, sizeof(err)));
        CHECK(!patch_apply(&bad, img, p.file.data, p.file.size, out, err, sizeof(err), warn, sizeof(warn)));
        CHECK(!patch_file_offset(img, sg.rva + sg.vsize - 4, &off));
        patch_free(&bad);
        break;
    }

    // Write the patched file, reopen it: the patch is there and the loader is happy.
    wchar_t dir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);
    swprintf(path, MAX_PATH, L"%speregrine_patch_test_%lu.exe", dir, GetCurrentProcessId());
    CHECKF(patch_write_file(&ps, img, p.file.data, p.file.size, path, err, sizeof(err), warn, sizeof(warn)), "%s", err);
    Program q = {};
    const bool reopened = program_open(&q, path, err, sizeof(err));
    CHECKF(reopened, "%s", err);
    if (reopened) {
        CHECK(!memcmp(q.img.mem + q.img.entry, bytes, 3));
        CHECK(q.file.size == p.file.size);
        program_close(&q);
    }
    DeleteFileW(path);
    free(out);
    patch_free(&ps);
    program_close(&p);
}
