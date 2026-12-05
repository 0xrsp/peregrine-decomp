// memmap command (memory map edits through the command table) and the entropy column of list_segments.
#include "test.h"
#include "api/api.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>

static bool mm_open(CmdCtx* ctx, const char* file) {
    ctx_init(ctx, SRC_CLI);
    ctx->deterministic = true;
    char path[512], err[512];
    if (!ctx_open(ctx, fixture_path(file, path, sizeof(path)), nullptr, false, err, sizeof(err))) {
        CHECKF(false, "open %s: %s", file, err);
        return false;
    }
    ctx->db_path[0] = 0;            // never write next to the fixtures
    return true;
}

static bool mm_run(CmdCtx* ctx, const char* line, CmdOut* out, bool json = false) {
    out_init(out, json, ctx->out_cap);
    return cmd_run_line(ctx, line, out);
}

static bool mm_has(const CmdOut& o, const char* s) { return o.buf.data && strstr(o.buf.data, s); }

static bool has_segment(const CmdCtx* ctx, const char* name) {
    const Image* img = &ctx->prog->img;
    for (u32 i = 0; i < img->seg_count; ++i)
        if (!strcmp(img->segs[i].name, name)) return true;
    return false;
}

TEST(test_cmds_memmap_add_undo, "memmap: add a zero block, read it, undo, overlap errors") {
    CmdCtx ctx;
    if (!mm_open(&ctx, "dll_x64_o2.dll")) return;
    CmdOut o;
    const u32 segs = ctx.prog->img.seg_count;
    const u64 base = ctx.prog->img.base;
    const u64 end = base + ctx.prog->img.mem_size;
    const u64 va = (end + 0x10000) & ~0xFFFFull;
    char line[256], want[64];

    snprintf(line, sizeof(line), "memmap add 0x%llX --size 0x2000 --perms rw- --name zblk", (unsigned long long)va);
    CHECKF(mm_run(&ctx, line, &o), "%s", o.err);
    CHECK(mm_has(o, "zblk") && mm_has(o, "recorded memory map edit #0"));
    out_free(&o);
    CHECK(ctx.db->tables[UT_MEMMAP].count == 1);
    CHECK(ctx.prog->img.seg_count == segs + 1 && has_segment(&ctx, "zblk"));

    CHECK(mm_run(&ctx, "segments", &o));
    snprintf(want, sizeof(want), "%016llX", (unsigned long long)va);
    CHECK(mm_has(o, "zblk") && mm_has(o, want) && mm_has(o, "entropy"));
    out_free(&o);

    // Inside the block: zeros.
    snprintf(line, sizeof(line), "bytes 0x%llX 16", (unsigned long long)(va + 0x100));
    CHECKF(mm_run(&ctx, line, &o), "%s", o.err);
    CHECK(mm_has(o, "00 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00"));
    out_free(&o);

    CHECK(mm_run(&ctx, "memmap list", &o) && mm_has(o, "1 memory map edit") && mm_has(o, "add ") && mm_has(o, " zblk"));
    out_free(&o);

    // Undo removes it (the image is rebuilt from the file).
    CHECK(mm_run(&ctx, "undo", &o));
    out_free(&o);
    CHECK(ctx.db->tables[UT_MEMMAP].count == 0);
    CHECK(ctx.prog->img.seg_count == segs && !has_segment(&ctx, "zblk"));
    CHECK(mm_run(&ctx, "segments", &o) && !mm_has(o, "zblk"));
    out_free(&o);

    // Overlap with .text: an error, nothing recorded.
    const u32 undo = ctx.db->undo_pos;
    const u64 text_va = base + ctx.prog->img.segs[0].rva;
    snprintf(line, sizeof(line), "memmap add 0x%llX --size 0x100", (unsigned long long)(text_va + 0x10));
    CHECK(!mm_run(&ctx, line, &o) && strstr(o.err, "overlaps"));
    out_free(&o);
    CHECK(ctx.db->tables[UT_MEMMAP].count == 0 && ctx.db->undo_pos == undo);

    // Other bad edits: unknown segment, bad perms, zero size, unknown action, split outside segments.
    CHECK(!mm_run(&ctx, "memmap remove .nosuch", &o) && strstr(o.err, "no segment"));
    out_free(&o);
    CHECK(!mm_run(&ctx, "memmap flags .text --perms rwz", &o) && strstr(o.err, "perms"));
    out_free(&o);
    snprintf(line, sizeof(line), "memmap add 0x%llX --size 0", (unsigned long long)va);
    CHECK(!mm_run(&ctx, line, &o));
    out_free(&o);
    CHECK(!mm_run(&ctx, "memmap frob", &o) && strstr(o.err, "unknown action"));
    out_free(&o);
    snprintf(line, sizeof(line), "memmap split 0x%llX", (unsigned long long)va);
    CHECK(!mm_run(&ctx, line, &o));
    out_free(&o);
    CHECK(!mm_run(&ctx, "memmap file 0x200000000 --path \\\\server\\share\\x.bin", &o) && strstr(o.err, "UNC"));
    out_free(&o);
    CHECK(ctx.db->tables[UT_MEMMAP].count == 0);
    ctx_free(&ctx);
}

TEST(test_cmds_memmap_segment_edits, "memmap: rename / flags / split / remove / file by segment name") {
    CmdCtx ctx;
    if (!mm_open(&ctx, "dll_x64_o2.dll")) return;
    CmdOut o;
    const u32 segs = ctx.prog->img.seg_count;

    // Names are one word in the edit: spaces become '_', cut to 11 bytes.
    CHECKF(mm_run(&ctx, "memmap rename .data --name \"my data\"", &o), "%s", o.err);
    out_free(&o);
    CHECK(has_segment(&ctx, "my_data"));
    CHECKF(mm_run(&ctx, "memmap rename my_data --name mydata", &o), "%s", o.err);
    out_free(&o);
    CHECK(has_segment(&ctx, "mydata") && !has_segment(&ctx, ".data") && !has_segment(&ctx, "my_data"));

    CHECKF(mm_run(&ctx, "memmap flags mydata --perms r-x", &o), "%s", o.err);
    out_free(&o);
    u32 i = 0;
    while (i < ctx.prog->img.seg_count && strcmp(ctx.prog->img.segs[i].name, "mydata")) ++i;
    CHECK(i < ctx.prog->img.seg_count && (ctx.prog->img.segs[i].flags & (SEG_READ | SEG_WRITE | SEG_EXEC)) == (SEG_READ | SEG_EXEC));

    // Split .text in the middle, then remove the upper part.
    const Segment text = ctx.prog->img.segs[0];
    char line[256];
    const u64 cut = ctx.prog->img.base + text.rva + ((text.vsize / 2) & ~0xFu);
    snprintf(line, sizeof(line), "memmap split 0x%llX --name text2", (unsigned long long)cut);
    CHECKF(mm_run(&ctx, line, &o), "%s", o.err);
    out_free(&o);
    CHECK(ctx.prog->img.seg_count == segs + 1 && has_segment(&ctx, "text2"));
    CHECKF(mm_run(&ctx, "memmap remove text2", &o), "%s", o.err);
    out_free(&o);
    CHECK(ctx.prog->img.seg_count == segs && !has_segment(&ctx, "text2"));

    // Map a file's bytes past the image end.
    char tmp[MAX_PATH], path[MAX_PATH + 64];
    GetTempPathA(sizeof(tmp), tmp);
    snprintf(path, sizeof(path), "%spg_test_memmap_%lu.bin", tmp, GetCurrentProcessId());
    const u8 bytes[8] = { 0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04 };
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h != INVALID_HANDLE_VALUE) {
        DWORD n;
        WriteFile(h, bytes, sizeof(bytes), &n, nullptr);
        CloseHandle(h);
        const u64 va = (ctx.prog->img.base + ctx.prog->img.mem_size + 0x10000) & ~0xFFFFull;
        snprintf(line, sizeof(line), "memmap file 0x%llX --path \"%s\" --name blob", (unsigned long long)va, path);
        CHECKF(mm_run(&ctx, line, &o), "%s", o.err);
        out_free(&o);
        CHECK(has_segment(&ctx, "blob"));
        snprintf(line, sizeof(line), "bytes 0x%llX 8", (unsigned long long)va);
        CHECK(mm_run(&ctx, line, &o) && mm_has(o, "DE AD BE EF 01 02 03 04"));
        out_free(&o);
        DeleteFileA(path);
    }

    CHECK(mm_run(&ctx, "memmap list", &o) && mm_has(o, "rename ") && mm_has(o, "flags ") && mm_has(o, "split ") &&
          mm_has(o, "remove "));
    out_free(&o);
    ctx_free(&ctx);
}

TEST(test_cmds_segments_entropy, "list_segments: entropy per segment (text and JSON)") {
    CmdCtx ctx;
    if (!mm_open(&ctx, "dll_x64_o2.dll")) return;
    CmdOut o;
    CHECK(mm_run(&ctx, "segments", &o) && mm_has(o, "entropy  flags"));
    out_free(&o);
    // A zero block has no file bytes: entropy null.
    const u64 va = (ctx.prog->img.base + ctx.prog->img.mem_size + 0x10000) & ~0xFFFFull;
    char line[128];
    snprintf(line, sizeof(line), "memmap add 0x%llX --size 0x1000 --name zero", (unsigned long long)va);
    CHECKF(mm_run(&ctx, line, &o), "%s", o.err);
    out_free(&o);
    CHECK(mm_run(&ctx, "segments --json", &o, true));
    JsonDoc d = {};
    CHECK(json_parse(&d, o.buf.data, o.buf.count));
    const u32 list = json_get(&d, 0, "segments");
    bool text_ok = false, zero_ok = false;
    for (u32 s = list != JSON_NONE ? d.nodes.data[list].first : JSON_NONE; s != JSON_NONE; s = d.nodes.data[s].next) {
        const char* name = json_str(&d, json_get(&d, s, "name"));
        const u32 e = json_get(&d, s, "entropy");
        if (!strcmp(name, ".text"))
            text_ok = json_kind(&d, e) == JSON_NUMBER && d.nodes.data[e].num > 5.0 && d.nodes.data[e].num < 8.0;
        if (!strcmp(name, "zero")) zero_ok = e != JSON_NONE && json_kind(&d, e) == JSON_NULL;
    }
    CHECK(text_ok && zero_ok);
    json_free(&d);
    out_free(&o);
    ctx_free(&ctx);
}
