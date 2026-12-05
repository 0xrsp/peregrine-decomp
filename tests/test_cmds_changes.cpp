// Patch history and C recompile commands through the command table: recompile_source, recompile_function (dry run,
// then commit with the vendored TinyCC), list_changes, change (disable / enable / output / revert_all) and
// export_patched writing the recompiled bytes into the output file.
#include "test.h"
#include "api/api.h"
#include "db/patch_vcs.h"
#include "export/tcc_driver.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>

static bool chg_open(CmdCtx* ctx, const char* file) {
    ctx_init(ctx, SRC_CLI);
    ctx->deterministic = true;
    char path[512], err[512];
    if (!ctx_open(ctx, fixture_path(file, path, sizeof(path)), nullptr, false, err, sizeof(err))) {
        CHECKF(false, "open %s: %s", file, err);
        return false;
    }
    ctx->db_path[0] = 0;
    return true;
}

static bool chg_run(CmdCtx* ctx, const char* line, CmdOut* out, bool json = false) {
    out_init(out, json, ctx->out_cap);
    const bool ok = cmd_run_line(ctx, line, out);
    if (!ok && g_verbose) printf("    '%s': %s\n", line, out->err);
    return ok;
}

static bool chg_has(const CmdOut& o, const char* s) { return o.buf.data && strstr(o.buf.data, s); }

static void chg_temp(const char* name, char* out, u32 cap) {
    char dir[MAX_PATH];
    GetTempPathA(MAX_PATH, dir);
    snprintf(out, cap, "%speregrine_chg_%lu_%s", dir, GetCurrentProcessId(), name);
}

static bool chg_write(const char* path, const char* text) {
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD w = 0;
    const BOOL ok = WriteFile(h, text, (DWORD)strlen(text), &w, nullptr);
    CloseHandle(h);
    return ok && w == strlen(text);
}

// The image holds the change's bytes (in place / trampoline, and the grown payload when it moved).
static bool chg_image_has(const CmdCtx& ctx, const PatchChange& ch) {
    const Image& img = ctx.prog->img;
    const PatchVcs& v = ctx.db->vcs;
    const u8* nb = vcs_bytes(&v, ch.new_bytes_off, ch.new_bytes_len);
    if (!nb || ch.rva >= img.mem_size || ch.new_bytes_len > img.mem_size - ch.rva) return false;
    if (memcmp(img.mem + ch.rva, nb, ch.new_bytes_len)) return false;
    if (!vcs_has_alloc(ch)) return true;
    const u8* ab = vcs_bytes(&v, ch.alloc_bytes_off, ch.alloc_bytes_len);
    return ab && ch.alloc_rva < img.mem_size && ch.alloc_bytes_len <= img.mem_size - ch.alloc_rva &&
           !memcmp(img.mem + ch.alloc_rva, ab, ch.alloc_bytes_len);
}

// A reopened output file holds the change's in-place bytes.
static bool chg_file_has(const char* path, const PatchChange& ch, const PatchVcs& v) {
    CmdCtx re;
    ctx_init(&re, SRC_CLI);
    char err[256];
    bool ok = ctx_open(&re, path, nullptr, false, err, sizeof(err));
    CHECKF(ok, "reopen %s: %s", path, err);
    const u8* nb = vcs_bytes(&v, ch.new_bytes_off, ch.new_bytes_len);
    ok = ok && nb && ch.rva < re.prog->img.mem_size && ch.new_bytes_len <= re.prog->img.mem_size - ch.rva &&
         !memcmp(re.prog->img.mem + ch.rva, nb, ch.new_bytes_len);
    ctx_free(&re);
    return ok;
}

TEST(test_cmds_recompile_changes, "commands: recompile_function, list_changes, change, export_patched") {
    if (!tcc_available(ARCH_X64, FMT_PE)) {
        printf("    (TinyCC for x64 PE not available: skipped)\n");
        return;
    }
    CmdCtx ctx;
    if (!chg_open(&ctx, "basic_x64_o2.exe")) return;
    const Rva fn = db_resolve(ctx.db, ctx.an, "fx_recursive");
    CHECK(fn != RVA_NONE && an_func_at(ctx.an, fn) != NONE);
    if (fn == RVA_NONE || an_func_at(ctx.an, fn) == NONE) { ctx_free(&ctx); return; }
    u8 orig[16];
    memcpy(orig, ctx.prog->img.mem + fn, sizeof(orig));
    CmdOut o;

    // The editable C and the compilers.
    CHECK(chg_run(&ctx, "recompile-source fx_recursive", &o) && chg_has(o, "fx_recursive") && chg_has(o, "decompiled") &&
          chg_has(o, "compilers"));
    out_free(&o);

    // Dry run: compiled and disassembled, nothing recorded, the image unchanged.
    CHECK(chg_run(&ctx, "recompile fx_recursive --backend tcc --dry-run --source \"int fx_recursive(int n) { return n * 5 + 3; }\"",
                  &o) && chg_has(o, "compiled with") && chg_has(o, "disassembly") && chg_has(o, "dry run"));
    out_free(&o);
    CHECK(ctx.db->vcs.changes.count == 0 && !memcmp(ctx.prog->img.mem + fn, orig, sizeof(orig)));

    // Compile errors come back as the command's error.
    CHECK(!chg_run(&ctx, "recompile fx_recursive --backend tcc --source \"int fx_recursive(int n) { return n +; }\"", &o) &&
          strstr(o.err, "compile failed"));
    out_free(&o);
    CHECK(!chg_run(&ctx, "recompile fx_recursive --backend nope --source \"int x;\"", &o));
    out_free(&o);
    CHECK(ctx.db->vcs.changes.count == 0);

    // Commit from a file: one change, the image rebuilt with it.
    char src_path[MAX_PATH], line[1024];
    chg_temp("edit.c", src_path, sizeof(src_path));
    CHECK(chg_write(src_path, "int fx_recursive(int n) {\n    return n * 5 + 3;\n}\n"));
    snprintf(line, sizeof(line), "recompile fx_recursive --backend tcc --source-file \"%s\"", src_path);
    CHECK(chg_run(&ctx, line, &o) && chg_has(o, "recorded change #1"));
    out_free(&o);
    CHECK(ctx.db->vcs.changes.count == 1 && ctx.db->dirty);
    if (ctx.db->vcs.changes.count != 1) {
        DeleteFileA(src_path);
        ctx_free(&ctx);
        return;
    }
    CHECK(ctx.db->vcs.changes.data[0].kind == PCHG_CRECOMPILE && ctx.db->vcs.changes.data[0].enabled);
    CHECK(chg_image_has(ctx, ctx.db->vcs.changes.data[0]));
    CHECK(ctx.an && an_func_at(ctx.an, fn) != NONE);                 // re-analysed on the new image

    // The editable source now comes from the change.
    CHECK(chg_run(&ctx, "recompile-source fx_recursive", &o) && chg_has(o, "change #1") && chg_has(o, "n * 5 + 3"));
    out_free(&o);

    // list_changes: the row, the summary, the details.
    CHECK(chg_run(&ctx, "changes", &o) && chg_has(o, "recompile") && chg_has(o, "Recompile fx_recursive") &&
          chg_has(o, "1 of 1 changes") && chg_has(o, "1 of 1 active"));
    out_free(&o);
    CHECK(chg_run(&ctx, "changes 1", &o) && chg_has(o, "--- edited source ---") && chg_has(o, "n * 5 + 3") &&
          chg_has(o, "original:"));
    out_free(&o);
    CHECK(chg_run(&ctx, "changes --json", &o, true) && chg_has(o, "\"recompile\"") && chg_has(o, "\"enabled\""));
    out_free(&o);
    CHECK(!chg_run(&ctx, "changes 42", &o));
    out_free(&o);

    // change: disable puts the original bytes back, enable the new ones; bad actions / ids fail.
    CHECK(chg_run(&ctx, "change disable 1", &o) && chg_has(o, "disabled"));
    out_free(&o);
    CHECK(!ctx.db->vcs.changes.data[0].enabled && !memcmp(ctx.prog->img.mem + fn, orig, sizeof(orig)));
    CHECK(chg_run(&ctx, "change enable 1", &o) && chg_has(o, "enabled"));
    out_free(&o);
    CHECK(ctx.db->vcs.changes.data[0].enabled && chg_image_has(ctx, ctx.db->vcs.changes.data[0]));
    CHECK(!chg_run(&ctx, "change frob 1", &o));
    out_free(&o);
    CHECK(!chg_run(&ctx, "change disable 99", &o));
    out_free(&o);
    CHECK(!chg_run(&ctx, "change disable", &o));
    out_free(&o);

    // export_patched writes the patch history: the recompiled bytes are in the file.
    char out_path[MAX_PATH];
    chg_temp("patched.exe", out_path, sizeof(out_path));
    snprintf(line, sizeof(line), "export-patched \"%s\"", out_path);
    CHECK(chg_run(&ctx, line, &o) && chg_has(o, "wrote") && chg_has(o, "1 changes"));
    out_free(&o);
    CHECK(chg_file_has(out_path, ctx.db->vcs.changes.data[0], ctx.db->vcs));
    DeleteFileA(out_path);

    // The history's output path: export_patched without a path writes there and clears the unsaved flag.
    CHECK(!chg_run(&ctx, "export-patched", &o));                    // no output path yet
    out_free(&o);
    char out2[MAX_PATH];
    chg_temp("patched_out.exe", out2, sizeof(out2));
    snprintf(line, sizeof(line), "change output --path \"%s\"", out2);
    CHECK(chg_run(&ctx, line, &o) && !strcmp(ctx.db->vcs.output_path, out2));
    out_free(&o);
    CHECK(ctx.db->vcs.binary_dirty);
    CHECK(chg_run(&ctx, "export-patched", &o) && chg_has(o, "wrote"));
    out_free(&o);
    CHECK(!ctx.db->vcs.binary_dirty && GetFileAttributesA(out2) != INVALID_FILE_ATTRIBUTES);
    DeleteFileA(out2);

    // revert_all: no changes, the original bytes.
    CHECK(chg_run(&ctx, "change revert_all", &o) && chg_has(o, "removed all 1 changes"));
    out_free(&o);
    CHECK(ctx.db->vcs.changes.count == 0 && !memcmp(ctx.prog->img.mem + fn, orig, sizeof(orig)));
    DeleteFileA(src_path);
    ctx_free(&ctx);
}
