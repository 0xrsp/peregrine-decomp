// Search / assembler / patch / export / symbol-import commands through the command table (CLI lines and --json),
// including patch undo / redo keeping the image and the analysis in sync.
#include "test.h"
#include "api/api.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>

static bool m11_open(CmdCtx* ctx, const char* file) {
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

static bool m11_run(CmdCtx* ctx, const char* line, CmdOut* out, bool json = false) {
    out_init(out, json, ctx->out_cap);
    const bool ok = cmd_run_line(ctx, line, out);
    if (!ok && g_verbose) printf("    '%s': %s\n", line, out->err);
    return ok;
}

static bool has(const CmdOut& o, const char* s) { return o.buf.data && strstr(o.buf.data, s); }

static void temp_path(const char* name, char* out, u32 cap) {
    char dir[MAX_PATH];
    GetTempPathA(MAX_PATH, dir);
    snprintf(out, cap, "%speregrine_m11_%lu_%s", dir, GetCurrentProcessId(), name);
}

TEST(test_cmds_search, "commands: search") {
    CmdCtx ctx;
    if (!m11_open(&ctx, "basic_x64_o2.exe")) return;
    CmdOut o;
    CHECK(m11_run(&ctx, "search-text \"peregrine fixture\"", &o) && has(o, "ascii") && has(o, "1 hits"));
    out_free(&o);
    CHECK(m11_run(&ctx, "search-text \"PEREGRINE WIDE\" --icase --encoding utf16", &o) && has(o, "utf16") && has(o, "1 hits"));
    out_free(&o);
    CHECK(m11_run(&ctx, "search-regex \"peregrine (fixture|wide) [a-z]+\"", &o) && has(o, "regex"));
    out_free(&o);
    CHECK(m11_run(&ctx, "search-strings wide --icase", &o) && has(o, "peregrine wide string"));
    out_free(&o);
    CHECK(m11_run(&ctx, "search-names main", &o) && has(o, "main"));
    out_free(&o);
    CHECK(!m11_run(&ctx, "search-bytes \"?? ??\"", &o));
    out_free(&o);
    CHECK(!m11_run(&ctx, "search-text x --scope nowhere", &o));
    out_free(&o);
    // Paging: two pages of "call *" don't overlap; JSON carries next_cursor.
    CHECK(m11_run(&ctx, "search-insn \"call *\" --limit 3 --json", &o, true));
    JsonDoc d = {};
    CHECK(json_parse(&d, o.buf.data, o.buf.count));
    u64 next = 0;
    CHECK(json_u64(&d, json_get(&d, 0, "next_cursor"), &next) && next);
    const u32 hits = json_get(&d, 0, "hits");
    CHECK(json_kind(&d, hits) == JSON_ARRAY && json_node(&d, hits)->count == 3);
    char first_page_last[32] = {};
    for (u32 n = json_node(&d, hits)->first; n != JSON_NONE; n = json_node(&d, n)->next)
        snprintf(first_page_last, sizeof(first_page_last), "%s", json_str(&d, json_get(&d, n, "address")));
    json_free(&d);
    out_free(&o);
    char line[128];
    snprintf(line, sizeof(line), "search-insn \"call *\" --limit 3 --cursor %llu", (unsigned long long)next);
    CHECK(m11_run(&ctx, line, &o) && o.buf.data && !strstr(o.buf.data, first_page_last + 2));
    out_free(&o);
    CHECK(m11_run(&ctx, "search-scalar -1 --limit 5", &o) && has(o, "scalar"));
    out_free(&o);
    CHECK(m11_run(&ctx, "search-scalar 0x10 --max 0x20 --what imm --scope code --limit 5", &o) && has(o, "5 hits"));
    out_free(&o);
    ctx_free(&ctx);
}

TEST(test_cmds_patch, "commands: patch + undo keep image and analysis in sync") {
    CmdCtx ctx;
    if (!m11_open(&ctx, "basic_x64_o2.exe")) return;
    // A short conditional branch.
    Rva jcc = RVA_NONE;
    u16 mn = 0;
    for (u32 i = 0; i < ctx.an->insn_count && jcc == RVA_NONE; ++i) {
        const Insn& in = ctx.an->insns[i];
        if (in.flow == FLOW_JCC && in.len == 2 && ctx.prog->img.mem[in.rva] >= 0x70 && ctx.prog->img.mem[in.rva] <= 0x7F) {
            jcc = in.rva;
            mn = in.mnemonic;
        }
    }
    CHECK(jcc != RVA_NONE);
    if (jcc == RVA_NONE) { ctx_free(&ctx); return; }
    const u8 orig = ctx.prog->img.mem[jcc];
    const u64 va = ctx.prog->img.base + jcc;
    char line[256];
    CmdOut o;
    snprintf(line, sizeof(line), "patch-invert 0x%llX", (unsigned long long)va);
    CHECK(m11_run(&ctx, line, &o) && has(o, "inverted 2 bytes"));
    out_free(&o);
    CHECK(ctx.prog->img.mem[jcc] == (orig ^ 1));
    u32 i = an_insn_at(ctx.an, jcc);
    CHECK(i != NONE && ctx.an->insns[i].mnemonic != mn);         // re-analysed on the patched bytes
    CHECK(m11_run(&ctx, "patches", &o) && has(o, "1 of 1 patches"));
    out_free(&o);
    CHECK(m11_run(&ctx, "undo", &o));
    out_free(&o);
    CHECK(ctx.prog->img.mem[jcc] == orig);
    i = an_insn_at(ctx.an, jcc);
    CHECK(i != NONE && ctx.an->insns[i].mnemonic == mn);
    CHECK(m11_run(&ctx, "redo", &o));
    out_free(&o);
    CHECK(ctx.prog->img.mem[jcc] == (orig ^ 1));
    snprintf(line, sizeof(line), "patch-revert 0x%llX", (unsigned long long)va);
    CHECK(m11_run(&ctx, line, &o) && has(o, "restored 1 bytes"));
    out_free(&o);
    CHECK(ctx.prog->img.mem[jcc] == orig && ctx.db->tables[UT_PATCH].count == 0);

    // Assembly with NOP padding, always / never, nop by instruction count.
    snprintf(line, sizeof(line), "patch-always 0x%llX", (unsigned long long)va);
    CHECK(m11_run(&ctx, line, &o) && ctx.prog->img.mem[jcc] == 0xEB);
    out_free(&o);
    snprintf(line, sizeof(line), "patch-never 0x%llX", (unsigned long long)va);
    CHECK(!m11_run(&ctx, line, &o));                                // it's a jmp now
    out_free(&o);
    snprintf(line, sizeof(line), "patch-revert 0x%llX", (unsigned long long)va);
    CHECK(m11_run(&ctx, line, &o));
    out_free(&o);
    snprintf(line, sizeof(line), "patch-never 0x%llX", (unsigned long long)va);
    CHECK(m11_run(&ctx, line, &o) && ctx.prog->img.mem[jcc] != orig);
    out_free(&o);
    const Rva e = ctx.prog->img.entry;
    snprintf(line, sizeof(line), "patch 0x%llX --asm \"xor eax, eax\"", (unsigned long long)(ctx.prog->img.base + e));
    CHECK(m11_run(&ctx, line, &o) && has(o, "assembled"));
    out_free(&o);
    CHECK(ctx.prog->img.mem[e] == 0x31 && ctx.prog->img.mem[e + 1] == 0xC0);
    snprintf(line, sizeof(line), "patch-nop 0x%llX --count 2", (unsigned long long)(ctx.prog->img.base + e));
    CHECK(m11_run(&ctx, line, &o) && has(o, "nop"));
    out_free(&o);
    CHECK(!m11_run(&ctx, "patch main \"4?\"", &o));
    out_free(&o);
    CHECK(m11_run(&ctx, "asm main \"call main; jmp main\"", &o) && has(o, "2 statements"));
    out_free(&o);

    // Export the patched file and reload it: the bytes are there.
    char out_path[MAX_PATH];
    temp_path("patched.exe", out_path, sizeof(out_path));
    snprintf(line, sizeof(line), "export-patched \"%s\"", out_path);
    CHECK(m11_run(&ctx, line, &o) && has(o, "wrote"));
    out_free(&o);
    CmdCtx re;
    ctx_init(&re, SRC_CLI);
    char err[256];
    CHECKF(ctx_open(&re, out_path, nullptr, false, err, sizeof(err)), "%s", err);
    if (re.prog) CHECK(re.prog->img.mem[e] == ctx.prog->img.mem[e] && re.prog->img.mem[jcc] == ctx.prog->img.mem[jcc]);
    ctx_free(&re);
    DeleteFileA(out_path);
    ctx_free(&ctx);
}

TEST(test_cmds_export, "commands: exports + symbol import") {
    CmdCtx ctx;
    if (!m11_open(&ctx, "dll_x64_o2.dll")) return;
    CmdOut o;
    CHECK(m11_run(&ctx, "rename fx_exported_add my_add", &o));
    out_free(&o);
    CHECK(m11_run(&ctx, "comment my_add \"adds things\" --kind func", &o));
    out_free(&o);
    CHECK(m11_run(&ctx, "export-listing --function my_add", &o) && has(o, "function my_add") && has(o, "; adds things"));
    out_free(&o);
    CHECK(m11_run(&ctx, "export-json --json", &o, true));
    JsonDoc d = {};
    CHECK(json_parse(&d, o.buf.data, o.buf.count));
    const char* text = json_str(&d, json_get(&d, 0, "text"));
    JsonDoc inner = {};
    CHECK(text[0] && json_parse(&inner, text, (u32)strlen(text)) && strstr(text, "\"my_add\""));
    json_free(&inner);
    json_free(&d);
    out_free(&o);
    char path[MAX_PATH], line[400];
    temp_path("x.BinExport", path, sizeof(path));
    snprintf(line, sizeof(line), "export-binexport \"%s\"", path);
    CHECK(m11_run(&ctx, line, &o) && has(o, "wrote BinExport2"));
    out_free(&o);
    DeleteFileA(path);
    CHECK(m11_run(&ctx, "set_proto my_add \"int my_add(int a, int b)\"", &o));
    out_free(&o);
    CHECK(m11_run(&ctx, "export-c-header", &o) && has(o, "#pragma once") && has(o, "my_add"));
    out_free(&o);
    CHECK(m11_run(&ctx, "export-pseudo-c my_add", &o) && has(o, "// my_add @ 0x") && has(o, "Pseudo-C of"));
    out_free(&o);

    // Symbol map: the fixture's own .map; every name in one undo step.
    char map[512];
    fixture_path("dll_x64_o2.map", map, sizeof(map));
    const u32 before = ctx.db->tables[UT_NAME].count;
    snprintf(line, sizeof(line), "import-symbols \"%s\"", map);
    CHECK(m11_run(&ctx, line, &o) && has(o, "msvc-map") && has(o, "names set"));
    out_free(&o);
    CHECK(ctx.db->tables[UT_NAME].count > before + 20);
    CHECK(m11_run(&ctx, "undo", &o));
    out_free(&o);
    CHECK(ctx.db->tables[UT_NAME].count == before);
    temp_path("names.txt", path, sizeof(path));
    FILE* f = fopen(path, "wb");
    if (f) {
        fprintf(f, "# test\n0x%llX listed_name\n0x1 outside\n", (unsigned long long)(ctx.prog->img.base + ctx.prog->img.entry));
        fclose(f);
    }
    snprintf(line, sizeof(line), "import-symbols \"%s\" --format list", path);
    CHECK(m11_run(&ctx, line, &o) && has(o, "1 names set, 1 outside"));
    out_free(&o);
    CHECK(db_user_name(ctx.db, ctx.prog->img.entry) && !strcmp(db_user_name(ctx.db, ctx.prog->img.entry), "listed_name"));
    DeleteFileA(path);
    ctx_free(&ctx);
}
