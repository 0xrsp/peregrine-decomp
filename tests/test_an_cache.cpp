// Cached auto-analysis in the .pgdb (db/an_cache.h): exact round trips on fixtures of every format, key
// sensitivity, corrupted / crafted blobs, and reopening through the CLI context.
#include "test.h"
#include "api/api.h"
#include "db/an_cache.h"
#include "db/db_types.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>

namespace {

bool open_program(Program* p, const char* file) {
    char path[512], err[256];
    wchar_t w[512];
    wide_from_utf8(w, 512, fixture_path(file, path, sizeof(path)));
    const bool ok = program_open(p, w, err, sizeof(err));
    CHECKF(ok, "%s: %s", file, err);
    return ok;
}

u64 write_time(const char* path) {
    WIN32_FILE_ATTRIBUTE_DATA d;
    if (!GetFileAttributesExA(path, GetFileExInfoStandard, &d)) return 0;
    return ((u64)d.ftLastWriteTime.dwHighDateTime << 32) | d.ftLastWriteTime.dwLowDateTime;
}

u64 file_size(const char* path) {
    WIN32_FILE_ATTRIBUTE_DATA d;
    if (!GetFileAttributesExA(path, GetFileExInfoStandard, &d)) return 0;
    return ((u64)d.nFileSizeHigh << 32) | d.nFileSizeLow;
}

u64 xorshift(u64* x) {
    *x ^= *x << 13;
    *x ^= *x >> 7;
    *x ^= *x << 17;
    return *x;
}

}  // namespace

// write(read(write(a))) == write(a): every table, string and count survives byte for byte.
TEST(test_an_cache_roundtrip, "analysis cache: round trip") {
    const char* files[] = { "basic_x64_o2.exe", "cpp_x64_o2.exe", "tls_seh_x86_o2.exe", "dll_x86_o2.dll", "elf_basic_x64.elf",
                            "macho_basic_x64_bare.macho", "go_linux_amd64.elf" };
    for (u32 f = 0; f < ARRAY_COUNT(files); ++f) {
        Program p;
        if (!open_program(&p, files[f])) continue;
        Analysis a = {};
        CHECK(analysis_run_cached(&p, &a, nullptr, nullptr, nullptr) && !a.from_cache);
        Vec<u8> blob = {}, again = {};
        CHECK(an_cache_write(&a, &blob));
        Analysis b = {};
        char err[200] = {};
        const bool read = an_cache_read(&p, blob.data, blob.count, a.input_key, &b, err, sizeof(err));
        CHECKF(read, "%s: %s", files[f], err);
        if (read) {
            CHECK(b.from_cache && b.func_count == a.func_count && b.insn_count == a.insn_count && b.xref_count == a.xref_count);
            CHECK(!memcmp(b.bytes, a.bytes, p.img.mem_size));
            CHECK(an_cache_write(&b, &again));
            CHECKF(again.count == blob.count && !memcmp(again.data, blob.data, blob.count), "%s: blob differs after a round trip", files[f]);
            for (u32 i = 0; i < a.func_count; ++i)
                if (a.funcs[i].name) CHECK(b.funcs[i].name && !strcmp(a.funcs[i].name, b.funcs[i].name));
            char x[256], y[256];
            for (u32 i = 0; i < a.func_count && i < 50; ++i)       // the queries behave the same
                CHECK(!strcmp(an_func_name(&a, i, x, sizeof(x)), an_func_name(&b, i, y, sizeof(y))));
        }
        if (g_verbose) printf("  %s: %u bytes cached (%u functions)\n", files[f], blob.count, a.func_count);
        analysis_free(&b);
        vec_free(&again);

        // Verify LZ4 compression on larger fixtures (and multi-chunk parallel LZ4 on go_linux_amd64.elf).
        if (!strcmp(files[f], "cpp_x64_o2.exe") || !strcmp(files[f], "go_linux_amd64.elf")) {
            CHECK(blob.count >= 156);
            u32 flags = 0, chunk_size = 0, chunk_count = 0;
            u64 raw_size = 0;
            memcpy(&flags, blob.data + 60, 4);
            memcpy(&chunk_size, blob.data + 128, 4);
            memcpy(&chunk_count, blob.data + 132, 4);
            memcpy(&raw_size, blob.data + 136, 8);
            CHECKF((flags & 1u) != 0, "%s: expected CACHE_FLAG_LZ4 to be set", files[f]);
            CHECKF(blob.count < 128 + raw_size, "%s: expected compressed size %u < raw %llu", files[f], blob.count,
                   (unsigned long long)(128 + raw_size));
            if (!strcmp(files[f], "go_linux_amd64.elf")) {
                CHECKF(chunk_count > 1, "%s: expected multi-chunk LZ4 (got %u chunks, chunk_size=%u, raw=%llu)",
                       files[f], chunk_count, chunk_size, (unsigned long long)raw_size);
            }

            // Crafted LZ4 metadata mutations with recomputed hash must all be rejected cleanly.
            auto reject_edit = [&](auto&& edit_fn) {
                Vec<u8> m = {};
                vec_reserve(&m, blob.count);
                memcpy(m.data, blob.data, blob.count);
                m.count = blob.count;
                edit_fn(m.data);
                an_cache_rehash(m.data, m.count);
                Analysis c = {};
                CHECK(!an_cache_read(&p, m.data, m.count, a.input_key, &c, err, sizeof(err)));
                analysis_free(&c);
                vec_free(&m);
            };
            reject_edit([](u8* d) { u32 fl = 3u; memcpy(d + 60, &fl, 4); });                     // unknown flag
            reject_edit([](u8* d) { u32 cs = 1024u; memcpy(d + 128, &cs, 4); });                 // chunk_size < 4096
            reject_edit([](u8* d) { u32 cs = (u32)(32 * MiB); memcpy(d + 128, &cs, 4); });       // chunk_size > 16 MiB
            reject_edit([](u8* d) {                                                              // raw_size bomb
                const u64 bomb = 3 * GiB;
                const u32 cc = (u32)(bomb / (1 * MiB));
                memcpy(d + 132, &cc, 4);
                memcpy(d + 136, &bomb, 8);
            });
            reject_edit([&](u8* d) { u32 cc = chunk_count + 1; memcpy(d + 132, &cc, 4); });      // chunk_count mismatch
            reject_edit([](u8* d) { u64 res = 1; memcpy(d + 144, &res, 8); });                   // non-zero reserved
            reject_edit([](u8* d) { u32 z = 0; memcpy(d + 152, &z, 4); });                       // comp_sizes[0] == 0
        }

        // Other inputs: a user function, or another key altogether, are not adopted.
        u8 key2[32];
        UserFuncHint h = { a.funcs[a.func_count / 2].start + 1, RVA_NONE };
        AnalysisOptions o = {};
        o.funcs = &h;
        o.func_count = 1;
        an_cache_key(&p, &o, key2);
        CHECK(memcmp(key2, a.input_key, 32) != 0);
        CHECK(!an_cache_read(&p, blob.data, blob.count, key2, &b, err, sizeof(err)) && strstr(err, "other inputs"));
        u8 key3[32];
        an_cache_key(&p, nullptr, key3);
        CHECK(!memcmp(key3, a.input_key, 32));          // deterministic

        // Corruption: random edits are caught by the hash; with the hash recomputed, by the validation. Never a crash.
        if (f < 3) {
            u64 seed = 0x1234567 + f;
            u32 adopted = 0;
            for (u32 iter = 0; iter < 200; ++iter) {
                Vec<u8> m = {};
                vec_reserve(&m, blob.count);
                memcpy(m.data, blob.data, blob.count);
                m.count = blob.count;
                const u32 edits = 1 + iter % 4;
                for (u32 e = 0; e < edits; ++e) {
                    const u32 at = (u32)(xorshift(&seed) % m.count);
                    m.data[at] = iter % 3 == 0 ? 0xFF : (u8)xorshift(&seed);
                }
                u64 len = m.count;
                if (iter % 17 == 0) len = xorshift(&seed) % m.count;
                if (iter & 1) an_cache_rehash(m.data, len);
                Analysis c = {};
                if (an_cache_read(&p, m.data, len, a.input_key, &c, err, sizeof(err))) {
                    ++adopted;          // edits inside non-index data: still a consistent analysis
                    char nb[256];
                    for (u32 i = 0; i < c.func_count; ++i) an_func_name(&c, i, nb, sizeof(nb));
                    for (u32 i = 0; i < c.block_count; ++i) (void)c.insns[c.blocks[i].first_insn];
                }
                analysis_free(&c);
                vec_free(&m);
            }
            CHECK(adopted < 200);
        }
        vec_free(&blob);
        analysis_free(&a);
        program_close(&p);
    }
}

// Through the CLI context: save caches the analysis, reopening adopts it; edits that change analysis inputs run it.
TEST(test_an_cache_reopen, "analysis cache: reopen") {
    char dir[MAX_PATH], src[512], bin[MAX_PATH], err[512];
    wchar_t w[MAX_PATH];
    GetTempPathW(MAX_PATH, w);
    utf8_from_wide(dir, sizeof(dir), w);
    snprintf(bin, sizeof(bin), "%speregrine-ancache-%lu.exe", dir, GetCurrentProcessId());
    CHECK(CopyFileA(fixture_path("cpp_x64_o2.exe", src, sizeof(src)), bin, FALSE));
    char pdb_src[512], pdb_dst[MAX_PATH];
    fixture_path("cpp_x64_o2.pdb", pdb_src, sizeof(pdb_src));
    snprintf(pdb_dst, sizeof(pdb_dst), "%scpp_x64_o2.pdb", dir);       // the RSDS record names the PDB file
    CopyFileA(pdb_src, pdb_dst, FALSE);

    CmdCtx ctx;
    ctx_init(&ctx, SRC_CLI);
    CHECK(ctx_open(&ctx, bin, nullptr, true, err, sizeof(err)) && !ctx.an->from_cache);
    const u32 funcs = ctx.an->func_count, rtti = ctx.an->rtti.class_count;
    const u32 ntypes = db_types(ctx.db)->types.count;     // builds the debug-info type table (cached in the .pgdb)
    CmdOut o;
    out_init(&o, false, 0);
    CHECK(cmd_run_line(&ctx, "rename entry my_entry", &o));
    out_free(&o);
    out_init(&o, false, 0);
    CHECK(cmd_run_line(&ctx, "save", &o));
    out_free(&o);
    ctx_free(&ctx);
    // The analysis lives in <file>.pgcache; the user's .pgdb stays small.
    char dbp[MAX_PATH], cache[MAX_PATH];
    snprintf(dbp, sizeof(dbp), "%s.pgdb", bin);
    an_cache_path(dbp, cache, sizeof(cache));
    CHECK(strstr(cache, ".exe.pgcache") != nullptr);
    CHECK(file_size(cache) > 32000 && file_size(dbp) > 0);
    const u64 t_cache = write_time(cache);

    ctx_init(&ctx, SRC_CLI);
    CHECK(ctx_open(&ctx, bin, nullptr, true, err, sizeof(err)));
    CHECK(ctx.an && ctx.an->from_cache && ctx.an->func_count == funcs && ctx.an->rtti.class_count == rtti);
    CHECK(db_resolve(ctx.db, ctx.an, "my_entry") == ctx.prog->img.entry);
    CHECK(db_types_from_cache(ctx.db) && db_types(ctx.db)->types.count == ntypes);     // stamp matched
    // A define changes the inputs: analysed again; undoing it gets back to the saved inputs.
    out_init(&o, false, 0);
    cmd_run_line(&ctx, "undo", &o);         // undo the rename: names don't change the key
    out_free(&o);
    CHECK(ctx.an->from_cache);
    out_init(&o, false, 0);
    CHECK(cmd_run_line(&ctx, "save", &o));  // a save with an unchanged analysis doesn't rewrite the cache
    out_free(&o);
    CHECK(write_time(cache) == t_cache);
    out_init(&o, false, 0);
    CHECK(cmd_run_line(&ctx, "define 0x140001000 data --size 4", &o));
    out_free(&o);
    CHECK(!ctx.an->from_cache);
    out_init(&o, false, 0);
    CHECK(cmd_run_line(&ctx, "undo", &o));      // back to the saved inputs: the cache matches again
    out_free(&o);
    CHECK(ctx.an->from_cache && ctx.an->func_count == funcs);
    ctx_free(&ctx);

    // Disabled by the environment.
    SetEnvironmentVariableA("PEREGRINE_NO_ANALYSIS_CACHE", "1");
    ctx_init(&ctx, SRC_CLI);
    CHECK(ctx_open(&ctx, bin, nullptr, true, err, sizeof(err)) && !ctx.an->from_cache);
    ctx_free(&ctx);
    SetEnvironmentVariableA("PEREGRINE_NO_ANALYSIS_CACHE", nullptr);

    // Without the PDB the program's symbols and debug types differ: neither cache is used.
    DeleteFileA(pdb_dst);
    ctx_init(&ctx, SRC_CLI);
    CHECK(ctx_open(&ctx, bin, nullptr, true, err, sizeof(err)) && !ctx.an->from_cache);
    CHECK(!db_types_from_cache(ctx.db));
    CHECK(db_resolve(ctx.db, ctx.an, "my_entry") == RVA_NONE);     // (the rename was undone and saved)
    ctx_free(&ctx);
    DeleteFileA(dbp);
    DeleteFileA(cache);
    DeleteFileA(bin);
}
