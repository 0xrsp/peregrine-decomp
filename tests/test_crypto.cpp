// Crypto constant detection (analysis/crypto.*) on tests/fixtures/crypto.c (x64 / x86 /O2): every table of
// crypto_tables.h is labelled with the right algorithm / width / byte order, the functions using constants are found,
// the `crypto` command lists them, and the other fixtures have no hits (false-positive guard).
#include "test.h"
#include "analysis/crypto.h"
#include "api/api.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>

namespace {

struct CryptoExpect {
    const char* symbol;         // fixture global (map file)
    const char* label;
    u8 width;
    u8 big_endian;
};

const CryptoExpect CRYPTO_TABLES[] = {
    { "fx_aes_sbox", "aes_sbox", 1, 0 },         { "fx_aes_te0", "aes_te0", 4, 0 },
    { "fx_aes_td0_be", "aes_td0", 4, 1 },        { "fx_crc32_table", "crc32_table", 4, 0 },
    { "fx_crc64_table", "crc64_table", 8, 0 },   { "fx_sha256_k", "sha256_k", 4, 0 },
    { "fx_sha512_k", "sha512_k", 8, 0 },         { "fx_md5_t", "md5_t", 4, 0 },
    { "fx_blowfish_p", "blowfish_p", 4, 0 },     { "fx_des_sbox", "des_sbox", 4, 0 },
    { "fx_zlib_lbase", "zlib_length_base", 2, 0 }, { "fx_keccak_rc", "keccak_rc", 8, 0 },
    { "fx_base64", "base64_alphabet", 1, 0 },
};

struct CodeExpect {
    const char* func;
    const char* algorithm;
};

const CodeExpect CODE_EXPECT[] = { { "crc32_bitwise", "CRC-32" }, { "tea_decrypt", "TEA" }, { "md5_init", "MD5" } };

const CryptoHit* hit_at(const Analysis* a, Rva rva, u8 kind) {
    for (u32 i = 0; i < a->crypto_count; ++i)
        if (a->crypto[i].rva == rva && a->crypto[i].kind == kind) return &a->crypto[i];
    return nullptr;
}

void check_crypto_fixture(const char* exe, const char* map) {
    char path[512];
    Program p;
    char err[256];
    wchar_t wpath[512];
    MultiByteToWideChar(CP_UTF8, 0, fixture_path(exe, path, sizeof(path)), -1, wpath, 512);
    if (!program_open(&p, wpath, err, sizeof(err))) { CHECKF(false, "%s: %s", exe, err); return; }
    MapFile m;
    CHECK(map_load(&m, fixture_path(map, path, sizeof(path))));
    Analysis a;
    CHECK(analysis_run(&p, &a, nullptr));
    for (const CryptoExpect& e : CRYPTO_TABLES) {
        const Rva rva = map_find(&m, e.symbol);
        const CryptoHit* h = rva != RVA_NONE ? hit_at(&a, rva, CRYPTO_DATA) : nullptr;
        CHECKF(h && !strcmp(h->name, e.label) && h->width == e.width && h->big_endian == e.big_endian, "%s %s: %s", exe,
               e.symbol, h ? h->name : "not found");
        if (h) CHECK(an_crypto_label(&a, rva) && an_resolve(&a, e.label) == rva);
    }
    for (const CodeExpect& e : CODE_EXPECT) {
        const Rva rva = map_find(&m, e.func);
        const u32 f = rva != RVA_NONE ? an_func_at(&a, rva) : NONE;
        bool found = false;
        for (u32 i = 0; i < a.crypto_count; ++i)
            found |= a.crypto[i].kind == CRYPTO_CODE && a.crypto[i].func == f && !strcmp(a.crypto[i].algorithm, e.algorithm);
        CHECKF(f != NONE && found, "%s: %s not flagged as %s", exe, e.func, e.algorithm);
    }
    u32 data = 0, code = 0;
    for (u32 i = 0; i < a.crypto_count; ++i) (a.crypto[i].kind == CRYPTO_DATA ? data : code)++;
    CHECKF(data == ARRAY_COUNT(CRYPTO_TABLES) && code == 4, "%s: %u tables, %u code hits", exe, data, code);   // md5_init: MD5 + SHA-1 IV
    analysis_free(&a);
    map_free(&m);
    program_close(&p);
}

}  // namespace

TEST(test_crypto_fixture, "crypto constants") {
    check_crypto_fixture("crypto_x64_o2.exe", "crypto_x64_o2.map");
    check_crypto_fixture("crypto_x86_o2.exe", "crypto_x86_o2.map");
    CHECK(crypto_signature_count() >= 40);

    // No hits in fixtures without crypto (CRT included).
    static const char* const CLEAN[] = { "basic_x64_o2.exe", "basic_x86_o2.exe", "cpp_x64_o2.exe", "dll_x86_o2.dll" };
    for (const char* f : CLEAN) {
        char path[512], err[256];
        wchar_t wpath[512];
        MultiByteToWideChar(CP_UTF8, 0, fixture_path(f, path, sizeof(path)), -1, wpath, 512);
        Program p;
        if (!program_open(&p, wpath, err, sizeof(err))) continue;
        Analysis a;
        if (analysis_run(&p, &a, nullptr)) {
            CHECKF(a.crypto_count == 0, "%s: %u false crypto hits", f, a.crypto_count);
            analysis_free(&a);
        }
        program_close(&p);
    }

    // The command table row.
    CmdCtx ctx;
    ctx_init(&ctx, SRC_CLI);
    ctx.deterministic = true;
    char path[512], err[512];
    if (ctx_open(&ctx, fixture_path("crypto_x64_o2.exe", path, sizeof(path)), nullptr, false, err, sizeof(err))) {
        ctx.db_path[0] = 0;
        CmdOut o;
        out_init(&o, false, 0);
        CHECK(cmd_run_line(&ctx, "crypto aes", &o));
        CHECK(o.buf.data && strstr(o.buf.data, "aes_sbox") && strstr(o.buf.data, "aes_td0") && !strstr(o.buf.data, "crc32"));
        out_free(&o);
        out_init(&o, true, 0);
        CHECK(cmd_run_line(&ctx, "crypto TEA --json", &o));
        CHECK(o.buf.data && strstr(o.buf.data, "\"tea_decrypt\"") && strstr(o.buf.data, "\"kind\""));
        out_free(&o);
    } else {
        CHECKF(false, "ctx_open: %s", err);
    }
    ctx_free(&ctx);
}
