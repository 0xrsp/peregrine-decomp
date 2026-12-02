// Brotli decoder (core/brotli.*): streams from google/brotli (Node zlib, tools/gen_decomp_vectors.py) over qualities
// 0..11, windows 2^10..2^24, text / generic / font modes, UTF-8 prose (dictionary words + transforms, UTF8 context
// mode) and binary data (signed context mode), checked by SHA-256; the static dictionary itself; output caps,
// truncation and mutation fuzzing.
#include "test.h"
#include "core/brotli.h"
#include "core/bcrypt_util.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

u8* test_read_fixture(const char* name, u64* size);     // tests/test_decompress.cpp

namespace {

struct BrVec {
    const char* file;
    u32 size;
    const char* sha256;
};

// Printed by gen_brotli() in tools/gen_decomp_vectors.py.
const BrVec BR_VECS[] = {
    { "vec_mg_text_q11.br", 6000, "000cd3aed9377ae9bd4e81e744401b532ff0d54321a24a667c52a9b717474d6c" },
    { "vec_mg_prose_q11.br", 5538, "4d45c88b98d327e0c0c05cd0b094d6907fc92d74f97dfbb43228bbde197d9efb" },
    { "vec_mg_prose_q5.br", 1846, "f45c12a18f488c10c2868b44bbf26d6b4e5e4d9049328ec37c901eb390ed197a" },
    { "vec_mg_bin_q11.br", 50000, "ad2e6bb41f2af553d867ad931b73ac3f231e4231dafe3a6ae59225281aeb2151" },
    { "vec_mg_bin_q9.br", 30000, "cec8da3dd3f4ff4b3ca1efc4c9a0294507f72e0979f96ccc201366cbcf19e863" },
    { "vec_mg_fast_q0.br", 120000, "c6368b7f889e215e67fe99fb828c997867ccdbc3e398304c528b085f4353c2b9" },
    { "vec_mg_fast_q2.br", 120000, "c6368b7f889e215e67fe99fb828c997867ccdbc3e398304c528b085f4353c2b9" },
    { "vec_mg_noise_q11.br", 12000, "d822509a8d92594d6e699202d9674405d3704bbe1af481ae0591eb95f4eb1d59" },
    { "vec_mg_far_q5.br", 140000, "a9a1139d2498bd1f94d8e6f6c54dfbfe448722d493195573995008d048b72d2a" },
    { "vec_mg_small_w10.br", 5000, "c5153c53358c971369701c3e49a8c8cb2d4c69c17febccd00d82175fc75fdc88" },
    { "vec_mg_font_q11.br", 8000, "4e3364dd8f78d4d2f3bf65aa07b8ef29a7b81f173059a67fcd5fd48130f0c4a4" },
    { "vec_mg_empty.br", 0, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" },
    // tools/brotli_craft.py, outputs confirmed by google/brotli: every dictionary word; all 121 transforms on ASCII and
    // 2- / 3-byte UTF-8 words; MSB6 / LSB6 context maps, uncompressed + metadata meta-blocks, 2^10 window.
    { "vec_mg_craft_dict.br", 123884, "f8d57d7427a538918c6d89ea9c69cfdf5569314e6bb9bb9ee01edac6c9ccfde6" },
    { "vec_mg_craft_transforms.br", 10607, "1e56f67fb11fee41ef83eb61bb8341256216df01970a30577323f6950ac701ff" },
    { "vec_mg_craft_modes.br", 1338, "03f9a65c63acbc623ce6fc7a15b48c0f0ac2b9728f0cd4741cea545634df3b06" },
};

bool br_sha_is(const u8* p, u64 n, const char* want) {
    u8 dg[32];
    char hex[65];
    if (!bcr_hash(BCR_SHA256, p, n, dg)) return false;
    bcr_hex(dg, 32, hex);
    return !strcmp(hex, want);
}

u64 br_rand(u64* s) {
    *s ^= *s >> 12;
    *s ^= *s << 25;
    *s ^= *s >> 27;
    return *s * 0x2545F4914F6CDD1Dull;
}

bool br_fuzz_one(const u8* d, u64 n) {
    __try {
        DecBuf out = {};
        brotli_decode(d, n, 4 << 20, &out, nullptr);
        dec_free(&out);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

}  // namespace

TEST(test_brotli_vectors, "brotli vectors") {
    const u8* dict = brotli_dictionary();
    CHECK(dict != nullptr);
    if (dict) {
        CHECK(br_sha_is(dict, 122784, "20e42eb1b511c21806d4d227d07e5dd06877d8ce7b3a817f378f313653f35c70"));
        CHECK(!memcmp(dict, "timedownlifeleft", 16));
    }
    for (const BrVec& v : BR_VECS) {
        u64 n = 0;
        u8* src = test_read_fixture(v.file, &n);
        CHECKF(src != nullptr, "missing %s", v.file);
        if (!src) continue;
        DecBuf out = {};
        u64 used = 0;
        const u8 st = brotli_decode(src, n, DEC_DEFAULT_CAP, &out, &used);
        CHECKF(st == DEC_OK && out.size == v.size && br_sha_is(out.data, out.size, v.sha256) && used == n,
               "%s: %s, %llu bytes, used %llu of %llu", v.file, dec_status_name(st), (unsigned long long)out.size,
               (unsigned long long)used, (unsigned long long)n);
        if (v.size >= 2) {
            DecBuf part = {};
            const u32 half = v.size / 2;
            const u8 st2 = brotli_decode(src, n, half, &part, nullptr);
            CHECKF(st2 == DEC_LIMIT && part.size == half && out.size == v.size && !memcmp(part.data, out.data, half),
                   "%s: cap gave %s / %llu", v.file, dec_status_name(st2), (unsigned long long)part.size);
            dec_free(&part);
            const u8 st3 = brotli_decode(src, n / 2, DEC_DEFAULT_CAP, &part, nullptr);
            CHECKF(st3 != DEC_OK, "%s: truncated input decoded OK", v.file);
            dec_free(&part);
        }
        dec_free(&out);
        free(src);
    }
    DecBuf out = {};
    CHECK(brotli_decode(nullptr, 0, DEC_DEFAULT_CAP, &out, nullptr) != DEC_OK);
    dec_free(&out);
}

TEST(test_brotli_fuzz, "brotli fuzz") {
    u32 crashes = 0;
    u64 rng = 0xB0B0;
    for (const BrVec& v : BR_VECS) {
        u64 n = 0;
        u8* src = test_read_fixture(v.file, &n);
        if (!src || n < 4) { free(src); continue; }
        u8* buf = (u8*)malloc(n);
        for (u32 it = 0; it < 120; ++it) {
            memcpy(buf, src, n);
            u64 len = n;
            const u32 mode = (u32)(br_rand(&rng) % 3);
            if (mode == 0) {
                const u32 k = 1 + (u32)(br_rand(&rng) % 8);
                for (u32 i = 0; i < k; ++i) buf[br_rand(&rng) % n] = (u8)br_rand(&rng);
            } else if (mode == 1) {
                buf[br_rand(&rng) % (n < 64 ? n : 64)] ^= (u8)(1u << (br_rand(&rng) % 8));   // headers, codes
            } else {
                len = br_rand(&rng) % n;
            }
            if (!br_fuzz_one(buf, len)) {
                ++crashes;
                printf("  brotli fuzz crash: %s iteration %u\n", v.file, it);
            }
        }
        free(buf);
        free(src);
    }
    u8 noise[4096];
    for (u32 it = 0; it < 400; ++it) {
        for (u8& b : noise) b = (u8)br_rand(&rng);
        crashes += br_fuzz_one(noise, 1 + br_rand(&rng) % sizeof(noise)) ? 0 : 1;
    }
    CHECKF(crashes == 0, "%u brotli decoder crashes", crashes);
}
