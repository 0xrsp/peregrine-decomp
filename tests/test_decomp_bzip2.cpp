// bzip2 decoder (core/bzip2.*): committed vectors from tools/gen_decomp_vectors.py (Python bz2 multi-stream /
// multi-block, NSIS 2.46 / 3.11 solid + per-block streams), output caps, truncation, and mutation fuzzing.
#include "test.h"
#include "core/bzip2.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

u32 test_gen_text(u8* out, u32 n, u32 seed);            // tests/test_decompress.cpp
u8* test_read_fixture(const char* name, u64* size);

namespace {

// Mirrors mg_big_text() in tools/gen_decomp_vectors.py.
u8* big_text(u32* size) {
    const u32 n = 40000 + 100000 + 30000 + 256 * 200 + 2 * 5000;
    u8* d = (u8*)malloc(n);
    u32 p = test_gen_text(d, 40000, 0xB21);
    memset(d + p, 0, 100000);
    p += 100000;
    p += test_gen_text(d + p, 30000, 0xB22);
    for (u32 k = 0; k < 200; ++k)
        for (u32 b = 0; b < 256; ++b) d[p++] = (u8)b;
    for (u32 k = 0; k < 5000; ++k) { d[p++] = 'a'; d[p++] = 'b'; }
    *size = p;
    return d;
}

u64 bz_rand(u64* s) {
    *s ^= *s >> 12;
    *s ^= *s << 25;
    *s ^= *s >> 27;
    return *s * 0x2545F4914F6CDD1Dull;
}

typedef u8 (*BzFn)(const u8* src, u64 n, u64 cap, DecBuf* out);

u8 nsis_fn(const u8* s, u64 n, u64 cap, DecBuf* o) { return bzip2_decode_nsis(s, n, cap, o, nullptr); }

bool bz_fuzz_one(BzFn fn, const u8* d, u64 n) {
    __try {
        DecBuf out = {};
        fn(d, n, 4 << 20, &out);
        dec_free(&out);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

bool contains(const DecBuf* b, const u8* p, u32 n) {
    for (u64 i = 0; i + n <= b->size; ++i)
        if (b->data[i] == p[0] && !memcmp(b->data + i, p, n)) return true;
    return false;
}

}  // namespace

TEST(test_bzip2_vectors, "bzip2 vectors") {
    CHECK(bz_crc32(0, (const u8*)"123456789", 9) == 0xFC891918);    // CRC-32/BZIP2 check value

    static u8 want[7000];
    u64 n = 0;
    // Two streams (levels 9 and 1).
    if (u8* src = test_read_fixture("vec_mg_text.bz2", &n)) {
        const u32 total = test_gen_text(want, 6000, 0x1234567) + test_gen_text(want + 6000, 300, 99);
        DecBuf out = {};
        u8 st = bzip2_decode(src, n, DEC_DEFAULT_CAP, &out);
        CHECKF(st == DEC_OK && out.size == total && !memcmp(out.data, want, total), "bz2 text: %s, %llu bytes",
               dec_status_name(st), (unsigned long long)out.size);
        dec_free(&out);
        st = bzip2_decode(src, n, 3000, &out);
        CHECKF(st == DEC_LIMIT && out.size == 3000 && !memcmp(out.data, want, 3000), "bz2 cap: %s / %llu",
               dec_status_name(st), (unsigned long long)out.size);
        dec_free(&out);
        for (u64 cut = 1; cut < n; cut += n / 7) {
            st = bzip2_decode(src, cut, DEC_DEFAULT_CAP, &out);
            CHECKF(st != DEC_OK || out.size == 6000, "bz2 truncated at %llu decoded OK", (unsigned long long)cut);
            dec_free(&out);
        }
        // A flipped bit in the data fails the block CRC (or the decode).
        src[n / 3] ^= 0x10;
        st = bzip2_decode(src, n, DEC_DEFAULT_CAP, &out);
        CHECK(st != DEC_OK);
        dec_free(&out);
        free(src);
    } else {
        CHECKF(false, "missing vec_mg_text.bz2");
    }

    // Multi-block level 1 with long runs.
    if (u8* src = test_read_fixture("vec_mg_big.bz2", &n)) {
        u32 total = 0;
        u8* big = big_text(&total);
        DecBuf out = {};
        const u8 st = bzip2_decode(src, n, DEC_DEFAULT_CAP, &out);
        CHECKF(st == DEC_OK && out.size == total && !memcmp(out.data, big, total), "bz2 big: %s, %llu bytes",
               dec_status_name(st), (unsigned long long)out.size);
        dec_free(&out);
        free(big);
        free(src);
    } else {
        CHECKF(false, "missing vec_mg_big.bz2");
    }

    if (u8* src = test_read_fixture("vec_mg_empty.bz2", &n)) {
        DecBuf out = {};
        CHECK(bzip2_decode(src, n, DEC_DEFAULT_CAP, &out) == DEC_OK && out.size == 0);
        dec_free(&out);
        free(src);
    }
    DecBuf out = {};
    CHECK(bzip2_decode((const u8*)"BZh9", 4, DEC_DEFAULT_CAP, &out) == DEC_BAD);
    dec_free(&out);
    CHECK(bzip2_decode((const u8*)"hello", 5, DEC_DEFAULT_CAP, &out) == DEC_BAD);
    dec_free(&out);
}

// NSIS installers (makensis 2.46 / 3.11, SetCompressor [/SOLID] bzip2): the data after the firstheader. Solid: one
// stream holding header + files; blocks: [u32 size | 0x80000000][stream] per block. The 50 000-byte payload file
// must come out intact.
TEST(test_bzip2_nsis, "bzip2 NSIS streams") {
    static u8 payload[50000];
    test_gen_text(payload, sizeof(payload), 0x5151);
    static const char* const FILES[] = { "vec_mg_nsis2_solid.bin", "vec_mg_nsis3_solid.bin", "vec_mg_nsis2_blocks.bin",
                                         "vec_mg_nsis3_blocks.bin" };
    for (u32 fi = 0; fi < ARRAY_COUNT(FILES); ++fi) {
        u64 n = 0;
        u8* src = test_read_fixture(FILES[fi], &n);
        CHECKF(src != nullptr, "missing %s", FILES[fi]);
        if (!src) continue;
        bool found = false;
        if (fi < 2) {
            DecBuf out = {};
            u64 used = 0;
            const u8 st = bzip2_decode_nsis(src, n, DEC_DEFAULT_CAP, &out, &used);
            CHECKF(st == DEC_OK && used <= n, "%s: %s", FILES[fi], dec_status_name(st));
            found = contains(&out, payload, sizeof(payload));
            dec_free(&out);
        } else {
            u64 pos = 0;
            u32 blocks = 0;
            while (pos + 4 <= n && blocks < 4) {
                u32 len = 0;
                memcpy(&len, src + pos, 4);
                const bool comp = (len & 0x80000000u) != 0;
                len &= 0x7FFFFFFFu;
                if (len > n - pos - 4) break;
                if (comp) {
                    DecBuf out = {};
                    u64 used = 0;
                    const u8 st = bzip2_decode_nsis(src + pos + 4, len, DEC_DEFAULT_CAP, &out, &used);
                    CHECKF(st == DEC_OK && used <= len, "%s block %u: %s", FILES[fi], blocks, dec_status_name(st));
                    found |= out.size == sizeof(payload) && !memcmp(out.data, payload, sizeof(payload));
                    dec_free(&out);
                }
                pos += 4 + (u64)len;
                ++blocks;
            }
        }
        CHECKF(found, "%s: payload not found", FILES[fi]);
        free(src);
    }
}

TEST(test_bzip2_fuzz, "bzip2 fuzz") {
    static const char* const FILES[] = { "vec_mg_text.bz2", "vec_mg_big.bz2", "vec_mg_nsis3_solid.bin" };
    u32 crashes = 0;
    u64 rng = 0xB2B2B2;
    for (u32 fi = 0; fi < ARRAY_COUNT(FILES); ++fi) {
        const BzFn fn = fi == 2 ? nsis_fn : bzip2_decode;
        u64 n = 0;
        u8* src = test_read_fixture(FILES[fi], &n);
        if (!src) continue;
        u8* buf = (u8*)malloc(n);
        for (u32 it = 0; it < 200; ++it) {
            memcpy(buf, src, n);
            u64 len = n;
            const u32 mode = (u32)(bz_rand(&rng) % 3);
            if (mode == 0) {
                const u32 k = 1 + (u32)(bz_rand(&rng) % 8);
                for (u32 i = 0; i < k; ++i) buf[bz_rand(&rng) % n] = (u8)bz_rand(&rng);
            } else if (mode == 1) {
                buf[bz_rand(&rng) % (n < 64 ? n : 64)] ^= (u8)(1u << (bz_rand(&rng) % 8));     // block headers
            } else {
                len = bz_rand(&rng) % n;
            }
            if (!bz_fuzz_one(fn, buf, len)) {
                ++crashes;
                printf("  bzip2 fuzz crash: %s iteration %u\n", FILES[fi], it);
            }
        }
        free(buf);
        free(src);
    }
    u8 noise[2048];
    for (u32 it = 0; it < 200; ++it) {
        for (u8& b : noise) b = (u8)bz_rand(&rng);
        memcpy(noise, "BZh9", 4);
        crashes += bz_fuzz_one(bzip2_decode, noise, 1 + bz_rand(&rng) % sizeof(noise)) ? 0 : 1;
        crashes += bz_fuzz_one(nsis_fn, noise + 4, bz_rand(&rng) % (sizeof(noise) - 4)) ? 0 : 1;
    }
    CHECKF(crashes == 0, "%u bzip2 decoder crashes", crashes);
}
