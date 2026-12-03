// Tests for core/deflate.cpp + inflate_raw_fixed: edge cases, Huffman overflow/degenerate trees, multi-block,
// fuzz round-trips, and pseudo-C compression ratio.
#include "test.h"
#include "core/deflate.h"
#include "core/decompress.h"
#include <stdio.h>
#include <string.h>

namespace {
u32 xorshift32(u32* s) {
    u32 x = *s;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *s = x;
    return x;
}

void check_roundtrip(const u8* src, u32 n, u32 level, DeflateState* st, Vec<u8>* comp, Vec<u8>* dec) {
    CHECK(deflate_raw(src, n, comp, level, st));
    CHECK(comp->count > 0);
    // Verify via inflate_raw_fixed (zero heap alloc)
    vec_reserve(dec, n + 16);
    u64 out_n = 0;
    const u8 r = inflate_raw_fixed(comp->data, comp->count, dec->data, n, &out_n);
    CHECK(r == DEC_OK);
    CHECK(out_n == n);
    if (n > 0) CHECK(memcmp(dec->data, src, n) == 0);
    // Also verify via inflate_raw (heap DecBuf + consumed)
    DecBuf db = {};
    u64 used = 0;
    const u8 r2 = inflate_raw(comp->data, comp->count, (u64)n + 64, &db, &used);
    CHECK(r2 == DEC_OK);
    CHECK(db.size == n);
    CHECK(used == comp->count);
    if (n > 0) CHECK(memcmp(db.data, src, n) == 0);
    dec_free(&db);
}
}  // namespace

TEST(deflate_roundtrip_and_fuzz, "deflate: round-trip, edge cases, multi-block, and fuzz") {
    DeflateState* st = deflate_state_new();
    CHECK(st != nullptr);
    Vec<u8> comp = {}, dec = {}, src = {};

    // Empty and tiny sizes (0..32)
    for (u32 n = 0; n <= 32; ++n) {
        src.count = 0;
        for (u32 i = 0; i < n; ++i) vec_push(&src, (u8)('A' + (i % 7)));
        check_roundtrip(src.data, n, 4, st, &comp, &dec);
    }

    // Single-symbol (all zeros, all 0xFF) - exercises degenerate 1-symbol and 1-code-length trees
    const u32 single_sizes[] = { 1u, 3u, 100u, 70000u };
    for (u32 n : single_sizes) {
        src.count = 0;
        vec_reserve(&src, n);
        memset(src.data, 0x5A, n);
        src.count = n;
        check_roundtrip(src.data, n, 4, st, &comp, &dec);
        CHECK(comp.count < n / 20 + 64);
    }

    // Skewed Fibonacci-like frequencies to force Huffman tree depth > 15 (exercises Kraft length-limiting!)
    {
        src.count = 0;
        u32 fib_a = 1, fib_b = 1;
        for (u32 sym = 0; sym < 24; ++sym) {
            for (u32 k = 0; k < fib_a && src.count < 100000; ++k) vec_push(&src, (u8)sym);
            const u32 c = fib_a + fib_b;
            fib_a = fib_b;
            fib_b = c;
        }
        check_roundtrip(src.data, src.count, 1, st, &comp, &dec);
        check_roundtrip(src.data, src.count, 4, st, &comp, &dec);
    }

    // High-entropy incompressible data (exercises stored block fallback, including > 65535 bytes!)
    {
        u32 rng = 0x12345678u;
        const u32 n = 140000;
        vec_reserve(&src, n);
        for (u32 i = 0; i < n; ++i) src.data[i] = (u8)(xorshift32(&rng) >> 16);
        src.count = n;
        check_roundtrip(src.data, n, 4, st, &comp, &dec);
        CHECK(comp.count <= n + 64);
    }

    // Synthetic pseudo-C text across multiple blocks & levels (1, 3, 4, 6)
    {
        const char* tmpl =
            "__int64 __fastcall sub_1800%04X(__int64 a1, unsigned int a2, void *a3)\n"
            "{\n"
            "    __int64 v1 = *(__int64 *)(a1 + 0x%02X);\n"
            "    if (v1 != 0 && a2 < 0x100) {\n"
            "        *(unsigned int *)(v1 + 16) = a2 + 1;\n"
            "        return sub_1800%04X(v1, a3);\n"
            "    }\n"
            "    return 0;\n"
            "}\n";
        src.count = 0;
        char buf[512];
        for (u32 i = 0; i < 600; ++i) {
            const int len = snprintf(buf, sizeof(buf), tmpl, i * 16, (i * 8) & 0xF8, (i + 7) * 16);
            vec_reserve(&src, src.count + (u32)len);
            memcpy(src.data + src.count, buf, (size_t)len);
            src.count += (u32)len;
        }
        const u32 lvls[] = { 1u, 3u, 4u, 6u };
        for (u32 lvl : lvls) {
            check_roundtrip(src.data, src.count, lvl, st, &comp, &dec);
            CHECK(comp.count < src.count / 5);      // >5x ratio on repetitive pseudo-C
        }
    }

    // Fuzz: 120 random structured / semi-random buffers of varying sizes & alphabets
    u32 rng = 0xC0FFEE11u;
    for (u32 t = 0; t < 120; ++t) {
        const u32 n = xorshift32(&rng) % 40000;
        const u32 alpha = 1 + (xorshift32(&rng) % 256);
        src.count = 0;
        vec_reserve(&src, n + 1);
        for (u32 i = 0; i < n; ) {
            if ((xorshift32(&rng) & 7u) == 0 && i > 16) {
                const u32 dist = 1 + (xorshift32(&rng) % (i < 32768 ? i : 32768));
                u32 len = 3 + (xorshift32(&rng) % 40);
                if (i + len > n) len = n - i;
                for (u32 k = 0; k < len; ++k) src.data[i + k] = src.data[i + k - dist];
                i += len;
            } else {
                src.data[i++] = (u8)(xorshift32(&rng) % alpha);
            }
        }
        src.count = n;
        check_roundtrip(src.data, n, 1 + (t % 6), st, &comp, &dec);
    }

    vec_free(&src);
    vec_free(&comp);
    vec_free(&dec);
    deflate_state_free(st);
}
