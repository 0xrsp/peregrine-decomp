// LZ4 raw block compressor & bounds-checked decompressor (core/lz4.h).
#include "test.h"
#include "core/lz4.h"
#include "core/timer.h"
#include <stdio.h>
#include <stdlib.h>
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

bool roundtrip(const u8* src, u32 n, u32* comp_out = nullptr) {
    const u32 bound = lz4_compress_bound(n);
    u8* comp = (u8*)malloc(bound ? bound : 1);
    u8* dec = (u8*)malloc(n ? n : 1);
    if (!comp || !dec) { free(comp); free(dec); return false; }
    const u32 cn = lz4_compress(src, n, comp, bound);
    if (comp_out) *comp_out = cn;
    bool ok = (n == 0 ? cn == 0 : cn > 0 && cn <= bound);
    if (ok) ok = lz4_decompress(comp, cn, dec, n);
    if (ok && n) ok = memcmp(src, dec, n) == 0;
    free(comp);
    free(dec);
    return ok;
}

}  // namespace

TEST(test_lz4_roundtrip, "lz4: round-trip, overlap, and ratio") {
    // Small and boundary sizes.
    const u32 sizes[] = { 0, 1, 2, 3, 4, 5, 11, 12, 13, 14, 15, 16, 31, 64, 255, 256, 4096 };
    for (u32 n : sizes) {
        u8 buf[4096];
        for (u32 i = 0; i < n; ++i) buf[i] = (u8)((i * 7 + (i >> 3)) & 0xFF);
        CHECKF(roundtrip(buf, n), "roundtrip failed for size %u", n);
    }

    // RLE / overlapping match paths: offset == 1, 2, 3, 5, 7, 8, 13.
    const u32 periods[] = { 1, 2, 3, 5, 7, 8, 13 };
    u8 rep[8192];
    for (u32 per : periods) {
        for (u32 i = 0; i < sizeof(rep); ++i) rep[i] = (u8)('A' + (i % per));
        u32 cn = 0;
        CHECKF(roundtrip(rep, (u32)sizeof(rep), &cn) && cn < 200, "period %u compressed to %u", per, cn);
    }

    // Realistic pseudo-C text (> 64 KiB to exercise window limit).
    const char* snippet =
        "int64_t sub_140001000(int64_t a1, uint32_t a2, void *a3) {\n"
        "    int64_t v1 = *(int64_t *)(a1 + 0x18);\n"
        "    if (v1 != 0 && (a2 & 0xFF) == 1) {\n"
        "        return sub_140002400(v1, a3, 0x40);\n"
        "    }\n"
        "    return 0;\n"
        "}\n";
    const u32 slen = (u32)strlen(snippet);
    const u32 big_n = 128 * KiB;
    u8* big = (u8*)malloc(big_n);
    CHECK(big != nullptr);
    for (u32 off = 0; off < big_n; ) {
        const u32 k = off + slen <= big_n ? slen : big_n - off;
        memcpy(big + off, snippet, k);
        // Slightly vary hex digits so it isn't trivially 100% identical.
        if (k >= 20) big[off + 15] = (u8)('0' + ((off / slen) % 10));
        off += k;
    }
    u32 cn = 0;
    CHECK(roundtrip(big, big_n, &cn));
    CHECKF(cn < big_n / 4, "expected >4x compression on pseudo-C, got %u / %u", cn, big_n);
    free(big);

    // High-entropy (incompressible) data: returns 0 when dst_cap < src_len, succeeds with bound.
    u32 rng = 0x12345678u;
    u8 rnd[4096];
    for (u32 i = 0; i < sizeof(rnd); ++i) rnd[i] = (u8)(xorshift32(&rng) >> 24);
    u8 out[4096];
    CHECK(lz4_compress(rnd, sizeof(rnd), out, sizeof(rnd) - 1) == 0);
    CHECK(roundtrip(rnd, sizeof(rnd)));
}

TEST(test_lz4_bounds, "lz4: corrupt and truncated input safety") {
    const char* msg = "int64_t v1 = sub_140001000(a1, a2); int64_t v2 = sub_140001000(a1, a2); return v1 + v2;";
    const u32 n = (u32)strlen(msg);
    u8 comp[256], dec[256];
    const u32 cn = lz4_compress((const u8*)msg, n, comp, sizeof(comp));
    CHECK(cn > 0 && cn < n);

    // Truncated at every prefix length must fail cleanly.
    for (u32 k = 0; k < cn; ++k) CHECK(!lz4_decompress(comp, k, dec, n));
    // Wrong output size must fail.
    CHECK(!lz4_decompress(comp, cn, dec, n - 1));
    CHECK(!lz4_decompress(comp, cn, dec, n + 1));
    CHECK(!lz4_decompress(comp, cn, dec, 0));
    CHECK(lz4_decompress(nullptr, 0, dec, 0));
    CHECK(!lz4_decompress(comp, 1, dec, 0));

    // Zero match offset and out-of-range match offset.
    const u8 bad_zero_off[] = { 0x10, 'A', 0x00, 0x00, 0x00 };
    CHECK(!lz4_decompress(bad_zero_off, sizeof(bad_zero_off), dec, 16));
    const u8 bad_big_off[] = { 0x10, 'A', 0x05, 0x00, 0x00 };
    CHECK(!lz4_decompress(bad_big_off, sizeof(bad_big_off), dec, 16));

    // Overflowing extension-length chain (all 0xFF).
    u8 ffs[64];
    memset(ffs, 0xFF, sizeof(ffs));
    CHECK(!lz4_decompress(ffs, sizeof(ffs), dec, 64));

    // Fuzz 500 pseudo-random blocks: must never crash or overread.
    u32 rng = 0xDEADBEEFu;
    u8 junk[128];
    for (u32 t = 0; t < 500; ++t) {
        const u32 jn = 1 + (xorshift32(&rng) % sizeof(junk));
        for (u32 i = 0; i < jn; ++i) junk[i] = (u8)(xorshift32(&rng) >> 24);
        const u32 dn = 1 + (xorshift32(&rng) % sizeof(dec));
        (void)lz4_decompress(junk, jn, dec, dn);
    }
}
