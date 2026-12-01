// Decompressors (core/decompress.h) against the committed vectors in tests/data (tools/gen_test_vectors.py), output
// caps, and mutation fuzzing of every decoder.
#include "test.h"
#include "core/decompress.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// Mirrors gen_text() in tools/gen_test_vectors.py.
u32 test_gen_text(u8* out, u32 n, u32 seed) {
    static const char* const WORDS[16] = { "peregrine", "falcon", "firmware", "volume", "section", "deflate", "inflate",
                                           "huffman", "window", "match", "literal", "x86", "segment", "vector", "reset",
                                           "0123456789" };
    u32 s = seed, len = 0;
    while (len < n) {
        s ^= s << 13;
        s ^= s >> 17;
        s ^= s << 5;
        if (s % 7 == 0) {
            out[len++] = (u8)(s >> 8);
        } else {
            const char* w = WORDS[(s >> 4) % 16];
            for (u32 k = 0; w[k] && len < n; ++k) out[len++] = (u8)w[k];
            if (len < n) out[len++] = ' ';
        }
    }
    return n;
}

u8* test_read_fixture(const char* name, u64* size) {
    char path[1024];
    fixture_path(name, path, sizeof(path));
    FILE* f = fopen(path, "rb");
    if (!f) return nullptr;
    _fseeki64(f, 0, SEEK_END);
    *size = (u64)_ftelli64(f);
    _fseeki64(f, 0, SEEK_SET);
    u8* d = (u8*)malloc(*size ? *size : 1);
    if (d && fread(d, 1, *size, f) != *size) { free(d); d = nullptr; }
    fclose(f);
    return d;
}

typedef u8 (*DecodeFn)(const u8* src, u64 n, u64 cap, DecBuf* out);

static u8 dec_inflate(const u8* s, u64 n, u64 cap, DecBuf* o) { return inflate_raw(s, n, cap, o, nullptr); }
static u8 dec_efi(const u8* s, u64 n, u64 cap, DecBuf* o) { return efi_decompress(s, n, false, cap, o); }
static u8 dec_tiano(const u8* s, u64 n, u64 cap, DecBuf* o) { return efi_decompress(s, n, true, cap, o); }
static u8 dec_lzma2(const u8* s, u64 n, u64 cap, DecBuf* o) { return lzma2_decode(16, s, n, cap, o); }

namespace {
struct Vector {
    const char* file;
    DecodeFn fn;
    u32 len, seed;              // expected plaintext: gen_text(len, seed) (+ second member for gz / zst)
    u32 len2, seed2;
};
}  // namespace

static const Vector VECTORS[] = {
    { "vec_text.zlib", zlib_decode, 6000, 0x1234567, 0, 0 },
    { "vec_text_stored.zlib", zlib_decode, 6000, 0x1234567, 0, 0 },
    { "vec_small.zlib", zlib_decode, 300, 99, 0, 0 },
    { "vec_text.deflate", dec_inflate, 6000, 0x1234567, 0, 0 },
    { "vec_text.gz", gzip_decode, 6000, 0x1234567, 300, 99 },
    { "vec_text.lzma", lzma_alone_decode, 6000, 0x1234567, 0, 0 },
    { "vec_text_eos.lzma", lzma_alone_decode, 6000, 0x1234567, 0, 0 },
    { "vec_text.lzma2", dec_lzma2, 6000, 0x1234567, 0, 0 },
    { "vec_text.zst", zstd_decode, 6000, 0x1234567, 300, 99 },
    { "vec_text.efi", dec_efi, 6000, 0x1234567, 0, 0 },
    { "vec_text.tiano", dec_tiano, 6000, 0x1234567, 0, 0 },
};

TEST(test_decompress_vectors, "decompress vectors") {
    static u8 want[8000];
    for (const Vector& v : VECTORS) {
        u64 n = 0;
        u8* src = test_read_fixture(v.file, &n);
        CHECKF(src != nullptr, "missing vector %s", v.file);
        if (!src) continue;
        const u32 total = test_gen_text(want, v.len, v.seed) + (v.len2 ? test_gen_text(want + v.len, v.len2, v.seed2) : 0);
        DecBuf out = {};
        const u8 st = v.fn(src, n, DEC_DEFAULT_CAP, &out);
        CHECKF(st == DEC_OK, "%s: %s", v.file, dec_status_name(st));
        CHECKF(out.size == total && !memcmp(out.data, want, total), "%s: %llu bytes, wrong output", v.file,
               (unsigned long long)out.size);
        dec_free(&out);
        // Output cap: the first half, flagged DEC_LIMIT.
        const u32 cap = total / 2;
        const u8 st2 = v.fn(src, n, cap, &out);
        CHECKF(st2 == DEC_LIMIT && out.size == cap && !memcmp(out.data, want, cap), "%s: cap gave %s / %llu", v.file,
               dec_status_name(st2), (unsigned long long)out.size);
        dec_free(&out);
        // Truncated input never succeeds.
        const u8 st3 = v.fn(src, n / 2, DEC_DEFAULT_CAP, &out);
        CHECKF(st3 != DEC_OK, "%s: truncated input decoded OK", v.file);
        dec_free(&out);
        free(src);
    }
    // Single-code sets (EFI "number = 0" table form).
    u64 n = 0;
    if (u8* src = test_read_fixture("vec_small.efi", &n)) {
        DecBuf out = {};
        CHECK(efi_decompress(src, n, false, 1 << 20, &out) == DEC_OK && out.size == 47);
        bool all_a = out.size == 47;
        for (u64 i = 0; i < out.size; ++i) all_a &= out.data[i] == 'a';
        CHECK(all_a);
        dec_free(&out);
        free(src);
    }
    CHECK(crc32_ieee(0, (const u8*)"123456789", 9) == 0xCBF43926);
    CHECK(adler32(1, (const u8*)"Wikipedia", 9) == 0x11E60398);
}

static u64 next_rand(u64* s) {
    *s ^= *s >> 12;
    *s ^= *s << 25;
    *s ^= *s >> 27;
    return *s * 0x2545F4914F6CDD1Dull;
}

static bool fuzz_one(DecodeFn fn, const u8* d, u64 n) {
    __try {
        DecBuf out = {};
        fn(d, n, 1 << 20, &out);
        dec_free(&out);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

// Random byte flips / truncation of every vector: decoders must never crash or hang (output capped at 1 MiB).
TEST(test_decompress_fuzz, "decompress fuzz") {
    u32 crashes = 0;
    u64 rng = 0xDEC0DE;
    for (const Vector& v : VECTORS) {
        u64 n = 0;
        u8* src = test_read_fixture(v.file, &n);
        if (!src) continue;
        u8* buf = (u8*)malloc(n);
        for (u32 it = 0; it < 300; ++it) {
            memcpy(buf, src, n);
            u64 len = n;
            const u32 mode = (u32)(next_rand(&rng) % 3);
            if (mode == 0) {
                const u32 k = 1 + (u32)(next_rand(&rng) % 8);
                for (u32 i = 0; i < k; ++i) buf[next_rand(&rng) % n] = (u8)next_rand(&rng);
            } else if (mode == 1) {
                buf[next_rand(&rng) % (n < 16 ? n : 16)] ^= (u8)(1u << (next_rand(&rng) % 8));   // headers
            } else {
                len = next_rand(&rng) % n;
            }
            if (!fuzz_one(v.fn, buf, len)) {
                ++crashes;
                printf("  decompress fuzz crash: %s iteration %u\n", v.file, it);
            }
        }
        free(buf);
        free(src);
    }
    // Pure noise into every decoder.
    u8 noise[4096];
    for (u32 it = 0; it < 200; ++it) {
        for (u8& b : noise) b = (u8)next_rand(&rng);
        for (const Vector& v : VECTORS) crashes += fuzz_one(v.fn, noise, 1 + next_rand(&rng) % sizeof(noise)) ? 0 : 1;
    }
    CHECKF(crashes == 0, "%u decompressor crashes", crashes);
}
