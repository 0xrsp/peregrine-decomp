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

namespace {
struct TestBitWriter {
    Vec<u8> out;
    u64 buf;
    u32 cnt;

    void put(u32 val, u32 nbits) {
        buf |= (u64)val << cnt;
        cnt += nbits;
        while (cnt >= 8) {
            vec_push(&out, (u8)(buf & 0xFFu));
            buf >>= 8;
            cnt -= 8;
        }
    }
    void put_rev(u32 code, u32 nbits) {
        u32 r = 0;
        for (u32 i = 0; i < nbits; ++i) r = (r << 1) | ((code >> i) & 1u);
        put(r, nbits);
    }
    void align() {
        if (cnt > 0) {
            vec_push(&out, (u8)(buf & 0xFFu));
            buf = 0;
            cnt = 0;
        }
    }
    void put_u16(u16 v) {
        align();
        vec_push(&out, (u8)(v & 0xFFu));
        vec_push(&out, (u8)(v >> 8));
    }
    void put_bytes(const u8* p, u32 n) {
        align();
        for (u32 i = 0; i < n; ++i) vec_push(&out, p[i]);
    }
    void put_fixed_lit(u32 sym) {
        if (sym <= 143) put_rev(0x30u + sym, 8);
        else if (sym <= 255) put_rev(0x190u + (sym - 144u), 9);
        else if (sym <= 279) put_rev(sym - 256u, 7);
        else put_rev(0xC0u + (sym - 280u), 8);
    }
    void put_fixed_match(u32 len, u32 dist) {
        static const u16 LB[29] = { 3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99,
                                    115, 131, 163, 195, 227, 258 };
        static const u8 LE[29] = { 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0 };
        static const u16 DB[30] = { 1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025,
                                    1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577 };
        static const u8 DE[30] = { 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12,
                                   12, 13, 13 };
        u32 lc = 0;
        while (lc + 1 < 29 && LB[lc + 1] <= len) ++lc;
        put_fixed_lit(257u + lc);
        if (LE[lc]) put(len - LB[lc], LE[lc]);
        u32 dc = 0;
        while (dc + 1 < 30 && DB[dc + 1] <= dist) ++dc;
        put_rev(dc, 5);
        if (DE[dc]) put(dist - DB[dc], DE[dc]);
    }
};
}  // namespace

TEST(inflate_fast_paths, "inflate: stored, fixed, 11-15b subtables, overlapping matches, consumed, append") {
    // 1. Stored blocks: aligned, unaligned (after non-final fixed block), empty, trailing bytes, truncated, DEC_LIMIT.
    {
        TestBitWriter bw = {};
        // Non-final fixed block emitting 3 bytes ("abc") -> ends at unaligned bit position.
        bw.put(0, 1);   // BFINAL = 0
        bw.put(1, 2);   // BTYPE = 01 (fixed)
        bw.put_fixed_lit('a');
        bw.put_fixed_lit('b');
        bw.put_fixed_lit('c');
        bw.put_fixed_lit(256);  // EOB
        // Non-final empty stored block.
        bw.put(0, 1);
        bw.put(0, 2);
        bw.put_u16(0);
        bw.put_u16(0xFFFFu);
        // Final stored block with 500 bytes.
        u8 payload[500];
        for (u32 i = 0; i < sizeof(payload); ++i) payload[i] = (u8)((i * 37u + 11u) & 0xFFu);
        bw.put(1, 1);
        bw.put(0, 2);
        bw.put_u16((u16)sizeof(payload));
        bw.put_u16((u16)~sizeof(payload));
        bw.put_bytes(payload, sizeof(payload));
        const u64 exact_len = bw.out.count;
        // Append trailing garbage bytes to verify `consumed`.
        const u8 trail[8] = { 0xDE, 0xAD, 0xBE, 0xEF, 0x11, 0x22, 0x33, 0x44 };
        bw.put_bytes(trail, sizeof(trail));

        DecBuf db = {};
        u64 used = 0;
        CHECK(inflate_raw(bw.out.data, bw.out.count, 4096, &db, &used) == DEC_OK);
        CHECK(used == exact_len);
        CHECK(db.size == 3 + sizeof(payload));
        CHECK(memcmp(db.data, "abc", 3) == 0);
        CHECK(memcmp(db.data + 3, payload, sizeof(payload)) == 0);
        dec_free(&db);

        // DEC_LIMIT inside stored block (more input bytes exist -> DEC_LIMIT).
        CHECK(inflate_raw(bw.out.data, bw.out.count, 100, &db, &used) == DEC_LIMIT);
        CHECK(db.size == 100);
        CHECK(memcmp(db.data, "abc", 3) == 0);
        CHECK(memcmp(db.data + 3, payload, 97) == 0);
        dec_free(&db);

        // Truncated stored block -> DEC_BAD with partial output preserved.
        CHECK(inflate_raw(bw.out.data, exact_len - 50, 4096, &db, &used) == DEC_BAD);
        CHECK(db.size == 3 + sizeof(payload) - 50);
        dec_free(&db);

        // Truncated right at output cap -> DEC_BAD (input overrun checked before cap, matching byte-by-byte stored).
        CHECK(inflate_raw(bw.out.data, exact_len - 50, 3 + sizeof(payload) - 50, &db, &used) == DEC_BAD);
        CHECK(db.size == 3 + sizeof(payload) - 50);
        dec_free(&db);

        vec_free(&bw.out);
    }

    // 2. Fixed Huffman block: overlapping matches (dist = 1, 2, 3, 4, 5, 7, 8, 9) in BOTH fast loop and tail loop,
    //    plus invalid code rejection (litlen 286, dist 30).
    {
        TestBitWriter bw = {};
        Vec<u8> want = {};
        bw.put(1, 1);
        bw.put(1, 2);   // fixed
        // Seed 16 distinct literal bytes.
        for (u32 i = 0; i < 16; ++i) {
            const u8 c = (u8)('A' + i);
            bw.put_fixed_lit(c);
            vec_push(&want, c);
        }
        const u32 dists[] = { 1u, 2u, 3u, 4u, 5u, 7u, 8u, 9u };
        const u32 lens[] = { 3u, 7u, 8u, 9u, 15u, 33u, 258u };
        for (u32 d : dists) {
            for (u32 l : lens) {
                bw.put_fixed_match(l, d);
                for (u32 k = 0; k < l; ++k) vec_push(&want, want.data[want.count - d]);
            }
        }
        bw.put_fixed_lit(256);
        bw.align();
        const u64 exact_len = bw.out.count;
        const u8 trail[12] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };
        bw.put_bytes(trail, sizeof(trail));

        // Heap inflate_raw + exact consumed.
        DecBuf db = {};
        u64 used = 0;
        CHECK(inflate_raw(bw.out.data, bw.out.count, want.count + 1024, &db, &used) == DEC_OK);
        CHECK(used == exact_len);
        CHECK(db.size == want.count);
        CHECK(memcmp(db.data, want.data, want.count) == 0);
        dec_free(&db);

        // Fixed buffer inflate_raw_fixed (exact size and DEC_LIMIT at cap - 1).
        Vec<u8> fixed_out = {};
        vec_reserve(&fixed_out, want.count);
        u64 out_n = 0;
        CHECK(inflate_raw_fixed(bw.out.data, bw.out.count, fixed_out.data, want.count, &out_n) == DEC_OK);
        CHECK(out_n == want.count);
        CHECK(memcmp(fixed_out.data, want.data, want.count) == 0);
        CHECK(inflate_raw_fixed(bw.out.data, bw.out.count, fixed_out.data, want.count - 1, &out_n) == DEC_LIMIT);
        CHECK(out_n == want.count - 1);
        CHECK(memcmp(fixed_out.data, want.data, want.count - 1) == 0);
        vec_free(&fixed_out);

        vec_free(&want);
        vec_free(&bw.out);

        // Invalid fixed litlen symbol 286 -> DEC_BAD.
        TestBitWriter bad1 = {};
        bad1.put(1, 1);
        bad1.put(1, 2);
        bad1.put_fixed_lit(286);
        bad1.put_fixed_lit(256);
        bad1.align();
        CHECK(inflate_raw(bad1.out.data, bad1.out.count, 1024, &db, nullptr) == DEC_BAD);
        dec_free(&db);
        vec_free(&bad1.out);

        // Invalid fixed dist symbol 30 -> DEC_BAD.
        TestBitWriter bad2 = {};
        bad2.put(1, 1);
        bad2.put(1, 2);
        bad2.put_fixed_lit('X');
        bad2.put_fixed_lit(257);    // len 3
        bad2.put_rev(30, 5);        // invalid dist code 30
        bad2.put_fixed_lit(256);
        bad2.align();
        CHECK(inflate_raw(bad2.out.data, bad2.out.count, 1024, &db, nullptr) == DEC_BAD);
        dec_free(&db);
        vec_free(&bad2.out);
    }

    // 3. Dynamic block with 11..15-bit Huffman codes in BOTH litlen and dist trees (exercises 2-level subtables in
    //    both the fast loop and the tail loop, including 15-bit literal, 14-bit length, 15-bit dist, and 15-bit EOB).
    {
        TestBitWriter bw = {};
        Vec<u8> want = {};

        // Litlen: 16 symbols with lengths 1..14, 15, 15 (exact Kraft sum == 1).
        //   'A'..'J' -> len 1..10, 'K' -> 11, 'L' -> 12, 'M' -> 13, 257 (len 3) -> 14, 'N' -> 15, 256 (EOB) -> 15.
        const u32 nlen = 258;
        const u32 ndist = 16;
        u8 llens[258] = {};
        for (u32 i = 0; i < 13; ++i) llens['A' + i] = (u8)(i + 1);  // 'A'..='M' -> 1..13
        llens[257] = 14;                                            // length 3
        llens['N'] = 15;
        llens[256] = 15;                                            // EOB
        // Dist: 16 symbols 0..15 with lengths 1..14, 15, 15 (exact Kraft sum == 1).
        u8 dlens[16];
        for (u32 i = 0; i < 14; ++i) dlens[i] = (u8)(i + 1);
        dlens[14] = 15;                                             // base 129, 6 extra bits
        dlens[15] = 15;                                             // base 193, 6 extra bits

        // Compute canonical codes for llens and dlens.
        auto make_codes = [](const u8* lens, u32 n, u16* codes) {
            u32 cnt[16] = {}, next[16] = {};
            for (u32 i = 0; i < n; ++i)
                if (lens[i]) ++cnt[lens[i]];
            u32 c = 0;
            for (u32 b = 1; b <= 15; ++b) { c = (c + cnt[b - 1]) << 1; next[b] = c; }
            for (u32 i = 0; i < n; ++i) codes[i] = lens[i] ? (u16)next[lens[i]]++ : 0;
        };
        u16 lcodes[258] = {}, dcodes[16] = {};
        make_codes(llens, nlen, lcodes);
        make_codes(dlens, ndist, dcodes);

        // Emit dynamic header with complete 4-bit code-length tree for cl[0..15] = 4, cl[16..18] = 0.
        static const u8 ORDER[19] = { 16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15 };
        bw.put(1, 1);           // BFINAL = 1
        bw.put(2, 2);           // BTYPE = 10 (dynamic)
        bw.put(nlen - 257, 5);
        bw.put(ndist - 1, 5);
        bw.put(19 - 4, 4);      // ncode = 19
        for (u32 i = 0; i < 19; ++i) bw.put(ORDER[i] < 16 ? 4u : 0u, 3);
        for (u32 i = 0; i < nlen; ++i) bw.put_rev(llens[i], 4);
        for (u32 i = 0; i < ndist; ++i) bw.put_rev(dlens[i], 4);

        auto emit_lit = [&](u8 c) {
            bw.put_rev(lcodes[c], llens[c]);
            vec_push(&want, c);
        };
        // Emit > 400 bytes of mixed 1..15-bit literals so we exercise both fast loop and tail loop.
        for (u32 rep = 0; rep < 30; ++rep) {
            for (u32 i = 0; i < 14; ++i) emit_lit((u8)('A' + i));
        }
        // Emit 14-bit length (3) + 11..15-bit distances (dsym 10, 11, 12, 13, 14, 15), repeated in fast loop & tail.
        static const u16 DB[16] = { 1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193 };
        static const u8 DE[16] = { 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6 };
        for (u32 rep = 0; rep < 40; ++rep) {
            const u32 dsym = 10u + (rep % 6u);
            const u32 extra = rep & ((1u << DE[dsym]) - 1u);
            const u32 dist = DB[dsym] + extra;
            bw.put_rev(lcodes[257], llens[257]);
            bw.put_rev(dcodes[dsym], dlens[dsym]);
            if (DE[dsym]) bw.put(extra, DE[dsym]);
            for (u32 k = 0; k < 3; ++k) vec_push(&want, want.data[want.count - dist]);
            emit_lit('N');  // 15-bit literal right after match
            emit_lit('K');  // 11-bit literal
        }
        bw.put_rev(lcodes[256], llens[256]);    // 15-bit EOB
        bw.align();
        const u64 exact_len = bw.out.count;
        const u8 trail[16] = { 0xAA, 0xBB, 0xCC, 0xDD, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };
        bw.put_bytes(trail, sizeof(trail));

        // With 16 trailing bytes: 15-bit EOB is decoded inside the fast loop; with exact_len: inside the tail loop.
        DecBuf db = {};
        u64 used = 0;
        CHECK(inflate_raw(bw.out.data, bw.out.count, want.count + 512, &db, &used) == DEC_OK);
        CHECK(used == exact_len);
        CHECK(db.size == want.count);
        CHECK(memcmp(db.data, want.data, want.count) == 0);
        dec_free(&db);

        CHECK(inflate_raw(bw.out.data, exact_len, want.count + 512, &db, &used) == DEC_OK);
        CHECK(used == exact_len);
        CHECK(db.size == want.count);
        CHECK(memcmp(db.data, want.data, want.count) == 0);
        dec_free(&db);

        // Also test via inflate_raw_fixed so fast loop runs from byte 0 without realloc.
        Vec<u8> fixed_out = {};
        vec_reserve(&fixed_out, want.count);
        u64 out_n = 0;
        CHECK(inflate_raw_fixed(bw.out.data, bw.out.count, fixed_out.data, want.count, &out_n) == DEC_OK);
        CHECK(out_n == want.count);
        CHECK(memcmp(fixed_out.data, want.data, want.count) == 0);
        vec_free(&fixed_out);

        vec_free(&want);
        vec_free(&bw.out);
    }

    // 4. inflate_raw_append: back-references reaching into pre-existing history bytes, plus cap < out->cap limit.
    {
        DecBuf db = {};
        CHECK(dec_reserve(&db, 4096, 4096));
        // Pre-populate 1024 bytes of history.
        for (u32 i = 0; i < 1024; ++i) db.data[i] = (u8)((i * 13u + 5u) & 0xFFu);
        db.size = 1024;

        // Build a fixed block that copies from history (dist = 1000, len = 200) + emits 400 more bytes (fast loop!).
        TestBitWriter bw = {};
        Vec<u8> want = {};
        for (u32 i = 0; i < 1024; ++i) vec_push(&want, db.data[i]);
        bw.put(1, 1);
        bw.put(1, 2);   // fixed
        bw.put_fixed_match(200, 1000);
        for (u32 k = 0; k < 200; ++k) vec_push(&want, want.data[want.count - 1000]);
        bw.put_fixed_match(200, 1100);
        for (u32 k = 0; k < 200; ++k) vec_push(&want, want.data[want.count - 1100]);
        bw.put_fixed_lit('!');
        vec_push(&want, (u8)'!');
        bw.put_fixed_lit(256);
        bw.align();
        const u64 exact_len = bw.out.count;
        const u8 pad[8] = { 0xFF, 0xEE, 0xDD, 0xCC, 0xBB, 0xAA, 0x99, 0x88 };
        bw.put_bytes(pad, sizeof(pad));

        u64 used = 0;
        CHECK(inflate_raw_append(bw.out.data, bw.out.count, 4096, &db, &used) == DEC_OK);
        CHECK(used == exact_len);
        CHECK(db.size == want.count);
        CHECK(memcmp(db.data, want.data, want.count) == 0);

        // Reset db.size to 1024 (keeping db.cap == 4096) and append with smaller cap (1300 < db.cap): must return DEC_LIMIT!
        db.size = 1024;
        CHECK(inflate_raw_append(bw.out.data, bw.out.count, 1300, &db, &used) == DEC_LIMIT);
        CHECK(db.size == 1300);
        CHECK(memcmp(db.data, want.data, 1300) == 0);

        dec_free(&db);
        vec_free(&want);
        vec_free(&bw.out);
    }
}
