// Decompression bombs and nesting against the decompression budget (docs/MANAGED.md §2.10, fmt/ct.h CtBudget):
// deflate members over the budget, members lying about their size, overlapping central-directory entries (one local
// file referenced many times), zips of zips, an LZMA member over the ratio rule, a jar bundle of bombs opened as a
// program, raw bzip2 / LZMA streams against their caps, and nesting past CT_MAX_DEPTH through program_open_buffer.
// Each case also checks the process commit stays far below what the bomb would unpack.
#include "test.h"
#include "core/bzip2.h"
#include "core/decompress.h"
#include "fmt/container.h"
#include "fmt/ct.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

u8* test_read_fixture(const char* name, u64* size);     // tests/test_decompress.cpp

namespace {

// ---- a tiny deflate writer: fixed Huffman, a zero literal then length-258 / distance-1 matches (159:1) ----

struct HbBits {
    u8* p;
    u64 cap, len;
    u32 acc, n;
};

void hb_put(HbBits* b, u32 v, u32 bits) {          // LSB first
    b->acc |= v << b->n;
    b->n += bits;
    while (b->n >= 8) {
        if (b->len < b->cap) b->p[b->len] = (u8)b->acc;
        ++b->len;
        b->acc >>= 8;
        b->n -= 8;
    }
}

void hb_code(HbBits* b, u32 code, u32 bits) {       // Huffman codes go MSB first
    for (u32 i = bits; i-- > 0;) hb_put(b, (code >> i) & 1, 1);
}

// Raw deflate of `1 + 258 * matches` zero bytes. malloc'd.
u8* hb_deflate_zeros(u64 matches, u64* out_len) {
    HbBits b = {};
    b.cap = 16 + (matches * 13 + 7) / 8;
    b.p = (u8*)malloc(b.cap);
    hb_put(&b, 1, 1);                               // BFINAL
    hb_put(&b, 1, 2);                               // BTYPE = fixed
    hb_code(&b, 0x30, 8);                           // literal 0
    for (u64 i = 0; i < matches; ++i) {
        hb_code(&b, 0xC5, 8);                       // length symbol 285 = 258
        hb_code(&b, 0, 5);                          // distance code 0 = 1
    }
    hb_code(&b, 0, 7);                              // end of block
    if (b.n) hb_put(&b, 0, 8 - b.n);
    *out_len = b.len;
    return b.p;
}

u32 hb_crc_zeros(u64 n) {
    static u8 zero[1 << 16];
    u32 c = 0;
    for (u64 at = 0; at < n;) {
        const u64 k = n - at < sizeof(zero) ? n - at : sizeof(zero);
        c = crc32_ieee(c, zero, k);
        at += k;
    }
    return c;
}

// ---- a zip writer with control over every field ----

struct HbMember {
    const char* name;
    u16 method;
    const u8* data; u64 packed;     // stored / compressed bytes
    u64 size;                       // declared uncompressed size
    u32 crc;
    i32 same_as;                    // >= 0: no local record of its own, the central entry points at that member's
};

struct HbOut {
    u8* p;
    u64 len, cap;
};

void ho_put(HbOut* o, const void* d, u64 n) {
    if (o->len + n > o->cap) {
        o->cap = (o->len + n) * 2;
        o->p = (u8*)realloc(o->p, o->cap);
    }
    memcpy(o->p + o->len, d, n);
    o->len += n;
}
void ho_u16(HbOut* o, u32 v) { const u16 x = (u16)v; ho_put(o, &x, 2); }
void ho_u32(HbOut* o, u32 v) { ho_put(o, &v, 4); }

u8* hb_zip(const HbMember* m, u32 count, u64* size) {
    HbOut o = {};
    u32* local = (u32*)calloc(count, 4);
    for (u32 i = 0; i < count; ++i) {
        if (m[i].same_as >= 0) { local[i] = local[m[i].same_as]; continue; }
        local[i] = (u32)o.len;
        ho_u32(&o, 0x04034B50);
        ho_u16(&o, 20); ho_u16(&o, 0); ho_u16(&o, m[i].method); ho_u16(&o, 0); ho_u16(&o, 0);
        ho_u32(&o, m[i].crc); ho_u32(&o, (u32)m[i].packed); ho_u32(&o, (u32)m[i].size);
        ho_u16(&o, (u32)strlen(m[i].name)); ho_u16(&o, 0);
        ho_put(&o, m[i].name, strlen(m[i].name));
        ho_put(&o, m[i].data, m[i].packed);
    }
    const u32 cd = (u32)o.len;
    for (u32 i = 0; i < count; ++i) {
        const HbMember& x = m[i].same_as >= 0 ? m[m[i].same_as] : m[i];
        ho_u32(&o, 0x02014B50);
        ho_u16(&o, 20); ho_u16(&o, 20); ho_u16(&o, 0); ho_u16(&o, x.method); ho_u16(&o, 0); ho_u16(&o, 0);
        ho_u32(&o, x.crc); ho_u32(&o, (u32)x.packed); ho_u32(&o, (u32)m[i].size);
        ho_u16(&o, (u32)strlen(m[i].name)); ho_u16(&o, 0); ho_u16(&o, 0); ho_u16(&o, 0); ho_u16(&o, 0);
        ho_u32(&o, 0); ho_u32(&o, local[i]);
        ho_put(&o, m[i].name, strlen(m[i].name));
    }
    const u32 cd_size = (u32)o.len - cd;
    ho_u32(&o, 0x06054B50);
    ho_u16(&o, 0); ho_u16(&o, 0); ho_u16(&o, count); ho_u16(&o, count);
    ho_u32(&o, cd_size); ho_u32(&o, cd); ho_u16(&o, 0);
    free(local);
    *size = o.len;
    return o.p;
}

// The commit growth stays below `mib` while `fn` runs.
template <class F> u64 hb_peak(F fn) {
    hd_watch_begin("bomb test", 0, nullptr, 0);
    fn();
    return hd_watch_end();
}

constexpr u64 MATCHES_64M = (64 * MiB - 1) / 258;          // 1 + 258 * k bytes, just under 64 MiB
constexpr u64 ZEROS_64M = 1 + 258 * MATCHES_64M;

}  // namespace

TEST(test_hd_bomb_deflate, "bombs: deflate members vs the decompression budget") {
    u64 dn = 0;
    u8* def = hb_deflate_zeros(MATCHES_64M, &dn);
    const u32 crc = hb_crc_zeros(ZEROS_64M);
    Arena a;
    CHECK(arena_init(&a, 16 * GiB));
    char err[256];
    const u8* out = nullptr;
    u64 out_n = 0;

    // A single member: fine under the default budget, the bytes and CRC check out.
    {
        const HbMember m[] = { { "zeros.bin", 8, def, dn, ZEROS_64M, crc, -1 } };
        u64 zn = 0;
        u8* z = hb_zip(m, 1, &zn);
        CHECKF(ct_open_member(z, zn, "zeros.bin", &a, &out, &out_n, err, sizeof(err)) && out_n == ZEROS_64M &&
               out[0] == 0 && out[out_n - 1] == 0, "%s", err);
        arena_reset(&a);
        // Over an explicit 16 MiB budget: refused, and nothing near 64 MiB is kept.
        CtBudget b = {};
        b.cap = 16 * MiB;
        CHECK(ct_budget_begin(&b));
        bool ok = true;
        const u64 peak = hb_peak([&] { ok = ct_open_member(z, zn, "zeros.bin", &a, &out, &out_n, err, sizeof(err)); });
        ct_budget_end(&b);
        CHECKF(!ok && strstr(err, "budget"), "%s", err);
        CHECKF(peak < 48 * MiB, "commit +%llu MiB", (unsigned long long)(peak / MiB));
        arena_reset(&a);
        free(z);
    }

    // A member lying about its size (declares 1000 bytes, inflates to 64 MiB): only the declared bytes come out.
    {
        const HbMember m[] = { { "small.txt", 8, def, dn, 1000, 0, -1 } };
        u64 zn = 0;
        u8* z = hb_zip(m, 1, &zn);
        ContainerList l;
        CHECK(container_list(z, zn, &a, &l, err, sizeof(err)) && l.count == 1);
        bool ok = false;
        const u64 peak = hb_peak([&] { ok = container_extract(&l, 0, &a, DEC_DEFAULT_CAP, &out, &out_n, err, sizeof(err)); });
        CHECKF(ok ? out_n <= 1000 : true, "%llu bytes", (unsigned long long)out_n);
        CHECKF(peak < 16 * MiB, "commit +%llu MiB", (unsigned long long)(peak / MiB));
        arena_reset(&a);
        free(z);
    }

    // Overlapping entries: 64 central entries share one local file of 64 MiB (a "non-recursive" bomb, 4 GiB
    // declared). With a 256 MiB budget, at most 4 extract and the rest stop at the budget.
    {
        HbMember m[64];
        char names[64][16];
        for (u32 i = 0; i < 64; ++i) {
            snprintf(names[i], sizeof(names[i]), "z%02u.bin", i);
            m[i] = { names[i], 8, def, dn, ZEROS_64M, crc, i ? 0 : -1 };
        }
        u64 zn = 0;
        u8* z = hb_zip(m, 64, &zn);
        ContainerList l;
        Arena la;                                   // the list outlives the per-member resets
        CHECK(arena_init(&la, 1 * GiB) && container_list(z, zn, &la, &l, err, sizeof(err)) && l.count == 64);
        CtBudget b = {};
        b.cap = 256 * MiB;
        CHECK(ct_budget_begin(&b));
        u32 done = 0, refused = 0;
        const u64 peak = hb_peak([&] {
            for (u32 i = 0; i < l.count; ++i) {
                if (container_extract(&l, i, &a, DEC_DEFAULT_CAP, &out, &out_n, err, sizeof(err))) ++done;
                else ++refused;
                arena_reset(&a);
            }
        });
        ct_budget_end(&b);
        CHECKF(done == 4 && refused == 60 && b.used <= b.cap, "%u extracted, %u refused", done, refused);
        CHECKF(peak < 400 * MiB, "commit +%llu MiB", (unsigned long long)(peak / MiB));
        arena_free(&la);
        free(z);
    }

    // Zips of zips ("42.zip"): 4 inner zips of 4 members each (1 GiB in all); one budget covers every level.
    {
        HbMember in[4];
        char names[4][16];
        for (u32 i = 0; i < 4; ++i) {
            snprintf(names[i], sizeof(names[i]), "z%u.bin", i);
            in[i] = { names[i], 8, def, dn, ZEROS_64M, crc, -1 };
        }
        u64 inner_n = 0;
        u8* inner = hb_zip(in, 4, &inner_n);
        HbMember out_m[4];
        char onames[4][16];
        for (u32 i = 0; i < 4; ++i) {
            snprintf(onames[i], sizeof(onames[i]), "l%u.zip", i);
            out_m[i] = { onames[i], 0, inner, inner_n, inner_n, crc32_ieee(0, inner, inner_n), -1 };
        }
        u64 zn = 0;
        u8* z = hb_zip(out_m, 4, &zn);
        CtBudget b = {};
        b.cap = 200 * MiB;
        CHECK(ct_budget_begin(&b));
        u32 done = 0, refused = 0;
        const u64 peak = hb_peak([&] {
            for (u32 i = 0; i < 4; ++i)
                for (u32 k = 0; k < 4; ++k) {
                    char path[64];
                    snprintf(path, sizeof(path), "l%u.zip!z%u.bin", i, k);
                    if (ct_open_member(z, zn, path, &a, &out, &out_n, err, sizeof(err))) ++done;
                    else ++refused;
                    arena_reset(&a);
                }
        });
        ct_budget_end(&b);
        CHECKF(done == 3 && refused == 13, "%u extracted, %u refused", done, refused);
        CHECKF(peak < 300 * MiB, "commit +%llu MiB", (unsigned long long)(peak / MiB));
        free(z);
        free(inner);
    }
    arena_free(&a);
    free(def);
}

TEST(test_hd_bomb_lzma, "bombs: LZMA / bzip2 streams vs the ratio rule and caps") {
    u64 ln = 0;
    u8* alone = test_read_fixture("hd_zero200m.lzma", &ln);
    u64 bn = 0;
    u8* bz = test_read_fixture("hd_zero200m.bz2", &bn);
    CHECK(alone && ln > 13 && bz && bn > 10);
    if (!alone || !bz) { free(alone); free(bz); return; }
    Arena a;
    CHECK(arena_init(&a, 16 * GiB));
    char err[256];
    const u8* out = nullptr;
    u64 out_n = 0;

    // zip method 14 (version, props size, props, raw LZMA): 200 MiB from 28 KiB is over the 1100:1 ratio rule.
    {
        u8* body = (u8*)malloc(ln - 13 + 9);
        body[0] = 9; body[1] = 20; body[2] = 5; body[3] = 0;
        memcpy(body + 4, alone, 5);
        memcpy(body + 9, alone + 13, ln - 13);
        const HbMember m[] = { { "zeros.bin", 14, body, ln - 13 + 9, 200 * MiB, hb_crc_zeros(200 * MiB), -1 } };
        u64 zn = 0;
        u8* z = hb_zip(m, 1, &zn);
        bool ok = true;
        const u64 peak = hb_peak([&] { ok = ct_open_member(z, zn, "zeros.bin", &a, &out, &out_n, err, sizeof(err)); });
        CHECKF(!ok && strstr(err, "budget"), "%s", ok ? "extracted" : err);
        CHECKF(peak < 700 * MiB, "commit +%llu MiB", (unsigned long long)(peak / MiB));
        arena_reset(&a);
        free(z);
        free(body);
    }

    // Raw decoders stop at their cap with DEC_LIMIT, holding about the cap.
    {
        DecBuf b = {};
        u8 st = DEC_BAD;
        u64 peak = hb_peak([&] { st = lzma_alone_decode(alone, ln, 8 * MiB, &b); });
        CHECKF(st == DEC_LIMIT && b.size == 8 * MiB, "lzma: %s %llu", dec_status_name(st), (unsigned long long)b.size);
        CHECKF(peak < 64 * MiB, "lzma commit +%llu MiB", (unsigned long long)(peak / MiB));
        dec_free(&b);
        peak = hb_peak([&] { st = bzip2_decode(bz, bn, 8 * MiB, &b); });
        CHECKF(st == DEC_LIMIT && b.size == 8 * MiB, "bzip2: %s %llu", dec_status_name(st), (unsigned long long)b.size);
        CHECKF(peak < 64 * MiB, "bzip2 commit +%llu MiB", (unsigned long long)(peak / MiB));
        dec_free(&b);
    }
    arena_free(&a);
    free(alone);
    free(bz);
}

TEST(test_hd_bomb_program, "bombs: a jar of bombs and deep nesting opened as programs") {
    // A jar whose 24 "classes" are a class header followed by 64 MiB of zeros (1.5 GiB in all), opened as a program
    // under a 256 MiB budget: the members past the budget are skipped with a warning, the commit stays bounded. The
    // CRCs are wrong on purpose: members failing their check after unpacking are charged too.
    // The class header bytes replace the first zero literal: CA FE BA BE 00 00 00 34 then zeros (detect only checks
    // magic + version). Deflate them as 8 fixed literals before the matches.
    HbBits bits = {};
    bits.cap = 32 + (MATCHES_64M * 13 + 7) / 8;
    bits.p = (u8*)malloc(bits.cap);
    hb_put(&bits, 1, 1);
    hb_put(&bits, 1, 2);
    static const u8 head[] = { 0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 0x34, 0 };
    for (u8 c : head) {
        if (c < 144) hb_code(&bits, 0x30 + c, 8);
        else hb_code(&bits, 0x190 + (c - 144), 9);
    }
    for (u64 i = 0; i < MATCHES_64M; ++i) {
        hb_code(&bits, 0xC5, 8);
        hb_code(&bits, 0, 5);
    }
    hb_code(&bits, 0, 7);
    if (bits.n) hb_put(&bits, 0, 8 - bits.n);
    const u64 csize = sizeof(head) + 258 * MATCHES_64M;
    HbMember m[24];
    char names[24][32];
    for (u32 i = 0; i < 24; ++i) {
        snprintf(names[i], sizeof(names[i]), "p/C%02u.class", i);
        m[i] = { names[i], 8, bits.p, bits.len, csize, 0, i ? 0 : -1 };
    }
    u64 zn = 0;
    u8* z = hb_zip(m, 24, &zn);
    CtBudget b = {};
    b.cap = 256 * MiB;
    CHECK(ct_budget_begin(&b));
    Program p;
    char err[256];
    bool opened = false;
    const u64 peak = hb_peak([&] {
        opened = program_open_buffer(&p, z, zn, "bomb.jar", err, sizeof(err));
        if (opened) program_close(&p);
    });
    ct_budget_end(&b);
    CHECKF(b.used > 192 * MiB && b.used <= b.cap, "budget: %llu used", (unsigned long long)b.used);
    CHECKF(peak < 1100 * MiB, "commit +%llu MiB", (unsigned long long)(peak / MiB));
    free(z);
    free(bits.p);

    // Nesting past CT_MAX_DEPTH through the program loader: refused with a message, no crash.
    const u8 leaf[] = "TOYB\0\0\0\0\0\0\xFF\xFF";
    u64 size = sizeof(leaf);
    u8* cur = (u8*)malloc(size);
    memcpy(cur, leaf, size);
    char path[512] = "leaf.toy";
    for (u32 level = 0; level < CT_MAX_DEPTH + 3; ++level) {
        const TestZipEntry e[] = { { level ? "n.zip" : "leaf.toy", cur, size } };
        u64 zs;
        u8* nz = test_zip_build(e, 1, &zs);
        free(cur);
        cur = nz;
        size = zs;
        if (level) {
            char tmp[512];
            snprintf(tmp, sizeof(tmp), "n.zip!%s", path);
            strcpy_s(path, tmp);
        }
    }
    LoadOptions o = {};
    o.member = path;
    Program q;
    const bool ok = program_open_buffer(&q, cur, size, "deep.zip", err, sizeof(err), &o);
    if (ok) program_close(&q);
    CHECKF(!ok && strstr(err, "nested"), "%s", ok ? "opened" : err);
    free(cur);
}
