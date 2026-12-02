// CAB decompressors (core/lzx.*): cabinets written by Windows makecab.exe (tools/gen_decomp_vectors.py) with LZX
// (2^21, 2^16, 2^15 windows) and MSZIP, decoded per folder through a minimal CAB walk here; every file's SHA-256 is
// checked. Also per-frame streaming, output caps, truncation and mutation fuzzing.
#include "test.h"
#include "core/lzx.h"
#include "core/bcrypt_util.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

u8* test_read_fixture(const char* name, u64* size);     // tests/test_decompress.cpp

namespace {

struct CabExpect {
    const char* name;
    u32 size;
    const char* sha256;
};

// cab_files() in tools/gen_decomp_vectors.py.
const CabExpect CAB_FILES[] = {
    { "calls.bin", 70000, "3fef323ca7ccaccf290b04c523bf6fee9d6533e1cb492fc19efa43dddfa2f59d" },
    { "text.txt", 40000, "d61b7b8f06be6a953bba1ec3c38a304ce01e16bbdd2756c153ef78a98f9be05a" },
    { "noise.bin", 9000, "531051fcde6ea68b239df9d34761b4e9ba4facdfe0891a346b5434d6ef86f476" },
    { "tiny.txt", 5, "36d25d3d80f8431614deece844a6def69fb24b92310156ce7847ba1d9595db57" },
    { "records.bin", 48000, "23270b00318a7a9fbe6308430f0e375371adf9941a0a9d5133a0aaf300c1dd0f" },
    { "noise2.bin", 15001, "60e08717c235531f5fa7b29153e14f2facbf3be8799ed01df76d1bdd2f9a99e4" },
};

const CabExpect* expect_of(const char* name) {
    for (const CabExpect& e : CAB_FILES)
        if (!strcmp(e.name, name)) return &e;
    return nullptr;
}

// lzx21 / 16 / 15 / mszip: the first five files (verbatim + aligned blocks, E8 translation); lzxraw: tiny.txt +
// noise2.bin (an odd-length uncompressed block).
const char* const CAB_VECTORS[] = { "vec_mg_lzx21.cab", "vec_mg_lzx16.cab", "vec_mg_lzx15.cab", "vec_mg_mszip.cab",
                                    "vec_mg_lzxraw.cab" };

u16 rd16(const u8* p) { return (u16)(p[0] | p[1] << 8); }
u32 rd32(const u8* p) { return (u32)p[0] | (u32)p[1] << 8 | (u32)p[2] << 16 | (u32)p[3] << 24; }

// Minimal single-cabinet walk: the first folder's CFDATA blocks + its file list.
struct CabT {
    u16 type_compress;
    LzxBlockRef blocks[64];
    u32 block_count;
    u32 file_off[8], file_size[8];
    char file_name[8][32];
    u32 file_count;
};

bool cab_parse(const u8* d, u64 n, CabT* c) {
    *c = {};
    if (n < 36 || memcmp(d, "MSCF", 4)) return false;
    const u32 coff_files = rd32(d + 16);
    const u16 folders = rd16(d + 26), files = rd16(d + 28), flags = rd16(d + 30);
    u64 p = 36;
    u32 res_folder = 0, res_data = 0;
    if (flags & 4) {
        if (p + 4 > n) return false;
        const u16 hdr = rd16(d + p);
        res_folder = d[p + 2];
        res_data = d[p + 3];
        p += 4 + hdr;
    }
    if (flags & 3) return false;                        // multi-cabinet sets: not in these vectors
    if (folders < 1 || p + 8 > n) return false;
    const u32 coff_start = rd32(d + p);
    const u16 ndata = rd16(d + p + 4);
    c->type_compress = rd16(d + p + 6);
    (void)res_folder;
    u64 q = coff_start;
    for (u32 i = 0; i < ndata; ++i) {
        if (q + 8 + res_data > n || c->block_count >= ARRAY_COUNT(c->blocks)) return false;
        const u16 cb = rd16(d + q + 4), cu = rd16(d + q + 6);
        q += 8 + res_data;
        if (q + cb > n) return false;
        c->blocks[c->block_count++] = { d + q, cb, cu };
        q += cb;
    }
    q = coff_files;
    for (u32 i = 0; i < files && i < 8; ++i) {
        if (q + 16 > n) return false;
        c->file_size[i] = rd32(d + q);
        c->file_off[i] = rd32(d + q + 4);
        q += 16;
        u32 k = 0;
        while (q < n && d[q] && k < 31) c->file_name[i][k++] = (char)d[q++];
        ++q;
        c->file_count++;
    }
    return true;
}

bool sha_is(const u8* p, u64 n, const char* want) {
    u8 dg[32];
    char hex[65];
    if (!bcr_hash(BCR_SHA256, p, n, dg)) return false;
    bcr_hex(dg, 32, hex);
    return !strcmp(hex, want);
}

u64 lz_rand(u64* s) {
    *s ^= *s >> 12;
    *s ^= *s << 25;
    *s ^= *s >> 27;
    return *s * 0x2545F4914F6CDD1Dull;
}

bool lz_fuzz_one(const CabT* c) {
    __try {
        DecBuf out = {};
        cab_folder_decode(c->type_compress, c->blocks, c->block_count, 1 << 20, &out);
        dec_free(&out);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

}  // namespace

TEST(test_lzx_cab, "CAB LZX / MSZIP folders") {
    for (const char* file : CAB_VECTORS) {
        u64 n = 0;
        u8* src = test_read_fixture(file, &n);
        CHECKF(src != nullptr, "missing %s", file);
        if (!src) continue;
        CabT c;
        CHECKF(cab_parse(src, n, &c), "%s: CAB walk failed", file);
        CHECKF(c.file_count >= 2, "%s: %u files", file, c.file_count);
        const bool lzx = (c.type_compress & 15) == LZX_CAB_LZX;
        CHECKF(lzx || (c.type_compress & 15) == LZX_CAB_MSZIP, "%s: type %04x", file, c.type_compress);

        DecBuf out = {};
        const u8 st = cab_folder_decode(c.type_compress, c.blocks, c.block_count, DEC_DEFAULT_CAP, &out);
        CHECKF(st == DEC_OK, "%s: %s (%u blocks)", file, dec_status_name(st), c.block_count);
        for (u32 i = 0; i < c.file_count; ++i) {
            const CabExpect* e = expect_of(c.file_name[i]);
            const bool ok = e && c.file_size[i] == e->size && (u64)c.file_off[i] + e->size <= out.size &&
                            sha_is(out.data + c.file_off[i], e->size, e->sha256);
            CHECKF(ok, "%s: file %s differs", file, c.file_name[i]);
        }
        const u64 total = out.size;

        // Output cap: the first bytes, DEC_LIMIT.
        DecBuf part = {};
        const u64 half = total / 2;
        const u8 st2 = cab_folder_decode(c.type_compress, c.blocks, c.block_count, half, &part);
        CHECKF(st2 == DEC_LIMIT && part.size == half && !memcmp(part.data, out.data, half), "%s: cap gave %s",
               file, dec_status_name(st2));
        dec_free(&part);

        // Streaming per frame with the low-level API gives the same bytes.
        if (lzx) {
            LzxDec* d = lzx_create((c.type_compress >> 8) & 31);
            CHECK(d != nullptr);
            u8 frame[LZX_FRAME];
            u64 at = 0;
            bool same = d != nullptr;
            for (u32 b = 0; d && b < c.block_count; ++b) {
                same &= lzx_decode_frame(d, c.blocks[b].data, c.blocks[b].size, frame, c.blocks[b].out_size) == DEC_OK &&
                        !memcmp(frame, out.data + at, c.blocks[b].out_size);
                at += c.blocks[b].out_size;
            }
            CHECKF(same && at == total, "%s: per-frame decode differs", file);
            // After a reset the same folder decodes again.
            lzx_reset(d);
            CHECK(lzx_decode_frame(d, c.blocks[0].data, c.blocks[0].size, frame, c.blocks[0].out_size) == DEC_OK &&
                  !memcmp(frame, out.data, c.blocks[0].out_size));
            // A truncated block fails, and the decoder stays failed until reset.
            lzx_reset(d);
            CHECK(lzx_decode_frame(d, c.blocks[0].data, c.blocks[0].size / 3, frame, c.blocks[0].out_size) != DEC_OK);
            CHECK(lzx_decode_frame(d, c.blocks[1].data, c.blocks[1].size, frame, c.blocks[1].out_size) == DEC_BAD);
            lzx_destroy(d);
        } else {
            LzxMszip m;
            mszip_init(&m);
            u8 frame[LZX_FRAME];
            CHECK(mszip_decode_block(&m, c.blocks[0].data, c.blocks[0].size / 2, frame, c.blocks[0].out_size) != DEC_OK);
            mszip_reset(&m);
            CHECK(mszip_decode_block(&m, c.blocks[0].data, c.blocks[0].size, frame, c.blocks[0].out_size) == DEC_OK &&
                  !memcmp(frame, out.data, c.blocks[0].out_size));
            mszip_free(&m);
        }
        dec_free(&out);
        free(src);
    }
    CHECK(lzx_create(14) == nullptr && lzx_create(22) == nullptr);
    DecBuf out = {};
    CHECK(cab_folder_decode(0x0F02, nullptr, 0, DEC_DEFAULT_CAP, &out) == DEC_BAD);      // Quantum
    dec_free(&out);
}

TEST(test_lzx_fuzz, "CAB LZX / MSZIP fuzz") {
    u32 crashes = 0;
    u64 rng = 0x1A71A7;
    for (const char* file : CAB_VECTORS) {
        u64 n = 0;
        u8* src = test_read_fixture(file, &n);
        if (!src) continue;
        u8* buf = (u8*)malloc(n);
        for (u32 it = 0; it < 150; ++it) {
            memcpy(buf, src, n);
            CabT c;
            if (!cab_parse(buf, n, &c)) continue;
            // Mutate inside the compressed data (block headers live at each block start).
            LzxBlockRef& b = c.blocks[lz_rand(&rng) % c.block_count];
            u8* p = (u8*)b.data;
            const u32 mode = (u32)(lz_rand(&rng) % 3);
            if (mode == 0) {
                const u32 k = 1 + (u32)(lz_rand(&rng) % 8);
                for (u32 i = 0; i < k; ++i) p[lz_rand(&rng) % b.size] = (u8)lz_rand(&rng);
            } else if (mode == 1) {
                p[lz_rand(&rng) % (b.size < 32 ? b.size : 32)] ^= (u8)(1u << (lz_rand(&rng) % 8));
            } else {
                b.size = (u32)(lz_rand(&rng) % (b.size + 1));      // shrink only: the block stays inside the file
            }
            if (!lz_fuzz_one(&c)) {
                ++crashes;
                printf("  CAB fuzz crash: %s iteration %u\n", file, it);
            }
        }
        free(buf);
        free(src);
    }
    // Noise as LZX frames of every window size and as MSZIP.
    u8 noise[8192];
    for (u32 it = 0; it < 300; ++it) {
        for (u8& x : noise) x = (u8)lz_rand(&rng);
        CabT c = {};
        c.type_compress = it % 8 == 7 ? (u16)LZX_CAB_MSZIP : (u16)(LZX_CAB_LZX | (15 + it % 7) << 8);
        if (c.type_compress == LZX_CAB_MSZIP) { noise[0] = 'C'; noise[1] = 'K'; }
        c.block_count = 2;
        c.blocks[0] = { noise, (u32)(lz_rand(&rng) % 4096), LZX_FRAME };
        c.blocks[1] = { noise + 4096, 4096, (u32)(1 + lz_rand(&rng) % LZX_FRAME) };
        crashes += lz_fuzz_one(&c) ? 0 : 1;
    }
    CHECKF(crashes == 0, "%u CAB decoder crashes", crashes);
}
