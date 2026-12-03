// Single-block Zstd compression/decompression wrapping vendored third_party/zstd.
#include "core/zstd_block.h"
#include <zstd.h>
#include <stdlib.h>

struct ZstdBlockC {
    ZSTD_CCtx* cctx;
};

struct ZstdBlockD {
    ZSTD_DCtx* dctx;
};

ZstdBlockC* zstd_block_c_new() {
    ZSTD_CCtx* cctx = ZSTD_createCCtx();
    if (!cctx) return nullptr;
    ZstdBlockC* st = (ZstdBlockC*)malloc(sizeof(ZstdBlockC));
    if (!st) {
        ZSTD_freeCCtx(cctx);
        return nullptr;
    }
    st->cctx = cctx;
    return st;
}

void zstd_block_c_free(ZstdBlockC* st) {
    if (!st) return;
    ZSTD_freeCCtx(st->cctx);
    free(st);
}

ZstdBlockD* zstd_block_d_new() {
    ZSTD_DCtx* dctx = ZSTD_createDCtx();
    if (!dctx) return nullptr;
    ZstdBlockD* st = (ZstdBlockD*)malloc(sizeof(ZstdBlockD));
    if (!st) {
        ZSTD_freeDCtx(dctx);
        return nullptr;
    }
    st->dctx = dctx;
    return st;
}

void zstd_block_d_free(ZstdBlockD* st) {
    if (!st) return;
    ZSTD_freeDCtx(st->dctx);
    free(st);
}

bool zstd_block_compress(const u8* src, u32 src_len, Vec<u8>* dst, int level, ZstdBlockC* st) {
    if (!dst || (!src && src_len)) return false;
    dst->count = 0;
    const size_t bound = ZSTD_compressBound(src_len);
    if (ZSTD_isError(bound) || bound >= 0x7FFFFFFFull) return false;
    if (!vec_reserve(dst, (u32)bound)) return false;

    ZSTD_CCtx* cctx = st ? st->cctx : ZSTD_createCCtx();
    if (!cctx) return false;

    // Skip frame content checksum (chunks live in RAM; saves xxHash CPU on both encode and decode).
    bool ok = !ZSTD_isError(ZSTD_CCtx_setParameter(cctx, ZSTD_c_compressionLevel, level)) &&
              !ZSTD_isError(ZSTD_CCtx_setParameter(cctx, ZSTD_c_checksumFlag, 0));
    if (ok) {
        const void* in = src_len ? (const void*)src : (const void*)"";
        const size_t r = ZSTD_compress2(cctx, dst->data, dst->cap, in, src_len);
        if (!ZSTD_isError(r) && r <= dst->cap) {
            dst->count = (u32)r;
        } else {
            ok = false;
        }
    }
    if (!st) ZSTD_freeCCtx(cctx);
    return ok;
}

bool zstd_block_decompress_fixed(const u8* src, u32 src_len, u8* dst, u32 dst_cap, u32* out_n, ZstdBlockD* st) {
    if (out_n) *out_n = 0;
    if (!src || !src_len || (!dst && dst_cap)) return false;

    ZSTD_DCtx* dctx = st ? st->dctx : ZSTD_createDCtx();
    if (!dctx) return false;

    u8 dummy = 0;
    void* out = dst_cap ? (void*)dst : (void*)&dummy;
    const size_t r = ZSTD_decompressDCtx(dctx, out, dst_cap, src, src_len);
    const bool ok = !ZSTD_isError(r) && r <= dst_cap;
    if (ok && out_n) *out_n = (u32)r;
    if (!st) ZSTD_freeDCtx(dctx);
    return ok;
}
