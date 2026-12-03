// Shared output buffer helpers, checksums, and the wrappers around the vendored LZMA SDK and zstd decoders.
#include "core/decompress.h"
#include <LzmaDec.h>
#include <Lzma2Dec.h>
#include <zstd.h>
#include <stdlib.h>
#include <string.h>

const char* dec_status_name(u8 status) {
    switch (status) {
        case DEC_OK: return "ok";
        case DEC_LIMIT: return "output limit reached";
        case DEC_BAD: return "corrupt data";
        case DEC_NOMEM: return "out of memory";
        default: return "?";
    }
}

void dec_free(DecBuf* b) {
    free(b->data);
    *b = {};
}

bool dec_reserve(DecBuf* b, u64 want, u64 cap) {
    if (want <= b->cap) return true;
    if (want > cap) return false;
    u64 n = b->cap ? b->cap * 2 : 4096;
    if (n < want) n = want;
    if (n > cap) n = cap;
    if (n > (u64)SIZE_MAX) return false;
    u8* p = (u8*)realloc(b->data, (size_t)n);
    if (!p) return false;
    b->data = p;
    b->cap = n;
    return true;
}

// ---- checksums ----

namespace {
// Slicing-by-8: s[k][i] = CRC of byte i followed by k zero bytes (8 bytes per step; zip members are checked whole).
struct Crc32Table {
    u32 s[8][256];
    constexpr Crc32Table() : s() {
        for (u32 i = 0; i < 256; ++i) {
            u32 c = i;
            for (int k = 0; k < 8; ++k) c = (c & 1) ? 0xEDB88320u ^ (c >> 1) : c >> 1;
            s[0][i] = c;
        }
        for (u32 i = 0; i < 256; ++i)
            for (u32 k = 1; k < 8; ++k) s[k][i] = s[0][s[k - 1][i] & 0xFF] ^ (s[k - 1][i] >> 8);
    }
};
}  // namespace
static constexpr Crc32Table CRC32;

u32 crc32_ieee(u32 crc, const u8* p, u64 n) {
    crc = ~crc;
    for (; n >= 8; n -= 8, p += 8) {
        u32 lo, hi;
        memcpy(&lo, p, 4);
        memcpy(&hi, p + 4, 4);
        lo ^= crc;
        crc = CRC32.s[7][lo & 0xFF] ^ CRC32.s[6][(lo >> 8) & 0xFF] ^ CRC32.s[5][(lo >> 16) & 0xFF] ^ CRC32.s[4][lo >> 24] ^
              CRC32.s[3][hi & 0xFF] ^ CRC32.s[2][(hi >> 8) & 0xFF] ^ CRC32.s[1][(hi >> 16) & 0xFF] ^ CRC32.s[0][hi >> 24];
    }
    for (; n; --n, ++p) crc = CRC32.s[0][(crc ^ *p) & 0xFF] ^ (crc >> 8);
    return ~crc;
}

u32 adler32(u32 adler, const u8* p, u64 n) {
    u32 a = adler & 0xFFFF, b = adler >> 16;
    while (n) {
        const u64 k = n < 5552 ? n : 5552;          // largest run without u32 overflow
        for (u64 i = 0; i < k; ++i) {
            a += p[i];
            b += a;
        }
        a %= 65521;
        b %= 65521;
        p += k;
        n -= k;
    }
    return (b << 16) | a;
}

// ---- LZMA / LZMA2 (LZMA SDK) ----

static void* sz_alloc(ISzAllocPtr, size_t size) { return malloc(size); }
static void sz_free(ISzAllocPtr, void* p) { free(p); }
static const ISzAlloc SZ_ALLOC = { sz_alloc, sz_free };

// Decodes into a linear dictionary that is the output buffer itself (grown between calls, never wrapped), so no
// dictionary of the size claimed by the (untrusted) properties is ever allocated.
template <class Dec, class DecodeFn>
static u8 lzma_loop(Dec* d, CLzmaDec* lz, DecodeFn decode_fn, const u8* src, u64 n, u64 unpacked, u64 cap,
                    DecBuf* out) {
    const bool known = unpacked != ~0ull;
    const u64 limit = known && unpacked < cap ? unpacked : cap;
    u64 pos = 0;
    for (;;) {
        if (lz->dicPos == out->cap) {
            if (out->cap >= limit) return known && unpacked <= cap ? DEC_OK : DEC_LIMIT;
            u64 want = out->cap ? (out->cap > limit / 2 ? limit : out->cap * 2) : (limit < 64 * KiB ? limit : 64 * KiB);
            if (want > limit) want = limit;
            if (!dec_reserve(out, want, limit)) return DEC_NOMEM;
            lz->dic = out->data;
            lz->dicBufSize = (SizeT)out->cap;
        }
        SizeT in_len = (SizeT)(n - pos);
        ELzmaStatus status = LZMA_STATUS_NOT_SPECIFIED;
        const SizeT before = lz->dicPos;
        const SRes r = decode_fn(d, (SizeT)out->cap, src + pos, &in_len,
                                 known && out->cap >= unpacked ? LZMA_FINISH_END : LZMA_FINISH_ANY, &status);
        pos += in_len;
        out->size = lz->dicPos;
        if (r != SZ_OK) return r == SZ_ERROR_MEM ? DEC_NOMEM : DEC_BAD;
        if (status == LZMA_STATUS_FINISHED_WITH_MARK) return known && out->size != unpacked ? DEC_BAD : DEC_OK;
        if (known && out->size == unpacked) return DEC_OK;
        if (status == LZMA_STATUS_NEEDS_MORE_INPUT || (pos >= n && lz->dicPos == before)) return DEC_BAD;
        if (in_len == 0 && lz->dicPos == before) return DEC_BAD;     // no progress
    }
}

static SRes lzma_dec_fn(CLzmaDec* d, SizeT limit, const Byte* src, SizeT* len, ELzmaFinishMode fm, ELzmaStatus* st) {
    return LzmaDec_DecodeToDic(d, limit, src, len, fm, st);
}
static SRes lzma2_dec_fn(CLzma2Dec* d, SizeT limit, const Byte* src, SizeT* len, ELzmaFinishMode fm, ELzmaStatus* st) {
    return Lzma2Dec_DecodeToDic(d, limit, src, len, fm, st);
}

u8 lzma_raw_decode(const u8 props[5], const u8* src, u64 n, u64 unpacked, u64 cap, DecBuf* out) {
    *out = {};
    CLzmaDec d;
    LzmaDec_CONSTRUCT(&d);
    const SRes r = LzmaDec_AllocateProbs(&d, props, LZMA_PROPS_SIZE, &SZ_ALLOC);
    if (r != SZ_OK) return r == SZ_ERROR_MEM ? DEC_NOMEM : DEC_BAD;
    LzmaDec_Init(&d);
    d.dic = nullptr;
    d.dicBufSize = 0;
    const u8 st = lzma_loop(&d, &d, lzma_dec_fn, src, n, unpacked, cap, out);
    LzmaDec_FreeProbs(&d, &SZ_ALLOC);
    return st;
}

u8 lzma_alone_decode(const u8* src, u64 n, u64 cap, DecBuf* out) {
    *out = {};
    if (n < 13) return DEC_BAD;
    u64 unpacked = 0;
    memcpy(&unpacked, src + 5, 8);
    return lzma_raw_decode(src, src + 13, n - 13, unpacked, cap, out);
}

u8 lzma2_decode(u8 prop, const u8* src, u64 n, u64 cap, DecBuf* out) {
    *out = {};
    CLzma2Dec d;
    Lzma2Dec_CONSTRUCT(&d);
    const SRes r = Lzma2Dec_AllocateProbs(&d, prop, &SZ_ALLOC);
    if (r != SZ_OK) return r == SZ_ERROR_MEM ? DEC_NOMEM : DEC_BAD;
    Lzma2Dec_Init(&d);
    d.decoder.dic = nullptr;
    d.decoder.dicBufSize = 0;
    const u8 st = lzma_loop(&d, &d.decoder, lzma2_dec_fn, src, n, ~0ull, cap, out);
    Lzma2Dec_FreeProbs(&d, &SZ_ALLOC);
    return st;
}

// ---- zstd ----

u8 zstd_decode_exact(const u8* src, u64 n, u64 exact_size, DecBuf* out) {
    *out = {};
    if (!src || !n) return DEC_BAD;
    const u64 alloc_sz = exact_size ? exact_size : 1;
    if (!dec_reserve(out, alloc_sz, alloc_sz)) return DEC_NOMEM;
    ZSTD_DCtx* z = ZSTD_createDCtx();
    if (!z) {
        dec_free(out);
        return DEC_NOMEM;
    }
    ZSTD_DCtx_setParameter(z, ZSTD_d_windowLogMax, 27);
    const size_t r = ZSTD_decompressDCtx(z, out->data, (size_t)exact_size, src, (size_t)n);
    ZSTD_freeDCtx(z);
    if (ZSTD_isError(r)) {
        const u8 st = ZSTD_getErrorCode(r) == ZSTD_error_memory_allocation ? DEC_NOMEM : DEC_BAD;
        dec_free(out);
        return st;
    }
    if ((u64)r != exact_size) {
        dec_free(out);
        return DEC_BAD;
    }
    out->size = exact_size;
    return DEC_OK;
}

u8 zstd_decode(const u8* src, u64 n, u64 cap, DecBuf* out) {
    *out = {};
    ZSTD_DCtx* z = ZSTD_createDCtx();
    if (!z) return DEC_NOMEM;
    ZSTD_DCtx_setParameter(z, ZSTD_d_windowLogMax, 27);
    if (src && n > 0) {
        const unsigned long long fcs = ZSTD_getFrameContentSize(src, (size_t)n);
        if (fcs != ZSTD_CONTENTSIZE_UNKNOWN && fcs != ZSTD_CONTENTSIZE_ERROR && fcs <= cap) {
            const u64 bomb_limit = n > (1ull << 50) ? cap : (n * 32ull > 4 * MiB ? n * 32ull : 4 * MiB);
            if (fcs <= bomb_limit) {
                const size_t frame_n = ZSTD_findFrameCompressedSize(src, (size_t)n);
                if (!ZSTD_isError(frame_n) && frame_n == (size_t)n) {
                    const u64 alloc_sz = fcs ? (u64)fcs : 1;
                    const u64 alloc_cap = alloc_sz > cap ? alloc_sz : cap;
                    if (!dec_reserve(out, alloc_sz, alloc_cap)) {
                        ZSTD_freeDCtx(z);
                        return DEC_NOMEM;
                    }
                    const size_t r = ZSTD_decompressDCtx(z, out->data, (size_t)fcs, src, (size_t)n);
                    ZSTD_freeDCtx(z);
                    if (!ZSTD_isError(r) && r == (size_t)fcs) {
                        out->size = (u64)fcs;
                        return DEC_OK;
                    }
                    dec_free(out);
                    return ZSTD_isError(r) && ZSTD_getErrorCode(r) == ZSTD_error_memory_allocation ? DEC_NOMEM : DEC_BAD;
                }
            }
        }
    }
    ZSTD_inBuffer in = { src, (size_t)n, 0 };
    u8 st = DEC_OK;
    size_t ret = 1;
    for (;;) {
        if (out->size == out->cap) {
            if (out->cap >= cap) {
                if (in.pos == in.size && ret == 0) break;
                // Give zstd one zero-space probe to finish empty/skippable frames or report corrupt headers when cap == 0.
                ZSTD_outBuffer o = { out->data, (size_t)out->cap, (size_t)out->size };
                const size_t in_before = in.pos;
                ret = ZSTD_decompressStream(z, &o, &in);
                if (ZSTD_isError(ret)) {
                    st = ZSTD_getErrorCode(ret) == ZSTD_error_memory_allocation ? DEC_NOMEM : DEC_BAD;
                    break;
                }
                if (in.pos == in.size && ret == 0) break;
                if (in.pos > in_before) continue;
                st = DEC_LIMIT;
                break;
            }
            if (!dec_reserve(out, out->cap ? out->cap * 2 : 64 * KiB, cap) &&
                !dec_reserve(out, cap, cap)) { st = DEC_NOMEM; break; }
        }
        ZSTD_outBuffer o = { out->data, (size_t)out->cap, (size_t)out->size };
        const size_t in_before = in.pos, out_before = o.pos;
        ret = ZSTD_decompressStream(z, &o, &in);
        out->size = o.pos;
        if (ZSTD_isError(ret)) {
            st = ZSTD_getErrorCode(ret) == ZSTD_error_memory_allocation ? DEC_NOMEM : DEC_BAD;
            break;
        }
        if (in.pos == in.size && ret == 0) break;                       // all frames complete
        if (in.pos == in_before && o.pos == out_before && o.pos < o.size) { st = DEC_BAD; break; }   // truncated
    }
    ZSTD_freeDCtx(z);
    return st;
}
