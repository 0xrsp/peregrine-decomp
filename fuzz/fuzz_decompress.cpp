// libFuzzer harness: all decompressors (inflate, zlib, gzip, bzip2, brotli, lz4, lzx, efi/tiano, lzma/zstd).
#include "core/brotli.h"
#include "core/bzip2.h"
#include "core/decompress.h"
#include "core/lz4.h"
#include "core/lzx.h"
#include <stdlib.h>

namespace {
constexpr u64 FUZZ_DEC_CAP = 4 * MiB;

LzxDec* get_lzx(u32 window_bits) {
    static LzxDec* s_lzx[7] = {};
    const u32 idx = window_bits - 15u;
    if (idx >= 7u) return nullptr;
    if (!s_lzx[idx]) s_lzx[idx] = lzx_create(window_bits);
    if (s_lzx[idx]) lzx_reset(s_lzx[idx]);
    return s_lzx[idx];
}
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const u8* data, size_t size) {
    if (!data || size < 2) return 0;

    const u8 sel = data[0] % 9u;
    const u8 sub = data[0] / 9u;
    const u8* src = data + 1;
    const u64 n = (u64)(size - 1);

    DecBuf out = {};
    u64 consumed = 0;

    switch (sel) {
    case 0:
        (void)inflate_raw(src, n, FUZZ_DEC_CAP, &out, &consumed);
        break;
    case 1:
        (void)zlib_decode(src, n, FUZZ_DEC_CAP, &out);
        break;
    case 2:
        (void)gzip_decode(src, n, FUZZ_DEC_CAP, &out);
        break;
    case 3:
        if (sub & 1u) {
            (void)bzip2_decode_nsis(src, n, FUZZ_DEC_CAP, &out, &consumed);
        } else {
            (void)bzip2_decode(src, n, FUZZ_DEC_CAP, &out);
        }
        break;
    case 4:
        (void)brotli_decode(src, n, FUZZ_DEC_CAP, &out, &consumed);
        break;
    case 5:
        if (n >= 2 && n - 2 <= 0xFFFFFFFFu) {
            const u32 out_len = (u32)src[0] | ((u32)src[1] << 8);
            u8* dst = (u8*)malloc(out_len ? (size_t)out_len : 1u);
            if (dst) {
                (void)lz4_decompress(src + 2, (u32)(n - 2), dst, out_len);
                free(dst);
            }
        }
        break;
    case 6:
        if (n >= 2 && n - 2 <= 0xFFFFFFFFu) {
            const u32 wbits = 15u + (u32)(sub % 7u);
            const u32 out_len = (((u32)src[0] | ((u32)src[1] << 8)) % LZX_FRAME) + 1u;
            LzxDec* d = get_lzx(wbits);
            u8* dst = d ? (u8*)malloc((size_t)out_len) : nullptr;
            if (dst) {
                (void)lzx_decode_frame(d, src + 2, (u32)(n - 2), dst, out_len);
                free(dst);
            }
        }
        break;
    case 7:
        (void)efi_decompress(src, n, (sub & 1u) != 0, FUZZ_DEC_CAP, &out);
        break;
    case 8:
        if (sub & 1u) {
            (void)lzma_alone_decode(src, n, FUZZ_DEC_CAP, &out);
        } else {
            (void)zstd_decode(src, n, FUZZ_DEC_CAP, &out);
        }
        break;
    default:
        break;
    }

    dec_free(&out);
    return 0;
}
