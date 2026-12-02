#pragma once
// Fast, zero-allocation LZ4 raw block compressor and bounds-checked decompressor (DESIGN.md §12).
// Used by the GUI decompile pool to compress compact C-text chunks (~4-6x ratio, >3 GB/s decode).
#include "core/types.h"

// Worst-case compressed size for `src_len` bytes, or 0 if `src_len` exceeds the max block size.
u32 lz4_compress_bound(u32 src_len);

// Compresses `src[0, src_len)` into `dst[0, dst_cap)` in standard LZ4 raw block format.
// Returns the compressed byte count (> 0), or 0 if `src_len == 0` or the output would exceed `dst_cap`.
u32 lz4_compress(const u8* src, u32 src_len, u8* dst, u32 dst_cap);

// Decompresses an LZ4 raw block `src[0, src_len)` into `dst[0, dst_len)`.
// Strictly bounds-checked against both `src_len` and `dst_len`; returns true iff decoding consumes
// all of `src` and produces exactly `dst_len` bytes.
bool lz4_decompress(const u8* src, u32 src_len, u8* dst, u32 dst_len);
