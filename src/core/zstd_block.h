#pragma once
// Single-block Zstd compression/decompression with reusable contexts (wraps vendored third_party/zstd).
// Keeps third_party/zstd/zstd.h isolated inside peregrine_core so app/ callers never include zstd.h directly.
#include "core/types.h"
#include "core/vec.h"

struct ZstdBlockC;
struct ZstdBlockD;

// Reusable Zstd compression/decompression contexts (one per worker thread; zero per-block heap allocations).
ZstdBlockC* zstd_block_c_new();
void zstd_block_c_free(ZstdBlockC* st);

ZstdBlockD* zstd_block_d_new();
void zstd_block_d_free(ZstdBlockD* st);

// Compresses `src[0, src_len)` as a single Zstd frame (without xxHash checksum) into `dst` (which is overwritten).
// `st` may be null (allocates a temporary context). Returns true iff compression succeeded and wrote into `dst`.
bool zstd_block_compress(const u8* src, u32 src_len, Vec<u8>* dst, int level = 3, ZstdBlockC* st = nullptr);

// Decompresses a single Zstd frame `src[0, src_len)` directly into `dst[0, dst_cap)` (zero heap allocations when
// `st != nullptr`). Returns true iff decompression succeeded; writes decoded byte count into `*out_n` if non-null.
bool zstd_block_decompress_fixed(const u8* src, u32 src_len, u8* dst, u32 dst_cap, u32* out_n = nullptr,
                                 ZstdBlockD* st = nullptr);
