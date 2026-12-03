#pragma once
// Fast, self-contained RFC 1951 raw Deflate encoder paired with core/inflate.cpp (DESIGN.md §12).
// Used by app/decomp_text.cpp to compress columnar pseudo-C chunks (~6x ratio on libcef.dll, zero external deps).
#include "core/types.h"
#include "core/vec.h"

struct DeflateState;

// Reusable scratch state (hash chains + token buffer) so compressing many chunks performs zero heap allocations
// per chunk and zero hash-table memsets between chunks. Release with deflate_state_free.
DeflateState* deflate_state_new();
void deflate_state_free(DeflateState* st);

// Compresses `src[0, src_len)` into standard RFC 1951 raw Deflate format, writing into `dst` (which is overwritten).
// `level`: 1 (fast) .. 6 (high ratio); default 4 (~60-100 MB/s, within ~3-5% of zlib-6 on C text).
// `st` may be null (uses a temporary state). Returns true iff compression succeeded and wrote output into `dst`.
bool deflate_raw(const u8* src, u32 src_len, Vec<u8>* dst, u32 level = 4, DeflateState* st = nullptr);
