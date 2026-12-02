#pragma once
// bzip2 decoder (own, core/bzip2.cpp; docs/MANAGED.md §2.9): Huffman + MTF/RLE2 + inverse BWT + RLE1, block and
// stream CRCs checked. Same contract as core/decompress.h: never more than `cap` bytes out, never past `n` in,
// DEC_BAD on corrupt input with what was decoded so far kept in `out`.
#include "core/decompress.h"

// Standard .bz2: one or more concatenated streams ("BZh1".."BZh9", blocks, end-of-stream + combined CRC). Trailing
// bytes after a complete stream that don't start another stream are ignored. Randomised blocks (written only by
// bzip2 0.9.0 and older) are rejected as DEC_BAD.
u8 bzip2_decode(const u8* src, u64 n, u64 cap, DecBuf* out);

// NSIS variant (NSIS 2.x / 3.x `SetCompressor bzip2`): no "BZh" stream header, a one-byte block signature (0x31,
// 0x17 = end) instead of the 48-bit magics, no block / stream CRCs, no randomised bit, blocks up to 900 000 bytes.
// `consumed` (may be null) receives the input bytes used (rounded up to a whole byte).
u8 bzip2_decode_nsis(const u8* src, u64 n, u64 cap, DecBuf* out, u64* consumed);

// bzip2's CRC-32 (polynomial 0x04C11DB7, MSB-first, not reflected; init ~0, final ~): start with crc = 0.
u32 bz_crc32(u32 crc, const u8* p, u64 n);
