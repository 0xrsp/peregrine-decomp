#pragma once
// Decompressors for containers and firmware (DESIGN.md §4): inflate (raw deflate / zlib / gzip) and the EFI / Tiano
// decompressor are our own (inflate.cpp, tiano.cpp); LZMA / LZMA2 and zstd wrap the vendored decoders
// (decompress.cpp). Every input is untrusted: decoders never write more than `cap` bytes, never read past `n`, and
// return DEC_BAD instead of crashing or looping on corrupt data.
#include "core/types.h"

enum DecStatus : u8 {
    DEC_OK,
    DEC_LIMIT,          // output would exceed `cap` (the first `cap` bytes are returned)
    DEC_BAD,            // corrupt / truncated input or failed checksum (what was decoded so far is returned)
    DEC_NOMEM,
};
const char* dec_status_name(u8 status);

// Decoded bytes in one heap block (realloc'd while decoding); release with dec_free.
struct DecBuf {
    u8* data;
    u64 size;
    u64 cap;            // allocated bytes
};
void dec_free(DecBuf* b);

constexpr u64 DEC_DEFAULT_CAP = 256 * MiB;

// Raw deflate (RFC 1951). `consumed` (may be null) receives the input bytes used, rounded up to a whole byte.
u8 inflate_raw(const u8* src, u64 n, u64 cap, DecBuf* out, u64* consumed);
// Raw deflate into a caller-owned fixed buffer (zero heap allocations). Returns DEC_OK on exact/bounded decode.
u8 inflate_raw_fixed(const u8* src, u64 n, u8* dst, u64 cap, u64* out_n);
// Raw deflate appended to `out`: its existing bytes are history that back-references may reach (CAB MSZIP).
// `cap` bounds out->size as a whole.
u8 inflate_raw_append(const u8* src, u64 n, u64 cap, DecBuf* out, u64* consumed);
// zlib (RFC 1950): header, deflate, Adler-32 check. Preset dictionaries are rejected.
u8 zlib_decode(const u8* src, u64 n, u64 cap, DecBuf* out);
// gzip (RFC 1952): one or more concatenated members, CRC-32 + size checks.
u8 gzip_decode(const u8* src, u64 n, u64 cap, DecBuf* out);

// LZMA "alone" stream: 5 property bytes + u64 unpacked size (all ones = unknown, end marker) + data. This is the
// layout of UEFI LZMA GUID-defined sections and .lzma files.
u8 lzma_alone_decode(const u8* src, u64 n, u64 cap, DecBuf* out);
// Raw LZMA data with separate 5 property bytes (zip method 14); unpacked = ~0ull when unknown.
u8 lzma_raw_decode(const u8 props[5], const u8* src, u64 n, u64 unpacked, u64 cap, DecBuf* out);
// LZMA2 chunks with the one dictionary-size property byte (xz / 7z filter property).
u8 lzma2_decode(u8 prop, const u8* src, u64 n, u64 cap, DecBuf* out);
// zstd: one or more frames (skippable frames are skipped). The window is limited to 128 MiB.
u8 zstd_decode(const u8* src, u64 n, u64 cap, DecBuf* out);
// Single-shot zstd decode for trusted/known-size streams (e.g. build-time RT_RCDATA without Frame_Content_Size).
// Allocates exact_size once and fails with DEC_BAD unless the decoded byte count equals exact_size.
u8 zstd_decode_exact(const u8* src, u64 n, u64 exact_size, DecBuf* out);

// UEFI "EFI Compression Algorithm" (tiano = false, 4-bit position set) and the Tiano variant (tiano = true, 5 bits):
// 8-byte header (compressed size, original size) + LZ77 / Huffman blocks.
u8 efi_decompress(const u8* src, u64 n, bool tiano, u64 cap, DecBuf* out);
// Original size from the 8-byte header, false if the header is truncated or inconsistent with n.
bool efi_decompress_info(const u8* src, u64 n, u32* orig_size);

u32 crc32_ieee(u32 crc, const u8* p, u64 n);    // zlib / gzip / UEFI CRC-32; start with crc = 0
u32 adler32(u32 adler, const u8* p, u64 n);     // start with adler = 1

// Output helpers shared by the decoders (decompress.cpp).
bool dec_reserve(DecBuf* b, u64 want, u64 cap);    // grows to hold `want` bytes (want <= cap)
