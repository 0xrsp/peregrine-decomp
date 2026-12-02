#pragma once
// Brotli decoder (own, RFC 7932; core/brotli.cpp; docs/MANAGED.md §2.9 / open question 6): `pkg --compress Brotli`
// payloads, HTTP-style .br files. Same contract as core/decompress.h: never more than `cap` bytes out, never past
// `n` in, DEC_BAD on corrupt input (what was decoded so far stays in `out`). The whole output is kept in memory,
// so the window (up to 16 MiB) costs nothing extra.
#include "core/decompress.h"

// One Brotli stream (window header, meta-blocks up to ISLAST). Bytes after the last meta-block are ignored;
// `consumed` (may be null) receives the input bytes used.
u8 brotli_decode(const u8* src, u64 n, u64 cap, DecBuf* out, u64* consumed);

// The RFC 7932 static dictionary (122 784 bytes), inflated on first use; null if that failed (out of memory).
const u8* brotli_dictionary();
