#pragma once
// Cabinet (CAB) decompressors (own, core/lzx.cpp; docs/MANAGED.md §2.9, §3.11): LZX (window 2^15..2^21) and MSZIP
// ("CK" + deflate per block with 32 KiB of history across blocks). Both work per CFDATA block ("frame", at most
// 32 KiB out), in folder order, so a CAB / MSI reader can stream a folder; cab_folder_decode() does a whole folder.
// Same contract as core/decompress.h: never past `n` in or `out_len` / `cap` out; corrupt input gives DEC_BAD and
// the decoder stays failed until the next reset (the folder's later blocks depend on the broken state).
#include "core/decompress.h"

constexpr u32 LZX_FRAME = 32768;            // max uncompressed bytes per CFDATA block

// CFFOLDER.typeCompress: low 4 bits = method, bits 8..12 = LZX window bits / Quantum level.
enum LzxCabMethod : u8 { LZX_CAB_NONE = 0, LZX_CAB_MSZIP = 1, LZX_CAB_QUANTUM = 2, LZX_CAB_LZX = 3 };

// ---- LZX ----

struct LzxDec;                              // opaque: window (2^window_bits bytes) + trees + block state

LzxDec* lzx_create(u32 window_bits);        // 15..21; null if out of range or out of memory
void lzx_destroy(LzxDec* d);
void lzx_reset(LzxDec* d);                  // start of a new stream (CAB: every folder starts one)
// Decodes the next frame: `src` = the compressed bytes of one CFDATA block, `out_len` (1..LZX_FRAME) = its
// uncompressed size. The E8 call translation of the stream header is undone on `dst`.
u8 lzx_decode_frame(LzxDec* d, const u8* src, u32 n, u8* dst, u32 out_len);

// ---- MSZIP ----

struct LzxMszip {
    DecBuf hist;                            // last <= 32 KiB of output (+ room for one block while decoding)
    bool failed;
};

void mszip_init(LzxMszip* m);               // zeroed state, no allocation until the first block
void mszip_reset(LzxMszip* m);              // new folder: history cleared
void mszip_free(LzxMszip* m);
// One CFDATA block: "CK" + a deflate stream ending in a final block, which may refer to the previous blocks' output.
u8 mszip_decode_block(LzxMszip* m, const u8* src, u32 n, u8* dst, u32 out_len);

// ---- whole folder ----

struct LzxBlockRef {
    const u8* data;                         // CFDATA payload (after the header and per-block reserve)
    u32 size;                               // cbData
    u32 out_size;                           // cbUncomp
};

// Decodes the CFDATA blocks of one folder in order into `out` (at most `cap` bytes). `type_compress` is the raw
// CFFOLDER field: none / MSZIP / LZX; Quantum and unknown methods give DEC_BAD without decoding.
u8 cab_folder_decode(u16 type_compress, const LzxBlockRef* blocks, u32 count, u64 cap, DecBuf* out);
