#pragma once
// MSF ("multi-stream file") container of PDB files, version 7.00: a superblock, a block map pointing at the stream
// directory, and per stream a size + a list of blocks (DESIGN.md §6.11). The old 2.00 format (VC++ 6 and older) is
// detected and rejected with a message. Every block index and size read from the file is bounds-checked.
#include "core/types.h"

struct Arena;

constexpr u32 MSF_NIL_STREAM = 0xFFFFFFFFu;     // stream size marking a deleted / nil stream (read as empty)

struct Msf {
    const u8* data; u64 size;   // whole file (mapped by the caller)
    u32 block_size;             // 512 .. 65536, power of two
    u32 block_count;            // blocks that really exist in the file (clipped to the file size)
    u32 stream_count;
    u32* stream_sizes;          // bytes per stream (nil streams: 0)
    u32* stream_first;          // index into `blocks` of each stream's first block
    u32* blocks;                // all stream block lists, concatenated
    mutable u64 copied_bytes;   // cumulative reassembled stream bytes (budget against aliased-block bombs)
};

// Parses the superblock and the stream directory (allocated in `arena`). False with a message for anything that is
// not a readable MSF 7.00 file.
bool msf_open(Msf* m, const u8* data, u64 size, Arena* arena, char* err, u32 err_cap);
bool msf_is_old_format(const u8* data, u64 size);       // "Microsoft C/C++ program database 2.00"

inline u32 msf_stream_size(const Msf* m, u32 stream) { return stream < m->stream_count ? m->stream_sizes[stream] : 0; }

// Contiguous bytes of a stream: a pointer into the file when the blocks are consecutive, else a copy in `arena`.
// Null when the stream doesn't exist, is empty, or a block lies outside the file; *size gets the byte count.
const u8* msf_stream(const Msf* m, u32 stream, Arena* arena, u32* size);
