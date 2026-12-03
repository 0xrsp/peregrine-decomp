#include "dbg/pdb/msf.h"
#include "core/arena.h"
#include <stdio.h>
#include <string.h>

static const char MSF7_MAGIC[32] = "Microsoft C/C++ MSF 7.00\r\n\x1a" "DS\0\0";
static const char MSF2_MAGIC[] = "Microsoft C/C++ program database 2.00\r\n\x1a" "JG";

namespace {
struct SuperBlock {
    char magic[32];
    u32 block_size;
    u32 free_block_map;
    u32 block_count;
    u32 directory_bytes;
    u32 unknown;
    u32 block_map_addr;     // block holding the list of directory blocks
};
}

bool msf_is_old_format(const u8* data, u64 size) {
    return size >= sizeof(MSF2_MAGIC) - 1 && !memcmp(data, MSF2_MAGIC, sizeof(MSF2_MAGIC) - 1);
}

static inline u32 load_u32(const u8* p) {
    u32 v;
    memcpy(&v, p, 4);
    return v;
}

static const u8* block_ptr(const Msf* m, u32 block) {
    return block < m->block_count ? m->data + (u64)block * m->block_size : nullptr;
}

bool msf_open(Msf* m, const u8* data, u64 size, Arena* arena, char* err, u32 err_cap) {
    *m = {};
    if (size >= 4 && !memcmp(data, "BSJB", 4)) {
        snprintf(err, err_cap, "Portable PDB (ECMA-335 metadata, not an MSF 7.00 PDB)");
        return false;
    }
    if (msf_is_old_format(data, size)) {
        snprintf(err, err_cap, "old PDB 2.00 format (VC++ 6 and older) is not supported");
        return false;
    }
    SuperBlock sb;
    if (size < sizeof(sb) || memcmp(data, MSF7_MAGIC, sizeof(MSF7_MAGIC))) {
        snprintf(err, err_cap, "not an MSF 7.00 (PDB) file");
        return false;
    }
    memcpy(&sb, data, sizeof(sb));
    const u32 bs = sb.block_size;
    if (bs < 512 || bs > 65536 || (bs & (bs - 1))) {
        snprintf(err, err_cap, "bad MSF block size %u", bs);
        return false;
    }
    m->data = data;
    m->size = size;
    m->block_size = bs;
    const u64 in_file = size / bs;
    m->block_count = (u32)(sb.block_count < in_file ? sb.block_count : in_file);

    // The block map lists the directory's blocks; the directory itself is a stream spread over them.
    const u32 dir_bytes = sb.directory_bytes;
    const u64 dir_blocks = ((u64)dir_bytes + bs - 1) / bs;
    if (dir_bytes < 4 || dir_bytes > m->size || dir_blocks > m->block_count || dir_blocks * 4 > bs * 64ull) {
        snprintf(err, err_cap, "bad MSF directory size %u", dir_bytes);
        return false;
    }
    // Large directories need more than one block-map block: they are consecutive starting at block_map_addr.
    const u64 map_bytes = dir_blocks * 4;
    const u64 map_off = (u64)sb.block_map_addr * bs;
    if (sb.block_map_addr >= m->block_count || map_off + map_bytes > (u64)m->block_count * bs) {
        snprintf(err, err_cap, "MSF block map outside the file");
        return false;
    }
    u8* dir = (u8*)arena_push(arena, dir_blocks * bs, 16);
    if (!dir) { snprintf(err, err_cap, "out of memory"); return false; }
    for (u64 i = 0; i < dir_blocks; ++i) {
        const u8* src = block_ptr(m, load_u32(data + map_off + i * 4));
        if (!src) { snprintf(err, err_cap, "MSF directory block outside the file"); return false; }
        memcpy(dir + i * bs, src, bs);
    }

    const u32 n = load_u32(dir);
    if ((u64)n * 4 + 4 > dir_bytes) { snprintf(err, err_cap, "bad MSF stream count %u", n); return false; }
    m->stream_count = n;
    m->stream_sizes = arena_push_array<u32>(arena, n + 1);
    m->stream_first = arena_push_array<u32>(arena, n + 1);
    if (!m->stream_sizes || !m->stream_first) { snprintf(err, err_cap, "out of memory"); return false; }
    const u8* sizes = dir + 4;
    const u8* lists = sizes + (u64)n * 4;
    const u64 list_words = (dir_bytes - 4 - (u64)n * 4) / 4;
    u64 total = 0;
    for (u32 s = 0; s < n; ++s) {
        u32 sz = load_u32(sizes + (u64)s * 4);
        if (sz == MSF_NIL_STREAM) sz = 0;
        m->stream_sizes[s] = sz;
        m->stream_first[s] = (u32)(total < 0xFFFFFFFFu ? total : 0xFFFFFFFFu);
        total += ((u64)sz + bs - 1) / bs;
    }
    if (total > list_words) {
        // Truncated directory: keep the streams whose block lists are complete, empty the rest.
        for (u32 s = 0; s < n; ++s) {
            const u64 cnt = ((u64)m->stream_sizes[s] + bs - 1) / bs;
            if ((u64)m->stream_first[s] + cnt > list_words) m->stream_sizes[s] = 0;
        }
        total = list_words;
    }
    m->blocks = arena_push_array<u32>(arena, total + 1);
    if (!m->blocks) { snprintf(err, err_cap, "out of memory"); return false; }
    memcpy(m->blocks, lists, total * 4);
    return true;
}

const u8* msf_stream(const Msf* m, u32 stream, Arena* arena, u32* size) {
    *size = 0;
    if (stream >= m->stream_count) return nullptr;
    const u32 sz = m->stream_sizes[stream];
    if (!sz) return nullptr;
    const u32 bs = m->block_size;
    const u32 count = (u32)(((u64)sz + bs - 1) / bs);
    const u32* list = m->blocks + m->stream_first[stream];
    bool consecutive = true;
    for (u32 i = 0; i < count; ++i) {
        if (list[i] >= m->block_count) return nullptr;
        if (i && list[i] != list[i - 1] + 1) consecutive = false;
    }
    *size = sz;
    if (consecutive) return m->data + (u64)list[0] * bs;
    const u64 scaled = m->size > (~0ull / 4) ? ~0ull : m->size * 4;
    const u64 budget = scaled > 64 * MiB ? scaled : 64 * MiB;
    if (sz > budget || m->copied_bytes > budget - sz) { *size = 0; return nullptr; }
    u8* out = (u8*)arena_push(arena, sz, 16);
    if (!out) { *size = 0; return nullptr; }
    m->copied_bytes += sz;
    for (u32 i = 0; i < count; ++i) {
        const u32 take = i + 1 < count ? bs : sz - i * bs;
        memcpy(out + (u64)i * bs, m->data + (u64)list[i] * bs, take);
    }
    return out;
}
