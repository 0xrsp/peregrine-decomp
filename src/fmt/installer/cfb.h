#pragma once
// Compound File Binary reader (MS-CFB; docs/MANAGED.md §3.11): the container of MSI / MSM / MSP / MST files (and
// Office 97-2003 documents). Header, FAT (through the DIFAT), mini FAT, mini stream, directory red-black trees walked
// iteratively. 512-byte (v3) and 4096-byte (v4) sectors. Every chain is capped by the sector count (cycles end with a
// warning), every index is range-checked, so a malformed file degrades instead of crashing or hanging.
#include "core/types.h"

struct Arena;

constexpr u32 CFB_NONE = 0xFFFFFFFFu;           // NOSTREAM / no entry
constexpr u32 CFB_MAX_DEPTH = 32;               // nested storages

enum CfbType : u8 { CFB_EMPTY = 0, CFB_STORAGE = 1, CFB_STREAM = 2, CFB_ROOT = 5 };

struct CfbEntry {
    u16 name[32];               // UTF-16 as stored (MSI names are packed, fmt/installer/msi.h)
    u8 name_len;                // characters without the terminating NUL
    u8 type;                    // CfbType
    u8 depth;                   // 0 = root, 1 = its children ...
    u8 reachable;               // found by the tree walk (unreachable entries are listed nowhere)
    u32 left, right, child;     // red-black tree links (CFB_NONE)
    u32 parent;                 // the storage this entry is in (CFB_NONE for the root / unreachable)
    u32 start;                  // first sector (mini sector for small streams)
    u64 size;                   // stream size (v3: low 32 bits)
    u8 clsid[16];
};

struct CfbFile {
    const u8* data; u64 size;
    u16 major;                  // 3 or 4
    u32 sector_size;            // 512 / 4096
    u32 sector_shift;
    u32 mini_cutoff;            // streams below this size live in the mini stream (4096)
    u32 sector_count;           // sectors after the header that start inside the file
    const u32* fat; u32 fat_count;
    const u32* minifat; u32 minifat_count;
    const u8* ministream; u64 ministream_size;
    CfbEntry* entries; u32 entry_count;
    u32* order; u32 order_count;    // reachable entries: each storage's children in tree order, storages expanded after
    mutable u64 copy_used;          // cumulative bytes copied for non-contiguous / mini chains
    char warnings[256];
};

bool cfb_detect(const u8* d, u64 n);
// Parses the header, FAT, mini FAT, mini stream and directory (memory from `arena`). False only when the header is
// unusable; damaged chains / trees give warnings.
bool cfb_open(const u8* d, u64 n, Arena* arena, CfbFile* out, char* err, u32 err_cap);
// Bytes of stream entry `index` (at most `cap`): a pointer into the file when the chain is contiguous, else a copy in
// `arena`. A chain shorter than the stream size gives the bytes it has and `*truncated` (may be null) = true.
bool cfb_stream(const CfbFile* f, u32 index, Arena* arena, u64 cap, const u8** out, u64* out_size, bool* truncated);
// Child of storage `parent` whose UTF-16 name equals `name` (exact), CFB_NONE when none.
u32 cfb_find_child(const CfbFile* f, u32 parent, const u16* name, u32 len);
// The stored UTF-16 name as UTF-8 (unpaired surrogates as U+FFFD). Returns the length.
u32 cfb_name_utf8(const CfbEntry* e, char* out, u32 cap);
// A storage (or the root) and everything below it as a standalone compound file (v3, 512-byte sectors) in `arena`;
// the storage's CLSID becomes the root CLSID. Null when the streams exceed `cap` bytes or a stream can't be read.
u8* cfb_build_storage(const CfbFile* f, u32 storage, Arena* arena, u64 cap, u64* out_size);
