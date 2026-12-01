#pragma once
// Format-neutral loaded image: what a loader (PE now, ELF later) produces. Read-only after load.
// Names point into `mem` or the program arena (they become string-pool offsets with the database, PLAN.md §6.2).
#include "core/types.h"

struct Arena;

enum Arch : u8 { ARCH_NONE, ARCH_X86, ARCH_X64 };

enum SegFlags : u32 {
    SEG_READ = 1, SEG_WRITE = 2, SEG_EXEC = 4,
    SEG_CODE = 8, SEG_IDATA = 16, SEG_UDATA = 32,
};

struct Segment {
    Rva rva; u32 vsize;             // in memory
    u32 file_off, file_size;        // on disk; file_size < vsize means a zero-filled tail
    u32 flags;                      // SegFlags
    char name[12];                  // NUL-terminated (PE names are up to 8 chars)
};

struct Import {
    Rva iat;                        // IAT slot the loader fills with the function address
    const char* dll;
    const char* name;               // null for ordinal-only imports
    u16 ordinal;                    // hint for named imports
    u8 by_ordinal;
};

struct Export {
    Rva rva;                        // RVA_NONE for forwarders
    const char* name;               // null for ordinal-only exports
    const char* forward;            // "DLL.Function" or null
    u16 ordinal;
};

struct Image {
    const u8* file; u64 file_size;  // mapped input
    u8* mem; u32 mem_size;          // laid out as the Windows loader maps it (zero-filled, VirtualAlloc)
    u64 base;                       // preferred image base
    Rva entry;                      // RVA_NONE when there is none (e.g. resource DLL)
    Arch arch;
    bool is_dll;
    u16 subsystem;
    u32 timestamp;

    Segment* segs; u32 seg_count;
    Import* imports; u32 import_count;
    Export* exports; u32 export_count;

    char warnings[512];             // non-fatal problems found while loading ("; "-separated)
};

// Loads a PE32 / PE32+ file. Returns false with a message in `err` when it isn't a loadable PE.
bool pe_load(Image* img, Arena* arena, const u8* data, u64 size, char* err, u32 err_cap);
void image_free(Image* img);       // releases `mem` (the rest lives in the arena)

const char* arch_name(Arch a);
const Segment* image_segment_at(const Image* img, Rva rva);    // null if outside every segment
inline bool image_contains(const Image* img, Rva rva) { return rva < img->mem_size; }
