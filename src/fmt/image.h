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
    u8 delayed;                     // from the delay-load directory (the slot holds a stub until first call)
};

struct Export {
    Rva rva;                        // RVA_NONE for forwarders
    const char* name;               // null for ordinal-only exports
    const char* forward;            // "DLL.Function" or null
    u16 ordinal;
};

// x64 exception directory entry (.pdata). Chained entries (UNW_FLAG_CHAININFO) describe a chunk of the function
// whose primary entry starts at `root`; for primary entries root == begin.
struct RtFunc {
    Rva begin, end;                 // [begin, end)
    Rva unwind;                     // UNWIND_INFO
    Rva root;
};

struct DebugInfo {                  // CodeView RSDS record (PDB identity)
    bool present;
    u8 guid[16];
    u32 age;
    char pdb_path[260];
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
    Import* imports; u32 import_count;      // normal imports first, then delay-load imports
    Export* exports; u32 export_count;
    RtFunc* rtfuncs; u32 rtfunc_count;      // sorted by begin
    Rva* relocs; u32 reloc_count;           // sorted sites of absolute pointers (DIR64 / HIGHLOW)
    Rva* tls_callbacks; u32 tls_count;
    Rva* guard_funcs; u32 guard_count;      // load config: CFG valid call targets
    Rva* seh_handlers; u32 seh_count;       // load config (x86): SafeSEH handlers
    Rva security_cookie;                    // load config, RVA_NONE if absent
    DebugInfo debug;

    char warnings[512];             // non-fatal problems found while loading ("; "-separated)
};

// Loads a PE32 / PE32+ file. Returns false with a message in `err` when it isn't a loadable PE.
bool pe_load(Image* img, Arena* arena, const u8* data, u64 size, char* err, u32 err_cap);
void image_free(Image* img);       // releases `mem` (the rest lives in the arena)

const char* arch_name(Arch a);
const Segment* image_segment_at(const Image* img, Rva rva);    // null if outside every segment
inline bool image_contains(const Image* img, Rva rva) { return rva < img->mem_size; }
inline bool image_is_exec(const Image* img, Rva rva) {
    const Segment* s = image_segment_at(img, rva);
    return s && (s->flags & (SEG_EXEC | SEG_CODE));
}
// Pointer-sized value stored at `rva` (8 bytes on x64, 4 on x86); false if it doesn't fit in the image.
bool image_read_ptr(const Image* img, Rva rva, u64* out);
// RVA of a VA, or RVA_NONE outside the image.
inline Rva image_rva(const Image* img, u64 va) {
    return va >= img->base && va - img->base < img->mem_size ? (Rva)(va - img->base) : RVA_NONE;
}
const RtFunc* image_rtfunc_at(const Image* img, Rva rva);       // .pdata entry containing rva, or null
