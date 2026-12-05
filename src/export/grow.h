#pragma once
// Binary growth for PE (x64 / x86) and ELF (x64 / x86): appends a grown area after the image so patched or
// recompiled functions larger than their original bodies (and their data) can live in the binary, reached via
// trampolines. The area is emitted as alternating runs: code and read-only data in R-X `.pgpatch` sections /
// PT_LOAD segments, writable data in RW- `.pgdata` ones (never RWX). Writable runs start and end on the area's
// alignment (`grow_align`), so addresses handed out by `grow_place` stay valid as the area grows.
#include "core/vec.h"
#include "export/patch.h"
#include "fmt/image.h"

struct GrowReloc {
    Rva rva;            // RVA inside the image (in-place or inside the grown area) holding an absolute address
    u8 width;           // 4 (PE IMAGE_REL_BASED_HIGHLOW) or 8 (PE IMAGE_REL_BASED_DIR64)
};

struct GrowSpan {       // writable sub-range of the grown area (offsets from its start, multiples of grow_align)
    u32 off;
    u32 size;
};

struct GrowCursor {     // allocation state of the grown area
    Rva base;           // area start (RVA_NONE: growth unavailable)
    u32 cursor;         // next free byte offset
    u32 align;          // writable-run alignment (grow_align; 0 = 0x1000)
};

struct GrowPlace {      // result of grow_place (offsets from GrowCursor.base)
    u32 rx_off;         // code / read-only part (16-byte aligned), valid when rx_size > 0
    u32 rw_off;         // writable part (on its own aligned pages), valid when rw_size > 0
    u32 end;            // new cursor
};

// Returns true when `format` and `arch` support binary growth (PE x64/x86 and ELF x64/x86).
bool grow_supported(Format format, Arch arch);

// Computes the section-aligned RVA where the grown area will be mapped for this binary,
// or RVA_NONE if growth is unsupported or cannot be computed.
Rva grow_section_rva(const Image* img, const u8* file, u64 file_size);

// Alignment of runs inside the grown area: max(PE SectionAlignment, 0x1000), 0x1000 for ELF.
u32 grow_align(const Image* img, const u8* file, u64 file_size);

// Places an allocation of `rx_size` code / read-only bytes followed by `rw_size` writable bytes at the cursor.
// The writable part gets whole pages of its own, so code never shares a page with data. False on overflow.
bool grow_place(const GrowCursor* g, u32 rx_size, u32 rw_size, GrowPlace* out);

// Extends a loaded in-memory `Image` with the grown area at `sec_rva` containing `sec_data[0..sec_size)`, writable
// where `rw` says. Replaces previously grown segments; re-allocates `img->mem` / `img->segs` into `arena` so
// analysis, disassembly, hex view and decompilation immediately see the grown bytes.
bool grow_apply_to_image(Image* img, Arena* arena, Rva sec_rva, const u8* sec_data, u32 sec_size,
                         const GrowSpan* rw, u32 rw_count, char* err, u32 err_cap);

// Produces a patched (and optionally grown) binary file in `out_file`.
// Applies all in-place patches in `ps`; when `sec_size > 0`, appends the grown area at `sec_rva` with
// `sec_data[0..sec_size)` (writable where `rw` says) and merges `relocs` into the PE base relocation directory.
bool grow_apply_file(const PatchSet* ps, const Image* img, const u8* file, u64 file_size, Rva sec_rva,
                     const u8* sec_data, u32 sec_size, const GrowSpan* rw, u32 rw_count,
                     const GrowReloc* relocs, u32 reloc_count,
                     Vec<u8>* out_file, char* err, u32 err_cap, char* warn, u32 warn_cap);

// Same as `grow_apply_file`, writing the result atomically to `path` (via `<path>.tmp` + rename).
bool grow_write_file(const PatchSet* ps, const Image* img, const u8* file, u64 file_size, Rva sec_rva,
                     const u8* sec_data, u32 sec_size, const GrowSpan* rw, u32 rw_count,
                     const GrowReloc* relocs, u32 reloc_count,
                     const wchar_t* path, char* err, u32 err_cap, char* warn, u32 warn_cap);
