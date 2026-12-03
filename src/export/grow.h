#pragma once
// Binary growth for PE (x64 / x86) and ELF (x64 / x86): appends a new executable+writable `.pgpatch`
// section / PT_LOAD segment so patched or recompiled functions larger than their original bodies (plus new
// read-only constants / jump tables) can live cleanly in the binary and be reached via trampolines.
#include "core/vec.h"
#include "export/patch.h"
#include "fmt/image.h"

struct GrowReloc {
    Rva rva;            // RVA inside the image (in-place or inside .pgpatch) holding an absolute address
    u8 width;           // 4 (PE IMAGE_REL_BASED_HIGHLOW) or 8 (PE IMAGE_REL_BASED_DIR64)
};

// Returns true when `format` and `arch` support binary growth (PE x64/x86 and ELF x64/x86).
bool grow_supported(Format format, Arch arch);

// Computes the section-aligned RVA where the `.pgpatch` section will be mapped for this binary,
// or RVA_NONE if growth is unsupported or cannot be computed.
Rva grow_section_rva(const Image* img, const u8* file, u64 file_size);

// Extends a loaded in-memory `Image` with the `.pgpatch` section at `sec_rva` containing `sec_data[0..sec_size)`.
// Re-allocates `img->mem` / `img->segs` into `arena` (or extends existing `.pgpatch` segment if already present)
// so analysis, disassembly, hex view and decompilation immediately see the grown bytes.
bool grow_apply_to_image(Image* img, Arena* arena, Rva sec_rva, const u8* sec_data, u32 sec_size, char* err, u32 err_cap);

// Produces a patched (and optionally grown) binary file in `out_file`.
// Applies all in-place patches in `ps`; when `sec_size > 0`, appends a `.pgpatch` section/segment at `sec_rva`
// with `sec_data[0..sec_size)` (and merges `relocs` into the PE base relocation directory for ASLR).
bool grow_apply_file(const PatchSet* ps, const Image* img, const u8* file, u64 file_size, Rva sec_rva,
                     const u8* sec_data, u32 sec_size, const GrowReloc* relocs, u32 reloc_count,
                     Vec<u8>* out_file, char* err, u32 err_cap, char* warn, u32 warn_cap);

// Same as `grow_apply_file`, writing the result atomically to `path` (via `<path>.tmp` + rename).
bool grow_write_file(const PatchSet* ps, const Image* img, const u8* file, u64 file_size, Rva sec_rva,
                     const u8* sec_data, u32 sec_size, const GrowReloc* relocs, u32 reloc_count,
                     const wchar_t* path, char* err, u32 err_cap, char* warn, u32 warn_cap);
