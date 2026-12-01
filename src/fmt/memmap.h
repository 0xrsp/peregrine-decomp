#pragma once
// Memory map editing on a loaded Image (DESIGN.md §6.10, the GUI memory map editor and CLI options call these):
// add a block (zero-filled or from file bytes), split a segment, rebase, change permissions / names, remove a block.
// The image stays consistent: segments sorted by address, `mem` re-laid out when the mapped span grows, and every
// Rva table of the Image shifted when a block is added below the current base. Analysis must be re-run afterwards.
#include "fmt/image.h"

// Maps `size` bytes at `va`: the first `data_size` bytes come from `data` (may be null), the rest is zero. The range
// must not overlap an existing segment. `flags` are SegFlags; `name` is truncated to 11 characters.
bool memmap_add_block(Image* img, Arena* arena, u64 va, u32 size, const u8* data, u32 data_size, u32 flags,
                      const char* name, char* err, u32 err_cap);
// Same, with the bytes read from a file (offset / size inside it; size 0 = to the end of the file).
bool memmap_add_file(Image* img, Arena* arena, u64 va, const wchar_t* path, u64 file_off, u32 size, u32 flags,
                     const char* name, char* err, u32 err_cap);
// Splits the segment containing `va` at `va`; the upper part gets `name` (or the old name).
bool memmap_split(Image* img, Arena* arena, u64 va, const char* name, char* err, u32 err_cap);
// Moves the whole image to a new base (all Rvas stay valid; only the VAs change).
bool memmap_rebase(Image* img, u64 new_base, char* err, u32 err_cap);
bool memmap_set_flags(Image* img, u32 seg, u32 flags);
bool memmap_rename(Image* img, u32 seg, const char* name);
// Unmaps a segment: removed from the table, its bytes zeroed (the span of `mem` is kept).
bool memmap_remove(Image* img, u32 seg);
