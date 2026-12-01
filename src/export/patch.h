#pragma once
// Byte patches over a loaded image (DESIGN.md §6.14). The model is a sorted list of non-overlapping ranges, each
// with the original and the new bytes; writes that overlap or touch existing patches are merged, writes that
// restore the original bytes shrink or drop patches. The database / undo log (M3) stores each edit as an op
// (rva, old, new) and replays it through patch_write; patch_read gives the "old" side for such an op.
//
// Export: patch_apply copies the input file and writes the patched bytes through rva → file offset
// (Segment.file_off, PE headers 1:1); bytes without file backing (zero-filled tails, .bss) are an error.
// PE files get their optional-header checksum recomputed; signatures (Authenticode, Mach-O code signature) are
// reported as invalidated.
#include "core/vec.h"
#include "fmt/image.h"

struct Patch {
    Rva rva;
    u32 len;
    u32 off;            // PatchSet.bytes: original bytes at [off, off + len), new bytes at [off + len, off + 2 len)
};

struct PatchSet {
    Vec<Patch> patches; // sorted by rva, non-overlapping, non-adjacent
    Vec<u8> bytes;
    u32 dead;           // bytes in `bytes` no longer referenced (compacted when it grows)
};

void patch_free(PatchSet* ps);
inline const u8* patch_old(const PatchSet* ps, const Patch& p) { return ps->bytes.data + p.off; }
inline const u8* patch_new(const PatchSet* ps, const Patch& p) { return ps->bytes.data + p.off + p.len; }

// Writes `len` bytes at `rva` (must lie inside the image). Merges with overlapping / adjacent patches.
bool patch_write(PatchSet* ps, const Image* img, Rva rva, const u8* data, u32 len, char* err, u32 err_cap);
// Restores the original bytes of [rva, rva + len).
void patch_revert(PatchSet* ps, const Image* img, Rva rva, u32 len);
// Effective (patched) bytes of [rva, rva + len); bytes outside the image read as 0. False if any were outside.
bool patch_read(const PatchSet* ps, const Image* img, Rva rva, u8* out, u32 len);
// Index of the patch covering rva, or 0xFFFFFFFF.
u32 patch_find(const PatchSet* ps, Rva rva);

// ---- quick patches (decode the current patched bytes at rva) ----

enum QuickPatch : u8 {
    QP_NOP,             // the whole instruction becomes NOPs (multi-byte NOP forms)
    QP_INVERT,          // jcc → opposite condition
    QP_ALWAYS,          // jcc / jcxz / loop → unconditional jmp to the same target (+ NOP padding)
    QP_NEVER,           // jcc → NOPs (falls through)
};

// Fills out[0..len) with the longest multi-byte NOPs.
void nop_fill(u8* out, u32 len);
// Replacement bytes for the instruction at rva; returns their length (= the instruction's), 0 with `err`.
u32 quick_patch_bytes(const PatchSet* ps, const Image* img, Rva rva, u8 kind, u8* out, char* err, u32 err_cap);
bool quick_patch(PatchSet* ps, const Image* img, Rva rva, u8 kind, char* err, u32 err_cap);
// NOPs over [rva, rva + len) (instruction boundaries are the caller's business).
bool patch_nop_range(PatchSet* ps, const Image* img, Rva rva, u32 len, char* err, u32 err_cap);

// ---- export ----

// File offset of the byte at rva, false when it has no file backing.
bool patch_file_offset(const Image* img, Rva rva, u64* off);
// `out` (size bytes, not overlapping `file`) receives the file with every patch applied and, for PE, the
// checksum recomputed. `warn` (may be null) receives notes such as invalidated signatures.
bool patch_apply(const PatchSet* ps, const Image* img, const u8* file, u64 size, u8* out, char* err, u32 err_cap,
                 char* warn, u32 warn_cap);
// PE CheckSum as CheckSumMappedFile computes it (the 4 bytes at checksum_off count as zero).
u32 pe_checksum(const u8* file, u64 size, u64 checksum_off);
// Offset of the optional header CheckSum field, false if the buffer isn't a PE.
bool pe_checksum_offset(const u8* file, u64 size, u64* off);
// Applies the patches and writes the result to `path` (via path.tmp + rename).
bool patch_write_file(const PatchSet* ps, const Image* img, const u8* file, u64 size, const wchar_t* path,
                      char* err, u32 err_cap, char* warn, u32 warn_cap);
