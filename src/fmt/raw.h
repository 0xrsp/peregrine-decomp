#pragma once
// Raw / firmware images (DESIGN.md §6.10): flat binaries, Intel HEX, S-records, MBR / VBR boot sectors, legacy option
// ROMs, BIOS / flash images (reset vector), and containers opened through a member (zip, UEFI volumes / capsules).
// raw_load (fmt/image.h) picks the kind from LoadOptions + raw_detect; the pieces are exposed for the load dialog,
// the CLI and tests.
#include "fmt/image.h"

enum RawKind : u8 {
    RAW_FLAT,           // nothing recognized: flat binary at a base
    RAW_IHEX,           // Intel HEX text
    RAW_SREC,           // Motorola S-records
    RAW_MBR,            // 512-byte boot sector (0x55AA at 510): real mode at 0x7C00
    RAW_OPTION_ROM,     // 55 AA, size / 512 at +2, init entry at +3 (legacy or EFI image)
    RAW_BIOS,           // flash / BIOS image whose last 16 bytes hold the reset vector jump
    RAW_ZIP,
    RAW_UEFI,           // firmware volume or capsule at offset 0
    RAW_KIND_COUNT
};

RawKind raw_detect(const u8* data, u64 size);
const char* raw_kind_name(u8 kind);

// Where raw_load would map a recognized kind (also the defaults the load dialog shows). False for RAW_FLAT and the
// container kinds.
struct RawLayout {
    u64 base;           // VA of file offset 0 (of the mapped part)
    u64 entry;          // VA
    u32 map_size;       // bytes of the file mapped (an MBR maps one sector, an option ROM its declared size)
    Arch arch;
};
bool raw_default_layout(RawKind kind, const u8* data, u64 size, RawLayout* out);

// ---- Intel HEX / S-records: sparse blocks sorted by address, contiguous records merged ----

struct RawBlock {
    u64 addr;
    u32 size;
    const u8* data;     // arena
};

struct RawBlocks {
    RawBlock* blocks; u32 count;
    bool has_entry; u64 entry;      // start address record (HEX 03 / 05, S7 / S8 / S9)
    u32 bad_checksums;              // records whose checksum didn't match (kept)
    u32 bad_lines;                  // unparsable lines (skipped)
};

bool ihex_parse(const u8* text, u64 n, Arena* arena, RawBlocks* out, char* err, u32 err_cap);
bool srec_parse(const u8* text, u64 n, Arena* arena, RawBlocks* out, char* err, u32 err_cap);

// ---- base-address detection (Binary Ninja style) ----
// Pointer-sized values in the file vote for bases that make them point at string starts and function prologues
// inside the file. Candidates are aligned to 4 KiB (16 bytes for x86-16); the result is sorted by score.

struct BaseCandidate {
    u64 base;
    u32 score;          // string_hits + 2 * code_hits
    u32 string_hits;    // distinct pointers to the start of a string
    u32 code_hits;      // distinct pointers to a function prologue
};

u32 raw_guess_base(const u8* data, u64 size, Arch arch, BaseCandidate* out, u32 max_out);

// Appends a "; "-separated warning to img->warnings (shared by the raw / TE / firmware loaders).
void img_warn(Image* img, const char* fmt, ...);
