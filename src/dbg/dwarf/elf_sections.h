#pragma once
// Debug-section lookup that works on raw file bytes, independent of the format loaders (fmt/): finds the DWARF,
// CFI, LSDA, Go and debug-link sections by name in an ELF (32 / 64), Mach-O (thin or fat; dSYM companions) or PE
// (MinGW long section names) file. Every offset / size is bounds-checked; malformed tables leave sections empty.
//
// The readers (dwarf_open, cfi_parse, ...) only take a DwarfSections, so they work for any container, and for
// split-DWARF .dwo files (".debug_info.dwo" fills the same slot as ".debug_info", `dwo` is set).
#include "core/types.h"

struct Arena;

enum DwSec : u8 {
    DWS_INFO, DWS_ABBREV, DWS_STR, DWS_LINE_STR, DWS_STR_OFFSETS, DWS_ADDR, DWS_RANGES, DWS_RNGLISTS,
    DWS_LOC, DWS_LOCLISTS, DWS_LINE, DWS_TYPES, DWS_FRAME, DWS_EH_FRAME, DWS_EH_FRAME_HDR, DWS_EXCEPT_TABLE,
    DWS_CU_INDEX, DWS_TU_INDEX, DWS_DEBUGLINK, DWS_BUILD_ID, DWS_GOPCLNTAB, DWS_TEXT,
    DWS_COUNT
};

enum DwSecFlags : u32 {
    DSF_COMPRESSED = 1,         // the file stores it compressed (SHF_COMPRESSED or .zdebug)
    DSF_UNAVAILABLE = 2,        // compressed and no decompressor (or it failed): data == null
};

struct DwSection {
    const u8* data;             // into the file, or into the arena when it was decompressed
    u64 size;
    u64 addr;                   // virtual address when the section is mapped (eh_frame pcrel bases), else 0
    u64 file_off;               // offset of the stored bytes in the file
    u32 flags;                  // DwSecFlags
};

enum DwContainer : u8 { DWC_NONE, DWC_ELF, DWC_MACHO, DWC_PE };

struct DwarfSections {
    DwSection sec[DWS_COUNT];
    u8 container;               // DwContainer
    u8 addr_size;               // 4 / 8 from the container (ELF class, Mach-O CPU, PE magic); 0 = unknown
    bool dwo;                   // names carried the .dwo suffix (split-DWARF object or package)
    u64 image_base;             // PE ImageBase / lowest ELF PT_LOAD vaddr / Mach-O __TEXT vmaddr
    char warnings[256];
};

// Decompression hook for SHF_COMPRESSED / .zdebug sections (zlib / zstd decoders live elsewhere). Must write
// exactly dst_size bytes and return true, or return false. Without a hook such sections are DSF_UNAVAILABLE.
enum DwCompression : u32 { DWZ_ZLIB = 1, DWZ_ZSTD = 2 };
typedef bool (*DwDecompressFn)(u32 kind, const u8* src, u64 src_size, u8* dst, u64 dst_size);
void dwarf_set_decompressor(DwDecompressFn fn);
DwDecompressFn dwarf_get_decompressor();         // the installed hook (fmt/decompress_hooks.cpp: zlib + zstd)

// Fills `out` from an ELF, Mach-O (fat: the x86-64 slice, else i386) or PE file. Decompressed sections are
// allocated in `arena` (may be null: compressed sections then stay unavailable). False if the container is not
// recognized; true with empty sections when there is no debug info.
bool dwarf_sections_from_file(DwarfSections* out, const u8* file, u64 size, Arena* arena);

// One section by its ELF-style name (".debug_info", ".gopclntab", ".note.gnu.build-id"); Mach-O names are
// matched after mapping "." to "__" with the 16-character limit. Uncompressed sections only.
bool dwarf_find_section(const u8* file, u64 size, const char* name, DwSection* out);

const char* dwarf_section_name(u32 sec);       // ".debug_info", ...

// Reads n bytes at virtual address `va` from the file image (ELF PT_LOAD / sections of objects, Mach-O segments,
// PE sections). False when not backed by file bytes. Used for indirect pointer encodings (personality, typeinfo).
bool dwarf_file_read_va(const u8* file, u64 size, u64 va, u8* out, u32 n);
