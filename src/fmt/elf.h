#pragma once
// ELF side data (DESIGN.md §6.10): what the Info view and the DWARF reader need beyond the format-neutral Image.
#include "fmt/image.h"

enum ElfCompress : u8 { ELF_RAW, ELF_ZLIB /* SHF_COMPRESSED zlib */, ELF_ZSTD /* SHF_COMPRESSED zstd */, ELF_ZDEBUG /* .zdebug_* */, ELF_UNKNOWN_COMP };

struct ElfSection {
    const char* name;               // "" when the name table is missing
    u32 type;                       // SHT_*
    u64 flags;                      // SHF_*
    u64 addr, offset, size;         // as in the file (size of the compressed bytes for compressed sections)
    u64 entsize;
    u32 link, info;
    Rva rva;                        // where the section is mapped, RVA_NONE when it isn't
    u8 compress;                    // ElfCompress
    u64 raw_size;                   // uncompressed size (== size unless compressed)
};

struct ElfInfo {
    u8 elf_class;                   // 1 = ELF32, 2 = ELF64
    u8 osabi;
    u16 type;                       // ET_EXEC / ET_DYN / ET_REL
    u16 machine;
    bool pie;                       // ET_DYN executable (interpreter or DF_1_PIE)
    const char* interp;             // PT_INTERP, or null
    const char* soname;             // DT_SONAME
    const char* runpath;            // DT_RUNPATH, else DT_RPATH
    const char** needed; u32 needed_count;     // DT_NEEDED libraries
    ElfSection* sections; u32 section_count;
    u32 dynsym_count, symtab_count;
    u32 reloc_count;                // dynamic relocations (or object relocations) seen
    u32 reloc_unsupported;          // relocation types not applied
    u32 plt_count;                  // PLT stubs named name@plt
    u32 compressed_count;           // SHF_COMPRESSED / .zdebug sections (need a decompressor)
    u32 abi_tag[4];                 // NT_GNU_ABI_TAG: os, major, minor, patch (all 0 when absent)
    const char* debuglink;          // .gnu_debuglink file name, or null
    u32 debuglink_crc;
    Rva got;                        // DT_PLTGOT (_GLOBAL_OFFSET_TABLE_), RVA_NONE if unknown
};

// Section by name, or null.
const ElfSection* elf_find_section(const ElfInfo* elf, const char* name);

// Decompressor hook for compressed sections (set by fmt/decompress_hooks.cpp). Decompresses into a bounded
// temporary buffer, verifies `raw_size` and the decompression budget, and only then allocates from `arena` and
// copies the bytes out. Returns null on corrupt input or budget exhaustion.
typedef u8* (*ElfDecompressFn)(u8 kind /* ElfCompress */, const u8* src, u64 src_size, u64 raw_size, Arena* arena);
extern ElfDecompressFn g_elf_decompress;

// Contents of a section from the file (non-alloc sections such as .debug_* aren't in the image). Compressed
// sections are decompressed into `arena` through g_elf_decompress; null when that isn't possible, the section
// has no file bytes (SHT_NOBITS) or lies outside the file.
const u8* elf_section_data(const Image* img, const ElfSection* s, Arena* arena, u64* size);
