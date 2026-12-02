#pragma once
// Dump target memory as a program (DESIGN.md §6.18 "unpacked memory dumped as a new program"; docs/notes/emu-app.md):
// a PE32+ file that loads at the address the bytes had in the target.
//
// - Memory that starts with a valid PE32+ header (an image mapped by a loader, or one an unpacker rebuilt in place):
//   headers kept, every section's file data = its memory layout (PointerToRawData = VirtualAddress, FileAlignment =
//   SectionAlignment), ImageBase = the dump address, entry point kept unless one is given. Imports are not rebuilt:
//   the import directory's name tables are kept, the IAT holds the run's resolved addresses.
// - Anything else (shellcode, unpacked code in a private allocation): a new PE32+ with one read / write / execute
//   section holding the bytes at the same virtual address (ImageBase = the address rounded down to 64 KiB, below it
//   when the headers need the room), entry = the given address or the start of the bytes.
// Unreadable pages inside the range are zero-filled.
#include "target/target.h"

enum TgDumpKind : u8 { TG_DUMP_IMAGE, TG_DUMP_WRAPPED };

struct TgDumpInfo {
    u8 kind;                // TgDumpKind
    u64 image_base;
    u64 entry;              // VA (0: none)
    u64 size;               // bytes of memory dumped
    u32 sections;
    u32 unreadable_pages;
};

constexpr u64 TG_DUMP_MAX = 512 * MiB;

bool tg_dump_pe(TgTarget* t, u64 va, u64 size, u64 entry, Vec<u8>* out, TgDumpInfo* info, char* err, u32 err_cap);
