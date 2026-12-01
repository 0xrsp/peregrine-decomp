#pragma once
// Separate debug files (DESIGN.md §6.11): .gnu_debuglink (name + CRC32), build-id trees
// (<root>/.build-id/xx/yyyy.debug) and Mach-O dSYM bundles (X.dSYM/Contents/Resources/DWARF/X). Local paths only
// (debuginfod: Later). Paths are UTF-8.
#include "dbg/dwarf/elf_sections.h"

// CRC-32 (IEEE, as used by .gnu_debuglink); pass the previous value to continue.
u32 gnu_debuglink_crc32(const u8* data, u64 size, u32 crc = 0);
// Name and CRC from the .gnu_debuglink section. False if absent / malformed.
bool gnu_debuglink(const DwarfSections* secs, char* name, u32 cap, u32* crc);
// NT_GNU_BUILD_ID payload from .note.gnu.build-id (or a PT_NOTE). Returns its length (0 = none).
u32 elf_build_id(const DwarfSections* secs, u8* id, u32 cap);
// <root>/.build-id/<first byte hex>/<rest hex>.debug; root null = "/usr/lib/debug".
bool build_id_debug_path(const u8* id, u32 len, const char* root, char* out, u32 cap);
// <binary>.dSYM/Contents/Resources/DWARF/<basename of binary>.
bool dsym_debug_path(const char* binary_path, char* out, u32 cap);

// Finds the debug file of `binary_path` (its bytes in file / size): build-id path under `debug_root` (build-id
// verified), then debuglink candidates <dir>/<name>, <dir>/.debug/<name>, <debug_root>/<dir>/<name> (CRC
// verified), then the dSYM bundle (Mach-O). Writes the path to `out`. False if none is found.
bool debug_file_find(const char* binary_path, const u8* file, u64 size, const char* debug_root, char* out, u32 cap);
