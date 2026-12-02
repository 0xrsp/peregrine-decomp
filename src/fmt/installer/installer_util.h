#pragma once
// Small helpers shared by the installer readers (CFB / MSI / CAB / MSIX).
#include "core/types.h"

struct Arena;

// Bytes in a Windows codepage -> NUL-terminated UTF-8 in the arena ("" on failure, never null). ASCII and codepage
// 65001 are copied; 0 / invalid codepages use 1252.
const char* inst_to_utf8(const u8* s, u32 n, u32 codepage, Arena* arena, u32* out_len = nullptr);
// Container entry flags from a file name's extension (.exe / .dll / .sys ... -> CE_IMAGE, .cab / .msi / .zip ... ->
// CE_CONTAINER), for members whose bytes are not decoded while listing.
u8 inst_classify_name(const char* name);
// Container entry flags from the first bytes of a member (bytecode module, container, program image).
u8 inst_classify_bytes(const u8* p, u64 n);
// Appends "; msg" style warnings to a fixed buffer (skips duplicates).
void inst_warn(char* buf, u32 cap, const char* fmt, ...);
