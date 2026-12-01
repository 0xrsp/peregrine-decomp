#pragma once
// Read-only memory-mapped input files.
#include "core/types.h"

struct MappedFile {
    const u8* data;
    u64 size;
    void* file;         // HANDLE
    void* mapping;      // HANDLE (null for an empty file)
};

bool file_map(MappedFile* f, const wchar_t* path);
void file_unmap(MappedFile* f);

// UTF-8 <-> UTF-16 for paths and messages. Return the output length (0 on failure); always NUL-terminate.
u32 utf8_from_wide(char* out, u32 cap, const wchar_t* s);
u32 wide_from_utf8(wchar_t* out, u32 cap, const char* s);
