#include "core/file.h"
#include <windows.h>

bool file_map(MappedFile* f, const wchar_t* path) {
    *f = {};
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER size;
    if (!GetFileSizeEx(h, &size)) { CloseHandle(h); return false; }
    f->file = h;
    f->size = (u64)size.QuadPart;
    if (f->size == 0) return true;      // CreateFileMapping rejects empty files
    f->mapping = CreateFileMappingW(h, nullptr, PAGE_READONLY, 0, 0, nullptr);
    if (f->mapping) f->data = (const u8*)MapViewOfFile(f->mapping, FILE_MAP_READ, 0, 0, 0);
    if (!f->data) { file_unmap(f); return false; }
    return true;
}

void file_unmap(MappedFile* f) {
    if (f->data && f->mapping) UnmapViewOfFile(f->data);     // buffers (program_open_buffer) aren't mapped
    if (f->mapping) CloseHandle(f->mapping);
    if (f->file) CloseHandle(f->file);
    *f = {};
}

u32 utf8_from_wide(char* out, u32 cap, const wchar_t* s) {
    if (!cap) return 0;
    const int n = WideCharToMultiByte(CP_UTF8, 0, s, -1, out, (int)cap, nullptr, nullptr);
    if (n <= 0) { out[0] = 0; return 0; }
    return (u32)n - 1;
}

u32 wide_from_utf8(wchar_t* out, u32 cap, const char* s) {
    if (!cap) return 0;
    const int n = MultiByteToWideChar(CP_UTF8, 0, s, -1, out, (int)cap);
    if (n <= 0) { out[0] = 0; return 0; }
    return (u32)n - 1;
}
