// Bundled type libraries (data/typelibs/*.pgtypes, generated offline by tools/mktypelib): located next to the exe
// (typelibs/), in the source tree (data/typelibs), or embedded in RT_RCDATA resources, chosen by ABI.
#include "types/types.h"
#include "core/embedded.h"
#include "core/file.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>

static const char* const k_lib_names[] = { "win32-x64", "win32-x86", "ucrt-x64", "ucrt-x86", "posix-x64", "posix-x86", "uefi-x64", "darwin-x64" };

static void typelib_res_name(const char* name, char* out, u32 cap) {
    u32 n = (u32)snprintf(out, cap, "PGDATA_TL_");
    for (const char* p = name; *p && n + 1 < cap; ++p) {
        char c = *p;
        if (c == '-') c = '_';
        else if (c >= 'a' && c <= 'z') c = (char)(c - 'a' + 'A');
        out[n++] = c;
    }
    if (n < cap) out[n] = 0;
}

// A directory holds the bundled libraries when one of the known archives is there.
static bool dir_has_libs(const wchar_t* dir) {
    for (u32 i = 0; i < ARRAY_COUNT(k_lib_names); ++i) {
        wchar_t path[1200];
        swprintf(path, 1200, L"%ls\\%hs.pgtypes", dir, k_lib_names[i]);
        const DWORD a = GetFileAttributesW(path);
        if (a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY)) return true;
    }
    return false;
}

bool typelib_dir(char* out, u32 cap) {
    wchar_t exe[1024];
    const DWORD n = GetModuleFileNameW(nullptr, exe, 1024);
    if (!n || n >= 1024) return false;
    wchar_t* slash = wcsrchr(exe, L'\\');
    if (!slash) return false;
    *slash = 0;
    wchar_t cand[1100];
    swprintf(cand, 1100, L"%ls\\typelibs", exe);
    if (dir_has_libs(cand)) return utf8_from_wide(out, cap, cand) != 0;
    // Development tree: build/<preset>/peregrine.exe -> data/typelibs
    for (u32 up = 0; up < 4; ++up) {
        swprintf(cand, 1100, L"%ls\\data\\typelibs", exe);
        if (dir_has_libs(cand)) return utf8_from_wide(out, cap, cand) != 0;
        slash = wcsrchr(exe, L'\\');
        if (!slash) break;
        *slash = 0;
    }
    return false;
}

u32 typelibs_open(TypeLibSet* s, Abi abi) {
    *s = {};
    char dir[1024] = {};
    const bool has_dir = typelib_dir(dir, sizeof(dir));
    const char* names[4] = {};
    switch (abi) {
    case ABI_WIN64: case ABI_WIN64_ARM64: names[0] = "win32-x64"; names[1] = "ucrt-x64"; break;
    case ABI_WIN32: case ABI_WIN32_ARM: names[0] = "win32-x86"; names[1] = "ucrt-x86"; break;
    case ABI_UEFI: case ABI_UEFI_ARM64: names[0] = "uefi-x64"; break;
    case ABI_UEFI_ARM32: break;
    case ABI_SYSV64: case ABI_AAPCS64: names[0] = "posix-x64"; break;
    case ABI_DARWIN64: case ABI_DARWIN_ARM64: names[0] = "darwin-x64"; names[1] = "posix-x64"; break;     // posix only if darwin is missing
    case ABI_SYSV32: case ABI_DARWIN32: case ABI_AAPCS32: case ABI_DARWIN_ARM32: names[0] = "posix-x86"; break;
    default: break;
    }
    for (u32 i = 0; i < 4 && names[i] && s->count < 8; ++i) {
        if ((abi == ABI_DARWIN64 || abi == ABI_DARWIN_ARM64) && i == 1 && s->count) break;          // darwin-x64 found: no posix fallback
        bool loaded = false;
        if (has_dir) {
            char path[1200];
            snprintf(path, sizeof(path), "%s\\%s.pgtypes", dir, names[i]);
            loaded = types_load(&s->libs[s->count], path, nullptr, 0);
        }
        if (!loaded) {
            char res[64];
            typelib_res_name(names[i], res, sizeof(res));
            DecBuf raw = {};
            if (embedded_data_load(res, &raw)) {
                loaded = types_load_buffer(&s->libs[s->count], raw.data, raw.size, nullptr, 0);
                dec_free(&raw);
            }
        }
        if (!loaded) continue;
        u32 dummy;
        types_consts_by_value(&s->libs[s->count], 0, 4, &dummy, 0);     // build the lazy order now: read-only after
        ++s->count;
    }
    return s->count;
}

void typelibs_close(TypeLibSet* s) {
    for (u32 i = 0; i < s->count; ++i) types_free(&s->libs[i]);
    *s = {};
}

u32 typelibs_find_proto(const TypeLibSet* s, const char* symbol, const TypeTable** lib) {
    for (u32 i = 0; i < s->count; ++i) {
        const u32 d = types_find_proto(&s->libs[i], symbol);
        if (d) {
            if (lib) *lib = &s->libs[i];
            return d;
        }
    }
    if (lib) *lib = nullptr;
    return 0;
}
