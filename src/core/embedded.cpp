#include "core/embedded.h"
#include <windows.h>

bool embedded_data_load(const char* res_name, DecBuf* out) {
    *out = {};
    if (!res_name || !res_name[0]) return false;
    HRSRC res = FindResourceA(nullptr, res_name, MAKEINTRESOURCEA(10));     // RT_RCDATA
    if (!res) return false;
    const DWORD n = SizeofResource(nullptr, res);
    HGLOBAL mem = LoadResource(nullptr, res);
    const u8* p = mem ? (const u8*)LockResource(mem) : nullptr;
    if (!p || !n) return false;
    if (zstd_decode(p, n, 64 * MiB, out) != DEC_OK) {
        dec_free(out);
        return false;
    }
    return true;
}
