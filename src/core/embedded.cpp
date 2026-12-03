#include "core/embedded.h"
#include <windows.h>
#include <string.h>

namespace {
struct EmbeddedSizeRow {
    const char* name;
    u64 raw_size;
};
}  // namespace

static constexpr EmbeddedSizeRow PG_EMBEDDED_SIZES[] = {
#include "embedded_sizes.inc"
};

static bool embedded_known_size(const char* res_name, u64* raw_size) {
    for (const EmbeddedSizeRow& row : PG_EMBEDDED_SIZES) {
        if (!strcmp(row.name, res_name)) {
            *raw_size = row.raw_size;
            return true;
        }
    }
    return false;
}

bool embedded_data_load(const char* res_name, DecBuf* out) {
    *out = {};
    if (!res_name || !res_name[0]) return false;
    HRSRC res = FindResourceA(nullptr, res_name, MAKEINTRESOURCEA(10));     // RT_RCDATA
    if (!res) return false;
    const DWORD n = SizeofResource(nullptr, res);
    HGLOBAL mem = LoadResource(nullptr, res);
    const u8* p = mem ? (const u8*)LockResource(mem) : nullptr;
    if (!p || !n) return false;
    u64 raw_size = 0;
    const u8 st = embedded_known_size(res_name, &raw_size)
                      ? zstd_decode_exact(p, n, raw_size, out)
                      : zstd_decode(p, n, 64 * MiB, out);
    if (st != DEC_OK) {
        dec_free(out);
        return false;
    }
    return true;
}
