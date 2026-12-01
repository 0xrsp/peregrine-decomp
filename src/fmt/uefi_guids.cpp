// UEFI GUID database: names of the GUIDs, protocols and PPIs declared by EDK2's core packages, generated offline by
// tools/gen_uefi_guids.py into uefi_guids.inc (sorted by GUID bytes for binary search).
#include "fmt/uefi.h"
#include <stdio.h>
#include <string.h>

namespace {
struct GuidName {
    u8 b[16];
    u8 kind;            // UefiGuidKind
    const char* name;
};
}  // namespace

static const GuidName GUIDS[] = {
#include "fmt/uefi_guids.inc"
};

u32 uefi_guid_count() { return (u32)ARRAY_COUNT(GUIDS); }

const char* uefi_guid_name(const UefiGuid* g, u8* kind) {
    u32 lo = 0, hi = (u32)ARRAY_COUNT(GUIDS);
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (memcmp(GUIDS[mid].b, g->b, 16) < 0) lo = mid + 1;
        else hi = mid;
    }
    if (lo < ARRAY_COUNT(GUIDS) && !memcmp(GUIDS[lo].b, g->b, 16)) {
        if (kind) *kind = GUIDS[lo].kind;
        return GUIDS[lo].name;
    }
    return nullptr;
}

bool uefi_guid_lookup(const char* name, UefiGuid* out) {
    for (const GuidName& e : GUIDS)
        if (!strcmp(e.name, name)) {
            memcpy(out->b, e.b, 16);
            return true;
        }
    return false;
}

void uefi_guid_format(const UefiGuid* g, char out[37]) {
    const u8* b = g->b;
    snprintf(out, 37, "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X", b[3], b[2], b[1], b[0], b[5],
             b[4], b[7], b[6], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
}

bool uefi_guid_parse(const char* s, UefiGuid* out) {
    // Byte positions of the 16 bytes in the 8-4-4-4-12 text, in memory order.
    static const u8 POS[16] = { 6, 4, 2, 0, 11, 9, 16, 14, 19, 21, 24, 26, 28, 30, 32, 34 };
    if (strlen(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-') return false;
    for (u32 i = 0; i < 16; ++i) {
        u32 v = 0;
        for (u32 k = 0; k < 2; ++k) {
            const char c = s[POS[i] + k];
            const int d = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
            if (d < 0) return false;
            v = v << 4 | (u32)d;
        }
        out->b[i] = (u8)v;
    }
    return true;
}
