// Test helper: builds stored (method 0) zip archives in memory, for container / bundle tests (test.h test_zip_build).
#include "test.h"
#include "core/decompress.h"
#include <stdlib.h>
#include <string.h>

namespace {
struct ZipBuf {
    u8* p;
    u64 n, cap;
    void put(const void* d, u64 k) {
        if (n + k > cap) {
            cap = (n + k) * 2 + 256;
            p = (u8*)realloc(p, cap);
        }
        memcpy(p + n, d, k);
        n += k;
    }
    void u16v(u16 v) { put(&v, 2); }
    void u32v(u32 v) { put(&v, 4); }
};
}  // namespace

u8* test_zip_build(const TestZipEntry* e, u32 count, u64* size) {
    ZipBuf b = {};
    u32* offs = (u32*)malloc((count ? count : 1) * sizeof(u32));
    for (u32 i = 0; i < count; ++i) {
        offs[i] = (u32)b.n;
        const u32 crc = crc32_ieee(0, e[i].data, e[i].size);
        const u16 nl = (u16)strlen(e[i].name);
        b.u32v(0x04034B50); b.u16v(20); b.u16v(0); b.u16v(0); b.u16v(0); b.u16v(0);
        b.u32v(crc); b.u32v((u32)e[i].size); b.u32v((u32)e[i].size); b.u16v(nl); b.u16v(0);
        b.put(e[i].name, nl);
        b.put(e[i].data, e[i].size);
    }
    const u32 cd = (u32)b.n;
    for (u32 i = 0; i < count; ++i) {
        const u32 crc = crc32_ieee(0, e[i].data, e[i].size);
        const u16 nl = (u16)strlen(e[i].name);
        b.u32v(0x02014B50); b.u16v(20); b.u16v(20); b.u16v(0); b.u16v(0); b.u16v(0); b.u16v(0);
        b.u32v(crc); b.u32v((u32)e[i].size); b.u32v((u32)e[i].size); b.u16v(nl); b.u16v(0); b.u16v(0);
        b.u16v(0); b.u16v(0); b.u32v(0); b.u32v(offs[i]);
        b.put(e[i].name, nl);
    }
    const u32 cd_size = (u32)b.n - cd;
    b.u32v(0x06054B50); b.u16v(0); b.u16v(0); b.u16v((u16)count); b.u16v((u16)count); b.u32v(cd_size); b.u32v(cd); b.u16v(0);
    free(offs);
    *size = b.n;
    return b.p;
}
