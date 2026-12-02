// Export names from target memory (tg_names.h).
#include "target/tg_names.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

constexpr u32 MAX_EXPORTS = 65536;

template <typename T> bool rd(TgTarget* t, u64 va, T* out) { return tg_read(t, va, out, sizeof(T)) == sizeof(T); }

}  // namespace

bool tg_export_at(TgTarget* t, u32 module, u64 va, char* name, u32 cap, u64* sym_va) {
    if (module >= t->modules.count || !cap) return false;
    const TgModule& m = t->modules.data[module];
    if (va < m.base || va - m.base >= m.size) return false;
    u16 mz = 0;
    u32 lfanew = 0, sig = 0, dir[2] = {};
    if (!rd(t, m.base, &mz) || mz != 0x5A4D || !rd(t, m.base + 0x3C, &lfanew) || lfanew > 0x10000) return false;
    const u64 nt = m.base + lfanew;
    u16 magic = 0;
    if (!rd(t, nt, &sig) || sig != 0x4550 || !rd(t, nt + 0x18, &magic)) return false;
    const u64 dirs = nt + 0x18 + (magic == 0x20B ? 0x70 : 0x60);
    if (tg_read(t, dirs, dir, 8) != 8 || !dir[0] || dir[0] >= m.size || dir[1] < 40) return false;
    u32 ed[10];                 // IMAGE_EXPORT_DIRECTORY
    if (tg_read(t, m.base + dir[0], ed, sizeof(ed)) != sizeof(ed)) return false;
    const u32 nfunc = ed[5], nname = ed[6], afunc = ed[7], aname = ed[8], aord = ed[9], ord_base = ed[4];
    if (!nfunc || nfunc > MAX_EXPORTS || nname > MAX_EXPORTS || afunc >= m.size) return false;
    u32* funcs = (u32*)malloc(nfunc * 4ull);
    if (!funcs) return false;
    bool ok = false;
    if (tg_read(t, m.base + afunc, funcs, nfunc * 4ull) == nfunc * 4ull) {
        const u64 rva = va - m.base;
        u32 best = ~0u;
        for (u32 i = 0; i < nfunc; ++i) {
            const u32 f = funcs[i];
            if (!f || f > rva || (f >= dir[0] && f < dir[0] + dir[1])) continue;     // empty / above / forwarder
            if (best == ~0u || f > funcs[best]) best = i;
        }
        if (best != ~0u) {
            snprintf(name, cap, "#%u", ord_base + best);
            // A name for that function index: AddressOfNameOrdinals maps name i -> function index.
            if (nname && aname < m.size && aord < m.size) {
                u16* ords = (u16*)malloc(nname * 2ull);
                if (ords && tg_read(t, m.base + aord, ords, nname * 2ull) == nname * 2ull) {
                    for (u32 i = 0; i < nname; ++i) {
                        if (ords[i] != best) continue;
                        u32 nrva = 0;
                        char buf[128] = {};
                        if (rd(t, m.base + aname + 4ull * i, &nrva) && nrva < m.size &&
                            tg_read(t, m.base + nrva, buf, sizeof(buf) - 1)) {
                            buf[sizeof(buf) - 1] = 0;
                            if (buf[0]) snprintf(name, cap, "%s", buf);
                        }
                        break;
                    }
                }
                free(ords);
            }
            *sym_va = m.base + funcs[best];
            ok = true;
        }
    }
    free(funcs);
    return ok;
}
