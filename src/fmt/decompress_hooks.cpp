// Plugs the zlib / zstd decoders (core/decompress.h) into the two compressed-section hooks: ELF loader sections
// (elf_section_data: SHF_COMPRESSED zlib / zstd, .zdebug) and the debug-info section reader (dwarf_set_decompressor).
// Installed at static init (peregrine_core is linked whole, cmake/api.cmake).
#include "fmt/elf.h"
#include "fmt/ct.h"
#include "dbg/dwarf/elf_sections.h"
#include "core/arena.h"
#include "core/decompress.h"
#include <string.h>

static bool decode_exact(bool zstd, const u8* src, u64 n, u8* dst, u64 dst_size) {
    if (ct_budget_cap(dst_size) < dst_size) return false;
    DecBuf b = {};
    const u8 st = zstd ? zstd_decode(src, n, dst_size, &b) : zlib_decode(src, n, dst_size, &b);
    const bool budget_ok = ct_budget_charge(b.size ? b.size : b.cap, n);
    const bool ok = budget_ok && (st == DEC_OK || st == DEC_LIMIT) && b.size == dst_size;
    if (ok && dst_size) memcpy(dst, b.data, dst_size);
    dec_free(&b);
    return ok;
}

static u8* elf_decompress(u8 kind, const u8* src, u64 n, u64 raw_size, Arena* arena) {
    if (kind != ELF_ZLIB && kind != ELF_ZSTD && kind != ELF_ZDEBUG) return nullptr;
    const u64 cap = ct_budget_cap(raw_size);
    if (cap < raw_size) return nullptr;
    DecBuf b = {};
    const u8 st = kind == ELF_ZSTD ? zstd_decode(src, n, cap, &b) : zlib_decode(src, n, cap, &b);
    const bool budget_ok = ct_budget_charge(b.size ? b.size : b.cap, n);
    const bool ok = budget_ok && (st == DEC_OK || st == DEC_LIMIT) && b.size == raw_size;
    u8* dst = nullptr;
    if (ok) {
        dst = (u8*)arena_push(arena, raw_size ? raw_size : 1, 16);
        if (dst && raw_size) memcpy(dst, b.data, raw_size);
    }
    dec_free(&b);
    return dst;
}

static bool dwarf_decompress(u32 kind, const u8* src, u64 n, u8* dst, u64 dst_size) {
    if (kind != DWZ_ZLIB && kind != DWZ_ZSTD) return false;
    return decode_exact(kind == DWZ_ZSTD, src, n, dst, dst_size);
}

namespace {
struct DecompressHooks {
    DecompressHooks() {
        g_elf_decompress = elf_decompress;
        dwarf_set_decompressor(dwarf_decompress);
    }
};
}  // namespace
static DecompressHooks s_hooks;
