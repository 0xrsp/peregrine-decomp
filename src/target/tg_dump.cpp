// Target memory -> PE32+ file (tg_dump.h). Every header value read from the dumped memory is untrusted: offsets and
// counts are bounds-checked against the dumped range, and a header that does not hold up makes a wrapped dump.
#include "target/tg_dump.h"
#include <stdio.h>
#include <string.h>

namespace {

constexpr u32 PAGE = 0x1000;
constexpr u32 HDR = 0x1000;             // wrapped dumps: headers occupy the first page

template <typename T> T get(const u8* p) {
    T v;
    memcpy(&v, p, sizeof(T));
    return v;
}
template <typename T> void put(u8* p, T v) { memcpy(p, &v, sizeof(T)); }

u64 align_up(u64 v, u64 a) { return (v + a - 1) & ~(a - 1); }

// Reads [va, va + size) page by page; unreadable pages stay zero. Returns the number of unreadable pages.
u32 read_range(TgTarget* t, u64 va, u8* out, u64 size) {
    u32 bad = 0;
    for (u64 off = 0; off < size;) {
        const u64 page_end = ((va + off) | (PAGE - 1)) + 1;
        u64 n = page_end - (va + off);
        if (n > size - off) n = size - off;
        if (tg_read(t, va + off, out + off, n) != n) {
            memset(out + off, 0, n);
            ++bad;
        }
        off += n;
    }
    return bad;
}

// Offsets of a plausible PE32+ header in `m` (size n): e_lfanew, optional header, section table. False otherwise.
struct PeHdr {
    u32 nt, opt, secs;
    u16 nsec;
    u32 sect_align, size_of_image, size_of_headers;
};
bool parse_pe(const u8* m, u64 n, PeHdr* h) {
    if (n < 0x200 || get<u16>(m) != 0x5A4D) return false;
    h->nt = get<u32>(m + 0x3C);
    if (h->nt < 0x40 || (u64)h->nt + 0x18 + 0xF0 > n || get<u32>(m + h->nt) != 0x4550) return false;
    if (get<u16>(m + h->nt + 4) != 0x8664) return false;
    h->nsec = get<u16>(m + h->nt + 6);
    const u16 opt_size = get<u16>(m + h->nt + 0x14);
    h->opt = h->nt + 0x18;
    if (get<u16>(m + h->opt) != 0x20B || opt_size < 0x70) return false;
    h->secs = h->opt + opt_size;
    if (h->nsec == 0 || h->nsec > 96) return false;
    const u64 min_hdr = (u64)h->secs + 40ull * h->nsec;
    if ((u64)h->opt + 0x44 > min_hdr || min_hdr > n) return false;
    h->sect_align = get<u32>(m + h->opt + 0x20);
    h->size_of_image = get<u32>(m + h->opt + 0x38);
    h->size_of_headers = get<u32>(m + h->opt + 0x3C);
    if (h->size_of_image && h->size_of_image < min_hdr) return false;
    if (h->sect_align < 0x200 || (h->sect_align & (h->sect_align - 1)) || h->sect_align > 0x100000) return false;
    return true;
}

bool fail(char* err, u32 cap, const char* msg) {
    if (cap) snprintf(err, cap, "%s", msg);
    return false;
}

}  // namespace

bool tg_dump_pe(TgTarget* t, u64 va, u64 size, u64 entry, Vec<u8>* out, TgDumpInfo* info, char* err, u32 err_cap) {
    memset(info, 0, sizeof(*info));
    out->count = 0;
    if (!size || size > TG_DUMP_MAX) return fail(err, err_cap, "dump size must be 1 byte .. 512 MiB");
    if (va >= (1ull << 47) || size > (1ull << 47) - va) return fail(err, err_cap, "range outside the address space");
    u8* mem = (u8*)calloc(1, (size_t)size);
    if (!mem) return fail(err, err_cap, "out of memory");
    info->unreadable_pages = read_range(t, va, mem, size);
    info->size = size;

    PeHdr h;
    if (!(va & 0xFFFF) && parse_pe(mem, size, &h)) {
        // A mapped image: memory layout as the file layout.
        const u64 min_hdr = (u64)h.secs + 40ull * h.nsec;
        const u32 img_size = (u32)(h.size_of_image && h.size_of_image <= size ? h.size_of_image : size);
        if ((u64)h.opt + 0x44 <= min_hdr && img_size >= min_hdr) {
            if (!vec_reserve(out, img_size)) {
                free(mem);
                return fail(err, err_cap, "out of memory");
            }
            memcpy(out->data, mem, img_size);
            out->count = img_size;
            u8* m = out->data;
            put<u32>(m + h.opt + 0x24, h.sect_align);                  // FileAlignment = SectionAlignment
            put<u64>(m + h.opt + 0x18, va);                            // ImageBase = where it was
            put<u32>(m + h.opt + 0x38, img_size);
            put<u32>(m + h.opt + 0x40, 0);                             // CheckSum
            if (h.size_of_headers > img_size) put<u32>(m + h.opt + 0x3C, img_size);
            if (entry && entry >= va && entry - va < img_size) put<u32>(m + h.opt + 0x10, (u32)(entry - va));
            for (u32 i = 0; i < h.nsec; ++i) {
                u8* s = m + h.secs + 40 * i;
                const u32 vaddr = get<u32>(s + 12);
                u32 vsize = get<u32>(s + 8);
                if (!vsize) vsize = get<u32>(s + 16);
                u64 raw = vaddr < img_size ? align_up(vsize, h.sect_align) : 0;
                if (vaddr >= img_size) raw = 0;
                else if (raw > img_size - vaddr) raw = img_size - vaddr;
                put<u32>(s + 16, (u32)raw);                            // SizeOfRawData
                put<u32>(s + 20, raw ? vaddr : 0);                     // PointerToRawData
            }
            info->kind = TG_DUMP_IMAGE;
            info->image_base = va;
            info->entry = va + get<u32>(m + h.opt + 0x10);
            if (info->entry == va) info->entry = 0;
            info->sections = h.nsec;
            free(mem);
            return true;
        }
    }

    // Wrapped: one RWX section at the same VA.
    u64 base = va & ~0xFFFFull;
    if (va - base < HDR) {
        if (base < 0x10000) {
            free(mem);
            return fail(err, err_cap, "address too low to place PE headers below it");
        }
        base -= 0x10000;
    }
    const u32 sec_rva = (u32)(va - base);
    const u64 raw = align_up(size, PAGE);
    const u64 image_size = align_up((u64)sec_rva + size, PAGE);
    if (image_size > 0xFFFFFFFFull) {
        free(mem);
        return fail(err, err_cap, "dump too large");
    }
    if (!vec_reserve(out, (u32)(HDR + raw))) {
        free(mem);
        return fail(err, err_cap, "out of memory");
    }
    out->count = (u32)(HDR + raw);
    u8* m = out->data;
    memset(m, 0, out->count);
    memcpy(m + HDR, mem, (size_t)size);
    free(mem);
    put<u16>(m, 0x5A4D);
    put<u32>(m + 0x3C, 0x40);
    u8* nt = m + 0x40;
    put<u32>(nt, 0x4550);
    put<u16>(nt + 4, 0x8664);                   // Machine
    put<u16>(nt + 6, 1);                        // NumberOfSections
    put<u16>(nt + 0x14, 0xF0);                  // SizeOfOptionalHeader
    put<u16>(nt + 0x16, 0x0022);                // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE
    u8* o = nt + 0x18;
    put<u16>(o, 0x20B);
    const u64 ep = entry && entry >= va && entry - va < size ? entry : va;
    put<u32>(o + 0x10, (u32)(ep - base));       // AddressOfEntryPoint
    put<u32>(o + 0x14, sec_rva);                // BaseOfCode
    put<u64>(o + 0x18, base);                   // ImageBase
    put<u32>(o + 0x20, PAGE);                   // SectionAlignment
    put<u32>(o + 0x24, PAGE);                   // FileAlignment
    put<u16>(o + 0x28, 6);                      // OS version
    put<u16>(o + 0x30, 6);                      // subsystem version
    put<u32>(o + 0x38, (u32)image_size);
    put<u32>(o + 0x3C, HDR);                    // SizeOfHeaders
    put<u16>(o + 0x44, 3);                      // console
    put<u16>(o + 0x46, 0);                      // DllCharacteristics: fixed base
    put<u64>(o + 0x48, 0x100000);               // stack reserve / commit, heap reserve / commit
    put<u64>(o + 0x50, 0x1000);
    put<u64>(o + 0x58, 0x100000);
    put<u64>(o + 0x60, 0x1000);
    put<u32>(o + 0x6C, 16);                     // NumberOfRvaAndSizes
    u8* s = o + 0xF0;
    memcpy(s, ".dump\0\0\0", 8);
    put<u32>(s + 8, (u32)size);                 // VirtualSize
    put<u32>(s + 12, sec_rva);
    put<u32>(s + 16, (u32)raw);
    put<u32>(s + 20, HDR);
    put<u32>(s + 36, 0xE0000060u);              // CODE | INITIALIZED_DATA | EXECUTE | READ | WRITE
    info->kind = TG_DUMP_WRAPPED;
    info->image_base = base;
    info->entry = ep;
    info->sections = 1;
    return true;
}
