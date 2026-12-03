// SEC_IMAGE mapping of PE files into guest memory (what NtMapViewOfSection does for an image section), the module
// list, export lookup in guest memory, the DLL folder and version resources (boot.h).
#include "emu/win/apistub.h"
#include "emu/win/boot.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

namespace {

constexpr u64 GRAN = 0x10000;                       // allocation granularity
constexpr u64 MAX_IMAGE = 512 * MiB;
constexpr u64 LOW = 0x10000;
constexpr u64 DLL_LO = 0x7FF000000000ull;           // DLL region (top-down from DLL_HI), like Windows' system DLLs
constexpr u64 DLL_HI = 0x7FFF00000000ull;
constexpr u32 MAX_SECTIONS = 96;

template <class T> bool rd(const u8* file, u64 size, u64 off, T* out) {
    if (off > size || sizeof(T) > size - off) return false;
    memcpy(out, file + off, sizeof(T));
    return true;
}

struct PeHeaders {
    u32 nt;                     // offset of the NT headers
    u32 sec_off;                // section table
    u16 nsec;
    u32 sect_align, file_align;
    IMAGE_DATA_DIRECTORY reloc, exports;
};

u32 parse(const u8* file, u64 size, WinImageInfo* info, PeHeaders* h) {
    memset(info, 0, sizeof(*info));
    memset(h, 0, sizeof(*h));
    IMAGE_DOS_HEADER dos;
    if (!rd(file, size, 0, &dos) || dos.e_magic != IMAGE_DOS_SIGNATURE) return WIN_BOOT_STATUS_INVALID_IMAGE_NOT_MZ;
    const u64 nt = (u32)dos.e_lfanew;
    u32 sig;
    IMAGE_FILE_HEADER fh;
    if (!rd(file, size, nt, &sig) || sig != IMAGE_NT_SIGNATURE || !rd(file, size, nt + 4, &fh))
        return WIN_BOOT_STATUS_INVALID_IMAGE_FORMAT;
    u16 magic;
    if (!rd(file, size, nt + 4 + sizeof(fh), &magic)) return WIN_BOOT_STATUS_INVALID_IMAGE_FORMAT;
    if (fh.Machine != IMAGE_FILE_MACHINE_AMD64 || magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        info->machine = fh.Machine;
        return WIN_BOOT_STATUS_IMAGE_MACHINE_MISMATCH;
    }
    IMAGE_OPTIONAL_HEADER64 oh = {};
    const u64 oh_off = nt + 4 + sizeof(fh);
    const u32 oh_size = fh.SizeOfOptionalHeader < sizeof(oh) ? fh.SizeOfOptionalHeader : (u32)sizeof(oh);
    if (oh_size < offsetof(IMAGE_OPTIONAL_HEADER64, DataDirectory) || oh_off + oh_size > size)
        return WIN_BOOT_STATUS_INVALID_IMAGE_FORMAT;
    memcpy(&oh, file + oh_off, oh_size);
    const u32 ndirs = oh.NumberOfRvaAndSizes < 16 ? oh.NumberOfRvaAndSizes : 16;
    if (oh_size < offsetof(IMAGE_OPTIONAL_HEADER64, DataDirectory) + ndirs * sizeof(IMAGE_DATA_DIRECTORY))
        memset(oh.DataDirectory, 0, sizeof(oh.DataDirectory));
    for (u32 i = ndirs; i < 16; ++i) oh.DataDirectory[i] = {};
    if (!oh.SizeOfImage || oh.SizeOfImage > MAX_IMAGE || (oh.ImageBase & (GRAN - 1)) ||
        oh.SizeOfHeaders > oh.SizeOfImage || !oh.SectionAlignment || (oh.SectionAlignment & (oh.SectionAlignment - 1)) ||
        fh.NumberOfSections > MAX_SECTIONS)
        return WIN_BOOT_STATUS_INVALID_IMAGE_FORMAT;
    h->nt = (u32)nt;
    h->sec_off = (u32)(oh_off + fh.SizeOfOptionalHeader);
    h->nsec = fh.NumberOfSections;
    if ((u64)h->sec_off + (u64)h->nsec * sizeof(IMAGE_SECTION_HEADER) > size) return WIN_BOOT_STATUS_INVALID_IMAGE_FORMAT;
    h->sect_align = oh.SectionAlignment;
    h->file_align = oh.FileAlignment;
    h->reloc = oh.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    h->exports = oh.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];

    info->size = emu_page_up(oh.SizeOfImage);
    info->preferred_base = oh.ImageBase;
    info->entry_rva = oh.AddressOfEntryPoint;
    info->entry = oh.AddressOfEntryPoint;
    info->stack_reserve = oh.SizeOfStackReserve;
    info->stack_commit = oh.SizeOfStackCommit;
    info->heap_reserve = oh.SizeOfHeapReserve;
    info->heap_commit = oh.SizeOfHeapCommit;
    info->headers_size = oh.SizeOfHeaders;
    info->checksum = oh.CheckSum;
    info->loader_flags = oh.LoaderFlags;
    info->file_size = size > 0xFFFFFFFFull ? 0xFFFFFFFFu : (u32)size;
    info->machine = fh.Machine;
    info->characteristics = fh.Characteristics;
    info->dll_characteristics = oh.DllCharacteristics;
    info->subsystem = oh.Subsystem;
    info->subsystem_major = oh.MajorSubsystemVersion;
    info->subsystem_minor = oh.MinorSubsystemVersion;
    info->os_major = oh.MajorOperatingSystemVersion;
    info->os_minor = oh.MinorOperatingSystemVersion;
    for (u32 i = 0; i < h->nsec; ++i) {
        IMAGE_SECTION_HEADER s;
        memcpy(&s, file + h->sec_off + i * sizeof(s), sizeof(s));
        if (s.Characteristics & (IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE)) info->has_code = true;
    }
    return WIN_STATUS_SUCCESS;
}

u8 section_prot(u32 c) {
    u8 p = 0;
    if (c & IMAGE_SCN_MEM_READ) p |= EMU_PROT_R;
    if (c & IMAGE_SCN_MEM_WRITE) p |= EMU_PROT_W | EMU_PROT_R;     // write-copy
    if (c & IMAGE_SCN_MEM_EXECUTE) p |= EMU_PROT_X | EMU_PROT_R;
    return p;
}

// Applies base relocations inside the host copy of the image. Returns the entries of unsupported types.
u32 relocate(u8* img, u64 img_size, const IMAGE_DATA_DIRECTORY& dir, u64 delta) {
    u32 skipped = 0;
    if (!dir.VirtualAddress || !dir.Size || dir.VirtualAddress >= img_size) return 0;
    u64 off = dir.VirtualAddress;
    const u64 end = (u64)dir.VirtualAddress + dir.Size < img_size ? (u64)dir.VirtualAddress + dir.Size : img_size;
    while (off + 8 <= end) {
        u32 page, block;
        memcpy(&page, img + off, 4);
        memcpy(&block, img + off + 4, 4);
        if (block < 8 || block > end - off) break;
        for (u64 e = off + 8; e + 2 <= off + block; e += 2) {
            u16 ent;
            memcpy(&ent, img + e, 2);
            const u32 type = ent >> 12;
            const u64 site = (u64)page + (ent & 0xFFF);
            switch (type) {
                case IMAGE_REL_BASED_ABSOLUTE: break;
                case IMAGE_REL_BASED_DIR64:
                    if (site + 8 <= img_size) {
                        u64 v;
                        memcpy(&v, img + site, 8);
                        v += delta;
                        memcpy(img + site, &v, 8);
                    }
                    break;
                case IMAGE_REL_BASED_HIGHLOW:
                    if (site + 4 <= img_size) {
                        u32 v;
                        memcpy(&v, img + site, 4);
                        v += (u32)delta;
                        memcpy(img + site, &v, 4);
                    }
                    break;
                case IMAGE_REL_BASED_HIGH:
                    if (site + 2 <= img_size) {
                        u16 v;
                        memcpy(&v, img + site, 2);
                        v = (u16)(v + (u16)(delta >> 16));
                        memcpy(img + site, &v, 2);
                    }
                    break;
                case IMAGE_REL_BASED_LOW:
                    if (site + 2 <= img_size) {
                        u16 v;
                        memcpy(&v, img + site, 2);
                        v = (u16)(v + (u16)delta);
                        memcpy(img + site, &v, 2);
                    }
                    break;
                default: ++skipped; break;
            }
        }
        off += block;
    }
    return skipped;
}

bool choose_base(WinProcess* p, const WinImageInfo* info, u64* base) {
    EmuMem* m = &p->emu->mem;
    const u64 size = info->size;
    const bool dynamic = (info->dll_characteristics & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE) &&
                         !(info->characteristics & IMAGE_FILE_RELOCS_STRIPPED);
    if ((info->characteristics & IMAGE_FILE_DLL) && dynamic &&
        emu_mem_find_free(m, DLL_LO, DLL_HI, size, GRAN, true, base))
        return true;
    const u64 pref = info->preferred_base;
    if (pref >= LOW && pref < EMU_VA_LIMIT && size <= EMU_VA_LIMIT - pref) {
        u64 got;
        if (emu_mem_find_free(m, pref, pref + size, size, GRAN, false, &got) && got == pref) {
            *base = pref;
            return true;
        }
    }
    if (info->characteristics & IMAGE_FILE_RELOCS_STRIPPED) return false;
    return emu_mem_find_free(m, LOW, DLL_LO, size, GRAN, false, base);
}

}  // namespace

u32 win_image_parse(const u8* file, u64 size, WinImageInfo* out) {
    PeHeaders h;
    return parse(file, size, out, &h);
}

u32 win_map_image(WinProcess* p, const u8* file, u64 size, u64 base, const wchar_t* name, WinImageInfo* out) {
    WinImageInfo info;
    PeHeaders h;
    const u32 st = parse(file, size, &info, &h);
    if (out) *out = info;
    if (st != WIN_STATUS_SUCCESS) return st;
    EmuMem* m = &p->emu->mem;
    if (base) {
        if (base & (GRAN - 1)) return WIN_STATUS_INVALID_PARAMETER;
        if (base != info.preferred_base && (info.characteristics & IMAGE_FILE_RELOCS_STRIPPED))
            return WIN_STATUS_CONFLICTING_ADDRESSES;
    } else if (!choose_base(p, &info, &base)) {
        return WIN_STATUS_CONFLICTING_ADDRESSES;
    }
    if (base >= EMU_VA_LIMIT || info.size > EMU_VA_LIMIT - base) return WIN_STATUS_CONFLICTING_ADDRESSES;

    // Lay the image out in a host buffer, relocate, then copy it into guest memory in one go.
    u8* img = (u8*)VirtualAlloc(nullptr, info.size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!img) return WIN_STATUS_NO_MEMORY;
    const u64 hdr = info.headers_size ? info.headers_size : (u64)h.sec_off + h.nsec * sizeof(IMAGE_SECTION_HEADER);
    memcpy(img, file, hdr < size ? (hdr < info.size ? hdr : info.size) : (size < info.size ? size : info.size));
    const bool small_align = h.sect_align < EMU_PAGE;
    for (u32 i = 0; i < h.nsec; ++i) {
        IMAGE_SECTION_HEADER s;
        memcpy(&s, file + h.sec_off + i * sizeof(s), sizeof(s));
        if (s.VirtualAddress >= info.size) continue;
        u64 raw = s.SizeOfRawData;
        const u64 vsize = s.Misc.VirtualSize ? s.Misc.VirtualSize : s.SizeOfRawData;
        if (raw > vsize) raw = vsize;
        if (raw > info.size - s.VirtualAddress) raw = info.size - s.VirtualAddress;
        const u64 roff = s.PointerToRawData;
        if (!raw || roff >= size) continue;
        if (raw > size - roff) raw = size - roff;
        memcpy(img + s.VirtualAddress, file + roff, raw);
    }
    const u64 delta = base - info.preferred_base;
    if (delta) {
        info.reloc_skipped = relocate(img, info.size, h.reloc, delta);
        info.relocated = true;
        // The mapped headers carry the new base (OptionalHeader.ImageBase is at +0x18 of the optional header).
        const u64 ib_off = (u64)h.nt + 4 + sizeof(IMAGE_FILE_HEADER) + offsetof(IMAGE_OPTIONAL_HEADER64, ImageBase);
        if (ib_off + 8 <= info.size) memcpy(img + ib_off, &base, 8);
    }
    u8 rc = emu_mem_map(m, base, info.size, EMU_PROT_RW, EMU_MEM_IMAGE);
    if (rc != EMU_MEM_OK) {
        VirtualFree(img, 0, MEM_RELEASE);
        return rc == EMU_MEM_E_LIMIT ? WIN_STATUS_NO_MEMORY : WIN_STATUS_CONFLICTING_ADDRESSES;
    }
    const u64 done = emu_mem_poke(m, base, img, info.size);
    VirtualFree(img, 0, MEM_RELEASE);
    if (done != info.size) {
        emu_mem_release(m, base);
        return WIN_STATUS_NO_MEMORY;
    }
    // Protections: headers read-only, sections per characteristics, gaps read-only. Images with a section alignment
    // below the page size are mapped as one read / write / execute view (as the kernel does).
    if (small_align) {
        emu_mem_protect(m, base, info.size, EMU_PROT_RWX, nullptr);
    } else {
        emu_mem_protect(m, base, info.size, EMU_PROT_R, nullptr);
        for (u32 i = 0; i < h.nsec; ++i) {
            IMAGE_SECTION_HEADER s;
            memcpy(&s, file + h.sec_off + i * sizeof(s), sizeof(s));
            const u64 vsize = s.Misc.VirtualSize ? s.Misc.VirtualSize : s.SizeOfRawData;
            if (!vsize || s.VirtualAddress >= info.size) continue;
            const u64 lo = emu_page_down(s.VirtualAddress);
            u64 hi = emu_page_up((u64)s.VirtualAddress + vsize);
            if (hi > info.size) hi = info.size;
            const u8 prot = section_prot(s.Characteristics);
            emu_mem_protect(m, base + lo, hi - lo, prot ? prot : EMU_PROT_NONE, nullptr);
        }
    }
    info.base = base;
    info.entry = info.entry_rva ? base + info.entry_rva : 0;
    if (out) *out = info;
    if (p->boot) {
        WinModule* mod = vec_push(&p->boot->modules);
        if (mod) {
            mod->base = base;
            mod->size = info.size;
            mod->entry = info.entry;
            if (name) {
                const wchar_t* slash = wcsrchr(name, L'\\');
                wcsncpy_s(mod->name, ARRAY_COUNT(mod->name), slash ? slash + 1 : name, _TRUNCATE);
            }
        }
    }
    win_api_stubs_attach(p, base, info.size);
    return WIN_STATUS_SUCCESS;
}

void win_module_unmapped(WinProcess* p, u64 base) {
    win_api_stubs_detach(p, base);
    if (!p->boot) return;
    Vec<WinModule>& v = p->boot->modules;
    for (u32 i = 0; i < v.count; ++i)
        if (v.data[i].base == base) {
            memmove(&v.data[i], &v.data[i + 1], (v.count - i - 1) * sizeof(WinModule));
            --v.count;
            return;
        }
}

const WinModule* win_module_at(const WinProcess* p, u64 va) {
    if (!p->boot) return nullptr;
    const Vec<WinModule>& v = p->boot->modules;
    for (u32 i = 0; i < v.count; ++i)
        if (va >= v.data[i].base && va - v.data[i].base < v.data[i].size) return &v.data[i];
    return nullptr;
}

bool win_image_name_at(WinProcess* p, u64 va, char* name, u32 cap, u64* base) {
    if (!cap) return false;
    if (const WinModule* m = win_module_at(p, va)) {
        snprintf(name, cap, "%ls", m->name);
        *base = m->base;
        return true;
    }
    EmuMemInfo mi;
    if (!emu_mem_query(&p->emu->mem, emu_page_down(va), &mi) || mi.state == EMU_PAGE_FREE || mi.type != EMU_MEM_IMAGE)
        return false;
    EmuMem* m = &p->emu->mem;
    const u64 b = mi.alloc_base;
    *base = b;
    snprintf(name, cap, "image@%llX", (unsigned long long)b);
    IMAGE_DOS_HEADER dos;
    IMAGE_NT_HEADERS64 nt;
    if (emu_mem_peek(m, b, &dos, sizeof(dos)) != sizeof(dos) || dos.e_magic != IMAGE_DOS_SIGNATURE ||
        emu_mem_peek(m, b + (u32)dos.e_lfanew, &nt, sizeof(nt)) != sizeof(nt) || nt.OptionalHeader.NumberOfRvaAndSizes < 1)
        return true;
    const IMAGE_DATA_DIRECTORY d = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    IMAGE_EXPORT_DIRECTORY ed;
    if (!d.VirtualAddress || emu_mem_peek(m, b + d.VirtualAddress, &ed, sizeof(ed)) != sizeof(ed) || !ed.Name) return true;
    char buf[64] = {};
    emu_mem_peek(m, b + ed.Name, buf, sizeof(buf) - 1);
    if (buf[0]) snprintf(name, cap, "%s", buf);
    return true;
}

u64 win_export_find(WinProcess* p, u64 image_base, const char* name) {
    EmuMem* m = &p->emu->mem;
    IMAGE_DOS_HEADER dos;
    if (emu_mem_peek(m, image_base, &dos, sizeof(dos)) != sizeof(dos) || dos.e_magic != IMAGE_DOS_SIGNATURE) return 0;
    IMAGE_NT_HEADERS64 nt;
    if (emu_mem_peek(m, image_base + (u32)dos.e_lfanew, &nt, sizeof(nt)) != sizeof(nt)) return 0;
    if (nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC || nt.OptionalHeader.NumberOfRvaAndSizes < 1) return 0;
    const IMAGE_DATA_DIRECTORY d = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    const u64 size = nt.OptionalHeader.SizeOfImage;
    IMAGE_EXPORT_DIRECTORY ed;
    if (!d.VirtualAddress || d.VirtualAddress >= size ||
        emu_mem_peek(m, image_base + d.VirtualAddress, &ed, sizeof(ed)) != sizeof(ed))
        return 0;
    const u32 n = ed.NumberOfNames < 0x100000 ? ed.NumberOfNames : 0x100000;
    const u32 want = (u32)strlen(name);
    // Names are sorted: binary search like the loader.
    u32 lo = 0, hi = n;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        u32 name_rva = 0;
        if (emu_mem_peek(m, image_base + ed.AddressOfNames + 4ull * mid, &name_rva, 4) != 4) return 0;
        char buf[256];
        const u64 got = emu_mem_peek(m, image_base + name_rva, buf, want + 1 < sizeof(buf) ? want + 1 : sizeof(buf));
        if (!got) return 0;
        int c = strncmp(name, buf, got);
        if (!c && got == want + 1) {
            u16 ord = 0;
            u32 fn = 0;
            if (emu_mem_peek(m, image_base + ed.AddressOfNameOrdinals + 2ull * mid, &ord, 2) != 2) return 0;
            if (ord >= ed.NumberOfFunctions) return 0;
            if (emu_mem_peek(m, image_base + ed.AddressOfFunctions + 4ull * ord, &fn, 4) != 4 || !fn) return 0;
            if (fn >= d.VirtualAddress && fn < (u64)d.VirtualAddress + d.Size) return 0;     // forwarder
            return image_base + fn;
        }
        if (!c) c = 1;              // short read at the end of guest memory: treat as "name > buf"
        if (c < 0) hi = mid;
        else lo = mid + 1;
    }
    return 0;
}

bool win_dll_read(const WinProcess* p, const wchar_t* name, MappedFile* out) {
    memset(out, 0, sizeof(*out));
    if (!p->boot || !name || !*name || wcschr(name, L'\\') || wcschr(name, L'/') || wcschr(name, L':') || wcsstr(name, L".."))
        return false;
    wchar_t path[600];
    if (_snwprintf_s(path, ARRAY_COUNT(path), _TRUNCATE, L"%s\\%s", p->boot->dll_dir, name) < 0) return false;
    return file_map(out, path);
}

bool win_pe_version(const u8* file, u64 size, u16 ver[4]) {
    // VS_FIXEDFILEINFO follows L"VS_VERSION_INFO" in the RT_VERSION resource; its signature is 0xFEEF04BD.
    static const wchar_t key[] = L"VS_VERSION_INFO";
    const u64 klen = sizeof(key);
    for (u64 i = 0; i + klen + 4 + 52 <= size; i += 2) {
        if (memcmp(file + i, key, klen)) continue;
        for (u64 j = i + klen; j < i + klen + 8 && j + 52 <= size; j += 2) {
            u32 sig;
            memcpy(&sig, file + j, 4);
            if (sig != 0xFEEF04BD) continue;
            u32 ms, ls;
            memcpy(&ms, file + j + 16, 4);      // dwProductVersionMS
            memcpy(&ls, file + j + 20, 4);
            ver[0] = (u16)(ms >> 16);
            ver[1] = (u16)ms;
            ver[2] = (u16)(ls >> 16);
            ver[3] = (u16)ls;
            return true;
        }
    }
    return false;
}
