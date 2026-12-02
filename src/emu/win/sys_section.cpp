// Sections and views (sys.h): NtCreateSection / NtOpenSection / NtMapViewOfSection(Ex) / NtUnmapViewOfSection(Ex) /
// NtQuerySection, the PE image mapper (SEC_IMAGE: headers + sections laid out, relocated like the kernel's ASLR
// mapping), and the NLS file mappings (NtInitializeNlsFiles / NtGetNlsSectionPtr).
//
// Views are copies: a data view gets the file's bytes when mapped, writes to it never reach the file, and two views
// of one pagefile-backed section don't share memory (one EmuMem has no aliasing of frames between addresses).
#include "emu/win/sys.h"
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

namespace {

constexpr u32 SEC_IMAGE = 0x1000000, SEC_RESERVE = 0x4000000, SEC_IMAGE_NO_EXECUTE = 0x11000000;
constexpr u64 USER_LO = 0x10000, USER_HI = 0x7FFFFFFF0000ull;
constexpr u64 DLL_LO = 0x7FF000000000ull, DLL_HI = 0x7FFFFFFE0000ull;     // where ASLR puts 64-bit DLLs
constexpr u32 MAX_IMAGE = 1u << 30;
constexpr u32 MAX_SECTIONS = 96;

u16 rd16(const u8* p) { u16 v; memcpy(&v, p, 2); return v; }
u32 rd32(const u8* p) { u32 v; memcpy(&v, p, 4); return v; }
u64 rd64(const u8* p) { u64 v; memcpy(&v, p, 8); return v; }

struct PeHdr {
    u32 nt;                 // offset of "PE\0\0"
    u32 opt;                // optional header offset
    bool pe64;
    u16 nsec;
    u32 sec;                // section table offset
    u32 size_of_image, size_of_headers, section_align;
    u64 image_base;
    u32 reloc_rva, reloc_size;
};

bool parse_hdr(const u8* f, u64 size, PeHdr* h, u32* status) {
    *status = WIN_STATUS_INVALID_IMAGE_NOT_MZ;
    if (size < 0x40 || f[0] != 'M' || f[1] != 'Z') return false;
    *status = WIN_STATUS_INVALID_IMAGE_FORMAT;
    h->nt = rd32(f + 0x3C);
    if (h->nt > size || size - h->nt < 24 + 0x70 || rd32(f + h->nt) != 0x00004550) return false;
    const u8* fh = f + h->nt + 4;
    h->nsec = rd16(fh + 2);
    const u16 opt_size = rd16(fh + 16);
    h->opt = h->nt + 24;
    const u16 magic = rd16(f + h->opt);
    if (magic != 0x20B && magic != 0x10B) return false;
    h->pe64 = magic == 0x20B;
    const u8* o = f + h->opt;
    h->section_align = rd32(o + 32);
    h->size_of_image = rd32(o + 56);
    h->size_of_headers = rd32(o + 60);
    h->image_base = h->pe64 ? rd64(o + 24) : rd32(o + 28);
    const u32 ndirs = rd32(o + (h->pe64 ? 108 : 92));
    const u32 dir5 = h->opt + (h->pe64 ? 152 : 136);
    h->reloc_rva = h->reloc_size = 0;
    if (ndirs > 5 && (u64)dir5 + 8 <= size) {
        h->reloc_rva = rd32(f + dir5);
        h->reloc_size = rd32(f + dir5 + 4);
    }
    h->sec = h->opt + opt_size;
    if (!h->nsec || h->nsec > MAX_SECTIONS || (u64)h->sec + 40ull * h->nsec > size) return false;
    if (!h->size_of_image || h->size_of_image > MAX_IMAGE || h->size_of_headers > h->size_of_image) return false;
    if (!h->section_align || (h->section_align & (h->section_align - 1))) return false;
    if (h->image_base & 0xFFFF) return false;
    *status = WIN_STATUS_SUCCESS;
    return true;
}

u8 section_prot(u32 ch) {
    u8 p = 0;
    if (ch & 0x40000000) p |= EMU_PROT_R;
    if (ch & 0x80000000) p |= EMU_PROT_W | EMU_PROT_R;
    if (ch & 0x20000000) p |= EMU_PROT_X | EMU_PROT_R;
    return p ? p : EMU_PROT_R;
}

}  // namespace

bool win_image_facts(const u8* f, u64 size, WinSysImageFacts* out, u32* status) {
    memset(out, 0, sizeof(*out));
    PeHdr h;
    if (!parse_hdr(f, size, &h, status)) return false;
    const u8* fh = f + h.nt + 4;
    const u8* o = f + h.opt;
    out->machine = rd16(fh);
    out->characteristics = rd16(fh + 18);
    out->image_base = h.image_base;
    out->size_of_image = h.size_of_image;
    out->entry_rva = rd32(o + 16);
    out->os_major = rd16(o + 40);
    out->os_minor = rd16(o + 42);
    out->subsystem_major = rd16(o + 48);
    out->subsystem_minor = rd16(o + 50);
    out->checksum = rd32(o + 64);
    out->subsystem = rd16(o + 68);
    out->dll_characteristics = rd16(o + 70);
    out->stack_reserve = h.pe64 ? rd64(o + 72) : rd32(o + 72);
    out->stack_commit = h.pe64 ? rd64(o + 80) : rd32(o + 76);
    out->loader_flags = rd32(o + (h.pe64 ? 104 : 88));
    out->file_size = (u32)(size > 0xFFFFFFFF ? 0xFFFFFFFF : size);
    out->relocatable = !(out->characteristics & 1);    // not IMAGE_FILE_RELOCS_STRIPPED (no .reloc = nothing to fix)
    for (u32 i = 0; i < h.nsec; ++i) {
        const u32 ch = rd32(f + h.sec + 40 * i + 36);
        if (ch & (0x20 | 0x20000000)) out->has_code = true;
    }
    return true;
}

u32 win_image_map(WinProcess* p, const u8* f, u64 fsize, u64* base_io, u64* size_out, u32 tag) {
    PeHdr h;
    u32 st;
    if (!parse_hdr(f, fsize, &h, &st)) return st;
    WinSysImageFacts facts;
    win_image_facts(f, fsize, &facts, &st);
    const u32 img_size = (u32)emu_page_up(h.size_of_image);
    // lay out in host memory first
    u8* img = (u8*)calloc(1, img_size);
    if (!img) return WIN_STATUS_NO_MEMORY;
    const u32 hdr = (u32)(h.size_of_headers < fsize ? h.size_of_headers : fsize);
    memcpy(img, f, hdr);
    for (u32 i = 0; i < h.nsec; ++i) {
        const u8* s = f + h.sec + 40 * i;
        const u32 vsize = rd32(s + 8), va = rd32(s + 12), raw = rd32(s + 16), ptr = rd32(s + 20);
        if (va >= img_size) continue;
        u64 n = raw;
        if (vsize && n > vsize) n = vsize;
        if (n > img_size - va) n = img_size - va;
        if (ptr >= fsize) continue;
        if (n > fsize - ptr) n = fsize - ptr;
        memcpy(img + va, f + ptr, (size_t)n);
    }
    // placement
    EmuMem* m = &p->emu->mem;
    u64 base = *base_io;
    const bool dll = (facts.characteristics & 0x2000) != 0;
    const bool dynamic = (facts.dll_characteristics & 0x40) != 0;
    if (base) {
        if (base & 0xFFFF) {
            free(img);
            return WIN_STATUS_INVALID_PARAMETER;
        }
    } else {
        u64 cand = 0;
        if (!(dll && dynamic) && h.image_base >= USER_LO && h.image_base + img_size <= USER_HI &&
            emu_mem_find_free(m, h.image_base, h.image_base + img_size, img_size, 0x10000, false, &cand) &&
            cand == h.image_base) {
            base = cand;
        } else if (!facts.relocatable && h.image_base) {
            free(img);
            return WIN_STATUS_CONFLICTING_ADDRESSES;
        } else if (!emu_mem_find_free(m, DLL_LO, DLL_HI, img_size, 0x10000, true, &base) &&
                   !emu_mem_find_free(m, USER_LO, USER_HI, img_size, 0x10000, true, &base)) {
            free(img);
            return WIN_STATUS_NO_MEMORY;
        }
    }
    // relocate (the kernel does it for ASLR images; the header ImageBase then names the new base)
    const i64 delta = (i64)(base - h.image_base);
    if (delta) {
        if (!facts.relocatable) {
            free(img);
            return WIN_STATUS_CONFLICTING_ADDRESSES;
        }
        u32 off = h.reloc_rva;
        const u64 end = (u64)h.reloc_rva + h.reloc_size;
        while ((u64)off + 8 <= end && (u64)off + 8 <= img_size) {
            const u32 page = rd32(img + off), bsize = rd32(img + off + 4);
            if (bsize < 8 || (u64)off + bsize > end || (u64)off + bsize > img_size) break;
            for (u32 k = 8; k + 2 <= bsize; k += 2) {
                const u16 e = rd16(img + off + k);
                const u64 site = (u64)page + (e & 0xFFF);
                switch (e >> 12) {
                    case 10:
                        if (site + 8 <= img_size) {
                            const u64 v = rd64(img + site) + (u64)delta;
                            memcpy(img + site, &v, 8);
                        }
                        break;
                    case 3:
                        if (site + 4 <= img_size) {
                            const u32 v = rd32(img + site) + (u32)delta;
                            memcpy(img + site, &v, 4);
                        }
                        break;
                }
            }
            off += bsize;
        }
        if ((u64)h.opt + 32 <= img_size) {
            if (h.pe64) memcpy(img + h.opt + 24, &base, 8);
            else {
                const u32 b32 = (u32)base;
                memcpy(img + h.opt + 28, &b32, 4);
            }
        }
    }
    // map: reserve as image, write, then per-section protections
    u8 rc = emu_mem_reserve(m, base, img_size, EMU_PROT_RWX, EMU_MEM_IMAGE, tag);
    if (rc != EMU_MEM_OK) {
        free(img);
        return rc == EMU_MEM_E_CONFLICT ? WIN_STATUS_CONFLICTING_ADDRESSES : WIN_STATUS_NO_MEMORY;
    }
    emu_mem_commit(m, base, img_size, EMU_PROT_RW);
    emu_mem_poke(m, base, img, img_size);
    free(img);
    if (h.section_align < EMU_PAGE) {
        emu_mem_protect(m, base, img_size, EMU_PROT_RWX, nullptr);      // flat images: one writable-executable view
    } else {
        emu_mem_protect(m, base, img_size, EMU_PROT_R, nullptr);
        for (u32 i = 0; i < h.nsec; ++i) {
            const u8* s = f + h.sec + 40 * i;
            const u32 vsize = rd32(s + 8), va = rd32(s + 12), raw = rd32(s + 16), ch = rd32(s + 36);
            u64 n = vsize ? vsize : raw;
            n = (n + h.section_align - 1) & ~(u64)(h.section_align - 1);
            if (va >= img_size || !n) continue;
            if (n > img_size - va) n = img_size - va;
            emu_mem_protect(m, base + va, n, section_prot(ch), nullptr);
        }
    }
    *base_io = base;
    *size_out = img_size;
    return WIN_STATUS_SUCCESS;
}

namespace {

WinSysSection* section_of(WinProcess* p, u64 h, u32* index) {
    WinObject* o = win_handle_get(p, h, WIN_OBJ_SECTION);
    if (!o || !o->data || o->data > p->sys->sections.count) return nullptr;
    if (index) *index = o->data - 1;
    return &p->sys->sections.data[o->data - 1];
}

// NtCreateSection(Ex) common part.
u32 create_section(WinSyscall* sc, u64 out_handle, u32 access, u64 oa_va, u64 max_ptr, u32 prot, u32 attrs, u64 file) {
    WinProcess* p = sc->proc;
    WinSys* s = p->sys;
    WinObjAttr oa;
    if (const u32 st = win_sys_read_oa(sc, oa_va, &oa, true)) return st;
    if (oa.len) {
        const u32 old = win_sys_name_find(p, oa.name, oa.len);
        if (old && win_sys_obj(p, old)->type == WIN_OBJ_SECTION) {
            const u64 h = win_handle_add(p, old, access);
            if (!h || !win_sys_put_u64(sc, out_handle, h)) return WIN_STATUS_NO_MEMORY;
            return WIN_STATUS_OBJECT_NAME_EXISTS;
        }
    }
    u64 max = 0;
    if (max_ptr && !win_sys_get_u64(sc, max_ptr, &max)) return WIN_STATUS_ACCESS_VIOLATION;
    WinSysSection sec = {};
    sec.prot = prot;
    sec.attrs = attrs;
    sec.image = (attrs & SEC_IMAGE) != 0 || (attrs & SEC_IMAGE_NO_EXECUTE) == SEC_IMAGE_NO_EXECUTE;
    if (file) {
        WinSysFile* f = win_sys_file(p, file, nullptr);
        if (!f) return WIN_STATUS_INVALID_HANDLE;
        if (!f->node) return WIN_STATUS_INVALID_PARAMETER;          // devices can't be mapped
        u64 fsize;
        const u8* bytes = win_sys_node_bytes(p, f->node, &fsize);
        if (!bytes) return WIN_STATUS_UNSUCCESSFUL;
        sec.node = f->node;
        if (sec.image) {
            u32 st;
            if (!win_image_facts(bytes, fsize, &sec.img, &st)) return st;
            sec.size = emu_page_up(sec.img.size_of_image);
        } else {
            sec.size = max ? max : fsize;
            if (!sec.size) return 0xC000011E;      // STATUS_MAPPED_FILE_SIZE_ZERO
        }
    } else {
        if (sec.image) return 0xC0000020;     // STATUS_INVALID_FILE_FOR_SECTION
        if (!max) return WIN_STATUS_INVALID_PARAMETER;
        sec.size = max;
    }
    if (sec.size > (1ull << 36)) return WIN_STATUS_NO_MEMORY;
    u32 slot = 0;
    while (slot < s->sections.count && s->sections.data[slot].live) ++slot;
    if (slot == s->sections.count && !vec_push(&s->sections)) return WIN_STATUS_NO_MEMORY;
    sec.live = 1;
    sec.obj_refs = 1;
    s->sections.data[slot] = sec;
    const u64 h = win_handle_new(p, WIN_OBJ_SECTION, slot + 1, access);
    if (!h) {
        s->sections.data[slot].live = 0;
        return WIN_STATUS_NO_MEMORY;
    }
    if (oa.len) win_sys_name_add(p, oa.name, oa.len, win_handle_obj(p, h));
    if (!win_sys_put_u64(sc, out_handle, h)) {
        win_sys_close(p, h);
        return WIN_STATUS_ACCESS_VIOLATION;
    }
    return WIN_STATUS_SUCCESS;
}

// Maps a view of section `index`. *base 0 = anywhere; offset / size for data views (size 0 = to the end).
u32 map_view(WinSyscall* sc, u32 index, u64* base, u64 offset, u64* size, u32 win_prot, u32 alloc_type) {
    WinProcess* p = sc->proc;
    WinSysSection* sec = &p->sys->sections.data[index];
    const u32 tag = WIN_SYS_VIEW_TAG | index;
    EmuMem* m = &sc->e->mem;
    if (sec->image) {
        u64 fsize;
        const u8* bytes = win_sys_node_bytes(p, sec->node, &fsize);
        if (!bytes) return WIN_STATUS_UNSUCCESSFUL;
        const u64 want = *base;
        u64 b = want, sz = 0;
        const u32 st = win_image_map(p, bytes, fsize, &b, &sz, tag);
        if (st) return st;
        p->sys->sections.data[index].views++;
        *base = b;
        *size = sz;
        // not at the image's own preferred base (the header now names the new base, already relocated)
        return WIN_STATUS_SUCCESS;
    }
    if (offset & 0xFFFF) return 0xC0000220;     // STATUS_MAPPED_ALIGNMENT
    if (offset >= sec->size) return WIN_STATUS_INVALID_VIEW_SIZE;
    u64 n = *size ? *size : sec->size - offset;
    if (n > sec->size - offset && !(sec->attrs & SEC_RESERVE)) return WIN_STATUS_INVALID_VIEW_SIZE;
    n = emu_page_up(n);
    bool ok;
    const u8 prot = win_prot_to_emu(win_prot ? win_prot : sec->prot, &ok);
    if (!ok) return WIN_STATUS_INVALID_PAGE_PROTECTION;
    u64 b = *base;
    if (b) {
        b &= ~0xFFFFull;
    } else if (!emu_mem_find_free(m, USER_LO, USER_HI, n, 0x10000, (alloc_type & 0x100000) != 0, &b)) {
        return WIN_STATUS_NO_MEMORY;
    }
    const u8 rc = emu_mem_reserve(m, b, n, prot, EMU_MEM_MAPPED, tag);
    if (rc != EMU_MEM_OK) return rc == EMU_MEM_E_CONFLICT ? WIN_STATUS_CONFLICTING_ADDRESSES : WIN_STATUS_NO_MEMORY;
    if (!(sec->attrs & SEC_RESERVE) || sec->node) {
        emu_mem_commit(m, b, n, EMU_PROT_RW);
        if (sec->node) {
            u64 fsize;
            const u8* bytes = win_sys_node_bytes(p, sec->node, &fsize);
            if (bytes && offset < fsize) emu_mem_poke(m, b, bytes + offset, fsize - offset < n ? fsize - offset : n);
        }
        emu_mem_protect(m, b, n, prot, nullptr);
    }
    p->sys->sections.data[index].views++;
    *base = b;
    *size = n;
    return WIN_STATUS_SUCCESS;
}

u32 unmap_view(WinSyscall* sc, u64 va) {
    WinProcess* p = sc->proc;
    EmuMem* m = &sc->e->mem;
    EmuMemInfo mi;
    if (!emu_mem_query(m, va, &mi) || mi.state == EMU_PAGE_FREE || mi.type == EMU_MEM_PRIVATE) return WIN_STATUS_NOT_MAPPED_VIEW;
    const u32 tag = mi.alloc_tag;
    if (emu_mem_release(m, mi.alloc_base) != EMU_MEM_OK) return WIN_STATUS_NOT_MAPPED_VIEW;
    if ((tag & 0xF0000000u) == WIN_SYS_VIEW_TAG && (tag & 0x0FFFFFFFu) < p->sys->sections.count) {
        WinSysSection* sec = &p->sys->sections.data[tag & 0x0FFFFFFFu];
        if (sec->views) --sec->views;
        if (!sec->views && !sec->obj_refs) sec->live = 0;
    }
    return WIN_STATUS_SUCCESS;
}

}  // namespace

// NtCreateSection(*SectionHandle, DesiredAccess, ObjectAttributes, *MaximumSize, SectionPageProtection,
//                 AllocationAttributes, FileHandle)
WIN_SYSCALL(NtCreateSection) {
    return create_section(sc, win_sys_arg(sc, 0), (u32)win_sys_arg(sc, 1), win_sys_arg(sc, 2), win_sys_arg(sc, 3),
                          (u32)win_sys_arg(sc, 4), (u32)win_sys_arg(sc, 5), win_sys_arg(sc, 6));
}

// NtCreateSectionEx(..., FileHandle, ExtendedParameters, ExtendedParameterCount)
WIN_SYSCALL(NtCreateSectionEx) {
    return create_section(sc, win_sys_arg(sc, 0), (u32)win_sys_arg(sc, 1), win_sys_arg(sc, 2), win_sys_arg(sc, 3),
                          (u32)win_sys_arg(sc, 4), (u32)win_sys_arg(sc, 5), win_sys_arg(sc, 6));
}

// NtOpenSection(*SectionHandle, DesiredAccess, ObjectAttributes): named sections created in this process only;
// \KnownDlls\* is never found, so ntdll maps DLLs from their files.
WIN_SYSCALL(NtOpenSection) {
    WinProcess* p = sc->proc;
    WinObjAttr oa;
    if (const u32 st = win_sys_read_oa(sc, win_sys_arg(sc, 2), &oa, false)) return st;
    if (!oa.len) return WIN_STATUS_OBJECT_NAME_INVALID;
    if (oa.root) return WIN_STATUS_OBJECT_NAME_NOT_FOUND;       // relative to a directory (\KnownDlls): empty
    const u32 obj = win_sys_name_find(p, oa.name, oa.len);
    if (!obj) return WIN_STATUS_OBJECT_NAME_NOT_FOUND;
    if (win_sys_obj(p, obj)->type != WIN_OBJ_SECTION) return WIN_STATUS_OBJECT_TYPE_MISMATCH;
    const u64 h = win_handle_add(p, obj, (u32)win_sys_arg(sc, 1));
    if (!h) return WIN_STATUS_NO_MEMORY;
    return win_sys_put_u64(sc, win_sys_arg(sc, 0), h) ? WIN_STATUS_SUCCESS : WIN_STATUS_ACCESS_VIOLATION;
}

// NtMapViewOfSection(SectionHandle, ProcessHandle, *BaseAddress, ZeroBits, CommitSize, *SectionOffset, *ViewSize,
//                    InheritDisposition, AllocationType, Win32Protect)
WIN_SYSCALL(NtMapViewOfSection) {
    WinProcess* p = sc->proc;
    u32 index;
    if (!section_of(p, win_sys_arg(sc, 0), &index)) return WIN_STATUS_INVALID_HANDLE;
    if (!win_sys_is_self(p, win_sys_arg(sc, 1))) return WIN_STATUS_ACCESS_DENIED;
    const u64 pbase = win_sys_arg(sc, 2), poff = win_sys_arg(sc, 5), psize = win_sys_arg(sc, 6);
    u64 base, off = 0, size;
    if (!win_sys_get_u64(sc, pbase, &base) || !win_sys_get_u64(sc, psize, &size)) return WIN_STATUS_ACCESS_VIOLATION;
    if (poff && !win_sys_get_u64(sc, poff, &off)) return WIN_STATUS_ACCESS_VIOLATION;
    const u32 st = map_view(sc, index, &base, off, &size, (u32)win_sys_arg(sc, 9), (u32)win_sys_arg(sc, 8));
    if (st & 0x80000000u) return st;
    if (!win_sys_put_u64(sc, pbase, base) || !win_sys_put_u64(sc, psize, size)) return WIN_STATUS_ACCESS_VIOLATION;
    return st;
}

// NtMapViewOfSectionEx(SectionHandle, ProcessHandle, *BaseAddress, *SectionOffset, *ViewSize, AllocationType,
//                      Win32Protect, ExtendedParameters, ExtendedParameterCount)
WIN_SYSCALL(NtMapViewOfSectionEx) {
    WinProcess* p = sc->proc;
    u32 index;
    if (!section_of(p, win_sys_arg(sc, 0), &index)) return WIN_STATUS_INVALID_HANDLE;
    if (!win_sys_is_self(p, win_sys_arg(sc, 1))) return WIN_STATUS_ACCESS_DENIED;
    const u64 pbase = win_sys_arg(sc, 2), poff = win_sys_arg(sc, 3), psize = win_sys_arg(sc, 4);
    u64 base, off = 0, size;
    if (!win_sys_get_u64(sc, pbase, &base) || !win_sys_get_u64(sc, psize, &size)) return WIN_STATUS_ACCESS_VIOLATION;
    if (poff && !win_sys_get_u64(sc, poff, &off)) return WIN_STATUS_ACCESS_VIOLATION;
    const u32 st = map_view(sc, index, &base, off, &size, (u32)win_sys_arg(sc, 6), (u32)win_sys_arg(sc, 5));
    if (st & 0x80000000u) return st;
    if (!win_sys_put_u64(sc, pbase, base) || !win_sys_put_u64(sc, psize, size)) return WIN_STATUS_ACCESS_VIOLATION;
    return st;
}

// NtUnmapViewOfSection(ProcessHandle, BaseAddress)
WIN_SYSCALL(NtUnmapViewOfSection) {
    if (!win_sys_is_self(sc->proc, win_sys_arg(sc, 0))) return WIN_STATUS_ACCESS_DENIED;
    return unmap_view(sc, win_sys_arg(sc, 1));
}

// NtUnmapViewOfSectionEx(ProcessHandle, BaseAddress, Flags)
WIN_SYSCALL(NtUnmapViewOfSectionEx) {
    if (!win_sys_is_self(sc->proc, win_sys_arg(sc, 0))) return WIN_STATUS_ACCESS_DENIED;
    return unmap_view(sc, win_sys_arg(sc, 1));
}

// NtQuerySection(SectionHandle, Class, Info, Length, *ReturnLength)
WIN_SYSCALL(NtQuerySection) {
    WinProcess* p = sc->proc;
    WinSysSection* sec = section_of(p, win_sys_arg(sc, 0), nullptr);
    if (!sec) return WIN_STATUS_INVALID_HANDLE;
    const u32 cls = (u32)win_sys_arg(sc, 1);
    const u64 buf = win_sys_arg(sc, 2), ret = win_sys_arg(sc, 4);
    const u32 len = (u32)win_sys_arg(sc, 3);
    if (cls == 0) {     // SectionBasicInformation
        struct { u64 base; u32 attrs, pad; u64 size; } b = { 0, sec->attrs | (sec->node ? 0x800000u : 0), 0, sec->size };
        return win_sys_put_info(sc, buf, len, ret, &b, sizeof(b));
    }
    if (cls == 1) {     // SectionImageInformation (0x40)
        if (!sec->image) return WIN_STATUS_SECTION_NOT_IMAGE;
        const WinSysImageFacts& f = sec->img;
        u8 b[0x40] = {};
        const u64 entry = f.image_base + f.entry_rva;
        memcpy(b + 0x00, &entry, 8);
        memcpy(b + 0x10, &f.stack_reserve, 8);
        memcpy(b + 0x18, &f.stack_commit, 8);
        const u32 subsys = f.subsystem;
        memcpy(b + 0x20, &subsys, 4);
        memcpy(b + 0x24, &f.subsystem_minor, 2);
        memcpy(b + 0x26, &f.subsystem_major, 2);
        memcpy(b + 0x28, &f.os_major, 2);
        memcpy(b + 0x2A, &f.os_minor, 2);
        memcpy(b + 0x2C, &f.characteristics, 2);
        memcpy(b + 0x2E, &f.dll_characteristics, 2);
        memcpy(b + 0x30, &f.machine, 2);
        b[0x32] = f.has_code;
        b[0x33] = (f.dll_characteristics & 0x40) ? 0x04 : 0;     // ImageDynamicallyRelocated
        memcpy(b + 0x34, &f.loader_flags, 4);
        memcpy(b + 0x38, &f.file_size, 4);
        memcpy(b + 0x3C, &f.checksum, 4);
        return win_sys_put_info(sc, buf, len, ret, b, sizeof(b));
    }
    win_sys_note(p, "NtQuerySection class %u", cls);
    return WIN_STATUS_INVALID_INFO_CLASS;
}

WIN_SYSCALL(NtExtendSection) {
    WinSysSection* sec = section_of(sc->proc, win_sys_arg(sc, 0), nullptr);
    if (!sec) return WIN_STATUS_INVALID_HANDLE;
    u64 n;
    if (!win_sys_get_u64(sc, win_sys_arg(sc, 1), &n)) return WIN_STATUS_ACCESS_VIOLATION;
    if (n > sec->size && n <= (1ull << 36)) sec->size = n;
    return win_sys_put_u64(sc, win_sys_arg(sc, 1), sec->size) ? WIN_STATUS_SUCCESS : WIN_STATUS_ACCESS_VIOLATION;
}

// NtAreMappedFilesTheSame(File1MappedAsAnImage, File2MappedAsFile)
WIN_SYSCALL(NtAreMappedFilesTheSame) {
    WinProcess* p = sc->proc;
    EmuMemInfo a, b;
    if (!emu_mem_query(&sc->e->mem, win_sys_arg(sc, 0), &a) || !emu_mem_query(&sc->e->mem, win_sys_arg(sc, 1), &b) ||
        a.state == EMU_PAGE_FREE || b.state == EMU_PAGE_FREE)
        return WIN_STATUS_INVALID_ADDRESS;
    auto node_of = [&](u32 tag) -> u32 {
        if ((tag & 0xF0000000u) != WIN_SYS_VIEW_TAG || (tag & 0x0FFFFFFFu) >= p->sys->sections.count) return 0;
        return p->sys->sections.data[tag & 0x0FFFFFFFu].node;
    };
    const u32 na = node_of(a.alloc_tag), nb = node_of(b.alloc_tag);
    return na && na == nb ? WIN_STATUS_SUCCESS : 0xC00000D4;   // STATUS_NOT_SAME_DEVICE
}

// ---- NLS files ----

namespace {

// Maps a file of the DLL folder read-only; caches nothing (callers cache the base).
u32 map_system_file(WinSyscall* sc, const wchar_t* name, u64* base, u64* size) {
    WinProcess* p = sc->proc;
    wchar_t path[300];
    _snwprintf_s(path, ARRAY_COUNT(path), _TRUNCATE, L"C:\\Windows\\System32\\%s", name);
    const u32 node = win_vfs_lookup(p->vfs, path, (u32)wcslen(path));
    if (!node) return WIN_STATUS_OBJECT_NAME_NOT_FOUND;
    u64 fsize;
    const u8* bytes = win_sys_node_bytes(p, node, &fsize);
    if (!bytes || !fsize) return WIN_STATUS_UNSUCCESSFUL;
    const u64 n = emu_page_up(fsize);
    EmuMem* m = &sc->e->mem;
    u64 b;
    if (!emu_mem_find_free(m, USER_LO, USER_HI, n, 0x10000, false, &b)) return WIN_STATUS_NO_MEMORY;
    if (emu_mem_map(m, b, n, EMU_PROT_RW, EMU_MEM_MAPPED, 0) != EMU_MEM_OK) return WIN_STATUS_NO_MEMORY;
    emu_mem_poke(m, b, bytes, fsize);
    emu_mem_protect(m, b, n, EMU_PROT_R, nullptr);
    *base = b;
    *size = fsize;
    return WIN_STATUS_SUCCESS;
}

}  // namespace

// NtInitializeNlsFiles(*BaseAddress, *DefaultLocaleId, *DefaultCasingTableSize, *CurrentNLSVersion (optional))
WIN_SYSCALL(NtInitializeNlsFiles) {
    WinSys* s = sc->proc->sys;
    if (!s->nls_locale_base) {
        const u32 st = map_system_file(sc, L"locale.nls", &s->nls_locale_base, &s->nls_locale_size);
        if (st) return st;
    }
    if (!win_sys_put_u64(sc, win_sys_arg(sc, 0), s->nls_locale_base)) return WIN_STATUS_ACCESS_VIOLATION;
    if (win_sys_arg(sc, 1)) win_sys_put_u32(sc, win_sys_arg(sc, 1), 0x409);
    if (win_sys_arg(sc, 2)) win_sys_put_u64(sc, win_sys_arg(sc, 2), s->nls_locale_size);
    if (win_sys_arg(sc, 3)) win_sys_put_u32(sc, win_sys_arg(sc, 3), 0);
    return WIN_STATUS_SUCCESS;
}

// NtGetNlsSectionPtr(SectionType, SectionData, ContextData, *SectionPointer, *SectionSize): 11 = code page
// (c_<cp>.nls), 9 = normalization (norm*.nls).
WIN_SYSCALL(NtGetNlsSectionPtr) {
    const u32 type = (u32)win_sys_arg(sc, 0), data = (u32)win_sys_arg(sc, 1);
    wchar_t name[64];
    if (type == 11) {
        _snwprintf_s(name, ARRAY_COUNT(name), _TRUNCATE, L"C_%u.NLS", data);
    } else if (type == 9) {
        const wchar_t* n = data == 1 ? L"normnfc.nls" : data == 2 ? L"normnfd.nls" : data == 5 ? L"normnfkc.nls"
                         : data == 6 ? L"normnfkd.nls" : data == 13 ? L"normidna.nls" : nullptr;
        if (!n) return WIN_STATUS_INVALID_PARAMETER;
        wcscpy_s(name, ARRAY_COUNT(name), n);
    } else {
        win_sys_note(sc->proc, "NtGetNlsSectionPtr type %u", type);
        return WIN_STATUS_INVALID_PARAMETER;
    }
    u64 base, size;
    const u32 st = map_system_file(sc, name, &base, &size);
    if (st) return st;
    if (!win_sys_put_u64(sc, win_sys_arg(sc, 3), base)) return WIN_STATUS_ACCESS_VIOLATION;
    if (win_sys_arg(sc, 4)) win_sys_put_u32(sc, win_sys_arg(sc, 4), (u32)size);
    return WIN_STATUS_SUCCESS;
}
