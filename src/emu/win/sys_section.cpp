// Sections and views (sys.h): NtCreateSection(Ex) / NtOpenSection / NtMapViewOfSection(Ex) /
// NtUnmapViewOfSection(Ex) / NtQuerySection / NtExtendSection / NtAreMappedFilesTheSame. SEC_IMAGE views go through
// the bring-up's mapper (win_map_image: headers + sections laid out, relocated like the kernel's ASLR mapping, added
// to the module list); views are recorded in WinSys.views (base -> section) for unmapping and file-name queries.
//
// Data views are copies: a view gets the file's bytes when mapped, writes to it never reach the file, and two views of
// one pagefile-backed section don't share memory (one EmuMem has no aliasing of frames between addresses).
#include "emu/win/sys.h"
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

namespace {

constexpr u32 SEC_IMAGE = 0x1000000, SEC_RESERVE = 0x4000000, SEC_IMAGE_NO_EXECUTE = 0x11000000;
constexpr u64 USER_LO = 0x10000, USER_HI = 0x7FFFFFFF0000ull;

}  // namespace

WinSysSection* win_sys_section(WinProcess* p, u64 h, u32* index) {
    WinObject* o = win_handle_get(p, h, WIN_OBJ_SECTION);
    if (!o || !o->data || o->data > p->sys->sections.count) return nullptr;
    if (index) *index = o->data - 1;
    return &p->sys->sections.data[o->data - 1];
}

namespace {

WinSysView* view_at(WinProcess* p, u64 alloc_base) {
    for (u32 i = 0; i < p->sys->views.count; ++i)
        if (p->sys->views.data[i].base == alloc_base) return &p->sys->views.data[i];
    return nullptr;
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
            if (const u32 st = win_image_parse(bytes, fsize, &sec.img)) return st;
            sec.size = sec.img.size;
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
    free(s->sections.data[slot].init);     // a reused slot's old contents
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
}  // namespace

u32 win_sys_map_view(WinSyscall* sc, u32 index, u64* base, u64 offset, u64* size, u32 win_prot, u32 alloc_type) {
    WinProcess* p = sc->proc;
    WinSysSection* sec = &p->sys->sections.data[index];
    EmuMem* m = &sc->e->mem;
    if (!vec_reserve(&p->sys->views, p->sys->views.count + 1)) return WIN_STATUS_NO_MEMORY;
    if (sec->image) {
        u64 fsize;
        const u8* bytes = win_sys_node_bytes(p, sec->node, &fsize);
        if (!bytes) return WIN_STATUS_UNSUCCESSFUL;
        wchar_t path[1024], *name = path;
        if (win_vfs_path(p->vfs, sec->node, path, ARRAY_COUNT(path))) {
            if (wchar_t* slash = wcsrchr(path, '\\')) name = slash + 1;
        } else {
            path[0] = 0;
        }
        WinImageInfo info;
        const u32 st = win_map_image(p, bytes, fsize, *base, name, &info);
        if (st & 0x80000000u) return st;
        p->sys->sections.data[index].views++;
        vec_push(&p->sys->views, WinSysView{ info.base, index, true });
        *base = info.base;
        *size = info.size;
        return st;      // SUCCESS also when relocated: the header names the new base, as after the kernel's relocation
    }
    if (offset & 0xFFFF) return 0xC0000220;     // STATUS_MAPPED_ALIGNMENT
    if (offset >= sec->size) return WIN_STATUS_INVALID_VIEW_SIZE;
    u64 n = *size ? *size : sec->size - offset;
    if (n > sec->size - offset && !(sec->attrs & SEC_RESERVE)) return WIN_STATUS_INVALID_VIEW_SIZE;
    if (!n || n > USER_HI || emu_page_up(n) < n) return WIN_STATUS_INVALID_VIEW_SIZE;
    n = emu_page_up(n);
    bool ok;
    const u8 prot = win_prot_to_emu(win_prot ? win_prot : sec->prot, &ok);
    if (!ok) return WIN_STATUS_INVALID_PAGE_PROTECTION;
    u64 b = *base;
    u64 probe;
    if (b) {
        b &= ~0xFFFFull;
        if (b < USER_LO || b >= USER_HI || n > USER_HI - b) return WIN_STATUS_INVALID_PARAMETER;
    } else if (sec->prefer_base && sec->prefer_base <= USER_HI && n <= USER_HI - sec->prefer_base &&
               emu_mem_find_free(m, sec->prefer_base, sec->prefer_base + n, n, 0x10000, false, &probe) &&
               probe == sec->prefer_base) {
        b = sec->prefer_base;
    } else if (!emu_mem_find_free(m, USER_LO, USER_HI, n, 0x10000, (alloc_type & 0x100000) != 0, &b)) {
        return WIN_STATUS_NO_MEMORY;
    }
    const u8 rc = emu_mem_reserve(m, b, n, prot, EMU_MEM_MAPPED);
    if (rc != EMU_MEM_OK) return rc == EMU_MEM_E_CONFLICT ? WIN_STATUS_CONFLICTING_ADDRESSES : WIN_STATUS_NO_MEMORY;
    if (!(sec->attrs & SEC_RESERVE) || sec->node) {
        const u8 crc = emu_mem_commit(m, b, n, EMU_PROT_RW);
        if (crc != EMU_MEM_OK) {
            emu_mem_release(m, b);
            return crc == EMU_MEM_E_CONFLICT ? WIN_STATUS_CONFLICTING_ADDRESSES : WIN_STATUS_NO_MEMORY;
        }
        if (sec->node) {
            u64 fsize;
            const u8* bytes = win_sys_node_bytes(p, sec->node, &fsize);
            if (bytes && offset < fsize) emu_mem_poke(m, b, bytes + offset, fsize - offset < n ? fsize - offset : n);
        } else if (sec->init && offset < sec->init_size) {
            emu_mem_poke(m, b, sec->init + offset, sec->init_size - offset < n ? sec->init_size - offset : n);
        }
        emu_mem_protect(m, b, n, prot, nullptr);
    }
    p->sys->sections.data[index].views++;
    vec_push(&p->sys->views, WinSysView{ b, index, false });
    *base = b;
    *size = n;
    return WIN_STATUS_SUCCESS;
}

namespace {

u32 unmap_view(WinSyscall* sc, u64 va) {
    WinProcess* p = sc->proc;
    EmuMem* m = &sc->e->mem;
    EmuMemInfo mi;
    if (!emu_mem_query(m, va, &mi) || mi.state == EMU_PAGE_FREE || mi.type == EMU_MEM_PRIVATE) return WIN_STATUS_NOT_MAPPED_VIEW;
    const u64 base = mi.alloc_base;
    if (emu_mem_release(m, base) != EMU_MEM_OK) return WIN_STATUS_NOT_MAPPED_VIEW;
    if (mi.type == EMU_MEM_IMAGE && p->boot) win_module_unmapped(p, base);
    if (WinSysView* v = view_at(p, base)) {
        WinSysSection* sec = &p->sys->sections.data[v->section];
        if (sec->views) --sec->views;
        if (!sec->views && !sec->obj_refs) sec->live = 0;
        *v = p->sys->views.data[--p->sys->views.count];
    }
    return WIN_STATUS_SUCCESS;
}

}  // namespace

// VFS node behind a mapped view (0 = none / not a view of a file section).
u32 win_sys_view_node(WinProcess* p, u64 alloc_base) {
    WinSysView* v = p->sys ? view_at(p, alloc_base) : nullptr;
    return v ? p->sys->sections.data[v->section].node : 0;
}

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
    if (!obj) {
        const u32 st = win_sys_csr_open_section(sc, &oa, (u32)win_sys_arg(sc, 1), win_sys_arg(sc, 0));
        if (st == WIN_STATUS_OBJECT_NAME_NOT_FOUND) win_sys_note(p, "NtOpenSection %.80ls: not found", oa.name);
        return st;
    }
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
    if (!win_sys_section(p, win_sys_arg(sc, 0), &index)) return WIN_STATUS_INVALID_HANDLE;
    if (!win_sys_is_self(p, win_sys_arg(sc, 1))) return WIN_STATUS_ACCESS_DENIED;
    const u64 pbase = win_sys_arg(sc, 2), poff = win_sys_arg(sc, 5), psize = win_sys_arg(sc, 6);
    u64 base, off = 0, size;
    if (!win_sys_get_u64(sc, pbase, &base) || !win_sys_get_u64(sc, psize, &size)) return WIN_STATUS_ACCESS_VIOLATION;
    if (poff && !win_sys_get_u64(sc, poff, &off)) return WIN_STATUS_ACCESS_VIOLATION;
    const u32 st = win_sys_map_view(sc, index, &base, off, &size, (u32)win_sys_arg(sc, 9), (u32)win_sys_arg(sc, 8));
    if (st & 0x80000000u) return st;
    if (!win_sys_put_u64(sc, pbase, base) || !win_sys_put_u64(sc, psize, size)) return WIN_STATUS_ACCESS_VIOLATION;
    return st;
}

// NtMapViewOfSectionEx(SectionHandle, ProcessHandle, *BaseAddress, *SectionOffset, *ViewSize, AllocationType,
//                      Win32Protect, ExtendedParameters, ExtendedParameterCount)
WIN_SYSCALL(NtMapViewOfSectionEx) {
    WinProcess* p = sc->proc;
    u32 index;
    if (!win_sys_section(p, win_sys_arg(sc, 0), &index)) return WIN_STATUS_INVALID_HANDLE;
    if (!win_sys_is_self(p, win_sys_arg(sc, 1))) return WIN_STATUS_ACCESS_DENIED;
    const u64 pbase = win_sys_arg(sc, 2), poff = win_sys_arg(sc, 3), psize = win_sys_arg(sc, 4);
    u64 base, off = 0, size;
    if (!win_sys_get_u64(sc, pbase, &base) || !win_sys_get_u64(sc, psize, &size)) return WIN_STATUS_ACCESS_VIOLATION;
    if (poff && !win_sys_get_u64(sc, poff, &off)) return WIN_STATUS_ACCESS_VIOLATION;
    const u32 st = win_sys_map_view(sc, index, &base, off, &size, (u32)win_sys_arg(sc, 6), (u32)win_sys_arg(sc, 5));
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

// SECTION_IMAGE_INFORMATION (0x40 bytes) of a parsed image; `base` = where it is (or would be) mapped.
void win_sys_image_info(u8* b, const WinImageInfo& f, u64 base) {
    memset(b, 0, 0x40);
    const u64 entry = base + f.entry_rva;
    const u32 subsys = f.subsystem;
    memcpy(b + 0x00, &entry, 8);
    memcpy(b + 0x10, &f.stack_reserve, 8);
    memcpy(b + 0x18, &f.stack_commit, 8);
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
}

// NtQuerySection(SectionHandle, Class, Info, Length, *ReturnLength)
WIN_SYSCALL(NtQuerySection) {
    WinProcess* p = sc->proc;
    WinSysSection* sec = win_sys_section(p, win_sys_arg(sc, 0), nullptr);
    if (!sec) return WIN_STATUS_INVALID_HANDLE;
    const u32 cls = (u32)win_sys_arg(sc, 1);
    const u64 buf = win_sys_arg(sc, 2), ret = win_sys_arg(sc, 4);
    const u32 len = (u32)win_sys_arg(sc, 3);
    if (cls == 0) {     // SectionBasicInformation
        struct { u64 base; u32 attrs, pad; u64 size; } b = { 0, sec->attrs | (sec->node ? 0x800000u : 0), 0, sec->size };
        return win_sys_put_info(sc, buf, len, ret, &b, sizeof(b));
    }
    if (cls == 1) {     // SectionImageInformation: entry at the file's preferred base
        if (!sec->image) return WIN_STATUS_SECTION_NOT_IMAGE;
        u8 b[0x40];
        win_sys_image_info(b, sec->img, sec->img.preferred_base);
        return win_sys_put_info(sc, buf, len, ret, b, sizeof(b));
    }
    win_sys_note(p, "NtQuerySection class %u", cls);
    return WIN_STATUS_INVALID_INFO_CLASS;
}

WIN_SYSCALL(NtExtendSection) {
    WinSysSection* sec = win_sys_section(sc->proc, win_sys_arg(sc, 0), nullptr);
    if (!sec) return WIN_STATUS_INVALID_HANDLE;
    if (sec->init) return WIN_STATUS_ACCESS_DENIED;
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
    const u32 na = win_sys_view_node(p, a.alloc_base), nb = win_sys_view_node(p, b.alloc_base);
    return na && na == nb ? WIN_STATUS_SUCCESS : 0xC00000D4;   // STATUS_NOT_SAME_DEVICE
}
