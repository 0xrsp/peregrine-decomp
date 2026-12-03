// Virtual memory system calls over the emulator's region model (mem.h): allocate / free / protect / query, reads and
// writes of the own process, instruction-cache flushes. Windows rules: 64 KiB allocation granularity, user range
// [0x10000, 0x7FFFFFFEFFFF], PAGE_* protections, MEM_* types.
#include "emu/win/sys.h"
#include <string.h>
#include <wchar.h>

namespace {

constexpr u64 USER_LO = 0x10000;
constexpr u64 USER_HI = 0x7FFFFFFF0000ull;          // exclusive
constexpr u64 GRANULARITY = 0x10000;
constexpr u32 MEM_COMMIT = 0x1000, MEM_RESERVE = 0x2000, MEM_DECOMMIT = 0x4000, MEM_RELEASE = 0x8000,
              MEM_FREE = 0x10000, MEM_PRIVATE = 0x20000, MEM_MAPPED = 0x40000, MEM_RESET = 0x80000,
              MEM_TOP_DOWN = 0x100000, MEM_RESET_UNDO = 0x1000000, MEM_IMAGE = 0x1000000;

u32 mem_status(u8 st) {
    switch (st) {
        case EMU_MEM_OK: return WIN_STATUS_SUCCESS;
        case EMU_MEM_E_ARGS: return WIN_STATUS_INVALID_PARAMETER;
        case EMU_MEM_E_CONFLICT: return WIN_STATUS_CONFLICTING_ADDRESSES;
        case EMU_MEM_E_FREE: return WIN_STATUS_CONFLICTING_ADDRESSES;
        case EMU_MEM_E_NOT_COMMITTED: return WIN_STATUS_NOT_COMMITTED;
        case EMU_MEM_E_LIMIT: return WIN_STATUS_NO_MEMORY;
        case EMU_MEM_E_NOT_BASE: return WIN_STATUS_FREE_VM_NOT_AT_BASE;
    }
    return WIN_STATUS_UNSUCCESSFUL;
}

u32 mem_type(u8 t) { return t == EMU_MEM_IMAGE ? MEM_IMAGE : t == EMU_MEM_MAPPED ? MEM_MAPPED : MEM_PRIVATE; }

// Highest usable address (exclusive) for ZeroBits: 1..31 = that many high bits of a 32-bit address clear (x64
// meaning), >= 32 = a mask.
u64 zero_bits_limit(u64 zb) {
    if (!zb) return USER_HI;
    if (zb < 32) return (0xFFFFFFFFull >> zb) + 1;
    u64 m = zb;
    u32 bits = 64;
    while (bits && !(m >> 63)) {
        m <<= 1;
        --bits;
    }
    const u64 lim = bits >= 64 ? USER_HI : (1ull << bits);
    return lim < USER_HI ? lim : USER_HI;
}

struct AllocReq {
    u64 base, size;
    u32 type, prot;
    u64 lo, hi, align;
};

u32 allocate(WinSyscall* sc, AllocReq* r) {
    EmuMem* m = &sc->e->mem;
    if (!(r->type & (MEM_COMMIT | MEM_RESERVE | MEM_RESET | MEM_RESET_UNDO))) return WIN_STATUS_INVALID_PARAMETER;
    if (!r->size || r->size > USER_HI) return WIN_STATUS_INVALID_PARAMETER;
    if (r->base && (r->base < USER_LO || r->base >= USER_HI || r->size > USER_HI - r->base)) return WIN_STATUS_INVALID_PARAMETER;
    bool ok;
    const u8 prot = win_prot_to_emu(r->prot, &ok);
    if (!ok) return WIN_STATUS_INVALID_PAGE_PROTECTION;
    if (r->type & (MEM_RESET | MEM_RESET_UNDO)) {
        EmuMemInfo mi;
        if (!r->base || !emu_mem_query(m, r->base, &mi) || mi.state != EMU_PAGE_COMMITTED) return WIN_STATUS_CONFLICTING_ADDRESSES;
        r->base = emu_page_down(r->base);
        r->size = emu_page_up(r->size);
        return WIN_STATUS_SUCCESS;              // contents kept (allowed: reset pages may keep their data)
    }
    if ((r->type & MEM_RESERVE) || !r->base) {
        u64 start, end;
        if (r->base) {
            start = r->base & ~(GRANULARITY - 1);
            end = emu_page_up(r->base + r->size);
        } else {
            const u64 size = emu_page_up(r->size);
            const u64 align = r->align > GRANULARITY ? r->align : GRANULARITY;
            if (!emu_mem_find_free(m, r->lo, r->hi, size, align, (r->type & MEM_TOP_DOWN) != 0, &start)) return WIN_STATUS_NO_MEMORY;
            end = start + size;
        }
        if (end > USER_HI) return WIN_STATUS_INVALID_PARAMETER;
        if (const u32 st = mem_status(emu_mem_reserve(m, start, end - start, prot, EMU_MEM_PRIVATE))) return st;
        if (r->type & MEM_COMMIT) {
            const u32 st = mem_status(emu_mem_commit(m, start, end - start, prot));
            if (st) {
                emu_mem_release(m, start);
                return st;
            }
        }
        r->base = start;
        r->size = end - start;
        return WIN_STATUS_SUCCESS;
    }
    const u64 start = emu_page_down(r->base), end = emu_page_up(r->base + r->size);
    if (const u32 st = mem_status(emu_mem_commit(m, start, end - start, prot))) return st;
    r->base = start;
    r->size = end - start;
    return WIN_STATUS_SUCCESS;
}

// The reservation containing `va`: [*base, *end).
bool alloc_extent(const EmuMem* m, u64 va, u64* base, u64* end) {
    const EmuPte* e = emu_mem_pte(m, va);
    if (!e || !e->alloc || e->alloc > m->allocs.count) return false;
    const EmuAlloc& a = m->allocs.data[e->alloc - 1];
    *base = a.base;
    *end = a.base + a.size;
    return true;
}

// MEM_RELEASE of part of a private reservation (the kernel splits the region; ntdll trims aligned reservations this
// way): the kept parts become reservations of their own with the same pages, protections and contents.
u32 release_part(EmuMem* m, u64 alloc_base, u64 alloc_end, u64 start, u64 end) {
    struct Run { u64 va, size; u8 state, prot; u8* data; };
    Vec<Run> runs = {};
    EmuMemInfo first = {};
    if (!emu_mem_query(m, alloc_base, &first)) return WIN_STATUS_UNABLE_TO_FREE_VM;
    const u8 alloc_prot = first.alloc_prot;
    const u32 tag = first.alloc_tag;
    u64 saved = 0;
    bool ok = true;
    const u64 keep[2][2] = { { alloc_base, start }, { end, alloc_end } };
    for (u32 k = 0; k < 2 && ok; ++k) {
        for (u64 va = keep[k][0]; va < keep[k][1] && ok;) {
            EmuMemInfo q;
            if (!emu_mem_query(m, va, &q)) {
                ok = false;
                break;
            }
            u64 n = q.size < keep[k][1] - va ? q.size : keep[k][1] - va;
            Run r = { va, n, q.state, q.prot, nullptr };
            if (q.state == EMU_PAGE_COMMITTED) {
                saved += n;
                r.data = saved <= (256ull << 20) ? (u8*)malloc((size_t)n) : nullptr;
                if (!r.data) ok = false;
                else emu_mem_peek(m, va, r.data, n);
            }
            if (!vec_push(&runs, r)) {
                free(r.data);
                ok = false;
            }
            va += n;
        }
    }
    u32 st = WIN_STATUS_SUCCESS;
    if (!ok) {
        st = WIN_STATUS_NO_MEMORY;
    } else if (emu_mem_release(m, alloc_base) != EMU_MEM_OK) {
        st = WIN_STATUS_UNABLE_TO_FREE_VM;
    } else {
        for (u32 k = 0; k < 2 && !st; ++k)
            if (keep[k][1] > keep[k][0])
                st = mem_status(emu_mem_reserve(m, keep[k][0], keep[k][1] - keep[k][0], alloc_prot, EMU_MEM_PRIVATE, tag));
        for (u32 i = 0; i < runs.count && !st; ++i) {
            const Run& r = runs.data[i];
            if (r.state != EMU_PAGE_COMMITTED) continue;
            st = mem_status(emu_mem_commit(m, r.va, r.size, EMU_PROT_RW));
            if (st) break;
            // all-zero pages stay demand-zero
            for (u64 off = 0; off < r.size; off += EMU_PAGE) {
                const u8* pg = r.data + off;
                bool zero = true;
                for (u32 b = 0; b < EMU_PAGE && zero; ++b) zero = pg[b] == 0;
                if (!zero) emu_mem_poke(m, r.va + off, pg, EMU_PAGE);
            }
            emu_mem_protect(m, r.va, r.size, r.prot, nullptr);
        }
    }
    for (u32 i = 0; i < runs.count; ++i) free(runs.data[i].data);
    vec_free(&runs);
    return st;
}

}  // namespace

// NtAllocateVirtualMemory(ProcessHandle, *BaseAddress, ZeroBits, *RegionSize, AllocationType, Protect)
WIN_SYSCALL(NtAllocateVirtualMemory) {
    if (!win_sys_is_self(sc->proc, win_sys_arg(sc, 0))) return WIN_STATUS_ACCESS_DENIED;
    const u64 pbase = win_sys_arg(sc, 1), psize = win_sys_arg(sc, 3);
    AllocReq r = {};
    if (!win_sys_get_u64(sc, pbase, &r.base) || !win_sys_get_u64(sc, psize, &r.size)) return WIN_STATUS_ACCESS_VIOLATION;
    r.type = (u32)win_sys_arg(sc, 4);
    r.prot = (u32)win_sys_arg(sc, 5);
    r.lo = USER_LO;
    r.hi = zero_bits_limit(win_sys_arg(sc, 2));
    const u32 st = allocate(sc, &r);
    if (st) return st;
    if (!win_sys_put_u64(sc, pbase, r.base) || !win_sys_put_u64(sc, psize, r.size)) return WIN_STATUS_ACCESS_VIOLATION;
    return WIN_STATUS_SUCCESS;
}

// NtAllocateVirtualMemoryEx(ProcessHandle, *BaseAddress, *RegionSize, AllocationType, PageProtection,
//                           ExtendedParameters, ExtendedParameterCount)
WIN_SYSCALL(NtAllocateVirtualMemoryEx) {
    if (!win_sys_is_self(sc->proc, win_sys_arg(sc, 0))) return WIN_STATUS_ACCESS_DENIED;
    const u64 pbase = win_sys_arg(sc, 1), psize = win_sys_arg(sc, 2);
    AllocReq r = {};
    if (!win_sys_get_u64(sc, pbase, &r.base) || !win_sys_get_u64(sc, psize, &r.size)) return WIN_STATUS_ACCESS_VIOLATION;
    r.type = (u32)win_sys_arg(sc, 3);
    r.prot = (u32)win_sys_arg(sc, 4);
    r.lo = USER_LO;
    r.hi = USER_HI;
    const u64 params = win_sys_arg(sc, 5);
    const u32 count = (u32)win_sys_arg(sc, 6);
    if (count > 16) return WIN_STATUS_INVALID_PARAMETER;
    for (u32 i = 0; i < count; ++i) {
        u64 x[2];
        if (!win_read(sc->proc, params + 16ull * i, x, 16)) return WIN_STATUS_ACCESS_VIOLATION;
        if ((x[0] & 0xFF) == 1) {           // MemExtendedParameterAddressRequirements
            u64 req[3];
            if (!win_read(sc->proc, x[1], req, 24)) return WIN_STATUS_ACCESS_VIOLATION;
            if (req[0]) r.lo = req[0] > USER_LO ? req[0] : USER_LO;
            if (req[1]) r.hi = req[1] + 1 < USER_HI ? req[1] + 1 : USER_HI;
            if (req[2] && (req[2] & (req[2] - 1)) == 0) r.align = req[2];
        }
    }
    const u32 st = allocate(sc, &r);
    if (st) return st;
    if (!win_sys_put_u64(sc, pbase, r.base) || !win_sys_put_u64(sc, psize, r.size)) return WIN_STATUS_ACCESS_VIOLATION;
    return WIN_STATUS_SUCCESS;
}

// NtFreeVirtualMemory(ProcessHandle, *BaseAddress, *RegionSize, FreeType)
WIN_SYSCALL(NtFreeVirtualMemory) {
    if (!win_sys_is_self(sc->proc, win_sys_arg(sc, 0))) return WIN_STATUS_ACCESS_DENIED;
    EmuMem* m = &sc->e->mem;
    const u64 pbase = win_sys_arg(sc, 1), psize = win_sys_arg(sc, 2);
    const u32 type = (u32)win_sys_arg(sc, 3);
    u64 base, size;
    if (!win_sys_get_u64(sc, pbase, &base) || !win_sys_get_u64(sc, psize, &size)) return WIN_STATUS_ACCESS_VIOLATION;
    if ((type & (MEM_RELEASE | MEM_DECOMMIT)) == 0 || (type & MEM_RELEASE && type & MEM_DECOMMIT))
        return WIN_STATUS_INVALID_PARAMETER;
    EmuMemInfo mi;
    if (base >= USER_HI || !emu_mem_query(m, base, &mi) || mi.state == EMU_PAGE_FREE) return WIN_STATUS_MEMORY_NOT_ALLOCATED;
    if (size > USER_HI - base) return WIN_STATUS_INVALID_PARAMETER;
    u64 alloc_base, alloc_end;
    if (!alloc_extent(m, base, &alloc_base, &alloc_end)) return WIN_STATUS_MEMORY_NOT_ALLOCATED;
    if (type & MEM_RELEASE) {
        if (mi.type != EMU_MEM_PRIVATE) return 0xC000001B;     // STATUS_UNABLE_TO_DELETE_SECTION
        const u64 start = emu_page_down(base);
        if (!size && start != alloc_base) return WIN_STATUS_FREE_VM_NOT_AT_BASE;
        const u64 end = size ? emu_page_up(base + size) : alloc_end;
        if (end <= start || end > alloc_end) return WIN_STATUS_UNABLE_TO_FREE_VM;
        if (start == alloc_base && end == alloc_end) {
            if (const u32 st = mem_status(emu_mem_release(m, alloc_base))) return st;
        } else if (const u32 st = release_part(m, alloc_base, alloc_end, start, end)) {
            return st;
        }
        base = start;
        size = end - start;
    } else {
        const u64 start = emu_page_down(base);
        const u64 end = size ? emu_page_up(base + size) : alloc_end;
        if (end <= start || end > alloc_end) return WIN_STATUS_UNABLE_TO_FREE_VM;
        if (const u32 st = mem_status(emu_mem_decommit(m, start, end - start))) return st;
        base = start;
        size = end - start;
    }
    if (!win_sys_put_u64(sc, pbase, base) || !win_sys_put_u64(sc, psize, size)) return WIN_STATUS_ACCESS_VIOLATION;
    return WIN_STATUS_SUCCESS;
}

// NtProtectVirtualMemory(ProcessHandle, *BaseAddress, *RegionSize, NewProtect, *OldProtect)
WIN_SYSCALL(NtProtectVirtualMemory) {
    if (!win_sys_is_self(sc->proc, win_sys_arg(sc, 0))) return WIN_STATUS_ACCESS_DENIED;
    EmuMem* m = &sc->e->mem;
    const u64 pbase = win_sys_arg(sc, 1), psize = win_sys_arg(sc, 2), pold = win_sys_arg(sc, 4);
    u64 base, size;
    if (!win_sys_get_u64(sc, pbase, &base) || !win_sys_get_u64(sc, psize, &size)) return WIN_STATUS_ACCESS_VIOLATION;
    if (!pold) return WIN_STATUS_INVALID_PARAMETER;
    bool ok;
    const u8 prot = win_prot_to_emu((u32)win_sys_arg(sc, 3), &ok);
    if (!ok) return WIN_STATUS_INVALID_PAGE_PROTECTION;
    if (!size || base >= USER_HI || size > USER_HI - base) return WIN_STATUS_INVALID_PARAMETER;
    const u64 start = emu_page_down(base), end = emu_page_up(base + size);
    EmuMemInfo mi;
    if (!emu_mem_query(m, start, &mi) || mi.state == EMU_PAGE_FREE) return WIN_STATUS_MEMORY_NOT_ALLOCATED;
    u8 old = 0;
    if (const u32 st = mem_status(emu_mem_protect(m, start, end - start, prot, &old))) return st;
    if (!win_sys_put_u32(sc, pold, win_prot_from_emu(old, mi.type)) || !win_sys_put_u64(sc, pbase, start) ||
        !win_sys_put_u64(sc, psize, end - start))
        return WIN_STATUS_ACCESS_VIOLATION;
    return WIN_STATUS_SUCCESS;
}

namespace {

// Name of the file behind a view (view table, else the module list), as \Device\HarddiskVolume3\... ; 0 chars when unknown.
u32 view_file_name(WinProcess* p, u64 alloc_base, wchar_t* out, u32 cap) {
    wchar_t dos[1024];
    u32 n = 0;
    if (const u32 node = win_sys_view_node(p, alloc_base)) {
        n = win_vfs_path(p->vfs, node, dos, ARRAY_COUNT(dos));
    } else if (const WinModule* m = p->boot ? win_module_at(p, alloc_base) : nullptr) {
        // images the bring-up mapped itself (the sample, ntdll): the sample's path, else the DLL folder
        if (m->base != alloc_base) return 0;
        const bool sample = m->base == p->boot->image_base;
        const int k = sample ? _snwprintf_s(dos, ARRAY_COUNT(dos), _TRUNCATE, L"%s", p->boot->image_path)
                             : _snwprintf_s(dos, ARRAY_COUNT(dos), _TRUNCATE, L"C:\\Windows\\System32\\%s", m->name);
        n = k > 0 ? (u32)k : 0;
    }
    if (n < 2) return 0;
    const int k = _snwprintf_s(out, cap, _TRUNCATE, L"\\Device\\HarddiskVolume3%s", dos + 2);
    return k > 0 ? (u32)k : 0;
}

}  // namespace

// NtQueryVirtualMemory(ProcessHandle, BaseAddress, MemoryInformationClass, Buffer, Length, *ReturnLength)
WIN_SYSCALL(NtQueryVirtualMemory) {
    WinProcess* p = sc->proc;
    if (!win_sys_is_self(p, win_sys_arg(sc, 0))) return WIN_STATUS_ACCESS_DENIED;
    EmuMem* m = &sc->e->mem;
    const u64 va = win_sys_arg(sc, 1), buf = win_sys_arg(sc, 3), ret = win_sys_arg(sc, 5);
    const u32 cls = (u32)win_sys_arg(sc, 2), len = (u32)win_sys_arg(sc, 4);
    if (va >= USER_HI) return WIN_STATUS_INVALID_PARAMETER;
    EmuMemInfo mi;
    if (!emu_mem_query(m, va, &mi)) return WIN_STATUS_INVALID_PARAMETER;
    switch (cls) {
        case 0:         // MemoryBasicInformation
        case 10: {      // MemoryBasicInformationCapped
            struct {
                u64 base, alloc_base;
                u32 alloc_prot;
                u16 partition, pad;
                u64 size;
                u32 state, prot, type, pad2;
            } b = {};
            b.base = mi.base;
            b.size = mi.size;
            if (mi.state == EMU_PAGE_FREE) {
                b.state = MEM_FREE;
                b.prot = 0x01;
                if (b.base + b.size > USER_HI) b.size = USER_HI > b.base ? USER_HI - b.base : 0;
            } else {
                b.alloc_base = mi.alloc_base;
                b.alloc_prot = mi.type == EMU_MEM_IMAGE ? 0x80 : win_prot_from_emu(mi.alloc_prot, mi.type);
                b.state = mi.state == EMU_PAGE_COMMITTED ? MEM_COMMIT : MEM_RESERVE;
                b.prot = mi.state == EMU_PAGE_COMMITTED ? win_prot_from_emu(mi.prot, mi.type) : 0;
                b.type = mem_type(mi.type);
            }
            static_assert(sizeof(b) == 0x30, "MEMORY_BASIC_INFORMATION");
            return win_sys_put_info(sc, buf, len, ret, &b, sizeof(b));
        }
        case 2: {       // MemoryMappedFilenameInformation: UNICODE_STRING + name
            if (mi.state == EMU_PAGE_FREE || mi.type == EMU_MEM_PRIVATE) return WIN_STATUS_INVALID_ADDRESS;
            wchar_t name[1100];
            const u32 n = view_file_name(p, mi.alloc_base, name, ARRAY_COUNT(name));
            if (!n) return WIN_STATUS_INVALID_ADDRESS;
            u8 b[16 + sizeof(name)] = {};
            const u16 l = (u16)(n * 2), mx = (u16)(n * 2 + 2);
            const u64 ptr = buf + 16;
            memcpy(b, &l, 2);
            memcpy(b + 2, &mx, 2);
            memcpy(b + 8, &ptr, 8);
            memcpy(b + 16, name, n * 2);
            return win_sys_put_info(sc, buf, len, ret, b, 16 + (n + 1) * 2);
        }
        case 3: {       // MemoryRegionInformation
            if (mi.state == EMU_PAGE_FREE) return WIN_STATUS_INVALID_ADDRESS;
            u64 end = mi.alloc_base, committed = 0;
            for (u32 guard = 0; guard < 1u << 20; ++guard) {
                EmuMemInfo q;
                if (!emu_mem_query(m, end, &q) || q.state == EMU_PAGE_FREE || q.alloc_base != mi.alloc_base) break;
                if (q.state == EMU_PAGE_COMMITTED) committed += q.size;
                end = q.base + q.size;
            }
            struct { u64 alloc_base; u32 alloc_prot, region_type; u64 size, commit, partition, node; } b = {};
            b.alloc_base = mi.alloc_base;
            b.alloc_prot = mi.type == EMU_MEM_IMAGE ? 0x80 : win_prot_from_emu(mi.alloc_prot, mi.type);
            b.region_type = mi.type == EMU_MEM_PRIVATE ? 1 : mi.type == EMU_MEM_MAPPED ? 2 : 4;
            b.size = end - mi.alloc_base;
            b.commit = committed;
            const u32 size = len >= 0x30 ? 0x30 : 0x20;
            return win_sys_put_info(sc, buf, len, ret, &b, size);
        }
        case 4: {       // MemoryWorkingSetExInformation: array of { VirtualAddress, Attributes }
            const u32 n = len / 16;
            if (!n || n > 4096) return WIN_STATUS_INFO_LENGTH_MISMATCH;
            for (u32 i = 0; i < n; ++i) {
                u64 e[2];
                if (!win_read(p, buf + 16ull * i, e, 16)) return WIN_STATUS_ACCESS_VIOLATION;
                EmuMemInfo q;
                e[1] = emu_mem_query(m, e[0], &q) && q.state == EMU_PAGE_COMMITTED ? 1 : 0;     // Valid
                if (e[1]) e[1] |= (u64)win_prot_from_emu(q.prot, q.type) << 1 & 0x3E;
                if (!win_write(p, buf + 16ull * i + 8, &e[1], 8)) return WIN_STATUS_ACCESS_VIOLATION;
            }
            if (ret) win_sys_put_u32(sc, ret, n * 16);
            return WIN_STATUS_SUCCESS;
        }
        case 6: {       // MemoryImageInformation
            if (mi.state == EMU_PAGE_FREE || mi.type != EMU_MEM_IMAGE) return WIN_STATUS_INVALID_ADDRESS;
            u64 end = mi.alloc_base;
            for (u32 guard = 0; guard < 1u << 20; ++guard) {
                EmuMemInfo q;
                if (!emu_mem_query(m, end, &q) || q.state == EMU_PAGE_FREE || q.alloc_base != mi.alloc_base) break;
                end = q.base + q.size;
            }
            struct { u64 base, size; u32 flags, pad; } b = { mi.alloc_base, end - mi.alloc_base, 0, 0 };
            return win_sys_put_info(sc, buf, len, ret, &b, sizeof(b));
        }
    }
    if (cls == 14) return WIN_STATUS_NOT_SUPPORTED;    // MemoryImageExtensionInformation: none (ntdll checks for this)
    win_sys_note(p, "NtQueryVirtualMemory class %u", cls);
    return WIN_STATUS_INVALID_INFO_CLASS;
}

namespace {

// Guest-to-guest copy for NtRead / NtWriteVirtualMemory on the own process.
u32 copy_vm(WinSyscall* sc, u64 from, u64 to, u64 size, u64 done_ptr) {
    u8 buf[4096];
    u64 done = 0;
    if (size > (1ull << 32)) return WIN_STATUS_INVALID_PARAMETER;
    while (done < size) {
        // chunks end at page boundaries of both sides, so a fault leaves exactly the bytes before it copied
        u64 k = size - done;
        const u64 f_left = EMU_PAGE - ((from + done) & EMU_PAGE_MASK), t_left = EMU_PAGE - ((to + done) & EMU_PAGE_MASK);
        if (k > f_left) k = f_left;
        if (k > t_left) k = t_left;
        if (!win_read(sc->proc, from + done, buf, (u32)k) || !win_write(sc->proc, to + done, buf, (u32)k)) break;
        done += k;
    }
    if (done_ptr) win_sys_put_u64(sc, done_ptr, done);
    return done == size ? WIN_STATUS_SUCCESS : (done ? WIN_STATUS_PARTIAL_COPY : WIN_STATUS_ACCESS_VIOLATION);
}

}  // namespace

// NtReadVirtualMemory(ProcessHandle, BaseAddress, Buffer, Size, *NumberOfBytesRead)
WIN_SYSCALL(NtReadVirtualMemory) {
    if (!win_sys_is_self(sc->proc, win_sys_arg(sc, 0))) return WIN_STATUS_ACCESS_DENIED;
    return copy_vm(sc, win_sys_arg(sc, 1), win_sys_arg(sc, 2), win_sys_arg(sc, 3), win_sys_arg(sc, 4));
}

// NtWriteVirtualMemory(ProcessHandle, BaseAddress, Buffer, Size, *NumberOfBytesWritten)
WIN_SYSCALL(NtWriteVirtualMemory) {
    if (!win_sys_is_self(sc->proc, win_sys_arg(sc, 0))) return WIN_STATUS_ACCESS_DENIED;
    return copy_vm(sc, win_sys_arg(sc, 2), win_sys_arg(sc, 1), win_sys_arg(sc, 3), win_sys_arg(sc, 4));
}

WIN_SYSCALL(NtFlushInstructionCache) { return WIN_STATUS_SUCCESS; }     // code writes already drop decoded blocks
WIN_SYSCALL(NtFlushVirtualMemory) { return WIN_STATUS_SUCCESS; }
WIN_SYSCALL(NtLockVirtualMemory) { return WIN_STATUS_SUCCESS; }
WIN_SYSCALL(NtUnlockVirtualMemory) { return WIN_STATUS_SUCCESS; }
WIN_SYSCALL(NtSetInformationVirtualMemory) { return WIN_STATUS_SUCCESS; }
WIN_SYSCALL(NtFlushProcessWriteBuffers) { return WIN_STATUS_SUCCESS; }
