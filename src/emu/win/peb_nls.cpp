// NLS tables: current ntdll leaves PEB->AnsiCodePageData / OemCodePageData / UnicodeCaseTableData null (observed on the
// kernel-built PEB of 26300) and asks the kernel for read-only views of the NLS files instead. The files come from
// the DLL folder (READ only) and are mapped once per process.
#include "emu/win/process_int.h"
#include <stdio.h>
#include <wchar.h>

namespace {

constexpr u32 NLS_CODEPAGE = 11;        // C_<cp>.NLS
constexpr u32 NLS_NORMALIZATION = 12;   // norm*.nls by normalization form
constexpr u32 NLS_CASING = 14;          // l_intl.nls
constexpr u32 NLS_LOCALE = 0x100;       // our tag for locale.nls (NtInitializeNlsFiles)

bool nls_file(u32 type, u32 data, wchar_t* name, u32 cap) {
    switch (type) {
        case NLS_CODEPAGE:
            if (!data || data > 65535) return false;
            _snwprintf_s(name, cap, _TRUNCATE, L"C_%u.NLS", data);
            return true;
        case NLS_NORMALIZATION: {
            const wchar_t* f = nullptr;
            switch (data & ~0x100u) {
                case 1: f = L"normnfc.nls"; break;
                case 2: f = L"normnfd.nls"; break;
                case 5: f = L"normnfkc.nls"; break;
                case 6: f = L"normnfkd.nls"; break;
                case 13: f = L"normidna.nls"; break;
            }
            if (!f) return false;
            wcsncpy_s(name, cap, f, _TRUNCATE);
            return true;
        }
        case NLS_CASING: wcsncpy_s(name, cap, L"l_intl.nls", _TRUNCATE); return true;
        case NLS_LOCALE: wcsncpy_s(name, cap, L"locale.nls", _TRUNCATE); return true;
    }
    return false;
}

// View of an NLS file in guest memory (cached per process). 0 when the file is missing.
u32 nls_view(WinProcess* p, u32 type, u32 data, u64* va, u64* size) {
    WinBoot* b = p->boot;
    for (u32 i = 0; i < b->nls.count; ++i)
        if (b->nls.data[i].type == type && b->nls.data[i].data == data) {
            *va = b->nls.data[i].va;
            *size = b->nls.data[i].size;
            return WIN_STATUS_SUCCESS;
        }
    wchar_t name[64];
    if (!nls_file(type, data, name, ARRAY_COUNT(name))) return WIN_STATUS_INVALID_PARAMETER;
    MappedFile f;
    if (!win_dll_read(p, name, &f)) return WIN_STATUS_OBJECT_NAME_NOT_FOUND;
    u32 st = WIN_STATUS_NO_MEMORY;
    if (f.size && f.size <= 64 * MiB) {
        const u64 v = win_guest_alloc(p, f.size, EMU_PROT_RW, EMU_MEM_MAPPED);
        if (v && emu_mem_poke(&p->emu->mem, v, f.data, f.size) == f.size) {
            emu_mem_protect(&p->emu->mem, v, emu_page_up(f.size), EMU_PROT_R, nullptr);
            vec_push(&b->nls, WinNlsView{ type, data, v, f.size });
            *va = v;
            *size = f.size;
            st = WIN_STATUS_SUCCESS;
        }
    }
    file_unmap(&f);
    return st;
}

}  // namespace


namespace {

// NtGetNlsSectionPtr(SectionType, SectionData, ContextData, *SectionPointer, *SectionSize)
u32 sys_get_nls_section_ptr(WinSyscall* sc) {
    WinProcess* p = sc->proc;
    if (!p->boot) return WIN_STATUS_NOT_IMPLEMENTED;
    const u32 type = (u32)win_sys_arg(sc, 0), data = (u32)win_sys_arg(sc, 1);
    const u64 out_ptr = win_sys_arg(sc, 3), out_size = win_sys_arg(sc, 4);
    u64 va, size;
    const u32 st = nls_view(p, type, data, &va, &size);
    if (st != WIN_STATUS_SUCCESS) return st;
    const u32 sz = (u32)size;
    if (!out_ptr || !win_write(p, out_ptr, &va, 8)) return WIN_STATUS_ACCESS_VIOLATION;
    if (out_size && !win_write(p, out_size, &sz, 4)) return WIN_STATUS_ACCESS_VIOLATION;
    return WIN_STATUS_SUCCESS;
}

// NtInitializeNlsFiles(*BaseAddress, *DefaultLocaleId, *DefaultCasingTableSize, [*CurrentNLSVersion])
u32 sys_initialize_nls_files(WinSyscall* sc) {
    WinProcess* p = sc->proc;
    if (!p->boot) return WIN_STATUS_NOT_IMPLEMENTED;
    const u64 out_base = win_sys_arg(sc, 0), out_lcid = win_sys_arg(sc, 1), out_size = win_sys_arg(sc, 2);
    u64 va, size;
    const u32 st = nls_view(p, NLS_LOCALE, 0, &va, &size);
    if (st != WIN_STATUS_SUCCESS) return st;
    const u32 lcid = 0x409;
    if (!out_base || !win_write(p, out_base, &va, 8)) return WIN_STATUS_ACCESS_VIOLATION;
    if (out_lcid && !win_write(p, out_lcid, &lcid, 4)) return WIN_STATUS_ACCESS_VIOLATION;
    if (out_size && !win_write(p, out_size, &size, 8)) return WIN_STATUS_ACCESS_VIOLATION;
    return WIN_STATUS_SUCCESS;
}

}  // namespace

// These two are bound by name into a bring-up process's table (not WIN_SYSCALL rows: the system call part registers
// simpler versions under the same names, used by processes without the bring-up).
void win_nls_bind(WinProcess* p) {
    for (u32 nr = 0; nr < p->sys_count; ++nr) {
        const char* n = p->sys_name[nr];
        if (!n) continue;
        if (!strcmp(n, "NtGetNlsSectionPtr")) p->sys_fn[nr] = sys_get_nls_section_ptr;
        else if (!strcmp(n, "NtInitializeNlsFiles")) p->sys_fn[nr] = sys_initialize_nls_files;
    }
}

WinSyscallFn win_nls_handler(const char* name) {
    if (!strcmp(name, "NtGetNlsSectionPtr")) return sys_get_nls_section_ptr;
    if (!strcmp(name, "NtInitializeNlsFiles")) return sys_initialize_nls_files;
    return nullptr;
}
