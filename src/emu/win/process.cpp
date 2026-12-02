// Process creation as NtCreateUserProcess leaves it (boot.h): DLL folder, ntdll + the sample mapped, system call
// numbers bound, KUSER_SHARED_DATA, LdrSystemDllInitBlock, ApiSet map, PEB, setup hooks of the other parts (VFS,
// registry, console), process parameters and the main thread.
#include "emu/win/process_int.h"
#include "emu/win/sys.h"
#include <windows.h>
#include <stdarg.h>
#include <stdio.h>
#include <wchar.h>

namespace {

WinSetupReg* s_setup_first;

bool fail(char* err, u32 cap, const char* fmt, ...) {
    if (cap) {
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(err, cap, fmt, ap);
        va_end(ap);
    }
    return false;
}

// PS_SYSTEM_DLL_INIT_BLOCK size per build: 0x128 with the SCP / Arm64EC fields of 24H2 (26100+, observed on 26300),
// 0xF0 with the mitigation audit map (RS3+, phnt), else the RS1-era 0xD8.
u32 init_block_size(u16 build) { return build >= 26100 ? 0x128 : build >= 16299 ? 0xF0 : 0xD8; }

// Optional extra DLL whose syscall stubs only name numbers for traces (win32k calls).
void bind_syscalls(WinProcess* p) {
    WinBoot* b = p->boot;
    MappedFile wf;
    Image w32 = {};
    bool have_w32 = false;
    if (win_dll_read(p, L"win32u.dll", &wf)) {
        char err[128];
        LoadOptions lo = {};
        lo.no_debug_info = true;
        have_w32 = image_load(&w32, &b->arena, wf.data, wf.size, &lo, err, sizeof(err)) && w32.arch == ARCH_X64;
    }
    win_syscalls_bind(p, &b->ntdll_img, have_w32 ? &w32 : nullptr);
    if (have_w32) image_free(&w32);
    if (wf.data) file_unmap(&wf);
}

bool run_setup_hooks(WinProcess* p, char* err, u32 err_cap) {
    WinSetupReg* list[64];
    u32 n = 0;
    for (WinSetupReg* r = s_setup_first; r && n < ARRAY_COUNT(list); r = r->next) list[n++] = r;
    for (u32 i = 1; i < n; ++i)                         // stable by order, then registration order
        for (u32 j = i; j > 0 && list[j - 1]->order > list[j]->order; --j) {
            WinSetupReg* t = list[j];
            list[j] = list[j - 1];
            list[j - 1] = t;
        }
    for (u32 i = 0; i < n; ++i) {
        char sub[200] = {};
        if (!list[i]->fn(p, sub, sizeof(sub))) return fail(err, err_cap, "setup '%s' failed: %s", list[i]->name, sub);
    }
    return true;
}

}  // namespace

void win_setup_register(WinSetupReg* r) {
    // Append so registration order is kept within one order value.
    WinSetupReg** at = &s_setup_first;
    while (*at) at = &(*at)->next;
    r->next = nullptr;
    *at = r;
}

bool win_init_block_write(WinProcess* p, char* err, u32 err_cap) {
    WinBoot* b = p->boot;
    u8 k[0x128] = {};
    const u32 size = init_block_size(b->version[2]);
    win_put32(k, WIN_IB_SIZE, size);
    win_put64(k, WIN_IB_WOW_RELOCATION, 0);
    win_put64(k, WIN_IB_NATIVE_RELOCATION, b->ntdll_base - b->ntdll_img.base);
    win_put32(k, WIN_IB_RNG_DATA, 0x5EED5EED);              // deterministic; the kernel puts a random value here
    win_put32(k, WIN_IB_FLAGS, 0);
    // Mitigation maps zero: no mitigation policies (no CET shadow stacks, no strict handle checks, ...).
    // CfgBitMap zero: LdrControlFlowGuardEnforced() is false, so guard check / dispatch pointers keep their no-op
    // defaults and no CFG bitmap has to exist (observed: 26300 reports 0 here for non-CFG processes too).
    // SCP fields zero: ntdll falls back to its built-in CFG check / dispatch routines (cmovnz in its init).
    return emu_mem_poke(&p->emu->mem, b->init_block, k, size) == size || fail(err, err_cap, "LdrSystemDllInitBlock write");
}

bool win_process_create(WinProcess* p, Emu* e, const u8* exe, u64 exe_size, const wchar_t* exe_name,
                        const WinProcessOpts* o, char* err, u32 err_cap) {
    WinProcessOpts def = {};
    if (!o) o = &def;
    WinBoot* b = (WinBoot*)calloc(1, sizeof(WinBoot));
    if (!b) return fail(err, err_cap, "out of memory");
    p->boot = b;
    p->emu = e;
    e->os = p;
    p->pid = WIN_PID;
    b->next_tid = WIN_PID + 4;
    b->start_time = o->start_time ? o->start_time : WIN_DEFAULT_START_TIME;
    b->quantum = o->quantum ? o->quantum : WIN_DEFAULT_QUANTUM;
    p->stop_on_unknown_syscall = o->stop_on_unknown_syscall;
    if (o->dll_dir) wcsncpy_s(b->dll_dir, ARRAY_COUNT(b->dll_dir), o->dll_dir, _TRUNCATE);
    else if (!GetSystemDirectoryW(b->dll_dir, ARRAY_COUNT(b->dll_dir))) return fail(err, err_cap, "no system directory");
    const u32 dl = (u32)wcslen(b->dll_dir);
    if (dl && (b->dll_dir[dl - 1] == L'\\' || b->dll_dir[dl - 1] == L'/')) b->dll_dir[dl - 1] = 0;
    const wchar_t* name = exe_name ? exe_name : L"sample.exe";
    const wchar_t* slash = wcsrchr(name, L'\\');
    const wchar_t* fslash = wcsrchr(name, L'/');
    if (fslash > slash) slash = fslash;
    wcsncpy_s(b->image_name, ARRAY_COUNT(b->image_name), slash ? slash + 1 : name, _TRUNCATE);
    if (o->image_path) wcsncpy_s(b->image_path, ARRAY_COUNT(b->image_path), o->image_path, _TRUNCATE);
    else _snwprintf_s(b->image_path, ARRAY_COUNT(b->image_path), _TRUNCATE, L"C:\\Users\\User\\Desktop\\%s", b->image_name);
    if (!arena_init(&b->arena, 4 * GiB)) return fail(err, err_cap, "out of memory");

    // ntdll from the DLL folder: version, system call numbers, exports the kernel uses.
    if (!win_dll_read(p, L"ntdll.dll", &b->ntdll_file)) return fail(err, err_cap, "ntdll.dll not found in the DLL folder");
    LoadOptions lo = {};
    lo.no_debug_info = true;
    char sub[200];
    if (!image_load(&b->ntdll_img, &b->arena, b->ntdll_file.data, b->ntdll_file.size, &lo, sub, sizeof(sub)))
        return fail(err, err_cap, "ntdll.dll: %s", sub);
    b->ntdll_loaded = true;
    if (b->ntdll_img.arch != ARCH_X64) return fail(err, err_cap, "the DLL folder's ntdll.dll is not x64");
    if (!win_pe_version(b->ntdll_file.data, b->ntdll_file.size, b->version))
        return fail(err, err_cap, "ntdll.dll has no version resource");
    bind_syscalls(p);
    if (!p->sys_count) return fail(err, err_cap, "out of memory (system call table)");
    // NLS views come from the bring-up (peb_nls.cpp: the section types current ntdll asks for, cached per process).
    win_nls_bind(p);
    win_tls_bind(p);

    // The system call part (sys.h): VFS (DLL folder as C:\Windows\System32, the sample), registry, console, objects,
    // and the clock shared with KUSER_SHARED_DATA.
    WinSysConfig sc = {};
    sc.dll_dir = b->dll_dir;
    sc.image_path = b->image_path;
    sc.image_host = o->image_host;
    sc.command_line = o->command_line;
    sc.stdin_data = o->stdin_data;
    sc.stdin_size = o->stdin_size;
    sc.boot_time = b->start_time;
    sc.insns_per_tick = (u32)WIN_INSNS_PER_TICK;
    sc.os_major = b->version[0];
    sc.os_minor = b->version[1];
    sc.os_build = b->version[2];
    sc.os_ubr = b->version[3];
    sc.console_mode = o->console_mode;
    if (!win_sys_init(p, &sc)) return fail(err, err_cap, "system call layer (VFS / registry / console) init failed");
    win_sched_attach_sys(p);

    if (!win_kusd_init(p, err, err_cap)) return false;
    u32 st = win_map_image(p, exe, exe_size, 0, b->image_name, &b->image_info);
    if (st != WIN_STATUS_SUCCESS) {
        if (st == WIN_BOOT_STATUS_IMAGE_MACHINE_MISMATCH)
            return fail(err, err_cap, "not an x64 image (machine 0x%X)", b->image_info.machine);
        return fail(err, err_cap, "the sample can't be mapped (NTSTATUS 0x%08X)", st);
    }
    if (b->image_info.characteristics & IMAGE_FILE_DLL) return fail(err, err_cap, "the sample is a DLL, not an executable");
    b->image_base = b->image_info.base;
    b->image_entry = b->image_info.entry;
    p->image_base = b->image_base;
    WinImageInfo ni;
    st = win_map_image(p, b->ntdll_file.data, b->ntdll_file.size, 0, L"ntdll.dll", &ni);
    if (st != WIN_STATUS_SUCCESS) return fail(err, err_cap, "ntdll.dll can't be mapped (NTSTATUS 0x%08X)", st);
    b->ntdll_base = ni.base;
    b->ldr_initialize_thunk = win_export_find(p, ni.base, "LdrInitializeThunk");
    b->rtl_user_thread_start = win_export_find(p, ni.base, "RtlUserThreadStart");
    b->ki_user_exception_dispatcher = win_export_find(p, ni.base, "KiUserExceptionDispatcher");
    b->ki_user_apc_dispatcher = win_export_find(p, ni.base, "KiUserApcDispatcher");
    b->init_block = win_export_find(p, ni.base, "LdrSystemDllInitBlock");
    if (!b->ldr_initialize_thunk || !b->rtl_user_thread_start || !b->ki_user_exception_dispatcher || !b->init_block)
        return fail(err, err_cap, "ntdll.dll lacks LdrInitializeThunk / RtlUserThreadStart / "
                                  "KiUserExceptionDispatcher / LdrSystemDllInitBlock");
    if (!win_init_block_write(p, err, err_cap) || !win_apiset_init(p, err, err_cap) || !win_peb_init(p, err, err_cap))
        return false;
    // Standard handles from the system call part's console: ConDrv-style in console mode (ConsoleHandle = the server
    // connection), pipe-like otherwise (ConsoleHandle = CONSOLE_DETACHED_PROCESS, -1).
    u64 server = 0;
    if (!win_console_std_handles(p, &b->std_handle[0], &b->std_handle[1], &b->std_handle[2], &server))
        return fail(err, err_cap, "console handles");
    b->console_handle = server ? server : ~0ull;
    if (!run_setup_hooks(p, err, err_cap)) return false;
    if (!win_params_init(p, o, err, err_cap)) return false;
    const u32 t = win_thread_create(p, b->image_entry, p->peb, b->image_info.stack_reserve, b->image_info.stack_commit, false);
    if (t == ~0u) return fail(err, err_cap, "no room for the main thread's stack / TEB");
    p->cur = t;
    e->cpu = p->threads.data[t].ctx;
    e->syscall_hook = win_boot_syscall_entry;
    e->syscall_user = p;
    e->exc_hook = win_exception_hook;
    e->exc_user = p;
    win_clock_update(p);
    return true;
}

void win_process_free(WinProcess* p) {
    WinBoot* b = p->boot;
    if (b) {
        for (WinSetupReg* r = s_setup_first; r; r = r->next)
            if (r->free) r->free(p);
        vec_free(&b->modules);
        vec_free(&b->tb);
        vec_free(&b->nls);
        vec_free(&b->unimplemented);
        if (b->ntdll_loaded) image_free(&b->ntdll_img);
        if (b->ntdll_file.data) file_unmap(&b->ntdll_file);
        arena_free(&b->arena);
        free(b);
        p->boot = nullptr;
    }
    win_sys_free(p);
    win_syscalls_free(p);
    win_handles_free(p);
    vec_free(&p->threads);
    if (p->emu) {
        if (p->emu->os == p) p->emu->os = nullptr;
        if (p->emu->syscall_user == p) {
            p->emu->syscall_hook = nullptr;
            p->emu->syscall_user = nullptr;
        }
        if (p->emu->exc_user == p) {
            p->emu->exc_hook = nullptr;
            p->emu->exc_user = nullptr;
        }
    }
}
