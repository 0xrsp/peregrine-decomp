// What the kernel writes into a new process: KUSER_SHARED_DATA, the ApiSet schema map, PEB, process parameters and
// TEBs (boot.h; layouts and observed values: DESIGN.md §6.18).
#include "emu/win/process_int.h"
#include "emu/cpuid.h"
#include "emu/ops_xsave.h"
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>

namespace {

bool fail(char* err, u32 cap, const char* msg) {
    if (cap) snprintf(err, cap, "%s", msg);
    return false;
}

// Populates KUSER_SHARED_DATA.ProcessorFeatures[] and XState (XSTATE_CONFIGURATION at WIN_KUSD_XSTATE) from the
// active CPUID model (`e->cpuid`), so ntdll never takes a code path the emulated CPU model does not advertise.
void put_cpu_features(const Emu* e, u8* k) {
    EmuXsaveLayout l;
    emu_xsave_layout(emu_cpuid_model(e), &l);
    const u64 xcr0 = l.xcr0;
    const bool avx_ok = (xcr0 & (EMU_XCR0_SSE | EMU_XCR0_AVX)) == (EMU_XCR0_SSE | EMU_XCR0_AVX);
    const bool avx512_ok = avx_ok && (xcr0 & EMU_XCR0_AVX512) == EMU_XCR0_AVX512;
    u8* pf = k + WIN_KUSD_PROCESSOR_FEATURES;
    pf[2] = emu_cpu_has(e, EMU_FEAT_CX8);                       // PF_COMPARE_EXCHANGE_DOUBLE
    pf[3] = emu_cpu_has(e, EMU_FEAT_MMX);                       // PF_MMX_INSTRUCTIONS_AVAILABLE
    pf[6] = emu_cpu_has(e, EMU_FEAT_SSE);                       // PF_XMMI_INSTRUCTIONS_AVAILABLE
    pf[8] = emu_cpu_has(e, EMU_FEAT_TSC);                       // PF_RDTSC_INSTRUCTION_AVAILABLE
    pf[9] = 1;                                                  // PF_PAE_ENABLED
    pf[10] = emu_cpu_has(e, EMU_FEAT_SSE2);                     // PF_XMMI64_INSTRUCTIONS_AVAILABLE
    pf[12] = emu_cpu_has(e, EMU_FEAT_NX);                       // PF_NX_ENABLED
    pf[13] = emu_cpu_has(e, EMU_FEAT_SSE3);                     // PF_SSE3_INSTRUCTIONS_AVAILABLE
    pf[14] = emu_cpu_has(e, EMU_FEAT_CX16);                     // PF_COMPARE_EXCHANGE128
    pf[17] = xcr0 != 0;                                         // PF_XSAVE_ENABLED
    pf[22] = emu_cpu_has(e, EMU_FEAT_FSGSBASE);                 // PF_RDWRFSGSBASE_AVAILABLE
    pf[23] = 1;                                                 // PF_FASTFAIL_AVAILABLE (int 0x29)
    pf[28] = emu_cpu_has(e, EMU_FEAT_RDRAND);                   // PF_RDRAND_INSTRUCTION_AVAILABLE
    pf[32] = emu_cpu_has(e, EMU_FEAT_RDTSCP);                   // PF_RDTSCP_INSTRUCTION_AVAILABLE
    pf[33] = emu_cpu_has(e, EMU_FEAT_RDPID);                    // PF_RDPID_INSTRUCTION_AVAILABLE
    pf[36] = emu_cpu_has(e, EMU_FEAT_SSSE3);                    // PF_SSSE3_INSTRUCTIONS_AVAILABLE
    pf[37] = emu_cpu_has(e, EMU_FEAT_SSE41);                    // PF_SSE4_1_INSTRUCTIONS_AVAILABLE
    pf[38] = emu_cpu_has(e, EMU_FEAT_SSE42);                    // PF_SSE4_2_INSTRUCTIONS_AVAILABLE
    pf[39] = avx_ok && emu_cpu_has(e, EMU_FEAT_AVX);            // PF_AVX_INSTRUCTIONS_AVAILABLE
    pf[40] = avx_ok && emu_cpu_has(e, EMU_FEAT_AVX2);           // PF_AVX2_INSTRUCTIONS_AVAILABLE
    pf[41] = avx512_ok && emu_cpu_has(e, EMU_FEAT_AVX512F);     // PF_AVX512F_INSTRUCTIONS_AVAILABLE
    pf[42] = emu_cpu_has(e, EMU_FEAT_ERMS);                     // PF_ERMS_AVAILABLE
    pf[60] = emu_cpu_has(e, EMU_FEAT_BMI2);                     // PF_BMI2_INSTRUCTIONS_AVAILABLE
    if (!xcr0) return;
    u32 off[64] = {};
    const u32 size = l.xsavec ? emu_xsave_compact(&l, xcr0, off) : l.std_size;
    u8* xs = k + WIN_KUSD_XSTATE;
    win_put64(xs, 0x000, xcr0);                                 // EnabledFeatures
    win_put64(xs, 0x008, xcr0);                                 // EnabledVolatileFeatures
    win_put32(xs, 0x010, size);                                 // Size
    win_put32(xs, 0x014, (l.xsaveopt ? 1u : 0u) | (l.xsavec ? 2u : 0u));    // ControlFlags
    for (u32 i = 0; i < 64; ++i) {
        if (!((xcr0 >> i) & 1)) continue;
        win_put32(xs, 0x018 + 8 * i, l.offset[i]);              // Features[i].Offset
        win_put32(xs, 0x018 + 8 * i + 4, l.size[i]);            // Features[i].Size
        win_put32(xs, 0x22C + 4 * i, l.size[i]);                // AllFeatures[i]
    }
    win_put64(xs, 0x220, l.align64);                            // AlignedFeatures
    win_put32(xs, 0x228, size);                                 // AllFeatureSize
    win_put32(xs, 0x340, size);                                 // AllNonLargeFeatureSize
}

// Default environment (sorted case-insensitively when written). %U = user profile, %C = computer name.
const wchar_t* const s_env_defaults[] = {
    L"ALLUSERSPROFILE=C:\\ProgramData",
    L"APPDATA=C:\\Users\\User\\AppData\\Roaming",
    L"CommonProgramFiles=C:\\Program Files\\Common Files",
    L"CommonProgramFiles(x86)=C:\\Program Files (x86)\\Common Files",
    L"CommonProgramW6432=C:\\Program Files\\Common Files",
    L"COMPUTERNAME=DESKTOP-PG01",
    L"ComSpec=C:\\Windows\\system32\\cmd.exe",
    L"DriverData=C:\\Windows\\System32\\Drivers\\DriverData",
    L"HOMEDRIVE=C:",
    L"HOMEPATH=\\Users\\User",
    L"LOCALAPPDATA=C:\\Users\\User\\AppData\\Local",
    L"LOGONSERVER=\\\\DESKTOP-PG01",
    L"NUMBER_OF_PROCESSORS=1",
    L"OS=Windows_NT",
    (L"Path=C:\\Windows\\system32;C:\\Windows;C:\\Windows\\System32\\Wbem;"
     L"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\;C:\\Users\\User\\AppData\\Local\\Microsoft\\WindowsApps;"),
    L"PATHEXT=.COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC",
    L"PROCESSOR_ARCHITECTURE=AMD64",
    L"PROCESSOR_IDENTIFIER=Intel64 Family 6 Model 44 Stepping 2, GenuineIntel",
    L"PROCESSOR_LEVEL=6",
    L"PROCESSOR_REVISION=2c02",
    L"ProgramData=C:\\ProgramData",
    L"ProgramFiles=C:\\Program Files",
    L"ProgramFiles(x86)=C:\\Program Files (x86)",
    L"ProgramW6432=C:\\Program Files",
    L"PUBLIC=C:\\Users\\Public",
    L"SESSIONNAME=Console",
    L"SystemDrive=C:",
    L"SystemRoot=C:\\Windows",
    L"TEMP=C:\\Users\\User\\AppData\\Local\\Temp",
    L"TMP=C:\\Users\\User\\AppData\\Local\\Temp",
    L"USERDOMAIN=DESKTOP-PG01",
    L"USERDOMAIN_ROAMINGPROFILE=DESKTOP-PG01",
    L"USERNAME=User",
    L"USERPROFILE=C:\\Users\\User",
    L"windir=C:\\Windows",
};

constexpr u32 MAX_ENV = 256;
constexpr u32 MAX_ENV_CHARS = 32 * 1024;

u32 name_len(const wchar_t* s) {
    const wchar_t* eq = wcschr(s + (s[0] == L'=' ? 1 : 0), L'=');
    return eq ? (u32)(eq - s) : (u32)wcslen(s);
}

int env_cmp(const void* a, const void* b) {
    const wchar_t* x = *(const wchar_t* const*)a;
    const wchar_t* y = *(const wchar_t* const*)b;
    const u32 nx = name_len(x), ny = name_len(y);
    const int c = _wcsnicmp(x, y, nx < ny ? nx : ny);
    return c ? c : (int)nx - (int)ny;
}

// One UNICODE_STRING field + its characters appended to the string area.
struct StrArea {
    u8* buf;
    u32 cap, used;
    u64 va;                 // guest address of buf[0]
};

bool put_ustr(StrArea* a, u32 field, const wchar_t* s, u32 max_chars) {
    const u32 n = s ? (u32)wcslen(s) : 0;
    u32 max = (max_chars > n ? max_chars : n + 1) * 2;
    if (max > 0xFFFE) max = 0xFFFE;
    if (n * 2 + 2 > max || a->used + max > a->cap) return false;
    win_put16(a->buf, field, (u16)(n * 2));
    win_put16(a->buf, field + 2, (u16)max);
    win_put64(a->buf, field + 8, a->va + a->used);
    if (n) memcpy(a->buf + a->used, s, n * 2);
    a->used = (a->used + max + 1) & ~1u;
    return true;
}

}  // namespace

u64 win_guest_alloc(WinProcess* p, u64 size, u8 prot, u8 type) {
    u64 va;
    size = emu_page_up(size);
    if (!size) return 0;
    if (!emu_mem_find_free(&p->emu->mem, WIN_LOW, WIN_KUSD_VA, size, WIN_GRAN, false, &va) &&
        !emu_mem_find_free(&p->emu->mem, 0x80000000ull, EMU_VA_LIMIT, size, WIN_GRAN, false, &va))
        return 0;
    return emu_mem_map(&p->emu->mem, va, size, prot, type) == EMU_MEM_OK ? va : 0;
}

bool win_kusd_init(WinProcess* p, char* err, u32 err_cap) {
    WinBoot* b = p->boot;
    if (emu_mem_map(&p->emu->mem, WIN_KUSD_VA, EMU_PAGE, EMU_PROT_R, EMU_MEM_PRIVATE) != EMU_MEM_OK)
        return fail(err, err_cap, "KUSER_SHARED_DATA page is not free");
    u8 k[EMU_PAGE] = {};
    win_put32(k, WIN_KUSD_TICK_MULTIPLIER, 0x0FA00000);           // GetTickCount = TickCount * 15.625 ms
    win_put16(k, WIN_KUSD_IMAGE_NUMBER_LOW, 0x8664);
    win_put16(k, WIN_KUSD_IMAGE_NUMBER_HIGH, 0x8664);
    static const wchar_t root[] = L"C:\\Windows";
    memcpy(k + WIN_KUSD_NT_SYSTEM_ROOT, root, sizeof(root));
    win_put32(k, WIN_KUSD_TIME_ZONE_ID, 0);                       // UTC, TIME_ZONE_ID_UNKNOWN
    win_put32(k, WIN_KUSD_LARGE_PAGE_MIN, 0x200000);
    win_put64(k, WIN_KUSD_RNG_SEED_VERSION, 1);
    win_put32(k, WIN_KUSD_NT_BUILD, b->version[2]);
    win_put32(k, WIN_KUSD_PRODUCT_TYPE, 1);                       // NtProductWinNt (workstation)
    k[WIN_KUSD_PRODUCT_VALID] = 1;
    win_put16(k, WIN_KUSD_NATIVE_ARCH, 9);                        // PROCESSOR_ARCHITECTURE_AMD64
    win_put32(k, WIN_KUSD_NT_MAJOR, b->version[0]);
    win_put32(k, WIN_KUSD_NT_MINOR, b->version[1]);
    put_cpu_features(p->emu, k);
    win_put32(k, WIN_KUSD_RESERVED1, 0x7FFEFFFF);
    win_put32(k, WIN_KUSD_RESERVED3, 0x80000000);
    win_put32(k, WIN_KUSD_BOOT_ID, 1);
    win_put32(k, WIN_KUSD_SUITE_MASK, 0x110);                     // VER_SUITE_SINGLEUSERTS | VER_SUITE_TERMINAL
    k[WIN_KUSD_MITIGATION_POLICIES] = 0x02;                       // NX opt-in, as observed
    win_put16(k, WIN_KUSD_CYCLES_PER_YIELD, 0x2B);
    win_put32(k, WIN_KUSD_ACTIVE_CONSOLE, 1);
    win_put32(k, WIN_KUSD_COMPLUS, 1);
    win_put32(k, WIN_KUSD_PHYS_PAGES, 0x200000);                  // 8 GiB
    win_put64(k, WIN_KUSD_FULL_PHYS_PAGES, 0x200000);
    win_put64(k, WIN_KUSD_TEST_RET, 0xC3);
    win_put64(k, WIN_KUSD_QPC_FREQUENCY, 10000000);
    win_put32(k, WIN_KUSD_SYSTEM_CALL, 0);                        // stubs use `syscall`, not int 0x2e
    win_put32(k, WIN_KUSD_COOKIE, 0x4A3C2D1E);
    win_put64(k, WIN_KUSD_CONSOLE_FG_PID, WIN_PID);
    win_put16(k, WIN_KUSD_UNPARKED_COUNT, 1);
    win_put32(k, WIN_KUSD_LANG_GENERATION, 1);
    win_put32(k, WIN_KUSD_ACTIVE_PROCESSORS, 1);
    k[WIN_KUSD_ACTIVE_GROUPS] = 1;
    win_put16(k, WIN_KUSD_QPC_DATA, 0);                           // no rdtsc bypass: QPC goes to the system call
    if (emu_mem_poke(&p->emu->mem, WIN_KUSD_VA, k, sizeof(k)) != sizeof(k)) return fail(err, err_cap, "KUSER write");
    win_clock_update(p);
    return true;
}

bool win_apiset_init(WinProcess* p, char* err, u32 err_cap) {
    WinBoot* b = p->boot;
    MappedFile f;
    if (!win_dll_read(p, L"apisetschema.dll", &f)) return fail(err, err_cap, "apisetschema.dll not found in the DLL folder");
    WinImageInfo info;
    u32 st = win_image_parse(f.data, f.size, &info);
    bool ok = false;
    if (st == WIN_STATUS_SUCCESS) {
        // Section table: find ".apiset" and map its raw bytes read-only (the kernel's ApiSetSchema section view).
        u32 lfanew;
        memcpy(&lfanew, f.data + 0x3C, 4);
        u16 nsec, ohsize;
        memcpy(&nsec, f.data + lfanew + 6, 2);
        memcpy(&ohsize, f.data + lfanew + 20, 2);
        const u64 sec = (u64)lfanew + 24 + ohsize;
        for (u32 i = 0; i < nsec && sec + (i + 1) * 40ull <= f.size; ++i) {
            const u8* s = f.data + sec + i * 40ull;
            if (memcmp(s, ".apiset", 8)) continue;
            u32 vsize, raw, roff;
            memcpy(&vsize, s + 8, 4);
            memcpy(&raw, s + 16, 4);
            memcpy(&roff, s + 20, 4);
            if (raw > vsize && vsize) raw = vsize;
            if (!raw || roff >= f.size || raw > f.size - roff || raw > 64 * MiB) break;
            const u64 va = win_guest_alloc(p, raw, EMU_PROT_RW, EMU_MEM_MAPPED);
            if (!va || emu_mem_poke(&p->emu->mem, va, f.data + roff, raw) != raw) break;
            emu_mem_protect(&p->emu->mem, va, emu_page_up(raw), EMU_PROT_R, nullptr);
            b->api_set_map = va;
            b->api_set_size = raw;
            ok = true;
            break;
        }
    }
    file_unmap(&f);
    return ok || fail(err, err_cap, "apisetschema.dll has no usable .apiset section");
}

bool win_peb_init(WinProcess* p, char* err, u32 err_cap) {
    WinBoot* b = p->boot;
    // PEB page; TEBs get their own allocations (win_teb_create).
    p->peb = b->peb = win_guest_alloc(p, EMU_PAGE, EMU_PROT_RW, EMU_MEM_PRIVATE);
    if (!p->peb) return fail(err, err_cap, "no room for the PEB");
    u8 k[EMU_PAGE] = {};
    k[WIN_PEB_BITFIELD] = b->image_info.relocated ? 0x04 : 0x00;   // IsImageDynamicallyRelocated
    win_put64(k, WIN_PEB_MUTANT, ~0ull);
    win_put64(k, WIN_PEB_IMAGE_BASE, b->image_base);
    win_put64(k, WIN_PEB_API_SET_MAP, b->api_set_map);
    // The NLS data pointers stay null as on current Windows: ntdll asks NtGetNlsSectionPtr / NtInitializeNlsFiles.
    win_put32(k, WIN_PEB_NUMBER_OF_PROCESSORS, 1);
    win_put32(k, WIN_PEB_NT_GLOBAL_FLAG, 0);
    win_put64(k, WIN_PEB_CRITSEC_TIMEOUT, (u64)-25920000000000ll);  // 30 days
    const WinImageInfo& ii = b->image_info;
    win_put64(k, WIN_PEB_HEAP_SEGMENT_RESERVE, ii.heap_reserve > 0x100000 ? ii.heap_reserve : 0x100000);
    win_put64(k, WIN_PEB_HEAP_SEGMENT_COMMIT, ii.heap_commit > 0x2000 ? ii.heap_commit : 0x2000);
    win_put64(k, WIN_PEB_HEAP_DECOMMIT_TOTAL, 0x10000);
    win_put64(k, WIN_PEB_HEAP_DECOMMIT_BLOCK, 0x1000);
    win_put32(k, WIN_PEB_MAX_HEAPS, 0x10);
    win_put32(k, WIN_PEB_OS_MAJOR, b->version[0]);
    win_put32(k, WIN_PEB_OS_MINOR, b->version[1]);
    win_put16(k, WIN_PEB_OS_BUILD, b->version[2]);
    win_put32(k, WIN_PEB_OS_PLATFORM, 2);                         // VER_PLATFORM_WIN32_NT
    win_put32(k, WIN_PEB_SUBSYSTEM, ii.subsystem);
    win_put32(k, WIN_PEB_SUBSYSTEM_MAJOR, ii.subsystem_major);
    win_put32(k, WIN_PEB_SUBSYSTEM_MINOR, ii.subsystem_minor);
    win_put64(k, WIN_PEB_AFFINITY, 1);
    win_put32(k, WIN_PEB_SESSION_ID, 1);
    win_put16(k, WIN_PEB_ACTIVE_CODE_PAGE, 1252);
    win_put16(k, WIN_PEB_OEM_CODE_PAGE, 437);
    win_put16(k, WIN_PEB_USE_CASE_MAPPING, 0x06A5);               // observed value (26300)
    return emu_mem_poke(&p->emu->mem, p->peb, k, sizeof(k)) == sizeof(k) || fail(err, err_cap, "PEB write");
}

bool win_params_init(WinProcess* p, const WinProcessOpts* o, char* err, u32 err_cap) {
    WinBoot* b = p->boot;
    wchar_t curdir[262];
    if (o && o->current_dir) {
        wcsncpy_s(curdir, ARRAY_COUNT(curdir), o->current_dir, _TRUNCATE);
    } else {
        wcsncpy_s(curdir, ARRAY_COUNT(curdir), b->image_path, _TRUNCATE);
        wchar_t* slash = wcsrchr(curdir, L'\\');
        if (slash) slash[1] = 0;
    }
    const u32 cl = (u32)wcslen(curdir);
    if (cl && curdir[cl - 1] != L'\\' && cl + 1 < ARRAY_COUNT(curdir)) wcscat_s(curdir, ARRAY_COUNT(curdir), L"\\");
    wchar_t cmdline[1024];
    if (o && o->command_line) wcsncpy_s(cmdline, ARRAY_COUNT(cmdline), o->command_line, _TRUNCATE);
    else _snwprintf_s(cmdline, ARRAY_COUNT(cmdline), _TRUNCATE, L"\"%s\"", b->image_path);

    // Environment: defaults, then the caller's entries replacing same-named ones; "=C:" current directory entry.
    const wchar_t* list[MAX_ENV];
    u32 n = 0;
    wchar_t drive_cur[280];
    _snwprintf_s(drive_cur, ARRAY_COUNT(drive_cur), _TRUNCATE, L"=C:=%s", curdir);
    const u32 dl = (u32)wcslen(drive_cur);
    if (dl > 4 && drive_cur[dl - 1] == L'\\' && drive_cur[dl - 2] != L':') drive_cur[dl - 1] = 0;
    list[n++] = drive_cur;
    for (u32 i = 0; i < ARRAY_COUNT(s_env_defaults); ++i) list[n++] = s_env_defaults[i];
    if (o && o->env)
        for (u32 i = 0; o->env[i] && n < MAX_ENV; ++i) {
            const wchar_t* e = o->env[i];
            u32 j = 0;
            for (; j < n; ++j)
                if (name_len(list[j]) == name_len(e) && !_wcsnicmp(list[j], e, name_len(e))) break;
            list[j] = e;
            if (j == n) ++n;
        }
    qsort(list, n, sizeof(list[0]), env_cmp);
    u32 env_chars = 1;
    for (u32 i = 0; i < n; ++i) env_chars += (u32)wcslen(list[i]) + 1;
    if (env_chars > MAX_ENV_CHARS) return fail(err, err_cap, "environment too large");

    const u32 strings_cap = 0x2000;
    const u64 total = WIN_PP_SIZE + strings_cap + env_chars * 2ull + 16;
    const u64 va = win_guest_alloc(p, total, EMU_PROT_RW, EMU_MEM_PRIVATE);
    if (!va) return fail(err, err_cap, "no room for the process parameters");
    u8* buf = (u8*)calloc(1, total);
    if (!buf) return fail(err, err_cap, "out of memory");
    StrArea a = { buf, (u32)(WIN_PP_SIZE + strings_cap), WIN_PP_SIZE, va };
    bool ok = put_ustr(&a, WIN_PP_CURDIR, curdir, 260) && put_ustr(&a, WIN_PP_IMAGE_PATH, b->image_path, 0) &&
              put_ustr(&a, WIN_PP_COMMAND_LINE, cmdline, 0) && put_ustr(&a, WIN_PP_WINDOW_TITLE, b->image_path, 0) &&
              put_ustr(&a, WIN_PP_DESKTOP, L"WinSta0\\Default", 0) && put_ustr(&a, WIN_PP_SHELL_INFO, L"", 0);
    if (ok) {
        const u32 env_off = (a.used + 15) & ~15u;
        u8* e = buf + env_off;
        for (u32 i = 0; i < n; ++i) {
            const u32 len = ((u32)wcslen(list[i]) + 1) * 2;
            memcpy(e, list[i], len);
            e += len;
        }
        e += 2;                                                   // final NUL (buffer is zeroed)
        win_put32(buf, WIN_PP_MAX_LENGTH, env_off);
        win_put32(buf, WIN_PP_LENGTH, env_off);
        win_put32(buf, WIN_PP_FLAGS, 0x4001);                     // NORMALIZED | IMAGE_KEY_MISSING (as observed)
        win_put64(buf, WIN_PP_CONSOLE_HANDLE, b->console_handle);
        win_put64(buf, WIN_PP_STDIN, b->std_handle[0]);
        win_put64(buf, WIN_PP_STDOUT, b->std_handle[1]);
        win_put64(buf, WIN_PP_STDERR, b->std_handle[2]);
        win_put64(buf, WIN_PP_ENVIRONMENT, va + env_off);
        win_put64(buf, WIN_PP_ENV_SIZE, env_chars * 2ull);
        win_put32(buf, 0x40C, 1);                                 // LoaderThreads = 1: no parallel loader workers
        ok = emu_mem_poke(&p->emu->mem, va, buf, total) == total;
    }
    free(buf);
    if (!ok) return fail(err, err_cap, "process parameters do not fit");
    b->params = va;
    return win_poke64(p, p->peb + WIN_PEB_PROCESS_PARAMETERS, va) || fail(err, err_cap, "PEB write");
}

u64 win_teb_create(WinProcess* p, u32 tid, u64 stack_base, u64 stack_limit, u64 dealloc, bool initial) {
    const u64 teb = win_guest_alloc(p, 2 * EMU_PAGE, EMU_PROT_RW, EMU_MEM_PRIVATE);
    if (!teb) return 0;
    u8* k = (u8*)calloc(1, 2 * EMU_PAGE);
    if (!k) return 0;
    win_put64(k, WIN_TEB_STACK_BASE, stack_base);
    win_put64(k, WIN_TEB_STACK_LIMIT, stack_limit);
    win_put32(k, WIN_TEB_VERSION, 0x1E00);                        // NtTib.Version (OS2_VERSION), as observed
    win_put64(k, WIN_TEB_SELF, teb);
    win_put64(k, WIN_TEB_CLIENT_ID, p->pid);
    win_put64(k, WIN_TEB_CLIENT_ID + 8, tid);
    win_put64(k, WIN_TEB_PEB, p->peb);
    win_put32(k, WIN_TEB_CURRENT_LOCALE, 0x409);
    // RngState: per-thread random state the kernel seeds; deterministic from the thread id here.
    u64 x = 0x9E3779B97F4A7C15ull * (tid + 1);
    for (u32 i = 0; i < 4; ++i) {
        x ^= x >> 31;
        x *= 0xBF58476D1CE4E5B9ull;
        win_put32(k, WIN_TEB_RNG_STATE + 4 * i, (u32)(x >> 16));
    }
    win_put32(k, WIN_TEB_TXFS_CONTEXT, 0xFFFE);
    win_put64(k, WIN_TEB_REAL_CLIENT_ID, p->pid);
    win_put64(k, WIN_TEB_REAL_CLIENT_ID + 8, tid);
    win_put16(k, WIN_TEB_STATIC_UNICODE + 2, 0x20A);              // StaticUnicodeString { 0, 522, &buffer }
    win_put64(k, WIN_TEB_STATIC_UNICODE + 8, teb + WIN_TEB_STATIC_UNICODE_BUF);
    win_put64(k, WIN_TEB_DEALLOCATION_STACK, dealloc);
    win_put16(k, WIN_TEB_SAME_TEB_FLAGS, initial ? 0x0400 : 0);   // InitialThread
    win_put64(k, WIN_TEB_GROUP_AFFINITY, 1);                      // PrimaryGroupAffinity { Mask 1, Group 0 }
    const bool ok = emu_mem_poke(&p->emu->mem, teb, k, 2 * EMU_PAGE) == 2 * EMU_PAGE;
    free(k);
    return ok ? teb : 0;
}
