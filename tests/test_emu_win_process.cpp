// Windows process bring-up (src/emu/win/boot.h): structure layouts against the SDK headers and against what the host
// kernel built for this very test process (same Windows build as the DLL folder = System32), image mapping and
// relocation, the initial thread state, exception delivery, stack growth, NLS views and the scheduler / clock.
#include "test.h"
#include "arch/asm.h"
#include "core/file.h"
#include "emu/emu.h"
#include "emu/win/boot.h"
#include "emu/win/process_int.h"
#include "emu/win/sys.h"
#include <windows.h>
#include <winternl.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

namespace {

// Host structures (this process): what the real kernel wrote.
const u8* host_peb() { return *(const u8* const*)((const u8*)NtCurrentTeb() + 0x60); }
const u8* host_teb() { return (const u8*)NtCurrentTeb(); }
const u8* host_kusd() { return (const u8*)(uintptr_t)WIN_KUSD_VA; }
template <class T> T hv(const u8* base, u32 off) {
    T v;
    memcpy(&v, base + off, sizeof(T));
    return v;
}

template <class T> T gv(Emu* e, u64 va) {
    T v = {};
    emu_mem_peek(&e->mem, va, &v, sizeof(T));
    return v;
}

struct TestProc {
    Emu e;
    WinProcess p;
    MappedFile exe;
    bool ok;
};

// whoami.exe from System32 as the sample: present on every Windows, x64, console subsystem.
bool proc_open(TestProc* t, const WinProcessOpts* o = nullptr) {
    memset(t, 0, sizeof(*t));
    wchar_t dir[MAX_PATH], path[MAX_PATH];
    if (!GetSystemDirectoryW(dir, MAX_PATH)) return false;
    _snwprintf_s(path, MAX_PATH, _TRUNCATE, L"%s\\whoami.exe", dir);
    if (!file_map(&t->exe, path)) return false;
    if (!emu_init(&t->e, nullptr)) return false;
    char err[300];
    t->ok = win_process_create(&t->p, &t->e, t->exe.data, t->exe.size, L"whoami.exe", o, err, sizeof(err));
    CHECKF(t->ok, "win_process_create: %s", err);
    return t->ok;
}

void proc_close(TestProc* t) {
    win_process_free(&t->p);
    emu_free(&t->e);
    if (t->exe.data) file_unmap(&t->exe);
}

// Code page for hand-written guest code (RWX at 0x30000000).
constexpr u64 CODE = 0x30000000;
bool put_code(Emu* e, const char* text, u64 va = CODE) {
    u8 code[512];
    AsmOpts o;
    o.va = va;
    AsmResult r;
    if (!asm_assemble(&o, text, code, sizeof(code), &r)) return false;
    const EmuPte* pte = emu_mem_pte(&e->mem, va);
    if (!pte || pte->state != EMU_PAGE_COMMITTED)
        if (emu_mem_map(&e->mem, emu_page_down(va), 0x1000, EMU_PROT_RWX) != EMU_MEM_OK) return false;
    return emu_mem_poke(&e->mem, va, code, r.size) == r.size;
}

}  // namespace

TEST(test_emu_win_layouts, "emu: win structure offsets vs SDK headers") {
    CHECK(sizeof(CONTEXT) == WIN_CTX_SIZE);
    CHECK(offsetof(CONTEXT, ContextFlags) == WIN_CTX_FLAGS && offsetof(CONTEXT, MxCsr) == WIN_CTX_MXCSR);
    CHECK(offsetof(CONTEXT, SegCs) == WIN_CTX_SEGCS && offsetof(CONTEXT, SegSs) == WIN_CTX_SEGSS);
    CHECK(offsetof(CONTEXT, EFlags) == WIN_CTX_EFLAGS && offsetof(CONTEXT, Dr0) == WIN_CTX_DR0);
    CHECK(offsetof(CONTEXT, Rax) == WIN_CTX_RAX && offsetof(CONTEXT, Rsp) == WIN_CTX_RAX + 8 * EMU_RSP);
    CHECK(offsetof(CONTEXT, R15) == WIN_CTX_RAX + 8 * EMU_R15 && offsetof(CONTEXT, Rip) == WIN_CTX_RIP);
    CHECK(offsetof(CONTEXT, FltSave) == WIN_CTX_FLTSAVE && offsetof(CONTEXT, Xmm0) == WIN_CTX_XMM0);
    CHECK(offsetof(CONTEXT, VectorControl) == WIN_CTX_VECTOR_CONTROL);
    CHECK(offsetof(XMM_SAVE_AREA32, MxCsr) == 0x18 && offsetof(XMM_SAVE_AREA32, MxCsr_Mask) == 0x1C);
    CHECK(sizeof(EXCEPTION_RECORD) == WIN_ER_SIZE && offsetof(EXCEPTION_RECORD, ExceptionAddress) == WIN_ER_ADDRESS);
    CHECK(offsetof(EXCEPTION_RECORD, NumberParameters) == WIN_ER_NPARAMS);
    CHECK(offsetof(EXCEPTION_RECORD, ExceptionInformation) == WIN_ER_INFO);
    CHECK(CONTEXT_FULL == WIN_CONTEXT_FULL && CONTEXT_ALL == WIN_CONTEXT_ALL && CONTEXT_XSTATE == WIN_CONTEXT_XSTATE);
    CHECK(offsetof(PEB, Ldr) == WIN_PEB_LDR && offsetof(PEB, ProcessParameters) == WIN_PEB_PROCESS_PARAMETERS);
    CHECK(offsetof(PEB, SessionId) == WIN_PEB_SESSION_ID);
    CHECK(offsetof(TEB, ProcessEnvironmentBlock) == WIN_TEB_PEB && offsetof(TEB, TlsSlots) == WIN_TEB_TLS_SLOTS);
    CHECK(offsetof(RTL_USER_PROCESS_PARAMETERS, ImagePathName) == WIN_PP_IMAGE_PATH);
    CHECK(offsetof(RTL_USER_PROCESS_PARAMETERS, CommandLine) == WIN_PP_COMMAND_LINE);
    // The kernel-built structures of this process sit where the constants say.
    const u8* teb = host_teb();
    CHECK(hv<u64>(teb, WIN_TEB_SELF) == (u64)(uintptr_t)teb);
    CHECK(hv<u64>(teb, WIN_TEB_PEB) == (u64)(uintptr_t)host_peb());
    CHECK(hv<u32>(teb, WIN_TEB_CLIENT_ID) == GetCurrentProcessId() && hv<u32>(teb, WIN_TEB_CLIENT_ID + 8) == GetCurrentThreadId());
    CHECK(hv<u32>(teb, WIN_TEB_REAL_CLIENT_ID + 8) == GetCurrentThreadId());
    CHECK(hv<u64>(teb, WIN_TEB_STATIC_UNICODE + 8) == (u64)(uintptr_t)(teb + WIN_TEB_STATIC_UNICODE_BUF));
    CHECK(hv<u64>(teb, WIN_TEB_DEALLOCATION_STACK) < hv<u64>(teb, WIN_TEB_STACK_LIMIT));
    CHECK(hv<u64>(host_peb(), WIN_PEB_IMAGE_BASE) == (u64)(uintptr_t)GetModuleHandleW(nullptr));
    CHECK(hv<u32>(host_kusd(), WIN_KUSD_NT_MAJOR) == hv<u32>(host_peb(), WIN_PEB_OS_MAJOR));
    CHECK(hv<u16>(host_kusd(), WIN_KUSD_NATIVE_ARCH) == 9 && hv<u64>(host_kusd(), WIN_KUSD_TEST_RET) == 0xC3);
    CHECK(!wcsncmp((const wchar_t*)(host_kusd() + WIN_KUSD_NT_SYSTEM_ROOT), L"C:\\", 3) ||
          ((const wchar_t*)(host_kusd() + WIN_KUSD_NT_SYSTEM_ROOT))[1] == L':');
}

TEST(test_emu_win_boot_vs_host, "emu: win bring-up structures vs the host kernel's") {
    TestProc t;
    if (!proc_open(&t)) {
        proc_close(&t);
        return;
    }
    Emu* e = &t.e;
    WinBoot* b = t.p.boot;
    CHECKF(b->version[0] >= 10 && b->version[2] >= 10240, "ntdll %u.%u.%u", b->version[0], b->version[1], b->version[2]);
    // KUSER_SHARED_DATA: the fields that don't depend on the machine or the moment match the host's.
    const u8* hk = host_kusd();
    const u64 k = WIN_KUSD_VA;
    CHECK(gv<u32>(e, k + WIN_KUSD_TICK_MULTIPLIER) == hv<u32>(hk, WIN_KUSD_TICK_MULTIPLIER));
    CHECK(gv<u16>(e, k + WIN_KUSD_IMAGE_NUMBER_LOW) == hv<u16>(hk, WIN_KUSD_IMAGE_NUMBER_LOW));
    CHECK(gv<u16>(e, k + WIN_KUSD_NATIVE_ARCH) == hv<u16>(hk, WIN_KUSD_NATIVE_ARCH));
    CHECK(gv<u32>(e, k + WIN_KUSD_NT_MAJOR) == hv<u32>(hk, WIN_KUSD_NT_MAJOR));
    CHECK(gv<u32>(e, k + WIN_KUSD_NT_MINOR) == hv<u32>(hk, WIN_KUSD_NT_MINOR));
    CHECK(gv<u64>(e, k + WIN_KUSD_TEST_RET) == hv<u64>(hk, WIN_KUSD_TEST_RET));
    CHECK(gv<u64>(e, k + WIN_KUSD_QPC_FREQUENCY) == hv<u64>(hk, WIN_KUSD_QPC_FREQUENCY));
    CHECK(gv<u32>(e, k + WIN_KUSD_RESERVED1) == hv<u32>(hk, WIN_KUSD_RESERVED1));
    CHECK(gv<u32>(e, k + WIN_KUSD_RESERVED3) == hv<u32>(hk, WIN_KUSD_RESERVED3));
    CHECK(gv<u32>(e, k + WIN_KUSD_SYSTEM_CALL) == hv<u32>(hk, WIN_KUSD_SYSTEM_CALL));
    CHECK(gv<u32>(e, k + WIN_KUSD_ACTIVE_PROCESSORS) == 1 && gv<u8>(e, k + WIN_KUSD_ACTIVE_GROUPS) == 1);
    CHECK(gv<u64>(e, k + WIN_KUSD_XSTATE) == 7);                                 // default v3 model: x87 | SSE | AVX
    wchar_t root[16] = {};
    emu_mem_peek(&e->mem, k + WIN_KUSD_NT_SYSTEM_ROOT, root, sizeof(root) - 2);
    CHECK(!wcscmp(root, L"C:\\Windows"));
    // KUSER_SHARED_DATA is read-only for the guest.
    u32 v = 0;
    CHECK(!emu_mem_access_slow(&e->mem, k, &v, 4, EMU_ACC_WRITE) && emu_mem_access_slow(&e->mem, k, &v, 4, EMU_ACC_READ));
    // Feature flags match the default v3 model: XSAVE, AVX, AVX2 enabled; AVX-512F off.
    CHECK(gv<u8>(e, k + WIN_KUSD_PROCESSOR_FEATURES + 10) == 1 && gv<u8>(e, k + WIN_KUSD_PROCESSOR_FEATURES + 17) == 1);
    CHECK(gv<u8>(e, k + WIN_KUSD_PROCESSOR_FEATURES + 39) == 1 && gv<u8>(e, k + WIN_KUSD_PROCESSOR_FEATURES + 40) == 1);
    CHECK(gv<u8>(e, k + WIN_KUSD_PROCESSOR_FEATURES + 41) == 0);

    // PEB: constants the kernel writes for every process.
    const u8* hp = host_peb();
    const u64 peb = t.p.peb;
    CHECK(gv<u64>(e, peb + WIN_PEB_MUTANT) == hv<u64>(hp, WIN_PEB_MUTANT));
    CHECK(gv<u32>(e, peb + WIN_PEB_OS_MAJOR) == hv<u32>(hp, WIN_PEB_OS_MAJOR));
    CHECK(gv<u32>(e, peb + WIN_PEB_OS_MINOR) == hv<u32>(hp, WIN_PEB_OS_MINOR));
    CHECK(gv<u32>(e, peb + WIN_PEB_OS_PLATFORM) == hv<u32>(hp, WIN_PEB_OS_PLATFORM));
    CHECK(gv<u64>(e, peb + WIN_PEB_CRITSEC_TIMEOUT) == hv<u64>(hp, WIN_PEB_CRITSEC_TIMEOUT));
    CHECK(gv<u64>(e, peb + WIN_PEB_HEAP_DECOMMIT_TOTAL) == hv<u64>(hp, WIN_PEB_HEAP_DECOMMIT_TOTAL));
    CHECK(gv<u64>(e, peb + WIN_PEB_HEAP_DECOMMIT_BLOCK) == hv<u64>(hp, WIN_PEB_HEAP_DECOMMIT_BLOCK));
    CHECK(gv<u32>(e, peb + WIN_PEB_MAX_HEAPS) == hv<u32>(hp, WIN_PEB_MAX_HEAPS));
    CHECK(gv<u64>(e, peb + WIN_PEB_IMAGE_BASE) == b->image_base && b->image_base == t.p.image_base);
    CHECK(gv<u32>(e, peb + WIN_PEB_SUBSYSTEM) == 3);                            // console
    CHECK(gv<u64>(e, peb + WIN_PEB_ANSI_CODE_PAGE_DATA) == hv<u64>(hp, WIN_PEB_ANSI_CODE_PAGE_DATA));
    // The build number: the host kernel may report a newer build than its DLLs (26300 kernel, 26100 DLLs); ours
    // follows the DLL folder's ntdll version resource.
    CHECK(gv<u16>(e, peb + WIN_PEB_OS_BUILD) == b->version[2] && gv<u32>(e, k + WIN_KUSD_NT_BUILD) == b->version[2]);

    // ApiSet map: the same bytes the host kernel mapped for this process (same apisetschema.dll).
    const u8* hmap = hv<const u8*>(hp, WIN_PEB_API_SET_MAP);
    CHECK(b->api_set_map && gv<u64>(e, peb + WIN_PEB_API_SET_MAP) == b->api_set_map);
    if (b->api_set_map && hmap) {
        u8* mine = (u8*)malloc(b->api_set_size);
        CHECK(mine && emu_mem_peek(&e->mem, b->api_set_map, mine, b->api_set_size) == b->api_set_size);
        // The host kernel merges registered schema extensions into its copy (26300: 0x144 bytes larger, the string
        // area after them shifted); ours is the file's .apiset section as is. The headers agree (version, count,
        // entry / hash table offsets, hash factor).
        CHECK(mine && hv<u32>(mine, 0) == hv<u32>(hmap, 0) && hv<u32>(mine, 12) == hv<u32>(hmap, 12));
        CHECK(mine && hv<u32>(mine, 16) == hv<u32>(hmap, 16) && hv<u32>(mine, 24) == hv<u32>(hmap, 24));
        CHECK(mine && hv<u32>(mine, 4) == b->api_set_size && hv<u32>(hmap, 4) >= b->api_set_size);
        free(mine);
    }

    // LdrSystemDllInitBlock: our size for this build = the size the host kernel wrote into its ntdll.
    const u8* hib = (const u8*)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "LdrSystemDllInitBlock");
    CHECK(hib && gv<u32>(e, b->init_block + WIN_IB_SIZE) == hv<u32>(hib, WIN_IB_SIZE));
    CHECK(gv<u64>(e, b->init_block + WIN_IB_NATIVE_RELOCATION) == b->ntdll_base - 0x180000000ull);
    CHECK(gv<u64>(e, b->init_block + WIN_IB_CFG_BITMAP) == 0);

    // Process parameters: normalized strings, console handles, environment.
    const u64 pp = gv<u64>(e, peb + WIN_PEB_PROCESS_PARAMETERS);
    CHECK(pp == b->params && (gv<u32>(e, pp + WIN_PP_FLAGS) & 1));
    wchar_t s[300] = {};
    const u16 len = gv<u16>(e, pp + WIN_PP_IMAGE_PATH);
    emu_mem_peek(&e->mem, gv<u64>(e, pp + WIN_PP_IMAGE_PATH + 8), s, len < 598 ? len : 598);
    CHECKF(!wcscmp(s, L"C:\\Users\\User\\Desktop\\whoami.exe"), "image path %ls", s);
    memset(s, 0, sizeof(s));
    emu_mem_peek(&e->mem, gv<u64>(e, pp + WIN_PP_CURDIR + 8), s, gv<u16>(e, pp + WIN_PP_CURDIR));
    CHECKF(!wcscmp(s, L"C:\\Users\\User\\Desktop\\"), "current dir %ls", s);
    CHECK(gv<u16>(e, pp + WIN_PP_CURDIR + 2) == 520);
    CHECK(gv<u64>(e, pp + WIN_PP_STDOUT) && gv<u64>(e, pp + WIN_PP_CONSOLE_HANDLE));
    const u64 env = gv<u64>(e, pp + WIN_PP_ENVIRONMENT), env_size = gv<u64>(e, pp + WIN_PP_ENV_SIZE);
    CHECK(env && env_size > 100 && env_size < 32768);
    if (env && env_size < 32768) {
        wchar_t* block = (wchar_t*)calloc(1, env_size + 2);
        emu_mem_peek(&e->mem, env, block, env_size);
        bool root = false, first_eq = block[0] == L'=';
        for (const wchar_t* q = block; *q; q += wcslen(q) + 1) root |= !wcscmp(q, L"SystemRoot=C:\\Windows");
        CHECK(root && first_eq && block[env_size / 2 - 1] == 0 && block[env_size / 2 - 2] == 0);
        free(block);
    }

    // Main thread: TEB, stack with guard pages, initial context as the kernel leaves it.
    CHECK(t.p.threads.count == 1);
    const WinThread& th = t.p.threads.data[0];
    CHECK(gv<u64>(e, th.teb + WIN_TEB_SELF) == th.teb && gv<u64>(e, th.teb + WIN_TEB_PEB) == peb);
    CHECK(gv<u64>(e, th.teb + WIN_TEB_STACK_BASE) == th.stack_base && gv<u64>(e, th.teb + WIN_TEB_STACK_LIMIT) == th.stack_limit);
    CHECK(gv<u32>(e, th.teb + WIN_TEB_VERSION) == hv<u32>(host_teb(), WIN_TEB_VERSION));
    CHECK(gv<u32>(e, th.teb + WIN_TEB_TXFS_CONTEXT) == hv<u32>(host_teb(), WIN_TEB_TXFS_CONTEXT));
    CHECK(gv<u16>(e, th.teb + WIN_TEB_STATIC_UNICODE + 2) == hv<u16>(host_teb(), WIN_TEB_STATIC_UNICODE + 2));
    CHECK(gv<u16>(e, th.teb + WIN_TEB_SAME_TEB_FLAGS) & 0x400);
    const EmuPte* guard = emu_mem_pte(&e->mem, th.stack_limit - 1);
    CHECK(guard && guard->state == EMU_PAGE_COMMITTED && (guard->prot & EMU_PROT_GUARD));
    const EmuPte* below = emu_mem_pte(&e->mem, th.stack_limit - 3 * EMU_PAGE - 1);
    CHECK(!below || below->state == EMU_PAGE_RESERVED);
    CHECK(e->cpu.rip == b->ldr_initialize_thunk && e->cpu.gs_base == th.teb);
    CHECK((e->cpu.gpr[EMU_RSP] & 15) == 8);
    const u64 ctx = e->cpu.gpr[EMU_RCX];
    CHECK(gv<u64>(e, ctx + WIN_CTX_RIP) == b->rtl_user_thread_start);
    CHECK(gv<u64>(e, ctx + WIN_CTX_RAX + 8 * EMU_RCX) == b->image_entry && b->image_entry > b->image_base);
    CHECK(gv<u64>(e, ctx + WIN_CTX_RAX + 8 * EMU_RDX) == peb);
    CHECK(gv<u64>(e, ctx + WIN_CTX_RAX + 8 * EMU_RSP) == th.stack_base - 0x158);
    CHECK(gv<u32>(e, ctx + WIN_CTX_MXCSR) == 0x1F80 && gv<u16>(e, ctx + WIN_CTX_SEGCS) == 0x33);
    // ntdll exports the bring-up uses, found in guest memory = the loader's view of the host file.
    const HMODULE hnt = GetModuleHandleW(L"ntdll.dll");
    CHECK(b->ldr_initialize_thunk - b->ntdll_base == (u64)((u8*)GetProcAddress(hnt, "LdrInitializeThunk") - (u8*)hnt));
    CHECK(b->ki_user_exception_dispatcher - b->ntdll_base ==
          (u64)((u8*)GetProcAddress(hnt, "KiUserExceptionDispatcher") - (u8*)hnt));
    CHECK(win_module_at(&t.p, b->ntdll_base + 0x1000) && !wcscmp(win_module_at(&t.p, b->ntdll_base)->name, L"ntdll.dll"));
    proc_close(&t);
}

TEST(test_emu_win_map_image, "emu: win SEC_IMAGE mapping + relocation") {
    TestProc t;
    if (!proc_open(&t)) {
        proc_close(&t);
        return;
    }
    Emu* e = &t.e;
    MappedFile f;
    CHECK(win_dll_read(&t.p, L"version.dll", &f));
    CHECK(!win_dll_read(&t.p, L"..\\notepad.exe", &f) || (file_unmap(&f), false));
    if (!win_dll_read(&t.p, L"version.dll", &f)) {
        proc_close(&t);
        return;
    }
    WinImageInfo pi;
    CHECK(win_image_parse(f.data, f.size, &pi) == WIN_STATUS_SUCCESS && (pi.characteristics & IMAGE_FILE_DLL));
    CHECK(win_image_parse(f.data, 64, &pi) == WIN_BOOT_STATUS_INVALID_IMAGE_FORMAT);
    CHECK(win_image_parse((const u8*)"XX", 2, &pi) == WIN_BOOT_STATUS_INVALID_IMAGE_NOT_MZ);
    // Forced base: relocated by the "kernel", headers carry the new base.
    const u64 base = 0x50000000;
    WinImageInfo info;
    CHECK(win_map_image(&t.p, f.data, f.size, base, L"version.dll", &info) == WIN_STATUS_SUCCESS);
    CHECK(info.base == base && info.relocated && info.preferred_base != base && !info.reloc_skipped);
    u32 lfanew = gv<u32>(e, base + 0x3C);
    CHECK(gv<u64>(e, base + lfanew + 24 + 24) == base);         // OptionalHeader.ImageBase
    // Every DIR64 site moved by the delta: compare with the file layout from the PE loader.
    Arena arena;
    CHECK(arena_init(&arena, 64 * MiB));
    Image img;
    char err[200];
    LoadOptions lo = {};
    lo.no_debug_info = true;
    CHECK(image_load(&img, &arena, f.data, f.size, &lo, err, sizeof(err)));
    u32 bad = 0;
    for (u32 i = 0; i < img.reloc_count; ++i) {
        u64 want;
        memcpy(&want, img.mem + img.relocs[i], 8);
        if (gv<u64>(e, base + img.relocs[i]) != want - img.base + base) ++bad;
    }
    CHECKF(img.reloc_count > 10 && !bad, "%u of %u relocation sites wrong", bad, img.reloc_count);
    // Section protections: .text executable, not writable; headers read-only.
    const Segment* text = nullptr;
    for (u32 i = 0; i < img.seg_count; ++i)
        if (!strcmp(img.segs[i].name, ".text")) text = &img.segs[i];
    CHECK(text);
    if (text) {
        const EmuPte* pt = emu_mem_pte(&e->mem, base + text->rva);
        CHECK(pt && (pt->prot & EMU_PROT_X) && !(pt->prot & EMU_PROT_W));
    }
    const EmuPte* ph = emu_mem_pte(&e->mem, base);
    CHECK(ph && ph->prot == EMU_PROT_R);
    EmuMemInfo mi;
    CHECK(emu_mem_query(&e->mem, base, &mi) && mi.type == EMU_MEM_IMAGE && mi.alloc_base == base);
    // Exports from guest memory.
    const u64 fn = win_export_find(&t.p, base, "GetFileVersionInfoW");
    CHECK(fn > base && fn < base + info.size && !win_export_find(&t.p, base, "NoSuchExport"));
    // Default placement: DLLs with ASLR go top-down into the DLL region; a second copy doesn't collide.
    WinImageInfo i2, i3;
    CHECK(win_map_image(&t.p, f.data, f.size, 0, L"version.dll", &i2) == WIN_STATUS_SUCCESS);
    CHECK(win_map_image(&t.p, f.data, f.size, 0, L"version.dll", &i3) == WIN_STATUS_SUCCESS);
    CHECK(i2.base >= 0x7FF000000000ull && i3.base + i3.size <= i2.base);
    const u32 mods = t.p.boot->modules.count;
    win_module_unmapped(&t.p, i3.base);
    CHECK(t.p.boot->modules.count == mods - 1 && !win_module_at(&t.p, i3.base));
    // The same range again fails.
    CHECK(win_map_image(&t.p, f.data, f.size, base, nullptr, &info) == WIN_STATUS_CONFLICTING_ADDRESSES);
    image_free(&img);
    arena_free(&arena);
    file_unmap(&f);
    proc_close(&t);
}

TEST(test_emu_win_exceptions, "emu: win exception delivery + NtContinue + stack growth") {
    TestProc t;
    if (!proc_open(&t)) {
        proc_close(&t);
        return;
    }
    Emu* e = &t.e;
    WinBoot* b = t.p.boot;
    const WinThread& th = t.p.threads.data[0];
    // ud2 with known registers: the dispatcher gets CONTEXT at rsp, the record at rsp + 0x4F0, the machine frame
    // at rsp + 0x590.
    CHECK(put_code(e, "mov rbx, 0x1122334455667788\nmov r15, 7\nud2\n"));
    const u64 rsp0 = th.stack_base - 0x800 + 8;
    e->cpu.rip = CODE;
    e->cpu.gpr[EMU_RSP] = rsp0;
    EmuRunOpts ro = {};
    ro.until = b->ki_user_exception_dispatcher;
    ro.max_insns = 100;
    u8 why = emu_run(e, &ro);
    CHECKF(why == EMU_STOP_UNTIL, "%s", e->stop.msg);
    const u64 rsp = e->cpu.gpr[EMU_RSP];
    CHECK((rsp & 15) == 0 && rsp < rsp0);
    CHECK(gv<u32>(e, rsp + 0x4F0 + WIN_ER_CODE) == WIN_EXC_ILLEGAL_INSTRUCTION);
    const u64 ud2 = gv<u64>(e, rsp + 0x4F0 + WIN_ER_ADDRESS);
    CHECK(ud2 > CODE && ud2 < CODE + 20 && gv<u16>(e, ud2) == 0x0B0F);
    CHECK(gv<u64>(e, rsp + WIN_CTX_RIP) == ud2 && gv<u64>(e, rsp + WIN_CTX_RAX + 8 * EMU_RBX) == 0x1122334455667788ull);
    CHECK(gv<u64>(e, rsp + WIN_CTX_RAX + 8 * EMU_RSP) == rsp0);
    CHECK(gv<u32>(e, rsp + WIN_CTX_FLAGS) == (WIN_CONTEXT_FULL | WIN_CONTEXT_SEGMENTS | WIN_CONTEXT_XSTATE));
    CHECK(gv<i32>(e, rsp + WIN_CTX_SIZE) == -(i32)WIN_CTX_SIZE && gv<u32>(e, rsp + WIN_CTX_SIZE + 4) == 0x700);
    CHECK(gv<i32>(e, rsp + WIN_CTX_SIZE + 16) == 0xF0 && gv<u32>(e, rsp + WIN_CTX_SIZE + 20) == 0x140);
    CHECK(gv<u64>(e, rsp + 0x590) == ud2 && gv<u64>(e, rsp + 0x590 + 0x18) == rsp0);
    CHECK(b->exceptions == 1 && b->last_exception_code == WIN_EXC_ILLEGAL_INSTRUCTION);

    // NtContinue's conversion restores the faulting state (the handler would have moved rip past ud2).
    u8 ctx[WIN_CTX_SIZE];
    emu_mem_peek(&e->mem, rsp, ctx, sizeof(ctx));
    EmuCpu c = e->cpu;
    win_cpu_from_context(&c, ctx);
    CHECK(c.rip == ud2 && c.gpr[EMU_RBX] == 0x1122334455667788ull && c.gpr[EMU_R15] == 7 && c.gpr[EMU_RSP] == rsp0);

    // Breakpoint: reported at the int3, count 1 parameter.
    CHECK(put_code(e, "nop\nint3\n"));
    e->cpu.rip = CODE;
    e->cpu.gpr[EMU_RSP] = rsp0;
    why = emu_run(e, &ro);
    CHECK(why == EMU_STOP_UNTIL);
    CHECK(gv<u32>(e, e->cpu.gpr[EMU_RSP] + 0x4F0) == WIN_EXC_BREAKPOINT);
    CHECK(gv<u64>(e, e->cpu.gpr[EMU_RSP] + WIN_CTX_RIP) == CODE + 1);

    // Access violation: write to a read-only page (KUSER_SHARED_DATA): params { 1 (write), address }.
    CHECK(put_code(e, "mov eax, 0x7FFE0010\nmov dword ptr [rax], 1\n"));
    e->cpu.rip = CODE;
    e->cpu.gpr[EMU_RSP] = rsp0;
    why = emu_run(e, &ro);
    const u64 er = e->cpu.gpr[EMU_RSP] + 0x4F0;
    CHECK(why == EMU_STOP_UNTIL && gv<u32>(e, er) == WIN_EXC_ACCESS_VIOLATION);
    CHECK(gv<u32>(e, er + WIN_ER_NPARAMS) == 2 && gv<u64>(e, er + WIN_ER_INFO) == 1 && gv<u64>(e, er + WIN_ER_INFO + 8) == 0x7FFE0010);

    // Stack growth: touching the guard page commits it, moves the guard down and TEB.StackLimit with it; the
    // instruction is retried (no exception reaches the guest).
    const u64 limit0 = t.p.threads.data[0].stack_limit;
    char text[200];
    snprintf(text, sizeof(text), "mov rax, 0x%llX\nmov qword ptr [rax], 5\nmov rcx, qword ptr [rax]\nint3\n",
             (unsigned long long)(limit0 - 0x10));
    CHECK(put_code(e, text));
    e->cpu.rip = CODE;
    e->cpu.gpr[EMU_RSP] = rsp0;
    const u64 exc0 = b->exceptions;
    why = emu_run(e, &ro);
    CHECK(why == EMU_STOP_UNTIL && b->exceptions == exc0 + 1);          // only the int3
    CHECK(gv<u32>(e, e->cpu.gpr[EMU_RSP] + 0x4F0) == WIN_EXC_BREAKPOINT);
    CHECK(gv<u64>(e, e->cpu.gpr[EMU_RSP] + WIN_CTX_RAX + 8 * EMU_RCX) == 5);
    const u64 limit1 = t.p.threads.data[0].stack_limit;
    CHECK(limit1 == limit0 - EMU_PAGE && gv<u64>(e, th.teb + WIN_TEB_STACK_LIMIT) == limit1);
    const EmuPte* g = emu_mem_pte(&e->mem, limit1 - 3 * EMU_PAGE);
    CHECK(g && (g->prot & EMU_PROT_GUARD));
    // Down to the end of the reservation: STATUS_STACK_OVERFLOW once the guard region no longer fits.
    const u64 lo = b->tb.data[0].stack_reserve_lo;
    bool overflow = false;
    CHECK(win_stack_grow(&t.p, 0, lo + 2 * EMU_PAGE, &overflow) && overflow);
    CHECK(!win_stack_grow(&t.p, 0, lo - 1, &overflow));
    proc_close(&t);
}

TEST(test_emu_win_nls, "emu: win NLS section views") {
    TestProc t;
    if (!proc_open(&t)) {
        proc_close(&t);
        return;
    }
    Emu* e = &t.e;
    WinSyscallFn get = win_nls_handler("NtGetNlsSectionPtr"), init = win_nls_handler("NtInitializeNlsFiles");
    CHECK(get && init);
    const u64 out = 0x20000000;
    CHECK(emu_mem_map(&e->mem, out, 0x1000, EMU_PROT_RW) == EMU_MEM_OK);
    WinSyscall sc = {};
    sc.proc = &t.p;
    sc.e = e;
    e->cpu.gpr[EMU_R10] = 11;               // code page 1252
    e->cpu.gpr[EMU_RDX] = 1252;
    e->cpu.gpr[EMU_R8] = 0;
    e->cpu.gpr[EMU_R9] = out;
    e->cpu.gpr[EMU_RSP] = out + 0x800;
    const u64 size_ptr = out + 0x100;
    emu_mem_poke(&e->mem, out + 0x800 + 0x28, &size_ptr, 8);
    if (get && init) {
        CHECK(get(&sc) == WIN_STATUS_SUCCESS);
        const u64 view = gv<u64>(e, out);
        const u32 size = gv<u32>(e, size_ptr);
        MappedFile f;
        CHECK(win_dll_read(&t.p, L"C_1252.NLS", &f));
        if (f.data) {
            u8* g = (u8*)malloc(f.size);
            CHECK(size == f.size && emu_mem_peek(&e->mem, view, g, f.size) == f.size && !memcmp(g, f.data, f.size));
            free(g);
            file_unmap(&f);
        }
        u8 one = 1;
        CHECK(!emu_mem_access_slow(&e->mem, view, &one, 1, EMU_ACC_WRITE));        // read-only view
        CHECK(get(&sc) == WIN_STATUS_SUCCESS && gv<u64>(e, out) == view);          // cached: same view
        e->cpu.gpr[EMU_RDX] = 4242;
        CHECK(get(&sc) == WIN_STATUS_OBJECT_NAME_NOT_FOUND);
        e->cpu.gpr[EMU_R10] = 14;                                                  // casing table
        CHECK(get(&sc) == WIN_STATUS_SUCCESS && gv<u64>(e, out) != view);
        e->cpu.gpr[EMU_R10] = out;
        e->cpu.gpr[EMU_RDX] = out + 0x10;
        e->cpu.gpr[EMU_R8] = 0;
        CHECK(init(&sc) == WIN_STATUS_SUCCESS && gv<u64>(e, out) && gv<u32>(e, out + 0x10) == 0x409);
    }
    proc_close(&t);
}

TEST(test_emu_win_tls_info, "emu: win ProcessTlsInformation on the TEBs") {
    TestProc t;
    if (!proc_open(&t)) {
        proc_close(&t);
        return;
    }
    Emu* e = &t.e;
    WinProcess* p = &t.p;
    CHECK(win_thread_create(p, 0, 0, 0, 0, false) == 1);
    const u64 mem = 0x20000000;
    CHECK(emu_mem_map(&e->mem, mem, 0x10000, EMU_PROT_RW) == EMU_MEM_OK);
    // Thread 0 has a 2-slot vector at mem + 0x1000, thread 1 none yet.
    const u64 v0 = mem + 0x1000, slots[2] = { 0x1111, 0x2222 };
    emu_mem_poke(&e->mem, v0, slots, sizeof(slots));
    emu_mem_poke(&e->mem, p->threads.data[0].teb + WIN_TEB_TLS_POINTER, &v0, 8);
    // Replace vector, 3 entries (one more than threads): new vectors at +0x2000 / +0x3000 / +0x4000.
    const u64 info = mem;
    u8 b[16 + 3 * 24] = {};
    win_put32(b, 4, 1);
    win_put32(b, 8, 3);
    win_put32(b, 12, 2);
    for (u32 i = 0; i < 3; ++i) win_put64(b, 16 + 24 * i + 8, mem + 0x2000 + 0x1000 * i);
    emu_mem_poke(&e->mem, info, b, sizeof(b));
    WinSyscall sc = {};
    sc.proc = p;
    sc.e = e;
    e->cpu.gpr[EMU_R10] = WIN_CURRENT_PROCESS;
    e->cpu.gpr[EMU_RDX] = 35;
    e->cpu.gpr[EMU_R8] = info;
    e->cpu.gpr[EMU_R9] = sizeof(b);
    const WinSyscallFn fn = win_tls_handler();
    CHECK(fn(&sc) == WIN_STATUS_SUCCESS);
    CHECK(gv<u32>(e, info + 16) == 2 && gv<u64>(e, info + 16 + 8) == v0 && gv<u64>(e, info + 16 + 16) == p->threads.data[0].tid);
    CHECK(gv<u64>(e, p->threads.data[0].teb + WIN_TEB_TLS_POINTER) == mem + 0x2000);
    CHECK(gv<u64>(e, mem + 0x2000) == 0x1111 && gv<u64>(e, mem + 0x2008) == 0x2222);     // slots copied over
    CHECK(gv<u32>(e, info + 40) == 2 && gv<u64>(e, info + 40 + 8) == 0);                 // thread 1 had none
    CHECK(gv<u64>(e, p->threads.data[1].teb + WIN_TEB_TLS_POINTER) == mem + 0x3000);
    CHECK(gv<u32>(e, info + 64) == 0 && gv<u64>(e, info + 64 + 8) == mem + 0x4000);      // no third thread
    // Replace index 1 on both threads.
    memset(b, 0, sizeof(b));
    win_put32(b, 4, 0);
    win_put32(b, 8, 2);
    win_put32(b, 12, 1);
    win_put64(b, 16 + 8, 0xAAAA);
    win_put64(b, 40 + 8, 0xBBBB);
    emu_mem_poke(&e->mem, info, b, sizeof(b));
    e->cpu.gpr[EMU_R9] = 16 + 2 * 24;
    CHECK(fn(&sc) == WIN_STATUS_SUCCESS);
    CHECK(gv<u64>(e, mem + 0x2008) == 0xAAAA && gv<u64>(e, info + 16 + 8) == 0x2222 && gv<u64>(e, mem + 0x3008) == 0xBBBB);
    // Malformed: too short / too many entries for the length.
    e->cpu.gpr[EMU_R9] = 8;
    CHECK(fn(&sc) == WIN_STATUS_INFO_LENGTH_MISMATCH);
    e->cpu.gpr[EMU_R9] = 16 + 24;
    CHECK(fn(&sc) == WIN_STATUS_INVALID_PARAMETER);
    proc_close(&t);
}

TEST(test_emu_win_sched, "emu: win scheduler + clock") {
    WinProcessOpts o = {};
    o.quantum = 1000;
    TestProc t;
    if (!proc_open(&t, &o)) {
        proc_close(&t);
        return;
    }
    Emu* e = &t.e;
    WinProcess* p = &t.p;
    // Clock: 100 instructions per 100 ns tick from boot at instruction 0; KUSER time fields follow it.
    CHECK(win_system_time(p) == 134116992000000000ull && win_interrupt_time(p) == 0 && win_now(p) == 0);
    CHECK(win_deadline(p, -10) == win_now(p) + 1000 && win_deadline(p, (i64)win_system_time(p) + 5) == win_now(p) + 500);
    CHECK(win_deadline(p, 1) == 1);
    WinSyscall sc = {};
    sc.proc = p;
    sc.e = e;
    auto wait_until = [&](u32 i, u64 deadline) {
        p->cur = i;
        sc.block = false;
        win_wait_begin(&sc, deadline, nullptr, nullptr, 0);
    };
    // Two threads counting in rbx, one waiting with a timeout.
    CHECK(put_code(e, "again:\ninc rbx\njmp again\n"));
    const u32 t1 = win_thread_create(p, 0, 0, 0, 0, false);
    const u32 t2 = win_thread_create(p, 0, 0, 0, 0, false);
    CHECK(t1 == 1 && t2 == 2 && p->threads.data[1].tid == p->threads.data[0].tid + 4);
    CHECK(p->threads.data[1].obj && p->objects.data[p->threads.data[1].obj - 1].type == WIN_OBJ_THREAD);
    for (u32 i = 0; i < 3; ++i) {
        p->threads.data[i].ctx.rip = CODE;
        p->threads.data[i].ctx.gpr[EMU_RBX] = 0;
    }
    wait_until(2, win_now(p) + 5000);                        // win_now units: instructions
    p->cur = 0;
    WinRunOpts ro = {};
    ro.max_insns = 20000;
    const u8 why = win_process_run(p, &ro);
    CHECKF(why == EMU_STOP_INSN_LIMIT, "%s", p->boot->stop_msg);
    const u64 a = p->threads.data[0].ctx.gpr[EMU_RBX], bb = p->threads.data[1].ctx.gpr[EMU_RBX];
    const u64 c = p->threads.data[2].ctx.gpr[EMU_RBX];
    CHECKF(a + bb + c == 10000 && a >= 3000 && bb >= 3000 && c >= 1000, "%llu %llu %llu", a, bb, c);
    CHECK(p->threads.data[2].ctx.gpr[EMU_RAX] == WIN_STATUS_TIMEOUT && p->threads.data[2].state != WIN_THREAD_WAITING);
    CHECK(p->boot->switches >= 10);
    // KUSER time after the run: InterruptTime = icount / 100 (+ skipped idle time).
    const u64 it = gv<u32>(e, WIN_KUSD_VA + WIN_KUSD_INTERRUPT_TIME) | (u64)gv<u32>(e, WIN_KUSD_VA + WIN_KUSD_INTERRUPT_TIME + 4) << 32;
    CHECK(it == win_interrupt_time(p) && it == e->icount / 100);
    // Every thread waits with a deadline: the clock skips ahead instead of spinning.
    for (u32 i = 0; i < 3; ++i) wait_until(i, win_now(p) + 1000000000ull * (i + 1));  // 1 s, 2 s, 3 s
    const u64 sys0 = win_system_time(p), ic0 = e->icount;
    ro.max_insns = 3000;
    CHECK(win_process_run(p, &ro) == EMU_STOP_INSN_LIMIT);
    CHECK(e->icount - ic0 == 3000 && win_system_time(p) >= sys0 + 10000000ull);
    CHECK(p->threads.data[0].ctx.gpr[EMU_RAX] == WIN_STATUS_TIMEOUT && p->threads.data[2].state == WIN_THREAD_WAITING);
    // A wait with a condition: polled at slice boundaries, the condition writes the result.
    static bool s_go;
    s_go = false;
    for (u32 i = 0; i < 3; ++i) win_thread_wake(p, i, 0);
    p->cur = 1;
    const u64 data[1] = { 0x77 };
    win_wait_begin(&sc, 0, [](WinProcess*, WinThread* th, const u64* d) {
        if (!s_go) return false;
        th->ctx.gpr[EMU_RAX] = d[0];
        return true;
    }, data, 1);
    CHECK(sc.block && p->threads.data[1].state == WIN_THREAD_WAITING);
    const u64 rbx1 = p->threads.data[1].ctx.gpr[EMU_RBX];
    ro.max_insns = 4000;
    CHECK(win_process_run(p, &ro) == EMU_STOP_INSN_LIMIT && p->threads.data[1].ctx.gpr[EMU_RBX] == rbx1);
    s_go = true;
    CHECK(win_process_run(p, &ro) == EMU_STOP_INSN_LIMIT && p->threads.data[1].ctx.gpr[EMU_RAX] == 0x77);
    CHECK(p->threads.data[1].ctx.gpr[EMU_RBX] > rbx1);
    // Waking from outside; a delay-style wait ends with STATUS_SUCCESS at its deadline.
    p->cur = 2;
    win_wait_begin(&sc, 0, nullptr, nullptr, 0);
    win_thread_wake(p, 2, 0x55);
    CHECK(p->threads.data[2].state == WIN_THREAD_READY && p->threads.data[2].ctx.gpr[EMU_RAX] == 0x55);
    p->cur = 0;
    win_wait_begin(&sc, win_now(p) + 10, nullptr, nullptr, 0, WIN_STATUS_SUCCESS);
    p->threads.data[0].ctx.gpr[EMU_RAX] = 1;
    CHECK(win_process_run(p, &ro) == EMU_STOP_INSN_LIMIT && p->threads.data[0].ctx.gpr[EMU_RAX] == WIN_STATUS_SUCCESS);
    // Nobody can run and nobody has a timeout: deadlock is reported, not spun on.
    for (u32 i = 0; i < 3; ++i) wait_until(i, 0);
    CHECK(win_process_run(p, &ro) == EMU_STOP_HOOK && strstr(p->boot->stop_msg, "deadlock"));
    // All threads terminated: the process exits.
    for (u32 i = 0; i < 3; ++i) win_thread_exit(p, i, 42);
    CHECK(win_process_run(p, &ro) == EMU_STOP_NONE && p->exited && p->exit_code == 42);
    proc_close(&t);
}

TEST(test_emu_win_fixtures, "emu: win bring-up of the emu fixtures") {
    // Our own targets (tests/fixtures/emu_win.cmake): mapped at their preferred base, entry and image path wired.
    static const char* const names[] = { "emu_nocrt_x64.exe", "emu_hello_x64.exe" };
    for (const char* n : names) {
        char path[600];
        wchar_t wpath[600], wname[64];
        fixture_path(n, path, sizeof(path));
        wide_from_utf8(wpath, ARRAY_COUNT(wpath), path);
        wide_from_utf8(wname, ARRAY_COUNT(wname), n);
        MappedFile f;
        if (!file_map(&f, wpath)) {
            CHECKF(false, "fixture %s missing", n);
            continue;
        }
        Emu e;
        CHECK(emu_init(&e, nullptr));
        WinProcess p = {};
        char err[300];
        const bool ok = win_process_create(&p, &e, f.data, f.size, wname, nullptr, err, sizeof(err));
        CHECKF(ok, "%s: %s", n, err);
        if (ok) {
            WinImageInfo info;
            CHECK(win_image_parse(f.data, f.size, &info) == WIN_STATUS_SUCCESS);
            CHECK(p.boot->image_base == info.preferred_base && !p.boot->image_info.relocated);
            CHECK(p.boot->image_entry == info.preferred_base + info.entry_rva);
            const u64 ctx = e.cpu.gpr[EMU_RCX];
            CHECK(gv<u64>(&e, ctx + WIN_CTX_RAX + 8 * EMU_RCX) == p.boot->image_entry);
            // A code hook on the entry point tells whether the loader got there (needs the CPU + system call parts).
            struct Hit { bool hit; } hit = {};
            emu_hook_code(&e, p.boot->image_entry, p.boot->image_entry + 1,
                          [](Emu*, u64, void* u) { ((Hit*)u)->hit = true; return (u32)EMU_HOOK_STOP; }, &hit);
            WinRunOpts ro = {};
            ro.max_insns = 12000000;               // the fixtures exit after 6 to 8.4 M instructions
            ro.time_ms = 20000;
            const u8 why = win_process_run(&p, &ro);
            CHECK(why != EMU_STOP_ERROR);
            if (g_verbose)
                printf("  %s: %s after %llu instructions, entry %s (%s)\n", n, p.exited ? "exited" : emu_stop_name(why),
                       (unsigned long long)e.icount, hit.hit ? "reached" : "not reached", p.boot->stop_msg);
        }
        win_process_free(&p);
        emu_free(&e);
        file_unmap(&f);
    }
}

TEST(test_emu_win_boot_run, "emu: win bring-up runs into ntdll") {
    // The real LdrInitializeThunk starts executing; how far it gets depends on the instruction set and system calls
    // implemented so far. It must stop cleanly (no host crash, a reason, rip inside ntdll or the sample).
    TestProc t;
    if (!proc_open(&t)) {
        proc_close(&t);
        return;
    }
    WinRunOpts ro = {};
    ro.max_insns = 2000000;
    ro.time_ms = 20000;
    const u8 why = win_process_run(&t.p, &ro);
    CHECK(why != EMU_STOP_ERROR && t.e.icount > 0 && t.p.boot->stop_msg[0]);
    if (g_verbose)
        printf("  bring-up run: %s after %llu instructions (%s)\n", emu_stop_name(why), (unsigned long long)t.e.icount,
               t.p.boot->stop_msg);
    proc_close(&t);
}
