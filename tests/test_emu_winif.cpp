// Windows-layer interfaces of the emulator core (src/emu/win/win.h): system call numbers bound from the host's real
// ntdll stubs, dispatch through the `syscall` hook, the handle table.
#include "test.h"
#include "arch/asm.h"
#include "core/arena.h"
#include "core/file.h"
#include "emu/emu.h"
#include "emu/win/win.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

namespace {

u32 sys_test_close(WinSyscall* sc) {
    // NtClose(handle): close one of ours, reject the rest
    return win_handle_close(sc->proc, win_sys_arg(sc, 0)) ? WIN_STATUS_SUCCESS : WIN_STATUS_INVALID_HANDLE;
}

}  // namespace

TEST(test_emu_win_handles, "emu: win handle table") {
    WinProcess p = {};
    const u64 h1 = win_handle_new(&p, WIN_OBJ_EVENT, 7, 0x1F0003);
    const u64 h2 = win_handle_new(&p, WIN_OBJ_FILE, 9, 0x120089);
    CHECK(h1 == 4 && h2 == 8);
    CHECK(win_handle_get(&p, h1, WIN_OBJ_EVENT) && win_handle_get(&p, h1, WIN_OBJ_EVENT)->data == 7);
    CHECK(!win_handle_get(&p, h1, WIN_OBJ_FILE));
    CHECK(win_handle_get(&p, h2 | 3, WIN_OBJ_NONE));        // tag bits ignored like Windows
    const u64 h3 = win_handle_add(&p, win_handle_obj(&p, h2), 0);
    CHECK(h3 == 12 && p.objects.data[1].refs == 2);
    CHECK(win_handle_close(&p, h2) && !win_handle_get(&p, h2, WIN_OBJ_NONE) && p.objects.data[1].refs == 1);
    CHECK(!win_handle_close(&p, h2) && !win_handle_close(&p, 0) && !win_handle_close(&p, 0x10000));
    CHECK(win_handle_new(&p, WIN_OBJ_KEY, 1, 0) == 8);            // slots are reused
    win_handles_free(&p);
}

TEST(test_emu_win_syscalls, "emu: win syscall binding + dispatch") {
    wchar_t dir[MAX_PATH], path[MAX_PATH];
    if (!GetSystemDirectoryW(dir, MAX_PATH)) return;
    _snwprintf_s(path, MAX_PATH, _TRUNCATE, L"%s\\ntdll.dll", dir);
    MappedFile mf = {};
    if (!file_map(&mf, path)) {
        printf("  (no System32 ntdll: skipped)\n");
        return;
    }
    Arena arena;
    CHECK(arena_init(&arena, 256 * MiB));
    Image ntdll;
    char err[256];
    CHECK(image_load(&ntdll, &arena, mf.data, mf.size, nullptr, err, sizeof(err)));

    Emu e;
    CHECK(emu_init(&e, nullptr));
    WinProcess p = {};
    p.emu = &e;
    const u32 n = win_syscalls_bind(&p, &ntdll, nullptr);
    CHECKF(n > 300, "%u system calls bound", n);
    u32 nr_close = ~0u;
    for (u32 i = 0; i < p.sys_count; ++i)
        if (p.sys_name[i] && !strcmp(p.sys_name[i], "NtClose")) nr_close = i;
    CHECK(nr_close < p.sys_count);
    if (nr_close >= p.sys_count) {
        emu_free(&e);
        image_free(&ntdll);
        arena_free(&arena);
        file_unmap(&mf);
        return;
    }
    p.sys_fn[nr_close] = sys_test_close;
    const u64 h = win_handle_new(&p, WIN_OBJ_EVENT, 0, 0);

    // guest: NtClose(h) twice through a stub shaped like ntdll's, then an unknown number
    char text[512];
    snprintf(text, sizeof(text),
             "mov rcx, %llu\ncall stub\nmov rbx, rax\nmov rcx, %llu\ncall stub\nmov rsi, rax\n"
             "mov eax, 0x2FFF\nsyscall\nint3\n"
             "stub:\nmov r10, rcx\nmov eax, %u\nsyscall\nret\n",
             (unsigned long long)h, (unsigned long long)h, nr_close);
    u8 code[256];
    AsmOpts o;
    o.va = 0x10000;
    AsmResult r;
    CHECK(asm_assemble(&o, text, code, sizeof(code), &r));
    CHECK(emu_mem_map(&e.mem, 0x10000, 0x1000, EMU_PROT_RWX) == EMU_MEM_OK);
    emu_mem_poke(&e.mem, 0x10000, code, r.size);
    CHECK(emu_mem_map(&e.mem, 0x100000, 0x10000, EMU_PROT_RW) == EMU_MEM_OK);
    e.cpu.rip = 0x10000;
    e.cpu.gpr[EMU_RSP] = 0x10F000;
    e.syscall_hook = win_syscall_dispatch;
    e.syscall_user = &p;
    struct Trace { u32 calls; u32 last_status; } t = {};
    p.trace_user = &t;
    p.on_syscall = [](WinProcess* pp, const WinSyscall*, u32 st) {
        Trace* tt = (Trace*)pp->trace_user;
        ++tt->calls;
        tt->last_status = st;
    };
    const u8 why = emu_run(&e, nullptr);
    CHECKF(why == EMU_STOP_EXCEPTION && e.stop.exc.vector == EMU_EXC_BP, "%s", e.stop.msg);
    CHECK(e.cpu.gpr[EMU_RBX] == WIN_STATUS_SUCCESS && e.cpu.gpr[EMU_RSI] == WIN_STATUS_INVALID_HANDLE);
    CHECK(e.cpu.gpr[EMU_RAX] == WIN_STATUS_INVALID_SYSTEM_SERVICE);
    CHECK(t.calls == 3);

    // stop on an unknown system call when asked
    p.stop_on_unknown_syscall = true;
    e.cpu.rip = 0x10000;
    e.cpu.gpr[EMU_RSP] = 0x10F000;
    const u8 why2 = emu_run(&e, nullptr);
    CHECKF(why2 == EMU_STOP_SYSCALL && strstr(e.stop.msg, "0x2FFF"), "%s", e.stop.msg);

    win_syscalls_free(&p);
    win_handles_free(&p);
    emu_free(&e);
    image_free(&ntdll);
    arena_free(&arena);
    file_unmap(&mf);
}
