// System call registry (WIN_SYSCALL), number binding from the ntdll / win32u stubs, the dispatcher, handles and
// guest-memory helpers for system calls (win.h).
#include "emu/win/win.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

constexpr u32 MAX_SYSCALL_NR = 0x3000;          // win32u numbers start at 0x1000
constexpr u32 MAX_HANDLES = 1u << 20;

WinSyscallReg* s_first;

// x64 stub: mov r10, rcx; mov eax, imm32
bool stub_number(const Image* img, Rva rva, u32* nr) {
    if (rva == RVA_NONE || rva >= img->mem_size || img->mem_size - rva < 8) return false;
    const u8* p = img->mem + rva;
    if (p[0] != 0x4C || p[1] != 0x8B || p[2] != 0xD1 || p[3] != 0xB8) return false;
    memcpy(nr, p + 4, 4);
    return *nr < MAX_SYSCALL_NR;
}

void bind_image(WinProcess* p, const Image* img, Vec<char>* names, Vec<u32>* name_off, Vec<u32>* name_nr) {
    if (!img) return;
    for (u32 i = 0; i < img->export_count; ++i) {
        const Export& x = img->exports[i];
        u32 nr;
        if (!x.name || x.name[0] != 'N' || x.name[1] != 't' || !stub_number(img, x.rva, &nr)) continue;
        if (nr >= p->sys_count) continue;
        vec_push(name_off, names->count);
        vec_push(name_nr, nr);
        for (const char* c = x.name; *c; ++c) vec_push(names, *c);
        vec_push(names, '\0');
    }
}

}  // namespace

void win_syscall_register(WinSyscallReg* r) {
    r->next = s_first;
    s_first = r;
}

WinSyscallFn win_syscall_find(const char* name) {
    for (WinSyscallReg* r = s_first; r; r = r->next)
        if (!strcmp(r->name, name)) return r->fn;
    return nullptr;
}

u32 win_syscalls_bind(WinProcess* p, const Image* ntdll, const Image* win32u) {
    win_syscalls_free(p);
    p->sys_count = MAX_SYSCALL_NR;
    p->sys_fn = (WinSyscallFn*)calloc(MAX_SYSCALL_NR, sizeof(WinSyscallFn));
    p->sys_name = (const char**)calloc(MAX_SYSCALL_NR + 1, sizeof(char*));
    if (!p->sys_fn || !p->sys_name) {
        win_syscalls_free(p);
        return 0;
    }
    Vec<char> names = {};
    Vec<u32> off = {}, nrs = {};
    bind_image(p, ntdll, &names, &off, &nrs);
    bind_image(p, win32u, &names, &off, &nrs);
    // One block for every name, kept in the slot past the table so it is freed with it.
    char* block = (char*)malloc(names.count ? names.count : 1);
    u32 found = 0;
    if (block) {
        if (names.count) memcpy(block, names.data, names.count);
        p->sys_name[MAX_SYSCALL_NR] = block;
        for (u32 i = 0; i < off.count; ++i) {
            const u32 nr = nrs.data[i];
            if (p->sys_name[nr]) continue;
            p->sys_name[nr] = block + off.data[i];
            p->sys_fn[nr] = win_syscall_find(block + off.data[i]);
            ++found;
        }
    }
    vec_free(&names);
    vec_free(&off);
    vec_free(&nrs);
    return found;
}

void win_syscalls_free(WinProcess* p) {
    if (p->sys_name) free((void*)p->sys_name[p->sys_count]);
    free(p->sys_fn);
    free((void*)p->sys_name);
    p->sys_fn = nullptr;
    p->sys_name = nullptr;
    p->sys_count = 0;
}

u64 win_sys_arg(WinSyscall* sc, u32 i) {
    const EmuCpu& c = sc->e->cpu;
    switch (i) {
        case 0: return c.gpr[EMU_R10];
        case 1: return c.gpr[EMU_RDX];
        case 2: return c.gpr[EMU_R8];
        case 3: return c.gpr[EMU_R9];
    }
    u64 v = 0;
    if (!emu_mem_read(&sc->e->mem, c.gpr[EMU_RSP] + 0x28 + 8 * (u64)(i - 4), &v, 8)) return 0;
    return v;
}

u32 win_syscall_dispatch(Emu* e, void* user) {
    WinProcess* p = (WinProcess*)user;
    const u32 nr = (u32)e->cpu.gpr[EMU_RAX];
    WinSyscall sc = {};
    sc.proc = p;
    sc.thread = p->cur < p->threads.count ? &p->threads.data[p->cur] : nullptr;
    sc.e = e;
    sc.nr = nr;
    sc.name = nr < p->sys_count && p->sys_name[nr] ? p->sys_name[nr] : "?";
    const WinSyscallFn fn = nr < p->sys_count ? p->sys_fn[nr] : nullptr;
    u32 st;
    if (fn) {
        st = fn(&sc);
    } else {
        if (p->stop_on_unknown_syscall) {
            emu_stop_set(e, EMU_STOP_SYSCALL, "unimplemented system call %s (0x%X)", sc.name, nr);
            return EMU_HOOK_STOP;
        }
        // a number ntdll has a stub for vs one no stub uses (the kernel's answer for numbers past its table)
        st = nr < p->sys_count && p->sys_name[nr] ? WIN_STATUS_NOT_IMPLEMENTED : WIN_STATUS_INVALID_SYSTEM_SERVICE;
    }
    if (!sc.no_result && !sc.block) e->cpu.gpr[EMU_RAX] = st;
    if (p->on_syscall) p->on_syscall(p, &sc, st);
    return e->stop_pending ? EMU_HOOK_STOP : EMU_HOOK_CONTINUE;
}

// ---- handles ----

u64 win_handle_add(WinProcess* p, u32 obj, u32 access) {
    if (!obj || obj > p->objects.count || !p->objects.data[obj - 1].refs) return 0;
    u32 slot = 0;
    for (; slot < p->handles.count; ++slot)
        if (!p->handles.data[slot].obj) break;
    if (slot == p->handles.count) {
        if (p->handles.count >= MAX_HANDLES || !vec_push(&p->handles)) return 0;
    }
    p->handles.data[slot] = { obj, access };
    ++p->objects.data[obj - 1].refs;
    return (u64)(slot + 1) * 4;
}

u64 win_handle_new(WinProcess* p, u8 type, u32 data, u32 access) {
    u32 o = 0;
    for (; o < p->objects.count; ++o)
        if (!p->objects.data[o].refs) break;
    if (o == p->objects.count && (p->objects.count >= MAX_HANDLES || !vec_push(&p->objects))) return 0;
    WinObject* ob = &p->objects.data[o];
    *ob = {};
    ob->type = type;
    ob->data = data;
    ob->refs = 1;                               // creation reference, dropped below once the handle holds one
    const u64 h = win_handle_add(p, o + 1, access);
    --p->objects.data[o].refs;
    return h;
}

u32 win_handle_obj(WinProcess* p, u64 handle) {
    const u64 slot = (handle & ~3ull) / 4;
    if (!slot || slot > p->handles.count) return 0;
    return p->handles.data[slot - 1].obj;
}

WinObject* win_handle_get(WinProcess* p, u64 handle, u8 type) {
    const u32 obj = win_handle_obj(p, handle);
    if (!obj) return nullptr;
    WinObject* o = &p->objects.data[obj - 1];
    return type == WIN_OBJ_NONE || o->type == type ? o : nullptr;
}

bool win_handle_close(WinProcess* p, u64 handle) {
    const u32 obj = win_handle_obj(p, handle);
    if (!obj) return false;
    p->handles.data[(handle & ~3ull) / 4 - 1].obj = 0;
    WinObject* o = &p->objects.data[obj - 1];
    if (o->refs) --o->refs;
    return true;
}

void win_handles_free(WinProcess* p) {
    vec_free(&p->handles);
    vec_free(&p->objects);
}

// ---- guest memory ----

bool win_read(WinProcess* p, u64 va, void* out, u32 size) { return emu_mem_access_slow(&p->emu->mem, va, out, size, EMU_ACC_READ); }

bool win_write(WinProcess* p, u64 va, const void* in, u32 size) {
    return emu_mem_access_slow(&p->emu->mem, va, (void*)in, size, EMU_ACC_WRITE);
}

bool win_read_ustr(WinProcess* p, u64 va, wchar_t* out, u32 cap, u32* len) {
    struct {
        u16 length, max;
        u32 pad;
        u64 buffer;
    } us;
    if (!cap || !win_read(p, va, &us, sizeof(us))) return false;
    const u32 n = us.length / 2;
    if (n + 1 > cap || !win_read(p, us.buffer, out, n * 2)) return false;
    out[n] = 0;
    if (len) *len = n;
    return true;
}
