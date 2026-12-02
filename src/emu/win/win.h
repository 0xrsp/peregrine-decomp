#pragma once
// Windows x64 user-mode personality of the emulator (DESIGN.md §6.18): the real ntdll / kernel32 / kernelbase run
// unchanged inside the emulator, only Nt* system calls are implemented here. Interfaces shared by the parallel parts
// (ownership map: docs/notes/emu-core.md):
//   - process bring-up (process / PEB / TEB / KUSER_SHARED_DATA / loader mapping / exception delivery): its own state
//     lives behind WinProcess.boot (struct WinBoot, defined in its own header);
//   - system calls + VFS + registry: its own state behind WinProcess.sys (struct WinSys), files vfs.h / reg.h.
// Add fields to those extension structs, not here, so the two parts don't edit the same lines.
//
// System calls register themselves by Nt* name, no central list (like CMD_REGISTER / TEST):
//     WIN_SYSCALL(NtClose) {
//         if (!win_handle_close(sc->proc, win_sys_arg(sc, 0))) return WIN_STATUS_INVALID_HANDLE;
//         return WIN_STATUS_SUCCESS;
//     }
// At process start win_syscalls_bind reads the numbers from the real ntdll (and win32u) stubs
// (`mov r10, rcx; mov eax, N; ...; syscall`), so the table matches the DLL folder's Windows build.
//
// Every guest pointer, length and handle is untrusted: use win_read / win_write (they fail instead of faulting) and
// return a status; never trust a guest size for a host allocation without a cap.
#include "core/vec.h"
#include "emu/emu.h"
#include "fmt/image.h"

// NTSTATUS values (prefixed: winnt.h defines some STATUS_* macros).
constexpr u32 WIN_STATUS_SUCCESS = 0x00000000;
constexpr u32 WIN_STATUS_TIMEOUT = 0x00000102;
constexpr u32 WIN_STATUS_PENDING = 0x00000103;
constexpr u32 WIN_STATUS_BUFFER_OVERFLOW = 0x80000005;
constexpr u32 WIN_STATUS_NO_MORE_ENTRIES = 0x8000001A;
constexpr u32 WIN_STATUS_UNSUCCESSFUL = 0xC0000001;
constexpr u32 WIN_STATUS_NOT_IMPLEMENTED = 0xC0000002;
constexpr u32 WIN_STATUS_INFO_LENGTH_MISMATCH = 0xC0000004;
constexpr u32 WIN_STATUS_ACCESS_VIOLATION = 0xC0000005;
constexpr u32 WIN_STATUS_INVALID_HANDLE = 0xC0000008;
constexpr u32 WIN_STATUS_INVALID_PARAMETER = 0xC000000D;
constexpr u32 WIN_STATUS_NO_MEMORY = 0xC0000017;
constexpr u32 WIN_STATUS_CONFLICTING_ADDRESSES = 0xC0000018;
constexpr u32 WIN_STATUS_BUFFER_TOO_SMALL = 0xC0000023;
constexpr u32 WIN_STATUS_OBJECT_TYPE_MISMATCH = 0xC0000024;
constexpr u32 WIN_STATUS_OBJECT_NAME_INVALID = 0xC0000033;
constexpr u32 WIN_STATUS_OBJECT_NAME_NOT_FOUND = 0xC0000034;
constexpr u32 WIN_STATUS_OBJECT_NAME_COLLISION = 0xC0000035;
constexpr u32 WIN_STATUS_OBJECT_PATH_NOT_FOUND = 0xC000003A;
constexpr u32 WIN_STATUS_ACCESS_DENIED = 0xC0000022;
constexpr u32 WIN_STATUS_INVALID_INFO_CLASS = 0xC0000003;
constexpr u32 WIN_STATUS_NOT_SUPPORTED = 0xC00000BB;
constexpr u32 WIN_STATUS_INVALID_SYSTEM_SERVICE = 0xC000001C;

// Pseudo handles.
constexpr u64 WIN_CURRENT_PROCESS = ~0ull;          // (HANDLE)-1
constexpr u64 WIN_CURRENT_THREAD = ~0ull - 1;       // (HANDLE)-2

// ---- objects and handles ----

enum WinObjType : u8 {
    WIN_OBJ_NONE,           // free slot / "any type" in lookups
    WIN_OBJ_PROCESS,
    WIN_OBJ_THREAD,
    WIN_OBJ_FILE,           // data = VFS node (vfs.h)
    WIN_OBJ_KEY,            // data = registry key (reg.h)
    WIN_OBJ_EVENT,
    WIN_OBJ_MUTANT,
    WIN_OBJ_SEMAPHORE,
    WIN_OBJ_SECTION,
    WIN_OBJ_TIMER,
    WIN_OBJ_TOKEN,
    WIN_OBJ_IOCP,
    WIN_OBJ_DEVICE,         // fake devices: console (\Device\ConDrv), \Device\Afd ...
    WIN_OBJ_DIRECTORY,      // object manager directory (\KnownDlls ...)
    WIN_OBJ_OTHER,
};

struct WinObject {
    u8 type;                // WinObjType
    u8 signaled;            // waitable objects
    u16 flags;
    u32 refs;               // handles + internal references; the slot is free at 0
    u32 data;               // index into the owning table (VFS node, registry key, thread index, section ...)
    u32 data2;
    u64 value;              // type-specific (event: manual reset; semaphore: count; file: position ...)
};

struct WinHandle {
    u32 obj;                // WinProcess.objects index + 1; 0 = free
    u32 access;             // granted access mask
};

// ---- threads ----

enum WinThreadState : u8 { WIN_THREAD_READY, WIN_THREAD_RUNNING, WIN_THREAD_WAITING, WIN_THREAD_TERMINATED };

struct WinThread {
    u32 tid;
    u8 state;               // WinThreadState
    u8 pad[3];
    EmuCpu ctx;             // registers while not running (the running thread's live state is Emu.cpu)
    u64 teb;
    u64 stack_base, stack_limit;    // [limit, base)
    u64 wake_at;            // instruction clock deadline of a timed wait (0 = none)
    u32 exit_code;
    u32 obj;                // its WinObject (index + 1)
};

// ---- process ----

struct WinBoot;             // process bring-up state (owned by the bring-up part)
struct WinSys;              // system call / VFS / registry state (owned by the syscall part)
struct WinVfs;
struct WinReg;
struct WinSyscall;
typedef u32 (*WinSyscallFn)(WinSyscall* sc);

struct WinProcess {
    Emu* emu;
    u32 pid;
    u64 peb;
    u64 image_base;         // main module
    Vec<WinThread> threads;
    u32 cur;                // running thread (index into threads)
    Vec<WinObject> objects;
    Vec<WinHandle> handles; // handle value = (index + 1) * 4
    // System call table by number (win_syscalls_bind): fn null = not implemented.
    WinSyscallFn* sys_fn;
    const char** sys_name;
    u32 sys_count;
    bool stop_on_unknown_syscall;   // else return STATUS_NOT_IMPLEMENTED and go on
    // Called after every system call (API / syscall trace); may be null.
    void (*on_syscall)(WinProcess* p, const WinSyscall* sc, u32 status);
    void* trace_user;
    WinVfs* vfs;
    WinReg* reg;
    WinBoot* boot;
    WinSys* sys;
    bool exited;
    u32 exit_code;
};

u64 win_handle_new(WinProcess* p, u8 type, u32 data, u32 access);      // creates an object + handle; 0 on failure
u64 win_handle_add(WinProcess* p, u32 obj, u32 access);                // another handle to an object (obj = index + 1)
WinObject* win_handle_get(WinProcess* p, u64 handle, u8 type);         // type WIN_OBJ_NONE = any; null if invalid
u32 win_handle_obj(WinProcess* p, u64 handle);                         // object index + 1, 0 if invalid
bool win_handle_close(WinProcess* p, u64 handle);
void win_handles_free(WinProcess* p);

// Guest memory for system calls: false instead of a fault (return WIN_STATUS_ACCESS_VIOLATION).
bool win_read(WinProcess* p, u64 va, void* out, u32 size);
bool win_write(WinProcess* p, u64 va, const void* in, u32 size);
// UNICODE_STRING at `va` (Length, MaximumLength, Buffer) copied into out[cap] (NUL-terminated, length in chars).
bool win_read_ustr(WinProcess* p, u64 va, wchar_t* out, u32 cap, u32* len);

// ---- system calls ----

struct WinSyscall {
    WinProcess* proc;
    WinThread* thread;
    Emu* e;
    u32 nr;
    const char* name;
    bool no_result;         // the handler set rax / rip / thread state itself (NtContinue, NtTerminateThread ...)
    bool block;             // the thread waits (scheduler); the call is completed later by whoever wakes it
};

// Argument i (0-based) as the stub received it: r10 rdx r8 r9, then [rsp + 0x28 + 8 * (i - 4)].
u64 win_sys_arg(WinSyscall* sc, u32 i);

struct WinSyscallReg {
    const char* name;       // "NtWriteFile" (Zw* aliases share the number)
    WinSyscallFn fn;
    WinSyscallReg* next;
};
void win_syscall_register(WinSyscallReg* r);
struct WinSyscallAutoReg {
    WinSyscallAutoReg(WinSyscallReg* r) { win_syscall_register(r); }
};
#define WIN_SYSCALL(Name)                                                       \
    static u32 win_sys_##Name(WinSyscall* sc);                                  \
    static WinSyscallReg win_sys_##Name##_reg = { #Name, win_sys_##Name, nullptr }; \
    static WinSyscallAutoReg win_sys_##Name##_auto(&win_sys_##Name##_reg);      \
    static u32 win_sys_##Name(WinSyscall* sc)

WinSyscallFn win_syscall_find(const char* name);        // registered handler by name, or null
// Fills p->sys_* from the Nt* export stubs of ntdll (and win32u, may be null). Returns the number of syscalls found.
u32 win_syscalls_bind(WinProcess* p, const Image* ntdll, const Image* win32u);
void win_syscalls_free(WinProcess* p);
// EmuSyscallFn: install with e->syscall_hook = win_syscall_dispatch, e->syscall_user = the WinProcess.
u32 win_syscall_dispatch(Emu* e, void* user);
