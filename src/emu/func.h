#pragma once
// Function mode (DESIGN.md §6.18): run one function of a loaded image on the emulator with no OS: the image mapped
// at its base (relocated if needed), a stack and a minimal TEB (gs: self / stack bounds, so __chkstk works),
// arguments by ABI (Win64 or SysV), imports answered by stubs (a fixed return value or a callback), and a stop when
// the function returns to the sentinel. String decryption, computed jump targets, unpacking stubs, checking
// decompiler output.
//
//   Emu e;  emu_init(&e, nullptr);
//   EmuFunc f;  emu_func_init(&f, &e, img, 0, err, sizeof(err));
//   emu_func_hook_import(&f, "GetTickCount", 1234, nullptr, nullptr);
//   EmuCallArgs a = {};  a.argc = 2;  a.args[0] = emu_func_alloc(&f, 256, EMU_PROT_RW);  a.args[1] = 256;
//   EmuCallResult r;  emu_func_call(&f, img->base + rva, &a, &r);    // r.stop == EMU_STOP_RETURNED, r.ret = rax
//   emu_func_free(&f);  emu_free(&e);
#include "core/vec.h"
#include "emu/emu.h"
#include "fmt/image.h"

struct EmuImport;
// Import / address stub callback, called with rsp at the return address (read arguments with emu_func_arg). Return
// EMU_HOOK_CONTINUE to return to the caller with the current rax, EMU_HOOK_STOP to stop the run, EMU_HOOK_JUMP when
// the callback set rip itself.
typedef u32 (*EmuImportFn)(Emu* e, EmuImport* imp, void* user);

struct EmuImport {
    const char* dll;        // null for address hooks
    const char* name;       // null for ordinal imports
    u16 ordinal;
    u64 slot;               // IAT slot VA (0 for address hooks)
    u64 stub;               // address the slot points to / the hooked address
    u64 ret;                // returned in rax when hooked without callback
    EmuImportFn fn;
    void* user;
    u32 calls;
    bool hooked;
};

struct EmuWriteRange {
    u64 va, size;
};

struct EmuFunc {
    Emu* e;
    const Image* img;
    u64 base;               // where the image is mapped
    Vec<EmuImport> imports; // one per image import, then address hooks
    u32 image_imports;
    u64 stub_base, stub_size;
    u64 sentinel;           // return address of emu_func_call
    u64 stack_lo, stack_hi;
    u64 teb;
    u32 code_hook;
    bool unhooked_returns;  // unhooked imports return unhooked_ret instead of stopping the run
    u64 unhooked_ret;
    Vec<EmuWriteRange> writes;
    u64 writes_dropped;     // writes not logged (more than 64 Ki scattered ranges)
    u32 write_hook;
    // Observer (target model, traces): called when an import / address stub is reached, before it is answered.
    void (*on_import)(EmuFunc* f, EmuImport* imp, void* user);
    void* on_import_user;
    u64 call_start;         // e->icount when the current call was prepared
};

// Maps `img` (x64) at `base` (0 = its preferred base) into e's memory and prepares stubs, stack and TEB.
bool emu_func_init(EmuFunc* f, Emu* e, const Image* img, u64 base, char* err, u32 err_cap);
void emu_func_free(EmuFunc* f);

// Hooks an import by "name", "dll!name" or "#ordinal" (dll match is case-insensitive, ".dll" optional). False if the
// image has no such import.
bool emu_func_hook_import(EmuFunc* f, const char* name, u64 ret, EmuImportFn fn, void* user);
// Treats `va` like an import stub: reaching it returns `ret` / calls fn instead of running the code there.
bool emu_func_hook_addr(EmuFunc* f, u64 va, u64 ret, EmuImportFn fn, void* user);
// Guest scratch memory (buffers for arguments), committed and zeroed; 0 on failure.
u64 emu_func_alloc(EmuFunc* f, u64 size, u8 prot);
// Integer argument i at a function entry (rsp at the return address) under `abi` (ABI_WIN64 / ABI_SYSV64).
u64 emu_func_arg(Emu* e, u8 abi, u32 i);

struct EmuCallArgs {
    u8 abi;                 // ABI_WIN64 (default when 0) or ABI_SYSV64
    u32 argc;               // <= 16 integer / pointer arguments
    u64 args[16];
    u64 max_insns;          // 0: Emu default
    u32 time_ms;            // 0: Emu default
    bool log_writes;        // collect written ranges outside the stack (EmuCallResult.writes)
};

struct EmuCallResult {
    u8 stop;                // EmuStopReason; EMU_STOP_RETURNED when the function returned
    u64 ret, ret2;          // rax, rdx
    EmuXmm xmm0;
    u64 insns;              // instructions executed
    const EmuWriteRange* writes;    // sorted, merged; valid until the next call
    u32 write_count;
    u64 writes_dropped;     // writes not logged (too many scattered ranges)
};

bool emu_func_call(EmuFunc* f, u64 fn, const EmuCallArgs* a, EmuCallResult* r);
// emu_func_call in parts, for callers that run the call themselves (stepping, breakpoints: the target model):
// prepare sets registers / stack / rip (and the write log when a->log_writes); run with emu_run until the stop is
// EMU_STOP_RETURNED; collect fills `r` (stop = e->stop.reason) and ends the write log.
void emu_func_prepare(EmuFunc* f, u64 fn, const EmuCallArgs* a);
void emu_func_collect(EmuFunc* f, EmuCallResult* r);
