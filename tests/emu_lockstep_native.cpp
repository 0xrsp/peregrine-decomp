// Native side of the emulator lockstep harness (tests/emu_lockstep.h): a minimal Win32 debugger that single-steps the
// main thread of a child process with the trap flag. Every lk_native_* call must come from the thread that called
// lk_native_start (debug events go to the thread that created the debuggee).
//
// Invariant between calls: the debuggee is frozen at an unanswered debug event of the traced thread; `cont` is the
// status that event gets when the next call resumes the process. No temporary int3 is in memory between calls.
//
// TF does not survive every way back to user mode (tests/emu_lockstep.h has the measured behaviour): NtContinue and
// friends load a CONTEXT without it, and the kernel clears it when it enters the KiUser*Dispatcher entries. A step over
// `syscall` (and the step that passes an exception to the program) therefore puts temporary int3s ("landing"
// breakpoints) on those entries and on the CONTEXT's rip; hitting one ends the step there, before that instruction
// runs. Where the tracer's TF would show up in the program's view (pushf, r11 after syscall, the CONTEXT of an
// exception / APC) it is cleared.
#include "emu_lockstep.h"
#include <windows.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

namespace {

constexpr u32 LK_MAX_MODULES = 512;
constexpr u32 LK_MAX_THREADS = 256;
constexpr u32 LK_MAX_BPS = 16;
constexpr u32 LK_MAX_OVERS = 64;
constexpr DWORD LK_WAIT_MS = 10000;          // one step / run_to without a debug event this long: LK_EV_ERROR
constexpr u32 LK_STATUS_WX86_BREAKPOINT = 0x4000001F;
constexpr u32 LK_SVC_NONE = ~0u;

enum LkBpKind : u8 { LK_BP_RUN, LK_BP_LAND };
enum LkKi : u8 { LK_KI_EXCEPTION, LK_KI_APC, LK_KI_CALLBACK, LK_KI_RAISE, LK_KI_COUNT };

struct LkModule {
    u64 base, size;
    char name[64];
};

struct LkThread {
    DWORD tid;
    HANDLE h;                   // from CREATE_THREAD (owned by the system, closed after EXIT_THREAD)
};

struct LkBp {
    u64 va;
    u8 orig;
    u8 kind;                    // LkBpKind
};

struct LkOver {                 // another thread stepping over one of our int3s (original byte back meanwhile)
    DWORD tid;
    u64 va;
};

LONG g_lk_counter;

}  // namespace

struct LkNative {
    CONTEXT* ctx;               // cached registers of the traced thread (CONTEXT_ALL [| CONTEXT_XSTATE])
    alignas(64) CONTEXT ctx_legacy;
    u8* ctx_buf;                // InitializeContext2 backing buffer when XState is enabled (VirtualAlloc)
    u64 xstate_mask;            // AVX / AVX-512 feature mask captured via CONTEXT_XSTATE (0: legacy only)
    DWORD ctx_flags;            // flags passed to GetThreadContext
    PROCESS_INFORMATION pi;     // our handles (closed by lk_native_close)
    DWORD pid, tid;
    u64 exe_base, entry, teb;
    bool ctx_valid;
    bool stopped;               // an event of the traced thread is unanswered (cont applies to it)
    bool exited;                // EXIT_PROCESS seen
    bool main_gone;             // the traced thread exited (EXIT_THREAD or EXIT_PROCESS)
    bool prog_tf;               // the program itself has TF set (popf / iretq loaded it): the next trap is its own
    bool own_dir;
    bool land_ctx_tf;           // the CONTEXT NtContinue loads has TF
    DWORD cont;                 // DBG_CONTINUE / DBG_EXCEPTION_NOT_HANDLED for the pending event
    u32 exit_code;
    u64 land_ctx_rip;
    DWORD_PTR old_affinity;     // of the debugger thread (restored by lk_native_close); 0: not pinned
    // ntdll: user-mode entries of the kernel and the service numbers that load a whole CONTEXT
    u64 ki[LK_KI_COUNT];
    u32 svc_continue, svc_continue_ex, svc_set_context, svc_raise;
    LkBp bps[LK_MAX_BPS];
    u32 bp_count;
    LkOver overs[LK_MAX_OVERS];
    u32 over_count;
    LkModule mods[LK_MAX_MODULES];
    u32 mod_count;
    LkThread threads[LK_MAX_THREADS];
    u32 thread_count;
    wchar_t dir[MAX_PATH];
    char err[256];
};

namespace {

// Keeps the first error.
__attribute__((format(printf, 2, 3))) void lk_fail(LkNative* n, const char* fmt, ...) {
    if (!n || n->err[0]) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(n->err, sizeof(n->err), fmt, ap);
    va_end(ap);
}

// An LK_EV_ERROR event; the message is the first error recorded (lk_fail).
LkEvent lk_error(LkNative* n, const char* msg) {
    lk_fail(n, "%s", msg);
    LkEvent e = {};
    e.kind = LK_EV_ERROR;
    return e;
}

bool lk_read_exact(LkNative* n, u64 va, void* buf, u64 size) {
    SIZE_T got = 0;
    return ReadProcessMemory(n->pi.hProcess, (LPCVOID)va, buf, (SIZE_T)size, &got) && got == size;
}

bool lk_write_code(LkNative* n, u64 va, u8 byte) {
    SIZE_T put = 0;
    if (!WriteProcessMemory(n->pi.hProcess, (LPVOID)va, &byte, 1, &put) || put != 1) return false;
    FlushInstructionCache(n->pi.hProcess, (LPCVOID)va, 1);
    return true;
}

// Clears TF (bit 8) in the flags image at `va` (pushf result, a saved CONTEXT.EFlags): the program must not see the
// tracer's TF in memory.
void lk_scrub_tf(LkNative* n, u64 va) {
    u8 hi;
    SIZE_T put = 0;
    if (!lk_read_exact(n, va + 1, &hi, 1) || !(hi & 1)) return;
    hi &= ~1;
    WriteProcessMemory(n->pi.hProcess, (LPVOID)(va + 1), &hi, 1, &put);
}

// ---- modules ----

// SizeOfImage / AddressOfEntryPoint / export directory of a PE32+ image mapped in the debuggee; false when the
// headers don't read back as one (everything bounds-checked: the debuggee is untrusted).
struct LkPe {
    u32 size_of_image, entry_rva, export_rva, export_size;
};

bool lk_pe_read(LkNative* n, u64 base, LkPe* pe) {
    u8 h[0x40];
    if (!lk_read_exact(n, base, h, sizeof(h)) || h[0] != 'M' || h[1] != 'Z') return false;
    u32 lfanew;
    memcpy(&lfanew, h + 0x3C, 4);
    if (lfanew < 0x40 || lfanew > 0x1000 - 0x108) return false;
    u8 nt[0x108];       // signature + file header (0x18) + PE32+ optional header up to data directory 1 (0xF0)
    if (!lk_read_exact(n, base + lfanew, nt, sizeof(nt))) return false;
    u16 magic;
    memcpy(&magic, nt + 0x18, 2);
    if (memcmp(nt, "PE\0\0", 4) || magic != 0x20B) return false;
    memcpy(&pe->entry_rva, nt + 0x18 + 0x10, 4);
    memcpy(&pe->size_of_image, nt + 0x18 + 0x38, 4);
    u32 ndirs;
    memcpy(&ndirs, nt + 0x18 + 0x6C, 4);
    pe->export_rva = pe->export_size = 0;
    if (ndirs >= 1) {
        memcpy(&pe->export_rva, nt + 0x18 + 0x70, 4);
        memcpy(&pe->export_size, nt + 0x18 + 0x74, 4);
    }
    return pe->size_of_image != 0;
}

void lk_basename(HANDLE file, char* out, u32 cap) {
    out[0] = 0;
    if (!file || file == INVALID_HANDLE_VALUE) return;
    wchar_t path[MAX_PATH * 2];
    const DWORD len = GetFinalPathNameByHandleW(file, path, ARRAY_COUNT(path), FILE_NAME_NORMALIZED);
    if (!len || len >= ARRAY_COUNT(path)) return;
    const wchar_t* s = path;
    for (const wchar_t* p = path; *p; ++p)
        if (*p == L'\\' || *p == L'/') s = p + 1;
    u32 i = 0;
    for (; s[i] && i + 1 < cap; ++i) out[i] = s[i] < 0x80 ? (char)s[i] : '?';
    out[i] = 0;
}

void lk_module_add(LkNative* n, u64 base, HANDLE file) {
    if (n->mod_count >= LK_MAX_MODULES) return;
    LkModule* m = &n->mods[n->mod_count];
    LkPe pe;
    m->base = base;
    m->size = lk_pe_read(n, base, &pe) ? pe.size_of_image : 0x1000;
    lk_basename(file, m->name, sizeof(m->name));
    if (!m->name[0]) snprintf(m->name, sizeof(m->name), "module_%llx", (unsigned long long)base);
    ++n->mod_count;
}

void lk_module_remove(LkNative* n, u64 base) {
    for (u32 i = 0; i < n->mod_count; ++i)
        if (n->mods[i].base == base) {
            n->mods[i] = n->mods[--n->mod_count];
            return;
        }
}

const LkModule* lk_module_named(const LkNative* n, const char* name) {
    for (u32 i = 0; i < n->mod_count; ++i)
        if (!_stricmp(n->mods[i].name, name)) return &n->mods[i];
    return nullptr;
}

// Looks up `count` exports of the module at `base` in one pass over its export directory (read from the debuggee,
// every array index and RVA bounds-checked). out[i] = 0 when missing; forwarders are skipped.
void lk_exports(LkNative* n, const LkModule* m, const char* const* names, u32 count, u64* out) {
    for (u32 i = 0; i < count; ++i) out[i] = 0;
    LkPe pe;
    if (!lk_pe_read(n, m->base, &pe) || !pe.export_rva || pe.export_size < 0x28 || pe.export_size > 4 * MiB ||
        (u64)pe.export_rva + pe.export_size > pe.size_of_image)
        return;
    u8* d = (u8*)VirtualAlloc(nullptr, pe.export_size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!d) return;
    const u32 size = pe.export_size, lo = pe.export_rva;
    if (lk_read_exact(n, m->base + lo, d, size)) {
        auto get32 = [&](u64 rva, u32* v) {     // a u32 at an RVA inside the export directory
            if (rva < lo || rva + 4 > (u64)lo + size) return false;
            memcpy(v, d + (rva - lo), 4);
            return true;
        };
        u32 nfuncs = 0, nnames = 0, funcs = 0, name_tab = 0, ords = 0;
        get32(lo + 0x14, &nfuncs);
        get32(lo + 0x18, &nnames);
        get32(lo + 0x1C, &funcs);
        get32(lo + 0x20, &name_tab);
        get32(lo + 0x24, &ords);
        for (u32 k = 0; k < nnames; ++k) {
            u32 name_rva;
            if (!get32((u64)name_tab + 4ull * k, &name_rva) || name_rva < lo || name_rva >= lo + size) break;
            const char* s = (const char*)d + (name_rva - lo);
            const u32 room = lo + size - name_rva;
            for (u32 i = 0; i < count; ++i) {
                const u32 len = (u32)strlen(names[i]);
                if (out[i] || len >= room || memcmp(s, names[i], len + 1)) continue;
                const u64 ord_at = (u64)ords + 2ull * k;
                if (ord_at < lo || ord_at + 2 > (u64)lo + size) continue;
                u16 ord;
                memcpy(&ord, d + (ord_at - lo), 2);
                u32 fn;
                if (ord >= nfuncs || !get32((u64)funcs + 4ull * ord, &fn) || !fn || fn >= pe.size_of_image) continue;
                if (fn >= lo && fn < lo + size) continue;       // forwarder string
                out[i] = m->base + fn;
            }
        }
    }
    VirtualFree(d, 0, MEM_RELEASE);
}

// The service number of an ntdll system call stub (mov r10, rcx; mov eax, imm32).
u32 lk_service(LkNative* n, u64 stub) {
    u8 b[8];
    if (!stub || !lk_read_exact(n, stub, b, sizeof(b)) || memcmp(b, "\x4C\x8B\xD1\xB8", 4)) return LK_SVC_NONE;
    u32 svc;
    memcpy(&svc, b + 4, 4);
    return svc;
}

bool lk_resolve_ntdll(LkNative* n) {
    const LkModule* nt = lk_module_named(n, "ntdll.dll");
    if (!nt) return false;
    static const char* const names[] = { "KiUserExceptionDispatcher", "KiUserApcDispatcher", "KiUserCallbackDispatcher",
                                         "KiRaiseUserExceptionDispatcher", "NtContinue", "NtContinueEx",
                                         "NtSetContextThread", "NtRaiseException" };
    static_assert(LK_KI_COUNT == 4, "the first names are the KiUser* entries");
    u64 at[ARRAY_COUNT(names)];
    lk_exports(n, nt, names, ARRAY_COUNT(names), at);
    for (u32 i = 0; i < LK_KI_COUNT; ++i) n->ki[i] = at[i];
    n->svc_continue = lk_service(n, at[4]);
    n->svc_continue_ex = lk_service(n, at[5]);
    n->svc_set_context = lk_service(n, at[6]);
    n->svc_raise = lk_service(n, at[7]);
    return n->ki[LK_KI_EXCEPTION] && n->svc_continue != LK_SVC_NONE;
}

// ---- threads and events ----

HANDLE lk_thread_handle(LkNative* n, DWORD tid) {
    if (tid == n->tid) return n->pi.hThread;
    for (u32 i = 0; i < n->thread_count; ++i)
        if (n->threads[i].tid == tid) return n->threads[i].h;
    return nullptr;
}

void lk_close_file(HANDLE h) {
    if (h && h != INVALID_HANDLE_VALUE) CloseHandle(h);
}

// Bookkeeping for the events that are never reported (module / thread lists, debug strings). Returns true when the
// event was one of them.
bool lk_bookkeep(LkNative* n, const DEBUG_EVENT* ev) {
    switch (ev->dwDebugEventCode) {
    case CREATE_PROCESS_DEBUG_EVENT:     // only the first one (DEBUG_ONLY_THIS_PROCESS): lk_native_start
        lk_close_file(ev->u.CreateProcessInfo.hFile);
        return true;
    case CREATE_THREAD_DEBUG_EVENT:
        if (n->thread_count < LK_MAX_THREADS) n->threads[n->thread_count++] = { ev->dwThreadId, ev->u.CreateThread.hThread };
        return true;
    case EXIT_THREAD_DEBUG_EVENT:
        for (u32 i = 0; i < n->thread_count; ++i)
            if (n->threads[i].tid == ev->dwThreadId) {
                n->threads[i] = n->threads[--n->thread_count];
                break;
            }
        return ev->dwThreadId != n->tid;
    case LOAD_DLL_DEBUG_EVENT:
        lk_module_add(n, (u64)ev->u.LoadDll.lpBaseOfDll, ev->u.LoadDll.hFile);
        lk_close_file(ev->u.LoadDll.hFile);
        return true;
    case UNLOAD_DLL_DEBUG_EVENT:
        lk_module_remove(n, (u64)ev->u.UnloadDll.lpBaseOfDll);
        return true;
    case OUTPUT_DEBUG_STRING_EVENT:
    case RIP_EVENT:
        return true;
    default:
        return false;
    }
}

bool lk_get_ctx(LkNative* n) {
    if (n->ctx_valid) return true;
    n->ctx->ContextFlags = n->ctx_flags;
    if (!GetThreadContext(n->pi.hThread, n->ctx)) {
        lk_fail(n, "GetThreadContext failed (%lu)", GetLastError());
        return false;
    }
    n->ctx_valid = true;
    return true;
}

bool lk_set_ctx(LkNative* n, DWORD flags) {
    const DWORD keep = n->ctx->ContextFlags;
    n->ctx->ContextFlags = flags;
    const bool ok = SetThreadContext(n->pi.hThread, n->ctx) != 0;
    n->ctx->ContextFlags = keep;
    if (!ok) lk_fail(n, "SetThreadContext failed (%lu)", GetLastError());
    return ok;
}

bool lk_any_nz(const void* p, u32 n) {
    const u8* b = (const u8*)p;
    for (u32 i = 0; i < n; ++i)
        if (b[i]) return true;
    return false;
}

// The opcode byte of the instruction `code` after its prefixes (-1: none in `len` bytes); REX.W / 0x66 reported.
int lk_opcode(const u8* code, u32 len, bool* w, bool* o16) {
    *w = *o16 = false;
    for (u32 i = 0; i < len; ++i) {
        const u8 b = code[i];
        if (b == 0x66) *o16 = true;
        else if (b == 0x26 || b == 0x2E || b == 0x36 || b == 0x3E || b == 0x64 || b == 0x65 || b == 0x67 ||
                 b == 0xF0 || b == 0xF2 || b == 0xF3) {
        } else if ((b & 0xF0) == 0x40) *w = (b & 8) != 0;
        else return b;
    }
    return -1;
}

// The TF the instruction `code` (at rip) loads when it is popf / iret (the program single-steps itself); -1 otherwise.
int lk_loaded_tf(LkNative* n, const u8* code, u32 len) {
    bool w, o16;
    const int op = lk_opcode(code, len, &w, &o16);
    u64 at;
    if (op == 0x9D) at = n->ctx->Rsp;                                           // popf: flags at [rsp]
    else if (op == 0xCF) at = n->ctx->Rsp + 2 * (w ? 8 : o16 ? 2 : 4);          // iret: rip, cs, rflags
    else return -1;
    u8 hi;
    if (!lk_read_exact(n, at + 1, &hi, 1)) return -1;
    return hi & 1;      // TF = bit 8
}

// ---- temporary int3s ----

int lk_bp_find(const LkNative* n, u64 va) {
    for (u32 i = 0; i < n->bp_count; ++i)
        if (n->bps[i].va == va) return (int)i;
    return -1;
}

bool lk_bp_add(LkNative* n, u64 va, u8 kind) {
    if (!va || lk_bp_find(n, va) >= 0) return true;
    if (n->bp_count >= LK_MAX_BPS) return false;
    LkBp* b = &n->bps[n->bp_count];
    if (!lk_read_exact(n, va, &b->orig, 1) || !lk_write_code(n, va, 0xCC)) return false;
    b->va = va;
    b->kind = kind;
    ++n->bp_count;
    return true;
}

// Takes the int3s of one kind out again (the bytes are not touched once the process is gone).
void lk_bp_clear(LkNative* n, u8 kind) {
    for (u32 i = 0; i < n->bp_count;) {
        if (n->bps[i].kind != kind) {
            ++i;
            continue;
        }
        if (!n->exited) lk_write_code(n, n->bps[i].va, n->bps[i].orig);
        n->bps[i] = n->bps[--n->bp_count];
    }
}

// Another thread ran into one of our int3s: back to it, original byte, one single step (TF), then the int3 again.
// (The traced thread can pass that address unnoticed meanwhile; rare enough for a test harness.)
bool lk_step_over(LkNative* n, DWORD tid, int bi) {
    HANDLE th = lk_thread_handle(n, tid);
    if (!th || n->over_count >= LK_MAX_OVERS) return false;
    CONTEXT c;      // DECLSPEC_ALIGN(16)
    c.ContextFlags = CONTEXT_CONTROL;
    if (!GetThreadContext(th, &c)) return false;
    c.Rip = n->bps[bi].va;
    c.EFlags |= 0x100;
    if (!SetThreadContext(th, &c)) return false;
    lk_write_code(n, n->bps[bi].va, n->bps[bi].orig);
    n->overs[n->over_count++] = { tid, n->bps[bi].va };
    return true;
}

bool lk_step_over_done(LkNative* n, DWORD tid) {
    for (u32 i = 0; i < n->over_count; ++i)
        if (n->overs[i].tid == tid) {
            if (lk_bp_find(n, n->overs[i].va) >= 0) lk_write_code(n, n->overs[i].va, 0xCC);
            n->overs[i] = n->overs[--n->over_count];
            return true;
        }
    return false;
}

// Landing int3s for a step over `syscall`: the KiUser* entries and, for NtContinue / NtContinueEx / NtSetContextThread
// on the current thread / NtRaiseException (resumes there when the debugger consumes the exception, as
// OUTPUT_DEBUG_STRING does), the rip of the CONTEXT it loads.
void lk_plan_landing(LkNative* n, const u8* code, u32 len) {
    n->land_ctx_tf = false;
    n->land_ctx_rip = 0;
    if (len < 2 || code[0] != 0x0F || code[1] != 0x05) return;
    for (u32 i = 0; i < LK_KI_COUNT; ++i) lk_bp_add(n, n->ki[i], LK_BP_LAND);
    const u32 svc = (u32)n->ctx->Rax;
    u64 ctx = 0;
    if (svc == n->svc_continue || svc == n->svc_continue_ex) ctx = n->ctx->R10;
    else if (svc == n->svc_raise) ctx = n->ctx->Rdx;
    else if (svc == n->svc_set_context && n->ctx->R10 == ~0ull - 1) ctx = n->ctx->Rdx;     // NtCurrentThread()
    if (svc == LK_SVC_NONE || !ctx) return;
    u64 rip = 0;
    u32 fl = 0;
    if (!lk_read_exact(n, ctx + offsetof(CONTEXT, Rip), &rip, 8) ||
        !lk_read_exact(n, ctx + offsetof(CONTEXT, EFlags), &fl, 4))
        return;
    if (lk_bp_add(n, rip, LK_BP_LAND)) {
        n->land_ctx_rip = rip;
        n->land_ctx_tf = (fl & 0x100) != 0;
    }
}

// Exceptions the kernel raises only because a debugger is attached (closing an invalid / protected handle). Without one
// the call just returns the status, so they are continued as handled (like a debugger's "gh"); passed on, the program
// would die of them (sort.exe: 0xC0000008 from CloseHandle).
bool lk_debugger_only(DWORD code) {
    return code == 0xC0000008u /* STATUS_INVALID_HANDLE */ || code == 0xC0000235u /* STATUS_HANDLE_NOT_CLOSABLE */;
}

LkEvent lk_exit_event(LkNative* n) {
    LkEvent e = {};
    e.kind = LK_EV_EXIT;
    e.exit_code = n->exit_code;
    return e;
}

// Answers the pending event and waits for the next event of the traced thread, handling the others. `step`: TF is
// set (single-step traps of the traced thread are ours unless the program owns TF) and landing int3s are placed.
LkEvent lk_resume(LkNative* n, bool step) {
    if (n->main_gone || n->exited) return lk_exit_event(n);
    if (!n->stopped) return lk_error(n, "the debuggee is not stopped at an event");
    const bool prog_trap = n->prog_tf;      // TF already set when this instruction starts: its trap is the program's
    if (!lk_get_ctx(n)) return lk_error(n, "GetThreadContext failed");
    bool pushf = false;                     // stores our TF on the stack: cleared there after the step
    bool syscall = false;                   // r11 = rflags with our TF after it: cleared there
    if (step) {
        u8 code[16];
        SIZE_T got = 0;
        ReadProcessMemory(n->pi.hProcess, (LPCVOID)n->ctx->Rip, code, sizeof(code), &got);
        const int tf = lk_loaded_tf(n, code, (u32)got);
        if (tf >= 0) n->prog_tf = tf != 0;
        bool w, o16;
        pushf = lk_opcode(code, (u32)got, &w, &o16) == 0x9C && !prog_trap;
        syscall = got >= 2 && code[0] == 0x0F && code[1] == 0x05 && !prog_trap;
        lk_plan_landing(n, code, (u32)got);
        if (n->cont == DBG_EXCEPTION_NOT_HANDLED) {
            // passed to the program: the kernel enters KiUserExceptionDispatcher without TF (the landing int3 takes
            // over there); a TF here would only end up in the exception's CONTEXT
            lk_bp_add(n, n->ki[LK_KI_EXCEPTION], LK_BP_LAND);
            n->ctx->EFlags &= ~0x100u;
            if (prog_trap) n->ctx->EFlags |= 0x100;
        } else {
            n->ctx->EFlags |= 0x100;
        }
    } else {
        n->ctx->EFlags &= ~0x100u;
        if (prog_trap) n->ctx->EFlags |= 0x100;
    }
    if (!lk_set_ctx(n, CONTEXT_CONTROL)) {
        lk_bp_clear(n, LK_BP_LAND);
        return lk_error(n, "SetThreadContext failed");
    }
    n->ctx_valid = false;
    DWORD cont_pid = n->pid, cont_tid = n->tid, status = n->cont;
    n->stopped = false;
    const ULONGLONG deadline = GetTickCount64() + LK_WAIT_MS;
    for (;;) {
        if (!ContinueDebugEvent(cont_pid, cont_tid, status)) {
            lk_fail(n, "ContinueDebugEvent failed (%lu)", GetLastError());
            break;
        }
        DEBUG_EVENT ev;
        const ULONGLONG now = GetTickCount64();
        if (now >= deadline || !WaitForDebugEventEx(&ev, (DWORD)(deadline - now))) {
            lk_fail(n, "no debug event within %lu ms (%lu)", LK_WAIT_MS, GetLastError());
            break;
        }
        cont_pid = ev.dwProcessId;
        cont_tid = ev.dwThreadId;
        status = DBG_CONTINUE;
        if (ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) {
            n->exited = n->main_gone = true;
            n->exit_code = ev.u.ExitProcess.dwExitCode;
            n->stopped = true;          // answered by lk_native_close
            n->cont = DBG_CONTINUE;
            n->bp_count = n->over_count = 0;
            return lk_exit_event(n);
        }
        if (lk_bookkeep(n, &ev)) continue;
        if (ev.dwDebugEventCode == EXIT_THREAD_DEBUG_EVENT) {       // the traced thread (lk_bookkeep took the others)
            n->main_gone = true;
            n->exit_code = ev.u.ExitThread.dwExitCode;
            n->stopped = true;
            n->cont = DBG_CONTINUE;
            lk_bp_clear(n, LK_BP_LAND);
            lk_bp_clear(n, LK_BP_RUN);
            return lk_exit_event(n);
        }
        if (ev.dwDebugEventCode != EXCEPTION_DEBUG_EVENT) continue;
        const EXCEPTION_RECORD* r = &ev.u.Exception.ExceptionRecord;
        const u64 addr = (u64)r->ExceptionAddress;
        const bool is_bp = r->ExceptionCode == EXCEPTION_BREAKPOINT || r->ExceptionCode == LK_STATUS_WX86_BREAKPOINT;
        const int bi = is_bp ? lk_bp_find(n, addr) : -1;
        const bool debugger_only = ev.u.Exception.dwFirstChance && lk_debugger_only(r->ExceptionCode);
        if (ev.dwThreadId != n->tid) {
            if (bi >= 0 && lk_step_over(n, ev.dwThreadId, bi)) continue;
            if (r->ExceptionCode == EXCEPTION_SINGLE_STEP && lk_step_over_done(n, ev.dwThreadId)) continue;
            status = debugger_only ? DBG_CONTINUE : DBG_EXCEPTION_NOT_HANDLED;
            continue;
        }
        // the traced thread
        LkEvent out = {};
        out.code = r->ExceptionCode;
        out.address = addr;
        out.info[0] = r->NumberParameters > 0 ? r->ExceptionInformation[0] : 0;
        out.info[1] = r->NumberParameters > 1 ? r->ExceptionInformation[1] : 0;
        n->stopped = true;
        n->cont = DBG_CONTINUE;
        if (r->ExceptionCode == EXCEPTION_SINGLE_STEP && !prog_trap && step) {
            lk_bp_clear(n, LK_BP_LAND);
            if (pushf && lk_get_ctx(n)) lk_scrub_tf(n, n->ctx->Rsp);
            if (syscall && lk_get_ctx(n) && (n->ctx->R11 & 0x100)) {
                n->ctx->R11 &= ~0x100ull;
                lk_set_ctx(n, CONTEXT_INTEGER);
            }
            out.kind = LK_EV_STEP;
            return out;
        }
        if (bi >= 0) {      // ours: the instruction at addr has not run; rip back to it
            const u8 kind = n->bps[bi].kind;
            lk_bp_clear(n, kind);
            if (lk_get_ctx(n) && n->ctx->Rip != addr) {
                n->ctx->Rip = addr;
                lk_set_ctx(n, CONTEXT_CONTROL);
            }
            if (kind == LK_BP_LAND) {   // the syscall / exception entered user mode elsewhere: one step there
                // The CONTEXT the kernel saved for the exception / APC (at rsp) has our TF from the trap frame;
                // without it NtContinue would bring TF back as if the program had set it.
                const bool saved_ctx = addr == n->ki[LK_KI_EXCEPTION] || addr == n->ki[LK_KI_APC];
                u32 cflags = 0;
                if (saved_ctx && !prog_trap && lk_get_ctx(n) &&
                    lk_read_exact(n, n->ctx->Rsp + offsetof(CONTEXT, ContextFlags), &cflags, 4) &&
                    (cflags & CONTEXT_AMD64))
                    lk_scrub_tf(n, n->ctx->Rsp + offsetof(CONTEXT, EFlags));
                n->prog_tf = addr == n->land_ctx_rip && n->land_ctx_tf;
                out = {};
                out.kind = LK_EV_STEP;
                return out;
            }
            out.kind = LK_EV_BREAKPOINT;
            return out;
        }
        lk_bp_clear(n, LK_BP_LAND);
        if (r->ExceptionCode == EXCEPTION_SINGLE_STEP && prog_trap) n->prog_tf = false;    // dispatch clears TF
        if (!step && ev.u.Exception.dwFirstChance) {    // run_to: first-chance exceptions go to the program
            n->stopped = false;
            status = debugger_only ? DBG_CONTINUE : DBG_EXCEPTION_NOT_HANDLED;
            continue;
        }
        // reported; a debugger-only one is then continued as handled: the next step is the raise returning
        n->cont = debugger_only ? DBG_CONTINUE : DBG_EXCEPTION_NOT_HANDLED;
        out.kind = LK_EV_EXCEPTION;
        return out;
    }
    lk_bp_clear(n, LK_BP_LAND);
    return lk_error(n, "");
}

// ---- process setup ----

bool lk_make_dir(LkNative* n) {
    wchar_t tmp[MAX_PATH];
    const DWORD len = GetTempPathW(MAX_PATH, tmp);
    if (!len || len >= MAX_PATH - 48) return false;
    for (u32 tries = 0; tries < 100; ++tries) {
        swprintf(n->dir, MAX_PATH, L"%lsperegrine-lk-%lu-%ld", tmp, GetCurrentProcessId(),
                 InterlockedIncrement(&g_lk_counter));
        if (CreateDirectoryW(n->dir, nullptr)) {
            n->own_dir = true;
            return true;
        }
        if (GetLastError() != ERROR_ALREADY_EXISTS) return false;
    }
    return false;
}

// Deletes `dir` and everything below it (reparse points are removed, never followed).
void lk_remove_tree(const wchar_t* dir, u32 depth) {
    wchar_t pat[MAX_PATH + 4];
    if (depth > 16 || swprintf(pat, ARRAY_COUNT(pat), L"%ls\\*", dir) < 0) return;
    WIN32_FIND_DATAW fd;
    HANDLE f = FindFirstFileW(pat, &fd);
    if (f != INVALID_HANDLE_VALUE) {
        do {
            if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
            wchar_t sub[MAX_PATH + 4];
            if (swprintf(sub, ARRAY_COUNT(sub), L"%ls\\%ls", dir, fd.cFileName) < 0) continue;
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_READONLY)
                SetFileAttributesW(sub, fd.dwFileAttributes & ~FILE_ATTRIBUTE_READONLY);
            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) DeleteFileW(sub);
            else if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) RemoveDirectoryW(sub);
            else lk_remove_tree(sub, depth + 1);
        } while (FindNextFileW(f, &fd));
        FindClose(f);
    }
    RemoveDirectoryW(dir);
}

HANDLE lk_nul() {
    SECURITY_ATTRIBUTES sa = { sizeof(sa), nullptr, TRUE };
    return CreateFileW(L"NUL", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0,
                       nullptr);
}

typedef LONG(NTAPI* LkNtQueryInformationThread)(HANDLE, ULONG, PVOID, ULONG, PULONG);

u64 lk_query_teb(HANDLE thread) {
    struct {
        LONG exit_status;
        PVOID teb;
        PVOID pid, tid;
        ULONG_PTR affinity;
        LONG priority, base_priority;
    } tbi = {};
    const HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    const auto q = nt ? (LkNtQueryInformationThread)(void*)GetProcAddress(nt, "NtQueryInformationThread") : nullptr;
    if (!q || q(thread, 0 /*ThreadBasicInformation*/, &tbi, sizeof(tbi), nullptr) < 0) return 0;
    return (u64)tbi.teb;
}

// Runs the new debuggee to the loader's initial breakpoint on the main thread.
bool lk_to_initial_bp(LkNative* n) {
    const ULONGLONG deadline = GetTickCount64() + LK_WAIT_MS;
    for (;;) {
        DEBUG_EVENT ev;
        const ULONGLONG now = GetTickCount64();
        if (now >= deadline || !WaitForDebugEventEx(&ev, (DWORD)(deadline - now))) {
            lk_fail(n, "no initial breakpoint within %lu ms (%lu)", LK_WAIT_MS, GetLastError());
            return false;
        }
        DWORD status = DBG_CONTINUE;
        switch (ev.dwDebugEventCode) {
        case CREATE_PROCESS_DEBUG_EVENT: {
            const u64 base = (u64)ev.u.CreateProcessInfo.lpBaseOfImage;
            n->exe_base = base;
            LkPe pe;
            n->entry = lk_pe_read(n, base, &pe) && pe.entry_rva ? base + pe.entry_rva
                                                                 : (u64)ev.u.CreateProcessInfo.lpStartAddress;
            lk_module_add(n, base, ev.u.CreateProcessInfo.hFile);
            lk_close_file(ev.u.CreateProcessInfo.hFile);
            break;
        }
        case EXIT_PROCESS_DEBUG_EVENT:
            n->exited = n->main_gone = true;
            n->exit_code = ev.u.ExitProcess.dwExitCode;
            n->stopped = true;
            n->cont = DBG_CONTINUE;
            lk_fail(n, "the process exited before the initial breakpoint (exit code 0x%x)", n->exit_code);
            return false;
        case EXCEPTION_DEBUG_EVENT:
            if (ev.dwThreadId == n->tid && ev.u.Exception.ExceptionRecord.ExceptionCode == EXCEPTION_BREAKPOINT) {
                n->stopped = true;
                n->cont = DBG_CONTINUE;
                return true;
            }
            status = DBG_EXCEPTION_NOT_HANDLED;
            break;
        default:
            lk_bookkeep(n, &ev);
            break;
        }
        if (!ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, status)) {
            lk_fail(n, "ContinueDebugEvent failed (%lu)", GetLastError());
            return false;
        }
    }
}

}  // namespace

LkNative* lk_native_start(const LkNativeOpts* o, char* err, u32 cap) {
    if (err && cap) err[0] = 0;
    LkNative* n = (LkNative*)VirtualAlloc(nullptr, sizeof(LkNative), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!n) {
        if (err && cap) snprintf(err, cap, "out of memory");
        return nullptr;
    }
    n->ctx = &n->ctx_legacy;
    n->ctx_flags = CONTEXT_ALL;
    const u64 xmask = GetEnabledXStateFeatures() & (XSTATE_MASK_AVX | XSTATE_MASK_AVX512);
    if (xmask) {
        DWORD xlen = 0;
        InitializeContext2(nullptr, CONTEXT_ALL | CONTEXT_XSTATE, nullptr, &xlen, xmask);
        if (xlen) {
            n->ctx_buf = (u8*)VirtualAlloc(nullptr, xlen + 64, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            PCONTEXT xc = nullptr;
            if (n->ctx_buf && InitializeContext2(n->ctx_buf, CONTEXT_ALL | CONTEXT_XSTATE, &xc, &xlen, xmask)) {
                n->ctx = xc;
                n->xstate_mask = xmask;
                n->ctx_flags = CONTEXT_ALL | CONTEXT_XSTATE;
            }
        }
    }
    bool ok = false;
    HANDLE nul = INVALID_HANDLE_VALUE;
    wchar_t* cmd = nullptr;
    do {
        if (!o || !o->exe) {
            lk_fail(n, "no executable");
            break;
        }
        if (o->cwd) wcsncpy_s(n->dir, MAX_PATH, o->cwd, _TRUNCATE);
        else if (!lk_make_dir(n)) {
            lk_fail(n, "cannot create a temporary directory (%lu)", GetLastError());
            break;
        }
        const size_t cmd_len = wcslen(o->exe) + (o->args ? wcslen(o->args) : 0) + 8;
        cmd = (wchar_t*)VirtualAlloc(nullptr, cmd_len * sizeof(wchar_t), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!cmd) {
            lk_fail(n, "out of memory");
            break;
        }
        swprintf(cmd, cmd_len, L"\"%ls\"%ls%ls", o->exe, o->args ? L" " : L"", o->args ? o->args : L"");
        nul = lk_nul();
        if (nul == INVALID_HANDLE_VALUE) {
            lk_fail(n, "cannot open NUL (%lu)", GetLastError());
            break;
        }
        STARTUPINFOW si = {};
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = si.hStdOutput = si.hStdError = nul;
        if (!CreateProcessW(o->exe, cmd, nullptr, nullptr, TRUE, DEBUG_ONLY_THIS_PROCESS | CREATE_NO_WINDOW, nullptr,
                            n->dir, &si, &n->pi)) {
            lk_fail(n, "CreateProcess failed (%lu)", GetLastError());
            break;
        }
        DebugSetProcessKillOnExit(TRUE);
        n->pid = n->pi.dwProcessId;
        n->tid = n->pi.dwThreadId;
        // Debugger and debuggee on one logical processor: each step hands the CPU over directly instead of waking
        // another core (about 2.5x more steps per second). Only when asked (--emu-lockstep): beside the test runner's
        // 8 parallel tests the pinned pair stalled past LK_WAIT_MS (whatever its priority), unpinned it never did.
        const DWORD cpu = GetCurrentProcessorNumber();
        if (o->pin && cpu < 64) {
            const DWORD_PTR mask = (DWORD_PTR)1 << cpu;
            n->old_affinity = SetThreadAffinityMask(GetCurrentThread(), mask);
            if (n->old_affinity) SetProcessAffinityMask(n->pi.hProcess, mask);
        }
        if (!lk_to_initial_bp(n)) break;
        // A breakpoint event's context already has rip after the int3 (ExceptionAddress is the int3); checked anyway.
        if (!lk_get_ctx(n)) break;
        u8 b = 0;
        if (lk_read_exact(n, n->ctx->Rip, &b, 1) && b == 0xCC) {
            n->ctx->Rip += 1;
            if (!lk_set_ctx(n, CONTEXT_CONTROL)) break;
        }
        n->teb = lk_query_teb(n->pi.hThread);
        if (!n->teb) {
            lk_fail(n, "NtQueryInformationThread failed");
            break;
        }
        if (!lk_resolve_ntdll(n)) {
            lk_fail(n, "ntdll exports (KiUserExceptionDispatcher, NtContinue) not found in the debuggee");
            break;
        }
        ok = true;
    } while (false);
    if (cmd) VirtualFree(cmd, 0, MEM_RELEASE);
    if (nul != INVALID_HANDLE_VALUE) CloseHandle(nul);
    if (ok) return n;
    if (err && cap) snprintf(err, cap, "%s", n->err[0] ? n->err : "lk_native_start failed");
    lk_native_close(n);
    return nullptr;
}

void lk_native_close(LkNative* n) {
    if (!n) return;
    if (n->pi.hProcess) {
        if (!n->exited) {
            TerminateProcess(n->pi.hProcess, 0xDEAD);
            // drain: every event answered until EXIT_PROCESS (bounded: never hang)
            DWORD pid = n->pid, tid = n->tid;
            bool pending = n->stopped;
            const ULONGLONG deadline = GetTickCount64() + LK_WAIT_MS;
            for (;;) {
                if (pending && !ContinueDebugEvent(pid, tid, DBG_CONTINUE)) break;
                pending = false;
                DEBUG_EVENT ev;
                const ULONGLONG now = GetTickCount64();
                if (now >= deadline || !WaitForDebugEventEx(&ev, (DWORD)(deadline - now))) break;
                pid = ev.dwProcessId;
                tid = ev.dwThreadId;
                pending = true;
                if (ev.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT) lk_close_file(ev.u.CreateProcessInfo.hFile);
                if (ev.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT) lk_close_file(ev.u.LoadDll.hFile);
                if (ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) {
                    ContinueDebugEvent(pid, tid, DBG_CONTINUE);
                    break;
                }
            }
        } else if (n->stopped) {
            ContinueDebugEvent(n->pid, n->tid, DBG_CONTINUE);       // the EXIT_PROCESS event
        }
        DebugActiveProcessStop(n->pid);     // fails harmlessly once the process is gone; detaches if the drain gave up
        WaitForSingleObject(n->pi.hProcess, LK_WAIT_MS);
        CloseHandle(n->pi.hProcess);
    }
    if (n->pi.hThread) CloseHandle(n->pi.hThread);
    if (n->old_affinity) SetThreadAffinityMask(GetCurrentThread(), n->old_affinity);
    if (n->own_dir) lk_remove_tree(n->dir, 0);
    if (n->ctx_buf) VirtualFree(n->ctx_buf, 0, MEM_RELEASE);
    VirtualFree(n, 0, MEM_RELEASE);
}

const char* lk_native_error(const LkNative* n) {
    return n ? n->err : "";
}

bool lk_native_get(LkNative* n, EmuCpu* out) {
    if (n->main_gone || !lk_get_ctx(n)) return false;
    const CONTEXT* c = n->ctx;
    memset(out, 0, sizeof(*out));
    const DWORD64* g = &c->Rax;     // Rax Rcx Rdx Rbx Rsp Rbp Rsi Rdi R8 .. R15: the x86 encoding order
    for (u32 i = 0; i < EMU_GPR_COUNT; ++i) out->gpr[i] = g[i];
    out->rip = c->Rip;
    out->rflags = c->EFlags;
    out->seg[EMU_ES] = c->SegEs;
    out->seg[EMU_CS] = c->SegCs;
    out->seg[EMU_SS] = c->SegSs;
    out->seg[EMU_DS] = c->SegDs;
    out->seg[EMU_FS] = c->SegFs;
    out->seg[EMU_GS] = c->SegGs;
    out->mxcsr = c->MxCsr;
    out->fs_base = 0;
    out->gs_base = n->teb;
    memcpy(out->xmm, &c->Xmm0, sizeof(out->xmm));
    // XMM_SAVE_AREA32 (fxsave64 layout) as src/emu/win/except.cpp maps it
    const XMM_SAVE_AREA32* f = &c->FltSave;
    out->fcw = f->ControlWord;
    out->fsw = f->StatusWord;
    out->ftw = f->TagWord;
    out->fop = f->ErrorOpcode;
    out->fip = (u64)f->ErrorOffset | (u64)f->ErrorSelector << 32;
    out->fdp = (u64)f->DataOffset | (u64)f->DataSelector << 32;
    memcpy(out->st, f->FloatRegisters, sizeof(out->st));
    // Extended vector / opmask state (YMM upper halves, k0-7, ZMM upper halves, ZMM16-31).
    if (n->xstate_mask) {
        DWORD64 xmask = 0;
        if (GetXStateFeaturesMask(n->ctx, &xmask)) {
            DWORD len = 0;
            if (xmask & XSTATE_MASK_AVX) {
                const void* p = LocateXStateFeature(n->ctx, XSTATE_AVX, &len);
                if (p && len >= sizeof(out->ymmh)) memcpy(out->ymmh, p, sizeof(out->ymmh));
            }
            if (xmask & (1ull << XSTATE_AVX512_KMASK)) {
                const void* p = LocateXStateFeature(n->ctx, XSTATE_AVX512_KMASK, &len);
                if (p && len >= sizeof(out->k)) memcpy(out->k, p, sizeof(out->k));
            }
            if (xmask & (1ull << XSTATE_AVX512_ZMM_H)) {
                const void* p = LocateXStateFeature(n->ctx, XSTATE_AVX512_ZMM_H, &len);
                if (p && len >= sizeof(out->zmmh)) memcpy(out->zmmh, p, sizeof(out->zmmh));
            }
            if (xmask & (1ull << XSTATE_AVX512_ZMM)) {
                const void* p = LocateXStateFeature(n->ctx, XSTATE_AVX512_ZMM, &len);
                if (p && len >= sizeof(out->hi16)) memcpy(out->hi16, p, sizeof(out->hi16));
            }
        }
    }
    return true;
}

bool lk_native_set(LkNative* n, const EmuCpu* in) {
    if (n->main_gone || !lk_get_ctx(n)) return false;
    CONTEXT* c = n->ctx;
    DWORD64* g = &c->Rax;
    for (u32 i = 0; i < EMU_GPR_COUNT; ++i) g[i] = in->gpr[i];
    c->Rip = in->rip;
    c->EFlags = (DWORD)in->rflags;
    c->MxCsr = in->mxcsr;
    memcpy(&c->Xmm0, in->xmm, sizeof(in->xmm));
    XMM_SAVE_AREA32* f = &c->FltSave;
    f->ControlWord = in->fcw;
    f->StatusWord = in->fsw;
    f->TagWord = in->ftw;
    f->ErrorOpcode = in->fop;
    f->ErrorOffset = (DWORD)in->fip;
    f->ErrorSelector = (WORD)(in->fip >> 32);
    f->DataOffset = (DWORD)in->fdp;
    f->DataSelector = (WORD)(in->fdp >> 32);
    f->MxCsr = in->mxcsr;
    memcpy(f->FloatRegisters, in->st, sizeof(in->st));
    DWORD flags = CONTEXT_FULL | CONTEXT_FLOATING_POINT;
    if (n->xstate_mask) {
        u64 sm = 0;
        if (lk_any_nz(in->ymmh, sizeof(in->ymmh))) sm |= XSTATE_MASK_AVX;
        if (lk_any_nz(in->k, sizeof(in->k))) sm |= 1ull << XSTATE_AVX512_KMASK;
        if (lk_any_nz(in->zmmh, sizeof(in->zmmh))) sm |= 1ull << XSTATE_AVX512_ZMM_H;
        if (lk_any_nz(in->hi16, sizeof(in->hi16))) sm |= 1ull << XSTATE_AVX512_ZMM;
        sm &= n->xstate_mask;
        if (SetXStateFeaturesMask(c, sm)) {
            DWORD len = 0;
            if (sm & XSTATE_MASK_AVX) {
                void* p = LocateXStateFeature(c, XSTATE_AVX, &len);
                if (p && len >= sizeof(in->ymmh)) memcpy(p, in->ymmh, sizeof(in->ymmh));
            }
            if (sm & (1ull << XSTATE_AVX512_KMASK)) {
                void* p = LocateXStateFeature(c, XSTATE_AVX512_KMASK, &len);
                if (p && len >= sizeof(in->k)) memcpy(p, in->k, sizeof(in->k));
            }
            if (sm & (1ull << XSTATE_AVX512_ZMM_H)) {
                void* p = LocateXStateFeature(c, XSTATE_AVX512_ZMM_H, &len);
                if (p && len >= sizeof(in->zmmh)) memcpy(p, in->zmmh, sizeof(in->zmmh));
            }
            if (sm & (1ull << XSTATE_AVX512_ZMM)) {
                void* p = LocateXStateFeature(c, XSTATE_AVX512_ZMM, &len);
                if (p && len >= sizeof(in->hi16)) memcpy(p, in->hi16, sizeof(in->hi16));
            }
            flags |= CONTEXT_XSTATE;
        }
    }
    const bool ok = lk_set_ctx(n, flags);
    n->ctx_valid = false;       // read back what the kernel kept (it sanitizes flags / selectors)
    return ok;
}

LkEvent lk_native_step(LkNative* n) {
    return lk_resume(n, true);
}

LkEvent lk_native_step_alone(LkNative* n) {
    if (n->main_gone || n->exited) return lk_exit_event(n);
    HANDLE held[LK_MAX_THREADS];
    u32 count = 0;
    for (u32 i = 0; i < n->thread_count; ++i)
        if (n->threads[i].tid != n->tid && SuspendThread(n->threads[i].h) != (DWORD)-1) held[count++] = n->threads[i].h;
    const LkEvent e = lk_resume(n, true);
    for (u32 i = 0; i < count; ++i) ResumeThread(held[i]);
    return e;
}

u32 lk_native_threads(const LkNative* n) {
    return n->thread_count;
}

LkEvent lk_native_run_to(LkNative* n, u64 va) {
    if (n->main_gone || n->exited) return lk_exit_event(n);
    if (lk_get_ctx(n) && n->ctx->Rip == va) {
        LkEvent e = {};
        e.kind = LK_EV_BREAKPOINT;
        e.code = EXCEPTION_BREAKPOINT;
        e.address = va;
        return e;
    }
    if (!lk_bp_add(n, va, LK_BP_RUN)) {
        lk_fail(n, "cannot place a breakpoint at 0x%llx", (unsigned long long)va);
        return lk_error(n, "");
    }
    const LkEvent e = lk_resume(n, false);
    lk_bp_clear(n, LK_BP_RUN);      // not reached (exit / exception / error): take the int3 out again
    return e;
}

u64 lk_native_read(LkNative* n, u64 va, void* buf, u64 size) {
    u64 done = 0;
    while (done < size) {
        const u64 at = va + done;
        u64 chunk = 0x1000 - (at & 0xFFF);
        if (chunk > size - done) chunk = size - done;
        SIZE_T got = 0;
        if (!ReadProcessMemory(n->pi.hProcess, (LPCVOID)at, (u8*)buf + done, (SIZE_T)chunk, &got) || got != chunk) {
            done += got;
            break;
        }
        done += chunk;
    }
    return done;
}

bool lk_native_query(LkNative* n, u64 va, LkRegion* out) {
    MEMORY_BASIC_INFORMATION mbi;
    if (VirtualQueryEx(n->pi.hProcess, (LPCVOID)va, &mbi, sizeof(mbi)) != sizeof(mbi)) return false;
    out->base = (u64)mbi.BaseAddress;
    out->size = mbi.RegionSize;
    out->state = mbi.State;
    out->protect = mbi.Protect;
    out->type = mbi.Type;
    return true;
}

u64 lk_native_entry(const LkNative* n) {
    return n->entry;
}

void lk_native_symbol(const LkNative* n, u64 va, char* buf, u32 cap) {
    if (!cap) return;
    for (u32 i = 0; i < n->mod_count; ++i) {
        const LkModule* m = &n->mods[i];
        if (va >= m->base && va - m->base < m->size) {
            snprintf(buf, cap, "%s+0x%llx", m->name, (unsigned long long)(va - m->base));
            return;
        }
    }
    snprintf(buf, cap, "0x%llx", (unsigned long long)va);
}
