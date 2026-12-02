// Process / thread / system information, tokens, locale, time and the many small system calls ntdll / kernelbase make
// on a console program's way to main (sys.h). Values describe one fixed, deterministic machine: 1 x64 processor,
// Windows build = the DLL folder's ntdll, user "user" at medium integrity, UTC, en-US.
#include "emu/win/sys.h"
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

namespace {

constexpr u64 TOKEN_PROCESS = ~0ull - 3, TOKEN_EFFECTIVE = ~0ull - 5;     // pseudo handles (thread: -5 has no token)
constexpr u32 PARENT_PID = 0x1F4;
constexpr u64 TEB_TLS_POINTER = 0x58;       // TEB.ThreadLocalStoragePointer (x64)

struct Out {
    u8 b[4096];
    u32 n;
    void put(u32 off, const void* v, u32 size) {
        if (off + size <= sizeof(b)) {
            memcpy(b + off, v, size);
            if (off + size > n) n = off + size;
        }
    }
    void u8_(u32 off, u8 v) { put(off, &v, 1); }
    void u16_(u32 off, u16 v) { put(off, &v, 2); }
    void u32_(u32 off, u32 v) { put(off, &v, 4); }
    void u64_(u32 off, u64 v) { put(off, &v, 8); }
    void zero(u32 size) { if (size > n && size <= sizeof(b)) n = size; }
};

u32 out_info(WinSyscall* sc, const Out& o, u64 buf, u32 len, u64 ret) {
    return win_sys_put_info(sc, buf, len, ret, o.b, o.n);
}

// UNICODE_STRING pointing right behind itself (buffer va + 16) followed by the text.
void put_ustr(Out* o, u64 buf, const wchar_t* s, u32 n) {
    const u16 l = (u16)(n * 2), m = (u16)(n * 2 + 2);
    o->u16_(0, l);
    o->u16_(2, m);
    o->u64_(8, n ? buf + 16 : 0);
    o->put(16, s, n * 2);
    o->u16_(16 + n * 2, 0);
}

u32 nt_image_name(WinProcess* p, wchar_t* out, u32 cap) {
    const wchar_t* dos = p->sys->image_path;
    if (wcslen(dos) < 3) return 0;
    const int k = _snwprintf_s(out, cap, _TRUNCATE, L"\\Device\\HarddiskVolume3%s", dos + 2);
    return k > 0 ? (u32)k : 0;
}

bool self_process(WinSyscall* sc, u64 h) { return win_sys_is_self(sc->proc, h); }

// SID bytes of "S-1-a-b-c..." (revision 1).
u32 sid_bytes(const char* s, u8* out) {
    if (strncmp(s, "S-1-", 4)) return 0;
    s += 4;
    u64 auth = strtoull(s, (char**)&s, 10);
    u8 count = 0;
    u32 subs[15];
    while (*s == '-' && count < 15) {
        ++s;
        subs[count++] = (u32)strtoul(s, (char**)&s, 10);
    }
    out[0] = 1;
    out[1] = count;
    for (u32 i = 0; i < 6; ++i) out[2 + i] = (u8)(auth >> (8 * (5 - i)));
    memcpy(out + 8, subs, 4u * count);
    return 8 + 4u * count;
}

}  // namespace

// ---- process ----

// NtQueryInformationProcess(ProcessHandle, ProcessInformationClass, ProcessInformation, Length, *ReturnLength)
WIN_SYSCALL(NtQueryInformationProcess) {
    WinProcess* p = sc->proc;
    if (!self_process(sc, win_sys_arg(sc, 0))) return WIN_STATUS_INVALID_HANDLE;
    const u32 cls = (u32)win_sys_arg(sc, 1), len = (u32)win_sys_arg(sc, 3);
    const u64 buf = win_sys_arg(sc, 2), ret = win_sys_arg(sc, 4);
    Out o = {};
    switch (cls) {
        case 0:     // ProcessBasicInformation
            o.u32_(0x00, p->exited ? p->exit_code : WIN_STATUS_PENDING);
            o.u64_(0x08, p->peb);
            o.u64_(0x10, 1);
            o.u32_(0x18, 8);
            o.u64_(0x20, p->pid);
            o.u64_(0x28, PARENT_PID);
            break;
        case 1: o.zero(0x40); break;                    // ProcessQuotaLimits
        case 2: o.zero(0x30); break;                    // ProcessIoCounters
        case 3: o.zero(len >= 0x68 ? 0x68 : 0x58); break;  // ProcessVmCounters(Ex)
        case 4:                                         // ProcessTimes
            o.u64_(0, win_sys_start_time(p));
            o.u64_(16, 0);
            o.u64_(24, win_interrupt_time(p));
            break;
        case 7: o.u64_(0, 0); break;                    // ProcessDebugPort: no debugger
        case 12: o.u32_(0, 1); break;                   // ProcessDefaultHardErrorMode
        case 18: o.u8_(0, 0); o.u8_(1, 2); break;       // ProcessPriorityClass: NORMAL
        case 20: o.u32_(0, p->handles.count); break;    // ProcessHandleCount
        case 21: o.u64_(0, 1); break;                   // ProcessAffinityMask
        case 22: o.u32_(0, 0); break;                   // ProcessPriorityBoost
        case 24: o.u32_(0, 1); break;                   // ProcessSessionInformation
        case 26: o.u64_(0, 0); break;                   // ProcessWow64Information: native
        case 27:                                        // ProcessImageFileName
        case 43: {                                      // ProcessImageFileNameWin32
            wchar_t name[600];
            u32 n;
            if (cls == 27) {
                n = nt_image_name(p, name, ARRAY_COUNT(name));
            } else {
                wcscpy_s(name, ARRAY_COUNT(name), p->sys->image_path);
                n = (u32)wcslen(name);
            }
            put_ustr(&o, buf, name, n);
            break;
        }
        case 29: o.u32_(0, 0); break;                   // ProcessBreakOnTermination
        case 30: return WIN_STATUS_PORT_NOT_SET;        // ProcessDebugObjectHandle
        case 31: o.u32_(0, 1); break;                   // ProcessDebugFlags: NoDebugInherit clear = not debugged
        case 33: o.u32_(0, 2); break;                   // ProcessIoPriority: normal
        case 34: o.u32_(0, 0x9); break;                 // ProcessExecuteFlags: DEP on, permanent
        case 36: o.u32_(0, p->sys->cfg.cookie); break;  // ProcessCookie
        case 37: {                                      // ProcessImageInformation
            if (!p->boot) return WIN_STATUS_UNSUCCESSFUL;
            u8 b[0x40];
            win_sys_image_info(b, p->boot->image_info, p->boot->image_info.base);
            o.put(0, b, sizeof(b));
            break;
        }
        case 38: o.u64_(0, sc->e->icount); o.u64_(8, sc->e->icount); break;     // ProcessCycleTime
        case 39: o.u32_(0, 5); break;                   // ProcessPagePriority
        case 47: o.u16_(0, 0); break;                   // ProcessGroupInformation: group 0
        case 49: o.u64_(0, 0); break;                   // ProcessConsoleHostProcess
        case 52: {                                      // ProcessMitigationPolicy { Policy, Flags }: all off
            u32 policy = 0;
            if (len >= 8 && !win_sys_get_u32(sc, buf, &policy)) return WIN_STATUS_ACCESS_VIOLATION;
            o.u32_(0, policy);
            o.u32_(4, 0);
            break;
        }
        case 60: {                                      // ProcessCommandLineInformation
            const wchar_t* cl = p->sys->cfg.command_line ? p->sys->cfg.command_line : p->sys->image_path;
            const u32 n = (u32)wcslen(cl) < 1000 ? (u32)wcslen(cl) : 1000;
            put_ustr(&o, buf, cl, n);
            break;
        }
        case 61: o.u8_(0, 0); break;                    // ProcessProtectionInformation: not protected
        case 77: o.u32_(0, 1); o.u32_(4, 0); o.u32_(8, 0); break;   // ProcessPowerThrottlingState
        case 92: o.u64_(0, 1); break;                   // ProcessSequenceNumber
        default:
            win_sys_note(p, "NtQueryInformationProcess class %u", cls);
            return WIN_STATUS_INVALID_INFO_CLASS;
    }
    return out_info(sc, o, buf, len, ret);
}

// NtSetInformationProcess(ProcessHandle, ProcessInformationClass, ProcessInformation, Length)
WIN_SYSCALL(NtSetInformationProcess) {
    WinProcess* p = sc->proc;
    if (!self_process(sc, win_sys_arg(sc, 0))) return WIN_STATUS_INVALID_HANDLE;
    const u32 cls = (u32)win_sys_arg(sc, 1), len = (u32)win_sys_arg(sc, 3);
    const u64 buf = win_sys_arg(sc, 2);
    if (cls == 35) {
        // ProcessTlsInformation { Flags, OperationType, ThreadDataCount, TlsIndex / TlsVectorLength,
        //                         { Flags, NewTlsData / OldTlsData, ThreadId } [ThreadDataCount] } (16 + 24 n bytes,
        // the layout ntdll 26100 builds): when a DLL with TLS loads, the kernel installs the new data in every thread's
        // TEB, hands back the old data and sets Flags bit 1 on each entry it used.
        u32 hdr[4];
        if (len < 16 || !win_read(p, buf, hdr, 16)) return WIN_STATUS_ACCESS_VIOLATION;
        const u32 op = hdr[1], count = hdr[2], index = hdr[3];
        if (count > 4096 || len < 16 + 24ull * count) return WIN_STATUS_INFO_LENGTH_MISMATCH;
        if (op > 1) return WIN_STATUS_INVALID_PARAMETER;
        u32 k = 0;
        for (u32 t = 0; t < p->threads.count && k < count; ++t) {
            const WinThread& th = p->threads.data[t];
            if (th.state == WIN_THREAD_TERMINATED || !th.teb) continue;
            const u64 e = buf + 16 + 24ull * k;
            u64 rec[3];
            if (!win_read(p, e, rec, 24)) return WIN_STATUS_ACCESS_VIOLATION;
            u64 vec = 0;
            emu_mem_peek(&sc->e->mem, th.teb + TEB_TLS_POINTER, &vec, 8);
            u64 old = 0;
            if (op == 1) {          // ProcessTlsReplaceVector: copy the first `index` slots, swap the vectors
                for (u32 i = 0; i < index && vec && i < 1088; ++i) {
                    u64 slot = 0;
                    emu_mem_peek(&sc->e->mem, vec + 8ull * i, &slot, 8);
                    emu_mem_poke(&sc->e->mem, rec[1] + 8ull * i, &slot, 8);
                }
                old = vec;
                emu_mem_poke(&sc->e->mem, th.teb + TEB_TLS_POINTER, &rec[1], 8);
            } else {                // ProcessTlsReplaceIndex
                if (!vec) continue;
                emu_mem_peek(&sc->e->mem, vec + 8ull * index, &old, 8);
                emu_mem_poke(&sc->e->mem, vec + 8ull * index, &rec[1], 8);
            }
            rec[0] = (rec[0] & 0xFFFFFFFF00000000ull) | ((u32)rec[0] | 2);
            rec[1] = old;
            rec[2] = th.tid;
            if (!win_write(p, e, rec, 24)) return WIN_STATUS_ACCESS_VIOLATION;
            ++k;
        }
        return WIN_STATUS_SUCCESS;
    }
    return WIN_STATUS_SUCCESS;      // priorities, mitigations, hard-error mode, instrumentation callback ...: accepted
}

// NtOpenProcess(*ProcessHandle, Access, ObjectAttributes, *ClientId): only the own process exists
WIN_SYSCALL(NtOpenProcess) {
    WinProcess* p = sc->proc;
    u64 cid[2] = {};
    if (win_sys_arg(sc, 3) && !win_read(p, win_sys_arg(sc, 3), cid, 16)) return WIN_STATUS_ACCESS_VIOLATION;
    if (cid[0] != p->pid) return 0xC000000B;    // STATUS_INVALID_CID
    const u64 h = win_handle_new(p, WIN_OBJ_PROCESS, 0, (u32)win_sys_arg(sc, 1));
    if (!h) return WIN_STATUS_NO_MEMORY;
    return win_sys_put_u64(sc, win_sys_arg(sc, 0), h) ? WIN_STATUS_SUCCESS : WIN_STATUS_ACCESS_VIOLATION;
}

// NtOpenThread(*ThreadHandle, Access, ObjectAttributes, *ClientId)
WIN_SYSCALL(NtOpenThread) {
    WinProcess* p = sc->proc;
    u64 cid[2] = {};
    if (!win_read(p, win_sys_arg(sc, 3), cid, 16)) return WIN_STATUS_ACCESS_VIOLATION;
    for (u32 i = 0; i < p->threads.count; ++i) {
        WinThread* t = &p->threads.data[i];
        if (t->tid != cid[1]) continue;
        u64 h;
        if (t->obj && win_sys_obj(p, t->obj)) {
            h = win_handle_add(p, t->obj, (u32)win_sys_arg(sc, 1));
        } else {
            h = win_handle_new(p, WIN_OBJ_THREAD, i, (u32)win_sys_arg(sc, 1));
            if (h) {
                t = &p->threads.data[i];
                t->obj = win_handle_obj(p, h);
                ++p->objects.data[t->obj - 1].refs;
            }
        }
        if (!h) return WIN_STATUS_NO_MEMORY;
        return win_sys_put_u64(sc, win_sys_arg(sc, 0), h) ? WIN_STATUS_SUCCESS : WIN_STATUS_ACCESS_VIOLATION;
    }
    return 0xC000000B;      // STATUS_INVALID_CID
}

WIN_SYSCALL(NtIsProcessInJob) { return WIN_STATUS_PROCESS_NOT_IN_JOB; }

WIN_SYSCALL(NtQueryInformationJobObject) {
    win_sys_note(sc->proc, "NtQueryInformationJobObject class %u", (u32)win_sys_arg(sc, 1));
    return WIN_STATUS_ACCESS_DENIED;
}

WIN_SYSCALL(NtCreateUserProcess) {
    win_sys_note(sc->proc, "NtCreateUserProcess (child processes are not supported)");
    return WIN_STATUS_ACCESS_DENIED;
}
WIN_SYSCALL(NtCreateProcessEx) {
    win_sys_note(sc->proc, "NtCreateProcessEx (child processes are not supported)");
    return WIN_STATUS_ACCESS_DENIED;
}

WIN_SYSCALL(NtQueryPortInformationProcess) { return 0; }
WIN_SYSCALL(NtRegisterThreadTerminatePort) { return WIN_STATUS_SUCCESS; }

// ---- threads ----

namespace {
// The thread a handle names: index into p->threads, or ~0u for "the current one" when there is no thread table.
u32 thread_of(WinSyscall* sc, u64 h, u32* idx) {
    WinProcess* p = sc->proc;
    if (h == WIN_CURRENT_THREAD) {
        *idx = p->threads.count ? p->cur : ~0u;
        return WIN_STATUS_SUCCESS;
    }
    WinObject* o = win_handle_get(p, h, WIN_OBJ_THREAD);
    if (!o) return WIN_STATUS_INVALID_HANDLE;
    *idx = o->data < p->threads.count ? o->data : ~0u;
    return WIN_STATUS_SUCCESS;
}
}  // namespace

// NtQueryInformationThread(ThreadHandle, ThreadInformationClass, ThreadInformation, Length, *ReturnLength)
WIN_SYSCALL(NtQueryInformationThread) {
    WinProcess* p = sc->proc;
    u32 idx;
    if (const u32 st = thread_of(sc, win_sys_arg(sc, 0), &idx)) return st;
    const WinThread* t = idx != ~0u ? &p->threads.data[idx] : nullptr;
    const u32 cls = (u32)win_sys_arg(sc, 1), len = (u32)win_sys_arg(sc, 3);
    const u64 buf = win_sys_arg(sc, 2), ret = win_sys_arg(sc, 4);
    Out o = {};
    switch (cls) {
        case 0:     // ThreadBasicInformation
            o.u32_(0x00, t && t->state == WIN_THREAD_TERMINATED ? t->exit_code : WIN_STATUS_PENDING);
            o.u64_(0x08, t ? t->teb : 0);
            o.u64_(0x10, p->pid);
            o.u64_(0x18, t ? t->tid : 1);
            o.u64_(0x20, 1);
            o.u32_(0x28, 8);
            o.u32_(0x2C, 8);
            break;
        case 1:     // ThreadTimes
            o.u64_(0, win_sys_start_time(p));
            o.u64_(16, 0);
            o.u64_(24, win_interrupt_time(p));
            break;
        case 9: o.u64_(0, 0); break;                    // ThreadQuerySetWin32StartAddress
        case 12: {                                      // ThreadAmILastThread
            u32 live = 0;
            for (u32 i = 0; i < p->threads.count; ++i)
                if (p->threads.data[i].state != WIN_THREAD_TERMINATED) ++live;
            o.u32_(0, live <= 1);
            break;
        }
        case 16: o.u32_(0, 0); break;                   // ThreadIsIoPending
        case 17: o.u8_(0, 0); break;                    // ThreadHideFromDebugger
        case 18: o.u32_(0, 0); break;                   // ThreadBreakOnTermination
        case 20: o.u32_(0, t && t->state == WIN_THREAD_TERMINATED); break;     // ThreadIsTerminated
        case 22: o.u32_(0, 2); break;                   // ThreadIoPriority
        case 23: o.u64_(0, sc->e->icount); o.u64_(8, sc->e->icount); break;    // ThreadCycleTime
        case 24: o.u32_(0, 5); break;                   // ThreadPagePriority
        case 26: {                                      // ThreadTebInformation { Buffer, TebOffset, BytesToRead }
            u64 req[2];
            if (len < 16 || !win_read(p, buf, req, 16)) return WIN_STATUS_ACCESS_VIOLATION;
            const u32 off = (u32)req[1], n = (u32)(req[1] >> 32);
            if (!t || !t->teb || n > 0x2000 || off > 0x2000) return WIN_STATUS_INVALID_PARAMETER;
            u8 tmp[0x2000];
            if (emu_mem_peek(&sc->e->mem, t->teb + off, tmp, n) != n || !win_write(p, req[0], tmp, n))
                return WIN_STATUS_ACCESS_VIOLATION;
            return WIN_STATUS_SUCCESS;
        }
        case 30: o.u64_(0, 1); o.u16_(8, 0); o.zero(16); break;     // ThreadGroupInformation (GROUP_AFFINITY)
        case 33: o.u32_(0, 0); break;                   // ThreadIdealProcessorEx
        case 35: o.u32_(0, 0); break;                   // ThreadSuspendCount
        case 38: put_ustr(&o, buf, L"", 0); o.n = 16; break;        // ThreadNameInformation
        case 42: o.u32_(0, 0); break;                   // ThreadDynamicCodePolicyInfo
        case 49: o.u32_(0, 1); o.u32_(4, 0); o.u32_(8, 0); break;   // ThreadPowerThrottlingState
        default:
            win_sys_note(p, "NtQueryInformationThread class %u", cls);
            return WIN_STATUS_INVALID_INFO_CLASS;
    }
    return out_info(sc, o, buf, len, ret);
}

// NtSetInformationThread(ThreadHandle, ThreadInformationClass, ThreadInformation, Length): accepted (priorities, names,
// hide-from-debugger, TLS cell zeroing, impersonation reverts ...).
WIN_SYSCALL(NtSetInformationThread) {
    u32 idx;
    return thread_of(sc, win_sys_arg(sc, 0), &idx);
}

WIN_SYSCALL(NtGetCurrentProcessorNumber) { return 0; }
WIN_SYSCALL(NtGetCurrentProcessorNumberEx) {
    if (win_sys_arg(sc, 0)) win_sys_put_u32(sc, win_sys_arg(sc, 0), 0);
    return 0;
}

// ---- system ----

namespace {

void put_basic(Out* o) {
    o->u32_(0x00, 0);
    o->u32_(0x04, 156250);          // TimerResolution (100 ns): 15.625 ms
    o->u32_(0x08, 4096);
    o->u32_(0x0C, 0x100000);        // 4 GiB of pages
    o->u32_(0x10, 1);
    o->u32_(0x14, 0x10FFFF);
    o->u32_(0x18, 0x10000);
    o->u64_(0x20, 0x10000);
    o->u64_(0x28, 0x7FFFFFFEFFFFull);
    o->u64_(0x30, 1);
    o->u8_(0x38, 1);
    o->zero(0x40);
}

void put_processor(Out* o) {
    o->u16_(0, 9);                  // PROCESSOR_ARCHITECTURE_AMD64
    o->u16_(2, 6);
    o->u16_(4, 0x2C02);             // model 0x2C stepping 2, as the CPUID model (cpuid.cpp)
    o->u16_(6, 1);
    o->u32_(8, 0x2F3B);             // KF_* feature bits (cmov, fxsr, sse, sse2, sse3 ...)
}

void put_tz(Out* o, u32 at) {
    o->u32_(at + 0, 0);                                 // Bias
    o->put(at + 4, L"Coordinated Universal Time", 52);  // StandardName[32]
    o->u32_(at + 0x54, 0);                              // StandardBias
    o->put(at + 0x58, L"Coordinated Universal Time", 52);
    o->u32_(at + 0xA8, 0);                              // DaylightBias
    o->zero(at + 0xAC);
}

// One SYSTEM_PROCESS_INFORMATION record (+ threads) at `at`; returns its size.
u32 put_process(Out* o, u64 buf, u32 at, u64 pid, u64 ppid, const wchar_t* name, u32 threads, const WinProcess* p) {
    const u32 name_len = (u32)wcslen(name);
    const u32 size = 0x100 + 0x50 * threads + ((name_len + 1) * 2 + 7) / 8 * 8;
    if (at + size > sizeof(o->b)) return 0;
    o->u32_(at + 0x04, threads);
    o->u64_(at + 0x20, win_sys_start_time(p));
    const u32 str = at + 0x100 + 0x50 * threads;
    o->u16_(at + 0x38, (u16)(name_len * 2));
    o->u16_(at + 0x3A, (u16)(name_len * 2 + 2));
    o->u64_(at + 0x40, name_len ? buf + str : 0);
    o->u32_(at + 0x48, 8);
    o->u64_(at + 0x50, pid);
    o->u64_(at + 0x58, ppid);
    o->u32_(at + 0x60, 32);
    o->u32_(at + 0x64, pid > 4 ? 1 : 0);
    for (u32 i = 0; i < threads; ++i) {
        const u32 t = at + 0x100 + 0x50 * i;
        o->u64_(t + 0x28, pid);
        o->u64_(t + 0x30, pid == p->pid && i < p->threads.count ? p->threads.data[i].tid : pid + 4 + 4 * i);
        o->u32_(t + 0x38, 8);
        o->u32_(t + 0x3C, 8);
        o->u32_(t + 0x44, 5);       // Waiting
    }
    o->put(str, name, name_len * 2);
    o->zero(at + size);
    return size;
}

// SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX record of relationship `rel` for one processor; returns its size (0 = none).
u32 put_lpi_ex(Out* o, u32 at, u32 rel) {
    switch (rel) {
        case 0:     // RelationProcessorCore
        case 3:     // RelationProcessorPackage
        case 5:     // RelationProcessorDie
        case 7:     // RelationProcessorModule
            o->u32_(at, rel);
            o->u32_(at + 4, 0x30);
            o->u16_(at + 8 + 22, 1);        // GroupCount
            o->u64_(at + 8 + 24, 1);        // GroupMask[0].Mask
            o->zero(at + 0x30);
            return 0x30;
        case 1:     // RelationNumaNode
        case 6:     // RelationNumaNodeEx
            o->u32_(at, rel);
            o->u32_(at + 4, 0x30);
            o->u16_(at + 8 + 22, 1);
            o->u64_(at + 8 + 24, 1);
            o->zero(at + 0x30);
            return 0x30;
        case 2: {   // RelationCache: L1 data, L2, L3
            const u32 sizes[3] = { 32 * 1024, 1024 * 1024, 8 * 1024 * 1024 };
            for (u32 i = 0; i < 3; ++i) {
                const u32 r = at + 0x38 * i;
                o->u32_(r, 2);
                o->u32_(r + 4, 0x38);
                o->u8_(r + 8, (u8)(i + 1));         // Level
                o->u8_(r + 9, 8);                   // Associativity
                o->u16_(r + 10, 64);                // LineSize
                o->u32_(r + 12, sizes[i]);
                o->u32_(r + 16, i ? 0 : 2);         // CacheUnified / CacheData
                o->u16_(r + 8 + 30, 1);             // GroupCount
                o->u64_(r + 8 + 32, 1);
                o->zero(r + 0x38);
            }
            return 0x38 * 3;
        }
        case 4:     // RelationGroup
            o->u32_(at, rel);
            o->u32_(at + 4, 0x50);
            o->u16_(at + 8, 1);
            o->u16_(at + 10, 1);
            o->u8_(at + 8 + 24, 1);
            o->u8_(at + 8 + 25, 1);
            o->u64_(at + 8 + 24 + 40, 1);
            o->zero(at + 0x50);
            return 0x50;
    }
    return 0;
}

u32 query_system(WinSyscall* sc, u32 cls, const u8* in, u32 in_len, u64 buf, u32 len, u64 ret) {
    WinProcess* p = sc->proc;
    Out* o = (Out*)calloc(1, sizeof(Out));
    if (!o) return WIN_STATUS_NO_MEMORY;
    u32 st = WIN_STATUS_SUCCESS;
    switch (cls) {
        case 0: case 62: put_basic(o); break;           // SystemBasicInformation / SystemEmulationBasicInformation
        case 1: case 63: put_processor(o); break;       // SystemProcessorInformation / Emulation...
        case 2: o->zero(len >= 0x158 ? 0x158 : 0x138); break;      // SystemPerformanceInformation
        case 3:                                         // SystemTimeOfDayInformation
            o->u64_(0, win_sys_start_time(p));
            o->u64_(8, win_system_time(p));
            o->u64_(16, 0);
            o->u32_(24, 0);
            o->zero(0x30);
            break;
        case 5: {                                       // SystemProcessInformation
            u32 at = 0, last = 0;
            const struct { u64 pid, ppid; const wchar_t* name; u32 threads; } procs[] = {
                { 0, 0, L"", 1 },
                { 4, 0, L"System", 1 },
                { PARENT_PID, 4, L"explorer.exe", 1 },
                { p->pid, PARENT_PID, wcsrchr(p->sys->image_path, '\\') ? wcsrchr(p->sys->image_path, '\\') + 1 : p->sys->image_path,
                  p->threads.count ? p->threads.count : 1 },
            };
            for (u32 i = 0; i < ARRAY_COUNT(procs); ++i) {
                const u32 n = put_process(o, buf, at, procs[i].pid, procs[i].ppid, procs[i].name, procs[i].threads, p);
                if (!n) break;
                if (i) o->u32_(last, at - last);
                last = at;
                at += n;
            }
            break;
        }
        case 9: o->u32_(0, 0); break;                   // SystemFlagsInformation (NtGlobalFlag)
        case 11: o->zero(8); break;                     // SystemModuleInformation: no modules visible
        case 16: o->zero(16); break;                    // SystemHandleInformation: none
        case 21: o->zero(0x40); break;                  // SystemFileCacheInformation
        case 35: o->u8_(0, 0); o->u8_(1, 1); break;     // SystemKernelDebuggerInformation: off, not present
        case 44: put_tz(o, 0); break;                   // SystemCurrentTimeZoneInformation
        case 50: o->u64_(0, 0xFFFF800000000000ull); break;     // SystemRangeStartInformation
        case 55:                                        // SystemNumaProcessorMap: node 0 = processor 0
            o->u32_(0, 0);
            o->u64_(8, 1);
            o->zero(len >= 0x408 ? 0x408 : 24);
            break;
        case 58: o->u32_(0, 64); break;                 // SystemRecommendedSharedDataAlignment
        case 60:                                        // SystemNumaAvailableMemory
            o->u32_(0, 0);
            o->u64_(8, 2ull << 30);
            o->zero(len >= 0x408 ? 0x408 : 16);
            break;
        case 64: o->zero(16); break;                    // SystemExtendedHandleInformation: none
        case 73:                                        // SystemLogicalProcessorInformation (core, numa, package)
            o->u64_(0, 1); o->u32_(8, 0); o->u8_(16, 1);
            o->u64_(32, 1); o->u32_(40, 1);
            o->u64_(64, 1); o->u32_(72, 3);
            o->zero(96);
            break;
        case 90:                                        // SystemBootEnvironmentInformation
            o->u32_(16, 2);                             // FirmwareType: UEFI
            o->zero(0x20);
            break;
        case 102:                                       // SystemDynamicTimeZoneInformation
            put_tz(o, 0);
            o->put(0xAC, L"UTC", 6);
            o->zero(0x1B0);
            break;
        case 103: o->u32_(0, 8); o->u32_(4, 1); break;  // SystemCodeIntegrityInformation: enabled
        case 105: {                                     // SystemProcessorBrandString
            const char brand[] = "Peregrine Emulated x86-64 CPU";     // = the CPUID model's brand (cpuid.cpp)
            o->put(0, brand, sizeof(brand));
            o->zero(49);
            break;
        }
        case 107: {                                     // SystemLogicalProcessorAndGroupInformation (Ex)
            u32 rel = 0xFFFF;
            if (in && in_len >= 4) memcpy(&rel, in, 4);
            u32 at = 0;
            const u32 rels[] = { 0, 1, 2, 3, 4 };       // RelationAll: these, as Windows lists them
            if (rel == 0xFFFF) {
                for (u32 r : rels) at += put_lpi_ex(o, at, r);
            } else if (rel <= 7) {
                at += put_lpi_ex(o, at, rel);
            } else {
                st = WIN_STATUS_INVALID_PARAMETER;
            }
            break;
        }
        case 115: o->u32_(0, 15000); o->u32_(4, 10000); break;  // SystemErrorPortTimeouts (start, comm; as 26300)
        case 149: o->u8_(0, 0); o->u8_(1, 0); o->u8_(2, 1); break;    // SystemKernelDebuggerInformationEx
        // SystemFlushInformation { SupportedFlushMethods, ProcessorCacheFlushSize, Capabilities, Reserved[2] }: what
        // the 26300 kernel reports (3 methods, 64-byte lines); every process's ntdll queries it at start
        case 182:   // SystemMemoryUsageInformation (GlobalMemoryStatusEx): total, available, resident available,
                    // committed, shared committed, commit limit, peak commitment; an 8 GiB machine like KUSER's
            o->u64_(0x00, 8ull << 30); o->u64_(0x08, 5ull << 30); o->u64_(0x10, 11ull << 29); o->u64_(0x18, 3ull << 30);
            o->u64_(0x20, 1ull << 29); o->u64_(0x28, 12ull << 30); o->u64_(0x30, 4ull << 30);
            break;
        case 192: o->u32_(0, 7); o->u32_(4, 0x40); o->zero(32); break;
        case 250: o->zero(16); break;                   // queried by every process at start; the host returns zeros
        case 175:                                       // SystemCpuSetInformation: one set
            o->u32_(0, 0x20);
            o->u32_(4, 0);              // CpuSetInformation
            o->u32_(8, 0x100);          // Id
            o->zero(0x20);
            break;
        case 201: o->u32_(0, 0); break;                 // SystemSpeculationControlInformation
        case 206: o->zero(8); break;                    // SystemLeapSecondInformation
        case 207: o->u32_(0, 0); break;                 // SystemFlags2Information
        case 208: o->u32_(0, 0); break;                 // SystemSecurityModelInformation
        default:
            win_sys_note(p, "NtQuerySystemInformation class %u", cls);
            st = WIN_STATUS_INVALID_INFO_CLASS;
            break;
    }
    if (!st) st = out_info(sc, *o, buf, len, ret);
    free(o);
    return st;
}

}  // namespace

// NtQuerySystemInformation(SystemInformationClass, SystemInformation, Length, *ReturnLength)
WIN_SYSCALL(NtQuerySystemInformation) {
    return query_system(sc, (u32)win_sys_arg(sc, 0), nullptr, 0, win_sys_arg(sc, 1), (u32)win_sys_arg(sc, 2),
                        win_sys_arg(sc, 3));
}

// NtQuerySystemInformationEx(Class, InputBuffer, InputLength, SystemInformation, Length, *ReturnLength)
WIN_SYSCALL(NtQuerySystemInformationEx) {
    u8 in[64] = {};
    const u32 in_len = (u32)win_sys_arg(sc, 2);
    if (in_len && !win_read(sc->proc, win_sys_arg(sc, 1), in, in_len < sizeof(in) ? in_len : (u32)sizeof(in)))
        return WIN_STATUS_ACCESS_VIOLATION;
    return query_system(sc, (u32)win_sys_arg(sc, 0), in, in_len, win_sys_arg(sc, 3), (u32)win_sys_arg(sc, 4),
                        win_sys_arg(sc, 5));
}

WIN_SYSCALL(NtSetSystemInformation) { return WIN_STATUS_PRIVILEGE_NOT_HELD; }

// ---- time / locale ----

// NtQueryPerformanceCounter(*Counter, *Frequency): 10 MHz, from the instruction clock
WIN_SYSCALL(NtQueryPerformanceCounter) {
    if (!win_sys_put_u64(sc, win_sys_arg(sc, 0), win_interrupt_time(sc->proc))) return WIN_STATUS_ACCESS_VIOLATION;
    if (win_sys_arg(sc, 1) && !win_sys_put_u64(sc, win_sys_arg(sc, 1), 10000000)) return WIN_STATUS_ACCESS_VIOLATION;
    return WIN_STATUS_SUCCESS;
}

WIN_SYSCALL(NtQuerySystemTime) {
    return win_sys_put_u64(sc, win_sys_arg(sc, 0), win_system_time(sc->proc)) ? WIN_STATUS_SUCCESS : WIN_STATUS_ACCESS_VIOLATION;
}

WIN_SYSCALL(NtSetSystemTime) { return WIN_STATUS_PRIVILEGE_NOT_HELD; }

// NtQueryTimerResolution(*Maximum, *Minimum, *Current)
WIN_SYSCALL(NtQueryTimerResolution) {
    win_sys_put_u32(sc, win_sys_arg(sc, 0), 156250);
    win_sys_put_u32(sc, win_sys_arg(sc, 1), 5000);
    win_sys_put_u32(sc, win_sys_arg(sc, 2), 156250);
    return WIN_STATUS_SUCCESS;
}

// NtSetTimerResolution(Desired, Set, *Current)
WIN_SYSCALL(NtSetTimerResolution) {
    win_sys_put_u32(sc, win_sys_arg(sc, 2), (u8)win_sys_arg(sc, 1) ? (u32)win_sys_arg(sc, 0) : 156250);
    return WIN_STATUS_SUCCESS;
}

WIN_SYSCALL(NtQueryDefaultLocale) {
    return win_sys_put_u32(sc, win_sys_arg(sc, 1), 0x409) ? WIN_STATUS_SUCCESS : WIN_STATUS_ACCESS_VIOLATION;
}
WIN_SYSCALL(NtSetDefaultLocale) { return WIN_STATUS_SUCCESS; }

namespace {
u32 put_langid(WinSyscall* sc, u64 va) {
    const u16 id = 0x409;
    return win_write(sc->proc, va, &id, 2) ? WIN_STATUS_SUCCESS : WIN_STATUS_ACCESS_VIOLATION;
}
}  // namespace

WIN_SYSCALL(NtQueryDefaultUILanguage) { return put_langid(sc, win_sys_arg(sc, 0)); }
WIN_SYSCALL(NtQueryInstallUILanguage) { return put_langid(sc, win_sys_arg(sc, 0)); }
WIN_SYSCALL(NtSetDefaultUILanguage) { return WIN_STATUS_SUCCESS; }
WIN_SYSCALL(NtIsUILanguageComitted) { return WIN_STATUS_SUCCESS; }     // en-US is installed and committed
WIN_SYSCALL(NtSetDefaultHardErrorPort) { return WIN_STATUS_PRIVILEGE_NOT_HELD; }

// NtQueryLicenseValue(*ValueName, *Type, Data, DataSize, *ResultDataSize): no licensing data
WIN_SYSCALL(NtQueryLicenseValue) { return WIN_STATUS_OBJECT_NAME_NOT_FOUND; }

// ---- tokens ----

namespace {

bool token_handle(WinSyscall* sc, u64 h) {
    if (h == TOKEN_PROCESS || h == TOKEN_EFFECTIVE) return true;
    return win_handle_get(sc->proc, h, WIN_OBJ_TOKEN) != nullptr;
}

u32 new_token(WinSyscall* sc, u64 out, u32 access) {
    const u64 h = win_handle_new(sc->proc, WIN_OBJ_TOKEN, 0, access);
    if (!h) return WIN_STATUS_NO_MEMORY;
    return win_sys_put_u64(sc, out, h) ? WIN_STATUS_SUCCESS : WIN_STATUS_ACCESS_VIOLATION;
}

// SID_AND_ATTRIBUTES array + SIDs after it. `sids` are strings.
void put_groups(Out* o, u64 buf, u32 at, const char* const* sids, const u32* attrs, u32 n, bool with_count) {
    u32 hdr = at;
    if (with_count) {
        o->u32_(at, n);
        hdr = at + 8;
    }
    u32 data = hdr + 16 * n;
    for (u32 i = 0; i < n; ++i) {
        u8 sid[68];
        const u32 len = sid_bytes(sids[i], sid);
        o->u64_(hdr + 16 * i, buf + data);
        o->u32_(hdr + 16 * i + 8, attrs[i]);
        o->put(data, sid, len);
        data += (len + 3) & ~3u;
    }
}

}  // namespace

WIN_SYSCALL(NtOpenProcessToken) {
    if (!self_process(sc, win_sys_arg(sc, 0))) return WIN_STATUS_INVALID_HANDLE;
    return new_token(sc, win_sys_arg(sc, 2), (u32)win_sys_arg(sc, 1));
}
WIN_SYSCALL(NtOpenProcessTokenEx) {
    if (!self_process(sc, win_sys_arg(sc, 0))) return WIN_STATUS_INVALID_HANDLE;
    return new_token(sc, win_sys_arg(sc, 3), (u32)win_sys_arg(sc, 1));
}
WIN_SYSCALL(NtOpenThreadToken) { return WIN_STATUS_NO_TOKEN; }      // not impersonating
WIN_SYSCALL(NtOpenThreadTokenEx) { return WIN_STATUS_NO_TOKEN; }

// NtDuplicateToken(ExistingToken, Access, ObjectAttributes, EffectiveOnly, TokenType, *NewToken)
WIN_SYSCALL(NtDuplicateToken) {
    if (!token_handle(sc, win_sys_arg(sc, 0))) return WIN_STATUS_INVALID_HANDLE;
    return new_token(sc, win_sys_arg(sc, 5), (u32)win_sys_arg(sc, 1));
}

// NtQueryInformationToken(TokenHandle, TokenInformationClass, TokenInformation, Length, *ReturnLength)
WIN_SYSCALL(NtQueryInformationToken) {
    WinProcess* p = sc->proc;
    if (!token_handle(sc, win_sys_arg(sc, 0))) return WIN_STATUS_INVALID_HANDLE;
    const u32 cls = (u32)win_sys_arg(sc, 1), len = (u32)win_sys_arg(sc, 3);
    const u64 buf = win_sys_arg(sc, 2), ret = win_sys_arg(sc, 4);
    Out o = {};
    switch (cls) {
        case 1: {   // TokenUser: SID_AND_ATTRIBUTES + SID
            const char* s[] = { WIN_SYS_USER_SID };
            const u32 a[] = { 0 };
            put_groups(&o, buf, 0, s, a, 1, false);
            break;
        }
        case 2: {   // TokenGroups
            const char* s[] = { "S-1-5-21-1004336348-1177238915-682003330-513", "S-1-1-0", "S-1-5-32-545", "S-1-5-4",
                                "S-1-2-1", "S-1-5-11", "S-1-5-15", "S-1-2-0", "S-1-5-64-10", "S-1-16-8192" };
            const u32 a[] = { 7, 7, 7, 7, 7, 7, 7, 7, 7, 0x60 };
            put_groups(&o, buf, 0, s, a, ARRAY_COUNT(s), true);
            break;
        }
        case 3: {   // TokenPrivileges: { Count, LUID_AND_ATTRIBUTES [] }
            const u32 privs[] = { 19, 23, 25, 33, 34 };     // Shutdown, ChangeNotify (enabled), Undock, IncreaseWS, TimeZone
            o.u32_(0, ARRAY_COUNT(privs));
            for (u32 i = 0; i < ARRAY_COUNT(privs); ++i) {
                o.u32_(4 + 12 * i, privs[i]);
                o.u32_(8 + 12 * i, 0);
                o.u32_(12 + 12 * i, privs[i] == 23 ? 3 : 0);
            }
            break;
        }
        case 4:     // TokenOwner { PSID }
        case 5: {   // TokenPrimaryGroup { PSID }
            u8 sid[68];
            const u32 n = sid_bytes(cls == 4 ? WIN_SYS_USER_SID : "S-1-5-21-1004336348-1177238915-682003330-513", sid);
            o.u64_(0, buf + 8);
            o.put(8, sid, n);
            break;
        }
        case 6: {   // TokenDefaultDacl { PACL }: an ACL granting everything to the user
            u8 sid[68];
            const u32 n = sid_bytes(WIN_SYS_USER_SID, sid);
            const u16 ace_size = (u16)(8 + n), acl_size = (u16)(8 + ace_size);
            o.u64_(0, buf + 8);
            o.u8_(8, 2);            // ACL_REVISION
            o.u16_(10, acl_size);
            o.u16_(12, 1);          // AceCount
            o.u8_(16, 0);           // ACCESS_ALLOWED_ACE_TYPE
            o.u16_(18, ace_size);
            o.u32_(20, 0x10000000); // GENERIC_ALL
            o.put(24, sid, n);
            break;
        }
        case 7: o.put(0, "User32  ", 8); o.u64_(8, 0x3E7); break;  // TokenSource
        case 8: o.u32_(0, 1); break;                    // TokenType: primary
        case 9: o.u32_(0, 2); break;                    // TokenImpersonationLevel
        case 10:    // TokenStatistics (0x38)
            o.u64_(0, 0x1000);
            o.u64_(8, 0x2000);
            o.u32_(24, 1);
            o.u32_(32, 10);
            o.u32_(36, 5);
            o.u64_(48, 0x3000);
            o.zero(0x38);
            break;
        case 11: o.u32_(0, 0); o.zero(8); break;        // TokenRestrictedSids: none
        case 12: o.u32_(0, 1); break;                   // TokenSessionId
        case 15: o.u32_(0, 0); break;                   // TokenSandBoxInert
        case 17: o.u64_(0, 0x3E7); break;               // TokenOrigin
        case 18: o.u32_(0, 1); break;                   // TokenElevationType: default
        case 20: o.u32_(0, 0); break;                   // TokenElevation: not elevated
        case 21: o.u32_(0, 0); break;                   // TokenHasRestrictions
        case 23: o.u32_(0, 0); break;                   // TokenVirtualizationAllowed
        case 24: o.u32_(0, 0); break;                   // TokenVirtualizationEnabled
        case 25: {  // TokenIntegrityLevel: TOKEN_MANDATORY_LABEL { SID_AND_ATTRIBUTES }
            const char* s[] = { "S-1-16-8192" };
            const u32 a[] = { 0x20 };
            put_groups(&o, buf, 0, s, a, 1, false);
            break;
        }
        case 26: o.u32_(0, 0); break;                   // TokenUIAccess
        case 27: o.u32_(0, 1); break;                   // TokenMandatoryPolicy: NO_WRITE_UP
        case 28: {  // TokenLogonSid
            const char* s[] = { "S-1-5-5-0-123456" };
            const u32 a[] = { 0xC0000007 };
            put_groups(&o, buf, 0, s, a, 1, true);
            break;
        }
        case 29: o.u32_(0, 0); break;                   // TokenIsAppContainer
        case 30: o.u32_(0, 0); o.zero(8); break;        // TokenCapabilities: none
        case 31: o.u64_(0, 0); break;                   // TokenAppContainerSid: null
        case 32: o.u32_(0, 0); break;                   // TokenAppContainerNumber
        // TokenUserClaimAttributes / TokenDeviceClaimAttributes / TokenSecurityAttributes: version 1, no entries
        // ({ u16 Version, u16 Reserved, u32 AttributeCount, pointer }); whoami queries the user claims
        case 33: case 34: case 39: o.u32_(0, 1); o.u32_(4, 0); o.u64_(8, 0); break;
        case 40: o.u32_(0, 0); break;                   // TokenIsRestricted
        case 41: o.u64_(0, 0); break;                   // TokenProcessTrustLevel: none
        case 42: o.u32_(0, 0); break;                   // TokenPrivateNameSpace
        case 44: o.zero(16); break;                     // TokenBnoIsolation
        case 45: o.u32_(0, 0); break;                   // TokenChildProcessFlags
        case 46: o.u32_(0, 0); break;                   // TokenIsLessPrivilegedAppContainer
        case 47: o.u32_(0, 0); break;                   // TokenIsSandboxed
        default:
            win_sys_note(p, "NtQueryInformationToken class %u", cls);
            return WIN_STATUS_INVALID_INFO_CLASS;
    }
    if (ret) win_sys_put_u32(sc, ret, o.n);
    if (len < o.n) return WIN_STATUS_BUFFER_TOO_SMALL;
    return win_write(p, buf, o.b, o.n) ? WIN_STATUS_SUCCESS : WIN_STATUS_ACCESS_VIOLATION;
}

// NtQuerySecurityAttributesToken(TokenHandle, Attributes, NumberOfAttributes, Buffer, Length, *ReturnLength): the
// token has no security attributes (TOKEN_SECURITY_ATTRIBUTES_INFORMATION v1 with no entries).
WIN_SYSCALL(NtQuerySecurityAttributesToken) {
    if (!token_handle(sc, win_sys_arg(sc, 0))) return WIN_STATUS_INVALID_HANDLE;
    const u8 b[16] = { 1, 0 };
    return win_sys_put_info(sc, win_sys_arg(sc, 3), (u32)win_sys_arg(sc, 4), win_sys_arg(sc, 5), b, sizeof(b));
}

WIN_SYSCALL(NtSetInformationToken) { return token_handle(sc, win_sys_arg(sc, 0)) ? WIN_STATUS_SUCCESS : WIN_STATUS_INVALID_HANDLE; }

// NtAdjustPrivilegesToken(TokenHandle, DisableAll, NewState, BufferLength, PreviousState, *ReturnLength): privileges a
// standard user holds can be toggled; others give STATUS_NOT_ALL_ASSIGNED as on Windows.
WIN_SYSCALL(NtAdjustPrivilegesToken) {
    WinProcess* p = sc->proc;
    if (!token_handle(sc, win_sys_arg(sc, 0))) return WIN_STATUS_INVALID_HANDLE;
    if (win_sys_arg(sc, 5)) win_sys_put_u32(sc, win_sys_arg(sc, 5), 4);
    if (win_sys_arg(sc, 4) && (u32)win_sys_arg(sc, 3) >= 4) win_sys_put_u32(sc, win_sys_arg(sc, 4), 0);
    if ((u8)win_sys_arg(sc, 1) || !win_sys_arg(sc, 2)) return WIN_STATUS_SUCCESS;
    u32 count;
    if (!win_sys_get_u32(sc, win_sys_arg(sc, 2), &count)) return WIN_STATUS_ACCESS_VIOLATION;
    bool all = true;
    for (u32 i = 0; i < count && i < 64; ++i) {
        u32 luid;
        if (!win_read(p, win_sys_arg(sc, 2) + 4 + 12ull * i, &luid, 4)) return WIN_STATUS_ACCESS_VIOLATION;
        if (luid != 19 && luid != 23 && luid != 25 && luid != 33 && luid != 34) all = false;
    }
    return all ? WIN_STATUS_SUCCESS : 0x00000106;      // STATUS_NOT_ALL_ASSIGNED
}

// NtPrivilegeCheck(ClientToken, RequiredPrivileges, *Result)
WIN_SYSCALL(NtPrivilegeCheck) {
    const u8 r = 0;
    if (win_sys_arg(sc, 2)) win_write(sc->proc, win_sys_arg(sc, 2), &r, 1);
    return WIN_STATUS_SUCCESS;
}

// NtQuerySecurityObject(Handle, SecurityInformation, SecurityDescriptor, Length, *LengthNeeded): an empty self-relative
// descriptor.
WIN_SYSCALL(NtQuerySecurityObject) {
    const u8 sd[20] = { 1, 0, 0x00, 0x80 };     // revision 1, SE_SELF_RELATIVE, no owner / group / DACL / SACL
    if (win_sys_arg(sc, 4)) win_sys_put_u32(sc, win_sys_arg(sc, 4), sizeof(sd));
    if ((u32)win_sys_arg(sc, 3) < sizeof(sd)) return WIN_STATUS_BUFFER_TOO_SMALL;
    return win_write(sc->proc, win_sys_arg(sc, 2), sd, sizeof(sd)) ? WIN_STATUS_SUCCESS : WIN_STATUS_ACCESS_VIOLATION;
}
WIN_SYSCALL(NtSetSecurityObject) { return WIN_STATUS_SUCCESS; }

// NtAccessCheck(SD, ClientToken, DesiredAccess, GenericMapping, PrivilegeSet, *PrivilegeSetLength, *GrantedAccess,
//               *AccessStatus): everything granted
WIN_SYSCALL(NtAccessCheck) {
    win_sys_put_u32(sc, win_sys_arg(sc, 6), (u32)win_sys_arg(sc, 2));
    win_sys_put_u32(sc, win_sys_arg(sc, 7), WIN_STATUS_SUCCESS);
    return WIN_STATUS_SUCCESS;
}

// ---- identifiers ----

WIN_SYSCALL(NtAllocateLocallyUniqueId) {
    const u64 v = sc->proc->sys->next_luid++;
    return win_sys_put_u64(sc, win_sys_arg(sc, 0), v) ? WIN_STATUS_SUCCESS : WIN_STATUS_ACCESS_VIOLATION;
}

// NtAllocateUuids(*Time, *Range, *Sequence, *Seed)
WIN_SYSCALL(NtAllocateUuids) {
    WinProcess* p = sc->proc;
    win_sys_put_u64(sc, win_sys_arg(sc, 0), win_system_time(p) + p->sys->next_luid++ * 10000);
    win_sys_put_u32(sc, win_sys_arg(sc, 1), 10000);
    win_sys_put_u32(sc, win_sys_arg(sc, 2), 0x1234);
    if (win_sys_arg(sc, 3)) {
        const u8 node[6] = { 0x02, 0x50, 0x45, 0x52, 0x45, 0x47 };     // locally administered "node id"
        win_write(p, win_sys_arg(sc, 3), node, 6);
    }
    return WIN_STATUS_SUCCESS;
}

// ---- tracing / telemetry / app compat / misc ----

// ETW: provider registration fails (callers carry on without tracing); events are dropped.
WIN_SYSCALL(NtTraceControl) { return WIN_STATUS_NOT_SUPPORTED; }
WIN_SYSCALL(NtTraceEvent) { return WIN_STATUS_SUCCESS; }
WIN_SYSCALL(NtApphelpCacheControl) { return WIN_STATUS_NOT_FOUND; }
WIN_SYSCALL(NtManageHotPatch) { return WIN_STATUS_NOT_SUPPORTED; }
WIN_SYSCALL(NtQueryDebugFilterState) { return 0; }     // FALSE: not enabled
WIN_SYSCALL(NtSetDebugFilterState) { return WIN_STATUS_SUCCESS; }
WIN_SYSCALL(NtPowerInformation) { return WIN_STATUS_ACCESS_DENIED; }

// NtRaiseHardError(ErrorStatus, NumberOfParameters, UnicodeStringParameterMask, Parameters, ValidResponseOptions,
//                  *Response): nobody is there to answer; "return to caller".
WIN_SYSCALL(NtRaiseHardError) {
    win_sys_note(sc->proc, "NtRaiseHardError 0x%08X", (u32)win_sys_arg(sc, 0));
    if (win_sys_arg(sc, 5)) win_sys_put_u32(sc, win_sys_arg(sc, 5), 0);
    return WIN_STATUS_SUCCESS;
}

WIN_SYSCALL(NtDisplayString) { return WIN_STATUS_SUCCESS; }

// WNF: no state is ever published (queries return no data, subscriptions never fire).
// NtQueryWnfStateData(StateName, TypeId, ExplicitScope, *ChangeStamp, Buffer, *BufferSize)
WIN_SYSCALL(NtQueryWnfStateData) {
    if (win_sys_arg(sc, 3)) win_sys_put_u32(sc, win_sys_arg(sc, 3), 0);
    if (win_sys_arg(sc, 5)) win_sys_put_u32(sc, win_sys_arg(sc, 5), 0);
    return WIN_STATUS_SUCCESS;
}
WIN_SYSCALL(NtUpdateWnfStateData) { return WIN_STATUS_SUCCESS; }
WIN_SYSCALL(NtQueryWnfStateNameInformation) { return WIN_STATUS_OBJECT_NAME_NOT_FOUND; }
// NtSubscribeWnfStateChange(StateName, ChangeStamp, EventMask, *SubscriptionId)
WIN_SYSCALL(NtSubscribeWnfStateChange) {
    if (win_sys_arg(sc, 3)) win_sys_put_u64(sc, win_sys_arg(sc, 3), sc->proc->sys->next_luid++);
    return WIN_STATUS_SUCCESS;
}
WIN_SYSCALL(NtUnsubscribeWnfStateChange) { return WIN_STATUS_SUCCESS; }
WIN_SYSCALL(NtGetCompleteWnfStateSubscription) { return WIN_STATUS_NOT_FOUND; }
WIN_SYSCALL(NtSetWnfProcessNotificationEvent) { return WIN_STATUS_SUCCESS; }

// Jobs: objects without limits.
WIN_SYSCALL(NtCreateJobObject) {
    const u64 h = win_handle_new(sc->proc, WIN_OBJ_OTHER, 0, (u32)win_sys_arg(sc, 1));
    if (!h) return WIN_STATUS_NO_MEMORY;
    win_handle_get(sc->proc, h, WIN_OBJ_NONE)->flags = WIN_OTHER_JOB;
    return win_sys_put_u64(sc, win_sys_arg(sc, 0), h) ? WIN_STATUS_SUCCESS : WIN_STATUS_ACCESS_VIOLATION;
}
WIN_SYSCALL(NtAssignProcessToJobObject) { return WIN_STATUS_SUCCESS; }
WIN_SYSCALL(NtSetInformationJobObject) { return WIN_STATUS_SUCCESS; }
