// NtSetInformationProcess(ProcessTlsInformation): the kernel's half of the loader's TLS handling for a DLL with TLS
// loaded at run time (ntdll!LdrpHandleTlsData). It swaps, for every thread of the process, either the TLS vector in
// TEB.ThreadLocalStoragePointer (copying the first TlsVectorLength slots into the new one) or one slot of it, and
// hands the old value back. The class touches TEBs (bring-up structures), so it is handled here and every other class
// goes on to the system call part's NtSetInformationProcess.
//
// PROCESS_TLS_INFORMATION (layout read from LdrpHandleTlsData on 26100):
//   +0 Flags  +4 OperationType (0 = replace index, 1 = replace vector)  +8 ThreadDataCount  +0xC TlsIndex / TlsVectorLength
//   +0x10 THREAD_TLS_INFORMATION[ThreadDataCount] { +0 Flags, +8 NewTlsData (old value on return), +0x10 ThreadId }
// Entry Flags on return: 2 = swapped (the loader frees the returned old data), 0 = no thread for this entry (the
// loader frees its new data and lowers its thread count).
#include "emu/win/process_int.h"
#include <stdlib.h>

namespace {

constexpr u32 PROCESS_TLS_INFORMATION = 35;
constexpr u32 MAX_ENTRIES = 4096;
constexpr u32 MAX_VECTOR = 0x10000;     // slots copied by a vector replacement

u32 set_tls(WinSyscall* sc) {
    WinProcess* p = sc->proc;
    const u64 buf = win_sys_arg(sc, 2);
    const u32 len = (u32)win_sys_arg(sc, 3);
    if (win_sys_arg(sc, 0) != WIN_CURRENT_PROCESS) return WIN_STATUS_ACCESS_DENIED;
    u32 hdr[4];
    if (len < 16 || !win_read(p, buf, hdr, sizeof(hdr))) return len < 16 ? WIN_STATUS_INFO_LENGTH_MISMATCH : WIN_STATUS_ACCESS_VIOLATION;
    const u32 op = hdr[1], count = hdr[2], arg = hdr[3];
    if (op > 1 || count > MAX_ENTRIES || (u64)count * 24 + 16 > len) return WIN_STATUS_INVALID_PARAMETER;
    if (op == 1 && arg > MAX_VECTOR) return WIN_STATUS_INVALID_PARAMETER;
    u64* copy = op == 1 && arg ? (u64*)malloc(8ull * arg) : nullptr;
    if (op == 1 && arg && !copy) return WIN_STATUS_NO_MEMORY;
    u32 k = 0;
    u32 st = WIN_STATUS_SUCCESS;
    for (u32 i = 0; i < p->threads.count && k < count && st == WIN_STATUS_SUCCESS; ++i) {
        const WinThread* t = &p->threads.data[i];
        if (t->state == WIN_THREAD_TERMINATED) continue;
        const u64 e = buf + 16 + 24ull * k;
        u64 data, vec;
        if (!win_read(p, e + 8, &data, 8) || !win_read(p, t->teb + WIN_TEB_TLS_POINTER, &vec, 8)) {
            st = WIN_STATUS_ACCESS_VIOLATION;
            break;
        }
        u64 old;
        if (op == 1) {
            // New vector: the old one's first `arg` slots move over, the TEB points at it.
            if (vec && arg && (!win_read(p, vec, copy, 8 * arg) || !win_write(p, data, copy, 8 * arg))) {
                st = WIN_STATUS_ACCESS_VIOLATION;
                break;
            }
            old = vec;
            if (!win_write(p, t->teb + WIN_TEB_TLS_POINTER, &data, 8)) st = WIN_STATUS_ACCESS_VIOLATION;
        } else {
            if (!vec) {                 // no vector: nothing to swap; the entry stays unused (Flags 0)
                ++k;
                continue;
            }
            if (!win_read(p, vec + 8ull * arg, &old, 8) || !win_write(p, vec + 8ull * arg, &data, 8)) {
                st = WIN_STATUS_ACCESS_VIOLATION;
                break;
            }
        }
        const u32 flags = 2;
        const u64 tid = t->tid;
        if (st || !win_write(p, e, &flags, 4) || !win_write(p, e + 8, &old, 8) || !win_write(p, e + 16, &tid, 8))
            st = WIN_STATUS_ACCESS_VIOLATION;
        ++k;
    }
    free(copy);
    return st;
}

u32 set_information_process(WinSyscall* sc) {
    if ((u32)win_sys_arg(sc, 1) == PROCESS_TLS_INFORMATION && sc->proc->boot) return set_tls(sc);
    const WinSyscallFn next = win_syscall_find("NtSetInformationProcess");    // the system call part's (registered)
    return next ? next(sc) : WIN_STATUS_NOT_IMPLEMENTED;
}

}  // namespace

void win_tls_bind(WinProcess* p) {
    for (u32 nr = 0; nr < p->sys_count; ++nr)
        if (p->sys_name[nr] && !strcmp(p->sys_name[nr], "NtSetInformationProcess")) p->sys_fn[nr] = set_information_process;
}

WinSyscallFn win_tls_handler() { return set_information_process; }
