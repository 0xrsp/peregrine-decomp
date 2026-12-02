#pragma once
// Low-level code facts of one analysis generation (DESIGN.md §6.5 "later passes"):
//   system calls  — `syscall` / `sysenter` / `int 0x80` / `int 0x2e` / `call gs:[0x10]` (i386 vsyscall) / WoW64
//                   `call fs:[0xC0]` sites with the number in eax (tracked back through the block and single-
//                   predecessor blocks) and its name: Linux x86-64 / i386 tables (syscalls_linux.inc); Windows: the
//                   export name of ntdll / win32u stubs, elsewhere the number -> name map of the local
//                   System32\ntdll.dll + win32u.dll (scanned once per process, never from the network).
//   overlaps      — anti-disassembly: a second instruction stream decoded through bytes the main stream already owns
//                   (a jump into the middle of an instruction). The main stream stays in Analysis.insns; the other
//                   stream's instructions are kept here and their bytes carry BF_OVERLAP.
#include "analysis/analysis.h"
#include "core/vec.h"

enum SyscallAbi : u8 { SCABI_LINUX64, SCABI_LINUX32, SCABI_NT };
enum SyscallKind : u8 { SCK_SYSCALL, SCK_SYSENTER, SCK_INT80, SCK_INT2E, SCK_VSYSCALL, SCK_WOW64, SCK_STUB };

struct SyscallSite {                // sorted by insn
    Rva insn;                       // the trap instruction (SCK_STUB: the `mov eax, N` of an ntdll / win32u stub)
    u32 number;                     // NONE when eax couldn't be tracked to a constant
    const char* name;               // "write", "NtCreateFile"; null when the number is unknown to the tables
    u32 func;                       // containing function, NONE
    u8 abi;                         // SyscallAbi
    u8 kind;                        // SyscallKind
};

struct OverlapInsn {                // sorted by rva
    Rva rva;
    u8 len;
    u8 flow;                        // InsnFlow
    u16 mnemonic;
    Rva target;                     // branch / memory target like Insn.target
    Rva overlapped;                 // the main-stream instruction whose bytes it shares
};

// Runs over a finished analysis (analysis_run calls it): fills a->syscalls. False only when out of memory.
bool syscall_scan(Analysis* a);
// The same in two steps: collect only reads the analysis (a job, next to other passes), commit stores the sites.
struct SyscallScan {
    const Analysis* a;
    Vec<SyscallSite> sites;
    bool ok;                        // false: out of memory
};
void syscall_collect(SyscallScan* s);
bool syscall_commit(Analysis* a, SyscallScan* s);
const SyscallSite* an_syscall_at(const Analysis* a, Rva insn);
const char* syscall_abi_name(u8 abi);
const char* syscall_kind_name(u8 kind);
// Name of a syscall number in an ABI's table ("write"), or null. NT numbers use the local System32 map.
const char* syscall_name(u8 abi, u32 number);

// Overlapping instructions starting in [lo, hi): count, *first = index of the first in a->overlaps.
u32 an_overlaps_in(const Analysis* a, Rva lo, Rva hi, u32* first);

// Automatic comment of an instruction for listings (syscall name and number, overlap note), or null. The text is
// in `buf` (or a stable string).
const char* an_auto_comment(const Analysis* a, Rva rva, char* buf, u32 cap);
