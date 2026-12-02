#pragma once
// Differential testing of the emulator against the host CPU (DESIGN.md §6.18, docs/notes/emu-core.md).
//
// One instruction (Intel syntax, assembled by arch/asm.cpp; "db 0x.." for raw bytes) runs natively in a scratch RWX
// stub that loads every GPR, RFLAGS, XMM0-15 and MXCSR from a state block and stores them back, and as one step in
// the emulator, from the same random state. Memory operands point into a scratch buffer (two pages + a no-access
// guard page, mapped at the same addresses in the emulator) or the stack window; buffers are compared too. Faults
// are compared as faults (kind + address), caught natively with a vectored exception handler.
// Compared: the 16 GPRs, OF SF ZF AF PF CF DF (minus the instruction's undefined flags from Zydis' tables and the
// form's `undef`), XMM0-15, MXCSR, the data buffer, the stack window, and rip for the emulator.
// Not supported (refused with a failure): branches, syscall / int n, fs / gs / 32-bit-address forms, cpuid / rdtsc
// style instructions whose results differ by design — test those with unit tests, or branches with emu_diff_snippet.
// The emulator runs until the instruction's end (a rep string op is several steps of the run loop).
//
// Group files register their forms once (tests/test_emu_<group>.cpp, no other file to edit):
//     static const EdForm s_forms[] = {
//         { "adc rax, [rbx + 8]" },
//         { "shl eax, cl", ED_SMALL_RCX },
//         { "rep movsb", ED_SMALL_RCX | ED_DF },
//     };
//     EMU_DIFF_REGISTER(s_forms);
// The test "emu: differential" runs every registered form (ED_DEFAULT_ITERS random states each);
// `peregrine-tests --emu-diff N [seed]` runs N per form. Ad-hoc checks inside a TEST: emu_diff_check(text, iters).
#include "core/types.h"

enum EdFlags : u32 {
    ED_DF = 1,              // randomize DF (string ops); default DF = 0
    ED_SMALL_RCX = 2,       // rcx in [0, 32] (rep counts) and memory operands start mid-buffer
    ED_MXCSR = 4,           // random rounding mode / FTZ / DAZ (exceptions stay masked)
    ED_NO_FAULTS = 8,       // never aim memory operands at the guard page
    ED_FLOAT = 16,          // XMM inputs biased to float / double special values (SSE arithmetic)
    ED_OWN_UNDEF = 128,     // `undef` is the complete undefined-flag mask (per SDM): Zydis' table is not applied
                            // (it marks OF undefined for every shift / rotate count, also the defined count 1)
    ED_ALIGN16 = 32,        // memory operands 16-byte aligned in 7 of 8 iterations (legacy SSE m128 forms)
    ED_MXCSR_EXC = 64,      // random MXCSR exception masks (unmasked SIMD exceptions: #XM compared, with MXCSR /
                            // XMM from the fault context)
    ED_CROSS = 256,         // memory operands straddle a page boundary in half the iterations: the guard page
                            // (fault) or the boundary between the two data pages (split access)
    ED_RWX = 512,           // snippets: the code page is writable in the emulator too (self-modifying code)
};

struct EdForm {
    const char* text;       // one instruction
    u32 flags;              // EdFlags
    u64 undef;              // extra RFLAGS bits to ignore (EMU_CF ...), on top of Zydis' undefined flags
};

struct EdFormReg {
    const EdForm* forms;
    u32 count;
    const char* file;
    EdFormReg* next;
};
void emu_diff_register(EdFormReg* r);
struct EdAutoReg {
    EdAutoReg(EdFormReg* r) { emu_diff_register(r); }
};
#define EMU_DIFF_REGISTER(table)                                                            \
    static EdFormReg table##_edreg = { table, (u32)ARRAY_COUNT(table), __FILE__, nullptr };  \
    static EdAutoReg table##_edauto(&table##_edreg)

constexpr u32 ED_DEFAULT_ITERS = 64;

// Runs `text` `iterations` times; failures go through check_failed (tests/test.h). seed 0 = derived from the text
// (reproducible). Returns the number of mismatching iterations.
u32 emu_diff_check(const char* text, u32 iterations, u32 flags = 0, u64 undef = 0, u64 seed = 0);
// Whether emu_diff_check accepts the instruction encoded at `code` (not a branch, no fs / gs / rip-relative /
// 32-bit-address operand, not one of the by-design differences such as cpuid / rdtsc).
bool emu_diff_supported(const u8* code, u32 len);
// A multi-instruction snippet (asm text with labels; branches allowed as long as it ends by falling off its end), run
// natively and in the emulator until its end. Registers start random except: r15 = the data buffer's base, rbx / rsi /
// rdi = somewhere in its middle (0x800..0xC00), rcx in [0, 32] with ED_SMALL_RCX. The snippet must terminate for
// every input (it runs natively). Compared like single forms (faults included); flags: ED_DF, ED_SMALL_RCX, ED_MXCSR.
u32 emu_diff_snippet(const char* text, u32 iterations, u32 flags = 0, u64 undef = 0, u64 seed = 0);
// Every registered form `iterations` times (the long mode). Returns the number of failing forms.
u32 run_emu_diff(u32 iterations, u64 seed);
u32 emu_diff_form_count();
// tests/test_emu_verify.cpp: generated forms (random registers, addressing, prefixes) `forms` times, and the system
// DLL mnemonic coverage report. Return the number of failing forms / unimplemented mnemonics.
u32 run_emu_fuzz(u32 forms, u64 seed);
u32 run_emu_coverage(const char* dll_dir);
