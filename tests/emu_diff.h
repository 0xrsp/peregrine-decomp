#pragma once
// Differential testing of the emulator against the host CPU (DESIGN.md §6.18).
//
// One instruction (Intel syntax, assembled by arch/asm.cpp, VEX / EVEX with {k} {z} {1toN} {rn-sae} included; "db 0x.."
// for raw bytes) runs natively in a scratch RWX stub that loads every GPR, RFLAGS, MXCSR, the vector registers as
// wide as the host has them (zmm0-31 + k0-7 with AVX-512, else ymm0-15, else xmm0-15) and the x87 / MMX state
// (fxrstor64) from a state block and stores them back, and as one step in the emulator, from the same random state.
// The emulator gates instructions by the host's CPUID / XCR0 (emu_test_host_model), so a form the host lacks is #UD
// on both sides (noted, not compared). Memory operands point into a scratch buffer (two pages + a no-access guard
// page, mapped at the same addresses in the emulator) or the stack window; VSIB operands get a base inside the buffer
// and small index elements; buffers are compared too. Faults are compared as faults (kind + address), caught natively
// with a vectored exception handler.
// Compared: the 16 GPRs, OF SF ZF AF PF CF DF (minus the instruction's undefined flags from Zydis' tables and the
// form's `undef`), the vector registers (host width), k0-7, MXCSR, x87 fcw / fsw / abridged ftw / st0-7 (80 bits; not
// FOP / FIP / FDP), the data buffer, the stack window, and rip for the emulator.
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
    ED_X87 = 1024,          // random x87 / MMX state: control word (precision, rounding, sometimes unmasked
                            // exceptions), TOP, condition codes, masked sticky flags, tags, register contents incl.
                            // special values; default: the Windows thread state (fcw 0x27F, empty stack)
    ED_ALIGN = 2048,        // memory operands aligned to their size in 7 of 8 iterations (vmovaps ymm / zmm ...)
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
// Every registered form `iterations` times (the long mode); `filter`: only forms whose text or registering file name
// contains it. Returns the number of failing forms.
u32 run_emu_diff(u32 iterations, u64 seed, const char* filter = nullptr);
// A CPUID model with the host's feature leaves (1, 7.0, 7.1, 0xD.0-9, 0x80000001) and XCR0: the emulator then gates
// exactly what the host can run (differential and lockstep harnesses).
struct EmuCpuidModel;
const EmuCpuidModel* emu_test_host_model();
u32 emu_diff_form_count();
// tests/test_emu_verify.cpp: generated forms (random registers, addressing, prefixes) `forms` times, and the system
// DLL mnemonic coverage report. Return the number of failing forms / unimplemented mnemonics.
u32 run_emu_fuzz(u32 forms, u64 seed);
u32 run_emu_coverage(const char* dll_dir);
