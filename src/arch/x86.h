#pragma once
// x86 / x86-64 decoding and formatting on top of Zydis. Zydis types stay inside x86.cpp: tables store the
// compact Insn below and re-decode when they need operands or text (DESIGN.md §5).
#include "core/types.h"
#include "fmt/image.h"

enum InsnFlow : u8 {
    FLOW_NONE,          // falls through
    FLOW_JMP,           // direct unconditional jump (target set)
    FLOW_JCC,           // direct conditional jump, loop, jcxz (target set)
    FLOW_CALL,          // direct call (target set)
    FLOW_RET,
    FLOW_JMP_IND,       // indirect jump (target = memory slot for [rip+X] / [abs])
    FLOW_CALL_IND,      // indirect call (target = memory slot for [rip+X] / [abs])
    FLOW_TRAP,          // int3, ud0/1/2, hlt, int 0x29 (__fastfail): no fall-through
    FLOW_INVALID,       // undecodable byte (len 1)
    FLOW_CALL_NORET,    // set by analysis: a call (direct or indirect) whose target never returns
    FLOW_JMP_TABLE,     // jmp [index*ptrsize + table]: target = the table (absolute, x86 switch)
};

inline bool flow_ends_block(u8 flow) { return flow != FLOW_NONE && flow != FLOW_CALL && flow != FLOW_CALL_IND; }

enum MemAccess : u8 { MEM_NONE, MEM_READ, MEM_WRITE, MEM_OFFSET /* lea / address taken */ };

struct Insn {           // 16 bytes, tables sorted by rva
    Rva rva;
    u8 len;
    u8 flow;            // InsnFlow
    u16 mnemonic;       // ZydisMnemonic
    Rva target;         // branch target or rip-relative / absolute memory operand; RVA_NONE if none
    u32 block;          // owning basic block (M1)
};
static_assert(sizeof(Insn) == 16, "Insn must stay compact");

void x86_init();        // once, before any other call; afterwards everything here is thread-safe

// Decodes one instruction at image offset `rva` (`code` points at it, `avail` bytes readable).
// Returns its length, or 0 when the bytes don't decode (then `out` is a 1-byte FLOW_INVALID record).
u32 x86_decode(Arch arch, const u8* code, u32 avail, u64 base, Rva rva, Insn* out);

// x86-16 (real mode, DESIGN.md §5): addresses are linear (seg * 16 + off). With a known code segment (linear base
// cs_base, from analysis that tracks CS after far transfers) near branch targets wrap inside its 64 KiB; with
// X86_CS_UNKNOWN (what x86_decode passes) they are linear next + displacement, right unless code relies on IP
// wrap-around. Absolute memory operands are DS offsets taken from the 64 KiB-aligned window of the instruction
// (DS = CS in boot sectors 0000:7C00, option ROMs C000:0000, BIOS F000:xxxx). Far direct jmp / call targets are
// absolute.
// Other arches ignore cs_base.
constexpr u64 X86_CS_UNKNOWN = ~0ull;
u32 x86_decode_cs(Arch arch, const u8* code, u32 avail, u64 base, Rva rva, u64 cs_base, Insn* out);
u64 x86_rm_cs_base(u64 linear);
// jmp / call ptr16:16: the new CS (seg) and IP (off); false for every other instruction.
bool x86_far_target(Arch arch, const u8* code, u32 avail, u16* seg, u32* off);
// jmp / call far [mem] (m16:16 / m16:32 operand): the slot holds offset + segment.
bool x86_far_indirect(Arch arch, const u8* code, u32 avail);

// Returns the name for an absolute address, or null to print the number.
typedef const char* (*SymbolizeFn)(void* user, u64 va);

// Intel-syntax text of the instruction at `va`; addresses are passed through `sym` (may be null).
// Returns the length decoded (0: "db XX" was written instead).
u32 x86_format(Arch arch, const u8* code, u32 avail, u64 va, char* buf, u32 cap, SymbolizeFn sym, void* user);
// Same with the instruction's code segment base for x86-16 (an_cs_base; X86_CS_UNKNOWN = 64 KiB window rule).
u32 x86_format_cs(Arch arch, const u8* code, u32 avail, u64 va, u64 cs, char* buf, u32 cap, SymbolizeFn sym, void* user);

const char* x86_mnemonic_name(u16 mnemonic);

// How the instruction uses its rip-relative / absolute memory operand (full decode; call only for
// instructions whose Insn.target is a memory operand).
u8 x86_mem_access(Arch arch, const u8* code, u32 avail);

bool x86_is_jump_above(u16 mnemonic);      // ja / jnbe: the unsigned bound check in front of a jump table
// If the instruction is `cmp <reg>, imm`, stores the immediate (switch bound) and returns true.
bool x86_cmp_imm(Arch arch, const u8* code, u32 avail, u64* imm);

// Register use of one 32-bit instruction, for tracking PIC base registers (analysis/pic.cpp). Registers are GPR
// families 0..7 (eax, ecx, edx, ebx, esp, ebp, esi, edi); 0xFF = none.
struct X86RegUse {
    u8 written;         // bitmask of register families the instruction writes
    u8 mem_base;        // base register of a memory operand without index register, or 0xFF
    u8 mem_access;      // MemAccess of that operand
    u8 add_reg;         // `add reg, imm` or `lea reg, [reg+disp]`: the register, else 0xFF
    u8 pop_reg;         // `pop reg`: the register, else 0xFF
    i64 mem_disp;
    i64 add_imm;
};
bool x86_reg_use(Arch arch, const u8* code, u32 avail, X86RegUse* out);
// If the instruction is `mov <reg / mem>, imm` or `push imm` with an immediate of at least 32 bits, stores it (an
// address candidate in images without relocations) and returns true.
bool x86_imm_operand(Arch arch, const u8* code, u32 avail, u64* imm);
// Constants of any instruction (crypto constant scan): immediates of 32 / 64 bits and large memory displacements
// (`lea r, [r + K]`). Returns how many were stored (at most max).
u32 x86_imm_values(Arch arch, const u8* code, u32 avail, u64* out, u32 max);
// Register effects of one instruction, for small data-flow matchers (ObjC selector tracking, ...). GPRs are
// numbered 0..15 (rax / eax = 0 ... r15 = 15) whatever the width; 0xFF = none.
struct X86RegOps {
    u16 written;        // GPRs written (explicit and implicit operands)
    u8 dst;             // destination GPR of mov / movzx / movsx / lea / pop, else 0xFF
    u8 src;             // source GPR of `mov reg, reg` / `push reg`, else 0xFF
    u8 call_reg;        // target GPR of `call reg` / `jmp reg`, else 0xFF
    u8 store_src;       // `mov [mem], reg`: the stored GPR, else 0xFF
    u8 push;            // push operand: 0 none / not a push, 1 register (src), 2 memory (mem_*), 3 immediate
    u8 mem_base;        // base GPR of the (first) memory operand, 0xFF if none / rip
    u8 mem_index;       // index GPR of that operand, 0xFF if none
    i64 mem_disp;
};
bool x86_reg_ops(Arch arch, const u8* code, u32 avail, X86RegOps* out);
