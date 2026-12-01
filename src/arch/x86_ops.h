#pragma once
// Operand-level view of one x86 instruction for the analysis passes that need data flow (switch tables, stack
// frames, EH prologue patterns). Zydis types stay in arch/: the operands are flattened into a small POD with
// canonical general-purpose register numbers, and the mnemonics the passes care about into X86Kind.
#include "core/types.h"
#include "fmt/image.h"

// Canonical GPR numbers (any width maps to its 64-bit register: eax, ax, al, ah -> GPR_AX).
enum X86Gpr : u8 {
    GPR_AX, GPR_CX, GPR_DX, GPR_BX, GPR_SP, GPR_BP, GPR_SI, GPR_DI,
    GPR_R8, GPR_R9, GPR_R10, GPR_R11, GPR_R12, GPR_R13, GPR_R14, GPR_R15,
    GPR_COUNT,
    GPR_IP = 16,            // rip / eip (memory base of rip-relative operands)
    GPR_OTHER = 0xFE,       // segment, vector, control ... registers
    GPR_NONE = 0xFF,
};

enum X86OpType : u8 { XOP_NONE, XOP_REG, XOP_MEM, XOP_IMM };

enum X86Seg : u8 { XSEG_NONE, XSEG_FS, XSEG_GS, XSEG_OTHER };

enum X86OpAccess : u8 { XACC_READ = 1, XACC_WRITE = 2 };

struct X86Op {
    u8 type;                // X86OpType
    u8 size;                // bytes (memory: access size; lea: address size)
    u8 reg;                 // XOP_REG: X86Gpr
    u8 base, index;         // XOP_MEM: X86Gpr or GPR_NONE
    u8 scale;               // 0 when there is no index
    u8 seg;                 // X86Seg (fs / gs only matter: TEB access)
    u8 access;              // X86OpAccess
    u8 hidden;              // implicit operand (push's rsp, call's return slot ...)
    u8 agen;                // address generation only (lea, nop with memory operand)
    i64 disp;               // XOP_MEM displacement; rip-relative operands: absolute VA
    u64 imm;                // XOP_IMM, sign-extended to 64 bits when the immediate is signed
};

// The mnemonics the data-flow passes distinguish; everything else is X86K_OTHER (its register writes still count).
enum X86Kind : u8 {
    X86K_OTHER, X86K_MOV, X86K_MOVSX, X86K_MOVZX, X86K_LEA, X86K_ADD, X86K_SUB, X86K_AND, X86K_OR, X86K_XOR,
    X86K_CMP, X86K_TEST, X86K_PUSH, X86K_POP, X86K_CALL, X86K_JMP, X86K_RET, X86K_JCC, X86K_INC, X86K_DEC,
    X86K_SHL, X86K_ENTER, X86K_LEAVE, X86K_NOP, X86K_PUSHA, X86K_POPA, X86K_PUSHF, X86K_POPF, X86K_XCHG,
    X86K_INT3, X86K_CDQE /* cbw / cwde / cdqe: sign-extends rax in place */,
};

// Condition of an X86K_JCC (only the unsigned / equality forms used by switch guards are named).
enum X86Cond : u8 { XCC_OTHER, XCC_A, XCC_AE, XCC_B, XCC_BE, XCC_E, XCC_NE, XCC_G, XCC_GE, XCC_L, XCC_LE };

struct X86Ins {
    u8 len;
    u8 kind;                // X86Kind
    u8 cond;                // X86Cond for X86K_JCC
    u8 op_count;            // visible operands first, then hidden ones
    u8 visible;             // visible operand count
    u8 op_size;             // operand size in bytes (stack width for push / pop)
    u16 mnemonic;           // ZydisMnemonic (for printing / rare checks)
    X86Op ops[6];
};

// Full decode of the instruction at `va` (`code` points at it, `avail` bytes readable). False when it doesn't decode.
bool x86_decode_ops(Arch arch, const u8* code, u32 avail, u64 va, X86Ins* out);

// Image-backed convenience: decodes at `rva` (bounds-checked).
bool x86_decode_at(const Image* img, Rva rva, X86Ins* out);

// The operand writes this GPR (explicitly or as a hidden operand).
bool x86_writes_gpr(const X86Ins* in, u8 gpr);

// Cheap byte-level screen of a decoded instruction (`avail` = its length): false when the instruction certainly neither addresses memory through rsp / rbp
// nor reads / writes rsp / rbp (or the stack implicitly) and isn't `mov reg, imm`. Conservative: true when unsure.
bool x86_may_use_stack(Arch arch, const u8* code, u32 avail);

// Instructions that practically never occur in compiled user-mode code (I/O, segment loads, BCD, far control
// transfers, privileged ones): decoding them suggests data, not code (gap analysis).
bool x86_is_unusual(u16 mnemonic);
