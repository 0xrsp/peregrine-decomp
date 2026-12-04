#pragma once
// Pure-POD ARM32 (A32) and Thumb / Thumb-2 (T16/T32) instruction representation and decode/format API.
// All VIXL headers stay strictly inside src/arch/arm32.cpp so nothing outside src/arch/ depends on VIXL.
#include "arch/x86.h"
#include "fmt/image.h"

// ARM32 / Thumb condition codes (matches architectural 4-bit encoding).
enum Arm32Cond : u8 {
    A32C_EQ = 0, A32C_NE = 1, A32C_CS = 2, A32C_CC = 3,
    A32C_MI = 4, A32C_PL = 5, A32C_VS = 6, A32C_VC = 7,
    A32C_HI = 8, A32C_LS = 9, A32C_GE = 10, A32C_LT = 11,
    A32C_GT = 12, A32C_LE = 13, A32C_AL = 14, A32C_NV = 15,
};

// Compact ARM32 / Thumb-2 mnemonic enum (fits in Insn.mnemonic u16).
enum Arm32Op : u16 {
    A32_INVALID = 0,
    A32_UNKNOWN,                // valid A32/T32 encoding without dedicated op
    // Branches & control
    A32_B, A32_BL, A32_BLX, A32_BX, A32_BXJ,
    A32_CBZ, A32_CBNZ, A32_TBB, A32_TBH, A32_IT,
    A32_SVC, A32_BKPT, A32_UDF, A32_HLT,
    A32_NOP, A32_HINT, A32_DMB, A32_DSB, A32_ISB, A32_CLREX, A32_MRS, A32_MSR,
    // PC-relative & moves
    A32_ADR, A32_MOV, A32_MOVW, A32_MOVT, A32_MVN,
    // Arithmetic & compare
    A32_ADD, A32_ADC, A32_SUB, A32_SBC, A32_RSB, A32_RSC,
    A32_CMP, A32_CMN, A32_TST, A32_TEQ,
    A32_MUL, A32_MLA, A32_MLS, A32_SMULL, A32_UMULL, A32_SMLAL, A32_UMLAL,
    A32_SDIV, A32_UDIV,
    // Logical, shift, bitfield, extend
    A32_AND, A32_ORR, A32_ORN, A32_EOR, A32_BIC,
    A32_LSL, A32_LSR, A32_ASR, A32_ROR, A32_RRX,
    A32_UBFX, A32_SBFX, A32_BFI, A32_BFC,
    A32_SXTB, A32_SXTH, A32_UXTB, A32_UXTH, A32_SXTB16, A32_UXTB16,
    A32_CLZ, A32_RBIT, A32_REV, A32_REV16, A32_REVSH,
    // Loads & stores
    A32_LDR, A32_LDRB, A32_LDRH, A32_LDRSB, A32_LDRSH, A32_LDRD,
    A32_STR, A32_STRB, A32_STRH, A32_STRD,
    A32_LDM, A32_STM, A32_PUSH, A32_POP,
    A32_LDREX, A32_LDREXB, A32_LDREXH, A32_LDREXD,
    A32_STREX, A32_STREXB, A32_STREXH, A32_STREXD,
    A32_PLD,
    // VFP / NEON
    A32_VMOV, A32_VLDR, A32_VSTR, A32_VPUSH, A32_VPOP, A32_VLDM, A32_VSTM,
    A32_VADD, A32_VSUB, A32_VMUL, A32_VDIV, A32_VNEG, A32_VABS, A32_VSQRT, A32_VMLA, A32_VMLS,
    A32_VCMP, A32_VCMPE, A32_VMRS, A32_VCVT,
    A32_SIMD,
    A32_COUNT
};

enum Arm32RegClass : u8 {
    A32R_NONE = 0,
    A32R_GPR,       // R0..R15 (11=FP, 12=IP, 13=SP, 14=LR, 15=PC)
    A32R_S,         // S0..S31 (32-bit VFP)
    A32R_D,         // D0..D31 (64-bit VFP/NEON)
    A32R_Q,         // Q0..Q15 (128-bit NEON)
    A32R_SYS,       // CPSR / APSR / FPSCR
};

enum Arm32ShiftKind : u8 {
    A32SH_NONE = 0, A32SH_LSL, A32SH_LSR, A32SH_ASR, A32SH_ROR, A32SH_RRX,
};

enum Arm32AddrMode : u8 {
    A32M_OFFSET = 0,    // [Rn, #disp] or [Rn, +/-Rm, sh]
    A32M_PRE,           // [Rn, #disp]!
    A32M_POST,          // [Rn], #disp
    A32M_LITERAL,       // [pc, #disp] (disp = resolved literal VA)
    A32M_IA, A32M_IB, A32M_DA, A32M_DB, // LDM/STM addressing modes
};

enum Arm32OpndKind : u8 {
    A32O_NONE = 0,
    A32O_REG,
    A32O_IMM,
    A32O_MEM,
    A32O_ADDR,          // branch / ADR / literal target VA
    A32O_REGLIST,       // 16-bit GPR mask in `imm` (or VFP base reg + count in shift_amt)
};

struct Arm32Operand {
    u8 kind;            // Arm32OpndKind
    u8 reg_class;       // Arm32RegClass
    u8 reg;             // 0..31
    u8 idx_reg;         // MEM index reg (0..15), or 0xFF if none
    u8 shift;           // Arm32ShiftKind
    u8 shift_amt;       // shift amount or VFP reglist count
    u8 addr_mode;       // Arm32AddrMode
    u8 neg_idx;         // 1 if index register is subtracted (`-Rm`)
    i64 imm;            // IMM, MEM disp, ADDR target VA, or 16-bit GPR reglist mask
};

struct Arm32Insn {
    u32 raw;            // 16-bit (zero-extended) or 32-bit instruction encoding
    u16 op;             // Arm32Op
    u8 len;             // 2 or 4 (0 on invalid)
    u8 flow;            // InsnFlow
    u8 cond;            // Arm32Cond (A32C_AL = unconditional; inside IT block holds active predicate)
    u8 setflags;        // 1 if instruction updates APSR flags (S-bit, or Thumb outside IT)
    u8 thumb;           // 1 if decoded as Thumb/Thumb-2, 0 if A32
    u8 target_thumb;    // for direct branch/call: 1 if target executes in Thumb mode, 0 if ARM32
    u8 it_state;        // Thumb IT-block state byte (0 = outside IT; passed in/out by block decoder)
    u8 writeback;       // 1 if base register is updated (`!`)
    u8 nops;            // 0..5
    u8 mem_access;      // MemAccess
    u8 mem_size;        // transfer size in bytes (for single load/store)
    u8 is_fp;           // 1 if VFP scalar FP
    u8 is_vec;          // 1 if NEON vector
    u8 _pad;
    u16 reglist;        // 16-bit GPR mask for LDM/STM/PUSH/POP (0 otherwise)
    u16 _pad2;
    u64 target;         // resolved PC-relative target VA (bit 0 stripped), or ~0ull if none
    Arm32Operand ops[5];
};

// Fast decode producing Peregrine's compact 16-byte Insn.
// `arm32_decode` decodes A32 (len 4); `thumb_decode` decodes T16/T32 (len 2 or 4).
// `it_state` (optional, may be null): tracks Thumb IT block predicate state across sequential instructions in a block.
u32 arm32_decode(const u8* code, u32 avail, u64 base, Rva rva, Insn* out);
u32 thumb_decode(const u8* code, u32 avail, u64 base, Rva rva, Insn* out, u8* it_state = nullptr);

// Full structured decode into POD Arm32Insn. Returns byte length (2 or 4), or 0 on invalid.
u32 arm32_decode_full(const u8* code, u32 avail, u64 va, bool thumb, Arm32Insn* out, u8* it_state = nullptr);

// Formats one A32 or Thumb/Thumb-2 instruction at `va`. Returns byte length (2 or 4), or 0 on invalid.
u32 arm32_format(const u8* code, u32 avail, u64 va, bool thumb, char* buf, u32 cap, SymbolizeFn sym, void* user,
                 u8* it_state = nullptr);

const char* arm32_mnemonic_name(u16 op);
u8 arm32_mem_access(const u8* code, u32 avail, bool thumb);
u32 arm32_imm_values(const u8* code, u32 avail, bool thumb, u64* out, u32 max);
bool arm32_is_nop_padding(const u8* code, u32 avail, bool thumb);
bool arm32_is_trap_padding(const u8* code, u32 avail, bool thumb);
// True if the instruction at `code` is a mode-switching `BLX <label>` (ARM->Thumb or Thumb->ARM).
// Writes target ISA (ISA_ARM32 or ISA_THUMB) to *target_isa when non-null.
bool arm32_branch_target_isa(const u8* code, u32 avail, bool thumb, u8* target_isa);
