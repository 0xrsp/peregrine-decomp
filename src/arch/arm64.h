#pragma once
// Pure-POD AArch64 (ARM64) instruction representation and decode/format API.
// All VIXL headers stay strictly inside src/arch/arm64.cpp so nothing outside src/arch/ depends on VIXL.
#include "arch/x86.h"
#include "fmt/image.h"

// ARM64 condition codes (matches architectural 4-bit encoding).
enum Arm64Cond : u8 {
    A64C_EQ = 0, A64C_NE = 1, A64C_CS = 2, A64C_CC = 3,
    A64C_MI = 4, A64C_PL = 5, A64C_VS = 6, A64C_VC = 7,
    A64C_HI = 8, A64C_LS = 9, A64C_GE = 10, A64C_LT = 11,
    A64C_GT = 12, A64C_LE = 13, A64C_AL = 14, A64C_NV = 15,
};

// Compact AArch64 mnemonic enum (fits in Insn.mnemonic u16).
enum Arm64Op : u16 {
    A64_INVALID = 0,
    A64_UNKNOWN,                // valid AArch64 encoding without a dedicated op (falls back to VIXL text / intrinsic)
    // Branches & system control
    A64_B, A64_BL, A64_B_COND, A64_CBZ, A64_CBNZ, A64_TBZ, A64_TBNZ,
    A64_BR, A64_BLR, A64_RET, A64_ERET,
    A64_BRAA, A64_BRAB, A64_BLRAA, A64_BLRAB, A64_RETAA, A64_RETAB,
    A64_SVC, A64_HVC, A64_SMC, A64_BRK, A64_HLT, A64_UDF,
    A64_NOP, A64_HINT, A64_BTI, A64_PACIASP, A64_PACIBSP, A64_AUTIASP, A64_AUTIBSP, A64_XPACI, A64_XPACD,
    A64_DMB, A64_DSB, A64_ISB, A64_CLREX, A64_MRS, A64_MSR, A64_SYS,
    // PC-relative & moves
    A64_ADR, A64_ADRP,
    A64_MOV, A64_MOVZ, A64_MOVN, A64_MOVK,
    // Arithmetic & compare
    A64_ADD, A64_ADDS, A64_SUB, A64_SUBS, A64_ADC, A64_ADCS, A64_SBC, A64_SBCS,
    A64_CMP, A64_CMN, A64_NEG, A64_NEGS, A64_NGC,
    A64_MUL, A64_MADD, A64_MSUB, A64_MNEG,
    A64_SMULL, A64_SMADDL, A64_SMSUBL, A64_SMULH,
    A64_UMULL, A64_UMADDL, A64_UMSUBL, A64_UMULH,
    A64_SDIV, A64_UDIV,
    // Logical & bitfield & shifts
    A64_AND, A64_ANDS, A64_ORR, A64_ORN, A64_EOR, A64_EON, A64_BIC, A64_BICS, A64_TST, A64_MVN,
    A64_LSL, A64_LSR, A64_ASR, A64_ROR, A64_EXTR,
    A64_BFM, A64_SBFM, A64_UBFM,
    A64_UBFX, A64_SBFX, A64_BFI, A64_BFXIL,
    A64_SXTB, A64_SXTH, A64_SXTW, A64_UXTB, A64_UXTH,
    A64_CLZ, A64_CLS, A64_RBIT, A64_REV, A64_REV16, A64_REV32,
    // Conditional select / compare
    A64_CSEL, A64_CSINC, A64_CSINV, A64_CSNEG, A64_CSET, A64_CSETM, A64_CINC, A64_CINV, A64_CNEG,
    A64_CCMP, A64_CCMN,
    // Loads & stores
    A64_LDR, A64_LDRB, A64_LDRH, A64_LDRSB, A64_LDRSH, A64_LDRSW,
    A64_LDUR, A64_LDURB, A64_LDURH, A64_LDURSB, A64_LDURSH, A64_LDURSW,
    A64_STR, A64_STRB, A64_STRH, A64_STUR, A64_STURB, A64_STURH,
    A64_LDP, A64_LDPSW, A64_LDNP, A64_STP, A64_STNP,
    A64_LDAR, A64_LDARB, A64_LDARH, A64_LDAXR, A64_LDAXRB, A64_LDAXRH, A64_LDXR, A64_LDXRB, A64_LDXRH,
    A64_STLR, A64_STLRB, A64_STLRH, A64_STLXR, A64_STLXRB, A64_STLXRH, A64_STXR, A64_STXRB, A64_STXRH,
    A64_PRFM,
    // LSE atomics
    A64_CAS, A64_CASB, A64_CASH, A64_CASP,
    A64_SWP, A64_SWPB, A64_SWPH,
    A64_LDADD, A64_LDADDB, A64_LDADDH,
    A64_LDCLR, A64_LDEOR, A64_LDSET, A64_LDSMAX, A64_LDSMIN, A64_LDUMAX, A64_LDUMIN,
    // Scalar FP
    A64_FMOV, A64_FADD, A64_FSUB, A64_FMUL, A64_FDIV, A64_FNEG, A64_FABS, A64_FSQRT,
    A64_FMAX, A64_FMIN, A64_FMAXNM, A64_FMINNM, A64_FMADD, A64_FMSUB, A64_FNMADD, A64_FNMSUB,
    A64_FCMP, A64_FCMPE, A64_FCCMP, A64_FCCMPE, A64_FCSEL,
    A64_FCVT, A64_FCVTZS, A64_FCVTZU, A64_FCVTNS, A64_FCVTNU, A64_FCVTMS, A64_FCVTPS, A64_FCVTAS,
    A64_SCVTF, A64_UCVTF,
    A64_FRINTN, A64_FRINTP, A64_FRINTM, A64_FRINTZ, A64_FRINTA, A64_FRINTX, A64_FRINTI,
    // NEON / SIMD (generic bucket + common ops)
    A64_SIMD,
    A64_COUNT
};

enum Arm64RegClass : u8 {
    A64R_NONE = 0,
    A64R_X,         // X0..X30, 31 = XZR
    A64R_W,         // W0..W30, 31 = WZR
    A64R_SP,        // SP (num = 31)
    A64R_WSP,       // WSP (num = 31)
    A64R_B,         // B0..B31 (8-bit FP/SIMD)
    A64R_H,         // H0..H31 (16-bit FP/SIMD)
    A64R_S,         // S0..S31 (32-bit FP/SIMD)
    A64R_D,         // D0..D31 (64-bit FP/SIMD)
    A64R_Q,         // Q0..Q31 (128-bit FP/SIMD)
    A64R_V,         // V0..V31 (vector register)
    A64R_SYS,       // system register encoding in imm
};

enum Arm64ShiftKind : u8 {
    A64SH_NONE = 0, A64SH_LSL, A64SH_LSR, A64SH_ASR, A64SH_ROR,
    A64SH_UXTB, A64SH_UXTH, A64SH_UXTW, A64SH_UXTX,
    A64SH_SXTB, A64SH_SXTH, A64SH_SXTW, A64SH_SXTX,
};

enum Arm64AddrMode : u8 {
    A64M_OFFSET = 0,    // [base, #disp] or [base, idx, ext/sh]
    A64M_PRE,           // [base, #disp]!
    A64M_POST,          // [base], #disp
    A64M_LITERAL,       // PC-relative literal (disp = target VA)
};

enum Arm64OpndKind : u8 {
    A64O_NONE = 0,
    A64O_REG,
    A64O_IMM,           // integer immediate (signed/unsigned 64-bit in `imm`)
    A64O_FIMM,          // floating-point immediate (bit-cast f64 in `imm`)
    A64O_MEM,           // [reg + idx/disp]
    A64O_ADDR,          // PC-relative VA (B/BL/ADR/ADRP/CBZ/TBZ/LDR literal)
    A64O_COND,          // condition code operand (CSEL/CCMP)
    A64O_SYSREG,        // system register ID in `imm`
};

struct Arm64Operand {
    u8 kind;            // Arm64OpndKind
    u8 reg_class;       // Arm64RegClass (for REG, or base class for MEM)
    u8 reg;             // 0..31 (31 = ZR or SP depending on reg_class)
    u8 idx_reg;         // MEM register index (0..31), or 0xFF if none
    u8 idx_class;       // Arm64RegClass of idx_reg (X or W)
    u8 shift;           // Arm64ShiftKind
    u8 shift_amt;       // 0..63
    u8 addr_mode;       // Arm64AddrMode (for MEM)
    i64 imm;            // IMM, FIMM bits, MEM disp, ADDR target VA, SYSREG id, COND
};

struct Arm64Insn {
    u32 raw;            // 32-bit instruction word
    u16 op;             // Arm64Op
    u8 flow;            // InsnFlow
    u8 cond;            // Arm64Cond (A64C_AL when unconditional)
    u8 setflags;        // 1 if instruction updates NZCV
    u8 size;            // primary operand byte width (1, 2, 4, 8, 16)
    u8 nops;            // 0..5
    u8 mem_access;      // MemAccess (MEM_NONE / READ / WRITE / OFFSET)
    u8 mem_size;        // bytes transferred by load/store (0 if non-memory)
    u8 is_fp;           // 1 if scalar FP
    u8 is_vec;          // 1 if SIMD/NEON
    u8 _pad;
    u64 target;         // resolved PC-relative target VA, or ~0ull if none
    Arm64Operand ops[5];
};

// Fast decode producing Peregrine's compact 16-byte Insn. Returns 4 on valid A64 instruction, 0 on invalid.
u32 arm64_decode(const u8* code, u32 avail, u64 base, Rva rva, Insn* out);
// Full structured decode into POD Arm64Insn (stack-allocated, zero heap allocations). Returns 4 or 0.
u32 arm64_decode_full(const u8* code, u32 avail, u64 va, Arm64Insn* out);
// Formats one A64 instruction at `va` (with optional symbolization). Returns 4 (or 0 on invalid).
u32 arm64_format(const u8* code, u32 avail, u64 va, char* buf, u32 cap, SymbolizeFn sym, void* user);
const char* arm64_mnemonic_name(u16 op);
u8 arm64_mem_access(const u8* code, u32 avail);
u32 arm64_imm_values(const u8* code, u32 avail, u64* out, u32 max);
bool arm64_is_nop_padding(const u8* code, u32 avail);
bool arm64_is_trap_padding(const u8* code, u32 avail);
