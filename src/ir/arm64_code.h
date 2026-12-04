#pragma once
// Internal to ir/ and decomp/: ARM64 (AArch64) per-function decoded instructions, lazy NZCV flag liveness,
// abstract SP / FP (X29) / ADRP / constant tracking, callee-saved spill detection, and callee summarizer.
// Pure POD C-style header: no VIXL or Zydis dependencies.
#include "arch/arm64.h"
#include "decomp/decomp.h"

enum Arm64AbsKind : u8 {
    A64V_UNK = 0,
    A64V_SP,                        // v = byte offset from entry SP (locals < 0, incoming stack args >= 0)
    A64V_CONST,                     // v = known 64-bit constant (MOVZ/MOVN/MOVK/ADR/ADRP+ADD)
    A64V_PAGE,                      // v = 4 KiB page VA from ADRP
};

struct Arm64AbsVal {
    i64 v;
    u8 kind;                        // Arm64AbsKind
};

struct Arm64Track {
    Arm64AbsVal r[31];              // X0..X30 (r[29] = X29/FP, r[30] = X30/LR)
    i64 sp_delta;                   // SP relative to entry SP (= 0 at entry)
    i64 fp_delta;                   // X29 relative to entry SP when fp_known != 0
    u64 adrp_page[31];              // ADRP page VA for X0..X30 when adrp_valid[k] != 0
    u8 adrp_valid[31];              // 1 if r[k].kind == A64V_PAGE
    u8 sp_known;                    // 1 if sp_delta is known
    u8 fp_known;                    // 1 if X29 holds a known SP-relative offset
    u8 valid;                       // 1 if block is reachable in forward tracking
};

enum Arm64CalleeKind : u8 {
    A64_CALLEE_UNKNOWN = 0,
    A64_CALLEE_FUNC,
    A64_CALLEE_IMPORT,
    A64_CALLEE_CHKSTK,
    A64_CALLEE_COOKIE,
};

struct Arm64DInsn {
    Arm64Insn in;
    Rva rva;
    Rva target;                     // analysis target (branch / call / arm_pcrel resolved VA -> RVA)
    u8 ok;                          // 1 if decoded validly
    u8 flow;                        // InsnFlow from analysis table
    u8 fl_read;                     // 1 if instruction reads NZCV
    u8 fl_write;                    // 1 if instruction writes/clobbers NZCV
    u8 fl_live_after;               // 1 if NZCV is read later before overwrite
    u8 callee;                      // cached Arm64CalleeKind (0xFF = unresolved)
    u32 cfunc;                      // callee function index (FUNC) or import index (IMPORT)
    u64 use;                        // PIR reg bits (0..63) read by instruction (ignoring calls/jumps)
    u64 def;                        // PIR reg bits (0..63) overwritten whole by instruction
    u64 wr;                         // PIR reg bits (0..63) written at any width
};

struct Arm64SaveSlot {
    i32 off;                        // entry-SP-relative frame offset (< 0)
    u8 reg;                         // Arm64AbiReg (19..30 = X19..X30, 39..46 = D8..D15)
    u8 size;                        // byte size (8 or 16)
};

struct Arm64SaveOp {
    Rva rva;                        // instruction RVA
    i32 off;                        // stack slot offset
    u8 reg;                         // Arm64AbiReg
};

struct Arm64Save {
    Arm64SaveSlot slots[48];
    u32 nslots;
    Arm64SaveOp saves[64];
    u32 nsaves;
    Arm64SaveOp restores[128];
    u32 nrestores;
};

struct Arm64Code {
    u32 func;
    u32 first_block, nblocks;
    Arm64DInsn* insns;              // arena-allocated (dc->arena)
    u32 count;
    u32* blk_insn;                  // nblocks + 1 entries (dc->arena)
    Arm64Track* entry;              // nblocks entries (dc->arena)
    u32 conflicts;                  // CFG joins with conflicting SP deltas
    u32 bad_rets;                   // returns with SP delta != 0
    Arm64Save saves;                // detected callee-saved spills & restores
};

// ---- register helpers ----

// PIR register id for an ARM64 operand: 0..30 = X0..X30, 31..62 = V0..V31, 63 = SP, -1 for ZR/none/sys.
inline int arm64_opnd_reg(const Arm64Operand& o) {
    if (o.kind != A64O_REG) return -1;
    switch (o.reg_class) {
        case A64R_X: case A64R_W:
            return o.reg < 31 ? (int)o.reg : -1;
        case A64R_SP: case A64R_WSP:
            return A64_SP;
        case A64R_B: case A64R_H: case A64R_S: case A64R_D: case A64R_Q: case A64R_V:
            return o.reg < 32 ? (int)(A64_V0 + o.reg) : -1;
        default:
            return -1;
    }
}

inline bool arm64_opnd_is_zr(const Arm64Operand& o) {
    return o.kind == A64O_REG && (o.reg_class == A64R_X || o.reg_class == A64R_W) && o.reg == 31;
}

inline bool arm64_opnd_is_sp(const Arm64Operand& o) {
    return o.kind == A64O_REG && (o.reg_class == A64R_SP || o.reg_class == A64R_WSP);
}

inline u8 arm64_reg_width(u8 reg_class) {
    switch (reg_class) {
        case A64R_B: return 1;
        case A64R_H: return 2;
        case A64R_W: case A64R_WSP: case A64R_S: return 4;
        case A64R_X: case A64R_SP: case A64R_D: return 8;
        case A64R_Q: case A64R_V: return 16;
        default: return 0;
    }
}

inline bool arm64_is_fp_class(u8 reg_class) {
    return reg_class >= A64R_B && reg_class <= A64R_V;
}

// Callee-saved registers in AAPCS64 / Win64 ARM64 / Darwin ARM64: X19..X30 (incl. FP/LR) and D8..D15.
inline bool arm64_is_callee_saved(u8 reg) {
    return (reg >= A64_X19 && reg <= A64_LR) || (reg >= A64_V0 + 8 && reg <= A64_V0 + 15);
}

// ---- API ----

// Decodes function `func` into `c` (allocating arrays from dc->arena) and runs NZCV liveness,
// SP/FP/ADRP forward tracking, and callee-saved register spill detection.
bool arm64_code_load(Decompiler* dc, u32 func, Arm64Code* c);

// Abstract interpretation of one ARM64 instruction on `t`.
void arm64_track_step(Decompiler* dc, const Arm64Code* c, Arm64Track* t, const Arm64DInsn* d);

// Classifies a call or tail-branch instruction's target (Arm64CalleeKind).
u8 arm64_callee_of(Decompiler* dc, const Arm64DInsn* d, u32* func, const Import** imp);

// Finds the import entry whose IAT/GOT slot is `slot`, or nullptr if none.
const Import* arm64_import_at(const Analysis* a, Rva slot);

// Queries whether the store / load of `(off, reg)` at `rva` is a prologue save / epilogue restore.
bool arm64_is_save_op(const Arm64Save* sv, Rva rva, i64 off, u8 reg);
bool arm64_is_restore_op(const Arm64Save* sv, Rva rva, i64 off, u8 reg);

// Callee summarizer for ARM64 functions (called by calls.cpp decomp_summary).
void arm64_summarize(Decompiler* d, u32 func, FuncSummary* out);
