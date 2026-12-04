#pragma once
// Internal to ir/ and decomp/: ARM32 (A32) and Thumb / Thumb-2 (T16/T32) function decoding with per-block ISA
// lookup (`an_isa_at`), Thumb IT predicate tracking, lazy-flag liveness, abstract stack / FP / constant tracking
// (`SP`, `R11`/`R7`, `MOVW`/`MOVT`, PC-relative literal pools), callee-saved spill detection, and callee summaries.
#include "arch/arm32.h"
#include "decomp/decomp.h"

enum Arm32FlagBits : u8 {
    A32F_N = 1,
    A32F_Z = 2,
    A32F_C = 4,
    A32F_V = 8,
    A32F_ALL = 15,
};

enum Arm32AbsKind : u8 {
    A32V_UNK = 0,
    A32V_SP,        // offset relative to entry SP (`v` = delta in bytes)
    A32V_CONST,     // known 32-bit constant / VA (`v` = zero-extended u32)
    A32V_MOVW,      // low 16 bits established by MOVW (`v` = imm16, awaiting optional MOVT)
};

struct Arm32AbsVal {
    i64 v;
    u8 kind;        // Arm32AbsKind
};

struct Arm32Track {
    Arm32AbsVal r[16];  // GPRs R0..R15 (R13 = SP, R11 = ARM FP, R7 = Thumb FP)
    u8 it_state;        // active Thumb IT block state
    u8 valid;
};

struct Arm32DInsn {
    Arm32Insn in;
    Rva rva;
    Rva target;         // analysis target (includes arm_pcrel resolved targets, branch/call/literal/table)
    u8 ok;
    u8 flow;            // InsnFlow from Analysis.insns
    u8 isa;             // ISA_ARM32 or ISA_THUMB
    u8 fl_read;         // Arm32FlagBits
    u8 fl_write;        // Arm32FlagBits
    u8 live_after;      // Arm32FlagBits read later before overwrite
    u64 use;            // Arm32AbiReg bits (0..15 GPR, 16..47 D0..D31) read
    u64 def;            // Arm32AbiReg bits unconditionally written whole
    u64 wr;             // Arm32AbiReg bits possibly written
};

struct Arm32Save {
    u32 n;
    i32 off[48];        // entry-SP relative stack offset of callee-saved spill
    u8 reg[48];         // Arm32AbiReg (0..15 GPR, 16..47 D0..D31)
    u8 size[48];        // byte width (4 for GPR, 8 for D-reg)
    u16 saved_gprs;     // bitmask of saved GPRs (R0..R15)
    u32 saved_dregs;    // bitmask of saved D0..D31
};

struct Arm32FuncCode {
    u32 func;
    u32 first_block, nblocks;
    Arm32DInsn* insns;  // arena-allocated, block by block in analysis order
    u32 count;
    u32* blk_insn;      // nblocks + 1 indices into `insns`
    Arm32Track* entry;  // abstract state at each local block entry
    u8* blk_fp_flags;   // 1 if APSR flags at block entry came from VFP VCMP+VMRS
    Arm32Save saves;
    u32 conflicts;      // CFG joins with differing SP deltas
    u32 bad_rets;       // returns with SP delta != 0
};

// Decodes `func` (pure ARM32, pure Thumb-2, or mixed interworking) into `dc->arena`, computes flag liveness,
// abstract stack / constant / FP states per block, and prologue/epilogue callee-saved register save slots.
bool arm32_code_load(Decompiler* dc, u32 func, Arm32FuncCode* c);

// Steps abstract state `t` across one decoded ARM32/Thumb-2 instruction `d`.
void arm32_track_step(const Decompiler* dc, Arm32Track* t, const Arm32DInsn* d);

// Detects prologue/epilogue callee-saved spills (PUSH/STM/STR/VPUSH/VSTR) for `c`.
void arm32_find_saves(const Decompiler* dc, const Arm32FuncCode* c, Arm32Save* out);

bool arm32_is_save_slot(const Arm32Save* s, i64 off, u8 reg, u8 size);
bool arm32_is_save_offset(const Arm32Save* s, i64 off);

// Computes callee summary for ARM32 / Thumb-2 function `func` (dispatched from calls.cpp).
void arm32_summarize(Decompiler* d, u32 func, FuncSummary* out);
