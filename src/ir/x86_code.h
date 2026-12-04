#pragma once
// Internal to ir/ and decomp/: a function's instructions decoded with full operands, plus the per-block facts the
// lifter needs before it can emit anything — which flags are live (lazy flags) and the abstract stack state
// (stack pointer delta, frame registers, x87 TOP) at each block entry.
#include "decomp/decomp.h"
#include <Zydis.h>

enum FlagBits : u8 { FB_CF = 1, FB_PF = 2, FB_ZF = 4, FB_SF = 8, FB_OF = 16, FB_ALL = 31 };

// The parts of a Zydis operand the decompiler reads, same field names (24 bytes instead of 80). Enum bit-fields keep the
// Zydis types: the values fit in 16 bits.
struct XOp {
    ZydisOperandType type : 8;
    ZydisOperandVisibility visibility : 8;
    u8 actions;                     // ZydisOperandActions
    u16 size;                       // bits
    union {
        struct { ZydisRegister value : 16; } reg;
        struct {
            ZydisMemoryOperandType type : 8;
            u8 scale;
            ZydisRegister segment : 16;
            ZydisRegister base : 16;
            ZydisRegister index : 16;
            struct { i64 value; } disp;
        } mem;
        struct {
            u8 is_signed;
            union { u64 u; i64 s; } value;
        } imm;
    };
};

// The parts of a ZydisDecodedInstruction the decompiler reads, same field names.
struct XIn {
    ZydisMnemonic mnemonic : 16;
    ZydisInstructionEncoding encoding : 8;
    ZydisMachineMode machine_mode : 8;
    struct { ZydisInstructionCategory category : 16; ZydisISAExt isa_ext : 16; } meta;
    u64 attributes;                 // ZydisInstructionAttributes
    u8 length, operand_width, stack_width, operand_count, operand_count_visible;
};

enum TrackKind : u8 { TRK_KILL, TRK_FULL };    // track_step: only `kill` registers become unknown / track_insn

struct DInsn {
    XIn in;
    const XOp* op;                  // in.operand_count operands, at least 3 readable (zeroed past the count)
    Rva rva;
    Rva target;                     // analysis target (branch / call / memory slot)
    u8 ok;                          // decoded
    u8 fl_read, fl_write;           // FlagBits
    u8 live_after;                  // flags read later before being overwritten
    u8 flow;                        // InsnFlow from the analysis table
    u8 trk;                         // TrackKind
    i8 ftop;                        // TRK_KILL: x87 TOP change
    u8 callee;                      // callee_of result without the cookie check (CALLEE_*; 0xFF = not looked up yet)
    u16 kill;                       // TRK_KILL: GPRs the instruction leaves unknown
    u8 cookie_like;                 // callee: the target looks like __security_check_cookie
    u32 cfunc;                      // callee: CALLEE_FUNC's function, or the import index
    u64 wr;                         // registers written, any width (bits 0..47: GPRs, vector registers)
    u64 use, def;                   // registers read / written whole, ignoring calls and jumps (calls.cpp use_def)
};

// Compiler intrinsic name (immintrin.h / intrin.h) of an instruction without a C form, nullptr if it has none
// (intrin_names.cpp). The result is a static string or `buf`.
const char* x86_intrin_name(const DInsn* d, char* buf, u32 cap);

enum AbsKind : u8 { AV_UNK, AV_SP, AV_CONST };
struct AbsVal {
    i64 v;                          // AV_SP: offset from the entry stack pointer; AV_CONST: value
    u8 kind;
};

struct Track {
    AbsVal r[16];                   // GPRs
    i32 pushed;                     // bytes pushed since the last call in this block (x86 stdcall heuristic)
    i8 ftop;                        // x87 TOP relative to the entry
    u8 valid;
};

struct CodeSaves {                  // callee-saved register save slots (lift.cpp find_saves)
    u32 n;
    i32 off[32];
    Rva rva[32];                    // the pushes storing them (RVA_NONE: a store)
};

struct FuncCode {
    u32 func;
    u32 first_block, nblocks;       // analysis block range
    const DInsn* insns; u32 count;  // block by block, in analysis order
    const u32* blk_insn;            // first DInsn of each local block (nblocks + 1 entries)
    Track* entry;                   // abstract state at each block entry
    u32 conflicts;                  // joins with different stack deltas
    u32 bad_rets;                   // returns with a stack delta != 0
    bool unknown_pops_zero;         // x86: assume unknown callees pop nothing (second attempt)
    Rva zone_site[SP_ZONE_MAX];     // dynamic stack allocation sites, zone i + 1 (address order)
    u32 nzones;
    CodeSaves* saves;               // x64: kept with the cached code (lift.cpp), null = compute
    struct CodeEntry* ent;          // the root's cached code this points into (code_release)
};

// Decodes function `func` of the analysis into `c` and runs flag liveness + stack tracking. The instructions come from
// the root decompiler's cache (read-only, valid until code_release), the stack states from dc->arena.
bool code_load(Decompiler* dc, u32 func, FuncCode* c);
void code_release(Decompiler* dc, FuncCode* c);
// The root decompiler's cache of loaded functions (decomp_free).
void code_cache_free(struct DcCodeCache* cc);

// Abstract interpretation of one instruction; `next` is the following instruction in the block (or null).
void track_insn(Decompiler* dc, const FuncCode* c, Track* t, const DInsn* d, const DInsn* next);
inline void track_step(Decompiler* dc, const FuncCode* c, Track* t, const DInsn* d, const DInsn* next) {
    if (d->trk != TRK_KILL) { track_insn(dc, c, t, d, next); return; }
    t->ftop = (i8)(t->ftop + d->ftop);
    for (u32 m = d->kill; m; m &= m - 1) t->r[__builtin_ctz(m)] = AbsVal{ 0, AV_UNK };
}

// Zone (1..SP_ZONE_MAX) the instruction moves the stack pointer into when it is a dynamic stack allocation in state
// `t`, else 0. The allocated size is then in operand 1 (`sub rsp, reg`) or eax (x86 `call __alloca_probe`).
u32 track_dyn_alloc(Decompiler* dc, const FuncCode* c, const Track* t, const DInsn* d);

// x86: bytes the callee of a call pops (stdcall); 0 on x64.
i32 track_call_pop(Decompiler* dc, const FuncCode* c, const Track* t, const DInsn* d, const DInsn* next);
// Call returns its value on the x87 stack (looks at the following instructions of the block).
bool track_call_returns_x87(Decompiler* dc, const DInsn* d, const DInsn* rest, u32 rest_count);

// GPR number (0..15) of a register operand, its size, byte offset (ah = offset 1), and summary reg_bit packed into
// one 4-byte record per ZydisRegister (single cache line instead of 4 separate arrays).
struct GprInfoEntry {
    i8 id;
    u8 size;
    u8 off;
    i8 rbit;
};
struct GprInfo {
    GprInfoEntry e[ZYDIS_REGISTER_MAX_VALUE + 1];
};
extern const GprInfo g_gpr_info;
inline int gpr_of(ZydisRegister r, u32* size, u32* off) {
    if ((u32)r > ZYDIS_REGISTER_MAX_VALUE) { *off = 0; return -1; }
    const GprInfoEntry e = g_gpr_info.e[r];
    *off = e.off;
    if (e.id >= 0) *size = e.size;
    return e.id;
}
// Bit for a register in the summary masks: GPR 0..15, vector 16..47; -1 for anything else.
inline int reg_bit(ZydisRegister r) { return (u32)r <= ZYDIS_REGISTER_MAX_VALUE ? g_gpr_info.e[r].rbit : -1; }
// Call target classification.
// CALLEE_GUARD_CHECK: `call [__guard_check_icall_fptr]` (CFG validates the target in ecx / rcx: no effect on the C);
// CALLEE_GUARD_DISPATCH: `call [__guard_dispatch_icall_fptr]`, an indirect call of the target in rax.
enum CalleeKind : u8 {
    CALLEE_UNKNOWN, CALLEE_FUNC, CALLEE_IMPORT, CALLEE_CHKSTK, CALLEE_COOKIE,
    CALLEE_GUARD_CHECK, CALLEE_GUARD_DISPATCH,
    CALLEE_SEH_PROLOG, CALLEE_SEH_EPILOG,
};
u8 callee_of(Decompiler* dc, const DInsn* d, u32* func, const Import** imp);
// Distinct branch / call targets that look like __security_check_cookie, at most 2. callee_of takes the first one it
// meets as the cookie check: with one candidate, which function is decompiled first doesn't matter.
u32 code_cookie_candidates(const Analysis* a);
// The result does not depend on the register's old value: `xor r, r`, `or r, -1`, `and r, 0`.
bool zero_idiom(const DInsn& d);
// The import whose IAT slot is `slot` (first one), null if none.
const Import* import_at(Decompiler* dc, Rva slot);
// True when [rva, rva + size) overlaps any 8-byte import IAT slot (O(1) outside the IAT span, binary search inside).
bool import_overlaps(Decompiler* dc, Rva rva, u32 size);
bool is_x87_push(ZydisMnemonic m);
int x87_pops(ZydisMnemonic m);
const ZydisDecoder* decoder_for(Arch arch);
