#pragma once
// Internal to ir/ and decomp/: a function's instructions decoded with full operands, plus the per-block facts the
// lifter needs before it can emit anything — which flags are live (lazy flags) and the abstract stack state
// (stack pointer delta, frame registers, x87 TOP) at each block entry.
#include "decomp/decomp.h"
#include <Zydis.h>

enum FlagBits : u8 { FB_CF = 1, FB_PF = 2, FB_ZF = 4, FB_SF = 8, FB_OF = 16, FB_ALL = 31 };

struct DInsn {
    ZydisDecodedInstruction in;
    ZydisDecodedOperand op[ZYDIS_MAX_OPERAND_COUNT];
    Rva rva;
    u8 ok;                          // decoded
    u8 fl_read, fl_write;           // FlagBits
    u8 live_after;                  // flags read later before being overwritten
    u8 flow;                        // InsnFlow from the analysis table
    Rva target;                     // analysis target (branch / call / memory slot)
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

struct FuncCode {
    u32 func;
    u32 first_block, nblocks;       // analysis block range
    DInsn* insns; u32 count;        // block by block, in analysis order
    u32* blk_insn;                  // first DInsn of each local block (nblocks + 1 entries)
    Track* entry;                   // abstract state at each block entry
    u32 conflicts;                  // joins with different stack deltas
    u32 bad_rets;                   // returns with a stack delta != 0
    bool unknown_pops_zero;         // x86: assume unknown callees pop nothing (second attempt)
    Rva zone_site[SP_ZONE_MAX];     // dynamic stack allocation sites, zone i + 1 (address order)
    u32 nzones;
};

// Decodes function `func` of the analysis into `c` (memory from dc->arena) and runs flag liveness + stack tracking.
bool code_load(Decompiler* dc, u32 func, FuncCode* c);
// The root decompiler's cache of loaded functions (decomp_free).
void code_cache_free(struct DcCodeCache* cc);

// Abstract interpretation of one instruction; `next` is the following instruction in the block (or null).
void track_insn(Decompiler* dc, const FuncCode* c, Track* t, const DInsn* d, const DInsn* next);

// Zone (1..SP_ZONE_MAX) the instruction moves the stack pointer into when it is a dynamic stack allocation in state
// `t`, else 0. The allocated size is then in operand 1 (`sub rsp, reg`) or eax (x86 `call __alloca_probe`).
u32 track_dyn_alloc(Decompiler* dc, const FuncCode* c, const Track* t, const DInsn* d);

// x86: bytes the callee of a call pops (stdcall); 0 on x64.
i32 track_call_pop(Decompiler* dc, const FuncCode* c, const Track* t, const DInsn* d, const DInsn* next);
// Call returns its value on the x87 stack (looks at the following instructions of the block).
bool track_call_returns_x87(Decompiler* dc, const DInsn* d, const DInsn* rest, u32 rest_count);

// GPR number (0..15) of a register operand, its size and byte offset (ah = offset 1); -1 when not a GPR.
int gpr_of(ZydisRegister r, u32* size, u32* off);
// Call target classification.
// CALLEE_GUARD_CHECK: `call [__guard_check_icall_fptr]` (CFG validates the target in ecx / rcx: no effect on the C);
// CALLEE_GUARD_DISPATCH: `call [__guard_dispatch_icall_fptr]`, an indirect call of the target in rax.
enum CalleeKind : u8 { CALLEE_UNKNOWN, CALLEE_FUNC, CALLEE_IMPORT, CALLEE_CHKSTK, CALLEE_COOKIE, CALLEE_GUARD_CHECK, CALLEE_GUARD_DISPATCH };
u8 callee_of(Decompiler* dc, const DInsn* d, u32* func, const Import** imp);
// Distinct branch / call targets that look like __security_check_cookie, at most 2. callee_of takes the first one it
// meets as the cookie check: with one candidate, which function is decompiled first doesn't matter.
u32 code_cookie_candidates(const Analysis* a);
const Import* import_at(const Program* p, Rva slot);
bool is_x87_push(ZydisMnemonic m);
int x87_pops(ZydisMnemonic m);
const ZydisDecoder* decoder_for(Arch arch);
