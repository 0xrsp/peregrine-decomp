#pragma once
// Bytecode lifting to PIR (docs/MANAGED.md §2.8, T4). One front end per VM ISA (vl_wasm.cpp,
// vl_cil.cpp, ...) registers with VL_LIFTER_REGISTER; the decompiler (decomp/vl_decomp.cpp) dispatches on Func.isa.
// A front end builds pre-SSA PIR for one function:
//   - blocks = the analysis blocks of the function (bytecode CFG from analysis/vm_pass.cpp), same starts, successors
//     from the instruction flow (conditional: taken first);
//   - VM variables (locals, arguments, operand-stack slots that live across blocks) are LS_VAR locations, so SSA,
//     copy propagation and the emitter's variables work unchanged; values inside a block stay temporaries;
//   - memory is the usual LS_MEM chain (wasm linear memory, managed heap through the object ops), calls are P_CALL with
//     exact arguments (no pruning) and P_CALLOUT results, returns are P_RET with 0 / 1 source and PirFunc.ret_kind set;
//   - PirFunc.vm (PirVmInfo) carries parameter count, variable names / types and the wasm memory bias.
#include "ir/pir.h"
#include "decomp/decomp.h"

struct VlLifterDesc {
    u8 isa;                         // Isa
    const char* name;
    // Builds the pre-SSA PIR of analysis function `func` into f (pir_reset already done, f->an / prog / dc / func /
    // arch / ptr / cc set). False: not liftable (f->warn says why).
    bool (*lift)(PirFunc* f, Decompiler* dc, u32 func);
    // Prototype of a function / import slot / method of this ISA (names, sizes, C types), false when unknown.
    bool (*proto)(const Analysis* a, Rva target, DecompProto* out);
    // Object-model passes after SSA + optimization (managed front ends), may be null.
    void (*post_ssa)(PirFunc* f);
    // The module's signatures win over the decompiler's prototype callback (type libraries match C names; managed
    // metadata is exact). False (wasm): DWARF / user prototypes first.
    bool proto_first;
    // Call-site prototype (e.g. generic instantiation at `insn`), optional.
    bool (*call_proto)(const PirFunc* f, Rva insn, DecompProto* out);
};

struct VlReg {
    const VlLifterDesc* desc;
    VlReg* next;
};
void vl_register(VlReg* r);
struct VlAutoReg {
    VlAutoReg(VlReg* r) { vl_register(r); }
};
#define VL_LIFTER_REGISTER(desc)                             \
    static VlReg desc##_vl_reg = { &desc, nullptr };         \
    static VlAutoReg desc##_vl_auto(&desc##_vl_reg)

const VlLifterDesc* vl_lifter(u8 isa);                       // null when the ISA has no lifter
// Lifts bytecode function `func` (dispatch on its Isa). False when there is no lifter or it failed.
bool vl_lift(PirFunc* f, Decompiler* dc, u32 func);
// Prototype from the module tables of the image's VM (method / import signatures), false when unknown.
bool vl_proto(const Analysis* a, Rva target, DecompProto* out);
// Call-site specific prototype (e.g. CIL generic method instantiation at `insn`), false when not overridden.
bool vl_call_proto(const PirFunc* f, Rva insn, DecompProto* out);
// The ISA of `target` has proto_first set (managed metadata): vl_proto before any callback.
bool vl_proto_first(const Analysis* a, Rva target);
// The calling convention row bytecode functions use (no registers, no stack: arguments are LS_VAR / exact lists).
const CallConvDesc* vl_cc(u8 ptr_size);

// ---- builder helpers shared by the front ends (vl.cpp) ----

struct VlBuild {
    PirFunc* f;
    u32 blk;                        // current PIR block
    Rva at;                         // instruction being lifted (PirOp.addr)
    u32 mem;                        // V_LOC value of the memory location
};

void vb_init(VlBuild* b, PirFunc* f);
// Places op `op` (from pir_op) at the end of the current block; returns it.
u32 vb_place(VlBuild* b, u32 op);
// New temporary = kind(srcs); returns the value.
u32 vb_tmp(VlBuild* b, u16 kind, u8 size, u32 n, u32 a = NONE, u32 c = NONE, u32 d = NONE);
u32 vb_tmp_aux(VlBuild* b, u16 kind, u8 size, u8 aux, u16 aux2, u32 n, u32 a = NONE, u32 c = NONE, u32 d = NONE);
// dst (a V_LOC value) = src
void vb_copy_to(VlBuild* b, u32 dst_loc_val, u32 src);
// Temporary holding the current value of a location (reads must not see later writes: `local.get` then `local.set`).
u32 vb_read(VlBuild* b, u32 loc);
u32 vb_const(VlBuild* b, u64 c, u8 size);
u32 vb_const_flag(VlBuild* b, u64 c, u8 size, u8 vf);
// Value resized to `size` (ZEXT / SEXT / TRUNC), unchanged when equal.
u32 vb_resize(VlBuild* b, u32 v, u8 size, bool sign);
// Intrinsic with a result (side effects: memory in as the last source, OPF_SIDE); name must be a static string.
u32 vb_intrin(VlBuild* b, const char* name, u8 size, const u32* args, u32 n, bool side);
// Side-effect-only intrinsic (memory out).
void vb_intrin_void(VlBuild* b, const char* name, const u32* args, u32 n);
// Call with exact arguments: P_CALL target, mem, args (exact: aux 0x80); `ret_size` 0 = no result, else the
// P_CALLOUT value (float: CO_FLOAT).
u32 vb_call(VlBuild* b, u32 target, const u32* args, u32 n, u8 ret_size, bool ret_float, bool noret);
// Block bookkeeping: start block `blk` (ops appended to it), set its successors.
void vb_begin_block(VlBuild* b, u32 blk);
void vb_succs(VlBuild* b, u32 blk, const u32* succ, u32 n);
// Terminators.
void vb_ret(VlBuild* b, u32 v);                               // v = NONE: return;
void vb_branch(VlBuild* b);
void vb_cbranch(VlBuild* b, u32 cond);                        // cond: any size, != 0 = taken (succ 0)
// switch on `index`: targets per index value, explicit default; adds a PirIndirect record (index set after SSA by
// vl_fix_switches). `case_base` shifts emitted case labels without subtracting from `index`.
void vb_switch(VlBuild* b, u32 index, const Rva* targets, u32 n, Rva dflt, i64 case_base = 0);
// "(I[CLjava/lang/String;Z)V" -> "ILLZ" (VIN_PARAMS): one letter per parameter, L for references and arrays.
u32 desc_param_letters(const char* desc, char* buf, u32 cap);
// A function's prologue (parameters into their slots, zeroed locals) runs once: when a branch goes back to the entry
// block (a loop at the first instruction), vl_prologue_begin starts a synthetic block in front of it and returns it
// (else NONE: the prologue goes at the start of the entry block); vl_prologue_end closes it with a branch to `entry`
// and makes it the function's entry.
u32 vl_prologue_begin(VlBuild* b, const Analysis* a, u32 func, u32 entry);
void vl_prologue_end(VlBuild* b, u32 pro, u32 entry);
// Three-way compare -1 / 0 / 1 of x and y (JVM lcmp / fcmpl / fcmpg, Dalvik cmp*): zext(x > y) - zext(x < y), where
// for floats an unordered pair (NaN) counts as less (`nan_greater` false: fcmpl) or greater (fcmpg). opt.cpp folds a
// compare of the result with 0 back into one relation.
u32 vb_cmp3(VlBuild* b, u32 x, u32 y, bool fl, bool nan_greater);
// After SSA: PirIndirect.index of every switch = its P_SWITCH operand.
void vl_fix_switches(PirFunc* f);
// Local block (index in the function's analysis blocks) starting at rva, NONE.
u32 vl_block_at(const Analysis* a, u32 func, Rva rva);
