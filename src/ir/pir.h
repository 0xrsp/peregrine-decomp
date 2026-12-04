#pragma once
// PIR: Peregrine's 3-address IR (DESIGN.md §6.6). One function at a time; every table is a flat array indexed by u32
// ids, reused across functions (counts reset, capacity kept). Ops read and write values; before SSA a value may
// name a storage location (register / stack slot / flags / memory), after SSA every value has one definition.
#include "analysis/analysis.h"
#include "arch/abi.h"
#include "core/vec.h"

// ---- storage ----

// Full registers. Sub-registers are TRUNC / INSERT / ZEXT of these. 0..47 follow AbiReg (GPRs, xmm/ymm/zmm).
enum PirReg : u16 {
    PR_VEC0 = 16,                   // 16..47: vector registers, 64 bytes (zmm)
    PR_ST0 = 48,                    // 48..55: x87 physical slots (double)
    PR_MM0 = 56,                    // 56..63: MMX
    PR_K0 = 64,                     // 64..71: AVX-512 masks
    PR_SEG = 72,                    // 72..77: es cs ss ds fs gs (selectors)
    PR_COUNT = 80,
    PR_NONE = 0xFFFF,
};

// LS_VAR: a bytecode variable (MANAGED.md §2.8, ir/vl.h): wasm / CIL / JVM local or argument, Dalvik register, operand
// stack slot; `off` = its index (PirVmInfo names / types), [0, PirVmInfo.nparams) are the parameters.
enum LocSpace : u8 { LS_REG, LS_STACK, LS_FLAGS, LS_MEM, LS_VAR };

// Stack offsets below a dynamic stack allocation (alloca: `sub rsp, reg`, x86 `__alloca_probe` with an unknown eax).
// Each site gets its own zone: the stack pointer after site z is tracked as offset -z * SP_ZONE_GAP, so outgoing
// arguments below an alloca stay stack slots instead of the stack pointer being lost.
enum : u32 { SP_ZONE_MAX = 7 };
constexpr i64 SP_ZONE_GAP = 0x200000;
inline i64 sp_zone_base(u32 z) { return -(i64)z * SP_ZONE_GAP; }
// Zone of a stack offset (0 = the fixed frame).
inline u32 sp_zone_of(i64 off) {
    if (off > -SP_ZONE_GAP / 2) return 0;
    const i64 z = (-off + SP_ZONE_GAP / 2) / SP_ZONE_GAP;
    return z <= SP_ZONE_MAX ? (u32)z : SP_ZONE_MAX + 1;
}

struct PirLoc {
    u8 space;                       // LocSpace
    u8 escaped;                     // stack: address taken, accessed as memory
    u16 reg;                        // LS_REG: PirReg
    u32 size;                       // bytes
    i32 off;                        // LS_STACK: frame offset (0 = return address slot)
    u32 val;                        // V_LOC value naming this location (pre-SSA operand)
};

// ---- values ----

enum ValKind : u8 { V_CONST, V_LOC, V_SSA };
enum ValFlags : u8 {
    VF_STACK = 1,                   // constant is a stack frame offset (address of a slot)
    VF_RVA = 2,                     // bytecode: constant is an image address (VA) to name (function, literal, global slot)
    VF_MEM = 4,                     // bytecode: constant is a linear-memory address (wasm): VA = base + PirVmInfo.mem_bias + c
    VF_FLOAT = 8,                   // bytecode: the value has a floating-point type (typed VMs: float constants, loads)
    VF_NULL = 16,                   // bytecode: the null reference
};

struct PirVal {
    union {
        u64 c;                          // V_CONST: value (zero-extended to 64 bits); VF_STACK: frame offset
        struct {
            u32 loc;                    // V_LOC / V_SSA of a location; NONE for temporaries
            u32 def;                    // V_SSA: defining op, NONE = function input (version 0)
        };
    };
    union {
        u32 uses;                       // V_SSA: live uses (recomputed by passes)
        u32 var;                        // V_CONST from an immediate operand: its instruction (ver = operand index), else NONE
    };
    u16 ver;                            // SSA version per location (printing) / operand index (V_CONST)
    u8 kind : 2;                        // ValKind (0..2)
    u8 vf : 6;                          // ValFlags (5 bits)
    u8 size;                            // bytes
};
static_assert(sizeof(PirVal) == 16, "PirVal must stay 16 bytes");

// ---- ops ----

enum PirKind : u16 {
    P_NOP,
    P_COPY,                         // dst = s0
    P_LOAD,                         // dst = *(size *)s0; s1 = memory version (aux = segment: 0, 'f', 'g')
    P_STORE,                        // *(s1.size *)s0 = s1; s2 = memory in; dst = memory out
    P_ADD, P_SUB, P_MUL, P_UDIV, P_SDIV, P_UREM, P_SREM,
    P_AND, P_OR, P_XOR, P_SHL, P_SHR, P_SAR, P_ROL, P_ROR,
    P_NEG, P_NOT,
    P_ZEXT, P_SEXT,                 // dst(size) = extend s0
    P_TRUNC,                        // dst(size) = bytes [aux2, aux2 + size) of s0
    P_INSERT,                       // dst = s0 with bytes [aux2, aux2 + s1.size) replaced by s1
    P_CONCAT,                       // dst = s0 : s1 (s0 = high part)
    P_EQ, P_NE, P_ULT, P_ULE, P_UGT, P_UGE, P_SLT, P_SLE, P_SGT, P_SGE,   // 1-byte booleans
    P_LNOT, P_LAND, P_LOR,
    P_SELECT,                       // s0 ? s1 : s2
    P_FADD, P_FSUB, P_FMUL, P_FDIV, P_FNEG, P_FABS, P_FSQRT, P_FMIN, P_FMAX,
    P_FEQ, P_FNE, P_FLT, P_FLE, P_FUNORD,
    P_I2F,                          // signed integer s0 -> float (size); aux PIR_CVT_UNSIGNED: s0 is unsigned
    P_F2I,                          // float s0 -> integer, truncating; aux PIR_CVT_UNSIGNED: to an unsigned integer
    P_F2IR,                         // float s0 -> integer, current rounding mode
    P_F2F,                          // float s0 -> float of another size
    P_FLAGS,                        // flags = producer aux (FlagKind) of s0, s1; s2 = previous flags (partial)
    P_COND,                         // dst(1) = condition aux (CondCode) of flags s0
    P_STACKADDR,                    // dst = address of the stack frame offset (i32)s0.c
    P_PHI,                          // dst = phi(args...), arg i comes from predecessor i
    P_CALL,                         // call s0; s1 = memory in; s2.. = arguments; dst = memory out
    P_CALLOUT,                      // dst = output aux (CallOut) of the call whose memory out is s0
    P_UNDEF,                        // dst = unknown value (clobbered by a call, undefined flags)
    P_INTRIN,                       // dst = intrinsic aux2 (PirFunc.names) (args...); OPF_SIDE: memory in = last src
    P_BRANCH,                       // goto succ 0
    P_CBRANCH,                      // if (s0) goto succ 0 else succ 1
    P_SWITCH,                       // jump table on s0 (successors from analysis / VSA)
    P_JMPIND,                       // goto *s0
    P_RET,                          // return [s0]
    // Object model + exceptions (MANAGED.md §2.8; bytecode only, ir/vl_cil.cpp). Member / type identity is a VF_RVA
    // constant operand (its address in the image: method code, import slot, .meta slot) so CSE and xrefs see it; the
    // emitter names it through PirVmInfo.insn_name (re-decoding the op's instruction).
    P_MCALL,                        // like P_CALL (s0 method, s1 memory, s2.. args, `this` first; dst = memory out,
                                    // result via P_CALLOUT); aux = VmCallKind
    P_NEW,                          // like P_MCALL: s0 constructor (aux VNEW_ARRAY: element type, s2 = length); result
                                    // via P_CALLOUT = the new object
    P_FLOAD,                        // dst = s1.field s0 (s1 = object, NONE / const 0 for static); s2 = memory;
                                    // aux = VFA_* (VFA_ADDR: the field's address)
    P_FSTORE,                       // s1.field s0 = s2; s3 = memory in; dst = memory out (4 sources)
    P_ALOAD,                        // dst = s0[s1]; s2 = memory; aux = VFA_ADDR: &s0[s1]
    P_ASTORE,                       // s0[s1] = s2; s3 = memory in; dst = memory out (4 sources)
    P_ALEN,                         // dst = length of array s0
    P_CAST,                         // dst = (type s0) s1  (checked cast)
    P_INSTOF,                       // dst = s1 as type s0 (null when it isn't one)
    P_BOX,                          // dst = boxed s1 (value type s0)
    P_UNBOX,                        // dst = unboxed s1 (type s0); aux = VFA_ADDR: its address
    P_THROW,                        // throw s0 (NONE: rethrow); s1 = memory; ends the path
    P_MONITOR,                      // monitor enter (aux 0) / exit (1) of s0; s1 = memory in; dst = memory out
    P_KIND_COUNT
};

enum VmCallKind : u8 { VCK_STATIC, VCK_INSTANCE /* call of an instance method */, VCK_VIRTUAL, VCK_INTERFACE, VCK_SPECIAL };
enum VmFieldAccess : u8 { VFA_INSTANCE, VFA_STATIC, VFA_ADDR = 2 /* bit */ };
enum : u8 { VNEW_OBJECT, VNEW_ARRAY };
enum : u8 { PIR_CVT_UNSIGNED = 1 };   // P_I2F / P_F2I aux: the integer side is unsigned
inline bool pir_is_call(u16 k) { return k == 0 + P_CALL || k == 0 + P_MCALL || k == 0 + P_NEW; }

enum PirOpFlags : u8 {
    OPF_DEAD = 1,                   // removed
    OPF_SIDE = 2,                   // has side effects beyond dst (intrinsics, asm)
    OPF_NORET = 4,                  // call never returns
    OPF_TAIL = 8,                   // call is a tail call (jmp to another function)
    OPF_HIDE = 16,                  // idiom: not printed (security cookie check, __chkstk)
    OPF_MEMARG = 32,                // P_INTRIN: s0 is the address of an aux-byte memory operand (_Interlocked*, _bittest*)
    OPF_KEEP = 64,                  // ZEXT of a constant kept in place (`xor bl, bl` before a branch): not folded
};

enum FlagKind : u8 {
    FK_SUB,                         // cmp / sub: s0 - s1
    FK_ADD,                         // add: s0 + s1
    FK_LOGIC,                       // and / or / xor / test: result s0, CF = OF = 0
    FK_INC, FK_DEC,                 // s0 +/- 1, CF from s2
    FK_NEG,                         // -s0
    FK_FCMP,                        // comisd / ucomisd / fcomi: s0 vs s1 (ZF PF CF)
    FK_CF,                          // only CF = s0 (bool); the others from s2 (bt, clc, stc, shifts)
    FK_RESULT,                      // ZF / SF / PF from result s0, CF / OF unknown (shifts, ...)
    FK_UMUL, FK_SMUL,               // mul / imul of s0 * s1: CF = OF = the product does not fit (others undefined)
    FK_ADC, FK_SBB,                 // s0 + s1 + CF / s0 - s1 - CF, the carry in from the flags s2
    FK_ARM_SBC,                     // ARM sbc/sbcs: s0 - s1 - !CF (ARM carry=1 means no borrow)
    FK_ZERO,                        // only ZF = (s0 == 0) (bsf / bsr: source zero)
    FK_ZF,                          // only ZF = s0 (bool) (lsl / cmpxchg16b success)
    FK_CMPSTR,                      // pcmpistri / pcmpistrm of s0, s1, imm s2: _mm_cmpistr{c,z,s,o,a}
    FK_UNKNOWN,
};

enum CondCode : u8 {                // x86 condition encoding
    CC_O, CC_NO, CC_B, CC_AE, CC_E, CC_NE, CC_BE, CC_A, CC_S, CC_NS, CC_P, CC_NP, CC_L, CC_GE, CC_LE, CC_G,
};

enum CallOut : u8 { CO_INT, CO_INT_HI, CO_FLOAT, CO_X87 };

struct PirOp {
    u16 kind;                       // PirKind
    u8 size;                        // result size in bytes
    u8 flags;                       // PirOpFlags
    u32 dst;                        // value id or NONE
    u32 src[3];                     // value ids; when nsrc > 3, src[0] = first index into PirFunc.ext
    u8 nsrc;
    u8 aux;                         // FlagKind / CondCode / CallOut / segment
    u16 aux2;                       // TRUNC / INSERT byte offset, intrinsic name id
    u32 block;
    Rva addr;                       // instruction the op was lifted from
};

// ---- blocks / function ----

// PB_PIECE (with PB_SYNTH): the rest of a bytecode block split inside a guarded range (vl_jvm.cpp), `start` = its
// first instruction
enum PirBlockFlags : u16 { PB_SYNTH = 1 /* tail-call stub, block in front of a looping entry (ssa.cpp) */, PB_UNREACHABLE = 2,
                           PB_PIECE = 4 };
struct PirBlkMask {
    u64 regs;                       // registers written after the block's last call
    u8 has_call;                    // 1 if the block contains a call
};

struct PirBlock {
    Rva start;                      // RVA_NONE for synthetic blocks
    u32 first, count;               // ops: PirFunc.order[first, first + count)
    u32 succ, nsucc;                // PirFunc.succs[succ, succ + nsucc)
    u32 pred, npred;                // PirFunc.preds[...]
    u32 idom;                       // immediate dominator, NONE for the entry / unreachable blocks
    u32 rpo;                        // index in reverse post order, NONE = unreachable
    u32 dom_pre, dom_post;          // dominator tree DFS numbering (dominance test in O(1))
    u16 flags;
    u16 neh;                        // bytecode: the last `neh` successors are exception edges (try -> handler); the
                                    // structurer ignores them, SSA sees the handler reached from the try's first block
};

// Resolved indirect jump / call (value-set analysis, §6.5 "later passes"): analysis may add these edges.
struct PirIndirect {
    Rva site;                       // the jmp / call instruction
    u32 first, count;               // PirFunc.ind_targets[first, first + count)
    u8 is_call;
    u8 is_table;                    // targets come from a table indexed by `index`
    u32 index;                      // value used as table index (switch), NONE otherwise
    u8 has_dflt;                    // bytecode switches: `dflt` is the explicit default target (out-of-range index)
    Rva dflt;
    i64 case_base;                  // added to index 0..count-1 when printing case labels (0 = 0-based)
};

struct PirFunc;

// Bytecode functions (MANAGED.md §2.8, ir/vl.h): what the emitter needs beyond the ops. Null for native code.
// A debug-info local with its code range (JVM LocalVariableTable, dex debug info): one slot / register holds
// different variables over the method; the emitter names a variable by the scope its first store opens.
struct PirVmScope {
    u32 var;                        // LS_VAR index
    Rva lo, hi;                     // instructions where the name is live
    const char* name;
    const char* type;               // C type text, null = by size and use
};

struct PirVmInfo {
    u32 nparams;                    // LS_VAR [0, nparams): the parameters, in order (the `this` argument included)
    u32 nvars;                      // LS_VAR [0, nvars) have names / types below
    const char* const* names;       // per variable: name, null = automatic (a1.. / v1..)
    const char* const* types;       // per variable: C type text, null = by size and use
    const PirVmScope* scopes;       // locals by code range (they win over names / types of their variable), sorted by lo
    u32 nscopes;
    i64 mem_bias;                   // VF_MEM constants: VA = image base + mem_bias + c
    u8 isa;                         // Isa of the function
    u8 managed;                     // object model (CIL / JVM / Dalvik): managed call syntax in the output
    i32 esc_stride;                 // variables whose address is taken live in memory at frame offset -esc_stride * (k + 1)
                                    // (k = variable index; 0 = none): the emitter names / types them like LS_VAR k
    // Names for the object-model ops of instruction `insn` (re-decoded by the front end): what = VIN_*. Returns the
    // length written (0: unknown, the emitter falls back to the operand's address name).
    u32 (*insn_name)(const PirFunc* f, Rva insn, u8 what, char* buf, u32 cap);
};
enum VmInsnName : u8 {
    VIN_MEMBER,                     // method / field name
    VIN_OWNER,                      // its declaring type
    VIN_TYPE,                       // type operand
    VIN_VTYPE,                      // type of the value the instruction produces (field / return / cast type)
    VIN_PARAMS,                     // a call's declared parameters, one JVM descriptor letter each (`this` left out):
                                    // "CZI", "L" for any reference (char / boolean arguments print typed)
    VIN_LABELS,                     // a pattern switch's case labels (JVM SwitchBootstraps arguments), ';'-separated:
                                    // a type name, @<rva> a string literal, #<n> an integer
};

struct Decompiler;

// Packed per-op optimizer metadata (16 bytes = 4 ops per cache line, accessed together in grow/mark/seq/cse).
struct PirOpMeta {
    u32 mark;                       // revisit in sweeps mark and mark + 1 (NONE: in every sweep)
    u32 uhead;                      // newest node of the list of ops that read its value
    u32 pos;                        // index in seq, NONE when not in it
    u32 logep;                      // cse_ep when it was put in clog
};

// Packed per-op DCE state (8 bytes).
struct PirOpDce {
    u32 rcop;                       // sources of live ops it defines (the DCE edges)
    u32 dvis;                       // DCE search stamp
};

// pir_optimize's incremental state (opt.cpp). A sweep revisits only the ops that changed, or whose sources' defining
// ops changed, since it last looked: the others would find nothing to do again. A pass that found nothing is skipped
// until something changes. Changes made between pir_optimize calls (other passes) are found by comparing the ops
// with a snapshot taken when the previous call ended.
struct PirOptState {
    Vec<PirOp> snap;                // ops as the last pir_optimize left them
    Vec<u32> snap_ext;
    Vec<PirOpMeta> meta;            // per op: mark, uhead, pos, logep (hot AoS)
    Vec<u32> unode;                 // (reader op, next node) pairs; stale readers only cost a revisit
    Vec<u32> seq;                   // live ops in sweep order (blocks in reverse post order)
    Vec<u32> seq_blk;               // per reachable block (rpo index): its first entry in seq; one more at the end
    Vec<u64> seq_key;               // per seq entry: the op's ckey
    Vec<u64> ckey;                  // per op: its CSE key, as of the last CSE run that saw it change
    Vec<u32> clog;                  // ops changed since the last CSE run
    Vec<u64> kset;                  // scratch: keys of the changed ops
    // reference counts (valid when rc_ok; built by a full DCE): DCE and use counts follow the changes
    Vec<PirOpDce> dce;              // per op: rcop, dvis
    Vec<u32> rcval;                 // per value: sources of live ops naming it (PirVal.uses)
    Vec<u32> susp;                  // ops that lost a reader or stopped being a root since the last DCE
    Vec<u32> copies;                // ops that may be live copies (use counts look through them)
    Vec<u8> in_copies;              // per op: listed in copies
    Vec<u32> dstack, dmet;          // DCE search scratch
    PirOp note;                     // note_op before its change (pir_opt_note)
    Vec<u32> note_srcs;             // its sources when more than 3
    Vec<u32> tmp;                   // scratch
    Vec<u8> flag;                   // scratch
    u32 note_op;
    bool rc_ok;
    u32 quiet_chg, quiet_kill;      // nchg / nkill after the last sweep that changed nothing
    u32 snap_chg, snap_kill;        // nchg / nkill when snap was taken
    u32 dvis_ep;
    u32 sweep;
    u32 cur;                        // seq index of the op being simplified (NONE outside the sweep loop)
    u32 cse_ep;
    u32 nchg, nkill;                // rewrites (new ops included) / removals so far
    u32 seq_ver, seq_kill;          // order_ver, nkill when seq was built
    u32 order_ver;                  // bumped whenever PirFunc.order is rebuilt
    u32 demand_clean;               // nchg when pir_demand_narrow last found nothing to do
    u32 dce_chg, count_chg, count_kill;         // nchg (nkill) at the last DCE / use count
    bool valid;                     // snap holds the ops of this function
    bool has_trunc;                 // seq may have a TRUNC (simplify needs use counts)
};

struct PirEscObj {
    i32 off;                        // start frame offset of escaped stack object
    u32 size;                       // known byte extent (from callee arg_extent / prototype)
};

struct PirFunc {
    const Analysis* an;
    const Program* prog;
    Decompiler* dc;
    u32 func;
    Arch arch;
    u8 ptr;                         // pointer size
    const CallConvDesc* cc;

    Vec<PirBlock> blocks;
    Vec<u32> succs, preds, order, rpo;
    Vec<PirOp> ops;
    Vec<PirVal> vals;
    Vec<PirLoc> locs;
    Vec<u32> ext;                   // operand lists of ops with more than 3 sources
    Vec<const char*> names;         // intrinsic names (aux2 of P_INTRIN)
    Vec<PirIndirect> indirect;
    Vec<Rva> ind_targets;
    Vec<i32> escapes;               // stack offsets whose address is taken (input to the next lift)
    Vec<PirEscObj> esc_objs;        // known escaped stack objects [off, off + size) from callee pointer-arg extents
    Vec<i32> esc_ranges;            // [lo, hi) pairs of stack bytes the lifter treats as memory
    Vec<i32> end_addrs;             // escaped stack offsets at register save slots: one past the object below
    Vec<u32> pending;               // (anchor op, new op) pairs inserted by passes, applied by pir_apply_inserts
    Vec<u64> call_masks;            // (call op, registers written since the previous call) pairs from the lifter
    Vec<PirBlkMask> blk_wmask;      // per lifted block: registers written after its last call + has_call flag
    const PirVmInfo* vm;            // bytecode function (MANAGED.md §2.8), null for native code
    u8 ret_kind;                    // RetKind of this function (pir_fix_returns)
    u8 ret_size;

    u32 reg_loc[PR_COUNT];          // location of each register, NONE until used
    u32 flags_loc, mem_loc;
    u32 entry;                      // entry block
    bool ssa;
    u32 warnings;
    char warn[256];
    PirOptState opt;
};

// ---- building ----

void pir_reset(PirFunc* f);
void pir_free(PirFunc* f);
u32 pir_const(PirFunc* f, u64 c, u8 size);
u32 pir_new_val(PirFunc* f, u8 kind, u8 size, u32 loc);
u32 pir_loc(PirFunc* f, u8 space, u16 reg, u32 size, i32 off);     // new location (+ its V_LOC value)
u32 pir_reg_loc(PirFunc* f, u16 reg);                               // location of a full register
u32 pir_name(PirFunc* f, const char* name);                         // intrinsic name id (static strings)
// Appends an op (not yet placed in a block's order). Returns the op id. nsrc > 3 copies `srcs` into ext.
u32 pir_op(PirFunc* f, u16 kind, u8 size, u32 dst, const u32* srcs, u32 nsrc);
FORCE_INLINE const u32* pir_srcs(const PirFunc* f, const PirOp* op) { return op->nsrc <= 3 ? op->src : f->ext.data + op->src[0]; }
FORCE_INLINE u32* pir_srcs_mut(PirFunc* f, PirOp* op) { return op->nsrc <= 3 ? op->src : f->ext.data + op->src[0]; }
void pir_set_srcs(PirFunc* f, u32 op, const u32* srcs, u32 nsrc);
void pir_warn(PirFunc* f, const char* fmt, ...);

FORCE_INLINE bool pir_is_const(const PirFunc* f, u32 v) { return v != NONE && f->vals.data[v].kind == V_CONST; }
// Integer constant (not a stack address).
FORCE_INLINE bool pir_is_int(const PirFunc* f, u32 v) {
    return v != NONE && f->vals.data[v].kind == V_CONST && !(f->vals.data[v].vf & VF_STACK);
}
FORCE_INLINE bool pir_is_stack_const(const PirFunc* f, u32 v) {
    return v != NONE && f->vals.data[v].kind == V_CONST && (f->vals.data[v].vf & VF_STACK);
}
u32 pir_stack_const(PirFunc* f, i64 off, u8 size);
FORCE_INLINE u64 pir_cval(const PirFunc* f, u32 v) { return f->vals.data[v].c; }
FORCE_INLINE u64 pir_mask(u32 size) { return size >= 8 ? ~0ull : (1ull << (size * 8)) - 1; }
FORCE_INLINE i64 pir_sext(u64 c, u32 size) {
    if (!size) return 0;
    if (size >= 8) return (i64)c;
    const u32 sh = 64 - size * 8;
    return (i64)(c << sh) >> sh;
}
// Defining op of an SSA value, or null (inputs, constants, dead ops).
FORCE_INLINE PirOp* pir_def(PirFunc* f, u32 v) {
    if (v == NONE) return nullptr;
    const PirVal& x = f->vals.data[v];
    if (x.kind != V_SSA || x.def == NONE) return nullptr;
    PirOp* op = &f->ops.data[x.def];
    return (op->flags & OPF_DEAD) ? nullptr : op;
}

// ---- op properties ----

enum PirKindFlags : u8 {
    PKF_SIDE      = 1 << 0,         // always has side effects
    PKF_SIDE_FLAG = 1 << 1,         // has side effects when OPF_SIDE is set (intrin, div, rem)
    PKF_NO_CSE    = 1 << 2,         // never eligible for CSE (store, call, undef, phi, nop, terminators, box, ...)
    PKF_ALWAYS    = 1 << 3,         // simplified in every sweep (load, cond, trunc, eq, ne)
};
extern const u8 g_pir_kind_flags[P_KIND_COUNT];

const char* pir_kind_name(u16 kind);
FORCE_INLINE bool pir_is_compare(u16 k) { return (k >= P_EQ && k <= P_SGE) || (k >= P_FEQ && k <= P_FUNORD); }
FORCE_INLINE bool pir_is_float_op(u16 k) { return (k >= P_FADD && k <= P_FMAX) || k == P_I2F || k == P_F2F; }
FORCE_INLINE bool pir_is_terminator(u16 k) { return k >= P_BRANCH && k <= P_RET; }
FORCE_INLINE bool pir_has_side_effects(const PirOp* op) {
    const u8 f = op->kind < P_KIND_COUNT ? g_pir_kind_flags[op->kind] : 0;
    return (f & PKF_SIDE) || ((f & PKF_SIDE_FLAG) && (op->flags & OPF_SIDE));
}
const char* pir_cond_name(u8 cc);
u8 pir_cond_negate(u8 cc);
const char* pir_flag_name(u8 kind);                         // FlagKind

// ---- pipeline (ir/*.cpp) ----

bool pir_lift(PirFunc* f, Decompiler* dc, u32 func);       // lift.cpp: blocks + ops, pre-SSA (dispatches by arch)
bool pir_lift_arm64(PirFunc* f, Decompiler* dc, u32 func); // arm64_lift.cpp: AArch64 -> pre-SSA PIR
bool pir_lift_arm32(PirFunc* f, Decompiler* dc, u32 func); // arm32_lift.cpp: ARM32/Thumb-2 -> pre-SSA PIR
void pir_build_cfg_info(PirFunc* f);                         // ssa.cpp: preds, RPO, dominators
bool pir_build_ssa(PirFunc* f);                              // ssa.cpp
bool pir_dominates(const PirFunc* f, u32 a, u32 b);          // block a dominates block b
bool pir_optimize(PirFunc* f, bool keep_snap = true);          // opt.cpp: fixpoint of the data-flow passes; true: changed
void pir_opt_reset(PirFunc* f);                              // opt.cpp: forget the incremental state (op tables rebuilt)
void pir_opt_note(PirFunc* f, u32 op);                       // opt.cpp: a pass run by pir_optimize is about to change
void pir_opt_touch(PirFunc* f, u32 op);                      //   `op` / has changed it
void pir_count_uses(PirFunc* f);
void pir_dce(PirFunc* f);
bool pir_demand_narrow(PirFunc* f);                          // demand.cpp: sub-register writes nobody fully reads
bool pir_simplify_all(PirFunc* f);                           // one sweep: copy / constant propagation + rules
bool pir_idioms(PirFunc* f);                                 // idioms.cpp: magic division, cookie, abs / min / max; true: changed
void pir_vsa(PirFunc* f);                                    // vsa.cpp: resolves indirect jumps / calls
u32 pir_find_escapes(PirFunc* f);                            // opt.cpp: new stack addresses that leave the frame
bool pir_prune_calls(PirFunc* f);                            // callargs.cpp: argument lists of unknown callees; true: changed
bool pir_fix_returns(PirFunc* f, u8 proto_ret, u8 proto_size); // callargs.cpp: what the function returns; true: changed
bool pir_join_call_outputs(PirFunc* f);                         // callargs.cpp: x86 edx:eax read -> one 64-bit output; true: changed
// New op placed before `anchor` (same block) once pir_apply_inserts runs; its dst value is usable right away.
u32 pir_new_op_before(PirFunc* f, u32 anchor, u16 kind, u8 size, const u32* srcs, u32 nsrc);
void pir_apply_inserts(PirFunc* f);
// Scalar in the low bytes of a register value (peels ZEXT / INSERT at offset 0 / TRUNC), or `v` itself.
u32 pir_peel_low(PirFunc* f, u32 v, u32 max_size);
// Memory [a1, a1 + s1) and [a2, a2 + s2) provably don't overlap (stack vs global, constant ranges, one base + offsets).
bool pir_disjoint(PirFunc* f, u32 a1, u32 s1, u32 a2, u32 s2);
// A constant address in a read-only section (no stores or calls can change what it holds).
bool pir_readonly(PirFunc* f, u32 addr, u32 size);
// Readability folds on top of pir_optimize (DecompFold DFO_CONST / DFO_BOOL, fold.cpp): comparison normalization,
// && / || / ! / select simplification, constant re-association. Returns true when anything changed.
bool pir_fold_readable(PirFunc* f, bool consts, bool bools);
// Dominating branch-condition propagation, IR-level reverse jump threading, and bounded irreducible node splitting.
bool pir_prop_conds(PirFunc* f);
bool pir_thread_jumps(PirFunc* f);
bool pir_split_irreducible(PirFunc* f);

// ---- text (print.cpp) ----

struct PirText {
    Vec<char> buf;
};
void pir_text_reset(PirText* t);
void pir_textf(PirText* t, const char* fmt, ...);
void pir_print_val(const PirFunc* f, u32 v, PirText* t);
void pir_print_op(const PirFunc* f, u32 op, PirText* t);
void pir_print(const PirFunc* f, PirText* t);               // whole function, one op per line
