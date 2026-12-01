#pragma once
// Decompiler front door (PLAN.md §6.6): lift -> SSA -> data-flow passes -> calls -> out of SSA -> goto-based C as a
// token stream, plus IL text for the three PIR levels. One Decompiler per thread; it caches callee summaries.
#include "core/arena.h"
#include "ir/pir.h"

// ---- prototypes (filled by the type system through a callback) ----

enum ArgKind : u8 { ARGK_INT, ARGK_FLOAT };
enum RetKind : u8 { RET_UNKNOWN, RET_VOID, RET_INT, RET_FLOAT /* sse */, RET_X87 };

struct DecompProto {
    u8 cc;                          // CallConv; CC_DEFAULT = the image's default
    u8 nargs;                       // 0xFF = unknown
    u8 ret;                         // RetKind
    u8 ret_size;                    // bytes (0 = pointer size)
    u8 arg_kind[16];                // ArgKind per argument
    u8 arg_size[16];                // bytes (0 = pointer size)
    u16 stack_pop;                  // x86: bytes popped by the callee, 0xFFFF = from cc
    bool noreturn;
    bool variadic;
    const char* name;               // display name (null = analysis name)
    const char* arg_names[16];      // optional
};

// Asked for every call target (function start or import IAT slot) and for the function being decompiled.
// `name` is the import / function name when known. Return false when nothing is known.
typedef bool (*DecompProtoFn)(void* user, Rva target, const char* name, DecompProto* out);

// Debug-info variables (names, stack slots, registers) of the function starting at `func`: parameters first, in
// declaration order (analysis/program.h DebugVar). Fill up to `cap`, return the total.
typedef u32 (*DecompVarsFn)(void* user, Rva func, DebugVar* out, u32 cap);

struct DecompOptions {
    DecompProtoFn proto;
    void* user;
    bool no_idioms;                 // keep magic divisions / cookie checks (debugging)
    // Variable names: null = program_debug_vars (the program's PDB); set to layer user names on top.
    DecompVarsFn vars;
    bool no_debug_vars;             // keep a1 / var_18 names
};

// What callers need to know about a function, computed from its code (callee liveness) when no prototype exists.
struct FuncSummary {
    u8 state;                       // 0 = not computed, 1 = in progress, 2 = done
    u8 int_args;                    // number of integer register arguments (ABI order)
    u8 float_mask;                  // float argument registers read (bit per position)
    u8 stack_args;                  // stack argument slots read
    u16 ret_pop;                    // x86: `ret N`
    u8 ret;                         // RetKind
    u8 noreturn;
    u8 int_width[6];                // widest read of each integer argument register (0 = not read directly)
    u8 variadic;                    // takes the address of its stack arguments (va_start)
};

// ---- output ----

enum TokKind : u8 {
    TK_PUNCT, TK_KEYWORD, TK_TYPE, TK_VAR, TK_PARAM, TK_FUNC, TK_GLOBAL, TK_NUMBER, TK_STRING, TK_LABEL,
    TK_COMMENT, TK_NEWLINE, TK_SPACE,
};

// ref: TK_VAR / TK_PARAM = variable id, TK_FUNC / TK_GLOBAL / TK_LABEL = RVA, TK_NUMBER = NONE.
struct Tok {
    u8 kind;
    u32 text;                       // offset into DecompOut.pool (NUL-terminated)
    u32 ref;
};

struct DecompStats {
    f64 ms_lift, ms_ssa, ms_opt, ms_emit, ms_total;
    u32 insns, blocks, ops, values, vars, relifts;
};

enum DecompFlags : u32 { DF_IL_LIFTED = 1, DF_IL_SSA = 2, DF_IL_FINAL = 4, DF_NO_C = 8 };

struct DecompIndirect {
    Rva site;
    u8 is_call;
    u32 count;                      // targets in DecompOut.targets[first, first + count)
    u32 first;
};

struct DecompOut {
    Vec<Tok> toks;                  // C, one token per lexical item
    Vec<char> pool;                 // token text
    Vec<char> il[3];                // IL text: lifted, SSA + optimized, final (when requested)
    Vec<DecompIndirect> indirect;   // indirect jumps / calls resolved by value-set analysis
    Vec<Rva> targets;
    DecompStats stats;
    u32 nparams;
    u8 ret;                         // RetKind of the function itself
    char warn[256];
};

struct OutState;

struct Decompiler {
    const Analysis* an;
    DecompOptions opt;
    Arena arena;                    // per-function scratch (reset per function), nested summaries on top
    PirFunc f;
    FuncSummary* sums;              // per analysis function
    u32 depth;                      // summary recursion depth
    CallConv cc;                    // default convention of the image
    Rva cookie_check;               // __security_check_cookie, RVA_NONE when not found
    OutState* out;                  // out-of-SSA / emitter scratch
};

bool decomp_init(Decompiler* d, const Analysis* a, const DecompOptions* opt);
void decomp_free(Decompiler* d);
// Decompiles analysis function `func`. False only on internal failure (out of memory); unknown instructions and
// odd stack use degrade to intrinsics and warnings.
bool decomp_function(Decompiler* d, u32 func, u32 flags, DecompOut* out);
void decomp_out_reset(DecompOut* o);
void decomp_out_free(DecompOut* o);
// Joins the tokens into plain text (CLI / MCP).
void decomp_join(const DecompOut* o, Vec<char>* text);
inline const char* decomp_tok_text(const DecompOut* o, const Tok* t) { return o->pool.data + t->text; }

// Callee information used at call sites (calls.cpp). `target` is a function start or an import slot.
const FuncSummary* decomp_summary(Decompiler* d, u32 func);
bool decomp_proto(Decompiler* d, Rva target, DecompProto* out);
// Debug-info variables of `func` through DecompOptions.vars (or the PDB): parameter names and stack-slot names.
u32 decomp_debug_vars(Decompiler* d, Rva func, DebugVar* out, u32 cap);
