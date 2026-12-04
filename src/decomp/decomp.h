#pragma once
// Decompiler front door (DESIGN.md §6.6): lift -> SSA -> data-flow passes -> calls -> out of SSA -> structured C (a
// statement tree, readability passes, inlining) as a token stream, plus IL text for the three PIR levels. One
// Decompiler per thread; it caches callee summaries and callees prepared for inlining.
#include "core/arena.h"
#include "ir/pir.h"

// ---- prototypes (filled by the type system through a callback) ----

enum ArgKind : u8 { ARGK_INT, ARGK_FLOAT };
enum RetKind : u8 { RET_UNKNOWN, RET_VOID, RET_INT, RET_FLOAT /* sse */, RET_X87 };

struct DecompProto {
    u8 cc;                          // AbiCc; ACC_DEFAULT = the image's default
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
    char arg_type[16][96];          // optional C type text per argument ("LPCWSTR", "struct _FOO *"), "" = by size
    char ret_type[96];              // (96: IL2CPP class names such as "struct Models_References_Battle_X_o *")
};

// Asked for every call target (function start or import IAT slot) and for the function being decompiled.
// `name` is the import / function name when known. Return false when nothing is known.
typedef bool (*DecompProtoFn)(void* user, Rva target, const char* name, DecompProto* out);

// Display name of an address (user names from the database); `func` = the address is a function start. Return null
// to fall back to the analysis name.
typedef const char* (*DecompNameFn)(void* user, Rva rva, bool func, char* buf, u32 cap);

// Name for an immediate operand: `operand` of the instruction at `insn` (the constant keeps that provenance through
// lifting as long as it is used as is), its value and width in bytes. Null prints the number. db_decomp_const_name
// (user = the Database*) answers from the user's equates.
typedef const char* (*DecompConstFn)(void* user, Rva insn, u8 operand, u64 value, u8 width, char* buf, u32 cap);

// User name of a decompiler variable (renamed in the GUI / by an agent), keyed by the function and the variable's
// stable key (DecompOut.var_keys: "p0", "s-18", "r140001A2C.1", ...); null keeps the automatic name.
typedef const char* (*DecompVarNameFn)(void* user, Rva func, const char* key);

// Debug-info variables (names, stack slots, registers) of the function starting at `func`: parameters first, in
// declaration order (analysis/program.h DebugVar). Fill up to `cap`, return the total.
typedef u32 (*DecompVarsFn)(void* user, Rva func, DebugVar* out, u32 cap);

// The user's inlining choice for a call site (`func` false: `at` is the call instruction) or a function (`func` true:
// `at` is its start, "always inline"): 0 = no choice, 1 = inline, 2 = never inline. db_decomp_inline answers from the
// database (UT_INLINE).
typedef u8 (*DecompInlineFn)(void* user, Rva at, bool func);

// Member path of the bytes [p + off, p + off + size) for a variable declared as `T *` with T a struct / union (the
// prototype's C type text, "struct Game_Player_o *"): writes "fields.hp" and returns true, false when no member starts
// there with that size. When `ftype` / `ftype_cap` are non-null / non-zero, also writes the leaf field's C type text
// ("" if anonymous / by-value aggregate). db_decomp_field (user = the Database*) answers from the program's type table.
typedef bool (*DecompFieldFn)(void* user, const char* ptr_type, u32 off, u32 size, char* path, u32 cap,
                              char* ftype, u32 ftype_cap);

// Declared C type text of a global data item starting at `rva` (user UT_DATATYPE, else debug / IL2CPP / AOT global
// type): writes C type text into `type_buf` and returns true when known. db_decomp_data_type answers from the Database*.
typedef bool (*DecompGlobalTypeFn)(void* user, Rva rva, char* type_buf, u32 cap);

// Name of the function pointer at byte offset `off` of the table that the function behind `target` (a function start or
// an import slot) returns: run-time import tables of other programs (db_decomp_table). Tables of the program itself are
// known from its analysis.
typedef bool (*DecompTableFn)(void* user, Rva target, u32 off, char* name, u32 cap);

// Readability passes over the output (DESIGN.md §6.6 "Output passes"); all semantics-preserving. DecompOptions.fold_off
// turns single ones off (zero = all on).
enum DecompFold : u32 {
    DFO_TEMPS = 1 << 0,             // stronger single-use temporary inlining (across single-predecessor blocks, alias-aware)
    DFO_CONST = 1 << 1,             // constant folding / algebraic simplification / comparison normalization
    DFO_COMPOUND = 1 << 2,          // v = v + 1 -> v++, v = v + n -> v += n (and the other operators)
    DFO_FOR = 1 << 3,               // for loops from while loops with an induction variable; for (;;) { if (c) break; } -> while
    DFO_TERNARY = 1 << 4,           // if (c) v = a; else v = b;  ->  v = c ? a : b  (and returns)
    DFO_ELSEIF = 1 << 5,            // else { if ... } -> else if chains
    DFO_GUARD = 1 << 6,             // guard clauses: return early and drop the needless else
    DFO_DEAD = 1 << 7,              // dead stores and unused variables removed
    DFO_INDEX = 1 << 8,             // *(T *)(p + i * sizeof(T)) -> p[i]
    DFO_CHAR = 1 << 9,              // 'c' where a value is compared to / stored into a char
    DFO_GOTO = 1 << 10,             // fewer gotos: jumps to returns duplicated, gotos over code made ifs, dead code dropped
    DFO_BOOL = 1 << 11,             // && / || / ! simplification
    DFO_NAMES = 1 << 12,            // locals named by role: fl1.. for words of bit flags (v |= 4, v & 8) instead of v<n>
    DFO_RUNTIME = 1 << 13,          // collapse managed/AOT runtime write barriers, null/bounds guards, init guards
    DFO_ALL = (1 << 14) - 1,
};
enum DecompDecls : u8 { DDECL_SCOPE, DDECL_TOP };            // declarations where used / all at the top
enum DecompInlineMode : u8 { DINL_AUTO, DINL_NONE, DINL_SMALL };  // thunks / wrappers / getters; nothing; small callees too

struct DecompOptions {
    DecompProtoFn proto;
    DecompNameFn name;
    DecompVarNameFn var_name;
    DecompConstFn const_name;       // names for immediates (user equates), called with const_user
    void* const_user;
    struct DecompTypeCache* types;  // interprocedural types (decomp_types_new), null = per-function prototypes only
    struct DecompSumCache* sums;    // thread-safe shared callee summaries (decomp_sums_new), null = per-Decompiler only
    void* user;                     // passed to proto / name / inline_choice
    bool no_idioms;                 // keep magic divisions / cookie checks (debugging)
    // Variable names: null = program_debug_vars (the program's PDB); set to layer user names on top.
    DecompVarsFn vars;
    bool no_debug_vars;             // keep a1 / var_18 names
    u32 fold_off;                   // DecompFold bits turned off (0 = every readability pass on)
    u8 decls;                       // DecompDecls
    u8 inline_mode;                 // DecompInlineMode
    DecompInlineFn inline_choice;   // user records (inline this call / always inline this function), null = none
    DecompTableFn table;            // members of tables imported functions return, called with `user`; null = none
    DecompFieldFn field;            // members of typed struct pointers (`p->fields.hp`), called with `user`; null = none
    DecompGlobalTypeFn data_type;   // declared C type text of global data items, called with `user`; null = none
    u32 stamp;                      // changes when anything behind the callbacks changed (cached callee bodies)
    bool frozen;                    // nothing behind the callbacks changes while the decompiler lives: prototype
                                    // answers are kept from one function to the next
    u32 threads;                    // > 1: speculative worker threads for single-function callee type inference
};

// Option text (CLI / MCP / settings): "--decls top|scope", "--inline none|auto|small", fold names
// ("temps,const,compound,for,ternary,elseif,guard,dead,index,char,goto,bool,names"). False on an unknown word.
bool decomp_parse_fold(const char* list, u32* bits);
const char* decomp_fold_name(u32 bit);      // one DecompFold bit -> its name
bool decomp_parse_decls(const char* s, u8* out);
bool decomp_parse_inline(const char* s, u8* out);
// Hash of the options that change the output (result caches key on it).
u32 decomp_options_key(const DecompOptions* o);

// What callers need to know about a function, computed from its code (callee liveness) when no prototype exists.
struct FuncSummary {
    u8 state;                       // 0 = not computed, 1 = in progress, 2 = done
    u8 int_args;                    // number of integer register arguments (ABI order)
    u8 int_mask;                    // bitmask of integer register argument positions actually read
    u8 float_mask;                  // float argument registers read (bit per position)
    u8 stack_args;                  // stack argument slots read
    u16 ret_pop;                    // x86: `ret N`
    u8 ret;                         // RetKind
    u8 ret_size;                    // return byte width when known (e.g. 8 for x86 edx:eax), 0 = default/ptr
    u8 noreturn;
    u8 int_width[6];                // widest read of each integer argument register (0 = not read directly)
    u8 variadic;                    // takes the address of its stack arguments (va_start)
    u8 va_fixed;                    // variadic: named arguments before that address (0 = unknown)
    u8 stack_width[16];             // widest read of each stack argument slot (0 = not read; pointer size: whole or
                                    // address taken / read at an offset inside the slot)
    u16 arg_extent[6];              // max byte extent (disp + size, capped at 4096) accessed through integer arg
                                    // register k (0 = none/unknown)
    u64 written;                    // registers (AbiReg 0..47) some path may write, callees included; volatile ones
                                    // outside it keep their value across a call (MSVC LTCG relies on that)
};

// ---- output ----

enum DcTokKind : u8 {
    DTK_PUNCT, DTK_KEYWORD, DTK_TYPE, DTK_VAR, DTK_PARAM, DTK_FUNC, DTK_GLOBAL, DTK_NUMBER, DTK_STRING, DTK_LABEL,
    DTK_COMMENT, DTK_NEWLINE, DTK_SPACE,
};

// ref: DTK_VAR / DTK_PARAM = variable id, DTK_FUNC / DTK_GLOBAL / DTK_LABEL = RVA, DTK_NUMBER = the instruction of an immediate operand it came from, else NONE.
// site: the call instruction of a called function's name and of an "inlined from" comment (inline this call), else RVA_NONE.
struct DcTok {
    u8 kind;
    u8 _pad;
    u16 len;                        // byte length of token text (0xFFFF = compute via strlen)
    u32 text;                       // offset into DecompOut.pool (NUL-terminated)
    u32 ref;
    Rva site;
};
static_assert(sizeof(DcTok) == 16, "DcTok must stay 16 bytes");

struct DecompStats {
    f64 ms_lift, ms_ssa, ms_opt, ms_emit, ms_total;
    u32 insns, blocks, ops, values, vars, relifts;
    u32 inlined;                    // calls replaced by their callee's body / expression
};

enum DecompFlags : u32 {
    DF_IL_LIFTED = 1, DF_IL_SSA = 2, DF_IL_FINAL = 4, DF_NO_C = 8,
    DF_TYPES_ONLY = 16,             // only what the type cache records (ipt.cpp): no text, DecompOut stays empty
    DF_FORCE_VOID = 32,             // force RET_VOID (e.g. __finally / unwind funclets)
};

struct DecompIndirect {
    Rva site;
    u8 is_call;
    u32 count;                      // targets in DecompOut.targets[first, first + count)
    u32 first;
};

// One output line of the C text: its tokens and the instruction range its statement / condition came from (for
// comments on lines and listing sync per statement). lo == RVA_NONE: no code (declarations, braces, labels).
struct DecompLine {
    u32 first_tok, tok_count;       // DecompOut.toks[first_tok, first_tok + tok_count), ends with the newline token
    Rva lo, hi;                     // [lo, hi): lowest instruction start .. end of the highest instruction used
};

struct DecompOut {
    Vec<DecompLine> lines;          // C text line by line (line i = i-th DTK_NEWLINE-terminated run of tokens)
    Vec<DcTok> toks;                  // C, one token per lexical item
    Vec<char> pool;                 // token text
    Vec<char> il[3];                // IL text: lifted, SSA + optimized, final (when requested)
    Vec<DecompIndirect> indirect;   // indirect jumps / calls resolved by value-set analysis
    Vec<Rva> targets;
    Vec<char> structs;              // struct proposals from [base + const] accesses (C definitions)
    Vec<u32> var_keys;              // per variable id (DTK_VAR / DTK_PARAM ref): pool offsets of its key and name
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
    FuncSummary* sums;              // per analysis function (nested decompilers: their root's table)
    u32 depth;                      // summary recursion depth
    u32* sum_seen;                  // per function: generation of the callees-first walk that queued it (calls.cpp);
                                    // [func_count] = the last generation
    bool sum_walk;                  // inside a callees-first walk
    bool sums_shared;               // sums / sum_seen belong to the root decompiler
    AbiCc cc;                    // default convention of the image
    Rva cookie_check;               // __security_check_cookie, RVA_NONE when not found
    OutState* out;                  // out-of-SSA / emitter scratch
    u32 nest;                       // nesting of interprocedural inference (callee / caller decompilations)
    struct DcInlineBody** inl;      // callees prepared for inlining when there is no DecompTypeCache (per function)
    bool no_structs;                // no struct proposals (a callee decompiled for inlining: its text goes elsewhere)
    struct DcSumMemo* memo;         // prototype answers, shared with nested ones (calls.cpp)
    bool memo_owned;
    Decompiler* root;               // nested: the outermost decompiler (keeps resources for the next nested one)
    struct DcSpare* spares;         // root: resources of freed nested decompilers (decomp.cpp)
    struct DcSpare* spare_node;     // nested: this decompiler's pooled DcSpare handle (returned on decomp_free)
    DecompOut* tmp_out;             // nested: reusable scratch DecompOut owned by spare_node (no per-call Vec allocs)
    struct DcCodeCache* codes;      // root: loaded functions (ir/x86_code.cpp)
    u64 code_budget;                // root: bytes `codes` keeps (0 = the default)
    // speculative parallel decompilation (trace.h): shared with the nested decompilers
    Decompiler* parent;             // nested: the decompiler that started this one
    struct DcTrace* tr;             // the trace this decompiler records (worker) or replays (main thread), null = none
    struct DcSumSpec* spec;         // summaries shared with the workers (calls.cpp), null = none
    u8 tr_mode;                     // DcTraceMode
    u8 tr_kind;                     // DcRunKind of the next decomp_function (set by whoever starts it)
    u8 tr_adopted;                  // replay: the last decomp_function took a speculated run
    u32 tr_node, tr_feed, tr_stop;  // the run's trace node; replay re-run: next event to feed, the last one fed
    u32 tr_hint;                    // replay: node of the nested run started next
    const struct DcTrace* tr_src;   // re-run: the trace whose node feeds it (the current one or a memo)
    const struct DcTrace* tr_redo_pir; // worker redo: immutable previous trace whose saved PIR may be reused
    const char* tr_live;            // re-run: the live answer at tr_stop
    struct DcSumRec* sum_rec;       // root: callee answers of the summary computations in progress (calls.cpp)
};

bool decomp_init(Decompiler* d, const Analysis* a, const DecompOptions* opt);
// A decompiler nested in `parent` (callee / caller / funclet decompilations): one level deeper, shares its caches.
bool decomp_init_nested(Decompiler* d, Decompiler* parent, const DecompOptions* opt);
void decomp_free(Decompiler* d);
// Decompiles analysis function `func`. False only on internal failure (out of memory); unknown instructions and
// odd stack use degrade to intrinsics and warnings.
bool decomp_function(Decompiler* d, u32 func, u32 flags, DecompOut* out);
void decomp_out_reset(DecompOut* o);
void decomp_out_free(DecompOut* o);
// Joins the tokens into plain text (CLI / MCP).
void decomp_join(const DecompOut* o, Vec<char>* text);
inline const char* decomp_tok_text(const DecompOut* o, const DcTok* t) { return o->pool.data + t->text; }
FORCE_INLINE u32 decomp_tok_len(const DecompOut* o, const DcTok* t) {
    return t->len != 0xFFFFu ? (u32)t->len : (u32)strlen(o->pool.data + t->text);
}
// Best line index in `o->lines` for an instruction address `rva` inside `func`, or NONE if `o` has no lines.
u32 decomp_line_for_rva(const Analysis* an, u32 func, const DecompOut* o, Rva rva);

// Callee information used at call sites (calls.cpp). `target` is a function start or an import slot.
const FuncSummary* decomp_summary(Decompiler* d, u32 func);
// Name of an address: the options' name callback, else the analysis name (null when nothing is known).
const char* decomp_name(Decompiler* d, Rva rva, bool func, char* buf, u32 cap);

// ---- interprocedural types (ipt.cpp) ----
// Parameter / return C types inferred per function and shared by the decompilers of one analysis generation: a
// callee's parameters take the types its own callees / prototypes give them, a caller's arguments propagate into
// callees without prototypes, returns propagate to call results. Filled on demand by bounded nested decompilations
// (depth 2, small functions), so repeated decompiles converge towards the fixpoint. Prototypes (user, debug info,
// type libraries) always win. Not thread-safe: one decompile at a time per cache.
struct DecompTypeCache;
DecompTypeCache* decomp_types_new(const Analysis* a);
// Thread-safe variant for concurrent worker pools (all workers sharing it must use the same DecompOptions key).
DecompTypeCache* decomp_types_new_shared(const Analysis* a);
void decomp_types_free(DecompTypeCache* c);

// Thread-safe shared callee summary table across concurrent worker pools (calls.cpp).
struct DecompSumCache;
DecompSumCache* decomp_sums_new(const Analysis* a);
void decomp_sums_free(DecompSumCache* s);
// Inferred C type text of parameter k / the return value of function `func` ("" when unknown).
const char* decomp_inferred_param(Decompiler* d, u32 func, u32 k);
const char* decomp_inferred_ret(Decompiler* d, u32 func);
// Recorded by the emitter: the types it settled on for `func` / the argument types a caller passes to `callee`.
void decomp_types_record(Decompiler* d, u32 func, u32 nparams, const char* const* ptypes, const char* rtype);
void decomp_types_record_arg(Decompiler* d, u32 callee, u32 k, const char* type);
bool decomp_proto(Decompiler* d, Rva target, DecompProto* out);
// The same without the copy: null when nothing is known, else valid until the root decompiler's next function.
const DecompProto* decomp_proto_ref(Decompiler* d, Rva target);

// ---- parallel whole-program decompilation (par.cpp, trace.h) ----
// Worker threads decompile the functions ahead of `d` speculatively; decomp_par_text gives each function's C exactly
// as decomp_function on `d` alone would, asked in order 0, 1, 2, ... (another order: decompiled on `d` alone).
// decomp_par_start returns null when it is not worth it or not possible (one thread, bytecode, no type cache).
struct DecompPar;
struct DecompParStats {
    u32 funcs;                      // functions asked for
    u32 adopted;                    // speculated runs taken as they were
    u32 refed;                      // ... decompiled again on the main thread with the answers up to a difference
    u32 live;                       // no speculated run (not ready in time, failed)
    u32 nested;                     // nested runs of the main thread taken from traces
    u32 memos;                      // ... from memos (type inference runs of earlier functions)
    f64 ms_wait;                    // main thread: waiting for a speculated run
    f64 ms_work;                    // ... replaying and decompiling
};
DecompPar* decomp_par_start(Decompiler* d, u32 threads);
// False only on internal failure, like decomp_function; `text` = the C text (decomp_join), `out` its scratch.
bool decomp_par_text(DecompPar* p, u32 func, DecompOut* out, Vec<char>* text);
void decomp_par_stop(DecompPar* p, DecompParStats* stats);
// Debug-info variables of `func` through DecompOptions.vars (or the PDB): parameter names and stack-slot names.
u32 decomp_debug_vars(Decompiler* d, Rva func, DebugVar* out, u32 cap);
