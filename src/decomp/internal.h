#pragma once
// Internal to decomp/: the out-of-SSA + C emitter state (emit.cpp) used by the driver (decomp.cpp).
#include "decomp/decomp.h"

OutState* out_new();
void out_free(OutState* o);
// Emits the current PirFunc of `d` (after all passes) as C tokens into `out`; with `il`, as final-level IL text
// (one statement per line, address-prefixed) into `il_text` instead. `types_only` (DF_TYPES_ONLY): stops once everything
// that outlives the decompilation (the types in the DecompTypeCache) is settled.
bool emit_function(Decompiler* d, DecompOut* out, bool il, Vec<char>* il_text, bool types_only = false);
// IL text of the current PIR (decomp.cpp).
void decomp_il_text(const PirFunc* f, Vec<char>* dst);
// Bytecode functions (MANAGED.md §2.8): lift through the ISA's front end (ir/vl.h), then the shared passes and emitter
// (vl_decomp.cpp). Same contract as decomp_function.
bool decomp_function_vm(Decompiler* d, u32 func, u32 flags, DecompOut* out);
// Interprocedural types: marks the function being decompiled (ipt.cpp).
void decomp_types_begin(Decompiler* d, u32 func);
// Summary bookkeeping of one decompiler (calls.cpp); `parent` shares its memo (null: a memo of its own, made lazily).
bool decomp_sums_init(Decompiler* d, Decompiler* parent);
void decomp_sums_free(Decompiler* d);
// Start of a top-level decompile: forgets the cached prototype answers (the database may have changed since).
void decomp_calls_begin(Decompiler* d);

// ---- function inlining (inline.cpp: callees prepared once per generation; emit.cpp substitutes them) ----

enum InlineShape : u8 {
    IB_NONE,                        // not inlinable (recursive, varargs, EH, gotos, several returns, too large, ...)
    IB_EXPR,                        // the body is `return E;`
    IB_CALL,                        // the body is one call statement (and `return;`)
    IB_STMTS,                       // single-exit statements ending in `return [E];`
};

struct DcInlineBody {
    u32 key;                        // decomp_options_key it was made with
    u8 shape;                       // InlineShape
    u8 nparams;
    u8 has_calls;                   // the body calls something
    u8 forward;                     // IB_EXPR / IB_CALL: the expression is one call g(...) (argument order unspecified)
    u8 param_uses[16];
    u8 param_written[16];           // assigned / incremented / address taken in the body: always bound to a copy
    u32 insns, lines;               // the callee's instructions, its body lines
    DecompOut out;                  // the callee's C (decompiled without inlining of its own)
    u32 body_lo, body_hi;           // out.lines[body_lo, body_hi): the body
    u32 expr_t0, expr_t1;           // IB_EXPR: the returned expression; IB_CALL: the call statement without ';'
    u32 ret_line;                   // IB_STMTS: the final `return` line (NONE: falls off the end)
    u32 ret_t0, ret_t1;             // its value (empty: `return;`)
    char ptype[16][48];             // parameter types (from the header)
};

// The callee prepared for inlining (cached in the generation's DecompTypeCache, else in the Decompiler); null when
// it is not a function.
const DcInlineBody* decomp_inline_body(Decompiler* d, u32 func);
void decomp_inline_free_all(DcInlineBody** slots, u32 count);
// The cache slots of the type cache (null when none).
DcInlineBody** decomp_types_inline_slots(DecompTypeCache* c);
