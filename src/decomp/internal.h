#pragma once
// Internal to decomp/: the out-of-SSA + C emitter state (emit.cpp) used by the driver (decomp.cpp).
#include "decomp/decomp.h"

OutState* out_new();
void out_free(OutState* o);
// Emits the current PirFunc of `d` (after all passes) as C tokens into `out`; with `il`, as final-level IL text
// (one statement per line, address-prefixed) into `il_text` instead.
bool emit_function(Decompiler* d, DecompOut* out, bool il, Vec<char>* il_text);
// Interprocedural types: marks the function being decompiled (ipt.cpp).
void decomp_types_begin(Decompiler* d, u32 func);
