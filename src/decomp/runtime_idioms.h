#pragma once
// Shared native-runtime readability pass on the decompiler statement tree (DFO_RUNTIME, HANDOFF_PLAN §A.5.1):
// folds single-use metadata/class-init guards, pure noreturn null/bounds-check throws, and GraalVM card-table
// byte-store write barriers.
#include "decomp/ctree.h"

struct PirFunc;

// PIR-level runtime-idiom pass (defined in src/ir/idioms.cpp; also invoked by pir_idioms when DFO_RUNTIME is active):
// collapses GC write barriers into P_STORE, hides pure null-probe dead loads, and folds GraalVM r14 heap offsets.
bool pir_runtime_idioms(PirFunc* f);

// Runs the runtime-idiom readability folds over the subtree rooted at `body` (typically `t->body`).
// Returns true when any statement or guard was folded/removed.
bool cpass_runtime_idioms(CTree* t, u32 body);
