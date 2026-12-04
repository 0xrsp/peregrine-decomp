#pragma once
// CTree readability pass for compiler-lowered .NET CIL idioms (lock, using, foreach).
// Intended to run on CIL functions after ct_passes() (so while-loops and gotos are already structured) and before
// ct_place_decls() (so header-declared using/foreach variables get CVF_PREDECL and eliminated temps are dropped).
#include "decomp/ctree.h"

// Rewrites compiler-lowered lock / foreach / using try-finally patterns under `parent` (defaults to t->body).
// Returns true if any transformation was applied.
bool cpass_cil_idioms(CTree* t, u32 parent = NONE);
