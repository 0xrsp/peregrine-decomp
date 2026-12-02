#pragma once
// Between the passes of dynimport_scan (dynimports.cpp) and the export-hash scan (dynhash.cpp).
#include "analysis/dynimport.h"
#include "core/vec.h"

// Appends the FNV-1a export-hash records (DI_HASH) of the analysis to `out`. False only when out of memory.
bool dynhash_scan(Analysis* a, Vec<DynImport>* out);
// The result of the call at instruction `call` followed forwards through registers, stack slots and globals: the
// first indirect call / jump through it (`use`) and the first global it is stored in (`slot`), RVA_NONE when none.
void dyn_follow_result(const Analysis* a, u32 call, Rva* use, Rva* slot);
