#pragma once
// Between the dynimports pass (dynimports.cpp) and the export followers (dynhash.cpp).
#include "analysis/dynimport.h"

// The result of the call at instruction `call` followed forwards through registers, stack slots and globals: the
// first indirect call / jump through it (`use`) and the first global it is stored in (`slot`), RVA_NONE when none.
void dyn_follow_result(const Analysis* a, u32 call, Rva* use, Rva* slot);
// Where the export of a hash lookup goes: from the path taken when the hash constant at `site` (a compare, or a
// constant compared later / passed to the lookup) matches, the first indirect call through the export's address
// (`use`) and the first global it is stored in (`slot`), also through returns to the callers. RVA_NONE when unknown.
void dyn_hash_use(const Analysis* a, Rva site, Rva* use, Rva* slot);
// The constant moved / pushed at `site` reaches a compare followed by a conditional jump (match_start of dyn_hash_use).
bool dyn_hash_compared(const Analysis* a, Rva site);
