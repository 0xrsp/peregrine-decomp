#pragma once
// Cached auto-analysis in the .pgdb (PLAN.md §6.3, §7 "reopen < 200 ms"): every Analysis table is saved as a blob
// with its strings in a pool; reopening maps the file and copies the tables into a fresh arena instead of running
// the analysis. Adopted only when the key matches: the analysis build id (hash of the core sources), the cache
// schema, the image bytes as analysed (patches / memory map edits included), image layout, program symbols and
// debug-info seeds, the user edits that steer analysis (AnalysisOptions) and the signature sets in use.
// The blob is bounds-checked, hashed and structurally validated before use; any mismatch falls back to analysis_run.
#include "analysis/analysis.h"
#include "core/vec.h"

// Key of the inputs (SHA-256 of the key material). Opens the signature sets the analysis would use.
void an_cache_key(const Program* p, const AnalysisOptions* opts, u8 out[32]);
// Serializes `a` (a->input_key must be set) into `out`. False when out of memory.
bool an_cache_write(const Analysis* a, Vec<u8>* out);
// Rebuilds an Analysis from a blob for `p` when its key equals `key`. False (with a reason) otherwise; `out` is
// then empty.
bool an_cache_read(const Program* p, const u8* data, u64 size, const u8 key[32], Analysis* out, char* err, u32 err_cap);

// Tests / fuzzing: recomputes a blob's payload hash after editing it, so the structural validation is what rejects it.
void an_cache_rehash(u8* data, u64 size);

// Adopts the analysis cached in `pgdb_path` (may be null) when it was made from the same inputs, else runs the
// analysis. Sets out->input_key either way (from_cache tells which). Environment PEREGRINE_NO_ANALYSIS_CACHE=1
// always runs the analysis.
bool analysis_run_cached(const Program* p, Analysis* out, AnalysisProgress* progress, const AnalysisOptions* opts,
                         const char* pgdb_path);
