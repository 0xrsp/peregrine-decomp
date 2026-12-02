#pragma once
// Cached auto-analysis (DESIGN.md §6.3, §7 "reopen < 200 ms") in `<file>.pgcache` next to the program's `.pgdb`:
// every Analysis table is saved as a blob with its strings in a pool; reopening maps the file and copies the tables
// into a fresh arena instead of running the analysis. Adopted only when the key matches: the analysis build id (hash
// of the core sources), the cache schema, the image bytes as analysed (patches / memory map edits included), image
// layout, program symbols and debug-info seeds, the user edits that steer analysis (AnalysisOptions) and the
// signature sets in use. The blob is bounds-checked, hashed and structurally validated before use; any mismatch
// falls back to analysis_run. The user's `.pgdb` stays small: it only carries a stamp for its own cached tables
// (debug-info types, an_cache_types_key).
#include "analysis/analysis.h"
#include "core/vec.h"

// Key of the inputs (SHA-256 of the key material). Opens the signature sets the analysis would use.
void an_cache_key(const Program* p, const AnalysisOptions* opts, u8 out[32]);
// Serializes `a` (a->input_key must be set) into `out`. False when out of memory.
bool an_cache_write(const Analysis* a, Vec<u8>* out);
// Rebuilds an Analysis from a blob for `p` when its key equals `key`. False (with a reason) otherwise; `out` is
// then empty.
bool an_cache_read(const Program* p, const u8* data, u64 size, const u8 key[32], Analysis* out, char* err, u32 err_cap);

// The cache file of a database: in the central cache folder (db/store.h) or, with that option off,
// "<db without .pgdb>.pgcache" next to it ("app.exe.pgdb" -> "app.exe.pgcache").
void an_cache_path(const char* pgdb_path, char* out, u32 cap);
// Writes `a` to the cache file of `pgdb_path` (atomic: .tmp + rename) unless that file already holds the same key.
// False with a reason when writing failed.
bool an_cache_save(const char* pgdb_path, const Analysis* a, char* err, u32 err_cap);
// Adopts the analysis in the cache file of `pgdb_path` when its key equals `key`.
bool an_cache_load(const char* pgdb_path, const Program* p, const u8 key[32], Analysis* out, char* err, u32 err_cap);

// Stamp of the cached debug-info type tables in a .pgdb (ids 5-7): the core build id (the converters' code), the input
// hash and the debug-info identity (PDB / DWARF presence, GUID / age, separate debug file). A mismatch drops them; they
// are rebuilt from the debug info and the user's type records on first use.
void an_cache_types_key(const Program* p, const u8 input_sha256[32], u8 out[32]);
const char* an_cache_build_id();         // hash of the core sources (generated at build time)

// Per-table hashes of an analysis (every cached table but the timing stats; strings by content): comparing two builds'
// analysis of the same input (`analysis-digest`). Returns the number written.
struct AnDigest {
    u32 id;                 // table id (the .pgcache table row)
    u64 count;
    u64 hash;
};
u32 an_cache_digest(const Analysis* a, AnDigest* out, u32 max);

// Tests / fuzzing: recomputes a blob's payload hash after editing it, so the structural validation is what rejects it.
void an_cache_rehash(u8* data, u64 size);

// Adopts the analysis cached for `pgdb_path` (may be null) when it was made from the same inputs, else runs the
// analysis. Sets out->input_key either way (from_cache tells which). Environment PEREGRINE_NO_ANALYSIS_CACHE=1
// always runs the analysis.
bool analysis_run_cached(const Program* p, Analysis* out, AnalysisProgress* progress, const AnalysisOptions* opts,
                         const char* pgdb_path);
