#pragma once
// Local similarity corpus (BSim-like, single user, DESIGN.md §6.17): feature vectors (MinHash over masked n-grams,
// CFG shape, instruction classes) of functions from many programs in one file; nearest-neighbour queries through
// LSH buckets over the MinHash bands.
#include "diff/diff.h"

struct CorpusEntry {              // POD, stored in the file as is
    u32 prog;                     // CorpusProg index
    u32 name;                     // offset into Corpus.names, 0 = unnamed (sub_<va>)
    u64 va;
    u32 insn_count, bytes;
    u16 block_count, edge_count, loop_count, pad;
    u64 h_masked, h_cfg;
    u16 cls[DIFF_CLASSES];
    u32 minhash[DIFF_MINHASH];
};

struct CorpusProg {
    u32 name;                     // offset into Corpus.names (path or label)
    u32 func_count;
    u64 base;
    u8 arch;
    u8 pad[7];
};

struct LshSlot {
    u64 key;                      // hash of (band, the band's MinHash slots)
    u32 entry;
    u32 pad;
};

struct Corpus {
    Vec<CorpusEntry> entries;
    Vec<CorpusProg> progs;
    Vec<char> names;              // NUL-terminated strings; offset 0 is the empty string
    Vec<LshSlot> lsh;             // sorted by key, built by corpus_index (not saved)
};

struct CorpusHit {
    u32 entry;
    f32 score;
};

void corpus_init(Corpus* c);
void corpus_free(Corpus* c);
// Adds every function with at least `min_insns` instructions. `label` names the program (e.g. its path).
bool corpus_add(Corpus* c, const FeatSet* fs, const char* label, u32 min_insns);
bool corpus_save(const Corpus* c, const wchar_t* path);
// Initializes `c` (no corpus_init needed) and validates everything it reads.
bool corpus_load(Corpus* c, const wchar_t* path, char* err, u32 err_cap);
// Builds the LSH index; call after adding / loading and before querying.
bool corpus_index(Corpus* c);

void corpus_entry_from(CorpusEntry* e, const FeatSet* fs, u32 func);
f32 corpus_similarity(const CorpusEntry* x, const CorpusEntry* y);
// Up to k best entries for the query (score >= min_score), best first; ties by entry index. Returns the count.
u32 corpus_query(const Corpus* c, const CorpusEntry* q, CorpusHit* out, u32 k, f32 min_score);
inline const char* corpus_name(const Corpus* c, u32 off) { return c->names.data + off; }
