#pragma once
// Program diffing (DESIGN.md §6.17): per-function features, function matching in rounds, block / instruction diff of
// a matched pair, and porting annotations from one version to the other.
// Both analyses must stay alive (and unchanged) while a FeatSet / DiffResult refers to them.
#include "analysis/analysis.h"
#include "core/vec.h"

constexpr u32 DIFF_MINHASH = 64;          // one-permutation MinHash slots per function
constexpr u32 DIFF_CLASSES = 16;          // instruction-class histogram buckets (InsnClass)

enum InsnClass : u8 {
    IC_MOV, IC_ARITH, IC_LOGIC, IC_SHIFT, IC_CMP, IC_JCC, IC_JMP, IC_CALL, IC_RET, IC_STACK, IC_STRING, IC_FLOAT,
    IC_LEA, IC_CMOVSET, IC_NOP, IC_OTHER,
};

// Referenced things, as tagged 64-bit hashes (top 2 bits = kind) in one sorted list per function.
enum RefKind : u8 { REF_STRING = 1, REF_IMPORT = 2, REF_CONST = 3 };
inline u8 ref_kind(u64 r) { return (u8)(r >> 62); }

struct FuncFeat {
    Rva start;
    u32 bytes;                            // sum of block sizes
    u32 insn_count, block_count, edge_count, loop_count;
    u64 h_exact;                          // raw bytes
    u64 h_masked;                         // bytes with addresses / external branch targets wildcarded
    u64 h_mnem;                           // mnemonic sequence
    u64 h_cfg;                            // Weisfeiler-Lehman hash of the CFG (structure only)
    u64 h_strings, h_imports;             // hash of the referenced string / import sets (0 = none)
    u64 h_thunk;                          // import a thunk jumps to (0 = not an import thunk)
    u8 deg[8];                            // blocks with out-degree 0,1,2,3+ then in-degree 0,1,2,3+ (saturating)
    u8 ext_addr;                          // has address operands outside the function (exact bytes depend on layout)
    u16 cls[DIFF_CLASSES];                // instruction classes (saturating)
    u32 first_ref, ref_count;             // FeatSet.refs (sorted, unique)
    u32 first_callee, callee_count;       // FeatSet.callees: functions this one calls / references (sorted)
    u32 first_caller, caller_count;       // FeatSet.callers
    u32 first_call, call_count;           // FeatSet.calls: referenced functions in instruction order (repeats kept)
    const char* name;                     // export / symbol / thunk name, or null (auto sub_ names are not names)
};

struct FeatSet {
    const Analysis* a;
    Arena arena;
    FuncFeat* f; u32 count;               // one per analysis function, same index
    u64* refs; u32 ref_total;
    u32* callees; u32 callee_total;
    u32* callers; u32 caller_total;
    u32* calls; u32 call_total;
    u32* minhash;                         // count * DIFF_MINHASH
    f64 ms;
};

bool feat_build(FeatSet* fs, const Analysis* a);
void feat_free(FeatSet* fs);
inline const u32* feat_minhash(const FeatSet* fs, u32 f) { return fs->minhash + (u64)f * DIFF_MINHASH; }

// MinHash Jaccard estimate (fraction of equal slots).
f32 minhash_similarity(const u32* a, const u32* b);
// 0..1 similarity of two functions from all features. `a_to_b` (may be null) maps already matched functions of A to
// B and lets the call neighbourhood count.
f32 feat_similarity(const FeatSet* fa, u32 a, const FeatSet* fb, u32 b, const u32* a_to_b);

// ---- matching ----

enum MatchRound : u8 {
    MR_EXACT,             // unique identical bytes
    MR_EXACT_ORDER,       // identical bytes, equal-size duplicate group paired in address order
    MR_NAME,              // same export / symbol name
    MR_STRINGS,           // same referenced string set, or a string only this function uses
    MR_IMPORTS,           // same import set, or an import only this function uses
    MR_MASKED,            // unique identical bytes after masking addresses
    MR_MASKED_ORDER,
    MR_MNEMONIC,          // unique mnemonic sequence
    MR_CFG,               // unique CFG shape + class histogram
    MR_CALLGRAPH,         // neighbour of a matched pair (callee / caller), best score
    MR_FUZZY,             // remainder: best score above the threshold among LSH candidates
    MR_COUNT
};
const char* match_round_name(u8 round);

struct DiffMatch {
    u32 a, b;                             // function ids
    f32 score;                            // 0..1 (1 = identical bytes)
    u8 round;                             // MatchRound
    u8 identical;                         // masked bytes equal (only addresses moved)
};

struct DiffOptions {
    f32 fuzzy_threshold;                  // default 0.55
    f32 callgraph_threshold;              // default 0.40
    bool ignore_names;                    // no name round and no name term in the score (accuracy measurements)
};

struct DiffResult {
    const Analysis* a;
    const Analysis* b;
    FeatSet fa, fb;
    Vec<DiffMatch> matches;               // in the order they were found
    u32* a_to_b;                          // [fa.count] match index or NONE
    u32* b_to_a;                          // [fb.count]
    Vec<u32> unmatched_a, unmatched_b;    // function ids, ascending
    u32 per_round[MR_COUNT];
    u32 changed;                          // matches that are not identical
    f64 ms_features, ms_match;
};

// Builds features for both sides and matches functions. Deterministic. `opt` may be null.
bool diff_run(DiffResult* r, const Analysis* a, const Analysis* b, const DiffOptions* opt);
void diff_free(DiffResult* r);
inline u32 diff_partner_of_a(const DiffResult* r, u32 fa) { return r->a_to_b[fa] == NONE ? NONE : r->matches.data[r->a_to_b[fa]].b; }
inline u32 diff_partner_of_b(const DiffResult* r, u32 fb) { return r->b_to_a[fb] == NONE ? NONE : r->matches.data[r->b_to_a[fb]].a; }

// ---- block / instruction diff of one matched pair (side-by-side view data) ----

enum LineKind : u8 {
    LINE_SAME,            // same instruction (addresses masked)
    LINE_CHANGED,         // same mnemonic, different operands
    LINE_REMOVED,         // only in A
    LINE_ADDED,           // only in B
};

struct BlockMatch {
    u32 a, b;                             // block ids, NONE on the missing side
    f32 score;
};

struct LineDiff {
    Rva a, b;                             // instruction addresses, RVA_NONE on the missing side
    u32 block_match;                      // index into FuncDiff.blocks
    u8 kind;                              // LineKind
};

struct FuncDiff {
    Vec<BlockMatch> blocks;               // display order: A's blocks by address, B-only blocks in between
    Vec<LineDiff> lines;
    u32 same, changed, removed, added;    // line counts
};

bool func_diff(FuncDiff* d, const Analysis* a, u32 fa, const Analysis* b, u32 fb);
void func_diff_free(FuncDiff* d);
const char* line_kind_name(u8 kind);

// ---- annotation porting ----

enum AnnKind : u8 {
    ANN_FUNC_NAME,        // name of the function starting at rva
    ANN_PROTO,            // prototype string of the function at rva
    ANN_FUNC_COMMENT,
    ANN_LABEL,            // name of a code address inside a function
    ANN_COMMENT,          // comment at an instruction
    ANN_DATA_NAME,        // name of a data address
    ANN_DATA_COMMENT,
    ANN_KIND_COUNT
};

struct Annotation {
    Rva rva;
    u8 kind;                              // AnnKind
    const char* text;
};

enum PortStatus : u8 {
    PORT_EXACT,           // target function identical (or same data reference): port as is
    PORT_CHANGED,         // target function changed: mapped through the instruction alignment, check it
    PORT_UNMAPPED,        // no counterpart (function unmatched, instruction removed, data not referenced)
};

struct PortedAnnotation {
    Rva src, dst;                         // dst = RVA_NONE when unmapped
    u8 kind;
    u8 status;                            // PortStatus
    f32 confidence;                       // the function match score, 1 for exact
    const char* text;                     // same pointer as the input
};

// Maps every input annotation (A addresses) to B. `out` has room for n entries; returns the number ported
// (status != PORT_UNMAPPED).
u32 diff_port_annotations(const DiffResult* r, const Annotation* in, u32 n, PortedAnnotation* out);
const char* port_status_name(u8 status);
