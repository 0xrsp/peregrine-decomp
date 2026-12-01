#pragma once
// Shared state of one analysis_run: growable tables under construction, freed or copied into the
// generation's arena when the run ends. Only the analysis/*.cpp passes include this.
#include "analysis/analysis.h"
#include "core/vec.h"
#include "sig/sig.h"

struct Seed {
    Rva rva;
    u32 flags;                        // FuncFlags (why this is a function start)
};

struct SigTry {                       // one signature lookup, kept for the next discovery round
    Rva rva, end;
    bool hit, ambiguous;
    SigHit h;                         // the match when `hit`
};

struct SwitchCase {
    Rva jmp;                          // the jmp [table + index*ptr] instruction
    Rva target;
};

struct Builder {
    const Program* prog;
    const Image* img;
    Analysis* a;
    AnalysisProgress* progress;
    const AnalysisOptions* opts;      // never null inside a run (empty options when the caller passed none)
    u8* bytes;                        // a->bytes

    Vec<Seed> seeds;                  // function starts (fixed ones + discovered call targets / data pointers)
    u32 fixed_seeds;                  // seeds[0 .. fixed_seeds) come from the image; the rest are rediscovered
    u32 bad_paths, indirect_jumps, switches;
    Vec<SwitchCase> cases;            // recovered jump table entries, sorted by jmp after discovery
    Vec<Rva> code_seeds;              // code that isn't a function start (chained .pdata chunks)
    Vec<Rva> noret;                   // sorted: call targets that don't return (import IAT slots, function starts)
    Vec<Rva> work;

    Vec<Insn> insns;
    Vec<Block> blocks;
    Vec<Edge> edges;
    Vec<Func> funcs;
    Vec<Xref> xrefs;
    Vec<u32> xrefs_from;              // indices into xrefs sorted by (from, to)
    Vec<StrLit> strings;

    const SigSet* sigs[32];           // signature sets for this image (bundled + AnalysisOptions.sig_files)
    u32 sig_count;
    Vec<SigHit> sig_hits;             // matches of the current round, sorted by rva
    Vec<SigTry> sig_tries;            // every function start tried in the last round (reused when unchanged)
};

bool cancelled(const Builder* b);
bool is_noreturn_target(const Builder* b, Rva rva);
bool is_user_deleted(const Builder* b, Rva rva);   // user deleted the function at rva

void collect_fixed_seeds(Builder* b);         // discover.cpp: entry, exports, .pdata, TLS, CFG, SafeSEH
bool discover(Builder* b);                    // discover.cpp: one recursive-descent round over all seeds
bool build_cfg(Builder* b);                   // cfg.cpp: sorted insns -> blocks, edges, functions, noreturn
void resolve_pic(Builder* b);                 // pic.cpp: x86 PIC base registers -> absolute operand targets
void collect_noreturn(Builder* b, Vec<Rva>* out);   // cfg.cpp: noreturn import slots + function starts, sorted
void name_functions(Builder* b);              // cfg.cpp: export names, j_<import> thunks (final round only)
bool build_xrefs(Builder* b);                 // xrefs.cpp
bool add_imm_xrefs(Builder* b);               // immrefs.cpp: immediates that are addresses (no relocations)
bool find_strings(Builder* b);                // strings.cpp
void prepare_signatures(Builder* b);          // sigpass.cpp: the sets for this image
void match_signatures(Builder* b);            // sigpass.cpp: after each round's CFG, before the noreturn set
const SigHit* sig_hit_at(const Builder* b, Rva rva);
