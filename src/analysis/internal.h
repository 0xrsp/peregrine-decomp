#pragma once
// Shared state of one analysis_run: growable tables under construction, freed or copied into the
// generation's arena when the run ends. Only the analysis/*.cpp passes include this.
#include "analysis/analysis.h"
#include "analysis/depth_internal.h"
#include "analysis/lowlevel.h"
#include "core/hashmap.h"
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

constexpr u32 PREDECODE_JOBS = 16;    // decode cache parts filled on jobs (discover.cpp predecode)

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
    Vec<Rva> call_work;               // x86/x64: deferred call targets drained in address order for locality
    Vec<u32> work_cs;                 // x86-16: code segment base (linear) of each work item, NO_CS = from the address
    Vec<u8> work_isa;                 // ARM32/Thumb interworking & ARM64EC: Isa of each work item (parallel to work)
    Vec<SegRun> seg_runs;             // x86-16: decoded runs with their code segment (unsorted until copied out)
    Vec<IsaRange> isa_runs;           // ARM32/Thumb & ARM64EC: discovered ISA runs (sorted, coalesced)

    Vec<Insn> insns;
    Vec<Block> blocks;
    Vec<Edge> edges;
    Vec<Func> funcs;
    Vec<Xref> xrefs;
    Vec<Xref> vsa_xrefs;              // indirect call targets resolved by vsa_pass.cpp (merged into xrefs)
    Vec<u32> xrefs_from;              // indices into xrefs sorted by (from, to)
    Vec<StrLit> strings;
    Vec<OverlapInsn> overlaps;        // overlapping instruction streams (overlaps.cpp), per round, unsorted
    HashMap overlap_seen;             // rva -> 1 for starts already in `overlaps` (O(1) known_overlap)
    // Decode cache across discovery rounds (the bytes don't change, only what is reached): raw x86_decode results
    // by address over the executable span [dc_lo, dc_hi). dc_index holds (part << 27 | index) + 1 into
    // dc_parts[part], 0 = not decoded yet. Part 0 is filled by discovery, parts 1.. by predecode() jobs.
    u32* dc_index;
    Rva dc_lo, dc_hi;
    Vec<Insn> dc_parts[1 + PREDECODE_JOBS];
    // Compact L2/L3-resident page directories built in b->scratch during build_cfg (replaces 68 MB ins_pos):
    //   blk_page[(rva - dc_lo) >> 6] -> index into blk_starts[] (block_at in ~2-3 comparisons on one cache line)
    //   fn_page[(rva - dc_lo) >> 8]  -> index into fn_starts[]  (func_start_at in ~1-2 comparisons in L2)
    u32* blk_page;
    Rva* blk_starts;
    u32 blk_page_count;
    u32* fn_page;
    Rva* fn_starts;
    u32 fn_page_count;
    Vec<Insn> insns_spare;            // build_cfg: the other buffer of the instruction sort
    Vec<Insn> slice_insns[16];        // discover: persistent per-slice buffers (reused across rounds)
    Vec<Insn> slice_tmp[16];          // discover: per-slice L2 sort scratch
    u32 insns_sorted_prefix;          // discover: insns[0 .. insns_sorted_prefix) are already sorted by rva
    Vec<Block> blocks_spare;          // build_cfg: the other buffers of the block reordering
    Vec<Edge> edges_spare;
    Vec<Block> block_parts[16];       // build_cfg: blocks of each job's instruction range
    Vec<Edge> edge_parts[16];         // build_cfg: edges of each job's block range
    Arena scratch;                    // build_cfg: per-round temporaries (reset every round, pages kept)

    DepthState d;                     // switch tables, EH, RTTI, frames, labels (depth_internal.h)
    const SigSet* sigs[32];           // signature sets for this image (bundled + AnalysisOptions.sig_files)
    u32 sig_count;
    Vec<SigHit> sig_hits;             // matches of the current round, sorted by rva
    Vec<SigTry> sig_tries;            // every function start tried in the last round (reused when unchanged)
};

// Remembers the executable segment of the last lookup: flows almost always stay inside one segment.
struct ExecRange {
    Rva lo, hi;
};
bool in_exec(const Image* img, ExecRange* cache, Rva rva);
bool has_reloc(const Image* img, Rva site);
bool after_padding(const Image* img, Rva t);
bool has_frame_prologue(const Image* img, Rva rva);   // discover.cpp: x86 / x64 / ARM frame-building prologue
bool has_frame_prologue_isa(const Image* img, Rva rva, u8 isa);
bool is_nop_padding(const u8* p, u32 avail);      // alignment NOP (90, 0F 1F /0, 66 / 2E prefixed)
void add_seed(Builder* b, Rva rva, u32 flags);
void push_work(Builder* b, Rva rva, u32 cs = NO_CS);   // cs: x86-16 code segment base of the target (NO_CS = from the address)
void push_work_isa(Builder* b, Rva rva, u8 isa);       // ARM32/Thumb & ARM64EC: push work with explicit ISA
u8 builder_isa_at(const Builder* b, Rva rva);          // effective ISA during analysis (b->isa_runs, else image_isa_at)
void finalize_isa_runs(Builder* b);                    // sorts & coalesces b->isa_runs
bool run_worklist(Builder* b);                // discover.cpp: decodes everything on the work stack
void predecode(Builder* b);                   // discover.cpp: fills the decode cache from .pdata ranges on jobs
void decode_overlap(Builder* b, Rva start);   // overlaps.cpp: second stream through bytes the main stream owns

bool cancelled(const Builder* b);
// Adds the time since `t0` (timer_now()) to a pass of the stats.
void pass_time(Builder* b, u32 pass, f64 t0);
u32 seg_runs_cs(const SegRun* runs, u32 n, Rva rva);   // analysis.cpp: x86-16 code segment of rva, or NO_CS
bool is_noreturn_target(const Builder* b, Rva rva);
bool is_user_deleted(const Builder* b, Rva rva);   // user deleted the function at rva

void collect_fixed_seeds(Builder* b);         // discover.cpp: entry, exports, .pdata, TLS, CFG, SafeSEH
bool discover(Builder* b);                    // discover.cpp: one recursive-descent round over all seeds
bool build_cfg(Builder* b);                   // cfg.cpp: sorted insns -> blocks, edges, functions, noreturn
bool resolve_vsa(Builder* b);                 // vsa_pass.cpp: PIR VSA feedback for unresolved indirect jumps/calls
u32 insn_index_of(const Builder* b, Rva rva); // cfg.cpp: sorted instruction starting at rva (after build_cfg), or NONE
void resolve_pic(Builder* b);                 // pic.cpp: x86 PIC base registers -> absolute operand targets
void resolve_arm_pcrel(Builder* b);           // arm_pcrel.cpp: ARM64 ADRP+ADD/LDR/BR & ARM32/Thumb MOVW/MOVT/literal-pool resolution
void collect_noreturn(Builder* b, Vec<Rva>* out);   // cfg.cpp: noreturn import slots + function starts, sorted
void name_entry_main(Analysis* a);           // entry_main.cpp: main / WinMain behind the CRT startup (after the tables)
void name_functions(Builder* b);              // cfg.cpp: export names, j_<import> thunks (final round only)
void name_functions_tables(const Program* prog, Arena* arena, Func* funcs, u32 func_count, const Block* blocks,
                           const Insn* insns, const SigHit* sig_hits, u32 sig_hit_count);
bool build_xrefs(Builder* b);                 // xrefs.cpp
// `mov reg, imm32` / `mov r/m, imm32` / `push imm32` (immrefs.cpp): the immediate is the instruction's last 4 bytes.
bool x86_imm_opcode(const u8* p, u32 avail, bool x64);
bool add_imm_xrefs(Builder* b);               // immrefs.cpp: immediates that are addresses (no relocations)
bool find_strings(Builder* b);                // strings.cpp
void prepare_signatures(Builder* b);          // sigpass.cpp: the sets for this image
void match_signatures(Builder* b);            // sigpass.cpp: after each round's CFG, before the noreturn set
const SigHit* sig_hit_at(const Builder* b, Rva rva);
bool vm_analyze(Analysis* a, const AnalysisOptions* opts);
