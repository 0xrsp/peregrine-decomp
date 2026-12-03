#pragma once
// Builder state and pass entry points of the analysis-depth passes (switch.cpp, eh.cpp, rtti.cpp, gaps.cpp,
// frames.cpp). Included by internal.h; only analysis/*.cpp see it.
#include "analysis/depth.h"
#include "fmt/image.h"
#include "core/vec.h"

struct Builder;

// Code at `chunk` belongs to the function that owns the instruction at `anchor` (EH handler bodies reached only
// through metadata, x86 __finally blocks entered with a local call).
struct ChunkLink {
    Rva chunk;
    Rva anchor;
};

// x86 EH metadata found in code (per round; eh_build turns them into EhFunc records once functions exist).
struct SehRef {                         // push offset scopetable
    Rva anchor;                         // the push
    Rva table;
    Rva handler;                        // _except_handler3/4 pushed right after (inline registration), RVA_NONE
    u8 kind;                            // EHK_SEH3 / EHK_SEH4
};
struct CxxRef {                         // __ehhandler$ stub: mov eax, offset FuncInfo; jmp __CxxFrameHandler3
    Rva anchor;                         // the mov
    Rva funcinfo;
    Rva parent_anchor;                  // push offset <stub> in the parent's prologue, RVA_NONE if not found
};

struct JccRef {                         // a direct jump / conditional branch by target (switch.cpp)
    Rva target, from;
    u32 insn;                           // its index (ties between equal targets go in insn order)
};

struct DepthState {
    // switch.cpp (reset every discovery round)
    Vec<u32> ind_jumps;                 // insn indices of indirect jumps not resolved yet
    Vec<SwitchTable> switches;
    u32 computed_jumps;                 // indirect jumps through pointers / values that are not tables
    u32 sw_tried_insns;                 // insns.count at the last resolve_switches pass (nothing new: skip)
    Vec<JccRef> sw_refs;                // branches of insns[0 .. sw_refs_insns) by (target, insn): two sorted lists,
    Vec<JccRef> sw_recent;              // the recent additions merged into sw_refs once they are many
    u32 sw_refs_insns;
    Vec<u32> sw_jumped;                 // insns below sw_refs_insns that became direct jumps since (not in sw_refs)
    // eh.cpp
    Vec<ChunkLink> links;               // per round
    Vec<Rva> not_funcs;                 // per round, sorted after eh_seed: call targets that are funclet bodies
    Vec<Rva> eh_sites;                  // per round: data words consumed by EH metadata (not function pointers)
    u32 eh_scanned;                     // per round: insns[0 .. eh_scanned) were searched for scope-table pushes
    bool eh_x64_seeded;                 // per round: x64 UNWIND_INFO handler data seeded
    Vec<SehRef> seh_refs;               // per round (x86)
    Vec<CxxRef> cxx_refs;               // per round (x86)
    Vec<ChunkLink> eh_pushes;           // per round (x86): push offset <code> (chunk = target, anchor = push)
    Vec<EhFunc> eh_funcs;               // final tables (eh_build)
    Vec<EhScope> eh_scopes;
    Vec<EhTry> eh_tries;
    Vec<EhCatch> eh_catches;
    Vec<EhUnwind> eh_unwinds;
    Vec<EhIpState> eh_ips;
    Vec<EhFunclet> eh_funclets;
    Vec<EhCallSite> eh_sites_it;        // Itanium call sites (eh_itanium.cpp)
    struct ItaniumEh* itanium;          // parsed .eh_frame + LSDAs (ELF / Mach-O), built once; null otherwise
    // rtti.cpp (image-only: built once before the rounds)
    Vec<RttiClass> classes;
    Vec<RttiBase> bases;
    Vec<Vtable> vtables;
    Vec<Rva> vslots;                    // virtual function targets (seeds every round)
    // frames.cpp
    Vec<Frame> frames;
    Vec<FrameSlot> slots;
    // labels from all passes
    Vec<MetaLabel> labels;
};

void depth_free(DepthState* d);

// switch.cpp: resolves pending indirect jumps (register-based / relative / two-level tables). Pushes the case
// targets as work; returns the number of jumps resolved.
u32 resolve_switches(Builder* b);
// switch.cpp: the same evaluation for an x86 `jmp [idx*4 + table]` right when it is decoded (index tables, guards
// further up). False: discover.cpp falls back to the guard-before-jump / relocation-run heuristic.
bool resolve_table_now(Builder* b, u32 ii);
// eh.cpp: per round, after the first worklist: x86 scope tables found from `push offset scopetable` and x64 scope
// tables from UNWIND_INFO; seeds handler bodies and filters as code linked to their parent. Returns work added.
u32 eh_seed(Builder* b);
// eh.cpp: final tables (after the last round, functions known).
bool eh_build(Builder* b);
// rtti.cpp: COL -> TypeDescriptor -> hierarchy, vftables (image-only, once). Then per round: seeds slots.
bool rtti_scan(Builder* b);
u32 rtti_seed(Builder* b);
// rtti.cpp: auto-names unnamed vtable slot functions in stripped binaries using RTTI class hierarchies.
void rtti_name_functions(Builder* b);
// rtti.cpp: vftables without RTTI (/GR- builds), detected from vptr stores after xrefs are built.
void rtti_scan_no_rtti(Builder* b);
// gaps.cpp: conservative gap analysis over unclaimed executable bytes. Returns seeds added.
u32 gap_seed(Builder* b);
// gaps.cpp: unclaimed code at `start` decodes linearly to a terminator without unusual instructions.
bool plausible_code(const Builder* b, Rva start);
// frames.cpp: per-function stack frames (after the final round).
bool build_frames(Builder* b);
// Labels sorted by rva (after all passes).
void sort_labels(Builder* b);

bool is_not_func(const Builder* b, Rva rva);

// Non-PE images (ELF / Mach-O / objects): Itanium C++ ABI metadata.
// rtti_itanium.cpp: typeinfo objects (_ZTI / structural), class hierarchies, vtables (_ZTV / structural) into the
// same classes / bases / vtables tables as the MSVC pass; slots become vslots. Called by rtti_scan.
bool itanium_rtti_scan(Builder* b);
// eh_itanium.cpp: LSDA landing pads seeded as code of their function (per round, from eh_seed) and the final
// EhFunc / EhCallSite / EhCatch records (from eh_build).
u32 itanium_eh_seed(Builder* b);
bool itanium_eh_build(Builder* b);
void itanium_eh_free(DepthState* d);
inline bool image_is_pe(const Image* img) { return img->format == FMT_PE || img->format == FMT_TE; }
