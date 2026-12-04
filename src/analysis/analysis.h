#pragma once
// Auto-analysis of a loaded Program: one immutable "generation" of tables (DESIGN.md §6.2, §6.4).
// analysis_run builds everything into the generation's own arena; afterwards readers on any thread only read.
#include "analysis/depth.h"
#include "analysis/program.h"
#include <atomic>

constexpr u32 NONE = 0xFFFFFFFFu;     // "no id" for u32 table indices

enum ByteFlag : u8 {                  // one byte per image byte: O(1) "what is at X"
    BF_CODE = 1,                      // first byte of an instruction
    BF_CODE_TAIL = 2,                 // other bytes of an instruction
    BF_STRING = 4,                    // part of a string literal
    BF_FUNC_START = 8,
    BF_BLOCK_START = 16,
    BF_XREF_TO = 32,                  // something references this address
    BF_DATA = 64,                     // known data inside code (jump tables): never decoded
    BF_OVERLAP = 128,                 // also covered by an instruction of an overlapping stream (lowlevel.h)
};

enum BlockFlags : u16 {
    BLK_RET = 1,                      // ends with ret
    BLK_TAILCALL = 2,                 // ends with a jump to another function's start
    BLK_NORETURN_CALL = 4,            // ends with a call that doesn't return
    BLK_INDIRECT = 8,                 // ends with an unresolved indirect jump (switch tables: M4)
    BLK_TRAP = 16,                    // ends with int3 / ud2 / hlt / __fastfail
    BLK_SWITCH = 32,                  // ends with a jump table (successors are the cases)
};

enum EdgeKind : u8 { EDGE_FALL, EDGE_JUMP, EDGE_COND_TAKEN, EDGE_COND_FALL, EDGE_SWITCH,
                     EDGE_EH /* try region -> handler: only in graph/callgraph.h FlowGraph (bytecode), never in Analysis.edges */ };

enum FuncFlags : u32 {                // why the function exists + properties
    FN_ENTRY = 1 << 0,
    FN_EXPORT = 1 << 1,
    FN_PDATA = 1 << 2,                // primary .pdata entry
    FN_CALL = 1 << 3,                 // direct call target
    FN_TLS = 1 << 4,
    FN_GUARD = 1 << 5,                // CFG valid call target
    FN_SEH = 1 << 6,                  // SafeSEH handler
    FN_DATA_PTR = 1 << 7,             // pointer from data (vtables, callback tables)
    FN_ORPHAN = 1 << 8,               // code not reachable from any known function start
    FN_JUMP = 1 << 9,                 // jump target that starts after inter-function padding (tail-called leaf)
    FN_SYMBOL = 1 << 10,              // file symbol table / function-starts table (non-PE formats)
    FN_USER = 1 << 11,                // created by the user (database, DESIGN.md §6.2)
    FN_PDB = 1 << 12,                 // PDB procedure / function public
    FN_GAP = 1 << 13,                 // gap analysis: unclaimed code after padding with a plausible prologue
    FN_VTABLE = 1 << 14,              // slot of an RTTI-described vftable
    FN_EH = 1 << 15,                  // EH funclet (filter / finally / catch / unwind) from exception metadata
    FN_NORETURN = 1 << 16,
    FN_THUNK = 1 << 17,               // single jump to an import (or another function)
    FN_DEBUG = 1 << 18,               // DWARF subprogram, Go pclntab function, Mach-O __eh_frame FDE
    FN_SIG = 1 << 19,                 // named by a library signature (sig/sig.h)
};

enum XrefKind : u8 {                  // order matters: when one site has several, the lowest kind is kept
    XREF_CALL, XREF_JUMP, XREF_READ, XREF_WRITE, XREF_OFFSET, XREF_DATA_PTR,
};

enum StrEnc : u8 { STR_ASCII, STR_UTF16 };

struct Block {
    Rva start;
    u32 size;
    u32 first_insn, insn_count;
    u32 first_edge;                   // successors: edges[first_edge .. + edge_count), all inside the function
    u16 edge_count;
    u16 flags;                        // BlockFlags
    u32 func;
};

struct Edge {
    u32 from, to;                     // block ids
    u8 kind;                          // EdgeKind
};

struct Func {
    Rva start, end;                   // end = highest block end (chunks may lie before start)
    u32 first_block, block_count;     // blocks of a function are contiguous, sorted by start
    u32 entry_block;
    u32 insn_count;
    u32 flags;                        // FuncFlags
    u8 isa;                           // Isa of its code (fmt/image.h): x86-only passes skip bytecode functions
    const char* name;                 // export / thunk / method name (display form), or null (shown as sub_<va>)
};

struct Xref {
    Rva from, to;                     // from: instruction start or data address
    u8 kind;                          // XrefKind
};

struct StrLit {
    Rva rva;
    u32 len;                          // characters, without the terminator
    u8 enc;                           // StrEnc
};

struct ObjcSend;
struct SigHit;
struct CryptoHit;
struct SyscallSite;
struct OverlapInsn;
struct DynImport;

// x86-16: a run of instructions decoded with one code segment (linear base of CS). Far jmp / call set the segment of
// their target; near branches and fall-through keep it; seeds take the 64 KiB-aligned segment of their address.
struct SegRun {
    Rva start, end;                   // [start, end)
    u32 cs_base;
};
constexpr u32 NO_CS = 0xFFFFFFFFu;

// Per-pass wall time (AnalysisStats.ms_pass): what `info` prints as the pass table.
enum AnalysisPass : u8 {
    PASS_PREPARE,       // fixed seeds, signature index, noreturn imports, RTTI scan
    PASS_WORKLIST,      // recursive descent (incl. overlap decoding)
    PASS_SWITCHES,      // jump-table slices
    PASS_META_SEEDS,    // EH / vftable seeds
    PASS_DATA_PTRS,     // pointers from data
    PASS_GAPS,          // gap analysis
    PASS_CFG,           // sort, blocks, functions
    PASS_NORETURN,      // noreturn inference
    PASS_SIGS,          // signature matching
    PASS_XREFS,
    PASS_STRINGS,
    PASS_EH_TABLES,
    PASS_FRAMES,
    PASS_FINISH,        // labels, copies into the generation arena
    PASS_OBJC,
    PASS_CRYPTO,
    PASS_SYSCALLS,
    PASS_DYNIMPORTS,    // GetProcAddress / dlsym / hashed export lookups (dynimport.h)
    PASS_COUNT
};
const char* analysis_pass_name(u32 pass);

struct AnalysisStats {
    f64 ms_discover, ms_cfg, ms_xrefs, ms_strings, ms_depth, ms_total;   // ms_depth: EH tables + RTTI + frames
    u32 rounds;                       // discovery rounds until the noreturn set was stable
    u32 noreturn_funcs;
    u32 indirect_jumps;               // unresolved: neither a table, a constant, a pointer variable nor a loaded value
    u32 computed_jumps;               // indirect jumps through function pointers / loaded values (dispatch, tail calls)
    u32 switches;                     // recovered jump tables
    u32 bad_paths;                    // flows that ran into undecodable bytes / overlaps / non-code
    u32 sig_sets;                     // signature sets used
    u32 sig_matches;                  // functions named by signatures
    f64 ms_sigs;
    f64 ms_pass[PASS_COUNT];          // AnalysisPass
};

struct Analysis {
    const Program* prog;
    Arena arena;
    u8* bytes;                        // ByteFlag per image byte
    Insn* insns; u32 insn_count;      // decoded code only, sorted by rva
    Block* blocks; u32 block_count;   // grouped by function, then by start
    Edge* edges; u32 edge_count;
    Func* funcs; u32 func_count;      // sorted by start
    Xref* xrefs; u32 xref_count;      // sorted by (to, from)
    u32* xrefs_by_from;               // indices into xrefs, sorted by (from, to)
    StrLit* strings; u32 string_count;   // sorted by rva
    ObjcSend* objc_sends; u32 objc_send_count;   // objc_msgSend sites with a known selector (objc.h), by call
    SigHit* sig_hits; u32 sig_hit_count;         // library signature matches (sig/sig.h), sorted by rva
    SegRun* seg_runs; u32 seg_run_count;         // x86-16 only, sorted by start
    IsaRange* isa_runs; u32 isa_run_count;       // ARM32/Thumb interworking & ARM64EC runs discovered, sorted by rva
    CryptoHit* crypto; u32 crypto_count;         // crypto tables / constants (crypto.h), sorted by rva
    SyscallSite* syscalls; u32 syscall_count;    // system call sites with their numbers / names (lowlevel.h), sorted
    OverlapInsn* overlaps; u32 overlap_count;    // instructions of overlapping streams (lowlevel.h), sorted by rva
    DynImport* dynimports; u32 dynimport_count;  // run-time export lookups (dynimport.h), sorted by site
    // Analysis depth (depth.h)
    SwitchTable* switches; u32 switch_count;     // recovered jump tables, sorted by jmp
    EhTables eh;
    RttiTables rtti;
    FrameTables frames;
    MetaLabel* labels; u32 label_count;              // metadata labels (vftables, RTTI / EH structures), sorted by rva
    AnalysisStats stats;
    // Set by analysis_run_cached (db/an_cache.h): hash of every input of this generation (0 = unknown, not cached)
    // and whether the tables came from a .pgdb instead of a run. A new table here needs a row in db/an_cache.cpp.
    u8 input_key[32];
    bool from_cache;
    // Derived in-arena lookup directory (not serialized; rebuilt by an_build_lookup after analysis / cache load / vm_analyze).
    struct AnLookup* lookup;
};

void an_build_lookup(Analysis* a);
void an_build_dynimport_lookup(Analysis* a);
const DynImport* an_lookup_dynimport_slot(const Analysis* a, Rva slot);

enum AnalysisPhase : u32 { AP_IDLE, AP_DISCOVER, AP_CFG, AP_XREFS, AP_STRINGS, AP_LATE, AP_DONE, AP_COUNT };
const char* analysis_phase_name(u32 phase);

enum AnalysisPreviewStage : u32 {
    APV_NONE = 0,
    APV_ROUND1 = 1,                   // after discovery round 1 (insns, CFG, funcs, switches, RTTI, sigs)
    APV_CORE = 2,                     // after core tables finalized (adds xrefs, strings, EH, frames), before late passes
};
// Called on the analysis thread with a self-contained partial Analysis (`preview`) during a long run. The callee
// takes ownership of `preview` (must call analysis_free when done).
typedef void (*AnalysisPreviewFn)(void* user, Analysis* preview, u32 stage);

struct AnalysisProgress {             // written by the analysis thread, read by the UI
    std::atomic<u32> phase;
    std::atomic<u32> round;
    std::atomic<u32> insns;           // instructions decoded so far in this round
    std::atomic<bool> cancel;         // set by the UI to stop early
    AnalysisPreviewFn on_preview;     // optional: publish partial previews while analysis continues
    void* preview_user;
    f64 preview_after_s;              // min wall time before emitting a preview (0 = always when on_preview is set)
};

// User edits that steer re-analysis (built from the database user tables, db_analysis_options).
struct AnalysisRange {
    Rva rva;
    u32 size;
};
struct UserFuncHint {
    Rva start;
    Rva end;                          // RVA_NONE: extent by flow; else unowned code up to `end` joins the function
};
struct AnalysisOptions {
    const UserFuncHint* funcs; u32 func_count;          // create function (FN_USER seeds)
    const Rva* deleted; u32 deleted_count;              // sorted: never a function start (code joins the previous function)
    const Rva* code; u32 code_count;                    // define code: decoded, not a function start
    const AnalysisRange* data; u32 data_count;          // define data / string, undefine: never decoded
    const AnalysisRange* strings; u32 string_count;     // define string: a string literal starts here
    // Library signatures: the bundled sets for the image's format / arch (data/sigs) plus these .pgsig files.
    const char* const* sig_files; u32 sig_file_count;
    bool no_default_sigs;
};

// Runs the full auto-analysis. `progress` and `opts` may be null. False when cancelled or out of memory (`a` is
// then freed). Bytecode (Image.vm, docs/MANAGED.md §2.4): the x86 pipeline runs on x86 code only (IsaRanges are
// data to it); methods are decoded through the ISA table and merged in by vm_analyze (analysis/vm_pass.cpp).
bool analysis_run(const Program* p, Analysis* a, AnalysisProgress* progress, const AnalysisOptions* opts = nullptr);
// The bytecode part (vm_pass.cpp): decodes every method with code, builds its blocks / edges / function (exact
// extents), xrefs from branch / call / data operands, the module's literals as strings, and merges them into the
// tables of `a` (renumbering functions / blocks). No-op without a module.
bool vm_analyze(Analysis* a);
bool vm_empty_tables(Analysis* a);      // empty (non-null) tables for an image without x86 code
// Is the instruction at rva bytecode (not x86)?
inline bool an_is_vm_code(const Analysis* a, Rva rva) { return !isa_is_native(image_isa_at(&a->prog->img, rva)); }
// Effective ISA at `rva`: checks a->isa_runs first, then falls back to image_isa_at(&a->prog->img, rva).
u8 an_isa_at(const Analysis* a, Rva rva);
void analysis_free(Analysis* a);

// ---- queries (binary searches over the sorted tables) ----

u32 an_insn_at(const Analysis* a, Rva rva);             // instruction starting exactly at rva, or NONE
u32 an_insn_containing(const Analysis* a, Rva rva);     // instruction covering rva, or NONE
u32 an_insn_lower_bound(const Analysis* a, Rva rva);    // first instruction with rva >= rva
u32 an_func_at(const Analysis* a, Rva rva);             // function starting exactly at rva, or NONE
u32 an_func_containing(const Analysis* a, Rva rva);     // function owning the instruction at rva, or NONE
u32 an_string_at(const Analysis* a, Rva rva);           // string starting exactly at rva, or NONE
const SigHit* an_sig_at(const Analysis* a, Rva rva);    // signature match of the function at rva, or null
// Names of library functions that never return (exit, abort, ExitProcess, __cxa_throw, ...): cfg.cpp.
bool is_noreturn_name(const char* name);
// x86-16: linear base of the code segment the instruction at rva was decoded with; X86_CS_UNKNOWN elsewhere.
u64 an_cs_base(const Analysis* a, Rva rva);
// Xrefs to `rva`: returns the count, *first = index of the first one in a->xrefs.
u32 an_xrefs_to(const Analysis* a, Rva rva, u32* first);
// Xrefs from `rva`: returns the count, *first = index of the first one in a->xrefs_by_from.
u32 an_xrefs_from(const Analysis* a, Rva rva, u32* first);

// Display name of an address: export / import / function (sub_) / label (loc_) / string (a...) / data (data_),
// or null when nothing is known there. The result points at a stable name or into `buf`.
const char* an_name_at(const Analysis* a, Rva rva, char* buf, u32 cap);
const char* an_func_name(const Analysis* a, u32 func, char* buf, u32 cap);
// Printable (escaped, truncated) contents of a string literal.
u32 an_string_text(const Analysis* a, u32 str, char* buf, u32 cap);
// Formats the instruction at `rva` with analysis names (SymbolizeFn with user = Analysis).
u32 an_format_insn(const Analysis* a, Rva rva, char* buf, u32 cap);
const char* xref_kind_name(u8 kind);

// Analysis depth queries (depth.cpp).
const SwitchTable* an_switch_at(const Analysis* a, Rva jmp);     // jump table of the indirect jump at `jmp`
const char* an_label_at(const Analysis* a, Rva rva);             // metadata label (vftable, RTTI, EH), or null
const Frame* an_frame_of(const Analysis* a, u32 func);           // stack frame of a function id
const EhFunc* an_eh_of(const Analysis* a, Rva func_start);       // EH metadata of the function starting there
const EhFunclet* an_funclet_at(const Analysis* a, Rva start);    // funclet starting there (parent link)
const Vtable* an_vtable_at(const Analysis* a, Rva rva);          // vftable whose first slot is at rva

// RTTI class hierarchy & virtual call queries (depth.cpp).
struct RttiVcallInfo {
    Rva target;                       // concrete devirtualized target RVA when unique, else RVA_NONE
    Rva proto_rva;                    // representative slot function RVA (for prototype lookup), or RVA_NONE
    char method[128];                 // short method name ("area", "~FxShape", "vfunc_1"), "" if unknown
    bool unique;                      // true when target is the single possible callee
};
bool an_rtti_is_base(const Analysis* a, u32 derived, u32 base);
u32 an_rtti_class_by_name(const Analysis* a, const char* name);
const Vtable* an_rtti_vtable_of(const Analysis* a, u32 cls, u32 offset);
Rva an_vtable_slot(const Analysis* a, const Vtable* vt, u32 slot);
bool an_rtti_method_name(const Analysis* a, Rva target, char* out, u32 cap);
bool an_rtti_vcall_resolve(const Analysis* a, const char* class_or_type, u32 vtable_off, u32 slot, RttiVcallInfo* out);
// Parses user input: hex VA (0x optional), sub_/loc_/data_<va>, or a symbol / function name. RVA_NONE if unknown.
Rva an_resolve(const Analysis* a, const char* text);
// The program's own entry function behind the runtime startup code (entry_main.cpp): main / wmain / WinMain /
// wWinMain / DllMain, from how the startup code calls it (MSVC / MinGW CRT, glibc __libc_start_main, Go, Rust,
// Delphi). The analysis names it (and _DllMainCRTStartup on PE DLLs) when nothing else did (no symbol, PDB,
// signature or other function of that name).
enum EntryMainKind : u8 { EM_NONE, EM_MAIN, EM_WMAIN, EM_WINMAIN, EM_WWINMAIN, EM_DLLMAIN };
struct EntryMain {
    Rva rva;                          // the function
    Rva call;                         // the startup code's call to it (ELF: the __libc_start_main call)
    u8 kind;                          // EntryMainKind
};
bool an_find_main(const Analysis* a, EntryMain* out);
const char* entry_main_name(u8 kind);
// Short letters for FuncFlags (E entry, X export, P pdata, C call, T tls, G cfg, S seh, D data ptr, B tail-jump
// target, Y file symbol, A gap, V vtable slot, H EH funclet, O orphan, N noreturn, J thunk) into buf.
const char* func_flag_letters(u32 flags, char* buf, u32 cap);
