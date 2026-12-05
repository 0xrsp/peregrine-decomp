#pragma once
// C function recompilation and linking against an existing PE or ELF binary (x86 / x64).
// Generates a type/symbol preamble matching Peregrine's decompiler output, compiles with an external compiler
// (clang / clang-cl / cl / gcc) or the vendored TinyCC fallback, links the resulting COFF .obj / ELF .o directly
// against the loaded binary's symbols/imports/globals, and places the machine code either in-place or inside
// `.pgpatch` with a trampoline JMP at the original function entry.
#include "analysis/analysis.h"
#include "core/vec.h"
#include "db/db.h"
#include "export/grow.h"

enum RecompileBackend : u8 {
    RECOMP_AUTO = 0,        // external clang -> clang-cl -> gcc -> cl -> vendored TinyCC fallback
    RECOMP_CLANG = 1,
    RECOMP_MSVC = 2,
    RECOMP_GCC = 3,
    RECOMP_TCC = 4,
    RECOMP_BACKEND_COUNT = 5,
};

const char* recompile_backend_name(u8 backend);

struct RecompileOpts {
    u8 backend = RECOMP_AUTO;
    const char* custom_compiler = nullptr;  // optional explicit compiler executable path (UTF-8)
    u8 opt_level = 2;                       // 0, 1, or 2
    bool prefer_in_place = true;            // patch in-place if compiled bytes fit and need no extra RW data
};

struct RecompileResult {
    bool ok;
    char err[2048];             // diagnostics on failure: "line L:C: message" lines map to the edited source
    char warn[2048];            // compiler warnings on success (same format)
    char backend_used[64];
    bool grew;                  // true: placed at alloc_rva in .pgpatch with trampoline at func_rva
    Rva func_rva;
    u32 orig_func_size;         // contiguous size of original function at func_rva
    Rva alloc_rva;              // func_rva if !grew, else allocated RVA in .pgpatch
    Vec<u8> code_bytes;         // final relocated bytes placed at alloc_rva (NOP-padded if in-place)
    Vec<u8> tramp_bytes;        // trampoline bytes at func_rva if grew (empty if !grew)
    Vec<GrowReloc> base_relocs; // absolute-address sites needing PE ASLR base relocations
};

void recompile_result_free(RecompileResult* r);

// Detects available compiler backends and writes a short human-readable summary into `buf`.
void recompile_detect_summary(const char* custom_compiler, char* buf, u32 cap);

// Computes the contiguous byte length of `func_idx` starting at `a->funcs[func_idx].start` (up to its end
// or the start of any interleaved function/gap) for in-place patching / trampoline sizing.
u32 recompile_func_span(const Analysis* a, u32 func_idx);

// Builds an editable C function source string from `decompiled_c` (cleaning/preserving signature + body).
bool recompile_prepare_source(const Analysis* a, Database* db, u32 func_idx, const char* decompiled_c,
                              Vec<char>* out_src);

// Compiles and links `edited_c` to replace function `func_idx` (starting at `a->funcs[func_idx].start`).
// `grow_alloc_rva` is the RVA inside `.pgpatch` to use if the compiled function cannot fit in-place
// (pass `vcs_alloc_rva` / `grow_section_rva` + cursor; may be RVA_NONE if growth is unavailable).
// Does NOT mutate `db` or `prog`; caller commits `RecompileResult` into `PatchVcs` when desired.
bool recompile_function(const Program* prog, const Analysis* a, Database* db, u32 func_idx,
                        const char* edited_c, Rva grow_alloc_rva, const RecompileOpts* opts,
                        RecompileResult* out);

// The same in three steps, so the compiler can run on a worker thread (the Edit function panel's background test
// compile): prepare (reads prog / a / db) builds the translation unit and picks the compiler; compile touches only
// the job and is safe on any thread; link (reads prog / a / db again) places the object. Free the job afterwards.
struct RecompileJob;
RecompileJob* recompile_job_prepare(const Program* prog, const Analysis* a, Database* db, u32 func_idx,
                                    const char* edited_c, const RecompileOpts* opts, RecompileResult* out);
bool recompile_job_compile(RecompileJob* job, RecompileResult* out);
bool recompile_job_link(RecompileJob* job, const Program* prog, const Analysis* a, Database* db, Rva grow_alloc_rva,
                        RecompileResult* out);
void recompile_job_free(RecompileJob* job);
