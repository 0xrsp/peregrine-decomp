#pragma once
// An opened binary: mapped file, loaded image, symbols and (M0) a linear-sweep instruction table.
// M1 replaces the linear sweep with recursive descent + functions / blocks / xrefs (PLAN.md §6.5).
#include "arch/x86.h"
#include "core/arena.h"
#include "core/file.h"
#include "fmt/image.h"

enum SymKind : u8 { SYM_ENTRY, SYM_EXPORT, SYM_IMPORT };

struct Symbol {
    Rva rva;
    u8 kind;            // SymKind
    const char* name;
};

struct Program {
    Arena arena;        // image tables, symbols, names
    Arena insn_arena;   // the instruction table and nothing else, so it stays one contiguous array
    MappedFile file;
    Image img;
    char path[1024];    // UTF-8

    Symbol* syms; u32 sym_count;      // sorted by rva
    Insn* insns; u32 insn_count;      // sorted by rva (linear sweep of executable segments)

    f64 load_ms, sweep_ms;
};

bool program_open(Program* p, const wchar_t* path, char* err, u32 err_cap);
void program_close(Program* p);

inline u64 program_va(const Program* p, Rva rva) { return p->img.base + rva; }
// RVA of `va`, or RVA_NONE when it is outside the image.
Rva program_rva(const Program* p, u64 va);

const Symbol* program_symbol_at(const Program* p, Rva rva);    // exact match or null
u32 program_insn_lower_bound(const Program* p, Rva rva);      // first instruction with insn.rva >= rva

// SymbolizeFn for x86_format: `user` is the Program.
const char* program_symbolize(void* user, u64 va);
// Formats the instruction at `rva` (symbolized). Returns the decoded length (0: invalid byte).
u32 program_format_insn(const Program* p, Rva rva, char* buf, u32 cap);
