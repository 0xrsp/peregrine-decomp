#pragma once
// Dynamic imports (DESIGN.md §6.5 "later passes", §6.15): functions a program finds at run time instead of through its
// import table, for names, the decompiler and cross-program links in projects.
//   DI_MODULE   LoadLibrary* / GetModuleHandle* / dlopen with a constant name: the library (and the global the handle is
//               kept in). Lists libraries loaded at run time as dependencies.
//   DI_PROC     GetProcAddress / dlsym with a constant name or ordinal; the module from the handle argument (a
//               LoadLibrary / GetModuleHandle result, a handle global, or a wrapper's argument). Resolver wrappers
//               (`FARPROC get(const char* name) { return GetProcAddress(h, name); }`) are followed one level per round.
//               So are other libraries' lookup functions, known by name (*ProcAddr*, *LoadFunction*), imported or
//               looked up themselves: Plat_GetModuleProcAddress, vkGetInstanceProcAddr, wglGetProcAddress.
//   DI_HASH     Export lookups by FNV-1a hash (lazy_importer and similar PEB walkers: `(h ^ c) * 0x01000193` over export
//               names, compared against a constant; dynhash.cpp). The constants of the hash loop's function (and of
//               its callers when unoptimised builds keep the loop in a helper) are cracked with the function's moved
//               constants as bases (lazy_importer randomizes the basis per call site) or the standard 0x811C9DC5, also
//               in gcc's `x == H * prime^-1` form. Names are cracked against the export names of the local System32
//               DLLs here, and against the export names of a project's programs by the workspace (db/workspace.cpp).
//               `use` / `slot` follow the export's address from the path where the hash matched.
//   DI_TABLE    A whole table of pointers filled by one call (a function named *GetProcAddresses: library, count, array
//               of names, array of pointers): the table, followed by a DI_PROC record (DIF_TABLE) per entry. `use` is a
//               function that returns the table, so calls through its result have names too (an_table_member).
// The resolved pointer is followed forward from the resolving call: the global it is stored in (`slot`, named
// dyn_<name>) and / or the first indirect call / jump through it (`use`).
#include "analysis/analysis.h"

enum DynImportKind : u8 { DI_MODULE, DI_PROC, DI_HASH, DI_TABLE };

enum DynImportFlags : u8 {
    DIF_ORDINAL = 1,                // DI_PROC by ordinal (`ordinal` set, no name)
    DIF_WRAPPER = 2,                // through a resolver wrapper (site = the call of the wrapper)
    DIF_NOCASE = 4,                 // DI_HASH: matched with ASCII case folding
    DIF_MODULE_HASH = 8,            // DI_HASH: the hash of a module name (`lib` set, no name)
    DIF_STD_BASIS = 16,             // DI_HASH: the standard FNV-1a basis
    DIF_TABLE = 32,                 // DI_PROC: an entry of the DI_TABLE record with the same site
};

struct DynImport {                  // sorted by site; a DI_TABLE record is followed by its entries (by slot)
    Rva site;                       // the resolving call (DI_HASH: the `cmp` against the hash)
    Rva use;                        // first indirect call / jump through the result, RVA_NONE (DI_TABLE: a function
                                    // returning the table)
    Rva slot;                       // global the result is stored in (DI_MODULE: the handle), RVA_NONE
    u32 func;                       // containing function, NONE
    const char* name;               // export name (null: by ordinal, or a hash not cracked yet)
    const char* lib;                // library as written ("user32.dll", "USER32"), null when unknown
    u32 hash;                       // DI_HASH: the compared constant; DI_TABLE: number of entries
    u32 basis;                      // DI_HASH: the FNV basis that matched (0 while not cracked)
    u16 ordinal;
    u8 kind;                        // DynImportKind
    u8 flags;                       // DynImportFlags
};

// Runs over a finished analysis (analysis_run calls it): fills a->dynimports. False only when out of memory.
bool dynimport_scan(Analysis* a);
const DynImport* an_dynimport_at(const Analysis* a, Rva site);
// The record whose slot / use is `rva` (an import-like pointer global, or an indirect call through a resolved
// pointer), else null. DI_PROC / DI_HASH with a name only.
const DynImport* an_dynimport_slot(const Analysis* a, Rva slot);
const DynImport* an_dynimport_use(const Analysis* a, Rva use);
// A function the program imports this way (not a library load, not an unknown name): what import lists show, at the
// pointer's global, else the call through it, else the lookup.
inline bool dynimport_is_function(const DynImport& d) {
    return d.kind != DI_MODULE && d.kind != DI_TABLE && !(d.flags & DIF_MODULE_HASH) && (d.name || (d.flags & DIF_ORDINAL));
}
inline Rva dynimport_addr(const DynImport& d) { return d.slot != RVA_NONE ? d.slot : d.use != RVA_NONE ? d.use : d.site; }
// Entry at byte offset `off` of the table function `func` (its start) returns, null when it returns none.
const DynImport* an_table_member(const Analysis* a, Rva func, u32 off);
// Is this the name of a function that fills such a table?
bool dynimport_table_loader(const char* name);
const char* dynimport_kind_name(u8 kind);
// "user32.dll!MessageBoxA", "user32!#7", "hash 0x1234ABCD", "kernel32.dll" into buf.
const char* dynimport_text(const DynImport* d, char* buf, u32 cap);

// FNV-1a 32 over a NUL-terminated name with the given basis; `nocase` folds A-Z to a-z (lazy_importer's
// LAZY_IMPORTER_CASE_INSENSITIVE). Wide names hash their low bytes (what lazy_importer does with BaseDllName).
u32 dyn_fnv1a(const char* s, u32 basis, bool nocase);
constexpr u32 FNV1A_BASIS = 0x811C9DC5u;
constexpr u32 FNV1A_PRIME = 0x01000193u;
// Basis candidates of the hash function `func` (its moved 32-bit constants, the high halves of offset:hash pairs, plus
// the standard basis). Returns how many were stored.
u32 dyn_hash_bases(const Analysis* a, u32 func, u32* out, u32 max);
