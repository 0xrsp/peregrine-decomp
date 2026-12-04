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
//   DI_HASH     Export lookups by name hash (PEB walkers: lazy_importer, Metasploit block_api, ReflectiveLoader,
//               SysWhispers / Hell's Gate syscall stubs, obfusheader.h, the HashDB schemes; analysis/apihash.h). The
//               constants of hash functions and those passed to them are candidates; the catalog's schemes (with
//               the functions' constants as seeds / XOR keys: lazy_importer randomizes the FNV basis per call site)
//               crack them against the export names of the local System32 DLLs here, and against the export names of
//               a project's programs by the workspace (db/workspace.cpp).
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
    DIF_STRONG = 4,                 // DI_HASH: compared inside the hash function (else passed / stored next to a call)
    DIF_MODULE_HASH = 8,            // DI_HASH: the hash of a module name (`lib` set, no name)
    DIF_SYSCALL = 16,               // DI_HASH: names a system call stub (SysWhispers, Hell's Gate, inline_syscall)
    DIF_TABLE = 32,                 // DI_PROC: an entry of the DI_TABLE record with the same site
    DIF_WIDE = 64,                  // DI_HASH: a 64-bit constant
    DIF_PROCESS = 128,              // DI_PROC: looked up in the process's main executable (GetModuleHandle(NULL) / dlopen(NULL))
};

struct DynImport {                  // sorted by site; a DI_TABLE record is followed by its entries (by slot)
    Rva site;                       // the resolving call (DI_HASH: the `cmp` against the hash)
    Rva use;                        // first indirect call / jump through the result, RVA_NONE (DI_TABLE: a function
                                    // returning the table)
    Rva slot;                       // global the result is stored in (DI_MODULE: the handle), RVA_NONE
    u32 func;                       // containing function, NONE
    const char* name;               // export name (null: by ordinal, or a hash not cracked yet)
    const char* lib;                // library as written ("user32.dll", "USER32"), null when unknown
    u64 hash;                       // DI_HASH: the constant; DI_TABLE: number of entries
    u64 seed;                       // DI_HASH: seed / basis / IV of the scheme (apihash.h ApiHashScheme)
    u32 key;                        // DI_HASH: XOR key of the scheme
    u16 ordinal;
    u8 kind;                        // DynImportKind
    u8 flags;                       // DynImportFlags
    u8 algo;                        // DI_HASH: catalog row of the scheme that cracked it (uncracked: the program's best
                                    // scheme, 0 when none)
    u8 form;                        // DI_HASH: name form of the scheme (ApiHashForm)
};
struct ApiHashScheme;
inline bool dynimport_cracked(const DynImport& d) { return d.kind != DI_HASH || d.name || d.lib; }
// The scheme of a DI_HASH record.
void dynimport_scheme(const DynImport& d, ApiHashScheme* out);

// Runs over a finished analysis (analysis_run calls it): fills a->dynimports. False only when out of memory.
bool dynimport_scan(Analysis* a);
const DynImport* an_dynimport_at(const Analysis* a, Rva site);
// The record whose slot / use is `rva` (an import-like pointer global, or an indirect call through a resolved
// pointer), else null. DI_PROC / DI_HASH with a name or ordinal (and DI_MODULE for slots).
const DynImport* an_dynimport_slot(const Analysis* a, Rva slot);
const DynImport* an_dynimport_use(const Analysis* a, Rva use);
// Valid C identifier for calling a resolved dynamic import: d->name, or "<lib_stem>_ord_<N>" / "ord_<N>" for ordinals.
const char* an_dynimport_call_name(const DynImport* d, char* buf, u32 cap);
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
// Library name to display: d.lib, "(process)" for GetModuleHandle(NULL) / dlopen(NULL), else null.
inline const char* dynimport_lib(const DynImport& d) {
    return d.lib ? d.lib : (d.flags & DIF_PROCESS) ? "(process)" : nullptr;
}
// "user32.dll!MessageBoxA", "(process)!IsSandboxedProcess", "user32!#7", "hash 0x1234ABCD", "kernel32.dll" into buf.
const char* dynimport_text(const DynImport* d, char* buf, u32 cap);

// FNV-1a 32 over a NUL-terminated name with the given basis; `nocase` folds A-Z to a-z (lazy_importer's
// LAZY_IMPORTER_CASE_INSENSITIVE). Wide names hash their low bytes (what lazy_importer does with BaseDllName).
u32 dyn_fnv1a(const char* s, u32 basis, bool nocase);
constexpr u32 FNV1A_BASIS = 0x811C9DC5u;
constexpr u32 FNV1A_PRIME = 0x01000193u;
// Seed / key candidates of the function `func` (its 32 / 64-bit `mov` / `xor` / `push` immediates). Returns how many
// were stored.
u32 dyn_hash_seeds(const Analysis* a, u32 func, u64* out, u32 max);
