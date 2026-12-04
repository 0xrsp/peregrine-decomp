#pragma once
// An opened binary: mapped file, loaded image and the symbols the image itself provides (exports, imports,
// entry). Immutable after program_open; analysis results live in separate generations (analysis.h).
#include "arch/x86.h"
#include "core/arena.h"
#include "core/file.h"
#include "fmt/image.h"

enum SymKind : u8 { SYM_EXPORT, SYM_IMPORT, SYM_ENTRY, SYM_FILE /* file symbol table */, SYM_PDB,
                    SYM_DEBUG /* DWARF subprograms, Go pclntab */ };   // preference order

struct Pdb;
struct ContainerList;
struct Dwarf;
struct DwarfSections;
struct WasmSourceMap;
struct GoPcln;
struct Il2Info;
struct NaoInfo;
struct GvmInfo;

struct Symbol {
    Rva rva;
    u8 kind;            // SymKind
    const char* name;   // as in the file (mangled): exact lookups, diffing, export
    const char* display;    // short demangled form for labels (demangle.h DEM_NAME_ONLY); == name when not mangled
};

struct Program {
    Arena arena;        // image tables, symbols, names
    MappedFile file;
    MappedFile* subfiles; u32 subfile_count;      // companion files (split dyld shared cache), arena array
    Image img;
    char path[1024];    // UTF-8
    Symbol* syms; u32 sym_count;      // sorted by (rva, kind)
    f64 load_ms;
    Pdb* pdb;                         // matching PDB (dbg/pdb/pdb.h), null when none was found
    Rva* pdb_funcs; u32 pdb_func_count;           // PDB procedure / function-public starts (sorted): seeds
    Rva* pdb_noreturn; u32 pdb_noreturn_count;    // PDB procedures flagged never-returning (sorted)
    // DWARF / Go / Mach-O unwind seeds (dbg/dwarf/dwarf_program.cpp)
    Dwarf* dwarf;                                 // DWARF of the image or its separate debug file, null when none
    DwarfSections* dwarf_secs;
    WasmSourceMap* wasm_sm;                       // Wasm Source Map v3 (fmt/vm/wasm_sourcemap.h), null when none
    GoPcln* go;                                   // Go pclntab, null for non-Go binaries
    NaoInfo* nao;                                 // .NET NativeAOT runtime metadata (analysis/nativeaot.h), or null
    GvmInfo* gvm;                                 // GraalVM native-image heap (analysis/graalvm.h), or null
    MappedFile debug_file;                        // separate debug file (.gnu_debuglink / build-id), if used
    char debug_path[1024];                        // its path (UTF-8), "" when the image's own sections were used
    Rva* dbg_funcs; u32 dbg_func_count;           // DWARF subprograms, Go functions, Mach-O __eh_frame (sorted): seeds
    Rva* dbg_noreturn; u32 dbg_noreturn_count;    // DW_AT_noreturn functions (sorted)
    // Containers in what was opened (docs/MANAGED.md §2.2): the whole-file container (a jar opened as a bundle, a zip
    // opened through a member) or the payloads of a native program (PyInstaller, NSIS, a zip in the overlay ...).
    // Listed at open into the arena; the Summary / `info` "Contains:" lines and `members` come from them.
    ContainerList* payloads; u32 payload_count;
    Il2Info* il2;                                 // Unity IL2CPP metadata + registrations (fmt/il2cpp/il2.h), or null
};

// Attaches DWARF (`dwarf`: own sections, with `separate_files` also a debug file found by build-id / .gnu_debuglink
// next to the binary or under %PEREGRINE_DEBUG_ROOT%; PE: MinGW builds without a PDB), Go pclntab names and Mach-O
// __eh_frame starts: SYM_DEBUG names + seeds. program_open passes dwarf = !LoadOptions.no_debug_info (Go names and
// unwind starts are image data and always attached).
bool program_attach_dwarf(Program* p, bool dwarf, bool separate_files, char* err, u32 err_cap);
void program_detach_dwarf(Program* p);
// Source line of an address from the PDB, DWARF or Go tables; false when none covers it.
bool program_line_at(const Program* p, Rva rva, const char** file, u32* line);

// Finds the image's PDB by its RSDS record (or opens `pdb_path` when given), loads it and adds its procedures,
// publics and data as SYM_PDB symbols. Called by program_open unless LoadOptions.no_debug_info. dbg/pdb/pdb_program.cpp.
bool program_attach_pdb(Program* p, const wchar_t* pdb_path, char* err, u32 err_cap);
void program_detach_pdb(Program* p);

// Debug-info variables of a function, in the decompiler's terms (decomp/decomp.h DecompOptions.vars).
enum DebugVarFlags : u8 {
    DV_PARAM = 1,                   // parameter (out[] lists parameters first, in declaration order)
    DV_STACK = 2,                   // frame_off is valid
    DV_REG = 4,                     // reg is valid
};
struct DebugVar {
    const char* name;
    u32 type;                       // PDB TPI type index, 0 = unknown
    u32 size;                       // bytes, 0 = unknown
    i32 frame_off;                  // DV_STACK: offset from the stack pointer at entry (0 = return-address slot)
    u8 reg;                         // DV_REG: AbiReg (arch/abi.h) holding it (parameters: at entry)
    u8 flags;                       // DebugVarFlags
};
// Parameters and top-level locals (not in nested blocks / inlined calls) of the function starting at `func`, from
// the PDB. Fills up to `cap`, returns the total. dbg/pdb/pdb_program.cpp.
u32 program_debug_vars(const Program* p, Rva func, DebugVar* out, u32 cap);

bool program_open(Program* p, const wchar_t* path, char* err, u32 err_cap, const LoadOptions* opts = nullptr);
// Opens an in-memory image (tests, fuzzing). `data` must outlive the program; `name` is shown as its path.
bool program_open_buffer(Program* p, const u8* data, u64 size, const char* name, char* err, u32 err_cap,
                         const LoadOptions* opts = nullptr);
void program_close(Program* p);

inline u64 program_va(const Program* p, Rva rva) { return p->img.base + rva; }
inline Rva program_rva(const Program* p, u64 va) { return image_rva(&p->img, va); }

const Symbol* program_symbol_at(const Program* p, Rva rva);    // preferred symbol exactly at rva, or null
// Linear search by raw name, then by display name; null if neither matches.
const Symbol* program_symbol_named(const Program* p, const char* name);
// Fills Symbol.display for every symbol that has none yet (demangled once at load; the strings live in the program
// arena). Called after the symbol table is built or extended (PDB).
void program_demangle_symbols(Program* p);
