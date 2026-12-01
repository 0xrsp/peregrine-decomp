# peregrine-decomp — Plan & Knowledge Base

Living doc. Update it as decisions are made or facts are learned. Keep it terse.

## 1. Goal

A small, fast, native Windows reverse-engineering tool with **relative feature parity with Ghidra and
Binary Ninja for x86 code** (16 / 32 / 64-bit) in native binary formats (§1.1):

- Load PE, ELF, Mach-O, COFF objects / `.lib` / `ar` archives and raw firmware images; run auto-analysis
  (functions, basic blocks, CFG, cross references, strings, switch tables, exception data, RTTI, library
  signatures, debug info); show it in interactive views (listing, graph, hex, IL, decompiler, types, tables)
  and decompile functions to readable C-like pseudocode.
- Keep the user's work (renames, comments, types, function edits) in a project database that survives
  re-analysis and reopening; several binaries per project, linked through their imports.
- Beyond static analysis: patching, diffing / version tracking. Later (§1.3): an IR emulator, a debugger
  (local Win32, gdb-remote), a C API with plugins and Python bindings.
- Three front ends over one core, all with the same capabilities:
  - **GUI** `peregrine.exe` — Win32 + D3D11 + Dear ImGui (docking), Ghidra CodeBrowser-style panels.
  - **CLI** `peregrine-cli.exe` — one subcommand per operation, text or `--json` output; scripting and CI.
  - **MCP server** `peregrine-cli.exe mcp` — Model Context Protocol over stdio so agents can analyse
    binaries with the same operations (list functions, disassemble, decompile, xrefs, rename, comment, ...).
- Fast: open + fully analyse ntdll.dll in well under a second, a 50 MB exe in seconds; the UI never blocks.

The core stays arch-neutral where it costs nothing (IR, types, database, views take an `Arch` / `Abi`), so a
second architecture can be added later, but only x86 is planned.

### 1.1 Parity scope (in)

Decided 2026-12-01 (§12). Milestones in §8.

| Area | Ghidra / Binary Ninja have | Planned here | M |
|---|---|---|---|
| **Architecture** | Many (SLEIGH / arch plugins) | x86-16 (real / protected), x86-32, x86-64 incl. AVX-512 / AMX via Zydis | 1, 10 |
| **PE** | Full loader | + resources (version, manifest, icons, dialogs, strings), Rich header, overlay, Authenticode listing, TE (UEFI), .NET header detected (native part of mixed-mode analysed) | 4 |
| **ELF** | Full loader | ET_EXEC / DYN / REL (incl. `.ko`), 32 / 64, PLT / GOT, dynamic, symbol versions, relocations, `init_array`, notes, build-id, `.eh_frame` | 9 |
| **Mach-O** | Full loader | x86 / x86-64, fat (pick x86 slice), load commands, chained fixups + dyld info, `LC_FUNCTION_STARTS`, stubs, `__unwind_info`, ObjC metadata, code signature listing; dyld shared cache (x86-64) last | 10 |
| **Objects / archives** | COFF, `.lib`, `.o`, `.a` | COFF `.obj` (incl. bigobj), `.lib` (static + import), ELF `.o` / `ar`, Mach-O `.o` / `.a`; member browser | 9 |
| **Raw / firmware** | Raw binary, Intel HEX, firmware loaders | Base address + mode chosen by the user, base-address detection, memory map editor (add / split / rebase blocks), Intel HEX / S-record, MBR / VBR, option ROM, UEFI firmware volumes / FFS / capsules → extracted PE / TE modules, UEFI GUID + protocol naming | 10 |
| **Containers** | Binja container browser | zip and fat / universal containers, `ar` archives, firmware volumes in one tree | 10 |
| **Debug info** | PDB, DWARF, symbol servers | Own PDB (MSF) and DWARF 2–5 readers: symbols, types, locals, line info; local symbol paths, `.gnu_debuglink`, build-id paths, dSYM (network lookups: Later) | 4, 9 |
| **Analysis** | Auto-analysis, analyzers / workflows | Recursive descent, gap analysis, x86 + x64 switch tables (MSVC, GCC, clang forms), noreturn, tail calls, thunks, SEH / C++ EH metadata (MSVC + Itanium LSDA), stack frames, value-set analysis for indirect jumps / calls, constant naming (equates), syscall naming, crypto constants, overlapping-instruction handling; configurable pass table | 4, 7 |
| **Languages** | C++, ObjC, Go, Rust, Swift analyzers | MSVC + Itanium RTTI / vtables / class hierarchies, own MSVC + Itanium + Rust demanglers, ObjC classes / selectors / `objc_msgSend` resolution, Go `pclntab` names + types | 4, 9, 10 |
| **Library identification** | Function ID / BSim, sigkit / WARP | Own signature format (masked bytes + CFG hash + call refs), generator from `.lib` / `.a` / `.obj`, bundled sets for MSVC CRT / libc / libstdc++ / libc++ built by `tools/` | 11 |
| **Types** | Data type manager, archives, C parser | Structs / unions / enums / bitfields / function types / typedefs, per-ABI layout, own C declaration + header parser, type archives, type libraries (Win32 SDK, CRT, POSIX / libc, UEFI, a macOS subset) generated offline, struct editor, apply types to data / functions / variables | 6 |
| **IL** | P-code; LLIL / MLIL / HLIL + SSA | PIR at three levels (lifted, SSA + data-flow, structured), viewable in the GUI and through CLI / MCP | 7 |
| **Decompiler** | Ghidra decompiler, Binja pseudo-C | C output; Win64, cdecl / stdcall / fastcall / thiscall / vectorcall, SysV i386 / x86-64; integer, x87, SSE / AVX scalar, vectors as intrinsics; structuring, variables, type and struct recovery, C++ virtual calls, ObjC sends; interactive rename / retype / create struct | 7, 8 |
| **Annotations** | Names, comments, bookmarks, tags, undo | Names, labels, comments (EOL / pre / function / decompiler), bookmarks, tags, define code / data / string / undefine / create function, function prototypes, undo / redo with source (GUI / CLI / agent) | 3 |
| **Projects** | Multi-program projects, linked libraries | Several binaries per project, cross-binary navigation through imports / exports, shared type archives | 3, 11 |
| **Views** | CodeBrowser, graphs, hex, types, symbols, memory map | Listing with data, graph (CFG), call graph + caller / callee trees, hex, IL, decompiler, types, symbol tree, memory map, bookmarks, search results, overview bar + entropy, triage summary, tabs / split views / several files, saved layouts, themes | 2, 5, 6, 8 |
| **Search** | Memory / text / scalar / instruction search | Bytes with wildcards and masks, text (ASCII / UTF-16 / regex), immediates / scalars, instruction patterns, name / string search | 11 |
| **Patching** | Patch instruction / bytes, export | Assembler (own Intel-syntax parser on the Zydis encoder), byte edits, quick patches (nop, invert / force branch), export patched PE / ELF / Mach-O / raw with checksum fix-ups | 11 |
| **Export / interop** | XML / C / HTML / BinExport | Listing text, C headers, pseudo-C, project JSON, BinExport2 (hand-written protobuf, for BinDiff), import of symbol maps (`.map`, `nm` output, name lists) | 11 |
| **Scripting / plugins** | Java + Python, Binja Python / C++ / Rust APIs, headless | Stable C API (`peregrine_core.dll`), plugin DLLs (commands, passes, loaders, type libraries, views), Python package over the C API via `ctypes` (no embedded interpreter), headless batch through the CLI | Later |
| **Agents** | (plugins / third-party MCP servers) | Built-in MCP server over the command table, agent edits undoable and reviewable | 3 |
| **Diffing** | Version Tracking, Program Diff, BSim | Function matching (hash, CFG shape, call graph, names, strings), annotation porting between versions, diff views; local similarity corpus | 12 |
| **Emulation** | P-code emulator | PIR emulator: run functions / ranges with a memory model, hooks for imports, used by scripts for decryption / unpacking | Later |
| **Debugging** | Debugger (dbgeng / gdb / lldb), Binja debugger | Local Win32 debugger (Debug API: x86 + x64 processes, breakpoints, stepping, registers, memory, modules, threads), gdb-remote client (Linux gdbserver, QEMU, Bochs / VMware for firmware), synced with the static views | Later |
| **Collaboration** | Ghidra Server, Binja Enterprise | Export / import / merge of annotation op logs between users (no server) | 12 |

### 1.2 Left out (not planned)

- **Other architectures** (ARM / ARM64 / ARM64EC, MIPS, PPC, RISC-V, AVR, 8051, ...) and a processor-spec
  language (SLEIGH / arch plugins). Seams stay arch-neutral.
- ~~Managed / bytecode formats~~: moved in scope 2026-12-01, planned in [MANAGED.md](MANAGED.md) (M13–M18).
- **Other native formats**: DOS MZ (`.COM` works as raw), NE, LE / LX, OMF, a.out, XCOFF; memory dumps
  (minidump, ELF core): their sparse > 4 GiB address spans don't fit the `u32` `Rva` model.
- **Cross-platform GUI** (macOS / Linux builds), installer, localization, accessibility work.
- **Embedded scripting REPL** inside the GUI (needs an embedded interpreter: a dependency) and a plugin
  manager / online repository.
- **Decompiler output languages** other than C (Binja's pseudo-Rust / pseudo-Python).
- **Debugging**: kernel debugging (KD), time-travel traces, remote Windows debugging, native macOS debugging,
  Ghidra-style trace database.
- **Swift** demangling / metadata, deep Rust type recovery (names only), Delphi / VB specifics.
- **Collaboration server**, live multi-user sync, server-scale BSim.
- **Importing other tools' databases** (`.idb` / `.i64`, `.gzf`, `.bndb`), SARIF / XML / HTML export,
  YARA (dependency), automatic unpackers, a shellcode compiler, processor-manual lookup.

### 1.3 Later (in scope, not scheduled)

Designed (§6.16, §6.18, §6.19) but not part of the current push (M2–M12); picked up after M12:

- **Scripting + plugins**: `peregrine_core.dll` C API, plugin DLLs, Python `ctypes` package, `batch` mode.
  C API versioning is not decided until then.
- **Emulator**: PIR emulator with import hooks.
- **Debugger**: target model, Win32 backend, gdb-remote client, debugger panels, MCP debugger tools. Agents may
  use every debugger action through MCP without a GUI confirmation (decided 2026-12-01).
- **Network symbol lookups**: Microsoft symbol server, debuginfod. Until then only local paths.
- **Managed, bytecode and packaged formats** (M13–M18, own plan: [MANAGED.md](MANAGED.md)): bytecode that
  lifts into PIR (Wasm, CIL, Dalvik, JVM: extraction, metadata, disassembly; decompilation Later), native code
  with runtime metadata (IL2CPP, NativeAOT, GraalVM, ReadyToRun, installer payloads), and extraction / manifests
  for Python, NSIS / Inno / MSI, Node, Perl and Ruby wrappers (+ Python bytecode disassembly only).

## 2. Reference project

Toolchain, code style, GUI shell and repo conventions come from `K:\source\ez-pc-bench` (same author, same
laptop). When in doubt, do what ez-pc-bench does; its PLAN.md §3 has the measured toolchain facts and its
`src/app/main_gui.cpp` / `theme.*` are the template for the GUI shell and look.

## 3. Toolchain (measured 2026-11-30, identical to ez-pc-bench)

| Tool | Location / version |
|---|---|
| clang / clang-cl | 23.1.5, standalone LLVM at `C:\software\clang+llvm-23.1.5-x86_64-pc-windows-msvc\bin` (on PATH) |
| lld-link / llvm-rc | same LLVM install |
| CMake | 4.5.0-rc3 |
| Ninja | 1.13.2 (winget, user PATH) |
| MSVC STL / CRT + Windows SDK | VS 2026 Community (tools 14.52), Windows SDK 10.0.26100.0 — found by clang-cl on its own, no vcvars |
| Python | used only for one-off tooling (e.g. regenerating the Zydis amalgamation), never by the build |
| Cross-format fixtures | `clang --target=x86_64-linux-gnu` / `i686-linux-gnu` + `ld.lld`, `--target=x86_64-apple-macos11` + `ld64.lld`, `llvm-ar`, `llvm-lipo`, `llvm-dwarfdump`, `llvm-nm` — all in the same LLVM install. Freestanding ELF32 / ELF64 / Mach-O x86-64 links checked 2026-12-01 |

### Build approach

- Generator **Ninja**, compiler **clang-cl** (MSVC ABI, static CRT `/MT`), linker **lld-link**
  (`CMAKE_LINKER_TYPE=LLD`), resources **llvm-rc**. Presets `debug`, `release` in `CMakePresets.json`:
  `cmake --preset release` then `cmake --build --preset release -- -j 6`.
- `/EHs-c- -D_HAS_EXCEPTIONS=0 /GR-`, `/W4` warning-free, `/utf-8`, C++20, `CMAKE_CXX_SCAN_FOR_MODULES OFF`.
- Baseline `-march=x86-64-v2 -mtune=generic` (Windows 11 24H2 floor). Hot loops that would profit from AVX2
  (byte scanning, string search, signature matching) get per-function `TARGET_AVX2` copies + CPUID dispatch,
  same pattern as ez-pc-bench.
- Manifest via `.rc` (`/MANIFEST:NO`): `asInvoker`, PerMonitorV2 DPI, `longPathAware`.
- Targets:
  - `zydis` — static C library from the amalgamated `third_party/zydis/Zydis.c`, warnings off.
  - `imgui` — static, docking branch, warnings off.
  - `peregrine_core` — static: everything that is not UI (loader, analysis, db, decompiler, commands, MCP).
  - `peregrine` — GUI exe (`/SUBSYSTEM:WINDOWS`), links core + imgui + d3d11.
  - `peregrine-cli` — console exe: subcommands + `mcp` server. Two exes avoid the AttachConsole mess.
  - `peregrine-tests` (M1) — test runner exe + fixture binaries compiled by the build (§11).

## 4. Dependencies

| Library | Why | Notes |
|---|---|---|
| **Zydis 4.1.1** (MIT) | x86/x86-64 decoder + formatter (+ encoder for patching later) | Vendored as the official single-file amalgamation (`Zydis.h` / `Zydis.c`, generated by `assets/amalgamate.py` at tag v4.1.1, Zycore 1.5.2 included). Compiled as C with `ZYDIS_STATIC_BUILD`/`ZYCORE_STATIC_BUILD`. |
| **Dear ImGui 1.93.1-docking** (MIT) | GUI | Docking branch (not master like ez-pc-bench): a CodeBrowser-style tool needs dockable, tabbed, rearrangeable panels. Multi-viewport (panels torn out into OS windows) is off at first. |
| **Inter 4.1** (OFL) | UI font | Same as ez-pc-bench, embedded as RCDATA. Listing / hex / decompiler use Cascadia Mono → Consolas from the system. |
| **LZMA SDK** (public domain) | LZMA / LZMA2 decoding: UEFI firmware volumes | Decoder sources only (`LzmaDec.c`, `Lzma2Dec.c`, headers) under `third_party/lzma/`, C, warnings off. Added in M10. |
| **zstd** (BSD) | zstd decoding: `SHF_COMPRESSED` ELF sections | Decoder-only single-file build (`zstddeclib.c`) under `third_party/zstd/`, C, warnings off. Added in M9 / M10. |
| Windows SDK | Win32, D3D11, DXGI, comdlg32 (demangling is our own, `src/demangle/`) | |

No other dependencies without discussing first. Things we write ourselves on purpose: PE / ELF / Mach-O / COFF /
`ar` / Intel HEX / UEFI volume parsing, PDB / MSF and DWARF readers, JSON, MCP / JSON-RPC, graph layout, the IR,
decompiler and emulator, MSVC / Itanium / Rust demanglers, a C declaration parser, an Intel-syntax assembler
front end (Zydis encoder underneath), inflate (zip, compressed ELF sections), a protobuf writer (BinExport2),
gdb-remote protocol, the Tiano / EFI decompressor, the signature format. Vendored (§12): LZMA SDK and the zstd
decoder (UEFI volumes, compressed ELF sections).

## 5. Code style (from ez-pc-bench, see CLAUDE.md)

C-style, procedural, data-oriented C++: plain structs + free functions, flat arrays indexed by `u32` ids,
static tables instead of class hierarchies, arenas instead of `new`, no exceptions / RTTI / virtuals /
iostreams / smart pointers, Win32 directly. Specific to this project:

- **Ids, not pointers.** Every entity (function, block, instruction, xref, symbol, string, type, IR op,
  variable) is a `u32` index into a table. Tables are sorted by address where lookup is needed and searched
  with binary search; hash maps (open addressing, POD) only where binary search doesn't fit.
- **Addresses.** API boundary uses `u64 va`. Internally an image-relative `Rva` (`u32`) — PE images are
  < 4 GiB by spec — halves table sizes and keeps them POD and memcpy-able into the database file. For ELF,
  Mach-O, objects and raw images the base is the lowest mapped address (Mach-O `__PAGEZERO` is not mapped) and
  the mapped span must fit in 4 GiB; segments outside it are dropped with a warning. x86-16 segmented code uses
  linear addresses (`seg * 16 + off`) with the segment kept per block.
- **Compact storage, re-decode on demand.** Tables store a compact instruction record (§6.2); the full
  `ZydisDecodedInstruction` is re-decoded when something needs operands (formatting, lifting). Decoding is
  tens of ns; storing it would be ~200 B per instruction.
- **Batch, then sort.** Passes append to flat arrays and sort once (radix sort on u32 keys) instead of
  maintaining sorted containers incrementally.
- **Strings** live in a string pool (one arena of NUL-terminated UTF-8); entities store a `u32` offset.
- **One command table** (§9) drives CLI subcommands, MCP tools and the GUI command palette — the same
  pattern as ez-pc-bench's test registry. Adding an operation = one function + one table row.

## 6. Architecture

```
src/
  core/      types.h, arena, file mapping, string pool, hash map, radix sort, job system, timer, log, utf8,
             inflate (+ LZMA / zstd, §13)
  fmt/       image.h (format-neutral loaded image), detect.cpp, pe.cpp, elf.cpp, macho.cpp, coff.cpp (obj / lib),
             ar.cpp, raw.cpp (+ Intel HEX / S-record), uefi.cpp (volumes / FFS / TE), container.cpp (zip / fat)
  arch/      x86.cpp: Zydis decoders (16 / 32 / 64) / formatter, compact Insn, flow classification, tokens;
             asm.cpp: Intel-syntax parser → Zydis encoder; abi.cpp: calling conventions per platform
  analysis/  sweep / recursive descent, functions, blocks + CFG, xrefs, strings, switch tables, noreturn,
             EH metadata, RTTI / vtables (MSVC + Itanium), ObjC, Go, stack frames, gap analysis, value sets,
             equates, crypto constants; pass table + scheduler
  dbg/       debug info: pdb/ (MSF, TPI / IPI, DBI, symbols, lines), dwarf/ (info, abbrev, line, frame, loclists),
             local symbol paths (symbol server / debuginfod download: Later)
  demangle/  MSVC, Itanium, Rust (legacy + v0)
  types/     type table, per-ABI layout, C declaration parser, type archives, bundled type libraries
  sig/       signature format, generator (from obj / lib / a), matcher
  db/        Program database: auto tables + user tables, undo log, .pgdb save / load, projects (several programs)
  ir/        PIR: lifting, SSA, data-flow passes, value-set analysis
  decomp/    structuring, variables, types, C token emitter
  emu/       PIR emulator (memory model, hooks)                                       [Later]
  debugger/  Win32 Debug API backend, gdb-remote client, common target model           [Later]
  diff/      function matching, annotation porting
  export/    listing / C / headers / JSON / BinExport2 writers, patched-file writers, symbol-map import
  api/       command table: every operation as fn(Program*, Args, Out) used by CLI, MCP, GUI and the C API
  capi/      exported C API (peregrine_core.dll), plugin loader; python/ package (ctypes)  [Later]
  mcp/       JSON reader / writer, JSON-RPC 2.0 over stdio, tool schema generation from the command table
  app/       main_gui.cpp, main_cli.cpp, views (listing, graph, hex, IL, decomp, types, debugger, tables), .rc
tools/       offline generators: type libraries from SDK headers, signature sets from CRT / libc archives
tests/       test runner, fixture sources (PE / ELF / Mach-O / obj / raw), golden outputs
```

### 6.1 Loaded image (fmt/)

```cpp
typedef u32 Rva;
enum Arch : u8 { ARCH_NONE, ARCH_X86, ARCH_X64 };

struct Segment {                     // a PE section (or ELF segment)
    Rva rva; u32 vsize;              // in memory
    u32 file_off, file_size;         // on disk (file_size may be < vsize: zero-filled tail)
    u32 flags;                       // SEG_READ / WRITE / EXEC / CODE / IDATA / UDATA
    char name[12];
};
struct Import  { Rva iat; u32 dll; u32 name; u16 ordinal; u8 by_ordinal; };   // dll/name: pool offsets
struct Export  { Rva rva; u32 name; u32 forward; u16 ordinal; };              // forward: "DLL.func" or 0
struct RtFunc  { Rva begin, end, unwind; };                                    // .pdata RUNTIME_FUNCTION

struct Image {
    const u8* file; u64 file_size;   // mapped input, read-only
    u8* mem; u32 mem_size;           // laid out as the loader would map it (VirtualAlloc, zero-filled)
    u64 base; Rva entry; Arch arch;
    Segment* segs;  u32 seg_count;
    Import* imports; u32 import_count;
    Export* exports; u32 export_count;
    RtFunc* rtfuncs; u32 rtfunc_count;           // x64 exception directory: exact function extents
    Rva* relocs; u32 reloc_count;                // DIR64 / HIGHLOW sites: reliable pointer detection
    Rva* tls_callbacks; u32 tls_count;
    Rva* guard_targets; u32 guard_count;         // load config CFG table: more function starts
    // debug directory (CodeView RSDS: PDB path + GUID + age), delay imports, resources (listed only)
};
```

The loader validates every offset / size against the file (fuzzed inputs, packers, overlapping sections,
`SizeOfRawData > VirtualSize`, file alignment == section alignment, headers inside sections). A malformed
field degrades the result with a warning, never a crash.

Generalization for the other formats (M9): `Image` gains `Format` (PE / ELF / MACHO / COFF_OBJ / ELF_REL /
MACHO_OBJ / RAW / TE), `Arch` gains `ARCH_X86_16`, an `Abi` (WIN64 / WIN32 / SYSV64 / SYSV32 / DARWIN64 /
DARWIN32 / UEFI / NONE), a generic symbol table (`ImgSym { Rva rva; u32 name; u32 size; u8 kind; u8 bind;
u8 source; }` filled from exports, ELF `symtab` / `dynsym`, Mach-O `nlist`, COFF symbols) and generic seed lists
(`func_starts` from `.pdata`, `LC_FUNCTION_STARTS`, `.eh_frame` FDEs, `__unwind_info`). Relocatable objects are
laid out by the loader (sections placed in order, aligned) and their relocations become both pointer sites and
symbol references. Format-specific records (PE TLS / load config, ELF dynamic, Mach-O load commands) stay in
per-format side structs shown in the Info view.

### 6.2 Program tables (db/)

Auto-analysis output — rebuilt from the image at any time, cached in the database for fast reopen:

```cpp
enum ByteFlag : u8 {                 // one byte per image byte (IDA-style), O(1) "what is at X"
    BF_CODE = 1, BF_CODE_TAIL = 2, BF_DATA = 4, BF_STRING = 8,
    BF_FUNC_START = 16, BF_BLOCK_START = 32, BF_XREF_TO = 64, BF_NAMED = 128 };

enum InsnFlow : u8 { FLOW_NONE, FLOW_JMP, FLOW_JCC, FLOW_CALL, FLOW_RET, FLOW_JMP_IND, FLOW_CALL_IND,
                     FLOW_TRAP /* int3, ud2, hlt */, FLOW_INVALID };

struct Insn  { Rva rva; u8 len; u8 flow; u16 mnemonic; Rva target; u32 block; };      // 16 B, sorted by rva
struct Block { Rva start; u32 size; u32 first_insn, insn_count; u32 first_edge; u16 edge_count; u16 flags; u32 func; };
struct Edge  { u32 from, to; u8 kind; };                 // block ids; FALL / JUMP / COND_T / COND_F / SWITCH
struct Func  { Rva start, end; u32 first_block, block_count; u32 name; u32 flags; u32 frame; u32 proto; };
struct Xref  { Rva from, to; u8 kind; };                 // CALL / JUMP / READ / WRITE / OFFSET / DATA_PTR
struct Symbol { Rva rva; u32 name; u8 source; };         // IMPORT / EXPORT / PDB / RTTI / AUTO
struct StrLit { Rva rva; u32 len; u8 enc; };             // ASCII / UTF16LE / UTF8
```

- `Insn` / `Block` / `Func` / `Edge` are contiguous per function (a function's blocks are a slice), so a
  function is a cache-friendly unit for per-function passes and the decompiler.
- `Xref` is one array with two sorted index arrays (`by_to`, `by_from`) built with a radix sort after
  each analysis pass.

User tables — never touched by re-analysis, always saved:

```cpp
struct UserName    { Rva rva; u32 name; };
struct UserComment { Rva rva; u32 text; u8 kind; };      // EOL / PRE / FUNC / DECOMP
struct UserFunc    { Rva start; u8 op; };                // force-create / delete / set end
struct UserData    { Rva rva; u32 type; u32 count; };    // define data item / array of type
struct UserProto   { Rva func; u32 type; };              // function prototype override
```

Effective view = auto tables overlaid with user tables (lookup user first). Every user edit is an `Op`
appended to an undo log `{ kind, rva, old, new, source }` where `source` = GUI / CLI / AGENT, so agent edits
made through MCP are visible, reviewable and undoable in the GUI.

### 6.3 Database file (.pgdb)

Header (magic, version, SHA-256 of the input binary, input path) + table directory (`{ id, offset, count,
elem_size }`) + raw little-endian POD table blobs, 64-byte aligned. Load = map the file and point at the
blobs; no parsing. The input binary is referenced by path + hash (option: embed it). Writes go to
`file.pgdb.tmp` then `MoveFileExW(REPLACE_EXISTING)`. Version bumps add tables; old readers ignore unknown
table ids.

### 6.4 Threading

- **Analysis worker.** Auto-analysis runs on a worker thread with a small job system (Win32 threads,
  ez-pc-bench `threads.cpp` style) for the parallel parts: decoding candidate regions, per-function passes
  (frames, switch recovery, decompilation), radix sorts. Progress is published through atomics (like
  ez-pc-bench's `BenchLive`): phase id, done / total, function count.
- **Generations, not locks.** Analysis builds a complete new set of auto tables in its own arena and
  publishes it with one atomic pointer swap (`g_gen`). The UI reads only the published generation during a
  frame; an old generation is freed once the UI has finished a frame after the swap (epoch counter). No lock
  is held while drawing.
- **User edits** happen on the UI thread (or the MCP thread) under one small mutex on the user tables, then
  queue an incremental re-analysis of the affected functions (rename / comment need none).
- GUI (as built): the UI thread owns the Database and holds the database lock (`ui_db_lock`) while it runs; the
  decompiler worker takes it for each prototype lookup (§12, GUI database lock). MCP requests run on the UI thread.
- Formatter / decoder: `ZydisDecoder` and `ZydisFormatter` are initialized once and only read afterwards,
  so they are shared by all threads.

### 6.5 Auto-analysis pipeline

Static pass table (`analysis/passes.cpp`), run in order; each pass is `fn(Program*, Job*)` plus a row
`{ id, name, flags }`. Passes:

1. **Load**: headers, sections, image layout, imports (IAT symbols), exports (incl. forwarders), base
   relocations, TLS callbacks, exception directory (`.pdata` + chained unwind info), load config (security
   cookie, CFG guard tables), debug directory (CodeView RSDS), delay imports, resources (listing only).
2. **Seeds**: entry point, exports, TLS callbacks, `.pdata` begins, CFG guard targets, PDB public / proc
   symbols when a matching PDB is found (by RSDS GUID + age: next to the exe or `_NT_SYMBOL_PATH`).
3. **Recursive descent**: worklist of seeds; decode, set byte flags, follow direct branches, stop at
   `ret` / unconditional jumps / traps / calls to noreturn functions; direct call targets become seeds.
   `.pdata` makes x64 function extents exact; without it, extents come from reachability.
4. **Noreturn**: built-in list (ExitProcess, TerminateProcess, abort, exit, _exit, __fastfail stubs,
   `_invalid_parameter_noinfo_noreturn`, `__report_gsfailure`, `RaiseException` wrappers, ...) + inference:
   a function whose every path ends in a noreturn call or trap is noreturn. Iterate to a fixpoint; re-split
   blocks after calls that became noreturn.
5. **Indirect jumps / switch tables**: backward slice inside the block for the MSVC x64 pattern
   (`cmp idx, N` / `ja default` / `lea base, [rip+X]` / `mov eax, [base+idx*4]` / `add rax, base` /
   `jmp rax`), the x86 absolute-table pattern, and two-level (byte index → dword table) tables. Bounds from
   the `cmp` / `ja` guard. Unresolved indirect jumps are listed for the user.
6. **Tail calls & chunks**: `jmp` to another function start = tail call; chained unwind info
   (`UNW_FLAG_CHAININFO`) attaches function chunks to their parent.
7. **Gap analysis** (conservative): linear sweep over unclaimed executable bytes, accepting a region only if
   it starts after padding (`int3` / `nop` runs, 16-byte alignment) with a plausible prologue and decodes
   cleanly to a terminator.
8. **Xrefs**: code → code (call / jmp / jcc), code → data (rip-relative and absolute operands, read / write
   from Zydis operand access info), data → code / data (pointer-sized values at relocation sites: vtables,
   function pointer tables, `.CRT$XC*` initializer arrays).
9. **Strings**: ASCII / UTF-16LE runs in data sections (min length 4, or 2 when something references them),
   AVX2 scanner. Strings referenced by code get auto names (`aHelloWorld`-style).
10. **RTTI**: MSVC Complete Object Locator → TypeDescriptor (decorated name) → class hierarchy; name
    vtables `Class::vftable` and their slots; seed virtual functions.
11. **Names**: imports (`KERNEL32.dll!CreateFileW` in tables, `CreateFileW` in the listing), exports, PDB,
    RTTI, auto (`sub_1400012A0`, `loc_`, `off_`, `str_`). MSVC demangling via DbgHelp first.
12. **Stack frames**: x64 unwind codes give the prologue's stack allocation and saved registers; then track
    `rsp` deltas through each block to normalize `[rsp+X]` / `[rbp-X]` to frame offsets → stack variables.
13. **Prototypes**: Win64 calling convention by default; import prototypes from a built-in type library
    (generated offline from Windows SDK headers by a tool in `tools/`, embedded as a compact table, M6).

Format-specific additions to the same pipeline: ELF seeds from `symtab` / `dynsym`, `.eh_frame` FDEs,
`init_array` / `fini_array`, PLT entries named `name@plt` from the GOT relocations; Mach-O seeds from
`LC_FUNCTION_STARTS`, `__unwind_info`, ObjC method lists, stubs named from lazy / chained bindings; objects from
their symbols and relocations; raw images from user entry points plus the gap analysis, with the reset vector /
`0x7C00` / option-ROM entry suggested. GCC / clang switch tables (relative `.rodata` tables, `notrack jmp`),
Itanium RTTI (`_ZTI` / `_ZTV`) and LSDA landing pads extend passes 5, 10 and 6.

Later passes (M7, on PIR): value-set analysis for indirect jumps / calls that the pattern matchers miss,
constant → equate / enum naming, syscall numbers (Windows by build table, Linux by ABI), crypto constant tables,
overlapping-instruction detection (one byte decoded by two instruction streams is flagged, both kept).

Accuracy is measured, not guessed: the fixture corpus has PDBs, so function-start recall / precision and
block counts vs the PDB are reported by `peregrine-tests` and tracked in §14 (ELF / Mach-O: DWARF and `nm`).

### 6.6 Decompiler

Data-oriented take on the classic pipeline (Ghidra p-code / Hex-Rays microcode / Binary Ninja IL levels):

1. **Lift** each instruction (re-decoded with Zydis, full operands) into **PIR**: a small 3-address IR over
   varnodes `{ space (REG / TMP / MEM / CONST / STACK), offset, size }`. Ops are 24-byte POD records in a
   per-function arena (`PirOp { u16 kind; u8 size; u8 flags; u32 dst; u32 src[3]; u32 block; Rva addr; }`).
   Flags are lifted lazily: only flags that are later read are materialized; `cmp`/`test` + `jcc` / `setcc`
   / `cmovcc` fold straight into one comparison (Zydis `cpu_flags` access info tells what is read/written).
2. **SSA**: dominators (Cooper-Harvey-Kennedy), dominance frontiers, phi placement (Cytron), renaming.
   Registers and stack slots are SSA variables; memory is one versioned space at first.
3. **Data-flow passes** (table-driven, iterate to fixpoint): constant / copy propagation, dead code
   elimination, expression propagation (single-use inlining), flag folding, stack pointer normalization,
   `__security_cookie` / `__chkstk` / `__GSHandlerCheck` idioms, division / modulo by magic constants,
   rotate / bswap / abs / min / max, inline `memset` / `memcpy` (`rep stos`, vector stores).
4. **Calls**: arguments and return value from the callee prototype (known) or the Win64 convention
   (`rcx, rdx, r8, r9`, `xmm0-3`, stack args above the 32-byte home space) + liveness (unknown).
5. **Types**: constraint propagation from prototypes, pointer arithmetic, access sizes, signedness from
   compares / extensions; struct recovery from `[base+const]` access sets on the same SSA root.
6. **Out of SSA**: copy coalescing (live-range interference), variable naming (args `a1..`, locals `v1..`,
   from PDB / user names when known).
7. **Structuring**: region-based (dominators + post-dominators) → if / else, while / do-while / for, switch,
   break / continue, `&&` / `||` condition merging; goto only for irreducible remains. References:
   Yakdan et al., *No More Gotos* (NDSS 2015); Ghidra's block structure analysis.
8. **Emit** a token stream, not a string: `Tok { u8 kind; u32 text; u32 ref; }` where `ref` points at a
   variable / function / address / PIR op. The GUI renders and hit-tests tokens (click-to-rename, highlight
   all uses, sync cursor with the listing); CLI / MCP join them to plain text.

Decompilation is per function and cached in the generation; invalidated by user edits that touch the
function, its callees' prototypes or relevant types.

Parity additions:
- **ABIs** from `arch/abi.cpp`: Win64, cdecl / stdcall / fastcall / thiscall / vectorcall (x86), SysV i386 /
  x86-64 (incl. struct passing classes), Darwin, UEFI (= Win64); 16-bit near calls.
- **Floating point / vectors**: x87 register stack tracked as stack slots, SSE / AVX scalar ops as C float
  ops, vector ops emitted as compiler intrinsics (`_mm_add_ps`) when no scalar form exists.
- **Language idioms**: C++ virtual calls through recovered vtables (`obj->vfptr->method(obj)` →
  `obj->method()`), `this` typing, ObjC `objc_msgSend` → `[obj selector:arg]` (input: `an_objc_send_at(a, call_rva)`
  in `analysis/objc.h` returns the `ObjcSend` of a call / tail `jmp` — selector string, `__objc_selrefs` slot,
  flags `OBJC_SEND_TAIL` / `SUPER` (`objc_msgSendSuper*`: receiver is a `struct objc_super*`) / `STUB`
  (`objc_msgSend$sel`, selector not in a register); receiver = 1st argument, selector = 2nd (rsi / `[esp+4]`), the
  call's remaining arguments are the message arguments; null when the selector isn't known), MSVC / Itanium EH shown as
  `try` / `catch` regions where the metadata is complete, stack-cookie and CFG check calls hidden.
- **IL views**: the three PIR levels (lifted, SSA + data-flow, structured) are first-class outputs like
  Binja's LLIL / MLIL / HLIL: viewable, searchable, and exposed to the C API for analysis plugins.
- **Interprocedural**: argument / return types and register-preservation propagate between callers and
  callees to a fixpoint; user prototypes win.

### 6.7 GUI

Same shell as ez-pc-bench (`main_gui.cpp`: Win32 window, D3D11 FLIP_DISCARD swapchain, PMv2 DPI with font
atlas rebuild, dark / light title bar, frame pacing that sleeps in `MsgWaitForMultipleObjectsEx` when idle)
plus a docking layout. Ported theme (palette roles, Inter + Cascadia Mono, outlined controls) in M2.

Views (dockable; several listing / decompiler instances allowed, each with its own cursor and history):

- **Listing**: virtualized with `ImGuiListClipper` over a *line index* (per segment chunk: rva → line
  count for labels, comments, xref headers, instruction / data lines), built lazily so scrolling is constant
  time for any binary size. Tokens colored by kind (Zydis `ZydisFormatterTokenizeInstruction`: mnemonic,
  register, immediate, address, symbol). Click operand → navigate; hover → preview tooltip.
- **Graph**: CFG of the current function. Layered layout (Sugiyama: cycle removal by DFS back edges, layer
  assignment by longest path then network-simplex refinement, crossing reduction by barycenter sweeps,
  Brandes-Köpf x coordinates), orthogonal edge routing; cached per function; ImDrawList with zoom / pan.
- **Decompiler**: token view synced with the listing (cursor both ways), rename / retype in place.
- **Hex**: virtualized, current item highlighted, synced.
- **Tables**: Functions (filter, sort by address / size / name / xref count), Names, Imports, Exports,
  Strings, Segments, Xrefs (to / from current), Search results, Bookmarks.
- **Navigation**: back / forward history, Go to (address, name, expression), bookmarks.
- **Command palette** (Ctrl+Shift+P) generated from the command table.
- **Status bar**: analysis phase + progress, cursor address / segment / function.
- Keymap: one table (`app/hotkeys.cpp`: command, chord, scope = anywhere / listing / lists, repeat, works while
  typing) dispatched every frame; menus, the F1 window and README.md list it. ImGui keyboard navigation is off
  (it fought the listing's own cursor); lists have their own keyboard selection. Done (2026-12-01): open / close /
  reload, go to (`G`), back / forward (`Esc`, `Alt+Left/Right`, mouse buttons), entry, follow, line / page /
  function movement, panel focus (`Alt+1..8`, IDA's `Shift+F3/F7/F12`, `X`), filter focus, copy, zoom, help.
  IDA-compatible keys still to come with their features: `N` rename, `;` / `:` comment (M3), `Space` listing ↔
  graph (M5), `Tab` listing ↔ decompiler (M7), `C` / `D` / `A` / `U` / `P` define code / data / string /
  undefine / create function, `Y` set type. Rebindable later (settings ini).
- Open via File > Open, drag & drop, or command line; recent files in the settings ini.
- Parity views (milestone in brackets): listing shows data items, strings, pointers, arrays, structs and
  unexplored bytes inline (M2); overview bar coloured by code / data / unexplored + entropy strip, triage
  summary (M2); tabs, split views, several open files, saved layouts, themes (M2); symbol tree, bookmarks /
  tags (M3); call graph and caller / callee trees (M5); types manager + struct editor, stack frame editor
  (M6); IL view, decompiler (M7–M8); memory map editor, container / archive browser (M9–M10); search results
  (M11); diff views (M12); debugger panels: registers, stack, memory, breakpoints, modules, threads (Later).
  Click a name / register / variable to highlight all uses, hover previews of targets everywhere (M2 / M8).

### 6.8 CLI

`peregrine-cli <command> <file.exe|file.pgdb> [options]`; text output by default, `--json` for machines.
Commands come from the command table (§9): `info`, `segments`, `imports`, `exports`, `funcs`,
`disasm <addr|name> [--count N | --func]`, `xrefs <addr|name>`, `strings [--min N] [--filter S]`,
`decompile <func>`, `analyze --save out.pgdb`, `rename`, `comment`, `search`, `mcp`. Exit code ≠ 0 on error.
The CLI is the primary verification tool during development (golden-output tests run it). Later rows:
`il`, `types`, `apply-type`, `sigs make / apply`, `patch`, `export`, `diff`, `emulate`, `batch <script.txt>`
(headless: run a list of commands over many files). Loading options for every format: `--format`, `--arch`,
`--base`, `--entry`, `--member <name>` (archives / containers / fat slices).

### 6.9 MCP server

- `peregrine-cli mcp [file]`: MCP over stdio, JSON-RPC 2.0, newline-delimited messages, UTF-8. Handles the
  lifecycle (`initialize` → `notifications/initialized`), `ping`, `tools/list`, `tools/call`; later
  `resources/*` (expose the open program's listing / decompilation as resources). Protocol version: target
  the latest spec revision at implementation time and negotiate down; record the choice in §12.
- Tools are generated from the command table: each row has a name, description and parameter list from
  which the JSON Schema `inputSchema` is generated. Planned tools: `open_binary`, `program_info`,
  `list_segments`, `list_functions` (filter, cursor / limit paging), `get_function` (extent, callers,
  callees, frame), `disassemble` (address or function, count), `decompile`, `xrefs_to`, `xrefs_from`,
  `list_strings` (filter, paging), `list_imports`, `list_exports`, `read_bytes`, `search_bytes` (with
  wildcards), `search_text`, `rename`, `set_comment`, `set_function_type`, `create_function`, `save`.
- Responses are built for LLM context budgets: compact text, hex addresses, paging everywhere, hard caps on
  output size with a "truncated, use cursor X" note.
- All mutations go through the same undo log with source = AGENT.
- Grows with the command table: `get_il`, `list_types` / `get_type` / `define_type` / `apply_type`,
  `search_*`, `patch_bytes` / `assemble`, `diff_functions`, `emulate_function`, debugger tools (attach, break,
  step, read registers / memory) once the debugger exists (Later) — every command row becomes a tool unless flagged GUI-only.
- Later (decision pending, §12): the GUI hosts the same server on a named pipe and
  `peregrine-cli mcp --attach` bridges stdio ↔ pipe, so an agent works in the session the user is looking at.

### 6.10 Formats (fmt/)

- **Detection** (`detect.cpp`): magic + sanity checks → format, arch, ABI; ambiguous or unknown input opens
  as raw with a load dialog (format / arch / base / entry), same fields as the CLI `--format` options.
- **ELF**: headers, program headers (mapping) over section headers (names, symbols); `PT_DYNAMIC` (needed
  libs, `DT_INIT*`, relocation tables, `DT_GNU_HASH` / `DT_HASH` for symbol counts when sections are stripped);
  `R_X86_64_*` / `R_386_*` relocations (RELATIVE → pointer sites, GLOB_DAT / JUMP_SLOT → import names, IRELATIVE →
  ifunc resolvers); symbol versions; notes (build-id, ABI tag); `SHF_COMPRESSED` / `.zdebug` sections (inflate).
- **Mach-O**: fat header → x86 slices (user picks if both); `LC_SEGMENT(_64)`, `LC_SYMTAB` / `LC_DYSYMTAB`,
  `LC_DYLD_INFO(_ONLY)` bind / rebase opcodes and `LC_DYLD_CHAINED_FIXUPS`, `LC_FUNCTION_STARTS`, `LC_MAIN`,
  `LC_LOAD_DYLIB`, `__stubs` / `__la_symbol_ptr` / `__got`, `__unwind_info` + `__eh_frame`, `__cstring` /
  `__cfstring`, ObjC `__objc_classlist` / `__objc_selrefs` / method lists, `LC_CODE_SIGNATURE` listed.
  dyld shared cache (x86-64): pick images out of the cache, resolve stubs across them (last item of M10).
- **COFF `.obj` / `.lib`**: section table, symbol table (incl. aux records, COMDAT selection), relocations,
  bigobj header; `.lib` = `ar` with the COFF linker members (first / second linker member index), short and
  long import entries for import libraries. ELF `.o`, Mach-O `.o` and `ar` / BSD `ar` archives share
  `ar.cpp`. Archive members open as separate programs in the project.
- **Raw / firmware**: flat binary at a base, mode 16 / 32 / 64; Intel HEX and S-record build sparse segments;
  memory map editor (add block from file / zero-filled, split, rebase, permissions); base-address detection
  (string-pointer / pointer-table alignment scoring, as in Binja); MBR / VBR (`0x7C00`, real mode), legacy
  option ROMs (`55 AA` header, init entry), UEFI firmware volumes / FFS files / sections (GUID-defined,
  compressed with Tiano / LZMA) and capsules → PE32 / TE modules opened as programs of the project; UEFI GUID
  database names protocols / GUIDs and types boot / runtime services tables.
- **Containers**: zip (inflate), fat Mach-O, `ar`, firmware volumes: one tree in the GUI, `--member` in the CLI.
- PE additions (M4): resources (tree + decoders for version info, manifest, string tables, icons, dialogs),
  Rich header (tool ids), overlay, Authenticode certificate listing, TE images, CLR header (flag managed code).

### 6.11 Debug info (dbg/)

- **PDB**: MSF container, DBI stream (modules, section contributions), publics / globals, per-module symbols
  (procs, locals, frame data, inline sites), TPI / IPI type records → `types/`, C13 line info. Found by RSDS GUID
  + age next to the binary or in the local directories of `_NT_SYMBOL_PATH` (symbol server downloads:
  Later). Replaces `llvm-pdbutil` in the tests (output cross-checked against it).
- **DWARF 2–5**: `.debug_info` / `abbrev` / `str` / `line_str` / `addr` / `rnglists` / `loclists` / `line`,
  split DWARF (`.dwo`) later; subprograms → functions, types → `types/`, variables + locations → decompiler
  variables, line tables → source line view. `.eh_frame` / `.debug_frame` CFA rules feed stack frames.
  Separate debug files via `.gnu_debuglink`, `/usr/lib/debug/.build-id/` layout, Mach-O dSYM bundles,
  (debuginfod: Later).
- **Source view**: line info maps addresses ↔ source lines; if the source file exists locally it is shown
  next to the listing / decompiler.

### 6.12 Types (types/)

- One flat type table per project (`Type { u8 kind; u8 flags; u16 align; u32 size; u32 name; u32 first;
  u32 count; }` + member / parameter / enumerator side tables), ids stable across saves; kinds: void, int (size,
  sign), float, bool, char types, pointer, array, struct, union, enum, bitfield member, function, typedef,
  forward decl. Layout computed per ABI (MSVC vs SysV packing, `#pragma pack`, bitfield rules).
- **C parser** for declarations and headers (preprocessor subset: `#define` constants, `#if` on known macros,
  `#include` within a chosen directory set): enough for SDK-style headers, not a full compiler front end.
- **Type archives** (`.pgtypes`): same blob format as `.pgdb` tables; bundled libraries generated offline by
  `tools/` from Windows SDK, CRT, glibc / musl and POSIX headers, UEFI (EDK2 headers), a macOS libSystem subset.
  Function prototypes from a library name imports / symbols automatically.
- Applying types: data items (struct instances, arrays, pointers), function prototypes, stack variables,
  decompiler variables; struct editor with offsets, auto-create struct from decompiler accesses (M8).
- Equates / enums on instruction operands and decompiler constants.

### 6.13 Library identification (sig/)

Own format, FLIRT / WARP-like: per function a masked byte pattern (relocated operands wildcarded), length,
CFG hash and the names of referenced functions to break ties. Generator reads COFF / ELF / Mach-O objects and
archives (`peregrine-cli sigs make crt.lib -o msvc-crt.pgsig`); matcher runs as an analysis pass after
discovery, before noreturn (so `exit` gets its name and noreturn flag). Bundled sets for the MSVC CRT / STL,
glibc, musl, libstdc++, libc++ and common static libraries (zlib, OpenSSL versions), generated by `tools/` and
shipped pregenerated (§12).

### 6.14 Search, patching, export (export/, arch/asm.cpp)

- Search: byte patterns with `??` and bit masks (AVX2 scanner), text (ASCII / UTF-16 / regex over strings and
  data), scalars / immediates (operand values), instruction patterns (mnemonic + operand wildcards over the
  token stream), names; results in a table view and as MCP tool output.
- Patching: assemble one or more Intel-syntax instructions at an address (own parser → `ZydisEncoderRequest`),
  hex edits, quick patches (nop out, invert / force branch); patches are user-table ops (undoable). Export the
  patched file per format (PE checksum recomputed, ELF / Mach-O offsets unchanged; Mach-O signature noted as
  invalid); raw / HEX re-emitted.
- Export: listing text, C header of the project types, pseudo-C of all / selected functions, project JSON
  (names, comments, types, functions), BinExport2 for BinDiff; import of symbol maps (MSVC / lld `.map`, `nm`
  output, `address name` lists).

### 6.15 Projects (db/)

A project file lists programs (binaries, archive members, firmware modules) and shared type archives; each
program keeps its own `.pgdb`. Imports resolve to exports of other programs in the project (DLLs next to the
exe, `DT_NEEDED`, `LC_LOAD_DYLIB`), so navigation and xrefs cross binaries and prototypes flow from library
to caller. Addresses across programs are `(program id, Rva)` pairs at the API boundary.

Done (2026-12-01): `db/project.*` (file: programs with `path`, optional container `member`, `db`; dependencies
auto-added on request) and `db/workspace.*` (runtime: several programs at once, lazily loaded).

- **Project file** `.pgproj` (JSON): `{ name, path (relative to the project), member, db }` per program; a member
  (archive member, fat slice, UEFI module) is its own program with `<file>#<member>.pgdb` (`db_member_path`, same
  rule in CLI, projects and GUI). `project_add_dependencies` adds the libraries a program needs (PE imports +
  delay imports, ELF `DT_NEEDED`, Mach-O `LC_*_DYLIB`) found next to it, breadth first.
- **Workspace**: program id = index in the project. Images + databases load on first use, analyses only for
  callers. Library lookup by file name, ELF `DT_SONAME` or Mach-O install name (leaf, case-insensitive; `foo` also
  matches `foo.dll` for forwarders). Links `XLink { from, slot, import, to, target, export, kind }` bind each import
  slot to the final export (by name, by ordinal, ELF `name@VERSION`, through PE forwarders up to 8 deep; ELF imports
  without a library try every `DT_NEEDED`), sorted by `(from, slot)` plus an index by `(to, target)`.
- **Navigation**: `ws_resolve(prog, rva)` follows a slot, a `j_` thunk or a call / jump through either to the export
  `ProgAddr`; `ws_callers(target)` lists sites in the other programs (through their slots and thunks) with their
  functions; `ws_export_name` / `ws_export_proto` give the library's user name / prototype. `ws_install_hooks` makes
  `db_name_at` / `db_proto_at` of the importer's slots show them (only user edits flow; auto names stay local).
- **Contexts**: a `CmdCtx` opened through a `.pgproj`, or with `ctx_attach_project` (CLI `--project`, MCP
  `open_binary { project }`), holds a workspace and lends it its live program (`ws_attach`); without one,
  `ctx_workspace(ctx, true)` builds an implicit project (the binary + dependencies next to it, never saved).
  Commands: `programs` / `list_programs`, `resolve` / `resolve_import`, `xrefs --project`, MCP `open_program`,
  `project-add --deps --member`.

**GUI API** (the GUI owns one `Workspace` per open project and one `Session` per tab):

```cpp
Workspace ws; ws_open(&ws, "app.pgproj", err, cap);            // or ws_init(&ws, path) + ws_add(...) for a new one
ws_count(&ws); ws_name(&ws, id); ws_paths(&ws, id, bin, n, db, n); project_member(&ws.project, id);   // tree rows
ws_dependencies(&ws, id, deps, max);       // children: { lib, prog (WS_NONE = not in the project), imports }
ws_find_file(&ws, session_path, member);   // which program a tab shows
ws_attach(&ws, id, &s->prog, s->an, &s->db);   // after open and after every adopted generation; ws_detach on close
ws_install_hooks(&ws, id, &s->db);         // listing shows the library's names / prototypes at import slots
// Go to across tabs (Enter / double click on an import or a call through one):
ProgAddr t; if (ws_resolve(&ws, id, rva, &t)) { open or select the tab for ws_paths(t.prog), then go to t.rva; }
// "Callers in other programs" panel for an export at rva:
ProgCaller c[256]; u32 n = ws_callers(&ws, ProgAddr{ id, rva }, c, 256);   // c[i].site = { prog, rva }, c[i].func
```

Lent tables stay owned by the GUI; the workspace never frees or saves them (`ws_save_dirty` saves only the
databases it loaded itself). Not thread-safe: call on the UI thread (the worker only builds generations).

GUI (2026-12-01, `app/project_ui.cpp`): one Workspace for the open `.pgproj` (or an implicit one: the current file +
its dependencies). `project_ui_sync` runs every frame and lends each tab's tables again when its generation changed
(detach + attach, so links rebuild), closing a tab detaches it first. Project panel: programs with their
dependencies, callers of the cursor's function in the other programs (on request: `ws_callers` analyses them).
Listing follow / double-click tries `ws_resolve` (the token's target, then the instruction) before a local jump.

### 6.16 Scripting and plugins (capi/) — Later

- `peregrine_core.dll` exports a stable C API (opaque handles, `u64` addresses, caller-provided buffers, no
  C++ types across the boundary) covering every command-table row plus iteration over tables, IL and types.
  `peregrine-cli`, the GUI and the plugins all go through the same core.
- **Plugin DLLs** register commands, analysis passes (inserted into the pass table), loaders, type libraries
  and simple views (the GUI passes its ImGui context and allocator functions to the plugin).
- **Python**: a pure-Python package over the C API with `ctypes` (no embedded interpreter, no dependency);
  works headless and against a running GUI through the MCP pipe (§6.9). An in-GUI Python console is out (§1.2).
- Headless batch: `peregrine-cli batch` + the Python package cover Ghidra's headless analyzer use cases.

### 6.17 Diffing and collaboration (diff/) — M12

- Match functions between two programs in rounds: exact byte hash → names / exports / strings / imports used
  → CFG shape + instruction-class histogram → call-graph neighbourhood propagation; score per match.
- Views: matched / unmatched tables, side-by-side listing / graph / decompiler diffs; port names, comments,
  types and prototypes from matched functions (Ghidra Version Tracking). Local similarity corpus: function
  feature vectors from many programs in one file, nearest-neighbour search (BSim-like, single user).
- Collaboration without a server: export / import of annotation op logs, merged by (rva, kind) with conflicts
  listed for the user.

### 6.18 Emulator (emu/) — Later

Interprets PIR (all three levels share op semantics): sparse page-granular memory backed by the image, a
stack, register file, configurable stop conditions, hooks for imports (stubs return values or call script
callbacks), instruction / memory trace. Uses: string decryption, resolving computed jump targets, unpacking
stubs, checking decompiler output on fixtures. No OS emulation beyond hooks.

### 6.19 Debugger (debugger/) — Later

- Common target model: processes, threads, modules, breakpoints (software / hardware), registers, memory,
  events; the static program is rebased to the module's load address and views follow the instruction pointer.
- **Win32 backend**: `CreateProcess(DEBUG_ONLY_THIS_PROCESS)` / `DebugActiveProcess`, `WaitForDebugEventEx`,
  `Get/SetThreadContext` (Wow64 contexts for x86 targets), step / step over / run to cursor, module load events
  map to project programs, exception handling choices.
- **gdb-remote client**: Linux `gdbserver`, QEMU (`-s`, incl. 16-bit firmware), Bochs / VMware gdb stubs —
  covers ELF targets and firmware without platform-specific code.
- Debugger panels in the GUI; MCP tools so agents can drive a debugging session, every action allowed without
  a GUI confirmation.

## 7. Performance targets (dev laptop: Ryzen 7 250, 8C/16T, NVMe)

| Item | Target |
|---|---|
| Load + full auto-analysis, ntdll.dll (~2.5 MB) | < 1 s |
| Same, 50 MB exe | < 10 s |
| Reopen a saved .pgdb | < 200 ms (map, no parse) |
| Listing scroll / jump anywhere | one frame, independent of binary size |
| Decompile a 1 000-instruction function | < 50 ms |
| Load + analyse a 20 MB stripped ELF / Mach-O | < 3 s |
| Load a full PDB / DWARF for a 50 MB binary | < 2 s (parallel over modules / CUs) |
| Signature matching, 50 k functions × 100 k signatures | < 1 s |
| Diff two versions of a 10 MB binary | < 5 s |
| Memory for analysis tables | < 10 × input size |
| Idle GUI | ~0 % CPU (sleeps until input / analysis progress) |

## 8. Milestones

- **M0 — Repo + toolchain** *(done 2026-12-01)*: CMake / presets / vendored Zydis + ImGui docking + Inter;
  core types + arena + file mapping; PE headers / sections / imports / exports / entry; Zydis wrapper with
  import-name symbolization; `peregrine-cli info` and `disasm` (linear from an address); GUI shell with
  docking, File > Open, Segments / Imports / Exports panels and a virtualized linear listing.
- **M1 — Analysis core** *(done 2026-12-01)*: full PE loader (relocs, `.pdata` + chained unwind, TLS, load
  config: CFG targets / SafeSEH / cookie, CodeView RSDS, delay imports), byte map, recursive descent in rounds
  until the noreturn set is stable, tail-jump targets, x86 absolute jump tables, functions / blocks / edges,
  noreturn inference, thunks, xrefs (code, data, relocations), strings; CLI `funcs`, `xrefs`, `strings`,
  `disasm --func`; GUI worker thread + generations, Functions / Strings / Xrefs panels; `peregrine-tests` with
  11 fixture builds (x64 / x86, /O2 / /Od), PDB-based accuracy metric and mutation fuzzing. Numbers in §14.
  Not done (moved): golden CLI outputs (M3, with `--json`), job-system parallelism (not needed yet, §14).
Order (decided 2026-12-01): make one format excellent end to end (PE: database, MCP, PDB, types,
decompiler) before widening to other formats, because every later format reuses that stack unchanged; formats
land before breadth and diffing; scripting, emulator and debugger come after M12 (§1.3). Parity scope per area: §1.1.

- **M2 — GUI core** *(done 2026-12-01)*: theme ported from ez-pc-bench (`app/theme.*`: palette roles, the 12
  schemes, Inter + Cascadia Mono, outlined controls, title bar colors, denser spacing, syntax colors derived from
  the scheme), line-index listing (`app/listing.*`: segment headers, function rules, labels with up to 3 xref
  lines, instructions, strings, pointers, import slots, `db` / `dup` / `dup(?)` runs; chunks of ~256 lines built
  on the worker, a 16-chunk line cache; own virtual scrolling with a 64-bit scrollbar), token coloring +
  click / `Left` / `Right` highlight of all uses (registers by family), hover previews (listing and lists), hex view
  synced with the cursor, overview bar (byte classes + entropy, click / drag), Summary (triage) panel replacing
  Info, several files (one Session per tab), up to 4 listing instances with own cursor + history, docking layout +
  window placement + theme + options + recent files in one ini (ImGui settings handler), File > Recent, multi-file
  open / drag & drop, status bar progress; dev script tokens for mouse / files / themes / PNG captures.
  After the dev merge (2026-12-01): the M5 graph panels and the M3 database are wired into this structure (see M3
  and M5). Not done: data typing beyond pointers / strings / user data arrays (structs: M6), hex editing (M11),
  rebindable keys.
  GUI wave 3 (2026-12-01): Search panel (`app/search_ui.cpp` over `search/`: bytes / text / regex / immediates /
  instruction patterns / names / strings, scope + case, 1000-hit pages, `Alt+B` / `Alt+T` / `Alt+I`, `F3` / `Ctrl+F3`);
  patching (`app/patch_ui.cpp`: assemble `Ctrl+Alt+A`, NOP `Ctrl+Alt+N`, invert / always / never jump from the listing's
  right-click menu, hex editing, revert `Ctrl+Alt+R`; bytes as `UT_PATCH` database records written into the image by
  `session_sync_patches` + re-analysis; patched bytes red in listing and hex; File > Export > Patched file through
  `patch_write_file`); File > Export listing / JSON / BinExport2 and Import symbols (`db_set_names`, one undo step);
  Open as dialog (format / arch / base / entry / member, raw defaults, `raw_guess_base`), offered when a file doesn't
  open; Members panel (containers, UEFI, fat slices; members open as tabs with `LoadOptions.member`, one `.pgdb` per
  member); Memory map panel (`memmap_*`, re-analysis; not saved yet); Symbols tree (`Ctrl+Alt+S`; demangled classes);
  Summary PE extras (`pe_extra_parse`); graph panels on user names. Not done: memory map edits in the database,
  patches applied by the CLI / MCP side (they only read the `UT_PATCH` records), search over the decompiler output.
  GUI wave 4 (2026-12-01): Decompiler panel (`app/decomp_ui.cpp`: one worker thread with its own `Decompiler`,
  results cached per (analysis, function), `g_before_free_analysis` makes the UI wait for the worker before freeing a
  generation; `F5` / `Tab`, token highlight, follow, `N` on functions / globals, `;` as `CMT_DECOMP` comments,
  `g_decomp_rename_var` hook for M8), IL panel (three PIR levels), Types panel (`types_view_draw` over the bundled
  libraries) and `Y` = function prototype through the `proto` row (data typing waits for an apply-type row);
  memory map edits are `UT_MEMMAP` database ops replayed on every open (GUI: reload + replay on change; CLI / MCP:
  `ctx_open` applies them and the patch records through `db_apply_image_edits`); exports take user names
  (`ExportNames` hooks). Member databases now use the CLI's `<file>.<member>.pgdb`. Not done: decompiler line ->
  address mapping (comments attach to the line's label or the function), variable renaming (M8).
- **M3 — Database, annotations, MCP**: string pool + user tables + undo / redo log, `.pgdb` save / load,
  rename / labels / comments / bookmarks / tags, define code / data / string / undefine / create / delete
  function, re-analysis that keeps user edits, symbol tree, command table + palette, JSON reader / writer,
  `--json`, golden CLI outputs, MCP stdio server (+ GUI named-pipe attach), project files holding several
  programs. Test with an MCP client (Claude Code) against fixtures.
  *Core done (2026-12-01, branch of the M3 core agent)*: `core/strpool`, `core/hashmap`, `core/json`; `db/` (one
  `UserRec` shape for all user tables, `Op` undo log with source + groups, effective view `db_name_at` /
  `db_func_name` / `db_comment_at` / `db_resolve` / `db_format_insn`, `.pgdb` save / load, `.pgproj` projects);
  re-analysis honours user function create / delete / set-end and define code / data / string / undefine
  (`AnalysisOptions`); `api/` command table (30 rows) with dual text / JSON output, paging and size caps; CLI rewritten
  on it (edits auto-save to `<file>.pgdb`); MCP server (stdio, protocol 2025-11-25 negotiated down to 2024-11-05)
  and the named-pipe host + `mcp --attach` bridge; 18 golden CLI outputs (`PG_UPDATE_GOLDEN=1` rewrites).
  *GUI wiring done (2026-12-01, M2 agent)*: each `Session` has a `Database` + `CmdCtx` (source GUI; `reanalyze`
  restarts the worker with `db_analysis_options`); `<file>.pgdb` loads on open, saves on `Ctrl+S` / close (not in
  dev script runs), `.pgdb` files open their binary; the listing line model takes `ListingIndex.db` (user labels,
  pre / function comment lines, EOL comments, `db` / `dw` / `dd` / `dq` rows for data defines, names from
  `db_name_at` / `db_func_name`) and re-counts its chunks when `db->version` changes; lists, Xrefs, status bar and Go
  to (with `ctx_names` / `db_resolve`) use the user names; keys `N`, `;`, `:`, `Ctrl+D` (+ Bookmarks panel, `Alt+0`),
  `Ctrl+Z` / `Ctrl+Y`, `C` / `D` (cycles byte / word / dword / qword) / `A` / `U`, `P` all run command lines through
  `cmd_run_line`; command palette (`Ctrl+Shift+P`: `cmd_at(i)` ranked by name prefix, argument form with the cursor
  as default address, output window); the GUI hosts the MCP pipe (`app/host_ui.cpp`: client threads queue jobs, the
  UI thread runs them between frames with source AGENT; a waiting client takes back an unstarted job once
  `mcp_host_stopping()`, so `mcp_host_stop` never deadlocks). Verified with `peregrine-cli mcp --attach` against the
  debug GUI: an agent `rename` + `set_comment` show in the listing and Go to finds the new name.
  Not done: symbol tree, caching auto tables in the `.pgdb` (re-analysis on open takes milliseconds on the
  fixtures), manual test with Claude Code as the MCP client, graph panels on user names (they still print `an_*`
  names), `open_binary` from an agent opening a GUI tab (it opens into a hidden context while no file is open).
- **M4 — Windows analysis depth**: own MSF / PDB reader (symbols, types into a provisional table, line info)
  + symbol path / server, x64 switch tables, gap analysis, MSVC RTTI / vtables / class hierarchy, x86 SEH +
  x64 C++ EH metadata (funclets, scope / catch tables), stack frames from unwind data + `rsp` tracking, own
  MSVC demangler, PE extras (resources, Rich header, overlay, Authenticode, TE, CLR flag).
  Analysis-depth part *(done 2026-12-01, `src/analysis/{switch,eh,rtti,gaps,frames,depth}.cpp`, tables in
  `analysis/depth.h`)*: jump tables from an operand-level backward slice (MSVC image-relative, clang relative,
  absolute, two-level byte index, guards through `sub` / `lea` / `and` / spill slots), indirect jumps classified
  (table / constant / pointer variable / computed dispatch); x86 SEH3 / SEH4 scope tables + C++ FuncInfo (handler
  code joins its parent, `__finally` local calls are not functions), x64 C scope tables, FH3 and FH4 FuncInfo
  (tries, catches, unwind maps, ip-to-state), funclets flagged and named `<parent>$catch$N`; MSVC RTTI (COL →
  TypeDescriptor → hierarchy, vftables named with decorated `??_7` / `??_R*` labels, slots seeded); conservative
  gap analysis; per-function stack frames (unwind codes, sp / fp tracking, slots, security cookie). Numbers in §14.
  Commands (`src/api/cmds_depth.cpp`): `switches`, `classes`, `vtables [--slots]`, `eh <func>`, `frame <func>`
  (MCP `list_switches`, `list_classes`, `list_vtables`, `get_eh`, `get_frame`); `info` prints computed jumps and
  the depth time. RTTI labels / display names are demangled (`FxCircle::`vftable'`), raw names stay decorated.
- **M5 — Graphs** *(done 2026-12-01)*: `graph/layout.*` generic layered layout (DFS cycle removal, longest path +
  sinking, dummy nodes, barycenter + transposition, Brandes-Köpf x, orthogonal routing through channel tracks, back
  edges in side lanes; deterministic POD output), `graph/callgraph.*` (CFG edges per function, call graph with
  imports as external nodes, BFS neighbourhood); GUI Graph panel (`app/graph_view.*`: token-colored blocks, edge
  colors by kind, back edges thicker, cursor block lit, zoom / pan / fit / overview minimap, click / double-click,
  cursor sync both ways, layout cache per function), Call graph + Calls (caller / callee trees) panels
  (`app/calltree_view.*`), shared canvas (`app/graph_canvas.*`); `Space`, `W`, `=` / `-`, `1`, `Ctrl+Shift+G` /
  `T`. Numbers in §14. Re-hooked on the M2 GUI structure: `PANEL_GRAPH` / `CALLGRAPH` / `CALLS` in `app/ui.h`.
  Follow-up (2026-12-01): commands (`src/api/cmds_graph.cpp`) `cfg [--insns] [--layout]`, `callgraph`, `callers` /
  `callees`, `proximity` (MCP `get_cfg`, `get_callgraph`, `get_callers`, `get_callees`, `get_proximity`), text / JSON /
  DOT (`--format`); graph blocks use the listing's tokens (`listing_format`), user names (incl. labels inside a
  block), function / pre / EOL comments; node dragging (moved blocks' edges re-routed as simple connectors, "Reset
  layout"); saved view (center + zoom) per function per session; proximity graph (`graph/proximity.*`: callers,
  callees, imports, strings, data around an item, BFS to a depth) as the Call graph panel's "References" mode.
  Not done: saving moved nodes / views in the database, node grouping.
  PDB reader done (2026-12-01, `src/dbg/pdb/`): MSF 7.00 (2.00 rejected), info / DBI / OMAP / section headers,
  publics + globals, module symbols (procs, frames, locals + def-ranges, blocks, inline sites, thunks, labels,
  data, UDTs, constants), C13 lines + inlinee lines, TPI / IPI into flat tables (`PdbType` / `PdbMember`, fields
  per leaf in `pdb.h`; conversion into `types/` still to do), RSDS lookup (image dir, embedded path, local
  `_NT_SYMBOL_PATH` dirs + symbol-store caches), program symbols (`SYM_PDB`) + seeds (`FN_PDB`) + PDB noreturn
  procs. Cross-checked against `llvm-pdbutil` (§14). Commands (2026-12-01): `pdb`, `locals`, `inlines`, `info` PDB status,
  `--pdb <path>` / `--no-pdb`; PDB parameter / local names feed the decompiler (`program_debug_vars`).
  PE extras + TE done early (2026-12-01, with M10b): `fmt/pe_extra.*` (resource tree, version / manifest / string
  table / icon (+ .ico export) / dialog decoders, Rich comp ids + VS tool names with checksum, overlay, WIN_CERTIFICATE
  list with PKCS#7 signer / issuer CN, CLR header + metadata version), `fmt/te.cpp`. Not shown in the GUI yet.
  *Demanglers done early (2026-12-01, `src/demangle/`, §14): MSVC + x86 C decorations, Itanium, Rust legacy + v0;
  wiring into program symbols / Go-to / listing is open.*
- **M6 — Types**: type tables + per-ABI layout, C declaration / header parser, type archives, Win32 SDK + CRT
  type libraries from `tools/`, prototypes for imports, calling conventions, data typing in the listing
  (structs / arrays / pointers), equates / enums on operands, type manager + struct editor + stack frame editor.
  Core done (2026-12-01, `src/types/`): flat type table (hash-consed structural types, named tags / typedefs,
  qualifiers, calling conventions, varargs, noreturn, bitfields, `__ptr32` / `__ptr64`), layout for MSVC x86 / x64
  / UEFI and SysV / Darwin i386 / x86-64 (`#pragma pack`, `packed`, `__declspec(align)`, bitfield rules, all checked
  against clang record layouts), own preprocessor + C declaration parser (parses the real windows.h with 0 errors),
  `.pgtypes` archives (mapped, validated, fuzzed), copy / merge between tables, C header export that round-trips,
  equates by value + width, prototype lookup by import / symbol name (decorations stripped), data layouts / field
  at offset for the listing and decompiler, bundled libraries (Win32 SDK, UCRT, POSIX, UEFI; §14) generated by
  `tools/mktypelib`, a type manager panel (`app/types_view.*`, not wired yet). Integration (2026-12-01): PDB TPI and
  DWARF converted into the program's type table (`types/convert.h`; checked against llvm-pdbutil / llvm-dwarfdump),
  the Database owns that table (`db/db_types.h`: debug info + user definitions + library types copied on use, saved
  in the .pgdb), undoable user types / applied data types / prototypes / operand equates (user tables `type`,
  `datatype`, `equate`), prototypes for imports and functions by name from the bundled libraries per format / ABI,
  the decompiler's `DecompProtoFn` (`db_decomp_proto`), data lines for the listing (`db_data_lines`), commands
  `types`, `type`, `proto`, `set_proto`, `define_type`, `parse_header`, `apply_type`, `data`, `equates`,
  `set_equate`, `typelib_export`; macOS libSystem subset (`darwin-x64`: Darwin libc, mach, dyld, dispatch,
  CoreFoundation, objc runtime) for Mach-O; `db_decomp_const_name` for operand constants (no decompiler hook yet).
  GUI (2026-12-01): the listing renders applied / debug-info types (one `LK_TYPED`
  line per item, `Enter` / double-click expands `LK_FIELD` lines from `db_data_lines`, at most 200), `Y` sets a
  prototype on code or a data type (`apply_type`), `*` makes an array, `M` opens the equate picker (`db_equates`,
  one row per enum / #define → `set_equate`); listing operands show equate names (tokens carry their operand
  index), the decompiler names them per operand (`const_name`); the decompiler worker passes
  `db_decomp_proto` (database lock, see §6.4 / §10); Types panel shows the program table + libraries with a struct
  editor (live layout from a scratch parse, regenerated declaration → `define_type`, "Edit as C"); Stack frame
  panel (`Ctrl+K`) names / types `an_frame_of` slots as UT_STACKVAR records (`set_stack_var`); stack slot names
  show in listing operands (`[rsp+name]`, sp tracked over the CFG in `app/stack_names.cpp`) and as decompiler
  locals (`DecompOptions.vars` layers them over the PDB's; `var_name` reads UT_VARNAME renames).
- **M7 — IR + Decompiler I**: PIR lifting for x86-64 and x86-32 (integer, x87, SSE / AVX scalar; vectors as
  intrinsics), SSA, data-flow passes, value-set analysis (indirect jumps / calls), calls via the ABI table,
  goto-based C output, IL views (3 levels); later analysis passes on PIR (equates, syscalls, crypto constants,
  overlapping instructions); CLI / MCP `decompile`, `il`.
  *Core done (2026-12-01, worktree branch)*: `arch/abi.*` (Win64 / vectorcall / cdecl / stdcall / fastcall /
  thiscall / SysV i386 + x86-64 rows), `ir/` (lift, SSA, opt + CSE, idioms, call arguments, VSA, IL text),
  `decomp/` (callee summaries, out of SSA + token emitter, driver; `DecompProto` callback for the type system),
  `tools/decomp_dev.cpp` (`pg-decomp`), `tests/test_decomp.cpp` + `tests/fixtures/decomp.c`. Every function of all
  fixtures and of System32 / SysWOW64 ntdll + kernel32 decompiles (numbers in §14). Structuring started early:
  single-entry if / else, do-while and `for (;;)` regions over the block order (`emit.cpp`), gotos elsewhere.
  Commands (`api/cmds_decomp.cpp`): `decompile <func> [--il lifted|ssa|final]`, `il <func> [--level L]` (MCP
  `decompile`, `get_il`), database names, import prototypes from the bundled type libraries (`typelibs_find_proto`,
  declared convention mapped to the ABI row; variadic ones only fix the return type). Not done: GUI views, full
  region structuring (M8: switch bodies,
  break / continue, `&&` / `||`), equates / syscalls / crypto / overlapping passes, feeding VSA results back into
  the analysis.
- **M8 — Decompiler II**: structuring, variables + coalescing, type propagation (interprocedural), struct
  recovery + auto-create struct, C++ virtual calls / `this`, EH regions, synced decompiler view with rename /
  retype in place, source line view from PDB.
  *In progress (2026-12-01)*: structuring over the block order (`decomp/emit.cpp`): single-entry if / else,
  `&&` / `||` chains (one connector), while / do-while / `for (;;)` with break / continue, switch with inline case
  bodies, compact `if (c) break;`; other edges stay gotos. Prototype types on variables (`size_t v1 = strlen(...)`)
  and parameter names from database / type-library prototypes; struct proposals from `[var + const]` accesses
  (`struct struct_1 *a1`, `a1->field_8`, `DecompOut.structs`); C++ virtual calls `obj->__vftable[n](obj)`; ObjC
  sends `[recv sel:arg]`; EH regions as comments (x64 SEH scopes, C++ try state ranges); variable renames through
  `DecompOptions.var_name`: database table UT_VARNAME keyed by function + stable variable key (`p0`, `s-24`,
  `r<def rva>.<reg>`, `in.<reg>` -- the same with or without a PDB), `rename_var <func> <var> <name>` command,
  `DecompOut.var_keys` for the GUI hook. Mixed `&&` / `||` chains (left fold, parentheses where the connector
  changes); copy coalescing beyond phi webs (copies and low-part reads join the source variable when live ranges
  don't interfere). `try` / `__try` blocks with `catch (Type)` / `__except (filter)` / `__finally` from MSVC x64 SEH
  scope tables, C++ FuncInfo try ranges (x64 ip-to-state map) and Itanium LSDA call sites (landing pad shared =
  one try); block granularity (a range starting inside a block takes the whole block), handler bodies are references
  to the funclet / landing pad; a comment marks regions that are not single-entry. x86 SEH (try levels) has no
  address ranges: no blocks. Interprocedural types (`decomp/ipt.cpp`): a per-generation `DecompTypeCache` filled by
  bounded nested decompilations (callees and up to three callers, depth 2, <= 600 instructions) passes parameter /
  return C types between callers and callees; prototypes always win. Constant names: `DecompOptions.const_name`
  (`db_decomp_const_name`, the user's equates) for immediates, which keep their instruction / operand through
  lifting. Line map: `DecompOut.lines` (`DecompLine`: token run + `[lo, hi)` instruction range per output line,
  `lo == RVA_NONE` for declarations / braces / labels), JSON `"lines"`. MSVC x64 catch / `__finally` funclets
  (<= 400 instructions, one level) are decompiled and inlined into the handler block (`a1` = exception, `a2` = the
  parent's frame); `__except` handlers inside the function and Itanium landing pads stay references. Not done:
  irreducible regions (gotos, no node splitting).
- **M9 — ELF + objects**: format-neutral `Image` (§6.1), ELF loader (32 / 64, EXEC / DYN / REL), DWARF reader
  + separate debug files + `.eh_frame` frames, SysV ABIs, Itanium demangler + RTTI + LSDA, GCC / clang switch
  forms, glibc / musl / POSIX type libraries, Linux syscalls; COFF `.obj` / `.lib`, ELF `.o`, `ar` archives
  with a member browser; Rust demangler, Go `pclntab`; ELF fixtures + DWARF ground truth in the tests.
  *Loaders done (2026-12-01, branch of the M9 loader agent)*: `fmt/elf*.cpp` (ELF32 / 64 EXEC / DYN / REL: sections
  over `PT_LOAD`, symtab / dynsym, versions, `DT_NEEDED`, dynamic + `RELR` relocations, `name@plt` for lazy / IBT /
  `.plt.got` / x86 `[ebx]` stubs, IRELATIVE resolvers, init / fini arrays, `.eh_frame` FDE seeds, notes / build-id,
  `.gnu_debuglink`, compressed sections detected with a decompressor hook, `main` via `__libc_start_main`),
  `fmt/coff.cpp` (`.obj` + bigobj, `.pdata` extents, import objects), `fmt/ar.cpp` (GNU / BSD / MSVC / thin,
  `archive_list` / `archive_find`, `LoadOptions.member`), analysis: x86 PIC base tracking (`analysis/pic.cpp`),
  immediate-address xrefs for images without relocations (`analysis/immrefs.cpp`), ELF noreturn names, endbr
  thunks. Fixtures: `tests/fixtures/elf.cmake`, truth from `llvm-nm`. Integration after the merge with the DWARF /
  Mach-O / raw branches: `.eh_frame` seeds through the shared CFI parser (`fmt/ld_cfi.cpp`), `program_attach_dwarf`
  (`dbg/dwarf/dwarf_program.cpp`: DWARF names + seeds `W` + `DW_AT_noreturn`, separate debug files via
  `debug_file_find`, Go pclntab names, Mach-O `__eh_frame` starts, `program_line_at` over PDB / DWARF / Go), zlib /
  zstd hooks for compressed sections (`fmt/decompress_hooks.cpp`), CT_AR / CT_FAT container rows, CLI / MCP load
  options (`--format / --arch / --base / --entry / --member / --no-debug-info`), format-aware `info`, `members`,
  `lines`. Then Itanium RTTI / vtables (`analysis/rtti_itanium.cpp`) and LSDA exception tables with landing pads
  (`analysis/eh_itanium.cpp`) into the shared depth tables, unbounded absolute jump tables without relocations.
  Not done: GUI member browser.
  Debug-info part done (2026-12-01, `src/dbg/dwarf/`, `src/analysis/gopclntab.*`): standalone section lookup
  (ELF / Mach-O incl. fat / PE-MinGW, `SHF_COMPRESSED` / `.zdebug` through `dwarf_set_decompressor`), DWARF 2–5
  reader into flat tables (units incl. type units / v4 `.debug_types` / split `.dwo`, subprograms + inlined
  instances, variables + locations / location lists, lexical blocks, all type kinds, line tables), `.eh_frame` /
  `.debug_frame` / `.eh_frame_hdr` + CFA interpreter + LSDA tables, `.gnu_debuglink` / build-id / dSYM lookup, Go
  pclntab (1.2 / 1.16 / 1.18 / 1.20+) + moduledata + typelinks names. Not yet wired into `Image` / analysis seeds
  (waits for the ELF loader); `.dwp` packages, DWARF in relocatable `.o` (relocations not applied) and
  debuginfod: later.
  *Itanium + Rust demanglers already done with M4's MSVC one (2026-12-01).*
- **M10 — Mach-O + raw / firmware**: Mach-O loader (fat, chained fixups, function starts, stubs, unwind info,
  ObjC metadata + `objc_msgSend`, dSYM), Mach-O `.o` / `.a`, Darwin ABI + libSystem subset types; raw loader
  with load dialog, x86-16 real-mode decoding + segment tracking, memory map editor, base-address detection,
  Intel HEX / S-record, MBR / option ROM, UEFI volumes / FFS / TE + GUID database + UEFI types, zip / fat
  containers; dyld shared cache (x86-64) last.
  *M10a Mach-O done 2026-12-01*: `fmt/macho.cpp` (fat / fat64 slices, load commands, sections as segments, nlist
  symbols with raw names, exports trie, entry from `LC_MAIN` / `LC_UNIXTHREAD`, `LC_FUNCTION_STARTS`,
  `__unwind_info` starts + encodings, `LC_DATA_IN_CODE` → `Image.data_ranges`, init / term pointers and offsets,
  dylibs / rpaths / UUID / code-signature listing; side tables in `MachoInfo`), `macho_fixups.cpp` (rebase / bind /
  lazy / weak opcodes, chained fixups `PTR_64` / `64_OFFSET` / `32` / `32_FIRMWARE` / kernel cache formats with all
  three import formats, indirect symbols → stub names + pointer imports, classic `LC_DYSYMTAB` relocations,
  `MH_OBJECT` x86-64 + i386 relocations with synthetic `__extern` slots), `macho_objc.cpp` (classes, categories,
  pointer + relative method lists, ivars, properties, sel / class / super refs, `__cfstring`, lld selector stubs),
  `analysis/objc.cpp` (`objc_msgSend` call site → selector table), dyld shared cache images by path (single-file
  caches). *Second pass 2026-12-01*: dSYM bundles attached only on an `LC_UUID` match (fat dSYMs by slice), split
  shared caches (sub-caches + `.symbols` matched by UUID, slide info v2, images extracted into a thin Mach-O,
  pointers / stubs into other images named from their export tries, local symbols), ObjC1 (i386 fragile runtime:
  modules, classes, metaclasses, categories, method / ivar lists, message / class refs; `push`-based i386 sends).
  Not done: libSystem types, ObjC1 properties / protocols, slide info v1 / v3+ (not x86), cross-image *direct*
  branches (x86-64 caches keep their stubs).
  - **M10b raw / firmware** *(core done 2026-12-01)*: decompressors (own inflate / zlib / gzip and EFI / Tiano;
    vendored LZMA / LZMA2 and zstd), x86-16 real mode in `arch/x86.cpp` (linear addresses, far jmp / call / retf /
    iret / BIOS int traps), `fmt/raw.*` (flat at a base, Intel HEX / S-records, MBR / VBR, option ROM, BIOS reset
    vector, `raw_guess_base`), `fmt/memmap.*` (add / split / rebase / permissions / remove), `fmt/uefi.*` (volumes,
    FFS v2 / v3, compressed + GUID-defined sections incl. LZMA+BCJ, CRC32, nested volumes, capsules, modules named from
    UI sections; 780-entry EDK2 GUID database), `fmt/container.*` (zip, UEFI, option ROM images; ar / fat hook rows).
    Not done: load dialog + memory map editor + container tree in the GUI, UEFI type libraries (M6), dyld shared cache.
    Follow-up (2026-12-01): per-run CS tracking in discovery (far jmp / call / `call far [slot]`, IP wrap-around,
    16-bit near jump tables, 2-byte near / 4-byte far pointers); crypto constant pass `analysis/crypto.*` (41 table
    signatures, 322 code constants, labels + `crypto` / `list_crypto` command), pulled forward from M7.
- **M11 — Breadth**: signature format + generator + matcher with bundled CRT / libc / C++ runtime sets,
  search (bytes / text / regex / scalars / instruction patterns), assembler + patching + patched-file export,
  exports (listing, C headers, pseudo-C, JSON, BinExport2), symbol-map import, cross-program navigation in
  projects.
  *Cross-program navigation done (2026-12-01, §6.15)*: workspaces over projects, import → export links (PE name /
  ordinal / forwarders, ELF soname + versions, Mach-O install names), callers across programs, user names and
  prototypes flowing from library to caller, project dependencies + members, `resolve`, `programs`,
  `xrefs --project`, MCP `open_program` / `open_binary { project }`; fixtures `xprog_{x64,x86}_o2.exe` import the
  dll fixture by name and by ordinal. GUI project tree / cross-tab jumps: API in §6.15, wiring pending.
  *Done (library + tests, 2026-12-01; signatures and cross-program navigation still open):* `search/` (byte
  patterns with `??` / nibble / `&mask` / bit wildcards on an AVX2 + scalar scanner, ASCII / UTF-16 text,
  Pike-VM regex over bytes and strings, scalars, instruction text patterns with `?` / `*` / globs and `;`
  sequences, names; capped pages with a resume cursor), `arch/asm.*` (Intel-syntax assembler on the Zydis
  encoder: all register classes, memory / rip-relative / segment / EVEX decorators, labels with branch
  relaxation, `db`–`dq`, resolver callback for symbols; 100 % of fixture instructions round-trip),
  `export/patch.*` (merged patch model, quick patches, rva → file offset apply, PE checksum, file writer),
  `export/` listing / JSON / BinExport2 / C-header + pseudo-C hooks, `export/symmap.*` (`.map`, `nm`, lists).
  Not wired yet: CLI / MCP commands (command table, M3), database storage of patches / imported names.
  *Library signatures done 2026-12-01* (`src/sig/`, `analysis/sigpass.cpp`, §14): `.pgsig` format, generator from
  COFF / ELF / Mach-O objects and archives (object loaders now list every applied relocation in
  `Image.fixups`), matcher as an analysis pass in every discovery round (names + noreturn, never over export /
  PDB / DWARF / file names, `FN_SIG` 'L'), bundled MSVC CRT + STL sets for x64 / x86 in `data/sigs`
  (`tools/make_sigs.ps1`), `sigs make` / `sigs info` / `apply-sigs`, `--sigs <file|none>`. Not done: ELF / Mach-O
  library sets (no static glibc / libstdc++ locally), CRT version hints, fuzzy (mnemonic) matching.
  Command rows: `search_bytes / text / regex / strings / scalar / insn / names`, `assemble`, `patch` (hex or
  `--asm`), `patch_nop / invert / always / never / revert`, `list_patches`, `export_patched`, `export_listing /
  json / binexport / c_header / pseudo_c` (user names + comments from the database), `import_symbols` (one undo
  step); goldens `tests/golden/dll_x86_*`.
- **M12 — Diffing**: function matching, diff views, annotation porting, local similarity corpus, op-log
  export / import / merge. *Core done 2026-12-01* (`src/diff/`): per-function features (exact / masked /
  mnemonic hashes, WL CFG hash, loops, degree + instruction-class histograms, string / import / constant refs,
  callees / callers / call order, MinHash), matching in rounds with reason + score, block / instruction diff,
  annotation porting (function / code / data), MinHash-LSH corpus file, op-log merge; `src/app/diff_view.*`
  (tables + side-by-side diff, `diff_view_draw`, not hooked into the GUI yet); dev tool `pg-diff`. Numbers in §14.
  Command rows (`src/api/cmds_diff.cpp`, CLI + MCP): `diff <other>` (summary + changed / removed / added /
  matched rows, paged), `diff_function <func> <other> [--func X]`, `port_annotations <other> [--apply] [--overwrite]`
  (the other's .pgdb names / comments / prototypes, one undo step via `db_set_texts`), `corpus add|query|info`,
  `oplog export|import|merge` (JSON op log of the database's text annotations; import applies the merged state,
  conflicts listed, later edit wins or `--keep-local`); goldens `tests/golden/diff_*`. The other program is cached
  between calls while its files are unchanged. GUI: Diff window "Port annotations from B" hook
  (`diff_view_take_port`). Still to do: graph / decompiler diffs.
- **Later** (§1.3): scripting + plugins, emulator, debugger, network symbol lookups.

Each milestone ends warning-free in both presets, with CLI golden tests passing and the fixture accuracy
thresholds (§11) at or above the previous level.

## 9. Command table (api/)

```cpp
enum ArgType : u8 { ARG_ADDR /* VA or name */, ARG_STRING, ARG_U32, ARG_BOOL };
enum ArgFlags : u8 { ARGF_REQUIRED = 1, ARGF_POSITIONAL = 2 };
struct ArgDesc { const char* name; u8 type; u8 flags; const char* help; const char* alias; };
struct CmdOut;                                    // text or JSON from one code path, size-capped
struct CmdCtx;                                    // program + analysis + database + source (GUI / CLI / agent)
typedef bool (*CmdFn)(CmdCtx*, const CmdArgs*, CmdOut*);
struct CmdDesc {
    const char* name;                             // "list_functions" (MCP tool)
    const char* cli;                              // "funcs" (CLI subcommand)
    const char* help;
    u8 group;                                     // CG_PROGRAM / LISTS / CODE / EDIT / DATABASE / PROJECT
    const ArgDesc* args; u32 arg_count;
    u32 flags;                                    // CMD_MUTATES, CMD_NO_PROGRAM, CMD_SLOW, CMD_CLI_HIDDEN, CMD_MCP_HIDDEN, CMD_PAGED
    CmdFn fn;
};
CMD_REGISTER(desc);                               // self-registering row, any .cpp under src/
```

CLI parses argv into `CmdArgs` (positional args in table order, `--name value`, `--name=value`, bool flags);
MCP parses `tools/call` arguments into `CmdArgs` and generates `inputSchema` from `ArgDesc`; the GUI palette lists
`cmd_at(0 .. cmd_count())` and opens a small argument form (or runs `cmd_run_line`). `cmd_invoke` checks required
arguments and the open program, runs the row, re-runs the analysis when the edit touched functions / defines, and
closes the output.

**Adding a command** (no shared file to edit): in the area's own `.cpp` (e.g. `src/decomp/cmds.cpp`):

```cpp
static const ArgDesc s_args[] = {
    { "address", ARG_ADDR, ARGF_REQUIRED | ARGF_POSITIONAL, "Function (VA or name)" },
    PAGING_ARGS,                                  // cursor + limit, for lists
};
static bool cmd_decompile(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    Rva rva;
    if (!arg_addr(ctx, args, "address", &rva, o)) return false;     // error text already set
    out_text(o, "...");                           // text only (labels, separators)
    out_hex(o, "address", ctx_va(ctx, rva));      // field: text %016llX / JSON "0x..."
    out_str(o, "name", "...", -20);               // field with text width (negative: left-aligned)
    return true;                                  // or out_error(o, "...")
}
static const CmdDesc s_decompile = { "decompile", "decompile", "Pseudo-C of a function", CG_CODE,
                                     CMD_ARGS(s_args), 0, cmd_decompile };
CMD_REGISTER(s_decompile);
```

Lists use `Pager` (`pager_init` / `pager_take` per matching item / `pager_end`): `cursor`, `limit` and the output cap
give `next_cursor`. Edits go through the `db_*` functions with `ctx->source`, so they are undoable and listed by
`history`. Rows register at static init; `cmake/api.cmake` links `peregrine_core` with `/WHOLEARCHIVE` so rows in
otherwise unreferenced objects are kept. Golden outputs (`tests/test_api.cpp`, `tests/golden/`) pin the text of
the main commands; new rows can add a `GOLDEN[]` line.

## 10. Knowledge / pitfalls

- PE: section `VirtualSize` may be 0 (use `SizeOfRawData`); raw data may extend past the file (clip);
  sections may overlap or be unsorted; low-alignment images (file alignment == section alignment) map
  headers + sections at file offsets; `SizeOfHeaders` can overlap the first section; data directories may
  point into the headers or the overlay; `NumberOfRvaAndSizes` can be < 16; imports can be ordinal-only,
  bound, or have an empty INT (use the IAT then); exports can be forwarders (RVA inside the export directory).
- x64 leaf functions have no `.pdata` entry; `.pdata` alone misses them — still run recursive descent.
- MSVC places `int3` padding between functions; clang uses `int3` too, GCC / MinGW uses `nop` variants.
- Jump tables in MSVC x64 are in `.text` right after the function (or in `.rdata` for `/Gy` + LTCG): don't
  decode them as code — the switch pass must claim them before gap analysis.
- Zydis: use `ZydisDecoderDecodeFull` (instruction + operands) only when needed; `ZydisDecoderDecodeInstruction`
  without operands is cheaper for the bulk sweep. `ZYDIS_ATTRIB_IS_RELATIVE` marks rip-relative / relative
  branch operands; `ZydisCalcAbsoluteAddress` resolves them.
- `/DEBUG` makes lld default to `/OPT:NOREF`: unreferenced functions stay in the image (and the map). Build
  fixtures with `/OPT:REF /OPT:ICF` like a release build. Even then, objects compiled without `/Gy` are linked
  whole, so a few tiny CRT functions nothing references remain: only gap analysis finds those.
- Linker maps list public *labels* of hand-written asm (memcpy's `MoveSmall0`...) and compiler labels (`$LN9`,
  `$ehgcr_*`): not function starts. PDB `S_GPROC32` / `S_LPROC32` records are the real truth.
- clang removes calls it can prove dead (after a `noreturn` call guarding `argc > 5`, `argc > 50` is dead):
  fixture code must keep its paths reachable.
- clang encodes `mov ebp, esp` as `89 E5`, MSVC as `8B EC`.
- Clang turns small function-pointer tables into compare + tail jumps: leaf functions reached only by `jmp`
  look like blocks of the caller. Inter-function `CC` padding before a 16-aligned target identifies them.
- The static CRT's `exit` can't be proven noreturn from its code (`common_exit` also serves `_cexit`, which
  returns): calls to it fall through into the next function. Needs names (PDB / signatures).
- MSVC x86 SEH: `__finally` bodies are entered with a local `call` inside the parent; `__except` bodies are
  reached only through the scope table (absolute pointers in `.rdata`). Both show up as fake / missing functions.
- A lone `int3` reached by flow is `__debugbreak()` (`DbgBreakPoint: int3; ret`) and continues; runs of `CC` are
  padding and stop the flow.
- The K: drive is a ReFS Dev Drive VHD (ez-pc-bench PLAN §2): fine for builds, never use it for I/O timing.
- ImGui scrolls in float pixels: past ~16 M pixels (≈ 1 M listing lines) positions lose whole lines, so a
  clipper over the full listing jitters on big binaries. The listing and hex views keep their own `u32` top line and
  use `ImGui::ScrollbarEx` (64-bit values) instead of window scrolling.
- Dev key scripts: the real mouse / keyboard / focus messages reach the test window too (it opens under the user's
  pointer), which made scripted clicks land elsewhere. Scripted runs now drop real input in `wnd_proc` and show the
  window without activating it.
- `PrintWindow(PW_RENDERFULLCONTENT)` leaves alpha undefined, and WIC's PNG encoder may change a requested
  `32bppBGR` to another format: write `32bppBGRA` with alpha forced to 255 and check the format it accepted.
- ImGui tables that start empty size their columns to the headers: give fixed columns an initial width.
- ImGui 1.92.8 swapped `ImDrawList::AddRect`'s last two parameters (`rounding, thickness, flags`); the old order is
  a deleted overload, so `AddRect(a, b, col, r, 0, t)` no longer compiles.
- ImGui focuses a window the first time it appears: panels added after the listing stole the keyboard focus (and the
  selected dock tab) until they got `ImGuiWindowFlags_NoFocusOnAppearing`.
- GUI screenshots from PowerShell: call `SetProcessDPIAware()` first, otherwise `GetWindowRect` is DPI-virtualized
  and the PrintWindow capture is cropped (1382 instead of 1728 px wide at 125 %). Posted mouse clicks only land when
  each `WM_LBUTTONDOWN` / `UP` is preceded by a `WM_MOUSEMOVE` posted back to back (the real cursor is elsewhere, so
  the backend gets `WM_MOUSELEAVE` right after the move).
- Freestanding cross-format fixtures: `clang --target=x86_64-linux-gnu -ffreestanding -c` + `ld.lld -e _start`
  works with no sysroot; Mach-O: `--target=x86_64-apple-macos11` + `ld64.lld -arch x86_64 -platform_version
  macos 11.0 11.0 -e __start` (ld64.lld warns that `-static` is unimplemented; drop it). Text starts at
  `0x1000002E0` behind `__PAGEZERO`. Hosted Linux / macOS binaries (libc, libSystem) need a sysroot we don't
  have: real-world ELF / Mach-O samples come from a local corpus, never committed.
- ELF: lld puts headers and `.rodata` in an `r--` first `PT_LOAD`; sections give names, the uncovered rest of each
  `PT_LOAD` becomes a `LOADn` segment. Zero-filled tails of executable segments are split off as data: a fuzzed
  `p_memsz` otherwise decodes 30 M `add [rax], al` instructions. Spans are capped at max(64 MiB, 16 × file size)
  (≤ 2 GiB) for the same reason (the analysis keeps a byte map of the whole span).
- `.eh_frame` FDE `pc_begin` (pcrel / sdata4 via the CIE `zR` augmentation) is the best function-start source in
  stripped ELF files: with it stripped fixtures reach 100 % recall; without unwind tables static executables lose
  unreferenced functions and pointer-table targets (no relocations to find them).
- clang `-fcf-protection` makes lld emit `.plt` + `.plt.sec` (endbr64 / bnd jmp): thunk detection skips a leading
  `endbr`. i386 PIC PLT stubs are `jmp [ebx + slot]`: resolved with `DT_PLTGOT` (`_GLOBAL_OFFSET_TABLE_`).
- clang folds a constructor that only stores a constant into the initializer (no `.init_array` entry): fixture
  constructors need an `asm volatile("")`.
- Non-PIE ELF / objects reference data with `mov reg, imm32` (`R_X86_64_32`): without relocations to mark them,
  immediates of `mov` / `push` that land in a segment become offset xrefs (non-PE formats only).
- `llvm-lib` stores full input paths as member names; import libraries also hold three long-format descriptor
  objects (`__IMPORT_DESCRIPTOR_*`, `__NULL_IMPORT_DESCRIPTOR`, `*_NULL_THUNK_DATA`) next to the short imports.
- MSVC x64 jump tables can sit inside a chained `.pdata` chunk that starts with `int3` + NOP padding: decoding a
  chunk seed through that `int3` (the "lone int3 = `__debugbreak`" rule) runs into the table. `int3` followed by
  alignment NOPs is padding.
- MSVC x64 may load the jump-table entry through a register that gets `__ImageBase` on another path (`mov ecx,
  [rcx+rax*4+table_rva]; lea rax, [__ImageBase]; add rcx, rax`): the displacement is the table RVA. MSVC leaves 0 in
  table slots of values handled before the table (holes).
- Most "unresolved" x64 indirect jumps in System32 are not switches: delay-load / CFG dispatch thunks (`jmp rax`
  after a helper call or with the target passed in `rax`), `jmp [rip+X]` pointer variables, `movabs r11,
  0x123456789ABCDEF` CFG placeholders patched at run time.
- clang drops `__try` around code that can't raise without `/EHa` (a plain load): the SEH fixture calls a function
  inside the `__try`. clang x86 registers C++ EH with `mov [ebp-X], offset __ehhandler$f`, MSVC with
  `push -1; push offset __ehhandler$f`.
- x86 `__finally` blocks: the scope table points a few instructions before the address the normal path `call`s
  (it first reloads saved registers); both are funclet code, not functions.
- Mach-O fixtures: C `start` is the symbol `_start`, so `-e __start` binds the entry to an *undefined* `__start`
  (LC_MAIN then points at a stub): link with `-e _start`. `-undefined dynamic_lookup` leaves library calls as
  flat-namespace binds. `-ffreestanding` alone emits `__debug_frame` and no compact unwind: add
  `-fasynchronous-unwind-tables` for `__unwind_info`. ld64.lld has no `-arch i386`: i386 only as `.o` (and in fat
  files via `llvm-lipo`); i386 executables are synthesized in the tests. `-fixup_chains` with macOS 13 gives
  `DYLD_CHAINED_PTR_64` (vmaddr targets), not `64_OFFSET`. ObjC without an SDK: `-fobjc-runtime=macosx` + an
  `objc_root_class`; lld emits relative method lists (name offset → selref slot) even for macOS 11.
- Mach-O analysis: clang Darwin puts x86-64 jump tables inside `__text` (marked by `LC_DATA_IN_CODE`) and pads
  between functions with multi-byte NOPs, not `CC`: tail-jump targets aren't recognised by the padding rule, so
  stripped binaries without function starts / unwind info lose tail-called leaves. i386 PIC code uses
  `call $+5; pop reg` (not a call: discovery keeps it as a plain instruction) and `[reg + sym - pic]` operands
  whose object relocations are `SECTDIFF` pairs already resolved in the bytes. `__stub_helper` entries are reached
  only through lazy pointers and show up as small `D` functions.
- Mach-O objects keep the section addresses the assembler assigned (base 0); only `extern` relocations need
  patching (x86-64: the field holds the addend only; i386: the value relative to address 0). Undefined symbols and
  x86-64 `GOT_LOAD` targets get synthetic pointer slots in an `__extern` segment after the sections.

- Diffing: identical bytes don't mean the same function when they encode addresses. x86 `mov eax, offset X; ret`
  getters match the *wrong* getter in the next version once data moved by one slot; only functions without
  outside address operands may match on exact bytes (the rest go through masked hashes + address order).
- Diffing: MSVC x64 indexes switch / lookup tables image-base-relative (`lea rbp, __ImageBase` then
  `[rbp+rax*4+table_rva]`): the disp32 is an RVA, not an address, and has no relocation — mask it as one.
- Diffing: ntdll syscall stubs differ only in the service number, which shifts when calls are added; without names
  stub N of A matches stub N of B (a different call). Names (exports) fix it; keep the name round first.
- Diffing: Windows component store keeps several versions of system DLLs
  (`C:\Windows\WinSxS\amd64_microsoft-windows-kernel32_*\kernel32.dll`, ntdll, user32, shell32, d3d12core ...):
  real version pairs for accuracy (exports by name = ground truth when matching runs with names off).
- Static self-registration (`TEST()`, `CMD_REGISTER`) in a static library: the linker drops object files nothing
  references, rows and all. `peregrine_core` is linked with `/WHOLEARCHIVE` (`cmake/api.cmake`).
- Named pipes opened without `FILE_FLAG_OVERLAPPED` serialize I/O per handle: a blocking `ReadFile` on one thread
  stalls a `WriteFile` on another. The `--attach` bridge uses overlapped I/O; the host reads then writes on one
  thread. Between two pipe instances a connecting client sees `ERROR_FILE_NOT_FOUND` (retry), and
  `CancelSynchronousIo` issued while the thread is not inside a read is lost (retry until the thread exits).
- lld embeds the absolute PDB path in the RSDS record: `.rdata` sizes, string lists and the timestamp then differ
  per checkout. Fixtures link with `/PDBALTPATH:%_PDB%` (file name only) so golden outputs match in every worktree;
  the PDB GUID still differs per build directory (golden tests drop the `pdb` / `timestamp` / `size` lines).
- Git checks text out with CRLF here (`core.autocrlf=true`): golden files are compared with `\r` removed.
- MCP stdio: stdout carries only protocol lines (set to binary mode, no `\r\n` translation); diagnostics go to
  stderr. A last request line without `\n` at EOF is still handled.
- Zydis encoder: immediates are taken as 64-bit signed values, so `cmp eax, 0xFFFFFFFF` must be passed as -1
  (the assembler retries with the value sign-extended from the operand width). It also picks the shortest form,
  which means 16-bit addressing (`67` prefix) for small absolute addresses in 32-bit mode (`fs:[0]`) and
  `67 A1 moffs32` for `gs:[0x30]` in 64-bit mode: the assembler encodes a 32-bit placeholder / rewrites to
  `8B 04 25 disp32`. Exclude MVEX (Knights Corner) from `allowed_encodings`, or zmm requests can encode as MVEX.
  EVEX requests list the mask register as an operand right after the destination (k0 when unmasked).
- The Zydis Intel formatter omits memory sizes it considers implied (`mov rax, [x]`, `call [x]`, even
  `dec [x]`): text compared after a round trip can hide a size change. Search formats with `FORCE_SIZE`; the
  assembler tries dword before qword for open sizes and the stack width for call / jmp / push / pop.
- MSVC emits `8B /r` (mov reg, r/m) where the Zydis encoder picks `89 /r`; both are valid, so byte-exact
  round trips are ~81 % (x64) / ~88 % (x86) and the rest re-format to the same text.
- DWARF producers: llvm-dwarfdump prints the *linkage* name for `DW_AT_abstract_origin` / `DW_AT_specification`
  targets; C++ constructors / destructors have concrete `C2` / `D2` DIEs whose specification is the `C4` / `D4`
  declaration. With `-fdebug-types-section` the declarations in type units carry only `DW_AT_signature` (no
  name): resolve through the signature. clang -gsplit-dwarf writes the absolute `.dwo` path into `DW_AT_dwo_name`.
- Linked executables mark discarded code with address 0 (lld) or -1 / -2 tombstones in DWARF, FDEs and line
  sequences; relocatable objects legitimately start at 0 (the readers treat 0 as dead only when the file has a
  non-zero image base). DWARF 2 / 3 `DW_AT_bit_offset` counts from the MSB of the storage unit.
- MinGW (MS ABI) bitfields start a new unit when the declared type changes (`struct flags` is 16 bytes there, 8 with
  SysV). Clang emits `.debug_frame` instead of `.eh_frame` for freestanding C unless `-funwind-tables`.
- C++ EH fixtures without a runtime: define `__cxa_*` / `__gxx_personality_v0` / `_Unwind_Resume` as asm labels;
  C definitions let clang prove `throw` nounwind and drop the try / catch (no `.gcc_except_table`).
- Go ≥ 1.26 keeps `moduledata` in `.go.module`, inserts fields after `types` and leaves `typelinks` empty (type
  names would need a walk of `.go.type`); its DWARF is zlib-compressed (`SHF_COMPRESSED`); assembly functions are
  `name.abi0` in the ELF / COFF symbol table but plain `name` in pclntab.
- PDB: identical-code folding puts several `S_GPROC32` at one address (lookups must allow duplicates). Compiler
  (type-server) PDBs of static libs have no DBI stream. Publics in section 0 are absolute (`__guard_flags`).
  Line numbers 0xFEEFEE / 0xF00F00 are "always / never step into" (`ASI` / `NSI` in `llvm-pdbutil`). A C forward
  reference (no unique name) must resolve to a C++ definition that has one. `S_FILESTATIC` carries def-ranges like
  `S_LOCAL`; recent MSVC adds `S_REGREL32_INDIR`, `S_DEFRANGE_REGISTER_REL_INDIR` and the undocumented
  `S_DEFRANGE_{CONSTVAL,GLOBALSYM}_ON_ENTRY` (0x117F / 0x1180). MSVC cuts type names > 4 KB and appends an MD5.
  The authoritative CodeView constant list is in the LLVM install: `include/llvm/DebugInfo/CodeView/*.def`.
- PDB frames: x64 `RSP`-relative locals (and FRAMEPOINTER_REL with "local fp = RSP") are after the prologue: entry
  offset = off - (S_FRAMEPROC frame size + saved-register bytes). x86 `VFRAME` (fp "SP" on x86) is the entry stack
  pointer itself (first cdecl argument at +4); `EBP` is entry - 4. x64 RBP / R13 frames need the unwind data.
- Inline-site annotations: clang emits ChangeCodeOffset (starts a range) + ChangeCodeLength (ends it, the offset base
  moves to its end); MSVC emits ChangeCodeLengthAndCodeOffset for a whole range and the base stays at the range start
  (following offsets are relative to it). Treating both alike put ~5 % of MSVC ranges outside their procedure.
- Raw / firmware: llvm-objcopy `-O srec` writes the input path into the S0 header; `ld.lld --oformat binary -Ttext=X`
  needs `--image-base=0` (else "address smaller than image base"). `.code16` assembly through `clang
  --target=i386-unknown-none-elf -c` works for boot sectors / option ROMs.
- Real mode: a near branch's target is CS-relative and only wraps at 64 KiB when CS is known; without CS tracking
  linear next + displacement is right except for code that relies on IP wrap-around. Far jumps reset CS (`F000:E05B`
  from the reset vector lands in the < 1 MiB alias of the flash, which is why images <= 1 MiB map below 1 MiB).
- UEFI: "standard" compression sections (type 1) don't record EFI 1.1 vs Tiano; try one, keep the result whose size
  matches the header. LZMA sections use the LZMA-alone header (props + u64 size); LZMA F86 adds the x86 BCJ filter
  (ip 0). TE: StrippedSize = offset of the PE section table; TE file offset = PE offset - StrippedSize + 40.
- git with `core.autocrlf=true` treats binary vectors that happen to look like text (stored zlib) as text:
  `tests/data/.gitattributes` marks everything there binary.
- Demangler ground truth: `llvm-undname` exits non-zero when any name of a list fails (wrap it, the failure is
  expected); it doesn't handle x86 C decorations (`_f@8`), `.?AV` names come out fine. `llvm-cxxfilt --no-params`
  fails on block invocations (`___Z..._block_invoke`).
- Itanium names from real library code without a Linux sysroot: `--target=x86_64-unknown-windows-itanium` +
  `-fms-compatibility` + the MSVC STL / UCRT include paths (taken from `clang-cl "-###"`). `clang-cl
  -Xclang -fc++-abi=itanium` on the MSVC target ran for minutes on the same file: don't. `__float128` doesn't
  exist on Mach-O x86-64, `__int128` not on i686.
- CMake: `#` inside an unquoted argument starts a comment (`-###` must be quoted).
- LLVM demangler quirks reproduced on purpose (so the corpus compares 1:1): Itanium `>` / `>>` are always
  parenthesized in expressions (`decltype((a > b))`); template parameters of a local-name entity are not visible to
  the enclosing encoding's return / parameter types (`_ZZ1fvENK3$_0clIiEEDaT_` fails); a
  `<template-param-decl>`-qualified argument pack expands to `...`; `T_` inside a requires-clause prints as `T`;
  MSVC thunk adjustments are 32-bit (`vtordisp{-4, 0}`); `long double` literals use the 16-digit (MSVC host) form.
- `__real@<hex>` / `__xmm@<hex>` constants look like stdcall decorations: only accept `@N` with N <= 4 digits and a
  multiple of 4.
- Library signatures: the MSVC libs hold the same code many times (libcmt vs msvcrt startup objects, `wchar_t` vs
  `unsigned short` STL twins, template instantiations with identical bodies): ~40 % of function symbols are
  duplicates and ~17 % are identical bodies with different names and the same references (dropped: nothing tells
  them apart). EH funclets (`fin$0`, `filt$0`, `dtor$1`) and functions with < 5 fixed bytes are left out: they
  matched all over unrelated code (ntdll). Short signatures (< 32 bytes) must cover the analysed function.
- clang-cl treats a `.lib` next to a source as another input ("cannot specify -Fo when compiling multiple source
  files"): pass libraries after `/link`. The static CRT's `exit` gets noreturn only from a name (signature / PDB).
- Types / layout: MSVC C gives an empty struct or union (e.g. a union of flexible arrays) size 4, not 0;
  `__declspec(align)` is a "required" alignment that `#pragma pack` can't lower, while for SysV `#pragma pack`
  caps even `aligned` types. SysV packed bitfields have a 1-*bit* alignment (never padded); unnamed bitfields don't
  align the record. MSVC bitfields share a unit only with bitfields of the same declared size; `:0` only acts after a
  bitfield; bitfields in a union don't raise its alignment. Clang ignores `__attribute__((packed))` written after the
  closing brace of a C struct (GCC applies it): put it after `struct`.
- Types / SDK headers: winternl.h and ntsecapi.h both define UNICODE_STRING / STRING (clang rejects the pair; `clang
  -E` doesn't): `#define _NTDEF_` before ntsecapi.h. icmpapi.h needs ipexport.h first. `POINTER_32` (`__ptr32`)
  pointers are 4 bytes in x64 structs. C_ASSERT / FIELD_OFFSET need `sizeof(((T*)0)->f)` and `&((T*)0)->f`.
  `HRESULT_FROM_SETUPAPI` and `__incgsbyte` / `__int2c` look like annotations (`...API`, SAL `__in`) to a naive
  stripper. `cmake file(WRITE)` writes CRLF on Windows.
- GUI types: `types_print` of an anonymous struct / union prints its whole multi-line definition; the listing folds
  it onto one line. Signature hit `lib` strings are `path\libcmt.lib(object)` and paths may hold parentheses
  (`Program Files (x86)`): the library is the basename before the *trailing* `(...)`. Panels that run a background
  worker against the Database need the database lock (only the decompiler does now).
- Name clashes between headers (2026-12-01): `CallConv` (types/types.h vs arch/abi.h), `OpFlags` (db/db.h vs
  ir/pir.h) and `TK_*` (types/types.h vs decomp/decomp.h) keep those headers out of one translation unit; the
  decompiler bridge goes through `db/db_proto.h` (plain data). Same-named structs in different .cpp files share Vec /
  template code under the ODR (`Tok` in types/pp.h vs decomp.h broke the decompiler tests): .cpp-local types go in
  anonymous namespaces.
- Lifting order matters for flags: a flags producer must be emitted *before* the write of the destination register
  (pre-SSA, `a = rd(rax)` names the location, so a later op would read the renamed value: `neg eax; cmovs` became
  `a < 0 ? a : -a`).
- clang inlines the /GS check (`cmp cookie, saved ^ rsp; jne fail`) instead of calling `__security_check_cookie`;
  MSVC calls it. Both have to be recognized (decomp `drop_cookie`).
- Variadic callees (printf) read only the fixed stack arguments and spill all four Win64 registers: a callee summary
  under-counts stack arguments and over-counts register ones. Callers' stores since the previous call + `va_start`
  detection (address of the argument area taken) fix both.
- x86 clang realigns frames (`and esp, -8`) for doubles: track the stack pointer as if the entry were aligned;
  locals are then addressed consistently.
- Zydis lists `lea eax, [rdx + rcx]`'s rcx as the *index*: argument-width scans must look at base and index.

## 11. Testing

- `peregrine-tests.exe`: a table of test functions (no framework), run by the build in CI-like mode.
- **Fixture corpus** `tests/fixtures/*.c|cpp`, compiled *by the build* (custom commands calling clang-cl
  directly, x64 and x86, `/O2` and `/Od`, `/Z7 /DEBUG /OPT:REF /OPT:ICF /MAP`): switch tables, recursion, tail
  calls, noreturn paths, SEH, TLS callback, delay import, C++ vtables + RTTI + exceptions, function pointer
  tables, ASCII / UTF-16 strings, DLL with named and ordinal-only exports (MSVC `cl` builds: later).
  Ground truth: PDB procedure records dumped by `llvm-pdbutil dump --symbols` at build time (until our own
  PDB reader, M4); the lld map gives decorated names for lookups. Map-only symbols count as "unknown".
  Thresholds in `tests/test_fixtures.cpp` are regression guards at the measured level.
- **Golden outputs** (M3, together with `--json`): CLI output on fixtures, diffed by the test runner
  (`--update-golden` rewrites them).
- **Real binaries for scale**: `C:\Windows\System32\{ntdll,kernel32,kernelbase,user32,d3d12core}.dll` —
  never committed, referenced by path; timings and accuracy numbers recorded in §13.
- **Robustness**: `peregrine-tests --fuzz N [seed]` mutates fixture PEs (random bytes, header u32s, interesting
  values, truncation) and runs load + analysis + formatting under SEH; crashes are saved for reproduction.
  Every test run does a quick 60-per-file pass.
- Decompiler (M7+): semantic checks on fixtures (expected variable / call counts, structured shapes);
  recompile-and-run equivalence for leaf functions, and emulator-vs-native checks once the emulator exists (Later).
- Other formats (M9+): the same fixture sources built as ELF32 / ELF64 (`ld.lld`), Mach-O x86-64 (`ld64.lld`),
  `.obj` / `.lib` / `.o` / `.a` (`llvm-ar`), fat binaries (`llvm-lipo`) and raw images (`llvm-objcopy -O binary`,
  Intel HEX). Ground truth from DWARF (`llvm-dwarfdump`) and symbols (`llvm-nm`) until our own readers can be
  cross-checked against them. All loaders join the fuzz run.
- PDB / DWARF readers: cross-checked against `llvm-pdbutil` / `llvm-dwarfdump` output on the fixtures and on
  system PDBs; diffing: /O2 vs /Od and two compiler
  versions of the same fixture.

## 12. Decision log

- 2026-11-30 — Project set up from the ez-pc-bench template: same toolchain (clang-cl + Ninja + lld,
  presets), same C-style data-oriented code rules, ImGui + Win32 + D3D11 GUI, GUI and CLI as separate exes.
- 2026-11-30 — Disassembler: **Zydis 4.1.1**, vendored as the official amalgamated single-file build
  (12 MB `Zydis.c` of generated tables; compiled once, warnings off). Regenerate with
  `python assets/amalgamate.py` from a zydis checkout at the new tag (recursive submodules).
- 2026-11-30 — **ImGui docking branch** (1.93.1-docking) instead of master: a CodeBrowser-style UI needs
  dockable tabbed panels. Multi-viewports stay off until the base is solid.
- 2026-11-30 — Internal addresses are `u32` RVAs; `u64` VAs only at the API boundary.
- 2026-11-30 — Exe names `peregrine.exe` (GUI) and `peregrine-cli.exe` (CLI + `mcp`).
- 2026-11-30 — One command table drives CLI, MCP and the GUI palette.
- 2026-11-30 — IDA-compatible default keymap.
- 2026-12-01 — `Program` (image + image symbols, immutable) and `Analysis` (one generation, own arena) are
  separate. The GUI runs `analysis_run` on a worker and adopts the result between frames; with the UI thread as
  the only reader, no epochs are needed yet (MCP in M3 adds a second reader).
- 2026-12-01 — Discovery runs in rounds: decode → functions → noreturn set; repeat while the set changes
  (2–3 rounds on real DLLs, max 4). Simpler than incremental re-splitting and fast enough (§14).
- 2026-12-01 — Functions come from seeds (entry, exports, primary `.pdata`, TLS, CFG, SafeSEH, call targets,
  data pointers, tail-jump targets after padding); blocks are claimed in address order without entering
  other functions' starts; chained `.pdata` chunks go to their root; leftovers become orphan functions.
- 2026-12-01 — x86 absolute jump tables (`jmp [idx*4+table]`) pulled forward from M4: bound from the
  `cmp`/`ja` guard, else the run of relocated pointers; table bytes marked `BF_DATA`.
- 2026-12-01 — Ground truth for analysis accuracy = PDB procedures via `llvm-pdbutil` (part of the LLVM
  toolchain we already require), not linker maps.
- 2026-12-01 — GUI split: `main_gui.cpp` (shell), `session.*` (program + worker), `views.*` (panels).
- 2026-12-01 — Go-to completion: `analysis/names.*` builds one flat name table per generation (entry,
  exports, imports, named / `sub_` functions, segments, string labels) with a lowercase copy; matching is a
  linear scan ranked by one radix sort (exact > prefix > word start > substring, then kind, length). Fast enough
  for ~50 k names per keystroke; the same index will serve name search in the CLI / MCP (M3).
- 2026-12-01 — **Scope: relative feature parity with Ghidra / Binary Ninja, x86 only** (16 / 32 / 64), native
  formats only: PE, ELF, Mach-O, COFF / `.lib` / `ar` objects, raw / firmware (§1.1, left-out list §1.2).
  Diffing is in scope; managed formats, other architectures, cross-platform GUI and a collaboration server are
  not. Milestones re-ordered: PE end to end first (M2–M8), then formats (M9–M10), then breadth (M11) and diffing
  (M12). Scripting + plugins, emulator and debugger moved to "Later" (§1.3).
- 2026-12-01 — **Decompressors are vendored**: LZMA SDK (public domain) and the zstd decoder (BSD) under
  `third_party/`, compiled as C with warnings off; the Tiano / EFI decompressor and inflate are our own.
- 2026-12-01 — **Signature sets ship pregenerated** (MSVC CRT / STL, glibc, musl, libstdc++, libc++ ...), built by
  `tools/` and committed as data; users can still generate their own with `sigs make`.
- 2026-12-01 — Network symbol lookups (symbol server, debuginfod) left out for now (Later). Debugger MCP tools
  need no GUI confirmation (Later, with the debugger).
- 2026-12-01 — Parallel development: work areas are built by separate agents on worktree branches merged into
  `dev`. Core / test sources are picked up per directory by CMake globs and tests self-register (`TEST()` in
  `tests/test.h`), so new areas don't collide in `CMakeLists.txt` or `test_main.cpp`.
- 2026-12-01 — ELF / object loaders: linked images keep their link addresses (base = lowest `PT_LOAD`, page aligned;
  a base override is ignored with a warning); objects (ELF `.o`, COFF `.obj`) are laid out at 0x10000 (or
  `LoadOptions.base`) in section order, then a synthetic `.got`, `COMMON` and an `extern` area with one pointer
  slot per undefined symbol. Undefined symbols are `Import`s at their slots, so calls to them read like IAT calls
  (noreturn imports work through `call rel32` to a non-code slot); GOT relocations to undefined symbols use the
  extern slot as their GOT entry. Pointer-sized absolute relocations become `Image.relocs` (pointer sites).
- 2026-12-01 — ELF names: imports keep the plain symbol name (noreturn / type-library matching) with the version in
  `Import.version` and the library from `verneed` in `Import.dll`; exports use the plain name for the default
  version and `name@VER` for hidden ones; PLT stubs are `name@plt` (`*ABS*+0x<resolver>@plt` for ifuncs, as
  objdump). File-symbol names win over `j_` thunk names.
- 2026-12-01 — ELF side data lives in `ElfInfo` (`fmt/elf.h`, `Image.elf`): section table, needed libraries,
  interpreter, soname, GOT, debuglink, counts. `Image` gained `elf`, `member` and `build_id`; `Import` gained
  `version`. Compressed sections are detected and exposed through `elf_section_data`, which calls the
  `g_elf_decompress` hook (null until the inflate / zstd decoders land).
- 2026-12-01 — Archives: `fmt/ar.cpp` lists members (`archive_list`) and loads one (`LoadOptions.member`: exact
  name, name without directories or `#index`; default: the first object). An import library (short imports ≥
  objects) opens as one synthetic image whose imports are all its entries.
- 2026-12-01 — `main` of stripped ELF executables comes from the `_start` stub (decoded, not pattern-scanned):
  rdi / last push before the call to `__libc_start_main` (import, `@plt` stub or symbol); for musl static
  binaries (`jmp` to an unnamed function) only when rcx and r8 (init / fini) also point at code.
- 2026-12-01 — One FDE reader: the loaders' `.eh_frame` seeds use `cfi_parse` over the laid-out image
  (`ld_eh_frame_starts`), so relocated objects work and there is no second CIE / FDE parser.
- 2026-12-01 — DWARF / Go attach like the PDB: `program_attach_dwarf` adds `SYM_DEBUG` names (after every other
  kind at an address) and seeds `FN_DEBUG` (`W`), `DW_AT_noreturn` joins the noreturn set. DWARF only for linked
  images (objects keep unrelocated DWARF) and for PE only without a PDB (MinGW). Separate files: build-id tree under
  `%PEREGRINE_DEBUG_ROOT%`, `.gnu_debuglink` next to the binary. `LoadOptions.no_debug_info` skips DWARF and debug
  files; Go pclntab names (gated on a "Go build" marker so other files skip the magic scan) and Mach-O `__eh_frame`
  starts are image data and always used.
- 2026-12-01 — Load options live in `CmdCtx.load` (CLI globals, MCP `open_binary` arguments); a member gets its own
  database `<file>.<member>.pgdb`. `info` keeps the PE text unchanged (golden) and prints ELF / Mach-O / member /
  DWARF / Go lines for other formats. `members` goes through `container_list` (ar / fat rows filled by
  `fmt/ar_container.cpp`), `lines` through `program_line_at`.
- 2026-12-01 — Struct names are global in C++ even in one `.cpp`: `Cand`, `ElfInfo`, `ElfShdr` defined in two files
  made the linker share `Vec<T>` / `arena_push_array<T>` instantiations of different sizes (heap corruption on Go
  binaries). Renamed; file-local helper structs need distinct names (remaining duplicates: `Ctx`, `Parser`, `Span`,
  `CallEdge`, `Cand` in pdb_program / diff — check before using them with templates).
- 2026-12-01 — Itanium C++ ABI (ELF / Mach-O / objects) fills the MSVC RTTI / EH tables instead of new ones:
  `rtti_scan` dispatches non-PE images to `rtti_itanium.cpp` (RttiClass = typeinfo object, name `_ZTI<type>`,
  display demangled; bases = the class itself + si / vmi bases with offsets, virtual bases with pdisp = the
  vbase-offset slot; Vtable = address point, col = typeinfo, offset = -offset-to-top, display `Class::vtable` /
  `Class::vtable{for Base}`); typeinfos come from their name pointers (relocation sites, or every data word without
  relocations), kinds from the cxxabi vtable symbol / import, else from the layout — so stripped binaries work.
  Bases in other libraries are external classes keyed by their import slot. EH: `EHK_ITANIUM` EhFuncs with a new
  `EhCallSite` table (try range, landing pad, cleanup, EhCatch with typeinfo / import slot); landing pads are seeded
  each round as ChunkLinks of their FDE's function, so they are claimed by it (no orphans); the CFI parser reads
  indirect type pointers through the image and keeps import slots unresolved (named after the import).
- 2026-12-01 — Unbounded absolute jump tables in images without any relocations (non-PIE ELF, fixed-base PE) are
  validated by their targets alone (switch.cpp: `valid_target` + `plausible_case`) instead of requiring relocated
  entries.
- 2026-12-01 — Syscall naming (`analysis/syscalls.cpp`, `lowlevel.h`, post-pass like crypto): trap instructions
  (`syscall`, `sysenter`, `int 0x80` / `0x2e`, i386 `call gs:[0x10]`, WoW64 `call fs:[0xC0]`) with eax tracked back
  through the block and single-predecessor blocks (`mov eax, imm` / `xor eax, eax`; a call in between = unknown).
  Linux tables are committed (`syscalls_linux.inc`, hand-transcribed from the 6.10 `.tbl` files; `tools/gen_syscalls.py`
  regenerates them offline). Windows: exported `Nt*` / `Zw*` stubs are named after themselves (x86 stubs without a
  trap: the `mov eax, N` is the site, WoW64 high word masked); any other NT site uses a number -> name map built once
  per process from the local System32 ntdll / win32u stubs (no network). Listing hook: `an_auto_comment` (disasm
  prints it when there is no user EOL comment); `syscalls` command row.
- 2026-12-01 — Overlapping instructions (`analysis/overlaps.cpp`): when a flow enters the middle of a decoded
  instruction, or would decode one running into decoded code, the other stream is decoded into `Analysis.overlaps`
  (bytes flagged `BF_OVERLAP`, the main instruction it shares bytes with recorded) instead of being dropped; it hands
  back to normal decoding at unowned bytes and stops when it lands on a main-stream instruction start. The main
  stream keeps owning the bytes (Insn table invariants unchanged); listings ask `an_overlaps_in` (disasm prints them
  as `~` lines), `overlaps` command row. Mach-O objects in `ar` archives load through `archive_load` (test:
  `libfxmacho.a`, darwin format).
- 2026-12-01 — Analysis depth (M4): one public header `analysis/depth.h` for switch / EH / RTTI / frame / label
  tables (flat, sorted, ids) and one builder header `depth_internal.h`; passes run inside the discovery rounds
  (switches, EH seeds, vftable slots, data pointers, gaps until nothing new) and once after (EH tables, frames).
- 2026-12-01 — Operand-level decode for data-flow passes lives in `arch/x86_ops.*` (canonical GPR numbers,
  `X86Kind`), own Zydis decoders; `x86.cpp` keeps the compact bulk decode.
- 2026-12-01 — Switch slices evaluate a short path backwards (single predecessor only; merge points end it) over
  constants / opaque identities / table loads; entries are validated (same `.pdata` root, x86 relocations, near the
  jump, no prologue) so unbounded tables stay safe. Jumps through values from memory / calls / entry registers
  are "computed" (stats.computed_jumps), not unresolved.
- 2026-12-01 — EH code without its own `.pdata` (x86 filters, `__except` bodies, `__finally` blocks, catch blocks)
  is linked to the function holding the registering instruction (`ChunkLink`); x64 funclets stay functions with
  a parent link (`EhFunclet`, `FN_EH`, named `<parent>$<kind>$<n>`).
- 2026-12-01 — RTTI raw names stay decorated (`Vtable.name` `??_7Name@@6B@`, `RttiClass.name` `.?AVName@@`); labels
  (`??_7`, `??_R4`, `??_R0`, `??_R3`, `??_R2`) and `display` fields go through `demangle(..., DEM_NAME_ONLY)`
  (`Name::`vftable'`, class names without `struct` / `class` and the `RTTI Type Descriptor Name` suffix).
- 2026-12-01 — Public analysis structs must not share a name with any other struct in the program (`asm.cpp` has a
  file-local `Label`; `Vec<Label>` instantiations collided silently, ODR): the metadata label is `MetaLabel`.
- 2026-12-01 — x86 data pointers into code are seeded without a prologue when the target isn't a recovered jump /
  EH table word, isn't shaped like a scope record and decodes cleanly to a terminator (+4–6 % x86 recall).
- 2026-12-01 — **Mach-O layout**: `Image.segs` are the mapped *sections* (`__text`, `__stubs`, `__cstring`, ...; flags
  from the section attributes, so only instruction sections are code), plus section-less segments except
  `__LINKEDIT`; full segment / section names and everything Mach-O-only live in `MachoInfo` (`fmt/macho.h`,
  `Image.macho`). Base = lowest mapped vmaddr (`__PAGEZERO` skipped), span ≤ 4 GiB. Symbol names drop one leading
  `_`; `MachoInfo.raw_names` keeps the file's spelling. Imports are per pointer slot (`Import.iat` = GOT / lazy
  pointer / chained bind), `Import.dll` = dylib leaf name or `flat-namespace`; stubs are `ISYM_FUNC` symbols
  named after their target (the analysis makes them `j_<name>` thunks).
- 2026-12-01 — Image gains `data_ranges` (known data inside code, from `LC_DATA_IN_CODE`; discovery marks them
  `BF_DATA`) and `macho`. Direct calls to an import slot count as noreturn calls (relocated objects call their
  undefined symbols' slots); `call $+5` is not a call (i386 PIC base).
- 2026-12-01 — ObjC: metadata is parsed at load time (`fmt/macho_objc.cpp`) so method IMPs are seeds named
  `-[Class sel]` / `+[Class(Category) sel]` and ref slots are `selRef_` / `classRef_` / `superRef_` / `cfstr_`
  symbols. Send resolution runs at the end of `analysis_run` (`analysis/objc.cpp`): a per-block register scan
  (`x86_reg_ops` in `arch/x86.cpp`) tracks selref loads into `rsi` (x86-64) or `[esp+4]` (i386, with the PIC
  base) and registers holding `objc_msgSend`; result `Analysis.objc_sends` (call → selref + selector, tail / super /
  stub flags) for the listing and the decompiler. Selector stubs (`objc_msgSend$sel`) are named by decoding
  `__objc_stubs`.
- 2026-12-01 — dyld shared cache: an image opens by path or leaf name through `LoadOptions.member`. It is
  *extracted*: its segments (slide info v2 applied: the cache's rebases become `Image.relocs`) and the linkedit
  ranges its load commands use are copied into a thin Mach-O in the program arena with every file offset rewritten
  (linkedit offsets are relative to the image's `__LINKEDIT` fileoff → vmaddr → cache mapping), so the normal loader
  reads it; `Image.file` is that copy. Split caches: `program_open` maps `<cache>.01` ... / `.symbols` (suffixes from
  the sub-cache array, `macho_cache_subfile_suffixes`) and passes them as `LoadOptions.subfiles`; the loader matches
  them by UUID. Pointer slots / stubs whose target lies in another image take that image's export name and leaf name.
- 2026-12-01 — dSYM: `<bin>.dSYM/Contents/Resources/DWARF/<bin>` is attached only when one of its slices carries the
  image's `LC_UUID` (a stale dSYM would map wrong addresses); Mach-O skips the ELF debug-link / build-id search.
- 2026-12-01 — ObjC1 (i386 fragile runtime, `__OBJC` segment) is parsed into the same `MachoInfo.objc_*` tables;
  i386 sends find the selector as the second-to-last `push` before the call (`X86RegOps.push`) or `[esp+4]`.

- 2026-12-01 — **Diff matching** (M12): rounds over unmatched functions only — unique exact bytes (functions without
  outside address operands), names, import thunks, string / import sets and single-use strings / imports, masked
  bytes + CFG hash, mnemonic sequence, CFG shape + coarse histogram; then call-graph propagation (mutual best callee /
  caller pairs, call-order gaps between matched call sites) to a fixpoint; equal-size duplicate groups paired in
  address order; fuzzy remainder from MinHash LSH buckets, greedy by score >= 0.55. "Identical" = same masked bytes,
  CFG hash and instruction count. Grouping by radix-sorted keys, no hash maps. Deterministic (ties by id).
- 2026-12-01 — Diff features are computed per diff (≈ 13 ms per MB of code, release), not stored in the database;
  the corpus stores its own POD records (`PGSIMC1`: header, programs, entries with 64 one-permutation MinHash slots,
  names). The LSH index (16 bands × 4 slots) is rebuilt on load.
- 2026-12-01 — Op-log merge without a base: ops present in both logs are shared history; a (rva, kind) changed by
  both sides to different final values is a conflict, resolved last-writer-wins (time, then author) and listed.
- 2026-12-01 — Annotation porting maps function annotations through the match, code annotations through the
  instruction alignment (ordinal for identical functions, LCS for changed ones), data annotations through the
  address operands of aligned instructions that reference them.
- 2026-12-01 — **User tables share one record shape** `UserRec { Rva rva; u32 sub; u32 v0, v1; }` sorted by
  (rva, sub), per table id (name, comment, bookmark, tag, function, define, prototype; meanings in `db/db.h`) instead
  of one struct per table: one sorted-insert / binary-search implementation, one `Op` type for the undo log
  (`old` / `new` value pairs + flags), one blob layout in the `.pgdb`. User strings are interned in the database's
  string pool (never freed, so undo can restore old offsets).
- 2026-12-01 — Undo / redo work on **groups** (one user action = one group, e.g. a define that replaces overlapping
  defines); a new edit drops the redo tail; no-op edits aren't logged. Undo isn't itself an op. Each op stores its
  source (gui / cli / agent) and a UTC time; `history` lists them so agent edits are reviewable.
- 2026-12-01 — **Re-analysis with user edits**: `analysis_run(..., const AnalysisOptions*)` takes user function
  starts (`FN_USER` seeds, optional explicit end: unowned code up to it joins the function), deleted starts (never a
  function; unowned code joins the previous function), code seeds and data / string / undefined ranges (marked
  `BF_DATA` before discovery so they are never decoded; strings forced in the strings pass). The whole analysis is
  re-run (milliseconds on the fixtures); incremental re-analysis waits until it is needed.
- 2026-12-01 — **`.pgdb` v1** = 128-byte header (magic, version, input size + SHA-256 via BCrypt, save time) + table
  directory `{ id, elem_size, offset, count }` + 64-byte aligned blobs: input path, string pool, meta (undo position),
  op log, one blob per user table. Loads copy the user tables out of the mapping (they are edited), re-sort / dedupe
  them and drop ops naming unknown tables; an input hash mismatch loads with a warning. Auto tables are recomputed on
  open (table ids >= 100 reserved for caching them later). Records may grow: readers copy the known prefix.
- 2026-12-01 — Databases live next to the binary as `<file>.pgdb`; CLI edits save automatically (`--no-save`,
  `--no-db`); the MCP stdio server saves a dirty database when stdin closes and before `open_binary` switches files.
  Projects (`.pgproj`) are small JSON files listing programs (paths relative to the project) with their `.pgdb`.
- 2026-12-01 — **Commands register themselves** (`CMD_REGISTER`), like tests, instead of one `g_cmds[]` array:
  14 parallel agents add rows without touching a shared file. Order for help / tools/list / palette: group, then CLI
  name. MCP tool names are the `name` field (`list_functions`); CLI aliases (`funcs`) aren't tool names.
- 2026-12-01 — **Output**: commands write fields through `CmdOut` (`out_str` / `out_hex` / `out_u64` + `out_text`
  for text-only decoration); the same code renders text (CLI, MCP default: compact, LLM-friendly) and JSON (`--json`,
  MCP `json: true` + `structuredContent`). Addresses are JSON strings (`"0x140001000"`): 64-bit VAs exceed 2^53.
  Lists page with `cursor` / `limit` and stop at the context's output cap with `next_cursor`. MCP defaults: limit 100,
  cap 32 KiB per result (hard cut at 256 KiB for non-list text).
- 2026-12-01 — **MCP protocol**: we implement 2025-11-25 (latest known) and accept 2025-06-18, 2025-03-26 and
  2024-11-05: `initialize` echoes a supported requested version, else answers 2025-11-25. Capabilities: `tools`
  only (`listChanged: false`). Tool input errors are tool results with `isError: true`; unknown tools are JSON-RPC
  `-32602`; unknown methods `-32601`; JSON-RPC batches are answered (2025-03-26 clients). Tools carry
  `annotations` (`readOnlyHint` false for edits) and accept `json: true`.
- 2026-12-01 — **GUI attach** (answers the §13 question): the GUI hosts MCP on `\\.\pipe\peregrine-mcp-<pid>`
  (DACL: current user only, remote clients rejected); `peregrine-cli mcp --attach [pid]` bridges stdio ↔ pipe and
  ends after a private flush request is answered, so no reply is lost when stdin closes. Messages run through the
  front end's `with_ctx` callback (GUI: on the UI thread between frames), one `McpServer` state per pipe client.

- 2026-12-01 — **Graph layout (M5)**: own layered layout, no library. Layering = longest path + a sinking pass (a
  node with more out- than in-edges moves down next to its highest successor) instead of network simplex: linear, and
  CFGs (one source, mostly forward edges) gain little from the exact optimum. The root (entry block) is forced on top
  by reversing edges into it. Back edges get a lane of dummies from the target's layer to the source's layer (end
  dummies sit right of their nodes), so they leave the source downwards and enter the target from above like forward
  edges (IDA style). X by Brandes-Köpf (median of 4 alignments keeps the separations); edges orthogonal, every
  horizontal run packed into tracks per channel (first-fit by left end); channel height follows its track count.
- 2026-12-01 — Graph GUI: Graph, Call graph and Calls are separate docked panels (tabs next to Listing / Xrefs);
  `Space` switches keyboard focus between Listing and Graph and both follow one shared cursor. Layout units are
  pixels of the mono font at the current UI zoom (cache key includes the font size); text is drawn at integer pixel
  sizes below 100 % and as bars under 5 px. Ctrl+Wheel reaches the graph through `views_zoom` (the shell eats it before
  ImGui); keyboard zoom stays UI zoom. The call graph includes imports as external nodes; tail jumps to another
  function's start count as calls (flagged).
- 2026-12-01 — Search results are flat `SearchHit { rva, len, aux, kind }` arrays sorted by address, capped per
  page; the cursor is the address of the first unreported hit (names: the rank offset). Text search compiles to
  a masked byte pattern (ASCII letters fold with mask 0xDF), so all byte-level search shares one scanner.
- 2026-12-01 — Own regex engine is a Pike VM (leftmost-first, no backreferences / lookaround) with a first-byte
  filter: linear time on untrusted data, no catastrophic backtracking. `.` excludes `\n`; `^` / `$` anchor the
  subject (one string or one search range).
- 2026-12-01 — Assembler: statements separated by newlines or `;`, comments `#` / `//`. A bare `[address]` is
  rip-relative in 64-bit mode when reachable (as the disassembler prints it), except with `fs:` / `gs:`.
  Labels are resolved by repeating passes until addresses are stable (max 16).
- 2026-12-01 — Patch model keeps original + new bytes per merged range relative to the loaded image; undo
  belongs to the database op log (M3), which records `patch_read` before / data after each `patch_write`.
  Export maps rva → file offset through `Segment.file_off` (PE headers 1:1); zero-filled bytes are an error.
- 2026-12-01 — BinExport2 written by hand (no protobuf dependency): unpacked repeated scalars as in the .proto,
  addresses omitted for instructions that follow their predecessor, call graph = functions + IMPORTED vertices
  at the import slots (with Library entries), operands as size-prefix → register / immediate / `[` + `*` trees.
  Validated by our own wire-format reader in the tests (BinDiff itself not available here).
- 2026-12-01 — `export/json.cpp` writes through the core JSON writer (`core/json.h`; its private writer is gone).
  Project JSON is compact (no indentation) like every other JSON output.
- 2026-12-01 — M11 command rows (`api/cmds_search.cpp`, `cmds_patch.cpp`, `cmds_export.cpp`, `cmds_header.cpp`):
  search cursors are the search's own resume value (an address, names: a rank), not an item index. Patches are
  `db_patch_bytes` ops; owned contexts (CLI / MCP) keep the UT_PATCH records written into the image and
  `cmd_invoke` resyncs them after every command (`ctx_sync_patches`: restore originals, write the current set,
  re-analyse), so patch commands and undo / redo of them change what the analysis sees, as the GUI session does.
  `export_c_header` prints the user prototypes (UT_PROTO) parsed into a fresh type table with the bundled type
  libraries resolving names (no program type table exists yet). `types.h` and `decomp.h` can't be included in one
  file (both define `CallConv` / `TK_FUNC`).
- 2026-12-01 — **Debug readers take raw sections** (`DwarfSections`: byte ranges + load addresses), found by an own
  bounds-checked ELF / Mach-O / PE section walker in `dbg/dwarf/elf_sections.cpp`, so DWARF / CFI / Go work
  before and independent of the format loaders, and the same code serves ELF, dSYM, MinGW PE and `.dwo` files.
- 2026-12-01 — DWARF output = flat POD tables in one arena (`dwarf.h`), ids not pointers, names in an own string
  pool; DIE references (types, origins, specifications, signatures, static members) are collected as fix-ups during
  one walk and resolved by binary search over sorted DIE keys. Type records stay DWARF-shaped (kind + target +
  side tables for members / enumerators / params / dims) for a later conversion into `types/`.
- 2026-12-01 — Split DWARF is opened in one pass with the `.dwo` sections passed in (`dwarf_open(d, main, dwos,
  n)`): split units take the skeleton's `.debug_addr`, base address and line table. `.dwp`: later.
- 2026-12-01 — Compressed debug sections go through a hook (`dwarf_set_decompressor`) until inflate / zstd land.
- 2026-12-01 — Go fixtures are built by the local Go toolchain when found (`GOTOOLCHAIN=local`, `CGO_ENABLED=0`);
  the tests skip them otherwise. Older pclntab layouts are covered by handcrafted tables.
- 2026-12-01 — **PDB is parsed eagerly** into flat tables in the `Pdb`'s own arena (strings point into stream
  bytes; consecutive-block streams are used straight from the mapping). `program_open` loads the matching PDB
  unless `LoadOptions.no_debug_info` (`program_open_buffer` never does); the fixture accuracy table measures the
  analysis alone, `tests/test_pdb.cpp` measures it with PDB seeds. Symbol names per address: procedure (undecorated)
  > data > thunk > public (x86 C decoration stripped, C++ names stay decorated until the demangler exists). Seeds:
  procedures + function publics (`FN_PDB`); never-returning procedures join the noreturn set. Inline-site lines are
  decoded from the binary annotations (clang and MSVC forms, §10; MSVC separated code / `S_SEPCODE` not seen yet).
- 2026-12-01 — **Debug variables reach the decompiler through `program_debug_vars`** (`analysis/program.h` `DebugVar`:
  name, TPI type, size, `DV_PARAM` / `DV_STACK` frame offset (entry-SP based, the decompiler's convention) / `DV_REG`
  AbiReg; parameters first in declaration order). `DecompOptions.vars` overrides the source (user names, DWARF later),
  `no_debug_vars` turns it off; the emitter names parameters by position and stack webs by frame offset.
- 2026-12-01 — **Raw / firmware loading (M10b)**: `image_detect` returns FMT_RAW for HEX / S-records / boot sectors /
  option ROMs / flash images / zip / UEFI volumes and capsules (`raw_detect`); explicit `--base` / `--arch` /
  `--entry` override the detected layout. Containers load through `raw_load`: `LoadOptions.member` picks an entry
  (path, `#index`, UEFI UI name, file GUID or EDK2 GUID name), else the first program image with a warning; decoded
  member bytes live in the program arena. Sparse formats map at most 512 MiB of span; flat images must fit 4 GiB.
- 2026-12-01 — x86-16 uses linear addresses with the third Zydis decoder (REAL_16). `x86_decode` doesn't know CS:
  near targets are linear next + displacement, absolute memory operands use the 64 KiB-aligned window (DS = CS in
  boot / ROM code); analysis that tracks CS after far transfers calls `x86_decode_cs`. `int 18h / 19h / 20h` end flow
  in real mode; `iret` / `retf` are returns. The formatter prints real-mode branch targets as linear addresses.
- 2026-12-01 — Vendored versions: LZMA SDK 26.06 (ip7z/7zip mirror, decoder files only), zstd 1.5.7 single-file
  decoder (`zstddeclib.c` generated by the release's `combine.py`). The x86 BCJ decoder for LZMA F86 sections is a
  20-line port in `fmt/uefi.cpp` rather than vendoring `Bra86.c`.
- 2026-12-01 — UEFI GUID names are generated offline (`tools/gen_uefi_guids.py`) from EDK2 `.dec` files
  (`edk2-stable202608`: MdePkg, MdeModulePkg, UefiCpuPkg, SecurityPkg, NetworkPkg; 780 GUIDs / protocols / PPIs)
  into a sorted table with EDK2 names (`gEfiLoadedImageProtocolGuid`). Module names prefer the UI section.
- 2026-12-01 — Test vectors that need encoders we don't have (LZMA, zstd, EFI / Tiano compression, a firmware volume)
  are generated offline by `tools/gen_test_vectors.py` (Python 3.14+: `compression.zstd`; includes a small EFI /
  Tiano compressor) and committed in `tests/data/` (< 40 KB); the raw / 16-bit / resource fixtures are built by
  `tests/fixtures/raw.cmake` and `pe_extra.cmake` with clang / ld.lld / llvm-objcopy / llvm-rc.
- 2026-12-01 — **Demanglers** (`src/demangle/`): own MSVC, Itanium and Rust (legacy + v0) demanglers following the
  structure and output format of LLVM's (`llvm-undname` / `llvm-cxxfilt` are the build-time ground truth, so the
  formats are what users of LLVM tools expect). One entry point `demangle(name, out, cap, flags)` +
  `demangle_kind()`; `DEM_NAME_ONLY` = qualified name only (no params / return / calling convention / access / Rust
  hash; falls back to the full form where only that exists), `DEM_TRUNCATE` = "..." instead of failing on a small
  buffer. Parse trees live in a per-thread scratch arena reset per call (+ a 128 KB workspace that isn't cleared),
  so there is no heap traffic; `demangle_thread_release()` frees it. Bounded everywhere: input 64 KB, scratch
  64 MB, recursion depth and stack bytes (128 KB, checked against the frame address because debug frames are much
  bigger), print / backreference steps, output cap. x86 C decorations demangle to the plain name in both modes;
  `__imp_` prefixes print as "import thunk for ..." (llvm-cxxfilt's wording).
- 2026-12-01 — **Demangled names in the core**: every program symbol keeps its raw `name` (exact lookups, diffing,
  export) and gets a `display` name (DEM_NAME_ONLY, eagerly at load into the program arena: 1.5 k exports of
  msvcp140 add well under a millisecond; x86 C decorations only for PE / COFF / TE). Function names, `an_name_at`,
  disassembly operands and the database name helpers use the display form; `program_symbol_named` and `an_resolve`
  accept raw or display names; the name index stores both per entry and matches either (`names --mangled` shows
  the raw one, JSON always has it). CLI / MCP `demangle <names>...` needs no program (`ARGF_REST`: a positional
  string argument that takes all remaining words).

- 2026-12-01 — M2 GUI: one `Session` per open file (file tabs); the generation counter is global, so per-
  generation caches (row filters, go-to index) work across files. The listing line index (`app/listing.*`, no
  ImGui) is built on the analysis worker right after `analysis_run` and published with the generation; the tests
  compile it through `cmake/app_listing.cmake` (`cmake_language(DEFER CALL target_sources ...)`).
- 2026-12-01 — Listing / hex use their own virtual scrolling (u32 top line + `ScrollbarEx`), not
  `ImGuiListClipper` over window scrolling (float precision, §10). Cursor = address; Up / Down move between items,
  header lines (labels, xrefs) are shown but not stopped on (rename / comments on them come with M3).
- 2026-12-01 — Settings live in ImGui's ini through a custom settings handler (`[Peregrine][Settings]`, `[Recent]`)
  next to the docking layout: `peregrine.ini` beside the exe if present (portable), else `%APPDATA%\peregrine`.
  Dev script runs use no ini unless `--ini` is given.
- 2026-12-01 — The Info panel became **Summary** (triage, `Alt+8`); new keys: `Alt+9` Hex, `Ctrl+Shift+N` new
  listing view, `Ctrl+PageDown` / `PageUp` file tabs, `Left` / `Right` token cursor (listing) / byte (hex),
  `Ctrl+B` opcode bytes. Panels for other areas (graph, decompiler) use `app/ui.h`: `ui_ses()`, `ui_nav()->cursor`,
  `ui_navigate()`, `ui_begin_panel()`, `ui_mono()`, `g_syn` colors.

- 2026-12-01 — GUI commands (`hotkeys.h`: `UiCmdDesc`, `g_ui_cmds`, `UiCmdGroup`) are renamed so they don't clash
  with the api/ command table (`CmdDesc`, `CmdGroup`); GUI edits are command lines through `cmd_run_line`, not direct
  `db_*` calls, so validation, messages, undo groups and re-analysis are the same as in the CLI and MCP.
- 2026-12-01 — The listing is counted without the database on the worker and re-counted on the UI thread with it
  (on adoption and whenever `db->version` changes): a walk of all items (ntdll ~10 ms in release), no per-edit chunk
  patching. Diff (File > Diff with...) re-opens and re-analyses both files on its own worker, so a `DiffResult`
  never points into a session generation that re-analysis may free.
- 2026-12-01 — Dev script runs never auto-save databases (they open fixtures next to the build); `Ctrl+S` still saves.
- 2026-12-01 — **Library signatures** (`src/sig/`): per function the first 32 bytes as a masked pattern (key =
  first 4 bytes, sorted; wildcard heads scanned), length, a hash of the whole body (first 64 KiB) with relocated
  bytes zeroed — stronger than FLIRT's CRC of a prefix, and the relocation offsets are stored anyway — a mnemonic
  hash (stored for fuzzy matching later), the display names of referenced symbols (tie-breaks between identical
  bodies), raw + demangled name, noreturn (from the noreturn name list) / local flags and the source library. One
  POD file, tables validated on open (the CRC is checked by `sigs info`, not on every load). The longest matching
  signature wins; identical bodies with different names need the refs to decide (second pass, after the first
  pass named the callees), otherwise nothing is named. Signatures never replace export / PDB / DWARF / file
  symbol names and are skipped for functions that have one. Sets load once per process (cached, never unloaded):
  bundled `data/sigs` by format family + arch, plus `AnalysisOptions.sig_files`. Lookups are reused across
  discovery rounds when a function's extent didn't change.
- 2026-12-01 — **Types (M6)**: qualifiers are type nodes (`TK_QUAL`), not bits in the id; bitfields live in the
  member record (offset + bit offset / width), not as a kind; forward declarations are a flag on the struct / union /
  enum id (completed in place, so the id is stable). Enumerators and `#define` constants share one `Const` table
  (an enum owns a contiguous slice), which is also the equate table (lookup by value + operand width). Each table has
  one ABI; structs store the layout for it (`types_relayout` for another ABI).
- 2026-12-01 — Types: one parser for both inputs. Bundled Windows libraries are built from `clang -E -dD` output
  (macros kept as `#define` lines, code not re-expanded) because clang finds the MSVC / SDK setup on its own; the same
  parser with the own preprocessor handles user headers in the product and parses windows.h + 40 headers itself with
  0 errors and the same layouts (test). Every bundled library is verified against clang's `-fdump-record-layouts`.
- 2026-12-01 — Types: `.pgtypes` stores only the tables (types, members, params, consts, decls, string pool); the
  name hash indices and the by-value order are rebuilt on load (~11 ms for Win32 + UCRT in release) — this halved
  the archives. Bundled set = Win32 (windows.h + RE-relevant APIs, COM-heavy headers left out for size) + UCRT for x86
  / x64, POSIX (hand-written glibc subset) for SysV x86 / x64, UEFI x64 (hand-written core): 8.8 MB, committed.
- 2026-12-01 — Types: when a parse needs a name the table lacks (typedef, tag, constant), `ParseOptions.libs` lets it
  copy that type (with its closure) from bundled libraries into the project table on demand.
- 2026-12-01 — Types integration: the **Database** owns the program's type table (not Program: user definitions,
  applied types and prototypes are user work and need the undo log). User type definitions, applied data types,
  prototypes and operand equates are text records in user tables (undoable like every edit); the table is rebuilt from
  the converted debug info + those records when they change, and saved in the .pgdb as an archive blob with the debug-info
  procedure / global maps, so reopening needs no PDB / DWARF conversion. Debug-info records are laid out by the ABI rules
  and keep the compiler's recorded offsets when the rules disagree (TF_EXPLICIT: C++ empty classes, anonymous structs
  flattened into unions by the PDB). Conversion runs lazily on first use, not at open.
- 2026-12-01 — **PIR shape (M7)**: ops are 32-byte records `{kind, size, flags, dst, src[3] (or ext list), aux,
  aux2, block, addr}` over values (constant / pre-SSA location / SSA); full registers only (sub-registers are
  TRUNC / INSERT / ZEXT, x86-64 32-bit writes ZEXT), xmm..zmm as 64-byte locations (legacy 16-byte writes treated
  as zero-extending), x87 as 8 physical slots addressed through a tracked TOP. Stack slots are locations at offsets
  from the entry stack pointer (tracked per block, x86 callee pops from summaries / `add esp` / pushes); the stack
  pointer itself is never lifted. Overlapping slot accesses are merged into groups; groups whose address escapes
  become memory (found after SSA, then re-lifted, at most twice).
- 2026-12-01 — **Lazy flags**: one flags location; a producer op `flags(kind, a, b, prev)` is emitted only when a
  flag it writes is live (backward liveness on Zydis' flag masks); `cond(cc, flags)` folds into one comparison.
- 2026-12-01 — **Idioms by evaluation**: magic division / modulo / pow2 division / abs are recognized by evaluating
  the candidate expression on ~100 test inputs against `x / d`, `x % d`, `abs(x)` (divisor estimated from one large
  input) — independent of the compiler's instruction sequence. No 128-bit division (no compiler-rt in the MSVC
  link): 64-bit operands at most.
- 2026-12-01 — **Calls**: unknown callees get every ABI argument register as a candidate; after SSA only the ones
  defined since the previous call stay (positional for Win64). Local callees get a summary from their code
  (registers live at entry, argument widths, stack arguments read, `ret N`, x87 return, `va_start`); a
  `DecompProto` callback (type system, coordinator) overrides both. Call outputs are `callout` ops so the emitter
  can print `v = f(...)` or inline the call.
- 2026-12-01 — **Out of SSA**: phi webs unioned when their live ranges don't interfere (dominance-based check over
  phi-candidate liveness); remaining phi arguments become copies on the CFG edge (`if (c) { v = x; goto L; }`, no
  critical-edge splitting); single-use values are inlined when nothing between definition and use writes a variable
  they read or (for loads / calls) has side effects. Web widths narrow `__int64` registers used only as 32-bit to
  `int` variables.
- 2026-12-01 — **ODR rule**: types local to one .cpp live in `namespace { }`; header types are unique project-wide
  and get an area prefix when a short name is taken (`DcTok` decompiler, `LsTok` listing, `PpTok` preprocessor,
  `AbiCc` ABI rows vs `CallConv` declared conventions in types/, `PirOpFlags`, `ExportCallEdge`). Same-named types in
  two files let the linker merge their inline / template code (garbled decompiler tokens after the first merge).
  `tests/test_odr.cpp` scans src/, tools/, tests/ for namespace-scope duplicates.
- 2026-12-01 — **Value-set analysis** = bounds from dominating conditional branches + evaluation of the target
  expression per index (tables read from non-writable image memory, ≤ 1024 cases). Results are exported per
  function (`DecompOut.indirect`), not yet fed back into the analysis.

- 2026-12-01 — Byte patches are a user table (`UT_PATCH`: one record per byte, v0 new, v1 the file's original;
  `db_patch_bytes` / `db_revert_patch` are one undo step each). The GUI writes them into its image copy and re-runs
  the analysis whenever the table changes (also after undo or an agent edit); exports build a `PatchSet` from the
  records. `.pgdb` files without the table load as before; old readers skip it.
- 2026-12-01 — GUI hotkey scopes are `KeyScope` / `KS_*` (search/ has `SearchScope` with `SCOPE_*`).
- 2026-12-01 — ODR: the listing's header types are `LsTok` / `LsTokKind` (`LT_*`) / `LsLine` / `LsLineText`; GUI
  .cpp-local types sit in anonymous namespaces; the database's op flags enum is `DbOpFlags` (ir/ has `OpFlags`).
- 2026-12-01 — Memory map edits are a user table (`UT_MEMMAP`, one text record per edit in order:
  `add / file / split / rebase / flags / rename / remove`), replayed onto the freshly loaded image before patches.
- 2026-12-01 — **GUI database lock**: the decompiler worker asks the database for prototypes (`db_decomp_proto`)
  while the UI thread edits it, so the UI thread holds one SRW lock (`ui_db_lock`) for its whole loop iteration and
  releases it only around message waits and `Present`; the worker takes it per prototype lookup and copies the
  parameter names out (they live until the next type edit). Decompiler results are keyed by (analysis, function,
  `types_version`). `before_free` drops the lock while it waits for the worker (the worker may be waiting for it).
- 2026-12-01 — **Typed data in the listing**: an item with an applied type (user `UT_DATATYPE` or a debug-info
  global) is one `LK_TYPED` line; its fields are `LK_FIELD` lines (not items, `LsLine.field` = data line index)
  only while the item is in the session's expanded set, so the line index stays small. Fields are capped at 200
  lines (`LISTING_ITEM_MAX_LINES` 224). Formatting caches the last item's `db_data_lines`.
- 2026-12-01 — **Equates**: listing tokens carry their operand index (commas at bracket depth 0), numbers are
  replaced by `db_equate_for` names when the instruction has an `UT_EQUATE` record; `ListingFormat.no_equates`
  gives the raw text (the picker reads values from it). The decompiler names immediates itself
  (`DecompOptions.const_name = db_decomp_const_name`, per instruction operand; the GUI worker calls it under the
  database lock and copies the text); the earlier by-value matching in the GUI is gone.
- 2026-12-01 — **Decompiler type cache in the GUI**: each session owns a `DecompTypeCache` (decomp_types_new) for its
  current analysis generation and `db.types_version`; a new generation or a type edit replaces it (freed while the
  worker is idle, with the worker's Decompiler that points at it), `before_free` drops it with its generation. Only
  the worker uses it (one decompile at a time). Cached results are keyed by analysis, function and a fingerprint of
  types_version + stack variables + variable renames + equates.
- 2026-12-01 — **Stack variables** are a user table (`UT_STACKVAR`, after `UT_VARNAME`; rva = function start, sub =
  entry-sp offset, v0 name, v1 C type) with the `set_stack_var` row; the Stack frame panel edits them in place. The
  listing names `[rsp+X]` / `[fp+X]` operands from them (sp before each instruction tracked over the function's CFG
  in the GUI, `app/stack_names.cpp`; the frame register is entry sp + `Frame.frame_reg_offset`), falling back to a
  decompiler rename of the whole slot (UT_VARNAME key `s<offset>`). Decompiler `N`: a whole-slot key (`s-24`)
  writes the stack variable (shared with the listing / Stack frame), other keys (`p0`, `r<rva>.<reg>`, `s-24.2`)
  go through `rename_var`; the worker's `vars` callback layers stack variables over the PDB's names and
  `var_name` reads UT_VARNAME, both under the database lock.
- 2026-12-01 — **Overlaps / syscalls in the listing**: `LK_OVERLAP` lines (not items, at most 8 per instruction)
  after the instruction whose bytes an overlapping-stream instruction shares; instructions without a user
  end-of-line comment get `an_auto_comment`.
- 2026-12-01 — **Diff porting in the GUI**: "Port annotations from B" loads `<B>.pgdb` against the diff's own copy of
  B and runs `diff_port_db` into the current tab's database (must be side A).
- 2026-12-01 — **Decompiler statements in the GUI** (DecompOut.lines): a line's comment key is its `lo` (lines without
  code: their label, else the function start; a comment shows once, at the first line with that key), moving or
  clicking a line selects `lo` in the listing, and the narrowest `[lo, hi)` holding the listing's cursor is marked and
  scrolled to while the decompiler isn't focused. A new result of the same function (after an edit) keeps the line
  cursor. Number tokens carry the instruction of their immediate operand (`PirVal.var`, emit.cpp) for every number,
  not only named ones; `M` picks the operand of that instruction by value (or the one with an equate when the text
  is already a name) and opens the equate picker.

- 2026-12-01 — **x86-16 CS tracking**: discovery work items carry the linear CS base; seeds take the 64 KiB-aligned
  window of their address (0000 for boot sectors, C000 for ROMs, F000 / FFFF0000 for the reset vector), far jmp / call
  set the target's CS from the instruction, `jmp / call far [slot]` from the seg:off in memory (resolved like a direct
  transfer), near branches keep it and wrap the 16-bit IP. Results are `SegRun` ranges in the Analysis (`an_cs_base`)
  used by the formatters (`x86_format_cs`) and 16-bit immediate xrefs. `image_read_ptr` reads 2-byte near offsets on
  x86-16 (`image_read_far_ptr` for seg:off); `jmp [bx / si / di + table]` after `cmp / ja (/ shl)` is a near jump table.
- 2026-12-01 — **Crypto constants** (`analysis/crypto.*`, runs at the end of `analysis_run`): table signatures are
  computed offline from their definitions by `tools/gen_crypto_consts.py` and checked against known-answer vectors
  (FIPS-197, the classic DES vector, hashlib MD5 / SHA-2, CRC check values, Keccak RC); each becomes byte patterns
  (LE, BE, small values widened) indexed by an 8-byte anchor and found in one pass over the initialized bytes. Code
  hits need two distinct constants of an algorithm in one function or one distinctive constant (CRC polynomials, RC5
  P32, FNV-64 basis); negated immediates count (`sub x, K` is emitted as `add x, -K`). Data hits are labels
  (`crc32_table`, repeats `_2`) in `an_name_at`, `an_resolve` and the name index (NAME_CRYPTO).
- 2026-12-01 — **Cross-program navigation** (§6.15): a `Workspace` (db/) loads a project's programs lazily and binds
  import slots to exports once per project (links rebuilt only when a program's image changes); program ids are
  project indices. Only user names / prototypes flow from a library into its callers (through `Database.xname` /
  `xproto` hooks consulted by `db_name_at` / `db_proto_at` after the local user name), so analyses stay per program
  and no edit is copied between databases. Without a `.pgproj` a context builds an implicit project (the binary +
  libraries next to it), so `resolve` works on a lone exe; callers of a DLL's exports need a project that lists the
  importers. Container members are programs of their own; their databases are `<file>#<member>.pgdb` everywhere
  (the CLI used `<file>.<member>.pgdb` before). CLI `--project <file.pgproj>` is a global option only when followed
  by a `.pgproj` path, so `xrefs --project` stays a flag.
- 2026-12-01 — **Managed / bytecode / packaged formats in scope** (was §1.2), own plan in [MANAGED.md](MANAGED.md):
  only bytecode that lifts into PIR and reuses the decompiler back end (Wasm, CIL, Dalvik, JVM; decompilation
  Later), native code with runtime metadata on the existing pipeline (IL2CPP, NativeAOT, GraalVM, ReadyToRun,
  installer payloads), and cheap extras (wrapper / installer extraction + manifests, Python bytecode disassembly).
  Nothing that needs its own decompiler: no Python / NSIS / Inno / Ruby / V8 decompilation, no IFPS or YARV
  (M13–M18, after M12). Bytecode keeps `u32` Rvas (real, flat-file or deterministic bundle layouts) and plugs in
  through a C-style ISA table.
- 2026-12-01 — Graph commands share `--format` with the CLI's load option: `ctx_take_load_options` leaves
  `--format text|json|dot` to the command (no loader format has those names). `--format json` switches the output to
  JSON like `--json`; DOT goes out as one string (`"dot"` member in JSON). `cfg --layout` exports the GUI's layered
  layout (8 units per text column, 16 per line) so external tools can draw the same picture.
- 2026-12-01 — Graph view state stays in the session, not the database: per-function view (center + zoom, 64 LRU
  entries) and moved blocks (per cached layout, lost on re-layout). Moved blocks' edges are re-routed as plain
  orthogonal connectors instead of re-running the router (cheap, predictable). The Proximity graph is a mode of the
  Call graph panel (no new panel id / hotkey): items are functions, imports, strings and data, edges keep the lowest
  xref kind per pair; jumps inside a function are dropped.
- 2026-12-01 — **Pass timings + jobs** (performance pass after M4 / signatures / crypto / syscalls landed):
  `AnalysisStats.ms_pass[PASS_COUNT]` times every pass (`info` prints a `passes` line, JSON `timing_ms.passes`).
  `core/jobs.*` is a minimal fork / join (one Win32 thread per job, `PG_NO_JOBS=1` runs everything inline for A/B
  and debugging): the crypto table scan (image bytes only) runs during discovery, stack frames run next to names /
  xrefs / strings / EH tables and are themselves split over up to 8 threads by instruction count (per-range slot
  lists concatenated in function order: identical output). Only the main thread touches the generation arena.
  Discovery keeps a decode cache across rounds (raw `x86_decode` results by address over the executable span);
  the crypto immediate scan screens instructions by a 64 Ki-bit filter over the constants' low 32 bits (and their
  negations) before decoding.
- 2026-12-01 — **Discovery rounds stay full re-runs, made cheaper; no incremental re-discovery.** A round's
  tables depend on decode *order*, not only on what is reachable: the first stream to reach overlapping bytes
  wins, switch tables found in some code mark bytes other paths must respect, gap analysis and x86 data pointers
  look at what is already claimed, seeds and EH links follow discovery order. Re-splitting only after calls to
  newly-noreturn functions would give a different (if similar) result, and the fixpoint itself can differ.
  Bit-identical speedups instead: (1) a round is skipped when no decoded instruction targets an address whose
  noreturn status changed (the round would replay the previous one decision for decision; counts as run);
  (2) the cross-round decode cache is pre-filled from `.pdata` ranges on jobs (a memo of `x86_decode`, filled
  only where discovery would decode with the same 15 available bytes); (3) instructions are gathered in address
  order through a per-round position map instead of radix-sorted. Verified by hashing every table (bytes, insns,
  blocks, edges, funcs + names, xrefs, strings, switches, frames, EH, labels, signatures, crypto, overlaps, stats)
  on System32 x64 / SysWOW64 DLLs and all 112 fixtures, with and without jobs: identical to before.
- 2026-12-01 — **Signature prefix index.** Each set gets, at open, groups of signatures by which of their first 12
  bytes `pattern_ok` checks (mask clipped to the length), sorted by those masked bytes, with a 64 Ki-bit filter for
  larger groups. A lookup visits only signatures whose checked prefix equals the code's, in index order (the
  order of the former linear scan: candidate order decides ties), so results are identical. shell32: 24 M
  candidate checks per round → a few hundred thousand.

## 13. Open questions

- License (ez-pc-bench is MIT)? No LICENSE file yet.
- GitHub remote: same account as ez-pc-bench, public or private? (All work stays on `dev`; `main` only on request.)
- MCP "attach to the running GUI" (named pipe): planned in M3; confirm.
- PDB: own MSF/PDB reader (planned, M4) vs DbgHelp/DIA as a stopgap (tests use llvm-pdbutil meanwhile).
- Icon / branding (ez-pc-bench has `assets/icon.svg` + `tools/make_icon.ps1`).

## 14. Measured notes

### M0 (2026-12-01, release, warm file cache)

| Binary | Load (map + PE parse + layout + symbols) | Linear sweep of exec segments | Instructions |
|---|---|---|---|
| ntdll.dll (2.5 MB) | 1.3 ms | 21.6 ms | 428 181 |
| kernelbase.dll | 9.6 ms | 23.4 ms | 491 053 |
| user32.dll | 3.4 ms | 10.8 ms | 233 252 |
| d3d12core.dll | 4.9 ms | 31.0 ms | 712 644 |

≈ 20–23 M instructions/s single-threaded with `ZydisDecoderDecodeInstruction` (no operands) — the bulk-decode
budget for M1 is fine without threading. Exe sizes: GUI 2.85 MB (ImGui demo + 12 MB Zydis tables source),
CLI 720 KB. Zydis.c compiles in a few seconds in release.

Not yet checked: per-monitor DPI change while running, files on network shares, very large (> 100 MB) inputs.

### M1 (2026-12-01, release, warm file cache, best of 3)

Full auto-analysis (load + all rounds + xrefs + strings), single-threaded:

| Binary | Size | Total | Functions (.pdata) | Instructions | Xrefs | Strings | Switches / unresolved |
|---|---|---|---|---|---|---|---|
| ntdll.dll x64 | 2.5 MB | 120 ms | 4 803 (5 668) | 371 365 | 84 287 | 7 034 | 0 / 52 |
| kernel32.dll x64 | 0.8 MB | 30 ms | 2 700 (1 529) | 126 895 | 31 223 | 4 582 | 0 / 11 |
| kernelbase.dll x64 | 4.1 MB | 137 ms | 6 436 (6 493) | 404 553 | 221 079 | 31 113 | 0 / 87 |
| user32.dll x64 | 1.9 MB | 43 ms | 3 285 (2 810) | 188 623 | 47 413 | 3 185 | 0 / 25 |
| d3d12core.dll x64 | 3.4 MB | 169 ms | 10 898 (8 985) | 579 247 | 143 117 | 7 090 | 0 / 110 |
| shell32.dll x64 | 7.8 MB | 606 ms | 32 316 (23 021) | 1 500 256 | 393 721 | 16 857 | 0 / 165 |
| kernel32.dll x86 | 0.7 MB | 26 ms | 2 790 | 136 373 | 32 434 | 4 663 | 20 / 2 |
| ntdll.dll x86 | 1.8 MB | 125 ms | 4 562 | 327 015 | 70 306 | 3 052 | 48 / 8 |

(.pdata counts include chained chunks.) Every primary `.pdata` entry of ntdll becomes a function. x64
"unresolved" = register-based jump tables (M4). Well inside the < 1 s / 2.5 MB target without threads.

Fixture accuracy vs PDB procedures (`peregrine-tests`):

| Fixture | PDB procs | Recall | Precision |
|---|---|---|---|
| x64 (basic, tls_seh, cpp, dll; /O2 and /Od) | 406–726 | 97.0–98.0 % | 99.6–100 % |
| x86 basic /O2, /Od | 618 | 86.9 % | 95.4 % |
| x86 tls_seh /O2 | 600 | 84.8 % | 95.7 % |
| x86 cpp /O2 | 758 | 88.8 % | 96.3 % |
| x86 dll /O2 | 462 | 78.8 % | 93.6 % |

x64 misses: tiny unreferenced CRT functions (gap analysis). x86 misses / extras: SEH `__finally` local calls,
`__except` bodies, code reached only from data without prologue / padding. Fuzzing: 10 000 mutated inputs
(2 000 per fixture), 0 crashes, ~7 ms each. GUI idle: 0 % CPU, 66 MB working set with ntdll analysed.

### M2 (2026-12-01, release, warm file cache)

Listing line index, built on the worker after the analysis (lines include headers; items = instructions +
data items):

| Binary | Analysis | Index | Lines | Items | Chunks |
|---|---|---|---|---|---|
| ntdll.dll x64 | 170 ms | 13 ms | 583 167 | 438 301 | 2 282 |
| kernelbase.dll x64 | 184 ms | 19 ms | 929 214 | 683 432 | 3 628 |
| user32.dll x64 | 53 ms | 10 ms | 360 736 | 287 261 | 1 411 |
| shell32.dll x64 | 870 ms | 42 ms | 2 259 269 | 1 743 982 | 8 814 |

All panels together cost 0.4–0.7 ms of CPU per frame on shell32 while jumping (`Ctrl+End`, `Ctrl+Home`, go to,
page keys, overview clicks), 3.9 ms once for the first frame (Functions filter rows). "Analysis" is `analysis_run`
on the GUI's worker while the UI renders (the M1 table above is the CLI). Debug build: ntdll analysis + index ~435 ms.

### M9 loaders: ELF / COFF objects / archives (2026-12-01, release, warm cache, best of 3)

Fixture function starts vs `llvm-nm` of the unstripped build (`peregrine-tests "elf / object"`), x64 and x86:

| Fixture | Recall | Precision |
|---|---|---|
| static exec with symbols, stripped (`.eh_frame` seeds), `-O0`, static PIE stripped | 100 % | 100 % |
| static exec stripped without unwind tables (x64 / x86) | 78.3 % / 91.3 % | 100 % |
| dynamic PIE (symbols, stripped, sections stripped), shared objects | 100 % | 100 % (PLT stubs unknown) |
| ELF `.o`, COFF `.obj` / bigobj (by name) | 100 % | 100 % |

Misses without unwind tables: `memcpy` / `memset` (unreferenced) and the `fx_op_*` pointer-table targets (static
non-PIE: no relocations). Real Linux binaries from the local WSL install (not committed), full analysis:

| Binary | Size | Total | Functions | Instructions | Xrefs |
|---|---|---|---|---|---|
| libd3d12core.so (x64, dynamic) | 6.9 MB | 321 ms | 17 113 | 776 909 | 209 515 |
| init (WSL, x64 static) | 3.5 MB | 159 ms | 7 171 | 507 298 | 112 859 |
| libgit2 (musl x64 .so, VS test runner) | 1.8 MB | 71 ms | 3 892 | 253 691 | 79 727 |
| bsdtar (musl x64 static, `main` from `_start`) | 1.2 MB | 80 ms | 2 037 | 176 385 | 40 238 |
| libdxcore.so | 0.9 MB | 43 ms | 2 408 | 111 795 | 33 000 |

ELF load itself is 1–4 ms. Unresolved indirect jumps (932 in libd3d12core) are x64 PIC switch tables (M4 / switch
agent). Fuzzing (`PG_FUZZ_ELF=N`, 12 ELF / COFF / ar fixtures): 84 000 mutated inputs, 0 crashes, ~0.3 ms each;
every test run does 150 per file.

Itanium C++ (after the depth merge, release): freestanding C++ fixtures (static + stripped, x64 / x86 shared objects
importing the C++ runtime) give all 6 classes, 4 vtables (incl. the secondary `FxBoth::vtable{for FxMixin}`),
typed / `...` catches and cleanup pads; stripped static recall 97.1 % (one unreferenced stub), precision 100 % (landing
pads stay inside their functions). WSL binaries without any `_ZTV` symbols: libd3d12core.so 1 711 classes / 1 560
vtables (total 524 ms, 683 switch tables), init 619 / 474 (341 ms), libdxcore.so 255 / 213 (91 ms), libd3d12.so
235 / 216 (73 ms).
### M12 diffing (2026-12-01, release, warm file cache)

Function matching (`peregrine-tests`, `pg-diff`). Precision / recall against PDB procedure names (names unique
in both PDBs); real DLLs with names off, exports by name as ground truth:

| Pair | Functions A / B | Matched (changed) | Accuracy | Features + match |
|---|---|---|---|---|
| basic x64 /O2 vs itself | 533 / 533 | 533 (0), all identical | 100 % | 6 ms |
| basic x64 /O2 vs /Od | 533 / 534 | 526 (11) | precision 100 %, recall 98.7 % (user `fx_`: 100 % / 56 %) | 6 ms |
| cpp x64 /O2 vs /Od | 700 / 712 | 695 (16) | precision 100 %, recall 99.4 % (user: 100 % / 71 %) | 10 ms |
| diff_a vs diff_b (x64, x86) | 533 / 533, 570 / 570 | 529 (4), 566 (4) | changed / removed / added exactly the edited ones | 6 ms |
| kernel32 vs a 2-byte patched copy | 2 700 / 2 700 | 2 700 (2) | the 2 patched functions changed, rest identical | 32 ms |
| kernel32 26100.1591 vs .9974 | 2 618 / 2 700 | 2 608 (156) | exports 1 472 / 1 473 (99.9 %) | 39 ms |
| ntdll 26100.9711 vs .9974 | 4 774 / 4 803 | 4 767 (39) | exports 2 501 / 2 513 (99.5 %, syscall stubs); 100 % with names | 99 ms |
| user32 26100.1591 vs .9818 | 2 890 / 3 285 | 2 798 (274) | exports 979 / 1 034 (94.7 %); 99.7 % with names | 51 ms |
| shell32 26100.9711 vs .9974 (8 MB) | 32 467 / 32 316 | 31 661 (3 359) | exports 474 / 475 (99.8 %) | 640 ms |

shell32 end to end (load + analysis of both + diff): 2.2 s, inside the < 5 s target for 10 MB without threads.
/O2 vs /Od user functions are the hard case (inlining, reordered calls, switch / pointer-table code): unmatched
rather than wrong. Corpus: 2 400 functions from 5 fixtures, every query of basic /O2 finds an identical function
first (0.008 ms per query); /O2 user functions against an /Od-only corpus: right function top-1 2 / 15, top-5 6 / 15
(no IR features yet).

### M10a Mach-O (2026-12-01, release)

Function starts in `__text` vs `llvm-nm` of the unstripped build; the analysed file is the `llvm-strip`'ed copy
(objects: as compiled). `peregrine-tests "macho accuracy"`:

| Fixture (x86-64 unless noted) | nm functions | Recall | Precision |
|---|---|---|---|
| basic /O2, /O0, chained fixups, no `LC_FUNCTION_STARTS` (unwind info only) | 18 | 100 % | 100 % |
| basic /O2 bare (no function starts, no unwind info, only `start` exported) | 18 | 83.3 % | 100 % |
| dylib (exports trie, constructor) | 4 | 100 % | 100 % |
| ObjC (dyld info / chained fixups; method IMPs from metadata) | 10 | 100 % | 100 % |
| basic `.o` x86-64 / i386 (relocations applied) | 18 | 100 % | 100 % |

Bare misses: two leaves reached only by tail `jmp` after NOP padding and the unreferenced export (gap analysis,
M4). The fixtures are tiny: load ≈ 0.5 ms, full analysis < 1 ms. ObjC fixture: 4 classes / categories,
9 methods, all 9 `objc_msgSend` sites resolved (6 through a register holding `objc_msgSend`, 1 tail send); the
same source as an i386 objc1 object: 4 classes / categories, 11 methods (clang lists the synthesized accessors
twice), all 9 sends resolved through the PIC base. dSYM: the stripped `-g` build gets its static functions and line
info back from the bundle; a stale dSYM (other UUID) is ignored. Split cache (synthetic): libB's GOT slot and stub
are named `a_func` / `libA.dylib`; 300 mutations of the three files per test run, 0 crashes. Fuzzing: 20 000
mutated Mach-O inputs (2 500 per fixture: executables, chained fixups, dylib, ObjC, x86-64 / i386 objects, fat),
0 crashes, ~3 ms each; every test run does 150 per file (`PG_MACHO_FUZZ=<n>` for long runs).

### M3 core (2026-12-01, release, warm file cache)

| Operation | ntdll.dll x64 (2.5 MB) | shell32.dll x64 (7.8 MB) |
|---|---|---|
| `peregrine-cli funcs --limit 1` (process start, load, analysis, no database) | 0.16–0.20 s | 0.70–0.84 s |
| Same with a `.pgdb` of 300 ops (SHA-256 check + re-analysis with user edits) | 0.18–0.22 s | 0.80–0.81 s |
| MCP stdio session: initialize + 200 `list_functions` pages (JSON) + 300 edits + save on exit | 0.28 s | 1.16 s |

A tool call costs well under 1 ms after the open; the open is the analysis (§14 M1). `.pgdb` with 300 ops: 16 KB.
Tests: 18 golden CLI outputs, scripted MCP sessions in-process / over the stdio executable / over the named-pipe
host + bridge, 300 mutated `.pgdb` files per run (0 crashes).

### M5 (2026-12-01, release, graph layout)

| Input | Functions | Total | Slowest | Crossings (sum) |
|---|---|---|---|---|
| 11 fixtures, every function | 6 188 | 74 ms | 3.1 ms (540 blocks) | 7 101 |
| ntdll.dll x64, every function | 4 803 | 123 ms | 10.9 ms (2 093 blocks) | 11 471 |
| synthetic CFG, 500 blocks / 765 edges | 1 | 4.2 ms | (299 layers, 4 986 dummies) | 627 |

Target was < 20 ms for a 500-block function. Transposition after each barycenter sweep cut crossings by 6–9 % (fixtures
7 764 → 7 101, ntdll 12 176 → 11 471) for ~1.5× ordering time. Every layout is checked for overlapping nodes, edges
starting on the source's bottom / ending on the target's top, orthogonal segments, and (up to 400 blocks) edges
passing through nodes: 0 failures. Call graph of ntdll (84 k xrefs -> 12 783 call edges): ~10 ms, once per generation.

### M11 search / assembler / patching / export (2026-12-01, release, warm cache)

ntdll.dll x64 (2.4 MB mapped, `peregrine-tests benchmark`):

| Operation | Hits / size | Time |
|---|---|---|
| Bytes `4C 8B D1 B8 ?? ?? 00 00 F6 04 25` (syscall stubs), AVX2 / scalar | 509 | 0.07 / 0.12 ms |
| Text `ntdll`, ASCII + UTF-16, case-insensitive | 15 | 0.2–0.4 ms |
| Regex `Rtl[A-Z][a-z]+Heap` over the image | 26 | 1–3 ms |
| Instruction pattern `mov ?, qword ptr [rip+?]` (formats every `mov`) | 1 966 | 83 ms |
| Scalar `0xC0000005` (full decode of every instruction) | 14 | 36–54 ms |
| BinExport2 | 8.6 MB | ~100 ms |
| Listing text | 30 MB | ~290 ms |
| Project JSON | 1.5 MB | 9 ms |

Assembler round trip (format every analysed instruction → assemble at the same address): 179 k instructions of
six fixtures (x64 + x86), 100 % reproduce the same text, 81–89 % byte-exact (the rest are equivalent encodings:
`89 /r` vs MSVC's `8B /r`, short vs near jumps, `66 90`). 44 handwritten cases match llvm-mc bytes. PE checksum
matches the stored CheckSum of ntdll.dll.

### M9 debug info: DWARF / CFI / Go (2026-12-01, release)

Fixtures (`tests/fixtures/dwarf.cmake`): `dwarf_basic.c` / `dwarf_cpp.cpp` freestanding, x86-64 + i686 ELF
(DWARF 2 / 3 / 4 / 5, 64-bit DWARF, `-O0` / `-O1` / `-O2`, `-fdebug-types-section` v4 + v5, `-gsplit-dwarf`), MinGW PE,
Mach-O object, stripped binary + `--only-keep-debug` file (debuglink + build-id tree), zlib-compressed copy; Go
1.27 hello world for linux/amd64, linux/386, windows/amd64.

| Check (`peregrine-tests`) | Result |
|---|---|
| Subprograms / inlined instances, variables, types by DIE offset vs `llvm-dwarfdump --debug-info` (13 files + `.dwo`) | all equal: names, linkage names, low / high, counts of members / enumerators / dims / params |
| Line rows vs `--debug-line` | identical sets (addr, line, column, end_sequence) |
| FDE ranges and every CFA row vs `--eh-frame` (`.eh_frame` and `.debug_frame`, 9 files) | all equal; `.eh_frame_hdr` table matches |
| LSDA of `guarded()` | landing pads inside the function, catch types = `_ZTIi` / `_ZTI5Error` (nm), personality resolved through `DW.ref` |
| Go pclntab vs `llvm-nm` (3 binaries, ~1 600–1 750 funcs) | ≥ 99 % names + entries (asm functions as `name.abi0`), `main.fib` at go_hello.go:15 |
| Go DWARF (gc compiler, decompressed copy): 51 units, 33 447 DIEs, 69 146 line rows | 8.4 ms; every subprogram matches a pclntab function |
| Fuzz (section-targeted byte mutations + truncation, DWARF + CFI + Go) | 24 000 inputs (`PG_DWARF_FUZZ=3000`), 0 crashes; 1 790 per normal run, ~0.1 ms each |

Parse time is dominated by the 64 GiB arena reservation on tiny inputs (~0.2 ms per open); pclntab: 0.14–0.19 ms for
~1 700 functions; CFI: < 0.05 ms per fixture. Not measured yet: a large (> 50 MB) DWARF binary (no local corpus).

### M4 PDB reader (2026-12-01, release, warm cache)

| PDB | Size | Load (all tables) | Breakdown | Contents |
|---|---|---|---|---|
| fixture `cpp_x86_o2.pdb` (lld) | 4.1 MB | 4.0 ms | modules 1.6, types 1.1, publics 0.8 | 254 modules, 839 procs, 12 852 lines, 11 672 types, 5 347 ids |
| `obs64.pdb` (MSVC, local install) | 45 MB | 110 ms | modules 38, types 51, publics 16, DBI 5 | 417 modules, 23 181 procs, 113 k locals, 67 716 lines, 222 031 types, 54 269 ids |

Single-threaded, eager; well inside the "< 2 s for a 50 MB binary" target, so no per-module parallelism yet.
Cross-checked against `llvm-pdbutil dump` on 5 fixture PDBs (`tests/fixtures/pdb.cmake`) and on `obs64.pdb`
(`PG_PDB_XCHECK`): identical counts of every symbol record kind, all procedures (address, size, name, noreturn),
publics, globals, modules, every type / id record (leaf, UDT names, forward-ref targets, sizes, member counts,
argument type names) and every line / inlinee-line entry. Function recall with PDB seeds: 100 % on all 11
fixtures (vs 78.8–98 % without) and on obs64.exe (12 664 functions instead of 9 037; analysis 409 ms + 119 ms PDB
load). Fuzzing: 55 000 mutated fixture PDBs (stream-targeted u32 / interesting values, superblock, random bytes,
truncation; `PG_PDB_FUZZ=N`, `PG_PDB_FUZZ_SEED`, `PG_PDB_FUZZ_TRACE` for hangs), 0 crashes; one hang found and
fixed (cyclic type graphs: type names have a step budget, field-list continuations must point backwards). System
DLLs without local PDBs open and analyse as before.

Inline-site lines (checked by `tests/test_pdb.cpp`): every decoded range starts inside its procedure for all 3 847
sites of `cpp_x86_o2.pdb` (clang + MSVC CRT objects) and all 128 398 sites of `obs64.pdb` (MSVC); nested sites fall
inside their parent's ranges and range ends line up with the parent procedure's own line-table boundaries (spot
checks). Before the MSVC ChangeCodeLengthAndCodeOffset fix ~5 % of the fixture sites were off. `obs64.pdb` has no
`S_SEPCODE` / ChangeCodeOffsetBase, so separated-code (PGO cold split) ranges are still unverified.

### M10b raw / firmware / containers (2026-12-01, release)

| Input | Result | Load + analysis |
|---|---|---|
| `raw32.hex` / `.srec` (flat i686 at 0x100000, 492 B) | 5 / 5 llvm-nm functions, entry from the start record | 0.2 ms |
| `boot16.bin` (boot sector) | 0x7C00 real mode, far jump followed, `print` / `wait_key` found | 0.2 ms |
| `optrom16.bin` (2 KiB ROM) | C000:0003, `retf` / `iret`, call targets found, checksum warning | 0.1 ms |
| `uefi_test.fv` (8 KiB, 27 nodes) | 4 modules (LZMA, EFI-compressed TE, nested FFS3 + Tiano, LZMA+BCJ) | 0.4 ms |
| `raw_guess_base(raw32.bin)` | 0x100000 first, 6+ string hits | < 1 ms |

Decompressors on 16 MiB of word-salad text (2 MiB for EFI), best of 3: inflate 415 MB/s, LZMA 195 MB/s, zstd
950 MB/s, Tiano 535 MB/s. Tests: 4 new test files / 18 tests (vectors, caps, truncation, HEX / S-record parsing,
layouts, memory map, x86-16 decode rules, boot sector, option ROM, UEFI volume / capsule / GUIDs, TE, zip + firmware
containers, PE resources, system-binary Rich / Authenticode / CLR) and 5 mutation fuzzers (decompressors, raw,
UEFI / zip, PE extras); a 10x fuzz run (≈ 30 000 inputs) had 0 crashes. Rich header / signer checked on
`kernel32.dll` (embedded signature, checksum OK), CLR on .NET Framework `System.dll`.

### Demanglers (2026-12-01, release)

Match rate against llvm-undname / llvm-cxxfilt on the build-time corpora (names the tool itself demangles; exact
string compare, no normalization needed):

| Corpus | Names | Tool demangles | Match | `--no-params` |
|---|---|---|---|---|
| MSVC: corpus.cpp x64 / x86 objects | 560 / 569 | 542 / 546 | 100 % | — |
| MSVC: cpp fixture PDB publics x64 / x86 (static CRT + STL) | 1 722 / 1 834 | 1 165 / 1 221 | 100 % | — |
| MSVC: stl.cpp (MSVC STL instantiations) x64 | 2 228 | 1 816 | 100 % | — |
| MSVC: hand-written forms (`msvc_extra.txt`) | 278 | 272 | 100 % | — |
| Itanium: corpus.cpp x86-64 / i686 ELF, x86-64 Mach-O | 583 / 584 / 567 | 547 / 547 / 534 | 100 % | 100 % |
| Itanium: stl.cpp (windows-itanium) | 1 673 | 1 490 | 100 % | 100 % |
| Itanium: hand-written forms (`itanium_extra.txt`) | 416 | 397 | 100 % | 100 % |
| Rust v0 (`rust_v0.txt`, RFC 2603 / rustc-demangle examples) | 102 | 83 | 100 % | — |

Total 5 562 MSVC + 3 515 Itanium names. Beyond the tools: x86 C decorations (`_f@8`, `@f@8`, `f@@8`), `__imp_`
prefixes, Rust legacy (hand-written cases in `tests/test_demangle.cpp`); MSVC name-only output is checked to be a
piece of the full output. Throughput, one thread: 1.4 M names/s (MSVC corpus), 2.0 M names/s (Itanium corpus),
3.9 M names/s on PDB publics (a third aren't mangled). Fuzzing: 1 M mutated names (flips, splices, nesting and
backreference bombs, random caps / flags) with 0 crashes, slowest input 1.6 ms; every test run does 40 000
(`PG_DEMANGLE_FUZZ=N` for more).

### M6 types (2026-12-01, release)

Layout checked against clang `-fdump-record-layouts` (offsets, bit positions, sizes, alignments of every named record
and its nested members):

| Input | ABIs | Records | Differences |
|---|---|---|---|
| `tests/fixtures/types_layout.h` (bitfields, pack, aligned, packed, unions, flexible arrays, `__int128`) | MSVC x64 / x86, SysV x86-64 / i386, Darwin x86-64 / i386 | 37–38 each | 0 |
| Win32 SDK set (`tools/typelibs/win32.h`) | Win64 / Win32 | 3 846 / 3 850 | 0 |
| UCRT, POSIX, UEFI sets | per library | 46 / 43, 32 / 31, 6 | 0 |

Parsing (single-threaded):

| Input | Time |
|---|---|
| `clang -E -dD` output of the Win32 set (9 MB, 9 196 declarations, 33 275 constants) | 125 ms |
| Same headers through the own preprocessor (windows.h + 40 SDK headers, 0 errors) | 325 ms |
| windows.h (lean) + winternl.h, own preprocessor | 110 ms (x64), 93 ms (x86) |
| Win32 library exported as C (3.9 MB) and parsed back: 0 errors, 144 k equality checks | ~1 s (debug) |

Bundled libraries (`data/typelibs`, 8.8 MB in total): win32-x64 4.06 MB (41.5 k types, 22.6 k members, 56 k
parameters, 37.7 k constants, 9.1 k prototypes, 1.6 MB strings), win32-x86 4.05 MB, ucrt-x64 / x86 415 / 402 KB,
posix-x64 / x86 47 KB each, uefi-x64 31 KB. Opening Win32 + UCRT (map, validate every reference, rebuild the name
indices): 11 ms. Archive storage was 10.4 MB per Win32 library with persisted hash indices (8-byte slots) and 24-byte
constants; 4-byte slots, rebuilding the indices on load and 16-byte constants brought it to 4.06 MB.

Robustness: every test run loads 1 500 mutated archives (rejected, or loaded and exercised) and parses 400 mutated
headers; a one-off run of 20 000 mutated headers had 0 crashes or hangs. Macro expansion has a budget (200 M tokens).

Debug info -> types (fixtures, debug build): PDB cpp_x64 / cpp_x86 / basic_x64: 713 / 696 / 715 records converted, 370 / 364 /
~360 compared with llvm-pdbutil (sizes + member offsets): 0 differences; 157 / 142 / 157 keep the recorded layout (C++
empty classes of size 1, anonymous structs the PDB flattens into their union). DWARF (5 ELF fixtures, C and C++, x86 /
x64, DWARF 3-5): every named record matches llvm-dwarfdump.

GUI (release): the listing walk checks each data item for an applied type; ntdll x64 (439 154 items, no PDB): index
13 ms on the worker, first frame after adoption (incl. the recount with the database) 18 ms, then < 1 ms per frame.
basic_x64_o2 with its PDB: debug-info globals render typed (`unsigned long long 0x...`, `union { ... } {...}`);
`RUNTIME_FUNCTION[444]` over .pdata (`*` counts 444 to the segment end) expands to 200 field lines.

### M4 analysis depth (2026-12-01, release, warm file cache)

Fixture accuracy vs PDB procedures (before → after):

| Fixture | Recall | Precision |
|---|---|---|
| basic x64 /O2, /Od | 98.0 → 99.6 % | 100 → 100 % |
| tls_seh x64 /O2 | 97.9 → 99.6 % | 99.6 → 99.6 % |
| cpp x64 /O2, /Od | 97.8–97.9 → 99.6 % | 100 → 100 % |
| dll x64 /O2 | 97.0 → 99.0 % | 100 → 100 % |
| basic x86 /O2, /Od | 86.9 → 94.7 % | 95.4 → 99.5 % |
| tls_seh x86 /O2 | 84.8 → 92.8 % | 95.7 → 99.3 % |
| cpp x86 /O2 | 88.8 → 95.9 % | 96.3 → 99.3 % |
| dll x86 /O2 | 78.8 → 93.3 % | 93.6 → 99.1 % |

System32 (switches recovered / unresolved indirect jumps; total analysis incl. EH tables, RTTI and frames):

| Binary | Switches before → after | Unresolved before → after | Functions | Total |
|---|---|---|---|---|
| ntdll.dll x64 | 0 / 52 → 20 / 0 | 52 → 0 | 4 806 | 178 ms |
| kernel32.dll x64 | 0 / 11 → 7 / 0 | 11 → 0 | 2 700 | 46 ms |
| kernelbase.dll x64 | 0 / 87 → 34 / 0 | 87 → 0 | 6 441 | 199 ms |
| user32.dll x64 | 0 / 25 → 16 / 0 | 25 → 0 | 3 285 | 71 ms |
| d3d12core.dll x64 | 0 / 110 → 36 / 0 | 110 → 0 | 11 409 | 261 ms |
| shell32.dll x64 | 0 / 165 → 19 / 0 | 165 → 0 | 32 695 | 519 ms |
| kernel32.dll x86 | 20 / 2 → 20 / 0 | 2 → 0 | 2 739 | 50 ms |
| ntdll.dll x86 | 48 / 8 → 48 / 6 | 8 → 6 | 4 576 | 184 ms |

The former x64 "unresolved" counts were mostly delay-load / CFG dispatch thunks and pointer-variable jumps (now
`computed_jumps`); real tables are all recovered. ntdll x64: 120 → ~178 ms at first; after the merge with dev a
byte-level screen skips the full operand decode for instructions that can't touch rsp / rbp (frames 36 → 21 ms,
identical results on ntdll / kernelbase / shell32 / SysWOW64) and switch passes skip when no code was added:
~145–155 ms total (discovery ~75, cfg ~40, depth ~21). New fixtures: `switch.c` (dense, offset with holes,
sparse, two-level asm; x64 / x86, /O2 / /Od) and `frames.c` (cookie, arguments, `__chkstk`, alloca). Fuzzing: 33 000
mutated inputs (3 000 per fixture, seed 7), 0 crashes after two bounds fixes (gap branch targets, string segment ends).

### M7 decompiler (2026-12-01, release, single thread, warm cache)

Every analysis function decompiled to C (`peregrine-tests "decomp system"`, `pg-decomp <file> --all`):

| Binary | Functions | Failed | Total | Avg / function | Functions ≥ 1000 insns: avg | Worst |
|---|---|---|---|---|---|---|
| ntdll.dll x64 | 4 803 | 0 | 1.95 s | 0.41 ms | 18 × 13.8 ms | 88.9 ms (9 162 insns) |
| kernel32.dll x64 | 2 700 | 0 | 0.68 s | 0.25 ms | 7 × 12.2 ms | 19.0 ms (4 014 insns) |
| ntdll.dll x86 (SysWOW64) | 4 562 | 0 | 1.28 s | 0.28 ms | 15 × 11.0 ms | 59.9 ms (9 077 insns) |
| kernel32.dll x86 | 2 790 | 0 | 0.63 s | 0.23 ms | 9 × 8.9 ms | 15.4 ms (4 155 insns) |
| 15 fixtures (x64 / x86, /O2 / /Od) | 8 388 | 0 | 1.07 s | 0.08–0.16 ms | 4–10 ms | 9.8 ms (2 549 insns) |

≈ 10 ms per 1 000 instructions for large functions (target < 50 ms). Debug builds are ~2–4× slower. The per-call
summaries of callees are cached per `Decompiler`; an escaped stack address costs one re-lift. Semantic checks on
`tests/fixtures/decomp.c` (all four builds): `(a * b + c) / 7`, `x / 10` (unsigned), `x % 5`, `x / 8`, `abs`, `max`,
argument counts (3 / 5 / 6, a call with 5 arguments incl. one on the stack), doubles typed and returned (xmm0 / st0),
`/GS` checks hidden (MSVC call and clang inline form), `__chkstk` frames, a 9-case jump table resolved by VSA on x64
(where the analysis leaves it unresolved), no stack-pointer artifacts.

### Crypto constants + x86-16 CS tracking (2026-12-01, release)

- `crypto` on the fixtures: 13 / 13 tables (u8 / u16 / u32 / u64, one big-endian) and 4 code hits (CRC-32 bitwise
  polynomial, TEA delta + sum, MD5 / SHA-1 IVs) on x64 and x86; 0 hits on basic / cpp / dll fixtures. ntdll.dll: CRC-32
  table, SHA-1 / SHA-256 / MD5 constants and functions, Base64, deflate tables; bcryptprimitives.dll: AES T-tables,
  SHA-2 / SHA-3 tables. Cost on ntdll ≈ 10 ms of ≈ 125 ms (code scan only decodes instructions of 5+ bytes, raw fields).
- x86-16: handcrafted image with far calls into segments 1100 / 1200 (not 64 KiB aligned), a far call through a slot,
  an IP wrap-around jump and a near jump table: all targets, functions and segments found.

### M11 library signatures (2026-12-01, release)

Bundled sets (`tools/make_sigs.ps1`, MSVC 14.52.37025 + UCRT 10.0.26100.0, release libs: libcmt, libvcruntime,
libucrt, libcpmt, msvcrt, vcruntime, msvcprt): x64 7 561 signatures from 3 118 objects (29 474 function symbols:
11 084 duplicates, 2 001 kept in ambiguous groups, 4 808 dropped collisions, 6 033 too short / funclets), 4.6 MB;
x86 8 124 signatures, 4.5 MB. Generation takes a few seconds per arch.

PE fixtures without their PDB (`peregrine-tests sigs`), names checked against the PDB:

| Fixture | Functions | Named by signatures | Right | Wrong | exit noreturn (without sigs) |
|---|---|---|---|---|---|
| basic x64 /O2 | 533 | 378 | 377 | 1 | yes (no) |
| basic x86 /O2 | 573 | 417 | 415 | 1 | yes (no) |
| cpp x64 /O2 | 700 | 503 | 502 | 1 | yes (no) |
| cpp x86 /O2 | 712 | 527 | 525 | 1 | yes (no) |
| tls_seh x64 / x86 /O2 | 517 / 542 | 366 / 406 | 365 / 403 | 1 / 2 | yes (no) |
| dll x64 / x86 /O2 | 394 / 397 | 283 / 300 | 282 / 298 | 1 / 1 | (no exit) |

Total precision 99.7 % where the PDB names the function (the wrong ones are aliases such as `_alloca_probe` /
`__chkstk`); "right" includes names the demangler and the PDB format differently. ~70 % of all functions in a
small /MT program are CRT. Fixture library (siglib.c → .lib, sigmain.exe linked against it, no debug info): 9 / 9
functions named, 0 wrong, x64 and x86; with the CRT sets the library's fatal wrapper becomes noreturn through
`exit`. Matching cost: 1–3 ms per fixture, ~5 ms on ntdll (4 800 functions, 3 rounds; 9 CRT-like matches there).
Function recall / precision against the PDBs is unchanged (the misses are not CRT noreturn cases). Reader fuzz:
4 000 mutated sets (half with a fixed-up CRC), 0 crashes.

### Analysis performance pass (2026-12-01, release, best of 10, machine shared with other builds)

Per-pass wall time in ms (`info` → `passes`), with jobs / single-threaded (`PG_NO_JOBS=1`):

| Pass | ntdll x64 | | kernelbase x64 | | shell32 x64 | |
|---|---|---|---|---|---|---|
| | jobs | single | jobs | single | jobs | single |
| prepare (seeds, sig index, RTTI; single: + crypto data) | 0.7 | 7.3 | 2.7 | 13.7 | 1.6 | 23.3 |
| worklist (3 / 3 / 2 rounds) | 47.6 | 44.6 | 63.0 | 56.2 | 149.0 | 149.7 |
| switches | 4.2 | 4.3 | 10.8 | 8.4 | 9.0 | 8.5 |
| gaps | 5.3 | 5.0 | 3.4 | 3.4 | 16.6 | 16.1 |
| data ptrs + meta seeds | 0.4 | 0.4 | 5.1 | 5.1 | 4.2 | 4.1 |
| cfg (+ noreturn) | 43.4 | 42.1 | 66.2 | 52.0 | 113.7 | 105.5 |
| signatures | 6.0 | 5.4 | 9.8 | 8.6 | 62.0 | 57.8 |
| xrefs + strings | 9.1 | 8.4 | 27.4 | 16.8 | 38.8 | 33.0 |
| eh tables | 0.2 | 0.2 | 0.2 | 0.2 | 1.8 | 1.5 |
| frames (job: overlaps the rows above) | 5.4 | 23.2 | 11.0 | 26.4 | 24.9 | 97.0 |
| finish (copies) | 3.6 | 2.7 | 6.2 | 3.1 | 9.1 | 8.6 |
| crypto (code part; data part on a job) | 2.3 | 2.2 | 2.9 | 2.5 | 9.4 | 10.1 |
| syscalls | 3.2 | 3.3 | 1.3 | 2.6 | 4.7 | 4.5 |
| **total incl. load** | **129** | **152** | **~180–205** | **203** | **430** | **531** |

Before this pass (same machine state): ntdll ~185–200 ms, shell32 ~530–580 ms. Fixes: decode cache across rounds
(worklist 70 → 45 ms on ntdll), crypto immediate screen + data scan on a job (crypto 14 → 2 ms on the critical
path), frames screen (earlier) + parallel frames (23 → 5 ms), switch passes skipped without new code. Outputs are
unchanged: fixture accuracy and goldens identical, `info --json` / `crypto` identical with and without jobs, frame
tables hashed identical on ntdll / shell32 / SysWOW64 ntdll. Remaining big items: the 2–3 discovery rounds (each
re-decodes and re-builds the CFG: worklist + cfg ≈ 70 % of ntdll), signature matching on shell32 (first round).
No large ELF on this machine (Docker's kernel is a bzImage / PE stub); ELF timing not measured here.

### Cheaper discovery rounds + signature index (2026-12-01, release, best of 8–10, shared machine)

Totals incl. load (jobs / `PG_NO_JOBS=1`), same machine state for each pair; tables bit-identical to before:

| Binary | Before (jobs / single) | After (jobs / single) |
|---|---|---|
| ntdll x64 | 125–129 / 150–152 | **115** / ~150 |
| kernelbase x64 | ~160–180 / ~190–200 | **~150** / ~190 |
| shell32 x64 | 379–430 / 496–531 | **325** / ~490 |

Per pass (ms) after, best runs: ntdll jobs — prepare (incl. parallel pre-decode) ~12, worklist ~36 (was ~47),
cfg ~39–52 (noisy), signatures ~3; shell32 jobs — prepare ~33, worklist ~86 (was ~160), cfg ~90 (was 96–111),
signatures ~17 (was 50–62, single-threaded as well). The round skip does not fire on ntdll / kernelbase / shell32
(their last noreturn change is reached by code), so the remaining cost there is two to three full rounds of
worklist + cfg (~60 % of single-threaded ntdll). Single-threaded totals barely move apart from signatures: the
wins are the parallel pre-decode and the signature index.
