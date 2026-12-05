# peregrine-decomp — Design & Knowledge Base

Architecture, pitfalls, decisions and measurements. Living doc: update it as decisions are made or facts are
learned; keep it terse. What is left to do lives in [PLAN.md](PLAN.md).

## 1. Goal

A small, fast, native Windows reverse-engineering tool with **relative feature parity with Ghidra and
Binary Ninja for x86 code** (16 / 32 / 64-bit) in native binary formats (§1.1):

- Load PE, ELF, Mach-O, COFF objects / `.lib` / `ar` archives and raw firmware images; run auto-analysis
  (functions, basic blocks, CFG, cross references, strings, switch tables, exception data, RTTI, library
  signatures, debug info); show it in interactive views (listing, graph, hex, IL, decompiler, types, tables)
  and decompile functions to readable C-like pseudocode.
- Keep the user's work (renames, comments, types, function edits) in a project database that survives
  re-analysis and reopening; several binaries per project, linked through their imports.
- Beyond static analysis: patching, diffing / version tracking, an emulator sandbox (x64 Windows user mode, §6.18).
  Later (§1.3): a debugger (local Win32, gdb-remote), a C API with plugins and Python bindings.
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
| **Emulation** | P-code emulator | Own x86-64 CPU core on Zydis; function mode (run a function / range with hooks: decryption, unpacking stubs) and a sandbox that runs whole x64 Windows programs on the real system DLLs with emulated NT syscalls and a virtual file system / registry / network (§6.18) | done (x64 Windows) |
| **Debugging** | Debugger (dbgeng / gdb / lldb), Binja debugger | Local Win32 debugger (Debug API: x86 + x64 processes, breakpoints, stepping, registers, memory, modules, threads), gdb-remote client (Linux gdbserver, QEMU, Bochs / VMware for firmware), synced with the static views | Later |
| **Collaboration** | Ghidra Server, Binja Enterprise | Export / import / merge of annotation op logs between users (no server) | 12 |

### 1.2 Left out (not planned)

- **Other architectures** (ARM / ARM64 / ARM64EC, MIPS, PPC, RISC-V, AVR, 8051, ...) and a processor-spec
  language (SLEIGH / arch plugins). Seams stay arch-neutral. The emulator keeps a CPU backend and OS personality
  seam (§6.18) for other architectures / systems later; adding one is a scope decision of its own.
- **Managed / bytecode / packaged formats** are **in scope since 2026-12-02** (no longer left out): .NET, JVM,
  Dalvik, WebAssembly, Python bytecode, IL2CPP / NativeAOT / GraalVM metadata, and the wrappers / installers
  around them (PyInstaller, NSIS, Inno, MSI, Node, PAR, OCRA). As-built design, status per format and their own
  out-of-scope list (no Python / installer-script decompilers, no deobfuscation, no ARM code): [MANAGED.md](MANAGED.md).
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

Scripting + plugins, the debugger backends and network symbol lookups: designed here (§6.16, §6.19), not built yet.
The emulator sandbox (§6.18) and the target model (§6.19) are built; their leftovers, the list and its decisions are
in [PLAN.md](PLAN.md).

## 2. Reference project

Toolchain, code style, GUI shell and repo conventions come from `K:\source\ez-pc-bench` (same author, same
laptop). When in doubt, do what ez-pc-bench does; its PLAN.md §3 has the measured toolchain facts and its
`src/app/main_gui.cpp` / `theme.*` are the template for the GUI shell and look.

## 3. Toolchain (measured 2026-11-30, identical to ez-pc-bench)

| Tool | Location / version |
|---|---|
| clang / clang-cl | 23.1.5, standalone LLVM at `C:\software\clang+llvm-23.1.5-x86_64-pc-windows-msvc\bin` (on PATH) |
| lld-link / llvm-rc | same LLVM install |
| simpbuild | 0.1.0 (`simpbuild.exe` on PATH; replaces CMake + Ninja) |
| MSVC STL / CRT + Windows SDK | VS 2026 Community (tools 14.52), Windows SDK 10.0.26100.0 — found by clang-cl on its own, no vcvars |
| Python | used only for one-off tooling (e.g. regenerating the Zydis amalgamation), never by the build |
| Cross-format fixtures | `clang --target=x86_64-linux-gnu` / `i686-linux-gnu` + `ld.lld`, `--target=x86_64-apple-macos11` + `ld64.lld`, `llvm-ar`, `llvm-lipo`, `llvm-dwarfdump`, `llvm-nm` — all in the same LLVM install. Freestanding ELF32 / ELF64 / Mach-O x86-64 links checked 2026-12-01 |

### Build approach

- Build tool **simpbuild** (`simpbuild.sb`, requiring `third_party/libzcomms/libzcomms.sb` + `third_party/libextupdate/libextupdate.sb`), compiler **clang-cl** (MSVC ABI, static CRT `/MT`),
  linker **lld-link**, resources **llvm-rc**. Configs `debug` (default -> `build/sb-debug/`), `release`
  (`build/sb-release/`), `profile` (release + PDB -> `build/sb-profile/`, §6.20):
  `simpbuild build -c release` (or `simpbuild build` for debug).
- `/EHs-c- -D_HAS_EXCEPTIONS=0 /GR-`, `/W4` warning-free, `/utf-8`, C++20.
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
  emu/       emulator: guest memory, x86-64 interpreter (WHPX later), function mode, OS personality
             win/ (process bring-up, syscalls, virtual FS / registry / console, DLL-boundary stubs, fake
             network, API trace, run report)
  target/    target model shared by the emulator and the debugger: tables, stepping, breakpoints, unwinding,
             dumps; emulator backends (function mode, sandbox)
  debugger/  Win32 Debug API backend, gdb-remote client                                [Later]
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

Tables (`db/pgdb.cpp`): input path, string pool, meta (undo position), op log, one blob per user table, and the
program's type table with its debug-info maps (ids 5–7) plus their **stamp** (id 8: SHA-256 over the core build id,
the input hash and the debug-info identity — PDB / DWARF / Go presence, GUID / age, separate debug file). A stamp
mismatch (another build of the converters, another input or PDB) drops tables 5–7; they are rebuilt from the debug
info and the user's `UT_TYPE` / `UT_PROTO` records on first use, so no user work depends on them.

**Where they live** (`db/store.*`): by default databases go to `%LOCALAPPDATA%\peregrine\db` and analysis caches to
`%TEMP%\peregrine`, as `<file name>-<FNV-1a 64 of the lower-cased full path>.pgdb` / `.pgcache` (the cache hashes the
database path). Setting `CentralStore` in `peregrine.ini` (File menu), read by the GUI and the CLI; off = next to the
binary. Lookup: an existing `<file>.pgdb` next to the binary, else an existing central one, else the option decides.
A project entry with the default `<path>.pgdb` name follows the same rule. `.pgproj` files stay where the user saves
them. `PEREGRINE_DATA_DIR` replaces both folders (`db\`, `cache\`). Tests and scripted GUI runs without `--ini`
keep everything next to the binary.

The **cached auto-analysis** is a file of its own, `<file>.pgcache` (`db/an_cache.*`; members:
`<file>#<member>.pgcache`), so the user's `.pgdb` stays small and shareable. The cache is one blob: header (key,
schema hash, payload hash) + a directory of every `Analysis` table (rows in `an_cache.cpp`, guarded by
`static_assert`s on every record size) + a string pool for the records' `const char*` fields. Its key is a SHA-256
over the analysis build id (hash of the core sources, generated by `tools/analysis_id.cpp` / `pg_analysis_id`), the schema, the image
bytes as analysed (patches / memory-map edits included) and layout, program symbols and debug-info seeds, the user
edits in `AnalysisOptions` and the signature sets. `analysis_run_cached` maps the `.pgcache`, checks key, hash and
structure (indices / ranges / addresses inside their tables and the image) and copies the tables into a fresh
arena; anything else runs the analysis. `db_save` writes the generation set with `db_set_analysis` to the
`.pgcache` (atomic .tmp + rename) only when the file doesn't already hold that key, so CLI auto-saves after names /
comments never rewrite it; it is about 6 × the image size (ntdll: 14 MB, shell32: 53 MB, §14).
`PEREGRINE_NO_ANALYSIS_CACHE=1` disables adoption. Early `.pgdb` files with the cache inside (table 100) load fine
(the table is skipped).

### 6.4 Threading

- **Analysis worker.** Auto-analysis runs on a worker thread with a small job system (Win32 threads,
  ez-pc-bench `threads.cpp` style) for the parallel parts: decoding candidate regions, per-function passes
  (frames, switch recovery, decompilation), radix sorts. Data-parallel loops use `job_for(n, block, cap, fn)`
  (`zc/jobs.h`, libzcomms): blocks handed out in order through one counter, the caller's thread one of the workers; results
  that must keep a serial order go into per-block buffers merged in block order. Progress is published through
  atomics (like ez-pc-bench's `BenchLive`): phase id, done / total, function count.
- **Generations, not locks.** Analysis builds a complete new set of auto tables in its own arena and
  publishes it with one atomic pointer swap (`g_gen`). The UI reads only the published generation during a
  frame; an old generation is freed once the UI has finished a frame after the swap (epoch counter). No lock
  is held while drawing.
- **User edits** happen on the UI thread (or the MCP thread) under one small mutex on the user tables, then
  queue an incremental re-analysis of the affected functions (rename / comment need none).
- GUI (as built): the UI thread owns the Database and holds the database lock (`ui_db_lock`) while it runs; the
  shared background decompile pool (`app/decomp_pool.*`) runs up to 16 worker threads (`cpus - 2`,
  `THREAD_PRIORITY_BELOW_NORMAL`, sharing a per-generation lock-free `DecompTypeCache` and `DecompSumCache` across
  workers with `DecompOptions.frozen` prototype caching and skipped empty-table callbacks) taking `ui_db_lock_bg()` /
  `ui_db_lock_shared()` for database lookups so the UI thread is never starved. Workers claim sweep jobs in small
  instruction-capped batches (up to 8 functions / 512 instructions). All workers run at max speed while prioritized
  functions (cursor, hover preview, visible listing, functions within ±3 scroll screens, and clickable functions on
  screen across listings/decompiler/lists/graphs) are pending or while Ctrl+F C-mode is open on a finished analysis,
  and drop to up to half the logical CPUs (max 8) at `THREAD_PRIORITY_LOWEST` in the background for the rest of a
  final analysis. While initial analysis is still running (preview stages `APV_ROUND1` / `APV_CORE`), only hot
  on-screen functions decompile; Ctrl+F search and full-binary decompile sweeps wait until analysis finishes so
  progress never resets across preview generations. Results (chunked
  LZ4 compact C text for Ctrl+F bounded by dynamic RAM budget with LRU eviction and streaming search past budget,
  interactive `DecompOut` LRU bounded by dynamic RAM budget) are shared across the Decompiler panel, IL panel, C
  listing, hover previews and Ctrl+F. MCP requests run on the UI thread.
- **Async teardown (reaper thread).** Closing a tab (`session_destroy_async`), reloading, or replacing a generation
  in `session_poll` detaches UI caches (`find`, `decomp_ui`, `clisting_view`, `cmds_decomp`) and the `decomp_pool`
  store (`decomp_pool_detach`, updating per-store and global byte/IL counters in O(1)) synchronously on the UI thread,
  sets the analysis worker's cancel flag, and hands the detached buffers + `Generation`/`Session` to a FIFO
  `THREAD_PRIORITY_BELOW_NORMAL` reaper thread (`app/session.cpp`). The reaper joins the analysis worker, waits for
  any in-flight `decomp_pool` workers to release the analysis (`decomp_pool_wait_unused` under `ui_db_lock_bg`),
  writes `.pgcache` when a dirty tab was closed, and frees the pool store, C-listing arrays, arenas (`VirtualFree`),
  mapped files, and database off the UI thread. Synchronous image reloads (`session_stop_analysis` / `session_close`)
  and clean teardown (`PEREGRINE_CLEAN_EXIT=1`, `session_reaper_shutdown`) drain the reaper (dropping `ui_db_lock`
  while waiting).
- **Fast GUI shutdown.** By default (`main_gui.cpp`, unless `PEREGRINE_CLEAN_EXIT=1`), closing the app hides the window,
  saves `peregrine.ini`, flushes all persistent state via `views_flush_for_exit()` (closes any `--state-out` file,
  saves dirty owned workspace `.pgdb`s via `project_ui_save_dirty()` and dirty open tabs' `.pgdb`s under `ui_db_lock()`,
  waits only for pending `.pgcache` writes on the reaper via `session_reaper_flush_saves()` in FIFO order before writing
  still-open tabs' `.pgcache`s), destroys the HWND if still alive, flushes stdio, and calls
  `TerminateProcess(GetCurrentProcess(), 0)` so the OS kernel reclaims all heap blocks, arenas, mapped files, D3D11
  resources, handles, and worker threads in bulk instead of walking free lists on a background reaper thread.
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
overlapping-instruction detection (one byte decoded by two instruction streams is flagged, both kept), run-time
imports (`analysis/dynimport.h`, below).

**Run-time imports** (`dynimports` pass, `Analysis.dynimports`, sorted by site). Functions found at run time instead
of through the import table, as records `{ site, use, slot, func, name, lib, hash, basis, ordinal, kind, flags }`.
The pass runs last, after the bytecode pass (it keeps function ids), and scans x86 code only:

- `DI_MODULE`: `LoadLibrary*` / `GetModuleHandle*` / `dlopen` with a constant name (ASCII or UTF-16) → the library,
  and the global the handle is stored in (named `hmod_<lib>`).
- `DI_PROC`: `GetProcAddress` / `dlsym` with a constant name or ordinal. The module comes from the handle argument: a
  `LoadLibrary` / `GetModuleHandle` result in a register, a handle global, or a wrapper's argument.
- `DI_HASH`: export lookups by name hash (`analysis/apihash.h`): lazy_importer, Metasploit block_api (classic and
  the 2026-04 chained form with a random IV), ReflectiveLoader, SysWhispers2/3, Hell's / Tartarus / RecycledGate,
  inline_syscall, obfusheader.h 2.0 and the OALabs HashDB algorithms. How it finds them:
  - Walkers: code that reads `e_lfanew` (`[base+3Ch]`) and, through that value within 16 instructions, the optional
    header's export entry (`+78h` PE32, `+88h` PE32+). Every scheme parses export directories; struct fields at
    those offsets alone don't count. A program without a walker costs one sweep (decodes only loads holding a 3Ch).
  - Hash functions: within two calls (either way) of a walker, a back edge whose loop holds a mixing step (rotate,
    multiply, shift, crc32) and a character load. String hashing elsewhere (hash tables, the CRT) is ignored.
  - Candidates: `cmp` immediates inside hash functions (strong), other `mov` / `push` constants of hash functions,
    walkers and direct callers of hash functions (Hell's Gate's djb2-64 table), constant arguments of calls to them
    and to small functions above them (up to 3 levels: SysWhispers stub -> dispatcher -> lookup -> hash), `push
    hash; call ebp` style calls when a ror13 loop exists (Metasploit), and the dwords of a `_sysc` section
    (inline_syscall).
  - Groups: each hash function / walker is a group, merged (union-find) when one calls into the other. A seed or
    XOR key only counts for candidates of its own group: lazy_importer's basis differs per call site.
  - Catalog: ~95 rows, each an algorithm with its standard seed, the byte fold it applies itself (ported as written:
    `c >= 0x61 ? c - 0x20` also changes `{|}~`) and hints (rotate counts, shifts, multipliers, polynomials, CRC tables
    from the crypto pass, obfusheader's 39 possible multipliers). Only rows hinted by the hash functions' features
    are tried, with name forms (as is, NUL, upper, lower; UTF-16 for module names), the standard seed plus the hash
    functions' `mov` / `xor` / `push` constants for seeded rows (only the rows their own function hints), and their
    `xor` / `cmp` imm32 as XOR keys (RecycledGate's `h == enc ^ key` compiles to `cmp h ^ enc, key`).
  - Cracking (`apihash_crack`): each row x seed x form is a unit that hashes the whole dictionary; units run on up
    to 32 workers. Scheme ids are handed out in the serial order and the hits are sorted before scoring, so results
    don't depend on the threads. The dictionary's names are formed once per form, the byte folds are tables, and the
    candidate filter has ~64 bits per candidate (16 Mi at most) so most probes of XOR keys miss without a search.
  - Belief (`believe_schemes`): a scheme scores the distinct values it cracked (a hash compared at 47 sites counts
    once). Under a uniform hash it cracks Poisson(lam) values by chance, lam = names x the candidate values it can
    meet / 2^width (a custom seed or XOR key meets only its own groups' candidates); it needs the fewest values
    (at least two) that chance gives fewer than one of all the schemes tried, or one strong value without a key
    while it is among the narrowest schemes (log2 buckets of the strong lam) whose chance strong cracks sum to under
    one. Weak hashes break the uniform model (shl1_add's small values meet small constants, syswhispers' xor /
    rotate mix meets 0x5F5F5F5F-style constants under patterned keys), so the schemes that pass are run again over
    a decoy dictionary (every name spelled backwards: same lengths and letters, never a real export); the decoy's
    count for the scheme, or its row's mean over the passing schemes, replaces lam when higher, and one value is
    believed only when the row's decoy found nothing. Forms that leave nothing to hash (two-letter names under
    inline_syscall's skip) give no name. Each candidate takes the believed scheme with the most values.
    Records keep the scheme (algorithm, form, seed, key); uncracked strong
    candidates keep the program's best scheme, and the workspace cracks them against a project's exports with it
    and the function's constants as seeds.
  - What compilers make of lazy_importer (`tests/fixtures/lazyimp`: MSVC / clang / gcc, /Od to -O3, 2026-12-02):
    - `forwarded()` moves the hash into a register and compares later; unoptimised builds compare the helper's
      result in the caller. A `mov` / `push` constant the forward walker (`dyn_hash_compared`) sees compared counts
      as strong: per-site bases make every lazy_importer scheme crack one candidate, so weak ones were never
      believed. An uncracked one that is the seed of a cracked lookup of its group is that lookup's basis (an empty
      name compares the basis itself) and is dropped.
    - `LI_MODULE` walks modules only: a module walker is the PEB read, a loader entry's BaseDllName (x64 +58h / +60h,
      x86 +2Ch / +30h) and a hash loop over it in one function, counted only in a program that also has an export
      walker (ntdll's loader does all three for its module hash table).
    - /Od: e_lfanew is read in an accessor that returns `base + e_lfanew`; the callers that read the export entry
      after the call are the walkers. The hash step is a function of its own (`hash_single`): a loop calling a small
      loop-free function with a multiply / rotate / crc32 (≤ 32 instructions) is a hash loop, and that function a
      hash function (its multiplier picks the rows). `{hash, basis}` pairs arrive as one 64-bit immediate (x64) or
      `push basis; push hash` (x86): when the program's hash loops multiply by the FNV prime, the low half / second
      push is a 32-bit candidate and the other its seed; both readings of a 64-bit immediate are cracked (Hell's
      Gate's djb2-64 cracks as djb2 in its low half too: the 64-bit reading wins).
    - gcc compares an FNV hash before its last multiply (`x == H * prime⁻¹`): with the FNV prime in the hash loops,
      every 32-bit candidate is also cracked as H * prime (the workspace does the same).
  - Syscalls: cracked `Nt*` / `Zw*` names of ntdll / win32u are flagged; a stub that only passes the hash on to its
    dispatcher (SysWhispers' `mov [currentHash], h; jmp WhisperMain`, at most 32 instructions, no symbol) is named
    after it (`NtClose`).
  - The dictionary: the export names of ~50 local System32 DLLs and their module spellings, built once per process.
  - Where the export goes (`analysis/dynhash.cpp`, `dyn_hash_use`): from the path taken when a compared hash matches,
    the export's address (from its ordinal: a 16-bit table load, or the result of the first call there) is followed
    through registers, stack slots, globals and pointers held in stack slots, back into callers and into tail jumps,
    to the first indirect call (`use`) and global store (`slot`); the first indirect call after the compare, the
    fallback, named the wrong export in optimized lazy_importer code.

How values are found:

- Arguments: Win64 / SysV registers, or x86 pushes / `mov [esp+4k]`. They are tracked backwards through the block and
  single-predecessor blocks (`mov` / `lea` / immediates / loads, incl. x86 `moffs`). x86 `[ebp+8+4k]` is an argument
  in `push ebp; mov ebp, esp` frames. A module handle that stops at a join (`h = GetModuleHandle("x"); if (!h) h =
  LoadLibrary("x");`) is followed over every predecessor (`joined_module`): the library when all definitions name the
  same one, null paths left out.
- Results: tracked forwards (≤ 8 blocks / 96 instructions) to the first global they are stored in (`slot`, named
  `dyn_<name>`) and the first `call reg` / `jmp reg` / CFG `__guard_dispatch_icall_fptr` call through them (`use`).
- Stack slots: a value stored to `[rsp / rbp + n]` and loaded again (x86: `ebp` frames only, `esp` moves with every
  push), up to 256 instructions back. `GetModuleHandleEx` writes the handle through its third argument: a slot it was
  given the address of holds that library (the CRT's `mscoree.dll!CorExitProcess`).
- Built library paths: when a load call is given a stack buffer, the last call before it that got the same buffer and a
  usable string. A printf-like call gives its format's file-name part (`"%s\\%s.dll"` with `"tier0"`, the arguments
  may be buffers again, e.g. from `MultiByteToWideChar`); any other call a constant file name (`PathAppendW(buf,
  L"x.dll")`, `lstrcatA(buf, "\\x.dll")`). Callees aren't identified, so only a name with a library extension counts.
- Wrappers: a small function (≤ 80 instructions) whose name argument is its own argument, or that returns the
  pointer (a constant-name tail jump, or `ret` reached without a branch), is a resolver for its callers. Up to 3
  rounds, so wrappers of wrappers work.
- Other libraries' lookup functions: known by name (`*ProcAddr*`, `*LoadFunction*`; the name is argument 1, or 0 for
  the `wgl` / `egl` / `glX` / `glfw` / `SDL_GL` ones), as imports or as looked-up pointers. Only constant names
  without spaces or path characters count, to keep wrong guesses out.
- Looked-up resolvers: a record whose own name is a resolver (`Plat_GetModuleProcAddress`, a hashed `GetProcAddress`)
  makes its global, its first use and its result resolvers, and the calls are swept again (≤ 3 passes, 64 pointers).
- Pointer tables (`DI_TABLE`): a call of a function named `*GetProcAddresses` (Source 2: `Plat_GetProcAddresses`). Its
  arguments are told apart by what they are: a library name, a count, an array of exactly that many export names, a
  writable table. One record for the table, then one per entry, each named in the listing. A function whose every `ret`
  gives that table or null "returns it" (`use`, `an_table_member`). Arguments and returns follow all definitions that
  reach a register, over joins and `cmov`.

Consumers:

- The decompiler names calls and struct fields through a returned table (`v1->SDL_Init`, `SDL_SetHint(...)`), also when
  another program returns it (`DecompTableFn`): from the project (`db_decomp_table` → the workspace hook), else the DLL
  the import names, when it lies next to the binary (`db/lib_tables.*`, no project needed). Either way only programs
  with a `*GetProcAddresses` are analysed for it, once.
- The Imports panel and the Symbol tree list them after the import table, marked `(run time)`, at the pointer's
  global (else the call through it, else the lookup).
- Listing names and auto comments (`resolves user32.dll!MessageBoxA`, `calls ... (resolved at run time)`,
  `API hash of kernel32.dll!Beep (metasploit)`, `syscall hash of ntdll.dll!ZwClose (syswhispers seed 0x5C2F8A1D)`).
- The decompiler names calls through slots (with the type-library prototype by name) and calls of the result.
- The `dynimports` command lists the records.
- Workspace links (§6.15) use them across programs.

**Program main** (`analysis/entry_main.cpp`, `an_find_main`). The program's own entry function behind the runtime
startup code is named `main` / `wmain` / `WinMain` / `wWinMain` / `DllMain` (and `_DllMainCRTStartup` on PE DLLs) when
no symbol, PDB, signature or other function has that name. It runs last, on the finished tables, and is recomputed from
them (no table of its own). `info` prints it.

- PE EXEs: candidates are the signature-named `__scrt_common_main_seh` / `__tmainCRTStartup`, the entry stub's
  tail-jump target, the entry function, and (stubs of ≤ 16 instructions, MinGW) its direct callees. In each one, the
  main call is the single direct call whose arguments look like main's and whose result is kept for exit.
  - WinMain's arguments: hInstance is the image base (`lea rcx, [__ImageBase]` / `push 0x400000`) and hPrevInstance
    is 0. On x64, r8 and r9 must also be set.
  - main's arguments on x64: ecx, rdx and r8 all written since the previous call. On x86: `add esp, 0Ch` after the
    call.
  - The result is kept: the next instruction moves eax to a callee-saved register or a global, or hands it straight to
    the next call (`exit(main(...))`). That instruction is decoded from the bytes, because a main that ends in exit
    is noreturn and nothing after its call was decoded.
- Narrow or wide, from the first source that says, else narrow:
  1. The CRT helper names called before main: imports with /MD (`__p___wargv`, `_get_wide_winmain_command_line`,
     `__wgetmainargs`) or signature names.
  2. With /MT, the names of what those helpers call (`common_initialize_environment_nolock<wchar_t>`).
  3. Older CRTs load argv from a global: the calls in the functions that reference that global (`__wgetmainargs`).
  4. For WinMain only, the command-line helper's code: word or byte reads while it skips the program name.
- PE DLLs: candidates are signature-named `dllmain_dispatch` / `__DllMainCRTStartup` / `_DllMainCRTStartup` /
  `DllMainCRTStartup`, the entry stub's tail-jump targets and direct callees (stubs of ≤ 32 instructions), and the
  entry function. In each one, `DllMain` is the single 3-argument Win64 / stdcall direct call immediately followed along
  a short conditional path (`reason == 1 && !result`) by a rollback call to the same target with reason 0 (covering MSVC
  /MT & /MD, Windows OS CRT, and MinGW). Fallback for direct cookie-init wrappers (`if (reason == 1) __security_init_cookie();
  return DllMain(...)`, e.g. `ucrtbase.dll`): the single non-cookie callee / tail-jump target. When `DllMain` is found
  behind a wrapper, the entry function is named `_DllMainCRTStartup` if unnamed.
- ELF: `_start` passes main to `__libc_start_main` / `__uClibc_main` (rdi, or the last push; i386 PIE through the GOT
  slot).

The name pulls in the type library's or built-in entry prototype (`calls.cpp` / `db_types.cpp`): `WinMain` / `wWinMain`
get `(HINSTANCE hInstance, HINSTANCE hPrevInstance, LPSTR/LPWSTR lpCmdLine, int nShowCmd)`, `main` / `wmain` get
`(int argc, char**/wchar_t** argv[, envp])`, and `DllMain` / `_DllMainCRTStartup` / `dllmain_dispatch` (and any PE DLL
entry) get `(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved)`. For `DllMain` / `_DllMainCRTStartup` /
`dllmain_dispatch`, `emit.cpp` automatically substitutes `DLL_PROCESS_DETACH` (0), `DLL_PROCESS_ATTACH` (1),
`DLL_THREAD_ATTACH` (2), and `DLL_THREAD_DETACH` (3) in equality/inequality comparisons and `switch` cases on the
reason parameter (respecting explicit user equates).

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
   elimination, expression propagation (single-use inlining), flag folding, demanded bytes (sub-register writes
   whose kept bytes nothing reads become zero extensions, `ir/demand.cpp`), stack pointer normalization,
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
   Built (emit.cpp) over contiguous ranges of a block order (`decomp/order.cpp`): a loop-aware topological order
   (joins after all their branches, loop bodies contiguous, a loop's exit right after its latch, compare trees and EH
   regions kept together, else dominator-subtree first, then address order). Switches come from resolved jump tables
   and from trees of compares of one value with constants (`switch` with shared cases, a default, fall-through).
8. **Emit** a token stream, not a string: `Tok { u8 kind; u32 text; u32 ref; }` where `ref` points at a
   variable / function / address / PIR op. The GUI renders and hit-tests tokens (click-to-rename, highlight
   all uses, sync cursor with the listing); CLI / MCP join them to plain text.

Decompilation is per function and cached in the generation; invalidated by user edits that touch the
function, its callees' prototypes or relevant types.

**Output passes (`decomp/ctree.*`, `decomp/cpasses.cpp`, `ir/fold.cpp`).** Structuring builds a statement tree
(`CTree`: nodes for statements / if / else / loops / switch / try, expressions as token runs with their
instruction ranges), not text. Readability passes rewrite the tree, each a `DecompFold` bit (`DecompOptions.fold_off`,
all on by default), all semantics-preserving: single-use temporaries inlined across single-predecessor blocks and
past stores that provably write elsewhere (`pir_disjoint`, read-only data; never in functions with EH metadata, never
through fs / gs reads); constant / comparison / boolean folds on PIR (`pir_fold_readable`) and `x != 0` of a truth
value; `+=` / `++` for variables and `*p op= x` for stores; `for (i = a; c; i += k)` from a while loop with an
induction step and no `continue`, `while (!c)` from `for (;;) { if (c) break; ... }`; ternaries for one-variable
assignments and returns (short, never nested); guard clauses and else-after-jump removal; `else if` chains; dead
stores (SSA: unused values without side effects; tree: assignments to variables nothing else reads) and unused
variables; `p[i]` for pointers typed by prototypes or inferred from consistent element accesses (`T *`); `'c'` for
character compares / stores; fewer gotos (one to where control goes anyway goes, one leaving the innermost loop /
switch to right after it is a `break`, one to the end of the loop body a `continue`; a goto to a short path end
becomes that statement (`return x`, `f(); return x`); a single goto's tail moves to it, also when the tail falls into
a label the jump then reaches by itself, and one short statement is copied when other jumps share it;
`if (c) goto L; A; L:` becomes `if (!c) { A }`, `if (c) { B; goto L; } A; L:` an if / else (also with an else arm:
A joins it); code after a jump no label reaches is dropped; falling out of a try / handler or into a try / block /
do / `for (;;)` that starts with the label counts as reaching it); `if (a) { if (b) X }` becomes `if (a && b) X`;
`if (c) { X; continue; } break;` (any jump pair ending a block, the shorter part first) becomes `if (!c) break; X;`, a
`continue` at the end of an iteration goes, `for (;;) { ...; if (c) break; }` is a do-while and the count loop
`for (;;) { ...; if (v == 1) break; v--; }` is `do { ... } while (--v != 0)` when nothing reads v after it. When no other
pass applies, last resorts without copies run first: a constant default set after an if / loop whose jumps to the
label behind it set the variable themselves goes before it (`v = 0; for (...) { if (c) { v = x; break; } }`), and the
code after a `for (;;)` with one break that leads to the label its gotos target moves into that break; then bounded
copies: return tails of up to four short statements (at most three jumps, two for longer ones) and up to three
statements between an if and the label its gotos target sink into the if's falling arms (down through an arm ending
in an if holding such gotos; an endless loop ending an arm needs none, its gotos become breaks). Copies come out of a
per-function budget (12 + tree size / 8 statements). Jump-table switches group the indexes of one target into one case
list; the target most indexes reach (at least a third, four or more) is `default:` with its values in a comment.
Declarations are then placed (`ct_place_decls`): at the defining assignment when it is the first occurrence in the
innermost scope holding every use (`int v1 = f(x);`, `for (int i = 0; ...)`), else just before the first statement
of that scope that uses it; at the top for escaped / array variables, values carried around a loop whose header
holds their phi (declared outside the loop), variables used in a try and its handler, and variables a goto from
outside would enter with a live value. `--decls top` restores the old layout.

**Role names (`local_roles`, emit.cpp; `DFO_NAMES`).** Automatic register / bytecode locals are classified by how
the function uses them before they are named. A word of bit flags is named `fl1`, `fl2`, .. (its own counter, so
the `v<n>` numbers stay dense): at least two `&` / `|` with a constant of a few bits (not a low mask `& 0xFF` /
`& 7` or an alignment `& ~0xF`) or `^` of one bit, on the web or through single-use copies / extensions / low
truncations, and no arithmetic (`+ - * / % neg`, `<<`), ordered compare, int-to-float or use as an address / index.
The rename key (`r<def>.<reg>`) is unchanged, so user names still apply; inlined callees' `fl<n>` take the caller's
next number. Stack slots and debug-info names are not touched.

**Inlining (`decomp/inline.cpp`, emit.cpp).** A callee is decompiled once per generation (cached in the
`DecompTypeCache`, else in the `Decompiler`; keyed by `decomp_options_key`), without its own inlining and struct
proposals, and classified: `return E;` (expression), one call statement, or single-exit statements ending in one
`return`; recursive, varargs, EH-bearing, goto / label / multi-return bodies never inline. Tiers: `auto` (default)
inlines thunks / jmp wrappers / forwarding wrappers and getters of a global or constant (callee <= 24 insns);
`small` adds single-exit callees (<= 64 insns, 16 lines); a user record (`UT_INLINE`: `I` / `Shift+I` in the GUI,
`set_inline`) forces one call or every call to a function (<= 400 insns) or forbids it. Arguments replace parameters
when that keeps evaluation order and count, else they are bound to fresh variables (`T p = arg;`; always for
parameters the callee assigns or takes the address of); callee locals get fresh caller names; the final `return E`
becomes `v = E;` / stays a return / goes (no effects). Statement bodies go in a block after `// inlined from f()`
(the marker token's `site` is the call, `ref` the callee); expression inlines get the marker as a trailing comment.
Inlined lines keep the callee's instruction ranges in `DecompOut.lines`. Summaries now count the arguments a tail
jump passes on and those of import prototypes, so jmp wrappers have parameters at their call sites.

Parity additions:
- **ABIs** from `arch/abi.cpp`: Win64, cdecl / stdcall / fastcall / thiscall / vectorcall (x86), SysV i386 /
  x86-64 (incl. struct passing classes), Darwin, UEFI (= Win64); 16-bit near calls.
- **Floating point / vectors**: x87 register stack tracked as stack slots, SSE / AVX scalar ops as C float
  ops, vector ops emitted as compiler intrinsics (`_mm_add_ps`) when no scalar form exists. Names come from one table
  (`ir/intrin_names.cpp`: `_mm_` / `_mm256_` / `_mm512_` by operand width, `slli` forms for immediate shift counts,
  BMI / CRC32 / system instructions with their MSVC names); scalar FMA is C's `fma` / `fmaf`, 32-bit shld / shrd a half
  of the 64-bit pair shifted, 64-bit ones `__shiftleft128` / `__shiftright128`; vector constants / scalars passed to
  intrinsics print as `_mm_setzero_si128()` / `_mm_cvtsi32_si128(x)`.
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
  Row backgrounds by region (`listing_region`, View > Region backgrounds), greyscale steps of the panel color:
  functions alternate two steps (by function index, so neighbours differ), padding is the strongest, unexplored code
  bytes next, data / strings / imports / code outside functions share a middle step, .bss the faintest; header lines
  take their item's region, and the C mode shades a function's C text like its disassembly.
- **Graph**: Unified graph panel (`app/graph_view.*`, `app/graph_canvas.*`) with three segmented modes — **CFG**
  (control flow of the current function), **Calls** (call graph neighbourhood), and **Refs** (cross-reference
  proximity graph) — over one Sugiyama layered layout engine (`graph/layout.*`, vertical TB and horizontal LR) with
  rounded orthogonal routing, direction-aware arrowheads, adaptive background grid, theme-aware minimap, node
  dragging in all modes, inline search (`Ctrl+F`), token / call-chain highlighting, hover previews, edge inspection,
  and right-click cross-mode pivoting (`Space` toggles Listing ↔ Graph CFG, `Ctrl+Shift+G` opens Graph in Calls mode;
  `Calls` remains the separate bottom-left caller/callee tree panel).
- **Decompiler**: token view synced with the listing (cursor both ways), rename / retype in place.
- **Text selection** (`app/text_sel.*`, disassembly, C listing, Decompiler panel): drag or Shift+click, Ctrl+A = the
  function, Ctrl+C copies what is shown (C lines without the address gutter). Positions are (block, line, byte column);
  key moves, jumps and re-laid-out lines drop the selection, the wheel and the scrollbar keep it.
- **Edit function** (`PANEL_CEDIT`, `app/crecompile_ui.cpp`): a tab next to the listing (only while a function is
  open in it) with the C source, compiler choice, Test Compile (disassembly preview) and Compile & Patch (Ctrl+Enter).
  The editor is its own widget (`app/code_edit.*`, not `InputTextMultiline`): one UTF-8 buffer with byte-offset
  cursor / selection, lines re-indexed after each change; colors from `find_c_color_line` plus multi-line comment
  state per line; line numbers, current line, bracket match; completion (buffer words, C keywords / types, program
  names from the context's `NameIndex`); smart indent (Enter keeps the indent, adds a level after `{` / `(` / a
  brace-less `if` / `for` / `while` / `else` and returns after its statement, `{|}` splits into three lines, `}`
  re-indents to its `{` line, Backspace in spaces goes to the previous stop, Tab / Shift+Tab indent lines), auto-closed
  brackets and quotes, Ctrl+/ comments, undo / redo with merged typing. It sets `PlatformImeData.WantTextInput`, so
  `io.WantTextInput` keeps single-key hotkeys out while it has the keyboard.
  A test compile runs by itself 0.5 s after the last change (text, compiler, options, database version or a new
  analysis): `recompile_job_prepare` builds the translation unit on the UI thread, `recompile_job_compile` runs the
  compiler on a worker (it touches only the job), `recompile_job_link` places the object back on the UI thread, and a
  result whose inputs changed meanwhile is dropped. External compilers are found with libzcomms' safe search
  (`proc_find_exe`, `PROC_SEARCH_SAFE`: absolute PATH entries, then the fixed LLVM folders; a custom compiler is an
  absolute path or a name on PATH), never in the current or the exe's folder; the source / object go to
  `%TEMP%\pg_recomp_<32 random hex>.c / .obj`, both created with `CREATE_NEW` before the compiler starts.
  Diagnostics (`line L:C: ...` after `remap_diagnostics`) become
  editor marks: squiggle under the token, a gutter dot, the message on hover; marks below an edit move with their
  line. While the tab is in front, the panels docked below it (dock rects of the frame it came to the front) are not
  submitted, so their dock nodes collapse and the editor gets the height; asking for one of them shows it again.
  Placement (`export/crecompile.cpp`, `export/grow.cpp`): the code (with read-only data and GOT slots) goes over the
  original function when it fits and its entry is first, else into the grown area with a `jmp` at the old entry
  (callers, jump tables and data pointers keep pointing there). New writable data (statics, globals, BSS) always goes
  to whole pages of its own. The grown area is written as alternating sections / PT_LOADs: R-X `.pgpatch`, RW-
  `.pgdata` (never RWX); writable runs start and end on `grow_align` (max(SectionAlignment, 0x1000)), so the RVAs
  `grow_place` hands out stay fixed as the area grows. The PE relocation table / ELF program headers go after the
  payload in an R-X run. A patch-history change records the writable part as `PCF_RW` + `rw_off` in its allocation.
- **Hex**: virtualized, current item highlighted, synced.
- **Tables**: Functions (filter, sort by address / size / name / xref count), Names, Imports, Exports,
  Strings, Segments, Xrefs (to / from current), Search results, Bookmarks.
- **Navigation**: back / forward history, Go to (address, name, expression), bookmarks.
- **Command palette** (Ctrl+Shift+P) generated from the command table.
- **Status bar**: analysis phase + progress, cursor address / segment / function, and a bottom-right decompiled
  functions progress bar (always visible while background decompilation is still running).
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
`il`, `types`, `apply-type`, `sigs make / apply`, `patch`, `export`, `diff`, `emu-call` / `emu-run` (§6.18), `batch <script.txt>`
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
  `search_*`, `patch_bytes` / `assemble`, `diff_functions`, `emu_call` / `emu_run` and the emulator session tools
  (`emu_start` ... `emu_close`, §6.18: break, step, registers / memory), Win32 debugger tools once that backend exists (Later) — every command row becomes a tool unless flagged GUI-only.
- Later (decision pending, §12): the GUI hosts the same server on a named pipe and
  `peregrine-cli mcp --attach` bridges stdio ↔ pipe, so an agent works in the session the user is looking at.
- **GUI attach** (`CmdCtx.ui`, `api/ui_hooks.h`: plain function pointers set by `app/gui_hooks.cpp` on every session
  context and the host's no-file context): `gui_state` (tabs, focused panel, cursor with name / function, selection,
  decompiler line), `gui_goto <addr> [--panel listing|decompiler|graph|hex]` (on the user's Back history), `gui_tab`
  (index / path / name). MCP and palette only; without `ctx.ui` they error. `open_binary` with `ctx.ui` opens a visible
  tab through the GUI's open path (member, format, arch, base, entry, no_debug_info, no_pdb); that tab is the context
  of the following requests, and until its first generation is adopted commands that need the analysis report
  "still being analysed". Each MCP job first runs `session_sync_image` on the active session, so a request queued
  behind an edit sees the patched / remapped image.
- **Everything the GUI edits has a command** (2026-12-05): memory map (`memmap`), patch history (`list_changes`,
  `change`), C recompile (`recompile_source`, `recompile_function`), search in the decompiled C (`search_decomp`),
  segment entropy (`list_segments`). Owned contexts rebuild the image after memory-map or patch-history changes
  (`ctx_sync_image`: reopen the file, replay `db_apply_image_edits`, re-analyse), as the GUI does per frame.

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
  Since M13 every container kind is a self-registered row (`CT_REGISTER`, `fmt/ct.*`) with payload probing, `!`
  nested member paths and a decompression budget; bytecode formats are `VM_FORMAT_REGISTER` rows detected before
  Mach-O ([MANAGED.md](MANAGED.md) §2).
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
- **Programs that don't import each other** (2026-12-01):
  - `project_add_spec` adds a file, a folder or a wildcard pattern. Folders and patterns take only files whose
    header is PE / TE / ELF / Mach-O, sorted by name.
  - The CLI: `project-new <proj> [binaries...]` and `project-add <proj> <binaries...>`.
  - The GUI: two or more binaries opened together (multi-select, drop, command line) join one project, the open
    one or a new implicit `<first>.pgproj`. The Project panel adds the open tabs.
  - Implicit projects (CLI context, GUI "project of this file") also take the libraries the binary loads at run
    time when they sit next to it (`ws_add_runtime_dependencies`; needs its analysis).
- **Workspace**: program id = index in the project. Images + databases load on first use, analyses only for
  callers. Library lookup by file name, ELF `DT_SONAME` or Mach-O install name (leaf, case-insensitive; `foo` also
  matches `foo.dll` for forwarders). Links `XLink { from, slot, import, to, target, export, kind, via }` bind each import
  slot to the final export (by name, by ordinal, ELF `name@VERSION`, through PE forwarders up to 8 deep; ELF imports
  without a library try every `DT_NEEDED`), sorted by `(from, slot)` plus an index by `(to, target)`.
- **Run-time links** (`XL_DYNAMIC`, `XL_HASH`; `XLink.import` indexes `Analysis.dynimports`). They come from programs
  whose analysis is loaded or lent; a new analysis rebuilds the links.
  - Resolution: by name or ordinal in the named library. Without a library, by name in any other program (what a
    PEB walk does). An uncracked hash is tried against every other program's export names with its function's bases.
  - Keys (`XLink.via`): the pointer global (`XV_GLOBAL`, so `call [dyn_X]` resolves through `in.target` like an IAT
    slot), the call of the result (`XV_CALL`), or the resolving site when neither exists (`XV_SITE`). An import slot
    wins over a lookup stored at the same address. Instruction keys never rename the address
    (`hook_name` / `hook_proto` skip them).
  - `ws_callers` analyses every program first and lists call / site keys as call references.
  - `WsDep.dynamic` / `.runtime`: lookups resolved into a library, and libraries only loaded at run time.
    `ws_link_primary` counts each lookup once.
- **Navigation**: `ws_resolve(prog, rva)` follows a slot, a `j_` thunk or a call / jump through either to the export
  `ProgAddr`; `ws_callers(target)` lists sites in the other programs (through their slots and thunks) with their
  functions; `ws_export_name` / `ws_export_proto` give the library's user name / prototype. `ws_install_hooks` makes
  `db_name_at` / `db_proto_at` of the importer's slots show them (only user edits flow; auto names stay local).
- **Contexts**: a `CmdCtx` opened through a `.pgproj`, or with `ctx_attach_project` (CLI `--project`, MCP
  `open_binary { project }`), holds a workspace and lends it its live program (`ws_attach`); without one,
  `ctx_workspace(ctx, true)` builds an implicit project (the binary + dependencies next to it, never saved).
  Commands: `programs` / `list_programs`, `resolve` / `resolve_import`, `xrefs --project`, MCP `open_program`,
  `project-add --deps --member`.

**GUI API** (the GUI owns one `Workspace` per open project and one `Session` per tab; used by the Project panel,
`app/project_ui.cpp`):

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

### 6.18 Emulator and sandbox (emu/, target/) — built 2026-12-02

Runs code without executing anything of it on the host: a function or range with hooks (function mode), or a whole
x64 Windows program in a virtual environment (sandbox). x64 Windows user mode first; other architectures and systems
only through the seams at the end. Design decided 2026-12-01, built 2026-12-02 (§12); what is left: PLAN.md.

**Why an own core.** PIR is built for decompiling and drops what an emulator needs (flags left unknown by
`FK_RESULT`, SIMD as named intrinsics, the stack as offsets of one frame); the emulator needs exact semantics,
self-modifying code and jumps into instructions. Unicorn / Qiling / Sogen: GPL, large, and hooks, determinism and
snapshots must be built in anyway. Optional later backend: **WHPX** (`WinHvPlatform.h`, no new dependency).

**Files.**

| Area | Files |
|---|---|
| Core API / authoring | `emu/emu.h` (no Zydis: `Emu`, records, hooks, stops, snapshots), `emu_ops.h` (handler API: rows, operand / flag helpers), `ops_table.cpp` (row registry) |
| Core | `cpu.*` (`EmuCpu` + register table), `cpuid.*` (CPUID models), `isa_gate.cpp` (decode-time ISA gating), `mem.*` (guest memory), `block.cpp` (decoder + block cache), `run.cpp` (interpreter backend, hooks, exceptions, snapshots) |
| Instructions | `ops_core` (mov / ALU basics / push / pop / near branches / jcc setcc cmovcc), `ops_alu`, `ops_alu_bits`, `ops_alu_bmi`, `ops_flow`, `ops_string`, `ops_system`, `ops_xsave.*` (XSAVE family), `ops_x87` (complete x87 FPU), `ops_mmx.h` + `ops_mmx{,_cvt}`, `ops_sse.h` + `ops_sse_{mov,int,fp,str}`, `ops_vec.*` + `ops_avx_mov{,_lane,_mask}`, `ops_kmask`, `ops_gather`, `ops_avx_int`, `ops_avx_perm{,_cvt}`, `ops_vfp.h` + `ops_avx_fp{,_cvt,_fma,_512,_soft}`, `ops_crypto{,_sha}`, `ops_sse4a`, `ops_misc` (CET, monitorx, lsl / lar), `ops_fast` (fixed-form handlers) |
| Function mode | `func.*`; target backend `emu_backend.cpp` + recorder `emu_backend_rec.cpp` |
| Windows interface | `emu/win/win.h` (`WinProcess` / `WinThread` / handles, `WIN_SYSCALL`), `syscall.cpp` (registry, number binding, dispatch, handle table, guest-memory helpers) |
| Bring-up | `boot.h` (public API), `process_int.h`, `process.cpp`, `loader.cpp`, `peb.cpp`, `peb_nls.cpp`, `peb_tls.cpp`, `except.cpp`, `sched.cpp` |
| System calls | `sys.h` (`WinSys`), `sys_util.cpp`, `objects.cpp`, `sys_mem.cpp`, `sys_section.cpp`, `sys_file.cpp`, `sys_reg.cpp`, `sys_proc.cpp`, `sys_csr.cpp` (csrss client side), `sys_user.cpp` (win32k data stand-in), `vfs.*`, `reg.*` + `reg_seed.cpp`, `console.*` |
| Sandbox | `sandbox.h` + `report.cpp` (state, events), `apistub.*` (DLL-boundary stubs), `stub_identity`, `stub_user`, `stubs_{win32k,com,proc,svc}`, `net_int.h` + `net.cpp` + `net_http.cpp`, `apitrace.*` (typed API trace) |
| Target model | `target/target.*`, `tg_emu.h`, `feed.cpp`, `tg_sandbox.*`, `tg_unwind.*`, `tg_dump.*`, `tg_names.*` (§6.19) |
| Commands / app | `api/cmds_emu.cpp`, `cmds_emu_run.cpp`, `cmds_emu_report.cpp` + `emu_report.h`, `emu_args.*`, `emu_app.*` (sessions), `cmds_emu_app.cpp`; `app/emu_ui*.{h,cpp}`, `emu_panels.cpp`, `emu_mem_view.cpp` |

`simpbuild.sb` globs `src/**/*.cpp` (excluding `src/app/**`, including `src/emu/**` and `src/target/**`) into `peregrine_core`. Tests: §11.

**CPU core.** An interpreter over decoded blocks, no JIT.

- `EmuCpu`: 16 GPRs, rip, rflags, selectors, fs / gs base, full vector and opmask state (`xmm[16]`, `ymmh[16]`,
  `zmmh[16]`, `hi16[16]` = `zmm0–31`, `k[8]` = `k0–7`), `mxcsr`, and the x87 / MMX state as fxsave stores it
  (`fcw fsw ftw fop fcs fds fip fdp st[8]`; `fcw` resets to `0x27F`, the Windows x64 thread value). A register table
  (name, offset, size, kind; sub-registers by name with the x86 write rules) serves views, the target model and the
  debugger.
- Blocks are decoded once with Zydis into `EmuInsn` records (handler pointer + aux, operands with the memory form
  precomputed, relative targets and rip-relative addresses resolved, VEX / EVEX encoding, vector length, broadcast,
  VSIB, opmask / `{z}` / rounding / `{sae}` decoded). Decode-time ISA gating (`isa_gate.cpp`, by Zydis `isa_set`
  against `e->cpuid` and `XCR0`) turns unreported features directly into `#UD`. A block ends at any instruction writing
  rip, `syscall` / `int` / `hlt` / `ud`, an unimplemented instruction, 64 instructions or the first page boundary (so
  it touches at most two pages). Records live in a 64 MiB arena reset when full; lookup = 4 096-entry direct-mapped
  jump cache in front of a hash map by start address. No block chaining.
- Self-modifying code per page: a write to a page holding decoded code (or losing execute) drops its blocks; the
  running block is left after the writing instruction.
- Handlers self-register: `EMU_OPS_REGISTER(rows)` maps a mnemonic (+ optional operand-form predicate, + decode-time
  setup) to a handler; predicate rows are tried before catch-all rows, and two catch-all rows for one mnemonic fail the
  "register table" test. Catch-all rows never see unmodeled register classes (cr, dr, ...): those forms stop as
  "unimplemented instruction X at 0x..." (or `#UD` with `ud_on_unimplemented`).
- Flags are eager, computed through helpers (`emu_flags_add/sub/logic/inc/dec/shl/shr/sar`, `emu_cond`); handlers never
  touch rflags bits, so lazy flags stay possible later. Undefined flags are our own fixed choice (AF = 0 after logic,
  SDM masks in the tests); undefined *results* follow the dev host (AMD Zen): bswap r16 clears, bsf / bsr with a zero
  source leave the destination, 16-bit shld / shrd counts 17..31 as AMD.
- Fixed-form handlers (`ops_fast.cpp`) are picked at decode time for 32 / 64-bit mov, movzx, lea, add / sub / and / or /
  xor / cmp / test, inc / dec, shifts by imm, push / pop r64 and jcc; same helpers and fault order as the generic ones,
  off with `Emu.no_fast_paths`. The run loop skips the per-instruction checks (limit, until, hooks, resume address) in
  blocks where none can apply (`EmuBlock.hooks`).
- Faults vs traps: faults leave rip at the instruction with state unchanged; traps (int3, int n, int1, #DB after TF)
  retire. Read-modify-write memory operands fault as writes (`EMU_OPF_RMW`). Non-canonical addresses are #GP (a branch
  to one faults on the branch, rip / rsp / rcx restored), kernel-half addresses #PF. The trap flag is checked once per
  block (a block entered with TF runs one instruction; popf setting TF ends its block).
- Interruptible rep: each iteration is one retired instruction and the instruction limit is exact mid-rep; a handler
  runs a bounded chunk and returns `EMU_EX_REPEAT` (rip stays, rcx / rsi / rdi updated; hooks and `until` don't fire
  again). Bulk paths (`memcpy` / `memset` / `memchr` per page piece) only for DF = 0, 64-bit addressing, no forward
  overlap, one page per side; anything else and any fault go element by element.

**Instruction set.** Complete user-mode x86-64:
- General-purpose integer incl. BMI1 / BMI2 / ADX / movbe / crc32 / cmpxchg16b (lock trivially atomic: guest threads
  never run concurrently; illegal lock is `#UD` from Zydis); every control transfer within the code segment (far
  transfers to another segment, e.g. `0x23` "heaven's gate", stop with "mode switch"); string ops with `rep` / `repe` /
  `repne`, `DF`, `0x67` and `fs` / `gs`.
- **x87 FPU** (all 92 mnemonics: `X87` + `FCMOV` + `FCOMI` + `fisttp`, 16/32-bit `fnstenv`/`fldenv`/`fnsave`/`frstor`,
  undocumented register aliases, `#MF` delivery, vendor-policy `FIP`/`FDP`/`FOP`/`FCS`/`FDS` tracking): executed on the
  host x87 unit via a compiled-in 580-stub table (`peregrine_x87_stubs`) inside one `fxsave64`/`fxrstor64` wrapper so
  results, 80-bit precision, condition codes, stack faults, and transcendentals are bit-exact with the host.
- **MMX** (all 87 mm-operand mnemonics across MMX / SSE-MMX / SSE2 / SSSE3, `cvtpi2*` / `cvt*2pi`, `emms`): shares
  the physical x87 register file (`TOP = 0`, `ftw = 0xFF`, `0xFFFF` exponent bytes on write, `#MF` on pending unmasked
  x87 exception; `emms` raises `#MF` if pending, sets `TOP = 0` and empties `ftw`).
- **SSE through SSE4.2 + SSE4a + Crypto**: legacy SSE / SSE2 / SSE3 / SSSE3 / SSE4.1 / SSE4.2, SSE4a (`extrq` /
  `insertq` / `movntss` / `movntsd`), AES-NI + VAES, PCLMULQDQ + VPCLMULQDQ, SHA, GFNI (legacy / VEX / EVEX), all
  crypto implemented in portable `constexpr`-table software.
- **AVX / AVX2 / FMA3 / F16C / AVX-512** (every VEX.128/256 and EVEX.128/256/512 encoding with `{k}` merge / `{z}`,
  `{1toN}` broadcast, `{sae}` / static rounding, `xmm16–31`, `k0–7`):
  - Moves, opmasks, broadcasts, insert / extract, compress / expand, restartable gathers / scatters (`vgather*` /
    `vscatter*`), `vzeroupper` / `vzeroall`, `vldmxcsr` / `vstmxcsr` (182 mnemonics).
  - Packed integer, logic, shifts / rotates, compares, `vpcmpXstrX`, VNNI (EVEX + VEX AVX-VNNI), IFMA, VBMI / VBMI2,
    BITALG, VPOPCNTDQ (167 mnemonics).
  - Permutes, shuffles, blends, aligns, packs / unpacks, zero / sign extension, down-conversions (94 mnemonics).
  - Floating-point arithmetic, min / max, sqrt, rcp / rsqrt (`+14`), round / rndscale / reduce / range / getexp /
    getmant / scalef / fixupimm / fpclass, compares (all 32 predicates), horizontal / addsub / dot product, all
    int↔float conversions, FMA3, F16C, and BF16 (`vcvtne*ps2bf16`, `vdpbf16ps`) (197 mnemonics).
- **XSAVE family** (14 mnemonics): `xsave` / `xsaveopt` / `xsavec` / `xrstor` (32/64-bit, standard & compacted formats,
  layout driven by CPUID leaf `0xD`, content-based deterministic `XINUSE`), `xsaves` / `xrstors` / `xsetbv` (`#GP` at
  CPL 3), `xgetbv` (`ecx = 0` XCR0, `ecx = 1` XINUSE when `XGETBV1`).
- **Misc**: CET as on a CPU without shadow stacks (`rdssp` NOP, rest `#UD`); `lsl` / `lar` from the measured Windows
  x64 GDT (`0x53` = processor 0 of group 0).
- Not modeled (`#UD` under models): 3DNow!, AVX-512 FP16, AMX, FMA4 / XOP / TBM.

- Floating point runs on the host's SSE / AVX / AVX-512 / x87 unit: the same fixed host instruction, register to
  register, inside one asm statement that loads the guest MXCSR / control word (or static rounding / `{sae}`), runs it
  and stores the flags back. Results, flags, NaN rules, DAZ / FTZ are bit-exact by construction; `rcpps` / `rsqrtps`
  are vendor-specific. Unmasked exceptions run the host instruction under SEH and become guest `#XM` with the
  destination unchanged. FMA3, F16C, and BF16 have bit-exact software fallbacks behind runtime host-feature checks
  (`ops_avx_fp_soft.cpp`). No guest code ever runs on the host.
- Legacy 16-byte SSE and aligned VEX / EVEX memory operands check alignment (`#GP` before any `#PF`; aligned EVEX
  moves with all-zero `{k}` do not `#GP` on misalignment, measured on Zen 4). EVEX masked memory fault suppression
  follows measured host behavior (`VEC_RDM` for element-wise instructions vs `VEC_RD` for full-read NF instructions).
- `int n` follows the Windows x64 IDT: 3, 4, 0x29, 0x2C, 0x2D trap with their vector, 0x2E goes to the syscall hook,
  others `#GP(n*8+2)`. Privileged instructions `#GP` (sgdt / sidt / sldt / str / smsw as with UMIP on); unreported
  features `#UD`; fences / prefetch / fnop no-ops; rdtsc(p) from the clock; rdrand / rdseed deterministic when a model
  reports them.
- CPUID models (`cpuid.h`, `e->cpuid` overrides per machine; all `GenuineIntel` family 6, brand "Peregrine Emulated
  x86-64 CPU", 4 logical processors in leaves 1 / 4 / 0xB, hypervisor bit clear, no RDRAND / RDSEED, out-of-range
  leaves return the highest basic leaf):
  - **`v3` (default)**: x86-64-v3 (`SSE3`..`SSE4.2`, `POPCNT`, `CX16`, `LAHF64`, `LZCNT`, `PREFETCHW`, `RDTSCP`,
    `ERMS`, `BMI1`, `BMI2`, `MOVBE`, `AVX`, `AVX2`, `FMA`, `F16C`, `XSAVE`, `OSXSAVE`, `XSAVEOPT`, `XSAVEC`, `XGETBV1`,
    `XSAVES`, leaf `0xD` Intel layout `XCR0 = 0x7`, max basic leaf `0xD`) + `AES-NI`, `PCLMULQDQ`, `SHA`.
  - **`sse42`**: pre-AVX Westmere-like baseline (no AVX / XSAVE / BMI / AES / SHA, max basic leaf `0xB`).
  - **`full` (opt-in)**: `v3` + AVX-512 (`F`, `CD`, `BW`, `DQ`, `VL`, `IFMA`, `VBMI`, `VBMI2`, `VNNI`, `BITALG`,
    `VPOPCNTDQ`, `BF16`), `VAES`, `VPCLMULQDQ`, `GFNI`, `AVX-VNNI`, `SSE4a`, leaf `0xD` Intel layout `XCR0 = 0xE7`.

**Guest memory.** A 3-level sparse page table over the 47-bit user half, 4 KiB pages with R / W / X / guard,
allocations with base / initial protection / type in the `NtAllocate / Protect / QueryVirtualMemory` model
(reserve / commit / map / decommit / release / protect / query / find_free; Windows specifics such as 64 KiB
granularity are the personality's). Frames are reference counted, shared copy-on-write by clones; committed pages
share one zero frame until written. Software TLB (256 read + 256 write entries; write entries only for private,
writable, non-code, unhooked pages). Page-crossing accesses check every page first. Limits: frames touched
(default 1 GiB) and reserved address space (64 GiB; 12 bytes of page table per reserved page). `peek / poke` for
debugger and loader access, `fetch` checks execute.

**Run loop.** `emu_run` for N instructions, until an address, single step, with wall-time and memory limits and
`emu_request_stop` (the only thread-safe call). Stop reasons: INSN_LIMIT, TIME_LIMIT, MEM_LIMIT, UNTIL, HOOK,
REQUESTED, SYSCALL, EXCEPTION, UNIMPLEMENTED, RETURNED, ERROR (+ HALT for a future kernel personality). Hooks: code
(address ranges, CONTINUE / STOP / JUMP; flagged in the decoded records, adding one flushes blocks lazily; resuming
where a hook or `until` stopped does not stop again), memory (observers), exception (the OS personality delivers),
syscall. The backend is a plain `EmuBackend` function table. Snapshots: `emu_snapshot_take / restore` (CPU + memory
copy-on-write + clock).

**Determinism.** The instruction count is the only clock: rdtsc = `tsc_offset + icount * tsc_per_insn`, OS time
derives from it, the wall-time limit only decides where a run pauses. One `Emu` per host thread; guest threads are
`EmuCpu` contexts swapped by the scheduler at instruction-count boundaries. No host time or randomness reaches the
guest (KsecDD bytes, UUIDs, rdrand are seeded from the sandbox cookie / counters).

**Function mode** (`func.h`). Maps an x64 `Image` at its base or relocated (DIR64), section protections, every IAT
slot a 16-byte stub answered by one code hook, 1 MiB stack, a TEB page (stack bounds + self, so `__chkstk` works).
Imports hooked by `dll!name` / `name` / `#ord` or callback, internal functions by address; unanswered imports stop
the run (resume runs the stub's `ret` with the rax you set) unless `unhooked_returns`. Win64 or SysV calls return to a
sentinel; results: rax / rdx / xmm0, instruction count, write ranges outside the stack (sorted, merged, capped at
64 Ki). GPRs are zeroed before each call.

**Windows bring-up** (`boot.h`). `win_process_create` builds what the NT kernel builds before the first user-mode
instruction, from the real DLLs of a DLL folder (default the host's System32, only read, never shipped), then the real
`ntdll!LdrInitializeThunk` runs the loader, heap, NLS, TLS, CRT init and the program unchanged:

1. ntdll's version resource gives the OS version (10.0.26100.9974 on the dev host although its kernel says 26300);
   system call numbers are bound from the `mov r10, rcx; mov eax, N` stubs of ntdll and win32u (dispatch table
   indexed by number below 0x3000; unbound numbers STATUS_INVALID_SYSTEM_SERVICE, bound but unimplemented
   STATUS_NOT_IMPLEMENTED or a stop with `stop_on_unknown_syscall`).
2. KUSER_SHARED_DATA at 0x7FFE0000: versions, `C:\Windows`, `ProcessorFeatures[]` and `XState` (`XSTATE_CONFIGURATION`
   at `0x3D8`, offsets / sizes / compaction derived dynamically from `e->cpuid` and leaf `0xD`: off under `sse42`,
   populated under `v3` / `full` / host), QPC through the system call (bypass off), time fields from the clock,
   rewritten before every slice.
3. The sample at its preferred base (static addresses stay valid), ntdll and later DLLs top-down from 0x7FFF00000000;
   SEC_IMAGE mapping relocates at map time and updates the mapped ImageBase (ntdll never relocates twice).
4. `ntdll!LdrSystemDllInitBlock` (size per build, NativeRelocation, no mitigations, CfgBitMap 0 = CFG off, SCP fields
   0), the ApiSet map from `apisetschema.dll`'s `.apiset`, PEB / TEB / process parameters with environment, values
   matched field by field against a suspended child of the host (PEB NLS pointers stay null: ntdll fetches NLS through
   `NtGetNlsSectionPtr` / `NtInitializeNlsFiles`). LoaderThreads = 1.
5. Setup hooks (`WIN_PROCESS_SETUP(name, order)`, no list): VFS / registry / objects (ENV), std handles (CONSOLE),
   the sandbox state (LATE).
6. Main thread: image-sized stack with 3 guard pages, TEB, CONTEXT { rip = RtlUserThreadStart, rcx = entry, rdx = PEB,
   rsp = StackBase - 0x158 } below the initial rsp; rip = LdrInitializeThunk entered like a called function.

- Exceptions as `KiDispatchException` delivers them: machine frame, EXCEPTION_RECORD, CONTEXT + CONTEXT_EX (+ 64-byte
  aligned XState area at `ctx + 0x5C0` when `XCR0 & ~3 != 0`) on the guest stack, rip = `KiUserExceptionDispatcher`.
  Vectors map to NTSTATUS like Windows (#PF access violation with read / write / execute and address, guard pages
  outside stacks GUARD_PAGE_VIOLATION, #GP access violation at -1, #UD ILLEGAL_INSTRUCTION, #DE divide vs overflow,
  int3 BREAKPOINT, #DB SINGLE_STEP with TF cleared in the dispatched context, #XM the FLOAT_* code of the highest
  unmasked flag, #MF the FLOAT_* code by Windows priority incl. `IE+SF` -> `STATUS_FLOAT_STACK_CHECK`, int 0x2C
  ASSERTION_FAILURE, int 0x2D BREAKPOINT past it, int 0x29 ends the process with STACK_BUFFER_OVERRUN). `NtContinue(Ex)`,
  `NtRaiseException`, `NtGetContextThread`, and `NtSetContextThread` round-trip `CONTEXT.FltSave` and `CONTEXT_XSTATE`
  (compacted and standard layouts, partial masks) so x87 / SSE / AVX / AVX-512 state survives exceptions. Stacks grow
  through the guard pages like the kernel (STATUS_STACK_OVERFLOW once at the end).
- Scheduler: round robin, quantum 100 000 instructions (`--quantum`), waits polled at slice boundaries, idle time
  skipped to the earliest deadline, deadlock detection. Clock: 100 instructions per 100 ns tick (a 1 GHz guest),
  boot at instruction 0, start 2026-01-01 UTC.
- Identity (fixed, deterministic): user `User` with a fixed SID, medium integrity, not elevated, computer
  `DESKTOP-PG01`, 1 processor, 8 GiB, en-US, UTC, profile `C:\Users\User`, the sample on its Desktop.

**System calls.** 216 of the 489 `Nt*` stubs of ntdll 26100 have a handler (`WIN_SYSCALL(NtX)` in any `.cpp` under
`emu/win/`, first registration wins; the bring-up binds its NLS / TLS handlers by name): virtual memory (incl.
partial MEM_RELEASE: the kept parts become reservations of their own), sections and views (copies: no shared memory between views), objects and handles (events, mutants, semaphores, timers 1 / 2,
keyed events, alert-by-thread-id, I/O completion ports, wait completion packets that fire when their object is
signalled, worker factories with real worker threads, directories, symbolic links), threads (NtCreateThreadEx,
suspend / resume / terminate), files over the VFS, the registry, process / thread / system / token information,
time, locale, LUIDs / UUIDs; ETW, apphelp, hot patch, WNF, job stubs. Unknown information classes return
STATUS_INVALID_INFO_CLASS and a note (`PG_EMU_SYS_NOTES=1` echoes notes). Every guest pointer goes through
`win_read / win_write` (fail = ACCESS_VIOLATION), host buffers are capped, and a fuzz test calls every handler with
hostile arguments.

- VFS: in-memory tree, case-insensitive lookup by hashed (parent, name); NT, DOS and `\Device\HarddiskVolumeN`
  paths; `C:\Windows\System32` a read-only view of the DLL folder (listed and read lazily); user profile / temp
  folders; the sample's own file and its `<lang>\<name>.mui` next to its guest path; fixed timestamps; changes logged
  (path, change bits, size, SHA-256, first bytes). Caps: 2 GiB per file, 1 GiB of contents, 1 M nodes.
- Registry: one hive from a text seed (`reg_seed.cpp`, CurrentVersion numbers from the DLL folder's ntdll, user hive
  under the token's SID), sorted subkey enumeration, change log; missing keys NAME_NOT_FOUND at any depth (as the real
  NtOpenKey). No symbolic links, notifications, transactions or security descriptors.
- Console: pipe-mode std handles by default (`GetFileType` = pipe, ConsoleHandle detached: kernelbase and the CRT only
  call NtWriteFile / NtReadFile); `--console` answers ConDrv user-IO messages end to end. Output captured per stream.
- csrss and win32k at the data level: the `\Sessions\1\Windows\SharedSection` with BASE_STATIC_SERVER_DATA, ApiPort
  connects (NtConnectPort and ALPC), CSR calls over NtRequestWaitReplyPort and NtAlpcSendWaitReceivePort (SxS
  activation contexts answered "no manifest"); a read-only win32k shared view with SERVERINFO (ANSI / OEM tables
  from code pages 1252 / 437), an empty handle table and one 1920x1080 96-DPI monitor, so user32's DllMain runs.
  NtUser* / NtGdi* stay unimplemented. KnownDlls is empty (every DLL is mapped from its file). Devices: KsecDD
  (deterministic random stream), CMApi (no devices). Child processes (`NtCreateUserProcess`) are refused.

**Sandbox environment.** Nothing reaches the host. Kernel interfaces too large for the system call level are
answered at the DLL boundary (`WIN_API_STUB(id, "dll", "Export")`: a code hook on the export address, attached when
`win_map_image` maps the DLL, forwarders resolve naturally; Win64 arguments in, rax out, or decline to run the real
code). Per-process state behind `WinBoot.sandbox` (config through `WinProcessOpts.sandbox`): an event log for the run
report, a text pool, a 1 MiB guest heap for stub results.

- Network (ws2_32 / mswsock / dnsapi / iphlpapi / wininet / winhttp / urlmon): the real WSAStartup runs (empty
  Winsock catalog seeded), everything that would reach AFD or the DNS client is stubbed. Each name resolves to its own
  sinkhole address in 192.0.2.0/24 (`--sinkhole` for one address), connects / sends / receives are logged, canned
  replies (`--net-reply SPEC=TEXT;;...`) are served on receive regardless of what was sent, the default TCP reply is a
  tiny HTTP 200; listen is logged and accept fails; UDP/53 queries and ICMP echo are answered; HTTPS is seen in plain
  text; URLDownloadToFile writes into the VFS; overlapped operations complete synchronously.
- user32 / win32k (classes register, windows and dialogs fail, GetMessage = WM_QUIT, FindWindow NULL and logged,
  1920x1080 metrics, the cursor moves with the clock, hooks logged and never fire), message boxes press the default
  button, COM apartments work but activation fails REGDB_E_CLASSNOTREG and is logged, deterministic UuidCreate,
  CreateProcess / ShellExecute refused and logged, remote threads observed, the service control manager keeps
  services created in the run (logged), lsass name lookups (user / SID / privilege names) answered from the identity.
- API trace (`apitrace.*`): one code hook over the user range records every entry into an export of another module
  (sample mode: calls from the sample or from code outside images; all mode: every cross-module call), arguments typed
  from the bundled Win32 / UCRT type libraries (strings only behind const pointers, `sockaddr`, GUIDs, enums,
  floats), return values caught at the return address with the entry stack, stub-answered calls included.
- Run report (`emu-run --report`, text + JSON through one `CmdOut` path): stop reason, network, files and registry
  written, processes / services, threads, COM / windows / hooks / message boxes, exceptions, typed API calls.

**App integration** (results back to analysis, sessions, GUI).

- Resolved indirect call / jump targets: function mode records (site, target) pairs with a per-instruction hook
  and a flow-class cache; the sandbox evaluates each indirect branch operand in a hook over the sample's range only
  (DLLs run at full speed). `tg_resolved_options` turns them into `AnalysisOptions` seeds; `emu_apply_targets` writes
  them as one undo step (`UT_FUNC` for call targets, `UT_DEFINE` code for jump targets, `emu: -> target` comments at
  sites without one; DLL targets named by export).
- Coverage from the decoded-block cache after every run (1 bit per byte of the program image, a block stopped inside
  counts up to rip), shown in listing and graph.
- Dumps: `tg_dump_pe` writes target memory as a PE32+ with ImageBase = the dump address (mapped images keep memory
  layout as file layout; other memory one RWX section; imports not rebuilt), added to the project and opened in a tab.
- Sessions (`api/emu_app.h`): one live target per `CmdCtx` (GUI tab, the GUI's MCP pipe, an MCP server; registry of
  16 inside `api/`, stale when the program is reopened), function mode or the open PE as a sandboxed process stopped
  at `LdrInitializeThunk`; runs block with `busy` set, `emu_app_interrupt` from any thread; snapshots in function mode
  (the Windows personality's tables are not snapshotted yet).
- GUI: Emulator menu + Emulate popup, panels Emulator, Registers, Emu memory, Call stack, Breakpoints, Emu trace (API
  calls, system calls, imports, indirect targets), Emu threads, Snapshots, Console (own windows outside the `Panel`
  enum; the first open docks a column right of the listing); runs on a worker thread; listing / graph follow pc
  (rebased) and mark pc / breakpoints / executed lines. Keys (group Emulator): Shift+F9 emulate, F9 run, F7 step,
  F8 over, Ctrl+F9 out, F4 run to cursor, F12 break, F2 breakpoint, Ctrl+Shift+F9 snapshot, Alt+F9 panels.

**Commands** (§9). One-shot, CLI + MCP (each maps the image afresh, deterministic, no session):

```
emu-call <file> <fn> [--args a,b,...] [--abi win64|sysv] [--stub name=v,...] [--unhooked stop|N] [--max-insns N]
                     [--time-ms N] [--base VA] [--trace [--limit N]]      result, writes, strings, imports, targets
emu-trace <file> <fn> [run options] [--blocks] [--limit N]                instruction / block trace
emu-regions <file> [<fn>] [run options] [--free]                          memory map after setup or a run
emu-run [<exe>] [--args ..] [--stdin ..] [--console] [--dlls dir] [--max-insns N] [--time-ms N] [--quantum N]
        [--trace syscalls|api|api-all] [--trace-limit N] [--itrace FROM:COUNT] [--stop-on-unknown]
        [--report] [--sinkhole a.b.c.d] [--net-reply SPEC=TEXT;;...]    a whole program in the sandbox
```

Arguments: numbers, program names / addresses, `buf:N`, `str:`, `wstr:`, `hex:` (`\,` escapes a comma); stubs
`name=value`, `dll!name=value`, `#ord=value`, or a program function. Session commands (MCP and palette only, a CLI
process ends after one command): `emu_start <fn>`, `emu_start_process [--api sample|all|off]`, `emu_continue`,
`emu_step [--count N]`, `emu_step_over`, `emu_step_out`, `emu_run_to <addr>`, `emu_bp`, `emu_state`, `emu_read`,
`emu_write`, `emu_set_reg`, `emu_snapshot`, `emu_dump`, `emu_apply_targets`, `emu_coverage`, `emu_calls`,
`emu_console`, `emu_close`; addresses are expressions (`rsp+0x20`, `decrypt_str+4`, a target VA). Limits: function
mode 10 M instructions / 10 s / 256 MiB, processes 100 M / 30 s / 1 GiB, time capped at 120 s per run.

**How to extend.**

- Instruction: `u32 op_x(Emu*, const EmuInsn*)` in an `ops_*.cpp`; read with `EMU_RD`, write memory before registers
  (`EMU_WR`) so a fault leaves state unchanged; flags only through the helpers; return `EMU_EX_NEXT` / `EMU_EX_JUMP` /
  `EMU_EX_REPEAT`, `emu_raise` / `emu_trap`; a row in the file's `EMU_OPS_REGISTER` table; a differential form in the
  matching test (`EMU_DIFF_REGISTER`). Feature-gated groups check `emu_cpu_has` at execution time and report the bit
  in the model only when the instructions exist.
- System call: `WIN_SYSCALL(NtX) { ... return WIN_STATUS_...; }`, arguments `win_sys_arg(sc, i)`; `sc->no_result` when
  the handler set rax / rip itself, waits through `win_wait_begin` (deadline + polled function).
- DLL-boundary stub: `WIN_API_STUB(...)` in a `stubs_*.cpp`; report events with `win_sb_event`; the stub fuzz test
  picks it up. Registry content: lines in `reg_seed.cpp`. Process state at creation: a `WIN_PROCESS_SETUP` hook.
- Debugging a run that stops: `emu-run` (stop reason as `module+offset`, unimplemented system calls, notes) →
  `--trace syscalls` (for STATUS_DLL_INIT_FAILED read the calls before `NtRaiseHardError`) → `--trace api` →
  `--itrace FROM:COUNT` → static reading of the DLL (`disasm --func`, `xrefs`) → a CPU suspect as an
  `emu_diff_check` form.

**Bring-up knowledge** (Windows 11 DLLs 10.0.26100, found by running ~60 System32 tools): ntdll 26100's
CsrClientCallServer uses `NtAlpcSendWaitReceivePort` with ALPC_MSGFLG_SYNC_REQUEST, not NtRequestWaitReplyPort;
user32's DllMain copies USERCONNECT.siClient and reads SERVERINFO flags, and CharToOemA / OemToCharA go through
SERVERINFO's code-page tables (+0x564 / +0x664); comctl32's DllMain needs `DISPLAYINFO.pMonitorPrimary`;
bcryptprimitives seeds its PRNG from `\Device\KsecDD`, cfgmgr32 opens `\Device\DeviceApi\CMApi`, mpr reads the
NetworkProvider `ProviderOrder` key; kernelbase opens ConDrv `\Connect` with FILE_CREATE; whoami needs token classes
33 / 34 / 39 (empty claim attributes); GlobalMemoryStatusEx uses system class 182; ProcessTlsInformation on 26100 is
a 16-byte header with 24-byte entries (not phnt's layout); `NtQueryVirtualMemory` class 14 must be NOT_SUPPORTED
(INVALID_INFO_CLASS fails process init). System32 tools that run to a sensible exit: cmd, findstr, sort, reg, tar,
curl, where, whoami (/groups, /all up to claims), xcopy, robocopy, icacls, nslookup, netsh, ping, ipconfig, attrib,
fc, find, choice, expand, help, cipher, compact, klist, clip, takeown, forfiles, w32tm, route print, timeout (console
mode), sc create; COM / WMI / RPC tools, child-process starters and GUI tools stop by design (PLAN.md).

**Order** (source comments cite the steps): (1) CPU core + differential tests + function mode; (2) target model;
(3) Windows process bring-up; (4) sandbox environment; (5) app integration; full x64 ISA (x87, MMX, AVX/AVX2/FMA3/F16C,
AVX-512, AES/VAES/SHA/GFNI/SSE4a, XSAVE/XState) — all built; (6) WHPX, WoW64, Linux — later.

**Later seams.** 32-bit x86: load the SysWOW64 DLLs and trap `Wow64Transition` rather than emulating WoW64. Linux
next (~100 syscalls; static ELF first, dynamic with `ld.so` from a sysroot), UEFI / bare metal by stubbing the boot
services table, macOS last (dyld, Mach traps). Other architectures need a decoder + semantics per architecture or a
dependency (Icicle): discuss then.

### 6.19 Debugger (debugger/) — target model built, backends Later

**Target model** (`src/target/`, built 2026-12-02 with the emulator as its first backends):

- `TgTarget` holds flat tables (processes, threads, modules, breakpoints, last event, state, current pid / tid, run
  defaults); backends fill and refresh them, views read them directly. A backend is a `TgOps` table: read / write
  (debugger access), query (region in `NtQueryVirtualMemory` shape + a label), registers through the emulator's
  `EmuRegDesc` table (a debugger maps the same descriptors onto `CONTEXT`), resume (run or step, optional run-to,
  instruction / time limits, blocks until the next event), interrupt (any thread), bp_arm / bp_disarm, close.
- Generic layer: `tg_run`, `tg_step`, `tg_step_over` (calls and rep string ops; runs to the next instruction in the
  same frame, comparing rsp so recursion doesn't stop early), `tg_step_out`, `tg_run_to` (a `TgResume.until`
  field; a debugger backend uses a temporary breakpoint), `tg_interrupt`, breakpoints (software, hw exec / write /
  read / access with size 1..8, hit counts, temporary), `tg_regions`, registers by name incl. sub-registers.
- Events: STEP, STOPPED (why: run-to, limits, interrupt, unimplemented, unanswered import, ...), BREAKPOINT (data ones
  with address / access), EXCEPTION (NTSTATUS as Windows reports it + vector + address), MODULE_LOAD / UNLOAD,
  THREAD_CREATE / EXIT, PROCESS_EXIT, RETURNED (function mode), ERROR.
- Modules link to a project program (`prog`, `static_base`): `tg_to_static` / `tg_from_static` rebase static views
  onto the running image and back.
- Backends: function mode (`tg_emu.h`: one process / thread / module, recording of imports, indirect targets,
  instruction and block traces) and the sandbox (`tg_sandbox.h`: per-thread registers, process-wide breakpoints and
  run-to as hooks, threads + modules refreshed after every stop, console, system call trace, typed API trace).
- Shared tools: `tg_unwind` (x64 call stacks from `.pdata` / UNWIND_INFO read from target memory: chained entries,
  epilog emulation, machine frames; works for every mapped DLL and modified code), `tg_dump_pe`, `tg_export_at`
  (nearest export of a mapped image: `kernel32!CreateFileW+0x12`).

**Backends still to build** (PLAN.md):

- **Win32 backend**: `CreateProcess(DEBUG_ONLY_THIS_PROCESS)` / `DebugActiveProcess`, `WaitForDebugEventEx`,
  `Get/SetThreadContext` (Wow64 contexts for x86 targets), step / step over / run to cursor, module load events
  map to project programs, exception handling choices.
- **gdb-remote client**: Linux `gdbserver`, QEMU (`-s`, incl. 16-bit firmware), Bochs / VMware gdb stubs —
  covers ELF targets and firmware without platform-specific code.
- The emulator's panels, sessions and MCP tools (§6.18) serve them unchanged; agents may use every debugger action
  through MCP without a GUI confirmation.

### 6.20 Profiling and benchmarks (core/profile*, core/toon*, api/cmds_bench.cpp, api/cmds_digest.cpp)

- **`--profile F`** (every CLI command except `mcp`) samples the process while the command runs. A time-critical thread
  wakes every millisecond (`--profile-hz`), suspends the other threads one by one (`NtGetNextThread`), and walks their
  stacks with its own `.pdata` lookup plus `RtlVirtualUnwind`: while a thread is suspended nothing is allocated and no
  lock taken (the thread may hold the heap's or the loader's). A sample weighs the CPU cycles its thread used since the
  last one, so the report adds up to CPU time and waiting threads cost nothing (samples under 20 us are dropped: that is
  the cost of suspending an idle thread). Symbols, inlined functions and lines come from the PDB next to the exe through
  `dbghelp.dll`, loaded only when the report is written; without a PDB the names are `module+offset`.
- **Build with the `profile` config** (`simpbuild build -c profile`): Release code generation plus `/Z7` and a PDB.
- **Formats**: TOON by default, folded stacks (flamegraph.pl, speedscope) for `F` ending in `.folded`. TOON
  (Token-Oriented Object Notation, github.com/toon-format/spec) is indented `key: value` text with `key[N]{fields}:`
  tables: compact, diffable and easy for an agent to read. Top-level metrics include `wall_ms`, `cpu_ms`, `active_ms`,
  `wait_ms`, `page_faults`, and `peak_ws_mib`. Tables: `phases` (wall ms, CPU ms, active vs wait ms, effective
  concurrency, samples, OS page faults, working-set delta KiB, and distinct 4 KiB code pages `code_kb` for I-cache
  footprint; sub-phases pushed via `ProfScope`), `categories` (`compute`, `mem_bulk`, `heap_alloc`, `sync_wait`,
  `decode` per phase), `counters` (up to 64 named diagnostic counters via `prof_count`), `threads_top` (per-TID active
  vs wait ms), `files` (per-phase top 25 source files), `functions` (top 100 by self time per phase), `inclusive` (top
  100 by total, recursion counted once), `callers` (hot function + direct caller), `lines` (per-phase top 60), and
  `tree`, the flame graph in preorder (`depth,total_ms,self_ms,name`; nodes under 0.2 % left out).
- **`bench <files>`** opens each binary without its database, runs `--ops "cmd;cmd"` (default: the pseudo-C, listing and
  JSON exports) and prints wall and CPU ms per operation, best of `--repeat`. `--output F` writes a TOON result with a
  hash of every output; `--baseline F` prints the speedup and marks operations whose output changed. With `--profile`
  each operation is a phase.
- **`analysis-digest`** (`CMD_MCP_HIDDEN`, `db/an_cache.h:an_cache_digest`) prints a per-table record count and 64-bit
  hash for every non-inline `Analysis` table (timings omitted, padding zeroed), for identical-output checks via
  `bench <files> --ops analysis-digest`.

### 6.21 Debug crash reports (`zc/crash.h`, libzcomms; settings in `core/pg_runtime.*`)

- **Automatic in Debug builds** (`PG_CRASH_REPORT=1` via `config debug` in `simpbuild.sb`;
  Release builds compile `crash_breadcrumb` / `crash_context_set` to no-ops and do not install handlers).
- **Hooks**: `SetUnhandledExceptionFilter` (SEH segfaults, stack overflow, illegal insn, divide by zero, ...),
  `SIGABRT`, `_set_invalid_parameter_handler`, `_set_purecall_handler`, and in `_DEBUG` both `_CrtSetReportHook2` and
  `_CrtSetReportHookW2` plus `_set_error_mode(_OUT_TO_STDERR)` when no debugger is attached so assertions write a
  crash report instead of hanging on a CRT modal. Under a debugger, SEH returns `EXCEPTION_CONTINUE_SEARCH` and CRT
  hooks defer to the debugger.
- **Reliability**: `crash_init()` preloads `dbghelp.dll`, reserves 32 KiB stack guarantee (`SetThreadStackGuarantee`),
  and starts a dormant writer thread with a 256 KiB stack (`crash-writer`). On a crash, the faulting thread signals
  the writer thread and waits; all text formatting uses a static 16 KiB `WriteFile` buffer (no heap allocation),
  `.pdata` + `RtlVirtualUnwind` walks stacks lock-free (recovering callers even on `RIP=0` null-call faults and
  summarizing deep stack-overflow recursion with top + bottom frames), and `DbgHelp` symbolization + Zydis disassembly
  at `RIP` + `MiniDumpWriteDump` run inside SEH guards.
- **Contents**: timestamp, app/PID/uptime/command line/memory + RAM budget, exception code + fault access + `VirtualQuery`
  page info + MSVC/Win32 debug sentinel annotations (`0xCC`/`0xCD`/`0xDD`/`0xFD`/`0xFEEE`), lock-free runtime context
  slots and 64-entry breadcrumb ring buffer, symbolized crashing-thread stack (with inlines and repo-relative `file:line`),
  Zydis disassembly at `RIP`, registers, top 16 stack qwords, symbolized stacks of all other threads (with `SetThreadDescription`
  names for `ui-main`, `analysis-worker`, `session-reaper`, `decomp-worker-*`, `find-scanner`, `job-worker`, etc.),
  loaded modules, and an accompanying `.dmp` minidump.
- **Output location**: `PEREGRINE_CRASH_DIR` if set, else `<exe_dir>\crashes\` (e.g. `build\sb-debug\crashes\`), else
  `%LOCALAPPDATA%\peregrine\crashes\`, else `%TEMP%\peregrine-crashes\`. Writes timestamped
  `crash-YYYYMMDD-HHMMSS-<app>-pid<pid>.txt` (+ `.dmp`) and updates `latest.txt` in the same folder. Interactive GUI
  crashes show a `MessageBoxW` with the saved path (suppressed for `--keys` scripted runs, debuggers, and
  `PEREGRINE_NO_CRASH_DIALOG=1`).

## 7. Performance targets (dev laptop: Ryzen 7 250, 8C/16T, NVMe)

| Item | Target |
|---|---|
| Load + full auto-analysis, ntdll.dll (~2.5 MB) | < 1 s |
| Same, 50 MB exe | < 10 s |
| Reopen a saved .pgdb | < 200 ms (map, no parse) — met: ntdll 14 ms, shell32 42 ms in process (§14) |
| Listing scroll / jump anywhere | one frame, independent of binary size |
| Decompile a 1 000-instruction function | < 50 ms |
| Load + analyse a 20 MB stripped ELF / Mach-O | < 3 s |
| Load a full PDB / DWARF for a 50 MB binary | < 2 s (parallel over modules / CUs) |
| Signature matching, 50 k functions × 100 k signatures | < 1 s |
| Diff two versions of a 10 MB binary | < 5 s |
| Memory for analysis tables | < 10 × input size |
| Idle GUI | ~0 % CPU (sleeps until input / analysis progress) |

## 8. Milestones

Status as of 2026-12-01 (consolidated after all M2–M12 branches were merged into `dev`; checked against the code).
Order (decided 2026-12-01): one format excellent end to end (PE: database, MCP, PDB, types, decompiler) before
widening to other formats; formats before breadth and diffing; scripting, emulator and debugger after M12 (§1.3).
Parity scope per area: §1.1. Numbers for every milestone: §14. Open items per milestone: [PLAN.md](PLAN.md).

- **M0 — Repo + toolchain** — *done*. CMake / presets, vendored Zydis + ImGui docking + Inter, core types / arena /
  file mapping, PE basics, Zydis wrapper, first CLI and GUI shell.
- **M1 — Analysis core** — *done*. Full PE loader (relocs, `.pdata` + chained unwind, TLS, load config, RSDS,
  delay imports), byte map, recursive descent in rounds until the noreturn set is stable, functions / blocks /
  edges, thunks, xrefs, strings; `peregrine-tests` with PDB-based accuracy and mutation fuzzing. Fork / join jobs for
  independent passes (now `zc/jobs.h` in libzcomms).
- **M2 — GUI core** — *done*. Theme (`app/theme.*`), line-index listing (`app/listing.*`), highlight of all uses,
  hover previews, hex view, overview bar + entropy, Summary (triage, PE extras), several files (one `Session` per
  tab), up to 4 listings, docking layout + ini, recent files, drag & drop, status bar. Later waves: Search panel,
  patching (assemble, NOP, branch inversion, hex editing, patched-file export), export / symbol import, Open as
  dialog, Members panel (containers, UEFI, fat slices), Memory map panel (edits saved as `UT_MEMMAP` ops), Symbols
  tree, Decompiler / IL / Types / Stack frame panels (decompiler statements synced with the listing both ways,
  per-statement comments, `N` / `M` on variables / constants), Project panel (`app/project_ui.cpp`), Diff window.
- **M3 — Database, annotations, MCP** — *done*. String pool, hash map, JSON; user tables + grouped undo / redo log
  with source GUI / CLI / agent; `.pgdb` (header + directory + POD blobs, atomic save) including the cached
  auto-analysis in `<file>.pgcache` (`db/an_cache.*`: reopen adopts it when the inputs match, §6.3, §14) and a
  stamp on the cached type tables; names / labels / comments /
  bookmarks / tags, define code / data / string / undefine, create / delete function, re-analysis that keeps user
  edits; command table (`CMD_REGISTER`) driving CLI, MCP and the GUI palette; `--json`; golden CLI outputs; MCP stdio
  server (2025-11-25, negotiated down to 2024-11-05) and the GUI's named-pipe host + `mcp --attach`; GUI wiring
  (keys `N` `;` `:` `Ctrl+D` `Ctrl+Z/Y` `C/D/A/U/P`, palette, bookmarks, symbol tree).
- **M4 — Windows analysis depth** — *done*. Switch tables (operand-level backward slice, all MSVC / clang forms),
  indirect jump classification, x86 SEH3 / SEH4 + C++ FuncInfo, x64 C scope tables + FH3 / FH4, funclets, MSVC RTTI /
  vtables / hierarchy, gap analysis, stack frames (`analysis/{switch,eh,rtti,gaps,frames,depth}.cpp`); own MSF / PDB
  reader (`dbg/pdb/`: symbols, types → `types/`, lines, inlinees; local symbol paths) feeding names, seeds, noreturn
  and decompiler variables; own MSVC / Itanium / Rust demanglers (`demangle/`, used for `Symbol.display`); PE extras
  (resources, Rich, overlay, Authenticode, CLR, TE) shown in Summary.
- **M5 — Graphs** — *done*. Layered layout + orthogonal routing (`graph/layout.*`), call graph + proximity graph,
  Graph / Call graph / Calls panels on user names and listing tokens, node dragging, saved view per function per
  session; commands `cfg`, `callgraph`, `callers`, `callees`, `proximity` (text / JSON / DOT).
- **M6 — Types** — *done*. Type table + per-ABI layout, own preprocessor + C declaration parser, `.pgtypes`
  archives, bundled libraries (Win32 SDK, UCRT, POSIX, UEFI, macOS libSystem subset) from `tools/mktypelib`, PDB /
  DWARF types converted into the program's table (owned by the database), import / function prototypes by name,
  applied data types, equates; GUI typed listing lines + field expansion, `Y` / `*` / `M`, Types panel with struct
  editor, Stack frame panel; commands `types`, `type`, `proto`, `set_proto`, `define_type`, `parse_header`,
  `apply_type`, `data`, `equates`, `set_equate`, `typelib_export`.
- **M7 — IR + Decompiler I** — *done*. ABI rows (`arch/abi.*`), PIR lift / SSA / optimisation / idioms / call
  arguments / VSA (`ir/`), C token emitter (`decomp/`), three IL views, commands `decompile` / `il`; syscalls,
  crypto constants and overlapping instructions as analysis passes (`analysis/{syscalls,crypto,overlaps}.cpp`),
  equate names for constants.
- **M8 — Decompiler II** — *done* (leftovers in PLAN.md). Structuring (if / else, `&&` / `||` chains, loops with break / continue,
  switch), prototype-typed variables, interprocedural parameter / return types, struct proposals, C++ virtual calls,
  ObjC sends, `try` / `__except` / `__finally` / `catch` regions from SEH / FuncInfo / LSDA, copy coalescing,
  a statement tree with readability passes (declarations where used, `for` loops, ternaries, `else if`, guard
  clauses, compound assignments, `p[i]`, `'c'`, fewer gotos, dead stores; each a `DecompFold` option) and function
  inlining (auto: thunks / wrappers / getters; small; manual per call / function via `UT_INLINE`, `I` / `Shift+I`,
  `set_inline`), options in the CLI / MCP (`decompile --decls --inline --fold --no-fold`) and the GUI (Options menu,
  ini),
  variable renames (`rename_var`, UT_VARNAME, GUI hook), source lines from PDB / DWARF / Go, equate names per
  operand (`const_name`), a line map (`DecompOut.lines`: token run + instruction range per output line, JSON
  `"lines"`), MSVC x64 catch / `__finally` funclets (<= 400 instructions, one level) decompiled and inlined into
  their handler blocks, a per-session type cache in the GUI. Then two rounds on a real binary (deadlock.exe, §12 /
  §14): block order, compare-tree switches, goto passes, flags, partial registers, call boundaries, types.
- **M9 — ELF + objects** — *done*. ELF loader (`fmt/elf*.cpp`), COFF `.obj` / bigobj / import objects, `ar`
  archives (GNU / BSD / MSVC / thin) with the GUI Members panel, x86 PIC base tracking, immediate-address xrefs,
  DWARF 2–5 reader + CFI + separate debug files + Go pclntab wired into program symbols and seeds, Itanium RTTI and
  LSDA, Linux syscalls, glibc / POSIX types.
- **M10 — Mach-O + raw / firmware** — *done*. Mach-O (fat, fixups incl. chained, exports trie, function starts,
  unwind, ObjC2 + ObjC1 classes / methods / ivars, `objc_msgSend`, dSYM by UUID, dyld shared cache incl. split
  caches + slide info v2), libSystem types; raw loader + Open as dialog, x86-16 real mode with CS tracking, memory
  map editor, base-address guess, Intel HEX / S-record, MBR / option ROM, UEFI volumes / FFS / capsules + GUID
  database, zip / fat / `ar` containers in the Members panel.
- **M11 — Breadth** — *done*. Library signatures (`sig/`, `.pgsig`, generator, matcher pass, bundled MSVC CRT + STL
  sets for x64 / x86), search (bytes with masks, text, regex, scalars, instruction patterns, names), assembler +
  patching (database `UT_PATCH`, applied by GUI / CLI / MCP) + patched-file export, exports (listing, JSON,
  BinExport2, C header, pseudo-C), symbol-map import, cross-program navigation in projects (`db/workspace.*`, §6.15;
  GUI Project panel).
- **M12 — Diffing** — *done*. Function features + matching rounds, block / instruction diff, annotation porting,
  MinHash-LSH corpus, op-log export / import / merge (`diff/`), Diff window in the GUI, commands `diff`,
  `diff_function`, `port_annotations`, `corpus`, `oplog`.

Managed / bytecode / packaged formats ([MANAGED.md](MANAGED.md) §4; status as of 2026-12-02, merged into
`dev`):

- **M13 — Managed foundations** — *done*. ISA table (`fmt/vm/isa.*`, x86 rows wrap Zydis) + `IsaRange` + `Func.isa`,
  bytecode pass merged after the x86 pipeline (`analysis/vm_pass.cpp`), module tables (`fmt/vm/module.*`) mapped to
  symbols / imports (`.extern` slots) / classes / strings, flat + bundle layouts with long segment names and a layout
  stamp in `.pgdb`, container registry (`CT_REGISTER`) with payload probing, `!` member paths, depth 8 and one
  decompression budget, whole-file containers as data images, manifest / table / resource providers (`fmt/mf.*`),
  rows `extract`, `manifest`, `metadata`, `resources`, `members`; Members tree, Manifest and Metadata panels; own
  bzip2, LZX + MSZIP, Brotli decoders and BCrypt wrappers (`core/`).
- **M14 — .NET** — *done*. ECMA-335 + portable-PDB metadata, CIL in ildasm syntax, P/Invoke imports, resources,
  single-file bundles, ReadyToRun bodies + prototypes (`fmt/dotnet/`).
- **M15 — Wrappers and installers** — *done*. PyInstaller (incl. `--key`), PYZ, py2exe, cx_Freeze, Nuitka 4.x,
  PyOxidizer, zipapp (`fmt/python/wrap*`); NSIS, Inno 5.5.7–6.0 / 6.7, MSI / MSM / MSP / MST / CAB / MSIX
  (`fmt/installer/`); Node SEA, pkg, nexe, Bun, Deno 2, asar, PAR, OCRA(N) (`fmt/wrap/`); jar exe wrappers.
- **M16 — Java family** — *done*. Class / jar / module-info + JVM (`fmt/java/`); dex 035–041, apk / xapk / apks,
  AXML, arsc, signing blocks + Dalvik (`fmt/vm/dex*`, `fmt/android/`), `xml` row.
- **M17 — Wasm + Python bytecode** — *done*. Wasm module + all proposals' opcodes + DWARF + linear-memory segment
  (`fmt/vm/wasm*`); marshal + `dis`-exact disassembly for 2.7 / 3.0–3.14 (`fmt/python/pyc*`).
- **M18 — Native runtimes** — *done* (GraalVM partial). IL2CPP metadata 24–39 (`fmt/il2cpp/`, `il2cpp` row,
  `--metadata`); NativeAOT MethodTables / strings / stack-trace names / helper signatures and GraalVM hubs /
  strings (`analysis/nativeaot.*`, `graalvm.*`, `runtime` row). Stripped GraalVM images: no method names.
- **T4 (group A)** — *done* for CFG + decompilation: `EDGE_EH` in flow graphs; Wasm, CIL, Dalvik, JVM front ends
  (`ir/vl_*.cpp`) with object-model PIR ops and managed member syntax in the emitter. Javac / d8 idioms, wasm EH
  arms and group B runtime idioms are open ([PLAN.md](PLAN.md)).
- **Hardening** — fuzz harness with watchdog / commit cap / replay, 55 more targets, bomb tests, `--corpus` mode,
  sampling profiler (`tests/test_hd_*.cpp`); fixes in zip, PE resources / `SizeOfImage`, dex, Inno, inflate.

- **Emulator sandbox** — *done* (2026-12-02, steps 1–5 of §6.18; leftovers in PLAN.md). x86-64 interpreter on Zydis
  (integer, BMI, control flow, string ops, SSE–SSE4.2, x87 loads / stores) verified against the host CPU, function
  mode, target model with function-mode and sandbox backends (§6.19), Windows bring-up on the real System32 DLLs from
  `LdrInitializeThunk` to exit, 216 `Nt*` system calls, VFS / registry / console, csrss / win32k data stand-ins,
  DLL-boundary stubs (fake network, user32, COM, processes, services, lsass names), typed API trace, run report,
  deterministic clock and scheduler; app integration (sessions, debugger-style panels, coverage overlay, resolved
  targets into the database, dumps as programs, snapshots); commands `emu-call`, `emu-trace`, `emu-regions`, `emu-run`
  and the `emu_*` session tools.
- **Later**: scripting + plugins, debugger backends (Win32, gdb-remote), network symbol lookups, emulator step 6
  (WHPX, AVX / x87 arithmetic, WoW64, Linux) ([PLAN.md](PLAN.md)).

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
`history`. Rows register at static init; `simpbuild.sb` links `peregrine_core` with `/WHOLEARCHIVE` so rows in
otherwise unreferenced objects are kept. Golden outputs (`tests/test_api.cpp`, `tests/golden/`) pin the text of
the main commands; new rows can add a `GOLDEN[]` line.

Rows added by the managed formats ([MANAGED.md](MANAGED.md) §2.7), CLI name (MCP name):

| Row | What |
|---|---|
| `members` (`list_members`) | Members of a container / installer / wrapper, nested with `--member a!b`, payloads of native programs |
| `extract` (`extract_members`) | Write members to disk: `--member` or `--all`, `--out` required on every front end (`CMD_WRITES`), paths sanitized, budgeted |
| `manifest` | `MfDoc` of every applying provider (module, .NET, Java, Android, Python, NSIS, Inno, MSI, Node, ...) |
| `metadata` | Raw tables (`--table T`, `--filter S`, paged): static column descriptors or file-defined tables (MSI) |
| `resources` (`list_resources`) | PE / module / .NET `.resources` / arsc / jar / MSI resources |
| `xml` (`android_xml`) | Android binary XML as text (`--member`, `--tree`) |
| `il2cpp` (`il2cpp_info`) | IL2CPP summary, images / classes / methods / strings / usages |
| `runtime` (`runtime_metadata`) | NativeAOT / GraalVM sections, types, strings, methods |

Rows that brought the GUI-only features to the table (2026-12-05):

| Row | What |
|---|---|
| `memmap` | Memory map editor: `add` / `file` / `split` / `rebase` / `flags` / `rename` / `remove` checked against the current segments, then recorded as undoable `UT_MEMMAP` specs; `list`. Segments by name, a VA inside or a symbol; `--perms rwx`; file paths made absolute, UNC / device paths rejected |
| `changes` (`list_changes`) | Patch history (`db->vcs`): one row per change, or one change's bytes, allocation, relocations and C sources (`--id`) |
| `change` | Enable / disable / remove / revert_all / output path of the patch history (not undoable: the history is outside the undo log, as in the Changes panel) |
| `recompile-source` (`recompile_source`) | The editable C of a function (an existing recompile's edited C, else the prepared decompiler output) and the compilers found |
| `recompile` (`recompile_function`) | Edited C via clang / MSVC / gcc / vendored tcc (`--dry-run`: compile, link and disassemble only); recorded like the Edit function panel (`export/patch_history.h` `recompile_commit`, shared with the GUI). Compiler defaults: `CmdCtx.compiler_*` (the GUI's Settings) |
| `search-decomp` (`search_decomp`) | Substring / regex over the decompiled C of every function (or `--function`, `--filter`); hits per function with line, line VA, clipped text. Pages by function index at `limit`, the output cap or `--time-ms` (20 s); the first page uses the parallel decompiler (`decomp_par_*`) |
| `gui_state` / `gui_goto` / `gui_tab` | GUI attach only (§6.9) |

`export_patched` writes the patch history too (trampolines, the grown `.pgpatch` / `.pgdata` area, PE relocations;
`export/patch_history.h` `patch_export_binary`, shared with the GUI's Save); without an output it writes to the
history's output path. `list_segments` prints entropy (bits per byte over each segment's file bytes, `fmt/entropy.h`,
shared with the listing's overview).

Existing rows dispatch on the ISA and module tables (`funcs`, `disasm`, `xrefs`, `strings`, `imports`, `classes`,
`cfg` with EH edges, `decompile`); `info` gains isa / module / contains / il2cpp / nativeaot / graalvm lines. Load
options `--member <path>` and `--metadata <global-metadata.dat>` (also `open_binary` arguments).
**Emulator rows** (§6.18, group `CG_CODE`): `src/api/cmds_emu.cpp` (`emu_call` / `emu-call`, `emu_trace`,
`emu_regions`: stateless, map + run per call, shared run options `EMU_RUN_ARGS` from `emu_args.h`),
`cmds_emu_run.cpp` (`emu_run`: a whole program in the sandbox; `--report` output in `cmds_emu_report.cpp`),
`cmds_emu_app.cpp` (19 session rows `emu_start` ... `emu_close`, `CMD_CLI_HIDDEN`: MCP and palette only, since a CLI
process ends after one command; the session lives in `emu_app.cpp`'s registry keyed by `CmdCtx`). MCP names use
underscores, CLI names hyphens; `cmd_find` accepts both.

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
  references, rows and all. `peregrine_core` is linked with `/WHOLEARCHIVE` (`simpbuild.sb`).
- Named pipes opened without `FILE_FLAG_OVERLAPPED` serialize I/O per handle: a blocking `ReadFile` on one thread
  stalls a `WriteFile` on another. The `--attach` bridge uses overlapped I/O; the host reads then writes on one
  thread. Between two pipe instances a connecting client sees `ERROR_FILE_NOT_FOUND` (retry), and
  `CancelSynchronousIo` issued while the thread is not inside a read is lost (retry until the thread exits).
- lld embeds the absolute PDB path in the RSDS record: `.rdata` sizes, string lists and the timestamp then differ
  per checkout. Fixtures link with `/PDBALTPATH:%_PDB%` (file name only) so golden outputs match in every worktree;
  the PDB GUID still differs per build directory (golden tests drop the `pdb` / `timestamp` / `size` lines).
- Git checks text out with CRLF here (`core.autocrlf=true`): golden files are compared with `\r` removed, and
  binary test vectors that look like text (stored zlib) are marked binary in `tests/data/.gitattributes`.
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
- Name clashes between headers: `CallConv` (types/types.h vs arch/abi.h) and `TK_*` (types/types.h vs
  decomp/decomp.h) keep those headers out of one translation unit; the decompiler bridge goes through
  `db/db_proto.h` (plain data). Same-named .cpp-local types break silently: ODR rule in §12.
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
- **Parallel runs** (`tests/test_parallel.cpp`): each test in a process of its own (`--run-test <index>`), `-j N` at a
  time (default: half the processors, at most 8), output in table order, then the slowest and the failed tests. A test
  process that ends without reporting its result (crash, hang watchdog, `exit`) is one failed test. `-j 1`, `-v`
  without `-j`, a single selected test and a debugger run in-process. So a test must not depend on an earlier one,
  files it writes need the process id or a name no other test uses, and timing limits must tolerate a busy machine.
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
  recompile-and-run equivalence for leaf functions, and emulator-vs-native checks of decompiled code (not yet).
- **Emulator differential tests** (`tests/emu_diff.*`): each registered form (`EMU_DIFF_REGISTER` tables in
  `test_emu_{diff,alu,flow,sse,mmx,x87,crypto,state,avx_mov,avx_int,avx_perm,avx_fp*}.cpp`, 3 915 forms) runs natively
  in an RWX stub and in the emulator from the same random state (GPRs with edge values, RFLAGS, full host-width
  `xmm`/`ymm`/`zmm` 0–31 with float specials, `k0–7`, MXCSR masks / rounding, x87 state when `ED_X87`), memory
  operands aimed into two data pages before a guard page (sometimes straddling them, plus VSIB gather/scatter indices);
  registers, vector/opmask state (including on fault paths via `OFF_FSTORE` for restartable gathers/scatters), flags
  (minus the form's undefined mask), memory and fault kind / address are compared. Flags: `ED_SMALL_RCX`, `ED_DF`,
  `ED_FLOAT`, `ED_MXCSR(_EXC)`, `ED_ALIGN` / `ED_ALIGN16`, `ED_X87`, `ED_OWN_UNDEF`, `ED_CROSS`, `ED_RWX`,
  `ED_NO_FAULTS`. `emu_diff_snippet` compares multi-instruction snippets with labels and branches. A state that
  mismatches is replayed, and is reported only if all 3 attempts mismatch: a context switch inside the stub can change
  the host's result (AMD keeps the x87 FIP / FDP / FOP across XSAVE only with an exception pending, so a preempted
  snippet's fnstenv / fnsave stores zero pointers, ~15 % of x87 snippet runs failed). Every run does 64
  states per form; long modes `--emu-diff N [seed] [filter]` (registered forms), `--emu-fuzz N [seed]` (~190 generated
  templates with random registers, addressing forms, immediates and prefix mutations, filtered so the host never
  touches its own memory) and `--emu-coverage [dir]` (unhandled mnemonics in the analysed System32 DLLs).
  `PG_EMU_REPLAY=N` replays every distinct encoding the real DLLs executed against the host. Fixed-form handlers are
  compared with the generic ones on random programs (`Emu.no_fast_paths`).
- **Emulator lockstep** (`tests/emu_lockstep*`, contract in `emu_lockstep.h`): a real process is single-stepped
  (TF) on its main thread by a small Win32 debugger; before every host step the emulator's raw core gets the host's
  registers (including `CONTEXT_XSTATE` for `ymm`/`zmm`/`k0–7` via `InitializeContext2`) and runs the same instruction
  (one rep iteration = one step on both sides), memory being a cache of the live process (pages fetched on first use
  with the host's protection, the instruction's bytes and every operand byte refreshed before each step, XSAVE size
  derived from leaf `0xD`, other threads suspended for steps touching non-stack memory). Compared: GPRs, rip, RFLAGS
  minus TF / RF / the instruction's undefined flags, full host-width `xmm`/`ymm`/`zmm` 0–31, `k0–7`, MXCSR, x87
  control / status / tags / ST, the memory written (emulator write hook + operand ranges), faults (kind + address) and
  traps. Sync points take the host's results: syscall, cpuid / xgetbv (rewritten to the emulator's CPUID model so
  programs take its code paths; `--host-cpuid` keeps the host's), rdtsc / rdrand family, KUSER_SHARED_DATA clock reads,
  the TEB lock-owner slots, exception dispatch.
  `free_run` carries the emulator's own registers between steps. Tests run the emulator fixtures in bounded
  segments with **0 mismatches and 0 unimplemented instructions** required, plus planted GPR / memory / flags / XState
  differences that must be reported;
  `peregrine-tests --emu-lockstep <exe|fixture> [args] [--count N] [--from initbp|entry|<va>] [--free]
  [--host-cpuid]` for long runs (§14).
- **Emulator fixtures**: `emu_func.c` (function mode, x64 `/O2` + `/Od`, `/GS-`: decryption, jump table, function
  pointers, CRC-32, recursion, imports); dummy Windows programs run from `LdrInitializeThunk` to exit with exact
  expected stdout / exit code / VFS effects: `emu_nocrt`, `emu_hello` (+ `/MD`), `emu_sys_{nocrt,hello,files}`
  (`tests/emu_win_expect.h`), `emu_threads`, `emu_tpool`, `emu_cppeh`, `emu_behave`, `emu_net`, `emu_inet`, `emu_sched`
  (`tools/build_fixtures.ps1`). Host System32 tools (cmd, findstr,
  sort, reg, tar, curl, ping, nslookup, hostname, sc) are checked by stable output prefixes and exit codes; tests that
  need the host's ntdll skip when it is missing. Hostile input: system call and stub argument fuzz, mutated samples
  (`PG_EMU_FUZZ=N`, `PG_EMU_STUB_FUZZ=N`), random guest memory for the unwinder / dumper. Determinism: two runs hash
  identically (stdout, clock, API calls, events).
- Other formats (M9+): the same fixture sources built as ELF32 / ELF64 (`ld.lld`), Mach-O x86-64 (`ld64.lld`),
  `.obj` / `.lib` / `.o` / `.a` (`llvm-ar`), fat binaries (`llvm-lipo`) and raw images (`llvm-objcopy -O binary`,
  Intel HEX). Ground truth from DWARF (`llvm-dwarfdump`) and symbols (`llvm-nm`) until our own readers can be
  cross-checked against them. All loaders join the fuzz run.
- PDB / DWARF readers: cross-checked against `llvm-pdbutil` / `llvm-dwarfdump` output on the fixtures and on
  system PDBs; diffing: /O2 vs /Od and two compiler
  versions of the same fixture.
- Managed formats ([MANAGED.md](MANAGED.md) §5): committed fixtures in `tests/fixtures/managed/` (offline
  generators `tools/gen_managed_fixtures.ps1`, `tools/gen_managed_fixtures_b.ps1`, run through the main checkout's
  `tools/toolchains.ps1`; `-Only <kinds>`, `-Toolchains <path>` from a worktree), build-built `dotnet_*` / `wasm_*` /
  `il2fx_*`; large samples in `%PEREGRINE_CORPUS%` (tests skip with a note). Helpers `corpus_path`,
  `mgfx_path` / `mgfx_corpus_path`, `mfb_fixture_path`.
- Fuzz harness options: `FUZZ_TARGET` / `FUZZ_TARGET_LONG` (corpus-seeded, long runs only), `--only a,-b`,
  `--hang-ms`, `--alloc-mib`, `--mem-mib` (job-object commit cap), `--keep-current`, `--fuzz-list`,
  `--fuzz-replay <target> <file>` (exception code, address, callers); saved inputs `fuzz_{crash,hang,alloc,slow}_*`.
  `--corpus [--only S] [tsv]` loads, analyses, formats, builds every manifest / table / resource and extracts every
  member of each corpus file. `HD_PROFILE=<file>` samples the runner (symbolize with `tools/hd_prof.py`).
- ASan / libFuzzer harnesses: `powershell -ExecutionPolicy Bypass -File tools/build_fuzz.ps1` builds into `build/sb-fuzz/`
  (copies `clang_rt.asan_dynamic-x86_64.dll` next to the fuzzers). For ASan on `peregrine-tests`, build with
  `-O1 -Z7 -fsanitize=address` and run `--fuzz N S --only "-.exe,-.dll,-Hd corpus" --keep-current --mem-mib 0 --alloc-mib 0`.
  Run the debug suite too for new parsers: its stack / heap checks caught bugs the release run missed.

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
  and get an area prefix when a short name is taken (`DcTok` decompiler, `LsTok` / `LsLine` listing, `PpTok`
  preprocessor, `MetaLabel` analysis labels, `AbiCc` ABI rows vs `CallConv` declared conventions, `PirOpFlags`,
  `DbOpFlags`, `ExportCallEdge`, `KeyScope` / `SearchScope`). Same-named types in two files let the linker merge
  their inline / template code (`Vec<T>` / `arena_push_array<T>` of different sizes: heap corruption on Go
  binaries, garbled decompiler tokens). `tests/test_odr.cpp` scans src/, tools/, tests/ for namespace-scope
  duplicates; CLAUDE.md states the rule.
- 2026-12-01 — **Value-set analysis** = bounds from dominating conditional branches + evaluation of the target
  expression per index (tables read from non-writable image memory, ≤ 1024 cases). Results are exported per
  function (`DecompOut.indirect`), not yet fed back into the analysis.
- 2026-12-01 — Byte patches are a user table (`UT_PATCH`: one record per byte, v0 new, v1 the file's original;
  `db_patch_bytes` / `db_revert_patch` are one undo step each). The GUI writes them into its image copy and re-runs
  the analysis whenever the table changes (also after undo or an agent edit); exports build a `PatchSet` from the
  records. `.pgdb` files without the table load as before; old readers skip it.
- 2026-12-01 — GUI hotkey scopes are `KeyScope` / `KS_*` (search/ has `SearchScope` with `SCOPE_*`).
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
- 2026-12-01 — **Listing C mode** (`app/clisting_view.cpp`, Ctrl+F5 / the listing toolbar): per session a document of
  every function in address order, 2 header lines + body lines each; bodies start as estimates (3 + insns / 3) and
  become the real line count when the text arrives. Positions (cursor, top) are (function, line in it), so a changed
  count above the view never moves it; the prefix of line starts is rebuilt when counts change (O(functions)). The
  visible functions (+ the next) are requested from the Decompiler panel's worker (`decomp_ui_request`, a background
  queue replaced every frame, behind the panel's own job, C only: no IL); results come back through `decomp_ui_take`
  and the 384 most recently used texts are kept per session (an evicted function keeps its height). Results are
  current while `decomp_ui_key` (types + stack variables + renames + equates) is unchanged; stale texts stay on
  screen until replaced. `Nav.cursor` follows the C cursor (line `lo`, else the function start) and the C cursor
  follows `Nav.cursor` when anything else moved it, so go to / back / forward / xrefs and switching modes keep the
  position. shell32 (32 k functions, 651 k lines): toggling and paging stay at about 1 ms per frame.
- 2026-12-02 — **Find bar in the listing** (Ctrl+F; `app/find_ui.cpp`, search `app/find.*`, matching `app/find_text.*`).
  Before, Ctrl+F in the listing focused the Functions filter.
  - It searches the text the listing shows (`listing_format` with the bytes column on), so anything visible can be
    typed. Matching is on a canonical form (whitespace only between words, case folded), since column padding isn't
    something one types. Hex bytes also match the image (past the bytes a line shows, across items), long strings their
    full text, `0x...` the address column. An exact address / name is offered on top of the list.
  - One scan thread, ~1.5 ms slices under the database lock: formatting and the project name hooks use shared state,
    so it can't run on several threads, and the lock makes edits safe. SRW locks are unfair: `ui_db_lock_bg` stays away
    while the UI thread waits. Typing on after a finished search filters its hits; an edit rescans behind the old hits.
  - The C toggle (in the settings) searches the C of all functions instead: up to 6 threads (half the processors), each
    with its own `Decompiler` and `DecompTypeCache` (neither is shared between threads), nearest to the cursor first.
    Only the text, a token kind per byte (for the list's colors), its line addresses and the addresses it names are
    kept (1 GiB at most), per analysis. After a rename
    or comment only the functions that mention it are redone; type edits redo everything.
  - Because each thread infers types on its own, a C line may differ from the one the C listing shows; going to a match
    looks for the same text near the same line, else the statement's address.
  - The decompiler callbacks' buffers are per thread now, and parameter names live in an arena as long as the
    Decompiler (they were dropped once 16 KB were used).
- 2026-12-02 — Listings open as C by default (`ListingC` in the settings): what the user last picked with the toolbar or
  Ctrl+F5, for every listing opened after. Switches the find bar makes to show a match don't count.
- 2026-12-02 — Imports in C read as in the listing: C++ ones demangled (`CMiniDumpComment::AppendComment(a3, ...)`, was
  the mangled `?AppendComment@...`), and `mov reg, [__imp_X]` ... `call reg` in one block is a call of X (name and
  prototype; compilers keep an import called twice in a register).
- 2026-12-02 — Hover previews follow C mode (`clisting_preview`): while the hovered listing (for other panels: the
  active one) is in C mode, a target inside a function shows its C, from the signature or around the statement, taken
  from the C document's texts. A missing one goes to the front of the worker's queue ("decompiling..." until then).
  Data and functions that fail to decompile keep the disassembly preview.
- 2026-12-01 — **C mode is the listing with functions swapped for C** (replaces the estimates above): the listing is
  cut into blocks — per function its header lines up to the next function (or its end), and the runs between
  (padding, data) — re-cut when the listing is recounted. A function block shows its disassembly lines (drawn by the
  listing's own code) until its text arrives, then the header + C; failed decompiles stay assembly. Positions are
  (block, line); when the cursor's block switches between assembly and C it is remapped by address keeping its
  screen row (the top line likewise), re-cuts remap both by address. Assembly-line edits (rename, comments,
  equates, patches) fall through to the disassembly's commands on `Nav.cursor` / `Nav.token`. The background queue
  is sent every frame as exactly the visible functions still missing; `decomp_ui_request` skips the one being
  decompiled and results not yet taken, so nothing waits on the old 3 s retry. ntdll (9.5 k blocks): the jump to a
  function shows assembly for a frame, then C.
- 2026-12-01 — **Decompiler: CFG, zeroing idiom, address getters** (found on a /guard:cf game binary):
  - The PE load config's `GuardCFCheckFunctionPointer` / `GuardCFDispatchFunctionPointer` give `Image.guard_check_slot`
    / `guard_dispatch_slot` (0 = none). `callee_of` classifies `call [slot]`: the dispatch is an indirect call of rax
    (`(*p)(0, 2, 0)` instead of a call of the `jmp rax` stub), the check is a no-op that preserves every register
    (x86 code calls ecx right after it).
  - `xor r, r` / `sub r, r` lift to the constant 0 without reading r: two reads of a sub-register that is undefined
    after a call were two different values, printed as `v8 ^ v9`.
  - Return width: a constant that is an image address (or wider than 32 bits) needs the whole register, so
    `lea rax, [global]; ret` returns `&global`, not an `int` truncated to `0x40219E98`.
  - Fixture `cfg.c` (x64 / x86, /guard:cf) and the "decomp cfg / zeroing / address getters" test cover all three.
  - (Fixed later the same day by the call-boundary work: prologue pushes are no argument stores.)
- 2026-12-01 — **Inlined /GS check rule was too broad**: `drop_cookie` folded every `==` / `!=` with a
  `__security_cookie` load to a constant, but the CRT also uses the cookie as its pointer-encoding key
  (`_rotr64(p ^ cookie, cookie & 63)`), so `if (*p == encoded_null)` became always true and loop bodies vanished
  (deadlock.exe sub_14001B750, the onexit table walk). Only a compare with an `x ^ stack pointer` value is a check now.
  Fixture function `cfg_count_encoded_null`.
- 2026-12-01 — **Panels missing from a saved layout**: windows added after the user's layout was saved had no ini
  entry, and ImGui opened them as tiny floating windows at (60, 60) over the menu / dock space (the "overlapping
  Project panel" report). `ui_begin_panel` now docks a panel the layout doesn't know into its sibling's node
  (`layout_sibling`), and a layout saved by an older build (`LayoutVersion` < 2) gets its floating panels docked once.
- 2026-12-01 — **Saving projects**: an implicit project (never saved) asks for a path (Save As, default: the main
  program's folder + `<program>.pgproj`), "Save as..." always does; the project is rebuilt at the new path (program
  paths re-made relative to it, databases stay where they are) and keeps that path.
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
- 2026-12-01 — A plan for managed / bytecode / packaged formats (Wasm, CIL, Dalvik, JVM, IL2CPP, installers; M13–M18)
  was drafted in [MANAGED.md](MANAGED.md). It is **not part of the agreed scope**: §1.2 stands until it is decided
  (§13). Superseded 2026-12-02: adopted and built.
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

- 2026-12-01 — **Analysis cache** (§6.3, §7 reopen target): the whole generation is cached, not selected tables,
  because every table is cheap to copy and partial caches would need per-pass invalidation. Strings in records
  become pool offsets; everything else is copied as is. The key covers the *code* (a build id hashed from the core
  sources at build time, so any analysis change invalidates caches without a manual version bump) and every input;
  mismatches silently fall back to the analysis. Adopted tables are copied into a fresh arena (not used in place from
  the mapping) so a generation's lifetime stays independent of the file. The blob is validated structurally even
  when its hash matches, so a crafted file can't send readers out of bounds.
- 2026-12-01 — **Databases and caches leave the binary's folder by default** (§6.3, `db/store.*`). The `.pgdb` is user
  work, so it goes to LocalAppData and not `%TEMP%`, which Windows may clean; only the cache is in `%TEMP%`. Keyed by
  path, not content, so a rebuilt binary keeps its database; a moved or renamed one starts a new one. Existing databases
  next to binaries are used where they are, not moved.
- 2026-12-01 — **The analysis cache is a separate `<file>.pgcache`**, not a `.pgdb` table: it is ~6 × the image size
  and only a speed-up, while the `.pgdb` holds the user's work and should stay small and shareable (a few KB without
  types). `db_save` rewrites the `.pgcache` only when its key changed (first save, function / define edits, a new
  build); names, comments and other CLI auto-saves leave it alone. Every other cached table carries a version
  stamp too: the debug-info type tables in the `.pgdb` (ids 5–7) load only when their stamp (core build id + input
  + debug-info identity, id 8) matches, so a converter fix (e.g. MASM procedures' `void()` prototypes) reaches
  existing databases; otherwise they are rebuilt from the debug info and the user's type records.
- 2026-12-01 — GUI: the listing's overview bar is its only scrollbar (the framed box is the thumb: dragging it scrolls
  without moving the cursor; elsewhere a click jumps). Every panel is closable (`Ui.panel_open`, tab `x` on all
  tabs via `TabCloseButtonMinWidthUnselected = -1`); closed panels persist as `ClosedPanels` in the ini and reopen
  through `ui_focus_panel` (View menu / shortcut), focused at their next Begin. The C listing shows each statement's
  address (`DecompLine.lo`) in a gutter and anchors its scroll position inside the cursor's function.
- 2026-12-01 — Decompiler output goes through a statement tree (`decomp/ctree.*`) instead of tokens written while
  structuring: passes need structure (for / ternary / guard / goto rewrites, declaration scopes) and expressions stay
  token runs, so the PIR-aware expression printer is unchanged. The label-finding second structuring pass is gone
  (the printer drops labels no goto targets). `DcTok` gained `site` (the call instruction of a call name / inline
  marker) for "inline this call".
- 2026-12-01 — Readability passes are one bit each in `DecompOptions.fold_off` (zero-initialized options = all on,
  declarations where used, automatic inlining), so every existing `DecompOptions opt = {}` caller gets the new
  output; `--decls top --no-fold --inline none` reproduces the previous text exactly.
- 2026-12-01 — Inlining is textual over the callee's own decompilation (cached per generation) rather than PIR
  splicing: no cross-frame lifting, and the callee text already carries its line map. Only single-exit bodies inline
  as statements; returns elsewhere would need gotos. `UT_INLINE` (appended to `UserTableId`, ids are persisted)
  holds the user's choices: sub 0 = a call site, sub 1 = every call to a function; v0 1 = inline, 2 = never.
- 2026-12-01 — Cross-block temporary inlining and goto-tail moves never cross EH regions (functions with EH metadata
  keep values in their blocks; tree moves require the same innermost try / handler), so calls and faulting loads
  stay inside their `try` / `__try`.
- 2026-12-01 — Call boundaries. A call output belongs to its call statement; a second read of it printed as an orphan
  `__callout`. Causes: `pir_simplify_all` counted uses before resolving copies, so `trunc(rax)` of a returned call
  output narrowed into a second callout (uses now count through same-size copies); xmm0 after calls reaching the next
  call through a phi passed as a float argument; `pcmpeqd x, x` read the register (now `_mm_set1_epi32(-1)`); x86
  edx reads (`pir_join_call_outputs`: edx:eax = one 64-bit output read as halves) and eax after a call returning in
  st0 (undefined). Stack arguments: prologue register saves (`push` in the entry block or a shrink-wrapped block at
  the top of the frame, x64 `mov [rsp+20h], r14` of a callee-saved input) are no argument stores; the extension over
  stored slots stops at an escaped local, and unknown Win64 callees take stack slots only when the last register
  argument is set up (then every register position). "Set up for this call" also flows across blocks
  (`PirFunc.blk_wmask`: registers written since the last call on a path in, unless another path leaves them
  clobbered, constants excluded). Variadic callees: registers past the named arguments (prototype, else the va_start
  slot, `FuncSummary.va_fixed`) count only when set up, a printf-style format literal can ask for more. XFG dispatch /
  check pointers (load config) are guard calls like the CFG ones. deadlock.exe export: `__callout` 83 -> 0,
  saved-register call arguments 16 -> 0. Left: x86 stack arguments stored with `mov` cannot be told from locals
  without a prototype; MSVC LTCG code relying on a callee preserving edx reads as the call's high half.
- 2026-12-01 — Stack pointer / register inputs (deadlock.exe: `in_rsp` 43 → 0, `in_xmm0` 18 → 0, `in_xmm6` 6 → 0,
  `in_r9` 2 → 0, callee-saved spills `var_38 = in_r15` mostly gone). Dynamic stack allocations (`sub rsp, reg`
  after `__chkstk`, x86 `__alloca_probe` with an unknown eax) put the stack pointer into a per-site *zone*
  (offset -z * 2 MiB, `sp_zone_*` in pir.h) instead of losing it: outgoing arguments below an alloca stay slots
  (`out_28`), the allocation lifts as `p = _alloca(size)` and addresses taken below it (`lea rbx, [rsp+50h]`, the
  first one is the block) derive from p; other registers pointing there are values, not slots. Joins of paths with
  and without an alloca keep the first delta without a warning, and a known stack delta beats an unknown one.
  x64 `__chkstk` clobbers only r10 / r11. Escape extents also stop at callee-saved stores of unmodified registers
  anywhere (shrink-wrapped `mov [r11-38h], r15`, `movaps [rsp+20h], xmm6`), so those saves stay dead slots.
  Return kind: another input moved into rax (`mov rax, rcx`) counts as computed (constructors return `this`, memcpy
  its destination instead of a float in xmm0). Tail jumps read stack arguments above the reused return address.
  Emitter: a block's phi group may contain dead / copy ops left by folded phis; scans stopped there, losing
  coalescing and edge copies (uninitialized `v11` reads). Fixture `stackreg.c`, test `test_decomp_stackreg.cpp`.
- 2026-12-01 — Flags every instruction that defines them, no `__flag*` left on deadlock.exe (96 → 0): new `FlagKind`s
  `FK_UMUL` / `FK_SMUL` (CF = OF = the product does not fit: `n > MAX / k` for a constant, `__umulh` / `__mulh` or the
  double-width product otherwise — MSVC's `operator new[]` size check), `FK_ADC` / `FK_SBB` (carry chains; `sbb x, x`
  passes the borrow in through), `FK_ZERO` (bsf / bsr: the source is zero), `FK_CMPSTR` (pcmpistri / m:
  `_mm_cmpistr{c,z,s,o,a}`); bts / btr / btc on registers are `|` / `& ~` / `^` with CF the old bit. A condition on a
  phi of flags producers (loops rotated around their test) becomes the condition in each predecessor and a boolean
  phi. Instructions with several outputs are one value each instead of `__name_out2` (whose shared name let CSE merge
  cpuid's ebx / ecx / edx): cpuid is one 16-byte `__cpuidex` value printed as `int v[4]` that `__cpuid(v, leaf)` /
  `__cpuidex` fills; xgetbv / rdtsc one 64-bit value; lock xadd / cmpxchg / cmpxchg8b / add / sub / and / or / xor /
  inc / dec and bit-string or locked bt* are the MSVC `_Interlocked*` / `_bittest*` intrinsics on the operand's
  address (`OPF_MEMARG`: printed `&p->field`, counted as an access for struct / pointer typing; a hidden op gives
  memory a new version so no load forwards across). Signed compares print negative constants as `-0x...`.
- 2026-12-01 — Partial register writes (`mov bl, al`, `mov al, 1`, `xor dil, dil`): a demanded-bytes pass
  (`ir/demand.cpp`, run at the `pir_optimize` fixpoint once returns are fixed) turns an INSERT whose kept bytes
  nothing reads into a ZEXT (no more `__insert(in_rbx, x, 0)` reads of callee-saved registers); constants written
  this way into a phi stay a variable at the write (`OPF_KEEP`) instead of edge copies on every critical edge
  (gotos). A return ending in a sub-4-byte write on any path makes the function return that width (bool functions
  with a tail call). Callee summaries count only reads of the entry value (`mov r9d, 0x10; cmp ebp, r9d` no longer
  widens a byte parameter) plus the widths callees / prototypes read for passed-on registers; stack arguments of
  unknown callees take the width of their store. The emitter no longer prints only the low part of an INSERT whose
  upper part is an inlined call (that dropped calls). deadlock.exe: `__insert(` 244 → 31, `in_r*` 218 → 185.
- 2026-12-01 — Structuring walks a block order of its own instead of address order (`decomp/order.cpp`): most gotos
  in real code (deadlock.exe: 1532, from 247 functions) were joins, shared tails and cold paths the compiler laid out
  before / after their branches, not unstructurable flow. The order is topological over forward edges with loops kept
  contiguous; ties go to the dominator subtree just entered, so the existing range-based if / loop / switch matching
  finds single-entry regions. Compare trees of one value (MSVC's lowering of sparse switches) print as `switch`
  (intervals between the constants decide the cases; ranges only as a few listed values). Statement-tree passes take
  the remaining gotos: break / continue, fall-through, tail moves / short copies, if / else from `if (c) { B; goto L; }
  A; L:`, nested ifs to `&&`. Split SEH scopes with the same handler are one `__try`; a region that is not one
  single-entry run of blocks prints one `__try` per run (later ones "the handler above") instead of a comment marker.
  All on `DFO_GOTO` (`--no-fold` keeps the address order). Fixed on the way: declaration placement could put a
  declaration between an if and its else (the printer then dropped the else and its code), and dropping code after a
  path end removed loops / blocks holding a targeted label.
- 2026-12-01 — Types and expression printing (all exact, C semantics kept). Constants: a constant returned / assigned
  to a narrower type prints at that width and signedness (`return -1;` of an `int` function was `0xFFFFFFFF`: the
  value was the 64-bit rax); small negative returns vote for a signed return type; `x - 1 u<= -3` (a range check
  leaving out one or two values) prints `x != 0 && x != -1`. Casts: a widening C does itself goes (`v = a` for a plain
  variable, `(unsigned int)n` instead of `(unsigned __int64)(unsigned int)n`, an operand of arithmetic / a compare
  whose other operand is a full-width variable or arithmetic on one); a narrowing under a mask that keeps the value
  (`(char)v & 63` -> `v & 63`, only where the result is used as a number or wraps into another mask); the narrowing
  of an extension narrows its source. Variables with an integer type text (prototypes) now take its signedness for
  casts (an `int x` compared unsigned printed `x <= 8`; it is `(unsigned int)x <= 8`). Pointers: `&p->field_X`,
  `p + n` / `p++` / `p += n` for element / struct pointers (C sizeof of the printed struct), `**(T **)p` for a load
  through a loaded pointer, `v = *(struct struct_1 **)p` for pointer variables, `table[i]` / `dword_X[i]` for tables
  in the image (an image address was taken as a constant index: `v4[5368892272]`), an interprocedurally inferred
  `T *` that the accesses contradict gives way to a struct proposal (`OutVar.tyinf`), and `p + -c` on a typed pointer
  no longer prints `p - c` (that scaled by the element size). Intrinsics: one name table (`ir/intrin_names.cpp`,
  SSE..AVX-512 widths, BMI, CRC32, AES / CLMUL / SHA, system instructions), scalar FMA as `fma` / `fmaf`, shld /
  shrd exact (32-bit: half of the 64-bit pair, 64-bit: `__shiftleft128` / `__shiftright128`), shlx / shrx / sarx /
  rorx as shifts, movnti / movntpd as stores, movlps / movhps as half moves, `int 2Ch` as `__int2c`; vector constants
  as `_mm_setzero_si128()` / `_mm_cvtsi32_si128(c)`. `!!x` in conditions is `x != 0`; sbb idioms of a truth value b
  (`-b + 1 - b`, `-b | 1`) fold to `b ? -1 : 1` (also when each flags read got its own phi). deadlock.exe export:
  `return 0xFFFFFFFF` 47 -> 35 (the rest are `unsigned int` functions), 64-bit `0xFFFF..FFxx` 14 -> 8, `(char *)p + n`
  554 -> 377, `*(T *)*(__int64 *)` 33 -> 2, casts 2 678 -> 2 141, double casts 123 -> 44, `!!` 16 -> 0, generic
  `__mnemonic` vector intrinsics 57 -> 0 (every `__name(` left is a real MSVC intrinsic or `__insert`), sbb tails
  `? -1 : 1` 0 -> 6; struct proposals replacing contradicted inferred types add 61 `gap_` lines (755 -> 816). Export
  time unchanged (1.5 s; `peregrine-tests "system dlls"` within noise). Fixture `exprs.c`, test
  `test_decomp_exprs.cpp`.
- 2026-12-01 — **Decompiler speed without output changes** (profiled with a stack-sampling harness on a /Z7 build;
  exports of deadlock.exe, ntdll / kernel32 x64 and x86 byte-identical before / after). With type-library prototypes
  and interprocedural types the export runs ~3 decompiles per function (the function, callees / callers for their
  types, callees prepared for inlining), and every nested decompiler started with an empty callee-summary table: 69 %
  of the ntdll export was recomputing summaries (decode + stack tracking + liveness of the callees, depth 4). Summaries
  depend on the table's state (depth cut-off, reuse of entries computed at other depths, cycles), so they are not
  shared directly: each computation is recorded as the tree of requests it made (`decomp/calls.cpp`, a memo shared
  with nested decompilers through `decomp_init_nested`) and replayed when every request would find the table the same
  way (same reused values, same entries missing); else its requests are asked again one by one and the recorded
  result taken when every answer matches (a function's requests depend only on its code and the answers so far), which
  skips loading it. Keyed by depth and the first cookie check (`callee_of` remembers it). x64 function loads
  (decode + flag liveness + stack tracking) depend only on the analysis, so the root decompiler caches them compactly
  (used operands only; 64 MiB, clock eviction; the cookie-check side effect recorded per entry). Also: prototype
  answers cached per top-level decompile (the database may change between calls), nested decompilers reuse a freed
  one's arena / PIR / emitter state, stack tracking re-simulates only blocks whose entry state changed, pass scratch
  arrays come from the arena, no use recount at the start of every simplify sweep, `gpr_of` is a table. Not done:
  the 9 162-insn ntdll function is still ~150 ms (opt ~80 ms: ~29 full sweeps over ~29k ops in 10 `pir_optimize`
  calls, twice for the re-lift; a worklist would change rewrite order), and small functions in the export can take
  50–150 ms the first time their callees / callers are decompiled for types (the cascade itself is output).
- 2026-12-01 — Data-flow leftovers, round two (deadlock.exe export: `__insert(` 41 → 21, `in_<reg>` reads 20 → 11,
  `var_X_2` slot splits 7 → 3, uninitialized local reads 105 → 47 by a structured checker, `void` functions 161 → 209):
  - **Noreturn from caller evidence** (`analysis/cfg.cpp`): a direct call followed by int3 padding (`call f; int3; int3`,
    `call f; [nop;] int3` reaching the next function) marks f noreturn even when its own code can return — MSVC's
    `__scrt_fastfail` returns after `UnhandledExceptionFilter`, but callers are compiled with it `noreturn` and fall into
    unrelated code (garbage `in_rbx` reads in `__scrt_common_main_seh`). One call followed by code only its return
    reaches (same block, past a `nop` / lone int3) vetoes it: clang ends a failing `__security_check_cookie` with int3.
    New on deadlock.exe: `__scrt_fastfail`, `_CxxThrowException`, `_exit`, `__report_rangecheckfailure`, ...
  - **Summaries**: computed callees first (a bounded post-order walk over direct call / tail-jump targets, 16 deep, 512
    per walk) instead of being cut at the recursion limit 4 (arguments passed on through several levels widened to full
    registers); nested decompilers (inlining, funclets, interprocedural types) share their root's summary table and
    cookie check (`decomp_init_nested`). Merged with the speed branch: its recorded / replayed summary memo is gone (one
    table per root leaves nothing to replay, and its validity check assumed per-decompiler tables cut at depth 4); its
    prototype cache, x64 load cache and nested-decompiler pool stay (pooled decompilers no longer carry a table). Liveness counts sub-register writes: `mov r9b, x`
    followed by narrow reads of r9b (also in later blocks, a forward must-pass over the low bytes written) or by a call
    reading it no wider is no argument. `stack_width[16]`: how wide each stack argument slot is read (direct reads from
    the slot start; a taken address = whole slot; tail jumps with the frame gone pass the target's widths on), so
    `mov dword ptr [rsp+20h], 4` on two paths before a join is an `int`, not `__insert(var, 4, 0)`. Return kind of a
    summary: some `ret` reached by a value this function wrote to rax, or by an int callee's result nothing read before
    the return (a write followed by a void call is no result).
  - **Stack slot groups split where no read crosses** (`group_slots`): a 16-byte zeroing store over two 8-byte locals is
    stored piecewise, so each half is its own variable. Escapes at a register save slot are the end address of the
    object below (`lea rax, [rsp+buf+size]`): the save stays a dead slot (no `var_8 = in_rdi`), printed `&buf[size]`.
  - **Phis of one block with equal arguments are one value** (a register and its spill slot merged at a loop exit:
    `t1 = arg_10; t2 = arg_10_2; ...` swaps).
  - **Return kinds** (`pir_fix_returns`): rax left as it came in on some path while every other path only leaves a value
    used for something else there (loop pointer, index, the last iteration's call result) is a void function; a float
    computed on every path beats an integer register some path leaves stale (`mov rax, rsp` as a save base).
  - Idioms: `sbb r, r` is `-CF` without reading r (two reads of an undefined register printed `v1 - v2 - c`); MXCSR is
    untracked: `stmxcsr` has no input, `ldmxcsr` stays a statement (it was dropped as a dead register write). An
    inlined `__finally` funclet's trailing `return;` is not printed (it read as returning from the parent).
  - Left: genuine 16-byte struct values assembled on the stack and read whole (`__insert(var_48, a2, 0)`), registers
    partly written before an `int` argument (`memset(p, __insert(v, '0', 0), n)`), function fragments reached by
    jumps (sub_140011B60 reads its parent's frame), `_alloca_probe` / CFG dispatch stubs (rax is their input),
    `_ReturnAddress()` reads printed as `arg_0`, `and [slot], rcx` with rcx known 0 on that path, switches whose
    default is handled before them. x86 kernel32: ~3000 `in_ebp` from `_SEH_prolog4` frames and stack arguments
    from mis-sized callee pops (call-boundary work). Fixture `dataflow2.c`, test `test_decomp_dataflow2.cpp`.
- 2026-12-01 — Structuring round two, all statement-tree passes (cpasses.cpp): the gotos left after the block order
  were mostly joins (`{ v = x; goto L; }` out of nested ifs, a default set after them), search loops whose exits reach
  different code and shared tails. Passes that move code without copying come first and copies are bounded (a
  per-function statement budget, return tails only for up to two / three jumps): a constant default goes before the if /
  loop whose jumps set the variable themselves, the code after a `for (;;)` moves into its only break, a few statements
  sink into the falling arms of the if their gotos skip, longer return tails are copied, `if (c) { B; goto L; } else
  { E } A; L:` puts A into the else, falling out of a try counts as reaching the label after it. These run only when
  nothing else changes the tree (they enable the cheaper passes, which then run again), with the existing round
  limit. Loops: the jump pair at the end of a body is reordered so the shorter part comes first (`if (!c) break; X;`),
  trailing continues go, `for (;;) { ...; if (c) break; }` is a do-while, the count loop with its test before the
  decrement a `do { } while (--v != 0)` when the tree shows no read of v after it. Rejected: a flag variable for
  multi-exit loops (worse to read than the goto), unbounded tail copies (a 3-statement tail with 7 jumps). Fixed on the
  way: a one-line `case k: stmt;` printed only the first statement of a case body (`case 67: X; break;` lost the break
  and fell into the next case in the output).
- 2026-12-01 — Call boundaries, round two (deadlock.exe: direct calls whose argument count differs from the callee's
  signature 172 -> 17, the rest variadic callees printed without `...` and one summary over-approximation; 10 indirect
  calls with guessed arguments fixed, 35 / 35 format-string calls match their conversions before and after).
  Summaries: the 4-level recursion limit cached summaries computed without their deeper callees, so jmp wrapper chains
  lost their arguments depending on which function was decompiled first (export vs single decompile differed). Merged
  with the data-flow branch's callees-first walk (one walk): post-order over direct call / jump targets, conditional
  tail jumps included, an explicit stack without a depth limit, at most 2048 functions per walk (a first decompile in
  a 75k-function DLL would summarize most of it); a callee still missing during the walk (call cycle, budget) counts as
  unknown instead of recursing to the depth-4 cut, so single decompile == export (test: every fixture function
  decompiles the same forwards and backwards). Tables are shared per root (`decomp_init_nested`; this branch's own
  `decomp_borrow_summaries` was dropped for it). Summaries also count: stack arguments a tail jump passes on in
  place (`jmp [__imp_MultiByteToWideChar]`: the stores before calls of the wrapper were dropped), conditional tail
  calls (`js _flsbuf` reads r8), byte lanes (`mov r8b, x` then a callee or instruction reading only the byte is no
  input: the data-flow branch's low-byte must-pass is the one mechanism; `or r, -1` / `and r, 0` read nothing), and
  `written`: the registers any path may write, callees included
  (indirect / unknown callees: all volatile ones; unresolved jumps: all). Call sites keep volatile registers the callee
  never writes (MSVC LTCG: x86 edx across `_SEH_prolog4`, rax across `_NLG_Notify`; x86 kernel32 `(int)(v >> 32)`
  reads 210 -> 135); a return register that only survived such a call is no evidence of a return value (`P_RET.aux`).
  Win64 calls with summary stack arguments pass all four register positions first; a function's own signature takes
  the summary's parameter count when only dead code reads a register (home-slot stores, filter funclets), so callers
  and signature agree; a forwarding wrapper ignoring a parameter is no longer inlined (the arguments would vanish).
  Variadic detection: the address of a home slot is va_start only past a named argument and when every register from
  there on is stored to its home slot and read nowhere else (`&a4`, MSVC buffers in the home space were variadic);
  callers of a variadic callee only need its named registers. Unknown (indirect) callees: a register consumed by
  arithmetic in the call's block before the call (rotate count / key of a CRT pointer decode), computed after this
  very call and reaching it around a loop, or holding the target itself is no argument and ends the argument list;
  phi sources are checked through nested phis; `mov r8, [__guard_dispatch_icall_fptr]; call r8` is the CFG dispatch.
  x86: a non-push store at or above the frame bottom (after the prologue) is no argument of a call whose arguments
  were pushed below it (callb_spill: 4 -> 2 arguments). Prototype returns: an int prototype leaves xmm0 clobbered (a
  `double` return came from an import's float output). ldmxcsr / stmxcsr are effects (`_mm_setcsr` was dropped as an
  unused value; names and MXCSR operands from the data-flow branch, one side-effect rule). Fixture `callb2.c` (naked asm, x64 / x86), tests `test_decomp_callb2.cpp` (incl. decompiling every
  function forwards and backwards gives the same text). Left: variadic signatures print the spilled registers as
  parameters instead of `...`; SysV x64 va_start (register save area) still defaults to one named argument; a callee
  reading a register only on paths its callers never take (summary over-approximation, the caller trims the undefined
  trailing argument); positions a callee does not read are filled with whatever the register holds.
- 2026-12-01 — License: MIT (`LICENSE`, same text and holder as ez-pc-bench). Vendored code in `third_party/` keeps
  its own licenses.
- 2026-12-01 — Emulator becomes a sandbox (§6.18), replacing the PIR emulator with hooks only: own x86-64
  interpreter on Zydis (PIR is lossy: flags, SIMD intrinsics, per-frame stack), x64 Windows first with the real
  system DLLs and emulated NT syscalls, virtual FS / registry / network, deterministic clock, a backend of the
  debugger's target model. No Unicorn / Qiling (GPL, size); WHPX as an optional fast backend later.
- 2026-12-01 — Run-time imports and projects of unrelated binaries (§6.5 "Run-time imports", §6.15):
  - `GetProcAddress` / `dlsym` / `LoadLibrary` constant arguments and lazy_importer-style FNV-1a export hashes become
    an analysis table, so they are cached in the `.pgcache` (row 31) and used without a project.
  - The workspace links them across programs like imports.
  - Hashes are cracked against local System32 export names; this is local only, like the syscall map, so analysis
    results depend on the machine's DLLs. Hashes left over are cracked against the project's own exports.
  - FNV-1a only for now: it is lazy_importer's hash and the most common one. Other API-hash schemes are in PLAN.md.
  - Projects take any binaries (files, folders, patterns), and multi-open in the GUI makes one, because cross-binary
    work often involves programs that only meet through `LoadLibrary`, IPC or plugins.
- 2026-12-02 — **MANAGED.md adopted**: managed / bytecode / packaged formats are in scope (§1.2), built as M13–M18
  + T4 for group A by parallel agents and integrated on `int/managed`. Details and per-format decisions:
  MANAGED.md §6.
- 2026-12-02 — Managed seam: an ISA table (`ISA_REGISTER`, x86 rows wrap Zydis) dispatches decode / format /
  switch targets; bytecode is analysed by its own pass (linear decode, exact method extents) **merged after** the
  x86 pipeline instead of gating each x86 pass; IsaRanges are data to x86 discovery. `Insn.len` stays u8.
- 2026-12-02 — Module tables are flat id tables (`Vm*`); every reference gets a 4-byte slot in an appended
  `.extern` segment and becomes an `Import`, definitions without an address get `.meta` / `.globals` slots, so
  xrefs, names and the Imports list work unchanged. Literal strings = strings the code loads, not whole pools.
- 2026-12-02 — Address model: real image / flat file (Rva = file offset) / bundle image (jar / apk / PYZ members
  back to back, 16-aligned, one segment each, `Segment.long_name`); layout stamp in `PgdbMeta.reserved[0]`, a
  mismatch only warns. One program per bundle (rt.jar and a 33 MB-dex apk open + analyse in ~1 s).
- 2026-12-02 — Containers: every row self-registers (`CT_REGISTER`), probes PE / ELF / Mach-O overlays, resources,
  sections and trailers; `!` member paths, depth 8, one thread-local decompression budget per opened file (4 GiB,
  1100:1 above 64 MiB, failed members charged); whole-file containers without a loader open as a read-only data
  image so `members` / `manifest` / `metadata` work on `.msi` / `.cab` / `.asar`.
- 2026-12-02 — `image_detect` runs VM rows before Mach-O; the class row requires major 45–90 and a valid
  constant-pool tag walk, and fat Mach-O container detection requires `image_detect == FMT_MACHO` (CAFEBABE).
- 2026-12-02 — Own bzip2 (incl. the NSIS variant), LZX + MSZIP and Brotli decoders; Brotli's dictionary is data taken
  from a local binary and checked by SHA-256 (no source copied). Crypto / digests through Win32 BCrypt
  pseudo-handles (no dependency).
- 2026-12-02 — Group B (IL2CPP, NativeAOT, GraalVM) attaches at program level after PDB / DWARF like the Go
  pclntab: names, seeds, strings, labels into existing tables, no new `Analysis` tables. Layouts are chosen by
  validating candidates against the file (IL2CPP) or derived from the data (GraalVM heap), not by version branches.
  NativeAOT dehydrated data is rehydrated into the image at open, as the runtime does.
- 2026-12-02 — COFF `SECREL` / `SECTION` relocations are recorded as fixups (bytes untouched) so the signature
  generator wildcards them; the bundled MSVC sets were not regenerated.
- 2026-12-02 — T4 for group A: C-like output with managed member syntax (no C# / Java printer: "C output only"
  stands); front ends per ISA (`VL_LIFTER_REGISTER`), PIR blocks = analysis blocks, stack values across blocks via
  `LS_VAR` slots, object-model ops `P_MCALL` … `P_MONITOR` keeping the `P_CALL` shape, member identity as a
  `VF_RVA` operand, exception edges from the try's first block. `EDGE_EH` lives only in `FlowGraph`.
- 2026-12-02 — IL2CPP decompiler members through `DecompOptions.field` (`__this->fields.hp`); struct-pointer
  parameter types reach the decompiler only for IL2CPP programs so PDB / DWARF output (goldens) does not change.
- 2026-12-02 — Fuzzing: watchdog thread in the fuzz process (hang / commit peak / slowest input saved,
  `--fuzz-replay`), commit as the allocation measure, job-object cap for long runs; the quick pass in every
  `peregrine-tests` stays lenient (4 GiB / 120 s) and skips corpus-seeded targets. Flat images still commit their
  VirtualSize (lazy commit not done).
- 2026-12-02 — Large fixtures (SDK bundles, AOT images, real installers, perf samples) live in the uncommitted
  corpus (`%PEREGRINE_CORPUS%`, `.corpus/`); tests print a skip note without it. Committed managed fixtures are
  `binary` in `.gitattributes`; `!tests/fixtures/managed/dotnet/build/` un-ignores their ground truth.
- 2026-12-02 — Emulator built in parallel parts (core, ALU, flow + string, SSE, target model, Windows bring-up,
  Windows system calls; then verification, bring-up of real programs, sandbox environment, app integration), merged
  into `int/emu`. Ownership by new files, self-registering rows (handlers, diff forms, system calls, stubs, setup
  hooks, commands, tests); part-specific Windows state behind `WinProcess.boot` (`WinBoot`) and `WinProcess.sys`
  (`WinSys`) so the parts never edit one struct. Details: §6.18.
- 2026-12-02 — Emulator CPU: eager flags through helpers (no lazy flags: six authors writing exact flag semantics
  in parallel was the risk; the helpers keep lazy flags possible). Speed came instead from fixed-form handlers
  picked at decode time, per-block check skipping, a jump cache and no locked exchange per block (2.5–4x on compiled
  code, §14), checked against the generic handlers on random programs. Self-modifying code tracked per page; blocks
  stop at the first page boundary. Software TLB with write entries only for plain private pages.
- 2026-12-02 — Emulator semantics: undefined flags are our own fixed choice, masked per the SDM in the tests
  (`ED_OWN_UNDEF`) because Intel and AMD differ; undefined results follow the dev host (AMD Zen: bswap r16 clears,
  bsf / bsr zero source keep the destination, 16-bit shld / shrd counts > 16 as AMD). Read-modify-write operands fault
  as writes; hlt and privileged instructions #GP; catch-all rows never see unmodeled register classes; kernel-half
  addresses #PF, non-canonical #GP on the branch itself; bt with a register offset accesses the operand-sized word
  holding the bit; div 128 / 64 by a bit loop (no compiler-rt under clang-cl); popf user-mode rules; the trap flag
  checked once per block.
- 2026-12-02 — Every rep iteration is one retired instruction; the instruction limit is exact mid-rep through
  `EMU_EX_REPEAT` + `Emu.run_limit` (hooks and `until` don't re-fire); bulk paths only where they cannot change results
  (DF = 0, 64-bit addressing, no forward overlap, one page per side).
- 2026-12-02 — CPUID model: GenuineIntel family 6 model 0x2C (Westmere-like, SSE4.2 + POPCNT, no AVX / XSAVE),
  plus ERMS (MSVC memcpy / memset take `rep movsb`), LZCNT, PREFETCHW (Windows 8.1+ needs it), CX16, LAHF64, RDTSCP;
  RDRAND / RDSEED off (deterministic when a model enables them); out-of-range leaves = the highest basic leaf; honest
  brand string. `int n` follows the Windows IDT (3, 4, 0x29, 0x2C, 0x2D trap; 0x2E = syscall; others #GP(n*8+2));
  sgdt & co. #GP as with UMIP; far transfers only within the segment ("mode switch" stop otherwise); enter probes the
  final rsp first (AMD host behaviour).
- 2026-12-02 — Floating point (SSE and x87) runs on the host FPU, one fixed host instruction per guest instruction
  inside one asm statement (not intrinsics: compilers move them across `ldmxcsr`), with unmasked exceptions caught by
  SEH: bit-exact with the host by construction instead of a soft-float model; rcpps / rsqrtps stay vendor-specific.
  `EmuCpu` carries the fxsave x87 / MMX state so CONTEXT.FltSave round-trips; reset FCW 0x27F (Windows x64 threads),
  fninit 0x37F. MXCSR_MASK 0xFFFF. MMX register forms stop as unimplemented. x87: loads / stores / constants / fprem
  only (what the System32 DLLs use), no arithmetic yet. CET as without shadow stacks (rdssp NOP); lsl / lar from the
  measured Windows GDT.
- 2026-12-02 — Differential harness: a stub that loads all state rip-relatively, a vectored handler redirecting
  faults to its exit, memory operands aimed into a 2-page buffer with a guard page; refuses branches / syscall /
  fs / gs / rip-relative / addr32 and by-design differences (cpuid, rdtsc, rdrand). Generated forms are filtered so
  the host never touches its own memory. The DLL coverage report is a test-runner mode (`--emu-coverage`), not a test
  (counts depend on the Windows build).
- 2026-12-02 — Guest memory: 47-bit user half, memory limit counts frames touched (default 1 GiB), reservations capped
  at 64 GiB (page table 12 bytes per reserved page), guard pages fault once and lose the bit; partial MEM_RELEASE
  re-creates the kept parts as their own reservations; section views are copies (no aliasing of frames).
- 2026-12-02 — Determinism: the instruction count is the only clock (rdtsc, KUSER time, QPC through the system call,
  timeouts); 100 instructions per 100 ns tick, boot at 0, start 2026-01-01; scheduler round robin with a 100 000
  instruction quantum, idle time skipped to the next deadline; KsecDD bytes, UUIDs and rdrand are seeded, host file
  times never shown. Proven end to end: identical hashes of output + clock + API calls + events over two runs.
- 2026-12-02 — Target model: generic tables in `TgTarget`, backends only implement operations (`TgOps`); run-to is a
  resume field; step over compares rsp; exceptions as NTSTATUS + vector; registers through the emulator's
  `EmuRegDesc`. One-shot commands are stateless (map + run per call); interactive sessions live in a registry of 16
  inside `api/` keyed by `CmdCtx` (no edit to `CmdCtx`), MCP / palette only. Unanswered imports stop the run by
  default (silent zeros give plausible wrong results).
- 2026-12-02 — Windows bring-up: real DLLs from a DLL folder, start at `LdrInitializeThunk` with the CONTEXT below the
  observed initial rsp (StackBase - 0x158); OS version from ntdll's version resource (26100 although the host kernel
  says 26300); structure values copied from a suspended child of the host (research only); CFG off via
  `CfgBitMap = 0`, no mitigations, XState off; KUSER processor features match the CPUID model (no RDRAND); the sample
  at its preferred base, DLLs top-down from 0x7FFF00000000, relocated at map time; ApiSet = the file's `.apiset`;
  LoaderThreads = 1; NLS / TLS handlers bound by name per process; exception frames as `KiDispatchException`, second
  chance ends the process, stacks grow like the kernel.
- 2026-12-02 — Windows system calls: std handles in pipe mode by default (`--console` for ConDrv); csrss and win32k
  answered at the data level (shared section, ApiPort, CSR over ALPC, SxS = "no manifest", SERVERINFO code-page tables,
  one monitor) instead of emulating NtUser* / NtGdi*; KnownDlls empty so every DLL maps from its file; ETW
  NOT_SUPPORTED, `NtQueryVirtualMemory` class 14 NOT_SUPPORTED; missing registry keys NAME_NOT_FOUND at any depth;
  thread-pool worker threads on; wait completion packets fire when signalled; child processes refused; identity
  `User` / `DESKTOP-PG01` / 1 CPU / en-US / UTC; the sample on the Desktop with its MUI files next to it.
- 2026-12-02 — Sandbox: kernel interfaces too large for system calls are DLL-boundary stubs (code hooks on export
  addresses attached at map time, may decline). Network: real WSAStartup with an empty catalog, one sinkhole address per
  name in 192.0.2.0/24, canned replies served on receive regardless of the request, default HTTP 200, accept fails,
  UDP/53 and ICMP answered, overlapped calls synchronous, HTTPS in plain text. win32k: windows and dialogs fail, message
  loops end, FindWindow logged; message boxes press the default button; COM activation fails and is logged; child
  processes refused and logged (no fake child); services created in the run exist for its rest; lsass name lookups
  from the identity. API trace typed from the type libraries, strings only behind const pointers, returns at the
  return address. Report written once through `CmdOut` (text = JSON).
- 2026-12-02 — App: emulator panels are own windows outside the `Panel` enum (no conflicts with the managed-format
  panels, not in every layout); coverage from the block cache; resolved targets go into existing user tables (UT_FUNC,
  UT_DEFINE, comments) as one undo step, no "dynamic xref" table; dumps are PE files with ImageBase = the dump address
  (projects store paths only); call stacks read `.pdata` from target memory; snapshots function mode only; F-keys
  global; sandbox indirect targets by evaluating the branch operand in a hook over the sample only. Integration: the
  typed API trace is on in sandbox sessions (`emu_start_process --api sample|all|off`, default sample; GUI on).
- 2026-12-02 — Emulator integration merges: `EmuCpu` keeps the SSE part's fxsave x87 block (the flow part's duplicate
  fcw / fsw dropped, `pad0` restored); diff-harness flags get one bit each (`ED_OWN_UNDEF` = 128); the bring-up fixture
  limit is 12 M instructions; the CLI spelling is `emu-run` like `emu-call`; CONTEXT.FltSave copies the x87 state;
  the system call part's setup hook reads `WinBoot.image_data` / `opts` so the sample's file, `--stdin` and
  `--console` apply; the ProcessTlsInformation duplicate stays (the bring-up's per-process binding wins). The
  processor identity the OS layer reports (registry ProcessorNameString / Identifier, `PROCESSOR_IDENTIFIER` /
  `PROCESSOR_REVISION`, system classes 1 and 105) now matches the CPUID model (brand "Peregrine Emulated x86-64 CPU",
  family 6 model 0x2C stepping 2) instead of "Peregrine Virtual CPU" / model 85.
- 2026-12-02 — Left as is for the user to decide: the CPUID model reports 4 logical processors while PEB / KUSER /
  NtQuerySystemInformation report 1 (a detection vector); the fingerprint (`User`, `DESKTOP-PG01`, the honest brand
  string, GetVersionEx 10.0 for manifest-less programs because SxS is answered "no manifest").
- 2026-12-01 — Text selection is our own module, not ImGui's text box: the listings are virtual (up to millions of
  lines) and token-colored. The C listing keeps selection ends as (block, line) like its cursor and remaps an end
  through its address when that block switches between assembly and C. One copy is capped at 64 MB.
- 2026-12-02 — **Sampling profiler in the process**, not instrumentation or ETW: no cost when off, no admin rights, sees
  every function including inlined ones, and the output is a text file an agent can read. `dbghelp.dll` (a Windows
  component) is loaded at run time only to write a report; our own PDB reader has no inline-site queries. TOON writer /
  reader ported from ez-pc-bench.
- 2026-12-02 — **x86-64 fast-path decode/format & hot-path pass (`perf-decode-hotpaths`)**, numbers in §14, 100%
  bit-identical across 5 System32/SysWOW64 DLLs and all 486 tests (incl. `tests/test_x86_fast.cpp`):
  - **x86-64 fast-path in front of Zydis** (`arch/x86_fast.*`): handles legacy-prefix-free 64-bit instructions with an
    optional REX byte (`mov`, `lea`, `push`/`pop`, ALU r/m+r/imm, `test`, `movzx`/`movsx`/`movsxd`, `cmovcc`, `setcc`,
    `shl`/`shr`/`sar`, `inc`/`dec`, `call`/`jmp`/`jcc`/`ret`/`nop`/`int3`) directly for `x86_decode_cs`, `x86_decode_ops`,
    and `x86_format_cs`; everything else falls back to Zydis. Cuts `Zydis.c` CPU share to < 3% in analysis and listing.
  - **Eliminated `ZydisDecoderDecodeFull` zero-fill overhead** (`arch/zyd.h`: `zyd_decode_ops` / `zyd_decode_visible`):
    replaces `ZydisDecoderDecodeFull`'s ~1 KiB unused-operand `memset` across hot callers (`x86.cpp`, `x86_ops.cpp`,
    `dynimports.cpp`, `dynhash.cpp`, `search/insn.cpp`), decoding only `operand_count_visible` when formatting/searching.
  - **Analysis & listing hot paths**: exact-length `bytes[]` writes in `slice_worker` (eliminating store-to-load
    forwarding stalls on consecutive instructions) + 256-bucket L1 `sort_slice_insns` (`discover.cpp`), mark-on-push
    `claim` + parallel call gathering in `infer_noreturn` (`cfg.cpp`), O(1) `AnDynSlot` hash table in `AnLookup` for
    `an_dynimport_slot` (`analysis.cpp` / `dynimports.cpp`), `BF_FUNC_START` early-out in `an_func_at` and `listing.cpp`,
    empty-table early-out in `db_find` + VM/CS fast-guards in `db_format_insn` (`db.cpp`), and 256-entry `HEX2` LUT +
    piece buffer pre-reserve in `export/listing.cpp`.
  - **Decompiler IR / emit**: `df.count == 0` fast-skip of global-name/phi placement + single-block linear rename in
    `pir_build_ssa` (`ssa.cpp`), fused `grow` (1 pass over sources for `link_srcs` + `rc_srcs` + `clog` + `susp`),
    small-`nuniq` (<= 4) flat `cse` without hash table/bloom, and hoisted `pir_find_escapes` (`opt.cpp`), plus
    `par[v] == v` fast-path in `web_widths` (`emit.cpp`). Reverted `par.cpp` `PAR_MAX_REDO=3` after A/B showed extra
    speculative redo CPU on COM-heavy DLLs (`combase.dll`).
- 2026-12-02 — **Cache-locality & temporality pass (`perf-locality`)**, guided by the expanded sampling profiler (§6.20,
  numbers in §14), 100% bit-identical `analysis-digest` and `export-pseudo-c` hashes with and without `PG_NO_JOBS=1`:
  - **Profiler expansion** (`core/profile*`): added `ProfScope` sub-phases (`an:prepare`..`an:late`), `prof_count`
    diagnostic counters (`par:*` adopt/ref/redo/PIR-reuse breakdown), per-phase active vs wait CPU, concurrency, OS page
    faults, working-set delta, `code_kb` I-cache footprint, `categories`, `threads_top`, `files`, and per-phase `lines`.
  - **Analysis locality & parallelism**: removed the 68 MB `ins_pos` array in favor of L2-resident page directories
    (`blk_page`, `fn_page`, and derived `AnLookup` for `an_func_at` / `an_insn_lower_bound`, cutting `block_at` 44x and
    `an_func_at` 3.5x); sequential L1 cursor in `decode_cached`, branchless 64-bit overlap check, deduplicated worklist
    with deferred `call_work`, 64-byte-aligned parallel slice discovery with in-L2 per-slice radix sort and persistent
    slice buffers (`slice_insns[8]`), 1-pass `split_blocks` into pre-reserved `block_parts[8]`, fast-path `code_xref_kind`
    and `frames.cpp` scratch reuse, parallel `match_signatures` (`sigpass.cpp`) with insertion sort for small survivor
    sets (`sig_match.cpp`), and parallel non-printable-boundary `find_strings` with 256B LUT.
  - **Decompiler locality & temporality**: packed `PirVal` 32 → 24 bytes (unioning `c` with `{ loc, def }`), packed
    `GprInfo` + `reg_bit` into a single 4B/reg AoS table (`x86_code.*`), inline `{ p, target }` in `DcSumMemo::phash`
    (`calls.cpp`), range-guarded `import_overlaps` for `readonly_addr`, 1-pass counting sorts + `LocRename` + pre-reserved
    `vals` + in-place `order` in `ssa.cpp`, bulk-snapshot no-op fast-path + fused `dce_full` + bulk-init `grow` in
    `opt.cpp` (reverted an AoS `PirOptOp` experiment after the profiler proved packing per-pass arrays into 32B structs
    regressed `dce_full`/`cse`/`link_srcs` spatial locality), arena scratch + fast-skips in `idioms.cpp` & `callargs.cpp`,
    L1 open-addressed `vnhash` in `emit.cpp` `new_var` + `words == 1` `liveness` + fused `build_webs`, unrolled `ct_text_n`
    and fast `decomp_join`, pooled `DcSpare` + `DecompOut` (no per-call `calloc`/`free` in `ipt.cpp:infer`), eliminating
    false `wtick` bumps under `p->lock` (`ipt.cpp`), and worker PIR-reuse on stale-trace redos (`par.cpp` / `trace.cpp`,
    99.9% hit rate).
- 2026-12-02 — **Speed pass guided by the profiler** (§6.20, numbers in §14), every export byte-identical on 16 system
  DLLs, with and without `PG_NO_JOBS`:
  - **Parallel whole-program decompile** (`decomp/par.cpp`, `trace.*`; only `export-pseudo-c` of all functions, images
    with 64+ x86 functions and one `__security_check_cookie` candidate). A function's output depends on the
    interprocedural type cache, i.e. on everything decompiled before it, so functions are not simply split over
    threads: workers decompile ahead of the main thread, each with its own root decompiler, and record a trace of
    every answer they got from shared state (callee summaries, type-cache texts, inline bodies, funclet outputs) and
    every write. The main thread is the only writer: in function order it replays the trace against its own state
    and takes the worker's text when every answer matches (~92 %), else decompiles again fed with the recorded answers
    up to the first difference (reusing the worker's pre-emit PIR when the difference comes later). Nested type
    decompilations become memos any thread replays. Cost: ~2.6x the CPU time and ~1.1 GiB peak instead of ~0.4.
    `pir_copy` lists every PirFunc field (a `static_assert` on its size). `tests/test_decomp_par.cpp` compares the
    text per function with the sequential run at 2 / 3 / 8 / 16 threads.
  - **Types-only nested decompiles** (`DF_TYPES_ONLY`, passed by `infer()`): they stop after the element types are
    settled and recorded (structuring only when an EH funclet is decompiled while printing); the C text was thrown
    away. Emitter: one live-op list, no quadratic scans (inline candidates, edge copies, web links, slot checks), a
    printf subset for tokens, scratch tables kept between functions.
  - **Incremental `pir_optimize`**: each op knows its readers; a change marks the op and its readers, unmarked ops
    are skipped (they provably find nothing), and kinds whose rules look further than their sources' definitions
    (LOAD, COND, TRUNC, EQ / NE) are visited every sweep, so the rewrite order and the output are unchanged. Changes
    made between calls are found by comparing with a snapshot. A new rule that looks two levels deep needs a marking
    rule or an `always_kind` entry (comments in opt.cpp / pir.h). Reference-counted DCE and use counts, incremental
    CSE / phi-CSE, divisions folded only when a trigger op exists, SSA scratch from the arena.
  - **Lifting**: the root's code cache keeps compact instructions (88 B instead of ~1 KB of Zydis structs) handed out
    by reference with per-instruction register facts; import slots by hash, prototypes by reference
    (`decomp_proto_ref`) and kept across functions while `DecompOptions.frozen` (commands; never a decompiler that
    outlives database edits); the decompiler's database type callbacks take one SRW lock; argument names no longer
    point into a pool that moves (a use-after-free even single-threaded).
  - **Listing** without printf on the common rows, formatted in 64 KiB pieces on jobs and joined in order (a piece
    that does not start where the previous one ended is formatted again from there); only when the name callbacks
    are thread-safe (no workspace hooks) and the image has no bytecode. **Jobs reuse their threads** (`thread_local`
    state outlives a job; every started job must be waited for). Analysis: cfg gather / split / reorder on jobs,
    one merge sort for xrefs, incremental switch refs, the final table copy on jobs.
- 2026-12-02 — Parallel tests are processes, not threads: tests share counters, environment variables and the fuzz
  watchdog, and a crash then costs one test instead of the run. No ctest: the runner already filters and reports.
- 2026-12-02 — Bytecode decompilation is tested by running the output: `tests/vl_eval.cpp` interprets the C token
  stream (token kinds tell types / variables / functions apart) with the module's VM semantics and compares with a
  truth file the fixture program wrote on its own runtime (MANAGED.md §5). Text checks only showed that output looked
  plausible; the interpreter found lost switch defaults, wrong signedness, dropped handlers and dead loop updates.
  It reads the text as C (literal types, integer promotions, struct padding, `var_<off>` frame slots laid out by
  offset), so anything C reads differently from what the code does is a decompiler bug, not an evaluator quirk.
- 2026-12-02 — Printed expressions take the signedness C gives them from their operands (`printed_uns`), not the
  variable-typing votes: a logical shift / unsigned division of an `int` expression gets its `(unsigned int)` cast.
  Escaped stack variables take their loads' signedness. Float bits read as integers print as `__float_as_int(x)` /
  `__double_as_longlong(x)` (CUDA's names; wasm reinterprets lift to them too). Auto-named globals (`data_X`, a
  segment start) print by access size (`byte_X[i]`) because the name says nothing about the width. Float constants
  print in their shortest round-trip form.
- 2026-12-02 — An entry block with predecessors (a loop at the first instruction) gets a synthetic block in front of
  it in SSA construction (and in the bytecode lifters): otherwise the loop header has no phis and the loop's updates
  are dropped as dead.
- 2026-12-02 — Large fixtures are committed: our own builds up to 6 MiB as they are; bigger ones as "slim" zstd copies
  (`tools/slim_fixtures.py`: the runtime's own sections zero-filled, headers / payload / overlay byte-identical) that
  the tests inflate once into the fixture directory. Third-party binaries (Inno's own installers, CoreLib, rt.jar,
  the Python stdlib) stay corpus-only extras.
- 2026-12-02 — Program main is found from the shape of the CRT's call to it (arguments + result kept for exit), not
  from signatures of the startup code. Signatures miss newer CRT builds (deadlock.exe's `__scrt_common_main_seh` has
  no match), and the call shape has been the same since VS2015. The result goes into `Func.name` like a signature
  name, so it reaches the listing, Go to, the decompiler prototype and the cache without a new table. It never
  replaces a symbol, PDB or signature name.
- 2026-12-02 — Decompiler role names: flag words are `fl<n>` with their own counter (not `v<n>` renamed after the
  fact), chosen from PIR uses before naming; a `DecompFold` bit (`names`) so `--no-fold` output is unchanged; only
  automatic register / bytecode names change (stack slots keep `var_<off>`, which carries the frame offset).
- 2026-12-02 — API hashing beyond FNV-1a (§6.5 "Run-time imports", `analysis/apihash.*`), from the libraries'
  sources (lazy_importer, Metasploit block_api + rex-text, ReflectiveLoader, SysWhispers 1-3, Hell's / Halo's /
  Tartarus / RecycledGate, FreshyCalls, inline_syscall, BananaPhone, obfusheader.h, donut) and OALabs HashDB's
  algorithm files:
  - A catalog of rows with hints instead of one hard-coded hash: real code compiles a scheme's constants and rotate
    counts into the hash loop, so the features of the loop choose the few rows worth hashing the dictionary with.
    Row ids are stored in `.pgcache` records: rows are appended, never reordered.
  - Walkers are export-directory parsers found by data flow (e_lfanew feeding the +78h / +88h read), not PEB reads:
    system DLLs read the PEB / TEB everywhere and hash strings for their own tables. The first version (PEB reads,
    any hash loop) took 84 s on kernelbase; gated on walkers it adds ~2 ms (§14).
  - Seeds and XOR keys are scoped to their hash function (union-find groups) and to the rows that function hints;
    seed and key together are not searched. obfusheader 2.0's salt depends only on the `__TIME__` digit sum: all 39
    are tried when one of their multipliers appears.
  - Not done (PLAN.md): data-only hashes (donut's Maru-hashed instance), SysWhispers 1's per-build SSN tables,
    plain-string PEB walkers (peb_lookup, FreshyCalls, BananaPhone), naming Hell's Gate's `HellDescent` calls, and
    algorithms outside the catalog (the emulator could run a walker against a fake PEB holding the real DLLs).
- 2026-12-02 — Listing region backgrounds are computed per visible line from the analysis tables (no stored region
  table): a function lookup per line is a binary search, padding is an unreferenced byte run in an executable
  segment made only of int3 / nop / zero / multi-byte-nop bytes (a heuristic: never decoded, so no Zydis pass).
- 2026-12-02 — GUI chrome made less ImGui-like, still dense: dock tab bars are one flat page-colored strip (square
  tabs, the selected one in the panel color, overline when focused), no window-menu triangle (tabs shrink, then
  scroll), 1 px panel seams, taller centered table headers on a faint strip (`theme_table_headers` everywhere).
  Panel toolbars use `theme_segmented` (Disassembly | C, IL levels), `theme_tool_button` and `theme_tool_toggle`
  (one frame tall, so a row lines up) instead of radio buttons, SmallButton and checkboxes; shortcuts go in tooltips.
- 2026-12-02 — API-hash cracking made parallel with identical output, not narrowed: libcef.dll (Chromium, 243 MB)
  looked like API hashing (its own PE export parser, many hash loops) and the crack tried 1.03 M schemes (40 rows,
  12 660 XOR keys, 126 k seeds, 62 588 candidates) for 142 s of a 181 s analysis (§14). The search is unchanged:
  threads, forms built once, fold tables and a sparser candidate filter. Its ~16 k "lookups" there are chance matches
  (two cracks believe a scheme, and with a million schemes some reach two by chance); a belief threshold that
  grows with the number of schemes tried is in PLAN.md.
- 2026-12-02 — Big-binary loading, second pass (libcef.dll in the GUI, §14), on `job_for` (§6.4) with identical
  output (`analysis-digest` and `export-listing` over the bench set): the listing index walks ~4 KiB pieces of address
  on jobs (entropy on a job of its own); a recount after edits redoes only the chunks that db records, debug globals
  or expanded items touch and maps the built ones through `base_map`; function line spans (`LsFuncLines`, built on
  jobs) replace the C listing's per-function header searches (`cut_blocks` cost 1.9 s on the first frame).
  dynimports finds hash functions on jobs (prescreens, module walkers, the call sweep, hash loops, features, role
  constants: per-block results merged in function order). Switch resolution keeps its branch list as two sorted
  lists (`sw_refs` + the recent `sw_recent`, merged when the recent one passes 1/16; branches that became direct
  jumps re-added through `sw_jumped`) instead of re-sorting every branch each round. CFG `reorder` fills blocks and
  edges on jobs from a prefix sum of kept edges; `infer_noreturn`'s caller visits run on jobs. `SigHit` and `Edge`
  padding is zeroed (the digest and the cache hash records as bytes; padding differed run to run). Tried and
  dropped: caching gap decodes (slower: the decodes it saved were cheap); guessing the final noreturn set to skip
  discovery rounds (unreached .pdata code — EH continuations — belongs to the root function, so the guess could be
  checked on too little code; it failed on libcef and changed client.dll's functions). `assign_blocks` stays serial
  (its claims depend on order).
- 2026-12-02 — API-hash belief by chance, with a decoy dictionary (§6.5): a scheme scores distinct values and needs
  more of them the more schemes were tried and the more candidates it could meet; one strong value only for the
  narrowest schemes; the schemes that pass are re-run over the names spelled backwards, whose cracks stand for a weak
  hash's own chance rate. libcef.dll: 16 206 chance cracks → 0 (1.03 M schemes; shl1_add XOR-key schemes reached 8
  values and syswhispers module schemes 2 by chance, the decoy matched them). Every hashimp / lazyimp / dynimp crack
  is kept; hashimp's two `dbghelp.dll!dh` "cracks" were inline_syscall's skip leaving an empty name (the FNV basis)
  and are gone. System DLLs, client.dll and v8.dll unchanged.
- 2026-12-02 — Emulator lockstep against real processes (§11): per-instruction comparison from the host's exact
  pre-state (no cascades) rather than a free-running emulator; the emulator's memory is a cache refreshed per
  instruction from the live process instead of a snapshot (other threads and the kernel never make it stale), and
  steps touching non-stack memory suspend the other threads. Not compared, by decision: undefined flags (Zydis
  tables; `free_run` adopts the host's), x87 FIP / FDP / FOP (the emulator doesn't model them; the AMD host keeps them
  only with a pending x87 exception, Intel keeps the last x87 instruction), fxsave's MXCSR_MASK (vendor value).
  Host artifacts found and documented in `tests/emu_lockstep.h`: the kernel flips bit 63 of the TEB lock-owner slots
  on its own (accesses to them are sync points, like KUSER_SHARED_DATA clock reads), closing an invalid handle raises
  0xC0000008 only under a debugger (continued as handled, else sort.exe dies of it), CONTEXT EFlags without bit 1,
  the kernel's selectors in the CONTEXT FltSave. Emulator fixes
  it found: `emu_step` reported the next block's fetch fault after retiring the last instruction (the run loop now
  stops at the instruction limit before fetching), legacy `fxsave` stored CS / DS as FCS / FDS (now 0, as
  current CPUs store them).
- 2026-12-02 — Complete user-mode x64 ISA & XState (§6.18):
  - Default CPUID model flipped from `sse42` to **`v3`** (x86-64-v3 + AES-NI + PCLMULQDQ + SHA + XSAVE/OSXSAVE/XSAVEC,
    `XCR0 = 0x7`); AVX-512 / VAES / VPCLMULQDQ / GFNI / AVX-VNNI / SSE4a are implemented and tested behind opt-in
    `emu_cpuid_full()` (`XCR0 = 0xE7`); `sse42` stays available. Decode-time ISA gating (`isa_gate.cpp`) turns
    unreported forms into `#UD`.
  - x87 executes all 92 mnemonics on the host x87 unit through a 580-stub table (`peregrine_x87_stubs`) inside one
    `fxsave64`/`fxrstor64` wrapper. `FIP`/`FDP`/`FOP`/`FCS`/`FDS` follow vendor policy (`emu_x87_fx_ptrs`: AMD saves
    them in `fxsave`/`xsave` only while `FSW.ES == 1`, Intel always; `fnstenv`/`fnsave` always). `emms` raises `#MF` on
    pending unmasked x87 exceptions and clears `TOP = 0` as well as `ftw = 0` (measured on Zen 4).
  - EVEX masked memory fault suppression is chosen per mnemonic from Zen 4 `ED_CROSS` differential measurements rather
    than assumed from SDM exception classes (`VEC_RDM` for element-wise ops vs `VEC_RD` for full-read NF ops such as
    `vperm*`, `vpshuf*`, `vpmadd*`, `vdbpsadbw`, `vpconflict*`, `vpmultishiftqb`, `vmov*dup`, `vinsert*`, `vcvtne2ps2bf16`,
    `vgf2p8affine*`; notably `vpshufbitqmb` suppresses per byte on Zen 4, and `vextract*` masked memory stores probe
    the full chunk). Aligned EVEX moves with all-zero `{k}` do not `#GP` on misalignment.
  - Crypto (AES-NI / VAES / VPCLMULQDQ / SHA / GFNI) is pure `constexpr`-table software (no host crypto instructions
    required); FMA3, F16C, and BF16 have bit-exact software fallbacks behind runtime host-feature checks.
  - XSAVE / XINUSE uses a deterministic content-based rule (`emu_xinuse`: SSE `MXCSR != 0x1F80` counts as in-use for
    `xgetbv 1` and `xsavec`, not `xsave`/`xsaveopt`, matching Zen 4) and drives `KUSER_SHARED_DATA.ProcessorFeatures[]`,
    `KUSER_SHARED_DATA.XState`, and `CONTEXT_XSTATE` in `KiUserExceptionDispatcher` / `NtContinue` / `NtGet/SetContextThread`
    dynamically from `e->cpuid`.
- 2026-12-02 — Non-blocking binary close & generation retirement (`async-close`, §6.4):
  - Closing a large binary previously froze the UI thread (~100–315 ms on 116 MB `amd_comgr_2.dll`, ~1 s on larger
    binaries / heavy decompile caches) due to synchronous `decomp_pool_before_free` worker waits + per-function `free()`
    loops, `analysis_free`/`listing_free`/`program_close` `VirtualFree`/`UnmapViewOfFile` teardown, analysis-worker
    joins, and `.pgcache` writes on dirty close.
  - Added a FIFO background reaper thread in `app/session.cpp` (`session_destroy_async`, `retire_generation`,
    `session_reaper_drain`, `session_reaper_shutdown`), per-store accounting + O(1) `decomp_pool_detach` /
    `decomp_pool_wait_unused` / `decomp_pool_free_detached`, `clisting_detach`, and `decomp_cmd_detach`. Dirty closes
    persist `.pgdb` synchronously and defer `.pgcache` writing to the reaper; app exit hides the window before draining.
- 2026-12-02 — Global RAM budget, dynamic decompile eviction, parallel search, and unified Settings window (§6.4, §6.7):
  - `core/ram_budget.*` adds a global integer GiB budget (`1..64 GiB`, GUI default half of installed RAM clamped to
    `[2, 32]`; `0`/unconstrained in CLI and tests) backed by throttled `K32GetProcessMemoryInfo` (`PROCESS_MEMORY_COUNTERS_EX`,
    tracking `max(WorkingSetSize, PrivateUsage)`) and `GlobalMemoryStatusEx`.
  - Concurrency scales from the RAM limit and throttles dynamically under memory pressure: the job pool (`zc/jobs.h`, limit hook
    `ram_budget_analysis_threads` set in `core/pg_runtime.cpp`) caps
    `job_threads()` and active `job_start()` workers (falling back to inline execution at cap), `decomp_pool.cpp`
    dynamically scales up to 16 workers (releasing idle/excess workers' `Decompiler`, `DecompTypeCache`, and `t_names`
    scratch immediately), and `find.cpp` (disassembly and C Ctrl+F scans, with `thread_local` caches in `listing.cpp`
    and `stack_names.cpp`) plus `search/insn.cpp` parallelize up to `ram_budget_search_threads()`.
  - `decomp_pool.cpp` derives dynamic `text_budget`, `out_budget`, and per-worker `code_budget` from live RAM headroom,
    fixes inactive-tab pinning so only the active tab's visible/near listing functions (`DCPRIO_IMMEDIATE..DCPRIO_NEAR`
    and active IL panel) stay pinned, and unloads distant `DecompOut` and compact C text (`fn.block`, returning
    `DPS_DONE -> DPS_TODO`) with a watermark hysteresis band (`sweep_stop_bytes < target_bytes`) and periodic `_heapmin()`
    so RAM settles near the configured limit without thrashing.
  - Exposed on the right of the GUI status bar via a compact log2-scaled `1–64 GB` slider (commits on drag release to
    avoid mid-drag eviction) and unified in a standalone Settings window (`app/settings_ui.cpp`, `File > Settings...`,
    `Ctrl+,`) consolidating Memory & Performance, Appearance, Listing & Search, Decompiler output options, and Storage.
- 2026-12-02 — **Decompile pool text budget: drop per-char kinds, chunked LZ4 + delta store, inactive-tab eviction, and streaming C search** (`core/lz4.*`, `app/decomp_text.*`, `app/decomp_pool.*`, `app/find_text.*`, `app/find.*`, `app/find_ui.cpp`).
  - Previously `DcPoolFunc` stored 1 byte of `DcTokKind` per character alongside rendered C text (`text.count * 2`),
    kept uncompressed per-function heap blocks across all open tabs with no eviction, and halted background/Ctrl+F
    decompilation at the text/RAM budget (`(stopped: text limit)`).
  - Removed stored `kinds` completely; `find_c_color_line()` (`app/find_text.*`) syntax-colors only the ~10–30 visible
    C rows rendered by the Find popup clipper on the fly (~1.8x immediate reduction).
  - Added a self-contained zero-allocation LZ4 raw block codec (`core/lz4.*`) and chunked store (`app/decomp_text.*`):
    completed functions pack into a 64 KiB raw staging buffer, lossless-delta-encode `DcPoolLine` offsets/RVAs (bit 31
    of line length marks `RVA_NONE`) and address refs, and seal into LZ4-compressed chunks read through thread-private
    8-slot LRU decompression caches keyed by monotonic `(store_id, chunk_id, chunk_gen)` (~5.1–5.4x total memory
    reduction vs the old layout, ~527 MB/s ingest, ~421 MB/s decompress+scan, lock-free under `ui_db_lock_shared`).
  - Inactive tabs' compact C text is evicted LRU when the shared RAM/text budget fills (`evict_texts` / `ensure_text_budget`),
    resetting evicted functions cleanly to `DPS_TODO` without disturbing the active tab or Ctrl+F target.
  - When the active tab alone still exceeds the RAM/text budget while Ctrl+F C-mode has an active query, workers switch
    to streaming mode: they decompile remaining uncached functions in batches, scan rendered lines against the active
    `FindQuery` directly on the worker threads with `find_in_lines`, deliver matching lines into `find.cpp`'s hit buffer
    for display and jump, and discard the full function text — letting Ctrl+F search 100% of functions regardless of
    binary size.
- 2026-12-02 — **Standalone binaries: Zstd-compressed bundled data in `RT_RCDATA`** (`cmake/embedded_data.cmake`, `cmake/scripts/pack_data.cmake`, `core/embedded.*`, `sig/sig_match.cpp`, `analysis/aot_program.cpp`, `types/typelib.cpp`).
  - `data/sigs/` (`msvc_x64`, `msvc_x86`, `runtime/nativeaot_x64`) and `data/typelibs/` (all 8 ABI libraries) total
    18.57 MB raw and compress to 3.05 MB (16.4%) with CMake's built-in Zstd level 19 (`file(ARCHIVE_CREATE ... FORMAT raw COMPRESSION Zstd)`).
  - Embedded as named `RT_RCDATA` resources (`PGDATA_SIG_*`, `PGDATA_TL_*`) in `peregrine.exe`, `peregrine-cli.exe`,
    and `peregrine-tests.exe`, decompressed lazily per arch / ABI via the vendored `zstd_decode()` when no on-disk
    directory (`PEREGRINE_SIGS`, `data/sigs`, `typelibs/`, or `data/typelibs`) is present. Local overrides and the
    dev tree keep priority; GitHub releases can upload `peregrine.exe` and `peregrine-cli.exe` directly as standalone
    downloads without a zip or `data/` folder.
- 2026-12-02 — **Non-blocking RAM eviction, system low-RAM guard (`LOW RAM` pill), and status bar polish** (`core/ram_budget.*`, `app/decomp_pool.cpp`, `app/views.cpp`, `app/settings_ui.cpp`).
  - `decomp_pool_on_budget_changed()`, `decomp_pool_frame_end()`, and `decomp_pool_set_find()` no longer run
    `evict_outs()` / `evict_texts()` / `_heapmin()` synchronously on the UI thread; they refresh derived limits and
    signal a worker thread to detach evicted `DecompOut*` into an unbounded `DcPoolTrash` and run `trash_free()` +
    `_heapmin()` completely off-lock.
  - `ram_budget_compute_for()` monitors `GlobalMemoryStatusEx.ullAvailPhys` against a hysteresis reserve floor
    (`clamp(total / 10, 1.5 GiB, 4 GiB)` engage, `+ clamp(total / 20, 512 MiB, 1.5 GiB)` clear). When system free RAM
    dips below the floor, it applies an invisible `effective_limit_bytes` below the user's configured limit without
    modifying the saved slider, caps background workers, triggers eviction, and shows a red `LOW RAM` pill in the
    status bar (and warning in Settings).
  - Status bar progress bars render inside `Dummy` rects so they never shift ImGui's line baseline for subsequent
    `SameLine()` status messages; left status text clips before the right-hand group; right-hand positioning uses
    `SetCursorPosX` (fixing `SameLine(x)` double-counting `WindowPadding.x`) and vertically centers the compact RAM
    slider; Decompiling and RAM tooltips anchor above the status bar with a high-water latched minimum width to prevent
    horizontal clamping jitter while numbers update.
- 2026-12-02 — **Unified Graph panel** (`app/graph_view.*`, `app/graph_canvas.*`, `app/calltree_view.*`, `graph/layout.*`, `graph/callgraph.*`):
  - Merged the separate `Graph` (CFG) and `Call graph` (Calls / Refs) panels into one `PANEL_GRAPH` with a segmented
    `CFG | Calls | Refs` toolbar switch and per-mode pan/zoom canvases (`PANEL_CALLGRAPH` removed; `LAYOUT_VERSION`
    bumped to 4 with `closed_panels` bitmask migration; `Ctrl+Shift+G` focuses `Graph` in Calls mode; `Calls` tree
    panel stays in the bottom-left dock with context menus to pivot into Graph).
  - Added horizontal (left-to-right) layout via clean coordinate transposition in `layout_graph` (`LayoutParams.horizontal`),
    defaulted Calls/Refs to LR with a toolbar toggle, added `CallSubgraph.edge_sites` and `include_imports` filtering.
  - Upgraded `GraphCanvas` and rendering across all themes (Light/Dark/named): adaptive subtle grid, rounded-corner
    orthogonal edges with two-pass foreground drawing, dashed edges (EH / tail calls / data refs), direction-aware
    arrowheads, multi-site midpoint pills (`xN`), edge hit-testing + double-click endpoint jump, theme-aware minimap
    with topology edges, bottom-left HUD legend + zoom pill, CFG block header bands + semantic role tags (`entry`,
    `loop`, `switch`, `tail`, `ret`, `trap`, `catch`), clicked-token highlighting, call/reference ancestor+descendant
    chain highlighting, delayed `listing_preview_tooltip` hover previews, node dragging in all 3 modes, inline `Ctrl+F`
    search, and full right-click context menus.
- 2026-12-03 — **Ctrl+F search speed & RAM-limit streaming fixes** (`core/jobs.*`, `app/decomp_pool.*`, `app/decomp_text.*`, `app/find_text.*`, `app/find.cpp`, `app/listing.cpp`):
  - **Streaming under RAM limit**: fixed the `DCPRIO_CLICKABLE` livelock under tight pressure (when `out_budget == 0`,
    `evict_outs` evicted clickable-ref `DecompOut`s immediately after hot-picking them) by skipping `DCPRIO_CLICKABLE`
    hot work under tight pressure; tracked `s_out_pinned_floor` so `request_budget_enforce` stops triggering 60 Hz
    exclusive-lock `evict_outs` scans over 100k+ functions when only hard-pinned entries remain; latched streaming mode
    with hysteresis, scaled streaming workers stably (`4..16` with 8 MiB code budget, `2` under `sys_low_ram`), raised
    streaming batching (`32` funcs / `2048` insns), made `pick_stream` O(1) when exhausted, throttled periodic
    `_heapmin()` / `enforce_budget()` off streaming batches, and replaced O(N^2) `drain_stream_hits` `memmove`s with
    an O(old + new) radix-sort + linear merge.
  - **Disassembly (non-C) search**: stopped engaging max-speed decompiler sweep when `c == false` and paused background
    decompilation while a non-C scan is active; added unthrottled `job_start_raw` / `job_threads_raw` for near-zero-RAM
    search waves; raised `SLICE` to 25 ms (still yielding immediately on `ui_db_wanted()`) and wave batch sizes; switched
    trigram Bloom filters to 1-hash-per-trigram with LUT canonicalization (halving build cost and cutting false positives
    on dense chunks); added sequential `fast_insn_at` and fast raw `listing_format` paths.
  - **Cached C search**: added `DcTextHdr::func`, lazy parallel-built per-chunk trigram Bloom filters (`DcTextChunk::bloom`),
    and lock-free `dc_text_scan_chunk()` (Bloom skip -> single decompress per chunk -> SIMD `find_has_anchor` per
    chunk/function -> lazy line decode only for matching functions), replacing function-ID-ordered waves that
    repeatedly decompressed the same chunks across threads and performed cumulative O(N^2) hit merges.

- 2026-12-03 — **C++ class support** (`db/db_decomp.cpp`, `analysis/rtti.cpp`, `analysis/depth.cpp`, `decomp/emit.cpp`,
  `api/cmds_depth.cpp`, `app/symtree_view.cpp`):
  - Enabled complete named record pointer types (`struct T *`, `const struct ns::T *`, struct typedef pointers) in
    `db_decomp_proto` for all programs (PDB, DWARF, user types, IL2CPP); `db_decomp_field` resolves C++ qualified /
    templated names directly via `types_find_tag` / `types_find` before falling back to `db_parse_type`, and drills
    into single-member base wrapper structs (`__base_FxShape.__vfptr`).
  - Added `rtti_name_functions` (MSVC + Itanium) to assign `<Class>::vfunc_<slot>` names to unnamed vtable slot
    functions in stripped binaries using `RttiBase` hierarchy ownership (skipping unrelated COMDAT-folded shares).
  - Added RTTI hierarchy / vcall helpers (`an_rtti_is_base`, `an_rtti_class_by_name`, `an_rtti_vtable_of`,
    `an_vtable_slot`, `an_rtti_method_name`, `an_rtti_vcall_resolve`) and decompiler vptr-store tracking
    (`infer_vptr_types`, dominator-aware base→derived ctor upgrade vs branch join to common RTTI base for factory
    return inference), resolving virtual calls as `obj->__vftable->method(obj, ...)` with devirtualized links when
    unique.
  - Added `class_info` (`class`) and `rtti_types` (`synth-classes`) commands, and enriched the GUI Symbols panel
    Classes tree with RTTI vtables, typeinfo entries, and direct base-class headers (`Class : Base`).

- 2026-12-03 — **Decompiler speed + columnar Deflate compact C-text storage** (`perf-decomp-speed-and-compression`):
  - **Decompiler layout, decode & pass wins** (`core/vec.h`, `ir/pir.*`, `ir/opt.cpp`, `ir/ssa.cpp`, `ir/idioms.cpp`,
    `ir/callargs.cpp`, `ir/x86_code.cpp`, `decomp/decomp.*`, `decomp/calls.cpp`, `decomp/ctree.cpp`, `decomp/emit.cpp`,
    `decomp/par.cpp`, `decomp/trace.cpp`):
    - Added an x86-64 fast-path decoder (`fast_decode64`) in `ir/x86_code.cpp` covering common non-prefixed/REX
      instructions directly into `DInsn`/`XOp`, verified 100% bit-identical to Zydis across `combase.dll` and cutting
      `Zydis.c` share in `export-pseudo-c` from ~3.0–3.7% to 0.58%.
    - Shrunk `PirVal` from 24 → 16 bytes (power-of-2 stride, 4 per cache line) by unioning `V_SSA::uses` with
      `V_CONST::var` and bit-packing `kind:2` + `vf:6`; packed 7 parallel `PirOptState` op arrays into two cache-local
      AoS structs (`PirOpMeta` 16B, `PirOpDce` 8B); added an 84-byte `g_pir_kind_flags` lookup table; skipped final
      `opt_end()` op snapshots when no further `pir_optimize()` calls follow.
    - Added L1-resident `u16 val_loc[]` table and single-block leaf fast paths in `ir/ssa.cpp` and `decomp/emit.cpp`;
      switched overwritten scratch buffers to `arena_push_array_raw`; eliminated per-call `Vec<u32>` heap churn in
      `pir_apply_inserts` and `emit_function`; memoized `sign_extract` in `ir/idioms.cpp`; returned `bool changed` from
      `pir_prune_calls`/`pir_idioms`/`pir_fix_returns`/`pir_join_call_outputs` to skip no-op `pir_optimize` passes.
    - Stored `u16 len` in existing `DcTok` padding (still 16B) to eliminate `strlen()` in `decomp_join`/`dc_text_render`/
      `ct_run_chars`, replaced token-copy loops with `memcpy`, eliminated $O(V \cdot N)$ signedness rescan in
      `collect_escaped`, avoided running `web_widths` twice when no `P_TRUNC` coalesce exists, and skipped `local_roles`
      under `DF_TYPES_ONLY`.
    - Tuned parallel lookahead (`PAR_SLOTS_PER_WORKER = 12`, `PAR_MAX_REDO = 2`, redo-gating when workers have lead
      ahead of `head`) and added fast-path `DEV_SUM` replay in `decomp/trace.cpp`.
    - Fast-pathed `vec_push(v, x)` in `core/vec.h` with `if constexpr (!__has_unique_object_representations(T))` so
      scalars and packed structs skip redundant zero-init while padded structs remain hash-deterministic.
  - **Self-contained RFC 1951 Deflate + columnar `DcTextStore` + slim pool** (`core/deflate.*`, `core/inflate.cpp`,
    `app/decomp_text.*`, `app/decomp_pool.*`, `app/find_text.*`, `app/find.cpp`):
    - Added a zero-dependency RFC 1951 raw Deflate encoder (`core/deflate.h/.cpp`, 3-byte epoch-indexed hash chains +
      lazy matching + Kraft-exact length-limited canonical Huffman) paired with `inflate_raw_fixed()` + 8-byte refill /
      10-bit fast table in `core/inflate.cpp`.
    - Upgraded `DcTextStore` to 128 KiB two-stream columnar Deflate chunks: Stream A holds `\n`-delimited line text
      (with lossless fallback if any line contains literal `\n`), Stream B holds delta-encoded func IDs + varint counts +
      zigzag-delta RVAs (`0 = RVA_NONE`) + sorted/deduped delta refs. Shrunk `DcTextSlot` 24 → 12 B and `DcPoolFunc`
      48 → 16 B (moving hot-only `DecompOut` metadata into heap `DcPoolOut`) and made `stream_mark` lazy.
    - Moved chunk Deflate compression completely off `ui_db_lock_bg()` (`dc_text_detach_open` → parallel off-lock
      `dc_text_compress_raw` → O(1) `dc_text_commit_compressed`).
    - Combined lazy per-chunk trigram Bloom filters (`DcTextChunk::bloom`) with two-stream Stream A inflation +
      whole-chunk SIMD `find_has_anchor` in both `dc_text_scan_chunk()` and `dc_text_chunk_may_match()`, skipping Stream B
      decompression and per-line decoding on non-matching chunks.
- 2026-12-03 — Fast OS-reclaimed GUI shutdown (`fast-shutdown`, §6.4):
  - After hiding the window on exit, the GUI previously ran `views_close_all()` → `session_reaper_shutdown()` /
    `decomp_pool_shutdown()` / `find_shutdown()` / `diff_ui_close()`, keeping the process alive while joining background
    workers and walking millions of heap blocks (`free()` / `VirtualFree` / `UnmapViewOfFile`) on a below-normal
    priority reaper thread.
  - Added `views_flush_for_exit()`, `project_ui_save_dirty()`, and `session_reaper_flush_saves()` (plus moving
    `an_cache_save` ahead of worker waits/frees in `reap_item` with `s_reap_saving` / `s_reap_fast_exit`). Default GUI
    exit now persists settings (`peregrine.ini`), dirty workspace/tab `.pgdb`s, and pending `.pgcache` writes, flushes
    stdio, destroys the window if still open, and calls `TerminateProcess(GetCurrentProcess(), 0)` so the OS reclaims all
    memory, handles, named pipes, GPU resources, and threads in bulk. Set `PEREGRINE_CLEAN_EXIT=1` to run the full
    user-mode teardown path instead (e.g. for leak checking).
- 2026-12-03 — **Compression pass (`perf-compression`)**:
  - **Zstd for `DcTextStore` + reusable scratch** (`third_party/zstd/zstd.c`, `core/zstd_block.*`, `app/decomp_text.*`,
    `app/decomp_pool.cpp`, `app/find.cpp`): upgraded vendored zstd 1.5.7 from decoder-only `zstddeclib.c` to full
    single-file `zstd.c`; switched `DcTextStore` Stream A (line text) to Zstd level 6 and Stream B (varint metadata) to
    Zstd level 3 with zero-checksum in-memory frames and per-worker reusable `DcTextCompScratch` / `ZstdBlockD` contexts
    (eliminating per-chunk heap scratch churn and unlocking the full 128 KiB window).
  - **Parallel chunked LZ4 for `.pgcache` + LZ4 hot-loop polish** (`db/an_cache.cpp`, `core/lz4.cpp`): bumped
    `CACHE_VERSION` to 7 with `CACHE_FLAG_LZ4`, compressing `.pgcache` payloads >= 16 KiB in 1 MiB chunks in parallel
    via `job_for` (`payload_hash` verified on stored compressed bytes before allocation; strict header/ratio bounds on
    read); added 8/16-byte fast paths to `core/lz4.cpp`.
  - **Fast `inflate.cpp` + `deflate.cpp` + `brotli.cpp`** (`core/inflate.cpp`, `core/deflate.cpp`, `core/brotli.cpp`):
    two-level Huffman tables (`FAST_BITS = 10` + inline subtables), compile-time `FIXED_HUFFS`, register-resident
    single-refill `codes()` fast loop with 8-byte / doubling match copies, bulk `memcpy` for `stored()` blocks,
    `constexpr LEN_CODE_LUT` in `deflate.cpp`, and zero-alloc `inflate_raw_fixed()` + 9-bit table in `brotli.cpp`.
  - **Single-shot `zstd_decode()` + exact-sized embedded data + Zstd GUI fonts** (`core/decompress.*`, `core/embedded.*`,
    `cmake/embedded_data.cmake`, `cmake/scripts/pack_data.cmake`, `app/gui.rc`, `app/theme.cpp`): bomb-safe single-shot
    `ZSTD_decompressDCtx()` fast path in `zstd_decode()` plus `zstd_decode_exact()` fed by build-time `embedded_sizes.inc`
    (eliminating 7 `realloc`s and streaming copies on embedded sigs/typelibs); packed `Inter-Regular.ttf` and
    `Inter-Medium.ttf` into GUI-only `PG_EMBEDDED_GUI_RC` (`829 KB -> 344 KB`), keeping `peregrine.exe` size virtually
    flat (+10.5 KiB net) despite adding the Zstd encoder.
- 2026-12-03 — O(1) overlapping-instruction deduplication (`analysis/overlaps.cpp`, `analysis/internal.h`):
  `known_overlap()` previously scanned `Builder.overlaps` linearly, turning heavily obfuscated binaries with >1M
  overlapping streams (e.g. `Overwatch_loader.dll`, 1.4M overlaps) into an O(N^2) hang during `AP_DISCOVER` round 1.
  Added a lazy `HashMap overlap_seen` on `Builder` (cleared each round in `discover()`, freed in `free_builder()`),
  short-circuited by `BF_OVERLAP` before probing (`Overwatch_loader.dll` total analysis: hang -> 2.1 s across 4 rounds;
  regression test: `test_overlaps_scale`).
- 2026-12-03 — Debug crash reporter (`core/crash.*`, §6.21): enabled automatically in Debug builds (`PG_CRASH_REPORT=1`,
  opt-in in Release via `-DPG_CRASH_REPORT=ON`). Pre-created clean-stack writer thread captures unhandled SEH exceptions,
  `SIGABRT`, invalid-parameter / purecall, and Debug CRT assertions into `<exe_dir>\crashes\crash-*.txt`, `latest.txt`,
  and `.dmp` with symbolized stacks for all named threads, Zydis disassembly at `RIP`, sentinel-annotated registers/fault
  address, and a lock-free breadcrumb ring buffer (`tests/test_crash.cpp`).
- 2026-12-03 — `.pdata` function isolation, hoisted jump-table bases, PE IAT range, and API-hash seed caps
  (`analysis/cfg.cpp`, `analysis/discover.cpp`, `analysis/switch.cpp`, `fmt/pe.cpp`, `ir/x86_code.cpp`,
  `analysis/apihash.cpp`):
  - `claim()` in `cfg.cpp` now respects `.pdata` (`RtFunc`) ownership boundaries so bogus cross-function branches in
    obfuscated binaries cannot steal blocks from other `.pdata` functions, and `FN_CALL`/`FN_JUMP` in `discover.cpp`
    reject targets inside a `.pdata` entry's interior (`rt && rt->root != rva`). Fixes blank decompilations of
    `_DllMainCRTStartup` callees (`dllmain_dispatch`, `__security_init_cookie`, `ord_1`) in `Overwatch_loader.dll`
    (functions: 74 272 -> 6 886; `dll_x64_o2.dll` PDB recall: 99.3% -> 99.8%).
  - `resolve_one()` in `switch.cpp` now runs `const_reaching()` on indexed memory base registers when a slice stops at
    a merge point (e.g. loop-hoisted `lea rbx, [table]` before a loop header / CFF dispatcher), recovering all 4
    `DllMain` switch cases in `Overwatch_loader.dll`.
  - Stored PE `IMAGE_DIRECTORY_ENTRY_IAT` (`iat_rva`, `iat_size`) on `Image` and excluded it in `import_overlaps()` so
    runtime-patched IAT slots without parsed `Import` descriptors aren't constant-folded into raw hint/name RVAs.
  - Capped distinct custom seeds / XOR keys in `apihash_crack()` at 256 each (preventing 14 s blowups on obfuscated
    binaries with thousands of random constants). Regression tests: `tests/test_pdata_decomp.cpp`.
- 2026-12-04 — Removed hand-rolled x86-64 fast-path decoders (`arch/x86_fast.*`, `tests/test_x86_fast.cpp`, and
  `ir/x86_code.cpp::fast_decode64`, ~1,653 LOC total) while keeping `zyd_decode_ops` / `zyd_decode_visible` in
  `arch/zyd.h`: isolated A/B benchmarks across 4 System32 x64 DLLs (`ntdll`, `shell32`, `combase`, `windows.storage`,
  `PEREGRINE_NO_ANALYSIS_CACHE=1`) showed `x86_fast_decode_ops64` gave ~0% gain, `ir/x86_code.cpp::fast_decode64`
  (untested duplicate) gave ~2–4% on `export-pseudo-c`, and `x86_fast_decode64` gave ~5–9% wall on `open`; only bulk
  `export-listing` saw a large speedup (~1.55x via `x86_fast_format64`, 132 ms -> 205 ms across 4 DLLs), which does
  not justify maintaining two parallel x86-64 decoders alongside Zydis.
- 2026-12-04 — No loaded name points into `Image.mem`: `image_load` ends with `image_detach_mem_strings` (imports,
  exports, file symbols, segment long names → arena copies). `mem` is reallocated when segments are appended (patch
  growth `.pgpatch`, memory map edits, VM modules); the PE loader's names pointed into it, so after a growing patch
  the re-analysis (`an_cache_key` hashing `Program.syms`) and the Exports panel read freed memory (GUI crash on
  `amd_fidelityfx_vk.dll`). Replaces the .NET hook's private copy.
- 2026-12-04 — C function editor moved from a floating window into a docked panel (`PANEL_CEDIT`, tab next to the
  listing) and given a purpose-built code editor widget (`app/code_edit.*`, §6.7) instead of `InputTextMultiline`:
  ImGui's text input can't color text, and overlay tricks over it can't add line numbers, completion or smart indent
  cleanly. Function-sized sources make a flat buffer with a full line re-index per edit cheap; no third-party editor
  (dependency rule).
- 2026-12-04 — Edit function test compile in the background: only the compiler process (or TinyCC, already behind
  its own lock) runs off the UI thread; preparing the source and linking read the program, analysis and database, so
  they stay on the UI thread rather than snapshotting those or locking against edits. Compile & Patch stays
  synchronous (it waits for a running test compile first).
- 2026-12-04 — The patch area is no longer one RWX `.pgpatch`: code lives in R-X `.pgpatch` runs, new writable data
  in RW- `.pgdata` runs on pages of its own. RWX sections stop drivers loading under HVCI, get flagged by AV / EDR,
  draw `ld` warnings and SELinux / PaX denials. One cursor with page-aligned data runs (instead of two regions) keeps
  every handed-out address stable without reserving space; it costs up to a page per change with data. Writable data
  no longer forces growth: code that fits stays in place with only its data in `.pgdata`. `.pgdb` records keep their
  size (`PatchChange.flags` / `rw_off` in former padding, `grow_align` in the meta reserve); older records have no
  writable part and load as all R-X.
- 2026-12-04 — **libzcomms**: the code peregrine shared with our other Win32 / ImGui apps (core containers, JSON,
  mmap, UTF-8 / 16, crash reporter, jobs, BCrypt, base64 / FNV, app folders, atomic file writes, compiler process
  runner, MCP pipe server / bridge / JSON-RPC, the GUI shell pieces) now comes from the `third_party/libzcomms`
  submodule (https://github.com/0xrsp/libzcomms) instead of per-app copies; include `zc/<name>.h`. Peregrine keeps
  `Rva` (`core/types.h` wraps `zc/types.h`) and its own settings: `core/pg_runtime.*` configures jobs (RAM budget,
  `PG_NO_JOBS`) before `main` and the crash report format (Zydis at RIP, RAM line, `PEREGRINE_*` variables). Built
  without `/guard:cf` (`ZCOMMS_CFG=OFF`: no CFG at link, sort / hash callbacks are hot). Behaviour changes, all on
  failure / hostile paths (libzcomms `docs/migration/*.md`): atomic writes use a random `<path>.<16 hex>.tmp` created
  with `CREATE_NEW` and no reparse-point following (was a fixed `<path>.tmp`); stricter JSON-RPC id / arguments
  validation; `mcp --attach` only accepts `\\.\pipe\` names and relays bytes exactly; the GUI's MCP pipe carries
  an integrity label at the GUI's own level, so an elevated GUI no longer takes requests from non-elevated
  processes (`PIPE_SERVER_NO_INTEGRITY_LABEL` would restore that; kept off on purpose).
- 2026-12-05 — C recompiler compiler lookup (`export/crecompile.cpp` `find_compiler`): custom compiler path, then
  the user's search folders (Settings > Decompiler, `CompilerSearchPaths` in peregrine.ini, `;`-separated,
  `<dir>\<exe>` or `<dir>\bin\<exe>`), then PATH; clang / clang-cl also in `Program Files\LLVM\bin`; cl.exe last
  from the newest Visual Studio with the C++ tools (vswhere, once per process), `bin\Hostx64\<x64|x86>` by the
  binary's arch. That cl runs without vcvars: the generated source includes no headers and is only compiled (`/c`).
  The old `C:\software\clang*` probe (one dev machine's layout) is gone.
- 2026-12-05 — **Security pass** (libzcomms `f046fe9`: JSON caps `JSON_MAX_DEPTH` 64 / `JSON_MAX_NODES` 4M, so a
  hostile asar / node_pkg / apk / project JSON can't grow the node table without bound; hash-map slots seeded per
  process, so keys taken from an untrusted binary can't be precomputed to collide; children get
  `NoDefaultCurrentDirectoryInExePath=1`). Recompiler: compilers only through the safe program search (§6.7; was
  `SearchPathW(nullptr, ...)`, which tries the exe's and the current folder first, and a relative custom path checked
  against the current folder), temp files with random names created `CREATE_NEW` (were `pg_recomp_<pid>_<seq>` with
  `CREATE_ALWAYS`, which follows a planted link). Both mains start with `pg_harden_process` (`core/pg_runtime.*`):
  `harden_dll_search` (run-time DLL loads from System32 only; static imports the same via `/DEPENDENTLOADFLAG:0x800`)
  and the image-load (no low-label DLLs, System32 first), extension-point (no AppInit DLLs, legacy hooks / IMEs,
  LSPs) and process-DACL (same-user processes get query / synchronize / terminate only: no memory access, no remote
  threads; a debugger must start peregrine or run elevated) mitigations. Not applied: the thread DACL (the profiler
  and the crash reporter suspend and read their own threads through `NtGetNextThread`, which it denies) and "no
  remote images" (the TinyCC DLLs load on demand from the exe's folder, which may be a share). User-chosen exports
  that wrote with `CREATE_ALWAYS` (`oplog` export / merge, `emu_dump`, `extract_members`, `typelib_export --out`, `.pgsig` files) use
  `file_write_atomic_ex` like the other exports: a link at the target is replaced, not written through, and a failed
  write keeps the old file. A project's custom database path may no longer name an alternate data stream.
- 2026-12-05 — **No GUI-only operations**: the features that existed only in the GUI (memory map editor, patch
  history, C recompile, Ctrl+F over the C, segment entropy, the user's cursor / tabs) are command rows, so MCP agents
  have them. The shared cores moved out of `app/` (`export/patch_history.*`, `fmt/entropy.*`); GUI-attach commands go
  through `CmdCtx.ui` hooks instead of `app/` calls, keeping `peregrine_core` free of UI code.
- 2026-12-05 — **Self-update (`libextupdate`) & centralized version**: `src/core/version.h` (`PG_VERSION_STR` /
  `PG_VERSION_RC`, bumped to `0.5.0`) is the single source of truth shared by `VERSIONINFO` resources (`gui.rc`,
  `app.rc`), `mcp.cpp` (`SERVER_VERSION`), the About popup, and `ExtupConfig::current_version`. `third_party/libextupdate`
  (git submodule, required via `require libextupdate third_party/libextupdate` and reusing `libzcomms`'s `zc_*` targets) links into `peregrine`
  (GUI) only — `peregrine_core` and `peregrine-cli` stay offline. `app/update_ui.*` runs `extup_init` in `wWinMain` after
  `settings_init` (for persisted `SkipUpdateTag`) and before window / session setup (exiting immediately on
  `EXTUP_INIT_EXIT`), starts a silent background check after `host_ui_start` when `CheckUpdates` is on and not in a
  scripted run (`--keys` / `--state-out` / `--exit`), wakes the loop via `session_notify()`, prompts with a `"Software
  Update"` `BeginPopupModal` (silent checks never pop up errors / up-to-date / disabled dialogs), adds Help → Check for
  updates and Settings → Updates (opt-out), and calls `extup_shutdown` right before `TerminateProcess` / exit.

## 13. Open questions

Open questions are in [PLAN.md](PLAN.md).

Closed: MCP attach to the running GUI (named pipe, done in M3, §12); PDB via an own MSF / PDB reader, not
DbgHelp / DIA (done in M4, §6.11); analysis cache size (separate `.pgcache`, §12); managed / bytecode formats
(MANAGED.md adopted 2026-12-02, §12).

## 14. Measured notes

Newest first. Older sections keep the numbers of their time; later passes (e.g. the analysis performance pass)
supersede earlier timings of the same thing.

### Compression pass (`perf-compression`, 2026-12-03, release)

Head-to-head vs `dev` (`c6a3cf0`):

| Benchmark / Metric | Before (`dev`) | After (`perf-compression`) | Delta |
|---|---:|---:|---|
| `inflate_raw_fixed` (16 MiB word-salad, 1T) | 774.4 MB/s | **1 601–1 687 MB/s** | **2.1x faster** |
| `lz4_decompress` (16 MiB, 1 MiB chunks, 1T) | 1 103.0 MB/s | **1 986–2 089 MB/s** | **1.8–1.9x faster** |
| `embedded_data_load` (`win32-x64.pgtypes`, 4.15 MB) | 805.9 MB/s (5.15 ms) | **906–962 MB/s (4.32–4.58 ms)** | **1.15–1.19x faster**, 0 reallocs |
| `DcTextStore` 4k `shell32.dll` funcs (8.67 MB raw) — stored RAM | 1 276 750 B (6.79x) | **1 222 174 B (7.09x)** | **4.3% smaller** (Zstd L6/L3) |
| `DcTextStore` 4k `shell32.dll` funcs — 1T ingest | 115.0 MB/s (75.4 ms) | **159.5 MB/s (54.3 ms)** | **1.39x faster** |
| `DcTextStore` 4k `shell32.dll` funcs — 1T cold / common Ctrl+F scan | 334.3 / 510.9 MB/s | **388.3 / 712.8 MB/s** | **1.16x / 1.40x faster** (30 547/30 547 hits) |
| `.pgcache` `ntdll.dll` size | 13.59 MiB | **7.04 MiB** | **1.93x smaller** |
| `.pgcache` `shell32.dll` size / analyze+save / reopen | 50.64 MiB / 244.6 ms / 64.3 ms | **26.52 MiB / 234.9 ms / 61.3 ms** | **1.91x smaller**, faster save & reopen |
| `peregrine.exe` size (incl. Zstd encoder + Zstd-19 Inter fonts) | 11 185 664 B | **11 196 416 B** | **+10.5 KiB net** (fonts 829 -> 344 KB) |

### Fast GUI shutdown (`fast-shutdown`, 2026-12-03, release)

Scripted GUI runs (`--keys "... @" --state-out ... --ini ... --exit`, timing from `@` state write to process exit,
which includes one ~16 ms vsync frame before `--exit` triggers):

| Scenario | Working Set | Clean exit (`PEREGRINE_CLEAN_EXIT=1`) | Fast exit (default) |
|---|---:|---:|---:|
| `amd_comgr_2.dll` (116 MB), immediate exit after analysis | 1.3–1.4 GB | 298.9 ms | **37.9 ms** |
| `amd_comgr_2.dll`, Ctrl+F C-mode sweep (~20k funcs decompiled, 15/16 pool workers active) | 2.3–2.5 GB | 296.5 ms | **16.6 ms** |
| `amd_comgr_2.dll` + `amd_comgr.dll` (216 MB total), Ctrl+F C-mode sweep (~23k funcs decompiled) | 2.8–3.1 GB | 360.4 ms | **29.1 ms** |
| `amd_comgr_2.dll`, `Ctrl+W` (reaper active) + immediate exit | 1.2 GB | 109.5 ms | **33.2 ms** |

Also verified real `WM_CLOSE` on `edgehtml.dll` with an attached `peregrine-cli mcp --attach` client: GUI exits with
code 0 (60.1 ms including idle wait wakeup), saves window placement to `.ini`, and the attached MCP bridge exits cleanly
with code 0.

### Decompiler speed + columnar Deflate compact C-text storage (`perf-decomp-speed-and-compression`, 2026-12-03)

- **Compact C-text memory & Ctrl+F speed** (real `shell32.dll` all 32 695 funcs; Steam `libcef.dll` 220 MB, 631 950
  funcs / 45.3M insns via stride-16 sample = 39 497 funcs extrapolated to full binary):

| Binary | Metric | Before (`dev`, 64 KiB LZ4) | After (128 KiB columnar Deflate) | Delta |
|---|---|---:|---:|---:|
| `cpp_x64_o2.exe` (716 funcs) | Compressed text store | 537 KiB (2.89x) | **235 KiB (6.74x, 11.99x vs old)** | **2.29x smaller** |
| `shell32.dll` (32 695 funcs, 40.0 MiB raw) | Compressed text + structs | 12.74 MiB + 2.25 MiB = 15.0 MiB | **5.58 MiB (7.17x) + 0.9 MiB = 6.5 MiB** | **2.31x smaller** |
| `shell32.dll` (all 32 695 funcs) | 16T Ctrl+F scan (rare / common) | — | **9.7 ms (4.3 GB/s) / 20.1 ms (2.1 GB/s)** | 112.2 MB/s 1T ingest |
| `libcef.dll` (631 950 funcs, 1.16 GiB raw) | Compressed text store | 442.1 MiB (2.63x) | **194.2 MiB (5.97x)** | **2.28x smaller (-248 MiB)** |
| `libcef.dll` (631 950 funcs) | Fixed per-func arrays (`DcTextSlot` + `DcPoolFunc` + marks) | 48.8 MiB (24B + 48B + 5.4 MiB) | **19.8 MiB (12B + 16B + 3.0 MiB)** | **2.46x smaller (-29 MiB)** |
| `libcef.dll` (all 631 950 funcs) | **Total in-memory C text + pool tables** | **~491 MiB** | **~214 MiB** (< binary on disk!) | **2.29x smaller (-277 MiB)** |
| `libcef.dll` (all 631 950 funcs) | Est. 16T Ctrl+F scan (rare / common) | — | **~257 ms (4.7 GB/s) / ~493 ms (2.5 GB/s)** | 88.5 MB/s 1T ingest |

- **Decompiler speed** (100% bit-identical hashes vs `dev` `c13d783`, 0 `OUTPUT CHANGED` across all 5 System32/SysWOW64
  DLLs, x64 + x86):
  - `libcef.dll` 16-thread decompile (39 497-func strided sample): **8.52 s → 6.91 s (1.23x faster, 4 636 → 5 718 funcs/s)**.
  - Single-threaded `export-pseudo-c` on `ntdll.dll`: **1.15x wall / 1.26x CPU**; `Zydis.c` share dropped **~5.1x**
    (2.96% → 0.58%).
  - Parallel 5-DLL `export-pseudo-c` (`ntdll`, `shell32`, `windows.storage`, `combase`, SysWOW64 `ntdll`): CPU ms
    **63 050 → 56 567 ms (1.115x)**, `par:refed` down ~10–23%, `ntdll.dll` wall **690.6 → 635.5 ms (1.09x)**.
  - Verified with full release test suite including new `tests/test_deflate.cpp` (1 499 checks), updated
    `tests/test_find.cpp` (covering `dc_text_scan_chunk`, whole-chunk pre-screen, and off-lock compress/commit),
    `test_odr`, and warning-free `release` + `debug` builds.

### Ctrl+F search speed & RAM-limit streaming (`perf-search-speed`, 2026-12-03, release build)

GUI scripted benchmarks (1 ms `Process.WaitForExit` wall timing) on `C:\Windows\System32\amd_comgr_2.dll` (120 334 funcs,
28.5 M listing lines) and `C:\Windows\System32\edgehtml.dll` (100 960 funcs, 114 MiB raw C text):

| Scenario | Before | After | Improvement |
|---|---:|---:|---|
| C streaming under 1 GiB RAM limit (`amd_comgr_2.dll`, 4 s sample) | 985 funcs (stalled) | 13 614 funcs | **13.8x** throughput, zero livelock/stalling |
| Disassembly (non-C) search, 1 GiB RAM limit (`amd_comgr_2.dll`, 2 queries) | 13 946 ms | 967 ms | **14.4x** faster |
| Disassembly (non-C) search, 16 GiB RAM limit (`amd_comgr_2.dll`, 4 queries) | 2 916–8 229 ms | 1 691–2 272 ms | **1.3x–4.9x** faster (cold Bloom 3.26 -> 1.83 ms) |
| Cached C search after full decompile (`edgehtml.dll`, 12 queries) | 2 127 ms | 315 ms | **6.75x** faster total wall (0 ms decompile regression) |

### Decompile pool compact C-text budget (`decomp-pool-text-budget`, 2026-12-02, release build)

- `cpp_x64_o2.exe` (716 decompiled functions): old layout (`lines + refs + text + kinds`) 2.69 MiB -> no-kinds raw
  1.52 MiB -> 64 KiB delta+LZ4 chunks **537 KiB** (**2.89x** LZ4, **5.13x** vs old); streaming under a 4 KiB budget
  (23 cached, 693 streamed) produces 100% identical hits (1,684/1,684 lines & RVAs).
- `C:\Windows\System32\shell32.dll` (8,000-function sample of 32,695 functions): old layout 24.78 MiB (~101.3 MiB full)
  -> no-kinds raw 13.89 MiB (~56.8 MiB full) -> 64 KiB delta+LZ4 chunks **4.56 MiB** (~**18.6 MiB** full; **3.05x** LZ4,
  **5.44x** vs old); ingest+compress **527 MB/s** raw, full decompress+`find_in_line` scan **421 MB/s** raw (~35 ms for
  8,000 functions).

### Async binary close (2026-12-02, `async-close`, release, `C:\Windows\System32\amd_comgr_2.dll`, 116 MB, 120 334 funcs, 28.5 M lines)

GUI scripted close (`peregrine.exe amd_comgr_2.dll --keys "..." --state-out ... --exit`, `close_ms` on UI thread):

| Scenario | Before | After | Notes |
|---|---:|---:|---|
| Immediate `Ctrl+W` after analysis | 96.34 ms | 0.02 ms | 8/8 pool workers active; detached in O(1) |
| `Ctrl+W` after 4 s Ctrl+F sweep (1 197–1 343 funcs decompiled) | 312.73 ms | 0.03 ms | pool store + arenas + worker wait moved to reaper |
| `edgehtml.dll` (24.8 MB) close / reopen / multi-tab / `Ctrl+R` | — | 0.01–0.02 ms | verified clean reopen and shutdown |

### x86-64 fast-path decode/format & hot-path pass (2026-12-02, `perf-decode-hotpaths`, profile preset, 5 System32/SysWOW64 DLLs, `PEREGRINE_NO_ANALYSIS_CACHE=1`)

`peregrine-cli bench` (`--repeat 2` on `ntdll.dll`, `shell32.dll`, `windows.storage.dll`, `combase.dll`, SysWOW64 `ntdll.dll`),
100% bit-identical hashes vs `dev` (`643ef4a`):

| Operation (5-DLL total) | Before (ms / cpu ms) | After (ms / cpu ms) | Speedup (wall / cpu) |
|---|---:|---:|---:|
| `open` | 963.8 / 3229.9 | 718.8 / 2366.6 | **1.34x / 1.36x** |
| `export-listing` | 215.7 / 2408.2 | 111.0 / 1370.4 | **1.94x / 1.76x** |
| `export-pseudo-c` | 7499.5 / 66582.5 | 5775.3 / 61420.6 | **1.30x / 1.08x** |
| `export-json` | 84.9 / 84.2 | 76.1 / 75.8 | 1.12x (baseline noise ref) |

- Post-fast-path profile (`ntdll` + `shell32` + `windows.storage` + `combase`): `Zydis.c` CPU share dropped from 24.5–34.8% → **2.2%** in `an:prepare`, 34.0–39.3% → **0.8%** in `an:xrefs`, and 28.6% → **2.8%** in `export-listing`.
- Verified with `tests/test_x86_fast.cpp` (0 mismatches across 200k random/biased fuzz sequences + `basic_x64_o2.exe`) and all 486 release tests (1 153 736 checks, 0 failed).

### Cache-locality & temporality pass (2026-12-02, `perf-locality`, profile preset, System32 DLLs, `PEREGRINE_NO_ANALYSIS_CACHE=1`)

`peregrine-cli bench` (`--repeat 2` for full analysis + `export-pseudo-c`, `--repeat 3` for analysis-only including `mshtml.dll`),
100% bit-identical hashes vs `dev` (`dd84d61`), verified with and without `PG_NO_JOBS=1`:

| Binary | Operation | Before (ms / cpu ms) | After (ms / cpu ms) | Speedup (wall / cpu) |
|---|---|---:|---:|---:|
| `shell32.dll` | `open` | 274.4 / 851.0 | 197.0 / 921.3 | **1.39x** |
| `windows.storage.dll` | `open` | 597.6 / 1687.7 | 289.5 / 1244.2 | **2.06x** |
| `combase.dll` | `open` | 175.0 / 472.0 | 138.8 / 495.4 | **1.26x** |
| **3-DLL total** | **`open`** | **1047.0 / 3010.7** | **625.3 / 2660.8** | **1.67x** |
| `mshtml.dll` (analysis-only, ×3) | `open` | 956.4 / 2889.8 | 667.9 / 2815.2 | **1.43x** |
| `shell32.dll` | `export-pseudo-c` | 2226.5 / 22460.2 | 2060.3 / 19191.2 | **1.08x / 1.17x** |
| `windows.storage.dll` | `export-pseudo-c` | 2233.0 / 25677.7 | 1655.6 / 20827.9 | **1.35x / 1.23x** |
| `combase.dll` | `export-pseudo-c` | 1131.7 / 12882.3 | 994.1 / 10753.8 | **1.14x / 1.20x** |
| **3-DLL total** | **`export-pseudo-c`** | **5591.2 / 61020.1** | **4710.0 / 50772.9** | **1.19x / 1.20x** |

- Key profiler deltas across the 3-DLL `export-pseudo-c` suite: `pir_optimize` 34.4 → 25.4 s, `pir_build_ssa` 8.4 → 5.3 s,
  `assign_vars` 6.8 → 4.1 s (`new_var` 3.2 s → eliminated), `pir_prune_calls` 2.9 → 1.5 s, `an_func_at` 1.4 → 0.4 s,
  `readonly_addr` 1.1 s → eliminated, `RtlSizeHeap` 2.0 → 0.8 s, worker redo PIR reuse 48 912 / 48 961 (99.9%).
- Analysis phase deltas (`an:discover` ~1.93x faster, `an:sigs` 3.1x faster, `an:strings` 2.0x faster, `block_at` 44x faster).

### Emulator ISA completion & lockstep (2026-12-02, release, AMD Zen 4 host, Windows 11 26300 with 10.0.26100.9974 DLLs)

All 8 ISA groups merged into the emulator (default CPUID model `v3`, opt-in `full`):

| Group | Mnemonics | Diff forms | Notes |
|---|---:|---:|---|
| MMX (`ops_mmx*.cpp`) | 87 | 350 (+ 16 snippets) | shared x87 register file, `#MF` + `#PF` state verified |
| x87 (`ops_x87.cpp`) | 92 | 171 (+ 19 snippets) | 580-stub host x87 table, 16/32-bit env, vendor FIP/FDP/FOP |
| AVX moves / k / gather (`ops_avx_mov*`, `ops_kmask`, `ops_gather`) | 182 | 429 | `avx2 copy+scan`: 109 M insns/s; restartable gather/scatter faults |
| AVX integer (`ops_avx_int.cpp`, `ops_sse_str.cpp`) | 167 | 746 | VEX/EVEX int, VNNI, IFMA, VBMI/VBMI2, BITALG, `vpcmpXstrX` |
| AVX permutes (`ops_avx_perm*.cpp`) | 94 | 415 | blends, permutes, shuffles, packs/unpacks, down-conversions |
| AVX FP / FMA3 / F16C / BF16 (`ops_avx_fp*.cpp`) | 197 | 593 | bit-exact software fallbacks for FMA3, F16C, BF16 (4 902 checks) |
| Crypto + SSE4a (`ops_crypto*.cpp`, `ops_sse4a.cpp`) | 30 | 169 (+ 6 unit) | pure software tables; crypto mix: 44 M insns/s |
| XSAVE / XState (`ops_xsave.cpp`, `win/peb.cpp`, `win/except.cpp`) | 14 | 5 (+ 3 407 checks) | byte-exact `KUSER_SHARED_DATA.XState`, real `ntdll` XState APIs |

- **Registered differential suite (`--emu-diff`)**: **3 915 forms** × 64 iterations in the suite (and 2 000 iterations
  per group on each branch), **0 failing** (12 VEX AVX-VNNI / AVX-IFMA forms + `ud2` `#UD`-noted on both sides on Zen 4
  and covered by unit tests).
- **Lockstep (`--emu-lockstep`, now comparing full `zmm0–31` and `k0–7`)**: **0 mismatched, 0 unimplemented
  (100.0000% accuracy)** across all 10 fixture runs (incl. `emu_nocrt` full + free run, `emu_hello` loader/main/`/MD`,
  `emu_cppeh`, `emu_behave`, `emu_threads`, `emu_sys_hello`, `emu_sys_files`; `max_unimplemented` thresholds lowered to
  `0`) and across System32 console tools (`findstr /?`, `sort`, `where notepad.exe`, `cmd /c echo hi`), 200k steps from
  `initbp` and 250k steps from `entry`, both default (`v3`) and `--host-cpuid` (~60–72k steps/s).

### Big-binary loading, second pass (2026-12-02, release, 16 logical processors, machine shared with other work)

Overwatch's `BlizzardBrowser\libcef.dll` (243 MB, 577 778 functions, 72.7 M listing lines, 1.11 M C-listing blocks;
`PEREGRINE_NO_ANALYSIS_CACHE=1`):

**GUI open** (`peregrine.exe libcef.dll --keys "@" --state-out ... --exit`, base `153f68f` vs after):

| Step | Before | After | Notes |
|---|---|---|---|
| Analysis (`analysis_ms`) | 24.4 s | 18.9 s | worker thread |
| Listing index (`index_ms`) | 2.0 s | 0.41–0.55 s | ~4–5x; ~4 KiB chunks + entropy on jobs |
| First-frame UI freeze (`panels_ms_max`) | 1.9 s | 0.23–0.26 s | ~7–8x; C listing `cut_blocks` replaced by `LsFuncLines`; ~230 ms left in `members_view` |
| Total before usable | ~28.3 s | ~19.7 s | |

**CLI `info --no-db`** (four interleaved rounds, base `153f68f` vs after, ~46 % background host load):

| Pass | Before (4 rounds, median) | After (4 rounds, median) | Notes |
|---|---|---|---|
| `switches` | 1.93–2.91 s (2.41 s) | 1.58–2.04 s (1.64 s) | two-list refs (`sw_refs` + `sw_recent` + `sw_jumped`) |
| `cfg` | 2.25–2.84 s (2.66 s) | 2.05–2.53 s (2.17 s) | parallel `reorder`; `assign_blocks` stays serial |
| `noreturn` | 0.73–0.91 s (0.86 s) | 0.61–0.88 s (0.72 s) | parallel caller evidence |
| `dynimports` | 7.28–12.43 s (10.79 s) | 6.59–9.10 s (8.04 s) | parallel hash-function discovery (~7.0 → 4.8 s on a quiet run) + decoy belief check |
| `total` | 19.7–28.5 s (25.9 s) | 20.7–25.4 s (21.4 s) | |

- **API-hash belief with decoy dictionary**: `libcef.dll` chance export-hash cracks 16 206 → 0 (19 373 → 4 229
  run-time lookups, 3 891 uncracked candidates). Every real crack in `hashimp`, `lazyimp` and `dynimp` fixtures is
  kept (two `dbghelp.dll!dh` empty-name FNV-basis artifacts removed). System DLLs (System32 / SysWOW64), Deadlock
  `client.dll` and `v8.dll` keep identical `dynimports` and `export-listing` outputs; before the belief change,
  `analysis-digest` and `export-listing` matched across all 21 bench binaries.
- **Dropped experiments**: gap-decode cache (slower in A/B); guessing the final noreturn set from `.pdata` to skip
  discovery rounds (unreached EH continuations belonged to root functions, failed on `libcef.dll` and changed
  `client.dll` from 189 → 190 noreturn functions).

### Profiler-guided speed pass (2026-12-02, profile preset, 16 logical processors, machine shared with other work)

`peregrine-cli bench` over 16 system DLLs (System32 ntdll, kernel32, kernelbase, user32, combase, rpcrt4, ucrtbase,
msvcrt, crypt32, dxgi, oleaut32, ws2_32, sechost, shell32; SysWOW64 ntdll, kernel32), type libraries next to the exe,
no signature folder, best of 2 per round, two alternating rounds; ms of wall time, base 7108e55 vs after. Every output
identical (bench hashes).

| Operation (16 DLLs) | Before | After | Speedup | CPU before → after |
|---|---|---|---|---|
| open (load + analysis) | 1 492 / 1 536 | 1 150 / 1 460 | 1.05–1.30x | 2.5–2.7 s → 2.8–3.3 s |
| export-pseudo-c | 37 416 / 39 064 | 9 894 / 11 556 | 3.4–3.8x | 37–39 s → 96–107 s |
| export-listing | 4 193 / 4 928 | 278 / 311 | 15–16x | 4.2–4.9 s → 2.7–3.0 s |
| export-json | 148 / 167 | 119 / 146 | 1.1–1.2x | |
| all four | 43.2 s / 45.7 s | 11.4 s / 13.5 s | 3.4–3.8x | |

With `PG_NO_JOBS=1` (one thread): export-pseudo-c 29.7 s (1.32x from the single-threaded work alone), listing 1.9 s
(2.6x). Peak working set of the bench run 0.4 → 1.1 GiB (parallel decompile). Baseline profile of export-pseudo-c
(where the time went): emitter 33 % (of it 13 % in nested type decompiles), `pir_optimize` 25 %, `pir_lift` 22 %
(code loads 7 %, summaries 7 %, prototypes 5 %), idioms 9 %, SSA 6 %; 40 % of all time in nested decompiles for types.

### Parallel API-hash cracking (2026-12-02, release, 16 logical processors)

Overwatch's `BlizzardBrowser\libcef.dll` (243 MB, 578 k functions): 40 rows hinted, 126 229 seeds (12 660 XOR keys),
62 588 candidates (37 627 64-bit), 19 133 dictionary names → 190 k units, 1.03 M schemes, 4.05 G keyed probes and
0.6 G seeded hashes. The crack input was captured once and replayed:

| | Before | After, one thread (`PG_NO_JOBS=1`) | After |
|---|---|---|---|
| `apihash_crack` (replay) | 129.3 s | 45.6 s | 5.1–5.4 s |
| `dynimports` pass | 142 s | | 10.3 s |
| whole analysis (`info` total) | 181 s | | 25.4 s |

The rest of `dynimports` there (~5 s) is finding hash functions (decodes for `hash_loop`, `hash_features`, ...). The
results are identical: the replay's 62 588 results, and `dynimports` output before / after on libcef, System32
ntdll / kernelbase / shell32 / mshtml, SysWOW64 ntdll / kernelbase, Deadlock client.dll / v8.dll and the dynimp /
hashimp fixtures. Deadlock client.dll (58 MB, 185 k functions) has no walker: its 0.85 s is the call sweep.

### API hashing (2026-12-02, release, shared machine, 3 runs each, `dynimports` pass ms: dev before / this change)

| Binary | Before | After | Notes |
|---|---|---|---|
| kernelbase.dll | 2.5–2.9 | 4.3–4.9 | walkers found, no hash loop near them: no dictionary |
| ntdll.dll | 0.7 | 2.5–3.1 | |
| shell32.dll | 9.5–10.0 | 16.6–17.3 | |
| dynimp_x64_o2 (lazy_importer only) | 44–47 | 63–69 | 3 rows (fnv1a, fnv1, inline_syscall) x 4 forms, dictionary ~45 ms |
| hashimp_x64 / x86_o2 (9 schemes) | 0.2 | 316–344 | 29 rows hinted at once; ~10 ms per row and form set |

- hashimp: every scheme cracked on both architectures, 22 records (x86 keeps Hell's Gate's 64-bit hashes in two
  halves: the low one cracks as djb2 with the seed's low half). All 25 HashDB `TEST_1` vectors the catalog covers
  match, including the rotate-add rows HashDB computes without masking (the alphabet never carries out).
- The first version took 84 s on kernelbase, 150 s on ntdll: PEB reads as walkers and every hash loop as a hash
  function gave ~2 000 seeds x every row. Export-directory walkers by data flow and the two-call gate bring it to the
  table above.

### Program main (2026-12-02, release)

- Fixtures, without debug info: all 81 PE fixtures whose map has a main are found with the right name and kind, 0
  wrong. That covers the 13 `entrymain_*` variants (WinMain / wWinMain / wmain × /MT / /MD × x64 / x86, plus /Od).
  The dynamic ELF fixtures (x64, x86 PIE, IBT, and their stripped copies) also give the right main.
- deadlock.exe: `sub_1400046C0` → `WinMain` (no signature names `__scrt_common_main_seh`; narrow, from the
  command-line helper's byte reads). cs2.exe and steam.exe → `WinMain`. The Unity players (RustClient, PEAK) →
  `wWinMain`.
- System32: notepad and taskmgr → `wWinMain`; calc → `WinMain`; cmd, sort and findstr → `main`; whoami, ping,
  ipconfig and tasklist → `wmain` (x64 and SysWOW64; msvcrt's `__wgetmainargs` through the argv global).
- Cost: a scan of a few CRT functions after the tables exist. It is not timed separately; deadlock.exe's analysis
  total stayed in its usual range.

### Run-time imports (2026-12-01, release, shared machine, 3 runs)

- **Cost of the `dynimports` pass:**

  | Binary | Pass | Analysis total | Lookups |
  |---|---|---|---|
  | kernelbase.dll | 3.3–4.0 ms | ~220 ms | 69 |
  | shell32.dll | 12–15 ms | ~560 ms | 261 |
  | ntdll.dll | 0.8–1.0 ms | | 0 (no resolver imports) |

  - The first version re-classified every call each wrapper round (66 ms on shell32). One sweep now classifies the
    calls, using a small table of resolver slots / thunks and `BF_FUNC_START`. Later rounds revisit only direct calls
    of function starts.
- **Find bar** (2026-12-02, release, 16 threads): formatting a listing line 1.0 µs, matching it 0.1 µs; shell32's
  32 695 functions decompiled and searched in ~15 s, 41 MB of text, 1.2 GB working set meanwhile, 250 MB after;
  deadlock.exe's 761 functions in ~1 s. Panels take 0.6–4 ms per frame while typing.
  - Parallelized scan + SIMD anchor prefilter + per-chunk trigram Bloom filter (512 B/chunk, 64 MiB cap) + `search_text`
    fast format (`cpp_x64_o2.exe`, 80 750 lines, 340 chunks): single-thread format+match 624 ns → 300 ns/line (full
    format 542 → 319 ns); cold parallel scan + Bloom build 3.34 ms (~15x); warm parallel Bloom scan 0.09 ms (miss,
    340/340 chunks skipped) to 0.61–2.33 ms (hits). C-mode scans contiguous function text with AVX2 `find_in_lines` in
    parallel waves with linear O(H) hit merges instead of per-function `memmove`.
- Pointer tables (2026-12-02): tier0.dll has SDL3 (155 functions), ole32 (8, two sites) and oleaut32 (11): 170 lookups
  before, 356 with them. engine2's SDL start-up function reads as SDL calls; `--project` takes 2.6 s, tier0's analysis
  included.
- Stack slots and built paths (2026-12-02): shell32 pass 16 ms (2 of 3 runs, 23 ms once). The libraries found in 14
  System32 and 8 game DLLs, read by eye, are all real module names.
- **deadlock.exe**: every lookup with a constant name has its library (`tier0.dll`, `mscoree.dll`) but `Source2Main`.
- **deadlock.exe**: 40 lookups before looked-up resolvers counted, 45 with them: tier0's `Plat_LoadModule`,
  `Plat_FindModuleByName`, `LoggingSystem_LogDirect`, `Plat_ReportDllLoadDenial`, and engine2's `Source2Main`.
- **Fixture `dynimp.c`** (x64 / x86 /O2, no import of the dll at all), 11 lookups + 4 through `load_via`:
  - LoadLibrary with its handle global; GetProcAddress by name into a pointer global, called right away, and by
    ordinal 7; a resolver wrapper (clang specializes it into a constant-name tail jump); GetModuleHandleW → kernel32.
  - Two lazy_importer-style lookups: `GetTickCount64` cracked from System32 at analysis time; `fx_exported_mul`
    cracked against the dll once both are in a project.
  - The implicit project picks up the LoadLibrary'd dll: 6 lookups resolved into it, and `xrefs fx_exported_mul
    --project` on the dll lists the GetProcAddress use, the hashed call and xprog's static import.
  - The CRT's own lookups show up too: `CorExitProcess`, and `try_get_function_slow`, whose name comes from a table.
- **Real compilers** (2026-12-02, `tests/fixtures/lazyimp/`, `tools/gen_lazyimp_fixtures.ps1`): our own lazy_importer-
  shaped header (every variant: get / safe / cached / forwarded / in / nt, case-insensitive, hardened module checks)
  in 25 site functions (67 rows, 52 exports of ntdll / kernel32 / user32 / advapi32 / ws2_32), and a GetProcAddress
  program (15 rows), built by MSVC 14.52 (x64 / x86, /O1 /O2 /Ox /Od), clang-cl 23 (x64 / x86, /O1 /O2), clang 23 -Os
  and mingw gcc 13.2 (x64, -O1 -O2 -O3 -Os): 36 no-CRT exes, 4.6–39 KB. The truth is what each program resolved when
  run (checked against a by-name export walk). Every row of every exe resolves with the right dll!export, function,
  slot and call; no extra records; the decompiled calls are named (ordinal lookups excepted).
  - Before: the x86 builds had no site functions at all (`push offset fn` never made a function start), gcc's
    `x == H * prime⁻¹` compares and `cmp mem, imm` were never cracked, and one `use` named the wrong export.
  - Merged with the scheme catalog (§6.5, 2026-12-02): on the catalog alone the lazyimp exes missed every
    `forwarded()` and `LI_MODULE` lookup, all of gcc's and both /Od builds (461 failed checks); the additions above
    bring every row back. Cost unchanged from the catalog alone (pass time, same lookups): ntdll 2.6 ms (0),
    kernelbase 4.8 ms (72), shell32 20 ms (316); mshtml 47 ms, 314 lookups instead of 272 (GetProcAddress sites
    through esp-tracked x86 frames / stack slots: Uniscribe exports of GDI32, ieframe ordinals). The modules-only
    rule without the export-walker condition made ntdll 2.5 s and 836 false records.
### Managed formats M13–M18 + T4 (2026-12-01 / 02, release, 16-thread machine shared with ~15 agents)

Per-format detail: [MANAGED.md](MANAGED.md) §3 / §5.

- `peregrine-tests` after the final integration (`int/managed`, `PEREGRINE_CORPUS` set): **462 469 checks, 0
  failed**, 47 s (dev before the managed work: 373 238). Release and debug presets warning-free.
- Ground truth, all exact: .NET 2 950 mdump facts + 3 881 IL instructions / 740 operands vs ILSpy; javap 137
  classes / 6 690 insns / 10 342 cp entries; `dexdump -d` 942 code blocks; wasm 1 440 (wasm-objdump) + 2 543
  (llvm-objdump) insns; `dis` 49 pyc / 818 code objects + stdlib corpus 31 705 code objects; aapt2 xmltree / arsc,
  apksigner; MSI tables vs the Windows Installer API; CAB / PyInstaller / Nuitka / NSIS / Inno members by SHA-256.
- Open + T3: CoreLib .NET 10 (15.3 MB) 0.53 s; big.apk (33 MB dex) 1.02 s; rt.jar (60 MB, 19 513 classes) 1.07 s,
  extract-all 25 ms; 7.8 MB wasm 253 ms; 575-member PyInstaller `members` 114 ms; LibreOffice MSI (376 MB, 21 265
  members) `members` 143 ms.
- Decoders: MSZIP ~230 MB/s, LZX ~430 MB/s (byte-identical to `expand`), bzip2 42 MB/s, Brotli 157–237 MB/s.
- Decompilation (T4) sampled from corpus modules: CoreLib 5 727 / 5 727 in 224 ms, d8 classes.dex 4 425 / 4 425 in
  174 ms, rt.jar 6 728 / 6 731 (3 `jsr` / `ret`) in ~350 ms; slowest single method 2.8 ms. Decompiled wasm `fib` /
  `sum_matrix` recompiled natively match the C on every input.
- IL2CPP on real games (read-only): 712 339 bodies (Rust, metadata 39) located in 191 ms; NativeAOT MethodTables
  421 / 440 vs the PDB, 0 false; GraalVM CE 21 heap: 3 210 classes, 31 160 strings.
- Robustness: ~3.6 M fuzz inputs + 214 K under ASan, `--corpus` over 1 139 files (77.5 s) with 0 crashes after the
  fixes (zip over-decoding, PE resources 16.7 GiB commit, `SizeOfImage`, dex annotation amplification, Inno
  uninitialized `DecBuf`, decode-cache / gap scan on huge VirtualSize).
- Strings pass: skipping unterminated printable runs in one step took a 750 KB MSI from 10.3 s to 1.25 ms (same
  output on every image).
### Semantic fixtures: decompiled bytecode executed against runtime truth (2026-12-02, release)

MANAGED.md §5; every case of every build passes except two skipped Dalvik functions (PLAN.md).

| Set | Builds | Cases per build |
|---|---|---|
| wasm `sem_wasm.c` | clang wasm32 -O0 / -O1 / -O2 / -O3 / -Os / -Oz / -g / mvp / simd, wasm64 | 3 882 |
| .NET | in-box csc / vbc, Roslyn, fsc, ilasm, R2R (12) | 124 – ~3 200 |
| JVM | javac 8 / 17 / 21 / 25 × `-g` / `-g:none` (8 jars) | 4 275 – 4 366 |
| Dalvik | d8 min-api 21 / 26 / 34 × debug / release, R8 | ~4 275 |

- First wasm run (evaluator complete): 70–85 % of cases per build; most failures were decompiler bugs (§12,
  2026-12-02): lost switch defaults (also in JVM, Dalvik, CIL), int expressions shifted / divided without their
  unsigned cast, float bits used as ints, signed byte slots read zero-extended, global widths lost in `data_X[i]`,
  byte offsets added to `int *`, a loop at the entry dropped as dead (an infinite loop in `ack` at -Oz), wasm
  reinterprets as copies. JVM / Dalvik / CIL found their own (agents' branches, §12 and the commits): NaN compares,
  checked arithmetic, unsigned conversions, generic arguments, exception-handler data flow, virtual calls inlined,
  javac / d8 exception tables, Dalvik register typing.
- Run time: the semantic tests take ~1–4 s each in the parallel run; the full suite 952 321 checks, 0 failed.

### Emulator sandbox (2026-12-02, release, AMD Zen host, Windows 11 26300 with 10.0.26100.9974 DLLs, shared machine)

Interpreter speed (`peregrine-tests -v emu`; ranges over the unit runs and the integrated tree):

| Code | Before speed pass | After |
|---|---|---|
| core loop (load / add / store / xor / dec / jnz) | 95–110 M instr/s | 228–304 M/s |
| crc32_buf 256 KiB /O2 (52 M instructions) | 95 M/s | 376–390 M/s |
| crc32_buf /Od (71 M) | 95 M/s | 249–270 M/s |
| fib(24) /O2 (call / ret / push / pop) | 122 M/s | 277–300 M/s |
| fib(24) /Od | 101 M/s | 189–225 M/s |
| xor_buf 1 MiB /O2 (SSE2) | 90 M/s | 121–155 M/s |
| SSE integer loop / float loop (host FP, two MXCSR switches) | 135 / 111 M/s | 141 / 106 M/s |

`rep movsb` 32 MiB bulk ~6 ms (~5.5 GB/s), `rep stosq` 32 MiB ~11 ms, element loops ~100 M iterations/s. Function-mode
recording: a per-instruction hook costs ~1.5x (108 → 72 M/s on a spin loop); the typed API trace ~3–4x on a whole
process (one hook over the user range; the core walks its code-hook list, 156 hooks with the stubs).

Whole programs from `LdrInitializeThunk` to exit (`peregrine-tests -v bring-up`; process creation + run + teardown):

| Program | Instructions | Wall |
|---|---|---|
| emu_nocrt_x64 (no CRT) | 5.99 M | 71 ms |
| emu_hello_x64 (static CRT, 2 args) | 7.15 M | 82 ms |
| emu_sys_files (2 SEH exceptions) | 7.30 M | 84 ms |
| emu_threads_x64 (5 threads) | 7.40 M | 84 ms |
| emu_cppeh_x64 | 7.21 M | 84 ms |
| emu_hello_md_x64 (/MD) | 8.02 M | 86 ms |
| emu_behave_x64 | 9.11 M | 104 ms |
| emu_tpool_x64 | 7.15 M | 81 ms |
| cmd /c echo hi · findstr · sort · reg query · tar --version | 11.4 · 10.3 · 8.8 · 8.0 · 10.9 M | 85–127 ms |
| emu_net / emu_inet / emu_sched (CLI incl. startup) | 14.7 / 9.7 / 7.9 M | 304 / 230 / 233 ms |
| emu_net `--report` (434 typed API calls) | 14.7 M | 0.88 s |
| where notepad.exe (lists System32 through the VFS) | 299 M | 3.9 s |

About 85–95 M instructions/s on real system code. ntdll + kernel32 + kernelbase initialization is ~5.3 M of the
no-CRT program's 6 M; the static CRT adds ~1.2 M, the dynamic CRT ~2 M. A run stopping at `--max-insns 1` takes
88 ms of CLI wall (ntdll load + binding, process setup, teardown).

Verification:

- Registered differential forms: 1 037 (core, ALU, flow + string, SSE), 64 states each in every
  test run; long runs over seeds 1, 2, 3, 7, 11, 12, 41, 777, 4242, 77777, 31337, 424242 at 1 000–20 000 states: 0
  mismatches. pcmpXstrX vs host intrinsics: 76 800 checks, 0 mismatches.
- Generated forms (`--emu-fuzz`): ~130 000 forms (seeds 1–4, 21–23, 31, 32) at 48 states, ~27 000 with mutated
  prefixes; 18 self-modifying / overlapping / x87 snippets at 1 500 states: 0 mismatches.
- Replay of every distinct encoding the real DLLs executed (`PG_EMU_REPLAY=8`): 69.8 M instructions, 43 928
  encodings, 21 152 testable x 8 states, 0 mismatches (11 s); the default run samples ~1 000 (~2 s).
- System DLL coverage (`--emu-coverage`): ntdll, kernelbase, kernel32, ucrtbase, vcruntime140, msvcrt, user32,
  advapi32: 0 legacy mnemonics without a handler (10 before); 102 VEX mnemonics / 5 077 instructions sit behind
  CPUID checks.
- System calls: 216 of 489 ntdll stubs handled; hostile-argument fuzz 48 rounds x ~210 handlers in ~0.1 s (84 000
  calls once), stubs 49 x 24 rounds (78 400 once), 400 mutated samples (376 created, 372 ran to exit): no crash, hang
  or ERROR stop.
- Test suite: 888 774 checks in ~48 s release (of it the bring-up tests ~10 s, the sandbox tests ~4.4 s), 888 773 in
  ~2 min 24 s debug.
- Parallel test runs (2026-12-02, 16 logical processors, 943 419 checks): release 60 s at `-j 1`, 13.5–17 s at the
  default `-j 8`, 12.7 s at `-j 16` (bounded by `fuzz (quick)` and the bring-up replay); debug 54 s at `-j 8`. Peak
  commit is almost all one process: ~8 GB release at `-j 8`, ~16 GB debug at `-j 8` and `-j 1` alike.

### Emulator lockstep (2026-12-02, release, AMD Zen host, Windows 11 26300 with 10.0.26100 DLLs)

`peregrine-tests --emu-lockstep <exe>` per instruction from the initial breakpoint (§11): every run 0 mismatches.
~40–60 k steps/s (debugger and debuggee pinned to one logical processor; the test suite doesn't pin: beside the runner's
8 parallel tests a pinned pair stalled past the 10 s event timeout in most runs, at any priority, so there it runs
unpinned at ~10–18 k steps/s). Synced: syscalls, cpuid, clock reads,
TEB lock-slot accesses (~0.3 %); unimplemented (~0.4 %): only the VEX code ntdll takes because KUSER_SHARED_DATA
reports AVX (vmovaps, vmovups, vpcmpeqw, vpmovmskb, vzeroupper, vinsertf128, vpxor), which the cpuid rewrite can't hide.

| Program | Steps | Matched | Unimplemented | Synced | Exit |
|---|---|---|---|---|---|
| emu_nocrt | 86 173 | 85 321 | 206 | 645 | 42 |
| emu_hello | 1 954 521 | 1 941 613 | 7 641 | 5 266 | 7 |
| emu_hello_md | 2 029 086 | 2 014 253 | 8 484 | 6 348 | 7 |
| emu_cppeh | 2 008 521 | 1 995 431 | 7 756 | 5 333 | 9 |
| emu_behave | 2 579 887 | 2 558 838 | 10 765 | 10 283 | 11 |
| emu_threads (main thread) | 1 897 230 | 1 884 492 | 7 779 | 4 958 | 5 |
| emu_tpool (main thread) | 1 900 415 | 1 887 536 | 7 661 | 5 217 | 13 |
| emu_sys_nocrt / hello / files | 0.64 / 1.78 / 2.88 M | all compared | 1 876 / 7 574 / 10 603 | 2 641 / 4 861 / 9 182 | 42 / 7 / 3 |
| sort.exe (stdin NUL) | 1 230 595 | 1 222 194 | 3 569 | 4 831 | 0 |
| findstr /?, where notepad.exe, cmd /c echo hi | 3 M each (budget) | 2.97–2.98 M | 10 796 / 14 451 / 13 529 | 8–16 k | — |

`--host-cpuid` adds only the CRT's own AVX paths (emu_hello: +49 — vmovdqu, vmovdqa, vpcmpeqb; findstr: +9). `--free`
on emu_cppeh: 0 mismatches with the host's undefined flags adopted; they differ from the emulator's in ~1.4 % of the
matched steps (sort.exe) (AF after shifts, flags after div / imul / bsr: the AMD host's choices). The test segments (250 k
steps, sys 2 x 120 k) take 6–9 s each, ~11 s for all ten at `-j 8`.

### Decompiler speed pass (2026-12-01, release, machine shared with other builds: ranges of alternating runs)

`peregrine-cli export-pseudo-c <file> --output <f>` (analysis included, ~0.2 s for ntdll), process CPU seconds,
base a381f43 vs after; every export byte-identical.

| Binary | Before | After |
|---|---|---|
| deadlock.exe x64 (744 exported) | 1.69–1.77 s | 0.84–1.08 s |
| ntdll.dll x64 (4 806 funcs) | 26.0–28.1 s | 7.3–8.6 s |
| kernel32.dll x64 | 3.06–3.73 s | 1.78–2.20 s |
| ntdll.dll x86 (wall, one run) | 19.0 s | 6.1 s |
| kernel32.dll x86 (wall, one run) | 3.6 s | 2.0 s |

Sampled shares of the ntdll x64 export, before → after: callee summaries 69 % → 35 % (≈18 s → ≈2.6 s; real summary
computations 34 k → 11 k, the rest replayed; 2.26 M instructions decoded for 307 k distinct before the load cache),
function loads 39 % → 15 %, prototype lookups 8 % → 5 %, inline-body preparation 7 % → 1.5 %, `pir_optimize`
7 % (≈1.9 s) → 17 % (≈1.2 s). Summary recordings: 1.6 M nodes (40 B) for the ntdll export, dropped between top-level
decompiles above 2 M. `peregrine-tests "system dlls"` (one decompiler, no type cache): ntdll x64 5.3–5.6 s → 4.0–4.4 s,
kernel32 x64 1.28–1.55 s → 1.41–1.46 s, ntdll x86 3.5 s → 2.8–3.0 s, kernel32 x86 1.43–1.52 s → 1.19–1.22 s. Largest
single functions (cold, `pg-decomp <file> <f> --stats`, lift / ssa / opt / emit) are unchanged within noise: ntdll
sub_1801152C4 (9 162 insns) ~150 ms (30 / 4 / 80 / 40) on a quiet machine, 220–280 ms under load; sub_18010F59C 67–88 ms;
sub_1800FDC70 43–53 ms; kernel32 sub_1800066C0 40–55 ms. `pg-decomp ... --repeat N` decompiles N times for profiling.

### Structuring round two: joins, loop exits, tails, loop shapes (2026-12-01, release, shared machine)

`peregrine-cli export-pseudo-c`, before (a381f43) / after; gotos = `goto label;` statements, `for (;;)` = loops without a
header condition.

| Binary | Gotos | Labels | Functions with gotos | `for (;;)` | `do` / `while` / `for (..)` | `case` lines | Lines |
|---|---|---|---|---|---|---|---|
| deadlock.exe x64 (761 funcs) | 642 → 513 | 414 → 300 | 150 → 106 | 237 → 182 | 300 / 26 / 4 → 351 / 30 / 4 | 242 → 242 | 35 954 → 35 420 |
| ntdll.dll x64 (4 806 funcs) | 7 731 → 6 106 | 4 867 → 3 599 | 1 200 → 893 | 2 058 → 1 686 | 1 142 / 346 / 42 → 1 379 / 429 / 94 | 680 → 657 | 279 205 → 275 427 |

deadlock.exe gotos left by shape: 290 forward skips out of nested ifs (mostly into joins whose skipped code is long or
holds labels, and the `__crt_strtox` digit-range chains: a goto to the "not a digit" path the compiler threaded past
the `!= -1` test), 80 multi-exit loop exits, 66 forward skips at the same level (compare chains on `x - k` values with
a phi, as `sub ecx, 1; jz` switch lowerings), 32 shared return tails (more jumps than a copy is allowed), 19 switch
case exits (before: hidden by the one-line case printer, which dropped every statement after the first), 15 into a
block, 12 out of a try. Statement check (every statement of the old export in the new one): only the `v--` of the 44 /
162 count loops now folded into `while (--v != 0)` (a script checks that none of those variables is mentioned after
its loop). Timing: `pg-decomp ntdll --all` 5.3–8.2 s before / 5.5–7.9 s after on a machine shared with other builds (no
difference above the noise); ntdll x64 sub_1801152C4 (9 162 insns) emit phase best of 5: 38 → 45 ms (statement-tree
passes ~7 → ~12 ms: the last-resort passes add rounds). Checks: `peregrine-tests "tails, joins"`
(tests/fixtures/structure2.c, x64 / x86 /O2: a shared cleanup tail, a join, an endless loop's exits, a count loop and a
two-level byte-table switch in assembly).

### Decompiler sweep, round two: deadlock.exe (2026-12-01, release)

The same export after the second round (types / expressions, speed, structuring round two, data-flow leftovers,
call-boundary leftovers; dev 104a085). Export time 1.5 s → 0.40 s.

| Marker | Start | Round 1 | Round 2 |
|---|---|---|---|
| lines | 35 474 | 33 676 | 33 305 |
| `__insert(` | 233 | 38 | 18 |
| `in_<reg>` reads | 235 | 18 | 10 |
| `goto` / labels | 1 540 / 989 | 652 / 414 | 523 / 299 |
| `for (;;)` / `while (1)` | 211 | 237 | 181 |
| `return 0xFFFFFFFF` | 55 | 47 | 38 (functions whose return was voted unsigned) |
| `(char *)x + n` / `*(T *)*(T *)` | 300 / 32 | 535 / 33 | 347 / 2 |
| one stack slot split (`var_X_2`) | 45 | 28 | 11 |
| calls whose arity differs from the callee's signature | — | 172 of 2 113 | 17 (16 variadic signatures without `...`) |

Correctness bugs found in round two: a one-line `case` lost its `break` (false fall-through), an image address used
as an array index, `p + -c` printed `p - c` on typed pointers, an `int` compared unsigned printed signed, `ldmxcsr`
dropped as dead (an empty function), summaries depending on decompile order (export and single decompile differed).

### Decompiler sweep on a real binary: deadlock.exe (2026-12-01, release)

Whole-program `export-pseudo-c` of deadlock.exe (x64 MSVC game launcher, /guard:cf, 744 functions exported), at
a99c431 (before: the export had no type-library prototypes yet) and after the five fix branches (stack-pointer /
register inputs, flags / multi-output intrinsics, partial register writes, call boundaries, structuring), the
export using `decompile`'s options and the /GS-compare fix (d15ce01). Export time 0.26 s → 1.5 s (prototypes,
interprocedural types, the new passes).

| Marker | Before | After |
|---|---|---|
| lines | 35 474 | 33 676 |
| `__insert(` (partial register merges) | 233 | 38 |
| `in_<reg>` reads | 235 | 18 |
| `in_rsp` | 43 | 0 |
| `__callout` (orphan call outputs) | 83 | 0 |
| `__flag*` / `__name_outN` intrinsics | 95 / 28 | 0 / 0 |
| `goto` / labels | 1 540 / 989 | 652 / 414 |
| EH "not a single-entry" markers | 3 | 0 |
| `switch` | 5 | 34 |

Correctness bugs found on the way (not just noise): cpuid outputs merged by CSE, `lock xadd` / `cmpxchg` lifted
non-atomic, calls dropped under `INSERT(call(), c, 0)`, edge copies lost by the emitter (uninitialized locals), an
else branch dropped after a placed declaration, pointer-encoding compares folded as /GS checks (loop bodies gone).

### Structuring: block order, compare-tree switches, goto passes (2026-12-01, release, shared machine)

`peregrine-cli export-pseudo-c` of every function, before (a5255fb) / after; gotos = `goto label;` statements.

| Binary | Gotos | Labels | Functions with gotos | `switch` | EH "not a single-entry" markers |
|---|---|---|---|---|---|
| deadlock.exe x64 (761 funcs, MSVC, /guard:cf) | 1 532 → 632 | 989 → 407 | 245 → 147 | 5 → 33 | 3 → 0 |
| ntdll.dll x64 (4 806 funcs) | 25 396 → 7 643 | 17 355 → 4 818 | 1 976 → 1 193 | 15 → 143 | 57 → 0 |

deadlock.exe gotos before by shape: 863 forward skips to shared tails / joins (511 out of a nested block), 336
backward jumps that were forward edges laid out backwards (no loop), 143 to shared return tails, 130 loop exits, 43 out
of a `__try`, 11 into a block. After: 424 forward skips (mostly jumps out of nested ifs into a join that has several
predecessors, e.g. `{ v = x; goto L; }` into a phi join, and range-check chains like `__crt_strtox` digit tables), 102
multi-exit loop exits (search loops whose exits reach different code), 56 shared return tails longer than two
statements, 19 out of a `__try`, 19 into a block, 8 backward. Every statement of the old output is still in the new one (a script
comparing per-function statements; the differences are ternaries, merged duplicate arms and dead assignments the
extra pass rounds remove). Whole-ntdll export time unchanged (4.8–5.1 s before, 4.5–5.1 s after, alternating runs);
the largest function (ntdll x64 sub_1801152C4, 9 162 insns) emits in ~71–82 ms vs ~66–70 ms before (C + final IL;
goto passes 8 ms vs 5 ms); `peregrine-tests "system dlls"` >= 1000 insns: ntdll x64 19 × 24.5 ms. Checks:
`peregrine-tests structuring` (tests/fixtures/structure.c, x64 / x86 /O2: multi-exit loops, a short-circuit loop exit,
a sparse switch, shared cleanup, nested conditions, mid-loop exits — no gotos, a `switch (c)` with its cases).

### Decompiler output passes + inlining (2026-12-01, release, single thread, warm cache)

`pg-decomp <file> --all [--inline small]`, every function (no type cache: each callee prepared for inlining once per
run). Default = declarations where used, every readability pass, automatic inlining.

| Binary | Functions | Default: total / avg | >= 1000 insns: avg | Small inlining: total / avg | >= 1000 insns: avg | Old style (`--decls top --no-fold --inline none`) / before |
|---|---|---|---|---|---|---|
| ntdll.dll x64 | 4 806 | 2.42 s / 0.50 ms | 19 × 19.1 ms | 4.38 s / 0.91 ms | 19 × 27.7 ms | 1.71 s / 1.75 s |
| kernel32.dll x64 | 2 700 | 0.56 s / 0.21 ms | 7 × 10.6 ms | 0.75 s / 0.28 ms | 7 × 11.8 ms | 0.46 s / 0.46 s |
| ntdll.dll x86 | 4 573 | 1.54 s / 0.34 ms | 15 × 10.8 ms | 2.22 s / 0.49 ms | 15 × 11.8 ms | 0.89 s / 0.91 s |
| kernel32.dll x86 | 2 739 | 0.52 s / 0.19 ms | 9 × 6.9 ms | 0.65 s / 0.24 ms | 9 × 6.8 ms | 0.39 s / 0.43 s |

Functions of 1 000+ instructions stay far under the 50 ms target (§7); the slowest single function (ntdll x64,
1 867 insns, ~75 ms) was as slow before (its emitter time is pre-existing). Automatic inlining costs ~30 % on ntdll
x64 (one nested decompilation per distinct small callee); the tree passes themselves are a few percent. On
`basic_x64_o2.exe` the default inlines 138 calls (CRT lock / invalid-parameter / guard-dispatch wrappers, getters).
Checks (`peregrine-tests "decomp output passes"`, all four `decomp.c` builds): declarations at the definition and the
old layout with `--decls top`, `else if` / guard clauses / no gotos, compound increments of a global, `'-'` / `'#'`,
`p[i]`, `for (int i = 0; ...; i++)` and a step of 3 (/Od), no unused declarations in the purpose-written functions,
the getter / wrapper / void wrapper inlined by default and not a small callee, the small callee inlined with
`DINL_SMALL` (line map into the callee, marker with the call site), inline this call / always inline a function
through `inline_choice`; every function of five fixtures with small inlining and with the old style.

### Analysis cache: reopening a saved database (2026-12-01, release, warm file cache)

| Binary | Open + analysis (no cache) | Reopen with the `.pgcache` | In process (load + adopt) | `.pgcache` | First save | Rename + auto-save |
|---|---|---|---|---|---|---|
| ntdll.dll x64 (2.5 MB) | 0.17–0.24 s | 0.05 s | 13 ms | 14.2 MB | 0.17 s | 0.08 s (cache untouched) |
| shell32.dll x64 (7.8 MB) | 0.49–0.53 s | 0.09–0.11 s | 39 ms (analysis: 423 ms) | 53.0 MB | 0.67 s | — |
| cpp_x64_o2.exe + PDB (fixture) | 0.05–0.08 s | 0.04–0.06 s | 13 ms (PDB load 5.5 ms) | 1.9 MB | 0.06 s | — |

The `.pgdb` of these is under 1 KB (no types built).

Wall times are whole `peregrine-cli funcs --limit 1` processes (start-up included); "in process" is `info`'s
load + total. The reopen target (< 200 ms) holds with margin; what remains is the PDB / image load, the key (fast
hashes of file and image + SHA-256 of the key material) and copying the tables.
Tests: exact round trips (write → read → write is byte-identical) on PE x64 / x86 + PDB, ELF, Mach-O and Go
fixtures, 600 corrupted / re-hashed blobs per run, reopen through the CLI context (rename survives, a define
misses the cache, its undo hits it again, no PDB → miss).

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

### Crypto constants + x86-16 CS tracking (2026-12-01, release)

- `crypto` on the fixtures: 13 / 13 tables (u8 / u16 / u32 / u64, one big-endian) and 4 code hits (CRC-32 bitwise
  polynomial, TEA delta + sum, MD5 / SHA-1 IVs) on x64 and x86; 0 hits on basic / cpp / dll fixtures. ntdll.dll: CRC-32
  table, SHA-1 / SHA-256 / MD5 constants and functions, Base64, deflate tables; bcryptprimitives.dll: AES T-tables,
  SHA-2 / SHA-3 tables. Cost on ntdll ≈ 10 ms of ≈ 125 ms (code scan only decodes instructions of 5+ bytes, raw fields).
- x86-16: handcrafted image with far calls into segments 1100 / 1200 (not 64 KiB aligned), a far call through a slot,
  an IP wrap-around jump and a near jump table: all targets, functions and segments found.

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

### M3 core (2026-12-01, release, warm file cache)

| Operation | ntdll.dll x64 (2.5 MB) | shell32.dll x64 (7.8 MB) |
|---|---|---|
| `peregrine-cli funcs --limit 1` (process start, load, analysis, no database) | 0.16–0.20 s | 0.70–0.84 s |
| Same with a `.pgdb` of 300 ops (SHA-256 check + re-analysis with user edits) | 0.18–0.22 s | 0.80–0.81 s |
| MCP stdio session: initialize + 200 `list_functions` pages (JSON) + 300 edits + save on exit | 0.28 s | 1.16 s |

A tool call costs well under 1 ms after the open; the open is the analysis (§14 M1). `.pgdb` with 300 ops: 16 KB.
Tests: 18 golden CLI outputs, scripted MCP sessions in-process / over the stdio executable / over the named-pipe
host + bridge, 300 mutated `.pgdb` files per run (0 crashes).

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
