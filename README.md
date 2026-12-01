# peregrine-decomp

A small, fast, native Windows reverse-engineering tool for x86 / x86-64 PE files: loader, Zydis-based
disassembly, auto-analysis (functions, control flow, cross references, strings), an interactive GUI, and the same
operations from a command line. The goal is relative feature parity with Ghidra / Binary Ninja for x86 code in
native formats (PE, ELF, Mach-O, COFF / `.lib`, raw / firmware): MCP server for agents, decompiler, types, debug
info, signatures, patching, diffing, scripting, emulator and debugger are on the roadmap
([docs/PLAN.md](docs/PLAN.md) §1.1, §8).

**Status: M1 — analysis core.**

- **Loader**: PE32 / PE32+ with imports (incl. delay-load), exports (incl. forwarders and ordinal-only),
  base relocations, exception data (`.pdata`, chained unwind), TLS callbacks, load config (CFG targets, SafeSEH,
  security cookie) and the CodeView debug record (PDB path / GUID). Every field is bounds-checked; malformed
  files degrade with warnings (fuzzed with 10 000 mutated inputs).
- **ELF / objects / archives** (M9): ELF32 / ELF64 executables, PIE, shared objects and relocatable objects
  (incl. `.ko`): symbols, versions, dynamic relocations, `name@plt` stubs, imports per `DT_NEEDED` library,
  `.eh_frame` / init-array seeds, build-id, `main` found through `__libc_start_main`, x86 PIC (`get_pc_thunk`).
  COFF `.obj` (incl. `/bigobj`) and `ar` archives (`.a` GNU / BSD, `.lib` static and import libraries); pick a
  member with `LoadOptions.member` (name, file name or `#index`), default: the first object.
- **Mach-O** (x86 / x86-64): executables, dylibs, bundles, kexts and `.o` objects; fat files (x86-64 slice by
  default, `member` = `i386` / `x86_64` picks one), dyld info and chained fixups (rebases → pointers, binds →
  imports with their dylib), stubs named after their targets, exports trie, `LC_FUNCTION_STARTS`,
  `__unwind_info`, data in code, initializers; objects get their relocations applied. ObjC metadata names
  methods `-[Class sel]` and resolves `objc_msgSend` selectors. dyld shared cache images open by path.
- **Analysis**: recursive-descent disassembly from all known entry points, functions / basic blocks / CFG
  edges, noreturn inference, tail calls, x86 jump tables, import thunks, cross references (code, data,
  relocations) and ASCII / UTF-16 strings. ntdll.dll is fully analysed in ~120 ms.
- **GUI**: docked Listing, Functions, Strings, Xrefs, Imports, Exports, Segments and Info panels; analysis on a
  background thread; full keyboard control (below); 0 % CPU when idle.
- **CLI**: `info`, `funcs`, `disasm`, `xrefs`, `strings`, `imports`, `exports`, `segments`.

## Requirements

| Tool | Tested version | Notes |
|---|---|---|
| Windows | 11 | x86-64; the CPU needs x86-64-v2 (SSE4.2 + POPCNT) |
| LLVM | 23.1 | `clang-cl`, `lld-link`, `llvm-rc` on `PATH`; `llvm-pdbutil` for the tests |
| CMake | ≥ 3.29 | |
| Ninja | 1.13 | |
| Visual Studio | 2026 (any edition) | only for the MSVC STL / CRT headers and libraries |
| Windows SDK | 10.0.26100 | |

No Developer Command Prompt or `vcvars` is needed: clang-cl and lld-link find Visual Studio and the Windows SDK
on their own. All other dependencies are vendored in `third_party/` (Zydis 4.1.1, Dear ImGui 1.93.1-docking,
Inter 4.1, the LZMA SDK 26.06 and zstd 1.5.7 decoders).

## Build

```
cmake --preset release
cmake --build --preset release -- -j 6
```

Use `debug` instead of `release` for a debug build (`build/debug/`). Both presets must build warning-free.

Outputs in `build/release/`:

| File | What |
|---|---|
| `peregrine.exe` | GUI |
| `peregrine-cli.exe` | command line |
| `peregrine-tests.exe` | tests (the build also compiles the test programs in `tests/fixtures/`) |

## Running

### GUI

```
build\release\peregrine.exe [file.exe | file.dll]
```

Open a file from the command line, with **File > Open** (`Ctrl+O`), or by dropping it on the window. The
analysis runs in the background; the status bar shows its progress. Press `F1` for the shortcut list.

### CLI

`peregrine-cli <command> <file> [arguments] [options]`. `<file>` is a binary, its `.pgdb` database or a `.pgproj`
project. `peregrine-cli help [command]` prints the generated list (every command is a row of the command table,
also exposed as an MCP tool).

```
info      <file>                                   headers, directories, analysis summary, timings
segments  <file>                                   segment (section) table
bytes     <file> <address> [count]                 hex dump (default 64 bytes)
funcs     <file> [filter]                          functions with size, blocks, instructions, flags
imports   <file> [filter]                          imports with their IAT slots
exports   <file> [filter]                          exports and forwarders
strings   <file> [filter] [--min N]                string literals with reference counts
names     <file> [query]                           ranked name search (functions, imports, labels, user names)
annotations <file> [table] [--filter S]            user names, comments, bookmarks, tags, function edits, defines
disasm    <file> [address] [--count N] [--func]    disassemble from an address (default: entry, 32), or a function
func      <file> <address>                         function extent, flags, comment, callers, callees
xrefs     <file> <address> [--direction to|from]   references to and from an address or function
rename    <file> <address> [name]                  user name (empty: back to the automatic name)
comment   <file> <address> [text] [--kind eol|pre|func|decomp]
bookmark  <file> <address> [text] [--remove]
tag       <file> <address> <tag> [--remove]
define    <file> <address> code|data|string|undefine [--size N] [--elem 1|2|4|8]
func-create <file> <address> [--end addr]          create a function (re-runs the analysis)
func-delete <file> <address>                       delete a function (its code joins the previous one)
func-end  <file> <address> <end>                   extend a function over following unowned code
proto     <file> <address> [prototype]             function prototype (text until the type system)
undo / redo <file>                                 undo / redo the last edit (from any source)
history   <file> [--source gui|cli|agent]          the undo log with sources and times
save      <file> [path]                            save the database
project-new <project.pgproj>  |  project-add <project> <binary>  |  project-list <project>  |  project-remove <project> <program>
mcp [file] [--attach [pid]]                        MCP server on stdio, or bridge to a running GUI
members   <archive>                                members of a .a / .lib, fat Mach-O, zip or firmware container
lines     <file> <address>                         source file:line of an address, or every line of a function
```

Options for every command: `--json` (JSON output), `--no-db` (ignore `<file>.pgdb`), `--no-save` (don't save
edits), `--program P` (program of a project), and how the file is loaded: `--member M` (archive / container
member or fat slice: name, path or `#index`), `--format F`, `--arch A`, `--base X`, `--entry X` (raw files,
objects), `--no-debug-info` (no PDB / DWARF / separate debug files; debug files are also searched under
`%PEREGRINE_DEBUG_ROOT%/.build-id`). Lists take `--cursor N` / `--limit N`. Edits are saved to
`<file>.pgdb` next to the binary; opening the binary again loads them (re-analysis honours created / deleted
functions and defines). Every edit is undoable and logged with its source (`cli`, `gui`, `agent`).

Addresses are hex virtual addresses (`0x` optional) or names: exports, imports, `entry`, `j_<import>` thunks, user
names, or the generated `sub_<va>` / `loc_<va>` / `data_<va>` labels. Exit code is non-zero on errors.

Function flags in `funcs`: **E** entry, **X** export, **P** `.pdata`, **C** called, **T** TLS callback,
**G** CFG target, **S** SafeSEH handler, **D** pointer from data, **B** tail-jump target, **Y** file symbol / function-starts table, **U** user-created,
**O** orphan code, **N** noreturn, **J** import thunk.

### MCP

`peregrine-cli mcp [file]` serves the Model Context Protocol on stdio (JSON-RPC 2.0, newline-delimited; protocol
2025-11-25, older revisions negotiated). Every command above is a tool (`program_info`, `list_functions`,
`disassemble`, `xrefs`, `rename`, `set_comment`, `define`, `create_function`, `undo`, `save`, `open_binary`, ...)
with a JSON Schema from the command table; pass `json: true` for JSON results. Results are compact text, paged
(`cursor` / `limit`, `next_cursor`) and size-capped. Agent edits are recorded with source `agent`; a dirty database
is saved when the session ends. Claude Code: `claude mcp add peregrine -- peregrine-cli mcp C:\path\to\app.exe`.
`peregrine-cli mcp --attach [pid]` connects to the MCP host of a running GUI (`\\.\pipe\peregrine-mcp-<pid>`).

### Raw images, firmware and containers

Files that aren't PE / ELF / Mach-O load as raw images (core API `program_open_buffer` / `LoadOptions`; the CLI
flags `--format raw --arch x86-16|x86|x64 --base --entry --member` come with the command table):

- flat binaries at a base (`raw_guess_base` scores candidate bases from string / prologue pointers), Intel HEX and
  S-records (sparse blocks), MBR / VBR boot sectors (real mode at `0x7C00`), legacy option ROMs (`C000:0003`),
  BIOS / flash images (reset vector); x86-16 code is decoded in real mode with linear (`seg * 16 + off`) addresses;
- containers: zip (stored / deflate / LZMA / zstd), UEFI firmware volumes and capsules (FFS v2 / v3, EFI / Tiano /
  LZMA / LZMA+BCJ compressed and GUID-defined sections, nested volumes; modules named from UI sections and a GUID
  database generated from EDK2), PCI option ROMs with EFI images. Without `--member` the first program image is
  opened; TE images load directly;
- a memory map API (add zero-filled / file blocks, split, rebase, permissions) and, for PE files, resource
  decoders (version, manifest, strings, icons, dialogs), Rich header, overlay, Authenticode signer and CLR header.

## Keyboard shortcuts

The same list is in the app under **Help > Keyboard shortcuts** (`F1`). "Listing" and "lists" mean the key works
while that panel has focus; the lists are Functions, Strings, Xrefs, Imports, Exports and Segments. The Graph
panel is the listing's other face: every "listing" key also works there (moves go instruction by instruction and the
graph follows the cursor). "Graphs" means the Graph and Call graph panels.

### File

| Keys | Action | Where |
|---|---|---|
| `Ctrl+O` | Open a file | anywhere |
| `Ctrl+W` | Close the file | anywhere |
| `Ctrl+R` | Reload the file and analyse it again (keeps the cursor and history) | anywhere |
| `Alt+F4` | Exit | anywhere |

### Navigate

Jumps go into the back / forward history; moves (next section) don't.

| Keys | Action | Where |
|---|---|---|
| `G`, `Ctrl+G` | Go to an address or name | anywhere |
| `Esc` | Back | listing |
| `Alt+Left` | Back | anywhere |
| `Alt+Right`, `Ctrl+Enter` | Forward | anywhere |
| `Ctrl+E` | Go to the entry point | anywhere |
| `Enter`, `NumEnter` | Follow: jump to the instruction's target (listing) / open the selected row (lists) | listing, lists |

**Go to** (`G`) completes as you type: part of any name (exports, imports, functions, `sub_<va>`, string labels,
segments; case-insensitive) or part of an address lists matches, best first: exact name, prefix, start of a
word (`mul` finds `fx_exported_mul`, `file` finds `CreateFileW`), then anywhere in the name. In the dialog:
`Up` / `Down` / `PageUp` / `PageDown` choose, `Tab` completes the text, `Enter` or a click goes there, `Esc`
cancels. A full hex address inside the image goes to that exact address unless you pick a suggestion.

### Move

| Keys | Action | Where |
|---|---|---|
| `Up`, `Down` | Up / down one line | listing, lists |
| `PageUp`, `PageDown` | Up / down one page | listing, lists |
| `Home`, `End` | Start / end of the function (listing), first / last row (lists) | listing, lists |
| `Ctrl+Home`, `Ctrl+End` | First / last instruction | listing |
| `Ctrl+Up`, `Ctrl+Down` | Previous / next function | listing |

### Panels

| Keys | Action | Where |
|---|---|---|
| `Alt+1` | Listing | anywhere |
| `Alt+2`, `Shift+F3` | Functions | anywhere |
| `Alt+3`, `Shift+F12` | Strings | anywhere |
| `Alt+4`, `X`, `Ctrl+X` | Xrefs (references to / from the cursor) | anywhere |
| `Alt+5` | Imports | anywhere |
| `Alt+6` | Exports | anywhere |
| `Alt+7`, `Shift+F7` | Segments | anywhere |
| `Alt+8` | Info | anywhere |
| `Space` | Switch between the listing and the graph (control flow of the cursor's function) | listing, graph |
| `Ctrl+Shift+G` | Call graph (callers / callees around the cursor's function) | anywhere |
| `Ctrl+Shift+T` | Calls (caller / callee trees) | anywhere |
| `Ctrl+F` | Focus the filter box of the current list (from elsewhere: the Functions filter) | anywhere |
| `Esc` | Clear the filter | lists |

What `Enter` (or a double-click) does in each list: **Functions**, **Exports**, **Segments**, **Xrefs** go to
the row's address (a single click does too); **Strings** goes to the first instruction that uses the string;
**Imports** selects the IAT slot and opens Xrefs with its callers. Selecting a string or an import (click or
arrow keys) moves the cursor onto it, so the Xrefs panel shows who uses it. The Functions list follows the
function the cursor is in.

In a filter box: `Enter` or `Down` keeps the filter and returns to the list, `Esc` undoes the edit.

### Edit

| Keys | Action | Where |
|---|---|---|
| `Ctrl+C` | Copy the line (listing: address, bytes, label, instruction) or the selected row (lists) | listing, lists |
| `Ctrl+Shift+C` | Copy the cursor address (`0x...`) | anywhere |

### View

| Keys | Action | Where |
|---|---|---|
| `Ctrl+=`, `Ctrl+Num+` | Zoom in | anywhere |
| `Ctrl+-`, `Ctrl+Num-` | Zoom out | anywhere |
| `Ctrl+0`, `Ctrl+Num0` | Reset zoom | anywhere |
| `F1` | Keyboard shortcuts | anywhere |
| `W` | Graph: fit the whole graph | graphs |
| `=`, `Num+` | Graph: zoom in | graphs |
| `-`, `Num-` | Graph: zoom out | graphs |
| `1` | Graph: 100 % | graphs |
| — | Reset the panel layout (**View > Reset layout**) | |

### Mouse and other

| Input | Action |
|---|---|
| Double-click an instruction | Follow its target |
| Click a function / export / segment / reference | Go there |
| Mouse Back / Forward buttons | Back / forward |
| `Ctrl+Wheel` | Zoom |
| `Ctrl+Tab` | Switch between panels |
| Drag (any button), `Wheel` | Graphs: pan / scroll (`Shift+Wheel` sideways); drag in the overview moves the view |
| `Ctrl+Wheel` over a graph | Zoom the graph at the mouse |
| Click / double-click in the Graph | Move the cursor to that line / follow the instruction's target |
| Double-click in the Call graph / Calls | Go to that function |

While a text box has focus (Go to, filters) only these keep working: `Ctrl+O`, `Ctrl+W`, `Ctrl+R`, `Ctrl+G`,
`Ctrl+E`, `Alt+Left`, `Alt+Right`, `Alt+1`..`Alt+8`, `Shift+F3` / `F7` / `F12`, `Ctrl+Shift+G`, `Ctrl+Shift+T`, the
zoom keys and `F1`.

## Tests

```
build\release\peregrine-tests.exe            unit checks, fixture accuracy, quick fuzz
build\release\peregrine-tests.exe -v         also list every missed / extra function
build\release\peregrine-tests.exe --fuzz 2000 [seed]   long mutation-fuzz run only
```

The fixtures in `tests/fixtures/` (C and C++: switches, recursion, tail calls, noreturn, SEH, TLS, delay
imports, vtables, exceptions, a DLL with ordinal exports) are compiled by the build for x64 and x86 at `/O2` and
`/Od`. Function detection is scored against the procedure records of each fixture's PDB (dumped with
`llvm-pdbutil`). Current numbers: x64 97–98 % recall, 99.6–100 % precision; x86 79–89 % recall, 94–96 %
precision ([docs/PLAN.md](docs/PLAN.md) §14).

Dev flags for testing the GUI's keys without a keyboard (the run never reads or changes the clipboard):

```
peregrine.exe file.exe --keys "G type:sub_140001050 Enter @ Alt+Left @ Ctrl+Shift+C @" --state-out state.txt --exit
```

`--keys` takes chords as written in the tables above, `type:<text>` types into the focused box, `wait` idles a
few frames, and `@` writes a state line (cursor, focus, zoom, history, selections, last copy) to `--state-out`.

## Layout

```
src/core/       types, arena, file mapping, growable arrays, radix sort, timer
src/fmt/        PE / ELF / Mach-O / COFF / ar loaders -> Image
src/arch/       Zydis decoding / formatting (x86.cpp is the only file that includes Zydis)
src/analysis/   Program (file + image + symbols), Analysis (functions, blocks, xrefs, strings)
src/app/        GUI (main_gui shell, session = analysis worker, views = panels, hotkeys), CLI
tests/          test runner, fixtures, map / PDB readers, fuzzer
docs/PLAN.md    plan, architecture, decisions, measurements
third_party/    Zydis, Dear ImGui, Inter (versions and update steps in third_party/README.md)
```

## License

Not chosen yet. Third-party code keeps its own licenses (Zydis / Zycore MIT, Dear ImGui MIT, Inter OFL 1.1, LZMA SDK
public domain, zstd BSD).
