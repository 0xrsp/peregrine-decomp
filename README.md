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
  methods `-[Class sel]` (objc2 and the i386 objc1 runtime) and resolves `objc_msgSend` selectors. dSYM bundles
  attach on a UUID match. dyld shared cache images (also split caches with their `.01` ... / `.symbols` files) open
  by path, with stubs into other images named from their exports.
- **Analysis**: recursive-descent disassembly from all known entry points, functions / basic blocks / CFG
  edges, noreturn inference, tail calls, x86 jump tables, import thunks, cross references (code, data,
  relocations) and ASCII / UTF-16 strings. ntdll.dll is fully analysed in ~120 ms.
- **GUI**: a listing of every byte (instructions, labels, xrefs, strings, pointers, data and unexplored runs)
  that scrolls in constant time for any file size, synced hex view, overview bar with entropy, triage summary,
  click-to-highlight and hover previews, several listing views and several files at once, dockable panels with a
  saved layout, themes, full keyboard control (below); analysis on background threads, 0 % CPU when idle.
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

Open files from the command line, with **File > Open** (`Ctrl+O`, several at once), **File > Recent**, or by
dropping them on the window. Each file gets a tab under the menu bar (`Ctrl+PageDown` / `Ctrl+PageUp` switch) and
is analysed in the background; the status bar shows the progress. Press `F1` for the shortcut list.

- **Listing**: every byte of every segment, as in IDA: segment headers, function separators, labels (`sub_`,
  `loc_`, `data_`, string names, exports / imports) with up to three xrefs each, instructions, strings
  (`db "..."` / `du "..."`), pointers (`dq offset name`), import slots, `db` byte lines, `dup` runs and
  `dup(?)` for uninitialized memory. Click a token (or move to it with `Left` / `Right`) to highlight all its uses
  (registers by family: `rax` = `eax` = `al`); hover a name or address to preview its target; double-click or
  `Enter` follows it. `Ctrl+B` hides the opcode bytes.
- **Overview bar** (right edge of each listing): the whole file by address, colored code / data / strings /
  unexplored / uninitialized, with an entropy strip; the frame marks the visible part, the red line the cursor;
  click or drag to go there.
- **Hex** (`Alt+9`): the image as 16-byte rows; follows the listing's cursor and highlights the item under it;
  clicking a byte or moving with the keys moves the listing.
- **Summary** (`Alt+8`): format, architecture / ABI, sections with entropy (high entropy flagged), a bar of
  what the bytes are, imports per DLL, export and analysis counts, load / analysis / index timings, loader warnings.
- **Several listings** (`Ctrl+Shift+N`, up to four): each has its own cursor and history; the other panels follow
  the one used last. Panels dock anywhere (drag their tabs); **View > Reset layout** restores the default.
- **Themes** (**View > Theme**): Follow Windows, Light, Dark and the named schemes from ez-pc-bench (Solarized,
  Monokai, Dracula, Nord, Gruvbox, One Dark, Catppuccin, GitHub Light).
- **Database**: renames, comments, bookmarks, defines and function edits (keys below, **Edit** menu, command
  palette) are saved to `<file>.pgdb` on `Ctrl+S` and when the file is closed, and loaded with the file. Opening a
  `.pgdb` opens its binary. The **Bookmarks** panel (`Alt+0`) lists the bookmarks.
- **Agents**: the GUI hosts an MCP server on a named pipe; `peregrine-cli mcp --attach` connects an agent to the
  open session (its pipe is shown in the Summary). Agent commands run on the UI thread between frames against the
  current file, are marked as agent edits and can be undone with `Ctrl+Z`.
- **Search** (`Alt+B` bytes, `Alt+T` text, `Alt+I` immediates; also regex, instruction patterns like
  `mov *, [rsp+*]; call *`, names and strings): scope (everywhere / code / data) and case options, a results table
  with function names and previews, 1000 hits per page (**More**), `F3` / `Ctrl+F3` step through them.
- **Patching**: assemble (`Ctrl+Alt+A`), NOP (`Ctrl+Alt+N`), invert / always / never jump (right-click), hex
  editing in the Hex view, revert (`Ctrl+Alt+R`); stored in the database, undoable, shown in red;
  **File > Export > Patched file**.
- **Import / export**: **File > Import symbols** (`.map`, `nm` output, `address name` lists → user names, one undo
  step), **File > Export** listing text, project JSON, BinExport2 (BinDiff).
- **Loading**: **File > Open as...** (also offered when a file doesn't open) picks format, architecture (x86-16 / x86 /
  x86-64), base, entry and member, with the raw kind's defaults (MBR, option ROM, BIOS, Intel HEX, S-records) and
  base-address guesses. The **Members** panel lists zip / UEFI volume / capsule / option ROM / archive entries and
  fat Mach-O slices of the file; double-click opens one in a new tab. The **Memory map** panel renames segments,
  changes permissions, splits at the cursor, removes, adds zero-filled or file-backed blocks and rebases; the edits
  are database ops (undoable, saved in the `.pgdb`, replayed by the CLI and MCP too) and the analysis re-runs.
- **Decompiler** (`F5`, `Tab` from the listing): C of the cursor's function, decompiled on a background thread and
  cached; click a token to highlight its uses (variables by id, names by address), double-click / `Enter` follows a
  name, `N` renames functions, globals and variables, `;` comments the statement (shown at its line), `M` on a
  constant picks an enum / constant for the instruction operand it came from, `Up` / `Down` / `Left` / `Right` move
  through lines and tokens. Statements and the listing follow each other: moving / clicking a line moves the
  listing to its code, and the statement holding the listing's cursor is marked and scrolled to. Prototypes
  from the database (user, debug info, type libraries) shape calls and the signature. **IL** (`Ctrl+Shift+I`)
  shows the lifted, SSA and final PIR of the same function.
- **Types** (`Shift+F1`): the program's types (debug info, your definitions, library types in use) and the bundled
  type libraries (win32 + ucrt, posix, uefi) with each type's definition and layout. **New struct** / **Edit** open
  the struct editor: fields with live offsets and sizes, add / remove / move, resize by editing the field type
  (`char[32]`), bitfields; it regenerates the C declaration and applies it with `define_type` (**Edit as C** for
  enums, typedefs and anything else). From the listing: `Y` sets the function prototype on an instruction, else
  the data type (`apply_type`); `*` makes an array of the item's type (count up to the next reference); `M` picks
  an enum / constant for the operand under the token cursor (`set_equate`). Typed data shows one line per item
  with its value, `Enter` / double-click expands the fields (offsets, names, types, values). Equates show in the
  listing and in the decompiler (per instruction operand).
- **Stack frame** (`Ctrl+K`): the cursor's function frame (size, saved registers, frame register, slots with
  access kinds); name and type the slots in place (`set_stack_var`, undoable, saved in the `.pgdb`). Named slots
  show in listing operands (`[rsp+count]`) and as decompiler locals. `N` on a decompiler variable renames it: a
  whole stack slot becomes a stack variable, anything else a variable rename (`rename_var`).
- **Projects**: open a `.pgproj` (File > Open, drag & drop) or use **Project of this file + its libraries** in the
  **Project** panel (View menu). The panel lists the programs (double-click opens one) with their dependencies and
  finds the callers of the cursor's function in the other programs. Following an import, a thunk or a call
  through one (`Enter` / double-click) opens the library's tab at the export; import slots show the library's
  user names and prototypes.
- **Low-level**: system calls get an automatic comment (`; sys_write (1)`, NT names from the local ntdll /
  win32u); instructions of an overlapping stream (a jump into the middle of an instruction) show as `~` lines
  under the instruction they share bytes with.
- **Symbols** (`Ctrl+Alt+S`): functions, C++ classes (demangled names grouped by class), library functions named
  by signatures (grouped by library, colored in every category), imports by DLL, exports and user labels,
  filterable. The Graph and call graph panels show user names too. The Summary lists the signature libraries used.
- **Summary** adds PE extras: version info, Authenticode signer, overlay, Rich header, .NET header, resources by
  type and the manifest.
- **Diff** (**File > Diff with...**): the current file against another one in the background; the Diff window
  lists matched / changed / unmatched functions with an instruction diff, and clicking a match goes to it.
  **Port annotations from B** copies the names, comments and prototypes of B's `.pgdb` into the current file's
  database over the matches (one undo step; **overwrite** replaces differing user values).
- **Settings**: layout, window position, theme, view options and the recent files are saved in `peregrine.ini`
  next to the exe when that file exists (portable), else in `%APPDATA%\peregrine\peregrine.ini`.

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
crypto    <file> [filter]                          crypto tables (AES, DES, SHA, CRC, ...) and functions using constants
names     <file> [query]                           ranked name search (functions, imports, labels, user names)
annotations <file> [table] [--filter S]            user names, comments, bookmarks, tags, function edits, defines
disasm    <file> [address] [--count N] [--func]    disassemble from an address (default: entry, 32), or a function
func      <file> <address>                         function extent, flags, comment, callers, callees
xrefs     <file> <address> [--direction to|from]   references to and from an address or function
switches  <file> [filter]                          recovered jump tables (kind, entries, index table)
classes   <file> [filter]                          C++ classes from MSVC RTTI with their base classes
vtables   <file> [filter] [--slots]                vftables (and their virtual functions)
eh        <file> <address>                         exception handling of a function: SEH scopes, try / catch, funclets
frame     <file> <address>                         stack frame: allocation, saved registers, slots, security cookie
cfg       <file> <address> [--insns] [--layout] [--format text|json|dot]   control-flow graph: blocks, successors
callgraph <file> <address> [--depth N] [--up N] [--down N] [--max N] [--format ...]   call graph around a function
callers / callees <file> <address> [--depth N]     caller / callee tree (recursion marked, imports included)
proximity <file> <address> [--depth N] [--max N] [--format ...]   what references an item and what it references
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
project-new <project.pgproj>  |  project-list <project>  |  project-remove <project> <program>
project-add <project> <binary> [--member M] [--deps]   add a program (--deps: the DLLs / .so / dylibs next to it too)
programs  <project.pgproj | binary>                programs, their libraries and resolved imports
resolve   <file> [import]                          where imports go: program, address, name, prototype of the export
xrefs     <file> <address> --project               ... plus the export an import resolves to and callers in other programs
mcp [file] [--attach [pid]]                        MCP server on stdio, or bridge to a running GUI
members   <archive>                                members of a .a / .lib, fat Mach-O, zip or firmware container
lines     <file> <address>                         source file:line of an address, or every line of a function
pdb       <file>                                   the program's PDB: path, GUID / age match, contents, timings
locals    <file> <function>                        PDB parameters + locals with their locations (frame / registers)
inlines   <file> <function>                        calls inlined into a function (PDB inline sites + source lines)
syscalls  <file> [filter]                          system call sites with numbers and names (Linux, Windows)
overlaps  <file>                                   instructions of overlapping streams (anti-disassembly)
```

Options for every command: `--json` (JSON output), `--no-db` (ignore `<file>.pgdb`), `--no-save` (don't save
edits), `--program P` (program of a project), `--project P.pgproj` (the project the binary belongs to, for
`resolve` / `xrefs --project`; without one, the libraries next to the binary form an implicit project), and how the file is loaded: `--member M` (archive / container
member or fat slice: name, path or `#index`), `--format F`, `--arch A`, `--base X`, `--entry X` (raw files,
objects), `--pdb P` (use this PDB instead of searching by the image's RSDS record: next to the binary, the embedded
path, local `_NT_SYMBOL_PATH` directories / symbol-store caches), `--no-pdb`, `--no-debug-info` (no PDB / DWARF /
separate debug files; debug files are also searched under
`%PEREGRINE_DEBUG_ROOT%/.build-id`). Lists take `--cursor N` / `--limit N`. Edits are saved to
`<file>.pgdb` next to the binary; opening the binary again loads them (re-analysis honours created / deleted
functions and defines). Every edit is undoable and logged with its source (`cli`, `gui`, `agent`).

Addresses are hex virtual addresses (`0x` optional) or names: exports, imports, `entry`, `j_<import>` thunks, user
names, or the generated `sub_<va>` / `loc_<va>` / `data_<va>` labels. Exit code is non-zero on errors.

Function flags in `funcs`: **E** entry, **X** export, **P** `.pdata`, **C** called, **T** TLS callback,
**G** CFG target, **S** SafeSEH handler, **D** pointer from data, **B** tail-jump target, **Y** file symbol / function-starts table, **U** user-created,
**R** PDB, **A** gap analysis, **V** vftable slot, **H** EH funclet, **O** orphan code, **N** noreturn, **J** import thunk.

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
while that panel has focus; the lists are Functions, Strings, Xrefs, Imports, Exports, Segments and Bookmarks. The Graph
panel is the listing's other face: every "listing" key also works there (moves go instruction by instruction and the
graph follows the cursor). "Graphs" means the Graph and Call graph panels.

### File

| Keys | Action | Where |
|---|---|---|
| `Ctrl+O` | Open files (a `.pgdb` opens its binary with that database) | anywhere |
| `Ctrl+W` | Close the file (saves its database when changed) | anywhere |
| `Ctrl+R` | Reload the file and analyse it again (keeps the cursor and history) | anywhere |
| `Ctrl+S` | Save the database (`<file>.pgdb`; loaded again on open) | anywhere |
| `Ctrl+PageDown`, `Ctrl+PageUp` | Next / previous file tab | anywhere |
| — | Diff with another file (**File > Diff with...**) | |
| `Alt+F4` | Exit | anywhere |

### Navigate

Jumps go into the back / forward history; moves (next section) don't.

| Keys | Action | Where |
|---|---|---|
| `G`, `Ctrl+G` | Go to an address or name | anywhere |
| `Esc` | Back | listing, graph, decompiler |
| `Alt+Left` | Back | anywhere |
| `Alt+Right`, `Ctrl+Enter` | Forward | anywhere |
| `Ctrl+E` | Go to the entry point | anywhere |
| `Enter`, `NumEnter` | Follow: jump to the target of the token under the token cursor, else the instruction's / pointer's target, or expand / collapse typed data (listing); back to the listing (hex); open the selected row (lists) | listing, graph, decompiler, hex, lists |
| `Alt+B`, `Ctrl+Alt+B` | Search bytes (hex, `??` / `?` nibble wildcards) | anywhere |
| `Alt+T` | Search text (ASCII / UTF-16) | anywhere |
| `Alt+I` | Search an immediate / scalar value or range | anywhere |
| `F3`, `Ctrl+F3` | Next / previous search result | anywhere |

**Go to** (`G`) completes as you type: part of any name (exports, imports, functions, `sub_<va>`, string labels,
segments; case-insensitive) or part of an address lists matches, best first: exact name, prefix, start of a
word (`mul` finds `fx_exported_mul`, `file` finds `CreateFileW`), then anywhere in the name. In the dialog:
`Up` / `Down` / `PageUp` / `PageDown` choose, `Tab` completes the text, `Enter` or a click goes there, `Esc`
cancels. A full hex address inside the image goes to that exact address unless you pick a suggestion.

### Move

| Keys | Action | Where |
|---|---|---|
| `Up`, `Down` | Up / down one item (listing), row (lists), 16 bytes (hex) | listing, graph, decompiler, hex, lists |
| `PageUp`, `PageDown` | Up / down one page | listing, graph, decompiler, hex, lists |
| `Home`, `End` | Start / end of the function (listing), first / last row (lists), row start / end (hex) | listing, graph, decompiler, hex, lists |
| `Ctrl+Home`, `Ctrl+End` | First / last item (listing), first / last byte (hex) | listing, decompiler, hex |
| `Ctrl+Up`, `Ctrl+Down` | Previous / next function | listing, graph, decompiler |
| `Left`, `Right` | Previous / next token on the line, highlighting all its uses (listing); one byte (hex) | listing, decompiler, hex |

### Panels

| Keys | Action | Where |
|---|---|---|
| `Alt+1` | Listing (the one used last) | anywhere |
| `Alt+2`, `Shift+F3` | Functions | anywhere |
| `Alt+3`, `Shift+F12` | Strings | anywhere |
| `Alt+4`, `X`, `Ctrl+X` | Xrefs (references to / from the cursor) | anywhere |
| `Alt+5` | Imports | anywhere |
| `Alt+6` | Exports | anywhere |
| `Alt+7`, `Shift+F7` | Segments | anywhere |
| `Alt+8` | Summary (triage: format, sections, entropy, imports, counts, timings) | anywhere |
| `Alt+9` | Hex | anywhere |
| `Alt+0` | Bookmarks | anywhere |
| `Ctrl+Shift+N` | New listing view (own cursor and history) | anywhere |
| `Space` | Switch between the listing and the graph (control flow of the cursor's function) | listing, graph, decompiler |
| `Ctrl+Shift+G` | Call graph (callers / callees around the cursor's function) | anywhere |
| `Ctrl+Shift+T` | Calls (caller / callee trees) | anywhere |
| `Ctrl+Alt+S` | Symbols (functions, classes, imports by DLL, exports, labels) | anywhere |
| `F5` | Decompiler (C of the cursor's function) | anywhere |
| `Tab` | Switch between the listing and the decompiler | listing, graph, decompiler |
| `Ctrl+Shift+I` | IL (lifted, SSA + optimized and final PIR of the cursor's function) | anywhere |
| `Shift+F1` | Types (program types with the struct editor, the bundled type libraries for the file's ABI) | anywhere |
| `Ctrl+K` | Stack frame of the current function (name / type its slots) | listing, graph, decompiler |
| `Ctrl+Shift+P` | Command palette: every command of the CLI / MCP table, with an argument form | anywhere |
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
| `Ctrl+C` | Copy the line (listing: address, bytes, instruction / data, comment), the byte (hex) or the selected row (lists) | listing, graph, decompiler, hex, lists |
| `Ctrl+Shift+C` | Copy the cursor address (`0x...`) | anywhere |
| `N` | Rename the name under the token cursor, else the cursor's item (empty: back to the automatic name) | listing, graph, decompiler |
| `;` | Comment at the end of the line | listing, graph, decompiler |
| `Shift+;` (`:`) | Comment line above the item | listing, graph, decompiler |
| `Ctrl+D` | Add / remove a bookmark at the cursor | anywhere |
| `Ctrl+Z` | Undo (edits from the GUI, the CLI and agents share one undo log) | anywhere |
| `Ctrl+Y`, `Ctrl+Shift+Z` | Redo | anywhere |
| `C` | Define code at the cursor | listing, graph, decompiler |
| `D` | Define data at the cursor; again: byte / word / dword / qword | listing, graph, decompiler |
| `A` | Define a string at the cursor | listing, graph, decompiler |
| `U` | Undefine the item at the cursor | listing, graph, decompiler |
| `P` | Create a function at the cursor | listing, graph, decompiler |
| `Ctrl+Alt+A` | Assemble at the cursor (patch; names resolve, shorter code is NOP-padded) | listing, graph, decompiler |
| `Ctrl+Alt+N` | NOP out the instruction at the cursor (patch) | listing, graph, decompiler |
| `Ctrl+Alt+R` | Revert the patch of the cursor's item | listing, decompiler, hex |
| `Y` | Set the type at the cursor: on an instruction the function prototype (prefilled from the database / type libraries), else the data type | listing, graph, decompiler |
| `Shift+8` (`*`), `Num*` | Array of the cursor item's type (or element size), count prefilled up to the next reference | listing, graph, decompiler |
| `M` | Enum / constant for the operand under the token cursor (else the line's last number): picker of every known constant with that value | listing, graph, decompiler |

Patches are database edits too (undo with `Ctrl+Z`): the listing and hex view mark patched bytes in red, the
analysis re-runs on the patched code, and **File > Export > Patched file** writes the binary (PE checksum
recomputed). Right-click a listing line for the same menu plus invert / always / never jump; type hex digits in the
Hex view to patch bytes.

Edits go through the same command table as the CLI and MCP (`rename`, `comment`, `define`, ...): the result shows
in the status bar, defines and function edits re-run the analysis in the background, and the tab shows `*` while
the database has unsaved changes.

### View

| Keys | Action | Where |
|---|---|---|
| `Ctrl+=`, `Ctrl+Num+` | Zoom in | anywhere |
| `Ctrl+-`, `Ctrl+Num-` | Zoom out | anywhere |
| `Ctrl+0`, `Ctrl+Num0` | Reset zoom | anywhere |
| `Ctrl+B` | Show / hide opcode bytes in the listing | anywhere |
| `F1` | Keyboard shortcuts | anywhere |
| `W` | Graph: fit the whole graph | graphs |
| `=`, `Num+` | Graph: zoom in | graphs |
| `-`, `Num-` | Graph: zoom out | graphs |
| `1` | Graph: 100 % | graphs |
| — | Reset the panel layout (**View > Reset layout**) | |

### Mouse and other

| Input | Action |
|---|---|
| Click a listing line | Cursor on its item; the token under the mouse highlights all its uses |
| Double-click a token / instruction | Follow its target (typed data: expand / collapse its fields) |
| Hover a name / address (listing, lists) | Preview the target's first lines |
| Click a function / export / segment / reference | Go there |
| Click / drag the overview bar | Go to that part of the file |
| Click a byte (hex) | Move the cursor there |
| Mouse Back / Forward buttons | Back / forward |
| `Ctrl+Wheel` | Zoom |
| `Shift+Wheel` | Scroll the listing sideways |
| `Ctrl+Tab` | Switch between panels |
| Drop files on the window | Open them (one tab each) |
| Right-click a listing line | Rename / comment / bookmark, assemble, NOP, invert / always / never jump, revert, define |
| Type hex digits (Hex view) | Patch the cursor byte (two digits each, then the next byte) |
| Double-click a member (Members) | Open it in a new tab |
| Drag (any button), `Wheel` | Graphs: pan / scroll (`Shift+Wheel` sideways); drag in the overview moves the view |
| `Ctrl+Wheel` over a graph | Zoom the graph at the mouse |
| Click / double-click in the Graph | Move the cursor to that line / follow the instruction's target |
| Drag a block in the Graph | Move it (its edges follow); **Reset layout** in the toolbar undoes the moves |
| Call graph toolbar: Calls / References | Call graph, or the proximity graph (references to / from the item at the cursor) |
| Double-click in the Call graph / Calls | Go to that function |

While a text box has focus (Go to, filters) only these keep working: `Ctrl+O`, `Ctrl+W`, `Ctrl+R`, `Ctrl+S`,
`Ctrl+PageUp` / `PageDown`, `Ctrl+G`, `Ctrl+E`, `Alt+Left`, `Alt+Right`, `Alt+0`..`Alt+9`, `Ctrl+Shift+N`,
`Shift+F3` / `F7` / `F12`, `Ctrl+Shift+G`, `Ctrl+Shift+T`, `Ctrl+Shift+P`, `Alt+B` / `Ctrl+Alt+B` / `Alt+T` /
`Alt+I`, `Ctrl+Alt+S`, `F5`, `Ctrl+Shift+I`, `Shift+F1`, the zoom keys and `F1`.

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

Dev flags for testing the GUI without a keyboard (the run never reads or changes the clipboard, ignores the real
mouse and keyboard, doesn't take the focus, never saves databases on close, and uses no settings file unless `--ini <file>` is given):

```
peregrine.exe file.exe --keys "G type:sub_140001050 Enter @ Alt+Left @ Ctrl+Shift+C @" --state-out state.txt --exit
```

`--keys` takes chords as written in the tables above, `type:<text>` types into the focused box, `wait` /
`wait:<frames>` idles, `open:<path>` opens another file, `diff:<path>` diffs the current file with another,
`search:<b|t|r|i|p|n|s>:<query>` searches (bytes, text, regex, immediate, instruction pattern, names, strings),
`asm:<text>` assembles at the cursor, `file:<kind>:<path>` stands in for a file dialog (`openas`, `listing`, `json`,
`binexport`, `patched`, `symbols`, `memmap`, `diff`); `%20` in a payload is a space; `mouse:<x>,<y>` / `click` / `dclick` / `mdown` / `mup` / `wheel:<n>` drive
the mouse (client pixels), `theme:<id>` switches the theme, `shot:<file.png>` saves a PrintWindow capture of the
app window, and `@` writes a state line (file, cursor, line, focus, highlight, history, selections, last copy,
hover preview, timings, slowest frame) to `--state-out`. `--theme <id>` sets the theme for one run.

## Layout

```
src/core/       types, arena, file mapping, growable arrays, radix sort, timer
src/fmt/        PE / ELF / Mach-O / COFF / ar loaders -> Image
src/arch/       Zydis decoding / formatting (x86.cpp is the only file that includes Zydis)
src/analysis/   Program (file + image + symbols), Analysis (functions, blocks, xrefs, strings)
src/app/        GUI (main_gui shell, session = file + analysis worker, listing = line index, views = shell,
                *_view = panels, theme, settings, hotkeys), CLI
tests/          test runner, fixtures, map / PDB readers, fuzzer
docs/PLAN.md    plan, architecture, decisions, measurements
third_party/    Zydis, Dear ImGui, Inter (versions and update steps in third_party/README.md)
```

## License

Not chosen yet. Third-party code keeps its own licenses (Zydis / Zycore MIT, Dear ImGui MIT, Inter OFL 1.1, LZMA SDK
public domain, zstd BSD).
