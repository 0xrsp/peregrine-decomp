# peregrine-decomp

A small, fast, native Windows reverse-engineering tool for x86 code (16 / 32 / 64-bit) in native formats: loaders,
Zydis-based disassembly, auto-analysis, a decompiler, types, debug info, library signatures, patching and diffing,
with an interactive GUI, a command line and an MCP server for agents over one command table. The goal is relative
feature parity with Ghidra / Binary Ninja for x86 code ([docs/PLAN.md](docs/PLAN.md) §1.1).

**Status: milestones M0–M12 done** (2026-12-01; open items per milestone in [docs/PLAN.md](docs/PLAN.md) §8).
Later (§1.3): scripting + plugins, emulator, debugger, network symbol lookups.

- **Formats**: PE32 / PE32+ (imports incl. delay-load, exports, relocations, `.pdata`, TLS, load config, resources,
  Rich header, overlay, Authenticode, CLR header), TE; ELF32 / ELF64 executables, shared objects and relocatable
  objects; COFF `.obj` / bigobj; `ar` archives (`.a`, `.lib`, import libraries); Mach-O executables / dylibs /
  objects, fat files, chained fixups, ObjC metadata, dSYM, dyld shared cache images; raw images (flat, Intel HEX,
  S-records, boot sectors, option ROMs, BIOS images) with x86-16 real mode; containers (zip, UEFI firmware volumes and
  capsules). Every field is bounds-checked; malformed files degrade with warnings (mutation-fuzzed).
- **Analysis**: recursive descent in rounds with noreturn inference, functions / blocks / CFG, switch tables (MSVC,
  clang, GCC forms), tail calls, thunks, xrefs, strings, gap analysis, MSVC + Itanium RTTI / vtables, SEH / C++ EH
  (FH3 / FH4 / LSDA) with funclets, stack frames, x86 PIC, ObjC sends, syscalls, crypto constants, overlapping
  instructions, library signatures (bundled MSVC CRT / STL sets). ntdll.dll is analysed in ~0.14 s; a saved database
  reopens with its cached analysis in ~15 ms (shell32: 42 ms).
- **Debug info and names**: own PDB reader (symbols, types, lines, locals, inline sites), DWARF 2–5 (incl. split
  DWARF, `.eh_frame`, separate debug files), Go pclntab, own MSVC / Itanium / Rust demanglers.
- **Types**: type tables with per-ABI layout, own C preprocessor + declaration parser, bundled libraries (Win32 SDK,
  UCRT, POSIX, UEFI, macOS libSystem subset), prototypes for imports, applied data types, equates.
- **Decompiler**: PIR lifting + SSA + data-flow passes + value-set analysis, structured C output (if / loops /
  switch / `&&` `||` / try regions), typed variables, C++ virtual calls, ObjC sends, IL views at three levels;
  readability passes (declarations where used, `for` loops, ternaries, `else if`, guard clauses, `+=` / `++`,
  `p[i]`, `'c'`, fewer gotos, dead stores dropped) and function inlining (thunks / wrappers / getters by default,
  small callees on request, any call by hand), each an option.
- **Database**: user names, comments, bookmarks, tags, defines, function edits, types, patches, memory map edits —
  all undoable with their source (GUI / CLI / agent) — in a `.pgdb` next to the binary, with the analysis cached
  beside it in a `.pgcache`; projects (`.pgproj`) with cross-program navigation through imports.
- **Breadth**: search (byte patterns with masks, text, regex, scalars, instruction patterns), assembler + patching +
  patched-file export, exports (listing, JSON, BinExport2, C header, pseudo-C), symbol-map import, function diffing
  with annotation porting, a similarity corpus and op-log merge.
- **GUI**: constant-time listing of every byte, graph / call graph, hex, decompiler, IL, types + struct editor,
  stack frames, symbols tree, search, diff, project and members panels; several files and listings at once, docked
  layout, themes, full keyboard control (below); analysis on background threads, 0 % CPU when idle.
- **CLI / MCP**: every operation of the command table (below) as a CLI subcommand with text or `--json` output and as
  an MCP tool; the GUI hosts the same MCP server on a named pipe (`peregrine-cli mcp --attach`).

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
  unexplored / uninitialized, with an entropy strip; it is also the listing's scrollbar: the framed box is the
  visible part (drag it to scroll without moving the cursor), the red line is the cursor; click or drag elsewhere to
  go there. The listing's C mode has the same bar: the box spans the addresses of the statements on screen.
- **Panels** dock and tab freely; every tab has an `x` to close it. A closed panel stays closed across restarts
  until it is reopened from the **View** menu (a check marks open panels) or its shortcut.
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
  **Options** (the button above the text, also in the C listing; saved in the ini): declarations where used or all
  at the top; inline nothing, thunks / wrappers / getters (default) or small functions too; each readability pass
  on / off (single-use temporaries, constant folding, boolean simplification, compound assignments, `for` loops,
  ternaries, `else if`, guard clauses, dead stores, `p[i]` indexing, character literals, fewer gotos). `I` on a call
  inlines that call (on an `// inlined from f()` marker: never inline it), `Shift+I` on a function name always
  inlines that function; both are undoable `set_inline` records in the `.pgdb`. Inlined lines keep the callee's
  addresses, so listing sync works inside them.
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
- **Listing as C** (`Ctrl+F5`, or the **Disassembly / C** toggle above a listing): the disassembly listing with
  every function replaced by its C (each statement's address on the left, a `// ---- name address ----` header)
  once it is decompiled in the background as it scrolls into view. Until then — and for data, padding and
  functions that fail to decompile — the lines are the disassembly's own; the view doesn't jump when a function
  turns into C. Moving, go to, back / forward, xrefs, `N` rename, `;` comments, right-click and `Enter` /
  double-click follow work on both kinds of lines; switching keeps the function and statement.
- **Projects**: open a `.pgproj` (File > Open, drag & drop) or use **Project of this file + its libraries** in the
  **Project** panel (`Ctrl+Alt+P`). **Save project** asks where to save an unsaved project (default: the main
  program's folder, `<program>.pgproj`), **Save as...** writes it elsewhere; the project keeps that path. The
  panel lists the programs (double-click opens one) with their dependencies and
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
project; commands that work on a program take it first (`peregrine-cli funcs app.exe --limit 20`). Every command is
a row of the command table and also an MCP tool (`peregrine-cli help <command>` shows its tool name and arguments).
The list below is the output of `peregrine-cli help`:

```
Program:
  bytes <address> [count]                              Hex dump of the image bytes at an address
  demangle <names>... [--name_only]                    Demangle C++ (MSVC, Itanium) and Rust symbol names
  info                                                 Headers, directories, analysis summary and timings
  members <path> [--cursor N] [--limit N]              Members of an archive (.a / .lib), fat Mach-O, zip or firmware container
  pdb                                                  The program's PDB: path, GUID / age match, contents, warnings, timings
  segments                                             Segment (section) table
  sigs <action> <inputs>... [--out S] [--name S] [--list] [--filter S] [--cursor N] [--limit N] Library signature sets: make one from object files / libraries, or show one

Lists:
  annotations [table] [--filter S] [--cursor N] [--limit N] User names, comments, bookmarks, tags, function edits, defines and prototypes
  classes [filter] [--cursor N] [--limit N]            C++ classes from MSVC RTTI with their base classes
  crypto [filter] [--cursor N] [--limit N]             Crypto tables (AES, DES, Blowfish, SHA / MD5, CRC, Base64, ...) and functions using crypto constants
  equates <value> [--width N] [--cursor N] [--limit N] Named constants (enumerators, #defines) with a value, from the program's types and the bundled libraries
  exports [filter] [--cursor N] [--limit N]            Exported functions (and forwarders)
  funcs [filter] [--cursor N] [--limit N]              Functions found by the analysis (with user names)
  imports [filter] [--cursor N] [--limit N]            Imported functions with their IAT slots
  names [query] [--mangled] [--cursor N] [--limit N]   Search every name (functions, imports, exports, labels, user names)
  overlaps [--cursor N] [--limit N]                    Instructions of overlapping streams (jumps into the middle of an instruction)
  patches [--cursor N] [--limit N]                     Patched byte runs with their original bytes
  strings [filter] [--min N] [--cursor N] [--limit N]  String literals with reference counts
  switches [filter] [--cursor N] [--limit N]           Recovered jump tables (switch statements)
  syscalls [filter] [--cursor N] [--limit N]           System call sites with numbers and names (Linux x86-64 / i386 tables, Windows ntdll / win32u)
  types [filter] [--lib S] [--cursor N] [--limit N]    Named types (structs, unions, enums, typedefs) of the program's type table or a bundled library
  vtables [filter] [--slots] [--cursor N] [--limit N]  Virtual function tables found through RTTI

Code:
  apply-sigs <file>                                    Re-run the analysis with an extra library signature set
  asm <address> <text>...                              Assemble Intel-syntax code at an address (no change to the program)
  callees <address> [--depth N]                        Callee tree of a function (what it calls, imports included)
  callers <address> [--depth N]                        Caller tree of a function (who calls it, recursively to a depth)
  callgraph <address> [--depth N] [--up N] [--down N] [--max N] [--format S] Call graph around a function: callers / callees up to a depth, imports as external nodes
  cfg <address> [--format S] [--insns] [--layout]      Control-flow graph of a function: blocks, successor edges (taken / not_taken / jump / fall / case), optional disassembly and layout
  data <address>                                       Typed data at an address: fields with types and values (applied or debug-info types)
  decompile <address> [--il S] [--decls S] [--inline S] [--fold S] [--no_fold] Decompile a function to C (structured, readability passes, declarations where used, trivial callees inlined), or one IL level
  disasm [address] [--count N] [--func] [--cursor N]   Disassemble from an address, or a whole function (--func)
  eh <address>                                         Exception-handling metadata of a function (SEH scopes, C++ try / catch, funclets)
  frame <address>                                      Stack frame of a function: allocation, saved registers, stack slots
  func <address>                                       Function extent, flags, comment, callers and callees
  il <address> [--level S]                             Intermediate language (PIR) of a function at one of three levels
  inlines <address>                                    Calls inlined into a function (PDB inline sites) with their source lines
  lines <address> [--cursor N] [--limit N]             Source file:line of an address, or every line of a function
  locals <address>                                     PDB parameters and locals of a function with their locations (registers, frame slots, ranges)
  proto <symbol>                                       Prototype of a function or import (user, debug info, then the bundled type libraries by name)
  proximity <address> [--depth N] [--max N] [--format S] Cross-reference graph around an item: what references it and what it references (functions, imports, strings, data), to a depth
  search-bytes <pattern>... [--from addr] [--to addr] [--scope S] [--cursor N] [--limit N] Find a byte pattern (wildcards, nibbles, bit masks)
  search-insn <pattern>... [--from addr] [--to addr] [--scope S] [--cursor N] [--limit N] Find instructions (or sequences) by a text pattern
  search-names <query> [--from addr] [--to addr] [--scope S] [--cursor N] [--limit N] Find names (user, symbols, functions, strings), ranked
  search-regex <regex>... [--icase] [--from addr] [--to addr] [--scope S] [--cursor N] [--limit N] Find a regular expression in the image bytes
  search-scalar <value> [--max S] [--signed] [--what S] [--from addr] [--to addr] [--scope S] [--cursor N] [--limit N] Find instructions whose immediates / displacements / addresses equal a value or fall in a range
  search-strings <query>... [--regex] [--icase] [--from addr] [--to addr] [--scope S] [--cursor N] [--limit N] Find analysis strings by substring or regex (UTF-16 strings decoded)
  search-text <text>... [--encoding S] [--icase] [--from addr] [--to addr] [--scope S] [--cursor N] [--limit N] Find text in the image bytes (ASCII / UTF-16LE)
  type <name>...                                       Definition and layout (offsets, sizes, fields) of a type from the program's table or the bundled libraries
  xrefs <address> [--direction S] [--cursor N] [--limit N] [--project] References to and from an address or function

Edit:
  apply_type <address> [type...]                       Apply a type to the data at an address (defines it as data); undoable
  bookmark <address> [text] [--remove]                 Add, change or remove a bookmark; undoable
  comment <address> [text] [--kind S]                  Set or remove a comment (eol / pre / func / decomp); undoable
  define <address> <kind> [--size N] [--elem N]        Define code / data / string at an address, or undefine it; re-runs the analysis; undoable
  define_type <declaration>...                         Add C type definitions to the program's types; undoable
  func-create <address> [--end addr]                   Create a function at an address; re-runs the analysis; undoable
  func-delete <address>                                Delete a function (the code stays); re-runs the analysis; undoable
  func-end <address> <end>                             Extend a function over the following unowned code; re-runs the analysis; undoable
  import-symbols <path> [--format S] [--no_rebase]     Apply a symbol map (.map, nm output, address-name list) as user names; one undo step
  parse_header <file>                                  Add the types and prototypes of a C header to the program's types; undoable
  patch <address> <data>... [--asm] [--no_pad]         Patch bytes (hex) or assembled code at an address; undoable
  patch-always <address>                               Make a conditional branch unconditional (jmp); undoable
  patch-invert <address>                               Invert a conditional branch (jz <-> jnz); undoable
  patch-never <address>                                Make a conditional branch never taken (NOPs); undoable
  patch-nop <address> [--count N] [--size N]           Replace instructions (or bytes) with NOPs; undoable
  patch-revert <address> [--size N]                    Restore the original bytes of a patch; undoable
  redo                                                 Redo the last undone edit
  rename <address> [name]                              Rename an address (function, label, data); undoable
  rename_var <address> <var> [name]                    Rename a decompiler variable (stored in the database)
  set_equate <address> <operand> [name]                Show an instruction operand with an enum's (or a constant's) name; undoable
  set_inline <address> <mode> [--site]                 Decompiler inlining: inline this call / every call to this function, never inline it, or back to the default (undoable)
  set_proto <address> [prototype]                      Set a function prototype (a C declaration or function type; names from the program's types and the bundled libraries); undoable
  stack_var <address> <offset> [name] [--type S]       Name and type a stack frame slot of a function (offsets as get_frame shows them; empty name and type: remove); undoable
  tag <address> <tag> [--remove]                       Add or remove a tag on an address; undoable
  undo                                                 Undo the last edit (any source: GUI, CLI or agent)

Database:
  export-binexport <output>                            BinExport2 protobuf for BinDiff
  export-c-header [--output S]                         C header of the program's user types (function prototypes)
  export-json [--output S] [--max_strings N]           Project JSON: segments, functions (user names), imports, exports, strings, xref summary, comments
  export-listing [--output S] [--function addr] [--from addr] [--to addr] [--no_bytes] [--no_xrefs] Listing text (whole program, a range or a function) with user names and comments
  export-patched <output>                              Write the input file with the patches applied (PE checksum updated)
  export-pseudo-c [function] [--output S]              Pseudo-C of one or all functions
  history [--source S] [--cursor N] [--limit N]        The undo log: every edit with its source (gui / cli / agent)
  oplog <action> <file> [--author S] [--out S] [--keep_local] Annotation op log: export this database's edits, import / merge another user's log (conflicts listed)
  save [path]                                          Save the database (.pgdb: user edits + undo log)
  typelib_export [lib] [--out S]                       A type table (the program's or a bundled library) as a C header

Project:
  corpus <action> <corpus> [--func S] [--top N] [--min_score N] [--min_insns N] [--label S] [--cursor N] [--limit N] Similarity corpus file: add this program's functions, query similar functions, or info
  diff <other> [--show S] [--filter S] [--cursor N] [--limit N] Match the functions of this program against another version: changed / removed / added
  diff-function <function> <other> [--func S] [--cursor N] [--limit N] Side-by-side block / instruction diff of a function and its match in another version
  port-annotations <other> [--apply] [--overwrite] [--cursor N] [--limit N] Port user names, comments and prototypes from another version's database to this one
  programs [project]                                   Programs of the project with their libraries and resolved imports (* = open)
  project-add <project> <binary> [--member S] [--deps] Add a binary to a project
  project-list <project>                               Programs of a project
  project-new <project>                                Create an empty project file
  project-remove <project> <program>                   Remove a program from a project
  resolve [import] [--cursor N] [--limit N]            Where an import goes: the program, address, name and prototype of the export it binds to in the project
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
functions and defines). Every edit is undoable and logged with its source (`cli`, `gui`, `agent`). Saving also
caches the auto-analysis in `<file>.pgcache` (rewritten only when it changed): reopening adopts it when the
binary, the analysis code, debug info, signature sets and the user edits that steer analysis are unchanged
(`PEREGRINE_NO_ANALYSIS_CACHE=1` disables it).

`decompile` output options: `--decls scope|top` (declarations where used, the default, or all at the top),
`--inline auto|none|small` (thunks / forwarding wrappers / getters of a global or constant, the default; nothing;
small single-exit callees too), `--fold <list>` (only these readability passes: `temps const compound for ternary
elseif guard dead index char goto bool`, or `all` / `none`), `--no-fold` (none of them). `set_inline <call|function>
on|off|default` stores an inlining choice (a call instruction: this call; a function start or name: every call to
it; `--site` when a call sits at a function start); `decompile`, the GUI and MCP all honour it.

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
| `Ctrl+Alt+P` | Project (programs of a .pgproj, callers in the other programs) | anywhere |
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
| `I` | Inline the call under the token cursor (decompiler, C listing) or at the cursor (disassembly); on an "inlined from" marker: never inline it | listing, graph, decompiler |
| `Shift+I` | Always inline the called function under the token cursor / at the cursor (again: back to the default) | listing, graph, decompiler |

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
| `Ctrl+F5` | Listing: disassembly / C (the whole program decompiled, function after function) | listing, graph, decompiler |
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
| Drag the overview bar's box / click or drag elsewhere on it | Scroll the listing / go to that part of the file |
| Click a byte (hex) | Move the cursor there |
| Mouse Back / Forward buttons | Back / forward |
| `Wheel` | Scroll the listing; the cursor stays on screen (pushed to the top / bottom line) |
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
`Alt+I`, `Ctrl+Alt+S`, `Ctrl+Alt+P`, `F5`, `Ctrl+Shift+I`, `Shift+F1`, the zoom keys and `F1`.

## Tests

```
build\release\peregrine-tests.exe            unit checks, fixture accuracy, quick fuzz
build\release\peregrine-tests.exe -v         also list every missed / extra function
build\release\peregrine-tests.exe --fuzz 2000 [seed]   long mutation-fuzz run only
```

The fixtures in `tests/fixtures/` (C and C++: switches, recursion, tail calls, noreturn, SEH, TLS, delay
imports, vtables, exceptions, a DLL with ordinal exports) are compiled by the build for x64 and x86 at `/O2` and
`/Od`. Function detection is scored against the procedure records of each fixture's PDB (dumped with
`llvm-pdbutil`); ELF, Mach-O, raw, Go and DWARF fixtures are checked against `llvm-nm` / `llvm-dwarfdump`
([docs/PLAN.md](docs/PLAN.md) §11, §14 for the numbers). Golden CLI outputs live in `tests/golden/`; after an
intended output change, run the tests once with `PG_UPDATE_GOLDEN=1` and review the diff.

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
src/core/       types, arena, file mapping, vectors, radix sort, timer, jobs, string pool, hash map, JSON, decompressors
src/fmt/        PE / TE / ELF / Mach-O / COFF / ar / raw / UEFI loaders and containers -> Image
src/arch/       Zydis decoding / formatting, operand-level decode, Intel-syntax assembler, ABI rows
src/analysis/   Program (file + image + symbols), Analysis (discovery, CFG, xrefs, strings, switches, EH, RTTI,
                frames, ObjC, syscalls, crypto, overlaps, signatures pass)
src/dbg/        PDB (MSF) and DWARF / CFI readers, separate debug files
src/demangle/   MSVC, Itanium, Rust demanglers
src/types/      type tables, layout, preprocessor + C parser, type archives, bundled libraries
src/sig/        library signature format, generator, matcher
src/ir/         PIR: lifting, SSA, data-flow passes, value sets
src/decomp/     structuring, variables, types, C token emitter
src/graph/      layered graph layout, call / proximity graphs
src/search/     byte / text / regex / scalar / instruction search
src/export/     listing / JSON / BinExport2 / C exports, patch model, symbol-map import
src/diff/       function matching, annotation porting, similarity corpus, op-log merge
src/db/         database (user tables, undo log, .pgdb, analysis cache), types in the database, projects + workspaces
src/api/        command table: every operation as one row (CLI, MCP, GUI palette)
src/mcp/        MCP server (JSON-RPC over stdio) and the GUI's named-pipe host + bridge
src/app/        GUI (main_gui shell, session = file + analysis worker, listing = line index, views = shell,
                *_view / *_ui = panels, theme, settings, hotkeys), CLI (main_cli.cpp)
tools/          offline generators (type libraries, signature sets, syscall / GUID / crypto tables), dev tools
data/           bundled signature sets and type libraries
tests/          test runner, fixtures (compiled by the build), golden outputs, map / PDB / DWARF readers, fuzzer
docs/PLAN.md    plan, architecture, decisions, measurements
third_party/    Zydis, Dear ImGui, Inter, LZMA SDK, zstd (versions and update steps in third_party/README.md)
```

## License

MIT, see [LICENSE](LICENSE). Third-party code in `third_party/` keeps its own licenses (Zydis / Zycore MIT, Dear
ImGui MIT, Inter OFL 1.1, LZMA SDK public domain, zstd BSD).
