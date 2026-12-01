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
Inter 4.1).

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
- **Settings**: layout, window position, theme, view options and the recent files are saved in `peregrine.ini`
  next to the exe when that file exists (portable), else in `%APPDATA%\peregrine\peregrine.ini`.

### CLI

```
peregrine-cli info     <file>                                   headers, directories, analysis summary, timings
peregrine-cli funcs    <file> [--filter S]                      functions with size, blocks, instructions, flags
peregrine-cli disasm   <file> [--at <va|name>] [--count N]      disassemble from an address (default: entry, 32)
peregrine-cli disasm   <file> --at <va|name> --func             the whole function containing the address
peregrine-cli xrefs    <file> <va|name>                         references to and from an address or function
peregrine-cli strings  <file> [--min N] [--filter S]            string literals with reference counts
peregrine-cli imports  <file> [--filter S]
peregrine-cli exports  <file> [--filter S]
peregrine-cli segments <file>
```

Addresses are hex virtual addresses (`0x` optional). Names can be exports, imports, `entry`, `j_<import>`
thunks, or the generated `sub_<va>` / `loc_<va>` / `data_<va>` labels. Exit code is non-zero on errors.

Function flags in `funcs`: **E** entry, **X** export, **P** `.pdata`, **C** called, **T** TLS callback,
**G** CFG target, **S** SafeSEH handler, **D** pointer from data, **B** tail-jump target, **Y** file symbol / function-starts table, **O** orphan code,
**N** noreturn, **J** import thunk.

## Keyboard shortcuts

The same list is in the app under **Help > Keyboard shortcuts** (`F1`). "Listing" and "lists" mean the key works
while that panel has focus; the lists are Functions, Strings, Xrefs, Imports, Exports and Segments.

### File

| Keys | Action | Where |
|---|---|---|
| `Ctrl+O` | Open a file | anywhere |
| `Ctrl+W` | Close the file | anywhere |
| `Ctrl+R` | Reload the file and analyse it again (keeps the cursor and history) | anywhere |
| `Ctrl+PageDown`, `Ctrl+PageUp` | Next / previous file tab | anywhere |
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
| `Enter`, `NumEnter` | Follow: jump to the target of the token under the token cursor, else the instruction's / pointer's target (listing); back to the listing (hex); open the selected row (lists) | listing, hex, lists |

**Go to** (`G`) completes as you type: part of any name (exports, imports, functions, `sub_<va>`, string labels,
segments; case-insensitive) or part of an address lists matches, best first: exact name, prefix, start of a
word (`mul` finds `fx_exported_mul`, `file` finds `CreateFileW`), then anywhere in the name. In the dialog:
`Up` / `Down` / `PageUp` / `PageDown` choose, `Tab` completes the text, `Enter` or a click goes there, `Esc`
cancels. A full hex address inside the image goes to that exact address unless you pick a suggestion.

### Move

| Keys | Action | Where |
|---|---|---|
| `Up`, `Down` | Up / down one item (listing), row (lists), 16 bytes (hex) | listing, hex, lists |
| `PageUp`, `PageDown` | Up / down one page | listing, hex, lists |
| `Home`, `End` | Start / end of the function (listing), first / last row (lists), row start / end (hex) | listing, hex, lists |
| `Ctrl+Home`, `Ctrl+End` | First / last item (listing), first / last byte (hex) | listing, hex |
| `Ctrl+Up`, `Ctrl+Down` | Previous / next function | listing |
| `Left`, `Right` | Previous / next token on the line, highlighting all its uses (listing); one byte (hex) | listing, hex |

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
| `Ctrl+Shift+N` | New listing view (own cursor and history) | anywhere |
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
| `Ctrl+C` | Copy the line (listing: address, bytes, instruction / data, comment), the byte (hex) or the selected row (lists) | listing, hex, lists |
| `Ctrl+Shift+C` | Copy the cursor address (`0x...`) | anywhere |

### View

| Keys | Action | Where |
|---|---|---|
| `Ctrl+=`, `Ctrl+Num+` | Zoom in | anywhere |
| `Ctrl+-`, `Ctrl+Num-` | Zoom out | anywhere |
| `Ctrl+0`, `Ctrl+Num0` | Reset zoom | anywhere |
| `Ctrl+B` | Show / hide opcode bytes in the listing | anywhere |
| `F1` | Keyboard shortcuts | anywhere |
| — | Reset the panel layout (**View > Reset layout**) | |

### Mouse and other

| Input | Action |
|---|---|
| Click a listing line | Cursor on its item; the token under the mouse highlights all its uses |
| Double-click a token / instruction | Follow its target |
| Hover a name / address (listing, lists) | Preview the target's first lines |
| Click a function / export / segment / reference | Go there |
| Click / drag the overview bar | Go to that part of the file |
| Click a byte (hex) | Move the cursor there |
| Mouse Back / Forward buttons | Back / forward |
| `Ctrl+Wheel` | Zoom |
| `Shift+Wheel` | Scroll the listing sideways |
| `Ctrl+Tab` | Switch between panels |
| Drop files on the window | Open them (one tab each) |

While a text box has focus (Go to, filters) only these keep working: `Ctrl+O`, `Ctrl+W`, `Ctrl+R`,
`Ctrl+PageUp` / `PageDown`, `Ctrl+G`, `Ctrl+E`, `Alt+Left`, `Alt+Right`, `Alt+1`..`Alt+9`, `Ctrl+Shift+N`,
`Shift+F3` / `F7` / `F12`, the zoom keys and `F1`.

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
mouse and keyboard, doesn't take the focus, and uses no settings file unless `--ini <file>` is given):

```
peregrine.exe file.exe --keys "G type:sub_140001050 Enter @ Alt+Left @ Ctrl+Shift+C @" --state-out state.txt --exit
```

`--keys` takes chords as written in the tables above, `type:<text>` types into the focused box, `wait` /
`wait:<frames>` idles, `open:<path>` opens another file, `mouse:<x>,<y>` / `click` / `dclick` / `wheel:<n>` drive
the mouse (client pixels), `theme:<id>` switches the theme, `shot:<file.png>` saves a PrintWindow capture of the
app window, and `@` writes a state line (file, cursor, line, focus, highlight, history, selections, last copy,
hover preview, timings, slowest frame) to `--state-out`. `--theme <id>` sets the theme for one run.

## Layout

```
src/core/       types, arena, file mapping, growable arrays, radix sort, timer
src/fmt/        PE loader -> Image
src/arch/       Zydis decoding / formatting (x86.cpp is the only file that includes Zydis)
src/analysis/   Program (file + image + symbols), Analysis (functions, blocks, xrefs, strings)
src/app/        GUI (main_gui shell, session = file + analysis worker, listing = line index, views = shell,
                *_view = panels, theme, settings, hotkeys), CLI
tests/          test runner, fixtures, map / PDB readers, fuzzer
docs/PLAN.md    plan, architecture, decisions, measurements
third_party/    Zydis, Dear ImGui, Inter (versions and update steps in third_party/README.md)
```

## License

Not chosen yet. Third-party code keeps its own licenses (Zydis / Zycore MIT, Dear ImGui MIT, Inter OFL 1.1).
