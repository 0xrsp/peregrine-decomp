<img src="docs/logo.svg" width="96" alt="Peregrine logo">

# peregrine-decomp

A small, fast, native Windows reverse-engineering tool for x86 code (16 / 32 / 64-bit): loaders, disassembly,
auto-analysis, a decompiler, types, debug info, library signatures, patching and diffing — as a GUI, a command line
and an MCP server for agents, all over one command table.

Milestones M0–M12 are done: relative feature parity with Ghidra / Binary Ninja for x86 in native formats. Managed,
bytecode and packaged formats (M13–M18) are built too: [docs/MANAGED.md](docs/MANAGED.md), and so is an x86-64 emulator
sandbox. What is left (scripting, debugger backends, open items): [docs/PLAN.md](docs/PLAN.md). Design and measurements:
[docs/DESIGN.md](docs/DESIGN.md).

## Demo

[![peregrine libcef.dll](https://img.youtube.com/vi/xqpmWHAEXV4/maxresdefault.jpg)](https://www.youtube.com/watch?v=xqpmWHAEXV4)

## What it does

- **Formats**: PE / PE32+ (incl. resources, Rich, Authenticode, CFG), TE, ELF (executables, shared objects, `.o`,
  `.ko`), COFF `.obj` / `.lib`, `ar` archives, Mach-O (fat, chained fixups, ObjC, dSYM, dyld shared cache), raw
  images and firmware (Intel HEX, S-records, boot sectors, option ROMs, UEFI volumes / capsules, x86-16), zip.
- **Managed / bytecode**: .NET (CIL, metadata, ReadyToRun, single-file bundles), Java class / jar, Android dex /
  apk (binary XML, resources, signatures), WebAssembly — disassembly and decompilation; Python `.pyc` (exact `dis`
  output); Unity IL2CPP, .NET NativeAOT and GraalVM native-image metadata on the x86 analysis.
- **Wrappers / installers**: PyInstaller (incl. encrypted), py2exe, cx_Freeze, Nuitka, PyOxidizer, NSIS, Inno Setup,
  MSI / CAB / MSIX, Node SEA / pkg / nexe / Bun / Deno / asar, PAR, OCRA — nested members (`--member a!b`),
  `extract`, `manifest`, `metadata`.
- **Analysis**: functions, CFG, xrefs, strings, switch tables, noreturn, thunks, tail calls, SEH / C++ EH, RTTI /
  vtables, stack frames, ObjC, syscalls, crypto constants, library signatures (MSVC CRT / STL), run-time imports
  (GetProcAddress / dlsym, lazy_importer-style export hashes). ntdll in ~0.15 s.
- **Debug info**: own PDB and DWARF 2–5 readers, Go pclntab, MSVC / Itanium / Rust demanglers.
- **Types**: C parser, per-ABI layouts, bundled Win32 / UCRT / POSIX / UEFI / libSystem libraries, struct editor.
- **Decompiler**: SSA IR at three levels, structured C with types, struct proposals, C++ virtual calls, EH regions,
  readability passes and function inlining (each an option).
- **Database**: renames, comments, bookmarks, types, patches and function edits, all undoable, saved in a `.pgdb`
  in `%LOCALAPPDATA%\peregrine\db` (analysis cached in `%TEMP%\peregrine`) or, with File > Keep databases in the user
  folder off, next to the binary; multi-binary projects (`.pgproj`) of any binaries, linked
  through imports and run-time lookups.
- **Emulator**: own x86-64 interpreter (checked instruction by instruction against the host CPU). Run one function
  with stubbed imports (string decryption, computed jump targets), or a whole x64 Windows program in a sandbox: the
  real system DLLs on emulated system calls, a virtual file system / registry / network, a typed API trace and a run
  report; nothing of the program runs on the host. Debugger-style panels, breakpoints, coverage overlay, snapshots,
  resolved targets fed back to the analysis, dumps as new programs.
- **More**: search (bytes, text, regex, scalars, instruction patterns), assembler + patching + patched-file export,
  exports (listing, JSON, BinExport2, C header, pseudo-C), symbol-map import, function diffing with annotation
  porting.

## Build

Needs Windows 11 (x86-64-v2 CPU), LLVM 23.1 (`clang-cl`, `lld-link`, `llvm-rc`, `llvm-pdbutil` on `PATH`),
CMake ≥ 3.29, Ninja, Visual Studio 2026 (only for the MSVC headers / libraries) and the Windows SDK. No `vcvars`;
everything else is vendored in `third_party/`.

```
cmake --preset release
cmake --build --preset release -- -j 6
```

`build/release/` then holds standalone `peregrine.exe` (GUI) and `peregrine-cli.exe` (bundled signatures and type
libraries are embedded as compressed resources; on-disk `data/sigs` / `data/typelibs` or `PEREGRINE_SIGS` still
override them), plus `peregrine-tests.exe`. Use the `debug` preset for a debug build.

## Use

**GUI**: `peregrine.exe [file]`, or open / drop files on the window. Each file gets a tab and is analysed in the
background; panels (listing, unified graph [CFG / calls / refs], hex, decompiler, IL, types, stack frame, symbols,
search, diff, project, ...) dock freely. Main keys — `F1` lists all of them:

| Key | Action |
|---|---|
| `G` | Go to an address or name |
| `Ctrl+F` | Find in the listing: any text it shows (addresses, bytes, names, code, strings), or C code (the `C` toggle) |
| `Alt+Left` / `Alt+Right` | Back / forward |
| `Enter`, double-click | Follow the token under the cursor |
| `X` | Cross references |
| `Space` / `Tab` | Listing ↔ graph / listing ↔ decompiler |
| `Ctrl+F5` | Listing as C (decompiled functions in place of their assembly; the default, the choice is remembered) |
| Drag, `Shift+click`, `Ctrl+A` | Select text in the listing (either mode) or decompiler / the whole function; `Ctrl+C` copies it |
| `N` / `;` / `Y` | Rename / comment / set type |
| `Ctrl+Z` / `Ctrl+Y` | Undo / redo |
| `Ctrl+S` | Save the database |
| `Ctrl+Shift+P` | Command palette (every command of the CLI) |

**CLI**: `peregrine-cli <command> <file> [args] [--json]`, e.g. `peregrine-cli funcs app.exe --limit 20`,
`peregrine-cli decompile app.exe main`. `peregrine-cli help` lists every command; `help <command>` shows its
arguments. Emulator: `peregrine-cli emu-call app.exe decrypt --args buf:64,64` runs one function,
`peregrine-cli emu-run sample.exe --report` a whole program in the sandbox (GUI: Emulator menu, `Shift+F9` emulates the function at the cursor).

**MCP**: `peregrine-cli mcp [file]` serves every command as an MCP tool over stdio (Claude Code:
`claude mcp add peregrine -- peregrine-cli mcp C:\path\to\app.exe`). `peregrine-cli mcp --attach` connects to a
running GUI instead; agent edits are undoable there like any other. A ready-to-use [.mcp.json](.mcp.json) and a
portable agent skill with the full JSON tool schema live in [skills/peregrine/](skills/peregrine/SKILL.md)
(regenerate `references/tools.json` with `tools/gen_mcp_schema.ps1`).

## Tests

```
build\release\peregrine-tests.exe        unit checks, fixture accuracy, golden outputs, quick fuzz
build\release\peregrine-tests.exe -j N   N tests at a time (default: half the processors, at most 8)
build\release\peregrine-tests.exe -v     also list every missed / extra function (one test at a time)
```

The build compiles the test programs in `tests/fixtures/` (x64 / x86, several compilers and formats); function
detection is scored against their PDB / DWARF symbols. After an intended output change, run once with
`PG_UPDATE_GOLDEN=1` and review the diff in `tests/golden/`.

## License

MIT, see [LICENSE](LICENSE). Third-party code in `third_party/` keeps its own licenses (Zydis / Zycore MIT, Dear
ImGui MIT, Inter OFL 1.1, LZMA SDK public domain, zstd BSD).
