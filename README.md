<img src="docs/logo.svg" width="96" alt="Peregrine logo">

# Peregrine

A small, fast, native reverse-engineering tool for Windows. It loads x86 code (16 / 32 / 64-bit), disassembles,
analyses and decompiles it to C, and handles patching, diffing and emulation. Every feature is available three ways:
a GUI, a command line, and an MCP server for coding agents. All three share one command table.

[![Peregrine on libcef.dll (video)](https://img.youtube.com/vi/xqpmWHAEXV4/maxresdefault.jpg)](https://www.youtube.com/watch?v=xqpmWHAEXV4)

## Features

- **Formats**: PE / PE32+, ELF, Mach-O (incl. dyld shared cache), COFF `.obj` / `.lib`, raw firmware images (Intel
  HEX, S-records, UEFI volumes, boot sectors).
- **Managed and packaged code**: .NET, Java / Android, WebAssembly, Python `.pyc`, and installers and bundles
  (PyInstaller, NSIS, Inno Setup, MSI, Node SEA, ...). Nested members open as their own programs.
- **Analysis**: functions, CFG, xrefs, strings, switch tables, SEH / C++ EH, RTTI / vtables, library signatures and
  run-time imports.
- **Debug info**: its own PDB and DWARF readers, plus MSVC / Itanium / Rust demanglers.
- **Decompiler**: an SSA IR producing structured, typed C, with C++ virtual calls and struct proposals.
- **Editing**: renames, comments, types, patches, an assembler and a C function editor. All edits are undoable and
  saved in a `.pgdb` database.
- **Emulator**: an x86-64 interpreter that can run a single function (for example, to decrypt strings), or a whole
  x64 Windows program in a sandbox with a virtual file system, registry and network. Nothing runs on the host.
- **Export**: listings, JSON, BinExport2, C headers, pseudo-C, function diffs.

Details are in [docs/DESIGN.md](docs/DESIGN.md), [docs/MANAGED.md](docs/MANAGED.md) and
[docs/PLAN.md](docs/PLAN.md).

## Requirements

Windows 11 x64 on a CPU with x86-64-v2 support (SSE4.2 + POPCNT). The release is two standalone executables, and
signatures and type libraries are built into them.

| Dependency | Required? | Used for |
|---|---|---|
| A C compiler: Clang, clang-cl or GCC (on `PATH`, or set in Settings) | Optional | Compiling in the C function editor (edit a decompiled function and patch it back). From a source build, the TinyCC DLLs next to the exe work as a fallback. |
| PDB files (next to the binary or in local `_NT_SYMBOL_PATH` directories) | Optional | Symbols and types. Peregrine never downloads them. |
| An MCP client (Claude Code, Codex, ...) | Optional | Using `peregrine-cli mcp` from an agent |

## Download

Get `peregrine.exe` (GUI) and `peregrine-cli.exe` (CLI and MCP server) from
[Releases](https://github.com/0xrsp/peregrine-decomp/releases). There is no installer.

On startup, the GUI checks GitHub (`api.github.com` / `github.com`) for newer `0xrsp/peregrine-decomp` releases and
prompts before downloading or restarting. No telemetry or usage data is sent; uncheck **Settings → Updates → Check for
updates on startup** to keep the GUI completely offline. `peregrine-cli.exe` never makes network requests.

## Build

You need [simpbuild](https://github.com/0xrsp/simpbuildcpp/releases) (`simpbuild.exe` on `PATH`),
[LLVM](https://github.com/llvm/llvm-project/releases) 23.1 (`clang-cl`, `lld-link`, `llvm-rc`, `llvm-pdbutil` on
`PATH`), Visual Studio 2026 or its Build Tools (only for the MSVC headers and libraries) and the Windows SDK. No
developer prompt (`vcvars`) is needed. All other dependencies are vendored in `third_party/`; our shared Win32 / ImGui
library [libzcomms](https://github.com/0xrsp/libzcomms) and self-updater
[libextupdate](https://github.com/0xrsp/libextupdate) are git submodules (run `git submodule update --init` once after
cloning).

```
simpbuild build -c release
build\sb-release\peregrine-tests.exe
```

`build\sb-release\` then holds `peregrine.exe`, `peregrine-cli.exe` and `peregrine-tests.exe`. Run `simpbuild build`
for a debug build (`build\sb-debug\`).

## Usage

- **GUI**: `peregrine.exe [file]`, or drop files on the window. `G` goes to an address, `X` shows xrefs, `Tab`
  switches between listing and decompiler, `N` / `;` / `Y` rename / comment / set type, and `Ctrl+Shift+P` opens the
  command palette. `F1` lists all keys.
- **CLI**: `peregrine-cli <command> <file> [args] [--json]`, for example `peregrine-cli decompile app.exe main`.
  `peregrine-cli help` lists every command.
- **MCP**: `peregrine-cli mcp [file]` serves every command as an MCP tool over stdio, for example
  `claude mcp add peregrine -- peregrine-cli mcp`. With `--attach` it drives a running GUI instead. There is a
  ready-made agent skill in [skills/peregrine/](skills/peregrine/SKILL.md).

## License

MIT, see [LICENSE](LICENSE). Code in `third_party/` keeps its own license (Zydis / Zycore MIT, ARM VIXL BSD-3-Clause,
Dear ImGui MIT, Inter OFL 1.1, LZMA SDK public domain, zstd BSD, TinyCC LGPL-2.1).
