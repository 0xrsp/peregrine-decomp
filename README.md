# peregrine-decomp

A small, fast, native Windows reverse-engineering tool: PE loader, x86-64 disassembly (Zydis), auto-analysis,
interactive listing / graph / hex / decompiler views, and the same operations from a CLI and an MCP server so
agents can drive it.

Status: **M1 — analysis core.** PE32 / PE32+ loader (imports incl. delay-load, exports, relocations,
`.pdata`, TLS, load config, debug directory), recursive-descent analysis into functions / basic blocks / CFG
edges with noreturn inference, x86 jump tables, cross references and strings — ntdll.dll fully analysed in
~120 ms. The GUI analyses on a worker thread and shows Functions / Strings / Xrefs / Imports / Exports panels
next to a navigable listing. See [docs/PLAN.md](docs/PLAN.md) for the architecture, milestones and measurements.

## Build

Requirements: LLVM (clang-cl, lld-link, llvm-rc) on PATH, CMake ≥ 3.29, Ninja, Visual Studio (MSVC STL/CRT)
and the Windows SDK. No developer prompt needed.

```
cmake --preset release
cmake --build --preset release -- -j 6
```

Outputs in `build/release/`: `peregrine.exe` (GUI), `peregrine-cli.exe` (CLI) and `peregrine-tests.exe`
(tests; the build also compiles the test fixtures in `tests/fixtures/`).

## CLI

```
peregrine-cli info     <file>                                  headers, directories, analysis summary
peregrine-cli funcs    <file> [--filter S]                     functions with size / blocks / flags
peregrine-cli disasm   <file> [--at <va|name>] [--count N | --func]
peregrine-cli xrefs    <file> <va|name>                        references to and from
peregrine-cli strings  <file> [--min N] [--filter S]
peregrine-cli imports | exports | segments <file>
```

## GUI keys (listing)

`G` go to, `Esc` / `Alt+Left` back, `Enter` / double-click follow, `Up` / `Down` move, `X` xrefs, `Ctrl+O` open.

## Third-party

Zydis 4.1.1, Dear ImGui 1.93.1-docking, Inter 4.1 — vendored in `third_party/` (versions and licenses in
`third_party/README.md`).
