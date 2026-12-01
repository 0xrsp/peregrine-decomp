# peregrine-decomp

A small, fast, native Windows reverse-engineering tool: PE loader, x86-64 disassembly (Zydis), auto-analysis,
interactive listing / graph / hex / decompiler views, and the same operations from a CLI and an MCP server so
agents can drive it.

Status: **M0 — repo and toolchain set up.** The CLI prints PE headers / sections / imports / exports and
disassembles from an address; the GUI opens a file and shows a docked layout with a linear listing. See
[docs/PLAN.md](docs/PLAN.md) for the architecture and milestones.

## Build

Requirements: LLVM (clang-cl, lld-link, llvm-rc) on PATH, CMake ≥ 3.29, Ninja, Visual Studio (MSVC STL/CRT)
and the Windows SDK. No developer prompt needed.

```
cmake --preset release
cmake --build --preset release -- -j 6
```

Outputs in `build/release/`: `peregrine.exe` (GUI) and `peregrine-cli.exe` (CLI).

## CLI

```
peregrine-cli info   <file>
peregrine-cli disasm <file> [--at <va>] [--count <n>]
```

## Third-party

Zydis 4.1.1, Dear ImGui 1.93.1-docking, Inter 4.1 — vendored in `third_party/` (versions and licenses in
`third_party/README.md`).
