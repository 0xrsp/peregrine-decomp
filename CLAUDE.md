# peregrine-decomp

Native Windows reverse-engineering tool (disassembler + analysis + decompiler) with a GUI, a CLI and an MCP
server for agents. C++ / CMake / clang-cl, Zydis for x86 decoding, Dear ImGui (docking) for the GUI.
Plan, architecture and knowledge live in [docs/PLAN.md](docs/PLAN.md) — read it first and keep it updated
(decision log, open questions, measured notes). Conventions follow `K:\source\ez-pc-bench`.

## Git

- Branches: day-to-day work happens on `dev`. `main` only receives finished work: merge `dev` into `main`
  with `git merge --no-ff dev` once a milestone (or a self-contained feature) is complete, builds
  warning-free and passes the CLI checks. Never commit directly to `main`.
- Do NOT add yourself as co-author: no `Co-Authored-By` trailer, no "Generated with Claude" lines.
- Commit messages: short one-line subject. Omit the body unless genuinely needed; then keep it to a few lines.

## Code style

- C-style C++: procedural, data-oriented. Plain structs + free functions, flat arrays indexed by `u32` ids,
  static tables instead of class hierarchies.
- Light C++ only: `std::atomic`, `constexpr`, `enum class`/plain enums, default member initializers,
  occasional small templates/lambdas where they clearly simplify. Fixed-width types (`u8`..`u64`, `f32`).
- Avoid: inheritance/virtuals, exceptions (`/EHs-c-`), RTTI, iostreams, smart pointers, STL containers in
  analysis code, hidden allocations. Prefer arenas (`core/arena.h`), fixed arrays, `VirtualAlloc`.
- Addresses: `Rva` (`u32`, image-relative) inside tables, `u64` VA at the API boundary.
- Entities are ids into flat tables, never pointers into other tables. Tables sorted by address use binary
  search; build them by appending and sorting once.
- Store compact records; re-decode instructions with Zydis on demand instead of storing decoded structs.
- Every input byte is untrusted: bounds-check every offset/size read from a binary. Malformed input degrades
  with a warning, never crashes or hangs.
- New operations: one function + one row in the command table (`src/api/`, M3) — CLI, MCP and the GUI
  palette all come from it.
- Use Win32 APIs directly. No dependencies beyond Zydis, Dear ImGui, Inter (vendored) and the Windows SDK
  without discussing first.
- Code should be clean and readable: short files per area, clear names, comments only where intent isn't obvious.

## Build

- CMake + Ninja + clang-cl + lld (see PLAN.md §3), no vcvars needed:
  `cmake --preset release` then `cmake --build --preset release -- -j 6` (or `debug`). Keep `-j 6` and never
  run two heavy builds at once.
- Keep both presets warning-free.
- Verify with the CLI: `build/release/peregrine-cli.exe info <file>`,
  `build/release/peregrine-cli.exe disasm <file> [--at <va>] [--count N]`.
- GUI: `build/release/peregrine.exe [file]`.
- Don't rewrite source files through PowerShell `Get-Content`/`Set-Content` (garbles UTF-8). Use the Edit tool
  or `[IO.File]::ReadAllText/WriteAllText`.
- Vendored code in `third_party/` is never edited by hand; update procedure in `third_party/README.md`.
