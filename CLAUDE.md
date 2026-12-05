# peregrine-decomp

Native Windows reverse-engineering tool (disassembler + analysis + decompiler) with a GUI, a CLI and an MCP
server for agents. C++ / simpbuild / clang-cl, Zydis for x86 decoding, Dear ImGui (docking) for the GUI.
Architecture and knowledge live in [docs/DESIGN.md](docs/DESIGN.md) — read it first and keep it updated
(decision log §12, measured notes §14); source comments cite its sections. What is left to do (and the open
questions) is in [docs/PLAN.md](docs/PLAN.md): add items there and remove them when they land. Conventions follow
`K:\source\ez-pc-bench`.

## Git

- Branches: all work happens and stays on `dev`. Don't merge into `main` (and never commit to it) unless
  the user asks for it.
- Do NOT add yourself as co-author: no `Co-Authored-By` trailer, no "Generated with Claude" lines.
- Commit messages: short one-line subject. Omit the body unless genuinely needed; then keep it to a few lines.

## Code style

- C-style C++: procedural, data-oriented. Plain structs + free functions, flat arrays indexed by `u32` ids,
  static tables instead of class hierarchies.
- Light C++ only: `std::atomic`, `constexpr`, `enum class`/plain enums, default member initializers,
  occasional small templates/lambdas where they clearly simplify. Fixed-width types (`u8`..`u64`, `f32`).
- Avoid: inheritance/virtuals, exceptions (`/EHs-c-`), RTTI, iostreams, smart pointers, STL containers in
  analysis code, hidden allocations. Prefer arenas (`zc/arena.h`), fixed arrays, `VirtualAlloc`.
- Addresses: `Rva` (`u32`, image-relative) inside tables, `u64` VA at the API boundary.
- Entities are ids into flat tables, never pointers into other tables. Tables sorted by address use binary
  search; build them by appending and sorting once.
- Store compact records; re-decode instructions with Zydis on demand instead of storing decoded structs.
- Every input byte is untrusted: bounds-check every offset/size read from a binary. Malformed input degrades
  with a warning, never crashes or hangs.
- New operations: one function + one row in the command table (`src/api/`, M3) — CLI, MCP and the GUI
  palette all come from it.
- No central lists to edit: `simpbuild.sb` picks up sources by glob (`src/**/*.cpp` excluding `src/app/**` joins
  `peregrine_core`, `src/app/*.cpp` the GUI, `tests/*.cpp` the test runner; fixture build rules live in
  `tools/build_fixtures.ps1`), tests self-register with `TEST(fn, "label")` (`tests/test.h`) and commands with
  `CMD_REGISTER(desc)` (`src/api/api.h`; `peregrine_core` links with `/WHOLEARCHIVE` so they are kept).
- ODR: types local to one `.cpp` go in an anonymous namespace; header types are unique project-wide (area prefix
  when a short name is taken: `DcTok`, `LsTok`, `PpTok`). Same-named types in two files silently share inline /
  template code (`Vec<T>`) and corrupt memory. `tests/test_odr.cpp` checks src/, tools/ and tests/.
- A new table or field in `Analysis` needs a row in `src/db/an_cache.cpp` (the `.pgcache` analysis cache; its
  `static_assert`s fail until it is added).
- Use Win32 APIs directly. No dependencies beyond libzcomms (our shared Win32 / ImGui code, a submodule), Zydis,
  Dear ImGui, Inter, the LZMA SDK decoder and the zstd decoder (vendored) and the Windows SDK without discussing first.
- Code should be clean and readable: short files per area, clear names, comments only where intent isn't obvious.

## Build

- simpbuild + clang-cl + lld (see DESIGN.md §3), no vcvars needed:
  `simpbuild build -c release` (writes `build/sb-release/`) or `simpbuild build` (debug, writes `build/sb-debug/`).
  simpbuild shares a machine-wide job limit across concurrent builds and caches objects across git worktrees.
- Keep both debug and release builds warning-free.
- Tests: `build/sb-release/peregrine-tests.exe` (unit checks, fixture accuracy vs PDB procedures, quick fuzz;
  `-v` lists every missed / extra function, `--fuzz N [seed]` for a long fuzz run). Tests run in parallel, one
  process each (`-j 1`: in-process): no dependence on other tests, unique names for files they write. Fixtures in
  `tests/fixtures/` are compiled by the build (`tools/build_fixtures.ps1`, x64 / x86, /O2 / /Od) with maps and PDB
  symbol dumps (`llvm-pdbutil`). When analysis accuracy changes, update the thresholds in `tests/test_fixtures.cpp`
  and the numbers in DESIGN.md §14. Must pass before committing finished work.
- Verify with the CLI: `peregrine-cli info <file>` (directories, analysis summary, timings), `funcs`,
  `disasm <file> [--at <va|name>] [--count N | --func]`, `xrefs <file> <va|name>`, `strings`, `imports`,
  `exports`, `segments` (`--filter S` on lists).
- Speed work: `simpbuild build -c profile`, then `build/sb-profile/peregrine-cli bench <dlls> --output base.toon`
  before and `--baseline base.toon` after (flags changed output); `--profile F.toon` on any command writes a sampling
  profile (DESIGN.md §6.20). Output must stay identical unless the change is meant to alter it.
- GUI: `build/sb-release/peregrine.exe [file]`. Analysis runs on a worker thread (`app/session.*`), panels are in
  `app/views.*`.
- Screenshots of the GUI for checking: capture only the app window (PrintWindow), never the whole screen.
- Hotkeys: one table in `src/app/hotkeys.cpp` (commands, chords, scopes). The menus and the F1 window print
  from it; README.md lists only a few main keys — keep those in step when one of them changes.
- Test GUI keys with the dev flags, not a real keyboard:
  `peregrine.exe <file> --keys "G type:<addr> Enter @ Alt+Left @" --state-out <file> --exit` (`@` = state line).
  Never read the user's clipboard (scripts capture copies internally) and never close a Peregrine window the
  user has open — build/test with the other config if the exe is locked.
- Don't rewrite source files through PowerShell `Get-Content`/`Set-Content` (garbles UTF-8). Use the Edit tool
  or `[IO.File]::ReadAllText/WriteAllText`.
- Vendored code in `third_party/` is never edited by hand (libzcomms: change it upstream, then bump the submodule); update procedure in `third_party/README.md`.
