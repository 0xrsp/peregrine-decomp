# mg-fix-b: wrapper / container / installer fixtures (MANAGED.md section 5, tests of 3.8-3.14)

Agent notes for the integrator (2026-12-01). Fixtures and ground truth only, no parser.

## What was built

One generator, `tools/gen_managed_fixtures_b.ps1`, that rebuilds every wrapper / container / installer fixture
through the main checkout's `tools/toolchains.ps1`, writes ground truth next to them, and keeps an index:

- `tests/fixtures/managed/<kind>/`: committed fixtures (<= 256 KiB) and **all** ground-truth files.
- `%PEREGRINE_CORPUS%/<kind>/` (default `<main checkout>\.corpus`): larger fixtures, same relative path.
- `tests/fixtures/managed/index_b.tsv`: one row per fixture (`kind name location path size sha256 tool truth
  note`); `location` is `committed`, `corpus` or `gap` (tool failed; `note` says why).
- `tests/fixtures/managed/README_b.md`: the same as a table + the ground-truth formats (generated from the index).
- `tests/managed_fixtures_b.h` + `tests/test_managed_fixtures_b.cpp`: `mfb_fixture_path("nsis/x.exe", ...)`
  finds a fixture (committed, else corpus, else prints a skip note and returns null) and `mfb_truth_path` a
  ground-truth file; test "managed fixtures B: index + hashes" checks every committed fixture's size + SHA-256
  against the index, corpus sizes when `PEREGRINE_CORPUS` is set, and that every listed truth file exists.
- `tests/fixtures/managed_b.cmake`: `add_compile_definitions(PG_MANAGED_FIXTURE_DIR=...)` so tests find the
  committed directory (tests/fixtures/*.cmake are included before the test target exists, so a directory-level
  definition is the only hook there; harmless for the other targets).

Usage:

```
powershell -NoProfile -ExecutionPolicy Bypass -File tools\gen_managed_fixtures_b.ps1              # everything
powershell -NoProfile -ExecutionPolicy Bypass -File tools\gen_managed_fixtures_b.ps1 -Only nsis,msi -Keep
set PEREGRINE_CORPUS=K:\source\peregrine-decomp\.corpus & build\release\peregrine-tests.exe "managed fixtures B"
```

`-Only` regenerates some kinds and keeps the index rows of the others; `-Keep` keeps `build\managed_fixtures_b\`
(work files); the log is `build\managed_fixtures_b_<timestamp>.log`. Works from a worktree (finds the main
checkout through `git rev-parse --git-common-dir`). Every kind is independent: a failing tool becomes a `gap` row.

## File map

| Path | What |
|---|---|
| `tools/gen_managed_fixtures_b.ps1` | driver: helpers (Run / Tc / Publish / Add-Gap / Copy-Sanitized), native bins, PyInstaller, NSIS, Inno, index + README |
| `tools/managed_fixtures_b/steps/python.ps1` | py2exe, cx_Freeze, Nuitka, PyOxidizer, zipapp |
| `tools/managed_fixtures_b/steps/msi.ps1`, `cab.ps1` | WiX MSI + merge module, makecab cabinets, `Write-CabListing` |
| `tools/managed_fixtures_b/steps/node.ps1` | Node SEA, pkg, nexe, Bun, Deno, asar |
| `tools/managed_fixtures_b/steps/perl_ruby_java.ps1` | PAR::Packer, OCRAN, synthetic Java exe wrappers |
| `tools/managed_fixtures_b/src/*.c` | payload EXE (x86 / x64), NSIS plugin DLL (ANSI / Unicode), MSI custom-action DLL: no CRT, 2-2.5 KB, clang-cl |
| `tools/managed_fixtures_b/py/` | the Python app, `gt.py` (ground-truth dumps), `pyi_synth.py`, `py2exe_build.py`, `pyoxidizer.bzl` |
| `tools/managed_fixtures_b/nsis/`, `inno/`, `wix/` | `demo.nsi`, `demo.iss`, `Product.wxs`, `Module.wxs`, scripts, hand-written `demo.actions.txt` |
| `tools/managed_fixtures_b/node/`, `perl/`, `ruby/`, `java/` | app sources per runtime, `make_jar_exe.py` |
| `tools/managed_fixtures_b/msi_dump.ps1` | MSI / MSM table dump through the Windows Installer COM API (read-only) |
| `tools/managed_fixtures_b/write_readme.ps1` | README_b.md from the index |

## Fixtures (see README_b.md for the full table with sizes)

| Kind | Fixtures | Location | Ground truth |
|---|---|---|---|
| pyinstaller | 6.22 onefile + onedir (py3.12), 5.13 onefile + `--key` (py3.10), **synthetic** 6.22 / 5.13 (committed, 17-25 KB) | corpus + committed | `*.toc.txt` from PyInstaller's own `CArchiveReader` / PYZ reader (cookie fields, CArchive TOC, PYZ TOC) |
| py2exe | 0.14 bundle 3 + `library.zip`; zipfile=None (zip appended to the exe) | corpus dirs | tree + zip list |
| cx_freeze | 8.7 | corpus dir | tree + `lib/library.zip` list |
| nuitka | 4.4 onefile zstd + `--onefile-no-compression` | corpus | `.dist` tree = payload |
| pyoxidizer | 0.24 (in-memory resources) | corpus | `pyoxidizer.bzl` + expected user resources |
| pyz | zipapp stored + deflate | committed | shebang + zip list |
| nsis | 18: makensis 2.46 ANSI, 3.11 ANSI, 3.11 Unicode x zlib / bzip2 / lzma x solid / non-solid | committed (47-57 KB each) | `demo.nsi`, `*.files.txt` (members with size + SHA-256 + hand-written sections / registry / ini / shortcuts / exec / plugin calls), `*.makensis.txt` (makensis /V3 summary) |
| inno | 5.5.9, 5.6.1, 6.0.5 x zip / lzma2-solid, + 5.6.1 bzip, 6.0.5 lzma | corpus (0.5-1.5 MB) | `demo.iss`, `*.files.txt`, `*.innoextract.txt` |
| msi | MSZIP / LZX / stored embedded cab, external cab, merge module `.msm` | committed | `Product.wxs`, `Module.wxs`, scripts, `*.tables.txt` (every table, summary info, streams), `*.cab.txt` |
| cab | makecab MSZIP, LZX:15, LZX:21, stored, 3 folders (MSZIP + LZX:18 + stored) | committed | `*.ddf`, `*.cab.txt` |
| node_sea | node 22 SEA plain + `useCodeCache` (+ the blobs, committed) | corpus + committed | `bundle.js`, `*.sea-config.json`, `node_app.tree.txt` |
| pkg | @yao-pkg/pkg bytecode, sources + GZip, sources + Brotli | corpus | `node_app.tree.txt` |
| nexe | nexe 5 beta, runtime windows-x64-14.15.3 | corpus | `node_app.tree.txt` |
| bun | `bun build --compile` | corpus (115 MB) | `node_app.tree.txt` |
| deno | `deno compile --include` | corpus | `deno_main.ts`, `node_app.tree.txt` |
| asar | `app.asar`, `app_unpacked.asar` + `.asar.unpacked/` | committed | `asar list`, input tree |
| par | pp (PAR::Packer 1.064, Strawberry 5.42) | corpus | input tree + embedded zip list |
| ocran | ocran 1.5.1 LZMA + `--no-lzma` | corpus | input tree + `ocran --verbose` log |
| jar_exe | synthetic: stub + jar (shifted offsets, Launch4j wrap style) and stub + zip with absolute offsets; the jar | committed | zip lists (with `zip_shift`) |

## Decisions (with reasons)

- **Worktree base**: the worktree branch started at `main` (M0 commit); fast-forwarded to `dev` (clean tree,
  `main` is an ancestor of `dev`) as the task says the base is `dev`.
- **Ground truth from the packer itself where it has a reader**: PyInstaller's `CArchiveReader` / PYZ reader
  (run in the venv that built the file), `innoextract --list`, `asar list`, the Windows Installer API for MSI
  tables, `expand` for cabinets, Python `zipfile` for zips (incl. zips appended to stubs). Hand-written truth
  only where no tool lists the contents: NSIS / Inno / MSI action lists (`demo.actions.txt`, from the sources).
- **One app per runtime, tiny native payloads**: payload / plugin / custom-action binaries are freestanding C
  (no CRT, `-clang:-ffreestanding` so clang does not emit memcpy) so installers stay small enough to commit
  (NSIS ~50 KB, MSI 50-210 KB). The same `payload32.exe` is installed twice by the NSIS script
  (`app.exe`, `extras\extra.exe`): makensis' datablock optimizer stores it once (both `ExtractFile` commands
  point at the same data offset), worth a test.
- **Committed vs corpus** by the 256 KiB cap only; directory fixtures (onedir, py2exe, cx_Freeze) always corpus.
  Embedded MSI cabinets are not published again as standalone files (same bytes as the stream; `cab/` has
  standalone cabinets).
- **Synthetic PyInstaller fixtures** (`pyi6_synthetic.exe`, `pyi513_synthetic.exe`, committed): every real
  PyInstaller exe is MBs (bootloader + python DLL), so tests without the corpus would never touch the format.
  These are written by PyInstaller's own `ZlibArchiveWriter` / `CArchiveWriter` (byte-exact format: cookie, TOC,
  'm' / 's' / 'b' / 'x' / 'z' entries, PYZ with a package + module) appended to the 2 KB payload stub. Not
  runnable; marked synthetic in the index.
- **Java exe wrappers are synthetic** (`make_jar_exe.py`): no Launch4j / exe4j / JSmooth / WinRun4J in the
  toolchains. Two layouts: jar appended unchanged (offsets shifted by the stub size, what Launch4j's wrap mode
  produces; `zip_shift` 2048 in the truth) and zip with absolute offsets (`zip -A` style). Both on a real PE stub.
- **Inno encryption**: Inno < 6.4 needs the separately distributed `ISCrypt.dll`; the generator does **not**
  download it (downloading an executable component was refused by the sandbox's safety check). The encrypted
  variants (5.5.9 lzma2 + 6.0.5 zip, password `pgfixture`) build when `ISCrypt.dll` is in
  `.toolchains\inno\<ver>\app` or named by env `PG_ISCRYPT`; otherwise they are `gap` rows.
- **Inno compression names**: Inno calls zlib `zip` and bzip2 `bzip`; fixture names use Inno's names.
- **NSIS 2.46 has no Unicode build** (Unicode NSIS was a separate fork until 3.0): 2.46 is ANSI only.
- **Quantum CAB**: current `makecab` rejects `CompressionType=QUANTUM` → gap (the plan flags Quantum as
  unsupported anyway).
- **py2exe on Python 3.12** only supports `bundle_files=3`; the "appended" variant uses `zipfile=None` (library
  zip appended to the exe, PYTHONSCRIPT resource).
- **cx_Freeze 8 CLI**: options after the `build_exe` command (`--packages=...`, `--include-files=...`); the
  `src=dst` form of include-files is not accepted on the command line, so `data.txt` lands at the top of the
  build dir and the package copy in `lib/pgdemo/`.
- **Node SEA** needs a single CommonJS file: the app is bundled with `bun build --target=node --format=cjs`
  (`bundle.js`, committed as truth). The `node` on PATH is an nvm shim; the real binary comes from
  `node -p process.execPath`. postject invalidates node.exe's Authenticode signature (expected).
- **nexe** only ships prebuilt Windows runtimes up to Node 14.15.3; that one is used (no Node build from source).
- **Deno** cannot compile the CommonJS app as is: an ESM twin (`deno_main.ts` + `app/lib/util_esm.js`) is used.
- **PyInstaller `--key`** needs `tinyaes`; installed with `uv pip install --target` into the work dir (py3.10
  venv has no pip; shared venvs untouched). Nuitka's onefile compression needs `zstandard`: same approach.
- **PyOxidizer** downloads its Rust toolchain and python-build-standalone on first use (into the redirected
  toolchain cache); the first attempt hit a connection reset from static.rust-lang.org, the retry worked.
- **Tool logs** copied into fixtures are sanitized (`<work>`, `<src>`, `<toolchains>`, `<root>` instead of
  machine paths, both slash styles).
- **`.gitattributes` `* -text`** in `tests/fixtures/managed/` and `tools/managed_fixtures_b/`: the repo has
  `core.autocrlf=true`; fixtures and their hashed inputs must stay byte-exact.
- **PowerShell quirk** (in addition to MANAGED.md's double-quote note): an argument like `-MPAR::Packer` passed
  through `powershell -File` is split at the colon (`-Name:value` parameter syntax); pass such flags differently.

## Measured (2026-12-01, this machine, shared with ~15 agents)

- Full run (all 24 kinds, toolchain caches warm, PyOxidizer's Rust already downloaded): 10 min 51 s; 70 fixtures,
  3 gaps. Per kind (from `-Only` runs): NSIS 17 s (18 installers), Inno 18 s, MSI 28 s, CAB 8 s; the slow ones are
  PyInstaller (4 builds), Nuitka (2 C builds with `--jobs=2`), PyOxidizer (Rust build, CARGO_BUILD_JOBS=2).
- Committed: 41 fixtures + ground truth = 2.5 MB in `tests/fixtures/managed/`. Corpus: 29 fixtures, ~890 MB
  (node SEA 167 MB, pkg 165 MB, Bun 111 MB, Deno 77 MB, nexe 55 MB, py2exe 51 MB, PyInstaller 43 MB, PyOxidizer
  38 MB, OCRAN 30 MB, cx_Freeze 19 MB, Nuitka 17 MB, PAR 11 MB, Inno 7 MB).
- Test "managed fixtures B: index + hashes": 355 checks, all committed hashes verified; with `PEREGRINE_CORPUS`
  29 / 29 corpus fixtures present with matching sizes. The full suite passes (373618 checks).
- Regeneration is not byte-reproducible (timestamps, PE link times, MSI package codes, random PyInstaller /
  Nuitka temp names): a rerun changes fixtures and their truth together, so always commit both.
- The existing loader opens the NSIS / Inno / jar-exe / synthetic PyInstaller stubs as plain PE (e.g.
  `nsis311u_lzma_solid.exe`: 102 functions, 3.6 ms); `.msi` / `.cab` / `.asar` / `.pyz` are "unknown file format"
  until the container work lands.

## Known gaps

- Inno encrypted variants (need `ISCrypt.dll`, see above).
- Quantum cabinet (no encoder).
- Inno 6.7.4 (newer than innoextract 1.9; not installed), so no Inno >= 6.1 fixture.
- No real Launch4j / exe4j / JSmooth / WinRun4J exe (synthetic layouts only).
- No `.msp` / `.mst` / MSIX fixtures (not in this task's list; WiX can make `.msp` / `.mst` if needed later).
- Python 2.7 wrappers (no Python 2 in the toolchains): py2exe for 2.7 and PyInstaller < 4 cookies untested.
- Perl perl2exe / PerlApp and Ruby Packer / Tebako (detect-only formats) have no fixture.
