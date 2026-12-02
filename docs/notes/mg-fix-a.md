# mg-fix-a: fixtures + ground truth for the bytecode formats

Agent notes (2026-12-01) for docs/MANAGED.md §3.1 – §3.4, §3.8 and §5. The integrator folds these into
DESIGN.md / MANAGED.md. The per-fixture table is in `tests/fixtures/managed/README.md`.

## What was built

- `tools/gen_managed_fixtures.ps1` (entry, `-Only`, `-Toolchains`, `-Corpus`) → `tools/managed_fixtures/gen_<fmt>.ps1`
  for `python`, `java`, `android`, `wasm`, `dotnet` (+ `gen_dotnet_sdk.ps1`), shared helpers in `common.ps1`.
- Helper programs: `py_dump.py` (pyc + `dis` ground truth), `py_marshal.py` (marshal edge cases), `zip_tool.py`
  (deterministic zip writer / lister / extractor), `mdump/` (.NET 10 System.Reflection.Metadata dumper,
  `.resources` writer / reader, bundle member check).
- Build-built fixtures: `tests/fixtures/dotnet.cmake` (in-box csc / ilasm → `dotnet_*`), `tests/fixtures/wasm.cmake`
  (clang wasm32 / wasm64 + wasm-ld → `wasm_*` + `llvm-objdump` dumps).
- Committed fixtures + ground truth: `tests/fixtures/managed/{python,java,android,wasm,dotnet}` (8.6 MB, 820 files;
  `FILES.txt` per format). Corpus (`.corpus/dotnet/sdk/`): self-contained single-file bundles, NativeAOT exes + PDBs.
- `tests/test_managed_fixtures.cpp` + `tests/managed_fixtures.h`: every `repo` row of `FILES.txt` exists with its
  size, magic / zip shape per fixture kind, pyc magic = the magic in its dis header, build-built fixtures present
  (PE with `BSJB` metadata, wasm magic). Helpers for format tests: `mgfx_path`, `mgfx_corpus_path`, `mgfx_read`.
- `.gitignore`: `.corpus/`.

## How to use / extend

- Regenerate: `powershell -NoProfile -ExecutionPolicy Bypass -File tools\gen_managed_fixtures.ps1 [-Only java]`; from a
  worktree add `-Toolchains K:\source\peregrine-decomp\tools\toolchains.ps1` (`.toolchains/` only exists in the main
  checkout; the corpus defaults to `.corpus` next to `.toolchains`). Times: python 40 s, java 65 s, android 22 s,
  wasm 3 s, dotnet 130 s (NuGet packages already cached; first run downloads runtime pack / crossgen2 / ILCompiler).
- Tests that use a corpus file: `mgfx_corpus_path()` returns null when `PEREGRINE_CORPUS` is unset → print a note and
  skip (as `test_managed_fixture_files` does).
- New fixture: add the source under `tests/fixtures/managed/<fmt>/src/`, generate in the format's script, finish with
  `Register-FxFiles` / `Save-Fixture` so it lands in `FILES.txt` (and in the corpus when > 256 KiB).
- Tools run with the environment `toolchains.ps1` sets, captured once per option set (`toolchains.ps1 [opts] cmd /c
  set`) and started with `System.Diagnostics.Process` (`Invoke-Tool`), so stdout reaches the dump files byte for byte.

## Decisions (with reasons)

1. **Base reset to `dev`**: the worktree was created at `main` (c6e8d2a); reset the worktree branch to `dev` (e22530a)
   as the task said the base is `dev`.
2. **Tools via captured toolchain env + Process** instead of one `powershell toolchains.ps1 ...` per call: PowerShell
   5.1 re-encodes native stdout that passes through it (dumps must be exact), and it saves ~0.5 s per call.
3. **Ground-truth text is committed next to its fixture even above 256 KiB** (dexdump of the dex files is ~260 KB);
   the cap applies to binaries. Text is UTF-8, LF, machine paths replaced by relative names; the whole
   `tests/fixtures/managed` tree is `binary` in `.gitattributes` (core.autocrlf=true here would rewrite dumps).
4. **Python**: modules split by grammar level (3.5 / 3.6 / 3.8 / 3.10 / 3.11 / 3.12 / 3.13 / 3.14), each compiled
   by every interpreter that accepts it; filename in code objects is `<mod>.py` (no paths); timestamp pyc with fixed
   mtime `0x5F000000`; one hash-based pyc (`mg_py36.hash.pyc`) per 3.7+ version; `PYTHONHASHSEED=0` and int-only
   sets so the bytes are reproducible (verified: two runs byte-identical). Two ground-truth views: `.dis.txt` (all
   `co_*` fields + raw code / exception table / line table hex + `dis` text, offsets forced on 3.13+) and
   `.insns.txt` (machine-readable `get_instructions`). `dis` semantics differ per version (3.5 hides EXTENDED_ARG,
   folds it into the next instruction); the raw `code:` hex is the version-independent truth. Marshal edge cases
   only for 3.5 / 3.11 / 3.14 (marshal versions 0 – 4 / 0 – 4 / 0 – 5) to keep the file count down.
5. **Java**: one javap (JDK 25) for every class version → one output format for the tests. `-g` on all sets except
   `jdk17-g-none`; `-parameters` on jdk21 (MethodParameters). Jars use `jar --date` (reproducible); the Spring-like
   jar and xapk / apks are written by `zip_tool.py` (stored nested jars, fixed timestamps). The launcher class is a
   name-only stand-in (`org.springframework.boot.loader.launch.JarLauncher`), no Spring code.
6. **Signing keys**: a throwaway RSA-2048 PKCS#12 key is generated per run in the scratch directory (not
   committed), so signatures / certificate digests change on every regeneration; `apksigner.txt` / `verify.txt`
   are regenerated with them.
7. **Android**: dex 040 is not produced (d8 37.0.0 writes 039 even at `--min-api 36`); "multidex" = two d8 runs
   (app classes / Java fixture classes) packed as `classes.dex` + `classes2.dex` (d8 has no switch to force a split).
   The apk carries freestanding x86_64 and arm64 `libfx.so` built with the machine's clang (no NDK). `.apks` has no
   `toc.pb` (bundletool not available).
8. **Wasm**: clang `--target=wasm32` / wasm-ld work here, so the C fixtures are built by the build
   (`wasm.cmake`, skipped with a status message if wasm-ld is missing) with build-time `llvm-objdump -d -h -t`
   ground truth (not committed: same LLVM as the build). The `.wat` fixtures are offline (wabt) and committed with
   wasm-objdump, wasm2wat and (where it decodes everything) llvm-objdump dumps. wabt cannot assemble components, so
   `component.wasm` is hand-assembled (preamble + one core-module section).
9. **.NET build fixtures**: csc with `/noconfig` + explicit references (csc.rsp would add a machine-dependent
   reference list); the gen script runs the exact same csc / ilasm command lines as `dotnet.cmake`, and the committed
   mdump output equals a dump of the build's files (checked) after one normalization: legacy csc names
   `<PrivateImplementationDetails>{MVID}` after the random MVID → printed as `{GUID}` by mdump and in the ilspy dump.
   ilasm is run without `/OPTIMIZE` (short / long branch forms stay as written); `no.` is emitted with `.emitbyte`
   (ilasm 4.8 has no syntax for it).
10. **IL disassembly ground truth = `ilspycmd -il`** (ICSharpCode.Decompiler 11.2) rather than an own C# decoder:
    an independent disassembler; mdump only dumps what SRM reads (tables, heaps, signatures, IL bytes, EH clauses).
11. **.resources**: written by mdump with .NET's ResourceWriter (one entry per primitive ResourceTypeCode + byte[] +
    stream); committed and embedded by the build. ResourceReader output (+ raw data bytes) is the ground truth.
12. **Bundle ground truth**: the same app published without `PublishSingleFile` gives the member files; mdump
    `bundlecheck` records each file's size / sha256 and, for uncompressed bundles, the offset of its bytes in the
    bundle (sf-fdd: all three members found). For self-contained bundles the runtime's native DLLs are listed as
    "compressed / not stored" (they are not in the bundle; the singlefilehost links the runtime).
13. **NativeAOT**: ILCompiler finds `link.exe` through `vswhere.exe`, which is not on PATH: the script appends the VS
    Installer directory to PATH for publishes. Map file (`IlcGenerateMapFile`), native PDB and
    `llvm-pdbutil dump --symbols` (same format `tests/pdbsyms.cpp` reads) are the ground truth, all in the corpus.
14. **ReadyToRun ground truth**: crossgen2 `--map --mapcsv` (via `PublishReadyToRunCrossgen2ExtraArgs`): node list
    with RVAs incl. `__ReadyToRunMethodEntryPointTable`, committed with the 24 KB R2R `hello.dll`.

## Measured (2026-12-01, this machine)

- Committed size (incl. sources): python 3.5 MB (385 files), java 1.8 MB (304), android 2.3 MB (55), wasm 0.2 MB (50),
  dotnet 0.8 MB (26): 8.6 MB, 820 files.
- .NET SDK outputs: sf-fdd 172,678 B (committed); sf-sc 12.5 MB, sf-sc-compressed 10.9 MB, aot 0.87 MB,
  aot-nostack 0.78 MB (corpus; PDBs ~5.9 MB, symbol dumps ~9.5 MB).
- Peregrine today (baseline for the format agents): `peregrine-cli info` on `dotnet_cs_basic.exe` analyses only
  the x86 entry stub (1 function); `fx.apk` opens as its first ELF member (`lib/x86_64/libfx.so`); `boot.jar`
  fails with "bad fat (universal) header" — the zip loader picks the `.class` member and `CAFEBABE` is taken for a
  fat Mach-O (the §3.4 conflict).

## Known gaps

- Python 2.7 / 3.0 – 3.4: no interpreters in `.toolchains` (MANAGED.md §5 gap list).
- No uncompressed `#-` (ENC) metadata fixture: neither csc 4.8 nor ilasm writes it; no portable PDB beside a file
  (only the embedded MPDB in `il-embedded-pdb`) and no mixed-mode (C++/CLI) image (no MSVC `/clr` in the build).
- .NET 8 / 9 NativeAOT variants (MANAGED.md §3.6) not built: only the .NET 10 SDK is installed.
- dex 040 / 041, hidden-api flags (`hiddenapi` tool not in build-tools), a hand-built malformed AXML / arsc corpus,
  and APK v3.1 / SourceStamp signatures are not covered.
- Wasm GC (`0xFB`) and component-model contents beyond the preamble: not covered (MANAGED.md: Later / detect only).
- Jar exe wrappers (Launch4j etc.), signed-apk v1-only variants: out of this task's scope (containers agent).
- `jarsigner -verify` output contains local-time dates (time-zone dependent); tests should not compare it verbatim.
