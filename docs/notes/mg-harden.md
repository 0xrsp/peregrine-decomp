# mg-harden: robustness, bombs, corpus mode and performance of the managed-format parsers

Agent notes, 2026-12-01 overnight run (docs/MANAGED.md §2.10, §5). Prefix `Hd`. To be folded into MANAGED.md §5 /
DESIGN.md §11 (fuzzing), §12 (decisions) and §14 (numbers) by the integrator.

## What was built

| File | What |
|---|---|
| `tests/test_fuzz.cpp` (extended) | Watchdog thread around every input (hang > `--hang-ms` → input saved as `fuzz_hang_*.bin`, process exits 3; commit sampled every 5 ms → inputs over `--alloc-mib` saved as `fuzz_alloc_*.bin` and counted as failures; the slowest input > 250 ms of each target saved as `fuzz_slow_*.bin`), per-target stats (time, slowest input, commit peak), `--only` filter, `--keep-current`, `fuzz_replay` (prints the exception code, address and 8 callers for symbolizing), `fuzz_list`, `hd_limit_memory` (job-object commit cap), stack-overflow reset after a caught overflow |
| `tests/test_hd_fuzz.cpp` | 55 new fuzz targets: raw bzip2 / NSIS-bzip2 / brotli; CAB LZX 15 / 21 / MSZIP; MSI with an LZX cabinet, MSM, MSP (CFB storages); IExpress; NSIS bzip2 / bzip2 solid / zlib solid / LZMA solid; PyInstaller 6 / 5.13 exes; PYZ; asar; Launch4j jar exe; dex 035 / 039; apk; xapk; AXML and arsc files; Spring boot / signed / multi-release / module jars; class with indy; .NET single-file bundle / R2R / `.resources` / csc / ilasm-opcodes; wasm with DWARF / wasm64 / object / bulk / threads / component; pyc 3.7 hash-based / 3.8 / 3.10 / 3.11 / 3.13; 9 **corpus** targets (`FUZZ_TARGET_LONG`, long runs only): PyInstaller 6 + 5.13 `--key`, Inno 5.5.9 / 5.6.1 / 6.0.5 ×2, Nuitka, OCRAN, PAR. Bodies: `hd_run_all` = default body + every member of every container extracted + one nested level; corpus targets add focused mutations (below) |
| `tests/test_hd_bomb.cpp` | Bomb + nesting tests (27 checks, ~8 s): own fixed-Huffman deflate writer (zeros at 159:1) and zip writer with control over every field; 64 MiB member under / over a budget; member lying about its size; 64 overlapping central-directory entries on one local file; zips of zips (`l0.zip!z0.bin`) under one budget; LZMA member over the ratio rule; raw LZMA / bzip2 streams vs their caps; a jar of 24 bomb "classes" (wrong CRCs) opened as a program; 11-level nesting through `program_open_buffer`. Each also checks the commit growth |
| `tests/test_hd_corpus.cpp` | `peregrine-tests --corpus [dir] [--only S] [--tsv file] [--mem-mib L]`: walks `%PEREGRINE_CORPUS%` (sorted), per file: `program_open`, analysis, every instruction formatted (T3 output), manifest + every metadata table cell + resources, every payload member extracted once (4 GiB budget, arena reset per member). One line per file + TSV: status, load / analysis / format / manifest / extract ms, commit peak, funcs, insns, types / methods, payloads:members, extract failures, warnings |
| `tests/test_hd_prof.cpp`, `tools/hd_prof.py` | Sampling profiler for corpus runs: `HD_PROFILE=<file>` → a thread suspends the main thread every 1 ms (high-resolution waitable timer), unwinds with `RtlVirtualUnwind`, writes exe-relative frames; `hd_prof.py <exe> <samples>` symbolizes with `llvm-symbolizer` and prints self / inclusive tops |
| `tools/gen_bomb_vectors.py` | `tests/data/hd_zero200m.lzma` (29 KB) and `.bz2` (177 B): 200 MiB of zeros |
| `tools/gen_perf_corpus.ps1`, `tools/perf_apk.py`, `tools/gen_perf_pyi.ps1` | `.corpus/perf/`: System.Private.CoreLib / System.Private.Xml (.NET 10), mscorlib / System.Windows.Forms (in-box .NET Framework), JDK 8 `rt.jar`, `android.jar`, d8 dex of both, `big.apk` (5 dex, 33 MB of dex, 13 MB apk), `pyi_600.exe` (PyInstaller 6 onefile: 575 CArchive members incl. 500 data files, PYZ with 243 modules) |
| `tests/test.h` | `HdFuzzOptions g_hd_fuzz`, `FUZZ_TARGET_LONG` (+ `FuzzTarget.long_only`), `hd_watch_begin/end`, `hd_commit_now`, `hd_limit_memory`, `hd_prof_start/stop`, `fuzz_list`, `fuzz_replay`, `run_corpus` |
| `tests/test_main.cpp` | `--fuzz N [S] [--only a,-b] [--hang-ms T] [--alloc-mib M] [--mem-mib L] [--keep-current]`, `--fuzz-list`, `--fuzz-replay <target> <file>`, `--corpus ...` |

## How to use

- Long fuzz runs (copy the exe first so rebuilds don't hit a locked file; PG_FIXTURE_DIR is compiled in, saved inputs
  land in `build/release/fixtures/`):
  `peregrine-tests --fuzz 20000 31 --only "Hd ,-Hd corpus" --keep-current` (new targets), `--only "-Hd ,-.exe,-.dll"`
  (the format agents' targets), `--fuzz 2000 33 --only "Hd corpus"` (needs `PEREGRINE_CORPUS`). `--only` items are
  case-insensitive substrings, `-x` excludes. Defaults in long mode: hang 30 s, alloc 1 GiB, commit cap 6 GiB.
  The target index (registration order) is part of the RNG seed, so `--only` reproduces the same inputs as a full run.
- Triage: `peregrine-tests --fuzz-replay "<target>" <saved.bin>` → time, commit peak, and for an exception
  `exception C0000005 at exe+0x..., called from ...`; symbolize against the **debug** build
  (`build/debug/peregrine-tests.exe` has a PDB): `llvm-symbolizer --obj=build/debug/peregrine-tests.exe 0x14xxxxxxx`
  (0x140000000 + rva). Focused corpus targets: `HD_FOCUS_DUMP=<out.exe>` with `--fuzz-replay` writes the bytes the body
  really saw (open them with the CLI). A process that dies without a line (`exit 127` in Git Bash; heap corruption
  `C0000374` / `/GS` `C0000409` are not catchable) → rerun that target with `--keep-current` and replay
  `fixtures/fuzz_current.bin`.
- Corpus: `PEREGRINE_CORPUS=K:\source\peregrine-decomp\.corpus peregrine-tests --corpus --tsv out.tsv` (~80 s for the
  1139 files, 12 GiB commit cap); `--only perf` for the §5 samples.
- Profiling: build with debug info into a separate dir (Git Bash needs `MSYS_NO_PATHCONV=1` or dash flags):
  `cmake -S . -B build/prof -G Ninja -DCMAKE_C_COMPILER=clang-cl -DCMAKE_CXX_COMPILER=clang-cl -DCMAKE_RC_COMPILER=llvm-rc
  -DCMAKE_LINKER_TYPE=LLD -DCMAKE_BUILD_TYPE=RelWithDebInfo "-DCMAKE_CXX_FLAGS_RELWITHDEBINFO=-O2 -Ob2 -DNDEBUG -Z7"
  "-DCMAKE_C_FLAGS_RELWITHDEBINFO=-O2 -Ob2 -DNDEBUG -Z7"`, then `HD_PROFILE=s.txt build/prof/peregrine-tests.exe
  --corpus --only big.apk` and `python -I tools/hd_prof.py build/prof/peregrine-tests.exe s.txt 40`.
- New parser → add a `FUZZ_TARGET` next to its tests (or a row in `test_hd_fuzz.cpp`: `HD_TARGET(var, label, seed,
  hd_run_all)`); large seeds from the corpus → `HD_FOCUS_TARGET(var, label, "dir/file.exe")`.

## Bugs found and fixed (all with the failing input replayed after the fix)

| Where | Found by | Bug | Fix |
|---|---|---|---|
| `fmt/vm/dex_tables.cpp` | Hd apk | 22 KB dex → 341 068 annotation rows of 536 bytes each, doubled in the arena: +539 MiB, 0.7 s; the 200 000 cap was checked per file only | compact rows (text in the arena, deduplicated with the previous row, 32 MiB text budget, then "..."), cap 2^18 rows checked per row and per class, collected only when the annotations table is asked for (3 s → 0.1 s on another hostile dex) |
| `fmt/vm/dex.cpp`, `dex_values.cpp`, `dex.h` | Hd apk | `outer_name` walked every field / method / parameter annotation of a class to find the class's own `EnclosingClass` (load 343 ms → 2.4 ms) | `dex_class_annotations(..., class_only = false)` |
| `fmt/vm/dex_isa.cpp` | corpus (`big.apk`: rt.jar's `NoCallStackClassLoader` keeps a class file in a string) | `const-string` with escapes: the token buffer overflowed by one (stack cookie, process killed) | loop bound leaves room for the longest escape + "..." + quote |
| `fmt/installer/inno.cpp` | fuzz (Inno synthetic, seed 32) | `read_block`: a compressed block shorter than 5 bytes left `DecBuf b` uninitialized → garbage size / pointer → heap corruption | `DecBuf b = {}` |
| `fmt/container.cpp` (zip) | bomb tests | (1) a member decoded up to the 256 MiB cap whatever its declared size; (2) members failing their CRC / decode after unpacking were never charged to the budget, and their bytes stayed in the arena (a jar of bad-CRC bombs: 1.5 GiB); (3) the CRC lookup walked the central directory from the start for every member: O(n²) for extract-all | decode capped at the central-directory size; failed members charged; CRC checked before the arena copy; central-directory record found from a per-thread hint (validated by the local-header offset) |
| `fmt/pe_extra.cpp` | Hd corpus PyInstaller 6 | resource directory moved onto `.pdata`: 64 K leaves × (string tables, icon groups of ~30 K entries, dialogs of 4 K controls) → **16.7 GiB** commit, 3 s, for a 8 MB file | name strings cached by offset + 16 MiB budget; string / icon / control / dialog items capped at 2^18 in all (warning) |
| `fmt/pe.cpp` | Hd PyInstaller synthetic, Hd .NET R2R | SizeOfImage 1.2 GiB with sections ending at 0x3000: 2.4 GiB commit (image + analysis byte map); then the same with a garbage SectionAlignment (0x3ADD8405) defeating the bound | SizeOfImage > 16 MiB past the last section end (page-aligned) is clamped to it (warning) |
| `analysis/discover.cpp`, `analysis/gaps.cpp` | Hd IExpress | an exec section with VirtualSize 887 MiB: the decode cache took 8 bytes per byte of its span (**8.9 GiB**) and the gap scan walked the zero fill (3.2 s) | both stop a page past the bytes the file supplies (`file_size`); instructions outside the cached span were already handled (radix sort fallback). Fixture accuracy unchanged |
| `core/inflate.cpp`, `core/decompress.cpp` | profile of `big.apk` | match copy one `put()` per byte; byte-wise CRC-32 | matches copied at once (memcpy when not overlapping); slicing-by-8 CRC (same values) |

## Decisions (with reasons)

1. **Watchdog thread, not a child process per input**: inputs are 1 µs – 1 s; a process per input would be 100× slower.
   A hang exits the whole run (exit 3) after saving the input; an allocation peak is a failure but the run goes on.
2. **Commit (PrivateUsage) is the allocation measure**, sampled every 5 ms: arenas reserve 4–16 GiB of address space,
   only commit matters. Short spikes between samples can be missed; the big ones (GiBs) can't.
3. **Quick pass (every `peregrine-tests`) keeps the old behaviour except**: alloc limit 4 GiB, hang 120 s, corpus targets
   skipped (`FUZZ_TARGET_LONG`). Long runs: 1 GiB / 30 s / 6 GiB job cap. Reason: target indices shift when other
   agents add targets, so the quick pass must not fail on the "image as large as the header says" cases (decision 6).
4. **Focused mutations for corpus seeds** are derived from a hash of the (already mutated) input, so a saved input
   reproduces exactly; 1–8 bytes in the payload's first 64 KiB or the last 4 KiB (cookies / trailers). The harness's
   own mutations hit the first 4 KiB = the native stub on these files.
5. **Job-object commit cap** for long runs (6 GiB fuzz, 12 GiB corpus): ~15 agents share 31 GB tonight; a bomb that slips
   through fails its allocations instead of paging the machine (found two 16 GiB / 8.9 GiB cases before the cap).
6. **Flat images stay flat**: a PE section's VirtualSize still commits `Image.mem` + the 1-byte-per-byte analysis map
   (up to 2 × 2 GiB for MAX_IMAGE_SIZE). Only the per-byte work past the file data (decode cache, gap scan) was cut.
   Lazy commit of `Image.mem` would need every reader to tolerate reserved pages — not done (known gap).
7. **Zip members are decoded no further than their declared size** (central directory). Zip readers use that size; a
   member producing more is corrupt anyway. `0` declared = 0 bytes (empty deflate members are legal).
8. **Failed members are charged** to the budget (zip): otherwise a bomb whose CRCs are wrong unpacks without limit.
   Other formats (NSIS, Inno, CAB) already charge inside their decoders before checks.
9. **Annotations table rows** are capped at 262 144 with 32 MiB of element text: real apps (big.apk: 90 687) stay
   under it; hostile files stop there.
10. **Corpus mode extracts every member** (T1) besides load / analysis / format (T3) / manifest: extraction is where
    the bombs and slow paths live. Text-like files (`.txt .json .py .pdb ...`) are skipped and counted.
11. **Profiler in the test runner** (thread sampling + `RtlVirtualUnwind`) instead of WPR / VTune: no admin, no new tool,
    symbolized with the LLVM already on PATH.
12. `int/managed` base: merged `--ff-only` at 76a7310.

## Measured

Machine: 16 threads / 31 GB shared with ~15 agents and 2–3 of my own fuzz processes; release build; times are single
runs (±15 %).

**Fuzzing** (long runs, `--fuzz 20000` per target, 2000 for corpus targets; seeds 11 / 12 / 21 / 31 / 32 / 33):

| Run | Targets | Inputs | Result |
|---|---|---|---|
| format agents' targets, seed 12 | 47 | 940 000 | 0 crashes, 0 hangs |
| format agents' targets, seed 32 | 47 | 940 000 | 1 heap corruption (Inno, fixed; the rest rerun after the fix: 0) |
| Hd targets, seeds 11 / 21 / 31 | 19 + 19 + 46 | 1.68 M | 5 excessive allocations (dex annotations, PE SizeOfImage ×2, IExpress VirtualSize: fixed; Launch4j VirtualSize: decision 6), 0 crashes |
| ASan build (`-fsanitize=address -O1`), seeds 41 / 42, every non-corpus target | 93 | 27 900 + 186 000 | clean (no out-of-bounds read / write, no use-after-free) |
| Hd corpus targets, seeds 13 / 23 / 33 | 9 | 54 000 | 1 × 16.7 GiB (PE resources, fixed), 1 × 4.1 GiB (VirtualSize, fixed by the discover change), 0 crashes |

After the fixes every saved failure replays clean. Slowest remaining inputs (bounded, native x86 analysis of mutated
PE stubs with garbage sections): NSIS 3.11 bzip2 0.48 s, PAR 1.2 s, OCRAN 0.4 s; dex with 262 144 annotation rows
0.3 s (metadata only).

**Corpus mode** (`--corpus`, 1139 files, 488 loaded, 1 not loaded (`cx_Freeze library.dat`, no format), 650 skipped
as text / companion files, 0 crashes, 77.5 s): slowest are the native runtimes (node SEA 83 MB: analysis 9.4 s, Bun
110 MB: 8.9 s, Deno 76 MB: 10 s; pkg 54 MB: 3.5 s) — x86 analysis of the embedded Node / Bun / Deno runtime, not the
managed parts (their manifests / tables / members < 50 ms each).

**§5 performance targets** (`--corpus --only perf`, after the fixes):

| Sample | Size | Load ms | Analysis (T3) ms | Open + T3 | Format all insns ms | Notes |
|---|---|---|---|---|---|---|
| `big.apk` (d8 of rt.jar + android.jar) | 13.1 MB apk, 33 MB dex | 634 | 388 | **1.02 s** | 769 | 210 832 methods, 2.97 M insns; target "20 MB apk < 1 s": met for ≤ 20 MB of dex (load + T3 ≈ 31 ms / MB of dex) |
| `rt_dex.zip` | 11 MB, 27 MB dex | 524 | 345 | 0.87 s | 755 | |
| `System.Private.CoreLib.dll` (.NET 10, R2R) | 15.3 MB | 77 | 449 | **0.53 s** | 326 | target ".NET 10 MB < 1 s": met |
| `System.Private.Xml.dll` | 7.4 MB | 37 | 208 | 0.25 s | 189 | |
| `mscorlib.dll` (.NET Fx 4.8) | 5.2 MB | 41 | 60 | 0.10 s | 98 | |
| `rt.jar` (JDK 8) | 60.4 MB, 19 513 members | 548 | 525 | 1.07 s | 610 | extract-all 25 ms (was 246 ms: O(n²) CRC lookup) |
| `android.jar` | 26.5 MB, 14 996 members | 285 | 75 | 0.36 s | 40 | |
| `pyi_600.exe` (PyInstaller 6) | 10.4 MB, 575 members + PYZ 243 | 17 | 15 | `members` 114 ms (whole CLI process), PYZ listing 95 ms | — | target "500-member PyInstaller listed lazily": met, no member is unpacked to list |

Profile of `big.apk` load (634 ms): `dex_prefinish` (string interning, MUTF-8, hash lookups) ~45 %, inflate of 33 MB
~25 % (was 30 %), the rest bundle layout + module finish. T3 (388 ms): `vm_analyze` decode + blocks + xrefs; the data-only
crypto scan of the 33 MB image is ~85 ms of it. Formatting is per visible line in the GUI / CLI, not part of open.

## Known gaps / left

- Section VirtualSize drives commit (decision 6): a 4 KB PE can still commit ~2 × 1 GiB (Launch4j / IExpress fuzz cases
  report ALLOC at the 1 GiB long-run threshold). Fix = lazily committed `Image.mem` + sparse analysis byte map.
- Native x86 analysis of mutated stubs with garbage executable sections can take ~0.5–1 s (bounded); not a managed
  parser issue.
- ASan is not a preset: two runs (300 + 2000 inputs per target) were clean. To repeat (separate build dir, Git Bash):
  `MSYS_NO_PATHCONV=1 cmake -S . -B build/asan -G Ninja <compilers as for build/prof> -DCMAKE_BUILD_TYPE=RelWithDebInfo
  "-DCMAKE_CXX_FLAGS_RELWITHDEBINFO=-O1 -Z7 -DNDEBUG -fsanitize=address" (same for C)
  "-DCMAKE_EXE_LINKER_FLAGS=-libpath:<llvm>/lib/clang/23/lib/windows clang_rt.asan_dynamic-x86_64.lib
  clang_rt.asan_static_runtime_thunk-x86_64.lib"`, build `peregrine-tests`, copy `clang_rt.asan_dynamic-x86_64.dll`
  next to the exe, run `--fuzz N S --only "-.exe,-.dll,-Hd corpus" --keep-current --mem-mib 0 --alloc-mib 0`. Longer
  ASan runs are the best next robustness step (they see reads past a buffer that the release build survives).
- Bomb tests cover zip / LZMA / bzip2 / nesting; NSIS / Inno / CAB bombs rely on their own budget calls (fuzzed, not
  bomb-tested with synthetic streams).
- `extract --member "#5" --out dir/` writes the file as `dir/#5` instead of the member's name (cmds_managed, not changed).
- IL2CPP / NativeAOT / GraalVM passes were not merged into int/managed when this ran: no fuzz targets for them.
- `big.apk` open + T3 is ~1 s for 33 MB of dex; the next wins are in `dex_prefinish` (interning) and inflate (no
  multi-symbol fast path yet).
