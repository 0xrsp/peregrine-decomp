# mg-installers: NSIS and Inno Setup (docs/MANAGED.md §3.9, §3.10, M15)

Agent notes (2026-12-01 overnight run), for the integrator to fold into MANAGED.md / DESIGN.md (§12 decisions, §14
numbers). Built on mg-found (container registry, manifest / metadata providers, budget), mg-decomp (bzip2) and the
mg-fix-b fixtures.

## What was built

| Area | Status |
|---|---|
| NSIS detection | firstheader (`flags`, `0xDEADBEEF`, `NullsoftInst`, header / body length) at 512-aligned offsets from the overlay start; also a whole-file row (`detect`) for a bare NSIS body (firstheader at 0, e.g. extracted data) |
| NSIS decompression | solid and per-block, zlib (raw deflate) / bzip2 (NSIS variant, `core/bzip2`) / LZMA; solid vs per-block decided by decoding (the first u32 of a solid LZMA stream looks like a block length); stored headers (`SetCompress off`) with per-block method detection |
| NSIS header | blocks (pages, sections, entries, strings, lang tables, ctl colors, bg font, data), InstallDirRegKey, callbacks, install types, install dir (default-build layout, checked through `langtable_size`), sections, pages, language tables |
| NSIS commands | canonical opcode set (`NsisOp`, 71 ops) + raw-number tables per variant (`NSV_NSIS` 2.x/3.x, `NSV_LOG`, `NSV_PARK`, `NSV_PARK_LOG`), chosen by plausibility scoring of every command's parameters + priors (below); flat listing with script names (`SetOutPath`, `File`, `WriteRegStr`, `ExecWait`, `CallPlugin System.dll::Call`, jumps as `->index`) |
| NSIS strings | NSIS 2 ANSI (252..255), NSIS 3 ANSI and Unicode (1..4), Park Unicode (0xE000..); variables (`$0`, `$R1`, `$INSTDIR`, `$_32_` for user vars), shell folders (CSIDL table + `ProgramFilesDir` / `CommonFilesDir` registry form), language strings inlined from the first language table; UTF-8 out (ANSI as Latin-1) |
| NSIS members | every ExtractFile target named by its output path (`$OUTDIR` tracked through `SetOutPath`), deduplicated by path + data offset, plugin DLLs (`$PLUGINSDIR\…`), the uninstaller rebuilt (stub + icon patches + uninstaller body: opens as a PE whose payload is the uninstaller script), files classified by content (image / bytecode / zip) |
| NSIS manifest | `NSIS installer` / `NSIS uninstaller` section: version, name, install dir, regkey, commands, opcode table, install types, callbacks, languages, files, sections (flags, install types, command range), pages, registry, ini, shortcut, exec, plugin (System::Call strings in full), and the same for the uninstaller (`uninstall sections`, `uninstall registry` ...) |
| NSIS metadata | `commands`, `uninstall_commands`, `sections`, `pages`, `files` (provider `NSIS`), `actions` (provider `NSIS actions`) |
| Inno detection | SetupLdr offset table in RCDATA #11111 (probe; pre-5.1.5 loaders, "Inno" at file offset 0x30, show as an empty container with an "unsupported" warning); table version 1 (32-bit offsets) and 2 (64-bit, 6.5+), CRC-checked; setup-0 id `Inno Setup Setup Data (x.y.z)[ (u)]` |
| Inno setup-0 | compressed blocks (CRC'd header with 32- or 64-bit stored size, 4 KiB CRC'd chunks, LZMA1; zlib fallback for < 4.1.6); 6.4+ encryption header (CRC + `TSetupEncryptionHeader`) skipped / read for the encryption flag |
| Inno records | table-driven layouts (`inno_layout.cpp`): Delphi strings (u32 byte length, UTF-16 in Unicode builds), AnsiStrings raw, packed fields, sets as bitmasks (Delphi size rule), ANSI-only fields / set members; versions 5.5.7–5.6.x (5.5.9, 5.6.1), 6.0.x (6.0.5), 6.7.x (6.7.4); unknown versions → file locations only (nearest layout) + warning |
| Inno setup-1 | `zlb\x1A` chunks: stored / zlib / bzip2 / LZMA / LZMA2; solid chunks decoded once (per-thread one-entry cache); call-instruction filter undone (per 64 KiB block for files, whole buffer for setup.e32); encrypted chunks → `CE_ENCRYPTED`, not decrypted |
| Inno members | every file entry with a location, named by `DestName` (`{app}\app.exe`, `{tmp}\codehelper.dll`), same-destination duplicates suffixed `~N`; `setup.e32` (the setup / uninstaller program, CRC-checked); unknown versions: `location_NNNN.bin` |
| Inno manifest | `Inno Setup` section: setup data id, version, layout, app name / version / publisher / id / URL, default dir / group, uninstallable, privileges, compression, architectures, password / encryption, options; lists: languages, types, components, tasks, dirs, files, icons, ini, registry, install / uninstall delete, run / uninstall run; `[Code]` size + procedure names (with `<event('…')>` names in 6.x) |
| Inno metadata | one table per entry list, columns generated from the layouts (union over versions), + `setup_header` (field / value rows) |
| Tests | `tests/test_nsis.cpp`: 18 makensis fixtures vs `*.files.txt` (members + SHA-256, uninstaller, manifest sections / pages / registry / INI / shortcuts / exec / plugins, metadata tables), NSIS 3 ANSI fixture, stored-header body, scan / strings unit checks; `tests/test_inno.cpp`: synthetic installers built with a record writer (6.0 Unicode, 5.5 ANSI, unknown version, CRC / truncation corruption), 8 ISCC fixtures vs `*.files.txt` and `*.innoextract.txt` (corpus), SHA-1 / SHA-256 of every file in the fixtures + the call-filter fixture + Inno Setup's own 5.5.9 / 5.6.1 / 6.0.5 / 6.7.4 installers (corpus) |
| Fuzz | `NSIS body (stored header)`, `NSIS installer (LZMA)`, `Inno Setup (synthetic setup-0 / setup-1)` (the run repairs CRCs so mutations reach the record parsers) |

## File map

| File | What |
|---|---|
| `src/fmt/installer/nsis.h` | `NsisScript`, `NsisEntry`, `NsisFile`, `NsisOp` / `NsisVariant` / `NsisStrStyle` / `NsisMethod`, API |
| `src/fmt/installer/nsis.cpp` | firstheader scan, decompression, header, string expansion, opcode tables + scoring, members, uninstaller rebuild, command formatter, `CT_NSIS` row |
| `src/fmt/installer/nsis_mf.cpp` | manifest provider (order 150), metadata providers `NSIS` and `NSIS actions` |
| `src/fmt/installer/inno.h` | layouts (`InnoField`, `InnoLayout`, `InnoVersionLayouts`), `InnoScript`, records, API |
| `src/fmt/installer/inno_layout.cpp` | the record tables per version + option names (script flag names) |
| `src/fmt/installer/inno.cpp` | loader table, blocks, record reader, lists, locations, files, chunk decode + cache, call filter, `CT_INNO` row |
| `src/fmt/installer/inno_ifps.cpp` | IFPS header / types / procs walk for `[Code]` procedure names (+ EVENT attributes) |
| `src/fmt/installer/inno_mf.cpp` | manifest provider, generated metadata tables |
| `tests/test_nsis.cpp`, `tests/test_inno.cpp` | tests + fuzz targets |
| `tests/fixtures/managed/nsis_extra/nsis311ansi_lzma.exe` | NSIS 3.11 `Unicode false` fixture (44 KB) |
| `tools/installers/nsis3_ansi.nsi`, `gen_nsis3_ansi.ps1` | its source and generator (makensis 3.11 via `tools/toolchains.ps1`) |
| `tools/installers/inno_callfilter.py`, `gen_inno_callfilter.ps1` | corpus fixture `inno/inno605_callfilter.exe`: SysWOW64 notepad.exe with E8 calls planted across 64 KiB boundaries, ISCC 6.0.5 |
| corpus `inno/real/innosetup-*.exe` | copies of `.toolchains/_dl/innosetup-{5.5.9-unicode,5.6.1-unicode,6.0.5,6.7.4}.exe` (real-world checks; copy them again to regenerate) |

No shared file was edited: both formats register through `CT_REGISTER`, `MF_MANIFEST_REGISTER`, `MF_TABLES_REGISTER`
and live in a new `src/fmt/installer/` directory (picked up by the `src/fmt` glob).

## How to use

```
peregrine-cli info setup.exe                      # contains  NSIS 3.x Unicode, lzma solid, 8 members (at 0x0)
peregrine-cli members setup.exe                   # $INSTDIR/app.exe, $PLUGINSDIR/System.dll, $INSTDIR/uninstall.exe ...
peregrine-cli extract setup.exe --all --out dir   # or --member '$INSTDIR/app.exe'
peregrine-cli info setup.exe --member '$INSTDIR/uninstall.exe'     # the rebuilt uninstaller, itself an NSIS payload
peregrine-cli manifest setup.exe                  # NSIS installer / Inno Setup sections
peregrine-cli metadata setup.exe --table commands # NSIS flat listing; Inno: files, registry, run, setup_header ...
peregrine-cli info innosetup.exe --member setup.e32                # the Inno setup program, analysed as x86
```

Member paths use `/` (container convention): `$INSTDIR\app.exe` is `$INSTDIR/app.exe`, `{app}\bin\x.exe` is
`{app}/bin/x.exe`; the manifest / metadata keep the backslashes as written. The last path component also matches
(`--member app.exe`).

Extend:
- **NSIS opcode variant**: add a `NsisVariant`, its insertion rule in `build_map`, and a prior in `pick_variant` if it
  can be recognized by something other than scores.
- **Inno version**: copy the closest record tables in `inno_layout.cpp`, change what the release's `Struct.pas`
  changed, add one `s_versions` row (version range, options bits of password / encryption, location flag bits,
  encryption-header flag). Check with the SHA-1 / SHA-256 of every file (`check_sha1` in the test): a wrong layout
  fails loudly (records misparse → "record layout mismatch" warning → locations only).

## Decisions (with reasons)

1. **Payload span = the whole file** (both formats): the NSIS uninstaller is rebuilt from the installer's stub, and
   Inno's offsets are file offsets. The `Contains` line therefore says `(at 0x0)`.
2. **Flat member lists (depth 0)**: `container_find` treats deeper entries after a match as its children and returns
   the first image among them (`image_below`); with a depth tree `{app}/readme.txt` resolved to `{app}/bin/tool64.exe`.
3. **NSIS solid / per-block by decoding**, not by bytes: a solid LZMA stream starts `5D 00 00 80 00`, which also reads
   as a per-block header with the compressed bit set. Both are tried (bytes decide the order); success = decoded size
   matches the firstheader's header length.
4. **NSIS solid streams ≤ 64 MiB packed are decoded once at list time** (sizes, content classification, extraction
   from memory); larger ones decode up to the requested entry per extract (two decodes: length, then bytes). Per-block
   installers decode one block per extract and 256 bytes per member at list time (classification).
5. **NSIS opcode variant priors**: Park tables only when the strings use Park's 0xE000 codes; log tables only when at
   least one command decodes as a plausible `LogText` / `LogSet`. Measured on 7 real installers on this machine
   (Steam, OBS, Mullvad, Ubisoft, electron-builder apps, Razer): with scores alone, NSIS 3.10+ `GetOsInfo` /
   `LockWindow` opcodes scored better under the shifted Park / log tables. String parameters only score when they
   point at a string start (small integers are valid mid-string offsets).
6. **NSIS raw opcodes 65 / 66** are `GetOsInfo` / reserved (NSIS 3.x); NSIS 2 had `GetLabelAddr` / `GetFunctionAddr`
   there, which never reach the compiled script. `FPUTWS` / `FGETWS` are 68 / 69 (NSIS 3 Unicode); Park's fork has them
   after `FGETS`.
7. **NSIS header fields after the blocks** use the default-build layout (all options): accepted when `langtable_size`
   at offset 100 matches the language-table block; otherwise sections / pages / commands still decode and a warning
   says install types / dir were not.
8. **NSIS strings**: language strings are inlined from the first language table; user variables print as `$_N_`
   (names are not stored); ANSI bytes map as Latin-1 (the installer's code page is unknown).
9. **NSIS `$OUTDIR`** is tracked linearly through the command table (last `SetOutPath`), the way the installer would
   run straight-line code; files in functions called from elsewhere may get the wrong prefix (`$OUTDIR\name` when
   no `SetOutPath` precedes them).
10a. **NSIS member classification**: by content (256 decoded bytes) for the first 256 members of a per-block
    installer, by extension after that (a content peek decodes a whole block, up to 900 KB for bzip2).
10. **NSIS duplicates**: the same path + data offset once (makensis' datablock optimizer gives `app.exe` and
    `extra.exe` the same offset: both kept, different paths); the same path with different data gets `~2`, `~3`.
11. **NSIS x86 BCJ-filtered LZMA** (`SetCompressor lzma` with the filter flag byte = 1) is detected and refused with
   a warning (members `CE_UNSUPPORTED`): no BCJ decoder in-tree and no fixture.
12. **Inno layouts keyed by the setup-0 id version** (5.5.9 and 5.6.1 both write 5.5.7, 6.0.5 writes 6.0.0, 6.7.4
    writes 6.7.0); 6.x is Unicode even without the ` (u)` suffix (dropped after 6.0).
13. **Inno call filter**: undone per 64 KiB block for setup-1 files and over the whole buffer for setup.e32 — both
    verified: setup.e32 against `CRCEXE`, files with calls planted across 64 KiB boundaries (the whole-buffer variant
    fails there) and the SHA-1 / SHA-256 of ~400 files in Inno's own installers.
14. **Inno solid chunk cache**: one decoded chunk per thread (`thread_local`), keyed by the compressed bytes' address,
    size, method and a CRC of their first / last 64 KiB; extracting all files of a solid installer went from 41 s to
    0.9 s for the test set. Memory: one chunk stays allocated per thread until replaced.
15. **Inno member classification by extension** (`.exe` / `.dll` / `.sys` / `.e32` … → image, `.jar` / `.zip` / `.msi`
    → container, `.class` / `.dex` / `.wasm` / `.pyc` → bytecode): content would need the solid chunk decoded at list
    time.
16. **Inno uninstaller**: not a separate member — Inno writes `unins000.exe` from setup.e32 at install time; the
    `ftUninstExe` file entry is shown in the manifest as "uninstaller (written from setup.e32)".
17. **Inno ANSI builds**: the ANSI-only fields (`LeadBytes`, `LanguageCodePage`) and the extra header option
    (`shShowUndisplayableLanguages`) are in the tables; set bits are renumbered to the Unicode names. Verified only
    with the synthetic 5.5 ANSI installer (no ANSI ISCC in the toolchains).
18. **Inno `[Code]`**: IFPS types and procedures are walked (attributes decoded for the value types Inno uses) to list
    exported procedure names, upper-case as stored, `!MAIN` hidden, `(event X)` for 6.x event attributes. No bytecode
    decoding (out of scope, MANAGED.md §1).
19. **Unknown Inno versions** list file locations with the nearest older layout (`location_NNNN.bin`), as the task
    asked ("file list only + warning"); a known version whose records fail to parse degrades the same way.
20. **Fixture truth deviations** found: the `nsis311a_*` fixtures are Unicode installers (makensis 3.11 defaults to
    Unicode; the script never says `Unicode false`), but `*.files.txt` lists the x86-ansi plugin hashes — the test
    accepts the Unicode plugin hashes for those rows. Inno DWORD registry data is stored normalized (`$10203` for
    `$00010203`): compared numerically.

## Measured (release build, shared 16-thread machine, 2026-12-01)

- `peregrine-tests NSIS`: 1307 checks, 0 failed, ~0.1 s. `peregrine-tests Inno` with `PEREGRINE_CORPUS`: 982 checks,
  0 failed, 0.9 s; 1046 with the innoextract-list checks (34 checks and skip notes without the corpus). Full suite with the corpus: 377 526 checks, 0 failed.
- All 18 makensis fixtures: 7 truth files each match by size + SHA-256 (311a plugins: see decision 20); the rebuilt
  uninstallers parse as NSIS uninstallers (14 commands, 1 section). All 8 ISCC fixtures: 6 files each match the truth
  SHA-256, setup.e32 CRC-checked, every truth table row (types, components, tasks, dirs, icons, ini, registry, run,
  uninstall run, install / uninstall delete, `[Code]` procedures) found.
- Real installers (read-only, not committed): Inno Setup 5.5.9 / 5.6.1 / 6.0.5 / 6.7.4 setups (87–123 files, every
  file's SHA-1 / SHA-256 verified, 6.7.4 with 30 languages and event procedures); NSIS: 7 installers / uninstallers
  found under Program Files (NSIS 3 Unicode zlib / LZMA solid, NSIS 3 ANSI LZMA), members extract (Mullvad's
  uninstaller: 12 plugin / payload DLLs, 9 MB).
- Fuzz: `--fuzz 3000 99` 0 crashes, 3 min 7 s (the three targets + every existing target and PE fixture).

## Known gaps / left

- Inno 6.1–6.6 layouts (no installers to verify against: their files list as `location_NNNN.bin`); Inno < 5.5.7
  (4.x–5.5.6: different record sets, slice headers); Inno disk spanning (`setup-1` slice files next to the exe,
  `Offset1 = 0`) is not read; ANSI ISCC builds only verified synthetically.
- Inno: wizard images, decompressor / ISCrypt DLLs in the first block after the entry lists are not listed as
  members; file SHA-1 / SHA-256 mismatches are not reported by `extract` (tests check them).
- NSIS: BCJ-filtered LZMA (decision 11); NSIS 1.x / 2.0 betas (different header and opcodes); custom builds with a
  non-default header layout lose install types / dir (decision 7); `NSIS_MAX_STRLEN` != 1024 builds are handled through
  the section-size gap but not tested; multi-language installers show only the first language's strings.
- No GUI work (the Manifest / Metadata panels are mg-found's open item).
