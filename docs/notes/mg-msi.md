# mg-msi: MSI / compound files / cabinets / MSIX (docs/MANAGED.md §3.11, M15)

Agent notes, 2026-12-01 overnight run. To be folded into MANAGED.md §3.11 / §4 and DESIGN.md (§12 decisions,
§14 numbers) by the integrator.

## What was built

| File | What |
|---|---|
| `src/fmt/installer/cfb.h/.cpp` | Compound File Binary reader (MS-CFB): header (v3 512 / v4 4096-byte sectors), FAT through header + DIFAT chain, mini FAT, mini stream, directory red-black trees walked iteratively (explicit stack, visited marks: cycles / shared subtrees end with a warning), `cfb_stream` (zero-copy when the chain is contiguous, else copied), `cfb_find_child`, `cfb_name_utf8` |
| `src/fmt/installer/cfb_write.cpp` | `cfb_build_storage`: one storage (and everything below) as a standalone v3 compound file (root CLSID = storage CLSID): embedded transforms of MSP / MSI files extract as `.mst` |
| `src/fmt/installer/msi.h/.cpp` | Windows Installer database: stream-name decoding (U+3800..U+4840, table marker U+4840, control chars dropped so `\005SummaryInformation` = `SummaryInformation`), string pool (`_StringPool` / `_StringData`, codepage, long-string flag = 3-byte refs, > 64 KiB strings), `_Tables` / `_Columns` → every table (column-major storage, i2 / i4 bias, binary columns naming `<Table>.<keys>` streams), kind from the root CLSID (package / merge module / patch / transform), summary information property set (MS-OLEPS), CustomAction type bits (`msi_ca_decode`), lookup indexes (string hash, rows sorted by key string id, streams by name) |
| `src/fmt/installer/msi_paths.cpp` | Install paths: Directory tree (`DefaultDir` target `short\|long`, `.` = parent, system-folder properties stay `[ProgramFiles64Folder]`), File → Component → Directory, registry root names |
| `src/fmt/installer/msi_ct.cpp` | `CT_CFB` container row (any compound file): root streams by decoded name (PE custom-action DLLs / EXEs = `CE_IMAGE`, embedded cabinets = `CE_CONTAINER`), storages as nested compound files, `files/<install path>` virtual members (label = File key) extracted from the embedded cabinet that holds them (Media `#name`, `MergeModule.CABinet` for MSMs; external cabinets / source-tree files = `CE_UNSUPPORTED`), `tables/<name>` raw table streams. `msi_db_of(list)` gives providers the parsed database |
| `src/fmt/installer/msi_mf.cpp` | `MSI database` manifest (summary, product properties, merge module / patch metadata, custom actions decoded + joined with every sequence table incl. conditions, script custom actions as text lines (inline Target, Binary stream, Property), installed files with install paths / sizes / versions, media / cabinets, registry, services with their executable, launch conditions, code-carrying streams, transform changed tables + strings, storages), `MSI` metadata provider (static: `summary`, `streams`, `actions`, `files`, `tables`; dynamic: every database table by name), `MSI streams` resources (Binary / Icon / cabinet streams with content kind) |
| `src/fmt/installer/cab.h/.cpp` | Cabinet reader (MS-CAB): header (reserve fields, prev / next cabinet), folders (sizes from the CFDATA headers), files (UTF-8 flag), `CT_CAB` row: whole `.cab`, IExpress (`RCDATA "CABINET"`), SFX (cabinet in the first 64 KiB of a PE overlay). Extraction via `core/lzx.h` (`cab_folder_decode`: stored / MSZIP / LZX 15..21) with a per-folder decoded-prefix cache; Quantum, bad methods, files spanning cabinets = `CE_UNSUPPORTED` |
| `src/fmt/installer/cab_mf.cpp` | `cabinet` manifest (version, set, folders with method / blocks / sizes) and tables `cab_folders`, `cab_files` |
| `src/fmt/installer/msix.cpp` | `MSIX / AppX` manifest provider for `CT_ZIP` + `CTS_MSIX`: identity, properties, target device families, dependencies, capabilities (`rescap:` marked restricted, device), applications (executable / entry point), extensions (category + executable), bundle packages, signature present, block-map hash; tolerant XML reader (UTF-8 / UTF-16 BOM, entities, comments, CDATA / PI skipped) |
| `src/fmt/installer/installer_util.h/.cpp` | `inst_to_utf8` (codepage → UTF-8), `inst_classify_name` / `inst_classify_bytes` (entry flags), `inst_warn` |
| `tests/test_msi.cpp`, `test_msi_util.h/.cpp`, `test_msi_msix.cpp`, `test_cab.cpp` | Synthetic CFB writer (512 / 4096, DIFAT, reversed chains, left / right sibling chains) and MSI writer (2 / 3-byte refs, 70 000-byte string); WiX fixtures vs Windows Installer dumps; CA type table; program-level checks (data image, manifest text, dynamic metadata, `--member` opens); patch / transform; MSIX package + bundle + truncated XML; cabinets vs `expand` listings, Quantum / spanned flags, SFX probe; 3 fuzz targets (`msi (WiX, v4 sectors)`, `msi (synthetic, v3 sectors)`, `cab (3 folders)`) that also extract every member |
| `tools/gen_msi_extra.ps1`, `tools/msi_extra/*` | Generates `tests/fixtures/managed/msi_mg/`: `msi_lzx_change.mst` (Windows Installer `GenerateTransform` from an edited copy of msi_lzx.msi) and `pg_patch.msp` (WiX 5 patch between two builds of `PatchProduct.wxs`) + `pg_patch.tables.txt` (`msi_dump_mode.ps1 -Mode 32`, a copy of mg-fix-b's dumper that can open patches), `pg_iexpress.exe` (in-box `iexpress.exe /N /Q`: wextract stub + RCDATA `CABINET`, 184 KB) |

Shared files touched (small, local edits; merge points):

- `src/fmt/load.cpp`: a whole-file container that no loader opens (`image_detect` = unknown, `container_detect` ≠ none:
  MSI, cabinet, and any later non-zip whole-file container such as asar) loads as a **data image** (`load_container_data`:
  `FMT_RAW`, one read-only `SEG_READ|SEG_IDATA` segment named `file` over the first 1 GiB, entry none, a warning line);
  `member_via_ct` sends `--member` of such files through `ct_open_member`.
- `src/analysis/program.cpp`: `find_payloads(p, opts)`: a whole-file container opened **without** `--member` keeps the
  container as its payload even when the image is its default member (zip / MSIX opening their first exe), so the
  MSIX manifest sees the package. With `--member` the member's own payloads, as before.
- `src/fmt/mf.h` + `src/api/cmds_managed.cpp` + `tests/test_fuzz.cpp`: `MfTableProvider.dyn_tables` + `MfDynTable`
  (tables whose schema comes from the file, each with its own state); `metadata` and the default fuzz body list them
  after the static tables. Providers without it are unchanged (missing-field initializers are zero).
- `src/analysis/strings.cpp`: the ASCII / UTF-16 scans skip unterminated printable runs in one step (same results, linear
  instead of O(n × 65536)); found on real MSIs (the string pool is hundreds of KB of text without NULs: 10.3 s → 1.3 ms).

## How to use

```
peregrine-cli members x.msi                       streams, files/<install path> (File key in parentheses), tables/
peregrine-cli manifest x.msi                      product, custom actions (+ sequences / conditions / SYSTEM), scripts, files, registry, services
peregrine-cli metadata x.msi                      table list: summary, streams, actions, files, tables + every database table
peregrine-cli metadata x.msi CustomAction         any table by name (MSI.CustomAction when ambiguous)
peregrine-cli extract x.msi --member Binary.CaDll --out ca.dll
peregrine-cli extract x.msi --member app.exe --out .         installed file by name / File key / full files/ path
peregrine-cli disasm x.msi --member Binary.CaDll --func --at CaDeferredSystem
peregrine-cli members x.msi --member cab1.cab     the embedded cabinet itself
peregrine-cli extract x.msp --member RTM.1 --out t.mst       a patch's embedded transform as a .mst
peregrine-cli members y.cab / setup.exe           standalone cabinet, IExpress / SFX payload
peregrine-cli manifest app.msix                   MSIX section (+ the first exe as the program image)
```

Extending: a new table view = a row in `s_tables` of `msi_mf.cpp` (cells through `msi_cell_text` / `msi_int` /
`msi_str` / `msi_find_row`); a new manifest line = `man_msi`. Other compound-file formats (Office, `.msg`) get the
generic stream / storage listing already; a format-specific provider can use `cfb_open` directly.

## Decisions (with reasons)

1. **MSI / CAB open as a data image, not as their first PE** (unlike zip): the database is the subject (manifest,
   metadata, members); custom-action DLLs are one `--member` away, and an MSI without PE streams would otherwise
   disassemble a random stream as x86. The image maps the file read-only (hex view, strings) with no entry point.
2. **Member layout**: root streams by decoded name, then `files/<install path>`, then `tables/<name>`. Install-path
   members make "what does this package drop where" one `members` call; `container_find` also matches the last path
   component (`app.exe`) and the label (File key `AppExe`). Brackets are dropped from install paths in member names
   (`files/ProgramFiles64Folder/...`); the manifest keeps the `[ProgramFiles64Folder]\...` form.
3. **Storages extract as standalone compound files** and their children are not listed at the top level (open them
   nested: `x.msp!RTM.1!tables/File`). Listing children too would collide on disk with the storage file in
   `extract --all`.
4. **Metadata cells are text** (`MFC_STR`), formatted like the Windows Installer API (ints in decimal, null = empty,
   binary = `<stream N bytes>`), newlines / tabs escaped as `\n` / `\t` so a row stays one line. The dynamic column
   widths come from the data (≤ 40). JSON therefore carries ints as strings (null-able); revisit if a consumer needs
   numbers.
5. **Dynamic tables** are an optional `MfTableProvider.dyn_tables` hook instead of 90 static MSI schemas: the schema is
   in the file, custom tables work, and the static `metadata` path is unchanged for other providers.
6. **Transforms (.mst)**: listed (summary with the transform meanings of PIDs 7 / 8 / 9 / 16, changed tables, the
   strings the changes use), rows **not decoded**: transform rows are deltas against the base database's schema, which a
   transform does not carry for unchanged tables. Decoding needs the base MSI (later: `--base x.msi`).
7. **Merge-module detection**: `ModuleSignature` present and no `ProductCode` property (packages keep the merged
   modules' `ModuleSignature` rows, so the table alone is not enough).
8. **Custom-action flags** follow msidbCustomActionType: `0x1000` = 64-bit script, `0x2000` hide target, `0x4000` TS
   aware (the fixture's x64 script actions carry 0x1000); "runs as SYSTEM" = in-script (deferred / rollback / commit) +
   no-impersonate. `MSI` manifest headline counts actions that run code and those that run as SYSTEM.
9. **Summary FILETIMEs are printed in UTC** (`... UTC`); the API dump prints local time, so the tests skip PIDs 12 / 13.
10. **CAB extraction cache**: one decoded prefix per folder in the list's arena, grown to at least twice the cached size
    (min 16 MiB) when a later file needs more: extracting N files of one folder decodes O(folder) in total (it was
    O(folder²) and hit the 4 GiB budget on a 75 MB folder). LZX / MSZIP decoder state is not kept between calls
    (ContainerList has no destroy hook, so nothing malloc'd may outlive a call).
11. **SFX probe** scans the first 64 KiB of the overlay for a valid `MSCF` header: `image_file_end` stops at the
    sections' raw data, which can end before the file alignment padding (the basic fixture's overlay begins 0x1A0 bytes
    before the cabinet).
12. **Codepages**: strings are converted to UTF-8 once at open (`MultiByteToWideChar`; 0 / invalid → 1252, 65001 copied).
13. **`#`-prefixed names** (patch transforms `#RTM.1`, media `#cab1.cab` is not a stream name) collide with
    `container_find`'s `#index` syntax: such members are reachable by index only. Left as is (shared code).
14. **Fixtures**: `tests/fixtures/managed/msi_mg/` (225 KB, committed, binary by the directory's `.gitattributes`);
    regenerating changes their bytes (package codes, timestamps): commit fixtures and `pg_patch.tables.txt` together;
    the MSI / CAB fixtures of mg-fix-b are used as they are.

## Measured (release, this machine shared with ~15 agents, 2026-12-01)

- Fixtures: the 5 WiX databases (msi_lzx / msi_mszip / msi_stored / msi_external, PgModule.msm) and pg_patch.msp:
  **every table equal** to the Windows Installer API dump (names, column names, column types, all rows), every summary
  property (except times), the stream list; every installed file extracted through `files/...` matches the cabinet
  listing's SHA-256. Six cabinets (MSZIP, LZX:15, LZX:21, stored, 3 folders, the external MSI cabinet): names, sizes and
  SHA-256 equal to `expand`.
- Real installers: the 131 cached packages in `C:\Windows\Installer` (`.msi` / `.msp`, 1.5 GB, read only):
  `members`, `manifest`, `metadata`, `extract --all` (files < 64 MB) all succeed, no warnings. `members` ≤ 150 ms each
  (LibreOffice 376 MB, 21 265 members: 143 ms); `manifest` ≤ 5.5 s (376 MB; ~3 s of it is the analysis "prepare" of
  the data image, 1.7 s the strings pass); extracting the Python docs MSI (11 MB LZX:21 cabinet, 660 files, 75 MB):
  ~1.1 s, byte-identical to Windows `expand -F:*` of the same cabinet stream.
- Strings pass on real MSIs: 1ba99a9.msi (750 KB) 10.3 s → 1.25 ms after the unterminated-run skip.
- Tests: `peregrine-tests msi cab cfb msix` ~2 200 checks; full suite 377 536+ checks, 0 failed.
- Fuzz: `peregrine-tests --fuzz 3000 99` (every registered target incl. the 3 new ones, 3000 mutations each, members
  extracted too): 0 crashes, 182 s for the whole run.

## Known gaps

- Transform row decoding (needs the base database), applying transforms / patches to show the patched tables.
- Quantum decompression (flagged unsupported; no encoder exists to make fixtures). CAB `CFDATA.csum` not verified.
  Multi-cabinet sets: files continued across cabinets are unsupported (each cabinet lists alone).
- External cabinets next to the MSI are listed (manifest `Media`, `CE_UNSUPPORTED` files) but not opened from disk.
- MSIX: the manifest provider only; no block-map hash verification, no signature parsing (`AppxSignature.p7x` present
  or not), `.appinstaller` / encrypted `.emsix` not handled.
- Summary `Template` languages are shown raw; no language-name table.
- GUI: nothing format-specific (Members / Summary / generic panels show what the providers give).
