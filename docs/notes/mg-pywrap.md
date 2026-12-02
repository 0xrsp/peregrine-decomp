# mg-pywrap: Python wrappers (docs/MANAGED.md §3.8 T1 + T2, M15)

Agent notes (2026-12-01 overnight run), to be folded into MANAGED.md §3.8 / DESIGN.md §12 + §14 by the integrator.

## What was built

Container rows (T1: members, extract, nested paths) + manifest providers (T2) for every Python packaging in §3.8:

| Packaging | Kind | Where it is found | Members |
|---|---|---|---|
| PyInstaller CArchive | `CT_PYINSTALLER` | cookie `MEI\014\013\012\013\016` (2.1+ 88-byte and 2.0 24-byte layouts) searched backwards through the overlay, ELF section `pydata`; forks with a modified magic found **by shape** in the last 64 KiB; whole-file `.pkg` archives (detect: cookie ends the buffer and `pkg_length == size`) | m / M / s code objects as `.pyc` (header rebuilt), b binaries (CE_IMAGE: open as PE), x data, z PYZ / Z zip (CE_CONTAINER), l splash; `o` options and `d` dependencies only in the TOC table + manifest |
| PYZ | `CT_PYZ` | whole buffer `PYZ\0` + pyc magic + TOC offset (also as a CArchive member: `exe!PYZ.pyz!pkg/mod.pyc`) | modules `a/b.pyc`, packages `a/__init__.pyc`, namespace packages as dirs; `label` = dotted name |
| Encrypted PYZ (PyInstaller 3.x-5.x `--key`) | — | key from CArchive member `pyimod00_crypto_key` | the CArchive hands out a **decrypted, re-packed PYZ** for the `z` member, so its members open normally |
| py2exe | `CT_PY2EXE` | resource `PYTHONSCRIPT` / 1 (magic 0x78563412 / 0x78563423) | one `.pyc` per script in the marshal'd list (py2exe boot code, then the user's script); the appended library zip stays the generic zip payload |
| cx_Freeze | `CT_CX_FREEZE` | zip appended to the exe with `__startup__.pyc` / `BUILD_CONSTANTS.pyc` / `__main__<name>.pyc` | zip members; a stub without payload (cx_Freeze 6+: `lib/library.zip` next to the exe) is described by the manifest, which reads the sibling zip |
| Nuitka onefile | `CT_NUITKA` | marker `NUITKA_ONEFILE_PARENT`, payload = constant blob in `.rdata` (Nuitka 4, found by shape), attached (size in the last 8 bytes) or RCDATA/27 | the .dist tree, byte-exact (stored or one zstd stream) |
| Nuitka-compiled programs | — | strings `nuitka_module_loader` + `__nuitka_version__` | manifest note only (native code) |
| PyOxidizer | `CT_PYOXIDIZER` | `pyembed\x02/\x03` packed resources in `.rdata` / `.rodata` / `__TEXT,__const`, or a whole `packed-resources` file | `mod.py` sources, `mod.pyc` bytecode (+ `.opt-1` / `.opt-2`), extension modules `.pyd`, shared libraries, package resources `pkg/name`, distribution resources `name.dist-info/file`, file data |
| zipapp `.pyz` | `CT_ZIP`, subkind `CTS_PYZ` | `#!` line + zip (offsets absolute or relative to the zip) | zip members |

Manifest (`manifest`, Summary): one `Python` section per program: packer, packer version (PyInstaller release line
from the bootstrap module names), Python version + where it came from (PYZ magic, cookie, pythonXY.dll import / string,
pyc magic), Python library, archive offset / cookie layout, bootstrap scripts / runtime hooks / **entry scripts**,
runtime options, encryption + key, PYZ module count + top-level modules, bundled binaries, packages from `*.dist-info`
/ `*.egg-info` with versions. `metadata pyinstaller_toc` lists the raw CArchive TOC (all fields, options included).

## File map

| File | What |
|---|---|
| `src/fmt/python/wrap.h` | Shared API (prefix `Pyi` / `Pyz`): versions + magic table, pyc headers, library-name parsing, marshal reader / splitter, PYZ TOC, key, per-container state header `PyiWrapInfo` |
| `src/fmt/python/wrap_common.cpp` | Magic ranges (2.5-3.15), `pyi_make_pyc`, `pyi_ver_of_libname` / `pyi_scan_libname` / `pyi_ver_of_imports`, bounded marshal reader (all types incl. FLAG_REF / `r`, Python 2 `t` / `R`, 3.14 slices, code objects for 2.7 / 3.0-3.7 / 3.8-3.10 / 3.11+), zlib / classify / dist-info helpers |
| `src/fmt/python/wrap_msplit.cpp` | `pyi_marshal_split`: one item of a marshal'd list as a standalone stream (back-references into the rest of the stream inlined and renumbered) |
| `src/fmt/python/wrap_pyz.cpp` | PYZ parse / list / extract, key search (`pyi_find_key`), AES (CTR, CFB8) via `core/bcrypt_util`, `pyz_repack_decrypted` (+ marshal TOC writer) |
| `src/fmt/python/wrap_pyinstaller.cpp` | CArchive cookie (magic / shape), TOC, members, extract, version guess, manifest, `pyinstaller_toc` table |
| `src/fmt/python/wrap_py2exe.cpp` | py2exe PYTHONSCRIPT + manifest |
| `src/fmt/python/wrap_zip.cpp` | zipapp row, cx_Freeze row, manifest for both (+ cx_Freeze stub with sibling library.zip) |
| `src/fmt/python/wrap_nuitka.cpp` | Nuitka onefile payload (blob / attached / resource) + manifest, Nuitka-compiled detection |
| `src/fmt/python/wrap_pyox.cpp` | PyOxidizer packed resources + manifest |
| `tests/test_pywrap.cpp` | Unit tests, crafted payload builders, ground-truth comparisons, 8 fuzz targets |
| `src/fmt/ct.cpp` (shared, 2 small edits) | payloads found in resources get their real file offset, and no longer suppress a generic zip whose offsets start at the file start (py2exe `zipfile=None`: script resource + library zip) |

## How the pyc loader (mg-pyc) plugs in

Nothing to wire: every code member is extracted as a **complete .pyc** (magic + zero flags / mtime / size, 16 bytes for
3.7+, 12 for 3.3-3.6, 8 before) and named `*.pyc`, so FMT_PYC detection by magic opens it (`--member`, `!` paths),
`extract` writes usable files, and `pyi_classify` sets `CE_VM` on code members as soon as a pyc row is registered (it
calls `vm_format_detect` on header + first bytes). A PYZ opened as a whole file becomes a bundle image when the pyc row
sets `VFF_BUNDLE` with a `*.pyc` `bundle_member`. When the Python version (so the magic) is unknown, code members keep
the raw marshal data and are named `.code` instead (PyInstaller without PYZ and with an implausible cookie,
PyOxidizer without a pythonXY.dll string). The marshal reader here is a minimal one for TOCs / constants; the pyc
loader's own reader can replace it later (`pyi_marshal_read` is the only entry point used).

## Decisions (with reasons)

1. **Member paths**: TOC names are made into file paths (`\` -> `/`, module dots -> `/`, `.pyc` / `/__init__.pyc`
   suffixes); the original TOC name is the entry `label`, which `container_find` also matches, so both
   `--member hello_app` and `--member hello_app.pyc` work. The raw TOC stays visible in `metadata pyinstaller_toc`.
2. **Rebuilt pyc headers** use the PYZ's own magic when there is a PYZ (exact, also for pre-releases and forks), else the
   final-release magic of the cookie's version (`pyvers` >= 100: major*100+minor, else major*10+minor).
3. **Encrypted PYZ: decrypted re-pack** instead of passing the key to the nested list: `list` only gets bytes, and a
   decrypted PYZ on disk (`extract --member PYZ-00.pyz`) is what a user wants anyway. Entries keep their zlib data and
   order; the TOC is re-marshalled (`(name, (typecode, offset, length))`, 4-byte lengths, valid for every marshal
   version). Without a key the stored PYZ is handed out and its members are `CE_ENCRYPTED`.
4. **Key search**: every string constant of the key module (marshal'd code object, version from the cookie), then a
   raw scan of short marshal strings (max 256 candidates) for unknown layouts; key = first 16 characters or
   `str.zfill(16)` (sign first); each candidate is tried as AES-128 CTR (4.0-5.x, tinyaes) and CFB8 (3.x, PyCrypto)
   on the **smallest** entry, which must inflate completely with a matching Adler-32 (a 64-byte prefix check was not
   enough: dynamic-Huffman headers need more input before any output).
5. **Fork cookies by shape**: sizes consistent, plausible Python version, printable NUL-padded library name containing
   "ython", first TOC entry well-formed; only the 88-byte layout, only the last 64 KiB of the overlay. Warning
   "cookie magic modified (PyInstaller fork?)". Unknown pyc magics in the PYZ are warned too.
6. **PyInstaller version** is a release line, not an exact version (nothing stores it): 6.x (`PYZ.pyz` or `pyi-*`
   options), 5.x (`pyimod01_archive` + `PYZ-00.pyz`), 4.x / 3.x (`pyimod02_archive`, with / without
   `pyimod04_ctypes`), 2.x (`pyi_archive` / `_pyi_bootstrap` / `pyi_os_path`), 2.0 (24-byte cookie).
7. **py2exe scripts are split** out of the shared marshal stream with reference inlining (`wrap_msplit.cpp`): CPython
   marshal shares interned names across the whole list, so a naive cut leaves dangling `r` references. Verified by
   loading every split script with CPython 3.12 `marshal.loads`.
8. **Probe -> list hints**: py2exe and PyOxidizer find the Python version in the stub (imports / pythonXY.dll strings)
   but `list` only sees the payload; the probe leaves the version in a thread-local read by the next `list` call (same
   thread, immediately after). Without it py2exe picks the code layout by trial (3.12 / 3.10 / 3.7 / 2.7: the one that
   reads the whole stream; minor version then unknown inside the family).
9. **Nuitka**: the format has no magic in release builds, so the TOC is accepted only when it walks to exactly
   `toc_size` with the last-entry flag, and sizes are < 1 TiB (both 12- and 16-byte entry layouts can walk a TOC; the
   misread one has name characters in the size's high bytes; with CRCs a stored CRC is never 0). The zstd body is one
   stream: it is decoded once on the first extract and kept in the list's arena (budget charged once). Compressed
   payloads are classified by extension (`.dll` / `.pyd` / `.exe` / `.so`) to keep listing lazy. Only the Nuitka 4.x
   layout is implemented (the format is from Nuitka's own `OnefileBootstrap.c` / `OnefileCompressor.py`, read as
   documentation); the older `KA` + `X`/`Y` stream layout is not decoded.
10. **PyOxidizer** format v3 (v2 accepted with the same parser): the layout was derived from the fixture and the
    known field list and checked by summing every field's lengths against the blob index (exact on the fixture);
    relative-filesystem fields are consumed but not listed (the files are next to the exe). Python version from the
    `pythonXY.dll` string around the blob.
11. **cx_Freeze next to the exe**: the manifest provider maps `lib/library.zip` (then `library.zip`) from the
    executable's directory (read only, `MfSource.path`), because the container layer only sees the exe's bytes.
12. **zipapp** is a `CT_ZIP` row (subkind `CTS_PYZ`) so the generic zip extract and bundle logic apply; a zip with
    `__main__` inside a native program is reported as a library zip, not a zipapp.
13. **Shared edit in `ct.cpp`**: resource payloads used to get offset 0 and, through the overlap rule, hid the generic
    zip of py2exe `zipfile=None` builds (absolute offsets: the zip "starts" at file offset 0). Now their file offset is
    computed from the segments and they never suppress generic rows.
14. Manifest providers are per format file (order 150) instead of one central Python provider: no shared state
    struct across files.

## Measured (release, shared 16-thread machine, ~15 agents, 2026-12-01)

- `peregrine-tests`: 376 120 checks, 0 failed (pywrap: 863 checks with `PEREGRINE_CORPUS`, ~0.6 s of them).
- Ground truth: all committed + corpus PyInstaller builds (6.22 onefile / onedir / synthetic, 5.13 onefile / `--key` /
  synthetic) match PyInstaller's own `CArchiveReader` TOC exactly (offset, length, type, compression flag, every
  member size, PYZ name / type / offset / length); all 104 decrypted PYZ members of the `--key` build load with CPython
  3.10 `marshal.loads`; Nuitka onefile (zstd and stored): 10 / 10 files SHA-256-identical to the .dist tree;
  PyOxidizer: 1434 / 1434 bytecode members load in CPython 3.10; py2exe: 3 / 3 scripts load in CPython 3.12.
- CLI: `members` on the 6.9 MB PyInstaller `--key` build 0.12 s (68 members, key found, all CArchive peeks); `extract
  --member PYZ-00.pyz --all` (104 decrypted pycs) 0.14 s; Nuitka `extract --all` (13 MB, zstd) 0.10 s; PyOxidizer
  `members` (2869) 0.12 s, `extract --all` (37 MB) 2.1 s.
- Probe cost on non-Python PEs: `members` on mshtml.dll (24 MB) 0.09 s total.
- Fuzz: 8 targets (CArchive, encrypted CArchive, PYZ, marshal reader + splitter, py2exe, Nuitka, PyOxidizer, zipapp);
  `peregrine-tests --fuzz 3000 1234` (all targets incl. the PE fixtures): 0 crashes, 3 min 33 s. Debug preset builds
  warning-free.

## Known gaps / left

- Nuitka onefile layouts before 4.x (`KA` + `X`/`Y` stream, RCDATA in 1.x-3.x) are not decoded (only the 4.x TOC
  layout, also tried on RCDATA/27); Nuitka-compiled module names are not extracted (detection + Python version only).
- PyInstaller 3.x CFB8 encryption is implemented and tested on crafted archives only (no PyInstaller 3 build).
- Python 2 wrappers (py2exe 0.6, PyInstaller < 4 on 2.7) untested beyond the marshal unit tests (no Python 2 in the
  toolchains).
- py2exe `bundle_files` 1 / 2 (python DLL as a resource of the exe / library) is not listed as a member.
- A whole-file zipapp / PYZ / packed-resources file is "unknown file format" for `info` until the pyc loader (mg-pyc)
  registers a bundle row; `members` / `extract` / `manifest`-less paths work.
- `info` / `manifest` on the 38 MB PyOxidizer exe take minutes: the x86 analysis of the Rust binary (same with the
  pre-managed build), not the wrapper code (`members` is 0.12 s).
- The key / hint thread-locals assume `list` follows `probe` on the same thread (true for `ct_probe_payloads`).
