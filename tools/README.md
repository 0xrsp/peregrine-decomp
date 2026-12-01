# tools/

Offline helpers. Nothing here runs during a normal build.

| Tool | What it does |
|---|---|
| `make_sigs.ps1` | Regenerates the bundled library signature sets `data/sigs/msvc_x64.pgsig` / `msvc_x86.pgsig` |
| `diff_dev.cpp` | Development helper for the diffing work |
| `gen_test_vectors.py`, `gen_uefi_guids.py` | One-off generators for test vectors / the UEFI GUID table |

## Library signatures (`data/sigs/*.pgsig`)

The analysis names statically linked library functions in stripped binaries with the signature sets in `data/sigs`
(PLAN.md §6.13). They are found next to the executable (`data/sigs`, `../data/sigs`, `../../data/sigs`, so a build
under `build/<preset>/` uses the repository's copy) or in the directory named by `PEREGRINE_SIGS`; every set whose
format family and arch match the image is used. `--sigs <file.pgsig>` (CLI load option) or `apply-sigs <file>`
adds a set, `--sigs none` turns signatures off.

Regenerate the bundled MSVC sets after a toolset update (release build first):

    cmake --build --preset release -- -j 6
    powershell -ExecutionPolicy Bypass -File tools/make_sigs.ps1

The script takes the newest Visual Studio install (vswhere) and Windows SDK and builds one set per arch from the
static CRT (`libcmt`, `libvcruntime`, `libucrt`), the `/MD` startup objects (`msvcrt`, `vcruntime`) and the STL
(`libcpmt`, `msvcprt`). Debug libraries are left out. A run takes a few seconds; check the printed statistics
(signatures written, duplicates, ambiguous groups, dropped collisions) and the precision numbers of
`peregrine-tests sigs`. `PG_SIG_DEBUG=1` prints every dropped collision group to stderr.

Sets for other libraries work the same way:

    peregrine-cli sigs make <lib | obj | directory>... -o mylib.pgsig --name "mylib 1.2"
    peregrine-cli sigs info mylib.pgsig [--list] [--filter name]

Not generated (2026-12-01): glibc / musl / libstdc++ sets. The local WSL Ubuntu has no static `libc.a` /
`libstdc++.a` (no `libc6-dev`); with those archives `sigs make /path/to/libc.a ...` builds an ELF set the same way.
