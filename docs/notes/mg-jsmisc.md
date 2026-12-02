# mg-jsmisc: Node.js / JS, Perl and Ruby wrappers (MANAGED.md §3.12–3.14, M15)

Agent notes (2026-12-01), for the integrator to fold into MANAGED.md §3.12–3.14 / §6 and DESIGN.md §14. Container rows +
manifest providers only (T1 + T2): files added, **no shared file edited** (all plug-ins self-register).

## 1. What was built

| Kind | Detect | Members | Manifest section |
|---|---|---|---|
| `CT_NODE_SEA` "Node SEA" | PE RCDATA `NODE_SEA_BLOB`, ELF note `NODE_SEA_BLOB` (SHT_NOTE sections), Mach-O `NODE_SEA,__NODE_SEA_BLOB`; a standalone `.blob` as a whole-file container | `<main>.js` (basename of the code path), `<main>.js.snapshot` (useSnapshot), `<main>.js.codecache`, `assets/<key>` | `Node SEA`: version (PE version resource), main kind, entry script, code path, flags (named), V8 data "compiled, not decoded", execArgvExtension, execArgv, files, package.json |
| `CT_PKG` "pkg" | overlay ends with `);` / `})` + prelude header found in the last 64 MiB | VFS paths (`snapshot/app/index.js` ...), `<path>.v8cache` for bytecode (label "V8 bytecode (compiled, not decoded)"), directories | `pkg`: entry script, compression (none / gzip / Brotli), payload / prelude offsets, file / dir / symlink counts, file list, package.json |
| `CT_NEXE` "nexe" | 32-byte trailer `<nexe~~sentinel>` + 2 f64 sizes | `code.js` (bootstrap + bundle), nexe 5 zip resources flattened (`snapshot/...`), nexe 2–4 `process.__nexe.resources` index, else `resources.bin` (layout unknown) | `nexe`: code / resources sizes + layout, file list, package.json |
| `CT_BUN` "Bun" | PE / ELF section `.bun`, Mach-O `__BUN,__bun` (u64 size + graph), else appended graph ending in `\n---- Bun! ----\n` (+ optional u64) | module names without `B:/~BUN/root/` / `/$bunfs/root/`, `<name>.map`, `<name>.jsc` (JavaScriptCore bytecode, "compiled, not decoded") | `Bun`: version, entry script, module count + record / offsets sizes, file list |
| `CT_DENO` "Deno" | PE RCDATA `D3N0L4ND` (Deno 2 / libsui), ELF section `d3n0l4nd`, Mach-O `__SUI,__d3n0l4nd`; Deno 1.x trailer (`d3n0l4nd` + 2 BE u64) | VFS tree (`app/lib/util_esm.js`, `deno_main.ts`), `<path>.transpiled.js` ("m"), `<path>.map` ("s"); 1.x: `payload.eszip` raw | `Deno`: layout, entry script (`entrypoint_key`), app name, argv / v8_flags / preload / require modules, granted permissions, npm snapshot size, files, package.json |
| `CT_ASAR` "asar" | whole file: pickle header (u32 4, header size, payload = size − 4, JSON length, `{"files"` first) | tree with directories; `unpacked` files listed without data (label "stored outside: <archive>.asar.unpacked/", extract explains), links as `-> target` | (whole-file container: no program, so no manifest; see gaps) |
| `CT_PAR` "Perl packer" | `\nPAR.pm\n` trailer + u32 BE length (+ 40-byte cache id `\0CACHE`); perl2exe / PerlApp by marker + embedded perl in the first 16 MiB (detect only) | `FILE/<name>` per FILE record (crc prefix in the label; `.xs.dll` are images), zip members under their own paths | `Perl`: packer + Perl version (perl5xx.dll name in the stub), FILE count, cache id, META.yml (generated_by, PAR version, dist name, clean), main script (from `script/main.pl`'s `memberNamed('script/…')`), script count, MANIFEST lines, module list (`Foo::Bar`) |
| `CT_OCRA` "Ruby packer" | signature `41 B6 BA 4E` + u32 op stream offset at the end; Tebako / Ruby Packer (rubyc) by the `__tebako_memfs__` / `__enclose_io_memfs__` mount strings in the first 64 MiB (detect only) | created files / dirs (`bin/ruby.exe`, `src/hello.rb`, gems ...); classic OCRA LZMA blocks decoded (nested op streams), OCRAN whole-stream LZMA decoded | `Ruby`: packer + Ruby version (`lib/ruby/<x.y.z>/`), script entry, launch command, compression, flags (OCRAN) / debug + delete-inst-dir (OCRA), env vars, gem list from `specifications/*.gemspec` |

Every row: entries carry `CE_IMAGE` / `CE_VM` / `CE_CONTAINER` from their first bytes (`.node` addons and DLLs open
as programs, wasm as a VM module, nested asar / zip with `!`), JS / JSON stay plain members (text). Compiled V8 /
JSC data is never decoded: the member's label says "compiled, not decoded".

## 2. File map

| File | What |
|---|---|
| `src/fmt/wrap/node_wrap.h/.cpp` | Shared: `NodeListBuf` entry builder (`node_add` normalises `\` / `./` / leading `/`, depth), `node_classify`, `node_pe_version` (VS_VERSIONINFO ProductVersion), `node_memmem` / `node_memrmem` / `node_memmem_masked`, `node_find_shallow`, `node_member_bytes`, `node_manifest_package_json`, `node_json_str` |
| `src/fmt/wrap/node_sea.cpp` | SEA blob parser (both header variants), PE / ELF / Mach-O probes, whole-file detect, manifest |
| `src/fmt/wrap/node_pkg.cpp` | pkg prelude / VFS / DICT / DOCOMPRESS parser, gzip + Brotli extract, manifest |
| `src/fmt/wrap/node_nexe.cpp` | nexe trailer, zip / indexed / raw resources, manifest |
| `src/fmt/wrap/node_bun.cpp` | Bun StandaloneModuleGraph (offsets 32 / 24 bytes, records 52 / 44 / 36 / 60 / 68), manifest |
| `src/fmt/wrap/node_deno.cpp` | Deno 2 resource (metadata, VFS chain search, both VFS spellings), 1.x trailer (raw), manifest |
| `src/fmt/wrap/asar.cpp` | Electron asar (whole-file) |
| `src/fmt/wrap/par.cpp` | PAR::Packer FILE records + zip (absolute or relative offsets), perl2exe / PerlApp detection, META.yml mini reader, manifest |
| `src/fmt/wrap/ocra.cpp` | OCRA 1.3 (u32 ops, u16 strings, nested LZMA) + OCRAN (flags byte, u8 ops, u32 strings, whole-stream LZMA), Tebako / rubyc detection, manifest |
| `tests/test_jswrap.cpp`, `tests/test_jswrap.h` | committed asar / SEA fixtures vs ground truth, synthetic payloads on the `basic_x64_o2.exe` stub for every format (+ manifest keys), truncation loops, 9 fuzz targets, `PEREGRINE_JSWRAP_FUZZ=N` stress test |
| `tests/test_jswrap_corpus.cpp` | the 13 real packer outputs of mg-fix-b's corpus: members vs input trees (size + SHA-256), counts vs packer listings, timings (`-v`) |

Extending: a new runtime / layout = one file with a `CtFormatDesc` (+ `MfManifestProvider` reading `ContainerList.user`
for its own kind). Keep `user` state as offsets into `list->src` (or arena pointers), never pointers into image memory:
`ct_probe_payloads` copies resource spans when it loaded a temporary image and only remaps `entries[].data`.

## 3. Decisions (with reasons)

1. **Row names** `"Perl packer"` / `"Ruby packer"` (not "PAR::Packer" / "OCRA"): one kind per language holds the
   decoded packer and the detect-only ones, and `ct_describe` prints the kind name + version, so the tool goes into the
   version: "Perl packer PAR::Packer (Perl 5.42), 588 members", "Ruby packer OCRAN (Ruby 4.0.0), 211 members",
   "Perl packer perl2exe (detected only, not decoded), 0 members". Node rows keep the tool names (one per kind).
2. **Detect-only payloads** (perl2exe, PerlApp, Tebako, Ruby Packer) are payload rows with **0 members** and span =
   the whole file: they show in Summary / `info` / manifest, nothing to extract. Markers are searched in the first
   16 MiB (Perl) / 64 MiB (Ruby) only. perl2exe / PerlApp also need an embedded perl (`Perl_sv_` symbol text) so a
   string mention alone does not trigger. Markers are stored **masked** (byte + 1, `node_memmem_masked`) so
   Peregrine's own binary never contains them and never detects itself. Weakest part of the work (no fixtures; the
   marker strings come from memory of those tools, see gaps).
3. **SEA header variants**: Node 22.23 writes one extra byte after the flags (value 1 in the fixture; read as the
   execArgv extension: none / env / cli, which appeared with `execArgvExtension` in the SEA config). Both layouts are
   accepted, told apart by validating the code path (printable, ≤ 4096 bytes, fits). Flag bits named: 1 disable
   warning, 2 snapshot, 4 code cache, 8 assets, 16 exec argv (the last is inferred, not verified on a fixture).
4. **SEA member names**: the main script is the code path's basename (`bundle.js`; the full build-machine path goes to
   the manifest), assets under `assets/`, V8 blobs as `<main>.snapshot` / `<main>.codecache`.
5. **pkg anchor**: the `PAYLOAD_POSITION` / `PRELUDE_POSITION` placeholders are *not* used: with @yao-pkg/pkg 6 the
   literal placeholders stay in node's JS source and only the V8-snapshot copies of the strings get the numbers
   (`57526272              `), and the overlay start from the section table is 388 bytes before the real payload
   (alignment). Instead: prelude = last `(function(process, require, console, EXECPATH_FD, PAYLOAD_POSITION,
   PAYLOAD_SIZE)` (yao-pkg) or `return (function (REQUIRE_COMMON` (vercel pkg) in the last 64 MiB; payload start =
   prelude start − furthest VFS chunk end (pkg writes the prelude right after the payload). Matches the placeholder
   values on all three fixtures.
6. **pkg arguments** are split from the end on `\n,\n` (JSON is single-line, so the separator cannot occur inside an
   argument); 5 = VFS, entrypoint, symlinks, DICT, DOCOMPRESS; fewer for older pkg (DICT / compression absent →
   none). DICT ids are resolved with a sorted table (no quadratic lookups); drive letters and leading `/` dropped.
   Sizes of compressed members come from the (decoded) stat chunk; bytecode blobs as `<path>.v8cache`.
7. **Brotli**: mg-decomp delivered `core/brotli`, so pkg Brotli payloads are listed and extracted (not flagged).
8. **nexe 5** stores resources as a zip (data-descriptor entries): listed flattened (`snapshot/...`), extract
   delegates to `zip_extract` with the inner list; the code blob is the member `code.js`.
9. **Bun** layout chosen by validation, not version: Offsets 32 then 24 bytes, module records 52 / 44 / 36 / 60 / 68
   bytes; all StringPointers of every record must lie inside the graph and the name must be printable. The entry
   module keeps Bun's own name (`bun_compile.exe` = the JS entry chunk, named after the output).
10. **Deno 2 sections** between the npm snapshot and the VFS (remote modules / redirects) differ per version, so the
    VFS is found by its length chain (u64 L, `[`…`]` / `{`…`}`, u64 F fitting before the closing magic, JSON parses),
    at most 32 parse attempts. Transpiled modules / source maps are extra members (`.transpiled.js`, `.map`).
11. **asar unpacked files** are listed (size from the header) with no data and `CE_UNSUPPORTED`; the list function only
    sees bytes, so it cannot read the sibling `.asar.unpacked/` directory.
12. **PAR span** starts at the zip's offset 0 when pp made the zip offsets absolute (the fixture: the whole file,
    "at 0x0"), else at the first FILE record; FILE records are `FILE/<name>` (crc prefix → label) so they never
    collide with zip paths (both may contain `lib/...`-like names).
13. **PAR Perl version** from the first `perl5<digits>.dll` text before the payload (the stub embeds perl542.dll; its
    export name is in the file).
14. **OCRAN format** reverse-checked on the fixtures (no spec): flags byte (0x10 = LZMA, 0x04 = auto-clean), u8 ops
    1 dir / 2 file / 3 setenv / 4 script argv, u32 lengths incl. NUL, stream ends at the offset field. Classic OCRA
    (u32 ops, u16 strings) is implemented from the OCRA 1.3 stub's op list and tested only on synthetic data.
    Classic vs OCRAN: first u32 in 1..8 → classic.
15. **OCRAN LZMA** is one solid stream: listing decodes it all (25 MB, ~0.2 s), charged to the budget. Unavoidable
    for a solid op stream.
16. **Manifest order 150** (between formats 100 and containers 200): each provider adds its own section only for its
    own kind's payloads (casts `ContainerList.user` after checking `kind`).

## 4. Measured (2026-12-01, release, machine shared with ~15 agents)

- `peregrine-tests jswrap` with `PEREGRINE_CORPUS`: 625 checks, 0 failed. Full suite: 375 882 checks, 0 failed, 35 s.
- `ct_lists_of` (load PE + all probes) on the corpus: SEA 87 MB 21 ms, pkg 57 MB 21–22 ms, nexe 57 MB 22 ms, Bun 115 MB
  20 ms, Deno 80 MB 21 ms, PAR 11 MB 6.6 ms (588 members), OCRAN 25 MB stored 8 ms, OCRAN LZMA 5 MB → 25 MB 201 ms.
- `peregrine-cli members` on plain PEs (no payload): mshtml.dll 24 MB 85 ms, shell32.dll 8 MB 63 ms (whole process).
- Fuzz: `PEREGRINE_JSWRAP_FUZZ=2000` (9 targets × 2000 mutations, list + extract + program open + manifest): 0 crashes.
- Ground truth matched (size + SHA-256): asar (5 + 3 files), SEA blob + exe (bundle.js byte-equal, data.txt), pkg
  gzip / Brotli / bytecode (4 app files each), nexe (3), Deno (2 + `deno_main.ts` byte-equal), PAR (484 zip members +
  104 FILE records; data.txt, script/hello.pl, lib/PgDemo.pm), OCRAN stored + LZMA (211 members; 3 source files).

## 5. Known gaps / left

- **Manifest of a whole-file asar**: `program_open` fails for files with no image ("unknown file format"), so the
  manifest command never runs for `app.asar` (members / extract work). Generic foundation issue (same for .msi / .cab
  whole files); a "container-only program" would fix it for all.
- `manifest` / `info` on the big corpus exes run the full x86 analysis first (minutes on an 87 MB node.exe): the CLI's
  program commands always analyse; the container part itself is ~20 ms.
- Not covered by a real fixture: SEA on ELF / Mach-O (note / section probes), Bun appended trailer form (synthetic only),
  Bun < 1.1 record layouts, Deno 1.x eszip (listed raw, not decoded), Deno 2.0 VFS spelling, nexe 2–4 indexed
  resources (synthetic only), vercel pkg (non-yao) prelude, classic OCRA 1.3 (synthetic only), perl2exe / PerlApp /
  Tebako / Ruby Packer detection (no fixtures; marker strings unverified).
- SEA / Deno payload offsets show `at 0x0` (resource spans live in image memory; `ct_probe_payloads` only computes
  offsets for file spans). Could map the resource RVA back to a file offset in ct.cpp.
- Bun loader / module-format bytes are not named (enum values change between Bun versions).
- No GUI work (the Members panel shows the payloads through the generic code).
- No `--json` specific output (generic manifest JSON only).
