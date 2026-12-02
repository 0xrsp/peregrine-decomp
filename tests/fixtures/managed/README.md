# Managed / bytecode fixtures

Fixtures and ground truth for the bytecode formats of [docs/MANAGED.md](../../../docs/MANAGED.md) (§3.1 – §3.4, §3.8,
§5). Two kinds:

- **Built by the build** (toolchain on every dev machine): `tests/fixtures/dotnet.cmake` (in-box .NET Framework
  `csc.exe` / `ilasm.exe`) and `tests/fixtures/wasm.cmake` (the LLVM that builds the project). Outputs land in the
  fixture directory (`fixture_path()`, `build/<preset>/fixtures/`), names prefixed `dotnet_` / `wasm_`.
- **Built offline** by `tools/gen_managed_fixtures.ps1` (JDK, Android build-tools, .NET SDK, CPython, wabt from
  `.toolchains/`) and committed here. Files over 256 KiB go to the uncommitted corpus `%PEREGRINE_CORPUS%\<format>\`
  instead (same relative path); every generated file is listed in `<format>/FILES.txt` with its size and `repo` /
  `corpus`. Ground-truth text always stays next to its fixture (a dump of a committed binary is committed even when
  larger than the cap).
- **Committed copies of corpus files**: `tools/slim_fixtures.py` (rows in `slim.tsv`) commits the corpus fixtures the
  tests need under the same relative path here, as they are (up to 6 MiB) or as `<file>.zst` (zstd; for large
  runtimes "slim": the runtime's own code / read-only data sections zero-filled, payload, resources, headers and
  overlay byte-identical, file size and offsets unchanged). That covers the .NET self-contained bundles
  (`dotnet/sdk/sf-sc*/hello.exe.zst`), the NativeAOT / GraalVM images of `tools/gen_aot_fixtures.ps1` (`aot/`,
  `graal/`) and the large wrappers of set B (README_b.md). `tests/managed_fixtures_b.h`: `mfb_fixture_path()` finds
  the committed file, else inflates the `.zst` once into `build/<preset>/fixtures/mfz/`, else uses the corpus.
  Third-party binaries (`perf/`, `android/d8-dex/`, `python/stdlib/`, `inno/real/`) stay corpus-only.

```
powershell -NoProfile -ExecutionPolicy Bypass -File tools\gen_managed_fixtures.ps1 [-Only python,java,android,wasm,dotnet]
           [-Toolchains <main checkout>\tools\toolchains.ps1] [-Corpus <dir>]
```

Tests: `tests/test_managed_fixtures.cpp` checks that every `repo` file of each `FILES.txt` exists with its size and
that each fixture kind has the right magic; `tests/managed_fixtures.h` gives format tests `mgfx_path()` (committed
files), `mgfx_corpus_path()` (corpus, null when `PEREGRINE_CORPUS` is unset) and `mgfx_read()`.

All files in this directory are `binary` in git (`.gitattributes`): no line-ending conversion. Text dumps are UTF-8
with LF line ends; absolute paths of the generating machine are replaced by relative names.

## Fixtures

| Fixture | Source | Tool + version | Ground truth |
|---|---|---|---|
| `python/<X.Y>/mg_py*.pyc` (3.5 – 3.14) | `python/src/mg_py35.py` (3.5+ syntax), `mg_py36` (f-strings, async gens), `mg_py38` (walrus, `/`), `mg_py310` (match), `mg_py311` (`except*`), `mg_py312` (PEP 695 / 701), `mg_py313` (type-param defaults), `mg_py314` (t-strings, `except A, B`, PEP 649); each compiled by every version that accepts it | CPython 3.5.4 / 3.6.8 / 3.7.9 (embeddable), 3.8.20 / 3.9.25 / 3.10.22 / 3.11.18 / 3.12.16 / 3.13.18 / 3.14.10 (uv) — `python/VERSIONS.txt`; written by `tools/managed_fixtures/py_dump.py` | `<mod>.dis.txt`: per code object (depth-first, consts order) all `co_*` fields, raw `co_code` / exception table / line table hex, then `dis` listing (offsets shown on 3.13+; code-object addresses replaced by `0x0`). `<mod>.insns.txt`: `dis.get_instructions` per code object: offset, opcode, opname, arg, jump target, argrepr |
| `python/<X.Y>/mg_py36.hash.pyc` (3.7+) | same code, PEP 552 unchecked-hash header | same | as the timestamp pyc |
| `python/{3.5,3.11,3.14}/marshal/m<V>_<case>.bin` | `tools/managed_fixtures/py_marshal.py`: singletons, ints (small / 15-bit digit boundaries / huge), floats, complex, strings (ASCII / short / interned / UCS-2 / non-BMP / lone surrogates), bytes, small and big tuples, lists, dicts, sets, `FLAG_REF` back-references, 200-deep nesting, a code object, slices (3.14, marshal v5) — for every marshal format version 0 .. `marshal.version` | the interpreter's `marshal.dumps` | `marshal.txt`: file, size, sha256 prefix, `repr(marshal.loads(blob))` |
| `java/classes/<set>/**.class` | `java/src/j8` (lambdas, method refs, string concat, string / enum / char switches, tableswitch / lookupswitch, inner / anonymous / local / static nested classes, generics + bridges, try-finally, try-with-resources, multi-catch, synchronized, every primitive conversion, `wide iinc`, multianewarray, annotations with every element kind, modified-UTF-8 constants), `j17` (records, sealed, text blocks, switch expressions, instanceof patterns), `j21` (pattern switch, record patterns, guards, `case null`, sequenced collections, virtual threads), `j25` (module imports, flexible constructor bodies, unnamed variables, scoped values, compact source file `Compact.java`) | sets: `jdk8` (javac 1.8.0_514, `-g`, major 52), `jdk17` (17.0.21.1, `-g`, 61), `jdk17-g-none` (no debug attributes), `jdk21` (21.0.13.1, `-g -parameters`, 65), `jdk25` (25.0.5.1, `-g`, 69); Temurin | `X.class.javap.txt`: `javap -c -p -v` of JDK 25 for every class (one javap for every class version; `Classfile` path made relative, `Last modified` dropped) |
| `java/jars/app.jar` | jdk8 classes + `META-INF/services`, a resource; manifest with Main-Class, Class-Path, Launcher-Agent-Class, Add-Opens and a per-entry section | `jar` 17 (`--date 2026-01-01T00:00:00Z`) | `*.list.txt` (see below), `*.MANIFEST.MF` (manifest as written) |
| `java/jars/app-signed.jar` | app.jar signed with a throwaway RSA key (`META-INF/FIXTURE.SF` / `.RSA`) | `jarsigner` 17 | `.verify.txt` (`jarsigner -verify -verbose:summary -certs`; local time zone in dates) |
| `java/jars/mod.jar` | `java/src/mod` (module-info: requires / transitive / static, exports / qualified exports, opens, uses, provides) | javac + `jar --main-class --module-version` 17 | `mod.jar.module-info.class` (+ `.javap.txt`; the jar tool adds ModulePackages / ModuleMainClass) |
| `java/jars/mr.jar` | `j8` built `--release 8` + `java/src/mr17` as `META-INF/versions/17` | javac / jar 17 | `mr.jar.versions17.Strings.class.javap.txt` |
| `java/jars/boot.jar` | Spring-Boot-like fat jar: launcher class at the root (`java/src/boot`, name only), `BOOT-INF/classes/`, `BOOT-INF/lib/{app,mr}.jar` stored, `classpath.idx`, `layers.idx` | `tools/managed_fixtures/zip_tool.py` (Python zipfile, fixed timestamps) | `boot.jar.list.txt` recurses into the nested jars (`outer!inner` names) |
| `android/dex/fx-api{21,24,26,28,36}.dex` | `android/src/java` (activity, service, receiver, provider, `Payloads`: packed-switch / sparse-switch / fill-array-data, wide constants, monitors, `invoke-*/range`) + the `java/src/j8` classes, compiled `--release 11` against android-36 | d8 (build-tools 37.0.0) `--min-api N` → dex 035 / 037 / 038 / 039 / 039 (d8 37 writes no 040); `fx-api28-release.dex` with `--release` | `*.dexdump.txt`: `dexdump -d -f -h` (build-tools 37.0.0) |
| `android/dex/multidex-classes{,2}.dex` | app classes / Java fixture classes, `--min-api 24` | d8 | dexdump |
| `android/apk/fx.apk` | `android/src/AndroidManifest.xml` (permissions incl. maxSdkVersion, custom permission, uses-feature, debuggable, cleartext, activity with two intent filters, exported service / receiver / provider, meta-data) + `android/src/res` (strings incl. unicode / styled / arrays / plurals, colors, dimens, bool, integer, fraction, id, style, layout, drawable, xml, raw, `values-fr`, `values-land-v24`); multidex, `lib/x86_64` + `lib/arm64-v8a/libfx.so` (clang, freestanding, `android/src/native/fx.c`), `assets/` | aapt2 37.0.0 link (min 24 / target 36, version 7 / 1.2.3), zip_tool, zipalign `-p 4`, apksigner 37.0.0 v1 + v2 + v3 + v4 (`fx.apk.idsig`) | `fx.apk.aapt2-{badging,resources,strings,permissions}.txt`, `fx.apk.aapt2-xmltree-*.txt` (manifest, layout, xml, drawable), `fx.apk.apksigner.txt` (`verify --verbose --print-certs --min-sdk-version 21` + v4), `fx.apk.list.txt`; extracted `AndroidManifest.axml`, `layout_main.axml`, `resources.arsc` |
| `android/apk/fx-config.fr.apk` | `fr` config split from the same `aapt2 link --split` | aapt2, apksigner v1 + v2 + v3 | `.aapt2-badging.txt`, `.apksigner.txt`, `split-fr.AndroidManifest.axml` |
| `android/apk/fx.xapk`, `fx.apks` | xapk: `manifest.json` + base + split; apks: `splits/base-master.apk`, `splits/base-fr.apk` (no `toc.pb`) | zip_tool | `.list.txt` (nested apks listed) |
| `wasm/wat/<name>.wasm` | `wasm/src/wat/`: `mvp` (every MVP numeric / memory / control op, sign-ext, sat conversions, imports incl. mutable global and memory, elem / data with `global.get` offsets, start), `simd`, `relaxed_simd`, `threads` (shared memory, every atomic), `bulk_reftypes` (passive / declarative segments, datacount, table ops, externref, typed select), `exceptions_legacy` (try / catch / delegate / rethrow), `exceptions_exnref` (try_table, throw_ref), `tail_multivalue` (return_call(_indirect), multi-value blocks / functions, extended-const), `memory64_multi` (i64 memory, multi-memory) | wabt 1.0.42 `wat2wasm --enable-all --debug-names` | `.wasm-objdump.txt` (`wasm-objdump -h -x -d`), `.wat.txt` (`wasm2wat --enable-all`), `.llvm-objdump.txt` (`llvm-objdump -d -h`, LLVM 23.1.5; only where it decodes everything: not `bulk_reftypes`, `relaxed_simd`) |
| `wasm/wat/component.wasm` | component-model preamble (`0d 00 01 00`) + one core-module section holding `tail_multivalue.wasm` | gen_wasm.ps1 | `component.wasm.txt` |
| `wasm_*.wasm` / `wasm_basic_obj.o` (build) | `wasm/src/c/`: `wasm_basic.c` (`_o2`, `_o0`, `_g` DWARF, `_stripped` no name section, `64` = wasm64, `_obj` relocatable object), `wasm_simd.c` (`-msimd128`), `wasm_atomics.c` (shared memory), `wasm_tail_mv.c` (`-mtail-call`, experimental-mv ABI) | clang / wasm-ld of the build's LLVM (`tests/fixtures/wasm.cmake`) | `<name>.objdump.txt` = `llvm-objdump -d -h -t`, generated by the build |
| `dotnet_cs_basic.exe`, `dotnet_cs_basic_debug.exe` (+ `.pdb`) (build) | `dotnet/src/cs_basic.cs` (generics + variance + constraints, nested types, P/Invoke incl. by ordinal / cdecl / SetLastError / MarshalAs, explicit / sequential layout, fixed buffers, `.resources` + raw manifest resources, exceptions, properties / events / indexers / operators, custom attributes with every argument kind, iterator + async state machines, RVA-initialized array, string switch) | in-box csc 4.8.10001 (C# 5), `/optimize+ /debug-` and `/optimize- /debug:full` | `dotnet/build/<name>.mdump.txt` (mdump, below), `dotnet/build/<name>.il.txt` (`ilspycmd -il`, ILSpy 11.2) |
| `dotnet_il_opcodes.dll`, `dotnet_il_opcodes64.dll` (build) | `dotnet/src/il_opcodes.il`: every CIL opcode (incl. `no.` via `.emitbyte`, all prefixes, `switch`, short + long branches), tiny / fat headers, catch / filter / finally / fault and a fat EH clause, vararg + `arglist`, `calli`, typed references, generics, P/Invoke, `.data` RVA field | in-box ilasm 4.8.10001 (`/dll`, and `/pe64 /x64`) | same as above |
| `dotnet/strings.resources`, `payload.bin` | inputs embedded into cs_basic: a ResourceWriter file with one entry per primitive type code, 300 pattern bytes | mdump `resw` (.NET 10 ResourceWriter) | `strings.resources.txt` (`ResourceReader` view + raw data bytes) |
| `dotnet/sdk/<variant>/…` | `dotnet/src/sdk/hello` (.NET 10 console app: record, interface, LibraryImport, lambda, exception) | .NET SDK 10.0.404 `dotnet publish -c Release -r win-x64`; variants in `tools/managed_fixtures/gen_dotnet_sdk.ps1` | per variant, see below |

`*.list.txt` (zip ground truth, Python zipfile): `name method compressed-size size crc32 local-header-offset
sha256[:16]`, nested archives recursed with `!`.

mdump (`tools/managed_fixtures/mdump`, .NET 10, System.Reflection.Metadata only): PE / CLI header, sections, debug
directory types, every table's row count / row size / offset, heap sizes / offsets, the whole `#Strings` and `#US`
heaps with offsets, assembly / refs, every TypeDef with fields (flags, signature, RVA data, layout offsets, marshal
blobs, constants), methods (flags, signature, P/Invoke, params, body header kind, max stack, locals signature, IL bytes,
EH clauses), properties, events, interface / method impls, generic parameters + constraints; TypeRefs, TypeSpecs,
MemberRefs, MethodSpecs, StandAloneSigs, custom attributes decoded (fixed + named arguments, raw blob), manifest
resources (offset, size, sha256 prefix). Left out as non-deterministic: MVID / GUID heap contents, timestamps, debug
directory payloads; legacy csc names `<PrivateImplementationDetails>{MVID}` after the MVID, so that GUID is printed as
`{GUID}` (normalize the same way when comparing a fresh build). The build and gen_dotnet.ps1 use the same csc / ilasm
command lines, so the committed dumps describe the build's outputs (checked: identical after normalization).

.NET SDK variants (`dotnet/sdk/<variant>/`, corpus when over 256 KiB):

| Variant | What | Ground truth |
|---|---|---|
| `il-embedded-pdb` | framework-dependent `hello.dll`, `DebugType=embedded` (MPDB debug entry) | `hello.dll.mdump.txt`, `hello.dll.il.txt` |
| `sf-fdd` | single-file bundle, framework-dependent, uncompressed | `hello.exe.members.txt`: files of the same app published without `PublishSingleFile` (path, size, sha256 prefix, offset of the bytes inside the bundle or "compressed / not stored"), `publish-dir.txt` |
| `sf-sc`, `sf-sc-compressed` | self-contained + trimmed single-file, uncompressed / `EnableCompressionInSingleFile` | same |
| `r2r` | ReadyToRun `hello.dll` | `hello.dll.mdump.txt` (+ crossgen2 map files when produced) |
| `aot`, `aot-nostack` | NativeAOT `hello.exe` (size-optimized), with / without stack-trace data | `hello.pdb`, `hello.pdb.symbols.txt` (`llvm-pdbutil dump --symbols`), ILC map file |
