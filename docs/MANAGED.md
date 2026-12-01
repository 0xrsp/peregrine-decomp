# Managed, bytecode and packaged formats — plan

Living doc, same rules as [PLAN.md](PLAN.md) (terse, decisions dated, measured numbers once they exist).
Written 2026-12-01. It replaces the "Managed / bytecode formats" bullet of PLAN.md §1.2: these formats are now
in scope, scheduled after M12 as M13–M18 (§4).

## 1. Scope

First-class support has four tiers. Tiers 1–3 are the planned work; tier 4 is **Later** (designed here, not
scheduled).

| Tier | What | Output |
|---|---|---|
| **T1 Extract** | Detect the wrapper / container / installer, list its members, unpack them (decompress, decrypt when the key is in the file) | Members tree, `extract`, members open as programs |
| **T2 Manifest** | The format's own description of itself: entry point, dependencies, versions, permissions, install actions, embedded resources | `manifest` / `metadata` / `resources` rows, Summary panel section |
| **T3 Disassembly** | Bytecode decoder + formatter per VM, methods as functions, operands resolved to names, branch targets as labels, method-level xrefs, EH regions | `funcs`, `disasm`, `xrefs`, listing, hex |
| **T4 Later** | CFG / graph view for bytecode, stack + type analysis, decompilation, deobfuscation helpers | graph, IL, decompiler panels |

| Format | T1 Extract | T2 Manifest | T3 Disassembly | T4 Later |
|---|---|---|---|---|
| **.NET** (Framework / Core / 5+) | Single-file bundles, embedded resources, `.resources` | Assembly + refs, ECMA-335 tables, P/Invoke, resources, portable PDB | CIL (ildasm syntax) + R2R native bodies named | CFG, stack typing, decompile |
| **Java** | `.jar` (+ nested fat jars), exe wrappers (Launch4j, exe4j, JSmooth, WinRun4J) | `MANIFEST.MF`, `module-info`, multi-release, services | JVM bytecode (javap syntax) | CFG, stack typing, decompile |
| **Android** | `.apk`, `.apks` / `.xapk`, `.aab`; native libs as ELF members | `AndroidManifest.xml` (binary XML), `resources.arsc`, signing block | Dalvik (smali-like syntax) | CFG, register typing, decompile |
| **WebAssembly** | Standalone `.wasm`; embedded in JS bundles (base64 / byte arrays) | Sections, imports / exports, `name` / `producers` / `target_features`, DWARF | Wasm text-format style disassembly incl. SIMD / atomics / bulk / refs / EH | CFG, decompile (easiest target) |
| **Python** | PyInstaller, py2exe, cx_Freeze, Nuitka onefile, PyOxidizer; `.pyz` / zipapp | Python version, TOC, entry scripts, bundled packages + DLLs | CPython bytecode 2.7, 3.0–3.14 (`dis` syntax) | CFG, decompile (subset of versions) |
| **NSIS** | Installer overlay, solid / non-solid, zlib / bzip2 / LZMA | Pages, sections, files, registry / shortcut / exec actions, plugins | NSIS script opcodes → `.nsi`-like listing | Script reconstruction |
| **Inno Setup** | `setup-0` / `setup-1`, all compressions, encrypted files flagged | Setup header, files, dirs, registry, run / uninstall entries, tasks | Pascal Script (IFPS) bytecode | Script reconstruction |
| **MSI** (+ `.msm`, `.msp`, CAB, MSIX) | CFB streams, embedded cabinets (MSZIP + LZX), Binary table | All tables, `CustomAction` decoded by type, sequences, properties | — (custom-action DLLs / EXEs open as native members; scripts shown as text) | — |
| **Node.js / JS** | Node SEA, `pkg`, `nexe`, Bun `--compile`, Deno `compile`, Electron `.asar` | `package.json`, entry, Node / runtime version, embedded file tree | — (V8 bytecode / code cache only flagged, never decompiled) | — |
| **Perl** | PAR::Packer (`pp`), perl2exe, PerlApp (detect) | `META.yml`, `MANIFEST`, main script, module list | — (source) | — |
| **Ruby** | OCRA, Ruby Packer / Tebako (detect, extract where documented) | Script entry, gem list | YARV `.yarb` binaries (optional) | — |
| **Unity IL2CPP** | `global-metadata.dat` located next to `GameAssembly.dll` | Unity / metadata version, assemblies, images | Native x86-64 (existing): functions named `Ns.Class$$Method`, string literals, types | Struct types for every class, managed-aware decompile |
| **.NET NativeAOT** | — | Runtime version, module headers | Native x86-64 (existing): MethodTables, frozen strings, runtime helpers named | Type recovery from MethodTables |
| **GraalVM native-image** | — | GraalVM / Java version, image heap layout | Native x86-64 (existing): hubs (classes), heap strings, entry points named | Type recovery from hubs |

## 2. Design

### 2.1 Three kinds of input

1. **Wrappers / containers / installers** (PyInstaller, NSIS, Inno, MSI, SEA, PAR, OCRA, Launch4j, .NET bundles,
   jar / apk / asar): a native stub plus a payload. These become **container kinds** (§2.2). The stub keeps
   opening as a native program; the payload's members open as their own programs.
2. **Bytecode modules** (.NET assemblies, class files, dex, wasm, pyc, NSIS script, IFPS): a new **ISA**
   (§2.4) plus **module tables** (§2.5) filled by a format loader.
3. **Native code with runtime metadata** (IL2CPP, NativeAOT, GraalVM, .NET ReadyToRun): stay x86, gain
   **analysis passes** that read the runtime's structures and feed names, strings, seeds and types into the
   existing tables. These don't need §2.4, so they can be built at any time (§4).

### 2.2 Containers

- New `ContainerKind` rows in `fmt/container.*`: `CT_DOTNET_BUNDLE`, `CT_PYINSTALLER`, `CT_PYZ`, `CT_PY2EXE`,
  `CT_NSIS`, `CT_INNO`, `CT_CFB` (MSI and friends), `CT_CAB`, `CT_ASAR`, `CT_NODE_SEA`, `CT_PKG`, `CT_NEXE`,
  `CT_BUN`, `CT_DENO`, `CT_PAR`, `CT_OCRA`, `CT_JAR_EXE` (zip in an overlay with shifted offsets). Jar / apk /
  aab / xapk / msix stay `CT_ZIP` and set a `subkind` that tells the manifest code what to look for.
- **Nesting**: a member can be a container (apks inside xapk, jars inside a Spring Boot jar, a CAB inside an MSI,
  a PYZ inside a PyInstaller CArchive). `--member a.xapk!base.apk!classes.dex` with `!` as the level separator;
  the Members panel shows one tree. Depth is capped (8) and every level counts against one decompression
  budget.
- **Detection on PE / ELF / Mach-O**: the native loader keeps loading the file; `container_detect` also runs on
  the overlay, resources (`RCDATA`: py2exe `PYTHONSCRIPT`, Inno 11111, Node `NODE_SEA_BLOB`, WinRun4J jars),
  named sections (`.bun`, Deno, SEA on ELF / Mach-O) and trailers (`MEI\014\013\012\013\016`, `<nexe~~sentinel>`,
  `\n---- Bun! ----\n`, PAR `\nPAR.pm\n`, OCRA `41 B6 BA 4E`). A native program with a payload shows a
  "Contains: PyInstaller 6.x (Python 3.12), 214 members" line in Summary and its members in the Members panel.
- New command row `extract` (`--member`, `--out <dir|file>`, `--all`): writes members to disk. File writes need
  an explicit `--out` on every front end (MCP too); paths inside containers are sanitized (no `..`, no absolute
  paths, no device names, no alternate data streams).

### 2.3 Address model

Every code byte still has a `u32` `Rva`, so the user tables, `.pgdb`, xrefs, listing and hex view keep working.
Three layouts:

| Layout | Used by | Rva |
|---|---|---|
| **Real image** | .NET PE (IL bodies and metadata are inside sections), IL2CPP / NativeAOT / GraalVM | Real RVA |
| **Flat file** | Standalone `.class`, `.dex`, `.wasm`, `.pyc`, IFPS blob | File offset (base 0, one segment) |
| **Bundle image** | jar, apk (all dex files), PYZ / PyInstaller (all pyc), NSIS (decompressed header block) | Members laid out back to back, 16-byte aligned, one segment per member |

- `Segment.name[12]` is too short for `com/example/app/MainActivity.class`: segments gain `const char* long_name`
  (arena), shown wherever the segment name is shown today.
- The bundle layout must be **deterministic and versioned** (member order = container order, then path), with
  the layout version saved in the `.pgdb`. A layout change migrates user records by `(member, offset)`; without
  that, renames would silently move.
- **Wasm** gets a second segment after the file: the linear-memory image built from the active data segments
  at `mem_base` (`i32.const` addresses used by loads / stores → `Rva mem_base + addr`), so string and data xrefs
  work like on native code.
- Bundle images are read-only: patching and export of patched files stay native-only.

### 2.4 ISA seam

Today `arch/x86.*` (Zydis) is the only decoder. Add a C-style ISA table, no virtuals:

```cpp
enum Isa : u8 { ISA_X86_16, ISA_X86, ISA_X64, ISA_CIL, ISA_JVM, ISA_DALVIK, ISA_WASM, ISA_PYC, ISA_NSIS, ISA_IFPS };

struct IsaDesc {                         // one static row per Isa (vm/isa.cpp)
    const char* name;
    u8 max_len;                          // longest instruction (switch payloads are decoded separately)
    bool (*decode)(const IsaCtx*, const u8* p, u32 avail, Rva rva, VmInsn* out);   // length, flow, opcode, operands
    u32 (*format)(const IsaCtx*, const VmInsn*, Tok* toks, u32 cap);                // token stream (§6.6 Tok)
};
struct IsaRange { Rva rva; u32 size; u8 isa; };   // Image: code ranges whose ISA differs from the image default
```

- `IsaCtx` carries what the decoder needs to name operands: the module tables (§2.5), the Python version, the
  NSIS variant. Decoders never allocate; they read the bytes they are given and bounds-check every operand.
- The compact `Insn` record (`rva, len, flow, mnemonic, target, block`) is reused: `mnemonic` is the per-ISA
  opcode id, `flow` uses the same `InsnFlow` values. Re-decode on demand, as for x86.
- **Mixed images** (.NET mixed-mode, R2R): `IsaRange` marks the IL bodies, so the x86 passes skip them (treated
  as data) and the IL passes skip native code. `Func` gains an `isa` byte.
- **Discovery** is mostly free: method extents come from metadata (code size), branch targets from the
  decoder, switch targets from `switch` / `tableswitch` / `lookupswitch` / `packed-switch` / `br_table`
  operands (straight into the existing switch tables, no slicing), EH regions from the format's clause
  tables (into the existing EH tables / `eh` row). No gap analysis or prologue heuristics for bytecode.
- `analysis/` pipeline: passes check `Func.isa`; x86-only passes (frames, VSA, crypto, syscalls, sigs) are
  skipped for VM code, generic ones (xrefs, strings, names, CFG) run on all.

### 2.5 Module tables

One shape for every managed module, flat tables of ids (`fmt/vm/module.h`), filled by each loader:

```cpp
struct MType   { u32 name, ns; u32 flags; u32 base; u32 first_field, field_count; u32 first_method, method_count; u32 outer; };
struct MMethod { u32 type; u32 name; u32 sig; u32 flags; Rva code; u32 code_size; u16 max_stack; u16 locals; u32 first_eh; u16 eh_count; };
struct MField  { u32 type; u32 name; u32 sig; u32 flags; Rva data; };    // data: initial value (static, RVA field)
struct MRef    { u32 scope; u32 owner; u32 name; u32 sig; u8 kind; };    // imported type / method / field (MemberRef, constant-pool ref, dex method_id, wasm import)
struct MString { Rva rva; u32 len; u8 enc; };                             // literal pool entries (#US, CONSTANT_String, dex string_ids, Python consts)
struct MRes    { u32 name; Rva rva; u32 size; u8 kind; };                // embedded resources
```

- Mapped onto what the rest of the tool already shows: methods → `Symbol` + `Func` seeds with exact extents;
  `MRef` → the Imports list (`[System.Runtime]System.Console::WriteLine`, `java/io/PrintStream.println`,
  `env.memcpy`); types → the `classes` row (today RTTI); literals → Strings with xrefs from `ldstr` /
  `ldc` / `const-string` / `LOAD_CONST`.
- Names are stored as written in the file (`Ljava/lang/String;`, `System.Collections.Generic.List`1`); a small
  per-format pretty printer gives the display form (`java.lang.String`, `List<T>`), like `Symbol.display` for
  demangled C++ names.
- Signatures are decoded on demand from the blob / descriptor string, never stored decoded.
- Later (T4): managed types map into `types/` as `TK_CLASS` records (fields, base, interfaces) so the decompiler
  and struct views use them.

### 2.6 Manifests and metadata

- One `ManifestDoc`: a small key / value tree (section → key → value, value may be a list), built by the format
  code. The `manifest` row prints it (text / JSON), the Summary panel shows it, MCP gets it as one tool.
- Raw tables go through one generic `metadata` row (`metadata <file> [--table T] [--filter S]`): .NET metadata
  tables, MSI tables, dex sections, wasm sections, class-file constant pool, Inno entry lists. Columns come from
  a static column table per format, so CLI / JSON / GUI table views are generated, not hand-written.
- `resources`: .NET manifest resources (+ entries of `.resources` files), Android `resources.arsc`, Java
  resources in a jar, PE resources (already parsed by `pe_extra`, folded in).
- `script`: whole reconstructed installer script (NSIS `.nsi`-like, Inno `[Setup] / [Files] / [Run] ...`).

### 2.7 Front ends

- CLI / MCP: existing rows dispatch on the ISA and module tables (`funcs`, `func`, `disasm`, `xrefs`, `strings`,
  `imports`, `classes`, `eh`, `members`, `info`); new rows `extract`, `manifest`, `metadata`, `resources`,
  `script`. Every new row is one function + one `CmdDesc` (CLAUDE.md).
- GUI: listing, hex, xrefs, symbol tree (namespaces / packages → types → methods), Members panel (nested tree +
  extract), a Manifest panel (`ManifestDoc` tree), a Metadata panel (generic table view). Graph / IL /
  decompiler panels for VM code are T4.

### 2.8 Decompressors and crypto

| Need | Used by | Status |
|---|---|---|
| inflate / zlib / gzip | jar, apk, PyInstaller, PYZ, py2exe, NSIS, Inno, CAB MSZIP, .NET bundles (.NET 6+), portable PDB, `.resources` | Have (`core/inflate.cpp`) |
| LZMA / LZMA2 | NSIS, Inno (LZMA2 since 5.3), OCRA, 7z-based SFX | Have (vendored LZMA SDK incl. `Lzma2Dec`) |
| zstd | Nuitka onefile, zip method 93 | Have (vendored) |
| bzip2 | NSIS, old Inno | **New**: own decoder, `core/bzip2.cpp` |
| LZX | CAB inside MSI (most Windows Installer packages) | **New**: own decoder, `core/lzx.cpp` |
| Brotli | `pkg --compress Brotli` | Open question (§6) |
| AES | PyInstaller < 6 `--key` (key is in the archive) | Win32 BCrypt (Windows SDK, no new dependency) |
| ARC4, XChaCha20 | Inno encrypted files (password needed) | Flag `CE_ENCRYPTED`; decrypt only with a user-given password (Later) |
| SHA-1 / SHA-256 / MD5 | Signing-block digests, Inno checksums, bundle ids | Win32 BCrypt |

### 2.9 Untrusted input

Same rules as every loader (CLAUDE.md): every offset and size bounds-checked, warnings instead of failures.
Additional limits for these formats: one decompression budget per opened file (ratio and absolute cap, default
4 GiB unpacked) against zip / LZMA bombs; container nesting depth 8; recursion depth cap for Python `marshal`,
binary XML, custom-attribute blobs and generic signatures; cycle checks for metadata links (type `extends`
chains, nested types, dex class hierarchy). The fuzzers (PLAN.md §11) get one mutation target per new parser.

## 3. Formats

Each section: **Detect**, **T1**, **T2**, **T3**, **T4 (Later)**, **Tests**, **Pitfalls**.

### 3.1 .NET (CLI / ECMA-335)

- **Detect**: PE CLR header (already flagged by `pe_extra`). Single-file bundle: 32-byte marker (SHA-256 of
  `.net core bundle`) in the apphost, preceded by the bundle-header offset. R2R: `ManagedNativeHeader` →
  `RTR` (`0x00525452`) header.
- **T1**: single-file bundle manifest (version 1–6+: entries with offset / size / compressed size / type /
  path; deflate since .NET 6) → members (assemblies open as .NET programs, native DLLs as PE); manifest
  resources (embedded blobs) and `.resources` files (ResourceReader format: names, types, values) extractable.
- **T2**: metadata root + streams (`#~` and uncompressed `#-`, `#Strings`, `#US`, `#Blob`, `#GUID`, `#Pdb`),
  all tables with coded indices and the heap-size flags; assembly name / version / culture / public key token,
  AssemblyRefs, ModuleRefs + ImplMap (**P/Invoke → imports**: `user32.dll!MessageBoxW`), target framework
  (`TargetFrameworkAttribute`), custom attributes decoded (fixed args + named args), entry point token,
  `InternalsVisibleTo`, debug directory: portable PDB (embedded `MPDB` deflate blob or next to the file) for
  local names and sequence points; Windows PDB for mixed-mode stays M4's reader.
- **T3**: method bodies (tiny / fat headers, local signature, EH clauses small / fat), CIL decoder (all
  one-byte and `0xFE`-prefixed opcodes, `switch` tables, prefixes `constrained.` / `volatile.` / `tail.` /
  `unaligned.` / `readonly.` / `no.`), ildasm-style output with resolved tokens
  (`call instance void [System.Console]System.Console::WriteLine(string)`), `ldstr` literals, field / method
  xrefs, generic instantiations (`MethodSpec`, `TypeSpec`). R2R: `MethodDefEntryPoints` name the precompiled
  native bodies (x64), which stay x86 functions in the same program.
- **T4 (Later)**: abstract interpretation of the evaluation stack (types per slot), CFG / graph view, lift to
  PIR, managed call syntax in the emitter; obfuscator detection (ConfuserEx, .NET Reactor, Eazfuscator markers)
  as Summary warnings — deobfuscation itself stays out.
- **Tests**: fixtures built by the build with the in-box .NET Framework `csc.exe` / `ilasm.exe`
  (`C:\Windows\Microsoft.NET\Framework64\v4.0.30319`, present on every Windows 10 / 11): C# fixture with
  generics, nested types, P/Invoke, resources, exceptions; ilasm fixture for every opcode. Modern .NET
  (single-file, R2R, NativeAOT) fixtures are built offline with the .NET SDK by a `tools/` script and committed
  (small apps, `PublishTrimmed`). Ground truth: `System.Reflection.Metadata` dump generated offline.
- **Pitfalls**: `#-` (uncompressed / ENC) tables have extra pointer tables; heap index sizes (2 / 4 bytes) and
  coded-index widths depend on row counts; tiny vs fat header alignment; `switch` targets relative to the end of
  the instruction; IL bodies sit inside `.text` next to x86 stubs (mixed images).

### 3.2 Java (JVM)

- **Detect**: `CAFEBABE` + plausible major version (45–70) at bytes 6–7. **Conflict**: fat Mach-O also starts
  with `CAFEBABE`; fat headers have a small `nfat_arch` there, class files a version ≥ 45 — disambiguate in
  `detect.cpp`. Jars: zip with `META-INF/MANIFEST.MF` or `.class` entries. Exe wrappers: zip end-of-central-
  directory in the overlay with offsets relative to the overlay start (Launch4j, exe4j, JSmooth); WinRun4J:
  jar in a resource.
- **T1**: jar / war / ear members; Spring Boot fat jars (`BOOT-INF/lib/*.jar`) as nested containers; jars
  embedded in exes.
- **T2**: `MANIFEST.MF` (Main-Class, Class-Path, Launcher-Agent, Multi-Release, `Created-By`), jar signature
  files listed, `module-info.class` (requires / exports / opens / provides), `META-INF/services`,
  `META-INF/versions/N` overlays, per-class version (Java release), source file, inner classes, generic
  `Signature`, `Record`, `PermittedSubclasses`, annotations.
- **T3**: class-file reader (constant pool incl. `Dynamic` / `InvokeDynamic` / `Module` / `Package`, fields,
  methods, attributes: `Code`, `StackMapTable`, `LineNumberTable`, `LocalVariableTable`, `Exceptions`,
  `BootstrapMethods`); JVM decoder (all opcodes, `wide`, 4-byte-aligned `tableswitch` / `lookupswitch`),
  javap-style output with resolved constant-pool operands, `invokedynamic` shown with its bootstrap method
  (lambdas, string concatenation).
- **T4 (Later)**: stack-map-driven typing (verified frames give types at branch targets), CFG, decompile;
  Kotlin metadata (`kotlin.Metadata` protobuf) for Kotlin names / nullability.
- **Tests**: no JDK on the build machine: fixtures compiled offline by a `tools/` script (javac 8 / 17 / 21+)
  and committed with a `javap -c -p -v` dump as ground truth.
- **Pitfalls**: `long` / `double` constant-pool entries take two slots; modified UTF-8 (NUL as `C0 80`,
  surrogate pairs as 6 bytes); `tableswitch` padding is relative to the method start.

### 3.3 Android (Dalvik / APK)

- **Detect**: `dex\n035\0` … `dex\n041\0`; apk = zip with `AndroidManifest.xml` + `classes.dex`; `.apks` /
  `.xapk` = zip of apks; `.aab` = zip with `base/manifest/AndroidManifest.xml` (protobuf).
- **T1**: apk members; multidex (`classes2.dex` …) as one bundle image; `lib/x86/*.so` and `lib/x86_64/*.so`
  open as ELF members (works today; ARM libs listed, not analysed); split apks nested.
- **T2**: binary XML (AXML: string pool, resource map, namespaces, elements) → text XML; manifest summary
  (package, version code / name, min / target SDK, permissions, activities / services / receivers / providers,
  exported components, intent filters, `android:debuggable`, `usesCleartextTraffic`); `resources.arsc`
  (packages, types, configs) to resolve `@string/` / `@0x7f…` references; APK Signing Block (v2 / v3 / v3.1 /
  v4 listed: signer certificate subject + digests) and v1 `META-INF/*.RSA`; `.aab` protobuf manifest Later.
- **T3**: dex reader (header, string / type / proto / field / method ids, class defs, class data with
  ULEB128s, code items, tries + handlers, debug info for line numbers and local names, encoded values and
  annotations, hidden-api flags in 039+); Dalvik decoder (all instruction formats `10x` … `51l`, `35c` / `3rc` /
  `45cc` / `4rcc`, payload pseudo-instructions `packed-switch` / `sparse-switch` / `fill-array-data`),
  smali-like output with resolved ids.
- **T4 (Later)**: register typing, CFG, decompile; ART `.oat` / `.vdex` / `.art` (ELF-based, changes every
  Android release) detection only until then.
- **Tests**: fixtures built offline (`d8` from build-tools) and committed with `dexdump -d` as ground truth;
  a hand-built AXML / arsc corpus for the decoders.
- **Pitfalls**: AXML string pool in UTF-8 or UTF-16 with two length encodings; malware uses malformed AXML that
  Android tolerates but parsers reject (bad chunk sizes, junk attributes) — degrade, don't fail; payload
  pseudo-instructions sit inside the code array and must not be decoded as code.

### 3.4 WebAssembly

- **Detect**: `\0asm` + version 1 (component model layer `0x0d 0x00 0x01 0x00`: detect + list Later).
  Embedded wasm in JS bundles: base64 `AGFzbQ` prefix / `Uint8Array` literals → offered as members.
- **T1**: extraction of embedded modules from JS / HTML / asar members.
- **T2**: sections (type, import, function, table, memory, global, export, start, element, code, data,
  datacount, tag), custom sections: `name` (module / function / local / label / type / global names), `producers`
  (toolchain: Emscripten / rustc / clang / Go / AssemblyScript), `target_features`, `sourceMappingURL`, DWARF
  custom sections → the existing DWARF reader (§6.11).
- **T3**: decoder for MVP + sign-extension, saturating conversions, multi-value, bulk memory, reference types,
  SIMD (`0xFD`), threads / atomics (`0xFE`), exceptions (`try_table` and legacy `try` / `catch`), tail calls,
  memory64, multi-memory; GC (`0xFB`) Later. Text-format-style listing, `br_table` as a switch, structured
  blocks shown with nesting, names from `name` + demangled (Itanium / Rust demanglers already exist).
- **T4 (Later)**: first decompile target: control flow is already structured and locals are typed, so lifting
  to PIR (operand stack resolved statically) feeds the existing SSA / emitter almost unchanged.
- **Tests**: fixtures built by the build with the LLVM on this machine (`clang --target=wasm32`, `wasm-ld`);
  `llvm-objdump -d` output as ground truth for the decoder.
- **Pitfalls**: LEB128 everywhere (bounds + max length), function index space = imports first; data
  segments with non-constant offsets (`global.get`) can't be placed in the linear-memory segment (listed only).

### 3.5 Python

- **Detect**: PyInstaller cookie `MEI\014\013\012\013\016` (2.0 / 2.1+ cookie layouts) at the overlay end;
  `PYZ\0`; py2exe `PYTHONSCRIPT` resource + zip in the exe; cx_Freeze (`library.zip` appended or next to the
  exe, `__startup__`); Nuitka onefile (payload after the stub, zstd-compressed `KA` blocks) — Nuitka standalone
  is native C (strings + module names only); PyOxidizer (`pyembed` packed resources); zipapp / `.pyz`
  (`#!` + zip); `.pyc` by magic number.
- **T1**: CArchive TOC → members (pyc / pyz / binaries / data / zip / splash); PYZ → pyc entries
  (header-less: rebuild the 16-byte pyc header from the Python version found in the cookie / bundled
  `pythonXY.dll`); AES-encrypted PYZ (PyInstaller < 6, key stored in `pyimod00_crypto_key`) decrypted; bundled
  DLLs / pyds open as PE members.
- **T2**: Python version, PyInstaller version, entry scripts (`pyiboot*`, `pyi_rth_*` vs the user's script),
  bundled package list with versions (`*.dist-info`), runtime options.
- **T3**: `marshal` reader (all types incl. refs / `FLAG_REF`, small tuples, ASCII interned strings), code
  objects per version (2.7, 3.0–3.14 field layouts), per-version opcode tables generated offline from CPython's
  `opcode` / `_opcode_metadata` into `vm/pyc_opcodes.inc`; `dis`-style output with resolved consts / names /
  locals / free vars, inline `CACHE` entries (3.11+) hidden, exception table (3.11+), line table
  (`co_lnotab`, `co_linetable` 3.10 / 3.11+ formats). Each code object is a function; nested code objects
  (functions, classes, comprehensions) become child functions.
- **T4 (Later)**: decompile, starting with 3.8–3.12 (the most common in malware), pattern-based structuring
  for `with`, `for`, comprehensions, `try`; other versions disassemble only.
- **Tests**: offline `tools/` script builds pyc fixtures for each supported version (uv-managed interpreters)
  with `dis` output as exact ground truth; PyInstaller fixtures (5.x, 6.x, onefile + onedir) committed.
- **Pitfalls**: magic numbers change within alpha / beta releases (table by magic, not by version string);
  jump arguments are bytes before 3.10 and instruction units after, some relative backward in 3.11+;
  PyInstaller forks with modified magic / cookie (malware) — search for the cookie shape, warn on unknown magic.

### 3.6 NSIS

- **Detect**: `firstheader` (flags, `0xDEADBEEF`, `NullsoftInst`, header size, data size) at a 512-byte aligned
  offset in the overlay.
- **T1**: header block (compressed: zlib / bzip2 / LZMA, solid or per-block), files from `ExtractFile`
  entries named by their output path (`$INSTDIR\app.exe`), uninstaller data, plugin DLLs (`$PLUGINSDIR`, open as
  PE members).
- **T2**: pages, sections (names, flags), install types, language tables, strings (NSIS 2 ANSI / NSIS 3
  Unicode, variable / shell-folder / language codes expanded), summary of registry writes, shortcuts,
  `Exec` / `ExecWait` / `ShellExecute` targets, plugin calls (`System::Call` strings shown in full).
- **T3**: entries (opcode + 6 params) decoded as an ISA over the decompressed header block; NSIS functions and
  sections are functions; `.nsi`-like syntax (`StrCpy $0 "..."`, `IntCmp`, `Call :label`). `script` row prints
  the whole reconstruction.
- **T4 (Later)**: structured script (if / loop recovery), cleaner reconstruction for re-compilation.
- **Tests**: offline-built fixtures with makensis 2.46 / 3.x (ANSI + Unicode, zlib / bzip2 / LZMA, solid),
  committed; ground truth = the source `.nsi`.
- **Pitfalls**: opcode numbering shifts with build options (`NSIS_CONFIG_LOG`, park / Unicode forks) — detect
  the variant by trying the candidate tables and scoring plausibility (7-Zip's approach); strings with embedded
  codes; file data offsets relative to the data block start.

### 3.7 Inno Setup

- **Detect**: SetupLdr offset table (`rDlPtS` + signature) in resource `RCDATA` 11111 (5.1.5+) or at a fixed file
  offset (older); setup-0 starts with the version string (`Inno Setup Setup Data (6.x.y) (u)`).
- **T1**: setup-0 header (zlib / bzip2 / LZMA / LZMA2 per version, CRC-checked blocks), setup-1 file chunks
  (compressed, optionally `CE_ENCRYPTED`), files named by their `DestDir` / `DestName` with `{app}` / `{sys}`
  constants, embedded `setup.exe` / uninstaller / DLLs as members.
- **T2**: `TSetupHeader` (app name / version / publisher, default dir, privileges, architectures, compression,
  password set?), entry lists (languages, messages, types, components, tasks, dirs, files, icons, ini,
  registry, install delete, uninstall delete, run, uninstall run) → `metadata` tables and the `script` row as
  an `.iss`-like reconstruction.
- **T3**: Pascal Script (`IFPS` magic) compiled code from `CompiledCodeText`: types, procs (imported +
  script), vars, bytecode decoder → listing with proc names (`InitializeSetup`, `CurStepChanged`, ...).
- **T4 (Later)**: Pascal-like reconstruction of the script.
- **Tests**: offline-built fixtures for 5.5 / 5.6 / 6.x (ANSI / Unicode, zlib / LZMA2, with `[Code]`) committed;
  ground truth = the source `.iss`.
- **Pitfalls**: record layouts change with almost every version: table-driven field layouts keyed by version
  (Delphi records: strings as length-prefixed, sets as bitmasks), written from the published format, no code
  copied from other tools; unknown versions → T1 file list only, with a warning.

### 3.8 MSI and Windows Installer files

**Recommendation: include, at T1 + T2 only.** MSI is a common malware delivery vehicle (custom actions run an
embedded DLL / EXE, VBScript / JScript or a command line), and the same reader covers `.msm`, `.msp`, `.mst`
and opens the door to other OLE files. There is no bytecode to decode.

- **Detect**: CFB magic `D0 CF 11 E0 A1 B1 1A E1` + MSI root CLSID; CAB `MSCF`; MSIX / AppX = zip with
  `AppxManifest.xml`.
- **T1**: CFB reader (header, FAT / mini-FAT / DIFAT, directory tree, 512 / 4096 sectors) → streams; MSI
  stream-name decoding (names packed into `U+3800`–`U+4840`); `Binary` and `Icon` table streams; embedded
  cabinets (`Media` table `#name` streams, external CABs listed); CAB reader (folders, files, MSZIP, **LZX**;
  Quantum flagged unsupported).
- **T2**: string pool (`_StringPool` / `_StringData`), `_Tables` / `_Columns` → every table generically
  (`metadata`); summary information stream (title, author, template = platform, revision = ProductCode);
  `Property` (ProductName, ProductVersion, Manufacturer); **CustomAction decoded by type bits** (source:
  Binary / File / Property / Directory; target: DLL / EXE / JScript / VBScript / command line; flags:
  deferred, no-impersonate = runs as SYSTEM, async), joined with `InstallExecuteSequence` / `InstallUISequence`
  conditions; `File` / `Component` / `Directory` → install paths; `Registry`, `ServiceInstall`.
- **Tests**: offline-built fixtures (WiX) with DLL / EXE / script custom actions, committed.
- **Pitfalls**: CFB sector chains with cycles (cap by sector count), mini-stream cutoff, MSI string pool with
  long-string flag; LZX window sizes per folder.

### 3.9 Node.js / JavaScript

- **Detect**: Node SEA (`NODE_SEA_BLOB` resource on PE, `NODE_SEA` section / segment on ELF / Mach-O, fuse
  string `NODE_SEA_FUSE_…`); `pkg` (payload + prelude placeholders `PAYLOAD_POSITION` / `PRELUDE_POSITION`,
  `/snapshot` virtual FS); nexe (`<nexe~~sentinel>` trailer); Bun (`\n---- Bun! ----\n` trailer or `.bun`
  section); Deno (`d3n0l4nd` marker, section / trailer by version); Electron `app.asar` (pickle header + JSON
  file tree) and `.asar.unpacked`.
- **T1**: embedded file trees → members (JS / JSON / `.node` addons as native members / wasm); SEA blob
  (main script, assets, code cache / snapshot flags).
- **T2**: `package.json` (name, version, main, dependencies), entry script, Node / Bun / Deno version from the
  runtime strings, embedded file list.
- **T3**: none. JS is shown as text (string search, xrefs to URLs / IPs via the Strings view). V8 bytecode /
  code cache (SEA `useCodeCache`, `pkg` without sources, bytenode `.jsc`) is detected and flagged as
  "compiled, not decoded" — no decompiling V8 bytecode (decided).
- **Tests**: SEA fixture built offline with the local `node` (`--experimental-sea-config` + `postject`); pkg /
  nexe / Bun / Deno fixtures built offline, committed if small, else in the local corpus (§5).
- **Pitfalls**: formats change with every runtime major version — detection by structure with a version note,
  unknown layouts → "payload found, layout unknown" + raw extract of the blob.

### 3.10 Perl

- **Detect**: PAR::Packer trailer (`\nPAR.pm\n` + offset), `FILE` records before an embedded zip; perl2exe and
  ActiveState PerlApp by stub strings (PerlApp payloads are obfuscated: detect only).
- **T1**: `FILE` records (`script/main.pl`, `lib/*.pm`, shared libs) and the zip → members; cached `par-*`
  temp layout not needed.
- **T2**: `META.yml` / `MANIFEST`, main script name, module list, Perl version from the bundled `perl5xx.dll`.
- **T3**: none (Perl ships source; `B::Bytecode` is dead).
- **Tests**: offline `pp` fixture (Strawberry Perl) committed.

### 3.11 Ruby

- **Detect**: OCRA signature (`41 B6 BA 4E`) at the end; Ruby Packer / Tebako (embedded squashfs / DwarFS
  image — detect, list if the FS is plain squashfs, else flag); `YARB` magic for compiled iseq binaries
  (bootsnap caches, `RubyVM::InstructionSequence#to_binary`).
- **T1**: OCRA op stream (create dir / file / set env / launch, optional LZMA) → members; Ruby DLLs as PE members.
- **T2**: script entry, launch command, env, gem list from `specifications/*.gemspec`.
- **T3 (optional, last)**: YARB reader + YARV decoder (per Ruby version, like Python).
- **Tests**: offline OCRA fixture committed.

### 3.12 Unity IL2CPP

- **Detect**: `GameAssembly.dll` (or `UnityPlayer.dll` + `GameAssembly.dll` pair; Linux `GameAssembly.so`);
  metadata at `<Game>_Data/il2cpp_data/Metadata/global-metadata.dat`, found next to the binary like a PDB
  (`--metadata <path>` override). Magic `0xFAB11BAF`, metadata version 24–31+ (field layouts per version).
- **T2**: Unity version (from `UnityPlayer.dll` / `globalgamemanagers`), metadata version, images
  (assemblies), type / method / field counts.
- **T3 (on existing x86)**: locate `g_CodeRegistration` / `g_MetadataRegistration` (scan `.data` for the
  structures and validate against the metadata counts; fall back to xrefs from `il2cpp_init`); name every
  method body (`Namespace.Class$$Method`), runtime invoker / generic instantiations, string literals (metadata
  usages → strings with xrefs), `MethodInfo*` / `Il2CppClass*` globals named, field offsets → struct types in
  `types/` for every class (`Class_o`, `Class_c`, `Class_Fields`) so the decompiler shows `this->fields.hp`.
- **T4 (Later)**: managed-aware decompile (hide `il2cpp_codegen_initialize_runtime_metadata`, null checks,
  array bounds checks), header export for other tools.
- **Tests**: a small Unity build is large: keep it in the local corpus (§5), commit only a minimal synthetic
  metadata file per version for the parser.
- **Pitfalls**: games encrypt / scramble `global-metadata.dat` (wrong magic, shuffled fields) → warn, keep the
  native analysis; metadata version 29+ split layouts (29.1, 31) — version table, not ifs.

### 3.13 .NET NativeAOT

- **Detect**: export `DotNetRuntimeDebugHeader` (.NET 7+), `RTR` module header reachable from it, runtime
  helper names in strings, managed sections (`.managed`, `hydrated` — verify per version).
- **T2**: runtime version, module header sections (by id, from the runtime's module-header definitions, pinned
  per .NET major version).
- **T3 (on existing x86)**: MethodTables (base type, interfaces, vtable slots → method pointers), type names
  from the reflection metadata blob when not trimmed, frozen string literals (`System.String` objects in the
  frozen region → strings with xrefs), runtime helpers (`Rhp*`, `RhNew*`, GC write barriers) named by
  signature + noreturn list, managed method names from the debug header / stack-trace metadata when present.
- **T4 (Later)**: vtable calls → virtual method names in the decompiler, type recovery from MethodTables.
- **Tests**: offline-built fixtures (.NET 8 / 9 / 10, with and without `IlcGenerateStackTraceData`), committed.
- **Pitfalls**: layouts change per .NET major version; trimmed builds have no reflection names → fall back to
  signature-matched runtime helpers only.

### 3.14 GraalVM native-image

- **Detect**: image heap section (`.svm_heap` on ELF; PE equivalent — verify), `graal_create_isolate` /
  `IsolateEnterStub` exports (shared libraries), `com.oracle.svm` strings.
- **T2**: GraalVM and Java versions (from the embedded properties), image kind (exe / shared library), GC.
- **T3 (on existing x86)**: walk the image heap: object header → hub (`DynamicHub` = `java.lang.Class`),
  recover class names from hubs, `java.lang.String` literals (byte[] + coder, Latin-1 / UTF-16) as strings
  with xrefs, vtables via hubs, method names when built with `-g` (DWARF, existing reader) or from the
  reflection metadata if registered.
- **T4 (Later)**: type recovery from hub layouts, virtual-call naming.
- **Tests**: offline-built fixtures (GraalVM CE 21 / 25, with and without `-g`) committed if small.
- **Pitfalls**: heap layout and hub fields change per GraalVM release and with compressed references; image
  heap is relocated at runtime (base-relative references) — treat as research, measure on fixtures first.

## 4. Milestones

After M12 (PLAN.md §8), each with tests passing and §14 numbers before it is marked done.

- **M13 — Foundations**: ISA table + `IsaRange` + `Func.isa`, x86 passes gated by ISA; module tables (§2.5) and
  their mapping into symbols / imports / classes / strings; bundle images with long segment names + layout
  version in `.pgdb`; container kinds + nesting + `!` member paths + overlay / resource / trailer probing;
  decompression budget; `extract`, `manifest`, `metadata`, `resources` rows; Manifest + Metadata panels;
  own bzip2 decoder.
- **M14 — .NET**: metadata + CIL disassembly + P/Invoke imports + resources + portable PDB names; single-file
  bundles; R2R native bodies named. First because it is the largest Windows target and the CLR header is
  already parsed.
- **M15 — Installers and Windows wrappers (T1 + T2)**: NSIS (+ script listing, T3), Inno (+ IFPS, T3), MSI /
  CFB / CAB (own LZX) / MSIX, PyInstaller / py2exe / cx_Freeze / Nuitka onefile, Node SEA / pkg / nexe / Bun /
  Deno / asar, Launch4j-style jar exes, PAR, OCRA.
- **M16 — JVM + Android**: class / jar / module reader + JVM disassembly; dex / apk / AXML / arsc / signing
  block + Dalvik disassembly.
- **M17 — Wasm + Python bytecode**: wasm module + disassembly + DWARF + linear-memory segment; `marshal` + code
  objects + per-version opcode tables + `dis` output for 2.7 / 3.0–3.14; optional YARV.
- **M18 — Native runtimes**: IL2CPP, NativeAOT, GraalVM passes. Needs nothing from M13, so it can be pulled
  forward or run in parallel at any time.
- **Later (T4)**, in this order: CFG / graph view for VM code (cheap once M13 exists) → Wasm decompile → CIL →
  JVM → Dalvik (shared stack / register → PIR lifting, managed emitter syntax) → Python (3.8–3.12) → NSIS / Inno
  script reconstruction.

## 5. Testing

- Fixtures in `tests/fixtures/` as today. Built by the build only when the toolchain is on every dev machine
  (in-box .NET Framework `csc` / `ilasm`, LLVM for wasm). Everything else (JDK, Android build-tools, .NET SDK,
  makensis, Inno, WiX, PyInstaller, Node tools, GraalVM, Perl / Ruby packers) is built offline by
  `tools/gen_managed_fixtures.*`, committed (size cap per fixture, e.g. 256 KiB), and regenerated on demand. The
  build never depends on these toolchains.
- Ground truth per format from the reference tool's own dump, generated with the fixture: `dis` (Python),
  `javap` (Java), `dexdump` (dex), `llvm-objdump` (wasm), `System.Reflection.Metadata` (.NET), the source
  `.nsi` / `.iss` (installers), the member list the packer wrote (containers). `peregrine-tests` compares
  instruction streams, method / type counts and member lists exactly.
- Real-world samples (large Unity games, big apks, real installers) live in a local, uncommitted corpus
  (`%PEREGRINE_CORPUS%`); a `--corpus` test mode reports load success, timings and warnings for §14.
- Fuzzing: one mutation target per parser (dex, class, CIL bodies + metadata, wasm, marshal, AXML, CFB, CAB,
  NSIS, Inno, IFPS, each container trailer).
- Performance targets (to confirm when measured): open + T3 of a 10 MB .NET assembly or a 20 MB apk in under a
  second; listing a 500-member PyInstaller archive without unpacking members until opened.

## 6. Open questions

- Decompiler output for managed code (T4): C-like pseudocode with managed call syntax (keeps PLAN.md §1.2
  "C output only") or per-language printers (C# / Java / Python)? Decide before the first T4 work.
- Brotli decoder for `pkg --compress Brotli` (own decoder ~1.5k lines with its static dictionary) or flag as
  unsupported?
- Inno / zip password decryption with a user-given password: in scope (T1) or Later?
- ARM code in apks / IL2CPP Android builds stays out (PLAN.md §1.2: x86 only); list-only is the plan — confirm.
- Ruby YARV disassembly: worth the per-version tables, or extraction only?
- One program per bundle (jar / apk as one bundle image, §2.3) vs one program per member — bundle chosen for
  cross-class xrefs; revisit if huge apks (> 100 MB of dex) are slow.

## 7. Not in this plan (candidates for later)

AutoIt (`AU3!EA06`), AutoHotkey, Lua / LuaJIT bytecode, VB5/6 P-code, Delphi / C++Builder RTTI + DFM, Flash
(ABC), Erlang BEAM, OCaml bytecode, Godot `.pck` / GDScript, PHP (ionCube / Zend Guard), Tcl starpacks, Flutter /
Dart AOT snapshots, Office VBA p-code (would reuse the CFB reader from §3.8), V8 bytecode decompilation
(decided out).
