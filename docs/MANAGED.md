# Managed, bytecode and packaged formats — plan

Living doc, same rules as [DESIGN.md](DESIGN.md) (terse, decisions dated, measured numbers once they exist).
Written 2026-12-01. It replaces the "Managed / bytecode formats" bullet of DESIGN.md §1.2: the formats below are
now in scope, scheduled after M12 as M13–M18 (§4).

## 1. Scope

Decided 2026-12-01: support only what lifts into PIR or reuses the existing native pipeline, plus what is cheap
to add on top. Nothing that needs its own decompiler.

| Group | Formats | Planned | Later |
|---|---|---|---|
| **A. Bytecode that lifts into PIR** | WebAssembly, .NET CIL, Dalvik, JVM | Extraction, manifest / metadata, disassembly | Analysis + decompilation through PIR (§2.8): reuses SSA, data flow, structuring and the emitter |
| **B. Native code with runtime metadata** | Unity IL2CPP, .NET NativeAOT, GraalVM native-image, .NET ReadyToRun code, payload DLLs / EXEs inside MSI / NSIS / Inno | Metadata parsing → names, prototypes, types, strings on the existing x86 analysis and decompiler | Runtime idioms in the decompiler (helpers, barriers, casts) |
| **C. Cheap extras** | Python (PyInstaller / py2exe / cx_Freeze / Nuitka onefile / `.pyc`), Node.js / JS wrappers, Perl (PAR), Ruby (OCRA), MSI, NSIS, Inno Setup | Extraction, manifest, and Python bytecode disassembly (`dis`-style) | — (never decompiled) |

Tiers used below:

| Tier | What | Output |
|---|---|---|
| **T1 Extract** | Detect the wrapper / container / installer, list its members, unpack them (decompress; decrypt when the key is in the file) | Members tree, `extract`, members open as programs |
| **T2 Manifest** | The format's description of itself: entry point, dependencies, versions, permissions, install actions, resources | `manifest` / `metadata` / `resources` rows, Summary panel section |
| **T3 Disassembly** | Bytecode decoder + formatter, methods as functions, operands resolved to names, branch targets as labels, method-level xrefs, EH regions | `funcs`, `disasm`, `xrefs`, listing, hex |
| **T4 Later** | CFG / graph view, stack + type analysis, lifting to PIR, decompilation (group A only) | Graph, IL, decompiler panels |

| Format | Group | T1 Extract | T2 Manifest | T3 Disassembly | T4 Later |
|---|---|---|---|---|---|
| **WebAssembly** | A | Standalone `.wasm`; embedded in JS bundles / asar | Sections, imports / exports, `name` / `producers` / `target_features`, DWARF | Text-format style incl. SIMD / atomics / bulk / refs / EH | Decompile (first target) |
| **.NET CIL** | A | Single-file bundles, embedded resources, `.resources` | Assembly + refs, ECMA-335 tables, P/Invoke, resources, portable PDB | CIL (ildasm syntax) | Decompile |
| **Android (Dalvik)** | A | `.apk`, `.apks` / `.xapk`; x86 native libs as ELF members | `AndroidManifest.xml` (binary XML), `resources.arsc`, signing block | Dalvik (smali-like syntax) | Decompile |
| **Java (JVM)** | A | `.jar` (+ nested fat jars), exe wrappers (Launch4j, exe4j, JSmooth, WinRun4J) | `MANIFEST.MF`, `module-info`, multi-release, services | JVM bytecode (javap syntax) | Decompile |
| **Unity IL2CPP** | B | `global-metadata.dat` found next to `GameAssembly.dll` | Unity / metadata version, assemblies | Existing x86: methods named, string literals, class structs | Runtime idioms |
| **.NET NativeAOT** | B | — | Runtime version, module headers | Existing x86: MethodTables, frozen strings, runtime helpers named | Runtime idioms |
| **GraalVM native-image** | B | — | GraalVM / Java version, image heap layout | Existing x86: hubs (classes), heap strings, entry points named | Runtime idioms |
| **.NET ReadyToRun** | B | — | (with the assembly, above) | Existing x86: precompiled bodies named from `MethodDefEntryPoints` | — |
| **Python** | C | PyInstaller, py2exe, cx_Freeze, Nuitka onefile, PyOxidizer, `.pyz` | Python version, TOC, entry scripts, bundled packages + DLLs | CPython bytecode 2.7, 3.0–3.14 (`dis` syntax) | — |
| **NSIS** | C | Installer overlay, zlib / bzip2 / LZMA, solid / non-solid; plugin + payload DLLs as members | Pages, sections, files, registry / shortcut / exec actions, flat command listing | — | — |
| **Inno Setup** | C | `setup-0` / `setup-1`, all compressions; encrypted files flagged; payload DLLs as members | Setup header, files, dirs, registry, run / uninstall entries, tasks | — | — |
| **MSI** (+ `.msm`, `.msp`, CAB, MSIX) | C | CFB streams, embedded cabinets (MSZIP + LZX), Binary table; custom-action DLLs / EXEs as members | All tables, `CustomAction` decoded by type, sequences, properties | — | — |
| **Node.js / JS** | C | Node SEA, `pkg`, `nexe`, Bun `--compile`, Deno `compile`, Electron `.asar` | `package.json`, entry, runtime version, file tree | — (source shown as text; V8 bytecode flagged only) | — |
| **Perl** | C | PAR::Packer (`pp`); perl2exe / PerlApp detected | `META.yml`, `MANIFEST`, main script, module list | — (source) | — |
| **Ruby** | C | OCRA; Ruby Packer / Tebako detected | Script entry, gem list | — (source) | — |

**Out of scope** (decided 2026-12-01, not planned at any tier): decompiling Python, NSIS or Inno Setup scripts;
Inno Pascal Script (IFPS) bytecode; Ruby YARV bytecode; V8 bytecode / code cache; JS deobfuscation;
deobfuscation of .NET / Java / Android obfuscators (detected and flagged only); ART `.oat` / `.vdex`; ARM code
inside apks or IL2CPP Android builds (x86 only, DESIGN.md §1.2). More candidates that were considered: §7.

## 2. Design

### 2.1 Three kinds of input

1. **Wrappers / containers / installers** (PyInstaller, NSIS, Inno, MSI, SEA, PAR, OCRA, Launch4j, .NET bundles,
   jar / apk / asar): a native stub plus a payload. These become **container kinds** (§2.2). The stub keeps
   opening as a native program; the payload's members open as their own programs.
2. **Bytecode modules** (group A + `.pyc`): a new **ISA** (§2.4) plus **module tables** (§2.5) filled by a format
   loader.
3. **Native code with runtime metadata** (group B): stays x86 and gains **analysis passes** that read the
   runtime's structures and feed names, prototypes, types, strings and seeds into the existing tables. Needs
   nothing from §2.4, so it can be built at any time (§4).

### 2.2 Containers

- New `ContainerKind` rows in `fmt/container.*`: `CT_DOTNET_BUNDLE`, `CT_PYINSTALLER`, `CT_PYZ`, `CT_PY2EXE`,
  `CT_NSIS`, `CT_INNO`, `CT_CFB` (MSI and friends), `CT_CAB`, `CT_ASAR`, `CT_NODE_SEA`, `CT_PKG`, `CT_NEXE`,
  `CT_BUN`, `CT_DENO`, `CT_PAR`, `CT_OCRA`, `CT_JAR_EXE` (zip in an overlay with shifted offsets). Jar / apk /
  xapk / msix stay `CT_ZIP` and set a `subkind` that tells the manifest code what to look for.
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
| **Real image** | .NET PE (IL bodies and metadata are inside sections), group B | Real RVA |
| **Flat file** | Standalone `.class`, `.dex`, `.wasm`, `.pyc` | File offset (base 0, one segment) |
| **Bundle image** | jar, apk (all dex files), PYZ / PyInstaller (all pyc) | Members laid out back to back, 16-byte aligned, one segment per member |

- `Segment.name[12]` is too short for `com/example/app/MainActivity.class`: segments gain `const char* long_name`
  (arena), shown wherever the segment name is shown today.
- The bundle layout must be **deterministic and versioned** (member order = container order, then path), with
  the layout version saved in the `.pgdb`. A layout change migrates user records by `(member, offset)`; without
  that, renames would silently move.
- **Wasm** gets a second segment after the file: the linear-memory image built from the active data segments
  at `mem_base` (`i32.const` addresses used by loads / stores → `Rva mem_base + addr`), so string and data xrefs
  work like on native code. The PIR lifter (§2.8) uses the same mapping for `LS_MEM`.
- Bundle images are read-only: patching and export of patched files stay native-only.

### 2.4 ISA seam

Today `arch/x86.*` (Zydis) is the only decoder. Add a C-style ISA table, no virtuals:

```cpp
enum Isa : u8 { ISA_X86_16, ISA_X86, ISA_X64, ISA_WASM, ISA_CIL, ISA_DALVIK, ISA_JVM, ISA_PYC };

struct IsaDesc {                         // one static row per Isa (vm/isa.cpp)
    const char* name;
    u8 max_len;                          // longest instruction (switch payloads are decoded separately)
    bool (*decode)(const IsaCtx*, const u8* p, u32 avail, Rva rva, VmInsn* out);   // length, flow, opcode, operands
    u32 (*format)(const IsaCtx*, const VmInsn*, Tok* toks, u32 cap);                // token stream (§6.6 Tok)
    bool (*lift)(LiftCtx*, const VmInsn*);                                           // PIR lifter, null until T4
};
struct IsaRange { Rva rva; u32 size; u8 isa; };   // Image: code ranges whose ISA differs from the image default
```

- `IsaCtx` carries what the decoder needs to name operands: the module tables (§2.5), the Python version.
  Decoders never allocate; they read the bytes they are given and bounds-check every operand.
- The compact `Insn` record (`rva, len, flow, mnemonic, target, block`) is reused: `mnemonic` is the per-ISA
  opcode id, `flow` uses the same `InsnFlow` values. Re-decode on demand, as for x86.
- **Mixed images** (.NET mixed-mode, ReadyToRun): `IsaRange` marks the IL bodies, so the x86 passes skip them
  (treated as data) and the IL passes skip native code. `Func` gains an `isa` byte.
- **Discovery** is mostly free: method extents come from metadata (code size), branch targets from the
  decoder, switch targets from `switch` / `tableswitch` / `lookupswitch` / `packed-switch` / `br_table`
  operands (straight into the existing switch tables, no slicing), EH regions from the format's clause
  tables (into the existing EH tables / `eh` row). No gap analysis or prologue heuristics for bytecode.
- `analysis/` pipeline: passes check `Func.isa`; x86-only passes (frames, VSA, crypto, syscalls, sigs) are
  skipped for VM code, generic ones (xrefs, strings, names, CFG) run on all.
- `ISA_PYC` stops at T3: no `lift`, no CFG beyond branch labels.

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
- **Java family**: JVM and Dalvik share the class model (classes, fields, methods, access flags), type
  descriptors (`Ljava/lang/String;`) and generic signatures, annotations, Kotlin `@Metadata`, and later the Java
  library knowledge for idioms (`StringBuilder` chains). Two front ends (class / jar and dex / apk) fill the same
  tables; there is no dex → class conversion (dex2jar-style conversion loses information).
- Names are stored as written in the file (`Ljava/lang/String;`, `System.Collections.Generic.List`1`); a small
  per-format pretty printer gives the display form (`java.lang.String`, `List<T>`), like `Symbol.display` for
  demangled C++ names.
- Signatures are decoded on demand from the blob / descriptor string, never stored decoded.
- T4: managed types map into `types/` as `TK_CLASS` records (fields, base, interfaces) so the decompiler and
  struct views use them.

### 2.6 Manifests and metadata

- One `ManifestDoc`: a small key / value tree (section → key → value, value may be a list), built by the format
  code. The `manifest` row prints it (text / JSON), the Summary panel shows it, MCP gets it as one tool.
- Raw tables go through one generic `metadata` row (`metadata <file> [--table T] [--filter S]`): .NET metadata
  tables, MSI tables, dex sections, wasm sections, class-file constant pool, Inno entry lists, NSIS commands.
  Columns come from a static column table per format, so CLI / JSON / GUI table views are generated, not
  hand-written.
- `resources`: .NET manifest resources (+ entries of `.resources` files), Android `resources.arsc`, Java
  resources in a jar, PE resources (already parsed by `pe_extra`, folded in).

### 2.7 Front ends

- CLI / MCP: existing rows dispatch on the ISA and module tables (`funcs`, `func`, `disasm`, `xrefs`, `strings`,
  `imports`, `classes`, `eh`, `members`, `info`); new rows `extract`, `manifest`, `metadata`, `resources`.
  Every new row is one function + one `CmdDesc` (CLAUDE.md).
- GUI: listing, hex, xrefs, symbol tree (namespaces / packages → types → methods), Members panel (nested tree +
  extract), a Manifest panel (`ManifestDoc` tree), a Metadata panel (generic table view). Graph / IL /
  decompiler panels for group A are T4.

### 2.8 Lifting to PIR (T4, group A)

Group A is chosen because each VM maps onto PIR with a new front end only; SSA, data-flow passes, structuring,
variables and the token emitter (DESIGN.md §6.6) are reused.

| VM | Lift | Types |
|---|---|---|
| **Wasm** | Easiest: locals → `LS_REG`-like locations, operand-stack depth is static per instruction, linear memory → `LS_MEM` (§2.3), ops map almost 1:1, control flow already structured | Exact (i32 / i64 / f32 / f64 / v128); names + types from `name` and DWARF |
| **CIL** | Stack depth known per instruction → each stack slot becomes a location; EH clauses → try / catch regions | Exact from metadata; no type recovery |
| **Dalvik** | VM registers → PIR registers directly | Inferred: registers are untyped (`const/4 v0, 0` is `0` or `null`) |
| **JVM** | Like CIL | `StackMapTable` gives types at merge points |

- **New PIR ops** (object model + exceptions): `P_NEW`, `P_MCALL` (method id, virtual / static / interface /
  special), `P_FLOAD` / `P_FSTORE` (field id), `P_ALOAD` / `P_ASTORE` / `P_ALEN` (arrays), `P_CAST`,
  `P_INSTOF`, `P_BOX` / `P_UNBOX`, `P_THROW`, `P_MONITOR` (enter / exit). Wasm needs none of them (its calls and
  memory ops are ordinary PIR); `call_indirect` uses the existing indirect call.
- **Exceptions**: EH clauses become a region tree that the structuring pass turns into `try` / `catch` /
  `finally`, as MSVC EH is shown today.
- **javac idioms** (JVM, most of the work): duplicated `finally` blocks, `invokedynamic` lambdas and string
  concatenation, string / enum switches, synthetic accessors. D8 / R8 desugar lambdas into synthetic classes
  (Dalvik), so the Java family shares part of this.
- **Emitter**: C-like output with managed call syntax (`obj.Method(a)`, `new T(a)`, field access with `.`).
  Whether to add C# / Java printers is open (§6).
- Order: graph views for bytecode (cheap once M13 exists) → Wasm → CIL → Dalvik → JVM.

### 2.9 Decompressors and crypto

| Need | Used by | Status |
|---|---|---|
| inflate / zlib / gzip | jar, apk, PyInstaller, PYZ, py2exe, NSIS, Inno, CAB MSZIP, .NET bundles (.NET 6+), portable PDB, `.resources` | Have (`core/inflate.cpp`) |
| LZMA / LZMA2 | NSIS, Inno (LZMA2 since 5.3), OCRA | Have (vendored LZMA SDK incl. `Lzma2Dec`) |
| zstd | Nuitka onefile, zip method 93 | Have (vendored) |
| bzip2 | NSIS, old Inno | **New**: own decoder, `core/bzip2.cpp` |
| LZX | CAB inside MSI (most Windows Installer packages) | **New**: own decoder, `core/lzx.cpp` |
| Brotli | `pkg --compress Brotli` | Open question (§6) |
| AES | PyInstaller < 6 `--key` (key is in the archive) | Win32 BCrypt (Windows SDK, no new dependency) |
| SHA-1 / SHA-256 / MD5 | Signing-block digests, Inno checksums, bundle ids | Win32 BCrypt |

Inno encrypted files (ARC4 / XChaCha20, password needed) are listed with `CE_ENCRYPTED` and not decrypted.

### 2.10 Untrusted input

Same rules as every loader (CLAUDE.md): every offset and size bounds-checked, warnings instead of failures.
Additional limits for these formats: one decompression budget per opened file (ratio and absolute cap, default
4 GiB unpacked) against zip / LZMA bombs; container nesting depth 8; recursion depth cap for Python `marshal`,
binary XML, custom-attribute blobs and generic signatures; cycle checks for metadata links (type `extends`
chains, nested types, dex class hierarchy). The fuzzers (DESIGN.md §11) get one mutation target per new parser.

## 3. Formats

Each section: **Detect**, then the tiers that apply, **Tests**, **Pitfalls**.

### 3.1 WebAssembly (group A)

- **Detect**: `\0asm` + version 1 (component model layer `0x0d 0x00 0x01 0x00`: detected and listed only).
  Embedded wasm in JS bundles: base64 `AGFzbQ` prefix / `Uint8Array` literals → offered as members.
- **T1**: extraction of embedded modules from JS / HTML / asar members.
- **T2**: sections (type, import, function, table, memory, global, export, start, element, code, data,
  datacount, tag), custom sections: `name` (module / function / local / label / type / global names), `producers`
  (toolchain: Emscripten / rustc / clang / Go / AssemblyScript), `target_features`, `sourceMappingURL`, DWARF
  custom sections → the existing DWARF reader (DESIGN.md §6.11).
- **T3**: decoder for MVP + sign-extension, saturating conversions, multi-value, bulk memory, reference types,
  SIMD (`0xFD`), threads / atomics (`0xFE`), exceptions (`try_table` and legacy `try` / `catch`), tail calls,
  memory64, multi-memory; GC (`0xFB`) Later. Text-format-style listing, `br_table` as a switch, structured
  blocks shown with nesting, names from `name` + demangled (Itanium / Rust demanglers already exist).
- **T4**: first decompile target (§2.8). The code is usually compiled from C / C++ / Rust, so C output is the
  right language.
- **Tests**: fixtures built by the build with the LLVM on this machine (`clang --target=wasm32`, `wasm-ld`);
  `llvm-objdump -d` output as ground truth for the decoder.
- **Pitfalls**: LEB128 everywhere (bounds + max length), function index space = imports first; data
  segments with non-constant offsets (`global.get`) can't be placed in the linear-memory segment (listed only).

### 3.2 .NET CIL (group A) and ReadyToRun (group B)

- **Detect**: PE CLR header (already flagged by `pe_extra`). Single-file bundle: 32-byte marker (SHA-256 of
  `.net core bundle`) in the apphost, preceded by the bundle-header offset. R2R: `ManagedNativeHeader` →
  `RTR` (`0x00525452`) header.
- **T1**: single-file bundle manifest (versions 1–6+: entries with offset / size / compressed size / type /
  path; deflate since .NET 6) → members (assemblies open as .NET programs, native DLLs as PE); manifest
  resources (embedded blobs) and `.resources` files (ResourceReader format: names, types, values) extractable.
- **T2**: metadata root + streams (`#~` and uncompressed `#-`, `#Strings`, `#US`, `#Blob`, `#GUID`, `#Pdb`),
  all tables with coded indices and the heap-size flags; assembly name / version / culture / public key token,
  AssemblyRefs, ModuleRefs + ImplMap (**P/Invoke → imports**: `user32.dll!MessageBoxW`), target framework
  (`TargetFrameworkAttribute`), custom attributes decoded (fixed args + named args), entry point token,
  `InternalsVisibleTo`; debug directory: portable PDB (embedded `MPDB` deflate blob or next to the file) for
  local names and sequence points; Windows PDB for mixed-mode stays M4's reader. Obfuscators (ConfuserEx,
  .NET Reactor, Eazfuscator markers) detected as Summary warnings.
- **T3**: method bodies (tiny / fat headers, local signature, EH clauses small / fat), CIL decoder (all
  one-byte and `0xFE`-prefixed opcodes, `switch` tables, prefixes `constrained.` / `volatile.` / `tail.` /
  `unaligned.` / `readonly.` / `no.`), ildasm-style output with resolved tokens
  (`call instance void [System.Console]System.Console::WriteLine(string)`), `ldstr` literals, field / method
  xrefs, generic instantiations (`MethodSpec`, `TypeSpec`).
- **ReadyToRun (group B)**: `MethodDefEntryPoints` name the precompiled native bodies (x64), which stay x86
  functions in the same program with prototypes from the method signatures.
- **T4**: lift (§2.8), types exactly from metadata.
- **Tests**: fixtures built by the build with the in-box .NET Framework `csc.exe` / `ilasm.exe`
  (`C:\Windows\Microsoft.NET\Framework64\v4.0.30319`, present on every Windows 10 / 11): C# fixture with
  generics, nested types, P/Invoke, resources, exceptions; ilasm fixture for every opcode. Modern .NET
  (single-file, R2R, NativeAOT) fixtures are built offline with the .NET SDK by a `tools/` script and committed
  (small apps, `PublishTrimmed`). Ground truth: `System.Reflection.Metadata` dump generated offline.
- **Pitfalls**: `#-` (uncompressed / ENC) tables have extra pointer tables; heap index sizes (2 / 4 bytes) and
  coded-index widths depend on row counts; tiny vs fat header alignment; `switch` targets relative to the end of
  the instruction; IL bodies sit inside `.text` next to x86 stubs (mixed images).

### 3.3 Android / Dalvik (group A, Java family)

- **Detect**: `dex\n035\0` … `dex\n041\0`; apk = zip with `AndroidManifest.xml` + `classes.dex`; `.apks` /
  `.xapk` = zip of apks.
- **T1**: apk members; multidex (`classes2.dex` …) as one bundle image; `lib/x86/*.so` and `lib/x86_64/*.so`
  open as ELF members (works today; ARM libs listed, not analysed); split apks nested.
- **T2**: binary XML (AXML: string pool, resource map, namespaces, elements) → text XML; manifest summary
  (package, version code / name, min / target SDK, permissions, activities / services / receivers / providers,
  exported components, intent filters, `android:debuggable`, `usesCleartextTraffic`); `resources.arsc`
  (packages, types, configs) to resolve `@string/` / `@0x7f…` references; APK Signing Block (v2 / v3 / v3.1 /
  v4 listed: signer certificate subject + digests) and v1 `META-INF/*.RSA`.
- **T3**: dex reader (header, string / type / proto / field / method ids, class defs, class data with
  ULEB128s, code items, tries + handlers, debug info for line numbers and local names, encoded values and
  annotations, hidden-api flags in 039+); Dalvik decoder (all instruction formats `10x` … `51l`, `35c` / `3rc` /
  `45cc` / `4rcc`, payload pseudo-instructions `packed-switch` / `sparse-switch` / `fill-array-data`),
  smali-like output with resolved ids.
- **T4**: lift (§2.8) with register type inference.
- **Tests**: fixtures built offline (`d8` from build-tools) and committed with `dexdump -d` as ground truth;
  a hand-built AXML / arsc corpus for the decoders.
- **Pitfalls**: AXML string pool in UTF-8 or UTF-16 with two length encodings; malware uses malformed AXML that
  Android tolerates but parsers reject (bad chunk sizes, junk attributes) — degrade, don't fail; payload
  pseudo-instructions sit inside the code array and must not be decoded as code.

### 3.4 Java / JVM (group A, Java family)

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
- **T4**: lift (§2.8) with `StackMapTable` types; javac idioms; Kotlin `@Metadata` for names / nullability.
- **Tests**: no JDK on the build machine: fixtures compiled offline by a `tools/` script (javac 8 / 17 / 21+)
  and committed with a `javap -c -p -v` dump as ground truth.
- **Pitfalls**: `long` / `double` constant-pool entries take two slots; modified UTF-8 (NUL as `C0 80`,
  surrogate pairs as 6 bytes); `tableswitch` padding is relative to the method start.

### 3.5 Unity IL2CPP (group B)

- **Detect**: `GameAssembly.dll` (or `UnityPlayer.dll` + `GameAssembly.dll` pair; Linux `GameAssembly.so`);
  metadata at `<Game>_Data/il2cpp_data/Metadata/global-metadata.dat`, found next to the binary like a PDB
  (`--metadata <path>` override). Magic `0xFAB11BAF`, metadata version 24–31+ (field layouts per version).
- **T2**: Unity version (from `UnityPlayer.dll` / `globalgamemanagers`), metadata version, images
  (assemblies), type / method / field counts.
- **Analysis (existing x86)**: locate `g_CodeRegistration` / `g_MetadataRegistration` (scan `.data` for the
  structures and validate against the metadata counts; fall back to xrefs from `il2cpp_init`); name every
  method body (`Namespace.Class$$Method`) with a prototype, runtime invokers / generic instantiations, string
  literals (metadata usages → strings with xrefs), `MethodInfo*` / `Il2CppClass*` globals named, field offsets
  → struct types in `types/` for every class (`Class_o`, `Class_c`, `Class_Fields`) so the decompiler shows
  `this->fields.hp`.
- **Later**: runtime idioms in the decompiler (hide `il2cpp_codegen_initialize_runtime_metadata`, null checks,
  array bounds checks), header export for other tools.
- **Tests**: a Unity build is large: keep it in the local corpus (§5), commit only a minimal synthetic metadata
  file per version for the parser.
- **Pitfalls**: games encrypt / scramble `global-metadata.dat` (wrong magic, shuffled fields) → warn, keep the
  native analysis; metadata version 29+ split layouts (29.1, 31) — version table, not ifs.

### 3.6 .NET NativeAOT (group B)

- **Detect**: export `DotNetRuntimeDebugHeader` (.NET 7+), `RTR` module header reachable from it, runtime
  helper names in strings, managed sections (`.managed`, `hydrated` — verify per version).
- **T2**: runtime version, module header sections (by id, from the runtime's module-header definitions, pinned
  per .NET major version).
- **Analysis (existing x86)**: MethodTables (base type, interfaces, vtable slots → method pointers), type names
  from the reflection metadata blob when not trimmed, frozen string literals (`System.String` objects in the
  frozen region → strings with xrefs), runtime helpers (`Rhp*`, `RhNew*`, GC write barriers) named by
  signature + noreturn list, managed method names from stack-trace metadata when present.
- **Later**: runtime idioms (helpers, write barriers, type checks shown as casts), virtual calls named through
  MethodTables.
- **Tests**: offline-built fixtures (.NET 8 / 9 / 10, with and without `IlcGenerateStackTraceData`), committed.
- **Pitfalls**: layouts change per .NET major version; trimmed builds have no reflection names → fall back to
  signature-matched runtime helpers only.

### 3.7 GraalVM native-image (group B)

- **Detect**: image heap section (`.svm_heap` on ELF; PE equivalent — verify), `graal_create_isolate` /
  `IsolateEnterStub` exports (shared libraries), `com.oracle.svm` strings.
- **T2**: GraalVM and Java versions (from the embedded properties), image kind (exe / shared library), GC.
- **Analysis (existing x86)**: walk the image heap: object header → hub (`DynamicHub` = `java.lang.Class`),
  class names from hubs, `java.lang.String` literals (byte[] + coder, Latin-1 / UTF-16) as strings with xrefs,
  vtables via hubs, method names when built with `-g` (DWARF, existing reader) or from registered reflection
  metadata.
- **Later**: virtual calls named through hubs.
- **Tests**: offline-built fixtures (GraalVM CE 21 / 25, with and without `-g`) committed if small.
- **Pitfalls**: heap layout and hub fields change per GraalVM release and with compressed references; the image
  heap is relocated at runtime (base-relative references); names from stripped images are the research-heavy
  part — measure on fixtures before promising more than strings + classes.

### 3.8 Python (group C)

- **Detect**: PyInstaller cookie `MEI\014\013\012\013\016` (2.0 / 2.1+ cookie layouts) at the overlay end;
  `PYZ\0`; py2exe `PYTHONSCRIPT` resource + zip in the exe; cx_Freeze (`library.zip` appended or next to the
  exe, `__startup__`); Nuitka onefile (payload after the stub, zstd-compressed) — Nuitka standalone is native C
  (strings + module names only); PyOxidizer (`pyembed` packed resources); zipapp / `.pyz` (`#!` + zip); `.pyc` by
  magic number.
- **T1**: CArchive TOC → members (pyc / pyz / binaries / data / zip / splash); PYZ → pyc entries
  (header-less: rebuild the 16-byte pyc header from the Python version found in the cookie / bundled
  `pythonXY.dll`); AES-encrypted PYZ (PyInstaller < 6, key stored in `pyimod00_crypto_key`) decrypted; bundled
  DLLs / pyds open as PE members.
- **T2**: Python version, PyInstaller version, entry scripts (`pyiboot*`, `pyi_rth_*` vs the user's script),
  bundled package list with versions (`*.dist-info`), runtime options.
- **T3**: `marshal` reader (all types incl. refs / `FLAG_REF`, small tuples, ASCII interned strings), code
  objects per version (2.7, 3.0–3.14 field layouts), per-version opcode tables generated offline from CPython's
  `opcode` / `_opcode_metadata` into `vm/pyc_opcodes.inc`; `dis`-style output with resolved consts / names /
  locals / free vars, inline `CACHE` entries (3.11+) hidden, exception table (3.11+), line table (`co_lnotab`,
  `co_linetable` 3.10 / 3.11+ formats). Each code object is a function; nested code objects (functions,
  classes, comprehensions) become child functions. String constants feed the Strings view.
- **Not planned**: CFG beyond branch labels, decompilation.
- **Tests**: offline `tools/` script builds pyc fixtures for each supported version (uv-managed interpreters)
  with `dis` output as exact ground truth; PyInstaller fixtures (5.x, 6.x, onefile + onedir) committed.
- **Pitfalls**: magic numbers change within alpha / beta releases (table by magic, not by version string);
  jump arguments are bytes before 3.10 and instruction units after, some relative backward in 3.11+;
  PyInstaller forks with modified magic / cookie (malware) — search for the cookie shape, warn on unknown magic.

### 3.9 NSIS (group C)

- **Detect**: `firstheader` (flags, `0xDEADBEEF`, `NullsoftInst`, header size, data size) at a 512-byte aligned
  offset in the overlay.
- **T1**: header block (compressed: zlib / bzip2 / LZMA, solid or per-block), files from `ExtractFile`
  commands named by their output path (`$INSTDIR\app.exe`), uninstaller data, plugin DLLs (`$PLUGINSDIR`) and
  payload EXEs / DLLs open as PE members (group B: the existing pipeline).
- **T2**: pages, sections (names, flags), install types, language tables, strings (NSIS 2 ANSI / NSIS 3
  Unicode, variable / shell-folder / language codes expanded), registry writes, shortcuts, `Exec` / `ExecWait`
  / `ShellExecute` targets, plugin calls (`System::Call` strings shown in full). The command table has to be
  decoded to name the files anyway, so a **flat command listing** (one line per command, jumps as indices) is
  shown in the `metadata` view; no script reconstruction.
- **Tests**: offline-built fixtures with makensis 2.46 / 3.x (ANSI + Unicode, zlib / bzip2 / LZMA, solid),
  committed; ground truth = the file list and actions in the source `.nsi`.
- **Pitfalls**: opcode numbering shifts with build options (`NSIS_CONFIG_LOG`, park / Unicode forks) — detect
  the variant by trying the candidate tables and scoring plausibility (7-Zip's approach); strings with embedded
  codes; file data offsets relative to the data block start.

### 3.10 Inno Setup (group C)

- **Detect**: SetupLdr offset table (`rDlPtS` + signature) in resource `RCDATA` 11111 (5.1.5+) or at a fixed file
  offset (older); setup-0 starts with the version string (`Inno Setup Setup Data (6.x.y) (u)`).
- **T1**: setup-0 header (zlib / bzip2 / LZMA / LZMA2 per version, CRC-checked blocks), setup-1 file chunks
  (compressed, optionally `CE_ENCRYPTED`), files named by their `DestDir` / `DestName` with `{app}` / `{sys}`
  constants, embedded `setup.exe` / uninstaller / payload DLLs as PE members (group B).
- **T2**: `TSetupHeader` (app name / version / publisher, default dir, privileges, architectures, compression,
  password set?), entry lists (languages, messages, types, components, tasks, dirs, files, icons, ini,
  registry, install delete, uninstall delete, run, uninstall run) → `metadata` tables. The `[Code]` section
  is reported as present (size, proc names from the IFPS header) but not disassembled.
- **Tests**: offline-built fixtures for 5.5 / 5.6 / 6.x (ANSI / Unicode, zlib / LZMA2) committed; ground truth =
  the source `.iss`.
- **Pitfalls**: record layouts change with almost every version: table-driven field layouts keyed by version
  (Delphi records: strings as length-prefixed, sets as bitmasks), written from the published format, no code
  copied from other tools; unknown versions → file list only, with a warning.

### 3.11 MSI and Windows Installer files (group C)

Included at T1 + T2: MSI is a common malware delivery vehicle (custom actions run an embedded DLL / EXE,
VBScript / JScript or a command line), and the same reader covers `.msm`, `.msp` and `.mst`. Embedded DLL / EXE
custom actions open as native programs (group B).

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
  conditions; `File` / `Component` / `Directory` → install paths; `Registry`, `ServiceInstall`. Script custom
  actions are shown as text.
- **Tests**: offline-built fixtures (WiX) with DLL / EXE / script custom actions, committed.
- **Pitfalls**: CFB sector chains with cycles (cap by sector count), mini-stream cutoff, MSI string pool with
  long-string flag; LZX window sizes per folder.

### 3.12 Node.js / JavaScript (group C)

- **Detect**: Node SEA (`NODE_SEA_BLOB` resource on PE, `NODE_SEA` section / segment on ELF / Mach-O, fuse
  string `NODE_SEA_FUSE_…`); `pkg` (payload + prelude placeholders `PAYLOAD_POSITION` / `PRELUDE_POSITION`,
  `/snapshot` virtual FS); nexe (`<nexe~~sentinel>` trailer); Bun (`\n---- Bun! ----\n` trailer or `.bun`
  section); Deno (`d3n0l4nd` marker, section / trailer by version); Electron `app.asar` (pickle header + JSON
  file tree) and `.asar.unpacked`.
- **T1**: embedded file trees → members (JS / JSON / `.node` addons as native members / wasm as group A); SEA
  blob (main script, assets, code cache / snapshot flags).
- **T2**: `package.json` (name, version, main, dependencies), entry script, Node / Bun / Deno version from the
  runtime strings, embedded file list.
- JS is shown as text (string search, URLs / IPs in the Strings view). V8 bytecode / code cache (SEA
  `useCodeCache`, `pkg` without sources, bytenode `.jsc`) is flagged "compiled, not decoded".
- **Tests**: SEA fixture built offline with the local `node` (`--experimental-sea-config` + `postject`); pkg /
  nexe / Bun / Deno fixtures built offline, committed if small, else in the local corpus (§5).
- **Pitfalls**: formats change with every runtime major version — detection by structure with a version note;
  unknown layouts → "payload found, layout unknown" + raw extract of the blob.

### 3.13 Perl (group C)

- **Detect**: PAR::Packer trailer (`\nPAR.pm\n` + offset), `FILE` records before an embedded zip; perl2exe and
  ActiveState PerlApp by stub strings (PerlApp payloads are obfuscated: detected only).
- **T1**: `FILE` records (`script/main.pl`, `lib/*.pm`, shared libs) and the zip → members.
- **T2**: `META.yml` / `MANIFEST`, main script name, module list, Perl version from the bundled `perl5xx.dll`.
- **Tests**: offline `pp` fixture (Strawberry Perl) committed.

### 3.14 Ruby (group C)

- **Detect**: OCRA signature (`41 B6 BA 4E`) at the end; Ruby Packer / Tebako (embedded filesystem image)
  detected and flagged only.
- **T1**: OCRA op stream (create dir / file / set env / launch, optional LZMA) → members; Ruby DLLs as PE members.
- **T2**: script entry, launch command, env, gem list from `specifications/*.gemspec`.
- **Tests**: offline OCRA fixture committed.

## 4. Milestones

After M12 (DESIGN.md §8), each with tests passing and §14 numbers before it is marked done.

- **M13 — Foundations**: ISA table + `IsaRange` + `Func.isa`, x86 passes gated by ISA; module tables (§2.5) and
  their mapping into symbols / imports / classes / strings; bundle images with long segment names + layout
  version in `.pgdb`; container kinds + nesting + `!` member paths + overlay / resource / trailer probing;
  decompression budget; `extract`, `manifest`, `metadata`, `resources` rows; Manifest + Metadata panels;
  own bzip2 decoder.
- **M14 — .NET**: metadata + CIL disassembly + P/Invoke imports + resources + portable PDB names; single-file
  bundles; ReadyToRun bodies named. First because it is the largest Windows target and the CLR header is
  already parsed.
- **M15 — Wrappers and installers (group C)**: PyInstaller / py2exe / cx_Freeze / Nuitka onefile / PyOxidizer,
  NSIS, Inno, MSI / CFB / CAB (own LZX) / MSIX, Node SEA / pkg / nexe / Bun / Deno / asar, Launch4j-style jar
  exes, PAR, OCRA. Extraction + manifests; payload binaries open through the existing pipeline.
- **M16 — Java family**: shared class model; class / jar / module reader + JVM disassembly; dex / apk / AXML /
  arsc / signing block + Dalvik disassembly.
- **M17 — Wasm + Python bytecode**: wasm module + disassembly + DWARF + linear-memory segment; `marshal` + code
  objects + per-version opcode tables + `dis` output for 2.7 / 3.0–3.14.
- **M18 — Native runtimes (group B)**: IL2CPP, NativeAOT, GraalVM passes. Needs nothing from M13, so it can be
  pulled forward or run in parallel at any time.
- **Later (T4, group A only)**: CFG / graph view for bytecode → new PIR ops (§2.8) → Wasm decompile → CIL →
  Dalvik → JVM; group B runtime idioms in the decompiler.

## 5. Testing

- Fixtures in `tests/fixtures/` as today. Built by the build only when the toolchain is on every dev machine
  (in-box .NET Framework `csc` / `ilasm`, LLVM for wasm). Everything else (JDK, Android build-tools, .NET SDK,
  makensis, Inno, WiX, PyInstaller, Node tools, GraalVM, Perl / Ruby packers) is built offline by
  `tools/gen_managed_fixtures.*`, committed (size cap per fixture, e.g. 256 KiB), and regenerated on demand. The
  build never depends on these toolchains.
- **Toolchains** (set up 2026-12-01): portable, nothing installed, in the gitignored `.toolchains/` (~8.4 GB incl.
  2.2 GB of archives in `_dl/`, deletable). Always run them through `tools/toolchains.ps1 [-Jdk N] [-Graal N]
  [-Python 3.x] <cmd> ...`, which redirects every cache / AppData / home folder into `.toolchains/cache`.
  Contents: .NET SDK 10.0.404 + `ilspycmd` 11.2 + WiX 5.0.2; Temurin JDK 8 / 17 / 21 / 25; GraalVM CE 21.0.2 /
  25.0.5; Android build-tools 37.0.0 (`d8`, `dexdump`, `aapt2`, `apksigner`) + platform 36; uv-managed CPython
  3.8–3.14 (no registry / PATH entries) + embeddable 3.5.4 / 3.6.8 / 3.7.9; venvs `py3.12` (PyInstaller 6.22,
  cx_Freeze 8.7, Nuitka 4.4, py2exe 0.14) and `py3.10` (PyInstaller 5.13.2); PyOxidizer 0.24; NSIS 3.11 / 2.46;
  Inno Setup 5.5.9 / 5.6.1 / 6.0.5 (unpacked with innoextract 1.9); Bun 1.4.5 + `postject`, `@yao-pkg/pkg`, `nexe`,
  `@electron/asar` (installed with Bun into `node-tools/`; the system Node runs them); Deno 2.9.8; Strawberry Perl
  5.42 (PAR::Packer 1.064 included); Ruby 4.0.10 + ocran 1.5.1; wabt 1.0.42. Gaps: Inno 6.7.4 (newer than
  innoextract supports; its installer is kept in `_dl/`), Python 2.7 / 3.0–3.4, Unity.
  Quirks: the agent sandbox blocks loopback sockets, so Android's `sdkmanager` can't run (packages were fetched
  straight from `dl.google.com` and SHA-1-checked); the machine's nvm blocks `npm` (use Bun); Windows PowerShell
  5.1 mangles arguments containing double quotes (pass files, not inline code).
- Ground truth per format from the reference tool's own dump, generated with the fixture: `dis` (Python),
  `javap` (Java), `dexdump` (dex), `llvm-objdump` (wasm), `System.Reflection.Metadata` (.NET), the source
  `.nsi` / `.iss` (installer file lists and actions), the member list the packer wrote (containers).
  `peregrine-tests` compares instruction streams, method / type counts and member lists exactly.
- Real-world samples (large Unity games, big apks, real installers) live in a local, uncommitted corpus
  (`%PEREGRINE_CORPUS%`); a `--corpus` test mode reports load success, timings and warnings for §14.
- Fuzzing: one mutation target per parser (dex, class, CIL bodies + metadata, wasm, marshal, AXML, CFB, CAB,
  NSIS, Inno, each container trailer).
- Performance targets (to confirm when measured): open + T3 of a 10 MB .NET assembly or a 20 MB apk in under a
  second; listing a 500-member PyInstaller archive without unpacking members until opened.

## 6. Open questions

- Decompiler output for group A (T4): C-like pseudocode with managed call syntax (keeps DESIGN.md §1.2 "C output
  only") or C# / Java printers? Decide before the first T4 work on CIL. Wasm stays C either way.
- Brotli decoder for `pkg --compress Brotli` (own decoder ~1.5k lines with its static dictionary) or flag as
  unsupported?
- One program per bundle (jar / apk as one bundle image, §2.3) vs one program per member — bundle chosen for
  cross-class xrefs; revisit if huge apks (> 100 MB of dex) are slow.

## 7. Not planned (candidates considered)

Besides the out-of-scope list in §1: AutoIt, AutoHotkey, Lua / LuaJIT bytecode, VB5/6 P-code, Delphi /
C++Builder RTTI + DFM, Flash (ABC), Erlang BEAM, OCaml bytecode, Godot `.pck` / GDScript, PHP (ionCube / Zend
Guard), Tcl starpacks, Flutter / Dart AOT snapshots, Office VBA p-code, Android App Bundles (`.aab`, protobuf
manifest).
