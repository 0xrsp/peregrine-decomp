# Managed, bytecode and packaged formats — as built

Living doc, same rules as [DESIGN.md](DESIGN.md) (terse, decisions dated, measured numbers). Written 2026-12-01 as
a plan; rewritten 2026-12-02 as as-built + status after M13–M18 and the first T4 work landed (branch
`int/managed`). It replaces the "Managed / bytecode formats" bullet of DESIGN.md §1.2: these formats are in scope.
What is left: [PLAN.md](PLAN.md) "Managed formats" (also listed per format in §3).

## 1. Scope

Decided 2026-12-01: support only what lifts into PIR or reuses the existing native pipeline, plus what is cheap
to add on top. Nothing that needs its own decompiler.

| Group | Formats | Built |
|---|---|---|
| **A. Bytecode that lifts into PIR** | WebAssembly, .NET CIL, Dalvik, JVM | T1–T3, and T4 (CFG + decompilation through PIR, §2.8) |
| **B. Native code with runtime metadata** | Unity IL2CPP, .NET NativeAOT, GraalVM native-image, .NET ReadyToRun code, payload DLLs / EXEs inside MSI / NSIS / Inno | Metadata → names, prototypes, types, strings on the x86 analysis; runtime idioms in the decompiler: not started |
| **C. Cheap extras** | Python (PyInstaller / py2exe / cx_Freeze / Nuitka onefile / PyOxidizer / `.pyz` / `.pyc`), Node.js / JS wrappers, Perl (PAR), Ruby (OCRA), MSI, NSIS, Inno Setup | T1 + T2, `dis`-style Python bytecode (never decompiled) |

Tiers:

| Tier | What | Output |
|---|---|---|
| **T1 Extract** | Detect the wrapper / container / installer, list its members, unpack them (decompress; decrypt when the key is in the file) | Members tree, `extract`, members open as programs |
| **T2 Manifest** | The format's description of itself: entry point, dependencies, versions, permissions, install actions, resources | `manifest` / `metadata` / `resources` rows, Summary + Manifest + Metadata panels |
| **T3 Disassembly** | Bytecode decoder + formatter, methods as functions, operands resolved to names, branch targets as labels, method-level xrefs, EH regions | `funcs`, `disasm`, `xrefs`, listing, hex |
| **T4** | CFG / graph view with EH edges, lifting to PIR, decompilation (group A only) | Graph, IL, decompiler panels |

Status 2026-12-02 (✔ done, ◐ partial, — not planned):

| Format | Grp | T1 Extract | T2 Manifest | T3 Disassembly | T4 |
|---|---|---|---|---|---|
| **WebAssembly** | A | ✔ `.wasm`; wasm in JS / HTML (base64, array literals), nested | ✔ sections, imports / exports, `name` / `producers` / `target_features` / `linking`, DWARF lines; components listed only | ✔ MVP … SIMD / relaxed SIMD / atomics / bulk / refs / EH (both) / tail / memory64 / multi-memory / GC | ✔ CFG; decompile (no EH arms) |
| **.NET CIL** | A | ✔ single-file bundles v1–6+, manifest resources, `.resources` entries | ✔ identity, refs, all ECMA-335 + portable-PDB tables, P/Invoke, custom attributes, resources, obfuscator markers | ✔ ildasm syntax, all opcodes, generics, PDB local names | ✔ CFG; decompile with try / catch / finally |
| **Android (Dalvik)** | A | ✔ `.apk` (multidex bundle), `.xapk` / `.apks`, x86 `.so` as ELF members | ✔ AXML → text XML (`xml`), manifest summary, `resources.arsc`, signing v1 / v2 / v3 / v3.1 / v4 (listed) | ✔ dex 035–041, smali-like, identical to `dexdump -d` | ✔ CFG; decompile (light register typing) |
| **Java (JVM)** | A | ✔ jar / war / ear / Spring Boot (nested), jar exe wrappers (overlay shifted / absolute, resource) | ✔ MANIFEST.MF, module-info, multi-release, services, signatures listed, Kotlin `@Metadata` names | ✔ javap-like with resolved operands, `invokedynamic` decoded | ✔ CFG; decompile (`jsr` / `ret` refused) |
| **Unity IL2CPP** | B | `global-metadata.dat` found next to the binary / `--metadata` | ✔ `il2cpp` command, `info`, Summary | ✔ x86: bodies named, generic bodies, literals, usage globals, class structs + prototypes | Runtime idioms: — yet |
| **.NET NativeAOT** | B | — | ✔ runtime version, module sections (`runtime`) | ✔ x86: rehydrated MethodTables (named), frozen strings, stack-trace method names, `Rhp*` helpers by signature | Runtime idioms: — yet |
| **GraalVM native-image** | B | — | ✔ GraalVM / Java version, heap layout | ◐ x86: hubs (classes), heap strings; method names only with `-g` (PDB) | — yet |
| **.NET ReadyToRun** | B | — | ✔ (`.NET ReadyToRun` section, `R2RMethods`) | ✔ bodies + funclets named, C prototypes | — |
| **Python** | C | ✔ PyInstaller (2.0–6.x, `--key` AES), PYZ, py2exe, cx_Freeze, Nuitka onefile 4.x, PyOxidizer, zipapp | ✔ packer + Python version, TOC, entry scripts, packages, binaries | ✔ `.pyc` 2.7, 3.0–3.14, exact `dis` text | — |
| **NSIS** | C | ✔ zlib / bzip2 / LZMA, solid / per-block, files by output path, plugins, rebuilt uninstaller | ✔ sections, pages, registry / ini / shortcuts / exec / plugin calls, flat command listing | — | — |
| **Inno Setup** | C | ✔ 5.5.7–6.0.x, 6.7.x; stored / zlib / bzip2 / LZMA / LZMA2; call filter; `setup.e32`; encrypted flagged | ✔ setup header, every entry list, `[Code]` procedure names | — | — |
| **MSI** (+ `.msm` / `.msp` / `.mst`, CAB, MSIX) | C | ✔ CFB streams + storages, embedded cabinets (MSZIP / LZX), `files/<install path>`, IExpress / SFX cabinets | ✔ every table, custom actions by type + sequences, summary, transforms (changed tables), MSIX manifest | — | — |
| **Node.js / JS** | C | ✔ Node SEA, pkg (gzip / Brotli), nexe, Bun, Deno 2, asar | ✔ `package.json`, flags, entry, runtime versions | — (V8 / JSC code flagged "compiled, not decoded") | — |
| **Perl** | C | ✔ PAR::Packer; perl2exe / PerlApp detected | ✔ `META.yml`, main script, modules, Perl version | — | — |
| **Ruby** | C | ✔ OCRA 1.3, OCRAN (LZMA); Ruby Packer / Tebako detected | ✔ script, launch command, env, gems | — | — |

**Out of scope** (decided 2026-12-01, unchanged): decompiling Python, NSIS or Inno Setup scripts; Inno Pascal
Script (IFPS) bytecode; Ruby YARV bytecode; V8 bytecode / code cache; JS deobfuscation; deobfuscation of .NET /
Java / Android obfuscators (detected and flagged only); ART `.oat` / `.vdex` / `.odex`; ARM code inside apks or
IL2CPP Android builds (x86 only, DESIGN.md §1.2). More candidates that were considered: §8.

## 2. Design as built

### 2.1 Three kinds of input

1. **Wrappers / containers / installers**: a native stub plus a payload → **container rows** (§2.2). The stub keeps
   opening as a native program; the payload's members open as their own programs.
2. **Bytecode modules** (group A + `.pyc`): an **ISA row** (§2.4) plus **module tables** (§2.5) filled by a format
   loader.
3. **Native code with runtime metadata** (group B): stays x86 and gains program-level attach steps that read the
   runtime's structures and feed names, seeds, prototypes, types, strings and labels into the existing tables
   (§2.11).

**Every plug-in point self-registers** (like `CMD_REGISTER` / `TEST`); a format is added by adding files only, and
every enum value a format needs was reserved by M13 (`Format`, `Isa`, `ContainerKind`, `ContainerSubkind`).

### 2.2 Containers (`fmt/container.*`, `fmt/ct.*`)

- `CT_REGISTER(CtFormatDesc)`: kind, name, where to look (`CTW_FILE` / `OVERLAY` / `TRAILER` / `RESOURCE` /
  `SECTION`), `generic` (fallback rows such as the zip in an overlay lose against a specific row on an overlapping
  span), `detect` (whole buffer is the container), `probe` (payload inside a PE / ELF / Mach-O: `CtProbeIn`,
  `ct_overlay`, `ct_find_resource`, `ct_find_section`), `list`, `extract`. The built-in zip / ar / fat / UEFI /
  option-ROM / dyld-cache rows were moved onto the registry unchanged.
- Rows: `CT_DOTNET_BUNDLE`, `CT_DOTNET_RESOURCES`, `CT_PYINSTALLER`, `CT_PYZ`, `CT_PY2EXE`, `CT_CX_FREEZE`,
  `CT_NUITKA`, `CT_PYOXIDIZER`, `CT_NSIS`, `CT_INNO`, `CT_CFB`, `CT_CAB`, `CT_ASAR`, `CT_NODE_SEA`, `CT_PKG`,
  `CT_NEXE`, `CT_BUN`, `CT_DENO`, `CT_PAR`, `CT_OCRA`, `CT_JAR_EXE`, `CT_JS_EMBED`. Zip-based kinds stay `CT_ZIP`
  with a `ContainerSubkind` from `zip_subkind()` (`CTS_JAR / APK / XAPK / APKS / MSIX / PYZ / SPRING_BOOT …`; a
  `'#!'` zipapp is a second `CT_ZIP` row).
- **Payloads**: `Program.payloads` (listed at open); Summary / `info` print "Contains: PyInstaller 6.x (Python
  3.12), 214 members (at 0x…)". Resource payloads get their real file offset.
- **Nesting**: `--member a.xapk!base.apk!classes.dex` (`!` separator; the whole remaining path is tried first,
  names may contain `!`), `ct_open_member` / `ct_lists_at`; depth cap 8; members that are containers are
  `CE_CONTAINER`, bytecode `CE_VM` (a VM row detects the first 256 decoded bytes), native `CE_IMAGE`.
- **Whole-file containers with no loader of their own** (`.msi`, `.cab`, `.asar`, a PYZ, a zipapp, a `.blob`) open
  as a read-only **data image** (`FMT_RAW`, one segment `file` over the first 1 GiB, a warning) with the container
  kept as payload, so `members`, `extract`, `manifest` and `metadata` work on them. `.xapk` / `.apks` open their
  base apk (`container_default_member`).
- **Decompression budget**: thread-local `CtBudget`, installed by the outermost `image_load` / `ct_open_member` /
  `extract --all`: 4 GiB unpacked absolute; ratio 1100:1 above 64 MiB per member; stored members free; members that
  fail CRC / decoding are still charged; zip members never decode past their declared size. Decoders inside `list`
  / `extract` call `ct_budget_cap` / `ct_budget_charge`.
- `extract` (`--member`, `--out <dir|file>` required on every front end, `--all`): every path through
  `ct_sanitize_path` (no `..`, absolute paths, device names, ADS).

### 2.3 Address model

Every code byte has a `u32` `Rva`, so user tables, `.pgdb`, xrefs, listing and hex view work unchanged.

| Layout | Used by | Rva |
|---|---|---|
| **Real image** (`LAYOUT_REAL`) | .NET PE (IL bodies + metadata in sections), group B | Real RVA |
| **Flat file** (`LAYOUT_FLAT`) | Standalone `.class`, `.dex`, `.wasm`, `.pyc` | File offset (base 0, one segment named after the row) |
| **Bundle image** (`LAYOUT_BUNDLE`, `FMT_BUNDLE`) | jar / war / Spring Boot (all classes), apk (all dex), PYZ / zip of pycs | Members in container order, 16-aligned, one segment per member (`m<i>`, `long_name` = member path) |

- Appended segments: `.extern` (a 4-byte slot per `VmRef`, like an IAT), `.meta` (.NET: a slot per TypeDef /
  Field without RVA / body-less MethodDef), `.memory` (wasm linear memory 0: placed active data segments, last
  data byte + ≤ 1 MiB within the initial size, cap 256 MiB; none when nothing can be placed) and `.globals` (wasm
  globals with their initial values).
- `Segment.long_name` (arena) is shown wherever segment names are shown. Layout stamp `ImageLayout << 16 |
  VM_LAYOUT_VERSION` in `PgdbMeta.reserved[0]`; a mismatch is a database warning (migration by `(member, offset)`
  not built yet). Changing the wasm memory sizing moves Rvas and must bump `VM_LAYOUT_VERSION`.
- Bundle images and bytecode ranges are read-only for patching and patched-file export.
- `vm_add_segment` / `vm_module_finish` reallocate `Image.mem`: no pointer into the image may outlive a loader
  step (the .NET hook copies PE import / export names first, pyc goes through `py_file_marshal(f, img)`).

### 2.4 ISA seam (`fmt/vm/isa.*`)

```cpp
enum Isa : u8 { ISA_X86_16, ISA_X86, ISA_X64, ISA_WASM, ISA_CIL, ISA_DALVIK, ISA_JVM, ISA_PYC, ISA_TEST };
struct IsaDesc {                     // ISA_REGISTER(row); x86 rows wrap Zydis
    u8 isa; const char* name; u8 max_len;
    bool (*decode)(const IsaCtx*, const u8* p, u32 avail, Rva rva, VmInsn* out);
    u32 (*format)(const IsaCtx*, const VmInsn*, VmTokBuf*);           // tokens: VT_MNEMONIC / ADDR / NAME / NUM / ...
    u32 (*targets)(const IsaCtx*, const VmInsn*, Rva* out, u32 cap);  // switch cases, default last
    const char* (*op_name)(u16 op);
    u32 (*format_text)(...);                                          // optional direct text (x86 rows: Zydis)
};                                                                    // lifting: a separate row in ir/vl.h (§2.8)
struct IsaRange { Rva rva; u32 size; u8 isa; };   // Image.isa_ranges: code whose ISA differs from Image.isa
```

- `isa_decode` / `isa_format_text` are the one dispatch used by `an_format_insn`, `db_format_insn`, the listing,
  `disasm`, graphs and exports. `Func.isa` (an_cache `CACHE_VERSION` 2).
- Decoder contract: read only `p[0 .. avail)` (avail = rest of the method); caller presets `len = 1`,
  `flow = FLOW_NONE`; decoders set non-fallthrough flow (`FLOW_JMP / JCC / CALL (+VMI_CALL_IMPORT) / RET / TRAP /
  JMP_IND / JMP_TABLE + VMI_SWITCH`), `target`, `ref` + `ref_kind` (read / write / offset), `VMI_DATA` for inline
  payloads. `Insn.len` stays u8 (longer instructions store 255, the rest is data).
- **Bytecode is analysed by its own pass merged after the x86 pipeline** (`analysis/vm_pass.cpp`), not by gating
  each x86 pass: IsaRanges are data to x86 discovery, bytecode-only images skip the x86 pipeline. Methods decode
  linearly with exact extents (a decode failure turns the rest of the method into data); block leaders from
  branch / switch targets, block-ending flow and EH boundaries; xrefs from `target` / `ref`; module literals →
  `StrLit`.
- `ISA_PYC` stops at T3 (branch labels, exception-table clauses; no lifter).

### 2.5 Module tables (`fmt/vm/module.*`, `fmt/vm/vm_format.*`)

`VmModule` holds flat id tables `VmType / VmMethod / VmField / VmRef / VmString / VmRes / VmEh` plus a string pool
(names as written; `VmModule.display` or the name style `VNS_JAVA / VNS_DOTNET / VNS_PLAIN` gives the display
form). Filled by `VM_FORMAT_REGISTER` rows (flat files + bundle members: `detect`, `bundle_member(path)`, `load`)
or `VM_IMAGE_HOOK_REGISTER` hooks (.NET on real PEs). Optional `VmModule.prefinish` / `release` hooks run once all
bundle members are in the image (dex cross-file resolution; JVM resolves in the last member's load).
`vm_module_finish` maps: methods → `ImgSym` / `Symbol` (raw + display) + seeds with exact extents; entry method →
`Image.entry`; refs → `.extern` slots + `Import`s (type refs = data symbols); types → the `classes` row; literals →
Strings with xrefs; foreign-ISA methods → `IsaRange`s. Ids are stable except literals (sorted by rva at finish).
Caps: 2^24 rows per table, 65 536 bundle members, image ≤ 2 GiB − 64 KiB. Shared readers: `fmt/vm/reader.h`
(bounded LE / BE, LEB128 with caps, MUTF-8), `fmt/vm/java_desc.h` (descriptors, generic signatures).

### 2.6 Manifests, metadata, resources (`fmt/mf.*`)

- `MF_MANIFEST_REGISTER` providers fill one `MfDoc` (section → key → value / list) in `order` (0 image, 100
  formats, 150 wrappers, 200 containers): the `manifest` row (text / JSON), the Summary group, the Manifest panel.
- `MF_TABLES_REGISTER` providers: static column descriptors (`MFC_U64 / I64 / HEX / RVA / STR`) or, for tables
  defined by the file (MSI), `dyn_tables`; the generic `metadata [--table T] [--filter S]` row, JSON, paging and the
  GUI Metadata panel are generated from them. Table names match case-insensitively, also as `provider.table`.
- `MF_RES_REGISTER` providers: PE resources, module resources, .NET `.resources` entries, Android arsc, jar
  resources, MSI Binary / Icon / cabinet streams.

### 2.7 Front ends

- New command rows: `extract` (`extract_members`), `manifest`, `metadata`, `resources` (`list_resources`),
  `members` (nested `--member`, payloads of native programs), `xml` (`android_xml`), `il2cpp` (`il2cpp_info`),
  `runtime` (`runtime_metadata`); `classes` lists module types for bytecode; `info` prints isa / module /
  contains / il2cpp / nativeaot / graalvm lines; `cfg` prints EH edges and regions. Load options `--member`,
  `--metadata <global-metadata.dat>`.
- GUI: listing / hex / xrefs / graph / decompiler work on bytecode through the generic code, with first-class
  per-language presentation (`decomp/class_fmt.h`): dynamic view/panel/menu/find labels (`JVM Bytecode | Java`,
  `Dalvik | Java`, `CIL | C#`, `Wasm | C`, `Python Bytecode` disassembly-only), class-structured listing for
  Java / Dalvik / C# (and Decompiler panel `[Class | Method]` for Dalvik / C#; Java omits the redundant
  `Decompiler (Java)` panel because Listing opens directly in Java mode), package/namespace, annotations/attributes,
  records, sealed/permits, fields with constant initializers, .NET properties/events/enums/P-Invoke, abstract/native
  methods, indented methods with language-native signatures, WebAssembly module header + export comments, Python
  code-object summary. In Java mode (`VLANG_JAVA`), `Functions` / `Symbols` / `Imports` / `Exports` / `Project` are
  hidden in favor of `Strings` and the dedicated `Classes` hierarchy panel (`decomp/java_tree.*`,
  `app/java_tree_view.cpp`) with both the JAR archive tree (compactable nested packages → classes → inner classes /
  fields / methods, `module-info`, non-class resources) and a `Dependencies` folder (bundled nested JARs,
  `module-info` requires, `MANIFEST.MF` `Class-Path`, and external referenced packages → classes → members with xref
  navigation). Other managed panels: Members (one nested tree, open / extract / extract all through the `extract`
  row), Manifest (`MfDoc` tree), Metadata (every applying table incl. dynamic ones: sort, filter, hide / reorder
  columns, `MFC_RVA` cells navigate), Symbols "Types" tree for Dalvik / .NET, clickable Summary "Contains" lines,
  "Unity IL2CPP" and "Runtime" Summary rows. Keys Ctrl+Alt+M / F / T (Members / Manifest / Metadata).

### 2.8 Lifting to PIR (T4, group A; `ir/vl*.cpp`, `decomp/vl_decomp.cpp`)

- `VL_LIFTER_REGISTER` row per ISA (`lift`, `proto`, `post_ssa`, `proto_first`); `decomp_function` sends bytecode
  functions through lift → SSA → optimize → idioms → folds → emitter, skipping native call / return recovery
  (arguments and returns are exact). PIR blocks = analysis blocks (one to one; synthetic compare-chain blocks after
  them).
- PIR additions: `LS_VAR` (local / argument / register / stack slot), `VF_RVA / VF_MEM / VF_FLOAT / VF_NULL`,
  `PirVmInfo` (names, types, `insn_name` callback), `PirIndirect` explicit default, `PirBlock.neh` exception edges;
  object-model ops `P_MCALL, P_NEW, P_FLOAD, P_FSTORE, P_ALOAD, P_ASTORE, P_ALEN, P_CAST, P_INSTOF, P_BOX, P_UNBOX,
  P_THROW, P_MONITOR` (calls keep the `P_CALL` shape; `pir_is_call()`).
- Front ends: **Wasm** (operand / control stacks, locals `LS_VAR`, linear memory with raw addresses, globals as
  memory, `__stack_pointer` shadow stack tracked as frame offsets, SIMD as named intrinsics); **CIL** (stack slots
  through `LS_VAR` per depth / kind, `ldloca` variables as escaped frame slots, EH clauses → `try / catch (T v) /
  catch when / finally / fault`); **Dalvik** (registers per width, light kind tracking, `new-instance` + `<init>` →
  `new T(…)`, sparse-switch → compare chain printed as `switch`); **JVM** (category-2 stack handling, local slots,
  `invokedynamic` → `__concat` / `__lambda(impl, …)` / `__type_switch`).
- Emitter: single emitter with language-native syntax per VM ISA (§6, Q1): Java / Dalvik primitives (`boolean`,
  `byte`, `short`, `char`, `int`, `long`, `float`, `double`), `.length`, `>>>`, `!(x instanceof T)`, `super(...)` /
  `this(...)`, `return true/false`; C# primitives (`bool`, `byte`, `sbyte`, `char`, `short`, `ushort`, `int`, `uint`,
  `long`, `ulong`, `string`, `object`, `nint`, `nuint`), `.Length`, `base(...)` / `this(...)`, properties / indexers /
  events; implicit `this` omitted from managed method headers, `()` instead of `(void)`, debug / `MethodParameters`
  names preserved; `decomp/class_fmt.*` wraps decompiled methods in class / module / summary structure.
- CFG for every bytecode ISA (incl. pyc): `EDGE_EH` edges (only in `FlowGraph`, never in `Analysis.edges`) +
  `FlowEh` regions; `cfg` text / JSON / DOT, gray edges in the graph view.

### 2.9 Decompressors and crypto (`core/`)

| Need | Used by | Status |
|---|---|---|
| inflate / zlib / gzip | jar, apk, PyInstaller, PYZ, py2exe, NSIS, Inno, MSZIP, .NET bundles, portable PDB | Had; + `inflate_raw_append` (MSZIP history), slicing-by-8 CRC-32, faster match copy |
| LZMA / LZMA2 | NSIS, Inno, OCRA(N) | Had (vendored LZMA SDK) |
| zstd | Nuitka onefile | Had (vendored) |
| bzip2 | NSIS (own variant: no CRC, 1-byte block signatures), Inno | **Built**: `core/bzip2.*` (randomised blocks rejected) |
| LZX + MSZIP | CAB, MSI cabinets | **Built**: `core/lzx.*` (window 2^15–2^21, per-frame API, `cab_folder_decode`); Quantum: no |
| Brotli | `pkg --compress Brotli` | **Built**: `core/brotli.*` + generated static dictionary (§6, Q2) |
| AES (ECB / CBC / CFB8 / CFB128 / CTR), MD5 / SHA-1 / SHA-256 / 384 / 512, HMAC | PyInstaller `--key`, APK signatures, Inno checksums | **Built**: `core/bcrypt_util.*` over Win32 BCrypt pseudo-handles |

Inno encrypted files (ARC4 / XChaCha20, password needed) are listed `CE_ENCRYPTED`, not decrypted.

### 2.10 Untrusted input

Every offset and size bounds-checked; malformed input degrades with a warning. Limits: decompression budget
(§2.2), nesting depth 8, recursion caps (marshal 1000, binary XML, custom-attribute blobs, generic signatures),
cycle checks (CFB chains, type `extends`, dex hierarchy), row caps (dex annotations 2^18 rows / 32 MiB text, PE
resource items 2^18, name cache 16 MiB), PE `SizeOfImage` clamped to the section extent. Fuzz harness
(`tests/test_fuzz.cpp`): one `FUZZ_TARGET` per parser plus `tests/test_hd_fuzz.cpp` (55 more, corpus-seeded
`FUZZ_TARGET_LONG` targets with focused mutations), a watchdog thread (hangs, commit peaks, slowest input saved),
job-object commit cap, `--fuzz-replay`; bomb tests (`tests/test_hd_bomb.cpp`); `--corpus` mode over
`%PEREGRINE_CORPUS%` (load, analyse, format, manifest, every table, extract every member).

### 2.11 Group B attach (program level)

IL2CPP (`fmt/il2cpp/`) and NativeAOT / GraalVM (`analysis/nativeaot.*`, `graalvm.*`, `aot_program.cpp`) attach in
`program_open` after PDB / DWARF, like the Go pclntab: names as `SYM_DEBUG` symbols, bodies as `dbg_funcs` seeds,
strings / labels / xrefs into the existing tables (`StrLit`, `MetaLabel`, `Xref`). No new `Analysis` tables, so no
`an_cache` rows; the analysis key hashes symbols and seeds, the types key gets `il2_types_key`, and the NativeAOT
runtime signature set is part of the analysis key.

### 2.12 Adding a format (files only)

Worked example of every plug-in point: `tests/test_vm_seam.cpp` (toy format `TOYB`, `ISA_TEST`, `FMT_VM_TEST`).

| Kind | Register | Contract |
|---|---|---|
| Standalone bytecode | `VM_FORMAT_REGISTER(VmFormatDesc{name, FMT_*, ISA_*, style, VFF_BUNDLE, detect, bundle_member, load})` | `detect` strict (runs on every file) but must accept a 256-byte prefix (zip member classification); `load(c, base, size)` fills `c->mod` via `vm_intern` / `vm_add_*`, warnings via `vm_warn`, never fails the whole load for one record; `vm_add_segment` for extra address space; `VmModule.prefinish` for cross-member resolution |
| Metadata in a real image | `VM_IMAGE_HOOK_REGISTER(VmImageHook{name, isa, style, applies, load})` | Runs after the native loader; methods of another ISA become `IsaRange`s; copy anything pointing into `img->mem` before adding segments |
| ISA | `ISA_REGISTER(IsaDesc{isa, name, max_len, decode, format, targets, op_name})` | §2.4; formatter tokens: `VT_ADDR` (`vt_addr`) for anything inside the image (clickable, symbolized), `VT_NAME` outside; 64 tokens / 768 chars per instruction |
| PIR front end | `VL_LIFTER_REGISTER(VlLifterDesc{isa, name, lift, proto, post_ssa, proto_first})` | `vb_*` builder helpers in `ir/vl.h`; blocks = analysis blocks |
| Container | `CT_REGISTER(CtFormatDesc{kind, name, where, generic, detect, probe, list, extract})` | `list` gets exactly the payload bytes (set `version`, `user`; entries with `CE_*` flags; flat lists for installers); `extract` honours `cap`; extra unpacking calls `ct_budget_cap` / `ct_budget_charge`; zip-based kinds add a `zip_subkind` rule instead |
| Manifest / tables / resources | `MF_MANIFEST_REGISTER`, `MF_TABLES_REGISTER`, `MF_RES_REGISTER` | `MfSource` gives img / module / payloads / path / scratch arena; table `open` once per command; generic text / JSON / paging / GUI |
| Fuzz | `FUZZ_TARGET(s, "name", seed_fn, nullptr)` (or `FUZZ_TARGET_LONG`) | `seed_fn` returns a malloc'd valid input; `nullptr` run = open + analyse + format + every provider + extract |

Rules: header types unique project-wide (`Cli*`, `Jvm*`, `Dex*`, `Axml*`, `Pyi*`, `Nsis*`, `Inno*`, `Msi*`, `Cfb*`,
`Cab*`, `Node*`, `Il2*`, `Nao*`, `Gvm*`, `Vl*` …), the rest in anonymous namespaces; no `Analysis` table (else an
`an_cache` row); new `Format` / `Isa` / `ContainerKind` values only if none of the reserved ones fits.

## 3. Formats

Per format: **Built** (files), **Tests**, **Measured**, **Left** (also in PLAN.md).

### 3.1 WebAssembly (group A) — T1–T4

- **Built** (`fmt/vm/wasm*.cpp`, `ir/vl_wasm.cpp`): every core section incl. GC types, compact imports, tables,
  memory32 / 64 / shared, tags, all 8 element encodings, constant expressions (extended-const); custom sections
  `name` (all subsections but GC fields), `producers`, `target_features`, `sourceMappingURL`, `external_debug_info`,
  `linking` + `reloc.CODE`, `.debug_*` → the DWARF reader (`lines` works); imports first in the index space;
  exports (re-exported imports as forwarders); entry = start / `_start` / `_initialize` / `main`; `.memory` +
  `.globals` segments (§2.3); C strings in placed data → literals; ISA_WASM decoder (MVP, sign-ext, sat, multi-value,
  bulk, refs, SIMD + relaxed, threads, legacy + `try_table` EH, tail calls, typed func refs, memory64,
  multi-memory, GC); structured-block table per function → branch targets, `br_table` as switch, EH clauses;
  text-format listing with nesting and names; strict data xrefs; manifest `WebAssembly`, tables `wasm.*`;
  components detected and listed; `CT_JS_EMBED` (base64 / data URLs / array literals in JS / HTML → `wasm_<n>.wasm`).
- **Tests**: 9 `.wat` fixtures vs wasm-objdump (~1 440 insns) and 8 clang fixtures (built by the build) vs
  llvm-objdump (2 543): identical offset / length / mnemonic; every function decompiles; decompiled `fib` /
  `sum_matrix` (-O0 / -O1 -g / -O2) recompiled natively match the C on all inputs; 3 + 2 fuzz targets.
- **Measured**: 7.8 MB module (20 001 functions): load 49 ms, total 253 ms, 3.2 M insns.
- **Left**: `call_indirect` targets; non-constant / other-memory / passive data segments (listed only); `.memory`
  from `__heap_base`; external DWARF / source maps; DWARF globals / locals; component internals; GC field names;
  escaped `\x00asm` JS literals; T4: EH arms, SIMD folding.

### 3.2 .NET CIL (group A) and ReadyToRun (group B) — T1–T4

- **Built** (`fmt/dotnet/cli_*.cpp`, `ir/vl_cil.cpp`): metadata root + all streams (`#~`, `#-` with Ptr tables,
  `#Pdb`, `#JTD`), schema of every ECMA-335 (0x00–0x2C) and portable-PDB (0x30–0x37) table; signatures and type
  names in ilasm syntax; custom attributes decoded; image hook: types, methods (tiny / fat, EH sections), fields +
  FieldRVA, `#US` literals, manifest resources, entry; P/Invoke → imports (`user32.dll!MessageBoxW`), external
  TypeRefs / MemberRefs → `.extern` imports (`[asm]Ns.T::M`), local MemberRefs → local code, `.meta` slots;
  C++/CLI native bodies as named x86 functions; obfuscator markers (14 obfuscators + renamed-identifier ratio);
  ISA_CIL (all opcodes, prefixes as instructions, `switch` with fall-through default) in ildasm syntax with PDB local
  names; ReadyToRun `MethodDefEntryPoints` → named x64 bodies + `$funclet<N>` + C prototypes (`proto`); portable PDB
  embedded / `--pdb` / next to the file (provider); providers `.NET`, `.NET ReadyToRun`, `.NET debug`, tables
  `.NET metadata` + derived (`MethodBodies`, `PInvoke`, `CustomAttributes`, `SequencePoints`, `LocalVariables`,
  `R2RMethods`), `.resources` entries; `CT_DOTNET_BUNDLE` (v1–6+, deflate), `CT_DOTNET_RESOURCES`.
- **Tests**: mdump (System.Reflection.Metadata) facts of 6 fixtures: 2 950 compared, 0 diffs; ILSpy: 3 881
  instructions + 740 token operands identical; `.resources` vs ResourceReader; bundles byte-identical to the
  published files (corpus sf-sc incl.); R2R 25 / 25 vs the crossgen2 map; every method of 4 fixtures decompiles;
  5 + 1 fuzz targets.
- **Measured**: CoreLib (IL-only 2.1 MB) load 16 ms, analysis 41 ms; CoreLib .NET 10 R2R 15.3 MB open + T3 0.53 s;
  5 727 / 5 727 sampled CoreLib methods decompile in 224 ms.
- **Left**: portable-PDB lines into `program_line_at`; fixtures for mixed-mode / obfuscated / `#-` from a compiler /
  external portable PDB / `.resources` v1 / bundle v1–2 / non-Windows or composite R2R; R2R instance entry points,
  fixups, hidden generic-context argument; linked manifest resources; T4: generic substitution of callees,
  `lock` / `using` / `foreach`, multi-block filters, `stobj` / `initobj` intrinsics.

### 3.3 Android / Dalvik (group A) — T1–T4

- **Built** (`fmt/vm/dex*.cpp`, `fmt/android/*`, `api/cmds_android.cpp`, `ir/vl_dalvik.cpp`): dex 035–041 (041
  containers walked by `file_size`), all id tables, class data, code items, tries → `VmEh`, encoded values,
  annotations, debug info, hidden-api; multidex bundle resolved in `prefinish`; ISA_DALVIK (all 256 opcodes +
  payloads as `VMI_DATA`), smali-like text with resolved ids; literals = `const-string` targets + String static
  values; producer from `~~D8` / `~~R8` / `~~L8` markers; apk entry = launcher activity `onCreate`; AXML (UTF-8 /
  CESU-8 / UTF-16 pools, tolerant chunk walk, framework attribute names by id) → text XML / aapt2 tree (`xml`);
  `resources.arsc` (dense / offset16 / sparse, bags, configs); APK Signing Block v2 / v3 / v3.1, v4 `.idsig`, v1
  PKCS#7, X.509 via a bounded DER walker (listed, not verified); manifest sections Dex / Android / XAPK / APKS /
  Signing; tables `dex.*`, `android.components / arsc`.
- **Tests**: 942 method code blocks of 8 fixtures identical to `dexdump -d`; 4 binary XML files identical to aapt2
  xmltree; arsc names / values vs aapt2; signatures vs apksigner; manifest vs aapt2 badging; malformed AXML corpus;
  every method of 6 dex fixtures decompiles; 4 + 5 fuzz targets.
- **Measured**: d8 multidex corpus (10.7 MB dex): open + analysis 0.55 s; big.apk (13 MB apk, 33 MB dex) 1.02 s;
  4 425 / 4 425 sampled methods decompile in 174 ms.
- **Left**: dex 040 / 041 fixtures; signature verification, SourceStamp, v3.1 lineage; Kotlin metadata; T4:
  register type inference, lambda / concat / d8 idioms.

### 3.4 Java / JVM (group A) — T1–T4

- **Built** (`fmt/java/*`, `ir/vl_jvm.cpp`): class reader (every cp tag, every attribute flattened, annotations,
  module-info), "Java class" VM row for `.class` and every class of a jar / war / ear / Spring Boot jar (one
  bundle); constant pools resolved after the last member through in-module superclasses / interfaces, else one
  deduplicated ref per (kind, owner, name, desc); entry from `Start-Class` / `Main-Class` / the only `main`; data
  symbols for classes and fields (named field xrefs); method display `pkg.Class.name(params)`, overlays `pkg.C[17]`;
  ISA_JVM (all opcodes, `wide` as `iload_w`, method-relative switch padding), javap-like with resolved operands and
  decoded `invokedynamic` (lambda → impl method with xref, concat recipes, type switches, records); manifest
  "Java classes" + "Jar", ten metadata tables, jar resources; `CT_JAR_EXE` (overlay shifted / absolute rebased,
  RCDATA / type 688 / "JAR" resource) → member `app.jar`; CAFEBABE split (class detect: major 45–90 + cp tag walk;
  `fat_container_detect` requires `image_detect == FMT_MACHO`).
- **Tests**: 137 classes / 536 methods / 6 690 insns / 10 342 cp entries identical to javap (JDK 25); jars, nested
  Spring Boot paths, exe wrappers; every method of the JDK 8 / 17 / 21 / 25 fixtures + app.jar decompiles; 4 + 1
  fuzz targets.
- **Measured**: JDK 8 `rt.jar` (60 MB, 19 513 classes): open + T3 1.07 s, 4.44 M insns; extract-all 25 ms; 6 728 /
  6 731 sampled methods decompile (3 `jsr` / `ret`).
- **Left**: real Launch4j / exe4j / JSmooth / WinRun4J samples (type 688 unverified), exe4j encrypted jars;
  StackMapTable decoding; signature verification; Kotlin `d1`, Scala / Groovy; merging Spring Boot / war libs into
  the bundle; T4: javac idioms (finally duplication, string / enum switches, try-with-resources, synthetic
  accessors), lambdas as `() -> …`.

### 3.5 Unity IL2CPP (group B)

- **Built** (`fmt/il2cpp/*`, `api/cmds_il2cpp.cpp`): `global-metadata.dat` 24.0, 24.1, 24.2–24.5, 27.x, 29.x, 31, 35,
  38, 39 (table-driven layouts chosen by validation; 38+ variable-width indices); found next to the binary like a
  PDB (Windows / Android / flat layouts) or `--metadata`; `g_MetadataRegistration` / `g_CodeRegistration` by data
  scans validated against metadata counts and image names (sub-version scored); names `Ns.Class$$Method`, generic
  bodies, `StringLiteral_N`, `X_TypeInfo`, `Method$…`, `Field$…` as `SYM_DEBUG` + seeds; types `X_Fields` (bases
  flattened), `X_StaticFields`, `X_o`, `X_c`, `T_array`, prototypes `ret f(X_o* __this, …, const MethodInfo*
  method)`; decompiler field names through `DecompOptions.field` (`__this->fields.hp`); Unity version from
  `globalgamemanagers` / `UnityPlayer.dll`; `il2cpp` command, `info` lines, Summary row.
- **Tests**: synthetic fixture DLL per version (x64: 11, x86: 3) + written metadata; names vs the linker map,
  offsets, prototypes, commands, decompiler members, wrong magic / unsupported version, metadata fuzz.
- **Measured** (real games, read-only): v31 We Were Here 129 751 / 144 355 methods named, parse 69 ms, locate
  97 ms; v39 Rust (271 MB) 712 339 bodies, locate 191 ms.
- **Left**: metadata 104+ and pre-24; encrypted metadata (warned only); `il2cpp_init` xref fallback; runtime idioms;
  field types of loaded locals; enum constants; typed struct-pointer params for PDB / DWARF programs.

### 3.6 .NET NativeAOT (group B)

- **Built** (`analysis/nativeaot.*`, `aot_program.cpp`, `api/cmds_aot.cpp`): RTR module header scan (with or
  without `DotNetRuntimeDebugHeader`), sections by id, .NET major + exact runtime version; dehydrated data
  rehydrated into the zero bss at open and its pointers added to `img->relocs` (vtable xrefs / seeds); MethodTables
  from frozen objects + TypeMap + closure + strict scan, named from reflection metadata (handle layouts per major);
  frozen `System.String` literals with xrefs + IDA-style labels; method names from the stack-trace map; unnamed
  virtual slots `Type::vslot_N`; runtime helper signature set `data/sigs/runtime/nativeaot_x64.pgsig` (2 333
  signatures, loaded only for NativeAOT) + `Rhp*` noreturn names; `runtime` command.
- **Tests**: 6 corpus images (.NET 8 / 9 / 10 × with / without stack-trace data), decoder units, mutation fuzz.
- **Measured**: MethodTables vs the .NET 10 PDB: 421 / 440 found, 0 false; 1 631–2 149 method names per image;
  parse < 2 ms; analysis 55–120 ms.
- **Left**: generic instantiation MethodTable names; reflection `InvokeMap` names; MethodTables → types / vtables
  for virtual-call naming; win-x86 / .NET 7 fixtures; runtime idioms.

### 3.7 GraalVM native-image (group B)

- **Built** (`analysis/graalvm.*`): detection by `.svm_hea` section / isolate exports; versions from the image
  heap; heap layout (base, hub / reference shifts, field offsets) derived from the heap anchored on
  `java.lang.String` with hash checks; hubs → named classes; Latin-1 / UTF-16 String literals with xrefs (from
  `[r14+disp]` and GraalVM 21 mov-imm heap offsets); `-g` builds named through the PDB reader.
- **Tests / measured**: 4 corpus images (CE 21 / 25 × plain / `-g`): 3 210 / 2 255 classes, 31 160 / 13 380
  strings; heap walk 5–10 ms.
- **Left**: method names of stripped images (CodeInfo decoding), Linux ELF / shared libraries / uncompressed
  references, vtables via hubs.

### 3.8 Python (group C) — T1–T3

- **Built** `.pyc` (`fmt/python/pyc*.cpp`): marshal formats 0–5 for Python 2 and 3 (all type codes, `FLAG_REF`,
  code objects for 2.x / 3.0–3.7 / 3.8–3.10 / 3.11+, recursion cap); opcode tables 2.7, 3.0–3.14 generated
  (`tools/pyc/gen_pyc_opcodes.py` → `pyc_opcodes.inc`) from each interpreter's own modules (2.7 / 3.0–3.4 from
  `Lib/opcode.py` parsed as text); 228-entry magic history; exact `dis` semantics per version (inline caches,
  EXTENDED_ARG, line tables, 3.11+ exception tables, labels, `repr`); "Python bytecode" row: flat `.pyc` and `*.pyc`
  bundles, code objects as functions (`module:qualname`), nested ones as children, string constants as literals,
  IMPORT_NAME / FROM as imports; ISA_PYC; manifest + tables `code`, `consts`, `exceptions`, `dis`.
- **Built** wrappers (`fmt/python/wrap*.cpp`): PyInstaller CArchive (cookies 2.0 / 2.1+, overlay / ELF `pydata` /
  fork cookies by shape), PYZ (members as complete `.pyc`, header from the PYZ magic), encrypted PYZ (key from
  `pyimod00_crypto_key`, AES-128 CTR / CFB8, checked by a full inflate + Adler-32; handed out decrypted), py2exe
  (`PYTHONSCRIPT` split with references inlined), zipapp, cx_Freeze (+ `lib/library.zip` next to the exe), Nuitka
  onefile 4.x (stored / zstd), PyOxidizer packed resources v2 / v3; "Python" manifest sections, `pyinstaller_toc`.
- **Tests**: 49 pyc (3.5–3.14), 818 code objects exact vs `dis`; stdlib corpus 316 files / 31 705 code objects
  exact; 241 marshal blobs; PyInstaller TOCs vs its own reader; Nuitka 10 / 10 SHA-256; PyOxidizer 1 434 / 1 434
  and py2exe 3 / 3 load in CPython; 4 + 8 fuzz targets.
- **Measured**: `_pydecimal.pyc` 3.14 `info` 3.6 ms; 575-member PyInstaller `members` 114 ms (CLI process), nothing
  unpacked to list.
- **Left**: 2.7 / 3.0–3.4 ground truth; pre-release magics use the final table; Nuitka < 4.x; py2exe
  `bundle_files` 1 / 2 DLL; Python 2 wrappers untested; unify the two marshal readers (pyc loader + wrapper TOC
  reader).

### 3.9 NSIS (group C) — T1 + T2

- **Built** (`fmt/installer/nsis*.cpp`): firstheader at 512-aligned overlay offsets (+ bare body); solid /
  per-block by trial decoding; zlib / NSIS-bzip2 / LZMA / stored; opcode variant tables (NSIS 2 / 3, log, Park
  Unicode / log) chosen by scoring with priors; NSIS 2 ANSI / 3 ANSI / Unicode / Park strings with variables, shell
  folders and language strings; members by output path (`$INSTDIR/app.exe`), plugins under `$PLUGINSDIR`, the
  uninstaller rebuilt from stub + icon patches + body; manifest (sections, pages, registry, ini, shortcuts, exec,
  plugin calls, uninstaller); tables `commands`, `uninstall_commands`, `sections`, `pages`, `files`, `actions`.
- **Tests**: 18 makensis 2.46 / 3.11 fixtures vs truth (members by SHA-256, actions), NSIS 3 ANSI, stored header;
  7 real installers on this machine read-only.
- **Left**: BCJ-filtered LZMA (refused); NSIS 1.x / 2.0 betas; non-default header layouts; other languages than
  the first; non-linear `$OUTDIR`.

### 3.10 Inno Setup (group C) — T1 + T2

- **Built** (`fmt/installer/inno*.cpp`): SetupLdr table (RCDATA 11111, 32 / 64-bit, CRC), setup-0 id, CRC-checked
  LZMA blocks, 6.4+ encryption header; table-driven record layouts for setup-data 5.5.7–5.6.x, 6.0.x, 6.7.x (others:
  file locations only + warning); setup-1 chunks stored / zlib / bzip2 / LZMA / LZMA2 with a per-thread solid-chunk
  cache; call filter undone; encrypted chunks `CE_ENCRYPTED`; members by DestName (`{app}/app.exe`) + `setup.e32`;
  manifest (header, every entry list, `[Code]` procedure names from the IFPS header); one table per entry list.
- **Tests**: 8 ISCC fixtures (corpus) vs truth + innoextract; synthetic 6.0 Unicode / 5.5 ANSI installers; SHA-1 /
  SHA-256 of every file in Inno's own 5.5.9 / 5.6.1 / 6.0.5 / 6.7.4 installers.
- **Left**: 6.1–6.6 layouts; < 5.5.7; disk spanning; wizard images / ISCrypt as members; hash mismatch reporting;
  encrypted fixtures (need `ISCrypt.dll`).

### 3.11 MSI and Windows Installer files (group C) — T1 + T2

- **Built** (`fmt/installer/cfb*.cpp`, `msi*.cpp`, `cab*.cpp`, `msix.cpp`): CFB v3 / v4 (DIFAT, mini stream,
  red-black directory walked iteratively, cycle caps), storages extract as standalone compound files (`.mst` inside
  `.msp`); MSI stream names, string pool (codepage, long strings), every table from `_Tables` / `_Columns`, summary
  info, kind by root CLSID; install paths from Directory / Component / File; `CT_CFB` members: streams (PE custom
  actions `CE_IMAGE`, cabinets `CE_CONTAINER`), `files/<install path>` from the right cabinet, `tables/<name>`;
  manifest (summary, properties, merge module / patch metadata, custom actions by type joined with every sequence,
  SYSTEM counts, script text, files, media, registry, services, transform changes); `metadata` static + dynamic
  tables; CAB (`CT_CAB`: whole file, IExpress RCDATA, SFX overlay) with per-folder cache; MSIX / AppX manifest.
- **Tests**: 5 WiX databases + patch: every table equal to the Windows Installer API dump, files hash-checked; 6
  cabinets vs `expand`; synthetic CFB writer (sector sizes, broken chains, truncation); 3 fuzz targets.
- **Measured**: 131 cached packages in `C:\Windows\Installer` (1.5 GB): members / manifest / metadata / extract all
  succeed; `members` ≤ 150 ms (LibreOffice 376 MB, 21 265 members: 143 ms).
- **Left**: transform row decoding / applying; Quantum; CFDATA checksums; multi-cabinet spans; external cabinets
  from disk; MSIX block-map / signature verification; `#name` members clash with `#index` syntax.

### 3.12 Node.js / JavaScript (group C) — T1 + T2

- **Built** (`fmt/wrap/node_*.cpp`, `asar.cpp`): Node SEA (PE resource, ELF note, Mach-O section, standalone
  `.blob`; both header variants; main script, snapshot / code cache flagged, assets); pkg (prelude parsing, DICT,
  payload start from the VFS, stored / gzip / Brotli, bytecode as `.v8cache`); nexe (sentinel trailer, nexe 5
  resource zip, 2–4 index); Bun (`.bun` section / `__BUN` / appended graph, layouts by validation, `.jsc`); Deno 2
  (`D3N0L4ND`, VFS + metadata JSON, transpiled modules + maps; 1.x eszip raw); asar (pickle + JSON, `.unpacked`
  listed); `package.json` manifest section.
- **Tests**: committed asar / SEA fixtures + synthetic payloads for every format; 13 corpus fixtures by size +
  SHA-256 vs the input trees; 9 fuzz targets.
- **Measured**: payload probes on 57–115 MB runtimes ~20 ms.
- **Left**: real fixtures for SEA on ELF / Mach-O, Bun trailer / < 1.1, Deno 1.x / 2.0 spelling, nexe 2–4, vercel
  pkg; Bun module-format names; `manifest` / `info` on big runtimes are slow (x86 analysis of the runtime).

### 3.13 Perl (group C) — T1 + T2

- **Built** (`fmt/wrap/par.cpp`): `\nPAR.pm\n` trailer, `FILE` records (`FILE/<name>`), embedded zip (absolute or
  relative offsets); manifest: META.yml, main script, modules, MANIFEST count, Perl version from `perl5xx.dll`;
  perl2exe / PerlApp detected (masked markers, unverified).
- **Tests**: PAR corpus fixture: 484 zip members + 104 FILE records. **Left**: perl2exe / PerlApp samples.

### 3.14 Ruby (group C) — T1 + T2

- **Built** (`fmt/wrap/ocra.cpp`): OCRA 1.3 (synthetic only) and OCRAN (layout from the fixtures, whole-stream LZMA,
  25 MB decoded in ~0.2 s); manifest: script, launch command, env, gems, Ruby version; Ruby Packer / Tebako detected.
- **Tests**: OCRAN stored + LZMA: 211 members. **Left**: real OCRA 1.3, Tebako / Ruby Packer samples.

## 4. Milestones

- **M13 — Foundations** — *done* 2026-12-01: ISA seam, module tables, bundle images + layout stamp, container
  registry + nesting + `!` paths + payload probing, budget, `extract` / `manifest` / `metadata` / `resources` /
  `members` rows, Manifest / Metadata / Members panels, bzip2 / LZX / Brotli / BCrypt.
- **M14 — .NET** — *done*: metadata, CIL, P/Invoke, resources, portable PDB, bundles, ReadyToRun.
- **M15 — Wrappers and installers** — *done*: Python wrappers, NSIS, Inno, MSI / CFB / CAB / MSIX, Node SEA / pkg /
  nexe / Bun / Deno / asar, jar exes, PAR, OCRA.
- **M16 — Java family** — *done*: class / jar / module + JVM; dex / apk / AXML / arsc / signing + Dalvik.
- **M17 — Wasm + Python bytecode** — *done*.
- **M18 — Native runtimes** — *done* for IL2CPP and NativeAOT; GraalVM partial (stripped images: classes + strings
  only).
- **T4** — *done* for group A: bytecode CFG with EH, Wasm → CIL → Dalvik → JVM decompilation. Open: javac / d8
  idioms, wasm EH, group B runtime idioms.

## 5. Testing and measured numbers

- Fixtures: build-built where the toolchain is on every machine (in-box csc / ilasm → `dotnet_*`, clang wasm32 →
  `wasm_*`, IL2CPP fixture DLLs per metadata version); everything else generated offline and committed (256 KiB
  cap per binary): `tools/gen_managed_fixtures.ps1` (python / java / android / wasm / dotnet; 820 files, 8.6 MB) and
  `tools/gen_managed_fixtures_b.ps1` (wrappers / installers; index `tests/fixtures/managed/index_b.tsv`, 41
  committed, 29 corpus, 3 gaps); `tools/gen_aot_fixtures.ps1`, `tools/gen_msi_extra.ps1`,
  `tools/installers/*`, `tools/pyc/gen_stdlib_corpus.py`, `tools/gen_dex_corpus.ps1`, `tools/gen_perf_corpus.ps1`.
  The build never depends on the offline toolchains (`.toolchains/`, run through `tools/toolchains.ps1`).
- Ground truth from each reference tool: `dis`, `javap`, `dexdump`, aapt2, apksigner, `llvm-objdump` /
  `wasm-objdump`, System.Reflection.Metadata + `ilspycmd -il`, crossgen2 maps, ResourceReader, PyInstaller's own
  readers, innoextract, the Windows Installer API, `expand`, the packers' input trees. Comparisons are exact.
- Corpus (`%PEREGRINE_CORPUS%`, ~1.1 GB: SDK bundles, NativeAOT / GraalVM images, Inno, big runtimes, Python stdlib
  ground truth, perf samples): tests skip with a note without it. `--corpus` mode: 1 139 files, 0 crashes, 77.5 s.
- **Corpus fixtures committed** (2026-12-02): every test that needed the corpus runs on a clean clone. Our own builds
  up to 6 MiB are committed as they are (set B cap raised from 256 KiB); larger ones as `<rel>.zst` made by
  `tools/slim_fixtures.py` (Python 3.14 `compression.zstd`, deterministic, listed in
  `tests/fixtures/managed/slim.tsv`): `copy`, `zst` (whole file) or `slim` (outer-PE sections outside a keep list
  zero-filled, optionally the code of uncompressed PEs inside the payload; headers, kept sections and overlay
  byte-identical, sizes and offsets unchanged). `mfb_fixture_path` prefers the committed file, else inflates the
  `.zst` once into `build/<preset>/fixtures/mfz/` (per-pid temp + rename: parallel tests don't race), else the corpus.
  ~53 MB in git. PyInstaller onefile / PyOxidizer were rebuilt without unused stdlib parts (8.4 → 5.5 MB, 39 → 13 MB),
  cx_Freeze without the user's temp path; `inno605_callfilter` installs a generated x86-like file instead of
  Windows' notepad. Third-party binaries (`inno/real`, CoreLib, d8's own dex, rt.jar, the Python stdlib) stay
  corpus-only extras. `tests/test_reverse_fixtures.cpp` decompiles methods of these programs (NativeAOT .NET 8 / 9 /
  10, GraalVM 21 / 25, ReadyToRun, .NET bundle members, PyInstaller / PyOxidizer / py2exe / cx_Freeze pycs, jar-exe
  classes) and checks calls, literals and constants from their sources.
- **Semantic fixtures** (2026-12-02, `tests/fixtures/managed/sem/`, DESIGN.md §12): programs whose every function is a
  test case, built by the real toolchains, with a truth file the same program wrote on its own runtime
  (`<function>|<args>|<result>`, format in `tests/vl_eval.h`). `tests/vl_eval.cpp` decompiles each function, runs the C
  token stream (VM semantics: masked shifts, saturating float-to-int, the VM's exceptions; wasm linear memory, frame
  slots, SIMD) and compares. Callees are decompiled and run the same way; the runtime library is a builtin table.
  `PG_VE_ONLY=<function>` runs one function's cases, `PG_VE_TRACE=1` prints every assignment.
  - wasm (`gen_sem_wasm.ps1`): `sem_wasm.c`, 85 functions, 3 882 cases, built by clang for wasm32 at -O0 / -O1 /
    -O2 / -O3 / -Os / -Oz / -O2 -g / -mcpu=mvp / -O3 -msimd128 and wasm64 -O2; truth from the same source compiled
    natively at -O0 and -O2 (the runs must agree: no undefined behaviour).
  - .NET (`gen_sem_dotnet.ps1`): C# 5 (`sem5.cs`, ~230 functions) by in-box csc and SDK Roslyn, Release / Debug;
    C# 13; VB (in-box vbc, SDK vbc); F# (fsc, optimized / debug); ilasm (filters, fault, unsigned branches, ovf
    ops, tail calls, localloc / cpblk); ReadyToRun of the C# 5 build. Truth per runtime: .NET Framework and .NET 10
    differ only in float-to-int conversions (Framework x64: INT_MIN out of range; .NET 9+: saturating).
  - JVM / Dalvik (`gen_sem_java.ps1`): 242 functions in 15 classes (`j8` + `j17` records / sealed / pattern switches
    + `j21`), javac 8 / 17 / 21 / 25 with `-g` and `-g:none` (8 jars), d8 (build-tools 37, min-api 21 / 26 / 34, debug
    and release) and R8 (api 26): 7 dex files. Truth: 4 275 + 59 + 32 cases, identical on every JDK. Two Dalvik
    functions are skipped (PLAN.md).
  - Also hand-written truth for the older JVM / Dalvik / wasm fixtures (`sem/smoke_*.truth.txt`).
  - Result (2026-12-02): every case of every build passes but the skipped ones. The evaluator recurses on the C
    stack: `peregrine-tests` links with a 32 MiB stack (`cmake/test_stack.cmake`).
- Fuzzing: ~3.6 M inputs over all targets + 214 K under ASan after the hardening pass; every saved failure replays
  clean.
- Final integration (2026-12-02, `int/managed`, `PEREGRINE_CORPUS` set): `peregrine-tests` 462 469 checks, 0 failed
  (release, 47 s), 462 468 / 0 failed (debug, 1 m 53 s); both presets warning-free.
- **§5 performance targets** (release, shared machine, 2026-12-01):

| Target | Sample | Result |
|---|---|---|
| Open + T3 of a 10 MB .NET assembly < 1 s | CoreLib .NET 10 R2R, 15.3 MB | **0.53 s** — met |
| Open + T3 of a 20 MB apk < 1 s | big.apk 13 MB, 33 MB of dex | **1.02 s** (≈ 31 ms / MB of dex) — met up to ~20 MB of dex |
| 500-member PyInstaller listed without unpacking | pyi_600.exe, 575 members + PYZ 243 | **114 ms** whole CLI process — met |
| (extra) rt.jar 60 MB | 19 513 classes | 1.07 s |

## 6. Decisions (2026-12-02)

Answers to the plan's open questions:

- **Q1 — decompiler output for group A** *(updated for first-class language views)*: one shared PIR/emitter
  pipeline (`decomp/emit.cpp`) with language-native types and syntax per ISA (Java/Dalvik: `boolean`/`byte`/`char`/
  `long`, `.length`, `>>>`, `super(...)`; C#: `bool`/`byte`/`sbyte`/`uint`/`ulong`/`string`/`object`, `.Length`,
  `base(...)`; implicit `this`, `()` instead of `(void)`), paired with `decomp/class_fmt.*` for class-structured
  Java / Dalvik / C# views (package/namespace, annotations/attributes, fields, properties/events, abstract/native/
  extern declarations, indented methods), WebAssembly module headers + export comments, Python code-object summaries,
  and language-accurate disassembly/decompiler labels (`JVM Bytecode | Java`, `Dalvik | Java`, `CIL | C#`,
  `Wasm | C`, `Python Bytecode`).
- **Q2 — Brotli**: implemented (own RFC 7932 decoder, ~700 lines). The static dictionary is data, taken from a
  local binary embedding it (node / bun / .NET) and checked by SHA-256; transforms from RFC Appendix B checked by the
  RFC's CRC-32; stored raw-deflated in `brotli_dict.inc`. No brotli source copied.
- **Q3 — one program per bundle**: kept. rt.jar (19.5 k classes) and a 33 MB-dex apk open + analyse in ~1 s; no
  per-member programs needed.

Design decisions taken while building (reasons in the unit commits and DESIGN.md §12):

- Type prefixes `Vm*` (module / ISA), `Ct*` (containers), `Mf*` (manifest / metadata / resources) instead of the
  plan's `MType` / `ManifestDoc` (ODR rule).
- Bytecode analysed by a separate pass merged after the x86 pipeline instead of gating every x86 pass (§2.4).
- Every `VmRef` gets an `.extern` slot and becomes an `Import`; .NET adds `.meta` slots for definitions without an
  address; wasm `.globals`: field / global / type operands get xrefs like native code.
- VM format detection runs before Mach-O (CAFEBABE); class detect is strict (major 45–90 + constant-pool tag walk).
- Cross-member resolution: dex in a `VmModule.prefinish` hook, JVM in the last member's load.
- Literal strings are the strings the code loads (`ldstr`, `ldc`, `const-string`, `LOAD_CONST`, wasm data), not
  whole string pools (those stay in `metadata`).
- Whole-file containers without a loader open as a read-only data image (§2.2) instead of failing.
- Container member lists of installers are flat (depth 0); paths use `/`, the manifest keeps the original text.
- Encrypted PyInstaller PYZ is handed out decrypted and re-packed; keys are accepted only if a whole entry inflates.
- Group B attaches at program level after debug info (§2.11), no new `Analysis` tables.
- IL2CPP: layouts chosen by validating candidates against the file, not by version branches; dumper naming
  conventions (`$$`, `StringLiteral_N`, `X_o`); inherited fields flattened.
- NativeAOT: dehydrated data rehydrated into the image at open (as the runtime does); helper signatures in a
  separate set loaded only for NativeAOT; COFF SECREL / SECTION relocations become fixups (wildcarded by the
  signature generator).
- GraalVM heap layout derived from the heap (anchor + hash checks), not tabulated per release.
- T4: PIR blocks = analysis blocks; stack values across blocks through `LS_VAR` slots; member identity as a `VF_RVA`
  operand; exception edges from the try's first block (handlers see values as of the try entry); sparse switches
  as compare chains; `ldloca` variables as escaped frame slots; metadata prototypes win over prototype callbacks
  for managed ISAs.
- Hardening: watchdog thread in the fuzz process; commit (PrivateUsage) as the allocation measure; quick fuzz pass
  lenient (4 GiB / 120 s), long runs 1 GiB / 30 s / 6 GiB job cap; flat images stay flat (lazy commit not done).
- Fixtures: ground truth from the packer's own reader where one exists; payload / plugin / custom-action binaries
  freestanding C so installers stay committable; synthetic PyInstaller / jar-exe fixtures where real ones are MBs
  or no tool exists; `tests/fixtures/managed/` is `binary` in `.gitattributes`.

## 7. Open questions

- Bundle layout migration of user records by `(member, offset)` when `VM_LAYOUT_VERSION` changes: build it before
  the first layout change, or keep the warning?
- `--metadata` (IL2CPP companion file) shares its name with the `metadata` command: rename to `--il2cpp-metadata`?

## 8. Not planned (candidates considered)

Besides the out-of-scope list in §1: AutoIt, AutoHotkey, Lua / LuaJIT bytecode, VB5/6 P-code, Delphi /
C++Builder RTTI + DFM, Flash (ABC), Erlang BEAM, OCaml bytecode, Godot `.pck` / GDScript, PHP (ionCube / Zend
Guard), Tcl starpacks, Flutter / Dart AOT snapshots, Office VBA p-code, Android App Bundles (`.aab`, protobuf
manifest).
