# .NET NativeAOT + GraalVM native-image (MANAGED.md §3.6, §3.7, M18) — agent notes (mg-aot-graal)

Written 2026-12-01 overnight. To be folded into MANAGED.md / DESIGN.md by the integrator.

## What was built

Group B passes on the existing x86 pipeline. Nothing depends on the M13 foundations: results go into existing
tables (program symbols + seeds, relocation sites, `StrLit`, `Xref`, `MetaLabel`), so no new `Analysis` table and
no `an_cache.cpp` row were needed.

| Piece | NativeAOT | GraalVM native-image |
|---|---|---|
| Detect | `RTR\0` module header (major 7–64, entry size 8 + 2·ptr, NativeAOT section ids ≥ 200) in non-exec data; `DotNetRuntimeDebugHeader` export (`DNDH` cookie) read when present (optional) | Image heap section (`.svm_heap`; PE truncates it to **`.svm_hea`**), or `IsolateEnterStub__*` / `graal_create_isolate*` exports / symbols |
| Versions | .NET major from the module header major (9 → 8, 10 → 9, 16 → 10, 8 → 7); exact runtime version string from `.rdata` (`8.0.34+<commit>` in .NET 8 / 9, `10.0.15\0` in .NET 10); debug-header contract version (3 / 4 / 5) | `java.vm.version` (`21.0.2+13-jvmci-23.1-b30`) found by its `-jvmci-` part in the heap, Java version = prefix before `+`, product string `GraalVM CE …` / `Oracle GraalVM …` |
| Image fix-up | **Rehydration**: the `DehydratedData` (207) command stream rebuilds MethodTables / frozen objects into the bss region at load, exactly as the runtime does at startup (only when that region is all zero); every pointer it writes becomes a relocation site (`img->relocs`) | — (the heap is file-backed) |
| Types | MethodTables: seeds from frozen objects' types and the TypeMap, closure over base / interface pointers, then a strict scan of the hydrated region (base type known, ≥ 1 code slot, ≤ 2 data slots for generic dictionaries, nulls ≤ code slots); names from the reflection metadata via the TypeMap hashtable + CommonFixupsTable; arrays as `Elem[]` | Hubs (`java.lang.Class` / `DynamicHub` objects: header decodes to the Class hub) with `DynamicHub.name` |
| Strings | Frozen `System.String` objects in `FrozenObjectRegion` (206) → exact-length UTF-16 `StrLit`s at the characters, xrefs copied from the object, object labelled IDA-style | `java.lang.String` objects (byte[] + coder: Latin-1 / UTF-16), verified with the stored hash code → `StrLit`s + xrefs, objects labelled |
| Code refs | ordinary rip-relative operands / relocations | `[r14 + disp]` (heap base register) and, in GraalVM 21, `mov reg, imm` heap offsets that are then added to r14 → xrefs to known objects only |
| Method names | Stack-trace map (blob 27) + metadata (blob 13) → `SYM_DEBUG` `Namespace.Type::Method` + seeds; virtual methods still unnamed (all of them on trimmed builds) from the MethodTable that introduces / overrides the slot: `Type::ToString` / `Equals` / `GetHashCode` for System.Object's slots 0–2, else `Type::vslot_N` | `-g`: CodeView in a PDB next to the exe → the existing PDB reader (nothing new needed) |
| Runtime helpers | `data/sigs/runtime/nativeaot_x64.pgsig` from the runtime libraries of .NET 8.0.34 / 9.0.23 / 10.0.15 (`Runtime.WorkstationGC.lib` + `bootstrapper.obj`), loaded only for NativeAOT images; `RhpThrowEx`, `RhpThrowHwEx`, `RhpRethrow`, `RhpFallbackFailFast` in the noreturn list | — |
| Front ends | `info` lines, Summary panel "Runtime" row, new `runtime` command (`sections` / `types` / `strings` / `methods`, `--filter`, paging, JSON) | same |

## File map

- `src/analysis/nativeaot.h/.cpp` — `NaoInfo`, `nao_open`, module header, rehydration (`nao_rehydrate`), MethodTables,
  frozen objects, TypeMap / native-format metadata reader (type names), stack-trace map, version detection.
- `src/analysis/graalvm.h/.cpp` — `GvmInfo`, `gvm_open`, layout derivation, hubs, strings, versions, `gvm_java_hash`.
- `src/analysis/aot.h`, `src/analysis/aot_program.cpp` — integration: `program_attach_aot` (symbols, seeds, relocs),
  analysis hooks `aot_add_xrefs` / `aot_add_strings` / `aot_add_labels`, signature set gating, `aot_summary`.
- `src/api/cmds_aot.cpp` — `info_aot_details` (called from `info_format_details`) and the `runtime` command.
- `tests/test_aot.cpp` — decoder unit checks, corpus fixtures, mutation fuzz of the parsers.
- `tools/gen_aot_fixtures.ps1` (+ sources in `tools/aot/nao`, `tools/aot/graal`) — builds the fixtures into
  `.corpus\aot` / `.corpus\graal`.
- `data/sigs/runtime/nativeaot_x64.pgsig` (650 KB) — runtime helper signatures (regenerate: below).

Shared files touched (small, local edits): `analysis/program.h` (two pointers `nao` / `gvm`), `analysis/program.cpp`
(attach / detach calls), `analysis/analysis.cpp` (strings + labels hooks after `find_strings`), `analysis/xrefs.cpp`
(hook before the sort), `analysis/sigpass.cpp` (one line), `analysis/cfg.cpp` (4 noreturn names), `db/an_cache.cpp`
(the runtime set in the key), `api/api.h` + `api/cmds_formats.cpp` (info hook), `app/summary_view.cpp` (one row),
`fmt/coff.cpp` (SECREL / SECTION fixups, see decisions).

## Formats (as implemented; sources read as documentation, no code copied)

**NativeAOT module header** (`ModuleHeaders.h`): `u32 'RTR\0'; u16 major, minor; u32 flags; u16 count; u8 entry_size;
u8 entry_type;` then `count` rows `{ i32 id; i32 flags; ptr start; ptr end }` (end valid when flags & 1). Section ids
200–213 (frozen objects 206, dehydrated data 207, …), 300 + n = ReflectionMapBlob n (TypeMap 1, CommonFixupsTable 8,
EmbeddedMetadata 13, StackTraceMethodRvaToTokenMapping 27). Ids and blob numbers are the same in 8 / 9 / 10.

**Sections** (MANAGED.md asked to verify): .NET 8 images have separate `.managed` (managed code) and `hydrated`
(bss destination of the rehydration) PE sections; .NET 9 and 10 merge them into `.text` / `.data` (the hydrated
region is the uninitialized tail of `.data`). Detection therefore never relies on section names, only on the module
header.

**Dehydrated data**: first i32 = relative pointer to the destination, then commands `b & 7` with payload `b >> 3`
(payload > 28: 1–3 extra little-endian bytes, + 28): 0 copy, 1 zero fill, 2 rel32 through fixup, 3 pointer through
fixup, 4 inline rel32s, 5 inline pointers; the fixup table (rel32s) follows the stream (`StartupCodeHelpers.RehydrateData`).

**MethodTable** (`MethodTable.h`, same fixed header in 8 / 9 / 10): `u32 flags` (low 16 = component size when bit 31),
`u32 base_size`, `ptr related` (base type / element type), `u16 vtable slots`, `u16 interfaces`, `u32 hash`, vtable,
interface pointers, optional fields. String MT = component size 2, base size 2·ptr + 6.

**Native-format metadata** (blob 13, signature `0xDEADDFFD`): compressed unsigned ints (low bits give 1–5 bytes);
handles are `type << 24 | offset` in .NET 8 / 9 and **`type << 25 | offset` in .NET 10**; untyped handles inside
records are `offset << 8 | type` (8 / 9) vs **`offset << 7 | type`** (10). The layout is picked from the module
header version and confirmed on the TypeMap tokens. Records read: TypeDefinition (flags, base, namespace, name, size,
packing, enclosing, …), TypeReference, Namespace{Definition,Reference}, TypeSpecification, TypeInstantiationSignature,
SZArray / Array / Pointer / ByRef signatures, type variables, ConstantStringValue (length + UTF-8).

**TypeMap** (blob 1): NativeHashtable (header byte: buckets shift << 2 | entry index size), entries = signed relative
offset to a tuple (CommonFixupsTable index, metadata token); the fixups table holds rel32 pointers to MethodTables.

**Stack-trace map** (blob 27): `i32 count`, then per entry a command byte (1 owner u32 token, 2 name, 4 signature, 8
generic signature + instantiation, 0x10 hidden) followed by a rel32 to the method. Hidden entries carry no owner.

**GraalVM image heap** (derived, measured on CE 21.0.2 and 25.0.5): references are compressed and relative to a heap
base **0x80000 below the `.svm_hea` section** in both; hub = base + (header >> hub_shift << 3) with hub_shift 3 (21:
fixed identity-hash field, 8-byte header) / 5 (25: 4-byte header, 2 extra reserved bits); reference shift 0 (21) / 3
(25); arrays: length at +12 (21) / +4 (25); `String`: 21 = hash +12, value +16, coder +24 (4 bytes of padding after
value); 25 = value +4, hash +8, coder +12. Derivation: find byte[] "java.lang.String" (length 16 before it) → its hub
→ the Class hub (its own hub) for each (hub shift, heap base candidate: 0x80000 first, then every page up to 4 MiB) →
a String object referencing the array whose hash field equals `"java.lang.String".hashCode()` → String hub → the
DynamicHub field pointing at that String (= name) → coder offset by a vote over all Strings (the offset whose byte
makes the stored hash codes match). Every string is then checked against its stored hash.

## Measured (2026-12-01, release, shared machine, `PEREGRINE_NO_ANALYSIS_CACHE=1`)

Fixtures: `tools/aot/nao/Program.cs` (class hierarchy, interface, generic, exception) published with .NET SDK
10.0.404 for net8.0 / net9.0 / net10.0 (ILCompiler 8.0.34 / 9.0.23 / 10.0.15), `OptimizationPreference=Size`,
`InvariantGlobalization`, `UseSystemResourceKeys`; `tools/aot/graal/GvmHello.java` with GraalVM CE 21.0.2 / 25.0.5,
`-O1 -march=compatibility`.

| Image | Size | MethodTables (named) | Strings | Methods named | Rhp* by sigs | Analysis total |
|---|---|---|---|---|---|---|
| nao_net8_st | 1.06 MB | 1 000 (523) | 625 | 2 149 | — | 82 ms |
| nao_net8_nost | 0.96 MB | — | 622 | 0 | 72 | 120 ms |
| nao_net9_st / nost | 0.94 / 0.83 MB | 476 (382, nost) | 607 / 604 | 1 901 / 0 | 70 (nost) | 65 / 93 ms |
| nao_net10_st / nost | 0.84 / 0.74 MB | 315 (299, st) | 587 / 585 | 1 631 / 0 | 64 (nost) | 55–90 ms |

- MethodTable accuracy vs the PDB of the same .NET 10 build (`??_7…@@6B@` publics inside the hydrated region): **421 of
  440 found, 0 false** (96 % recall, 100 % precision). Misses: `System.__Canon` and abstract generic instantiations
  whose slots are all null (`ArrayPool<Bool>`, …).
- Method names (.NET 10 st): 1 631 names, all at PDB symbol addresses; the PDB has 2 902 managed + native code publics
  (the rest: `GetFieldHelper`s, compiler stubs, C++ runtime — the latter partly named by the signature set).
- Functions with a `Type::` name: .NET 10 st 2 219 (48 of them `vslot_`); nost builds 1 098 / 876 / 812 for .NET 8 / 9 / 10
  (452 / 261 / 237 `vslot_` names, the rest from the signature set and Object's three slots, e.g. `Shape::ToString`).
- Signature set: 2 333 signatures (5 919 functions; 2 242 duplicates across the three versions); 776–826 functions
  named per image incl. `RhpNewFast`, `RhpNewArrayFast` (10), `RhpThrowEx` / `RhpRethrow` (noreturn), write barriers
  (`RhpAssignRef`, `RhpCheckedAssignRef`, …), `RhpPInvoke`, `RhpStackProbe`, GC internals.
- GraalVM: gvm21_plain 13.8 MB: 3 210 classes, 31 160 strings, total analysis 760 ms (xrefs pass +11 ms for the r14 /
  immediate decode); gvm25_plain 5.0 MB: 2 255 classes, 13 380 strings, 143 ms. `-g` builds: method names from the PDB
  (`GvmHello::main`, `GvmHello::checksum`). Stripped images: **classes + strings only** (as MANAGED.md asked to measure);
  no method names (see gaps). No class ground truth exists (the `-g` PDB has no class symbols): counts only.
- Load-time parse cost: NativeAOT < 2 ms; GraalVM heap walk + layout ~10 ms (21) / ~5 ms (25).

## Decisions (with reasons)

1. **Rehydrate into the image** (`img->mem`) at program open, and add the written pointer fields to `img->relocs`.
   The runtime does exactly this at startup; afterwards the listing / hex / decompiler see real MethodTables and the
   existing reloc-driven passes give vtable xrefs and `FN_DATA_PTR` seeds for free. Only done when the destination is
   all zero (memory dumps keep their bytes). The analysis-cache key already hashes `img->mem` and the relocs.
   Consequence: `info` shows more relocs than the PE's `.reloc` has (3 213 vs ~500 on .NET 10).
2. **No new Analysis tables**: everything maps onto existing ones (symbols `SYM_DEBUG`, `dbg_funcs`, `StrLit`, `Xref`,
   `MetaLabel`), so the `.pgcache` schema and `an_cache.cpp` rows are untouched (only the key gained the runtime set).
3. **String xrefs**: code references the object; the string text sits 12 (NativeAOT) / 8–16 (Graal) bytes further.
   The xref pass copies every xref to a string object onto its text, and the object gets an IDA-style label
   (`aWithArea`), so the listing shows `lea rdx, [aWithArea]` and `strings` shows the refs.
4. **Label names**: `Namespace.Type::MethodTable`, `MethodTable_<VA>` when unnamed, `java.Class::class` for hubs,
   `__nativeaot_<SectionName>` for module sections, `__ReadyToRunHeader`. Method names `Namespace.Type::Method`
   (ildasm-like, as MANAGED.md §2.5 suggests for CIL), nested types with `+`, generics `Name`1<Arg>`.
5. **Runtime helper signatures in a separate set** under `data/sigs/runtime/` (not loaded by default), added to the
   sets only when the image is NativeAOT: other x64 images don't pay for 2 333 extra signatures. 650 KB committed as
   bundled data (like the 4 MB MSVC sets), not as a fixture.
6. **COFF `SECREL` / `SECTION` relocations are now recorded as fixups** (bytes left as they are) so the signature
   generator wildcards them. Without it every TLS-using function (`RhpNewFast`, the allocators) never matched. This
   also changes what a regenerated MSVC set would contain (TLS-using CRT functions become matchable); the bundled MSVC
   sets were not regenerated.
7. **`IlcGenerateStackTraceData` is no longer read by ILCompiler 10** (verified: identical binaries); the generator
   sets `StackTraceSupport=false` too (that is what drops the stack-trace map now).
8. **NativeAOT needs no lld fallback here**: the machine has Visual Studio 18 (MSVC 14.52); only `vswhere.exe` was not
   on PATH, which made `findvcvarsall.bat` fail with a garbled linker command. The generator puts the VS Installer
   folder on PATH. (lld-link instead of link.exe was not needed and not tried.)
9. **GraalVM layout derived, not tabulated**: two releases already differ in header size, hub shift, reference shift
   and String field order; deriving from the heap (anchor + hash checks) degrades to "no layout" with a warning
   instead of wrong names on an unknown release.
10. **GraalVM -g**: on Windows `-g` produces CodeView + a PDB; the existing PDB reader names everything. No DWARF work.
11. Large fixtures are in the corpus only (0.7–14 MB each, over the 256 KiB cap); tests skip with a note without
    `%PEREGRINE_CORPUS%`.

## Using / extending

- CLI: `peregrine-cli info x.exe` (nativeaot / graalvm lines), `peregrine-cli runtime x.exe types --filter Circle`,
  `runtime x.exe strings --filter Hello`, `runtime x.exe methods`, `runtime x.exe sections`.
- A new .NET major: add its module-header major to `dotnet_of` (nativeaot.cpp); if the metadata handle layout
  changes again, `setup_metadata` already falls back by voting on the TypeMap tokens. Add its runtime libraries to
  the signature set:
  `peregrine-cli sigs make <Runtime.WorkstationGC.lib> <bootstrapper.obj> ... --out data/sigs/runtime/nativeaot_x64.pgsig
  --name ".NET NativeAOT runtime ..."` (the libraries are in the NuGet cache after a NativeAOT publish:
  `runtime.win-x64.microsoft.dotnet.ilcompiler/<v>/sdk/` for 8 / 9, `microsoft.netcore.app.runtime.nativeaot.win-x64/<v>/runtimes/win-x64/native/` for 10).
- Regenerate fixtures: `powershell -NoProfile -ExecutionPolicy Bypass -File tools\gen_aot_fixtures.ps1 [-Only nao|graal]
  [-Out <corpus>] [-Toolchains <main checkout>\tools\toolchains.ps1]` (a worktree has no `.toolchains`).
- Fuzz longer: `PEREGRINE_AOT_FUZZ=2000 peregrine-tests "runtime metadata fuzz"` (mutates the module header,
  sections, metadata blobs and the image heap of three corpus fixtures; every 16th input is also analysed).

## Known gaps

- NativeAOT: generic instantiation MethodTables have no names (the TypeMap maps definitions only; names would need
  GenericDefinition / GenericComposition optional fields); method names on `nost` builds only for runtime helpers
  (signatures) and virtual slots (`Type::vslot_N`; abstract-method throw stubs shared by several slots get the first
  type's name) — reflection `InvokeMap` names not done; MethodTables are not
  turned into `types/` records / vtables for virtual-call naming (MANAGED.md "Later"); x86 (win-x86) NativeAOT
  untested (code is pointer-size generic); .NET 7 (module header 8) mapped but untested (no fixture).
- GraalVM: stripped images get no method names — SubstrateVM keeps method names for stack traces in its CodeInfo
  encodings (frame info + `String[]` name tables in the heap); decoding that is the research-heavy next step. Linux ELF
  images (`.svm_heap`) untested (no Linux native-image on this machine); shared libraries untested; the heap-base
  candidates assume the base is ≤ 4 MiB below the heap section; images built without compressed references are not
  handled (warning only). Vtables via hubs not done.
- The UTF-16 string display of non-Latin characters in the CLI `strings` view comes out as single bytes (shared
  display code, not changed here); `runtime strings` prints `\uXXXX`.
- `xrefs <file> aWithArea` doesn't resolve label names (`an_resolve` doesn't search `MetaLabel`s); use the address.
