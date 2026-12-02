# mg-dotnet: .NET (MANAGED.md §3.2, M14)

Agent notes (2026-12-01) for the integrator: metadata, CIL disassembly, P/Invoke imports, resources, portable PDB,
single-file bundles and ReadyToRun on top of the M13 foundations (docs/notes/mg-found.md). Everything is in
`src/fmt/dotnet/` (prefix `Cli` / `cli_`) plus two test files; one shared file got a 2-line edit (`db/db_types.cpp`).

## 1. What works

- **Metadata** (`cli_meta`): root + streams (`#~`, `#-` with Ptr-table indirection, `#Strings` (padding trimmed like
  SRM), `#US`, `#Blob`, `#GUID`, `#Pdb`, `#JTD`), the schema of every ECMA-335 table (0x00–0x2C) and every portable
  PDB table (0x30–0x37), heap-size flags, coded-index widths from row counts (portable PDBs: the type-system row counts
  from `#Pdb`), EnC extra-data flag. Cells are read on demand from the row bytes; nothing is copied besides the root.
- **Signatures** (`cli_sig`): every element type incl. modifiers, generic instantiations, `!N` / `!!N` (names from
  GenericParam when a context is known), general arrays with bounds, function pointers, vararg sentinels; method /
  field / property / locals / TypeSpec / MethodSpec blobs in ilasm syntax; type names for TypeDef (nested `Outer/Inner`),
  TypeRef (`[asm]Ns.T`, `[.module x]`, nested), TypeSpec, ExportedType; custom-attribute blobs (fixed + named args,
  enums — local underlying type from `value__`, external assumed int32 —, `System.Type`, boxed objects, arrays).
- **Image hook** (`cli_load`, `VM_IMAGE_HOOK_REGISTER`): TypeDefs → `VmType` (ids = rid − 1), MethodDefs → `VmMethod`
  in type-list order (so each type's methods are contiguous; map `CliModule.method_vm` / `vm_method_rid`), IL bodies
  (tiny / fat, locals signature, small / fat EH sections, chained sections) → exact code extents + `VmEh`, FieldRVA data,
  `#US` entries → UTF-16 literals, embedded manifest resources → `VmRes`, entry-point token → entry method. References:
  P/Invoke (ImplMap) → `VmRef{scope = module, name = entry point}` = **imports `user32.dll!MessageBoxW`**; TypeRefs and
  external MemberRefs → refs with `.extern` slots (imports named `[System.Console]System.Console::WriteLine`); MemberRefs
  whose parent is a local TypeDef / a TypeSpec of one / a MethodDef (vararg call sites) resolve to the local definition
  (same name + signature blob). A `.meta` segment gives every TypeDef, every Field without RVA data and every body-less
  MethodDef a 4-byte slot + data symbol, so field / type / abstract-method operands get addresses and xrefs. Whole IL
  bodies (header + code + EH sections) are `IsaRange`s (x86 passes treat them as data).
- **CIL ISA row** (`cli_isa`, `ISA_CIL`): all one-byte and `0xFE` opcodes (prefixes are their own instructions, as
  ildasm / ILSpy list them; `no.` decoded with its operand byte), `switch` (targets relative to the end, fall-through as
  the default target), flows (`leave` = jump, `endfinally` / `endfilter` = return, `throw` / `rethrow` = trap, `jmp` =
  jump to the method, `calli` = indirect call), xrefs: calls → method code / import slot (`VMI_CALL_IMPORT`), `ldftn` →
  offset, fields read / write / offset, type operands, `ldstr` → the literal. Formatter = ildasm syntax:
  `call instance void [mscorlib]System.Object::.ctor()`, `call !!0 class Gen`1<string>::Ident<int32>(!!0)`,
  `ldfld class List`1<!0> class Box`1<!T>::_items` (TypeSpec owners / MethodSpec arguments in the code's generic context,
  member signatures with numbered vars — ILSpy's convention), locals by portable-PDB name else `V_N`, args by Param name
  (`this` for arg 0 of instance methods).
- **Mixed-mode / native bodies**: MethodDefs with `CodeType native` become named x86 functions (symbol + seed).
- **ReadyToRun**: `ManagedNativeHeader` → `RTR` header, CompilerIdentifier, RuntimeFunctions, MethodDefEntryPoints
  (NativeFormat `NativeArray`, fixup bit handling) → every precompiled body named `Ns.Type::Method` (x64 function in the
  same program), funclets / cold parts named `…$funclet<N>`; **prototypes**: `cli_r2r_types` turns each method signature
  into a C function type (`void f(void *this_, void *Name, int Age)`, win64) that `db_types` loads like PDB procedures
  (shown by `proto`, used by the decompiler).
- **Portable PDB**: debug directory CodeView path (`.NET debug` manifest section) and the embedded `MPDB` entry
  (deflate, budget-charged) parsed at load → local names in the listing; a portable PDB given with `--pdb`
  (`LoadOptions.pdb_path`) is loaded the same way; a `.pdb` next to the file (portable, `BSJB`) is read by the metadata
  provider (`MfSource.path`). Sequence points decoded (document records, hidden points, deltas).
- **Providers** (`cli_mf`): `manifest` section `.NET` (metadata version, CLR flags, code kind, assembly identity with
  PublicKeyToken (SHA-1 of the key), module + MVID, target framework, entry point, counts, references with tokens,
  P/Invoke modules with their entry points, InternalsVisibleTo, assembly attributes decoded, manifest resources, obfuscator
  markers), `.NET ReadyToRun`, `.NET debug`; `metadata`: provider `.NET metadata` = every table with schema columns
  (strings, GUIDs, decoded signatures / custom attributes / document names, tokens with names), provider `.NET` =
  `MethodBodies`, `PInvoke`, `CustomAttributes`, `SequencePoints`, `LocalVariables`, `R2RMethods`; `resources`: entries
  of embedded `.resources` files (`Res.resources!entry`, typed value as the note).
- **Containers**: `CT_DOTNET_BUNDLE` (single-file bundles, header versions 1–6+, deflate-compressed entries, members
  classified by type so assemblies / native DLLs open as programs) and `CT_DOTNET_RESOURCES` (an assembly's manifest
  resources as members — `.resources` members are nested containers whose members are the values — and a standalone
  `.resources` file). `extract` / `members` / `--member a.exe!Res.resources!greeting` work through them.
- **.resources reader** (`cli_res`): resource-manager header, RuntimeResourceSet v1 (type table) and v2 (type codes),
  UTF-16 names, every primitive type code (decimal, DateTime, TimeSpan formatted like .NET), byte arrays, streams,
  serialized user types (extent from the next value).
- **Obfuscator markers** (tested with a renamed `YanoAttribute`): attribute / type names of ConfuserEx, Dotfuscator, SmartAssembly, Babel, Goliath, Yano,
  DNGuard, Crypto Obfuscator, Xenocode, Agile.NET, Spices.Net, CliSecure, MaxtoCode, Eazfuscator, plus "unknown
  (renamed identifiers)" when ≥ 20 % of type names are unprintable / invisible-character names → image warning + manifest.

## 2. File map

| File | What |
|---|---|
| `src/fmt/dotnet/cli_meta.h/.cpp` | Root, streams, table schema (`cli_table_desc`), cells, heaps, coded indices, compressed ints, lists through Ptr tables, owner lookup, PE data directories / COR20 header |
| `src/fmt/dotnet/cli_sig.h/.cpp` | `CliOut` writer, type names, signature text, member text, custom attributes, UTF-16 literal escaping |
| `src/fmt/dotnet/cli_module.h` | `CliModule` (= `VmModule.user`): per-row maps, bodies, EH clauses, PDB, R2R, manifest facts; `cli_module_of`, `cli_token_addr`, `cli_local_name`, `cli_param_name`, `cli_r2r_types` |
| `src/fmt/dotnet/cli_load.cpp` | The image hook, method bodies, R2R entry points, debug directory, markers, display names |
| `src/fmt/dotnet/cli_isa.cpp` | `ISA_CIL` row: opcode table, decoder, switch targets, formatter |
| `src/fmt/dotnet/cli_mf.cpp` | Manifest / metadata tables / resources providers |
| `src/fmt/dotnet/cli_res.h/.cpp` | `.resources` reader + `CT_DOTNET_RESOURCES` container row |
| `src/fmt/dotnet/cli_bundle.cpp` | `CT_DOTNET_BUNDLE` container row |
| `src/fmt/dotnet/cli_types.cpp` | R2R prototypes (`cli_r2r_types`) |
| `src/db/db_types.cpp` | +include, +1 line in `ensure_base`: R2R prototypes when there is no PDB / DWARF |
| `tests/test_dotnet.cpp` | mdump + ILSpy ground-truth comparison (6 fixtures) |
| `tests/test_dotnet_extra.cpp` | resources, bundles (+ corpus), R2R vs crossgen2 map + prototypes, portable PDB, manifest, synthetic `#-` metadata, synthetic bundle; 5 fuzz targets |

## 3. Using / extending

- CLI: `info` (module line, warnings), `funcs`, `disasm --at "Ns.Type::Method" --func`, `xrefs`, `imports`
  (`--filter user32`), `strings`, `classes`, `manifest`, `metadata [Table]` (`TypeDef`, `MemberRef`, `MethodBodies`,
  `PInvoke`, `CustomAttributes`, `SequencePoints`, `LocalVariables`, `R2RMethods`, …), `resources`, `members` /
  `extract` (bundles, manifest resources, `.resources` entries), `proto <R2R body>`.
- New table column decoding: `generic_cell` in `cli_mf.cpp` (`is_sig_col` lists signature blobs).
- New derived table: a row in `s_derived` (`cli_mf.cpp`).
- Operand text: `cil_format` / `member_name` / `format_method` in `cli_isa.cpp`; token → address: `cli_token_addr`.

## 4. Decisions (with reasons)

1. **The metadata root is copied into the arena** at load: `vm_add_segment` and `vm_module_finish` reallocate
   `img->mem`, so no pointer into the image may outlive the load. Method bodies are parsed before any segment is added.
2. **Foundation hazard fixed locally**: the PE loader's import / export names point into `img->mem`; the first hook that
   appended a segment left them dangling (crash on `System.Diagnostics.DiagnosticSource.dll`, worked by luck elsewhere
   because the freed range was reused). `clr_load` copies those strings into the arena first (`detach_mem_strings`).
   **Integrator**: any other image hook that adds segments / refs has the same problem — consider moving
   `detach_mem_strings` into `vm_run_image_hooks` (vm_format.cpp) or making `grow_mem` keep the old mapping.
3. **`.meta` slot segment** for TypeDefs / Fields / body-less MethodDefs: field and type operands need addresses for
   xrefs ("who writes this field") and clickable operands; IL has no such addresses. 4 bytes per definition.
4. **Locally resolvable MemberRefs are not imports**: `Gen`1<string>::.ctor` through a TypeSpec, vararg call sites —
   calls / xrefs go to the local code; only external members get `.extern` slots.
5. **Import naming**: `dll` = assembly / module name, `name` = `[asm]Ns.Type::Member` for MemberRefs (MANAGED.md §2.5
   form) and the bare entry point for P/Invoke (`user32.dll!MessageBoxW`).
6. **Operand text follows ILSpy's ilasm conventions** (generic names in the code's context for TypeSpec owners /
   MethodSpec arguments, numbers inside member signatures, `vararg`, `ldtoken method` for MethodSpecs) but **identifiers
   are not quoted** (`<Name>k__BackingField`, not `'<Name>k__BackingField'`): names go through the symbolizer (user
   renames show up) and stay readable in function lists. The tests strip ILSpy's quotes.
7. **Prefixes are separate instructions** (ildasm / ILSpy style); `no.` takes its operand byte (ILSpy prints
   `.emitbyte` + decodes the operand as `break`; the test stops comparing that method there).
8. **`switch`** = `FLOW_JMP_TABLE` with the fall-through appended as the default target (vm_pass adds no fall edge for
   tables). `endfinally` / `endfilter` = `FLOW_RET` (handler exit), `leave` = `FLOW_JMP`.
9. **External portable PDBs next to the file are provider-only**: the image hook has no file path, so local names in
   the listing come from the embedded PDB or `--pdb <portable.pdb>`; `SequencePoints` / `LocalVariables` / PDB tables
   also read `<file>.pdb` next to the file. (The native PDB reader then reports `--pdb` as unreadable: harmless.)
   Line info is not yet fed into `program_line_at` (dbg area).
10. **R2R prototypes**: managed → C mapping on win64: references / strings / arrays / byrefs / pointers / unknown value
    types → `void*`, local enums → `int`, primitives by size; `this_` first; the hidden generic-context argument of
    shared generic code is not modelled. Only x64 R2R images are named (warning otherwise).
11. **Container rows probe cheaply**: the bundle probe only runs on PEs with an overlay (memchr scan for the marker);
    the resources probe only on PEs whose CLR header has a resources directory. The resources container payload is the
    whole file (entries carry file offsets), listed by re-parsing the metadata from the raw file.
12. **Coded-index enum prefix `CLC_`** (the types area's `CallConv` already owns `CC_*`); `CliTable` values `CLT_*`.
13. **Null coded indices decode to token 0** (`cli_coded_token`), so "no base type" / "no parent" never prints as
    `<token 0x02000000>`.
14. **`#Strings` size trimmed** of trailing padding (SRM reports it that way; mdump ground truth).
15. **Enum arguments of external types are read as int32** (no type resolution across assemblies), like SRM's usual
    providers; local enums use their `value__` field type.
16. **Derived table named `MethodBodies`**, not `Methods`: `metadata --table` matches case-insensitively across
    providers and `.NET` sorts before `module`, which would have shadowed the module's `methods` table.

## 5. Measured (2026-12-01, release, shared 16-thread machine)

- Ground truth: mdump facts compared exactly — cs_basic 921, cs_basic_debug 941, il_opcodes 169, il_opcodes64 169,
  hello (embedded PDB) 375, hello (R2R) 375: **0 differences** (table rows / sizes / offsets, heaps, every #Strings /
  #US entry, method / field signatures, bodies incl. total size, every EH clause, P/Invoke, TypeRefs, TypeSpecs,
  MemberRefs, StandAloneSigs, MethodSpecs, custom attributes, manifest resources).
- ILSpy: 3 881 IL instructions in 168 methods (offset + mnemonic) and 740 token operands (full text) identical; 1
  method cut short where ILSpy can't decode `no.`.
- `.resources`: all 21 entries (names, type codes, raw bytes) and 19 ASCII values identical to ResourceReader.
- Bundles: sf-fdd (3 members) and, with the corpus, sf-sc / sf-sc-compressed (12 members, deflate) byte-identical to the
  published files (except the rewritten deps.json).
- R2R: 25 / 25 crossgen2 map methods at the same RVA, same extent (incl. funclets), same name.
- `System.Private.CoreLib.dll` (2.1 MB, from the self-contained bundle, IL-only): 1 734 types, 13 698 methods, 290 470
  IL instructions, 100 921 xrefs; load 16 ms, analysis total 41 ms. `System.Reflection.Metadata.dll`: 2.9 ms total.
- `peregrine-tests`: 375 657 checks, 0 failed (release ≈ 41 s; the debug build passes too); `--fuzz 800 7` and
  `--fuzz 2000 12345`: 0 crashes (5 new targets: il_opcodes PE, embedded-PDB PE, metadata root + signatures + custom
  attributes, .resources, bundle manifest). The debug build's stack checks caught one overflow the release tests and
  fuzzing missed (bundle header fields read into a u64) — worth running the debug tests for new parsers.

## 6. Known gaps / left

- No fixture for: mixed-mode C++/CLI (native bodies untested), obfuscated assemblies (markers untested on real
  samples), uncompressed `#-` metadata from a real compiler (only the synthetic test), external portable PDB file,
  `.resources` v1 / serialized user types, bundle header versions 1–2 (.NET Core 3 / 5), Linux / macOS R2R
  (machine XOR-ed with the OS — the PE loader may reject those), composite R2R images.
- Portable-PDB sequence points are not wired into `program_line_at` / the listing's line annotations (dbg area).
- R2R: InstanceMethodEntryPoints (generic instantiations), import cells / fixups and delay-load helper thunks are not
  named; the hidden generic-context parameter is not in the prototypes.
- Custom attributes on external enums assume int32 (a wrong size desynchronises the rest of that blob's text).
- Manifest resources linked from other files / assemblies are listed (unsupported) but not followed.
- GUI: nothing .NET-specific beyond what the generic Manifest / Metadata / Members views show.
- `metadata` lists every table name including empty ones (generic command behaviour).
- T4 (CIL → PIR lifting) not started (MANAGED.md §2.8).
