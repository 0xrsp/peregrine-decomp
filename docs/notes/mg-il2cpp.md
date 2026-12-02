# mg-il2cpp: Unity IL2CPP (MANAGED.md §3.5, M18)

Written 2026-12-01 by the overnight agent `mg-il2cpp` (branch `wt/mg-il2cpp`). To be folded into DESIGN.md / MANAGED.md
by the integrator.

## What was built

- **global-metadata.dat reader** for metadata versions **24.0, 24.1, 24.2/24.3, 24.4/24.5, 27.x, 29.x, 31, 35, 38, 39**
  (`src/fmt/il2cpp/il2_meta.cpp`). Table-driven record layouts (`FieldSpec { out offset, size, min ver, max ver }` per
  record kind, header sections `{ min, max }`): no version branches in the decoder. Candidate layouts per stored
  version are validated (header size == first section offset, sections inside the file, record sizes dividing section
  sizes, image count == assembly count, image / typedef ranges inside their tables, 38+: record counts == the header's
  counts); the first that validates wins. 38+ reads the `(offset, size, count)` header and the variable-width indices
  (TypeIndex / TypeDefinitionIndex / GenericContainerIndex, ParameterIndex from 39; 1 / 2 / 4 bytes, all ones = -1);
  35+ literals have no length (next entry's start, one sentinel entry).
- **Image side** (`il2_bin.cpp`): g_MetadataRegistration found by scanning data segments for a 16-slot struct whose
  fieldOffsetsCount and typeDefinitionsSizesCount equal the metadata's typedef count (+ pointer / count plausibility);
  24.2+ code-gen modules found from image-name strings in data -> pointers to them -> `{ name, methodPointerCount >=
  max token rid, methodPointers }`; the codeGenModules array = longest run of module pointers; g_CodeRegistration =
  the struct ending with (count, array pointer), its sub-version scored per layout (24.2-24.5, 27.0-27.2, 29 / 29.1, 31
  with / without the 29.1 unresolved-call arrays). <= 24.1: flat methodPointers array (count = max methodIndex + 1).
  Il2CppType bit layout 27.2+ detected from the value-type bit. Generic method bodies from genericMethodTable ->
  methodSpecs -> genericMethodPointers. Metadata-usage globals: <= 24.5 from the usage pairs through
  MetadataRegistration.metadataUsages; 27+ by scanning writable data for encoded tokens `(kind << 29) | (index << 1) | 1`
  with the index inside the kind's table.
- **Names** (`il2_names.cpp`): method bodies `Namespace.Class$$Method` (nested `Ns.Outer.Inner$$M`), generic bodies
  `System.Collections.Generic.List`1<int>$$Add`, usage globals `StringLiteral_N`, `T_TypeInfo`, `T_var`,
  `Method$T.M()`, `Field$T.f` (the naming Unity reverse engineers know from the usual dumpers). Repeated names at other
  addresses (overloads) get `_2`, `_3`, ...
- **Program integration** (`il2_program.cpp`): `program_attach_il2cpp` after DWARF in `program_open`: metadata found
  like a PDB (`<dir>/<X>_Data/il2cpp_data/Metadata/global-metadata.dat`, `<dir>/global-metadata.dat`,
  `<dir>/Data/Managed/Metadata/...`, Android `../../assets/bin/Data/Managed/Metadata/...`) for PE / ELF x86 / x64 images
  that export `il2cpp_*` or are named GameAssembly.dll / GameAssembly.so / libil2cpp.so; `--metadata <path>` (CLI, MCP
  `open_binary { metadata }`, `LoadOptions.il2cpp_metadata`) overrides and skips the check. Names become `SYM_DEBUG`
  symbols, bodies join `Program.dbg_funcs` (analysis seeds). Unity version from the SerializedFile header of
  `<X>_Data/globalgamemanagers` / `data.unity3d` / `mainData`, else a version string in `UnityPlayer.dll`.
- **Types** (`il2_types.cpp`, hooked into `db_types.cpp` ensure_base after PDB / DWARF): per class `X_Fields`
  (instance fields of X and its bases, flattened, at image offset - 2 pointers), `X_StaticFields`, `X_o` (klass,
  monitor, fields; value types: fields only), `X_c` (`Il2CppClass_1 _1` = the 23 pointer-sized header slots,
  `static_fields` at 23 * ptr, `rgctx_data`), arrays `T_array { obj, bounds, max_length, m_Items[] }`, enums as their
  underlying integer. All records are explicit layouts (offsets from the image). Method prototypes
  `ret f(X_o* __this, params..., const MethodInfo* method)` (static: no `__this`) and usage-global types
  (`X_c*`, `const MethodInfo*`, `System_String_o*`, ...) go into `DebugTypes.funcs / data`.
- **Decompiler members** (small shared change): `DecompOptions.field` (`DecompFieldFn`) names `[p + off]` for a variable
  whose declared (not inferred) type is a struct pointer; `db_decomp_field` answers with `types_field_at`. Wired in
  `cmds_decomp.cpp` and `decomp_ui.cpp` (under the db lock). `db_decomp_proto` passes struct-pointer type texts only for
  programs with IL2CPP metadata (see decisions). `DecompProto.arg_type / ret_type` grew from 40 to 96 chars.
  Result: `__this->fields.hp = v1 > 0 ? v1 : 0;`, `String$$Concat(StringLiteral_0, __this->fields.name, method)`.
- **Command** `il2cpp` (MCP `il2cpp_info`, `src/api/cmds_il2cpp.cpp`): summary, or `images` / `classes` / `methods`
  (VA + C# signature) / `strings` (literal + the usage global that loads it) / `usages`, `--filter`, paging. `info`
  prints `il2cpp ...` lines (text and JSON), the GUI Summary panel a "Unity IL2CPP" row.
- **Tests** (`tests/test_il2cpp.cpp`, fixtures `tests/fixtures/il2cpp_fx.c` + `il2cpp_model.h` + `il2cpp.cmake`): the
  fixture DLL is built per version (x64: 24.0, 24.2, 24.5, 27.1, 27.2, 29, 29.1, 31, 35, 38, 39; x86: 24.2, 29, 39) with
  method bodies, an Il2CppType table, field offsets, type sizes, usage globals and Code/MetadataRegistration laid out
  for that version; the test writes the matching synthetic `global-metadata.dat` (its own writer, field lists spelled
  out independently of the reader's tables) into `build/<preset>/fixtures/il2cpp/<name>/` as a Unity folder
  (`GameAssembly.dll`, `Game_Data/il2cpp_data/Metadata/global-metadata.dat`, `Game_Data/globalgamemanagers`). Checks:
  layout + refined version, registration addresses vs the linker map, every body named + seeded, usage names, literal
  text, struct offsets (instance / static / inherited / value-type / array), prototypes, analysis names; commands
  (`info`, `il2cpp methods / strings / classes`, `decompile` showing `__this->fields.hp`, `xrefs StringLiteral_1`);
  wrong magic (warning, native analysis continues), unsupported version, layout that matches no candidate,
  `--metadata` override; mutation fuzz of metadata (9 layouts) and of the registration area of the image (300
  iterations each, `PEREGRINE_IL2_FUZZ=N` for longer runs).

## File map

| File | What |
|---|---|
| `src/fmt/il2cpp/il2.h` | Public types (`Il2Meta`, `Il2Info`, records, usage kinds) and functions |
| `src/fmt/il2cpp/il2_meta.cpp` | Metadata reader, version / layout tables |
| `src/fmt/il2cpp/il2_bin.cpp` | Registration scans, method bodies, usages, generic bodies, Il2CppType access |
| `src/fmt/il2cpp/il2_names.cpp` | Type / method / usage names, C identifiers |
| `src/fmt/il2cpp/il2_program.cpp` | Metadata search, Unity version, symbols + seeds into the Program |
| `src/fmt/il2cpp/il2_types.cpp` | Class structs, prototypes, usage-global types for the type table |
| `src/api/cmds_il2cpp.{h,cpp}` | `il2cpp` command, `info` lines |
| Shared edits | `analysis/program.{h,cpp}` (`Program.il2`, attach / detach), `fmt/image.h` (`LoadOptions.il2cpp_metadata`), `api/api.h` + `cmds_formats.cpp` + `cmds_program.cpp` (`--metadata`, info hook), `db/db_types.{h,cpp}` (types hook, `db_types_program`), `db/an_cache.cpp` (types key), `db/db_decomp.cpp` (`db_decomp_field`, record type texts), `decomp/decomp.h` + `decomp/emit.cpp` (`DecompFieldFn`, typed member access, 96-char type texts), `api/cmds_decomp.cpp`, `app/decomp_ui.cpp`, `app/summary_view.cpp`, `app/main_cli.cpp` |

## Decisions (with reasons)

1. **Program-level attach (like the Go pclntab / PDB), no Analysis table or pass row.** The names and seeds must exist
   before discovery, the metadata is a companion file like a PDB, and `Program.syms` / `dbg_funcs` already flow into
   the analysis, the analysis cache key (symbols + seeds are hashed) and every front end. Nothing new in `Analysis`,
   so no an_cache table rows; the types cache key gets the IL2CPP hash.
2. **Validation instead of version branches.** Stored versions don't identify layouts (24.x) and Unity forks scramble
   things; each candidate layout is checked against the file's own structure. The same for the image side: every
   structure is found by what it must contain (counts equal to metadata counts, names equal to image names).
3. **Sub-versions that only differ by slots that are zero stay ambiguous**; the metadata's layout is kept on ties.
   Real builds have non-zero counts with arrays behind them, which makes misaligned readings fail (a count in a
   pointer slot or the reverse); the fixture does the same so the exact sub-version is tested.
4. **The `il2cpp_init` code fallback was not built**: the data scans found both registrations on all three real games
   on this machine (v31, two v39) and on every fixture; a code-xref fallback only helps for obfuscated registrations,
   where relaxed validation would also be needed.
5. **Names follow the usual dumper conventions** (`Type$$Method`, `StringLiteral_N`, `X_TypeInfo`, `Method$...`,
   `X_o` / `X_c` / `X_Fields`) so names / headers / scripts from other tools line up. `__this` (not `this`) as in those
   headers.
6. **Fields flattened into `X_Fields`** (bases first) instead of a nested `Base_Fields` member: `this->fields.hp` reads
   the same at every inheritance level. Duplicate names across levels get `_2`.
7. **Generic instances use the generic definition's struct** (`List_1_o*`), not one struct per instantiation.
8. **Struct-pointer parameter types reach the decompiler only for IL2CPP programs.** `db_decomp_proto` dropped record
   pointers on purpose (no layout in the decompiler); with the new `DecompFieldFn` they could be enabled for PDB / DWARF
   types too, but that changes existing decompiler output (goldens), so it is left to a deliberate follow-up.
9. **27+ usage globals by data scan**, filtered by the encoded kind / index ranges and the low bit; spot-checked on a
   real game (a `StringLiteral_9442` hit is read by `FusionStatsGraphBase$$.cctor`, text "58.65ms").
10. **No Unity binaries in the repo or corpus**: games are copyrighted and large; the synthetic fixture covers every
    layout, real games were only read locally (with `--no-db`, nothing written next to them).

## Measured (2026-12-01, release, machine shared with ~15 other agents; real games installed locally, read-only)

| Game | Metadata / Unity | Images / types / methods | Bodies named / generic / usage globals | parse / locate |
|---|---|---|---|---|
| We Were Here (71 MB GameAssembly) | 31 / 6000.0.32f1 | 106 / 19 245 / 144 355 | 129 751 / 140 899 / 85 117 | 69 ms / 97 ms |
| Rob Run (149 MB) | 39 / 6000.3.18f1 | 216 / 38 255 / 265 827 | 240 938 / 330 074 / 140 413 | 27-516 ms (cold) / 153-275 ms |
| Rust (271 MB) | 39 / 6000.3.26x1-2 | 162 / 32 141 / 728 481 | 712 339 / 295 623 / 318 061 | 41 ms / 191 ms |

We Were Here `info`: load 246 ms (incl. IL2CPP attach), analysis 5.9 s total, 192 074 functions. Before the
image-name prefilter (match only string ends whose last 3 bytes end a name) locate took 1.2 s (v31) / 2.3 s (v39).
Fixture tests: 813 checks; full suite 0 failures.

## How to use / extend

- `peregrine-cli il2cpp <GameAssembly.dll> [methods|classes|strings|usages|images] [--filter S]`, `info`,
  `decompile 'Ns.Class$$Method'`, `xrefs StringLiteral_12`; `--metadata <path>` when the file isn't next to the binary.
- New metadata version: add a candidate in `candidates()`, `{min, max}` on the fields / sections that changed, a
  fixture version in `tests/fixtures/il2cpp.cmake` (+ `#if IL2_VER` in `il2cpp_fx.c` for binary-side changes) and the
  writer lines in `build_meta`.

## Known gaps / left

- Metadata 104+ (Unity 6.x "Il2CppInspectorRedux" numbering: more variable indices, method specs moved into the
  metadata at 108, metadata usages flagged differently at 106.1) and pre-24 versions: rejected with a warning.
- Encrypted / scrambled metadata: detected (wrong magic, no layout validates) and reported; no decryption.
- ARM / ARM64 IL2CPP builds (Android libil2cpp.so for ARM): out of scope (x86 only).
- Field types of loaded locals don't propagate (`__int64 * v1 = __this->fields.rightHand;`): the decompiler types
  only prototype variables; field / global types (`X_TypeInfo->static_fields`) are not used by it yet.
- Runtime idioms not hidden yet (`il2cpp_codegen_initialize_runtime_metadata` guards, null / bounds checks):
  MANAGED.md "Later". Runtime helpers (`sub_...` for `il2cpp_runtime_class_init`, allocation) aren't named.
- Enum constants (fieldDefaultValues) not converted: enums are their underlying integer type.
- `info` / Summary report the refined version; for layouts that differ only by zero slots the metadata's layout is
  reported (decision 3).
- Fixture header changes (`il2cpp_model.h`) don't trigger a fixture rebuild (pg_fixture depends on the .c only).
