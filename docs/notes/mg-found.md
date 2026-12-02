# mg-found: M13 foundations for managed / bytecode / packaged formats

Agent notes (2026-12-01), the guide for the format agents. Everything here implements docs/MANAGED.md §2.1–2.7, §2.10
and the M13 milestone except the bzip2 / LZX decoders (mg-decomp) and the Manifest / Metadata GUI panels (left).
**A format is added by adding files only**: every plug-in point self-registers (like `CMD_REGISTER` / `TEST`), and
every enum value a format needs is already reserved.

## 1. File map

| File | What |
|---|---|
| `src/fmt/image.h` | `Format` += `FMT_JAVA_CLASS, FMT_DEX, FMT_WASM, FMT_PYC, FMT_BUNDLE, FMT_VM_TEST, FMT_VM_RESERVED`; `enum Isa` (`ISA_X86_16 … ISA_PYC, ISA_TEST`); `IsaRange`; `ImageLayout` (`LAYOUT_REAL / FLAT / BUNDLE`); `Segment.long_name` + `seg_display_name()`; `ImgSym.display`; `Image.isa / layout / layout_version / isa_ranges / vm`; `image_isa_at()` |
| `src/fmt/vm/isa.h/.cpp` | ISA table: `IsaDesc`, `ISA_REGISTER`, `IsaCtx`, `VmInsn`, token stream (`VmTok`, `vt_put` …), `isa_decode`, `isa_format_text`; the three x86 rows (Zydis) |
| `src/fmt/vm/module.h/.cpp` | Module tables `VmType / VmMethod / VmField / VmRef / VmString / VmRes / VmEh` in a `VmModule` (+ string pool); display names; `vm_module_finish` maps them onto the image |
| `src/fmt/vm/vm_format.h/.cpp` | `VM_FORMAT_REGISTER` (standalone files: flat layout, bundle members), `VM_IMAGE_HOOK_REGISTER` (real images, .NET), `vm_add_segment`, `vm_warn` |
| `src/fmt/vm/reader.h/.cpp` | `VmReader` bounded reader (LE / BE ints, LEB128 with bit caps, dex uleb128p1), MUTF-8 → UTF-8 |
| `src/fmt/vm/java_desc.h/.cpp` | Java-family names, descriptors, method descriptors, generic signatures → display text |
| `src/fmt/container.h/.cpp` | `ContainerKind` (all `CT_*` of §2.2 reserved + 4 spares), `ContainerSubkind` (`CTS_JAR / APK / XAPK / MSIX / PYZ …`), `ContainerList.subkind / version / offset / user`, `CE_CONTAINER`, `CE_VM`; built-in rows now registered with `CT_REGISTER`; zip subkind detection; zip appended to native programs; budgeted `container_extract` |
| `src/fmt/ct.h/.cpp` | Container registry, payload probing in PE / ELF / Mach-O (`CtProbeIn`, `ct_overlay`, `ct_find_resource`, `ct_find_section`), `!` member paths (`ct_open_member`, `ct_lists_at`), decompression budget (`CtBudget`), `ct_sanitize_path`, `ct_describe` |
| `src/fmt/mf.h/.cpp` | Providers: `MF_MANIFEST_REGISTER` (MfDoc tree), `MF_TABLES_REGISTER` (static column descriptors), `MF_RES_REGISTER` |
| `src/fmt/mf_builtin.cpp` | Built-in providers: module / PE version info / containers manifest; module tables (types, methods, fields, refs, literals, eh) + container members; PE + module resources |
| `src/fmt/load.cpp` | Detection order (VM formats before Mach-O), `!` / payload member paths, bundle images, image hooks, budget scope per load |
| `src/analysis/vm_pass.cpp` | Bytecode analysis: linear decode per method, blocks / edges / functions with exact extents, xrefs, literals; merge into the generation tables |
| `src/api/cmds_managed.cpp` | `extract`, `manifest`, `metadata`, `resources`, bytecode `classes` |
| `src/api/cmds_formats.cpp` | `members` (nested `--member`, payloads of native programs), `info` lines (isa, module, contains) |
| `tests/test_vm_seam.cpp` | **Worked example**: toy ISA + toy format + image hook + command checks |
| `tests/test_mg_found.cpp` | Reader / java_desc / sanitizer / registry / budget / nesting / overlay tests, fuzz targets |
| `tests/test_util_zip.cpp` | `test_zip_build()` (stored zips in memory) |
| `tests/test.h` | `corpus_path()`, `FUZZ_TARGET`, `fuzz_default_run`, `test_zip_build` |

Small edits elsewhere (merge points): `analysis.h` (`Func.isa`, `vm_analyze`, `an_is_vm_code`), `analysis.cpp` (VM-only
path, merge call, `an_format_insn` dispatch), `discover.cpp` (IsaRanges are data / no seeds), `program.h/.cpp`
(`Program.payloads`, `ImgSym.display`), `db.h/.cpp/pgdb.cpp` (layout stamp), `an_cache.cpp` (`CACHE_VERSION` 2,
`Func.isa` validated), `db_format_insn`, `listing.cpp`, `names.cpp`, `views.cpp`, `export/listing.cpp`,
`cmds_program.cpp` (segment long names), `cmds_patch.cpp` (bytecode read-only), `decomp.cpp` / `lift.cpp` (no lifting
of bytecode), `load_ui.cpp` (format combo, payload members), `summary_view.cpp` (ISA / Module / Contains lines).

## 2. Adding a standalone bytecode format (class, dex, wasm, pyc)

One new file, e.g. `src/fmt/vm/dex.cpp`:

```cpp
#include "fmt/vm/vm_format.h"
#include "fmt/vm/reader.h"

static bool dex_detect(const u8* d, u64 n) { return n >= 8 && !memcmp(d, "dex\n0", 5) && d[7] == 0; }
static bool dex_member(const char* path) { /* "classes.dex", "classes2.dex" ... at the zip root */ }
static bool dex_load(VmLoadCtx* c, Rva base, u32 size) {
    const u8* d = c->img->mem + base;          // the member's bytes; Rva of byte i = base + i
    VmModule* m = c->mod;
    // ... parse with VmReader, fill m: vm_intern / vm_intern_mutf8, vm_add_type / method / field / ref / string / eh
    return true;                                // false: flat file fails to load / bundle member skipped with a warning
}
static const VmFormatDesc s_dex = { "dex", FMT_DEX, ISA_DALVIK, VNS_JAVA, VFF_BUNDLE, dex_detect, dex_member, dex_load };
VM_FORMAT_REGISTER(s_dex);
```

What the generic code does around it:

- **Detection**: `image_detect` runs every row's `detect` after MZ / VZ / ELF and **before** Mach-O (fat Mach-O
  magic `CAFEBABE` = class magic: the class row must require major ≥ 45 at bytes 6–7; a fat header has a small
  `nfat_arch` there). `detect` must be strict (it runs on every opened file) but must accept a **prefix**: zip listing
  calls it with the first 256 decoded bytes of each member (to set `CE_VM`), so never require `n == declared size`.
- **Flat file** (`FMT_*` file opened directly): Rva = file offset, base 0, one segment (`SEG_READ|SEG_CODE|SEG_IDATA`,
  named after the row), `Image.arch = ARCH_NONE`, `Image.isa = row.isa`, `layout = LAYOUT_FLAT`. `load(c, 0, size)`.
- **Bundle image** (a container — jar / apk / PYZ — opened without `--member` whose members a `VFF_BUNDLE` row
  accepts by `bundle_member(path)`): members laid out back to back in **container order**, 16-byte aligned, one
  segment per member (`name` = `m<i>`, `long_name` = member path), `FMT_BUNDLE`, `LAYOUT_BUNDLE`. `load` is called once
  per member with `c->member`, `c->member_index` (= segment index; put it in `VmType.member`). All members fill **one**
  module, so cross-class references resolve. The first accepted member's row decides `Image.isa`. Bundle images are
  read-only (patch commands refuse them).
- **Mapping** (`vm_module_finish`, after all loads): methods with code → `ImgSym` (raw name
  `<type>.<name><sig>`, display name) → `Symbol`; `entry_method` → `Image.entry`; each `VmRef` gets a 4-byte slot in
  an appended `.extern` segment (`VmRef.slot`) and becomes an `Import` (`dll` = scope, `name` = display) — type refs
  become data symbols at their slot; methods whose `isa` differs from `Image.isa` become `IsaRange`s.
- **Analysis** (`vm_pass.cpp`): every method with code is decoded linearly through its ISA row → `Insn` / `Block` /
  `Edge` / `Func` (exact extent, `FN_SYMBOL`, `Func.isa`, `Func.name` = display name); xrefs from `VmInsn.target`
  (call / jump) and `VmInsn.ref` (read / write / offset); module literals → `StrLit` with `BF_STRING`. x86 passes
  never run on bytecode-only images.

Rules for filling the module:

- Names **as written** (`vm_intern` / `vm_intern_mutf8`); the display form comes from the name style (`VNS_JAVA`
  uses java_desc: `Ljava/lang/String;` and `java/lang/String` both → `java.lang.String`; `VNS_DOTNET`:
  `Ns.Type::Method`, nested `Outer/Inner`; `VNS_PLAIN`: `Type.method`). For anything else set `VmModule.display`
  (method = 0, type = 1, ref = 2; must not allocate).
- Ids of types, methods, fields, refs, resources and EH clauses are stable (keep your own index → id maps in
  `c->arena` or in `VmModule.user`). **Literal ids are not**: `VmString`s are re-sorted by rva in finish; decoders
  point at literals by rva (`VmInsn.ref`), never by id.
- `VmMethod.code = RVA_NONE` for abstract / native methods; overlapping or out-of-image code is dropped in finish.
  Use `vm_method_init()` / `vm_type_init()` / `vm_field_init()` for the "none" defaults.
- `VmMethod.first_eh / eh_count` index `VmModule.ehs` (handlers, filters, try boundaries become block starts).
- `VmType.base` is a **string id** of the base type's name as written (0 = none), `VmType.outer` a type id.
- Table caps: 2^24 rows per table; bundle ≤ 65 536 members; image ≤ 2 GiB − 64 KiB.
- Extra address space (wasm linear memory): `vm_add_segment(c, ".memory", "linear memory", size, SEG_READ|SEG_WRITE|SEG_UDATA)`
  returns its Rva (zero-filled; copy active data segments in yourself).
- Warnings: `vm_warn(c, "...")` (shown by `info`), never fail the whole load for one bad record.

## 3. Adding an ISA (decoder + formatter)

```cpp
#include "fmt/vm/isa.h"
#include "fmt/vm/module.h"
static bool jvm_decode(const IsaCtx* c, const u8* p, u32 avail, Rva rva, VmInsn* out);
static u32 jvm_format(const IsaCtx* c, const VmInsn* in, VmTokBuf* t);
static u32 jvm_targets(const IsaCtx* c, const VmInsn* in, Rva* out, u32 cap);
static const char* jvm_op_name(u16 op);
static const IsaDesc s_jvm = { ISA_JVM, "JVM", 3, jvm_decode, jvm_format, jvm_targets, jvm_op_name, nullptr, nullptr };
ISA_REGISTER(s_jvm);
```

Decoder contract (`isa_decode` wraps it):

- `p` = `img->mem + rva`, `avail` = bytes left **in the method** (IsaCtx.func / func_size; whole image when unknown).
  Read only `p[0 .. avail)`; return false when an operand is truncated (the rest of the method becomes data).
- Preset by the caller: `len = 1`, `flow = FLOW_NONE`, `target = ref = RVA_NONE`, `flags = 0`. Set `len` (may exceed
  255: the `Insn` table stores 255, the rest of the bytes are marked data), `op` (your opcode id → `Insn.mnemonic`),
  `flow` only when not a plain fall-through: `FLOW_JMP`, `FLOW_JCC`, `FLOW_CALL` (+ `VMI_CALL_IMPORT` when the target is
  an import slot), `FLOW_RET`, `FLOW_TRAP` (throw / athrow / unreachable), `FLOW_JMP_IND` (computed), `FLOW_JMP_TABLE` +
  `VMI_SWITCH` for tableswitch / lookupswitch / packed-switch / br_table (case targets through `targets`, default
  last, return the total count even when it exceeds `cap` — the pass asks again with a bigger buffer).
- `target`: branch target or callee code (`mod->methods[id].code`) or import slot (`mod->refs[id].slot`).
  `ref` + `ref_kind` (`VACC_READ / WRITE / OFFSET`): string literal rva, static field data, field / type ref slot.
- Inline data inside code (dex `packed-switch-payload`, `fill-array-data-payload`): set `VMI_DATA` and its `len`.
- `IsaCtx`: `img`, `mod` (frozen tables), `method` (VmMethod id or `0xFFFFFFFF`), `func` / `func_size` (method start:
  JVM `tableswitch` padding and dex payload offsets are relative to it), `version` (= `VmModule.version`, e.g. Python
  magic → version). Find the bundle member of an address with `image_segment_at(c->img, c->func)`.
- Formatter: tokens, mnemonic first (`vt_put(t, VT_MNEMONIC, "invokevirtual")`), then `VT_ADDR` (`vt_addr(t, rva)`)
  for anything inside the image (methods, labels, literals, import slots: printed through the analysis / database
  names, clickable in the listing), `VT_NAME` for resolved names outside the image, `VT_NUM`, `VT_REG`, `VT_STRING`,
  `VT_TEXT` (punctuation; a space follows the mnemonic automatically). 64 tokens / 768 chars per instruction.
- `listing`, `disasm`, `funcs`, `xrefs`, graphs, exports and the GUI all dispatch through `isa_format_text` for
  bytecode addresses; the decompiler refuses bytecode functions (`lift` stays null until T4).

## 4. Real images with metadata (.NET)

```cpp
static bool clr_applies(const Image* img) { return img->format == FMT_PE && /* CLR directory present */; }
static bool clr_load(VmLoadCtx* c) { /* parse metadata at real RVAs, fill c->mod; methods: isa = ISA_CIL */ return true; }
static const VmImageHook s_clr = { ".NET metadata", ISA_CIL, VNS_DOTNET, clr_applies, clr_load };
VM_IMAGE_HOOK_REGISTER(s_clr);
```

Runs after `pe_load`. `Image.isa` stays x86 (the stub, R2R bodies); every method with `isa = ISA_CIL` becomes an
`IsaRange` (or add ranges yourself to `img->isa_ranges`, arena, sorted). x86 discovery treats those ranges as data and
never seeds there; the bytecode pass decodes them and merges the functions (proved by `test_vm_mixed_image`). A hook
that fails only adds a warning.

## 5. Adding a container / wrapper / installer

```cpp
#include "fmt/ct.h"
static bool pyi_probe(CtProbeIn* in, CtSpan* out) {
    const u8* ov; u64 n;
    if (!ct_overlay(in, &ov, &n)) return false;          // or ct_find_resource / ct_find_section / scan the trailer
    // find the cookie, compute the archive start
    out->data = ...; out->size = ...;
    snprintf(out->version, sizeof(out->version), "6.x (Python 3.12)");
    return true;
}
static bool pyi_list(const u8* d, u64 n, Arena* arena, ContainerList* out, char* err, u32 err_cap) {
    *out = {};
    out->src = d; out->src_size = n;
    // entries: path ('/'-separated), size, packed, offset, method, flags (CE_IMAGE / CE_VM / CE_CONTAINER /
    // CE_ENCRYPTED / CE_UNSUPPORTED / CE_DIR), parent / depth for trees, data when already decoded
    return true;
}
static bool pyi_extract(const ContainerList* l, u32 i, Arena* arena, u64 cap, const u8** o, u64* on, char* err, u32 err_cap);
static const CtFormatDesc s_pyi = { CT_PYINSTALLER, "PyInstaller", CTW_OVERLAY | CTW_TRAILER, false,
                                    nullptr /* detect: whole file */, pyi_probe, pyi_list, pyi_extract };
CT_REGISTER(s_pyi);
```

- `detect` (whole buffer is the container: `.msi`, `.cab`, `.asar`, a PYZ opened as a member) and / or `probe`
  (payload inside a native program). `CtProbeIn` gives the file, the loaded native `Image`, the overlay start (after
  sections / ELF section headers / Mach-O code signature) and helpers. `generic = true` marks fallbacks (the zip in
  an overlay) that lose against a specific row claiming an overlapping span.
- `list` gets exactly the payload bytes; set `version` (Summary / `info` line: "Contains: PyInstaller 6.x (Python
  3.12), 214 members"), `user` for extract state. `kind` and `offset` are set by the caller.
- `extract` must honour `cap` (the caller already clipped it to the budget); decoders inside `list` / `extract` that
  unpack more (TOC decompression, solid blocks) call `ct_budget_cap(want)` before and `ct_budget_charge(unpacked,
  packed)` after (false = stop: budget or ratio exceeded). Null `extract` = return the entries' `data` pointers.
- Nesting is free: a member that is itself a container is opened with `outer!inner` (`ct_open_member`; depth cap 8,
  one budget for all levels). Mark such members `CE_CONTAINER`.
- `extract` (the command) sanitizes every path (`ct_sanitize_path`); use it too for any file you write.
- Zip-based kinds (jar / apk / xapk / msix / zipapp / nupkg / Spring Boot) stay `CT_ZIP` with `ContainerList.subkind`
  set by `zip_subkind()` in container.cpp (add rules there if a subkind is missing — tiny shared edit).

## 6. Manifest, metadata tables, resources

```cpp
#include "fmt/mf.h"
static bool jar_manifest(const MfSource* s, MfDoc* d) {
    // s->img, s->img->vm, s->payloads (the container the bundle came from), s->arena (scratch)
    const u32 sec = mf_section_get(d, MF_ROOT, "Java");
    mf_kv(d, sec, "Main-Class", "com.example.Main");
    const u32 l = mf_list(d, sec, "Class-Path");
    mf_item(d, l, "lib/a.jar");
    return true;
}
static const MfManifestProvider s_jar_mf = { "jar MANIFEST.MF", 100, jar_manifest };
MF_MANIFEST_REGISTER(s_jar_mf);

static const MfColumn s_cp_cols[] = { { "index", MFC_U64, 5 }, { "tag", MFC_STR, -18 }, { "value", MFC_STR, 0 } };
static u32 cp_rows(const MfSource* s, void* st);
static bool cp_cell(const MfSource* s, void* st, u32 row, u32 col, MfCell* out, char* buf, u32 cap);
static const MfTableDesc s_class_tables[] = { { "constant_pool", "Constant pool entries", MF_COLS(s_cp_cols), cp_rows, cp_cell } };
static const MfTableProvider s_class_tp = { "Java class", applies, open_state, MF_COLS(s_class_tables) };
MF_TABLES_REGISTER(s_class_tp);

static const MfResProvider s_arsc = { "Android resources", applies, list_fn };   // mf_res_add(out, MfResource{...})
MF_RES_REGISTER(s_arsc);
```

- Column types: `MFC_U64 / I64 / HEX / RVA` (shown as VA, `RVA_NONE` as `-`) / `STR` (may point into `buf`). Table
  names are matched case-insensitively, also as `provider.table`. `open` returns parsed state in `s->arena` (once
  per command). CLI text, JSON, `--filter` and paging are generic.
- Manifest providers run in `order` (0 image basics, 100 formats, 200 containers); reuse a section with
  `mf_section_get`. JSON: sections → objects, lists → arrays, values → strings.

## 7. Tests, fixtures, fuzzing

- Worked example of every plug-in point: `tests/test_vm_seam.cpp` (toy format `TOYB`, `ISA_TEST`, `FMT_VM_TEST`).
- `test_zip_build(entries, n, &size)` builds stored zips (jar / apk / xapk structures, nesting).
- Large fixtures: `corpus_path("dotnet/big.exe", buf, cap)` → null when `%PEREGRINE_CORPUS%` or the file is missing:
  print a note and skip. `.corpus/` is gitignored.
- One fuzz target per parser: `FUZZ_TARGET(s_fuzz_dex, "dex", seed_fn, nullptr)`; `seed_fn` returns a malloc'd valid
  input; `run = nullptr` uses `fuzz_default_run` (open + analyse + format every instruction + every provider). The
  quick fuzz pass (60 mutations) runs in every `peregrine-tests`; `--fuzz N [seed]` for long runs.

## 8. Decisions (with reasons)

1. **Worktree base**: the worktree was created from `main` (M0 only); reset to `dev` (e22530a) before starting.
2. **Type names**: `Vm*` for module / ISA / loader types (`VmType`, `VmMethod` … instead of MANAGED.md's `MType`),
   `Ct*` for containers, `Mf*` for manifests / metadata / resources (`MfDoc` = the doc's `ManifestDoc`). ODR rule.
3. **Isa / Format enums live in `fmt/image.h`** (the Image carries them); `IsaDesc` in `fmt/vm/isa.h` as the doc says.
   `ISA_TEST` / `FMT_VM_TEST` reserved for the tests' toy so the seam is proven without a real format.
4. **Bytecode is merged after the x86 pipeline** instead of gating each x86 pass: x86 passes never see bytecode
   (IsaRanges are `BF_DATA` to discovery, seeds there are dropped), bytecode-only images skip the x86 pipeline
   entirely (`vm_empty_tables` + data-only crypto scan). One merge function renumbers functions / blocks /
   instructions / edges / frames and the func ids in crypto / syscall tables. Simpler and safer than per-pass gating;
   "generic" passes (CFG, xrefs, strings, names) have bytecode implementations in `vm_pass.cpp`.
5. **Linear decode, no discovery**: methods have exact extents; a decode failure turns the rest of the method into
   data (bytecode can't resynchronize). Block leaders: branch / switch targets, after block-ending flow, EH try /
   handler / filter boundaries, gaps after inline data.
6. **Imports get slots**: each `VmRef` gets a 4-byte slot in an appended `.extern` segment (like an IAT), so call
   xrefs, `j_`-style names, the Imports list and listing names work unchanged. Type refs are data symbols there.
7. **`Insn.len` stays u8**: longer instructions (big tableswitch) store 255; the remaining bytes are data.
8. **Strings**: module literals become `StrLit` (UTF-8 / MUTF-8 as `STR_ASCII` byte strings — UTF-8 passes through
   printing; UTF-16 as `STR_UTF16`). No generic ASCII scan on bytecode-only images (the literal pools are exact).
9. **Literal ids are not stable** (sorted by rva at finish); every other module id is.
10. **Member paths**: `!` paths and payload members of native programs go through `ct_open_member`; plain member
    names on whole-file containers keep the old loaders (ar / fat / UEFI / zip / dyld cache) unchanged. The whole
    remaining path is tried before splitting at `!` (names may contain `!`).
11. **Registries are sorted once** (by kind / format / order + name) on first use: deterministic whatever the
    static-init order (CT / VM format / hook / ISA / Mf rows).
12. **Budget**: thread-local, installed by the outermost `image_load` / `ct_open_member` / `extract --all`; stored
    members inside the container cost nothing, decoded bytes are charged; ratio rule only above 64 MiB per member
    (deflate tops out ~1032:1, the cap 1100:1 catches LZMA / bzip2 bombs).
13. **Layout version**: `PgdbMeta.reserved[0]` = `ImageLayout << 16 | VM_LAYOUT_VERSION` (0 for real images). A
    mismatch on load is a database warning; migration by `(member, offset)` is not implemented (nothing to migrate
    from yet).
14. **Bytecode is read-only for patching** (bundle images entirely; bytecode ranges in any image): the patch
    commands are x86 assemblers / NOP fills.
15. **Zip members are classified** from 256 decoded bytes: `CE_VM` (a VM row detects it), `CE_CONTAINER` (nested
    zip), else `CE_IMAGE` as before (nested zips were `CE_IMAGE` before).
16. **`extract` / `members` take `--member`** from their own argument (MCP) or the CLI load option (the CLI strips
    `--member` for every command). `extract` requires `--out` on every front end (`CMD_WRITES`).
17. **`classes`** lists the module's types for bytecode images (RTTI otherwise); no separate command.
18. **Decompiler** refuses bytecode functions (`pir_lift` / `decomp_function` return false) until T4.

## 9. Measured

- `peregrine-tests` (release, shared 16-thread machine with ~15 agents): 373 796 checks, 0 failed, ~60 s (dev
  baseline before this work: 373 238 checks, 54 s).
- `peregrine-tests --fuzz 400 77`: 0 crashes, 36 s (5 PE fixtures + the 4 new targets: toy flat, toy bundle, Java
  descriptors + LEB128 + MUTF-8, zip in a PE overlay; 400 mutations each).
- CLI on a real file (basic_x64_o2.exe + appended deflate zip with a nested jar and a `../evil.txt` member):
  `info` shows `contains    zip, 3 members (at 0x25C00)`; `members --member lib/inner.jar` lists the nested jar;
  `extract --member lib/inner.jar!deep/x.txt --out dir/` and `extract --all` work, `../evil.txt` is written as
  `evil.txt`; `manifest` / `metadata` / `resources` print their generic output.

## 10. Known gaps / left

- GUI: no Manifest / Metadata panels yet (the commands and the palette have them); the Members panel shows the first
  payload of a native program but no nested tree.
- Bundle layout migration of user records by `(member, offset)` (only the warning).
- `resources` lists only (no `--out` dump; use `extract` for container members).
- User analysis edits (create / delete function, define data) are ignored for bytecode functions.
- Literal strings ending exactly at the end of the image fail the analysis-cache bounds check (cache rebuilt).
- bzip2 / LZX decoders: mg-decomp.
