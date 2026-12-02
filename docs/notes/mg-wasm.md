# mg-wasm: WebAssembly (MANAGED.md §3.1, M17 wasm half)

Agent notes (2026-12-01). Built on the M13 foundations (docs/notes/mg-found.md): one VM format row, one ISA row, one
manifest provider, one table provider and one container row, all self-registering. Fixtures: mg-fix-a
(`tests/fixtures/managed/wasm/`, `tests/fixtures/wasm.cmake`).

## 1. What was built

- **Module reader** (`FMT_WASM`, flat layout): every core section (type incl. GC rec groups / `sub` / struct / array,
  import incl. the compact-import-section encodings, function, table (+ init expressions), memory (32 / 64-bit,
  shared, custom page size), tag, global, export, start, element (all 8 encodings), datacount, code, data) and the
  custom sections `name` (module / function / local / label / type / table / memory / global / elem / data / tag;
  field names parsed and dropped), `producers`, `target_features`, `sourceMappingURL`, `external_debug_info`,
  `linking` (object files: function / global / data symbols, segment names), `reloc.CODE` (which immediates are
  memory addresses), `.debug_*` (counted; handed to the DWARF reader). Constant expressions are evaluated (consts,
  extended-const add / sub / mul, `global.get` of constant immutable globals). Component-model binaries (layer 1,
  version `0d 00 01 00`) load as an empty module whose sections are listed (manifest / `metadata sections`).
- **Function index space**: imports first; every defined function is a `VmMethod` (method id = function index −
  imported functions), code = first instruction (after the locals vector) up to and including the final `end`.
  Names: `name` section, then the `linking` symbol table, then the first export name, then `func_<index>`.
  Imports are `VmRef`s (`env.log`; kind func / table / memory / global / tag, signature text in `sig`) → Imports
  list with `.extern` slots. Exports → `Image.exports` (functions at their code, globals at their slot, memory 0 at
  the linear-memory base; re-exported imports as forwarders `module.field`). Entry = start function, else the
  `_start` / `_initialize` / `main` / `__main_argc_argv` export.
- **Linear memory** (MANAGED.md §2.3): segment `.memory` ("linear memory 0") = memory 0 with every active data
  segment of constant offset copied in at `mem_base + offset` (in order: later segments win); passive segments
  that the start function copies with constant `memory.init` (wasm-ld's `__wasm_init_memory` for shared memories)
  are placed too; segments with `global.get` offsets (PIC / Emscripten `__memory_base`), of other memories, or
  outside the map are listed only (`metadata data`, address `-`). C strings in placed segments become literals
  (`VmString`, so `strings` and the listing comments work). Segment `.globals`: one 8-byte slot (16 for v128) per
  defined global with its constant initial value, symbol = the global's name (`__stack_pointer`), so
  `global.get` / `global.set` are read / write xrefs to a named address; imported globals use their `.extern`
  slot. Data segment names (name section, `linking` segment info) and `linking` data symbols are symbols in
  `.memory`.
- **Decoder** (`ISA_WASM` row, `wasm_ops.cpp`): MVP, sign-extension, saturating conversions (0xFC 0–7), bulk
  memory + reference types (0xFC 8–17, table ops, `ref.*`, typed `select`), multi-value / typed block types, SIMD
  0xFD incl. relaxed SIMD (0x100–0x113), threads / atomics 0xFE, exceptions (legacy `try` / `catch` /
  `catch_all` / `delegate` / `rethrow` and `try_table` / `throw_ref`), tail calls, typed function references
  (`call_ref`, `br_on_null` …), memory64 (u64 memarg offsets, i64 addresses), multi-memory (memarg flag bit 6 +
  memory index), and the GC 0xFB opcodes (struct / array / i31 / casts / `br_on_cast`; not covered by a fixture).
  Opcode ids: one-byte ops as themselves, `0xFC n` → 0x100+n, `0xFD n` → 0x200+n, `0xFE n` → 0x400+n, `0xFB n` →
  0x500+n (`Insn.mnemonic`).
- **Control flow**: a per-function structured-block table (`WasmBlk`: block / loop / if / try / try_table with
  their `else` / first `catch` and matching `end`, parent, depth) is built once at load. `br N` targets the `end`
  of the Nth enclosing block or the `loop` instruction (function level: the final `end`); `br_if` / `br_on_*` are
  conditional; `br_table` is a switch (`VMI_SWITCH`, all labels through `targets`, default last); `if` branches to
  `else + 1` / `end`; `else` / `catch` / `catch_all` jump to the block's `end` (the arm before them falls into
  them); `return`, `return_call*` (tail calls: jump xref to the callee) and the final `end` return; `unreachable`
  and `throw*` trap. EH clauses (`VmEh`): legacy try ranges + first handler, `try_table` catch clauses with their
  label targets (`eh` metadata table).
- **Formatter**: text-format style, structured nesting shown as 2-space indentation (capped at 16 levels), names
  through the listing symbolizer: `call env.log`, `global.set g_i32`, `local.get $acc` (name section local names),
  `block $label` (label names), `throw $e1` (tag names), `br_if 1 -> loc_51D`, `br_table 0 1 2 3 5`,
  `block (result i32)`, `block (type 3) ;; () -> (i32, exnref)`, `call_indirect (type 2) ;; (i32) -> i32`,
  `i32.load offset=65640 ;; .data`, `i32.const 65536 ;; .rodata` (+ the listing's string comment),
  `v128.const i32x4 0x… …`, `try_table (catch 0 3) (catch_all 1)`, floats `%.9g` / `%.17g` with `nan:0x…` /
  `inf`. Function names demangled (Itanium / Rust) through `VmModule.display` (`DEM_NAME_ONLY`).
- **Address constants**: `i32.const` / `i64.const` values inside a placed data segment are `VACC_OFFSET` refs to
  `mem_base + value` (strict: constants are mostly not addresses); memarg offsets ≥ the lowest placed data offset
  are read / write refs. In object files (`linking` present) only immediates with a `reloc.CODE` memory-address
  relocation count, and those anywhere in mapped memory.
- **DWARF**: `wasm_dwarf_sections` fills a `DwarfSections` from the `.debug_*` custom sections (addr size 4 / 8);
  `dbg/dwarf/dwarf_program.cpp` attaches it like ELF DWARF. Code addresses are relative to the code section payload
  (`WasmInfo.code_off`); a function's `low_pc` (body start: size + locals) snaps to its first instruction
  (`wasm_dwarf_rva`). `lines <file> fib` → `wasm_basic.c:49`.
- **Manifest** (`manifest`, section "WebAssembly"): kind, version, module name, counts, start, memories / tables
  with limits, producers, target features, sourceMappingURL, external_debug_info, DWARF, custom sections, malformed
  bodies; components: sections + core-module count.
- **Metadata tables** (provider `wasm`): `sections`, `signatures` (type section), `imports`, `functions` (index
  space: code, size, type, locals, blocks, name, signature), `globals` (slot, type, mut, name, init), `exports`,
  `elements` (mode, table, offset, function names), `data` (mode, memory, offset, size, file offset, address,
  name), `memories` (memories + tables + tags), `producers` (+ target features).
- **Embedded wasm in JS / HTML** (`CT_JS_EMBED`, `wasm_js.cpp`): a text file holding base64 strings starting
  `AGFzbQ` (plain or in a `data:` URL; standard or URL-safe alphabet) or array literals starting `0,97,115,109`
  (decimal or hex, `[...]` / `(...)`) is a container whose members `wasm_<n>.wasm` are the decoded modules (`CE_VM`,
  label "base64 at 0x…"). Works nested: `app.zip!dist/app.js!wasm_0.wasm`, and for JS members of asar / pkg / Bun
  containers once those list them.

## 2. File map

| File | What |
|---|---|
| `src/fmt/vm/wasm.h` | Shared types (`WasmInfo` in `VmModule.user`, sections, types, functions, globals, tables, memories, tags, imports / exports, elements, data, blocks, names, producers), decoder API, DWARF + JS helpers |
| `src/fmt/vm/wasm_load.cpp` | Module reader, `VM_FORMAT_REGISTER` row, linear memory / globals segments, symbols, exports, literals, EH clauses, name / linking / reloc / producers / features sections, component listing, `wasm_dwarf_*` |
| `src/fmt/vm/wasm_ops.cpp` | Opcode tables, `wasm_decode_op`, value / heap / block types, block scan + branch targets, `ISA_REGISTER` row (decode / format / targets / op_name) |
| `src/fmt/vm/wasm_mf.cpp` | Manifest provider + `wasm` metadata tables |
| `src/fmt/vm/wasm_js.cpp` | `CT_JS_EMBED` container (scan / decode / list) |
| `tests/test_wasm.cpp` | Ground truth vs wasm-objdump / llvm-objdump, module tables, control flow, component, malformed modules, JS embedding, object / DWARF / wasm64, 3 fuzz targets |

Shared files touched (small, local): `src/dbg/dwarf/dwarf_program.cpp` (wasm sections, address bias / snapping,
`program_line_at` bias), `src/fmt/load.cpp` (`member_via_ct`: plain `--member` names on whole-file containers of
registry kinds go through `ct_open_member`; before, only `!` paths did, so `x.js --member wasm_0.wasm` and e.g.
`app.asar --member x` failed with "unknown file format").

## 3. How to use / extend

- CLI: `info`, `funcs`, `disasm <f> --at <name> --func`, `xrefs`, `strings`, `imports`, `exports`, `segments`,
  `lines`, `manifest`, `metadata <f> [wasm.]functions|data|globals|…`, `members <x.js>`,
  `info <x.js> --member wasm_0.wasm`, `extract <x.js> --member wasm_0.wasm --out dir/`.
- New opcode: add the name to the right table in `wasm_ops.cpp` (`MAIN_ROWS` / `NUMERIC` / `FC_ROWS` / `FD_NAMES` /
  `FB_ROWS`, 0xFE generated) with its `WasmImm`; a new immediate shape needs a `WasmImm` value, a case in
  `wasm_decode_op` and one in `wasm_isa_format`. Raise `WOP_*_MAX` when a prefix space grows.
- New custom section: a `sec_*` reader in `wasm_load.cpp`, called from the custom-section loop in `wasm_load`
  (runs after the code section, before methods are created, so it can still name functions through `l.fname`).
- Tests compare against the fixture dumps; a new `.wat` fixture is picked up by adding its name to `WAT_FIXTURES`.

## 4. Decisions (with reasons)

1. **Method code starts at the first instruction**, not at the body (size LEB + locals vector): the bytecode pass
   needs every method byte to decode; the locals live in `metadata functions` / `wasm_local_name`. The 2+ header
   bytes between functions show as data. DWARF / llvm-objdump function addresses (body start) are snapped.
2. **Structured-block table built at load** (one linear decode of every body) instead of re-deriving nesting per
   instruction: branch targets, `if` / `else` edges, nesting indentation and label names all come from it in
   O(log n + depth). Measured cost: part of the 49 ms load of a 7.8 MB module.
3. **`br` targets the `end` instruction** of a block (a no-op) rather than the byte after it, so the label lands on
   a line that belongs to the block; loops target the `loop` instruction.
4. **`else` / `catch` / `catch_all` are `FLOW_JMP` to the block end** (the preceding arm falls into them); `if`
   branches to `else + 1`. This gives a correct CFG for structured code without synthetic edges.
5. **`return_call*` = `FLOW_RET` with a target** (tail call: jump xref to the callee, like an x86 tail jump);
   `call_indirect` / `call_ref` = `FLOW_CALL_IND` (no table-based target guessing yet).
6. **Linear memory map size** = last placed data byte, extended by up to 1 MiB (bss / stack) within the memory's
   initial size, capped at 256 MiB; no `.memory` segment when no data segment can be placed. Only memory 0 is
   mapped (multi-memory: other memories listed). Changing this rule moves `.globals` / `.extern` Rvas, so it must
   bump `VM_LAYOUT_VERSION` (user records are keyed by Rva).
7. **Address constants are strict**: `i32.const` / `i64.const` only when inside a placed data segment (wasm-ld
   puts data at 1024 or 65536, so "any mapped value" would turn sizes / masks into xrefs); memarg offsets (the
   `i32.const 0; i32.load offset=<global>` idiom of wasm-ld code) anywhere above the lowest data segment.
   Objects use `reloc.CODE` instead (exact).
8. **Globals get a `.globals` segment** with their initial values so `global.get` / `.set` are named data xrefs
   (the generic VM mapping only gives slots to imports).
9. **Compact import section**: wabt `--enable-all` writes the compact-imports encoding (`module "" 0x7F vec(...)`);
   entries are read until the section ends (the count is the number of imports as wabt writes it; a writer that
   counts groups also works). A count mismatch is a warning.
10. **llvm-objdump's typed `select` names** (`f32.select`, `i64.select` …) are pseudo names for the one untyped
    0x1B opcode: the test normalizes them to `select`; peregrine prints `select` (typed select 0x1C prints
    `select (result t)`).
11. **Unnamed functions are `func_<index>`** (wasm index, like wasm-objdump's `func[N]`, but resolvable by the CLI)
    rather than `sub_<addr>`: element segments, exports and call_indirect tables talk in indices.
12. **Display names**: `VmModule.display` demangles method and import names (`DEM_NAME_ONLY`); raw names stay as
    written (Symbol.name).
13. **Metadata table names avoid the generic module tables** (`signatures`, not `types`): `metadata types` keeps
    meaning the module table; every wasm table is also reachable as `wasm.<name>`.
14. **JS embedding is whole-file detection only** (`CTW_FILE`): detect requires a text-looking prefix (no NUL in
    the first 4 KiB) before scanning, so it costs nothing on binaries; payloads inside native programs are reached
    through the container that holds the JS (nesting).
15. **Components**: layer-1 binaries load (so `info` / `manifest` / `metadata sections` work) with no functions;
    nested core modules are counted, not opened (MANAGED.md: detected and listed only).
16. **GC opcodes are decoded** (cheap: 31 rows) although MANAGED.md lists GC as Later; no GC fixture exists, so
    they are untested beyond fuzzing.

## 5. Measured (2026-12-01, release, shared 16-thread machine with ~15 agents)

- Ground truth: 9 `.wat` fixtures, every instruction of `wasm-objdump -d` (≈1 440) has the same offset, length and
  mnemonic; 8 clang fixtures (`-O0 / -O1 -g / -O2`, stripped, wasm64, SIMD, atomics / shared memory, tail calls +
  multi-value), every instruction of `llvm-objdump -d` (2 543) matches. Every ground-truth instruction is also an
  `Insn` of the analysis (method extents + linear decode agree); no warnings on any fixture.
- `peregrine-tests wasm`: 189 checks, 0 failed. Full `peregrine-tests`: 375 446 checks, 0 failed (dev baseline in
  this worktree before the work: 375 257).
- `peregrine-tests --fuzz 1500 4242` (all targets incl. `wasm module (mvp)`, `wasm module (exceptions)`, `wasm in
  JS`): 0 crashes; `--fuzz 500 991` after the last change: 0 crashes.
- Generated 7.8 MB module (clang -O2, 20 001 functions, 20 000 strings): `info` load 49 ms, total 253 ms, 3.2 M
  instructions, 461 k xrefs, 20 000 strings.

## 6. Known gaps / left

- `call_indirect` targets are not resolved (element segments + type check could give candidate xrefs).
- Data segments with non-constant offsets, of memories other than 0, and passive segments not copied by a constant
  `memory.init` in the start function are listed only (no strings / xrefs there).
- No `.memory` bss beyond the 1 MiB extension; `__heap_base` / `__data_end` exports are not used to size it.
- Separate DWARF (`external_debug_info`) and source maps (`sourceMappingURL`) are listed, not loaded.
- DWARF data addresses (`DW_OP_addr` of globals) are not mapped to `.memory`; DWARF locals (`DW_OP_WASM_location`)
  not used for local names (the name section is).
- Component model: no nested core modules as members, no WIT / canonical ABI decoding.
- GC proposal: decoded and formatted, but struct / array field names (name subsection 10) are dropped and there
  is no fixture; stringref / stack switching (`cont`, 0xE0 ops) not decoded.
- JS embedding: no `"\x00asm…"` escaped string literals, no `WebAssembly.instantiate(fetch(...))` URL following,
  no probe of native programs' sections (Bun / pkg JS is reached through their containers).
- Opening a whole-file registry container without `--member` (e.g. a `.js` with embedded wasm) still fails with
  "unknown file format"; `members` lists what to pick.
- CLI quirk (not wasm-specific): a function named like a hex number (`add`, `dec`) is parsed as an address by
  `xrefs <file> add`.
- T4 (lifting wasm to PIR / decompilation) not started.
