# Handoff Plan — Remaining Analysis, Decompiler, Managed & ARM/ARM64 Work

**Worktree**: `K:\source\peregrine-decomp\.claude\worktrees\analysis-decomp-arm`
**Branch**: `feat/analysis-decomp-arm` (cut from `dev` @ `58f0b8b`)
**Current status**: **Waves 1–4C COMPLETE** (all Track 1–4 work done; only Future Work Package C `pgisa` custom encoder/decoder remains). Both `release` and `debug` presets build warning-free (`-j 6`, `clang-cl` / LLVM 23.1.5 / Ninja). Full test suite passes **100%: 611 tests, 1,314,872 checks, 0 failed**.

> **Build / Workflow reminders (`CLAUDE.md`)**:
> - Stay strictly inside the worktree `K:\source\peregrine-decomp\.claude\worktrees\analysis-decomp-arm` on `feat/analysis-decomp-arm`.
> - Cap builds at `-j 6` and never run two heavy builds concurrently.
> - Keep both `release` and `debug` presets warning-free; preserve ODR hygiene (`tests/test_odr.cpp`) and `trace.cpp`'s `PirFunc` layout `static_assert`.
> - Never hand-edit files inside `third_party/` (use `cmake/vixl.cmake` for any compiler flags).
> - Never add `Co-Authored-By` trailers to commits.

---

## 0. What Is Already Done on `feat/analysis-decomp-arm`

### Commit `d101415` — Wave 1: Native Static Analysis (Track 1)
- **VSA feedback, cold-fragment attachment & x86 switches**:
  - `src/analysis/vsa_pass.cpp` (feeds `pir_vsa` indirect jump/call targets back into CFG, discovery, and xrefs), `src/analysis/cfg.cpp` / `discover.cpp` (`is_cold_fragment` attaches jump-reached cold fragments to parent function), `src/analysis/switch.cpp` (x86 two-level byte-table switches such as `__libm_error_support`), `src/ir/vsa.cpp` (`pir_srcs` fix), `tests/test_analysis_vsa.cpp`.
- **Entry / `main` detection & typelibs**:
  - `tools/typelibs/{ucrt,posix,win32}.h` + regenerated `data/typelibs/*.pgtypes` (`main`, `wmain`, `DllMain`).
  - `src/analysis/entry_main.cpp`, `src/analysis/analysis.h` (`EM_DLLMAIN`), `src/fmt/elf_dyn.cpp`: `DllMain` behind `_DllMainCRTStartup`/`dllmain_dispatch`, static-CRT wide vs narrow `main` without signature names, Go (`main.main`), Rust (`std::rt::lang_start`), Delphi, and x86 ELF PIE with unresolved GOT slot.
- **Run-time imports & API hashing**:
  - `src/analysis/apihash.{h,cpp}`: added 8 HashDB schemes (`chrysalis`, `d0nut`/Maru, `danabot`, `single_camper`, `murmur2_lummas`, `crc64*`), scheme cap `65536`.
  - `src/analysis/dynemu.cpp`: x64 emulator function-mode resolver against fake PEB + real System32 DLLs (`xorstr`/stack-built strings, unknown API hashes, SysWhispers/RecycledGate, `.cobf` CallObfuscator, `.vmp*`/`.themida` stubs).
  - `src/analysis/syscalls.cpp` + `src/analysis/syscalls_win_builds.inc`: SysWhispers 1 per-build SSN chain resolution.
  - `src/analysis/dynimports.cpp` + `src/db/project.cpp`: Donut data-only scan, loop-walked hash/name tables (`try_get_function_slow`, CRT `module_names`), Hell's Gate `HellDescent` naming, plain-string walkers (`peb_lookup`, FreshyCalls, BananaPhone), `LdrLoadDll`/`LdrGetProcedureAddress`/`MmGetSystemRoutineAddress` (`ANSI_STRING`/`UNICODE_STRING`), ordinal `GetProcAddress` naming, x86 stdcall pop tracking past non-resolver calls, handle joins + `*LoadModule` loaders, `libcef.dll` FP/BFS tuning, `project_add_dependencies` run-time libraries, `tests/test_dynimports_ext.cpp`.

### Commit `aaf87b3` — Wave 2: Native Decompiler (Track 2)
- **IR, Lifting, Optimization & Intrinsics**:
  - `src/ir/opt.cpp`: `pir_prop_conds` (dominating branch-condition propagation), `pir_thread_jumps` (IR reverse jump threading for digit-range chains), full-coverage 16-byte stack struct `P_INSERT -> P_CONCAT` folding, `FK_ZF` condition folding.
  - `src/ir/ssa.cpp`: `pir_split_irreducible` (pre-SSA bounded node splitting for irreducible loops).
  - `src/ir/lift.cpp`, `src/ir/x86_code.{h,cpp}`, `src/ir/demand.cpp`, `src/ir/idioms.cpp`, `src/ir/intrin_names.cpp`, `src/ir/callargs.cpp`: `_ReturnAddress()` / `_AddressOfReturnAddress()`, `fldcw` / `fnstcw`, `rdrand`, `rdtscp`, `rdpmc`, `lock cmpxchg16b` (`_InterlockedCompareExchange128`), `repe cmps` / `repne scas`, `lsl` (`__segmentlimit`), `_alloca_probe` partial write peeling, `call f; int3` trailing padding suppression, x86 `_SEH_prolog4`/`_SEH_epilog4` frame recovery, x86 inlined `/GS` with `push eax`, x86 64-bit `edx:eax` returns, `tests/test_decomp_ir_ext.cpp`.
- **Structuring, EH, Types & Role Naming**:
  - `src/decomp/emit.cpp`, `cpasses.cpp`, `ctree.{h,cpp}`, `order.cpp`, `inline.cpp`: multi-exit loop continuation ordering, return-tail copy headroom (`ret_budget`), variable-RHS default hoisting, `sub ecx, k; jz` compare-tree switches (including through x64 8-byte `P_PHI`s), `PirIndirect::case_base` switch case-base emission, intra-function `__except` / Itanium landing-pad inlining, x86 SEH3/SEH4 try levels as blocks, void/non-returning inlined `__finally`, variadic `...` signatures, valid C function-pointer parameters (`T (*a1)(...)`), `double` parameter typing, `return -1` in unsigned-voted functions, Win64 home-space local naming (not `arg_20`), typed struct field address recovery (`&a1->field`), x86 `ja` unsigned bounds casts, role-based local naming (`VR_IDX` `i/j/k`, `VR_BOOL` `flag/ok/b*`, `VR_LEN` `len/n/size`, unnamed stack-slot flag words, split-width flag coalescing), `tests/test_decomp_struct_ext.cpp`.
- **Calls, Performance & Parallelism**:
  - `src/decomp/calls.cpp`, `decomp.cpp`, `par.cpp`, `trace.{h,cpp}`, `ipt.cpp`: SysV x86-64 `va_start` register-save-area detection, `FuncSummary::int_mask` (gap unread register pruning with live/tail parameter preservation), dead Win64 home-slot spill elimination, must-def partial-write kills, x86 `ret_size = 8` summary propagation, `DF_FORCE_VOID`, pre-lift escape scan (`pre_scan_escapes`) eliminating most relifts, `decomp_proto_ref` zero-copy lookups, PIR snapshots in parallel trace memos + worker claims to avoid duplicate callee inference, speculative multi-threaded callee type inference on the single-function path (`DecompOptions::threads`), `tests/test_decomp_perf_ext.cpp`.

### Commit `e5958af` — ARM VIXL Vendored & Future ISA Engine Plan
- **ARM VIXL** (`https://gitlab.arm.com/runtimes/vixl`, rev `294fb659be4b6d22fe57a7c3dd8f85573e117023`, BSD-3-Clause) vendored cleanly into `third_party/vixl/` (simulator/debugger omitted, zero edits to `third_party/vixl/`).
- **`cmake/vixl.cmake`**: automatically picked up by `CMakeLists.txt`, compiles `vixl.lib` (AArch64 + A32 + T32/Thumb-2) warning-free on both `release` and `debug` presets, and **already links `vixl` privately into `peregrine_core`**.
- **`docs/ISA_ENGINE_PLAN.md`**: 5-phase future roadmap for building our own unified `pgisa` x86-16/32/64 + ARM32/Thumb-2/ARM64 encoder+decoder library to eventually replace both Zydis and VIXL behind `src/arch/`.

### Commit `eee11d8` — Wave 3: Managed T4 & Group B Native-Runtime (Work Package A — DONE)
- Shared bytecode `AnalysisOptions` (`deleted`/`data`/`strings`/`funcs`), loop-header prologues (`vl_prologue_begin`/`end`), `PirIndirect::case_base` for JVM `tableswitch` & Dalvik `packed-switch`.
- WebAssembly: EH arms & `try_table`/`delegate`, `wasm_post_ssa` SIMD folding, stripped `__stack_pointer`, `WINIT_REF_NULL` + active element table map `call_indirect`, passive/multi-memory/`__heap_base`/`__memory_base`, external DWARF, Source Map v3 VLQ, `DW_OP_WASM_location` locals & DWARF globals (`tests/test_wasm_ext.cpp`).
- .NET CIL & R2R: merged ref-type widening, string local propagation, parameter width preservation, edge-copy deduplication, Portable PDB sequence points (`cli_line_at` + external `<stem>.pdb`), `cil_call_proto` generic substitution, `stobj`/`initobj`, multi-block exception filters, `lock`/`using`/`foreach` (`cil_idioms.{h,cpp}`), R2R `InstanceMethodEntryPoints` (section 109), delay-load thunks (section 106), manifest metadata (section 112), `__generic_ctx`, and helper name audit.
- JVM & Dalvik: non-single-entry Dalvik try regions (`Exc.resources` & `Exc.nestedTry` unskipped across all 7 DEX fixtures), mid-block `synchronized`, JVM `jsr`/`ret` subroutine inlining, `StackMapTable`, shared Kotlin `@Metadata` (`kotlin_meta.{h,cpp}`), Dalvik iterative register type inference, and `javac`/`d8` idioms (`java_idioms.{h,cpp}`: lambdas, duplicated `finally`, string/enum switches, try-with-resources, `access$NNN`).
- Group B Native-Runtime: `DFO_RUNTIME` PIR & CTree passes (`runtime_idioms.{h,cpp}`), field/global type propagation, IL2CPP v16..23 / v104+ / obfuscation / `il2cpp_init` fallback / `TK_ENUM`, NativeAOT generics / `InvokeMap` / `VirtualInvokeMap` / RTTI vtables & types, GraalVM `ImageCodeInfo` / `DynamicHub` vtables (21 & 25+) / Linux ELF uncompressed refs / `ACC_GRAAL64` / heap ref symbolization (`tests/test_groupb_ext.cpp`).

### Commits `9822b37` & `fcaf8f3` & Wave 4C — Track 4: ARM32 / Thumb-2 / ARM64 Support (Work Package B — DONE)
- **Wave 4A (`9822b37`)**: `ARCH_ARM32`/`ARCH_ARM64`, `ISA_ARM32`/`ISA_THUMB`/`ISA_ARM64`, 8 ARM `Abi` values, `arch_is_64`/`isa_is_native` sweep, `src/arch/arch.{h,cpp}`, `Analysis.isa_runs` + `an_cache` v8, CLI `--arch`, GUI `load_ui.cpp`, PE (`ARM64`/`ARM64EC`/`ARM64X` CHPE `CodeMap`/`ARMNT`/8-byte `.pdata`), COFF, TE, Raw, ELF (`EM_AARCH64`/`EM_ARM`, `$a`/`$t`/`$d`/`$x`, `.ARM.exidx`, relocs, PLT, `_start`), Mach-O (`ARM64`/`ARM32`, fat slices, ARM64E chained fixups, `__objc_stubs`, dyld slide v3/v5), freestanding cross-compiled ARM fixtures (`tests/fixtures/arm.cmake`), and `tests/test_arm_loaders.cpp`.
- **Wave 4B (`fcaf8f3`)**: pure-POD VIXL wrappers (`src/arch/arm64.{h,cpp}`, `src/arch/arm32.{h,cpp}`) + colored `ISA_REGISTER`, `src/analysis/arm_pcrel.cpp`, ARM discovery/CFG/mode propagation/switches (ARM64 jump tables, Thumb-2 `TBB`/`TBH`, ARM32 `ADDLS`/`LDRLS`), gaps/overlaps/xrefs/crypto, PE/Mach-O/CFG ARM frames, PE ARM64 EH, ARM64 ObjC, Linux/Darwin/Windows `SVC` syscalls, entry/`main`, search/diff/sigs/BinExport, listing/stack-names, `tests/test_arm_disasm.cpp`, and `tests/test_arm_analysis.cpp` (>= 99% recall & precision across all 12 fixtures).
- **Wave 4C**: `CallConvDesc` 8-arg ARM conventions (`ACC_AAPCS64`/`WIN64_ARM64`/`DARWIN_ARM64`/`AAPCS32`/`WIN32_ARM`), `PirBlkMask`, arch-neutral PIR/decompiler guards, DWARF & CodeView PDB ARM register maps, `src/ir/arm64_code.{h,cpp}` + `arm64_lift.cpp`, `src/ir/arm32_code.{h,cpp}` + `arm32_lift.cpp`, `calls.cpp` ARM dispatch, and `tests/test_arm_decomp.cpp`.

---

## 1. Remaining Work Package A — Track 3: Managed / Bytecode (T4) & Native-Runtime (Group B)

Everything below was researched line-by-line against this worktree. Most items decompose cleanly into 4 independent parallel tracks (Wasm, .NET CIL, JVM/Dalvik, Group B Native-Runtime).

### A.1 Shared Bytecode Foundations (Do First — Unblocks Later Tracks)
Files: `src/analysis/vm_pass.cpp`, `src/analysis/analysis.cpp`, `src/analysis/internal.h`, `src/ir/vl.h`, `src/ir/vl.cpp`, `src/ir/vl_cil.cpp`, `src/ir/vl_wasm.cpp`.

1. **User analysis edits on bytecode functions (`UT_FUNC`, `UT_DEFINE`)**:
   - `db_analysis_options` (`src/db/db.cpp:487-515`) populates `AnalysisOpts` (`funcs`, `deleted`, `code`, `data`, `strings`), which `analysis.cpp:361,593,608` currently passes only to x86 `Builder`, never to `vm_analyze`.
   - Update `vm_analyze(Analysis* a, const AnalysisOpts* opts)` in `internal.h`, `vm_pass.cpp`, and all 3 call sites in `analysis.cpp`:
     - `opts->deleted`: binary-search and skip `VmMethod`s whose `m.code` is deleted.
     - `opts->data`: mark bytes `BF_DATA` (clearing `BF_CODE`), stop/split decode across data ranges inside `build_method`, skip method creation if `m.code` lies in `opts->data`.
     - `opts->strings`: append ranges in `build_strings` and mark `BF_STRING`.
     - `opts->funcs`: extract `build_method_range(isa, start, end, mid_or_none)` so user-created bytecode functions (`FN_USER`) build and merge in sorted RVA order (ensure `vl_lift` handles `vm_method_starting == VM_NONE` gracefully).
   - Verify `an_cache.cpp` hashes `AnalysisOpts` for bytecode-only images too.
2. **CIL / Wasm entry local/param inits at loop-header entries**:
   - `vl_wasm.cpp` (L1225-1227) emits local zero-inits directly into `f->entry` (buggy if instruction 0 is a `loop` header!). Wrap with `vl_prologue_begin(&L.b, a, func, f->entry)` / `vl_prologue_end(&L.b, pro, f->entry)` (after pushing the `nb` analysis blocks, keeping `nb` as loop bound).
   - `vl_cil.cpp` (L1374-1379, L1501-1513): replace manual `pre_entry` block creation (which omits `PB_SYNTH`) with `vl_prologue_begin` / `vl_prologue_end`.
3. **Wire `PirIndirect::case_base` into JVM `tableswitch` & Dalvik `packed-switch`**:
   - **Already done in Wave 2**: `PirIndirect::case_base` (`src/ir/pir.h`) and `emit.cpp` `case_base` emission are already implemented!
   - Remaining: add optional `i64 case_base = 0` parameter to `vb_switch` (`src/ir/vl.h` / `vl.cpp`), and update `vl_jvm.cpp:694` (`tableswitch`) and `vl_dalvik.cpp` (`packed-switch`) to pass raw `idx` + `case_base = lo` instead of emitting `P_SUB(idx, lo)`. Verify negative `lo` (e.g. `-5..5`).

---

### A.2 WebAssembly (`src/ir/vl_wasm.cpp`, `src/fmt/vm/wasm*.{h,cpp}`, `src/dbg/dwarf/*`)
1. **EH arms & `try_table`**:
   - `wasm_load.cpp:add_ehs` (L981-1031) already populates `VmEh` clauses for legacy `try`/`catch`/`catch_all` (`0x06`/`0x07`/`0x19`) and `try_table` (`0x1F`).
   - In `vl_wasm.cpp:wasm_lift` (L1221-1265), mirror `vl_cil.cpp`: collect `EhEdge{from, to}` from `L.mod->ehs` linking blocks in `[h.try_start, h.try_end)` to `vl_block_at(a, func, h.handler)`, append after normal successors, set `f->blocks.data[b].neh`.
   - Stop incrementing `handlers_skipped` in `lift_else` / `case 0x1F`; allow `collect_vm_tries` (`emit.cpp`) to emit `TRY_VM` for `ISA_WASM` (`catch (tag N)` / `catch (...)`).
   - For `try_table` (`0x1F`), decode `(kind, tag, label)` entries, spill tag payload (and `exnref` for kinds 1/3) into the target label's `slot_loc`, and handle shared normal+EH target labels without stealing normal-flow blocks in `emit_vm_try`. Handle `delegate` (`0x18`) targeting an enclosing `try`.
2. **SIMD folding (`wasm_post_ssa`)**:
   - Register a `wasm_post_ssa(PirFunc* f)` callback on `s_vl_wasm` (`vl_wasm.cpp:1366`).
   - Fold: `*.extract_lane(v128.const(lo, hi), k)` -> `V_CONST`; `*.extract_lane(*.splat(x), k)` -> `x`; `*.extract_lane(*.replace_lane(v, k, x), k)` -> `x`; constant SIMD unary/binary ops (`v128.not/and/or/xor`, `i32x4.add/sub`, `i8x16.swizzle/shuffle`) -> folded `v128.const(lo, hi)`; adjacent non-aliasing `v128.load` + `v128.store` pairs.
3. **Stripped `__stack_pointer`**:
   - Add `u32 sp_global` to `WasmInfo` (`wasm.h`), detected at load time in `wasm_load.cpp`: match explicit name/export `"__stack_pointer"`, otherwise score mutable `i32`/`i64` globals with aligned non-zero `WINIT_CONST` init across defined functions for prologue/epilogue `global.get g; const K; sub; local.tee/set; global.set g` paired with `add K; global.set g` (handle clang `-O0` multi-local variant too). Use `L.w->sp_global` in `vl_wasm.cpp`.
4. **`call_indirect` targets from element segments**:
   - **Bug to fix first**: in `wasm_load.cpp:sec_element` (L512), `ref.null` holes (`WINIT_REF_NULL`) are currently skipped when pushing to `elem_funcs`, shifting table indices! Push `VM_NONE` for non-`ref.func` entries to preserve exact slot indices.
   - Materialize active constant-offset element segments into a capped (64K) dense `(table, slot) -> func_index` map on `WasmInfo`.
   - Add type-compatible xrefs / `PirIndirect` targets in `wasm_ops.cpp` / `vm_pass.cpp`; in `vl_wasm.cpp:call_indirect`, resolve constant table index `idx` to direct `call_direct` and emit `PirIndirect` targets otherwise.
5. **Passive, multi-memory & non-constant-offset data segments**:
   - Size `.memory` from `__heap_base` / `__data_end` export/global when present (note: bump `VM_LAYOUT_VERSION` if RVA layout shifts).
   - For `WINIT_GLOBAL` (`__memory_base` in dynamic modules), assume base `0` with warning so active segments place into `.memory`.
   - Extend `place_passive` to follow 1-level calls from `start` / `_initialize` / `__wasm_init_memory`; place remaining passive segments in `.passive_data` so strings/xrefs work.
   - Replace single `mem_base`/`mem_mapped` with per-memory `WasmMemMap* mem_maps` (keeping memory-0 aliases), adding `.memory_1`, ... segments (total capped at `MEM_MAP_CAP` = 256 MiB; re-read `l->d()` after every `vm_add_segment`), and update `vl_wasm.cpp:memory_op` for `op.c < mem_count`.
6. **External DWARF, source maps & DWARF globals/locals**:
   - External DWARF: in `dwarf_program.cpp:attach_dwarf`, when embedded `.debug_*` is absent on `FMT_WASM`, resolve `w->external_debug_info` relative to `p->path` (sanitized against path traversal), parse `.debug_*` via `wasm_dwarf_sections_from_buf`, and attach to `p->dwarf`.
   - Source maps (`sourceMappingURL`): add a VLQ Source Map v3 parser (skip `http://`/`https://`; support `data:application/json;base64,...` and relative local files), map Wasm file-offset columns to sorted `{rva, file_idx, line}`, wire as fallback in `program_line_at`.
   - DWARF locals: add `DW_OP_WASM_location = 0xED` to `src/dbg/dwarf/consts.h` and decode `kind 0/1/2/3` (local / global uleb / operand stack / global u32, plus trailing `DW_OP_stack_value` / `DW_OP_plus_uconst`) in `dwarf_loc.cpp`; apply `DWL_WASM_LOCAL` and `DWL_FBREG` in `vl_wasm.cpp:wasm_lift`.
   - DWARF globals: record file-scope `DW_TAG_variable` with `DWL_ADDR` in `dwarf_info.cpp` (currently only inside `R_FUNC`/`R_AGG`), and map linear offset `off -> w->mem_base + off` into `SYM_DEBUG` + `DebugTypes` in `dwarf_program.cpp`.

---

### A.3 .NET CIL (`src/ir/vl_cil.cpp`, `src/fmt/dotnet/*`, `src/decomp/emit.cpp`, `cpasses.cpp`)
> **Important**: `tests/test_sem_cil.cpp` executes decompiled C# via `tests/vl_eval.cpp`! Any new emitted syntax (`lock`, `using`, `foreach`, `default(T)`, multi-block `when`) MUST be added to `tests/vl_eval.cpp` in lockstep.

1. **Decompiler type & edge-copy bugs (also helps JVM/Dalvik)**:
   - **Merged ref types declared too narrow (`Tri v1 = "x"`, JVM `castFail` `Integer` assigned `String`)**: in `emit.cpp:proto_types`, collect candidate type names across *all* live producers/phi-arms in each web; widen conflicting non-null ref types to `object` (CIL) / `Object` (JVM/Dalvik); avoid copy-coalescing two managed SSA values with incompatible known `VIN_VTYPE` unless joined by `P_PHI`.
   - **String locals typed `int`**: scan `P_COPY` / `P_SELECT` / `P_PHI` and `O->copies` for `VF_RVA` string literals (`an_string_at`) and propagate `"string"`/`"String"`; verify `vl_cil.cpp:setup_vars` sizes `ELEMENT_TYPE_STRING` to `f->ptr`.
   - **Parameters narrowed to used width (`ToSByte(char x)`)**: in `emit.cpp:web_widths`, skip width narrowing for bytecode parameter inputs (`f->vm != nullptr` and `LS_VAR` with `off < f->vm->nparams` or declared `vm->types[k]`).
   - **Duplicate edge copies**: deduplicate `(pred, succ, dst_root)` when building `O->copies` and audit `edge_copies` call sites (`switch_copies`, `terminator`, `emit_vm_try`).
2. **Portable-PDB sequence points wired into `program_line_at`**:
   - Move `doc_name` + `CLT_METHODDEBUGINFORMATION` (`0x31`) sequence-point decoding from `cli_mf.cpp` into `cli_load.cpp` (or `cli_pdb.cpp`), exposing `cli_line_at(const CliModule*, Rva, const char** file, u32* line)`.
   - Pre-intern `CLT_DOCUMENT` names into `c->arena` at load time (thread-safe for parallel decomp), decode sequence points on demand per `MethodDef` rid (skipping `0xFEEFEE` hidden lines), also auto-load external `<stem>.pdb` beside `p->path`, and wire into `program_line_at` (`src/dbg/dwarf/dwarf_program.cpp:221`).
3. **Generic substitution on callees**:
   - Add a `call_proto(const PirFunc* f, Rva insn, DecompProto* out)` hook on `VlLifterDesc` queried by `emit.cpp:proto_types` at `op.addr` before falling back to `decomp_proto(dc, target, &p)`.
   - Implement `cil_call_proto` in `vl_cil.cpp`: re-decode CIL `in.tok` (`MethodSpec`/`MemberRef`/`MethodDef`) at `op.addr`, RAII-save/restore `thread_local` `t_gen_type`/`t_gen_method`/`t_inst`, apply substitution, and return instantiated `DecompProto`.
4. **`stobj` / `initobj` intrinsics**:
   - In `vl_cil.cpp`: for primitive/ref/ptr `tok_kind(L, in.tok) != CKVT`, lower `stobj` (`0x81`) to `P_STORE` and `initobj` (`0x115`) to `P_STORE(addr, 0)` (with `VF_NULL` for `CKREF`). For `CKVT`/generic `T`, preserve `in.tok` via `VIN_TYPE` so `emit.cpp` prints `*addr = val;` / `*addr = default(T);` (updating `vl_eval.cpp` in lockstep).
5. **Multi-block exception filters**:
   - In `emit.cpp:emit_vm_try`, detect multi-block filters `[hstart[k], fend)` via `vm_handler_end(..., h.filter)`.
   - Add `vm_filter_expr` to reconstruct short-circuit `&&` / `||` / `?:` diamonds ending at `__endfilter(phi(0, cond))` (including Roslyn `isinst T; dup; brfalse; stloc e` binding `e` in `catch (T e) when (cond)`), hiding the filter blocks. Emit a clean filter block for stateful/looping filters.
6. **`lock` / `using` / `foreach` recovery**:
   - Preserve the 2nd `ref bool lockTaken` arg on `P_MONITOR` in `vl_cil.cpp:639` (currently dropped!).
   - Add CTree passes (e.g. `src/decomp/managed_idioms.cpp`) rewriting:
     - `lockTaken = false; __monitor_enter(obj); try { BODY } finally { if (lockTaken) __monitor_exit(obj); }` (and 1-arg legacy form) -> `lock (obj) { BODY }`.
     - `x = expr; try { BODY } finally { if (x != null) x.Dispose(); }` -> `using (T x = expr) { BODY }`.
     - `e = col.GetEnumerator(); try { while (e.MoveNext()) { x = e.Current; BODY } } finally { if (e != null) e.Dispose(); }` -> `foreach (T x in col) { BODY }`.

---

### A.4 JVM & Dalvik (`src/ir/vl_jvm.cpp`, `vl_dalvik.cpp`, `src/fmt/java/*`, `src/fmt/vm/dex*.cpp`, `emit.cpp`, `cpasses.cpp`)
> **Important**: `tests/test_sem_jvm.cpp` and `tests/test_sem_dalvik.cpp` execute emitted Java via `tests/vl_eval.cpp` — keep `vl_eval.cpp` in sync for any new Java syntax.

1. **Non-single-entry Dalvik try regions (`Exc.resources`, `Exc.nestedTry`)**:
   - Currently skipped in `tests/test_sem_dalvik.cpp:13`.
   - In `emit.cpp:collect_vm_tries`: extend `gap_safe` / hull merging to bridge across inner `TryReg` + inner handlers when outer catch-all omits inner try/handler ranges; avoid hitting the 9-slot `HGroup` cap by merging adjacent safe runs first.
   - In `order.cpp` / `emit.cpp:emit_vm_try`: sort `O->tries` outermost-first; keep outer try contiguous around inner try+handler while placing outer handlers after; when `best_single` is false, either gather under a single dominator or emit per-contiguous-run `try` (like native `again = t.done != 0`) instead of dropping the `try/catch`.
   - Unskip `Exc.resources` and `Exc.nestedTry` in `tests/test_sem_dalvik.cpp` across all 7 dex fixtures.
2. **`synchronized` regions starting mid-block**:
   - Split a `PB_PIECE` boundary immediately after `monitorenter` (`0xC2` in `vl_jvm.cpp`, `0x1D` in `vl_dalvik.cpp`).
   - Recognize `__monitor_enter(lock); try { BODY; __monitor_exit(lock); } catch (Throwable ex) { __monitor_exit(lock); throw ex; }` (handling `javac`'s self-protecting handler range) and rewrite into `synchronized (lock) { BODY }`.
3. **JVM `jsr` / `ret`**:
   - Pre-scan for `0xA8` (`jsr`), `0xC9` (`jsr_w`), `0xA9`/`0x1A9` (`ret`) in `vl_jvm.cpp:jvm_lift` (currently refused).
   - Track `JK_RETADDR` carrying `ret_pc` on `L->stk` / `L->loc` and inline each `jsr` subroutine at PIR-block level per distinct return address (capped at 512 cloned blocks, depth 8 for fuzz safety).
4. **`StackMapTable`, Kotlin `@Metadata` (`d1`/`d2`), & Dalvik register type inference**:
   - **JVM `StackMapTable`** (`src/fmt/java/jvm_class.{h,cpp}`): decode JVMS §4.7.4 frames (`same`, `same_locals_1_stack_item`, `chop`, `append`, `full_frame` + verification types `0..8`) and feed into `vl_jvm.cpp` as `PirVmScope` fallback types when `LocalVariableTable` is stripped (`-g:none`).
   - **Shared Kotlin `@Metadata`** (new `src/fmt/vm/kotlin_meta.cpp`): decode Kotlin 7-bit-packed `BitEncoding` on `d1[]` + minimal bounded protobuf walker for `Class`/`Package`/`Function`/`Property`/`Type` indexing `d2[]`; wire parameter/property names & nullability/generics into `jvm_meta.cpp`, `dex.cpp` (`Lkotlin/Metadata;` + `Ldalvik/annotation/Signature;`), `vl_jvm.cpp`, and `vl_dalvik.cpp`.
   - **Dalvik iterative register type inference** (`src/ir/vl_dalvik.cpp`): replace single-visit `L->kinds` with a bounded (<= 16 iter) forward+backward lattice pass tracking `{ kind, type_idx }`, disambiguating `const/4 0` (`int 0` vs `null` vs `0.0f`) from typed uses before emitting PIR.
5. **`javac` & `d8` idioms**:
   - **Lambdas**: format `__lambda(impl, captures...)` as `(p0, p1) -> ...` (inlining synthetic `lambda$...` bodies or `Owner::method` refs); in `vl_dalvik.cpp`, also decode `invoke-custom` (`0xFC`/`0xFD`) and `d8` `$$ExternalSyntheticLambdaN` wrappers.
   - **Duplicated `finally`**: factor structurally identical suffixes of `try`/normal `catch`/pre-`return` paths matching a `catch (Throwable t) { ...; throw t; }` handler into `finally { ... }`.
   - **String switches**: collapse two-stage `switch (s.hashCode()) { ... tmp = k; } switch (tmp)` into `switch (s) { case "foo": ... }`.
   - **Enum switches**: inspect `$SwitchMap$...` / `$EnumSwitchMapping$0` `<clinit>` to map integer cases back to enum constants.
   - **Try-with-resources**: fold `javac` primary/suppressed exception + `$closeResource` patterns into `try (T r = expr) { BODY }`.
   - **Synthetic accessors (`access$NNN`)**: inline single-field/single-call static synthetic accessors directly as `obj.field` / `obj.method(...)`.

---

### A.5 Group B: Native Code with Runtime Metadata (IL2CPP, NativeAOT, ReadyToRun, GraalVM)

1. **Shared Runtime Idioms (`DFO_RUNTIME`) & Field/Global Type Propagation**:
   - Add `DecompFold::DFO_RUNTIME` (enabled in `DFO_ALL`, toggleable via `--no-fold runtime`).
   - **PIR pass** (`pir_runtime_idioms` in `src/ir/idioms.cpp`, active when `il2 || nao || gvm || cli_module_of`): collapse `il2cpp_gc_wbarrier_set_field`, `RhpAssignRef`/`RhpCheckedAssignRef`/`R2R_WriteBarrier` into `P_STORE` (verify exact NativeAOT custom register conventions in `data/sigs/runtime/nativeaot_x64.pgsig`!); hide pure null-probe dead loads (`cmp [rcx], cl` / `test [reg], reg`) followed by a real deref.
   - **CTree pass** (`src/decomp/cpasses.cpp`): fold/hide single-use metadata-init guards (`if (!byte_X) { il2cpp_codegen_initialize_*(...); byte_X = 1; }`, `RhpEnsureClassConstructorRun`), pure noreturn null/bounds-check throws (`if (!x) raise_null_ref();`, `RhpThrowIndexOutOfRange`, `ImplicitExceptions.throwIndexOutOfBounds`), and GraalVM card-table byte-store write barriers (`*(uint8_t *)((ptr >> 9) + ...) = 0;`).
   - **Shared field & global type propagation** (`decomp.h`, `db_decomp.cpp`, `emit.cpp`): extend `DecompFieldFn` with optional `char* ftype, u32 ftype_cap` out-params, add `DecompGlobalTypeFn data_type` to `DecompOptions` (backed by `db_data_type`), and run a 3-iteration fixed-point loop in `emit.cpp:proto_types` propagating field/global types onto loaded locals (sets `inferred = false` when authoritative; helps IL2CPP, PDB, and DWARF alike!).
2. **Unity IL2CPP (`src/fmt/il2cpp/*`)**:
   - **Metadata v104+ and < 24**: add `160..230` (pre-24) and `1040+` (Unity 6.x) candidate layouts to `il2_meta.cpp:k_secs[]`/`FieldSpec` and `il2_bin.cpp:CrSpec` (preserving file-validated layout matching).
   - **Encrypted metadata**: auto-probe light obfuscation (single/repeating XOR where `magic ^ key == 0xFAB11BAF`, or shifted header within 256 B) validated by full layout check; for strong encryption emit actionable warning (entropy/magic) without aborting partial `il2_bin` analysis.
   - **`il2cpp_init` xref fallback** (`il2_bin.cpp:il2_locate`): bounded Zydis walk (~64 insns, 1-2 call hops) from exported `il2cpp_init` / `.CRT$XCU` / `.init_array` registration thunks to locate `g_CodeRegistration` & `g_MetadataRegistration`, validated via existing `score_code_reg`/`validate_meta_reg`.
   - **Enum constants**: parse `IL2S_FIELD_DEFVALS` / `IL2S_DEFVAL_DATA` in `il2_meta.cpp` (remember: v29+ uses compressed int32 encoding in `defaultValueData`!), build `TK_ENUM` in `il2_types.cpp`, and wire enum constant naming into `emit.cpp`.
3. **.NET NativeAOT & ReadyToRun (`src/analysis/nativeaot.{h,cpp}`, `aot_program.cpp`, `src/fmt/dotnet/cli_load.cpp`, `cli_r2r.cpp`)**:
   - **NativeAOT generic instantiation MethodTable names**: parse `NAO_BLOB_GENERICS_HASHTABLE` (blob 28) + `NAO_BLOB_TYPE_TEMPLATE_MAP` (21) / `NAO_BLOB_NATIVE_LAYOUT_INFO` to name generic MTs recursively (`List`1<MyApp.Item>`).
   - **NativeAOT `InvokeMap` (blob 6) & `VirtualInvokeMap` (blob 7)**: add `read_invoke_map` in `nativeaot.cpp` to recover reflection-enabled method names missing from `StackTraceMap` (e.g. `Program::Main`) and virtual slot names (validate `InvokeTableFlags` across .NET 8/9/10).
   - **NativeAOT MethodTables -> vtables/types**: populate `Analysis.rtti.vtables` and build `Type_vtable` / `Type` structs in `nao_types_build` so indirect virtual calls name `obj->__mt->Foo(...)`.
   - **R2R `InstanceMethodEntryPoints` (section 104)**: parse `NativeHashtable` in `cli_load.cpp:load_r2r` to recover instantiated generic method bodies + `RUNTIME_FUNCTION` extents.
   - **R2R delay-load fixups & `ModuleOverride`/`UpdateContext` (section 113)**: resolve `module > 0` via `CLT_ASSEMBLYREF` and name delay-load stubs `<CellName>$thunk`.
   - **R2R hidden generic-context arg**: insert `void *__generic_ctx` (arg 1 for shared generic instance methods, arg 0 for static) into R2R prototypes.
   - **R2R helper names**: audit .NET 8/9/10 `readytorun.h` in `cli_r2r.cpp:helper_name` (add `0xF0 = PersonalityRoutine`, `0xF1 = PersonalityRoutineFilterFunclet`, `0x64+`/`0x80+`/`0xC0+`, verify `0x54`).
4. **GraalVM Native-Image (`src/analysis/graalvm.{h,cpp}`, `aot_program.cpp`, `src/arch/abi.{h,cpp}`, `src/decomp/{decomp,emit}.cpp`, `src/ir/lift.cpp`)**:
   - **Stripped-image method names (`CodeInfo`)**: locate `com.oracle.svm.core.code.CodeInfo` objects in `.svm_heap`, dynamically derive `codeStart`/`codeInfoIndex`/`codeInfoEncodings`/`frameInfoEncodings`/`frameInfoSourceClasses`/`frameInfoSourceMethodNames` offsets, decode SubstrateVM LEB frame info to recover `(ip_offset, class, method)` as `SYM_DEBUG` + `dbg_funcs`.
   - **Vtables via `DynamicHub`**: derive `hub_vtable_off` (handling 8-byte pointers and GraalVM 25 4-byte `RelativeCodePointers`), populate `Analysis.rtti.vtables`, `TypeTable`, and name unnamed vtable targets `Class::vslot_N`.
   - **Linux ELF / shared libs / uncompressed refs**: search `img->elf->sections` / RW `PT_LOAD` for `.svm_heap`; add `uncompressed_refs` fallback `derive_layout_uncompressed` for 64-bit absolute heap pointers.
   - **Graal calling convention (`ACC_GRAAL64`)**: add `ACC_GRAAL64` in `abi.{h,cpp}` (verify exact 6-int-reg order against committed GraalVM 21/25 fixtures; non-positional `xmm0..7`; `home_space = 0`; only `rsp, r14, r15` non-volatile!) and select it for internal Graal Java methods (keeping platform ABI for exports/imports/`IsolateEnterStub__*`).
   - **Symbolize `in_r14 + disp` heap refs in decompiled C**: fold `P_ADD(entry_r14, disp)` (and shifted offsets) falling inside `[heap, heap + heap_size)` into `VF_RVA` constants in PIR, and print `gvm_string_at` literals (`"..."`) and `gvm_hub_at` labels (`hub_Foo`) directly in `emit.cpp`.

---

## 2. Remaining Work Package B — Track 4: ARM32 / Thumb-2 / ARM64 Support (Using Vendored VIXL)

**Key architectural decision**: ARM VIXL is **already vendored and linked into `peregrine_core`** (`third_party/vixl/`, `cmake/vixl.cmake`). Do **NOT** write custom ARM decoders/formatters from scratch; instead wrap VIXL strictly inside `src/arch/arm64.cpp` and `src/arch/arm32.cpp` behind a POD-only C-style header (`src/arch/arm64.h`, `src/arch/arm32.h`), so:
1. No VIXL headers leak into `src/analysis/*`, `src/ir/*`, or `src/decomp/*` (keeping build times fast and ODR clean).
2. Our future unified ISA engine (`pgisa`, see `docs/ISA_ENGINE_PLAN.md`) can later replace both Zydis and VIXL by touching only `src/arch/`.
3. Existing x86/x64 hot paths (`sizeof(Insn) == 16`, `sizeof(PirVal) == 16`, `x86_fast`, Zydis) remain **100% untouched**.

### Phase B.1 — Foundation, Enums, `arch_is_64` / `isa_is_native` Sweep & Binary Loaders
1. **Core Enums & Helpers (`src/fmt/image.h`, `src/fmt/vm/isa.cpp`, `src/arch/abi.{h,cpp}`)**:
   - `Arch`: add `ARCH_ARM32`, `ARCH_ARM64` + inline helpers `arch_is_x86`, `arch_is_arm`, `arch_is_64`, `image_ptr_size`.
   - `Isa`: insert `ISA_ARM32`, `ISA_THUMB`, `ISA_ARM64` right after `ISA_X64`, add `isa_is_x86`, `isa_is_arm`, `isa_is_native`, `isa_is_vm`, `isa_of_arch`.
   - **Sweep ~85 `arch == ARCH_X64` and `!isa_is_x86` sites** across `src/`:
     - Replace `!isa_is_x86(isa)` where it means "bytecode/VM" with `!isa_is_native(isa)` (`analysis.cpp:359`, `an_is_vm_code`, `decomp.cpp:232`, `discover.cpp:32,1111`, `listing.cpp`, `db.cpp:475`, `par.cpp:160`, `summary_view.cpp`, `changes_view.cpp`).
     - Replace `arch == ARCH_X64` where it means "64-bit pointer width" with `arch_is_64(arch)` / `image_ptr_size(img)` (`depth.cpp`, `eh_itanium.cpp`, `rtti.cpp`, `rtti_itanium.cpp`, `ld_cfi.cpp`, `api/cmds_{decomp,depth,diff}.cpp`, `app/{listing,stack_names,frame_ui}.cpp`, `db/lib_tables.cpp`, `fmt/il2cpp/*`, `analysis/{nativeaot,aot_program}.cpp`, `ir/vl.cpp`, etc.).
   - `Abi`: add `ABI_WIN64_ARM64`, `ABI_WIN32_ARM`, `ABI_AAPCS64`, `ABI_AAPCS32`, `ABI_DARWIN_ARM64`, `ABI_DARWIN_ARM32`, `ABI_UEFI_ARM64`, `ABI_UEFI_ARM32`; update `types/{archive,table,layout,parse,typelib}.cpp` and `load.cpp` (`arch_name`, `abi_name`).
   - `src/arch/arch.{h,cpp}`: thin native dispatch facade (`arch_decode`, `arch_format`, `arch_mnemonic_name`, `arch_mem_access`, `arch_imm_values`, `arch_is_nop_padding`, `arch_is_trap_padding`, `arch_max_insn_len`, `arch_insn_align`) with zero-overhead inline x86 fast path.
2. **Binary Loaders (`src/fmt/*`)**:
   - **PE (`pe.cpp`)**: `IMAGE_FILE_MACHINE_ARM64 (0xAA64)`, `ARM64EC (0xA641)` / `ARM64X (0xA64E)` (parse Load Config `CHPEMetadataPointer` `CodeMap` into `Image.isa_ranges`), `ARMNT (0x01C4)` (`ISA_THUMB`, strip bit 0 on entry/exports/TLS/CFG); relocs `THUMB_MOV32 (7)`, `ARM_MOV32 (5)`, `HIGHADJ (4)`; **8-byte** ARM64 & ARMNT `.pdata` packed (`flag 1/2`) & unpacked `.xdata` (`flag 0`) entries.
   - **ELF (`elf.cpp`, `elf_dyn.cpp`, `elf_rel.cpp`, `elf_internal.h`)**: `EM_AARCH64 (183)` & `EM_ARM (40)`; strip Thumb bit 0 from `STT_FUNC`/`IFUNC`/init_array/FDEs; parse ARM mapping symbols `$a`/`$t`/`$d`/`$x` into `Image.isa_ranges` + `Image.data_ranges` (filtering them from user symbols); parse `.ARM.exidx` (`SHT_ARM_EXIDX = 0x70000001`, 8-byte `prel31` entries) for ARM32 function starts; AArch64 & ARM32 dynamic relocs, object relocs (`ADRP`/`ADD`/`LDST`/`CALL26`/`JUMP26`/`GOT_PAGE`, `R_ARM_CALL`/`THM_CALL`/`MOVW`/`MOVT`/`PREL31`), PLT stub decoders, and `elf_find_main` `_start` recognizers.
   - **Mach-O (`macho.cpp`, `macho_fixups.cpp`, `macho_cache.cpp`, `macho_objc.cpp`)**: `CPU_TYPE_ARM64 (0x0100000C)`, `CPU_TYPE_ARM (12)`, fat slice selection (preserving existing x86_64 fat test behavior), `N_ARM_THUMB_DEF`, `ARM_THREAD_STATE64`/`ARM_THREAD_STATE`, ARM64E chained fixup pointer formats (`1, 7, 9, 10, 12`) + `BIND_OPCODE_THREADED`, `ARM64_RELOC_*` (`ADDEND`/`PAGE21`/`PAGEOFF12`/`GOT_LOAD_*`/`BRANCH26`) & `ARM_RELOC_*`, `__objc_stubs`, dyld shared cache slide info v3/v5.
   - **COFF / TE / Raw (`coff.cpp`, `te.cpp`, `raw.cpp`, `load.cpp`)**: accept `0xAA64`/`0x01C4`/`0xA641`, ARM64/ARMNT COFF relocs & 8-byte `.pdata`, ARM64/ARM32/Thumb prologues in `raw_guess_base`.
   - **Persistence, CLI & GUI**: add `Analysis.isa_runs` (`IsaRange*`, `isa_run_count`) + `an_cache.cpp` row & bump `CACHE_VERSION` (`7 -> 8`); CLI `--arch arm|arm32|thumb|arm64|aarch64`; GUI `load_ui.cpp` Architecture combo box (don't mask `& 3`!).

### Phase B.2 — VIXL POD Wrappers + ARM64 & ARM32/Thumb-2 Analysis
1. **`src/arch/arm64.{h,cpp}` (wrapping `vixl::aarch64`)**:
   - Define compact POD `Arm64Op` (`u16`, fits in `Insn.mnemonic`) and `Arm64Insn` (stack-allocated ~96 B: `op`, `cond`, `setflags`, `size`, up to 5 `Arm64Operand`s with register class X/W/SP/V/B/H/S/D/Q/Sys, imm, shift/extend, mem pre/post/index, target).
   - Inside `arm64.cpp`, subclass `vixl::aarch64::DecoderVisitor` (or decode directly via `vixl::aarch64::Instruction` accessors) for `arm64_decode` (`Insn.flow`: `B` -> `JMP`, `BL` -> `CALL`, `B.cond`/`CBZ`/`CBNZ`/`TBZ`/`TBNZ` -> `JCC`, `RET`/`RETAA`/`RETAB`/`ERET` -> `RET`, `BR*` -> `JMP_IND`, `BLR*` -> `CALL_IND`, `BRK`/`HLT`/`UDF` -> `TRAP`, `ADR`/`ADRP`/`LDR literal` -> `target`) and `arm64_decode_full` (`Arm64Insn` for `arm64_code.cpp` & `arm64_lift.cpp`).
   - Use `vixl::aarch64::Disassembler` (with symbolizer post-pass or custom visitor) for `arm64_format` and `ISA_REGISTER(s_isa_arm64)` (`VmTokBuf` colored tokens).
2. **`src/arch/arm32.{h,cpp}` (wrapping `vixl::aarch32`)**:
   - Define compact POD `Arm32Op` (`u16`) and `Arm32Insn` (including `cond` predicate, `setflags`, `thumb`, `it_state`, register list mask for `LDM`/`STM`/`PUSH`/`POP`).
   - Inside `arm32.cpp`, wrap `vixl::aarch32::Disassembler` (`DecodeA32` / `DecodeT32` with `ITBlock` state) for `arm32_decode`, `thumb_decode`, `arm32_decode_full`, and `ISA_REGISTER` for BOTH `ISA_ARM32` and `ISA_THUMB`.
   - Enforce ARM32 PC-rel rules (`PC = va + 8` in ARM; `PC = (va + 4) & ~3` for Thumb literal/`ADR`/`TBB`/`TBH`, `va + 4` for Thumb branches), predicated returns (only unconditional `AL` `BX lr` / `POP {..., pc}` ends a block!), `TBB`/`TBH` -> `FLOW_JMP_TABLE`, and `BLX imm` mode-switch flag.
3. **PC-Relative Address Resolution (`src/analysis/arm_pcrel.cpp` — NEW)**:
   - Called right where `resolve_pic(b)` runs in `cfg.cpp`.
   - Per-block linear tracker resolving:
     - ARM64 `ADRP Xd, page` + `ADD`/`LDR`/`STR` `[Xd, #lo12]` -> writes resolved target RVA on the consumer and clears raw page target on `ADRP`; propagates GOT slot through `LDR X16, [X16, #off]; BR/BLR X16` onto `BR`/`BLR` (enabling PLT/Mach-O thunk recognition!).
     - ARM32 `MOVW`+`MOVT` (+ optional `ADD Rd, pc`) and literal-pool `LDR Rd, [pc, #imm]` (+ optional `ADD Rd, pc`).
4. **Analysis Pipeline Passes (`src/analysis/*`, `search/`, `diff/`, `sig/`, `export/`)**:
   - **Discovery & Mode Propagation (`discover.cpp`, `cfg.cpp`, `gaps.cpp`, `overlaps.cpp`)**: `an_isa_at(a, rva)` over `a->isa_runs`; parallel `Builder::work_isa` for ARM32/Thumb interworking (`BLX imm`, Thumb bit 0) & ARM64EC; enable `predecode()` for ARM64/ARM32; skip misaligned overlaps on fixed-width ARM64; ARM64/ARM32/Thumb prologues in `gaps.cpp`.
   - **Switches (`switch.cpp`)**: ARM64 `CMP + B.HI + ADR/ADRP + LDRB/H/SW + ADD + BR` (GCC/Clang/MSVC ARM64), Thumb-2 `TBB`/`TBH` (`(rva + 4) + 2 * entry`) & `ADR + LDR.W pc`, ARM32 `ADDLS`/`LDRLS pc, pc, Rn, LSL #2`. Mark jump tables `BF_DATA`.
   - **Xrefs / Immrefs / Crypto**: `xrefs.cpp` `code_xref_kind` for ARM (`ADR`/`ADRP`/`ADD`=`OFFSET`, `STR*`/`STP`=`WRITE`, `LDR*`/`LDP`=`READ`); skip x86 `immrefs.cpp` for ARM; `crypto.cpp` via `arch_imm_values`.
   - **Frames, EH, RTTI, ObjC, Syscalls, Entry**:
     - `frames.cpp`: ARM64/ARMNT `.xdata`/packed unwind parser, Mach-O ARM64 compact unwind, forward SP/FP (`X29`/`R11`/`R7`) CFG slot tracker (`offset < 0` locals, `offset >= 0` incoming stack args).
     - `eh.cpp` / `eh_itanium.cpp`: PE ARM64 `.xdata` `X == 1` handler (`__C_specific_handler`/FH3/FH4); Itanium EH works automatically once `addr_size = arch_is_64 ? 8 : 4`.
     - `rtti.cpp` / `rtti_itanium.cpp`: enable for `ARCH_ARM64`/`ARCH_ARM32` (MSVC ARM64 uses the exact same RVA-based `sig == 1` COL as x64).
     - `objc.cpp`: ARM64 `X1` selector tracking via `ADRP+LDR` to `__objc_selrefs` and `__objc_stubs`.
     - `syscalls.cpp`: add `SCK_SVC`, `syscalls_linux_arm64.inc` (`X8`), `syscalls_linux_arm32.inc` (`R7`), Darwin ARM64 (`X16`, `svc #0x80`), Windows ARM64 (`svc #imm16`).
     - `entry_main.cpp`: ARM64 PE CRT + ARM64/ARM32 ELF `_start`.
   - **Search / Diff / Sigs / BinExport / Listing**: `search/insn.cpp` scalar extraction, `diff/insn.cpp` ARM masking/fuzzy hashing, `sig/sig_make.cpp` ARM reloc wildcarding, `export/binexport.cpp` `"AArch64"`/`"ARM"`, `app/listing.cpp` colored `isa_format_text` + `stack_names.cpp` `[sp, #imm]`/`[x29, #imm]`/`[r11, #imm]`.

### Phase B.3 — ARM64 & ARM32 PIR Lifters & Decompiler
1. **Arch-Neutral PIR & ABI Expansion**:
   - `src/arch/abi.{h,cpp}` & `src/decomp/decomp.h`:
     - Expand `CallConvDesc::int_args[8]`, `FuncSummary::int_width[8]`, `arg_extent[8]`; add `sp_reg`, `fp_reg`, `lr_reg`, `indirect_ret_reg` (`X8`), and `stack_arg_offset = 0` for ARM (return address is in `LR`, not pushed at `[sp+0]`).
     - Add `ACC_AAPCS64`, `ACC_WIN64_ARM64`, `ACC_DARWIN_ARM64`, `ACC_AAPCS32`, `ACC_WIN32_ARM`.
     - Add `Arch`-scoped register layout: ARM64 `0..30 = X0..X30`, `31..62 = V0..V31`, `63 = SP`; ARM32 `0..15 = R0..R15`, `16..47 = D0..D31/S0..S31`.
     - Replace bit-63 `PIR_BLK_CALL` packing on `PirFunc::blk_wmask` with `struct PirBlkMask { u64 regs; u8 has_call; };` (eliminating bit-63 collisions permanently; update `trace.cpp` `static_assert` and memo serialization accordingly!).
     - Update `abi_reg_name(Arch, u8 reg, u8 size)` and `pir.cpp:reg_size(f, reg)` (`PR_COUNT = 80`).
2. **ARM64 Lifter & Code Cache (`src/ir/arm64_code.{h,cpp}`, `src/ir/arm64_lift.cpp`)**:
   - Mirror `x86_code.*` + `lift.cpp` cleanly (zero ARM clutter inside `x86_code.cpp`/`lift.cpp`!):
     - `Arm64Track`: SP delta, `X29` FP relative to entry SP, `ADRP` page bases, `CodeSaves` for `STP`/`STR` callee-saved spills (`X19..X30`, `D8..D15`) and `X30` LR save/restore.
     - `arm64_lift.cpp`: `W` writes zero-extend to 64-bit `X`; `XZR`/`WZR` -> const `0` / discard; shifted/extended operands; `UBFM`/`SBFM`/`BFM` bitfields -> `P_ZEXT`/`P_SEXT`/`P_SHR`/`P_SAR`/`P_AND`/`P_OR`; `CSEL`/`CSINC`/`CSINV`/`CSNEG`/`CSET`/`CCMP` -> `P_SELECT`; `CBZ`/`CBNZ`/`TBZ`/`TBNZ` -> `P_CBRANCH`; `SUBS`/`CMP` sets `FK_SUB` with ARM carry polarity (`CS/HS -> CC_AE`, `CC/LO -> CC_B`, `HI -> CC_A`, `LS -> CC_BE`; handle `SBC` inverted carry via `FK_ARM_SBC` or negated carry); `LDR`/`STR`/`LDP`/`STP` + pre/post-index writeback; LSE atomics -> `_Interlocked*`/`__atomic_*`; `MUL`/`MADD`/`MSUB`/`SMULH`/`UMULH`/`SDIV`/`UDIV`; scalar FP `FADD..FCVTZS` -> PIR `P_F*`; NEON fallback -> `P_INTRIN`; `PACIASP`/`AUTIASP`/`BTI`/`XPACI` -> `P_NOP`; calls via `f->cc` (`X0..X7`, `V0..V7`, `[sp+0..]`, `X8` sret, `X0`/`X1`/`V0` outputs).
3. **ARM32 / Thumb-2 Lifter & Code Cache (`src/ir/arm32_code.{h,cpp}`, `src/ir/arm32_lift.cpp`)**:
   - Decode per-block ISA (`an_isa_at`), track `SP`, `FP` (`R11`/`R7`), `IT` predicates, `MOVW`/`MOVT`, and literal pool `LDR Rd, [pc, #imm]` -> `pir_const`.
   - Lift predicated ALU/moves as `P_SELECT(P_COND(cond, flags), new_val, old_val)` and predicated stores/calls/returns as mini-diamonds; `PUSH`/`POP`/`STM`/`LDM` (incl. `POP {..., pc}` -> `P_RET`); `TBB`/`TBH` -> `P_SWITCH`; `BL`/`BLX` -> `P_CALL` (`ACC_AAPCS32`/`ACC_WIN32_ARM`).
4. **Decompiler Integration & Debug Info**:
   - Dispatch `pir_lift` (`ir/lift.cpp`) and `decomp/calls.cpp` (`arm64_summarize` / `arm32_summarize`) on `arch_is_arm`.
   - Guard x86-specific `AR_CX`/`AR_DX` fallbacks in `emit.cpp` (L1131, L1337) & `opt.cpp` (L2076) with `arch_is_x86(f->arch)`; generalize `callargs.cpp` from 6 -> `cc->int_arg_count` (up to 8) and `AR_SP` -> `f->cc->sp_reg`; use `f->cc->stack_arg_offset` in `emit.cpp`.
   - Add AArch64 (`0..30`, `31=SP`, `64..95=V0..V31`) & ARM32 (`0..15`, `64..95=S`, `256..287=D`) DWARF register maps (`src/dbg/dwarf/`) and arch-dispatched CodeView PDB register maps (`src/dbg/pdb/pdb_regs.cpp` — CodeView register IDs overlap across machines!).

### Phase B.4 — Cross-Compiled Fixtures & Verification (`tests/fixtures/arm.cmake`, `tests/test_arm*.cpp`)
All cross-targets work out of the box with the installed LLVM 23.1.5 (`clang`, `clang-cl`, `ld.lld`, `ld64.lld`, `lld-link`, `llvm-lipo`, `llvm-nm`, `llvm-pdbutil`, `llvm-objdump`) — freestanding, zero external SDKs needed:
- **ARM64 ELF**: static, PIE, stripped, shared lib + PLT/GOT, C++ RTTI/EH, DWARF, `.o` (`clang --target=aarch64-linux-gnu -ffreestanding -O2`).
- **ARM32 / Thumb-2 / Interworking ELF**: pure `-marm`, pure `-mthumb` (TBB/TBH switches, IT blocks), and mixed ARM+Thumb interworking (`BLX` + `$a`/`$t`/`$d` mapping symbols) (`clang --target=armv7a-linux-gnueabihf`).
- **ARM64 & ARMNT PE + PDB**: freestanding `/NODEFAULTLIB /ENTRY:_start /DEBUG` (`clang-cl --target=aarch64-pc-windows-msvc` and `--target=thumbv7a-pc-windows-msvc` + `lld-link /MACHINE:ARM64` / `/MACHINE:ARM`), verifying packed & unpacked `.pdata`/`.xdata` + PDB symbols.
- **ARM64 Mach-O**: regular, `-fixup_chains`, stripped, dylib, ObjC (`__objc_stubs`), universal `x86_64+arm64` fat binary (`llvm-lipo`).
- **Verification gates**:
  1. Function discovery accuracy >= 99% vs `llvm-nm` / `llvm-pdbutil`.
  2. Disassembly formatting verified against `llvm-objdump -d` + random/fuzz instruction words (zero crashes/hangs).
  3. Decompilation of arithmetic, loops, switches, structs, FP, calls, and varargs into clean C (`tests/test_arm_decomp.cpp`).
  4. Zero regressions on the full x86/x64/managed test suite + `test_odr` + `test_fuzz`.

---

## 3. Remaining Work Package C — Future Unified ISA Engine (`pgisa`)

Fully specified in [docs/ISA_ENGINE_PLAN.md](ISA_ENGINE_PLAN.md): a 5-phase plan to build our own C-style, zero-allocation, table-driven `pgisa` encoder+decoder library (`src/isa/`) covering **x86-16 / x86-32 / x86-64 / ARM32 / Thumb-2 / ARM64**, then drop-in replace **both Zydis and VIXL** (and `src/arch/asm.cpp`) via `src/arch/` adapters with differential verification against Zydis, VIXL, and `llvm-objdump`/`llvm-mc`.

---

## 4. Recommended Wave Schedule for Claude

| Wave | Scope | Status | Gate |
|---|---|---|---|
| **Wave 3** | **Track 3 — Managed T4 + Group B** | **DONE (`eee11d8`)** | All `test_sem_*`, `test_vl_*`, `test_il2cpp`, `test_aot`, `test_wasm`, `test_wasm_ext`, `test_groupb_ext`, `test_fuzz` 100% pass |
| **Wave 4A** | **Track 4 Phase B.1 — ARM Foundation & Loaders** | **DONE (`9822b37`)** | Full x86/managed suite + `test_arm_loaders` 100% pass |
| **Wave 4B** | **Track 4 Phase B.2 — VIXL Wrappers & ARM Analysis** | **DONE (`fcaf8f3`)** | ARM64 & ARM32/Thumb-2 accuracy >= 99% vs `llvm-nm`/`llvm-pdbutil`; disasm & 30K fuzz 100% pass |
| **Wave 4C** | **Track 4 Phase B.3 + B.4 — ARM PIR Lifters & Decompiler** | **DONE** | Full test suite (release + debug, 0 warnings, 611/611 tests, 1,314,872 checks, 0 failed) + `test_arm_decomp` 100% pass |
| **Future** | **Work Package C — `pgisa`** | **Deferred (out of scope)** | Follow [docs/ISA_ENGINE_PLAN.md](ISA_ENGINE_PLAN.md) Phases 1–5 |
