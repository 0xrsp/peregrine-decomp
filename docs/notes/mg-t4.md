# mg-t4: T4 for group A — bytecode CFG, PIR front ends, object-model ops (MANAGED.md §2.8, §4 "Later")

Agent notes (2026-12-01 overnight run) for the integrator. Built on `int/managed` (the M13 foundations + the format
agents). Done in the order asked, each step committed with tests: (1) CFG / graph view for bytecode, (2) wasm → PIR →
C, (3) object-model PIR ops + CIL lifter, (4) Dalvik, then JVM lifters. All four are in.

## 1. What was built

### 1.1 Bytecode CFG / graph view

- Blocks / edges for every bytecode ISA already came from `analysis/vm_pass.cpp` (decoder flow, switch targets, EH
  boundaries as block leaders). What was missing: exception handlers were disconnected nodes.
- `graph/callgraph.cpp flowgraph_build`: for bytecode functions, one `EDGE_EH` edge per exception clause from the block
  holding `try_start` to the handler (and to the filter), plus a `FlowEh` region list on `FlowGraph` (try range, first /
  last try block, handler / filter block, kind, caught type). `EDGE_EH` is a new `EdgeKind` value that only exists in
  `FlowGraph` (never in `Analysis.edges`, so no analysis-cache change).
- `cfg` command: `eh` edge kind, dashed gray DOT edges, one `eh <kind> <try range> blocks a..b -> handler h[, filter f]
  <type>` line per clause (JSON list `eh`). GUI graph view: EH edges drawn gray.
- Works for CIL, JVM, Dalvik, Wasm (legacy `try` / `try_table` clauses) and pyc (exception table, 3.11+).

### 1.2 Decompiler pipeline for bytecode (`src/ir/vl*.cpp`, `src/decomp/vl_decomp.cpp`; prefix `Vl` / `vl_` / `vb_`)

- `ir/vl.h` / `vl.cpp`: registry (`VL_LIFTER_REGISTER`, one row per ISA: `lift`, `proto`, `post_ssa`, `proto_first`),
  dispatch (`vl_lift`, `vl_proto`, `vl_proto_first`), the calling-convention row for bytecode (`vl_cc`: no registers,
  no stack), builder helpers shared by the front ends (`VlBuild`, `vb_*`: place ops, temporaries, location reads /
  writes, exact calls with `P_CALLOUT` results, intrinsics, terminators, `vb_switch` with an explicit default).
- `decomp/vl_decomp.cpp`: `decomp_function` sends bytecode functions here: lift → SSA → `pir_optimize` → idioms →
  folds → emitter. No native call / return recovery (`pir_prune_calls`, `pir_fix_returns`, `pir_join_call_outputs`,
  `pir_vsa`, escape re-lifting): arguments and returns are exact.
- PIR additions (`ir/pir.h`): `LS_VAR` (bytecode variable: local / argument / register / stack slot, `off` = index);
  `ValFlags` `VF_RVA` (constant is an image VA to name), `VF_MEM` (wasm linear-memory address), `VF_FLOAT` (typed
  float value), `VF_NULL` (managed null); `PirIndirect.has_dflt / dflt` (explicit switch default); `PirBlock.neh`
  (trailing exception successors); `PirFunc.vm` → `PirVmInfo` (parameter count, variable names / types, memory bias,
  ISA, managed flag, escaped-variable stride, `insn_name` callback naming an object op's member / owner / type / value
  type by re-decoding its instruction).
- Object-model ops: `P_MCALL`, `P_NEW`, `P_FLOAD`, `P_FSTORE`, `P_ALOAD`, `P_ASTORE`, `P_ALEN`, `P_CAST`, `P_INSTOF`,
  `P_BOX`, `P_UNBOX`, `P_THROW`, `P_MONITOR` (semantics in `pir.h`). Member / type identity is a `VF_RVA` constant
  operand (method code, import slot, `.meta` slot) or a unique constant when the member has no address, so CSE never
  merges accesses of different members; names come from `PirVmInfo.insn_name`. Calls keep the `P_CALL` shape
  (s0 target, s1 memory, args; result via `P_CALLOUT`); `pir_is_call()` covers the three call kinds wherever the
  emitter / optimizer treated `P_CALL` specially.

### 1.3 Front ends

| ISA | File | Model |
|---|---|---|
| Wasm | `vl_wasm.cpp` | Validation-style linear pass (operand + control stacks); locals → `LS_VAR` (declared ones zeroed); values carried to labels through `LS_VAR` slots per (depth, type); linear memory = `LS_MEM` chain with raw addresses, decoder-flagged data addresses `VF_MEM`; globals = loads / stores of their `.globals` / `.extern` slots; calls from the type section; `call_indirect` through `__table_get(t, i)`; `br_table` = switch with its own default; bulk memory → `memmove` / `memset`; atomics; multi-memory `__memory_load(mem, a)`; SIMD as intrinsics named after the instruction (`i32x4.add(a, b)`, `v128_t`), operand types from the name; **shadow stack**: the `__stack_pointer` global is tracked as a frame offset (prologue / epilogue adjustments vanish), frame pointers set once at function level become frame offsets, and frame slots whose address never escapes become `LS_STACK` variables (clang `-O0` output reads like the source) |
| CIL | `vl_cil.cpp` | Blocks lifted in worklist order (entry, then handlers with the exception object); stack across blocks through `LS_VAR` slots per (depth, kind); args / locals `LS_VAR` (names: `this`, Param rows, portable-PDB locals; types: C spellings for primitives, short managed names for classes / generics / arrays); `ldloca` / `ldarga` variables → escaped frame slots (memory at `-16 (k + 1)`), so `&v` / `out` arguments keep their meaning; every opcode handled; `Monitor.Enter / Exit` → `P_MONITOR`; exception edges try → handler and `endfinally` → the try's `leave` targets; generic parameters by name (`T`, `TOut`, `TChar`: GenericParam rows of the method / its type) |
| Dalvik | `vl_dalvik.cpp` | Registers → `LS_VAR` per (register, width); parameters (the last `ins` registers) copied in at entry; per-register kind (int / long / float / double / ref) along the worklist for float typing and `null`; `new-instance` + `invoke-direct <init>` → `new T(args)`; `filled-new-array` → new + stores; `packed-switch` → switch on `v - first_key`; `sparse-switch` → compare chain in synthetic blocks (the emitter's compare-tree pass turns it back into a switch); `invoke-super` → `super.m()`; names / types from the debug info |
| JVM | `vl_jvm.cpp` | Like CIL for the operand stack (category-2 values are one entry: `pop2` / `dup2` / `dup_x2` / `dup2_x*` look at the kinds), local slots like Dalvik registers; `new` + `dup` + `invokespecial <init>` → `new T(args)`; `tableswitch` → switch on `v - low`, `lookupswitch` → compare chain; `invokedynamic` → `__concat(...)` / `__lambda(impl, captured...)` (the implementation method named, the functional interface as the type) / `__type_switch(...)` / `__record_method(...)` / `__indy(...)` by bootstrap; names / types from the LocalVariableTable; `any` handlers print as `catch (Throwable ...)` |

### 1.4 Emitter (`decomp/emit.cpp`, everything guarded by `f->vm`)

- Bytecode parameters / variable names / declared types; address naming only for flagged constants (`const_va`);
  imports named without `__imp_` (wasm: without the `env.` module); managed strings without `L`; `null`.
- Managed syntax: `obj.M(a)`, `Type.M(a)`, `super.M(a)`, `new T(a)`, `new T[n]`; accessors as properties / indexers /
  events (`obj.X`, `obj.X = v`, `obj[i]`, `obj.E += h`, by name + argument count under `DFO_COMPOUND`); value-type
  receivers through their address print as the value (`l1.ToString("F2")`, `l3.Buffer.FixedElementField`); fields
  `obj.f` / `Type.f`; arrays `a[i]` / `a.Length`; `(T)x`, `x as T` (CIL), `x instanceof T` (Java), `(object)x`,
  `throw x;` / `throw;`, `__monitor_enter(x)`; temporaries typed by what their instruction produces (`VIN_VTYPE`).
- Bytecode try regions (`TRY_VM`): `try { } catch (T v) { } catch (A | B) { } catch when (cond) { } finally { }
  fault { }`; a handler = the blocks its entry dominates, gathered right after the guarded blocks in the structuring
  order; clauses of one range share a try; split ranges with the same handlers are one region (`xlo/xhi` pieces);
  the caught exception is the catch variable (`catch (Exception e)`, `ex` when used inline); one-block filters print
  as `catch when (cond)`; switch default omitted when it leaves the switch.

## 2. File map

| File | What |
|---|---|
| `src/ir/vl.h`, `src/ir/vl.cpp` | Front-end registry / dispatch, `vl_cc`, `vb_*` builder helpers, `vl_fix_switches`, `vl_block_at` |
| `src/ir/vl_wasm.cpp`, `vl_cil.cpp`, `vl_dalvik.cpp`, `vl_jvm.cpp` | The four front ends + their prototypes + `insn_name` callbacks |
| `src/decomp/vl_decomp.cpp` | Bytecode pipeline (`decomp_function_vm`) |
| `src/ir/pir.h/.cpp`, `print.cpp`, `opt.cpp` | `LS_VAR`, `VF_*`, `PirVmInfo`, object-model ops (names, side effects, CSE), `PirBlock.neh`, IL text |
| `src/decomp/emit.cpp` | Bytecode variables / names / constants, object-model expressions + statements, managed calls, `TRY_VM` regions |
| `src/decomp/calls.cpp`, `decomp.cpp`, `internal.h` | Prototype fallback / precedence (`vl_proto`, `proto_first`), dispatch, `decomp_il_text`, summaries skip bytecode |
| `src/graph/callgraph.h/.cpp`, `src/api/cmds_graph.cpp`, `src/app/graph_view.cpp`, `src/analysis/analysis.h` | EH edges / regions in the flow graph |
| `src/api/cmds_decomp.cpp` | `decompile` prints the front end's reason when it fails |
| `tests/test_vl.h`, `test_vl_cfg.cpp`, `test_vl_wasm.cpp`, `test_vl_cil.cpp`, `test_vl_dalvik.cpp`, `test_vl_jvm.cpp` | Tests + 5 fuzz targets (`wasm decompile`, `wasm decompile (SIMD)`, `CIL decompile`, `Dalvik decompile`, `JVM decompile`) |
| `tests/test_vl_corpus.cpp` | Sampled decompilation of large corpus modules (skipped without `%PEREGRINE_CORPUS%`) |

Shared files touched (small, local edits): `analysis/analysis.h` (one enum value), `ir/pir.h` (enum values, fields,
`PirVmInfo`), `ir/pir.cpp`, `ir/print.cpp`, `ir/opt.cpp` (2 lines), `decomp/emit.cpp` (the bulk, all `f->vm` paths),
`decomp/calls.cpp`, `decomp/decomp.cpp`, `decomp/internal.h`, `graph/callgraph.*`, `api/cmds_graph.cpp`,
`api/cmds_decomp.cpp`, `app/graph_view.cpp`. No analysis-table change (no `an_cache` row needed).

## 3. How to use / extend

- CLI: `cfg <file> <func> [--insns] [--format dot|json]`, `decompile <file> <func> [--il lifted|ssa|final]`. The GUI
  graph and decompiler panels use the same code (nothing GUI-specific was needed besides the EH edge color).
- New VM front end: one file with a `VlLifterDesc` row (`VL_LIFTER_REGISTER`); PIR blocks 1:1 with the function's
  analysis blocks (extra synthetic blocks after them with `PB_SYNTH`), `vb_*` helpers, `f->vm` (`PirVmInfo`) and
  `f->ret_kind / ret_size` set; object-model ops as in `vl_cil.cpp`; exception edges counted in `PirBlock.neh`; an
  `insn_name` callback for member / type names.
- New object-model op: kind after `P_RET` in `PirKind` (+ name in `pir.cpp`, side effects, `cse_pure`), emitter:
  `vm_obj_expr` / `vm_obj_statement`, `inlinable_kind`, `stmt_visible`, `tree_op` (memory reads).

## 4. Decisions (with reasons)

1. **Open question 6 (MANAGED.md §6): C-like output** with managed member syntax — keeps DESIGN.md "C output only",
   no second printer; primitives in C spelling (`int`, `__int64`, `wchar_t`, `bool`, `signed char`), classes by short
   name (`Dictionary<string, int>`, `ByteArrayInputStream`), `string` / `object` lower case for .NET; instance methods
   show `this` as the first parameter; JVM / Dalvik names keep `$` (`MainActivity$0`).
2. **Blocks = analysis blocks** for every front end, so the listing / graph / decompiler line maps agree and the
   emitter's EH-region test (`in_try`) can use analysis block extents.
3. **Stack values across blocks through `LS_VAR` slots per (depth, type / kind)**: SSA builds the phis, no special
   join handling in the front ends; values inside a block stay temporaries.
4. **Wasm linear memory keeps raw linear addresses** in PIR; only decoder-flagged data addresses are named
   (`VF_MEM`). Constant-address loads are never folded from the image for bytecode (`readonly_addr` refuses).
5. **Address naming in bytecode only for flagged constants** (`const_va`): wasm / class / dex images start at 0, so a
   plain `3` would otherwise print as the symbol at Rva 3.
6. **Globals are memory** (loads / stores of their slots), not locations: calls may change them.
7. **Object identity as a `VF_RVA` constant operand** instead of a token in `aux` (`aux2` is 16 bits) — CSE / copy
   folding never merge accesses of different members; names from re-decoding the instruction (no storage).
8. **Calls stay `P_CALL`-shaped** (`P_MCALL` / `P_NEW` share operands and `P_CALLOUT` results); `newarr` / `new-array`
   are `P_NEW` with `VNEW_ARRAY`; Dalvik `new-instance` / JVM `new` are a pure `__alloc(T)` that the `<init>` call
   replaces by `P_NEW` (unused allocations vanish).
9. **Exception edges** (`PirBlock.neh`) from the try's first block to each handler (and CIL `endfinally` → `leave`
   targets): SSA keeps handler code alive and sees `finally` effects at the continuation; the structurer ignores them
   for flow (`succ_live`) but uses them for the block order. Approximation: a handler sees variable values as of the
   try's first block (no edges from every instruction of the try).
10. **CIL `ldloca` / `ldarga` variables become memory** (escaped frame slots, named / typed like the variable) — `out`
    / `ref` arguments and value-type method calls stay correct; the zero init of those is not printed.
11. **Managed metadata wins over prototype callbacks** (`proto_first` for CIL / Dalvik / JVM; type libraries match C
    names), wasm keeps DWARF / user prototypes first (better names and pointer types). Dalvik / JVM imports give only
    their return type (the call's own argument list is exact).
12. **`System.Threading.Monitor::Enter / Exit` → `P_MONITOR`**; Dalvik / JVM `monitor-enter / exit` too. `lock` /
    `synchronized` statements are not reconstructed.
13. **Accessor syntax** (`get_X` / `set_X` / `add_X` / `remove_X` / `Item`) by name and argument count, under
    `DFO_COMPOUND` (turned off with the other readability folds).
14. **Wasm exception handlers are not lifted** (legacy `catch` arms / `try_table` labels have no PIR edges; a warning
    says how many); wasm GC (0xFB) functions fail with "unsupported instruction".
15. **Dalvik registers are typed lightly** (kinds along the worklist), no full type inference: `const/4 v0, 0` used as
    an object prints `0` unless a comparison sees a known reference.
16. **sparse-switch / lookupswitch become compare chains** in synthetic blocks instead of a new switch op with case
    values: the emitter's existing compare-tree pass prints them as `switch` with the real case values.
17. **JVM `jsr` / `ret`** (pre-Java-6 `finally` subroutines) fail with a warning — javac 6+ never emits them.
18. **Wasm shadow stack as frame offsets**: `__stack_pointer` (by name) reads / writes are tracked while the value is a
    known offset (no stores printed); a local is a frame pointer only when set exactly once at function level (that
    set dominates every later instruction). Frame slots become variables only when no frame address escapes anywhere
    in the function (an escaping array's extent is unknown) — otherwise they stay named memory (`var_10`, `&var_10`).
19. **CIL arguments whose address is taken** are copied into their frame slot at entry and named `<name>_local` there
    (the parameter keeps its name in the header).
20. **Generic parameter names** use a thread-local context (the method being lifted / named): decompilations may run
    on several threads; a callee's own `!!N` in a value type is printed with the caller's context (approximation).

## 5. Measured (2026-12-01, release build, shared machine with ~15 agents)

- Wasm: every function of the wasm fixtures decompiles (`wasm_basic_o0/o2/g/64/stripped`, `wasm_tail_mv_o2`,
  `wasm_atomics_o2`, all `.wat` fixtures; SIMD fixtures since the SIMD step, see §6).
- Semantic check (scratch harness, not in the tree): the decompiled `fib` and `sum_matrix` of `wasm_basic_o2.wasm`
  compiled natively with clang and compared with the original C on 28 + 1 764 inputs: identical.
- CIL: every method of `dotnet_cs_basic(.exe|_debug.exe)` and `dotnet_il_opcodes(64).dll` decompiles (58 + 58 + 14 +
  14). Dalvik: every method of the 6 dex fixtures (136 / 134 / 134 / 131 / 43 / 92). JVM: every method of the JDK 8 /
  17 / 21 / 25 class fixtures and `app.jar`.
- Semantic check repeated after the shadow-stack work: `fib` / `sum_matrix` of `wasm_basic_o0.wasm` (now plain C
  without memory accesses), `wasm_basic_g.wasm` and `wasm_basic_o2.wasm`: identical on all inputs.
- Corpus (`tests/test_vl_corpus.cpp`, `%PEREGRINE_CORPUS%`, every n-th method): `perf/System.Private.CoreLib.dll`
  5 727 / 5 727 decompiled in 224 ms (slowest 1.7 ms, `System.Number::NumberToStringFormat`);
  `android/d8-dex/classes.dex` 4 425 / 4 425 in 174 ms (slowest 2.6 ms); `perf/rt.jar` 6 728 / 6 731 in 369 ms
  (slowest 2.8 ms; the 3 failures are `jsr` / `ret` methods of RMI stubs compiled by an old javac).
- `peregrine-tests` (release): 461 273 checks, 0 failed (dev baseline of this worktree: 460 730 before the work);
  debug build warning-free and the new tests pass there too; `--fuzz 600 99`, `--fuzz 500 31337`, `--fuzz 400 4711`
  (all targets incl. the five new decompile targets): 0 crashes. One crash found by the quick fuzz during the work (an
  unchecked MethodDef rid from a mutated token in the CIL name callback) was fixed.

## 6. Known gaps / left

- Wasm: exception handlers; `call_indirect` targets not resolved; frames with an escaping address stay memory
  (`var_10`); SIMD is intrinsic calls only (no folding); `__stack_pointer` is found by name only (stripped modules:
  the first mutable i32 global is not assumed).
- CIL: generic instantiations of called members are not substituted (`List<T>` of the callee's declaration); `lock` / `using`
  / `foreach` not reconstructed (shown as their try / finally); filters spanning several blocks print below
  `catch when (/* filter below */)`; `stobj` / `cpobj` / `initobj` / value-type `ldobj` are intrinsics.
- Dalvik / JVM: string concatenation stays an intrinsic (`__concat(a, b)`: the recipe constants are not shown), lambdas
  are `__lambda(impl, captured)` rather than `() -> ...`; javac / d8 idioms
  (duplicated `finally`, string / enum switches, synthetic accessors, try-with-resources) are not folded back;
  `synchronized` regions whose ranges start mid-block print as code with `// try {` markers; `StackMapTable` and
  Kotlin metadata are not used for types.
- EH approximation: handler values as of the try's first block (decision 9).
- Group B runtime idioms (IL2CPP / NativeAOT / GraalVM helpers in the native decompiler) were not started.
