# mg-t4: T4 for group A — bytecode CFG, PIR front ends, object-model ops (MANAGED.md §2.8, §4 "Later")

Agent notes (2026-12-01 overnight run) for the integrator. Built on `int/managed` (the M13 foundations + the format
agents). Order as asked: (1) CFG / graph view for bytecode, (2) wasm → PIR → C, (3) object-model PIR ops + CIL lifter,
(4) Dalvik / JVM (see "Status" for how far 4 got).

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

### 1.2 PIR front ends (`src/ir/vl*.cpp`, prefix `Vl` / `vl_` / `vb_`)

- `ir/vl.h` / `vl.cpp`: registry (`VL_LIFTER_REGISTER`, one row per ISA: `lift`, `proto`, `post_ssa`, `proto_first`),
  dispatch (`vl_lift`, `vl_proto`), the calling-convention row for bytecode (`vl_cc`: no registers, no stack), and
  builder helpers shared by the front ends (`VlBuild`, `vb_*`: place ops, temporaries, location reads / writes, exact
  calls with `P_CALLOUT` results, intrinsics, terminators, `vb_switch` with an explicit default).
- `decomp/vl_decomp.cpp`: `decomp_function` sends bytecode functions here: lift → SSA → `pir_optimize` → idioms → folds
  → emitter. No native call / return recovery (`pir_prune_calls`, `pir_fix_returns`, `pir_join_call_outputs`,
  `pir_vsa`, escape re-lifting): arguments and returns are exact.
- PIR additions (`ir/pir.h`): `LS_VAR` (bytecode variable: local / argument / stack slot, `off` = index);
  `ValFlags` `VF_RVA` (constant is an image VA to name), `VF_MEM` (wasm linear-memory address), `VF_FLOAT` (typed float
  value), `VF_NULL` (managed null); `PirIndirect.has_dflt / dflt` (explicit switch default); `PirBlock.neh` (trailing
  exception successors); `PirFunc.vm` → `PirVmInfo` (parameter count, variable names / types, memory bias, ISA,
  managed flag, escaped-variable stride, `insn_name` callback that names an object op's member / owner / type / value
  type by re-decoding its instruction).
- **Wasm** (`vl_wasm.cpp`): one linear pass in analysis-block order with the validation algorithm's operand and
  control stacks; locals → `LS_VAR` (declared locals zeroed at entry), values a branch carries to a label → `LS_VAR`
  slots per (depth, type) written before the branch and read at the label (SSA makes the phis); linear memory =
  `LS_MEM` chain with raw linear addresses, decoder-flagged data addresses as `VF_MEM` constants (named through the
  `.memory` segment: strings, `data_10754[a1]`), globals = loads / stores of their `.globals` / `.extern` slots
  (`__stack_pointer = v1 - 16`), calls with exact arguments from the type section, `call_indirect` through a
  `__table_get(table, i)` target, `br_table` = `P_SWITCH` with its own default, bulk memory → `memmove` / `memset`,
  `memory.size / grow`, threads (atomic loads / stores plain, RMW / cmpxchg as `__atomic_*`), multi-memory accesses as
  `__memory_load(mem, addr)`. Prototypes from the type section (`int` / `__int64` / `float` / `double`, parameter
  names from the name section); DWARF / user prototypes win (`proto_first = false`).
- **Object-model ops** (`P_MCALL`, `P_NEW`, `P_FLOAD`, `P_FSTORE`, `P_ALOAD`, `P_ASTORE`, `P_ALEN`, `P_CAST`,
  `P_INSTOF`, `P_BOX`, `P_UNBOX`, `P_THROW`, `P_MONITOR`): member / type identity is a `VF_RVA` constant operand (the
  token's address: method code, import slot, `.meta` slot), so CSE, xrefs and the GUI see it; names come from
  `PirVmInfo.insn_name`. Calls keep the `P_CALL` shape (s0 target, s1 memory, args; result via `P_CALLOUT`);
  `pir_is_call()` covers the three call kinds everywhere the emitter / optimizer treated `P_CALL` specially.
- **CIL** (`vl_cil.cpp`): blocks lifted in worklist order from the entry and the handlers (catch / filter entered with
  the exception object), each knowing its incoming stack kinds; the stack crossing a block boundary goes through
  `LS_VAR` slots per (depth, kind). Arguments / locals → `LS_VAR` (names: `this`, Param rows, portable-PDB locals;
  types: C spellings for primitives, short managed names for classes / generics / arrays); `ldloca` / `ldarga`
  variables become escaped frame slots (memory at `-16 (k + 1)`), so `&v` / `out` arguments keep their meaning and
  print as `TryGetValue(key, &l2)` / `l1.ToString("F2")`. Every opcode is handled (the ilasm all-opcodes fixture
  decompiles). EH: exception edges (`PirBlock.neh`) from a try's first block to each handler and from `endfinally`
  blocks to the try's `leave` targets, ignored by the structurer but seen by SSA.
- **Emitter** (`decomp/emit.cpp`, all guarded by `f->vm`): bytecode parameters / variable names / types, address
  naming only for flagged constants, import names without `__imp_`, wasm import module stripped, managed call syntax
  (`obj.M(a)`, `Type.M(a)`, `new T(a)`, `new T[n]`, accessors as properties / indexers / events: `obj.X`, `obj.X = v`,
  `obj[i]`, `obj.E += h`), fields `obj.f` / `Type.f`, arrays `a[i]` / `a.Length`, `(T)x`, `x as T`, `(object)x`,
  `throw x;` / `throw;`, `__monitor_enter(x)`, `null`, managed strings without `L`; bytecode try regions
  (`TRY_VM`): `try { } catch (T v) { } catch when (cond) { } finally { } fault { }` with handler blocks printed inside
  (handler = the blocks its entry dominates, contiguous after the try in the structuring order).

## 2. File map

| File | What |
|---|---|
| `src/ir/vl.h`, `src/ir/vl.cpp` | Front-end registry / dispatch, `vl_cc`, `vb_*` builder helpers, `vl_fix_switches`, `vl_block_at` |
| `src/ir/vl_wasm.cpp` | Wasm front end + prototypes |
| `src/ir/vl_cil.cpp` | CIL front end, prototypes, `insn_name` (member / owner / type / value type) |
| `src/decomp/vl_decomp.cpp` | Bytecode pipeline (`decomp_function_vm`) |
| `src/ir/pir.h/.cpp`, `print.cpp`, `opt.cpp` | `LS_VAR`, `VF_*`, `PirVmInfo`, object-model ops (names, side effects, CSE), `PirBlock.neh`, IL text |
| `src/decomp/emit.cpp` | Bytecode variables / names / constants, object-model expressions + statements, managed calls, `TRY_VM` regions |
| `src/decomp/calls.cpp`, `decomp.cpp`, `internal.h` | Prototype fallback to the module (`vl_proto`, `proto_first`), dispatch, `decomp_il_text` |
| `src/graph/callgraph.h/.cpp`, `src/api/cmds_graph.cpp`, `src/app/graph_view.cpp`, `src/analysis/analysis.h` | EH edges / regions in the flow graph |
| `src/api/cmds_decomp.cpp` | `decompile` prints the front end's reason when it fails |
| `tests/test_vl.h`, `test_vl_cfg.cpp`, `test_vl_wasm.cpp`, `test_vl_cil.cpp` | Tests + 2 fuzz targets (`wasm decompile`, `CIL decompile`) |

## 3. How to use / extend

- CLI: `cfg <file> <func> [--insns] [--format dot|json]`, `decompile <file> <func> [--il lifted|ssa|final]`. The GUI
  graph and decompiler panels use the same code.
- New VM front end: one file with a `VlLifterDesc` row (`VL_LIFTER_REGISTER`); build blocks 1:1 from the function's
  analysis blocks (in_try / handler ranges in the emitter rely on that), use `vb_*`, set `f->vm` (`PirVmInfo`) and
  `f->ret_kind / ret_size`; object-model ops as in `vl_cil.cpp`; an `insn_name` callback for member / type names.
- New object-model op: kind after `P_RET` in `PirKind` (+ name in `pir.cpp`, side effects, `cse_pure`), emitter:
  `vm_obj_expr` / `vm_obj_statement`, `inlinable_kind`, `stmt_visible`, `tree_op` (memory reads).

## 4. Decisions (with reasons)

1. **Open question 6 (MANAGED.md §6): C-like output** with managed member syntax — keeps DESIGN.md "C output only",
   no second printer; primitives in C spelling (`int`, `__int64`, `wchar_t`, `bool`), classes by short name
   (`Dictionary<string, int>`), `string` / `object` lower case; instance methods show `this` as the first parameter.
2. **Blocks = analysis blocks** for every front end, so the listing / graph / decompiler line maps agree and the
   emitter's EH-region test (`in_try`) can use analysis block extents.
3. **Stack values across blocks through `LS_VAR` slots per (depth, type / kind)**: SSA builds the phis, no special
   join handling in the front ends; values inside a block stay temporaries (no copies to clean up).
4. **Wasm linear memory keeps raw linear addresses** in PIR (pointer arithmetic stays as in the source); only
   decoder-flagged data addresses are named (`VF_MEM`). Constant-address loads are never folded from the image for
   bytecode (`readonly_addr` refuses: linear memory and object slots are writable).
5. **Address naming in bytecode only for flagged constants** (`const_va`): wasm / class / dex images start at 0, so a
   plain `3` would otherwise print as the symbol at Rva 3.
6. **Globals are memory** (loads / stores of their slots), not locations: calls may change them.
7. **Object identity as a `VF_RVA` constant operand** instead of a token in `aux` (no room: `aux2` is 16 bits) — CSE
   and copy folding never merge accesses of different members; names come from re-decoding the instruction
   (`insn_name`, no storage).
8. **Calls stay `P_CALL`-shaped** (`P_MCALL` / `P_NEW` share operands and `P_CALLOUT` results); `pir_is_call()` replaced
   `== P_CALL` in the emitter / optimizer; `newarr` is `P_NEW` with `VNEW_ARRAY`.
9. **Exception edges** (`PirBlock.neh`) from the try's first block to each handler (and `endfinally` → `leave`
   targets): SSA keeps handler code alive and sees `finally` effects at the continuation; the structurer ignores them
   for flow (`succ_live`) but uses them for the block order (a handler comes after its try). Approximation: a handler
   sees variable values as of the try's first block (no edges from every instruction of the try).
10. **`ldloca` / `ldarga` variables become memory** (escaped frame slots, named / typed like the variable) — `out` /
    `ref` arguments and value-type method calls stay correct; the C# compiler's zero init of those is not printed.
11. **Managed metadata wins over prototype callbacks** (`proto_first` for CIL; type libraries match C names), wasm keeps
    DWARF / user prototypes first (better names and pointer types).
12. **`System.Threading.Monitor::Enter / Exit` → `P_MONITOR`** (C#'s `Enter(obj, ref taken)` keeps only the object, with
    a warning); `lock` statements are not reconstructed yet.
13. **Accessor syntax** (`get_X` / `set_X` / `add_X` / `remove_X` / `Item`) by name and argument count, under
    `DFO_COMPOUND` (turned off with the other readability folds).
14. **Wasm exception handlers are not lifted** (legacy `catch` arms / `try_table` labels have no PIR edges; a warning
    says how many); SIMD (0xFD) and GC (0xFB) functions fail with "unsupported instruction".

## 5. Measured (2026-12-01, release build, shared machine)

- Wasm: every function of the wasm fixtures decompiles except SIMD ones (`wasm_basic_o0/o2/g/64/stripped`,
  `wasm_tail_mv_o2`, `wasm_atomics_o2`, all `.wat` fixtures except `simd` / `relaxed_simd`: 100 %).
- Semantic check (scratch harness, not in the tree): the decompiled `fib` and `sum_matrix` of `wasm_basic_o2.wasm`
  compiled natively with clang and compared with the original C on 28 + 1 764 inputs: identical.
- CIL: every method of `dotnet_cs_basic(.exe|_debug.exe)` and `dotnet_il_opcodes(64).dll` decompiles (58 + 58 + 14 + 14).
- `peregrine-tests`: all pass; `--fuzz 600 99` (all targets incl. the two new decompile targets): 0 crashes.

## 6. Known gaps / left

- Dalvik / JVM front ends: see "Status" at the end.
- Wasm: SIMD / GC instructions; exception handlers; `call_indirect` targets not resolved; the `-O0` shadow stack
  (`__stack_pointer` frame) is shown as memory, not as local variables.
- CIL: generic method return types print as `M0` (the MethodSpec instantiation is not substituted); `lock` / `using` /
  `foreach` not reconstructed (shown as their try / finally); filters that do more than one block print below
  `catch when (/* filter below */)`; `stobj` / `cpobj` / `initobj` / `ldobj` of value types are intrinsics; no
  `StackMapTable`-style typing of temporaries beyond the instruction's own type.
- EH approximation: handler values as of the try's first block (decision 9).
