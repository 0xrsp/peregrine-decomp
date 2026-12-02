# Emulator target model + function-mode commands (emu-target, 2026-12-01)

Step 2 of the emulator sandbox (DESIGN.md §6.18 / §6.19, PLAN.md "Emulator sandbox"): the target model shared by the
emulator now and the debugger later, an emulator backend for it in function mode, the `emu_call` / `emu_trace` /
`emu_regions` commands, resolved indirect targets in a form analysis can consume, a fixture and tests. Built on
emu-core (docs/notes/emu-core.md). For the integrator: fold "Decisions" / "Measured" into DESIGN.md §12 / §14, the
target-model summary into §6.19, the command list into §6.18 "In Peregrine", and remove PLAN.md step 2.

## File map

| File | What |
|---|---|
| `src/target/target.h` | The model: `TgTarget` (processes, threads, modules, breakpoints, last event), `TgOps` (backend table), `TgEvent`, `TgRegion`, `TgBreakpoint`, generic API |
| `src/target/target.cpp` | Generic layer: run / step / step over / step out / run to / interrupt, breakpoint table, module lookup + rebasing, names, NTSTATUS codes |
| `src/target/tg_emu.h` | Emulator backend API: `tg_emu_open_func`, recording (`TgEmuRec`: import calls, indirect targets, trace, blocks), call setup, stubs, strings, results for analysis |
| `src/emu/emu_backend.cpp` | `TgOps` over `Emu` + `EmuFunc`: memory / regions with labels, registers, resume -> events, code / memory-hook breakpoints |
| `src/emu/emu_backend_rec.cpp` | Recorder: per-instruction code hook (flow class cache), import-call log (`EmuFunc.on_import`) |
| `src/target/feed.cpp` | `tg_resolved_targets` / `tg_resolved_options` (AnalysisOptions inputs), `tg_strings_in` / `tg_string_at` |
| `src/api/cmds_emu.cpp` | `emu_call`, `emu_trace`, `emu_regions` (one function + one CmdDesc row each) |
| `src/emu/func.h/.cpp` | Small additions: `emu_func_prepare` / `emu_func_collect` (emu_func_call split in parts), `on_import` observer, `call_start`, write log sorted + merged + capped (`writes_dropped`) |
| `tests/fixtures/emu_func.c`, `.cmake` | Fixture, x64 /O2 and /Od with /GS- |
| `tests/test_emu_target.cpp` | Results of every fixture function, debugging operations, modules / rebasing, recording, the commands through the command table |

## The target model (target.h)

- `TgTarget` holds the tables (flat `Vec`s): `procs`, `threads`, `modules`, `bps`, plus `last` (the last event),
  `state`, current pid / tid and per-run defaults. Backends fill the tables and keep them current; views read them
  directly. `impl` is the backend's data.
- `TgOps` (plain function table): `read` / `write` (debugger access, ignores protections), `query` (region at an
  address, `NtQueryVirtualMemory` shape + a label), `reg_count / reg_at / reg_find / reg_get / reg_set` (through the
  emulator's register table `EmuRegDesc`: name, offset, size, kind; a debugger backend maps the same descriptors onto
  `CONTEXT`), `resume` (run or single step, optional run-to address, instruction / time limits; blocks until the next
  event), `interrupt` (any thread), `bp_arm / bp_disarm`, `close`.
- Generic operations on top: `tg_run`, `tg_step`, `tg_step_over` (calls and rep string instructions: runs to the
  next instruction *in the same frame*: a recursive call reaching that address deeper is skipped by comparing rsp),
  `tg_step_out` (step over until a `ret` at or above the starting frame executes), `tg_run_to`, `tg_interrupt`,
  breakpoints (`tg_bp_add / remove / enable / get / find`, hit counts, temporary ones removed when hit),
  `tg_regions` (walk the whole address space), `tg_reg_get / set` by name (sub-registers too), `tg_pc / tg_sp`.
- Events (`TgEvent.kind`): `STEP`, `STOPPED` (`why`: run-to address, instruction / time / memory limit, interrupt,
  unimplemented instruction, unanswered import, hook, syscall, hlt), `BREAKPOINT` (`bp`, data breakpoints also
  `addr` / `access`), `EXCEPTION` (`code` NTSTATUS as Windows reports it, `vector`, `addr`, `access`),
  `MODULE_LOAD / UNLOAD`, `THREAD_CREATE / EXIT`, `PROCESS_EXIT`, `RETURNED` (function mode, `value` = rax), `ERROR`.
  Every event carries pid / tid / pc / instructions retired by the run and a message.
- Breakpoint kinds: software, hw exec, hw write / read / access (size 1..8). Conditions: later (field reserved in
  the design, not in the struct yet).
- Modules link to a project program (`prog` = Workspace id, `static_base` = the program's preferred base):
  `tg_to_static(t, va, &prog, &static_va)` / `tg_from_static` rebase static views onto the running image and back.

## The emulator backend (tg_emu.h, emu_backend*.cpp)

Function mode: `tg_emu_open_func(t, img, opts)` = `emu_init` + `emu_func_init` + tables (process 1 named after the
file, thread 1 with its TEB, one module = the image, linked to `opts.prog`), labels for the import stubs, stack and
TEB. Defaults: 256 MiB guest memory, 10 M instructions and 10 s per run (`TgEmuOpts`).

- `tg_emu_call_prepare(t, fn, args)` sets up a call (registers, stack, sentinel return, write log); then `tg_run`,
  breakpoints, steps ... until `TG_EV_RETURNED`. `tg_emu_call` = prepare + run + `tg_emu_call_result`.
- A step / run-to / interrupt that lands on the sentinel is reported as `RETURNED` (so step out of the top function
  ends the call).
- Imports nobody answers stop the run with `STOPPED / IMPORT` ("call to unhooked import X!Y"); set rax and resume
  to answer by hand, or `tg_emu_stub(t, "dll!name", value)` / `tg_emu_stub_addr(t, va, value)` (an internal function
  is then not run; it returns the value). `opts.unhooked_returns` answers every import with one value.
- Breakpoints: execution ones are code hooks on `[va, va+1)` that stop before the instruction; data ones are memory
  hooks that stop after the accessing instruction (`addr` = the access address).
- Recording (`tg_emu_record(t, flags, cap)`): `TG_REC_INDIRECT` (unique (site, target) pairs of indirect calls /
  jumps with hit counts; import stubs as targets carry the import index), `TG_REC_TRACE` (instructions with their
  bytes as executed, first `cap`), `TG_REC_BLOCKS` (straight-line runs: entries in order, first `cap`, and per-entry
  hit / instruction counts = coverage). Import calls are always logged (`TgImportCall`: import, return address, first
  four arguments by ABI, returned value, clock).
- Results for analysis: `tg_resolved_targets(t, ind, n, module, &out)` gives the module's (site, target) pairs as
  static RVAs; `tg_resolved_options(r, n, &code, &funcs)` turns them into `AnalysisOptions` inputs (jump targets ->
  `code`, call targets -> `funcs` seeds with `end = RVA_NONE`), sorted and unique. `emu_call` prints them as "for
  analysis (static addresses)".

## Commands

```
emu_call <file> <va|name> [--args a,b,c] [--abi win64|sysv] [--stub name=value,...] [--unhooked stop|N]
                          [--max-insns N] [--time-ms N] [--base VA] [--trace [--limit N]]
emu_trace <file> <va|name> [same run options] [--blocks] [--limit N]
emu_regions <file> [<va|name>] [same run options] [--free]
```

(CLI spellings `emu-call` / `emu-trace` / `emu-regions` work too.) Arguments: numbers (`0x` hex, negative decimal),
names / addresses of the program (their address in the mapped image), `buf:N` (zeroed N-byte buffer, <= 16 MiB),
`str:text`, `wstr:text` (UTF-16), `hex:0011aa`; `\,` for a comma inside text. Each buffer gets its own allocation
(region label "arg i") and is dumped after the call. Stubs: `GetTickCount=5`, `kernel32!Sleep=0`, `ws2_32!#23=1`, or
a function name / address of the program. `emu_call` prints: the call, the result (returned / why it stopped, rax,
rdx, instruction count), memory written outside the stack (sorted, merged ranges with locations), ASCII / UTF-16
strings (>= 4 chars) in those ranges, imports called with arguments (pointer arguments shown as strings when they
point at one), resolved indirect targets with names, the same as static addresses for analysis, the argument
buffers (hex + ASCII), and with `--trace` the first instructions. Everything also as JSON (`--json`, MCP).

Each command maps the image afresh and runs the call: runs are deterministic, so `emu_regions f ...` after
`emu_call f ...` shows the same state, and CLI / MCP need no session object. A session (stepping and breakpoints
from the GUI or MCP across several calls) is the app-integration step's (step 5); the target model already supports
it.

## How to use / extend

- New backend (debugger, sandbox): implement `TgOps`, call `tg_init`, fill `procs / threads / modules`, report events
  from `resume`; breakpoints arrive through `bp_arm / bp_disarm` with the generic table kept by the model. The Windows
  sandbox can reuse `emu_backend.cpp`'s memory / register / breakpoint ops and add its scheduler in `resume`
  (thread events, module loads from its loader).
- New recording kind: a `TG_REC_*` flag and a branch in `rec_hook` (emu_backend_rec.cpp).
- New command: a function + a `CmdDesc` row in `src/api/cmds_emu*.cpp`; `run_setup` / `run_call` give a prepared
  run with the common options (`EMU_RUN_ARGS`).

## Decisions

- **Generic tables in `TgTarget`, backends only for operations**: breakpoints, modules, threads are the same data for
  every backend (panels read one structure); backends install / remove breakpoints (`bp_arm`), so a debugger writes
  int3 / debug registers and the emulator uses hooks.
- **Run-to is a `TgResume.until` field, not a temporary breakpoint**: the emulator has it natively (`EmuRunOpts.until`);
  a debugger backend implements it with a temporary breakpoint (`TgBreakpoint.temp` exists for that).
- **Step over compares rsp** after reaching the next instruction, so recursion does not stop early.
- **Exceptions are reported with Windows NTSTATUS codes** (+ the raw vector): the debugger reports those too, so
  views and agents see one vocabulary. Mapping in `tg_exception_code`.
- **Registers go through `EmuRegDesc`** (the core's register table) instead of a new descriptor type: one table, the
  debugger maps it to `CONTEXT` offsets.
- **Commands are stateless** (map + run per invocation) instead of keeping an emulator session in `CmdCtx`: no edits to
  `CmdCtx` / `ctx.cpp`, deterministic results, nothing to clean up. A session for interactive debugging belongs to
  step 5 (GUI / MCP).
- **Unanswered imports stop by default** (with a hint to use `--stub` / `--unhooked`): silently returning 0 would
  give plausible but wrong results; `--unhooked N` opts in.
- **Indirect targets from a per-instruction code hook + flow cache**: the hook sees the next instruction, so the
  previous one's flow class (from `x86_decode`, cached by address, cleared after each run) tells whether a transfer
  was an indirect branch. Import stubs answer before the recorder's hook (registered first by `emu_func_init`), so
  `EmuFunc.on_import` records those. The recorder is registered before breakpoint hooks (breakpoints are re-armed),
  because a stop skips the remaining hooks of that address and resuming skips them all once; after a run-to stop the
  backend calls the recorder itself for the instruction it resumes at. Result: traces stay complete across
  breakpoints / run-to / steps (tested).
- **Blocks in traces are dynamic straight-line runs**: a new block starts after any branch / call / return or a
  discontinuity, so the instruction after a call starts a block (unlike analysis blocks).
- **Write log sorted + merged at collection, capped at 64 Ki ranges** (compacts when full, then counts dropped
  writes): the core logged only "adjacent to the last range", which grows without bound on scattered writes.
- **Strings are reported only inside written ranges** (no context bytes around them: context picked up junk in .data).
- **Time limit capped at 120 s** per command (agents call these through MCP); memory 256 MiB.
- **Fixture built with `/GS-`**: the cookie check (`rol`) is not in the core yet and is noise for function-mode
  tests; `sum6` avoids multiplies so the /Od build runs on core instructions; globals with external linkage so /O2
  can't fold the decryption.
- **Tests tolerate "unimplemented instruction" stops** with a printed note (the ALU / SSE groups add those in parallel):
  once the instructions exist the results are checked exactly (CRC-32 against a reference, xor_buf output bytes).

## Instructions this part needed from the other groups

At this base the core lacks: `shl` / `shr` / `sar` (crc32_buf /O2 and /Od), SSE (`movd`, `pxor`, `pshufd`,
`punpcklbw`, `movdqu`, ... in the vectorized xor_buf /O2; `movaps` / `movss` / `xorps` in decrypt_str /O2 for small
capacities), `imul` (none left in the fixture). Everything else in the fixture runs on the core set. The tests print
"note: ... (core group pending)" for these and check them once they run.

Checked in a throwaway merge of `wt/emu-alu` + `wt/emu-sse` + `wt/emu-flow` on top of this branch (not kept): every
fixture function then runs and returns the right value on /O2 and /Od (CRC-32 vs reference, vectorized xor_buf),
all "emu" tests pass. Conflicts the integrator will meet there (not in this part's files): `tests/emu_diff.h`
`ED_OWN_UNDEF` (alu) and `ED_ALIGN16` (sse) both use bit 32 (renumber one); `src/emu/cpu.h` / `cpu.cpp`: flow and sse
both add `fcw, fsw` to `EmuCpu` (keep sse's fxsave layout, drop flow's line that replaced `pad0`; reset value
differs: 0x037F vs 0x027F).

## Measured (2026-12-01, release, machine shared with ~15 agent builds)

- `spin` (load / inc / test / je loop), 50 M instructions: ~460 ms without recording (~108 M instructions/s),
  ~690 ms with `TG_REC_INDIRECT` (per-instruction hook, ~72 M/s), ~675 ms with blocks; load + analysis of the fixture
  ~120 ms of each CLI call.
- Test suite "emu target" (3 tests, both fixtures): ~1 180 checks.

## Known gaps

- No conditional breakpoints / log points yet; `TG_BP_HW_*` are not limited to 4 like debug registers.
- Breakpoints on import stub addresses never fire (the stub hook answers first).
- The flow-class cache is per run: code modified *during* a run is classified by its first decode (traces store the
  bytes actually executed).
- Step into an import stub: the next step answers the stub and executes the instruction after the call in one go.
- Function mode only: no sandbox backend (`TG_EMU_SANDBOX`) yet — the Windows parts add the process; thread /
  module events are defined but only the sandbox will raise them.
- `emu_call` shows the first 4 integer arguments of import calls (no prototypes yet: the API trace typed from type
  libraries is step 4).
- No coverage overlay in the GUI / no "apply resolved targets" command yet (step 5): the API and the printed list exist.
