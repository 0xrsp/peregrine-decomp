# Emulator app integration (emu-app, 2026-12-01)

Step 5 of the emulator sandbox (DESIGN.md §6.18 "In Peregrine", PLAN.md "Emulator sandbox" step 5): live emulator
sessions that the GUI, the palette and MCP agents drive like a debugger, debugger-style GUI panels, coverage overlay in
listing and graph, call stacks through `.pdata`, copy-on-write snapshots, resolved indirect targets fed back into the
program, dumps of target memory as new programs, and a sandbox backend of the target model so the same panels and
commands run a whole Windows program. Built on int/emu 0477724 (emu-core / emu-target / emu-win-* notes). For the
integrator: "Decisions" and "Measured" go to DESIGN.md §12 / §14, the session / backend summary to §6.18 / §6.19, the
command list to §6.18 "In Peregrine" (or §9), the keys to the F1 table (they print from hotkeys.cpp already); PLAN.md
step 5 can be removed except the items under "Left".

## File map

| File | What |
|---|---|
| `src/api/emu_app.h/.cpp` | Sessions: one live target per `CmdCtx` (registry of 16), start (function mode / sandbox), runs with coverage harvesting, static <-> target mapping, names, address expressions, snapshots, resolved targets -> database, allocations |
| `src/api/cmds_emu_app.cpp` | Command rows: `emu_start`, `emu_start_process`, `emu_continue`, `emu_step`, `emu_step_over`, `emu_step_out`, `emu_run_to`, `emu_bp`, `emu_state`, `emu_read`, `emu_write`, `emu_set_reg`, `emu_snapshot`, `emu_dump`, `emu_apply_targets`, `emu_coverage`, `emu_calls`, `emu_console`, `emu_close` |
| `src/api/emu_args.h/.cpp` | Argument / stub lists (`buf:64,str:x,...`, `GetTickCount=5,...`) and `EMU_RUN_ARGS`, moved out of `cmds_emu.cpp` (now shared with `emu_start` and the GUI) |
| `src/target/tg_unwind.h/.cpp` | `tg_unwind`: x64 call stacks from the exception directory of every image mapped in the target (UNWIND_INFO codes, chained entries, epilog emulation, machine frames), generic over `TgTarget` (debugger-ready) |
| `src/target/tg_dump.h/.cpp` | `tg_dump_pe`: target memory -> PE32+ that loads at the same address (mapped images: memory layout as file layout; anything else wrapped in a one-section PE) |
| `src/target/tg_sandbox.h/.cpp` | Sandbox backend of the target model: `TgOps` over a `WinProcess` (per-thread registers, breakpoints / run-to as hooks, threads + modules synced after every stop, console, system call trace, the sample's indirect branch targets) |
| `src/target/tg_names.h/.cpp` | `tg_export_at`: nearest export at or below an address of a mapped image, from its export directory in target memory (`kernel32!CreateFileW+0x12`) |
| `src/app/emu_ui.h`, `emu_ui_int.h`, `emu_ui.cpp` | GUI state, worker thread, hotkey commands, Emulator menu, Emulate popup, follow pc, listing / graph overlay, first-time docking |
| `src/app/emu_panels.cpp` | Panels: Emulator, Registers, Call stack, Breakpoints, Emu trace, Emu threads, Snapshots, Console |
| `src/app/emu_mem_view.cpp` | Emu memory: hex view over target memory, data breakpoint, Dump region |
| `tests/test_emu_app.cpp` | 4 tests (both fixture builds + the sandbox): sessions, coverage, unwinding at every step of a recursion, snapshots, resolved targets, dumps that load back, interrupt from another thread, 31 command lines, a sandbox session of `emu_hello_x64` (main breakpoint, stack through kernel32 / ntdll, exit code, stdout, system calls, indirect targets to DLL exports, 7 command lines), hostile guest memory (random bytes in headers / unwind data / stack, random registers: unwinder, export names, dumper stay bounded) |
| small edits | `views.cpp` (+12 lines: menu, draw, poll, doc closing, dispatch, script wait, state line), `hotkeys.h/.cpp` (10 commands, group "Emulator"), `listing_view.cpp` / `graph_view.cpp` (+3 lines each: marks), `cmds_emu.cpp` (argument parsing moved to emu_args.cpp, behavior unchanged) |

## Sessions (api/emu_app.h)

- `emu_app_start(ctx, {fn rva, args, stubs, unhooked, abi, base, max_insns, time_ms})`: function mode; the call is
  prepared at the function's entry (registers, stack, sentinel) and stopped there. `emu_app_start_process(ctx, {args,
  stdin, console, dll_dir, ...})`: the open PE as a Windows process in the sandbox, stopped at its first instruction
  (`ntdll!LdrInitializeThunk`).
- `emu_app_exec(s, op, arg, max_insns, time_ms, &ev)`: run / step N / step over / step out / run to; blocks; `busy` is
  set meanwhile; `emu_app_interrupt` from any thread. A finished call (RETURNED) / process (PROCESS_EXIT) refuses more
  runs until a restart or a snapshot restore.
- `emu_app_get(ctx)`: the context's session; null when none or stale (the program closed / reopened under the context:
  checked by `ctx->prog` and its `img.mem`).
- Coverage: a bitmap over the program image (1 bit per byte, at instruction starts), filled after every run from the
  emulator's decoded-block cache (blocks decoded since the last harvest; flushes restart the scan).
- `emu_app_to_static / from_static`: target VA <-> program RVA through the program's module (the sandbox may map it
  elsewhere: breakpoints, run-to and the listing are rebased through it).
- `emu_app_eval`: address expressions for commands and the GUI: register (`rsp+0x20`), name / VA of the program
  (`decrypt_str+4`), raw hex address of the target.
- Snapshots: `emu_app_snap_take / restore / delete / find` (function mode).
- `emu_app_apply_targets`, `emu_app_indirect`, `emu_app_allocation`, `emu_app_where` (`decrypt_str+0x1A`,
  `KERNEL32!GetTickCount` (function-mode stub), `ntdll!RtlUserThreadStart+0x2C` (nearest export of a mapped DLL),
  `stack (thread 4100)`; a return address past its function, after a call that never returns, is named by the call),
  `emu_app_disasm`.

## Commands (MCP tools and palette; not CLI subcommands: a CLI process ends with its command)

```
emu_start <function> [--args ...] [--stub ...] [--unhooked stop|N] [--abi] [--base] [--max-insns] [--time-ms]
emu_start_process [--args "..."] [--stdin "..."] [--console] [--dlls dir] [--max-insns] [--time-ms]
emu_continue | emu_step [--count N] | emu_step_over | emu_step_out | emu_run_to <addr>   [--max-insns] [--time-ms]
emu_bp [<addr>] [--kind exec|write|read|access] [--size 1..8] [--remove | --disable | --enable]   (no addr: list)
emu_state [--frames N] [--code N]        event, registers, call stack, code at pc (covered lines marked *)
emu_read <addr> [--size N]  |  emu_write <addr> <hex>  |  emu_set_reg <reg> <value>
emu_snapshot [--take name | --restore id|name | --delete id|name]   (no option: list)
emu_dump <addr> [--size N] [--entry addr] [--out file] [--no-project]
emu_apply_targets  |  emu_coverage [--limit N] [--clear]  |  emu_calls [--limit N]  |  emu_console  |  emu_close
```

Addresses everywhere: `emu_app_eval` expressions. Every run is bounded (session defaults 10 M instructions / 10 s for
functions, 100 M / 30 s for processes; per-run `--max-insns` / `--time-ms`, time capped at 120 s).

## GUI

- Emulator menu (between View and Help): Emulate function... (Shift+F9: the cursor's function prefilled), Run the
  program in the sandbox..., Restart, run / step / over / out / to cursor / break, toggle breakpoint, snapshot, apply
  resolved targets, clear coverage, close, panel list. Keys: F9 run, F7 step into, F8 step over, Ctrl+F9 step out,
  F4 run to cursor, F12 break, F2 toggle breakpoint (at the active listing's cursor), Ctrl+Shift+F9 snapshot, Alt+F9
  panels. All global (they also work while an emulator panel has focus).
- Panels (own windows, not in the `Panel` enum): Emulator (session, last event, toolbar, code at pc from target
  memory), Registers (changed since the last stop in red; click = show in memory / listing, double-click = edit),
  Call stack (frames + the raw stack with what each slot points at), Breakpoints (exec / write / read / access, enable,
  remove), Emu trace (function mode: imports called with string arguments, indirect targets + "Apply to the program";
  sandbox: system calls with object names and status), Emu threads (threads / modules / memory regions), Snapshots,
  Console (sandbox: stdout / stderr; function mode: strings handed to output imports), Emu memory (target memory, bytes
  changed by the last run in red, Watch writes, Dump region -> the dump opens in a new tab).
- The first time the panels open without a saved place, a column right of the listing is split off (Emulator /
  Registers above, Call stack / Breakpoints / Snapshots / Emu threads below); memory / trace / console join the Hex
  view. ImGui's ini keeps the places afterwards.
- A session started elsewhere (palette, an agent on the GUI's MCP pipe) opens the panels too, and runs made there move
  the listing like the GUI's own.
- When a run stops, the active listing moves to pc (rebased; no history entry) and the graph follows it. Listing and
  graph rows get marks: pc (yellow row, orange gutter bar), breakpoint (red row and bar; disabled: red outline),
  executed (green gutter bar).
- Runs go to a worker thread; panels read the session only while no run is in progress ("Running... (F12 breaks)").
  Closing / reloading a tab stops its run and closes its session.
- Dev scripts: `@` lines have an `emu:` line (session, running, event, pc + location, covered, breakpoints,
  snapshots, instructions, open panels, popup, last event); key scripts wait for emulator runs like for analyses.

## How to use / extend

- Agents: `emu_start decrypt_str --args buf:64,64` then `emu_bp`, `emu_continue`, `emu_state`, `emu_read rcx` ...;
  through the GUI's MCP pipe the same session is the user's (the panels show the agent's steps).
- New run operation: an `EmuAppOp` + a case in `emu_app_exec`, a command row, a `CMD_EMU_*` + hotkey row.
- New backend in the GUI (debugger, gdb-remote): implement `TgOps`; sessions need `sess_emu` only for coverage
  (block cache) and snapshots: other backends get everything else (registers, memory, breakpoints, unwinding, dump).
- New panel: an `EMP_*` value + name in `g_emu_panel_names`, a function in emu_panels.cpp using `emu_panel_begin`.

## Decisions

- **Session per command context, in a small registry inside api/** (not a field in `CmdCtx`): no edit to `api.h` /
  `ctx.cpp`; the GUI tab, the GUI's MCP pipe (same `ses->ctx`) and an MCP server's context each get one session;
  stale detection by program pointer + image memory pointer. The stateless one-shot commands (`emu_call` ...) stay.
- **Session commands are MCP / palette only (CMD_CLI_HIDDEN)**: a CLI process ends after one command, so a session
  would never see a second one.
- **Panels outside the `Panel` enum** with their own open flags: the managed-formats team adds panels to the enum in
  parallel (merge conflicts in `ui.h` / `PANEL_NAMES` / closed-panel bits), and the emulator panels should not appear
  in every layout. Docking is done with DockBuilder the first time (a column right of the listing).
- **Coverage from the block cache** (as the task says), with one refinement: a block the run stopped inside counts only
  up to rip (single steps would otherwise mark the rest of the block). Known approximation: an instruction-limit stop
  inside a block that already ran fully in the same run under-marks its tail until execution continues (resuming
  there decodes a new block). Coverage is cumulative over runs and snapshot restores; `emu_coverage --clear` resets.
- **Resolved targets -> existing user tables, one undo step** (least intrusive path): call targets inside the
  program that are not functions -> `UT_FUNC` create (function seed), jump targets not decoded -> `UT_DEFINE` code,
  each site without an end-of-line comment -> `emu: -> target, ...` with targets anywhere (sandbox: DLL exports by name,
  so dynamically resolved APIs show up at their call sites; sites whose instruction already names an import slot and
  function-mode import stubs are skipped; sites with a comment keep theirs). No new table, no analysis change; they
  re-run the analysis like the user's own edits. Not xrefs: analysis xrefs come from the analysis only; a
  "dynamic xref" table would be a new `Analysis` / database table (left for later if wanted).
- **Dumps as PE files that load at the dump address**: projects store paths only (no load options), so a raw dump could
  not be reopened at the right base; a PE with ImageBase = the address can. Mapped images keep their headers with
  memory layout = file layout (the Scylla-style "dumped image" fix-up); imports are not rebuilt. Default file
  `<program>.dump_<base>.exe` next to the program; added to the context's workspace (implicit when none) and the
  project file is saved when it exists on disk; the GUI opens the dump in a new tab.
- **Call stacks read `.pdata` from target memory** (not from the static Image): works for every mapped DLL in the
  sandbox and for code the guest modified; frames stop at the function-mode sentinel. Epilogs are recognized from the
  documented epilog form at any frame.
- **Snapshots are function mode only**: the core snapshots CPU + memory (copy-on-write); the Windows personality's
  tables (handles, threads, VFS, registry) are not snapshotted yet, so restoring a sandbox would desynchronize them.
  Restore keeps breakpoints, coverage and the trace; resuming at a breakpoint after a restore doesn't re-trigger it.
- **A session starts "stopped at the entry"**: a breakpoint set at the entry right after the start does not fire when
  the run starts (as when continuing from a breakpoint).
- **Sandbox indirect targets by evaluating the operand before the branch** (code hook over the sample's range only):
  `call rax` / `jmp [rip+x]` / `jmp [table+reg*8]` targets are computed from the registers and memory at the hook, so
  targets outside the sample (DLL exports, heap) are caught without hooking the DLLs, which run at full speed.
- **DLL addresses named by the nearest export** read from target memory (no symbols for system DLLs): exact for
  exported functions, an approximation ("nearest export + offset") inside internal ones.
- **Sandbox backend written here** (`tg_sandbox.cpp`, new file in `src/target/`): none existed and the bring-up
  agent did not add one; it uses only the int/emu Windows API (`win_process_create / run / free`, `on_syscall`,
  `win_image_name_at`, console). Breakpoints / run-to are emulator hooks, so they are process-wide (any thread);
  steps run the scheduler for one instruction (the thread it picks). Modules come from a walk of image allocations
  (the loader's section views are not all in `WinBoot.modules`). No events for module loads / thread creation (tables
  updated after each stop instead).
- **F-keys global**: F2 / F4 act on the active listing's cursor even when an emulator panel has focus (the debugger
  workflow moves focus to the panels constantly).
- **Argument parsing moved to `emu_args.cpp`**, used by `cmds_emu.cpp`, `emu_start` and the GUI popup: one grammar.

## Measured (2026-12-01, release, machine shared with ~15 agent builds)

- `peregrine-tests "emu app"`: 4 tests, ~0.9 k checks, ~0.6 s (both fixture builds + the sandbox).
- Sandbox session of `emu_hello_x64 one`: start + run to `main` 6.23 M instructions, then to exit 0.92 M more
  (7.15 M total, as emu-bringup measured for `emu_run`); the whole sandbox test incl. 6 command lines ~0.3 s.
- Coverage harvest: proportional to the blocks decoded by the run (one pass over new blocks); the sandbox hello run
  marks 7 201 instructions of the program.
- GUI: a step (F7) round trip is one worker run + one frame; the key scripts above run 20+ steps in < 2 s including
  startup and analysis.

## Left / known gaps

- Sandbox: snapshots (needs the personality's tables copied), DLL-boundary API trace (emu-bringup's
  `WinApiTrace` is on `wt/emu-bringup`, not in int/emu yet: expose it next to the system call trace), first-chance
  exception events (exceptions go to the guest's handlers; an unhandled one ends the process), module-load / thread
  events, per-thread stepping.
- API trace typed from the type libraries (step 4) is not in the panels yet: arguments are shown raw (+ strings).
- Breakpoints have no conditions / log points (target model gap); data breakpoints are not limited to 4.
- A session lives in memory only (not saved with the database); breakpoints are lost when the session closes.
- MCP runs through the GUI's pipe execute on the UI thread (bounded by the run limits, at most 120 s); GUI runs use the
  worker.
- No "dynamic xrefs" table: resolved targets appear as functions / code / comments, not in the Xrefs panel.
- Dumps don't rebuild import tables; the dumped image's IAT holds the run's addresses.
