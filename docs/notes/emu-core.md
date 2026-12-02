# Emulator core (emu-core, 2026-12-01)

Step 1 foundation of the emulator sandbox (DESIGN.md §6.18, PLAN.md "Emulator sandbox"): guest memory, CPU state,
decoded-block cache, self-registering instruction handlers, run loop with hooks / limits / stop reasons, a first
instruction set, a differential test harness against the host CPU, function mode, snapshots, and the interfaces the
Windows-layer and target-model parts build on. For the integrator: fold the "Decisions" and "Measured" sections into
DESIGN.md §12 / §14 and the "How to" sections into §6.18.

## File map

| File | What |
|---|---|
| `src/emu/mem.h/.cpp` | Guest memory: 3-level sparse page table (47-bit), frames, regions, accesses, TLB, mem hooks, clones |
| `src/emu/cpu.h/.cpp` | `EmuCpu` (16 GPRs, rip, rflags, selectors, fs/gs base, xmm0-15, mxcsr), register table |
| `src/emu/emu.h` | Public API (no Zydis): `Emu`, `EmuInsn` / `EmuOp` records, exceptions, stops, hooks, run, snapshots |
| `src/emu/emu_ops.h` | Handler authoring API (Zydis): rows, `EMU_OPS_REGISTER`, operand / stack / flag helpers, `emu_cond` |
| `src/emu/ops_table.cpp` | Row registry, lookup by mnemonic (+ predicate), duplicate check, cc of a mnemonic |
| `src/emu/block.cpp` | Block decoder + cache (keyed by start address, per-page invalidation), `emu_insn_info`, formatting |
| `src/emu/run.cpp` | `emu_init`, the interpreter backend (`g_emu_interp`), hooks, exceptions, stop reasons, snapshots |
| `src/emu/ops_core.cpp` | First instruction set (below) |
| `src/emu/func.h/.cpp` | Function mode: map an `Image`, import stubs, stack + TEB, Win64 / SysV calls, write log |
| `src/emu/win/win.h` | Windows personality interface: `WinProcess` / `WinThread` / objects / handles, `WIN_SYSCALL` |
| `src/emu/win/syscall.cpp` | Syscall registry, number binding from ntdll / win32u stubs, dispatcher, handle table, guest-memory helpers |
| `src/emu/win/vfs.h`, `vfs_stub.cpp` | Virtual file system interface + placeholder (all NOT_IMPLEMENTED) |
| `src/emu/win/reg.h`, `reg_stub.cpp` | Virtual registry interface + placeholder |
| `src/target/target.h` | Skeleton of the target model (ops table) shared with the debugger |
| `cmake/emu.cmake` | Globs `src/emu/**` and `src/target/**` into `peregrine_core` (CMakeLists.txt untouched) |
| `tests/emu_diff.h/.cpp` | Differential harness (native stub + VEH vs emulator) |
| `tests/test_emu_diff.cpp` | Core forms (140) + the test that runs every registered form |
| `tests/test_emu_core.cpp` | Memory, run loop, faults, SMC, hooks, snapshots, speed, registers, function mode |
| `tests/test_emu_winif.cpp` | Handle table, syscall binding against the host ntdll + dispatch |
| `tests/test_main.cpp` | +5 lines: `peregrine-tests --emu-diff N [seed]` |

## Ownership map for the parallel parts

Each part adds files; edits to someone else's file are small and called out in the notes.

| Part | Owns (new files) | May touch |
|---|---|---|
| core (this) | everything listed above | — |
| ALU | `src/emu/ops_alu.cpp` (+ `ops_bits.cpp` ...), `tests/test_emu_alu.cpp` | — |
| control flow + string ops | `src/emu/ops_flow.cpp`, `ops_string.cpp`, `ops_system.cpp`, `tests/test_emu_flow.cpp` | — |
| SSE | `src/emu/ops_sse*.cpp`, `tests/test_emu_sse.cpp` | `EmuCpu` only if x87/fxsave state is needed (append fields) |
| target model + function mode commands | `src/target/**` (reshape `target.h` freely), `src/api/cmds_emu*.cpp`, `tests/test_emu_target.cpp` | `func.h/.cpp` small additions |
| Windows process bring-up | `src/emu/win/process.cpp`, `peb.cpp`, `loader.cpp`, `except.cpp`, `boot.h` (`struct WinBoot`), `tests/test_emu_win*.cpp` (not `test_emu_winif.cpp`), `tests/fixtures/emu*.{c,cmake}` | `win.h` only to add rarely-needed shared fields |
| Windows syscalls + VFS | `src/emu/win/sys_*.cpp`, `vfs.cpp` (delete `vfs_stub.cpp`), `reg.cpp` (delete `reg_stub.cpp`), `sys.h` (`struct WinSys`), `tests/test_emu_sys*.cpp` | `win.h` / `vfs.h` / `reg.h` signatures if needed |

Part-specific state hangs off `WinProcess.boot` (`struct WinBoot`, bring-up) and `WinProcess.sys` (`struct WinSys`,
syscalls), so the two Windows parts never edit the same struct.

## Instructions the core implements (`ops_core.cpp`)

`mov` (incl. moffs, segment register reads/writes of the selector), `movzx`, `movsx`, `movsxd`, `lea`, `xchg`, `nop`
(incl. `nop r/m`), `endbr64`, `endbr32`, `pause`, `add`, `sub`, `and`, `or`, `xor`, `cmp`, `test`, `inc`, `dec`, `neg`,
`not`, `push` (reg / mem / imm / fs / gs, 16 and 64-bit), `pop` (incl. `pop [rsp+x]`, `pop rsp`), near `jmp` / `call`
(rel / reg / mem), near `ret` / `ret imm16`, all 16 `jcc`, all 16 `setcc`, all 16 `cmovcc` (32-bit forms zero the
upper half even when false), `syscall`, `int3`, `int1`, `int n`, `ud0`, `ud1`, `ud2`, `hlt` (#GP: privileged in user
mode).

Left for the groups (suggested split):
- **ALU**: `adc sbb mul imul div idiv shl shr sar rol ror rcl rcr shld shrd bt bts btr btc bsf bsr tzcnt lzcnt popcnt
  bswap cbw cwde cdqe cwd cdq cqo xadd cmpxchg cmpxchg8b cmpxchg16b movbe clc stc cmc cld std lahf sahf pushfq popfq`
  (and `lock` semantics: trivially atomic, guest threads never run concurrently). Flag helpers for shifts exist in
  `emu_ops.h` (`emu_flags_shl/shr/sar`) — verify them against the host with diff forms.
- **Flow + string**: `jrcxz jecxz loop loope loopne enter leave`, `movs cmps scas lods stos` with `rep/repe/repne`,
  `xlat`, `cpuid` (policy: up to SSE4.2 + POPCNT, no AVX / XSAVE-AVX, DESIGN.md §6.18), `rdtsc` / `rdtscp` (from
  `emu_tsc(e)`), `xgetbv` (XCR0 = x87 | SSE), `lfence mfence sfence prefetch* clflush*`, `rdrand` / `rdseed`
  (deterministic generator seeded per run), privileged / I/O instructions as #GP.
- **SSE**: SSE / SSE2 / SSE3 / SSSE3 / SSE4.1 / SSE4.2 on xmm, `movd/movq`, `ldmxcsr/stmxcsr`, `fxsave/fxrstor`
  (needs the x87 state: decide), MXCSR exceptions as `#XM` (vector 19, `code` = flags) when unmasked.

## How to add an instruction handler

1. In your `src/emu/ops_<group>.cpp` (anonymous namespace): write `u32 op_x(Emu* e, const EmuInsn* in)`. Operands are
   `in->op[0..opcount)`; `in->osize` / `in->asize` are the operand / address sizes in bytes; `in->prefix` has
   `EMU_PFX_LOCK / REP / REPNE`; `in->seg` the fs / gs override for implicit operands; `in->aux` your row's data.
2. Read inputs with `EMU_RD(&in->op[i], v)` (zero-extended; returns the fault for you), write with `EMU_WR` — memory
   before registers, so a fault leaves state unchanged. `emu_rd_vec / emu_wr_vec` for xmm / m128, `emu_ea` for the
   address, `emu_push / emu_pop`, `emu_load / emu_store` for implicit memory (string ops). Write rules are the x86
   ones (`emu_gpr_set`: 32-bit writes zero the upper half, 8 / 16-bit merge).
3. Flags only through the helpers: `emu_flags_add/sub` (with carry-in for adc / sbb), `emu_flags_logic`, `inc/dec`,
   `shl/shr/sar`, `emu_flags_put(cpu, mask, bits)`, `emu_flag(cpu, EMU_CF)`, `emu_cond(cpu, cc)`.
4. Return `EMU_EX_NEXT` (fall through), `EMU_EX_JUMP` after setting `e->cpu.rip`, `emu_raise(e, EMU_EXC_xx)` for a
   fault (rip stays), `emu_trap(e, in, vector)` for traps, `emu_fault_mem(e)` after a failed raw access.
5. Register rows: `const EmuOpRow s_rows[] = { { ZYDIS_MNEMONIC_ADC, op_adc, aux, match, setup } };` then
   `EMU_OPS_REGISTER(s_rows);` after the namespace. `match` (optional) filters operand forms — rows with a predicate
   are tried before the catch-all; `setup` (optional) fills `aux` / rewrites the record at decode time. A catch-all
   row never receives operands of register classes the core doesn't model (`EMU_OPK_OTHER`: x87, mmx, ymm, cr ...):
   use a predicate to accept those.
6. Two catch-all rows for one mnemonic are a conflict: `emu_ops_duplicates` lists them ("emu: register table" test
   fails). Long-running handlers (rep string ops) should bound their work (e.g. by `e->default_max_insns`) and may
   execute a chunk, leave `cpu.rip` at the instruction and return `EMU_EX_JUMP` to continue next time.

`cpu.rip` holds the instruction's own address while the handler runs; `emu_next(in)` is the fall-through.
Relative branch targets arrive resolved (`op.val` absolute); rip-relative memory operands too (`op.val` = address,
`EMU_OPF_RIPREL`). Memory operands that are read and written carry `EMU_OPF_RMW`: `emu_rd` then checks write access,
so a fault is reported as a write fault, as on hardware (found by the diff harness).

## How to add a differential test

In `tests/test_emu_<group>.cpp`:

```c++
#include "emu_diff.h"
static const EdForm s_alu_forms[] = {
    { "adc rax, qword ptr [rbx + 8]" },
    { "shl eax, cl", 0, EMU_OF },             // extra flags to ignore beyond Zydis' "undefined" table
    { "rep movsb", ED_SMALL_RCX | ED_DF },
    { "addps xmm1, xmm2", ED_FLOAT | ED_MXCSR },
};
EMU_DIFF_REGISTER(s_alu_forms);
```

"emu: differential vs host" runs every registered form with 64 random states; `peregrine-tests --emu-diff N [seed]`
runs N each (3 000 x 140 forms took 2.6 s). `emu_diff_check("text", iters, flags, undef, seed)` works inside any TEST.
Random states mix edge values (0, ±1, 0x7F / 0x80 / 0xFF ... at every width) with random bits; memory operands point
into a 2-page buffer followed by a no-access guard page (1 in 16 iterations aims across / into it, so fault kinds and
addresses are compared), xmm inputs mix raw bits and float / double specials (`ED_FLOAT` biases them). Undefined flags
come from Zydis' per-instruction tables plus the form's `undef`. Refused (unit-test them instead): branches, syscall /
int n, fs / gs / rip-relative / 32-bit-address operands, cpuid / rdtsc / rdrand-style instructions whose results
differ by design. `int3`, `ud2`, `hlt` work (caught as faults).

## How to add a system call

```c++
#include "emu/win/win.h"
WIN_SYSCALL(NtClose) {
    if (!win_handle_close(sc->proc, win_sys_arg(sc, 0))) return WIN_STATUS_INVALID_HANDLE;
    return WIN_STATUS_SUCCESS;                 // goes to rax
}
```

Any `.cpp` under `src/emu/win/`; no list to edit. `win_syscalls_bind(p, ntdll_image, win32u_image)` maps names to the
numbers of the DLL folder's build (the `mov r10, rcx; mov eax, N` stubs); install the dispatcher with
`e->syscall_hook = win_syscall_dispatch; e->syscall_user = p;`. Arguments: `win_sys_arg(sc, i)` (r10 rdx r8 r9, then
`[rsp + 0x28 + 8 (i-4)]`). Guest memory: `win_read / win_write / win_read_ustr` (fail instead of faulting: return
`WIN_STATUS_ACCESS_VIOLATION`). Set `sc->no_result` when the handler set rax / rip itself (NtContinue), `sc->block` for
waits. Unbound numbers return `STATUS_INVALID_SYSTEM_SERVICE`, bound-but-unimplemented `STATUS_NOT_IMPLEMENTED`, or
stop the run with `p->stop_on_unknown_syscall`. `p->on_syscall` sees every call (trace). Duplicate names: the first
registered wins — keep one implementation per name.

## Stop reasons and exceptions

| Stop | rip | Meaning |
|---|---|---|
| `INSN_LIMIT` | next instruction | `max_insns` retired (`emu_step` = 1) |
| `TIME_LIMIT` | next instruction | wall-clock limit (checked every 256 blocks) |
| `MEM_LIMIT` | the instruction | a page needed a frame beyond the memory limit (not a guest exception) |
| `UNTIL` | the address | reached `EmuRunOpts.until` (not executed; resuming there doesn't re-stop) |
| `HOOK` | hooked insn | a code hook returned STOP / a hook called `emu_stop_set` |
| `REQUESTED` | next instruction | `emu_request_stop` (any thread; checked per block) |
| `SYSCALL` | past `syscall` | no syscall hook installed (rcx = return rip, r11 = rflags) |
| `EXCEPTION` | fault: the insn; trap: past it | unhandled guest exception in `e->stop.exc` |
| `UNIMPLEMENTED` | the instruction | no handler (`e->stop.msg`: "unimplemented instruction X at 0x..."); `ud_on_unimplemented` raises #UD instead |
| `RETURNED` | sentinel | function mode: the function returned |
| `ERROR` | — | host-side failure (out of host memory) |

Exceptions (`EmuException`): `vector` as on hardware (#DE 0, #DB 1, #BP 3, #UD 6, #GP 13, #PF 14, #XM 19, or n for
`int n`), `rip` = the faulting / trapping instruction, `va` / `access` / `fault_kind` (unmapped, protection, guard,
non-canonical) for memory faults, `code` = page-fault error code (P, W, U, I/D). Faults leave `cpu.rip` at the
instruction and the state unchanged; traps (`int3`, `int n`, `int1`) retire and leave rip past it (Windows reports
breakpoints at the int3: the personality sets `ExceptionAddress = exc.rip`). Non-canonical accesses are #GP; guard
pages fault once (#PF, kind guard) and lose the guard bit (the Windows layer turns that into
`STATUS_GUARD_PAGE_VIOLATION`, or grows a thread stack itself). Delivery: `e->exc_hook` returns CONTINUE after
redirecting execution (Windows: push `EXCEPTION_RECORD` + `CONTEXT`, rip = `KiUserExceptionDispatcher`), else the run
stops with `EXCEPTION`.

Hooks: code hooks (address ranges; called before the instruction; CONTINUE / STOP / JUMP), memory hooks (observers:
reads after with the data, writes before with the new bytes; to stop call `emu_stop_set`, the run stops after the
instruction), the exception hook, the syscall hook. Hooked addresses are flagged in the decoded records (no per-
instruction list walk); adding / removing a code hook flushes the block cache lazily.

## Memory API (mem.h)

`emu_mem_reserve / commit / map / decommit / release / protect / query / find_free` follow the NtAllocate / Protect /
QueryVirtualMemory model (allocations with base, initial protection, type IMAGE / MAPPED / PRIVATE; per-page state and
protection; query returns runs of equal pages; commit / protect / decommit must stay inside one allocation). Windows
specifics (64 KiB allocation granularity, PAGE_* <-> EmuProt, MEM_TOP_DOWN) are the personality's: `find_free` takes
an alignment and a direction. Accesses: `emu_mem_read / write` (inline TLB fast path for single-page accesses),
`emu_mem_read_rmw`, `emu_mem_access_slow` (checks every page before moving a byte), `peek / poke` (debugger / loader:
ignore protections, still copy-on-write and invalidate code), `fetch` (execute permission). Committed pages are
demand-zero (they share one zero frame until written). Limits: frames (`EmuConfig.mem_limit`, default 1 GiB) and
reserved address space (64 GiB of pages; the page table costs 12 bytes per reserved page). `emu_mem_clone` shares
every frame copy-on-write (snapshots, forks).

## Function mode (func.h)

`emu_func_init` maps an x64 `Image` at its base (or relocates it: DIR64 sites), applies section protections, points
every IAT slot at a 16-byte stub (`ret`) answered by one code hook, maps a 1 MiB stack and a TEB page (gs:[8] / [0x10]
stack bounds, gs:[0x30] self, so `__chkstk` and stack probes work). `emu_func_hook_import("dll!name" | "name" |
"#ord", ret, fn, user)`, `emu_func_hook_addr(va, ...)` for internal functions; unhooked imports stop the run with
"call to unhooked import X!Y" (resuming runs the stub's `ret` with whatever rax you set) unless `unhooked_returns`.
`emu_func_call` sets up Win64 (rcx rdx r8 r9 + home space + stack args) or SysV (rdi rsi rdx rcx r8 r9 + stack),
returns to a sentinel (`EMU_STOP_RETURNED`), reports rax / rdx / xmm0, instruction count and (optionally) the merged
ranges written outside the stack. The CLI / MCP commands come from the target-model part.

## Threading and determinism

- One `Emu` = one guest address space, used by one host thread. Nothing in it is thread-safe except
  `emu_request_stop` (an atomic flag checked per block). Several `Emu`s may run on several host threads (the
  instruction table is built once under `InitOnceExecuteOnce`).
- Guest threads are `WinThread` contexts: the scheduler (Windows part) copies a thread's `EmuCpu` into `e->cpu`,
  runs a slice (`EmuRunOpts.max_insns`), copies it back. Switch points depend only on instruction counts.
- The clock is `e->icount` (retired instructions); `rdtsc` = `tsc_offset + icount * tsc_per_insn` (default 1);
  OS time (KUSER_SHARED_DATA, NtQuerySystemTime, timeouts) must derive from it too. No host time or randomness may
  reach guest-visible state; the wall-clock limit only decides where a run pauses, so resuming gives the same result.
- Snapshots: `emu_snapshot_take / restore` (CPU + memory copy-on-write + clock). The OS personality snapshots its own
  tables.

## Decisions

- **Eager flags, no lazy-flags scheme**: every handler computes the six status flags at once through helpers. Six
  parallel authors writing exact flag semantics is the risk tonight; lazy flags can come later behind the same helpers
  (handlers never touch `rflags` bits directly). Undefined flags: AF = 0 after logic ops (what Intel and AMD produce);
  shift OF / AF per the helper comments, masked in the diff tests.
- **Interpreter with decoded blocks, no JIT**: blocks end at any instruction writing rip, `syscall` / `int` / `hlt` /
  `ud`, an unimplemented instruction, 64 instructions, or the first page boundary (so a block touches at most two
  pages, its last instruction may cross). Stored in an arena (64 MiB, ~690 k records) that is reset when full. Hash map
  lookup per block (no chaining yet).
- **Self-modifying code granularity is the page**: a write to a page holding decoded code drops all blocks touching
  it and the current block is left after the writing instruction (so `mov byte [rip+1], x` patching the next
  instruction works). Code and data on one page make each write re-decode; finer (cache-line) tracking later if it
  shows up in profiles.
- **Software TLB** (256 entries read, 256 write): write entries only for private, writable, non-code, unhooked pages,
  so copy-on-write, code invalidation and hooks need no checks on the fast path.
- **Frames are reference counted from one pool per memory family**; frame 0 is a static zero page; demand-zero commits
  cost nothing until written. Memory limit counts frames, not reservations.
- **47-bit guest address space** (user half); kernel addresses are non-canonical (#GP). Windows' KUSER_SHARED_DATA is
  at 0x7FFE0000 (user half), fine.
- **Read-modify-write operands report write faults** (`EMU_OPF_RMW`), matching hardware / Windows (found by the diff
  harness on the first run).
- **`hlt` raises #GP** (privileged in user mode, as Windows reports) instead of stopping; `EMU_STOP_HALT` stays for a
  future kernel-mode / firmware personality.
- **Catch-all handler rows never see unmodeled register classes** (`EMU_OPK_OTHER`): `mov cr0, rax` becomes
  "unimplemented", not a silent no-op.
- **Diff harness**: rip-relative addressing for the stub's own state (no free register needed), a vectored exception
  handler redirects faults to the stub's exit (unwinding through the stub would fail: it has no unwind info and runs
  on a foreign stack), guest rsp in a 64 KiB scratch stack (faults make the kernel write below rsp: only the window
  above rsp is compared after a fault).
- **System call table by number** (`p->sys_fn[nr]`, numbers < 0x3000) filled from the export stubs of the DLLs
  actually loaded, names copied (the Image may go away).
- **Function mode zeroes the GPRs before each call** (determinism) and gives the guest a TEB so stack probes work.
- **CMake**: `cmake/emu.cmake` globs the new areas into `peregrine_core` instead of editing `PG_CORE_DIRS`.
- **The core starts from `dev`**: the worktree was created at `main`'s M0 commit; it was reset to `dev` first.

## Measured (2026-12-01, release, machine shared with ~15 agent builds)

- Interpreter: 95–110 M instructions/s on a load / add / store / xor / dec / jnz loop (6 instructions per block,
  30 M instructions, "emu: interpreter speed" prints it).
- Differential harness: 140 core forms x 3 000 random states in 2.6 s (~6 µs per native + emulated pair), 0
  mismatches; seeds 12345 and the per-form default.
- Syscall binding against the host ntdll (Windows 11 26300): > 300 Nt* stubs bound.

## Known gaps

- x87 / MMX / AVX state is not in `EmuCpu` (DESIGN.md: later). `fxsave` needs a decision (SSE part).
- No block chaining or lazy flags (speed); no per-cache-line SMC tracking.
- Diff harness: no branches (unit tests), no rip-relative / fs / gs / addr32 forms, `EFLAGS` after a native fault not
  compared (registers are), stack window compare is ±512 bytes around rsp.
- `win/` is interface + registry + binding + handle table only; VFS / registry are placeholders; no scheduler, no PEB /
  TEB / loader (the Windows parts).
- Snapshot restore keeps memory hooks but drops TLB / block cache (re-decoded on demand).
- `emu_mem_query` on huge free regions walks the page table by node; `find_free` is linear in the number of used
  pages in its window.
