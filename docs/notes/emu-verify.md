# Emulator CPU verification and speed (emu-verify, 2026-12-01)

Correctness sweep of the x86-64 interpreter (DESIGN.md §6.18, PLAN.md "Emulator sandbox" step 1) on top of the merged
core / ALU / flow / SSE parts, run in parallel with the Windows bring-up: long differential runs, new generators
(random operand registers, addressing forms, prefixes, page-crossing operands, self-modifying and overlapping code),
the instructions the system DLLs use that were still missing, fidelity fixes found against the host, and interpreter
speed. For the integrator: "Decisions" go to DESIGN.md §12, "Measured" to §14, "How to" into §6.18.

## What was built

- **Generated differential forms** (`tests/test_emu_verify.cpp`): ~190 templates (ALU / shifts / mul-div / bit ops /
  cmov / setcc / movzx-sx / lea / xchg / xadd / cmpxchg / cmpxchg8b-16b / BMI / adx / movbe / crc32 / push-pop m /
  40 SSE forms) instantiated with random registers of every size (incl. ah..bh, spl..dil, r8b..), random memory
  operands of every addressing form (base, base + disp8 / disp32, base + index * scale, index * scale + disp32
  without base, rbp / r13 / rsp / r12 special encodings, base == index, [rsp + d] in the stack window), random
  immediates, lock on memory destinations; 1 in 4 forms gets 1..3 extra prefixes spliced in front of the encoding
  (66 / F2 / F3 / 2E 3E 26 36 / 67 / a REX, ignored when a legacy prefix follows it, effective right before the
  opcode). Each goes through `emu_diff_check` (host vs emulator). Default test: 1 500 forms x 12 states; long mode
  `peregrine-tests --emu-fuzz N [seed]` (N forms x 48 states + the snippets below with N / 10 states).
- **Harness flags** (`tests/emu_diff.*`, small edits): `ED_CROSS` (memory operands straddle the guard page or the
  boundary between the two data pages in half the iterations), `ED_RWX` (snippet code page writable in the
  emulator too: self-modifying code).
- **Snippets vs host**: 10 self-modifying / overlapping-code snippets (patch the next instruction's immediate in the
  same block; patch an already-executed instruction in a loop; replace the next 8 bytes with instructions of other
  lengths; rep stosb / movups / xchg / lock cmpxchg as the writing instruction; jump into the middle of an
  instruction; `jmp -1` into its own displacement; skipping a 66 prefix turns `add ax, imm16` into `add eax, imm32`),
  8 x87 snippets (fmod / remainder loops as ucrtbase does them, every load / store format under random precision and
  rounding control, constants, fxch / fld st(i) / fstp st(i), masked stack underflow / overflow).
- **Emulator-only tests**: instruction fetch across a page boundary into an RW page (#PF protection, error code
  P | U | I/D, rip at the instruction, earlier instructions retired), into an unmapped page, instructions ending
  exactly at the page end, a cached block spanning two pages invalidated by a write to the second page, by a guest
  store from the running block, and by removing execute permission; fixed-form handlers vs generic handlers on 150
  random 60..120-instruction programs (`Emu.no_fast_paths`); CET / monitorx; lsl / lar vs the host GDT.
- **System DLL coverage report**: `peregrine-tests --emu-coverage [dir]` analyses ntdll, kernelbase, kernel32,
  ucrtbase, vcruntime140, msvcrt, user32, advapi32 (x64, from System32 by default), re-decodes every analysed
  instruction with the emulator's own row lookup (`EmuInsnInfo.handled`) and lists legacy mnemonics whose forms have
  no handler (with `-v` first: every location and its function). VEX / EVEX are counted separately.
- **Missing instructions implemented** (`src/emu/ops_x87.cpp`, `src/emu/ops_misc.cpp`), see "Coverage".
- **Fidelity fixes** (`src/emu/mem.cpp`, `src/emu/run.cpp`), see "Bugs found".
- **Speed** (`src/emu/ops_fast.cpp`, `src/emu/run.cpp`, `src/emu/block.cpp`), see "Speed".

## File map

| File | What |
|---|---|
| `tests/test_emu_verify.cpp` | generators, snippets, fetch / canonical / lsl / CET tests, coverage report, speed benchmark, fast-vs-generic check |
| `tests/emu_diff.h/.cpp` | + `ED_CROSS`, `ED_RWX`; declarations of `run_emu_fuzz` / `run_emu_coverage` |
| `tests/test_main.cpp` | + `--emu-fuzz N [seed]`, `--emu-coverage [dir]` |
| `src/emu/ops_x87.cpp` | x87 subset: fld fst fstp fild fist fistp fisttp (all memory formats, st(i) forms), fxch, ffree, fincstp, fdecstp, fchs, fabs, fld1 fldz fldpi fldl2e fldl2t fldlg2 fldln2, fprem, fprem1 |
| `src/emu/ops_misc.cpp` | rdsspd / rdsspq (NOP), incssp / saveprevssp / rstorssp / wrss / wruss / setssbsy / clrssbsy (#UD), monitorx / mwaitx (#UD), lsl / lar (Windows x64 GDT) |
| `src/emu/ops_fast.cpp` | fixed-form handlers picked at decode time (`emu_fast_pick`) |
| `src/emu/block.cpp` | `select_row` shared by the decoder and `emu_insn_info` (+ `vex`, `handled`); jump cache; fast-path pick; `EmuBlock.hooks` |
| `src/emu/run.cpp` | per-block check skipping, plain load before the stop-request exchange, non-canonical branch targets |
| `src/emu/mem.cpp` | kernel-half accesses are #PF (`outside_fault`) |
| `src/emu/emu.h` | `EmuInsnInfo.vex / handled`, `EmuJcEntry` + `EmuBlockCache.jc`, `EmuBlock.hooks`, `Emu.no_fast_paths` |
| `src/emu/emu_ops.h` | `emu_fast_pick` declaration |
| `src/emu/ops_system.cpp` | fninit also empties the tag word |
| `src/emu/cpu.h` | comment: `ftw` bits are physical registers (as fxsave stores them), TOP in fsw |
| `tests/test_emu_core.cpp` | the kernel-half read expectation (#PF, not #GP) |

## How to use / extend

- Long sweeps: `peregrine-tests --emu-diff N seed` (registered forms) and `peregrine-tests --emu-fuzz N seed`
  (generated forms + snippets). Both print each failing form with its text / bytes and the first three mismatching
  states (`-v` adds the input registers).
- A new template: one row in `s_tpl` (`{ mnemonic, shape, sizes, flags, undefined-flag mask }`); a new shape: a case
  in `gen_text`. Forms are only run when the decoded mnemonic is a template mnemonic (prefix mutations can't reach
  rdfsbase & co.), the emulator has a handler, and every memory operand is one the harness aims into its buffers
  (`runnable`: never base rsp + index, never no base and no index, no fs / gs / addr32 / rip-relative). Memory
  bt / bts / btr / btc with a register offset use rcx with `ED_SMALL_RCX` and are never mutated (the offset reaches
  anywhere otherwise: the host would write its own memory).
- A new fixed-form handler: a template in `ops_fast.cpp` + a case in `emu_fast_pick`; it must equal the generic
  handler bit for bit (same helpers, same fault order). "fixed-form handlers vs generic handlers" and every
  differential test run through it; `Emu.no_fast_paths = true` turns the picker off.
- Coverage after a Windows update: `peregrine-tests -v --emu-coverage` (note: `-v` before the flag, the flag takes
  an optional directory argument).

## Coverage (Windows 11 26300 System32, analysed code)

Before: 10 legacy mnemonics without a handler. After: none.

| DLL | instructions | VEX / EVEX | legacy without handler (before → after) |
|---|---|---|---|
| ntdll | 373 904 | 200 | 21 → 0 (monitorx / mwaitx in the SRW / condition-variable / WaitOnAddress spin paths, lsl in RtlGetCurrentProcessorNumber(Ex), rdsspq) |
| kernelbase | 412 191 | 0 | 4 → 0 (rdsspq in CreateFiberEx, rstorssp / saveprevssp in the fiber switch) |
| kernel32 | 129 391 | 0 | 0 |
| ucrtbase | 247 438 | 4 296 | 11 → 0 (fld / fprem / fstp in fmod, fprem1 in remainder, rdsspq in longjmp) |
| vcruntime140 | 29 123 | 501 | 1 → 0 (rdsspq in __longjmp_internal) |
| msvcrt / user32 / advapi32 | 131 626 / 190 927 / 111 669 | 80 / 0 / 0 | 0 |

VEX / EVEX: 102 mnemonics, 5 077 instructions (memcpy / memset / string variants, all behind CPUID checks; the model
reports no AVX). `--emu-coverage -v` lists them.

## Bugs found and fixed

- **Kernel-half addresses were #GP; the host gives #PF** (Windows: access violation with the address). Accesses at
  0xFFFF8000'00000000 and above are canonical: user-mode accesses fault as page faults on supervisor pages. Only
  non-canonical addresses are #GP (Windows reports -1). Fetches likewise (a jump into the kernel half faults at the
  target with an execute access). `mem.cpp outside_fault`; EmuFault kind PROT.
- **Branches to non-canonical targets faulted at the target; the host faults on the branch** (#GP, rip at the jmp /
  call / ret, nothing retired, Windows reports -1). The run loop now undoes the branch (rip, rsp, rcx) and raises #GP
  with `fault_kind = NONCANON`, `va = target`, access read (what Windows reports: ExceptionInformation[0] = 0).
- **fninit left the tag word**: registers stayed "valid" after fninit (no effect before x87 loads existed).
- **cpu.h documented `ftw` as ST(i)-relative**: fxsave's abridged tag word is per physical register; the x87 code
  uses (and documents) that, so fxsave / fxrstor stay correct.
- Not a bug, noted for the harness: x87 condition codes C0..C3 are not cleared by fnclex and many instructions leave
  them unchanged; host-vs-emulator x87 snippets must start from fninit (the host's codes carry over from earlier
  code in the process).

No mismatches in the integer / SSE instruction semantics: the registered forms (1 037) were clean over seeds 1, 2,
3, 11, 12, 41, 77777, 31337 at 5 000..20 000 states each, and ~130 000 generated forms (seeds 1..4, 21..23, 31, 32)
at 48 states each, including ~27 000 with mutated prefixes. The 18 snippets were clean at 1 500 states each (seeds 31,
32); the fast-vs-generic check catches an injected masking bug in the fixed-form ALU handler (19 failures).

## Speed

Function-mode benchmark ("emu-verify: interpreter speed on compiled code"): the emu_func fixture's functions, real
compiled code, release build, machine shared with ~15 agent builds (noisy: ±15 %).

| Code | before | after |
|---|---|---|
| crc32_buf 256 KiB, /O2 (unrolled shifts / and / xor, 52 M instructions) | 95 M/s | 390 M/s |
| crc32_buf, /Od (stack loads / stores, 71 M) | 95 M/s | 270 M/s |
| fib(24) recursive, /O2 (call / ret / push / pop, 6.6 M) | 122 M/s | 300 M/s |
| fib(24), /Od | 101 M/s | 225 M/s |
| xor_buf 1 MiB, /O2 (SSE2 vectorized) | 90 M/s | 155 M/s |
| core loop "emu: interpreter speed" (load / add / store / xor / dec / jnz) | 95–110 M/s | 228 M/s |

What changed, in order of effect:
1. **Fixed-form handlers** (`ops_fast.cpp`): mov r/m/imm (32 / 64), movzx from r/m8 / r/m16, lea, add / sub / and /
   or / xor / cmp / test (r-r, r-imm, r-m, m-r, m-imm, 32 / 64), inc / dec r, shl / shr / sar r by imm, push / pop
   r64, jcc with the condition as a template parameter. No operand-kind switch, no run-time size masks. About 2.5x.
2. **Per-block check skipping** in the run loop: the instruction limit, `until`, code hooks and the resume address
   are checked only from the first instruction where one can apply (`EmuBlock.hooks`, computed at decode), so a
   normal block runs as call-handler / count / next. Non-canonical branch rollback saves rsp / rcx only before a
   block's last instruction.
3. **No locked exchange per block** (`stop_request`: a relaxed load first).
4. **Jump cache**: 4 096 direct-mapped va -> block id entries in front of the hash map (dead blocks are rejected by
   their `dead` flag, a flush clears it). ~8 % on branchy code.

The existing TLB (256 read + 256 write entries) already served loads / stores inline. Lazy flags were not done (see
decisions).

## Decisions

- **Specialized handlers instead of lazy flags.** Lazy flags would touch every handler of four other parts and every
  reader of `rflags` (Windows CONTEXT, pushf, the debugger) on the night they all merge; fixed-form handlers are
  local to one new file, keep the flag helpers, and gave more than the 2x lazy flags usually buy. Lazy flags stay
  possible later behind the same helpers.
- **Fast paths can be turned off** (`Emu.no_fast_paths`) and are checked against the generic handlers on random
  programs, besides going through every host differential test.
- **x87 on the host FPU** (like the SSE part): conversions, constants and fprem run as the same host instruction with
  the guest's precision / rounding and all exceptions masked; the guest's masks are applied in software. Exact
  results, condition codes (fprem's quotient bits) and raised flags by construction. An unmasked exception other
  than precision leaves destination and stack unchanged and sets ES / B; the next waiting x87 instruction or fwait
  raises #MF (no x87 handler runs before that check).
- **x87 scope: what the DLLs need plus the obvious neighbours** (all load / store formats, register moves, constants,
  fprem / fprem1). No x87 arithmetic (fadd ... fcomi, fsqrt, transcendental) yet: nothing in the analysed System32
  code uses it outside these paths (x64 code uses SSE).
- **CET as on a machine without shadow stacks**: rdssp is a NOP (destination unchanged: how ntdll / the CRT detect
  shadow stacks), every other CET instruction #UD. **monitorx / mwaitx #UD** (MONITORX not in the CPUID model; ntdll
  only uses them behind a feature check).
- **lsl / lar from a table of the Windows x64 GDT** as measured from user mode (0x23 / 0x2B / 0x33 / 0x53, every RPL;
  DPL-0, system and LDT selectors fail with ZF = 0). Selector 0x53's limit holds the processor (`number << 14 |
  0x3C00 | group`): the emulated machine is processor 0 of group 0, consistent with rdtscp's TSC_AUX = 0.
- **The coverage report is a test-runner mode, not a test**: the counts depend on the host's Windows build; a test
  would fail on the next Windows update for reasons outside the code.
- **Generated forms are filtered for host safety** (see "How to use"): bt-family memory forms with register offsets
  and mutated prefixes could otherwise make the host read or write its own memory at random addresses (one did read
  host memory in the first run, before the filter).
- **Branch rollback restores rsp and rcx only** (call / ret / loop / jrcxz cover every near branch). The return
  address a faulting call wrote below rsp stays (invisible: below the stack pointer).

## Known gaps

- x87 arithmetic, fcom / fucom(i) / ftst / fxam, transcendental instructions, fnstenv / fldenv / fnsave / frstor,
  FIP / FDP / FOP tracking, unmasked-exception results for register destinations; MMX.
- Fixed-form handlers cover 32 / 64-bit integer forms only (8 / 16-bit and SSE forms use the generic handlers). Next
  candidates by profile: cmovcc, setcc, movsxd, call / ret, imul r, r/m, movdqa / movdqu / pxor.
- Branch rollback does not cover far ret / iret to a non-canonical rip (those are mode switches here anyway).
- The canonical-address tests compare data accesses and indirect jumps only; Windows' reporting of a #GP from a
  `lock` instruction with a register bit offset (it gave ExceptionInformation[1] = 0 instead of -1 once on the host)
  is not modelled — the emulator always reports the non-canonical case as -1 through the Windows layer.
- All measurements on one AMD Zen host (Windows 11 26300); an Intel run of the sweeps is still to do.
