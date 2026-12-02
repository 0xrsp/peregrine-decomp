# Emulator: control flow, string and system instructions (emu-flow, 2026-12-01)

Part of step 1 of the emulator sandbox (DESIGN.md §6.18, PLAN.md "Emulator sandbox"), built on the core in
[emu-core.md](emu-core.md). For the integrator: "Decisions" and "Measured" go to DESIGN.md §12 / §14, the CPUID model
and "How to" to §6.18.

## What was built

- **Control flow / frames** (`ops_flow.cpp`): `jrcxz` / `jecxz`, `loop` / `loope` / `loopne` (rcx, or ecx with 0x67),
  `enter` (all nesting levels, 16 / 64-bit operand size), `leave` (16 / 64), far `ret` / `jmp m16:xx` / `call m16:xx`
  and `iret` / `iretd` / `iretq` to the same code segment. Near `jmp` / `call` / `ret` / `ret imm16`, `jcc`, `push` /
  `pop` of every form stay in the core (`ops_core.cpp`); this part adds diff tests for them (16-bit forms, imm8 / imm32,
  memory, `[rsp]`, fs / gs, call / ret / indirect branches as snippets).
- **String ops** (`ops_string.cpp`): `movs` / `stos` / `lods` / `cmps` / `scas` in b / w / d / q with `rep` / `repe` /
  `repne`, DF, 0x67 (esi / edi / ecx; results zero-extend), fs / gs override on the rsi operand (rdi is always ES = 0),
  `xlat` (with override and 0x67). Bulk paths for `rep movs` / `stos` / `cmps` / `scas` (DF = 0): page-sized pieces at once (`memchr` for
  `repne scasb`).
- **Interruptible rep**: each iteration counts as one retired instruction; a handler call runs at most the run's
  remaining budget (`e->run_limit - e->icount`) and 16 384 iterations, then returns the new `EMU_EX_REPEAT`: rip stays
  at the instruction with rcx / rsi / rdi updated, as an interrupt leaves it. The run loop continues it without
  re-firing code hooks or `until` (RF semantics), also across runs (`resume_va`). A fault mid-loop keeps the completed
  iterations. `emu_step` on a rep op executes one iteration (like a TF trap).
- **CPUID model** (`cpuid.h` / `cpuid.cpp`): a table of leaves other parts read — `emu_cpuid(e, leaf, sub, out)`,
  `emu_cpu_has(e, EMU_FEAT_SSE42)`, `emu_cpuid_default()`, per machine `e->cpuid = &model`. See below.
- **System** (`ops_system.cpp`): `cpuid`; `rdtsc` / `rdtscp` from `emu_tsc(e)` (TSC_AUX = 0); `xgetbv` (#UD unless
  OSXSAVE is reported, then XCR0 = 3); `rdrand` / `rdseed` (#UD unless reported; then deterministic: a hash of the
  model's `rand_seed` and `icount`, CF = 1); `int n` (moved here from the core, see decisions); privileged instructions
  as #GP; unreported features as #UD; `lfence` / `mfence` / `sfence` / every `prefetch*` / `fnop` as no-ops;
  `clflush` / `clflushopt` / `clwb` checked like a byte load.
- **x87 control** (`EmuCpu.fcw`, `EmuCpu.fsw`: the SSE part's fxsave fields after the integration merge): `fninit` (0x37F / 0),
  `fnstcw`, `fldcw` (bit 6 reads 1, bits 7 and 13–15 read 0, as the host does), `fnstsw ax / m16`, `fnclex`, `fwait`
  (#MF when an unmasked exception is pending: never, until the x87 arithmetic exists). Reset value 0x27F (Windows x64
  initial control word); register table rows `fcw` / `fsw`.
- **Diff harness extensions** (`tests/emu_diff.*`, core-owned, small edits): the emulator side now runs until the
  instruction's end (`until`) instead of one step, so rep ops are compared whole; `emu_diff_snippet(text, iters,
  flags)` runs a multi-instruction snippet with labels and branches natively and emulated (r15 = data buffer base,
  rbx / rsi / rdi inside it).

## File map

| File | What |
|---|---|
| `src/emu/ops_flow.cpp` | jrcxz / jecxz, loop*, enter / leave, far ret / jmp / call, iret |
| `src/emu/ops_string.cpp` | string ops with rep, bulk paths, xlat |
| `src/emu/ops_system.cpp` | cpuid, rdtsc(p), xgetbv, rdrand / rdseed, int n, privileged #GP / unreported #UD, hints, x87 control |
| `src/emu/cpuid.h/.cpp` | CPUID model (table of leaves), feature bits, lookup |
| `src/emu/emu.h` | + `EMU_EX_REPEAT`, `Emu.run_limit`, `Emu.cpuid` |
| `src/emu/run.cpp` | + `run_limit`, `EMU_EX_REPEAT` handling, `resume_va` kept when stopping while skipping |
| `src/emu/cpu.h/.cpp` | reset fcw = 0x27F; register rows `fcw` / `fsw` (the fields are the SSE part's fxsave state; `pad0` stays) |
| `src/emu/ops_core.cpp` | `int n` row and `op_int` removed (now in ops_system.cpp) |
| `tests/emu_diff.h/.cpp` | run-to-end, `emu_diff_snippet` |
| `tests/test_emu_flow.cpp` | 100 diff forms, 58 snippets, unit tests (cpuid, time / rand, int / privileged, fs / gs / 0x67, rep interruption, guard pages, speed) |

## CPUID model (default)

| Leaf | Reports |
|---|---|
| 0 | max basic leaf 0xB, "GenuineIntel" |
| 1 | family 6 model 0x2C stepping 2 (0x000206C2); CLFLUSH 64 B, 4 logical processors, APIC id 0; ECX = SSE3 SSSE3 CX16 SSE4.1 SSE4.2 POPCNT (0x00982201); EDX = 0x178BFBFF (x86-64 baseline incl. MMX / FXSR / SSE / SSE2 / CLFSH / HTT) |
| 2 | 0xFF descriptor: use leaf 4 |
| 4 | L1d 32 KiB 8-way, L1i 32 KiB 8-way, L2 256 KiB 8-way, L3 8 MiB 16-way inclusive shared by 4; 64-byte lines; 4 cores |
| 7.0 | EBX = ERMS only |
| 0xB | SMT level 1 thread, core level 4 logical, x2APIC id 0 |
| 0x80000000 | max extended 0x80000008 |
| 0x80000001 | ECX = LAHF64 LZCNT PREFETCHW; EDX = SYSCALL NX RDTSCP LM |
| 0x80000002–4 | "Peregrine Emulated x86-64 CPU" |
| 0x80000006 | L2 256 KiB 8-way 64 B |
| 0x80000007 | invariant TSC |
| 0x80000008 | 39-bit physical, 48-bit virtual |
| other | above the max basic / extended leaf (incl. 0x40000000 hypervisor range): the highest basic leaf (Intel behaviour); missing leaves below: zeros |

Not reported: PCLMULQDQ, MONITOR, MOVBE, AES, XSAVE, OSXSAVE, AVX / AVX2 / FMA / F16C, RDRAND / RDSEED, BMI1 / BMI2 /
ADX, SHA, FSGSBASE, CLFLUSHOPT / CLWB, RDPID, FSRM, hypervisor bit. `EmuCpuidModel.processors = 4` is what the
Windows layer should put in the PEB / KUSER_SHARED_DATA / SYSTEM_BASIC_INFORMATION.

## How to use / extend

- Report another CPU: copy `emu_cpuid_default()->leaves` into your own array, change bits, point `e->cpuid` at an
  `EmuCpuidModel` that lives as long as the machine (the test "emu: rdtsc / rdtscp / xgetbv / rdrand" does this to
  enable RDRAND / OSXSAVE). Instructions gated on a feature check `emu_cpu_has(e, ...)` at execution time, so changing
  the model needs no block flush.
- A new instruction group that a feature gates (AVX later): check `emu_cpu_has(e, EMU_FEAT_AVX)` in the handler and
  `emu_raise(e, EMU_EXC_UD)` when clear; add the bit to the model only when the instructions exist.
- A long-running handler (anything that loops over guest data): bound the work by `e->run_limit - e->icount`, account
  the extra steps in `e->icount`, and return `EMU_EX_REPEAT` to continue (see `op_string`).
- Branch / multi-instruction semantics vs the host: `emu_diff_snippet("label: ...\njnz label", iters, flags)` in a
  TEST; the snippet must terminate natively for every random input (set rcx yourself for loops, use r15 / rbx / rsi /
  rdi for memory).

## Decisions

- **Vendor GenuineIntel, family 6 model 0x2C ("Westmere-like")**: most software is tuned and tested on Intel; a CPU
  with SSE4.2 + POPCNT and no AVX is a real configuration (Westmere), so CRTs and system DLLs take their SSE2 / SSE4.2
  paths without odd combinations. ERMS is added (not on real Westmere) because MSVC's memcpy / memset then use
  `rep movsb` / `rep stosb`, which the bulk path makes fast. AES / PCLMULQDQ are left out until the SSE group
  implements them. Honest brand string instead of a real product name.
- **Out-of-range leaves return the highest basic leaf** (Intel's documented behaviour), including the hypervisor
  range: no "VMM present" signal.
- **LZCNT and PREFETCHW are reported**: LZCNT is on the ALU group's list (and Zydis decodes `lzcnt` regardless, so not
  reporting it would not make old-CPU `bsr` semantics appear); PREFETCHW is required by Windows 8.1+ x64 and is a
  no-op here. MOVBE / BMI1 are not (not on the ALU list).
- **RDRAND / RDSEED off by default**, deterministic when a model turns them on (hash of seed and instruction count,
  never host randomness). `xgetbv` is #UD because OSXSAVE is clear, exactly what a real OS without XSAVE gives.
- **Every rep iteration is one retired instruction** (the clock and the instruction limit advance with the work, so a
  1 GiB memset can't hide behind "1 instruction"), and the instruction limit is exact mid-rep. The core's run loop got
  `EMU_EX_REPEAT` + `run_limit` for this (two small edits) instead of re-firing hooks per chunk.
- **Bulk rep movs / stos / cmps / scas only for DF = 0, 64-bit addressing, no forward overlap, within one page on each
  side**; everything else (and any fault) goes element by element, so the bulk path can never change results. One
  exception to "retry element by element": a guard page fires once and loses its guard bit, so a bulk access that hits
  one reports the fault right away (it is the first element's fault: the piece starts at the current element, same
  address). Memory hooks see one access per piece instead of one per element; the scan paths read the whole piece, so
  read hooks also see bytes past the terminating element (no architectural effect: same page).
- **`int n` follows the Windows x64 IDT**: vectors 3, 4, 0x29 (`__fastfail`), 0x2C (assertion), 0x2D (debug service)
  trap with the vector (the Windows layer maps them: e.g. 0x2D skips a byte, 0x29 terminates); 0x2E goes to the
  syscall hook like `syscall` but leaves rcx / r11 alone; every other vector raises #GP with error code
  `vector * 8 + 2` (what a DPL-0 gate gives at CPL 3; Windows turns it into an access violation). The core's
  `int n` row was moved here to avoid two catch-all rows.
- **Privileged at CPL 3 (#GP)**: cli / sti / in / out / ins / outs (IOPL 0), mov cr / dr, lgdt / lidt / lldt / ltr /
  lmsw / clts, invd / wbinvd / invlpg / invpcid, rdmsr / wrmsr, rdpmc (CR4.PCE clear), swapgs / sysret / sysexit,
  sysenter (Intel in long mode with SYSENTER_CS = 0), and sgdt / sidt / sldt / str / smsw as if **UMIP** were on (no
  host-like descriptor-table addresses to leak; anti-VM "red pill" checks see a fault instead of values). Unreported
  features are #UD: monitor / mwait, umonitor / umwait / tpause, serialize, rdpid, rd/wr fs/gs base, xsave* / xrstor*.
- **Far transfers only within the same code segment**; a far ret / jmp / call / iret to another selector (0x23 =
  32-bit compatibility code, "heaven's gate") stops with `EMU_STOP_UNIMPLEMENTED` and says "mode switch". Far jmp /
  call through memory use Intel's m16:64 with REX.W (AMD reads m16:32: the host can't check these, unit tests do).
- **`enter` probes the final stack pointer for writing before it stores anything** — observed on the (AMD) host:
  `enter 0xFFFF, 0` off the end of the stack faults at the new rsp. Kept because it is what the diff test shows and
  costs nothing; Intel may not probe (unverified).
- **x87: only the control / status words**, in the unused `pad0` slot of `EmuCpu` (no layout change, no conflict with
  the SSE group's appended fields). `fldcw` masking from the host. Initial FCW 0x27F (Windows x64), `fninit` 0x37F.
- **`repne` on movs / stos / lods acts as `rep`** (what the host does; diff forms `db 0xF2, 0xA4` / `0xF2, 0xAA`).
- **0x67 forms** zero-extend esi / edi / ecx when they write them (checked on the host for `loop`; string forms by unit
  test since the harness can't place 32-bit addresses).
- **Diff harness runs to the instruction's end** rather than one step (needed for rep ops; identical for the others).
- **Not done here**: `clc stc cmc cld std lahf sahf pushf popf` are the ALU group's (listed in emu-core.md); the
  snippet tests avoid `std` / `pushfq` so they pass before that merge; DF coverage comes from `ED_DF` (random DF).

## Measured (2026-12-01, release, machine shared with ~15 agent builds)

- Differential: 240 registered forms (core 140 + this part's 100) x 3 000 random states, seeds 777 and 4242: 0
  failing. 58 snippets x 48 states: 0 failing. Host: AMD (Zen) CPU, Windows 11 26300.
- `rep movsb` 32 MiB (bulk): ~6 ms (~5.5 GB/s); `rep stosq` 32 MiB: ~11 ms (~3 GB/s, demand-zero pages getting
  frames); `repne scasb` 4 Mi elements: ~43 ms element by element (~98 M iterations/s), < 1 ms with the bulk scan
  (`memchr` over page pieces of zero pages); element loops in general ~100 M iterations/s. "emu: rep movs / stos / scas speed"
  prints them with `-v`.

## Known gaps

- Element loops (`lods`, DF = 1, 0x67, page-crossing elements) run ~100 M iterations/s; no bulk path for DF = 1
  (`std; rep movsb` memmove tails) yet.
- 32-bit address wrap inside one rep piece (esi crossing 4 GiB) is handled per element only (bulk is off for 0x67).
- Loading FS / GS selectors (`mov gs, ax`, `pop fs`) writes only the selector; on hardware it also reloads the base
  from the GDT. Windows user code doesn't do this; left as is.
- `int 0x2D` / `int 0x29` / `int 0x2C` semantics (byte skip, fast fail codes, STATUS_ASSERTION_FAILURE) are for the
  Windows exception layer to implement on top of the trap vectors.
- No x87 data registers, tag word or arithmetic (DESIGN.md: later); MMX is reported (baseline) but not implemented.
- `rdtscp`'s TSC_AUX is always 0 (processor 0) even when the Windows layer reports 4 processors.
